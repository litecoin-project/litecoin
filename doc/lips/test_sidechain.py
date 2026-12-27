# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Reference examples for sidechain identity, accounts and withdrawal RPCs."""

from copy import deepcopy
from dataclasses import dataclass, replace
import json
from pathlib import Path
from struct import error as StructError, pack
from tempfile import TemporaryDirectory
import unittest

import check_vectors as wire
from test_accounts import Accounts, Reservation
from test_mining import HEADER, LIMIT, transaction_body
from test_peg import View
from test_voting import ABSTAIN, OPPOSE, THRESHOLD, Contest
from test_wire import REQUEST, decode_envelope


@dataclass(frozen=True)
class Identity:
    network: bytes
    registration: bytes
    genesis: bytes
    rules: bytes

    def __post_init__(self):
        for field in (*self.scope, self.genesis, self.rules):
            if not isinstance(field, bytes) or len(field) != 32:
                raise ValueError("expected a 32-byte identifier")

    @property
    def scope(self):
        return self.network, self.registration

    def hello(self):
        return b"LIP7\x01\x00" + b"".join((*self.scope, self.genesis, self.rules))

    def open_state(self, root):
        directory = root / "sidechains" / self.network.hex() / self.registration.hex()
        metadata = directory / "identity"
        if not directory.exists():
            directory.mkdir(parents=True)
            metadata.write_bytes(self.hello())
        if not metadata.is_file() or metadata.read_bytes() != self.hello():
            raise ValueError("profile mismatch")
        return directory


class Instance:
    """One scoped endpoint. Activation and block validation are checked separately."""

    def __init__(self, identity):
        self.identity = identity
        self.peers = set()
        self.queued = {}  # Per instance, one (sequence, txid, tx) per owner.
        self.tips = None
        self.active = True
        self.ready = False
        self.syncing = True
        self.litecoin_height = self.lifecycle = None

    def add_peer(self, peer, hello):
        if not self.active or hello != self.identity.hello():
            return False
        self.peers.add(peer)
        return True

    def suspend(self):
        self.active = self.ready = False
        self.lifecycle = None
        self.peers.clear()
        self.queued.clear()

    def lookup(self, request, committed, projected, cancelled=False):
        """Show phases for one request from independent committed and projected views."""
        if committed is None:
            for _, _, pending in self.queued.values():
                payload = decode_envelope(pending, self.identity.registration)[3]
                if (payload.startswith(wire.message(7, self.identity.registration))
                        and wire.hash256(b"LIP5/request" + self.identity.registration + payload[38:]) == request):
                    return "queued"
            return "unknown"
        return {"committed": committed.phase, "projected": projected.phase,
                "reserved": committed.reserved, "cancelled": cancelled}

    def refresh(self, committed, litecoin_hash, *, pending=(), candidate=None, eligible=True, syncing=False,
                litecoin_height=None, reference_hash=None, lifecycle="active", skipped_tip=False):
        """Select a new tip pair and recheck surviving entries before serving it."""
        # A disconnect and reconnect can restore the same hash between reads.
        litecoin_changed = skipped_tip or (self.tips is not None and self.tips[0] != litecoin_hash)
        # Committed accounts suffice only when already at the Litecoin tip.
        # The projection includes peg events. Admission matures any remaining rewards.
        candidate = committed if candidate is None else candidate
        self.syncing = syncing
        self.litecoin_height = litecoin_height
        if litecoin_height is None and candidate is not None:
            self.litecoin_height = candidate.reference
        self.lifecycle = lifecycle
        self.ready = (self.active and eligible and not syncing and committed is not None
                      and self.identity.registration == committed.registration == candidate.registration
                      and committed.tip == candidate.tip and committed.sequence == candidate.sequence
                      and candidate.reference == self.litecoin_height)
        self.tips = litecoin_hash, committed.tip if self.ready else None
        if not self.ready:
            self.committed = self.candidate = None
            self.queued.clear()
            return
        self.reference_hash = litecoin_hash if committed.reference == self.litecoin_height else reference_hash
        self.committed, self.candidate, self.pending = committed, candidate, pending
        for owner, (_, _, tx) in list(self.queued.items()):
            try:
                self.check(tx, litecoin_changed=litecoin_changed)
            except (ValueError, StructError):
                del self.queued[owner]

    def getlip007info(self, scope):
        """Report the validated Litecoin tip separately from any publishable sidechain."""
        if scope != self.identity.scope:
            return -8
        selected = self.committed if self.ready else None
        reference = None
        lag = None
        if selected is not None:
            if self.reference_hash is None:
                raise ValueError("missing reference hash in test snapshot")
            reference = {"height": selected.reference, "hash": self.reference_hash}
            if self.litecoin_height is not None and self.litecoin_height >= selected.reference:
                lag = self.litecoin_height - selected.reference
        return {
            "scope": scope, "state": self.lifecycle, "eligible": self.ready, "syncing": self.syncing,
            "tips": {"litecoin": self.tips[0] if self.tips else None,
                     "sidechain": selected.tip if selected else None},
            "heights": {"litecoin": self.litecoin_height, "sidechain": selected.height if selected else None},
            "reference": reference, "litecoinlag": lag,
        }

    def status(self, scope, tips):
        if scope != self.identity.scope:
            return -8
        if not self.active or not self.ready:
            return -28
        if tips != self.tips:
            return "stale"
        return None

    def listlip007requests(self, scope, tips, contest, *, after=None, limit=64):
        """Use the contest from the validated tip for this registration."""
        error = self.status(scope, tips)
        if error is not None:
            return error
        if not valid_page_size(limit):
            return -8
        if after is not None and (not isinstance(after, bytes) or len(after) != 32):
            return -22
        if contest.height != self.litecoin_height:
            raise ValueError("contest from another height")
        return offers(self.committed, contest, lifecycle=self.lifecycle, projected=self.candidate,
                      after=after, limit=limit)

    def getlip007account(self, scope, tips, owner):
        """Decoded response. The only local, unconfirmed field is queued."""
        error = self.status(scope, tips)
        if error is not None:
            return error
        if not isinstance(owner, bytes) or len(owner) != 32 or owner == wire.ZERO:
            return -8
        state = self.committed
        entry = self.queued.get(owner)
        return {
            "scope": scope, "tips": self.tips, "owner": owner,
            "spendable": state.available.get(owner, 0),
            "reserved": sum(r.amount for r in state.reserved.values() if r.owner == owner),
            "immature": sum(amount for _, payee, amount in state.immature.values() if payee == owner),
            "pending": sum(amount for payee, amount in self.pending if payee == owner),
            "nextsequence": state.sequence.get(owner, 0),
            "lastnonce": state.last_nonce.get(owner),
            "queued": None if entry is None else {"sequence": entry[0], "txid": entry[1]},
        }

    def check(self, tx, *, litecoin_changed=False):
        owner, sequence, _, payload = decode_envelope(tx, self.identity.registration)
        self.candidate.with_matured_rewards(self.committed.height + 1).execute(tx)
        request = None
        if payload.startswith(wire.message(7, self.identity.registration)):
            if litecoin_changed:
                raise ValueError("height-bound request needs resubmission")
            request = wire.hash256(b"LIP5/request" + self.identity.registration + payload[38:])
        elif payload.startswith(wire.message(8, self.identity.registration)):
            request = payload[38:]
            if self.candidate.reference >= self.candidate.reserved[request].deadline:
                raise ValueError("late cancellation")
        return owner, sequence, request

    def submit(self, scope, tips, tx, committed, litecoin_hash):
        # The last two arguments supply the local snapshot for a simple admission.
        if scope != self.identity.scope:
            return -8
        if (not self.active or (self.tips is not None and not self.ready)
                or committed.registration != self.identity.registration):
            return -28
        if tips != (litecoin_hash, committed.tip):
            return "stale"
        if self.tips != tips:
            self.refresh(committed, litecoin_hash)
        error = self.status(scope, tips)
        if error is not None:
            return error
        try:
            owner, sequence, request = self.check(tx)
        except (ValueError, StructError):
            return "invalid"
        if owner in self.queued:
            return "duplicate" if tx == self.queued[owner][2] else "conflict"
        txid = wire.hash256(b"LIP7/regtest/tx" + tx)
        self.queued[owner] = sequence, txid, tx
        return "queued", txid, request


def admission(contest, lifecycle):
    """Test the next block's registration-wide capacity before the pool chooses its vote."""
    if lifecycle not in ("active", "retiring") or contest.winner is not None:
        return "blocked"
    outcomes = set()
    for vote in (ABSTAIN, OPPOSE, *contest.scores):
        trial = deepcopy(contest)
        trial.connect(votes=(vote,))
        outcomes.add(trial.winner is None and len(trial.scores) < 8)
    if len(outcomes) == 2:
        return "conditional"
    return "open" if True in outcomes else "blocked"


def valid_page_size(limit):
    # JSON booleans are distinct from integers even though bool subclasses int.
    return isinstance(limit, int) and not isinstance(limit, bool) and 1 <= limit <= 64


def offers(state, contest, *, lifecycle="active", projected=None, after=None, limit=64):
    """One page on an eligible branch. Represent each item by its request ID."""
    if not valid_page_size(limit):
        raise ValueError("invalid page size")
    gate = admission(contest, lifecycle)
    items = []
    if gate != "blocked":
        next_height = contest.height + 1
        # A closed reservation disappears and a covered one changes state.
        # Only unchanged committed reservations can survive the projection.
        remaining = state.reserved if projected is None else projected.reserved
        items = sorted(q for q, r in state.reserved.items()
                       if (after is None or q > after) and not r.cancelled and not r.covered
                       and remaining.get(q) == r
                       and r.deadline - 8_064 < next_height <= r.deadline)[:limit]
    return {"admission": gate, "items": items}


class SidechainInterfaces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        lifecycle = data["lifecycle"]
        cls.identity = Identity(wire.NETWORK, *(bytes.fromhex(lifecycle[k])
                                                for k in ("registration_id", "genesis", "rules")))
        cls.litecoin = bytes.fromhex(data["context"]["reference_block"])
        cls.owner = bytes.fromhex(data["deposit"]["recipient"])
        cls.miner = wire.program(wire.test_key(2))
        cls.request = bytes.fromhex(data["withdrawal"]["request_tx"])
        cls.q = bytes.fromhex(data["withdrawal"]["request_id"])
        cls.cancel = bytes.fromhex(data["withdrawal"]["cancel_tx"])
        cls.blocks = {k: bytes.fromhex(data["mining"][k + "_block"])[:HEADER.size]
                      for k in ("native", "cancel", "release")}
        cls.funded = Accounts(cls.identity.registration, cls.identity.genesis, data["deposit"]["credit_height"],
                              cls.owner, 100 * wire.COIN)
        # Same slot, same profile and genesis, different proposal block.
        successor = wire.hash256(b"LIP5/reg" + wire.NETWORK + b"\x07" + b"\xee" * 32 + wire.u32(1))
        cls.successor = replace(cls.identity, registration=successor)

    def test_peer_handshake(self):
        node = Instance(self.identity)
        hello = self.identity.hello()
        self.assertEqual(len(hello), 134)
        self.assertTrue(node.add_peer("same chain", hello))
        for field in ("network", "registration", "genesis", "rules"):
            other = replace(self.identity, **{field: b"\x77" * 32})
            self.assertFalse(node.add_peer(field, other.hello()))
        for wrong in (self.successor.hello(), hello[:-1], hello + b"\x00",
                      b"LIP5" + hello[4:], b"LIP7\x02" + hello[5:]):
            self.assertFalse(node.add_peer("wrong chain", wrong))
        self.assertEqual(node.peers, {"same chain"})

    def test_network_and_registration_directories(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            old = self.identity.open_state(root)
            (old / "tip").write_bytes(self.funded.tip)
            # Vary one key at a time to demonstrate that both participate.
            other = replace(self.identity, network=b"\x99" * 32).open_state(root)
            new = self.successor.open_state(root)
            self.assertEqual(len({old, other, new}), 3)
            for path in (new, other):
                self.assertFalse((path / "tip").exists())
            with self.assertRaisesRegex(ValueError, "profile mismatch"):
                replace(self.identity, rules=b"\x77" * 32).open_state(root)
            (other / "identity").unlink()
            with self.assertRaisesRegex(ValueError, "profile mismatch"):
                replace(self.identity, network=b"\x99" * 32).open_state(root)
            with self.assertRaises(ValueError):
                replace(self.identity, registration=b"../7")
            # Roll back slot reuse. Reopen the verified original history only.
            (new / "tip").write_bytes(b"\x22" * 32)
            restored = self.identity.open_state(root)
            self.assertEqual((restored / "tip").read_bytes(), self.funded.tip)

    def child(self, parent, txs=(), *, reference=None, admitted=()):
        # Account transitions only. These synthetic children have zero transaction fees.
        height = parent.height + 1
        ref = parent.reference if reference is None else reference
        header = HEADER.pack(1, 0, parent.registration, height, parent.tip, ref,
                             self.litecoin, height * 60, LIMIT.to_bytes(32, "little"),
                             wire.hash256(b"LIP7/tx" + transaction_body(txs)), self.miner, 0, 0)
        return parent.connect(header, txs, admitted)

    def transfer(self, key, sequence, payee, amount):
        payload = b"\x00" + payee + amount.to_bytes(8, "little")
        return wire.signed(wire.test_key(key), self.identity.registration, sequence, 0, payload)

    def test_info_distinguishes_genesis_from_no_selection(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        self.assertEqual(node.getlip007info(self.successor.scope), -8)
        starting = node.getlip007info(scope)
        self.assertTrue(starting["syncing"])
        self.assertFalse(starting["eligible"])
        self.assertIsNone(starting["state"])
        self.assertIsNone(starting["reference"])
        self.assertIsNone(starting["litecoinlag"])
        self.assertIsNone(starting["heights"]["sidechain"])
        self.assertIsNone(starting["tips"]["litecoin"])
        self.assertIsNone(starting["heights"]["litecoin"])
        self.assertIsNone(starting["tips"]["sidechain"])

        node.refresh(None, self.litecoin, litecoin_height=8_089, syncing=True)
        waiting = node.getlip007info(scope)
        self.assertEqual(waiting["tips"], {"litecoin": self.litecoin, "sidechain": None})
        self.assertEqual(waiting["heights"], {"litecoin": 8_089, "sidechain": None})
        self.assertIsNone(waiting["reference"])
        self.assertIsNone(waiting["litecoinlag"])
        self.assertFalse(waiting["eligible"])

        genesis = Accounts(self.identity.registration, self.identity.genesis, 8_065, self.owner, 0)
        activation = wire.hash256(b"deciding block")
        node.refresh(genesis, self.litecoin, litecoin_height=8_089, reference_hash=activation)
        self.assertFalse(node.getlip007info(scope)["eligible"])
        self.assertEqual(node.getlip007account(scope, (self.litecoin, genesis.tip), self.owner), -28)

        # The deposit matures in the projection, while genesis itself remains empty.
        node.refresh(genesis, self.litecoin, candidate=self.funded, reference_hash=activation)
        selected = node.getlip007info(scope)
        self.assertEqual(selected["tips"]["sidechain"], self.identity.genesis)
        self.assertEqual(selected["heights"]["sidechain"], 0)
        self.assertEqual(selected["reference"], {"height": 8_065, "hash": activation})
        self.assertEqual(selected["litecoinlag"], 24)
        self.assertTrue(selected["eligible"])
        self.assertFalse(selected["syncing"])
        self.assertEqual(node.getlip007account(scope, node.tips, self.owner)["spendable"], 0)

    def test_info_hides_displaced_tip_until_reconciled(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        first = self.funded.connect(self.blocks["native"], [self.request])
        node.refresh(first, self.litecoin)
        prior = node.tips
        self.assertEqual(node.getlip007info(scope)["heights"]["sidechain"], 1)
        self.assertEqual(node.getlip007info(scope)["litecoinlag"], 0)
        # A live authorization for a different request has no matching reservation.
        missing = View(height=8_089, request_height=8_089, reserved=0)
        approved = missing.advance(60_690)
        displaced = wire.hash256(b"unmatched authorization")
        for syncing in (False, True):
            node.refresh(first, displaced, litecoin_height=approved.height,
                         eligible=approved.eligible, syncing=syncing)
            info = node.getlip007info(scope)
            self.assertFalse(info["eligible"])
            self.assertEqual(info["syncing"], syncing)
            self.assertEqual(info["tips"], {"litecoin": displaced, "sidechain": None})
            self.assertEqual(info["heights"], {"litecoin": 60_690, "sidechain": None})
            self.assertEqual(info["state"], "active")
            self.assertIsNone(info["reference"])
            self.assertIsNone(info["litecoinlag"])
            self.assertEqual(node.getlip007account(scope, prior, self.owner), -28)
            self.assertEqual(node.listlip007requests(scope, prior, Contest(60_690)), -28)
            self.assertEqual(node.status(scope, node.tips), -28)
        replacement = wire.hash256(b"replacement at 8090")
        candidate = deepcopy(first)
        candidate.reference = 8_090
        node.refresh(first, replacement, candidate=candidate, reference_hash=self.litecoin,
                     eligible=missing.advance(8_090, proposed=False).eligible)
        restored = node.getlip007info(scope)
        self.assertEqual(restored["reference"], {"height": 8_089, "hash": self.litecoin})
        self.assertEqual(restored["tips"], {"litecoin": replacement, "sidechain": first.tip})
        self.assertEqual(restored["heights"], {"litecoin": 8_090, "sidechain": 1})
        self.assertEqual(restored["litecoinlag"], 1)
        self.assertTrue(restored["eligible"])
        self.assertFalse(restored["syncing"])
        self.assertEqual(node.listlip007requests(scope, prior, Contest(8_090)), "stale")
        self.assertEqual(node.listlip007requests(scope, node.tips, Contest(8_090)),
                         {"admission": "open", "items": [self.q]})
        self.assertEqual(node.getlip007account(scope, prior, self.owner), "stale")
        self.assertEqual(node.getlip007account(scope, node.tips, self.owner)["nextsequence"], 1)
        node.suspend()
        self.assertIsNone(node.getlip007info(scope)["tips"]["sidechain"])

    def test_account_scope_and_recovery(self):
        node = Instance(self.identity)
        scope, tips = self.identity.scope, (self.litecoin, self.funded.tip)
        self.assertEqual(node.getlip007account(scope, tips, self.owner), -28)
        node.refresh(self.funded, self.litecoin)
        self.assertEqual(node.getlip007account(self.successor.scope, tips, self.owner), -8)
        for owner in (wire.ZERO, self.owner[:-1]):
            self.assertEqual(node.getlip007account(scope, tips, owner), -8)
        for stale in [(wire.ZERO, tips[1]), (tips[0], wire.ZERO)]:
            self.assertEqual(node.getlip007account(scope, stale, self.owner), "stale")
        self.assertEqual(node.getlip007account(scope, tips, self.miner), {
            "scope": scope, "tips": tips, "owner": self.miner,
            "spendable": 0, "reserved": 0, "immature": 0, "pending": 0,
            "nextsequence": 0, "lastnonce": None, "queued": None,
        })
        for unavailable in ({"eligible": False}, {"syncing": True}):
            node.refresh(self.funded, self.litecoin, **unavailable)
            self.assertEqual(node.getlip007account(scope, tips, self.owner), -28)
            self.assertEqual(node.submit(scope, tips, self.request, self.funded, self.litecoin), -28)
        node.refresh(self.funded, self.litecoin)
        self.assertEqual(node.getlip007account(scope, tips, self.owner)["spendable"], 100 * wire.COIN)
        node.suspend()
        self.assertEqual(node.getlip007account(scope, tips, self.owner), -28)

    def test_eligibility_loss_requires_explicit_resubmission(self):
        node = Instance(self.identity)
        scope, tips = self.identity.scope, (self.litecoin, self.funded.tip)
        queued = node.submit(scope, tips, self.request, self.funded, self.litecoin)
        self.assertEqual(queued[0], "queued")
        self.assertEqual(node.lookup(self.q, None, None), "queued")

        node.refresh(self.funded, wire.hash256(b"unmatched authorization"), eligible=False)
        self.assertEqual(node.getlip007account(scope, tips, self.owner), -28)
        node.refresh(self.funded, self.litecoin)
        self.assertEqual(node.tips, tips)
        self.assertIsNone(node.getlip007account(scope, tips, self.owner)["queued"])
        self.assertEqual(node.lookup(self.q, None, None), "unknown")
        self.assertEqual(node.submit(scope, tips, self.request, self.funded, self.litecoin), queued)

    def test_missing_projection_withholds_selection_and_clears_queue(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        old = self.litecoin, self.funded.tip
        replacement = wire.hash256(b"new Litecoin tip")
        self.assertEqual(node.submit(scope, old, self.request, self.funded, self.litecoin)[0], "queued")
        node.refresh(self.funded, replacement, litecoin_height=8_090, reference_hash=self.litecoin)
        info = node.getlip007info(scope)
        self.assertFalse(info["eligible"])
        self.assertEqual(info["tips"], {"litecoin": replacement, "sidechain": None})
        self.assertEqual(info["heights"], {"litecoin": 8_090, "sidechain": None})
        self.assertIsNone(info["reference"])
        self.assertIsNone(info["litecoinlag"])
        self.assertEqual(node.lookup(self.q, None, None), "unknown")
        tips = replacement, self.funded.tip
        self.assertEqual(node.getlip007account(scope, old, self.owner), -28)
        self.assertEqual(node.getlip007account(scope, tips, self.owner), -28)
        self.assertEqual(node.listlip007requests(scope, tips, Contest(8_090)), -28)
        self.assertEqual(node.submit(scope, tips, self.request, self.funded, replacement), -28)
        transfer = self.transfer(1, 0, self.miner, 1)
        self.assertEqual(node.submit(scope, tips, transfer, self.funded, replacement), -28)

    def test_complete_projection_publishes_lag_and_committed_balances(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        replacement = wire.hash256(b"new Litecoin tip")
        tips = replacement, self.funded.tip
        candidate = deepcopy(self.funded)
        candidate.reference = 8_090
        node.refresh(self.funded, replacement, candidate=candidate, reference_hash=self.litecoin)
        info = node.getlip007info(scope)
        self.assertTrue(info["eligible"])
        self.assertEqual(info["litecoinlag"], 1)
        self.assertEqual(node.getlip007account(scope, tips, self.owner)["spendable"], 100 * wire.COIN)
        self.assertEqual(node.listlip007requests(scope, tips, Contest(8_090)), {"admission": "open", "items": []})
        self.assertEqual(node.submit(scope, tips, self.request, self.funded, replacement), "invalid")
        transfer = self.transfer(1, 0, self.miner, 1)
        self.assertEqual(node.submit(scope, tips, transfer, self.funded, replacement)[0], "queued")

        # Losing and rebuilding the projection at the same tip must not revive the transfer.
        node.refresh(self.funded, replacement, litecoin_height=8_090, reference_hash=self.litecoin)
        self.assertFalse(node.queued)
        self.assertEqual(node.getlip007account(scope, tips, self.owner), -28)
        node.refresh(self.funded, replacement, candidate=candidate, reference_hash=self.litecoin)
        self.assertEqual(node.getlip007info(scope)["litecoinlag"], 1)
        self.assertIsNone(node.getlip007account(scope, tips, self.owner)["queued"])

    def test_skipped_litecoin_tip_evicts_only_height_bound_requests(self):
        scope = self.identity.scope
        first = self.funded.connect(self.blocks["native"], [self.request])
        transfer = self.transfer(1, 0, self.miner, 1)
        for action, state, tx in (("request", self.funded, self.request),
                                  ("transfer", self.funded, transfer),
                                  ("cancellation", first, self.cancel)):
            with self.subTest(action=action):
                node = Instance(self.identity)
                args = scope, (self.litecoin, state.tip), tx, state, self.litecoin
                self.assertEqual(node.submit(*args)[0], "queued")
                node.refresh(state, self.litecoin)
                self.assertEqual(node.submit(*args), "duplicate")
                # A one-block advance and rollback can restore the same tips.
                node.refresh(state, self.litecoin, skipped_tip=True)
                if action == "request":
                    self.assertEqual(node.lookup(self.q, None, None), "unknown")
                    self.assertEqual(node.submit(*args)[0], "queued")
                else:
                    self.assertEqual(node.submit(*args), "duplicate")

    def test_fee_variants_and_litecoin_tip_refresh(self):
        node = Instance(self.identity)
        scope, tips = self.identity.scope, (self.litecoin, self.funded.tip)
        _, sequence, fee, payload = decode_envelope(self.request, self.identity.registration)
        variant = wire.signed(wire.test_key(1), self.identity.registration, sequence, fee + 1, payload)
        # Same signed request terms and Q, but a different transaction fee and txid.
        queued = node.submit(scope, tips, self.request, self.funded, self.litecoin)
        self.assertEqual(queued[0], "queued")
        self.assertNotEqual(queued[1], wire.hash256(b"LIP7/regtest/tx" + variant))
        self.assertEqual(node.submit(scope, tips, variant, self.funded, self.litecoin), "conflict")
        gap = self.transfer(1, 1, self.miner, 1)
        self.assertEqual(node.submit(scope, tips, gap, self.funded, self.litecoin), "invalid")
        self.assertEqual(node.submit(scope, tips, self.cancel, self.funded, self.litecoin), "invalid")
        replacement = b"\x33" * 32
        node.refresh(self.funded, replacement)
        self.assertEqual(node.getlip007account(scope, tips, self.owner), "stale")
        account = node.getlip007account(scope, node.tips, self.owner)
        # A same-height replacement went through an earlier Litecoin height.
        self.assertIsNone(account["queued"])
        self.assertEqual(node.submit(scope, node.tips, self.request, self.funded, replacement), queued)
        self.assertEqual((account["nextsequence"], account["lastnonce"]), (0, None))
        self.assertEqual((account["spendable"], account["reserved"]), (100 * wire.COIN, 0))
        # Advancing the intended reference invalidates the height-bound signature.
        candidate = deepcopy(self.funded)
        candidate.reference += 1
        node.refresh(self.funded, b"\x34" * 32, candidate=candidate, reference_hash=self.litecoin)
        self.assertIsNone(node.getlip007account(scope, node.tips, self.owner)["queued"])
        self.assertEqual(node.submit(scope, node.tips, variant, self.funded, node.tips[0]), "invalid")
        node.refresh(self.funded, self.litecoin)
        self.assertEqual(node.submit(scope, tips, variant, self.funded, self.litecoin)[2], self.q)
        self.assertEqual(node.submit(scope, tips, self.request, self.funded, self.litecoin), "conflict")

    def test_owner_queues_transfer_and_rollback(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        funded = self.child(self.funded, [self.transfer(1, 0, self.miner, 5_000)])
        tips = self.litecoin, funded.tip
        pay = self.transfer(1, 1, self.miner, 12)
        other = self.transfer(2, 0, self.owner, 5_000)
        for tx in (pay, other):
            self.assertEqual(node.submit(scope, tips, tx, funded, self.litecoin)[0], "queued")
        for owner, seq in [(self.owner, 1), (self.miner, 0)]:
            row = node.getlip007account(scope, tips, owner)
            self.assertEqual((row["nextsequence"], row["queued"]["sequence"]), (seq, seq))
            self.assertIsNone(row["lastnonce"])
        # A different transaction mined at the first owner's sequence removes only its rival.
        confirmed = self.child(funded, [self.transfer(1, 1, self.miner, 11)])
        node.refresh(confirmed, self.litecoin)
        self.assertEqual(node.getlip007account(scope, tips, self.owner), "stale")
        self.assertIsNone(node.getlip007account(scope, node.tips, self.owner)["queued"])
        self.assertEqual(node.submit(scope, node.tips, other, confirmed, self.litecoin), "duplicate")
        node.refresh(self.funded, self.litecoin)
        self.assertFalse(node.queued)  # The second owner's funding disappeared.
        owner = node.getlip007account(scope, node.tips, self.owner)
        self.assertEqual((owner["nextsequence"], owner["spendable"]), (0, 100 * wire.COIN))

    def test_account_request_cancellation_and_release(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        first = self.funded.connect(self.blocks["native"], [self.request])
        cancelled = first.connect(self.blocks["cancel"], [self.cancel])
        released = cancelled.connect(self.blocks["release"])
        for state, sequence, reserved in [(first, 1, 1_001_000_000), (cancelled, 2, 1_001_000_000),
                                          (released, 2, 0), (first, 1, 1_001_000_000)]:
            reference = HEADER.unpack(self.blocks["release"])[6] if state is released else self.litecoin
            node.refresh(state, reference)
            row = node.getlip007account(scope, node.tips, self.owner)
            self.assertEqual((row["nextsequence"], row["lastnonce"]), (sequence, 0))
            self.assertEqual((row["reserved"], row["spendable"]), (reserved, 100 * wire.COIN - reserved - 1_000))
            self.assertIsNone(row["queued"])
            if state is first:
                self.assertEqual(node.submit(scope, node.tips, self.cancel, first, reference)[0], "queued")

    def test_queue_matures_rewards_at_the_next_block_height(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        early = self.funded.connect(self.blocks["native"], [self.request])
        while early.height < 99:
            early = self.child(early)
        spend = self.transfer(2, 0, self.owner, 1_000)
        self.assertEqual(node.submit(scope, (self.litecoin, early.tip), spend, early, self.litecoin), "invalid")
        with self.assertRaisesRegex(ValueError, "insufficient"):
            self.child(early, [spend])

        # Reward from block 1 can fund block 101 even if Litecoin has not advanced.
        parent = self.child(early)
        args = scope, (self.litecoin, parent.tip), spend, parent, self.litecoin
        self.assertEqual(node.submit(*args), ("queued", wire.hash256(b"LIP7/regtest/tx" + spend), None))
        node.refresh(parent, self.litecoin)
        self.assertEqual(node.submit(*args), "duplicate")
        account = node.getlip007account(scope, node.tips, self.miner)
        self.assertEqual((account["spendable"], account["immature"], account["nextsequence"]), (0, 1_000, 0))
        confirmed = self.child(parent, [spend])
        self.assertEqual(confirmed.sequence[self.miner], 1)
        self.assertEqual(confirmed.available[self.miner], 0)
        node.refresh(early, self.litecoin)
        self.assertFalse(node.queued)

    def test_account_maturity_reads_only_committed_balances(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        first = self.funded.connect(self.blocks["native"], [self.request])
        parent = first
        while parent.height < 100:
            parent = self.child(parent)
        # At height 100, a block 1 reward can fund block 101. A second deposit
        # to the miner also matures in the candidate but is still pending here.
        reward_only = deepcopy(parent)
        reward_only.immature.clear()
        reward_only.credit(self.miner, 1_000)
        candidate = deepcopy(reward_only)
        candidate.credit(self.miner, 200)
        candidate.reference += 23  # The 200 arrived at the committed reference.
        pending = [(self.miner, 200), (self.owner, 70)]
        node.refresh(parent, b"\x44" * 32, pending=pending, candidate=candidate, reference_hash=self.litecoin)
        # This explicit projection already includes the reward. Credit it only once.
        excess = self.transfer(2, 0, self.owner, 1_201)
        self.assertEqual(node.submit(scope, node.tips, excess, parent, node.tips[0]), "invalid")
        spend = self.transfer(2, 0, self.owner, 1_200)
        self.assertEqual(node.submit(scope, node.tips, spend, parent, node.tips[0])[0], "queued")
        row = node.getlip007account(scope, node.tips, self.miner)
        self.assertEqual((row["spendable"], row["pending"], row["immature"]), (0, 200, 1_000))
        # Undo the Litecoin projection, then commit only the reward maturity.
        node.refresh(parent, self.litecoin, pending=pending, candidate=reward_only)
        self.assertFalse(node.queued)
        node.refresh(self.child(parent), self.litecoin, pending=pending)
        row = node.getlip007account(scope, node.tips, self.miner)
        self.assertEqual((row["spendable"], row["pending"], row["immature"]), (1_000, 200, 0))
        node.refresh(parent, self.litecoin, pending=pending, candidate=reward_only)
        row = node.getlip007account(scope, node.tips, self.miner)
        self.assertEqual((row["spendable"], row["pending"], row["immature"]), (0, 200, 1_000))

    def test_queue_does_not_change_committed_state_or_cross_instances(self):
        node = Instance(self.identity)
        tips = (self.litecoin, self.funded.tip)

        def submit(scope, pair):
            return node.submit(scope, pair, self.request, self.funded, self.litecoin)

        self.assertEqual(submit(self.successor.scope, tips), -8)
        for stale in [(bytes(32), tips[1]), (tips[0], bytes(32))]:
            self.assertEqual(submit(self.identity.scope, stale), "stale")
        self.assertEqual(node.queued, {})
        txid = wire.hash256(b"LIP7/regtest/tx" + self.request)
        self.assertEqual(submit(self.identity.scope, tips), ("queued", txid, self.q))
        self.assertEqual(submit(self.identity.scope, tips), "duplicate")
        self.assertFalse(self.funded.reserved)
        self.assertFalse(self.funded.sequence)
        successor = Instance(self.successor)
        self.assertEqual(successor.submit(self.successor.scope, tips, self.request,
                                          self.funded, self.litecoin), -28)
        self.assertFalse(successor.queued)
        node.add_peer("peer", self.identity.hello())
        node.suspend()
        self.assertEqual(submit(self.identity.scope, tips), -28)
        self.assertFalse(node.peers)
        self.assertFalse(node.queued)

    def test_queue_revalidation_and_deadline(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        tips = self.litecoin, self.funded.tip
        self.assertEqual(node.submit(scope, tips, self.request[:20], self.funded, self.litecoin), "invalid")
        self.assertEqual(node.submit(scope, tips, self.request, self.funded, self.litecoin)[0], "queued")
        first = self.funded.connect(self.blocks["native"], [self.request])
        tips = self.litecoin, first.tip
        self.assertEqual(node.submit(scope, tips, self.request, first, self.litecoin), "invalid")
        self.assertFalse(node.queued)
        self.assertEqual(node.submit(scope, tips, self.cancel, first, self.litecoin)[0], "queued")
        # Project the same sidechain tip through the last Litecoin admission height.
        view = deepcopy(first)
        view.reference = view.reserved[self.q].deadline
        changed = b"\xaa" * 32
        self.assertEqual(node.submit(scope, (changed, first.tip), self.cancel, view, changed), "invalid")
        self.assertFalse(node.queued)
        self.assertFalse(first.reserved[self.q].cancelled)

    def test_request_lookup_distinguishes_confirmed_and_projected_phases(self):
        node = Instance(self.identity)
        tips = self.litecoin, self.funded.tip
        self.assertEqual(node.lookup(self.q, None, None), "unknown")
        node.submit(self.identity.scope, tips, self.request, self.funded, self.litecoin)
        self.assertEqual(node.lookup(self.q, None, None), "queued")
        self.assertEqual(node.lookup(bytes(32), None, None), "unknown")
        first = self.funded.connect(self.blocks["native"], [self.request])
        reserved = first.reserved[self.q].amount
        reference = first.reference
        request = View(height=reference, request_height=reference, debit=reserved, reserved=reserved,
                       outstanding=100 * wire.COIN, escrow=100 * wire.COIN)
        pending = request.advance(reference + 1)
        approved = pending.advance(pending.approval_height)
        paid = approved.advance(approved.height + 1, payout=approved.height + 1)
        for projected, phase in [(pending, "pending"), (approved, "authorized"), (paid, "paid")]:
            self.assertEqual(node.lookup(self.q, request, projected),
                             {"committed": "unbundled", "projected": phase,
                              "reserved": reserved, "cancelled": False})
        self.assertEqual(node.lookup(self.q, paid, paid)["reserved"], 0)
        # On the cancellation branch the committed lock lasts until release.
        released = request.advance(reference + 8_064, proposed=False)
        self.assertEqual(node.lookup(self.q, request, released, cancelled=True),
                         {"committed": "unbundled", "projected": "released",
                          "reserved": reserved, "cancelled": True})

    def test_authorization_blocks_offers_including_payment_and_expiry(self):
        # Q1 is approved at 60,690. Unrelated Q2 and Q3 have later reservations.
        state = self.funded.connect(self.blocks["native"], [self.request])
        q2, q3 = wire.hash256(b"Q2"), wire.hash256(b"Q3")
        approved = View(height=8_089, request_height=8_089).advance(60_690)
        state.reference = approved.height
        state.reserved[q2] = Reservation(self.owner, 10_005, 68_754)

        def contest_at(view):
            contest = Contest(view.height)
            if view.phase == "authorized":
                contest.winner = "Q1 bundle"
            return contest

        self.assertEqual(offers(state, contest_at(approved)), {"admission": "blocked", "items": []})
        state.reference += 1
        state.reserved[q3] = Reservation(self.owner, 10_005, 68_755)
        paid = approved.advance(60_691, payout=60_691)
        self.assertEqual(offers(state, contest_at(paid)), {"admission": "open", "items": sorted([q2, q3])})
        for tip in (60_691, 68_753):
            live = contest_at(approved.advance(tip))
            self.assertEqual(offers(state, live), {"admission": "blocked", "items": []})
        reopened = contest_at(approved.advance(68_754))
        self.assertEqual(offers(state, reopened), {"admission": "open", "items": [q3]})
        self.assertEqual(offers(state, reopened, lifecycle="retiring")["items"], [q3])
        for lifecycle in ("proposed", "retired"):
            self.assertEqual(offers(state, reopened, lifecycle=lifecycle)["items"], [])

    def test_pending_capacity_depends_on_this_blocks_vote(self):
        parent = 120_000
        state = deepcopy(self.funded)
        state.reserved[self.q] = Reservation(self.owner, 10_005, parent + 8_064)
        contest = Contest(parent - 8)
        for i in range(8):
            contest.connect(proposals=(i,))
        self.assertEqual(offers(state, contest), {"admission": "blocked", "items": []})

        # Seed a valid last-vote boundary for the oldest of eight pending bundles.
        contest.deadlines[0] = parent + 1
        contest.scores[0] = THRESHOLD - 1
        self.assertEqual(offers(state, contest), {"admission": "conditional", "items": [self.q]})
        self.assertEqual((contest.height, len(contest.scores)), (parent, 8))
        for vote, admitted in [(0, False), (ABSTAIN, True), (OPPOSE, True)]:
            final = deepcopy(contest)
            final.connect(votes=(vote,), proposals=("new",))
            self.assertEqual("new" in final.scores, admitted)
            self.assertEqual(final.results[0], "expired" if admitted else "approved")

        # Opposition can free a slot through early rejection before the last vote.
        contest.deadlines[0] = parent + THRESHOLD
        contest.scores[0] = 1
        self.assertEqual(offers(state, contest)["admission"], "conditional")
        for vote in (ABSTAIN, OPPOSE):
            final = deepcopy(contest)
            final.connect(votes=(vote,), proposals=("new",))
            self.assertEqual("new" in final.scores, vote == OPPOSE)

    def test_offer_pagination(self):
        state = deepcopy(self.funded)
        ids = [i.to_bytes(32, "little") for i in range(240, 306)]
        for q in ids:
            state.reserved[q] = Reservation(b"\x11" * 32, 1_000, 16_153)
        contest = Contest(8_089)
        node = Instance(self.identity)
        node.refresh(state, self.litecoin)
        args = self.identity.scope, node.tips, contest
        first = node.listlip007requests(*args)["items"]
        second = node.listlip007requests(*args, after=first[-1])["items"]
        self.assertEqual((len(first), len(second)), (64, 2))
        self.assertEqual(first + second, sorted(ids))
        self.assertEqual(offers(state, Contest(8_088))["items"], [])

    def test_offer_rpc_checks_integer_limits(self):
        node = Instance(self.identity)
        node.refresh(self.funded.connect(self.blocks["native"], [self.request]), self.litecoin)
        args = self.identity.scope, node.tips, Contest(8_089)
        for limit in (1, 64):
            self.assertEqual(node.listlip007requests(*args, limit=limit)["items"], [self.q])
        for limit in (0, 65, 2**31, 0.5, 1.5, True, "1", None):
            with self.subTest(limit=limit):
                self.assertEqual(node.listlip007requests(*args, limit=limit), -8)

    def test_offer_rpc_checks_decoded_cursor(self):
        node = Instance(self.identity)
        first = self.funded.connect(self.blocks["native"], [self.request])
        node.refresh(first, self.litecoin)
        args = self.identity.scope, node.tips, Contest(8_089)
        for cursor in (None, bytes(32)):
            self.assertEqual(node.listlip007requests(*args, after=cursor)["items"], [self.q])
        self.assertEqual(node.listlip007requests(*args, after=self.q)["items"], [])
        for cursor in (b"", bytes(31), bytes(33), 12, self.q.hex()):
            with self.subTest(cursor=cursor):
                self.assertEqual(node.listlip007requests(*args, after=cursor), -22)
        # Tip and page-size checks take precedence, even with an invalid cursor.
        self.assertEqual(node.listlip007requests(*args, after=b"", limit=0), -8)
        node.refresh(self.funded, self.litecoin)
        self.assertEqual(node.listlip007requests(*args, after=b""), "stale")
        self.assertEqual(node.listlip007requests(self.identity.scope, node.tips, Contest(8_089), after=b""), -22)

    def test_offer_rpc_replays_coverage_closure_and_fork(self):
        node = Instance(self.identity)
        scope = self.identity.scope
        first = self.funded.connect(self.blocks["native"], [self.request])
        node.refresh(first, self.litecoin)
        unbundled = {"admission": "open", "items": [self.q]}
        self.assertEqual(node.listlip007requests(scope, node.tips, Contest(8_089)), unbundled)

        # Both branches keep the same sidechain tip. The committed reservation
        # is still unbundled while its projection is covered or already released.
        contest = Contest(8_089)
        contest.connect(proposals=("bundle",))
        projected = deepcopy(first)
        projected.reference = contest.height
        projected.reserved[self.q].covered = True
        node.refresh(first, wire.hash256(b"proposal"), candidate=projected, reference_hash=self.litecoin)
        covered_tips = node.tips
        self.assertEqual(node.listlip007requests(scope, covered_tips, contest),
                         {"admission": "open", "items": []})

        # A same-height replacement drops the proposal, restoring the offer.
        alternate = deepcopy(first)
        alternate.reference = 8_090
        node.refresh(first, wire.hash256(b"no proposal"), candidate=alternate, reference_hash=self.litecoin)
        self.assertEqual(node.listlip007requests(scope, covered_tips, Contest(8_090)), "stale")
        self.assertEqual(node.listlip007requests(scope, node.tips, Contest(8_090)), unbundled)
        self.assertFalse(first.reserved[self.q].covered)

    def test_offer_rpc_losing_rival_closes_before_deadline(self):
        # The first request will win at 60,690. Commit a fresh request just
        # before that vote, then compare two Litecoin forks after payment.
        node = Instance(self.identity)
        scope = self.identity.scope
        first = self.funded.connect(self.blocks["native"], [self.request])
        contest = Contest(8_089)
        contest.connect(proposals=("first",))
        contest.repeat(THRESHOLD - 2, ("first",))
        self.assertEqual(contest.height, 60_688)
        terms = (REQUEST.pack(self.owner, 1, contest.height, 34) + b"\x00\x20"
                 + self.miner + pack("<QQ", 10_000, 5))
        reg = self.identity.registration
        request = wire.signed(wire.test_key(1), reg, 1, 0, wire.message(7, reg + terms))
        q2 = wire.hash256(b"LIP5/request" + reg + terms)
        committed = self.child(first, (request,), reference=contest.height, admitted=(self.q,))
        reserved = sum(r.amount for r in committed.reserved.values())
        for rival in (True, False):
            fork = deepcopy(contest)
            fork.connect(votes=("first",), proposals=("rival",) if rival else ())
            fork.connect(votes=("first",))
            self.assertEqual(fork.winner, "first")
            paid = deepcopy(committed)
            paid.reference = fork.height + 1
            del paid.reserved[self.q]
            if fork.results.get("rival") == "lost":
                released = paid.reserved.pop(q2)
                paid.credit(released.owner, released.amount)
            self.assertLess(paid.reference, committed.reserved[q2].deadline)
            node.refresh(committed, wire.hash256(b"paid" + bytes([rival])), candidate=paid,
                         reference_hash=self.litecoin)
            self.assertEqual(node.listlip007requests(scope, node.tips, Contest(paid.reference)),
                             {"admission": "open", "items": [] if rival else [q2]})
            self.assertEqual(node.getlip007account(scope, node.tips, self.owner)["reserved"], reserved)

    def test_offer_selection_and_cancellation(self):
        node = Instance(self.identity)
        first = self.funded.connect(self.blocks["native"], [self.request])
        tips = self.litecoin, first.tip
        q = self.q
        self.assertEqual(node.submit(self.identity.scope, tips, self.request, first, self.litecoin), "invalid")
        self.assertEqual(node.submit(self.identity.scope, tips, self.cancel, first, self.litecoin)[2], q)
        # A queued cancellation alone cannot change the confirmed set.
        self.assertEqual(offers(first, Contest(8_089))["items"], [q])
        self.assertEqual(offers(first, Contest(16_152))["items"], [q])
        self.assertEqual(offers(first, Contest(16_153))["items"], [])
        self.assertEqual(offers(first, Contest(8_089), after=q)["items"], [])
        with self.assertRaises(ValueError):
            offers(first, Contest(8_089), limit=65)
        cancelled = first.connect(self.blocks["cancel"], [self.cancel])
        self.assertEqual(offers(cancelled, Contest(8_089))["items"], [])
        self.assertEqual(cancelled.reserved[q].amount, first.reserved[q].amount)


if __name__ == "__main__":
    unittest.main()
