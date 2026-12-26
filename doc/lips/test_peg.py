# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""LIP005 reference scenarios for treasury and peg state. No node or database is run."""

from copy import deepcopy
from dataclasses import dataclass, replace
import json
from pathlib import Path
from typing import Optional
import unittest

from test_mining import HEADER, LIMIT, ZERO, hash256, solve_example, split_block, verify_native, work
from test_voting import Lifecycle, continuous_approval


@dataclass(frozen=True)
class Operation:
    txid: str
    previous: Optional[str]
    delta: int  # Positive deposit or negative authorized payout including Litecoin fee.
    confirmed_funding: bool = True


@dataclass(frozen=True)
class Treasury:
    outpoint: Optional[str] = None
    amount: int = 0
    retiring: bool = False
    authorized: int = 0

    def apply(self, tx):
        if tx.previous != self.outpoint or not tx.delta:
            raise ValueError("wrong treasury transition")
        if tx.delta > 0 and self.retiring:
            raise ValueError("deposits closed")
        if tx.delta < 0 and -tx.delta != self.authorized:
            raise ValueError("unauthorized payout")
        balance = self.amount + tx.delta
        if balance < 0:
            raise ValueError("overdrawn")
        return Treasury(tx.txid if balance else None, balance, self.retiring,
                        self.authorized if tx.delta > 0 else 0)

    def select(self, candidates):
        """First valid operation for this registration against the confirmed tip."""
        for tx in candidates:
            if not tx.confirmed_funding:
                continue
            try:
                self.apply(tx)
            except ValueError:
                continue
            return tx
        return None


def apply_peg_transactions(parent, operations):
    """Apply ordered treasury operations to a disposable block view."""
    result = parent.copy()
    deposits = {}
    for registration, tx in operations:
        if tx.delta > 0:
            deposits[registration] = deposits.get(registration, 0) + 1
            if deposits[registration] > 64:
                raise ValueError("too many deposits")
        result[registration] = result[registration].apply(tx)
    return result


class TreasuryTests(unittest.TestCase):
    def test_deposit_limit_per_registration_and_block(self):
        parent = {"A": Treasury("seed", 2, authorized=1), "B": Treasury()}
        # An authorized payout consumes no deposit allowance.
        operations = [("A", Operation("paid", "seed", -1))]
        previous = {"A": "paid", "B": None}
        for number in range(1, 65):
            for registration in parent:
                txid = f"{registration}{number}"
                operations.append((registration, Operation(txid, previous[registration], 1)))
                previous[registration] = txid

        next_deposit = ("A", Operation("A65", "A64", 1))
        with self.assertRaisesRegex(ValueError, "too many deposits"):
            apply_peg_transactions(parent, operations + [next_deposit])
        self.assertEqual(parent, {"A": Treasury("seed", 2, authorized=1), "B": Treasury()})
        accepted = apply_peg_transactions(parent, operations)
        self.assertEqual(accepted, {"A": Treasury("A64", 65), "B": Treasury("B64", 64)})
        following = apply_peg_transactions(accepted, [next_deposit])
        self.assertEqual(following["A"], Treasury("A65", 66))

    def test_first_deposits_and_rebuild(self):
        empty = Treasury()
        first = Operation("a", None, 100)
        other = Operation("b", None, 200)
        self.assertEqual(empty.select([replace(first, confirmed_funding=False), other]), other)
        self.assertEqual(empty.select([first, other]), first)
        confirmed = empty.apply(other)
        self.assertIsNone(confirmed.select([first]))
        rebuilt = Operation("signed-again", "b", 100)
        self.assertEqual(confirmed.apply(rebuilt).amount, 300)

    def test_funded_conflicts_policy_and_ordered_block(self):
        tip = Treasury("a", 100, authorized=10)
        topup, rival = Operation("b", "a", 15), Operation("c", "a", 40)
        child = Operation("d", "b", 5)
        self.assertEqual(tip.select([topup, rival]), topup)
        self.assertIsNone(tip.select([child]))
        self.assertEqual(tip.apply(topup).apply(child).amount, 120)
        self.assertIsNone(replace(tip, retiring=True).select([topup]))
        payout = Operation("p", "a", -10)
        self.assertIsNone(replace(tip, authorized=0).select([payout]))
        # A pool explicitly includes the payout first. Both competing deposits go stale.
        paid = tip.apply(payout)
        self.assertIsNone(paid.select([topup, rival]))
        self.assertEqual(paid.amount, 90)

    def test_retirement_drains_last_reward(self):
        # The first withdrawal pays a sidechain fee, leaving the miner's locked balance.
        reward, first = 100_000, 9_900_000
        retiring = Treasury("a", first + reward, retiring=True, authorized=first)
        last = retiring.apply(Operation("b", "a", -first))
        self.assertEqual(last.amount, reward)
        # At maturity the miner can pay a Litecoin fee and zero further sidechain fees.
        litecoin_fee = 10_000
        for side_fee in (1, 0):
            net = reward - litecoin_fee - side_fee
            debit = net + litecoin_fee
            authorized = replace(last, authorized=debit)
            result = authorized.apply(Operation("c", "b", -debit))
            self.assertEqual(result.amount, side_fee)
            self.assertEqual(result.outpoint is None, side_fee == 0)
            self.assertEqual(result.authorized, 0)


# Heights here are offsets after activation. Propose at R + 1, then support continuously.
R = 100
APPROVAL = continuous_approval(R + 1)
DEADLINE = APPROVAL + 8_064
DEBIT = 1_001


@dataclass(frozen=True)
class View:
    """Branch state at one processed Litecoin reference, in integer litoshis."""
    height: int = R
    escrow: int = 10_000
    outstanding: int = 10_000
    pending_credit: int = 0
    reserved: int = DEBIT
    phase: str = "unbundled"
    unmatched_payment: bool = False
    request_height: int = R
    approval_height: int = APPROVAL
    debit: int = DEBIT

    @property
    def eligible(self):
        if self.phase == "authorized" and self.reserved != self.debit:
            return False
        return not self.unmatched_payment and self.escrow == self.outstanding + self.pending_credit

    def advance(self, tip, *, proposed=True, payout=None, deposit_height=None, proposal_height=None):
        """Replay onto a copy. Reorg tests restart at the last common state."""
        if tip < self.height:
            raise ValueError("restore common ancestor first")
        state = self
        if proposal_height is None:
            proposal_height = self.request_height + 1
        for h in range(self.height + 1, tip + 1):
            if deposit_height is not None and h == deposit_height + 23:
                state = replace(state, outstanding=state.outstanding + state.pending_credit,
                                pending_credit=0)
            if (proposed and state.phase == "unbundled" and h == proposal_height
                    and self.request_height < h <= self.request_height + 8_064):
                state = replace(state, phase="pending", approval_height=continuous_approval(h))
            if state.phase == "unbundled" and h == self.request_height + 8_064:
                state = replace(state, reserved=0, phase="released")
            if state.phase == "pending" and h == state.approval_height:
                state = replace(state, phase="authorized")
            if h == payout:
                if state.phase != "authorized" or not state.approval_height < h <= state.approval_height + 8_064:
                    raise ValueError("outside settlement window")
                matched = state.reserved == self.debit
                state = replace(state, phase="paid", escrow=state.escrow - self.debit,
                                outstanding=state.outstanding - (self.debit if matched else 0),
                                reserved=0, unmatched_payment=not matched)
            if state.phase == "authorized" and h == state.approval_height + 8_064:
                state = replace(state, phase="released", reserved=0)
        return replace(state, height=tip)


class ProjectionTests(unittest.TestCase):
    def test_litecoin_first_sync_keeps_historical_work(self):
        # A prechecked request for DEBIT uses a deposit that matures at R.
        payment = APPROVAL + 1
        deposit = R - 23

        def connect(parent, reference, signed_height=None):
            committed, chainwork = parent
            child = committed.advance(reference, deposit_height=deposit, payout=payment)
            if signed_height is not None:
                if signed_height != reference or child.reserved or child.outstanding < DEBIT:
                    raise ValueError("request at wrong height or without spendable funds")
                child = replace(child, reserved=DEBIT, request_height=signed_height)
            return child, chainwork + work(LIMIT)

        def select(candidate, tip):
            committed, _ = candidate
            projection = committed.advance(tip, deposit_height=deposit, payout=payment)
            return candidate if projection.eligible else None

        # Compare a jump during initial sync to incremental Litecoin processing.
        live = View()
        for tip in (APPROVAL, payment):
            with self.subTest(tip=tip):
                for h in range(live.height + 1, tip + 1):
                    live = live.advance(h, payout=payment)
                start = View(height=deposit, pending_credit=10_000, outstanding=0, reserved=0)
                parent = connect((start, 0), R - 1)
                self.assertTrue(parent[0].eligible)
                self.assertIsNone(select(parent, tip))
                self.assertEqual(parent[0].pending_credit, 10_000)
                with self.assertRaises(ValueError):
                    connect(parent, R - 1, signed_height=R - 1)

                # Validate descendants using the parent's committed state, even
                # when its projection has no request matching the later payment.
                child = connect(parent, R, signed_height=R)
                self.assertEqual(select(child, tip), (View(), 2 * work(LIMIT)))
                # A parent which already credited the deposit can also have an
                # eligible child at the same reference. Later insertion is invalid.
                empty = connect((start, 0), R)
                self.assertIsNone(select(empty, tip))
                repeated = connect(empty, R, signed_height=R)
                self.assertEqual(select(repeated, tip), child)
                with self.assertRaises(ValueError):
                    connect(empty, R + 1, signed_height=R)
                final = connect(child, tip)
                self.assertEqual(select(final, tip), (live, 3 * work(LIMIT)))
                self.assertEqual(final[0].reserved, DEBIT if tip == APPROVAL else 0)
                self.assertEqual(final[0].outstanding, 10_000 if tip == APPROVAL else 10_000 - DEBIT)
                self.assertEqual(connect(final, tip)[0], live)

    def test_continuous_support_boundary(self):
        self.assertEqual(APPROVAL, R + 1 + 52_600)
        before = View().advance(APPROVAL - 1)
        self.assertEqual(before.phase, "pending")
        self.assertEqual(before.advance(APPROVAL).phase, "authorized")

    def test_skipped_reference_reorg_restores_committed_parent(self):
        # The deposit at 82 matures at 105. Only the child processed that height.
        parent = View(height=100, outstanding=0, pending_credit=10_000, reserved=0, phase="none")
        child = parent.advance(110, deposit_height=82, proposed=False)
        self.assertEqual((child.outstanding, child.pending_credit), (10_000, 0))

        # A new block at 110 disconnects the original hash even at the same height.
        history = [("parent-100", parent), ("old-110", child)]
        active = {100: "parent-100", 109: "common-109", 110: "new-110"}
        while history[-1][0] != active[history[-1][1].height]:
            history.pop()
        committed = history[-1][1]
        projected = committed.advance(109, deposit_height=82, proposed=False)
        self.assertEqual((projected.height, projected.outstanding), (109, 10_000))
        self.assertEqual((committed.height, committed.outstanding, committed.pending_credit),
                         (100, 0, 10_000))
        before = committed.advance(104, deposit_height=82, proposed=False)
        self.assertEqual(before.outstanding, 0)
        matured = before.advance(105, deposit_height=82, proposed=False)
        self.assertEqual(matured.outstanding, 10_000)
        replacement = committed.advance(110, deposit_height=82, proposed=False)
        self.assertEqual(matured.advance(110, deposit_height=82, proposed=False), replacement)
        self.assertEqual((replacement.outstanding, replacement.pending_credit), (10_000, 0))

    def test_deposit_credit_with_delayed_sync(self):
        # The only pending deposit is at R. The branch is still at 23 confirmations.
        parent = View(height=R + 22, outstanding=0, pending_credit=10_000, reserved=0)
        preview = parent.advance(R + 30, deposit_height=R)
        self.assertEqual(preview.outstanding, parent.escrow)
        self.assertEqual(parent.advance(parent.height, deposit_height=R).outstanding, 0)
        child = parent.advance(R + 23, deposit_height=R)
        self.assertEqual(child.outstanding, child.escrow)
        self.assertEqual(child.advance(R + 30, deposit_height=R), preview)

    def test_settlement_with_an_uncredited_deposit(self):
        parent = View(height=DEADLINE - 1, escrow=10_500, pending_credit=500, phase="authorized")
        paid = parent.advance(DEADLINE, payout=DEADLINE)
        self.assertTrue(paid.eligible)
        self.assertEqual((paid.escrow, paid.outstanding, paid.pending_credit), (9_499, 8_999, 500))
        matured = paid.advance(DEADLINE + 22, deposit_height=DEADLINE - 1)
        self.assertTrue(matured.eligible)
        self.assertEqual(matured.outstanding, 9_499)

    def test_stale_reference_cannot_spend_projected_release(self):
        committed = View()
        projected = committed.advance(R + 8_064, proposed=False)
        self.assertEqual(projected.reserved, 0)
        self.assertEqual(committed.advance(R), committed)
        self.assertEqual(committed.outstanding - committed.reserved, 8_999)
        self.assertEqual(committed.advance(R + 8_063, proposed=False).reserved, DEBIT)
        self.assertEqual(committed.advance(projected.height, proposed=False), projected)

    def test_skipped_authorization_and_reconsideration(self):
        missing = View(reserved=0)
        pending = missing.advance(APPROVAL - 1)
        self.assertTrue(pending.eligible)
        deferred = pending.advance(APPROVAL)
        self.assertFalse(deferred.eligible)
        self.assertFalse(deferred.advance(DEADLINE - 1).eligible)
        expired = deferred.advance(DEADLINE)
        self.assertTrue(expired.eligible)
        self.assertEqual(expired, missing.advance(DEADLINE))
        paid = deferred.advance(DEADLINE, payout=DEADLINE)
        self.assertFalse(paid.advance(DEADLINE + 1).eligible)
        self.assertEqual(paid, missing.advance(DEADLINE, payout=DEADLINE))

    def test_committed_unmatched_authorization_retains_branch_work(self):
        # Start after the deposit matures, before either branch's first transaction.
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        registration = bytes.fromhex(data["lifecycle"]["registration_id"])
        genesis = bytes.fromhex(data["lifecycle"]["genesis"])
        credit = data["deposit"]["credit_height"]
        approval = continuous_approval(credit + 1)
        deadline = approval + 8_064
        balance = 10_000_000_000
        debit = balance - data["withdrawal"]["escrow_after"]
        funded = View(height=credit, escrow=balance, outstanding=balance, reserved=0,
                      request_height=credit, approval_height=approval, debit=debit)

        # The fixture's prevalidated competing branch contains the matching request.
        matched = replace(funded, reserved=debit)
        matching_tip = bytes.fromhex(data["mining"]["native_id"])
        candidates = {matching_tip: (matched, work(LIMIT))}

        def connect_empty(parent, height, reference):
            # An empty native block can commit a live authorization without a match.
            prior, score = (funded, 0) if parent == genesis else candidates[parent]
            ref_hash = hash256(reference.to_bytes(4, "little"))
            header = HEADER.pack(1, 0, registration, height, parent, reference, ref_hash,
                                 height * 60, LIMIT.to_bytes(32, "little"),
                                 hash256(b"LIP7/tx" + bytes(4)), ZERO, 0, 0)
            solved = solve_example(header[:-8], 8, LIMIT)
            checked, _, _ = split_block(solved + bytes(4))
            verify_native(checked, 1, LIMIT)
            committed = prior.advance(HEADER.unpack(checked)[5])
            self.assertEqual(committed.escrow, committed.outstanding + committed.pending_credit)
            tip = hash256(b"LIP7/id" + checked)
            candidates[tip] = committed, score + work(LIMIT)
            return tip

        def select(tip, payout=None):
            eligible = [key for key, (state, _) in candidates.items()
                        if state.advance(tip, payout=payout).eligible]
            return min(eligible, key=lambda key: (-candidates[key][1], key))

        first = connect_empty(genesis, 1, approval)
        self.assertEqual(select(approval), matching_tip)
        second = connect_empty(first, 2, deadline - 1)
        committed, score = candidates[second]
        self.assertEqual(score, 4)
        for key in (first, second):
            state, _ = candidates[key]
            self.assertEqual((state.phase, state.reserved, state.eligible), ("authorized", 0, False))
        self.assertEqual(select(deadline - 1), matching_tip)
        self.assertEqual(select(deadline), second)
        expired = committed.advance(deadline)
        self.assertEqual((expired.phase, expired.outstanding, expired.reserved), ("released", balance, 0))

        # Replace unused expiry with a final-block payout. Only the matched branch
        # can debit it. Switching back must recover the original four units of work.
        self.assertEqual(select(deadline + 1, payout=deadline), matching_tip)
        paid = matched.advance(deadline + 1, payout=deadline)
        self.assertEqual((paid.escrow, paid.outstanding, paid.reserved), (balance - debit, balance - debit, 0))
        missing = committed.advance(deadline + 1, payout=deadline)
        self.assertTrue(missing.unmatched_payment)
        self.assertEqual(missing.outstanding, balance)
        self.assertEqual(select(deadline + 1), second)
        self.assertEqual(candidates[second], (committed, 4))
        third = connect_empty(second, 3, deadline)
        self.assertEqual(candidates[third], (expired, 6))
        self.assertEqual(select(deadline + 1), third)

    def test_reorg_replaces_expiry_with_final_block_payout(self):
        common = View().advance(DEADLINE - 1)
        expired = common.advance(DEADLINE)
        self.assertEqual((expired.reserved, expired.outstanding), (0, 10_000))
        self.assertEqual(common.reserved, DEBIT)
        paid = common.advance(DEADLINE, payout=DEADLINE)
        self.assertTrue(paid.eligible)
        self.assertEqual((paid.reserved, paid.escrow, paid.outstanding), (0, 8_999, 8_999))
        self.assertEqual(paid.advance(DEADLINE + 1), View().advance(DEADLINE + 1, payout=DEADLINE))
        with self.assertRaises(ValueError):
            common.advance(DEADLINE + 1, payout=DEADLINE + 1)


class VoteJournal:
    """One immutable bundle, mutable score and previous values keyed by height."""
    def __init__(self):
        self.height = self.score = 0
        self.blobs = {"bundle": b"published terms"}
        self.undo = {}

    def replay(self, votes):
        for vote in votes:
            if vote is None:
                raise LookupError("reacquire missing block before publication")
            self.height += 1
            self.undo[self.height] = ("bundle", self.score)
            self.score = max(0, self.score + vote)

    def prune(self, reversible):
        cutoff = self.height - max(288, reversible)
        self.undo = {h: row for h, row in self.undo.items() if h > cutoff}

    def rewind(self, target):
        for h in range(self.height, target, -1):
            bundle, previous = self.undo[h]
            if bundle not in self.blobs:
                raise LookupError("missing payload")
            del self.undo[h]
            self.height, self.score = h - 1, previous


class History:
    """Minimal Litecoin replay for a registration, its vote and first deposit."""

    def __init__(self, activation, validate):
        self.activation = activation
        self.validate = validate
        self.height = -1
        self.block = self.vote = self.treasury = None

    def load_snapshot(self, base, ordinary_load):
        return self.activation is None and ordinary_load(base)

    def replay(self, blocks):
        for height, previous, block, event in blocks:
            if height != self.height + 1 or previous != self.block:
                raise LookupError("missing or disconnected history")
            self.validate(block)  # Full Litecoin checks also apply before activation.
            if height == self.activation:
                self.treasury = Treasury()
            if self.treasury is not None:
                if event == "register":
                    self.vote = Lifecycle("activate", height, "registration")
                elif event == "ack":
                    self.vote.acknowledge(height, ["registration"])
                elif isinstance(event, Operation):
                    if self.vote is None or self.vote.state_at(height) != "active":
                        raise ValueError("deposit before registration")
                    self.treasury = self.treasury.apply(event)
            self.height, self.block = height, block

    def published(self, tip):
        if self.block is None or self.block != tip:
            return None
        return self.height, self.treasury, len(self.vote.approvals) if self.vote else 0


class Replay:
    """One startup attempt. Only the final synced batch may publish recovered state."""
    def __init__(self, database):
        self.database = database
        self.failed = False

    def recover(self, common, replacement, flush):
        if self.failed:
            raise RuntimeError("reopen chainstate after flush failure")
        new, old = self.database["heads"]
        if self.database["tips"] != (old, old, old):
            raise LookupError("inconsistent durable views")
        journal = deepcopy(self.database["peg"])
        journal.rewind(common)
        journal.replay(replacement)
        batch = {"heads": None, "tips": (new, new, new), "peg": journal}
        if not flush(batch):
            self.failed = True
            return False
        self.database.update(batch)
        return True

    def published(self):
        if self.failed or self.database["heads"] or len(set(self.database["tips"])) != 1:
            return None
        return self.database["peg"]


class RecoveryTests(unittest.TestCase):
    def test_repeated_replay_flush_failure_before_publication(self):
        # Partial coin writes leave the old peg journal and the two-head recovery marker.
        old = VoteJournal()
        old.replay([1, 1, -1, -1])
        database = {"heads": ("replacement", "old"), "tips": ("old",) * 3, "peg": old}
        clean = VoteJournal()
        clean.replay([1, 1, 1, 1, -1])
        attempts = []

        def flush(batch):
            self.assertEqual(batch["tips"], ("replacement",) * 3)
            self.assertEqual(vars(batch["peg"]), vars(clean))
            attempts.append(batch["peg"].score)
            return len(attempts) == 3

        for _ in range(2):
            startup = Replay(database)
            self.assertFalse(startup.recover(2, [1, 1, -1], flush))
            self.assertIsNone(startup.published())
            self.assertEqual(database["heads"], ("replacement", "old"))
            self.assertEqual(database["tips"], ("old",) * 3)
            self.assertIs(database["peg"], old)
            self.assertEqual((old.height, old.score), (4, 0))
            with self.assertRaisesRegex(RuntimeError, "reopen"):
                startup.recover(2, [1, 1, -1], flush)

        reopened = Replay(database)
        self.assertTrue(reopened.recover(2, [1, 1, -1], flush))
        self.assertEqual(attempts, [3, 3, 3])
        self.assertIsNone(database["heads"])
        self.assertEqual(vars(reopened.published()), vars(clean))
        self.assertEqual(vars(Replay(database).published()), vars(clean))

    def test_prune_and_rebuild_before_serving(self):
        votes = [1, -1, 1, 1] * 100
        journal = VoteJournal()
        journal.replay(votes)
        journal.prune(300)
        self.assertEqual(len(journal.undo), 300)
        self.assertEqual(journal.undo[400], ("bundle", 199))
        journal.prune(10)
        self.assertEqual(len(journal.undo), 288)
        journal.rewind(112)
        with self.assertRaises(LookupError):
            journal.rewind(111)
        with self.assertRaises(LookupError):
            VoteJournal().replay(votes[:110] + [None])
        rebuilt = VoteJournal()
        rebuilt.replay(votes[:111])
        self.assertEqual((rebuilt.height, rebuilt.score), (111, 55))

    def test_partial_flush_across_a_fork(self):
        # A partial coin batch leaves peg state at the old durable tip.
        old = VoteJournal()
        old.replay([1, 1, -1, -1])
        common, replacement = 2, [1, 1, -1]
        old.rewind(common)
        old.replay(replacement)
        clean = VoteJournal()
        clean.replay([1, 1] + replacement)
        self.assertEqual((old.height, old.score), (5, 3))
        self.assertEqual(old.undo, clean.undo)
        old.blobs.clear()
        with self.assertRaises(LookupError):
            old.rewind(4)

    def test_snapshot_rejection_includes_future_activation(self):
        # The ordinary regtest loader recognizes the height-110 test snapshot.
        loaded, checked = [], []

        def ordinary_load(base):
            loaded.append(base)
            return base == 110

        for activation in (1, 109, 110, 111):
            self.assertFalse(History(activation, checked.append).load_snapshot(110, ordinary_load))
        self.assertEqual(loaded, [])
        disabled = History(None, checked.append)
        self.assertTrue(disabled.load_snapshot(110, ordinary_load))
        self.assertFalse(disabled.load_snapshot(109, ordinary_load))
        self.assertEqual(loaded, [110, 109])
        self.assertEqual(checked, [])

    def test_full_replay_from_genesis_before_publication(self):
        activation = 111
        first_deposit = activation + 8_065
        events = {
            activation - 1: Operation("lookalike", None, 500),
            activation: "register",
            first_deposit: Operation("deposit", None, 100),
        }
        events.update({h: "ack" for h in range(activation + 1, activation + 4_034)})
        chain = [(h, f"block-{h - 1}" if h else None, f"block-{h}", events.get(h))
                 for h in range(first_deposit + 1)]
        tip = chain[-1][2]
        checked = []
        fresh = History(activation, checked.append)
        fresh.replay(chain)
        self.assertEqual(checked, [row[2] for row in chain])
        self.assertEqual(fresh.published(tip), (first_deposit, Treasury("deposit", 100), 4_033))

        def validate(block):
            if block == "bad-script":
                raise ValueError("invalid historical script")

        recovering = History(activation, validate)
        with self.assertRaises(LookupError):
            recovering.replay(chain[activation:])
        recovering.replay(chain[:activation - 1])
        with self.assertRaisesRegex(ValueError, "historical script"):
            recovering.replay([(activation - 1, recovering.block, "bad-script", None)])
        with self.assertRaises(LookupError):
            recovering.replay(chain[activation:])
        self.assertIsNone(recovering.published(tip))
        recovering.replay(chain[activation - 1:activation])
        self.assertEqual(recovering.published(chain[activation - 1][2]), (activation - 1, None, 0))
        self.assertIsNone(recovering.published(tip))
        recovering.replay(chain[activation:activation + 1])
        self.assertEqual(recovering.treasury, Treasury())
        self.assertIsNone(recovering.published(tip))
        with self.assertRaises(LookupError):
            recovering.replay([(activation + 1, "other-parent", "fork", "ack")])
        recovering.replay(chain[activation + 1:])
        self.assertIsNone(recovering.published("other-tip"))
        self.assertEqual(recovering.published(tip), fresh.published(tip))
