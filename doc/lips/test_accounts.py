# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Signed regtest transactions after deposit credit, before Litecoin settlement."""

from copy import deepcopy
from dataclasses import dataclass
import json
from pathlib import Path
from struct import pack, unpack_from
import unittest

import check_vectors as wire
from test_mining import HEADER, LIMIT, ZERO, hash256, transaction_body, verify_aux_fixture, verify_native
from test_wire import REQUEST, decode_envelope


@dataclass
class Reservation:
    owner: bytes
    amount: int
    deadline: int
    cancelled: bool = False
    covered: bool = False


class Accounts:
    """Keep each parent snapshot intact for rollback and for rejected blocks."""

    def __init__(self, registration, genesis, reference, recipient, credit):
        self.registration, self.tip = registration, genesis
        self.reference, self.height = reference, 0
        self.available = {recipient: credit}
        self.sequence = {}
        self.last_nonce = {}
        self.reserved = {}
        self.immature = {}

    def total(self):
        return (sum(self.available.values()) + sum(r.amount for r in self.reserved.values())
                + sum(amount for _, _, amount in self.immature.values()))

    def credit(self, owner, amount):
        self.available[owner] = self.available.get(owner, 0) + amount

    def debit(self, owner, amount):
        if not 0 <= amount <= self.available.get(owner, 0):
            raise ValueError("insufficient spendable funds")
        self.credit(owner, -amount)

    def execute(self, tx):
        owner, sequence, fee, payload = decode_envelope(tx, self.registration)
        if sequence != self.sequence.get(owner, 0) or sequence == 2**64 - 1:
            raise ValueError("account sequence")
        if payload[:1] == b"\x00" and len(payload) == 41:
            recipient, amount = unpack_from("<32sQ", payload, 1)
            if not amount or recipient == ZERO:
                raise ValueError("transfer")
            self.debit(owner, amount + fee)
            self.credit(recipient, amount)
        elif payload.startswith(wire.message(7, self.registration)):
            terms = payload[38:]
            sender, nonce, reference, length = REQUEST.unpack_from(terms)
            if sender != owner or nonce != sequence or nonce <= self.last_nonce.get(owner, -1):
                raise ValueError("request owner or nonce")
            if reference != self.reference or len(terms) != REQUEST.size + length + 16:
                raise ValueError("request reference or length")
            destination = terms[REQUEST.size:-16]
            net, share = unpack_from("<QQ", terms, len(terms) - 16)
            if (not net or length not in (22, 34) or destination[:2] != bytes([0, length - 2])
                    or not any(destination[2:])):
                raise ValueError("withdrawal terms")
            self.debit(owner, net + share + fee)
            request = hash256(b"LIP5/request" + self.registration + terms)
            self.reserved[request] = Reservation(owner, net + share, reference + 8_064)
            self.last_nonce[owner] = nonce
        elif payload.startswith(wire.message(8, self.registration)) and len(payload) == 70:
            reservation = self.reserved.get(payload[38:])
            if not reservation or reservation.owner != owner or reservation.cancelled or reservation.covered:
                raise ValueError("ineligible cancellation")
            self.debit(owner, fee)
            reservation.cancelled = True
        else:
            raise ValueError("unknown action")
        self.sequence[owner] = sequence + 1
        return fee

    def with_matured_rewards(self, height):
        """Use a disposable view for both admission and block execution."""
        view = deepcopy(self)
        for key, (maturity, recipient, amount) in self.immature.items():
            if height >= maturity:
                view.credit(recipient, amount)
                del view.immature[key]
        return view

    def connect(self, header, transactions=(), admitted=()):
        """Account stage only. The fixture tests check proof and framing separately."""
        _, _, reg, height, parent, ref, _, _, _, commitment, miner, claimed, _ = HEADER.unpack(header)
        if (reg != self.registration or parent != self.tip or height != self.height + 1
                or ref < self.reference or commitment != hash256(b"LIP7/tx" + transaction_body(transactions))):
            raise ValueError("wrong account context")
        child = self.with_matured_rewards(height)
        child.tip = hash256(b"LIP7/id" + header)
        child.reference, child.height = ref, height
        # Admissions are prevalidated Litecoin events, including on the final eligible block.
        for request, reservation in list(child.reserved.items()):
            if request in admitted:
                reservation.covered = True
            if ref >= reservation.deadline and not reservation.covered:
                child.credit(reservation.owner, reservation.amount)
                del child.reserved[request]
        fees = sum(child.execute(tx) for tx in transactions)
        if fees != claimed or fees > 84_000_000 * wire.COIN:
            raise ValueError("fee total")
        if fees:
            if miner == ZERO:
                raise ValueError("missing miner")
            reward = hash256(b"LIP7/reward" + child.tip)
            child.immature[reward] = (height + 100, miner, fees)
        if child.total() != self.total():
            raise ValueError("supply changed")
        return child


class AccountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.mining = {k: bytes.fromhex(v) for k, v in data["mining"].items()}
        cls.reg = bytes.fromhex(data["lifecycle"]["registration_id"])
        cls.genesis = bytes.fromhex(data["lifecycle"]["genesis"])
        cls.owner = bytes.fromhex(data["deposit"]["recipient"])
        cls.reference = data["deposit"]["credit_height"]
        cls.request = bytes.fromhex(data["withdrawal"]["request_tx"])
        cls.request_id = bytes.fromhex(data["withdrawal"]["request_id"])
        cls.cancel = bytes.fromhex(data["withdrawal"]["cancel_tx"])
        cls.deadline = data["withdrawal"]["last_admission"]
        cls.miner = wire.program(wire.test_key(2))
        cls.funded = Accounts(cls.reg, cls.genesis, cls.reference, cls.owner, 100 * wire.COIN)

    def child(self, state, txs=(), *, fees=0, ref=None, admitted=()):
        # Synthetic headers isolate account rules from proof and Litecoin history checks.
        height = state.height + 1
        header = HEADER.pack(1, 0, self.reg, height, state.tip, state.reference if ref is None else ref,
                             ZERO, height * 60, LIMIT.to_bytes(32, "little"),
                             hash256(b"LIP7/tx" + transaction_body(txs)), self.miner, fees, 0)
        return state.connect(header, txs, admitted)

    def transfer(self, key, sequence, amount, recipient, fee=0):
        payload = b"\x00" + recipient + pack("<Q", amount)
        return wire.signed(wire.test_key(key), self.reg, sequence, fee, payload)

    def test_transfer_request_cancel_release(self):
        # One sender first transfers, then reserves at sequence 1 and cancels at 2.
        recipient = wire.program(wire.test_key(3))
        payment = self.transfer(1, 0, 5_000, recipient, 11)
        terms = (REQUEST.pack(self.owner, 1, self.reference, 34) + b"\x00\x20" + recipient
                 + pack("<QQ", 10_000, 500))
        request = wire.signed(wire.test_key(1), self.reg, 1, 23, wire.message(7, self.reg + terms))
        q = hash256(b"LIP5/request" + self.reg + terms)
        cancel = wire.signed(wire.test_key(1), self.reg, 2, 7, wire.message(8, self.reg + q))
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.child(self.funded, [request], fees=23)
        with self.assertRaisesRegex(ValueError, "sequence"):
            self.child(self.funded, [payment, payment], fees=22)
        # A transfer to self still needs the full amount plus its fee up front.
        overdraft = self.transfer(1, 0, 100 * wire.COIN, self.owner, 1)
        with self.assertRaisesRegex(ValueError, "insufficient"):
            self.child(self.funded, [overdraft], fees=1)
        state = self.child(self.funded, [payment, request, cancel], fees=41)
        self.assertEqual(state.sequence, {self.owner: 3})
        self.assertEqual(state.last_nonce, {self.owner: 1})
        self.assertEqual(state.reserved, {q: Reservation(self.owner, 10_500, self.deadline, cancelled=True)})
        self.assertEqual(state.available, {self.owner: 100 * wire.COIN - 15_541, recipient: 5_000})
        self.assertEqual(list(state.immature.values()), [(101, self.miner, 41)])
        self.assertEqual(self.funded.sequence, {})
        released = self.child(state, ref=self.deadline)
        self.assertFalse(released.reserved)
        self.assertEqual(released.available[self.owner], 100 * wire.COIN - 5_041)
        self.assertEqual(released.last_nonce, state.last_nonce)
        self.assertEqual(released.sequence, state.sequence)

    def test_cancellation_eligibility(self):
        state = self.funded.connect(self.mining["native_block"][:HEADER.size], [self.request])
        cancelled = state.connect(self.mining["cancel_block"][:HEADER.size], [self.cancel])
        self.assertTrue(cancelled.reserved[self.request_id].cancelled)
        self.assertEqual(cancelled.available, state.available)
        self.assertEqual(cancelled.immature, state.immature)
        other = wire.signed(wire.test_key(3), self.reg, 0, 0, wire.message(8, self.reg + self.request_id))
        again = wire.signed(wire.test_key(1), self.reg, 2, 0, wire.message(8, self.reg + self.request_id))
        covered = self.child(state, ref=self.reference + 1, admitted=[self.request_id])
        for name, parent, tx, ref in [
            ("wrong owner", state, other, self.reference),
            ("duplicate", cancelled, again, self.reference),
            ("covered", covered, self.cancel, covered.reference),
            ("deadline", state, self.cancel, self.deadline),
            ("late", state, self.cancel, self.deadline + 1),
        ]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "ineligible cancellation"):
                self.child(parent, [tx], ref=ref)
        last = self.child(state, [self.cancel], ref=self.deadline - 1)
        admitted = self.child(last, ref=self.deadline, admitted=[self.request_id])
        self.assertTrue(admitted.reserved[self.request_id].covered)
        released = cancelled.connect(self.mining["release_block"][:HEADER.size])
        self.assertFalse(released.reserved)
        self.assertEqual(released.available, {self.owner: 100 * wire.COIN - 1_000})

    def test_native_and_auxiliary_fee_credit(self):
        for name, reward in [("native", "reward_id"), ("aux_fee", "aux_fee_reward_id")]:
            with self.subTest(name=name):
                block = self.mining[name + "_block"]
                header = block[:HEADER.size]
                if name == "native":
                    self.assertEqual(block[HEADER.size:], transaction_body([self.request]))
                    verify_native(header, 1, LIMIT)
                else:
                    accepted = {}
                    for _ in range(2):
                        digest = verify_aux_fixture(block, accepted, [self.request], 1_000)
                        self.assertEqual(digest, self.mining["aux_fee_parent_scrypt"])
                        self.assertEqual(accepted, {self.mining["aux_fee_id"]: 2})
                first = self.funded.connect(header, [self.request])
                self.assertEqual(first.tip, self.mining[name + "_id"])
                self.assertEqual(first.available, {self.owner: 8_998_999_000})
                self.assertEqual(first.reserved[self.request_id].amount, 1_001_000_000)
                self.assertEqual(first.immature, {self.mining[reward]: (101, self.miner, 1_000)})
                self.assertEqual(first.total(), 100 * wire.COIN)

    def test_incorrect_fee_totals_and_missing_miner(self):
        for name in ("native", "aux_fee"):
            fields = list(HEADER.unpack_from(self.mining[name + "_block"]))
            for index, value, error in [(11, 999, "fee total"), (11, 1_001, "fee total"),
                                        (10, ZERO, "missing miner")]:
                with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, error):
                    changed = fields.copy()
                    changed[index] = value
                    self.funded.connect(HEADER.pack(*changed), [self.request])
        with self.assertRaisesRegex(ValueError, "fee total"):
            self.child(self.funded, fees=1)
        self.assertFalse(self.funded.reserved)
        self.assertEqual(self.funded.available, {self.owner: 100 * wire.COIN})

    def test_reward_spend_and_disconnect(self):
        spend = self.transfer(2, 0, 1_000, self.owner)
        terms = (REQUEST.pack(self.miner, 0, self.reference, 34) + b"\x00\x20" + self.owner
                 + pack("<QQ", 900, 100))
        withdrawal = wire.signed(wire.test_key(2), self.reg, 0, 0, wire.message(7, self.reg + terms))
        q = hash256(b"LIP5/request" + self.reg + terms)
        for name in ("native", "aux_fee"):
            with self.subTest(name=name):
                chain = [self.funded]
                chain.append(chain[-1].connect(self.mining[name + "_block"][:HEADER.size], [self.request]))
                while chain[-1].height < 99:
                    chain.append(self.child(chain[-1]))
                for tx in (spend, withdrawal):
                    with self.assertRaisesRegex(ValueError, "insufficient"):
                        self.child(chain[-1], [tx])  # Block 100 is b + 99.
                chain.append(self.child(chain[-1]))
                # Either choice is valid at b + 100. Both compete for the same 1,000.
                exit_block = self.child(chain[-1], [withdrawal])
                self.assertEqual(exit_block.reserved[q], Reservation(self.miner, 1_000, self.deadline))
                self.assertFalse(exit_block.immature)
                chain.append(self.child(chain[-1], [spend]))
                self.assertEqual(chain[-1].available[self.owner], 8_999_000_000)
                self.assertEqual(chain[-1].sequence[self.miner], 1)
                self.assertFalse(chain[-1].immature)
                chain.pop()
                self.assertNotIn(self.miner, chain[-1].sequence)
                self.assertEqual(list(chain[-1].immature.values()), [(101, self.miner, 1_000)])
                while len(chain) > 1:
                    chain.pop()
                self.assertFalse(chain[-1].immature)
                self.assertFalse(chain[-1].reserved)
                self.assertEqual(chain[-1].available, {self.owner: 100 * wire.COIN})


if __name__ == "__main__":
    unittest.main()
