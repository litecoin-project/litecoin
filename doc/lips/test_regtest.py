# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Reference checks for the proposed regtest setup and the v3 fixture histories."""

from collections import deque
import json
from pathlib import Path
from struct import pack, unpack_from
import unittest

import check_vectors as wire
from test_accounts import Accounts
from test_mining import HEADER, LIMIT, hash256, verify_native
from test_peg import View
from test_voting import THRESHOLD, VOTING_WINDOW, Lifecycle, continuous_approval
from test_wallet import Deposit, decode_treasury
from test_wire import check_request, decode_action


COIN = 100_000_000


class RegtestSetup(unittest.TestCase):
    def test_frozen_profile(self):
        folder = Path(__file__).parent
        data = json.loads((folder / "vectors.json").read_text(encoding="utf8"))
        profile = (folder / "regtest.md").read_text(encoding="utf8")
        manifest = data["context"]["manifest"].encode("ascii")
        self.assertEqual(data["profile"], "LIP-regtest-v3")
        self.assertEqual(manifest.split()[0].decode("ascii"), data["profile"])
        self.assertIn(f"vault-out={THRESHOLD}/{VOTING_WINDOW}".encode("ascii"), manifest.split())
        self.assertIn(manifest.decode("ascii"), profile.splitlines())
        rules = hash256(b"LIP5/rules" + manifest)
        # Pin the wire ID independently of fixture regeneration.
        self.assertEqual(rules.hex(), "7ea739c3993e11da2d30ce8111c0663b5c72ac33bb4d293cccd84fdac24e3fe9")
        genesis = hash256(b"LIP7/genesis" + rules)
        for field, value in (("rules", rules), ("genesis", genesis)):
            self.assertEqual(data["lifecycle"][field], value.hex())
            self.assertIn(value.hex(), profile)

    def test_activation_and_template_boundary(self):
        def rules(tip, activation=None, network="regtest"):
            required = {"segwit", "mweb"}
            if activation is None:
                return required
            if network != "regtest" or not 1 <= activation < 2**31:
                raise ValueError("expected a positive regtest block height")
            if tip + 1 >= activation:
                required.add("lip005")
            return required

        for network, height in [("main", 1), ("test", 1), ("regtest", 0),
                                ("regtest", -1), ("regtest", 2**31)]:
            with self.subTest(network=network, height=height), self.assertRaises(ValueError):
                rules(0, height, network)
        self.assertEqual(rules(1_000), {"segwit", "mweb"})
        self.assertIn("lip005", rules(0, 1))
        # A disconnect below H - 1 restores the ordinary template contract.
        self.assertEqual(["lip005" in rules(tip, 10) for tip in (8, 9, 10, 9, 8)],
                         [False, True, True, True, False])

    def test_full_window_clock(self):
        def first_future_block(step):
            times = deque([1_296_688_602], maxlen=11)  # Litecoin regtest genesis
            for height in range(1, 50_715):
                now = 1_700_000_000 + step * height
                timestamp = max(now, sorted(times)[len(times) // 2] + 1)
                if timestamp > now + 7_200:
                    return height
                times.append(timestamp)
            return None

        self.assertEqual(first_future_block(0), 43_196)
        self.assertIsNone(first_future_block(1))

    def test_early_funding_and_deposit(self):
        def subsidy(height):
            return 50 * COIN >> (height // 150)

        coins = [1, 2, 3]
        self.assertGreaterEqual(min(103 - h + 1 for h in coins), 101)
        funding = 100 * COIN + 1_000
        change = 50 * COIN - 2_000
        self.assertEqual(sum(subsidy(h) for h in coins), funding + change + 1_000)
        self.assertEqual((subsidy(4_949), subsidy(4_950), subsidy(8_066)), (1, 0, 0))
        activation = Lifecycle("activate", 1, "registration")
        for height in range(2, 4_035):
            activation.acknowledge(height, ["registration"])
        self.assertEqual(activation.state_at(104), "proposed")
        self.assertEqual(activation.state_at(8_065), "proposed")
        self.assertEqual(activation.state_at(8_066), "active")
        self.assertEqual(funding - 1_000, 100 * COIN)

    def test_first_hogex_during_activation_vote(self):
        # Normal signalling: start, lock in and activate at 144-block boundaries.
        first = 3 * 144
        vote = Lifecycle("activate", 1, "registration")
        reserved = {(104, 0): 100 * COIN + 1_000, (104, 1): 50 * COIN - 2_000}
        wallet = {**reserved, (4, 0): 50 * COIN}

        def hogex_inputs(height, previous=None, pegins=()):
            if height < first:
                return None
            if height > first and previous is None:
                raise ValueError("missing previous HogEx")
            inputs = (() if height == first else ((previous, 0),)) + pegins
            if not inputs:
                raise ValueError("empty HogEx inputs")
            return inputs

        for height in range(2, 4_035):
            vote.acknowledge(height, ["registration"])

        self.assertIsNone(hogex_inputs(431))
        self.assertGreaterEqual(431 - 4 + 1, 101)
        # Use the fourth coinbase for the 1 LTC send and its fees.
        self.assertGreater(wallet.pop((4, 0)), COIN)
        pegin = ("mweb funding", 0)
        with self.assertRaisesRegex(ValueError, "empty HogEx"):
            hogex_inputs(432)
        self.assertEqual(hogex_inputs(432, pegins=(pegin,)), (pegin,))
        with self.assertRaisesRegex(ValueError, "previous HogEx"):
            hogex_inputs(433)
        self.assertEqual(hogex_inputs(433, "hogex-432"), (("hogex-432", 0),))
        self.assertEqual(wallet, reserved)
        self.assertTrue({431, 432, 433} <= vote.approvals)
        self.assertEqual(len(vote.approvals), 4_033)
        self.assertEqual(vote.state_at(8_066), "active")

    def test_pegout_requires_separate_mature_deposit(self):
        # Peg-out scripts become HogEx outputs. Model only the extra LIP005 check.
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        reg = bytes.fromhex(data["lifecycle"]["registration_id"])
        treasury = bytes.fromhex(data["deposit"]["treasury_script"])
        recipient = bytes.fromhex(data["deposit"]["recipient"])

        def pegout(script, enforcing):
            if enforcing and decode_treasury(script):
                raise ValueError("treasury in HogEx")
            return hash256(b"hogex" + script) + wire.u32(1)

        with self.assertRaisesRegex(ValueError, "treasury in HogEx"):
            pegout(treasury, True)
        self.assertIsNotNone(pegout(treasury, False))
        point = pegout(b"\x00\x14" + b"\x11" * 20, True)
        height = 8_066
        deposit = Deposit(None, (point,), treasury, COIN // 2 - 1_000, wire.marker(4, reg + recipient))
        # At offset 6 a miner may include a valid spend. The wallet still waits
        # until the peg-out has seven confirmations before selecting the coin.
        for offset, valid, selectable in [(5, False, False), (6, True, False), (7, True, True)]:
            spend_height = height + offset
            mature = {point: COIN // 2} if spend_height - height >= 6 else {}
            self.assertEqual(deposit.allows_deposit(reg, None, mature), valid)
            depth = (spend_height - 1) - height + 1
            wallet = mature if depth >= 7 else {}
            self.assertEqual(deposit.allows_deposit(reg, None, wallet), selectable)

    def test_final_withdrawal_relay(self):
        # Native P2WPKH and P2WSH outputs + the discounted 67-byte spend estimate.
        for output_bytes in (31, 43):
            threshold = (output_bytes + 67) * 30_000 // 1_000
            for balance, share, relay in [(1_000, 100, False), (100_000, 10_000, True)]:
                net = balance - share
                self.assertEqual(net >= threshold, relay)
                self.assertEqual(net + share, balance)


class CommittedPaths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.blocks = {key: bytes.fromhex(value) for key, value in data["mining"].items()}
        cls.context = data["context"]
        cls.reg = bytes.fromhex(data["lifecycle"]["registration_id"])
        withdrawal = data["withdrawal"]
        cls.cancel = bytes.fromhex(withdrawal["cancel_tx"])
        request_tx = bytes.fromhex(withdrawal["request_tx"])
        cls.request, terms = check_request(request_tx, cls.reg)
        cls.owner = terms[:32]
        cls.start = data["deposit"]["credit_height"]
        cls.deadline = withdrawal["last_admission"]
        cls.amount = sum(unpack_from("<QQ", terms, len(terms) - 16))
        cls.approval = continuous_approval(cls.start + 1)
        # Start with the matured deposit. Derive the reservation from the signed block.
        funded = Accounts(cls.reg, bytes.fromhex(data["lifecycle"]["genesis"]), cls.start,
                          bytes.fromhex(data["deposit"]["recipient"]), 100 * COIN)
        cls.first = funded.connect(cls.blocks["native_block"][:HEADER.size], [request_tx])
        cls.parent = View(height=cls.first.reference, request_height=cls.start, approval_height=cls.approval,
                          escrow=funded.total(), outstanding=cls.first.total(),
                          reserved=cls.first.reserved[cls.request].amount, debit=cls.amount)

    def check_child(self, name, parent, context_key, action=None):
        block = self.blocks[name + "_block"]
        header, body = block[:HEADER.size], block[HEADER.size:]
        fields = HEADER.unpack(header)
        previous = HEADER.unpack_from(self.blocks[parent + "_block"])
        self.assertEqual(fields[:5], (1, 0, self.reg, previous[3] + 1, self.blocks[parent + "_id"]))
        self.assertEqual(fields[6].hex(), self.context[context_key])
        self.assertGreaterEqual(fields[5], previous[5])
        self.assertGreater(fields[7], previous[7])
        self.assertEqual(int.from_bytes(fields[8], "little"), LIMIT)
        self.assertEqual(body, bytes(4) if action is None else pack("<II", 1, len(action)) + action)
        self.assertEqual(fields[9], hash256(b"LIP7/tx" + body))
        self.assertEqual(fields[11], 0)
        self.assertEqual(hash256(b"LIP7/id" + header), self.blocks[name + "_id"])
        verify_native(header, 1, LIMIT)
        return fields[5]

    def test_settlement_and_disconnect(self):
        self.assertEqual(self.approval, 42_650)
        second = self.first.connect(self.blocks["aux_block"][:HEADER.size])
        self.assertEqual(second.reference, self.start)
        self.assertEqual(second.reserved, self.first.reserved)
        self.assertEqual(second.total(), self.parent.outstanding)
        payment = self.approval + 1
        preview = self.parent.advance(payment, payout=payment)
        self.assertEqual((preview.escrow, preview.outstanding, preview.reserved),
                         (8_999_000_000, 8_999_000_000, 0))
        self.assertEqual((self.parent.height, self.parent.outstanding, self.parent.reserved),
                         (8_089, 100 * COIN, 1_001_000_000))
        height = self.check_child("settlement", "aux", "settlement_reference")
        self.assertEqual(height, payment)
        history = [self.parent, self.parent.advance(height, payout=payment)]
        self.assertEqual(history.pop(), preview)
        # Disconnecting the child leaves the same committed parent as dropping the preview.
        self.assertEqual(history[-1], self.parent)
        self.assertEqual(history[-1].advance(self.approval).phase, "authorized")

    def test_cancellation_and_last_admission(self):
        self.assertEqual(self.check_child("cancel", "native", "reference_block", self.cancel), self.start)
        self.assertEqual(decode_action(self.cancel, self.reg, 8), (self.owner, 1, 0, self.request))
        cancelled = self.first.connect(self.blocks["cancel_block"][:HEADER.size], [self.cancel])
        self.assertTrue(cancelled.reserved[self.request].cancelled)
        self.assertEqual(cancelled.sequence[self.owner], 2)
        self.assertEqual(self.parent.advance(self.deadline - 1, proposed=False).reserved, self.amount)
        preview = self.parent.advance(self.deadline, proposed=False)
        self.assertEqual((self.parent.reserved, preview.reserved), (self.amount, 0))
        height = self.check_child("release", "cancel", "release_reference")
        self.assertEqual(height, 16_153)
        self.assertEqual(self.parent.advance(height, proposed=False), preview)
        self.assertEqual(preview.outstanding, 100 * COIN)
        release_header = self.blocks["release_block"][:HEADER.size]
        released = cancelled.connect(release_header)
        self.assertEqual((released.total(), released.reserved), (preview.outstanding, {}))
        self.assertEqual(released.available[self.owner] - cancelled.available[self.owner], self.amount)
        included = self.parent.advance(height, proposal_height=height)
        self.assertEqual((included.phase, included.reserved), ("pending", self.amount))
        self.assertEqual(included.advance(self.approval).phase, "pending")
        self.assertEqual(included.advance(height + 34_560).phase, "authorized")


if __name__ == "__main__":
    unittest.main()
