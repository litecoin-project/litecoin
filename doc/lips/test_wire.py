# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Check the reference profile's owner binding and the specific LIP005 wire fixtures."""

import json
from pathlib import Path
from struct import Struct, pack, unpack_from
import unittest

import check_vectors as wire
from test_framework.key import ECPubKey
from test_peg import Operation, Treasury, View, apply_peg_transactions
from test_voting import Contest, continuous_approval


ENVELOPE = Struct("<B32s33sQQH")
REQUEST = Struct("<32sQIB")
AMOUNTS = Struct("<QQ")
MAX_MONEY = 84_000_000 * wire.COIN


def signer_program(public_key):
    key = ECPubKey()
    key.set(public_key)
    if not key.is_valid or not key.is_compressed:
        raise ValueError("unsupported public key")
    return wire.sha(b"\x21" + public_key + b"\xac")


def decode_envelope(tx, reg):
    version, registration, public, sequence, fee, size = ENVELOPE.unpack_from(tx)
    end = ENVELOPE.size + size
    if version != 1 or registration != reg or len(tx) <= end or len(tx) != end + 1 + tx[end]:
        raise ValueError("envelope")
    payload = tx[ENVELOPE.size:end]
    owner = signer_program(public)
    key = ECPubKey()
    key.set(public)
    digest = wire.hash256(b"LIP7/regtest/sign" + tx[:end])
    if not key.verify_ecdsa(tx[end + 1:], digest):
        raise ValueError("signature")
    return owner, sequence, fee, payload


def decode_action(tx, reg, kind):
    owner, sequence, fee, payload = decode_envelope(tx, reg)
    if payload[:38] != b"LIP5\x01" + bytes([kind]) + reg:
        raise ValueError("payload")
    return owner, sequence, fee, payload[38:]


def check_request(tx, reg, last_nonce=None, reference=8089):
    signer, sequence, _, terms = decode_action(tx, reg, 7)
    owner, nonce, height, length = REQUEST.unpack_from(terms)
    if owner != signer:
        raise ValueError("owner")
    if nonce != sequence or (last_nonce is not None and nonce <= last_nonce):
        raise ValueError("nonce")
    if height != reference or len(terms) != REQUEST.size + length + 16:
        raise ValueError("fixture reference or length")
    return wire.hash256(b"LIP5/request" + reg + terms), terms


def admit_requests(reg, entries, *, activation, height, closed=()):
    """Check count, identities, closure and admission heights for a funded type 05 proposal."""
    if not 1 <= len(entries) <= 64:
        return None
    seen = set()
    previous = b""
    for request_id, terms in entries:
        owner, nonce, reference, _ = REQUEST.unpack_from(terms)
        if (reference < activation or not reference < height <= reference + 8_064 or
                request_id in closed or request_id <= previous or (owner, nonce) in seen or
                request_id != wire.hash256(b"LIP5/request" + reg + terms)):
            return None  # Ignore the complete proposal.
        seen.add((owner, nonce))
        previous = request_id
    return set(entries)


def admit_bundle(script, reg, *, activation, height, escrow, closed=()):
    """Validate one zero-valued type 05 output against the post-transaction escrow."""
    if len(script) < 2 or not 0 <= escrow <= MAX_MONEY:
        return None
    start = {0x4c: 3, 0x4d: 4}.get(script[1], 2)
    message = script[start:]
    if not 55 <= len(message) <= 8_192 or script != wire.marker(5, message[6:]):
        return None
    if message[6:38] != reg or not 1 <= message[38] <= 64:
        return None
    totals_at = len(message) - AMOUNTS.size
    offset = 39
    entries = []
    payout = fee = 0
    for _ in range(message[38]):
        terms_at = offset + 32
        dest_at = terms_at + REQUEST.size
        if dest_at > totals_at:
            return None
        owner, _, _, size = REQUEST.unpack_from(message, terms_at)
        amounts_at = dest_at + size
        end = amounts_at + AMOUNTS.size
        if owner == wire.ZERO or size not in (22, 34) or end > totals_at:
            return None
        destination = message[dest_at:amounts_at]
        if destination[:2] != bytes([0, size - 2]) or not any(destination[2:]):
            return None
        net, share = AMOUNTS.unpack_from(message, amounts_at)
        payout += net
        fee += share
        # All amounts are unsigned. Python's widened sums cannot wrap before comparison.
        if net == 0 or payout + fee > escrow:
            return None
        entries.append((message[offset:terms_at], message[terms_at:end]))
        offset = end
    if offset != totals_at or AMOUNTS.unpack_from(message, totals_at) != (payout, fee):
        return None
    return admit_requests(reg, entries, activation=activation, height=height, closed=closed)


def release_uncovered(reserved, rejected, remaining):
    """A reservation matches an exact (Q, terms) pair on this sidechain branch."""
    released = (reserved & set().union(*rejected)) - set().union(*remaining)
    reserved.difference_update(released)
    return released


def coinbase_choice(script, reg, bundle_id, entry):
    """Classify the two fixture messages for a single live, eligible request."""
    prefix = b"LIP5\x01"
    if script == b"\x6a\x47" + prefix + b"\x06" + reg + b"\x01" + bundle_id:
        return "support"
    # One maximum-size entry. Independently derive the totals from its terms.
    proposal = prefix + b"\x05" + reg + b"\x01" + entry + entry[-16:]
    if script == b"\x6a\x4c" + bytes([len(proposal)]) + proposal:
        return "propose"
    return "ignore"


class WireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.reg = bytes.fromhex(v["lifecycle"]["registration_id"])
        cls.deposit = v["deposit"]
        cls.w = v["withdrawal"]
        cls.tx = bytes.fromhex(cls.w["request_tx"])
        cls.bad = {item["object"]: bytes.fromhex(item["hex"]) for item in v["negative"]}

    def test_owner_and_cancellation(self):
        request_id, terms = check_request(self.tx, self.reg)
        self.assertEqual(request_id.hex(), self.w["request_id"])
        self.assertEqual(terms[:32].hex(), self.w["owner"])
        self.assertEqual(terms[REQUEST.size:-16].hex(), self.w["destination"])
        cancel = bytes.fromhex(self.w["cancel_tx"])
        self.assertEqual(decode_action(cancel, self.reg, 8), (terms[:32], 1, 0, request_id))
        # A valid signature by a different account cannot authorize these terms.
        with self.assertRaisesRegex(ValueError, "owner"):
            check_request(self.bad["request_tx"], self.reg)
        other = wire.test_key(2)
        other_terms = wire.program(other) + terms[32:]
        other_tx = wire.signed(other, self.reg, 0, 1000, wire.message(7, self.reg + other_terms))
        self.assertNotEqual(check_request(other_tx, self.reg)[0], request_id)

    def test_nonce_after_release_and_disconnect(self):
        request_id, terms = check_request(self.tx, self.reg)
        owner = wire.test_key(1)

        def next_request(nonce, sequence):
            updated = terms[:32] + pack("<Q", nonce) + terms[40:]
            return wire.signed(owner, self.reg, sequence, 0, wire.message(7, self.reg + updated))

        with self.assertRaisesRegex(ValueError, "nonce"):
            check_request(next_request(1, 2), self.reg)
        with self.assertRaisesRegex(ValueError, "nonce"):
            check_request(self.tx, self.reg, last_nonce=0)
        # A cancellation at account sequence 1 allows a new request at 2.
        fresh = next_request(2, 2)
        self.assertNotEqual(check_request(fresh, self.reg, last_nonce=0)[0], request_id)
        with self.assertRaisesRegex(ValueError, "nonce"):
            check_request(fresh, self.reg, last_nonce=2)
        # Disconnecting the block restores the previous high-water mark.
        self.assertEqual(check_request(fresh, self.reg, last_nonce=0)[1][32:40], pack("<Q", 2))

    def test_bundle_and_vote(self):
        request_id, terms = check_request(self.tx, self.reg)
        bundle = bytes.fromhex(self.w["bundle_id"])
        for field, result in (("bundle_script", "propose"), ("support_script", "support")):
            script = bytes.fromhex(self.w[field])
            self.assertEqual(coinbase_choice(script, self.reg, bundle, request_id + terms), result)
            self.assertEqual(coinbase_choice(self.bad[field], self.reg, bundle, request_id + terms), "ignore")

    def signed_entry(self, key_number, sequence, reference=8089, last_nonce=None):
        key = wire.test_key(key_number)
        _, original = check_request(self.tx, self.reg)
        _, _, _, length = REQUEST.unpack_from(original)
        terms = REQUEST.pack(wire.program(key), sequence, reference, length) + original[REQUEST.size:]
        tx = wire.signed(key, self.reg, sequence, 1000, wire.message(7, self.reg + terms))
        return check_request(tx, self.reg, last_nonce=last_nonce, reference=reference)

    def test_activation_reference_for_admission(self):
        # Litecoin checks published terms, even when no sidechain balance has matured yet.
        for reference, accepted in [(8_064, False), (8_065, True), (8_066, True)]:
            entry = self.signed_entry(1, 0, reference=reference)
            result = admit_requests(self.reg, [entry], activation=8_065, height=8_067)
            self.assertEqual(result, {entry} if accepted else None)

    def test_admission_window_and_closed_request(self):
        entry = check_request(self.tx, self.reg)
        for height, accepted in [(8_089, False), (8_090, True), (16_153, True), (16_154, False)]:
            result = admit_requests(self.reg, [entry], activation=8_065, height=height)
            self.assertEqual(result, {entry} if accepted else None)
        # A late rival loses at 42,650. The winner settles at 42,651.
        # The losing ID is still in its admission window at the next contest.
        loser = self.signed_entry(2, 0, reference=42_648)
        self.assertEqual(admit_requests(self.reg, [loser], activation=8_065, height=42_649), {loser})
        closed = {loser[0]}
        self.assertIsNone(admit_requests(self.reg, [loser], activation=8_065, height=42_652, closed=closed))
        other = self.signed_entry(2, 0, reference=42_651)
        self.assertEqual(admit_requests(self.reg, [other], activation=8_065, height=42_652, closed=closed), {other})

    def test_nonce_across_contests_on_different_branches(self):
        first = check_request(self.tx, self.reg)
        request_id, terms = first
        _, nonce, reference, _ = REQUEST.unpack_from(terms)
        proposal = reference + 1
        self.assertEqual(admit_requests(self.reg, [first], activation=8_065, height=proposal), {first})
        approval = continuous_approval(proposal)
        deadline = approval + 8_064
        debit = sum(unpack_from("<QQ", terms, len(terms) - 16))

        def branch(reserved):
            return View(height=reference, request_height=reference, escrow=100 * wire.COIN,
                        outstanding=100 * wire.COIN, reserved=reserved, debit=debit).advance(approval)

        accepted, missing = branch(debit), branch(0)
        self.assertTrue(accepted.eligible)
        self.assertFalse(missing.eligible)
        self.assertFalse(missing.advance(deadline - 1).eligible)
        self.assertFalse(missing.advance(deadline, payout=deadline).eligible)
        self.assertTrue(missing.advance(deadline).eligible)

        # Only the branch that never accepted the old request still has sequence zero.
        fresh = self.signed_entry(1, nonce, reference=deadline)
        self.assertNotEqual(fresh[0], request_id)
        admitted = admit_requests(self.reg, [fresh], activation=8_065, height=deadline + 1, closed={request_id})
        self.assertEqual(admitted, {fresh})
        for payout, phase in [(None, "released"), (deadline, "paid")]:
            with self.subTest(phase=phase):
                resolved = accepted.advance(deadline, payout=payout)
                self.assertTrue(resolved.eligible)
                self.assertEqual((resolved.phase, resolved.reserved), (phase, 0))
                with self.assertRaisesRegex(ValueError, "nonce"):
                    self.signed_entry(1, nonce, reference=deadline, last_nonce=nonce)

    def test_owner_nonce_unique_within_one_bundle(self):
        first = check_request(self.tx, self.reg)
        revised = self.signed_entry(1, 0, reference=8090)
        later = self.signed_entry(1, 1)
        other = self.signed_entry(2, 0)
        self.assertNotEqual(first[0], revised[0])
        self.assertIsNone(admit_requests(self.reg, sorted([first, other, revised]), activation=8_065, height=8_091))
        entries = sorted([first, later, other])
        self.assertEqual(admit_requests(self.reg, entries, activation=8_065, height=8_091), set(entries))

    def test_rivals_with_revised_request_and_shared_reservation(self):
        first = check_request(self.tx, self.reg)
        revised = self.signed_entry(1, 0, reference=8090)
        shared = self.signed_entry(2, 0)
        # Both alternatives can be proposed. Only one version exists on each branch.
        a = admit_requests(self.reg, sorted([first, shared]), activation=8_065, height=8_090)
        b = admit_requests(self.reg, sorted([revised, shared]), activation=8_065, height=8_091)
        self.assertEqual(a & b, {shared})
        # B wins. A branch holding the original request cannot settle the revision.
        reserved = {first, shared}
        self.assertEqual(release_uncovered(reserved, [a], [b]), {first})
        self.assertEqual(reserved, {shared})
        self.assertFalse(b <= reserved)
        self.assertFalse(release_uncovered(reserved, [a], [b]))
        # On the matching branch the shared request stays reserved exactly once.
        reserved = {revised, shared}
        self.assertFalse(release_uncovered(reserved, [a], [b]))
        self.assertEqual(reserved, b)
        self.assertEqual(release_uncovered(reserved, [b], []), {revised, shared})
        self.assertFalse(release_uncovered(reserved, [b], []))

    def test_bundle_totals_and_post_deposit_escrow(self):
        first = check_request(self.tx, self.reg)
        single = bytes.fromhex(self.w["bundle_script"])
        net, share = AMOUNTS.unpack(first[1][-16:])

        def pair(second_net, second_share):
            # A second owner uses a short destination. Recompute Q even for invalid amounts.
            terms = REQUEST.pack(wire.program(wire.test_key(2)), 0, 8_089, 22)
            terms += b"\x00\x14" + b"\x11" * 20 + AMOUNTS.pack(second_net, second_share)
            second = (wire.hash256(b"LIP5/request" + self.reg + terms), terms)
            body = self.reg + b"\x02" + b"".join(q + t for q, t in sorted([first, second]))
            return wire.marker(5, body + AMOUNTS.pack(net + second_net, share + second_share))

        def admitted(script, escrow):
            return admit_bundle(script, self.reg, activation=8_065, height=8_090, escrow=escrow)

        payout, fee = net + 10_000, share + 5
        exact = payout + fee
        valid = pair(10_000, 5)
        self.assertEqual(admitted(single, net + share), {first})
        self.assertEqual(len(admitted(valid, exact)), 2)
        self.assertIsNone(admitted(valid, exact - 1))
        self.assertIsNone(admitted(pair(0, 5), exact))
        self.assertIsNone(admitted(pair(MAX_MONEY, 0), MAX_MONEY))
        for wrong in [(payout - 1, fee), (payout, fee - 1), (payout - 1, fee + 1)]:
            with self.subTest(totals=wrong):
                self.assertIsNone(admitted(valid[:-16] + AMOUNTS.pack(*wrong), exact))

        # Same coinbase on both branches. An ignored output leaves the slot available.
        parent = {self.reg: Treasury("seed", exact - 1)}
        top_up = (self.reg, Operation("top-up", "seed", 1))
        scripts = (valid[:-16] + AMOUNTS.pack(payout - 1, fee + 1), valid, single)
        for operations, winner in [([], 3), ([top_up], 2)]:
            view = apply_peg_transactions(parent, operations)
            eligible = [i for i, script in enumerate(scripts, 1)
                        if admitted(script, view[self.reg].amount) is not None]
            contest = Contest(8_089)
            contest.connect(proposals=eligible)
            self.assertEqual(contest.scores, {winner: 0})
        self.assertEqual(parent[self.reg].amount, exact - 1)

    def test_bundle_count_independent_of_payload_size(self):
        owner = bytes.fromhex(self.w["owner"])
        destination = b"\x00\x14" + b"\x11" * 20
        entries = []
        for nonce in range(65):
            terms = REQUEST.pack(owner, nonce, 8_089, len(destination)) + destination + pack("<QQ", 10_000, 5)
            entries.append((wire.hash256(b"LIP5/request" + self.reg + terms), terms))

        # Same coinbase, in output order. All three envelopes fit the payload budget.
        eligible = []
        scanned = 0
        for index, (count, size) in enumerate([(0, 55), (65, 7_530), (64, 7_415)], start=1):
            group = sorted(entries[:count])
            body = self.reg + bytes([count]) + b"".join(q + terms for q, terms in group)
            body += pack("<QQ", count * 10_000, count * 5)
            push = bytes([size]) if size <= 75 else b"\x4d" + pack("<H", size)
            expected = b"\x6a" + push + b"LIP5\x01\x05" + body
            self.assertEqual(len(expected), 1 + len(push) + size)
            self.assertEqual(wire.marker(5, body), expected)
            self.assertLessEqual(size, 8_192)
            scanned += len(expected)
            self.assertLessEqual(scanned, 65_536)
            admitted = admit_bundle(expected, self.reg, activation=8_065, height=8_090, escrow=100 * wire.COIN)
            self.assertEqual(admitted, set(group) if count == 64 else None)
            if admitted is not None:
                eligible.append(index)
        self.assertEqual(scanned, 15_010)
        contest = Contest(8_089)
        contest.connect(proposals=eligible)
        self.assertEqual(contest.scores, {3: 0})  # Ignored outputs do not consume the proposal slot.

    def test_maximum_bundle_fits(self):
        _, terms = check_request(self.tx, self.reg)
        entries = []
        for nonce in range(64):
            item = terms[:32] + pack("<Q", nonce) + terms[40:]
            entries.append(wire.hash256(b"LIP5/request" + self.reg + item) + item)
        totals = pack("<QQ", *(64 * value for value in unpack_from("<QQ", terms, len(terms) - 16)))
        script = wire.marker(5, self.reg + b"\x40" + b"".join(sorted(entries)) + totals)
        self.assertEqual(script[:4], b"\x6a\x4d" + pack("<H", 8183))
        self.assertEqual(len(script), 8183 + 4)
        with self.assertRaisesRegex(ValueError, "oversized"):
            wire.marker(5, bytes(8193 - 6))

    def test_deposit_recipient_and_payout(self):
        # These fixtures have exactly two outputs and one funding or treasury input.
        recipient = bytes.fromhex(self.deposit["recipient"])
        self.assertEqual(recipient, signer_program(self.tx[33:66]))
        with self.assertRaisesRegex(ValueError, "unsupported"):
            signer_program(bytes(33))
        deposit = bytes.fromhex(self.deposit["deposit_tx"])
        marker = b"\x6a\x46LIP5\x01\x04" + self.reg
        suffix = b"\x01\x01\x51" + bytes(4)
        for tx, valid in ((deposit, True), (self.bad["deposit_tx"], False)):
            program = tx[-len(suffix)-32:-len(suffix)]
            self.assertTrue(tx.endswith(marker + program + suffix))
            self.assertEqual(program != bytes(32), valid)
            if valid:
                self.assertEqual(program, recipient)
        _, terms = check_request(self.tx, self.reg)
        amount, fee = unpack_from("<QQ", terms, len(terms) - 16)
        treasury = bytes.fromhex(self.deposit["treasury_script"])
        remainder = 100 * wire.COIN - amount - fee
        self.assertEqual(remainder, self.w["escrow_after"])
        outpoint = bytes.fromhex(self.deposit["deposit_txid"]) + bytes(4)
        outputs = [wire.output(amount, terms[REQUEST.size:-16]), wire.output(remainder, treasury)]
        expected = wire.tx(outpoint, b"", outputs)
        self.assertEqual(bytes.fromhex(self.w["payout_tx"]), expected)
        self.assertNotEqual(self.bad["payout_tx"], expected)


if __name__ == "__main__":
    unittest.main()
