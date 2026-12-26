# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Executable LIP007 examples for the draft fixtures, independent of their generator."""

import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
from struct import Struct, pack, unpack_from
import unittest


HEADER = Struct("<HB32sI32sI32sQ32s32s32sQQ")
LIMIT = 2**255 - 1
ZERO = bytes(32)


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def scrypt(header):
    return hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)


def check_target(digest, target):
    if int.from_bytes(digest, "little") > target:
        raise ValueError("work above target")


def verify_native(header, algorithm, target):
    if len(header) != HEADER.size or header[2] != 0 or algorithm not in (1, 2):
        raise ValueError("invalid native header or algorithm")
    if int.from_bytes(HEADER.unpack(header)[8], "little") != target:
        raise ValueError("unexpected target")
    digest = scrypt(header) if algorithm == 1 else hash256(header)
    check_target(digest, target)
    return digest


def work(target):
    return 2**256 // (target + 1)


def next_target(height, previous, times, limit=LIMIT, epoch=60, spacing=60):
    if height <= epoch or (height - 1) % epoch:
        return previous
    expected = (epoch - 1) * spacing
    elapsed = times[height - 1] - times[height - epoch]
    scale = min(max(4 * elapsed, expected), 16 * expected)
    return min(limit, max(1, previous * scale // (4 * expected)))


def check_coinbase_size(size):
    if not 1 <= size <= 65_536:
        raise ValueError("combined coinbase size")


def check_aux_size(body_size, coinbase_size, depth):
    """Include the parent header, length fields and every branch hash in the child size."""
    check_coinbase_size(coinbase_size)
    if not 0 <= depth <= 32:
        raise ValueError("branch depth")
    proof_size = 80 + 4 + coinbase_size + 1 + 32 * depth
    total = HEADER.size + body_size + proof_size
    if total > 4_000_000:
        raise ValueError("sidechain block size")
    return total


def lifecycle_status(header, parent_reg, active_hashes, closures, balances, aux_enabled=True):
    """Check registration and closure after replay. Proof and body checks are separate."""
    _, mode, reg, _, _, height, reference, _, _, commitment, _, fees, _ = HEADER.unpack(header)
    if reg != parent_reg or mode not in (0, 1) or (mode == 1 and not aux_enabled):
        return "reject"
    if active_hashes.get(height) != reference:
        return "defer"
    if reg in closures and height >= closures[reg]:
        if any(balances):  # Outstanding, pending credits or reservations at closure.
            return "recover"
        if fees or commitment != hash256(b"LIP7/tx" + bytes(4)):
            return "reject"
    return "eligible"


def transaction_body(transactions):
    return pack("<I", len(transactions)) + b"".join(pack("<I", len(tx)) + tx for tx in transactions)


def split_block(block):
    """Return the header, framed transactions and candidate proof before contextual checks."""
    if not HEADER.size + 4 <= len(block) <= 4_000_000:
        raise ValueError("sidechain block size")
    header = block[:HEADER.size]
    fields = HEADER.unpack(header)
    if fields[0] != 1 or fields[1] not in (0, 1):
        raise ValueError("version or mode")
    count = unpack_from("<I", block, HEADER.size)[0]
    if count > 10_000:
        raise ValueError("transaction count")
    end = HEADER.size + 4
    transactions = []
    for _ in range(count):
        if end + 4 > len(block):
            raise ValueError("missing transaction size")
        size = unpack_from("<I", block, end)[0]
        end += 4
        if not 1 <= size <= 100_000 or end + size > len(block):
            raise ValueError("transaction size")
        transactions.append(block[end:end + size])
        end += size
    if len({hash256(b"LIP7/regtest/tx" + tx) for tx in transactions}) != count:
        raise ValueError("duplicate transaction")
    if fields[9] != hash256(b"LIP7/tx" + block[HEADER.size:end]):
        raise ValueError("transaction commitment")
    if (fields[1] == 0 and end != len(block)) or (fields[1] == 1 and end == len(block)):
        raise ValueError("unexpected or missing proof")
    return header, tuple(transactions), block[end:]


def check_commitment(coinbase, registration, child):
    """Parse the stripped parent coinbase, independent of payout and extranonce layout."""
    stream = BytesIO(coinbase)

    def read(n):
        if n > len(coinbase) - stream.tell():
            raise ValueError("truncated coinbase")
        return stream.read(n)

    def compact():
        prefix = read(1)[0]
        if prefix < 253:
            return prefix
        width = 1 << (prefix - 252)
        value = int.from_bytes(read(width), "little")
        if value < {2: 253, 4: 2**16, 8: 2**32}[width]:
            raise ValueError("nonminimal CompactSize")
        return value

    read(4)  # Version. A witness or MWEB marker cannot stand for one input.
    if compact() != 1 or read(36) != ZERO + b"\xff" * 4:
        raise ValueError("coinbase input")
    length = compact()
    if not 2 <= length <= 100:
        raise ValueError("coinbase scriptSig")
    read(length + 4)  # ScriptSig and sequence.
    prefix = b"\x6a\x44LIP7" + registration
    matched = False
    for _ in range(compact()):
        value = read(8)
        script = read(compact())
        if script.startswith(prefix):
            if matched or value != bytes(8) or script != prefix + child:
                raise ValueError("ambiguous or incorrect commitment")
            matched = True
    read(4)  # Locktime.
    if not matched or stream.read():
        raise ValueError("missing commitment or trailing coinbase bytes")


def verify_aux_proof(header, proof, expected_target, body_size):
    """Verify a mode-1 proof. The caller validates the profile, body and both histories."""
    if len(header) != HEADER.size or header[2] != 1:
        raise ValueError("invalid auxiliary header")
    fields = HEADER.unpack(header)
    if int.from_bytes(fields[8], "little") != expected_target:
        raise ValueError("unexpected target")
    if len(proof) < 85 or proof[4:36] != fields[6]:
        raise ValueError("missing parent or wrong Litecoin reference")
    size = unpack_from("<I", proof, 80)[0]
    check_coinbase_size(size)
    branch = proof[84 + size:]
    if not branch or branch[0] > 32 or len(branch) != 1 + 32 * branch[0]:
        raise ValueError("incomplete Merkle branch")
    check_aux_size(body_size, size, branch[0])
    coinbase = proof[84:84 + size]
    check_commitment(coinbase, fields[2], hash256(b"LIP7/id" + header))
    root = hash256(coinbase)
    for start in range(1, len(branch), 32):
        root = hash256(root + branch[start:start + 32])
    if root != proof[36:68]:
        raise ValueError("parent Merkle root")
    digest = scrypt(proof[:80])
    check_target(digest, expected_target)
    return digest


def verify_aux_fixture(block, accepted, transactions=(), expected_fees=0, *, combined_tx=None):
    """Check the expected body, stripped coinbase and branch in either fixture layout."""
    header = block[:HEADER.size]
    _, mode, reg, _, _, height, _, _, _, commitment, miner, fees, _ = HEADER.unpack(header)
    child_id = hash256(b"LIP7/id" + header)
    body = transaction_body(transactions)
    end = HEADER.size + len(body)
    if (mode != 1 or fees != expected_fees or (fees and miner == ZERO) or
            body != block[HEADER.size:end] or hash256(b"LIP7/tx" + body) != commitment):
        raise ValueError("unexpected auxiliary block")
    proof = block[end:]
    digest = verify_aux_proof(header, proof, LIMIT, len(body))
    size = unpack_from("<I", proof, 80)[0]
    coinbase = proof[84:84 + size]
    branch = proof[84 + size:]

    # Reconstruct the exact outputs expected from the pool's instructions.
    prefix = pack("<IB", 2, 1) + ZERO + b"\xff" * 4
    coinbase_input = b"\x03\x02" + pack("<H", height + 1) + b"\xff" * 4
    aux = bytes(8) + b"\x46\x6a\x44LIP7" + reg + child_id
    outputs = b"\x01" + aux
    if combined_tx is not None:
        # The ordinary transaction spends a 1 LTC synthetic witness output.
        payee = b"\x22\x00\x20" + miner
        vin = b"\x01" + b"\x06" * 32 + bytes(5) + b"\xff" * 4
        vout = b"\x01" + pack("<Q", 99_990_000) + payee
        if combined_tx != pack("<I", 2) + b"\x00\x01" + vin + vout + b"\x01\x01\x51" + bytes(4):
            raise ValueError("unexpected transparent transaction")
        fee = pack("<Q", 10_000) + payee
        retirement = bytes(8) + b"\x28\x6a\x26LIP5\x01\x02" + reg
        witness_root = hash256(ZERO + hash256(combined_tx))
        witness = bytes(8) + b"\x26\x6a\x24\xaa\x21\xa9\xed" + hash256(witness_root + ZERO)
        outputs = b"\x04" + fee + retirement + aux + witness
    if coinbase != prefix + coinbase_input + outputs + bytes(4):
        raise ValueError("unexpected coinbase commitment")
    if combined_tx is not None:
        txid = hash256(pack("<I", 2) + vin + vout + bytes(4))
        if branch != b"\x01" + txid:
            raise ValueError("unexpected transparent transaction branch")
    elif branch != b"\x00":
        raise ValueError("unexpected simple fixture branch")
    accepted.setdefault(child_id, work(LIMIT))
    return digest


def solve_example(prefix, width, target, *, above_target=False):
    """Solve at the easy v3 targets. Negative controls still meet the initial limit."""
    for i in range(1_000):
        candidate = prefix + i.to_bytes(width, "little")
        value = int.from_bytes(scrypt(candidate), "little")
        if (value > target) == above_target and value <= LIMIT:
            return candidate
    raise ValueError("no test solution")


def commitment_script(header):
    return b"\x6a\x44LIP7" + HEADER.unpack(header)[2] + hash256(b"LIP7/id" + header)


def stripped_coinbase(script_sig, outputs):
    """Short scriptSigs and output counts, with scripts up to the coinbase size limit."""
    def output(value, script):
        size = len(script)
        length = bytes([size]) if size < 253 else b"\xfd" + pack("<H", size)
        return pack("<Q", value) + length + script

    return (pack("<IB", 2, 1) + ZERO + b"\xff" * 4 + bytes([len(script_sig)]) + script_sig
            + b"\xff" * 4 + bytes([len(outputs)])
            + b"".join(output(value, script) for value, script in outputs)
            + bytes(4))


def mine_parent(header, coinbase, siblings=(), *, above_target=False):
    fields = HEADER.unpack(header)
    root = hash256(coinbase)
    for sibling in siblings:
        root = hash256(root + sibling)
    prefix = pack("<I", 0x20000000) + fields[6] + root + pack("<II", 1_700_008_090, 0x207fffff)
    parent = solve_example(prefix, 4, int.from_bytes(fields[8], "little"), above_target=above_target)
    return parent + pack("<I", len(coinbase)) + coinbase + bytes([len(siblings)]) + b"".join(siblings)


class MiningRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        vectors = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.blocks = {name: bytes.fromhex(data) for name, data in vectors["mining"].items()}
        cls.invalid = {item["object"]: bytes.fromhex(item["hex"]) for item in vectors["negative"]}
        cls.request = bytes.fromhex(vectors["withdrawal"]["request_tx"])
        cls.registration = bytes.fromhex(vectors["lifecycle"]["registration_id"])
        cls.retirement = bytes.fromhex(vectors["lifecycle"]["retirement_script"])

    def test_native_scrypt(self):
        block = self.blocks["native_block"]
        header, body = block[:HEADER.size], block[HEADER.size:]
        self.assertEqual(HEADER.size, 227)
        fields = HEADER.unpack(header)
        self.assertEqual(fields[2], self.registration)
        self.assertEqual(int.from_bytes(fields[8], "little"), LIMIT)
        self.assertEqual(body, pack("<II", 1, len(self.request)) + self.request)
        self.assertEqual(fields[9], hash256(b"LIP7/tx" + body))
        self.assertEqual(hash256(b"LIP7/id" + header), self.blocks["native_id"])
        self.assertEqual(verify_native(header, 1, LIMIT), self.blocks["native_scrypt"])
        with self.assertRaisesRegex(ValueError, "above target"):
            verify_native(self.invalid["native_block"][:HEADER.size], 1, LIMIT)
        with self.assertRaisesRegex(ValueError, "invalid native"):
            verify_native(header[:80], 1, LIMIT)

    def test_native_sha256d(self):
        # Synthetic SHA256d registration with an empty first block.
        header = HEADER.pack(1, 0, b"\x11" * 32, 1, b"\x22" * 32, 8089, b"\x33" * 32,
                             60, LIMIT.to_bytes(32, "little"), hash256(b"LIP7/tx" + bytes(4)), ZERO, 0, 1)
        digest = verify_native(header, 2, LIMIT)
        self.assertEqual(digest.hex(), "2adfe074906f179b8a2ee159f6b8e1175054a7e15a2b548d21ce05b240c9764f")
        exact = int.from_bytes(digest, "little")
        check_target(digest, exact)
        with self.assertRaisesRegex(ValueError, "above target"):
            check_target(digest, exact - 1)

    def test_replace_proof_without_double_counting(self):
        valid, broken = self.blocks["aux_block"], self.invalid["aux_block"]
        self.assertEqual(valid[:HEADER.size], broken[:HEADER.size])
        self.assertEqual(HEADER.unpack_from(valid)[4], self.blocks["native_id"])
        accepted = {}
        for _ in range(2):
            prior = accepted.copy()
            with self.assertRaisesRegex(ValueError, "incomplete Merkle branch"):
                verify_aux_fixture(broken, accepted)
            self.assertEqual(accepted, prior)
            self.assertEqual(verify_aux_fixture(valid, accepted), self.blocks["aux_parent_scrypt"])
            self.assertEqual(accepted, {self.blocks["aux_id"]: 2})
        self.assertEqual(work(LIMIT) + sum(accepted.values()), 4)

    def test_combined_coinbase_size(self):
        # Version, inputs, counts, outputs and locktime are already in the base size.
        extra_output = 8 + 1 + 70
        check_coinbase_size(65_457 + extra_output)
        with self.assertRaisesRegex(ValueError, "coinbase size"):
            check_coinbase_size(65_458 + extra_output)

    def test_combined_job_and_alternate_proof(self):
        accepted = {}
        combined = self.blocks["combined_block"]
        original = self.blocks["aux_fee_block"]
        end = HEADER.size + len(transaction_body([self.request]))
        self.assertEqual(combined[:end], original[:end])
        self.assertNotEqual(combined[end:], original[end:])
        self.assertIn(self.retirement, combined[end + 84:])
        transfer = self.blocks["combined_tx"]
        self.assertNotEqual(combined[-32:], hash256(transfer))  # The sibling is a txid.
        with self.assertRaisesRegex(ValueError, "parent Merkle root"):
            verify_aux_fixture(self.invalid["combined_block"], accepted, [self.request], 1_000, combined_tx=transfer)
        self.assertFalse(accepted)
        digest = verify_aux_fixture(combined, accepted, [self.request], 1_000, combined_tx=transfer)
        self.assertEqual(digest, self.blocks["combined_parent_scrypt"])
        verify_aux_fixture(original, accepted, [self.request], 1_000)
        self.assertEqual(accepted, {self.blocks["aux_fee_id"]: 2})

    def test_flexible_coinbase_and_rolled_extranonce(self):
        header, txs, _ = split_block(self.blocks["aux_block"])
        body_size = len(transaction_body(txs))
        script = commitment_script(header)
        other = b"\x6a\x44LIP7" + hash256(b"another registration") + hash256(b"another child")
        outputs = [(1_000, b"\x51"), (0, other), (0, self.retirement), (0, script)]
        siblings = (hash256(b"sibling"), hash256(b"next level"))
        roots = set()
        for sig in (b"\x01\x01", b"\x02\x9a\x1f\x01", b"\x02\x9a\x1f" + bytes(97)):
            proof = mine_parent(header, stripped_coinbase(sig, outputs), siblings)
            self.assertEqual(verify_aux_proof(header, proof, LIMIT, body_size), scrypt(proof[:80]))
            roots.add(proof[36:68])
        self.assertEqual(len(roots), 3)
        with self.assertRaisesRegex(ValueError, "Merkle root"):
            verify_aux_proof(header, proof[:-32] + ZERO, LIMIT, body_size)
        wrong = script[:-32] + ZERO
        for invalid in [outputs[:-1], outputs * 2, outputs + [(0, wrong)], [(1, script)],
                        [(0, wrong)], [(0, script + b"\x00")]]:
            proof = mine_parent(header, stripped_coinbase(b"\x02\x9a\x1f", invalid), siblings)
            with self.assertRaisesRegex(ValueError, "commitment"):
                verify_aux_proof(header, proof, LIMIT, body_size)

    def test_coinbase_serialization(self):
        header = self.blocks["aux_block"][:HEADER.size]
        outputs = [(0, commitment_script(header))]
        cb = stripped_coinbase(b"\x02\x9a\x1f", outputs)
        # Include a separate 253-byte script using its shortest CompactSize length.
        large = cb[:49] + b"\x02" + bytes(8) + b"\xfd\xfd\x00" + bytes(253) + cb[50:]
        verify_aux_proof(header, mine_parent(header, large), LIMIT, 4)
        for malformed in [stripped_coinbase(bytes(n), outputs) for n in (1, 101)] + [
                cb[:4] + b"\xfd\x01\x00" + cb[5:], cb[:4] + b"\x00\x01" + cb[4:],
                cb[:5] + b"\x01" + cb[6:], cb[:-1], cb + b"\x00",
                cb[:58] + b"\xfd\x46\x00" + cb[59:]]:
            with self.assertRaises(ValueError):
                verify_aux_proof(header, mine_parent(header, malformed), LIMIT, 4)

    def test_complete_auxiliary_size(self):
        combined = self.blocks["combined_block"]
        body_size = len(transaction_body([self.request]))
        proof = combined[HEADER.size + body_size:]
        coinbase_size = unpack_from("<I", proof, 80)[0]
        depth = proof[84 + coinbase_size]
        self.assertEqual((coinbase_size, depth, len(proof)), (272, 1, 389))
        self.assertEqual(check_aux_size(body_size, coinbase_size, depth), len(combined))
        # The two budgets below include all transaction count and length fields.
        for size, levels, capacity in [(coinbase_size, depth, 3_999_384), (65_536, 32, 3_933_128)]:
            self.assertEqual(check_aux_size(capacity, size, levels), 4_000_000)
            with self.assertRaisesRegex(ValueError, "sidechain block size"):
                check_aux_size(capacity + 1, size, levels)
        with self.assertRaisesRegex(ValueError, "coinbase size"):
            check_aux_size(4, 65_537, 1)
        with self.assertRaisesRegex(ValueError, "branch depth"):
            check_aux_size(4, 272, 33)

    def test_auxiliary_framing_at_byte_limit(self):
        # V3 account actions cannot fill 4 MB. Use opaque, distinct payloads to
        # check the actual framing and proof, without claiming valid account actions.
        prefix = tuple(bytes([i]) * 100_000 for i in range(39))
        used = len(transaction_body(prefix)) + 4  # Include the final length field.
        for size, depth, capacity in [(272, 1, 3_999_384), (65_536, 32, 3_933_128)]:
            siblings = tuple(hash256(bytes([i])) for i in range(depth))
            for extra in (0, 1):
                txs = prefix + (bytes(capacity + extra - used),)
                body = transaction_body(txs)
                fields = list(HEADER.unpack_from(self.blocks["aux_block"]))
                fields[9] = hash256(b"LIP7/tx" + body)
                header = HEADER.pack(*fields)
                sig = b"\x02\x9a\x1f"
                outputs = [(0, commitment_script(header))]
                # The padding output includes its value and CompactSize length.
                padding = size - len(stripped_coinbase(sig, outputs)) - 8
                script_size = padding - (1 if padding <= 253 else 3)
                coinbase = stripped_coinbase(sig, outputs + [(0, b"\x6a" + bytes(script_size - 1))])
                self.assertEqual(len(coinbase), size)
                proof = mine_parent(header, coinbase, siblings)
                block = header + body + proof
                self.assertEqual(len(block), 4_000_000 + extra)
                if extra:
                    with self.assertRaisesRegex(ValueError, "sidechain block size"):
                        split_block(block)
                    with self.assertRaisesRegex(ValueError, "sidechain block size"):
                        verify_aux_proof(header, proof, LIMIT, len(body))
                else:
                    self.assertEqual(split_block(block), (header, txs, proof))
                    verify_aux_proof(header, proof, LIMIT, len(body))

    def test_transaction_count_below_byte_limit(self):
        import check_vectors as wire

        # A sequence of zero-fee, one-litoshi transfers back to the funded owner.
        key = wire.test_key(1)
        payload = b"\x00" + wire.program(key) + pack("<Q", 1)
        extended = os.getenv("LIP_EXTENDED_TESTS") == "1"
        if extended:
            # The reference signer also verifies every individual signature.
            transfers = tuple(wire.signed(key, self.registration, i, 0, payload) for i in range(10_001))
        else:
            # Only framing and unique IDs matter here. Reuse opaque signature
            # bytes while changing the sequence after version, registration and key.
            sample = wire.signed(key, self.registration, 0, 0, payload)
            offset = 1 + 32 + 33
            transfers = tuple(sample[:offset] + pack("<Q", i) + sample[offset + 8:] for i in range(10_001))
        for count in (10_000, 10_001):
            txs = transfers[:count]
            body = transaction_body(txs)
            fields = list(HEADER.unpack_from(self.blocks["native_block"]))
            fields[9] = hash256(b"LIP7/tx" + body)
            fields[11] = 0
            header = solve_example(HEADER.pack(*fields)[:-8], 8, LIMIT)
            block = header + body
            self.assertLess(len(block), 4_000_000)
            if count == 10_000:
                self.assertEqual(split_block(block), (header, txs, b""))
                verify_native(header, 1, LIMIT)
                if extended:
                    from test_accounts import Accounts

                    owner = wire.program(key)
                    state = Accounts(self.registration, fields[4], fields[5], owner, 100 * wire.COIN)
                    child = state.connect(header, txs)
                    self.assertEqual(child.sequence[owner], count)
                    self.assertEqual(child.available, state.available)
                    self.assertFalse(child.immature)
            else:
                with self.assertRaisesRegex(ValueError, "transaction count"):
                    split_block(block)

    def test_epoch_and_retarget_bounds(self):
        self.assertEqual(next_target(60, LIMIT, {}), LIMIT)
        self.assertEqual(next_target(62, LIMIT, {}), LIMIT)
        for elapsed, expected in [(59, 25), (885, 25), (3540, 100), (14160, 400), (14161, 400)]:
            with self.subTest(elapsed=elapsed):
                self.assertEqual(next_target(61, 100, {1: 60, 60: 60 + elapsed}), expected)
        self.assertEqual(next_target(121, 1, {61: 60, 120: 119}), 1)
        self.assertEqual(next_target(61, LIMIT, {1: 60, 60: 14220}), LIMIT)
        self.assertEqual(next_target(61, LIMIT, {1: 60, 60: 1830}), LIMIT // 2)

    def test_wide_work_and_tie_order(self):
        self.assertEqual(work(2**256 - 1), 1)
        self.assertEqual(2 * work(1), 2**256)
        self.assertLess((2**32 - 1) * work(1), 2**288)
        first, second = bytes(31) + b"\xff", b"\x01" + bytes(31)
        tips = {second: 2 * work(LIMIT), first: 2 * work(LIMIT)}
        self.assertEqual(min(tips, key=lambda tip: (-tips[tip], tip)), first)
        tips[second] += work(LIMIT)
        self.assertEqual(min(tips, key=lambda tip: (-tips[tip], tip)), second)

    def test_reward_maturity_and_reorg(self):
        fields = HEADER.unpack_from(self.blocks["native_block"])
        height, reward = fields[3], fields[11]
        self.assertEqual(reward, 1000)
        reward_id = hash256(b"LIP7/reward" + self.blocks["native_id"])
        self.assertEqual(reward_id, self.blocks["reward_id"])
        credits = {reward_id: (height, reward)}

        def available(at):
            return sum(value for earned, value in credits.values() if at >= earned + 100)

        self.assertEqual(available(height + 99), 0)
        self.assertEqual(available(height + 100), reward)
        del credits[reward_id]
        self.assertEqual(available(height + 100), 0)
        credits[b"replacement"] = (height + 1, reward)
        self.assertEqual(available(height + 100), 0)
        self.assertEqual(available(height + 101), reward)


class RetirementRules(unittest.TestCase):
    old = b"\x11" * 32
    successor = b"\x22" * 32
    closed = b"\x33" * 32
    reused = b"\x44" * 32

    def child(self, reg, height, reference, mode=0, body=bytes(4), fees=0):
        return HEADER.pack(1, mode, reg, 101, b"\x55" * 32, height, reference, 6060,
                           LIMIT.to_bytes(32, "little"), hash256(b"LIP7/tx" + body),
                           b"\x66" * 32, fees, 0)

    def test_closing_block_must_be_empty_and_reconciled(self):
        context = self.old, {100: self.closed}, {self.old: 100}
        closing = self.child(self.old, 100, self.closed)
        self.assertEqual(lifecycle_status(closing, *context, (0, 0, 0)), "eligible")
        for balances in [(1, 0, 0), (0, 1, 0), (1, 0, 1)]:
            self.assertEqual(lifecycle_status(closing, *context, balances), "recover")
        for kwargs in ({"fees": 1}, {"body": pack("<II", 1, 1) + b"\x01"}):
            invalid = self.child(self.old, 100, self.closed, **kwargs)
            self.assertEqual(lifecycle_status(invalid, *context, (0, 0, 0)), "reject")

    def test_slot_reuse_preserves_original_registration(self):
        # The same slot now has a new registration with a funded, open peg.
        context = {9000: self.reused}, {self.old: 100}
        native = self.child(self.old, 9000, self.reused)
        auxiliary = self.child(self.old, 9000, self.reused, mode=1)
        for empty in (native, auxiliary):
            self.assertEqual(lifecycle_status(empty, self.old, *context, (0, 0, 0)), "eligible")
            self.assertEqual(lifecycle_status(empty, self.successor, *context, (0, 0, 0)), "reject")
        self.assertEqual(lifecycle_status(auxiliary, self.old, *context, (0, 0, 0), aux_enabled=False), "reject")
        new = self.child(self.successor, 9000, self.reused)
        self.assertEqual(lifecycle_status(new, self.successor, *context, (100, 0, 0)), "eligible")
        self.assertEqual(lifecycle_status(new, self.old, *context, (0, 0, 0)), "reject")

    def test_reorg_restores_funded_peg(self):
        prior = self.child(self.old, 100, self.closed)
        replacement = b"\x77" * 32
        # The payment and closure disappeared. Restore the live reservation.
        state = self.old, {100: replacement}, {}, (100, 0, 100)
        self.assertEqual(lifecycle_status(prior, *state), "defer")
        self.assertEqual(lifecycle_status(self.child(self.old, 100, replacement), *state), "eligible")
        # Reconsider the same candidate when its Litecoin reference returns.
        restored = self.old, {100: self.closed}, {self.old: 100}, (0, 0, 0)
        self.assertEqual(lifecycle_status(prior, *restored), "eligible")


if __name__ == "__main__":
    unittest.main()
