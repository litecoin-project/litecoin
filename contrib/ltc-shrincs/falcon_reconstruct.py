#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Measure Falcon public-key reconstruction with distinct v5 hybrid keys on regtest."""

import hashlib
import json
import os
from pathlib import Path
import re
import time

from groups import GROUP, group_proof, hybrid_script
from bench_blocks import BlockBenchmark, THREADS
from restore import SUITES, load_library
from feature_pq import FEE, PQTest, Signer
from test_framework.blocktools import COINBASE_MATURITY, create_coinbase
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script
from test_framework.util import assert_equal

N, Q = 512, 12289
RECOVER = b"\x84"
SIZES = (1, 2, 4, 8, 16, 32)
MODES = ("full", "recover")
# Evaluate s2 at the roots of x^512 + 1 in the base field.
ROOTS = [pow(10302, 2 * i + 1, Q) for i in range(N)]


def singular(poly):
    """Check for a zero evaluation with recursive even/odd polynomial splitting."""
    def evaluate(values, points):
        if len(values) == 1:
            return [values[0] % Q]
        half = len(points) // 2
        squares = [(p * p) % Q for p in points[:half]]
        even = evaluate(values[::2], squares)
        odd = evaluate(values[1::2], squares)
        return [(a + sign * b * p) % Q for sign in (1, -1) for a, b, p in zip(even, odd, points[:half])]

    return 0 in evaluate(poly, ROOTS)


def multiply(a, b):
    """Independent negacyclic product using carry-free 40-bit integer limbs."""
    def pack(poly):
        return int.from_bytes(b"".join((x % Q).to_bytes(5, "little") for x in poly), "little")

    assert N * (Q - 1) ** 2 < 2**40
    raw = (pack(a) * pack(b)).to_bytes(2 * N * 5, "little")
    linear = [int.from_bytes(raw[i:i + 5], "little") for i in range(0, len(raw), 5)]
    return [(linear[i] - linear[i + N]) % Q for i in range(N)]


def challenge(nonce, message):
    """Sample the pinned Falcon hash-to-point polynomial with Python SHAKE256."""
    raw = hashlib.shake_256(nonce + message).digest(2 * (N + 205))
    words = [int.from_bytes(raw[i:i + 2], "big") for i in range(0, len(raw), 2)]
    point = [v % Q for v in words if v < 5 * Q][:N]
    assert_equal(len(point), N)
    return point


def decompress(signature):
    """Read the padded s2 vector produced by liboqs."""
    assert len(signature) == 666 and signature[0] == 0x39
    bits = "".join(f"{n:08b}" for n in signature[41:])
    offset = 0
    values = []
    for _ in range(N):
        end = bits.index("1", offset + 8)
        magnitude = int(bits[offset + 1:offset + 8], 2) + 128 * (end - offset - 8)
        assert magnitude <= 2047 and (magnitude or bits[offset] == "0")
        values.append(-magnitude if bits[offset] == "1" else magnitude)
        offset = end + 1
    assert "1" not in bits[offset:]
    return values


def compress(poly):
    """Encode the centered s1 coefficients with minimal zero padding."""
    chunks = []
    for x in poly:
        z = x if x <= Q // 2 else x - Q
        high, low = divmod(abs(z), 128)
        chunks.append(str(int(z < 0)) + f"{low:07b}" + "0" * high + "1")
    bits = "".join(chunks)
    bits += "0" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def proof(signature, public, message):
    """Derive auxiliary data entirely from the existing public key and signature."""
    s2 = decompress(signature)
    if singular(s2):
        return public
    return auxiliary(signature, public, message, s2)


def auxiliary(signature, public, message, s2):
    """Compute s1 even in the singular control, where it cannot uniquely identify h."""
    assert len(public) == 897 and public[0] == 9
    packed = int.from_bytes(public[1:], "big")
    h = [(packed >> (14 * i)) & 16383 for i in reversed(range(N))]
    assert max(h) < Q
    point = challenge(signature[1:41], message)
    s1 = [(c - z) % Q for c, z in zip(point, multiply(h, s2))]
    assert sum(min(z, Q - z) ** 2 for z in s1) + sum(z * z for z in s2) <= 34034726
    data = compress(s1)
    assert 576 <= len(data) <= 705
    return data


def destination(key, mode):
    if mode == "full":
        return hybrid_script(key, GROUP)
    assert mode == "recover"
    program = TaggedHash("Litecoin/Regtest/PQ/GroupKey", RECOVER + key.key[1:] + key.xonly)
    return program_to_witness_script(GROUP, program)


def witness(tx, spent, index, key):
    """Keep both standard signatures and replace only the transmitted Falcon public key."""
    digest = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=index)
    message = TaggedHash("Litecoin/Regtest/PQ/GroupSpend", spent[index].scriptPubKey[2:] + digest)
    stack = key.sign_message(message)
    start = time.perf_counter_ns()
    stack[1] = RECOVER + proof(stack[0], key.key[1:], message)
    return stack, (time.perf_counter_ns() - start) // 1000


class ReconstructionTest(BlockBenchmark):
    def set_test_params(self):
        super().set_test_params()
        for args in self.extra_args:
            args.append("-acceptnonstdtxn=0")

    def add_options(self, parser):
        parser.add_argument("--rounds", type=int, default=16, choices=range(1, 17))
        parser.add_argument("--report", type=Path, required=True, help="New public JSON report")

    def funding(self, keys, mode):
        coinbase = create_coinbase(self.height + 1)
        coinbase.vout = [CTxOut(COIN // 10, destination(key, mode)) for key in keys]
        assert_equal(len({bytes(out.scriptPubKey) for out in coinbase.vout}), len(keys))
        coinbase.rehash()
        self.extend(coinbase)
        return coinbase

    def payment(self, source, mode, start, keys):
        count = len(keys)
        spent = source.vout[start:start + count]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(source.sha256, start + i)) for i in range(count)]
        tx.vout = [CTxOut(sum(out.nValue for out in spent) - count * FEE, self.receiver)]
        tx.wit.vtxinwit = [CTxInWitness() for _ in keys]
        sizes, elapsed = [], []
        for i, key in enumerate(keys):
            assert_equal(spent[i].scriptPubKey, destination(key, mode))
            if mode == "full":
                stack = group_proof(tx, spent, i, key)
            else:
                stack, us = witness(tx, spent, i, key)
                elapsed.append(us)
            sizes.append(len(stack[1]) - 1)
            tx.wit.vtxinwit[i].scriptWitness.stack = stack
        tx.rehash()
        cost = (33 if mode == "full" else 65) * count
        weight = 214 + count * 1833 - sum(897 - size for size in sizes)
        assert_equal(tx.get_weight(), weight)
        row = {"mode": mode, "inputs": count, "sizes": sizes, "encode_us": elapsed, "txid": tx.hash,
               "weight": weight, "vsize": tx.get_vsize(), "sigops": cost, "policy_vsize": max(tx.get_vsize(), 5 * cost)}
        return tx, row

    def reject(self, tx, block=False):
        PQTest.reject(self, tx, block)
        self.rejected += 1
        self.invalid_blocks += int(block)

    def controls(self, source, key):
        """Force both encoding branches on one disposable input outside the measured sample."""
        samples = {}
        for _ in range(512):
            tx, row = self.payment(source, "recover", 0, [key])
            samples[row["sizes"][0] == 897] = tx
            if len(samples) == 2:
                break
        assert_equal(len(samples), 2)
        spent = source.vout
        vectors = []
        for full, tx in samples.items():
            raw = tx.serialize().hex()
            for node in self.nodes:
                result = node.testmempoolaccept([raw])[0]
                assert result["allowed"], result
            original = tx.wit.vtxinwit[0].scriptWitness.stack
            sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=0)
            message = TaggedHash("Litecoin/Regtest/PQ/GroupSpend", spent[0].scriptPubKey[2:] + sighash)
            vectors.append({"fallback": full, "falcon_public_key": key.key[1:].hex(), "message": message.hex(),
                            "sighash": sighash.hex(), "prevout": spent[0].serialize().hex(), "transaction": raw})
            for index in range(4):
                bad = CTransaction(tx)
                part = original[index]
                bad.wit.vtxinwit[0].scriptWitness.stack[index] = part[:-1] + bytes([part[-1] ^ 1])
                self.reject(bad, block=index == 1)
            for data in (original[1][:-1], original[1] + b"\0", b"\x82" + original[1][1:], RECOVER + bytes(576)):
                bad = CTransaction(tx)
                bad.wit.vtxinwit[0].scriptWitness.stack[1] = data
                self.reject(bad)
            opposite = auxiliary(original[0], key.key[1:], message, decompress(original[0])) if full else key.key[1:]
            bad = CTransaction(tx)
            bad.wit.vtxinwit[0].scriptWitness.stack[1] = RECOVER + opposite
            self.reject(bad, block=True)
        self.log.info("Both encodings verified, noncanonical alternatives refused in both directions")
        return vectors

    def submit(self, txs, rows, rnd):
        """Measure connection on two isolated nodes with no mempool entry for the block."""
        block = self.extend(create_coinbase(self.height + 1), txs)
        raw = block.serialize().hex()
        measurements = {}
        # Alternate which peer submits first independently of the mode order.
        order = self.nodes if rnd % 4 < 2 else self.nodes[::-1]
        for node in order:
            assert_equal(node.getrawmempool(), [])
            offset = node.debug_log_bytes()
            assert_equal(node.submitblock(raw), None)
            assert_equal(node.getbestblockhash(), block.hash)
            with node.debug_log_path.open("rb") as log:
                log.seek(offset)
                matches = re.findall(r"Connect total: ([0-9.]+)ms", log.read().decode("utf-8"))
            assert_equal(len(matches), 1)
            measurements[str(THREADS[node.index])] = float(matches[0])
        return {"block": block.hash, "timed": bool(rnd), "connect_ms": measurements, "transactions": rows}

    def run_test(self):
        if not __debug__:
            raise RuntimeError("Enable assertions")
        lib = load_library(os.environ["LTC_REGTEST_OQS_LIB"])
        self.start_time = int(time.time()) - 1000
        self.tip = int(self.nodes[0].getbestblockhash(), 16)
        self.height = self.rejected = self.invalid_blocks = 0
        self.receiver = program_to_witness_script(1, compute_xonly_pubkey((12).to_bytes(32, "big"))[0])
        control = Signer(lib, SUITES[1], True)
        anchor = self.funding([control], "recover")
        batches = []
        for i in range(self.options.rounds + 1):
            keys = [Signer(lib, SUITES[1], True) for _ in range(64 if i else sum(SIZES))]
            modes = MODES if i % 2 == 0 else MODES[::-1]
            batches.append((keys, [(mode, self.funding(keys, mode)) for mode in modes]))
        for _ in range(COINBASE_MATURITY):
            self.extend(create_coinbase(self.height + 1))
        vectors = self.controls(anchor, control)
        records = []
        for rnd, (keys, sources) in enumerate(batches):
            for mode, source in sources:
                txs, rows = [], []
                start = 0
                for count in ((32, 32) if rnd else SIZES):
                    tx, row = self.payment(source, mode, start, keys[start:start + count])
                    if not rnd:
                        for node in self.nodes:
                            result = node.testmempoolaccept([tx.serialize().hex()])[0]
                            assert result["allowed"], result
                            assert_equal(result["vsize"], row["policy_vsize"])
                        if mode == "recover" and count == 8:
                            bad = CTransaction(tx)
                            bad.wit.vtxinwit[1].scriptWitness.stack = []
                            self.reject(bad, block=True)
                            bad = CTransaction(tx)
                            bad.wit.vtxinwit[0], bad.wit.vtxinwit[1] = bad.wit.vtxinwit[1], bad.wit.vtxinwit[0]
                            self.reject(bad)
                    txs.append(tx)
                    rows.append(row)
                    start += count
                result = self.submit(txs, rows, rnd)
                result["round"] = rnd
                records.append(result)
                self.log.info("Round %d %s, %d inputs, %d vB", rnd, mode, start, sum(r["vsize"] for r in rows))
        report = {"controls": vectors, "blocks": records, "rejected": self.rejected, "invalid_blocks": self.invalid_blocks}
        with self.options.report.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
            file.write("\n")


if __name__ == "__main__":
    ReconstructionTest().main()
