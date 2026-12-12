#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Time full regtest blocks on two disconnected nodes using identical serialized inputs."""

import csv
import ctypes
import os
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from feature_pq import FEE, SCHEMES, VERSION, Signer, payment  # noqa: E402
from test_framework.blocktools import (  # noqa: E402
    COINBASE_MATURITY, MAX_BLOCK_SIGOPS_WEIGHT, add_witness_commitment, create_block, create_coinbase,
)
from test_framework.key import compute_xonly_pubkey, sign_schnorr  # noqa: E402
from test_framework.messages import MAX_BLOCK_WEIGHT, CTxOut, ser_compact_size  # noqa: E402
from test_framework.script import SIGHASH_DEFAULT, TaprootSignatureHash  # noqa: E402
from test_framework.script_util import program_to_witness_script  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402

THREADS = (1, 4)
BLOCK_VERSION = 0x20000000


class Taproot:
    """Supply the classical key-path baseline with the same 34-byte destination."""

    name = "Taproot"
    weight = 444
    cost = 0

    def __init__(self):
        self.secret = os.urandom(32)
        self.program = compute_xonly_pubkey(self.secret)[0]

    def witness(self, tx, spent, index):
        digest = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=index)
        return [sign_schnorr(self.secret, digest)]


def fill_block(height, pattern):
    """Repeat the spending pattern until the next payment exceeds either consensus budget."""
    block = create_block(1, create_coinbase(height), version=BLOCK_VERSION)
    add_witness_commitment(block)
    weight = block.get_weight()
    cost = 0
    plan = []
    while True:
        signer = pattern[len(plan) % len(pattern)]
        count = 1 + len(plan)
        prefix = len(ser_compact_size(count + 1)) - len(ser_compact_size(count))
        added = signer.weight + 4 * prefix
        if weight + added > MAX_BLOCK_WEIGHT:
            return plan, weight, cost, "weight"
        if cost + signer.cost > MAX_BLOCK_SIGOPS_WEIGHT:
            return plan, weight, cost, "sigops"
        plan.append(signer)
        cost += signer.cost
        weight += added


def connect_time(node, block, raw):
    """Extract the node's ConnectTip measurement, excluding signing and RPC serialization."""
    assert_equal(node.getrawmempool(), [])
    offset = node.debug_log_bytes()
    assert_equal(node.submitblock(raw), None)
    assert_equal(node.getbestblockhash(), block.hash)
    with node.debug_log_path.open("rb") as log:
        log.seek(offset)
        part = log.read().decode("utf-8")
    times = re.findall(r"Connect total: ([0-9.]+)ms", part)
    assert_equal(len(times), 1)
    assert f"Verify {len(block.vtx) - 1} txins:" in part
    return times[0]


class BlockBenchmark(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))
        parser.add_argument("--results", type=Path, required=True, help="Destination CSV for raw paired times")
        parser.add_argument("--rounds", type=int, default=3, choices=range(1, 11))

    def set_test_params(self):
        self.num_nodes = len(THREADS)
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-debug=bench", f"-par={n}"] for n in THREADS]

    def setup_network(self):
        self.setup_nodes()

    def extend(self, coinbase, payments=None):
        """Construct one shared block without sending its transactions to the mempool."""
        self.height += 1
        block = create_block(self.tip, coinbase, self.start_time + self.height,
                             version=BLOCK_VERSION, txlist=payments)
        if payments:
            add_witness_commitment(block)
        block.solve()
        self.tip = block.sha256
        if not payments:
            raw = block.serialize().hex()
            for node in self.nodes:
                assert_equal(node.submitblock(raw), None)
        return block

    def run_test(self):
        if not self.options.oqs_lib:
            raise RuntimeError("Set LTC_REGTEST_OQS_LIB to the pinned liboqs shared library")
        library = ctypes.CDLL(str(Path(self.options.oqs_lib).resolve()))
        library.OQS_version.restype = ctypes.c_char_p
        assert_equal(library.OQS_version(), b"0.17.0")
        library.OQS_init()
        try:
            self.measure(library)
        finally:
            library.OQS_destroy()

    def measure(self, library):
        taproot = Taproot()
        schemes = [Signer(library, scheme, hybrid) for scheme in SCHEMES for hybrid in (False, True)]
        patterns = [(signer.name, [signer]) for signer in schemes + [taproot]]
        patterns.append(("Mixed", [item for signer in schemes for item in (taproot, signer)]))
        schedule = []
        for i in range(self.options.rounds):
            offset = i % len(patterns)
            for name, pattern in patterns[offset:] + patterns[:offset]:
                schedule.append((i + 1, name, pattern))

        self.height = 0
        self.tip = int(self.nodes[0].getbestblockhash(), 16)
        self.start_time = int(time.time()) - 1000
        funded = []
        for number, name, pattern in schedule:
            height = self.height + 1
            plan, weight, cost, limit = fill_block(height + len(schedule) + COINBASE_MATURITY, pattern)
            coinbase = create_coinbase(height)
            value = coinbase.vout[0].nValue // len(plan)
            assert value > FEE
            coinbase.vout = [
                CTxOut(value, program_to_witness_script(1 if signer is taproot else VERSION, signer.program))
                for signer in plan
            ]
            coinbase.rehash()
            self.extend(coinbase)
            funded.append((number, name, plan, coinbase, weight, cost, limit))
        for _ in range(COINBASE_MATURITY):
            self.extend(create_coinbase(self.height + 1))

        with self.options.results.open("x", encoding="ascii", newline="") as output:
            writer = csv.writer(output, lineterminator="\n")
            writer.writerow(["round", "scheme", "payments", "taproot", "bytes", "weight_WU",
                             "sigops", "limit", "par1_ms", "par4_ms", "block_hash"])
            for index, (number, name, plan, source, weight, cost, limit) in enumerate(funded):
                self.log.info("Round %d, signing %d %s payments", number, len(plan), name)
                payments = [payment(source, [n], [signer], 1) for n, signer in enumerate(plan)]
                block = self.extend(create_coinbase(self.height + 1), payments)
                assert_equal(block.get_weight(), weight)
                assert weight <= MAX_BLOCK_WEIGHT and cost <= MAX_BLOCK_SIGOPS_WEIGHT
                raw = block.serialize().hex()
                order = self.nodes if index % 2 == 0 else self.nodes[::-1]
                times = {node.index: connect_time(node, block, raw) for node in order}
                writer.writerow([number, name, len(plan), plan.count(taproot), len(raw) // 2, weight,
                                 cost, limit, times[0], times[1], block.hash])
                output.flush()
                self.log.info("%s, %d WU, %d sigops, %s / %s ms", name, weight, cost, times[0], times[1])


if __name__ == "__main__":
    BlockBenchmark().main()
