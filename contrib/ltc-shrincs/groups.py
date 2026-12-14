#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare individual and shared hybrid proofs on an isolated regtest chain."""

import csv
import os
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from restore import SUITES, VERSION, load_library
from feature_pq import PQTest, Signer
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.blocktools import COINBASE_MATURITY, NORMAL_GBT_REQUEST_PARAMS, create_block, create_coinbase
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

GROUP = 5


def hybrid_script(signer, version):
    """Use a separate commitment for the two grouped hybrid suites."""
    if version == VERSION:
        return program_to_witness_script(version, signer.program)
    if version != GROUP or signer.key[0] not in (0x81, 0x82):
        raise ValueError("Unsupported grouped suite")
    program = TaggedHash("Litecoin/Regtest/PQ/GroupKey", signer.key + signer.xonly)
    return program_to_witness_script(GROUP, program)


def group_proof(tx, spent, index, signer):
    """Sign every outpoint, amount, script, sequence and output at the run's first index."""
    digest = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=index)
    message = TaggedHash("Litecoin/Regtest/PQ/GroupSpend", spent[index].scriptPubKey[2:] + digest)
    return signer.sign_message(message)


def first_in_run(spent, index):
    return index == 0 or spent[index].scriptPubKey != spent[index - 1].scriptPubKey


def authorize(tx, spent, keys):
    """Sign one full proof per v4 input or contiguous v5 script run."""
    assert_equal(len(tx.vin), len(spent), len(keys))
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    for i, (version, signer) in enumerate(keys):
        if spent[i].scriptPubKey != hybrid_script(signer, version):
            raise ValueError("Previous script differs from signing key")
        if version == VERSION:
            stack = signer.witness(tx, spent, i)
        elif first_in_run(spent, i):
            stack = group_proof(tx, spent, i, signer)
        else:
            continue
        tx.wit.vtxinwit[i].scriptWitness.stack = stack
    tx.rehash()


def shapes():
    """Control for both the number of keys and their order."""
    for count in (1, 2, 4, 8, 16, 32):
        yield "same", [0] * count
    yield "distinct", list(range(8))
    yield "two runs", [0] * 4 + [1] * 4
    yield "alternating", [0, 1] * 4


class GroupTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0", f"-par={n}"] for n in (1, 3)]

    def add_options(self, parser):
        parser.add_argument("--report", type=Path, help="New CSV for measured sizes and signing times")

    def reject(self, tx, block=False):
        PQTest.reject(self, tx, block)
        self.rejections += 1
        self.invalid_blocks += int(block)

    def mutations(self, tx, spent, keys, shape):
        """Check boundaries between runs and both domains against mempool and block rules."""
        if shape == "two runs":
            bad = CTransaction(tx)
            bad.wit.vtxinwit[4].scriptWitness.stack = []
            self.reject(bad, block=True)
            bad = CTransaction(tx)
            bad.wit.vtxinwit[4].scriptWitness.stack = bad.wit.vtxinwit[0].scriptWitness.stack
            self.reject(bad)
            return
        if shape == "alternating":
            bad = CTransaction(tx)
            bad.wit.vtxinwit[2].scriptWitness.stack = []
            self.reject(bad)
            return
        if shape != "same" or len(keys) != 8:
            return

        bad = CTransaction(tx)
        bad.wit.vtxinwit[0].scriptWitness.stack = []
        # Keep a nonempty witness so the transaction still uses witness serialization.
        bad.wit.vtxinwit[1].scriptWitness.stack = [b"x"]
        self.reject(bad, block=True)
        for i in (0, 2):
            bad = CTransaction(tx)
            stack = bad.wit.vtxinwit[0].scriptWitness.stack
            stack[i] = bytes([stack[i][0] ^ 1]) + stack[i][1:]
            self.reject(bad, block=True)
        bad = CTransaction(tx)
        bad.wit.vtxinwit[1].scriptWitness.stack = group_proof(tx, spent, 1, keys[1][1])
        self.reject(bad, block=True)
        bad = CTransaction(tx)
        bad.wit.vtxinwit[0].scriptWitness.stack = keys[0][1].witness(tx, spent, 0)
        self.reject(bad)
        bad = CTransaction(tx)
        bad.wit.vtxinwit[0].scriptWitness.stack = bad.wit.vtxinwit[0].scriptWitness.stack[:2]
        self.reject(bad)
        bad = CTransaction(tx)
        bad.vout[0].nValue -= 1
        bad.rehash()
        self.reject(bad)
        bad = CTransaction(tx)
        bad.vout[0].scriptPubKey = spent[0].scriptPubKey
        bad.rehash()
        self.reject(bad)
        bad = CTransaction(tx)
        bad.vin[1], bad.vin[2] = bad.vin[2], bad.vin[1]
        bad.rehash()
        self.reject(bad)
        bad = CTransaction(tx)
        wrong = list(spent)
        wrong[-1] = CTxOut(spent[-1].nValue + 1, spent[-1].scriptPubKey)
        authorize(bad, wrong, keys)
        self.reject(bad)
        bad = CTransaction(tx)
        bad.vin[-1].nSequence += 1
        bad.rehash()
        self.reject(bad)

    def run_test(self):
        if not __debug__:
            raise RuntimeError("Enable assertions for this experiment")
        library = load_library(os.environ["LTC_REGTEST_OQS_LIB"])
        node, peer = self.nodes
        self.rejections = self.invalid_blocks = 0
        source = create_coinbase(1)
        source.vout = []
        cases = []
        for scheme in SUITES:
            signers = [Signer(library, scheme, True) for _ in range(8)]
            for shape, layout in shapes():
                for version in (VERSION, GROUP):
                    start = len(source.vout)
                    keys = [(version, signers[k]) for k in layout]
                    source.vout.extend(CTxOut(COIN // 20, hybrid_script(key, version)) for _, key in keys)
                    cases.append((scheme[1], shape, start, keys))
        source.rehash()
        first = create_block(int(node.getbestblockhash(), 16), source, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.generatetoaddress(node, COINBASE_MATURITY, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        peer.setnetworkactive(False)
        # No v5 output has been spent. With the opt-in rule off, relay rejects unknown inputs.
        probe = CTransaction()
        probe.vin = [CTxIn(COutPoint(source.sha256, 1))]
        probe.vout = [CTxOut(source.vout[1].nValue - 20000, source.vout[0].scriptPubKey)]
        authorize(probe, [source.vout[1]], cases[1][3])
        self.restart_node(0, ["-acceptnonstdtxn=0"])
        result = node.testmempoolaccept([probe.serialize().hex()])[0]
        assert_equal(result["reject-reason"], "bad-txns-nonstandard-inputs")
        self.restart_node(0)
        assert node.testmempoolaccept([probe.serialize().hex()])[0]["allowed"]
        self.log.info("Default relay rejected v5, enabled relay accepted the same spend")
        dest = program_to_witness_script(1, compute_xonly_pubkey((11).to_bytes(32, "big"))[0])
        costs = {}
        rows = []
        for name, shape, start, keys in cases:
            version = keys[0][0]
            spent = source.vout[start:start + len(keys)]
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(source.sha256, start + k)) for k in range(len(keys))]
            tx.vout = [CTxOut(sum(out.nValue for out in spent) - 20000 * len(keys), dest)]
            times = []
            for _ in range(3):
                begin = perf_counter_ns()
                authorize(tx, spent, keys)
                times.append((perf_counter_ns() - begin) // 1000)
            if version == GROUP:
                self.mutations(tx, spent, keys, shape)
            count = len(keys)
            proofs = count if version == VERSION else sum(first_in_run(spent, i) for i in range(count))
            costs[tx.hash] = proofs * 33 + (count - proofs)
            assert_equal(sum(bool(w.scriptWitness.stack) for w in tx.wit.vtxinwit), proofs)
            if version == VERSION and shape == "same" and count == 8:
                bad = CTransaction(tx)
                bad.wit.vtxinwit[1].scriptWitness.stack = []
                self.reject(bad, block=True)
            raw = tx.serialize().hex()
            result = node.testmempoolaccept([raw])[0]
            assert result["allowed"], result
            assert_equal(node.sendrawtransaction(raw), tx.hash)
            entry = node.getmempoolentry(tx.hash)
            assert_equal(entry["weight"], tx.get_weight())
            assert_equal(entry["vsize"], result["vsize"], max(tx.get_vsize(), costs[tx.hash] * 5))
            rows.append([name, version, shape, count, proofs, len(raw) // 2, tx.get_weight(), tx.get_vsize(),
                         entry["vsize"], costs[tx.hash], *times, median(times), tx.hash])
            if version == GROUP and count == 8:
                self.log.info("%s %s, %d proofs, %d vB", name, shape, proofs, tx.get_vsize())
        template = node.getblocktemplate(NORMAL_GBT_REQUEST_PARAMS)
        assert_equal({t["txid"]: t["sigops"] for t in template["transactions"]}, costs)
        tip = self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)[0]
        assert_equal(peer.getrawmempool(), [])
        assert_equal(peer.submitblock(node.getblock(tip, 0)), None)
        assert_equal(peer.getbestblockhash(), tip)
        assert_equal(set(peer.getblock(tip)["tx"][1:]), set(costs))
        self.log.info("%d transactions confirmed, %d negative cases including %d invalid blocks",
                      len(costs), self.rejections, self.invalid_blocks)
        if self.options.report:
            with self.options.report.open("x", encoding="ascii", newline="") as stream:
                writer = csv.writer(stream, lineterminator="\n")
                writer.writerow(("scheme", "version", "shape", "inputs", "proofs", "bytes", "weight", "vsize",
                                 "policy_vsize", "sigops", "sign1_us", "sign2_us", "sign3_us", "median_us", "txid"))
                writer.writerows(rows)


if __name__ == "__main__":
    GroupTest().main()
