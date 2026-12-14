#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise native regtest v4 spends using disposable liboqs keys and independent BIP340 signing."""

import csv
import ctypes
import os
from decimal import Decimal
from pathlib import Path

from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE, program_to_witness
from test_framework.blocktools import (
    COINBASE_MATURITY,
    NORMAL_GBT_REQUEST_PARAMS,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_TRUE, SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal

FEE = 20_000
VERSION = 4
HYBRID = 0x80
# Suite, display name, liboqs symbol, public key, secret key, signature, standalone weight, sigop cost.
SCHEMES = (
    (1, "ML-DSA-44", "ml_dsa_44", 1312, 2560, 2420, 4118, 32),
    (2, "Falcon-padded-512", "falcon_padded_512", 897, 1281, 666, 1949, 32),
    (3, "SQIsign-p324-3", "sqisign_p324_3", 83, 270, 200, 665, 256),
)


class Signer:
    """Hold only fresh, in-memory regtest keys. No production key or seed format."""

    def __init__(self, library, scheme, hybrid, *, schnorr_secret=None):
        tag, name, symbol, pk_size, sk_size, self.sig_size, weight, cost = scheme
        self.name = name + ("+Schnorr" if hybrid else "")
        self.weight = weight + (98 if hybrid else 0)
        self.cost = cost + int(hybrid)
        prefix = "OQS_SIG_" + symbol
        keypair = getattr(library, prefix + "_keypair")
        keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self.sign = getattr(library, prefix + "_sign")
        self.sign.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p,
                              ctypes.c_size_t, ctypes.c_void_p]
        self.sk = ctypes.create_string_buffer(sk_size)
        public = ctypes.create_string_buffer(pk_size)
        assert_equal(keypair(public, self.sk), 0)
        self.key = bytes([tag | (HYBRID if hybrid else 0)]) + public.raw
        self.secret = None
        if hybrid:
            self.secret = os.urandom(32) if schnorr_secret is None else schnorr_secret
        self.xonly = compute_xonly_pubkey(self.secret)[0] if hybrid else b""
        self.program = TaggedHash("Litecoin/Regtest/PQ/Key", self.key + self.xonly)

    def witness(self, tx, spent, index):
        """Both signatures authenticate the same commitment and BIP341 default digest."""
        sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=index)
        message = TaggedHash("Litecoin/Regtest/PQ/Spend", self.program + sighash)
        return self.sign_message(message)

    def sign_message(self, message):
        """Sign a domain-separated digest with the complete selected suite."""
        sig = ctypes.create_string_buffer(self.sig_size)
        length = ctypes.c_size_t()
        assert_equal(self.sign(sig, ctypes.byref(length), message, len(message), self.sk), 0)
        assert_equal(length.value, self.sig_size)
        stack = [sig.raw, self.key]
        if self.secret:
            stack.extend([sign_schnorr(self.secret, message), self.xonly])
        return stack


def payment(funding, indices, signers, outputs):
    """Sign each input only after all outpoints, amounts and recipients are final."""
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(funding.sha256, n)) for n in indices]
    spent = [funding.vout[n] for n in indices]
    value, remainder = divmod(sum(out.nValue for out in spent) - FEE, outputs)
    for i in range(outputs):
        dest = compute_xonly_pubkey((i + 1).to_bytes(32, "big"))[0]
        tx.vout.append(CTxOut(value, program_to_witness_script(1, dest)))
    tx.vout[-1].nValue += remainder
    tx.wit.vtxinwit = [CTxInWitness() for _ in indices]
    for i, signer in enumerate(signers):
        tx.wit.vtxinwit[i].scriptWitness.stack = signer.witness(tx, spent, i)
    tx.rehash()
    return tx


class PQTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))
        parser.add_argument("--pq-results", type=Path, help="Record confirmed size and policy measurements as CSV")

    def skip_test_if_missing_module(self):
        if not self.options.oqs_lib:
            raise SkipTest("Set LTC_REGTEST_OQS_LIB to a shared liboqs 0.17.0 build and enable --enable-regtest-pq")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-acceptnonstdtxn=0", "-par=1", "-regtestpq=1", "-regtestshrincs=1"],
            ["-acceptnonstdtxn=0", "-par=2", "-regtestpq=1"],
        ]

    def reject(self, tx, block=False):
        """Check policy and optionally submit an independently constructed block."""
        node = self.nodes[0]
        result = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert not result["allowed"] and "script-verify-flag" in result["reject-reason"], result
        if block:
            tip = node.getbestblockhash()
            header = node.getblockheader(tip)
            invalid = create_block(int(tip, 16), create_coinbase(header["height"] + 1), header["time"] + 1,
                                   version=0x20000000, txlist=[tx])
            add_witness_commitment(invalid)
            invalid.solve()
            reason = node.submitblock(invalid.serialize().hex())
            assert reason and "Invalid regtest PQ signature" in reason, reason
            assert_equal(node.getbestblockhash(), tip)

    def check_signatures(self, tx):
        """Reject changed signatures, keys, encodings, mode and payment details."""
        original = tx.wit.vtxinwit[0].scriptWitness.stack
        for index, item in enumerate(original):
            bad = CTransaction(tx)
            stack = bad.wit.vtxinwit[0].scriptWitness.stack
            stack[index] = bytes([item[0] ^ 1]) + item[1:]
            self.reject(bad, block=index in (0, 2))
            stack[index] = item[:-1]
            self.reject(bad)
            stack[index] = item + b"\x00"
            self.reject(bad)
        bad = CTransaction(tx)
        stack = bad.wit.vtxinwit[0].scriptWitness.stack
        stack[1] = bytes([original[1][0] ^ HYBRID]) + original[1][1:]
        if len(original) == 4:
            del stack[2:]
        else:
            stack.extend([bytes(64), bytes(32)])
        self.reject(bad, block=True)
        for items in (original + [b""], original[:-1], [original[0], b""], [original[0], b"\x7f" + original[1][1:]]):
            stack[:] = items
            self.reject(bad)
        bad = CTransaction(tx)
        bad.vout[0].nValue -= 1
        bad.rehash()
        self.reject(bad)

    def run_test(self):
        node = self.nodes[0]
        library = ctypes.CDLL(str(Path(self.options.oqs_lib).resolve()))
        library.OQS_version.restype = ctypes.c_char_p
        assert_equal(library.OQS_version(), b"0.17.0")
        library.OQS_init()
        signers = [Signer(library, scheme, hybrid) for scheme in SCHEMES for hybrid in (False, True)]
        coinbase = create_coinbase(1)
        redeem = CScript([OP_TRUE])
        coinbase.vout[0].scriptPubKey = script_to_p2wsh_script(redeem)
        coinbase.rehash()
        first = create_block(int(node.getbestblockhash(), 16), coinbase, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.generatetoaddress(node, COINBASE_MATURITY - 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)

        funding = CTransaction()
        funding.vin = [CTxIn(COutPoint(coinbase.sha256, 0))]
        funding.wit.vtxinwit = [CTxInWitness()]
        funding.wit.vtxinwit[0].scriptWitness.stack = [redeem]
        value, remainder = divmod(coinbase.vout[0].nValue - FEE, 5 * len(signers))
        for signer in signers:
            script = program_to_witness_script(VERSION, signer.program)
            assert_equal(node.validateaddress(program_to_witness(VERSION, signer.program))["scriptPubKey"], script.hex())
            funding.vout.extend(CTxOut(value, script) for _ in range(5))
        funding.vout[-1].nValue += remainder
        funding.rehash()
        assert_equal(node.sendrawtransaction(funding.serialize().hex()), funding.hash)
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)

        cases = []
        for i, signer in enumerate(signers):
            for offset, inputs, outputs in ((0, 1, 1), (1, 2, 1), (3, 1, 11)):
                tx = payment(funding, range(5 * i + offset, 5 * i + offset + inputs), [signer] * inputs, outputs)
                assert_equal(tx.get_weight(), 42 + 172 * outputs + inputs * (signer.weight - 214))
                cases.append((signer.name, tx, signer.cost * inputs))
        mixed = payment(funding, range(4, 5 * len(signers), 5), signers, 1)
        cases.append(("Mixed", mixed, sum(s.cost for s in signers)))
        library.OQS_destroy()

        # Keep the second node at the funding block for independent block validation.
        peer = self.nodes[1]
        peer.setnetworkactive(False)
        self.restart_node(0, ["-acceptnonstdtxn=0", "-regtestshrincs=1"])
        for _, tx, _ in cases[::3]:
            result = node.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(result["reject-reason"], "bad-txns-nonstandard-inputs")
        self.restart_node(0)
        rows = []
        for name, tx, cost in cases:
            if len(tx.vin) == len(tx.vout) == 1:
                self.check_signatures(tx)
            if len(tx.vin) > 1:
                swapped = CTransaction(tx)
                swapped.wit.vtxinwit.reverse()
                self.reject(swapped)
            raw = tx.serialize().hex()
            result = node.testmempoolaccept([raw])[0]
            assert result["allowed"], result
            assert_equal(result["fees"]["base"], Decimal(FEE) / COIN)
            assert_equal(node.sendrawtransaction(raw), tx.hash)
            entry = node.getmempoolentry(tx.hash)
            assert_equal(entry["weight"], tx.get_weight())
            assert_equal(entry["vsize"], result["vsize"], max(tx.get_vsize(), cost * 5))
            rows.append((name, len(tx.vin), len(tx.vout), len(raw) // 2, entry["weight"], tx.get_vsize(), cost, entry["vsize"]))
            self.log.info("%s: %d in, %d out, %d B, %d WU, %d vB, %d sigops, %d policy vB", *rows[-1])

        template = node.getblocktemplate(NORMAL_GBT_REQUEST_PARAMS)
        costs = {entry["txid"]: entry["sigops"] for entry in template["transactions"]}
        for _, tx, cost in cases:
            assert_equal(costs[tx.hash], cost)
        tip = self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)[0]
        assert_equal(node.getrawmempool(), [])
        assert_equal(peer.getrawmempool(), [])
        assert_equal(peer.submitblock(node.getblock(tip, 0)), None)
        assert_equal(peer.getbestblockhash(), tip)
        node.invalidateblock(tip)
        assert_equal(set(node.getrawmempool()), {tx.hash for _, tx, _ in cases})
        node.reconsiderblock(tip)
        assert_equal(node.getbestblockhash(), tip)
        for _, tx, _ in cases:
            assert_equal(node.gettxout(tx.hash, 0, False)["confirmations"], 1)
            assert_equal(peer.gettxout(tx.hash, 0, False)["confirmations"], 1)
        if self.options.pq_results:
            with self.options.pq_results.open("w", newline="", encoding="ascii") as output:
                writer = csv.writer(output, lineterminator="\n")
                writer.writerow(("scheme", "inputs", "outputs", "raw_B", "weight_WU", "size_vB", "sigops", "policy_vB"))
                writer.writerows(rows)


if __name__ == "__main__":
    PQTest().main()
