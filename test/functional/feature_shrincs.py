#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test regtest-only SHRINCS spends using reproducible reference signatures."""

import json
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
from test_framework.ltc_util import FIRST_MWEB_HEIGHT
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_TRUE, SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, softfork_active


FIXTURES = Path(__file__).resolve().parents[2] / "contrib" / "ltc-shrincs" / "vectors.json"
FEE = 20_000
WITNESS_VERSION = 3
# Case name, distinct funding indices, output count, expected weight.
CASES = (
    ("compact", (0,), 1, 979),
    ("recovery", (1,), 1, 6208),
    ("two_inputs", (2, 3), 1, 1744),
    ("ten_payments_and_change", (4,), 11, 2699),
)
INPUTS = sum(len(indices) for _, indices, _, _ in CASES)
KEYS = INPUTS + sum(count for _, _, count, _ in CASES)


def key_hash(key):
    return TaggedHash("Litecoin/Regtest/SHRINCS/Key", key)


def message(tx, spent, index):
    sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=index)
    return TaggedHash("Litecoin/Regtest/SHRINCS/Spend", sighash)


def transactions(keys):
    """Build deterministic funding and payment transactions for the public test keys."""
    assert_equal(len(keys), KEYS)
    assert_equal(len(set(keys)), KEYS)
    scripts = [program_to_witness_script(WITNESS_VERSION, key_hash(key)) for key in keys]
    coinbase = create_coinbase(1)
    redeem = CScript([OP_TRUE])
    coinbase.vout[0].scriptPubKey = script_to_p2wsh_script(redeem)
    coinbase.rehash()

    funding = CTransaction()
    funding.vin = [CTxIn(COutPoint(coinbase.sha256, 0))]
    funding.wit.vtxinwit = [CTxInWitness()]
    funding.wit.vtxinwit[0].scriptWitness.stack = [redeem]
    amount, remainder = divmod(coinbase.vout[0].nValue - FEE, INPUTS)
    assert_equal(remainder, 0)
    funding.vout = [CTxOut(amount, script) for script in scripts[:INPUTS]]
    funding.rehash()

    spends = {}
    destinations = iter(scripts[INPUTS:])
    for name, indices, count, _ in CASES:
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(funding.sha256, n)) for n in indices]
        value, remainder = divmod(len(indices) * amount - FEE, count)
        tx.vout = [CTxOut(value, next(destinations)) for _ in range(count)]
        tx.vout[-1].nValue += remainder
        tx.wit.vtxinwit = [CTxInWitness() for _ in indices]
        tx.rehash()
        spends[name] = tx
    return coinbase, funding, spends


def signed_transactions(vectors):
    keys = [bytes.fromhex(k) for k in vectors["public_keys"]]
    coinbase, funding, spends = transactions(keys)
    for name, indices, _, weight in CASES:
        tx = spends[name]
        spent = [funding.vout[n] for n in indices]
        for i, n in enumerate(indices):
            vector = vectors["inputs"][n]
            assert_equal(message(tx, spent, i).hex(), vector["message"])
            tx.wit.vtxinwit[i].scriptWitness.stack = [bytes.fromhex(vector["signature"]), keys[n]]
        assert_equal(tx.get_weight(), weight)
    return coinbase, funding, spends


class ShrincsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-acceptnonstdtxn=0", "-par=1", "-regtestshrincs=1"]]

    def check_rejected(self, tx):
        result = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert "script-verify-flag" in result["reject-reason"], result

    def check_invalid_block(self, tx):
        """Check consensus independently of standard relay policy."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        header = node.getblockheader(tip)
        block = create_block(int(tip, 16), create_coinbase(header["height"] + 1), header["time"] + 1,
                             version=0x20000000, txlist=[tx])
        add_witness_commitment(block)
        block.solve()
        reason = node.submitblock(block.serialize().hex())
        assert reason and "Invalid SHRINCS signature" in reason, reason
        assert_equal(node.getbestblockhash(), tip)

    def check_mutations(self, tx):
        bad = CTransaction(tx)
        stack = bad.wit.vtxinwit[0].scriptWitness.stack
        signature, key = stack
        stack[0] = signature[:-1] + bytes([signature[-1] ^ 1])
        self.check_rejected(bad)
        self.check_invalid_block(bad)

        # A different valid-length key must fail to open the output commitment.
        stack[:] = [signature, key[:-1] + bytes([key[-1] ^ 1])]
        self.check_rejected(bad)
        stack[:] = [signature, key]
        bad.vout[0].nValue -= 1
        bad.rehash()
        self.check_rejected(bad)

    def broadcast(self, name, tx):
        """Compare reference serialization with the node's fee and size calculations."""
        node = self.nodes[0]
        raw = tx.serialize().hex()
        result = node.testmempoolaccept([raw])[0]
        assert result["allowed"], result
        assert_equal(result["fees"]["base"], Decimal(FEE) / COIN)
        assert_equal(result["vsize"], tx.get_vsize())
        assert_equal(node.sendrawtransaction(raw), tx.hash)
        entry = node.getmempoolentry(tx.hash)
        assert_equal(entry["weight"], tx.get_weight())
        self.log.info("%s: %d bytes, %d WU, %d vB", name, len(raw) // 2, entry["weight"], entry["vsize"])

    def run_test(self):
        node = self.nodes[0]
        coinbase, funding, spends = signed_transactions(json.loads(FIXTURES.read_text(encoding="ascii")))
        first = create_block(int(node.getbestblockhash(), 16), coinbase, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.generatetoaddress(node, COINBASE_MATURITY - 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)

        key = spends["compact"].wit.vtxinwit[0].scriptWitness.stack[1]
        address = program_to_witness(WITNESS_VERSION, key_hash(key))
        assert_equal(node.validateaddress(address)["scriptPubKey"], funding.vout[0].scriptPubKey.hex())
        self.broadcast("funding", funding)
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)

        self.log.info("Default regtest policy rejects an unknown witness input")
        self.restart_node(0, ["-acceptnonstdtxn=0"])
        result = node.testmempoolaccept([spends["compact"].serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "bad-txns-nonstandard-inputs")
        self.restart_node(0)

        for name in ("compact", "recovery"):
            self.check_mutations(spends[name])
            self.broadcast(name, spends[name])
        tip = self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)[0]
        node.invalidateblock(tip)
        assert_equal(set(node.getrawmempool()), {spends["compact"].hash, spends["recovery"].hash})
        node.reconsiderblock(tip)
        assert_equal(node.getbestblockhash(), tip)

        if self.is_wallet_compiled():
            self.log.info("Fund the first HogEx transaction with a wallet peg-in")
            self.init_wallet(node=0)
            self.generate(node, FIRST_MWEB_HEIGHT - 1 - node.getblockcount())
            node.sendtoaddress(node.getnewaddress(address_type="mweb"), 1)
            self.generate(node, 1)
            assert softfork_active(node, "mweb")

        self.log.info("Exercise multi-input and batched payments")
        swapped = CTransaction(spends["two_inputs"])
        swapped.wit.vtxinwit.reverse()
        self.check_rejected(swapped)
        for name in ("two_inputs", "ten_payments_and_change"):
            self.broadcast(name, spends[name])
        template = node.getblocktemplate(NORMAL_GBT_REQUEST_PARAMS)
        costs = {entry["txid"]: entry["sigops"] for entry in template["transactions"]}
        assert_equal(costs[spends["two_inputs"].hash], 64)
        assert_equal(costs[spends["ten_payments_and_change"].hash], 32)
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        assert_equal(node.getrawmempool(), [])
        for tx in spends.values():
            assert node.gettxout(tx.hash, 0, False)["confirmations"] > 0


if __name__ == "__main__":
    ShrincsTest().main()
