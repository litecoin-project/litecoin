#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test recovery from one disposable regtest backup in isolated signer processes."""

from concurrent.futures import ProcessPoolExecutor
import ctypes
import hmac
import multiprocessing
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from feature_pq import FEE, HYBRID, SCHEMES, VERSION, Signer  # noqa: E402
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE  # noqa: E402
from test_framework.blocktools import COINBASE_MATURITY, create_block, create_coinbase  # noqa: E402
from test_framework.key import compute_xonly_pubkey  # noqa: E402
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script_util import program_to_witness_script  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.util import assert_equal, assert_raises  # noqa: E402

RECEIVE, CHANGE = 0, 1
SUITES = SCHEMES[:2]
KEY_BYTES = {1: 32, 2: 48}
RANDOM_BYTES = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)
# Public receive/0 vectors for the test backup 00 01 ... 1f, never used to fund the demo.
VECTORS = {
    1: "d07df2760a133651b423d6fcc57fca1f40c89f8ac4a4431392cfff4c715c337f",
    2: "07e15b0cc208d3bc24896267ea111dfec4a2f6e46c069620d958bcfa18b6dbb0",
}
# These objects exist only in the single-threaded signer subprocess.
KEYS = {}


def derive(library, backup, scheme, branch, index):
    """Derive the original v1 hybrid fixture without changing its path encoding."""
    suite = scheme[0]
    path = b"Litecoin/Regtest/PQ/Restore/v1" + bytes([suite | HYBRID, branch]) + index.to_bytes(4, "big")
    pq_seed = hmac.digest(backup, path + b"/pq", "sha512")[:KEY_BYTES[suite]]
    schnorr = hmac.digest(backup, path + b"/schnorr", "sha512")[:32]
    return seeded_signer(library, scheme, pq_seed, schnorr)


def seeded_signer(library, scheme, pq_seed, schnorr=None):
    """Supply one keygen seed in an isolated process, then restore system randomness."""
    if len(pq_seed) != KEY_BYTES[scheme[0]]:
        raise ValueError("Invalid fixture seed length")
    if schnorr is not None and compute_xonly_pubkey(schnorr)[0] is None:
        raise ValueError("Invalid fixture scalar")
    supplied = False

    @RANDOM_BYTES
    def supply_seed(buffer, size):
        # Exceptions cannot cross a ctypes callback. Abort on an unexpected RNG contract.
        nonlocal supplied
        if supplied or size != len(pq_seed):
            os._exit(1)
        supplied = True
        ctypes.memmove(buffer, pq_seed, size)

    library.OQS_randombytes_custom_algorithm(supply_seed)
    try:
        signer = Signer(library, scheme, schnorr is not None, schnorr_secret=schnorr)
    finally:
        assert_equal(library.OQS_randombytes_switch_algorithm(b"system"), 0)
    assert supplied
    return signer


def load_library(path):
    """Use a separate process for each provider because the RNG callback is process-wide."""
    library = ctypes.CDLL(str(Path(path).resolve()))
    library.OQS_version.restype = ctypes.c_char_p
    assert_equal(library.OQS_version(), b"0.17.0")
    library.OQS_init()
    library.OQS_randombytes_custom_algorithm.argtypes = [RANDOM_BYTES]
    library.OQS_randombytes_custom_algorithm.restype = None
    library.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
    return library


def initialize(path, backup):
    """Derive a fixed discovery window from the test backup alone."""
    library = load_library(path)
    for scheme in SUITES:
        vector = derive(library, bytes(range(32)), scheme, RECEIVE, 0)
        assert_equal(vector.program.hex(), VECTORS[scheme[0]])
        for branch in (RECEIVE, CHANGE):
            for index in range(3):
                KEYS[scheme[0], branch, index] = derive(library, backup, scheme, branch, index)


def scripts():
    return {path: program_to_witness_script(VERSION, key.program) for path, key in KEYS.items()}


def sign(coins, outputs):
    """Match every previous output to its complete hybrid commitment before signing."""
    tx = CTransaction()
    tx.vout = outputs
    spent = []
    signers = []
    expected = scripts()
    for path, coin in coins:
        if expected[path].hex() != coin["scriptPubKey"]:
            raise ValueError("Restored script does not match coin")
        prevout = COutPoint(int(coin["txid"], 16), coin["vout"])
        tx.vin.append(CTxIn(prevout, nSequence=0xfffffffd))
        spent.append(CTxOut(int(coin["amount"] * COIN), expected[path]))
        signers.append(KEYS[path])
    tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
    for index, signer in enumerate(signers):
        tx.wit.vtxinwit[index].scriptWitness.stack = signer.witness(tx, spent, index)
    tx.rehash()
    return tx


def device(library, backup):
    """Spawn a fresh signer without inheriting keys or transaction history."""
    return ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"),
                               initializer=initialize, initargs=(library, backup))


def scan(node, addresses):
    """Find the fixture's unspent outputs, including addresses beyond an unused index."""
    paths = {script.hex(): path for path, script in addresses.items()}
    assert_equal(len(paths), 12)
    result = node.scantxoutset("start", [f"raw({script})" for script in paths])
    assert result["success"]
    coins = {paths[coin["scriptPubKey"]]: coin for coin in result["unspents"]}
    assert_equal(len(coins), len(result["unspents"]))
    return coins


class RecoveryDemo(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(self.num_nodes)]
        self.extra_args[1].append("-mempoolreplacement=1")

    def add_options(self, parser):
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))
        parser.add_argument("--restore-lib", help="Optional second build of liboqs 0.17.0")

    def fund(self, addresses):
        node = self.nodes[0]
        coinbase = create_coinbase(1)
        coinbase.vout = [CTxOut(10 * COIN, addresses[s[0], RECEIVE, i]) for s in SUITES for i in (0, 2)]
        coinbase.rehash()
        first = create_block(int(node.getbestblockhash(), 16), coinbase, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.generatetoaddress(node, COINBASE_MATURITY, ADDRESS_BCRT1_P2WSH_OP_TRUE)

    def pay(self, signer, suite, coins, addresses, fee):
        """Keep the payment fixed and draw the replacement fee from hybrid change."""
        path = (suite, RECEIVE, 0)
        dest = compute_xonly_pubkey(suite.to_bytes(32, "big"))[0]
        outputs = [
            CTxOut(COIN, program_to_witness_script(1, dest)),
            CTxOut(9 * COIN - fee, addresses[suite, CHANGE, 0]),
        ]
        return signer.submit(sign, [(path, coins[path])], outputs).result(timeout=60)

    def run_test(self):
        lib = self.options.oqs_lib
        if not lib:
            raise RuntimeError("Set LTC_REGTEST_OQS_LIB to the pinned liboqs shared library")
        second = self.options.restore_lib or lib
        backup = os.urandom(32)
        node, peer = self.nodes
        with device(lib, backup) as original:
            addresses = original.submit(scripts).result(timeout=60)
            self.fund(addresses)
            initial = scan(node, addresses)
            assert_equal(set(initial), {(s[0], RECEIVE, i) for s in SUITES for i in (0, 2)})
            with device(second, os.urandom(32)) as unrelated:
                other = unrelated.submit(scripts).result(timeout=60)
                assert_equal(scan(peer, other), {})
                assert_raises(ValueError, self.pay, unrelated, 1, initial, other, FEE)
            self.log.info("Wrong backup found no outputs and refused the mismatched script")
            pending = {}
            for suite, name, *_ in SUITES:
                # The first signature never reaches a node. A chain scan cannot recover it.
                offline = self.pay(original, suite, initial, addresses, FEE)
                tx = self.pay(original, suite, initial, addresses, 2 * FEE)
                assert offline.hash != tx.hash
                assert_equal(node.sendrawtransaction(tx.serialize().hex()), tx.hash)
                pending[suite] = tx.hash
                self.log.info("%s + Schnorr: discarded one offline payment and relayed the next", name)

            self.sync_mempools()
            with device(second, backup) as restored:
                recovered = restored.submit(scripts).result(timeout=60)
                assert_equal(recovered, addresses)
                self.log.info("Restored all 12 receive and change scripts while the original signer is running")
                coins = scan(peer, recovered)
                assert_equal(coins, initial)
                replacements = []
                for suite, name, *_ in SUITES:
                    tx = self.pay(restored, suite, coins, recovered, 4 * FEE)
                    raw = tx.serialize().hex()
                    default = node.testmempoolaccept([raw])[0]
                    assert_equal(default["reject-reason"], "txn-mempool-conflict")
                    assert_equal(peer.sendrawtransaction(raw), tx.hash)
                    replacements.append(tx.hash)
                    assert pending[suite] not in peer.getrawmempool()
                    assert pending[suite] in node.getrawmempool()
                    self.log.info("%s + Schnorr: replacement accepted only on the opt-in peer", name)
                tip = self.generatetoaddress(peer, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)[0]
                assert set(replacements).issubset(node.getblock(tip)["tx"])
                assert_equal(node.getrawmempool(), [])
                assert_equal(peer.getrawmempool(), [])

        # Both processes have exited. A new copy must discover the change and remaining payment.
        with device(lib, backup) as cold:
            recovered = cold.submit(scripts).result(timeout=60)
            remaining = scan(node, recovered)
            assert_equal(set(remaining), {(s[0], b, i) for s in SUITES for b, i in ((RECEIVE, 2), (CHANGE, 0))})
            for suite, name, *_ in SUITES:
                coins = [(path, coin) for path, coin in remaining.items() if path[0] == suite]
                output = CTxOut(19 * COIN - 5 * FEE, recovered[suite, CHANGE, 1])
                tx = cold.submit(sign, coins, [output]).result(timeout=60)
                assert_equal(node.sendrawtransaction(tx.serialize().hex()), tx.hash)
                self.log.info("%s + Schnorr: cold restore spent receive/2 and change/0 together", name)
            self.sync_mempools()
            self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
            final = scan(peer, recovered)
            assert_equal(set(final), {(s[0], CHANGE, 1) for s in SUITES})
            for coin in final.values():
                assert_equal(coin["amount"] * COIN, 19 * COIN - 5 * FEE)
            assert_equal(final, scan(node, recovered))
            self.log.info("Both nodes agree on the two final hybrid change outputs")


if __name__ == "__main__":
    RecoveryDemo().main()
