#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover sparse hybrid UTXOs from a bounded test backup on isolated regtest nodes."""

from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import secrets

import restore
from restore import CHANGE, FEE, RECEIVE, SUITES, derive, load_library, scripts, sign
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.blocktools import COINBASE_MATURITY, create_block, create_coinbase
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import SIGHASH_DEFAULT, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises

# Test-only backup scope. No funded indices, addresses, balances or transaction IDs.
SCOPE = {"network": "regtest", "profile": "Litecoin/Regtest/PQ/Restore/v1",
         "suites": [scheme[0] | restore.HYBRID for scheme in SUITES], "branches": [RECEIVE, CHANGE], "end_exclusive": 256}
WINDOW = SCOPE["end_exclusive"]
NAMES = {s[0]: s[1] for s in SUITES}
VALUE = 2 * COIN


def backup():
    """Create an ephemeral fixture. Never accept a user's wallet seed."""
    payload = json.dumps(dict(SCOPE, seed=os.urandom(32).hex()), sort_keys=True).encode()
    return payload + sha256(payload).digest()


def decode(record):
    """Check accidental corruption and reject unsupported profiles before deriving."""
    payload, check = record[:-32], record[-32:]
    if sha256(payload).digest() != check:
        raise ValueError("Damaged fixture")
    fields = json.loads(payload)
    seed = bytes.fromhex(fields.pop("seed"))
    if fields != SCOPE or len(seed) != 32:
        raise ValueError("Unexpected recovery scope")
    return seed


def initialize(lib, record):
    """Regenerate the entire declared window in a fresh signer process."""
    root = decode(record)
    library = load_library(lib)
    for scheme in SUITES:
        for branch in (RECEIVE, CHANGE):
            for index in range(WINDOW):
                path = (scheme[0], branch, index)
                restore.KEYS[path] = derive(library, root, scheme, branch, index)


def device(lib, record):
    return ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"),
                               initializer=initialize, initargs=(lib, record))


def checked_coins(scan, paths, tip):
    """Require one consistent UTXO snapshot and preserve multiple coins per script."""
    if not scan["success"] or scan["bestblock"] != tip:
        raise ValueError("Incomplete scan or changed tip")
    coins = {}
    for coin in scan["unspents"]:
        point = (coin["txid"], coin["vout"])
        if point in coins or coin["scriptPubKey"] not in paths:
            raise ValueError("Unexpected scan result")
        coins[point] = (paths[coin["scriptPubKey"]], coin)
    if sum(c["amount"] for _, c in coins.values()) != scan["total_amount"]:
        raise ValueError("Inconsistent scan total")
    return coins


def discover(node, addresses, limit=WINDOW):
    """Scan raw scripts up to a public bound, independent of the funded paths."""
    paths = {script.hex(): path for path, script in addresses.items() if path[2] < limit}
    if not 0 < limit <= WINDOW or len(paths) != len(SUITES) * 2 * limit:
        raise ValueError("Missing or duplicate derived scripts")
    tip = node.getbestblockhash()
    result = node.scantxoutset("start", [f"raw({script})" for script in paths])
    if node.getbestblockhash() != tip:
        raise ValueError("Tip changed during scan")
    return checked_coins(result, paths, tip)


def history_scripts(node):
    """Read the short, unpruned regtest chain for the history-based control."""
    scripts_seen = set()
    tip = node.getbestblockhash()
    for height in range(1, node.getblockcount() + 1):
        block = node.getblock(node.getblockhash(height), 2)
        for tx in block["tx"]:
            scripts_seen.update(out["scriptPubKey"]["hex"] for out in tx["vout"])
    assert_equal(tip, node.getbestblockhash())
    return scripts_seen


def gap_subset(addresses, coins, seen, gap=20):
    """Replay a consecutive-gap stopping rule separately for each suite and branch."""
    visited = set()
    for suite in NAMES:
        for branch in (RECEIVE, CHANGE):
            unused = 0
            for index in range(WINDOW):
                path = (suite, branch, index)
                visited.add(path)
                unused = 0 if addresses[path].hex() in seen else unused + 1
                if unused == gap:
                    break
    return {point for point, (path, _) in coins.items() if path in visited}


def spend_taproot(source, secret, outputs):
    """Spend output zero of a single-output Taproot funding transaction."""
    assert_equal(len(source.vout), 1)
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(source.sha256, 0))]
    tx.vout = outputs
    assert_equal(source.vout[0].nValue, FEE + sum(out.nValue for out in tx.vout))
    digest = TaprootSignatureHash(tx, source.vout, SIGHASH_DEFAULT, input_index=0)
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(secret, digest)]
    tx.rehash()
    return tx


class DiscoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0", f"-par={n}"] for n in (1, 3)]

    def add_options(self, parser):
        parser.add_argument("--restore-lib", help="Second liboqs 0.17.0 build")
        parser.add_argument("--report", type=Path, help="New public result JSON file")

    def confirm(self, stage, payments, sources):
        """Check mempool policy, inclusion and agreement between two peers."""
        node, peer = self.nodes
        assert_equal(len(payments), len(sources))
        for tx, source in zip(payments, sources):
            raw = tx.serialize().hex()
            for n in self.nodes:
                result = n.testmempoolaccept([raw])[0]
                assert result["allowed"], result
            decoded = node.decoderawtransaction(raw)
            assert_equal(decoded["vsize"], tx.get_vsize())
            assert_equal(decoded["weight"], tx.get_weight())
            assert_equal(node.sendrawtransaction(raw), tx.hash)
            self.report["transactions"].append({"stage": stage, "txid": tx.hash, "source": source,
                                                 "inputs": len(tx.vin), "outputs": len(tx.vout),
                                                 "bytes": len(raw) // 2, "weight": tx.get_weight(),
                                                 "vsize": tx.get_vsize()})
        self.sync_mempools()
        blockhash = self.generatetoaddress(peer, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)[0]
        for n in self.nodes:
            assert_equal(set(n.getblock(blockhash)["tx"][1:]), {tx.hash for tx in payments})
            assert_equal(n.getrawmempool(), [])
        self.report["blocks"].append(blockhash)
        self.log.info("%s confirmed on both peers, vB %s", stage, [tx.get_vsize() for tx in payments])

    def issue(self, lib, record, receiver):
        """Create gaps, repeat payments, spend two receive outputs and return change."""
        node = self.nodes[0]
        secret = self.legacy_key
        taproot = program_to_witness_script(1, compute_xonly_pubkey(secret)[0])
        source = create_coinbase(1)
        source.vout = [CTxOut(16 * VALUE + FEE, taproot)]
        source.rehash()
        first = create_block(int(node.getbestblockhash(), 16), source, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.sync_blocks()
        self.generatetoaddress(node, COINBASE_MATURITY, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        with device(lib, record) as original:
            addresses = original.submit(scripts).result(timeout=180)
            used = [(suite, RECEIVE, i) for suite in NAMES
                    for i in (0, 1, 21, 64, 64, 96 + secrets.randbelow(32), 191, WINDOW - 1)]
            migration = spend_taproot(source, secret, [CTxOut(VALUE, addresses[path]) for path in used])
            self.confirm("taproot-to-hybrids", [migration], ["Taproot"])
            for n in self.nodes:
                assert_equal(n.gettxout(source.hash, 0), None)
            funded = discover(node, addresses)
            assert_equal(len(funded), 16)
            payments = []
            for suite in NAMES:
                path = (suite, RECEIVE, 1)
                point = (migration.hash, used.index(path))
                change = addresses[suite, CHANGE, 192 + secrets.randbelow(64)]
                outs = [CTxOut(COIN, receiver), CTxOut(VALUE - COIN - FEE, change)]
                payments.append(original.submit(sign, [funded[point]], outs).result(timeout=60))
            self.confirm("spend-with-change", payments, list(NAMES.values()))
        # Keep the independent expected outpoints in the harness, away from the restored signer.
        expected = {(migration.hash, i) for i, path in enumerate(used) if path[2] != 1}
        return expected | {(tx.hash, 1) for tx in payments}

    def late_deposit(self, payment, old, targets):
        """Show that a completed sweep cannot prevent another payment to an old address."""
        legacy = program_to_witness_script(1, compute_xonly_pubkey(self.legacy_key)[0])
        value = payment.vout[0].nValue - FEE
        late = spend_taproot(payment, self.payee_key, [CTxOut(value, legacy)])
        self.confirm("late-taproot-deposit", [late], ["Taproot"])
        for n in self.nodes:
            assert_equal(discover(n, old), {})
            assert_equal(discover(n, targets), {})
            self.check_legacy(n, legacy, {(late.hash, 0)})
        self.log.info("Legacy scan found the late deposit, both hybrid scans were empty")
        destination = targets[1, RECEIVE, 1]
        sweep = spend_taproot(late, self.legacy_key, [CTxOut(value - FEE, destination)])
        self.confirm("sweep-late-to-ml-dsa", [sweep], ["Taproot"])
        for n in self.nodes:
            self.check_legacy(n, legacy, set())
            found = discover(n, targets)
            assert_equal(set(found), {(sweep.hash, 0)})
            assert_equal(found[sweep.hash, 0][0], (1, RECEIVE, 1))

    @staticmethod
    def check_legacy(node, script, expected):
        tip = node.getbestblockhash()
        result = node.scantxoutset("start", [f"raw({script.hex()})"])
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(set(checked_coins(result, {script.hex(): "Taproot"}, tip)), expected)

    def run_test(self):
        lib = os.environ.get("LTC_REGTEST_OQS_LIB")
        if not lib or not __debug__:
            raise RuntimeError("Enable assertions and set LTC_REGTEST_OQS_LIB")
        second = self.options.restore_lib or lib
        self.report = {"scope": SCOPE, "gap_control": {}, "transactions": [], "blocks": [], "scans": []}
        node, peer = self.nodes
        self.legacy_key = (7).to_bytes(32, "big")
        self.payee_key = (8).to_bytes(32, "big")
        receiver = program_to_witness_script(1, compute_xonly_pubkey(self.payee_key)[0])
        record = backup()
        assert_raises(ValueError, decode, record[:-1] + bytes([record[-1] ^ 1]))
        altered = record[:-32].replace(b"regtest", b"unknown")
        assert_raises(ValueError, decode, altered + sha256(altered).digest())
        assert_raises(ValueError, checked_coins, {"success": False}, {}, "tip")
        assert_raises(ValueError, checked_coins, {"success": True, "bestblock": "old"}, {}, "tip")
        expected = self.issue(lib, record, receiver)
        with device(second, backup()) as wrong:
            assert_equal(discover(peer, wrong.submit(scripts).result(timeout=180)), {})

        with device(second, record) as cold, device(lib, backup()) as replacement:
            next_scripts = replacement.submit(scripts)
            addresses = cold.submit(scripts).result(timeout=180)
            for limit, count in ((3, 2), (20, 2), (128, 10), (WINDOW, 16)):
                coins = discover(peer, addresses, limit)
                assert_equal(len(coins), count)
                value = sum(int(c["amount"] * COIN) for _, c in coins.values())
                self.report["scans"].append({"indices_per_branch": limit, "utxos": count,
                                             "litoshi": value, "full_window": limit == WINDOW})
                self.log.info("First %d indices per branch found %d / %d unspent outputs", limit, count, len(expected))
            assert_equal(set(coins), expected)
            sample = next(iter(coins.values()))[1]
            duplicate = {"success": True, "bestblock": "tip", "unspents": [sample, sample]}
            assert_raises(ValueError, checked_coins, duplicate, {sample["scriptPubKey"]: None}, "tip")
            assert_equal(coins, discover(node, addresses))
            assert_equal(len({path for path, _ in coins.values()}), 14)
            assert_equal(value, 30 * COIN - 2 * FEE)
            history = history_scripts(peer)
            live = {c["scriptPubKey"] for _, c in coins.values()}
            for source, seen, count in (("unspent", live, 2), ("history", history, 4)):
                subset = gap_subset(addresses, coins, seen)
                assert_equal(len(subset), count)
                assert_equal({coins[p][0][2] for p in subset}, {0} if count == 2 else {0, 21})
                self.report["gap_control"][source] = {"gap": 20, "utxos": len(subset)}
                self.log.info("Gap of 20 using %s found %d / %d outputs", source, len(subset), len(expected))
            targets = next_scripts.result(timeout=180)
            rotated = []
            for old, new in ((1, 2), (2, 1)):
                inputs = [coins[point] for point in sorted(coins) if coins[point][0][0] == old]
                assert_equal(len(inputs), 8)
                out = CTxOut(15 * COIN - 2 * FEE, targets[new, RECEIVE, 0])
                rotated.append(cold.submit(sign, inputs, [out]).result(timeout=60))
            self.confirm("rotate-to-other-hybrid", rotated, [NAMES[1], NAMES[2]])
            for n in self.nodes:
                assert_equal(discover(n, addresses), {})
            final = discover(node, targets)
            assert_equal(set(final), {(tx.hash, 0) for tx in rotated})
            assert_equal(final, discover(peer, targets))
            payments = []
            for item in sorted(final.values(), key=lambda entry: entry[0]):
                out = CTxOut(15 * COIN - 3 * FEE, receiver)
                payments.append(replacement.submit(sign, [item], [out]).result(timeout=60))
            self.confirm("prove-replacement-keys", payments, list(NAMES.values()))
            for n in self.nodes:
                assert_equal(discover(n, targets), {})
            self.late_deposit(payments[0], addresses, targets)
        self.log.info("All 16 inputs recovered and rotated, both new keys spent successfully")
        if self.options.report:
            with self.options.report.open("x", encoding="utf-8") as file:
                json.dump(self.report, file, indent=2)
                file.write("\n")


if __name__ == "__main__":
    DiscoveryTest().main()
