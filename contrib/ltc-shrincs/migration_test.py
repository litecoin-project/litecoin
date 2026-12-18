#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Measure opt-in sweeps, interrupted recovery and policy rotation on two regtest nodes."""

from concurrent.futures.process import BrokenProcessPool
import json
import os
from pathlib import Path
import sqlite3
from time import perf_counter_ns

from migration import LIMIT, POLICIES, TAPROOT, TARGETS, Wallet, device, fingerprint, fixture, public_scripts
from restore import CHANGE, FEE, RECEIVE
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.blocktools import COINBASE_MATURITY, create_block, create_coinbase
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_TRUE
from test_framework.script_util import program_to_witness_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises

ML, FALCON = TARGETS
RATE = 2


def timed(fn, *args):
    """Include the node requests and journal updates in elapsed microseconds."""
    start = perf_counter_ns()
    result = fn(*args)
    return result, (perf_counter_ns() - start) // 1000


class MigrationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0", f"-par={n}"] for n in (1, 3)]

    def add_options(self, parser):
        parser.add_argument("--restore-lib", help="Second liboqs 0.17.0 build")
        parser.add_argument("--report", type=Path, help="New public JSON file for the measured migrations")

    def initialize_chain(self):
        """Reserve independent funding coins for the original and late payments."""
        node = self.nodes[0]
        self.redeem = CScript([OP_TRUE])
        script = script_to_p2wsh_script(self.redeem)
        self.source = create_coinbase(1)
        self.source.vout = [CTxOut(n * COIN, script) for n in (20, 2, 1)]
        self.source.rehash()
        first = create_block(int(node.getbestblockhash(), 16), self.source, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.generatetoaddress(node, COINBASE_MATURITY, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        self.birth = node.getblockcount() + 1

    def deposit(self, n, paths):
        node = self.nodes[0]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(self.source.sha256, n))]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [self.redeem]
        value, remainder = divmod(self.source.vout[n].nValue - FEE, len(paths))
        tx.vout = [CTxOut(value, self.scripts[p]) for p in paths]
        tx.vout[-1].nValue += remainder
        tx.rehash()
        assert_equal(node.sendrawtransaction(tx.serialize().hex()), tx.hash)
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)

    def prepare(self, wallet, stage, target, count, payment=None):
        """Measure the approved preview, signature, preflight and durable save."""
        (plan, coins), preview = timed(wallet.preview, target, RATE, payment)
        assert_equal(len(coins), count)
        assert_equal(plan["fee"], RATE * plan["policy_vsize"])
        assert_equal(plan["total"], plan["change_value"] + plan["fee"] + (payment[0] if payment else 0))
        txid, elapsed = timed(wallet.prepare, target, RATE, fingerprint(plan), payment)
        row = {"stage": stage, "target": target, "inputs": count, "txid": txid, "vsize": plan["vsize"],
               "policy_vsize": plan["policy_vsize"], "fee": plan["fee"], "preview_us": preview,
               "prepare_us": elapsed, "change_value": plan["change_value"], "change_index": plan["change"][2]}
        self.report["sweeps"].append(row)
        self.log.info("%s approved, %d inputs, %d vB, %d litoshi", stage, count, plan["vsize"], plan["fee"])
        return txid

    def confirm(self, wallet, target, txid):
        """Check exact change under the new rule on both peers."""
        node = self.nodes[0]
        row = self.report["sweeps"][-1]
        entry = node.getmempoolentry(txid)
        assert_equal(entry["vsize"], row["policy_vsize"])
        assert_equal(int(entry["fees"]["base"] * COIN), row["fee"])
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        assert_equal(wallet.resume(), "confirmed")
        _, coins, _, pending = wallet.snapshot()
        assert_equal(pending, {})
        assert_equal(len(coins), 1)
        point, (path, coin) = next(iter(coins.items()))
        assert_equal(path, (target, CHANGE, row["change_index"]))
        assert_equal(point[0], txid)
        assert_equal(int(coin["amount"] * COIN), row["change_value"])
        for n in self.nodes:
            assert_equal(n.gettxout(*point)["scriptPubKey"]["hex"], self.scripts[path].hex())
        assert_equal(wallet.preview(target, RATE), (None, []))

    def run_test(self):
        lib = os.environ["LTC_REGTEST_OQS_LIB"]
        second = self.options.restore_lib or lib
        self.report = {"rate_litoshi_per_vb": RATE, "sweeps": [], "checks": []}
        checks = self.report["checks"]
        node, peer = self.nodes
        folder = Path(self.options.tmpdir)
        database = folder / "wallet.sqlite"
        record = fixture()
        recipient = program_to_witness_script(1, compute_xonly_pubkey((19).to_bytes(32, "big"))[0])
        payment = (COIN, recipient)
        self.initialize_chain()
        assert_raises(ValueError, device, lib, dict(record, limit=LIMIT - 1))
        assert_raises(ValueError, device, lib, dict(record, policies=POLICIES[:-1]))
        checks.append("incomplete range and missing policy refused")
        with device(lib, record) as original:
            self.scripts = original.submit(public_scripts).result(timeout=180)
            paths = [(TAPROOT, RECEIVE, 0), (TAPROOT, RECEIVE, LIMIT - 1)]
            paths.extend(((4, suite), branch, 3) for suite in (1, 2) for branch in (RECEIVE, CHANGE))
            paths.extend([(FALCON, RECEIVE, 6)] * 8)
            self.deposit(0, paths)
            wallet = Wallet(node, original, database, self.birth)
            other = Wallet(node, original, database, self.birth)
            plan, _ = wallet.preview(ML, RATE, payment)
            assert_raises(ValueError, wallet.preview, TAPROOT, RATE)
            assert_raises(ValueError, wallet.preview, (5, 3), RATE)
            assert_raises(ValueError, wallet.preview, ML, RATE, (20 * COIN, recipient))
            assert_raises(ValueError, wallet.prepare, ML, RATE + 1, fingerprint(plan), payment)
            assert_raises(ValueError, wallet.prepare, ML, RATE, fingerprint(plan), (COIN + 1, recipient))
            with wallet.locked():
                assert_raises(sqlite3.OperationalError, other.prepare, ML, RATE, fingerprint(plan), payment)
            self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
            assert_raises(ValueError, wallet.prepare, ML, RATE, fingerprint(plan), payment)
            assert_equal(node.getrawmempool(), [])
            checks.append("classical or unknown target, excess amount, changed terms, busy journal and stale tip refused")
            first = self.prepare(wallet, "mixed-payment", ML, 14, payment)
            assert_raises(ValueError, other.preview, ML, RATE)
            other.db.close()
            assert_equal(node.getrawmempool(), [])
            # Terminate only the disposable worker after the journal commit and before relay.
            assert_raises(BrokenProcessPool, original.submit(os._exit, 17).result, 30)
            wallet.db.close()
        self.disconnect_nodes(0, 1)
        self.restart_node(0)
        with device(second, record) as restored:
            wallet, elapsed = timed(Wallet, node, restored, database, self.birth)
            assert_equal(wallet.scripts, self.scripts)
            self.report["restore_us"] = elapsed
            state, elapsed = timed(wallet.resume)
            assert_equal(state, "relayed")
            self.report["resume_us"] = elapsed
            assert_equal(node.getrawmempool(), [first])
            wallet.db.close()
            wallet = Wallet(node, restored, database, self.birth)
            assert_equal(wallet.resume(), "mempool")
            stale = Wallet(node, restored, folder / "stale.sqlite", self.birth)
            assert_raises(ValueError, stale.preview, ML, RATE)
            assert_raises(ValueError, stale.resume)
            stale.db.close()
            checks.append("signer exit, node restart, identical saved transaction relayed once")
            checks.append("journal-free restore detects untracked mempool activity")
            old = self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)[0]
            assert_equal(wallet.resume(), "confirmed")
            assert first in node.getblock(old)["tx"]
            self.generatetoaddress(peer, 2, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=self.no_op)
            self.connect_nodes(0, 1)
            self.sync_blocks()
            assert_equal(node.getblockheader(old)["confirmations"], -1)
            assert_equal(wallet.resume(), "mempool")
            assert_equal(node.getrawmempool(), [first])
            self.confirm(wallet, ML, first)
            checks.append("longer competing chain removed confirmation, original txid returned and reconfirmed")
            self.log.info("Reorganization recovered the same transaction after signer and node restart")
            # Restore again from the backup alone after confirmation, without the first journal.
            wallet.db.close()
            database = folder / "recovered.sqlite"
        with device(second, record) as cold:
            wallet = Wallet(node, cold, database, self.birth)
            assert_equal(wallet.preview(ML, RATE), (None, []))
            assert_equal(wallet.resume(), "idle")
            self.deposit(1, [(TAPROOT, RECEIVE, LIMIT - 1)])
            assert_equal(len(wallet.preview(ML, RATE)[1]), 1)
            checks.append("late Taproot receipt detected after a confirmed backup-only restore")
            for stage, target, count in (("rotate-to-falcon", FALCON, 2), ("rotate-to-ml", ML, 1),
                                         ("rotate-back", FALCON, 1)):
                txid = self.prepare(wallet, stage, target, count)
                assert_equal(wallet.resume(), "relayed")
                self.confirm(wallet, target, txid)
            assert_equal([r["change_index"] for r in self.report["sweeps"]], [0, 0, 1, 1])
            checks.append("both algorithms rotated and spent, no confirmed change address reused")
            self.deposit(2, [(TAPROOT, RECEIVE, 0)])
            rival = Wallet(node, cold, folder / "rival.sqlite", self.birth)
            a, _ = wallet.preview(FALCON, RATE)
            b, _ = rival.preview(FALCON, RATE + 1)
            wallet.prepare(FALCON, RATE, fingerprint(a))
            competing = rival.prepare(FALCON, RATE + 1, fingerprint(b))
            assert_equal(rival.resume(), "relayed")
            assert_raises(ValueError, wallet.resume)
            assert_equal(node.getrawmempool(), [competing])
            self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
            assert_equal(rival.resume(), "confirmed")
            assert_raises(ValueError, wallet.resume)
            checks.append("separate journals, conflicting spend refused both before and after confirmation")
            rival.db.close()
            wallet.db.close()
        self.log.info("Migration checks passed, %d stages", len(self.report["sweeps"]))
        if self.options.report:
            with self.options.report.open("x", encoding="utf-8") as file:
                json.dump(self.report, file, indent=2)
                file.write("\n")


if __name__ == "__main__":
    MigrationTest().main()
