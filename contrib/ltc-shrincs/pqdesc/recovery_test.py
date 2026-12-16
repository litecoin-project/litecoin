#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare interrupted signing on disposable regtest wallets with draft BIP 363."""

from contextlib import closing
import csv
import multiprocessing
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import time

from regtest_utils import confirm, fund
from feature_shrincs import WITNESS_VERSION, key_hash, message
from generate import reference
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, from_hex
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


CASES = ("clean", "before_commit", "after_commit", "after_sign", "old_snapshot", "backup_only", "second_copy")
WITHHELD = CASES[3:]
HYBRIDS = {"falcon512": 512, "mldsa44": 1054}
PASSWORD = "disposable regtest recovery fixture"
RATE = 10
INTERRUPTED = 73


def reserve(path, public, expected, interrupt=None):
    """Reserve a leaf in a test journal. The test supplies an independent expected position."""
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        changed = db.execute("UPDATE signing SET counter=counter+1 WHERE pk=? AND counter=?", (public, expected))
        if changed.rowcount != 1:
            return None
        if interrupt == "before_commit":
            os._exit(INTERRUPTED)
        db.commit()
        if interrupt == "after_commit":
            os._exit(INTERRUPTED)
        return expected


def interrupt_signer(path, public, case, module, secret, digest):
    """Exit a separate process at a known boundary without flushing Python state."""
    index = reserve(path, public, 0, case)
    assert_equal(index, 0)
    sig = reference(module).shrincs_sign(digest, b"", secret, index, None)
    path.with_suffix(".sig").write_bytes(sig)
    os._exit(INTERRUPTED)


def unsigned(coinbase, index, destination, fee):
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(coinbase.sha256, index))]
    tx.vout = [CTxOut(coinbase.vout[index].nValue - fee, destination)]
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.rehash()
    return tx


class RecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-regtestpq=1", "-regtestshrincs=1", "-acceptnonstdtxn=0"] for _ in range(2)]

    def add_options(self, parser):
        parser.add_argument("--reference", type=Path, required=True)
        parser.add_argument("--report", type=Path, required=True)

    def skip_test_if_missing_module(self):
        self.skip_if_no_sqlite()

    def record(self, case, suite, tx, destination, expected, started, counter=""):
        """Check the fee and payment before including the transaction in the peer's block."""
        elapsed = (time.perf_counter_ns() - started) // 1000
        assert_equal(len(tx.vin), 1)
        assert_equal(len(tx.vout), 1)
        assert_equal(tx.vout[0].scriptPubKey, destination)
        assert_equal(tx.get_vsize(), expected)
        assert_equal(COIN - tx.vout[0].nValue, expected * RATE)
        self.rows.append([case, suite, int(case in WITHHELD), counter, tx.get_weight(), expected, expected * RATE, elapsed])
        self.payments.append(tx)
        self.log.info("%s %s %d vB", case, suite, expected)

    def hybrid(self, wallet, suite, case, rate):
        source = self.addresses[suite][CASES.index(case)]
        target = self.addresses[suite][-1]
        preview = wallet.migrateregtestpq(source, target, rate)
        assert_equal(preview["inputs"], 1)
        signed = wallet.migrateregtestpq(source, target, rate, preview["psbt"])
        tx = from_hex(CTransaction(), signed["hex"])
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack), 4)
        tx.rehash()
        return tx

    def recover_hybrids(self):
        """Interrupt one actual Core process and restore encrypted backups on both nodes."""
        node, peer = self.nodes
        wallet = node.get_wallet_rpc("primary")
        wallet.walletpassphrase(PASSWORD, 120)
        self.pending = {}
        for suite in HYBRIDS:
            for case in WITHHELD:
                signed = self.hybrid(wallet, suite, case, RATE + 1)
                assert node.testmempoolaccept([signed.serialize().hex()])[0]["allowed"]
                self.pending[suite, case] = signed
            # There is no leaf reservation in v4. Stop after preview for both pre-sign cases.
            for i in (1, 2):
                quote = wallet.migrateregtestpq(self.addresses[suite][i], self.addresses[suite][-1], RATE)
                assert "hex" not in quote
            self.pay_hybrid(wallet, suite, "clean")

        assert_equal(node.getrawmempool(), [])
        node.process.kill()
        exitcode = node.process.wait(timeout=30)
        assert exitcode != 0
        node.stdout.close()
        node.stderr.close()
        node.running = node.rpc_connected = False
        self.start_node(0, self.extra_args[0])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        if "primary" not in node.listwallets():
            node.loadwallet("primary")
        wallet = node.get_wallet_rpc("primary")
        wallet.walletpassphrase(PASSWORD, 120)
        for case in CASES[1:4]:
            for suite in HYBRIDS:
                self.pay_hybrid(wallet, suite, case)

        for case in CASES[4:]:
            host = peer if case == "second_copy" else node
            backup = "initial" if case == "backup_only" else "snapshot"
            host.restorewallet(case, str(self.tmp / (backup + ".dat")))
            restored = host.get_wallet_rpc(case)
            restored.walletpassphrase(PASSWORD, 120)
            if case == "backup_only":
                assert_equal(restored.listregtestpqaddresses(), [])
                assert_equal(restored.recoverregtestpq(len(CASES) + 1), 2 * (len(CASES) + 1))
            found = {entry["address"] for entry in restored.listregtestpqaddresses()}
            assert_equal(found, {addr for keys in self.addresses.values() for addr in keys})
            for suite in HYBRIDS:
                self.pay_hybrid(restored, suite, case)
            host.unloadwallet(case)
        assert_equal(self.pending, {})
        wallet.walletlock()

    def pay_hybrid(self, wallet, suite, case):
        started = time.perf_counter_ns()
        tx = self.hybrid(wallet, suite, case, RATE)
        self.record(case, suite, tx, self.targets[suite], HYBRIDS[suite], started)
        if case in WITHHELD:
            first = self.pending.pop((suite, case))
            assert_equal(first.vin[0].prevout.serialize(), tx.vin[0].prevout.serialize())
            assert first.hash != tx.hash

    def recover_shrincs(self, case, seed, public, index):
        """Compare a trusted reservation with a restored or untrusted signer."""
        db = self.tmp / (case + ".db")
        old = db.with_suffix(".snapshot")
        with closing(sqlite3.connect(db)) as journal:
            journal.execute("CREATE TABLE signing(pk BLOB PRIMARY KEY, counter INTEGER)")
            journal.execute("INSERT INTO signing VALUES(?, 0)", (public,))
            journal.commit()
        shutil.copyfile(db, old)
        secret, restored = self.ref.shrincs_keygen(seed, self.shape)
        assert_equal(restored, public)
        dest = self.targets["falcon512"]
        spent = [self.funding.vout[index]]
        first = unsigned(self.funding, index, dest, 245 * (RATE + 1))
        digest = message(first, spent, 0)
        if case != "clean":
            worker = multiprocessing.get_context("spawn").Process(
                target=interrupt_signer, args=(db, public, case, self.options.reference, secret, digest))
            worker.start()
            worker.join(120)
            if worker.is_alive():
                worker.kill()
                worker.join()
                raise AssertionError("Signer timed out")
            assert_equal(worker.exitcode, INTERRUPTED)
        if case in WITHHELD:
            sig = db.with_suffix(".sig").read_bytes()
            assert self.ref.shrincs_verify(digest, sig, b"", public)
            first.wit.vtxinwit[0].scriptWitness.stack = [sig, public]
            assert self.nodes[0].testmempoolaccept([first.serialize().hex()])[0]["allowed"]
        else:
            assert not db.with_suffix(".sig").exists()

        # A test-only record outside the interrupted process detects a stale snapshot.
        expected = 0 if case in ("clean", "before_commit") else 1
        with closing(sqlite3.connect(db)) as journal:
            assert_equal(journal.execute("SELECT counter FROM signing").fetchone(), (expected,))
        if case == "old_snapshot":
            shutil.copyfile(old, db)
            with closing(sqlite3.connect(db)) as journal:
                assert_equal(journal.execute("SELECT counter FROM signing").fetchone(), (0,))
            assert_equal(reserve(db, public, expected), None)
        if case == "backup_only":
            # A different tree shape with the same seed cannot restore the funded commitment.
            wrong = bytes([self.ref.FXMSS_SHAPE_UNBALANCED, 1])
            assert key_hash(self.ref.shrincs_keygen(seed, wrong)[1]) != key_hash(public)
        if case in ("backup_only", "old_snapshot", "second_copy"):
            # A restored or secondary signer never imports or resumes a counter.
            secret, restored = self.ref.shrincs_keygen(seed, self.shape)
            assert_equal(restored, public)
            counter = None
        else:
            counter = reserve(db, public, expected)
            assert_equal(counter, expected)
        size = {0: 245, 1: 249, None: 1552}[counter]
        started = time.perf_counter_ns()
        tx = unsigned(self.funding, index, dest, size * RATE)
        msg = message(tx, spent, 0)
        assert msg != digest
        sig = self.ref.shrincs_sign(msg, b"", secret, counter, None)
        assert_equal(sig[0], 255 if counter is None else 254 - counter)
        assert self.ref.shrincs_verify(msg, sig, b"", public)
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, public]
        self.record(case, "shrincs", tx, dest, size, started, "stateless" if counter is None else counter)

    def run_test(self):
        self.tmp = Path(self.options.tmpdir)
        self.ref = reference(self.options.reference)
        self.shape = bytes([self.ref.FXMSS_SHAPE_UNBALANCED, 2])
        self.rows, self.payments = [], []
        node, peer = self.nodes
        node.createwallet(wallet_name="primary", descriptors=True, passphrase=PASSWORD)
        wallet = node.get_wallet_rpc("primary")
        wallet.backupwallet(str(self.tmp / "initial.dat"))
        wallet.walletpassphrase(PASSWORD, 120)
        self.addresses = {suite: [wallet.getnewregtestpqaddress(suite) for _ in range(len(CASES) + 1)]
                          for suite in HYBRIDS}
        wallet.walletlock()
        wallet.backupwallet(str(self.tmp / "snapshot.dat"))
        scripts = {suite: [bytes.fromhex(node.validateaddress(a)["scriptPubKey"]) for a in keys]
                   for suite, keys in self.addresses.items()}
        self.targets = {suite: keys[-1] for suite, keys in scripts.items()}
        seeds = [secrets.token_bytes(48) for _ in CASES]
        keys = [self.ref.shrincs_keygen(seed, self.shape)[1] for seed in seeds]
        outputs = [program_to_witness_script(WITNESS_VERSION, key_hash(pk)) for pk in keys]
        outputs.extend(script for group in scripts.values() for script in group[:-1])
        assert_equal(len(set(outputs)), len(CASES) * 3)
        self.funding = fund(self, outputs, amount=COIN)
        self.recover_hybrids()
        for i, case in enumerate(CASES):
            self.recover_shrincs(case, seeds[i], keys[i], i)
        for host in (node, peer):
            assert_equal(host.getrawmempool(), [])
        assert_equal(len(self.payments), len(outputs))
        assert_equal({tx.vin[0].prevout.n for tx in self.payments}, set(range(len(outputs))))
        assert all(tx.vin[0].prevout.hash == self.funding.sha256 for tx in self.payments)
        confirm(self, self.payments)
        with self.options.report.open("w", newline="", encoding="ascii") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(["event", "suite", "prior_withheld", "leaf_counter", "weight_WU", "size_vB",
                             "fee_litoshi", "build_sign_us"])
            writer.writerows(self.rows)


if __name__ == "__main__":
    RecoveryTest().main()
