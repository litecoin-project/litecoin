#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise native regtest custody, backup recovery and optional offscreen Qt approval."""

from concurrent.futures import ThreadPoolExecutor
import csv
import os
from pathlib import Path
import shutil
import sqlite3

from regtest_utils import fund
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.messages import COIN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy

PASSPHRASE = "regtest test fixture"
RATE = 10


class NativeWallet(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)]

    def add_options(self, parser):
        parser.add_argument("--qt-binary", help="Dedicated test build linked with qt_driver.cpp")
        parser.add_argument("--screenshots", type=Path)
        parser.add_argument("--report", type=Path)

    def skip_test_if_missing_module(self):
        self.skip_if_no_sqlite()

    def check_payment(self, txid, target, amount, kind):
        node, peer = self.nodes
        entry = node.getmempoolentry(txid)
        tx = node.getrawtransaction(txid, True)
        assert_equal(len(tx["vout"]), 1)
        assert_equal(tx["vout"][0]["scriptPubKey"]["hex"], node.validateaddress(target)["scriptPubKey"])
        assert_equal(tx["vout"][0]["value"], amount)
        assert_equal(entry["fees"]["base"] * COIN, RATE * entry["vsize"])
        assert all(len(vin["txinwitness"]) == 4 for vin in tx["vin"])
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        for host in (node, peer):
            assert_equal(host.gettxout(txid, 0, False)["value"], amount)
        self.rows.append([kind, len(tx["vin"]), tx["size"], entry["vsize"], int(entry["fees"]["base"] * COIN)])
        self.log.info("Confirmed %s", self.rows[-1])

    def sign(self, wallet, source, target, passphrase, kind):
        node = self.nodes[0]
        quote = wallet.migrateregtestpq(source, target, RATE)
        assert "hex" not in quote
        assert_raises_rpc_error(-13, "walletpassphrase", wallet.migrateregtestpq, source, target, RATE, quote["psbt"])
        wallet.walletpassphrase(passphrase, 60)
        assert_raises_rpc_error(-4, "Migration changed", wallet.migrateregtestpq, source, target, RATE + 1, quote["psbt"])
        assert_raises_rpc_error(-4, "Migration changed", wallet.migrateregtestpq, source, target, RATE, quote["psbt"] + "x")
        approved = wallet.migrateregtestpq(source, target, RATE, quote["psbt"])
        wallet.walletlock()
        assert_equal(approved.pop("psbt"), quote["psbt"])
        assert_equal(node.getrawmempool(), [])
        result = node.testmempoolaccept([approved["hex"]])[0]
        assert result["allowed"], result
        assert_equal(result["vsize"], quote["vsize"])
        self.check_payment(node.sendrawtransaction(approved["hex"]), target, quote["amount"], kind)

    def run_test(self):
        node, peer = self.nodes
        self.rows = []
        self.restart_node(1, ["-regtestpq=0"])
        assert_raises_rpc_error(-32601, "Requires -regtestpq", peer.listregtestpqaddresses)
        assert_raises_rpc_error(-32601, "Requires -regtestpq", peer.recoverregtestpq)
        self.restart_node(1, self.extra_args[1])
        self.connect_nodes(0, 1)
        node.createwallet(wallet_name="plain", descriptors=True)
        ordinary = node.get_wallet_rpc("plain").getnewaddress()
        assert_raises_rpc_error(-4, "encrypted SQLite", node.get_wallet_rpc("plain").getnewregtestpqaddress, "mldsa44")
        node.unloadwallet("plain")
        node.createwallet(wallet_name="vault", descriptors=True, passphrase=PASSPHRASE)
        wallet = node.get_wallet_rpc("vault")
        initial = Path(self.options.tmpdir) / "before-addresses.dat"
        wallet.backupwallet(str(initial))
        assert_raises_rpc_error(-13, "walletpassphrase", wallet.getnewregtestpqaddress, "mldsa44")
        assert_raises_rpc_error(-13, "walletpassphrase", wallet.recoverregtestpq)
        for count in (0, 257):
            assert_raises_rpc_error(-8, "1 to 256", wallet.recoverregtestpq, count)
        wallet.walletpassphrase(PASSPHRASE, 60)
        ml = wallet.getnewregtestpqaddress("mldsa44")
        early = Path(self.options.tmpdir) / "early.dat"
        wallet.backupwallet(str(early))
        falcon = wallet.getnewregtestpqaddress("falcon512")
        wallet.walletlock()
        assert_equal({item["address"] for item in wallet.listregtestpqaddresses()}, {ml, falcon})
        script = bytes.fromhex(node.validateaddress(ml)["scriptPubKey"])
        coinbase = fund(self, [script, script])
        assert_equal(sum(item["amount"] for item in wallet.listregtestpqaddresses()), 6)
        assert_equal([coin["spendable"] for coin in wallet.listunspent()], [False, False])
        assert_raises_rpc_error(-4, "Insufficient funds", wallet.walletcreatefundedpsbt, [], [{ordinary: 1}], 0, {"fee_rate": RATE})
        assert_raises_rpc_error(-8, "distinct", wallet.migrateregtestpq, ml, ordinary, RATE)
        assert_raises_rpc_error(-8, "distinct", wallet.migrateregtestpq, ml, ml, RATE)
        original = wallet.migrateregtestpq(ml, falcon, RATE)
        assert_equal(original["inputs"], 2)
        coin = {"txid": coinbase.hash, "vout": 1}
        wallet.lockunspent(False, [coin])
        assert_equal(wallet.migrateregtestpq(ml, falcon, RATE)["inputs"], 1)
        assert_raises_rpc_error(-4, "Migration changed", wallet.migrateregtestpq, ml, falcon, RATE, original["psbt"])
        wallet.lockunspent(True, [coin])
        current = Path(self.options.tmpdir) / "current.dat"
        wallet.backupwallet(str(current))
        node.unloadwallet("vault")
        node.restorewallet("early", str(early))
        early_wallet = node.get_wallet_rpc("early")
        assert_equal([item["address"] for item in early_wallet.listregtestpqaddresses()], [ml])
        assert_raises_rpc_error(-8, "distinct", early_wallet.migrateregtestpq, ml, falcon, RATE)
        early_wallet.walletpassphrase(PASSPHRASE, 60)
        assert_equal(early_wallet.recoverregtestpq(1), 2)
        assert_equal(early_wallet.migrateregtestpq(ml, falcon, RATE), original)
        node.unloadwallet("early")

        # Alter one authentication tag at a time in disposable backups.
        for damaged_address in (ml, falcon):
            self.check_corruption(current, ml, falcon, damaged_address, original)

        node.restorewallet("restored", str(initial))
        recovered = node.get_wallet_rpc("restored")
        assert_equal(recovered.listregtestpqaddresses(), [])
        recovered.walletpassphrase(PASSPHRASE, 60)
        for _ in range(2):
            assert_equal(recovered.recoverregtestpq(1), 2)
            assert_equal({item["address"] for item in recovered.listregtestpqaddresses()}, {ml, falcon})
        recovered.walletlock()
        assert_equal(recovered.migrateregtestpq(ml, falcon, RATE), original)
        self.sign(recovered, ml, falcon, PASSPHRASE, "ML-DSA-44 to Falcon-512")
        recovered.walletpassphrasechange(PASSPHRASE, PASSPHRASE + " changed")
        node.unloadwallet("restored")
        node.loadwallet("restored")
        recovered.walletpassphrase(PASSPHRASE + " changed", 60)
        assert_equal(recovered.recoverregtestpq(1), 2)
        assert_equal(len(recovered.listregtestpqaddresses()), 2)
        recovered.walletlock()
        self.sign(recovered, falcon, ml, PASSPHRASE + " changed", "Falcon-512 to ML-DSA-44")
        node.unloadwallet("restored")
        self.check_parallel_restore()
        if self.options.qt_binary:
            node.restorewallet("qt_recovery", str(initial))
            node.unloadwallet("qt_recovery")
            self.check_gui(ml)
        if self.options.report:
            with self.options.report.open("w", newline="", encoding="utf-8") as file:
                writer = csv.writer(file, lineterminator="\n")
                writer.writerow(["path", "inputs", "bytes", "policy_vbytes", "fee_litoshi"])
                writer.writerows(self.rows)

    def check_parallel_restore(self):
        """Recover two independent wallets concurrently from backups made before first use."""
        node = self.nodes[0]
        names = ("east", "west")
        for name in names:
            node.createwallet(wallet_name=name, descriptors=True, passphrase=PASSPHRASE)
            wallet = node.get_wallet_rpc(name)
            wallet.backupwallet(str(Path(self.options.tmpdir) / (name + ".dat")))
            wallet.walletpassphrase(PASSPHRASE, 120)

        def generate(name):
            rpc = get_rpc_proxy(node.url.rstrip("/") + "/wallet/" + name, 0, timeout=120)
            return {rpc.getnewregtestpqaddress(suite) for _ in range(20) for suite in ("mldsa44", "falcon512")}

        with ThreadPoolExecutor(max_workers=2) as workers:
            east, west = workers.map(generate, names)
        assert_equal(len(east | west), 80)
        for name in names:
            node.unloadwallet(name)
            node.restorewallet(name + "_copy", str(Path(self.options.tmpdir) / (name + ".dat")))

        def restore(name):
            rpc = get_rpc_proxy(node.url.rstrip("/") + "/wallet/" + name + "_copy", 0, timeout=120)
            rpc.walletpassphrase(PASSPHRASE, 120)
            assert_equal(rpc.recoverregtestpq(), 40)
            rpc.walletlock()
            return {item["address"] for item in rpc.listregtestpqaddresses()}

        with ThreadPoolExecutor(max_workers=2) as workers:
            assert_equal(list(workers.map(restore, names)), [east, west])
        for name in names:
            node.unloadwallet(name + "_copy")
        self.log.info("Restored 80 addresses across two concurrent wallets")

    def check_corruption(self, current, ml, falcon, damaged_address, original):
        node = self.nodes[0]
        name = "damaged_source" if damaged_address == ml else "damaged_destination"
        damaged = Path(self.options.tmpdir) / (name + ".dat")
        shutil.copyfile(current, damaged)
        db = sqlite3.connect(damaged)
        with db:
            target = bytes.fromhex(node.validateaddress(damaged_address)["scriptPubKey"])
            records = [(k, v) for k, v in db.execute("SELECT key, value FROM main") if b"regtestpqkey1" in k]
            assert_equal(len(records), 2)
            [(key, value)] = [(k, v) for k, v in records if k.endswith(target)]
            db.execute("UPDATE main SET value=? WHERE key=?", (value[:-1] + bytes([value[-1] ^ 1]), key))
        db.close()
        node.restorewallet(name, str(damaged))
        bad = node.get_wallet_rpc(name)
        bad.walletpassphrase(PASSPHRASE, 60)
        assert_raises_rpc_error(-1, "authentication failed", bad.migrateregtestpq, ml, falcon, RATE, original["psbt"])
        assert_raises_rpc_error(-1, "authentication failed", bad.recoverregtestpq, 1)
        node.unloadwallet(name)

    def check_gui(self, ml):
        """Restart with the test-only Qt driver and check the resulting payment on both nodes."""
        node = self.nodes[0]
        self.stop_node(0)
        work = Path(self.options.tmpdir) / "qt"
        work.mkdir()
        os.environ.update(QT_QPA_PLATFORM="offscreen", LTC_PQ_GUI_TEST=str(work), LTC_PQ_GUI_SOURCE=ml)
        node.args[0] = str(Path(self.options.qt_binary).resolve())
        self.start_node(0, self.extra_args[0] + ["-server=1", "-wallet=vault", "-splash=0", "-lang=en"])
        self.connect_nodes(0, 1)
        wallet = node.get_wallet_rpc("vault")
        self.wait_until(lambda: (work / "cancelled").exists(), timeout=45)
        assert_equal(node.getrawmempool(), [])
        assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
        target = (work / "address").read_text(encoding="utf-8")
        assert_equal(len(wallet.listregtestpqaddresses()), 3)
        quote = wallet.migrateregtestpq(ml, target, RATE)
        (work / "approve").touch()
        self.wait_until(lambda: (work / "done").exists(), timeout=45)
        assert_equal(wallet.getwalletinfo()["unlocked_until"], 0)
        [txid] = node.getrawmempool()
        assert txid in (work / "done").read_text(encoding="utf-8")
        self.check_payment(txid, target, quote["amount"], "Qt ML-DSA-44 to Falcon-512")
        self.stop_node(0)
        (work / "restore").touch()
        self.start_node(0, self.extra_args[0] + ["-server=1", "-wallet=qt_recovery", "-splash=0", "-lang=en"])
        self.connect_nodes(0, 1)
        self.wait_until(lambda: (work / "recovered").exists(), timeout=45)
        assert_equal((work / "recovered").read_text(encoding="utf-8"), target)
        recovered = node.get_wallet_rpc("qt_recovery")
        assert_equal(recovered.getwalletinfo()["unlocked_until"], 0)
        assert_equal(len(recovered.listregtestpqaddresses()), 4)
        self.sign(recovered, target, ml, PASSPHRASE, "Qt recovery Falcon-512 to ML-DSA-44")
        if self.options.screenshots:
            self.options.screenshots.mkdir(parents=True, exist_ok=True)
            for name in ("review.png", "confirmation.png", "sent.png", "restored.png"):
                shutil.copyfile(work / name, self.options.screenshots / name)
        self.stop_node(0)
        node.args[0] = node.binary
        self.start_node(0, self.extra_args[0])
        node.loadwallet("qt_recovery")
        recovered = node.get_wallet_rpc("qt_recovery")
        known = {item["address"] for item in recovered.listregtestpqaddresses()}
        assert_equal(len(known), 4)
        recovered.walletpassphrase(PASSPHRASE, 60)
        assert recovered.getnewregtestpqaddress("falcon512") not in known
        recovered.walletlock()


if __name__ == "__main__":
    NativeWallet().main()
