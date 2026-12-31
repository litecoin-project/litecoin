#!/usr/bin/env python3
# Copyright (c) 2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Migrating a wallet from legacy to descriptor."""

import glob
import http.client
import os
import random
import shutil
import threading
from decimal import Decimal
from test_framework.address import (
    key_to_p2pkh,
    key_to_p2wpkh,
    script_to_p2sh,
)
from test_framework.authproxy import JSONRPCException
from test_framework.descriptors import descsum_create
from test_framework.key import ECKey
from test_framework.messages import COIN, CTransaction, CTxOut
from test_framework.script_util import key_to_p2pkh_script, script_to_p2sh_script, script_to_p2wsh_script
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    find_vout_for_address,
    get_rpc_proxy,
)
from test_framework.wallet_util import (
    get_generate_key,
)


class WalletMigrationTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[]]
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()
        self.skip_if_no_bdb()

    def assert_is_sqlite(self, wallet_name):
        wallet_file_path = os.path.join(self.nodes[0].datadir, "regtest/wallets", wallet_name, self.wallet_data_filename)
        with open(wallet_file_path, 'rb') as f:
            file_magic = f.read(16)
            assert_equal(file_magic, b'SQLite format 3\x00')
        assert_equal(self.nodes[0].get_wallet_rpc(wallet_name).getwalletinfo()["format"], "sqlite")

    def create_legacy_wallet(self, wallet_name, blank=False):
        self.nodes[0].createwallet(wallet_name=wallet_name, blank=blank, descriptors=False)
        wallet = self.nodes[0].get_wallet_rpc(wallet_name)
        assert_equal(wallet.getwalletinfo()["descriptors"], False)
        assert_equal(wallet.getwalletinfo()["format"], "bdb")
        return wallet

    def assert_addr_info_equal(self, addr_info, addr_info_old):
        assert_equal(addr_info["address"], addr_info_old["address"])
        assert_equal(addr_info["scriptPubKey"], addr_info_old["scriptPubKey"])
        assert_equal(addr_info["ismine"], addr_info_old["ismine"])
        assert_equal(addr_info["hdkeypath"], addr_info_old["hdkeypath"])
        assert_equal(addr_info["solvable"], addr_info_old["solvable"])
        assert_equal(addr_info["ischange"], addr_info_old["ischange"])
        assert_equal(addr_info["hdmasterfingerprint"], addr_info_old["hdmasterfingerprint"])

    def assert_list_txs_equal(self, received_list_txs, expected_list_txs):
        for d in received_list_txs:
            if "parent_descs" in d:
                del d["parent_descs"]
        for d in expected_list_txs:
            if "parent_descs" in d:
                del d["parent_descs"]
        assert_equal(received_list_txs, expected_list_txs)

    def wallet_has_tx(self, wallet, txid):
        try:
            wallet.gettransaction(txid)
            return True
        except JSONRPCException as e:
            if e.error["code"] == -5:
                return False
            raise

    # Descriptor migration preserves legacy keys, balances and transaction history,
    # including payments received directly on a seed initialized in a blank wallet.
    def test_basic(self):
        default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)

        self.log.info("Test migration of a basic keys only wallet without balance")
        basic0 = self.create_legacy_wallet("basic0")

        addr = basic0.getnewaddress()
        change = basic0.getrawchangeaddress()

        old_addr_info = basic0.getaddressinfo(addr)
        old_change_addr_info = basic0.getaddressinfo(change)
        assert_equal(old_addr_info["ismine"], True)
        assert_equal(old_addr_info["hdkeypath"], "m/0'/0'/0'")
        assert_equal(old_change_addr_info["ismine"], True)
        assert_equal(old_change_addr_info["hdkeypath"], "m/0'/1'/0'")

        # Note: migration could take a while.
        basic0.migratewallet()

        # Verify created descriptors
        assert_equal(basic0.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("basic0")

        # The wallet should create the following descriptors:
        # * BIP32 descriptors in the form of "0'/0'/*" and "0'/1'/*" (2 descriptors)
        # * BIP44 descriptors in the form of "44'/1'/0'/0/*" and "44'/1'/0'/1/*" (2 descriptors)
        # * BIP49 descriptors, P2SH(P2WPKH), in the form of "49'/1'/0'/0/*" and "49'/1'/0'/1/*" (2 descriptors)
        # * BIP84 descriptors, P2WPKH, in the form of "84'/1'/0'/1/*" and "84'/1'/0'/1/*" (2 descriptors)
        # * BIP86 descriptors, P2TR, in the form of "86'/1'/0'/0/*" and "86'/1'/0'/1/*" (2 descriptors)
        # * A combo(PK) descriptor for the wallet master key.
        # * MWEB receive and change descriptors (2 descriptors).
        # So, should have a total of 13 descriptors on it.
        descs = basic0.listdescriptors()["descriptors"]
        assert_equal(len(basic0.listdescriptors()["descriptors"]), 13)

        # Compare addresses info
        addr_info = basic0.getaddressinfo(addr)
        change_addr_info = basic0.getaddressinfo(change)
        self.assert_addr_info_equal(addr_info, old_addr_info)
        self.assert_addr_info_equal(change_addr_info, old_change_addr_info)

        addr_info = basic0.getaddressinfo(basic0.getnewaddress("", "bech32"))
        assert_equal(addr_info["hdkeypath"], "m/84'/1'/0'/0/0")

        self.log.info("Test migration of a basic keys only wallet with a balance")
        basic1 = self.create_legacy_wallet("basic1")

        for _ in range(0, 10):
            default.sendtoaddress(basic1.getnewaddress(), 1)

        self.generate(self.nodes[0], 1)

        for _ in range(0, 5):
            basic1.sendtoaddress(default.getnewaddress(), 0.5)

        self.generate(self.nodes[0], 1)
        bal = basic1.getbalance()
        txs = basic1.listtransactions()

        basic1.migratewallet()
        assert_equal(basic1.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("basic1")
        assert_equal(basic1.getbalance(), bal)
        self.assert_list_txs_equal(basic1.listtransactions(), txs)

        # restart node and verify that everything is still there
        self.restart_node(0)
        default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        self.nodes[0].loadwallet("basic1")
        basic1 = self.nodes[0].get_wallet_rpc("basic1")
        assert_equal(basic1.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("basic1")
        assert_equal(basic1.getbalance(), bal)
        self.assert_list_txs_equal(basic1.listtransactions(), txs)

        self.log.info("Test migration of a wallet with balance received on the seed")
        basic2 = self.create_legacy_wallet("basic2", blank=True)
        basic2_seed = get_generate_key()
        basic2.sethdseed(True, basic2_seed.privkey)
        assert_equal(basic2.getbalance(), 0)

        # Receive coins on different output types for the same seed
        basic2_balance = 0
        for addr in [basic2_seed.p2pkh_addr, basic2_seed.p2wpkh_addr, basic2_seed.p2sh_p2wpkh_addr]:
            send_value = random.randint(1, 4)
            default.sendtoaddress(addr, send_value)
            basic2_balance += send_value
            self.generate(self.nodes[0], 1)
            assert_equal(basic2.getbalance(), basic2_balance)
        basic2_txs = basic2.listtransactions()

        # Now migrate and test that we still see have the same balance/transactions
        basic2.migratewallet()
        assert_equal(basic2.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("basic2")
        assert_equal(basic2.getbalance(), basic2_balance)
        self.assert_list_txs_equal(basic2.listtransactions(), basic2_txs)

    def test_multisig(self):
        default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)

        # Contrived case where all the multisig keys are in a single wallet
        self.log.info("Test migration of a wallet with all keys for a multisig")
        multisig0 = self.create_legacy_wallet("multisig0")
        addr1 = multisig0.getnewaddress()
        addr2 = multisig0.getnewaddress()
        addr3 = multisig0.getnewaddress()

        ms_info = multisig0.addmultisigaddress(2, [addr1, addr2, addr3])

        multisig0.migratewallet()
        assert_equal(multisig0.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("multisig0")
        ms_addr_info = multisig0.getaddressinfo(ms_info["address"])
        assert_equal(ms_addr_info["ismine"], True)
        assert_equal(ms_addr_info["desc"], ms_info["descriptor"])
        assert_equal("multisig0_watchonly" in self.nodes[0].listwallets(), False)
        assert_equal("multisig0_solvables" in self.nodes[0].listwallets(), False)

        pub1 = multisig0.getaddressinfo(addr1)["pubkey"]
        pub2 = multisig0.getaddressinfo(addr2)["pubkey"]

        # Some keys in multisig do not belong to this wallet
        self.log.info("Test migration of a wallet that has some keys in a multisig")
        self.nodes[0].createwallet(wallet_name="multisig1")
        multisig1 = self.nodes[0].get_wallet_rpc("multisig1")
        ms_info = multisig1.addmultisigaddress(2, [multisig1.getnewaddress(), pub1, pub2])
        ms_info2 = multisig1.addmultisigaddress(2, [multisig1.getnewaddress(), pub1, pub2])
        assert_equal(multisig1.getwalletinfo()["descriptors"], False)

        addr1 = ms_info["address"]
        addr2 = ms_info2["address"]
        txid = default.sendtoaddress(addr1, 10)
        multisig1.importaddress(addr1)
        assert_equal(multisig1.getaddressinfo(addr1)["ismine"], False)
        assert_equal(multisig1.getaddressinfo(addr1)["iswatchonly"], True)
        assert_equal(multisig1.getaddressinfo(addr1)["solvable"], True)
        self.generate(self.nodes[0], 1)
        multisig1.gettransaction(txid)
        assert_equal(multisig1.getbalances()["watchonly"]["trusted"], 10)
        assert_equal(multisig1.getaddressinfo(addr2)["ismine"], False)
        assert_equal(multisig1.getaddressinfo(addr2)["iswatchonly"], False)
        assert_equal(multisig1.getaddressinfo(addr2)["solvable"], True)

        # Migrating multisig1 should see the multisig is no longer part of multisig1
        # A new wallet multisig1_watchonly is created which has the multisig address
        # Transaction to multisig is in multisig1_watchonly and not multisig1
        multisig1.migratewallet()
        assert_equal(multisig1.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("multisig1")
        assert_equal(multisig1.getaddressinfo(addr1)["ismine"], False)
        assert_equal(multisig1.getaddressinfo(addr1)["iswatchonly"], False)
        assert_equal(multisig1.getaddressinfo(addr1)["solvable"], False)
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", multisig1.gettransaction, txid)
        assert_equal(multisig1.getbalance(), 0)
        assert_equal(multisig1.listtransactions(), [])

        assert_equal("multisig1_watchonly" in self.nodes[0].listwallets(), True)
        ms1_watchonly = self.nodes[0].get_wallet_rpc("multisig1_watchonly")
        ms1_wallet_info = ms1_watchonly.getwalletinfo()
        assert_equal(ms1_wallet_info['descriptors'], True)
        assert_equal(ms1_wallet_info['private_keys_enabled'], False)
        self.assert_is_sqlite("multisig1_watchonly")
        assert_equal(ms1_watchonly.getaddressinfo(addr1)["ismine"], True)
        assert_equal(ms1_watchonly.getaddressinfo(addr1)["solvable"], True)
        # Because addr2 was not being watched, it isn't in multisig1_watchonly but rather multisig1_solvables
        assert_equal(ms1_watchonly.getaddressinfo(addr2)["ismine"], False)
        assert_equal(ms1_watchonly.getaddressinfo(addr2)["solvable"], False)
        ms1_watchonly.gettransaction(txid)
        assert_equal(ms1_watchonly.getbalance(), 10)

        # Migrating multisig1 should see the second multisig is no longer part of multisig1
        # A new wallet multisig1_solvables is created which has the second address
        # This should have no transactions
        assert_equal("multisig1_solvables" in self.nodes[0].listwallets(), True)
        ms1_solvable = self.nodes[0].get_wallet_rpc("multisig1_solvables")
        ms1_wallet_info = ms1_solvable.getwalletinfo()
        assert_equal(ms1_wallet_info['descriptors'], True)
        assert_equal(ms1_wallet_info['private_keys_enabled'], False)
        self.assert_is_sqlite("multisig1_solvables")
        assert_equal(ms1_solvable.getaddressinfo(addr1)["ismine"], False)
        assert_equal(ms1_solvable.getaddressinfo(addr1)["solvable"], False)
        assert_equal(ms1_solvable.getaddressinfo(addr2)["ismine"], True)
        assert_equal(ms1_solvable.getaddressinfo(addr2)["solvable"], True)
        assert_equal(ms1_solvable.getbalance(), 0)
        assert_equal(ms1_solvable.listtransactions(), [])


    def test_watched_segwit_multisig(self):
        for address_type in ["bech32", "p2sh-segwit"]:
            self.log.info(f"Test migration of a wallet that watches a {address_type} multisig")
            wallet = self.create_legacy_wallet(f"watched_multisig_{address_type}")
            default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)

            multisig = default.createmultisig(2, [get_generate_key().pubkey for _ in range(3)], address_type)
            res = wallet.importmulti([{"desc": multisig["descriptor"], "timestamp": "now", "watchonly": True}])
            assert_equal(res[0]["success"], True)
            txid = default.sendtoaddress(multisig["address"], 10)
            self.generate(self.nodes[0], 1)
            assert_equal(wallet.getbalances()["watchonly"]["trusted"], 10)
            old_info = wallet.getaddressinfo(multisig["address"])
            assert_equal(old_info["iswatchonly"], True)
            assert_equal(old_info["solvable"], True)

            info = wallet.migratewallet()
            assert_equal(wallet.getwalletinfo()["descriptors"], True)
            assert_equal(wallet.getaddressinfo(multisig["address"])["ismine"], False)
            assert "solvables_name" not in info

            # The multisig is in the watchonly wallet, with its descriptor, transaction and balance
            watchonly = self.nodes[0].get_wallet_rpc(info["watchonly_name"])
            addr_info = watchonly.getaddressinfo(multisig["address"])
            assert_equal(addr_info["ismine"], True)
            assert_equal(addr_info["desc"], old_info["desc"])
            watchonly.gettransaction(txid)
            assert_equal(watchonly.getbalances()["mine"]["trusted"], 10)

    def test_watched_multisig_with_own_key(self):
        self.log.info("Test migration of a wallet that watches a multisig with one of its own keys")
        wallet = self.create_legacy_wallet("own_key_multisig")
        default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)

        own_address = wallet.getnewaddress()
        own_pubkey = wallet.getaddressinfo(own_address)["pubkey"]
        multisig = default.createmultisig(2, [own_pubkey, get_generate_key().pubkey, get_generate_key().pubkey], "bech32")
        res = wallet.importmulti([{"desc": multisig["descriptor"], "timestamp": "now", "watchonly": True}])
        assert_equal(res[0]["success"], True)
        default.sendtoaddress(own_address, 1)
        default.sendtoaddress(multisig["address"], 10)
        self.generate(self.nodes[0], 1)

        # The key stays in the wallet, the multisig moves to the watchonly wallet
        info = wallet.migratewallet()
        assert_equal(wallet.getaddressinfo(own_address)["ismine"], True)
        assert_equal(wallet.getaddressinfo(multisig["address"])["ismine"], False)
        assert_equal(wallet.getbalances()["mine"]["trusted"], 1)
        wallet.sendtoaddress(default.getnewaddress(), 0.5)
        watchonly = self.nodes[0].get_wallet_rpc(info["watchonly_name"])
        assert_equal(watchonly.getaddressinfo(own_address)["ismine"], False)
        assert_equal(watchonly.getaddressinfo(multisig["address"])["ismine"], True)
        assert_equal(watchonly.getbalances()["mine"]["trusted"], 10)

    def test_other_watchonly(self):
        default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)

        # Wallet with an imported address. Should be the same thing as the multisig test
        self.log.info("Test migration of a wallet with watchonly imports")
        self.nodes[0].createwallet(wallet_name="imports0")
        imports0 = self.nodes[0].get_wallet_rpc("imports0")
        assert_equal(imports0.getwalletinfo()["descriptors"], False)

        # External address label
        imports0.setlabel(default.getnewaddress(), "external")

        # Normal non-watchonly tx
        received_addr = imports0.getnewaddress()
        imports0.setlabel(received_addr, "Receiving")
        received_txid = default.sendtoaddress(received_addr, 10)

        # Watchonly tx
        import_addr = default.getnewaddress()
        imports0.importaddress(import_addr)
        imports0.setlabel(import_addr, "imported")
        received_watchonly_txid = default.sendtoaddress(import_addr, 10)

        # Received watchonly tx that is then spent
        import_sent_addr = default.getnewaddress()
        imports0.importaddress(import_sent_addr)
        received_sent_watchonly_txid = default.sendtoaddress(import_sent_addr, 10)
        received_sent_watchonly_vout = find_vout_for_address(self.nodes[0], received_sent_watchonly_txid, import_sent_addr)
        send = default.sendall(recipients=[default.getnewaddress()], options={"inputs": [{"txid": received_sent_watchonly_txid, "vout": received_sent_watchonly_vout}]})
        sent_watchonly_txid = send["txid"]

        # Tx that has both a watchonly and spendable output
        watchonly_spendable_txid = default.send(outputs=[{received_addr: 1}, {import_addr: 1}])["txid"]

        self.generate(self.nodes[0], 1)

        balances = imports0.getbalances()
        spendable_bal = balances["mine"]["trusted"]
        watchonly_bal = balances["watchonly"]["trusted"]
        assert_equal(len(imports0.listtransactions(include_watchonly=True)), 6)

        # Migrate
        imports0.migratewallet()
        assert_equal(imports0.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("imports0")
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", imports0.gettransaction, received_watchonly_txid)
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", imports0.gettransaction, received_sent_watchonly_txid)
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", imports0.gettransaction, sent_watchonly_txid)
        assert_equal(len(imports0.listtransactions(include_watchonly=True)), 2)
        imports0.gettransaction(received_txid)
        imports0.gettransaction(watchonly_spendable_txid)
        assert_equal(imports0.getbalance(), spendable_bal)

        assert_equal("imports0_watchonly" in self.nodes[0].listwallets(), True)
        watchonly = self.nodes[0].get_wallet_rpc("imports0_watchonly")
        watchonly_info = watchonly.getwalletinfo()
        assert_equal(watchonly_info["descriptors"], True)
        self.assert_is_sqlite("imports0_watchonly")
        assert_equal(watchonly_info["private_keys_enabled"], False)
        watchonly.gettransaction(received_watchonly_txid)
        watchonly.gettransaction(received_sent_watchonly_txid)
        watchonly.gettransaction(sent_watchonly_txid)
        watchonly.gettransaction(watchonly_spendable_txid)
        assert_equal(watchonly.getbalance(), watchonly_bal)
        assert_raises_rpc_error(-5, "Invalid or non-wallet transaction id", watchonly.gettransaction, received_txid)
        assert_equal(len(watchonly.listtransactions(include_watchonly=True)), 4)

        # Check that labels were migrated and persisted to watchonly wallet
        self.nodes[0].unloadwallet("imports0_watchonly")
        self.nodes[0].loadwallet("imports0_watchonly")
        labels = watchonly.listlabels()
        assert "external" in labels
        assert "imported" in labels

    def test_no_privkeys(self):
        default = self.nodes[0].get_wallet_rpc(self.default_wallet_name)

        # Migrating an actual watchonly wallet should not create a new watchonly wallet
        self.log.info("Test migration of a pure watchonly wallet")
        self.nodes[0].createwallet(wallet_name="watchonly0", disable_private_keys=True)
        watchonly0 = self.nodes[0].get_wallet_rpc("watchonly0")
        info = watchonly0.getwalletinfo()
        assert_equal(info["descriptors"], False)
        assert_equal(info["private_keys_enabled"], False)

        addr = default.getnewaddress()
        desc = default.getaddressinfo(addr)["desc"]
        res = watchonly0.importmulti([
            {
                "desc": desc,
                "watchonly": True,
                "timestamp": "now",
            }])
        assert_equal(res[0]['success'], True)
        default.sendtoaddress(addr, 10)
        self.generate(self.nodes[0], 1)

        watchonly0.migratewallet()
        assert_equal("watchonly0_watchonly" in self.nodes[0].listwallets(), False)
        info = watchonly0.getwalletinfo()
        assert_equal(info["descriptors"], True)
        assert_equal(info["private_keys_enabled"], False)
        self.assert_is_sqlite("watchonly0")

        # Migrating a wallet with pubkeys added to the keypool
        self.log.info("Test migration of a pure watchonly wallet with pubkeys in keypool")
        self.nodes[0].createwallet(wallet_name="watchonly1", disable_private_keys=True)
        watchonly1 = self.nodes[0].get_wallet_rpc("watchonly1")
        info = watchonly1.getwalletinfo()
        assert_equal(info["descriptors"], False)
        assert_equal(info["private_keys_enabled"], False)

        addr1 = default.getnewaddress(address_type="bech32")
        addr2 = default.getnewaddress(address_type="bech32")
        desc1 = default.getaddressinfo(addr1)["desc"]
        desc2 = default.getaddressinfo(addr2)["desc"]
        res = watchonly1.importmulti([
            {
                "desc": desc1,
                "keypool": True,
                "timestamp": "now",
            },
            {
                "desc": desc2,
                "keypool": True,
                "timestamp": "now",
            }
        ])
        assert_equal(res[0]["success"], True)
        assert_equal(res[1]["success"], True)
        # Before migrating, we can fetch addr1 from the keypool
        assert_equal(watchonly1.getnewaddress(address_type="bech32"), addr1)

        watchonly1.migratewallet()
        info = watchonly1.getwalletinfo()
        assert_equal(info["descriptors"], True)
        assert_equal(info["private_keys_enabled"], False)
        self.assert_is_sqlite("watchonly1")
        # After migrating, the "keypool" is empty
        assert_raises_rpc_error(-4, "Error: This wallet has no available keys", watchonly1.getnewaddress)

    def test_pk_coinbases(self):
        self.log.info("Test migration of a wallet using old pk() coinbases")
        wallet = self.create_legacy_wallet("pkcb")

        addr = wallet.getnewaddress()
        addr_info = wallet.getaddressinfo(addr)
        desc = descsum_create("pk(" + addr_info["pubkey"] + ")")

        self.nodes[0].generatetodescriptor(1, desc, invalid_call=False)

        bals = wallet.getbalances()

        wallet.migratewallet()

        assert_equal(bals, wallet.getbalances())

    def test_mweb(self):
        """Migration preserves legacy MWEB change and starts a separate descriptor change branch."""
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)

        self.log.info("Setting up MWEB chain for migration tests")
        self.setup_mweb_chain(node, pegin_amount=Decimal("5.0"))

        self.log.info("Test migration of a legacy wallet with MWEB funds")
        wallet = self.create_legacy_wallet("mweb0")
        receive_addr = wallet.getnewaddress(address_type="mweb")
        receive_txid = default.sendtoaddress(receive_addr, Decimal("1.0"))
        self.generate(node, 1)
        self.wait_until(lambda: self.wallet_has_tx(wallet, receive_txid), timeout=30)
        assert_equal(wallet.gettransaction(receive_txid)["amount"], Decimal("1.0"))

        wallet.sendtoaddress(default.getnewaddress(address_type="bech32"), Decimal("0.1"))
        self.generate(node, 1)
        historical_change = next(coin['address'] for coin in wallet.listunspent() if 'mweb_out' in coin)
        assert wallet.getaddressinfo(historical_change)['ischange']

        wallet.migratewallet()
        assert_equal(wallet.getwalletinfo()["descriptors"], True)
        self.assert_is_sqlite("mweb0")
        assert_equal(wallet.gettransaction(receive_txid)["amount"], Decimal("1.0"))
        assert wallet.getaddressinfo(historical_change)['ischange']
        fresh_change = wallet.getrawchangeaddress(address_type="mweb")
        assert fresh_change != historical_change
        assert wallet.getaddressinfo(fresh_change)['ischange']

        pegout_addr = default.getnewaddress(address_type="bech32")
        spend_txid = wallet.sendtoaddress(pegout_addr, Decimal("0.25"))
        self.generate(node, 1)
        self.wait_until(lambda: self.wallet_has_tx(wallet, spend_txid), timeout=30)

        post_migration_addr = wallet.getnewaddress(address_type="mweb")
        post_migration_txid = default.sendtoaddress(post_migration_addr, Decimal("0.5"))
        self.generate(node, 1)
        self.wait_until(lambda: self.wallet_has_tx(wallet, post_migration_txid), timeout=30)

        self.restart_node(0)
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)
        node.loadwallet("mweb0")
        wallet = node.get_wallet_rpc("mweb0")
        assert_equal(wallet.getwalletinfo()["descriptors"], True)
        assert_equal(wallet.gettransaction(receive_txid)["amount"], Decimal("1.0"))
        assert_equal(wallet.gettransaction(post_migration_txid)["amount"], Decimal("0.5"))

        restart_spend_txid = wallet.sendtoaddress(default.getnewaddress(address_type="bech32"), Decimal("0.1"))
        self.generate(node, 1)
        self.wait_until(lambda: self.wallet_has_tx(wallet, restart_spend_txid), timeout=30)

    # Migration preserves imported and reimported keys' MWEB addresses, labels,
    # and funds, including receiving and spending after the wallet is reloaded.
    def test_imported_mweb(self):
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)

        for case in ["imported", "reimported"]:
            wallet_name = "mweb_" + case
            self.log.info(f"Test migration of {case} MWEB receiving address")
            wallet = self.create_legacy_wallet(wallet_name)
            normal_address = wallet.getnewaddress("normal", "mweb")
            if case == "imported":
                private_key = get_generate_key().privkey
            else:
                private_key = wallet.dumpprivkey(wallet.getnewaddress(address_type="legacy"))
            wallet.importprivkey(private_key, "imported", False)
            addresses = wallet.getaddressesbylabel("imported")
            assert_equal(len(addresses), 4)
            imported_address = next(address for address in addresses if address.startswith("rmweb1"))
            for address in addresses:
                assert_equal(addresses[address]["purpose"], "receive")
                assert wallet.getaddressinfo(address)["ismine"]

            receive_txid = default.sendtoaddress(imported_address, Decimal("1.0"))
            self.generate(node, 1)
            self.wait_until(lambda: self.wallet_has_tx(wallet, receive_txid))
            balances = wallet.getbalances()

            wallet.migratewallet()
            self.assert_is_sqlite(wallet_name)
            assert_equal(wallet.getbalances(), balances)
            assert_equal(wallet.getaddressesbylabel("imported"), addresses)
            for address in [normal_address, *addresses]:
                assert wallet.getaddressinfo(address)["ismine"]
            descriptors = wallet.listdescriptors()["descriptors"]
            assert any(desc["desc"].startswith("mweb(") and not desc["active"] and "*" not in desc["desc"] for desc in descriptors)

            # The only funds in this wallet were received through the imported
            # MWEB address, so this peg-out exercises its migrated spend key.
            spend_txid = wallet.sendtoaddress(default.getnewaddress(address_type="bech32"), Decimal("0.25"))
            self.generate(node, 1)
            assert_equal(wallet.gettransaction(spend_txid)["amount"], Decimal("-0.25"))

            node.unloadwallet(wallet_name)
            node.loadwallet(wallet_name)
            assert_equal(wallet.getaddressesbylabel("imported"), addresses)
            for address in [normal_address, *addresses]:
                assert wallet.getaddressinfo(address)["ismine"]
            assert_equal(wallet.gettransaction(receive_txid)["amount"], Decimal("1.0"))

            # Force the next spend to use a new payment to the imported address,
            # rather than the normal MWEB change left by the earlier peg-out.
            assert wallet.lockunspent(False, [{"mweb_out": coin["mweb_out"]} for coin in wallet.listunspent()])
            reload_txid = default.sendtoaddress(imported_address, Decimal("0.5"))
            self.generate(node, 1)
            self.wait_until(lambda: self.wallet_has_tx(wallet, reload_txid))
            assert_equal(wallet.gettransaction(reload_txid)["amount"], Decimal("0.5"))
            reload_spend_txid = wallet.sendtoaddress(default.getnewaddress(address_type="bech32"), Decimal("0.1"))
            self.generate(node, 1)
            assert_equal(wallet.gettransaction(reload_spend_txid)["amount"], Decimal("-0.1"))

    def test_encrypted(self):
        self.log.info("Test migration of an encrypted wallet")
        wallet = self.create_legacy_wallet("encrypted")

        wallet.encryptwallet("pass")

        assert_raises_rpc_error(-15, "Error: migratewallet on encrypted wallets is currently unsupported.", wallet.migratewallet)
        # TODO: Fix migratewallet so that we can actually migrate encrypted wallets

    def test_conflict_txs(self):
        self.log.info("Test migration when wallet contains conflicting transactions")
        node = self.nodes[0]
        self.restart_node(0, extra_args=["-mempoolreplacement=1", "-walletrbf=1"])
        def_wallet = node.get_wallet_rpc(self.default_wallet_name)

        wallet = self.create_legacy_wallet("conflicts")
        def_wallet.sendtoaddress(wallet.getnewaddress(), 10)
        self.generate(node, 1)

        # parent tx
        parent_txid = wallet.sendtoaddress(wallet.getnewaddress(), 9)
        parent_txid_bytes = bytes.fromhex(parent_txid)[::-1]
        conflict_utxo = wallet.gettransaction(txid=parent_txid, verbose=True)["decoded"]["vin"][0]

        # The specific assertion in MarkConflicted being tested requires that the parent tx is already loaded
        # by the time the child tx is loaded. Since transactions end up being loaded in txid order due to how both
        # bdb and sqlite store things, we can just grind the child tx until it has a txid that is greater than the parent's.
        locktime = 500000000  # Use locktime as nonce, starting at unix timestamp minimum
        addr = wallet.getnewaddress()
        while True:
            child_send_res = wallet.send(outputs=[{addr: 8}], options={"add_to_wallet": False, "locktime": locktime})
            child_txid = child_send_res["txid"]
            child_txid_bytes = bytes.fromhex(child_txid)[::-1]
            if child_txid_bytes > parent_txid_bytes:
                wallet.sendrawtransaction(child_send_res["hex"])
                break
            locktime += 1

        # conflict with parent
        conflict_unsigned = node.createrawtransaction(inputs=[conflict_utxo], outputs=[{wallet.getnewaddress(): 9.9999}])
        conflict_signed = wallet.signrawtransactionwithwallet(conflict_unsigned)["hex"]
        conflict_txid = node.sendrawtransaction(conflict_signed)
        self.generate(node, 1)
        assert_equal(wallet.gettransaction(txid=parent_txid)["confirmations"], -1)
        assert_equal(wallet.gettransaction(txid=child_txid)["confirmations"], -1)
        assert_equal(wallet.gettransaction(txid=conflict_txid)["confirmations"], 1)

        wallet.migratewallet()
        assert_equal(wallet.gettransaction(txid=parent_txid)["confirmations"], -1)
        assert_equal(wallet.gettransaction(txid=child_txid)["confirmations"], -1)
        assert_equal(wallet.gettransaction(txid=conflict_txid)["confirmations"], 1)

        wallet.unloadwallet()
        self.restart_node(0)

    def test_interrupted_migration(self, wallet_name, kill):
        self.log.info(f"Test that the legacy wallet is kept if the node gets {'killed' if kill else 'stopped'} during migration")
        node = self.nodes[0]
        self.generate(node, 1)
        wallet = self.create_legacy_wallet(wallet_name)
        address = wallet.getnewaddress()
        private_key = wallet.dumpprivkey(address)
        self.generate(node, 1)  # The migrated wallet has to rescan this block, and stopping the node interrupts that
        wallet.keypoolrefill(500)  # Makes the migration take longer
        wallet_file = os.path.join(node.datadir, "regtest", "wallets", wallet_name, "wallet.dat")

        def migrate():
            try:
                get_rpc_proxy(f"{node.url}/wallet/{wallet_name}", 0, timeout=600).migratewallet()
            except (JSONRPCException, OSError, http.client.HTTPException):
                pass  # The node gets killed or stopped

        thread = threading.Thread(target=migrate)
        thread.start()
        # Interrupt it while it writes the new database
        self.wait_until(lambda: glob.glob(wallet_file + "?*") or not thread.is_alive())
        if kill:
            node.process.kill()
            node.process.wait()
        else:
            self.stop_node(0)
            # The migrated wallet has to be closed before the original one is put back
            assert_equal(glob.glob(wallet_file + "?*"), [])
        thread.join()

        self.start_node(0)
        node.loadwallet(wallet_name)
        wallet = node.get_wallet_rpc(wallet_name)
        if wallet.getwalletinfo()["format"] == "bdb":
            assert_equal(wallet.dumpprivkey(address), private_key)
            wallet.migratewallet()
        else:
            self.log.warning("The migration was done before it got interrupted")
        assert_equal(glob.glob(wallet_file + ".migrating*"), [])
        self.assert_is_sqlite(wallet_name)
        assert_equal(wallet.getwalletinfo()["descriptors"], True)
        assert_equal(wallet.getaddressinfo(address)["ismine"], True)

    def test_load_during_migration(self):
        self.log.info("Test that nothing else can load a wallet while it's being migrated")
        node = self.nodes[0]
        wallet_name = "busy"
        wallet = self.create_legacy_wallet(wallet_name)
        wallet.keypoolrefill(500)  # Makes the migration take longer
        wallet_path = os.path.join(node.datadir, "regtest", "wallets", wallet_name)

        thread = threading.Thread(target=get_rpc_proxy(f"{node.url}/wallet/{wallet_name}", 0, timeout=600).migratewallet)
        thread.start()
        self.wait_until(lambda: glob.glob(os.path.join(wallet_path, "wallet.dat.migrating")) or not thread.is_alive())
        for name in [wallet_path, wallet_name]:
            assert_raises_rpc_error(None, None, node.loadwallet, name)
        thread.join()

        assert_equal(node.listwallets().count(wallet_name), 1)
        self.assert_is_sqlite(wallet_name)

    def test_refused_migration(self):
        self.log.info("Test that a wallet stays loaded if it can't be migrated")
        node = self.nodes[0]
        node.createwallet(wallet_name="sqlite", descriptors=True)
        assert_raises_rpc_error(-4, "Error: This wallet already uses SQLite", node.get_wallet_rpc("sqlite").migratewallet)
        assert "sqlite" in node.listwallets()

        # SQLite would apply this journal to the migrated wallet
        wallet = self.create_legacy_wallet("journal")
        journal = os.path.join(node.datadir, "regtest", "wallets", "journal", "wallet.dat-journal")
        with open(journal, "w", encoding="utf8") as f:
            f.write("leftover")
        assert_raises_rpc_error(-4, f"Error: Unexpected file {journal} found", wallet.migratewallet)
        assert_equal(wallet.getwalletinfo()["format"], "bdb")
        os.remove(journal)
        wallet.migratewallet()
        self.assert_is_sqlite("journal")

    def test_direct_file(self):
        self.log.info("Test migration of a wallet that is not in a wallet directory")
        node = self.nodes[0]
        # The default wallet is in the same directory, so both share a BDB environment
        default = node.get_wallet_rpc("")
        assert_equal(default.getwalletinfo()["format"], "bdb")
        wallet = self.create_legacy_wallet("plainfile")
        address = wallet.getnewaddress()
        wallet.unloadwallet()

        wallets_dir = os.path.join(node.datadir, "regtest", "wallets")
        wallet_path = os.path.join(wallets_dir, "plainfile")
        shutil.move(os.path.join(wallet_path, self.wallet_data_filename), os.path.join(wallets_dir, "plainfile.bak"))
        shutil.rmtree(wallet_path)
        shutil.move(os.path.join(wallets_dir, "plainfile.bak"), wallet_path)

        node.loadwallet("plainfile")
        info = wallet.getwalletinfo()
        assert_equal(info["descriptors"], False)
        assert_equal(info["format"], "bdb")

        # The new wallet directory has this name until it's done. Don't touch it if it's somebody's wallet.
        migrating_path = wallet_path + ".migrating"
        shutil.copyfile(wallet_path, migrating_path)
        assert_raises_rpc_error(-4, f"Error: Unexpected file {migrating_path} found", wallet.migratewallet)
        assert os.path.isfile(migrating_path)
        os.remove(migrating_path)
        os.mkdir(migrating_path)
        shutil.copyfile(wallet_path, os.path.join(migrating_path, "wallet.dat"))
        assert_raises_rpc_error(-4, f"Error: Unexpected file {migrating_path} found", wallet.migratewallet)
        assert_equal(wallet.getwalletinfo()["format"], "bdb")
        # But remove what an interrupted migration leaves behind
        os.rename(os.path.join(migrating_path, "wallet.dat"), os.path.join(migrating_path, "wallet.dat.migrating"))

        wallet.migratewallet()
        assert_equal(wallet.getwalletinfo()["descriptors"], True)
        assert_equal(wallet.getaddressinfo(address)["ismine"], True)
        self.assert_is_sqlite("plainfile")
        assert not os.path.exists(migrating_path)
        # The default wallet can still be used
        default.backupwallet(os.path.join(node.datadir, "default.bak"))
        default.getnewaddress()

    def test_subdirectory(self):
        self.log.info("Test migration of a wallet in a subdirectory")
        wallet = self.create_legacy_wallet("folder/subfolder")
        info = wallet.migratewallet()
        self.assert_is_sqlite("folder/subfolder")
        wallet_path = os.path.join(self.nodes[0].datadir, "regtest", "wallets", "folder", "subfolder")
        assert_equal(os.path.dirname(info["backup_path"]), wallet_path)
        assert os.path.basename(info["backup_path"]).startswith("subfolder-")
        assert os.path.isfile(info["backup_path"])

    # Failed migrations restore named and unnamed legacy wallets in place, retain
    # their backups and unrelated files, and remove only newly created wallets.
    def test_failed_migration(self):
        node = self.nodes[0]
        wallet_dir = os.path.join(node.datadir, "regtest", "wallets")

        for wallet_name in ["", "rollback"]:
            self.log.info(f"Test rollback of failed migration for wallet {wallet_name!r}")
            if wallet_name in node.listwallets():
                wallet = node.get_wallet_rpc(wallet_name)
            else:
                wallet = self.create_legacy_wallet(wallet_name)
            address = wallet.getnewaddress()
            private_key = wallet.dumpprivkey(address)
            watched_address = get_generate_key().p2pkh_addr
            wallet.importaddress(watched_address, rescan=False)
            wallet.addmultisigaddress(2, [address, get_generate_key().pubkey])
            balances = wallet.getbalances()
            transactions = wallet.listtransactions(include_watchonly=True)

            # The watchonly wallet is created before this collision fails migration.
            collision_name = wallet_name + "_solvables"
            collision = self.create_legacy_wallet(collision_name)
            collision_address = collision.getnewaddress()
            collision_key = collision.dumpprivkey(collision_address)
            wallet_path = os.path.join(wallet_dir, wallet_name)
            sentinel = os.path.join(wallet_path, "unrelated.txt")
            with open(sentinel, "w", encoding="utf8") as f:
                f.write("preserve this file")
            backups_before = set(glob.glob(os.path.join(wallet_path, "*.legacy.bak")))

            assert_raises_rpc_error(-4, "Error: Failed to create new watchonly wallet", wallet.migratewallet)

            assert_equal(wallet.getwalletinfo()["format"], "bdb")
            assert_equal(wallet.getwalletinfo()["descriptors"], False)
            assert_equal(wallet.dumpprivkey(address), private_key)
            assert_equal(wallet.getaddressinfo(watched_address)["iswatchonly"], True)
            assert_equal(wallet.getbalances(), balances)
            assert_equal(wallet.listtransactions(include_watchonly=True), transactions)
            assert_equal(collision.dumpprivkey(collision_address), collision_key)
            assert wallet_name + "_watchonly" not in node.listwallets()
            assert not os.path.exists(os.path.join(wallet_dir, wallet_name + "_watchonly"))
            assert not os.path.exists(os.path.join(wallet_path, "wallet.dat.migrating"))
            with open(sentinel, encoding="utf8") as f:
                assert_equal(f.read(), "preserve this file")

            backups = set(glob.glob(os.path.join(wallet_path, "*.legacy.bak"))) - backups_before
            assert_equal(len(backups), 1)
            restored_name = wallet_name + "_restored"
            node.restorewallet(restored_name, backups.pop())
            restored = node.get_wallet_rpc(restored_name)
            assert_equal(restored.getwalletinfo()["format"], "bdb")
            assert_equal(restored.dumpprivkey(address), private_key)
            node.unloadwallet(restored_name)

            node.unloadwallet(wallet_name)
            node.loadwallet(wallet_name)
            assert_equal(wallet.dumpprivkey(address), private_key)
            assert_equal(wallet.getbalances(), balances)

    def test_migrate_raw_p2sh(self):
        self.log.info("Test migration of watch-only raw p2sh script")
        df_wallet = self.nodes[0].get_wallet_rpc(self.default_wallet_name)
        wallet = self.create_legacy_wallet("raw_p2sh")

        def send_to_script(script, amount):
            tx = CTransaction()
            tx.vout.append(CTxOut(nValue=amount*COIN, scriptPubKey=script))

            hex_tx = df_wallet.fundrawtransaction(tx.serialize().hex())['hex']
            signed_tx = df_wallet.signrawtransactionwithwallet(hex_tx)
            df_wallet.sendrawtransaction(signed_tx['hex'])
            self.generate(self.nodes[0], 1)

        # Craft sh(pkh(key)) script and send coins to it
        pubkey = df_wallet.getaddressinfo(df_wallet.getnewaddress())["pubkey"]
        script_pkh = key_to_p2pkh_script(pubkey)
        script_sh_pkh = script_to_p2sh_script(script_pkh)
        send_to_script(script=script_sh_pkh, amount=2)

        # Import script and check balance
        wallet.rpc.importaddress(address=script_pkh.hex(), label="raw_spk", rescan=True, p2sh=True)
        assert_equal(wallet.getbalances()['watchonly']['trusted'], 2)

        # Craft wsh(pkh(key)) and send coins to it
        pubkey = df_wallet.getaddressinfo(df_wallet.getnewaddress())["pubkey"]
        script_wsh_pkh = script_to_p2wsh_script(key_to_p2pkh_script(pubkey))
        send_to_script(script=script_wsh_pkh, amount=3)

        # Import script and check balance
        wallet.rpc.importaddress(address=script_wsh_pkh.hex(), label="raw_spk2", rescan=True, p2sh=False)
        assert_equal(wallet.getbalances()['watchonly']['trusted'], 5)

        # Import sh(pkh()) script, by using importaddress(), with the p2sh flag enabled.
        # This will wrap the script under another sh level, which is invalid!, and store it inside the wallet.
        # The migration process must skip the invalid scripts and the addressbook records linked to them.
        # They are not being watched by the current wallet, nor should be watched by the migrated one.
        label_sh_pkh = "raw_sh_pkh"
        script_pkh = key_to_p2pkh_script(df_wallet.getaddressinfo(df_wallet.getnewaddress())["pubkey"])
        script_sh_pkh = script_to_p2sh_script(script_pkh)
        addy_script_sh_pkh = script_to_p2sh(script_pkh)  # valid script address
        addy_script_double_sh_pkh = script_to_p2sh(script_sh_pkh)  # invalid script address

        # Note: 'importaddress()' will add two scripts, a valid one sh(pkh()) and an invalid one 'sh(sh(pkh()))'.
        #       Both of them will be stored with the same addressbook label. And only the latter one should
        #       be discarded during migration. The first one must be migrated.
        wallet.rpc.importaddress(address=script_sh_pkh.hex(), label=label_sh_pkh, rescan=False, p2sh=True)

        # Migrate wallet and re-check balance
        info_migration = wallet.migratewallet()
        wallet_wo = self.nodes[0].get_wallet_rpc(info_migration["watchonly_name"])

        # Watch-only balance is under "mine".
        assert_equal(wallet_wo.getbalances()['mine']['trusted'], 5)
        # The watch-only scripts are no longer part of the main wallet
        assert_equal(wallet.getbalances()['mine']['trusted'], 0)

        # The invalid sh(sh(pk())) script label must not be part of the main wallet anymore
        assert label_sh_pkh not in wallet.listlabels()
        # But, the standard sh(pkh()) script should be part of the watch-only wallet.
        addrs_by_label = wallet_wo.getaddressesbylabel(label_sh_pkh)
        assert addy_script_sh_pkh in addrs_by_label
        assert addy_script_double_sh_pkh not in addrs_by_label

        # Also, the watch-only wallet should have the descriptor for the standard sh(pkh())
        desc = descsum_create(f"addr({addy_script_sh_pkh})")
        assert next(it['desc'] for it in wallet_wo.listdescriptors()['descriptors'] if it['desc'] == desc)
        # And doesn't have a descriptor for the invalid one
        desc_invalid = descsum_create(f"addr({addy_script_double_sh_pkh})")
        assert_equal(next((it['desc'] for it in wallet_wo.listdescriptors()['descriptors'] if it['desc'] == desc_invalid), None), None)

        # Just in case, also verify wallet restart
        self.nodes[0].unloadwallet(info_migration["watchonly_name"])
        self.nodes[0].loadwallet(info_migration["watchonly_name"])
        assert_equal(wallet_wo.getbalances()['mine']['trusted'], 5)


    def test_uncompressed_multisig(self):
        self.log.info("Test migration of a multisig with an uncompressed key")
        wallet = self.create_legacy_wallet("uncompressed_multisig")
        key = ECKey()
        key.generate(compressed=False)
        pubkey = key.get_pubkey().get_bytes().hex()
        multisig = wallet.addmultisigaddress(2, [pubkey, wallet.getaddressinfo(wallet.getnewaddress())["pubkey"]], "", "legacy")

        # SegWit doesn't allow uncompressed keys, but the wallet can still watch the address
        p2wpkh_address = key_to_p2wpkh(pubkey)
        wallet.importpubkey(pubkey)
        wallet.importaddress(p2wpkh_address)
        old_info = wallet.getaddressinfo(multisig["address"])

        info = wallet.migratewallet()

        # The multisig can only be used as P2SH
        solvables = self.nodes[0].get_wallet_rpc(info["solvables_name"])
        assert_equal(len(solvables.listdescriptors()["descriptors"]), 1)
        assert_equal(solvables.getaddressinfo(multisig["address"])["desc"], old_info["desc"])
        watchonly = self.nodes[0].get_wallet_rpc(info["watchonly_name"])
        for address in [key_to_p2pkh(pubkey), p2wpkh_address]:
            assert_equal(watchonly.getaddressinfo(address)["ismine"], True)


    def run_test(self):
        # TODO: Test the actual records in the wallet for these tests too. The behavior may be correct, but the data written may not be what we actually want
        self.test_mweb()
        self.test_imported_mweb()
        self.test_basic()
        self.test_multisig()
        self.test_watched_segwit_multisig()
        self.test_watched_multisig_with_own_key()
        self.test_other_watchonly()
        self.test_no_privkeys()
        self.test_pk_coinbases()
        self.test_encrypted()
        self.test_conflict_txs()
        self.test_interrupted_migration("stopped", kill=False)
        self.test_interrupted_migration("killed", kill=True)
        self.test_load_during_migration()
        self.test_refused_migration()
        self.test_direct_file()
        self.test_subdirectory()
        self.test_failed_migration()
        self.test_migrate_raw_p2sh()
        self.test_uncompressed_multisig()

if __name__ == '__main__':
    WalletMigrationTest().main()
