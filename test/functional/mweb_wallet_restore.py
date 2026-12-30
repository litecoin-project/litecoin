#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a wallet restored from an old backup finds all its MWEB coins."""

import os

from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal


class MWEBWalletRestoreTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-keypool=5']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        self.setup_mweb_chain(node, 100)
        miner = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("original")
        original = node.get_wallet_rpc("original")
        miner.sendtoaddress(original.getnewaddress(address_type='mweb'), 20)
        self.generate(node, 1)
        original.backupwallet(os.path.join(node.datadir, "original.bak"))

        self.log.info("Make payments in one block that spend each other's change")
        for _ in range(4):
            original.sendtoaddress(miner.getnewaddress(address_type='mweb'), 1)
        self.generate(node, 1)
        self.restore_and_compare(node, original, "one_block")

        self.log.info("Make more payments than there are keys in the keypool")
        for _ in range(8):
            original.sendtoaddress(miner.getnewaddress(address_type='mweb'), 1)
            self.generate(node, 1)
        self.restore_and_compare(node, original, "many_payments")

        self.log.info("Use more addresses than there are keys in the keypool")
        for _ in range(4):
            for _ in range(4):
                address = original.getnewaddress(address_type='mweb')
            miner.sendtoaddress(address, 1)
            self.generate(node, 1)
        restored = self.restore_and_compare(node, original, "many_addresses")

        self.log.info("Don't give out an address that was already used")
        assert_equal(restored.getnewaddress(address_type='mweb'), original.getnewaddress(address_type='mweb'))

    def restore_and_compare(self, node, original, name):
        node.restorewallet(name, os.path.join(node.datadir, "original.bak"))
        restored = node.get_wallet_rpc(name)
        assert_equal(restored.getbalances(), original.getbalances())
        assert_equal(self.coins(restored), self.coins(original))
        return restored

    def coins(self, wallet):
        return sorted((coin['mweb_out'], coin['amount']) for coin in wallet.listunspent())


if __name__ == '__main__':
    MWEBWalletRestoreTest().main()
