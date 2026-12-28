#!/usr/bin/env python3
# Copyright (c) 2026 The Ferrite Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a wallet finds MWEB coins beyond its first key pool when it sees them only in blocks.

A coin that the wallet finds in a block marks the key of its address as used, as a transaction that pays the wallet
does, so the key pool moves on and is topped up while the blocks are read. Two cases, with a key pool of 5 and coins
at the addresses number 1, 4, 8 and 12 of the original wallet:

- a wallet restored from its seed finds all four coins with one rescan;
- a copy of the wallet on a node that takes no loose transactions (-blocksonly) finds them as the blocks arrive.

Afterwards each copy hands out the address number 13, not one that has received a coin. Only legacy wallets hold
MWEB coins.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.ltc_util import setup_mweb_chain
from test_framework.util import assert_equal
from test_framework.wallet_util import get_generate_key

PAID = (0, 3, 7, 11)  # indices of the paid addresses: numbers 1, 4, 8 and 12


class MWEBWalletRestoreKeypoolTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-keypool=5'], ['-keypool=5', '-blocksonly=1']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def seeded_wallet(self, node, name, seed):
        """A legacy wallet with the given HD seed, loaded once more to load its MWEB keys."""
        node.createwallet(wallet_name=name, descriptors=False, blank=True)
        wallet = node.get_wallet_rpc(name)
        wallet.sethdseed(True, seed.privkey)
        wallet.unloadwallet()
        node.loadwallet(name)
        return node.get_wallet_rpc(name)

    def coins_at(self, wallet, addresses):
        """The addresses, of those given, at which the wallet has coins."""
        return sorted(coin['address'] for coin in wallet.listunspent(minconf=0) if coin['address'] in addresses)

    def run_test(self):
        node, follower_node = self.nodes
        self.log.info("Activate MWEB")
        setup_mweb_chain(node)
        self.sync_blocks()

        seed = get_generate_key()
        original = self.seeded_wallet(node, 'original', seed)
        follower = self.seeded_wallet(follower_node, 'follower', seed)

        self.log.info("Pay the original wallet's MWEB addresses number 1, 4, 8 and 12, each in a block of its own")
        addresses = [original.getnewaddress('', 'mweb') for _ in range(12)]
        assert all(original.getaddressinfo(address)['ismine'] for address in addresses)
        funder = node.get_wallet_rpc(self.default_wallet_name)
        for index in PAID:
            funder.sendtoaddress(addresses[index], 1)
            node.generate(1)
        self.sync_blocks()
        paid = sorted(addresses[index] for index in PAID)
        assert_equal(self.coins_at(original, addresses), paid)
        next_address = original.getnewaddress('', 'mweb')

        self.log.info("A wallet restored from its seed finds every coin with one rescan")
        restored = self.seeded_wallet(node, 'restored', seed)
        restored.rescanblockchain()
        assert_equal(self.coins_at(restored, addresses), paid)
        assert_equal(restored.getbalance(), Decimal('4'))
        assert_equal(restored.getnewaddress('', 'mweb'), next_address)

        self.log.info("A copy that sees the coins only in blocks finds every one of them as they arrive")
        follower_node.syncwithvalidationinterfacequeue()
        assert_equal(follower_node.getmempoolinfo()['size'], 0)
        assert_equal(self.coins_at(follower, addresses), paid)
        assert_equal(follower.getbalance(), Decimal('4'))
        assert_equal(follower.getnewaddress('', 'mweb'), next_address)


if __name__ == '__main__':
    MWEBWalletRestoreKeypoolTest().main()
