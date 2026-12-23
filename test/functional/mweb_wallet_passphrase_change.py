#!/usr/bin/env python3
# Copyright (c) 2026 The Ferrite Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a wallet with MWEB keys keeps working after its passphrase is changed.

Changing the passphrase locks the wallet for a moment, which takes the spend
secret out of its MWEB keychain. A wallet that was unlocked stays unlocked, and
it derives MWEB keys from that secret whenever it hands out an MWEB address or
tops up its key pool, also when a payment to one of its addresses arrives. So
the keychain must have the secret again, or the node ends.
"""
from decimal import Decimal

from test_framework.ltc_util import setup_mweb_chain
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

KEY_POOL = 5


class MWEBWalletPassphraseChangeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-keypool=%d' % KEY_POOL]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def receive_and_spend(self, wallet):
        """Hand out more MWEB addresses than the key pool holds, receive a coin at the last one and spend from it."""
        node = self.nodes[0]
        miner = node.get_wallet_rpc(self.default_wallet_name)
        addresses = [wallet.getnewaddress(address_type='mweb') for _ in range(KEY_POOL + 3)]
        balance = wallet.getbalance()
        miner.sendtoaddress(addresses[-1], 3)
        node.generate(1)
        assert_equal(wallet.getbalance(), balance + 3)
        txid = wallet.sendtoaddress(miner.getnewaddress(), Decimal('1'))
        node.generate(1)
        assert_equal(wallet.gettransaction(txid)['confirmations'], 1)

    def run_test(self):
        node = self.nodes[0]
        setup_mweb_chain(node)
        node.createwallet(wallet_name='encrypted', descriptors=False, passphrase='first')
        wallet = node.get_wallet_rpc('encrypted')

        self.log.info("Change the passphrase of the unlocked wallet: it stays unlocked and derives MWEB keys")
        wallet.walletpassphrase('first', 600)
        wallet.walletpassphrasechange('first', 'second')
        assert wallet.getwalletinfo()['unlocked_until'] > 0
        self.receive_and_spend(wallet)

        self.log.info("The new passphrase unlocks the wallet, the old one does not")
        wallet.walletlock()
        assert_raises_rpc_error(-14, "The wallet passphrase entered was incorrect", wallet.walletpassphrase, 'first', 600)
        wallet.walletpassphrase('second', 600)
        self.receive_and_spend(wallet)

        self.log.info("Change the passphrase of the locked wallet: it stays locked, and unlocks with the new one")
        wallet.walletlock()
        wallet.walletpassphrasechange('second', 'third')
        assert_equal(wallet.getwalletinfo()['unlocked_until'], 0)
        wallet.walletpassphrase('third', 600)
        self.receive_and_spend(wallet)

        self.log.info("The node still runs and the wallet is loaded again with its coins")
        balance = wallet.getbalance()
        self.restart_node(0)
        node.loadwallet('encrypted')
        assert_equal(node.get_wallet_rpc('encrypted').getbalance(), balance)


if __name__ == '__main__':
    MWEBWalletPassphraseChangeTest().main()
