#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test spending a small canonical coin together with MWEB coins.

When canonical and MWEB coins are spent together, the canonical inputs pay the
canonical share of the fee and what is left of them is pegged in. A canonical
coin that anyone can send to the wallet may be too small for that. Creating
such a transaction has to fail with an error, and must neither stop the node
nor leave an unrelayable transaction in the wallet.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.ltc_util import setup_mweb_chain
from test_framework.util import assert_equal, assert_raises_rpc_error

FEE_RATE = 100  # litoshi/vB
TOO_SMALL_FOR_FEE = "The transaction amount is too small to pay the fee"
TOO_SMALL_AFTER_FEE = "The transaction amount is too small to send after the fee has been deducted"


class MWEBWalletSmallPeginTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-whitelist=noban@127.0.0.1'], ['-whitelist=noban@127.0.0.1']]  # immediate tx relay

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def create_wallet(self, name, canonical_amount):
        """Create a wallet on node 1 holding one MWEB coin and one canonical coin."""
        miner = self.nodes[0]
        self.nodes[1].createwallet(wallet_name=name)
        wallet = self.nodes[1].get_wallet_rpc(name)
        miner.sendtoaddress(wallet.getnewaddress(address_type='mweb'), 1)
        miner.sendtoaddress(wallet.getnewaddress(), canonical_amount)
        self.sync_mempools()
        miner.generate(1)
        self.sync_blocks()
        assert_equal(wallet.getbalance(), 1 + canonical_amount)
        assert_equal(len(wallet.listunspent()), 2)
        return wallet

    def send_all(self, wallet, address):
        return wallet.sendtoaddress(address=address, amount=wallet.getbalance(), subtractfeefromamount=True, fee_rate=FEE_RATE)

    def assert_send_all_fails(self, wallet, message):
        miner = self.nodes[0]
        balance = wallet.getbalance()
        for address in (miner.getnewaddress(address_type='mweb'), miner.getnewaddress()):
            assert_raises_rpc_error(-6, message, self.send_all, wallet, address)
            # Nothing was created, and the node is still running.
            assert_equal(wallet.getbalance(), balance)
            assert_equal(len(wallet.listunspent()), 2)
            assert_equal(self.nodes[1].getrawmempool(), [])

    def run_test(self):
        miner = self.nodes[0]

        self.log.info("Setting up MWEB chain")
        setup_mweb_chain(miner)
        miner.generate(10)
        self.sync_all()

        self.log.info("A canonical coin that covers its share of the fee is pegged in")
        canonical_amount = Decimal('0.01')
        wallet = self.create_wallet("large", canonical_amount)
        txid = self.send_all(wallet, miner.getnewaddress(address_type='mweb'))
        tx = wallet.decoderawtransaction(wallet.gettransaction(txid)['hex'])
        assert_equal(len([txin for txin in tx['vin'] if not txin['ismweb']]), 1)
        assert_equal(len(tx['vkern']), 1)
        # What the canonical input does not peg in is its share of the fee.
        canonical_fee = canonical_amount - tx['vkern'][0]['pegin']
        assert canonical_fee > Decimal('0.00003')
        self.sync_mempools()
        miner.generate(1)
        self.sync_blocks()
        assert_equal(wallet.getbalance(), 0)

        self.log.info("A canonical coin smaller than its share of the fee is refused")
        small_amount = Decimal('0.00003')
        wallet = self.create_wallet("small", small_amount)
        self.assert_send_all_fails(wallet, TOO_SMALL_FOR_FEE)

        self.log.info("The wallet can still spend its MWEB coin once the small coin is locked")
        small_coin = [coin for coin in wallet.listunspent() if coin['amount'] == small_amount]
        assert_equal(len(small_coin), 1)
        wallet.lockunspent(False, [{"txid": small_coin[0]['txid'], "vout": small_coin[0]['vout']}])
        wallet.sendtoaddress(address=miner.getnewaddress(address_type='mweb'), amount=1, subtractfeefromamount=True, fee_rate=FEE_RATE)
        self.sync_mempools()
        miner.generate(1)
        self.sync_blocks()
        assert_equal(wallet.getbalance(), small_amount)

        self.log.info("A canonical coin that would leave a dust peg-in is refused")
        wallet = self.create_wallet("dust", canonical_fee + Decimal('0.00001'))
        self.assert_send_all_fails(wallet, TOO_SMALL_AFTER_FEE)


if __name__ == '__main__':
    MWEBWalletSmallPeginTest().main()
