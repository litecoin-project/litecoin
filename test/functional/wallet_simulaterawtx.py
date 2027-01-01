#!/usr/bin/env python3
# Copyright (c) 2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test simulaterawtransaction.
"""

from decimal import Decimal
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
    assert_raises_rpc_error,
)

class SimulateTxTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.setup_nodes()

    def run_test(self):
        node = self.nodes[0]

        self.generate(node, 1, sync_fun=self.no_op) # Leave IBD

        node.createwallet(wallet_name='w0')
        node.createwallet(wallet_name='w1')
        node.createwallet(wallet_name='w2', disable_private_keys=True)
        w0 = node.get_wallet_rpc('w0')
        w1 = node.get_wallet_rpc('w1')
        w2 = node.get_wallet_rpc('w2')

        self.generatetoaddress(node, COINBASE_MATURITY + 1, w0.getnewaddress())
        assert_equal(w0.getbalance(), 50.0)
        assert_equal(w1.getbalance(), 0.0)

        address1 = w1.getnewaddress()
        address2 = w1.getnewaddress()

        # Add address1 as watch-only to w2
        w2.importpubkey(pubkey=w1.getaddressinfo(address1)["pubkey"])

        tx1 = node.createrawtransaction([], [{address1: 5.0}])
        tx2 = node.createrawtransaction([], [{address2: 10.0}])

        # w0 should be unaffected, w2 should see +5 for tx1
        assert_equal(w0.simulaterawtransaction([tx1])["balance_change"], 0.0)
        assert_equal(w2.simulaterawtransaction([tx1])["balance_change"], 5.0)

        # w1 should see +5 balance for tx1
        assert_equal(w1.simulaterawtransaction([tx1])["balance_change"], 5.0)

        # w0 should be unaffected, w2 should see +5 for both transactions
        assert_equal(w0.simulaterawtransaction([tx1, tx2])["balance_change"], 0.0)
        assert_equal(w2.simulaterawtransaction([tx1, tx2])["balance_change"], 5.0)

        # w1 should see +15 balance for both transactions
        assert_equal(w1.simulaterawtransaction([tx1, tx2])["balance_change"], 15.0)

        # w0 funds transaction; it should now see a decrease in (tx fee and payment), and w1 should see the same as above
        funding = w0.fundrawtransaction(tx1)
        tx1 = funding["hex"]
        tx1changepos = funding["changepos"]
        bitcoin_fee = Decimal(funding["fee"])

        # w0 sees fee + 5 btc decrease, w2 sees + 5 btc
        assert_approx(w0.simulaterawtransaction([tx1])["balance_change"], -(Decimal("5") + bitcoin_fee))
        assert_approx(w2.simulaterawtransaction([tx1])["balance_change"], Decimal("5"))

        # w1 sees same as before
        assert_equal(w1.simulaterawtransaction([tx1])["balance_change"], 5.0)

        # same inputs (tx) more than once should error
        assert_raises_rpc_error(-8, "Transaction(s) are spending the same output more than once", w0.simulaterawtransaction, [tx1,tx1])

        tx1ob = node.decoderawtransaction(tx1)
        tx1hex = tx1ob["txid"]
        tx1vout = 1 - tx1changepos
        # tx3 spends new w1 UTXO paying to w0
        tx3 = node.createrawtransaction([{"txid": tx1hex, "vout": tx1vout}], {w0.getnewaddress(): 4.9999})
        # tx4 spends new w1 UTXO paying to w1
        tx4 = node.createrawtransaction([{"txid": tx1hex, "vout": tx1vout}], {w1.getnewaddress(): 4.9999})

        # on their own, both should fail due to missing input(s)
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w0.simulaterawtransaction, [tx3])
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w1.simulaterawtransaction, [tx3])
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w0.simulaterawtransaction, [tx4])
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w1.simulaterawtransaction, [tx4])

        # they should succeed when including tx1:
        #       wallet                  tx3                             tx4
        #       w0                      -5 - bitcoin_fee + 4.9999       -5 - bitcoin_fee
        #       w1                      0                               +4.9999
        assert_approx(w0.simulaterawtransaction([tx1, tx3])["balance_change"], -Decimal("5") - bitcoin_fee + Decimal("4.9999"))
        assert_approx(w1.simulaterawtransaction([tx1, tx3])["balance_change"], 0)
        assert_approx(w0.simulaterawtransaction([tx1, tx4])["balance_change"], -Decimal("5") - bitcoin_fee)
        assert_approx(w1.simulaterawtransaction([tx1, tx4])["balance_change"], Decimal("4.9999"))

        # they should fail if attempting to include both tx3 and tx4
        assert_raises_rpc_error(-8, "Transaction(s) are spending the same output more than once", w0.simulaterawtransaction, [tx1, tx3, tx4])
        assert_raises_rpc_error(-8, "Transaction(s) are spending the same output more than once", w1.simulaterawtransaction, [tx1, tx3, tx4])

        # send tx1 to avoid reusing same UTXO below
        node.sendrawtransaction(w0.signrawtransactionwithwallet(tx1)["hex"])
        self.generate(node, 1, sync_fun=self.no_op) # Confirm tx to trigger error below
        self.sync_all()

        # w0 funds transaction 2; it should now see a decrease in (tx fee and payment), and w1 should see the same as above
        funding = w0.fundrawtransaction(tx2)
        tx2 = funding["hex"]
        bitcoin_fee2 = Decimal(funding["fee"])
        assert_approx(w0.simulaterawtransaction([tx2])["balance_change"], -(Decimal("10") + bitcoin_fee2))
        assert_approx(w1.simulaterawtransaction([tx2])["balance_change"], +(Decimal("10")))
        assert_approx(w2.simulaterawtransaction([tx2])["balance_change"], 0)

        # w0-w2 error due to tx1 already being mined
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w0.simulaterawtransaction, [tx1, tx2])
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w1.simulaterawtransaction, [tx1, tx2])
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", w2.simulaterawtransaction, [tx1, tx2])

        self.test_mweb(node)

    def test_mweb(self, node):
        self.log.info("MWEB inputs, outputs and peg-outs are counted")
        node.createwallet(wallet_name='sender')
        node.createwallet(wallet_name='receiver', passphrase='passphrase')
        sender = node.get_wallet_rpc('sender')
        receiver = node.get_wallet_rpc('receiver')
        other = node.get_wallet_rpc('w0')
        receiver.walletpassphrase('passphrase', 60)
        receiver.keypoolrefill(10)
        receiver.walletlock()

        self.generatetoaddress(node, 431 - node.getblockcount(), sender.getnewaddress(), sync_fun=self.no_op)
        sender.sendtoaddress(sender.getnewaddress(address_type='mweb'), 20)
        self.generatetoaddress(node, 1, other.getnewaddress(), sync_fun=self.no_op)

        def payment(wallet, coin, address_type, amount):
            coin_id = {'mweb_out': coin['mweb_out']} if 'mweb_out' in coin else {'txid': coin['txid'], 'vout': coin['vout']}
            address = (receiver if wallet == sender else sender).getnewaddress(address_type=address_type)
            psbt = wallet.walletcreatefundedpsbt([coin_id], [{address: amount}], 0, {'add_inputs': False, 'include_unsafe': True})
            if wallet == receiver:
                wallet.walletpassphrase('passphrase', 60)
            signed = wallet.walletprocesspsbt(psbt['psbt'])
            if wallet == receiver:
                wallet.walletlock()
            return node.finalizepsbt(signed['psbt'])['hex'], psbt['fee']

        for from_mweb in (True, False):
            for address_type in ('mweb', 'bech32'):
                coin = next(c for c in sender.listunspent() if ('mweb_out' in c) == from_mweb and c['amount'] > 2)
                tx, fee = payment(sender, coin, address_type, 1)
                assert_equal(sender.simulaterawtransaction([tx])['balance_change'], -1 - fee)
                assert_equal(receiver.simulaterawtransaction([tx])['balance_change'], 1)
                assert_equal(other.simulaterawtransaction([tx])['balance_change'], 0)
                assert_raises_rpc_error(-8, "Transaction(s) are spending the same output more than once", sender.simulaterawtransaction, [tx, tx])

                # It's what really happens
                txid = node.sendrawtransaction(tx)
                assert_equal(sender.gettransaction(txid)['amount'] + sender.gettransaction(txid)['fee'], -1 - fee)
                assert_equal(receiver.gettransaction(txid)['amount'], 1)

                self.generatetoaddress(node, 1, other.getnewaddress(), sync_fun=self.no_op)
                assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", sender.simulaterawtransaction, [tx])

        self.log.info("A later transaction can spend an MWEB coin of an earlier one")
        coin = next(c for c in sender.listunspent() if 'mweb_out' in c and c['amount'] > 2)
        tx, fee = payment(sender, coin, 'mweb', 1)
        node.sendrawtransaction(tx)
        coin = next(c for c in receiver.listunspent(0) if c['confirmations'] == 0)
        tx2, fee2 = payment(receiver, coin, 'mweb', Decimal('0.4'))
        assert_equal(receiver.simulaterawtransaction([tx2])['balance_change'], Decimal('-0.4') - fee2)

        self.restart_node(0, extra_args=['-persistmempool=0', '-walletbroadcast=0'])
        node.loadwallet('sender')
        node.loadwallet('receiver')
        sender = node.get_wallet_rpc('sender')
        receiver = node.get_wallet_rpc('receiver')
        assert_equal(node.getrawmempool(), [])
        assert_equal(receiver.simulaterawtransaction([tx, tx2])['balance_change'], Decimal('0.6') - fee2)
        assert_equal(sender.simulaterawtransaction([tx, tx2])['balance_change'], Decimal('-0.6') - fee)
        assert_raises_rpc_error(-8, "One or more transaction inputs are missing or have been spent already", receiver.simulaterawtransaction, [tx2])

if __name__ == '__main__':
    SimulateTxTest().main()
