#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test bumpfee and psbtbumpfee when MWEB data is involved."""

from decimal import Decimal

from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, try_rpc


class WalletBumpFeeMWEBTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-walletrbf=1', '-mempoolreplacement=1']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def check_fails(self, wallet, txid, error):
        assert_raises_rpc_error(-4, error, wallet.bumpfee, txid)
        assert_raises_rpc_error(-4, error, wallet.psbtbumpfee, txid)
        # The transaction is still the one that will be mined.
        assert "replaced_by_txid" not in wallet.gettransaction(txid)
        assert_equal(self.nodes[0].getrawmempool(), [txid])

    def run_test(self):
        node = self.nodes[0]
        self.setup_mweb_chain(node)
        miner = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet("sender")
        node.createwallet("recipient")
        sender = node.get_wallet_rpc("sender")
        recipient = node.get_wallet_rpc("recipient")

        ltc_address = recipient.getnewaddress(address_type='bech32')
        mweb_address = recipient.getnewaddress(address_type='mweb')
        unsupported = "Increasing the fee of an MWEB transaction is not supported"

        self.log.info("Peg-in")
        miner.sendtoaddress(sender.getnewaddress(address_type='bech32'), 2)
        self.generate(node, 1)
        self.check_fails(sender, sender.sendtoaddress(mweb_address, 1), unsupported)
        self.generate(node, 1)

        self.log.info("MWEB inputs")
        self.check_fails(sender, sender.sendtoaddress(mweb_address, Decimal('0.1')), unsupported)
        self.generate(node, 1)
        self.check_fails(sender, sender.sendtoaddress(recipient.getnewaddress(address_type='bech32'), Decimal('0.1')), unsupported)
        self.generate(node, 1)

        self.log.info("Peg-in with an MWEB output that the recipient has signed")
        miner.sendtoaddress(sender.getnewaddress(address_type='bech32'), 1)
        self.generate(node, 1)
        utxo = next(coin for coin in sender.listunspent() if 'mweb_out' not in coin)
        psbt = sender.walletcreatefundedpsbt([{'txid': utxo['txid'], 'vout': utxo['vout']}], [{mweb_address: Decimal('0.1')}])['psbt']
        psbt = recipient.walletprocesspsbt(psbt)['psbt']
        psbt = sender.walletprocesspsbt(psbt=psbt, trust_mweb_signer=True)['psbt']
        self.check_fails(sender, node.sendrawtransaction(node.finalizepsbt(psbt)['hex']), unsupported)
        self.generate(node, 1)

        self.log.info("Payment without MWEB data, but only MWEB coins are left to pay a higher fee")
        address = sender.getnewaddress(address_type='bech32')
        txid = miner.sendtoaddress(address, 1)
        self.generate(node, 1)
        utxo = next(coin for coin in sender.listunspent() if coin.get('txid') == txid and 'mweb_out' not in coin)
        options = {'inputs': [{'txid': utxo['txid'], 'vout': utxo['vout']}], 'subtract_fee_from_outputs': [0]}
        for coin in sender.listunspent():
            if 'mweb_out' not in coin and coin != utxo:
                sender.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])
        txid = sender.send(outputs={ltc_address: 1}, options=options)['txid']
        # MWEB weight counts as virtual bytes, so a small increase would lower the fee rate.
        too_low = "because MWEB coins are needed to pay the fee"
        self.check_fails(sender, txid, too_low)

        self.log.info("The lowest fee rate that the wallet accepts for it is also high enough for the mempool")
        options = next({'fee_rate': rate} for rate in range(50, 1000) if not try_rpc(-4, too_low, sender.psbtbumpfee, txid, {'fee_rate': rate}))
        assert options['fee_rate'] > 100
        psbt = sender.walletprocesspsbt(sender.psbtbumpfee(txid, options)['psbt'])['psbt']
        assert_equal(node.testmempoolaccept([node.finalizepsbt(psbt)['hex']])[0]['allowed'], True)
        bumped_txid = sender.bumpfee(txid, options)['txid']
        assert_equal(node.getrawmempool(), [bumped_txid])
        self.generate(node, 1)
        assert_equal(recipient.getreceivedbyaddress(ltc_address), -sender.gettransaction(txid)['amount'])


if __name__ == '__main__':
    WalletBumpFeeMWEBTest().main()
