#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test sendall with MWEB inputs and recipients."""

from decimal import Decimal

from test_framework.address import base58_to_byte, byte_to_base58
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class WalletSendallMWEBTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [
            ['-whitelist=noban@127.0.0.1'],
            ['-whitelist=noban@127.0.0.1'],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        self.log.info("Setting up an active MWEB chain with both LTC and MWEB funds on node0")
        self.setup_mweb_chain(node0, pegin_amount=Decimal('10'))
        self.sync_all()

        self.log.info("Sweep node0's mixed LTC and MWEB balance to a node1 MWEB address")
        node0_balance = node0.getbalances()["mine"]["trusted"]
        node1_mweb = node1.getnewaddress(address_type='mweb')
        sendall_to_mweb = node0.sendall(recipients=[node1_mweb])
        node0_send_tx = node0.gettransaction(sendall_to_mweb["txid"])
        expected_node1_balance = node0_balance + node0_send_tx["fee"]

        self.sync_mempools()
        self.generate(node1, 1, sync_fun=self.sync_all)
        assert_equal(node1.getbalances()["mine"]["trusted"], expected_node1_balance)

        self.log.info("Sweep node1's MWEB balance back out to a node0 LTC address")
        node1_balance = node1.getbalances()["mine"]["trusted"]
        node0_balances_before_pegout = node0.getbalances()["mine"]
        node0_total_before_pegout = node0_balances_before_pegout["trusted"] + node0_balances_before_pegout["immature"]
        node0_ltc = node0.getnewaddress()
        sendall_to_ltc = node1.sendall(recipients=[node0_ltc])
        node1_send_tx = node1.gettransaction(sendall_to_ltc["txid"])
        expected_pegout_amount = node1_balance + node1_send_tx["fee"]

        self.sync_mempools()
        self.generate(node1, 1, sync_fun=self.sync_all)
        assert_equal(node1.getbalances()["mine"]["trusted"], 0)
        node0_balances_after_pegout = node0.getbalances()["mine"]
        node0_total_after_pegout = node0_balances_after_pegout["trusted"] + node0_balances_after_pegout["immature"]
        assert_equal(node0_total_after_pegout, node0_total_before_pegout + expected_pegout_amount)
        node0_received = node0.listwallettransactions(txid=sendall_to_ltc["txid"])
        assert_equal(len(node0_received), 1)
        assert_equal(node0_received[0]["amount"], expected_pegout_amount)
        assert_equal(node0_received[0]["confirmations"], 1)

        self.log.info("Mine pegout maturity and verify the swept amount becomes trusted")
        self.generate(node1, 5, sync_fun=self.sync_all)
        assert_equal(node1.getbalances()["mine"]["trusted"], 0)
        node0_balances_final = node0.getbalances()["mine"]
        node0_total_final = node0_balances_final["trusted"] + node0_balances_final["immature"]
        assert_equal(node0_total_final, node0_total_after_pegout)
        node0_received = node0.listwallettransactions(txid=sendall_to_ltc["txid"])
        assert_equal(len(node0_received), 1)
        assert_equal(node0_received[0]["amount"], expected_pegout_amount)
        assert_equal(node0_received[0]["confirmations"], 6)

        self.test_nothing_to_send(node1, node0)
        self.test_recipient_formats(node0, node1)
        self.test_zero_amounts(node0, node1)

    def test_nothing_to_send(self, sender, receiver):
        self.log.info("sendall without spendable coins fails cleanly for MWEB and LTC addresses")
        assert_equal(sender.getbalances()["mine"]["trusted"], 0)
        for address_type in ['mweb', 'bech32']:
            for options in [{}, {'send_max': True}]:
                assert_raises_rpc_error(
                    -6,
                    "Total value of UTXO pool too low to pay for transaction",
                    sender.sendall,
                    recipients=[receiver.getnewaddress(address_type=address_type)],
                    options=options,
                )

    def coin_inputs(self, wallet):
        """Return one LTC coin and one MWEB coin of the wallet, as inputs."""
        coins = wallet.listunspent()
        ltc = next(coin for coin in coins if 'mweb_out' not in coin)
        mweb = next(coin for coin in coins if 'mweb_out' in coin)
        return {'txid': ltc['txid'], 'vout': ltc['vout']}, {'mweb_out': mweb['mweb_out']}

    def test_recipient_formats(self, sender, receiver):
        self.log.info("sendall accepts recipients in every format, with LTC inputs, MWEB inputs and both")
        sender.sendtoaddress(sender.getnewaddress(address_type='mweb'), 1)
        self.generate(sender, 1)
        ltc_input, mweb_input = self.coin_inputs(sender)

        ltc = receiver.getnewaddress(address_type='bech32')
        mweb = receiver.getnewaddress(address_type='mweb')
        p2sh = receiver.getnewaddress(address_type='p2sh-segwit')
        script_hash, version = base58_to_byte(p2sh)
        assert_equal(version, 58)
        old_p2sh = byte_to_base58(script_hash, 196)
        assert_equal(sender.validateaddress(old_p2sh)['address'], p2sh)

        for inputs in ([ltc_input], [mweb_input], [ltc_input, mweb_input]):
            for recipients in (
                [ltc.upper()],
                [mweb.upper()],
                [old_p2sh],
                [ltc.upper(), {mweb: 0.1}],
                [mweb, {ltc.upper(): 0.1}, {old_p2sh: 0.2}],
                [{'data': '0102'}, ltc],
                [mweb, {'data': '0102'}],
            ):
                result = sender.sendall(recipients=recipients, options={'inputs': inputs, 'add_to_wallet': False})
                accepted = sender.testmempoolaccept([result['hex']])[0]
                assert_equal(accepted['allowed'], True)
                # Everything but the fee was paid out
                assert accepted['fees']['base'] < Decimal('0.0002')

    def test_zero_amounts(self, sender, receiver):
        self.log.info("Payments of 0 to an MWEB address are refused")
        fee = Decimal('0.00003900')
        address = receiver.getnewaddress(address_type='mweb')
        assert_raises_rpc_error(-6, "Transaction amount too small", sender.sendtoaddress, address, 0)
        assert_raises_rpc_error(
            -6,
            "The transaction amount is too small to send after the fee has been deducted",
            sender.sendtoaddress,
            address=address,
            amount=fee,
            subtractfeefromamount=True,
        )
        ltc_input, mweb_input = self.coin_inputs(sender)
        for inputs in ([ltc_input], [mweb_input], [ltc_input, mweb_input]):
            options = {'inputs': inputs, 'add_inputs': False}
            assert_raises_rpc_error(-4, "Transaction amount too small", sender.send, outputs={address: 0}, options=options)
            assert_raises_rpc_error(-4, "Transaction amount too small", sender.walletcreatefundedpsbt, inputs, {address: 0}, 0, {'add_inputs': False})

        self.log.info("sendall leaves MWEB coins of 0 in the wallet, which other wallets can still send")
        coin = next(coin for coin in sender.listunspent() if 'mweb_out' in coin)
        amount = coin['amount'] - fee
        psbt = sender.createpsbt([{'mweb_out': coin['mweb_out']}], {address: 0, receiver.getnewaddress(address_type='mweb'): amount})
        sender.sendrawtransaction(sender.finalizepsbt(sender.walletprocesspsbt(psbt)['psbt'])['hex'])
        self.sync_mempools()
        self.generate(sender, 1)
        assert_equal(sorted(coin['amount'] for coin in receiver.listunspent()), [0, amount])

        receiver.sendall(recipients=[sender.getnewaddress(address_type='mweb')])
        self.sync_mempools()
        sender.sendtoaddress(receiver.getnewaddress(), 1)
        self.sync_mempools()
        self.generate(sender, 1)
        assert_equal(sorted(coin['amount'] for coin in receiver.listunspent()), [0, 1])

        # An LTC transaction doesn't have to go through MWEB for it
        swept = receiver.sendall(recipients=[sender.getnewaddress()], options={'add_to_wallet': False})
        assert 'vkern' not in receiver.decoderawtransaction(swept['hex'])

        self.log.info("MWEB coins of 0 can be spent when they are selected")
        ltc_input, zero_input = self.coin_inputs(receiver)
        for recipient in (sender.getnewaddress(address_type='mweb'), sender.getnewaddress()):
            inputs = [ltc_input, zero_input]
            funded = receiver.walletcreatefundedpsbt(inputs, {recipient: 0.5}, 0, {'add_inputs': False})
            assert_equal(len(receiver.decodepsbt(funded['psbt'])['inputs']), 2)
            sent = receiver.send(outputs={recipient: 0.5}, options={'inputs': inputs, 'add_inputs': False, 'add_to_wallet': False})
            assert_equal(receiver.testmempoolaccept([sent['hex']])[0]['allowed'], True)

        receiver.sendall(recipients=[sender.getnewaddress(address_type='mweb')], options={'inputs': inputs})
        self.sync_mempools()
        self.generate(sender, 1)
        assert_equal(receiver.listunspent(), [])


if __name__ == '__main__':
    WalletSendallMWEBTest().main()
