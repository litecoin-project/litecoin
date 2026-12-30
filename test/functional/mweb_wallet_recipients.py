#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test public wallet policy for MWEB recipients and change."""

from decimal import Decimal
from itertools import product
from math import ceil

from test_framework.messages import CTxIn, CTxOut, tx_from_hex
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class MWEBWalletRecipientPolicyTest(LitecoinTestFramework):
    MWEB_FEE_PER_WEIGHT = 100
    MWEB_BYTES_PER_WEIGHT = 42
    MWEB_KERNEL_WITH_STEALTH_WEIGHT = 3
    MWEB_STANDARD_OUTPUT_WEIGHT = 18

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
        sender = self.nodes[0]
        receiver = self.nodes[1]

        self.log.info("Set up spendable balances on both the LTC and MWEB layers")
        self.setup_mweb_chain(sender, pegin_amount=Decimal('30'))
        self.sync_all()

        ltc_coins = [coin for coin in sender.listunspent() if 'vout' in coin]
        assert len(ltc_coins) >= 2

        self.test_selective_fee_subtraction(sender, receiver, ltc_coins[0])
        self.test_mixed_fee_subtraction(sender, receiver, ltc_coins[0])
        custom_change = self.test_custom_mweb_change(sender, receiver, ltc_coins[1])
        self.test_custom_mweb_change_not_needed(sender, receiver)
        self.test_mixed_send_from_mweb(sender, receiver, custom_change)
        self.test_sendmany_mweb_recipients(sender, receiver)
        self.test_uneconomic_mweb_change(sender, receiver)
        self.test_minimum_fee(sender, receiver)
        self.test_sendall_mixed_recipients(sender, receiver)
        self.test_data_limit(sender)

    def test_selective_fee_subtraction(self, sender, receiver, coin):
        """Both RPCs charge the selected recipient and report the same fee through PSBT decoding and analysis."""
        self.log.info("send and walletcreatefundedpsbt charge the requested output index in either recipient order")
        recipients = [
            (receiver.getnewaddress(address_type='mweb'), Decimal('1')),
            (receiver.getnewaddress(address_type='bech32'), Decimal('2')),
        ]
        inputs = [{'txid': coin['txid'], 'vout': coin['vout']}]
        for ordered in (recipients, list(reversed(recipients))):
            for outputs in ([{address: amount} for address, amount in ordered], dict(ordered)):
                for fee_payer in (0, 1):
                    for rpc in ('send', 'walletcreatefundedpsbt'):
                        if rpc == 'send':
                            result = sender.send(outputs=outputs, options={
                                'inputs': inputs,
                                'add_inputs': False,
                                'add_to_wallet': False,
                                'psbt': True,
                                'fee_rate': 10,
                                'subtract_fee_from_outputs': [fee_payer],
                            })
                            assert result['complete']
                        else:
                            result = sender.walletcreatefundedpsbt(inputs, outputs, 0, {
                                'add_inputs': False,
                                'fee_rate': 10,
                                'subtractFeeFromOutputs': [fee_payer],
                            })
                        decoded = sender.decodepsbt(result['psbt'])
                        fee = decoded['fee']
                        assert_equal(fee, sender.analyzepsbt(result['psbt'])['fee'])
                        assert fee > 0
                        for index, (address, amount) in enumerate(ordered):
                            assert_equal(
                                self.output_for_address(decoded, address)['amount'],
                                amount - fee if index == fee_payer else amount,
                            )
                        if rpc == 'walletcreatefundedpsbt':
                            assert_equal(fee, result['fee'])
                            assert_equal(decoded['outputs'][result['changepos']]['amount'], coin['amount'] - Decimal('3'))
                            processed = sender.walletprocesspsbt(result['psbt'])
                            assert processed['complete']
                            assert sender.finalizepsbt(processed['psbt'])['complete']

        # Fee indexes count OP_RETURN as well as recipients, before change.
        outputs = [{recipients[0][0]: Decimal('1')}, {'data': '010203'}, {recipients[1][0]: Decimal('2')}]
        for selected, message in (([-1], 'negative position'), ([3], 'position too large'), ([0, 0], 'duplicated position')):
            assert_raises_rpc_error(-8, message, sender.walletcreatefundedpsbt, inputs, outputs, 0, {
                'add_inputs': False,
                'subtractFeeFromOutputs': selected,
            })
        funded = sender.walletcreatefundedpsbt(inputs, outputs, 0, {
            'add_inputs': False,
            'fee_rate': 10,
            'subtractFeeFromOutputs': [0],
        })
        decoded = sender.decodepsbt(funded['psbt'])
        assert_equal(self.output_for_address(decoded, recipients[0][0])['amount'], Decimal('1') - funded['fee'])
        assert_equal(self.output_for_address(decoded, recipients[1][0])['amount'], Decimal('2'))

    def test_mixed_fee_subtraction(self, sender, receiver, coin):
        self.log.info("walletcreatefundedpsbt splits fees across LTC and MWEB recipients")
        ltc_recipient = receiver.getnewaddress(address_type='bech32')
        mweb_recipient = receiver.getnewaddress(address_type='mweb')
        ltc_requested = coin['amount'] / 2
        mweb_requested = coin['amount'] - ltc_requested

        funded = sender.walletcreatefundedpsbt(
            [{'txid': coin['txid'], 'vout': coin['vout']}],
            [{ltc_recipient: ltc_requested}, {mweb_recipient: mweb_requested}],
            0,
            {
                'add_inputs': False,
                'fee_rate': 10,
                'subtractFeeFromOutputs': [0, 1],
            },
        )
        assert_equal(funded['changepos'], -1)
        assert funded['fee'] > 0

        decoded = sender.decodepsbt(funded['psbt'])
        ltc_output = self.output_for_address(decoded, ltc_recipient)
        mweb_output = self.output_for_address(decoded, mweb_recipient)
        assert ltc_output['amount'] < ltc_requested
        assert mweb_output['amount'] < mweb_requested
        assert_equal(
            ltc_output['amount'] + mweb_output['amount'],
            coin['amount'] - funded['fee'],
        )
        assert_equal(sender.analyzepsbt(funded['psbt'])['next'], 'signer')

    def test_custom_mweb_change(self, sender, receiver, coin):
        self.log.info("walletcreatefundedpsbt applies and reports custom MWEB change")
        ltc_recipient = receiver.getnewaddress(address_type='bech32')
        mweb_recipient = receiver.getnewaddress(address_type='mweb')
        change_address = sender.getnewaddress(address_type='mweb')

        funded = sender.walletcreatefundedpsbt(
            [{'txid': coin['txid'], 'vout': coin['vout']}],
            [{ltc_recipient: Decimal('1')}, {mweb_recipient: Decimal('2')}],
            0,
            {
                'add_inputs': False,
                'changeAddress': change_address,
                'changePosition': 0,
                'fee_rate': 10,
            },
        )
        decoded = sender.decodepsbt(funded['psbt'])
        change_position = funded['changepos']
        assert change_position != 0
        assert_equal(decoded['outputs'][change_position]['mweb']['address'], change_address)

        change_amount = coin['amount'] - Decimal('3') - funded['fee']
        assert_equal(decoded['outputs'][change_position]['amount'], change_amount)
        assert_equal(self.output_for_address(decoded, ltc_recipient)['amount'], Decimal('1'))
        assert_equal(self.output_for_address(decoded, mweb_recipient)['amount'], Decimal('2'))
        assert all('mweb' not in txin for txin in decoded['inputs'])
        assert_equal(len(decoded['kernels']), 1)
        assert 'pegin_amount' in decoded['kernels'][0]
        assert 'pegouts' not in decoded['kernels'][0]

        txid = self.broadcast_psbt(sender, funded['psbt'])
        self.generate(sender, 1, sync_fun=self.sync_all)
        assert_equal(sender.gettransaction(txid)['confirmations'], 1)
        assert_equal(receiver.listunspent(addresses=[ltc_recipient])[0]['amount'], Decimal('1'))
        assert_equal(receiver.listunspent(addresses=[mweb_recipient])[0]['amount'], Decimal('2'))

        change = sender.listunspent(addresses=[change_address])
        assert_equal(len(change), 1)
        assert_equal(change[0]['amount'], change_amount)
        assert 'mweb_out' in change[0]
        return change[0]

    def test_custom_mweb_change_not_needed(self, sender, receiver):
        self.log.info("An MWEB change address isn't used if normal coins leave no change")
        coin = next(coin for coin in sender.listunspent() if 'vout' in coin)
        recipient = receiver.getnewaddress(address_type='bech32')
        options = {
            'add_inputs': False,
            'fee_rate': 10,
            'inputs': [{'txid': coin['txid'], 'vout': coin['vout']}],
        }
        change_address = sender.getnewaddress(address_type='mweb')
        for amount, subtract_fee in [
            (coin['amount'], [0]),
            (coin['amount'] - Decimal('0.00003'), []),  # too little for a change output
            (coin['amount'] - Decimal('0.000015'), []),  # enough for the fee, but not for the MWEB fee
        ]:
            payment = {**options, 'add_to_wallet': False, 'psbt': True, 'subtract_fee_from_outputs': subtract_fee}
            default_change = sender.send(outputs={recipient: amount}, options=payment)
            mweb_change = sender.send(outputs={recipient: amount}, options={**payment, 'change_address': change_address})
            assert mweb_change['complete']
            decoded = sender.decodepsbt(mweb_change['psbt'])
            assert_equal(decoded['kernels'], [])
            assert_equal(len(decoded['outputs']), 1)
            assert_equal(decoded['fee'], sender.decodepsbt(default_change['psbt'])['fee'])
            assert_equal(sender.testmempoolaccept([mweb_change['hex']])[0]['allowed'], True)

        funded = sender.walletcreatefundedpsbt(
            [{'txid': coin['txid'], 'vout': coin['vout']}],
            {recipient: coin['amount']},
            0,
            {'add_inputs': False, 'changeAddress': change_address, 'fee_rate': 10, 'subtractFeeFromOutputs': [0]},
        )
        assert_equal(funded['changepos'], -1)
        assert sender.walletprocesspsbt(funded['psbt'])['complete']

        self.log.info("The coins are picked for the fee of a normal transaction")
        funder = sender.get_wallet_rpc(self.default_wallet_name)
        sender.createwallet('two_coins')
        wallet = sender.get_wallet_rpc('two_coins')
        fee = Decimal('0.000011')  # 110 vbytes
        for coin_amount in [1 + fee, Decimal('1.00003')]:
            funder.sendtoaddress(address=wallet.getnewaddress(address_type='bech32'), amount=coin_amount, fee_rate=10)
        self.generate(sender, 1)
        for change_type in ['bech32', 'mweb']:
            payment = wallet.send(outputs={recipient: 1}, options={
                'add_to_wallet': False,
                'change_address': wallet.getnewaddress(address_type=change_type),
                'fee_rate': 10,
                'psbt': True,
            })
            assert_equal(wallet.decodepsbt(payment['psbt'])['fee'], fee)
        wallet.unloadwallet()

        self.log.info("Coins that cost more in total aren't used")
        sender.createwallet('three_coins')
        wallet = sender.get_wallet_rpc('three_coins')
        # The two small coins would leave less over, but the second input costs more than that
        for coin_amount in [Decimal('1.000024'), Decimal('0.5'), Decimal('0.5000278')]:
            funder.sendtoaddress(address=wallet.getnewaddress(address_type='bech32'), amount=coin_amount, fee_rate=10)
        self.generate(sender, 1)
        payment = wallet.send(outputs={recipient: 1}, options={
            'add_to_wallet': False,
            'change_address': wallet.getnewaddress(address_type='mweb'),
            'fee_rate': 10,
            'psbt': True,
        })
        assert_equal(wallet.decodepsbt(payment['psbt'])['fee'], Decimal('0.000024'))
        wallet.unloadwallet()

    def test_mixed_send_from_mweb(self, sender, receiver, change):
        self.log.info("send pays mixed recipients from one selected MWEB input")
        ltc_recipient = receiver.getnewaddress(address_type='bech32')
        mweb_recipient = receiver.getnewaddress(address_type='mweb')
        sent = sender.send(
            outputs=[{ltc_recipient: Decimal('0.4')}, {mweb_recipient: Decimal('0.6')}],
            options={
                'add_inputs': False,
                'add_to_wallet': False,
                'fee_rate': 10,
                'inputs': [{'mweb_out': change['mweb_out']}],
                'psbt': True,
            },
        )
        assert sent['complete']
        decoded = sender.decodepsbt(sent['psbt'])
        assert_equal(
            [txin['mweb']['output_id'] for txin in decoded['inputs']],
            [change['mweb_out']],
        )
        assert_equal(self.output_for_address(decoded, mweb_recipient)['amount'], Decimal('0.6'))
        assert_equal(len(decoded['kernels']), 1)
        assert 'pegin_amount' not in decoded['kernels'][0]
        assert_equal(len(decoded['kernels'][0]['pegouts']), 1)
        assert_equal(decoded['kernels'][0]['pegouts'][0]['amount'], self.to_litoshis(Decimal('0.4')))
        assert_equal(decoded['kernels'][0]['pegouts'][0]['scriptPubKey']['address'], ltc_recipient)

        receiver_balance = self.wallet_total(receiver)
        assert_equal(sender.sendrawtransaction(sent['hex'], 0), sent['txid'])
        # The following block's HogEx materializes an external pegout.
        self.generate(sender, 2, sync_fun=self.sync_all)
        assert_equal(receiver.listunspent(addresses=[mweb_recipient])[0]['amount'], Decimal('0.6'))
        assert_equal(self.wallet_total(receiver) - receiver_balance, Decimal('1'))

    def test_sendmany_mweb_recipients(self, sender, receiver):
        self.log.info("sendmany pays several MWEB recipients in one transaction")
        recipient1 = receiver.getnewaddress(address_type='mweb')
        recipient2 = receiver.getnewaddress(address_type='mweb')
        txid = sender.sendmany(
            '',
            {
                recipient1: Decimal('0.3'),
                recipient2: Decimal('0.7'),
            },
        )
        self.sync_mempools()
        self.generate(sender, 1, sync_fun=self.sync_all)

        assert_equal(sender.gettransaction(txid)['confirmations'], 1)
        assert_equal(receiver.listunspent(addresses=[recipient1])[0]['amount'], Decimal('0.3'))
        assert_equal(receiver.listunspent(addresses=[recipient2])[0]['amount'], Decimal('0.7'))

    def test_uneconomic_mweb_change(self, sender, receiver):
        self.log.info("MWEB change worth less than its own fee is added to the kernel fee")
        for address_type in ('mweb', 'bech32'):
            source = sender.getnewaddress(address_type='mweb')
            sender.sendtoaddress(source, Decimal('1'))
            self.generate(sender, 1, sync_fun=self.sync_all)
            coin = sender.listunspent(addresses=[source])[0]

            inputs = [{'mweb_out': coin['mweb_out']}]
            recipient = receiver.getnewaddress(address_type=address_type)
            options = {'add_inputs': False, 'fee_rate': 10}
            exact_fee = sender.walletcreatefundedpsbt(inputs, {recipient: coin['amount']}, 0, {**options, 'subtractFeeFromOutputs': [0]})['fee']
            excess = Decimal('0.00001')
            funded = sender.walletcreatefundedpsbt(inputs, {recipient: coin['amount'] - exact_fee - excess}, 0, options)
            assert_equal(funded['changepos'], -1)
            assert_equal(funded['fee'], exact_fee + excess)
            assert_equal(sender.decodepsbt(funded['psbt'])['kernels'][0]['fee'], self.to_litoshis(funded['fee']))

            processed = sender.walletprocesspsbt(funded['psbt'])
            assert processed['complete']
            tx_hex = sender.finalizepsbt(processed['psbt'])['hex']
            # maxfeerate applies to MWEB weight too
            assert_equal(sender.testmempoolaccept([tx_hex], '0.00001')[0]['reject-reason'], 'max-fee-exceeded')
            assert_equal(sender.testmempoolaccept([tx_hex])[0]['allowed'], True)
            txid = sender.sendrawtransaction(tx_hex)
            self.generate(sender, 1, sync_fun=self.sync_all)
            assert_equal(sender.gettransaction(txid)['confirmations'], 1)
            assert_equal(sender.gettransaction(txid)['fee'], -funded['fee'])

    def minimum_fee(self, node, tx_hex, fee_rate):
        """Count what a signed transaction has to pay, without the wallet's own fee calculation.
        Checking that inputs = outputs + fee is not enough: the kernel fee is whatever is left over."""
        tx = tx_from_hex(tx_hex)
        decoded = node.decoderawtransaction(tx_hex)
        kernels = decoded.get('vkern', [])
        pegins = [kernel for kernel in kernels if kernel['pegin'] > 0]
        pegouts = [bytes.fromhex(pegout['scriptPubKey']['hex']) for kernel in kernels for pegout in kernel['pegout']]

        # The LTC transaction, and the HogEx inputs and outputs for peg-ins and peg-outs
        vsize = tx.get_vsize() if tx.vin else 0
        vsize += len(CTxIn().serialize()) * len(pegins)
        vsize += sum(len(CTxOut(0, script).serialize()) for script in pegouts)
        assert_equal(decoded['vsize'], vsize)

        mweb_weight = self.MWEB_STANDARD_OUTPUT_WEIGHT * sum('output_id' in txout for txout in decoded['vout'])
        mweb_weight += self.MWEB_KERNEL_WITH_STEALTH_WEIGHT * len(kernels)
        mweb_weight += sum(ceil(len(script) / self.MWEB_BYTES_PER_WEIGHT) for script in pegouts)
        assert_equal(decoded['mweb_weight'], mweb_weight)

        return fee_rate * vsize + self.MWEB_FEE_PER_WEIGHT * mweb_weight

    def test_minimum_fee(self, sender, receiver):
        self.log.info("The wallet pays the minimum fee for each combination of coins, recipients and change")
        mweb_address = sender.getnewaddress(address_type='mweb')
        sender.sendtoaddress(mweb_address, Decimal('1'))
        self.generate(sender, 1, sync_fun=self.sync_all)
        mweb_coin = sender.listunspent(addresses=[mweb_address])[0]
        ltc_coin = next(coin for coin in sender.listunspent() if 'mweb_out' not in coin)
        ltc_input = {'txid': ltc_coin['txid'], 'vout': ltc_coin['vout']}
        mweb_input = {'mweb_out': mweb_coin['mweb_out']}
        fee_rate = 10

        for (inputs, funds), recipient_types in product(
            (
                ([ltc_input], ltc_coin['amount']),
                ([mweb_input], mweb_coin['amount']),
                ([ltc_input, mweb_input], ltc_coin['amount'] + mweb_coin['amount']),
            ),
            (['bech32'], ['mweb'], ['bech32', 'mweb'], ['p2sh-segwit', 'bech32', 'mweb', 'mweb']),
        ):
            recipients = [receiver.getnewaddress(address_type=address_type) for address_type in recipient_types]

            def pay(total, **options):
                """Pay 0.1 to all recipients but the first, which gets the rest."""
                amounts = [total - Decimal('0.1') * (len(recipients) - 1)] + [Decimal('0.1')] * (len(recipients) - 1)
                result = sender.send(
                    outputs=[{address: amount} for address, amount in zip(recipients, amounts)],
                    options={'inputs': inputs, 'add_inputs': False, 'add_to_wallet': False, 'psbt': True, 'fee_rate': fee_rate, **options},
                )
                assert result['complete']
                assert_equal(sender.testmempoolaccept([result['hex']])[0]['allowed'], True)
                decoded = sender.decodepsbt(result['psbt'])
                fee = self.to_litoshis(decoded['fee'])
                extra = fee - self.minimum_fee(sender, result['hex'], fee_rate)
                assert extra >= 0
                return fee, extra

            # A signature can be a byte shorter than the wallet expects, so allow one more virtual byte.
            # With change
            fee, extra = pay(funds / 2)
            assert extra <= fee_rate
            # Without change, because the fee comes out of a payment
            exact_fee, extra = pay(funds, subtract_fee_from_outputs=[0])
            assert extra <= fee_rate
            assert exact_fee < fee
            # Without change, because there is nothing left over, or too little to pay for it
            for excess in (0, 1000):
                fee, extra = pay(funds - Decimal(exact_fee + excess) / 100000000)
                assert_equal(fee, exact_fee + excess)
                assert excess <= extra <= excess + fee_rate

    def test_sendall_mixed_recipients(self, sender, receiver):
        self.log.info("sendall sweeps combined LTC and MWEB inputs to mixed recipients")
        ltc_recipient = receiver.getnewaddress(address_type='bech32')
        mweb_recipient = receiver.getnewaddress(address_type='mweb')
        swept = sender.sendall(
            recipients=[ltc_recipient, {mweb_recipient: Decimal('0.25')}],
            options={
                'add_to_wallet': False,
                'fee_rate': 10,
                'psbt': True,
            },
        )
        assert swept['complete']
        decoded = sender.decodepsbt(swept['psbt'])
        assert any('mweb' in txin for txin in decoded['inputs'])
        assert any('mweb' not in txin for txin in decoded['inputs'])
        assert_equal(self.output_for_address(decoded, mweb_recipient)['amount'], Decimal('0.25'))
        assert_equal(len(decoded['kernels']), 1)
        assert 'pegin_amount' in decoded['kernels'][0]
        assert_equal(len(decoded['kernels'][0]['pegouts']), 1)
        assert_equal(decoded['kernels'][0]['pegouts'][0]['scriptPubKey']['address'], ltc_recipient)

        pegout_amount = Decimal(decoded['kernels'][0]['pegouts'][0]['amount']) / Decimal('100000000')
        receiver_balance = self.wallet_total(receiver)
        assert_equal(sender.sendrawtransaction(swept['hex'], 0), swept['txid'])
        # The following block's HogEx materializes an external pegout.
        self.generate(sender, 2, sync_fun=self.sync_all)
        assert_equal(receiver.listunspent(addresses=[mweb_recipient])[0]['amount'], Decimal('0.25'))
        assert_equal(self.wallet_total(receiver) - receiver_balance, Decimal('0.25') + pegout_amount)

    def broadcast_psbt(self, wallet, psbt):
        processed = wallet.walletprocesspsbt(psbt)
        assert processed['complete']
        finalized = wallet.finalizepsbt(processed['psbt'])
        assert finalized['complete']
        txid = wallet.sendrawtransaction(finalized['hex'], 0)
        self.sync_mempools()
        return txid

    def output_for_address(self, decoded, address):
        matching = [
            output
            for output in decoded['outputs']
            if output.get('mweb', {}).get('address') == address
            or output.get('script', {}).get('address') == address
        ]
        assert_equal(len(matching), 1)
        return matching[0]

    def to_litoshis(self, amount):
        return int(amount * Decimal('100000000'))

    def wallet_total(self, wallet):
        balances = wallet.getbalances()['mine']
        return balances['trusted'] + balances['immature']

    def test_data_limit(self, node):
        self.log.info("send refuses data that nodes wouldn't relay from MWEB coins")
        funder = node.get_wallet_rpc(self.default_wallet_name)
        node.createwallet('mweb_only')
        wallet = node.get_wallet_rpc('mweb_only')
        funder.sendtoaddress(wallet.getnewaddress(address_type='mweb'), 2)
        self.generate(node, 1)

        assert_raises_rpc_error(-4, 'Too much data. At most 80 bytes can be sent from MWEB coins.', wallet.send, [{'data': 'ab' * 81}])
        assert_equal(wallet.getbalance(), 2)
        assert wallet.send([{'data': 'ab' * 80}])['txid'] in node.getrawmempool()


if __name__ == '__main__':
    MWEBWalletRecipientPolicyTest().main()
