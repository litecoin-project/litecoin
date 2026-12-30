#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise the MWEB pegout-only transition and disclosed sweeps."""

import time
from decimal import Decimal

from test_framework.ltc_util import get_hog_addr_txout
from test_framework.messages import CBlock, COIN, from_hex, msg_tx, tx_from_hex
from test_framework.p2p import P2PInterface
from test_framework.psbt import (
    PSBT,
    PSBT_IN_MWEB_ADDR_DESCRIPTOR,
    PSBT_IN_MWEB_EXTRA_DATA,
    PSBT_IN_MWEB_FEATURES,
    PSBT_IN_MWEB_OUTPUT_ID,
    PSBT_IN_MWEB_SHARED_SECRET,
)
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class MWEBExitTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.start_time = int(time.time()) - 600
        self.extra_args = [[
            f'-vbparams=mwebexit:{self.start_time}:9223372036854775807',
            '-acceptnonstdtxn=0',
        ] for _ in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # Enforce disclosed exits across activation and rollback without penalizing pre-fork relay.
    def run_test(self):
        node, peer = self.nodes
        self.disconnect_nodes(0, 1)
        node.setmocktime(self.start_time - 3600)
        self.setup_mweb_chain(node, pegin_amount=Decimal('10'))
        # Advance median time past the start before the next 144-block period.
        node.setmocktime(0)
        address = node.getnewaddress()
        stealth = node.getnewaddress(address_type='mweb')
        if self.options.descriptors:
            offline_address = peer.getnewaddress(address_type='mweb')
            node.sendtoaddress(offline_address, 2)
            self.generate(node, 1, sync_fun=self.no_op)
        node.sendtoaddress(stealth, 3)
        self.generatetoaddress(node, 862 - node.getblockcount(), peer.getnewaddress(), sync_fun=self.no_op)
        deployment = node.getdeploymentinfo()['deployments']['mwebexit']
        assert_equal(deployment['bip9']['bit'], 5)
        assert_equal(deployment['bip9']['status_next'], 'locked_in')
        assert not deployment['active']
        coins = [coin for coin in node.listunspent() if 'mweb_out' in coin]
        assert_equal(len(coins), 2)
        opts = {'confirm_reveal': True, 'fee_rate': 10}
        assert_raises_rpc_error(-4, 'not active', node.sweepmweb, address, opts)

        self.log.info('Keep a peg-in pending until the next block requires disclosed exits')
        transparent = next(coin for coin in node.listunspent() if 'txid' in coin and 'mweb_out' not in coin)
        pending = node.send(outputs=[{stealth: 1}], options={'inputs': [{'txid': transparent['txid'], 'vout': transparent['vout']}]})['txid']
        raw_pending = node.gettransaction(pending)['hex']
        node.prioritisetransaction(pending, 0, -COIN)
        boundary = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(node.getblockcount(), 863)
        assert node.getdeploymentinfo()['deployments']['mwebexit']['active']
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.testmempoolaccept([raw_pending])[0]['reject-reason'], 'bad-mweb-exit-body')

        self.log.info('Reject a pre-activation peg-in without penalizing the relaying peer')
        relay = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(['was not accepted: bad-mweb-exit-body'], unexpected_msgs=['Misbehaving:']):
            relay.send_and_ping(msg_tx(tx_from_hex(raw_pending)))
        assert_equal(node.getrawmempool(), [])
        node.disconnect_p2ps()

        assert_raises_rpc_error(-4, 'pegout-only', node.getnewaddress, '', 'mweb')
        assert_raises_rpc_error(-4, 'pegout-only', node.getrawchangeaddress, 'mweb')
        assert_raises_rpc_error(-6, 'pegout-only', node.sendtoaddress, stealth, 1)
        assert_raises_rpc_error(-8, 'confirm_reveal', node.sweepmweb, address)
        assert_raises_rpc_error(-4, 'transparent', node.sweepmweb, stealth, opts)

        self.log.info('Prepare an unsigned PSBT and check the opening and consent before signing')
        selected = [{'mweb_out': coins[0]['mweb_out']}]
        assert_raises_rpc_error(-8, 'pegout-only', node.sendall, recipients=[address], options={'inputs': selected})
        # With MWEB coins only, sendall explains how to withdraw them
        ltc_coins = [{'txid': coin['txid'], 'vout': coin['vout']} for coin in node.listunspent() if 'mweb_out' not in coin]
        node.lockunspent(False, ltc_coins)
        for recipient in (address, stealth):
            assert_raises_rpc_error(-4, 'Use sweepmweb to withdraw to a transparent address', node.sendall, recipients=[recipient])
        node.lockunspent(True, ltc_coins)
        assert_raises_rpc_error(-8, 'Duplicate', node.sweepmweb, address, dict(opts, inputs=selected * 2))
        node.lockunspent(False, selected)
        assert_raises_rpc_error(-4, 'unavailable', node.sweepmweb, address, dict(opts, inputs=selected))
        unlocked = node.sweepmweb(address, dict(opts, psbt=True))
        assert_equal(unlocked['amount'] + unlocked['fee'], coins[1]['amount'])
        node.lockunspent(True, selected)
        transparent_psbt = node.sendall(recipients=[address], options={'psbt': True})['psbt']
        assert all(PSBT_IN_MWEB_OUTPUT_ID not in i.map for i in PSBT.from_base64(transparent_psbt).i)
        all_coins = node.sweepmweb(address, dict(opts, psbt=True))
        assert_equal(len(PSBT.from_base64(all_coins['psbt']).i), 2)
        assert_equal(all_coins['amount'] + all_coins['fee'], sum(c['amount'] for c in coins))
        signed_all = node.walletprocesspsbt(psbt=all_coins['psbt'], confirm_reveal=True)
        assert signed_all['complete']
        all_raw = node.finalizepsbt(signed_all['psbt'])['hex']
        assert node.testmempoolaccept([all_raw])[0]['allowed']
        draft = node.sweepmweb(address, dict(opts, psbt=True, inputs=selected))
        assert_equal(draft['complete'], False)
        assert_equal(draft['amount'] + draft['fee'], coins[0]['amount'])
        assert all_coins['fee'] > draft['fee']
        assert_equal(node.getrawmempool(), [])
        psbt = PSBT.from_base64(draft['psbt'])
        fields = psbt.i[0].map
        assert_equal(fields[PSBT_IN_MWEB_FEATURES], b'\x03')
        data = fields[PSBT_IN_MWEB_EXTRA_DATA]
        assert_equal(len(data), 41)
        assert_equal(data[0], 1)
        assert_equal(int.from_bytes(data[1:9], 'little'), int(coins[0]['amount'] * COIN))
        assert_raises_rpc_error(-8, 'confirm_reveal', node.walletprocesspsbt, draft['psbt'])
        for bad in (data[:-1], bytes([2]) + data[1:], data[:9] + bytes(32), data[:-1] + bytes([data[-1] ^ 1])):
            fields[PSBT_IN_MWEB_EXTRA_DATA] = bad
            assert_raises_rpc_error(-8, 'PSBT is not well-formed', node.walletprocesspsbt, psbt=psbt.to_base64(), confirm_reveal=True)
        updated = node.walletprocesspsbt(draft['psbt'], False)
        signed = node.walletprocesspsbt(psbt=updated['psbt'], confirm_reveal=True)
        assert signed['complete']
        for result in (draft, updated, signed):
            fields = PSBT.from_base64(result['psbt']).i[0].map
            assert PSBT_IN_MWEB_SHARED_SECRET not in fields
            assert PSBT_IN_MWEB_ADDR_DESCRIPTOR not in fields
            assert_equal(fields[PSBT_IN_MWEB_EXTRA_DATA], data)
        raw = node.finalizepsbt(signed['psbt'])['hex']
        assert_equal(node.decoderawtransaction(raw)['vin'][0]['value'], coins[0]['amount'])
        assert_equal(node.decoderawtransaction(all_raw)['mweb_weight'], node.decoderawtransaction(raw)['mweb_weight'] + 1)
        assert node.testmempoolaccept([raw])[0]['allowed']
        node.sendrawtransaction(raw)

        self.log.info('Roll back the boundary and reactivate on the same chain')
        node.invalidateblock(boundary)
        assert not node.getdeploymentinfo()['deployments']['mwebexit']['active']
        assert_equal(node.getrawmempool(), [])
        assert not node.testmempoolaccept([raw])[0]['allowed']
        node.reconsiderblock(boundary)
        assert node.getdeploymentinfo()['deployments']['mwebexit']['active']
        if self.options.descriptors:
            self.log.info('Sign a watch-only sweep with a wallet that has never seen the coin')
            node.createwallet(wallet_name='view', disable_private_keys=True)
            view = node.get_wallet_rpc('view')
            descriptor = peer.getaddressinfo(offline_address)['desc']
            assert view.importdescriptors([{'desc': descriptor, 'timestamp': 0}])[0]['success']
            watch = view.sweepmweb(address, dict(opts, psbt=True))
            assert_equal(watch['amount'] + watch['fee'], 2)
            assert_equal(peer.getblockcount(), 0)
            offline = peer.walletprocesspsbt(psbt=watch['psbt'], confirm_reveal=True)
            assert offline['complete']
            node.unloadwallet('view')

        self.connect_nodes(0, 1)
        self.sync_blocks()
        if self.options.descriptors:
            node.sendrawtransaction(node.finalizepsbt(offline['psbt'])['hex'])
        node.sendrawtransaction(raw)
        second = node.sweepmweb(address, dict(opts, inputs=[{'mweb_out': coins[1]['mweb_out']}]))
        assert second['complete']
        assert_equal(second['amount'] + second['fee'], coins[1]['amount'])
        expected = [c['amount'] for c in coins] + ([2] if self.options.descriptors else [])
        assert_equal(len(node.getrawmempool()), len(expected))
        self.sync_mempools()
        self.disconnect_nodes(0, 1)

        self.log.info('Mine aggregated sweeps and check the disclosed amounts and HogEx balance')
        block_hash = self.generate(node, 1, sync_fun=self.no_op)[0]
        block = node.getblock(block_hash, 2)['mweb']
        assert_equal(sorted(i['value'] for i in block['inputs']), sorted(expected))
        assert_equal(block['outputs'], [])
        assert_equal(len(block['kernels']), len(expected))
        assert_equal(get_hog_addr_txout(node).nValue, 0)

        self.log.info('Reject an incorrect opening without invalidating the original block hash')
        block_hex = node.getblock(block_hash, 0)
        candidate = from_hex(CBlock(), block_hex)
        opening = candidate.mweb_block.body.mweb_inputs[0].extradata
        opening[1] ^= 1
        assert_equal(peer.submitblock(candidate.serialize().hex()), 'bad-mweb-exit-body')
        opening[1] ^= 1
        opening[-1] ^= 1
        assert_equal(peer.submitblock(candidate.serialize().hex()), 'bad-mweb-exit-opening')
        assert_equal(peer.getbestblockhash(), boundary)
        assert_equal(peer.submitblock(block_hex), '' if self.options.usecli else None)
        assert_equal(peer.getbestblockhash(), block_hash)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(get_hog_addr_txout(node).nValue, 0)
        assert_raises_rpc_error(-4, 'No available', node.sweepmweb, address, opts)
        assert node.verifychain(4, 5)


if __name__ == '__main__':
    MWEBExitTest().main()
