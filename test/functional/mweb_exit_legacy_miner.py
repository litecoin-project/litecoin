#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check how a pegout-only node handles blocks from a miner without the deployment."""

import time
from decimal import Decimal

from test_framework.messages import COIN
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class MWEBExitLegacyMinerTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.start_time = int(time.time()) - 600
        # Node 1 keeps the deployment at its default, so it mines under the old rules.
        self.extra_args = [
            [f'-vbparams=mwebexit:{self.start_time}:9223372036854775807', '-acceptnonstdtxn=0'],
            ['-acceptnonstdtxn=0'],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def tip_status(self, node, block_hash):
        return next(tip['status'] for tip in node.getchaintips() if tip['hash'] == block_hash)

    def run_test(self):
        node, legacy = self.nodes
        self.disconnect_nodes(0, 1)
        node.setmocktime(self.start_time - 3600)
        self.setup_mweb_chain(node, pegin_amount=Decimal('10'))
        node.setmocktime(0)
        legacy_stealth = legacy.getnewaddress(address_type='mweb')
        node.sendtoaddress(legacy_stealth, 1)
        self.generatetoaddress(node, 863 - node.getblockcount(), node.getnewaddress(), sync_fun=self.no_op)
        assert node.getdeploymentinfo()['deployments']['mwebexit']['active']
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)
        assert 'mwebexit' not in legacy.getdeploymentinfo()['deployments']
        tip = node.getbestblockhash()

        self.log.info('Mark a legacy block whose peg-out creates MWEB change as invalid')
        coin = next(c for c in legacy.listunspent() if 'mweb_out' in c)
        pegout = legacy.send(outputs=[{node.getnewaddress(): Decimal('0.5')}], options={'inputs': [{'mweb_out': coin['mweb_out']}]})['txid']
        with_change = self.generate(legacy, 1, sync_fun=self.no_op)[0]
        assert legacy.getblock(with_change, 2)['mweb']['outputs']
        assert_equal(node.submitblock(legacy.getblock(with_change, 0)), 'bad-mweb-exit-outputs')
        assert_equal(self.tip_status(node, with_change), 'invalid')
        assert_equal(node.submitblock(legacy.getblock(with_change, 0)), 'duplicate-invalid')
        child = self.generate(legacy, 1, sync_fun=self.no_op)[0]
        assert_raises_rpc_error(-25, 'bad-prevblk', node.submitheader, legacy.getblockheader(child, False))
        assert_equal(node.getbestblockhash(), tip)

        self.log.info('Accept a valid exit block whose parent has not been connected yet')
        legacy.invalidateblock(with_change)
        legacy.prioritisetransaction(pegout, 0, -COIN)
        parent, block = self.generate(legacy, 2, sync_fun=self.no_op)
        assert_equal(legacy.getblock(block, 2)['mweb']['outputs'], [])
        node.submitheader(legacy.getblockheader(parent, False))
        assert_equal(node.submitblock(legacy.getblock(block, 0)), 'inconclusive')
        assert_equal(node.submitblock(legacy.getblock(parent, 0)), '' if self.options.usecli else None)
        assert_equal(node.getbestblockhash(), block)


if __name__ == '__main__':
    MWEBExitLegacyMinerTest().main()
