#!/usr/bin/env python3
# Copyright (c) 2014-2020 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test mempool re-org scenarios for MWEB transactions

Test re-org scenarios with a mempool that contains transactions
that create or spend (directly or indirectly) MWEB outputs.
"""

import os

from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, from_hex
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal

class MWEBReorgTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [
            [
                '-whitelist=noban@127.0.0.1',  # immediate tx relay
            ],
            []
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        self.basic_reorg_test()
        self.multiple_blocks_reorg_test()
        self.recreated_output_reorg_test()
        self.mined_again_reorg_test()
        self.closed_wallet_reorg_test()

    def basic_reorg_test(self):
        self.log.info("Create all pre-MWEB blocks")
        self.setup_mweb_chain(self.nodes[0])

        self.log.info("Pegin some coins in pegin_tx1. pegin_tx1 should be in the mempool")
        node0_mweb_addr = self.nodes[0].getnewaddress(address_type='mweb')
        pegin_tx1_id = self.nodes[0].sendtoaddress(node0_mweb_addr, 100)
        self.sync_all()

        assert_equal(set(self.nodes[1].getrawmempool()), {pegin_tx1_id})

        self.log.info("Mine pegin_tx1 in block0a, and mine a few blocks on top. mempool should be empty")
        block0a = self.generate(self.nodes[0], 4)[0]

        assert_equal(len(self.nodes[1].getrawmempool()), 0)

        self.log.info("Invalidate block0a. pegin_tx1 should be back in the mempool")
        self.nodes[1].invalidateblock(block0a)
        assert_equal(set(self.nodes[1].getrawmempool()), {pegin_tx1_id})

        self.log.info("Generate block0b. pegin_tx1 should be included in the block")
        block0b_hash = self.generate(self.nodes[1], 1, sync_fun=self.no_op)[0]

        block0b_txs = self.nodes[1].getblock(block0b_hash, 2)['tx']
        assert_equal(len(block0b_txs), 3)
        assert_equal(block0b_txs[1]['txid'], pegin_tx1_id)

        self.generate(self.nodes[1], 5)

    def multiple_blocks_reorg_test(self):
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        # Make sure nodes are in sync
        self.generate(node0, 10)

        # disconnect the nodes and mine separate forks
        self.disconnect_nodes(0, 1)
        self.generate(node0, 5, sync_fun=self.no_op)
        self.generate(node1, 5, sync_fun=self.no_op)

        self.stop_nodes()
        self.start_nodes()

        # reconnect the nodes and have node0 mine 1 block, forcing a reorg on node1
        self.connect_nodes(0, 1)
        self.generate(node0, 1, sync_fun=self.sync_all)

    # ANT-2026-IRBUQE79: an MWEB output ID does not commit to the transaction
    # that creates it, so a mempool transaction can re-create an output that a
    # mined transaction spent. A reorg that disconnects the spend used to
    # restore it as a child of the copy with miscounted ancestors, and the node
    # aborted. The copy must be evicted and the spend restored on its own.
    def recreated_output_reorg_test(self):
        node0 = self.nodes[0]
        node1 = self.nodes[1]
        fee = 100000

        self.log.info("Fund node1 with two coins and peg the first one in with pegin_tx")
        node0.sendtoaddress(node1.getnewaddress(), 10)
        coin_txid = node0.sendtoaddress(node1.getnewaddress(), 20)
        self.generate(node0, 1)
        coin = next(utxo for utxo in node1.listunspent() if utxo['txid'] == coin_txid)
        node1.lockunspent(False, [{'txid': coin['txid'], 'vout': coin['vout']}])
        pegin_txid = node1.sendtoaddress(node1.getnewaddress(address_type='mweb'), 1)
        pegin_tx = from_hex(CTransaction(), node1.getrawtransaction(pegin_txid))
        assert pegin_tx.mweb_tx is not None
        pegin_json = node1.getrawtransaction(pegin_txid, True)
        pegin_output_ids = sorted(vout['output_id'] for vout in pegin_json['vout'] if 'output_id' in vout)
        pegin_n = next(vout['n'] for vout in pegin_json['vout']
                       if 'scriptPubKey' in vout and vout['scriptPubKey']['type'] == 'witness_mweb_pegin')
        self.generate(node1, 1)

        self.log.info("Spend all outputs of pegin_tx in spend_tx, and mine it with parent_tx in a block that node0 does not see")
        self.disconnect_nodes(0, 1)
        mweb_amount = pegin_json['vkern'][0]['pegin'] - pegin_json['vkern'][0]['fee']
        spend_txid = node1.sendtoaddress(address=node1.getnewaddress(address_type='mweb'), amount=mweb_amount, subtractfeefromamount=True)
        spend_tx = from_hex(CTransaction(), node1.getrawtransaction(spend_txid))
        assert_equal(sorted(mweb_input.output_id.to_hex() for mweb_input in spend_tx.mweb_tx.body.mweb_inputs), pegin_output_ids)
        node1.lockunspent(True, [{'txid': coin['txid'], 'vout': coin['vout']}])

        parent_tx = CTransaction()
        parent_tx.vin = [CTxIn(COutPoint(int(coin['txid'], 16), coin['vout']))]
        parent_tx.vout = [CTxOut(int(coin['amount'] * COIN) - fee, bytes.fromhex(coin['scriptPubKey']))]
        parent_txid = node1.sendrawtransaction(node1.signrawtransactionwithwallet(parent_tx.serialize().hex())['hex'])
        self.generate(node1, 1, sync_fun=self.no_op)
        assert_equal(node1.getrawmempool(), [])

        self.log.info("Create the outputs of pegin_tx again in recreate_tx, which spends parent_tx with a relative lock of one block")
        pegin_out = pegin_tx.vout[pegin_n]
        recreate_tx = CTransaction()
        recreate_tx.nVersion = 2
        recreate_tx.vin = [CTxIn(COutPoint(int(parent_txid, 16), 0), nSequence=1)]
        recreate_tx.vout = [pegin_out, CTxOut(parent_tx.vout[0].nValue - pegin_out.nValue - fee, parent_tx.vout[0].scriptPubKey)]
        recreate_tx = from_hex(CTransaction(), node1.signrawtransactionwithwallet(recreate_tx.serialize().hex())['hex'])
        recreate_tx.mweb_tx = pegin_tx.mweb_tx
        recreate_txid = node1.sendrawtransaction(recreate_tx.serialize().hex())
        assert_equal(node1.getrawmempool(), [recreate_txid])
        recreate_json = node1.getrawtransaction(recreate_txid, True)
        assert_equal(sorted(vout['output_id'] for vout in recreate_json['vout'] if 'output_id' in vout), pegin_output_ids)

        self.log.info("Reorg node1 to a longer chain without spend_tx and parent_tx")
        self.generate(node0, 2, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()

        self.log.info("spend_tx and parent_tx should be back in the mempool without recreate_tx")
        assert_equal(set(node1.getrawmempool()), {spend_txid, parent_txid})
        assert_equal(node1.getmempoolentry(spend_txid)['depends'], [])
        assert_equal(node1.getmempoolentry(spend_txid)['ancestorcount'], 1)
        assert_equal(node1.getmempoolentry(parent_txid)['descendantcount'], 1)

        self.log.info("Both should be mined in the next block")
        block_hash = self.generate(node1, 1)[0]
        assert_equal(node1.getrawmempool(), [])
        assert parent_txid in node1.getblock(block_hash)['tx']
        assert_equal(node1.gettransaction(spend_txid)['confirmations'], 1)

    def mined_again_reorg_test(self):
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        self.log.info("Fund a wallet on node0 that has only MWEB coins")
        miner = node0.get_wallet_rpc(self.default_wallet_name)
        node0.createwallet('sender')
        sender = node0.get_wallet_rpc('sender')
        node1.createwallet('receiver')
        receiver = node1.get_wallet_rpc('receiver')
        miner.sendtoaddress(sender.getnewaddress(address_type='mweb'), 10)
        self.generate(node0, 1)

        self.log.info("Mine the same MWEB payment on both sides of a fork")
        payment_txid = sender.sendtoaddress(receiver.getnewaddress(address_type='mweb'), 5)
        assert all('output_id' in vin for vin in node0.getrawtransaction(payment_txid, True)['vin'])
        self.disconnect_nodes(0, 1)
        node1.sendrawtransaction(node0.getrawtransaction(payment_txid))
        self.generate(node0, 2, sync_fun=self.no_op)
        self.generate(node1, 1, sync_fun=self.no_op)
        assert_equal(receiver.gettransaction(payment_txid)['confirmations'], 1)

        self.log.info("Spend it on node1 and reorg node1 to the longer chain. The second payment should stay in the mempool")
        spend_txid = receiver.sendtoaddress(receiver.getnewaddress(address_type='mweb'), 2)
        balances = receiver.getbalances()
        assert_equal(node1.getrawmempool(), [spend_txid])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(receiver.gettransaction(payment_txid)['confirmations'], 2)
        assert_equal(node1.getrawmempool(), [spend_txid])
        assert_equal(receiver.getbalances(), balances)
        self.generate(node1, 1)
        assert_equal(receiver.gettransaction(spend_txid)['confirmations'], 1)

    def closed_wallet_reorg_test(self):
        node0 = self.nodes[0]
        node1 = self.nodes[1]

        self.log.info("Fund a wallet and restore a copy of it on the other node")
        miner = node0.get_wallet_rpc(self.default_wallet_name)
        node0.createwallet('original')
        original = node0.get_wallet_rpc('original')
        miner.sendtoaddress(original.getnewaddress(address_type='mweb'), 10)
        self.generate(node0, 1)
        backup_file = os.path.join(node0.datadir, 'original.bak')
        original.backupwallet(backup_file)
        node1.restorewallet('copy', backup_file)
        copy = node1.get_wallet_rpc('copy')
        assert_equal(copy.getbalance(), 10)

        self.log.info("Let the copy see a payment only in a block")
        self.disconnect_nodes(0, 1)
        original.sendtoaddress(miner.getnewaddress(address_type='mweb'), 3)
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        node1.submitblock(node0.getblock(block_hash, 0))
        assert_equal(copy.getbalance(), original.getbalance())

        self.log.info("Replace the block while the copy is closed, its coin should be back")
        copy.unloadwallet()
        node1.invalidateblock(block_hash)
        self.generate(node1, 2, sync_fun=self.no_op)
        node1.loadwallet('copy')
        assert_equal(copy.getbalance(), 10)

        self.log.info("Mine the payment again while the copy is closed, the coin should be spent again")
        copy.unloadwallet()
        self.connect_nodes(0, 1)
        self.sync_blocks()
        self.generate(node0, 1)
        node1.loadwallet('copy')
        assert_equal(copy.getbalance(), original.getbalance())


if __name__ == '__main__':
    MWEBReorgTest().main()
