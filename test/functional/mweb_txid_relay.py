#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check MWEB-only transaction relay with and without NODE_MWEB_TXID."""

from test_framework.ltc_util import mweb_aggregate_txs
from test_framework.messages import (
    CInv,
    CTransaction,
    MSG_MWEB_TX,
    MSG_TX,
    MSG_WTX,
    NODE_MWEB_TXID,
    msg_getdata,
    msg_inv,
    msg_mempool,
    msg_tx,
    tx_from_hex,
)
from test_framework.p2p import P2PInterface, P2P_SERVICES, p2p_lock
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal


class RelayPeer(P2PInterface):
    def __init__(self, *, full_id, wtxid):
        super().__init__(wtxidrelay=wtxid)
        self.full_id = full_id
        self.inv_type = MSG_WTX if wtxid else MSG_TX
        self.request_type = MSG_WTX if wtxid else MSG_MWEB_TX
        self.announcements = []

    def on_inv(self, message):
        self.announcements.extend((i.type, i.hash) for i in message.inv if i.type in (MSG_TX, MSG_WTX))

    def check_inv(self, txid):
        self.wait_until(lambda: len(self.announcements) > 0)
        with p2p_lock:
            assert_equal(self.announcements, [(self.inv_type, txid)])
            self.announcements.clear()

    def request(self, txid, expected_hex=None):
        with p2p_lock:
            self.last_message.pop('tx', None)
            self.last_message.pop('notfound', None)
        self.send_and_ping(msg_getdata([CInv(self.request_type, txid)]))
        with p2p_lock:
            if expected_hex is None:
                assert 'tx' not in self.last_message
                assert_equal([i.hash for i in self.last_message['notfound'].vec], [txid])
            else:
                assert_equal(self.last_message['tx'].tx.serialize_with_mweb().hex(), expected_hex)


class MWEBTxidRelayTest(LitecoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-whitelist=noban,mempool@127.0.0.1']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def connect_peer(self, *, full_id, wtxid):
        services = P2P_SERVICES if full_id else P2P_SERVICES & ~NODE_MWEB_TXID
        peer = self.nodes[0].add_p2p_connection(RelayPeer(full_id=full_id, wtxid=wtxid), services=services)
        assert peer.nServices & NODE_MWEB_TXID
        return peer

    # Legacy and upgraded peers must fetch the same aggregate using their negotiated IDs.
    def run_test(self):
        node = self.nodes[0]
        self.setup_mweb_chain(node, pegin_amount=3)
        assert 'MWEB_TXID' in node.getnetworkinfo()['localservicesnames']
        peers = [self.connect_peer(full_id=full_id, wtxid=wtxid)
                 for full_id in (False, True) for wtxid in (False, True)]

        self.log.info('A hybrid peg-in retains its txid and relay wtxid for all peers')
        pegin = node.send(outputs={node.getnewaddress(address_type='mweb'): 5},
                          options={'change_address': node.getnewaddress()})['txid']
        decoded = node.getrawtransaction(pegin, True)
        pegin_tx = tx_from_hex(decoded['hex'])
        assert pegin_tx.vin and pegin_tx.mweb_tx
        for peer in peers:
            txid = int(decoded['hash'] if peer.wtxidrelay else pegin, 16)
            peer.check_inv(txid)
            peer.request(txid, decoded['hex'])
            peer.request(pegin_tx.mweb_tx.body.mweb_kernels[0].hash.val)
        self.generate(node, 1)

        self.log.info('Aggregate two independent MWEB transactions')
        coins = [c['mweb_out'] for c in node.listunspent() if 'mweb_out' in c]
        assert_equal(len(coins), 2)
        parts = []
        for coin in coins:
            result = node.send(outputs={node.getnewaddress(address_type='mweb'): 1}, options={
                'inputs': [{'mweb_out': coin}], 'add_inputs': False, 'add_to_wallet': False,
            })
            parts.append(tx_from_hex(result['hex']).mweb_tx)
        tx = CTransaction()
        tx.mweb_tx = mweb_aggregate_txs(parts)
        first, second = (kernel.hash.val for kernel in tx.mweb_tx.body.mweb_kernels)

        self.log.info('Accept a legacy announcement and retain the full ID locally')
        source = self.connect_peer(full_id=False, wtxid=True)
        source.send_message(msg_inv([CInv(MSG_WTX, first)]))
        source.wait_for_getdata([first])
        source.send_and_ping(msg_tx(tx))
        # The node sorts the aggregate's inputs and outputs by output ID on finalization.
        txid, = node.getrawmempool()
        raw = node.getrawtransaction(txid)
        full = tx_from_hex(raw).mweb_tx.hash.val
        assert_equal(len({full, first, second}), 3)
        assert_equal(txid, f'{full:064x}')
        assert_equal(node.getmempoolentry(txid)['wtxid'], txid)

        self.log.info('A first kernel ID alone does not authorize fetching an unannounced transaction')
        late = self.connect_peer(full_id=False, wtxid=False)
        late.request(first)
        late.send_message(msg_mempool())
        late.check_inv(first)
        late.request(first, raw)

        self.log.info('Check unsolicited and mempool inventory, getdata and duplicate suppression')
        for peer in peers:
            expected, other = (full, first) if peer.full_id else (first, full)
            peer.check_inv(expected)
            peer.request(expected, raw)
            peer.request(other)
            peer.request(second)
            peer.send_message(msg_mempool())
            peer.check_inv(expected)
            with node.assert_debug_log([f'{expected:064x}  have']):
                peer.send_and_ping(msg_inv([CInv(peer.inv_type, expected)]))
            with p2p_lock:
                assert 'getdata' not in peer.last_message
        source.sync_send_with_ping()
        with p2p_lock:
            assert_equal(source.announcements, [])

        self.log.info('Neither ID serves a transaction after it leaves the mempool')
        self.generate(node, 1)
        assert_equal(node.getrawmempool(), [])
        for peer in peers:
            peer.request(full if peer.full_id else first)

        self.log.info('A single-kernel peg-out uses the same negotiation as the aggregate')
        coin = next(c for c in node.listunspent() if 'mweb_out' in c and c['amount'] >= 1)
        pegout = node.sendall(recipients=[node.getnewaddress()], options={
            'inputs': [{'mweb_out': coin['mweb_out']}],
        })['txid']
        raw = node.getrawtransaction(pegout)
        tx = tx_from_hex(raw)
        assert not tx.vin and not tx.vout
        kernel, = tx.mweb_tx.body.mweb_kernels
        assert kernel.pegouts
        assert_equal(int(pegout, 16), tx.mweb_tx.hash.val)
        for peer in peers:
            expected = int(pegout, 16) if peer.full_id else kernel.hash.val
            peer.check_inv(expected)
            peer.request(expected, raw)


if __name__ == '__main__':
    MWEBTxidRelayTest().main()
