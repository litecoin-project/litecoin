#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a mutated copy of a block is attributed to the peer who sent it.

A node that has stored, but not yet connected, a block delivered by an honest
peer still records that peer as the block's source. A copy of the block whose
uncommitted bytes were altered (here: the transaction list emptied, so the
merkle root no longer matches) must be rejected in the message handler and
blamed on the peer who relayed the altered copy, not on the recorded source of
the original.
"""
import copy

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CBlockHeader,
    msg_block,
    msg_headers,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class MutatedBlocksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]

        best_block = node.getblock(node.getbestblockhash())
        tip = int(node.getbestblockhash(), 16)
        block_time = best_block["time"] + 1

        block1 = create_block(tip, create_coinbase(1), block_time, version=0x20000000)
        block1.solve()
        block2 = create_block(block1.sha256, create_coinbase(2), block_time + 1, version=0x20000000)
        block2.solve()

        self.log.info("An honest peer announces two blocks and delivers only the second")
        honest_peer = node.add_p2p_connection(P2PInterface())
        honest_peer.send_and_ping(msg_headers([CBlockHeader(block1), CBlockHeader(block2)]))
        honest_peer.send_and_ping(msg_block(block2))

        # block2 is stored but cannot connect while block1's data is missing,
        # so the node still records honest_peer as block2's source.
        assert_equal(node.getblockcount(), 0)

        self.log.info("A second peer relays a copy of the stored block with its transactions removed")
        attacker = node.add_p2p_connection(P2PInterface())
        mutated_block2 = copy.deepcopy(block2)
        mutated_block2.vtx = []
        attacker.send_message(msg_block(mutated_block2))

        self.log.info("The relaying peer is disconnected and the honest peer is kept")
        attacker.wait_for_disconnect()
        honest_peer.sync_with_ping()

        self.log.info("The stored block still connects once its parent arrives")
        honest_peer.send_and_ping(msg_block(block1))
        self.wait_until(lambda: node.getbestblockhash() == block2.hash)
        assert_equal(node.getblockcount(), 2)


if __name__ == '__main__':
    MutatedBlocksTest().main()
