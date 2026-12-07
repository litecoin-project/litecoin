#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a low-work headers sync continues across peers after a disconnect.

When the peer a node is syncing headers from disconnects, the node parks the
state of that sync and offers it to the next peer it syncs from, so the sync
does not start over. This test checks that

- a sync parked in either of its two phases (pre-sync and redownload) is
  resumed by the next outbound peer and runs to completion;
- an inbound peer can neither take over a parked sync nor replace it with its
  own, so that it cannot throw away the progress another peer made.
"""

from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CBlockHeader,
    msg_headers,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MAX_HEADERS_RESULTS = 2000
TOTAL_HEADERS = 6005
# Every regtest block adds 2 to the chain work, so this is reached by the
# header at height 3999: a pre-sync turns into a redownload after two full
# headers messages.
REACHABLE_CHAINWORK = 8000


def build_header_chain(genesis_hash_int, start_time, count):
    blocks = []
    prev_hash = genesis_hash_int
    time = start_time
    for height in range(1, count + 1):
        coinbase = create_coinbase(height)
        # Headers are only accepted with a version-bits version.
        block = create_block(prev_hash, coinbase, time, version=0x20000000)
        block.solve()
        blocks.append(block)
        prev_hash = block.sha256
        time += 1
    return blocks


class SharedHeaderChainPeer(P2PInterface):
    """A mock peer that serves headers from a shared in-memory header chain."""

    def __init__(self, blocks, max_batches=None):
        super().__init__()
        self.blocks = blocks
        self.hash_to_index = {block.sha256: index for index, block in enumerate(blocks)}
        self.max_batches = max_batches
        self.batches_sent = 0
        # The height each getheaders asked to continue from (0 is the genesis block).
        self.requested_from = []

    def on_getheaders(self, message):
        match_height = 0
        for locator_hash in message.locator.vHave:
            if locator_hash in self.hash_to_index:
                match_height = self.hash_to_index[locator_hash] + 1
                break
        self.requested_from.append(match_height)

        batch = self.blocks[match_height:match_height + MAX_HEADERS_RESULTS]
        if not batch:
            return
        if self.max_batches is not None and self.batches_sent >= self.max_batches:
            return

        self.send_message(msg_headers(headers=batch))
        self.batches_sent += 1


class HeadersPresyncReuseP2PTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        huge_min_chainwork = "0x" + "f" * 64
        self.extra_args = [
            # A pre-sync on this node never reaches the redownload phase.
            [f"-minimumchainwork={huge_min_chainwork}", "-debug=net"],
            [f"-minimumchainwork={REACHABLE_CHAINWORK:#x}", "-debug=net"],
        ]

    def setup_network(self):
        # The nodes only talk to the mock peers of this test.
        self.setup_nodes()

    def presync_height(self, node, peer_index=0):
        peers = node.getpeerinfo()
        if len(peers) <= peer_index:
            return -1
        return peers[peer_index].get("presynced_headers", -1)

    def disconnect_all(self, node):
        node.disconnect_p2ps()
        self.wait_until(lambda: len(node.getpeerinfo()) == 0)

    def start_sync_and_disconnect(self, node, p2p_idx, batches, expected_requests):
        """Sync from an outbound peer that stops answering after `batches` headers messages, then drop it."""
        peer = node.add_outbound_p2p_connection(
            SharedHeaderChainPeer(self.headers_chain, max_batches=batches), p2p_idx=p2p_idx)
        # The request that follows the last batch shows that batch was processed.
        peer.wait_until(lambda: peer.requested_from == expected_requests)
        with node.assert_debug_log(expected_msgs=["Presync: parking resume state"]):
            self.disconnect_all(node)

    def test_presync_resume(self, node):
        self.log.info("An outbound peer pre-syncs 4000 headers and disconnects")
        self.start_sync_and_disconnect(node, p2p_idx=0, batches=2, expected_requests=[0, 2000, 4000])

        self.log.info("An inbound peer is not asked to continue the parked sync")
        intruder = node.add_p2p_connection(SharedHeaderChainPeer(self.headers_chain, max_batches=0))
        intruder.wait_until(lambda: len(intruder.requested_from) > 0)
        assert_equal(intruder.requested_from, [0])

        self.log.info("And it cannot take the parked sync over by continuing it unasked")
        # A single header on top of the parked sync would end it for good: a
        # headers message that is not full means the chain has no more work.
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["Presync: resuming", "Initial headers sync aborted"]):
            intruder.send_and_ping(msg_headers([CBlockHeader(self.headers_chain[4000])]))
        assert_equal(self.presync_height(node), -1)

        self.log.info("Nor can it replace the parked sync with a shorter one of its own")
        intruder.send_and_ping(msg_headers(self.headers_chain[:MAX_HEADERS_RESULTS]))
        assert_equal(self.presync_height(node), 2000)
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["Presync: parking resume state"]):
            self.disconnect_all(node)

        self.log.info("The next outbound peer is asked to continue from height 4000 and resumes the sync")
        peer = node.add_outbound_p2p_connection(
            SharedHeaderChainPeer(self.headers_chain, max_batches=1), p2p_idx=1)
        peer.wait_until(lambda: peer.requested_from == [4000, 6000])
        assert_equal(self.presync_height(node), 6000)
        self.disconnect_all(node)

    def test_redownload_resume(self, node):
        self.log.info("An outbound peer finishes the pre-sync, starts the redownload and disconnects")
        # Two messages reach the required work. The third is the start of the
        # redownload: its 2000 headers are buffered, not yet accepted.
        self.start_sync_and_disconnect(node, p2p_idx=0, batches=3, expected_requests=[0, 2000, 0, 2000])
        assert_equal(node.getblockchaininfo()["headers"], 0)

        self.log.info("The next outbound peer is asked to continue the redownload and completes the sync")
        # The peer that answers the request to continue must not be penalized for it.
        with node.assert_debug_log(expected_msgs=["Presync: resuming"], unexpected_msgs=["Misbehaving"]):
            peer = node.add_outbound_p2p_connection(SharedHeaderChainPeer(self.headers_chain), p2p_idx=1)
            self.wait_until(lambda: node.getblockchaininfo()["headers"] == TOTAL_HEADERS)
            peer.sync_with_ping()
        assert_equal(peer.requested_from[0], 2000)
        assert_equal(node.getblockheader(self.headers_chain[-1].hash)["height"], TOTAL_HEADERS)
        self.disconnect_all(node)

    def run_test(self):
        node = self.nodes[0]
        genesis_hash = int(node.getblockhash(0), 16)
        genesis_header = node.getblockheader(node.getblockhash(0))
        self.log.info("Building %d regtest headers in memory", TOTAL_HEADERS)
        self.headers_chain = build_header_chain(genesis_hash, genesis_header["time"] + 1, TOTAL_HEADERS)

        self.test_presync_resume(self.nodes[0])
        self.test_redownload_resume(self.nodes[1])


if __name__ == "__main__":
    HeadersPresyncReuseP2PTest().main()
