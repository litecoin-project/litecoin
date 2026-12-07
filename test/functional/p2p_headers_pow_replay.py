#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a headers message does not repeat proof-of-work checks.

Checking a header's proof of work takes a scrypt hash, which is far more
expensive than anything else done with a header. A peer must not be able to
have that work repeated at will by resending headers the node has already
checked:

- headers that are in the block index were checked before they were added;
- headers of a chain with too little work are checked and then dropped, so the
  node has to remember that it checked them.

A header that was not checked before must still be checked, also when it
arrives together with headers that were.
"""
from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    CBlockHeader,
    FromHex,
    msg_headers,
    uint256_from_compact,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class HeadersPoWReplayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        height = node.getblockcount()
        tip = node.getbestblockhash()
        known_headers = [
            FromHex(CBlockHeader(), node.getblockheader(node.getblockhash(h), False))
            for h in range(1, height + 1)
        ]
        peer = node.add_p2p_connection(P2PInterface())

        self.log.info("Headers in the block index are not checked again")
        for _ in range(2):
            with node.assert_debug_log(expected_msgs=[f"Checking proof of work of 0 of {height} headers"]):
                peer.send_and_ping(msg_headers(known_headers))
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("A header of a low-work chain is checked once, then dropped")
        # A second block on top of the genesis block: far less work than the
        # active chain, so the node checks the header and does not store it.
        stale_block = create_block(int(node.getblockhash(0), 16), create_coinbase(1), known_headers[0].nTime + 1)
        stale_block.solve()
        stale_header = CBlockHeader(stale_block)
        with node.assert_debug_log(expected_msgs=["Checking proof of work of 1 of 1 headers", "Ignoring low-work chain"]):
            peer.send_and_ping(msg_headers([stale_header]))
        assert_raises_rpc_error(-5, "Block not found", node.getblockheader, stale_block.hash)

        self.log.info("Resending the dropped header does not repeat the check")
        for _ in range(2):
            with node.assert_debug_log(expected_msgs=["Checking proof of work of 0 of 1 headers", "Ignoring low-work chain"]):
                peer.send_and_ping(msg_headers([stale_header]))
        assert_raises_rpc_error(-5, "Block not found", node.getblockheader, stale_block.hash)
        assert peer.is_connected

        self.log.info("An unchecked header is still checked when it follows known ones")
        bad_block = create_block(int(tip, 16), create_coinbase(height + 1), known_headers[-1].nTime + 1)
        bad_block.rehash()
        while bad_block.scrypt256 <= uint256_from_compact(bad_block.nBits):
            bad_block.nNonce += 1
            bad_block.rehash()
        with node.assert_debug_log(expected_msgs=["Checking proof of work of 1 of 2 headers", "header with invalid proof of work"]):
            peer.send_message(msg_headers([known_headers[-1], CBlockHeader(bad_block)]))
            peer.wait_for_disconnect()
        assert_raises_rpc_error(-5, "Block not found", node.getblockheader, bad_block.hash)


if __name__ == '__main__':
    HeadersPoWReplayTest().main()
