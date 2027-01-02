#!/usr/bin/env python3
# Copyright (c) 2014-2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test logic for skipping signature validation on old blocks.

Test logic for skipping signature validation on blocks which we've assumed
valid (https://github.com/bitcoin/bitcoin/pull/9484)

We build a chain that includes an invalid signature for one of the
transactions:

    0:        genesis block
    1:        block 1 with coinbase transaction output.
    2-101:    bury that block with 100 blocks so the coinbase transaction
              output can be spent
    102:      a block containing a transaction spending the coinbase
              transaction output. The transaction has an invalid signature.
    103-8502: bury the bad block with just over two weeks' worth of headers
              (8400 headers)

Start four nodes:

    - node0 has no -assumevalid parameter. It will reject block 102 and only
      sync as far as block 101.
    - node1 has -assumevalid set to the hash of block 102. With headers through
      block 8502, it will accept block 102 without checking its signature.
    - node2 has -assumevalid set to the hash of block 102. Try to sync to
      block 102 with headers only through block 200. It will reject block 102
      since it isn't buried by at least two weeks' work.
    - node3 has the same checkpoint and headers as node1, with LIP005
      enforcing at 150. It must check scripts from genesis and reject 102.
"""

from test_framework.blocktools import (
    COINBASE_MATURITY,
    create_block,
    create_coinbase,
)
from test_framework.key import ECKey
from test_framework.messages import (
    CBlockHeader,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    msg_block,
    msg_headers,
)
from test_framework.p2p import P2PInterface
from test_framework.script import (CScript, OP_TRUE)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class BaseNode(P2PInterface):
    def send_header_for_blocks(self, new_blocks):
        headers_message = msg_headers()
        headers_message.headers = [CBlockHeader(b) for b in new_blocks]
        self.send_message(headers_message)


class AssumeValidTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.rpc_timeout = 120

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        # Start node0. We don't start the other nodes yet since
        # we need to pre-mine a block with an invalid transaction
        # signature so we can pass in the block hash as assumevalid.
        self.start_node(0)

    def send_blocks_until_disconnected(self, p2p_conn):
        """Send through the invalid block and wait for the node to reject it."""
        for block in self.blocks[:COINBASE_MATURITY + 2]:
            if not p2p_conn.is_connected:
                break
            try:
                p2p_conn.send_message(msg_block(block))
            except IOError:
                assert not p2p_conn.is_connected
                break
        p2p_conn.wait_for_disconnect()

    def run_test(self):
        p2p0 = self.nodes[0].add_p2p_connection(BaseNode())

        # Build the blockchain
        self.tip = int(self.nodes[0].getbestblockhash(), 16)
        self.block_time = self.nodes[0].getblock(self.nodes[0].getbestblockhash())['time'] + 1

        self.blocks = []

        # Get a pubkey for the coinbase TXO
        coinbase_key = ECKey()
        coinbase_key.generate()
        coinbase_pubkey = coinbase_key.get_pubkey().get_bytes()

        # Create the first block with a coinbase output to our key
        height = 1
        block = create_block(self.tip, create_coinbase(height, coinbase_pubkey), self.block_time, version=0x20000000)
        self.blocks.append(block)
        self.block_time += 1
        block.solve()
        # Save the coinbase for later
        self.block1 = block
        self.tip = block.sha256
        height += 1

        # Bury the block 100 deep so the coinbase output is spendable
        for _ in range(100):
            block = create_block(self.tip, create_coinbase(height), self.block_time, version=0x20000000)
            block.solve()
            self.blocks.append(block)
            self.tip = block.sha256
            self.block_time += 1
            height += 1

        # Create a transaction spending the coinbase output with an invalid (null) signature
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(self.block1.vtx[0].sha256, 0), scriptSig=b""))
        tx.vout.append(CTxOut(49 * 100000000, CScript([OP_TRUE])))
        tx.calc_sha256()

        block102 = create_block(self.tip, create_coinbase(height), self.block_time, txlist=[tx], version=0x20000000)
        self.block_time += 1
        block102.solve()
        self.blocks.append(block102)
        self.tip = block102.sha256
        self.block_time += 1
        height += 1

        # Bury the assumed valid block 8400 deep
        for _ in range(8400):
            block = create_block(self.tip, create_coinbase(height), self.block_time)
            block.nVersion = 0x20000004
            block.solve()
            self.blocks.append(block)
            self.tip = block.sha256
            self.block_time += 1
            height += 1

        self.nodes[0].disconnect_p2ps()
        checkpoint = "-assumevalid=" + hex(block102.sha256)
        self.start_node(1, extra_args=[checkpoint])
        self.start_node(2, extra_args=[checkpoint])
        self.start_node(3, extra_args=[checkpoint, "-lip005height=150"])

        p2p0, p2p1, p2p2, p2p3 = [node.add_p2p_connection(BaseNode()) for node in self.nodes]
        for peer in (p2p0, p2p1, p2p3):
            for start in range(0, len(self.blocks), 2000):
                peer.send_header_for_blocks(self.blocks[start:start + 2000])

        # Send blocks to node0. Block 102 will be rejected.
        self.send_blocks_until_disconnected(p2p0)
        self.wait_until(lambda: self.nodes[0].getblockcount() >= COINBASE_MATURITY + 1)
        assert_equal(self.nodes[0].getblockcount(), COINBASE_MATURITY + 1)

        # The best header buries block 102 deeply enough to skip its script checks.
        self.wait_until(lambda: self.nodes[1].getblockchaininfo()['headers'] == len(self.blocks))
        for block in self.blocks[:COINBASE_MATURITY + 2]:
            p2p1.send_message(msg_block(block))
        p2p1.sync_with_ping(120)
        assert_equal(self.nodes[1].getblockcount(), COINBASE_MATURITY + 2)

        # With the same buried checkpoint, delayed LIP005 must still check
        # the historical spend even though enforcement has not yet started.
        delayed = self.nodes[3]
        self.wait_until(lambda: delayed.getblockchaininfo()['headers'] == len(self.blocks))
        self.send_blocks_until_disconnected(p2p3)
        self.wait_until(lambda: delayed.getblockcount() >= COINBASE_MATURITY + 1)
        assert_equal(delayed.getbestblockhash(), self.nodes[0].getbestblockhash())
        assert_equal(delayed.getlip005info()["height"], COINBASE_MATURITY + 1)
        assert not delayed.getlip005info()["nextactive"]

        # Give node2 only 200 headers, then immediately send the blocks it needs.
        p2p2.send_header_for_blocks(self.blocks[:200])
        self.send_blocks_until_disconnected(p2p2)
        self.wait_until(lambda: self.nodes[2].getblockcount() >= COINBASE_MATURITY + 1)
        assert_equal(self.nodes[2].getblockcount(), COINBASE_MATURITY + 1)


if __name__ == '__main__':
    AssumeValidTest().main()
