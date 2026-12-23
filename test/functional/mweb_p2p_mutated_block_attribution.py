#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A connect-time MWEB mutation is blamed on the peer that supplied the body.

A copy of a stored block with MWEB data attached to one of its transactions
has the block's hash, txids and witness commitment. Such data is not allowed in
a block, so the copy is refused as soon as it arrives, and only its sender is
blamed: not the honest peer whose body of the block is stored.

An MWEB body is not committed by the block hash, and some of its mutations
(a swapped input commitment, say) pass the stateless accept-time checks and
are only rejected when the block connects to the MWEB UTXO set
("mweb-connect-failed-..."). Those failures still flow through mapBlockSource,
so this test pins down that the peer blamed is the one whose body actually
connected and failed - not an honest peer that merely announced, or even sent,
the same block hash.

The node stores the first body it accepts for a hash and ignores every later
copy (BLOCK_HAVE_DATA short-circuits AcceptBlock), so the stored body and the
recorded source are always the same peer. Here the attacker's connect-failing
body is the one stored and connected, so the attacker is disconnected, while an
honest peer that announced the same block by headers and supplied its child
body is not.
"""
import copy

from test_framework.ltc_util import setup_mweb_chain
from test_framework.messages import CBlock, CBlockHeader, FromHex, MWEBKernel, MWEBTransaction, msg_block, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class MWEBP2PMutatedBlockAttributionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [
            ['-whitelist=noban@127.0.0.1'],
            [],  # The victim does not whitelist its peers, so misbehavior disconnects.
        ]
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def build_mweb_chain_with_two_coins(self, source_node):
        """Set up an MWEB chain on source_node and give two wallets one MWEB coin each."""
        miner = source_node.get_wallet_rpc(self.default_wallet_name)
        setup_mweb_chain(source_node)
        source_node.createwallet(wallet_name="funder")
        source_node.createwallet(wallet_name="spender0")
        source_node.createwallet(wallet_name="spender1")
        funder = source_node.get_wallet_rpc("funder")
        spender0 = source_node.get_wallet_rpc("spender0")
        spender1 = source_node.get_wallet_rpc("spender1")

        miner.sendtoaddress(funder.getnewaddress(address_type="mweb"), 12)
        source_node.generatetoaddress(1, miner.getnewaddress())

        # Fund each spender in its own block so each ends up with a single coin
        spender0_addr = spender0.getnewaddress(address_type="mweb")
        funder.sendtoaddress(spender0_addr, 5)
        source_node.generatetoaddress(1, miner.getnewaddress())
        spender1_addr = spender1.getnewaddress(address_type="mweb")
        funder.sendtoaddress(spender1_addr, 5)
        source_node.generatetoaddress(1, miner.getnewaddress())

        assert_equal(len(spender0.listunspent(addresses=[spender0_addr])), 1)
        assert_equal(len(spender1.listunspent(addresses=[spender1_addr])), 1)
        return miner, spender0, spender1

    def with_attached_mweb_data(self, block):
        """Return a copy of the block with the same hash whose coinbase carries MWEB transaction data."""
        kernel = MWEBKernel()
        kernel.excess = int.from_bytes(b"\x08" + b"\x11" * 32, "little")
        kernel.signature = int.from_bytes(b"\x22" * 64, "little")
        kernel.rehash()
        mweb_tx = MWEBTransaction()
        mweb_tx.body.kernels = [kernel]
        mweb_tx.rehash()
        attached = copy.deepcopy(block)
        attached.vtx[0].mweb_tx = mweb_tx
        attached.vtx[0].rehash()
        attached.rehash()
        original_coinbase = copy.deepcopy(block.vtx[0])
        original_coinbase.rehash()
        assert_equal(attached.sha256, block.sha256)
        assert_equal(attached.vtx[0].sha256, original_coinbase.sha256)
        return attached

    def swap_input_commitments(self, valid_block):
        """Return a copy of the block with the same hash whose MWEB input commitments are swapped."""
        mutated_block = copy.deepcopy(valid_block)
        mutated_inputs = mutated_block.mweb_block.body.inputs
        assert_equal(len(mutated_inputs), 2)
        assert mutated_inputs[0].commitment != mutated_inputs[1].commitment
        mutated_inputs[0].commitment, mutated_inputs[1].commitment = (
            mutated_inputs[1].commitment,
            mutated_inputs[0].commitment,
        )
        for mweb_input in mutated_inputs:
            mweb_input.rehash()
        mutated_block.rehash()
        assert_equal(mutated_block.sha256, valid_block.sha256)
        return mutated_block

    def run_test(self):
        source_node, victim = self.nodes

        self.log.info("Build an MWEB chain with two spendable MWEB coins")
        miner, spender0, spender1 = self.build_mweb_chain_with_two_coins(source_node)

        self.log.info("Create two single-input MWEB spends for the parent block")
        spender0.sendtoaddress(spender0.getnewaddress(address_type="mweb"), 2)
        spender1.sendtoaddress(spender1.getnewaddress(address_type="mweb"), 2)

        self.log.info("Sync the victim to the tip the parent will build on, then isolate it")
        self.sync_blocks()
        original_tip = source_node.getbestblockhash()
        self.disconnect_nodes(0, 1)
        assert_equal(victim.getbestblockhash(), original_tip)

        self.log.info("Mine the parent (with the MWEB spends) and a child the victim does not have")
        parent_hash = source_node.generatetoaddress(1, miner.getnewaddress())[0]
        child_hash = source_node.generatetoaddress(1, miner.getnewaddress())[0]
        valid_parent = FromHex(CBlock(), source_node.getblock(parent_hash, 0))
        child = FromHex(CBlock(), source_node.getblock(child_hash, 0))
        valid_parent.rehash()
        child.rehash()
        assert_equal(valid_parent.hashPrevBlock, int(original_tip, 16))
        assert_equal(child.hashPrevBlock, valid_parent.sha256)

        self.log.info("Swap the parent's MWEB input commitments (passes accept, fails connect)")
        mutated_parent = self.swap_input_commitments(valid_parent)

        honest_peer = victim.add_p2p_connection(P2PInterface())
        attacker = victim.add_p2p_connection(P2PInterface())
        honest_peer.send_and_ping(msg_headers([CBlockHeader(valid_parent), CBlockHeader(child)]))
        attacker.send_and_ping(msg_headers([CBlockHeader(valid_parent), CBlockHeader(child)]))

        self.log.info("The child is stored but cannot connect while the parent is missing")
        honest_peer.send_and_ping(msg_block(copy.deepcopy(child)))
        assert_equal(victim.getbestblockhash(), original_tip)

        self.log.info("A copy of the stored child with MWEB data attached to its coinbase is blamed on its sender only")
        copier = victim.add_p2p_connection(P2PInterface())
        copier_id = max(peer['id'] for peer in victim.getpeerinfo())
        with victim.assert_debug_log(expected_msgs=["Received mutated block from peer=%d" % copier_id]):
            copier.send_message(msg_block(self.with_attached_mweb_data(child)))
            copier.wait_for_disconnect()
        honest_peer.sync_with_ping()
        assert honest_peer.is_connected
        assert_equal(victim.getbestblockhash(), original_tip)

        self.log.info("The attacker's connect-failing parent body is stored first")
        with victim.assert_debug_log(expected_msgs=['mweb-connect-failed']):
            attacker.send_message(msg_block(mutated_parent))
            # The message handler is single-threaded and processes in order, so
            # an honest ping/pong round-trips only after the attacker's block
            # has been processed and the connect failure recorded.
            honest_peer.sync_with_ping()

        self.log.info("The peer that supplied the failing body is disconnected")
        attacker.wait_for_disconnect()

        self.log.info("The honest co-announcer, recorded for no body it did not send, stays connected")
        # The honest peer announced the parent by headers and supplied the child
        # body, but never sent the parent body that connected and failed, so it
        # is not blamed. The victim is left behind, not advanced onto bad data.
        honest_peer.sync_with_ping()
        assert honest_peer.is_connected
        assert_equal(victim.getbestblockhash(), original_tip)


if __name__ == '__main__':
    MWEBP2PMutatedBlockAttributionTest().main()
