#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A duplicate delivery does not clear the source of a stored, unvalidated block.

An MWEB body is not committed by the block hash, and some of its mutations
(a swapped input commitment, say) pass the stateless accept-time checks and
are only rejected when the block connects to the MWEB UTXO set. A block that
arrives before its parent is stored without being connected, so such a body
can sit on disk, unvalidated, while the node waits for the parent.

The node stores the first body it accepts for a hash and ignores every later
copy, so the peer recorded in mapBlockSource is the one whose body is on disk.
That record has to survive the later copies: here the attacker repeats its own
mutated block and an honest peer delivers the valid one, both while the stored
body is still waiting for its parent. When the parent arrives and the stored
body fails to connect, the attacker must still be the peer that is blamed, and
the node must then fetch the valid body from the honest peer.
"""
import copy

from test_framework.ltc_util import setup_mweb_chain
from test_framework.messages import CBlock, CBlockHeader, FromHex, msg_block, msg_headers
from test_framework.p2p import P2PDataStore, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class MWEBP2PMutatedBlockDuplicateTest(BitcoinTestFramework):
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

        self.log.info("Sync the victim to the tip the parent will build on, then isolate it")
        self.sync_blocks()
        original_tip = source_node.getbestblockhash()
        self.disconnect_nodes(0, 1)
        assert_equal(victim.getbestblockhash(), original_tip)

        self.log.info("Mine a parent, then a child carrying two single-input MWEB spends")
        parent_hash = source_node.generatetoaddress(1, miner.getnewaddress())[0]
        spender0.sendtoaddress(spender0.getnewaddress(address_type="mweb"), 2)
        spender1.sendtoaddress(spender1.getnewaddress(address_type="mweb"), 2)
        child_hash = source_node.generatetoaddress(1, miner.getnewaddress())[0]
        parent = FromHex(CBlock(), source_node.getblock(parent_hash, 0))
        valid_child = FromHex(CBlock(), source_node.getblock(child_hash, 0))
        parent.rehash()
        valid_child.rehash()
        assert_equal(parent.hashPrevBlock, int(original_tip, 16))
        assert_equal(valid_child.hashPrevBlock, parent.sha256)

        self.log.info("Swap the child's MWEB input commitments (passes accept, fails connect)")
        mutated_child = self.swap_input_commitments(valid_child)

        self.log.info("An honest peer announces both blocks; the victim requests them from it")
        # The honest peer's block store is still empty, so the requests stay in flight.
        honest_peer = victim.add_p2p_connection(P2PDataStore())
        attacker = victim.add_p2p_connection(P2PInterface())
        honest_peer.send_and_ping(msg_headers([CBlockHeader(parent), CBlockHeader(valid_child)]))
        honest_peer.wait_until(lambda: valid_child.sha256 in honest_peer.getdata_requests)

        self.log.info("The attacker's mutated child is stored first, but cannot connect without the parent")
        attacker.send_and_ping(msg_block(mutated_child))
        assert_equal(victim.getbestblockhash(), original_tip)

        self.log.info("Later copies of the child are ignored: the attacker's own repeat and the honest body")
        attacker.send_and_ping(msg_block(copy.deepcopy(mutated_child)))
        honest_peer.send_and_ping(msg_block(copy.deepcopy(valid_child)))
        assert_equal(victim.getbestblockhash(), original_tip)

        self.log.info("The parent arrives and the stored child fails to connect")
        # From here on the honest peer serves the valid child when it is requested again.
        honest_peer.block_store[valid_child.sha256] = valid_child
        with victim.assert_debug_log(expected_msgs=['mweb-connect-failed']):
            honest_peer.send_and_ping(msg_block(parent))

        self.log.info("The peer that supplied the failing body is still the one blamed")
        attacker.wait_for_disconnect()

        self.log.info("The honest peer is kept, and the victim fetches the valid child from it")
        self.wait_until(lambda: victim.getbestblockhash() == child_hash)
        honest_peer.sync_with_ping()
        assert honest_peer.is_connected


if __name__ == '__main__':
    MWEBP2PMutatedBlockDuplicateTest().main()
