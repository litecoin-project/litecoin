#!/usr/bin/env python3
# Copyright (c) 2019-2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test basic signet functionality"""

from decimal import Decimal

from test_framework.messages import CBlock, CBlockHeader, CInv, MSG_BLOCK, from_hex, hash256, msg_block, msg_headers, msg_inv, ser_string
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy, rpc_url

SIGNET_CHALLENGE = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"
SIGNET_GENESIS = "5557c281d5f0f394bd38c9c4c6bd641d2920ffae34a3c7713da43eb2ce80a4aa"


class IdleSignetPeer(P2PInterface):
    def __init__(self, height):
        super().__init__()
        self.height = height

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        # Match the test nodes' custom OP_TRUE challenge.
        self.magic_bytes = hash256(ser_string(bytes.fromhex("51")))[:4]
        self.on_connection_send_msg.nStartingHeight = self.height


class SignetBasicTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 7
        self.setup_clean_chain = True
        shared_args1 = ["-signetchallenge=51"]  # OP_TRUE
        shared_args2 = []  # default challenge
        # we use the exact same challenge except we do it as a 2-of-2, which means it should fail
        shared_args3 = ["-signetchallenge=522103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"]

        self.extra_args = [
            shared_args1, shared_args1,
            shared_args2, shared_args2,
            shared_args3, shared_args3,
            shared_args1,  # Independent peer to exercise initial header sync.
        ]

    def setup_network(self):
        self.setup_nodes()

        # Setup the three signets, which are incompatible with each other
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 3)
        self.connect_nodes(4, 5)

    def check_initial_sync(self, node, peer_height):
        # A Litecoin Core peer can ignore the first request while its tip is stale. Only
        # announce the newly mined tip, then serve the missing blocks on request.
        source = self.nodes[0]
        assert_equal(source.getblockcount(), peer_height + 1)
        start = node.getblockcount()
        start_hash = int(node.getbestblockhash(), 16)
        tip = source.getbestblockhash()
        self.log.info("Resume Signet sync at height %d from a peer starting at %d", start, peer_height)
        peer = node.add_p2p_connection(IdleSignetPeer(peer_height))
        peer.wait_for_getheaders()
        announcement = msg_inv([CInv(MSG_BLOCK, int(tip, 16))])
        peer.send_and_ping(announcement)
        with p2p_lock:
            assert_equal(peer.message_count["getheaders"], 2)
            assert_equal(peer.last_message["getheaders"].locator.vHave[0], start_hash)

        # A duplicate announcement must not cause another immediate request.
        peer.send_and_ping(announcement)
        with p2p_lock:
            assert_equal(peer.message_count["getheaders"], 2)
        hashes = [source.getblockhash(i) for i in range(start + 1, peer_height + 2)]
        blocks = [from_hex(CBlock(), source.getblock(h, 0)) for h in hashes]
        peer.send_message(msg_headers([CBlockHeader(block) for block in blocks]))
        peer.wait_for_getdata([int(h, 16) for h in hashes])
        for block in blocks:
            peer.send_message(msg_block(block))
        self.wait_until(lambda: node.getbestblockhash() == tip)
        node.disconnect_p2ps()

    def run_test(self):
        self.log.info("Check the existing Signet genesis, challenge and disabled MWEB deployment")
        for node, challenge in [(self.nodes[2], SIGNET_CHALLENGE), (self.nodes[0], "51")]:
            assert_equal(node.getblockhash(0), SIGNET_GENESIS)
            assert_equal(node.getblockheader(SIGNET_GENESIS)["bits"], "207fffff")
            assert "mweb" not in node.getdeploymentinfo()["deployments"]
            assert_equal(node.getblockchaininfo()["signet_challenge"], challenge)
            assert_equal(node.getmininginfo()["signet_challenge"], challenge)

        self.log.info("basic tests using OP_TRUE challenge")

        self.log.info('getmininginfo')
        mining_info = self.nodes[0].getmininginfo()
        assert_equal(mining_info['blocks'], 0)
        assert_equal(mining_info['chain'], 'signet')
        assert 'currentblocktx' not in mining_info
        assert 'currentblockweight' not in mining_info
        assert_equal(mining_info['networkhashps'], Decimal('0'))
        assert_equal(mining_info['pooledtx'], 0)

        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.sync_blocks([self.nodes[0], self.nodes[1]])

        self.log.info("mined signet block check")
        assert_equal(self.nodes[0].getblockcount(), 1)
        assert_equal(self.nodes[1].getblockcount(), 1)

        self.log.info("Every incomplete Signet template request suggests the same working rules")
        node = self.nodes[0]
        rules_error = '{"rules": ["signet", "mweb", "segwit"]}'
        for rules in ([], ["mweb", "segwit"], ["signet"], ["signet", "mweb"], ["signet", "segwit"]):
            assert_raises_rpc_error(-8, rules_error, node.getblocktemplate, {"rules": rules})
        template = node.getblocktemplate({"rules": ["signet", "mweb", "segwit"]})
        assert_equal(template["signet_challenge"], "51")
        assert "!signet" in template["rules"]

        self.log.info("Reject incomplete Signet rules before waiting on the current longpollid")
        # Bound the wait on a separate connection in case the node starts long polling.
        rpc = get_rpc_proxy(rpc_url(node.datadir, node.index, self.chain, node.rpchost), node.index,
                            timeout=max(1, 5 * node.timeout_factor), coveragedir=node.coverage_dir)
        for rules in (["mweb", "segwit"], ["signet", "segwit"]):
            assert_raises_rpc_error(-8, rules_error, rpc.getblocktemplate,
                                    {"rules": rules, "longpollid": template["longpollid"]})

        block_hash = self.nodes[0].getblockhash(1)
        block = self.nodes[0].getblock(block_hash, 0)

        self.log.info("mined signet block check (incompatible solution)")

        assert_equal(self.nodes[2].submitblock(block), 'bad-signet-blksig')
        assert_equal(self.nodes[4].submitblock(block), 'bad-signet-blksig')

        self.check_initial_sync(self.nodes[6], peer_height=0)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        self.check_initial_sync(self.nodes[6], peer_height=1)

        self.log.info("test that signet logs the network magic on node start")
        with self.nodes[2].assert_debug_log(["Signet derived magic (message start): 0a03cf40"]):
            self.restart_node(2)


if __name__ == '__main__':
    SignetBasicTest().main()
