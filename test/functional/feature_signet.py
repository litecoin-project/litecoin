#!/usr/bin/env python3
# Copyright (c) 2019-2021 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test basic signet functionality for Litecoin's scrypt-based signet."""

from decimal import Decimal
from pathlib import Path

from test_framework.messages import CBlock, CBlockHeader, CInv, MSG_BLOCK, from_hex, msg_block, msg_headers, msg_inv
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy, rpc_url

CUSTOM_CHALLENGE = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"
CUSTOM_CHALLENGE_2_OF_2 = "522103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae"
GENESIS = "41b5ad040995f9deab05f0a61c0e992164f6e689a8ea32a4b7450bd313210a43"
LEGACY_GENESIS = "5557c281d5f0f394bd38c9c4c6bd641d2920ffae34a3c7713da43eb2ce80a4aa"
DEFAULT_MAGIC = "54d26fbd"
CUSTOM_MAGIC = "0a03cf40"
CUSTOM_2_OF_2_MAGIC = "7f2df3ca"


class IdleSignetPeer(P2PInterface):
    def __init__(self, height):
        super().__init__()
        self.height = height

    def peer_connect_send_version(self, services):
        super().peer_connect_send_version(services)
        self.on_connection_send_msg.nStartingHeight = self.height


class SignetBasicTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--signet-default-listener", action="store_true",
                            help="Check default IPv4 listeners in an isolated network with ports 39335 and 39336 free")

    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 10
        self.setup_clean_chain = True
        self.rpc_timeout = 240
        self.extra_args = [
            [],
            [],
            [f"-signetchallenge={CUSTOM_CHALLENGE}"],
            [f"-signetchallenge={CUSTOM_CHALLENGE}"],
            [f"-signetchallenge={CUSTOM_CHALLENGE_2_OF_2}"],
            [f"-signetchallenge={CUSTOM_CHALLENGE_2_OF_2}"],
            ["-signetlegacy"],
            ["-signetlegacy", "-signetchallenge=51"],
            [],  # Starts at genesis, then resumes from block 1.
            [],  # Joins the idle network at genesis when the peer already has block 1.
        ]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(1, 0)
        self.connect_nodes(3, 2)
        self.connect_nodes(5, 4)

    def assert_signet_magic(self, node, expected_magic):
        with self.nodes[node].assert_debug_log([f"Signet derived magic (message start): {expected_magic}"]):
            self.restart_node(node)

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

    def check_default_listener(self):
        self.log.info("Check that the loopback onion target leaves the default IPv4 P2P port available")
        # All nodes share the default onion port. Release it before testing a single node.
        self.stop_nodes()
        node = self.nodes[0]
        config = Path(node.bitcoinconf)
        lines = config.read_text(encoding="utf8").splitlines(keepends=True)
        # Drop the framework's loopback bind and per-test P2P port, retaining the private RPC port.
        isolated = config.with_name("default-listener.conf")
        isolated.write_text("".join(line for line in lines if not line.startswith(("bind=", "port="))), encoding="utf8")
        with node.assert_debug_log(["Bound to 127.0.0.1:39336", "Bound to 0.0.0.0:39335"]):
            self.start_node(0, [f"-conf={isolated}", "-listen=1", "-networkactive=0"])
        assert not node.getnetworkinfo()["networkactive"]

    def run_test(self):
        self.log.info("basic tests using OP_TRUE challenge")

        for node in self.nodes[:6]:
            assert_equal(node.getblockhash(0), GENESIS)
            assert_equal(node.getblockheader(GENESIS)["bits"], "1f00ffff")
        mweb = self.nodes[0].getdeploymentinfo()["deployments"]["mweb"]
        assert_equal(mweb["bip8"]["start_height"], 0)
        assert not mweb["active"]

        self.log.info("getblockchaininfo")
        assert_equal(self.nodes[0].getblockchaininfo()["signet_challenge"], "51")
        assert_equal(self.nodes[2].getblockchaininfo()["signet_challenge"], CUSTOM_CHALLENGE)
        assert_equal(self.nodes[4].getblockchaininfo()["signet_challenge"], CUSTOM_CHALLENGE_2_OF_2)

        self.log.info("getmininginfo")
        mining_info = self.nodes[0].getmininginfo()
        assert_equal(mining_info["blocks"], 0)
        assert_equal(mining_info["chain"], "signet")
        assert_equal(mining_info["signet_challenge"], "51")
        assert "currentblocktx" not in mining_info
        assert "currentblockweight" not in mining_info
        assert_equal(mining_info["networkhashps"], Decimal("0"))
        assert_equal(mining_info["pooledtx"], 0)
        assert_equal(self.nodes[2].getmininginfo()["signet_challenge"], CUSTOM_CHALLENGE)
        assert_equal(self.nodes[4].getmininginfo()["signet_challenge"], CUSTOM_CHALLENGE_2_OF_2)

        self.log.info("mine a block on the OP_TRUE signet and sync the matching peer")
        self.generate(self.nodes[0], 1, maxtries=10000000, sync_fun=self.no_op)
        self.sync_blocks([self.nodes[0], self.nodes[1]])
        assert_equal(self.nodes[1].getblockcount(), 1)

        self.log.info("Every incomplete Signet template request suggests the same working rules")
        node = self.nodes[0]
        rules_error = '{"rules": ["signet", "mweb", "segwit"]}'
        for rules in ([], ["mweb", "segwit"], ["signet"], ["signet", "mweb"], ["signet", "segwit"]):
            assert_raises_rpc_error(-8, rules_error, node.getblocktemplate, {"rules": rules})
        template = node.getblocktemplate({"rules": ["signet", "mweb", "segwit"]})
        assert_equal(template["signet_challenge"], "51")

        self.log.info("Reject incomplete Signet rules before waiting on the current longpollid")
        # Bound the wait on a separate connection in case the node starts long polling.
        rpc = get_rpc_proxy(rpc_url(node.datadir, node.index, self.chain, node.rpchost), node.index,
                            timeout=max(1, 5 * node.timeout_factor), coveragedir=node.coverage_dir)
        for rules in (["mweb", "segwit"], ["signet", "segwit"]):
            assert_raises_rpc_error(-8, rules_error, rpc.getblocktemplate,
                                    {"rules": rules, "longpollid": template["longpollid"]})

        tip = self.nodes[0].getbestblockhash()
        block = self.nodes[0].getblock(tip, 0)
        self.check_initial_sync(self.nodes[8], peer_height=0)

        self.log.info("blocks from one signet challenge are rejected by other signets")
        assert_equal(self.nodes[2].submitblock(block), "bad-signet-blksig")
        assert_equal(self.nodes[2].getblockcount(), 0)
        assert_equal(self.nodes[4].submitblock(block), "bad-signet-blksig")
        assert_equal(self.nodes[4].getblockcount(), 0)

        self.log.info("test that signet logs the derived network magic on node start")
        self.assert_signet_magic(0, DEFAULT_MAGIC)
        self.assert_signet_magic(2, CUSTOM_MAGIC)
        self.assert_signet_magic(4, CUSTOM_2_OF_2_MAGIC)
        assert_equal(self.nodes[0].getbestblockhash(), tip)

        self.log.info("Reopen original Signet directories with default and explicit challenges")
        for node in self.nodes[6:8]:
            assert_equal(node.getblockhash(0), LEGACY_GENESIS)
            assert_equal(node.getblockheader(LEGACY_GENESIS)["bits"], "207fffff")
        assert_equal(self.nodes[6].getblockchaininfo()["signet_challenge"], CUSTOM_CHALLENGE)
        assert "mweb" not in self.nodes[6].getdeploymentinfo()["deployments"]
        self.assert_signet_magic(6, CUSTOM_MAGIC)
        legacy = self.nodes[7]
        assert_equal(legacy.getmininginfo()["signet_challenge"], "51")
        self.generate(legacy, 2, sync_fun=self.no_op)
        legacy_tip = legacy.getbestblockhash()

        self.log.info("A shared challenge does not make the two genesis blocks interchangeable")
        self.stop_node(7)
        with legacy.assert_debug_log(["Signet genesis mismatch"]):
            legacy.assert_start_raises_init_error(
                ["-reindex"], "Signet genesis mismatch", match=ErrorMatch.PARTIAL_REGEX)
        legacy.assert_start_raises_init_error(
            ["-signetlegacy"], "Signet network mismatch", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(7)
        assert_equal(legacy.getbestblockhash(), legacy_tip)

        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(
            ["-signetlegacy", "-signetchallenge=51"], "Signet genesis mismatch", match=ErrorMatch.PARTIAL_REGEX)
        for value in ["", "5", "zz"]:
            self.nodes[0].assert_start_raises_init_error(
                [f"-signetchallenge={value}"], "Invalid -signetchallenge", match=ErrorMatch.PARTIAL_REGEX)
        self.nodes[0].assert_start_raises_init_error(
            ["-signetchallenge=51", "-signetchallenge=51"], "cannot be multiple values", match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0)
        assert_equal(self.nodes[0].getbestblockhash(), tip)

        self.log.info("Resume after an idle block 1 with a returning node and a new node")
        self.generate(self.nodes[0], 1, maxtries=10000000, sync_fun=self.no_op)
        self.check_initial_sync(self.nodes[8], peer_height=1)
        self.check_initial_sync(self.nodes[9], peer_height=1)

        if self.options.signet_default_listener:
            self.check_default_listener()


if __name__ == "__main__":
    SignetBasicTest().main()
