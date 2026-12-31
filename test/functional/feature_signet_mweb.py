#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check the first Signet MWEB block in full and pruned directories.

Pass --signet-history=/path/to/blk00000.dat for disk replay through height
6047 on the matching custom Signet. Add --litecoin-core-daemon=/path/to/litecoind
to have that Litecoin Core build create both activated databases before
this build opens them. Only block records are read from the original directory.
"""

import argparse
import runpy
import shutil
from pathlib import Path

from test_framework.messages import CBlock, from_hex
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error


# Mined offline with Litecoin Core on the 012e Signet. The first HogEx has
# neither a previous HogEx to spend nor any peg-ins.
PARENT = "293360c3a31e9958bba57f545fc002920b273c62e02c9a2f9fcedc355aa5b329"
ACTIVATION = "7a3ca5ba143161f9d64d10728ed47c1192bb48641c25eed310b697d3c29f3ee2"


class SignetMWEBTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--signet-history", type=Path, help="Signet block file ending at height 6047")
        parser.add_argument("--litecoin-core-daemon", type=Path, help="Litecoin Core daemon to create activated databases (requires --signet-history)")
        parser.add_argument("--core-plus-daemon", dest="litecoin_core_daemon", type=Path, help=argparse.SUPPRESS)

    def set_test_params(self):
        self.chain = "signet"
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.rpc_timeout = 240
        if self.options.litecoin_core_daemon and not self.options.signet_history:
            raise ValueError("--litecoin-core-daemon requires --signet-history")
        self.extra_args = [
            ["-signetchallenge=012e"],
            ["-signetchallenge=012e", "-prune=1", "-fastprune"],
        ]

    def setup_network(self):
        # Neither node should be able to fetch missing blocks from the other.
        self.add_nodes(self.num_nodes, self.extra_args)
        self.raw = (Path(__file__).parent / "data" / "signet_mweb_6048.hex").read_text(encoding="ascii").strip()
        self.miner = runpy.run_path(str(Path(self.config["environment"]["SRCDIR"]) / "contrib" / "signet" / "miner"))
        if self.options.litecoin_core_daemon:
            for i, node in enumerate(self.nodes):
                self.create_migration_directory(i, node)
        self.start_nodes()

    def create_migration_directory(self, i, node):
        self.log.info("Create an activated %s directory with Litecoin Core", "pruned" if i else "full")
        blocks = Path(node.datadir) / self.chain / "blocks"
        blocks.mkdir(parents=True)
        # Older builds lack -fastprune. Split at a record boundary so they can
        # physically prune the first file without changing any block bytes.
        with self.options.signet_history.open("rb") as history:
            with (blocks / "blk00000.dat").open("xb") as first:
                for _ in range(5000):
                    header = history.read(8)
                    assert_equal(len(header), 8)
                    size = int.from_bytes(header[4:], "little")
                    record = history.read(size)
                    assert_equal(len(record), size)
                    first.write(header + record)
            with (blocks / "blk00001.dat").open("xb") as last:
                shutil.copyfileobj(history, last)

        # Use this test node's temporary datadir and RPC port, without the
        # newer daemon's logging flags. Only the supplied daemon reindexes.
        current_args = node.args
        node.args = [str(self.options.litecoin_core_daemon.resolve(strict=True)), f"-datadir={node.datadir}"]
        args = ["-signetchallenge=012e", "-disablewallet", "-reindex"]
        if i:
            args.append("-prune=1")
        self.start_node(i, args)
        assert_equal(node.getbestblockhash(), PARENT)
        assert_equal(node.submitblock(self.raw), None)
        assert_equal(node.getbestblockhash(), ACTIVATION)
        if i:
            assert_equal(node.pruneblockchain(5000), 4999)
        self.stop_node(i)
        node.args = current_args

    def check_miner(self, template, node=None):
        psbt = self.miner["generate_psbt"](template, CScript([OP_TRUE]))
        block, _ = self.miner["do_decode_psbt"](psbt)
        assert block.vtx[-1].hogex
        assert block.mweb_block is not None
        assert_equal(block.mweb_block.serialize().hex(), template["mweb"])
        if node is not None:
            block.hashMerkleRoot = block.calc_merkle_root()
            assert_equal(node.getblocktemplate({"mode": "proposal", "data": block.serialize().hex()}), None)

    def check_activation(self, node):
        assert_equal(node.getblockcount(), 6048)
        assert_equal(node.getbestblockhash(), ACTIVATION)
        block = node.getblock(ACTIVATION, 2)
        assert_equal(block["previousblockhash"], PARENT)
        assert_equal(block["mweb"]["height"], 6048)
        assert_equal(block["tx"][-1]["vin"], [])
        assert node.verifychain(4, 0)
        template = node.getblocktemplate({"rules": ["signet", "segwit", "mweb"]})
        assert_equal(template["height"], 6049)
        assert_equal(template["previousblockhash"], ACTIVATION)
        self.check_miner(template, node)

    def run_test(self):
        self.log.info("Round-trip the activation block through the Signet miner even without a history file")
        fixture = from_hex(CBlock(), self.raw)
        self.check_miner({
            "height": 6048, "previousblockhash": PARENT, "signet_challenge": "012e",
            "version": fixture.nVersion, "curtime": fixture.nTime, "mintime": fixture.nTime,
            "bits": f"{fixture.nBits:08x}", "coinbasevalue": fixture.vtx[0].vout[0].nValue,
            "transactions": [{"data": tx.serialize_with_mweb().hex()} for tx in fixture.vtx[1:]],
            "mweb": fixture.mweb_block.serialize().hex(),
        })
        if self.options.litecoin_core_daemon:
            self.log.info("Verify both Litecoin Core directories without reindexing or fetching blocks")
            for node in self.nodes:
                self.check_activation(node)
            self.check_pruning(4999)
            return

        for node in self.nodes:
            # CheckBlock runs before the parent lookup. An empty HogEx used
            # to fail here with bad-txns-vin-empty even with valid proof of work.
            assert_equal(node.submitblock(self.raw), "prev-blk-not-found")

        if self.options.signet_history is None:
            self.log.info("Pass --signet-history to also replay the full and pruned chain")
            return

        history = self.options.signet_history.resolve(strict=True)
        assert history.is_file()
        full, pruned = self.nodes
        for i, node in enumerate(self.nodes):
            self.restart_node(i, self.extra_args[i] + [f"-loadblock={history}"])
            assert_equal(node.getblockcount(), 6047)
            assert_equal(node.getbestblockhash(), PARENT)

        self.log.info("Physically prune old block files before Signet activation")
        first_file = Path(pruned.datadir) / self.chain / "blocks" / "blk00000.dat"
        assert first_file.is_file()
        last_pruned = pruned.pruneblockchain(5000)
        assert 0 < last_pruned <= 5000
        assert not first_file.exists()

        for i, node in enumerate(self.nodes):
            self.log.info("Build and accept the first MWEB block, then reopen node %d", i)
            template = node.getblocktemplate({"rules": ["signet", "segwit", "mweb"]})
            assert_equal(template["height"], 6048)
            self.check_miner(template, node)
            assert_equal(node.submitblock(self.raw), None)
            self.check_activation(node)
            self.restart_node(i)
            self.check_activation(node)

        self.check_pruning(last_pruned)
        self.log.info("Reindex the complete history through MWEB activation")
        self.restart_node(0, self.extra_args[0] + ["-reindex"])
        self.check_activation(full)

    def check_pruning(self, last_pruned):
        full, pruned = self.nodes
        assert not full.getblockchaininfo()["pruned"]
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)
        assert not (Path(pruned.datadir) / self.chain / "blocks" / "blk00000.dat").exists()
        self.log.info("Diagnose a missing or wrong Signet challenge after the genesis file is pruned")
        self.stop_node(1)
        for challenge in ([], ["-signetchallenge=52"]):
            pruned.assert_start_raises_init_error(
                ["-prune=1", *challenge],
                "Signet network mismatch. Use the original -signetchallenge",
                match=ErrorMatch.PARTIAL_REGEX,
            )
        self.start_node(1)
        assert_equal(pruned.getbestblockhash(), ACTIVATION)
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)
        old_hash = pruned.getblockhash(last_pruned)
        assert_raises_rpc_error(-1, "Block not available (pruned data)", pruned.getblock, old_hash)
        assert_equal(pruned.getblock(pruned.getblockhash(last_pruned + 1))["height"], last_pruned + 1)
        assert_equal(full.getblock(old_hash)["height"], last_pruned)


if __name__ == "__main__":
    SignetMWEBTest().main()
