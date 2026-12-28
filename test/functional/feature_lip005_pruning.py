# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare LIP005 pruning and delayed activation against full validation from genesis."""

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import MWEBBlock, from_hex
from test_framework.script import CScript, OP_DROP, OP_NOP8, OP_RETURN, OP_TRUE
from test_framework.test_framework import LitecoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error


PROPOSAL = CScript([OP_RETURN, b"LIP5\x01\x01\x07\x05Prune" + b"\x11" * 32 + b"\x22" * 32 + b"\x01\x00\x01"])


class LIP005PruningTest(LitecoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        if self.options.delayed_activation:
            self.extra_args = [["-lip005height=150", "-assumevalid=0"], ["-lip005height=150"]]
        else:
            self.extra_args = [["-lip005height=1", "-prune=1", "-fastprune=1"], ["-lip005height=1"]]

    def add_options(self, parser):
        parser.add_argument("--delayed-activation", action="store_true",
                            help="Compare interrupted delayed activation with clean validation and reindex")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # Keep both nodes independent of relay timing and peer pruning limits.
        self.setup_nodes()

    def mine_ordinary(self, count, address):
        pruned, archive = self.nodes
        hashes = self.generatetoaddress(pruned, count, address, sync_fun=self.no_op)
        for block_hash in hashes:
            assert_equal(archive.submitblock(pruned.getblock(block_hash, 0)), None)
        assert_equal(archive.getbestblockhash(), hashes[-1])

    def mine_message(self, script):
        node = self.nodes[0]
        template = node.getblocktemplate({
            "rules": ["mweb", "segwit", "lip005"],
            "lip005": {"tip": node.getbestblockhash(), "scripts": [script.hex()], "payouts": []},
        })
        coinbase = create_coinbase(height=template["height"], extra_output_script=script)
        coinbase.vout[0].nValue = template["coinbasevalue"]
        coinbase.rehash()
        block = create_block(tmpl=template, coinbase=coinbase, txlist=[tx["data"] for tx in template["transactions"]])
        if "mweb" in template:
            block.mweb_block = from_hex(MWEBBlock(), template["mweb"])
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash)
        if not self.options.delayed_activation:
            assert_equal(self.nodes[1].submitblock(block.serialize().hex()), None)
            assert_equal(self.nodes[1].getbestblockhash(), block.hash)

    def register(self):
        node = self.nodes[0]
        self.mine_message(PROPOSAL)
        self.registration = node.getlip005info()["slots"][7]
        vote = node.getlip005registration(self.registration, node.getbestblockhash())["vote"]
        return bytes.fromhex(vote["ackscript"])

    def views(self, node, approvals):
        tip = node.getbestblockhash()
        info = node.getlip005info()
        assert_equal(info["bestblock"], tip)
        assert_equal(info["slots"][7], self.registration)
        state = node.getlip005registration(self.registration, tip)
        assert_equal(state["vote"]["approvals"], approvals)
        header = node.getblockheader(tip)["mweb_header"]
        assert_equal(header["height"], info["height"])
        assert header["num_txos"] > 0
        coins = node.gettxoutsetinfo()
        assert_equal(coins["bestblock"], tip)
        return info, state, header, coins["hash_serialized_2"]

    def check_delayed_activation(self):
        """Replay the same archive in one pass, with restarts, and after reindex."""
        clean, resumed = self.nodes
        address = clean.getnewaddress(address_type="bech32")

        def mine_to(height):
            self.generatetoaddress(clean, height - clean.getblockcount(), address, sync_fun=self.no_op)

        self.log.info("Build an archive with a wallet spend and a treasury lookalike before LIP005 enforcement")
        mine_to(129)
        spend = clean.sendtoaddress(clean.getnewaddress(address_type="bech32"), 1)
        mine_to(130)
        assert_equal(clean.gettransaction(spend)["confirmations"], 1)
        template = clean.getblocktemplate({"rules": ["segwit", "mweb"]})
        coinbase = create_coinbase(height=131, extra_output_script=PROPOSAL)
        lookalike = CScript([OP_NOP8, b"\x36" * 32, OP_DROP, OP_TRUE])
        coinbase.vout[0].scriptPubKey = lookalike
        coinbase.rehash()
        block = create_block(tmpl=template, coinbase=coinbase)
        add_witness_commitment(block)
        block.solve()
        assert_equal(clean.submitblock(block.serialize().hex()), None)
        assert_equal(clean.getbestblockhash(), block.hash)
        assert_equal(clean.getlip005info()["slots"][7], None)
        mine_to(149)
        ack = self.register()
        self.mine_message(ack)
        mine_to(431)
        clean.sendtoaddress(clean.getnewaddress(address_type="mweb"), 1)
        mine_to(543)
        expected = self.views(clean, 1)

        # Supply a real checkpoint and the complete header chain. The companion
        # feature_assumevalid test exercises script checks at full burial depth.
        args = resumed.extra_args + ["-assumevalid=" + clean.getbestblockhash()]

        def start(*extra):
            with resumed.assert_debug_log(["Overriding -assumevalid with 0", "Validating signatures for all blocks"]):
                self.start_node(1, extra_args=args + list(extra))

        def replay_to(height):
            for h in range(resumed.getblockcount() + 1, height + 1):
                assert_equal(resumed.submitblock(clean.getblock(clean.getblockhash(h), 0)), None)
            assert_equal(resumed.getbestblockhash(), clean.getblockhash(height))
            assert_equal(resumed.getlip005info()["bestblock"], resumed.getbestblockhash())

        self.stop_node(1)
        start()
        for height in range(1, clean.getblockcount() + 1):
            resumed.submitheader(clean.getblockheader(clean.getblockhash(height), False))
        replay_to(131)
        assert_equal(resumed.getlip005info()["slots"][7], None)
        assert not resumed.getlip005info()["nextactive"]
        self.stop_node(1)
        start()
        replay_to(149)
        assert resumed.getlip005info()["nextactive"]
        assert_equal(resumed.getlip005info()["slots"][7], None)

        self.log.info("Refuse changed or disabled deployment settings even before the first enforcing block")
        self.stop_node(1)
        for changed in (["-lip005height=151"], []):
            resumed.assert_start_raises_init_error(
                extra_args=changed,
                expected_msg="Unable to replay blocks.*-reindex-chainstate.*earlier rules rejected blocks.*-reindex to rebuild the block index",
                match=ErrorMatch.PARTIAL_REGEX,
            )
        start()
        replay_to(151)
        state = resumed.getlip005registration(self.registration, resumed.getbestblockhash())
        assert_equal(state["vote"]["approvals"], 1)
        replay_to(425)
        self.stop_node(1)
        start()
        replay_to(543)
        assert_equal(self.views(resumed, 1), expected)

        self.log.info("Check the delayed deployment and preactivation output after rebuilding from genesis")
        self.stop_node(1)
        start("-reindex-chainstate")
        self.wait_until(lambda: resumed.getbestblockhash() == clean.getbestblockhash())
        assert_equal(self.views(resumed, 1), expected)
        assert_equal(resumed.gettxout(block.vtx[0].hash, 0)["scriptPubKey"]["hex"], lookalike.hex())

    def run_test(self):
        if self.options.delayed_activation:
            self.check_delayed_activation()
            return

        pruned, archive = self.nodes
        self.log.info("Register before the prune boundary and include an MWEB peg-in at activation")
        ack = self.register()
        address = pruned.getnewaddress(address_type="bech32")
        self.mine_ordinary(430, address)
        assert_equal(pruned.getblockcount(), 431)
        pruned.sendtoaddress(pruned.getnewaddress(address_type="mweb"), 1)
        self.mine_ordinary(468, address)
        self.mine_message(ack)
        original = pruned.getbestblockhash()
        assert_equal(pruned.getblockcount(), 900)
        expected = self.views(archive, 1)
        assert_equal(self.views(pruned, 1), expected)

        # Make the current target durable before pruning.
        self.restart_node(0)
        blocks = pruned.chain_path / "blocks"
        files = [blocks / name for name in ("blk00000.dat", "rev00000.dat")]
        assert all(path.exists() for path in files)
        last_pruned = pruned.pruneblockchain(580)
        assert 288 <= last_pruned <= 580
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last_pruned + 1)
        assert all(not path.exists() for path in files)
        assert_raises_rpc_error(-20, "history unavailable", pruned.getlip005events,
                                self.registration, pruned.getblockhash(0))
        after = pruned.getblockhash(898)
        assert_equal(pruned.getlip005events(self.registration, after), archive.getlip005events(self.registration, after))
        self.restart_node(0)
        assert_equal(self.views(pruned, 1), expected)

        # At 287 retained blocks the newest 288 peg undo entries must still
        # include the last physically pruned block. Its peg undo remains available.
        for retained in (288, 287):
            height = last_pruned + retained
            self.log.info("Roll back and restart with %d retained blocks", retained)
            pruned.invalidateblock(pruned.getblockhash(height + 1))
            assert_equal(pruned.getblockcount(), height)
            assert_equal(pruned.getbestblockhash(), archive.getblockhash(height))
            rolled_back = self.views(pruned, 0)
            self.restart_node(0)
            assert_equal(self.views(pruned, 0), rolled_back)

        self.log.info("Restore the original branch and check the pruned recovery instructions")
        pruned.reconsiderblock(original)
        assert_equal(self.views(pruned, 1), expected)
        self.stop_node(0)
        pruned.assert_start_raises_init_error(
            extra_args=["-lip005height=2", "-prune=1", "-fastprune=1"],
            expected_msg="Restart with -reindex to rebuild the database and redownload missing blocks",
            match=ErrorMatch.PARTIAL_REGEX,
        )
        self.start_node(0)
        assert_equal(self.views(pruned, 1), expected)

        self.log.info("Compare restored UTXOs, MWEB and peg state to an unpruned rebuild from genesis")
        self.restart_node(1, extra_args=archive.extra_args + ["-reindex-chainstate"])
        self.wait_until(lambda: archive.getbestblockhash() == original)
        assert_equal(self.views(archive, 1), self.views(pruned, 1), expected)


if __name__ == "__main__":
    LIP005PruningTest().main()
