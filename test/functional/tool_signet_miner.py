#!/usr/bin/env python3
# Copyright (c) 2022 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test signet miner tool"""

import argparse
import json
import re
import runpy
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from test_framework.blocktools import MAX_FUTURE_BLOCK_TIME
from test_framework.key import ECKey
from test_framework.script_util import key_to_p2wpkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises
from test_framework.wallet_util import bytes_to_wif


CHALLENGE_PRIVATE_KEY = (42).to_bytes(32, 'big')


class SignetMinerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.setup_clean_chain = True
        self.num_nodes = 1

        # generate and specify signet challenge (simple p2wpkh script)
        privkey = ECKey()
        privkey.set(CHALLENGE_PRIVATE_KEY, True)
        pubkey = privkey.get_pubkey().get_bytes()
        challenge = key_to_p2wpkh_script(pubkey)
        # Keep the node clock behind the miner so a future timestamp can be
        # tested without waiting for the miner's real-time scheduling delay.
        self.node_time = int(time.time()) - MAX_FUTURE_BLOCK_TIME - 1
        self.extra_args = [[f'-signetchallenge={challenge.hex()}', f'-mocktime={self.node_time}']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_cli()
        self.skip_if_no_wallet()
        self.skip_if_no_bitcoin_util()

    def check_command_paths(self, miner):
        self.log.info("Preserve Windows paths and quoted arguments in miner commands")
        parse = miner["parse_command"]
        cli = r'C:\Program Files\Litecoin\daemon\litecoin-cli.exe'
        assert_equal(parse(fr'"{cli}" -datadir="D:\Test Signet" -rpcwallet="Miner #1"'),
                     [cli, r'-datadir=D:\Test Signet', '-rpcwallet=Miner #1'])
        assert_equal(parse(r'C:\Litecoin\litecoin-cli.exe  -datadir=\\server\share\signet'),
                     [r'C:\Litecoin\litecoin-cli.exe', r'-datadir=\\server\share\signet'])
        assert_equal(parse('./litecoin-util grind'), ['./litecoin-util', 'grind'])
        for invalid in ('   ', '"" grind', '"unfinished path'):
            assert_raises(argparse.ArgumentTypeError, parse, invalid)

        # Inspect the first calibration invocation without running all 600 trials.
        class GrindStarted(Exception):
            pass

        util = r'C:\Program Files\Litecoin\daemon\litecoin-util.exe'
        argv = ['miner', 'calibrate', f"--grind-cmd='{util}' grind"]
        main = miner["main"]
        runner = Mock()
        runner.run.side_effect = GrindStarted
        with patch.object(sys, 'argv', argv), patch.dict(main.__globals__, subprocess=runner, logging=Mock()):
            assert_raises(GrindStarted, main)
        command = runner.run.call_args[0][0]
        assert_equal(command[:-1], [util, 'grind'])
        assert_equal(len(bytes.fromhex(command[-1])), 80)

    def check_standby(self, miner):
        self.log.info("Poll through the genesis standby delay without resetting the deadline")
        start = self.node_time + 0.5
        clock = Mock()
        clock.time.return_value = start

        def advance(seconds):
            assert seconds > 0
            clock.time.return_value += seconds
            assert clock.time.return_value <= start + 45

        clock.sleep.side_effect = advance
        genesis = self.nodes[0].getblockhash(0)
        bits = self.nodes[0].getblockheader(genesis)["bits"]

        class TemplateRequested(Exception):
            pass

        def cli(method, *params):
            if method == "getblockchaininfo":
                return json.dumps({"bestblockhash": genesis})
            if method == "getblockheader":
                return json.dumps({"hash": genesis, "height": 0, "bits": bits, "time": start})
            assert_equal(method, "getblocktemplate")
            assert_equal(clock.time.return_value, start + 45)
            raise TemplateRequested

        args = SimpleNamespace(bcli=cli, nbits=bits, min_nbits=False, max_blocks=None,
                               ongoing=True, poisson=False, set_block_time=None, standby_delay=45,
                               multiminer="11-55/100", backup_delay=300)
        generate = miner["do_generate"]
        with patch.dict(generate.__globals__, time=clock, logging=Mock()):
            assert_raises(TemplateRequested, generate, args)
        assert clock.sleep.call_count > 1

    def run_test(self):
        node = self.nodes[0]
        # import private key needed for signing block
        node.importprivkey(bytes_to_wif(CHALLENGE_PRIVATE_KEY))

        # generate block with signet miner tool
        base_dir = self.config["environment"]["SRCDIR"]
        signet_miner_path = Path(base_dir) / "contrib" / "signet" / "miner"
        helper = runpy.run_path(str(signet_miner_path))
        self.check_command_paths(helper)
        self.check_standby(helper)

        # The source checkout includes the guide, but a distribution may omit it.
        guide = signet_miner_path.with_name("README.md")
        if guide.is_file():
            instructions = guide.read_text(encoding="utf8")
            assert "blake3" in instructions
            assignments = re.findall(r"--multiminer=([0-9/-]+)", instructions)
            assert assignments
            for assignment in assignments:
                assert helper["RE_MULTIMINER"].fullmatch(assignment), assignment

        self.log.info("Mine one block with an explicit timestamp and no difficulty option")
        miner = [
            sys.executable,
            signet_miner_path,
            f'--cli="{node.cli.binary}" -datadir="{node.cli.datadir}"',
            'generate',
            f'--address={node.getnewaddress()}',
            f'--grind-cmd="{self.options.litecoinutil}" grind',
        ]
        subprocess.run(miner + [f'--set-block-time={self.node_time}'], check=True, stderr=subprocess.STDOUT)
        assert_equal(node.getblockcount(), 1)
        assert_equal(node.getblockheader(node.getbestblockhash())['time'], self.node_time)

        self.log.info("Check that a rejected block exits with an error and is never reported as mined")
        future_time = self.node_time + MAX_FUTURE_BLOCK_TIME + 1
        result = subprocess.run(miner + ['--min-nbits', f'--set-block-time={future_time}'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert_equal(result.returncode, 1)
        assert "time-too-new" in result.stdout, result.stdout
        assert "Mined " not in result.stdout, result.stdout
        assert_equal(node.getblockcount(), 1)


if __name__ == "__main__":
    SignetMinerTest().main()
