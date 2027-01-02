#!/usr/bin/env python3
"""Offline tests for funded regtest comparison. No daemons or wallets required."""

from copy import deepcopy
from decimal import Decimal
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import lip007_compare as tool


REG = "12" * 32
TIP = "34" * 32


class CompareTests(unittest.TestCase):
    def setUp(self):
        tip = {"bestblock": TIP, "height": 9000}
        self.data = {
            "getblockchaininfo": {"chain": "regtest", "blocks": 9000, "headers": 9000, "bestblockhash": TIP,
                                   "initialblockdownload": False, "chainwork": "ab" * 32, "warnings": "local only"},
            "getblockhash": tool.GENESIS,
            "getdeploymentinfo": {"hash": TIP, "height": 9000, "deployments": {}},
            "getlip005info": dict(tip, network="regtest", activationheight=1, nextactive=True,
                                  slots=[None] * 7 + [REG] + [None] * 248),
            "getlip005registration": dict(tip, slot=7, state="active", activation="56" * 32, vaultbalance=12345679,
                                          outpoint={"txid": "78" * 32, "vout": 0}),
            "getlip007info": {"scope": {"networkgenesis": tool.WIRE_GENESIS, "registration": REG},
                              "tips": {"litecoin": TIP, "sidechain": "9a" * 32},
                              "heights": {"litecoin": 9000, "sidechain": 3},
                              "reference": {"hash": TIP, "height": 9000}, "litecoinlag": 0,
                              "state": "active", "eligible": True, "syncing": False},
            "gettxout": {"bestblock": TIP, "value": Decimal("0.12345679")},
            "gettxoutsetinfo": dict(tip, hash_serialized_2="bc" * 32),
        }

    def rpc(self, method, *args):
        if method == "getlip005registration":
            self.assertEqual(args, (REG, TIP))
        if method == "getlip007info":
            self.assertEqual(json.loads(args[0]), {"networkgenesis": tool.WIRE_GENESIS, "registration": REG})
        if method == "gettxout":
            self.assertEqual(args, ("78" * 32, "0", "false"))
        return deepcopy(self.data[method])

    def test_match_and_deployment_modes(self):
        for mode in ("fixed", "bip8", "bip9"):
            if mode != "fixed":
                self.data["getdeploymentinfo"]["deployments"]["lip005"] = {"type": mode, "height": 432, "active": True}
                self.data["getlip005info"]["activationheight"] = 432
            report = tool.capture(self.rpc, REG)
            self.assertEqual(report["lip005"]["deployment"], mode)
            self.assertNotIn("local only", json.dumps(report))
            tool.compare(report, json.loads(json.dumps(report)))

    def test_tip_changes_during_capture(self):
        for endpoint in ("getblockchaininfo", "getlip007info"):
            calls = []

            def changing(method, *args):
                result = self.rpc(method, *args)
                if method == endpoint and method in calls:
                    if method == "getblockchaininfo":
                        result["bestblockhash"] = "01" * 32
                    else:
                        result["tips"]["sidechain"] = "02" * 32
                calls.append(method)
                return result

            with self.assertRaisesRegex(ValueError, "Tips changed"):
                tool.capture(changing, REG)

    def test_disagreement_with_rpc(self):
        for rpc, key, value in (("getlip005info", "network", "main"), ("getlip005info", "slots", [None] * 256),
                                ("getlip005registration", "vaultbalance", 12345680),
                                ("gettxoutsetinfo", "bestblock", "02" * 32),
                                ("getlip007info", "scope", {"networkgenesis": tool.WIRE_GENESIS, "registration": TIP})):
            with self.subTest(rpc=rpc, key=key), patch.dict(self.data[rpc], {key: value}), self.assertRaises(ValueError):
                tool.capture(self.rpc, REG)

    def test_reject_even_identical_invalid_files(self):
        report = tool.capture(self.rpc, REG)
        for group, key, value in (("litecoin", "genesis", TIP), ("litecoin", "initialblockdownload", True),
                                  ("litecoin", "headers", 9001), ("lip005", "vaultbalance", 0),
                                  ("lip007", "syncing", True), ("lip007", "eligible", False), ("lip007", "eligible", 1),
                                  ("lip007", "litecoinlag", 1), ("lip007", "state", "retired"),
                                  ("lip007", "reference", {"hash": REG, "height": 9000}),
                                  ("lip007", "scope", {"networkgenesis": tool.GENESIS, "registration": REG})):
            with self.subTest(key=key), patch.dict(report[group], {key: value}), self.assertRaises(ValueError):
                tool.compare(report, report)

    def test_report_differences(self):
        a = tool.capture(self.rpc, REG)
        b = deepcopy(a)
        for group, key, value in (("litecoin", "chainwork", TIP), ("litecoin", "hash_serialized_2", TIP),
                                  ("lip005", "vaultbalance", 1), ("lip005", "outpoint", {"txid": TIP, "vout": 1}),
                                  ("lip007", "scope", {"networkgenesis": tool.WIRE_GENESIS, "registration": TIP}),
                                  ("lip007", "tips", {"litecoin": TIP, "sidechain": REG})):
            with self.subTest(key=key), patch.dict(b[group], {key: value}), self.assertRaisesRegex(ValueError, key):
                tool.compare(a, b)

    @patch("lip007_compare.subprocess.run")
    def test_local_cli(self, run):
        args = unittest.mock.Mock(cli=Path("litecoin-cli"), datadir=Path.cwd(), rpcport=19443)
        run.return_value.returncode = 0
        run.return_value.stdout = (tool.GENESIS + "\n").encode()
        self.assertEqual(tool.local_rpc(args)("getblockhash", "0"), tool.GENESIS)
        self.assertEqual(run.call_args[0][0][1:], ["-regtest", f"-datadir={Path.cwd().resolve()}",
                                                   "-rpcconnect=127.0.0.1", "-rpcport=19443", "getblockhash", "0"])


if __name__ == "__main__":
    unittest.main()
