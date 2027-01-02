#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Check the private activation patch generator through its command line."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from lip005.profile_config import NETWORKS


class RehearsalCLITest(unittest.TestCase):
    def patch(self, mode, *options, invalid=False):
        script = Path(__file__).resolve().with_name("lip005_rehearsal.py")
        result = subprocess.run([sys.executable, "-B", str(script), "--mode", mode, "--print-patch", *options],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
        if invalid:
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, "")
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("network != CBaseChainParams::REGTEST", result.stdout)
        self.assertIn('args.IsArgSet("-lip005height")', result.stdout)
        self.assertIn("nRuleChangeActivationThreshold = 6048;", result.stdout)
        self.assertIn("nMinerConfirmationWindow = 8064;", result.stdout)
        return result.stdout

    def test_defaults(self):
        self.assertNotIn("DEPLOYMENT_LIP005", self.patch("disabled"))
        timed = self.patch("bip9")
        self.assertIn("peg.bit = 6;", timed)
        self.assertIn("peg.nStartTime = 1700000000;", timed)
        self.assertRegex(timed, r"peg\.nTimeout = (?:1731536000|peg\.nStartTime \+ 31536000);")
        heights = self.patch("bip8")
        self.assertIn("peg.bit = 6;", heights)
        self.assertIn("peg.nStartHeight = 8064;", heights)
        self.assertRegex(heights, r"peg\.nTimeoutHeight = (?:9223372036854775807|Consensus::BIP9Deployment::NO_TIMEOUT);")

    def test_timed_candidate(self):
        candidate = dict(networkgenesis=NETWORKS["regtest"], algorithm=2, aux=False, genesis_time=1900000000,
                         initial_target="ff" * 31 + "3f", limit="ff" * 31 + "7f", spacing=600, epoch=30)
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "trial profile.json"
            profile.write_text(json.dumps(candidate), encoding="utf-8")
            patch = self.patch("bip9", "--bit", "8", "--start-time", "1890000000", "--timeout", "1921536000",
                               "--profile", str(profile))
        self.assertIn("peg.bit = 8;", patch)
        self.assertIn("peg.nStartTime = 1890000000;", patch)
        self.assertIn("peg.nTimeout = 1921536000;", patch)
        self.assertIn("2, false, 1900000000ULL", patch)
        self.assertIn("600ULL, 30U", patch)

    def test_height_schedule(self):
        patch = self.patch("bip8", "--bit", "9", "--start-height", "16128", "--timeout-height", "40320")
        self.assertIn("peg.bit = 9;", patch)
        self.assertIn("peg.nStartHeight = 16128;", patch)
        self.assertIn("peg.nTimeoutHeight = 40320;", patch)
        self.assertIn("peg.nStartHeight = 8065;", self.patch("bip8", "--start-height", "8065"))

    def test_reject_invalid_schedules(self):
        for bit in (-1, 2, 4, 5, 28, 29):
            with self.subTest(bit=bit):
                self.patch("bip9", "--bit", str(bit), invalid=True)
        for mode, options in (("disabled", ["--bit", "6"]), ("disabled", ["--start-height", "8064"]),
                              ("bip8", ["--start-time", "1890000000"]), ("bip9", ["--timeout-height", "40320"]),
                              ("bip8", ["--start-height", "16128", "--timeout-height", "8064"]),
                              ("bip9", ["--start-time", "1890000000", "--timeout", "1890000000"])):
            with self.subTest(mode=mode, options=options):
                self.patch(mode, *options, invalid=True)


if __name__ == "__main__":
    unittest.main()
