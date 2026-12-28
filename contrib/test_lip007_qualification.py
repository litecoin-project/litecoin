#!/usr/bin/env python3
"""Offline tests for the LIP007 regtest sizing, rehearsal and replay tools."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from lip005.profile_config import NETWORKS, parse_profile
from lip005_rehearsal import print_test_patch
from lip007_candidate import candidate
from lip007_peers import next_target, run as peer_run
from lip007_rehearsal import END_CLOCK, PROFILE, advance_child_clock, proposal_script, trial_report
from lip007_replay import history, replay, snapshot


def trial(**changes):
    args = dict(native_hps=1, spacing=4, epoch=50, algorithm=1, aux=True, genesis_time=END_CLOCK - 1,
                limit="ff" * 31 + "7f")
    args.update(changes)
    return candidate(**args)


class QualificationTest(unittest.TestCase):
    def test_sizing_and_wire_order(self):
        profile, capped = trial()
        self.assertFalse(capped)
        self.assertEqual(profile.initial_target, "ff" * 31 + "3f")
        self.assertEqual(profile.networkgenesis, NETWORKS["regtest"])
        self.assertEqual(parse_profile(profile._asdict(), NETWORKS["regtest"]), profile)
        profile, capped = trial(native_hps=17, spacing=23)
        self.assertEqual(int.from_bytes(bytes.fromhex(profile.initial_target), "little") + 1,
                         (1 << 256) // (17 * 23))
        profile, capped = trial(limit="ff" * 31 + "1f")
        self.assertTrue(capped)
        self.assertEqual(profile.initial_target, profile.limit)

    def test_invalid_or_unusable_inputs(self):
        for change in (dict(spacing=0), dict(native_hps=True), dict(native_hps=-1),
                       dict(native_hps=1 << 255), dict(epoch=1), dict(limit="00" * 32),
                       dict(algorithm=2)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                trial(**change)
        with self.assertRaises(ValueError):
            parse_profile(dict(trial()[0]._asdict(), networkgenesis=NETWORKS["main"]), NETWORKS["regtest"])
        with self.assertRaisesRegex(AssertionError, "clock"):
            trial_report("bip9", False, trial(genesis_time=END_CLOCK)[0])
        with self.assertRaisesRegex(AssertionError, "AuxPoW"):
            peer_run(None, None, "bip8", False, trial(algorithm=2, aux=False)[0])

    def test_only_disposable_regtest_profiles(self):
        for mode in ("bip8", "bip9"):
            profile, _ = trial(algorithm=2, aux=False)
            output = StringIO()
            with redirect_stdout(output):
                print_test_patch(mode, profile)
            patch = output.getvalue()
            self.assertIn("network != CBaseChainParams::REGTEST", patch)
            self.assertIn("2, false, 1700119999ULL", patch)
            self.assertIn('uint256S("3f' + "ff" * 31 + '")', patch)
            self.assertIn("4ULL, 50U", patch)
            report = trial_report(mode, True, profile)
            self.assertEqual(proposal_script(report).hex(), profile.registration_script(7, "Trial"))
            self.assertEqual(report["profile"]["genesis"], profile.genesis)
            self.assertEqual(report["profile"]["rules"], profile.rules)
        with self.assertRaises(AssertionError):
            print_test_patch("disabled", profile)
        default = trial_report("bip8", False, None)
        self.assertNotIn("profile", default)
        self.assertEqual(proposal_script(default).hex(), PROFILE["registration_script"])
        output = StringIO()
        with redirect_stdout(output):
            print_test_patch("bip8")
        self.assertNotIn("m_lip007_profile", output.getvalue())

    def test_candidate_clocks_across_short_epochs(self):
        report = trial_report("bip8", False, trial(epoch=2)[0])
        nodes = Mock(), Mock()
        for offset in range(105):
            advance_child_clock(nodes, report)
            for peer in nodes:
                peer.setmocktime.assert_called_with(END_CLOCK + 4 * offset)
        with self.assertRaisesRegex(AssertionError, "spacing"):
            trial_report("bip9", False, trial(spacing=61)[0])
        with self.assertRaisesRegex(AssertionError, "target"):
            trial_report("bip9", False, trial(native_hps=10000)[0])
        default = trial_report("bip8", False, None)
        advance_child_clock(nodes, default)
        self.assertNotIn("clock", default)

    def test_retarget_prediction(self):
        self.assertEqual(next_target(100, 999, 100, 1), 25)
        self.assertEqual(next_target(100, 999, 100, 100), 100)
        self.assertEqual(next_target(100, 999, 100, 555), 400)
        self.assertEqual(next_target(100, 150, 100, 555), 150)
        self.assertEqual(next_target(1, 100, 100, 1), 1)

    def test_require_contiguous_blocks_and_the_pinned_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocks = root / "regtest/blocks"
            blocks.mkdir(parents=True)
            base = root / "sidechains" / NETWORKS["regtest"]
            reg = "ab" * 32
            journal = base / reg / "chain"
            journal.mkdir(parents=True)
            (journal / "CURRENT").touch()
            (blocks / "blk00001.dat").touch()
            scope = dict(networkgenesis=NETWORKS["regtest"], registration=reg)
            with self.assertRaisesRegex(AssertionError, "Incomplete"):
                history(root, scope)
            (blocks / "blk00000.dat").touch()
            relative, files = history(root, scope)
            self.assertEqual((root / relative, len(files)), (journal, 2))
            with self.assertRaisesRegex(AssertionError, "regtest"):
                history(root, dict(scope, networkgenesis=NETWORKS["main"]))
            with self.assertRaisesRegex(AssertionError, "journal"):
                history(root, dict(scope, registration="cd" * 32))
            with self.assertRaisesRegex(AssertionError, "clock"):
                replay(None, root, None, 2**32 - 10, 1)

    def test_incomplete_replay(self):
        rpc = Mock()
        scope = dict(networkgenesis=NETWORKS["regtest"], registration="ab" * 32)
        rpc.getblockhash.return_value = bytes.fromhex(scope["networkgenesis"])[::-1].hex()
        rpc.getblockchaininfo.return_value = dict(chain="regtest", bestblockhash="tip", blocks=10, chainwork="work")
        rpc.gettxoutsetinfo.return_value = dict(height=10, bestblock="tip", hash_serialized_2="digest")
        rpc.getlip005registration.return_value = dict(state="active", vaultbalance=10, outpoint={})
        rpc.getlip007info.return_value = dict(scope=scope, eligible=True, syncing=False,
                                              heights=dict(litecoin=10, sidechain=2), tips=dict(litecoin="tip"))
        self.assertEqual(snapshot(rpc, scope)["utxo"], "digest")
        rpc.getlip007info.return_value["syncing"] = True
        with self.assertRaises(AssertionError):
            snapshot(rpc, scope)
        rpc.getlip007info.return_value["syncing"] = False
        rpc.gettxoutsetinfo.return_value["height"] = 9
        with self.assertRaises(AssertionError):
            snapshot(rpc, scope)


if __name__ == "__main__":
    unittest.main()
