#!/usr/bin/env python3
"""Offline tests for the LIP007 regtest sizing, rehearsal and replay tools."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from lip005.profile_config import NETWORKS, parse_profile
from lip005_rehearsal import (
    CLOCK, advance_trial, deployment, fund_mweb, print_test_patch, trial_profile, verify_deployment,
)
from lip007_candidate import candidate
from lip007_peers import next_target, run as peer_run
from lip007_rehearsal import (
    END_CLOCK, PROFILE, advance_child_clock, child, proposal_script, service_node, submit_job, trial_report,
)
from lip007_replay import history, replay, snapshot
from test_framework.lip007 import HEADER
from test_framework.messages import hash256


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
            trial_report("bip9", False, trial(genesis_time=2**32 - 1)[0])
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
        default = trial_report("bip8", False, None)
        advance_child_clock(nodes, default)
        self.assertNotIn("clock", default)

    def test_explicit_source_binding(self):
        private, _ = trial(genesis_time=1900000000, spacing=600, native_hps=100)
        parser = Mock()
        parser.error.side_effect = ValueError
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.json"
            for source in ("main", "test"):
                with self.subTest(source=source):
                    original = private._replace(networkgenesis=NETWORKS[source])
                    path.write_text(json.dumps(original._asdict()), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        trial_profile(parser, path)
                    with self.assertRaises(ValueError):
                        trial_profile(parser, None, source)
                    candidate = trial_profile(parser, path, source)
                    report = trial_report("bip9", False, candidate, max_tries=2000000)
                    self.assertEqual(report["source_profile"]["rules"], original.rules)
                    self.assertEqual(report["source_profile"]["genesis"], original.genesis)
                    self.assertNotEqual(original.rules, report["profile"]["rules"])
                    self.assertEqual(report["profile"]["manifest"], private.manifest)
                    self.assertEqual(proposal_script(report).hex(), private.registration_script(7, "Trial"))
                    self.assertEqual(report["work"]["max_tries"], 2000000)
                    output = StringIO()
                    with redirect_stdout(output):
                        print_test_patch("bip9", candidate)
                    self.assertIn("network != CBaseChainParams::REGTEST", output.getvalue())
                    self.assertNotIn(original.networkgenesis, output.getvalue())
                    self.assertIn(bytes.fromhex(private.initial_target)[::-1].hex(), output.getvalue())
                    self.assertIn("600ULL, 50U", output.getvalue())

    @patch("lip007_rehearsal.node")
    def test_later_genesis_and_long_spacing(self, start_node):
        profile, _ = trial(genesis_time=1900000000, spacing=600, native_hps=100)
        report = trial_report("bip8", False, profile, children=327)
        self.assertEqual(report["profile"]["initial_target"], profile.initial_target)
        first = profile.genesis_time + 1
        service_node(None, None, report, extra_args=[])
        self.assertIn(f"-peertimeout={326 * 600 + 1}", start_node.call_args[1]["extra_args"])
        nodes = Mock(), Mock()
        for i in range(327):
            advance_child_clock(nodes, report)
            for peer in nodes:
                peer.setmocktime.assert_called_with(first + 600 * i)
        service_node(None, None, report, extra_args=["-disablewallet"])
        options = start_node.call_args[1]
        self.assertEqual(options["clock"], first + 326 * 600)
        self.assertIn(f"-maxtipage={report['clock'] - CLOCK + 1}", options["extra_args"])
        self.assertIn("-disablewallet", options["extra_args"])
        service_node(None, None, trial_report("bip8", False, None), extra_args=[])
        self.assertEqual(start_node.call_args[1]["clock"], END_CLOCK)
        self.assertEqual(start_node.call_args[1]["extra_args"], [])

    def test_clock_and_work_limits(self):
        profile, _ = trial(genesis_time=2**32 - 2 - 600 * 2, spacing=600)
        with self.assertRaisesRegex(AssertionError, "clock"):
            trial_report("bip9", False, profile)
        report = trial_report("bip9", False, profile, children=3)
        for _ in range(3):
            advance_child_clock((), report)
        self.assertEqual(report["clock"], 2**32 - 1)
        with self.assertRaisesRegex(AssertionError, "clock"):
            advance_child_clock((), report)
        with self.assertRaises(ValueError):
            trial_report("bip9", False, None, max_tries=0)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(AssertionError, "solver"):
                trial_report("bip9", False, None, solver=Path(tmp) / "missing")

    def test_allow_time_for_all_four_relays(self):
        profile, _ = trial(genesis_time=2**32 - 2 - 326 * 600, spacing=600)
        trial_report("bip8", False, profile, children=327)
        with self.assertRaisesRegex(AssertionError, "clock"):
            peer_run(None, None, "bip8", False, profile)

    def test_relay_peer_clock_before_work(self):
        report = trial_report("bip9", False, trial(spacing=7201, genesis_time=1900000000)[0])
        report["scope"] = {}
        miner, peer = Mock(), Mock()
        miner.getlip007info.side_effect = RuntimeError("stop before mining")
        with self.assertRaisesRegex(RuntimeError, "stop before mining"):
            child((miner,), report, "owner", clock_peer=peer)
        miner.setmocktime.assert_called_once_with(1900000001)
        peer.setmocktime.assert_called_once_with(1900000001)
        peer.getlip007info.assert_not_called()
        peer.submitlip007work.assert_not_called()

    def test_only_submit_solved_candidate_jobs(self):
        profile, _ = trial(genesis_time=1900000000, spacing=600, algorithm=2, aux=False)
        target = bytes.fromhex(profile.initial_target)
        report = trial_report("bip8", False, profile, max_tries=1525)
        report["scope"] = {"registration": "00" * 32}
        advance_child_clock((), report)
        header = HEADER.pack(1, 0, b"", 1, b"", 0, b"", report["clock"], target, b"", b"", 0, 0)
        job = dict(mode=0, algorithm=2, target=target.hex(), header=header.hex(), body="00000000", jobid="trial")
        rpc = Mock()
        # The first valid nonce is 1525. Exhaustion must never submit easier work.
        with self.assertRaisesRegex(AssertionError, "1525 attempts"):
            submit_job((rpc,), report, job)
        rpc.submitlip007work.assert_not_called()
        self.assertNotIn("native", report["work"])

        report["work"]["max_tries"] = 1526
        nonce = (1525).to_bytes(8, "little")
        solved = header[:-8] + nonce
        block_id = hash256(b"LIP7/id" + solved).hex()
        tips = dict(sidechain=block_id)
        rpc.submitlip007work.return_value = dict(status="accepted", child=block_id, tips=tips)
        rpc.getlip007info.return_value = dict(eligible=True, syncing=False, state="active", tips=tips)
        self.assertEqual(submit_job((rpc,), report, job), solved + bytes(4))
        rpc.submitlip007work.assert_called_once_with(report["scope"], "trial", nonce.hex())
        self.assertEqual(report["work"]["native"], dict(jobs=1, tries=1526, peak=1526))

    def test_custom_registration_and_schedule(self):
        configuration = deployment("bip8", bit=9, start_height=8065, timeout_height=40320)
        for slot, name in ((0, "A"), (255, "Z" * 32)):
            for profile in (None, trial()[0]):
                with self.subTest(slot=slot, profile=profile):
                    report = trial_report("bip8", False, profile, slot=slot, name=name, schedule=configuration)
                    self.assertEqual(report["first_signal_height"], 16128)
                    self.assertEqual(report["activation_target"], 32256)
                    self.assertEqual(report["schedule"], configuration)
                    payload = bytes(proposal_script(report))
                    self.assertEqual(payload[:3], bytes([0x6a, 0x4c, 75 + len(name)]))
                    self.assertEqual(payload[3:11], b"LIP5\x01\x01" + bytes([slot, len(name)]))
                    self.assertEqual(payload[11:-67], name.encode("ascii"))
                    if profile:
                        self.assertEqual(payload.hex(), profile.registration_script(slot, name))
                    else:
                        self.assertEqual(payload[-67:], bytes.fromhex(PROFILE["registration_script"])[-67:])
        for choice in (dict(slot=-1), dict(slot=256), dict(slot=True), dict(name=""),
                       dict(name="x" * 33), dict(name="bad\nname"), dict(name="\u00e9")):
            with self.subTest(choice=choice), self.assertRaises(ValueError):
                trial_report("bip9", False, None, **choice)

    def test_schedule_boundaries_and_binary_mismatch(self):
        short = deployment("bip9", bit=8, start_time=1890000000, timeout=1890007000)
        report = trial_report("bip9", True, None, schedule=short)
        self.assertLess(report["base_time"] + 2688, short["timeout"])
        self.assertGreaterEqual(report["base_time"] + 1344, short["start_time"])
        rpc = Mock()
        status = dict(short)
        rpc.getdeploymentinfo.return_value = {"deployments": {"lip005": {"type": "bip9", "bip9": status}}}
        verify_deployment(rpc, report)
        for key in short:
            with self.subTest(key=key), patch.dict(status, {key: short[key] + 1}), self.assertRaisesRegex(
                    AssertionError, "Wrong deployment parameter"):
                verify_deployment(rpc, report)
        for mode, options in (("bip8", dict(timeout_height=16128)),
                              ("bip9", dict(start_time=1890000000, timeout=1890000100))):
            with self.subTest(mode=mode), self.assertRaisesRegex(AssertionError, "first tally"):
                trial_report(mode, True, None, schedule=deployment(mode, **options))
        with self.assertRaisesRegex(AssertionError, "clock"):
            peer_run(None, None, "bip9", False, schedule=deployment("bip9", start_time=2**32 - 120001))

    def test_first_mweb_funding_is_reused_at_later_lock_in(self):
        report = trial_report("bip8", False, None, schedule=deployment("bip8", start_height=16128))
        rpc = Mock()
        rpc.getblockcount.return_value = report["first_signal_height"] + 8064 - 1
        rpc.sendtoaddress.return_value = "funding"
        fund_mweb(rpc, report)
        with patch("lip005_rehearsal.advance"), patch("lip005_rehearsal.mine_proposal") as mine:
            advance_trial(rpc, report, report["activation_target"] - 2)
        self.assertEqual(report["mweb_pegin"], "funding")
        rpc.sendtoaddress.assert_called_once()
        mine.assert_called_once_with(rpc, None)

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
