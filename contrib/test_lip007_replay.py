#!/usr/bin/env python3
"""Regression coverage for replaying generated regtest histories offline."""

from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, call, patch

from lip005.profile_config import NETWORKS, Profile
from lip005_rehearsal import deployment, registration_script
from lip007_replay import extend, history, replay, schedule_digest, snapshot, write_capture
from test_framework.lip007 import GENESIS, RULES


REG = "ab" * 32
NETWORK = NETWORKS["regtest"]
SCOPE = dict(networkgenesis=NETWORK, registration=REG)
START = 1900001000
TARGET = "ff" * 31 + "7f"


def scenario(mode, algorithm=None):
    schedule = (deployment("bip8", bit=12, start_height=16128, timeout_height=60000) if mode == "bip8"
                else deployment("bip9", bit=13, start_time=1800000000))
    report = dict(mode=mode, schedule=schedule, scope=SCOPE, slot=251, name="Private trial", clock=START,
                  work={"solver": "must-not-be-copied"})
    if algorithm:
        profile = Profile(NETWORK, algorithm, algorithm == 1, START - 600, TARGET, TARGET, 600, 25)
        report["profile"] = dict(profile._asdict(), rules=profile.rules)
        script = profile.registration_script(report["slot"], report["name"])
    else:
        script = registration_script(report["slot"], report["name"], GENESIS, RULES)
    rpc = Mock()
    rpc.getblockhash.return_value = bytes.fromhex(NETWORK)[::-1].hex()
    rpc.getblockchaininfo.return_value = dict(chain="regtest", bestblockhash="tip", blocks=50000, chainwork="work")
    rpc.gettxoutsetinfo.return_value = dict(height=50000, bestblock="tip", hash_serialized_2="digest")
    rpc.getlip005registration.return_value = dict(state="active", slot=251, proposal=script, vaultbalance=0, outpoint=None)
    rpc.getlip007info.return_value = dict(scope=SCOPE, eligible=True, syncing=False,
                                         heights=dict(litecoin=50000, sidechain=2), tips=dict(litecoin="tip"))
    desc = {k: v for k, v in schedule.items() if k != "bit"}
    dep = dict(type=mode, active=True, height=32256, **{mode: desc})
    rpc.getdeploymentinfo.return_value = dict(hash="tip", deployments={"lip005": dep})
    return rpc, report


def prepare(root, report=None):
    (root / "regtest/blocks").mkdir(parents=True)
    (root / "regtest/blocks/blk00000.dat").touch()
    (root / "regtest/chainstate").mkdir()
    (root / "regtest/prun000001.dat").touch()
    base = root / "sidechains" / NETWORK
    if report is not None:
        base /= schedule_digest(report["mode"], report["schedule"])
    journal = base / REG / "chain"
    journal.mkdir(parents=True)
    (journal / "CURRENT").touch()


class ReplayTest(unittest.TestCase):
    def test_schedule_journal(self):
        # The digest covers unused fields as well as the bit, period and threshold.
        self.assertEqual(schedule_digest("bip8", deployment("bip8")),
                         "8b3fa898dd58cb76eccb4cba467dd3ab395ea1157b589a325edefdbaf63070bb")
        self.assertEqual(schedule_digest("bip9", deployment("bip9")),
                         "327527be900b1c177b877294426e967a31ef9e5ff0a0746dd883eaad8dd6a417")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, trial = scenario("bip8")
            prepare(root, trial)
            history(root, SCOPE, trial)
            for change in (dict(bit=14), dict(start_height=8064), dict(timeout_height=90000)):
                other = dict(trial, schedule=dict(trial["schedule"], **change))
                with self.assertRaisesRegex(AssertionError, "journal"):
                    history(root, SCOPE, other)
            with self.assertRaisesRegex(AssertionError, "journal"):
                history(root, SCOPE)
            with self.assertRaisesRegex(AssertionError, "regtest"):
                history(root, dict(SCOPE, networkgenesis=NETWORKS["main"]), trial)

    def test_capture_requires_matching_deployment_and_script(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rpc, report = scenario("bip9", 2)
            prepare(root, report)
            for change in (dict(slot=252), dict(name="other"),
                           dict(profile=dict(report["profile"], spacing=601)),
                           dict(schedule=dict(report["schedule"], start_time=1800000001))):
                with self.subTest(change=change), self.assertRaisesRegex(AssertionError, "Mismatched"):
                    write_capture(root, rpc, dict(report, **change))
            rpc.getblockchaininfo.return_value["pruned"] = True
            with self.assertRaisesRegex(AssertionError, "unpruned"):
                write_capture(root, rpc, report)
            self.assertFalse((root / "lip007-replay.json").exists())

    @patch("lip007_replay.solve_native", return_value=(bytes(227), 1))
    def test_extension_uses_profile_work(self, solve):
        for algorithm in (1, 2):
            rpc, _ = scenario("bip9", algorithm)
            rpc.getlip007job.return_value = dict(algorithm=algorithm, header="ff", body="00000000",
                                                target=TARGET, jobid="mine")
            rpc.submitlip007work.return_value = dict(status="accepted", tips={"litecoin": "tip"})
            solver = Path("local solver")
            clock = extend(rpc, SCOPE, START, 2, spacing=600, algorithm=algorithm, max_tries=50000, solver=solver)
            self.assertEqual(clock, START + 1200)
            self.assertEqual(rpc.setmocktime.call_args_list, [call(START + 600), call(START + 1200)])
            solve.assert_called_with(b"\xff", algorithm, 2**255 - 1, 50000, solver=solver)
            rpc.getlip007job.return_value["algorithm"] = 3 - algorithm
            with self.assertRaisesRegex(AssertionError, "native"):
                extend(rpc, SCOPE, START, 1, spacing=600, algorithm=algorithm, max_tries=1, solver=None)
            self.assertEqual(rpc.submitlip007work.call_count, 2)

    def test_replay_options_and_legacy_capture(self):
        for mode, algorithm in (("bip8", 2), ("bip9", 1), ("bip9", None), ("fixed", None)):
            with self.subTest(mode=mode, algorithm=algorithm), tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "source"
                root = Path(directory) / "scratch"
                rpc, report = scenario(mode, algorithm)
                legacy = mode == "fixed"
                prepare(source, None if legacy else report)
                capture = source / "lip007-replay.json"
                if legacy:
                    rpc.getlip005registration.return_value.update(vaultbalance=1, outpoint={"txid": "coin"})
                    capture.write_text(json.dumps(snapshot(rpc, SCOPE)), encoding="utf-8")
                    with self.assertRaisesRegex(AssertionError, "clock"):
                        replay(None, source, root, None, 0)
                else:
                    write_capture(source, rpc, report)
                    with self.assertRaisesRegex(AssertionError, "precedes"):
                        replay(None, source, root, START - 1, 0)
                    if algorithm:
                        with self.assertRaisesRegex(AssertionError, "clock"):
                            replay(None, source, root, 2**32 - 600, 1)
                original = capture.read_bytes()
                self.assertNotIn(b"must-not-be-copied", original)
                launches = []

                @contextmanager
                def start(build, data, *, clock, extra_args, startup_timeout):
                    self.assertEqual(clock, START)
                    self.assertNotEqual(data, source)
                    launches.append(extra_args)
                    yield rpc

                with patch("lip007_replay.node", start), patch("lip007_replay.node_commands",
                         return_value=(["daemon"], [], 0)), patch("lip007_replay.subprocess.run") as run:
                    result = replay(None, source, root, START if legacy else None, 0)
                self.assertEqual([s["phase"] for s in result["samples"]], ["after_reindex", "restart"])
                self.assertEqual(capture.read_bytes(), original)
                self.assertTrue((root / "baseline/regtest/prun000001.dat").is_file())
                self.assertFalse((root / "rebuilt/regtest/prun000001.dat").exists())
                self.assertEqual(len(launches), 3)
                for args in launches + [run.call_args[0][0]]:
                    self.assertEqual("-lip005height=1" in args, legacy)
                self.assertIn("-reindex", run.call_args[0][0])
                self.assertEqual(result["expected"]["balance"], int(legacy))
                self.assertEqual(rpc.verifychain.call_args_list, [call(4, 0), call(4, 0)])


if __name__ == "__main__":
    unittest.main()
