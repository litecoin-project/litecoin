# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Exercise pool policy against v3 vectors and changing RPC snapshots."""

from copy import deepcopy
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import pool
import profile_config
from profile_config import parse_profile


VECTORS = json.loads((Path(__file__).resolve().parents[2] / "doc/lips/vectors.json").read_text(encoding="utf-8"))
LIFE = VECTORS["lifecycle"]
WITHDRAWAL = VECTORS["withdrawal"]
NETWORK = VECTORS["context"]["network_genesis"]
REG = LIFE["registration_id"]
BUNDLE = WITHDRAWAL["bundle_id"]
REQUEST = WITHDRAWAL["request_id"]
TIP = "55" * 32
OTHER = "ff" * 32
COMMITMENT = "6a24aa21a9ed" + pool.hash256(bytes(64)).hex()


def policy(**choices):
    return {"networkgenesis": NETWORK, "registrations": {REG: choices} if choices else {}}


# Match production_manifest_and_bounds in src/test/lip007_accounts_tests.cpp.
PARAMS = {"networkgenesis": bytes(range(32)).hex(), "algorithm": 1, "aux": True, "genesis_time": 1000,
          "initial_target": "0001" + "00" * 30, "limit": "ff0f" + "00" * 30, "spacing": 12, "epoch": 2}


class ProfileTest(unittest.TestCase):
    def test_manifest_and_registration(self):
        profile = parse_profile(PARAMS)
        self.assertEqual(profile.rules, "4a283aaa409c0410a077dc2fc3982e2e3278ca4b9412146efd0abf3f848b3d96")
        self.assertEqual(profile.genesis, "66b28499e30ef3dbba5cdce72056845588537d84b187db35fdae58300f73f38d")
        for name in ("A", "x" * 32):
            expected = pool.script(1, bytes([255, len(name)]) + name.encode("ascii")
                                   + bytes.fromhex(profile.genesis + profile.rules) + b"\x01\x00\x01")
            self.assertEqual(profile.registration_script(255, name), expected)
        for slot, name in ((-1, "A"), (256, "A"), (0, ""), (1, "x" * 33), (2, "A\n")):
            with self.assertRaises(ValueError):
                profile.registration_script(slot, name)
        alternate = parse_profile(dict(PARAMS, algorithm=2, aux=False, spacing=4))
        self.assertTrue(alternate.registration_script(0, "A").endswith("020000"))
        self.assertNotEqual(profile.genesis, alternate.genesis)

    def test_exact_profile_bounds(self):
        for change in ({"extra": 1}, {"networkgenesis": "00" * 32}, {"networkgenesis": "f" * 63},
                       {"algorithm": True}, {"algorithm": 3}, {"algorithm": 2}, {"aux": 1},
                       {"genesis_time": -1}, {"genesis_time": 2**64 - 1}, {"limit": "FF" * 32},
                       {"limit": "ff" + "00" * 31}, {"initial_target": "00" * 32},
                       {"spacing": 3}, {"spacing": 2**64}, {"epoch": 1}, {"epoch": 2**32}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                parse_profile({**PARAMS, **change})
        parse_profile(dict(PARAMS, genesis_time=2**64 - 2, spacing=2**64 - 1, epoch=2**32 - 1))
        with self.assertRaises(ValueError):
            parse_profile({k: v for k, v in PARAMS.items() if k != "aux"})
        with self.assertRaisesRegex(ValueError, "different Litecoin network"):
            parse_profile(PARAMS, NETWORK)

    def test_offline_preview_and_duplicate_keys(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.json"
            raw = json.dumps(dict(PARAMS, networkgenesis=NETWORK))
            path.write_text(raw, encoding="utf-8")
            output = StringIO()
            argv = ["profile_config.py", str(path), "--chain", "regtest", "--slot", "7", "--name", "Trial"]
            with patch("sys.argv", argv), redirect_stdout(output):
                profile_config.main()
            result = json.loads(output.getvalue())
            profile = profile_config.load_profile(path, NETWORK)
            self.assertEqual(result["registration_script"], profile.registration_script(7, "Trial"))
            self.assertEqual(result["rules"], profile.rules)
            path.write_text('{"aux": true, ' + raw[1:], encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                profile_config.load_profile(path)


class PoolTest(unittest.TestCase):
    def setUp(self):
        self.info = {"height": 8089, "bestblock": TIP, "nextactive": True, "slots": [None] * 256,
                     "parameters": {"approvalscore": 34560, "maxpending": 8, "maxcoinbasebytes": 65536}}
        self.info["slots"][7] = REG
        self.reg = {"state": "active", "proposal": LIFE["registration_script"], "vote": None,
                    "vaultbalance": 10**10, "pending": [], "authorized": None}
        self.coinbase = {"vin": [{"coinbase": "00", "txinwitness": ["00" * 32]}],
                         "vout": [{"scriptPubKey": {"hex": COMMITMENT}}]}
        self.bundle = {"score": 34559, "lastvote": 54170, "approvedheight": 42650, "lastpayout": 50714}
        self.side = "44" * 32
        terms = bytes.fromhex(WITHDRAWAL["bundle_script"])[74:-16]
        self.candidate = {"request": REQUEST, "terms": terms.hex(), "phase": "unbundled",
                          "cancelled": False, "reserved": 1001000000}
        self.page = {"admission": "open", "items": [self.candidate]}
        self.reason = None
        self.versionbit = None

    def rpc(self, method, *args):
        if method == "getblockhash":
            self.assertEqual(args, (0,))
            return bytes.fromhex(NETWORK)[::-1].hex()
        if method == "getlip005info":
            return self.info
        if method == "getdeploymentinfo":
            self.assertEqual(args, (self.info["bestblock"],))
            return self.deployment
        if method == "getlip005registration":
            self.assertIn(args[0], self.info["slots"])
            self.assertEqual(args[1], self.info["bestblock"])
            return self.reg
        if method == "getlip005bundle":
            self.assertEqual(args[2], self.info["bestblock"])
            return self.bundle
        if method == "getlip007info":
            return {"scope": args[0], "tips": {"litecoin": self.info["bestblock"], "sidechain": self.side},
                    "eligible": True, "syncing": False}
        if method == "listlip007requests":
            scope, tips, after, limit = args
            items = [c for c in self.page["items"] if after is None or c["request"] > after]
            return {"scope": scope, "tips": tips, **self.page, "items": items[:limit]}
        if method == "createlip005payout":
            self.assertEqual(args, (REG, BUNDLE, self.info["bestblock"]))
            return {"hex": WITHDRAWAL["payout_tx"]}
        if method == "decoderawtransaction":
            self.assertEqual(args, ("c0", True))
            return self.coinbase
        if method == "getblocktemplate":
            request, = args
            if request.get("mode") == "proposal":
                self.proposal = request
                return self.reason
            template = {"rules": ["!segwit", "!lip005"] if self.info["nextactive"] else ["!segwit"],
                        "default_witness_commitment": COMMITMENT,
                        "transactions": [], "previousblockhash": self.info["bestblock"]}
            if self.versionbit is not None:
                template["vbavailable"] = {"!lip005": self.versionbit}
                template["version"] = 0x20000010
                if "lip005" in request["rules"]:
                    template["version"] |= 1 << self.versionbit
            if "lip005" in request:
                job = template["lip005"] = deepcopy(request["lip005"])
                for payout in job["payouts"]:
                    payout["txid"] = bytes.fromhex(WITHDRAWAL["payout_txid"])[::-1].hex()
                    template["transactions"].append({"txid": payout["txid"], "data": WITHDRAWAL["payout_tx"]})
            return template
        self.fail(method)

    def selected(self, **choices):
        return pool.plan(policy(**choices), self.rpc)["request"].get("lip005")

    def deployment_state(self, mode, current, upcoming, bit):
        self.info["nextactive"] = upcoming == "active"
        details = {"status": current, "status_next": upcoming}
        if current in ("started", "locked_in"):
            details["bit"] = bit
        self.versionbit = bit if upcoming in ("started", "locked_in") else None
        dep = {"type": mode, "active": self.info["nextactive"], mode: details}
        self.deployment = {"hash": TIP, "height": self.info["height"], "deployments": {"lip005": dep}}

    def test_signaling_requires_explicit_boolean(self):
        self.info["nextactive"] = False
        self.versionbit = 6
        for choice in (policy(), dict(policy(), signal=False)):
            view = pool.plan(choice, self.rpc)
            self.assertEqual(view["request"], {"rules": ["segwit", "mweb"]})
            self.assertNotIn("signal", view)
            self.assertEqual(pool.template(view, self.rpc)["template"]["version"], 0x20000010)
        for value in (0, 1, None, "true", {}, []):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "boolean"):
                pool.plan(dict(policy(), signal=value), self.rpc)

    def test_signaling_uses_next_state_and_assigned_bit(self):
        profile = parse_profile(dict(PARAMS, networkgenesis=NETWORK))
        choices = dict(policy(), signal=True, profile=profile.rules, register={"tip": TIP, "slot": 8, "name": "Test"})
        for mode, bit in (("bip8", 0), ("bip9", 28)):
            for current, upcoming in (("defined", "started"), ("started", "started"),
                                      ("started", "locked_in"), ("locked_in", "locked_in")):
                with self.subTest(mode=mode, current=current, upcoming=upcoming):
                    self.deployment_state(mode, current, upcoming, bit)
                    view = pool.plan(choices, self.rpc, profile=profile)
                    self.assertEqual(view["signal"], bit)
                    self.assertEqual(view["request"], {"rules": ["segwit", "mweb", "lip005"]})
                    job = pool.template(view, self.rpc)
                    self.assertNotIn("!lip005", job["template"]["rules"])
                    self.assertEqual(job["template"]["version"], 0x20000010 | (1 << bit))
            self.deployment_state(mode, "locked_in", "active", bit)
            active = pool.plan(choices, self.rpc, profile=profile)
            self.assertNotIn("signal", active)
            self.assertTrue(active["register"])
            self.assertIn("!lip005", pool.template(active, self.rpc)["template"]["rules"])

    def test_signaling_dormant_before_start_after_failure_and_without_deployment(self):
        choices = dict(policy(), signal=True)
        for current, upcoming in (("defined", "defined"), ("started", "failed"), ("failed", "failed")):
            self.deployment_state("bip9", current, upcoming, 6)
            view = pool.plan(choices, self.rpc)
            self.assertNotIn("signal", view)
            self.assertEqual(view["request"], {"rules": ["segwit", "mweb"]})
        self.deployment["deployments"].clear()
        self.assertEqual(pool.plan(choices, self.rpc)["request"], {"rules": ["segwit", "mweb"]})

    def test_signaling_checks_template_and_final_version(self):
        self.deployment_state("bip8", "started", "started", 6)
        view = pool.plan(dict(policy(), signal=True), self.rpc)
        job = pool.template(view, self.rpc)
        suffix = TIP + "00" * 44 + "01c0"
        for version in (0x20000010, 0x00000040, 0x60000040):
            with self.subTest(version=version):
                with self.assertRaisesRegex(ValueError, "signal"):
                    pool.compare(view, dict(job["template"], version=version), self.rpc)
                with self.assertRaisesRegex(ValueError, "signal"):
                    pool.check(view, job, pack("<I", version).hex() + suffix, self.rpc)
        # Other bits may be rolled freely by the assembler.
        pool.check(view, job, pack("<I", 0x20000140).hex() + suffix, self.rpc)
        self.assertNotIn("lip005", self.proposal)
        with self.assertRaisesRegex(ValueError, "Policy or tips changed"):
            pool.check(pool.plan(policy(), self.rpc), job, "", self.rpc)
        self.versionbit = 12
        with self.assertRaisesRegex(ValueError, "Wrong template signaling bit"):
            pool.template(view, self.rpc)

    def test_signaling_rejects_inconsistent_deployment_or_template(self):
        choices = dict(policy(), signal=True)
        for bit in (True, -1, 29, None, "6"):
            self.deployment_state("bip9", "started", "started", bit)
            with self.subTest(bit=bit), self.assertRaisesRegex(ValueError, "Invalid LIP005 signaling bit"):
                pool.plan(choices, self.rpc)
        self.deployment_state("bip9", "defined", "started", 6)
        for change in ({"hash": OTHER}, {"height": self.info["height"] + 1}):
            with patch.dict(self.deployment, change), self.assertRaisesRegex(ValueError, "Stale deployment"):
                pool.plan(choices, self.rpc)

        def stale(method, *args):
            result = self.rpc(method, *args)
            if method == "getblocktemplate":
                result["previousblockhash"] = OTHER
            return result

        with self.assertRaisesRegex(ValueError, "Stale signaling template"):
            pool.plan(choices, stale)

    def test_candidate_registration_and_existing_genesis(self):
        profile = parse_profile(dict(PARAMS, networkgenesis=NETWORK))
        choices = {**policy(), "profile": profile.rules, "register": {"tip": TIP, "slot": 8, "name": "Trial"}}
        self.info["nextactive"] = False
        self.assertEqual(pool.plan(choices, self.rpc, profile=profile)["request"], {"rules": ["segwit", "mweb"]})
        self.info["nextactive"] = True
        # A different (v3) genesis in another slot can coexist with the candidate.
        view = pool.plan(choices, self.rpc, profile=profile)
        self.assertEqual(pool.template(view, self.rpc)["template"]["lip005"]["scripts"],
                         [profile.registration_script(8, "Trial")])
        self.reg["proposal"] = profile.registration_script(7, "Existing")
        self.assertNotIn("register", pool.plan(choices, self.rpc, profile=profile))

    def test_candidate_registration_and_sidechain_pins(self):
        profile = parse_profile(dict(PARAMS, networkgenesis=NETWORK))
        choices = {**policy(requests=[REQUEST]), "profile": profile.rules}
        with self.assertRaisesRegex(ValueError, "profile mismatch"):
            pool.plan(choices, self.rpc)
        with self.assertRaisesRegex(ValueError, "profile mismatch"):
            pool.plan(policy(), self.rpc, profile=profile)
        with self.assertRaisesRegex(ValueError, "does not match"):
            pool.plan(choices, self.rpc, profile=profile)
        self.reg["proposal"] = profile.registration_script(7, "Trial")
        view = pool.plan(choices, self.rpc, {REG: self.rpc}, profile=profile)
        self.assertEqual(view["request"]["lip005"]["scripts"], [WITHDRAWAL["bundle_script"]])
        with self.assertRaisesRegex(ValueError, "sidechain node"):
            pool.plan(choices, self.rpc, {REG: lambda *args: OTHER}, profile=profile)
        self.reg["proposal"] = self.reg["proposal"][:-2] + "00"
        with self.assertRaisesRegex(ValueError, "does not match"):
            pool.plan({**policy(), "profile": profile.rules}, self.rpc, {REG: self.rpc}, profile=profile)

    def test_explicit_chain_and_rpc_genesis(self):
        genesis = "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"
        network = bytes.fromhex(genesis)[::-1].hex()
        with TemporaryDirectory() as directory:
            path = Path(directory) / "candidate.json"
            choices = Path(directory) / "pool.json"
            path.write_text(json.dumps(dict(PARAMS, networkgenesis=network)), encoding="utf-8")
            argv = ["pool.py", "--chain", "main", "--profile", str(path), str(choices), "init"]
            with patch("sys.argv", argv), patch.object(pool, "client", return_value=self.rpc), \
                    self.assertRaisesRegex(ValueError, "Wrong Litecoin network"):
                pool.main()
            self.assertFalse(choices.exists())
            with patch("sys.argv", argv), patch.object(pool.subprocess, "run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = genesis.encode("ascii")
                pool.main()
                self.assertEqual(run.call_args[0][0], ["litecoin-cli", "-chain=main", "-stdin", "getblockhash"])
                self.assertEqual(run.call_args[1]["input"], b"0")
            profile = profile_config.load_profile(path)
            self.assertEqual(pool.load(choices),
                             {"networkgenesis": network, "profile": profile.rules, "registrations": {}})
            with patch("sys.argv", ["pool.py", "--chain", "main", str(choices), "inspect"]), \
                    redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
                pool.main()
            self.assertEqual(caught.exception.code, 2)

    def test_profile_change_invalidates_work(self):
        first = parse_profile(dict(PARAMS, networkgenesis=NETWORK))
        second = parse_profile(dict(PARAMS, networkgenesis=NETWORK, spacing=13))
        old = {**policy(), "profile": first.rules}
        new = {**policy(), "profile": second.rules}
        job = pool.template(pool.plan(old, self.rpc, profile=first), self.rpc)
        with self.assertRaisesRegex(ValueError, "Policy or tips changed"):
            pool.check(pool.plan(new, self.rpc, profile=second), job, "", self.rpc)
        output = StringIO()
        with patch("sys.argv", ["pool.py", "--profile", "candidate.json", "choices.json", "watch"]), \
                patch.object(pool, "client", return_value=self.rpc), patch.object(pool, "load", return_value=old), \
                patch.object(pool, "load_profile", side_effect=[first, second]), \
                patch.object(pool.time, "sleep", side_effect=[None, KeyboardInterrupt]), \
                redirect_stdout(output), self.assertRaises(KeyboardInterrupt):
            pool.main()
        issued, invalidated = map(json.loads, output.getvalue().splitlines())
        self.assertEqual(issued, job)
        self.assertIn("profile mismatch", invalidated["stop"])

    def test_independent_pools_restart_vote_and_default(self):
        self.reg["pending"] = [BUNDLE]
        with TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ("a.json", "b.json")]
            for path, vote in zip(paths, (BUNDLE, "oppose")):
                path.write_text(json.dumps(policy(vote=vote)), encoding="utf-8")
            for tip in (TIP, OTHER, TIP):
                self.info["bestblock"] = tip
                for path, name in zip(paths, ("support_script", "oppose_script")):
                    view = pool.plan(pool.load(path), self.rpc)
                    job = pool.template(view, self.rpc)
                    self.assertEqual(job["template"]["lip005"],
                                     {"scripts": [WITHDRAWAL[name]], "tip": tip, "payouts": []})
                ordinary = pool.template(pool.plan(policy(), self.rpc), self.rpc)
                self.assertNotIn("lip005", ordinary["template"])
        self.assertEqual(self.selected(vote="abstain")["scripts"], [WITHDRAWAL["abstain_script"]])
        self.info["nextactive"] = False
        self.assertEqual(pool.plan(policy(vote=BUNDLE), self.rpc)["request"], {"rules": ["segwit", "mweb"]})

    def test_approval_payment_expiry_and_slot_reuse(self):
        choices = {"vote": BUNDLE, "payout": BUNDLE}
        self.reg["pending"] = [BUNDLE]
        self.assertEqual(self.selected(**choices)["scripts"], [WITHDRAWAL["support_script"]])
        self.reg["pending"] = []  # Rejected or expired, without an authorization.
        self.assertIsNone(self.selected(**choices))
        self.reg["authorized"] = BUNDLE
        self.info.update(height=42650, bestblock=OTHER)
        self.assertIsNone(self.selected(vote=BUNDLE))
        self.assertIsNone(self.selected(payout=OTHER))
        view = pool.plan(policy(**choices), self.rpc)
        paid = pool.template(view, self.rpc)["template"]
        self.assertEqual(paid["lip005"]["scripts"], [])
        self.assertEqual(paid["lip005"]["payouts"][0]["bundle"], BUNDLE)
        changed = deepcopy(paid)
        changed["lip005"]["payouts"][0]["id"] = OTHER
        with self.assertRaisesRegex(ValueError, "changed pool instructions"):
            pool.compare(view, changed, self.rpc)
        paid["transactions"] *= 2
        with self.assertRaisesRegex(ValueError, "Payout transaction"):
            pool.compare(view, paid, self.rpc)
        self.reg["authorized"] = None
        self.info.update(height=42651, bestblock="66" * 32)
        self.assertIsNone(self.selected(**choices))
        self.reg["authorized"] = BUNDLE  # Disconnect payment.
        self.info.update(height=42650, bestblock=OTHER)
        self.assertEqual(pool.plan(policy(**choices), self.rpc), view)
        self.info["height"] = 50713
        self.assertTrue(self.selected(**choices)["payouts"])
        self.info["height"] += 1
        self.assertIsNone(self.selected(**choices))
        self.info.update(height=42649, bestblock=TIP)
        self.reg.update(pending=[BUNDLE], authorized=None)  # Disconnect approval.
        self.assertEqual(self.selected(**choices)["scripts"], [WITHDRAWAL["support_script"]])
        self.info["slots"][7] = OTHER
        self.assertIsNone(self.selected(**choices))
        self.info["slots"][7] = REG
        self.assertTrue(self.selected(**choices))

    def test_lifecycle_bound_to_opening_and_vote_id(self):
        self.info["slots"][7] = None
        opening = {**policy(), "register": {"tip": TIP, "slot": 7, "name": "Regtest"}}
        self.assertEqual(pool.plan(opening, self.rpc)["request"]["lip005"]["scripts"], [LIFE["registration_script"]])
        self.info["slots"][7] = REG
        self.assertNotIn("lip005", pool.plan(opening, self.rpc)["request"])
        self.assertEqual(self.selected(retire=TIP)["scripts"], [LIFE["retirement_script"]])
        for state, action in (("proposed", "activation"), ("active", "retirement")):
            ack = LIFE[action + "_ack_script"]
            self.reg.update(state=state, vote={"ackscript": ack, "lastvote": 8090})
            self.assertEqual(self.selected(ack=ack[-64:])["scripts"], [ack])
            self.assertIsNone(self.selected(ack=OTHER, retire=TIP))
            self.reg["vote"]["lastvote"] -= 1
            self.assertIsNone(self.selected(ack=ack[-64:]))

    def test_registration_genesis_conflict_preserves_other_choices(self):
        opening = {**policy(), "register": {"tip": TIP, "slot": 8, "name": "Another"}}
        for state in ("proposed", "active", "retiring"):
            self.reg["state"] = state
            view = pool.plan(opening, self.rpc)
            self.assertNotIn("register", view)
            self.assertNotIn("lip005", view["request"])

        self.reg["pending"] = [BUNDLE]
        opening["registrations"] = {REG: {"vote": BUNDLE}}
        view = pool.plan(opening, self.rpc)
        self.assertEqual(view["request"]["lip005"]["scripts"], [WITHDRAWAL["support_script"]])
        self.reg["proposal"] = LIFE["registration_script"].replace(pool.GENESIS, OTHER)
        self.assertTrue(pool.plan(opening, self.rpc)["register"])
        self.info["slots"][7] = None
        self.assertTrue(pool.plan(opening, self.rpc)["register"])

    def test_early_rejection_with_one_quarter_of_window_elapsed(self):
        # After 11,520 blocks, one support point leaves exactly one spare vote.
        self.info["height"] = 8090 + 11520
        self.bundle.update(score=1, approvedheight=None, lastpayout=None)
        self.info["parameters"]["maxpending"] = 1
        self.assertFalse(pool.capacity(self.rpc, REG, [BUNDLE], "abstain", self.info))
        self.assertFalse(pool.capacity(self.rpc, REG, [BUNDLE], BUNDLE, self.info))
        self.assertTrue(pool.capacity(self.rpc, REG, [BUNDLE], "oppose", self.info))

    def test_request_paging_capacity_and_order(self):
        self.page["items"] = [{"request": f"{i:064x}"} for i in range(64)] + [self.candidate]
        self.reg.update(state="retiring", pending=[BUNDLE])
        self.page["admission"] = "conditional"
        self.assertEqual(self.selected(requests=[REQUEST], vote=BUNDLE)["scripts"], [WITHDRAWAL["support_script"]])
        self.assertEqual(self.selected(requests=[REQUEST], vote="oppose")["scripts"],
                         [WITHDRAWAL["oppose_script"], WITHDRAWAL["bundle_script"]])
        self.reg["pending"] = [f"{i:064x}" for i in range(8)]
        self.assertIsNone(self.selected(requests=[REQUEST]))
        self.bundle.update(lastvote=8091, score=34558)
        self.assertEqual(self.selected(requests=[REQUEST])["scripts"], [WITHDRAWAL["bundle_script"]])
        self.page["items"] = []
        self.assertIsNone(self.selected(requests=[REQUEST]))
        self.page.update(status="stale")
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.selected(requests=[REQUEST])

    def test_multi_registration_order_and_atomic_request_set(self):
        # A second request with a distinct nonce forces a PUSHDATA2 envelope.
        terms = bytearray.fromhex(self.candidate["terms"])
        terms[32] = 1
        q = pool.hash256(b"LIP5/request" + bytes.fromhex(REG) + terms).hex()
        choices = {"vote": "abstain", "requests": sorted([q, REQUEST], reverse=True)}
        self.reg.update(pending=[BUNDLE])
        self.assertEqual(self.selected(**choices)["scripts"], [WITHDRAWAL["abstain_script"]])
        self.page["items"].append({**self.candidate, "request": q, "terms": terms.hex()})
        self.page["items"].sort(key=lambda row: row["request"])
        self.info["slots"][0] = OTHER
        both = policy()
        both["registrations"] = {OTHER: {"vote": "oppose"}, REG: choices}
        vote, rival, proposal = pool.plan(both, self.rpc)["request"]["lip005"]["scripts"]
        self.assertEqual(vote, WITHDRAWAL["abstain_script"])
        self.assertEqual(rival, WITHDRAWAL["oppose_script"].replace(REG, OTHER))
        entries = b"".join(bytes.fromhex(item["request"] + item["terms"]) for item in self.page["items"])
        body = b"LIP5\x01\x05" + bytes.fromhex(REG) + b"\x02" + entries + pack("<QQ", 2000000000, 2000000)
        self.assertEqual(bytes.fromhex(proposal), b"\x6a\x4d" + pack("<H", len(body)) + body)

    def test_watch_replaces_on_either_tip(self):
        def tick(seconds):
            if self.side != OTHER:
                self.side = OTHER
            elif self.info["bestblock"] != OTHER:
                self.info["bestblock"] = OTHER
            else:
                raise KeyboardInterrupt

        output = StringIO()
        with patch("sys.argv", ["pool.py", "choices.json", "watch"]), patch.object(pool, "client", return_value=self.rpc), \
                patch.object(pool, "load", return_value=policy(requests=[REQUEST])), patch.object(pool.time, "sleep", tick), \
                redirect_stdout(output), self.assertRaises(KeyboardInterrupt):
            pool.main()
        first, stop_side, second, stop_parent, third = map(json.loads, output.getvalue().splitlines())
        self.assertIn("stop", stop_side)
        self.assertIn("stop", stop_parent)
        self.assertEqual(first["plan"]["tip"], second["plan"]["tip"])
        self.assertNotEqual(first["plan"]["sidechains"], second["plan"]["sidechains"])
        self.assertEqual(second["plan"]["sidechains"], third["plan"]["sidechains"])
        self.assertNotEqual(second["plan"]["tip"], third["plan"]["tip"])

    def test_explicit_pin_with_empty_policy(self):
        def mainchain(method, *args):
            self.assertNotEqual(method, "getlip007info")
            return self.rpc(method, *args)

        def side(method, scope):
            self.assertEqual(method, "getlip007info")
            self.assertEqual(scope, {"registration": REG, "networkgenesis": NETWORK})
            return self.rpc(method, scope)

        def tick(seconds):
            if self.side == OTHER:
                raise KeyboardInterrupt
            self.side = OTHER

        output = StringIO()
        argv = ["pool.py", "--sidechain", REG + "=node2", "choices.json", "watch"]
        with patch("sys.argv", argv), patch.object(pool, "client", side_effect=[mainchain, side]), \
                patch.object(pool, "load", return_value=policy()), patch.object(pool.time, "sleep", tick), \
                redirect_stdout(output), self.assertRaises(KeyboardInterrupt):
            pool.main()
        first, stop, second = map(json.loads, output.getvalue().splitlines())
        self.assertIn("stop", stop)
        self.assertNotIn("lip005", first["template"])
        self.assertEqual(second["plan"]["sidechains"], {REG: OTHER})
        self.assertEqual(second["plan"]["tip"], first["plan"]["tip"])
        with self.assertRaisesRegex(ValueError, "Stale sidechain"):
            pool.fresh(first["plan"], mainchain, {REG: side})
        with self.assertRaisesRegex(ValueError, "tips changed"):
            pool.check(second["plan"], first, "", mainchain, {REG: side})

    def test_coinbase_witness_matches_template(self):
        self.info["slots"][7] = None
        view = pool.plan({**policy(), "register": {"tip": TIP, "slot": 7, "name": "Regtest"}}, self.rpc)
        job = pool.template(view, self.rpc)
        block = "00" * 4 + TIP + "00" * 44 + "01c0"
        pool.check(view, job, block, self.rpc)
        self.assertEqual(self.proposal["lip005"], job["template"]["lip005"])
        self.proposal = None

        # A replacement nonce and recomputed commitment can pass Core's proposal check.
        alternate = "6a24aa21a9ed" + pool.hash256(bytes(32) + bytes([1]) + bytes(31)).hex()
        self.coinbase["vin"][0]["txinwitness"] = ["01" + "00" * 31]
        self.coinbase["vout"] = [{"scriptPubKey": {"hex": alternate}}]
        with self.assertRaisesRegex(ValueError, "reserved value"):
            pool.check(view, job, block, self.rpc)
        del self.coinbase["vin"][0]["txinwitness"]
        self.coinbase["vout"] = []
        with self.assertRaisesRegex(ValueError, "reserved value"):
            pool.check(view, job, block, self.rpc)

        self.coinbase["vin"][0]["txinwitness"] = ["00" * 32]
        for scripts in ([], [alternate], [COMMITMENT, alternate], [COMMITMENT + "00"]):
            self.coinbase["vout"] = [{"scriptPubKey": {"hex": s}} for s in scripts]
            with self.assertRaisesRegex(ValueError, "witness commitment"):
                pool.check(view, job, block, self.rpc)
        self.assertIsNone(self.proposal)
        self.coinbase["vout"] = [{"scriptPubKey": {"hex": s}} for s in (alternate, COMMITMENT, "6a24aa21a9ed")]
        pool.check(view, job, block, self.rpc)

    def test_check_frozen_transactions_proposal_and_tips(self):
        choices = policy(requests=[REQUEST])
        view = pool.plan(choices, self.rpc)
        job = pool.template(view, self.rpc)
        job["template"].update(transactions=[{"data": "aabb"}], mweb="cc")
        block = "00" * 4 + TIP + "00" * 44 + "02c0aabb01cc"
        pool.check(view, job, block, self.rpc)
        self.assertEqual(self.proposal["lip005"], job["template"]["lip005"])
        for changed in (block[:-2], block.replace("aabb", "aa00")):
            with self.assertRaisesRegex(ValueError, "transactions"):
                pool.check(view, job, changed, self.rpc)
        self.reason = "lip005-mismatch"
        with self.assertRaisesRegex(ValueError, self.reason):
            pool.check(view, job, block, self.rpc)
        self.side = OTHER
        with self.assertRaisesRegex(ValueError, "Stale sidechain"):
            pool.template(view, self.rpc)
        refreshed = pool.plan(choices, self.rpc)
        with self.assertRaisesRegex(ValueError, "tips changed"):
            pool.check(refreshed, job, block, self.rpc)
        self.info["bestblock"] = OTHER
        with self.assertRaisesRegex(ValueError, "parent"):
            pool.template(refreshed, self.rpc)

    def test_bad_policy_and_budget(self):
        for choices in (policy(vote=True), policy(payout="yes"), policy(requests=[REQUEST, REQUEST]),
                        policy(unknown=OTHER), {**policy(), "networkgenesis": OTHER}):
            with self.assertRaises(ValueError):
                pool.plan(choices, self.rpc)
        self.info["parameters"]["maxcoinbasebytes"] = 39
        with self.assertRaisesRegex(ValueError, "budget"):
            self.selected(retire=TIP)


if __name__ == "__main__":
    unittest.main()
