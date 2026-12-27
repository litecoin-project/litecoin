# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Exercise pool policy against v3 vectors and changing RPC snapshots."""

from copy import deepcopy
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import pool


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


class PoolTest(unittest.TestCase):
    def setUp(self):
        self.info = {"height": 8089, "bestblock": TIP, "nextactive": True, "slots": [None] * 256,
                     "parameters": {"approvalscore": 52600, "maxpending": 8, "maxcoinbasebytes": 65536}}
        self.info["slots"][7] = REG
        self.reg = {"state": "active", "proposal": LIFE["registration_script"], "vote": None,
                    "vaultbalance": 10**10, "pending": [], "authorized": None}
        self.coinbase = {"vin": [{"coinbase": "00", "txinwitness": ["00" * 32]}],
                         "vout": [{"scriptPubKey": {"hex": COMMITMENT}}]}
        self.bundle = {"score": 52599, "lastvote": 113290, "approvedheight": 60690, "lastpayout": 68754}
        self.side = "44" * 32
        terms = bytes.fromhex(WITHDRAWAL["bundle_script"])[74:-16]
        self.candidate = {"request": REQUEST, "terms": terms.hex(), "phase": "unbundled",
                          "cancelled": False, "reserved": 1001000000}
        self.page = {"admission": "open", "items": [self.candidate]}
        self.reason = None

    def rpc(self, method, *args):
        if method == "getblockhash":
            self.assertEqual(args, (0,))
            return bytes.fromhex(NETWORK)[::-1].hex()
        if method == "getlip005info":
            return self.info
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
            if "lip005" in request:
                job = template["lip005"] = deepcopy(request["lip005"])
                for payout in job["payouts"]:
                    payout["txid"] = bytes.fromhex(WITHDRAWAL["payout_txid"])[::-1].hex()
                    template["transactions"].append({"txid": payout["txid"], "data": WITHDRAWAL["payout_tx"]})
            return template
        self.fail(method)

    def selected(self, **choices):
        return pool.plan(policy(**choices), self.rpc)["request"].get("lip005")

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
        self.info.update(height=60690, bestblock=OTHER)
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
        self.info.update(height=60691, bestblock="66" * 32)
        self.assertIsNone(self.selected(**choices))
        self.reg["authorized"] = BUNDLE  # Disconnect payment.
        self.info.update(height=60690, bestblock=OTHER)
        self.assertEqual(pool.plan(policy(**choices), self.rpc), view)
        self.info["height"] = 68753
        self.assertTrue(self.selected(**choices)["payouts"])
        self.info["height"] += 1
        self.assertIsNone(self.selected(**choices))
        self.info.update(height=60689, bestblock=TIP)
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

    def test_request_paging_capacity_and_order(self):
        self.page["items"] = [{"request": f"{i:064x}"} for i in range(64)] + [self.candidate]
        self.reg.update(state="retiring", pending=[BUNDLE])
        self.page["admission"] = "conditional"
        self.assertEqual(self.selected(requests=[REQUEST], vote=BUNDLE)["scripts"], [WITHDRAWAL["support_script"]])
        self.assertEqual(self.selected(requests=[REQUEST], vote="oppose")["scripts"],
                         [WITHDRAWAL["oppose_script"], WITHDRAWAL["bundle_script"]])
        self.reg["pending"] = [f"{i:064x}" for i in range(8)]
        self.assertIsNone(self.selected(requests=[REQUEST]))
        self.bundle.update(lastvote=8091, score=52598)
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
