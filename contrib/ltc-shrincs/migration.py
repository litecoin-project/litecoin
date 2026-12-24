#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Disposable external wallet for transparent Litecoin regtest migration experiments."""

from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import hmac
import json
import multiprocessing
import os
import sqlite3

from discovery import checked_coins
from groups import GROUP, first_in_run, group_proof, hybrid_script
from restore import CHANGE, RECEIVE, SUITES, VERSION, derive, load_library
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import SIGHASH_DEFAULT, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script
from test_framework.util import assert_equal

# Each policy is (witness version, algorithm). Only approved hybrids can receive change.
TAPROOT = (1, 0)
TARGETS = ((GROUP, 1), (GROUP, 2))
POLICIES = (TAPROOT, (VERSION, 1), (VERSION, 2)) + TARGETS
PROFILE = "Litecoin/Regtest/Migration/v1"
LIMIT = 16
MIN_OUTPUT = 100000
KEYS = {}


def fixture():
    """Keep the secret in memory and persist only public wallet metadata."""
    return {"seed": os.urandom(32), "profile": PROFILE, "network": "regtest", "policies": POLICIES, "limit": LIMIT}


def validate(record):
    """Require the complete recovery scope before deriving any keys."""
    if (record["profile"], record["network"], record["policies"], record["limit"]) != (
            PROFILE, "regtest", POLICIES, LIMIT) or len(record["seed"]) != 32:
        raise ValueError("Incomplete test backup")


def initialize(lib, record):
    """Derive all historical policies in a fresh single-threaded signer."""
    validate(record)
    library = load_library(lib)
    seed = record["seed"]
    for policy in POLICIES:
        version, suite = policy
        for branch in (RECEIVE, CHANGE):
            for index in range(LIMIT):
                path = (policy, branch, index)
                if policy == TAPROOT:
                    secret = hmac.digest(seed, PROFILE.encode() + b"/taproot" + bytes([branch, index]), "sha256")
                    public = compute_xonly_pubkey(secret)[0]
                    if public is None:
                        raise ValueError("Invalid fixture scalar")
                    KEYS[path] = (program_to_witness_script(1, public), secret)
                else:
                    root = seed if version == VERSION else hmac.digest(seed, PROFILE.encode() + b"/v5", "sha256")
                    key = derive(library, root, SUITES[suite - 1], branch, index)
                    KEYS[path] = (hybrid_script(key, version), key)


def public_scripts():
    return {path: bytes(script) for path, (script, _) in KEYS.items()}


def device(lib, record):
    validate(record)
    return ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"),
                               initializer=initialize, initargs=(lib, record))


def transaction(coins, outputs):
    """Create the exact transaction shape before asking for signatures."""
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), c["vout"]), nSequence=0xfffffffd) for _, c in coins]
    tx.vout = outputs
    tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
    spent = [CTxOut(int(c["amount"] * COIN), bytes.fromhex(c["scriptPubKey"])) for _, c in coins]
    return tx, spent


def estimate(coins, outputs):
    """Serialize fixed-size dummy witnesses and apply the regtest sigop floor."""
    tx, spent = transaction(coins, outputs)
    cost = 0
    for i, ((policy, _, _), _) in enumerate(coins):
        version, suite = policy
        if policy == TAPROOT:
            stack = [bytes(64)]
        elif version == GROUP and not first_in_run(spent, i):
            stack = []
            cost += 1
        else:
            scheme = SUITES[suite - 1]
            stack = [bytes(scheme[5]), bytes(1 + scheme[3]), bytes(64), bytes(32)]
            cost += 33
        tx.wit.vtxinwit[i].scriptWitness.stack = stack
    return tx.get_vsize(), max(tx.get_vsize(), 5 * cost)


def signed(coins, change, payment, fee, rate):
    """Recheck keys, recipient, change and actual fee inside the isolated signer."""
    if change[0] not in TARGETS or change[1] != CHANGE or not 1 <= rate <= 100:
        raise ValueError("Unsupported migration policy")
    total = sum(int(c["amount"] * COIN) for _, c in coins)
    outputs = [CTxOut(payment[0], payment[1])] if payment else []
    value = total - fee - sum(o.nValue for o in outputs)
    if value < MIN_OUTPUT:
        raise ValueError("Insufficient change")
    outputs.append(CTxOut(value, KEYS[change][0]))
    weight_size, relay_size = estimate(coins, outputs)
    if fee != rate * relay_size:
        raise ValueError("Fee mismatch")
    tx, spent = transaction(coins, outputs)
    for i, (path, _) in enumerate(coins):
        script, key = KEYS[path]
        if spent[i].scriptPubKey != script:
            raise ValueError("Input ownership mismatch")
        if path[0] == TAPROOT:
            digest = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=i)
            stack = [sign_schnorr(key, digest)]
        elif path[0][0] == VERSION:
            stack = key.witness(tx, spent, i)
        elif first_in_run(spent, i):
            stack = group_proof(tx, spent, i, key)
        else:
            continue
        tx.wit.vtxinwit[i].scriptWitness.stack = stack
    tx.rehash()
    assert_equal(tx.get_vsize(), weight_size)
    return tx.hash, tx.serialize().hex()


def fingerprint(plan):
    return sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()


class Wallet:
    """Discover coins and journal approved sweeps on a short, unpruned test chain."""

    def __init__(self, node, signer, database, birth):
        if node.getblockchaininfo()["chain"] != "regtest" or not __debug__:
            raise RuntimeError("Enable assertions on a disposable regtest node")
        self.node = node
        self.signer = signer
        self.birth = birth
        self.scripts = signer.submit(public_scripts).result(timeout=180)
        self.paths = {script.hex(): path for path, script in self.scripts.items()}
        assert_equal(len(self.paths), len(POLICIES) * LIMIT * 2)
        self.db = sqlite3.connect(database, isolation_level=None, timeout=1)
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS wallet (id INTEGER PRIMARY KEY, identity TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS journal (txid TEXT PRIMARY KEY, raw TEXT, destination TEXT UNIQUE)")
        identity = fingerprint([PROFILE, birth, sorted(self.paths)])
        self.db.execute("INSERT OR IGNORE INTO wallet VALUES (1, ?)", (identity,))
        if self.db.execute("SELECT identity FROM wallet").fetchone()[0] != identity:
            self.db.close()
            raise ValueError("Different wallet or scan range")

    @contextmanager
    def locked(self):
        """Serialize decisions from competing wallet sessions sharing this journal."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def snapshot(self):
        """Check confirmed history, pending spends and current UTXOs at a stable tip."""
        node = self.node
        tip = node.getbestblockhash()
        if self.birth < 1 or self.birth > node.getblockcount():
            raise ValueError("Insufficient chain history")
        pool = set(node.getrawmempool())
        seen, confirmed = set(), set()
        for height in range(self.birth, node.getblockcount() + 1):
            block = node.getblock(node.getblockhash(height), 2)
            for tx in block["tx"]:
                confirmed.add(tx["txid"])
                seen.update(out["scriptPubKey"]["hex"] for out in tx["vout"])
        result = node.scantxoutset("start", [f"raw({script})" for script in self.paths])
        coins = checked_coins(result, self.paths, tip)
        pending = {}
        for txid in pool:
            tx = node.getrawtransaction(txid, True)
            scripts = {out["scriptPubKey"]["hex"] for out in tx["vout"]}
            seen.update(scripts)
            if not scripts.isdisjoint(self.paths):
                pending[txid] = ("external", None)
            for vin in tx["vin"]:
                if coins.pop((vin.get("txid"), vin.get("vout")), None):
                    pending[txid] = ("external", None)
        if node.getbestblockhash() != tip or pool != set(node.getrawmempool()):
            raise ValueError("Chain or mempool changed during scan")
        for txid, raw, destination in self.db.execute("SELECT txid, raw, destination FROM journal"):
            seen.add(destination)
            if txid not in confirmed:
                pending[txid] = ("mempool" if txid in pool else "unconfirmed", raw)
        return tip, coins, seen, pending

    def preview(self, target, rate, payment=None):
        """Quote a sweep of retired policies, optionally paying one test recipient."""
        if target not in TARGETS or type(rate) is not int or not 1 <= rate <= 100:
            raise ValueError("Unsupported target or rate")
        if payment is not None and (len(payment) != 2 or type(payment[0]) is not int or payment[0] < MIN_OUTPUT or
                                    len(payment[1]) != 34 or payment[1][:2] != b"\x51\x20"):
            raise ValueError("Invalid test payment")
        tip, found, seen, pending = self.snapshot()
        if pending:
            raise ValueError("Resolve the pending migration first")
        coins = sorted((item for item in found.values() if item[0][0] != target),
                       key=lambda item: (item[0], item[1]["txid"], item[1]["vout"]))
        if not coins:
            return None, []
        change = next((p for p, s in self.scripts.items() if p[:2] == (target, CHANGE) and s.hex() not in seen), None)
        if change is None:
            raise ValueError("Exhausted backed-up change range")
        script = self.scripts[change]
        outputs = [CTxOut(payment[0], payment[1])] if payment else []
        outputs.append(CTxOut(0, script))
        vsize, policy = estimate(coins, outputs)
        total = sum(int(c["amount"] * COIN) for _, c in coins)
        fee = rate * policy
        value = total - fee - (payment[0] if payment else 0)
        if value < MIN_OUTPUT or policy > 100000:
            raise ValueError("Insufficient value or oversized sweep")
        plan = {"tip": tip, "target": target, "change": change, "script": script.hex(), "rate": rate,
                "payment": [payment[0], payment[1].hex()] if payment else None,
                "inputs": [(c["txid"], c["vout"], path, int(c["amount"] * COIN)) for path, c in coins],
                "total": total, "change_value": value, "fee": fee, "vsize": vsize, "policy_vsize": policy}
        return plan, coins

    def prepare(self, target, rate, approved, payment=None):
        """Rebuild the approved plan, preflight it and commit before broadcast."""
        with self.locked():
            plan, coins = self.preview(target, rate, payment)
            if not plan or fingerprint(plan) != approved:
                raise ValueError("Plan changed or approval missing")
            txid, raw = self.signer.submit(signed, coins, plan["change"], payment, plan["fee"], rate).result(timeout=180)
            result = self.node.testmempoolaccept([raw])[0]
            if not result["allowed"] or self.node.getbestblockhash() != plan["tip"]:
                raise ValueError("Preflight failed or tip changed")
            assert_equal(result["txid"], txid)
            assert_equal(result["vsize"], plan["policy_vsize"])
            assert_equal(int(result["fees"]["base"] * COIN), plan["fee"])
            self.db.execute("INSERT INTO journal VALUES (?, ?, ?)", (txid, raw, plan["script"]))
        return txid

    def resume(self):
        """Reconcile the journal and relay identical bytes only if still valid."""
        with self.locked():
            _, _, _, pending = self.snapshot()
            if not pending:
                return "confirmed" if self.db.execute("SELECT 1 FROM journal LIMIT 1").fetchone() else "idle"
            if len(pending) != 1:
                raise ValueError("Multiple pending migrations require review")
            txid, (state, raw) = next(iter(pending.items()))
            if state == "external":
                raise ValueError("Untracked wallet activity requires review")
            if state == "mempool":
                return state
            result = self.node.testmempoolaccept([raw])[0]
            if not result["allowed"] or result["txid"] != txid:
                raise ValueError("Journal conflicts with the current chain")
            assert_equal(self.node.sendrawtransaction(raw), txid)
            return "relayed"
