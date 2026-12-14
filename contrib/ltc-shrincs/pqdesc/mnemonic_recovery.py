#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover public BIP39 fixtures across liboqs and Go on a private regtest chain."""

from base64 import b64decode
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import multiprocessing
import os
from pathlib import Path
from statistics import median
import subprocess

from mnemonic import Mnemonic

from regtest_utils import confirm, discover, fund
from restore import CHANGE, KEY_BYTES, RECEIVE, derive, load_library, seeded_signer
from wallet import COSIGNATURE, LEAF_COMMIT, XONLY, Payment, hash256, require
from feature_pq import FEE, HYBRID, SCHEMES, VERSION
from test_framework import psbt as p
from test_framework.messages import COIN, CTransaction, CTxInWitness, CTxOut
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# Public zero-entropy English vector from trezor/python-mnemonic, never a user backup.
WORDS = "abandon " * 23 + "art"
REFERENCE = ("bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
             "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8")
MODES = (1, 0x81, 2, 0x82)
SCRIPTS_HASH = "c23c22daeacdbe057a8b73b18befa763dbfa43e41fa24a0f26be34248667d665"


def backup(passphrase):
    """Check the official passphrase vector before using the empty-passphrase fixture."""
    english = Mnemonic("english")
    require(english.check(WORDS) and not english.check("abandon " * 24), "BIP39 checksum mismatch")
    assert_equal(english.to_seed(WORDS, "TREZOR").hex(), REFERENCE)
    seed = english.to_seed(WORDS, passphrase)
    return hmac.digest(seed, b"Litecoin/Regtest/PQ/Mnemonic/v1", "sha512")[:32]


@dataclass(frozen=True)
class Key:
    tagged: bytes
    xonly: bytes
    program: bytes

    @property
    def script(self):
        return program_to_witness_script(VERSION, self.program)

    def psbt_fields(self):
        suite = self.tagged[0] & 0x7f
        fields = {bytes([0x21, suite]): self.tagged[1:], LEAF_COMMIT: hash256(self.tagged[1:])}
        if self.xonly:
            fields[XONLY] = self.xonly
        return fields

    def compare(self, other):
        """Compare complete public keys as well as the address commitment."""
        assert_equal(b64decode(other["Public"], validate=True), self.tagged[1:])
        assert_equal(b64decode(other["Xonly"] or "", validate=True), self.xonly)
        assert_equal(b64decode(other["Program"], validate=True), self.program)


def wallet_keys(library_path, passphrase):
    """Derive ten receive and two change addresses per suite in an isolated worker."""
    library = load_library(library_path)
    root = backup(passphrase)
    keys = {}
    for mode in MODES:
        scheme = SCHEMES[(mode & 0x7f) - 1]
        for branch, count in ((RECEIVE, 10), (CHANGE, 2)):
            for index in range(count):
                if mode & HYBRID:
                    key = derive(library, root, scheme, branch, index)
                else:
                    path = b"Litecoin/Regtest/PQ/Restore/v1" + bytes([mode, branch]) + index.to_bytes(4, "big")
                    seed = hmac.digest(root, path + b"/pq", "sha512")[:KEY_BYTES[mode]]
                    key = seeded_signer(library, scheme, seed)
                keys[mode, branch, index] = key
    return keys


def public_keys(library_path, passphrase=""):
    return {path: Key(key.key, key.xonly, key.program) for path, key in wallet_keys(library_path, passphrase).items()}


def recover_change(library_path, coins):
    """Recover independently after the Go process exits, using only the public test phrase."""
    keys = wallet_keys(library_path, "")
    indexed = {coin["scriptPubKey"]: coin for coin in coins}
    require(len(indexed) == len(coins) == 8, "Unexpected change set")
    payments = []
    for mode in MODES:
        signers = [keys[mode, CHANGE, i] for i in range(2)]
        sources = [indexed[program_to_witness_script(VERSION, k.program).hex()] for k in signers]
        amounts = [int(c["amount"] * COIN) for c in sources]
        assert_equal(amounts, [COIN - FEE, 8 * COIN - FEE])
        target = program_to_witness_script(VERSION, keys[mode, RECEIVE, 9].program)
        plan = Payment.plan(sources, [CTxOut(sum(amounts) - FEE, target)], FEE)
        for i, signer in enumerate(signers):
            witness = CTxInWitness()
            witness.scriptWitness.stack = signer.witness(plan.tx, plan.spent, i)
            plan.tx.wit.vtxinwit.append(witness)
        plan.tx.rehash()
        payments.append(plan.tx)
    return payments


def isolated(job, *args):
    """Do not carry private keys or liboqs randomness callbacks between phases."""
    with ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn")) as worker:
        return worker.submit(job, *args).result(timeout=120)


def finalize(node, plan, inputs, signed):
    """Check the independently computed Go digests before giving both packet versions to Core."""
    tx = CTransaction(plan.tx)
    for field in ("Inputs", "Messages", "Signatures"):
        assert_equal(len(signed[field]), len(inputs))
    for i, key in enumerate(inputs):
        key.compare(signed["Inputs"][i])
        assert_equal(b64decode(signed["Messages"][i], validate=True), plan.digest(i, key))
        sigs = [b64decode(s, validate=True) for s in signed["Signatures"][i]]
        assert_equal(len(sigs), 2 if key.xonly else 1)
        witness = CTxInWitness()
        witness.scriptWitness.stack = [sigs[0], key.tagged]
        if key.xonly:
            witness.scriptWitness.stack.extend([sigs[1], key.xonly])
        tx.wit.vtxinwit.append(witness)
    tx.rehash()
    for version in (0, 2):
        packet = p.PSBT.from_base64(plan.packet(version, inputs))
        for entry, witness in zip(packet.i, tx.wit.vtxinwit):
            stack = witness.scriptWitness.stack
            entry.map[bytes([0x22, stack[1][0] & 0x7f])] = stack[0]
            if len(stack) == 4:
                entry.map[COSIGNATURE] = stack[2]
        assert_equal(node.finalizepsbt(packet.to_base64())["hex"], tx.serialize().hex())
        if inputs[0].xonly:
            del packet.i[-1].map[COSIGNATURE]
            assert_equal(node.finalizepsbt(packet.to_base64())["complete"], False)
    return tx


class MnemonicRecovery(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)]

    def add_options(self, parser):
        parser.add_argument("--signer", required=True, type=Path, help="Go profile executable")
        parser.add_argument("--restore-lib", help="Optional second liboqs 0.17.0 build")
        parser.add_argument("--report", type=Path, help="Write public results and raw host timings")

    def run_test(self):
        require(__debug__, "Run without Python optimization")
        lib = os.environ["LTC_REGTEST_OQS_LIB"]
        restored_lib = self.options.restore_lib or lib
        node, peer = self.nodes
        keys = isolated(public_keys, lib)
        scripts = [k.script for k in keys.values()]
        assert_equal(len(set(scripts)), 48)
        assert_equal(sha256(b"".join(scripts)).hexdigest(), SCRIPTS_HASH)
        funding = fund(self, [keys[m, RECEIVE, i].script for m in MODES for i in range(9)], COIN)
        coins = sorted(discover(peer, scripts), key=lambda c: c["vout"])
        assert_equal(len(coins), 36)
        wrong = isolated(public_keys, restored_lib, "TREZOR")
        assert_equal(discover(peer, [k.script for k in wrong.values()]), [])

        # Go receives only a txid. The fixture fixes the recipients, amounts, input order and fee.
        raw = subprocess.check_output([self.options.signer.resolve(), "--mnemonic-funding", funding.hash],
                                      stdin=subprocess.DEVNULL, timeout=300)
        responses = json.loads(raw)
        assert_equal(len(responses), 8)
        payments, results = [], []
        first = 0
        for mode in MODES:
            for change, size in enumerate((1, 8)):
                signed = responses[len(payments)]
                inputs = [keys[mode, RECEIVE, change + i] for i in range(size)]
                target = keys[mode, CHANGE, change]
                target.compare(signed["Change"])
                keys[mode, RECEIVE, 9].compare(signed["Return"])
                outputs = [CTxOut(size * COIN - FEE, target.script)]
                plan = Payment.plan(coins[first:first + size], outputs, FEE)
                tx = finalize(node, plan, inputs, signed)
                modified = CTransaction(tx)
                modified.vout[0].nValue -= 1
                rejection = node.testmempoolaccept([modified.serialize().hex()])[0]
                assert "script-verify-flag" in rejection["reject-reason"], rejection
                samples, repeats = signed["BatchNS"], signed["Repeats"]
                assert_equal(len(samples), 21)
                assert_equal(repeats * size, 256)
                require(min(samples) > 0, "Insufficient benchmark clock resolution")
                name = SCHEMES[(mode & 0x7f) - 1][1] + (" + Schnorr" if mode & HYBRID else "")
                ms = median(samples) / repeats / 1e6
                self.log.info("%s, inputs=%d, %d vB, median %.3f ms", name, size, tx.get_vsize(), ms)
                results.append(dict(mode=name, inputs=size, vsize=tx.get_vsize(), repeats=repeats,
                                    batch_ns=samples, median_ms=ms, txid=tx.hash))
                payments.append(tx)
                first += size
        confirm(self, payments)

        # A fresh worker reconstructs its own addresses before the host scans for change.
        restored = isolated(public_keys, restored_lib)
        assert_equal(restored, keys)
        change = discover(peer, [k.script for k in restored.values()])
        returns = isolated(recover_change, restored_lib, change)
        confirm(self, returns)
        unspent = discover(peer, scripts)
        assert_equal(sorted(c["scriptPubKey"] for c in unspent), sorted(keys[m, RECEIVE, 9].script.hex() for m in MODES))
        assert_equal(sum(int(c["amount"] * COIN) for c in unspent), 36 * COIN - 12 * FEE)
        self.log.info("Confirmed 8 Go payments and 4 liboqs return payments, scripts %s", SCRIPTS_HASH)
        if self.options.report:
            report = dict(scripts_sha256=SCRIPTS_HASH, payments=results, change_spends=[tx.hash for tx in returns],
                          confirmed_tip=node.getbestblockhash())
            self.options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    MnemonicRecovery().main()
