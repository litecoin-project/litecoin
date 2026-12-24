#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Generate and spend 36 public test keys through emulated Cortex-M4 crypto routines."""

from base64 import b64encode
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import sys

from device import Cortex, BudgetExceeded

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mnemonic_recovery import MODES, SCRIPTS_HASH, backup, isolated, public_keys, finalize
from review import reviewed_inputs
from regtest_utils import confirm, discover, fund
from restore import RECEIVE, CHANGE, KEY_BYTES
from feature_pq import FEE, HYBRID
from wallet import Payment, require
from test_framework.messages import COIN, CTxOut
from test_framework.script import TaggedHash
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


def encoded(data):
    return b64encode(data).decode("ascii")


def sign_inputs(image, mode, start, plan, inputs, kib):
    """The host supplies fixture seeds, Schnorr scalars and digests. Both signature routines run in Thumb mode."""
    root = backup("")
    result = dict(Inputs=[], Messages=[], Signatures=[])
    peak = {}
    for i, key in enumerate(inputs):
        device = Cortex(image, kib)
        path = b"Litecoin/Regtest/PQ/Restore/v1" + bytes([mode, 0]) + (start + i).to_bytes(4, "big")
        seed = hmac.digest(root, path + b"/pq", "sha512")[:KEY_BYTES[mode & 0x7f]]
        scalar = hmac.digest(root, path + b"/schnorr", "sha512")[:32] if mode & HYBRID else None
        digest = plan.digest(i, key)
        device.sign(seed, scalar, digest)
        pqkey = device.get("pk")
        xonly = device.get("xonly") if scalar else b""
        assert_equal(bytes([mode]) + pqkey, key.tagged)
        assert_equal(xonly, key.xonly)
        program = TaggedHash("Litecoin/Regtest/PQ/Key", bytes([mode]) + pqkey + xonly)
        result["Inputs"].append(dict(Public=encoded(pqkey), Xonly=encoded(xonly), Program=encoded(program)))
        result["Messages"].append(encoded(digest))
        sigs = [encoded(device.get("sig"))]
        if scalar:
            sigs.append(encoded(device.get("cosignature")))
        result["Signatures"].append(sigs)
        for stage, high in device.writes.items():
            peak[stage] = max(peak.get(stage, 0), high)
    return result, dict(kib=kib, static=device.static, code=device.code, stack=peak,
                        observed_bytes=device.static + max(peak.values()))


class ArmFixture(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)]

    def add_options(self, parser):
        parser.add_argument("--images", type=Path, required=True)
        parser.add_argument("--review", action="store_true", help="Exercise transaction review and approval")
        parser.add_argument("--report", type=Path, required=True)

    def run_test(self):
        require(__debug__, "Run with Python assertions enabled")
        keys = isolated(public_keys, os.environ["LTC_REGTEST_OQS_LIB"])
        scripts = [k.script for k in keys.values()]
        assert_equal(sha256(b"".join(scripts)).hexdigest(), SCRIPTS_HASH)
        funding = fund(self, [keys[m, RECEIVE, i].script for m in MODES for i in range(9)], COIN)
        coins = sorted(discover(self.nodes[1], scripts), key=lambda c: c["vout"])
        assert_equal(len(coins), 36)
        payments, reports = [], []
        first = 0
        for mode in MODES:
            image = self.options.images / f"suite-{mode}.elf"
            for change, size in enumerate((1, 8)):
                inputs = [keys[mode, RECEIVE, change + i] for i in range(size)]
                target = keys[mode, CHANGE, change]
                plan = Payment.plan(coins[first:first + size], [CTxOut(size * COIN - FEE, target.script)], FEE)
                failures = {}
                for budget in (24, 28, 32, 48, 64, 96):
                    try:
                        if self.options.review:
                            signed, stats = reviewed_inputs(image, mode, change, plan, inputs, budget,
                                                            funding.serialize_without_witness())
                        else:
                            signed, stats = sign_inputs(image, mode, change, plan, inputs, budget)
                        break
                    except BudgetExceeded as err:
                        failures[str(budget)] = str(err)
                else:
                    raise RuntimeError("No tested memory budget worked")
                tx = finalize(self.nodes[0], plan, inputs, signed)
                payments.append(tx)
                reports.append(dict(suite=hex(mode), inputs=size, txid=tx.hash, wtxid=tx.getwtxid(), vbytes=tx.get_vsize(),
                                    failed_kib=failures, **stats))
                self.log.info("Suite %02x, %d inputs, %d bytes observed, %d KiB passed, failed %s",
                              mode, size, stats["observed_bytes"], budget, failures)
                first += size
        confirm(self, payments)
        assert_equal(len(discover(self.nodes[1], scripts)), 8)
        report = dict(scripts_sha256=SCRIPTS_HASH, tip=self.nodes[0].getbestblockhash(),
                      review=self.options.review, payments=reports)
        self.options.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    ArmFixture().main()
