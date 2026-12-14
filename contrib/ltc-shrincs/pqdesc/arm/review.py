# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Exercise the bounded review protocol in a single emulated device per transaction."""

from base64 import b64encode
import hmac
import os
import struct
from time import perf_counter_ns

from device import Cortex
from mnemonic_recovery import backup
from restore import KEY_BYTES
from feature_pq import FEE, HYBRID, VERSION
from test_framework.address import program_to_witness
from test_framework.messages import COIN
from test_framework.util import assert_equal


def frame(parent, tx):
    """The review mailbox does not contain a host-supplied digest or approval flag."""
    return struct.pack("<H", len(parent)) + parent + struct.pack("<H", len(tx)) + tx


def load(device, payload):
    device.put("packet", payload)
    device.put("packet_length", struct.pack("<I", len(payload)))


def decline(device, command):
    device.run(command, declined=True)
    for field in ("sig", "cosignature"):
        if field in device.syms:
            assert not any(device.get(field)), "Signature released after refusal"


def negatives(device, parent, tx):
    """Exercise rejected requests and stale confirmations before every valid spend."""
    original = frame(parent, tx)
    load(device, original)
    decline(device, "sign_next")
    device.run("begin_review")
    decline(device, "sign_next")
    device.run("begin_review")
    device.run("reject")
    decline(device, "approve")
    decline(device, "sign_next")
    device.run("begin_review")
    device.run("approve")
    device.run("reject")
    decline(device, "sign_next")

    # The supplied parent must hash to every input. An altered destination after review
    # requires a new approval, even when it would be valid in a new transaction.
    changed = bytearray(original)
    changed[-5] ^= 1
    device.run("begin_review")
    load(device, bytes(changed))
    decline(device, "approve")
    for offset in (-5, -47, 2 + len(parent) - 46, 4 + len(parent) + 5):
        load(device, original)
        device.run("begin_review")
        device.run("approve")
        altered = bytearray(original)
        altered[offset] ^= 1
        load(device, bytes(altered))
        decline(device, "sign_next")
        load(device, original)
        decline(device, "sign_next")

    malformed = [original[:-1], original + b"\x00", frame(parent[:-1], tx)]
    for offset in (0, 4, 5, 41, 42, -48, -39, -38, -37, -1):
        changed = bytearray(tx)
        changed[offset] ^= 1
        malformed.append(frame(parent, changed))
    for value in (0, 1, 0xffffffffffffffff):
        malformed.append(frame(parent, tx[:-47] + struct.pack("<Q", value) + tx[-39:]))
    if tx[4] > 1:
        malformed.append(frame(parent, tx[:46] + tx[5:46] + tx[87:]))
    for bad in malformed:
        load(device, bad)
        decline(device, "begin_review")
        decline(device, "approve")
    return len(malformed)


def supply(device, mode, root, index):
    path = b"Litecoin/Regtest/PQ/Restore/v1" + bytes([mode, 0]) + index.to_bytes(4, "big")
    device.put("key_input", hmac.digest(root, path + b"/pq", "sha512")[:KEY_BYTES[mode & 0x7f]])
    device.put("entropy", os.urandom(160))
    if mode & HYBRID:
        device.put("scalar", hmac.digest(root, path + b"/schnorr", "sha512")[:32])


def reviewed_inputs(image, mode, start, plan, inputs, kib, parent):
    """Compare every display field and signature digest against independent host calculations."""
    device = Cortex(image, kib)
    root = backup("")
    tx = plan.tx.serialize_without_witness()
    payload = frame(parent, tx)
    cases = negatives(device, parent, tx)
    target = plan.tx.vout[0]
    value = f"{target.nValue // COIN}.{target.nValue % COIN:08d}"
    fee = f"{FEE // COIN}.{FEE % COIN:08d}"
    addr = program_to_witness(VERSION, bytes(target.scriptPubKey[2:]))
    expected = f"REGTEST\nSend {value} LTC\nFee {fee} LTC\nInputs {len(inputs)}\nTo {addr}\nApprove or reject"
    load(device, payload)
    device.run("begin_review")
    device.run("approve")
    supply(device, mode, root, 9)
    decline(device, "sign_next")

    # Once the first input is signed, a changed request must invalidate the entire approval.
    if len(inputs) > 1:
        device.run("begin_review")
        device.run("approve")
        supply(device, mode, root, start)
        device.run("sign_next")
        load(device, payload[:-5] + bytes([payload[-5] ^ 1]) + payload[-4:])
        supply(device, mode, root, start + 1)
        decline(device, "sign_next")
        load(device, payload)
        decline(device, "sign_next")

    before = perf_counter_ns()
    device.run("begin_review")
    review_ns = perf_counter_ns() - before
    screen = device.get("screen").split(b"\0", 1)[0].decode("ascii")
    assert_equal(screen, expected)
    device.run("approve")
    signed = dict(Inputs=[], Messages=[], Signatures=[])
    elapsed = []

    def encoded(name):
        return b64encode(device.get(name)).decode("ascii")

    for i, key in enumerate(inputs):
        supply(device, mode, root, start + i)
        before = perf_counter_ns()
        device.run("sign_next")
        elapsed.append(perf_counter_ns() - before)
        assert_equal(device.get("digest"), plan.digest(i, key))
        assert_equal(device.get("pk"), key.tagged[1:])
        xonly = encoded("xonly") if key.xonly else ""
        signed["Inputs"].append(dict(Public=encoded("pk"), Xonly=xonly,
                                     Program=b64encode(key.program).decode("ascii")))
        signed["Messages"].append(encoded("digest"))
        signed["Signatures"].append([encoded("sig")] + ([encoded("cosignature")] if key.xonly else []))
    decline(device, "sign_next")
    decline(device, "approve")
    return signed, dict(kib=kib, static=device.static, code=device.code, stack=device.writes,
                        observed_bytes=device.static + max(device.writes.values()), screen=screen,
                        malformed=cases, emulator_review_ns=review_ns, emulator_input_ns=elapsed)
