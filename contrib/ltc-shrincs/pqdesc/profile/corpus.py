#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Build and restore only the fixed public Falcon v1 corpus on regtest."""

import argparse
from base64 import b64encode
from concurrent.futures import ProcessPoolExecutor
import ctypes
from hashlib import sha256
import json
import multiprocessing
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from restore import SUITES, derive, load_library  # noqa: E402
from feature_pq import FEE, VERSION  # noqa: E402
from test_framework.blocktools import create_coinbase  # noqa: E402
from test_framework.key import compute_xonly_pubkey  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut  # noqa: E402
from test_framework.script import SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash  # noqa: E402
from test_framework.script_util import program_to_witness_script  # noqa: E402

INDICES = [*range(28), 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff]
PROVIDERS = ("oqs", "bc", "go")
VALUE = 350000
DEST = program_to_witness_script(1, compute_xonly_pubkey((1).to_bytes(32, "big"))[0])
LIB = None


def paths(holdout):
    """Reserve backups 64 through 127 for a separate, fixed validation set."""
    first = 64 if holdout else 0
    return [(n, b, i) for n in range(first, first + 64) for b in (0, 1) for i in INDICES]


def backup(number):
    """Preserve the six earlier fixtures in backup zero."""
    if number == 0:
        return bytes(range(32))
    return sha256(b"Litecoin/Regtest/Falcon/Corpus/v1" + number.to_bytes(4, "big")).digest()


def initialize(path):
    global LIB
    LIB = load_library(path)


def keypair(path):
    number, branch, index = path
    return derive(LIB, backup(number), SUITES[1], branch, index)


def public(key):
    return {"pk": b64encode(key.key[1:]).decode(), "xonly": key.xonly.hex(), "program": key.program.hex()}


def original(path):
    """Return no private key material to the coordinator."""
    return public(keypair(path))


def restore(task):
    """Generate the key again in a separate run and sign a regtest spend digest."""
    path, message = task
    key = keypair(path)
    sig = ctypes.create_string_buffer(666)
    size = ctypes.c_size_t()
    digest = bytes.fromhex(message)
    if len(digest) != 32 or key.sign(sig, ctypes.byref(size), digest, 32, key.sk) or size.value != 666:
        raise ValueError("Falcon signing failed")
    return dict(public(key), sig=b64encode(sig.raw).decode())


def funding(rows):
    """Allocate a different coin for every provider and recovery path."""
    tx = create_coinbase(1)
    assert len(rows) == 4096 and VALUE * len(rows) * len(PROVIDERS) <= tx.vout[0].nValue
    tx.vout = [CTxOut(VALUE, program_to_witness_script(VERSION, bytes.fromhex(row["program"])))
               for _ in PROVIDERS for row in rows]
    tx.rehash()
    return tx


def payment(source, index):
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(source.sha256, index))]
    tx.vout = [CTxOut(VALUE - FEE, DEST)]
    return tx


def digest(source, index):
    prev = source.vout[index]
    sighash = TaprootSignatureHash(payment(source, index), [prev], SIGHASH_DEFAULT, input_index=0)
    return TaggedHash("Litecoin/Regtest/PQ/Spend", prev.scriptPubKey[2:] + sighash).hex()


def write(path, rows):
    with path.open("x", encoding="ascii", newline="\n") as out:
        json.dump(rows, out, separators=(",", ":"))
        out.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("create", "restore"))
    parser.add_argument("work", type=Path)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--holdout", action="store_true")
    parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))
    args = parser.parse_args()
    if not __debug__ or not args.oqs_lib or not 1 <= args.jobs <= 16:
        parser.error("Use assertions, a pinned liboqs 0.17.0 library and 1 to 16 workers")
    args.work.mkdir(exist_ok=True, parents=True)
    ordered = paths(args.holdout)
    with ProcessPoolExecutor(args.jobs, mp_context=multiprocessing.get_context("spawn"),
                             initializer=initialize, initargs=(args.oqs_lib,)) as pool:
        if args.mode == "create":
            rows = list(pool.map(original, ordered, chunksize=16))
        else:
            messages = json.loads((args.work / "messages.json").read_text())["oqs"]
            rows = list(pool.map(restore, zip(ordered, messages, strict=True), chunksize=16))
    assert len(rows) == len({row["program"] for row in rows}) == len(ordered)
    if args.mode == "create":
        if not args.holdout:
            scripts = b"".join(bytes.fromhex(rows[i]["program"]) for i in (0, 1, 2, 32, 33, 34))
            assert sha256(scripts).hexdigest() == "b1a3795f643d750b6ffc337c995c243c175ad29d97bb182cdb71820ec292a4e6"
        source = funding(rows)
        write(args.work / "original.json", rows)
        write(args.work / "messages.json",
              {name: [digest(source, n * len(rows) + i) for i in range(len(rows))]
               for n, name in enumerate(PROVIDERS)})
        print("Funding", source.hash, len(source.vout), "outputs")
    else:
        write(args.work / "oqs.json", rows)
    print("liboqs", args.mode, len(rows), "unique programs")


if __name__ == "__main__":
    main()
