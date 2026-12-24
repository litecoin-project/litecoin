#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover six public liboqs Falcon fixtures with a fresh Bouncy Castle process."""

from base64 import b64decode, b64encode
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import subprocess

from regtest_utils import confirm, discover, fund
from feature_pq import VERSION, payment
from restore import KEYS, device, scripts
from test_framework.key import sign_schnorr, verify_schnorr
from test_framework.script import SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PUBLIC_BACKUP = bytes(range(32))
# SHA256 of the six raw liboqs programs in recovery.json at a3ff0fb, in branch/index order.
PROGRAMS_HASH = "b1a3795f643d750b6ffc337c995c243c175ad29d97bb182cdb71820ec292a4e6"


def fixture_keys():
    """Return only the public key pairs for the six funded paths."""
    return [(KEYS[2, b, i].key, KEYS[2, b, i].xonly) for b in range(2) for i in range(3)]


def public_vector(key, tx):
    """Export a confirmed spend in the Go interop fixture format."""
    prev = tx.vin[0].prevout
    return {
        "source": "Bouncy Castle Falcon + Python Schnorr",
        "funding_txid": f"{prev.hash:064x}",
        "vout": prev.n,
        "program": key.program.hex(),
        "digest": key.message.hex(),
        "witness": [b64encode(item).decode("ascii") for item in tx.wit.vtxinwit[0].scriptWitness.stack],
    }


def recover(dll, messages):
    """Pass only public digests to the second implementation."""
    proc = subprocess.run(["dotnet", str(dll)], input=json.dumps(messages), text=True,
                          capture_output=True, check=True, timeout=90)
    result = json.loads(proc.stdout)
    assert_equal(len(result), 6)
    for i, record in enumerate(result):
        assert_equal((record["branch"], record["index"]), divmod(i, 3))
    return result


class RestoredKey:
    def __init__(self, record):
        self.key = b"\x82" + b64decode(record["pk"], validate=True)
        self.xonly = b64decode(record["xonly"], validate=True)
        self.program = TaggedHash("Litecoin/Regtest/PQ/Key", self.key + self.xonly)
        assert_equal(record["program"], self.program.hex())
        path = bytes([0x82, record["branch"]]) + record["index"].to_bytes(4, "big")
        label = b"Litecoin/Regtest/PQ/Restore/v1" + path + b"/schnorr"
        self.secret = hmac.digest(PUBLIC_BACKUP, label, "sha512")[:32]

    def witness(self, tx, spent, index):
        """Derive the transaction digest before requesting the Falcon signature."""
        sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, input_index=index)
        self.message = TaggedHash("Litecoin/Regtest/PQ/Spend", self.program + sighash)
        co = sign_schnorr(self.secret, self.message)
        assert verify_schnorr(self.xonly, co, self.message)
        return [b"", self.key, co, self.xonly]


class FalconRecovery(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)]

    def add_options(self, parser):
        parser.add_argument("--falcon", type=Path, required=True, help="Built FalconRestore.dll")
        parser.add_argument("--vectors", type=Path, help="Write confirmed public witnesses to a new JSON file")
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))

    def run_test(self):
        if not self.options.oqs_lib:
            raise RuntimeError("Set LTC_REGTEST_OQS_LIB to liboqs 0.17.0")
        with device(self.options.oqs_lib, PUBLIC_BACKUP) as original:
            addresses = original.submit(scripts).result(timeout=60)
            public_keys = original.submit(fixture_keys).result(timeout=60)
            expected = [addresses[2, b, i] for b in range(2) for i in range(3)]
            coinbase = fund(self, expected)

        # The original signer has exited. No stored script or key goes to the replacement.
        records = recover(self.options.falcon, [])
        keys = [RestoredKey(record) for record in records]
        assert_equal([(k.key, k.xonly) for k in keys], public_keys)
        assert_equal(sha256(b"".join(k.program for k in keys)).hexdigest(), PROGRAMS_HASH)
        restored = [program_to_witness_script(VERSION, k.program) for k in keys]
        assert_equal(restored, expected)
        found = discover(self.nodes[1], restored)
        assert_equal([(c["txid"], c["vout"]) for c in found], [(coinbase.hash, i) for i in range(6)])
        self.log.info("Bouncy Castle reproduced all six liboqs Falcon + Schnorr scripts from the public fixture")
        txs = [payment(coinbase, [i], [key], 1) for i, key in enumerate(keys)]
        signed = recover(self.options.falcon, [key.message.hex() for key in keys])
        for before, record, tx in zip(records, signed, txs):
            sig = b64decode(record.pop("sig"), validate=True)
            assert_equal(len(sig), 666)
            assert_equal(record, {k: v for k, v in before.items() if k != "sig"})
            tx.wit.vtxinwit[0].scriptWitness.stack[0] = sig
            tx.rehash()
            assert_equal(tx.get_vsize(), 512)
        confirm(self, txs)
        assert_equal(discover(self.nodes[1], restored), [])
        if self.options.vectors:
            vectors = [public_vector(key, tx) for key, tx in zip(keys, txs)]
            with self.options.vectors.open("x", encoding="ascii", newline="\n") as out:
                json.dump(vectors, out, indent=2)
                out.write("\n")
        self.log.info("Confirmed six 512 vB hybrid payments on both nodes using restored Falcon keys")


if __name__ == "__main__":
    FalconRecovery().main()
