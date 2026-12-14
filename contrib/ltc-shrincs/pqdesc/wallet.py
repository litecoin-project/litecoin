# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""External ML-DSA-44 signer for disposable Litecoin v4 regtest outputs."""

from base64 import b64decode
from concurrent.futures import ProcessPoolExecutor
import ctypes
from dataclasses import dataclass
from hashlib import sha256
import hmac
import multiprocessing
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from restore import load_library, seeded_signer  # noqa: E402
from feature_pq import HYBRID, SCHEMES, VERSION  # noqa: E402
from test_framework import psbt as p  # noqa: E402
from test_framework.address import program_to_witness  # noqa: E402
from test_framework.descriptors import descsum_create  # noqa: E402
from test_framework.key import verify_schnorr  # noqa: E402
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, from_binary  # noqa: E402
from test_framework.script import SIGHASH_DEFAULT, TaggedHash, TaprootSignatureHash  # noqa: E402
from test_framework.script_util import program_to_witness_script  # noqa: E402

# PQDESC at 77f6856. The second byte of keyed fields selects ML-DSA-44.
PUBKEY = b"\x21\x01"
SIGNATURE = b"\x22\x01"
LEAF_COMMIT = 0x23
# BIP174 proprietary fields for the Litecoin-only Schnorr companion.
XONLY = b"\xfc\x06ltc-pq\x01"
COSIGNATURE = b"\xfc\x06ltc-pq\x02"
RECEIVE, CHANGE = 0, 1
PROFILE = "litecoin-regtest-v4/pqdesc-77f6856"
ML_DSA = SCHEMES[0]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def path_bytes(path):
    """Serialize a hardened-only path in the draft's big-endian order."""
    require(1 <= len(path) <= 255, "Invalid path depth")
    require(all(type(i) is int and 0 <= i < 2**31 for i in path), "Invalid path index")
    return b"".join(struct.pack(">I", i | 0x80000000) for i in path)


def key_seed(backup, path):
    """Take the first 32 HKDF-SHA256 bytes for FIPS 204 KeyGen."""
    require(len(backup) >= 16, "Backup too short")
    prk = hmac.digest(b"BIP-PQHD", backup, "sha256")
    info = b"BIP-PQHD/v0/\x01" + path_bytes(path)
    return hmac.digest(prk, info + b"\x01", "sha256")


def hash256(data):
    return sha256(sha256(data).digest()).digest()


@dataclass(frozen=True)
class PublicKey:
    """Keep the draft descriptor separate from the Litecoin v4 spending rule."""
    pk: bytes
    xonly: bytes = b""

    def __post_init__(self):
        require(len(self.pk) == ML_DSA[3], "Invalid ML-DSA-44 public key")
        require(len(self.xonly) in (0, 32), "Invalid Schnorr public key")

    @property
    def tagged_key(self):
        return bytes([1 | (HYBRID if self.xonly else 0)]) + self.pk

    @property
    def program(self):
        return TaggedHash("Litecoin/Regtest/PQ/Key", self.tagged_key + self.xonly)

    @property
    def script(self):
        return program_to_witness_script(VERSION, self.program)

    @property
    def address(self):
        return program_to_witness(VERSION, self.program)

    def descriptor(self, fingerprint, branch, index):
        origin = f"{fingerprint}/360h/{branch}h/{index}h"
        return descsum_create(f"pqlr(mldsa([{origin}]{self.pk.hex()}))")

    def psbt_fields(self):
        fields = {PUBKEY: self.pk, LEAF_COMMIT: hash256(self.pk)}
        if self.xonly:
            fields[XONLY] = self.xonly
        return fields


def import_watch(data):
    """Import checksummed public descriptors and the separate Schnorr metadata."""
    require(data["profile"] == PROFILE, "Unknown wallet profile")
    require(type(data["hybrid"]) is bool, "Invalid signing mode")
    require(re.fullmatch("[0-9a-f]{8}", data["fingerprint"]), "Invalid origin")
    keys = {}
    for entry in data["entries"]:
        branch, index = entry["branch"], entry["index"]
        path_bytes((360, branch, index))
        require(branch in (RECEIVE, CHANGE) and (branch, index) not in keys, "Invalid wallet path")
        match = re.fullmatch(r"pqlr\(mldsa\(\[[^]]+\]([0-9a-f]{2624})\)\)#[a-z0-9]{8}", entry["descriptor"])
        require(match, "Invalid descriptor")
        key = PublicKey(bytes.fromhex(match[1]), bytes.fromhex(entry["xonly"]))
        require(bool(key.xonly) == data["hybrid"], "Signing mode mismatch")
        require(key.descriptor(data["fingerprint"], branch, index) == entry["descriptor"], "Invalid origin or checksum")
        require(key.address == entry["address"], "Address mismatch")
        keys[branch, index] = key
    require(keys and len({key.script for key in keys.values()}) == len(keys), "Missing or duplicate keys")
    return keys


@dataclass
class Payment:
    """The independently approved transaction and its trusted regtest prevouts."""
    tx: CTransaction
    spent: list

    @classmethod
    def plan(cls, coins, outputs, fee):
        require(coins and outputs and fee > 0, "Invalid payment plan")
        tx = CTransaction()
        tx.vout = outputs
        spent = []
        for coin in coins:
            prev = COutPoint(int(coin["txid"], 16), coin["vout"])
            tx.vin.append(CTxIn(prev, nSequence=0xfffffffd))
            spent.append(CTxOut(int(coin["amount"] * COIN), bytes.fromhex(coin["scriptPubKey"])))
        require(len({i.prevout.serialize() for i in tx.vin}) == len(coins), "Duplicate input")
        require(all(o.nValue > 0 for o in outputs), "Invalid payment amount")
        require(sum(o.nValue for o in spent) - sum(o.nValue for o in outputs) == fee, "Unexpected fee")
        return cls(tx, spent)

    def digest(self, index, key):
        sighash = TaprootSignatureHash(self.tx, self.spent, SIGHASH_DEFAULT, input_index=index)
        return TaggedHash("Litecoin/Regtest/PQ/Spend", key.program + sighash)

    def packet(self, version, keys):
        """Encode a PSBT v0 or v2 from the same reviewed transaction."""
        require(version in (0, 2), "Unsupported PSBT version")
        require(len(keys) == len(self.spent) == len(self.tx.vin), "Incorrect input count")
        tx = self.tx
        if version == 0:
            global_map = {p.PSBT_GLOBAL_UNSIGNED_TX: tx.serialize_without_witness()}
        else:
            global_map = {
                p.PSBT_GLOBAL_VERSION: struct.pack("<I", 2),
                p.PSBT_GLOBAL_TX_VERSION: struct.pack("<i", tx.nVersion),
                p.PSBT_GLOBAL_FALLBACK_LOCKTIME: struct.pack("<I", tx.nLockTime),
            }
        psbt = p.PSBT(g=p.PSBTMap(global_map))
        psbt.version = version
        for txin, spent, key in zip(tx.vin, self.spent, keys):
            require(key.script == spent.scriptPubKey, "Input does not belong to this key")
            fields = {p.PSBT_IN_WITNESS_UTXO: spent.serialize(), **key.psbt_fields()}
            if version == 2:
                fields.update({
                    p.PSBT_IN_PREVIOUS_TXID: txin.prevout.serialize()[:32],
                    p.PSBT_IN_OUTPUT_INDEX: struct.pack("<I", txin.prevout.n),
                    p.PSBT_IN_SEQUENCE: struct.pack("<I", txin.nSequence),
                })
            psbt.i.append(p.PSBTMap(fields))
        for output in tx.vout:
            fields = {}
            if version == 2:
                fields[p.PSBT_OUT_AMOUNT] = struct.pack("<q", output.nValue)
                fields[p.PSBT_OUT_SCRIPT] = output.scriptPubKey
            psbt.o.append(p.PSBTMap(fields))
        return psbt.to_base64()


def checked_packet(encoded, approved, *, signed):
    """Accept only the exact maps emitted by this regtest profile, in any key order."""
    raw = b64decode(encoded, validate=True)
    require(__debug__, "PSBT test parser requires Python assertions")
    try:
        psbt = from_binary(p.PSBT, raw)
        require(psbt.serialize() == raw, "Noncanonical or trailing PSBT data")
        keys = [PublicKey(m.map[PUBKEY], m.map.get(XONLY, b"")) for m in psbt.i]
    except (AssertionError, KeyError, IndexError, struct.error) as error:
        raise ValueError("Malformed PSBT or missing public key") from error
    expected = p.PSBT.from_base64(approved.packet(psbt.version, keys))
    require(psbt.g.map == expected.g.map, "Unapproved transaction or metadata")
    require([m.map for m in psbt.o] == [m.map for m in expected.o], "Unapproved outputs")
    for actual, wanted, key in zip(psbt.i, expected.i, keys):
        fields = actual.map.copy()
        if signed:
            require(len(fields.pop(SIGNATURE, b"")) == ML_DSA[5], "Invalid ML-DSA-44 signature length")
            if key.xonly:
                require(len(fields.pop(COSIGNATURE, b"")) == 64, "Missing or malformed co-signature")
        require(fields == wanted.map, "Incorrect input, amount or key commitment")
    return psbt, keys


def finalize(encoded, approved, library):
    """Verify both required signatures using public information before building each witness."""
    psbt, keys = checked_packet(encoded, approved, signed=True)
    verify = library.OQS_SIG_ml_dsa_44_verify
    verify.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    verify.restype = ctypes.c_int
    tx = CTransaction(approved.tx)
    for i, (entry, key) in enumerate(zip(psbt.i, keys)):
        msg = approved.digest(i, key)
        sig = entry.map[SIGNATURE]
        require(verify(msg, len(msg), sig, len(sig), key.pk) == 0, "Invalid ML-DSA-44 signature")
        stack = [sig, key.tagged_key]
        if key.xonly:
            co = entry.map[COSIGNATURE]
            require(verify_schnorr(key.xonly, co, msg), "Invalid Schnorr co-signature")
            stack.extend([co, key.xonly])
        witness = CTxInWitness()
        witness.scriptWitness.stack = stack
        tx.wit.vtxinwit.append(witness)
        for field in (PUBKEY, SIGNATURE, LEAF_COMMIT, XONLY, COSIGNATURE):
            entry.map.pop(field, None)
        entry.map[p.PSBT_IN_FINAL_SCRIPTWITNESS] = witness.serialize()
    tx.rehash()
    return psbt.to_base64(), tx


# Only the isolated, single-threaded signer process holds the generated keys.
SIGNERS = {}
WATCH = {}


def initialize(lib, backup, hybrid, window):
    """Rebuild the receive and change window from the disposable backup alone."""
    require(not SIGNERS and 1 <= window <= 100, "Invalid discovery window")
    library = load_library(lib)
    fp = sha256(backup).hexdigest()[:8]
    entries = []
    for branch in (RECEIVE, CHANGE):
        for index in range(window):
            path = (360, branch, index)
            secret = None
            if hybrid:
                label = b"Litecoin/Regtest/PQDESC/Schnorr/v1" + path_bytes(path)
                secret = hmac.digest(backup, label, "sha512")[:32]
            signer = seeded_signer(library, ML_DSA, key_seed(backup, path), secret)
            key = PublicKey(signer.key[1:], signer.xonly)
            SIGNERS[key.script] = signer
            entries.append({"branch": branch, "index": index, "descriptor": key.descriptor(fp, branch, index),
                            "xonly": key.xonly.hex(), "address": key.address})
    WATCH.update(profile=PROFILE, hybrid=hybrid, fingerprint=fp, entries=entries)


def export_watch():
    return WATCH


def sign(encoded, approved):
    """Check the complete payment against the signer’s approved intent before signing."""
    psbt, keys = checked_packet(encoded, approved, signed=False)
    require(all(key.script in SIGNERS for key in keys), "Backup does not match all inputs")
    for i, (entry, key) in enumerate(zip(psbt.i, keys)):
        signer = SIGNERS[key.script]
        stack = signer.witness(approved.tx, approved.spent, i)
        entry.map[SIGNATURE] = stack[0]
        if key.xonly:
            entry.map[COSIGNATURE] = stack[2]
    return psbt.to_base64()


def device(lib, backup, *, hybrid=True, window=3):
    """Start a new regtest signer with no transaction history or cached keys."""
    return ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn"),
                               initializer=initialize, initargs=(lib, backup, hybrid, window))
