#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover and spend ML-DSA-44 v4 outputs through PSBT v0 and v2 on regtest."""

from copy import deepcopy
import json
import os

from regtest_utils import confirm, discover, fund
from wallet import (
    CHANGE, COSIGNATURE, LEAF_COMMIT, PUBKEY, RECEIVE, SIGNATURE, XONLY,
    Payment, device, export_watch, finalize, hash256, import_watch, key_seed, sign,
)
from feature_pq import FEE
from restore import load_library
from test_framework import psbt as p
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, CTxOut
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises


# Public PQDESC vectors at 4791873 and an independent CIRCL change-branch example.
VECTORS = {
    (RECEIVE, 0): ("04359fb3240a79d20432585b272f50ceb1b71d71ee8445bf704d7eee138800dc", "tjqfw4e3"),
    (RECEIVE, 1): ("2ba62b2d156c6f90576f2f173cfe4faee2d4e354b9f8fe0c1571555541e30cc0", "trk0v8cv"),
    (CHANGE, 0): ("fda882a56ee04ad7ff65e370c5d87efa2c0695ef0ec5aa517e6c7039d4681d79", "cgv40rzx"),
}


def watch(signer):
    """Round-trip the public export without sending a seed to the coordinator."""
    data = signer.submit(export_watch).result(timeout=60)
    data = json.loads(json.dumps(data))
    invalid = deepcopy(data)
    descriptor = invalid["entries"][0]["descriptor"]
    invalid["entries"][0]["descriptor"] = descriptor[:-1] + ("q" if descriptor[-1] != "q" else "p")
    assert_raises(ValueError, import_watch, invalid)
    return import_watch(data)


def spend(coins, change=None):
    """Pay a fixed test receiver and optionally return the excess as v4 change."""
    dest = compute_xonly_pubkey((1).to_bytes(32, "big"))[0]
    value = sum(int(c["amount"] * COIN) for c in coins) - FEE
    outputs = [CTxOut(COIN if change else value, program_to_witness_script(1, dest))]
    if change:
        outputs.append(CTxOut(value - COIN, change.script))
    return Payment.plan(coins, outputs, FEE)


def changed(encoded, field):
    packet = p.PSBT.from_base64(encoded)
    value = packet.i[0].map[field]
    packet.i[0].map[field] = bytes([value[0] ^ 1]) + value[1:]
    return packet.to_base64()


def sign_with(signer, packet, plan):
    return signer.submit(sign, packet, plan).result(timeout=60)


class WalletRecovery(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)] + [[]]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def add_options(self, parser):
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))
        parser.add_argument("--restore-lib", help="Optional second build of liboqs 0.17.0")

    def check_vectors(self, lib):
        """Check the public key hashes and descriptor checksums without funding the public fixture."""
        with device(lib, bytes([1]) * 32, hybrid=False) as signer:
            data = signer.submit(export_watch).result(timeout=60)
            keys = import_watch(data)
            assert_equal(data["fingerprint"], "72cd6e84")
            for path, (digest, checksum) in VECTORS.items():
                assert_equal(hash256(keys[path].pk).hex(), digest)
                assert_equal(keys[path].descriptor(data["fingerprint"], *path)[-8:], checksum)
        self.log.info("Matched both published ML-DSA-44 paths and the independent change vector")

    def exercise(self, signer, keys, plan, version):
        """Exchange real serialized packets between the coordinator, signer and finalizer."""
        node = self.nodes[0]
        owners = {key.script: key for key in keys.values()}
        selected = [owners[out.scriptPubKey] for out in plan.spent]
        hybrid = bool(selected[0].xonly)
        packet = plan.packet(version, selected)
        assert_equal(len(node.decodepsbt(packet)["inputs"]), len(selected))
        assert_equal(node.finalizepsbt(packet)["complete"], False)
        for field in [p.PSBT_IN_WITNESS_UTXO, PUBKEY, LEAF_COMMIT] + ([XONLY] if hybrid else []):
            assert_raises(ValueError, sign_with, signer, changed(packet, field), plan)
        other = deepcopy(plan)
        other.tx.vout[0].nValue -= 1
        assert_raises(ValueError, sign_with, signer, packet, other)
        signed = sign_with(signer, packet, plan)
        assert_equal(len(node.decodepsbt(signed)["inputs"]), len(selected))
        for field in [SIGNATURE, LEAF_COMMIT] + ([COSIGNATURE] if hybrid else []):
            invalid = changed(signed, field)
            assert_raises(ValueError, finalize, invalid, plan, self.library)
            assert_equal(node.finalizepsbt(invalid)["complete"], False)
        assert_raises(ValueError, finalize, packet, plan, self.library)
        if hybrid:
            missing = p.PSBT.from_base64(signed)
            del missing.i[0].map[COSIGNATURE]
            assert_raises(ValueError, finalize, missing.to_base64(), plan, self.library)
            assert_equal(node.finalizepsbt(missing.to_base64())["complete"], False)
        final, tx = finalize(signed, plan, self.library)
        for entry in p.PSBT.from_base64(final).i:
            assert p.PSBT_IN_FINAL_SCRIPTWITNESS in entry.map
            assert not set(entry.map).intersection({SIGNATURE, COSIGNATURE, PUBKEY, XONLY, LEAF_COMMIT})
        native = node.finalizepsbt(signed, False)
        assert_equal(native["complete"], True)
        for entry in p.PSBT.from_base64(native["psbt"]).i:
            assert p.PSBT_IN_FINAL_SCRIPTWITNESS in entry.map
            assert not set(entry.map).intersection({SIGNATURE, COSIGNATURE, PUBKEY, XONLY, LEAF_COMMIT})
        for message in (signed, final, native["psbt"]):
            extracted = node.finalizepsbt(message)
            assert_equal(extracted["complete"], True)
            assert_equal(extracted["hex"], tx.serialize().hex())
            assert_equal(self.nodes[2].finalizepsbt(message)["complete"], False)
        self.log.info("ML-DSA-44%s PSBT v%d, %d in, %d out, %d vB, Core extraction matched",
                      " + Schnorr" if hybrid else "", version, len(tx.vin), len(tx.vout), tx.get_vsize())
        return tx

    def run_test(self):
        lib = self.options.oqs_lib
        if not lib:
            raise RuntimeError("Set LTC_REGTEST_OQS_LIB to liboqs 0.17.0")
        self.library = load_library(lib)
        restore_lib = self.options.restore_lib or lib
        self.check_vectors(restore_lib)
        for bad in [(), (2**31,), (-1,), (0,) * 256]:
            assert_raises(ValueError, key_seed, bytes(32), bad)
        assert_raises(ValueError, key_seed, bytes(15), (0,))
        backups = {hybrid: os.urandom(32) for hybrid in (False, True)}
        public = {}
        funding = []
        for hybrid, backup in backups.items():
            with device(lib, backup, hybrid=hybrid) as original:
                keys = watch(original)
                public[hybrid] = keys
                for key in keys.values():
                    assert_equal(self.nodes[0].validateaddress(key.address)["scriptPubKey"], key.script.hex())
                funding.extend(keys[RECEIVE, i].script for i in (0, 2, 2))
        fund(self, funding)
        payments = []
        for hybrid, backup in backups.items():
            with device(restore_lib, backup, hybrid=hybrid) as restored:
                keys = watch(restored)
                assert_equal(keys, public[hybrid])
                coins = discover(self.nodes[1], [k.script for k in keys.values()])
                assert_equal(len(coins), 3)
                assert_equal(bytes.fromhex(coins[0]["scriptPubKey"]), keys[RECEIVE, 0].script)
                for coin in coins[1:]:
                    assert_equal(bytes.fromhex(coin["scriptPubKey"]), keys[RECEIVE, 2].script)
                first = spend(coins[:1], keys[CHANGE, 0])
                packet = first.packet(0, [keys[RECEIVE, 0]])
                with device(lib, os.urandom(32), hybrid=hybrid) as wrong:
                    assert_equal(discover(self.nodes[1], [k.script for k in watch(wrong).values()]), [])
                    assert_raises(ValueError, sign_with, wrong, packet, first)
                payments.append(self.exercise(restored, keys, first, 0))
                second = spend(coins[1:], keys[CHANGE, 1])
                payments.append(self.exercise(restored, keys, second, 2))
        confirm(self, payments)
        self.log.info("Both nodes confirmed four payments after restoring past an unused receive index")

        # Each signer exits before a second cold restore discovers the two change outputs.
        sweeps = []
        for hybrid, backup in backups.items():
            with device(restore_lib, backup, hybrid=hybrid) as cold:
                keys = watch(cold)
                remaining = discover(self.nodes[1], [key.script for key in keys.values()])
                assert_equal(len(remaining), 2)
                assert_equal({c["scriptPubKey"] for c in remaining}, {keys[CHANGE, i].script.hex() for i in (0, 1)})
                sweeps.append(self.exercise(cold, keys, spend(remaining), 0 if hybrid else 2))
        confirm(self, sweeps)
        all_scripts = [key.script for keys in public.values() for key in keys.values()]
        for node in self.nodes[:2]:
            assert_equal(discover(node, all_scripts), [])
        self.library.OQS_destroy()
        self.log.info("Both nodes confirmed both cold change sweeps, no test v4 UTXOs remain")


if __name__ == "__main__":
    WalletRecovery().main()
