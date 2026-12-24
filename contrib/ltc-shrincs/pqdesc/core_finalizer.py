#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Finalize all three experimental v4 signature suites through Core PSBT on regtest."""

import os
import struct
from hashlib import sha256

from regtest_utils import confirm, fund
from restore import load_library
from feature_pq import FEE, SCHEMES, Signer
from test_framework import psbt as p
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

LEAF = 0x23
XONLY = b"\xfc\x06ltc-pq\x01"
COSIGNATURE = b"\xfc\x06ltc-pq\x02"


def packet(tx, spent, signer, stack, version):
    """Encode signed v0 or v2 input maps with a complete trusted previous output."""
    if version == 0:
        globals_ = {p.PSBT_GLOBAL_UNSIGNED_TX: tx.serialize_without_witness()}
    else:
        globals_ = {
            p.PSBT_GLOBAL_VERSION: struct.pack("<I", 2),
            p.PSBT_GLOBAL_TX_VERSION: struct.pack("<i", tx.nVersion),
            p.PSBT_GLOBAL_FALLBACK_LOCKTIME: struct.pack("<I", tx.nLockTime),
        }
    result = p.PSBT(g=p.PSBTMap(globals_))
    result.version = version
    suite = signer.key[0] & 0x7f
    fields = {
        p.PSBT_IN_WITNESS_UTXO: spent.serialize(),
        bytes([0x21, suite]): signer.key[1:],
        bytes([0x22, suite]): stack[0],
        LEAF: sha256(sha256(signer.key[1:]).digest()).digest(),
    }
    if signer.xonly:
        fields[XONLY] = signer.xonly
        fields[COSIGNATURE] = stack[2]
    if version == 2:
        prevout = tx.vin[0].prevout
        fields.update({
            p.PSBT_IN_PREVIOUS_TXID: prevout.serialize()[:32],
            p.PSBT_IN_OUTPUT_INDEX: struct.pack("<I", prevout.n),
            p.PSBT_IN_SEQUENCE: struct.pack("<I", tx.vin[0].nSequence),
        })
    result.i.append(p.PSBTMap(fields))
    result.o.append(p.PSBTMap({} if version == 0 else {
        p.PSBT_OUT_AMOUNT: struct.pack("<q", tx.vout[0].nValue),
        p.PSBT_OUT_SCRIPT: tx.vout[0].scriptPubKey,
    }))
    return result


class CoreFinalizer(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)] + [[]]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def add_options(self, parser):
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))

    def run_test(self):
        if not self.options.oqs_lib:
            raise RuntimeError("Set LTC_REGTEST_OQS_LIB to liboqs 0.17.0")
        library = load_library(self.options.oqs_lib)
        signers = [Signer(library, scheme, hybrid) for scheme in SCHEMES for hybrid in (False, True)]
        coinbase = fund(self, [program_to_witness_script(4, signer.program) for signer in signers])
        destination = compute_xonly_pubkey((1).to_bytes(32, "big"))[0]
        payments = []
        for i, signer in enumerate(signers):
            spent = coinbase.vout[i]
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(coinbase.sha256, i))]
            tx.vout = [CTxOut(spent.nValue - FEE, program_to_witness_script(1, destination))]
            tx.wit.vtxinwit = [CTxInWitness()]
            stack = signer.witness(tx, [spent], 0)
            tx.wit.vtxinwit[0].scriptWitness.stack = stack
            tx.rehash()
            node = self.nodes[0]
            for version in (0, 2):
                encoded = packet(tx, spent, signer, stack, version).to_base64()
                assert_equal(node.finalizepsbt(encoded)["hex"], tx.serialize().hex())
                finalized = node.finalizepsbt(encoded, False)
                assert_equal(finalized["complete"], True)
                assert p.PSBT_IN_FINAL_SCRIPTWITNESS in p.PSBT.from_base64(finalized["psbt"]).i[0].map
                assert_equal(self.nodes[2].finalizepsbt(encoded)["complete"], False)
                fields = (bytes([0x21, signer.key[0] & 0x7f]), bytes([0x22, signer.key[0] & 0x7f]), LEAF)
                for field in fields + ((COSIGNATURE,) if signer.xonly else ()):
                    changed = p.PSBT.from_base64(encoded)
                    value = changed.i[0].map[field]
                    changed.i[0].map[field] = bytes([value[0] ^ 1]) + value[1:]
                    assert_equal(node.finalizepsbt(changed.to_base64())["complete"], False)
                for field in (fields[0], fields[1], LEAF) + ((COSIGNATURE,) if signer.xonly else ()):
                    missing = p.PSBT.from_base64(encoded)
                    del missing.i[0].map[field]
                    assert_equal(node.finalizepsbt(missing.to_base64())["complete"], False)
                short = p.PSBT.from_base64(encoded)
                short.i[0].map[LEAF] = short.i[0].map[LEAF][:-1]
                assert_equal(node.finalizepsbt(short.to_base64())["complete"], False)
                ambiguous = p.PSBT.from_base64(encoded)
                other = 1 if signer.key[0] & 0x7f != 1 else 2
                ambiguous.i[0].map[bytes([0x21, other])] = b"\x00"
                assert_equal(node.finalizepsbt(ambiguous.to_base64())["complete"], False)
                self.log.info("%s PSBT v%d finalized, %d vB", signer.name, version, tx.get_vsize())
            payments.append(tx)
        confirm(self, payments)
        library.OQS_destroy()


if __name__ == "__main__":
    CoreFinalizer().main()
