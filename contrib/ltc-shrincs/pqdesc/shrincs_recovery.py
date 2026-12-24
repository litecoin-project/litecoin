#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Spend the public compact fixture statelessly after an unbroadcast signature."""

from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import multiprocessing
from pathlib import Path

from regtest_utils import confirm, discover
from generate import reference
from feature_shrincs import FIXTURES, message, signed_transactions
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE
from test_framework.blocktools import COINBASE_MATURITY, create_block
from test_framework.messages import CTransaction
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# The only message ever signed statefully by the first generate.py fixture.
COMPACT_MESSAGE = bytes.fromhex("8d4cd6695dbe8aa4b4d6706df09033fcb12273bf8180e34c41c4a7914d9dd41a")


def sign_fixture(path, digest=None):
    """Use the fixed compact fixture or sign a new recovery payment without a counter."""
    ref = reference(path)
    backup = hashlib.sha384(b"Litecoin SHRINCS regtest vectors v1\x00").digest()
    sk, pk = ref.shrincs_keygen(backup, bytes([ref.FXMSS_SHAPE_UNBALANCED, 1]))
    if digest is None:
        digest = COMPACT_MESSAGE
        sig = ref.shrincs_sign(digest, b"", sk, 0, None)
    else:
        sig = ref.shrincs_sign(digest, b"", sk, None, None)
    assert isinstance(sig, bytes) and ref.shrincs_verify(digest, sig, b"", pk)
    return [sig, pk]


def device(path, digest=None):
    """Start a fresh process for each device and discard its signing state on exit."""
    with ProcessPoolExecutor(max_workers=1, mp_context=multiprocessing.get_context("spawn")) as signer:
        return signer.submit(sign_fixture, path, digest).result(timeout=180)


class LostStateRecovery(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestshrincs=1", "-acceptnonstdtxn=0"] for _ in range(2)]

    def add_options(self, parser):
        parser.add_argument("--reference", type=Path, required=True, help="Pinned SHRINCS impl/shrincs.py")

    def run_test(self):
        path = self.options.reference
        coinbase, funding, spends = signed_transactions(json.loads(FIXTURES.read_text(encoding="ascii")))
        node, peer = self.nodes
        first = create_block(int(node.getbestblockhash(), 16), coinbase, version=0x20000000)
        first.solve()
        assert_equal(node.submitblock(first.serialize().hex()), None)
        self.generatetoaddress(node, COINBASE_MATURITY - 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)
        assert_equal(node.sendrawtransaction(funding.serialize().hex()), funding.hash)
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE)

        original = spends["compact"]
        previous = funding.vout[0]
        assert_equal(message(original, [previous], 0), COMPACT_MESSAGE)
        compact = device(path)
        assert_equal(compact, original.wit.vtxinwit[0].scriptWitness.stack)
        assert_equal(len(compact[0]), 548)
        assert_equal(node.getrawmempool(), [])
        self.log.info("Device A produced the 548-byte counter-zero fixture and exited without broadcasting")

        # A scan sees only the funding output. Device B receives no signature history.
        coins = discover(peer, [previous.scriptPubKey])
        assert_equal([(c["txid"], c["vout"]) for c in coins], [(funding.hash, 0)])
        payment = CTransaction(original)
        payment.vout[0].nValue -= 10000
        digest = message(payment, [previous], 0)
        assert digest != COMPACT_MESSAGE
        recovered = device(path, digest)
        assert_equal(recovered[1], compact[1])
        assert_equal(len(recovered[0]), 5777)
        payment.wit.vtxinwit[0].scriptWitness.stack = recovered
        payment.rehash()
        assert_equal(payment.get_vsize(), 1552)
        confirm(self, [payment])
        assert_equal(discover(peer, [previous.scriptPubKey]), [])
        self.log.info("Device B restored the same key and both nodes confirmed the 5777-byte stateless signature")


if __name__ == "__main__":
    LostStateRecovery().main()
