#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Migrate wallet change and an MWEB peg-out on a disposable two-node regtest chain."""

from decimal import Decimal
from pathlib import Path
import secrets
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from generate import reference  # noqa: E402
from feature_shrincs import FEE, WITNESS_VERSION, key_hash, message  # noqa: E402
from test_framework.address import program_to_witness  # noqa: E402
from test_framework.ltc_util import get_hogex_tx  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, from_hex  # noqa: E402
from test_framework.script_util import program_to_witness_script  # noqa: E402
from test_framework.test_framework import LitecoinTestFramework  # noqa: E402
from test_framework.util import assert_equal  # noqa: E402


class MigrationDemo(LitecoinTestFramework):
    def add_options(self, parser):
        parser.set_defaults(descriptors=True)
        parser.add_argument("--reference", type=Path, required=True, help="Pinned SHRINCS reference module")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestshrincs=1", "-acceptnonstdtxn=0"] for _ in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def spend(self, parent, secret, public, counter):
        """Sign one disposable output and verify the peer confirms its successor."""
        node, peer = self.nodes
        parent.rehash()
        script = program_to_witness_script(WITNESS_VERSION, key_hash(public))
        index, = [i for i, out in enumerate(parent.vout) if out.scriptPubKey == script]
        prev = parent.vout[index]
        dest = node.getnewaddress(address_type="bech32m")
        dest_script = bytes.fromhex(node.validateaddress(dest)["scriptPubKey"])
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(parent.sha256, index))]
        tx.vout = [CTxOut(prev.nValue - FEE, dest_script)]
        tx.wit.vtxinwit = [CTxInWitness()]
        digest = message(tx, [prev], 0)
        sig = self.ref.shrincs_sign(digest, b"", secret, counter, None)
        assert isinstance(sig, bytes) and self.ref.shrincs_verify(digest, sig, b"", public)
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, public]
        tx.rehash()
        raw = tx.serialize().hex()
        if counter is None:
            # A peg-out at height H is first spendable in a block at H + 6.
            result = node.testmempoolaccept([raw])[0]
            assert_equal(result["reject-reason"], "bad-txns-premature-spend-of-pegout")
            self.generate(node, 5)
        assert_equal(node.sendrawtransaction(raw), tx.hash)
        self.sync_mempools()
        self.generate(peer, 1)
        assert_equal(node.gettxout(tx.hash, 0)["confirmations"], 1)
        self.log.info("Confirmed %d-byte signature at %d WU / %d vB", len(sig), tx.get_weight(), tx.get_vsize())

    def run_test(self):
        node, peer = self.nodes
        assert_equal(node.getblockchaininfo()["chain"], "regtest")
        self.ref = reference(self.options.reference.resolve())
        shape = bytes([self.ref.FXMSS_SHAPE_UNBALANCED, 1])
        self.setup_mweb_chain(node, pegin_amount=Decimal("10"))
        self.sync_blocks()

        # A fresh key is used for exactly one signature and is never persisted.
        self.log.info("Route transparent wallet change to a fresh SHRINCS address")
        secret, public = self.ref.shrincs_keygen(secrets.token_bytes(48), shape)
        dest = program_to_witness(WITNESS_VERSION, key_hash(public))
        payment = node.send(outputs=[{node.getnewaddress(): 1}], options={"change_address": dest})
        assert payment["complete"], payment
        parent = from_hex(CTransaction(), node.gettransaction(payment["txid"])["hex"])
        self.generate(node, 1)
        self.spend(parent, secret, public, 0)

        self.log.info("Withdraw MWEB funds directly to v3 and restore from the seed")
        node.sendtoaddress(peer.getnewaddress(address_type="mweb"), 3)
        self.generate(node, 1)
        seed = secrets.token_bytes(48)
        _, public = self.ref.shrincs_keygen(seed, shape)
        dest = program_to_witness(WITNESS_VERSION, key_hash(public))
        peer.sendtoaddress(address=dest, amount=peer.getbalance(), subtractfeefromamount=True)
        self.sync_mempools()
        self.generate(node, 1)
        parent = get_hogex_tx(node)
        assert parent is not None
        secret, restored = self.ref.shrincs_keygen(seed, shape)
        assert_equal(restored, public)
        self.spend(parent, secret, restored, None)


if __name__ == "__main__":
    MigrationDemo().main()
