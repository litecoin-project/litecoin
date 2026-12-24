#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Recover v4 hybrid deposits and rotate the keys through a Core descriptor wallet."""

from base64 import b64decode
import csv
from dataclasses import dataclass
import os
from pathlib import Path

from regtest_utils import confirm, discover, fund
import restore
from migration import estimate
from restore import CHANGE, RECEIVE, VERSION
from wallet import COSIGNATURE, LEAF_COMMIT, XONLY, Payment, hash256, require
from test_framework import psbt as p
from test_framework.address import ADDRESS_BCRT1_P2WSH_OP_TRUE, program_to_witness
from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, CTransaction, CTxInWitness, CTxOut
from test_framework.script_util import program_to_witness_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises, assert_raises_rpc_error

RATE = 10
ML, FALCON = 1, 2


@dataclass(frozen=True)
class WatchKey:
    """An isolated signer exports only public material."""
    bundle: bytes
    program: bytes

    def psbt_fields(self):
        pk = self.bundle[1:-32]
        return {bytes([0x21, self.bundle[0] & 0x7f]): pk, LEAF_COMMIT: hash256(pk), XONLY: self.bundle[-32:]}

    @property
    def script(self):
        return program_to_witness_script(VERSION, self.program)

    @property
    def address(self):
        return program_to_witness(VERSION, self.program)


def export_keys():
    return {path: WatchKey(key.key + key.xonly, key.program) for path, key in restore.KEYS.items()}


def sign_migration(encoded, coins, destination, fee, version):
    """Rebuild the approved payment using trusted coins and a local destination path."""
    keys = export_keys()
    outputs = [CTxOut(sum(int(c["amount"] * COIN) for c in coins) - fee, keys[destination].script)]
    approved = Payment.plan(coins, outputs, fee)
    packet = p.PSBT.from_base64(encoded)
    require(packet.to_base64() == encoded and packet.version == version, "Invalid migration PSBT")
    require(len(packet.i) == len(coins) and len(packet.o) == 1, "Unexpected input or output count")
    owners = {key.script: path for path, key in keys.items()}
    require(all(out.scriptPubKey in owners for out in approved.spent), "Unknown source key")
    paths = [owners[out.scriptPubKey] for out in approved.spent]
    signers = [restore.KEYS[path] for path in paths]
    require(destination not in paths, "Destination also used as input")
    selected = [(((VERSION, suite), branch, index), coin) for (suite, branch, index), coin in zip(paths, coins)]
    _, relay_size = estimate(selected, outputs)
    require(fee == RATE * relay_size, "Unapproved migration fee")

    # Compare every field before invoking either signer, including outpoints and amounts.
    expected = p.PSBT.from_base64(approved.packet(version, [keys[path] for path in paths]))
    require(packet.g.map == expected.g.map and packet.o[0].map == expected.o[0].map, "Unapproved migration")
    require(all(a.map == b.map for a, b in zip(packet.i, expected.i)), "Unexpected input data")
    tx = CTransaction(approved.tx)
    for i, signer in enumerate(signers):
        stack = signer.witness(approved.tx, approved.spent, i)
        packet.i[i].map[bytes([0x22, paths[i][0]])] = stack[0]
        packet.i[i].map[COSIGNATURE] = stack[2]
        witness = CTxInWitness()
        witness.scriptWitness.stack = stack
        tx.wit.vtxinwit.append(witness)
    tx.rehash()
    return packet.to_base64(), tx


class MigrationWallet(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0"] for _ in range(2)] + [[]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_sqlite()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def add_options(self, parser):
        parser.add_argument("--oqs-lib", default=os.environ.get("LTC_REGTEST_OQS_LIB"))
        parser.add_argument("--restore-lib", help="Second liboqs 0.17.0 build")
        parser.add_argument("--report", type=Path, help="Record confirmed sizes and PSBT lengths")

    def import_keys(self, name, keys):
        """Create a fresh SQLite wallet and rescan using checksummed public scripts."""
        node = self.nodes[0]
        node.createwallet(wallet_name=name, disable_private_keys=True, blank=True, descriptors=True)
        watch = node.get_wallet_rpc(name)
        requests = []
        for key in keys.values():
            info = node.getregtestpqinfo(key.bundle.hex())
            assert_equal(info["address"], key.address)
            assert_equal(info["descriptor"], descsum_create(f"raw({key.script.hex()})"))
            requests.append({"desc": info["descriptor"], "timestamp": 0})
        results = watch.importdescriptors(requests)
        assert_equal(len(results), len(keys))
        assert all(result["success"] for result in results), results
        return watch

    def rotate(self, wallet, signer, keys, sources, destination, count):
        """Review both PSBT versions and broadcast only one signed transaction."""
        node, peer = self.nodes[:2]
        target = keys[destination]
        bundles = [keys[path].bundle.hex() for path in sources]
        coins = discover(peer, [keys[path].script for path in sources])
        coins.sort(key=lambda c: (bytes.fromhex(c["txid"])[::-1], c["vout"]))
        assert_equal(len(coins), count)
        total = sum(int(c["amount"] * COIN) for c in coins)
        starting_pool = node.getrawmempool()
        rows = []
        for version in (0, 2):
            proposal = wallet.walletcreatepqmigrationpsbt(bundles, target.bundle.hex(), RATE, version)
            assert_equal(proposal["inputs"], count)
            assert_equal(proposal["address"], target.address)
            fee = int(proposal["fee"] * COIN)
            assert_equal(fee, RATE * proposal["vsize"])
            assert_equal(int(proposal["amount"] * COIN), total - fee)
            unsigned = proposal["psbt"]
            assert_equal(node.finalizepsbt(unsigned)["complete"], False)
            assert_equal(wallet.walletcreatepqmigrationpsbt(bundles[::-1], target.bundle.hex(), RATE, version), proposal)
            changed = p.PSBT.from_base64(unsigned)
            changed.i[0].map[p.PSBT_IN_WITNESS_UTXO] = bytes(8) + changed.i[0].map[p.PSBT_IN_WITNESS_UTXO][8:]
            for packet, expected_fee in ((changed.to_base64(), fee), (unsigned, fee + 1)):
                job = signer.submit(sign_migration, packet, coins, destination, expected_fee, version)
                assert_raises(ValueError, job.result, timeout=60)
            wrong_target = (destination[0], RECEIVE, 1)
            job = signer.submit(sign_migration, unsigned, coins, wrong_target, fee, version)
            assert_raises(ValueError, job.result, timeout=60)
            signed, tx = signer.submit(sign_migration, unsigned, coins, destination, fee, version).result(timeout=60)
            assert_equal(node.finalizepsbt(signed)["hex"], tx.serialize().hex())
            assert_equal(tx.get_vsize(), proposal["vsize"])
            assert_equal(node.getrawmempool(), starting_pool)
            rows.append((count, destination[0], version, len(b64decode(unsigned)), len(b64decode(signed)),
                         tx.get_vsize(), fee))
            self.log.info("%d inputs to suite %d, PSBT v%d, %d vB, fee %d litoshis",
                          count, destination[0], version, tx.get_vsize(), fee)
        confirm(self, [tx])
        assert_raises_rpc_error(-6, "No confirmed unlocked outputs", wallet.walletcreatepqmigrationpsbt,
                                bundles, target.bundle.hex(), RATE)
        self.rows.extend(rows)

    def run_test(self):
        if not self.options.oqs_lib:
            raise RuntimeError("Set LTC_REGTEST_OQS_LIB to liboqs 0.17.0")
        self.rows = []
        node, peer, disabled = self.nodes
        backup = os.urandom(32)
        with restore.device(self.options.oqs_lib, backup) as original:
            keys = original.submit(export_keys).result(timeout=60)
        source = (ML, RECEIVE, 2)
        second = (FALCON, RECEIVE, 0)
        target = (FALCON, CHANGE, 2)
        final = (ML, CHANGE, 1)
        src, dest = keys[source].bundle.hex(), keys[target].bundle.hex()
        assert_raises_rpc_error(-32601, "Requires -regtestpq", disabled.getregtestpqinfo, src)
        assert_raises_rpc_error(-8, "Expected a v4", node.getregtestpqinfo, "01" + src[2:])
        assert_raises_rpc_error(-8, "Invalid Schnorr key", node.getregtestpqinfo, src[:-64] + "ff" * 32)

        # Fund a normal descriptor wallet, then make an explicit transfer to both hybrids.
        node.createwallet(wallet_name="ordinary", descriptors=True)
        ordinary = node.get_wallet_rpc("ordinary")
        address = ordinary.getnewaddress("", "bech32")
        fund(self, [bytes.fromhex(ordinary.getaddressinfo(address)["scriptPubKey"])])
        initial = self.import_keys("initial", keys)
        assert_raises_rpc_error(-4, "watch-only descriptor wallet", ordinary.walletcreatepqmigrationpsbt, [src], dest, RATE)
        payments = {keys[source].address: 1, keys[second].address: 1}
        deposit = ordinary.walletcreatefundedpsbt([], payments, 0, {"fee_rate": RATE})
        assert_equal(node.getrawmempool(), [])
        approved = ordinary.walletprocesspsbt(deposit["psbt"])
        assert approved["complete"]
        raw = node.finalizepsbt(approved["psbt"])["hex"]
        node.sendrawtransaction(raw)
        self.wait_until(lambda: len(initial.listunspent(0)) == 2)
        assert_raises_rpc_error(-6, "No confirmed unlocked outputs", initial.walletcreatepqmigrationpsbt, [src], dest, RATE)
        node.unloadwallet("initial")
        self.generatetoaddress(node, 1, ADDRESS_BCRT1_P2WSH_OP_TRUE, sync_fun=lambda: self.sync_blocks([node, peer]))
        assert_equal(len(discover(peer, [keys[source].script, keys[second].script])), 2)

        # The old signer has exited. Recover both receive and change keys before the rescan.
        with restore.device(self.options.restore_lib or self.options.oqs_lib, backup) as replacement:
            recovered = replacement.submit(export_keys).result(timeout=60)
            assert_equal(recovered, keys)
            watch = self.import_keys("recovered", recovered)
            assert_equal(len(watch.listunspent()), 2)
            preview = watch.walletcreatepqmigrationpsbt([src], dest, RATE)
            node.unloadwallet("recovered")
            node.loadwallet("recovered")
            watch = node.get_wallet_rpc("recovered")
            assert_equal(watch.walletcreatepqmigrationpsbt([src], dest, RATE), preview)
            assert_raises_rpc_error(-8, "distinct", watch.walletcreatepqmigrationpsbt, [src, src], dest, RATE)
            assert_raises_rpc_error(-8, "distinct", watch.walletcreatepqmigrationpsbt, [src], src, RATE)
            assert_raises_rpc_error(-8, "minimum", watch.walletcreatepqmigrationpsbt, [src], dest, 0)
            assert_raises_rpc_error(-8, "version", watch.walletcreatepqmigrationpsbt, [src], dest, RATE, 1)
            assert_raises_rpc_error(-4, "maximum wallet fee", watch.walletcreatepqmigrationpsbt, [src], dest, 100000000)
            with restore.device(self.options.oqs_lib, os.urandom(32)) as other:
                unknown = other.submit(export_keys).result(timeout=60)[target].bundle.hex()
                assert_raises_rpc_error(-4, "Destination is not watched", watch.walletcreatepqmigrationpsbt, [src], unknown, RATE)
                assert_raises_rpc_error(-4, "Source is not watched", watch.walletcreatepqmigrationpsbt, [unknown], dest, RATE)
            coin = discover(peer, [keys[source].script])[0]
            locked = [{"txid": coin["txid"], "vout": coin["vout"]}]
            assert watch.lockunspent(False, locked)
            assert_raises_rpc_error(-6, "No confirmed unlocked outputs", watch.walletcreatepqmigrationpsbt, [src], dest, RATE)
            assert_equal(watch.walletcreatepqmigrationpsbt([src, keys[second].bundle.hex()], dest, RATE)["inputs"], 1)
            assert watch.lockunspent(True, locked)
            self.rotate(watch, replacement, recovered, [source, second], target, 2)

        node.unloadwallet("recovered")
        with restore.device(self.options.oqs_lib, backup) as restored:
            keys = restored.submit(export_keys).result(timeout=60)
            watch = self.import_keys("cold", keys)
            assert_equal(len(watch.listunspent()), 1)
            self.rotate(watch, restored, keys, [target], final, 1)
        assert_equal(watch.listunspent()[0]["scriptPubKey"], keys[final].script.hex())
        if self.options.report:
            with self.options.report.open("w", newline="", encoding="utf-8") as output:
                writer = csv.writer(output, lineterminator="\n")
                writer.writerow(("inputs", "destination_suite", "psbt_version", "unsigned_bytes", "signed_bytes",
                                 "vsize", "fee_litoshis"))
                writer.writerows(self.rows)


if __name__ == "__main__":
    MigrationWallet().main()
