#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check every recovered hybrid key and confirm its spend on two isolated nodes."""

from base64 import b64decode
import csv
from hashlib import sha256
import json
from pathlib import Path
import time

from corpus import HERE, PROVIDERS, digest, funding, paths, payment, write
from test_framework.blocktools import COINBASE_MATURITY, add_witness_commitment, create_block, create_coinbase
from test_framework.messages import CTxInWitness
from test_framework.script import TaggedHash
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PER_BLOCK = 1024


def load(work, ordered):
    """Match both public keys and the program before constructing any witnesses."""
    rows = json.loads((work / "original.json").read_bytes())
    copies = {name: json.loads((work / (name + ".json")).read_bytes()) for name in PROVIDERS}
    assert_equal(len(rows), len(ordered), len({r["program"] for r in rows}))
    checks = []
    for name, records in copies.items():
        assert_equal(len(records), len(ordered))
        for i, (original, restored) in enumerate(zip(rows, records)):
            for field in ("pk", "xonly", "program"):
                if original[field] != restored[field]:
                    raise ValueError(f"{name} {field} mismatch at {ordered[i]}")
    for path, row, go in zip(ordered, rows, copies["go"]):
        pk = b64decode(row["pk"], validate=True)
        assert_equal(len(pk), 897)
        assert_equal(pk[0], 9)
        xonly = bytes.fromhex(row["xonly"])
        assert_equal(len(xonly), 32)
        assert_equal(TaggedHash("Litecoin/Regtest/PQ/Key", b"\x82" + pk + xonly).hex(), row["program"])
        checks.append((*path, sha256(pk).hexdigest(), row["xonly"], row["program"],
                       go["stock"], go["width_only"], go["sampler"]))
    return rows, copies, checks


def vectors(checks):
    """Commit to all public key pairs and programs in corpus order."""
    data = b"".join(bytes.fromhex(falcon + schnorr + program)
                    for _, _, _, falcon, schnorr, program, _, _, _ in checks)
    sample = [0, 1, 2, 3, 32, 33, 34, 92, 93, 94, 4095]
    if checks[0][0] == 64:
        # Preserve the three paths where binary64 accumulation order mattered.
        sample[-1:-1] = [240, 824, 3429]
    return {
        "profile": "Litecoin/Regtest/PQ/Restore/v1/82",
        "paths": len(checks),
        "sha256": sha256(data).hexdigest(),
        "examples": [{"backup": a, "branch": b, "index": i, "pk_sha256": f, "xonly": x, "program": p}
                     for a, b, i, f, x, p, _, _, _ in (checks[j] for j in sample)],
    }


class FalconProfileTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-regtestpq=1", "-acceptnonstdtxn=0", f"-par={n}"] for n in (1, 3)]

    def setup_network(self):
        self.setup_nodes()

    def add_options(self, parser):
        parser.add_argument("--work", type=Path, required=True, help="Local public fixture files")
        parser.add_argument("--holdout", action="store_true")

    def extend(self, coinbase, payments=None):
        """Submit the same block directly to each node with empty mempools."""
        self.height += 1
        block = create_block(self.tip, coinbase, self.start_time + self.height,
                             version=0x20000000, txlist=payments)
        if payments:
            add_witness_commitment(block)
        block.solve()
        self.tip = block.sha256
        raw = block.serialize().hex()
        for node in self.nodes:
            assert_equal(node.submitblock(raw), None)
            assert_equal(node.getbestblockhash(), block.hash)
            if payments:
                assert_equal(node.getblock(block.hash, 1)["tx"][1:], [tx.hash for tx in payments])
        return block

    def run_test(self):
        work = self.options.work
        rows, copies, checks = load(work, paths(self.options.holdout))
        known = json.loads((HERE / ("holdout.json" if self.options.holdout else "vectors.json")).read_bytes())
        assert_equal(vectors(checks), known)
        messages = json.loads((work / "messages.json").read_bytes())
        source = funding(rows)
        count = len(rows)
        assert_equal(count, 4096)
        assert_equal(count % PER_BLOCK, 0)
        self.height = 0
        self.tip = int(self.nodes[0].getbestblockhash(), 16)
        self.start_time = int(time.time()) - 1000
        self.extend(source)
        for _ in range(COINBASE_MATURITY):
            self.extend(create_coinbase(self.height + 1))
        blocks = []
        spent = set()
        for n, name in enumerate(PROVIDERS):
            for start in range(0, count, PER_BLOCK):
                txs = []
                for i in range(start, start + PER_BLOCK):
                    index = n * count + i
                    assert_equal(digest(source, index), messages[name][i])
                    key = copies[name][i]
                    tx = payment(source, index)
                    witness = CTxInWitness()
                    witness.scriptWitness.stack = [
                        b64decode(key["sig"], validate=True),
                        b"\x82" + b64decode(key["pk"], validate=True),
                        b64decode(copies["go"][i]["co"][name], validate=True),
                        bytes.fromhex(key["xonly"]),
                    ]
                    assert_equal([len(x) for x in witness.scriptWitness.stack], [666, 898, 64, 32])
                    tx.wit.vtxinwit = [witness]
                    tx.rehash()
                    assert_equal(tx.get_vsize(), 512)
                    txs.append(tx)
                    spent.add(index)
                block = self.extend(create_coinbase(self.height + 1), txs)
                blocks.append(dict(provider=name, first_path=start, height=self.height, count=len(txs),
                                   weight=block.get_weight(), block=block.hash))
                self.log.info("%s: confirmed paths %d through %d on both nodes", name, start, start + len(txs) - 1)
        assert_equal(spent, set(range(len(source.vout))))
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [])
            assert_equal(node.gettxout(source.hash, 0), None)
            assert_equal(node.gettxout(source.hash, len(spent) - 1), None)
        with (work / "programs.csv").open("x", encoding="ascii", newline="") as out:
            writer = csv.writer(out, lineterminator="\n")
            writer.writerow(["backup", "branch", "index", "falcon_sha256", "xonly", "program",
                             "go_stock", "go_width_only", "go_sampler"])
            writer.writerows(checks)
        report = {"paths": count, "backups": 64, "sha256": known["sha256"], "funding": source.hash,
                  "stock_matches": sum(c[5] == c[6] for c in checks),
                  "width_only_matches": sum(c[5] == c[7] for c in checks),
                  "sampler_matches": sum(c[5] == c[8] for c in checks),
                  "size_vB": 512, "confirmed": len(spent), "nodes": 2, "blocks": blocks}
        write(work / "report.json", report)
        self.log.info("Confirmed %d distinct spends of %d recovered keys at 512 vB each", len(spent), count)


if __name__ == "__main__":
    FalconProfileTest().main()
