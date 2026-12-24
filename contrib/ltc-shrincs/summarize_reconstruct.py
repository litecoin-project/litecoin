#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Summarize paired regtest blocks and reconstruction fallback rates."""

import argparse
import csv
import json
from pathlib import Path
from statistics import median


def summarize(folder, output):
    """Check all paired measurements before writing the size and connection rows."""
    runs = [json.loads((folder / f"run{i}.json").read_bytes()) for i in range(1, 4)]
    assert all(len(run["blocks"]) == 34 and run["invalid_blocks"] == 5 for run in runs)
    counts, signed, fallback = {}, 0, 0
    connect = {"1": [], "4": []}
    sizes = {n: [] for n in (1, 2, 4, 8, 16, 32)}
    for run in runs:
        paired = {}
        for block in run["blocks"]:
            mode = block["transactions"][0]["mode"]
            round_id = block["round"]
            assert all(tx["mode"] == mode for tx in block["transactions"])
            paired.setdefault(round_id, {})[mode] = block
            if round_id and mode == "recover":
                for tx in block["transactions"]:
                    signed += tx["inputs"]
                    fallback += sum(size == 897 for size in tx["sizes"])
                    assert len(tx["sizes"]) == tx["inputs"]
        assert set(paired) == set(range(17))
        for round_id, pair in paired.items():
            assert set(pair) == {"full", "recover"}
            before, after = pair["full"], pair["recover"]
            for original, compact in zip(before["transactions"], after["transactions"]):
                n = original["inputs"]
                assert compact["inputs"] == n and compact["vsize"] <= original["vsize"]
                assert all(size <= 897 for size in compact["sizes"])
                if round_id == 0:
                    sizes[n].append((original["vsize"], compact["vsize"]))
            if round_id:
                for threads in connect:
                    connect[threads].append((before["connect_ms"][threads], after["connect_ms"][threads]))
    assert signed == 3072 and 0 < fallback < signed
    assert all(len(v) == 3 for v in sizes.values())
    assert all(len(v) == 48 for v in connect.values())
    with output.open("w", encoding="ascii", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(("metric", "case", "n", "full_median", "recover_median", "difference_median",
                         "recover_min", "recover_max"))
        for n, rows in sizes.items():
            full = [a for a, _ in rows]
            recovered = [b for _, b in rows]
            writer.writerow(("vsize_vB", n, len(rows), median(full), median(recovered),
                             median(a - b for a, b in rows), min(recovered), max(recovered)))
        for threads, rows in connect.items():
            original = [a for a, _ in rows]
            recovered = [b for _, b in rows]
            writer.writerow(("connect_ms", threads, len(rows), round(median(original), 3),
                             round(median(recovered), 3), round(median(b - a for a, b in rows), 3),
                             min(recovered), max(recovered)))
        writer.writerow(("fallback_count", "all", signed, signed - fallback, fallback, "", "", ""))
    print(f"{fallback}/{signed} signatures used the full-key fallback")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Directory holding run1..run3.json")
    parser.add_argument("--output", type=Path, required=True, help="New summary CSV")
    args = parser.parse_args()
    summarize(args.input, args.output)
