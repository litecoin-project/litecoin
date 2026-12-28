#!/usr/bin/env python3
"""Time a stopped, generated v3 regtest history using disposable local copies."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from time import monotonic

from lip005.profile_config import NETWORKS
from lip005_rehearsal import node, node_commands, require
from lip007_compare import identifier
from test_framework.lip007 import solve


def history(source, scope):
    base = Path("sidechains") / NETWORKS["regtest"]
    require(scope["networkgenesis"] == base.name, "Expected regtest source")
    registration = scope["registration"]
    require(identifier(registration), "Invalid registration ID")
    journal = base / registration / "chain"
    require((source / journal / "CURRENT").is_file(), "Missing regtest journal")
    blocks = source / "regtest/blocks"
    files = sorted(blocks.glob("blk[0-9][0-9][0-9][0-9][0-9].dat"))
    require(files and all(p.name == f"blk{i:05}.dat" for i, p in enumerate(files)), "Incomplete regtest block files")
    return journal, files


def disk_bytes(path):
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def peak_kib(data):
    # Linux's process high-water mark up to the sample. No estimate elsewhere.
    try:
        pid = int((data / "regtest/litecoind.pid").read_text())
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def snapshot(rpc, scope):
    chain = rpc.getblockchaininfo()
    tip = chain["bestblockhash"]
    side = rpc.getlip007info(scope)
    peg = rpc.getlip005registration(scope["registration"], tip)
    stats = rpc.gettxoutsetinfo()
    require(chain["chain"] == "regtest" and bytes.fromhex(rpc.getblockhash(0))[::-1].hex() == scope["networkgenesis"]
            and chain["blocks"] == stats["height"] == side["heights"]["litecoin"]
            and stats["bestblock"] == side["tips"]["litecoin"] == tip
            and side["scope"] == scope and side["eligible"] and not side["syncing"]
            and side["heights"]["sidechain"] > 0 and peg["state"] == "active" and peg["vaultbalance"] > 0,
            "Expected matching active, funded Litecoin and sidechain histories")
    return dict(sidechain=side, chainwork=chain["chainwork"], utxo=stats["hash_serialized_2"],
                vault=peg["outpoint"], balance=peg["vaultbalance"])


def extend(rpc, scope, clock, count):
    """Append empty native blocks at the frozen regtest spacing in the copy."""
    tips = rpc.getlip007info(scope)["tips"]
    for _ in range(count):
        clock += 60
        rpc.setmocktime(clock)
        job = rpc.getlip007job(scope, tips, 0, "42" * 32)
        require(job["algorithm"] == 1 and job["body"] == "00000000", "Expected an empty v3 job")
        header = solve(bytes.fromhex(job["header"]), 8, job["target"])
        result = rpc.submitlip007work(scope, job["jobid"], header[-8:].hex())
        require(result["status"] == "accepted", "Failed to extend test history")
        tips = result["tips"]
    return clock


def replay(build, source, root, clock, count):
    require(count >= 0 and 0 < clock <= clock + 60 * count < 2**32, "Invalid test clock or block count")
    pinned = json.loads((source / "lip007-replay.json").read_text(encoding="utf-8"))
    scope = pinned["sidechain"]["scope"]
    journal, files = history(source, scope)
    fixed = ["-disablewallet", "-lip005height=1"]
    service = fixed + ["-lip007registration=" + scope["registration"]]
    baseline, rebuilt = root / "baseline", root / "rebuilt"
    for name in ("blocks", "chainstate"):
        shutil.copytree(source / "regtest" / name, baseline / "regtest" / name)
    for pattern in ("leaf*.dat", "O*.dat"):
        for path in (source / "regtest").glob(pattern):
            shutil.copyfile(path, baseline / "regtest" / path.name)
    shutil.copytree(source / journal, baseline / journal)
    with node(build, baseline, clock=clock, extra_args=service, startup_timeout=1800) as rpc:
        before = snapshot(rpc, scope)
        require(before == pinned, "Source mismatch. Check the history, mock clock and registration")
        clock = extend(rpc, scope, clock, count)
        expected = snapshot(rpc, scope) if count else before
        require(expected["sidechain"]["heights"]["sidechain"] ==
                before["sidechain"]["heights"]["sidechain"] + count, "Wrong extended height")

    # Supply only raw Litecoin blocks to -reindex. Attach the journal after
    # import, so no copied chainstate or undo can make this check pass.
    blocks = rebuilt / "regtest/blocks"
    blocks.mkdir(parents=True)
    for path in files:
        shutil.copyfile(path, blocks / path.name)
    args, _, _ = node_commands(build, rebuilt, clock=clock)
    start = monotonic()
    subprocess.run([*args, *fixed, "-reindex", "-stopafterblockimport"], check=True, timeout=1800)
    result = dict(network="regtest", extended=count, expected=expected,
                  block_file_bytes=sum(p.stat().st_size for p in files),
                  reindex_seconds=round(monotonic() - start, 3), samples=[])
    shutil.copytree(baseline / journal, rebuilt / journal)
    for phase in ("after_reindex", "restart"):
        start = monotonic()
        with node(build, rebuilt, clock=clock, extra_args=service, startup_timeout=1800) as rpc:
            ready = monotonic() - start
            require(snapshot(rpc, scope) == expected, f"Replay mismatch during {phase}")
            peak = peak_kib(rebuilt)
            start = monotonic()
            require(rpc.verifychain(4, 0), "Litecoin history verification failed")
            verify = monotonic() - start
        result["samples"].append(dict(phase=phase, ready_seconds=round(ready, 3),
                                      verify_seconds=round(verify, 3), peak_kib_through_snapshot=peak,
                                      journal_bytes=disk_bytes(rebuilt / journal),
                                      chainstate_bytes=disk_bytes(rebuilt / "regtest/chainstate")))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path, help="Stopped regtest node from --account-boundaries")
    parser.add_argument("--clock", required=True, type=int, help="Regtest mock time at or after last block")
    parser.add_argument("--extend", type=int, default=0, help="Extra native blocks in the disposable journal")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lip007-replay-") as tmp:
        report = replay(args.bindir.resolve(), args.source.resolve(), Path(tmp),
                        args.clock, args.extend)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
