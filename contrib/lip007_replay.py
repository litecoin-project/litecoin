#!/usr/bin/env python3
"""Time a stopped, generated LIP007 regtest history using disposable local copies."""

import argparse
import json
from pathlib import Path
import shutil
from struct import pack
import subprocess
import tempfile
from time import monotonic

from lip005.profile_config import NETWORKS, Profile, hash256, load, parse_profile
from lip005_rehearsal import PERIOD, THRESHOLD, deployment, node, node_commands, registration_script, require
from lip007_compare import identifier
from lip007_work import solve_native, validate_max_tries
from test_framework.lip007 import GENESIS, RULES


CAPTURE = "lip007-rehearsal-v1"


def schedule_digest(mode, schedule):
    """Match lip005::Snapshot::Schedule and the wire-order PegJournal directory."""
    require(mode in ("bip8", "bip9"), "Unknown rehearsal deployment")
    require(all(type(v) is int for v in schedule.values()) and deployment(mode, **schedule) == schedule,
            "Invalid rehearsal schedule")
    # The unused height fields remain NEVER_ACTIVE in a time-based deployment.
    if mode == "bip8":
        fields = (0, 0, schedule["start_height"], schedule["timeout_height"])
    else:
        fields = (schedule["start_time"], schedule["timeout"], -2, -2)
    return hash256(pack("<iqqqqII", schedule["bit"], *fields, PERIOD, THRESHOLD)).hex()


def history(source, scope, trial=None):
    base = Path("sidechains") / NETWORKS["regtest"]
    require(scope["networkgenesis"] == base.name, "Expected regtest source")
    registration = scope["registration"]
    require(identifier(registration), "Invalid registration ID")
    if trial is not None:
        base /= schedule_digest(trial["mode"], trial["schedule"])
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


def check_trial(rpc, tip, peg, trial):
    mode, schedule = trial["mode"], trial["schedule"]
    info = rpc.getdeploymentinfo(tip)
    dep = info["deployments"].get("lip005")
    # Core omits the bit once active. The exact schedule digest pins it on disk.
    require(info["hash"] == tip and dep and dep["active"] and dep["type"] == mode and
            all(dep[mode].get(k) == v for k, v in schedule.items() if k != "bit"),
            "Mismatched LIP005 deployment")
    slot, name = trial["slot"], trial["name"]
    if trial["profile"] is None:
        script = registration_script(slot, name, GENESIS, RULES)
    else:
        profile = parse_profile(trial["profile"], NETWORKS["regtest"])
        script = profile.registration_script(slot, name)
    require(peg["slot"] == slot and peg["proposal"] == script, "Mismatched registration or profile")
    return dep["height"]


def snapshot(rpc, scope, trial=None):
    chain = rpc.getblockchaininfo()
    tip = chain["bestblockhash"]
    side = rpc.getlip007info(scope)
    peg = rpc.getlip005registration(scope["registration"], tip)
    stats = rpc.gettxoutsetinfo()
    require(not chain.get("pruned", False), "Historical replay requires an unpruned node")
    require(chain["chain"] == "regtest" and bytes.fromhex(rpc.getblockhash(0))[::-1].hex() == scope["networkgenesis"]
            and chain["blocks"] == stats["height"] == side["heights"]["litecoin"]
            and stats["bestblock"] == side["tips"]["litecoin"] == tip
            and side["scope"] == scope and side["eligible"] and not side["syncing"]
            and side["heights"]["sidechain"] > 0 and peg["state"] == "active",
            "Expected matching active Litecoin and sidechain histories")
    # A completed withdrawal can empty the vault in a deployment rehearsal.
    balance, vault = peg["vaultbalance"], peg["outpoint"]
    require((balance > 0 and vault is not None) or (trial is not None and balance == 0 and vault is None),
            "Unexpected vault balance or outpoint")
    state = dict(sidechain=side, chainwork=chain["chainwork"], utxo=stats["hash_serialized_2"],
                 vault=vault, balance=balance)
    if trial is not None:
        state["activationheight"] = check_trial(rpc, tip, peg, trial)
    return state


def write_capture(data, rpc, report):
    """Pin an unpruned node's live state before stopping it for private replay."""
    trial = {k: report[k] for k in ("mode", "schedule", "slot", "name", "clock")}
    trial["profile"] = {k: report["profile"][k] for k in Profile._fields} if "profile" in report else None
    state = snapshot(rpc, report["scope"], trial)
    history(data, report["scope"], trial)
    capture = dict(format=CAPTURE, trial=trial, snapshot=state)
    (data / "lip007-replay.json").write_text(json.dumps(capture, indent=2) + "\n", encoding="utf-8")


def extend(rpc, scope, clock, count, *, spacing, algorithm, max_tries, solver):
    """Append empty native blocks at the pinned profile's cadence in the copy."""
    tips = rpc.getlip007info(scope)["tips"]
    for _ in range(count):
        clock += spacing
        rpc.setmocktime(clock)
        job = rpc.getlip007job(scope, tips, 0, "42" * 32)
        require(job["algorithm"] == algorithm and job["body"] == "00000000", "Expected an empty native job")
        target = int.from_bytes(bytes.fromhex(job["target"]), "little")
        header, _ = solve_native(bytes.fromhex(job["header"]), algorithm, target, max_tries, solver=solver)
        result = rpc.submitlip007work(scope, job["jobid"], header[-8:].hex())
        require(result["status"] == "accepted", "Failed to extend test history")
        tips = result["tips"]
    return clock


def replay(build, source, root, clock, count, *, max_tries=1000, solver=None):
    validate_max_tries(max_tries)
    path = source / "lip007-replay.json"
    capture = load(path) if path.is_file() else {}
    trial, pinned = None, capture
    spacing, algorithm = 60, 1
    options = ["-disablewallet"]
    if "format" in capture:
        require(capture["format"] == CAPTURE, "Unknown replay capture")
        trial, pinned = capture["trial"], capture["snapshot"]
        if clock is None:
            clock = trial["clock"]
        require(type(trial["clock"]) is int and 0 < trial["clock"] <= clock, "Replay clock precedes the capture")
        if trial["profile"] is not None:
            profile = parse_profile(trial["profile"], NETWORKS["regtest"])
            spacing, algorithm = profile.spacing, profile.algorithm
    else:
        options.append("-lip005height=1")  # Original --account-boundaries capture only.
    require(type(clock) is int and count >= 0 and 0 < clock <= clock + spacing * count < 2**32,
            "Invalid test clock or block count. Fixed-height captures require --clock")
    require(pinned, "Missing replay capture")
    if trial is not None:
        # The deployment can be years older than the simulated profile.
        options.append(f"-maxtipage={clock + spacing * count + 1}")
    scope = pinned["sidechain"]["scope"]
    journal, files = history(source, scope, trial)
    service = options + ["-lip007registration=" + scope["registration"]]
    baseline, rebuilt = root / "baseline", root / "rebuilt"
    for name in ("blocks", "chainstate"):
        shutil.copytree(source / "regtest" / name, baseline / "regtest" / name)
    for pattern in ("leaf*.dat", "O*.dat", "prun*.dat"):
        for path in (source / "regtest").glob(pattern):
            shutil.copyfile(path, baseline / "regtest" / path.name)
    shutil.copytree(source / journal, baseline / journal)
    with node(build, baseline, clock=clock, extra_args=service, startup_timeout=1800) as rpc:
        before = snapshot(rpc, scope, trial)
        require(before == pinned, "Source mismatch. Check the history, mock clock and registration")
        clock = extend(rpc, scope, clock, count, spacing=spacing, algorithm=algorithm,
                       max_tries=max_tries, solver=solver)
        expected = snapshot(rpc, scope, trial) if count else before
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
    subprocess.run([*args, *options, "-reindex", "-stopafterblockimport"], check=True, timeout=1800)
    result = dict(network="regtest", extended=count, expected=expected,
                  block_file_bytes=sum(p.stat().st_size for p in files),
                  reindex_seconds=round(monotonic() - start, 3), samples=[])
    if trial is not None:
        result["trial"] = trial
    shutil.copytree(baseline / journal, rebuilt / journal)
    for phase in ("after_reindex", "restart"):
        start = monotonic()
        with node(build, rebuilt, clock=clock, extra_args=service, startup_timeout=1800) as rpc:
            ready = monotonic() - start
            require(snapshot(rpc, scope, trial) == expected, f"Replay mismatch during {phase}")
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
    parser.add_argument("--source", required=True, type=Path,
                        help="Stopped, unpruned rehearsal node or --account-boundaries node")
    parser.add_argument("--clock", type=int, help="Time at or after the capture (required for --account-boundaries)")
    parser.add_argument("--max-tries", type=int, default=1000, help="Attempts per extra native proof (default 1000)")
    parser.add_argument("--solver", type=Path, help="Local proof solver executable for --extend")
    parser.add_argument("--extend", type=int, default=0, help="Extra native blocks in the disposable journal")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lip007-replay-") as tmp:
        report = replay(args.bindir.resolve(), args.source.resolve(), Path(tmp),
                        args.clock, args.extend, max_tries=args.max_tries, solver=args.solver)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
