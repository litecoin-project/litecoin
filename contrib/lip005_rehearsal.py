#!/usr/bin/env python3
"""Exercise the three isolated regtest binaries built with the rehearsal patches."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "test/functional"))
from lip005 import pool
from lip005.profile_config import NETWORKS, encode_registration, load_profile
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.descriptors import descsum_create
from test_framework.messages import MWEBBlock, from_hex, tx_from_hex
from test_framework.script import CScript, OP_DROP, OP_NOP8, OP_TRUE
from test_framework.util import PortSeed, get_rpc_proxy, rpc_url

PERIOD = 8064
THRESHOLD = 6048
MWEB_HEIGHT = 3 * PERIOD
NO_TIMEOUT = 2**63 - 1
CLOCK = 1700010000
HEIGHT_ERROR = "-lip005height is unavailable in isolated LIP005 rehearsal builds"
RULES = ["mweb", "segwit", "lip005"]
# With a fixed mock time, the median of the previous 11 timestamps moves
# one second per six generated blocks after the initial partial medians.
PERIOD_SECONDS = PERIOD // 6


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def deployment(mode, *, bit=None, start_time=None, timeout=None, start_height=None, timeout_height=None):
    """Describe the disposable deployment in the same units as getdeploymentinfo."""
    if any(v is not None and type(v) is not int for v in (bit, start_time, timeout, start_height, timeout_height)):
        raise ValueError("Deployment parameters must be integers")
    if mode == "disabled":
        if any(v is not None for v in (bit, start_time, timeout, start_height, timeout_height)):
            raise ValueError("Disabled control does not take deployment parameters")
        return {}
    bit = 6 if bit is None else bit
    # Taproot, MWEB, MWEB exit and testdummy are already assigned on regtest.
    if not 0 <= bit < 29 or bit in (2, 4, 5, 28):
        raise ValueError("Choose a free regtest versionbit from 0 to 28, excluding 2, 4, 5 and 28")
    if mode == "bip9":
        if start_height is not None or timeout_height is not None:
            raise ValueError("BIP9 requires time parameters")
        start = 1700000000 if start_time is None else start_time
        end = start + 31536000 if timeout is None else timeout
        if not 0 < start < end <= NO_TIMEOUT or start + 120000 >= 2**32:
            raise ValueError("Invalid BIP9 start or timeout for the private mock clock")
        return dict(bit=bit, start_time=start, timeout=end)
    if mode != "bip8" or start_time is not None or timeout is not None:
        raise ValueError("BIP8 requires height parameters")
    start = PERIOD if start_height is None else start_height
    end = NO_TIMEOUT if timeout_height is None else timeout_height
    if not 0 < start < end <= NO_TIMEOUT or start + 120000 >= 2**31:
        raise ValueError("Invalid BIP8 start or timeout height")
    return dict(bit=bit, start_height=start, timeout_height=end)


def add_schedule_options(parser):
    parser.add_argument("--bit", type=int, help="Free regtest versionbit (default 6)")
    parser.add_argument("--start-time", type=int, help="BIP9 start median time (default 1700000000)")
    parser.add_argument("--timeout", type=int, help="Absolute BIP9 timeout (default one year after start)")
    parser.add_argument("--start-height", type=int, help="BIP8 start height (default 8064)")
    parser.add_argument("--timeout-height", type=int, help="BIP8 forced lock-in height (default no timeout)")


def schedule_options(parser, options):
    try:
        return deployment(options.mode, bit=options.bit, start_time=options.start_time, timeout=options.timeout,
                          start_height=options.start_height, timeout_height=options.timeout_height)
    except ValueError as exc:
        parser.error(str(exc))


def registration_script(slot, name, genesis, rules, algorithm=1, aux=True):
    return encode_registration(slot, name, bytes.fromhex(genesis + rules) +
                               algorithm.to_bytes(2, "little") + bytes([aux]))


def add_registration_options(parser):
    parser.add_argument("--slot", type=int, default=7, help="Registration slot from 0 to 255 (default 7)")
    parser.add_argument("--name", help="Registration name, 1 to 32 printable ASCII characters")


def trial_settings(mode, schedule=None, *, slot=7, name="Trial"):
    schedule = deployment(mode, **(schedule or {}))
    # A time-based run starts its private clock in the requested window.
    # MWEB must also start in period one for the wallet peg-in at 24,192.
    base = CLOCK
    if mode == "bip9":
        start = schedule["start_time"]
        # Leave enough room to tally a short deployment without changing its
        # absolute timeout. Keep the original clock for the default schedule.
        base = min(start + 10000, schedule["timeout"] - 2 * PERIOD_SECONDS - 1)
        base = max(1601450001, start - PERIOD_SECONDS, base)
    first = ((schedule.get("start_height", PERIOD) + PERIOD - 1) // PERIOD) * PERIOD
    return dict(mode=mode, schedule=schedule, base_time=base, first_signal_height=first,
                activation_target=first + 2 * PERIOD, deployment_clock=base + first - PERIOD, slot=slot, name=name)


def node_commands(build, data, *, clock=CLOCK):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    opts = ["-regtest", f"-datadir={data}", f"-rpcport={port}"]
    args = [build / "litecoind", *opts, "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1",
            "-listen=0", "-networkactive=0", "-connect=0", "-discover=0", "-fixedseeds=0",
            "-dnsseed=0", "-listenonion=0", "-printtoconsole=0", "-assumevalid=0", "-checkblockindex=0",
            "-fallbackfee=0.0002", "-rpcservertimeout=10", f"-mocktime={clock}"]
    return args, [build / "litecoin-cli", *opts], port


def check_height_override(build, data):
    args, _, _ = node_commands(build, data)
    # Stop after import even if a broken build mistakenly accepts the override.
    result = subprocess.run([*args, "-lip005height=1", "-stopafterblockimport"],
                            capture_output=True, text=True, timeout=45)
    output = result.stderr + result.stdout
    require(result.returncode > 0 and HEIGHT_ERROR in output, f"Unexpected -lip005height=1 result: {output}")


@contextmanager
def node(build, data, *, abstain=False, extra_args=(), clock=CLOCK, startup_timeout=90):
    args, cli, port = node_commands(build, data, clock=clock)
    args.extend(extra_args)
    if abstain:
        args.append(f"-blockversion={0x20000010}")  # signal only MWEB
    proc = subprocess.Popen(args)
    rpc = None
    try:
        deadline = time.monotonic() + startup_timeout
        while proc.poll() is None and time.monotonic() < deadline:
            if subprocess.run([*cli, "getblockcount"], capture_output=True, timeout=30).returncode == 0:
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Rehearsal startup failed")
        PortSeed.n = 0
        rpc = get_rpc_proxy(rpc_url(str(data), 0, "regtest", f"127.0.0.1:{port}"), 0, timeout=400)
        require(rpc.getblockchaininfo()["chain"] == "regtest" and not rpc.getnetworkinfo()["networkactive"],
                "This test requires isolated regtest")
        yield rpc
    finally:
        if proc.poll() is None:
            if rpc is not None:
                subprocess.run([*cli, "stop"], timeout=30, check=True, capture_output=True)
            else:
                proc.terminate()
            proc.wait(timeout=90)
        if rpc is not None:
            require(proc.returncode == 0, "Node shutdown failed")


def advance(rpc, goal, *, base_time=None):
    while rpc.getblockcount() < goal:
        if base_time is not None and rpc.getblockcount() >= MWEB_HEIGHT:
            rpc.setmocktime(base_time + rpc.getblockcount() - MWEB_HEIGHT)
        n = min(1000, goal - rpc.getblockcount())
        require(len(rpc.generatetodescriptor(n, "raw(51)")) == n, "Incomplete batch")
    require(rpc.getblockcount() == goal, goal)


def pool_job(rpc, upcoming, bit):
    """Compare real default and opted-in templates on the same parent."""
    def call(method, *args):
        return getattr(rpc, method)(*args)

    policy = dict(networkgenesis=NETWORKS["regtest"], registrations={})
    neutral = pool.template(pool.plan(policy, call), call)
    signaling = upcoming in ("started", "locked_in")
    opted = pool.template(pool.plan(dict(policy, signal=True), call), call)
    require(neutral["plan"]["tip"] == opted["plan"]["tip"], "Pool jobs on different parents")
    require("signal" not in neutral["plan"] and opted["plan"].get("signal") == (bit if signaling else None),
            "Unexpected pool signaling policy")
    if signaling:
        require(not neutral["template"]["version"] & (1 << bit), "Default pool signaled")
    return opted, call


def check(rpc, report, height, current, upcoming):
    mode = report["mode"]
    bit = report["schedule"].get("bit")
    target = report["activation_target"]
    tip = rpc.getbestblockhash()
    deployments = rpc.getdeploymentinfo()["deployments"]
    if mode == "disabled":
        require("lip005" not in deployments, "Disabled control advertises LIP005")
        info = {}
    else:
        dep = deployments["lip005"]
        require(dep["type"] == mode, dep["type"])
        info = dep[mode]
        require((info["status"], info["status_next"]) == (current, upcoming), (height, current, upcoming))
        require(dep["active"] == (upcoming == "active"), (height, dep["active"]))
        require(("height" in dep) == dep["active"], (height, dep.get("height")))
        if dep["active"]:
            require(dep["height"] == target, (height, dep["height"]))
    peg = rpc.getlip005info()
    active = upcoming == "active"
    require(peg["bestblock"] == tip and peg["height"] == height and peg["nextactive"] == active, height)
    require(peg["activationheight"] == (target if active else None), peg["activationheight"])
    basic = {"rules": RULES[:-1]}
    if active:
        try:
            rpc.getblocktemplate(basic)
        except JSONRPCException as e:
            require(e.error["code"] == -8 and "lip005" in e.error["message"], e.error)
        else:
            raise AssertionError("Template did not require lip005")
    else:
        require("!lip005" not in rpc.getblocktemplate(basic)["rules"], "Early rule")
    tmpl = rpc.getblocktemplate({"rules": RULES})
    require(tmpl["height"] == height + 1 and tmpl["rules"].count("!lip005") == int(active), height)
    if mode == "disabled":
        require("!lip005" not in tmpl["vbavailable"], tmpl["vbavailable"])
    if upcoming in ("started", "locked_in"):
        require(tmpl["vbavailable"]["!lip005"] == bit, tmpl["vbavailable"])
    if height >= target:
        require("mweb" in tmpl and peg["slots"][report["slot"]], "Missing MWEB or LIP005 registration")
    else:
        require(peg["slots"] == [None]*256, "Early registration")
    job, call = pool_job(rpc, upcoming, bit)
    row = {"pool_signal_bit": job["plan"].get("signal"), "height": height, "hash": tip, "status": current, "next": upcoming,
           "activationheight": peg["activationheight"], "proposal": peg["slots"][report["slot"]],
           "signals": info.get("statistics", {}).get("count")}
    print(mode, row, flush=True)
    report["steps"].append(row)
    return job, call


def mine_proposal(rpc, script, *, pool_work=None):
    if pool_work is None:
        template = rpc.getblocktemplate({"rules": RULES})
    else:
        job, call = pool_work
        template = job["template"]
    coinbase = create_coinbase(height=template["height"], extra_output_script=script)
    coinbase.vout[0].nValue = template["coinbasevalue"]
    coinbase.rehash()
    block = create_block(tmpl=template, coinbase=coinbase, txlist=[tx["data"] for tx in template["transactions"]])
    if "mweb" in template:
        block.mweb_block = from_hex(MWEBBlock(), template["mweb"])
    add_witness_commitment(block)
    if pool_work is not None:
        pool.check(job["plan"], job, block.serialize().hex(), call)
    block.solve()
    status = rpc.submitblock(block.serialize().hex())
    require(status is None and rpc.getbestblockhash() == block.hash, status)
    return block.hash


def verify_deployment(rpc, report):
    deployment_info = rpc.getdeploymentinfo()["deployments"].get("lip005")
    mode = report["mode"]
    require(deployment_info and deployment_info["type"] == mode, "Wrong rehearsal deployment")
    info = deployment_info[mode]
    for key, expected in report["schedule"].items():
        # Core exposes the bit only while the current block is signaling.
        if key != "bit" or "bit" in info:
            require(info.get(key) == expected, f"Wrong deployment parameter {key}")
    return info


def fund_mweb(rpc, report):
    """Fund the first HogEx even when the peg starts in a later period."""
    if "mweb_pegin" not in report and rpc.getblockcount() == MWEB_HEIGHT - 1:
        report["mweb_pegin"] = rpc.sendtoaddress(rpc.getnewaddress("", "mweb"), 1)


def advance_trial(rpc, report, goal):
    if rpc.getblockcount() < MWEB_HEIGHT <= goal:
        advance(rpc, MWEB_HEIGHT - 1)
        fund_mweb(rpc, report)
        mine_proposal(rpc, None)
    # Only the potentially long initial DEFINED interval needs clock steps.
    base = report["base_time"] if goal <= report["first_signal_height"] + THRESHOLD - 1 else None
    advance(rpc, goal, base_time=base)


def run_schedule(build, data, report, *, proposal):
    start, active = report["first_signal_height"], report["activation_target"]
    clock = report["deployment_clock"]
    with node(build, data, clock=report["base_time"]) as rpc:
        verify_deployment(rpc, report)
        check(rpc, report, 0, "defined", "defined")
        rpc.createwallet("test", False, False, "", False, True, True)
        rpc.generatetoaddress(1, rpc.getnewaddress())
        advance_trial(rpc, report, start - 1)
        fund_mweb(rpc, report)
        work = check(rpc, report, start - 1, "defined", "started")
        report["first_pool_signal"] = mine_proposal(rpc, None, pool_work=work)
        stats = verify_deployment(rpc, report)["statistics"]
        require(stats["count"] == 1, "First pool signal was not counted")
        advance_trial(rpc, report, start + THRESHOLD - 1)
        check(rpc, report, start + THRESHOLD - 1, "started", "started")
        require(report["steps"][-1]["signals"] == THRESHOLD, "Expected 6,048 signals")
    with node(build, data, abstain=True, clock=clock) as rpc:
        advance_trial(rpc, report, start + PERIOD - 1)
        fund_mweb(rpc, report)
        check(rpc, report, start + PERIOD - 1, "started", "locked_in")
        require(report["steps"][-1]["signals"] == THRESHOLD, "Unexpected signal count")
        advance_trial(rpc, report, active - 2)
        check(rpc, report, active - 2, "locked_in", "locked_in")
        mine_proposal(rpc, proposal)
        require(rpc.getlip005info()["slots"][report["slot"]] is None, "Preactivation proposal was accepted")
        fund_mweb(rpc, report)
        check(rpc, report, active - 1, "locked_in", "active")
        block = mine_proposal(rpc, proposal)
        check(rpc, report, active, "active", "active")
        mined = rpc.getblock(rpc.getblockhash(MWEB_HEIGHT), 2)
        require(tx_from_hex(mined["tx"][-1]["hex"]).hogex and
                report["mweb_pegin"] in [t["txid"] for t in mined["tx"]],
                "First MWEB block did not confirm the peg-in and HogEx")
        report["hogex"] = mined["tx"][-1]["txid"]
        first = report["steps"][-1]
        rpc.invalidateblock(block)
        check(rpc, report, active - 1, "locked_in", "active")
        rpc.reconsiderblock(block)
        check(rpc, report, active, "active", "active")
        require(first == report["steps"][-1], "Reconsider mismatch")
    with node(build, data, clock=clock) as rpc:
        check(rpc, report, active, "active", "active")
        require(first == report["steps"][-1], "Restart mismatch")
        require(rpc.verifychain(4, 0), "Historical verification failed")
        report.update(restart=True, rollback=True, verifychain=True)


def check_recovery(build, control, data, report):
    """Replay one archive under both the trial schedule and the disabled control."""
    mode = report["mode"]
    parent = report["steps"][-1]["hash"]
    clock = report["deployment_clock"]
    with tempfile.TemporaryDirectory(prefix=f"lip005-{mode}-recovery-") as tmp:
        work = Path(tmp)
        blocks = work / "regtest" / "blocks"
        blocks.mkdir(parents=True)
        # The original rehearsal is stopped. Copy only its raw blocks, never
        # its wallet or block index, and run every rebuild in this same copy.
        for path in (data / "regtest" / "blocks").glob("blk*.dat"):
            shutil.copyfile(path, blocks / path.name)

        def rebuild(binary, option, stage):
            args, _, _ = node_commands(binary, work, clock=clock)
            log = work / f"{stage}.log"
            # RPC readiness alone can precede the last validation decision.
            result = subprocess.run([*args, option, "-disablewallet", "-stopafterblockimport",
                                     f"-debuglogfile={log}"], capture_output=True, text=True, timeout=300)
            require(result.returncode == 0, (stage, result.returncode, result.stderr[-500:]))
            if stage == "enforcing":
                require("bad-lip005-treasury" in log.read_text(encoding="utf-8"), "Unexpected rejection reason")

        def check_control(rpc, expected):
            info = rpc.getlip005info()
            require("lip005" not in rpc.getdeploymentinfo()["deployments"], "Expected disabled control")
            require(info["bestblock"] == expected and not info["nextactive"] and
                    info["slots"] == [None] * 256, "Unexpected disabled chain or peg state")

        rebuild(control, "-reindex", "archive")
        with node(control, work, clock=clock) as rpc:
            check_control(rpc, parent)
            # Same treasury lookalike as feature_lip005_deployment.py. It is
            # an ordinary coinbase output only while the peg is disabled.
            script = CScript([OP_NOP8, bytes(range(32)), OP_DROP, OP_TRUE])
            tip, = rpc.generatetodescriptor(1, descsum_create(f"raw({script.hex()})"))
            check_control(rpc, tip)
            require(rpc.getblockcount() == report["activation_target"] + 1, "Unexpected test height")
            digest = rpc.gettxoutsetinfo()["hash_serialized_2"]

        for stage, binary in (("enforcing", build), ("disabled", control)):
            rebuild(binary, "-reindex-chainstate", stage)
            with node(binary, work, clock=clock) as rpc:
                if stage == "enforcing":
                    dep = rpc.getdeploymentinfo()["deployments"]["lip005"]
                    require(dep["type"] == mode and dep["active"] and rpc.getbestblockhash() == parent, dep)
                else:
                    check_control(rpc, parent)
                tips = {entry["hash"]: entry["status"] for entry in rpc.getchaintips()}
                require(tips.get(tip) == "invalid", (stage, tips))
                print(mode, stage, "chainstate-only rebuild retained rejection of", tip, flush=True)

        rebuild(control, "-reindex", "restored")
        with node(control, work, clock=clock) as rpc:
            check_control(rpc, tip)
            require(rpc.gettxoutsetinfo()["hash_serialized_2"] == digest, "Restored UTXO set differs")
            report["recovery"] = {"parent": parent, "rejected": tip, "chainstate_only": "invalid",
                                  "restored": rpc.getbestblockhash(), "hash_serialized_2": digest}
            print("PASS", mode, "full reindex restored original tip and UTXO set", tip, flush=True)


def run(build, data, mode, recovery_control=None, *, schedule=None, slot=7, name="Trial"):
    proposal = CScript(bytes.fromhex(registration_script(slot, name, "11" * 32, "22" * 32)))
    report = trial_settings(mode, schedule, slot=slot, name=name)
    data.mkdir(mode=0o700, parents=True)
    check_height_override(build, data)
    report.update(network="regtest", height_override_rejected=True, steps=[])
    if mode == "disabled":
        with node(build, data) as rpc:
            check(rpc, report, 0, "disabled", "disabled")
            mine_proposal(rpc, proposal)
            check(rpc, report, 1, "disabled", "disabled")
        checks = "deployment absent, proposal ignored"
    else:
        run_schedule(build, data, report, proposal=proposal)
        if recovery_control:
            check_recovery(build, recovery_control, data, report)
        checks = "MWEB, threshold, proposal, rollback, restart, verifychain"
    (data / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    print("PASS", mode, "height override rejected,", checks, flush=True)


def add_profile_options(parser):
    parser.add_argument("--profile", type=Path, help="Production-format profile for a disposable regtest build")
    parser.add_argument("--profile-network", choices=tuple(NETWORKS), default="regtest",
                        help="Validate this source binding before deriving the regtest profile (default regtest)")


def trial_profile(parser, path, network="regtest"):
    if path is None:
        if network != "regtest":
            parser.error("--profile-network requires --profile")
        return None
    try:
        return load_profile(path, NETWORKS[network])
    except (OSError, ValueError) as error:
        parser.error(str(error))


def rehearsal_profile(profile):
    # The disposable binary derives the network binding from regtest chainparams.
    return profile._replace(networkgenesis=NETWORKS["regtest"])


def print_test_patch(mode, profile=None, *, parameters=None):
    """Print a unified diff for a disposable copy. Never modify the source tree."""
    import difflib

    path = Path(__file__).resolve().parents[1] / "src/chainparams.cpp"
    original = path.read_text(encoding="utf-8")
    marker = "        UpdateActivationParametersFromArgs(args);"
    guard = "    SelectBaseParams(network);"
    require(original.count(marker) == original.count(guard) == 1 and
            "Local regtest-only rehearsal" not in original, "Expected unmodified regtest parameters")
    params = deployment(mode, **(parameters or {}))
    schedule = """
        // Local regtest-only rehearsal, never enabled by the candidate binary.
        consensus.nRuleChangeActivationThreshold = 6048;
        consensus.nMinerConfirmationWindow = 8064;
"""
    if mode != "disabled":
        schedule += f"""        auto& peg = consensus.vDeployments[Consensus::DEPLOYMENT_LIP005];
        peg.bit = {params["bit"]};
"""
    if mode == "bip9":
        schedule += f"""
        peg.nStartTime = {params["start_time"]};
        peg.nTimeout = {params["timeout"]};
"""
    elif mode == "bip8":
        schedule += f"""
        peg.nStartTime = peg.nTimeout = 0;
        peg.nStartHeight = {params["start_height"]};
        peg.nTimeoutHeight = {params["timeout_height"]};
"""
    if profile is not None:
        require(mode in ("bip8", "bip9"), "Profile requires a private activation schedule")
        initial = bytes.fromhex(profile.initial_target)[::-1].hex()
        limit = bytes.fromhex(profile.limit)[::-1].hex()
        schedule += f"""        m_lip007_profile = lip007::ProfileParams{{
            {profile.algorithm}, {str(profile.aux).lower()}, {profile.genesis_time}ULL,
            uint256S("{initial}"), uint256S("{limit}"),
            {profile.spacing}ULL, {profile.epoch}U}};
"""
    reject_height = ('        if (args.IsArgSet("-lip005height")) {\n'
                     f'            throw std::runtime_error("{HEIGHT_ERROR}");\n'
                     '        }\n')
    changed = original.replace(marker, reject_height + marker + "\n" + schedule)
    changed = changed.replace(guard, '    if (network != CBaseChainParams::REGTEST) throw '
                              'std::runtime_error("Isolated LIP005 rehearsal accepts regtest only");\n' + guard)
    sys.stdout.writelines(difflib.unified_diff(original.splitlines(True), changed.splitlines(True),
                                              fromfile="a/src/chainparams.cpp", tofile="b/src/chainparams.cpp"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["bip8", "bip9", "disabled"], required=True)
    parser.add_argument("--print-patch", action="store_true", help="Print the regtest-only build patch and exit")
    parser.add_argument("--bindir", type=Path, help="Directory containing the patched regtest binaries")
    parser.add_argument("--output", type=Path, help="New directory for this isolated run")
    parser.add_argument("--recovery-control", type=Path,
                        help="Also test schedule recovery using the matched disabled rehearsal binary directory")
    add_profile_options(parser)
    add_schedule_options(parser)
    add_registration_options(parser)
    args = parser.parse_args()
    parameters = schedule_options(parser, args)
    try:
        registration_script(args.slot, args.name if args.name is not None else "Trial", "11" * 32, "22" * 32)
    except ValueError as error:
        parser.error(str(error))
    profile = trial_profile(parser, args.profile, args.profile_network)
    if args.profile and (not args.print_patch or args.mode == "disabled"):
        parser.error("--profile requires --print-patch with bip8 or bip9")
    if args.recovery_control and (args.mode == "disabled" or args.print_patch):
        parser.error("--recovery-control requires a BIP8 or BIP9 rehearsal run")
    if args.print_patch:
        print_test_patch(args.mode, profile, parameters=parameters)
    elif not args.bindir or not args.output:
        parser.error("Use --print-patch or supply both --bindir and --output")
    else:
        run(args.bindir.resolve(), args.output.resolve(), args.mode,
            args.recovery_control.resolve() if args.recovery_control else None,
            schedule=parameters, slot=args.slot, name=args.name if args.name is not None else "Trial")
