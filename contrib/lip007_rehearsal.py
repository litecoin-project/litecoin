#!/usr/bin/env python3
"""Run LIP007 v3 against either isolated LIP005 versionbits deployment."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess

from lip005_rehearsal import (
    CLOCK, MWEB_HEIGHT, PERIOD, PERIOD_SECONDS, RULES, THRESHOLD, add_profile_options, add_registration_options,
    add_schedule_options, advance, advance_trial, check_height_override, fund_mweb, mine_proposal, node,
    node_commands, registration_script, rehearsal_profile, require, run_schedule, schedule_options,
    trial_profile, trial_settings, verify_deployment,
)
from lip007_replay import write_capture
from lip007_work import solve_native, solve_parent, validate_max_tries
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.lip007 import APPROVAL_SCORE, GENESIS, HEADER, RULES as PROFILE_RULES, VOTING_WINDOW
from test_framework.messages import COIN, MWEBBlock, from_hex, hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal, assert_raises_rpc_error, wait_until_helper

WINDOW = 8064
ACKS = 4033
# Only the canonical script is static. Every run derives its own IDs from mined blocks.
VECTORS = Path(__file__).resolve().parents[1] / "doc/lips/vectors.json"
PROFILE = json.loads(VECTORS.read_text(encoding="utf-8"))["lifecycle"]
assert_equal((PROFILE["genesis"], PROFILE["rules"]), (GENESIS, PROFILE_RULES))


# Start both sides of the link on the same clock. Candidate runs advance it per child.
# Allow the full delayed registration and payout window.
CLOCK_OFFSET = 110000
END_CLOCK = CLOCK + CLOCK_OFFSET
DEFAULT_TRIES = 1000


def add_trial_options(parser):
    add_profile_options(parser)
    add_schedule_options(parser)
    add_registration_options(parser)
    parser.add_argument("--max-tries", type=int, default=DEFAULT_TRIES, help="Attempts per proof (default 1000)")
    parser.add_argument("--solver", type=Path, help="Local executable for bounded native and AuxPoW jobs")


def trial_options(parser, options):
    profile = trial_profile(parser, options.profile, options.profile_network)
    name = options.name if options.name is not None else ("Trial" if profile else "Regtest")
    try:
        registration_script(options.slot, name, GENESIS, PROFILE_RULES)
    except ValueError as exc:
        parser.error(str(exc))
    return dict(profile=profile, max_tries=options.max_tries, solver=options.solver,
                schedule=schedule_options(parser, options), slot=options.slot, name=name)


def trial_report(mode, delayed, profile, *, max_tries=DEFAULT_TRIES, solver=None, children=113, relay_seconds=0,
                 schedule=None, slot=7, name=None):
    if name is None:
        name = "Trial" if profile else "Regtest"
    report = trial_settings(mode, schedule, slot=slot, name=name)
    report.update(network="regtest", steps=[], delayed=delayed, work=dict(max_tries=validate_max_tries(max_tries)),
                  end_time=report["deployment_clock"] + CLOCK_OFFSET)
    if delayed:
        check_missed_period(report)
    if solver is not None:
        require(solver.is_file(), "Expected a local solver executable")
        report["work"]["solver"] = str(solver.resolve())
    if profile is not None:
        profile.validate()
        report["source_profile"] = dict(networkgenesis=profile.networkgenesis, manifest=profile.manifest,
                                        genesis=profile.genesis, rules=profile.rules)
        profile = rehearsal_profile(profile)
        report["profile"] = dict(profile._asdict(), manifest=profile.manifest, genesis=profile.genesis,
                                 rules=profile.rules, registration_script=profile.registration_script(slot, name))
        # Start the sidechain clock after registration. Do not move the BIP9
        # voting periods into a later candidate's genesis year.
        start = report["start_time"] = max(report["end_time"], profile.genesis_time + 1)
        report["clock_limit"] = start + (children - 1) * profile.spacing + relay_seconds
        require(report["clock_limit"] < 2**32, "Profile exceeds the regtest mock clock")
    else:
        report["registration_script"] = registration_script(slot, name, GENESIS, PROFILE_RULES)
    return report


def check_missed_period(report):
    if report["mode"] == "bip8":
        require(report["schedule"]["timeout_height"] > report["first_signal_height"] + PERIOD,
                "BIP8 forces lock-in at the first tally. Use a later timeout for a missed period")
    else:
        require(report["base_time"] + 2 * PERIOD_SECONDS < report["schedule"]["timeout"],
                "BIP9 expires at the first tally. Use a later timeout for a missed period")


def service_node(build, data, report, *, extra_args, fallback=None, abstain=False):
    """Reopen both nodes on the same clock, even after a long simulated interval."""
    clock = report.get("clock", report.get("start_time", fallback if fallback is not None else report["end_time"]))
    if "profile" in report:
        # Old synthetic Litecoin timestamps must not put a restarted node back
        # in IBD. Cover the entire mock run before peer inactivity checks start.
        end = report["clock_limit"]
        extra_args = [*extra_args, f"-maxtipage={max(86400, end - report['deployment_clock'] + 1)}",
                      f"-peertimeout={max(60, end - clock + 1)}"]
    return node(build, data, clock=clock, extra_args=extra_args, abstain=abstain)


def proposal_script(report):
    return CScript(bytes.fromhex(report.get("profile", report)["registration_script"]))


def save(root, report):
    (root / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def delayed_schedule(build, data, report):
    """Miss by one signal, then reach the threshold one period later."""
    first, active = report["first_signal_height"], report["activation_target"]
    clock = report["deployment_clock"]
    with node(build, data, clock=report["base_time"]) as rpc:
        verify_deployment(rpc, report)
        rpc.createwallet("test", False, False, "", False, True, True)
        rpc.generatetoaddress(1, rpc.getnewaddress())
        advance_trial(rpc, report, first + THRESHOLD - 2)
        verify_deployment(rpc, report)
    with node(build, data, abstain=True, clock=clock) as rpc:
        advance_trial(rpc, report, first + PERIOD - 1)
        status = verify_deployment(rpc, report)
        assert_equal((status["statistics"]["count"], status["status_next"]), (THRESHOLD - 1, "started"))
    with node(build, data, clock=clock) as rpc:
        advance_trial(rpc, report, active - 1)
        fund_mweb(rpc, report)
        assert_equal(verify_deployment(rpc, report)["status_next"], "locked_in")
        mine_proposal(rpc, proposal_script(report))
        info = rpc.getlip005info()
        assert_equal((info["activationheight"], info["slots"]), (None, [None] * 256))
        advance(rpc, active + PERIOD - 1)
        assert_equal(rpc.getlip005info()["activationheight"], active + PERIOD)
        mine_proposal(rpc, proposal_script(report))
    report["missed_threshold"] = THRESHOLD - 1


def register(build, root, report):
    data = root / "primary"
    data.mkdir()
    check_height_override(build, data)
    if report["delayed"]:
        delayed_schedule(build, data, report)
    else:
        run_schedule(build, data, report, proposal=proposal_script(report))

    with node(build, data, clock=report["deployment_clock"]) as rpc:
        info = rpc.getlip005info()
        height = info["height"]
        assert_equal(height, report["activation_target"] + (PERIOD if report["delayed"] else 0))
        assert_equal(info["activationheight"], height)
        reg = info["slots"][report["slot"]]
        origin = info["bestblock"]
        network = bytes.fromhex(rpc.getblockhash(0))[::-1]
        proposal = rpc.getlip005registration(reg, origin)
        assert_equal((proposal["state"], proposal["proposal"]), ("proposed", proposal_script(report).hex()))
        expected = hash256(b"LIP5/reg" + network + bytes([report["slot"]]) + bytes.fromhex(origin)[::-1]
                           + struct.pack("<I", proposal["origin"]["vout"]))
        assert_equal(reg, expected.hex())
        report.update(scope={"networkgenesis": network.hex(), "registration": reg},
                      deployment=height, origin=origin)
        last = proposal["vote"]["lastvote"]
        assert_equal(last, height + WINDOW)
        ack = CScript(bytes.fromhex(proposal["vote"]["ackscript"]))
    scope = report["scope"]
    args = [f"-lip007registration={reg}"]
    if report.get("pruned"):
        args.extend(["-prune=1", "-fastprune=1"])
    with node(build, data, clock=report["deployment_clock"], extra_args=args) as rpc:
        side = rpc.getlip007info(scope)
        assert_equal((side["state"], side["eligible"]), ("proposed", False))
        rpc.setmocktime(report["base_time"] + last)
        # Confirm a transparent output from early funds during the first ACK.
        report["funding"] = rpc.sendtoaddress(rpc.getnewaddress("", "bech32"), 2)
        for count in range(1, ACKS + 1):
            mine_proposal(rpc, ack)
            if count in (1, ACKS - 1, ACKS):
                state = rpc.getlip005registration(reg, rpc.getbestblockhash())
                assert_equal((state["vote"]["approvals"], state["state"]), (count, "proposed"))
                require(not rpc.getlip007info(scope)["eligible"], "Early LIP007 activation")
                print(report["mode"], "registration ACKs", count, flush=True)
        require(rpc.gettransaction(report["funding"])["confirmations"] > 0, "Funding did not confirm")
        advance(rpc, last - 1)
        require(not rpc.getlip007info(scope)["eligible"], "Early eligibility")
        advance(rpc, last)
        decided = rpc.getbestblockhash()
        state = rpc.getlip005registration(reg, decided)
        assert_equal((state["state"], state["activation"], state["vaultbalance"]), ("active", decided, 0))
        info = rpc.getlip007info(scope)
        assert_equal(info["tips"], {"litecoin": decided, "sidechain": report.get("profile", PROFILE)["genesis"]})
        assert_equal(info["reference"], {"height": last, "hash": decided})
        assert_equal((info["state"], info["eligible"], info["syncing"]), ("active", True, False))
        rpc.invalidateblock(decided)
        rolled = rpc.getlip007info(scope)
        assert_equal((rolled["state"], rolled["eligible"]), ("proposed", False))
        rpc.reconsiderblock(decided)
        assert_equal(rpc.getlip007info(scope), info)
        report.update(activation=last, deciding=decided, approvals=ACKS)
        save(root, report)
        print("PASS", report["mode"], "registration, activation and rollback at", last, flush=True)


def rewind_deployment(build, root, report):
    """Cross the first enforcing block with an existing journal, then restart."""
    scope = report["scope"]
    args = [f"-lip007registration={scope['registration']}"]
    data = root / "primary"
    with service_node(build, data, report, extra_args=args) as rpc:
        expected = rpc.getlip007info(scope)
        assert_equal(expected["tips"], {"litecoin": report["deciding"], "sidechain": report.get("profile", PROFILE)["genesis"]})
        rpc.invalidateblock(report["origin"])
        assert_equal(rpc.getblockcount(), report["deployment"] - 1)
        assert_equal(rpc.getlip005info()["slots"][report["slot"]], None)
        before = rpc.getlip007info(scope)
        assert_equal((before["state"], before["eligible"], before["reference"]), (None, False, None))
    with service_node(build, data, report, extra_args=args) as rpc:
        assert_equal(rpc.getlip007info(scope), before)
        rpc.reconsiderblock(report["origin"])
        assert_equal(rpc.getlip007info(scope), expected)
    report["deployment_rewind"] = True
    save(root, report)
    print("PASS", report["mode"], "rewind and restart before deployment", report["deployment"], flush=True)


def bootstrap(build, root, report):
    """Independently validate the stopped primary's raw Litecoin blocks."""
    observer = root / "observer"
    blocks = observer / "regtest/blocks"
    blocks.mkdir(parents=True)
    for path in (root / "primary/regtest/blocks").glob("blk*.dat"):
        shutil.copyfile(path, blocks / path.name)
    args, _, _ = node_commands(build, observer, clock=report["end_time"])
    subprocess.run([*args, "-disablewallet", "-reindex", "-stopafterblockimport"],
                   check=True, timeout=600)


@contextmanager
def pair(build, root, report):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        endpoint = f"127.0.0.1:{sock.getsockname()[1]}"
    scope = report["scope"]
    registration = f"-lip007registration={scope['registration']}"
    with service_node(build, root / "primary", report,
                      extra_args=[registration, f"-lip007bind={endpoint}"]) as first, \
         service_node(build, root / "observer", report,
                      extra_args=[registration, "-disablewallet", f"-lip007connect={endpoint}"]) as second:
        assert_equal(first.getbestblockhash(), second.getbestblockhash())
        nodes = (first, second)
        synced(nodes, scope)
        yield nodes


def synced(nodes, scope):
    info = nodes[0].getlip007info(scope)
    assert_equal((info["eligible"], info["syncing"], info["state"]), (True, False, "active"))
    for peer in nodes[1:]:
        wait_until_helper(lambda: peer.getlip007info(scope) == info, timeout=90)
    return info["tips"]


def template_block(rpc, script=None, payout=None):
    params = {"rules": RULES}
    if payout:
        params["lip005"] = {"tip": rpc.getbestblockhash(), "scripts": [], "payouts": [payout]}
    template = rpc.getblocktemplate(params)
    height = template["height"]
    coinbase = create_coinbase(height=height, extra_output_script=script)
    coinbase.vout[0].nValue = template["coinbasevalue"]
    coinbase.rehash()
    block = create_block(tmpl=template, coinbase=coinbase, ntime=template["mintime"],
                         txlist=[tx["data"] for tx in template["transactions"]])
    block.mweb_block = from_hex(MWEBBlock(), template["mweb"])
    add_witness_commitment(block)
    return block


def publish(nodes, block):
    raw = block.serialize().hex()
    for rpc in nodes:
        assert_equal(rpc.submitblock(raw), None)


def mine(nodes, script=None, payout=None):
    block = template_block(nodes[0], script, payout)
    block.solve()
    publish(nodes, block)
    return block.hash


def advance_child_clock(nodes, report):
    # Match the configured spacing even for two-block epochs. Mining a whole
    # maturity window at one mock time would compound difficulty every epoch.
    if "profile" in report:
        spacing = report["profile"]["spacing"]
        clock = report.get("clock", report["start_time"] - spacing) + spacing
        require(clock <= report["clock_limit"], "Profile exceeds the regtest mock clock")
        report["clock"] = clock
        for peer in nodes:
            peer.setmocktime(report["clock"])


def child(nodes, report, miner, *, aux=False, fee=0, signed=None, clock_peer=None):
    scope = report["scope"]
    advance_child_clock(nodes if clock_peer is None else (*nodes, clock_peer), report)
    rpc = nodes[0]
    tips = synced(nodes, scope)
    job = rpc.getlip007job(scope, tips, int(aux), miner)
    header = bytes.fromhex(job["header"])
    assert_equal((job["mode"], job["miner"], job["fees"]), (int(aux), miner, fee))
    assert_equal(HEADER.unpack(header)[10:12], (bytes.fromhex(miner), fee))
    body = bytes(4)
    if signed:
        tx = bytes.fromhex(signed)
        body = struct.pack("<II", 1, len(tx)) + tx
    assert_equal(job["body"], body.hex())
    submit_job(nodes, report, job)
    return job["height"]


def submit_job(nodes, report, job):
    """Mine the child and, for merged work, connect its actual Litecoin parent."""
    scope, work = report["scope"], report["work"]
    rpc = nodes[0]
    header = bytes.fromhex(job["header"])
    if "profile" in report:
        assert_equal(HEADER.unpack(header)[7], report["clock"])
    target = int.from_bytes(bytes.fromhex(job["target"]), "little")
    solver = Path(work["solver"]) if "solver" in work else None
    aux = job["mode"] == 1
    if aux:
        parent = template_block(rpc, CScript(bytes.fromhex(job["commitment"])))
        proof, tries = solve_parent(parent, target, work["max_tries"], solver=solver)
    else:
        header, tries = solve_native(header, job["algorithm"], target, work["max_tries"], solver=solver)
        proof = header[-8:]
    result = rpc.submitlip007work(scope, job["jobid"], proof.hex())
    assert_equal(result["status"], "accepted")
    assert_equal(result["child"], hash256(b"LIP7/id" + header).hex())
    totals = work.setdefault("auxpow" if aux else "native", dict(jobs=0, tries=0, peak=0))
    totals["jobs"] += 1
    totals["tries"] += tries
    totals["peak"] = max(totals["peak"], tries)
    assert_equal(synced(nodes, scope), result["tips"])
    if aux:
        publish(nodes, parent)
        assert_equal(synced(nodes, scope)["litecoin"], parent.hash)
    return header + bytes.fromhex(job["body"]) + (proof if aux else b"")


def key(rpc):
    pubkey = rpc.getaddressinfo(rpc.getnewaddress("", "bech32"))["pubkey"]
    witness = "21" + pubkey + "ac"
    return witness, hashlib.sha256(bytes.fromhex(witness)).hexdigest()


def balances(nodes, scope, owner, *, spendable=0, pending=0, immature=0, reserved=0):
    tips = synced(nodes, scope)
    for rpc in nodes:
        row = rpc.getlip007account(scope, tips, owner)
        assert_equal((row["spendable"], row["pending"], row["immature"], row["reserved"]),
                     (spendable, pending, immature, reserved))


def peg(rpc, scope):
    return rpc.getlip005registration(scope["registration"], rpc.getbestblockhash())


def deposit(nodes, report, owner):
    rpc = nodes[0]
    scope, control = report["scope"], report["control"]
    assert_equal(synced(nodes, scope), {"litecoin": report["deciding"], "sidechain": report.get("profile", PROFILE)["genesis"]})
    tip = rpc.getbestblockhash()
    tx = rpc.walletcreatefundedlip005psbt(scope, tip, *owner, COIN, 10000)
    signed = rpc.walletprocesspsbt(tx["psbt"], True, "ALL")
    assert_equal(signed["complete"], True)
    txid = rpc.sendrawtransaction(rpc.finalizepsbt(signed["psbt"])["hex"])
    mine(nodes)
    for peer in nodes:
        state = peg(peer, scope)
        assert_equal(state["vaultbalance"], COIN)
        assert_equal(state["outpoint"], {"txid": txid, "vout": 0})
    for _ in range(22):
        mine(nodes)
    if "profile" in report:
        job = rpc.getlip007job(scope, synced(nodes, scope), 0, control)
        profile = report["profile"]
        assert_equal((job["algorithm"], job["target"]), (profile["algorithm"], profile["initial_target"]))
    child(nodes, report, control)
    assert_equal(rpc.gettxout(txid, 0)["confirmations"], 23)
    balances(nodes, scope, owner[1], pending=COIN)
    mine(nodes)
    child(nodes, report, control)
    assert_equal(rpc.gettxout(txid, 0)["confirmations"], 24)
    balances(nodes, scope, owner[1], spendable=COIN)
    report["deposit"] = txid
    print("PASS", report["mode"], "1 LTC pending at 23 and spendable at 24 confirmations", flush=True)


NATIVE = 25000
AUX = 30000
SHARE = 1000


def transact(nodes, report, sender, sequence, action, miner, *, aux=False, fee=0):
    scope = report["scope"]
    rpc = nodes[0]
    tips = synced(nodes, scope)
    signed = rpc.signlip007transaction(scope, tips, *sender, sequence, fee, action)
    assert_equal((signed["owner"], signed["sequence"], signed["fee"]), (sender[1], sequence, fee))
    queued = rpc.submitlip007transaction(scope, tips, signed["hex"])
    assert_equal((queued["status"], queued["txid"]), ("queued", signed["txid"]))
    height = child(nodes, report, miner, aux=aux, fee=fee, signed=signed["hex"])
    return height, signed


def transfer(nodes, report, sender, recipient, amount, miner, *, aux=False, fee=0):
    action = {"type": "transfer", "witnessscript": recipient[0], "program": recipient[1], "amount": amount}
    height, _ = transact(nodes, report, sender, 0, action, miner, aux=aux, fee=fee)
    return height


def rewards(nodes, report, owner, native, merged):
    scope, control = report["scope"], report["control"]
    peer = key(nodes[0])
    first = transfer(nodes, report, owner, peer, 1000000, native[1], fee=NATIVE)
    balances(nodes, scope, native[1], immature=NATIVE)
    use_aux = report.get("profile", {}).get("aux", True)
    second = transfer(nodes, report, peer, owner, 1000000 - AUX, merged[1], aux=use_aux, fee=AUX)
    assert_equal(second, first + 1)
    balances(nodes, scope, merged[1], immature=AUX)
    balances(nodes, scope, peer[1])
    balances(nodes, scope, owner[1], spendable=COIN - NATIVE - AUX)
    for offset in range(1, 101):
        height = child(nodes, report, control)
        assert_equal(height, second + offset)
        for start, program, amount in ((first, native[1], NATIVE), (second, merged[1], AUX)):
            if height == start + 99:
                balances(nodes, scope, program, immature=amount)
            elif height == start + 100:
                balances(nodes, scope, program, spendable=amount)
    balances(nodes, scope, control)
    # Spend each entire reward, then send it back for the miner's exit.
    for account, amount, aux in ((native, NATIVE, False), (merged, AUX, use_aux)):
        recipient = key(nodes[0])
        transfer(nodes, report, account, recipient, amount, control, aux=aux)
        balances(nodes, scope, account[1])
        balances(nodes, scope, recipient[1], spendable=amount)
        transfer(nodes, report, recipient, account, amount, control, aux=aux)
        balances(nodes, scope, recipient[1])
        balances(nodes, scope, account[1], spendable=amount)
    report["rewards"] = {"native": NATIVE, ("auxpow" if use_aux else "native2"): AUX, "maturity": 100}
    print("PASS", report["mode"], "both rewards fully credited, matured and spent", flush=True)


def propose(nodes, report):
    rpc = nodes[0]
    scope = report["scope"]
    reg = bytes.fromhex(scope["registration"])
    control = report["control"] = key(rpc)[1]
    owner, native, merged = key(rpc), key(rpc), key(rpc)
    deposit(nodes, report, owner)
    rewards(nodes, report, owner, native, merged)
    reference = rpc.getblockcount()
    exits = []
    second = "auxpow" if "auxpow" in report["rewards"] else "native2"
    for name, sender, amount in (("user", owner, COIN - NATIVE - AUX),
                                 ("native", native, NATIVE), (second, merged, AUX)):
        destination = rpc.getaddressinfo(rpc.getnewaddress("", "bech32"))
        assert_equal(destination["ismine"], True)
        script = bytes.fromhex(destination["scriptPubKey"])
        net = amount - SHARE
        terms = struct.pack("<32sQIB", bytes.fromhex(sender[1]), 1, reference, len(script))
        terms += script + struct.pack("<QQ", net, SHARE)
        request = hash256(b"LIP5/request" + reg + terms).hex()
        action = {"type": "request", "destination": script.hex(), "net": net, "share": SHARE}
        _, signed = transact(nodes, report, sender, 1, action, control)
        assert_equal(signed["request"], request)
        balances(nodes, scope, sender[1], reserved=amount)
        exits.append(dict(name=name, owner=sender[1], request=request, terms=terms.hex(),
                          script=script.hex(), net=net))
    exits.sort(key=lambda item: item["request"])
    entries = b"".join(bytes.fromhex(item["request"] + item["terms"]) for item in exits)
    fee = len(exits) * SHARE
    payload = b"LIP5\x01\x05" + reg + bytes([len(exits)]) + entries + struct.pack("<QQ", COIN - fee, fee)
    first = mine(nodes, CScript([OP_RETURN, payload]))
    bid = hash256(b"LIP5/bundle" + reg + bytes.fromhex(first)[::-1] + struct.pack("<I", 1)).hex()
    for peer in nodes:
        bundle = peer.getlip005bundle(scope["registration"], bid, first)
        assert_equal((bundle["score"], bundle["payout"], bundle["fee"]), (0, COIN - fee, fee))
        assert_equal(peer.getblockcount(), reference + 1)
    report.update(exits=exits, fee=fee, bundle=bid, proposal_height=reference + 1,
                  proposal_hash=first, proposal_tips=synced(nodes, scope))
    print("PASS", report["mode"], "three withdrawals proposed", bid, flush=True)


def vote(nodes, root, report, *, relay=False):
    scope, bid = report["scope"], report["bundle"]
    reg = scope["registration"]
    support = CScript([OP_RETURN, b"LIP5\x01\x06" + bytes.fromhex(reg) + b"\x01" + bytes.fromhex(bid)])
    height = report["proposal_height"]
    assert_equal(synced(nodes, scope), report["proposal_tips"])
    assert_equal(nodes[0].getbestblockhash(), report["proposal_hash"])
    for rpc in nodes:
        params = rpc.getlip005info()["parameters"]
        assert_equal((params["approvalscore"], params["votingwindow"]), (APPROVAL_SCORE, VOTING_WINDOW))
    report["scores"] = []
    # In the peer test only the producer receives submitblock. Alternate
    # producers after the other node has independently caught up.
    producer, observer = nodes
    checkpoints = (1, 100, 1000, VOTING_WINDOW // 2, 32767, 32768, APPROVAL_SCORE - 1, APPROVAL_SCORE)
    for score in range(1, APPROVAL_SCORE + 1):
        tip = mine((producer,) if relay else nodes, support)
        if score in checkpoints or score % 5000 == 0:
            if relay:
                wait_until_helper(lambda: observer.getbestblockhash() == tip, timeout=240)
                producer, observer = observer, producer
            authorized = score == APPROVAL_SCORE
            for rpc in nodes:
                assert_equal((rpc.getbestblockhash(), rpc.getblockcount()), (tip, height + score))
                bundle = rpc.getlip005bundle(reg, bid, tip)
                assert_equal(bundle["score"], score)
                assert_equal(bundle["approvedheight"], height + score if authorized else None)
                assert_equal(peg(rpc, scope)["authorized"], bid if authorized else None)
            assert_equal(synced(nodes, scope)["litecoin"], tip)
            report["scores"].append(score)
            save(root, report)
            print(report["mode"], "bundle score", score, "authorized", authorized, flush=True)
    report["approved"] = tip
    save(root, report)


def check_paid(nodes, report):
    scope, txid = report["scope"], report["payout"]
    tips = synced(nodes, scope)
    assert_equal(tips, report["paid_tips"])
    for rpc in nodes:
        state = peg(rpc, scope)
        assert_equal((state["vaultbalance"], state["outpoint"], state["authorized"], state["pending"]),
                     (0, None, None, []))
        assert_equal(rpc.gettxout(report["deposit"], 0, False), None)
        assert_equal(rpc.getlip007info(scope)["litecoinlag"], 0)
        for index, item in enumerate(report["exits"]):
            output = rpc.gettxout(txid, index, False)
            assert_equal((output["value"] * COIN, output["scriptPubKey"]["hex"]),
                         (item["net"], item["script"]))
            req = rpc.getlip007request(scope, tips, item["request"])
            assert_equal((req["phase"], req["projected"]["phase"], req["reserved"]), ("paid", "paid", 0))
    for item in report["exits"]:
        balances(nodes, scope, item["owner"])
    # All three distinct destinations belong to the same test wallet.
    nodes[0].syncwithvalidationinterfacequeue()
    receipt = nodes[0].gettransaction(txid)
    assert_equal((receipt["confirmations"], receipt["amount"] * COIN), (1, COIN - report["fee"]))
    assert_equal(sorted((out["vout"], out["amount"] * COIN) for out in receipt["details"]),
                 [(i, item["net"]) for i, item in enumerate(report["exits"])])


def settle(nodes, report):
    scope, bid, fee = report["scope"], report["bundle"], report["fee"]
    reg = scope["registration"]
    rpc = nodes[0]
    assert_equal(rpc.getbestblockhash(), report["approved"])
    child(nodes, report, report["control"])
    tips = synced(nodes, scope)
    for item in report["exits"]:
        assert_equal(rpc.getlip007request(scope, tips, item["request"])["phase"], "authorized")
        balances(nodes, scope, item["owner"], reserved=item["net"] + SHARE)
    payout = rpc.createlip005payout(reg, bid, tips["litecoin"])
    assert_equal(nodes[1].createlip005payout(reg, bid, tips["litecoin"]), payout)
    assert_equal((payout["fee"], payout["vaultbalanceafter"]), (fee, 0))
    assert_equal(payout["vaultinput"], {"txid": report["deposit"], "vout": 0})
    decoded = rpc.decoderawtransaction(payout["hex"])
    assert_equal(len(decoded["vout"]), len(report["exits"]))
    txid = report["payout"] = decoded["txid"]
    block = template_block(rpc, payout={"id": reg, "bundle": bid})
    assert_equal(block.vtx[1].hash, txid)
    assert_equal(block.vtx[-1].hogex, True)
    assert_equal(block.vtx[0].vout[0].nValue, fee)
    block.solve()
    publish(nodes, block)
    interim = synced(nodes, scope)
    for item in report["exits"]:
        view = rpc.getlip007request(scope, interim, item["request"])
        assert_equal((view["phase"], view["projected"]["phase"]), ("authorized", "paid"))
    child(nodes, report, report["control"])
    report["paid_tips"] = synced(nodes, scope)
    check_paid(nodes, report)
    print("PASS", report["mode"], "wallet payout", txid, "fee", fee, "vault empty", flush=True)

    for peer in nodes:
        peer.invalidateblock(block.hash)
        state = peg(peer, scope)
        assert_equal((state["authorized"], state["vaultbalance"], state["outpoint"]),
                     (bid, COIN, payout["vaultinput"]))
        assert_equal(peer.gettxout(txid, 0, False), None)
    assert_equal(synced(nodes, scope), tips)
    for item in report["exits"]:
        balances(nodes, scope, item["owner"], reserved=item["net"] + SHARE)
        assert_equal(rpc.getlip007request(scope, tips, item["request"])["phase"], "authorized")
    for peer in nodes:
        peer.reconsiderblock(block.hash)
    check_paid(nodes, report)
    report["payout_rollback"] = True


def finish(build, root, report):
    with pair(build, root, report) as nodes:
        settle(nodes, report)
    with pair(build, root, report) as nodes:
        check_paid(nodes, report)
        report["final"] = nodes[0].getlip007info(report["scope"])
        for role, rpc in zip(("primary", "observer"), nodes):
            write_capture(root / role, rpc, dict(report, clock=report.get("clock", report["end_time"])))
    report["payout_restart"] = True
    save(root, report)
    print("PASS", report["mode"], "two-node payout rollback, reconnect and restart", flush=True)


def competing_histories(build, root, report):
    """Switch a funded journal between two valid, equal-work Litecoin forks."""
    data, mode, scope = root / "primary", report["mode"], report["scope"]
    start, active = report["first_signal_height"], report["activation_target"]
    args = [f"-lip007registration={scope['registration']}"]
    with service_node(build, data, report, extra_args=args) as rpc:
        owner = key(rpc)
        report["control"] = key(rpc)[1]
        deposit((rpc,), report, owner)
        funded = rpc.getlip007info(scope)
        height = funded["heights"]["litecoin"]
        original = funded["tips"]["litecoin"]
        account = rpc.getlip007account(scope, funded["tips"], owner[1])
        vault = peg(rpc, scope)
        split = rpc.getblockhash(start + THRESHOLD - 1)
        pegin = rpc.gettransaction(report["mweb_pegin"])["hex"]

    # Reuse only the first MWEB peg-in from the shared funds. Keep the wallet
    # from rebroadcasting transactions from the disconnected branch.
    args.append("-disablewallet")

    # Keep the same registration and journal. Replace the decisive signal
    # with an abstention, then signal normally throughout the next period.
    with service_node(build, data, report, extra_args=args, abstain=True) as rpc:
        rpc.invalidateblock(split)
        rpc.setmocktime(report["deployment_clock"])  # Rebuild at the original BIP9 voting times.
        assert_equal(rpc.getblockcount(), start + THRESHOLD - 2)
        advance(rpc, start + PERIOD - 1)
        status = rpc.getdeploymentinfo()["deployments"]["lip005"][mode]
        assert_equal((status["statistics"]["count"], status["status_next"]), (THRESHOLD - 1, "started"))

    def check_alternate(rpc):
        info = rpc.getlip005info()
        assert_equal((info["bestblock"], info["activationheight"], info["slots"][report["slot"]]),
                     (alternate, active + PERIOD, replacement))
        assert_equal(rpc.getlip005registration(replacement, alternate)["state"], "proposed")
        assert_equal(rpc.gettxout(report["deposit"], 0, False), None)
        side = rpc.getlip007info(scope)
        assert_equal(side["tips"], {"litecoin": alternate, "sidechain": None})
        assert_equal(side["heights"], {"litecoin": height, "sidechain": None})
        assert_equal((side["state"], side["eligible"], side["syncing"]), (None, False, True))
        assert_equal((side["reference"], side["litecoinlag"]), (None, None))
        assert_raises_rpc_error(-28, "LIP007 view unavailable", rpc.getlip007account, scope, funded["tips"], owner[1])

    def check_funded(rpc):
        info = rpc.getlip005info()
        assert_equal((info["bestblock"], info["activationheight"], info["slots"][report["slot"]]),
                     (original, active, scope["registration"]))
        assert_equal(rpc.getlip007info(scope), funded)
        assert_equal(peg(rpc, scope), vault)
        assert_equal(rpc.getlip007account(scope, funded["tips"], owner[1]), account)
        assert_equal(rpc.gettxout(report["deposit"], 0, False)["confirmations"], 24)

    with service_node(build, data, report, extra_args=args) as rpc:
        rpc.setmocktime(report["deployment_clock"])
        # Reuse the MWEB transaction only if the fork removed its first HogEx.
        if rpc.getblockcount() < MWEB_HEIGHT:
            advance(rpc, MWEB_HEIGHT - 1)
            assert_equal(rpc.sendrawtransaction(pegin), report["mweb_pegin"])
            if MWEB_HEIGHT < active:
                mine_proposal(rpc, None)
        advance(rpc, active - 1)
        mine_proposal(rpc, proposal_script(report))
        mweb = rpc.getblock(rpc.getblockhash(MWEB_HEIGHT))
        require(report["mweb_pegin"] in mweb["tx"], "Missing MWEB peg-in on competing branch")
        assert_equal(rpc.getlip005info()["slots"][report["slot"]], None)
        advance(rpc, active + PERIOD - 1)
        mine_proposal(rpc, proposal_script(report))
        replacement = rpc.getlip005info()["slots"][report["slot"]]
        require(replacement and replacement != scope["registration"], "Expected a new registration in the same slot")
        advance(rpc, height)
        alternate = rpc.getbestblockhash()
        assert_equal(rpc.getblockheader(alternate)["chainwork"], rpc.getblockheader(original)["chainwork"])
        check_alternate(rpc)

    with service_node(build, data, report, extra_args=args) as rpc:
        check_alternate(rpc)
        rpc.reconsiderblock(split)
        # Do not rely on which equal-work tip the node saw first.
        rpc.preciousblock(original)
        check_funded(rpc)
        rpc.preciousblock(alternate)
        check_alternate(rpc)
        rpc.preciousblock(original)
        check_funded(rpc)
        # The preciousblock preference is transient. Break the tie before
        # restarting and confirm the restored journal can accept a new child.
        advance(rpc, height + 1)
        assert_equal(child((rpc,), report, report["control"]), funded["heights"]["sidechain"] + 1)
        final = rpc.getlip007info(scope)

    with service_node(build, data, report, extra_args=args) as rpc:
        assert_equal(rpc.getlip007info(scope), final)
        balances((rpc,), scope, owner[1], spendable=COIN)
        state = peg(rpc, scope)
        assert_equal((state["outpoint"], state["vaultbalance"]), (vault["outpoint"], COIN))
        write_capture(data, rpc, dict(report, clock=report.get("clock", report["end_time"])))
    report["competing"] = dict(height=height, original=original, alternate=alternate,
                               replacement=replacement, restored=funded, final=final)
    save(root, report)
    print("PASS", mode, "competing activations, funded journal recovery and restart", flush=True)


def prune_delayed(build, root, report):
    """Reclaim files beyond the old static cap, preserving the funded journal."""
    scope = report["scope"]
    data = root / "primary"
    args = ["-prune=1", "-fastprune=1", f"-lip007registration={scope['registration']}"]
    with service_node(build, data, report, extra_args=args) as rpc:
        report["control"] = key(rpc)[1]
        owner = key(rpc)
        deposit((rpc,), report, owner)
        advance(rpc, report["activation"] + 1024)
        child((rpc,), report, report["control"])
        funded = rpc.getlip007info(scope)
        vault = peg(rpc, scope)
        assert_equal(vault["vaultbalance"], COIN)
        balances((rpc,), scope, owner[1], spendable=COIN)

    # Restart first so the durable and target tips share the entire prefix.
    with service_node(build, data, report, extra_args=args) as rpc:
        assert_equal(rpc.getlip007info(scope), funded)
        old_floor = report["activation_target"] + WINDOW
        last = rpc.pruneblockchain(rpc.getblockcount())
        require(old_floor <= last < report["activation"], f"Unexpected prune boundary {last}")
        assert_equal(rpc.getblockchaininfo()["pruneheight"], last + 1)
        assert_raises_rpc_error(-1, "pruned", rpc.getblock, rpc.getblockhash(old_floor), 0)
        assert_equal(rpc.getblock(report["deciding"])["height"], report["activation"])

    with service_node(build, data, report, extra_args=args) as rpc:
        assert_equal(rpc.getlip007info(scope), funded)
        rpc.invalidateblock(report["deciding"])
        assert_equal(rpc.getlip007info(scope)["state"], "proposed")
        rpc.reconsiderblock(report["deciding"])
        assert_equal(rpc.getlip007info(scope), funded)
        assert_equal(peg(rpc, scope), vault)
        balances((rpc,), scope, owner[1], spendable=COIN)
    report.update(last_pruned=last, funded=funded, rollback=True)
    save(root, report)
    print("PASS", report["mode"], "pruned through", last, "restart and funded rollback", flush=True)


def run(build, root, mode, delayed, *, competing=False, profile=None, pruned=False, **settings):
    report = trial_report(mode, delayed or pruned, profile, children=3 if competing or pruned else 113, **settings)
    if competing:
        check_missed_period(report)
    if pruned:
        report["pruned"] = True
    root.mkdir(mode=0o700, parents=True)
    register(build, root, report)
    if pruned:
        prune_delayed(build, root, report)
        return
    if competing:
        competing_histories(build, root, report)
        return
    bootstrap(build, root, report)
    rewind_deployment(build, root, report)
    with pair(build, root, report) as nodes:
        propose(nodes, report)
        save(root, report)
    with pair(build, root, report) as nodes:
        vote(nodes, root, report)
    finish(build, root, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True, help="Directory containing the private regtest binaries")
    parser.add_argument("--mode", choices=["bip9", "bip8"], required=True)
    parser.add_argument("--output", type=Path, required=True, help="Fresh directory for regtest data and result.json")
    add_trial_options(parser)
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--pruned", action="store_true", help="Delay lock-in, fund, prune and roll back")
    scenario.add_argument("--competing", action="store_true", help="Switch activation histories after a 1 LTC deposit")
    scenario.add_argument("--delayed", action="store_true", help="Miss the first threshold by one signal")
    options = parser.parse_args()
    if options.output.exists():
        parser.error("--output must be a new directory")
    run(options.bindir.resolve(), options.output.resolve(), options.mode, options.delayed,
        competing=options.competing, pruned=options.pruned, **trial_options(parser, options))
