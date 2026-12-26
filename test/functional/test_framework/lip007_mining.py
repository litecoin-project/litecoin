# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise both mining modes with real jobs, peers and competing retargets."""

import struct
from pathlib import Path

from test_framework.lip007 import GENESIS, HEADER, aux_proof, sign_transaction, solve
from test_framework.lip007_reconnect import exercise_deferred_handoff
from test_framework.messages import hash256
from test_framework.util import assert_equal, assert_raises_rpc_error


def solve_job(node, job):
    header = bytes.fromhex(job["header"])
    body = bytes.fromhex(job["body"])
    if job["mode"] == 1:
        proof = aux_proof(node, job)
        return proof.hex(), header + body + proof
    solved = solve(header, 8, job["target"])
    return solved[-8:].hex(), solved + body


def exercise_clock(framework, scope, tips, owner, key, mode, timestamp):
    """Check issuance, retained work, direct submissions and peer replay."""
    source, observer = framework.nodes[:2]
    reward = framework.reward
    now = timestamp - 7201
    action = struct.pack("<B32sQ", 0, bytes.fromhex(framework.recipient), 7000)
    sequence = source.getlip007account(scope, tips, owner)["nextsequence"]
    tx = sign_transaction(key, bytes.fromhex(scope["registration"]), sequence, 1000, action)
    assert_equal(source.submitlip007transaction(scope, tips, tx.hex())["status"], "queued")
    before = source.getlip007account(scope, tips, reward)["immature"]
    source.setmocktime(timestamp)
    job = source.getlip007job(scope, tips, mode, reward)
    assert_equal(job["fees"], 1000)
    assert_equal(HEADER.unpack(bytes.fromhex(job["header"]))[7], timestamp)
    solution, first = solve_job(source, job)

    # Move the clock between issuance and submission. The same bytes must
    # remain uncredited until their timestamp enters the permitted window.
    source.setmocktime(now)
    assert_equal(source.submitlip007work(scope, job["jobid"], solution)["status"], "deferred")
    assert_equal(source.submitlip007block(scope, first.hex())["status"], "deferred")
    assert_equal(source.getlip007info(scope)["tips"], tips)
    assert_equal(source.getlip007account(scope, tips, reward)["immature"], before)
    source.setmocktime(now + 1)
    tips = {**tips, "sidechain": hash256(b"LIP7/id" + first[:HEADER.size]).hex()}
    assert_equal(source.getlip007info(scope)["tips"], tips)
    assert_equal(source.submitlip007work(scope, job["jobid"], solution)["status"], "duplicate")
    assert_equal(source.submitlip007block(scope, first.hex())["status"], "duplicate")
    assert_equal(source.getlip007account(scope, tips, reward)["immature"], before + 1000)
    # The earliest possible next timestamp is still 7,201 seconds ahead.
    assert_raises_rpc_error(-8, "Cannot issue work", source.getlip007job, scope, tips, mode, reward)

    source.setmocktime(timestamp + 30)
    job = source.getlip007job(scope, tips, mode, reward)
    assert_equal(job["fees"], 0)
    solution, second = solve_job(source, job)
    source.setmocktime(now + 31)
    result = source.submitlip007work(scope, job["jobid"], solution)
    assert_equal(result["status"], "accepted")
    tips = result["tips"]
    exercise_deferred_handoff(framework, scope, now, first, second)
    assert_equal(observer.getlip007info(scope)["tips"], tips)
    assert_equal(observer.submitlip007block(scope, second.hex())["status"], "duplicate")
    for node in (source, observer):
        assert_equal(node.getlip007account(scope, tips, reward)["immature"], before + 1000)
        assert_equal(node.getlip007account(scope, tips, owner)["nextsequence"], sequence + 1)
    return tips


def replace_target(job, target):
    """Construct a complete competing submission with only the target changed before solving."""
    fields = list(HEADER.unpack(bytes.fromhex(job["header"])))
    fields[8] = bytes.fromhex(target)
    header = HEADER.pack(*fields)
    changed = {**job, "header": header.hex(), "target": target}
    if job["mode"] == 1:
        child = hash256(b"LIP7/id" + header).hex()
        changed.update(child=child, commitment=job["commitment"][:-64] + child)
    return changed


def exercise_retarget(framework, scope, tips, start):
    nodes = framework.nodes[:2]
    reward = framework.reward
    limit = (1 << 255) - 1
    targets = [value.to_bytes(32, "little").hex() for value in (limit // 2, limit)]
    for height in range(5, 60):
        for node in nodes:
            node.setmocktime(start + (height - 1) * 30)
        job = nodes[0].getlip007job(scope, tips, 0, reward)
        assert_equal(job["height"], height)
        solution, block = solve_job(nodes[0], job)
        result = nodes[0].submitlip007work(scope, job["jobid"], solution)
        assert_equal(result["status"], "accepted")
        tips = result["tips"]
        assert_equal(nodes[1].submitlip007block(scope, block.hex())["tips"], tips)

    # The same parent at 59 produces two height-60 branches. The elapsed
    # times since block 1 are half and all of the expected 59 * 60 seconds.
    parents, blocks, jobs = [], [], {}
    for i, node in enumerate(nodes):
        node.setmocktime(start + (1770 if i == 0 else 3540))
        job = node.getlip007job(scope, tips, 0, reward)
        assert_equal(job["height"], 60)
        assert_equal(job["target"], targets[1])
        solution, block = solve_job(node, job)
        result = node.submitlip007work(scope, job["jobid"], solution)
        assert_equal(result["status"], "accepted")
        parents.append(result["tips"])
        blocks.append(block)
        node.setmocktime(start + 3541)
        for mode in (0, 1):
            job = node.getlip007job(scope, parents[i], mode, reward)
            assert_equal(job["height"], 61)
            assert_equal(job["parent"], parents[i]["sidechain"])
            assert_equal(job["target"], targets[i])
            jobs[i, mode] = (job, *solve_job(node, job))
            _, wrong = solve_job(node, replace_target(job, targets[1 - i]))
            assert_equal(node.submitlip007block(scope, wrong.hex())["status"], "invalid")

    # Import the equal-work branch which wins the raw-ID tie. Both handles
    # from the displaced parent must expire, even at the same height.
    winner = min(range(2), key=lambda i: parents[i]["sidechain"])
    loser = 1 - winner
    switched = nodes[loser]
    assert_equal(switched.submitlip007block(scope, blocks[winner].hex())["tips"], parents[winner])
    assert_equal(nodes[winner].submitlip007block(scope, blocks[loser].hex())["tips"], parents[winner])
    for mode in (0, 1):
        old, solution, _ = jobs[loser, mode]
        assert_equal(switched.submitlip007work(scope, old["jobid"], solution)["status"], "stale")
        fresh = switched.getlip007job(scope, parents[winner], mode, reward)
        assert fresh["jobid"] != old["jobid"]
        assert_equal(fresh["header"], jobs[winner, mode][0]["header"])
        if mode == 1:
            jobs[winner, mode] = (fresh, *jobs[winner, mode][1:])

    # Each mode submits work once. Complete submissions from both branches
    # must still validate independently of job lifetimes. The faster branch
    # now has greater cumulative work, regardless of the tie at height 60.
    for mode, node in enumerate((nodes[winner], switched)):
        job, solution, _ = jobs[winner, mode]
        assert_equal(node.submitlip007work(scope, job["jobid"], solution)["status"], "accepted")
    expected = min(hash256(b"LIP7/id" + jobs[0, mode][2][:HEADER.size]).hex() for mode in (0, 1))
    for node in nodes:
        for _, _, block in jobs.values():
            assert node.submitlip007block(scope, block.hex())["status"] in ("accepted", "duplicate")
        assert_equal(node.getlip007info(scope)["tips"], {**tips, "sidechain": expected})


def exercise_mining_boundaries(framework, scope, owner, key):
    """Use fresh journals at the same funded Litecoin tip and restore both after the fork checks."""
    nodes = framework.nodes[:2]
    previous = [node.getlip007info(scope) for node in nodes]
    now = nodes[0].getblockheader(previous[0]["tips"]["litecoin"])["time"]
    paths = [Path(node.datadir) / "sidechains" / scope["networkgenesis"] / scope["registration"] for node in nodes]
    args = [node.extra_args + [f"-lip007registration={scope['registration']}"] for node in nodes]
    for i, path in enumerate(paths):
        framework.stop_node(i)
        path.rename(path.with_name("before-retarget"))
        framework.start_node(i, args[i])
        nodes[i].setmocktime(now)

    tips = {**previous[0]["tips"], "sidechain": GENESIS}
    for node in nodes:
        assert_equal(node.getlip007info(scope)["tips"], tips)
    start = now + 7201
    for mode in (0, 1):
        framework.log.info("Check the 7,200-second clock boundary and deferred peer handoff in mode %d", mode)
        tips = exercise_clock(framework, scope, tips, owner, key, mode, start + 60 * mode)
    framework.log.info("Compare competing height-60 parents and both modes at the first retarget")
    exercise_retarget(framework, scope, tips, start)

    for i, path in enumerate(paths):
        framework.stop_node(i)
        path.rename(path.with_name("after-retarget"))
        path.with_name("before-retarget").rename(path)
        framework.start_node(i, args[i])
        nodes[i].setmocktime(now)
        assert_equal(nodes[i].getlip007info(scope), previous[i])
