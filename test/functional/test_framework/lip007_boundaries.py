# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Two-node acceptance checks for v3 branch recovery and account boundaries."""

import struct

from test_framework.key import ECKey
from test_framework.lip005_wallet import check_lip007_signing
from test_framework.lip007 import HEADER, sign_transaction, solve
from test_framework.messages import hash256, sha256
from test_framework.script import CScript, OP_CHECKSIG, OP_RETURN
from test_framework.util import assert_equal


def recover_parent(framework, scope, tips, restart, endpoint):
    """Only the peer has the losing sibling, and neither node announces it."""
    source, other = framework.nodes
    restart(0, f"-lip007bind={endpoint}")
    restart(1, f"-lip007connect={endpoint}")
    framework.wait_until(lambda: not other.getlip007info(scope)["syncing"])

    def sibling(reward):
        job = source.getlip007job(scope, tips, 0, reward)
        solved = solve(bytes.fromhex(job["header"]), 8, job["target"])
        return hash256(b"LIP7/id" + solved).hex(), solved.hex() + job["body"]

    # Equal work is decided by the raw child IDs. Relay the winner first.
    winner, parent = sorted(sibling(program) for program in (framework.reward, framework.recipient))
    selected = {**tips, "sidechain": winner[0]}
    assert_equal(source.submitlip007block(scope, winner[1])["status"], "accepted")
    framework.wait_until(lambda: other.getlip007info(scope)["tips"] == selected)
    sibling_result = other.submitlip007block(scope, parent[1])
    assert_equal((sibling_result["status"], sibling_result["tips"]), ("accepted", selected))

    # The two parents have the same height, reference, target and timestamp.
    job = source.getlip007job(scope, selected, 0, framework.reward)
    header = list(HEADER.unpack(bytes.fromhex(job["header"])))
    assert_equal(header[4].hex(), winner[0])
    header[4] = bytes.fromhex(parent[0])
    child = solve(HEADER.pack(*header), 8, job["target"])
    result = source.submitlip007block(scope, child.hex() + job["body"])
    assert_equal(result["status"], "deferred")
    recovered = {**tips, "sidechain": hash256(b"LIP7/id" + child).hex()}
    framework.wait_until(lambda: all(n.getlip007info(scope)["tips"] == recovered for n in framework.nodes))
    # Resume isolated submission and verify persistence on both sides.
    for i, node in enumerate(framework.nodes):
        restart(i)
        assert_equal(node.getlip007info(scope)["tips"], recovered)
    return recovered


def confirm_job(framework, scope, tips, miner=None):
    source, other = framework.nodes
    job = source.getlip007job(scope, tips, 0, miner or framework.reward)
    header = solve(bytes.fromhex(job["header"]), 8, job["target"])
    result = source.submitlip007work(scope, job["jobid"], header[-8:].hex())
    assert_equal(result["status"], "accepted")
    replay = other.submitlip007block(scope, header.hex() + job["body"])
    assert_equal((replay["status"], replay["tips"]), ("accepted", result["tips"]))
    return result["tips"]


def cancellation_deadline(framework, scope, tips, owner, request):
    """Admission in the last possible block takes precedence over cancellation."""
    source = framework.nodes[0]
    entry = source.getlip007request(scope, tips, request)
    deadline = entry["lastadmission"]
    assert_equal(deadline, source.getblockcount() + 8064)
    reserved = entry["reserved"]
    before = source.getlip007account(scope, tips, owner)
    assert_equal((reserved, before["reserved"]), (500777, 500777))

    def check(pair, committed, projected):
        for node in framework.nodes:
            view = node.getlip007request(scope, pair, request)
            for row, phase in ((view, committed), (view["projected"], projected)):
                assert row["cancelled"]
                assert_equal(row["phase"], phase)
                assert_equal(row["reserved"], 0 if phase == "released" else reserved)
            account = node.getlip007account(scope, pair, owner)
            released = reserved if committed == "released" else 0
            assert_equal(account["spendable"], before["spendable"] + released)
            assert_equal(account["reserved"], reserved - released)

    for height in range(source.getblockcount() + 1, deadline):
        framework.mine(height)
    penultimate = {**tips, "litecoin": source.getbestblockhash()}
    check(penultimate, "unbundled", "unbundled")
    empty = framework.mine(deadline)
    expired = {**tips, "litecoin": empty.hash}
    check(expired, "unbundled", "released")
    check(confirm_job(framework, scope, expired), "released", "released")
    for node in framework.nodes:
        node.invalidateblock(empty.hash)
    check(penultimate, "unbundled", "unbundled")

    terms = bytes.fromhex(entry["terms"])
    totals = terms[-16:]  # A single request supplies both the payout and the fee.
    message = b"LIP5\x01\x05" + bytes.fromhex(scope["registration"]) + b"\x01"
    proposal = CScript([OP_RETURN, message + bytes.fromhex(request) + terms + totals])
    covered = {**tips, "litecoin": framework.mine(deadline, message=proposal).hash}
    check(covered, "unbundled", "pending")
    confirmed = confirm_job(framework, scope, covered)
    check(confirmed, "pending", "pending")
    return confirmed


def signed_counts(framework, scope, tips, owner, key):
    """Keep bytes below the block limit and isolate the signed transaction count."""
    source = framework.nodes[0]
    reg = bytes.fromhex(scope["registration"])
    sender = ECKey()
    sender.generate(compressed=True)
    program = sha256(CScript([sender.get_pubkey().get_bytes(), OP_CHECKSIG]))
    action = struct.pack("<B32sQ", 0, program, 1)
    sequence = source.getlip007account(scope, tips, owner)["nextsequence"]
    funding = sign_transaction(key, reg, sequence, 0, action)
    assert_equal(source.submitlip007transaction(scope, tips, funding.hex())["status"], "queued")
    tips = confirm_job(framework, scope, tips)
    before = source.getlip007account(scope, tips, program.hex())
    reward = source.getlip007account(scope, tips, framework.reward)
    assert_equal((before["spendable"], before["nextsequence"]), (1, 0))
    job = source.getlip007job(scope, tips, 0, framework.reward)
    assert_equal((job["body"], job["fees"]), ("00000000", 0))
    header = list(HEADER.unpack(bytes.fromhex(job["header"])))
    assert_equal(header[9], hash256(b"LIP7/tx" + bytes(4)))
    frames = []
    for sequence in range(10001):
        raw = sign_transaction(sender, reg, sequence, 0, action)
        frames.append(struct.pack("<I", len(raw)) + raw)

    for count, status in ((10001, "invalid"), (10000, "accepted")):
        body = struct.pack("<I", count) + b"".join(frames[:count])
        assert HEADER.size + len(body) < 4_000_000
        header[9] = hash256(b"LIP7/tx" + body)
        solved = solve(HEADER.pack(*header), 8, job["target"])
        expected = tips if count == 10001 else {**tips, "sidechain": hash256(b"LIP7/id" + solved).hex()}
        for node in framework.nodes:
            result = node.submitlip007block(scope, (solved + body).hex())
            assert_equal((result["status"], result["tips"]), (status, expected))
            account = node.getlip007account(scope, expected, program.hex())
            assert_equal(account, {**before, "tips": expected, "nextsequence": 0 if count == 10001 else count})
            assert_equal(node.getlip007account(scope, expected, framework.reward), {**reward, "tips": expected})


def exercise_account_boundaries(framework, scope, tips, owner, key, cancelled, restart, endpoint):
    framework.log.info("Recover a directly submitted child from an unannounced fork")
    tips = recover_parent(framework, scope, tips, restart, endpoint)
    framework.log.info("Check cancellation at the last admission height and reorganize to a covering bundle")
    tips = cancellation_deadline(framework, scope, tips, owner, cancelled)
    tips = check_lip007_signing(framework, scope, tips, owner, key)
    framework.log.info("Reject 10,001 and execute 10,000 signed one-litoshi self-transfers")
    signed_counts(framework, scope, tips, owner, key)
