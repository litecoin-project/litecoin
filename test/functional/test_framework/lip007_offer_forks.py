# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare offer lists on live Litecoin forks with the same signed requests."""

import struct

from test_framework.lip007 import APPROVAL_SCORE, PAYOUT_WINDOW, check_admission, sign_transaction
from test_framework.lip007_boundaries import confirm_job
from test_framework.messages import hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal


def check_offer_forks(framework, scope, owner, key, winner, support, advance_sidechain):
    source = framework.nodes[0]
    registration = scope["registration"]
    reg = bytes.fromhex(registration)
    destination = b"\x00\x20" + bytes.fromhex(owner)
    amounts = struct.pack("<QQ", 10000, 5)
    original = source.getlip007info(scope)["tips"]
    approval_height = 8090 + APPROVAL_SCORE
    deadline = approval_height + PAYOUT_WINDOW
    assert_equal(source.getblockcount(), approval_height - 3)

    def invalidate(first):
        for node in framework.nodes:
            node.invalidateblock(first.hash)
            assert_equal(node.getbestblockhash(), f"{first.hashPrevBlock:064x}")

    def queue(height, nonce):
        pair = source.getlip007info(scope)["tips"]
        assert_equal(source.getblockcount(), height)
        assert_equal(source.getlip007account(scope, pair, owner)["nextsequence"], nonce)
        terms = struct.pack("<32sQIB", bytes.fromhex(owner), nonce, height, len(destination))
        terms += destination + amounts
        request = hash256(b"LIP5/request" + reg + terms)
        signed = sign_transaction(key, reg, nonce, 0, b"LIP5\x01\x07" + reg + terms)
        result = source.submitlip007transaction(scope, pair, signed.hex())
        assert_equal((result["status"], result["request"]), ("queued", request.hex()))
        return request.hex(), signed, CScript([OP_RETURN, b"LIP5\x01\x05" + reg + b"\x01" + request + terms + amounts])

    def pay(approval):
        job = {"tip": approval.hash, "scripts": [], "payouts": [{"id": registration, "bundle": winner}]}
        payout = source.createlip005payout(registration, winner, approval.hash)
        paid = framework.mine(approval_height + 1, job=job)
        assert_equal(paid.vtx[1].hash, source.decoderawtransaction(payout["hex"])["txid"])
        return paid

    framework.log.info("Hold the sidechain tip fixed across a losing rival proposal and its omission")
    # Give this branch a distinct hash so invalidating it leaves the original
    # settlement path available for the normal penultimate vote and late payment.
    base = framework.mine(approval_height - 2, message=support, extra_message=CScript([OP_RETURN, b"offers"]))
    rival, _, proposal = queue(approval_height - 2, 1)
    fixed = advance_sidechain(base.hash)
    reserved = source.getlip007account(scope, fixed, owner)["reserved"]
    assert_equal(reserved, 1_001_000_000 + 10005)
    for include in (False, True):
        proposed = framework.mine(approval_height - 1, message=support, extra_message=proposal if include else None)
        for node in framework.nodes:
            pair = {**fixed, "litecoin": proposed.hash}
            projected = node.getlip007request(scope, pair, rival)["projected"]
            assert_equal(projected["phase"], "pending" if include else "unbundled")
        approval = framework.mine(approval_height, message=support)
        for node in framework.nodes:
            assert_equal(node.getlip005registration(registration, approval.hash)["authorized"], winner)
            check_admission(node, scope, {**fixed, "litecoin": approval.hash}, "blocked")
        paid = pay(approval)
        for node in framework.nodes:
            pair = {**fixed, "litecoin": paid.hash}
            assert_equal(node.getlip007info(scope)["tips"], pair)
            check_admission(node, scope, pair, "open", *([] if include else [rival]))
            record = node.getlip007request(scope, pair, rival)
            assert_equal(record["phase"], "unbundled")
            assert_equal(record["projected"]["phase"], "released" if include else "unbundled")
            assert_equal(node.getlip007account(scope, pair, owner)["reserved"], reserved)
        invalidate(base if include else proposed)

    framework.log.info("Compare populated offers after immediate payment and unpaid expiry")
    # Fork below authorization to discard the disconnected payout from the
    # mempool as well as the sidechain branch that committed the rival.
    for node in framework.nodes:
        assert_equal(node.getlip007info(scope)["tips"], original)
    base = framework.mine(approval_height - 2, message=support, extra_message=CScript([OP_RETURN, b"authorization"]))
    framework.mine(approval_height - 1, message=support)
    approval = framework.mine(approval_height, message=support)
    q2, _, _ = queue(approval_height, 1)
    authorized = confirm_job(framework, scope, {**original, "litecoin": approval.hash}, owner)
    for node in framework.nodes:
        check_admission(node, scope, authorized, "blocked")
        assert_equal(node.getlip007request(scope, authorized, q2)["lastadmission"], deadline)

    # First follow the unpaid branch. Rebuild the payment separately so no
    # disconnected payout in the mempool can silently settle the unpaid fork.
    first = framework.mine(approval_height + 1, message=CScript([OP_RETURN, b"unpaid"]))
    q3, signed, _ = queue(approval_height + 1, 2)
    unpaid = confirm_job(framework, scope, {**authorized, "litecoin": first.hash}, owner)
    for node in framework.nodes:
        check_admission(node, scope, unpaid, "blocked")
        assert_equal(node.getlip007request(scope, unpaid, q3)["lastadmission"], deadline + 1)
    for height in range(approval_height + 2, deadline + 1):
        block = framework.mine(height)
        if height in (deadline - 1, deadline):
            pair = {**unpaid, "litecoin": block.hash}
            for node in framework.nodes:
                if height == deadline - 1:
                    check_admission(node, scope, pair, "blocked")
                else:
                    check_admission(node, scope, pair, "open", q3)
                    assert_equal(node.getlip007request(scope, pair, q2)["projected"]["phase"], "released")
    invalidate(first)
    for node in framework.nodes:
        assert_equal(node.getlip007info(scope)["tips"], authorized)
        check_admission(node, scope, authorized, "blocked")

    # Reuse Q3's exact signed terms on the other block at the same height.
    paid = pay(approval)
    pair = {**authorized, "litecoin": paid.hash}
    result = source.submitlip007transaction(scope, pair, signed.hex())
    assert_equal((result["status"], result["request"]), ("queued", q3))
    settled = confirm_job(framework, scope, pair, owner)
    for node in framework.nodes:
        check_admission(node, scope, settled, "open", q2, q3)
        assert_equal(node.getlip007account(scope, settled, owner)["reserved"], 2 * 10005)
    invalidate(base)
    for node in framework.nodes:
        assert_equal(node.getlip007info(scope)["tips"], original)
