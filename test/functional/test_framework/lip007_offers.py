# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise paged withdrawal offers and full v3 voting windows on two nodes."""

import struct

from test_framework.lip007 import sign_transaction, solve
from test_framework.messages import hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal, assert_raises_rpc_error


def exercise_offers(framework, scope, tips, owner, key):
    source, other = framework.nodes[:2]
    registration = scope["registration"]
    reg = bytes.fromhex(registration)
    destination = b"\x00\x20" + bytes.fromhex(owner)

    def requests(count):
        """Commit each request on both chains before listing it for a pool."""
        nonlocal tips
        reference = source.getblockcount()
        tips = {**tips, "litecoin": source.getbestblockhash()}
        sequence = source.getlip007account(scope, tips, owner)["nextsequence"]
        scripts = {}
        for nonce in range(sequence, sequence + count):
            terms = struct.pack("<32sQIB", bytes.fromhex(owner), nonce, reference, len(destination))
            terms += destination + struct.pack("<QQ", 10000, 1000)
            q = hash256(b"LIP5/request" + reg + terms)
            raw = sign_transaction(key, reg, nonce, 0, b"LIP5\x01\x07" + reg + terms)
            queued = source.submitlip007transaction(scope, tips, raw.hex())
            assert_equal(queued["status"], "queued")
            assert_equal(queued["request"], q.hex())
            job = source.getlip007job(scope, tips, 0, owner)
            header = solve(bytes.fromhex(job["header"]), 8, job["target"])
            result = source.submitlip007work(scope, job["jobid"], header[-8:].hex())
            assert_equal(result["status"], "accepted")
            tips = result["tips"]
            replay = other.submitlip007block(scope, header.hex() + job["body"])
            assert_equal(replay["status"], "accepted")
            assert_equal(replay["tips"], tips)
            payload = b"LIP5\x01\x05" + reg + b"\x01" + q + terms + struct.pack("<QQ", 10000, 1000)
            scripts[q.hex()] = CScript([OP_RETURN, payload])
        return scripts

    def check_page(admission, ids):
        at_tip = {**tips, "litecoin": source.getbestblockhash()}
        for node in (source, other):
            first = node.listlip007requests(scope, at_tip, None, 2)
            assert_equal(first["admission"], admission)
            items = first["items"]
            assert_equal([item["request"] for item in items], sorted(ids)[:2])
            if len(ids) > 2:
                second = node.listlip007requests(scope, at_tip, items[-1]["request"], 64)
                assert_equal(second["admission"], admission)
                assert_equal(second["tips"], first["tips"])
                items += second["items"]
            assert_equal([item["request"] for item in items], sorted(ids))
            if items:
                assert_equal(node.listlip007requests(scope, at_tip, items[-1]["request"], 1)["items"], [])
                for item in items:
                    record = node.getlip007request(scope, at_tip, item["request"])
                    for field in ("block", "txid", "terms"):
                        assert_equal(item[field], record[field])

    def check_templates(script, accepted):
        tip = source.getbestblockhash()
        before = source.getlip005registration(registration, tip)
        assert_equal(len(before["pending"]), 8)
        for vote in (support, abstain, oppose):
            job = {"tip": tip, "scripts": [vote.hex(), script.hex()], "payouts": []}
            req = {"rules": ["segwit", "mweb", "lip005"], "lip005": job}
            if vote in accepted:
                assert_equal(source.getblocktemplate(req)["lip005"], job)
            else:
                assert_raises_rpc_error(-8, "Ignored", source.getblocktemplate, req)
        assert_equal(source.getlip005registration(registration, tip), before)

    framework.log.info("Compare populated request pages in raw ID order and fill eight proposal slots")
    pending = requests(8)
    check_page("open", pending)
    start = source.getblockcount() + 1
    first, *rivals = pending.values()
    block = framework.mine(start, message=first)
    oldest, = source.getlip005registration(registration, block.hash)["pending"]
    vote = b"LIP5\x01\x06" + reg
    support = CScript([OP_RETURN, vote + b"\x01" + bytes.fromhex(oldest)])
    abstain = CScript([OP_RETURN, vote + b"\x00"])
    oppose = CScript([OP_RETURN, vote + b"\x02"])
    for offset, script in enumerate(rivals, 1):
        framework.mine(start + offset, message=script, extra_message=support if offset == 1 else None)
    check_page("blocked", [])

    # At score one, with 52,600 voting blocks left, only opposition
    # makes the oldest proposal unable to reach the threshold.
    framework.log.info("Advance the eight proposals to the early rejection boundary")
    for offset in range(8, 52601):
        framework.mine(start + offset)
    assert_equal(source.getlip005bundle(registration, oldest, source.getbestblockhash())["score"], 1)
    early = requests(3)
    check_page("conditional", early)
    check_templates(next(iter(early.values())), [oppose])

    # Abstain once then give the oldest all remaining support. The other
    # seven expire early. Refill the slots before the last voting block.
    framework.log.info("Keep the oldest proposal alive until the last possible vote")
    framework.mine(start + 52601, message=abstain)
    for offset in range(52602, 105193):
        framework.mine(start + offset, message=support)
    final = requests(10)
    check_page("open", final)
    for offset, script in enumerate(list(final.values())[:7], 105193):
        framework.mine(start + offset, message=support, extra_message=script)
    left = list(final)[7:]
    tip = source.getbestblockhash()
    bundle = source.getlip005bundle(registration, oldest, tip)
    assert_equal(bundle["score"], 52599)
    assert_equal(bundle["lastvote"], source.getblockcount() + 1)
    check_page("conditional", left)
    check_templates(final[left[0]], [abstain, oppose])
    approved = framework.mine(start + 105200, message=support)
    assert_equal(source.getlip005registration(registration, approved.hash)["authorized"], oldest)
    check_page("blocked", [])
