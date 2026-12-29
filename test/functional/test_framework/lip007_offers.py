# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise paged withdrawal offers and full v3 voting windows on two nodes."""

import struct

from test_framework.key import ECKey
from test_framework.lip007 import APPROVAL_SCORE, VOTING_WINDOW, sign_transaction, solve
from test_framework.messages import hash256, sha256
from test_framework.script import CScript, OP_CHECKSIG, OP_RETURN
from test_framework.util import assert_equal, assert_raises_rpc_error


def exercise_queue_conflicts(framework, scope, owner, key):
    """Submit opposite fee orders to isolated nodes, then reconcile the same block."""
    framework.log.info("Compare first-seen withdrawal fees and independent owner queues")
    source, other = framework.nodes[:2]
    tips = source.getlip007info(scope)["tips"]
    assert_equal(other.getlip007info(scope)["tips"], tips)
    reg = bytes.fromhex(scope["registration"])

    def confirm():
        nonlocal tips
        job = source.getlip007job(scope, tips, 0, framework.reward)
        header = solve(bytes.fromhex(job["header"]), 8, job["target"])
        result = source.submitlip007work(scope, job["jobid"], header[-8:].hex())
        assert_equal(result["status"], "accepted")
        replay = other.submitlip007block(scope, header.hex() + job["body"])
        assert_equal(replay["status"], "accepted")
        tips = result["tips"]
        assert_equal(replay["tips"], tips)

    # Only a confirmed transfer can fund the independent sender.
    sender_key = ECKey()
    sender_key.generate(compressed=True)
    sender = sha256(CScript([sender_key.get_pubkey().get_bytes(), OP_CHECKSIG]))
    sequence = source.getlip007account(scope, tips, owner)["nextsequence"]
    amount = 5000
    funding = sign_transaction(key, reg, sequence, 0, struct.pack("<B32sQ", 0, sender, amount))
    transfer = sign_transaction(sender_key, reg, 0, 0, struct.pack("<B32sQ", 0, bytes.fromhex(owner), amount))
    assert_equal(source.submitlip007transaction(scope, tips, funding.hex())["status"], "queued")
    assert_equal(source.submitlip007transaction(scope, tips, transfer.hex())["status"], "invalid")
    confirm()

    before = source.getlip007account(scope, tips, owner)
    sequence = before["nextsequence"]
    destination = b"\x00\x20" + bytes.fromhex(owner)
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), sequence, source.getblockcount(), len(destination))
    net, share = 10000, 1000
    reserved = net + share
    terms += destination + struct.pack("<QQ", net, share)
    request = hash256(b"LIP5/request" + reg + terms).hex()
    action = b"LIP5\x01\x07" + reg + terms
    variants = {fee: sign_transaction(key, reg, sequence, fee, action) for fee in (1000, 1001)}
    txids = {fee: hash256(b"LIP7/regtest/tx" + raw).hex() for fee, raw in variants.items()}
    assert txids[1000] != txids[1001]

    for node, first, rival in ((source, 1000, 1001), (other, 1001, 1000)):
        for fee, status in ((first, "queued"), (first, "duplicate"), (rival, "conflict")):
            result = node.submitlip007transaction(scope, tips, variants[fee].hex())
            assert_equal((result["status"], result["request"], result["txid"]), (status, request, txids[fee]))
        assert_equal(node.submitlip007transaction(scope, tips, transfer.hex())["status"], "queued")
        queued = {"sequence": sequence, "txid": txids[first]}
        assert_equal(node.getlip007account(scope, tips, owner), {**before, "queued": queued})
        record = node.getlip007request(scope, tips, request)
        assert_equal((record["phase"], record["txid"], record["reserved"]), ("queued", txids[first], 0))
        independent = node.getlip007account(scope, tips, sender.hex())
        assert_equal(independent["queued"], {"sequence": 0, "txid": hash256(b"LIP7/regtest/tx" + transfer).hex()})
        assert_equal(node.getlip007job(scope, tips, 0, framework.reward)["fees"], first)

    # The second node must drop its local rival and reserve the winning terms once.
    confirm()
    for node in (source, other):
        record = node.getlip007request(scope, tips, request)
        assert_equal((record["phase"], record["txid"], record["reserved"]), ("unbundled", txids[1000], reserved))
        account = node.getlip007account(scope, tips, owner)
        assert_equal((account["nextsequence"], account["lastnonce"], account["queued"]), (sequence + 1, sequence, None))
        assert_equal(account["reserved"], before["reserved"] + reserved)
        assert_equal(account["spendable"], before["spendable"] + amount - reserved - 1000)
        sender_account = node.getlip007account(scope, tips, sender.hex())
        assert_equal(sender_account["nextsequence"], 1)
        assert_equal(sender_account["spendable"], 0)
        assert_equal(sender_account["queued"], None)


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

    # After 11,520 blocks, 34,560 votes remain. Only opposition can
    # eliminate the oldest proposal on the next block at score one.
    boundary = VOTING_WINDOW - APPROVAL_SCORE
    framework.log.info("Advance the eight proposals to the early rejection boundary")
    for offset in range(8, boundary + 1):
        framework.mine(start + offset)
    assert_equal(source.getlip005bundle(registration, oldest, source.getbestblockhash())["score"], 1)
    early = requests(3)
    check_page("conditional", early)
    check_templates(next(iter(early.values())), [oppose])

    # Abstain once then give the oldest all remaining support. The other
    # seven expire early. Refill the slots before the last voting block.
    framework.log.info("Keep the oldest proposal alive until the last possible vote")
    framework.mine(start + boundary + 1, message=abstain)
    refill = VOTING_WINDOW - 7
    for offset in range(boundary + 2, refill):
        framework.mine(start + offset, message=support)
    final = requests(10)
    check_page("open", final)
    for offset, script in enumerate(list(final.values())[:7], refill):
        framework.mine(start + offset, message=support, extra_message=script)
    left = list(final)[7:]
    tip = source.getbestblockhash()
    bundle = source.getlip005bundle(registration, oldest, tip)
    assert_equal(bundle["score"], APPROVAL_SCORE - 1)
    assert_equal(bundle["lastvote"], source.getblockcount() + 1)
    check_page("conditional", left)
    check_templates(final[left[0]], [abstain, oppose])
    approved = framework.mine(start + VOTING_WINDOW, message=support)
    assert_equal(source.getlip005registration(registration, approved.hash)["authorized"], oldest)
    check_page("blocked", [])
