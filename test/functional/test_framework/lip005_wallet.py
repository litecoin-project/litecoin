# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check LIP007 recipients and wallet signatures against the active v3 registration."""

import hashlib
import struct

from test_framework.key import ECPubKey
from test_framework.messages import hash256
from test_framework.util import assert_equal, assert_raises_rpc_error


def check_lip007_wallet(framework, registration):
    owner, other = framework.nodes[:2]
    scope = {
        "networkgenesis": bytes.fromhex(owner.getblockhash(0))[::-1].hex(),
        "registration": registration,
    }
    tip = owner.getbestblockhash()
    pubkey = bytes.fromhex(owner.getaddressinfo(owner.getnewaddress(address_type="bech32"))["pubkey"])
    script = b"\x21" + pubkey + b"\xac"
    program = hashlib.sha256(script).hexdigest()

    # External payments need the actual script. Receiving and mining also
    # require that the local wallet can derive the specific signing key.
    for purpose in ("deposit", "transfer", "selfdeposit", "reward", "receive"):
        args = (scope, tip, script.hex(), program, purpose)
        expected = {"bestblock": tip, "program": program, "purpose": purpose}
        assert_equal(owner.verifylip007destination(*args), expected)
        if purpose in ("deposit", "transfer"):
            assert_equal(other.verifylip007destination(*args), expected)
        else:
            assert_raises_rpc_error(-4, "No matching local signing key", other.verifylip007destination, *args)

    verify = owner.verifylip007destination
    bad_point = b"\x21\x02" + b"\xff" * 32 + b"\xac"
    for invalid in (b"\x20" + script[1:], script[:-1] + b"\xad", bad_point):
        assert_raises_rpc_error(-8, "Unsupported LIP007 witness script", verify, scope, tip,
                                invalid.hex(), hashlib.sha256(invalid).hexdigest(), "deposit")
    for invalid in ("00" * 32, f"{int(program, 16) ^ 1:064x}"):
        assert_raises_rpc_error(-8, "LIP007 witness program mismatch", verify, scope, tip,
                                script.hex(), invalid, "transfer")
    for field in ("registration", "networkgenesis"):
        assert_raises_rpc_error(-8, "Unsupported LIP007 registration or profile", verify,
                                {**scope, field: "00" * 32}, tip, script.hex(), program, "reward")
    assert_raises_rpc_error(-25, "Stale Litecoin tip", verify, scope, owner.getblockhash(0),
                            script.hex(), program, "deposit")
    assert_raises_rpc_error(-8, "Unknown LIP007 purpose", verify, scope, tip,
                            script.hex(), program, "other")
    return scope


def check_lip007_signing(framework, scope, tips, owner, key):
    """Fund a wallet account and confirm its three action types on isolated nodes."""
    from test_framework.lip007 import sign_transaction, solve

    framework.log.info("Sign a transfer, withdrawal and cancellation with a derived wallet key")
    source, other = framework.nodes[:2]
    reg = bytes.fromhex(scope["registration"])

    def destination(node):
        info = node.getaddressinfo(node.getnewaddress(address_type="bech32"))
        witness = "21" + info["pubkey"] + "ac"
        program = hashlib.sha256(bytes.fromhex(witness)).hexdigest()
        node.verifylip007destination(scope, tips["litecoin"], witness, program, "receive")
        return witness, program

    def confirm(raw, fee, request=None):
        nonlocal tips
        txid = hash256(b"LIP7/regtest/tx" + raw).hex()
        result = source.submitlip007transaction(scope, tips, raw.hex())
        assert_equal((result["status"], result["txid"], result.get("request")), ("queued", txid, request))
        job = source.getlip007job(scope, tips, 0, framework.reward)
        assert_equal(job["fees"], fee)
        assert_equal(bytes.fromhex(job["body"]), struct.pack("<II", 1, len(raw)) + raw)
        header = solve(bytes.fromhex(job["header"]), 8, job["target"])
        solved = source.submitlip007work(scope, job["jobid"], header[-8:].hex())
        assert_equal(solved["status"], "accepted")
        replay = other.submitlip007block(scope, header.hex() + job["body"])
        assert_equal(replay["status"], "accepted")
        tips = solved["tips"]
        assert_equal(replay["tips"], tips)

    witness, sender = destination(source)
    recipient_script, recipient = destination(other)
    pubkey = ECPubKey()
    pubkey.set(bytes.fromhex(witness)[1:-1])
    balance, amount, fee = 50000, 5000, 25
    transfer = {"type": "transfer", "witnessscript": recipient_script, "program": recipient, "amount": amount}
    sign = source.signlip007transaction
    assert_raises_rpc_error(-25, "balance", sign, scope, tips, witness, sender, 0, fee, transfer)

    sequence = source.getlip007account(scope, tips, owner)["nextsequence"]
    funding = sign_transaction(key, reg, sequence, 0, struct.pack("<B32sQ", 0, bytes.fromhex(sender), balance))
    confirm(funding, 0)
    assert_equal(source.getlip007account(scope, tips, sender)["spendable"], balance)

    args = (witness, sender, 0, fee, transfer)
    assert_raises_rpc_error(-4, "No matching local signing key", other.signlip007transaction, scope, tips, *args)
    for field in scope:
        assert_raises_rpc_error(-8, "Unsupported LIP007", sign, {**scope, field: "00" * 32}, tips, *args)
    for field in tips:
        assert_raises_rpc_error(-25, "Stale", sign, scope, {**tips, field: "00" * 32}, *args)
    assert_raises_rpc_error(-8, "program mismatch", sign, scope, tips, witness, recipient, 0, fee, transfer)
    assert_raises_rpc_error(-8, "sequence", sign, scope, tips, witness, sender, 2**64 - 1, fee, transfer)
    assert_raises_rpc_error(-25, "sequence", sign, scope, tips, witness, sender, 1, fee, transfer)
    assert_raises_rpc_error(-8, "integer litoshis", sign, scope, tips, witness, sender, 0, -1, transfer)
    for action, reason in (({"program": sender}, "program mismatch"), ({"amount": 0}, "transfer amount"),
                           ({"amount": 0.5}, "integer litoshis"), ({"amount": 8400000000000000}, "transfer amount"),
                           ({"extra": 0}, "action or fields")):
        assert_raises_rpc_error(-8, reason, sign, scope, tips, witness, sender, 0, fee, {**transfer, **action})
    assert_raises_rpc_error(-25, "balance", sign, scope, tips, witness, sender, 0, fee, {**transfer, "amount": balance})

    def sign_and_confirm(sequence, action, payload, request=None):
        before = source.getlip007account(scope, tips, sender)
        result = sign(scope=scope, tips=tips, witnessscript=witness, owner=sender,
                      sequence=sequence, fee=fee, operation=action)
        # Signing must leave both the queue and the account untouched.
        assert_equal(source.getlip007account(scope, tips, sender), before)
        raw = bytes.fromhex(result["hex"])
        body = struct.pack("<B32s33sQQH", 1, reg, pubkey.get_bytes(), sequence, fee, len(payload)) + payload
        assert_equal(raw[:len(body)], body)
        signature = raw[len(body) + 1:]
        assert_equal(raw[len(body)], len(signature))
        assert pubkey.verify_ecdsa(signature, hash256(b"LIP7/regtest/sign" + body))
        expected = {"scope": scope, "tips": tips, "owner": sender, "sequence": sequence, "fee": fee,
                    "hex": raw.hex(), "txid": hash256(b"LIP7/regtest/tx" + raw).hex()}
        if request:
            expected["request"] = request
        assert_equal(result, expected)
        confirm(raw, fee, request)

    sign_and_confirm(0, transfer, struct.pack("<B32sQ", 0, bytes.fromhex(recipient), amount))
    payout = bytes.fromhex(source.getaddressinfo(source.getnewaddress(address_type="bech32"))["scriptPubKey"])
    net, share = 10000, 100
    withdrawal = {"type": "request", "destination": payout.hex(), "net": net, "share": share}
    for fields, reason in (({"net": 0}, "withdrawal amount"), ({"share": -1}, "integer litoshis"),
                           ({"share": 8400000000000000}, "withdrawal amount"),
                           ({"destination": "0014" + "00" * 20}, "withdrawal destination")):
        assert_raises_rpc_error(-8, reason, sign, scope, tips, witness, sender, 1, fee, {**withdrawal, **fields})
    terms = struct.pack("<32sQIB", bytes.fromhex(sender), 1, source.getblockcount(), len(payout))
    terms += payout + struct.pack("<QQ", net, share)
    request = hash256(b"LIP5/request" + reg + terms).hex()
    sign_and_confirm(1, withdrawal, b"LIP5\x01\x07" + reg + terms, request)
    record = source.getlip007request(scope, tips, request)
    assert_equal((record["terms"], record["cancelled"], record["reserved"]), (terms.hex(), False, net + share))

    cancel = {"type": "cancel", "request": request}
    assert_raises_rpc_error(-25, "withdrawal state", other.signlip007transaction, scope, tips,
                            recipient_script, recipient, 0, fee, cancel)
    sign_and_confirm(2, cancel, b"LIP5\x01\x08" + reg + bytes.fromhex(request), request)
    assert_raises_rpc_error(-25, "withdrawal state", sign, scope, tips, witness, sender, 3, fee, cancel)
    for node in (source, other):
        account = node.getlip007account(scope, tips, sender)
        assert_equal((account["nextsequence"], account["reserved"], account["queued"]), (3, net + share, None))
        assert_equal(account["spendable"], balance - amount - net - share - 3 * fee)
        assert_equal(node.getlip007account(scope, tips, recipient)["spendable"], amount)
        assert node.getlip007request(scope, tips, request)["cancelled"]
    return tips
