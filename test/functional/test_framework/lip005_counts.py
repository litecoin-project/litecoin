# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise the v3 request and per-registration deposit limits on two nodes."""

import struct
from copy import deepcopy

from test_framework.address import script_to_p2wsh
from test_framework.blocktools import add_witness_commitment
from test_framework.key import ECKey
from test_framework.messages import (COIN, MAX_MONEY, COutPoint, CTransaction, CTxIn, CTxInWitness,
                                     CTxOut, SEQUENCE_FINAL, hash256, tx_from_hex)
from test_framework.script import CScript, OP_NOP8, OP_RETURN, OP_TRUE, SIGHASH_ALL, SegwitV0SignatureHash
from test_framework.script_util import key_to_p2pkh_script, key_to_p2wpkh_script
from test_framework.util import assert_equal, assert_raises_rpc_error

INCREASE = 100_000
FEE = 1000


def check_history_boundaries(framework, registration, owner, key, funding_id):
    """Keep the maturity block when the child that first processed it is displaced."""
    from test_framework.lip007 import HEADER, sign_transaction, solve
    from test_framework.lip007_boundaries import confirm_job

    source, other = framework.nodes
    base = source.getblockcount()
    assert_equal(base, 8065)
    scope = {"networkgenesis": bytes.fromhex(source.getblockhash(0))[::-1].hex(), "registration": registration}
    for i, node in enumerate(framework.nodes):
        framework.restart_node(i, extra_args=[*node.extra_args, f"-lip007registration={registration}"])
        node.setmocktime(node.getblockheader(node.getbestblockhash())["time"])

    def tips():
        pair = source.getlip007info(scope)["tips"]
        assert_equal(other.getlip007info(scope)["tips"], pair)
        return pair

    def check_account(pending, spendable, sequence):
        pair = tips()
        for node in framework.nodes:
            account = node.getlip007account(scope, pair, owner)
            assert_equal((account["pending"], account["spendable"], account["nextsequence"]),
                         (pending, spendable, sequence))

    def mine_to(offset):
        for height in range(source.getblockcount() + 1, base + offset + 1):
            framework.mine(height)

    check_deposit_relay(framework, registration, owner, funding_id)
    mine_to(81)
    amount = 100 * COIN
    unsigned = source.createlip005deposit(registration, source.getbestblockhash(), owner, amount,
                                          [{"txid": funding_id, "vout": 0}], FEE)
    signed = source.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
    assert signed["complete"]
    txid = source.sendrawtransaction(signed["hex"])
    assert_equal(framework.mine(base + 82).vtx[1].hash, txid)
    mine_to(100)
    parent = confirm_job(framework, scope, tips(), owner)
    check_account(amount, 0, 0)
    mine_to(110)
    child = confirm_job(framework, scope, tips(), owner)
    check_account(0, amount, 0)
    check_withdrawal_rollback(framework, scope, child, owner, key)

    framework.log.info("Replace only offset 110 and keep the common maturity block at 105")
    for node in framework.nodes:
        node.invalidateblock(child["litecoin"])
    assert_equal(tips(), {"litecoin": source.getblockhash(base + 109), "sidechain": parent["sidechain"]})
    check_account(amount, 0, 0)
    framework.mine(base + 110, message=CScript([OP_RETURN, b"replacement"]))
    check_account(amount, 0, 0)

    # A transfer to self changes the sequence and leaves the credited amount unchanged.
    action = struct.pack("<B32sQ", 0, bytes.fromhex(owner), 1)
    tx = sign_transaction(key, bytes.fromhex(registration), 0, 0, action)
    body = struct.pack("<II", 1, len(tx)) + tx
    job = source.getlip007job(scope, tips(), 0, owner)
    header = list(HEADER.unpack(bytes.fromhex(job["header"])))
    header[9] = hash256(b"LIP7/tx" + body)
    for offset, expected in ((104, "invalid"), (105, "accepted")):
        header[5] = base + offset
        header[6] = bytes.fromhex(source.getblockhash(base + offset))[::-1]
        block = solve(HEADER.pack(*header), 8, job["target"]) + body
        for node in framework.nodes:
            assert_equal(node.submitlip007block(scope, block.hex())["status"], expected)
    check_account(0, amount, 1)
    confirm_job(framework, scope, tips(), owner)
    check_account(0, amount, 1)
    check_request_references(framework, registration, owner)


def check_withdrawal_rollback(framework, scope, tips, owner, key):
    """Only one node observes the intermediate height before both undo it."""
    from test_framework.lip007 import sign_transaction
    from test_framework.lip007_reconnect import check_queued_transaction_retry

    framework.log.info("Expire height-bound withdrawals even across an unobserved Litecoin tip")
    first, observer = framework.nodes
    height = first.getblockcount()
    reg = bytes.fromhex(scope["registration"])
    destination = b"\x00\x20" + bytes.fromhex(owner)
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), 0, height, len(destination))
    terms += destination + struct.pack("<QQ", 500000, 777)
    signed = sign_transaction(key, reg, 0, 0, b"LIP5\x01\x07" + reg + terms)
    request = hash256(b"LIP5/request" + reg + terms).hex()
    txid = hash256(b"LIP7/regtest/tx" + signed)
    old_jobs = []
    for node in framework.nodes:
        queued = node.submitlip007transaction(scope, tips, signed.hex())
        assert_equal((queued["status"], queued["request"], queued["txid"]), ("queued", request, txid.hex()))
        job = node.getlip007job(scope, tips, 0, owner)
        assert_equal(bytes.fromhex(job["body"]), struct.pack("<II", 1, len(signed)) + signed)
        old_jobs.append(job["jobid"])

    advanced = framework.mine(height + 1)
    observed = observer.getlip007info(scope)["tips"]
    assert_equal(observed["litecoin"], advanced.hash)
    assert_equal(observer.getlip007account(scope, observed, owner)["queued"], None)
    for node, job_id in zip(framework.nodes, old_jobs):
        node.invalidateblock(advanced.hash)
        assert_equal(node.getlip007info(scope)["tips"], tips)
        account = node.getlip007account(scope, tips, owner)
        assert_equal((account["queued"], account["reserved"], account["nextsequence"]), (None, 0, 0))
        assert_equal(node.getlip007request(scope, tips, request)["phase"], "unknown")
        assert_equal(node.getlip007job(scope, tips, 0, owner)["body"], "00000000")
        assert_equal(node.submitlip007work(scope, job_id, "00" * 8)["status"], "stale")

    # The old signature can be submitted explicitly at its original height.
    retry = observer.submitlip007transaction(scope, tips, signed.hex())
    assert_equal((retry["status"], retry["txid"]), ("queued", txid.hex()))
    check_queued_transaction_retry(framework, scope, tips, owner, signed, txid)


def check_deposit_relay(framework, registration, owner, funding_id):
    source, observer = framework.nodes
    framework.log.info("Apply ordinary relay policy to deposit change and an unrelated NOP8 witness")
    change = source.getaddressinfo(source.getrawchangeaddress("bech32"))["scriptPubKey"]
    funding = [{"txid": funding_id, "vout": 0}]
    for remainder in (1, 50000):
        unsigned = source.createlip005deposit(registration, source.getbestblockhash(), owner,
                                              100 * COIN - remainder, funding, FEE, change)
        signed = source.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
        assert signed["complete"]
        assert_equal(tx_from_hex(signed["hex"]).vout[2].nValue, remainder)
        result = observer.testmempoolaccept([signed["hex"]])[0]
        assert_equal(result["allowed"], remainder > 1)
        if remainder == 1:
            assert_equal(result["reject-reason"], "dust")

    # Use the other wallet to keep the reserved Vault-in input unspent.
    witness = CScript([OP_NOP8, OP_TRUE])
    txid = observer.sendtoaddress(script_to_p2wsh(witness), 1)
    block = framework.mine(observer.getblockcount() + 1, miner=observer)
    previous = observer.getrawtransaction(txid, True, block.hash)
    vout = next(out["n"] for out in previous["vout"] if out["value"] == 1)
    tx = CTransaction()
    tx.vin.append(CTxIn(COutPoint(int(txid, 16), vout)))
    tx.vout.append(CTxOut(COIN - FEE, bytes.fromhex(change)))
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [witness]
    verdict = source.testmempoolaccept([tx.serialize().hex()])[0]
    assert not verdict["allowed"] and "NOPx reserved" in verdict["reject-reason"]


def check_request_references(framework, registration, owner):
    framework.log.info("Separate the minimum request reference from spendability and rival coverage")
    reg = bytes.fromhex(registration)
    destination = b"\x00\x14" + b"\x33" * 20

    def entry(reference):
        terms = struct.pack("<32sQIB", bytes.fromhex(owner), 7, reference, len(destination))
        terms += destination + struct.pack("<QQ", 10000, 5)
        return hash256(b"LIP5/request" + reg + terms) + terms

    def proposal(*references):
        entries = sorted(entry(ref) for ref in references)
        totals = struct.pack("<QQ", 10000 * len(entries), 5 * len(entries))
        return CScript([OP_RETURN, b"LIP5\x01\x05" + reg + bytes([len(entries)]) + b"".join(entries) + totals])

    # Ignore a preactivation reference and then a bundle repeating the same
    # owner/nonce. Neither consumes the one admission available in this block.
    height = framework.nodes[0].getblockcount() + 1
    block = framework.mine(height, coinbase_scripts=[proposal(8064), proposal(8065, 8066), proposal(8065)])
    for node in framework.nodes:
        for ref, status in ((8064, "unknown"), (8065, "covered"), (8066, "unknown")):
            assert_equal(node.getlip005request(registration, entry(ref)[:32].hex(), block.hash)["status"], status)
    rival = framework.mine(height + 1, message=proposal(8066))
    for node in framework.nodes:
        assert_equal(node.getlip005request(registration, entry(8066)[:32].hex(), rival.hash)["status"], "covered")
        assert_equal(len(node.getlip005registration(registration, rival.hash)["pending"]), 2)


def check_request_counts(framework, registration, owner, funding_id):
    framework.log.info("Admit only the 64-request proposal after 0 and 65 in the same coinbase")
    source = framework.nodes[0]
    funding = [{"txid": funding_id, "vout": 0}]
    change = source.getaddressinfo(source.getrawchangeaddress("bech32"))["scriptPubKey"]
    unsigned = source.createlip005deposit(registration, source.getbestblockhash(), owner, 1_001_010_004,
                                          funding, FEE, change)
    signed = source.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
    assert signed["complete"]
    txid = source.sendrawtransaction(signed["hex"])
    assert_equal(framework.mine(8066).vtx[1].hash, txid)
    for height in range(8067, 8090):
        framework.mine(height)

    reg = bytes.fromhex(registration)
    destination = b"\x00\x14" + b"\x11" * 20
    entries = []
    for nonce in range(65):
        terms = struct.pack("<32sQIB", bytes.fromhex(owner), nonce, 8089, len(destination))
        terms += destination + struct.pack("<QQ", 10000, 5)
        entries.append(hash256(b"LIP5/request" + reg + terms) + terms)

    scripts = []
    for count, size in ((0, 55), (65, 7530), (64, 7415)):
        payload = b"LIP5\x01\x05" + reg + bytes([count]) + b"".join(sorted(entries[:count]))
        payload += struct.pack("<QQ", 10000 * count, 5 * count)
        assert_equal(len(payload), size)
        scripts.append(CScript([OP_RETURN, payload]))
    block = framework.mine(8090, coinbase_scripts=scripts)
    bundle = hash256(b"LIP5/bundle" + reg + bytes.fromhex(block.hash)[::-1] + struct.pack("<I", 3)).hex()
    for node in framework.nodes:
        assert_equal(node.getlip005registration(registration, block.hash)["pending"], [bundle])
        admitted = node.getlip005bundle(registration, bundle, block.hash)
        assert_equal(admitted["proposal"], scripts[2].hex())
        history, = node.getlip005events(registration, node.getblockhash(8089))["blocks"]
        assert_equal(history["events"], [{"type": "proposed", "bundle": bundle,
                                          "proposal": scripts[2].hex(), "vout": 3}])
        assert_equal((admitted["score"], admitted["payout"], admitted["fee"]), (0, 640000, 320))
        for nonce, entry in enumerate(entries):
            status = node.getlip005request(registration, entry[:32].hex(), block.hash)
            assert_equal(status["bundles"], [bundle] if nonce < 64 else [])
            assert_equal(status["status"], "covered" if nonce < 64 else "unknown")

    # Fork at the common parent to test total amounts independently of count limits.
    for node in framework.nodes:
        node.invalidateblock(block.hash)
    check_withdrawal_totals(framework, registration, owner, funding_id, change)


def check_withdrawal_totals(framework, registration, owner, funding_id, change):
    framework.log.info("Admit a two-owner proposal only with a same-block one-litoshi top-up")
    source = framework.nodes[0]
    reg = bytes.fromhex(registration)
    parent = source.getbestblockhash()
    assert_equal(source.getlip005registration(registration, parent)["vaultbalance"], 1_001_010_004)
    second = hash256(b"second owner" + reg)

    def entry(program, net, share):
        destination = b"\x00\x20" + program
        terms = struct.pack("<32sQIB", program, 0, 8089, len(destination)) + destination
        terms += struct.pack("<QQ", net, share)
        return hash256(b"LIP5/request" + reg + terms) + terms

    def proposal(entries, payout, fee):
        payload = b"LIP5\x01\x05" + reg + bytes([len(entries)]) + b"".join(sorted(entries))
        return CScript([OP_RETURN, payload + struct.pack("<QQ", payout, fee)])

    settlement = entry(bytes.fromhex(owner), 10 * COIN, 1_000_000)
    small = entry(second, 10000, 5)
    entries = [settlement, small]
    payout, fee = 1_000_010_000, 1_000_005
    pair = proposal(entries, payout, fee)
    single = proposal([settlement], 10 * COIN, 1_000_000)
    shifted = proposal(entries, payout + 1, fee - 1)
    invalid = [
        proposal([entry(second, 0, 5)], 0, 5),
        proposal([entry(second, MAX_MONEY, 1)], MAX_MONEY, 1),
        proposal(entries, payout - 1, fee),
        shifted,
    ]
    # Custom templates must flag bad instructions. Ordinary blocks ignore them.
    for script in invalid:
        job = {"tip": parent, "scripts": [script.hex()], "payouts": []}
        assert_raises_rpc_error(-8, "Invalid lip005 coinbase instruction", source.getblocktemplate,
                                {"rules": ["segwit", "mweb", "lip005"], "lip005": job})
    ignored = framework.mine(8090, coinbase_scripts=invalid)
    for node in framework.nodes:
        assert_equal(node.getlip005registration(registration, ignored.hash)["pending"], [])
        node.invalidateblock(ignored.hash)

    for increase in (0, 1):
        if increase:
            unsigned = source.createlip005deposit(registration, parent, owner, 1,
                                                  [{"txid": funding_id, "vout": 1}], FEE, change)
            signed = source.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
            assert signed["complete"]
            topup = source.sendrawtransaction(signed["hex"])
        # The competing blocks have the same parent and timestamp. Request
        # a fresh transaction list so the cached template cannot omit the top-up.
        job = {"tip": parent, "scripts": [], "payouts": []}
        block = framework.mine(8090, coinbase_scripts=[shifted, pair, single], job=job)
        if increase:
            assert_equal(block.vtx[1].hash, topup)
        # Read the amounts back from the actual type 05 coinbase payload.
        opcode, payload = list(CScript(block.vtx[0].vout[2].scriptPubKey))
        assert_equal(opcode, OP_RETURN)
        assert_equal(payload[:39], b"LIP5\x01\x05" + reg + b"\x02")
        assert_equal(payload[39:-16], b"".join(sorted(entries)))
        totals = struct.unpack("<QQ", payload[-16:])
        assert_equal(totals, (payout, fee))
        assert_equal(sum(totals), 1_001_010_005)
        index = 2 if increase else 3
        bundle = hash256(b"LIP5/bundle" + reg + bytes.fromhex(block.hash)[::-1] + struct.pack("<I", index)).hex()
        for node in framework.nodes:
            state = node.getlip005registration(registration, block.hash)
            assert_equal(state["vaultbalance"], 1_001_010_004 + increase)
            assert_equal(state["pending"], [bundle])
            selected = node.getlip005bundle(registration, bundle, block.hash)
            assert_equal(selected["proposal"], (pair if increase else single).hex())
            assert_equal(selected["score"], 0)
            status = node.getlip005request(registration, small[:32].hex(), block.hash)
            assert_equal(status["bundles"], [bundle] if increase else [])
            if not increase:
                node.invalidateblock(block.hash)
                assert_equal(node.getbestblockhash(), parent)


def interleaved_deposits(miner, parent, reg_a, reg_b, owner, funding, payout):
    """Spend the preceding deposit's P2WPKH change and each registration's own treasury."""
    key = ECKey()
    key.generate(compressed=True)
    pubkey = key.get_pubkey().get_bytes()
    change = key_to_p2wpkh_script(pubkey)

    # B starts empty, so its first deposit needs only confirmed wallet funding.
    unsigned = miner.createlip005deposit(reg_b, parent, owner, INCREASE, [funding], FEE, change.hex())
    signed = miner.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
    assert signed["complete"], signed
    b = tx_from_hex(signed["hex"])
    b.rehash()

    # Later spends depend on same-block outputs unavailable to the wallet builder.
    def topup(reg, treasury, vout, previous):
        escrow = treasury.vout[vout]
        amount = previous.vout[2].nValue
        message = CScript([OP_RETURN, b"LIP5\x01\x04" + bytes.fromhex(reg + owner)])
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(treasury.sha256, vout), nSequence=SEQUENCE_FINAL),
                  CTxIn(COutPoint(previous.sha256, 2), nSequence=SEQUENCE_FINAL)]
        tx.vout = [CTxOut(escrow.nValue + INCREASE, escrow.scriptPubKey), CTxOut(0, message),
                   CTxOut(amount - INCREASE - FEE, change)]
        digest = SegwitV0SignatureHash(key_to_p2pkh_script(pubkey), tx, 1, SIGHASH_ALL, amount)
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        tx.wit.vtxinwit[1].scriptWitness.stack = [key.sign_ecdsa(digest) + bytes([SIGHASH_ALL]), pubkey]
        tx.rehash()
        return tx

    a = topup(reg_a, payout, 1, b)
    deposits = [b, a]
    for _ in range(63):
        b = topup(reg_b, b, 0, a)
        a = topup(reg_a, a, 0, b)
        deposits.extend([b, a])
    return deposits, topup(reg_a, a, 0, a)


def with_deposits(original, deposits):
    block = deepcopy(original)
    assert block.vtx[-1].hogex
    block.vtx[-1:-1] = deposits
    block.vtx[0].vout.pop()  # Replace the witness commitment and leave HogEx last.
    add_witness_commitment(block)
    block.solve()
    return block


def check_deposit_counts(framework, reg_a, owner, paid):
    miner, other = framework.nodes
    parent = f"{paid.hashPrevBlock:064x}"
    framework.log.info("Fork payout block %s to test 64 interleaved deposits per registration", paid.hash)
    for node in (miner, other):
        if node.getbestblockhash() == paid.hash:
            node.invalidateblock(paid.hash)
        assert_equal(node.getbestblockhash(), parent)
    reg_b = miner.getlip005info()["slots"][255]
    before = {reg: miner.getlip005registration(reg, parent) for reg in (reg_a, reg_b)}
    assert_equal(before[reg_a]["state"], "active")
    assert before[reg_a]["authorized"]
    assert_equal((before[reg_b]["state"], before[reg_b]["vaultbalance"]), ("active", 0))

    # Output 1 is the unspent change of the 8,067 split that funded the voting top-up.
    funding = {"txid": framework.topup_funding["txid"], "vout": 1}
    payout = paid.vtx[1]
    deposits, extra = interleaved_deposits(miner, parent, reg_a, reg_b, owner, funding, payout)
    valid = with_deposits(paid, deposits)
    invalid = with_deposits(valid, [extra])
    for node in (miner, other):
        assert_equal(node.submitblock(invalid.serialize().hex()), "bad-lip005-treasury")
        assert_equal(node.getbestblockhash(), parent)
        for reg, state in before.items():
            assert_equal(node.getlip005registration(reg, parent), state)
        for coin in (funding, before[reg_a]["outpoint"]):
            assert node.gettxout(coin["txid"], coin["vout"], False) is not None

    def accept(block, last_a, count_a):
        for node in (miner, other):
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash)
            for reg, last, amount in ((reg_a, last_a, payout.vout[1].nValue + count_a * INCREASE),
                                      (reg_b, deposits[-2], 64 * INCREASE)):
                state = node.getlip005registration(reg, block.hash)
                assert_equal(state["authorized"], None)
                assert_equal(state["vaultbalance"], amount)
                assert_equal(state["outpoint"], {"txid": last.hash, "vout": 0})
                assert_equal(node.gettxout(last.hash, 0)["value"] * COIN, amount)

    accept(valid, deposits[-1], 64)
    for reg, ordered in ((reg_a, deposits[1::2]), (reg_b, deposits[::2])):
        entry, = miner.getlip005events(reg, parent)["blocks"]
        events = entry["events"]
        if reg == reg_a:
            assert_equal((events[0]["type"], events[0]["txid"]), ("paid", payout.hash))
            events = events[1:]
        assert_equal(events, [{"type": "deposit", "recipient": owner, "amount": INCREASE,
                               "txid": tx.hash} for tx in ordered])
    framework.log.info("Accept the same 65th deposit in the next block")
    following = framework.build_block(miner.getblockcount() + 1)
    accept(with_deposits(following, [extra]), extra, 65)
