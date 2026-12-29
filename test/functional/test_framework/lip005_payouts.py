# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Settle two independently authorized LIP005 withdrawals in one Litecoin block."""

import struct

from test_framework.lip005_payout_mining import check_payout_mining, fund_sigop_spends
from test_framework.lip005_pool import check_pool_reorg
from test_framework.lip007 import APPROVAL_SCORE, check_pool_template
from test_framework.messages import COIN, hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal, assert_raises_rpc_error


def check_multi_payouts(framework, first, second, owner, funding_id):
    source, observer = framework.nodes
    registrations = [first, second]
    escrow = {first: 20 * COIN, second: 10 * COIN}
    amounts = {first: 3 * COIN, second: 7 * COIN}
    fees = {first: 1000, second: 3000}
    framework.log.info("Fund both active registrations from separate confirmed outputs")
    parent = source.getbestblockhash()
    deposits = {}
    for vout, reg in enumerate(registrations):
        funding = [{"txid": funding_id, "vout": vout}]
        change = source.getaddressinfo(source.getrawchangeaddress("bech32"))["scriptPubKey"]
        unsigned = source.createlip005deposit(reg, parent, owner, escrow[reg], funding, 1000, change)
        signed = source.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
        assert signed["complete"], signed
        deposits[reg] = source.sendrawtransaction(signed["hex"])
    funded = framework.mine(8066)
    assert_equal({tx.hash for tx in funded.vtx[1:3]}, set(deposits.values()))
    spends = fund_sigop_spends(source, funded.vtx[1])
    for height in range(8067, 8090):
        framework.mine(height)

    # The Litecoin vote checks each registration's proposal independently.
    proposals = []
    for reg in registrations:
        destination = b"\x00\x20" + bytes.fromhex(owner)
        totals = struct.pack("<QQ", amounts[reg], fees[reg])
        terms = struct.pack("<32sQIB", bytes.fromhex(owner), 0, 8089, len(destination)) + destination + totals
        request = hash256(b"LIP5/request" + bytes.fromhex(reg) + terms)
        payload = b"LIP5\x01\x05" + bytes.fromhex(reg) + b"\x01" + request + terms + totals
        proposals.append(CScript([OP_RETURN, payload]))
    proposed = framework.mine(8090, coinbase_scripts=proposals)
    bundles = {}
    votes = []
    for vout, reg in enumerate(registrations, start=1):
        origin = bytes.fromhex(proposed.hash)[::-1] + struct.pack("<I", vout)
        bundle = hash256(b"LIP5/bundle" + bytes.fromhex(reg) + origin)
        bundles[reg] = bundle.hex()
        for node in framework.nodes:
            state = node.getlip005registration(reg, proposed.hash)
            assert_equal(state["pending"], [bundle.hex()])
            assert_equal(state["outpoint"], {"txid": deposits[reg], "vout": 0})
        votes.append(CScript([OP_RETURN, b"LIP5\x01\x06" + bytes.fromhex(reg) + b"\x01" + bundle]))

    framework.log.info("Compare the final withdrawal vote order with the pool's instructions")
    job = {"tip": proposed.hash, "scripts": [vote.hex() for vote in votes], "payouts": []}
    original = source.getblocktemplate({"rules": ["segwit", "mweb", "lip005"], "lip005": job})["lip005"]
    edited = framework.build_block(8091, coinbase_scripts=votes[::-1])
    proposal = {"mode": "proposal", "data": edited.serialize().hex()}
    reordered = {**job, "scripts": job["scripts"][::-1]}
    for node in framework.nodes:
        assert_equal(node.getblocktemplate(proposal), None)
        assert_equal(node.getblocktemplate({**proposal, "lip005": original}), "lip005-mismatch")
        assert_equal(node.getblocktemplate({**proposal, "lip005": reordered}), None)
        assert_equal(node.getbestblockhash(), proposed.hash)
        for reg in registrations:
            assert_equal(node.getlip005bundle(reg, bundles[reg], proposed.hash)["score"], 0)

    framework.log.info("Collect all %d votes for both withdrawals in parallel", APPROVAL_SCORE)
    for score in range(1, APPROVAL_SCORE + 1):
        approved = framework.mine(8090 + score, coinbase_scripts=votes)
        if score in (1, APPROVAL_SCORE - 1, APPROVAL_SCORE) or score % 10000 == 0:
            for node in framework.nodes:
                for reg in registrations:
                    assert_equal(node.getlip005bundle(reg, bundles[reg], approved.hash)["score"], score)
            framework.log.info("Both bundles have score %d", score)

    tip = approved.hash
    before = {}
    payouts = {}
    txids = {}
    for reg in registrations:
        before[reg] = source.getlip005registration(reg, tip)
        assert_equal(before[reg]["authorized"], bundles[reg])
        payout = source.createlip005payout(reg, bundles[reg], tip)
        assert_equal(observer.createlip005payout(reg, bundles[reg], tip), payout)
        assert_equal(payout["vaultinput"], before[reg]["outpoint"])
        assert_equal(payout["fee"], fees[reg])
        assert_equal(payout["vaultbalanceafter"], escrow[reg] - amounts[reg] - fees[reg])
        payouts[reg] = payout
        txids[reg] = source.decoderawtransaction(payout["hex"])["txid"]

    framework.log.info("Compare both payout orders and count each fee once")
    rules = ["segwit", "mweb", "lip005"]
    empty = {"tip": tip, "scripts": [], "payouts": []}
    base = source.getblocktemplate({"rules": rules, "lip005": empty})
    assert_equal(source.getrawmempool(), [])
    orders = {}
    for order in (registrations, registrations[::-1]):
        requested = [{"id": reg, "bundle": bundles[reg]} for reg in order]
        job = {**empty, "payouts": requested}
        template = source.getblocktemplate({"rules": rules, "lip005": job})
        check_pool_template(template, job)
        transactions = template["transactions"]
        assert_equal([(tx["txid"], tx["data"], tx["fee"]) for tx in transactions[:2]],
                     [(txids[reg], payouts[reg]["hex"], fees[reg]) for reg in order])
        assert_equal([tx["txid"] for tx in transactions[2:]], [tx["txid"] for tx in base["transactions"]])
        assert_equal(template["coinbasevalue"], base["coinbasevalue"] + sum(fees.values()))
        orders[order[0]] = template["lip005"]

    duplicate = {**job, "payouts": [requested[0], requested[0]]}
    assert_raises_rpc_error(-8, "Duplicate lip005 payout", source.getblocktemplate,
                            {"rules": rules, "lip005": duplicate})
    # Mine the reverse of the proposal order. Only the matching instructions
    # may approve this exact block, even though both payout sets are valid.
    block = check_payout_mining(framework, job, payouts, spends)
    assert_equal([tx.hash for tx in block.vtx[1:3]], [txids[second], txids[first]])
    assert_equal(block.vtx[0].vout[0].nValue, base["coinbasevalue"] + sum(fees.values()))
    proposal = {"mode": "proposal", "data": block.serialize().hex()}
    for node in framework.nodes:
        assert_equal(node.getblocktemplate(proposal), None)
        assert_equal(node.getblocktemplate({**proposal, "lip005": orders[first]}), "lip005-mismatch")
        assert_equal(node.getblocktemplate({**proposal, "lip005": orders[second]}), None)
        for reg in registrations:
            assert_equal(node.getlip005registration(reg, tip), before[reg])
        assert_equal(node.submitblock(proposal["data"]), None)
        assert_equal(node.getbestblockhash(), block.hash)

    framework.log.info("Restore both treasuries and authorizations after disconnect")
    for node in framework.nodes:
        settled = {}
        for reg in registrations:
            state = node.getlip005registration(reg, block.hash)
            assert_equal(state["authorized"], None)
            assert_equal(state["vaultbalance"], payouts[reg]["vaultbalanceafter"])
            assert_equal(state["outpoint"], {"txid": txids[reg], "vout": 1})
            approval, payment = node.getlip005events(reg, node.getblockhash(8090 + APPROVAL_SCORE - 1))["blocks"]
            assert_equal(approval["events"], [{"type": "approved", "bundle": bundles[reg]}])
            assert_equal(payment["events"], [{"type": "paid", "bundle": bundles[reg], "amount": amounts[reg],
                                              "fee": fees[reg], "txid": txids[reg]}])
            assert_equal(payment["vaultbalance"], state["vaultbalance"])
            settled[reg] = state
        node.invalidateblock(block.hash)
        assert_equal(node.getbestblockhash(), tip)
        for reg in registrations:
            assert_equal(node.getlip005registration(reg, tip), before[reg])
            assert_equal(node.createlip005payout(reg, bundles[reg], tip), payouts[reg])
        node.reconsiderblock(block.hash)
        assert_equal(node.getbestblockhash(), block.hash)
        for reg in registrations:
            assert_equal(node.getlip005registration(reg, block.hash), settled[reg])

    check_pool_reorg(framework, bundles, dict(zip(registrations, votes)), orders[min(registrations)], block.hash)
