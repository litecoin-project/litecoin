# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check a walletless pool's payout job and the sigop limit across restart."""

from test_framework.blocktools import MAX_BLOCK_SIGOPS_WEIGHT, add_witness_commitment, get_legacy_sigopcount_tx
from test_framework.lip007 import check_pool_template
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_CHECKMULTISIG, OP_CHECKSIG, OP_ENDIF, OP_FALSE, OP_IF, OP_TRUE
from test_framework.script_util import script_to_p2wsh_script
from test_framework.util import assert_equal, assert_raises_rpc_error


def sigop_script(cost):
    # Witness sigops count even in an unexecuted branch.
    multi, single = divmod(cost, 20)
    checks = [OP_CHECKMULTISIG] * multi + [OP_CHECKSIG] * single
    script = CScript([OP_FALSE, OP_IF, *checks, OP_ENDIF, OP_TRUE])
    assert_equal(script.GetSigOpCount(True), cost)
    return script


def add_sigop_input(tx, prevout, script):
    tx.vin.append(CTxIn(prevout))
    witness = CTxInWitness()
    witness.scriptWitness.stack = [script]
    tx.wit.vtxinwit.append(witness)


def fund_sigop_spends(source, deposit):
    """Fund a parent-child pair and independent P2WSH spends for the payout block."""
    funding = CTransaction()
    funding.vin = [CTxIn(COutPoint(deposit.sha256, 2))]
    change = deposit.vout[2]
    spends = []
    # The 37 + 62 package and five 15,900-cost spends leave 401 units for the pool.
    # Split large spends across inputs to stay under the per-script opcode limit.
    child_cost, child_fee = 62, 2000
    child_script = sigop_script(child_cost)
    for costs in [[37]] + [[3180] * 5] * 5 + [[401], [1]]:
        tx = CTransaction()
        for cost in costs:
            script = sigop_script(cost)
            add_sigop_input(tx, COutPoint(0, len(funding.vout)), script)
            funding.vout.append(CTxOut(COIN, script_to_p2wsh_script(script)))
        fee = max(1000, 10 * sum(costs))
        destination = script_to_p2wsh_script(child_script) if not spends else change.scriptPubKey
        tx.vout = [CTxOut(len(costs) * COIN - fee, destination)]
        spends.append((tx, sum(costs), fee))

    funding.vout.append(CTxOut(change.nValue - len(funding.vout) * COIN - 2000, change.scriptPubKey))
    signed = source.signrawtransactionwithwallet(funding.serialize().hex())
    assert signed["complete"], signed
    txid = source.sendrawtransaction(signed["hex"])
    for tx, _, _ in spends:
        for txin in tx.vin:
            txin.prevout.hash = int(txid, 16)
        tx.rehash()

    # Only funding is confirmed. The miner must resolve the child's witness
    # sigop cost and fee using its unconfirmed parent's output, also on reload.
    parent = spends[0][0]
    child = CTransaction()
    add_sigop_input(child, COutPoint(parent.sha256, 0), child_script)
    child.vout = [CTxOut(parent.vout[0].nValue - child_fee, change.scriptPubKey)]
    child.rehash()
    spends.insert(1, (child, child_cost, child_fee))
    return spends


def check_sigop_limit(framework, miner, job, spends):
    # The assembler reserves 400 cost units for the coinbase and requires
    # packages to fit strictly below the limit. Our OP_TRUE coinbase costs zero.
    expected = {tx.hash: (cost, fee) for tx, cost, fee in spends[:-2]}
    assert_equal(set(miner.getrawmempool()), set(expected))
    parent, child = [tx.hash for tx, _, _ in spends[:2]]
    assert_equal(miner.getmempoolentry(child)["depends"], [parent])
    template = miner.getblocktemplate({"rules": ["segwit", "mweb", "lip005"], "lip005": job})
    check_pool_template(template, job)
    assert_equal(template["sigoplimit"], MAX_BLOCK_SIGOPS_WEIGHT)
    transactions = template["transactions"]
    ordinary = transactions[len(job["payouts"]):-1]
    assert_equal({tx["txid"]: (tx["sigops"], tx["fee"]) for tx in ordinary}, expected)
    # GBT dependency indices are one-based and include both requested payouts.
    positions = {tx["txid"]: index for index, tx in enumerate(transactions, start=1)}
    assert len(job["payouts"]) < positions[parent] < positions[child]
    for tx in ordinary:
        assert_equal(tx["depends"], [positions[parent]] if tx["txid"] == child else [])
    cost = sum(tx["sigops"] for tx in transactions)
    assert_equal(cost, MAX_BLOCK_SIGOPS_WEIGHT - 401)

    block = framework.build_block(template["height"], miner=miner, job=job)
    assert_equal([tx.serialize().hex() for tx in block.vtx[1:]], [tx["data"] for tx in transactions])
    assert block.mweb_block and block.vtx[-1].hogex
    coinbase = block.vtx[0]
    assert_equal(get_legacy_sigopcount_tx(coinbase, accurate=False), 0)
    assert_equal(coinbase.vout[0].nValue, sum(tx["fee"] for tx in transactions))

    # Insert two independently valid spends immediately before HogEx, first
    # reaching 80,000 and then exceeding it by one witness sigop.
    for (tx, extra, fee), excess, result in zip(spends[-2:], (0, 1), (None, "bad-blk-sigops")):
        accepted = miner.testmempoolaccept([tx.serialize().hex()])[0]
        assert accepted["allowed"], accepted
        block.vtx.insert(-1, tx)
        coinbase.vout[0].nValue += fee
        coinbase.vout.pop()  # Replace the witness commitment after each insertion.
        add_witness_commitment(block)
        assert block.vtx[-1].hogex
        assert block.get_weight() < template["weightlimit"]
        cost += extra
        assert_equal(cost, template["sigoplimit"] + excess)
        proposal = {"mode": "proposal", "data": block.serialize().hex()}
        assert_equal(miner.getblocktemplate(proposal), result)
        assert_equal(miner.getblocktemplate({**proposal, "lip005": template["lip005"]}), result)
        assert_equal(miner.getbestblockhash(), job["tip"])


def check_payout_mining(framework, job, payouts, spends):
    """Return the walletless miner's solved block for submission and vault checks on both nodes."""
    _, miner = framework.nodes
    parent = miner.getblockheader(job["tip"])
    # Keep the mempool entries within their expiry window during startup.
    args = [*miner.extra_args, "-disablewallet", "-txindex=0", f"-mocktime={parent['time'] + 1}"]

    def restart_miner():
        framework.restart_node(1, extra_args=args)
        assert_raises_rpc_error(-32601, "Method not found", miner.getwalletinfo)
        assert_equal(miner.getindexinfo("txindex"), {})
        assert_equal(miner.getbestblockhash(), job["tip"])

    framework.log.info("Assemble the funding wallet's payouts on a miner without a wallet or txindex")
    restart_miner()
    template = miner.getblocktemplate({"rules": ["segwit", "mweb", "lip005"], "lip005": job})
    check_pool_template(template, job)
    block = framework.build_block(parent["height"] + 1, miner=miner, job=job)
    assert block.mweb_block and block.vtx[-1].hogex
    for index, request in enumerate(job["payouts"], start=1):
        payout = payouts[request["id"]]
        assert_equal(miner.createlip005payout(request["id"], request["bundle"], job["tip"]), payout)
        assert_equal(block.vtx[index].serialize().hex(), payout["hex"])
    proposal = {"mode": "proposal", "data": block.serialize().hex(), "lip005": template["lip005"]}
    assert_equal(miner.getblocktemplate(proposal), None)

    framework.log.info("Check payout dependencies and 80,000/80,001 sigop costs before and after restart")
    for tx, _, _ in spends[:-2]:
        assert_equal(miner.sendrawtransaction(tx.serialize().hex()), tx.hash)
    check_sigop_limit(framework, miner, job, spends)
    restart_miner()
    check_sigop_limit(framework, miner, job, spends)
    return block
