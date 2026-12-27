# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Review funded v3 PSBTs and compare wallet deposit history across conflicting branches."""

from test_framework.messages import COIN, tx_from_hex
from test_framework.util import assert_equal, assert_raises_rpc_error


def review(node, draft, scope, tip, program, amount, previous):
    """Independently reconstruct the unsigned transaction using the raw RPC."""
    reg = scope["registration"]
    fee = 1000
    assert_equal((draft["bestblock"], draft["registration"], draft["program"]), (tip, reg, program))
    assert_equal((draft["vaultbalancebefore"], draft["vaultbalanceafter"]), (previous, previous + amount))
    assert_equal((draft["amount"], draft["fee"]), (amount, fee))
    decoded = node.decodepsbt(draft["psbt"])
    assert_equal(decoded["fee"] * COIN, fee)
    for item in decoded["inputs"]:
        assert "witness_utxo" in item
        assert not {"partial_signatures", "final_scriptSig", "final_scriptwitness"}.intersection(item)
    assert not node.finalizepsbt(draft["psbt"])["complete"]
    tx = decoded["tx"]
    inputs = [{"txid": i["txid"], "vout": i["vout"]} for i in tx["vin"]]
    if previous:
        assert_equal(inputs.pop(0), node.getlip005registration(reg, tip)["outpoint"])
        assert_equal(decoded["inputs"][0]["witness_utxo"]["amount"] * COIN, previous)
    change = None
    if draft["change"]:
        info = node.getaddressinfo(draft["changeaddress"])
        assert info["ismine"] and info["ischange"]
        change = info["scriptPubKey"]
        assert_equal(tx["vout"][2]["value"] * COIN, draft["change"])
    else:
        assert "changeaddress" not in draft
        assert_equal(len(tx["vout"]), 2)
    raw = node.createlip005deposit(reg, tip, program, amount, inputs, fee, change)
    assert_equal(tx_from_hex(raw["hex"]).rehash(), tx["txid"])
    return tx["txid"], inputs


def check_guided_first(framework, scope, witness, program, unsupported, funding_pubkey, winner):
    framework.log.info("Compare the guided first deposit with exact, multi-input and watch-only funding")
    miner = framework.nodes[0]
    tip = miner.getbestblockhash()
    args = (scope, tip, witness, program, 100 * COIN, 1000)
    create = miner.walletcreatefundedlip005psbt
    for index, invalid, code, reason in (
        (0, {**scope, "registration": unsupported}, -8, "Unsupported LIP007"),
        (0, {**scope, "networkgenesis": "00" * 32}, -8, "Unsupported LIP007"),
        (1, miner.getblockhash(0), -25, "Stale Litecoin tip"),
        (2, "00" * 35, -8, "witness script"),
        (3, "00" * 32, -8, "program mismatch"),
        (4, 0, -8, "deposit amount"),
        (4, 0.1, -8, "integer litoshis"),
        (5, -1, -8, "integer litoshis"),
        (5, 100 * COIN, -4, "maximum transaction fee"),
    ):
        assert_raises_rpc_error(code, reason, create, *args[:index], invalid, *args[index + 1:])

    draft = create(*args)
    txid, inputs = review(miner, draft, scope, tip, program, 100 * COIN, 0)
    assert_equal(txid, tx_from_hex(winner).rehash())
    assert_equal((len(inputs), draft["change"]), (1, 0))
    # A wallet signature is requested separately after reviewing the draft.
    signed = miner.walletprocesspsbt(draft["psbt"], True, "ALL")
    assert signed["complete"]
    assert_equal(miner.finalizepsbt(signed["psbt"])["hex"], winner)
    assert_equal(miner.listlockunspent(), [])
    # The three native coins total 199.99999 LTC. Do not silently donate
    # the final litoshi to the miner to get rid of a dust change output.
    assert_raises_rpc_error(-6, "non-dust", create, *args[:4], 200 * COIN - 2001, 1000)
    assert miner.lockunspent(False, inputs)
    assert_raises_rpc_error(-6, "16 confirmed", create, *args)
    assert miner.lockunspent(True, inputs)

    larger = create(*args[:4], 120 * COIN, 1000)
    _, multi = review(miner, larger, scope, tip, program, 120 * COIN, 0)
    assert_equal(len(multi), 2)
    assert larger["change"] > 0
    assert_equal(miner.getrawmempool(), [])
    assert_equal(miner.listlip005deposits(scope["registration"])["deposits"], [])

    miner.createwallet("deposit_review", disable_private_keys=True, blank=True, descriptors=True, load_on_startup=False)
    watch = miner.get_wallet_rpc("deposit_review")
    desc = miner.getdescriptorinfo(f"wpkh({funding_pubkey})")["descriptor"]
    imported, = watch.importdescriptors([{"desc": desc, "timestamp": 0}])
    assert imported["success"], imported
    assert_raises_rpc_error(-4, "include_watchonly", watch.walletcreatefundedlip005psbt, *args)
    unsigned = watch.walletcreatefundedlip005psbt(*args, True)
    assert_equal(review(watch, unsigned, scope, tip, program, 100 * COIN, 0), (txid, inputs))
    assert not watch.walletprocesspsbt(unsigned["psbt"], False)["complete"]
    miner.unloadwallet("deposit_review")


def check_guided_topup(miner, scope, witness, program, old_tip):
    tip = miner.getbestblockhash()
    create = miner.walletcreatefundedlip005psbt
    assert_raises_rpc_error(-25, "Stale Litecoin tip", create, scope, old_tip, witness, program, 10 * COIN, 1000)
    draft = create(scope=scope, tip=tip, witnessscript=witness, program=program, amount=10 * COIN, fee=1000)
    assert draft["change"] > 0
    review(miner, draft, scope, tip, program, 10 * COIN, 100 * COIN)
    signed = miner.walletprocesspsbt(draft["psbt"], True, "ALL")
    assert signed["complete"]
    raw = miner.finalizepsbt(signed["psbt"])["hex"]
    assert miner.testmempoolaccept([raw])[0]["allowed"]
    assert_equal(miner.getrawmempool(), [])


def check_hold(funder, receiver, reg, txid, *, held, status):
    """Only the wallet funding the transaction has a deposit, even if both have holds."""
    row, = funder.listlip005deposits(reg)["deposits"]
    assert_equal((row["txid"], row["status"], row["lip005_hold"]), (txid, status, held))
    assert_equal((row["amount"], row["fee"]), (10 * COIN, 10000))
    assert_equal(receiver.listlip005deposits(reg)["deposits"], [])


def check_history_pages(framework, reg, program, unsupported, first, second, external):
    framework.log.info("Check deposit pagination, registration filtering and net debit with external change")
    miner, other = framework.nodes
    history = miner.listlip005deposits
    page = history(id=reg, count=1)
    assert_equal((page["bestblock"], page["registration"], page["has_more"]), (miner.getbestblockhash(), reg, True))
    older = history(reg, 1, 1)
    assert not older["has_more"]
    assert_equal(page["deposits"] + older["deposits"], history(reg)["deposits"])
    for result, txid, amount, depth, change in (
        (page, second, 10 * COIN, 1, int(external * COIN)),
        (older, first, 100 * COIN, 2, 0),
    ):
        row, = result["deposits"]
        assert_equal(row, {"txid": txid, "program": program, "amount": amount, "fee": 1000,
                           "net": -amount - 1000 - change, "status": "confirmed", "confirmations": depth,
                           "lip005_hold": False, "lip005_incomplete": False})
    assert_equal(history(reg, 10, 2)["deposits"], [])
    assert_equal(history(unsupported)["deposits"], [])
    assert second not in {row["txid"] for row in other.listlip005deposits(reg)["deposits"]}
    for count, skip in ((0, 0), (1001, 0), (1, -1)):
        assert_raises_rpc_error(-8, "count", history, reg, count, skip)
    assert_raises_rpc_error(-8, "lowercase", history, "AA" * 32)
