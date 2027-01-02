# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise held first deposits and native P2WSH funding on live wallets."""

from decimal import Decimal
from pathlib import Path

from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, sha256, tx_from_hex
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import get_generate_key


def check_successor_isolation(framework, registration, successor, tip):
    """An empty successor in the original slot cannot receive a held deposit."""
    framework.log.info("Retry the old deposit and its child after slot reuse")
    other = framework.nodes[1]
    framework.check_losing_wallet()
    parent, child = framework.losing_branch
    wallet = other.get_wallet_rpc(framework.default_wallet_name)
    original = wallet.gettransaction(parent)["hex"]
    descendant = wallet.gettransaction(child)["hex"]
    assert_equal(other.decoderawtransaction(original)["vout"][0]["scriptPubKey"]["registration"], registration)
    for txid in (parent, child):
        assert_raises_rpc_error(-25, "remains on hold", wallet.approvelip005transaction, txid)
        framework.check_losing_wallet()

    for node in framework.nodes:
        assert_equal(node.getlip005info()["slots"][7], successor)
        assert node.gettxout(*framework.losing_input) is not None
        for raw in (original, descendant):
            assert not node.testmempoolaccept([raw])[0]["allowed"]
        assert not set(framework.losing_branch).intersection(node.getrawmempool())
        state = node.getlip005registration(successor, tip)
        assert_equal((state["state"], state["vaultbalance"], state["outpoint"]), ("active", 0, None))

    check_successor_history(framework, registration, successor, tip)


def check_successor_history(framework, registration, successor, activation):
    """Keep the retired chain live while the same slot starts a new funded chain."""
    from test_framework.lip007 import GENESIS, solve

    framework.log.info("Open and fund the successor independently of the retired sidechain")
    source, other = framework.nodes
    network = bytes.fromhex(source.getblockhash(0))[::-1].hex()
    retired = {"networkgenesis": network, "registration": registration}
    active = {**retired, "registration": successor}
    root = Path(other.datadir) / "sidechains" / network

    def switch(scope):
        args = other.extra_args + [f"-lip007registration={scope['registration']}"]
        framework.restart_node(1, extra_args=args)
        other.setmocktime(other.getblockheader(other.getbestblockhash())["time"])
        info = other.getlip007info(scope)
        assert (root / scope["registration"] / "chain" / "CURRENT").is_file()
        return info

    before = other.getlip007info(retired)
    assert_equal(before["state"], "retired")
    assert before["heights"]["sidechain"] > 0
    assert not (root / successor).exists()
    initial = switch(active)
    assert_equal(initial["state"], "active")
    assert_equal(initial["tips"], {"litecoin": activation, "sidechain": GENESIS})
    assert_equal(initial["heights"]["sidechain"], 0)
    assert_equal(initial["reference"]["hash"], activation)
    assert (root / registration / "chain" / "CURRENT").is_file()
    assert_raises_rpc_error(-8, "Unconfigured", other.getlip007info, retired)
    assert_raises_rpc_error(-8, "Unconfigured", source.getlip007info, active)

    # Use the first depositor's ordinary change. Leave the held inputs alone.
    pubkey = other.getaddressinfo(other.getnewaddress(address_type="bech32"))["pubkey"]
    witness = "21" + pubkey + "ac"
    owner = sha256(bytes.fromhex(witness)).hex()
    other.verifylip007destination(active, activation, witness, owner, "selfdeposit")
    coin = next(c for c in source.listunspent() if c.get("scriptPubKey", "").startswith("0014") and c["amount"] > 2)
    change = source.getaddressinfo(source.getrawchangeaddress("bech32"))["scriptPubKey"]
    unsigned = source.createlip005deposit(successor, activation, owner, COIN,
                                          [{"txid": coin["txid"], "vout": coin["vout"]}], 1000, change)
    assert_equal(unsigned["vaultinput"], None)
    signed = source.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
    assert signed["complete"]
    txid = source.sendrawtransaction(signed["hex"])
    start = source.getblockcount()
    for height in range(start + 1, start + 25):
        block = framework.mine(height)
        if height == start + 1:
            assert_equal(block.vtx[1].hash, txid)

    tips = {"litecoin": block.hash, "sidechain": GENESIS}
    job = other.getlip007job(active, tips, 0, owner)
    assert_equal((job["height"], job["parent"]), (1, GENESIS))
    header = solve(bytes.fromhex(job["header"]), 8, job["target"])
    result = other.submitlip007work(active, job["jobid"], header[-8:].hex())
    assert_equal(result["status"], "accepted")
    tips = result["tips"]
    account = other.getlip007account(active, tips, owner)
    assert_equal((account["spendable"], account["nextsequence"], account["queued"]), (COIN, 0, None))
    transfer = {"type": "transfer", "program": owner, "witnessscript": witness, "amount": 1000}
    payment = other.signlip007transaction(active, tips, witness, owner, 0, 100, transfer)
    assert_equal(other.submitlip007transaction(active, tips, payment["hex"])["status"], "queued")
    assert_equal(other.getlip007account(active, tips, owner)["queued"], {"txid": payment["txid"], "sequence": 0})
    pending = other.getlip007job(active, tips, 0, owner)
    assert_equal(pending["fees"], 100)
    nonce = solve(bytes.fromhex(pending["header"]), 8, pending["target"])[-8:].hex()

    # Both nodes see the same Litecoin blocks. Only the successor received the deposit.
    old = source.getlip007info(retired)
    assert_equal(old["tips"], {**before["tips"], "litecoin": block.hash})
    empty = source.getlip007account(retired, old["tips"], owner)
    assert_equal((empty["spendable"], empty["pending"], empty["queued"]), (0, 0, None))
    old_job = source.getlip007job(retired, old["tips"], 0, owner)
    assert_equal((old_job["fees"], old_job["body"]), (0, "00000000"))
    assert_raises_rpc_error(-8, "Unconfigured", source.submitlip007work, active, pending["jobid"], nonce)
    assert_equal(source.submitlip007work(retired, pending["jobid"], nonce)["status"], "stale")

    # Even with the same slot, genesis and rules, a successor cannot open its predecessor's history.
    from test_framework.test_node import ErrorMatch
    framework.log.info("Refuse a retired journal in the active successor directory")
    framework.stop_node(1)
    saved = root / "saved-successor"
    (root / successor).rename(saved)
    try:
        (root / registration).rename(root / successor)
        try:
            other.assert_start_raises_init_error(
                other.extra_args + [f"-lip007registration={successor}"],
                "Incompatible LIP007 identity or journal", match=ErrorMatch.PARTIAL_REGEX)
        finally:
            (root / successor).rename(root / registration)
    finally:
        saved.rename(root / successor)
    framework.start_node(1, extra_args=other.extra_args + [f"-lip007registration={successor}"])
    other.setmocktime(block.nTime)
    assert_equal(other.getlip007info(active)["tips"], tips)

    # Reopen both journals. Committed balances survive, in-memory work and queues do not.
    assert_equal(switch(retired), old)
    assert_equal(other.getlip007account(retired, old["tips"], owner), empty)
    assert_equal(other.submitlip007work(retired, pending["jobid"], nonce)["status"], "stale")
    assert_equal(switch(active)["tips"], tips)
    assert_equal(other.getlip007account(active, tips, owner), account)
    assert_equal(other.submitlip007work(active, pending["jobid"], nonce)["status"], "stale")
    fresh = other.getlip007job(active, tips, 0, owner)
    assert_equal((fresh["parent"], fresh["fees"], fresh["body"]), (tips["sidechain"], 0, "00000000"))
    assert_equal(switch(retired), old)
    framework.check_losing_wallet()


def check_rebuilt_deposit(framework, registration, owner, winner, activation):
    """Approve only a fresh first deposit after the winner is disconnected again."""
    framework.log.info("Rebuild the losing first deposit and approve only the replacement")
    other = framework.nodes[1]
    original, child = framework.losing_branch
    funding, index = framework.losing_input

    def reset():
        # A block disconnect may restore the rival to the node mempool.
        framework.restart_node(1, extra_args=other.extra_args + ["-persistmempool=0"])
        other.setmocktime(activation.nTime)
        assert_equal(other.getbestblockhash(), activation.hash)
        assert_equal(other.getrawmempool(), [])
        framework.check_losing_wallet()

    reset()
    change = other.getaddressinfo(other.getrawchangeaddress("bech32"))["scriptPubKey"]
    rebuilt = other.createlip005deposit(registration, activation.hash, owner, 10 * COIN,
                                        [{"txid": funding, "vout": index}], 10000, change)
    assert_equal(rebuilt["vaultinput"], None)
    signed = other.signrawtransactionwithwallet(rebuilt["hex"], [], "ALL")
    assert signed["complete"]
    replacement = other.sendrawtransaction(signed["hex"])
    assert replacement != original
    assert_equal(other.getrawmempool(), [replacement])

    # A second confirmation of the rival must hold the fresh transaction too.
    other.reconsiderblock(winner.hash)
    assert_equal(other.getbestblockhash(), winner.hash)
    framework.check_losing_wallet()
    assert other.gettransaction(replacement)["lip005_hold"]
    assert_raises_rpc_error(-25, "remains on hold", other.approvelip005transaction, replacement)
    other.invalidateblock(winner.hash)
    reset()
    assert other.gettransaction(replacement)["lip005_hold"]
    assert_equal(other.approvelip005transaction(replacement), replacement)
    other.syncwithvalidationinterfacequeue()
    assert_equal(other.getrawmempool(), [replacement])
    assert not other.gettransaction(replacement).get("lip005_hold")
    for txid in (original, child):
        assert other.gettransaction(txid)["lip005_hold"]

    confirmed = framework.build_block(other.getblockcount() + 1, miner=other)
    assert_equal(other.submitblock(confirmed.serialize().hex()), None)
    state = other.getlip005registration(registration, confirmed.hash)
    assert_equal(state["vaultbalance"], 10 * COIN)
    assert_equal(state["outpoint"], {"txid": replacement, "vout": 0})
    assert_equal(other.gettransaction(replacement)["confirmations"], 1)
    for txid in (original, child):
        assert other.gettransaction(txid)["confirmations"] <= 0
    other.invalidateblock(confirmed.hash)
    assert_equal(other.getbestblockhash(), activation.hash)


def check_p2wsh_topup(framework, registration, owner, previous):
    """Two signers share one native P2WSH funding input and no treasury key."""
    framework.log.info("Partially sign a native P2WSH top-up and reconcile the wallet debit")
    miner, other = framework.nodes
    payer = miner.get_wallet_rpc(framework.default_wallet_name)
    keys = [get_generate_key() for _ in framework.nodes]
    wallets = []
    for i, node in enumerate(framework.nodes):
        name = node.createwallet("topup", blank=True, descriptors=True)["name"]
        wallet = node.get_wallet_rpc(name)
        participants = [key.privkey if j == i else key.pubkey for j, key in enumerate(keys)]
        descriptor = descsum_create(f"wsh(multi(2,{','.join(participants)}))")
        result, = wallet.importdescriptors([{"desc": descriptor, "timestamp": "now"}])
        assert result["success"], result
        wallets.append(wallet)

    address = miner.createmultisig(2, [key.pubkey for key in keys], "bech32")["address"]
    amount, fee = Decimal("2"), Decimal("0.00001")
    value = miner.gettxout(previous, 2)["value"]
    split = miner.createrawtransaction([{"txid": previous, "vout": 2}],
                                       [{address: amount + fee},
                                        {payer.getrawchangeaddress("bech32"): value - amount - 2 * fee}])
    funding = miner.sendrawtransaction(payer.signrawtransactionwithwallet(split)["hex"])
    parent = framework.mine(miner.getblockcount() + 1)
    for node, wallet in zip(framework.nodes, wallets):
        assert_equal(node.gettxout(funding, 0)["scriptPubKey"]["type"], "witness_v0_scripthash")
        assert_equal(wallet.getbalance(), amount + fee)

    before = miner.getlip005registration(registration, parent.hash)
    unsigned = miner.createlip005deposit(registration, parent.hash, owner, int(amount * COIN),
                                         [{"txid": funding, "vout": 0}], int(fee * COIN))
    assert_equal(unsigned["vaultinput"], before["outpoint"])
    partial = wallets[0].walletprocesspsbt(miner.converttopsbt(unsigned["hex"]), True, "ALL")
    assert not partial["complete"]
    inputs = miner.decodepsbt(partial["psbt"])["inputs"]
    assert "partial_signatures" not in inputs[0]
    assert_equal(list(inputs[1]["partial_signatures"]), [keys[0].pubkey])
    assert not miner.finalizepsbt(partial["psbt"])["complete"]
    signed = wallets[1].walletprocesspsbt(partial["psbt"], True, "ALL")
    assert signed["complete"]
    final = miner.finalizepsbt(signed["psbt"])
    assert final["complete"]
    tx = tx_from_hex(final["hex"])
    assert_equal(tx.wit.vtxinwit[0].scriptWitness.stack, [])
    assert_equal(len(tx.wit.vtxinwit[1].scriptWitness.stack), 4)
    for node in framework.nodes:
        assert_equal(node.getrawmempool(), [])
        assert node.testmempoolaccept([final["hex"]])[0]["allowed"]

    # Connect only for Litecoin transaction relay. Advance the frozen clocks
    # for both inventory scheduling and the receiving peer's download delay.
    framework.connect_nodes(0, 1)
    txid = miner.sendrawtransaction(final["hex"])
    now = parent.nTime

    def relayed():
        nonlocal now
        now += 1
        for node in framework.nodes:
            node.setmocktime(now)
        return txid in other.getrawmempool()

    framework.wait_until(relayed)
    for node in framework.nodes:
        assert_equal(node.getrawmempool(), [txid])
    framework.disconnect_nodes(0, 1)
    confirmed = framework.mine(miner.getblockcount() + 1)
    for node, wallet in zip(framework.nodes, wallets):
        state = node.getlip005registration(registration, confirmed.hash)
        assert_equal(state["outpoint"], {"txid": txid, "vout": 0})
        assert_equal(state["vaultbalance"], before["vaultbalance"] + int(amount * COIN))
        detail = wallet.gettransaction(txid)
        assert_equal((detail["confirmations"], detail["amount"], detail["fee"]), (1, -amount, -fee))
        row, = wallet.listwallettransactions(txid)
        assert_equal((row["vout"], row["amount"], row["fee"], row["net"]), (0, -amount, -fee, -amount - fee))
        assert_equal(wallet.getbalance(), 0)


def check_own_deposit_reorg(framework, registration, owner, funding_id):
    """A wallet's own confirmation must not look like a competing deposit."""
    node, peer = framework.nodes
    activation = node.getbestblockhash()
    assert_equal(peer.getbestblockhash(), activation)
    first = framework.build_block(8066)
    reward = peer.getaddressinfo(peer.getnewaddress(address_type="bech32"))["scriptPubKey"]
    second = framework.build_block(8066, miner=peer, destination=bytes.fromhex(reward))
    assert first.hash != second.hash
    assert_equal(node.submitblock(first.serialize().hex()), None)
    assert_equal(peer.submitblock(second.serialize().hex()), None)

    change = node.getaddressinfo(node.getrawchangeaddress("bech32"))["scriptPubKey"]
    deposit = node.createlip005deposit(registration, first.hash, owner, 10 * COIN,
                                       [{"txid": funding_id, "vout": 0}], 1000, change)
    assert_equal(deposit["vaultinput"], None)
    signed = node.signrawtransactionwithwallet(deposit["hex"], [], "ALL")
    assert signed["complete"]
    parent = node.sendrawtransaction(signed["hex"])
    assert_equal(peer.sendrawtransaction(signed["hex"]), parent)
    # Save both confirmations before spending change. Neither block knows the child.
    direct = framework.build_block(8067)
    alternate = framework.build_block(8067, miner=peer)
    for block in (direct, alternate):
        assert_equal([tx.hash for tx in block.vtx[1:-1]], [parent])
        assert block.vtx[-1].hogex

    payment = node.createrawtransaction([{"txid": parent, "vout": 2}],
                                        [{node.getnewaddress(address_type="bech32"): Decimal("89.99999")}])
    signed_child = node.signrawtransactionwithwallet(payment)
    assert signed_child["complete"]
    child = node.sendrawtransaction(signed_child["hex"])

    def check_pending():
        node.syncwithvalidationinterfacequeue()
        for txid, raw in ((parent, signed["hex"]), (child, signed_child["hex"])):
            detail = node.gettransaction(txid)
            assert_equal((detail["confirmations"], detail["hex"]), (0, raw))
            assert not detail.get("lip005_hold"), txid

    def confirm_and_undo(block, previous):
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash)
        node.syncwithvalidationinterfacequeue()
        assert_equal(node.gettransaction(parent)["confirmations"], 1)
        assert not node.gettransaction(child).get("lip005_hold")
        state = node.getlip005registration(registration, block.hash)
        assert_equal(state["outpoint"], {"txid": parent, "vout": 0})
        node.invalidateblock(block.hash)
        # Either empty sibling can win the tie after undoing the longer branch.
        tip = node.getbestblockhash()
        assert tip in (first.hash, previous.hash)
        state = node.getlip005registration(registration, tip)
        assert_equal((state["activation"], state["outpoint"]), (activation, None))
        check_pending()
        # Discard transactions restored by block disconnection. Only automatic
        # wallet submission can put this exact payment and child back.
        framework.restart_node(0, extra_args=node.extra_args + ["-persistmempool=0"])
        node.setmocktime(previous.nTime)
        check_pending()
        # RPC warmup can finish before the wallet starts resubmission.
        framework.wait_until(lambda: set(node.getrawmempool()) == {parent, child}, timeout=10)

    framework.log.info("Confirm and roll back a first deposit on the same branch")
    check_pending()
    confirm_and_undo(direct, first)
    framework.log.info("Switch to a two-block fork containing only the wallet's own deposit")
    # Equal work stores the sibling without connecting it. Its child forces the reorg.
    assert_equal(node.submitblock(second.serialize().hex()), "inconclusive")
    assert_equal(node.getbestblockhash(), first.hash)
    confirm_and_undo(alternate, second)
