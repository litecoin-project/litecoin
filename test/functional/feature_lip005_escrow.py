# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Validate the v3 registration, voting and funded treasury with unmodified windows."""

import hashlib
import json
from decimal import Decimal
from pathlib import Path

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.key import ECKey
from test_framework.lip005_deposits import check_guided_first, check_guided_selection, check_guided_topup, check_history_pages, check_hold
from test_framework.lip005_wallet import check_lip007_wallet
from test_framework.lip007 import solve, test_lip007
from test_framework.messages import COIN, CTxOut, MWEBBlock, from_hex, tx_from_hex
from test_framework.p2p import MAGIC_BYTES
from test_framework.psbt import PSBT
from test_framework.script import CScript, OP_CHECKSIG, OP_DROP, OP_NOP8, OP_RETURN, OP_TRUE
from test_framework.test_framework import LitecoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

START = 1700000000
GENESIS = bytes.fromhex("d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e")
RULES = bytes.fromhex("52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97")


class LIP005EscrowTest(LitecoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.supports_cli = False
        # Avoid a full tree walk on each block. Consensus checks stay enabled.
        self.extra_args = [["-lip005height=1", "-assumevalid=0", "-acceptnonstdtxn=0",
                            "-checkblockindex=0"] for _ in range(2)]

    def add_options(self, parser):
        modes = parser.add_mutually_exclusive_group()
        modes.add_argument("--wallet-reorg", action="store_true",
                           help="Confirm the wallet's own deposit on a competing branch and roll it back")
        modes.add_argument("--history-boundaries", action="store_true",
                           help="Test competing activation, relay policy, reference heights and skipped maturity")
        modes.add_argument("--account-boundaries", action="store_true",
                           help="Test missing ancestry, cancellation, signed block counts and wallet signing")
        modes.add_argument("--peg-boundaries", action="store_true",
                           help="Exercise parent retry, request counts and unsupported profile retirement")
        modes.add_argument("--mweb-funding", action="store_true",
                           help="Fund a deposit from a mature MWEB peg-out")
        modes.add_argument("--offer-selection", action="store_true",
                           help="Exercise full withdrawal capacity and conditional voting through the last block")
        modes.add_argument("--wallet-drain", action="store_true",
                           help="Keep the losing wallet offline until the full payout drains escrow")
        modes.add_argument("--multi-payouts", action="store_true",
                           help="Authorize and settle two registrations in one customized mining template")
        modes.add_argument("--pruned-retirement", action="store_true",
                           help="Recover retired registrations after pruning activation history or closure undo")
        modes.add_argument("--multi-account-payout", action="store_true",
                           help="Settle after a transfer and cancellation with a separate miner and recipient")
        modes.add_argument("--full-payout", action="store_true",
                           help="Top up during voting, test unpaid expiry and pay on the last eligible block")
        modes.add_argument("--retirement", dest="retirement", action="store_const", const="full",
                           help="Retire the funded registration, settle its final withdrawal and reuse its slot")
        modes.add_argument("--final-withdrawal", dest="retirement", choices=("dust", "relay"),
                           help="Retire with only a miner reward left and settle it after maturity")

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        # Submit the exact block independently on both nodes, avoiding any relay races.
        if self.options.pruned_retirement:
            self.extra_args[0].extend(["-prune=1", "-fastprune=1"])
            self.extra_args[1].append("-fastprune=1")  # Switch the archive to manual pruning later.
        self.setup_nodes()

    def build_block(self, height, *, message=None, extra_message=None, destination=None, miner=None,
                    job=None, coinbase_scripts=()):
        if miner is None:
            miner = self.nodes[0]
        for node in self.nodes:
            node.setmocktime(START + height)
        request = {"rules": ["mweb", "segwit", "lip005"]}
        if job is not None:
            request["lip005"] = job
        template = miner.getblocktemplate(request)
        assert_equal(template["height"], height)
        coinbase = create_coinbase(height=height, extra_output_script=message)
        if extra_message is not None:
            coinbase.vout.append(CTxOut(0, extra_message))
        coinbase.vout.extend(CTxOut(0, script) for script in coinbase_scripts)
        if destination:
            coinbase.vout[0].scriptPubKey = destination
        coinbase.vout[0].nValue = template["coinbasevalue"]
        coinbase.rehash()
        block = create_block(tmpl=template, coinbase=coinbase, ntime=START + height,
                             txlist=[tx["data"] for tx in template["transactions"]])
        if "mweb" in template:
            block.mweb_block = from_hex(MWEBBlock(), template["mweb"])
        add_witness_commitment(block)
        block.solve()
        return block

    def mine(self, height, **options):
        block = self.build_block(height, **options)
        raw = block.serialize().hex()
        for node in self.nodes:
            assert_equal(node.submitblock(raw), None)
            assert_equal(node.getbestblockhash(), block.hash)
        return block

    def check_losing_wallet(self):
        other = self.nodes[1]
        other.syncwithvalidationinterfacequeue()
        assert not set(self.losing_branch).intersection(other.getrawmempool())
        for name in self.losing_wallets:
            wallet = other.get_wallet_rpc(name)
            for txid in self.losing_branch:
                assert wallet.gettransaction(txid)["lip005_hold"]
            available = {(coin["txid"], coin["vout"]) for coin in wallet.listunspent(0) if "vout" in coin}
            assert_equal(self.losing_input in available, name == self.default_wallet_name)
            assert not any(txid in self.losing_branch for txid, _ in available)

    def import_watch_address(self, name, address, *, timestamp=0):
        node = self.nodes[1]
        wallet = node.get_wallet_rpc(name)
        desc = node.getdescriptorinfo(f"addr({address})")["descriptor"]
        result, = wallet.importdescriptors([{"desc": desc, "timestamp": timestamp}])
        assert result["success"], result
        node.syncwithvalidationinterfacequeue()

    def check_held_imports(self, reg, funding, change_address):
        self.log.info("Refresh a held deposit after discovering either funding or change")
        node = self.nodes[1]
        txid = self.losing_branch[0]
        fee = Decimal("-0.0001")
        change = funding["amount"] - 10 + fee

        def check_complete(wallet):
            detail = wallet.gettransaction(txid, True)
            assert detail["lip005_hold"]
            assert_equal((detail["amount"], detail["fee"]), (-10, fee))
            payment, = detail["details"]
            assert_equal(payment["amount"], -10)
            row, = wallet.listwallettransactions(txid)
            assert_equal((row["amount"], row["fee"]), (-10, fee))
            assert row["lip005_hold"]
            assert not set(self.losing_branch).intersection(node.getrawmempool())
            deposit, = wallet.listlip005deposits(reg)["deposits"]
            assert_equal((deposit["txid"], deposit["lip005_hold"]), (txid, True))
            assert_equal((deposit["amount"], deposit["fee"], deposit["net"]), (10 * COIN, 10000, -10 * COIN - 10000))
            return detail, row, deposit

        for name, missing, before in (
            ("watch_funding", change_address, -10 - change),
            ("watch_change", funding["address"], change),
            ("watch_rescan", funding["address"], change),
        ):
            wallet = node.get_wallet_rpc(name)
            # Cache both the aggregate amount and history before the import.
            detail = wallet.gettransaction(txid, True)
            assert detail["lip005_hold"]
            assert_equal(detail["amount"], before)
            rows = wallet.listwallettransactions(txid)
            assert_equal(sum(row["amount"] for row in rows), before)
            deposits = wallet.listlip005deposits(reg)["deposits"]
            if name == "watch_funding":
                item, = deposits
                assert_equal(item["net"], -int(funding["amount"] * COIN))
            else:
                # Watching only the returned change never establishes a debit.
                assert_equal(deposits, [])
            if name == "watch_rescan":
                # The old coinbase is outside the timestamp-now import window.
                # Cache the credit again before an explicit scan finds its parent.
                self.import_watch_address(name, missing, timestamp="now")
                assert_raises_rpc_error(-5, "non-wallet transaction", wallet.gettransaction, funding["txid"])
                assert_equal(wallet.gettransaction(txid, True), detail)
                assert_equal(wallet.listwallettransactions(txid), rows)
                assert not set(self.losing_branch).intersection(node.getrawmempool())
                assert_equal(wallet.rescanblockchain(0), {"start_height": 0, "stop_height": node.getblockcount()})
                assert_equal(wallet.gettransaction(funding["txid"], True)["amount"], funding["amount"])
            else:
                self.import_watch_address(name, missing)
            history = check_complete(wallet)
            node.unloadwallet(name)
            node.loadwallet(name)
            assert_equal(check_complete(node.get_wallet_rpc(name)), history)
            node.unloadwallet(name)

    def check_shared_history(self, reg, program, change_txid, change_amount):
        self.log.info("Report the known net movement for both contributors to a top-up with change")
        miner, other = self.nodes
        split = other.createrawtransaction(
            [{"txid": change_txid, "vout": 2}],
            [{miner.getnewaddress(address_type="bech32"): 1},
             {other.getnewaddress(address_type="bech32"): change_amount - Decimal("1.00001")}])
        funding = miner.sendrawtransaction(other.signrawtransactionwithwallet(split)["hex"])
        block = self.mine(miner.getblockcount() + 1)
        inputs = [{"txid": funding, "vout": n} for n in range(2)]
        change = other.getaddressinfo(other.getnewaddress("shared-change", "bech32"))["scriptPubKey"]
        increase = int(change_amount * COIN) - 2000 - 2 * COIN
        unsigned = miner.createlip005deposit(reg, block.hash, program, increase, inputs, 1000, change)
        partial = miner.walletprocesspsbt(miner.converttopsbt(unsigned["hex"]), True, "ALL")
        assert not partial["complete"]
        signed = other.walletprocesspsbt(partial["psbt"], True, "ALL")
        assert signed["complete"]
        final = miner.finalizepsbt(signed["psbt"])
        assert final["complete"]
        txid = miner.sendrawtransaction(final["hex"])
        self.mine(miner.getblockcount() + 1)
        contribution = change_amount - Decimal("1.00001")
        for node, net in ((miner, -1), (other, 2 - contribution)):
            detail = node.gettransaction(txid)
            assert detail["lip005_incomplete"]
            assert_equal(detail["net"], net)
            deposit, = node.listlip005deposits(reg, 1)["deposits"]
            assert_equal((deposit["txid"], deposit["net"]), (txid, int(net * COIN)))
            assert deposit["lip005_incomplete"]
            assert_equal((deposit["amount"], deposit["fee"]), (None, None))
            assert "fee" not in detail and "amount" not in detail
            for history in (detail["details"], node.listwallettransactions(txid), node.listtransactions(),
                            node.listsinceblock(block.hash)["transactions"]):
                rows = [row for row in history if row.get("txid", txid) == txid]
                assert_equal(len(rows), 1)
                assert rows[0]["lip005_incomplete"]
                assert_equal(rows[0]["net"], net)
                assert not {"fee", "amount", "vout"}.intersection(rows[0])

        # Explicit change and label filters retain the actual receive output.
        expanded = other.listsinceblock(blockhash=block.hash, include_change=True)["transactions"]
        rows = {row["category"]: row for row in expanded if row["txid"] == txid}
        assert_equal(rows["send"]["net"], -contribution)
        assert "fee" not in rows["send"] and "amount" not in rows["send"]
        labelled, = other.listtransactions("shared-change")
        for row in (rows["receive"], labelled):
            assert row["lip005_incomplete"]
            assert_equal((row["txid"], row["vout"], row["amount"]), (txid, 2, 2))

        return txid

    def check_exact_topups(self, reg, program, previous):
        self.log.info("Replace a no-change top-up with an independently funded competing branch")
        miner, other = self.nodes
        # Split the 2 LTC returned by the shared top-up. Each wallet can fund
        # its entire increase and fee without a third output in the deposit.
        amounts = (COIN // 2, COIN)
        fees = (1000, 2000)
        funding_values = [Decimal(amount + fee) / COIN for amount, fee in zip(amounts, fees)]
        outputs = [{node.getnewaddress(address_type="bech32"): value}
                   for node, value in zip(self.nodes, funding_values)]
        outputs.append({other.getrawchangeaddress("bech32"): 2 - sum(funding_values) - Decimal("0.00001")})
        split = other.createrawtransaction([{"txid": previous, "vout": 2}], outputs)
        funding = miner.sendrawtransaction(other.signrawtransactionwithwallet(split)["hex"])
        parent = self.mine(miner.getblockcount() + 1)
        before = miner.getlip005registration(reg, parent.hash)
        balances = [node.getbalance() for node in self.nodes]
        candidates = []
        for index, node in enumerate(self.nodes):
            unsigned = node.createlip005deposit(reg, parent.hash, program, amounts[index],
                                                [{"txid": funding, "vout": index}], fees[index], None)
            assert_equal(unsigned["vaultinput"], {"txid": previous, "vout": 0})
            signed = node.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
            assert signed["complete"]
            assert_equal(len(tx_from_hex(signed["hex"]).vout), 2)
            candidates.append(signed["hex"])

        txids = [node.sendrawtransaction(raw) for node, raw in zip(self.nodes, candidates)]
        height = miner.getblockcount() + 1
        branches = []
        for index, node in enumerate(self.nodes):
            # Both top-ups spend the same treasury. Each node keeps its first choice.
            assert not node.testmempoolaccept([candidates[1 - index]])[0]["allowed"]
            assert_equal(node.getrawmempool(), [txids[index]])
            block = self.build_block(height, miner=node)
            assert_equal(block.vtx[1].hash, txids[index])
            branches.append(block)

        def check_winner(winner):
            for index, node in enumerate(self.nodes):
                node.syncwithvalidationinterfacequeue()
                state = node.getlip005registration(reg, branches[winner].hash)
                assert_equal(state["vaultbalance"], before["vaultbalance"] + amounts[winner])
                assert_equal(state["outpoint"], {"txid": txids[winner], "vout": 0})
                txid = txids[index]
                detail = node.gettransaction(txid)
                row, = node.listlip005deposits(reg, 1)["deposits"]
                assert_equal((row["txid"], row["amount"], row["fee"]), (txid, amounts[index], fees[index]))
                assert_equal(row["confirmations"], detail["confirmations"])
                assert_equal(row["lip005_hold"], detail.get("lip005_hold", False))
                assert_equal(row["status"] == "confirmed", index == winner)
                if index != winner:
                    assert detail["confirmations"] <= 0
                    assert_equal(node.getbalance(), balances[index])
                    continue
                amount = -Decimal(amounts[index]) / COIN
                fee = -Decimal(fees[index]) / COIN
                assert_equal(detail["confirmations"], 1)
                assert not detail.get("lip005_hold")
                assert_equal((detail["amount"], detail["fee"]), (amount, fee))
                assert_equal(node.getbalance(), balances[index] + amount + fee)
                for rows in (detail["details"], [r for r in node.listtransactions() if r["txid"] == txid]):
                    row, = rows
                    assert_equal((row["category"], row["vout"], row["amount"], row["fee"]), ("send", 0, amount, fee))
                row, = node.listwallettransactions(txid)
                assert_equal((row["vout"], row["amount"], row["fee"], row["net"]), (0, amount, fee, amount + fee))

        for winner, block in enumerate(branches):
            for index, node in enumerate(self.nodes):
                if winner == 1:
                    node.invalidateblock(branches[0].hash)
                    assert_equal(node.getlip005registration(reg, parent.hash), before)
                    assert node.gettransaction(txids[index])["confirmations"] <= 0
                assert_equal(node.submitblock(block.serialize().hex()), None)
            check_winner(winner)
            for index in range(2):
                self.restart_node(index)
            check_winner(winner)
            if winner == 1:
                # A watcher persisted the old branch before going offline.
                removed, added = miner.getlip005events(reg, branches[0].hash)["blocks"]
                assert_equal(removed, {"action": "disconnect", "blockhash": branches[0].hash,
                                       "parent": parent.hash, "height": height})
                assert_equal([added], miner.getlip005events(reg, parent.hash)["blocks"])
                assert_equal(added["events"], [{"type": "deposit", "recipient": program,
                                                "amount": amounts[1], "txid": txids[1]}])

    def check_history(self, txid, amounts):
        rows = self.nodes[0].listwallettransactions(txid)
        assert_equal(sorted((r["vout"], r["amount"]) for r in rows), amounts)
        assert_equal([r["fee"] for r in rows if "fee" in r], [Decimal("-0.00001")])
        for row in rows:
            assert_equal(row["net"], row["amount"] + row.get("fee", 0))
            if row["vout"] == 0:
                assert_equal(row["type"], "SendToOther")
                assert_equal(row["fee"], Decimal("-0.00001"))

    def signed_topup(self, reg, parent, program, funding, change):
        miner = self.nodes[0]
        topup = miner.createlip005deposit(reg, parent, program, 10 * COIN, [funding], 1000, change)
        assert_equal(topup["vaultinput"], miner.getlip005registration(reg, parent)["outpoint"])
        assert_equal(topup["vaultbalanceafter"], 110 * COIN)
        raw = miner.signrawtransactionwithwallet(topup["hex"], [], "ALL")
        assert raw["complete"], raw
        psbt = miner.converttopsbt(topup["hex"])
        assert_equal(miner.analyzepsbt(psbt)["next"], "updater")
        processed = miner.walletprocesspsbt(psbt, True, "ALL")
        assert processed["complete"], processed
        analysis = miner.analyzepsbt(processed["psbt"])
        assert_equal(analysis["next"], "extractor")
        assert_equal(analysis["fee"], Decimal("0.00001"))
        assert_equal([row["is_final"] for row in analysis["inputs"]], [True, True])
        final = miner.finalizepsbt(processed["psbt"])
        assert_equal(final["hex"], raw["hex"])
        signed = tx_from_hex(raw["hex"])
        assert_equal(signed.vin[0].scriptSig, b"")
        assert_equal(signed.wit.vtxinwit[0].scriptWitness.stack, [])
        assert miner.testmempoolaccept([raw["hex"]])[0]["allowed"]
        return raw["hex"], processed["psbt"]

    def mine_voting_topup(self, reg, program, parent, support):
        """Disconnect a top-up on the observer, then rebuild it with fresh wallet change."""
        miner, other = self.nodes
        before = miner.getlip005registration(reg, parent)
        assert_equal(before["vaultbalance"], 100 * COIN)
        height = miner.getblockcount() + 1

        def build():
            change = miner.getaddressinfo(miner.getrawchangeaddress("bech32"))["scriptPubKey"]
            signed, _ = self.signed_topup(reg, parent, program, self.topup_funding, change)
            assert_equal(tx_from_hex(signed).vout[2].nValue, 2 * COIN)
            return signed

        self.log.info("Disconnect and rebuild the 10 LTC top-up during voting at height %d", height)
        original = other.sendrawtransaction(build())
        branch = self.build_block(height, miner=other, message=support)
        assert_equal(branch.vtx[1].hash, original)
        assert_equal(other.submitblock(branch.serialize().hex()), None)
        assert_equal(other.getlip005registration(reg, branch.hash)["outpoint"], {"txid": original, "vout": 0})
        other.invalidateblock(branch.hash)
        assert_equal(other.getlip005registration(reg, parent), before)

        txid = miner.sendrawtransaction(build())
        assert txid != original
        block = self.mine(height, message=support)
        assert_equal(block.vtx[1].hash, txid)
        for node in self.nodes:
            state = node.getlip005registration(reg, block.hash)
            assert_equal(state["vaultbalance"], 110 * COIN)
            assert_equal(state["outpoint"], {"txid": txid, "vout": 0})
            assert_equal(node.gettxout(before["outpoint"]["txid"], 0), None)
        miner.syncwithvalidationinterfacequeue()
        self.check_history(txid, [(0, -10)])
        payment = miner.gettransaction(txid)
        assert_equal((payment["amount"], payment["fee"]), (-10, Decimal("-0.00001")))
        return block

    def check_mweb_funding(self, reg, program):
        """Distinguish the first consensus spend from wallet coin selection."""
        receiver, sender = self.nodes
        self.log.info("Fund a deposit from a 0.5 LTC MWEB peg-out at height 8,066")
        # Spend the MWEB funds from height 432, even if transparent coins are available.
        ordinary = [{"txid": coin["txid"], "vout": coin["vout"]} for coin in sender.listunspent()
                    if "vout" in coin and "mweb_out" not in coin]
        if ordinary:
            sender.lockunspent(False, ordinary)
        destination = receiver.getnewaddress(address_type="bech32")
        sender.sendtoaddress(destination, Decimal("0.5"))
        height = 8066
        hogex = self.mine(height, miner=sender).vtx[-1]
        assert hogex.hogex
        assert_equal(len(hogex.vout), 2)
        assert_equal(hogex.vout[1].nValue, COIN // 2)
        assert_equal(hogex.vout[1].scriptPubKey.hex(), receiver.getaddressinfo(destination)["scriptPubKey"])
        coin = {"txid": hogex.hash, "vout": 1}
        amount = COIN // 2 - 1000

        def build():
            return receiver.createlip005deposit(reg, receiver.getbestblockhash(), program, amount, [coin], 1000)

        def available():
            return any(row.get("txid") == hogex.hash and row.get("vout") == 1 and row["spendable"]
                       for row in receiver.listunspent())

        for h in range(height + 1, height + 5):
            self.mine(h)
        assert_raises_rpc_error(-25, "immature", build)
        fifth = self.mine(height + 5)
        assert not available()
        signed = receiver.signrawtransactionwithwallet(build()["hex"], [], "ALL")
        assert signed["complete"]
        raw = signed["hex"]
        # Check the very same signed spend against both candidate heights.
        receiver.invalidateblock(fifth.hash)
        assert_equal(receiver.testmempoolaccept([raw])[0]["reject-reason"], "bad-txns-premature-spend-of-pegout")
        receiver.reconsiderblock(fifth.hash)
        assert receiver.testmempoolaccept([raw])[0]["allowed"]

        # On the empty branch the wallet first selects it for p+7. Use the
        # other miner for a fresh template when replacing the block at p+6.
        empty = self.mine(height + 6)
        assert available()
        for node in self.nodes:
            node.invalidateblock(empty.hash)
        assert not available()
        txid = sender.sendrawtransaction(raw)
        paid = self.mine(height + 6, miner=sender)
        assert_equal(paid.vtx[1].hash, txid)
        for node in self.nodes:
            state = node.getlip005registration(reg, paid.hash)
            assert_equal(state["vaultbalance"], amount)
            assert_equal(state["outpoint"], {"txid": txid, "vout": 0})

        self.log.info("Reclassify the same confirmed payment when the deployment changes")
        receiver.syncwithvalidationinterfacequeue()
        original, = receiver.listlip005deposits(reg)["deposits"]
        assert_equal((original["txid"], original["status"], original["amount"]), (txid, "confirmed", amount))

        def rebuild(activation):
            args = [arg for arg in self.extra_args[0] if not arg.startswith("-lip005height=")]
            self.restart_node(0, extra_args=[*args, "-reindex-chainstate", f"-lip005height={activation}"])
            self.wait_until(lambda: receiver.getbestblockhash() == paid.hash, timeout=90)
            if self.default_wallet_name not in receiver.listwallets():
                receiver.loadwallet(self.default_wallet_name)
            receiver.syncwithvalidationinterfacequeue()
            assert_equal(receiver.gettransaction(txid)["blockhash"], paid.hash)

        # The locator and transaction stay the same. Neither loading the wallet
        # nor a subsequent full rescan should label a pre-activation payment.
        rebuild(9000)
        assert_equal(receiver.getlip005info()["slots"], [None] * 256)
        assert_equal(receiver.listlip005deposits(reg)["deposits"], [])
        receiver.rescanblockchain(0)
        assert_equal(receiver.gettransaction(txid)["confirmations"], 1)
        assert_equal(receiver.listlip005deposits(reg)["deposits"], [])

        rebuild(1)
        assert_equal(receiver.getlip005registration(reg, paid.hash)["vaultbalance"], amount)
        assert_equal(receiver.listlip005deposits(reg)["deposits"], [original])

    def vote_to_retire(self, registration):
        node = self.nodes[0]
        start = node.getblockcount() + 1
        proposal = CScript([OP_RETURN, b"LIP5\x01\x02" + bytes.fromhex(registration)])
        first = self.mine(start, message=proposal)
        vote = node.getlip005registration(registration, first.hash)["vote"]
        assert_equal(vote["action"], "retire")
        ack = bytes.fromhex(vote["ackscript"])
        for offset in range(1, 8065):
            self.mine(start + offset, message=ack if offset <= 4033 else None)

    def check_pruned_retirement(self, registration):
        self.log.info("Retire a compatible registration before either node opens its sidechain")
        pruned, archive = self.nodes
        activation = pruned.getblockcount()
        self.vote_to_retire(registration)
        end = self.mine(pruned.getblockcount() + 1)
        assert_equal(pruned.getlip005info()["slots"][7], None)
        scope = {"networkgenesis": bytes.fromhex(pruned.getblockhash(0))[::-1].hex(),
                 "registration": registration}

        # Flush the durable Litecoin tip first. Keep the closure undo but
        # physically remove some of the blocks needed to replay from activation.
        self.restart_node(0)
        last = pruned.pruneblockchain(11500)
        assert activation < last <= 11500
        assert_equal(pruned.getblockchaininfo()["pruneheight"], last + 1)
        assert not archive.getblockchaininfo()["pruned"]

        def check(node, state):
            info = node.getlip007info(scope)
            assert_equal(info["state"], state)
            assert_equal(info["tips"]["litecoin"], node.getbestblockhash())
            assert_equal(info["heights"]["litecoin"], node.getblockcount())
            assert "reason" not in info
            if node is pruned:
                assert info["syncing"] and not info["eligible"]
                assert_equal(info["tips"]["sidechain"], None)
                assert_equal(info["litecoinlag"], None)
            else:
                assert not info["syncing"] and info["eligible"]
                assert_equal(info["heights"]["sidechain"], 0)

        for index, node in enumerate(self.nodes):
            args = [*node.extra_args, f"-lip007registration={registration}"]
            self.restart_node(index, extra_args=args)
            check(node, "retired")
            node.invalidateblock(end.hash)
            check(node, "retiring")
            node.reconsiderblock(end.hash)
            check(node, "retired")
            self.restart_node(index, extra_args=args)
            check(node, "retired")

        # An absent ID with no proof of activation must remain unknown.
        unknown = {**scope, "registration": "ab" * 32}
        self.restart_node(0, extra_args=[*self.extra_args[0], "-lip007registration=" + unknown["registration"]])
        assert_equal(pruned.getlip007info(unknown)["state"], None)

        self.log.info("Prune past closure while the registration is disabled, with and without a complete journal")
        closure = archive.getblockcount()
        archive.setmocktime(START + closure)
        tips = archive.getlip007info(scope)["tips"]
        job = archive.getlip007job(scope, tips, 0, "42" * 32)
        assert_equal(job["body"], "00000000")
        nonce = solve(bytes.fromhex(job["header"]), 8, job["target"])[-8:]
        child = archive.submitlip007work(scope, job["jobid"], nonce.hex())
        assert_equal(child["status"], "accepted")
        # The exact pruning boundary depends on the block file layout.
        raw_blocks = {closure: end.serialize()}
        for height in range(closure + 1, closure + 1001):
            raw_blocks[height] = self.mine(height).serialize()
        saved = archive.getlip007info(scope)
        assert_equal(saved["state"], "retired")
        assert_equal(saved["tips"]["sidechain"], child["child"])
        assert_equal(saved["heights"]["sidechain"], 1)

        # The active service pins activation history. Stop both services and
        # prune far enough to also remove the 288-block peg undo reserve.
        def prune_and_restart(index, args):
            self.restart_node(index, extra_args=args)
            last = self.nodes[index].pruneblockchain(closure + 600)
            assert last >= closure + 288
            self.restart_node(index, extra_args=[*args, f"-lip007registration={registration}"])
            return last

        prune_and_restart(0, self.extra_args[0])
        archive_args = [*self.extra_args[1], "-prune=1"]
        last = prune_and_restart(1, archive_args)
        assert_equal(archive.getlip007info(scope), saved)
        missing = pruned.getlip007info(scope)
        assert_equal(missing["state"], None)
        assert missing["syncing"] and not missing["eligible"]
        assert_equal(missing["tips"]["sidechain"], None)

        self.log.info("Reimport the first block whose peg undo is missing when walking back from the tip")
        # Restoring the block alone leaves its peg undo pruned. The journal
        # must still supply the retired chain's activation on every restart.
        height = last - 288
        block_hash = archive.getblockhash(height)
        raw = raw_blocks[height]
        assert_raises_rpc_error(-1, "pruned", archive.getblock, block_hash, 0)
        bootstrap = Path(self.options.tmpdir) / "reimport.dat"
        bootstrap.write_bytes(MAGIC_BYTES[self.chain] + len(raw).to_bytes(4, "little") + raw)
        self.restart_node(1, extra_args=[*archive_args, f"-loadblock={bootstrap}"])
        assert_equal(archive.getblock(block_hash, 0), raw.hex())
        assert_equal(archive.getbestblockhash(), saved["tips"]["litecoin"])
        for _ in range(2):
            self.restart_node(1, extra_args=[*archive_args, f"-lip007registration={registration}"])
            assert_equal(archive.getblock(block_hash, 0), raw.hex())
            assert_equal(archive.getbestblockhash(), saved["tips"]["litecoin"])
            assert_equal(archive.getlip007info(scope), saved)

        # Extend and rewind the recovered journal on the retained suffix.
        successor = self.mine(closure + 1001)
        assert_equal(archive.getlip007info(scope)["tips"], {**saved["tips"], "litecoin": successor.hash})
        archive.invalidateblock(successor.hash)
        assert_equal(archive.getlip007info(scope), saved)
        archive.reconsiderblock(successor.hash)
        assert_equal(archive.getlip007info(scope)["state"], "retired")

    def check_unsupported_retirement(self, registration):
        self.log.info("Follow an unsupported profile through retirement, disconnect and replay")
        node = self.nodes[0]
        scope = {"networkgenesis": bytes.fromhex(node.getblockhash(0))[::-1].hex(),
                 "registration": registration}
        args = [*node.extra_args, f"-lip007registration={registration}"]
        self.restart_node(0, extra_args=args)

        def check(state):
            info = node.getlip007info(scope)
            assert_equal(info["state"], state)
            assert_equal(info["reason"], "unsupported-profile")
            assert not info["syncing"] and not info["eligible"]
            assert_equal(info["tips"], {"litecoin": node.getbestblockhash(), "sidechain": None})
            assert_equal(info["litecoinlag"], None)
            assert_equal(node.getlip005info()["slots"][255], None if state == "retired" else registration)

        check("active")
        proposal = node.getlip005registration(registration, node.getbestblockhash())["proposal"]
        self.vote_to_retire(registration)
        check("retiring")
        end = self.mine(node.getblockcount() + 1)
        check("retired")
        self.restart_node(0, extra_args=args)
        check("retired")
        node.invalidateblock(end.hash)
        check("retiring")
        node.reconsiderblock(end.hash)
        check("retired")

        self.log.info("Keep historical phases separate after reusing the retired registration's slot")
        opening = self.mine(node.getblockcount() + 1, message=bytes.fromhex(proposal))
        successor = node.getlip005info()["slots"][255]
        assert successor and successor != registration
        after = node.getblockhash(node.getblockcount() - 3)
        for reg, phases in ((registration, ["retiring", "absent", "absent"]),
                            (successor, ["absent", "absent", "proposed"])):
            page = node.getlip005events(reg, after)
            assert_equal(page["cursor"], opening.hash)
            assert_equal([entry["phase"] for entry in page["blocks"]], phases)
            assert_equal([entry["events"] for entry in page["blocks"]], [[], [], []])

    def run_test(self):
        miner, other = self.nodes
        for node in self.nodes:
            node.setmocktime(START)
        short_run = not (self.options.full_payout or self.options.multi_account_payout
                         or self.options.wallet_drain or self.options.retirement
                         or self.options.offer_selection or self.options.account_boundaries
                         or self.options.mweb_funding or self.options.peg_boundaries
                         or self.options.multi_payouts or self.options.pruned_retirement
                         or self.options.wallet_reorg or self.options.history_boundaries)
        funding_address = miner.getnewaddress(address_type="bech32")
        funding_info = miner.getaddressinfo(funding_address)
        script = bytes.fromhex(funding_info["scriptPubKey"])
        owner_key = ECKey()
        owner_key.generate(compressed=True)
        program = hashlib.sha256(CScript([owner_key.get_pubkey().get_bytes(), OP_CHECKSIG])).hexdigest()
        separate = bytes.fromhex(other.getaddressinfo(other.getnewaddress(address_type="bech32"))["scriptPubKey"])
        proposal = CScript([OP_RETURN, b"LIP5\x01\x01\x07\x07Regtest" + GENESIS + RULES + b"\x01\x00\x01"])
        # Activate a distinct genesis in parallel, with the same rules digest.
        incompatible = CScript([OP_RETURN, b"LIP5\x01\x01\xff\x05Other" + b"\x11" * 32 + RULES + b"\x01\x00\x01"])
        proposals = []
        if self.options.history_boundaries:
            # A distinct genesis cannot displace the first valid proposal for slot 7.
            for slot in (7, 8):
                proposals.append(CScript([OP_RETURN, b"LIP5\x01\x01" + bytes([slot, 5]) + b"Rival"
                                          + bytes([slot]) * 32 + RULES + b"\x01\x00\x01"]))
        first = self.mine(1, message=proposal, extra_message=incompatible, destination=script,
                          coinbase_scripts=proposals)
        slots = miner.getlip005info()["slots"]
        reg, unsupported = slots[7], slots[255]
        assert reg is not None and unsupported is not None
        extra_ack = bytes.fromhex(miner.getlip005registration(unsupported, first.hash)["vote"]["ackscript"])
        vote = miner.getlip005registration(reg, first.hash)["vote"]
        ack = bytes.fromhex(vote["ackscript"])
        minority = []
        if self.options.history_boundaries:
            for node in self.nodes:
                assert_equal(node.getlip005registration(reg, first.hash)["proposal"], proposal.hex())
                rival = node.getlip005registration(slots[8], first.hash)
                assert_equal(rival["proposal"], proposals[1].hex())
            minority = [bytes.fromhex(rival["vote"]["ackscript"])]
        funding = [{"txid": first.vtx[0].hash, "vout": 0}]
        self.log.info("Mine the full registration window on two independent nodes")
        for height in range(2, 8066):
            if height == 104:
                outputs = [{funding_address: Decimal("100.00001")},
                           {miner.getnewaddress(address_type="bech32"): Decimal("49.99998")}]
                prepared = miner.signrawtransactionwithwallet(miner.createrawtransaction(funding, outputs))
                assert prepared["complete"]
                funding_id = miner.sendrawtransaction(prepared["hex"])
            if height == 432:
                # Leave height 4 as the only possible peg-in input. The other
                # wallet receives its independent deposit funding at 433.
                pegin = other.sendtoaddress(other.getnewaddress(address_type="mweb"), 1)
                miner.sendrawtransaction(other.gettransaction(pegin)["hex"])
            # At the combined mining height only transaction fees fund the miner payout.
            fund_pool = short_run and height == 5
            block = self.mine(height, message=ack if height <= 4034 else None,
                              extra_message=extra_ack if height <= 4034 else None,
                              coinbase_scripts=minority if height <= 4033 else [],
                              destination=script if height <= 3 or fund_pool else separate if height in (4, 433) else None)
            if height <= 3:
                funding.append({"txid": block.vtx[0].hash, "vout": 0})
            if fund_pool:
                self.pool_funding = {"txid": block.vtx[0].hash, "vout": 0}
            if height == 104:
                assert_equal(block.vtx[1].hash, funding_id)
            if height == 431:
                assert not block.vtx[-1].hogex
            if height == 432:
                assert block.vtx[-1].hogex
                assert_equal(len(block.vtx[-1].vin), 1)
                assert_equal(block.vtx[-1].vin[0].prevout.hash, int(pegin, 16))
                hogex = block.vtx[-1].sha256
            if height == 433:
                assert block.vtx[-1].hogex
                assert_equal(block.vtx[-1].vin[0].prevout.hash, hogex)
                assert_equal(block.vtx[-1].vin[0].prevout.n, 0)
            if height in (433, 4034, 8064):
                for node in self.nodes:
                    status = node.getlip005registration(reg, block.hash)
                    assert_equal(status["state"], "proposed")
                    assert_equal(status["vote"]["approvals"], min(4033, height - 1))
                    if minority:
                        rival = node.getlip005registration(slots[8], block.hash)
                        assert_equal(rival["state"], "proposed")
                        assert_equal(rival["vote"]["approvals"], min(4032, height - 1))
                self.log.info("Verified voting at height %d", height)

        for node in self.nodes:
            active = node.getlip005registration(reg, block.hash)
            assert_equal(active["state"], "active")
            assert_equal(active["activation"], block.hash)
            assert_equal(active["vaultbalance"], 0)

        if self.options.wallet_reorg:
            from test_framework.lip005_wallet_cases import check_own_deposit_reorg
            check_own_deposit_reorg(self, reg, program, funding_id)
            return
        if self.options.history_boundaries:
            from test_framework.lip005_counts import check_history_boundaries
            for node in self.nodes:
                assert_equal(node.getlip005info()["slots"][8], None)
            check_history_boundaries(self, reg, program, owner_key, funding_id)
            return
        if self.options.multi_payouts:
            from test_framework.lip005_payouts import check_multi_payouts
            check_multi_payouts(self, reg, unsupported, program, funding_id)
            return
        if self.options.pruned_retirement:
            self.check_pruned_retirement(reg)
            return
        if self.options.peg_boundaries:
            from test_framework.lip005_counts import check_request_counts
            from test_framework.lip007_reconnect import check_parent_retry
            check_parent_retry(self, reg)
            check_request_counts(self, reg, program, funding_id)
            self.check_unsupported_retirement(unsupported)
            return
        if self.options.mweb_funding:
            self.check_mweb_funding(reg, program)
            return
        scope = check_lip007_wallet(self, reg)
        if short_run:
            self.log.info("Decline an active registration with a different genesis before opening its history")
            self.restart_node(0, extra_args=[*miner.extra_args, f"-lip007registration={unsupported}"])
            info = miner.getlip007info({**scope, "registration": unsupported})
            assert_equal(info["state"], "active")
            assert_equal(info["tips"], {"litecoin": block.hash, "sidechain": None})
            assert_equal(info["reason"], "unsupported-profile")
            assert not info["syncing"] and not info["eligible"]
            assert_equal(info["litecoinlag"], None)
            miner.invalidateblock(block.hash)
            prior = miner.getlip007info({**scope, "registration": unsupported})
            assert_equal(prior["state"], "proposed")
            assert "reason" not in prior
            miner.reconsiderblock(block.hash)
            assert_equal(miner.getlip007info({**scope, "registration": unsupported}), info)
            assert not (Path(miner.datadir) / "sidechains" / scope["networkgenesis"] / unsupported).exists()

            self.log.info("Start at activation and recover that checkpoint before the first deposit")
            args = miner.extra_args + [f"-lip007registration={reg}", "-mempoolfullrbf=1"]
            for _ in range(2):
                self.restart_node(0, extra_args=args)
                miner.setmocktime(START + 8065)
                assert miner.getlip007info(scope)["eligible"]

        self.log.info("Build two first deposits with disjoint funding and enforce a single winner")
        witness = CScript([owner_key.get_pubkey().get_bytes(), OP_CHECKSIG]).hex()
        miner.verifylip007destination(scope, block.hash, witness, program, "deposit")
        other.verifylip007destination(scope, block.hash, witness, program, "deposit")

        def deposit(vout, amount):
            unsigned = miner.createlip005deposit(reg, block.hash, program, amount,
                                                 [{"txid": funding_id, "vout": vout}], 1000)
            signed = miner.signrawtransactionwithwallet(unsigned["hex"], [], "ALL")
            assert signed["complete"]
            assert_equal(unsigned["vaultinput"], None)
            psbt = miner.converttopsbt(unsigned["hex"])
            processed = miner.walletprocesspsbt(psbt, True, "ALL")
            assert processed["complete"], processed
            final = miner.finalizepsbt(processed["psbt"])
            assert final["complete"], final
            assert_equal(final["hex"], signed["hex"])
            verdict = miner.testmempoolaccept([final["hex"]])[0]
            assert verdict["allowed"], verdict
            return final["hex"]

        winner = deposit(0, 100 * COIN)
        if short_run:
            check_guided_first(self, scope, witness, program, unsupported, funding_info["pubkey"], winner)
        coin = next(c for c in other.listunspent() if c.get("scriptPubKey") == separate.hex())
        self.losing_input = (coin["txid"], coin["vout"])
        self.losing_wallets = [self.default_wallet_name]
        funder = other.get_wallet_rpc(self.default_wallet_name)
        receiver = funder
        if short_run:
            # A second wallet owns only output 2, and spends it back to the
            # funding wallet. Both wallets must hold the deposit and child.
            other.createwallet("recipient", descriptors=self.options.descriptors, load_on_startup=True)
            self.losing_wallets.append("recipient")
            receiver = other.get_wallet_rpc("recipient")
        change_address = receiver.getrawchangeaddress("bech32")
        change = receiver.getaddressinfo(change_address)["scriptPubKey"]
        if short_run:
            for name, address in (
                ("watch_funding", coin["address"]),
                ("watch_change", change_address),
                ("watch_rescan", change_address),
            ):
                other.createwallet(name, disable_private_keys=True, blank=True, descriptors=True, load_on_startup=False)
                self.import_watch_address(name, address)
        candidate = other.createlip005deposit(reg, block.hash, program, 10 * COIN,
                                              [{"txid": coin["txid"], "vout": coin["vout"]}], 10000, change)
        loser = funder.signrawtransactionwithwallet(candidate["hex"], [], "ALL")
        assert loser["complete"]
        assert miner.testmempoolaccept([loser["hex"]])[0]["allowed"]
        if short_run:
            self.log.info("Reject both package orders for disjoint deposits to the same registration")
            for package in ([winner, loser["hex"]], [loser["hex"], winner]):
                verdict = miner.testmempoolaccept(package)
                assert_equal(verdict[1]["reject-reason"], "lip005-conflict")
                assert_equal(miner.getrawmempool(), [])

            # The replacement spends the winner's funding as an ordinary
            # payment. It pays a higher fee and is valid on its own.
            assert miner.getmempoolinfo()["fullrbf"]
            payment = miner.createrawtransaction([{"txid": funding_id, "vout": 0}],
                                                 [{miner.getnewaddress(address_type="bech32"): Decimal("99.999")}])
            replacement = miner.signrawtransactionwithwallet(payment)["hex"]
            assert miner.testmempoolaccept([replacement])[0]["allowed"]
        txid = miner.sendrawtransaction(winner)
        assert_equal(miner.testmempoolaccept([loser["hex"]])[0]["reject-reason"], "lip005-conflict")
        if short_run:
            self.log.info("Keep the deposit against a higher-fee replacement under full RBF")
            assert_raises_rpc_error(-26, "lip005-replacement-disallowed", miner.sendrawtransaction, replacement)
            assert_equal(miner.getrawmempool(), [txid])
        losing_id = other.sendrawtransaction(loser["hex"])
        child = other.createrawtransaction([{"txid": losing_id, "vout": 2}],
                                           [{funder.getnewaddress(address_type="bech32"): coin["amount"] - Decimal("10.0002")}])
        signed_child = receiver.signrawtransactionwithwallet(child)["hex"]
        child_id = other.sendrawtransaction(signed_child)
        self.losing_branch = (losing_id, child_id)
        if short_run:
            assert_raises_rpc_error(-26, "lip005-conflict", miner.submitpackage, [loser["hex"], signed_child])
            assert_equal(miner.getrawmempool(), [txid])
            assert_raises_rpc_error(-5, "non-wallet", funder.approvelip005transaction, "00" * 32)
            other.syncwithvalidationinterfacequeue()
            assert_raises_rpc_error(-4, "no active LIP005 hold", funder.approvelip005transaction, losing_id)
            # A peer can already have a valid block containing the losing
            # branch. Save it without changing the wallet's submission policy.
            alternate = self.build_block(8066, miner=other)
            assert_equal([tx.hash for tx in alternate.vtx[1:3]], list(self.losing_branch))
        other.syncwithvalidationinterfacequeue()
        for name in self.losing_wallets:
            for pending in self.losing_branch:
                assert not other.get_wallet_rpc(name).gettransaction(pending).get("lip005_hold")
        if self.options.wallet_drain:
            self.offline_wallet = other.getwalletinfo()["walletname"]
            other.unloadwallet(self.offline_wallet, False)
        assert_equal(tx_from_hex(winner).vout[0].scriptPubKey, CScript([OP_NOP8, bytes.fromhex(reg), OP_DROP, OP_TRUE]))
        paid = self.mine(8066)
        for node in self.nodes:
            assert_equal(node.getrawmempool(), [])
            state = node.getlip005registration(reg, paid.hash)
            assert_equal(state["vaultbalance"], 100 * COIN)
            assert_equal(state["outpoint"], {"txid": txid, "vout": 0})
            assert_equal(node.gettxout(txid, 0)["value"], 100)
        if short_run:
            assert_equal(miner.getlip007info(scope)["tips"]["litecoin"], paid.hash)
            assert miner.getlip007info(scope)["eligible"]
            self.restart_node(0)
            miner.setmocktime(START + 8066)
        if not self.options.wallet_drain:
            self.check_losing_wallet()
        if short_run:
            self.check_held_imports(reg, coin, change_address)
        self.log.info("Restart and roll back through activation, then replay the same branch")
        self.restart_node(1)
        other.setmocktime(START + 8066)
        assert_equal(other.getlip005registration(reg, paid.hash), state)
        if self.options.wallet_drain:
            assert_equal(other.listwallets(), [])
        else:
            self.check_losing_wallet()
            if short_run:
                self.log.info("Decline a stale held deposit without releasing it or its child")
                funder = other.get_wallet_rpc(self.default_wallet_name)
                assert_raises_rpc_error(-25, "remains on hold", funder.approvelip005transaction, losing_id)
                self.check_losing_wallet()
            other.invalidateblock(paid.hash)
            self.check_losing_wallet()
            if self.options.account_boundaries:
                from test_framework.lip005_wallet_cases import check_rebuilt_deposit
                check_rebuilt_deposit(self, reg, program, paid, block)
            if short_run:
                self.log.info("Restart with an empty mempool while the losing deposit is eligible again")
                self.restart_node(1, extra_args=other.extra_args + ["-persistmempool=0"])
                other.setmocktime(START + 8065)
                self.check_losing_wallet()

                self.log.info("Confirm the original and child, then roll back without authorizing a retry")
                other.setmocktime(START + 8066)
                assert_equal(other.submitblock(alternate.serialize().hex()), None)
                assert_equal(other.getbestblockhash(), alternate.hash)
                self.restart_node(1, extra_args=other.extra_args + ["-persistmempool=0"])
                other.setmocktime(START + 8066)
                for name in self.losing_wallets:
                    wallet = other.get_wallet_rpc(name)
                    for original in self.losing_branch:
                        detail = wallet.gettransaction(original)
                        assert_equal(detail["confirmations"], 1)
                        assert not detail.get("lip005_hold")
                funder = other.get_wallet_rpc(self.default_wallet_name)
                check_hold(funder, other.get_wallet_rpc("recipient"), reg, losing_id, held=False, status="confirmed")
                assert any(c.get("txid") == child_id for c in funder.listunspent(1))
                assert_raises_rpc_error(-4, "no active LIP005 hold", funder.approvelip005transaction, losing_id)
                other.invalidateblock(alternate.hash)
                other.syncwithvalidationinterfacequeue()
                for name in self.losing_wallets:
                    for original in self.losing_branch:
                        assert other.get_wallet_rpc(name).gettransaction(original)["lip005_hold"]
                # The node may restore disconnected transactions to its mempool.
                # Discard that pool to isolate automatic wallet submission.
                self.restart_node(1, extra_args=other.extra_args + ["-persistmempool=0"])
                other.setmocktime(START + 8065)
                self.check_losing_wallet()

                self.log.info("Approve the eligible deposit in one wallet and keep independent holds intact")
                funder = other.get_wallet_rpc(self.default_wallet_name)
                receiver = other.get_wallet_rpc("recipient")
                check_hold(funder, receiver, reg, losing_id, held=True, status="inactive")
                assert_raises_rpc_error(-25, "remains on hold", receiver.approvelip005transaction, child_id)
                assert_equal(funder.approvelip005transaction(losing_id), losing_id)
                other.syncwithvalidationinterfacequeue()
                assert_equal(other.getrawmempool(), [losing_id])
                check_hold(funder, receiver, reg, losing_id, held=False, status="mempool")
                assert not funder.gettransaction(losing_id).get("lip005_hold")
                assert_raises_rpc_error(-4, "no active LIP005 hold", funder.approvelip005transaction, losing_id)
                assert funder.gettransaction(child_id)["lip005_hold"]
                assert receiver.gettransaction(losing_id)["lip005_hold"]
                assert receiver.gettransaction(child_id)["lip005_hold"]
        other.invalidateblock(block.hash)
        assert_equal(other.getblockcount(), 8064)
        assert_equal(other.getrawmempool(), [])
        assert_equal(other.getlip005registration(reg, other.getbestblockhash())["state"], "proposed")
        other.reconsiderblock(paid.hash)
        assert_equal(other.getlip005registration(reg, paid.hash), state)
        if not self.options.wallet_drain:
            self.check_losing_wallet()
        if short_run:
            other.unloadwallet("recipient", False)

        self.check_history(txid, [(0, -100)])
        first_send = miner.gettransaction(txid)
        assert_equal(first_send["amount"], -100)
        assert_equal(first_send["fee"], Decimal("-0.00001"))

        if self.options.full_payout:
            self.log.info("Reserve 12.00001 LTC for a top-up during withdrawal voting")
            split = miner.createrawtransaction(
                [{"txid": funding_id, "vout": 1}],
                [{miner.getnewaddress(address_type="bech32"): Decimal("12.00001")},
                 {miner.getrawchangeaddress("bech32"): Decimal("37.99996")}])
            funding = miner.sendrawtransaction(miner.signrawtransactionwithwallet(split)["hex"])
            assert_equal(self.mine(8067).vtx[1].hash, funding)
            self.topup_funding = {"txid": funding, "vout": 0}
            test_lip007(self, reg, program, owner_key)
            return

        self.log.info("Compare raw and PSBT top-ups with an unsigned treasury input")
        if short_run:
            change = other.getaddressinfo(other.getnewaddress(address_type="bech32"))["scriptPubKey"]
        else:
            change = miner.getaddressinfo(miner.getrawchangeaddress("bech32"))["scriptPubKey"]
        miner.verifylip007destination(scope, paid.hash, witness, program, "deposit")
        funding = {"txid": funding_id, "vout": 1}
        signed, psbt = self.signed_topup(reg, paid.hash, program, funding, change)
        if short_run:
            check_guided_topup(miner, scope, witness, program, block.hash)
            self.log.info("Request replacement funding signatures after revising the top-up fee")
            revised = miner.createlip005deposit(reg, paid.hash, program, 10 * COIN, [funding], 1100, change)
            unsigned = miner.converttopsbt(revised["hex"])
            outdated = PSBT.from_base64(unsigned)
            outdated.i = PSBT.from_base64(psbt).i
            guidance = miner.analyzepsbt(outdated.to_base64())
            assert_equal(guidance["next"], "creator")
            assert "SIGHASH_ALL" in guidance["error"]
            assert not miner.finalizepsbt(outdated.to_base64())["complete"]
            renewed = miner.walletprocesspsbt(unsigned, True, "ALL")
            assert renewed["complete"]
            assert_equal(miner.analyzepsbt(renewed["psbt"])["next"], "extractor")
            assert miner.finalizepsbt(renewed["psbt"])["complete"]

        second_id = miner.sendrawtransaction(signed)
        increased = self.mine(8067)
        stale = miner.analyzepsbt(psbt)
        assert_equal(stale["next"], "creator")
        assert "stale LIP005 deposit" in stale["error"]
        assert not miner.finalizepsbt(psbt)["complete"]
        for node in self.nodes:
            assert_equal(node.getlip005registration(reg, increased.hash)["vaultbalance"], 110 * COIN)
        payment = miner.gettransaction(second_id)
        expected = [-10]
        if short_run:
            external = Decimal("39.99997")
            expected.append(-external)
            assert_equal(other.gettransaction(second_id)["amount"], external)
            check_history_pages(self, reg, program, unsupported, txid, second_id, external)

            self.log.info("Catch up from activation without crediting the old treasury a second time")
            replay = miner.getlip005events(reg, block.hash)
            assert_equal(replay["cursor"], increased.hash)
            assert not replay["more"]
            for entry, payment_id, amount in zip(replay["blocks"], [txid, second_id], [100, 10]):
                assert_equal(entry["events"], [{"type": "deposit", "txid": payment_id,
                                                "recipient": program, "amount": amount * COIN}])
            first = other.getlip005events(reg, block.hash, 1)
            assert first["more"]
            assert_equal(first["cursor"], paid.hash)
            second = other.getlip005events(reg, first["cursor"], 1)
            assert_equal(first["blocks"] + second["blocks"], replay["blocks"])
            assert_equal(miner.getlip005events(reg, increased.hash)["blocks"], [])
        self.check_history(second_id, list(zip([0, 2], expected)))
        assert_equal(payment["amount"], sum(expected))
        assert_equal(payment["fee"], Decimal("-0.00001"))
        for rows in (payment["details"], [r for r in miner.listtransactions() if r["txid"] == second_id]):
            sent = [r for r in rows if r["category"] == "send"]
            assert_equal(sorted(r["amount"] for r in sent), sorted(expected))
            assert_equal([r["fee"] for r in sent if "fee" in r], [Decimal("-0.00001")])

        test_lip007(self, reg, program, owner_key)
        if self.options.account_boundaries:
            from test_framework.lip005_wallet_cases import check_p2wsh_topup
            check_p2wsh_topup(self, reg, program, second_id)
            if self.options.nocleanup:
                # Pin both live tips before shutdown. A benchmark run with an
                # early mock clock must not silently validate a shorter prefix.
                side = miner.getlip007info(scope)
                stats = miner.gettxoutsetinfo()
                assert_equal(stats["bestblock"], side["tips"]["litecoin"])
                vault = miner.getlip005registration(reg, stats["bestblock"])
                capture = dict(sidechain=side, chainwork=miner.getblockchaininfo()["chainwork"],
                               utxo=stats["hash_serialized_2"], vault=vault["outpoint"], balance=vault["vaultbalance"])
                (Path(miner.datadir) / "lip007-replay.json").write_text(json.dumps(capture) + "\n", encoding="utf-8")
        if short_run:
            shared = self.check_shared_history(reg, program, second_id, external)
            self.check_exact_topups(reg, program, shared)
            check_guided_selection(self, scope, witness, program)
        if self.options.wallet_drain:
            self.log.info("Recover the losing wallet after a complete treasury drain")
            assert_equal(other.listwallets(), [])
            assert_equal(other.getlip005registration(reg, other.getbestblockhash())["vaultbalance"], 0)
            other.loadwallet(self.offline_wallet, True)
            self.check_losing_wallet()
            self.restart_node(1)
            self.check_losing_wallet()


if __name__ == "__main__":
    LIP005EscrowTest().main()
