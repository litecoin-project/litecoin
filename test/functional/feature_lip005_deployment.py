# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Regtest LIP005 startup, full-history policy and next-block template rules."""

import json
import struct
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from test_framework.blocktools import (
    NORMAL_GBT_REQUEST_PARAMS,
    add_witness_commitment,
    create_block,
)
from test_framework.descriptors import descsum_create
from test_framework.messages import CTxOut, hash256
from test_framework.script import CScript, OP_DROP, OP_NOP8, OP_RETURN, OP_TRUE
from test_framework.script_util import script_to_p2sh_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, get_rpc_proxy


class LIP005DeploymentTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.supports_cli = False
        self.extra_args = [[], ["-lip005height=1"], ["-lip005height=3", "-assumevalid=01"]]

    def setup_network(self):
        # Keep the three deployment settings in independent chains.
        self.setup_nodes()

    def check_template(self, node, *, active):
        info = node.getlip005info()
        assert_equal(info["network"], "regtest")
        assert_equal(info["height"], node.getblockcount())
        assert_equal(info["bestblock"], node.getbestblockhash())
        assert_equal(info["nextactive"], active)
        assert_equal(info["activationheight"], [None, 1, 3][node.index])
        assert_equal(info["parameters"], {
            "lifecyclewindow": 8064,
            "lifecyclethreshold": 4033,
            "admissionwindow": 8064,
            "votingwindow": 105200,
            "approvalscore": 52600,
            "payoutwindow": 8064,
            "maxpending": 8,
            "maxrequests": 64,
            "maxmessagebytes": 8192,
            "maxcoinbasebytes": 65536,
            "depositconfirmations": 24,
            "rewardmaturity": 100,
        })
        assert_equal(info["slots"], [None] * 256)

        basic = NORMAL_GBT_REQUEST_PARAMS
        if active:
            assert_raises_rpc_error(-8, "lip005", node.getblocktemplate, basic)
            for missing in ("segwit", "mweb"):
                incomplete = {"rules": [rule for rule in basic["rules"] if rule != missing] + ["lip005"]}
                assert_raises_rpc_error(-8, missing, node.getblocktemplate, incomplete)
        else:
            assert "!lip005" not in node.getblocktemplate(basic)["rules"]
        request = {"mode": "template", "rules": basic["rules"] + ["lip005"]}
        if not active:
            assert_raises_rpc_error(-8, "lip005", node.getblocktemplate,
                                    {**request, "lip005": {"tip": info["bestblock"], "scripts": [], "payouts": []}})
        template = node.getblocktemplate(request)
        assert_equal(template["rules"].count("!lip005"), int(active))
        assert_equal(template["mutable"], ["time", "transactions", "prevblock"])
        assert_equal(template["height"], info["height"] + 1)
        assert_equal(template["previousblockhash"], info["bestblock"])

        # Proposal validation does not require the client's template rule list.
        block = create_block(tmpl=template)
        add_witness_commitment(block)
        assert_equal(node.getblocktemplate({"mode": "proposal", "data": block.serialize().hex()}), None)
        assert_equal(node.getlip005info(), info)
        return template["longpollid"]

    def mine_message(self, node, script):
        before = node.getlip005info()
        ordinary = {"rules": NORMAL_GBT_REQUEST_PARAMS["rules"] + ["lip005"]}
        job = {"tip": before["bestblock"], "scripts": [script.hex()], "payouts": []}
        empty = {**job, "scripts": []}
        ready = Barrier(2, timeout=30)

        def pool_template(choices):
            # Two pools sharing a parent must get their own choices on independent RPC connections.
            pool = get_rpc_proxy(node.url, node.index, timeout=30, coveragedir=node.coverage_dir)
            ready.wait()
            return pool.getblocktemplate({**ordinary, "lip005": choices})

        with ThreadPoolExecutor(max_workers=2) as pools:
            template, customized = pools.map(pool_template, ({**job, "extraweight": 316}, empty))
        assert_equal(customized["lip005"], empty)
        assert_equal(customized["mutable"], ["time"])
        assert_equal(customized["previousblockhash"], job["tip"])
        assert_equal(template["lip005"], job)
        assert_equal(template["mutable"], ["time"])
        assert_equal(template["previousblockhash"], job["tip"])
        assert_equal(template["transactions"], [])
        generic = node.getblocktemplate(ordinary)
        assert "lip005" not in generic
        assert_equal(generic["mutable"], ["time", "transactions", "prevblock"])
        for invalid in (
            {"scripts": [script.hex(), script.hex()]},
            {"scripts": [CScript([OP_RETURN, b"LIP5\x01\x03" + bytes(32)]).hex()]},
            {"scripts": ["6a"]}, {"scripts": ["xx"]}, {"scripts": [script.hex()] * 1800},
            {"payouts": [{"id": "11" * 32, "bundle": "22" * 32}]},
            {"extraweight": -1}, {"extraweight": 4000000}, {"extraweight": 1.5},
        ):
            assert_raises_rpc_error(-8, "", node.getblocktemplate, {**ordinary, "lip005": {**job, **invalid}})
        assert_raises_rpc_error(-25, "tip", node.getblocktemplate,
                                {**ordinary, "lip005": {**job, "tip": "00" * 32}})

        block = create_block(tmpl=template)
        block.vtx[0].vout.append(CTxOut(0, script))
        add_witness_commitment(block)
        assert_equal(block.vtx[0].vout[-1].scriptPubKey.hex(), template["default_witness_commitment"])
        proposal = {"mode": "proposal", "data": block.serialize().hex()}
        assert_equal(node.getblocktemplate(proposal), None)
        assert_equal(node.getblocktemplate({**proposal, "lip005": job}), None)
        assert_equal(node.getblocktemplate({**proposal, "lip005": empty}), "lip005-mismatch")
        assert_equal(node.getblocktemplate({**proposal, "lip005": {**job, "tip": "00" * 32}}), "lip005-mismatch")
        assert_raises_rpc_error(-8, "lip005", node.getblocktemplate,
                                {**proposal, "lip005": {**job, "scripts": ["xx"]}})
        missing = create_block(tmpl=customized)
        add_witness_commitment(missing)
        missing_job = {"mode": "proposal", "data": missing.serialize().hex(), "lip005": job}
        assert_equal(node.getblocktemplate({**missing_job, "lip005": empty}), None)
        assert_equal(node.getblocktemplate(missing_job), "lip005-mismatch")
        assert_equal(node.getlip005info(), before)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash)
        assert_equal(node.getblocktemplate(missing_job), "inconclusive-not-best-prevblk")
        return block.hash

    def check_scan_limit(self, node, registration, slot):
        """Distinguish the LIP005 message budget from the AuxPoW stripped coinbase limit."""
        self.log.info("Edit the final coinbase at 65,536 and 65,537 qualifying LIP005 script bytes")
        before = node.getlip005info()
        job = {"tip": before["bestblock"], "scripts": [registration.hex()], "payouts": []}
        template = node.getblocktemplate({"rules": [*NORMAL_GBT_REQUEST_PARAMS["rules"], "lip005"], "lip005": job})

        def check_edit(scripts, instructions):
            block = create_block(tmpl=template)
            block.vtx[0].vout.extend(CTxOut(0, script) for script in scripts)
            add_witness_commitment(block)
            proposal = {"mode": "proposal", "data": block.serialize().hex()}
            assert_equal(node.getblocktemplate(proposal), None)
            assert_equal(node.getblocktemplate({**proposal, "lip005": instructions}), "lip005-mismatch")
            assert_equal(node.getlip005info(), before)
            return block

        # The script list matches exactly, but there is no such vote on this parent.
        ignored = CScript([OP_RETURN, b"LIP5\x01\x03" + b"\x33" * 32])
        check_edit([ignored], {**job, "scripts": [ignored.hex()]})

        for total in (65_536, 65_537):
            # Canonically pushed type 02 envelopes count before their bodies are
            # decoded. Each has four script bytes and a six-byte message header.
            size, extra = divmod(total - len(registration), 8)
            padding = [CScript([OP_RETURN, b"LIP5\x01\x02" + bytes(size + (i < extra) - 10)]) for i in range(8)]
            scripts = [*padding, registration]
            assert_equal(sum(map(len, scripts)), total)
            block = check_edit(scripts, template["lip005"])
            block.solve()
            assert_equal(node.submitblock(block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), block.hash)
            assert_equal(node.getlip005info()["slots"][slot] is not None, total == 65_536)
            node.invalidateblock(block.hash)
            assert_equal(node.getlip005info(), before)

    def check_registration(self, node):
        genesis = node.getblockhash(0)
        slot = 255
        name = b"Example"
        data = b"LIP5\x01\x01" + bytes([slot, len(name)]) + name
        data += b"\x11" * 32 + b"\x22" * 32 + struct.pack("<HB", 1, 1)
        proposal = CScript([OP_RETURN, data])
        self.check_scan_limit(node, proposal, slot)
        block = self.mine_message(node, proposal)
        origin_bytes = bytes.fromhex(block)[::-1] + struct.pack("<I", 1)
        registration = hash256(b"LIP5/reg" + bytes.fromhex(genesis)[::-1] + bytes([slot]) + origin_bytes)
        vote = hash256(b"LIP5/life\x01" + registration + origin_bytes)
        ack = CScript([OP_RETURN, b"LIP5\x01\x03" + vote])
        reg_id = registration.hex()
        origin = {"blockhash": block, "vout": 1}
        expected = {
            "bestblock": block, "height": 1, "slot": slot, "state": "proposed",
            "proposal": proposal.hex(), "origin": origin, "activation": None,
            "vote": {"action": "activate", "origin": origin, "approvals": 0,
                     "lastvote": 8065, "ackscript": ack.hex()},
            "vaultbalance": 0, "outpoint": None, "pending": [], "authorized": None,
        }
        assert_equal(node.getlip005info()["slots"], [None] * 255 + [reg_id])
        assert_equal(node.getlip005registration(reg_id, block), expected)
        unknown = "33" * 32
        assert_equal(node.getlip005request(reg_id, unknown, block), {
            "height": 1, "bestblock": block, "status": "unknown", "bundles": [], "lastadmission": None,
        })
        assert_raises_rpc_error(-5, "bundle", node.getlip005bundle, reg_id, unknown, block)
        assert_raises_rpc_error(-5, "registration", node.getlip005registration, registration[::-1].hex(), block)
        assert_raises_rpc_error(-8, "id", node.getlip005registration, unknown[:-2], block)
        assert_raises_rpc_error(-8, "tip", node.getlip005registration, reg_id, 1)
        assert_raises_rpc_error(-8, "bundle", node.getlip005bundle, reg_id, "xx" * 32, block)
        assert_raises_rpc_error(-8, "request", node.getlip005request, reg_id, "", block)
        assert_raises_rpc_error(-25, "tip", node.getlip005bundle, unknown, unknown, genesis)
        assert_raises_rpc_error(-25, "tip", node.getlip005request, unknown, unknown, genesis)

        funding = [{"txid": unknown, "vout": 0}]
        deposit = [reg_id, block, unknown, 1000, funding, 0, None]
        assert_raises_rpc_error(-25, "deposits", node.createlip005deposit, *deposit)
        assert_raises_rpc_error(-5, "bundle", node.createlip005payout, reg_id, unknown, block)
        assert_raises_rpc_error(-25, "tip", node.createlip005payout, unknown, unknown, genesis)
        for index, invalid in (
            (2, "00" * 32), (3, 0), (3, -1), (3, 1.5), (3, 8400000000000001),
            (4, []), (4, funding * 2), (4, funding * 17), (4, [{"txid": unknown, "vout": -1}]),
            (5, -1), (6, "51"),
        ):
            args = deposit.copy()
            args[index] = invalid
            assert_raises_rpc_error(-8, "", node.createlip005deposit, *args)

        tip = self.mine_message(node, ack)
        assert_equal(node.getlip005registration(reg_id, tip)["vote"]["approvals"], 1)
        initial = node.getlip005events(reg_id, genesis)
        assert_equal([entry["approvals"] for entry in initial["blocks"]], [0, 1])
        assert_equal(initial["bestblock"], tip)
        assert_equal(initial["cursor"], tip)
        assert not initial["more"]
        assert_equal(node.getlip005events(reg_id, tip, 1, 5)["blocks"], [])
        assert_raises_rpc_error(-5, "cursor", node.getlip005events, reg_id, unknown)
        for args in ((0,), (101,), (1.5,), (1, -1), (1, 60001), (1, 0.5)):
            assert_raises_rpc_error(-8, "limit or timeout", node.getlip005events, reg_id, tip, *args)
        self.restart_node(1, extra_args=[*node.extra_args, f"-lip007registration={reg_id}"])
        assert_equal(node.getlip005events(reg_id, genesis), initial)
        assert_equal(node.getlip005registration(reg_id, tip)["vote"]["approvals"], 1)
        scope = {"networkgenesis": bytes.fromhex(genesis)[::-1].hex(), "registration": reg_id}
        instance = Path(node.datadir) / "sidechains" / scope["networkgenesis"] / reg_id
        proposed = node.getlip007info(scope)
        assert_equal(proposed["state"], "proposed")
        assert_equal(proposed["litecoinlag"], None)
        assert_equal(proposed["tips"], {"litecoin": tip, "sidechain": None})
        assert proposed["syncing"] and not proposed["eligible"]
        assert_raises_rpc_error(-28, "unavailable", node.submitlip007block, scope, "00")
        assert not instance.exists()
        node.invalidateblock(tip)
        assert_equal(node.getlip005registration(reg_id, block), expected)
        node.invalidateblock(block)
        assert_equal(node.getlip007info(scope)["state"], None)
        assert not instance.exists()
        # An unverified ID must not inspect or lock even a preexisting directory.
        instance.mkdir(parents=True)
        self.restart_node(1, extra_args=[*node.extra_args, f"-lip007registration={reg_id}"])
        assert_equal(node.getlip007info(scope)["state"], None)
        assert not any(instance.iterdir())
        self.check_template(node, active=True)
        assert_raises_rpc_error(-25, "tip", node.getlip005registration, reg_id, block)
        assert_raises_rpc_error(-5, "registration", node.getlip005registration, reg_id, genesis)
        node.reconsiderblock(tip)
        assert_equal(node.getlip005registration(reg_id, tip)["vote"]["approvals"], 1)
        assert_equal(node.getlip007info(scope)["state"], "proposed")
        assert not any(instance.iterdir())

        self.log.info("Resume a waiting watcher, then replace the entire branch under the same slot")
        def wait_for_change():
            rpc = get_rpc_proxy(node.url, node.index, timeout=30, coveragedir=node.coverage_dir)
            return rpc.getlip005events(reg_id, tip, 1, 15000)

        with ThreadPoolExecutor(max_workers=1) as executor:
            waiting = executor.submit(wait_for_change)
            self.wait_until(lambda: any(cmd["method"] == "getlip005events" and cmd["duration"] > 10000
                                        for cmd in node.getrpcinfo()["active_commands"]), timeout=10)
            empty, = self.generatetoaddress(node, 1, node.get_deterministic_priv_key().address, sync_fun=self.no_op)
            update = waiting.result(timeout=10)
            assert_equal(update["cursor"], empty)
            assert_equal(update["blocks"], [{"action": "connect", "parent": tip, "height": 3,
                                             "blockhash": empty, "phase": "proposed", "approvals": 1,
                                             "vaultbalance": 0, "events": []}])
        node.invalidateblock(block)
        replacement = self.mine_message(node, CScript([OP_RETURN, data.replace(name, b"Changed")]))
        successor = node.getlip005info()["slots"][slot]
        assert successor and successor != reg_id
        first_page = node.getlip005events(reg_id, update["cursor"], 2)
        assert_equal(first_page["cursor"], block)
        assert first_page["more"]
        last_page = node.getlip005events(reg_id, first_page["cursor"], 2)
        assert_equal(last_page["cursor"], replacement)
        assert not last_page["more"]
        events = first_page["blocks"] + last_page["blocks"]
        assert_equal([(b["action"], b["blockhash"]) for b in events],
                     [("disconnect", empty), ("disconnect", tip), ("disconnect", block), ("connect", replacement)])
        assert_equal([events[-1]], node.getlip005events(reg_id, genesis)["blocks"])
        assert_equal(events[-1]["phase"], "absent")
        assert_equal(node.getlip005events(successor, genesis)["blocks"][0]["phase"], "proposed")
        assert_equal(node.getlip005events(reg_id, replacement)["blocks"], [])

    def check_treasury_boundary(self, node):
        """A preactivation output matching a treasury is never a wallet coin or a live peg."""
        registration = bytes(range(32))
        exact = CScript([OP_NOP8, registration, OP_DROP, OP_TRUE])
        variants = [exact[:-1], script_to_p2sh_script(exact), script_to_p2wsh_script(exact), bytes.fromhex("b7010051")]
        descriptor = descsum_create(f"raw({exact.hex()})")
        wallet_name = "treasury-watch"
        with_wallet = self.is_wallet_compiled() and self.is_sqlite_compiled()
        if with_wallet:
            node.createwallet(wallet_name, disable_private_keys=True, blank=True, descriptors=True, load_on_startup=True)

        # Pay the first block to the exact bytes while deployment is inactive.
        first, = self.generatetodescriptor(node, 1, descriptor, sync_fun=self.no_op)
        txid = node.getblock(first)["tx"][0]
        address = node.get_deterministic_priv_key().address
        spend = node.createrawtransaction([{"txid": txid, "vout": 0}], [{address: 1}])

        def check_scripts():
            decoded = node.decodescript(exact.hex())
            assert_equal(decoded["desc"], descriptor)
            for script in (decoded, node.gettxout(txid, 0)["scriptPubKey"]):
                assert_equal(script["type"], "drivechain")
                assert_equal(script["registration"], registration.hex())
                assert not {"address", "p2sh", "segwit", "p2sh-segwit"}.intersection(script)
            for script in variants:
                result = node.decodescript(script.hex())
                assert result["type"] != "drivechain" and "registration" not in result
            assert_equal(node.getlip005info()["slots"], [None] * 256)
            if not with_wallet:
                return

            wallet = node.get_wallet_rpc(wallet_name)
            before = wallet.listdescriptors()
            failed, = wallet.importdescriptors([{"desc": descriptor, "timestamp": 0}])
            assert not failed["success"]
            assert_equal(failed["error"]["code"], -4)
            assert_equal(wallet.listdescriptors(), before)
            node.syncwithvalidationinterfacequeue()
            assert_equal(wallet.listunspent(0), [])
            assert_equal(wallet.listtransactions(), [])
            assert_equal(wallet.getbalance(), 0)
            assert not wallet.signrawtransactionwithwallet(spend)["complete"]
            processed = wallet.walletprocesspsbt(node.converttopsbt(spend))
            assert not processed["complete"]
            assert not node.finalizepsbt(processed["psbt"])["complete"]

        self.log.info("Check treasury decoding and wallet exclusions before activation")
        check_scripts()
        if with_wallet:
            wallet = node.get_wallet_rpc(wallet_name)
            assert_equal(wallet.listdescriptors()["descriptors"], [])
            # Non-treasury scripts remain importable in the same batch as a failed item.
            controls = [descsum_create(f"raw({s.hex()})") for s in variants]
            results = wallet.importdescriptors([{"desc": d, "timestamp": 0} for d in [descriptor, *controls]])
            assert_equal([r["success"] for r in results], [False] + [True] * len(controls))
            expected = wallet.listdescriptors()
            assert_equal({d["desc"] for d in expected["descriptors"]}, set(controls))

        # The restored tip must also seed long polling before another block arrives.
        self.restart_node(2)
        if with_wallet:
            assert_equal(node.get_wallet_rpc(wallet_name).listdescriptors(), expected)

        self.log.info("Cross the next-block rule boundary with long polls already waiting")
        basic = NORMAL_GBT_REQUEST_PARAMS
        aware = {"rules": [*basic["rules"], "lip005"]}

        def poll(params):
            pool = get_rpc_proxy(node.url, node.index, timeout=30, coveragedir=node.coverage_dir)
            return pool.getblocktemplate(params)

        def waiting():
            return any(cmd["method"] == "getblocktemplate" and cmd["duration"] > 10_000
                       for cmd in node.getrpcinfo()["active_commands"])

        with ThreadPoolExecutor(max_workers=1) as executor:
            def start_poll(request, poll_id):
                pending = executor.submit(poll, {**request, "longpollid": poll_id})
                self.wait_until(lambda: pending.done() or waiting(), timeout=10)
                assert not pending.done(), "Long poll returned before the tip changed"
                return pending

            before = self.check_template(node, active=False)
            pending = start_poll(basic, before)
            boundary, = self.generatetoaddress(node, 1, address, sync_fun=self.no_op)
            assert_raises_rpc_error(-8, "lip005", pending.result, timeout=15)
            at_boundary = self.check_template(node, active=True)
            pending = start_poll(aware, at_boundary)
            node.invalidateblock(boundary)
            restored = pending.result(timeout=15)
            assert_equal(restored["previousblockhash"], first)
            assert "!lip005" not in restored["rules"]
            self.check_template(node, active=False)
            node.reconsiderblock(boundary)

            self.log.info("Recheck a waiting pool job on rollback and on a new enforcing tip")
            custom = {**aware, "lip005": {"tip": boundary, "scripts": [], "payouts": []}}
            pending = start_poll(custom, node.getblocktemplate(custom)["longpollid"])
            node.invalidateblock(boundary)
            assert_raises_rpc_error(-8, "Inactive lip005 deployment", pending.result, timeout=15)
            node.reconsiderblock(boundary)
            pending = start_poll(custom, node.getblocktemplate(custom)["longpollid"])
            self.generatetoaddress(node, 1, address, sync_fun=self.no_op)
            assert_raises_rpc_error(-25, "Stale lip005 tip", pending.result, timeout=15)

        after = self.check_template(node, active=True)
        self.log.info("Check the original treasury lookalike after activation, rollback and maturity")
        check_scripts()
        node.invalidateblock(boundary)
        assert_equal(node.getblockcount(), 1)
        self.check_template(node, active=False)
        assert "!lip005" not in node.getblocktemplate({**basic, "longpollid": after})["rules"]
        check_scripts()
        node.reconsiderblock(boundary)
        assert_equal(node.getblockcount(), 3)
        self.check_template(node, active=True)
        self.generatetoaddress(node, 100, address, sync_fun=self.no_op)
        check_scripts()
        if with_wallet:
            self.restart_node(2)
            assert_equal(node.get_wallet_rpc(wallet_name).listdescriptors(), expected)

    def run_test(self):
        disabled, immediate, delayed = self.nodes
        self.check_template(disabled, active=False)
        assert_raises_rpc_error(-8, "disabled", disabled.getlip005events, "00" * 32, disabled.getblockhash(0))
        self.check_template(immediate, active=True)
        self.check_template(delayed, active=False)

        self.log.info("Check deployment help distinguishes BIP8 lock-in from BIP9 failure")
        deployment_help = disabled.help("getdeploymentinfo").splitlines()
        for field, phrase in (
            ("height", 'BIP8 and BIP9 only when status_next is "active"'),
            ("timeout_height", "forces lock-in"),
            ("timeout", "failure only if the threshold is missed"),
        ):
            assert any(f'"{field}"' in line and phrase in line for line in deployment_help), (field, phrase)
        lip005_help = disabled.help("getlip005info")
        for phrase in ("Configured regtest height, even before activation", "when nextactive is true. Otherwise null"):
            assert phrase in lip005_help, phrase

        self.log.info("Run the enforcing regtest examples from getblocktemplate help")
        help_text = immediate.help("getblocktemplate")
        for phrase in ("Required in proposal mode", "Required in template mode only", "lip005-mismatch",
                       "Pass the previous longpollid", "returned lip005 object unchanged"):
            assert phrase in help_text, phrase
        examples = help_text.splitlines()
        check = next(json.loads(line) for line in examples if '"id": "check"' in line)
        assert_equal(check["params"], [{"mode": "proposal", "data": "BLOCK_HEX",
                                        "lip005": {"tip": "PARENT_HASH", "scripts": [], "payouts": []}}])
        cli = next(line for line in examples if "-regtest getblocktemplate" in line)
        rpc = next(json.loads(line) for line in examples if line.startswith('{"jsonrpc"'))
        assert_equal(rpc["method"], "getblocktemplate")
        assert_equal(rpc["params"], [json.loads(cli.split("'")[1])])
        assert_equal(immediate.getblocktemplate(*rpc["params"])["rules"].count("!lip005"), 1)

        self.log.info("Check concurrent pool choices and read the registration and acknowledgment across reorg")
        self.check_registration(immediate)

        self.log.info("Require full validation even before the configured height")
        with delayed.assert_debug_log(["Overriding -assumevalid with 0", "Validating signatures for all blocks"]):
            self.restart_node(2)

        self.check_treasury_boundary(delayed)

        self.log.info("Reject invalid heights and non-regtest deployments at startup")
        self.stop_node(0)
        for value in ("", "0", "-1", "1x", "2147483648"):
            disabled.assert_start_raises_init_error(
                [f"-lip005height={value}"], "Error: -lip005height requires a positive block height")
        for chain in ("main", "test", "signet"):
            disabled.assert_start_raises_init_error(
                ["-regtest=0", f"-chain={chain}", "-lip005height=1"],
                "Error: -lip005height is only available on regtest")
        self.log.info("Require explicit numeric endpoints and a scoped sidechain instance")
        registration = "-lip007registration=" + "ab" * 32
        disabled.assert_start_raises_init_error(
            [registration], "Error: -lip007registration requires a configured LIP005 deployment and LIP007 network profile")
        for args in (["-lip005height=1", registration[:-2]],
                     ["-lip005height=1", registration[:-2] + "AB"],
                     ["-lip005height=1", registration, registration]):
            disabled.assert_start_raises_init_error(
                args, "Error: -lip007registration requires one 32-byte lowercase wire-order ID")
        disabled.assert_start_raises_init_error(
            ["-lip007bind=127.0.0.1:11111", "-lip007bind=127.0.0.1:22222"],
            "Error: Only one -lip007bind endpoint is supported")
        disabled.assert_start_raises_init_error(
            [f"-lip007connect=127.0.0.1:{port}" for port in range(11111, 11120)],
            "Error: At most 8 -lip007connect endpoints are supported")
        # Parse private IPv4 and IPv6 without starting any listener or outbound connection.
        for args in (["-lip007bind=127.0.0.1:12345"],
                     ["-lip007bind=10.1.0.1:12345", "-lip007connect=10.1.0.2:12345",
                      "-lip007connect=[fd00::1]:12345"]):
            disabled.assert_start_raises_init_error(
                args, "Error: -lip007bind and -lip007connect require -lip007registration")
        for option in ("-lip007bind", "-lip007connect"):
            for endpoint in ("localhost:1", "0.0.0.0:1", "[::]:1", "fd00::1:12345", "127.0.0.1",
                             "127.0.0.1:0", "127.0.0.1:65536"):
                disabled.assert_start_raises_init_error(
                    [f"{option}={endpoint}"],
                    "Error: LIP007 endpoints must use a unicast IPv4:port or [IPv6]:port with port in 1..65535")
        disabled.assert_start_raises_init_error(
            ["-lip007bind=127.0.0.1:11111", "-lip007connect=127.0.0.1:11111"],
            "Error: LIP007 endpoints must be distinct")
        self.start_node(0)
        self.check_template(disabled, active=False)


if __name__ == "__main__":
    LIP005DeploymentTest().main()
