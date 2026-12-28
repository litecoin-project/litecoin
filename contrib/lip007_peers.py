#!/usr/bin/env python3
"""Exercise private LIP005 deployments with two independent regtest peers."""

import argparse
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
import socket
import struct
import time

from lip005_rehearsal import require
from lip007_replay import write_capture
from lip007_rehearsal import (
    SHARE, add_trial_options, balances, child, deposit, key, mine, peg, publish,
    register, save, service_node, submit_job, synced, template_block, trial_options, trial_report, vote,
)
from test_framework.lip007 import HEADER, check_owned_payout
from test_framework.messages import COIN, hash256
from test_framework.script import CScript, OP_RETURN
from test_framework.util import assert_equal, wait_until_helper

HOST = "127.0.0.1"
MINERS = ("native", "auxpow")
REWARDS = {"native": 600000, "auxpow": 1200000}
MATURITY = 100
LIMIT = (1 << 255) - 1
SPEND_FEE = 2000
RELAY_ATTEMPTS = 80
RELAY_STEP = 5


def transfer_action(recipient, amount):
    return {"type": "transfer", "witnessscript": recipient[0], "program": recipient[1], "amount": amount}


def enqueue(signer, scope, tips, sender, sequence, fee, action):
    tx = signer.signlip007transaction(scope, tips, *sender, sequence, fee, action)
    assert_equal((tx["owner"], tx["sequence"], tx["fee"]), (sender[1], sequence, fee))
    result = signer.submitlip007transaction(scope, tips, tx["hex"])
    assert_equal((result["status"], result["txid"]), ("queued", tx["txid"]))
    return tx


def check_body(job, payments):
    """Check the exact signed transactions independently of pool ordering."""
    body = bytes.fromhex(job["body"])
    count, = struct.unpack_from("<I", body)
    assert_equal(count, len(payments))
    expected = {bytes.fromhex(tx["hex"]): tx["fee"] for tx in payments}
    pos, total = 4, 0
    for _ in range(count):
        size, = struct.unpack_from("<I", body, pos)
        raw = body[pos + 4:pos + 4 + size]
        pos += 4 + size
        fee = struct.unpack_from("<B32s33sQQH", raw)[4]
        assert_equal(fee, expected.pop(raw))
        total += fee
    assert_equal((expected, pos, total), ({}, len(body), job["fees"]))
    return total


def next_target(target, limit, expected, elapsed):
    scaled = max(expected, min(4 * elapsed, 16 * expected))
    return min(limit, max(1, target * scaled // (4 * expected)))


def alternating(build, root, report):
    """Build real sidechain history before the second node even exists."""
    scope = report["scope"]
    with service_node(build, root / "primary", report,
                      extra_args=[f"-lip007registration={scope['registration']}"]) as a:
        names = ("first", "second", "recipient", *MINERS, "control")
        keys = report["keys"] = {name: key(a) for name in names}
        report["control"] = keys["control"][1]
        deposit((a,), report, keys["first"])
        # Deposit mined children 1 and 2. Split the credit at 3. Each block
        # from 4 through 123 includes two fees, followed by 100 maturity blocks.
        epoch, spacing, target, limit = 60, 60, LIMIT, LIMIT
        if "profile" in report:
            profile = report["profile"]
            epoch, spacing = profile["epoch"], profile["spacing"]
            target = int.from_bytes(bytes.fromhex(profile["initial_target"]), "little")
            limit = int.from_bytes(bytes.fromhex(profile["limit"]), "little")
        expected = (epoch - 1) * spacing
        first = epoch_start = report.get("start_time", report["end_time"])
        # In a two-block epoch the deposit children are exactly one
        # configured interval apart, so the first retarget is unchanged.
        interval = spacing if "profile" in report else 30
        history = {name: [] for name in MINERS}
        amounts = {"first": COIN, "second": 0, "recipient": 0}
        report["targets"] = {}
        for height in range(3, 224):
            now = first + interval * (height - 1)
            if "profile" in report:
                report["clock"] = now
            a.setmocktime(now)
            mode = int(height % 2 == 0)
            tips = synced((a,), scope)
            transfers = []
            if height == 3:
                transfers = [("first", 0, "second", COIN // 2, 0)]
            elif height <= 123:
                cycle = ((height - 4) // 2) % 5
                fee = 8000 + 1000 * cycle + 10000 * mode
                part = 2000 + 100 * cycle
                transfers = [("first", height - 3, "recipient", 50000, part),
                             ("second", height - 4, "recipient", 75000, fee - part)]
            payments = []
            for sender, seq, receiver, amount, cost in transfers:
                action = transfer_action(keys[receiver], amount)
                payments.append(enqueue(a, scope, tips, keys[sender], seq, cost, action))
                amounts[sender] -= amount + cost
                amounts[receiver] += amount

            jobs = [a.getlip007job(scope, tips, i, keys[name][1]) for i, name in enumerate(MINERS)]
            for field in ("target", "parent", "reference", "height", "body", "fees"):
                assert_equal(jobs[0][field], jobs[1][field])
            job = jobs[mode]
            total = check_body(job, payments)
            miner = MINERS[mode]
            header = HEADER.unpack(bytes.fromhex(job["header"]))
            assert_equal((job["height"], job["parent"], job["target"]),
                         (height, tips["sidechain"], target.to_bytes(32, "little").hex()))
            assert_equal(header[1:5], (mode, bytes.fromhex(scope["registration"]), height, bytes.fromhex(tips["sidechain"])))
            assert_equal(header[5:9], (a.getblockcount(), bytes.fromhex(tips["litecoin"])[::-1],
                                      now, bytes.fromhex(job["target"])))
            assert_equal(header[9:12], (hash256(b"LIP7/tx" + bytes.fromhex(job["body"])),
                                        bytes.fromhex(keys[miner][1]), total))
            raw = submit_job((a,), report, job)
            if height in (4, 5, 120, 121):
                assert_equal(a.submitlip007block(scope, raw.hex())["status"], "duplicate")
            if total:
                history[miner].append((height, total))
            # Each epoch contains one fewer interval than blocks.
            if height % epoch == 1:
                epoch_start = now
                report["targets"][str(height)] = job["target"]
            if height % epoch == 0:
                target = next_target(target, limit, expected, now - epoch_start)

            for name, value in amounts.items():
                balances((a,), scope, keys[name][1], spendable=value)
            for name, rewards in history.items():
                mature = sum(f for h, f in rewards if h + MATURITY <= height)
                locked = sum(f for h, f in rewards if h + MATURITY > height)
                balances((a,), scope, keys[name][1], spendable=mature, immature=locked)
            assert_equal(sum(amounts.values()) + sum(f for rows in history.values() for _, f in rows), COIN)
            assert_equal(peg(a, scope)["vaultbalance"], COIN)
        for name, rows in history.items():
            assert_equal((len(rows), sum(f for _, f in rows)), (60, REWARDS[name]))
        assert_equal(set(report["targets"]), {str(h) for h in range(epoch + 1, 224, epoch)})
        report.update(alternating=a.getlip007info(scope), amounts={**amounts, **REWARDS})
        assert_equal(report["alternating"]["heights"]["sidechain"], 223)
        assert_equal(report["alternating"]["litecoinlag"], 0)
    save(root, report)
    print("PASS", report["mode"], "120 fee blocks, 240 transfers and both mature balances,",
          len(report["targets"]), "retargets", flush=True)


@contextmanager
def peer(build, root, report, primary, ports=None):
    """Use only explicit loopback connections. Offline restarts omit both links."""
    args = [f"-lip007registration={report['scope']['registration']}"]
    if ports:
        litecoin, sidechain = ports
        args.append("-onlynet=ipv4")
        if primary:
            args += ["-listen=1", f"-port={litecoin}", f"-bind={HOST}:{litecoin}", f"-lip007bind={HOST}:{sidechain}"]
        else:
            args.append(f"-lip007connect={HOST}:{sidechain}")
    path = root / ("primary" if primary else "observer")
    with service_node(build, path, report, fallback=report["end_time"] + 7000, extra_args=args) as rpc:
        assert_equal(rpc.getpeerinfo(), [])
        if ports:
            assert_equal(rpc.setnetworkactive(True), True)
        yield rpc


def free_ports():
    with socket.socket() as ltc, socket.socket() as side:
        ltc.bind((HOST, 0))
        side.bind((HOST, 0))
        return ltc.getsockname()[1], side.getsockname()[1]


def catch_up(source, observer, scope, timeout=120):
    expected = source.getlip007info(scope)
    assert_equal((expected["eligible"], expected["syncing"]), (True, False))
    tip = source.getbestblockhash()

    def caught_up():
        chain = observer.getblockchaininfo()
        return chain["bestblockhash"] == tip and not chain["initialblockdownload"]

    wait_until_helper(caught_up, timeout=timeout)
    wait_until_helper(lambda: observer.getlip007info(scope) == expected, timeout=timeout)
    return expected["tips"]


def connect(a, b, report, ports):
    endpoint = f"{HOST}:{ports[0]}"
    b.addnode(endpoint, "onetry")

    def connected():
        inbound, outbound = a.getpeerinfo(), b.getpeerinfo()
        return (len(inbound) == len(outbound) == 1 and inbound[0]["inbound"] and not outbound[0]["inbound"]
                and inbound[0]["addr"].startswith(HOST + ":") and outbound[0]["addr"] == endpoint
                and min(inbound[0]["version"], outbound[0]["version"]) > 0)

    wait_until_helper(connected, timeout=30)
    catch_up(a, b, report["scope"], timeout=600)


@contextmanager
def pair(build, root, report):
    ports = free_ports()
    with peer(build, root, report, True, ports) as a, peer(build, root, report, False, ports) as b:
        connect(a, b, report, ports)
        yield a, b


def compare(a, b, report, *, connected=True):
    scope = report["scope"]
    tips = synced((a, b), scope)
    info = a.getlip007info(scope)
    for rpc in (a, b):
        assert_equal(len(rpc.getpeerinfo()), int(connected))
        assert_equal(rpc.getbestblockhash(), tips["litecoin"])
    assert_equal(a.getblockchaininfo()["chainwork"], b.getblockchaininfo()["chainwork"])
    assert_equal(a.getlip005info(), b.getlip005info())
    state = peg(a, scope)
    assert_equal(state, peg(b, scope))
    vault = state["outpoint"]
    assert_equal(vault, report["vault"])
    assert_equal(state["vaultbalance"], sum(report["amounts"].values()))
    for rpc in (a, b):
        value = rpc.gettxout(vault["txid"], vault["vout"], False)["value"]
        assert_equal(value * COIN, state["vaultbalance"])
    for mode, name in enumerate(MINERS):
        jobs = [n.getlip007job(scope, tips, mode, report["keys"][name][1]) for n in (a, b)]
        for field in ("height", "parent", "target", "reference", "body", "fees"):
            assert_equal(jobs[0][field], jobs[1][field])
    return info


def bootstrap(build, root, report):
    (root / "observer").mkdir()
    report["vault"] = {"txid": report["deposit"], "vout": 0}
    ports = free_ports()
    with peer(build, root, report, True, ports) as a, peer(build, root, report, False, ports) as b:
        assert_equal(a.getlip007info(report["scope"]), report["alternating"])
        assert_equal((b.getblockcount(), b.listwallets()), (0, []))
        connect(a, b, report, ports)
        assert_equal(compare(a, b, report), report["alternating"])
        for name, amount in report["amounts"].items():
            balances((a, b), report["scope"], report["keys"][name][1], spendable=amount)
        b.createwallet("receiver", False, False, "", False, True, True)
        report["downloaded"] = report["alternating"]["heights"]
    save(root, report)
    print("PASS", report["mode"], "download from genesis", report["downloaded"], flush=True)


def relay_litecoin(sender, receiver, report, txid):
    """Advance both mock clocks for transaction inventory and request delays."""
    for _ in range(RELAY_ATTEMPTS):
        if txid in receiver.getrawmempool():
            return
        report["clock"] = report.get("clock", report["end_time"] + 7000) + RELAY_STEP
        require(report["clock"] <= report.get("clock_limit", 2**32 - 1), "Relay exceeds the regtest mock clock")
        for rpc in (sender, receiver):
            rpc.setmocktime(report["clock"])
        time.sleep(0.2)
    raise AssertionError(f"Transaction did not reach the remote mempool: {txid}")


def confirm(sender, receiver, report, txid):
    relay_litecoin(sender, receiver, report, txid)
    block = mine((receiver,))
    assert_equal(txid in receiver.getblock(block)["tx"], True)
    catch_up(receiver, sender, report["scope"])
    for rpc in (sender, receiver):
        rpc.syncwithvalidationinterfacequeue()
        assert_equal(txid in rpc.getrawmempool(), False)


def top_up(a, b, report):
    from test_framework.lip005_deposits import review

    scope = report["scope"]
    # Early change can be in MWEB. Confirm a transparent coin before the
    # txid relay check so the sender's transaction is not folded into HogEx.
    addr = a.getnewaddress("", "bech32")
    a.sendtoaddress(addr, 3)
    for _ in range(7):
        mine((a,))
    catch_up(a, b, scope)
    a.syncwithvalidationinterfacequeue()
    coin, = a.listunspent(1, 9999999, [addr])
    assert_equal((coin["spendable"], coin["amount"]), (True, 3))
    inputs = [{"txid": coin["txid"], "vout": coin["vout"]}]
    outputs = {b.getnewaddress("", "bech32"): 2, a.getrawchangeaddress("bech32"): Decimal("0.9999")}
    signed = a.signrawtransactionwithwallet(a.createrawtransaction(inputs, outputs))
    assert_equal(signed["complete"], True)
    funding = a.sendrawtransaction(signed["hex"])
    confirm(a, b, report, funding)
    assert_equal(b.getbalance(), 2)
    receiver = report["keys"]["receiver"] = key(b)
    tip = b.getbestblockhash()
    draft = b.walletcreatefundedlip005psbt(scope, tip, *receiver, COIN, 10000)
    txid, _ = review(b, draft, scope, tip, receiver[1], COIN, COIN, 10000)
    signed = b.walletprocesspsbt(draft["psbt"], True, "ALL")
    assert_equal(signed["complete"], True)
    assert_equal(b.sendrawtransaction(b.finalizepsbt(signed["psbt"])["hex"]), txid)
    confirm(b, a, report, txid)
    report["vault"] = {"txid": txid, "vout": 0}
    for _ in range(22):
        mine((a,))
    catch_up(a, b, scope)
    for depth, miner, other in ((23, b, a), (24, a, b)):
        if depth == 24:
            mine((b,))
            catch_up(b, a, scope)
        child((miner,), report, report["control"], clock_peer=other)
        catch_up(miner, other, scope)
        assert_equal(other.gettxout(txid, 0)["confirmations"], depth)
        balances((a, b), scope, receiver[1], pending=COIN if depth == 23 else 0,
                 spendable=COIN if depth == 24 else 0)
    report["amounts"]["receiver"] = COIN
    report.update(funding_txid=funding, top_up=txid)
    compare(a, b, report)
    print("PASS", report["mode"], "bidirectional Litecoin relay and 1 LTC top-up", flush=True)


def relay_transfer(sender, receiver, report, source, destination, amount, *, aux, fee=0):
    """Require peer admission before the recipient mines the transfer."""
    scope, keys = report["scope"], report["keys"]
    tips = synced((sender, receiver), scope)
    account = sender.getlip007account(scope, tips, keys[source][1])
    assert_equal(account["queued"], None)
    tx = enqueue(sender, scope, tips, keys[source], account["nextsequence"], fee,
                 transfer_action(keys[destination], amount))
    queued = {"txid": tx["txid"], "sequence": tx["sequence"]}
    wait_until_helper(lambda: receiver.getlip007account(scope, tips, keys[source][1])["queued"] == queued, timeout=60)
    miner = "bonus_" + MINERS[int(aux)] if fee else "control"
    height = child((receiver,), report, keys[miner][1], aux=aux, fee=fee, signed=tx["hex"], clock_peer=sender)
    catch_up(receiver, sender, scope)
    amounts = report["amounts"]
    amounts[source] -= amount + fee
    amounts[destination] = amounts.get(destination, 0) + amount
    for name in (source, destination):
        balances((sender, receiver), scope, keys[name][1], spendable=amounts[name])
    if fee:
        amounts[miner] = fee
        report["mature_at"][miner] = height + MATURITY
        balances((sender, receiver), scope, keys[miner][1], immature=fee)
    report["relayed"].append(tx["txid"])


def exchange(a, b, report):
    keys = report["keys"]
    report.update(mature_at={}, relayed=[])
    keys["bonus_native"], keys["bonus_auxpow"] = key(b), key(a)
    relay_transfer(a, b, report, "first", "receiver", 2000000, aux=False, fee=12000)
    relay_transfer(b, a, report, "receiver", "first", 1200000, aux=True, fee=8000)
    for mode, name in enumerate(MINERS):
        other = "return_" + name
        keys[other] = key(b)
        relay_transfer(a, b, report, name, other, REWARDS[name], aux=bool(mode))
        relay_transfer(b, a, report, other, name, REWARDS[name], aux=bool(mode))
    assert_equal(len(set(report["relayed"])), 6)
    print("PASS", report["mode"], "six relayed transfers including both full miner balances", flush=True)


def exercise_peers(build, root, report):
    ports = free_ports()
    scope = report["scope"]
    with peer(build, root, report, True, ports) as a:
        with peer(build, root, report, False, ports) as b:
            connect(a, b, report, ports)
            top_up(a, b, report)
            exchange(a, b, report)
            before = compare(a, b, report)
        wait_until_helper(lambda: not a.getpeerinfo(), timeout=60)
        for _ in range(3):
            mine((a,))
        for _ in range(2):
            child((a,), report, report["control"])
        with peer(build, root, report, False, ports) as b:
            assert_equal(b.getbestblockhash(), before["tips"]["litecoin"])
            connect(a, b, report, ports)
            after = compare(a, b, report)
            for chain, count in (("litecoin", 3), ("sidechain", 2)):
                assert_equal(after["heights"][chain], before["heights"][chain] + count)
            report["outage"] = {"before": before["heights"], "after": after["heights"]}
    save(root, report)
    print("PASS", report["mode"], "reconnected and caught up on both chains", flush=True)


def propose(a, b, report):
    """Withdraw each mature reward to its own wallet and pay the receiver separately."""
    scope, keys = report["scope"], report["keys"]
    reg = bytes.fromhex(scope["registration"])
    reference = a.getblockcount()
    exits = []
    for name, rpc, other, wallet, net, share in (
        ("native", a, b, "test", REWARDS["native"] - SHARE, SHARE),
        ("auxpow", a, b, "test", REWARDS["auxpow"] - SHARE, SHARE),
        ("receiver", b, a, "receiver", 10000000, 10000),
    ):
        dest_node = a if name == "native" else b
        dest_wallet = "payout-" + name
        dest_node.createwallet(dest_wallet, False, False, "", False, True, True)
        recipient = dest_node / ("wallet/" + dest_wallet)
        address = recipient.getnewaddress("", "bech32")
        dest = bytes.fromhex(recipient.getaddressinfo(address)["scriptPubKey"])
        tips = synced((a, b), scope)
        owner = keys[name][1]
        seq = rpc.getlip007account(scope, tips, owner)["nextsequence"]
        assert_equal(seq, 1)
        terms = struct.pack("<32sQIB", bytes.fromhex(owner), seq, reference, len(dest))
        terms += dest + struct.pack("<QQ", net, share)
        request = hash256(b"LIP5/request" + reg + terms).hex()
        action = {"type": "request", "destination": dest.hex(), "net": net, "share": share}
        tx = enqueue(rpc / ("wallet/" + wallet), scope, tips, keys[name], seq, 0, action)
        assert_equal(tx["request"], request)
        child((rpc,), report, report["control"], signed=tx["hex"], clock_peer=other)
        catch_up(rpc, other, scope)
        balances((a, b), scope, owner, reserved=net + share, spendable=report["amounts"][name] - net - share)
        exits.append(dict(name=name, request=request, terms=terms.hex(), net=net, share=share,
                          wallet=dest_wallet, address=address, script=dest.hex()))
    exits.sort(key=lambda item: item["request"])
    entries = b"".join(bytes.fromhex(e["request"] + e["terms"]) for e in exits)
    net, fee = sum(e["net"] for e in exits), sum(e["share"] for e in exits)
    assert_equal((net, fee, 2 * COIN - net - fee), (11798000, 12000, 188190000))
    payload = b"LIP5\x01\x05" + reg + bytes([len(exits)]) + entries + struct.pack("<QQ", net, fee)
    first = mine((b,), CScript([OP_RETURN, payload]))
    tips = catch_up(b, a, scope)
    bid = hash256(b"LIP5/bundle" + reg + bytes.fromhex(first)[::-1] + struct.pack("<I", 1)).hex()
    for rpc in (a, b):
        bundle = rpc.getlip005bundle(scope["registration"], bid, first)
        assert_equal((bundle["score"], bundle["payout"], bundle["fee"]), (0, net, fee))
    report.update(exits=exits, bundle=bid, proposal_tips=tips, fee=fee, proposal_hash=first,
                  proposal_height=reference + 1, remainder=2 * COIN - net - fee)
    compare(a, b, report)
    print("PASS", report["mode"], "three payouts proposed, residual vault", report["remainder"], flush=True)


def approvals(build, root, report):
    with pair(build, root, report) as nodes:
        propose(*nodes, report)
        vote(nodes, root, report, relay=True)
        compare(*nodes, report)
    save(root, report)


def check_accounts(nodes, report, *, paid):
    """Reconcile every account against the treasury, including locked rewards."""
    scope, keys = report["scope"], report["keys"]
    tips = synced(nodes, scope)
    height = nodes[0].getlip007info(scope)["heights"]["sidechain"]
    reservations = {}
    for item in report["exits"]:
        locked = 0 if paid else item["net"] + item["share"]
        reservations[item["name"]] = locked
        for rpc in nodes:
            req = rpc.getlip007request(scope, tips, item["request"])
            phase = "paid" if paid else "authorized"
            assert_equal((req["phase"], req["projected"]["phase"], req["reserved"]), (phase, phase, locked))
    for name, amount in report["amounts"].items():
        locked = reservations.get(name, 0)
        immature = amount if height < report["mature_at"].get(name, 0) else 0
        balances(nodes, scope, keys[name][1], reserved=locked, immature=immature,
                 spendable=amount - locked - immature)
    balances(nodes, scope, report["control"])


def destination(a, b, item):
    return (a if item["name"] == "native" else b) / ("wallet/" + item["wallet"])


def check_paid(a, b, report, *, connected=True):
    info = compare(a, b, report, connected=connected)
    assert_equal(info["litecoinlag"], 0)
    check_accounts((a, b), report, paid=True)
    txid = report["payout"]
    for rpc in (a, b):
        assert_equal(rpc.gettxout(report["top_up"], 0, False), None)
        assert_equal(peg(rpc, report["scope"])["authorized"], None)
    for index, item in enumerate(report["exits"]):
        wallet = destination(a, b, item)
        check_owned_payout(wallet, item["address"], txid, item["net"], 2 if "spends" in report else 1)
        spend = report.get("spends", {}).get(item["name"])
        net = item["net"]
        if spend:
            tx = wallet.gettransaction(spend)
            assert_equal((tx["confirmations"], -tx["fee"] * COIN), (1, SPEND_FEE))
            net -= SPEND_FEE
        assert_equal(wallet.getbalance() * COIN, net)
        for rpc in (a, b):
            out = rpc.gettxout(txid, index, False)
            if spend:
                assert_equal(out, None)
                assert_equal(rpc.gettxout(spend, 0, False)["value"] * COIN, net)
            else:
                assert_equal((out["value"] * COIN, out["scriptPubKey"]["hex"]), (net, item["script"]))
    return info


def settle(a, b, report):
    scope, bid = report["scope"], report["bundle"]
    reg = scope["registration"]
    assert_equal(a.getbestblockhash(), report["approved"])
    child((b,), report, report["control"], clock_peer=a)
    tips = catch_up(b, a, scope)
    check_accounts((a, b), report, paid=False)
    payout = a.createlip005payout(reg, bid, tips["litecoin"])
    assert_equal(b.createlip005payout(reg, bid, tips["litecoin"]), payout)
    assert_equal((payout["vaultinput"], payout["fee"], payout["vaultbalanceafter"]),
                 (report["vault"], report["fee"], report["remainder"]))
    tx = a.decoderawtransaction(payout["hex"])
    assert_equal(len(tx["vout"]), len(report["exits"]) + 1)
    block = template_block(a, payout={"id": reg, "bundle": bid})
    assert_equal((block.vtx[1].hash, block.vtx[-1].hogex, block.vtx[0].vout[0].nValue),
                 (tx["txid"], True, report["fee"]))
    block.solve()
    publish((a,), block)
    catch_up(a, b, scope)
    child((a,), report, report["control"], clock_peer=b)
    catch_up(a, b, scope)

    before = dict(report)
    remaining = report["amounts"].copy()
    for item in report["exits"]:
        remaining[item["name"]] -= item["net"] + item["share"]
    assert_equal(sum(remaining.values()), report["remainder"])
    report.update(payout=tx["txid"], vault={"txid": tx["txid"], "vout": len(report["exits"])}, amounts=remaining)
    paid = check_paid(a, b, report)
    for rpc in (a, b):
        rpc.invalidateblock(block.hash)
        assert_equal(rpc.gettxout(tx["txid"], 0, False), None)
        assert_equal(peg(rpc, scope)["authorized"], bid)
    assert_equal(compare(a, b, before)["tips"], tips)
    check_accounts((a, b), before, paid=False)
    for rpc in (a, b):
        rpc.reconsiderblock(block.hash)
    assert_equal(check_paid(a, b, report), paid)
    report["rollback"] = True
    print("PASS", report["mode"], "three independent credits, preserved vault and payout reorg", flush=True)


def spend_rewards(a, b, report):
    """Spend just the miner payouts, leaving the third output and treasury intact."""
    spends = {}
    for index, item in enumerate(report["exits"]):
        if item["name"] not in MINERS:
            continue
        sender, other = (a, b) if item["name"] == "native" else (b, a)
        wallet = destination(a, b, item)
        src = {"txid": report["payout"], "vout": index}
        value = Decimal(item["net"] - SPEND_FEE) / COIN
        raw = sender.createrawtransaction([src], {wallet.getnewaddress("", "bech32"): value})
        signed = wallet.signrawtransactionwithwallet(raw)
        assert_equal(signed["complete"], True)
        result, = sender.testmempoolaccept([signed["hex"]])
        assert_equal(result["allowed"], True)
        txid = sender.sendrawtransaction(signed["hex"])
        relay_litecoin(sender, other, report, txid)
        spends[item["name"]] = txid
    block = template_block(b)
    assert_equal(sorted(tx.hash for tx in block.vtx[1:-1]), sorted(spends.values()))
    assert_equal((block.vtx[0].vout[0].nValue, block.vtx[-1].hogex), (2 * SPEND_FEE, True))
    block.solve()
    publish((b,), block)
    catch_up(b, a, report["scope"])
    report["spends"] = spends
    print("PASS", report["mode"], "both independent Litecoin miner payout spends", flush=True)


def mature(a, b, report):
    scope = report["scope"]
    current = a.getlip007info(scope)["heights"]["sidechain"]
    boundaries = sorted({h - offset for h in report["mature_at"].values() for offset in (0, 1)})
    for i, goal in enumerate(boundaries):
        producer, other = (a, b) if i % 2 == 0 else (b, a)
        for _ in range(goal - current):
            if "profile" not in report:
                report["clock"] = report.get("clock", report["end_time"] + 7000) + 60
                producer.setmocktime(report["clock"])
                other.setmocktime(report["clock"])
            child((producer,), report, report["control"], clock_peer=other)
        catch_up(producer, other, scope)
        assert_equal(check_paid(a, b, report)["heights"]["sidechain"], goal)
        current = goal
    report["final"] = a.getlip007info(scope)


def payments(build, root, report):
    with pair(build, root, report) as nodes:
        settle(*nodes, report)
        spend_rewards(*nodes, report)
        mature(*nodes, report)
    save(root, report)


def offline_verify(build, root, report):
    from concurrent.futures import ThreadPoolExecutor

    def verify(rpc):
        require(rpc.verifychain(4, 0), "Full history verification failed")
        stats = rpc.gettxoutsetinfo()
        return {field: stats[field] for field in ("height", "bestblock", "txouts", "hash_serialized_2")}

    with peer(build, root, report, True) as a, peer(build, root, report, False) as b:
        assert_equal(check_paid(a, b, report, connected=False), report["final"])
        print(report["mode"], "verifying both complete histories offline", flush=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = pool.map(verify, (a, b))
        assert_equal(first, second)
        assert_equal(first["bestblock"], report["final"]["tips"]["litecoin"])
        for role, rpc in (("primary", a), ("observer", b)):
            write_capture(root / role, rpc, report)
    report.update(offline_restart=True, verifychain=True, utxos=first)
    save(root, report)
    print("PASS", report["mode"], "offline restart, histories and UTXO digests", first["height"], flush=True)


def run(build, root, mode, delayed, profile=None, **settings):
    require(profile is None or profile.aux, "Alternating peer test requires AuxPoW")
    # The second fee at height 227 matures at 327. Reserve clock space for
    # the funding transaction, top-up and two independent payout spends.
    report = trial_report(mode, delayed, profile, children=227 + MATURITY,
                          relay_seconds=4 * RELAY_ATTEMPTS * RELAY_STEP, **settings)
    if profile is None:
        # The frozen workload uses a fixed peer offset, then minute steps
        # during maturity, plus the same four transaction relay allowances.
        require(report["end_time"] + 7000 + MATURITY * 60 + 4 * RELAY_ATTEMPTS * RELAY_STEP < 2**32,
                "Peer workload exceeds the regtest mock clock")
    root.mkdir(mode=0o700, parents=True)
    for stage in (register, alternating, bootstrap, exercise_peers, approvals, payments, offline_verify):
        stage(build, root, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", type=Path, required=True, help="Private regtest binary directory")
    parser.add_argument("--mode", choices=["bip9", "bip8"], required=True)
    parser.add_argument("--output", type=Path, required=True, help="Fresh directory for both nodes and result.json")
    parser.add_argument("--delayed", action="store_true", help="Miss the first threshold by one signal")
    add_trial_options(parser)
    options = parser.parse_args()
    if options.output.exists():
        parser.error("--output must be a new directory")
    run(options.bindir.resolve(), options.output.resolve(), options.mode, options.delayed,
        **trial_options(parser, options))
