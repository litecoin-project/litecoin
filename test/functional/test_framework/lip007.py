# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise a live LIP007 instance against two independently validated Litecoin chains."""

import hashlib
import socket
import struct
from copy import deepcopy
from decimal import Decimal
from pathlib import Path

from test_framework.blocktools import (add_witness_commitment, create_block, create_coinbase,
                                       get_legacy_sigopcount_tx, get_witness_script)
from test_framework.lip007_reconnect import exercise_reconnect
from test_framework.messages import CBlockHeader, COIN, CTxOut, MWEBBlock, from_hex, hash256
from test_framework.script import CScript, OP_RETURN, OP_TRUE
from test_framework.util import assert_equal, assert_raises, assert_raises_rpc_error, p2p_port

GENESIS = "d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e"
RULES = "52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97"
HEADER = struct.Struct("<HB32sI32sI32sQ32s32s32sqQ")


def solve(header, size, target):
    """Mine a native header (8-byte nonce) or Litecoin parent (4-byte nonce)."""
    for nonce in range(1000):
        candidate = header[:-size] + nonce.to_bytes(size, "little")
        work = hashlib.scrypt(candidate, salt=candidate, n=1024, r=1, p=1, dklen=32)
        if int.from_bytes(work, "little") <= int.from_bytes(bytes.fromhex(target), "little"):
            return candidate
    raise AssertionError("Failed to solve regtest work")


def check_job(job, mode, height, owner, litecoin_height):
    scope, tips = job["scope"], job["tips"]
    assert_equal(job["algorithm"], 1)
    assert_equal(job["mode"], mode)
    assert_equal(job["height"], height)
    assert_equal(job["parent"], tips["sidechain"])
    assert_equal(job["reference"], {"height": litecoin_height, "hash": tips["litecoin"]})
    assert_equal(job["miner"], owner)
    assert_equal(job["fees"], 0)
    assert_equal(job["body"], "00000000")
    assert_equal(job["target"], "ff" * 31 + "7f")
    header = bytes.fromhex(job["header"])
    timestamp = HEADER.unpack(header)[7]
    assert_equal(header, HEADER.pack(
        1, mode, bytes.fromhex(scope["registration"]), height, bytes.fromhex(tips["sidechain"]),
        litecoin_height, bytes.fromhex(tips["litecoin"])[::-1], timestamp, bytes.fromhex(job["target"]),
        hash256(b"LIP7/tx" + bytes.fromhex(job["body"])), bytes.fromhex(owner), 0, 0,
    ))
    return header


def check_aux_size(body_size, coinbase_size, depth):
    if not 1 <= coinbase_size <= 65_536 or not 0 <= depth <= 32:
        raise ValueError("Combined job exceeds the auxiliary proof limits")
    size = 85 + coinbase_size + 32 * depth
    if HEADER.size + body_size + size > 4_000_000:
        raise ValueError("Combined job exceeds the sidechain block limit")
    return size


def check_pool_template(template, requested):
    """Match pool instructions before accepting the node's payout txids."""
    assert_equal(template["previousblockhash"], requested["tip"])
    txs = template["transactions"]
    assert len(txs) >= len(requested["payouts"])
    payouts = [{**payout, "txid": txs[i]["txid"]} for i, payout in enumerate(requested["payouts"])]
    assert_equal(template["lip005"], {**requested, "payouts": payouts})


def check_pool_block(template, block, commitment, script_sig, body_size):
    """Verify the precise transaction list and output layout of this pool's final job."""
    coinbase = block.vtx[0]
    stripped = coinbase.serialize_without_witness()
    size = check_aux_size(body_size, len(stripped), (len(block.vtx) - 1).bit_length())
    assert_equal(block.hashPrevBlock, int(template["previousblockhash"], 16))
    assert_equal([tx.serialize().hex() for tx in block.vtx[1:]], [tx["data"] for tx in template["transactions"]])
    txids = [hash256(tx.serialize_without_witness())[::-1].hex() for tx in block.vtx[1:]]
    assert_equal(txids, [tx["txid"] for tx in template["transactions"]])
    for i, payout in enumerate(template["lip005"]["payouts"]):
        assert_equal(txids[i], payout["txid"])
        assert_equal(txids.count(payout["txid"]), 1)
    assert_equal(block.mweb_block.serialize().hex() if block.mweb_block else None, template.get("mweb"))
    if "mweb" in template:
        assert block.vtx[-1].hogex

    scripts = template["lip005"]["scripts"]
    assert sum(len(bytes.fromhex(script)) for script in scripts) <= 65_536
    assert_equal(len(set(scripts)), len(scripts))
    assert_equal(coinbase.vin[0].scriptSig, script_sig)
    assert 2 <= len(script_sig) <= 100
    assert_equal(coinbase.wit.vtxinwit[0].scriptWitness.stack, [bytes(32)])
    witness = get_witness_script(block.calc_witness_merkle_root(), 0)
    assert_equal(witness.hex(), template["default_witness_commitment"])
    assert_equal([(out.nValue, out.scriptPubKey.hex()) for out in coinbase.vout], [
        (template["coinbasevalue"], CScript([OP_TRUE]).hex()),
        *((0, script) for script in scripts),
        (0, commitment.hex()), (0, witness.hex()),
    ])
    assert_equal(block.hashMerkleRoot, block.calc_merkle_root())
    assert block.get_weight() <= template["weightlimit"]
    sigops = 4 * get_legacy_sigopcount_tx(coinbase, accurate=False)
    assert sigops + sum(tx["sigops"] for tx in template["transactions"]) <= template["sigoplimit"]
    return size


def aux_proof(node, job, *, payout=None, include_parent=False):
    """Roll an extranonce and submit the exact final LIP005 + LIP007 proposal."""
    child = hash256(b"LIP7/id" + bytes.fromhex(job["header"]))
    assert_equal(job["child"], child.hex())
    commitment = CScript([OP_RETURN, b"LIP7" + bytes.fromhex(job["scope"]["registration"]) + child])
    assert_equal(job["commitment"], commitment.hex())
    # Two distinct registrations make the order of the requested scripts observable.
    scripts = []
    for slot in (8, 9):
        name = f"Pool{slot}".encode()
        payload = (b"LIP5\x01\x01" + bytes([slot, len(name)]) + name +
                   hash256(b"genesis" + name) + bytes.fromhex(RULES) + b"\x01\x00\x01")
        scripts.append(CScript([OP_RETURN, payload]))
    payouts = [] if payout is None else [{"id": job["scope"]["registration"], "bundle": payout["bundle"]}]
    instructions = {"tip": job["reference"]["hash"], "scripts": [s.hex() for s in scripts], "payouts": payouts}
    # Replace the assembler's OP_0 with a fixed-width push. The output count
    # stays below 253, so its CompactSize length is unchanged.
    extranonce = CScript([bytes(8)])
    extraweight = 4 * (len(CTxOut(0, commitment).serialize()) + len(extranonce) - 1)
    template = node.getblocktemplate({
        "rules": ["segwit", "mweb", "lip005"],
        "lip005": {**instructions, "extraweight": extraweight},
    })
    check_pool_template(template, instructions)
    if payout is not None:
        assert_equal(template["transactions"][0]["data"], payout["hex"])
        assert_equal(template["transactions"][0]["txid"], payout["txid"])
        assert_equal(template["transactions"][0]["fee"], payout["fee"])
    for changed in ({"scripts": instructions["scripts"][::-1]}, {"payouts": [{"txid": "00" * 32}]}):
        altered = {**template, "lip005": {**template["lip005"], **changed}}
        assert_raises(AssertionError, check_pool_template, altered, instructions)

    coinbase = create_coinbase(height=template["height"])
    coinbase.vout[0].nValue = template["coinbasevalue"]
    coinbase.vout.extend(CTxOut(0, script) for script in [*scripts, commitment])
    height_prefix = bytes(coinbase.vin[0].scriptSig)
    coinbase.vin[0].scriptSig = height_prefix + bytes(extranonce)
    coinbase.rehash()
    txs = [tx["data"] for tx in template["transactions"]]
    block = create_block(tmpl=template, coinbase=coinbase, txlist=txs)
    if "mweb" in template:
        block.mweb_block = from_hex(MWEBBlock(), template["mweb"])
    add_witness_commitment(block)
    body_size = len(bytes.fromhex(job["body"]))
    check_pool_block(template, block, commitment, coinbase.vin[0].scriptSig, body_size)
    original_root = block.hashMerkleRoot
    final_sig = height_prefix + bytes(CScript([struct.pack("<Q", 1)]))
    coinbase.vin[0].scriptSig = final_sig
    coinbase.rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    assert block.hashMerkleRoot != original_root

    # Reject edits locally, even if the pool recalculates the ordinary Merkle
    # root and Litecoin would otherwise accept the modified proposal.
    def reject(edited, error=AssertionError):
        for tx in edited.vtx:
            tx.rehash()
        edited.hashMerkleRoot = edited.calc_merkle_root()
        assert_raises(error, check_pool_block, template, edited, commitment, final_sig, body_size)

    if payout is not None:
        bad = deepcopy(block)
        bad.vtx.pop(1)
        reject(bad)
        bad = deepcopy(block)
        bad.vtx.insert(1, deepcopy(block.vtx[1]))
        reject(bad)
    bad = deepcopy(block)
    bad.hashPrevBlock ^= 1
    reject(bad)
    bad = deepcopy(block)
    bad.vtx[-1].nLockTime ^= 1
    reject(bad)
    if block.mweb_block:
        bad = deepcopy(block)
        bad.mweb_block = None
        reject(bad)
    bad = deepcopy(block)
    bad.vtx[0].vout[1:3] = bad.vtx[0].vout[1:3][::-1]
    reject(bad)
    bad = deepcopy(block)
    bad.vtx[0].vout[1].nValue = 1
    reject(bad)
    bad = deepcopy(block)
    bad.vtx[0].vout.insert(-1, CTxOut(0, commitment))
    reject(bad)
    bad = deepcopy(block)
    # One extra output with an 8-byte value and a 3-byte script length.
    padding = 65_537 - len(coinbase.serialize_without_witness()) - 11
    bad.vtx[0].vout.insert(1, CTxOut(0, bytes(padding)))
    assert_equal(len(bad.vtx[0].serialize_without_witness()), 65_537)
    reject(bad, ValueError)
    assert_equal(check_aux_size(3_933_128, 65_536, 32), 66_645)
    assert_raises(ValueError, check_aux_size, 3_933_129, 65_536, 32)
    assert_raises(ValueError, check_aux_size, body_size, 1, 33)

    target = int.from_bytes(bytes.fromhex(job["target"]), "little")
    if include_parent:
        target = min(target, int(template["target"], 16))
    parent = solve(CBlockHeader.serialize(block), 4, target.to_bytes(32, "little").hex())
    block.nNonce = int.from_bytes(parent[-4:], "little")
    assert_equal(CBlockHeader.serialize(block), parent)
    assert_equal(parent[4:36], bytes.fromhex(job["reference"]["hash"])[::-1])
    proof_size = check_pool_block(template, block, commitment, final_sig, body_size)
    stripped = coinbase.serialize_without_witness()
    leaves = [hash256(tx.serialize_without_witness()) for tx in block.vtx]
    siblings = []
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        siblings.append(leaves[1])
        leaves = [hash256(leaves[i] + leaves[i + 1]) for i in range(0, len(leaves), 2)]
    assert_equal(leaves[0], parent[36:68])
    proof = parent + struct.pack("<I", len(stripped)) + stripped + bytes([len(siblings)]) + b"".join(siblings)
    assert_equal(len(proof), proof_size)
    assert_equal(node.getblocktemplate({
        "mode": "proposal", "data": block.serialize().hex(), "lip005": template["lip005"],
    }), None)
    assert_equal(node.getbestblockhash(), instructions["tip"])
    return (proof, block.serialize().hex()) if include_parent else proof


def check_handshake(port, scope):
    """Reject a different rules digest on the dedicated sidechain socket."""
    hello = b"LIP7\x01\x00" + bytes.fromhex(scope["networkgenesis"] + scope["registration"] + GENESIS + RULES)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        received = b""
        while len(received) < len(hello):
            chunk = sock.recv(len(hello) - len(received))
            assert chunk
            received += chunk
        assert_equal(received, hello)
        sock.sendall(hello[:-1] + bytes([hello[-1] ^ 1]))
        assert_equal(sock.recv(1), b"")


def exercise_initial_sync(framework, restart, scope, height, tip, owner):
    """Pause a real peer at both sides of the 128-header boundary."""
    observer = framework.nodes[1]
    history = Path(observer.datadir) / "sidechains" / scope["networkgenesis"] / scope["registration"]
    assert not history.exists()
    ids = [bytes.fromhex(GENESIS)]
    headers = []
    body = bytes(4)
    target = "ff" * 31 + "7f"
    for index in range(1, 131):
        header = HEADER.pack(
            1, 0, bytes.fromhex(scope["registration"]), index, ids[-1], height,
            bytes.fromhex(tip)[::-1], index * 60, bytes.fromhex(target),
            hash256(b"LIP7/tx" + body), bytes.fromhex(owner), 0, 0,
        )
        headers.append(solve(header, 8, target))
        ids.append(hash256(b"LIP7/id" + headers[-1]))

    def check_unavailable():
        info = observer.getlip007info(scope)
        assert_equal(info, {
            "scope": scope, "tips": {"litecoin": tip, "sidechain": None},
            "heights": {"litecoin": height, "sidechain": None}, "reference": None,
            "eligible": False, "state": "active", "syncing": True,
        })
        stale = {"litecoin": tip, "sidechain": GENESIS}
        for rpc, args in (
            (observer.getlip007account, (stale, owner)),
            (observer.getlip007request, (stale, "11" * 32)),
            (observer.listlip007requests, (stale, None, 64)),
            (observer.submitlip007transaction, (stale, "00")),
            (observer.getlip007job, (stale, 0, owner)),
            (observer.submitlip007work, ("11" * 32, "00")),
        ):
            assert_raises_rpc_error(-28, "unavailable", rpc, scope, *args)

    def receive(size):
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            assert chunk
            data += chunk
        return data

    def read_frame():
        kind, size = struct.unpack("<BI", receive(5))
        return kind, receive(size)

    def send_frame(kind, payload):
        sock.sendall(struct.pack("<BI", kind, len(payload)) + payload)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(30)
        listener.listen(1)
        restart(1, f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}")
        check_unavailable()
        with listener.accept()[0] as sock:
            sock.settimeout(30)
            hello = b"LIP7\x01\x00" + bytes.fromhex(scope["networkgenesis"] + scope["registration"] + GENESIS + RULES)
            assert_equal(receive(len(hello)), hello)
            sock.sendall(hello)
            assert_equal(read_frame(), (1, ids[0]))
            send_frame(1, ids[-1])
            for start, stop in ((0, 128), (128, 130)):
                kind, locator = read_frame()
                assert_equal(kind, 2)
                assert_equal(locator[:32], ids[-1])
                assert_equal(locator[33:65], ids[start])
                send_frame(3, ids[start] + struct.pack("<H", stop - start) + b"".join(headers[start:stop]))
                for index in range(start + 1, stop + 1):
                    assert_equal(read_frame(), (4, ids[index]))
                    if index in (2, 129):
                        check_unavailable()
                    block = headers[index - 1] + body
                    if index == 130:
                        # A second source can supply the final block before
                        # the peer response. No further TIP must be necessary.
                        reply = observer.submitlip007block(scope, block.hex())
                        assert_equal(reply["status"], "accepted")
                        assert_equal(reply["tips"]["sidechain"], None)
                        assert_equal(read_frame(), (1, ids[-1]))
                    send_frame(5, block)

            # Ordinary fork exploration keeps the validated view available.
            tips = {"litecoin": tip, "sidechain": ids[-1].hex()}
            send_frame(1, b"\x42" * 32)
            assert_equal(read_frame()[0], 2)
            info = observer.getlip007info(scope)
            assert_equal(info["tips"], tips)
            assert info["eligible"] and not info["syncing"]
            assert_equal(observer.getlip007job(scope, tips, 0, owner)["height"], 131)

    # Keep this test's journal for inspection and give the paired test below
    # a fresh instance. Only move the registration created here, while stopped.
    restart(1)
    assert_equal(observer.getlip007info(scope)["tips"], tips)
    framework.stop_node(1)
    history.rename(history.with_name("initial-sync"))


def test_lip007(framework, registration, owner_program, owner_key=None):
    """Start on an activated pair with a fresh confirmed deposit to owner_program."""
    miner, other = framework.nodes[:2]
    tip = miner.getbestblockhash()
    height = miner.getblockcount()
    now = miner.getblockheader(tip)["time"]
    network = bytes.fromhex(miner.getblockhash(0))[::-1].hex()
    scope = {"networkgenesis": network, "registration": registration}
    tips = {"litecoin": tip, "sidechain": GENESIS}
    peg = miner.getlip005registration(registration, tip)
    activation = peg["activation"]
    activation_height = miner.getblockheader(activation)["height"]
    assert_equal(other.getbestblockhash(), tip)
    assert_raises_rpc_error(-8, "Unconfigured", miner.getlip007info, scope)
    port = p2p_port(8)
    endpoint = f"127.0.0.1:{port}"

    def restart(index, *transport):
        node = framework.nodes[index]
        args = node.extra_args + [f"-lip007registration={registration}", *transport]
        framework.restart_node(index, extra_args=args)
        node.setmocktime(now)

    framework.log.info("Check publication while a fresh LIP007 node downloads 130 children")
    exercise_initial_sync(framework, restart, scope, height, tip, owner_program)

    framework.log.info("Start the LIP007 service and verify scope, activation and empty accounts")
    restart(0, f"-lip007bind={endpoint}")
    restart(1, f"-lip007connect={endpoint}")
    framework.wait_until(lambda: not other.getlip007info(scope)["syncing"])
    for node in (miner, other):
        assert_equal(node.getpeerinfo(), [])
        assert_equal(node.getlip007info(scope), {
            "scope": scope, "tips": tips, "heights": {"litecoin": height, "sidechain": 0},
            "reference": {"height": activation_height, "hash": activation},
            "eligible": True, "state": "active", "syncing": False,
        })
        assert_equal(node.getlip007account(scope, tips, owner_program), {
            "scope": scope, "tips": tips, "owner": owner_program, "spendable": 0, "reserved": 0,
            "pending": 0, "immature": 0, "nextsequence": 0, "lastnonce": None, "queued": None,
        })
    check_handshake(port, scope)
    assert_raises_rpc_error(-8, "Unconfigured", miner.getlip007info, {**scope, "registration": "00" * 32})
    assert_raises_rpc_error(-8, "nonzero", miner.getlip007account, scope, tips, "00" * 32)
    assert_raises_rpc_error(-22, "lowercase", miner.submitlip007block, scope, "FF")
    assert_raises_rpc_error(-8, "Limit", miner.listlip007requests, scope, tips, None, 65)
    assert_equal(miner.listlip007requests(scope, tips, None, 64), {
        "scope": scope, "tips": tips, "admission": "open", "items": [],
    })
    unknown = miner.getlip007request(scope, tips, "11" * 32)
    assert_equal(unknown["phase"], "unknown")
    assert_equal(unknown["projected"]["phase"], "unknown")
    assert_equal(miner.submitlip007transaction(scope, tips, "00")["status"], "invalid")

    framework.log.info("Solve native Scrypt work, reject stale work and relay the first child")
    job = miner.getlip007job(scope, tips, 0, owner_program)
    alternate = miner.getlip007job(scope, tips, 0, "42" * 32)
    header = check_job(job, 0, 1, owner_program, height)
    solved = solve(header, 8, job["target"])
    nonce = solved[-8:].hex()
    child = hash256(b"LIP7/id" + solved).hex()
    next_tips = {**tips, "sidechain": child}
    assert_equal(miner.submitlip007work(scope, job["jobid"], "00")["status"], "invalid")
    assert_equal(miner.submitlip007work(scope, job["jobid"], nonce), {
        "scope": scope, "tips": next_tips, "child": child, "status": "accepted",
    })
    assert_equal(miner.submitlip007work(scope, job["jobid"], nonce)["status"], "duplicate")
    assert_equal(miner.submitlip007block(scope, solved.hex() + job["body"])["status"], "duplicate")
    assert_equal(miner.submitlip007work(scope, alternate["jobid"], nonce)["status"], "stale")
    assert_equal(miner.getlip007account(scope, tips, owner_program), {
        "scope": scope, "tips": next_tips, "status": "stale",
    })
    framework.wait_until(lambda: other.getlip007info(scope)["tips"] == next_tips)
    for node in (miner, other):
        account = node.getlip007account(scope, next_tips, owner_program)
        assert_equal(account["pending"], peg["escrow"])
        assert_equal(account["spendable"], 0)
        assert_equal(account["immature"], 0)

    framework.log.info("Build AuxPoW from a Litecoin proposal and relay in the opposite direction")
    aux = other.getlip007job(scope, next_tips, 1, owner_program)
    check_job(aux, 1, 2, owner_program, height)
    proof = aux_proof(other, aux)
    damaged = proof[:-1] + bytes([proof[-1] ^ 1])
    assert_equal(other.submitlip007work(scope, aux["jobid"], damaged.hex())["status"], "invalid")
    final_tips = {**tips, "sidechain": aux["child"]}
    assert_equal(other.submitlip007work(scope, aux["jobid"], proof.hex()), {
        "scope": scope, "tips": final_tips, "child": aux["child"], "status": "accepted",
    })
    assert_equal(other.submitlip007work(scope, aux["jobid"], damaged.hex())["status"], "invalid")
    assert_equal(other.submitlip007work(scope, aux["jobid"], proof.hex())["status"], "duplicate")
    framework.wait_until(lambda: miner.getlip007info(scope)["tips"] == final_tips)

    side_height, pending = 2, peg["escrow"]
    if owner_key is not None and framework.options.wallet_drain:
        framework.log.info("Mature both deposits and reserve the entire balance for the payout")
        for next_height in range(height + 1, height + 24):
            framework.mine(next_height)
        tip = miner.getbestblockhash()
        height = miner.getblockcount()
        now = miner.getblockheader(tip)["time"]
        final_tips = {**final_tips, "litecoin": tip}
    elif owner_key is not None:
        final_tips = exercise_transactions(framework, scope, final_tips, owner_program, owner_key, peg["escrow"])
        side_height, pending = 105, 0
        tip = miner.getbestblockhash()
        height = miner.getblockcount()
        now = miner.getblockheader(tip)["time"]

    framework.log.info("Reload the selected branch without a sidechain peer")
    restart(1)
    for node in (miner, other):
        info = node.getlip007info(scope)
        assert_equal(info["tips"], final_tips)
        assert_equal(info["heights"], {"litecoin": height, "sidechain": side_height})
        assert_equal(node.getlip007account(scope, final_tips, owner_program)["pending"], pending)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getpeerinfo(), [])

    if owner_key is not None and not framework.options.wallet_drain:
        framework.log.info("Displace the latest Litecoin reference and restore it without sidechain peers")
        other.invalidateblock(tip)
        displaced = other.getlip007info(scope)
        assert_equal(displaced["tips"]["sidechain"], aux["child"])
        assert_equal(other.getlip007account(scope, displaced["tips"], owner_program)["nextsequence"], 0)
        other.reconsiderblock(tip)
        assert_equal(other.getlip007info(scope)["tips"], final_tips)
        assert_equal(other.getlip007account(scope, final_tips, owner_program)["nextsequence"], 3)
    if owner_key is not None:
        restart(0)
        exercise_votes(framework, scope, final_tips, owner_program, owner_key)
        if not (framework.options.full_payout or framework.options.wallet_drain):
            exercise_combined_submission(framework, scope, activation, owner_program, owner_key)
            exercise_reconnect(framework, scope)


def exercise_combined_submission(framework, scope, activation, owner, key):
    """Submit identical saved bytes in opposite orders to two isolated nodes."""
    first, second = framework.nodes[:2]
    tips = first.getlip007info(scope)["tips"]
    now = first.getblockheader(tips["litecoin"])["time"] + 1
    for node in (first, second):
        node.setmocktime(now)
        assert_equal(node.getlip007info(scope)["tips"], tips)

    def account(program):
        return first.getlip007account(scope, tips, program)

    before = account(owner)
    sequence = before["nextsequence"]
    amount, fee = 7000, 1234
    action = struct.pack("<B32sQ", 0, bytes.fromhex(framework.recipient), amount)
    transfer = sign_transaction(key, bytes.fromhex(scope["registration"]), sequence, fee, action).hex()
    reward = framework.reward
    previous_reward = account(reward)["immature"]
    previous_balance = account(framework.recipient)["spendable"]

    framework.log.info("Disconnect and restore activation between two sidechain calls")
    queued = first.submitlip007transaction(scope, tips, transfer)
    assert_equal(queued["status"], "queued")
    assert_equal(account(owner)["queued"]["txid"], queued["txid"])
    old = first.getlip007job(scope, tips, 1, reward)
    first.invalidateblock(activation)
    assert_equal(first.getblockcount(), first.getblockheader(activation)["height"] - 1)
    first.reconsiderblock(tips["litecoin"])
    assert_equal(first.getbestblockhash(), tips["litecoin"])
    assert_equal(account(owner)["queued"], None)
    assert_equal(first.submitlip007work(scope, old["jobid"], "00")["status"], "stale")

    framework.log.info("Submit the Litecoin parent first and recover a stale child handle")
    assert_equal(first.submitlip007transaction(scope, tips, transfer)["status"], "queued")
    job = first.getlip007job(scope, tips, 1, reward)
    assert_equal(job["fees"], fee)
    proof, parent = aux_proof(first, job, include_parent=True)
    child = job["header"] + job["body"] + proof.hex()
    assert_equal(first.submitblock(parent), None)
    assert_equal(first.submitlip007work(scope, job["jobid"], proof.hex())["status"], "stale")
    assert_equal(first.submitlip007block(scope, child)["status"], "accepted")

    framework.log.info("Submit the child first, discard its reply and retry after the parent")
    assert_equal(second.submitlip007transaction(scope, tips, transfer)["status"], "queued")
    other = second.getlip007job(scope, tips, 1, reward)
    assert_equal(other["child"], job["child"])
    second.submitlip007work(scope, other["jobid"], proof.hex())  # Simulate a lost reply.
    assert_equal(second.submitblock(parent), None)
    assert_equal(second.submitlip007work(scope, other["jobid"], proof.hex())["status"], "duplicate")

    final = {"litecoin": first.getbestblockhash(), "sidechain": job["child"]}
    for node in (first, second):
        assert_equal(node.submitlip007block(scope, child)["status"], "duplicate")
        assert_equal(node.getlip007info(scope)["tips"], final)
        after = node.getlip007account(scope, final, owner)
        assert_equal(after["queued"], None)
        assert_equal(after["nextsequence"], sequence + 1)
        assert_equal(after["spendable"], before["spendable"] - amount - fee)
        assert_equal(node.getlip007account(scope, final, framework.recipient)["spendable"], previous_balance + amount)
        assert_equal(node.getlip007account(scope, final, reward)["immature"], previous_reward + fee)


def exercise_votes(framework, scope, tips, owner, key):
    """Carry a signed withdrawal from the sidechain into two independent Litecoin chainstates."""
    source, other = framework.nodes[:2]
    registration = scope["registration"]
    reg = bytes.fromhex(registration)
    reference = source.getblockcount()
    drain = framework.options.wallet_drain
    share = 1000000
    net = 110 * COIN - share if drain else 10 * COIN
    sequence = 0 if drain else 3
    destination = b"\x00\x20" + bytes.fromhex(owner)
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), sequence, reference, len(destination))
    terms += destination + struct.pack("<QQ", net, share)
    request = hash256(b"LIP5/request" + reg + terms)
    signed = sign_transaction(key, reg, sequence, 0 if drain else 1234, b"LIP5\x01\x07" + reg + terms)
    assert_equal(source.submitlip007transaction(scope, tips, signed.hex())["status"], "queued")

    def advance_sidechain():
        nonlocal tips
        job = source.getlip007job(scope, tips, 0, owner if drain else framework.reward)
        header = solve(bytes.fromhex(job["header"]), 8, job["target"])
        result = source.submitlip007work(scope, job["jobid"], header[-8:].hex())
        assert_equal(result["status"], "accepted")
        replay = other.submitlip007block(scope, header.hex() + job["body"])
        assert_equal(replay["status"], "accepted")
        tips = result["tips"]
        assert_equal(replay["tips"], tips)

    advance_sidechain()
    framework.log.info("Vote on a real withdrawal and verify restart, disconnect and replay")
    message = b"LIP5\x01\x05" + reg + b"\x01" + request + terms + struct.pack("<QQ", net, share)
    proposal = CScript([OP_RETURN, message])
    first = framework.mine(reference + 1, message=proposal)
    bundle = hash256(b"LIP5/bundle" + reg + bytes.fromhex(first.hash)[::-1] + struct.pack("<I", 1))
    support = CScript([OP_RETURN, b"LIP5\x01\x06" + reg + b"\x01" + bundle])
    voted = framework.mine(reference + 2, message=support)

    def check(node, block, score):
        bid = bundle.hex()
        assert_equal(node.getlip005registration(registration, block.hash)["pending"], [bid])
        status = node.getlip005bundle(registration, bid, block.hash)
        assert_equal(status["proposal"], proposal.hex())
        assert_equal(status["score"], score)
        assert_equal(status["payout"], net)
        assert_equal(status["fee"], share)
        assert_equal(node.getlip005request(registration, request.hex(), block.hash)["bundles"], [bid])
        at_tip = {**tips, "litecoin": block.hash}
        view = node.getlip007request(scope, at_tip, request.hex())
        assert_equal(view["phase"], "unbundled")
        assert_equal(view["projected"]["phase"], "pending")
        assert_equal(view["projected"]["bundles"], [bid])
        assert_equal(view["projected"]["reserved"], net + share)

    check(source, voted, 1)
    framework.restart_node(1, extra_args=other.extra_args + [f"-lip007registration={registration}"])
    other.setmocktime(voted.nTime)
    check(other, voted, 1)
    other.invalidateblock(voted.hash)
    check(other, first, 0)
    other.invalidateblock(first.hash)
    assert_equal(other.getlip005registration(registration, tips["litecoin"])["pending"], [])
    assert_equal(other.getlip007request(scope, tips, request.hex())["projected"]["phase"], "unbundled")
    other.reconsiderblock(voted.hash)
    check(other, voted, 1)

    if not (framework.options.full_payout or drain):
        return

    framework.log.info("Collect the full 52,600 v3 support votes on both chains")
    bid = bundle.hex()
    for score in range(2, 52601):
        voted = framework.mine(reference + 1 + score, message=support)
        if score % 10000 == 0 or score == 52599:
            framework.log.info("Check pending score %d", score)
            for node in (source, other):
                check(node, voted, score)
                assert_raises_rpc_error(-25, "not payable", node.createlip005payout, registration, bid, voted.hash)

    tips = {**tips, "litecoin": voted.hash}
    for node in (source, other):
        status = node.getlip005bundle(registration, bid, voted.hash)
        assert_equal(status["score"], 52600)
        assert_equal(status["approvedheight"], reference + 52601)
        assert_equal(node.getlip005registration(registration, voted.hash)["authorized"], bid)
        assert_equal(node.getlip007request(scope, tips, request.hex())["projected"]["phase"], "authorized")

    # Commit the authorization so rolling back only the payment retains the hold.
    advance_sidechain()
    authorized = tips
    framework.log.info("Settle the approved amount and fee, then roll back and replay the payout")
    payout = source.createlip005payout(registration, bid, voted.hash)
    assert_equal(other.createlip005payout(registration, bid, voted.hash), payout)
    assert_equal(payout["fee"], share)
    remaining = 110 * COIN - net - share
    assert_equal(payout["escrowafter"], remaining)
    # A full drain has no change output. The same approved fee can then
    # exceed the default RPC rate limit. Cap this submission at the exact
    # approved fee, rounded up to the next litoshi per kilobyte.
    vsize = source.decoderawtransaction(payout["hex"])["vsize"]
    max_rate = Decimal((share * 1000 + vsize - 1) // vsize) / COIN
    txid = source.sendrawtransaction(payout["hex"], max_rate)
    # The payout is already in the mempool. The final combined template
    # must still include its exact bytes once, before ordinary transactions.
    combined = source.getlip007job(scope, tips, 1, owner)
    aux_proof(source, combined, payout={**payout, "bundle": bid, "txid": txid})
    paid = framework.mine(reference + 52602)
    assert_equal(paid.vtx[1].hash, txid)
    tips = {**tips, "litecoin": paid.hash}
    for node in (source, other):
        state = node.getlip005registration(registration, paid.hash)
        assert_equal(state["escrow"], remaining)
        assert_equal(state["authorized"], None)
        view = node.getlip007request(scope, tips, request.hex())
        assert_equal(view["phase"], "authorized")
        assert_equal(view["projected"]["phase"], "paid")
        assert_equal(node.getlip007account(scope, tips, owner)["reserved"], net + share)
        assert not node.testmempoolaccept([payout["hex"]])[0]["allowed"]

    advance_sidechain()
    for node in (source, other):
        assert_equal(node.getlip007request(scope, tips, request.hex())["phase"], "paid")
        assert_equal(node.getlip007account(scope, tips, owner)["reserved"], 0)
        programs = [owner] if drain else [owner, framework.reward, framework.recipient]
        accounts = [node.getlip007account(scope, tips, who) for who in programs]
        assert_equal(sum(a[field] for a in accounts for field in ("spendable", "immature", "pending", "reserved")),
                     remaining)

    other.invalidateblock(paid.hash)
    assert_equal(other.getlip005registration(registration, voted.hash)["escrow"], 110 * COIN)
    assert_equal(other.getlip007info(scope)["tips"], authorized)
    assert_equal(other.getlip007account(scope, authorized, owner)["reserved"], net + share)
    other.reconsiderblock(paid.hash)
    assert_equal(other.getlip005registration(registration, paid.hash)["escrow"], remaining)
    assert_equal(other.getlip007info(scope)["tips"], tips)
    assert_equal(other.getlip007account(scope, tips, owner)["reserved"], 0)


def sign_transaction(key, registration, sequence, fee, action):
    body = struct.pack("<B32s33sQQH", 1, registration, key.get_pubkey().get_bytes(),
                       sequence, fee, len(action)) + action
    signature = key.sign_ecdsa(hash256(b"LIP7/regtest/sign" + body), rfc6979=True)
    return body + bytes([len(signature)]) + signature


def exercise_transactions(framework, scope, tips, owner, key, escrow):
    source, miner = framework.nodes[:2]
    reg = bytes.fromhex(scope["registration"])
    def verified_program(wallet, purpose):
        address = wallet.getnewaddress(address_type="bech32")
        witness = "21" + wallet.getaddressinfo(address)["pubkey"] + "ac"
        program = hashlib.sha256(bytes.fromhex(witness)).hexdigest()
        return wallet.verifylip007destination(scope, tips["litecoin"], witness, program, purpose)["program"]

    reward = framework.reward = verified_program(miner, "reward")
    recipient = framework.recipient = verified_program(source, "transfer")
    amount, fee = 2000000, 1234
    action = struct.pack("<B32sQ", 0, bytes.fromhex(recipient), amount)
    transfer = sign_transaction(key, reg, 0, fee, action)
    assert_equal(source.submitlip007transaction(scope, tips, transfer.hex())["status"], "invalid")

    framework.log.info("Mature both deposits and relay a signed, fee-paying transfer")
    start = source.getblockcount()
    for height in range(start + 1, start + 24):
        framework.mine(height)
    assert_equal(source.getlip007job(scope, tips, 0, reward)["status"], "stale")
    tips = {**tips, "litecoin": source.getbestblockhash()}

    def account(program):
        return miner.getlip007account(scope, tips, program)

    def queue(raw, sequence):
        txid = hash256(b"LIP7/regtest/tx" + raw).hex()
        accepted = source.submitlip007transaction(scope, tips, raw.hex())
        assert_equal(accepted["status"], "queued")
        assert_equal(accepted["txid"], txid)
        assert_equal(source.submitlip007transaction(scope, tips, raw.hex())["status"], "duplicate")
        framework.wait_until(lambda: account(owner)["queued"] == {"txid": txid, "sequence": sequence})
        return accepted

    def mine_child(height, raw=None):
        nonlocal tips
        job = miner.getlip007job(scope, tips, 0, reward)
        assert_equal(job["height"], height)
        assert_equal(job["fees"], fee if raw else 0)
        expected_body = struct.pack("<II", 1, len(raw)) + raw if raw else bytes(4)
        assert_equal(job["body"], expected_body.hex())
        solved = solve(bytes.fromhex(job["header"]), 8, job["target"])
        result = miner.submitlip007work(scope, job["jobid"], solved[-8:].hex())
        assert_equal(result["status"], "accepted")
        tips = {**tips, "sidechain": hash256(b"LIP7/id" + solved).hex()}
        assert_equal(result["tips"], tips)
        if raw:
            framework.wait_until(lambda: source.getlip007info(scope)["tips"] == tips)
            assert_equal(account(owner)["queued"], None)

    queue(transfer, 0)
    conflict = sign_transaction(key, reg, 0, fee + 1, action)
    assert_equal(source.submitlip007transaction(scope, tips, conflict.hex())["status"], "conflict")
    mine_child(3, transfer)
    assert_equal(source.submitlip007transaction(scope, tips, transfer.hex())["status"], "invalid")
    assert_equal(account(owner)["nextsequence"], 1)
    assert_equal(account(owner)["pending"], 0)
    assert_equal(account(owner)["spendable"], escrow - amount - fee)
    assert_equal(account(recipient)["spendable"], amount)
    assert_equal(account(reward)["immature"], fee)
    assert_equal(account(reward)["spendable"], 0)

    framework.log.info("Reserve a withdrawal and cancel it without unlocking the reservation early")
    reference = source.getblockcount()
    net, share = 500000, 777
    destination = b"\x00\x20" + bytes.fromhex(owner)
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), 1, reference, len(destination))
    terms += destination + struct.pack("<QQ", net, share)
    request = hash256(b"LIP5/request" + reg + terms)
    raw = sign_transaction(key, reg, 1, fee, b"LIP5\x01\x07" + reg + terms)
    assert_equal(queue(raw, 1)["request"], request.hex())
    assert_equal(miner.getlip007request(scope, tips, request.hex())["phase"], "queued")
    assert_equal(miner.listlip007requests(scope, tips, None, 64)["items"], [])
    mine_child(4, raw)
    entry = miner.getlip007request(scope, tips, request.hex())
    assert_equal(entry["phase"], "unbundled")
    assert_equal(entry["terms"], terms.hex())
    assert_equal(entry["reserved"], net + share)
    assert_equal(entry["lastadmission"], reference + 8064)
    assert_equal(entry["block"], tips["sidechain"])
    assert_equal(entry["cancelled"], False)
    assert_equal(account(owner)["lastnonce"], 1)
    assert_equal(account(owner)["reserved"], net + share)
    offers = miner.listlip007requests(scope, tips, None, 1)["items"]
    assert_equal([row["request"] for row in offers], [request.hex()])
    assert_equal(miner.listlip007requests(scope, tips, request.hex(), 1)["items"], [])
    cancel = sign_transaction(key, reg, 2, fee, b"LIP5\x01\x08" + reg + request)
    assert_equal(queue(cancel, 2)["request"], request.hex())
    mine_child(5, cancel)
    assert_equal(miner.listlip007requests(scope, tips, None, 64)["items"], [])
    cancelled = miner.getlip007request(scope, tips, request.hex())
    assert_equal(cancelled["phase"], "unbundled")
    assert_equal(cancelled["cancelled"], True)
    assert_equal(cancelled["projected"]["reserved"], net + share)
    assert_equal(account(owner)["reserved"], net + share)
    assert_equal(account(owner)["nextsequence"], 3)
    assert_equal(account(owner)["spendable"], escrow - amount - 3 * fee - net - share)
    assert_equal(account(reward)["immature"], 3 * fee)

    framework.log.info("Verify 100-block reward maturity across the first retarget")
    for height in range(6, 103):
        mine_child(height)
    assert_equal(account(reward)["spendable"], 0)
    assert_equal(account(reward)["immature"], 3 * fee)
    for height in range(103, 106):
        mine_child(height)
        assert_equal(account(reward)["spendable"], (height - 102) * fee)
        assert_equal(account(reward)["immature"], (105 - height) * fee)
    framework.wait_until(lambda: source.getlip007info(scope)["tips"] == tips, timeout=120)
    for node in (source, miner):
        assert_equal(node.getlip007account(scope, tips, reward)["spendable"], 3 * fee)
        assert_equal(node.getlip005registration(scope["registration"], tips["litecoin"])["escrow"], escrow)
    return tips
