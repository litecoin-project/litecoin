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


def check_pool_block(template, block, commitment, script_sig, body_size, *, padding=None):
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
    outputs = [(template["coinbasevalue"], CScript([OP_TRUE]).hex())]
    if padding is not None:
        outputs.append((0, padding.hex()))
    outputs.extend((0, script) for script in scripts)
    outputs.extend([(0, commitment.hex()), (0, witness.hex())])
    assert_equal([(out.nValue, out.scriptPubKey.hex()) for out in coinbase.vout], outputs)
    assert_equal(block.hashMerkleRoot, block.calc_merkle_root())
    assert block.get_weight() <= template["weightlimit"]
    sigops = 4 * get_legacy_sigopcount_tx(coinbase, accurate=False)
    assert sigops + sum(tx["sigops"] for tx in template["transactions"]) <= template["sigoplimit"]
    return size


def padded_parent(block, size, *, litecoin_only=False):
    """Keep the requested LIP005 outputs and pad the stripped coinbase to an exact size."""
    parent = deepcopy(block)
    coinbase = parent.vtx[0]
    if litecoin_only:
        coinbase.vout.pop(-2)  # Remove the auxiliary commitment, leaving the witness commitment last.
    # Eight value bytes, three CompactSize bytes, OP_RETURN and a three-byte PUSHDATA2 prefix.
    padding = CScript([OP_RETURN, bytes(size - len(coinbase.serialize_without_witness()) - 15)])
    coinbase.vout.insert(1, CTxOut(0, padding))
    assert_equal(len(coinbase.serialize_without_witness()), size)
    coinbase.rehash()
    parent.hashMerkleRoot = parent.calc_merkle_root()
    return parent, padding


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
    if include_parent:
        extraweight += 4 * 65_537  # Reserve room for the largest padded variant before transaction selection.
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
        # Dropping a payout can leave a valid Litecoin block if the miner also
        # gives up the fee and rebuilds both commitments. It still breaks this job.
        registration = job["scope"]["registration"]
        before = node.getlip005registration(registration, instructions["tip"])
        bad = deepcopy(block)
        bad.vtx.pop(1)
        bad.vtx[0].vout[0].nValue -= payout["fee"]
        bad.vtx[0].vout.pop()
        add_witness_commitment(bad)
        reject(bad)
        proposal = {"mode": "proposal", "data": bad.serialize().hex()}
        assert_equal(node.getblocktemplate(proposal), None)
        assert_equal(node.getblocktemplate({**proposal, "lip005": template["lip005"]}), "lip005-mismatch")
        assert_equal(node.getlip005registration(registration, instructions["tip"]), before)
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
    assert_equal(check_aux_size(3_933_128, 65_536, 32), 66_645)
    assert_raises(ValueError, check_aux_size, 3_933_129, 65_536, 32)
    assert_raises(ValueError, check_aux_size, body_size, 1, 33)

    target = int.from_bytes(bytes.fromhex(job["target"]), "little")
    padding = None
    if include_parent:
        # The combined job stops one byte over the auxiliary limit. A pool
        # can explicitly rebuild for Litecoin alone with all its peg instructions.
        oversized, _ = padded_parent(block, 65_537)
        reject(oversized, ValueError)
        standalone, _ = padded_parent(block, 65_537, litecoin_only=True)
        proposal = {"mode": "proposal", "data": standalone.serialize().hex()}
        assert_equal(node.getblocktemplate(proposal), None)
        assert_equal(node.getblocktemplate({**proposal, "lip005": template["lip005"]}), None)

        # Solve the exact-limit job for submission to both chains in both orders.
        block, padding = padded_parent(block, 65_536)
        coinbase = block.vtx[0]
        target = min(target, int(template["target"], 16))
    parent = solve(CBlockHeader.serialize(block), 4, target.to_bytes(32, "little").hex())
    block.nNonce = int.from_bytes(parent[-4:], "little")
    assert_equal(CBlockHeader.serialize(block), parent)
    assert_equal(parent[4:36], bytes.fromhex(job["reference"]["hash"])[::-1])
    proof_size = check_pool_block(template, block, commitment, final_sig, body_size, padding=padding)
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
            "heights": {"litecoin": height, "sidechain": None}, "reference": None, "litecoinlag": None,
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
            "litecoinlag": height - activation_height,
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
        assert_equal(node.getlip007info(scope)["litecoinlag"], 0)
        account = node.getlip007account(scope, next_tips, owner_program)
        assert_equal(account["pending"], peg["vaultbalance"])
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

    side_height, pending = 2, peg["vaultbalance"]
    drain = framework.options.wallet_drain or framework.options.retirement
    if owner_key is not None and drain:
        framework.log.info("Mature both deposits and reserve the entire balance for the payout")
        for next_height in range(height + 1, height + 24):
            framework.mine(next_height)
        tip = miner.getbestblockhash()
        height = miner.getblockcount()
        now = miner.getblockheader(tip)["time"]
        final_tips = {**final_tips, "litecoin": tip}
    elif owner_key is not None:
        final_tips = exercise_transactions(framework, scope, final_tips, owner_program, owner_key, peg["vaultbalance"])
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

    if owner_key is not None and not drain:
        framework.log.info("Displace the latest Litecoin reference and restore it without sidechain peers")
        other.invalidateblock(tip)
        displaced = other.getlip007info(scope)
        assert_equal(displaced["tips"]["sidechain"], aux["child"])
        # The previous AuxPoW child references the tip before the 23-block maturity wait.
        assert_equal(displaced["litecoinlag"], 22)
        assert_equal(other.getlip007account(scope, displaced["tips"], owner_program)["nextsequence"], 0)
        other.reconsiderblock(tip)
        restored = other.getlip007info(scope)
        assert_equal(restored["tips"], final_tips)
        assert_equal(restored["litecoinlag"], 0)
        assert_equal(other.getlip007account(scope, final_tips, owner_program)["nextsequence"], 3)
    if owner_key is not None:
        restart(0)
        if framework.options.offer_selection:
            from test_framework.lip007_offers import exercise_offers
            exercise_offers(framework, scope, final_tips, owner_program, owner_key)
            return
        exercise_votes(framework, scope, final_tips, owner_program, owner_key)
        if not (framework.options.full_payout or drain):
            from test_framework.lip007_mining import exercise_mining_boundaries
            from test_framework.lip007_offers import exercise_queue_conflicts
            exercise_mining_boundaries(framework, scope, owner_program, owner_key)
            exercise_combined_submission(framework, scope, activation, owner_program, owner_key)
            exercise_queue_conflicts(framework, scope, owner_program, owner_key)
            exercise_reconnect(framework, scope, owner_program, owner_key)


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
    framework.log.info("Displace the solved child's actual reference, defer its bytes and restore the branch")
    parent_id = first.getbestblockhash()
    assert_equal(job["reference"]["hash"], tips["litecoin"])
    first.invalidateblock(tips["litecoin"])
    displaced = first.getlip007info(scope)["tips"]
    assert_equal(displaced["sidechain"], tips["sidechain"])
    assert_equal(first.submitlip007block(scope, child)["status"], "deferred")
    assert_equal(first.getlip007account(scope, displaced, reward)["immature"], previous_reward)
    first.reconsiderblock(parent_id)
    assert_equal(first.getbestblockhash(), parent_id)
    assert_equal(first.getlip007info(scope)["tips"]["sidechain"], job["child"])
    assert_equal(first.submitlip007block(scope, child)["status"], "duplicate")

    framework.log.info("Submit the child first, discard its reply and retry after the parent")
    assert_equal(second.submitlip007transaction(scope, tips, transfer)["status"], "queued")
    other = second.getlip007job(scope, tips, 1, reward)
    assert_equal(other["child"], job["child"])
    second.submitlip007work(scope, other["jobid"], proof.hex())  # Simulate a lost reply.
    assert_equal(second.submitblock(parent), None)
    assert_equal(second.submitlip007work(scope, other["jobid"], proof.hex())["status"], "duplicate")

    final = {"litecoin": first.getbestblockhash(), "sidechain": job["child"]}
    # Expire the retained handle without changing either chain. The solved
    # bytes still identify the same child, even after the job cache rolls over.
    for _ in range(64):
        second.getlip007job(scope, final, 1, reward)
    assert_equal(second.submitlip007work(scope, other["jobid"], proof.hex())["status"], "stale")
    for node in (first, second):
        assert_equal(node.submitlip007block(scope, child)["status"], "duplicate")
        assert_equal(node.getlip007info(scope)["tips"], final)
        after = node.getlip007account(scope, final, owner)
        assert_equal(after["queued"], None)
        assert_equal(after["nextsequence"], sequence + 1)
        assert_equal(after["spendable"], before["spendable"] - amount - fee)
        assert_equal(node.getlip007account(scope, final, framework.recipient)["spendable"], previous_balance + amount)
        assert_equal(node.getlip007account(scope, final, reward)["immature"], previous_reward + fee)


def exercise_retirement_votes(framework, scope, reference, support, owner):
    """Keep voting on a funded withdrawal during two complete lifecycle votes."""
    source, other = framework.nodes[:2]
    registration = scope["registration"]
    retire = CScript([OP_RETURN, b"LIP5\x01\x02" + bytes.fromhex(registration)])
    height = reference + 3  # The withdrawal already has one vote.

    for approvals in (4032, 4033):
        framework.log.info("Test retirement with %d approvals during withdrawal voting", approvals)
        first = framework.mine(height, message=support, extra_message=retire)
        vote = source.getlip005registration(registration, first.hash)["vote"]
        assert_equal(vote["action"], "retire")
        assert_equal(vote["lastvote"], height + 8064)
        ack = bytes.fromhex(vote["ackscript"])
        for offset in range(1, 8065):
            decision = framework.mine(height + offset, message=support,
                                      extra_message=ack if offset <= approvals else None)
        for node in (source, other):
            state = node.getlip005registration(registration, decision.hash)
            assert_equal(state["state"], "active" if approvals == 4032 else "retiring")
            assert_equal(state["vote"], None)
            assert_equal(state["vaultbalance"], 110 * COIN)
            assert_equal(node.getlip005info()["slots"][7], registration)
        height += 8065

    other.invalidateblock(decision.hash)
    restored = other.getlip005registration(registration, other.getbestblockhash())
    assert_equal(restored["state"], "active")
    assert_equal(restored["vote"]["approvals"], 4033)
    other.reconsiderblock(decision.hash)
    assert_equal(other.getlip005registration(registration, decision.hash), state)
    assert_raises_rpc_error(-25, "not accepting deposits", source.createlip005deposit,
                            registration, decision.hash, owner, COIN, [state["outpoint"]], 1000)
    return height - (reference + 1)  # Next withdrawal support score.


def exercise_slot_reuse(framework, scope, owner, paid, authorized, tips, advance_sidechain, balance):
    """Reuse the exact same profile, then disconnect the new proposal and closure."""
    source, other = framework.nodes[:2]
    registration = scope["registration"]
    proposal = CScript([OP_RETURN, b"LIP5\x01\x01\x07\x07Regtest" + bytes.fromhex(GENESIS + RULES) + b"\x01\x00\x01"])
    first = framework.mine(source.getblockcount() + 1, message=proposal)
    successor = source.getlip005info()["slots"][7]
    assert successor and successor != registration
    for node in (source, other):
        state = node.getlip005registration(successor, first.hash)
        assert_equal(state["state"], "proposed")
        assert_equal(state["vaultbalance"], 0)
        assert_equal(state["pending"], [])
        assert_equal(state["authorized"], None)
        assert_equal(node.getlip007info(scope)["state"], "retired")

    # An empty old-chain block may commit the new occupant's Litecoin block.
    after_reuse = advance_sidechain(first.hash)
    framework.restart_node(1, extra_args=other.extra_args + [f"-lip007registration={registration}"])
    other.setmocktime(first.nTime)
    assert_equal(other.getlip007info(scope)["tips"], after_reuse)
    assert_equal(other.getlip007account(scope, after_reuse, owner)["spendable"], 0)
    other.invalidateblock(first.hash)
    assert_equal(other.getlip005info()["slots"][7], None)
    assert_equal(other.getlip007info(scope)["tips"], tips)
    other.invalidateblock(paid.hash)
    original = other.getlip005registration(registration, authorized["litecoin"])
    assert_equal(original["state"], "retiring")
    assert_equal(original["vaultbalance"], balance)
    assert_equal(other.getlip007info(scope)["tips"], authorized)
    assert_equal(other.getlip007account(scope, authorized, owner)["reserved"], balance)
    other.reconsiderblock(first.hash)
    assert_equal(other.getlip005info()["slots"][7], successor)
    assert_equal(other.getlip007info(scope)["tips"], after_reuse)

    framework.log.info("Activate the successor without inheriting the original registration's balance")
    ack = bytes.fromhex(state["vote"]["ackscript"])
    height = source.getblockcount()
    for offset in range(1, 8065):
        active = framework.mine(height + offset, message=ack if offset <= 4033 else None)
    final = advance_sidechain(active.hash)
    for node in (source, other):
        successor_state = node.getlip005registration(successor, active.hash)
        assert_equal(successor_state["state"], "active")
        assert_equal(successor_state["vaultbalance"], 0)
        assert_equal(node.getlip007info(scope)["state"], "retired")
        assert_equal(node.getlip007account(scope, final, owner)["reserved"], 0)


def check_admission(node, scope, tips, expected, *requests):
    """Check next-block capacity separately from the list of eligible requests."""
    page = node.listlip007requests(scope, tips, None, 64)
    assert_equal(page["tips"], tips)
    assert_equal(page["admission"], expected)
    assert_equal([item["request"] for item in page["items"]], sorted(requests))


def exercise_expiry(framework, scope, owner, key, tips, advance_sidechain, request, signed, bid, net, share):
    """Expire an unpaid authorization, retry with new consent, then undo both."""
    source, other = framework.nodes[:2]
    registration = scope["registration"]
    reg = bytes.fromhex(registration)
    before = source.getlip007account(scope, tips, owner)
    deadline = source.getblockcount() + 1
    # The deadline block itself is closed to proposals. Its successor is
    # open immediately, even before a child commits the released balance.
    for node in (source, other):
        check_admission(node, scope, tips, "blocked")
    expired = framework.mine(deadline)
    for node in (source, other):
        check_admission(node, scope, {**tips, "litecoin": expired.hash}, "open")
    released = advance_sidechain(expired.hash)
    for node in (source, other):
        state = node.getlip005registration(registration, expired.hash)
        assert_equal(state["authorized"], None)
        assert_equal(state["vaultbalance"], 110 * COIN)
        assert_raises_rpc_error(-5, "non-live LIP005 bundle", node.createlip005payout, registration, bid, expired.hash)
        view = node.getlip007request(scope, released, request.hex())
        assert_equal(view["phase"], "released")
        assert_equal(view["reserved"], 0)
        account = node.getlip007account(scope, released, owner)
        assert_equal(account["reserved"], 0)
        assert_equal(account["spendable"], before["spendable"] + net + share)
        assert_equal(account["nextsequence"], before["nextsequence"])

    # The old signature cannot spend the release. A fresh request must start
    # at score zero even if the destination, amount and fee are identical.
    assert_equal(source.submitlip007transaction(scope, released, signed.hex())["status"], "invalid")
    sequence = before["nextsequence"]
    destination = b"\x00\x20" + bytes.fromhex(owner)
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), sequence, deadline, len(destination))
    terms += destination + struct.pack("<QQ", net, share)
    retry = hash256(b"LIP5/request" + reg + terms)
    assert retry != request
    fresh = sign_transaction(key, reg, sequence, 0, b"LIP5\x01\x07" + reg + terms)
    assert_equal(source.submitlip007transaction(scope, released, fresh.hex())["status"], "queued")
    retried = advance_sidechain(expired.hash)
    for node in (source, other):
        check_admission(node, scope, retried, "open", retry.hex())
    message = b"LIP5\x01\x05" + reg + b"\x01" + retry + terms + struct.pack("<QQ", net, share)
    proposal = framework.mine(deadline + 1, message=CScript([OP_RETURN, message]))
    for node in (source, other):
        new_tips = {**retried, "litecoin": proposal.hash}
        view = node.getlip007request(scope, new_tips, retry.hex())["projected"]
        assert_equal(view["phase"], "pending")
        assert_equal(view["reserved"], net + share)
        new_bid, = view["bundles"]
        assert new_bid != bid
        assert_equal(node.getlip005bundle(registration, new_bid, proposal.hash)["score"], 0)
        node.invalidateblock(expired.hash)
        assert_equal(node.getlip007info(scope)["tips"], tips)
        assert_equal(node.getlip005registration(registration, tips["litecoin"])["authorized"], bid)
        assert_equal(node.getlip007account(scope, tips, owner), before)
        check_admission(node, scope, tips, "blocked")


def check_unmatched_sync(framework, scope, owner, request, tips, now, args):
    """A peer can finish a download while no branch accounts for a live authorization."""
    from test_framework.lip007_reconnect import frame, message, receive

    node = framework.nodes[1]
    decision = tips["litecoin"]
    height = framework.nodes[0].getblockcount() - 1
    previous = framework.nodes[0].getblockhash(height)
    genesis = bytes.fromhex(GENESIS)
    body = bytes(4)
    target = "ff" * 31 + "7f"
    header = HEADER.pack(1, 0, bytes.fromhex(scope["registration"]), 1, genesis, height,
                         bytes.fromhex(previous)[::-1], now, bytes.fromhex(target),
                         hash256(b"LIP7/tx" + body), bytes.fromhex(owner), 0, 0)
    header = solve(header, 8, target)
    child = hash256(b"LIP7/id" + header)
    framework.log.info("Finish a peer download without a reservation for the live authorization")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(30)
        listener.listen(1)
        framework.start_node(1, args + [f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}"])
        node.setmocktime(now)
        with listener.accept()[0] as peer:
            peer.settimeout(30)
            peer.sendall(receive(peer, 134) + message(1, child))
            assert_equal(frame(peer, 2)[5:37], child)
            peer.sendall(message(3, genesis + struct.pack("<H", 1) + header))
            assert_equal(frame(peer, 4)[5:], child)
            peer.sendall(message(5, header + body))
            framework.wait_until(lambda: not node.getlip007info(scope)["syncing"])
            info = node.getlip007info(scope)
            assert not info["eligible"]
            assert_equal(info["tips"], {"litecoin": decision, "sidechain": None})
            assert_equal(info["heights"]["sidechain"], None)
            assert_equal(info["reference"], None)
            assert_equal(info["litecoinlag"], None)
            for rpc, params in (
                (node.getlip007account, (owner,)),
                (node.getlip007request, (request.hex(),)),
                (node.listlip007requests, (None, 64)),
                (node.submitlip007transaction, ("00",)),
                (node.getlip007job, (0, owner)),
            ):
                assert_raises_rpc_error(-28, "unavailable", rpc, scope, tips, *params)
            node.invalidateblock(decision)
            recovered = {"litecoin": previous, "sidechain": child.hex()}
            restored = node.getlip007info(scope)
            assert_equal(restored["tips"], recovered)
            assert_equal(restored["litecoinlag"], 0)
            assert_equal(node.getlip007account(scope, tips, owner)["status"], "stale")
            assert_equal(node.getlip007account(scope, recovered, owner)["reserved"], 0)
            node.reconsiderblock(decision)
            assert_equal(node.getlip007info(scope), info)
    framework.stop_node(1)


def check_owned_payout(node, address, txid, amount, confirmations):
    """A payout pays the recipient exactly once. The wallet never funds its miner fee."""
    node.syncwithvalidationinterfacequeue()
    value = Decimal(amount) / COIN
    tx = node.gettransaction(txid)
    assert_equal(tx["confirmations"], confirmations)
    assert_equal(tx["amount"], value)
    assert "fee" not in tx
    for entries in (tx["details"], [r for r in node.listtransactions() if r["txid"] == txid]):
        entry, = entries
        assert_equal(entry["category"], "receive")
        assert_equal(entry["address"], address)
        assert_equal(entry["amount"], value)
        assert "fee" not in entry
    row, = node.listwallettransactions(txid)
    assert_equal(row["amount"], value)
    assert_equal(row["net"], value)
    assert "fee" not in row
    assert_equal(node.getreceivedbyaddress(address, 1), value if confirmations else 0)


def check_litecoin_first_sync(framework, scope, owner, request, tips, phase):
    """Download from genesis after Litecoin already authorized or paid the request."""
    source, observer = framework.nodes[:2]
    registration = scope["registration"]
    now = source.getblockheader(tips["litecoin"])["time"]
    endpoint = f"127.0.0.1:{p2p_port(8)}"
    args = [node.extra_args + [f"-lip007registration={registration}"] for node in (source, observer)]
    expected = source.getlip007info(scope)
    assert_equal(expected["tips"], tips)
    account = source.getlip007account(scope, tips, owner)
    record = source.getlip007request(scope, tips, request.hex())
    assert_equal(record["phase"], phase)
    assert_equal(record["projected"]["phase"], phase)

    # Leave both Litecoin chainstates intact. Only the observer's scoped
    # sidechain history is set aside, while its process is stopped.
    framework.log.info("Download a fresh sidechain through an existing %s withdrawal", phase)
    framework.stop_node(1)
    history = Path(observer.datadir) / "sidechains" / scope["networkgenesis"] / registration
    history.rename(history.with_name("before-" + phase))
    if phase == "authorized":
        check_unmatched_sync(framework, scope, owner, request, tips, now, args[1])
        history.rename(history.with_name("unmatched"))
    framework.start_node(1, args[1] + [f"-lip007connect={endpoint}"])
    observer.setmocktime(now)
    waiting = observer.getlip007info(scope)
    assert waiting["syncing"] and not waiting["eligible"]
    assert_equal(waiting["tips"], {"litecoin": tips["litecoin"], "sidechain": None})
    assert_raises_rpc_error(-28, "unavailable", observer.getlip007account, scope, tips, owner)

    framework.restart_node(0, extra_args=args[0] + [f"-lip007bind={endpoint}"])
    source.setmocktime(now)
    framework.wait_until(lambda: observer.getlip007info(scope)["tips"] == tips, timeout=180)
    # Restart offline, so future submissions still have to validate independently.
    for i in (1, 0):
        framework.restart_node(i, extra_args=args[i])
        framework.nodes[i].setmocktime(now)
    for node in (source, observer):
        assert_equal(node.getlip007info(scope), expected)
        assert_equal(node.getlip007account(scope, tips, owner), account)
        assert_equal(node.getlip007request(scope, tips, request.hex()), record)
    # Equal selected block IDs commit to the same work history. Check both
    # nodes also derive the same next target and parent from that history.
    jobs = [node.getlip007job(scope, tips, 0, owner) for node in (source, observer)]
    for field in ("parent", "target", "height"):
        assert_equal(jobs[0][field], jobs[1][field])


def exercise_votes(framework, scope, tips, owner, key):
    """Carry signed withdrawals through two independent Litecoin chainstates."""
    drain = framework.options.wallet_drain or framework.options.retirement
    # The owner also mines the first withdrawal. In the two small-balance
    # cases its fee is the only reward left in escrow after settlement.
    reward = {"dust": 1000, "relay": 100000}.get(framework.options.retirement, 0)
    balance = 110 * COIN
    share = 1000000
    net = balance - share - reward if drain else 10 * COIN
    if reward:
        reward_height = framework.nodes[0].getlip007info(scope)["heights"]["sidechain"] + 1
    tips = withdrawal_round(framework, scope, tips, owner, key, balance, net, share,
                            sequence=0 if drain else 3, fee=reward if drain else 1234)
    if reward:
        final_share = reward // 10
        withdrawal_round(framework, scope, tips, owner, key, reward, reward - final_share, final_share,
                         sequence=1, fee=0, reward_height=reward_height)


def withdrawal_round(framework, scope, tips, owner, key, balance, net, share, *, sequence, fee, reward_height=None):
    last_reward = reward_height is not None
    source, other = framework.nodes[:2]
    registration = scope["registration"]
    reg = bytes.fromhex(registration)
    reference = source.getblockcount()
    drain = framework.options.wallet_drain or framework.options.retirement
    if framework.options.wallet_drain:
        recipient = source.getnewaddress(address_type="bech32")
        destination = bytes.fromhex(source.getaddressinfo(recipient)["scriptPubKey"])
    else:
        destination = b"\x00\x20" + bytes.fromhex(owner)
    terms = struct.pack("<32sQIB", bytes.fromhex(owner), sequence, reference, len(destination))
    terms += destination + struct.pack("<QQ", net, share)
    request = hash256(b"LIP5/request" + reg + terms)
    signed = sign_transaction(key, reg, sequence, fee, b"LIP5\x01\x07" + reg + terms)

    def advance_sidechain(litecoin_tip=None):
        nonlocal tips
        if litecoin_tip is not None:
            tips = {**tips, "litecoin": litecoin_tip}
        job = source.getlip007job(scope, tips, 0, owner if drain else framework.reward)
        header = solve(bytes.fromhex(job["header"]), 8, job["target"])
        result = source.submitlip007work(scope, job["jobid"], header[-8:].hex())
        assert_equal(result["status"], "accepted")
        replay = other.submitlip007block(scope, header.hex() + job["body"])
        assert_equal(replay["status"], "accepted")
        tips = result["tips"]
        assert_equal(replay["tips"], tips)
        return tips

    if last_reward:
        # Both authorization and settlement have advanced the sidechain.
        # Test admission for b+99 and b+100 from their actual parent heights.
        framework.log.info("Mature the final %d-litoshi reward during retirement", balance)
        height = source.getlip007info(scope)["heights"]["sidechain"]
        for _ in range(height, reward_height + 98):
            advance_sidechain()
        assert_equal(source.getlip007info(scope)["heights"]["sidechain"], reward_height + 98)
        assert_equal(source.submitlip007transaction(scope, tips, signed.hex())["status"], "invalid")
        advance_sidechain()
        for node in (source, other):
            account = node.getlip007account(scope, tips, owner)
            assert_equal((account["spendable"], account["immature"], account["reserved"]), (0, balance, 0))

    assert_equal(source.submitlip007transaction(scope, tips, signed.hex())["status"], "queued")
    advance_sidechain()
    if last_reward:
        for node in (source, other):
            assert_equal(node.getlip007info(scope)["heights"]["sidechain"], reward_height + 100)
            account = node.getlip007account(scope, tips, owner)
            assert_equal((account["spendable"], account["immature"], account["reserved"]), (0, 0, balance))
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
    next_score = 2
    if framework.options.retirement and not last_reward:
        next_score = exercise_retirement_votes(framework, scope, reference, support, owner)
    for score in range(next_score, 52601):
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
        check_admission(node, scope, tips, "blocked")

    # Commit the authorization so rolling back only the payment retains the hold.
    advance_sidechain()
    if framework.options.wallet_drain:
        check_litecoin_first_sync(framework, scope, owner, request, tips, "authorized")
    payout_height = reference + 52602
    if not drain:
        framework.log.info("Reach the final execution height and fork between expiry and payment")
        payout_height += 8063
        for height in range(reference + 52602, payout_height):
            last = framework.mine(height)
        authorized = {**tips, "litecoin": last.hash}
        exercise_expiry(framework, scope, owner, key, authorized, advance_sidechain, request, signed, bid, net, share)
        tips = authorized
    authorized = tips
    framework.log.info("Settle the approved amount and fee, then roll back and replay the payout")
    payout = source.createlip005payout(registration, bid, authorized["litecoin"])
    assert_equal(other.createlip005payout(registration, bid, authorized["litecoin"]), payout)
    assert_equal(payout["fee"], share)
    remaining = balance - net - share
    assert_equal(payout["vaultbalanceafter"], remaining)
    # A full drain has no change output. The same approved fee can then
    # exceed the default RPC rate limit. Cap this submission at the exact
    # approved fee, rounded up to the next litoshi per kilobyte.
    vsize = source.decoderawtransaction(payout["hex"])["vsize"]
    max_rate = Decimal((share * 1000 + vsize - 1) // vsize) / COIN
    instructions = None
    if last_reward and framework.options.retirement == "dust":
        framework.log.info("Include the 900-litoshi dust payout directly in a miner template")
        verdict = source.testmempoolaccept([payout["hex"]])[0]
        assert_equal(verdict["reject-reason"], "dust")
        txid = source.decoderawtransaction(payout["hex"])["txid"]
        assert txid not in source.getrawmempool()
        instructions = {"tip": tips["litecoin"], "scripts": [], "payouts": [{"id": registration, "bundle": bid}]}
    else:
        if last_reward:
            framework.log.info("Relay the final 90,000-litoshi payout with its approved 10,000-litoshi fee")
            assert source.testmempoolaccept([payout["hex"]])[0]["allowed"]
        txid = source.sendrawtransaction(payout["hex"], max_rate)
        assert txid in source.getrawmempool()
    # The combined template must include the exact payout once in both cases.
    combined = source.getlip007job(scope, tips, 1, owner)
    aux_proof(source, combined, payout={**payout, "bundle": bid, "txid": txid})
    for node in (source, other):
        check_admission(node, scope, authorized, "blocked")
    paid = framework.mine(payout_height, job=instructions)
    assert_equal(paid.vtx[1].hash, txid)
    tips = {**tips, "litecoin": paid.hash}
    for node in (source, other):
        if framework.options.retirement and remaining == 0:
            assert_equal(node.getlip005info()["slots"][7], None)
            assert_equal(node.getlip007info(scope)["state"], "retired")
            check_admission(node, scope, tips, "blocked")
        else:
            state = node.getlip005registration(registration, paid.hash)
            assert_equal(state["vaultbalance"], remaining)
            assert_equal(state["authorized"], None)
            check_admission(node, scope, tips, "open")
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

    if framework.options.wallet_drain:
        check_owned_payout(source, recipient, txid, net, 1)
        check_litecoin_first_sync(framework, scope, owner, request, tips, "paid")
        check_owned_payout(source, recipient, txid, net, 1)
        source.invalidateblock(paid.hash)
        check_owned_payout(source, recipient, txid, net, 0)
        source.reconsiderblock(paid.hash)
        check_owned_payout(source, recipient, txid, net, 1)
        assert_equal(source.getlip007info(scope)["tips"], tips)
    if framework.options.retirement:
        if remaining:
            for node in (source, other):
                assert_equal(node.getlip007info(scope)["state"], "retiring")
                assert_equal(node.getlip007account(scope, tips, owner)["immature"], remaining)
            return tips
        exercise_slot_reuse(framework, scope, owner, paid, authorized, tips, advance_sidechain, balance)
        return
    other.invalidateblock(paid.hash)
    assert_equal(other.getlip005registration(registration, authorized["litecoin"])["vaultbalance"], balance)
    assert_equal(other.getlip007info(scope)["tips"], authorized)
    assert_equal(other.getlip007account(scope, authorized, owner)["reserved"], net + share)
    check_admission(other, scope, authorized, "blocked")
    other.reconsiderblock(paid.hash)
    assert_equal(other.getlip005registration(registration, paid.hash)["vaultbalance"], remaining)
    assert_equal(other.getlip007info(scope)["tips"], tips)
    assert_equal(other.getlip007account(scope, tips, owner)["reserved"], 0)
    check_admission(other, scope, tips, "open")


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

    # The AuxPoW child still commits to the original Litecoin reference.
    assert_equal(source.getlip007info(scope)["litecoinlag"], 23)
    queue(transfer, 0)
    conflict = sign_transaction(key, reg, 0, fee + 1, action)
    assert_equal(source.submitlip007transaction(scope, tips, conflict.hex())["status"], "conflict")
    mine_child(3, transfer)
    assert_equal(source.getlip007info(scope)["litecoinlag"], 0)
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
        assert_equal(node.getlip005registration(scope["registration"], tips["litecoin"])["vaultbalance"], escrow)
    return tips
