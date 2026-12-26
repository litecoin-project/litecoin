# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Exercise LIP007 initial download, reconnection and alternate sources."""

import socket
import struct
from pathlib import Path

from test_framework.messages import hash256
from test_framework.util import assert_equal, assert_raises_rpc_error, p2p_port


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        assert chunk, "LIP007 peer disconnected during download"
        data.extend(chunk)
    return bytes(data)


def handshake(left, right):
    for peer in (left, right):
        peer.settimeout(30)
    first, second = receive(left, 134), receive(right, 134)
    assert_equal(first, second)
    left.sendall(second)
    right.sendall(first)


def frame(peer, kind):
    prefix = receive(peer, 5)
    code, size = struct.unpack("<BI", prefix)
    assert_equal(code, kind)
    assert size <= 4_000_000
    return prefix + receive(peer, size)


def message(kind, payload):
    return struct.pack("<BI", kind, len(payload)) + payload


def announce_known_tip(peer, tip):
    """The GETBLOCK reply establishes that the preceding TIP was processed."""
    peer.sendall(receive(peer, 134))
    assert_equal(frame(peer, 1)[5:], tip)
    peer.sendall(message(1, tip) + message(4, tip))
    assert_equal(hash256(b"LIP7/id" + frame(peer, 5)[5:5 + 227]), tip)


def exchange(left, right, kind, *, forward=True):
    """Advance the two real transports by exactly one frame each."""
    first, second = frame(left, kind), frame(right, kind)
    if forward:
        left.sendall(second)
        right.sendall(first)
    return first[5:], second[5:]


def exercise_deferred_handoff(framework, scope, now, first, second):
    """Resume when the source disconnects or changes its selected branch."""
    from test_framework.lip007 import GENESIS, HEADER

    node = framework.nodes[1]
    parent = bytes.fromhex(node.getlip007info(scope)["tips"]["sidechain"])
    initial = parent.hex() == GENESIS
    first_id, target = (hash256(b"LIP7/id" + block[:HEADER.size]) for block in (first, second))
    args = node.extra_args + [f"-lip007registration={scope['registration']}"]
    inbound = ("127.0.0.1", p2p_port(7))

    def check_waiting(peer):
        # The reply proves a full poll at the frozen time. A premature
        # GETBLOCK or GETHEADERS would arrive before this MISSING response.
        peer.sendall(message(4, first_id))
        assert_equal(frame(peer, 9)[5:], b"\x04" + first_id)

    def start_download(source):
        source.sendall(message(1, target))
        assert_equal(frame(source, 2)[5:37], target)
        source.sendall(message(3, parent + struct.pack("<H", 2) + first[:HEADER.size] + second[:HEADER.size]))
        assert_equal(frame(source, 4)[5:], first_id)
        source.sendall(message(5, first))
        check_waiting(source)
        assert_equal(node.getlip007info(scope)["syncing"], initial)

    def finish_download(survivor):
        node.setmocktime(now + 1)
        if not initial:
            assert_equal(frame(survivor, 1)[5:], first_id)
        request = frame(survivor, 2)[5:]
        assert_equal(request[:32], target)
        assert_equal(request[33:65], first_id)
        assert_equal(node.getlip007info(scope)["syncing"], initial)
        survivor.sendall(message(3, first_id + struct.pack("<H", 1) + second[:HEADER.size]))
        assert_equal(frame(survivor, 4)[5:], target)
        node.setmocktime(now + 31)
        survivor.sendall(message(5, second))
        assert_equal(frame(survivor, 1)[5:], target)
        assert_equal(node.getlip007info(scope)["tips"]["sidechain"], target.hex())
        assert not node.getlip007info(scope)["syncing"]

    def connect_backup(peer, announcement):
        peer.sendall(receive(peer, 134))
        if not initial:
            assert_equal(frame(peer, 1)[5:], parent)
        peer.sendall(message(1, announcement))
        check_waiting(peer)

    if initial:
        def check_genesis_work(source):
            info = node.getlip007info(scope)
            assert info["eligible"]
            assert_equal(info["tips"]["sidechain"], GENESIS)

            # Recreate the first native job while its timestamp is current.
            # Submit the nonce only after the peer has supplied the block.
            node.setmocktime(now + 7201)
            body = first[HEADER.size:]
            payment = body[8:]
            assert_equal(struct.unpack("<II", body[:8]), (1, len(payment)))
            queued = node.submitlip007transaction(scope, info["tips"], payment.hex())
            assert_equal(queued["status"], "queued")
            assert_equal(frame(source, 6)[5:].hex(), queued["txid"])
            job = node.getlip007job(scope, info["tips"], 0, framework.reward)
            assert_equal(bytes.fromhex(job["header"])[:-8], first[:HEADER.size - 8])
            assert_equal(bytes.fromhex(job["body"]), body)
            node.setmocktime(now)
            source.sendall(message(1, first_id))
            assert_equal(frame(source, 2)[5:37], first_id)
            source.sendall(message(3, parent + struct.pack("<H", 1) + first[:HEADER.size]))
            assert_equal(frame(source, 4)[5:], first_id)
            source.sendall(message(5, first))
            check_waiting(source)
            assert_equal(node.getlip007info(scope), info)
            assert_equal(node.getlip007job(scope, info["tips"], 0, framework.reward)["body"], job["body"])
            nonce = first[HEADER.size - 8:HEADER.size]
            assert_equal(node.submitlip007work(scope, job["jobid"], nonce.hex())["status"], "deferred")

        framework.log.info("Keep listener-only genesis, queued payment and work on the first inbound TIP")
        framework.restart_node(1, extra_args=args + [f"-lip007bind={inbound[0]}:{inbound[1]}"])
        with socket.create_connection(inbound, timeout=30) as source:
            source.sendall(receive(source, 134))
            assert_equal(frame(source, 1)[5:], parent)
            # No configured upstream and no prior remote TIP at genesis.
            check_genesis_work(source)

        framework.log.info("Keep synchronized genesis, queued payment and work during first-child deferral")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(30)
            listener.listen(1)
            framework.restart_node(1, extra_args=args + [f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}"])
            with listener.accept()[0] as source:
                source.settimeout(30)
                source.sendall(receive(source, 134))
                assert_equal(frame(source, 1)[5:], parent)
                source.sendall(message(1, parent))
                framework.wait_until(lambda: not node.getlip007info(scope)["syncing"], timeout=30)
                check_genesis_work(source)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(30)
        listener.listen(1)
        framework.restart_node(1, extra_args=args + [
            f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}",
            f"-lip007bind={inbound[0]}:{inbound[1]}",
        ])
        node.setmocktime(now)
        with listener.accept()[0] as source, socket.create_connection(inbound, timeout=30) as backup:
            listener.close()  # The original source cannot reconnect.
            source.settimeout(30)
            source.sendall(receive(source, 134))
            assert_equal(frame(source, 1)[5:], parent)
            if not initial:
                # Complete initial sync first. No saved initial target can
                # restart this download if the handoff loses the branch.
                source.sendall(message(1, parent))
                framework.wait_until(lambda: not node.getlip007info(scope)["syncing"], timeout=30)

            connect_backup(backup, parent)
            start_download(source)

            source.shutdown(socket.SHUT_WR)
            assert_equal(source.recv(1), b"")
            check_waiting(backup)
            with socket.create_connection(inbound, timeout=30) as replacement:
                # Advertising the unfinished branch cannot bypass the wait,
                # even when this replacement becomes the only surviving peer.
                connect_backup(replacement, target)
                survivor, departing = (backup, replacement) if initial else (replacement, backup)
                departing.shutdown(socket.SHUT_WR)
                assert_equal(departing.recv(1), b"")
                check_waiting(survivor)

                finish_download(survivor)

    def check_branch_switch(backup_action):
        framework.log.info("Switch branches during deferral with a second upstream (%s)", backup_action)
        # Start each two-upstream case at genesis with a separate journal.
        framework.stop_node(1)
        history = Path(node.datadir) / "sidechains" / scope["networkgenesis"] / scope["registration"]
        history.rename(history.with_name(f"before-switch-{backup_action}"))
        with socket.socket() as primary, socket.socket() as alternate:
            endpoints = []
            for listener in (primary, alternate):
                listener.bind(("127.0.0.1", 0))
                listener.settimeout(30)
                listener.listen(1)
                endpoints.append(f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}")
            framework.start_node(1, args + endpoints)
            node.setmocktime(now)
            with primary.accept()[0] as source, alternate.accept()[0] as backup:
                handshake(source, backup)
                for peer in (source, backup):
                    assert_equal(frame(peer, 1)[5:], parent)
                start_download(source)
                backup.sendall(message(1, target))
                check_waiting(backup)
                source.sendall(message(1, parent))
                check_waiting(source)
                check_waiting(backup)
                assert node.getlip007info(scope)["syncing"]

                if backup_action == "withdraw":
                    # Explicitly withdrawing the last TIP releases the old
                    # target. Validation of the queued child is independent.
                    backup.sendall(message(1, parent))
                    for peer in (source, backup):
                        assert_equal(frame(peer, 1)[5:], parent)
                    assert not node.getlip007info(scope)["syncing"]
                    node.setmocktime(now + 1)
                    for peer in (source, backup):
                        assert_equal(frame(peer, 1)[5:], first_id)
                        peer.sendall(message(4, first_id))
                        assert_equal(frame(peer, 5)[5:], first)
                    return

                if backup_action in ("offline", "reconnect"):
                    # Retain the deferred child across EOF even if no
                    # original advertiser is left.
                    if backup_action == "offline":
                        alternate.close()
                    backup.shutdown(socket.SHUT_WR)
                    assert_equal(backup.recv(1), b"")
                    check_waiting(source)
                    assert node.getlip007info(scope)["syncing"]
                    if backup_action == "offline":
                        # A peer can still serve history off its selected branch.
                        finish_download(source)
                        return
                    with alternate.accept()[0] as replacement:
                        replacement.settimeout(30)
                        connect_backup(replacement, target)
                        check_waiting(source)
                        finish_download(replacement)
                else:
                    # Stay connected and resume without repeating the TIP.
                    finish_download(backup)
                assert_equal(frame(source, 1)[5:], target)

    if initial:
        for action in ("stay", "withdraw", "reconnect", "offline"):
            check_branch_switch(action)

    framework.restart_node(1, extra_args=args)
    node.setmocktime(now + 31)


def exercise_reconnect(framework, scope, owner, key):
    from test_framework.lip007 import sign_transaction, solve

    framework.log.info("Resume two interrupted LIP007 downloads without publishing partial tips")
    nodes = framework.nodes[:2]
    common = nodes[0].getlip007info(scope)["tips"]
    sequence = nodes[0].getlip007account(scope, common, owner)["nextsequence"]
    action = struct.pack("<B32sQ", 0, bytes.fromhex(framework.recipient), 7000)
    signed = sign_transaction(key, bytes.fromhex(scope["registration"]), sequence, 1234, action)
    txid = hash256(b"LIP7/regtest/tx" + signed)
    now = nodes[0].getblockheader(common["litecoin"])["time"]
    branches = []
    for index, node in enumerate(nodes):
        node.setmocktime(now)
        tips = node.getlip007info(scope)["tips"]
        assert_equal(tips, common)
        ids = []
        for _ in range(2):
            job = node.getlip007job(scope, tips, 0, f"{index + 1:02x}" * 32)
            solved = solve(bytes.fromhex(job["header"]), 8, job["target"])
            result = node.submitlip007work(scope, job["jobid"], solved[-8:].hex())
            assert_equal(result["status"], "accepted")
            ids.append(bytes.fromhex(result["child"]))
            tips = result["tips"]
        branches.append(ids)
    first, second = branches
    assert first[0] != second[0]
    inbound = ("127.0.0.1", p2p_port(8))

    def check_syncing():
        for node in nodes:
            info = node.getlip007info(scope)
            assert info["syncing"] and not info["eligible"]
            assert_equal(info["tips"]["sidechain"], None)

    with socket.socket() as a, socket.socket() as b:
        for index, listener in enumerate((a, b)):
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(30)
            listener.listen(1)
            args = nodes[index].extra_args + [
                f"-lip007registration={scope['registration']}",
                f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}",
            ]
            if index == 0:
                args.append(f"-lip007bind={inbound[0]}:{inbound[1]}")
            framework.restart_node(index, extra_args=args)
            nodes[index].setmocktime(now)

        framework.log.info("Keep mining unavailable until a configured outbound peer announces its tip")
        with socket.create_connection(inbound, timeout=30) as source:
            source.sendall(receive(source, 134))
            # GETBLOCK replies establish that the preceding frames were
            # processed. A TIP or GETTX before either reply is premature.
            source.sendall(message(1, first[1]) + message(6, txid) + message(4, first[1]))
            assert_equal(hash256(b"LIP7/id" + frame(source, 5)[5:5 + 227]), first[1])
            source.sendall(message(4, first[0]))
            assert_equal(hash256(b"LIP7/id" + frame(source, 5)[5:5 + 227]), first[0])
            check_syncing()
            assert_raises_rpc_error(-28, "unavailable", nodes[0].getlip007job, scope,
                                    {**common, "sidechain": first[1].hex()}, 0, "01" * 32)

        with a.accept()[0] as left, b.accept()[0] as right:
            handshake(left, right)
            assert_equal(exchange(left, right, 1), (first[1], second[1]))
            exchange(left, right, 2)
            exchange(left, right, 3)
            assert_equal(exchange(left, right, 4), (second[0], first[0]))
            exchange(left, right, 5)
            assert_equal(exchange(left, right, 4, forward=False), (second[1], first[1]))
            check_syncing()

        with a.accept()[0] as left, b.accept()[0] as right:
            check_syncing()
            handshake(left, right)
            # Each side is withholding TIP. Resume GETHEADERS independently,
            # retaining validated blocks and discarding connection-local requests.
            requests = exchange(left, right, 2)
            assert_equal(tuple(r[:32] for r in requests), (second[1], first[1]))
            exchange(left, right, 3)
            assert_equal(exchange(left, right, 4), (second[1], first[1]))
            check_syncing()
            exchange(left, right, 5)
            winner = min(first[1], second[1])
            assert_equal(exchange(left, right, 1), (winner, winner))
            for node in nodes:
                info = node.getlip007info(scope)
                assert info["eligible"] and not info["syncing"]
                assert_equal(info["tips"], {**common, "sidechain": winner.hex()})

            framework.log.info("Discard the old peer session when the activation block disconnects")
            node = nodes[0]
            activation = node.getlip005registration(scope["registration"], common["litecoin"])["activation"]
            depth = node.getblockcount() - node.getblockheader(activation)["height"] + 1
            node.invalidateblock(activation)
            node.reconsiderblock(common["litecoin"])
            assert_equal(node.getbestblockhash(), common["litecoin"])
            # Invalidation disconnects one Litecoin block at a time. A worker
            # can announce a still-eligible ancestor before reaching activation.
            # Drain only those TIP frames, then require closure of this session.
            try:
                for _ in range(depth + 1):
                    kind = left.recv(1)
                    if not kind:
                        break
                    assert_equal(kind, b"\x01")
                    assert_equal(receive(left, 4), struct.pack("<I", 32))
                    receive(left, 32)
                else:
                    raise AssertionError("Old LIP007 session stayed open across activation rollback")
            except ConnectionResetError:
                pass
            info = node.getlip007info(scope)
            assert info["syncing"] and not info["eligible"]
            assert_equal(info["tips"]["sidechain"], None)
            with a.accept()[0] as fresh:
                fresh.settimeout(30)
                fresh.sendall(receive(fresh, 134))
                tip = struct.pack("<BI", 1, 32) + winner
                assert_equal(receive(fresh, len(tip)), tip)
                fresh.sendall(tip)
                framework.wait_until(lambda: node.getlip007info(scope)["eligible"], timeout=30)
                tips = {**common, "sidechain": winner.hex()}
                assert_equal(node.getlip007info(scope)["tips"], tips)

                framework.log.info("Retry a missing child through an existing peer without a new announcement")
                with socket.create_connection(inbound, timeout=30) as alternate:
                    announce_known_tip(alternate, winner)
                    job = node.getlip007job(scope, tips, 0, "03" * 32)
                    header = solve(bytes.fromhex(job["header"]), 8, job["target"])
                    child = hash256(b"LIP7/id" + header)
                    fresh.sendall(message(1, child))
                    assert_equal(frame(fresh, 2)[5:37], child)
                    fresh.sendall(message(3, winner + struct.pack("<H", 1) + header))
                    assert_equal(frame(fresh, 4)[5:], child)
                    fresh.sendall(message(9, b"\x04" + child))
                    assert_equal(frame(alternate, 4)[5:], child)
                    assert_equal(node.getlip007info(scope)["tips"], tips)
                    alternate.sendall(message(5, header + bytes.fromhex(job["body"])))
                    assert_equal(frame(fresh, 1)[5:], child)
                    assert_equal(frame(alternate, 1)[5:], child)
                    tips = {**tips, "sidechain": child.hex()}
                    assert_equal(node.getlip007info(scope)["tips"], tips)

                    framework.log.info("Retry a missing transaction without a second inventory announcement")
                    assert_equal(node.getlip007account(scope, tips, owner)["queued"], None)
                    fresh.sendall(message(6, txid))
                    assert_equal(frame(fresh, 7)[5:], txid)
                    fresh.sendall(message(9, b"\x07" + txid))
                    assert_equal(frame(alternate, 7)[5:], txid)
                    alternate.sendall(message(8, signed) + message(4, child))
                    assert_equal(hash256(b"LIP7/id" + frame(alternate, 5)[5:5 + 227]), child)
                    assert_equal(node.getlip007account(scope, tips, owner)["queued"],
                                 {"sequence": sequence, "txid": txid.hex()})
