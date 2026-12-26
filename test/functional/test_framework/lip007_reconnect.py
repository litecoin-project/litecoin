# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Interrupt a two-way LIP007 initial download between complete blocks."""

import socket
import struct

from test_framework.util import assert_equal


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


def exchange(left, right, kind, *, forward=True):
    """Advance the two real transports by exactly one frame each."""
    def frame(peer):
        prefix = receive(peer, 5)
        code, size = struct.unpack("<BI", prefix)
        assert_equal(code, kind)
        assert size <= 4_000_000
        return prefix + receive(peer, size)

    first, second = frame(left), frame(right)
    if forward:
        left.sendall(second)
        right.sendall(first)
    return first[5:], second[5:]


def exercise_reconnect(framework, scope):
    from test_framework.lip007 import solve

    framework.log.info("Resume two interrupted LIP007 downloads without publishing partial tips")
    nodes = framework.nodes[:2]
    common = nodes[0].getlip007info(scope)["tips"]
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
            framework.restart_node(index, extra_args=args)
            nodes[index].setmocktime(now)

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
                assert_equal(node.getlip007info(scope)["tips"], {**common, "sidechain": winner.hex()})
