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


def check_queued_transaction_retry(framework, scope, tips, owner, signed, txid):
    """Lose a busy peer after queueing a retry but before sending GETTX."""
    framework.log.info("Retry a queued Vault-out request when its alternate disconnects")
    node = framework.nodes[0]
    port = p2p_port(8)
    args = [*node.extra_args, f"-lip007registration={scope['registration']}"]
    framework.restart_node(0, extra_args=[*args, f"-lip007bind=127.0.0.1:{port}"])
    node.setmocktime(node.getblockheader(tips["litecoin"])["time"])
    assert_equal(node.getlip007info(scope)["tips"], tips)
    tip = bytes.fromhex(tips["sidechain"])

    def connect():
        peer = socket.create_connection(("127.0.0.1", port), timeout=10)
        announce_known_tip(peer, tip)
        return peer

    with connect() as first, connect() as busy, connect() as idle:
        # Keep the second peer occupied with an unrelated request.
        other = hash256(b"unrelated inventory")
        busy.sendall(message(6, other))
        assert_equal(frame(busy, 7)[5:], other)
        first.sendall(message(6, txid))
        assert_equal(frame(first, 7)[5:], txid)
        first.sendall(message(9, b"\x07" + txid) + message(4, tip))
        frame(first, 5)
        # Wait for the node to process the handoff before closing the peer.
        busy.sendall(message(4, tip))
        frame(busy, 5)
        busy.close()
        assert_equal(frame(first, 7)[5:], other)
        assert_equal(frame(idle, 7)[5:], txid)
        # A second request for this ID would precede the block reply.
        idle.sendall(message(8, signed) + message(4, tip))
        frame(idle, 5)
        assert_equal(node.getlip007account(scope, tips, owner)["queued"], {"sequence": 0, "txid": txid.hex()})
    framework.restart_node(0, extra_args=args)
    node.setmocktime(node.getblockheader(tips["litecoin"])["time"])


def check_parent_retry(framework, registration):
    """Test both peer cooldowns and a handoff blocked on a displaced Litecoin reference."""
    from test_framework.lip007 import GENESIS, HEADER, solve

    node, other = framework.nodes
    scope = {"networkgenesis": bytes.fromhex(node.getblockhash(0))[::-1].hex(), "registration": registration}
    port = p2p_port(8)
    args = [*node.extra_args, f"-lip007registration={registration}", f"-lip007bind=127.0.0.1:{port}"]
    height = node.getblockcount()
    tip = node.getbestblockhash()
    now = node.getblockheader(tip)["time"]
    future = framework.mine(height + 1)
    node.invalidateblock(future.hash)
    genesis = bytes.fromhex(GENESIS)
    body = bytes(4)
    target = "ff" * 31 + "7f"

    def block(index, parent, ref_height, ref_hash, miner, timestamp=None):
        header = HEADER.pack(1, 0, bytes.fromhex(registration), index, parent, ref_height,
                             bytes.fromhex(ref_hash)[::-1], timestamp or 60 * index, bytes.fromhex(target),
                             hash256(b"LIP7/tx" + body), bytes([miner]) * 32, 0, 0)
        solved = solve(header, 8, target)
        return hash256(b"LIP7/id" + solved), solved

    parent_id, parent = block(1, genesis, height, tip, 1)
    child_id, child = block(2, parent_id, height, tip, 2)
    alternate_id, alternate = block(1, genesis, height + 1, future.hash, 3)

    def start(*, save_as=None):
        framework.stop_node(0)
        if save_as:
            history = Path(node.datadir) / "sidechains" / scope["networkgenesis"] / registration
            history.rename(history.with_name(save_as))
        framework.start_node(0, extra_args=args)
        node.setmocktime(now)
        assert_equal(node.getlip007info(scope)["tips"]["sidechain"], GENESIS)

    def barrier(peer):
        # A GETBLOCK for genesis elicits MISSING. Any earlier GETHEADERS
        # request would arrive ahead of this reply.
        peer.sendall(message(4, genesis))
        assert_equal(frame(peer, 9)[5:], b"\x04" + genesis)

    def connect(selected=genesis):
        peer = socket.create_connection(("127.0.0.1", port), timeout=30)
        peer.sendall(receive(peer, 134))
        assert_equal(frame(peer, 1)[5:], selected)
        peer.sendall(message(1, selected))
        barrier(peer)
        return peer

    def missing(peer):
        assert_equal(frame(peer, 2)[5:37], parent_id)
        peer.sendall(message(9, b"\x02" + parent_id))
        barrier(peer)

    framework.log.info("Respect each parent's per-peer cooldown across handoffs")
    start()
    with connect() as first, connect() as second:
        assert_equal(node.submitlip007block(scope, (child + body).hex())["status"], "deferred")
        missing(first)
        # Hold the second reply for 50 seconds. Only the first peer may
        # be queried again at t=61, even if it immediately reports MISSING.
        assert_equal(frame(second, 2)[5:37], parent_id)
        node.setmocktime(now + 50)
        second.sendall(message(9, b"\x02" + parent_id))
        barrier(second)
        node.setmocktime(now + 61)
        missing(first)
        barrier(second)
        node.setmocktime(now + 109)
        barrier(second)
        node.setmocktime(now + 110)
        assert_equal(frame(second, 2)[5:37], parent_id)

    framework.log.info("Respect a missing parent's timer when a sibling branch shares the same block")
    start()
    sibling_id, sibling = block(2, parent_id, height, tip, 6)
    with connect() as peer:
        assert_equal(node.submitlip007block(scope, (child + body).hex())["status"], "deferred")
        missing(peer)
        node.setmocktime(now + 1)
        peer.sendall(message(1, sibling_id))
        assert_equal(frame(peer, 2)[5:37], sibling_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 2) + parent + sibling))
        # The new target can fetch headers, but the first block on this
        # page is still the same missing parent. Keep the pending page.
        barrier(peer)
        node.setmocktime(now + 59)
        barrier(peer)
        node.setmocktime(now + 60)
        assert_equal(frame(peer, 4)[5:], parent_id)
        # A miss on the intermediate GETBLOCK must retain the page. With
        # only one peer there is no second announcement to restart it.
        peer.sendall(message(9, b"\x04" + parent_id))
        barrier(peer)
        node.setmocktime(now + 119)
        barrier(peer)
        node.setmocktime(now + 120)
        assert_equal(frame(peer, 4)[5:], parent_id)
        # Another miss cannot indefinitely block a new unrelated branch.
        peer.sendall(message(9, b"\x04" + parent_id) + message(1, alternate_id))
        assert_equal(frame(peer, 2)[5:37], alternate_id)

    framework.log.info("Keep an alternate's cooldown when its own target becomes a sibling's ancestor")
    start()
    with connect() as source, connect() as backup:
        source.sendall(message(1, sibling_id))
        assert_equal(frame(source, 2)[5:37], sibling_id)
        source.sendall(message(3, genesis + struct.pack("<H", 2) + parent + sibling))
        assert_equal(frame(source, 4)[5:], parent_id)
        # The backup first misses its own TIP, without a locally deferred child.
        backup.sendall(message(1, parent_id))
        assert_equal(frame(backup, 2)[5:37], parent_id)
        backup.sendall(message(3, genesis + struct.pack("<H", 1) + parent))
        assert_equal(frame(backup, 4)[5:], parent_id)
        backup.sendall(message(9, b"\x04" + parent_id))
        barrier(backup)
        # Stagger the misses so only the backup is eligible at t=60.
        node.setmocktime(now + 1)
        source.sendall(message(9, b"\x04" + parent_id))
        barrier(source)
        barrier(backup)
        node.setmocktime(now + 59)
        barrier(backup)
        node.setmocktime(now + 60)
        assert_equal(frame(backup, 4)[5:], parent_id)

    framework.log.info("Keep the missing grandparent's cooldown across sibling header pages")
    start()
    _, grandchild = block(3, child_id, height, tip, 7)
    with connect() as peer:
        # The deferred grandchild names only child_id. The failed request
        # is for a deeper ancestor shared with a different advertised fork.
        assert_equal(node.submitlip007block(scope, (grandchild + body).hex())["status"], "deferred")
        assert_equal(frame(peer, 2)[5:37], child_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 2) + parent + child))
        assert_equal(frame(peer, 4)[5:], parent_id)
        peer.sendall(message(9, b"\x04" + parent_id))
        barrier(peer)
        node.setmocktime(now + 1)
        peer.sendall(message(1, sibling_id))
        assert_equal(frame(peer, 2)[5:37], sibling_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 2) + parent + sibling))
        barrier(peer)
        node.setmocktime(now + 59)
        barrier(peer)
        node.setmocktime(now + 60)
        assert_equal(frame(peer, 4)[5:], parent_id)

    framework.log.info("Keep the branch cooldown when a new TIP leaves an RPC grandchild waiting")
    start()
    with connect() as peer:
        peer.sendall(message(1, child_id))
        assert_equal(frame(peer, 2)[5:37], child_id)
        assert_equal(node.submitlip007block(scope, (grandchild + body).hex())["status"], "deferred")
        peer.sendall(message(3, genesis + struct.pack("<H", 2) + parent + child))
        assert_equal(frame(peer, 4)[5:], parent_id)
        peer.sendall(message(9, b"\x04" + parent_id))
        barrier(peer)
        # The page is superseded, but the grandchild still needs child_id.
        node.setmocktime(now + 1)
        peer.sendall(message(1, genesis))
        barrier(peer)
        node.setmocktime(now + 59)
        barrier(peer)
        node.setmocktime(now + 60)
        assert_equal(frame(peer, 2)[5:37], child_id)

    framework.log.info("Retry an announced ancestor after cooldown without a deferred child")
    start()
    with connect() as peer:
        peer.sendall(message(1, sibling_id))
        assert_equal(frame(peer, 2)[5:37], sibling_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 2) + parent + sibling))
        assert_equal(frame(peer, 4)[5:], parent_id)
        peer.sendall(message(9, b"\x04" + parent_id))
        barrier(peer)
        node.setmocktime(now + 1)
        peer.sendall(message(1, parent_id))
        barrier(peer)
        node.setmocktime(now + 59)
        barrier(peer)
        node.setmocktime(now + 60)
        assert_equal(frame(peer, 2)[5:37], parent_id)

    def defer_alternate(peer):
        peer.sendall(message(1, alternate_id))
        assert_equal(frame(peer, 2)[5:37], alternate_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 1) + alternate))
        assert_equal(frame(peer, 4)[5:], alternate_id)
        peer.sendall(message(5, alternate + body))
        barrier(peer)

    def serve_parent(peer):
        assert_equal(frame(peer, 2)[5:37], parent_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 1) + parent))
        assert_equal(frame(peer, 4)[5:], parent_id)
        peer.sendall(message(5, parent + body))

    future_id, future_parent = block(1, genesis, height, tip, 15, now + 7201)
    branch, suffix = block(2, future_id, height, tip, 16, now + 7202)
    start()
    for action in ("withdraw", "retain"):
        framework.log.info("Switch TIP while an alternate holds a deferred parent (%s)", action)
        with connect() as source, connect() as backup:
            source.sendall(message(1, branch))
            assert_equal(frame(source, 2)[5:37], branch)
            source.sendall(message(3, genesis + struct.pack("<H", 2) + future_parent + suffix))
            assert_equal(frame(source, 4)[5:], future_id)
            source.sendall(message(9, b"\x04" + future_id))
            assert_equal(frame(backup, 4)[5:], future_id)
            backup.sendall(message(5, future_parent + body))
            barrier(backup)
            if action == "retain":
                # Serving the block alone does not advertise the branch.
                backup.sendall(message(1, branch))
                barrier(backup)
            source.sendall(message(1, genesis))
            barrier(source)
            assert_equal(node.getlip007info(scope)["tips"]["sidechain"], GENESIS)
            node.setmocktime(now + 1)
            for peer in (source, backup):
                assert_equal(frame(peer, 1)[5:], future_id)
            assert_equal(node.getlip007info(scope)["tips"]["sidechain"], future_id.hex())
            barrier(source)
            if action == "retain":
                request = frame(backup, 2)[5:]
                assert_equal((request[:32], request[33:65]), (branch, future_id))
            else:
                barrier(backup)
        # Keep the accepted parent out of the next case's journal.
        start(save_as=f"borrowed-parent-{action}")

    framework.log.info("Retry on the first peer while the alternate waits for a Litecoin reference")
    with connect() as first, connect() as second:
        defer_alternate(second)
        assert_equal(node.submitlip007block(scope, (child + body).hex())["status"], "deferred")
        missing(first)
        # A fresh announcement cannot bypass or restart the timer.
        node.setmocktime(now + 1)
        first.sendall(message(1, parent_id))
        barrier(first)
        node.setmocktime(now + 59)
        barrier(first)
        node.setmocktime(now + 60)
        serve_parent(first)
        framework.wait_until(lambda: node.getlip007info(scope)["tips"]["sidechain"] == child_id.hex())
    framework.log.info("Resume a deferred branch after validation with no peers online")
    next_id, next_header = block(3, child_id, height, tip, 4, now + 7261)
    last_id, last_header = block(4, next_id, height, tip, 5, now + 7262)
    with connect(child_id) as source:
        assert not node.getlip007info(scope)["syncing"]
        source.sendall(message(1, last_id))
        assert_equal(frame(source, 2)[5:37], last_id)
        source.sendall(message(3, child_id + struct.pack("<H", 2) + next_header + last_header))
        assert_equal(frame(source, 4)[5:], next_id)
        source.sendall(message(5, next_header + body))
        barrier(source)
        assert_equal(node.getlip007info(scope)["tips"]["sidechain"], child_id.hex())
        source.shutdown(socket.SHUT_WR)
        assert_equal(source.recv(1), b"")

    node.setmocktime(now + 62)
    framework.wait_until(lambda: node.getlip007info(scope)["tips"]["sidechain"] == next_id.hex())
    # The RPC can trigger validation itself. Complete a transport poll with
    # no ready streams before the replacement handshakes.
    with socket.create_connection(("127.0.0.1", port), timeout=30) as probe:
        receive(probe, 134)
        probe.shutdown(socket.SHUT_WR)
        assert_equal(probe.recv(1), b"")
    with socket.create_connection(("127.0.0.1", port), timeout=30) as replacement:
        # The replacement knows the remaining block but never advertises it.
        replacement.sendall(receive(replacement, 134) + message(1, next_id))
        assert_equal(frame(replacement, 1)[5:], next_id)
        request = frame(replacement, 2)[5:]
        assert_equal(request[:32], last_id)
        assert_equal(request[33:65], next_id)
        replacement.sendall(message(3, next_id + struct.pack("<H", 1) + last_header))
        assert_equal(frame(replacement, 4)[5:], last_id)
        replacement.sendall(message(5, last_header + body))
        assert_equal(frame(replacement, 1)[5:], last_id)
        assert_equal(node.getlip007info(scope)["tips"]["sidechain"], last_id.hex())

    framework.log.info("Continue a sibling download when RPC supplied the parent before MISSING")
    # Keep the selected four-block tip unchanged throughout the exchange.
    fork_id, fork = block(1, genesis, height, tip, 8)
    direct_id, direct = block(2, fork_id, height, tip, 9)
    target_id, target_header = block(2, fork_id, height, tip, 10)
    with connect(last_id) as peer:
        peer.sendall(message(1, target_id))
        assert_equal(frame(peer, 2)[5:37], target_id)
        peer.sendall(message(3, genesis + struct.pack("<H", 2) + fork + target_header))
        assert_equal(frame(peer, 4)[5:], fork_id)
        assert_equal(node.submitlip007block(scope, (direct + body).hex())["status"], "deferred")
        assert_equal(node.submitlip007block(scope, (fork + body).hex())["status"], "accepted")
        assert_equal(node.getlip007info(scope)["tips"]["sidechain"], last_id.hex())
        peer.sendall(message(4, direct_id))
        assert_equal(frame(peer, 5)[5:], direct + body)
        # The sibling must be requested before the barrier, with no new TIP.
        peer.sendall(message(9, b"\x04" + fork_id) + message(4, genesis))
        assert_equal(frame(peer, 4)[5:], target_id)
        assert_equal(frame(peer, 9)[5:], b"\x04" + genesis)
        peer.sendall(message(5, target_header + body))
        barrier(peer)
        assert_equal(node.submitlip007block(scope, (target_header + body).hex())["status"], "duplicate")

    # Keep the four-block selection unchanged. These three-header pages
    # extend genesis and no locally deferred child names the middle ID.
    def begin_page(peer, branch, headers):
        peer.sendall(message(1, branch))
        assert_equal(frame(peer, 2)[5:37], branch)
        peer.sendall(message(3, genesis + struct.pack("<H", 3) + headers))

    def finish_page(peer, branch, header):
        assert_equal(frame(peer, 4)[5:], branch)
        peer.sendall(message(5, header + body))
        barrier(peer)
        assert_equal(node.submitlip007block(scope, (header + body).hex())["status"], "duplicate")

    framework.log.info("Resume a missing intermediate block without a deferred child or another TIP")
    for marker, via_rpc in ((11, False), (12, True)):
        start_time = now + 100 * marker
        node.setmocktime(start_time)
        first_id, first = block(1, genesis, height, tip, marker)
        middle_id, middle = block(2, first_id, height, tip, marker)
        branch, final = block(3, middle_id, height, tip, marker)
        with connect(last_id) as peer:
            begin_page(peer, branch, first + middle + final)
            assert_equal(frame(peer, 4)[5:], first_id)
            peer.sendall(message(5, first + body))
            assert_equal(frame(peer, 4)[5:], middle_id)
            peer.sendall(message(9, b"\x04" + middle_id))
            barrier(peer)
            node.setmocktime(start_time + 59)
            barrier(peer)
            if via_rpc:
                assert_equal(node.submitlip007block(scope, (middle + body).hex())["status"], "accepted")
            else:
                node.setmocktime(start_time + 60)
                assert_equal(frame(peer, 4)[5:], middle_id)
                peer.sendall(message(5, middle + body))
            finish_page(peer, branch, final)

    framework.log.info("Keep a disconnected source's handoff when an older TIP retry comes due")
    for marker, delay in ((13, 60), (14, 61)):
        start_time = now + 100 * marker
        node.setmocktime(start_time)
        missing_id, ancestor = block(1, genesis, height, tip, marker)
        _, orphan = block(2, missing_id, height, tip, marker)
        first_id, first = block(1, genesis, height, tip, marker, start_time + 7202)
        middle_id, middle = block(2, first_id, height, tip, marker, start_time + 7200 + delay)
        branch, final = block(3, middle_id, height, tip, marker, start_time + 7201 + delay)
        with connect(last_id) as replacement, connect(last_id) as source:
            begin_page(source, branch, first + middle + final)
            assert_equal(frame(source, 4)[5:], first_id)
            source.sendall(message(5, first + body))
            barrier(source)
            assert_equal(node.submitlip007block(scope, (orphan + body).hex())["status"], "deferred")
            assert_equal(frame(replacement, 2)[5:37], missing_id)
            replacement.sendall(message(9, b"\x02" + missing_id))
            barrier(replacement)
            node.setmocktime(start_time + 1)
            replacement.sendall(message(1, missing_id))
            barrier(replacement)
            source.shutdown(socket.SHUT_WR)
            assert_equal(source.recv(1), b"")
            node.setmocktime(start_time + 2)
            request = frame(replacement, 2)[5:]
            assert_equal((request[:32], request[33:65]), (branch, first_id))
            replacement.sendall(message(3, first_id + struct.pack("<H", 2) + middle + final))
            assert_equal(frame(replacement, 4)[5:], middle_id)
            replacement.sendall(message(5, middle + body))
            barrier(replacement)
            node.setmocktime(start_time + 59)
            barrier(replacement)
            node.setmocktime(start_time + 60)
            if delay == 60:
                # Validation wins the tie. Finish this branch before the retry.
                assert_equal(frame(replacement, 4)[5:], branch)
                node.setmocktime(start_time + 61)
                replacement.sendall(message(5, final + body))
            assert_equal(frame(replacement, 2)[5:37], missing_id)
            replacement.sendall(message(3, genesis + struct.pack("<H", 1) + ancestor))
            assert_equal(frame(replacement, 4)[5:], missing_id)
            replacement.sendall(message(5, ancestor + body))
            barrier(replacement)
            if delay == 61:
                # The older TIP interrupted the handoff. The replacement can
                # still serve its suffix without another announcement.
                node.setmocktime(start_time + 62)
                finish_page(replacement, branch, final)
            assert_equal(node.submitlip007block(scope, (orphan + body).hex())["status"], "duplicate")
            assert_equal(node.submitlip007block(scope, (final + body).hex())["status"], "duplicate")

    framework.log.info("Resume a handed-off branch when a peer that missed it later announces it")
    framework.restart_node(0, extra_args=args)
    start_time = now + 1500
    node.setmocktime(start_time)
    with connect(last_id) as first, connect(last_id) as busy, connect(last_id) as original:
        defer_alternate(busy)
        # The first peer has never advertised this target. It gets a blind
        # request because the advertiser disconnects during GETHEADERS.
        fresh_id, fresh = block(5, last_id, height, tip, 21, start_time + 7200)
        original.sendall(message(1, fresh_id))
        assert_equal(frame(original, 2)[5:37], fresh_id)
        original.shutdown(socket.SHUT_WR)
        assert_equal(original.recv(1), b"")
        assert_equal(frame(first, 2)[5:37], fresh_id)
        first.sendall(message(9, b"\x02" + fresh_id))
        barrier(first)
        node.setmocktime(start_time + 61)
        barrier(first)
        barrier(busy)
        # A single new announcement must be enough while the second peer
        # remains connected and deferred on an unrelated Litecoin reference.
        first.sendall(message(1, fresh_id))
        assert_equal(frame(first, 2)[5:37], fresh_id)
        first.sendall(message(3, last_id + struct.pack("<H", 1) + fresh))
        assert_equal(frame(first, 4)[5:], fresh_id)
        first.sendall(message(5, fresh + body))
        assert_equal(frame(first, 1)[5:], fresh_id)
        assert_equal(frame(busy, 1)[5:], fresh_id)
        assert_equal(node.getlip007info(scope)["tips"]["sidechain"], fresh_id.hex())

    framework.restart_node(0)
    other.invalidateblock(future.hash)
    assert_equal(node.getbestblockhash(), other.getbestblockhash(), tip)

    framework.log.info("Retrieve missing ancestry before the configured upstream finishes initial sync")
    inbound = ("127.0.0.1", p2p_port(7))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(30)
        listener.listen(1)
        client_args = [*other.extra_args, f"-lip007registration={registration}",
                       f"-lip007bind={inbound[0]}:{inbound[1]}",
                       f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}"]
        framework.restart_node(1, extra_args=client_args)
        other.setmocktime(now)
        with listener.accept()[0] as upstream, socket.create_connection(inbound, timeout=30) as idle:
            upstream.settimeout(30)
            upstream.sendall(receive(upstream, 134))
            assert_equal(frame(upstream, 1)[5:], genesis)
            idle.sendall(receive(idle, 134) + message(1, genesis))
            barrier(idle)
            defer_alternate(upstream)
            assert other.getlip007info(scope)["syncing"]
            assert_equal(other.submitlip007block(scope, (child + body).hex())["status"], "deferred")
            serve_parent(idle)
            # Verify replay through the history service while TIPs are withheld.
            barrier(idle)
            idle.sendall(message(4, child_id))
            assert_equal(frame(idle, 5)[5:], child + body)
            info = other.getlip007info(scope)
            assert info["syncing"] and not info["eligible"]
            assert_equal(info["tips"]["sidechain"], None)
            upstream.sendall(message(1, genesis))
            assert_equal(frame(idle, 1)[5:], child_id)
            assert_equal(other.getlip007info(scope)["tips"]["sidechain"], child_id.hex())

        # Use a fresh upstream socket after the restart. This avoids accepting
        # an automatic reconnect from the previous session as our new peer.
        framework.stop_node(1)
    framework.log.info("Recover a locally evicted block after the alternate reports MISSING")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(10)
        listener.listen(1)
        framework.start_node(1, extra_args=[*client_args[:-1], f"-lip007connect=127.0.0.1:{listener.getsockname()[1]}"])
        other.setmocktime(now)
        with listener.accept()[0] as upstream:
            upstream.settimeout(10)
            upstream.sendall(receive(upstream, 134))
            assert_equal(frame(upstream, 1)[5:], child_id)
            anchor = child_id
            for index in (3, 4):
                # First exercise the configured initial target. Repeat once
                # the selected view is published, on the same upstream.
                initial = index == 3
                start_time = now + 2 * (index - 3)
                other.setmocktime(start_time)
                with socket.create_connection(inbound, timeout=10) as idle:
                    if initial:
                        idle.sendall(receive(idle, 134) + message(1, anchor))
                        barrier(idle)
                    else:
                        announce_known_tip(idle, anchor)
                    target_id, header = block(index, anchor, height, tip, 20, start_time + 7201)
                    upstream.sendall(message(1, target_id))
                    assert_equal(frame(upstream, 2)[5:37], target_id)
                    upstream.sendall(message(3, anchor + struct.pack("<H", 1) + header))
                    assert_equal(frame(upstream, 4)[5:], target_id)
                    upstream.sendall(message(5, header + body))
                    barrier(upstream)
                    assert_equal(other.getlip007info(scope)["syncing"], initial)

                    # Fill the bounded retry queue with other valid blocks
                    # waiting on the clock. The original peer still has X.
                    for marker in range(32, 160):
                        _, sibling = block(index, anchor, height, tip, marker, start_time + 9000)
                        assert_equal(other.submitlip007block(scope, (sibling + body).hex())["status"], "deferred")
                    assert_equal(frame(idle, 4)[5:], target_id)
                    idle.sendall(message(9, b"\x04" + target_id))
                    # No new TIP is sent, and the block is now eligible.
                    other.setmocktime(start_time + 1)
                    assert_equal(frame(upstream, 4)[5:], target_id)
                    upstream.sendall(message(5, header + body))
                    assert_equal(frame(upstream, 1)[5:], target_id)
                    info = other.getlip007info(scope)
                    assert not info["syncing"] and info["eligible"]
                    assert_equal(info["tips"]["sidechain"], target_id.hex())
                    anchor = target_id
    framework.restart_node(1)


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
                    with socket.create_connection(inbound, timeout=30) as source:
                        announce_known_tip(source, child)
                        fresh.sendall(message(6, txid))
                        assert_equal(frame(fresh, 7)[5:], txid)
                        fresh.sendall(message(9, b"\x07" + txid))
                        assert_equal(frame(alternate, 7)[5:], txid)
                        alternate.sendall(message(9, b"\x07" + txid))
                        assert_equal(frame(source, 7)[5:], txid)
                        source.sendall(message(8, signed) + message(4, child))
                        assert_equal(hash256(b"LIP7/id" + frame(source, 5)[5:5 + 227]), child)
                        assert_equal(node.getlip007account(scope, tips, owner)["queued"],
                                     {"sequence": sequence, "txid": txid.hex()})
                        # The alternate never advertised this ID. It must now
                        # learn about the transaction and be able to fetch it.
                        assert_equal(frame(alternate, 6)[5:], txid)
                        alternate.sendall(message(7, txid))
                        assert_equal(frame(alternate, 8)[5:], signed)
