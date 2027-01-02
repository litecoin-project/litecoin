# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""In-memory v1 peer exchanges on the v3 branches at Litecoin reference 8,089."""

import json
from pathlib import Path
from struct import pack, unpack_from
from time import time
import unittest

import check_vectors as wire
from test_accounts import Accounts
from test_jobs import Branch, FutureBlock, check_genesis_parent, remine_fee_block
from test_mining import HEADER, LIMIT, hash256, split_block, verify_aux_proof, verify_native
from test_sidechain import Identity, Instance


TIP, GETHEADERS, HEADERS, GETBLOCK, BLOCK, INVTX, GETTX, TX, MISSING = range(1, 10)
PAGE = 128


def frame(kind, data):
    return pack("<BI", kind, len(data)) + data


def frames(chunks):
    """Recover frames from partial and coalesced reads after the handshake."""
    stream = bytearray()
    for chunk in chunks:
        stream.extend(chunk)
        while len(stream) >= 5:
            kind, size = unpack_from("<BI", stream)
            if kind not in range(1, 10) or size > 4_000_000:
                raise ValueError("bad prefix")
            if len(stream) < 5 + size:
                break
            yield bytes(stream[:5 + size])
            del stream[:5 + size]
    if stream:
        raise ValueError("truncated stream")


def read(packet, expected):
    """One complete frame after both peers accept the instance hello."""
    if len(packet) < 5:
        raise ValueError("short prefix")
    kind, length = unpack_from("<BI", packet)
    data = packet[5:]
    if kind != expected or length != len(data) or length > 4_000_000:
        raise ValueError("wrong response or frame length")
    if kind in (TIP, GETBLOCK, INVTX, GETTX) and length != 32:
        raise ValueError("expected ID")
    if kind == GETHEADERS and (length < 33 or not 1 <= data[32] <= 32 or length != 33 + 32 * data[32]):
        raise ValueError("bad locator")
    if kind == HEADERS:
        if length < 34:
            raise ValueError("missing anchor or count")
        count = unpack_from("<H", data, 32)[0]
        if count > PAGE or length != 34 + count * HEADER.size:
            raise ValueError("bad header count")
    if kind == MISSING and (length != 33 or data[0] not in (GETHEADERS, GETBLOCK, GETTX)):
        raise ValueError("bad missing response")
    if kind == TX and not 1 <= length <= 100_000:
        raise ValueError("bad transaction length")
    return data


def block_id(block):
    return hash256(b"LIP7/id" + block[:HEADER.size])


def txid(tx):
    return hash256(b"LIP7/regtest/tx" + tx)


def fetch(request, kind, objects):
    key = read(request, kind)
    if key not in objects:
        return frame(MISSING, bytes([kind]) + key)
    return frame({GETBLOCK: BLOCK, GETTX: TX}[kind], objects[key])


def headers(request, genesis, blocks):
    query = read(request, GETHEADERS)
    target = query[:32]
    locator = [query[i:i + 32] for i in range(33, len(query), 32)]
    if locator[-1] != genesis or len(set(locator)) != len(locator):
        raise ValueError("wrong locator")
    # The requested branch may differ from the serving peer's current best.
    path = []
    cursor = target
    while cursor != genesis:
        if cursor not in blocks:
            return frame(MISSING, bytes([GETHEADERS]) + target)
        path.append(cursor)
        cursor = HEADER.unpack_from(blocks[cursor])[4]
    path.append(genesis)
    path.reverse()
    anchor = next(item for item in locator if item in path)
    start = path.index(anchor) + 1
    page = path[start:start + PAGE]
    return frame(HEADERS, anchor + pack("<H", len(page)) + b"".join(blocks[k][:HEADER.size] for k in page))


def check_page(packet, locator, target, registration):
    data = read(packet, HEADERS)
    previous = data[:32]
    if previous not in locator:
        raise ValueError("unrequested anchor")
    ids = []
    for offset in range(34, len(data), HEADER.size):
        header = data[offset:offset + HEADER.size]
        fields = HEADER.unpack(header)
        if fields[2] != registration or fields[4] != previous or previous == target:
            raise ValueError("disconnected headers")
        check_genesis_parent(fields[3], fields[4])
        previous = block_id(header)
        ids.append(previous)
    if len(ids) < PAGE and previous != target:
        raise ValueError("short page")
    return ids


class Replica:
    """Prevalidated Litecoin reference with one mature deposit and no later peg events."""
    def __init__(self, funded, reference, *, clock=time):
        self.clock = clock
        self.branches = {funded.tip: Branch(funded, {0: 0})}
        self.scores = {funded.tip: 0}
        self.reference = reference

    def accept(self, packet, requested):
        block = read(packet, BLOCK)
        header, transactions, proof = split_block(block)
        _, mode, _, height, parent, ref, ref_hash, *_ = HEADER.unpack(header)
        if block_id(block) != requested:
            raise ValueError("wrong block ID")
        check_genesis_parent(height, parent)
        if parent not in self.branches:
            raise LookupError(parent)
        base = self.branches[parent]
        if ref_hash != self.reference or ref != base.state.reference:
            raise ValueError("not on fixture branch")
        target = base.target()
        if mode == 0:
            verify_native(header, 1, target)
        else:
            verify_aux_proof(header, proof, target, len(block) - HEADER.size - len(proof))
        try:
            branch = base.advance(header, transactions, clock=self.clock)
        except FutureBlock:
            return "deferred"
        if requested in self.branches:
            return "duplicate"
        self.branches[requested] = branch
        self.scores[requested] = branch.chainwork
        return "accepted"

    @property
    def tip(self):
        return min(self.scores, key=lambda key: (-self.scores[key], key))


class PeerSyncTests(unittest.TestCase):
    def setUp(self):
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        self.identity = Identity(wire.NETWORK, *(bytes.fromhex(data["lifecycle"][k])
                                                 for k in ("registration_id", "genesis", "rules")))
        self.genesis = self.identity.genesis
        self.peer = Instance(self.identity)
        server = Instance(self.identity)
        self.assertTrue(self.peer.add_peer("server", server.identity.hello()))
        self.assertTrue(server.add_peer("client", self.peer.identity.hello()))
        self.blocks = {name: bytes.fromhex(data["mining"][name + "_block"])
                       for name in ("native", "aux", "aux_fee", "combined")}
        self.source = {block_id(block): block for block in self.blocks.values()}
        self.first, self.second, self.rival = (block_id(self.blocks[k]) for k in ("native", "aux", "aux_fee"))
        self.ref = bytes.fromhex(data["context"]["reference_block"])
        self.request = bytes.fromhex(data["withdrawal"]["request_tx"])
        self.funded = Accounts(self.identity.registration, self.genesis, data["deposit"]["credit_height"],
                               bytes.fromhex(data["deposit"]["recipient"]), 100 * wire.COIN)
        self.node = Replica(self.funded, self.ref)

    def test_height_one_cannot_trigger_parent_download(self):
        for mode in ("native", "aux_fee"):
            block = self.blocks[mode]
            fields = list(HEADER.unpack_from(block))
            fields[4] = hash256(b"other genesis")
            wrong = HEADER.pack(*fields) + block[HEADER.size:]
            with self.assertRaisesRegex(ValueError, "genesis"):
                self.node.accept(frame(BLOCK, wrong), block_id(wrong))
            page = frame(HEADERS, fields[4] + pack("<H", 1) + wrong[:HEADER.size])
            with self.assertRaisesRegex(ValueError, "genesis"):
                check_page(page, [fields[4], self.genesis], block_id(wrong), self.identity.registration)
        self.assertEqual(self.node.scores, {self.genesis: 0})

    def test_catch_up_from_missing_parent_and_switch_forks(self):
        def download(key):
            self.node.accept(fetch(frame(GETBLOCK, key), GETBLOCK, self.source), key)

        download(self.rival)
        self.assertEqual(self.node.tip, self.rival)
        target = read(frame(TIP, self.second), TIP)
        with self.assertRaises(LookupError) as missing:
            download(target)
        self.assertEqual(missing.exception.args[0], self.first)
        locator = [self.rival, self.genesis]
        request = frame(GETHEADERS, target + bytes([len(locator)]) + b"".join(locator))
        reply = headers(request, self.genesis, self.source)
        chain = check_page(reply, locator, target, self.identity.registration)
        self.assertEqual(chain, [self.first, self.second])
        self.assertEqual(self.node.tip, self.rival)  # Headers alone contribute no work.
        for key in chain:
            download(key)
        self.assertEqual((self.node.tip, self.node.scores[target]), (target, 4))
        state = self.node.branches[target].state
        self.assertEqual(state.total(), 100 * wire.COIN)
        self.assertEqual(len(state.immature), 1)
        self.assertEqual(len(state.reserved), 1)

    def test_paged_headers_and_stream_boundaries(self):
        # The 60-second spacing keeps the initial target through two retargets.
        chain = [self.first, self.second]
        for height in range(3, PAGE + 2):
            header = HEADER.pack(1, 0, self.identity.registration, height, chain[-1], 8_089, self.ref,
                                 60 * height, LIMIT.to_bytes(32, "little"), hash256(b"LIP7/tx" + bytes(4)),
                                 wire.ZERO, 0, 0)
            solved, _ = wire.solve(header[:-8], 8)
            chain.append(block_id(solved))
            self.source[chain[-1]] = solved + bytes(4)

        target = chain[-1]
        locator = [self.genesis]
        for expected in (chain[:PAGE], chain[PAGE:], []):
            request = frame(GETHEADERS, target + bytes([len(locator)]) + b"".join(locator))
            page = headers(request, self.genesis, self.source)
            notice = frame(TIP, target)
            packets = list(frames([page[:2], page[2:15], page[15:] + notice]))
            self.assertEqual(packets, [page, notice])
            ids = check_page(packets[0], locator, target, self.identity.registration)
            self.assertEqual(ids, expected)
            for key in ids:
                self.node.accept(fetch(frame(GETBLOCK, key), GETBLOCK, self.source), key)
            if ids:
                locator = [ids[-1], self.genesis]
        self.assertEqual((self.node.tip, self.node.scores[target]), (target, 2 * len(chain)))
        for invalid in (notice[:-1], pack("<BI", BLOCK, 4_000_001), frame(10, b"")):
            with self.assertRaises(ValueError):
                list(frames([invalid]))

    def test_peer_reconsiders_future_block_at_clock_boundary(self):
        for name in ("native", "aux_fee"):
            with self.subTest(block=name):
                now = 1_700_000_000
                node = Replica(self.funded, self.ref, clock=lambda: now)
                block = remine_fee_block(self.blocks[name], now + 7_201)
                key = block_id(block)
                packet = frame(BLOCK, block)
                self.assertEqual(node.accept(packet, key), "deferred")
                self.assertNotIn(key, node.branches)
                self.assertEqual(node.scores, {self.genesis: 0})
                self.assertEqual(node.tip, self.genesis)
                now += 1
                self.assertEqual(node.accept(packet, key), "accepted")
                self.assertEqual(node.accept(packet, key), "duplicate")
                self.assertEqual(node.tip, key)
                self.assertEqual(node.scores[key], 2)
                self.assertEqual(list(node.branches[key].rewards.values()), [1_000])
                self.assertEqual(len(node.branches[key].state.immature), 1)

    def test_retry_other_proof_for_advertised_id(self):
        bad = self.blocks["combined"][:-1] + bytes([self.blocks["combined"][-1] ^ 1])
        with self.assertRaises(ValueError):
            self.node.accept(frame(BLOCK, bad), self.rival)
        self.assertEqual(self.node.tip, self.genesis)
        for name in ("aux_fee", "combined"):
            self.node.accept(frame(BLOCK, self.blocks[name]), self.rival)
            self.assertEqual(self.node.scores[self.rival], 2)
            self.assertEqual(len(self.node.branches[self.rival].state.immature), 1)

    def test_transaction_inventory_uses_normal_admission(self):
        key = read(frame(INVTX, txid(self.request)), INVTX)
        request = frame(GETTX, key)
        self.assertEqual(read(fetch(request, GETTX, {}), MISSING), bytes([GETTX]) + key)
        tx = read(fetch(request, GETTX, {key: self.request}), TX)
        self.assertEqual(txid(tx), key)
        args = self.identity.scope, (self.ref, self.genesis), tx, self.funded, self.ref
        self.assertEqual(self.peer.submit(*args)[:2], ("queued", key))
        self.assertEqual(self.peer.submit(*args), "duplicate")
        self.assertFalse(self.funded.reserved)

    def test_malformed_frames_and_wrong_branch(self):
        for packet in (b"", frame(TIP, self.first)[:-1], frame(TIP, self.first) + b"x", frame(GETTX, self.first)):
            with self.assertRaises(ValueError):
                read(packet, TIP)
        with self.assertRaises(ValueError):
            headers(frame(GETHEADERS, self.first + b"\x21" + self.genesis * 33), self.genesis, self.source)
        with self.assertRaises(ValueError):
            read(frame(HEADERS, self.genesis + pack("<H", PAGE + 1) + bytes((PAGE + 1) * HEADER.size)), HEADERS)
        with self.assertRaises(ValueError):
            check_page(frame(HEADERS, self.genesis + b"\x01\x00" + self.blocks["aux"][:HEADER.size]),
                       [self.genesis], self.second, self.identity.registration)
        with self.assertRaises(ValueError):
            self.node.accept(frame(BLOCK, self.blocks["native"]), self.rival)
        self.assertEqual(self.node.tip, self.genesis)


if __name__ == "__main__":
    unittest.main()
