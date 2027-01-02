# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Pool policy examples using prechecked templates and the v3 block fixtures."""

from dataclasses import dataclass, field, replace
import json
from pathlib import Path
from struct import error as StructError, pack
from time import time
import unittest

import check_vectors as wire
from test_accounts import Accounts
from test_mining import (
    HEADER, LIMIT, commitment_script, hash256, mine_parent, next_target, solve_example, split_block,
    stripped_coinbase, transaction_body, verify_aux_proof, verify_native, work,
)
from test_voting import advance_slots


def scan(outputs):
    """Charge every canonical coinbase envelope before inspecting its body."""
    remaining = 65_536
    scripts = []
    for value, script in outputs:
        if value or len(script) < 8 or script[0] != 0x6a:
            continue
        start = {0x4c: 3, 0x4d: 4}.get(script[1], 2)
        payload = script[start:]
        if (not 6 <= len(payload) <= 8_192 or payload[:5] != b"LIP5\x01" or
                payload[5] not in (1, 2, 3, 5, 6) or script != wire.marker(payload[5], payload[6:])):
            continue
        if len(script) > remaining:
            return tuple(scripts), True
        remaining -= len(script)
        scripts.append(script)
    return tuple(scripts), False


@dataclass(frozen=True)
class Template:
    parent: bytes
    transactions: tuple
    scripts: tuple
    payout_ids: tuple
    mweb: bytes = b""

    def acknowledges(self, request, returned_payouts):
        """Compare decoded pool instructions to the template response before assembly."""
        tip, scripts, pairs = request
        return (self.parent == tip and self.scripts == scripts
                and tuple((reg, bundle) for reg, bundle, _ in returned_payouts) == pairs
                and tuple(txid for _, _, txid in returned_payouts) == self.payout_ids)

    def matches(self, parent, transactions, outputs, *, applied, proposal_ok, mweb=b""):
        """Compare the final job with the frozen request after simulation and proposal mode."""
        if not proposal_ok or parent != self.parent or transactions != self.transactions or mweb != self.mweb:
            return False
        # Authorized payouts are stripped transactions and are selected first.
        ids = tuple(hash256(tx) for tx in transactions[:len(self.payout_ids)])
        if ids != self.payout_ids or any(transactions.count(tx) != 1 for tx in transactions[:len(ids)]):
            return False
        scripts, overflow = scan(outputs)
        return not overflow and scripts == self.scripts == applied


class PoolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.support = bytes.fromhex(v["withdrawal"]["support_script"])
        cls.oppose = bytes.fromhex(v["withdrawal"]["oppose_script"])
        payout = bytes.fromhex(v["withdrawal"]["payout_tx"])
        payout_id = bytes.fromhex(v["withdrawal"]["payout_txid"])
        cls.reg = bytes.fromhex(v["lifecycle"]["registration_id"])
        cls.bundle = bytes.fromhex(v["withdrawal"]["bundle_id"])
        ordinary = wire.tx(b"\x12" * 32 + bytes(4), b"", [wire.output(2_000, b"\x51")])
        # Separate slots: retire the paid registration and acknowledge another.
        scripts = (bytes.fromhex(v["lifecycle"]["retirement_script"]), wire.marker(3, b"\x23" * 32))
        cls.job = Template(hash256(b"payment parent"), (payout, ordinary), scripts, (payout_id,))
        cls.outputs = ((1_000, b"\x51"),) + tuple((0, script) for script in scripts)

    def test_template_response_preserves_original_instructions(self):
        job = self.job
        request = job.parent, job.scripts, ((self.reg, self.bundle),)
        payout = self.reg, self.bundle, job.payout_ids[0]
        self.assertTrue(job.acknowledges(request, [payout]))
        for changed in ([], [payout, payout], [(self.reg, bytes(32), payout[2])],
                        [(bytes(32), self.bundle, payout[2])], [(self.reg, self.bundle, bytes(32))]):
            self.assertFalse(job.acknowledges(request, changed))
        # A self-consistent response can still have dropped a vote or the whole payout.
        self.assertFalse(replace(job, scripts=job.scripts[:-1]).acknowledges(request, [payout]))
        self.assertFalse(replace(job, payout_ids=(), transactions=job.transactions[1:]).acknowledges(request, []))

    def test_coinbase_budget_stops_at_first_overflow(self):
        # Each oversized acknowledgment has a malformed body but a valid envelope.
        def padding(size):
            return 0, wire.marker(3, bytes(size - 10))  # PUSHDATA2 plus LIP005 header.

        prefix = (padding(8_196),) * 7
        last_size = 65_536 - sum(len(s) for _, s in prefix) - len(self.support)
        suffix = ((0, self.support),)
        ignored = ((1, self.support), (0, wire.marker(4, bytes(64))),
                   (0, wire.marker(99, b"")), (0, self.support + b"\x00"))
        counted, overflow = scan(ignored + prefix + (padding(last_size),) + suffix)
        self.assertFalse(overflow)
        self.assertEqual(sum(map(len, counted)), 65_536)
        self.assertEqual(counted[-1], self.support)
        # The smaller opposition vote would still fit. Scanning has already stopped.
        self.assertLess(len(self.oppose), len(self.support))
        counted, overflow = scan(prefix + (padding(last_size + 1),) + suffix + ((0, self.oppose),))
        self.assertTrue(overflow)
        self.assertNotIn(self.support, counted)
        self.assertNotIn(self.oppose, counted)

    def test_final_assembly(self):
        job = self.job
        # Changing miner outputs or the extranonce changes the root, leaving intent intact.
        outputs = ((500, b"\x51"), (500, b"\x52")) + self.outputs[1:]
        roots = set()
        for nonce in (1, 2):
            coinbase = wire.tx(bytes(32) + wire.FINAL, b"\x03\x13\xed\x00" + pack("<I", nonce),
                               [wire.output(value, script) for value, script in outputs])
            leaves = [hash256(tx) for tx in (coinbase,) + job.transactions]
            roots.add(hash256(hash256(leaves[0] + leaves[1]) + hash256(leaves[2] * 2)))
            self.assertTrue(job.matches(job.parent, job.transactions, outputs,
                                        applied=job.scripts, proposal_ok=True))
        self.assertEqual(len(roots), 2)
        self.assertFalse(job.matches(job.parent, job.transactions, outputs,
                                     applied=job.scripts, proposal_ok=False))

    def test_ignored_acknowledgment_on_temporary_view(self):
        # The same well-formed acknowledgment is ignored in the opening block.
        vote_id = self.job.scripts[-1][-32:]
        script = wire.marker(3, vote_id)
        job = Template(self.job.parent, (), (script,), ())
        proposal = (7, "first", "genesis", vote_id)
        slots = advance_slots({}, 1, proposals=(proposal,))
        for height, parent, opening in ((1, {}, (proposal,)), (2, slots, ())):
            view = advance_slots(parent, height, proposals=opening, acknowledgments=(vote_id,))
            applied = (script,) if height in view[7].vote.approvals else ()
            self.assertEqual(job.matches(job.parent, (), ((0, script),), applied=applied,
                                         proposal_ok=True), height == 2)
        self.assertFalse(slots[7].vote.approvals)

    def test_only_coinbase_edits_preserve_frozen_transaction_bytes(self):
        # Hold the txid fixed while changing a witness byte.
        transfer = wire.tx(b"\x11" * 36, b"", [wire.output(500, b"\x51")], witness=b"\x01\x01\x51")
        changed = transfer[:-5] + b"\x52" + transfer[-4:]
        job = replace(self.job, transactions=(self.job.transactions[0], transfer), mweb=b"extension")
        cases = [(transfer, job.mweb, True), (changed, job.mweb, False), (transfer, b"", False)]
        for tx, extension, expected in cases:
            txs = (job.transactions[0], tx)
            self.assertEqual(job.matches(job.parent, txs, self.outputs, applied=job.scripts,
                                         proposal_ok=True, mweb=extension), expected)

    def test_consensus_pass_does_not_guarantee_requested_effects(self):
        job = self.job
        miner, first, second = self.outputs
        for name, parent, txs, outputs, applied in [
            ("stale", bytes(32), job.transactions, self.outputs, job.scripts),
            ("payout removed", job.parent, job.transactions[1:], self.outputs, job.scripts),
            ("reordered", job.parent, job.transactions[::-1], self.outputs, job.scripts),
            ("dropped", job.parent, job.transactions, (miner, first), job.scripts[:1]),
            ("ignored", job.parent, job.transactions, self.outputs, job.scripts[:1]),
            ("swapped", job.parent, job.transactions, (miner, second, first), job.scripts[::-1]),
            ("duplicate", job.parent, job.transactions, self.outputs + (first,), job.scripts),
        ]:
            with self.subTest(name=name):
                self.assertFalse(job.matches(parent, txs, outputs, applied=applied, proposal_ok=True))
        mismatch = replace(job, payout_ids=(bytes(32),))
        self.assertFalse(mismatch.matches(job.parent, job.transactions, self.outputs,
                                          applied=job.scripts, proposal_ok=True))


# All v3 branches, including those starting from a later snapshot, share this genesis.
GENESIS = hash256(b"LIP7/genesis" + hash256(b"LIP5/rules" + wire.MANIFEST))


def check_genesis_parent(height, parent):
    if height == 1 and parent != GENESIS:
        raise ValueError("height one must extend the registered genesis")


class FutureBlock(ValueError):
    """Retain the submitted bytes for another attempt when the clock catches up."""


@dataclass
class Branch:
    """A prevalidated account snapshot and the timestamps on its own branch."""
    state: Accounts
    times: dict
    previous_target: int = LIMIT
    references: frozenset = frozenset()
    chainwork: int = 0
    rewards: dict = field(default_factory=dict)

    def on_chain(self, active):
        # Repeated references consume a single entry. The starting fixture is
        # a prevalidated funding snapshot, before any sidechain header.
        return all(active.get(height) == block for height, block in self.references)

    def target(self):
        return next_target(self.state.height + 1, self.previous_target, self.times)

    def advance(self, header, txs, *, clock=time):
        fields = HEADER.unpack(header)
        if (fields[0] != 1 or fields[1] not in (0, 1)
                or fields[7] <= self.times[self.state.height]
                or int.from_bytes(fields[8], "little") != self.target()):
            raise ValueError("version, mode, time or expected target")
        if fields[7] > int(clock()) + 7_200:
            raise FutureBlock("timestamp more than 7200 seconds ahead")
        child = self.state.connect(header, txs)
        rewards = self.rewards.copy()
        if fields[11]:
            rewards[hash256(b"LIP7/reward" + child.tip)] = fields[11]
        target = self.target()
        return Branch(child, {**self.times, child.height: fields[7]}, target,
                      self.references | {(fields[5], fields[6])}, self.chainwork + work(target), rewards)


class Jobs:
    """Model submission for a v3 branch with a fixed deposit and no later peg events."""

    def __init__(self, instance, branch, active, *, clock=time):
        self.instance = instance
        self.clock = clock
        self.parents = {branch.state.tip: branch}
        self.active = active
        self.tips = branch.state.tip, active[max(active)]
        self.generation = 0
        self.handles, self.accepted = {}, {}

    @property
    def selected(self):
        branch = self.parents.get(self.tips[0])
        return branch if branch is not None and branch.on_chain(self.active) else None

    @property
    def rewards(self):
        branch = self.selected
        return branch.rewards if branch else {}

    @property
    def active_work(self):
        branch = self.selected
        return branch.chainwork if branch else 0

    def best_tip(self):
        # Retain verified snapshots for reactivation. Only a path with every
        # reference still on Litecoin can contribute to the published view.
        candidates = (key for key, branch in self.parents.items() if branch.on_chain(self.active))
        return min(candidates, key=lambda key: (-self.parents[key].chainwork, key), default=None)

    def refresh(self, tips, active=None):
        if active is not None:
            self.active = active
        elif tips[1] != self.tips[1]:
            self.active = {**self.active, max(self.active): tips[1]}
        if tips[1] != self.tips[1]:
            tips = self.best_tip(), tips[1]
        if tips != self.tips:
            self.tips = tips
            self.generation += 1

    def issue(self, header, txs=()):
        fields = HEADER.unpack(header)
        if ((fields[4], fields[6]) != self.tips or fields[5] != max(self.active)
                or fields[2] != self.instance[1] or self.selected is None):
            raise ValueError("candidate does not match instance or tips")
        self.selected.advance(header, txs, clock=self.clock)  # Disposable candidate state.
        handle = object()
        self.handles[handle] = self.generation, header, txs
        return handle

    def submit(self, instance, handle, solution):
        """Retain the stale-job policy even if the original tips return."""
        if instance != self.instance:
            return -8
        if handle not in self.handles:
            return "stale"
        generation, header, txs = self.handles[handle]
        proof = solution
        if HEADER.unpack(header)[1] == 0:
            if len(solution) != 8:
                return "invalid"
            header, proof = header[:-8] + solution, b""
        child = hash256(b"LIP7/id" + header)
        if generation != self.generation and child not in self.accepted:
            return "stale"
        return self.submit_block(instance, header + transaction_body(txs) + proof)

    def submit_block(self, instance, block):
        """Check the full child without a job handle, including on duplicate submissions."""
        if instance != self.instance:
            return -8
        try:
            header, txs, proof = split_block(block)
            fields = HEADER.unpack(header)
            if fields[2] != self.instance[1]:
                return "invalid"
            check_genesis_parent(fields[3], fields[4])
            parent = self.parents.get(fields[4])
            if parent is None or not parent.on_chain(self.active) or self.active.get(fields[5]) != fields[6]:
                return "deferred"
            target = parent.target()
            if fields[1] == 0:
                verify_native(header, 1, target)
            else:
                verify_aux_proof(header, proof, target, len(block) - HEADER.size - len(proof))
            branch = parent.advance(header, txs, clock=self.clock)
        except FutureBlock:
            return "deferred"
        except (ValueError, StructError):
            return "invalid"
        child = branch.state.tip
        if child in self.accepted:
            return "duplicate"
        self.parents[child] = branch
        self.accepted[child] = work(target)
        self.refresh((self.best_tip(), self.tips[1]))
        return "accepted"


def remine_fee_block(block, timestamp, *, reference_hash=None):
    """Change the timestamp or same-height reference of a fee-bearing v3 example."""
    header, txs, _ = split_block(block)
    fields = list(HEADER.unpack(header))
    fields[7] = timestamp
    if reference_hash is not None:
        fields[6] = reference_hash
    header = HEADER.pack(*fields)
    if fields[1] == 0:
        return solve_example(header[:-8], 8, LIMIT) + transaction_body(txs)
    coinbase = stripped_coinbase(b"\x02\x9a\x1f", [(0, commitment_script(header))])
    return header + transaction_body(txs) + mine_parent(header, coinbase)


class JobTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.blocks = {k: bytes.fromhex(value) for k, value in v["mining"].items()}
        cls.instance = wire.NETWORK, bytes.fromhex(v["lifecycle"]["registration_id"])
        cls.request = bytes.fromhex(v["withdrawal"]["request_tx"])
        cls.tips = cls.blocks["native_id"], bytes.fromhex(v["context"]["reference_block"])
        cls.genesis = bytes.fromhex(v["lifecycle"]["genesis"])
        cls.root = Branch(Accounts(cls.instance[1], cls.genesis, 8_089,
                                   bytes.fromhex(v["deposit"]["recipient"]), 100 * wire.COIN), {0: 0})
        cls.first = cls.root.advance(cls.blocks["native_block"][:HEADER.size], (cls.request,))
        cls.active = {8_089: cls.tips[1]}

    def test_height_one_requires_registered_genesis(self):
        jobs = Jobs(self.instance, self.root, self.active)
        for mode in ("native_block", "aux_fee_block"):
            block = self.blocks[mode]
            fields = list(HEADER.unpack_from(block))
            fields[4] = hash256(b"other genesis")
            wrong = HEADER.pack(*fields) + block[HEADER.size:]
            self.assertEqual(jobs.submit_block(self.instance, wrong), "invalid")
        self.assertEqual(jobs.active_work, 0)
        self.assertEqual(jobs.submit_block(self.instance, self.blocks["aux_block"]), "deferred")
        self.assertEqual(jobs.submit_block(self.instance, self.blocks["native_block"]), "accepted")

    def test_native_job_only_nonce_may_change(self):
        block = self.blocks["native_block"]
        jobs = Jobs(self.instance, self.root, self.active)
        template = block[:HEADER.size - 8] + wire.FINAL * 2
        nonce = block[HEADER.size - 8:HEADER.size]
        job = jobs.issue(template, (self.request,))
        for instance in ((bytes(32), self.instance[1]), (wire.NETWORK, bytes(32))):
            self.assertEqual(jobs.submit(instance, job, nonce), -8)
        fields = list(HEADER.unpack_from(block))
        fields[8] = (LIMIT - 1).to_bytes(32, "little")
        with self.assertRaises(ValueError):
            jobs.issue(HEADER.pack(*fields), (self.request,))
        with self.assertRaises(ValueError):
            jobs.issue(template, ())
        failed, _ = wire.solve(template[:-8], 8, valid=False)
        for changed in (block, nonce[:-1], failed[-8:]):
            self.assertEqual(jobs.submit(self.instance, job, changed), "invalid")
        self.assertEqual(jobs.submit(self.instance, job, nonce), "accepted")
        self.assertEqual(jobs.submit(self.instance, job, nonce), "duplicate")
        self.assertEqual(jobs.accepted, {self.blocks["native_id"]: work(LIMIT)})
        del jobs.handles[job]
        self.assertEqual(jobs.submit(self.instance, job, nonce), "stale")

    def test_aux_job_binds_child_and_rechecks_each_proof(self):
        block = self.blocks["aux_block"]
        jobs = Jobs(self.instance, self.first, self.active)
        job = jobs.issue(block[:HEADER.size])
        proof = block[HEADER.size + 4:]
        other = self.blocks["aux_fee_block"][HEADER.size + len(transaction_body([self.request])):]
        self.assertEqual(jobs.submit(self.instance, job, other), "invalid")
        self.assertEqual(jobs.submit(self.instance, job, proof[:-1]), "invalid")
        self.assertFalse(jobs.accepted)
        self.assertEqual(jobs.submit(self.instance, job, proof), "accepted")
        self.assertEqual(jobs.submit(self.instance, job, proof[:-1]), "invalid")
        self.assertEqual(jobs.submit(self.instance, job, proof), "duplicate")
        # A real pool may roll the scriptSig or pay itself before its commitments.
        header = block[:HEADER.size]
        outputs = [(0, b"\x51"), (0, commitment_script(header))]
        rolled = mine_parent(header, stripped_coinbase(b"\x02\x9a\x1f\x01", outputs))
        self.assertEqual(jobs.submit(self.instance, job, rolled), "duplicate")
        self.assertEqual(jobs.accepted, {self.blocks["aux_id"]: work(LIMIT)})

    def test_combined_and_simple_proofs_for_one_fee_job(self):
        end = HEADER.size + len(transaction_body([self.request]))
        simple = self.blocks["aux_fee_block"][end:]
        combined = self.blocks["combined_block"][end:]
        for first, second in [(combined, simple), (simple, combined)]:
            jobs = Jobs(self.instance, self.root, self.active)
            job = jobs.issue(self.blocks["combined_block"][:HEADER.size], (self.request,))
            self.assertEqual(jobs.submit(self.instance, job, first), "accepted")
            self.assertEqual(jobs.submit(self.instance, job, second), "duplicate")
            self.assertEqual(jobs.submit(self.instance, job, combined[:-1]), "invalid")
            self.assertEqual(jobs.accepted, {self.blocks["aux_fee_id"]: 2})
            self.assertEqual(jobs.rewards, {self.blocks["aux_fee_reward_id"]: 1_000})

    def test_dual_solution_submission_orders(self):
        block = self.blocks["combined_block"]
        header, txs, proof = split_block(block)
        # Simulate a parent notification. The fixture itself is a proof, not a Litecoin block.
        new_tip = hash256(proof[:80])
        extended = {**self.active, 8_090: new_tip}
        for parent_first in (True, False):
            jobs = Jobs(self.instance, self.root, self.active)
            job = jobs.issue(header, txs)
            if parent_first:
                jobs.refresh((self.genesis, new_tip), extended)
                self.assertEqual(jobs.submit(self.instance, job, proof), "stale")
                self.assertFalse(jobs.accepted)
                self.assertEqual(jobs.submit_block(self.instance, block), "accepted")
            else:
                self.assertEqual(jobs.submit(self.instance, job, proof), "accepted")
                jobs.refresh((jobs.tips[0], new_tip), extended)
            self.assertEqual(jobs.submit_block(self.instance, block), "duplicate")
            self.assertEqual(jobs.submit_block(self.instance, self.blocks["aux_fee_block"]), "duplicate")
            self.assertEqual(jobs.submit_block(self.instance, block[:-1]), "invalid")
            self.assertEqual(jobs.accepted, {self.blocks["aux_fee_id"]: 2})
            self.assertEqual(jobs.rewards, {self.blocks["aux_fee_reward_id"]: 1_000})

    def test_future_jobs_and_resubmission(self):
        for key in ("native_block", "aux_fee_block"):
            with self.subTest(block=key):
                now = 1_700_000_000
                jobs = Jobs(self.instance, self.root, self.active, clock=lambda: now)
                block = remine_fee_block(self.blocks[key], now + 7_201)
                header, txs, proof = split_block(block)
                solution = proof or header[-8:]
                with self.assertRaises(FutureBlock):
                    jobs.issue(header, txs)
                self.assertEqual(jobs.submit_block(self.instance, block), "deferred")
                now += 1  # The inclusive boundary allows issuing the same candidate.
                handle = jobs.issue(header, txs)
                now -= 1  # A clock adjustment after issuance requires another check.
                self.assertEqual(jobs.submit(self.instance, handle, solution), "deferred")
                self.assertEqual(jobs.tips[0], self.genesis)
                self.assertEqual((jobs.active_work, jobs.rewards, jobs.accepted), (0, {}, {}))
                now += 1
                self.assertEqual(jobs.submit(self.instance, handle, solution), "accepted")
                self.assertEqual(jobs.submit_block(self.instance, block), "duplicate")
                self.assertEqual(jobs.active_work, 2)
                self.assertEqual(list(jobs.rewards.values()), [1_000])

    def test_fork_displaces_ancestor_and_restores_work_once(self):
        jobs = Jobs(self.instance, self.root, self.active)
        first = self.blocks["native_block"]
        second = self.blocks["aux_block"]
        for block in (first, second):
            self.assertEqual(jobs.submit_block(self.instance, block), "accepted")
        original = jobs.tips
        original_rewards = jobs.rewards.copy()
        self.assertEqual((jobs.active_work, list(original_rewards.values())), (4, [1_000]))

        # Reference 8,089 disappears. A grandchild naming a current 8,090
        # still depends on the displaced history of its parent.
        new_ref = hash256(b"replacement 8089")
        new_tip = hash256(b"replacement 8090")
        replacement = {8_089: new_ref, 8_090: new_tip}
        parent = jobs.selected
        fields = list(HEADER.unpack(self.empty_job(parent, 0, 180)[0]))
        fields[5:7] = 8_090, new_tip
        child = solve_example(HEADER.pack(*fields)[:-8], 8, LIMIT) + bytes(4)
        jobs.refresh((self.genesis, new_tip), replacement)
        self.assertEqual(jobs.tips[0], self.genesis)
        self.assertEqual((jobs.active_work, jobs.rewards), (0, {}))
        with self.assertRaises(ValueError):
            jobs.issue(child[:HEADER.size])
        for block in (first, second, child):
            self.assertEqual(jobs.submit_block(self.instance, block), "deferred")
        self.assertEqual(len(jobs.accepted), 2)

        # The same signed request can be mined on a different active history.
        rival = remine_fee_block(first, 61, reference_hash=new_ref)
        self.assertEqual(jobs.submit_block(self.instance, rival), "accepted")
        self.assertEqual(jobs.active_work, 2)
        self.assertEqual(list(jobs.rewards.values()), [1_000])
        self.assertNotEqual(jobs.rewards, original_rewards)
        jobs.refresh(original, self.active)
        self.assertEqual(jobs.tips, original)
        self.assertEqual(jobs.submit_block(self.instance, second), "duplicate")
        self.assertEqual(jobs.submit_block(self.instance, rival), "deferred")
        self.assertEqual((jobs.active_work, jobs.rewards), (4, original_rewards))
        self.assertEqual(len(jobs.selected.state.immature), 1)

    def test_expired_job_and_detached_reference(self):
        block = self.blocks["combined_block"]
        header, txs, proof = split_block(block)
        jobs = Jobs(self.instance, self.root, self.active)
        job = jobs.issue(header, txs)
        del jobs.handles[job]
        self.assertEqual(jobs.submit(self.instance, job, proof), "stale")
        jobs.refresh((self.genesis, hash256(b"replacement at 8089")))
        self.assertEqual(jobs.submit_block(self.instance, block), "deferred")
        self.assertFalse(jobs.rewards)
        self.assertFalse(jobs.accepted)
        jobs.refresh((self.genesis, self.tips[1]))
        self.assertEqual(jobs.submit(self.instance, job, proof), "stale")
        self.assertEqual(jobs.submit_block(self.instance, self.blocks["aux_block"]), "deferred")
        self.assertEqual(jobs.submit_block((wire.ZERO, self.instance[1]), block), -8)
        malformed = header + transaction_body([self.request[:-1]]) + proof
        self.assertEqual(jobs.submit_block(self.instance, malformed), "invalid")
        self.assertFalse(jobs.accepted)
        self.assertEqual(jobs.submit_block(self.instance, block), "accepted")
        self.assertEqual(jobs.rewards, {self.blocks["aux_fee_reward_id"]: 1_000})

    def empty_job(self, branch, mode, timestamp, target=None, *, above_target=False):
        if target is None:
            target = branch.target()
        header = HEADER.pack(1, mode, self.instance[1], branch.state.height + 1, branch.state.tip,
                             8_089, self.tips[1], timestamp, target.to_bytes(32, "little"),
                             hash256(b"LIP7/tx" + bytes(4)), wire.ZERO, 0, 0)
        if mode == 0:
            solved = solve_example(header[:-8], 8, target, above_target=above_target)
            return header, solved[-8:], solved + bytes(4)
        coinbase = stripped_coinbase(b"\x02\x9a\x1f", [(0, commitment_script(header))])
        proof = mine_parent(header, coinbase, above_target=above_target)
        return header, proof, header + bytes(4) + proof

    def test_jobs_across_retarget_and_same_height_fork(self):
        # A mixed-mode epoch begins at t=60. Mine to the common parent at height 59.
        chain = Jobs(self.instance, self.first, self.active)
        for height in range(2, 60):
            parent = chain.parents[chain.tips[0]]
            header, solution, _ = self.empty_job(parent, height % 2, 60 + (height - 1) * 30)
            self.assertEqual(chain.submit(self.instance, chain.issue(header), solution), "accepted")
        common = chain.parents[chain.tips[0]]
        for mode in (0, 1):
            # Both 60s use LIMIT. Different elapsed times imply different targets at 61.
            candidates = [self.empty_job(common, mode, t) for t in (1_830, 3_600)]
            # Publish the larger tip ID first so the replacement wins the equal-work tie.
            candidates.sort(key=lambda c: hash256(b"LIP7/id" + c[2][:HEADER.size]), reverse=True)
            jobs = Jobs(self.instance, common, self.active)
            stale = None
            for header, solution, block in candidates:
                self.assertEqual(int.from_bytes(HEADER.unpack(header)[8], "little"), LIMIT)
                if stale is None:
                    self.assertEqual(jobs.submit(self.instance, jobs.issue(header), solution), "accepted")
                else:
                    self.assertEqual(jobs.submit_block(self.instance, block), "accepted")
                    jobs.refresh((hash256(b"LIP7/id" + block[:HEADER.size]), self.tips[1]))
                    self.assertEqual(jobs.submit(self.instance, *stale), "stale")
                parent = jobs.parents[jobs.tips[0]]
                self.assertEqual(parent.state.height, 60)
                selected = parent.times[60]
                target = LIMIT // 2 if selected == 1_830 else LIMIT
                self.assertEqual(parent.target(), target)
                wrong = LIMIT if target < LIMIT else LIMIT // 2
                bad_header, _, wrong_block = self.empty_job(parent, 1 - mode, selected + 60, wrong)
                with self.assertRaisesRegex(ValueError, "target"):
                    jobs.issue(bad_header)
                self.assertEqual(jobs.submit_block(self.instance, wrong_block), "invalid")
                if target < LIMIT:
                    weak, nonce_or_proof, _ = self.empty_job(parent, 1 - mode, selected + 60, above_target=True)
                    self.assertEqual(jobs.submit(self.instance, jobs.issue(weak), nonce_or_proof), "invalid")
                next_header, next_solution, _ = self.empty_job(parent, 1 - mode, selected + 60)
                stale = jobs.issue(next_header), next_solution
                # Test both solutions independently while retaining the first job for the fork.
                check = Jobs(self.instance, parent, self.active)
                result = check.submit(self.instance, check.issue(next_header), next_solution)
                self.assertEqual(result, "accepted")
                self.assertEqual(check.accepted[check.tips[0]], work(target))
            self.assertEqual(jobs.submit(self.instance, *stale), "accepted")

    def test_either_tip_replaced_at_same_height(self):
        aux = self.blocks["aux_block"]
        proof = aux[HEADER.size + 4:]
        fields = list(HEADER.unpack_from(aux))
        fields[1] = 0
        native, _ = wire.solve(HEADER.pack(*fields)[:-8], 8)
        for replacement in [(self.blocks["aux_fee_id"], self.tips[1]), (self.tips[0], hash256(b"new LTC"))]:
            with self.subTest(tips=replacement):
                jobs = Jobs(self.instance, self.first, self.active)
                old = jobs.issue(native), jobs.issue(aux[:HEADER.size])
                jobs.refresh(replacement)
                with self.assertRaises(ValueError):
                    jobs.issue(native)
                for handle, solution in zip(old, (native[-8:], proof)):
                    self.assertEqual(jobs.submit(self.instance, handle, solution), "stale")
                self.assertFalse(jobs.accepted)
                # Returning to the original hashes still requires a new job.
                jobs.refresh(self.tips)
                self.assertEqual(jobs.submit(self.instance, old[1], proof), "stale")
                fresh = jobs.issue(aux[:HEADER.size])
                self.assertEqual(jobs.submit(self.instance, fresh, proof), "accepted")


if __name__ == "__main__":
    unittest.main()
