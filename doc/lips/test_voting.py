# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""LIP005 lifecycle and withdrawal voting with decoded coinbase choices."""

from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Optional
import unittest


LIFECYCLE_WINDOW = 8_064
VOTING_WINDOW = 46_080
THRESHOLD = 34_560
ABSTAIN = "abstain"
OPPOSE = "oppose all"


@dataclass
class Lifecycle:
    action: str
    opened: int
    vote_id: str
    approvals: set = field(default_factory=set)

    def acknowledge(self, height, ids):
        if self.opened < height <= self.opened + LIFECYCLE_WINDOW and self.vote_id in ids:
            self.approvals.add(height)

    def state_at(self, height):
        """State at the start of a block. Both votes use the entire window."""
        if height <= self.opened + LIFECYCLE_WINDOW:
            return "proposed" if self.action == "activate" else "active"
        passed = len(self.approvals) >= 4_033
        if self.action == "activate":
            return "active" if passed else "available"
        return "retiring" if passed else "active"


@dataclass(frozen=True)
class Registration:
    reg: str
    genesis: str
    state: str
    vote: Optional[Lifecycle]
    activation: Optional[int] = None
    escrow: int = 0
    pending: tuple = ()
    authorization: Optional[str] = None


def advance_slots(slots, height, proposals=(), retirements=(), acknowledgments=()):
    """Return the end-of-block view. The previous map remains usable on disconnect."""
    result = slots.copy()
    # Check the start state and earlier accepted outputs before freeing any slots.
    for slot, reg, genesis, vote_id in proposals:
        if 0 <= slot <= 255 and slot not in result and all(r.genesis != genesis for r in result.values()):
            vote = Lifecycle("activate", height, vote_id)
            result[slot] = Registration(reg, genesis, "proposed", vote)
    for slot, reg, vote_id in retirements:
        entry = result.get(slot)
        if entry and entry.reg == reg and entry.state == "active" and entry.vote is None:
            result[slot] = replace(entry, vote=Lifecycle("retire", height, vote_id))

    for slot, entry in slots.items():
        if entry.state == "retiring" and not (entry.escrow or entry.pending or entry.authorization):
            del result[slot]
        vote = entry.vote
        if vote is None:
            continue
        if vote.vote_id in acknowledgments:
            vote = replace(vote, approvals=vote.approvals.copy())
            vote.acknowledge(height, acknowledgments)
            result[slot] = replace(entry, vote=vote)
        if height == vote.opened + LIFECYCLE_WINDOW:
            state = vote.state_at(height + 1)
            if state == "available":
                del result[slot]
            else:
                activation = height if vote.action == "activate" else entry.activation
                result[slot] = replace(entry, state=state, vote=None, activation=activation)
    return result


class Contest:
    """One contest through approval. Proposal IDs represent prechecked candidates."""

    def __init__(self, parent_height):
        self.height = parent_height
        self.scores = {}
        self.deadlines = {}
        self.results = {}
        self.winner = None

    def connect(self, votes=(), proposals=()):
        self.height += 1
        if self.winner is not None:
            return
        # Ignore malformed (None), stale and unknown choices before resolving conflicts.
        choices = {v for v in votes if v in self.scores or v in (ABSTAIN, OPPOSE)}
        choice = choices.pop() if len(choices) == 1 else ABSTAIN
        if choice != ABSTAIN:
            for proposal, score in self.scores.items():
                self.scores[proposal] = max(0, score + (1 if proposal == choice else -1))
            if self.scores.get(choice) == THRESHOLD:
                self.winner = choice

        for proposal, score in list(self.scores.items()):
            remaining = self.deadlines[proposal] - self.height
            if self.winner is not None:
                result = "approved" if proposal == self.winner else "lost"
            elif remaining == 0:
                result = "expired"
            elif score + remaining < THRESHOLD:
                result = "rejected"
            else:
                continue
            self.results[proposal] = result
            del self.scores[proposal]
            del self.deadlines[proposal]

        if self.winner is None and len(self.scores) < 8:
            for proposal in proposals:
                if proposal not in self.scores and proposal not in self.results:
                    self.scores[proposal] = 0
                    self.deadlines[proposal] = self.height + VOTING_WINDOW
                    break

    def repeat(self, blocks, votes=()):
        for _ in range(blocks):
            self.connect(votes)


@lru_cache(maxsize=8)
def continuous_approval(proposal_height):
    """Find the first approval height by applying one support vote per block."""
    contest = Contest(proposal_height - 1)
    contest.connect(proposals=("A",))
    while "A" in contest.scores:
        contest.connect(("A",))
    if contest.winner != "A":
        raise AssertionError("continuous support failed to reach approval")
    return contest.height


class LifecycleTests(unittest.TestCase):
    def test_threshold_last_block_and_tie(self):
        for action, initial, success, failure in [
            ("activate", "proposed", "active", "available"),
            ("retire", "active", "retiring", "active"),
        ]:
            with self.subTest(action=action):
                vote = Lifecycle(action, 10, "V")
                vote.acknowledge(10, ("V",))
                vote.acknowledge(11, (None, "old"))
                for height in range(12, 12 + 4_032):
                    vote.acknowledge(height, ("V", "V"))
                vote.acknowledge(8075, ("V",))
                self.assertEqual(len(vote.approvals), 4_032)
                self.assertEqual(vote.state_at(8075), failure)
                vote.acknowledge(8074, ("V",))
                self.assertEqual(vote.state_at(8074), initial)
                self.assertEqual(vote.state_at(8075), success)

    def test_first_eligible_slot_and_genesis(self):
        slots = advance_slots({}, 1, proposals=[
            (-1, "invalid", "A", "a"), (256, "invalid", "A", "a"),
            (0, "first", "A", "a"), (0, "occupied", "B", "b"),
            (255, "duplicate", "A", "c"), (255, "second", "B", "d"),
        ])
        self.assertEqual({i: r.reg for i, r in slots.items()}, {0: "first", 255: "second"})
        retry = [(0, "new", "A", "e")]
        for height in range(2, 8_065):
            slots = advance_slots(slots, height)
        failed = advance_slots(slots, 8_065, retry)
        self.assertEqual(failed, {})  # Both votes fail.
        self.assertEqual(advance_slots(failed, 8_066, retry)[0].reg, "new")

    def test_activation_empty_retirement_reuse_and_rollback(self):
        def before_decision(slots):
            vote = slots[7].vote
            for offset in range(1, LIFECYCLE_WINDOW):
                acks = (vote.vote_id,) if offset <= 4_032 else ()
                slots = advance_slots(slots, vote.opened + offset, acknowledgments=acks)
            return slots

        proposed = advance_slots({}, 1, [(7, "old", "G", "activate")], acknowledgments=("activate",))
        self.assertFalse(proposed[7].vote.approvals)
        before = before_decision(proposed)
        self.assertEqual(before[7].state, "proposed")  # A deposit in block 8,065 is too early.
        active = advance_slots(before, 8_065, acknowledgments=("activate",))
        self.assertEqual((active[7].state, active[7].activation), ("active", 8_065))
        retirement = advance_slots(active, 8_066, proposals=[(8, "duplicate", "G", "other")],
                                   retirements=[(7, "old", "retire"), (7, "old", "second")])
        self.assertNotIn(8, retirement)
        self.assertEqual(retirement[7].vote.vote_id, "retire")
        tally = before_decision(retirement)
        retiring = advance_slots(tally, 16_130, acknowledgments=("retire",))
        self.assertEqual(retiring[7].state, "retiring")
        retry = [(7, "new", "G", "activate-new")]
        closed = advance_slots(retiring, 16_131, retry + [(8, "duplicate", "G", "other")])
        self.assertEqual(closed, {})  # Neither slot nor genesis can be reused in the closure block.
        for obligation in (dict(escrow=1), dict(pending=("A",)), dict(authorization="A")):
            held = {7: replace(retiring[7], **obligation)}
            self.assertEqual(advance_slots(held, 16_131, retry), held)
        reused = advance_slots(closed, 16_132, retry, acknowledgments=("activate",))
        self.assertEqual(reused[7], Registration("new", "G", "proposed", Lifecycle("activate", 16_132, "activate-new")))

        # Disconnect reuse, closure and the deciding acknowledgment. A replacement abstention fails.
        history = [tally, retiring, closed, reused]
        history.pop()
        self.assertNotIn(7, history[-1])
        history.pop()
        self.assertEqual(history[-1][7].reg, "old")
        history.pop()
        self.assertEqual(len(history[-1][7].vote.approvals), 4_032)
        restored = advance_slots(history[-1], 16_130)
        self.assertEqual(restored, active)
        self.assertEqual(advance_slots(restored, 16_131, retry), active)

    def test_retirement_vote_and_withdrawals_run_together(self):
        retirement = Lifecycle("retire", 1, "retirement")
        contest = Contest(1)
        for height in range(2, 8066):
            retirement.acknowledge(height, ("retirement",))
            contest.connect(("A",), proposals=("A",) if height == 2 else ())
        self.assertEqual(retirement.state_at(8065), "active")
        self.assertEqual(retirement.state_at(8066), "retiring")
        self.assertEqual(contest.scores, {"A": 8063})
        contest.connect(("A",), proposals=("B",))
        self.assertEqual(contest.scores, {"A": 8064, "B": 0})


class WithdrawalTests(unittest.TestCase):
    def test_competing_bundles_and_vote_normalization(self):
        contest = Contest(0)
        contest.connect(("A",), proposals=("A", "B"))
        self.assertEqual(contest.scores, {"A": 0})
        contest.connect(("A", "B"), proposals=("B",))
        self.assertEqual(contest.scores, {"A": 1, "B": 0})
        for votes, scores in [
            (("A", "A", None, "unknown"), (2, 0)),
            (("B",), (1, 1)),
            (("A", "B"), (1, 1)),
            (("A", ABSTAIN), (1, 1)),
            ((ABSTAIN,), (1, 1)),
            ((), (1, 1)),
            ((OPPOSE, OPPOSE), (0, 0)),
            ((OPPOSE,), (0, 0)),
        ]:
            contest.connect(votes)
            self.assertEqual(contest.scores, dict(zip(("A", "B"), scores)))

    def test_three_quarters_with_opposition(self):
        self.assertEqual(THRESHOLD * 4, VOTING_WINDOW * 3)
        # Approval and expiry follow Litecoin block heights, shown here at target spacing.
        self.assertEqual(THRESHOLD * 150, 60 * 86_400)
        self.assertEqual(VOTING_WINDOW * 150, 80 * 86_400)
        contest = Contest(0)
        contest.connect(proposals=("A",))
        contest.repeat(VOTING_WINDOW // 2, ("A",))
        self.assertIsNone(contest.winner)
        contest.repeat(32_768 - VOTING_WINDOW // 2, ("A",))
        self.assertEqual(contest.scores, {"A": 32_768})
        contest.connect((OPPOSE,))
        self.assertEqual(contest.scores, {"A": 32_767})
        # Even 75% of the full window in support leaves one point short after opposition.
        contest.repeat(THRESHOLD - 32_768, ("A",))
        self.assertEqual(contest.scores, {"A": 34_559})
        self.assertIsNone(contest.winner)
        contest.connect(("A",))
        self.assertEqual(contest.winner, "A")

    def test_rival_can_lose_before_approval(self):
        contest = Contest(0)
        contest.connect(proposals=("A",))
        contest.connect(proposals=("B",))
        for votes in [("A",), ("A",), ("B",), ("A", "B"), (OPPOSE,)]:
            contest.connect(votes)
        self.assertEqual(contest.scores, {"A": 0, "B": 0})
        contest.repeat(11_515, ("A",))
        self.assertEqual(contest.scores, {"A": 11_515, "B": 0})
        contest.connect(("A",))
        self.assertEqual(contest.results, {"B": "rejected"})
        self.assertEqual(contest.scores, {"A": 11_516})
        contest.repeat(THRESHOLD - 11_516, ("A",))
        self.assertEqual(contest.winner, "A")

    def test_approval_closes_rivals_and_blocks_new_proposals(self):
        contest = Contest(0)
        contest.connect(proposals=("A",))
        contest.repeat(THRESHOLD - 2, ("A",))
        # A rival proposed at the start would already be rejected as unreachable.
        contest.connect(("A",), proposals=("B",))
        self.assertEqual(contest.scores, {"A": 34_559, "B": 0})
        self.assertIsNone(contest.winner)
        contest.connect(("A",), proposals=("C",))
        self.assertEqual(contest.results, {"A": "approved", "B": "lost"})
        self.assertEqual(contest.scores, {})
        contest.connect(("C",), proposals=("C",))
        self.assertEqual(contest.scores, {})

    def test_early_rejection_and_stale_vote(self):
        contest = Contest(0)
        contest.connect(proposals=("A",))
        contest.repeat(11_519)
        contest.connect(proposals=("B",))
        self.assertEqual(contest.scores, {"A": 0, "B": 0})
        contest.connect()
        self.assertEqual(contest.results, {"A": "rejected"})
        contest.connect(("A", "B"))
        self.assertEqual(contest.scores, {"B": 1})

    def test_unreachable_one_block_before_expiry(self):
        contest = Contest(0)
        contest.connect(proposals=("A",))
        contest.repeat(11_519)
        contest.repeat(34_559, ("A",))
        self.assertEqual(contest.deadlines["A"] - contest.height, 2)
        contest.connect((OPPOSE,))
        self.assertEqual(contest.results["A"], "rejected")  # 34,558 with one vote left.

    def test_approval_before_expiry_on_last_vote(self):
        for votes, expected in [(("A",), "approved"), ((), "expired")]:
            with self.subTest(last_vote=votes):
                contest = Contest(0)
                contest.connect(proposals=("A",))
                contest.repeat(11_520)
                contest.repeat(34_559, ("A",))
                self.assertEqual(contest.scores, {"A": 34_559})
                contest.connect(votes)
                self.assertEqual(contest.height, 46_081)
                self.assertEqual(contest.results["A"], expected)


if __name__ == "__main__":
    unittest.main()
