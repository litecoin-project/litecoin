# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""LIP005 wallet history and policy examples. Ordinary funding checks are assumed."""

from dataclasses import dataclass, replace
import json
from pathlib import Path
from typing import Optional
import unittest

import check_vectors as wire


COIN = wire.COIN
CHANGE_SCRIPT = b"\x00\x14" + b"\x11" * 20


def decode_treasury(script):
    """Only the script-level fields. The tracked outpoint requires a chain view."""
    if len(script) == 36 and script[:2] == b"\xb7\x20" and script[-2:] == b"\x75\x51":
        return {"type": "drivechain", "registration": script[2:34].hex()}
    return None


@dataclass(frozen=True)
class FinalInput:
    """Decoded PSBT input fields, with the UTXO provided by the signer."""
    value: int
    script: bytes
    script_sig: bytes = b""
    witness: tuple = ()


@dataclass(frozen=True)
class Deposit:
    previous: Optional[bytes]
    funding: tuple
    script: bytes
    value: int
    marker: bytes
    change: int = 0

    def outputs(self):
        outputs = [(self.value, self.script), (0, self.marker)]
        if self.change:
            outputs.append((self.change, CHANGE_SCRIPT))
        return outputs

    def wallet_coins(self, scripts):
        return {i: value for i, (value, script) in enumerate(self.outputs())
                if value and script in scripts and decode_treasury(script) is None}

    def stripped(self):
        inputs = ((self.previous,) if self.previous is not None else ()) + self.funding
        outputs = [wire.output(value, script) for value, script in self.outputs()]
        vin = b"".join(outpoint + b"\x00" + wire.FINAL for outpoint in inputs)
        return (wire.u32(2) + bytes([len(inputs)]) + vin + bytes([len(outputs)])
                + b"".join(outputs) + wire.u32(0))

    def outpoint(self):
        return wire.hash256(self.stripped()) + wire.u32(0)

    def signing_indices(self, owned):
        # Index zero of a top-up must stay unsigned even if its script was imported.
        return [i for i, outpoint in enumerate(self.funding, start=int(self.previous is not None))
                if outpoint in owned]

    def allows_deposit(self, active, current, coins):
        """Additional eligibility for an otherwise standard deposit."""
        decoded = decode_treasury(self.script)
        if active is None or not decoded or decoded["registration"] != active.hex():
            return False
        if self.previous != current or (current is not None and current not in coins):
            return False
        if not 1 <= len(self.funding) <= 16 or len(set(self.funding)) != len(self.funding):
            return False
        if current in self.funding or not all(point in coins for point in self.funding):
            return False
        recipient = self.marker[-32:]
        if len(recipient) != 32 or recipient == wire.ZERO or self.marker != wire.marker(4, active + recipient):
            return False
        increase = self.value - coins.get(current, 0)
        return 0 < increase <= sum(coins[p] for p in self.funding) - self.change and self.change >= 0

    def extract(self, active, current, utxos, inputs):
        """Contextual PSBT completion using the v3 P2WSH(OP_TRUE) funding fixture."""
        coins = {p: value for p, (value, _) in utxos.items()}
        if not self.allows_deposit(active, current, coins):
            return None
        prevouts = ((current,) if current is not None else ()) + self.funding
        if len(inputs) != len(prevouts):
            return None
        witnesses = []
        for point, item in zip(prevouts, inputs):
            if item.script_sig or (item.value, item.script) != utxos[point]:
                return None
            if point == current:
                if item.script != self.script or item.witness:
                    return None
            elif item.script != b"\x00\x20" + wire.sha(b"\x51") or item.witness != (b"\x51",):
                return None
            witnesses.append(bytes([len(item.witness)]) + b"".join(map(wire.small, item.witness)))
        raw = self.stripped()
        return raw[:4] + b"\x00\x01" + raw[4:-4] + b"".join(witnesses) + raw[-4:]

    def wallet_entries(self, coins, owned, scripts):
        """Return sends by output index and a single fee for a validated deposit."""
        if self.previous is not None and self.previous not in coins:
            return None
        if any(p not in coins or p not in owned for p in self.funding):
            return None
        increase = self.value - coins.get(self.previous, 0)
        fee = sum(coins[p] for p in self.funding) - self.change - increase
        if increase <= 0 or fee < 0:
            raise ValueError("inconsistent deposit")
        sends = {0: -increase}
        if self.change and 2 not in self.wallet_coins(scripts):
            sends[2] = -self.change
        return sends, -fee

    def wallet_amounts(self, coins, owned, scripts=(CHANGE_SCRIPT,)):
        entries = self.wallet_entries(coins, owned, scripts)
        if entries is None:
            return None
        sends, fee = entries
        return {"amount": sum(sends.values()), "fee": fee}


def reconcile(deposit, spends, active, current, coins, *, held=False, confirmed=(), other_spends=(), approve=False):
    """One deposit and its descendants. Persist the hold independently of chain confirmation."""
    txid = deposit.outpoint()[:32]
    family = {txid: deposit.funding}
    for child, inputs in spends:  # Parent before child, ordinary spends prechecked.
        if any(p[:32] in family for p in inputs):
            family[child] = inputs
    unclaimed = coins.keys() - set(other_spends)
    pending = tuple(t for t in family if t not in confirmed)
    ordinary = {p for t in pending for p in family[t]}
    needed = {p for p in ordinary if p[:32] not in pending}
    if txid in pending and not deposit.allows_deposit(active, current, coins):
        held = True
    elif not unclaimed.issuperset(needed):
        held = True
    elif approve:
        held = False
    # Only offer existing unspent coins. Held change from an unconfirmed parent is absent.
    return (True, (), needed & unclaimed) if held else (False, pending, set())


class WalletTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = json.loads(Path(__file__).with_name("vectors.json").read_text(encoding="utf8"))
        cls.reg = bytes.fromhex(data["lifecycle"]["registration_id"])
        cls.script = bytes.fromhex(data["deposit"]["treasury_script"])
        recipient = bytes.fromhex(data["deposit"]["recipient"])
        marker = wire.marker(4, cls.reg + recipient)
        funding = bytes.fromhex(data["context"]["funding_outpoint"])
        cls.first = Deposit(None, (funding,), cls.script, 100 * COIN, marker)
        cls.first_id = bytes.fromhex(data["deposit"]["deposit_txid"]) + wire.u32(0)
        cls.signed_first = bytes.fromhex(data["deposit"]["deposit_tx"])
        cls.funding_script = bytes.fromhex(data["context"]["funding_script"])
        cls.topup = Deposit(cls.first_id, (b"\x06" * 32 + wire.u32(1),), cls.script, 110 * COIN, marker)
        cls.coins = {funding: data["context"]["funding_value"], cls.first_id: cls.first.value,
                     cls.topup.funding[0]: 10 * COIN + 1_000}
        cls.owned = {funding, *cls.topup.funding}

    def test_exact_script_has_no_address_or_wrappers(self):
        decoded = decode_treasury(self.script)
        self.assertEqual(decoded, {"type": "drivechain", "registration": self.reg.hex()})
        for field in ("address", "p2sh", "segwit", "p2sh-segwit"):
            self.assertNotIn(field, decoded)
        for other in (b"\xb7", b"\xb7\x01\x07\x51", self.script[:-1], self.script + b"\x00",
                      b"\xb7\x1f" + self.script[2:], self.script[:-2] + b"\x51\x51"):
            self.assertIsNone(decode_treasury(other))

    def test_wallet_owns_only_ordinary_change(self):
        scripts = {self.script, self.first.marker, CHANGE_SCRIPT}
        self.assertEqual(self.first.wallet_coins(scripts), {})
        self.assertEqual(replace(self.topup, change=COIN).wallet_coins(scripts), {2: COIN})
        self.assertEqual(self.first.signing_indices(self.owned), [0])
        self.assertEqual(self.topup.signing_indices(self.owned | {self.first_id}), [1])

    def test_contextual_psbt_extraction(self):
        funding = FinalInput(self.coins[self.first.funding[0]], self.funding_script, witness=(b"\x51",))
        utxos = {self.first.funding[0]: (funding.value, funding.script)}
        self.assertEqual(self.first.extract(self.reg, None, utxos, [funding]), self.signed_first)
        self.assertIsNone(self.first.extract(self.reg, None, utxos, [replace(funding, witness=())]))

        treasury = FinalInput(self.first.value, self.script)
        funding = replace(funding, value=self.coins[self.topup.funding[0]])
        utxos = {self.first_id: (treasury.value, treasury.script),
                 self.topup.funding[0]: (funding.value, funding.script)}
        inputs = [treasury, funding]
        raw = self.topup.stripped()
        extracted = self.topup.extract(self.reg, self.first_id, utxos, inputs)
        # The treasury stays empty. The funding input has the sole witness.
        self.assertEqual(extracted, raw[:4] + b"\x00\x01" + raw[4:-4] + b"\x00\x01\x01\x51" + raw[-4:])
        self.assertFalse(treasury.script_sig or treasury.witness)
        for invalid in ([treasury], [funding, treasury],
                        [replace(treasury, value=1), funding], [replace(treasury, script=b"\x51"), funding],
                        [replace(treasury, script_sig=b"\x00"), funding], [replace(treasury, witness=(b"",)), funding],
                        [treasury, replace(funding, witness=())], [treasury, replace(funding, witness=(b"\x52",))],
                        [treasury, replace(funding, value=1)]):
            self.assertIsNone(self.topup.extract(self.reg, self.first_id, utxos, invalid))
        for active, current in ((None, self.first_id), (self.reg, None), (self.reg, self.topup.outpoint()),
                                (self.reg[::-1], self.first_id)):
            self.assertIsNone(self.topup.extract(active, current, utxos, inputs))
        for missing in utxos:
            partial = utxos.copy()
            del partial[missing]
            self.assertIsNone(self.topup.extract(self.reg, self.first_id, partial, inputs))
        # Even matching PSBT metadata cannot turn a different prevout script into a treasury.
        wrong = replace(treasury, script=b"\x51")
        utxos[self.first_id] = (wrong.value, wrong.script)
        self.assertIsNone(self.topup.extract(self.reg, self.first_id, utxos, [wrong, funding]))

    def test_recognition_does_not_grant_relay(self):
        self.assertTrue(self.first.allows_deposit(self.reg, None, self.coins))
        self.assertTrue(self.topup.allows_deposit(self.reg, self.first_id, self.coins))
        self.assertFalse(self.first.allows_deposit(None, None, self.coins))  # Before enforcement.
        self.assertFalse(self.first.allows_deposit(self.reg, self.first_id, self.coins))
        self.assertFalse(self.topup.allows_deposit(self.reg, None, self.coins))  # Untracked lookalike.
        self.assertFalse(self.topup.allows_deposit(self.reg[::-1], self.first_id, self.coins))
        for invalid in (replace(self.topup, script=self.script[:-1]),
                        replace(self.topup, marker=wire.marker(4, self.reg[::-1] + self.reg)),
                        replace(self.topup, value=self.first.value),
                        replace(self.topup, funding=())):
            self.assertFalse(invalid.allows_deposit(self.reg, self.first_id, self.coins))

    def test_initial_and_topup_history_with_change(self):
        self.assertEqual(self.first.outpoint(), self.first_id)
        for deposit, increase in ((self.first, 100 * COIN), (self.topup, 10 * COIN)):
            for change in (0, 2 * COIN):
                candidate = replace(deposit, change=change)
                coins = self.coins.copy()
                coins[candidate.funding[0]] += change
                self.assertTrue(candidate.allows_deposit(self.reg, candidate.previous, coins))
                row = candidate.wallet_amounts(coins, self.owned)
                self.assertEqual(row, {"amount": -increase, "fee": -1_000})
                self.assertEqual(row["amount"] + row["fee"], change - coins[candidate.funding[0]])

    def test_external_change_is_a_second_send(self):
        tx = replace(self.topup, change=2 * COIN)
        coins = {**self.coins, tx.funding[0]: 12 * COIN + 1_000}
        self.assertTrue(tx.allows_deposit(self.reg, self.first_id, coins))
        self.assertEqual(tx.wallet_entries(coins, self.owned, {CHANGE_SCRIPT}), ({0: -10 * COIN}, -1_000))
        self.assertEqual(tx.wallet_entries(coins, self.owned, set()), ({0: -10 * COIN, 2: -2 * COIN}, -1_000))
        row = tx.wallet_amounts(coins, self.owned, set())
        self.assertEqual(row["amount"] + row["fee"], -coins[tx.funding[0]])
        self.assertEqual(tx.wallet_coins(set()), {})
        self.assertIsNone(tx.wallet_entries(coins, set(), set()))

    def test_incomplete_or_shared_funding(self):
        for missing in (self.first_id, self.topup.funding[0]):
            coins = self.coins.copy()
            del coins[missing]
            self.assertIsNone(self.topup.wallet_amounts(coins, self.owned))
            self.assertFalse(self.topup.allows_deposit(self.reg, self.first_id, coins))
        other = b"\x07" * 32 + wire.u32(0)
        mixed = replace(self.topup, funding=self.topup.funding + (other,))
        coins = {**self.coins, other: COIN}
        coins[mixed.funding[0]] -= COIN
        self.assertTrue(mixed.allows_deposit(self.reg, self.first_id, coins))
        self.assertIsNone(mixed.wallet_amounts(coins, self.owned))
        self.assertEqual(mixed.signing_indices(self.owned), [1])
        self.assertEqual(mixed.wallet_amounts(coins, self.owned | {other}), {"amount": -10 * COIN, "fee": -1_000})

    def test_disjoint_first_deposits_and_wallet_recovery(self):
        deposit = replace(self.first, change=2 * COIN)
        original = deposit.outpoint()[:32]
        funding = deposit.funding[0]
        extra = b"\x31" * 32 + wire.u32(0)
        coins = {funding: deposit.value + deposit.change + 1_000, extra: COIN}
        child, grandchild = b"\x32" * 32, b"\x33" * 32
        spends = [(child, (original + wire.u32(2), extra)), (grandchild, (child + wire.u32(0),))]
        self.assertEqual(reconcile(deposit, spends, self.reg, None, coins),
                         (False, (original, child, grandchild), set()))

        # A first deposit with entirely separate inputs won the same registration.
        winner = replace(self.first, funding=(b"\x44" * 32 + wire.u32(0),), value=5 * COIN)
        current = winner.outpoint()
        branch = {**coins, current: winner.value}
        held, retry, available = reconcile(deposit, spends, self.reg, current, branch)
        self.assertTrue(held)
        self.assertEqual(retry, ())
        self.assertEqual(available, {funding, extra})
        # Restore a saved hold before forced startup rebroadcast. Honor other spends.
        restored = json.loads(json.dumps({"held": held}))
        self.assertEqual(reconcile(deposit, spends, self.reg, current, branch, other_spends={extra}, **restored),
                         (True, (), {funding}))
        rebuilt = replace(deposit, previous=current, value=deposit.value + winner.value)
        self.assertEqual(reconcile(rebuilt, [], self.reg, current, branch),
                         (False, (rebuilt.outpoint()[:32],), set()))

        # A disconnection or later payout can empty the treasury again. Require explicit recheck.
        self.assertEqual(reconcile(deposit, spends, self.reg, None, coins, held=held), (True, (), {funding, extra}))
        self.assertEqual(reconcile(deposit, spends, self.reg, None, coins, held=held, approve=True),
                         (False, (original, child, grandchild), set()))
        for active, occupied in ((self.reg[::-1], ()), (None, ()), (self.reg, (funding,)), (self.reg, (extra,))):
            self.assertEqual(reconcile(deposit, spends, active, None, coins, held=held,
                                       other_spends=occupied, approve=True)[:2], (True, ()))

        # The original can still confirm on a replacement branch. Honor the actual UTXOs.
        confirmed = {deposit.outpoint(): deposit.value, original + wire.u32(2): deposit.change, extra: COIN}
        self.assertEqual(reconcile(deposit, spends, self.reg, deposit.outpoint(), confirmed,
                                   confirmed={original}, held=held), (True, (), {original + wire.u32(2), extra}))
        self.assertEqual(reconcile(deposit, spends, self.reg, deposit.outpoint(), confirmed,
                                   confirmed={original}, held=held, approve=True), (False, (child, grandchild), set()))

    def test_disconnect_and_rebuild_against_new_treasury(self):
        # Confirmed rows are indexed by txid. Disconnect the top-up and restore the parent.
        history = {tx.outpoint()[:32]: tx.wallet_amounts(self.coins, self.owned)
                   for tx in (self.first, self.topup)}
        old = history.pop(self.topup.outpoint()[:32])
        self.assertEqual(sum(row["amount"] for row in history.values()), -100 * COIN)
        # A different depositor adds 5 LTC on the replacement branch.
        other_input = b"\x08" * 32 + wire.u32(0)
        other = replace(self.topup, funding=(other_input,), value=105 * COIN)
        current = other.outpoint()
        coins = {**self.coins, current: other.value}
        self.assertFalse(self.topup.allows_deposit(self.reg, current, coins))
        rebuilt = replace(self.topup, previous=current, value=other.value + 10 * COIN)
        self.assertTrue(rebuilt.allows_deposit(self.reg, current, coins))
        self.assertNotEqual(rebuilt.outpoint(), self.topup.outpoint())
        history[rebuilt.outpoint()[:32]] = rebuilt.wallet_amounts(coins, self.owned)
        self.assertEqual(history[rebuilt.outpoint()[:32]], old)
        self.assertEqual(sum(row["amount"] + row["fee"] for row in history.values()), -110 * COIN - 2_000)

    def test_ordered_payout_after_topup(self):
        # The approved entries are already in request ID order, with distinct fee shares.
        recipients = [(3 * COIN, 1_000, CHANGE_SCRIPT), (7 * COIN, 2_000, b"\x00\x20" + self.reg)]
        approved = [wire.output(net, script) for net, _, script in recipients]
        debit = sum(net + share for net, share, _ in recipients)

        def matches(payout):
            expected = approved + [wire.output(self.topup.value - debit, self.script)]
            return payout == wire.tx(self.topup.outpoint(), b"", expected)

        remainder = wire.output(100 * COIN - 3_000, self.script)
        current = self.topup.outpoint()
        self.assertTrue(matches(wire.tx(current, b"", approved + [remainder])))
        self.assertFalse(matches(wire.tx(self.first_id, b"", approved + [remainder])))
        self.assertFalse(matches(wire.tx(current, b"", approved[::-1] + [remainder])))
        wrong = wire.output(3 * COIN, b"\x00\x14" + b"\x22" * 20)
        self.assertFalse(matches(wire.tx(current, b"", [wrong, approved[1], remainder])))
        self.assertFalse(matches(wire.tx(current, b"", approved + [wire.output(100 * COIN, self.script)])))


if __name__ == "__main__":
    unittest.main()
