# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Rebuild the draft LIP005/LIP007 regtest fixtures and compare with vectors.json."""

import hashlib
import json
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "test" / "functional"))
from test_framework.key import ECKey  # noqa: E402

MANIFEST = (b"LIP-regtest-v3 lip005=1 lip007=1 scrypt aux=1 time=0 target=2^255-1 limit=2^255-1 "
            b"spacing=60 epoch=60 maturity=100 request=owner-sequence minref=deciding-block "
            b"nonce=branch closure=empty history=full vault-out=34560/46080")
NETWORK = bytes.fromhex("530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9")[::-1]
TARGET = 2**255 - 1
COIN = 100_000_000
SETTLEMENT_HEIGHT = 8_090 + 34_560 + 1  # First payable block after continuous support.
ZERO = bytes(32)
FINAL = b"\xff" * 4


def sha(data):
    return hashlib.sha256(data).digest()


def hash256(data):
    return sha(sha(data))


def u32(n):
    return pack("<I", n)


def small(data):
    """One-byte lengths, also valid CompactSize for every field used here."""
    if len(data) >= 253:
        raise ValueError("field too large for fixture")
    return bytes([len(data)]) + data


def message(kind, body):
    return b"LIP5\x01" + bytes([kind]) + body


def marker(kind, body):
    data = message(kind, body)
    if len(data) > 8192:
        raise ValueError("oversized peg message")
    if len(data) > 255:
        return b"\x6a\x4d" + pack("<H", len(data)) + data
    return b"\x6a" + (b"\x4c" if len(data) > 75 else b"") + bytes([len(data)]) + data


def output(value, script):
    return pack("<Q", value) + small(script)


def tx(prevout, script_sig, outputs, witness=b""):
    vin = b"\x01" + prevout + small(script_sig) + FINAL
    vout = bytes([len(outputs)]) + b"".join(outputs)
    return u32(2) + (b"\x00\x01" if witness else b"") + vin + vout + witness + u32(0)


def test_key(number):
    key = ECKey()
    key.set(number.to_bytes(32, "big"), compressed=True)
    return key


def program(key):
    return sha(b"\x21" + key.get_pubkey().get_bytes() + b"\xac")


def signed(key, reg, sequence, fee, payload):
    public = key.get_pubkey()
    unsigned = b"\x01" + reg + public.get_bytes() + pack("<QQH", sequence, fee, len(payload)) + payload
    digest = hash256(b"LIP7/regtest/sign" + unsigned)
    signature = key.sign_ecdsa(digest, rfc6979=True)
    if not public.verify_ecdsa(signature, digest):
        raise ValueError("test signature did not verify")
    return unsigned + small(signature)


def solve(prefix, width, valid=True):
    """Find a deterministic passing or failing nonce for the low regtest difficulty."""
    for nonce in range(1000):
        header = prefix + nonce.to_bytes(width, "little")
        proof = hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)
        if (int.from_bytes(proof, "little") <= TARGET) == valid:
            return header, proof
    raise ValueError("no fixture nonce found")


def blocks(reg, genesis, references, request, cancel, miner, fee):
    def header_prefix(mode, height, previous, body, fees, ltc_height=8089):
        return (pack("<HB", 1, mode) + reg + u32(height) + previous + u32(ltc_height) + references[ltc_height]
                + pack("<Q", height * 60) + TARGET.to_bytes(32, "little")
                + hash256(b"LIP7/tx" + body) + miner + pack("<Q", fees))

    body = u32(1) + u32(len(request)) + request
    prefix = header_prefix(0, 1, genesis, body, fee)
    native, work = solve(prefix, 8)
    bad_native, _ = solve(prefix, 8, valid=False)
    first_id = hash256(b"LIP7/id" + native)

    # The combined job spends a separate synthetic 1 LTC P2WSH(OP_TRUE) output.
    prevout = b"\x06" * 32 + u32(0)
    payment = [output(COIN - 10_000, b"\x00\x20" + miner)]
    transfer = tx(prevout, b"", payment, witness=b"\x01\x01\x51")
    transfer_id = hash256(tx(prevout, b"", payment))

    def auxiliary_block(height, previous, body, fees, combined=False):
        child = header_prefix(1, height, previous, body, fees) + bytes(8)
        child_id = hash256(b"LIP7/id" + child)
        commitment = b"\x6a\x44LIP7" + reg + child_id
        outputs = [output(0, commitment)]
        siblings = []
        if combined:
            # The witness root uses the wtxid. The stripped tree uses the txid.
            witness_root = hash256(ZERO + hash256(transfer))
            witness_script = b"\x6a\x24\xaa\x21\xa9\xed" + hash256(witness_root + ZERO)
            outputs = [output(10_000, b"\x00\x20" + miner), output(0, marker(2, reg)),
                       output(0, commitment), output(0, witness_script)]
            siblings.append(transfer_id)
        coinbase = tx(ZERO + FINAL, b"\x02" + pack("<H", 8090), outputs)
        root = hash256(coinbase)
        for sibling in siblings:
            root = hash256(root + sibling)
        timestamp = 1_700_008_090 if combined else 121
        parent_prefix = u32(0x20000000) + references[8089] + root + pack("<II", timestamp, 0x207fffff)
        parent, parent_work = solve(parent_prefix, 4)
        if len(native) != 227 or len(child) != 227 or len(parent) != 80:
            raise ValueError("unexpected header length")
        proof = parent + u32(len(coinbase)) + coinbase + bytes([len(siblings)]) + b"".join(siblings)
        return child + body + proof, child_id, parent_work

    auxiliary, child_id, parent_work = auxiliary_block(2, first_id, u32(0), 0)
    # A separate history includes the same request in an auxiliary first block.
    aux_fee, aux_fee_id, aux_fee_work = auxiliary_block(1, genesis, body, fee)
    # A second proof for the same fee-bearing child. Only the Litecoin job changes.
    combined, _, combined_work = auxiliary_block(1, genesis, body, fee, combined=True)

    # Settlement and unbundled cancellation are different histories after block 1.
    def advance(height, previous, ltc_height, action=None):
        body = u32(0) if action is None else u32(1) + u32(len(action)) + action
        header, _ = solve(header_prefix(0, height, previous, body, 0, ltc_height), 8)
        return header + body, hash256(b"LIP7/id" + header)

    settlement, settlement_id = advance(3, child_id, SETTLEMENT_HEIGHT)
    cancelled, cancel_id = advance(2, first_id, 8089, cancel)
    released, release_id = advance(3, cancel_id, 16153)
    return {
        "native_block": native + body,
        "native_id": first_id,
        "native_scrypt": work,
        "reward_id": hash256(b"LIP7/reward" + first_id),
        "aux_block": auxiliary,
        "aux_id": child_id,
        "aux_parent_scrypt": parent_work,
        "aux_fee_block": aux_fee,
        "aux_fee_id": aux_fee_id,
        "aux_fee_parent_scrypt": aux_fee_work,
        "aux_fee_reward_id": hash256(b"LIP7/reward" + aux_fee_id),
        "combined_block": combined,
        "combined_parent_scrypt": combined_work,
        "combined_tx": transfer,
        "settlement_block": settlement,
        "settlement_id": settlement_id,
        "cancel_block": cancelled,
        "cancel_id": cancel_id,
        "release_block": released,
        "release_id": release_id,
    }, bad_native + body, auxiliary[:-1] + b"\x01"


def fixtures():
    rules = hash256(b"LIP5/rules" + MANIFEST)
    genesis = hash256(b"LIP7/genesis" + rules)

    def context(label):
        # Distinct synthetic Litecoin histories for each profile revision.
        return hash256(b"LIP5/regtest/" + label + rules)

    opening, reference = context(b"registration"), context(b"reference")
    proposal, retirement = context(b"bundle"), context(b"retirement")
    slot = b"\x07"
    registration = slot + small(b"Regtest") + genesis + rules + pack("<HB", 1, 1)
    reg = hash256(b"LIP5/reg" + NETWORK + slot + opening + u32(1))
    activation_vote = hash256(b"LIP5/life\x01" + reg + opening + u32(1))
    retirement_vote = hash256(b"LIP5/life\x02" + reg + retirement + u32(1))

    owner = test_key(1)
    recipient = program(owner)
    miner = program(test_key(2))
    treasury = b"\xb7\x20" + reg + b"\x75\x51"
    funding = b"\x05" * 32 + u32(0)
    escrow = 100 * COIN

    def deposit(program_hash, witness=b"\x01\x01\x51"):
        outputs = [output(escrow, treasury), output(0, marker(4, reg + program_hash))]
        return tx(funding, b"", outputs, witness)

    deposit_id = hash256(deposit(recipient, witness=b""))
    net, share, side_fee = 10 * COIN, COIN // 100, 1000
    totals = pack("<QQ", net, share)
    destination = b"\x00\x20" + program(test_key(3))
    terms = recipient + pack("<QI", 0, 8089) + small(destination) + totals
    request_id = hash256(b"LIP5/request" + reg + terms)
    request = signed(owner, reg, 0, side_fee, message(7, reg + terms))
    cancel = signed(owner, reg, 1, 0, message(8, reg + request_id))
    entry = reg + b"\x01" + request_id + terms
    bundle_id = hash256(b"LIP5/bundle" + reg + proposal + u32(1))

    def payout(amount):
        outputs = [output(amount, destination), output(escrow - net - share, treasury)]
        return tx(deposit_id + u32(0), b"", outputs)

    references = {8089: reference, SETTLEMENT_HEIGHT: context(b"settlement"), 16153: context(b"release")}
    mining, bad_work, truncated = blocks(reg, genesis, references, request, cancel, miner, side_fee)
    combined = mining["combined_block"]
    return {
        "profile": MANIFEST.split()[0].decode("ascii"),
        "context": {
            "network_genesis": NETWORK,
            "manifest": MANIFEST.decode(),
            "registration_block": opening,
            "reference_block": reference,
            "settlement_reference": references[SETTLEMENT_HEIGHT],
            "release_reference": references[16153],
            "bundle_block": proposal,
            "retirement_block": retirement,
            "coinbase_output_index": 1,
            "funding_outpoint": funding,
            "funding_value": escrow + 1000,
            "funding_script": b"\x00\x20" + sha(b"\x51"),
        },
        "lifecycle": {
            "rules": rules,
            "genesis": genesis,
            "registration_script": marker(1, registration),
            "registration_id": reg,
            "activation_ack_script": marker(3, activation_vote),
            "retirement_script": marker(2, reg),
            "retirement_ack_script": marker(3, retirement_vote),
        },
        "deposit": {
            "recipient": recipient,
            "treasury_script": treasury,
            "deposit_tx": deposit(recipient),
            "deposit_txid": deposit_id,
            "credit_height": 8066 + 23,
        },
        "withdrawal": {
            "owner": recipient,
            "nonce": 0,
            "destination": destination,
            "request_tx": request,
            "request_txid": hash256(b"LIP7/regtest/tx" + request),
            "request_id": request_id,
            "cancel_tx": cancel,
            "last_admission": 8089 + 8064,
            "bundle_script": marker(5, entry + totals),
            "bundle_id": bundle_id,
            "support_script": marker(6, reg + b"\x01" + bundle_id),
            "oppose_script": marker(6, reg + b"\x02"),
            "abstain_script": marker(6, reg + b"\x00"),
            "payout_tx": payout(net),
            "payout_txid": hash256(payout(net)),
            "escrow_after": escrow - net - share,
        },
        "mining": mining,
        "negative": [
            {"object": "deposit_tx", "hex": deposit(ZERO), "expect": "reject zero recipient"},
            {"object": "request_tx", "hex": signed(test_key(2), reg, 0, side_fee, message(7, reg + terms)),
             "expect": "reject mismatched owner"},
            {"object": "bundle_script", "hex": marker(5, entry + pack("<QQ", net, share + 1)),
             "expect": "ignore incorrect fee total"},
            {"object": "support_script", "hex": marker(6, reg + b"\x01"),
             "expect": "ignore missing proposal ID"},
            {"object": "payout_tx", "hex": payout(net - 1), "expect": "reject altered payout"},
            {"object": "native_block", "hex": bad_work, "expect": "reject work above target"},
            {"object": "aux_block", "hex": truncated, "expect": "reject missing Merkle sibling"},
            {"object": "combined_block", "hex": combined[:-1] + bytes([combined[-1] ^ 1]),
             "expect": "reject incorrect Merkle sibling"},
        ],
    }


def main():
    if MANIFEST not in (HERE / "regtest.md").read_bytes().splitlines():
        sys.exit("regtest manifest mismatch")
    encoded = json.dumps(fixtures(), default=bytes.hex, indent=2)
    if sys.argv[1:] == ["--print"]:
        print(encoded)
    elif sys.argv[1:]:
        sys.exit("usage: check_vectors.py [--print]")
    elif json.loads(encoded) != json.loads((HERE / "vectors.json").read_text(encoding="utf8")):
        sys.exit("vector mismatch, compare with --print output")
    else:
        print("LIP005 and LIP007 regtest vectors match")


if __name__ == "__main__":
    main()
