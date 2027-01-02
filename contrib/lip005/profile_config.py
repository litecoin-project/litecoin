# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Check a candidate LIP007 profile and derive its registration offline."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import pack
from typing import NamedTuple


# Litecoin block hashes in src/chainparams.cpp are printed in display order.
NETWORKS = {chain: bytes.fromhex(genesis)[::-1].hex() for chain, genesis in {
    "regtest": "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9",
    "main": "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2",
    "test": "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0",
}.items()}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identifier(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value), "Expected a 32-byte lowercase ID")
    return bytes.fromhex(value)


def unique_keys(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON key")
    return obj


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_keys)


def hash256(data):
    return sha256(sha256(data).digest()).digest()


class Profile(NamedTuple):
    """Production manifest inputs. All 32-byte values use lowercase wire-order hex."""

    networkgenesis: str
    algorithm: int
    aux: bool
    genesis_time: int
    initial_target: str
    limit: str
    spacing: int
    epoch: int

    def validate(self):
        require(any(identifier(self.networkgenesis)), "Empty network genesis")
        require(type(self.algorithm) is int and self.algorithm in (1, 2), "Unknown native algorithm")
        require(type(self.aux) is bool and (not self.aux or self.algorithm == 1), "Invalid AuxPoW setting")
        require(type(self.genesis_time) is int and 0 <= self.genesis_time < 2**64 - 1, "Invalid genesis time")
        initial = int.from_bytes(identifier(self.initial_target), "little")
        limit = int.from_bytes(identifier(self.limit), "little")
        require(0 < initial <= limit, "Invalid initial target or limit")
        require(type(self.spacing) is int and 1 <= self.spacing < 2**64, "Invalid spacing")
        require(type(self.epoch) is int and 2 <= self.epoch < 2**32 and (self.epoch - 1) * self.spacing >= 4,
                "Invalid retarget interval")

    @property
    def manifest(self):
        # Keep the exact order, spelling and absence of a final newline in ProfileSpec::Production.
        return (f"LIP-production-v1 network={self.networkgenesis} lip005=1 lip007=1 accounts=v3"
                f" algorithm={self.algorithm} aux={int(self.aux)} time={self.genesis_time}"
                f" target={self.initial_target} limit={self.limit} spacing={self.spacing} epoch={self.epoch}"
                " maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full"
                " vault-out=34560/46080")

    @property
    def rules(self):
        return hash256(b"LIP5/rules" + self.manifest.encode("ascii")).hex()

    @property
    def genesis(self):
        return hash256(b"LIP7/genesis" + bytes.fromhex(self.rules)).hex()

    @property
    def commitment(self):
        """Fixed tail of the LIP005 registration, including the work settings."""
        return bytes.fromhex(self.genesis + self.rules) + pack("<HB", self.algorithm, self.aux)

    def registration_script(self, slot, name):
        return encode_registration(slot, name, self.commitment)


def encode_registration(slot, name, commitment):
    require(type(slot) is int and 0 <= slot <= 255, "Invalid registration slot")
    require(isinstance(name, str) and re.fullmatch("[ -~]{1,32}", name), "Invalid registration name")
    body = b"LIP5\x01\x01" + bytes([slot, len(name)]) + name.encode("ascii") + commitment
    # Payloads of 76 through 107 bytes always require OP_PUSHDATA1.
    return (b"\x6a\x4c" + bytes([len(body)]) + body).hex()


def parse_profile(obj, expected_network=None):
    require(isinstance(obj, dict) and set(obj) == set(Profile._fields),
            "Missing or unknown LIP007 profile field")
    profile = Profile(**obj)
    profile.validate()
    require(expected_network is None or profile.networkgenesis == expected_network,
            "Profile belongs to a different Litecoin network")
    return profile


def load_profile(path, expected_network=None):
    return parse_profile(load(path), expected_network)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("--chain", choices=NETWORKS, required=True)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--name", required=True)
    args = parser.parse_args()
    profile = load_profile(args.profile, NETWORKS[args.chain])
    print(json.dumps({"networkgenesis": profile.networkgenesis, "manifest": profile.manifest,
                      "rules": profile.rules, "genesis": profile.genesis,
                      "registration_script": profile.registration_script(args.slot, args.name)}, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error))
