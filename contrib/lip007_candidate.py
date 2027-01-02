#!/usr/bin/env python3
"""Calculate an unapproved regtest profile from a hypothetical native hash rate."""

import argparse
import json
import sys

from lip005.profile_config import NETWORKS, identifier, parse_profile


def candidate(*, native_hps, spacing, epoch, algorithm, aux, genesis_time, limit):
    # Probability per attempt is (target + 1) / 2**256, including equality.
    # Use only native work so a merged miner leaving cannot change this input.
    if type(native_hps) is not int or native_hps <= 0 or type(spacing) is not int or spacing <= 0:
        raise ValueError("Expected positive integer hashes per second and spacing")
    attempts = native_hps * spacing
    target = (1 << 256) // attempts - 1
    if target <= 0:
        raise ValueError("Requested work exceeds the positive target range")
    ceiling = int.from_bytes(identifier(limit), "little")
    initial = min(target, ceiling).to_bytes(32, "little").hex()
    profile = parse_profile(dict(networkgenesis=NETWORKS["regtest"], algorithm=algorithm, aux=aux,
                                 genesis_time=genesis_time, initial_target=initial, limit=limit,
                                 spacing=spacing, epoch=epoch))
    return profile, target > ceiling


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-hps", type=int, required=True)
    parser.add_argument("--spacing", type=int, required=True, help="Desired seconds per child")
    parser.add_argument("--epoch", type=int, required=True, help="Children per retarget")
    parser.add_argument("--algorithm", type=int, choices=(1, 2), required=True)
    parser.add_argument("--aux", action="store_true", help="Allow auxiliary work with Scrypt")
    parser.add_argument("--genesis-time", type=int, required=True)
    parser.add_argument("--limit", required=True, help="Maximum target as 32 little-endian bytes in lowercase hex")
    args = parser.parse_args()
    try:
        profile, capped = candidate(**vars(args))
    except ValueError as exc:
        parser.error(str(exc))
    initial = int.from_bytes(bytes.fromhex(profile.initial_target), "little")
    work = (1 << 256) // (initial + 1)
    print(f"Synthetic regtest only, unapproved. Native H/s={args.native_hps} "
          f"initial work={work} capped={capped} rules={profile.rules}", file=sys.stderr)
    print(json.dumps(profile._asdict(), indent=2))


if __name__ == "__main__":
    main()
