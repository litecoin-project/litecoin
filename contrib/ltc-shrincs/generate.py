#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reproduce the fixed, public regtest signatures with the SHRINCS reference implementation."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "test" / "functional"))
from feature_shrincs import CASES, FIXTURES, INPUTS, KEYS, message, signed_transactions, transactions  # noqa: E402


# SHRINCS/shrincs-bip dca921a87d3829b432669bca73ca5086ef8f8b5f, impl/shrincs.py.
REFERENCE_SHA256 = "37fd6d8a771bafaf73ab1baf4524ca7d17f482d6e8128be27427c14701e13020"


def reference(path):
    """Check the pinned file before importing the executable specification."""
    if hashlib.sha256(path.read_bytes()).hexdigest() != REFERENCE_SHA256:
        raise SystemExit("Unexpected reference file. Check the revision and line endings.")
    spec = importlib.util.spec_from_file_location("shrincs", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def fixtures(ref):
    """Use a separate public test key for every output and sign each input once."""
    pairs = []
    for n in range(KEYS):
        seed = hashlib.sha384(b"Litecoin SHRINCS regtest vectors v1" + bytes([n])).digest()
        pairs.append(ref.shrincs_keygen(seed, bytes([ref.FXMSS_SHAPE_UNBALANCED, 1])))

    keys = [pk for _, pk in pairs]
    _, funding, spends = transactions(keys)
    inputs = []
    for name, indices, _, _ in CASES:
        tx = spends[name]
        spent = [funding.vout[n] for n in indices]
        for i, n in enumerate(indices):
            if n != len(inputs):
                raise ValueError("Each test key must sign exactly one fixed message in order")
            msg = message(tx, spent, i)
            sk, pk = pairs[n]
            counter = None if name == "recovery" else 0
            signature = ref.shrincs_sign(msg, b"", sk, counter, None)
            if not isinstance(signature, bytes) or not ref.shrincs_verify(msg, signature, b"", pk):
                raise ValueError(f"Reference signature failed for input {n}")
            inputs.append({"message": msg.hex(), "signature": signature.hex()})
    if len(inputs) != INPUTS:
        raise ValueError("Missing input signatures")
    return {"public_keys": [pk.hex() for pk in keys], "inputs": inputs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path, help="Local copy of the pinned impl/shrincs.py")
    parser.add_argument("--write", action="store_true", help="Replace the checked-in fixtures")
    args = parser.parse_args()
    vectors = fixtures(reference(args.reference))
    _, funding, spends = signed_transactions(vectors)
    for name, tx in [("funding", funding), *spends.items()]:
        print(f"{name}: {tx.hash}  {len(tx.serialize())} bytes  {tx.get_weight()} WU  {tx.get_vsize()} vB")
    if args.write:
        FIXTURES.write_bytes((json.dumps(vectors, indent=2) + "\n").encode("ascii"))
    elif vectors != json.loads(FIXTURES.read_text(encoding="ascii")):
        raise SystemExit("Reference output differs from the checked-in fixtures")
    else:
        print("All public keys, messages and signatures match.")


if __name__ == "__main__":
    main()
