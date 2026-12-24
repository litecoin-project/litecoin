# Transaction review in a Cortex-M4 emulator

A hybrid payment still needs both signatures if a quantum attack or AI-assisted cryptanalysis weakens one scheme. A signer also needs to verify what it authorizes. This experiment moves transaction parsing, fee calculation, destination encoding and digest construction into freestanding Arm code.

**Only for public fixtures on isolated Litecoin regtest nodes.** These programs do not accept a wallet phrase. No firmware is installed. No keys are kept on a real device.

## What the signer checks

The [mailbox](review.c) contains two byte strings, each prefixed by a two-byte little-endian length. They encode a stripped funding coinbase and a stripped unsigned transaction. The firmware test accepts version 2, one to eight distinct inputs from that parent, empty scriptSigs, sequence 0xfffffffd, zero locktime and one witness-v4 output. This intentionally narrow format excludes general funding histories, change identification, multiple recipients, MWEB and arbitrary scripts.

The signer hashes the parent twice with SHA-256, matches every outpoint and reads the amounts from the referenced outputs. It checks bounds, computes the fee and limits it to 100,000 litoshis in this fixture. It renders a full regtest Bech32m address, amount, fee and input count. The output program alone cannot tell the signer which keys the recipient controls. Parent inclusion, maturity and unspent status remain node checks.

One simulated button press approves the exact packet. The code checks the packet hash at approval and again before each input. A new review, rejection, failed check or completed payment invalidates the approval. The signer reconstructs the default signature hash for each input and binds the signature to the v4 spending rule. It checks the derived key commitment before returning the witness. The harness independently compares the display and all digests, then requires Core to finalize identical bytes through PSBT versions 0 and 2.

The [tests](review.py) include 16 malformed packets per one-input spend and 17 per eight-input spend. They also check signing without approval, cancellation, packet changes before and after approval, an incorrect key, changes between signatures and attempts to reuse a completed approval. A declined request must leave no signature in the response.

## Smaller Falcon signing workspace

The reference build uses [PQClean](https://github.com/PQClean/PQClean/tree/0586a824fc0d49df0b6b6e9179d8d15d06d0974f) for both key generation and signing. The compact build keeps the same key generator and replaces only the signing path with the low-memory sampler from [Thomas Pornin's c-fn-dsa-alt](https://github.com/pornin/c-fn-dsa-alt/tree/77e4870ae03a1f2202e7e7c14b569f6d73ef769f). The build checks source digests and compiles the dependencies in place without editing them.

- [compact.c](compact.c) supplies a 10,240-byte work area plus alignment padding. The sampler uses fresh randomness and a test-specific suffix on its internal 64-byte hedging input.
- [fixture.c](fixture.c) keeps Falcon's original coefficient decoding, hash-to-point over the nonce and the 32-byte Litecoin message, and 666-byte padded signature. The sampler's default bit order and message encoding differ. The compatibility functions apply only to this experiment.
- The verifier and funded scripts are unchanged. No claim of FN-DSA conformance or side-channel protection follows from signature acceptance.

## Reproduce

Follow the [one-phrase fixture instructions](../profile/mnemonic.md#reproduce) for the private node build, Python libraries, Zig 0.14.1 and pinned PQClean checkout. Keep the same shell and scratch directory. Use a fresh output directory for each build.

```sh
git clone https://github.com/pornin/c-fn-dsa-alt.git "$scratch/alt"
git -C "$scratch/alt" checkout --detach 77e4870ae03a1f2202e7e7c14b569f6d73ef769f
arm="$tests/arm"
python3 "$arm/build.py" "$scratch/pqclean" "$scratch/reference" --zig="$(command -v zig)" --review
python3 "$arm/build.py" "$scratch/pqclean" "$scratch/compact" --zig="$(command -v zig)" \
  --review --compact="$scratch/alt"
for variant in reference compact; do
  python3 "$arm/regtest_arm.py" --configfile="$PWD/test/config.ini" --review \
    --images="$scratch/$variant" --report="$scratch/$variant.json"
done
```

Omit `--review` from both commands in a new scratch directory to repeat just the cryptographic operations. Build flags select plain or low-memory Falcon. ML-DSA uses the same PQClean implementation in both cases. The Go and Arm exercises use identical unsigned payments. A repeated transaction ID does not imply identical witnesses.

## Scope of the measurements

The emulator tries budgets of 24, 28, 32, 48, 64 and 96 KiB until the entire case passes. It charges the linked writable sections and limits the descending stack to the remaining bytes. Stack depth is the deepest observed overwrite of a fill pattern. This can miss untouched bytes. The guard catches accesses below the mapped stack. Code and constants are measured separately. See the [results](../../../../doc/shrincs/README.md#falcon-signing-below-32-kib).

Host timings in the JSON include emulator overhead. They do not predict device latency. Host code supplies the public fixture's key inputs and random bytes, simulates the button and reads the screen buffer. The emulator does not isolate those secrets from its host. A device would still need trusted key derivation and storage, its own entropy source, display and button drivers, a secure transport boundary, physical attack testing and independent review.
