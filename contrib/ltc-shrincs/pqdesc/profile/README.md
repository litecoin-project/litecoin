# Deterministic Falcon-512 recovery on Litecoin regtest

If a quantum attack or AI-assisted cryptanalysis weakens one signature scheme, the original hybrid output still requires both signatures. A replacement wallet needs the exact Falcon and Schnorr keys to move those coins. See the [Litecoin threat model](../../../../doc/shrincs/README.md#what-could-shorten-the-migration-window).

**Experimental profile `Litecoin/Regtest/PQ/Restore/v1/82`.** This document specifies the original hybrid fixture for padded Falcon-512 and BIP340 Schnorr. The final `/82` in the profile name identifies the suite. On the wire the suite byte is hexadecimal 82. The fixture accepts no wallet seed supplied by a user. Never send real LTC to these scripts.

The observable recovery target is the exact public key pair, the committed script and the ability to sign a fresh payment. Private key storage formats and randomized signatures may differ. The profile does not select a mainnet rule or claim FN-DSA conformance.

## 1. Path and key inputs

All strings below are ASCII bytes without a length or terminator. Concatenation is written `||`. Slice bounds exclude the upper endpoint. The backup `B` is exactly 32 bytes. Branch `b` is one byte, 00 for receive or 01 for change. Index `i` is an unsigned integer from 0 to 4,294,967,295 inclusive. Reject other values. Never mask off the high bit.

```text
path = "Litecoin/Regtest/PQ/Restore/v1" || 0x82 || b || uint32_be(i)
seed = HMAC-SHA512(key=B, data=path || "/pq")[0:48]
d    = HMAC-SHA512(key=B, data=path || "/schnorr")[0:32]
```

Interpret `d` as a big-endian secp256k1 scalar. Require `1 <= d < n` for the group order `n`. Stop on an invalid scalar without remapping the index. The 32-byte companion key `X` is the big-endian x-coordinate of `dG`. Use the usual [BIP340](https://bips.dev/340/) signing rules.

## 2. Deterministic Falcon key generation

The compatibility reference is the portable Falcon-padded-512 submission implementation in [liboqs 0.17.0, commit 53cad90](https://github.com/open-quantum-safe/liboqs/tree/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83/src/sig/falcon/pqclean_falcon-padded-512_clean). Replace the single 48-byte key-generation randomness request in `pqclean.c` with `seed`. The pinned clean implementation defines the result in rounding, solver and rejection edge cases. Its [keygen.c](https://github.com/open-quantum-safe/liboqs/blob/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83/src/sig/falcon/pqclean_falcon-padded-512_clean/keygen.c) has SHA-256 `e9e4763247b99167a4b5be785702a9bc7e9319083772ea361ca76a1e5a4af47c` with LF line endings.

1. Absorb the 48 bytes into SHAKE256 exactly once. Draw consecutive little-endian 64-bit words from one continuous stream. Keep consuming the same stream on rejection.
2. Use degree 512 and modulus 12,289. For each coefficient add two independent degree-1024 draws. For a draw read words A and B. Use bit 63 of A as the sign, set for negative. If the low 63 bits of A are below threshold 0, return zero. Otherwise the magnitude is the first index k starting at 1 whose threshold is at most the low 63 bits of B. Always consume both words. See the [complete threshold table](go/compat.go.in).
3. Sample all 512 coefficients of f, then g. Resample just the last coefficient of each until its polynomial has an odd sum. Reject the pair if any absolute coefficient reaches 32 or the sum of squared coefficients reaches 16,823.
4. Apply the reference orthogonalized norm bound, require f to be invertible modulo q and compute h = g/f in the ring modulo x^512 + 1 and q. Solve fG − gF = q in the integer polynomial ring modulo x^512 + 1. Require the reference solver to succeed, with all F and G coefficients in [−127, 127]. On failure restart at step 2. Select the first accepted pair.
5. The recursive solver's limb sizes, precision, rounding and candidate rejection rules are part of the mapping. At depths 2 through 8 the reference uses binary64 approximations of the top ten 31-bit limbs, nearest-even rounding and a reduction shift that decreases by 25 bits until the unscaled step. See `MAX_BL_SMALL`, `MAX_BL_LARGE`, `BITLENGTH` and `solve_NTRU` in the pinned source for the full schedule.

Preserve the order of operations in `poly_big_to_fp`. Accumulate the retained limbs of the magnitude from least to most significant, weighting each by successive powers of 2^31, and preserve the original sign. Reversing this order can change rounding, solver acceptance and the public key.

Alternative implementations must reproduce the accepted public key. An implementation that cannot do so should report an incompatible profile. Never silently substitute the library's default generator or the next derivation index. Restore normal signing randomness after key generation. **The deterministic input is for key generation only.**

## 3. Encoding and Litecoin binding

Encode h as 512 canonical coefficients in [0, 12288], 14 bits each, most significant bit first in polynomial order. Prefix the resulting 896 bytes with `09` to form the 897-byte key `K`. Use the following formulas, with a single SHA-256 for each occurrence of `SHA256`.

```text
tag(t, x) = SHA256(SHA256(t) || SHA256(t) || x)
P         = tag("Litecoin/Regtest/PQ/Key", 0x82 || K || X)
script    = 0x54 || 0x20 || P
M         = tag("Litecoin/Regtest/PQ/Spend", P || sighash)
witness   = [padded_falcon_signature, 0x82 || K, schnorr_signature, X]
```

The `sighash` is the existing Litecoin v4 experiment's BIP341 default digest. Both signatures must verify over M. Witness item lengths are 666, 898, 64 and 32 bytes. Use witness version 4 and the regtest Bech32m prefix `rltc`. See the [node verifier](../../../../src/script/regtest_pq.cpp). The profile is separate from the ML-DSA PQDESC experiment.

## 4. Implementations and limits

- [liboqs](../../restore.py) uses a process-local, one-request randomness callback inside isolated workers. A second run regenerates all keys before signing.
- [Bouncy Castle 2.7.0](../falcon/Program.cs) checks the length and number of keygen requests, then uses a normal randomized signer. It verifies compressed signatures before padding.
- [Go](go/main.go) adds a pure Go compatibility path to a disposable copy of go-fn-dsa v0.2.0. [The build](go/build.py) checks the upstream solver hash, keeps the stock generator available and creates a separate solver with the submission parameters. The [sampler](go/compat.go.in) and [reduction](go/reduce.go.in) reuse Go's SHAKE, FFT and equation routines. No C library or external key is used by Go. Original Falcon mode is selected for signing. The common BIP340 co-signer is btcec. Every implementation independently derives X.

The Go path retains its own norm calculation and low-depth routines. Agreement on a finite corpus does not prove equivalence for all seeds, processors or compilers. The floating-point code has no side-channel audit. This is a reproducibility harness for public keys and disposable regtest coins. It has no production wallet or hardware signing integration.

## 5. Public fixtures and verification

Backup zero is the increasing sequence of bytes 00 through 1f. For n from 1 through 127 use `SHA256("Litecoin/Regtest/Falcon/Corpus/v1" || uint32_be(n))`. The development set uses n = 0…63. The separate validation set uses n = 64…127. Within a set order by n, branch 0 then 1, then indices 0 through 27, 2147483647, 2147483648, 4294967294 and 4294967295. This covers 4,096 paths per set.

[Development vectors](vectors.json) and [validation vectors](holdout.json) pin sample keys and a digest over every path. Concatenate `SHA256(K) || X || P` as raw bytes in the above order, then SHA-256 the entire sequence. The harness also compares all 897 bytes of K, all of X and every program directly before submitting blocks. Signers never receive the expected keys as inputs.

Each chain has one height-one coinbase. Its three groups of 4,096 outputs pay 350,000 litoshis each, ordered by liboqs, Bouncy Castle and Go. Each payment spends a distinct coin and pays a 20,000-litoshi fee. The harness submits twelve blocks of 1,024 payments to two isolated nodes after maturity. This tests block validation. It does not measure relay, wallet discovery, fees on public networks or synchronization speed.

## 6. Reproduction

Follow the [research build guide](../../comparison.md#prepare-a-research-build) with `LTC_REGTEST_OQS_LIB` set. Use Python 3.10+ without optimization, the .NET 10 SDK and Go 1.25+ on amd64 or arm64. The recorded test used Windows amd64. From the repository root, choose new scratch paths for each run.

```sh
profile=contrib/ltc-shrincs/pqdesc/profile
scratch="$(mktemp -d)"
python3 "$profile/run.py" "$scratch/development" --configfile="$PWD/test/config.ini"
python3 "$profile/run.py" "$scratch/validation" --configfile="$PWD/test/config.ini" --holdout
```

Add `--restore-lib=/absolute/path/to/portable/liboqs.so` to repeat the second liboqs phase with a portable build. Each directory contains `programs.csv` with the three Go controls and `report.json` with block hashes and counts. Expect identical program tables on compatible builds. Randomized signatures and block times change block identifiers.
