# Recovering both Litecoin signing keys from one test phrase

If quantum computing or AI-assisted cryptanalysis weakens one signature scheme, a hybrid output still requires the other signature. An owner also needs **both** keys to move funds. This experiment asks whether a second implementation can reproduce those keys and spend a payment after the original signer shuts down.

**Private regtest only.** The fixture fixes one public 24-word example. Never fund it with real coins. The test tools accept no user mnemonic. This experiment adds no mnemonic import to Litecoin Core. Existing encrypted Core wallets still require their wallet backup and passphrase.

## Results

A Python worker using liboqs generated 48 addresses and exited. A Go process received only the ID of the funding transaction. Both programs knew the public example, derivation rules and fixed transaction layout. They reproduced **the same public keys and spending rules for all 48 addresses**, including receive and change addresses. No signing counter was needed.

Go spent 36 coins in eight transactions. A fresh liboqs worker recovered the eight change outputs and spent them in four transactions. Two nodes confirmed all twelve. The wrong passphrase found no funds. Core refused to finalize a hybrid packet missing its last Schnorr signature. Changing the recipient amount by one litoshi after signing failed validation for every mode.

The same test passed with the original and portable liboqs 0.17.0 builds for the return spends. These runs repeat the same fixture. They do not measure recovery across commercial wallet products or arbitrary phrases.

### Size and signing time

| Scheme | 1 input (vB) | 8 inputs (vB) | 1 input (ms) | 8 inputs (ms) |
|---|---:|---:|---:|---:|
| Falcon-padded-512 | 488 | 3,524 | 0.468–0.474 | 3.809–3.856 |
| Falcon-padded-512 + Schnorr | 512 | 3,720 | 0.741–0.749 | 5.966–6.142 |
| ML-DSA-44 | 1,030 | 7,862 | 0.138–0.142 | 1.057–1.125 |
| ML-DSA-44 + Schnorr | 1,054 | 8,058 | 0.396–0.423 | 3.143–3.173 |

Each payment has one output and a separate proof for every input. Both PSBT v0 and v2 finalized to the same signed bytes. Times show the lower and higher of two **desktop Go signing medians** on Windows x64, Xeon E3-1245 v5, Go 1.27.5. Each median covers 21 batches after one warm-up. Divide each batch time by 256 one-input payments or 32 eight-input payments. Keys and messages were already in memory. Timing excludes derivation, review, transport, block validation and any device work. Core checked the final set of signatures for each payment.

### Emulated hardware constraints

| Scheme | Observed RAM (bytes) | Code and constants (bytes) | Smallest tested RAM budget that passed |
|---|---:|---:|---:|
| Falcon-padded-512 | 47,264 | 116,904 | 48 KiB |
| Falcon-padded-512 + Schnorr | 47,400 | 181,580 | 48 KiB |
| ML-DSA-44 | 59,108 | 20,432 | 64 KiB |
| ML-DSA-44 + Schnorr | 59,244 | 85,068 | 64 KiB |

Two isolated nodes accepted all eight payments with signatures produced by emulated Cortex-M4 routines. The host supplied test key inputs, Schnorr scalars, fresh randomness and payment digests. The emulator generated post-quantum keys and produced each required signature. Each input ran in a fresh instance. The host compared public keys, assembled the transaction and checked finalization.

At 32 KiB Falcon ran out of stack during signing and ML-DSA during key generation. At 48 KiB ML-DSA ran out during signing. The hybrid runs added 136 bytes of measured RAM each because both signing operations reuse the stack sequentially. Linking the Schnorr code and tables added about 63 KiB of read-only storage. A wallet already using secp256k1 might share some of that code.

The [emulator](../arm/device.py) reserves writable sections, including a fixed pool of SHAKE contexts, then limits the stack to the remaining budget. The table adds static storage to the largest observed stack write depth across stages. Untouched stack slots and writes matching the fill pattern can undercount usage. Code size covers the linked text and constants. These are measurements of these builds only. Firmware, USB, PSBT parsing, display, backup storage and interrupt handling need additional space. No physical wallet, secure element, device latency, side-channel resistance or fault protection was tested.

## Key derivation

Use the [BIP39 English vector](https://github.com/trezor/python-mnemonic/blob/master/vectors.json) for 32 zero bytes of entropy. Python checks the checksum and the published seed with passphrase `TREZOR`. The funded fixture uses the same words with an **empty passphrase**. The Go signer uses only this fixed ASCII example. Follow [BIP39](https://bips.dev/39/) through its 64-byte seed S. The derivation below is specific to this experiment.

```text
B    = HMAC-SHA512(key=S, data="Litecoin/Regtest/PQ/Mnemonic/v1")[0:32]
path = "Litecoin/Regtest/PQ/Restore/v1" || mode || branch || uint32_be(index)
pq   = HMAC-SHA512(key=B, data=path || "/pq")[0:seed_length]
d    = HMAC-SHA512(key=B, data=path || "/schnorr")[0:32]  (hybrid only)
```

All strings are ASCII. Use mode bytes 01, 81, 02, 82 in that order. The high bit selects Schnorr. ML-DSA uses 32 seed bytes and [padded Falcon](README.md) uses 48. Derive indices 0 through 9 on branch 00, then 0 and 1 on branch 01. The SHA-256 of all 48 concatenated 34-byte scripts in this order is `c23c22daeacdbe057a8b73b18befa763dbfa43e41fa24a0f26be34248667d665`.

## Reproduce

Use the [research build](../../comparison.md#prepare-a-research-build) with `LTC_REGTEST_OQS_LIB` set, Python 3.12 with assertions enabled and Go 1.25 or newer. Run from the repository root in an isolated Python environment.

```sh
tests=contrib/ltc-shrincs/pqdesc
scratch="$(mktemp -d)"
python3 -m pip install mnemonic==0.21
python3 "$tests/profile/go/build.py" "$scratch/profile"
python3 "$tests/mnemonic_recovery.py" --configfile="$PWD/test/config.ini" \
  --signer="$scratch/profile" --report="$scratch/desktop.json"
```

Add `--restore-lib=/path/to/portable/liboqs.so` to change the return signer. The Go build uses CIRCL for ML-DSA, the existing Go Falcon compatibility code and btcec for Schnorr. The original 8,192-path Falcon corpus is a separate recovery experiment.

For the optional emulation pass, use Zig 0.14.1 and the pinned PQClean sources. The build targets freestanding Thumb with software floating point and Litecoin's bundled secp256k1. No physical device or USB connection is used.

```sh
python3 -m pip install unicorn==2.1.4 pyelftools==0.32
git clone https://github.com/PQClean/PQClean.git "$scratch/pqclean"
git -C "$scratch/pqclean" checkout --detach 0586a824fc0d49df0b6b6e9179d8d15d06d0974f
python3 "$tests/arm/build.py" "$scratch/pqclean" "$scratch/images" --zig="$(command -v zig)"
python3 "$tests/arm/regtest_arm.py" --configfile="$PWD/test/config.ini" \
  --images="$scratch/images" --report="$scratch/arm.json"
```
