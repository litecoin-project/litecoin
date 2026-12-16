# Reproducing the SHRINCS regtest spends

A future quantum attack or AI-assisted cryptanalysis could put Litecoin
spending keys at risk. These tests compare the cost of compact SHRINCS
signatures with the cost of recovering funds after a wallet loses its signing
counter.
See the [Litecoin threat model](../../doc/shrincs/README.md#what-could-shorten-the-migration-window).

These are public test vectors. Anyone can derive the test keys. Use only a
fresh, isolated regtest chain. Ordinary nodes treat this witness program as
an unknown version and do not enforce its signature.

See the [stateless and hybrid comparison](comparison.md) for ML-DSA-44, Falcon-512, SQIsign and the common benchmark.

## Run the offline functional test

Build the modified `litecoind` and configure the test framework as in the
[functional test guide](../../test/functional/README.md). From the repository
root, with a Python virtual environment active and the development headers for
Python and OpenSSL installed, run

```sh
python3 -m pip install blake3 ./test/functional/litecoin_scrypt
python3 test/functional/feature_shrincs.py
```

The test uses the checked-in vectors without network downloads. It creates a
synthetic P2WSH coinbase and spends it into five native v3 outputs. The test
checks default policy before spending, then exercises the experimental rule
with standard relay policy enforced. It also checks signature and key changes,
modified payments, rejected blocks, a one-block rollback and reconnection,
and two more base-chain spends. Wallet builds fund the first MWEB block
with a peg-in before those last two spends. Walletless builds exercise the
same spends before MWEB activation. The fixtures do not sign MWEB inputs.

Each transaction pays 20,000 litoshi. The fixed spends have these serialized
sizes, including all witness data. Each output has a 34-byte script.

| Case | Inputs | Outputs | Bytes | Weight (WU) | Virtual size (vB) |
|---|---:|---:|---:|---:|---:|
| Compact | 1 | 1 | 697 | 979 | 245 |
| Stateless recovery | 1 | 1 | 5,926 | 6,208 | 1,552 |
| Two compact inputs | 2 | 1 | 1,339 | 1,744 | 436 |
| Ten payments and change | 1 | 11 | 1,127 | 2,699 | 675 |

## Reproduce the signatures

The optional generator needs Python 3.10 or later and the test framework's
Python dependencies. Download the pinned [SHRINCS executable specification](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/impl/shrincs.py)
into a new directory outside the source tree. The generator verifies the
file's SHA-256 digest before importing it.

Use fresh regtest data on both nodes. The [BIP 363 encoding change](https://github.com/bitcoin/bips/commit/c2072ddc295d5d7cc366c207304dd8db242b40d1)
limits the serialized leaf index to four bytes. At depths above 32, the
earlier draft used up to eight bytes. The hash input still uses eight.
The [native tests](../../src/test/shrincs_tests.cpp) check depths 1, 9, 32,
33 and 255, reject obsolete padding and verify the stateless fixture.

```sh
refdir=$(mktemp -d)
curl -fL https://raw.githubusercontent.com/SHRINCS/bips/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/impl/shrincs.py -o "$refdir/shrincs.py"
python3 contrib/ltc-shrincs/generate.py "$refdir/shrincs.py"
```

By default the generator compares all public keys, messages and signatures
with `vectors.json`. Pass `--write` to replace the fixtures intentionally.
The reference implementation performs deterministic signing with an empty
context. Each compact test key has a depth-one unbalanced tree and signs its
single fixed message at counter zero. The recovery case passes no counter.
Changing the signed transaction format requires a new seed label for the
fixtures. This tool provides no production key storage or signing state.

For crashes, stale snapshots and a second signer, see the
[recovery benchmark](pqdesc/README.md#interrupted-signing-and-wallet-recovery).

## Try a wallet migration

With the same reference file and a build with SQLite wallet support, run

```sh
python3 contrib/ltc-shrincs/demo.py --descriptors --reference "$refdir/shrincs.py"
```

The demo creates two ephemeral regtest nodes. It directs wallet change to a
fresh v3 output and spends it using one compact signature. A second wallet
withdraws from MWEB into another v3 output. The demo derives its key again
from the in-memory seed and tree shape and spends statelessly after maturity.
The test returns funds to ordinary Taproot outputs to exercise compatibility.
All keys and balances are disposable. The Python signer runs outside Core.
Never use these programs, scripts or addresses with real LTC.
