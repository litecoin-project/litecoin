# Restoring experimental regtest payments

If quantum attacks or AI-assisted cryptanalysis weaken a signature scheme, a wallet may need to move funds quickly. The hybrid tests check whether a replacement signer can recover both keys, locate change and authorize a fresh payment. See the [Litecoin threat model](../../../doc/shrincs/README.md#what-could-shorten-the-migration-window).

Use a fresh private regtest chain and disposable funds. These tests run an external signer with a fixed discovery window. They do not add key custody to the built-in wallet, support MWEB inputs or change public networks. The example backups are public or ephemeral. Never supply a real seed.

## ML-DSA-44 and optional Schnorr

Follow the [research build instructions](../comparison.md#prepare-a-research-build) and set `LTC_REGTEST_OQS_LIB` to the absolute path of the pinned shared library. Run from the repository root with Python assertions enabled. Adjust the configuration path for an out-of-tree build.

```sh
tests=contrib/ltc-shrincs/pqdesc
python3 "$tests/regtest.py" --configfile="$PWD/test/config.ini"
```

Add `--restore-lib=/absolute/path/to/second/liboqs.so` to run the replacement signer against another build of liboqs 0.17.0. Two builds exercise portability within one library.

The test follows [PQDESC at 77f6856](https://github.com/bitcoin/bips/pull/2409/commits/77f685607b256fc78f72171b8c6b4782374deeed) for these wallet operations.

* Derive the first 32 HKDF bytes for ML-DSA-44 on hardened paths `360h/{branch}h/{index}h`. Branches 0 and 1 select receive and change. The test scans indices 0 through 2 on both branches. The profile and hybrid mode must be known on restore.
* Export checksummed `pqlr(mldsa(...))` public descriptors as key metadata. Keep the optional Schnorr public key and Litecoin address alongside each descriptor. The descriptor alone cannot reconstruct a hybrid output.
* Exchange PSBT v0 and v2 packets. Input fields `21 01`, `22 01` and `23` carry the public key, signature and double SHA-256 of the public key. The Litecoin proprietary identifier `ltc-pq` uses subtypes 1 and 2 for the x-only key and signature.

[Published vectors](https://github.com/quantova-inc/pq-sign-vectors/blob/47918733a71cb0a56225e7d1bfb235fd9c45314e/bitcoin-pqdesc/vectors.json) cover the first two receive keys. The first change key is an additional CIRCL example. Litecoin still uses its own v4 program commitment and spend digest. This experiment does not implement a Bitcoin consensus rule.

The external signer compares each packet against a separately supplied payment plan and trusted previous outputs. The test harness supplies both. A second restore sweeps change after an unused receive index and two payments to the same address. Python and Core's `finalizepsbt` must produce identical transactions. Two enabled nodes check the payments. A third node without `-regtestpq` must decline finalization.

## Core finalization for all three v4 suites

Run `core_finalizer.py` with the same build and library path. It gives Core signed PSBT v0 and v2 packets for ML-DSA-44, padded Falcon-512 and SQIsign Level I, each alone and with Schnorr. Core checks the complete v4 spend before extracting the transaction. Two enabled nodes confirm all six payments; a disabled node declines finalization. The test also changes or removes required fields and rejects ambiguous suite maps.

The ML-DSA-44 fields above follow the pinned PQDESC draft. Suite bytes `02` for Falcon and `03` for SQIsign in keys `21` and `22` are local regtest extensions. Key `23` contains the 32-byte double SHA-256 leaf commitment for the selected public key. These extra suite IDs are not an adopted Bitcoin PSBT standard. Core only finalizes signatures supplied by an external signer; its built-in wallet still does not derive these keys or prepare migration payments.

## Falcon recovery from the original hybrid backup

The [deterministic Falcon profile](profile/README.md) extends this six-path check across liboqs, Bouncy Castle and a pure Go compatibility implementation. It also reproduces the stock Go mismatch.

This separate test needs the .NET 10 SDK and the same v4 build. It uses the original [restore.py](../restore.py) profile, independent of PQDESC.

```sh
dotnet restore "$tests/falcon/FalconRestore.csproj" --locked-mode
dotnet build "$tests/falcon/FalconRestore.csproj" -c Release --no-restore
python3 "$tests/falcon_recovery.py" --configfile="$PWD/test/config.ini" \
  --falcon="$tests/falcon/bin/Release/net10.0/FalconRestore.dll"
```

The fixed public backup contains bytes 00 through 1f. A fresh Bouncy Castle 2.7.0 process derives each 48-byte Falcon keygen input and Schnorr scalar. The test pins the six original [liboqs programs](https://github.com/BerkanYildiz/litecoin/blob/a3ff0fbbbf856105a39ccc9f4f934e7834517da9/contrib/ltc-shrincs/interop/testdata/recovery.json) by their combined hash. Bouncy Castle signs each Falcon digest and pads the signature to 666 bytes. The Python harness supplies Schnorr signatures. Both nodes must confirm all six spends at 512 vB each.

Add `--vectors=/new/path/falcon.json` to export the six confirmed public witnesses, digests and funding outpoints. The test compares both public keys byte for byte with the funded pairs. These matches apply to the pinned implementations and seed mapping. The Go derivation matches zero of six programs. Verification needs the original public key. Recovery must regenerate it.

## SHRINCS after loss of signing state

Use the [pinned public reference](../README.md#reproduce-the-signatures). This test needs the v3 regtest rule and Python dependencies only.

```sh
python3 "$tests/shrincs_recovery.py" --configfile="$PWD/test/config.ini" \
  --reference="$refdir/shrincs.py"
```

The first signer reproduces the existing 548-byte compact signature on its fixed public fixture and exits without broadcasting. A scan still finds the original output. A clean process restores the key with the same tree parameters and signs a fee change using `state_ctr=None`. Both nodes must confirm the new 5,777-byte signature under the original key. No stateful index is used for a second message. The test exercises the fallback explicitly. A deployed wallet would also need to preserve that signing policy across future restores and rescans.
