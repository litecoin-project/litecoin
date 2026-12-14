# Restoring experimental regtest payments

If quantum attacks or AI-assisted cryptanalysis weaken a signature scheme, a wallet may need to move funds quickly. The hybrid tests check whether a replacement signer can recover both keys, locate change and authorize a fresh payment. See the [Litecoin threat model](../../../doc/shrincs/README.md#what-could-shorten-the-migration-window).

Use a fresh private regtest chain and disposable funds. The external signer tests use a fixed discovery window. The [native wallet test](#native-custody-and-qt-approval) uses Core's encrypted database. Both paths exclude MWEB inputs and leave public networks unchanged. Never supply a real seed.

## Native custody and Qt approval

This path keeps both signing keys in an encrypted SQLite descriptor wallet. It tests whether a user can rotate between the two transparent v4 hybrids if quantum attacks or AI-assisted cryptanalysis weaken one scheme. Both schemes still require Schnorr. The keys are random and independent of the PQDESC and deterministic Falcon experiments. **Make a full wallet backup after each new address, before funding it.** A seed, a public descriptor and a backup made earlier cannot regenerate the pair.

Build with `--enable-wallet --with-sqlite=yes --enable-regtest-pq` and replace `--without-gui` with `--with-gui=qt5` for the desktop test. Run only on a fresh isolated regtest chain with `-regtestpq=1` on all nodes. Load an encrypted descriptor wallet with private keys enabled. On Overview, open **Regtest hybrid wallet**, generate a receiving address and use **Back up wallet**. Select a funded source and a different destination, preview the fee and verify the full addresses. Signing and broadcasting require a second confirmation. The prompt relies on the user to confirm the backup.

The [wallet RPCs](../../../src/wallet/rpc/regtestpq.cpp) expose the same workflow.

1. Unlock the encrypted wallet and call `getnewregtestpqaddress` with `mldsa44` or `falcon512`. Back up the wallet, then lock it. Use `listregtestpqaddresses` to see the addresses and available balances.
2. Call `migrateregtestpq source destination fee_rate` for an unsigned PSBT v2 preview. The fee rate is a whole number of litoshis per vB. The wallet sweeps confirmed, safe, unlocked outputs from one address. Combining payments links their histories.
3. Review the amount, fee, inputs and destination. Unlock and supply the identical base64 packet as the fourth argument to sign. Core rebuilds the preview and checks both key pairs. The RPC returns signed hex. The caller decides when to relay it. Ordinary automatic coin selection excludes these outputs.

[Key storage](../../../src/wallet/regtestpq.cpp) uses the wallet master key and a domain-separated digest of the output script to derive separate encryption and authentication keys. Core encrypts the two secrets together and checks an HMAC over the public bundle and ciphertext before decryption. The custom record and descriptor are separate writes. A failed registration can leave an unused record. This is an experimental wallet format without an independent security audit or crash-recovery study.

```sh
tests=contrib/ltc-shrincs/pqdesc
python3 "$tests/native_wallet.py" --descriptors --configfile="$PWD/test/config.ini"
make -C src -f Makefile -f "../$tests/qt_test.mk" pq-gui-test
python3 "$tests/native_wallet.py" --descriptors --configfile="$PWD/test/config.ini" \
  --qt-binary="$PWD/src/pq-gui-test" --screenshots=qt-captures --report=native-wallet.csv
```

Append `.exe` to the Qt target and executable on Windows. The separate test target links [an offscreen driver](qt_driver.cpp) that enters a public fixture passphrase and clicks the confirmation dialogs. Never use that binary with a real wallet. The normal Qt target excludes the driver. The test uses the standard backup RPC after creating the address in Qt. It verifies cancellation, re-locking, relay and a subsequent spend from the restored backup. See the [measurements](../../../doc/shrincs/figures/pq-native-wallet.csv).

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

The ML-DSA-44 fields above follow the pinned PQDESC draft. Suite bytes `02` for Falcon and `03` for SQIsign in keys `21` and `22` are local regtest extensions. Key `23` contains the 32-byte double SHA-256 leaf commitment for the selected public key. These extra suite IDs are not an adopted Bitcoin PSBT standard. The external signer derives the private keys and signs. Core assembles and verifies the witness.

## Preparing a migration in a Core descriptor wallet

Use the [research build](../comparison.md#prepare-a-research-build) with `--enable-wallet --with-sqlite=yes` in place of `--disable-wallet`. This test also needs `--enable-regtest-pq`, the shared library and a fresh regtest chain. Run it from the repository root.

```sh
python3 contrib/ltc-shrincs/pqdesc/wallet_migration.py --descriptors \
  --configfile="$PWD/test/config.ini" --report=wallet-migration.csv
```

The test starts two nodes with `-regtestpq` and one without it. The optional `--restore-lib` selects a second build of liboqs 0.17.0 for the replacement signer. The signer uses the [hybrid restore profile](../restore.py), with three receive and three change indices per suite. Secret keys and the process-wide deterministic RNG callback stay in the signer subprocess.

1. Call `getregtestpqinfo` with the hex encoding of the suite byte (`81` for ML-DSA-44 or `82` for padded Falcon-512), public key and 32-byte x-only Schnorr key. Check the returned address against the signer's own derivation. A valid length and curve point alone cannot prove that the signer can spend the output.
2. Import the checksummed `raw(...)` descriptors into a dedicated SQLite descriptor wallet with private keys disabled. The test scans from timestamp zero. The descriptors let Core find payments. Keep the signer backup, policy and discovery range to reproduce the key pairs.
3. Call `walletcreatepqmigrationpsbt` with an array of source key bundles, one distinct destination bundle, a whole number of litoshis per vB and optionally PSBT version 0 or 2 (default 2). The wallet must watch every supplied script. It selects confirmed, mature, safe and unlocked coins for those sources. Each request allows up to 128 source keys and 128 inputs, subject to the standard weight limit.
4. Review the inputs, combined value, recipient and fee. A sweep links its inputs and has one output. The RPC neither reserves coins nor broadcasts. Concurrent changes can make the preview stale. The signer reconstructs the approved transaction from a separate node's unspent outputs, its own destination path and the test fee policy. Core verifies the signed packet with `finalizepsbt` before the harness submits it.

The initial transfer uses `walletcreatefundedpsbt` and `walletprocesspsbt` in an ordinary wallet. The migration RPC covers transparent v4 hybrids only. The test supplies approvals in code and requires full history for the rescan.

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
