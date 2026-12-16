# Restoring experimental regtest payments

If quantum attacks or AI-assisted cryptanalysis weaken a signature scheme, a wallet may need to move funds quickly. The hybrid tests check whether a replacement signer can recover both keys, locate change and authorize a fresh payment. See the [Litecoin threat model](../../../doc/shrincs/README.md#what-could-shorten-the-migration-window).

Use a fresh private regtest chain and disposable funds. The external signer tests use a fixed discovery window. The [native wallet test](#native-custody-and-qt-approval) uses Core's encrypted database. Both paths exclude MWEB inputs and leave public networks unchanged. Never supply a real seed.

The [one-phrase recovery and embedded signing tests](profile/mnemonic.md) compare Falcon and ML-DSA with and without Schnorr. They use a public BIP39 example, separate from Core's encrypted wallet backup.

The [Cortex-M4 review experiment](arm/README.md) checks the payment on the emulated signer, requires approval and measures memory with two Falcon signing implementations.

## Native custody and Qt approval

This test checks whether an owner can move funds between signature schemes and spend them again after losing the current wallet. Each payment needs Schnorr and either ML-DSA-44 or padded Falcon-512. Both keys live in the same encrypted wallet.

### Using the wallet

1. On a private regtest chain, enable `-regtestpq=1` on all nodes. Load an encrypted SQLite descriptor wallet with private keys enabled. On Overview, open **Regtest hybrid wallet**.
2. Choose **Back up wallet**. Keep the encrypted file and its passphrase. Create a receiving address with **New address**. Never send real LTC.
3. To move funds, choose two different addresses in this wallet. **Preview** shows the amount after fees. Compare the full addresses before confirming **Sign and send**. Moving multiple deposits together publicly links them.
4. After restoring an older backup, choose **Recover addresses** before creating new ones. The wallet rebuilds addresses from the beginning and searches the full chain for payments. It checks 20 of each type by default. Increase the range if an expected payment is missing.

The prototype allows 256 addresses per type. The search reserves every position it checks, including unused ones. Searching all 256 leaves no fresh positions of that type. A shorter search can miss addresses or lead to reuse. The wallet does not need a signing counter. **Random keys created before this change still need a backup made after their creation.** A seed phrase from another wallet cannot recover this wallet.

### Reproducing the test

Use the [research build](../comparison.md#prepare-a-research-build) with `--enable-wallet --with-sqlite=yes --enable-regtest-pq`. For the desktop test, replace `--without-gui` with `--with-gui=qt5`. Run from the repository root on a fresh isolated chain.

```sh
tests=contrib/ltc-shrincs/pqdesc
python3 "$tests/native_wallet.py" --descriptors --configfile="$PWD/test/config.ini"
make -C src -f Makefile -f "../$tests/qt_test.mk" pq-gui-test
python3 "$tests/native_wallet.py" --descriptors --configfile="$PWD/test/config.ini" \
  --qt-binary="$PWD/src/pq-gui-test" --screenshots=qt-captures --report=native-wallet.csv
```

Append `.exe` to the Qt target and executable on Windows. The separate [offscreen driver](qt_driver.cpp) enters a public test passphrase and clicks confirmations. The normal application excludes it. Never use the test executable with a real wallet.

The [functional test](native_wallet.py) starts from a backup made before any hybrid addresses exist. It checks cancellation, locking, damaged records and a transfer back from a recovered Qt address. Two additional wallets generate 40 addresses each concurrently. The test restores each from its own initial backup, checks that all 80 match and rejects overlap. See the [transfer measurements](../../../doc/shrincs/figures/pq-native-wallet.csv).

### Implementation notes

The [wallet commands](../../../src/wallet/rpc/regtestpq.cpp) require an encrypted descriptor wallet. Listing addresses and previewing a payment work while locked. Creating, recovering or signing requires unlocking.

| Command | Behavior |
|---|---|
| `getnewregtestpqaddress mldsa44` or `getnewregtestpqaddress falcon512` | Derive the next receiving address from this wallet. |
| `listregtestpqaddresses` | Show addresses and available balances. |
| `recoverregtestpq [count]` | Register the first 1 to 256 addresses per type and rescan from genesis. The result counts addresses checked, including unused ones. |
| `migrateregtestpq source destination fee_rate` | Prepare an unsigned PSBT v2 using confirmed, safe, unlocked outputs. The fee rate is in whole litoshis per virtual byte. |
| `migrateregtestpq source destination fee_rate approved_psbt` | Rebuild and compare the exact preview, test both key pairs and return signed transaction hex. The caller decides when to broadcast. |

[Key derivation](../../../src/wallet/regtestpq.cpp) takes the first 32 bytes of HMAC-SHA512 keyed by the wallet encryption master key over the ASCII string `Litecoin/Regtest/PQ/WalletRoot/v1`. The result is the backup input to the [Restore/v1 profile](profile/README.md) on receive branch 0. ML-DSA-44 uses suite byte 0x81 and 32 seed bytes. Falcon uses 0x82 and 48 bytes. The two public receive-zero vectors in [restore.py](../restore.py) must match before deriving wallet keys.

The pinned liboqs provider has a process-wide randomness callback. The regtest wallet installs it once before RPC workers start. Only the current thread's key generation call receives one deterministic seed. Unexpected request counts or lengths fail key generation. Other requests, including signing, use Core's strong randomness source.

The encrypted key record, descriptor and next address position are separate writes. A failed operation can leave partial state. Recovery checks existing records before use and refuses damaged ones. The custom storage format and randomness callback still need independent review and crash testing.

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

## Interrupted signing and wallet recovery

Use a fresh private chain with the [pinned BIP 363 signer](../README.md#reproduce-the-signatures) and the [SQLite wallet build](#reproducing-the-test) with liboqs. The [test](recovery_test.py) forcibly stops its own disposable node and signing processes. It takes no wallet files or keys from the user.

```sh
tests=contrib/ltc-shrincs/pqdesc
python3 "$tests/recovery_test.py" --descriptors --configfile="$PWD/test/config.ini" \
  --reference="$refdir/shrincs.py" --report=recovery.csv
```

Each run funds 21 separate outputs of one test LTC. Each final payment spends one of them to one 34-byte script at ten litoshi per vB. The first signed transactions in the last four rows stay outside the mempool. We change the fee, check the new payment and submit only the final version. A second node verifies the block with an empty mempool.

| Interruption | SHRINCS signing choice | SHRINCS vB | Falcon + Schnorr vB | ML-DSA + Schnorr vB |
|---|---|---:|---:|---:|
| None | First leaf | 245 | 512 | 1,054 |
| Exit before journal commit | First leaf, no signature issued | 245 | 512 | 1,054 |
| Exit after commit | Skip the reserved leaf | 249 | 512 | 1,054 |
| Exit after signing | Next leaf in the intact journal | 249 | 512 | 1,054 |
| Stale snapshot | Stateless | 1,552 | 512 | 1,054 |
| Initial backup only | Stateless | 1,552 | 512 | 1,054 |
| Second wallet copy | Stateless | 1,552 | 512 | 1,054 |

**SHRINCS.** A child process uses an unbalanced depth-two tree and a disposable SQLite journal. The test controller knows which reservations committed. Restoring an old file returns the counter to zero. Checking it against the controller's record blocks a second reservation of that leaf. The test deliberately selects stateless signing for restored or secondary signers. A seed with the wrong tree shape fails the public key check. A real wallet needs an independent way to trust its state or must avoid compact signing. SQLite alone cannot detect rollback. See the [authors' guidance](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/docs/state.md).

**Hybrids.** Core signs with its encrypted descriptor wallet. Both pre-sign cases use unsigned previews because these schemes have no counter to commit. A single abrupt node exit interrupts both suites. For recovery we load a copy made before signing, restore a backup from before address creation and rescan, and load a second copy on the peer. The wallets still need the passphrase and correct derivation rules.

The [recorded runs](../../../doc/shrincs/figures/recovery.csv) add a run number to each report. The size and fee columns are comparable. The timing column covers different software paths. It includes a preview and approval RPC for Core or transaction construction, Python signing and reference verification for SHRINCS. It excludes key recovery, journal operations, restart, rescan and block confirmation. Two runs overlapped on one Windows x64 host. Use these timings for diagnostics only. This experiment measures neither physical power loss nor the probability of a wallet failure.
