# Comparing stateless signatures with SHRINCS

A quantum computer could weaken Litecoin’s curve signatures. AI-assisted cryptanalysis could expose weaknesses in a proposed replacement. The hybrid tests require both signatures on the same payment and measure what that costs users and validating nodes. See the [Litecoin threat model](../../doc/shrincs/README.md#what-could-shorten-the-migration-window).

Run these experiments only on isolated regtest chains with disposable coins. Never pay an experimental output on a public network. A node without the matching rules can treat the program as spendable without signature verification. Native custody covers only v4 ML-DSA-44 and padded Falcon-512 hybrids with Schnorr. An encrypted backup from the same wallet can recover later derived addresses. Earlier random addresses require a backup containing their keys. Hardware signing remains untested.

## Two independent switches

| Build | Runtime | Enforced native witness programs |
|---|---|---|
| Default | `-regtest` | No experimental rules |
| Default | `-regtest -regtestshrincs=1` | v3 SHRINCS |
| `--enable-regtest-pq` | `-regtest -regtestpq=1` | v4 standalone and hybrid, v5 grouped hybrids |
| `--enable-regtest-pq` | `-regtest -regtestpq=1 -regtestshrincs=1` | v3, v4 and v5 |

The two flags select rules from genesis. Use a fresh data directory for each experiment. Switching rules does not revalidate history. The tests temporarily disable v4 after funding to check standard relay policy, before any v4 input has been spent.

## Prepare a research build

Start with the [Unix build dependencies](../../doc/build-unix.md), Python 3.10 or later in a virtual environment, pkg-config, CMake and Ninja. From the repository root, build a separate copy of [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/tree/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83). All three signing algorithms must be enabled. ML-DSA-44 uses the pure, empty-context API. Falcon is the padded 512 submission variant. SQIsign uses p324-3 from the round-three specification.

```sh
pqdir="$(mktemp -d)"
git clone --branch 0.17.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git "$pqdir/liboqs"
test "$(git -C "$pqdir/liboqs" rev-parse HEAD)" = 53cad902c0e2b9104de2497c0cf2c86d1f6a2b83 || exit 1
cmake -G Ninja -S "$pqdir/liboqs" -B "$pqdir/build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$pqdir/install" \
  -DCMAKE_INSTALL_LIBDIR=lib -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=ON \
  -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON \
  -DOQS_MINIMAL_BUILD='SIG_ml_dsa_44;SIG_falcon_padded_512;SIG_sqisign_p324_3'
cmake --build "$pqdir/build" --target install
export PKG_CONFIG_PATH="$pqdir/install/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$pqdir/install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export LTC_REGTEST_OQS_LIB="$pqdir/install/lib/liboqs.so"
python3 -m pip install blake3 ./test/functional/litecoin_scrypt
./autogen.sh
./configure --without-gui --disable-wallet --without-bdb --enable-bench \
  --disable-fuzz-binary --enable-regtest-pq
make -j4 -C src litecoind litecoin-cli test/test_litecoin bench/bench_pq
```

The commands above are for Linux. The recorded comparison used MSYS2 UCRT64 on Windows 11 with GCC 16.2.0. Use the same liboqs configuration and a DLL on the process search path. Set `LTC_REGTEST_OQS_LIB` to the absolute path of that same trusted library for the Python signer. Keep its runtime DLL dependencies available. The tested host used CPython 3.12.16 with the project scrypt extension built against libcrypto.

For the local Windows build we passed `--host=x86_64-w64-mingw32 --build=x86_64-w64-mingw32`, disabled the GUI, wallet, BDB, ZMQ, UPnP, NAT-PMP, external signer, shared Core libraries, fuzz binary, dependency tracking and the default test target. We used `CFLAGS="-O2 -g0"`, `CXXFLAGS="-O1 -g0 -Wa,-mbig-obj"`, the UCRT64 Boost prefix and `LIBTOOL_APP_LDFLAGS=''` for dynamic dependencies. The make-time C++ flags also preincluded `cstdint`, `stdexcept`, `limits`, `algorithm` and `cstring` to build the older upstream tree with GCC 16, and suppressed unused-result warnings. The local test executable linked only the selected test objects listed below. Native Windows Python needs drive-letter paths in the generated `test/config.ini`.

## Run the checks

```sh
src/test/test_litecoin --run_test=shrincs_tests
python3 test/functional/feature_shrincs.py
python3 test/functional/feature_pq.py --pq-results="$pqdir/spends.csv"
src/bench/bench_pq > "$pqdir/batches.csv"
python3 doc/shrincs/generate_figures.py
```

The v4 test requires the environment variable above or an explicit `--oqs-lib` path. Without it the test reports a skip. The two-node test generates fresh keys on every invocation, so transaction IDs vary. It deliberately spends five separate test outputs under each fresh signing key. It checks all four lengths and the mode binding, changes individual signatures, alters amounts, swaps input witnesses, tests disabled policy and submits blocks separately from mempool checks. A peer with only the v4 rule and an empty mempool validates the mined block. The test then invalidates and reconsiders it. It records sizes only after checking confirmations.

Run the remaining functional regressions with `feature_cltv.py`, `feature_nulldummy.py`, `feature_csv_activation.py` and `p2p_segwit.py`. The 60 selected native cases came from `shrincs_tests`, `script_p2sh_tests`, `script_parse_tests`, `script_segwit_tests`, `script_standard_tests`, `script_tests`, `sighash_tests`, `sigopcount_tests`, `transaction_tests`, `txvalidation_tests` and `txvalidationcache_tests`. The [SHRINCS guide](README.md) covers the separate v3 vector regeneration and wallet demonstration.

## Read the results

[Confirmed sizes](../../doc/shrincs/figures/pq-spends.csv) use the default 20 bytes per sigop and the provisional costs chosen here. Weight-based size equals the ceiling of weight divided by four. Relay size also applies the sigop floor. Both columns matter when comparing SQIsign with the others.

[Raw timing data](../../doc/shrincs/figures/pq-batches.csv) records 21 batches after one discarded warmup batch per series. The [summary](../../doc/shrincs/figures/pq-summary.csv) reports minimum, median and maximum of batch means in microseconds. Each mean is `elapsed_ns / iterations / 1000`. Key generation includes the x-only public key in hybrid mode. Hybrid signing includes Core's Schnorr self-check. Verification reuses a valid signature and public key over a precomputed 32-byte message. SHRINCS uses the same fixed C++ verification vectors as the original benchmark. There is no native SHRINCS signer in this build.

Copy the two new CSVs to `doc/shrincs/figures/pq-spends.csv` and `pq-batches.csv` only when deliberately replacing the recorded dataset. The figure generator otherwise reads and validates the checked-in data. For stable timings run the benchmark on an idle host separately from compilation and functional tests. Record compiler, CPU, enabled providers and optimization paths with every comparison.

## Restore both hybrid keys on regtest

For the [watch-only migration test](pqdesc/README.md#preparing-a-migration-in-a-core-descriptor-wallet), configure a separate build with `--enable-wallet --with-sqlite=yes` instead of `--disable-wallet`. Core derives public scripts and prepares unsigned transfers between watched v4 hybrids. Seed recovery and signing run in an isolated process.

For [native key storage and Qt approval](pqdesc/README.md#native-custody-and-qt-approval), also replace `--without-gui` with `--with-gui=qt5`. The Windows build used the same UCRT64 flags with `--without-qtdbus --without-qrencode --with-qt-bindir=/ucrt64/bin`. The test driver links only into a separate executable. The [four confirmed transfers](../../doc/shrincs/figures/pq-native-wallet.csv) include a spend from a restored backup of the address generated in Qt.

See the [external signer tests](pqdesc/README.md) for Core PSBT finalization of all three v4 suites, Falcon recovery with Bouncy Castle and SHRINCS recovery after an unbroadcast payment.

The [restore demo](restore.py) creates its own random 32-byte test backup in memory. It accepts no user seed. It needs the v4 build above, including the shared library path. A single build suffices for a smoke test. To repeat the two-build experiment on Linux, also compile the pinned liboqs checkout for a generic target.

```sh
cmake -G Ninja -S "$pqdir/liboqs" -B "$pqdir/generic" \
  -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=ON \
  -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic \
  -DOQS_MINIMAL_BUILD='SIG_ml_dsa_44;SIG_falcon_padded_512'
cmake --build "$pqdir/generic"
python3 contrib/ltc-shrincs/restore.py --restore-lib="$pqdir/generic/lib/liboqs.so"
```

For an out-of-tree Core build pass `--configfile=/path/to/build/test/config.ini` to each script. The recorded Windows run used `bin/liboqs.dll` in the generic build. Its Falcon signer used the portable code. The distribution build enabled Falcon AVX2. Both used the portable ML-DSA code.

Each child process regenerates the same six paths per hybrid suite. It checks a public fixture before deriving the fresh test keys. The fixture labels the path with the ASCII string `Litecoin/Regtest/PQ/Restore/v1`, one hybrid suite byte, one branch byte (0 for receive and 1 for change) and a big-endian four-byte address index. The test uses separate HMAC-SHA512 outputs keyed by the backup for the suffixes `/pq` and `/schnorr`. It takes the first 32 bytes for ML-DSA or 48 for Falcon, and the first 32 bytes of the separate Schnorr result. An invalid test scalar stops the run.

This convention exists solely to compare two builds. The liboqs callback affects the entire process. Each isolated signer checks the exact key-generation request and switches back to system randomness before signing. Keep this callback out of nodes and wallets. The demo has no persistent storage, user key imports or open-ended address discovery.

The original signer discards one signed payment per scheme before broadcasting another. The restored signer finds the funds via `scantxoutset` without receiving a transaction log. One node runs with default replacement policy. The other sets `-mempoolreplacement=1` for the opt-in fee bump. Both must accept the mined replacements. After the signers exit, a fresh process spends change and an output beyond a gap in receive indexes. An unrelated backup must find nothing and refuse the mismatched coin.

## Rehearse a migration across both hybrid schemes

Run [discovery.py](discovery.py) with the same build and shared library settings. The report path must be new. Omit `--restore-lib` to use one build for both signers.

```sh
python3 contrib/ltc-shrincs/discovery.py --restore-lib="$pqdir/generic/lib/liboqs.so" \
    --report=discovery.json
```

The test creates a disposable Taproot coin, two isolated nodes and fresh signer processes. Both hybrids require Schnorr. The in-memory backup contains a random seed, the v1 profile above, network, both suites, receive and change branches and an exclusive upper bound of 256. Its checksum detects accidental damage. It provides no authentication or encryption. The JSON report omits the seed and keys.

Each suite receives payments at indices 0, 1, 21, 64 twice, one random index from 96 through 127, 191 and 255. The payment from index 1 returns change at a random index from 192 through 255. The original signer exits. A new process derives the declared range without seeing the funding plan. The harness independently compares outpoints, amounts and both nodes' results.

- Fixed prefix scans of 3, 20, 128 and 256 indices per branch must find 2, 2, 10 and 16 outputs. Two separate controls replay a gap of 20 against the unspent scripts and against all outputs in the short test chain. They must find 2 and 4 outputs.
- The full scan must preserve 16 distinct outpoints on 14 scripts. An unrelated backup finds none. Local controls reject a corrupt backup, the wrong network, a duplicate outpoint and failed or stale scan responses.
- Spend all eight inputs per suite into the opposite hybrid on a new seed. Prove control of both new outputs by paying a disposable Taproot receiver. Send one payment back to the original Taproot address. The old script must still detect it. Sweep it to a new hybrid output.
- Compare each transaction's weight and virtual size with Core, check both mempools before mining and verify both nodes agree on inclusion. A passing run records nine transactions in six blocks.

The [figure data](../../doc/shrincs/figures/pq-discovery.csv) lists the expected counts for this sparse fixture. A complete scan covers only the declared range. This test assumes access to the original Taproot key and separately watches its script. A real wallet needs recoverable metadata for every historical policy, including classical ones.

## Share one hybrid proof across adjacent v5 inputs

The same `-regtestpq=1` switch now also enforces a separate v5 experiment. Start a new chain with matching peers. Older v4-only builds do not enforce v5. A v4 coin always needs its own proof. This experiment covers native transparent inputs only. Keep v5 out of P2SH, PSBT finalization and MWEB transfers.

A v5 script is `55 20 <32 bytes>`. The program is the tagged hash `Litecoin/Regtest/PQ/GroupKey` of the suite byte, PQ public key and 32-byte x-only Schnorr key. Only `0x81` (ML-DSA-44) and `0x82` (padded Falcon-512) are valid. Both require Schnorr.

The first input of each contiguous run of identical previous scripts carries the same four witness items as a v4 hybrid. Both signatures cover the tagged hash `Litecoin/Regtest/PQ/GroupSpend` of the program followed by the BIP341 default digest at that first index. Every following member must have a zero-item witness. The previous scripts, amounts and order are signed, so run boundaries need no separate encoding. Validation compares adjacent scripts in constant work per input and checks every run leader. The experiment charges 33 sigop units per full hybrid and one per empty follower. A follower check alone cannot establish transaction authorization.

```sh
python3 contrib/ltc-shrincs/groups.py --report=groups.csv
python3 contrib/ltc-shrincs/migration_test.py --report=wallet.json \
    --restore-lib="$pqdir/generic/lib/liboqs.so"
```

[Group measurements](groups.py) cover 36 confirmed spends per run. Each row has three complete signer timings, including Python, BIP340, liboqs and transaction hashing. The fixed funding layout uses one 34-byte destination. The fee is 20,000 litoshi per input for this comparison. The script checks mempool weight, policy size, block template cost and block acceptance by a peer with an empty mempool. It includes 30 negative cases and tests default relay before enabling v5. [Paired results](../../doc/shrincs/figures/pq-groups.csv) take the median over nine signer timings per row and version.

## Automate a migration and rehearse interruptions

The [external test wallet](migration.py) watches five spending policies. It derives 16 receive and 16 change scripts for each of Taproot, v4 and v5 ML-DSA hybrids and v4 and v5 Falcon hybrids. It uses disposable in-memory keys and the known birth height of a short unpruned chain. Only the two v5 hybrids are permitted destinations for wallet change. The experimental v5 derivation uses a separate HMAC-SHA256 root and the existing test-only v1 hybrid paths. The old policies stay available for discovery and spending.

1. `preview` finds confirmed coins outside the selected policy, groups matching scripts, reserves space for the actual witness sizes and quotes the larger of weight size and the sigop floor. A test payment may accompany the sweep. The change goes to an unused script under the selected scheme.
2. `prepare` requires the approved plan fingerprint. Under a SQLite write lock it checks the tip, outpoints, target, amount, fee and change, signs in an isolated process and calls `testmempoolaccept`. It commits the signed bytes to the journal before any broadcast.
3. `resume` compares the journal with blocks and mempool entries. An approved transaction absent from both is eligible for identical rebroadcast after preflight. Conflicts, untracked activity and multiple pending migrations require review.

The [rehearsal](migration_test.py) approves disposable transactions in code. It covers an abrupt signer exit, a node restart, two wallet sessions, competing journals, a longer chain, a late Taproot payment, a restore without the journal and rotation in both directions. Fixed fee rates model the cost of the selected inputs. Nothing chooses a live fee rate or spends real coins.

This is a research harness. The journal includes signed transactions and public metadata. Protect it as sensitive wallet data. Backups cannot recover unpublished transactions without it. The fixture rejects a changed policy list or range and cannot prove that a wallet used no other addresses. Scanning every block and the full UTXO set on each action is only practical on a small test chain. A new suite still needs an explicit validation rule and deployment review.

## Try public-key reconstruction for distinct Falcon inputs

[falcon_reconstruct.py](falcon_reconstruct.py) exercises a separate v5 hybrid suite byte `0x84`. It keeps both padded Falcon and Schnorr signatures. A signer sends a compressed first signature component when the second component can be inverted in the Falcon ring. For a singular second component, it sends the full 897-byte public key. The [verifier](../../src/script/regtest_falcon.h) requires the appropriate branch, checks the committed key, then runs the pinned Falcon and Schnorr verifiers.

```sh
python3 contrib/ltc-shrincs/falcon_reconstruct.py --rounds=16 --report=reconstruction.json
python3 contrib/ltc-shrincs/summarize_reconstruct.py \
    --input=/path/to/three-runs --output=doc/shrincs/figures/pq-reconstruction.csv
```

Name the three JSON reports `run1.json`, `run2.json` and `run3.json` before summarizing. Each run uses fresh disposable keys and two isolated nodes. The benchmark measures six input counts, including 32 distinct keys, then alternates the order of full and compact modes in 16 paired rounds. Each node submits complete blocks without first seeing their transactions in its mempool. A known singular signature and a nonsingular signature exercise both encodings and their rejection cases.

The [archived results](../../doc/shrincs/reconstruction/README.md) report both witness size and block connection time. Compression saves approximately 14 to 15 percent of virtual bytes for the measured independent-key transactions. Connection takes longer because the verifier reconstructs a 512-coefficient public polynomial. Keep this mode separate from the standard padded Falcon suite pending review. Signature sizes and rates on other hosts may differ.

## Measure block connection time

Run the [paired benchmark](bench_blocks.py) on an idle host. Both nodes use the v4 build. They stay disconnected and accept the same serialized blocks in alternating order. The default run takes several minutes. Use a new destination each time.

```sh
python3 contrib/ltc-shrincs/bench_blocks.py --results="$pqdir/blocks.csv"
```

Each round covers Taproot, the six v4 modes and a mixture alternating Taproot with ML-DSA, Falcon and SQIsign, standalone then hybrid for each. The order of the eight blocks rotates each round. Each payment spends a distinct mature coinbase output and pays one 34-byte destination. The script reuses a key per mode. It stops before the next payment in the pattern exceeds the weight or sigop limit. The limit column describes that pattern only. The sigop column is calculated from the suite charges. Both nodes verify the block and the script checks that the new tip matches.

The CSV uses the [Connect total timer](../../src/validation.cpp) from each node's bench log. The timer includes connecting the block and waiting for input checks. It excludes constructing signatures, RPC submission and the later cache flush. `-par=1` and `-par=4` set the script verification thread count on one physical machine. They do not model two CPU architectures.

The [initial run](../../doc/shrincs/figures/pq-blocks-initial.csv) and [separate repeat](../../doc/shrincs/figures/pq-blocks.csv) contain three rounds each. The first overlapped the recovery harness. Figure 8 reports medians across both runs. The generator checks the eight workloads, the coinbase height encoding, the weight and sigop arithmetic and distinct block hashes across both files. Use the default three rounds when reproducing those files.
