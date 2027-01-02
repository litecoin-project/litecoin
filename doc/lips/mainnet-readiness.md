# Preparing LIP005 and LIP-0009 for mainnet review

<a id="preparing-lip005-and-lip007-for-mainnet-review"></a>

**Public deployment remains disabled.** The preparation branch is based on `7dca8207c`. It assigns no public bit, timestamp, height or LIP-0009 registration. The fixed `-lip005height` option remains regtest-only. The [private BIP8 Signet rehearsal](implementation.md#experimental-networks) runs on the `signet-activation` branch. The ordinary binary rejects `-vbparams=lip005:...` on regtest. No runtime option selects a public schedule.

`-lip007registration=<id>` selects one v3 instance on regtest with either an explicit `-lip005height` in the ordinary build or a private BIP9 or BIP8 schedule in the corresponding rehearsal build. The disabled control and ordinary regtest without a configured height reject this option. A [registration vote](implementation.md#running-a-v3-sidechain) must still succeed before the instance becomes eligible.

## Choose one LIP005 schedule before release

Both experiments use 8,064-block periods aligned from genesis, 6,048 valid signals and a full locked-in period. The node evaluates the candidate parent's actual ancestry. A reorganization can therefore change readiness at the same height. The [current proposal](lip-005.md#soft-fork-proposal) specifies the time-based path.

| Decision | Time-based versionbits (BIP9) | Height-based alternative (BIP8) |
| --- | --- | --- |
| Start | The preceding median time past reaches T at a period boundary | The next period begins at or above the proposed start height |
| Threshold reached | Lock in for the next period, then enforce | Same |
| Threshold missed | At T + 31,536,000 seconds the deployment fails if still below threshold. A qualifying period takes precedence at timeout. | With no timeout, signaling continues. A finite height timeout in this code forces lock-in even with zero signals. |
| Status in this branch | Matches the written proposal. Bit 6 is a test value pending allocation review. | Evaluated separately. Using this path requires a specification decision, including whether forced lock-in is intended. |

Use one reviewed set of network parameters for all nodes. LIP-0009 has no independent Litecoin activation bit. Once LIP005 is active, a proposed registration must separately receive at least 4,033 acknowledgments over its 8,064-block window. A registration proposal alone leaves the sidechain inactive.

## LIP-0009 network profile

<a id="lip007-network-profile"></a>

A release needs both a configured LIP005 deployment and a valid [network profile](../../src/consensus/lip007_profile.h). The network's `CChainParams` supplies `m_lip007_profile` at build time. No public network sets it here. When LIP005 is configured and the field is absent, regtest uses the [v3 test profile](regtest.md). The `signet-activation` branch also uses this profile on its private BIP8 Signet. An invalid explicit profile fails selection. There is no runtime profile override.

The [profile builder](../../src/consensus/lip007_accounts.cpp) produces the following candidate manifest as one ASCII line with single spaces and no trailing newline. Replace the placeholders with lowercase, 32-byte wire-order hex for the Litecoin genesis hash and both targets, and unsigned decimal for the other fields. Algorithm 1 selects Scrypt and 2 selects SHA256d. Set `aux` to 0 or 1. Only Scrypt permits 1. Time and spacing are in seconds and the epoch length is in blocks.

```text
LIP-production-v1 network=<networkgenesis> lip005=1 lip007=1 accounts=v3 algorithm=<algorithm> aux=<aux> time=<genesis_time> target=<initial_target> limit=<limit> spacing=<spacing> epoch=<epoch> maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full vault-out=34560/46080
```

The Vault-out field commits to the LIP005 approval score and voting window. Recompute the profile digest, genesis and registration for any rehearsal that used the earlier manifest. Public deployment stays disabled.

Compute `rules = H("LIP5/rules" + manifest)` and `genesis = H("LIP7/genesis" + rules)` using the [LIP005 encoding](lip-005.md#identifiers). The account encoding keeps the v3 tags `LIP7/regtest/sign` and `LIP7/regtest/tx`. Transactions include the full registration ID.

Litecoin treats the two commitments as opaque. The sidechain service and wallet match the registration's algorithm, AuxPoW flag, genesis and rules before using it. Mining uses the registered profile's time and target rules. [Journal metadata and peer handshakes](implementation.md#instance-identity-and-peer-selection) bind the same commitments to the network and registration ID.

### Synthetic work settings for a private run

Production values remain **unapproved**. [The sizing tool](../../contrib/lip007_candidate.py) takes a hypothetical native rate in hashes per second and a desired spacing in seconds. For their product `N`, it computes `floor(2^256 / N) - 1` and caps the result at the supplied limit. This follows from the inclusive proof comparison. The tool writes the eight profile fields to standard output, and reports integer work, capping and the rules digest separately. The generated file always names Litecoin regtest. A cap can lengthen the expected interval. Merged work is excluded from the rate.

This example uses **1 hypothetical hash per second**, four-second spacing and two children per epoch to exercise the shortest retarget interval. Each hash algorithm uses its own file. The inputs are deliberately easy for local solvers. Choose a new directory for the files.

```sh
lab=$(mktemp -d)
limit=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
for mode in bip9 bip8
do
  if [ "$mode" = bip8 ]; then
    set -- --algorithm 1 --aux
  else
    set -- --algorithm 2
  fi
  python3 -B contrib/lip007_candidate.py --native-hps 1 --spacing 4 --epoch 2 \
    --genesis-time 1700119999 --limit "$limit" "$@" > "$lab/$mode.json"
  python3 -B contrib/lip005/profile_config.py "$lab/$mode.json" --chain regtest --slot 7 --name Trial
  python3 -B contrib/lip005_rehearsal.py --mode "$mode" --print-patch \
    --profile "$lab/$mode.json" > "$lab/$mode.patch"
done
```

Apply each patch to a **fresh, unpatched** copy of the ordinary build using the [full-period instructions](#full-period-daemon-rehearsals). Use `$lab/bip9` and `$lab/bip8` for the copies and the corresponding `$lab/$mode.patch` as input. Match source line endings before applying. Rebuild each daemon in its own copy. The generated code rejects other networks and the fixed-height override. No public parameters change.

```sh
python3 -B contrib/lip007_rehearsal.py --mode bip9 --profile "$lab/bip9.json" \
  --bindir "$lab/bip9/src" --output "$lab/native"
python3 -B contrib/lip007_peers.py --mode bip8 --profile "$lab/bip8.json" \
  --bindir "$lab/bip8/src" --output "$lab/alternating"
```

Use the exact file that generated each patch. Check the manifest, rules, genesis and registration script in `result.json` against the offline preview. The [pool client](../../contrib/lip005/README.md#use-a-candidate-with-a-local-node) takes the same regtest JSON file. A policy pins the profile digest and network. A profile file cannot enable a deployment.

The lifecycle runner supports either native algorithm. With AuxPoW disabled both fee recipients mine natively. The alternating peer workload requires Scrypt and AuxPoW. Omit `--profile` at build and run time to use the frozen fixture. Retest the alternate pairing of schedules and algorithms, the delayed vote and competing funded branches using fresh output directories.

### Rehearse a production-format candidate

Use a fresh private build for each candidate. This synthetic Scrypt example starts after the original BIP9 test window, spaces children ten minutes apart and expects about 600 attempts per native job. It uses the same `lab` and `limit` variables as above.

```sh
python3 -B contrib/lip007_candidate.py --native-hps 1 --spacing 600 --epoch 60 \
  --algorithm 1 --aux --genesis-time 1900000000 --limit "$limit" > "$lab/trial.json"
python3 -B contrib/lip005_rehearsal.py --mode bip9 --print-patch \
  --profile "$lab/trial.json" > "$lab/trial.patch"
```

Apply the patch and rebuild in a fresh `$lab/trial` copy as above. Run the following command from the unpatched tree.

```sh
python3 -B contrib/lip007_peers.py --mode bip9 --profile "$lab/trial.json" \
  --max-tries 20000 --bindir "$lab/trial/src" --output "$lab/trial-peers"
```

Both runners validate the file's network against regtest by default. For a synthetic candidate bound to another network, pass `--profile-network main` or `--profile-network test` to **both** the patch generator and the runner. This only selects the source file's expected Litecoin genesis. The disposable node still accepts regtest only. All seven work and timing fields stay unchanged. The regtest network binding determines the manifest, rules digest, sidechain genesis and registration. Compare `source_profile` and `profile` in `result.json` separately. Use the regtest binding and digest for any local pool policy. A successful run gives no approval to public parameters.

The private deployment retains its original voting clock. The first candidate child uses the later of the deployment clock plus 110,000 seconds and the candidate genesis time plus one second. The default deployment clock is 1,700,010,000. Each additional child advances both connected peers by the configured spacing. Litecoin transaction relay can add five-second steps. Restarts use the current simulated time. The runner checks that the planned workload fits a 32-bit mock clock, including up to 1,600 seconds for four peer relays. Private nodes allow the resulting tip age and peer time jumps. The `clock_limit` field records the latest planned time.

Both runners accept `--max-tries` from 1 to 4,294,967,296 per job, defaulting to 1,000. The built-in solver counts from nonce zero. Exhaustion stops the trial with the original target intact. The `work` record reports the budget, accepted jobs, total attempts and peak attempts per job for each mode. Use measured hardware rates separately when evaluating production settings.

For harder jobs, `--solver /path/to/executable` starts a local program once per proof with a 300-second timeout. It reads one JSON object on standard input with `mode` (`native` or `auxpow`), `algorithm` (1 for Scrypt, 2 for SHA256d), `header` (wire hex), `target` (32-byte little-endian hex) and `max_tries`. Auxiliary work uses an 80-byte Litecoin header and the stricter of both targets. Return only `{"nonce": 42, "tries": 43}` with the actual unsigned nonce and attempt count. The runner replaces the final eight native or four parent bytes in little-endian order, checks the bounds and recomputes the proof before submission. Attempt counts from external programs are self-reported.

### Custom private schedules and registrations

The examples below use the original private defaults. To change the deployment, pass the same schedule arguments to `lip005_rehearsal.py --print-patch` and each live runner using that binary. Always rebuild a fresh disposable copy when parameters change. The disabled control accepts no schedule parameters. These options never configure a public daemon.

| Option | Private default | Meaning |
| --- | --- | --- |
| `--bit` | 6 | A free regtest versionbit from 0 through 28. Bits 2, 4, 5 and 28 belong to other deployments. |
| `--start-time`, `--timeout` | 1700000000, start plus 31536000 | BIP9 start and absolute timeout in Unix seconds. |
| `--start-height`, `--timeout-height` | 8064, no timeout | BIP8 start and optional forced lock-in height. |

The 8,064-block period and 6,048-signal threshold stay fixed. A BIP8 start at 8,065 begins signaling at 16,128. The first possible enforcement then moves to 32,256. MWEB still activates at 24,192, so the runner funds its first HogEx separately. BIP9 adjusts the private clock to reach the requested start at the first period boundary. Allow time for a missed vote when using `--delayed`, `--pruned` or `--competing`. A BIP9 timeout or forced BIP8 lock-in at the first tally makes those scenarios impossible.

The live runners accept `--slot` from 0 through 255 and `--name` of 1 through 32 printable ASCII characters. The default slot is 7. The frozen LIP-0009 fixture uses `Regtest`, while a candidate and the standalone LIP005 placeholder use `Trial`. These choices affect the mined proposal. They require a fresh history but no rebuild. The runner checks the selected slot, proposal bytes and derived registration ID. Check `schedule`, `first_signal_height`, `activation_target`, `slot` and `name` in `result.json`. The target is the earliest expected enforcing block. A delayed run records the actual enforcing height in `deployment`.

For example, generate a patch for a synthetic BIP8 candidate using the profile from [the preceding example](#rehearse-a-production-format-candidate).

```sh
set -- --mode bip8 --bit 9 --start-height 8065 --timeout-height 40320 --profile "$lab/trial.json"
python3 -B contrib/lip005_rehearsal.py "$@" --print-patch > "$lab/later.patch"
```

Apply `later.patch` to a fresh `$lab/later` build as described [below](#full-period-daemon-rehearsals). Then run the funded fork scenario and replay the selected history on a copy.

```sh
python3 -B contrib/lip007_rehearsal.py "$@" --bindir "$lab/later/src" \
  --slot 0 --name "Height trial" --max-tries 20000 --competing --output "$lab/later-run"
python3 -B contrib/lip007_replay.py --bindir "$lab/later/src" \
  --source "$lab/later-run/primary" --extend 60 --max-tries 20000 > "$lab/later-replay.json"
```

For a timed test, substitute `--mode bip9 --bit 8 --start-time 1890000000 --timeout 1921536000` for the BIP8 arguments at both build and run time. Rebuild in another directory and use separate output paths.

### Snapshot and replay benchmarks

Use a build configured with benchmarks enabled. Compare the same compiler, flags, machine and account count on both revisions. For a revision predating the benchmark, copy only the benchmark source and its build registration into a separate build tree.

```sh
make -C src -j8 litecoin_bench
src/bench/bench_litecoin -filter='LIP007Account.*' -min-time=2000
```

`Populate` inserts 8,192 accounts. `Copy` copies one unchanged balance view. `Forks` keeps eight sibling views alive, changing one account per sibling. `Projection` also verifies the total supply at an unchanged Litecoin reference. The console reports time per unit. Record each workload separately, since an inexpensive copy can still require a full scan during validation.

For a historical replay sample, generate a **new** fixed-height regtest history using the ordinary binary. Keep the successful test directory. The test records both tips, the confirmed vault, Litecoin work and the UTXO digest before shutdown in `node0/lip007-replay.json`. The workload includes the 10,000-transaction child. The extra 1,000 empty children exercise retained history with a small account set.

```sh
run=$(mktemp -d)
python3 -B test/functional/feature_lip005_escrow.py --descriptors --account-boundaries \
  --nocleanup --tmpdir="$run/accounts" --cachedir="$run/cache"
python3 -B contrib/lip007_replay.py --bindir src --source "$run/accounts/node0" \
  --clock 1700080000 --extend 1000 > "$run/replay.json"
```

Successful unpruned BIP8 and BIP9 lifecycle and peer runs write `lip007-replay.json` under each node directory. The competing-history run writes it under `primary` only. Supply the stopped node directory and the matching private binary. The capture pins the schedule, network, registration, profile and clock. Replay selects the schedule-specific journal, checks the proposal and active deployment and compares both tips, work, vault and UTXO digest. This includes a fully paid vault with no remaining outpoint.

For these captures, omit `--clock` to use the saved time, or supply a later mock time. Omit `--extend` to replay without mining. Extensions use the captured native algorithm and spacing, and the target returned for each job. Pass `--max-tries` and an optional `--solver` explicitly. A capture cannot select an executable. Only the original fixed-height capture requires `--clock` and uses `-lip005height=1`. Pruned nodes lack the full raw block history needed for this benchmark.

[Replay](../../contrib/lip007_replay.py) uses isolated temporary directories and disabled networking and wallets. It checks the source capture on a copy, extends only that copy, rebuilds a second Litecoin database from the raw block files with `-assumevalid=0` and attaches the journal. It checks the rebuilt view and one more restart against the extended copy, running `verifychain 4 0` on both. Keep the input stopped for the entire run. A missing journal, a shorter recovered tip or disagreement with the capture fails the run.

Compare reindex wall time, startup through RPC readiness, verification time and file sizes after shutdown. On Linux the RSS field is the daemon's high-water mark through the snapshot, excluding reindex and subsequent verification. A missing measurement is null. Database compaction, filesystem cache and concurrent jobs affect these numbers. File sizes are logical bytes. Compare the same capture across builds. Repeat with larger account counts, different fork depths, outstanding withdrawals and long-running nodes before estimating production capacity.

## Reproduce the local checks

Use a configured Linux in-tree build with wallet, SQLite and tests enabled. The rehearsal script and functional tests require Python 3 with `blake3` and `hashlib.scrypt`. Run these commands at the source root. [The preflight](../../contrib/lip005_preflight.py) uses temporary genesis-only data, disabled wallets and disabled peer networking. It does not open a live node's data directory.

```sh
make -C src -j8 litecoind litecoin-cli test/test_litecoin
python3 -B contrib/lip005_preflight.py --bindir src
src/test/test_litecoin --run_test='lip005*,lip007*,versionbits_tests,mweb_chainstate_tests'
src/test/test_litecoin --run_test='mweb_admission_tests,rpc_tests,scriptpubkeyman_tests,script_standard_tests,wallet_tests/lip005*,lip007*'
python3 -B contrib/lip005/test_pool.py
python3 -B contrib/test_lip007_compare.py
python3 -B contrib/test_lip007_qualification.py
python3 -B contrib/test_lip005_rehearsal.py
python3 -B contrib/test_lip007_replay.py
python3 -B contrib/test_lip007_work.py
python3 -B doc/lips/check_vectors.py
python3 -B -m unittest discover -s doc/lips -p 'test_*.py'
python3 -B test/functional/feature_lip005_deployment.py --descriptors
python3 -B test/functional/feature_lip005_escrow.py --descriptors --mweb-funding
python3 -B test/functional/feature_lip005_pruning.py --descriptors --delayed-activation
python3 -B test/functional/feature_assumevalid.py
```

[The C++ tests](../../src/test/lip005_deployment_tests.cpp) use copies of mainnet parameters and synthetic block indexes. They cover 6,047 versus 6,048 signals on competing histories, the version prefix, the median-time boundary, the one-year timeout, delayed activation, the two height timeout policies and cached versus freshly computed state.

The wallet regression in [the escrow test](../../test/functional/feature_lip005_escrow.py) confirms a Vault-in, then rebuilds the same history with activation delayed beyond the payment. The transaction must remain confirmed and disappear from `listlip005deposits` both before and after a wallet rescan. Restoring the original activation height must restore exactly one entry with its original amount and fee.

### Full-period daemon rehearsals

The [rehearsal script](../../contrib/lip005_rehearsal.py) can print temporary patches. Apply each to a **separate disposable directory** containing a copy of the prepared source and its local in-tree build. Keep the original build unchanged. Patched daemons accept only regtest. No rehearsal patch belongs in a release. The following example assumes new build directories outside the checkout, each already populated with a copy of the prepared build.

```sh
set -eu
root=$PWD
for mode in disabled bip9 bip8
do
  dir="../lab-$mode"
  python3 -B contrib/lip005_rehearsal.py --mode "$mode" --print-patch > "$dir/regtest.patch"
  (
    cd "$dir"
    # Python emits LF on Linux. Match the disposable source file under WSL.
    if grep -q "$(printf '\r')$" src/chainparams.cpp; then
      sed -i 's/$/\r/' regtest.patch
    fi
    patch --binary -p1 < regtest.patch
    make -C src -j4 litecoind litecoin-cli
  )
done

python3 -B "$root/contrib/lip005_rehearsal.py" --mode disabled \
  --bindir ../lab-disabled/src --output ../lab-disabled/rehearsal
for mode in bip9 bip8
do
  dir="../lab-$mode"
  python3 -B "$root/contrib/lip005_rehearsal.py" --mode "$mode" \
    --bindir "$dir/src" --output "$dir/rehearsal" --recovery-control ../lab-disabled/src
done
```

All three patched daemons must reject `-lip005height=1` at startup with the rehearsal-specific error. The script checks this before starting each daemon without the override. The disabled control must omit LIP005 from deployment and template signaling and leave all 256 slots empty after mining a proposal at height 1. To repeat a run with an already patched build, use a new `--output` directory. Each successful run writes `result.json` there.

The two default trial schedules start at block 8,064 under the test clock. They signal for exactly 6,048 blocks and abstain for the remainder of the period. Lock-in begins at 16,128. The template at tip 24,191 must require `lip005` for the next block. A proposal at 24,191 has no effect. The same proposal at 24,192 must appear in slot 7 alongside the first MWEB block, its peg-in and HogEx. The script disconnects and restores this block, restarts and verifies the full history. These heights and the placeholder proposal belong only to the test.

The private BIP8 and BIP9 runs also compare the default and [opted-in pool policies](../../contrib/lip005/README.md#opt-in-to-lip005-signaling) against the same parent. They assemble the first opted-in template, check the final block through proposal mode, mine it and require a count of one. This block contributes to the 6,048 signals. Check `first_pool_signal` and each step's `pool_signal_bit` in the report. Neither policy sends early peg instructions.

### LIP-0009 end-to-end rehearsals

<a id="lip007-end-to-end-rehearsals"></a>

Reuse the two private regtest builds from the [full-period daemon rehearsals](#full-period-daemon-rehearsals). Run the [LIP-0009 script](../../contrib/lip007_rehearsal.py) from the source root once per mode. Give each run a fresh output directory. By default the script mines the v3 registration from [the lifecycle fixture](vectors.json) in slot 7 and derives the registration ID from the mined proposal.

```sh
set -eu
for mode in bip9 bip8
do
  dir="../lab-$mode"
  python3 -B contrib/lip007_rehearsal.py --mode "$mode" \
    --bindir "$dir/src" --output "$dir/lip007"
done
```

To test delayed activation, repeat both runs with `--delayed`. The first signaling period falls one vote short with 6,047 signals. Check that LIP005 ignores the proposal at the original activation target (24,192 by default) and accepts it one period later.

```sh
set -eu
for mode in bip9 bip8
do
  dir="../lab-$mode"
  python3 -B contrib/lip007_rehearsal.py --mode "$mode" \
    --bindir "$dir/src" --output "$dir/lip007-delayed" --delayed
done
```

| Private BIP9 or BIP8 run | First enforcing block and proposal | Registration decision |
| --- | ---: | ---: |
| Standard | 24,192 | 32,256 |
| Delayed | 32,256 | 40,320 |

Check that 4,033 approvals leave the sidechain ineligible until the 8,064-block registration window closes. Disconnecting the deciding block should return the instance to `proposed`. Restoring it should restore the active instance and its reference.

The observer reindexes the primary's raw Litecoin blocks in a fresh data directory. It has no copy of the wallet or sidechain journal. Both Litecoin nodes accept the same locally submitted blocks. The observer receives LIP-0009 blocks over a separate loopback connection. The primary also disconnects the first enforcing block and its descendants, restarts before enforcement, and restores the registration before funding it.

The script verifies the following conditions. After it exits successfully, `result.json` records the block IDs, fee amounts, withdrawal requests, votes and final tips.

- The 1 LTC Vault-in is pending at 23 confirmations and spendable at 24.
- The native PoW and AuxPoW miners collect 100% of their respective transaction fees of 25,000 and 30,000 litoshis. Each reward becomes spendable after 100 sidechain blocks. Each miner spends the reward and receives it back before requesting a withdrawal.
- One bundle covers the depositor and both miners. It remains pending at 34,559 votes and becomes authorized at 34,560. The three wallet outputs total 99,997,000 litoshis. The Litecoin miner receives 3,000 litoshis and the vault is empty.
- `payout_rollback` and `payout_restart` confirm that both nodes restored the same paid requests and the wallet credited each output once.

### Competing activation histories after funding

Run `--competing` with each private build in a fresh output directory. The node keeps the original registration ID configured and uses the same journal throughout the test. It ends after the recovery checks and skips the withdrawal vote.

```sh
set -eu
for mode in bip9 bip8
do
  dir="../lab-$mode"
  python3 -B contrib/lip007_rehearsal.py --mode "$mode" --competing \
    --bindir "$dir/src" --output "$dir/lip007-competing"
done
```

With default settings the test credits 1 LTC on the branch that enforces LIP005 at 24,192. It then forks before the 6,048th signal at 14,111. The competing branch receives 6,047 signals in that period, enforces at 32,256 and proposes the same v3 profile in slot 7 under a different registration ID.

At height 32,280, both tips have equal work. The test uses `preciousblock` to switch between them. On the delayed branch the original vault output must be absent and the original account unavailable, including after restart. Returning to the funded branch must restore the exact sidechain tip, vault outpoint and spendable balance. The test extends that branch by one Litecoin block and one sidechain block, restarts and checks that the owner still holds exactly 1 LTC. The `competing` entry in `result.json` records both fork tips, the replacement ID and the recovered tips.

### Drivechain peer rehearsals

Use [the peer runner](../../contrib/lip007_peers.py) with the same two private regtest builds. Start each run with a new output directory. The runner creates two data directories and disposable wallets. It uses separate loopback connections for Litecoin and LIP-0009. The observer starts at genesis with no copied blocks, wallet or journal. Only the block producer receives each new block through RPC.

```sh
set -eu
for mode in bip9 bip8
do
  dir="../lab-$mode"
  python3 -B contrib/lip007_peers.py --mode "$mode" \
    --bindir "$dir/src" --output "$dir/peers"
  python3 -B contrib/lip007_peers.py --mode "$mode" \
    --bindir "$dir/src" --output "$dir/peers-delayed" --delayed
done
```

Each run follows the same registration schedule as the end-to-end rehearsal and checks the following steps.

1. Alternate native PoW and AuxPoW with two transfers per fee-paying block for 120 blocks. Compare both job targets at every height, including retargets at 61, 121 and 181 for the frozen profile or at each configured epoch boundary for a candidate. Replaying selected blocks must leave balances unchanged. After maturity the native miner holds 600,000 litoshis and the AuxPoW miner holds 1,200,000.
2. Download the Litecoin history and 223 LIP-0009 blocks over the two peer connections. Relay transactions in both directions. The observer adds 1 LTC to the existing 1 LTC vault. Stop the observer while the primary adds three Litecoin blocks and two sidechain blocks, then check that both tips converge.
3. Alternate the node mining the bundle votes. At 34,560 points, compare the payout templates. Three wallets receive 599,000, 1,199,000 and 10,000,000 litoshis. The Litecoin miner receives 12,000 and the replacement vault retains 188,190,000.
4. Disconnect and reconnect the payout. Each miner wallet then spends only its own output with a 2,000-litoshi fee. Verify the third output, the remaining accounts and the maturity of the fees earned during peer relay.
5. Restart both nodes offline, check the persisted tips and balances, run `verifychain 4 0` on each and compare UTXO digests. A completed `result.json` has both `offline_restart` and `verifychain` set to true.

### Multi-host relay check

Use [two separate regtest hosts](implementation.md#connecting-lip-0009-nodes-on-separate-hosts) with the same funded registration. Keep the observer's own Litecoin database and start it with a fresh sidechain directory. Give it an additional unavailable upstream on a different address using the same port. Start the observer first. It should remain in initial sync until a live upstream announces its tip.

Start the producer, compare both tip hashes and submit a native block on the producer. Check that the observer receives it. With AuxPoW enabled, submit an auxiliary block on the observer and check that the producer receives it. Stop the producer, extend its journal offline and restart its listener. The observer should reconnect and catch up without a restart. Restart the observer offline and verify the same selected tip. Repeat over IPv4 and IPv6.

For each synchronized checkpoint, pause mining and run the following command **locally on each machine**, using its own private node and a fresh output path. Both nodes need an active, funded vault, a child referencing the current Litecoin tip and zero lag. Use `--rpcport` for a custom local port.

```sh
python3 -B contrib/lip007_compare.py capture --cli src/litecoin-cli --datadir "$REGTEST_DIR" \
  --registration "$REGISTRATION" --output "$CAPTURE"
```

Bring the two JSON reports together and run `python3 -B contrib/lip007_compare.py compare producer.json observer.json`. The [comparison](../../contrib/lip007_compare.py) checks Litecoin genesis, deployment, work, tip and UTXO digest, registration, vault, LIP-0009 reference and selected tip. It rejects stale or changing tips, initial sync, unavailable views and unequal fields. Repeat after a reconnect and after offline restart. Record the source revision and local changes, binary versions, OS, CPU, transport, node roles and elapsed catch-up time alongside the reports. The files establish sampled agreement only. Verify independent host provenance separately.

### Physical pruning after delayed activation

Run `contrib/lip007_rehearsal.py` with `--pruned` instead of `--delayed` for each private schedule. Include `--profile` when the disposable build uses a candidate. With default settings this test misses lock-in by one signal, registers at height 32,256 and decides the vote at 40,320. It uses small regtest block files and manual pruning. After funding and a clean restart it requests pruning through the tip. The file containing block 32,256 must be gone, and block 40,320 must still be readable. Check that another restart and a disconnect and reconnect of the deciding block restore the original funded tips, spendable balance and vault.

```sh
for mode in bip9 bip8
do
  python3 -B contrib/lip007_rehearsal.py --mode "$mode" --pruned \
    --profile "$lab/$mode.json" --bindir "$lab/$mode/src" --output "$lab/$mode-pruned"
done
```

### Recovery and upgrade

The local fixed-height snapshot keeps its v1 encoding. Versionbits histories use a v2 **local database record** that binds the network, period, threshold, bit and both time and height settings. This leaves the v3 wire fixtures unchanged. The tracking height is only an earliest possible bound. Enforcement and the RPC activation height follow the selected branch.

Keep the [LIP-0009 journal](implementation.md#instance-identity-and-peer-selection) with its deployment. Only versionbits histories insert a schedule digest between the network genesis and registration directories. After a restart, check that the journal uses the actual LIP005 activation height on that branch, including any delay.

Stop the node before copying its data. Changing the deployment requires a rebuild from genesis. Choose the option based on what the previous run recorded.

| History | Recovery |
| --- | --- |
| Complete archive with no earlier rejections of blocks valid under the selected rules | Use `-reindex-chainstate` with optional indexes disabled. This reuses the block index and its invalid flags. |
| An earlier schedule rejected a block that the restored rules accept | Use **`-reindex`** even with a complete archive. This rebuilds the block index and chainstate from the raw block files. |
| Pruned archive | Use `-reindex` and download missing blocks again. |

For a history valid under both schedules, compare the tip hash and UTXO digest after switching. The disabled control should have 256 empty slots. The alternate active schedule should reproduce the original proposal in this experiment. Keep the MWEB period the same in all three builds. Ordinary 144-block regtest computes a different MWEB activation height on these blocks.

#### Reproducing a previous rejection

The `--recovery-control` runs above copy only the stopped rehearsal's raw block files to a temporary directory. Each run uses the matched disabled build to mine a treasury-shaped coinbase output at height 24,193. The enforcing build rejects this block and stops at 24,192. Switching back to the disabled build with `-reindex-chainstate` leaves the block marked invalid in `getchaintips`. A full `-reindex` must recover the exact original block hash and UTXO digest. Check the `recovery` entry in each `result.json`. The original rehearsal directory stays at height 24,192.

Before a rollout, rehearse recovery from backups and follow the [full-history requirements](implementation.md#full-historical-validation) and [journal guidance](implementation.md). Downgrading local software cannot reverse an activated network rule.

## Local qualification evidence

**Public activation remains on hold.** These development measurements used the working tree based on `836fb8f80` and a local Debian build with GCC 12.2, `-O1 -g0`. They apply to generated regtest data and synthetic rates. A release candidate needs its own results.

The following medians compare three alternating runs of each build. The baseline used the same benchmark source with the original account containers. Timing runs used `-min-time=2000`. Other tests ran on the same machine, so the results indicate workload costs without establishing a capacity target.

| Workload | Baseline | Shared pages |
| --- | ---: | ---: |
| Populate, ns per account | 120.01 | 140.44 |
| Copy, ns per unchanged snapshot | 128,206 | 9.47 |
| Update, microseconds per fork in a batch of eight | 215.76 | 1.68 |
| Project and check balances, microseconds per view | 202.30 | 40.15 |
| Peak benchmark process RSS, KiB | 133,352 | 19,416 |

Initial insertion took longer. The largest gains occurred when retaining several views of the same accounts. For the memory row, use a fresh process for each run of `src/bench/bench_litecoin -filter=LIP007AccountForks -sanity-check -asymptote=8,32,128`. Sample the child process high-water RSS on Linux, for example with `resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss` in a fresh Python parent. The sanity run executes a single batch at each size and is only for the memory measurement.

With 16,156 generated Litecoin blocks and 1,114 selected sidechain blocks, both builds recovered identical tips, work, vault and UTXO digest. In one paired run the updated daemon took 13.09 seconds to reindex. Its peak RSS through the first snapshot was 103,416 KiB versus 103,636 KiB on the baseline. The next restart measured 97,700 KiB versus 97,620 KiB. This small-account workload showed essentially unchanged process memory. The updated journal occupied 3,678,169 logical bytes after the second shutdown. These samples do not establish a storage ceiling.

The local checks covered 162 selected C++ cases, 127 reference-model tests, 31 pool and qualification tests, all 19 extended functional cases and RPC help. The ordinary binary's isolated genesis preflight reported disabled LIP005 on all public configurations. A separate replay run exercised the account-boundary test with its pre-shutdown capture enabled. The source distribution check compared the changed files with the extracted archive.

The private runs used a synthetic Scrypt profile with AuxPoW under BIP9 and a native-only SHA256d profile under BIP8, each with 50-block epochs. Both restored a funded registration after switching between competing activation histories. The pool client pinned the active registration and requested a real template from each private binary. Both schedules used 4,033 registration approvals and the previous 52,600-point bundle threshold. These historical results predate the 75% rule and its 46,080-block window. Repeat the rehearsals with the revised manifest and fresh registrations before using them as evidence for this revision.

A second pairing used two-block epochs, Scrypt with AuxPoW under BIP8 and native SHA256d under BIP9. The peer run checked 111 retargets through child 223. Both paid the withdrawals, disconnected and restored the payout and restarted successfully. In separate delayed runs on both schedules, physical pruning advanced through block 40,293 while preserving the decision at 40,320. After restart, both nodes rolled back the decision and restored the same funded state. Whole-file boundaries can differ across runs.

Two isolated Linux network namespaces on one machine tested IPv4 and IPv6, an unavailable alternate upstream, native and auxiliary relay in opposite directions, a listener restart, automatic catch-up and offline restart. Captures agreed at both tips. Independent physical machines, a sustained multi-host workload, a full public historical replay, native release binaries and independent deployment review remain outstanding.

### Production parameter review

Keep the selection record separate from the rehearsal JSON. Review each candidate against the same measured inputs.

| Decision | Evidence needed before approval |
| --- | --- |
| Native algorithm and initial target | Measure sustained native throughput by miner and hardware configuration over a recorded interval. Recalculate expected time as `2^256 / ((target + 1) * native_hps)` for the available native capacity. Record outages and the effect of the target limit. |
| Spacing, epoch and limit | Measure block propagation, validation and stale work across independent hosts. Check time to recover from a loss of hash rate and performance at the easiest permitted target. Test the first epoch, boundary timestamps and consecutive retargets. |
| AuxPoW and participation | Exercise both steady participation and complete withdrawal of merged work. Demonstrate continued native production during zero-fee periods. Fees alone fund LIP-0009 rewards. |
| Network and registration | Independently reproduce the network-bound manifest, genesis, rules digest and complete registration script. Agree on genesis time, slot and name. Repeat the full lifecycle using the approved settings and release binaries. |
| Deployment and operations | Resolve BIP9 versus BIP8, bit allocation, start and timeout behavior. Document the rollback reserve, storage budget and tested recovery path. Review the exact final change separately before enabling any public network. |

## Remaining release decisions and evidence

- **LIP005 deployment.** Review bit availability, choose one schedule and publish its exact parameters. Verify miner and wallet readiness, independent interoperability and a full historical replay on the intended release build. The offline preflight checks genesis only.
- **LIP-0009 production profile.** Review the [candidate manifest](#lip-0009-network-profile) and choose the network parameters, including a sustainable target and AuxPoW policy. Publish the exact bytes, genesis identifier, rules digest and independent test vectors. Rehearse registration and recovery with the agreed profile before release.
- **Operations.** Measure native hashrate, test loss of auxiliary miners and establish participation during zero-fee periods under [LIP-0009](lip-007.md). Use [explicit multi-host connections](implementation.md#connecting-lip-0009-nodes-on-separate-hosts) to demonstrate competing branches, withdrawal expiry, catch-up during outstanding approval and recovery under sustained load on independent machines.
- **Release qualification.** Run the [full extended functional matrix](implementation.md#running-a-v3-sidechain) on the final tree, repeat native Windows and Qt testing, verify packaging and complete the [release process](../release-process.md). Obtain independent review before considering public activation.
