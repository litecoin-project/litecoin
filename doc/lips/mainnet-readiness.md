# Preparing LIP005 and LIP007 for mainnet review

**Public deployment remains disabled.** The preparation branch is based on `7dca8207c`. It assigns no public bit, timestamp, height or LIP007 registration. The fixed `-lip005height` option and v3 sidechain remain regtest-only. The ordinary binary rejects `-vbparams=lip005:...` on regtest. No runtime option selects a public schedule.

`-lip007registration=<id>` selects one v3 instance on regtest with either an explicit `-lip005height` in the ordinary build or a private BIP9 or BIP8 schedule in the corresponding rehearsal build. The disabled control and ordinary regtest without a configured height reject this option. A [registration vote](implementation.md#running-a-v3-sidechain) must still succeed before the instance becomes eligible.

## Choose one LIP005 schedule before release

Both experiments use 8,064-block periods aligned from genesis, 6,048 valid signals and a full locked-in period. The node evaluates the candidate parent's actual ancestry. A reorganization can therefore change readiness at the same height. The [current proposal](lip-005.md#soft-fork-proposal) specifies the time-based path.

| Decision | Time-based versionbits (BIP9) | Height-based alternative (BIP8) |
| --- | --- | --- |
| Start | The preceding median time past reaches T at a period boundary | The next period begins at or above the proposed start height |
| Threshold reached | Lock in for the next period, then enforce | Same |
| Threshold missed | At T + 31,536,000 seconds the deployment fails if still below threshold. A qualifying period takes precedence at timeout. | With no timeout, signaling continues. A finite height timeout in this code forces lock-in even with zero signals. |
| Status in this branch | Matches the written proposal. Bit 6 is a test value pending allocation review. | Evaluated separately. Using this path requires a specification decision, including whether forced lock-in is intended. |

Use one reviewed set of network parameters for all nodes. LIP007 has no independent Litecoin activation bit. Once LIP005 is active, a proposed registration must separately receive at least 4,033 acknowledgments over its 8,064-block window. A registration proposal alone leaves the sidechain inactive.

## LIP007 network profile

A release needs both a configured LIP005 deployment and a valid [network profile](../../src/consensus/lip007_profile.h). The network's `CChainParams` supplies `m_lip007_profile` at build time. No public network sets it here. Only regtest defaults to the [frozen v3 profile](regtest.md) when the field is absent. An invalid explicit profile fails selection. There is no runtime profile override.

The [profile builder](../../src/consensus/lip007_accounts.cpp) produces the following candidate manifest as one ASCII line with single spaces and no trailing newline. Replace the placeholders with lowercase, 32-byte wire-order hex for the Litecoin genesis hash and both targets, and unsigned decimal for the other fields. Algorithm 1 selects Scrypt and 2 selects SHA256d. Set `aux` to 0 or 1. Only Scrypt permits 1. Time and spacing are in seconds and the epoch length is in blocks.

```text
LIP-production-v1 network=<networkgenesis> lip005=1 lip007=1 accounts=v3 algorithm=<algorithm> aux=<aux> time=<genesis_time> target=<initial_target> limit=<limit> spacing=<spacing> epoch=<epoch> maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full
```

Compute `rules = H("LIP5/rules" + manifest)` and `genesis = H("LIP7/genesis" + rules)` using the [LIP005 encoding](lip-005.md#identifiers). The account encoding keeps the v3 tags `LIP7/regtest/sign` and `LIP7/regtest/tx`. Transactions include the full registration ID.

Litecoin treats the two commitments as opaque. The sidechain service and wallet match the registration's algorithm, AuxPoW flag, genesis and rules before using it. Mining uses the registered profile's time and target rules. [Journal metadata and peer handshakes](implementation.md#instance-identity-and-peer-selection) bind the same commitments to the network and registration ID.

## Reproduce the local checks

Use a configured Linux in-tree build with wallet, SQLite and tests enabled. The rehearsal script and functional tests require Python 3 with `blake3` and `hashlib.scrypt`. Run these commands at the source root. [The preflight](../../contrib/lip005_preflight.py) uses temporary genesis-only data, disabled wallets and disabled peer networking. It does not open a live node's data directory.

```sh
make -C src -j8 litecoind litecoin-cli test/test_litecoin
python3 -B contrib/lip005_preflight.py --bindir src
src/test/test_litecoin --run_test='lip005*,lip007*,versionbits_tests,mweb_chainstate_tests'
src/test/test_litecoin --run_test='mweb_admission_tests,rpc_tests,scriptpubkeyman_tests,script_standard_tests,wallet_tests/lip005*,lip007*'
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

The two trial schedules start at block 8,064 under the test clock. They signal for exactly 6,048 blocks and abstain for the remainder of the period. Lock-in begins at 16,128. The template at tip 24,191 must require `lip005` for the next block. A proposal at 24,191 has no effect. The same proposal at 24,192 must appear in slot 7 alongside the first MWEB block, its peg-in and HogEx. The script disconnects and restores this block, restarts and verifies the full history. These heights and the placeholder proposal belong only to the test.

### LIP007 end-to-end rehearsals

Reuse the two private regtest builds from the [full-period daemon rehearsals](#full-period-daemon-rehearsals). Run the [LIP007 script](../../contrib/lip007_rehearsal.py) from the source root once per mode. Give each run a fresh output directory. The script mines the v3 registration from [the lifecycle fixture](vectors.json) in slot 7 and derives the registration ID from the mined proposal.

```sh
set -eu
for mode in bip9 bip8
do
  dir="../lab-$mode"
  python3 -B contrib/lip007_rehearsal.py --mode "$mode" \
    --bindir "$dir/src" --output "$dir/lip007"
done
```

To test delayed activation, repeat both runs with `--delayed`. The first signaling period falls one vote short with 6,047 signals. Check that LIP005 ignores the proposal at the first MWEB block, 24,192, and accepts it one period later.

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

The observer reindexes the primary's raw Litecoin blocks in a fresh data directory. It has no copy of the wallet or sidechain journal. Both Litecoin nodes accept the same locally submitted blocks. The observer receives LIP007 blocks over a separate loopback connection. The primary also disconnects the first enforcing block and its descendants, restarts before enforcement, and restores the registration before funding it.

The script verifies the following conditions. After it exits successfully, `result.json` records the block IDs, fee amounts, withdrawal requests, votes and final tips.

- The 1 LTC Vault-in is pending at 23 confirmations and spendable at 24.
- The native PoW and AuxPoW miners collect 100% of their respective transaction fees of 25,000 and 30,000 litoshis. Each reward becomes spendable after 100 sidechain blocks. Each miner spends the reward and receives it back before requesting a withdrawal.
- One bundle covers the depositor and both miners. It remains pending at 52,599 votes and becomes authorized at 52,600. The three wallet outputs total 99,997,000 litoshis. The Litecoin miner receives 3,000 litoshis and the vault is empty.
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

The test credits 1 LTC on the branch that enforces LIP005 at 24,192. It then forks before the 6,048th signal at 14,111. The competing branch receives 6,047 signals in that period, enforces at 32,256 and proposes the same v3 profile in slot 7 under a different registration ID.

At height 32,280, both tips have equal work. The test uses `preciousblock` to switch between them. On the delayed branch the original vault output must be absent and the original account unavailable, including after restart. Returning to the funded branch must restore the exact sidechain tip, vault outpoint and spendable balance. The test extends that branch by one Litecoin block and one sidechain block, restarts and checks that the owner still holds exactly 1 LTC. The `competing` entry in `result.json` records both fork tips, the replacement ID and the recovered tips.

### Drivechain peer rehearsals

Use [the peer runner](../../contrib/lip007_peers.py) with the same two private regtest builds. Start each run with a new output directory. The runner creates two data directories and disposable wallets. It uses separate loopback connections for Litecoin and LIP007. The observer starts at genesis with no copied blocks, wallet or journal. Only the block producer receives each new block through RPC.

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

1. Alternate native PoW and AuxPoW with two transfers per fee-paying block for 120 blocks. Compare both job targets at every height, including retargets at 61, 121 and 181. Replaying selected blocks must leave balances unchanged. After maturity the native miner holds 600,000 litoshis and the AuxPoW miner holds 1,200,000.
2. Download the Litecoin history and 223 LIP007 blocks over the two peer connections. Relay transactions in both directions. The observer adds 1 LTC to the existing 1 LTC vault. Stop the observer while the primary adds three Litecoin blocks and two sidechain blocks, then check that both tips converge.
3. Alternate the node mining the bundle votes. At 52,600 approvals, compare the payout templates. Three wallets receive 599,000, 1,199,000 and 10,000,000 litoshis. The Litecoin miner receives 12,000 and the replacement vault retains 188,190,000.
4. Disconnect and reconnect the payout. Each miner wallet then spends only its own output with a 2,000-litoshi fee. Verify the third output, the remaining accounts and the maturity of the fees earned during peer relay.
5. Restart both nodes offline, check the persisted tips and balances, run `verifychain 4 0` on each and compare UTXO digests. A completed `result.json` has both `offline_restart` and `verifychain` set to true.

### Multi-host relay check

Use [two separate regtest hosts](implementation.md#connecting-lip007-nodes-on-separate-hosts) with the same funded registration. Keep the observer's own Litecoin database and start it with a fresh sidechain directory. Give it an additional unavailable upstream on a different address using the same port. Start the observer first. It should remain in initial sync until a live upstream announces its tip.

Start the producer, compare both tip hashes and submit a native block on the producer. Check that the observer receives it. With AuxPoW enabled, submit an auxiliary block on the observer and check that the producer receives it. Stop the producer, extend its journal offline and restart its listener. The observer should reconnect and catch up without a restart. Restart the observer offline and verify the same selected tip. Repeat over IPv4 and IPv6.

### Recovery and upgrade

The local fixed-height snapshot keeps its v1 encoding. Versionbits histories use a v2 **local database record** that binds the network, period, threshold, bit and both time and height settings. This leaves the v3 wire fixtures unchanged. The tracking height is only an earliest possible bound. Enforcement and the RPC activation height follow the selected branch.

Keep the [LIP007 journal](implementation.md#instance-identity-and-peer-selection) with its deployment. Only versionbits histories insert a schedule digest between the network genesis and registration directories. After a restart, check that the journal uses the actual LIP005 activation height on that branch, including any delay.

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

## Remaining release decisions and evidence

- **LIP005 deployment.** Review bit availability, choose one schedule and publish its exact parameters. Verify miner and wallet readiness, independent interoperability and a full historical replay on the intended release build. The offline preflight checks genesis only.
- **LIP007 production profile.** Review the [candidate manifest](#lip007-network-profile) and choose the network parameters, including a sustainable target and AuxPoW policy. Publish the exact bytes, genesis identifier, rules digest and independent test vectors. Rehearse registration and recovery with the agreed profile before release.
- **Operations.** Measure native hashrate, test loss of auxiliary miners and establish participation during zero-fee periods under [LIP007](lip-007.md). Use [explicit multi-host connections](implementation.md#connecting-lip007-nodes-on-separate-hosts) to demonstrate competing branches, withdrawal expiry, catch-up during outstanding approval and recovery under sustained load on independent machines.
- **Release qualification.** Run the [full extended functional matrix](implementation.md#running-a-v3-sidechain) on the final tree, repeat native Windows and Qt testing, verify packaging and complete the [release process](../release-process.md). Obtain independent review before considering public activation.
