# Integrating the peg with Litecoin Core

This fork implements two independent proposals from **ALLSAGETECH, LLC**. [LIP005 — Drivechain with Hashrate Vaults](lip-005.md) defines Vault-ins, miner voting on Vault-out bundles and payout rules. [LIP-0009 — Sidechain Proof-of-Work](lip-007.md) defines sidechain mining and rewards.

[LIP-0009](https://github.com/litecoin-project/lips/pull/29) is the requested number for Sidechain Proof-of-Work. The RPCs and command-line options retain their `lip007` names, including `getlip007info`, `-lip007bind` and `-lip007connect`.

This plan describes the experimental interfaces and acceptance criteria, including tests and storage optimizations still under development. Local policy, database layout and pool interfaces can change independently of the proposed rules.

The [mainnet readiness guide](mainnet-readiness.md) covers the dormant deployment, the time-based proposal, the separate height-based experiments and [network profile selection](mainnet-readiness.md#lip-0009-network-profile). Public activation remains disabled.

## Experimental networks

Both LIPs are experimental on regtest and private BIP8 Signet. Public activation remains disabled.

- **Regtest** is available on both `mainnet-prep` and `signet-activation`. Follow [regtest activation](#regtest-activation) and [running a v3 sidechain](#running-a-v3-sidechain).
- **Private BIP8 Signet** requires the `signet-activation` branch. Follow the [private Signet rehearsal](https://github.com/allsagetech/litecoin-patched/blob/signet-activation/SIGNET-ACTIVATION.md) with fresh, isolated data. Only the legacy Signet genesis and the dedicated challenge `0b4c49503030352d42495038` together enable this deployment.

On private Signet, BIP8 activates LIP005 first. A separate registration vote activates the LIP-0009 sidechain. The withdrawal threshold is the same on both test networks. A bundle needs a score of 34,560 within 46,080 blocks (75%).

## Regtest activation

In an ordinary build, enable the peg on a fresh regtest node with `-lip005height=H`. Without it, leave LIP005 disabled and keep existing regtest clients and template tests unchanged. Require a positive, representable block height and reject the option on other networks. Use `-lip005height=1` for the [full profile](regtest.md#live-test-setup) or a later height for activation, rollback and snapshot rejection tests. Every configured height selects [full historical validation](#full-historical-validation) from startup. Changing the configured height or switching between enabled and disabled requires a rebuild from genesis.

Choose the rebuild option according to the [block history](mainnet-readiness.md#recovery-and-upgrade). With a complete archive, `-reindex-chainstate` reuses the existing block index, including its record of rejected blocks. **Use `-reindex` if earlier rules rejected blocks that the restored rules accept.** This rebuilds the index and chainstate from the block files. Pruned nodes also require `-reindex` and must download missing history again.

Use clean, separate data directories for each node and activation setting. Nodes on the same test chain must agree on `H`. At tip height `H − 1`, `getlip005info().nextactive` becomes true and the [template contract](#pool-and-block-template-contract) requires `lip005` for the first enforcing block. Before then, and whenever disabled, preserve ordinary template requests and reject peg instructions. Start mining long polls at the restored chain tip after a restart. Recompute the next-block rules whenever a waiting request wakes up, including after a disconnect.

### Reading deployment status

The private [versionbits rehearsals](mainnet-readiness.md) reject `-lip005height`. In `getdeploymentinfo`, look under `deployments.lip005.bip8` or `deployments.lip005.bip9`. The `status` field describes the requested block and `status_next` describes its child. On the last `locked_in` block, `status_next` becomes `active`, `deployments.lip005.active` becomes true and `deployments.lip005.height` first appears with the child's height.

At the end of a signaling period, reaching the threshold locks the deployment in. If the threshold is missed, a finite BIP8 `timeout_height` forces lock-in when the next period starts at or above that height. A BIP9 `timeout` instead causes failure when the preceding block's median time past reaches or exceeds it. A timeout of `9223372036854775807` means signaling can continue indefinitely. Enforcement begins after a full locked-in period.

`getlip005info` always uses the current tip. A fixed regtest height is visible immediately, even before enforcement. With versionbits, `activationheight` is `null` until `nextactive` becomes true. A rollback can make it `null` again. When LIP005 is disabled, `activationheight` is `null` and `nextactive` is false.

### Running a v3 sidechain

For ordinary regtest, start with `litecoind -regtest -lip005height=1`. For the [private BIP9 and BIP8 regtest rehearsals](mainnet-readiness.md#lip-0009-end-to-end-rehearsals), use the matching regtest binary without `-lip005height`. Public networks and regtest without a configured LIP005 deployment reject `-lip007registration`.

Use `litecoin-cli -regtest getlip005info` to check the active tip, next-block rules and slots. Once the proposal is mined, take its **registration ID** from the corresponding slot. Restart with the same Litecoin options and `-lip007registration=<id>` to run one v3 instance. The ID is 64 lowercase hexadecimal characters in wire order. Use separate data directories and endpoints for separate nodes.

Starting the service during the registration vote lets you track the proposal. The instance remains ineligible until the vote succeeds at the deciding block. Before mining, check `getlip007info` for `state: active`, `eligible: true` and `syncing: false`.

- Use `-lip007bind=127.0.0.1:19007` on a listening node and `-lip007connect=127.0.0.1:19007` on the other node. For separate hosts, use the [explicit IPv4 or IPv6 endpoints](#connecting-lip-0009-nodes-on-separate-hosts). With neither option the instance works offline.
- Pass the registration ID and the **byte-reversed** output of `getblockhash 0` as the two fields of [scope](#instance-identity-and-peer-selection). Use the tip pair from `getlip007info` unchanged in dependent calls. Wait for eligibility before requesting work.
- Configure at least one upstream peer that can publish its tip. A closed loop of nodes that each wait for an upstream tip can stall. During initial catch-up, `getlip007info` reports `syncing: true` and a null sidechain tip. The node continues validating blocks and retrying deferred downloads. Neither an inbound announcement nor a disconnect satisfies the wait for a configured outbound peer. A known genesis announced by the upstream can complete catch-up at height zero. A listener without an upstream can publish eligible genesis before its first inbound connection. In both cases keep the eligible view, queued transactions and mining jobs available while the first child is deferred.
- The [service](../../src/node/lip007_service.cpp) stores accepted blocks, including competing branches, under the scoped directory. The [peg journal](../../src/node/lip007_journal.cpp) records activation, parent-linked Litecoin events and a checkpoint of the selected branch's committed accounts. On startup, the node matches retained events to the active Litecoin hashes, derives missing events from validated blocks and undo, and checks the checkpoint against full sidechain replay. A reorganization replaces the displaced suffix. If the node cannot reconstruct a consistent history it suspends publication. Use unpruned nodes for these tests. Snapshots share ordered pages of accounts, closed requests and deposited outpoints. Writing a shared table copies the page directory and detaches affected pages. The serialized order is unchanged. Live reservations, pending credits and immature fees still copy with the view. Retained blocks, branches, page directories and Litecoin events can still grow with history. Balance checks still scan the accounts. Use the [snapshot and replay benchmarks](mainnet-readiness.md#snapshot-and-replay-benchmarks) to measure both costs.

Run [deployment checks](../../test/functional/feature_lip005_deployment.py) and the longer [vault and mining test](../../test/functional/feature_lip005_escrow.py) with Litecoin's functional test framework. The latter uses descriptor wallets and two independent regtest data directories. It covers activation, competing Vault-ins, recipient verification, raw and PSBT signing, native mining, a combined AuxPoW proposal with MWEB, fee maturity, a 130-block peer download and the first vote on a Vault-out bundle. Each extended payout scenario mines all 34,560 approval votes.

With the daemon, CLI, tests and SQLite wallet built, use Python 3 with `blake3` and `hashlib.scrypt`. The test framework uses the bundled Litecoin Scrypt extension for block headers when available. To build that optional extension with `setuptools`, run `(cd test/functional/litecoin_scrypt && python3 setup.py build_ext --build-lib ..)` from the project root.

Run the tests from the source root. By default, the framework reads `test/config.ini` in the source tree. For an out-of-tree build, append `--configfile=/path/to/build/test/config.ini` to each command to select that build's binaries. This example uses a build configured in `../build`.

```sh
python3 test/functional/feature_lip005_deployment.py --configfile=../build/test/config.ini
```

For an in-tree build, run the tests directly.

```sh
python3 test/functional/feature_lip005_deployment.py
python3 test/functional/feature_assumevalid.py
python3 test/functional/feature_lip005_pruning.py --descriptors
python3 test/functional/feature_lip005_pruning.py --descriptors --delayed-activation
python3 test/functional/feature_lip005_escrow.py --descriptors
python3 test/functional/feature_lip005_escrow.py --descriptors --wallet-reorg
python3 test/functional/feature_lip005_escrow.py --descriptors --history-boundaries
python3 test/functional/feature_lip005_escrow.py --descriptors --account-boundaries
python3 test/functional/feature_lip005_escrow.py --descriptors --peg-boundaries
python3 test/functional/feature_lip005_escrow.py --descriptors --pruned-retirement
python3 test/functional/feature_lip005_escrow.py --descriptors --multi-payouts
python3 test/functional/feature_lip005_escrow.py --descriptors --mweb-funding
python3 test/functional/feature_lip005_escrow.py --descriptors --offer-selection
python3 test/functional/feature_lip005_escrow.py --descriptors --full-payout
python3 test/functional/feature_lip005_escrow.py --descriptors --multi-account-payout
python3 test/functional/feature_lip005_escrow.py --descriptors --wallet-drain
python3 test/functional/feature_lip005_escrow.py --descriptors --retirement
python3 test/functional/feature_lip005_escrow.py --descriptors --final-withdrawal relay
python3 test/functional/feature_lip005_escrow.py --descriptors --final-withdrawal dust
```

The deployment test runs the enforcing `getblocktemplate` examples and compares two pools requesting different instructions for the same parent. A customized request already waiting on a long poll must return `-25` when the parent changes under active rules and `-8` when a rollback disables the deployment.

Use `--descriptors` alone for a shorter run through the first vote. All modes retain the full 8,064-block registration window. The shorter run checks wallet holds, shared funding with change and competing top-ups without change across restart and rollback. Two watch-only wallets import the missing funding or change address of a held Vault-in and compare the amounts and fees before and after wallet reload. The test also submits competing Vault-out fees in opposite orders on the two nodes and checks an independent sender's queue.

The same run checks first-child deferral on both listening and connecting nodes, recovery through a second peer and displacement of a solved child's Litecoin reference. The combined mining test checks the final proposal and both tips before solving. It splits a 10,000-litoshi Litecoin fee between two miner outputs, rolls the extranonce and adds commitments for two registrations. Both nodes check the resulting proposal indices. A second commitment for the same registration invalidates the auxiliary proof. Two valid proofs for the same child earn only one sidechain reward. A sidechain-only tip change stops dispatch while still allowing submission of the solved Litecoin block. The test submits a 65,536-byte stripped coinbase, rejects a 65,537-byte combined job locally and validates a Litecoin-only proposal at that larger size.

The deployment test starts mining long polls on separate RPC connections before the activation boundary and before disconnecting the boundary block. It follows a preactivation treasury lookalike through restart, activation, rollback and coinbase maturity. With SQLite wallets it also checks descriptor imports, balances, raw signing and PSBT completion.

The same test separately counts qualifying LIP005 scripts in an edited coinbase. At 65,536 bytes the last registration takes effect. At 65,537 bytes it is ignored. The test compares plain and customized proposals, including an acknowledgment of a nonexistent vote, and checks rollback after mining each boundary block.

The [pruning test](../../test/functional/feature_lip005_pruning.py) restarts with 288 and 287 retained blocks, then compares the restored peg, MWEB and UTXO state with a full rebuild on an archive node. The `--offer-selection` run fills eight proposal slots, compares populated pages and checks the pool's voting choices at early rejection and on the last voting block.

Run the pruning test with `--delayed-activation` to restart at heights 131, 149 and 425 with enforcement beginning at 150. Compare the resumed node with an archive node and a full reindex. The [assumevalid test](../../test/functional/feature_assumevalid.py) checks that a future LIP005 activation requires historical script checks even before the first enforcing block.

Use `--wallet-reorg` to confirm a wallet's own deposit on the current branch and on a competing branch. After each rollback, restart without a saved mempool and verify that the wallet resubmits the deposit and the child spending its change.

Use `--history-boundaries` for competing registrations at 4,032 and 4,033 approvals, ordinary change dust, unrelated OP_NOP8 relay policy and request identity at the activation boundary. The same run replaces the reference at offset 110 and checks that a deposit still matures at offset 105. It compares a withdrawal on two nodes after rollback when only one observed the intermediate tip. It also checks that a third peer supplies a queued transaction after a busy alternate disconnects.

Use `--account-boundaries` for the [account tests](../../test/functional/test_framework/lip007_boundaries.py). When a second loopback address is available, the nodes use a common port on separate addresses and synchronize while another peer stays silent. They recover a missing parent from a peer that selected a different branch, replace the last admission block of a cancelled Vault-out request, sign all three v3 actions with a wallet and submit blocks containing 10,001 and 10,000 signed self-transfers. The [wallet cases](../../test/functional/test_framework/lip005_wallet_cases.py) also rebuild a losing Vault-in, approve only the rebuilt transaction and relay a native P2WSH top-up signed in two steps by separate wallets. The separate `--mweb-funding` run spends an ordinary MWEB peg-out at consensus maturity and checks the later wallet selection height.

Use `--peg-boundaries` to check missing-parent downloads, including initial synchronization, a busy alternate and separate retry timers. In the three-peer case, an advertiser disconnects and a peer that initially lacked the block later announces it. Verify that the download resumes while the remaining peer waits on an unrelated Litecoin reference. A fresh TIP cannot shorten the 60-second wait, including for a grandparent shared by sibling branches. A late `MISSING` reply after another source has supplied the parent must let the current page advance without another TIP. The test also lets a child validate while all peers are offline and then downloads the rest of the branch from a replacement peer. During and after initial synchronization, it fills the deferred queue and checks that the original source can supply an evicted block after an alternate replies `MISSING`. At height 8,090 both nodes process proposals with 0, 65 and 64 requests in one coinbase. Only the last proposal enters the vote. On two forks with the same parent, a one-litoshi Vault-in changes whether a two-owner proposal fits. The same run retires an unsupported registration and checks its lifecycle across restart, rollback, replay and slot reuse. It queries historical events under each registration ID separately.

Use `--pruned-retirement` to close a compatible registration before either node opens its sidechain. Prune through part of the activation history on one node while retaining the closure undo. Compare its lifecycle reports with the archive node after startup, rollback, replay and restart. Then disable both services and prune past closure. Only the node with a complete journal should recover the retired sidechain and its last block. On that node, reimport the Litecoin block at the peg undo cutoff with `-loadblock`. Check that the block is readable and that two more restarts preserve the retired state and both saved tips.

The [two-registration payout test](../../test/functional/test_framework/lip005_payouts.py) runs with `--multi-payouts`. It checks reversed vote order in ordinary and customized proposal mode, votes on both Vault-out bundles for 34,560 blocks, compares both payout orders and checks that the coinbase includes the combined 4,000 litoshis in fees exactly once. Both nodes reject mismatched job instructions and restore both authorizations and treasury outpoints on disconnect. The [pool client test](../../test/functional/test_framework/lip005_pool.py) checks that the saved policy resumes payout selection after disconnecting payment and resumes voting after disconnecting approval. The [mining checks](../../test/functional/test_framework/lip005_payout_mining.py) use a separate funding wallet and a miner with `-disablewallet -txindex=0`. With two payouts and HogEx last, they check mixed-cost spends at 80,000 and 80,001 sigop cost units before and after a mempool restart. An unconfirmed parent and child exercise transaction ordering, one-based dependency indices, fees and witness sigop costs on both runs.

The `--full-payout` run starts with 100 LTC, proposes a Vault-out bundle at height 8,090 and adds 10 LTC during voting at 8,092. It checks the replacement treasury outpoint and the additional Vault-in at 23 and 24 confirmations. It lets the authorization expire, verifies mempool eviction of the unpaid payout, release of the reservation and a newly signed retry, then rolls back to pay on the final eligible block. An explicit payout competes with a signed top-up and a child spending its change. The template excludes both transactions, counts the payout fee once and leaves the mempool intact until confirmation. On both branches the test checks that `listlip007requests` reopens admission for the following block and returns to `blocked` on rollback. Paying 10 LTC to the recipient and 0.01 LTC to the Litecoin miner leaves 99.99 LTC in the vault. The sidechain records the debit when a child advances its Litecoin reference to the payment block.

The [offer tests](../../test/functional/test_framework/lip007_offer_forks.py) hold the sidechain tip fixed while switching between Litecoin branches with and without a losing rival proposal. Separate payment and expiry branches check which signed requests remain eligible at the next height.

On a fork of that payout, the [Vault-in count test](../../test/functional/test_framework/lip005_counts.py) interleaves 64 Vault-ins for each of two registrations. A 65th Vault-in for the first registration invalidates the entire candidate. Both nodes check the unchanged parent state, accept the candidate with 64 Vault-ins each and accept the extra Vault-in in the following block.

Use `--multi-account-payout` to settle after a transfer and a cancelled Vault-out request. Check the owner's reservation and sequence, the recipient's balance and the miner's mature and immature fees. Their balances must sum to the vault balance after payment, rollback and replay.

The `--wallet-drain` run keeps the losing wallet offline while the winning Vault-in confirms and the treasury pays out 109.99 LTC plus the 0.01 LTC miner fee. It starts a fresh sidechain download twice, first with Litecoin already at authorization and again after payment. Both downloads must reproduce the incrementally validated tip, balances, request state and next job. Removing the requested payout and its fee must pass ordinary proposal validation after rebuilding the commitments, while the customized proposal returns `lip005-mismatch`. After the treasury returns to zero, the losing Vault-in and its child remain held across wallet restart and the original funding is available.

The `--retirement` run tests a tied vote and a passing vote while the Vault-out is pending. A passing vote evicts a queued top-up even though the treasury outpoint stays unchanged. Rolling back that decision restores admission. The test closes the funded registration with its final payout, reuses the slot, restarts, rolls back the proposal and closure, and activates the successor. Empty blocks on the retired sidechain continue to follow Litecoin under the original registration ID. Attempts to approve the old held Vault-in and its child leave the successor treasury empty. The test then opens the successor, funds it with a fresh 1 LTC Vault-in and queues a transfer. It checks that the successor refuses to load the retired registration's journal, restores both histories and verifies separate balances, empty queues after restart and stale job handles.

Both `--final-withdrawal` runs leave only the sidechain miner's fee reward in the vault after the first settlement. They check the 100-block maturity boundary, request the balance with zero sidechain fee and mine a second 34,560-vote approval. The `relay` case pays 90,000 litoshis with a 10,000-litoshi Litecoin fee. The `dust` case verifies mempool rejection of the 900-litoshi output and requests direct inclusion in the miner's template with a 100-litoshi fee. Every payout scenario checks the combined mining proposal before submitting the block.

## Core RPCs

Each query below reports a Litecoin snapshot in `bestblock` and `height`. Pass `bestblock` as `tip` for current-state calls. Use the returned `cursor` to page through history. If the tip has changed, discard the group of results and start again. Use confirmed state only. Builders neither lock coins nor sign, submit or relay transactions.

Amounts are integer litoshis. Heights and zero-based indices are integers. Litecoin block hashes and txids use the usual Core RPC display order. Encode all LIP identifiers, recipient programs, scripts and serialized transactions as lowercase hex in wire order. `id`, `bundle` and `request` are the full 32-byte registration, bundle proposal and request identifiers. An outpoint is `{txid, vout}`. Use JSON `null` for absent optional values.

Clients using the previous response fields must update three keys. `getlip005registration` now returns `vaultbalance` in place of `escrow`. Both `createlip005deposit` (Vault-in) and `createlip005payout` (approved Vault-out settlement) now return `vaultinput` in place of `escrowinput` and `vaultbalanceafter` in place of `escrowafter`. The values and units are unchanged. The old keys are no longer returned.

| Method and positional parameters | Additional result fields |
|---|---|
| `getlip005info()` | `network`, `activationheight` (configured regtest height, first enforcing [versionbits height](#reading-deployment-status) when active for the next block, or null), `nextactive` (whether the next block enforces LIP005), `parameters` and `slots`, a 256-element array of registration IDs or nulls. |
| `getlip005events(id, after, limit=100, timeout=0)` | Follow one registration across connects and disconnects. Returns `registration`, `blocks`, `cursor` and `more`. See [peg history](#peg-history). |
| `getlip005registration(id, tip)` | `slot`, `state` (proposed, active or retiring), `proposal` (coinbase script), `origin` (block hash and vout), `activation` (deciding block hash), `vote`, `vaultbalance` (amount), `outpoint`, `pending` (bundle IDs in admission order) and `authorized` (bundle ID). |
| `getlip005bundle(id, bundle, tip)` | For a pending or authorized proposal, return `proposal`, `origin`, `heightproposed`, `score`, `lastvote`, `approvedheight`, `lastpayout`, `payout` and `fee`. The last two are totals. The full proposal supplies every request in order. |
| `getlip005request(id, request, tip)` | `status` (covered, closed or unknown), `bundles` (live IDs) and `lastadmission` (inclusive height, if known). Unknown includes unbundled requests and records past retention. This lookup cannot establish a sidechain reservation or user consent. |
| `createlip005deposit(id, tip, recipient, amount, inputs, fee, change)` | `hex` (unsigned transaction), `vaultinput` (outpoint or null), `vaultbalanceafter` and `fee`. Supply the 32-byte recipient program, a positive net Vault-in amount, 1–16 distinct confirmed funding outpoints, an exact fee and a change script or null. |
| `createlip005payout(id, bundle, tip)` | `hex` (complete settlement transaction), `vaultinput`, `vaultbalanceafter` and `fee`. Require an authorization valid at `height + 1`. Use the current treasury and the exact approved outputs and fee. |

The node reports `parameters` even when disabled. Registration and retirement require at least `lifecyclethreshold` acknowledgments at the end of `lifecyclewindow`. A request remains admissible through its reference plus `admissionwindow`. Reaching `approvalscore` within `votingwindow` immediately selects a bundle. Payment is possible in the next `payoutwindow` blocks. Capacities are `maxpending`, `maxrequests`, `maxmessagebytes` and `maxcoinbasebytes`. LIP-0009 uses `depositconfirmations` on Litecoin and `rewardmaturity` in sidechain blocks.

`origin` is `{blockhash, vout}`. An open lifecycle `vote` contains `{action, origin, approvals, lastvote, ackscript}`. The action is activate or retire. The acknowledgment script is ready for a zero-value coinbase output. All last heights are inclusive.

For a Vault-in, prepend the existing treasury input if present, then preserve the supplied funding order. Accept spendable native P2WPKH or P2WSH funding and change. Compute change as funding minus amount minus fee. Reject negative change and require a change script exactly when the remainder is positive. Follow LIP005 output order. Return stripped unsigned bytes without a witness marker or flag. See [signing and relay](#signing-and-relay) for the remaining steps.

Use `-8` for invalid parameters, including malformed IDs and out-of-range amounts, `-22` for undecodable serialized data, `-5` for unknown registrations or non-live bundle lookups, `-25` for a stale tip, invalid next-block state or unavailable funding, and `-20` for database failure. Return `-28` until chainstate recovery completes. A stale tip takes precedence over lookups. Send requests and cancellations through the [sidechain RPCs](#requests-and-cancellations). Use the following RPC to follow a registration without parsing raw blocks.

### Peg history

Start with `getlip005events(id, after, limit, timeout)`. Set `after` to the Litecoin genesis hash for a full replay, or to the last block hash applied to local state. Set the page limit from 1 through 100 block transitions. A timeout of 0 returns immediately. A value from 1 through 60,000 waits that many milliseconds for a tip change when already caught up. An empty page leaves the cursor unchanged.

1. Read `blocks` in order. Each entry includes `action`, `blockhash`, `parent` and `height`. For a `disconnect`, require the local tip to match `blockhash`, undo that block from the local journal and move to `parent`. Disconnects come first, newest to oldest. A page can end before the fork point.
2. For a `connect`, require `parent` to match the local tip. Keep an undo entry even when `events` is empty. Each connected block reports the resulting `phase` (absent, proposed, active or retiring), open vote `approvals` when applicable and `vaultbalance`. A missing or retired ID stays separate from later occupants of its slot.
3. Process `deposit` and `paid` in Litecoin transaction order. Both include `txid` and a net `amount` in litoshis. A deposit includes `recipient` and only the new vault increase. A payment includes `bundle` and the additional miner `fee`. Then apply bundle changes by ID. A `proposed` event gives the accepted script in `proposal` and its coinbase `vout`. Each proposal starts at zero. A `score` event gives the new absolute score when a surviving bundle gains or loses support. An `approved` event selects the winner, `failed` removes a pending bundle and `expired` ends an unused authorization.
4. Commit the updated state, undo journal and returned `cursor` together, scoped by network and registration ID. Pass that cursor as the next `after`. Read immediately while `more` is true, then resume waiting. If a reply was lost, retry from the last committed cursor. Never apply the same block twice.

The RPC uses validated blocks and peg undo. It caches one page boundary in memory. Resuming mid-history after restart may require walking back from the tip. Error `-25` during a branch change means retry the same cursor. An unknown cursor returns `-5`. Use a known common ancestor after rolling back local state, or rebuild from genesis. Missing block or undo data returns `-20` without a partial page. Continue on an unpruned node with the same deployment and history. A disabled deployment returns `-8`.

## Signing and relay

These are proposed wallet, mempool and template policies. Block validation always follows [LIP005 transaction order](lip-005.md#treasury-and-transaction-templates), including successive valid spends in one block.

### Wallet checks

1. Call `verifylip007destination(scope, tip, witnessscript, program, purpose)` in the wallet. Supply the Litecoin tip hash and the hex witness script. The wallet verifies the active registration, network, configured LIP-0009 profile, compressed public key, script and program hash. Use `deposit` or `transfer` for an external recipient. Use `selfdeposit`, `receive` or `reward` to require local signing capability. Match the returned `bestblock`, `program` and `purpose` before proceeding. Repeat after a tip change. Raw builders accept opaque programs and cannot verify the script from a hash alone.
2. Match every input against the confirmed UTXO view. Verify the exact treasury increase, recipient, change and fee. Exclude the treasury from wallet coin selection and from the user's contribution. Sign only ordinary funding inputs with `SIGHASH_ALL` and include their witnesses. An existing treasury input stays unsigned with empty scriptSig and witness. A payout needs no wallet signature.
3. Run `testmempoolaccept` on the final bytes, then `sendrawtransaction` if accepted. A dry run reserves nothing. On a stale treasury, refetch the tip and check whether the intended Vault-in already confirmed. Rebuild and re-sign only if still needed. Stop if the registration has closed Vault-ins. Never silently fund a successor registration.

### Guided Vault-ins and wallet history

Call `walletcreatefundedlip005psbt(scope, tip, witnessscript, program, amount, fee, include_watchonly=false)` with the same recipient as in the wallet checks above. Supply the exact amount and miner fee in litoshis. The wallet checks the active registration against the configured LIP-0009 profile, selects up to 16 confirmed native v0 funding inputs and adds a fresh bech32 change output when needed. The wallet checks dust against the actual change script. If the largest available inputs would leave dust, a bounded search tries to fund the amount and fee exactly. The treasury input on a top-up is separate from the 16-input limit. Enable watch-only funding explicitly for external signing. The wallet leaves the selected inputs unlocked.

Review `bestblock`, `registration`, `program`, `amount`, `fee`, `vaultbalancebefore`, `vaultbalanceafter`, `change` and any `changeaddress`. Decode `psbt` to review all previous outputs. The RPC stops before signing or broadcast. After approval, use [PSBT completion](#psbt-completion-for-deposits). To choose funding and change manually, use `createlip005deposit`.

Call `listlip005deposits(id, count=10, skip=0)` for the wallet's newest matching entries first, including watched funding. Read `bestblock`, `registration`, `deposits` and `has_more`. Request 1 through 1,000 entries, increasing `skip` by the number returned. Restart pagination when wallet history changes. The ID remains queryable after retirement.

Each row includes `txid`, recipient `program`, `confirmations`, `status` (confirmed, conflicted, abandoned, mempool or inactive) and a separate `lip005_hold` flag. Amounts are litoshis. `amount` is the vault increase, `fee` is the transaction fee and `net` is the signed wallet balance change. With shared or incomplete funding, `lip005_incomplete` is true and `amount` and `fee` are null. A wallet receiving only change has no deposit entry. See the [guided wallet tests](../../test/functional/test_framework/lip005_deposits.py).

### Signing sidechain transactions

Use the wallet RPC `signlip007transaction(scope, tips, witnessscript, owner, sequence, fee, operation)` with a configured v3 instance and an unlocked wallet that controls the owner key. Supply the current pair from `getlip007info`, the owner's 35-byte witness script and its verified 32-byte program. Use `nextsequence` from `getlip007account` at those tips. Amounts and the sidechain miner fee are integer litoshis.

| `operation.type` | Other required fields in `operation` |
|---|---|
| `transfer` | Supply the recipient's `witnessscript`, matching `program` and positive `amount`. |
| `request` | Provide the Litecoin output script hex in `destination`, the recipient's `net` amount and Litecoin miner fee `share`. The wallet uses the Litecoin tip height as the reference and the account sequence as the nonce. |
| `cancel` | Supply the Vault-out request ID in `request`. Cancellation leaves the reservation locked through the admission window. |

The wallet checks the signed bytes against the selected account state and rechecks both tips. A stale tip returns `-25`. Refresh the tips and account before signing again. A successful result includes `scope`, `tips`, `owner`, `sequence`, `fee`, signed `hex`, `txid` and, for a request or cancellation, `request`. Signing does not reserve a sequence or queue the transaction. Pass the returned `hex` to `submitlip007transaction(scope, tips, hex)` and check its [queue status](#owner-state-and-queue-policy). See the [wallet round trip](../../test/functional/test_framework/lip005_wallet.py).

<a id="psbt-completion-for-deposits"></a>

### PSBT completion for Vault-ins

Use the same verified builder output for raw and PSBT signing. A first Vault-in follows ordinary PSBT rules. For a top-up, the wallet fills in the previous output data for **every** input, including input zero, and signs only the ordinary funding inputs. An offline signer may provide partial funding signatures. Only a node with a current peg view can attest to completion of the whole Vault-in.

In `walletprocesspsbt` and `finalizepsbt`, use a shared contextual check at [completion, verification and extraction](../../src/psbt.cpp). Require all of the following before counting the blank input as satisfied.

1. Reconstruct the exact unsigned Vault-in. Against one confirmed parent view, check next-block activation, active registration, the complete template, recipient, fee and positive increase. Match each supplied prevout's amount and script to its unspent coin. Reject missing or contradictory prevout data.
2. Require input zero to spend the current tracked outpoint for that registration. Its scriptSig and witness must be empty. Do not create a dummy signature, a one-item empty witness or a wallet ownership record. The script shape or PSBT metadata alone grants no exception.
3. Finalize and verify every ordinary input normally. Serialize the empty witness stack for input zero before the funding witnesses. Require the resulting bytes to pass the same contextual checks, including after a tip change. If the treasury changed, rebuild and collect fresh funding signatures.

Online `analyzepsbt` checks the full Vault-in against the current peg view. It marks the blank treasury input final and reports `next=extractor` only after verifying all funding witnesses. A stale treasury or spent funding input returns `next=creator` with an error. Rebuild against the current outpoint. If a final funding witness no longer matches a revised fee or the whole Vault-in fails verification with all funding inputs final, `next=creator` directs the signer to replace the funding signatures using `SIGHASH_ALL`. Leave the treasury input blank. Qt shows the same replacement guidance and disables signing and broadcast for the affected transaction.

Leave the generic per-input signed test unchanged. Without verified context or complete funding, return incomplete and withhold extracted bytes. Reject inconsistent data. Recheck extracted bytes with `testmempoolaccept` before relay. A payout uses the dedicated payout builder.

### Treasury decoding and wallet history

Recognize only the [exact 36-byte script](lip-005.md#treasury-and-transaction-templates). Add a `DRIVECHAIN` output type to the [solver](../../src/script/standard.cpp) and [RPC type list](../../src/rpc/util.cpp). Report `type="drivechain"` and `registration` as the 32-byte ID in wire hex wherever script details are decoded. This describes the bytes alone. Proving a funded vault requires the registered outpoint in the validated peg view.

Return no ordinary destination. Omit address, P2SH, SegWit and nested wrapper suggestions in [decodescript](../../src/rpc/rawtransaction.cpp). If a descriptor is required, preserve the literal script with `raw(...)`. Reject attempts to add a raw treasury descriptor before saving the descriptor or its cache. Legacy `importmulti` and `importaddress` must also reject the bare treasury before writing watch-only state or clearing a blank wallet’s flag. An explicit P2SH import may retain the redeem script and watch the wrapper. A wrapped script cannot act as a treasury. The [wallet](../../src/wallet/scriptpubkeyman.cpp) must never claim the treasury as wallet credit, change or a selectable coin. Keep it out of ordinary [signing](../../src/script/sign.cpp), including PSBT signing. The funding witnesses still require normal verification.

For a validated Vault-in, retain the old outpoint and amount with the wallet record so a spent or pruned output can still be accounted for. Use zero for an initial treasury. Let `increase = E_after − E_before` and `fee = ordinary inputs − output2 − increase`, taking absent output 2 as zero. When all ordinary inputs belong to this wallet and any change returns to it, report one send of the increase and one fee. In `gettransaction` use negative signs for both. In [wallet history](../../src/wallet/receive.cpp) omit the marker and the carried treasury value from sent amounts. Keep standard wallet RPC amounts in LTC and the dedicated builder values in integer litoshis.

For example, a 100 to 110 LTC top-up using 12.00001 LTC of wallet funding and 2 LTC of change reports `amount=-10` and `fee=-0.00001`. The net wallet debit is 10.00001 LTC. Verify ownership of output 2 independently. If the same 2 LTC goes to another wallet, show a separate 2 LTC send in `listtransactions`. The aggregate `gettransaction` amount becomes −12 LTC and the fee remains −0.00001 LTC. Charge the fee once. A payout credits only wallet-owned recipient outputs. Its fee comes from the reservations.

In the Qt Vault-in preview, show output 2 separately as change and exclude it from the payment total when the reviewing wallet owns it and every ordinary funding input. Keep the output in the displayed payments when ownership cannot be established, including shared funding and walletless review. When independent partial signatures complete a Vault-in, Qt reviews a finalized copy with or without a loaded wallet. A blank watch-only wallet can broadcast a completed Vault-in. Recheck the current treasury and funding before broadcast and preserve the supplied combined PSBT for export even if that check fails.

If previous values are missing or funding is shared, mark the Vault-in attribution incomplete. Report only independently known wallet movements. When the wallet learns it owns a funding input or the change output, refresh the open Qt history for that deposit. Update the amounts and fees and add or remove rows to match a fresh wallet query without announcing a new payment. After an import scan, refresh inactive deposits even when they were absent from both the active chain and the mempool. Preserve existing holds. Leave unavailable Vault-in and fee attribution unset, and never infer a wallet fee by subtracting the whole replacement output. On disconnect invalidate cached attribution and confirmations, then follow the actual branch and ordinary wallet conflict rules. Refresh from validated inputs before reporting a replacement. A disconnected transaction may still be pending. Never count both conflicting Vault-ins as confirmed.

<a id="competing-deposits-in-the-wallet"></a>

### Competing Vault-ins in the wallet

Track outstanding Vault-ins by registration as well as [wallet input conflicts](../../src/wallet/wallet.cpp). Check the active branch on block connection, disconnection, rescan and startup **before** rebroadcast. A competing first Vault-in can use entirely different funding, so the losing wallet may have no other reason to record the winner.

- A mempool conflict alone leaves the payment pending. The wallet records the last checked Litecoin block and examines treasury history on reload, including a first Vault-in followed by a full payout. If the required history is unavailable, it holds the payment for review. `gettransaction` reports `lip005_hold: true` for a held transaction. If a confirmed treasury change invalidates the Vault-in, persist a hold on the old transaction and its unconfirmed descendants. Stop automatic retries. Exclude their prospective outputs from spendable funds and release otherwise available ordinary inputs once no live spend, lock or mempool entry claims them. Keep the signed transaction and its history.
- Check for actual confirmation of the original or a replacement first. When the wallet is behind the Litecoin tip, defer automatic submission of that deposit and its descendants. Keep the last checked block until the wallet processes the branch. At startup, let queued confirmations catch up before retrying a deferred submission. While a held transaction is confirmed, honor its outputs normally and omit `lip005_hold` from the RPC result. Retain the review decision on disk. On rollback reapply the hold before automatic retries and recheck descendants, including spends first seen during confirmation. A local hold cannot revoke a signed transaction.
- If the original becomes eligible again after a disconnect or an empty treasury, keep the hold until the user explicitly approves a fresh check and submission. Otherwise rebuild against the current outpoint with fresh authorization. Check for earlier payments to avoid paying twice. Do not rebroadcast obsolete children or retarget a successor registration.

Use the wallet RPC `approvelip005transaction "txid"` or **Approve held transaction** in Qt to recheck and submit one held transaction. Check for previous payments first. The RPC returns the accepted transaction ID. An unknown wallet transaction returns `-5`, a transaction without an active hold returns `-4` and a failed retry returns `-25` with the hold intact. Approve any held child separately after its parent becomes available.

If submission succeeds but the wallet cannot save the hold release, the RPC reports `-20` with the submitted transaction ID and Qt displays a warning. The hold stays in place for automatic retries. The transaction can still confirm, and its inputs stay reserved while it is in the mempool. Check its status before retrying.

### Standardness and fees

Evaluate each operation against the confirmed parent and the rules for the next block. Before activation give no special policy treatment. The [standardness checks](../../src/policy/policy.cpp) must explicitly gate the new type. Adding an enum to the solver must not make an arbitrary matching output relayable. Once active, make the following exceptions only after the [complete treasury template](lip-005.md#treasury-and-transaction-templates), outpoint, balance, registration and any payout authorization have passed contextual checks.

- Recognize the exact treasury in standard output and input checks. Exempt its positive value from dust policy so a small remainder can remain in the vault. Apply ordinary dust checks to change and payout destinations. The Vault-in marker consumes 72 script bytes of the local data-carrier allowance.
- In the wallet's signature completion check and mempool script verification, allow OP_NOP8 only at the leading byte of that tracked treasury input's scriptPubKey. Retain every other standard script check, including the policy on upgradeable NOPs in unrelated inputs. Never let a script cache hit replace contextual validation.
- Keep ordinary fee, weight, witness and package limits. A miner may include a consensus-valid authorized payout directly if relay rejects its fee or a dust payment. Recompute only the current treasury input and remainder. Never raise the approved fee or reduce a payment.

### Mempool conflicts and eviction

Keep an additional mempool index from registration ID to transaction ID. Require confirmed funding and a confirmed current treasury when one exists. Admit only the first valid operation per registration, including when two first Vault-ins have disjoint inputs. Check the index under the same locks as ordinary input conflicts. Update it only on actual insertion or removal. Enforce the same rule within packages.

Reject unconfirmed treasury chaining and fee replacement involving a treasury operation, even under full RBF. Ordinary children spending change or recipient outputs follow normal policy. The sender of a displaced Vault-in waits for confirmation or eviction and rechecks the current treasury. An explicit miner-selected payout can take precedence in a template without changing the mempool.

On every tip change recheck affected operations against the next height before relay or mining. Remove invalid operations and their descendants for stale outpoints, funding conflicts, registration changes, expired or disconnected authorizations and activation rollback. A confirmed operation releases its index entry. Preserve ordinary children if their parents confirmed and the children remain valid. On restart or reorganization, validate surviving entries first, then readmit disconnected candidates in block and transaction order through the same checks. Rebuild the index from accepted entries.

## Pool and block template contract

The optional [pool client](../../contrib/lip005/README.md) saves explicit choices in a separate JSON file per pool. It defaults to regtest v3. For a configured candidate use `--chain` and `--profile` together and pin the reviewed rules digest when creating the policy. It reconciles registration IDs, lifecycle acknowledgments, requests, votes and authorized payouts against the active chain. Use `inspect` to review choices, `template` or `watch` to obtain a job, and `check` to validate the finished block before dispatch. A fresh policy leaves Core's default template unchanged. The client does not mine or submit blocks.

Set the pool policy's optional [`"signal": true`](../../contrib/lip005/README.md#opt-in-to-lip005-signaling) to request LIP005 signaling under BIP9 or BIP8. The default is off. Use the matching parent's `status_next` to signal during `started` and `locked_in` only. At the first boundary the client obtains the bit from the same-parent template. It checks the versionbits prefix and bit in both the template and the assembled block. Signaling leaves the registration and withdrawal choices unchanged.

Once the next block enforces LIP005, require `lip005` in template-mode `getblocktemplate` requests and advertise `!lip005` exactly once in response `rules`. Keep `segwit`, `mweb` and any network-specific requirements. Reject missing support with `-8`. Before activation, preserve existing templates and reject peg instructions. The rule declares template support independently of deployment signaling, lifecycle acknowledgments and Vault-out votes. Apply client-specific signaling choices to a copy of the cached block. Update RPC help, pool clients and opt-in test helpers together. Leave ordinary requests unchanged when disabled.

```json
{"mode":"template","rules":["segwit","mweb","lip005"]}
```

1. By default add no peg messages. A pool can consult its own sidechain nodes and pass an optional `lip005` object with `tip`, `scripts` (ordered peg coinbase scripts) and `payouts` (ordered `{id, bundle}` pairs). Empty arrays request no additions. An optional `extraweight` in that object reserves additional weight units for pool edits, default zero. An external coordinator may suggest choices. Core validates every candidate independently.
2. Construct requested payouts against the parent state first, once per registration, then select compatible mempool transactions. Include each transaction only once. Skip conflicting operations on the same registration, duplicate spends and their descendants. Revalidate the selection against a temporary peg view. Preserve transaction dependencies and count each payout fee once in `coinbasevalue`. A requested payout may bypass local relay policy. Reserve the extra serialized coinbase weight, including output counts and length prefixes, before selecting transactions. Check weight and sigop limits after assembly.
3. Simulate LIP005 against the candidate. Reject a malformed, ignored, conflicting, duplicate, over-limit or ineligible instruction with `-8` instead of silently changing the pool's selection. This stricter builder policy does not change how nodes process an unsolicited block. Return `lip005` containing `tip` equal to `previousblockhash`, the accepted `scripts` and `payouts` with a `txid` added to each pair. Payout bytes already appear in `transactions`.
4. Insert each returned script once as a zero-value coinbase output in order after miner outputs and before the witness commitment. Keep the coinbase height and witness reserved value. Preserve `mweb` and the final HogEx transaction when supplied. Keep `default_witness_commitment` for the unchanged transaction list and matching reserved value. Apply the [final job checks](#final-job-checks) and recalculate the Merkle root after coinbase edits. Derive proposal IDs from the mined block and actual output indices.
5. Check the assembled block with `mode=proposal` and `data` set to the full block hex. For a customized job, also pass the returned `lip005` object unchanged for the additional checks below. Expect null on successful validation, a rejection reason for invalid blocks or `inconclusive-not-best-prevblk` for a stale parent. Send solved Litecoin blocks through `submitblock`. Stop distributing stale jobs after a tip change, including a long-poll wakeup. Preserve already solved bytes for [independent submission](#submitting-a-solved-block). Bypass the shared template cache for customized requests so choices cannot leak between pool jobs.

Pools choosing [AuxPoW](lip-007.md#optional-litecoin-auxpow) add their commitments separately before the witness commitment. Reserve 79 stripped bytes (316 weight units) per auxiliary output plus any output-count length increase. Use a sidechain candidate referencing `previousblockhash`. Submit the parent header, stripped coinbase and Merkle branch to the sidechain node when work meets the sidechain target. Litecoin inclusion is optional.

Check **both coinbase budgets**. LIP005 counts up to 65,536 bytes of qualifying message scripts. LIP-0009 permits at most 65,536 bytes for the **entire stripped coinbase**, including the input, extranonce, outputs, witness commitment and all length prefixes. At job creation budget the largest permitted extranonce and recheck actual bytes after edits. The pool must reject an oversized combined job before distributing work. It can explicitly request a smaller message set or issue a Litecoin-only job. Never silently drop a requested vote or apply the auxiliary size limit to Litecoin consensus.

### Final job checks

Before distributing work, match the finished block to the pool's requested operations. A template requested with a `lip005` object lists only `time` in `mutable`, even when both instruction arrays are empty. Ordinary templates retain `time`, `transactions` and `prevblock`.

1. First compare the template response with the original order and contents of the pool request, including each `{id, bundle}` before using its returned `txid`. Reject missing, extra or changed entries in the response. Bind the job to the Litecoin parent, exact ordered non-coinbase transaction bytes including witnesses, MWEB data, accepted script list and payout IDs. Freeze that transaction list. To add, remove, replace or reorder a transaction, obtain a fresh customized template and repeat validation. Permit changes to the miner payout, time and extranonce within existing block rules and reserved weight.
2. Parse the final coinbase and require each requested LIP005 script exactly once, at zero value, in the returned order with no extra peg instructions. Reapply the [scan limit](lip-005.md#limits-and-retention) and simulate the final candidate on a disposable parent view. Every instruction must take effect as requested. Check every requested payout against its registration and bundle, exact bytes and txid, once. Recheck the coinbase amount, roots, commitments, sigops and weight. Keep the actual indices for deriving IDs after mining.
3. For every auxiliary job, verify the matching commitment and parent link, reserve the maximum permitted extranonce and check the proof size against the **complete** sidechain block. The proof occupies `85 + stripped_coinbase_bytes + 32 × branch_depth` bytes. The maximum is 66,645. With a 227-byte header this leaves 3,933,128 bytes for the framed body when reserving the full proof. A tighter bound is valid if enforced on every edit. Recheck the actual proof before submission.
4. Keep the byte comparison in the pool client. With `lip005` present in a [proposal request](../../src/rpc/mining.cpp), Core also checks the specified tip, scripts and payout triples against the final block using the same temporary view as the builder. Return `-8` for malformed instructions and `lip005-mismatch` for a valid candidate that fails this comparison. Preserve ordinary proposal results for stale parents and invalid blocks. Require null and a successful local comparison before dispatch. A plain proposal without `lip005` could pass with an omitted payout and a correspondingly smaller coinbase. Stop distributing a changed or stale job and rebuild it. For extranonce rolling, constrain edits to the validated scriptSig space, update the Merkle root for each variant and preserve all requested outputs.

These checks apply to customized pool jobs. Litecoin nodes still process unsolicited blocks under LIP005, including its rules for ignored messages.

## Sidechain node interfaces

These RPCs run on a node configured for one sidechain. The pool can use them directly. A coordinator may relay data but has no authority to validate either chain.

### Instance identity and peer selection

Use `scope = {networkgenesis, registration}` with the full [Litecoin genesis hash and registration ID](lip-005.md#identifiers) in lowercase wire-order hex. Use this pair for every RPC, job, peer connection, database, address book, mempool and cache. Derive the registration from validated Litecoin history. A slot, display name or sidechain genesis alone cannot select an instance.

- Fixed-height regtest stores the journal in `<datadir>/sidechains/<networkgenesis>/<registration>/`. Only versionbits deployments add a directory for the [schedule digest](../../src/lip005_view.h), giving `<datadir>/sidechains/<networkgenesis>/<schedule>/<registration>/`. The node computes `<schedule>` from the deployment bit, time and height settings, period and threshold. This local directory component leaves the two-field RPC scope unchanged.
- Keep a separate instance lock, configuration, database and peer list. Derive path components only from decoded 32-byte IDs and the local schedule digest. Configure distinct listener endpoints per running instance. Preserve Litecoin's network parameters, ports and data layout.
- Initialize identity metadata only in a new directory. Refuse existing state with missing metadata or a mismatch in network, registration, sidechain genesis or rules digest. For the v1 reference transport, exchange a 134-byte opening payload `"LIP7" + 01 00 + N[32] + R[32] + genesis[32] + rules[32]` in both directions. Use wire order. Reject mismatches, unknown versions, extra bytes and truncation before exchanging headers, transactions or work. This selects the chain. Continue ordinary proof and transaction validation.
- Keep a closed registration in its own directory for [empty blocks](lip-007.md#blocks-after-retirement) and undo. A new occupant starts independently. If activation leaves the active chain, suspend the displaced instance, disconnect its peers, clear its queue, invalidate its jobs and stop peg service. Restore only the original instance after revalidating its registration, references and surviving history. Never move funds, peer sessions or queued work between occupants.

### Connecting LIP-0009 nodes on separate hosts

<a id="connecting-lip007-nodes-on-separate-hosts"></a>

Both nodes must follow the same Litecoin regtest history, select the same registration and use matching sidechain rules. Sync Litecoin separately. The [LIP-0009 transport](../../src/node/lip007_transport.cpp) uses direct TCP sockets independent of Litecoin P2P. Leaving both LIP-0009 options unset keeps the sidechain offline. Use loopback for a single machine. A non-loopback bind makes the listener reachable on the specified interface.

For example, use these additional options on two private hosts with the same `-lip007registration`. Replace the example addresses with the actual local interface addresses.

| Host | Extra options |
| --- | --- |
| Producer at `10.37.5.1` | `-lip007bind=10.37.5.1:19007` |
| Observer at `10.37.5.2` | `-lip007bind=10.37.5.2:19007 -lip007connect=10.37.5.1:19007` |

The observer's listener is optional. One connection relays blocks and transactions in both directions. Leave the producer without a configured upstream so it can announce its tip independently. For IPv6, use brackets around the address, for example `-lip007bind=[fd37:51::1]:19007` and `-lip007connect=[fd37:51::1]:19007`.

- Specify one listener at most and up to eight distinct outbound endpoints. The listener accepts up to eight inbound peers. Compare endpoints by numeric address and port. Different addresses can use the same port.
- Use an explicit unicast IP and a port from 1 to 65535. Hostnames, wildcard addresses, multicast, IPv4-mapped IPv6 and link-local IPv6 are unsupported. There is no automatic peer discovery. A loopback listener accepts only loopback peers.
- Each outbound peer reconnects independently. The connection attempt uses the node's `-timeout` in milliseconds. Check `getlip007info` on both hosts for identical tips, `syncing=false` and `eligible=true` before requesting work.

### Peer synchronization and relay

The v1 regtest transport uses a configured TCP endpoint per instance. Both peers send the fixed hello on connect and verify the other hello before processing frames. The connection inherits its scope for its lifetime. Then read `kind:u8 + size:u32 + payload[size]` from the ordered byte stream. Integers are little-endian. IDs are 32 raw bytes. The size excludes the five-byte prefix. Message codes below are hexadecimal. Read exactly the declared size, including across partial reads. Limit payloads to 4,000,000 bytes and enforce the narrower limits below. Close on unsupported kinds, malformed lengths, trailing payload data or a truncated stream.

| Kind | Payload | Use |
|---|---|---|
| 01 TIP | Selected sidechain tip ID | Announce the eligible selection after hello and on each change. Use genesis at height zero. Apply the initial synchronization rules below. |
| 02 GETHEADERS | Target ID, `count:u8`, 1–32 distinct locator IDs | Request a branch ending at target. Supply known ancestors newest first, ending with genesis. |
| 03 HEADERS | Common ancestor ID, `count:u16`, 0–128 consecutive 227-byte headers | Use the first supplied locator on the target branch. Start with its child. Return a full page or stop at the target. Zero entries require the target itself as anchor. |
| 04 GETBLOCK | Child ID | Request the complete serialized block by its LIP-0009 ID. |
| 05 BLOCK | One [LIP-0009 block](lip-007.md#block-format) | Include the framed body and, for mode 1, one complete proof. |
| 06 INVTX | Profile transaction ID | Announce a newly admitted transaction once per peer. |
| 07 GETTX | Profile transaction ID | Request an unknown transaction. |
| 08 TX | One complete profile transaction, 1–100,000 bytes | Return the signed bytes. Recompute the ID and run local admission before forwarding. |
| 09 MISSING | Original request kind (02, 04 or 07), requested ID | Report an unavailable target, block or transaction. Try another peer. |

During initial synchronization, withhold downstream TIPs, transaction requests, admission and relay. A new outbound stream can send one opening TIP for a locally eligible branch while waiting for its peer's first TIP. Withhold intermediate download heads. Continue answering history requests. If a peer reports a missing transaction or disconnects during GETTX, queue the same ID on another ready connection without waiting for a new INVTX. If a busy peer disconnects, reassign both its in-flight request and any transaction IDs still waiting to be sent. Try each connection at most once per ID. An unsuccessful fetch from an alternate peer does not count as an announcement to that peer. If the transaction is later admitted, announce it once to peers that have not already seen it.

If a block source disconnects during deferral, retain the branch target while the child awaits validation, even if all original peers disconnect. If the source changes its TIP while another connected peer still advertises the deferred branch, continue through that peer without waiting for a second announcement. If the last peer advertising that branch disconnects, retain the handoff through validation. A replacement advertising the same target must wait for the deferred result before requesting headers or blocks. If validation finishes with no connected peers, keep the target and the validated child so a replacement can serve the remaining history even if it advertises a different tip. If all advertisers explicitly switch away, release the old target. Serving a handoff for another peer leaves the serving peer's own pending TIP and retry time intact. Consider replacement peers that joined during the wait, including after initial synchronization. Resume from the validated child, or request the child again if the deferred copy is dropped. After local eviction, give an alternate peer the first opportunity to supply the block. Keep the original provider available if the alternate cannot supply it, without requiring a new TIP.

Allow one outstanding request in each direction. TIP and INVTX may arrive independently. Match each response to the request, including the anchor, target and requested IDs. On timeout reconnect or switch peers. For more headers repeat the request with the last linked ID first and the same target. Keep the selected chain while exploring a fork. A locator may include downloaded headers. It does not attest to their work.

Check registration, linkage, heights and branch targets. Fetch full blocks parent first. On a missing parent, locate its ancestors and retry the child after validation. This also applies to a child submitted directly by RPC. After ordinary downloads and handoffs, ask an idle peer for the first missing ancestor even when its advertised tip is on another branch. If a peer reports `MISSING`, try other available peers. Wait 60 seconds before asking that peer for the same parent again. Apply this timer to the branch target and the actual missing block, at any depth, including during a handoff or after an announcement of a sibling branch. If a late `MISSING` refers to a block already validated from another source, skip that block and continue the current page. If the peer announces a missing ancestor as its new TIP during the wait, retry when the timer expires even without a deferred child. Keep the pending header page when an intermediate block is missing, even if no child is waiting locally. Resume without a second TIP when the timer expires or a peer or RPC supplies the missing block. A replacement TIP can start a different branch during this wait. Offer the paused page to any remaining advertiser. A peer waiting on a Litecoin reference does not delay retries on other streams. If a peer that previously reported a missing branch announces it again, reconsider that peer for the pending download once its retry timer permits. Consume each fresh announcement once. Require the complete proof, body and state transition before assigning work. An unavailable Litecoin reference defers validation. Continue downloading descendants of a valid parent whose **projection** alone is ineligible. Apply [fork selection](lip-007.md#cumulative-work-and-ties) at one Litecoin tip.

A bad body or proof leaves the requested ID available for another download, including a different proof from another peer. Serve a retained valid proof and count each child once. Recheck unsolicited announcements against local state. Peers cannot provide authoritative balances, votes or cumulative work. See the [in-memory exchanges](test_sync.py).

### Requests and cancellations

Use integer litoshis and heights, raw lowercase hex for sidechain IDs and bytes, and Core display order for Litecoin block hashes in RPCs. The `networkgenesis` scope key always uses wire order. Each call requires the configured scope and returns it with `tips = {litecoin, sidechain}`, the two current tip hashes from one view. Before block one, report the genesis ID only when genesis is the selected eligible checkpoint. Pass a complete returned pair on dependent calls. Retry a stale read from a fresh view.

| Method | Result and behavior |
|---|---|
| `getlip007info(scope)` | Return `tips`, `heights`, `reference`, `litecoinlag`, `state`, `eligible` and `syncing` under the [recovery rules](#status-during-recovery). |
| `getlip007account(scope, tips, owner)` | Return the committed account balances, counters and separate queue entry described [below](#owner-state-and-queue-policy). |
| `submitlip007transaction(scope, tips, hex)` | Accept a complete signed profile transaction, including a type 07 request or type 08 cancellation. Validate it for the intended next block. Return `status`, `txid` and the affected request ID when applicable. |
| `getlip007request(scope, tips, request)` | Return the committed phase, cancellation flag, owner, terms, reserved amount, last admission height and covering bundles. Show projected status separately. Return `unknown` for an absent request and `queued` for a local request awaiting inclusion. |
| `listlip007requests(scope, tips, after, limit)` | Return [registration-wide `admission` and candidate `items`](#vault-out-offer-selection) in ascending raw request ID order, strictly after the supplied ID or from the start for null. Limit to 1–64. Each item includes `Q`, serialized terms, owning sidechain block ID and transaction ID for verification. |

Reject a mismatched scope with `-8`, malformed hex with `-22` and calls requiring unavailable state with `-28`. Fractional and out-of-range numeric values for `getlip007job` mode or `listlip007requests` limit return `-8`. For a call that supplies `tips`, return `stale` and current tips on a mismatch without changing state. A full block submission has no tip precondition. Once the submission service is available, missing history for an individual block yields `deferred`. Use the [queue policy](#owner-state-and-queue-policy) for RPC and peer submissions.

Committed phases are `unbundled`, `pending`, `authorized`, `paid` and `released`. Mark an accepted cancellation separately while the reservation remains locked. A final-block admission still takes precedence over cancellation. Pools can check existing proposals and shared requests by ID and independently verify the originating sidechain blocks.

### Local journal upgrades and downgrades

Before upgrading, stop the node and back up the entire [instance directory](#instance-identity-and-peer-selection) for each registration under the current schedule. The activation record stores the first height at which LIP005 rules took effect on that branch. A delayed lock-in moves this height even when the earliest possible activation height stays the same. Opening an older journal adds that field when Litecoin can confirm the activation from current state or retained undo. Open each registration before pruning through its closure. A proposal in block one can only have activated under `-lip005height=1`, so the service can also upgrade that case after pruning.

**Older builds reject the extended activation record.** Once the service writes it, downgrading the binary alone will not reopen that journal. Stop the node, save the current directory separately and restore the complete pre-upgrade backup with the original deployment settings. The backup omits sidechain blocks received after it was made.

For a retired registration, the older service also needs the LIP005 undo history back through the closure block. If that history has been pruned, restoring the sidechain directory alone is insufficient. This local journal change leaves the v3 consensus rules and wire formats unchanged.

### Status during recovery

With `-lip007registration` enabled, pruning keeps the earliest possible registration decision and all later history. That decision falls 8,064 blocks after the first enforcing block on the branch shared by the durable coins tip and target tip. Before enforcement on their common prefix, the journal imposes no extra cap. Pruning still respects the common ancestor, the 288-block rollback reserve and any index locks. A delayed lock-in can therefore release older files. Disk use can still grow after activation. Disabling the service allows pruning to advance past a registration's closure. Reimporting a Litecoin block with `-loadblock` restores its data without rebuilding its LIP005 undo.

When the search for a closed registration reaches missing undo, the service checks the recorded prune height and block hash against the active Litecoin branch. Only a matching prune record covering that height permits recovery from the local journal. The service checks the saved activation against the deployment height, active branch and registration profile, replays the retained events and verifies the sidechain checkpoint before publishing the recovered tip. If required Litecoin history is missing, recover it from an unpruned node.

Keep `getlip007info` available for the configured scope when the sidechain node has no publishable selection. Read both chains in one snapshot. `tips` and `heights` each have keys `litecoin` and `sidechain`. Preserve the validated Litecoin tip, its height and the known lifecycle `state`. Use null for unavailable values. `syncing` reports whether synchronization is in progress. A node can finish downloading history and still lack an eligible branch.

When an activated registration has an incompatible algorithm, AuxPoW setting, genesis or rules digest, `getlip007info` retains the Litecoin lifecycle state and returns `reason="unsupported-profile"`, `syncing=false` and `eligible=false`. Check the registration against the configured [network profile](mainnet-readiness.md#lip-0009-network-profile) or the default [v3 regtest profile](regtest.md#network-and-genesis). A known closed registration reports `state="retired"` even when no local sidechain could be opened. A recent closure record can establish activation on the current branch even when older blocks needed for replay have been pruned. In that case keep the sidechain tip unavailable and report the known lifecycle state. An absent ID with no proof of activation has a null state. Undoing its closure restores the previous lifecycle state. Waiting for a peer cannot resolve this mismatch. The optional `reason` disappears when the incompatible profile no longer applies.

| Selection | `eligible` | `tips.sidechain` | `heights.sidechain` | `reference` |
|---|---|---|---|---|
| No publishable branch, including during recovery | false | null | null | null |
| Eligible genesis before the first child | true | Registered genesis ID | 0 | Activation reference |
| Eligible child | true | Selected child ID | Its height | Child's committed reference |

The top-level `litecoinlag` field reports how many blocks the selected sidechain's committed reference trails the validated Litecoin tip. Compute `heights.litecoin - reference.height` from the same snapshot. Return `0` when the reference is current and `null` when either height is unavailable. At selected genesis, use the activation reference. For example, a validated Litecoin tip at 8,089 and an activation reference at 8,065 give a lag of 24 blocks. Recompute the lag when either chain reorganizes.

A reference is `{hash, height}` for a Litecoin block. Never substitute an old selection, a zero hash or genesis for missing history. On loss of eligibility stop tip announcements and invalidate jobs. While no selection is available, return `-28` for account reads, request queries, transaction admission and new jobs before evaluating stale tips. Keep receiving history for validation. On recovery publish a reconciled pair and require clients to refresh. A different former pair yields `stale`. The [Core recovery gate](#full-historical-validation) still applies to Litecoin RPCs.

<a id="withdrawal-offer-selection"></a>

### Vault-out offer selection

For `listlip007requests`, check both tips and the page limit first. At the observed Litecoin tip evaluate the registration for the **next** block using [LIP005 processing order](lip-005.md#block-processing-order). A registration outside active or retiring state, or one with an authorization at block start, returns `admission="blocked"` and empty `items`. This includes the entire block that pays or expires the authorization. Recheck from the following block.

Otherwise simulate one voting step on separate copies for abstention, opposition and support of each pending proposal. For each choice, resolve approval, expiry and early rejection before counting the remaining bundles. A new slot exists only with no winner and fewer than eight pending bundles. The simulations never modify voting state.

| `admission` | Capacity for a new proposal | `items` |
|---|---|---|
| `blocked` | No vote permits admission | Empty |
| `conditional` | Only some votes permit admission | Candidate requests |
| `open` | All votes permit admission | Candidate requests |

List only committed, uncancelled, unbundled requests with matching reservations on the eligible branch and a next height in the inclusive admission window. Exclude projected coverage or closure. An open registration can still have an empty page. If either hash changes, discard the partial list and restart at null. The pool must run [final job checks](#final-job-checks) with the actual vote, payout, proposal order and bundle contents. A page never reserves capacity or authorizes payment.

### Owner state and queue policy

Use the nonzero 32-byte owner program without the witness prefix. Return `-8` for an invalid program and `-28` while syncing, ineligible or recovering. Match both tips before serving the query. For the [regtest account profile](regtest.md#transaction-profile) include `owner` and the following fields alongside `scope` and `tips`.

| Field | Meaning |
|---|---|
| `spendable` | Committed unlocked litoshis available to this owner. |
| `reserved` | Sum of outstanding reservations, including their Litecoin fee shares. |
| `pending` | Vault-ins recorded through the committed reference awaiting credit. |
| `immature` | Locked sidechain mining rewards. |
| `nextsequence`, `lastnonce` | Next required account sequence and last accepted Vault-out nonce. Only `lastnonce` is null before the first request. Preserve the full unsigned 64-bit range. |
| `queued` | Local `{sequence, txid}` or null. This field can change without a new block. |

An unseen owner has zero balances, sequence zero and null nonce and queue. Preserve counters for an owner whose balance falls to zero. The four balances are disjoint. Never add projected credits to spendable funds. Wallets obtain the next sequence before signing and refresh on either tip change. A request for a different reference height requires fresh authorization.

1. For admission, simulate the next block through its intended Litecoin reference on a copy. Apply maturity, coverage and expiry before checking the signed transaction. Reject invalid actions, spent sequences and gaps as `invalid`. Do not spend queued outputs or assume an earlier queued sequence will confirm.
2. Keep the first valid transaction per owner at its exact next sequence in this instance. Return `queued` on admission, `duplicate` for identical bytes or `conflict` for a different valid transaction at that sequence, even with a higher fee or the same request ID. Other owners are independent. Serialize the check and insertion. Queueing changes no committed balances, counters or reservations.
3. After either tip changes, remove confirmed entries and revalidate survivors before serving the new view. Drop ineligible or obsolete entries. A Litecoin height change expires queued withdrawal requests signed for the old height, even if the tip returns to its original hash between reads. Revalidate transfers and cancellations against the restored view. On disconnect restore committed counters first. To queue a dropped withdrawal again at its original height, submit it explicitly through normal admission. This policy governs relay. A block may include multiple valid sequential actions from one owner.

### Mining jobs and submissions

| Method | Result and behavior |
|---|---|
| `getlip007job(scope, tips, mode, miner)` | Build at the selected sidechain parent and current validated Litecoin tip. Return an opaque `jobid`, mode, height, algorithm, Litecoin reference, parent ID, target, serialized header and body, miner and fee total. Mode 1 also returns the fixed child ID and exact commitment script. |
| `submitlip007work(scope, jobid, solution)` | In mode 0 supply the eight nonce bytes as little-endian hex. In mode 1 supply the complete [serialized auxiliary proof](lip-007.md#optional-litecoin-auxpow) as hex. Return `status`, the child ID when known, a reason for failure and current tips. |
| `submitlip007block(scope, hex)` | Submit a complete serialized child without a job handle. Return `status`, child ID when known, reason on failure and current tips. See [solved blocks](#submitting-a-solved-block). |

Compute the [expected target](lip-007.md#difficulty-adjustment) from the chosen sidechain parent's ancestry for both modes. Use it for job issuance, solution checking and independent block validation. Encode it as a 32-byte little-endian integer in the header. Recompute after switching branches even at the same height. Require a 32-byte miner program in wire hex and a permitted mode. The pool checks its witness script against the profile and the node checks the encoded program and fee rules. The native template fixes all header bytes except the final nonce. Compute the native child ID after filling it. The auxiliary job fixes the entire child and body before coinbase construction. Match the proof to that exact child. Validate the complete candidate against both histories, including the expected target and fee total. A parent meeting only the sidechain target may still supply a valid proof.

Bind job handles to the instance, both parent hashes and the exact candidate. Refresh on a change to **either** tip, including a same-height replacement. An unsolved handle stays stale even if both original hashes return. Invalidate outstanding work on loss of eligibility, restart or a profile change. Pools poll `getlip007info` while working and recheck before dispatch. Do not rely on Litecoin long polling to detect a new sidechain parent.

1. Reject the wrong instance before job lookup. Unknown or expired job handles return `stale`. Retain completed jobs briefly for retries.
2. A change to either parent makes a handle for a previously unaccepted child `stale`, even if the pool has already found a solution. For an already accepted child with a retained handle, validate the submission even after tip advancement. A malformed or mismatched solution returns `invalid`. A failed proof never poisons its child ID.
3. Return `accepted` on first successful validation and `duplicate` for a valid repeat of a known child. Count the work and fee once across proofs. Job expiry is local policy. It cannot invalidate an otherwise valid block received through the network.

### Submitting a solved block

Before either submission, save the exact solved bytes. A combined solution has two independent destinations. If the parent meets Litecoin's target, submit the complete Litecoin block via `submitblock` without waiting for a sidechain response. If it meets a child's target, send that proof to the corresponding sidechain independently. A rejection, timeout or tip update on one route must not suppress the other. Never keep mining an obsolete job.

For a stale or missing handle, an uncertain response or a direct submission, call `submitlip007block` with the original child header, framed body and proof, if any. Preserve the original reference, nonce and commitments. Do not rebuild an already solved block against a newer tip. If Litecoin connected the parent first, the child's reference is normally still an active ancestor. The proof remains usable even when its parent candidate was never published.

- Decode under the requested scope and run the same checks as for a [peer block](#peer-synchronization-and-relay). Verify the actual parent branch, target, timestamp, commitments, proof and account transitions. Check known children again on every submission. Never confer validity from a previous job.
- Return `deferred` when validation must wait for a missing parent, unavailable history, a displaced Litecoin reference or the permitted time window. Retain or request the data for reconsideration. For a displaced reference, wait for the original hash to return at its height. Return `invalid` for a bad candidate. A failed proof cannot disqualify another proof for the same child.
- Return `accepted` for the first valid child or `duplicate` for a verified repeat. Acceptance records a valid block. [Chain selection](lip-007.md#cumulative-work-and-ties) determines the published balances. Credit work and fees once on that branch. Switching branches reverses the displaced rewards.

## Chainstate and undo

Maintain a peg view per chainstate under the same lock and cache lifetime as its coins view. Use a versioned `L` namespace in the chainstate database. The following logical keys describe version 1. The normal UTXO set remains the source of spendable Litecoin outputs.

| Key suffix | Value |
|---|---|
| `meta` | Schema version, network genesis hash, activation settings, processed block hash and height, and whether this local chainstate has uninterrupted full validation from genesis. |
| `slot / slot` | Occupying registration ID. Absence means available. |
| `registration / id` | Proposal bytes and origin, state, activation reference, open lifecycle vote and tally, treasury outpoint and amount, ordered pending IDs and current authorization. |
| `payload / id / bundle` | Immutable proposal bytes, origin and submission height. |
| `bundle / id / bundle` | Mutable score, last voting height and optional approval and execution deadlines. |
| `request / id / request` | Covering bundle IDs and entry indices into their immutable payloads, or a closed marker. Store the last admission height in either case. |
| `undo / blockhash` | Parent hash, height, prior mutable fields or absence for changed keys, payload references and a checksum over the block hash and record. |

On connect, check the parent, apply LIP005 in a temporary view and compare each resulting treasury with the UTXO view. Save each changed field's prior value once per block, including timer-driven changes, record eviction and slot reuse. A score-only vote journals the bundle key and old score without copying request entries. Compute time remaining from deadlines. Advance metadata even for an otherwise empty block. Publish only after the whole block succeeds. Discard speculative views from mempool checks and template validation.

Write each immutable payload once. Pin it while referenced by live state or retained undo, including undo of a losing or settled proposal. Reclaim it only after both references disappear durably. Store large payloads on disk and charge dirty and cached peg records against the chainstate cache budget. The maximum simultaneous pending payloads alone occupy up to `256 × 8 × 8,183 = 16,758,784` bytes before metadata. Measure peak cache and undo growth with saturated slots and long voting runs. Flush between blocks under pressure, without changing consensus limits.

Keep peg mutations and undo in the **final synced batch** of `CCoinsViewDB::BatchWrite` with MWEB metadata and `DB_BEST_BLOCK`. Never append peg bytes to `CBlockUndo`, whose optional tail already carries MWEB data. A failed final flush must stop publication.

In [ReplayBlocks](../../src/validation.cpp) propagate a false return from [`cache.Flush()`](../../src/coins.cpp) to the [startup caller](../../src/node/chainstate.cpp). Report success only after the final [synced write](../../src/txdb.cpp) succeeds. Latch the failure for this instance and stop startup. Never retry from the discarded cache or let shutdown mark the transition complete. Reopen from durable storage, inspect the two heads again and repeat recovery from the verified old state if the marker remains. A second failure has the same result. Preserve necessary undo, payloads and MWEB files until the recovered tip is durable. Rebuild on inconsistent records.

### Disconnect, restart and pruning

- Disconnect only the recorded tip. Verify its undo and payload references and restore the prior fields and parent together with coins and MWEB. Clear registration and peg records when rolling back across deployment and start empty on reactivation. Keep the validation history and deployment settings tied to the restored Litecoin tip.
- On a clean restart verify [the validation history](#full-historical-validation), network, schema and activation settings, then match the peg tip to the durable coins tip. An interrupted partial batch leaves `DB_HEAD_BLOCKS` holding the intended new head and old durable head. Check the peg against the old head, starting empty if it precedes activation. Match the recorded registration, activation, open lifecycle vote and live bundle hashes to the ancestors at their recorded heights on that branch. Repeat the ancestry checks at the recovered head. In `ReplayBlocks` disconnect to the common ancestor and replay the new branch once in order, including peg transitions in `RollforwardBlock`. Compare the final treasury outpoints and balances with the recovered UTXOs before resuming service.
- Retain all live obligations, closed markers through the last possible admission and undo for at least 288 blocks and every deeper locally reversible block. Pin blocks and undo needed for interrupted flush recovery. Keep a 288-block peg undo window even at the lowest tip reachable by disconnecting retained blocks. After flushing the tip, remove undo only for the contiguous prefix with no block data or undo files. Commit each cleanup batch, its last payload releases and the `(height, block hash)` cursor together. Resume unfinished cleanup on restart even when the coins database has a clean tip.
- At startup check the entire peg undo window at that lowest tip before cleanup or publication. An older pruned database may already have discarded part of this window. If so, restart with `-reindex` and redownload missing history from an archive peer.
- For missing undo or payloads, an incompatible schema or inconsistent heads, stop serving peg state and templates. Reacquire missing blocks and rebuild by validating history from genesis through the current tip. Missing history is a local recovery condition and cannot determine consensus validity.

### Full historical validation

LIP005 v1 requires full Litecoin history whenever enabled. This applies before the first enforcing block, even for a delayed regtest deployment. With LIP005 disabled, preserve the existing validation and snapshot behavior.

1. **Start from genesis.** Decline every AssumeUTXO base before installing a snapshot chainstate, regardless of its height or vault contents. Apply the same rule to a previously installed snapshot when enabling the peg. Leave existing data intact and build a fully validated chainstate. Never infer peg history from treasury-shaped outputs or wait for a snapshot completion flag.
2. **Validate each block.** Use the ordinary full block checks, including historical script verification with the effect of `-assumevalid=0`. Disable the [historical script shortcut](../../src/validation.cpp) in this mode. If an operator explicitly supplies a nonzero `-assumevalid`, report the override at startup and apply zero. Verify parent linkage at every height. Before deployment ignore peg messages. Start with empty slots at the first enforcing block. Apply all transitions from then on, including timers in blocks without messages.
3. **Resume verified work.** Persist the validated tip and its provenance atomically with the coins and peg state. A clean restart may continue from the last locally validated tip under the same rules. Rebuild from genesis if the history is unverified, snapshot-derived or incompatible with the requested settings. For interrupted writes use [restart recovery](#disconnect-restart-and-pruning) only if the old head was fully validated and the interrupted transitions had already passed validation. Reacquire missing blocks when a rebuild exceeds retained history. Pruning already validated blocks remains possible under the undo rules.
4. **Publish together.** Require a contiguous validated history and matching Litecoin, MWEB and peg views at the selected active tip. Check treasury outpoints and amounts against the UTXOs. Until then, return `-28` for Litecoin Core peg RPCs and withhold peg relay and mining templates requiring LIP005. Continue downloading and validating blocks. A fresh regtest node with a validated genesis and no later blocks is ready for a height-one template.

### Sidechain synchronization

Sidechain nodes maintain separate state keyed by [network and registration](#instance-identity-and-peer-selection) and sidechain tip. Persist the processed Litecoin reference, pending and credited Vault-ins, balances, immature rewards, account sequences, per-owner Vault-out nonces, reservations, releases and settled debits. Journal changes by sidechain block and processed Litecoin block in order. On a fork, restore Litecoin's view to its common ancestor and the sidechain's balances to the surviving sidechain parent's own reference, undoing dependent sidechain changes first. These heights may differ. Verify `E = S + D` at the same reference before publication. Never persist a temporary projection for fork comparison as spendable state.

During [Litecoin-first synchronization](lip-005.md#initial-sidechain-synchronization), store a historical block's validity and cumulative work separately from its eligibility at the current Litecoin tip. Accept valid descendants even when an ancestor's projection lacks a later request. Recompute eligibility from each descendant's committed state. Select the highest-work eligible tip under LIP-0009 and expose only its committed spendable balance. While none qualifies, keep processing history with the affected registration's spending, publication and mining suspended.

## End-to-end acceptance tests

Use two independent Litecoin regtest nodes, two sidechain nodes and a pool client. Follow the [live test setup](regtest.md#live-test-setup) for coordinated clocks and mature funding. Run full voting windows in the extended functional suite. Keep boundary checks in the fast suite. Derive expected state from the fixture events independently of the RPCs. Compare both nodes of each chain at every common checkpoint, including after restart.

| Scenario | Actions and expected results |
|---|---|
| Activation | Test omitted, height-one and delayed settings. Check ordinary templates before enforcement, missing-rule rejection at the boundary and reversion after disconnecting below `H − 1`. Keep the existing regtest suite on the disabled default. |
| First MWEB block | Follow the [regtest bootstrap](regtest.md#first-mweb-block). At 431 fund an independent peg-in, check the first HogEx at 432 and its successor at 433. Keep the LIP005 acknowledgments and reserved Vault-in funding intact. |
| MWEB peg-out | Exercise the [admission fixture](../../src/test/mweb_admission_tests.cpp) with an exact treasury script as a peg-out. Check rejection during enforcement, safe template selection, a direct invalid block and a mature ordinary transparent output used for a later Vault-in. |
| Lifecycle | Propose two registrations for one slot. Verify the first eligible proposal wins. For activation and retirement, 4,032 approvals fail and 4,033 pass only after 8,064 blocks. Check the first legal Vault-in height. During the retirement vote ignore further lifecycle proposals and continue processing Vault-out proposals, votes and payouts. |
| Funding and mining | Create a 100 LTC Vault-in, check 100 pending at confirmation 23 and 100 credited once at 24. Reprocess the same reference. Reject a second credit. Exercise native and auxiliary blocks, zero fees, exact positive rewards, missing miner programs, and signed spends and Vault-out requests at reward offsets 99 and 100. Disconnect each credit and its dependents. |
| Signing and relay | With default standardness, sign and relay an initial Vault-in and top-up. Check the empty treasury witness, a small positive treasury remainder, dust change, a dust payout and an unrelated OP_NOP8 script. Test direct inclusion of a valid payout refused by relay. |
| Wallet history | Run the [top-up example](regtest.md#integration-checks) with and without change. Compare confirmed history, balance and fees after restart, disconnect and replacement. Verify partial funding, missing prior amounts and payouts to a wallet-owned recipient. |
| Script classification | Inspect exact, truncated, wrapped and unrelated scripts through the decoder and wallet RPCs before and after activation. Require no generated address, wrapper, ownership, coin selection or ordinary signature for the treasury. Exercise PSBT and raw signing of funding inputs and the contextual relay gate. |
| PSBT completion | Run `walletprocesspsbt` → `finalizepsbt` → `testmempoolaccept` for first Vault-ins and top-ups. Compare extracted bytes with raw assembly and verify the empty input-zero witness. Test missing or false prevout values and scripts, incomplete funding, a stale treasury and a preactivation lookalike. |
| Wallet conflicts | Race disjoint first Vault-ins with a child spending change. Confirm the other wallet's Vault-in. Restart, verify released funding and blocked retries, then disconnect and test original confirmation, explicit resubmission and rebuilding separately. Repeat with external output 2 and verify both wallet history RPCs. |
| Conflicts | Race two first Vault-ins with disjoint inputs, then two top-ups. Admit only one per registration. Check package and replacement attempts, an explicit competing payout, eviction of invalid descendants, rebuilding against the winning outpoint and clearing the index on an empty treasury. Revalidate after retirement, expiry and reorganization. |
| Request identity | Test reference heights 8,064, 8,065 and 8,066 separately from spendability. Ignore repeated owner and nonce pairs within a bundle. Allow rival alternatives. Only identical requests can share a reservation. After unused expiry, check that only a branch that never accepted the first request can still use its nonce. Repeat after payment. |
| Account state | Compare spendable, pending, reserved and immature amounts at both tips. Submit identical request terms at one sequence with fees of 1,000 and 1,001 in both orders. Verify one admission per owner, a duplicate, a conflict, an independent sender, cancellation, transfer, rollback and a fresh sequence read. |
| Requests and cancellations | Submit a signed request twice, confirm it, then submit a cancellation. Verify sequence errors, queue eviction, pagination across two pages, last-height admission, projected coverage and a reorg restoring eligibility. Check scope, invalid encoding, stale and recovery responses. |
| Offer selection | Test `blocked` through settlement and expiry, reopening at the following height, eight live proposals, a last-vote winner and capacity freed by expiry or early rejection. Compare `conditional` pages with both accepted and rejected customized templates. |
| Vault-out amounts and offers | Check [serialized totals](regtest.md#count-and-offer-boundaries) before and after a same-block Vault-in. At a fixed sidechain tip derive offer exclusions from each validated Litecoin projection. Check coverage, early closure of a losing rival and reopening on a fork through the listing RPC. |
| Independent counts | Use the [short-destination bundles](regtest.md#count-and-offer-boundaries) with 0, 65 and 64 entries. Interleave 64 Vault-ins for each of two registrations. Check atomic rejection on Vault-in 65 and a fresh allowance in the next block. |
| Reservations and votes | Follow the [cancellation path](regtest.md#cancellation-path) through projected and committed release, including final-block admission. Require exact account sequences through a transfer, request and cancellation. Reject duplicate, covered and late cancellations. Submit two competing bundles sharing a request. Exercise support, opposition, duplicate and conflicting votes, abstention, the zero floor, early rejection and a winning last vote. Verify one reservation throughout and one release when the last claim fails. |
| Settlement | Run the [settlement path](regtest.md#settlement-path). In a separate run credit another 10 LTC during voting. Reject a payout in the approval block, a changed fee and a stale input. Pay once at 50,714 and advance the sidechain reference before asserting 99.99 LTC on both chains. Disconnect the payment and recover 110 LTC including 10.01 reserved. Repeat without payment and require expiry, full release and fresh consent for retry. |
| Skipped references | Use offsets from a fixed block after activation. With a Vault-in at 82, advance a sidechain child from reference 100 to 110. Replace Litecoin block 110. Restore the parent at 100 with the Vault-in pending. Its maturity at 105 appears only in the projection to 109 until a replacement child processes it. |
| Recovery status | Inspect `getlip007info` at startup, at eligible genesis, after selection, during loss of the eligible branch and after recovery. Verify nulls, tip hashes, independent heights, Litecoin lag before and after a reorganization, absence of work, `-28` while unavailable and `stale` for a displaced pair after recovery. |
| Initial sync | Sync Litecoin first through a live approval, then repeat with a surviving payment. Download a sidechain parent lacking the request and a child recording it at the signed height. Compare selected tip, work, reservations and committed balances with incremental sync. Check that processing the payment debits once. |
| Unmatched authorization | Compare [committed branches](regtest.md#committed-unmatched-authorization) with and without the reservation. Verify work retained during deferral, selection on unused expiry and a single debit on payment. |
| Forks | Exclude a higher-work branch missing a surviving payment. Roll back Vault-in maturity, Vault-out nonces, activation, retirement and slot reuse separately. Replaying each replacement chain must match a clean sync. |
| Retirement | Refuse new Vault-ins while retiring. Run [both final Vault-outs](regtest.md#final-vault-out-and-relay) through maturity and settlement with a zero sidechain fee. Verify that the vault is empty. Reuse the slot with a distinct ID. Allow empty blocks under the old ID to advance references after closure without inheriting successor funds or accepting peg actions. Undo closure and verify the original registration's state is restored. |
| Templates and compatibility | Run concurrent pools with different choices. Test missing rules, stale tips, a low-fee payout and a competing Vault-in. Check combined jobs at 65,536 and 65,537 stripped coinbase bytes, plus a valid Litecoin-only job above the auxiliary limit. Mine with witness data, MWEB activity and HogEx last. Check proposal mode leaves state unchanged and both nodes agree after submission. |
| Final pool edits | Change miner outputs and roll the extranonce. Recompute roots and compare the original instructions, template response and final block. Drop a payout, reorder votes, exceed the scan cap and include an ignored message. Compare plain and customized proposal results and verify the parent view stays unchanged. |
| Mining RPCs | Test both modes through the retarget at 61. Replace each tip independently at the same height and restore it. Require new handles, reject invalid solutions and check accepted, duplicate and expired responses. Run the [combined job](regtest.md#combined-mining-job) with an incorrect sibling and both valid proofs. Check both coinbase limits. |
| Block framing | Run [parser checks](regtest.md#block-size-and-transaction-count) with synthetic payloads at 4,000,000 and 4,000,001 bytes. Exercise the separate 10,000 and 10,001 transaction limits with signed v3 transfers. |
| Clock and ancestry | Check native and auxiliary jobs, direct submissions and peer validation at 7,200 and 7,201 seconds ahead. Retry after clock advancement. Defer a child whose parent has a displaced Litecoin reference, then compare work and credits on both forks and after restoration. |
| Dual submission | Solve a live combined job meeting both targets with the required witness and MWEB data. Deliver parent first and child first, lose a reply and expire a handle. Resubmit the saved child and require one reward. Displace its actual reference, defer and restore it. |
| Branch targets and coinbase parsing | At heights 60 and 61 replace the epoch's last block and test issuance and work validation in both modes. Roll extranonce, vary miner outputs, include a second registration and reject duplicate commitments for the same registration. |
| Peer sync and relay | From a fresh peer find a common ancestor, cross a 128-header page boundary, fetch a missing parent, change branches and relay a signed transaction. Retry a different proof after a bad one. Split and coalesce frames on the stream. Reject bad lengths, anchors and response IDs. |
| Isolation | Give peers the wrong network, registration, genesis, rules or version. Check rejection before chain exchange. Try opening a mismatched directory. Mine empty blocks after closure, reuse the slot, restart and roll back activation. Check each instance's balances, history, endpoints, locks, peers, queue and jobs independently. |
| Persistence | Change scores without duplicating payloads. Prune old undo while a newer undo still needs a rejected bundle. Interrupt a partial batch during a fork with peg and MWEB changes. Restart, disconnect, reconnect and compare with a fresh reindex. Test missing history and payload recovery before serving queries or templates. |
| Repeated recovery failure | Extend the [MWEB flush and replay fixtures](../../src/test/mweb_chainstate_tests.cpp). Interrupt a partial flush across a fork. Fail the final replay flush on two consecutive starts, including the false-return path. Verify startup failure, preserved recovery records and no RPC, relay or template publication. Reopen successfully and compare the three views, vote scores and undo with a clean replay and a further restart. |
| Full history | Start at genesis with delayed activation, interrupt sync, resume it and compare with clean full validation. Include a missing ancestor, mismatched tip, changed settings and preactivation lookalike. Require no peg service until recovery. Verify historical script checks run. |

Test snapshot admission separately with the [C++ chainstate fixture](../../src/test/validation_chainstatemanager_tests.cpp) and its [activation helper](../../src/test/util/chainstate.h). Start each run with the same eligible height-110 snapshot. Keep the disabled control. Decline it with LIP005 configured at 111, 110 and 109, covering bases before, at and after deployment. Verify that the fully validated chainstate remains available and can advance. The [Python history checks](test_peg.py) model these decisions without loading a real snapshot.
