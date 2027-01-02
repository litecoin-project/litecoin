# Reference regtest sidechain

This profile covers [LIP005 — Drivechain with Hashrate Vaults](lip-005.md) and [LIP-0009 — Sidechain Proof-of-Work](lip-007.md), two independent proposals from **ALLSAGETECH, LLC**. It fixes the parameters of a fresh local regtest network so implementations can compare bytes, balances and fork decisions. The [integration plan](implementation.md) describes the experimental RPCs and acceptance criteria.

## Network and genesis

Use the [opt-in regtest deployment](implementation.md#regtest-activation) from height 1. Keep the full voting windows. Use slot 7 and display name `Regtest`. The frozen `LIP-regtest-v3` profile fixes the v1 rules of both drafts for this test network. Use a fresh chain, genesis and registration when moving from earlier fixtures. The entire rules manifest is the following single ASCII line **without** a trailing newline.

```text
LIP-regtest-v3 lip005=1 lip007=1 scrypt aux=1 time=0 target=2^255-1 limit=2^255-1 spacing=60 epoch=60 maturity=100 request=owner-sequence minref=deciding-block nonce=branch closure=empty history=full vault-out=34560/46080
```

Revision 3 fixes the [transaction profile](#transaction-profile) below, the deciding block as the minimum signed reference, branch-local owner nonces, empty blocks from closure onward and full Litecoin history. Use the LIP005 rules digest and set the sidechain genesis ID to `H("LIP7/genesis" + rules)`. Genesis is an empty checkpoint with time, height and work zero. The registration ID becomes available only after the proposal is mined.

| Frozen identifier | Raw bytes in wire order |
|---|---|
| Rules digest | `7ea739c3993e11da2d30ce8111c0663b5c72ac33bb4d293cccd84fdac24e3fe9` |
| Genesis ID | `eafb96f7901eddbcb5bca63d2492db06b6eafc645dfe4e275708935aacb8caa9` |

This pre-release amendment keeps the v3 name. Its manifest commits to 34,560 points in 46,080 voting blocks (75%). Its rules digest, genesis, registration and derived fixtures differ from the earlier v3 profile. Start from fresh test data. Compare the full identifiers before connecting peers. Future changes to accepted blocks, transactions, balances or branch selection require a new profile revision, manifest, genesis, fixtures and registration.

| Parameter | Test value |
|---|---|
| Mining | Algorithm 1, native Scrypt and optional Litecoin AuxPoW from height 1 |
| Initial and maximum target | `2^255 − 1`, giving two work units per initial block |
| Retarget | Every 60 blocks at 60 seconds per block. Height 61 uses times at 60 and 1 with an expected span of 3,540 seconds. |
| Balances | Whole litoshis, initially zero. No premine, subsidy or special test credits. |
| First spend or Vault-out of a reward | Reward height + 100, including mixed proof modes |

## Live test setup

The [extended functional test](../../test/functional/feature_lip005_escrow.py) starts two nodes, mines the registration window and exercises funded Vault-ins and sidechain work. The following steps also specify longer Vault-out scenarios. The [serialized fixtures](#serialized-fixtures) run independently.

1. Use a fresh data directory per node and per activation setting. Start both Litecoin nodes with `-regtest -lip005height=1 -assumevalid=0` for the full run. Use [fully validated history](implementation.md#full-historical-validation) from genesis on both nodes. Test snapshot rejection separately with the C++ fixture. Include `lip005`, `segwit` and `mweb` in template requests from the first block. Propose the registration in that first block.
2. Set both Litecoin nodes' mock clocks to `T = 1700000000` at height zero. Before building block `h`, call `setmocktime(T + h)` on both nodes, use that timestamp and synchronize tips before continuing. Advance by one second per Litecoin block through the last test height, including 50,714 in the late-payment run. Restore the test clock on restart. This keeps the long voting run within Litecoin's two-hour future-time limit. Sidechain timestamps follow their own schedule.
3. Pay the three 50 LTC coinbases at heights 1–3 to wallet-controlled native witness outputs. Pay the 50 LTC coinbase at height 4 to a separate wallet's native witness address and reserve it for MWEB. Wait until the tip reaches 103, when even the third coinbase has the [101 confirmations used by the wallet](../../src/wallet/wallet.cpp). Construct a transaction with those explicit inputs and pay 100.00001 LTC to a P2WPKH funding output and 49.99998 LTC to change. Sign the fixed outputs and 0.00001 LTC fee with the wallet. Confirm it in block 104 during the activation vote. Reserve the funding output until height 8,066. The [150-block regtest halving interval](../../src/chainparams.cpp) makes the subsidy zero from height 4,950.
4. Preserve normal MWEB signaling and follow the [first MWEB block](#first-mweb-block) steps at heights 431–433. Include a registration acknowledgment at each height from 2 through 4,034, including the funding and MWEB blocks. Check 4,033 acknowledgments and wait through the deciding block at 8,065.
5. At 8,066 spend the prepared output into the 100 LTC treasury with a separate 1,000-litoshi fee. Sign the real funding input. Recompute all IDs, signatures and proofs using the actual blocks and outpoints. The synthetic P2WSH funding input below is for byte comparisons only.

### First MWEB block

Follow the [MWEB mining test](../../test/functional/mweb_mining.py) with the [standard regtest activation height](../../test/functional/test_framework/ltc_util.py). Preserve the activation vote, witness commitments and block clock throughout.

1. At tip 431 verify that there is no HogEx yet. From the separate wallet send 1 LTC to a new MWEB address. Use only the mature height-4 coinbase for the send and fees. Record the transaction ID and the actual peg-in output index. Keep both outputs from block 104 untouched.
2. Request the height-432 template after the send. Check that it includes the peg-in and MWEB data. The first HogEx must be last and its only input must spend that peg-in. There is no previous HogEx to spend. A first HogEx with no inputs is invalid.
3. Mine 433 without another peg-in. Its final transaction must spend output 0 of the HogEx at 432. Check both nodes agree on the two blocks and the registration vote.

In a separate [MWEB admission test](../../src/test/mweb_admission_tests.cpp), use the exact treasury script as a peg-out destination. During LIP005 enforcement reject the transaction from the mempool, exclude it from templates and reject a block that creates the output in HogEx. Before enforcement apply only the existing Litecoin rules.

For a positive case start with an empty treasury. Pay 0.5 LTC from MWEB to an ordinary P2WPKH output in block `p = 8,066`. Spend it in a separate signed Vault-in of 0.49999 LTC with a 1,000-litoshi fee. On alternate branches check [consensus maturity](../../src/consensus/tx_verify.cpp) at `p + 5` (reject) and `p + 6` (accept). The [wallet](../../src/wallet/wallet.cpp) waits for seven confirmations at tip `p + 6` before selecting it for `p + 7`. See the [setup tests](test_regtest.py).

### Integration checks

Use the [experimental regtest nodes](implementation.md#regtest-activation) for these scenarios. Run them separately from the fixed settlement and cancellation histories.

1. For the [wallet check](implementation.md#treasury-decoding-and-wallet-history), split the 49.99998 LTC change from block 104 into a 12.00001 LTC funding output and 37.99996 LTC of change with a 0.00001 LTC fee. Confirm it before voting on Vault-out bundles. During voting add 10 LTC to the 100 LTC treasury and return 2 LTC of change. Verify one send of 10 LTC and a fee of 1,000 litoshis. Disconnect and rebuild against the current outpoint. With this top-up mature, processing the original 10.01 LTC Vault-out leaves 99.99 LTC.
2. Submit the signed request and cancellation using the [sidechain interfaces](implementation.md#requests-and-cancellations) on their respective branches. Compare queued, committed and projected state. Withhold a requested payout or alter a vote after template creation. Require the pool to stop distribution even if ordinary proposal validation succeeds.
3. Issue native and auxiliary jobs, replace each chain tip independently at the same height and retry the old handles. Require fresh work even if the original tips return. Check retarget jobs at heights 60 and 61.
4. Start another instance with a different network or registration. Reject a mismatched opening payload before synchronization. Close the original registration, reuse slot 7 and undo that fork. Check directory contents, peers, queued transactions and jobs against the [instance rules](implementation.md#instance-identity-and-peer-selection) after each step.

### Count and offer boundaries

Run these cases on separate histories. Check the [wire counts](test_wire.py), [Vault-in counts](test_peg.py) and [offer selection](test_sidechain.py) against the regtest nodes.

- **Requests per proposal.** At 8,090 place three type 05 outputs in one coinbase with 0, 65 and 64 entries in that order. Use one owner, distinct nonces starting at zero, reference 8,089, a 22-byte P2WPKH destination, net 10,000 and fee share 5 litoshis per entry. Sort each set by raw request ID and recompute totals. Payloads are 55, 7,530 and 7,415 bytes. All fit the byte limits. Charge all three scripts to the scan budget, ignore the first two and admit only the third at score zero.
- **Vault-out totals.** Pair the settlement request with a different owner's 10,000-litoshi payout and 5-litoshi share. Decode the actual type 05 script. Require `P + F = 1,001,010,005`. Test zero net, an out-of-range sum and incorrect totals, including a one-litoshi shift between payout and fee. Start with 1,001,010,004 in the vault. Submit a bad total, the valid pair and the single settlement request in that order. Only the last fits. Repeat with a one-litoshi top-up in the same block. The pair now fits exactly and takes the slot.
- **Vault-ins per registration.** Build a block directly with a valid payout for A followed by 64 Vault-ins each for active registrations A and B, interleaved and spending each successive treasury. Accept it. Append Vault-in 65 for A to a copy of that candidate and reject the entire block with both parent states intact. Accept that Vault-in in the block after the valid candidate.
- **Authorization.** Approve Q1 at 42,650. Commit unrelated Q2 at that reference and Q3 at 42,651. For block 42,651 expect `blocked` even if Q1 pays. After payment offer Q2 and Q3 for 42,652. On the unpaid branch remain blocked through 50,714, including the expiry block. For 50,715 offer only Q3 on its last admissible block. Q2's window has ended.
- **Eight pending proposals.** Expect `blocked` while all eight survive every vote. Give the oldest a score of 34,559 with one voting block left. Expect `conditional`. Support approves it and prevents admission. Abstention or opposition expires it and frees a slot. Separately, with score 1 and 34,560 voting blocks left, opposition causes early rejection while abstention keeps the slot occupied. Check the [actual block](implementation.md#vault-out-offer-selection) for each choice and ensure listing alone leaves the parent unchanged.
- **Projected offers.** Query `listlip007requests` with the sidechain tip fixed. A proposal at 8,090 removes the request from the list. Replacing that Litecoin block without the proposal restores it. Separately, commit another request at 42,648. Include it in a rival at 42,649 that loses at 42,650. After the winner pays at 42,651 the losing request stays off the list. On a fork without that rival the request remains available. In both cases the account still shows the committed reservation until a sidechain block advances.

### Wallet and recovery checks

Use the 10 LTC top-up above. Compare raw assembly using the same funding witnesses with the [PSBT path](implementation.md#psbt-completion-for-vault-ins). The extracted transaction has a zero-item witness stack for the treasury followed by the funding witnesses. Change the reported prevout amount, remove a funding witness and replace the current treasury in separate failures. No incomplete case may produce a completed Vault-in. Send output 2 to another wallet in a separate run. Require two sends totaling 12 LTC, one fee of 0.00001 LTC and a net wallet debit of 12.00001 LTC.

From an empty treasury, have two wallets fund first Vault-ins from distinct coins on competing nodes. Let the losing wallet spend prospective change. Confirm the rival and restart. Check that neither the losing Vault-in nor its child is rebroadcast and that any otherwise unspent funding is available. Disconnect the rival. Test confirmation of the original and explicit approval of a rebuilt Vault-in in separate runs. A new occupant of the slot must receive neither.

For startup recovery, interrupt a partial chainstate write during a fork with a vote and MWEB changes. Fail the final flush on two fresh startup attempts. Neither may report successful replay or serve templates. Remove the injected failure, restart and compare durable Litecoin, MWEB and peg tips and undo against full validation. The [reference journal](test_peg.py) models the votes and failed writes. Actual database failure injection belongs in the [node suite](implementation.md#end-to-end-acceptance-tests).

For [sidechain recovery](implementation.md#status-during-recovery) check `getlip007info` before synchronization, at eligible genesis (height 0, reference 8,065) and after the first child (height 1, reference 8,089). On a separate branch, approve an unrelated request at 42,650 for which no available sidechain branch has a reservation. Keep the validated Litecoin tip and known lifecycle state. Require `eligible=false`, null sidechain tip, height and reference, and no jobs or account access (`-28`). Repeat with synchronization complete. Disconnect the unmatched authorization and select a replacement Litecoin block at 8,090. Verify the child is eligible again with its committed reference still at 8,089. The pair saved before the authorization at Litecoin tip 8,089 now returns `stale`.

### Mining and synchronization checks

- Mine two fee-bearing alternatives, one native and one auxiliary, with sidechain time 7,201 seconds ahead of the test clock. Test each separately. Withhold jobs and defer submissions and peer blocks. Advance the clock one second and retry the identical bytes. Accept one block, two work units and one fee credit per run. Move the clock back between issuance and submission to check that both paths enforce the limit.
- Displace the Litecoin block at 8,089 after accepting the first two sidechain blocks. Submit a grandchild referencing the replacement chain at 8,090. Defer it while its ancestors reference the displaced hash. Check the selected work and miner rewards on a rival branch. Restore the original history and verify four work units and one 1,000-litoshi reward even after resubmission.

- Set the sidechain timestamp at height 1 to 60 and advance by 30 seconds through height 59. Compare competing blocks at 60 with timestamps 1,830 and 3,600. Both use the initial limit. At 61 the first branch requires `floor(limit / 2)` and the second requires `limit`. Issue and verify both modes, switch the parent, invalidate old handles and reject a target copied from the other branch.
- Run the [combined example](#combined-mining-job) with different scriptSig sizes, miner outputs and a commitment for a different registration. Recompute the Merkle root and find new work after each edit. Reject a duplicate commitment for the same registration. For a live dual solution submit the parent first and then the child, reverse the order and retry after losing a response. Require the same selected child and one reward.
- Connect a fresh peer with the [v1 transport](implementation.md#peer-synchronization-and-relay). Discover the fork between the two first blocks and download the native block and its auxiliary child. Fetch a missing parent, retry a bad proof from another source and compare work and balances after synchronization. Extend the history to 129 blocks and require consecutive pages of 128 headers and one header with no skipped or repeated block. Relay the signed request once on a separate pre-inclusion branch.

## Transaction profile

Maintain accounts indexed by the 32-byte v0 P2WSH program. This test profile supports a single spending script, `21 + compressed secp256k1 public key[33] + ac`. The program is SHA256 of that script. Before funding, transferring or selecting a reward program, verify the public key, exact script and matching program under this profile. A receiving wallet checks signing capability locally. Never send private keys. An unsupported script hash can receive a Vault-in but has no spend path in this profile.

Use LIP005 byte conventions. The LIP-0009 body frames the complete transaction, including its signature.

```text
unsigned = 01 + R[32] + publicKey[33] + sequence:u64 + fee:u64 + size:u16 + payload[size]
tx       = unsigned + signatureSize:u8 + signature[signatureSize]
digest   = H("LIP7/regtest/sign" + unsigned)
txid     = H("LIP7/regtest/tx" + tx)
```

Verify a strict DER, low-S secp256k1 ECDSA signature of the digest with the indicated compressed key, without a sighash byte. Require the current registration, a valid key, no trailing data and the sender's exact next sequence starting at zero. Increment once on acceptance without wraparound, even if the balance becomes zero. Reject the entire block on any failure.

| Payload | Effect in addition to the explicit sidechain fee |
|---|---|
| `00 + recipient[32] + amount:u64` | Transfer a positive amount to a nonzero program. |
| Full LIP005 type 07 message | Require the same registration and processed Litecoin height. Require `owner` to equal the sender's program and `nonce` to equal the signed envelope sequence. Move the payout plus Litecoin fee share from spendable to reserved for that owner. |
| Full LIP005 type 08 message | Mark the sender's eligible request cancelled. Release follows the [admission deadline](lip-005.md#unbundled-requests-and-cancellation). |

Reject all other payloads. Apply maturity and peg events before transactions. Check spendable funds for the entire debit before crediting any output, including a transfer to self. Each transaction consumes the debit from the sender's account. Its recipient or reservation gets the debit less the fee. No other balance may change except the block's single LIP-0009 fee credit. Enforce Litecoin's money range throughout. Journal account sequences, last request nonces, fees and reservation status as well as balances on disconnect.

Every accepted transaction consumes one account sequence, so Vault-out nonces can have gaps. The request nonce is independent of the sidechain block header's mining nonce. Two owners may both request at sequence zero and receive distinct request IDs. A cancellation consumes a new account sequence while naming the old request ID. Reject a second cancellation, cancellation by another owner, cancellation after coverage and cancellation at or beyond the deadline. Release never resets either counter. Only reversal of the accepting block restores the preceding counter values. Zero sidechain fees are valid, including when the last miner requests a Vault-out for a mature reward during [retirement](lip-005.md#paying-the-last-balance).

### Account and queue checks

In a separate run, commit the mature Vault-in in an empty sidechain block at reference 8,089. Keep that reference for the next block. Query [`getlip007account`](implementation.md#owner-state-and-queue-policy) using both tips. Start with the funded owner at sequence zero. Submit the signed request, repeat it and then submit the same terms signed with a fee of 1,001 instead of 1,000 litoshis. Expect `queued`, `duplicate` and `conflict`. The last transaction has the same request ID and a different transaction ID. Reverse arrival order on a fresh node. Only the first valid entry for this owner stays queued. A different owner may use sequence zero independently.

After the original request confirms, require sequence 1, last nonce 0 and 1,001,000,000 litoshis reserved. A cancellation consumes sequence 1 without releasing the reservation. Disconnect the cancellation and then the request. Restore counters, reward locks and balances on each branch. Replace only the Litecoin tip and retry an old read to check `stale`. Test pending Vault-in credit and reward maturity separately from queued activity.

## Serialized fixtures

From the repository root use Python 3 with support for `hashlib.scrypt`.

```text
python -B doc/lips/check_vectors.py
python -B -m unittest discover -s doc/lips -p "test_*.py"
```

The first command reconstructs [vectors.json](vectors.json) with the repository's test-only signature helpers and compares serialized bytes and IDs. The second runs the [wire and identity tests](test_wire.py), [voting tests](test_voting.py), [peg state tests](test_peg.py), [mining tests](test_mining.py), [signed account tests](test_accounts.py), [regtest timeline checks](test_regtest.py), [wallet tests](test_wallet.py), [pool and submission tests](test_jobs.py), [sidechain interface tests](test_sidechain.py) and [peer exchanges](test_sync.py). [Cirrus CI](../../.cirrus.yml) runs both commands. These tests model the proposed rules without running nodes. The [node acceptance tests](implementation.md#end-to-end-acceptance-tests) use the experimental regtest implementation and run separately.

Hex fields use wire order, including Litecoin transaction IDs. All keys, block references and funding outpoints are public test fixtures. Never fund them with real LTC.

### Settlement path

Compare `E = S + D` only at the same Litecoin reference. While the sidechain lags, [project the intervening events](lip-005.md#committed-balances-and-tip-comparisons) on a copy. Only a sidechain block advancing its reference commits those changes.

| Litecoin height | Event and expected state |
|---|---|
| 1 | Registration proposal at coinbase output 1. |
| 2–8,065 | Acknowledge at least 4,033 times. The deciding block at 8,065 is the earliest signed reference. A reference at 8,064 fails. Neither height has any spendable funds. |
| 8,066 | Create a 100 LTC Vault-in using a synthetic 100.00001 LTC funding output locked to P2WSH of OP_TRUE. The fee is 1,000 litoshis. The projected view has `E = D = 100 LTC` and `S = 0`. |
| 8,089 | Confirmation 24. Sidechain block 1 credits 100 LTC, reserves 10.01 and pays 1,000 litoshis in fees to the native miner. `S = 100 LTC` includes both the reservation and reward. |
| 8,089 repeated | Empty auxiliary block 2 extends block 1, credits no fee and cannot credit the Vault-in again. Both blocks together have work 4. |
| 8,090 | A Litecoin miner proposes the request in a bundle at coinbase output 1. |
| 8,091–42,650 | Continuous support reaches 34,560. Settlement is permitted from 42,651 through 50,714 inclusive. |
| 42,651 | Litecoin pays 10 LTC plus 0.01 LTC in fees. The projected view has `E = S = 89.99 LTC`. Sidechain block 2 still has 100 LTC outstanding at reference 8,089, including 10.01 reserved. |
| 42,651 processed | Empty native sidechain block 3 (`settlement_block`) extends block 2 and advances to the payment block. It commits `E = S = 89.99 LTC`, with no remaining reservation or pending Vault-in. |

Disconnect Litecoin block 42,651 both before and after sidechain block 3 is accepted. In the first case discard the projection. In the second undo block 3. In both cases block 2 still commits 100 LTC at 8,089 with 10.01 reserved. Replaying to 42,650 on a copy restores the live authorization. Commit a returning payment once when a replacement sidechain block advances through it.

### Initial synchronization

Repeat the settlement run with Litecoin already at 42,650 and then at 42,651 before downloading sidechain history. In a separate variant insert an empty native parent before the request, with the same reference 8,089. Rebuild child IDs and proofs for this variant. The parent's projection lacks the authorized or paid request. Keep validating the child from the committed parent. Once the request matches, count both blocks' work and compare with incremental sync. Process a payment once when the reference advances. Never let a projected credit fund the child.

### Committed unmatched authorization

In the [branch test](test_peg.py), one sidechain block contains the settlement request and contributes two work units. On a rival branch with no matching reservation, connect empty blocks at Litecoin references 42,650 and 50,713. Retain their four work units. Select the matching branch while the authorization is live. Unused expiry at 50,714 makes the rival eligible. A payment at that same height instead requires the matching branch and a single debit. Undo the payment and restore unused expiry. Check that an empty rival child committing expiry raises its branch to six work units.

### Cancellation path

Start again at sidechain block 1. At the same Litecoin reference 8,089, mine an alternative native block 2 (`cancel_block`) containing the owner's cancellation. Keep the 10.01 LTC reservation. Omit the Litecoin bundle on this path. At 16,152 the reservation is still covered by the admission window. At the end of 16,153 the projection releases it. Only the alternative empty native block 3 (`release_block`) advancing to 16,153 commits the release. Outstanding LTC remains 100, including the still immature 1,000-litoshi reward from block 1. Repeat with a valid proposal on the last eligible block and require the reservation to remain locked.

### Auxiliary fee path

Start again from genesis. Use `aux_fee_block` in place of the native first block at reference 8,089. Both alternatives include the same signed request and earn the same work and fee. Each leaves the sender 8,998,999,000 litoshis spendable, 1,001,000,000 reserved and the miner 1,000 immature. These sum to the 100 LTC Vault-in. Only the selected branch contributes balances. The reward ID changes with the block ID.

Test a signed transfer and a Vault-out request against that reward in separate runs. Block 100 is too early. Block 101 can spend or reserve it. Disconnect the spend to restore the lock, then disconnect the first block to remove the reward. Reject a positive fee without a miner program and header totals of 999 and 1,001 for the 1,000-litoshi request.

### Combined mining job

Use `mining.combined_block` as a second proof for `aux_fee_id`. Keep the same signed request, header, body and 1,000-litoshi sidechain reward as `aux_fee_block`. The parent candidate at 8,090 serves only as proof. It does not retire the registration or alter the settlement history. The [submission tests](test_jobs.py) simulate Litecoin tip notifications. If the parent connects first, the job handle goes stale. Submit the original child through `submitlip007block` while 8,089 remains active. Replace 8,089 itself and expect `deferred` until that hash returns. The live test needs an independently valid Litecoin block including all required MWEB and witness data.

The parent includes `combined_tx`, spending a synthetic 1 LTC P2WSH(OP_TRUE) output at index 0 of a txid made of 32 bytes of `06`. It pays 0.9999 LTC to the miner's P2WSH program. The coinbase pays the 10,000-litoshi Litecoin fee, then carries the type 02 retirement proposal, LIP-0009 commitment and witness commitment. Use the transaction's txid for the single Merkle sibling and its wtxid for the witness tree with a zero coinbase leaf and zero reserved value.

Reject the altered sibling in the negative vector. Verify the reconstructed parent root and Scrypt digest. Accept either valid proof first and count work and the child fee only once. The 272-byte stripped coinbase and depth-one branch give a 389-byte proof, leaving 3,999,384 bytes for the framed body. Use both this proof length and the maximum 66,645 bytes in the following tests.

### Block size and transaction count

The [framing tests](test_mining.py) exercise the [whole-block budget](lip-007.md#optional-litecoin-auxpow) independently of the v3 account rules. Use 40 distinct synthetic transaction payloads, rebuild the commitment and mine an auxiliary proof for each case. Check that framing accepts exactly 4,000,000 bytes and rejects 4,000,001. These payloads are for the parser only. Even a conservative 290 bytes per signed v3 transaction plus length prefixes, header, count and maximum proof gives at most 3,006,876 bytes for 10,000 transactions.

Separately, frame 10,000 and 10,001 one-litoshi self-transfers with successive sequences and zero fees. Both fit the byte limit. The fast test uses opaque signature bytes to isolate framing. For the extended run, set `LIP_EXTENDED_TESTS=1` in the test process environment and repeat the [reference suite](#serialized-fixtures). It signs and verifies every transfer, executes the 10,000-transaction block and checks unchanged balances, sequence 10,000 and no reward. Reject the larger count before execution.

<a id="final-withdrawal-and-relay"></a>

### Final Vault-out and relay

Use separate retirement runs. Once the last reward matures, charge zero sidechain fee for the request and leave no treasury remainder. With a 1,000-litoshi reward, the [900-litoshi payout](lip-005.md#paying-the-last-balance) plus 100-litoshi Litecoin fee requires direct miner inclusion under default relay policy. The payout is dust for either permitted destination. For ordinary relay use a 100,000-litoshi balance, a 90,000-litoshi payout and a 10,000-litoshi Litecoin fee. Verify both close the same way after approval, settlement and sidechain processing.

### Other fixture checks

The retirement, opposition and abstention scripts are separate message examples. The auxiliary parent is a mining candidate only. Synthetic Litecoin block hashes supply context for the fixtures without serializing thousands of Litecoin blocks. For each synthetic block use `H("LIP5/regtest/" + label + rules)`, with the ASCII labels `registration`, `reference`, `bundle`, `retirement`, `settlement` and `release` in the corresponding context fields. This separates the test histories across revisions.

For each negative fixture replace only the indicated object at the same processing step. An ignored coinbase message contributes no state change. Reject the Litecoin block for an invalid treasury transaction. Reject the sidechain block for invalid work or an incomplete proof. Use the positive examples as controls.
