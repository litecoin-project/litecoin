# Litecoin Drivechain — architecture and research

[LIP005 — Drivechain with Hashrate Vaults](lip-005.md) and [LIP-0009 — Sidechain Proof-of-Work](lip-007.md) are independent proposals from **ALLSAGETECH, LLC** for Litecoin sidechains.

Under LIP005, each registration has a **Hashrate Vault** on Litecoin. A **Vault-in** locks LTC in that vault to back sidechain balances 1:1. For a **Vault-out**, a user requests a payout on the sidechain. Litecoin miners vote on bundles of requests. Approval authorizes a payout. The Vault-out settles when that payout confirms on Litecoin. LIP-0009 describes how sidechain miners produce blocks and earn transaction fees.

ALLSAGETECH, LLC has requested [LIP-0005](https://github.com/litecoin-project/lips/pull/28) for Hashrate Vaults and [LIP-0009](https://github.com/litecoin-project/lips/pull/29) for Sidechain Proof-of-Work. The Litecoin editors assign the final numbers. The [experimental implementation](implementation.md#experimental-networks) runs on regtest and private BIP8 Signet. The implementation guide explains how to [follow peg history](implementation.md#peg-history), [prepare a Vault-in and review wallet history](implementation.md#guided-vault-ins-and-wallet-history) and [manage pool choices](../../contrib/lip005/README.md).

Sections 1–8 cover Bitcoin Drivechain. Sections 9–11 describe the company’s proposals and related research.

For the Litecoin design, start with [the architecture](#9-litecoin-drivechain-and-sidechain-mining), [mining and rewards](#10-lip-0009--sidechain-proof-of-work), [consensus parameters](#proposed-consensus-parameters) or [the glossary](#glossary).

Drivechain is a proposed Bitcoin protocol upgrade that would allow BTC to move between Bitcoin and independent sidechains without a centralized custodian. Originally proposed by Paul Sztorc in 2015, it aims to enable experimental features, greater throughput, smart contracts and privacy without fundamentally changing Bitcoin’s base-layer design. Instead of creating competing currencies, developers could build alternative blockchains using BTC as their native currency.

## 1. How Drivechain works

| Bitcoin mainchain        | BTC held in escrow                        |
|--------------------------|-------------------------------------------|
| Deposit ↓ / Withdrawal ↑ | Miner-approved peg-out                    |
| Independent sidechains   | Privacy • Smart contracts • Fast payments |

Each sidechain operates under its own consensus rules. Consider a sidechain supporting Ethereum-style smart contracts:

1.  Deposit: Send 1 BTC into a designated mainchain escrow.

2.  Peg-in: The sidechain recognizes the deposit and credits 1 sidechain BTC.

3.  Transact: Use that BTC under the sidechain’s independent rules.

4.  Peg-out: Request a withdrawal back to the Bitcoin mainchain.

5.  Approval: Bitcoin miners signal approval of a withdrawal bundle over an extended period before funds are released.

No additional mainchain BTC is created. The sidechain balance represents BTC locked on the mainchain.

## 2. The two protocol upgrades

### BIP 300 — Hashrate Escrows

Rather than a private key or multisignature federation, Bitcoin miners collectively authorize withdrawals through proof-of-work signaling. Withdrawals are aggregated into bundles. The proposed approval score is 13,150, with a voting window of 26,300 blocks. Settlement can take approximately three to six months, depending on miner support. The long period is intended to make fraudulent withdrawals visible before execution.

### BIP 301 — Blind Merged Mining

Bitcoin miners can earn sidechain transaction fees without operating or validating every sidechain. Sidechain users pay fees; sidechain block producers validate transactions, construct blocks and bid for inclusion; Bitcoin miners receive BTC fees and commit to sidechain blocks. Miners effectively auction the right to produce the next sidechain block. Sidechain nodes remain responsible for validating their own transactions.

## 3. What Drivechain could enable

| Sidechain type     | Potential functionality                   |
|--------------------|-------------------------------------------|
| Ethereum-style     | Smart contracts and decentralized finance |
| Zcash-style        | Zero-knowledge transaction privacy        |
| Large-block        | High-throughput, inexpensive payments     |
| Prediction markets | Decentralized event-based contracts       |
| Asset issuance     | Stablecoins and tokenized assets          |
| Experimental       | New cryptography and consensus mechanisms |

Each sidechain could make different trade-offs regarding scalability, decentralization, privacy and programmability without imposing its validation requirements on ordinary Bitcoin nodes.

## 4. Why proponents support Drivechain

- Monetary consolidation: Alternative blockchain functionality could use BTC rather than competing currencies.

- Bitcoin ossification: Experimentation could occur without repeated base-layer modifications.

- Mining revenue: Sidechain fees could supplement the declining block subsidy.

- Scalability: Transaction activity could move off the mainchain.

- Permissionless innovation: Developers could experiment with different architectures, subject to sidechain activation.

The broader thesis is that Bitcoin could become the monetary and settlement foundation for an ecosystem of specialized blockchains.

## 5. The fundamental security controversy

The most significant criticism is that miners could steal BTC deposited into sidechains. Consider a sidechain holding 100,000 BTC: a sufficiently powerful miner coalition could approve a fraudulent withdrawal bundle transferring escrowed funds to itself. Mainchain nodes would recognize the withdrawal as valid under BIP 300 even if it violated sidechain rules.

| Miner capability                | Regular Bitcoin | Drivechain escrow           |
|---------------------------------|-----------------|-----------------------------|
| Censor transactions             | Yes             | Yes                         |
| Reorganize transactions         | Yes             | Yes                         |
| Block withdrawals               | N/A             | Yes                         |
| Spend without owner’s signature | No              | Possible via miner approval |
| Exceed Bitcoin supply limit     | No              | No                          |

Proponents argue miners would earn more over time by preserving profitable sidechains than by stealing deposits. The lengthy voting period gives users and the community time to detect and respond to malicious activity.

Critics argue economic incentives are not equivalent to cryptographic guarantees. A large escrow could make theft attractive, and responding could create pressure for contentious consensus changes. Other concerns include mining centralization, maximal extractable value (MEV), withdrawal censorship and additional consensus complexity.

## 6. Comparison with other scaling solutions

| Feature         | Drivechain         | Lightning             | Liquid           | Validity rollup\*    |
|-----------------|--------------------|-----------------------|------------------|----------------------|
| Purpose         | General sidechains | Payments              | Asset settlement | Programmable scaling |
| Security        | Miner voting       | Bitcoin scripts       | Federation       | Proofs               |
| Smart contracts | Chain-dependent    | Limited               | Limited          | Extensive            |
| Unilateral exit | No                 | Yes, with assumptions | No               | Design-dependent     |
| Bitcoin upgrade | Yes                | No                    | No               | Design-dependent     |

\*Hypothetical Bitcoin validity rollup with appropriate proof verification and bridging. Drivechain is not a rollup in the strict technical sense: Bitcoin nodes do not cryptographically verify sidechain state transitions.

## 7. Protocol status

BIP 300 and BIP 301 are proposals for Bitcoin soft forks. The preceding explanation described them as not activated on Bitcoin mainnet as of December 2026; that status has not been independently reverified for this document.

## 8. The bigger picture

- Bitcoin L1 serves as the monetary and settlement layer.

- BTC serves as the common monetary asset.

- Sidechains provide specialized execution environments.

- Bitcoin miners receive revenue from economic activity across those environments.

The central trade-off is greater functionality and scalability in exchange for weaker custody guarantees for BTC deposited into sidechains. The fundamental question is whether long-term economic incentives can make miner-controlled escrows sufficiently secure without introducing unacceptable risks to Bitcoin itself.

### Primary technical references

- [BIP 300 — Hashrate Escrows](https://github.com/bitcoin/bips/blob/master/bip-0300.mediawiki)
- [BIP 301 — Blind Merged Mining](https://github.com/bitcoin/bips/blob/master/bip-0301.mediawiki)

## 9. Litecoin Drivechain and sidechain mining

In [LIP005](lip-005.md), ALLSAGETECH, LLC adapts BIP 300 to Litecoin. Hashrate Vaults provide the backing for a two-way LTC peg. The company’s [LIP-0009 — Sidechain Proof-of-Work](lip-007.md) proposal replaces BIP 301's Blind Merged Mining with independent sidechain mining and optional Litecoin auxiliary proof-of-work (AuxPoW).

### Architecture and status

```mermaid
flowchart TB
    W[Wallet] -->|Vault-in| L[Litecoin nodes and Hashrate Vaults]
    L -->|Confirmed Vault-out payout| W
    W -->|Transfers and Vault-out requests| S[Sidechain nodes and balances]
    L -->|Blocks, Vault-ins, votes and settlements| S
    S -->|Requests and reservations to check| M[Litecoin miners]
    M -->|Blocks, proposals and votes| L
    M -.->|Optional AuxPoW| S
    P[Independent sidechain miners] -->|Native PoW blocks| S
    S -->|Fees to the winning miner| F[Sidechain reward balance]
```

| Scope | Where to look |
|---|---|
| Proposed consensus rules | [LIP005](lip-005.md) and [LIP-0009](lip-007.md) specify the rules exercised on regtest and private BIP8 Signet. Public activation is disabled. |
| Experimental implementation | See [experimental networks](implementation.md#experimental-networks) for the regtest setup and the private BIP8 Signet rehearsal on `signet-activation`. The [deployment](../../test/functional/feature_lip005_deployment.py) and [Hashrate Vault](../../test/functional/feature_lip005_escrow.py) tests exercise the native code. |
| Interoperability fixtures | [Frozen regtest profile revision 3](regtest.md) supplies [wire examples](vectors.json) and [executable reference tests](regtest.md#serialized-fixtures) for both draft LIPs. The [voting tests](test_voting.py) count each block through the full windows. [Cirrus CI](../../.cirrus.yml) runs the fixture checker and reference tests without nodes. |
| Future research | [Proof-assisted Vault-outs](#11-research-option--proof-assisted-vault-outs) would require a separate proposal. |

| Responsibility | Who handles it | Proposal |
|---|---|---|
| Registration and retirement | Litecoin miners propose and vote on changes. Litecoin nodes enforce the resulting state. | LIP005 |
| Vault-ins and vault balances | Litecoin nodes enforce the treasury rules. Sidechain nodes credit each eligible Vault-in once. | LIP005 |
| Vault-out authorization | Litecoin miners vote on bundles of requests. Litecoin nodes enforce the result and validate payouts. | LIP005 |
| Block production | Sidechain miners perform native PoW or use AuxPoW where enabled | LIP-0009 |
| Chain selection | Sidechain nodes compare work among branches that honor the registration’s obligations under LIP005 | LIP-0009 |
| Miner rewards | The sidechain miner earns 100% of the transaction fees in each block they mine on the active chain | LIP-0009 |

Sidechain nodes can validate blocks, confirm transactions and credit miner rewards without a separate Litecoin transaction. Mining a sidechain block gives its producer no authority to release LTC from the vault.

### Sidechain registration, activation and retirement

[LIP005](lip-005.md#sidechain-registration-and-lifecycle) proposes 256 slots per Litecoin network. A miner proposes a sidechain in a Litecoin coinbase output, identifying its slot, name, genesis block, initial consensus rules, native PoW algorithm and optional AuxPoW support. Each proposal gets a unique registration ID tied to its network, slot, block hash and output index.

Activation and entry into retirement each require **at least 4,033 approvals in the 8,064 Litecoin blocks following the proposal**. Each block counts at most once per proposal. A tie fails. The final voting block becomes the activation reference if registration passes. The result applies to Litecoin peg transactions from the next block. These votes govern individual sidechains after Litecoin deploys LIP005. Only further lifecycle proposals are blocked during a lifecycle vote. Miners can propose Vault-out bundles, vote on them and settle approved bundles during a retirement vote.

```mermaid
stateDiagram-v2
    [*] --> Available
    Available --> Proposed : Eligible proposal
    Proposed --> Available : Activation fails
    Proposed --> Active : Activation passes
    Active --> Active : Retirement fails
    Active --> Retiring : Retirement passes
    Retiring --> Retired : Empty vault and no live bundles
    Retired --> Available : Next block
```

| Stage | What happens to the peg |
|---|---|
| Proposed | The slot is reserved. Vault-ins and Vault-outs stay closed. A failed vote frees the slot. |
| Active | Vault-ins and Vault-outs are open, including during a retirement vote. A failed retirement vote leaves the peg active. |
| Retiring | New Vault-ins stop. Earlier Vault-ins can mature, and users can still request and complete Vault-outs. |
| Retired | At the end of each block in retirement, Litecoin nodes close the peg if the vault is empty and no pending bundles or valid payout authorizations remain. A new proposal may use the slot in the following block. |

Sidechain nodes check that all balances, pending credits and reservations have cleared. Inactivity alone never frees a funded slot. A new registration starts with its own identity, an empty vault and no inherited votes or Vault-out rights. Software can change while preserving the registered rules. [Incompatible upgrades](lip-005.md#upgrades) require fresh activation. Users move funds through a Vault-out under the old registration and a Vault-in under the new one.

For the [last Vault-out](lip-005.md#paying-the-last-balance), miners continue producing blocks until the remaining rewards mature. The final holder can request the entire balance with zero sidechain transaction fee. The holder still funds any Litecoin fee share. A dust-sized final payout needs direct miner inclusion under default relay policy. This lets the treasury reach zero without creating another miner reward. A missing key or unpaid request can keep retirement open.

[After closure](lip-007.md#blocks-after-retirement), the original sidechain can stop or keep mining empty blocks without fees or peg activity. The block processing closure must itself be empty. Reusing a slot never merges registration histories. A Litecoin reorganization that removes closure restores the prior peg state through replay.

Each [sidechain instance](implementation.md#instance-identity-and-peer-selection) uses the Litecoin network genesis hash and registration ID to select peers, local storage and RPC state. Verify the sidechain genesis and rules digest before use. If a fork removes activation, suspend that instance and discard its outstanding work. A successor starts with its own history. The [regtest peer protocol](implementation.md#peer-synchronization-and-relay) covers fork discovery, full block retrieval, alternate proofs and signed transaction relay.

<a id="escrow-accounting-and-withdrawal-fees"></a>

### Hashrate Vault accounting and Vault-out fees

[LIP005](lip-005.md#hashrate-vault-accounting) tracks each registration’s Hashrate Vault separately. At the same Litecoin block, the vault balance equals all outstanding sidechain LTC plus Vault-ins awaiting credit. Only the increase in the vault balance counts toward a Vault-in. The sender pays the Litecoin transaction fee separately.

```mermaid
sequenceDiagram
    participant W as Sender
    participant L as Litecoin
    participant S as Sidechain
    W->>L: Submit Vault-in with registration and recipient
    L->>L: Validate treasury increase at height d
    L-->>S: Record Vault-in as pending
    L-->>S: Reach confirmation 24 at d + 23
    S->>S: Move pending value to the recipient once
    S-->>W: Balance available for spending
```

The [treasury script](lip-005.md#treasury-and-transaction-templates) binds a single output to the registration. An empty vault has no output. A Vault-in names a 32-byte sidechain witness script hash. Wallets must check the intended script against the registered profile before funding. A malformed treasury transaction invalidates the block. A valid payment to an unsupported script can be unrecoverable. The first sidechain block processing confirmation 24 credits the Vault-in even if the chain has entered retirement.

The proposed [wallet history](implementation.md#treasury-decoding-and-wallet-history) shows the increase in the vault balance as the Vault-in. Raising the treasury from 100 to 110 LTC with 12.00001 LTC of input and 2 LTC of change records a 10 LTC Vault-in and a 0.00001 LTC fee. If that 2 LTC goes to a third party, record a second payment. During [PSBT completion](implementation.md#psbt-completion-for-vault-ins), verify the tracked input and leave its unlocking fields empty. Decoding the exact script identifies the registration. Wallets never treat the treasury as a coin they can spend or sign for.

The proposed [relay policy](implementation.md#signing-and-relay) accepts one unconfirmed treasury operation per registration. Even first Vault-ins funded by different users compete for the same empty treasury. Once one confirms, the [other wallet](implementation.md#competing-vault-ins-in-the-wallet) pauses retries of the displaced Vault-in and its children and releases unclaimed funding. A new top-up must use the current outpoint and fresh funding signatures. Block validation permits multiple operations in order if each uses the resulting treasury.

The requester covers the [Litecoin Vault-out fee](lip-005.md#vault-outs-and-fees) on top of the amount the recipient receives. Each requester authorizes an exact fee share. The shares add up to the bundle's Litecoin transaction fee. Sidechain nodes reserve each payout and its fee share during voting. Reserved funds count toward outstanding sidechain LTC but cannot be spent.

The [request ID](lip-005.md#message-encoding) binds the registration, authenticated owner program, increasing per-owner nonce, Litecoin height, destination and amounts. A different owner cannot supply the same request on a replacement branch. Litecoin ignores an entire proposal that repeats an owner and nonce. [Separate rivals](lip-005.md#nonces-in-competing-proposals) can offer alternatives for that pair, but only identical requests share a reservation.

Across rounds, Litecoin checks closed request IDs. Each sidechain branch remembers the nonces it accepted, even after release. A retry on that branch needs a higher nonce. After unused expiry, a branch that never accepted the original request can use its still-unused nonce with a new signed height. A surviving payment requires the exact paid request on every eligible branch.

```mermaid
sequenceDiagram
    participant U as Requester
    participant S as Sidechain
    participant M as Litecoin miners
    participant L as Litecoin
    U->>S: Request Vault-out with payout and exact fee share
    S->>S: Reserve both at Litecoin reference r
    S-->>M: Offer request for verification
    alt No bundle by the end of r + 8064
        S-->>U: Release full reservation
    else Miner proposes a bundle in time
        M->>L: Publish bundle and vote in later blocks
        alt Approved and paid on time
            L-->>U: Pay the designated destination
            L-->>S: Retire payout plus Litecoin fee
        else Last covering bundle fails or expires
            S-->>U: Release full reservation
        end
    end
```

[Cancellation](lip-005.md#unbundled-requests-and-cancellation) stops coordinators offering an unbundled request. The funds stay reserved through the admission deadline because Litecoin miners can still include the request. A proposal accepted on the last eligible block takes precedence. A covered request follows the bundle's deadlines.

| Vault-out example with no pending Vault-ins | LTC in the vault | Sidechain LTC outstanding | Of which reserved |
|---|---:|---:|---:|
| Starting balance | 100.00 | 100.00 | 0.00 |
| Request a Vault-out for 10 LTC with a 0.01 LTC fee | 100.00 | 100.00 | 10.01 |
| Miners approve the bundle | 100.00 | 100.00 | 10.01 |
| Litecoin pays the recipient and miner | 89.99 | 89.99 | 0.00 |

On settlement, the recipient gets 10 LTC, the Litecoin miner earns 0.01 LTC and the sidechain retires 10.01 sidechain LTC. If the request expires or fails and can no longer be paid, the full reservation becomes spendable again. Any LIP-0009 fee paid to submit the request stays on the sidechain and goes to the sidechain miner.

<a id="withdrawal-bundles-and-miner-voting"></a>

### Vault-out bundles and miner voting

A wallet can [sign a transfer, Vault-out request or cancellation](implementation.md#signing-sidechain-transactions) with `signlip007transaction`. Submit the returned bytes separately with [`submitlip007transaction`](implementation.md#requests-and-cancellations). The [account query](implementation.md#owner-state-and-queue-policy) returns spendable, pending, reserved and immature amounts and the next sequence. The regtest queue takes the first valid transaction for that owner and sequence. A queued transaction has no effect on committed balances. The [offer list](implementation.md#vault-out-offer-selection) stays empty through the block paying or expiring a prior authorization. With eight proposals pending, the chosen vote may free a slot. Pools check reservations and simulate the final candidate before mining.

A Litecoin miner proposes a [Vault-out bundle](lip-005.md#vault-out-bundles) for one active or retiring sidechain. The proposal lists the requests in ID order and fixes each destination, net payout and fee share. Any LTC added through Vault-ins during voting stays in the vault when the approved bundle settles.

| Proposed LIP005 rule | Effect |
|---|---|
| Voting window | The 46,080 Litecoin blocks following the proposal, about 80 days |
| Support one bundle | Add one to its score and subtract one from each rival, with a floor of zero |
| Oppose all bundles | Subtract one from each score, with a floor of zero |
| Abstain or omit the vote | Scores stay unchanged and the window advances |
| Approval | The first bundle to reach 34,560 points (75% of the window) wins. All its rivals lose. |
| Execution | The winning bundle can pay out once in the next 8,064 blocks, about 14 days. |

Each proposal starts at zero. Miners cast one [Vault-out vote](lip-005.md#miner-voting) per registration per block, separately from activation and retirement votes. Duplicate votes count once. Conflicting valid choices count as an abstention. With uninterrupted support, a bundle wins in about 60 days. With abstentions alone in the remaining blocks, 75% support suffices. Opposition can require more support. A proposal that can no longer reach the threshold is rejected early. The last eligible vote counts before expiry.

Only one bundle per registration can await payment. A shared request stays reserved if it appears in the winner. When the last eligible bundle for an unpaid request fails or its authorization expires, the full reservation is released. A retry requires a new request and a fresh vote. [Settlement](lip-005.md#settlement-expiry-and-retries) pays every recipient in full or the entire transaction fails.

If the approved fee is too low for relay, a miner can include the exact payout directly. The fee cannot be increased in place. After an unpaid authorization expires, the owner can request a higher fee with fresh consent and a new ID. Litecoin miners earn fees on included Vault-ins and settlements. They earn no separate fee for voting.

#### Competing bundles

Suppose A covers requests 1 and 2, while B covers requests 2 and 3. The shared request has identical terms and one reservation. A is proposed first. In the next block the miner abstains on A and proposes B. Both scores start the following sequence at zero.

| Consecutive Litecoin blocks | A | B |
|---|---:|---:|
| Support A twice in two blocks | 2 | 0 |
| Support B once | 1 | 1 |
| Include support for both in one block | 1 | 1 |
| Oppose all | 0 | 0 |
| Support A for 11,515 consecutive blocks | 11,515 | 0 |
| Support A once more | 11,516 | Rejected early |
| Support A for 23,044 more blocks | Approved | Already rejected |

After B's 11,521st voting block, B has zero points and only 34,559 votes left. Request 3 is released then. Requests 1 and 2 stay reserved. Disconnecting just A's approval returns A to 34,559 points. Restoring B and the third reservation requires rolling back through B's earlier rejection as well.

### Cross-chain reorganizations

[LIP005](lip-005.md#cross-chain-reorganizations) gives Litecoin the final say over which vault transactions and votes are on its active chain. Sidechain blocks track the Litecoin block they have processed by hash and height. This one-way reference requires no extra Litecoin transaction.

A sidechain may repeat its last Litecoin reference. Nodes [compare branches](lip-005.md#committed-balances-and-tip-comparisons) by replaying later Litecoin events on a copy. Wallets can show pending changes, but funds become spendable only when a sidechain block processes them. Wallets and miners should refresh the reference before preparing new requests.

During [recovery](implementation.md#status-during-recovery), `getlip007info` reports the validated Litecoin view when available. The `litecoinlag` field counts Litecoin blocks since the selected sidechain's committed reference. Without an eligible branch the RPC returns `eligible=false` and a null sidechain tip, height, reference and lag. Height zero identifies selected genesis. An incompatible active profile returns `reason="unsupported-profile"` and `syncing=false`.

| What changes | How the sidechain responds |
|---|---|
| Litecoin reverses activation, retirement or slot reuse | Restore the previous registration and vote totals. Recheck Vault-ins and Vault-outs under the restored state. |
| Litecoin removes a Vault-in | Reverse its credit, dependent spends and fee rewards. If the Vault-in only loses maturity, keep it pending until eligible again. |
| Litecoin removes votes or reverses an expiry | Restore scores, deadlines, competing bundles and reservations for requests that can still be paid. |
| A branch lacks a request in a bundle | While voting, the branch can compete. Once approved, defer it until the obligation is met or the authorization expires unused. |
| Litecoin removes a payout | Restore the payout and fee to the vault and to the requester's reserved balance. Release the reservation only when the request can no longer be paid. |
| The sidechain changes history while the Litecoin payout survives | Require the replacement branch to account for the paid requests and their fee exactly once. A branch that refunds them is ineligible regardless of its work. |

In the example above, disconnecting only the payout restores both balances from 89.99 to 100 LTC. The 10.01 sidechain LTC remains reserved. If the payout returns on the replacement branch, both balances return to 89.99 LTC.

Suppose a 10 LTC Vault-in just reached 24 confirmations. If a shorter replacement branch leaves it with 23, reverse dependent spends and miner credits, then return 10 LTC to pending Vault-ins. The vault still holds the 10 LTC. Reaching confirmation 24 again makes it eligible for a single credit.

When both chains change, nodes identify the Litecoin fork point and restore each sidechain branch to its surviving parent’s own [committed reference](lip-005.md#when-litecoin-reorganizes). That reference can be older than the fork point. Nodes replay the gap on a copy to compare candidates at the same Litecoin tip. If no branch reconciles, they pause the affected peg and keep the affected funds unavailable until replay restores consistent balances.

During [initial synchronization](lip-005.md#initial-sidechain-synchronization), Litecoin may already contain a payout whose request is in a sidechain block still being downloaded. Nodes continue validating historical blocks at their own references and retain their work. Only branches that account for the payout at the current Litecoin tip can be selected. Wallets can spend only committed, unlocked balances on the selected branch.

## 10. LIP-0009 — Sidechain Proof-of-Work

<a id="10-lip007--sidechain-proof-of-work"></a>

### Independent mining and optional AuxPoW

Version 1 supports native Scrypt or SHA256d. Each registration fixes its algorithm, initial target, limit, spacing and adjustment interval. [Sidechain blocks](lip-007.md#block-format) carry the processed Litecoin hash and height, transaction commitment, miner and fee total. Native miners can produce blocks independently of Litecoin mining activity.

A Scrypt sidechain may also accept [AuxPoW](lip-007.md#optional-litecoin-auxpow). A participating Litecoin miner commits to the sidechain block ID in a candidate coinbase. Sidechain nodes check the parent header, coinbase, Merkle branch and Scrypt work against the same target used by native miners. This proof requires no separate Litecoin transaction or fee. The parent candidate need never appear on Litecoin.

Native Scrypt hashes the full 227-byte sidechain header. Auxiliary work uses the 80-byte parent header. A bad auxiliary proof can be replaced for the same child ID. A valid block earns work and fees only once. Pools must [check the complete stripped coinbase](implementation.md#pool-and-block-template-contract) before combining jobs, since it must fit the auxiliary limit even when all Litecoin messages fit their own budget.

The [mining RPCs](implementation.md#mining-jobs-and-submissions) bind work to both chain tips. Refresh jobs when either changes. After coinbase edits, [verify the final job](implementation.md#final-job-checks) against every requested vote and payout, then check the size of the complete sidechain block including its proof. Get a fresh customized template for any change to the transaction list.

When a solution meets both targets, [submit each block independently](implementation.md#submitting-a-solved-block). If Litecoin advances before the sidechain node receives the proof, the pool can submit the complete solved child even after the job expires. Both proof modes use the target computed from the chosen parent branch.

Both modes share one [difficulty adjustment](lip-007.md#difficulty-adjustment) and earn the same work for the same target. Compare cumulative work only among branches consistent with LIP005 obligations at the same Litecoin tip. [Equal work](lip-007.md#cumulative-work-and-ties) favors the smallest tip ID in raw byte order.

### 1:1 LTC peg and transaction fee rewards

**Sidechain LTC is pegged 1:1 to LTC in the registration’s Hashrate Vault.** Each eligible Vault-in credits the increase in the vault balance exactly once. When a Vault-out settles, the sidechain retires both the payout and its share of the Litecoin transaction fee. There is no block subsidy or inflation on the sidechain.

Under both native PoW and AuxPoW, the sidechain miner receives **100% of the sidechain transaction fees** in each block they mine on the active chain. Users pay from existing sidechain balances, so the transfer leaves the vault balance unchanged. An empty block or a block with no fees earns zero reward. Litecoin's own block subsidy and fee rules remain unchanged.

The fee reward for sidechain height `b` becomes spendable and eligible for a Vault-out in block **`b + 100`**. It counts toward outstanding sidechain LTC while locked. If a reorganization removes a block, sidechain nodes reverse its fee credit. If another miner includes the same transaction on the replacement branch, that miner earns the fee.

### Comparison with Bitcoin Drivechain

| Feature | BIP 301 | LIP-0009 |
|---|---|---|
| Block production | Fee bidding | PoW competition |
| Mining method | Blind merged mining | Independent PoW with optional Litecoin AuxPoW |
| Mainchain payment for block production | Winning producer pays a Bitcoin miner | None required |
| Sidechain fees | Producers can use fee revenue to fund bids | The sidechain miner earns 100% of the block's fees |

### Proposed consensus parameters

These are draft v1 values. The [LIP005 wire format](lip-005.md#version-1-wire-format) and [LIP-0009 rules](lip-007.md#proposed-version-1-rules) specify the checks. Unless stated otherwise, peg timers count Litecoin blocks and start after the triggering block.

| Rule | Proposed value |
|---|---|
| Public deployment | Disabled. [Future signaling proposal](lip-005.md#soft-fork-proposal) uses bit 6 subject to review, 6,048 signals per 8,064 blocks and one locked-in period. |
| Registrations | 256 slots per network, one open lifecycle vote per slot |
| Activation or retirement | 4,033 approvals in 8,064 blocks. Result applies in the next block. |
| Vault-in | 1–16 funding inputs, up to 64 Vault-ins per registration per block, 24 confirmations including the Vault-in block |
| Request admission | Reference at or after the registration's deciding block. Propose from reference + 1 through + 8,064. |
| Bundles per registration | One new per block, up to eight pending, 1–64 requests each (up to 8,183 payload bytes), one authorization |
| Vault-out vote | Score 34,560 within 46,080 blocks (75%), minimum score zero |
| Payout | Approval height + 1 through + 8,064, exact authorized fee |
| Litecoin messages | Up to 8,192 bytes per payload and 65,536 counted coinbase script bytes per block |
| Sidechain block | 227-byte header, up to 4,000,000 bytes including proof, up to 10,000 transactions of at most 100,000 bytes each |
| Work and retarget | `floor(2^256 / (target + 1))` per block. Epoch scaling from ¼ to 4 before rounding and target limits. |
| Auxiliary proof | Scrypt registrations opting in, 80-byte parent header, up to 65,536 stripped coinbase bytes and 32 sibling hashes |
| Reward | 100% of sidechain fees, no subsidy, available at sidechain height + 100 |

### Regtest setup

The [regtest option](implementation.md#regtest-activation) leaves existing test networks unchanged unless explicitly enabled. The [full run](regtest.md#live-test-setup) uses `-lip005height=1` on both Litecoin nodes, advances their clocks together and prepares mature funding before subsidy ends. A separate coinbase funds the [MWEB peg-in at tip 431](regtest.md#first-mweb-block) for the first HogEx at 432. The [boundary checks](regtest.md#count-and-offer-boundaries) exercise both 64-entry limits and vote-dependent admission. Registration proposed at 1 makes 8,065 the earliest possible reference, 8,066 the first Vault-in height and 8,089 the first spend of that Vault-in. The [settlement](regtest.md#settlement-path) and [cancellation](regtest.md#cancellation-path) examples each include a third sidechain block that commits the resulting balances. The [account tests](test_accounts.py) compare signed fees and reward maturity on native and auxiliary branches. The [combined job](regtest.md#combined-mining-job) exercises two proofs for one fee-bearing child. The [integration examples](regtest.md#integration-checks) cover wallet history, pool edits, request handling and isolation across networks and registrations.

### Launch, compatibility and risks

Before launch, test native mining through a full epoch with little fee revenue and with auxiliary miners offline. [LIP-0009](lip-007.md#launch-and-upgrades) provides no subsidy to bootstrap a network. Under LIP005 a sufficiently powerful coalition of Litecoin miners can authorize a Vault-out that violates sidechain rules or censor legitimate requests. Sidechain work alone cannot resolve this risk.

Litecoin Core would enforce the peg locally. Pools can use an optional coordinator to check requests and prepare votes. [MWEB and HogEx](lip-005.md#mweb-and-existing-commitments) keep their existing roles. Peg transactions use transparent inputs and outputs. The Litecoin deployment, individual registration votes and sidechain block production are separate decisions.

The [storage plan](implementation.md#chainstate-and-undo) records vote changes separately from immutable bundle contents. Whenever LIP005 is enabled, v1 requires [full Litecoin validation from genesis](implementation.md#full-historical-validation), including historical script checks. It declines all AssumeUTXO snapshots, even those preceding deployment. Nodes may resume from an already fully validated local chainstate. If the final recovery write fails, stop startup and retry from durable storage before serving any peg state. With LIP005 disabled, ordinary Litecoin behavior continues.

### Glossary

| Term | Meaning in these drafts |
|---|---|
| Registration ID | Identity of a specific proposal on one Litecoin network. It changes when a slot is reused. |
| Hashrate Vault | LTC locked on Litecoin for one registration. Its balance `E` equals outstanding sidechain LTC `S` plus pending Vault-ins `D`. |
| Treasury | The single Litecoin output holding a funded vault’s balance. An empty vault has no treasury output. |
| Vault-in | A transaction that adds LTC to the vault. The sidechain credits the increase 1:1 after 24 Litecoin confirmations. |
| Vault-out | A transfer back to Litecoin. It starts with a sidechain request and settles when the payout for a miner-approved bundle confirms. |
| Outpoint | A transaction ID and output index identifying a particular UTXO. |
| Reservation | Funds locked on the sidechain for the net payout `P` and Litecoin fee `F`. Both remain in `S` until settlement. |
| Bundle | An ordered set of Vault-out requests proposed together for a single vote and payout. |
| Authorization | Temporary permission to settle an approved bundle once against the current treasury. |
| Litecoin reference | The height and hash through which a sidechain block has processed Litecoin events. |
| AuxPoW | Auxiliary proof-of-work using a Litecoin candidate header that commits to a sidechain block. |
| Reorganization | A change of active branch that requires undoing disconnected blocks and replaying their replacements. |

<a id="11-research-option--proof-assisted-withdrawals"></a>

## 11. Research option — proof-assisted Vault-outs

This research option is separate from both [LIP005](lip-005.md) and [LIP-0009](lip-007.md). It would add the following checks to miner voting.

1. A Vault-out bundle identifies the sidechain, the relevant sidechain block hash and the bundle commitment.
2. Litecoin nodes verify evidence that binds the bundle to the sidechain state and establishes authorization, correct amounts and protection against duplicate redemption.
3. Litecoin miners vote on the eligible bundle.
4. A successful challenge during the post-approval period prevents execution.
5. Funds in the vault can be released only after the challenge period ends and all checks pass.

| Component | Original BIP 300 | Proof-assisted alternative |
|---|---|---|
| Vault-out authorization | Miner voting | Validity evidence plus miner voting |
| Sidechain history | Miner assessment | Evidence linking the bundle to the accepted sidechain history |
| Funded slots | Replacement possible | Ordinary replacement prohibited |
| Challenge period | No separate post-approval period | Enforceable post-approval challenge period |
| Voting parameters | 13,150 score / 26,300 blocks | Could reuse LIP005's proposed Vault-out voting parameters |

This option would need its own rule for identifying the accepted sidechain history. Open questions include the choice of validity proofs or fraud proofs, data availability, verification costs, challenge resolution and reorganization handling. The design assumes no fallback to miner voting alone. A higher voting threshold could reduce dishonest approvals while increasing censorship risk. Voting counters would need to accommodate the chosen window.

Retiring or replacing a funded sidechain would have to preserve outstanding vault obligations. Tests would need to cover funded-slot replacement, missing or invalid evidence, mismatched sidechain histories, successful challenges and challenge expiry.

See [LIP005](lip-005.md) for vault requirements and [LIP-0009](lip-007.md) for sidechain mining and fee rewards.
