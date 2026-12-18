# Preparing Litecoin for quantum attacks and AI-assisted cryptanalysis

Research whitepaper • 16 December 2026 • Independent regtest implementation on Litecoin Core 24.x

## Goal and design requirements

**Goal.** Protect owners against forged payments while keeping their LTC easy to spend and recover. A digital signature lets the network check that the owner authorized a payment. If quantum computers or AI-assisted cryptanalysis make one type of signature easy to forge, a second, independent check should still protect the funds.

Consider someone who received LTC years ago and has since replaced their phone. Moving those coins to an address with stronger protection is called migration. The wallet should find the coins, explain why they need to move and show the fee before asking for approval. The owner should still be able to restore a backup and spend the change.

### What an ideal upgrade should deliver

| Requirement | What success would look like |
|---|---|
| Prevent forged payments | Breaking one signature scheme alone cannot authorize a payment. A weaker spending path cannot bypass the remaining protection. |
| Make migration voluntary | The wallet identifies affected coins, explains fees and privacy changes, and asks for approval before moving them. |
| Keep recovery simple | A wallet restores the keys from a backup and finds payments and change. Owners never have to keep a count of the signatures they have made. |
| Keep payments affordable | Small balances remain practical to move. The wallet can estimate the fee before signing, including after a restore. |
| Keep nodes accessible | Ordinary nodes can verify full blocks within a predictable time and memory budget, including during heavy migration. |
| Allow another upgrade | If a replacement scheme loses trust, the owner can still authorize a move to a new one without losing access to funds. |

### How to judge the evidence

These are design goals. The experiments measure transaction size, verification time and whether restored keys can spend test coins. A deployment would also need independent security review, affordable fees under real demand, tests on lower-powered devices and a migration plan for existing wallets.

> **Regtest only.** These rules work only on private test networks. A node without them can accept a payment without checking the new signatures. Never send real LTC to these scripts.

## What could shorten the migration window?

**Quantum key recovery.** Litecoin uses `secp256k1` for ECDSA and Schnorr. A sufficiently capable quantum computer running [Shor's algorithm](https://bips.dev/360/#motivation) could recover a signing key from a visible public key. Moving from ECDSA to Schnorr alone leaves that risk in place.

**AI-assisted cryptanalysis.** On December 5, [OpenAI and Anthropic](https://openai.com/index/joint-statement-recent-advances-cryptography/) reported that researchers testing AI models had found mathematical weaknesses in deployed cryptography. They reported no break of `secp256k1` and said the findings did not affect NIST's post-quantum standards. A future discovery could leave wallets less time to migrate even without a quantum computer.

**Implementation risk.** [AI-assisted software review](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/) can also reveal coding errors. A flaw in a wallet or verifier could affect both schemes. A shared bug that bypasses both checks or exposes both keys could undermine a hybrid even if the mathematics holds.

### What changes when a key becomes public?

| Existing output | Exposure | Consequence for migration |
|---|---|---|
| Bare public key or Taproot | Visible in the output | Move early, while the key still authorizes a reliable transfer. |
| Fresh P2WPKH | A key hash is visible | The spend reveals the key before confirmation. |
| Reused key | An earlier spend may reveal it | Checking only the current address type misses exposure. |
| MWEB coin | Different curve-based construction | Review ownership and value conservation together. |

A key hash can delay disclosure. It leaves a window between broadcasting a payment and confirming it. A migration must finish while the old signature still protects the transfer. No date for a break is assumed.

### What changes on regtest?

A v3 output requires a SHRINCS signature. A v4 output requires the selected post-quantum signature and, in hybrid mode, Schnorr. The v5 test lets identical adjacent inputs share a hybrid proof. All three experiments leave Scrypt mining unchanged.

See [BIP 360 on key exposure](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), [Litecoin's MWEB analysis](../mweb/quantum_resistance.md) and [NIST's post-quantum program](https://csrc.nist.gov/projects/post-quantum-cryptography).

## If one signature scheme fails

A hybrid payment requires two signatures. One uses Schnorr, which Litecoin supports today. The other uses a post-quantum scheme. When the sender creates the payment, the output fixes the scheme and both public keys. The [v4 verifier](../../src/script/regtest_pq.cpp) checks both signatures over the same payment. The owner cannot choose a weaker signing method at spend time.

### What would still protect the coins?

| Scenario | Remaining requirement | What the owner needs |
|---|---|---|
| Quantum key recovery defeats Schnorr | A valid post-quantum signature | Both signers to move into an output that no longer depends on the curve. |
| New research weakens the post-quantum scheme | A valid Schnorr signature | Both signers to move into a replacement while Schnorr still protects the funds. |
| A backup exposes both keys | Neither signature distinguishes the owner from a thief | A recovery plan that protects the backup itself. |
| The owner loses one key | The two-signature rule still applies | A tested backup that recreates both original keys. |

**Limits.** The first two cases assume the other scheme remains secure, the remaining key stays private and every upgraded node enforces both checks. If both schemes fail, the hybrid no longer protects the funds.

### How a wallet could prepare

**Before migration.** Identify exposed keys, test a restore on another device and check whether both signers can authorize a fresh payment. Confirm that the wallet can also find change.

**During migration.** After a consensus upgrade, show the user the fee and privacy impact of moving coins. The old spending rule still protects the funds until the transfer confirms. An upgrade alone leaves existing outputs unchanged.

**If a scheme loses trust.** Keep both signers available until the replacement payment settles. Removing support too early could prevent the owner from spending. Test that transition with new backups and independently implemented wallets. This ability to change algorithms is part of [cryptographic agility](https://csrc.nist.gov/Projects/crypto-agility).

> This study tests signature checks, payment costs and recovery on regtest. It offers no proof of cryptographic security. No mainnet deployment is proposed.

## What the experiments show

We tested a spending rule that requires both a traditional Schnorr signature and a post-quantum signature. To measure the cost of adding Schnorr, we also measured payments using the post-quantum signature alone.

We confirmed 19 regtest transactions using ML-DSA-44, padded Falcon-512 and SQIsign Level I, alone and with Schnorr. We repeated four SHRINCS spends to compare the cost of keeping a signing counter with the cost of recovering without it. A second node checked the new block with an empty mempool.

### Single-payment comparisons

The table shows each scheme on its own. A virtual byte (vB) measures how much block space a payment uses for fee calculations. A signing counter records how many one-time signing keys a wallet has already used.

| One input and one output | Weight-based size | Interpretation |
|---|---|---|
| ML-DSA-44 | 1,030 vB | Standardized reference with the fastest key generation of the new schemes. |
| Falcon-512 | 488 vB | Smallest counter-free payment under the tested fee policy. |
| SQIsign Level I | 167 vB | Smallest by weight and the slowest to verify on this host. |
| SHRINCS | 245 or 1,552 vB | The minimum needs state. The larger path works without a counter. |

**Hybrid cost.** Requiring both signatures added 98 weight units, or 24 vB after rounding in these single-input examples. A valid signature from either scheme alone cannot authorize a hybrid spend.

**Recovery.** Requiring two signatures means a restored wallet must recover both keys. Three signers reproduced 8,192 Falcon hybrid keys across 128 public backups. Two nodes confirmed 24,576 distinct payments. Stock Go recovered none of the keys. A separate pure Go implementation matched all of them after reproducing the reference sampling, solver and rounding behavior.

**Migration.** The Falcon hybrid used 512 vB versus 1,054 vB for ML-DSA-44 with Schnorr. Sharing a proof across eight identical scripts reduced the Falcon spend from 3,720 to 801 vB. Distinct scripts saved nothing. The external wallet recovered an interrupted migration after a reorganization.

**Hardware wallets.** In Cortex-M4 emulation, the Falcon hybrid used 25,484 bytes of RAM to review and sign a payment. Sections 37–39 cover recovery, memory and approval. Physical devices remain untested.

## SHRINCS and its two signing modes

![A transfer into a 32-byte key commitment and its two spending paths](figures/migration.svg)

**Figure 1.** Only the first transfer uses the original coin's spending condition. The new output commits to both signing modes. The recipient can choose a mode later without asking the sender for a different address.

### Structure of the public key

The [BIP 363 draft](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) encodes a 16-byte public seed, a 16-byte stateless root and a 16-byte stateful root. Both signing modes bind the other root. Revealing one public key lets a node verify either path against a single output commitment.

The stateful path uses a Winternitz one-time signature and an authentication path through a variable-depth Merkle tree. Its size increases with depth. A short proof is easiest when a wallet uses fresh keys and signs infrequently with each key.

The stateless path uses a forest of small hash trees and a five-layer hypertree. Its parameters differ from the standardized SLH-DSA parameter sets. SHRINCS targets NIST category 1. It is an experimental proposal without NIST approval.

> **Critical assumption.** Nodes cannot tell whether a signer used a one-time key for a different, unpublished transaction. The wallet must keep this promise even when nothing appears on the blockchain.

## The SHRINCS v3 spending rule

**Network boundary.** Only a node started with both `-regtest` and `-regtestshrincs=1` applies this rule. Use a fresh data directory and matching peers. The option selects a consensus rule for that chain from the start. Changing the option does not revalidate a previously accepted history.

### Encoding

| Field | Encoding |
|---|---|
| Witness program | Native version 3, 32 bytes. Script bytes are `53 20` followed by the commitment. |
| Commitment | Tagged SHA-256 of the raw 48-byte public key, using `Litecoin/Regtest/SHRINCS/Key`. |
| Witness | Exactly two items in order, raw signature then raw public key. No annex, algorithm prefix or trailing hash-type byte. |
| Message | Tagged SHA-256 of the 32-byte default Taproot key-path digest, using `Litecoin/Regtest/SHRINCS/Spend`. |
| Verification | Draft BIP 363 with an empty context. A malformed length, key mismatch or failed verification rejects the spend. |

The [revised encoding](https://github.com/bitcoin/bips/commit/c2072ddc295d5d7cc366c207304dd8db242b40d1) caps the leaf index at four bytes on the wire and keeps eight bytes in the hash input. Two nodes confirmed depths 32, 33, 64, 65 and 255. The first node rejected obsolete padding above depth 32. Use a fresh chain when switching revisions.

For a tag T, the prefix is SHA256(T) concatenated with itself. Hash the prefix followed by the raw payload. The inner digest uses [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) with epoch zero, `SIGHASH_DEFAULT`, no annex and no script extension. It covers version, lock time, base-chain outpoints, spent amounts and scripts, sequences, input index and all base-chain outputs. It provides no independent authentication of MWEB kernels.

### Why a dedicated version?

The experiment uses the existing [Bech32m encoding](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) and a private choice of version 3 to keep the rule distinct from the version 2 proposal in BIP 360. This choice reserves no version on Litecoin. Wrapped programs, other lengths and other versions retain their existing handling. There is no classical key path to bypass the hash-based check.

Policy accepts the recognized input only under the experiment and charges 32 signature-operation units. Block validation separately enforces the witness rule. The [interpreter](../../src/script/interpreter.cpp) and [verifier](../../src/crypto/shrincs.cpp) are the executable definitions.

## Six stateless spending conditions

This spending rule applies only to native witness v4 with a 32-byte program, encoded as `54 20` followed by the commitment. It requires a build with `--enable-regtest-pq` and a node started with `-regtest -regtestpq=1`. The same flag now enables the separate v5 test in section 23.

![Two signatures on the same spend](figures/pq-hybrid.svg)

**Figure 2.** A hybrid output commits to both public keys. Its owner must supply both signatures. Removing the Schnorr items or changing the mode cannot turn it into a standalone spend.

| Suite byte, hex | Algorithm | Public key | Signature |
|---|---|---|---|
| 01 or 81 | ML-DSA-44 | 1,312 B | 2,420 B |
| 02 or 82 | Falcon-padded-512 | 897 B | 666 B |
| 03 or 83 | SQIsign-p324-3 | 83 B | 200 B |

The high bit selects hybrid mode. The witness contains the PQ signature and a suite byte prefixed to the PQ key. Hybrids append a 64-byte [BIP 340](https://bips.dev/340/) signature and a 32-byte x-only public key. The [verifier](../../src/script/regtest_pq.cpp) rejects other suites, lengths and item counts.

The key tag `Litecoin/Regtest/PQ/Key` hashes the suite byte, PQ key and optional x-only key in order. The spend tag `Litecoin/Regtest/PQ/Spend` hashes that commitment followed by the default BIP 341 digest. Both algorithms sign the same 32 bytes. No annex, wrapping or alternative hash type is defined.

## What a single payment costs

![Weight and relay sizes for eight signature choices](figures/pq-space.svg)

**Figure 3.** All outputs have a 34-byte script. The dark bars show the size calculated from weight. The extra pale blue segments show how the chosen validation budget raises the mempool fee estimate for SQIsign.

### Where the extra bytes go

A standalone witness contains two items. Adding a Schnorr signature and key adds 64 and 32 bytes, plus one length byte each. The item count still takes one byte. A 98 WU increase adds 24.5 vB before rounding. For these six transactions, the rounded difference was 24 vB.

### Why the smallest payment can cost more

This experiment assigns 32 signature-operation units per ML-DSA or Falcon input and 256 per SQIsign input, plus one for Schnorr. The node takes the larger of transaction weight and 20 times the operation count, divides by four and rounds up. A 665 WU SQIsign spend therefore occupies 167 vB by weight and has a 1,280 vB relay estimate.

> These charges are research choices. They are adjustable and do not predict mainnet fees. The experiment paid a fixed 20,000 litoshi per transaction. With a charge of 32 units, the same SQIsign spend would be priced at 167 vB.

## Multiple inputs and batched payouts

Each row shows confirmed transaction sizes in weight-based virtual bytes. The two-input case spends two distinct coins. The last column sends ten payments plus change from a single input. All destinations use 34-byte scripts.

| Mode | One input | Two inputs | Batch of ten |
|---|---|---|---|
| ML-DSA-44 | 1,030 | 2,006 | 1,460 |
| ML-DSA-44 + Schnorr | 1,054 | 2,055 | 1,484 |
| Falcon-512 | 488 | 921 | 918 |
| Falcon-512 + Schnorr | 512 | 970 | 942 |
| SQIsign I | 167 | 279 | 597 |
| SQIsign I + Schnorr | 191 | 328 | 621 |
| SHRINCS depth 1 | 245 | 436 | 675 |
| SHRINCS stateless | 1,552 | — | — |

### What batching changes

One Falcon hybrid payment occupied 512 vB. Sharing the same input across ten payments and a change output brought that to 94.2 vB per recipient. For the ML-DSA hybrid the corresponding figure was 148.4 vB. Each additional input must provide its own authorization.

For SQIsign with Schnorr the batch occupied 621 vB, or 62.1 vB per recipient. With the experimental charge the node priced it at 1,285 vB, or 128.5 per recipient. Batching may link recipients publicly.

### Combining all six modes

A six-input transaction spent one coin from every new mode and paid one output. It used 11,791 raw bytes and 12,688 WU. Its 643 signature-operation units produced a relay estimate of 3,215 vB against 3,172 vB by weight. The [19 measured spends](figures/pq-spends.csv) include both sizes and every input and output count.

## Key generation and signing

**What a wallet has to do.** A standalone signer generates one key pair. A hybrid signer also creates a fresh secp256k1 key and derives its x-only public key. Both sign the same transaction digest. Core's Schnorr signing routine also checks its own signature.

| Mode | Keygen, µs | Sign, µs | Verify, µs |
|---|---|---|---|
| ML-DSA-44 | 215.000 | 422.966 | 81.971 |
| ML-DSA-44 + Schnorr | 374.100 | 497.734 | 121.693 |
| Falcon-512 | 7,574.250 | 482.219 | 41.731 |
| Falcon-512 + Schnorr | 8,036.350 | 667.281 | 82.668 |
| SQIsign I | 17,292.400 | 48,392.500 | 6,763.200 |
| SQIsign I + Schnorr | 17,248.050 | 49,348.600 | 6,520.000 |

### How to read the table

Values are medians of 21 batch means, with one warmup batch omitted. Each batch measured key generation, signing or verification separately. For those three operations the counts per batch were 32, 32 and 256 for ML-DSA, 2, 16 and 256 for Falcon, and 2, 1 and 4 for SQIsign. The [raw observations](figures/pq-batches.csv) and [full ranges](figures/pq-summary.csv) accompany the paper.

The benchmark used a single thread on a Xeon E3-1245 v5 under Windows 11. Core used GCC 16.2.0 at `-O1`, automatic SHA-256 dispatch and libsecp256k1. [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.17.0) used a Release build with its own hash routines. The build enabled Falcon AVX2 and used the portable ML-DSA and SQIsign implementations.

### A cost that the transaction size misses

Falcon verified quickly, while key generation took about 35 times as long as ML-DSA in this build. A wallet that precomputes many fresh addresses should measure that cost separately. These timings exclude wallet storage, backup, network I/O and hardware devices.

## Verifying the same kind of message

![Verification medians and observed ranges on the same machine](figures/pq-times.svg)

**Figure 4.** All nine verification cases ran in the same executable. A check uses a fixed valid signature on a 32-byte message. A hybrid check verifies both signatures. The benchmark excludes witness parsing, commitment construction and transaction hashing.

### Comparing the results with SHRINCS

The SHRINCS medians were 55.832 µs at depth one, 59.619 µs at depth nine and 351.936 µs for stateless verification. The first two cases used 256 checks per batch and the last used 64. SHRINCS signing still uses an external Python reference, so only native verification is compared across all four schemes.

Standalone Falcon verified in 41.731 µs. Its hybrid took 82.668 µs, close to the 81.971 µs observed for ML-DSA alone. SQIsign took about 6.5 to 6.8 milliseconds. The two SQIsign ranges overlap. The lower median for the hybrid provides no evidence that adding work makes verification faster.

> The data describes one host, compiler and provider configuration. Warm-cache signature checks cannot predict propagation time, full-block validation or initial synchronization on lower-power nodes.

## Checking the weight model

![Modeled weight and virtual size by signature algorithm](figures/spend-size.svg)

**Figure 5.** All rows use one input and one output. The P2WPKH output has a 22-byte script, all others have 34. Taproot carries its key in the previous output. SQIsign, Falcon and ML-DSA include a one-byte key type. The dedicated SHRINCS version omits it. This model covers standalone signatures. All six v4 weights in the new measurements match it after adding 98 WU for each hybrid input.

### Where the ninefold estimate comes from

The [Litecoin v0.21.5.8 experiment by AMA-CSharp-Code](https://github.com/litecoin-project/litecoin/issues/1104#issuecomment-7499403569) uses a 1,312-byte ML-DSA-44 public key and 2,420-byte signature. Including lengths and the type byte gives 4,118 weight units (WU), or 1,030 vB. Relative to Taproot, that is 9.28 times the virtual size. It is specific to this transaction shape and encoding.

For the compact example, the stripped transaction is 94 bytes. Add two marker and flag bytes, a witness count, three signature-length bytes, 548 signature bytes, one key-length byte and 48 key bytes. The result is **697 raw bytes**. Under [SegWit accounting](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki), weight is 4 × 94 + 603 = 979 WU. Divide by four and round up to get 245 vB. Nodes still transmit and initially validate the full witness.

## Batching with compact SHRINCS

![Virtual bytes per payment for a shared input and one input per payment](figures/batching.svg)

**Figure 6.** A payment service paying ten recipients from one input plus change needs 67.5 vB per recipient. Funding the same payments from ten inputs needs 239.6 vB per recipient. All signatures in this model take the shortest path.

### A cost model for wallet authors

For fewer than 253 inputs and outputs, let I count inputs and O count all outputs, including change. If every output is 34 script bytes and each signature has length S, the stripped transaction has 10 + 41I + 43O bytes. Additional witness bytes equal 2 + I × (S + 53). For mixed depths, sum each input's contribution separately.

| Signed case | Bytes on wire | Weight | Fee size |
|---|---|---|---|
| One compact input, one output | 697 | 979 WU | 245 vB |
| One recovery input, one output | 5,926 | 6,208 WU | 1,552 vB |
| Two compact inputs, one output | 1,339 | 1,744 WU | 436 vB |
| One compact input, eleven outputs | 1,127 | 2,699 WU | 675 vB |

Batching shares a payment's overhead. Each input still needs its own signature. Combining unrelated payments also links recipients publicly. Wallets should make that privacy cost visible and avoid automatic consolidation across accounts. A deeper witness discount would reduce the fee size while leaving the bytes on the network unchanged.

## Earlier SHRINCS benchmark

![Timing observations for three signature sizes, including medians and ranges](figures/verification.svg)

**Figure 7.** Each bar shows the median of 21 batch means, with whiskers spanning their range. The three medians are 108.537, 112.582 and 676.762 microseconds. The recovery path took about 6.2 times as long as the shortest path on this host.

### Measurement protocol

An earlier run used Windows 11, an Intel Xeon E3-1245 v5 at 3.50 GHz, MSVC 19.52.37032, C++17 and `/O2`. Litecoin selected its standard SHA-256 implementation. Each case used a fixed valid vector with a 32-byte message. After 100 warmups, a steady clock measured 21 consecutive batches. [All 63 observations](figures/verification.csv) are preserved.

Keep these historical values separate from the GCC comparison. Timing covers the C++ verifier only. Warm caches, repeated inputs, this compiler and this processor limit generalization. The experiment excludes signing, disk access, transaction digest construction, script dispatch, networking and block propagation. It does not estimate whole-node throughput.

### A provisional limit

At 32 units per input, the existing 80,000-unit block budget allows at most 2,500 such inputs before other operations. Recovery transactions hit the weight bound sooner. Even ignoring the coinbase, only 644 of the 6,208 WU examples fit in four million WU. Real blocks have additional costs. Revisit pricing with full-block trials, including mixed modes, on slower hardware.

## Keeping the wallet recoverable

**For compact SHRINCS the counter belongs to the signer.** A chain rescan cannot discover a canceled payment, an abandoned fee replacement or a partially signed transaction that never left a device. All of these can consume one-time keys. The following design requirements apply to a future production wallet. The recovery experiment uses a disposable journal and a separate test record to detect a rollback.

### A wallet state machine

| Event | Required action |
|---|---|
| First use | Back up the seed, derivation information, tree shape and any pruning parameters. Check that the restored commitment matches. |
| Sign or change a fee | Reserve a fresh leaf exclusively. Advance and durably commit the counter before computing the signature. |
| Crash after reservation | Leave the reserved leaf consumed. Losing capacity is preferable to signing twice with one leaf. |
| Restore, rollback or conflicting devices | Disable stateful signing for that key. Use the stateless path with the original parameters and rotate into a fresh output. |
| Lost seed or missing parameters | Stop. Stateless signing cannot reconstruct missing secrets or guess an unknown tree configuration. |

### Restoring two copies of a wallet

The stateless v4 signatures need no one-time state. A portable wallet still needs common seed derivation rules, address discovery and backup of the selected suite. Hybrid recovery must reconstruct both keys. Test restores in two independent wallets before relying on this property.

### What the user should see

After any future activation, a capable wallet could generate fresh receiving addresses, return change automatically and offer a single migration review showing the amount, privacy impact and fee. Existing payees could still receive supported legacy payments while the sender moves their own change. A backup restore should show the larger fee before signing. It must never silently select an unprotected spending path.

### A cost that can surprise small holders

At a hypothetical ten litoshi per vB, an isolated 245 vB payment costs 2,450 litoshi. The recovery version costs 15,520. That difference can make a small coin uneconomic to recover. This branch retains the generic dust policy. A production wallet needs explicit recovery-cost estimates and safeguards for small outputs.

The [reference specification](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363.md) governs counter safety and per-key usage limits. Multiple independent copies of a seed must never allocate leaves concurrently without a shared, rollback-resistant mechanism.

## Migration across the MWEB boundary

Litecoin's optional MimbleWimble Extension Block (MWEB) adds a separate migration problem. A peg-out turns a withdrawal from MWEB into a transparent base-chain output. That destination can carry the experimental commitment. A payment that stays inside MWEB continues to use its existing cryptography.

### Earlier SHRINCS wallet demonstration

The earlier wallet-enabled v3 demonstration did not exercise v4 inputs.

**Change.** An ordinary descriptor wallet pays a standard recipient and sets a fresh experimental address as the change destination. An external signer creates a compact signature for the change. A second node mines the payment. The wallet can route funds to this script without understanding how to manage the new secret key.

**Withdrawal.** A second wallet receives MWEB funds, then withdraws them to another fresh commitment. The demonstration finds the output in the HogEx transaction that connects the base chain and MWEB. It regenerates the key from the seed and tree shape and deliberately supplies no state counter to the signer.

**Maturity.** The node rejects an immediate spend. For a peg-out mined at height H, five additional blocks allow admission for inclusion at H + 6. The test confirms the stateless spend on the peer. Both demonstrations end at conventional Taproot addresses to exercise compatibility. The resulting balances again depend on elliptic-curve signatures.

### What remains inside MWEB

| Component | Further work |
|---|---|
| Inputs, outputs and kernels | Specify new ownership proofs and authorization rules. |
| Commitments and balance | Demonstrate conservation of value across old and new commitments. |
| Range proofs and privacy | Review soundness, information leakage and the cost of new proofs. |
| Peg-ins and peg-outs | Coordinate activation, old wallets, maturity and reorganization behavior. |

Litecoin's [MWEB design note](../mweb/quantum_resistance.md) describes switch commitments and a possible stricter proof for old coins. That is a starting point for the binding problem. It cannot by itself authorize a post-quantum payment or establish the safety of a migration. A transparent withdrawal also changes privacy. Users should opt in explicitly. See [LIP 4](https://github.com/litecoin-project/lips/blob/master/lip-0004.mediawiki).

## Cryptographic maturity and Bitcoin research

**How mature are the candidates?** AI-assisted cryptanalysis could change confidence in a scheme. The benchmark measures the cost of checking signatures. Cryptographers must assess each scheme and parameter set separately.

| Candidate | Public key + signature | Decision for this experiment |
|---|---|---|
| SHRINCS | 48 + 548 to 5,777 B | Test both paths. Compact mode requires durable state. |
| ML-DSA-44 | 1,312 + 2,420 B | Strong comparison point. Standardized, stateless, category 2. |
| Falcon-512 padded | 897 + 666 B | Attractive size. Evaluate signing complexity and device support separately. |
| SQIsign level I | 83 + 200 B | Smallest witness. Highest measured verification time. |

[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specifies ML-DSA. The tested [padded Falcon](https://github.com/open-quantum-safe/liboqs/blob/0.17.0/docs/algorithms/sig/falcon.md) precedes final FN-DSA standardization. The [NIST team](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/7z-y5qp-W2Y/m/a11CmUsuBQAJ) is still working on its signing procedure. [SQIsign](https://sqisign.org/) entered [NIST's third round](https://csrc.nist.gov/news/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc). The SHRINCS draft is experimental.

### Three decisions in the Bitcoin discussion

**Hide keys.** [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) proposes Pay-to-Merkle-Root, removing Taproot's exposed key path. This can reduce long-term exposure. A script that discloses an ordinary public key when spent still faces risk during confirmation.

**Choose signatures.** A [December 2026 design discussion](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) explores SHRINCS, hybrid checks and P-521 in different script leaves. P-521 is still an elliptic curve. Requiring both proofs differs from allowing either proof. An independent curve-only route preserves that route's risks while it remains available.

**Decide what happens to old coins.** [BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) explores a migration and retirement policy. Restricting the spending of dormant balances is a separate governance choice. These discussions and the [researchers' prioritization statement](https://delvingbitcoin.org/t/joint-statement-on-post-quantum-signature-prioritization/3166) confer no deployment authority on either network.

## How five projects handle migration

**Where does the spending rule live?** Algorand, TRON and Sui can change the keys authorized for an account. In our Litecoin experiment each unspent output already commits to its spending rule. A wallet must spend the old output and create a new one to change that rule.

| Project and scope | What changes for the owner | What Litecoin can learn |
|---|---|---|
| [Tidecoin](https://tidecoin.org/wallet) · Mainnet | Native Falcon-512 signatures protect ordinary payments. Its [wallet design](https://github.com/tidecoin/tidecoin/blob/aa8248c386e4bbc82fc7012d60d6f7b0927cffbf/doc/design/pqhd.md) specifies how to regenerate keys. | Check that a restore also finds old payments and change. |
| [Algorand](https://github.com/algorand/go-algorand/releases/tag/v5.0.0-stable) · Mainnet, opt-in | A holder can [rekey an account](https://dev.algorand.co/concepts/accounts/post-quantum/) to deterministic Falcon-1024 and keep the public address and assets. | Show the current signing rule even when the displayed address stays the same. |
| [TRON](https://github.com/tron-nile-testnet/nile-testnet/pull/59) · Nile testnet | [TIP-899](https://github.com/tronprotocol/tips/issues/899) describes changing permissions so that a payment requires a post-quantum signer. [Nile proposal 20628](https://nile.tronscan.org/#/proposal/20628) enabled FN-DSA-512. | Check every permitted set of signatures. A classical signer alone must never suffice for a hybrid payment. |
| [Sui](https://www.sui.io/blog/post-quantum-signatures-mainnet) · Mainnet, opt-in | [Address aliases](https://www.docs.sui.io/develop/transactions/transaction-auth/post-quantum-signatures) let an ML-DSA-65 key sign for an existing address. An owner can also require a two-of-two hybrid. | Confirm that the new signer works and that no old key can still authorize a payment by itself. |
| [Quip](https://github.com/QuipNetwork/ethereum-sdk/blob/e33e2b1b002a5a24ca1ebb14d21b15db6591cd1e/DEPLOYMENTS.md) · Smart accounts | On Ethereum and Base, a [Quip wallet](https://github.com/QuipNetwork/ethereum-sdk/blob/e33e2b1b002a5a24ca1ebb14d21b15db6591cd1e/INVARIANTS.md) checks owner ECDSA and stateful SHRINCS signatures for normal user operations. | Explain which balance the wallet protects and how backup recovery works. |

The [CertiK tracker](https://www.certik.com/post-quantum) helped identify these examples. The links above point to the projects' own records. Algorand uses a deterministic Falcon variant. Our Litecoin profile fixes key generation and retains randomized signing. Neither the name Falcon nor the parameter size establishes compatibility.

### When is migration complete?

**Algorand.** Under [consensus v42](https://github.com/algorand/go-algorand/blob/v5.0.0-stable/protocol/consensus.go), rekeying changes the account's spending authority. Closing the account clears that choice. Funding the old address again restores the original authority. A wallet should recheck the account before displaying it as protected.

**Sui and TRON.** Adding a new key can leave the old key authorized. Sui's guide tests the new signer before removing the old alias. TRON's example changes the signing threshold so no combination of classical keys is sufficient. A wallet should check what the network will accept after the change.

> This review covers published designs and deployment records as of 12 December 2026. We did not run these networks or benchmark them against Litecoin. Quip's checks apply to its smart account. The underlying chains keep their own transaction rules.

## What a wallet must remember

Two wallets can agree on the signature algorithm and still disagree on which coins a backup controls. The distinction matters when a quantum advance or AI-assisted cryptanalysis leaves little time to change wallets.

### Tidecoin separates key generation from discovery

[Tidecoin's PQHD v1](https://github.com/tidecoin/tidecoin/blob/aa8248c386e4bbc82fc7012d60d6f7b0927cffbf/doc/design/pqhd.md) specifies a hardened derivation path, a 48-byte input for Falcon and how to retry key generation. Its [tests](https://github.com/tidecoin/tidecoin/blob/aa8248c386e4bbc82fc7012d60d6f7b0927cffbf/src/test/pqhd_keygen_tests.cpp) cover fixed vectors, receive and change branches, and retry behavior. The retry index starts over for each key. Users have no signing counter to preserve for Falcon.

A seed import restores key material. Section 12.4 of the design also calls for the historical wallet descriptors, the ranges of addresses to search and a scan of the relevant blocks. A descriptor records how the wallet constructed those addresses. The wallet can miss funds if it searches only the latest set.

**Implication for Litecoin.** Each of our three Falcon implementations reproduced all 8,192 keys at known paths. We supplied the paths. A full recovery test would give a replacement wallet only the proposed backup and ask it to find every payment. Matching Tidecoin's seed length alone gives no basis for assuming compatible keys.

### Quip separates signing from settlement

Quip's [signing library](https://github.com/QuipNetwork/ethereum-sdk/blob/e33e2b1b002a5a24ca1ebb14d21b15db6591cd1e/src/v1/shrincs/leafReservation.ts) reserves a one-time signing key, called a leaf, within a running client. The [wallet contract rules](https://github.com/QuipNetwork/ethereum-sdk/blob/e33e2b1b002a5a24ca1ebb14d21b15db6591cd1e/INVARIANTS.md) record leaves used or revoked on-chain. Quip also provides a stateless recovery path that installs fresh keys. The owner still needs the recovery material.

A signature can exist even if no transaction confirms. A blockchain scan cannot reconstruct every reservation made before a device failed. In our Litecoin test the replacement signer explicitly selected the larger stateless payment. A production wallet would need to make that decision automatically and remember it after a restart.

### Proposed tests for a Litecoin wallet

| Scenario | What the test should demonstrate |
|---|---|
| Restore on a second device | Find old payments and change across gaps and prior wallet settings, then spend them. Report an incomplete scan explicitly. |
| Replace a signing scheme | Confirm the transfer, verify the new payment rule and report any funds left behind under the old rule. |
| Restart after interrupted signing | Preserve the decision to stop compact signing and show the recovery fee before the owner confirms. |

## What changed after deployment?

A new signature can work in a node while older wallet and testing software still assumes that a key is small, reusable or the only way to spend. Four networks illustrate where those assumptions matter.

| Network | What owners can use | Operational constraint |
|---|---|---|
| [QRL](https://docs.theqrl.org/build/fundamentals/ots-keys/) | XMSS uses one-time signing indices. A default height-10 tree provides 1,024 indices. | Two wallet windows can try to select the same index. [Wallet change 589](https://github.com/theQRL/qrl-wallet/pull/589) reserves indices across windows and remembers signed indices locally. |
| [NEAR](https://docs.near.org/protocol/accounts-contracts/access-keys) | Protocol 85 added ML-DSA-65 access keys. [NEP-645](https://github.com/near/NEPs/blob/master/neps/nep-0645.md) stores a 32-byte key hash. Signatures still take 3,309 bytes. | An existing classical full-access key can still authorize spending. A [forknet report](https://github.com/near/nearcore/issues/16222) also describes a traffic replay tool stopping on the new keys. |
| [Nervos CKB](https://docs.nervos.org/docs/ckb-features/native-quantum-resistance) | Owners can move assets into cells protected by a SPHINCS+ lock. Signature sizes range from 7,856 to 49,856 bytes. | Inputs with the same lock script can share a witness. Independent keys generally need separate proofs. Litecoin's experimental v4 checks each input. |
| [Stellar](https://stellar.org/quantum-readiness) | Protocol 30 lets smart contracts verify [ML-DSA-44, 65 and 87](https://github.com/stellar/rs-soroban-env/pull/1737). | Stellar targets classic account signers in Q1 2027. The plan leaves the decision to retire Ed25519 open. |

### Which fixes have shipped?

QRL merged the wallet change on 2 December. The [latest tagged release](https://github.com/theQRL/qrl-wallet/releases/tag/v1.9.3) at review time predates that merge. NEAR's open report concerns a testing tool. It provides no evidence of a mainnet halt or a break in ML-DSA.

### Two details to put in the recovery test

**Wallet initialization.** A [Tidecoin fix](https://github.com/tidecoin/tidecoin/commit/ebcbd5b4601153b6439b803393eba7c583746a5f) defers creation of missing descriptors until unlock and rolls back setup on encryption failure. A wallet should distinguish an incomplete restore from an empty balance.

**Derivation rules.** A [Cosmos SDK issue](https://github.com/cosmos/cosmos-sdk/issues/26871) describes ambiguity when classical and ML-DSA-65 keys share a derivation path. A [proposal to separate the paths](https://github.com/cosmos/cosmos-sdk/pull/26872) remains under review. Individual networks decide when to adopt SDK changes.

> Project records checked on 14 December 2026. We ran only the Litecoin experiments. These cases motivate keeping signing state out of the user's hands and recording which keys a restore must search.

## Why a restored wallet can miss payments

A wallet can reproduce every key and still understate the balance. We tested this by funding two sets of Litecoin outputs with deliberately large gaps. Each output required Schnorr and either ML-DSA-44 or padded Falcon-512.

### What the second signer knew

The first signer exited. A new process received a random test seed, the regtest network and derivation version, the two schemes, receive and change branches, and a range of 256 indices per branch. It derived 1,024 scripts without an address list, transaction IDs or a balance. Both processes used different builds of liboqs 0.17.0.

![A 20-address gap found two or four outputs. The full range found all 16.](figures/pq-discovery.svg)

**Figure 8.** Both runs produced the same [counts](figures/pq-discovery.csv). Fixed ranges start at zero. The last two rows replay a rule that stops after 20 consecutive unused indices on each branch. The results describe this deliberately sparse fixture.

### Why looking at history helped

The wallet had spent the payment to receive index 1. Looking only at unspent outputs made indices 1 through 20 appear unused. Looking through the blocks showed activity at index 1, so the search reached index 21. The next gap still hid index 64 and both high change addresses.

The complete search found **16 outputs worth 29.9996 test LTC on 14 scripts**. Two scripts each received two payments. Counting by transaction ID and output number preserved both payments to each script.

> A wallet should record its derivation rules and issued ranges automatically. If that information is stale, show the range checked and offer to search farther. A complete search within the recorded range says nothing about addresses beyond it.

## Moving between signing schemes

The [migration test](../../contrib/ltc-shrincs/discovery.py) starts with one Taproot coin. It moves the value into 16 hybrid outputs, makes two payments with change, closes the original signer and restores the remaining funds. We then change both the backup and the post-quantum algorithm.

| Transaction | Inputs to outputs | Virtual bytes per transaction |
|---|---|---|
| Fund both hybrid schemes from Taproot | 1 to 16 | 756 |
| Spend with change | 1 to 2 | 1,097 from ML-DSA and 555 from Falcon |
| Move ML-DSA funds to new Falcon keys | 8 to 1 | 8,058 |
| Move Falcon funds to new ML-DSA keys | 8 to 1 | 3,720 |
| Spend each new hybrid output to a test payee | 1 to 1 | 1,054 from ML-DSA and 512 from Falcon |
| Pay the old Taproot address, then move that deposit to ML-DSA | 1 to 1 each | 111 for each of two transactions |

### What sets the size?

The inputs determine which signatures the owner must supply. Both hybrid destinations have a 34-byte script. Moving out of ML-DSA took 2.17 times as many virtual bytes as the reverse move. Two payments to the same script still needed separate witnesses. The following experiment tests a separate v5 rule for this case.

### What happens to an old address?

After the new keys proved they could spend, the test payee sent a payment to the original Taproot address. Both hybrid scans returned zero. A separate scan of the old script found the deposit. The original key was still available, so the test moved it into a fresh ML-DSA hybrid output.

**Wallet implication.** Keep watching old addresses after a sweep and warn the owner about new exposure. A payment remains subject to its original rule until it moves. The test payee used ordinary Taproot, so the payment to that payee had classical protection.

> Two runs with fresh backups each confirmed nine transactions on two Windows regtest nodes. Fees were fixed and blocks mined on demand. These measurements establish transaction size and spendability. They cannot predict fees, confirmation time or success against an attacker who already has the old key.

## Sharing one proof across several inputs

A payment service can receive several deposits under the same spending rule. With v4 it must supply both public keys and both signatures for every deposit it spends. Our [v5 experiment](../../src/script/interpreter.cpp) allows one hybrid proof for a consecutive run of inputs locked to exactly the same script.

### How the node determines who must sign

| Ordered inputs | Full proofs | What the verifier requires |
|---|---|---|
| A A A A | 1 | The first input carries a proof for A. The other three carry empty witnesses. |
| A A B B | 2 | The first A and first B each carry their own proof. |
| A B A B | 4 | Every input starts a new run, even though only two scripts appear. |
| A B C D | 4 | Each script requires a separate proof. |

A letter stands for the entire previous output script. Sharing a signature algorithm or even one of the two public keys is insufficient. A wallet can sort compatible inputs before requesting signatures. Changing the order afterward invalidates the signed message.

### What the signatures authorize

A native v5 program commits to the suite and both public keys under a new hash tag. The first input of each run supplies the PQ signature, tagged PQ public key, Schnorr signature and x-only key. The [verifier](../../src/script/regtest_pq.cpp) accepts only the ML-DSA-44 and padded Falcon-512 hybrids.

Both signatures cover a tagged hash of the program and the [BIP341 default digest](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) for the first input. That digest binds every outpoint, amount, previous script, sequence and output, plus the leader index. Each follower checks its immediate predecessor. Authorization depends on checking the entire transaction.

**Scope.** The regtest switch enables v4 and v5 on matching nodes. Old v4 outputs still require their individual proofs. The test excludes transactions carrying MWEB data and HogEx. It gives no new meaning to wrapped programs.

> We adapted the idea of grouping inputs from [Nervos CKB](https://docs.nervos.org/docs/ckb-features/native-quantum-resistance). V5 shares one proof across adjacent identical scripts. It cannot combine signatures from independent keys.

## When sharing saves block space

Each [benchmark run](../../contrib/ltc-shrincs/groups.py) confirmed 36 transactions with one 34-byte output each. Three fresh runs on Windows x64 gave identical sizes. A second node validated each complete block without first accepting its transactions into the mempool.

![Eight inputs under individual and grouped spending rules for ML-DSA and Falcon](figures/pq-groups.svg)

**Figure 9.** Sorting already related deposits can reduce proof count. When every input has a distinct script, both schemes retain the entire cost. The [paired measurements](figures/pq-groups.csv) include input order, size, signing time and sigop cost.

| Inputs using one script | ML-DSA-44 + Schnorr, v4 to v5 | Falcon-512 + Schnorr, v4 to v5 |
|---|---|---|
| 1 | 1,054 to 1,054 vB | 512 to 512 vB |
| 8 | 8,058 to 1,343 vB | 3,720 to 801 vB |
| 32 | 32,070 to 2,333 vB | 14,718 to 1,791 vB |

**Signing the eight-input case.** Median time fell from 48.30 to 5.85 ms for ML-DSA and from 50.49 to 6.00 ms for Falcon. Each median covers nine observations across three runs. This includes Python transaction hashing, Schnorr signing and liboqs. It measures the test signer as a whole.

**Validation budget.** Each full proof costs 33 experimental sigop units. Each follower costs one. Eight inputs using one script reduced the charge from 264 to 40 units. These provisional charges need independent resource measurements.

> Address reuse makes payments easier to link. Wallets should still issue fresh addresses. These savings apply to deposits that already share a script.

## Automatic migration with explicit approval

The [external test wallet](../../contrib/ltc-shrincs/migration.py) searches for funds, estimates the fee and prepares a migration to either v5 hybrid. The owner chooses the destination policy and approves the exact payment. The test supplies that approval in code.

### What the wallet does

**Find the coins.** The wallet scans 160 scripts across five policies. For each policy it derives 16 receive and 16 change scripts. It watches Taproot, both v4 hybrids and both v5 hybrids. It cross-checks the current unspent set against a short block history and the mempool.

**Quote the move.** The wallet leaves funds already under the chosen policy in place. It orders the remaining inputs by script, models the exact witness lengths and applies the larger of weight size and the relay floor. An optional payment goes to a test recipient. All remaining value after fees goes to a fresh change script under the chosen policy.

**Confirm the terms.** A plan fingerprint binds the tip, input amounts and paths, destination, change, recipient, fee and rate. A changed plan requires fresh approval. A second process checks the keys, signs and returns the transaction. The wallet verifies the node's fee and size before saving it.

### Fees measured at two litoshi per virtual byte

| Confirmed transaction | Size | Fee |
|---|---|---|
| 14 inputs, one payment and ML-DSA change | 3,876 vB | 7,752 litoshi |
| ML-DSA change and late Taproot deposit to Falcon | 1,112 vB | 2,224 litoshi |
| Falcon to fresh ML-DSA change | 512 vB | 1,024 litoshi |
| ML-DSA back to fresh Falcon change | 1,054 vB | 2,108 litoshi |

The first transaction spent two Taproot coins, four v4 coins and eight v5 Falcon coins sharing a script. In three runs all twelve quotes matched node policy size and fee. Median initial preview time was 155.92 ms. Preparing the approved transaction took 252.36 ms including a second scan, signing, node preflight and the journal write.

> The test uses an explicit fee rate and a fixed search range. It provides no live fee forecast, production key storage or user interface. Repeated full scans would be costly on a public chain.

## Recovery during a change of keys

If cryptanalysis weakens a scheme, a wallet needs to move funds while the old keys can still authorize a transfer. In the [recovery rehearsal](../../contrib/ltc-shrincs/migration_test.py), the same wallet changed between ML-DSA and Falcon, preserved the Schnorr requirement and continued to monitor retired scripts.

| Interruption or change | What happened in each of three runs |
|---|---|
| Signer terminated before relay | The coordinator had committed the signed bytes to SQLite. After a node restart, a new signer opened the wallet and the coordinator relayed those exact bytes once. |
| Wallet reopened during relay | The saved transaction was in the mempool. The wallet recognized it. A separate restore without the journal saw untracked activity and paused. |
| Longer competing chain | A two-block branch displaced the block confirming the migration. The same transaction returned to the mempool and confirmed again with the original change. |
| Older backup without journal | After confirmation, a new wallet recovered the original paths from the initial fixture and known birth height. It detected a late payment at the last watched Taproot index. |
| Two sessions or two journals | A shared journal serialized approvals. When separate journals authorized competing sweeps, the losing wallet refused to send before and after the other spend confirmed. |
| Change of algorithm | Fresh change outputs moved from ML-DSA to Falcon, back to ML-DSA and again to Falcon. A classical target and an unknown suite were refused. |

### What can still go wrong?

Opening the restored wallet took a median 2.33 seconds, including process startup and key generation. Resuming the saved transfer took 163.06 ms. The two liboqs builds share code. This exercise cannot establish hardware wallet interoperability or recovery after a disk failure.

A lost journal cannot reveal a signed transaction that never reached the network. The test rejects an incomplete policy list or a shorter range. It cannot identify unknown policies or payments outside that range. The fixture assumes the owner can still sign under the old rule.

> Changing between two recognized schemes requires an on-chain spend. Introducing another algorithm requires new validation rules and network agreement. No wallet setting can rewrite an existing Litecoin output.

## A compact Falcon proof for independent keys

V5 grouping helps deposits to the same script. A wallet that issues fresh addresses still needs one proof per input. The [Falcon specification](https://falcon-sign.info/falcon.pdf#page=50) describes a public-key recovery mode that can reduce the transmitted key. This mode is separate from the existing padded Falcon suite and the identical-script grouping rule.

### What changes in the witness

The existing padded Falcon-512 signature remains 666 bytes. Schnorr still contributes a 64-byte signature and a 32-byte x-only public key. Under experimental suite `0x84`, a signer transmits the compressed first Falcon signature component in place of its 897-byte Falcon public key. Its length was 606 to 622 bytes, with a median of 614 bytes in 2,952 compact cases.

The verifier uses the signature's nonce and message to compute the challenge polynomial. It divides the challenge minus the transmitted first component by the second signature component in the Falcon ring, then encodes the recovered public key. The 32-byte output commitment must match that key and the Schnorr key. It then runs the pinned Falcon verifier and Schnorr verifier over the same message.

Some signatures cannot determine a unique public key because the second component is not invertible. For these, the signer sends the full 897-byte public key. The verifier requires the fallback in exactly that case. The [implementation](../../src/script/regtest_falcon.h) operates only on public verification data, checks canonical encodings, and bounds the challenge sampling and compressed component length.

> This is a new wire format. It is not the standard Falcon padded signature format, FN-DSA, or an upgrade to existing Litecoin outputs. Independent cryptographic review would be required before proposing a public network rule.

## What reconstruction costs

The [regtest test](../../contrib/ltc-shrincs/falcon_reconstruct.py) funded a different key for every input. Three runs confirmed 102 comparison blocks. Each run contained six transaction shapes and 16 paired rounds of two 32-input transactions. Two isolated nodes checked each complete block with an empty mempool. We alternated mode and peer submission order.

![Falcon public-key reconstruction saves bytes and increases validation time](figures/pq-reconstruction.svg)

**Figure 10.** The figure compares independent Falcon + Schnorr inputs with the full-key v5 hybrid and the new recovery mode. [Raw measurements](figures/pq-reconstruction.csv) include medians and ranges. The earlier v4 and grouped v5 results remain separate.

| Independent Falcon inputs | Full public key | Reconstructed key | Median saving |
|---|---|---|---|
| 1 | 512 vB | 441 vB | 71 vB |
| 8 | 3,720 vB | 3,224 vB | 496 vB |
| 32 | 14,718 vB | 12,598 vB | 2,120 vB |

**Fallback.** Across 3,072 timed signatures, 120 used the full-key encoding. That is 3.9% of this sample. Fallbacks remain valid spends. The compact key field was 606 to 622 bytes in the other 2,952 cases.

**Node work.** Among 48 paired blocks per thread setting, the median connection time rose from 8.52 to 13.65 ms with one verification thread and from 3.50 to 5.01 ms with four. The respective median paired increases were 5.43 and 1.54 ms. These timings include block connection work on this Windows x64 host. They are not isolated primitive costs.

**Negative cases.** The test changed signatures, auxiliary data, keys and witnesses. Both full and compact encodings were validated, and their noncanonical substitutes were rejected. A separate native test checked polynomial multiplication, an independent SHAKE256 vector and malformed encodings.

> The byte saving is modest beside the extra work and new cryptographic code. I would keep the ordinary Falcon hybrid as the default research candidate and treat reconstruction as an option for further review.


## Which limit fills a block first?

![Payments per block, utilization of both limits and connection times on two nodes](figures/pq-blocks.svg)

**Figure 11.** Each row summarizes six different blocks. Both nodes received the same bytes with empty mempools. Each payment spent one mature coinbase output and created one 34-byte Taproot output. A disposable signing key was reused for each mode within a run. Every payment signed a different outpoint.

### Space and verification work

The [benchmark](../../contrib/ltc-shrincs/bench_blocks.py) stops before the next payment in the pattern would exceed 4,000,000 weight units or 80,000 sigop units. A Falcon hybrid block fit 1,953 payments, just over twice the 948 ML-DSA hybrids. The Taproot control fit 9,007. SQIsign filled 79,872 sigop units with 312 payments using only 208,292 weight units. Other types of payment could still use the remaining space.

The mixed pattern alternates Taproot with each of the six v4 modes in turn. It fit 749 Taproot and 748 v4 payments. The next SQIsign input would have exceeded the verification budget. The result depends on the order, transaction shape and provisional charges.

The provisional charges do little to equalize validation time. With one thread, the median SQIsign block took 2.13 seconds to connect, about 21 times the 0.10 seconds for standalone ML-DSA. A deployment proposal would need to justify a CPU budget on slower nodes.

### What the clock measures

Core logged the time to connect each block on the same Xeon host with one or four script verification threads. This includes input processing and script checks. It excludes signing, RPC transfer, propagation and the later cache flush. The [first run](figures/pq-blocks-initial.csv) overlapped other tests. The [repeat](figures/pq-blocks.csv) ran separately. These small samples cannot predict network throughput or initial synchronization.

## Can a second signer recover the funds?

The [recovery test](../../contrib/ltc-shrincs/restore.py) gives a new process the same disposable 32-byte backup as the first. It receives no signing history or address index. Both run the same test software with a fixed set of derivation rules. One uses a distribution build of liboqs 0.17.0, the other a generic build without the Falcon AVX2 implementation.

### Restore while the first device still works

For ML-DSA-44 and Falcon-512, both with Schnorr, the first process derives three receive and three change scripts per scheme. The test funds receive indexes 0 and 2, leaving a gap. It signs and discards a payment for each scheme before relaying a different payment. A scan could never recover the discarded signatures.

| Test | Observed result |
|---|---|
| Unrelated backup | The scan found no outputs. The signer refused a mismatched input. |
| Original signer still running | A fresh process reconstructed all 12 scripts and found the four funded outputs. |
| Fee replacement | The opt-in node accepted both replacements. The default node rejected them in its mempool, then accepted the block containing them. |
| Both signers closed | A third process recovered the change and the unused funds beyond the gap. It spent both inputs together for each scheme. The two nodes agreed on the remaining balances. |

### What a backup must preserve

No signing counter was needed. A fixed scan window, version, suite, key generation method and branch convention were built into the test. Independent wallets would have to agree on these details or record them with the backup. The test covers two builds of the same library on one computer. It does not demonstrate recovery in another wallet product.

> The fixture uses a process-wide randomness callback only for test key generation. It restores system randomness before signing. This experiment supplies no production seed format, persistent key store or hardware wallet integration.

## Why did the original Go restore fail?

**Verification starts with a public key. Recovery starts with a backup.** A verifier can check a signature with the key in the witness without knowing how the wallet made that key. To spend an existing output, a replacement wallet must reconstruct the exact key pair that the original wallet committed to.

![Results for the same six signatures with public keys from the witness and regenerated from the backup](figures/pq-falcon-recovery.svg)

**Figure 12.** We held the message and signature fixed for each of the [six confirmed spends](https://github.com/BerkanYildiz/litecoin/blob/016f670702a08a43fbd22358c1a58f47e00d4d9b/doc/shrincs/recovery/falcon.json). The [Go test](https://github.com/BerkanYildiz/litecoin/blob/016f670702a08a43fbd22358c1a58f47e00d4d9b/doc/shrincs/recovery/falcon_recovery_test.go) changed only the Falcon verification key. The last row is the expected rejection. No mismatched key authorized a spend.

### Where the keys diverged

Each Falcon generator was offered the first 48 bytes of the same HMAC-SHA512 output for a given path. [go-fn-dsa v0.2.0](https://github.com/pornin/go-fn-dsa/blob/v0.2.0/fndsa/kgen.go) read the first 32 bytes. [liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/blob/0.17.0/src/sig/falcon/pqclean_falcon-padded-512_clean/pqclean.c) consumed all 48. On receive index 0 the original hybrid commitment begins `07e15b0c`. Stock Go derived `7725609a`. The two wallets would look for different outputs.

After the original signer exited, [Bouncy Castle 2.7.0](../../contrib/ltc-shrincs/pqdesc/falcon/Program.cs) consumed all 48 bytes and reproduced both public keys byte for byte on all six paths. It signed the Falcon component. Python signed the Schnorr component. Two nodes confirmed all six payments at **512 vB each**, 542 vB (51.4%) below the 1,054 vB ML-DSA hybrid for the same transaction shape.

> Matching the input length alone cannot establish compatibility. A portable backup profile must identify the exact key generation algorithm, input expansion, path encoding, key serialization and spending rule. Test the resulting addresses and spends before relying on recovery.

## A deterministic Falcon recovery profile

We kept the original six addresses as compatibility targets. The [regtest specification](../../contrib/ltc-shrincs/pqdesc/profile/README.md) fixes the bytes a wallet derives and the decisions it makes while turning those bytes into a Falcon-512 key. It uses the padded submission scheme and the existing v4 hybrid commitment. No node rule changed.

### What two wallets must reproduce

Each path uses a 32-byte backup, a one-byte branch and an unsigned four-byte index. Branch 0 means receive and 1 means change. Both keys use the same path with separate suffixes. The suite byte is hexadecimal 82. The specification fixes byte order and rejects an invalid Schnorr scalar.

```text
path = "Litecoin/Regtest/PQ/Restore/v1" || 0x82 || branch || BE32(index)
seed = HMAC-SHA512(backup, path || "/pq")[0:48]
d    = HMAC-SHA512(backup, path || "/schnorr")[0:32]
```

[liboqs 0.17.0](https://github.com/open-quantum-safe/liboqs/tree/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83/src/sig/falcon/pqclean_falcon-padded-512_clean) defines the reference mapping. [Bouncy Castle 2.7.0](../../contrib/ltc-shrincs/pqdesc/falcon/Program.cs) already accepted the original seed. We added a [pure Go compatibility path](../../contrib/ltc-shrincs/pqdesc/profile/go/main.go) to a temporary copy of go-fn-dsa v0.2.0. It uses Go arithmetic throughout and leaves the standard generator available as a control.

### Why the solver affects the address

Falcon samples candidate polynomials from a SHAKE256 stream. A solver must find the remaining components of the private key. When a candidate fails, generation moves to the next candidate. Two signers can therefore start with identical bytes and finish with different valid public keys. Agreement requires selecting the same candidate.

The profile fixes the sampler, parity rule, solver parameters, reduction schedule and rounding order. It also specifies the 897-byte Falcon key encoding and the 32-byte x-only Schnorr companion. Both feed the v4 commitment. The tests compare both public keys byte for byte and require a fresh signature from each Falcon implementation.

> Key generation is deterministic. Signing still uses the normal signing randomness. Never use the public backup fixtures for funds. Wallets should reject an unsupported recovery profile instead of silently substituting another generator.

## Recovery across 8,192 keys

[Two sets of 64 public backups](https://github.com/BerkanYildiz/litecoin/blob/66b1f7faed16cf4609161b4d8bec5d4726809e55/doc/shrincs/falcon-v1/summary.csv) covered 32 indices on each receive and change branch. The indices include both sides of the signed 32-bit boundary and the largest unsigned value. The original signer and each recovery process ran separately.

![Go compatibility results from zero original matches to 8,192 matches](figures/pq-falcon-profile.svg)

**Figure 13.** Each stage adds one change. Matching the reference sampler restored 3,838 programs in the first set and 3,835 in the second. The revised solver initially matched the entire first set but missed three programs in the second. [Counts](figures/falcon-profile.csv) and [rounding cases](https://github.com/BerkanYildiz/litecoin/blob/66b1f7faed16cf4609161b4d8bec5d4726809e55/doc/shrincs/falcon-v1/rounding.csv).

### Three differences in the second set

Backups 67, 76 and 117 differed at change indices 16, 24 and 5 respectively. The conversion of large integers to binary64 used a different order of accumulation. Preserving the reference order, from the least to the most significant retained limb, resolved those cases. Both sets now act as regression tests because the second set informed the correction.

### What confirmed on Litecoin

The portable liboqs restore, Bouncy Castle and the modified Go generator each matched **8,192 of 8,192** public key pairs and spent a different coin for every path. A common btcec signer provided Schnorr co-signatures. Each payment had one input, one output and a size of **512 vB**.

Two isolated nodes accepted the same 24 payment blocks, each containing 1,024 payments. This gives **24,576 distinct spends** by direct block submission across the [first chain](https://github.com/BerkanYildiz/litecoin/blob/66b1f7faed16cf4609161b4d8bec5d4726809e55/doc/shrincs/falcon-v1/development.json) and [second chain](https://github.com/BerkanYildiz/litecoin/blob/66b1f7faed16cf4609161b4d8bec5d4726809e55/doc/shrincs/falcon-v1/validation.json). The count excludes duplicate trials and second-node validation.

> The experiment covers Windows x64, pinned builds and known paths. Further work includes fresh independent vectors, cross-platform arithmetic checks, wallet discovery, hardware signing and side-channel review.

## From backup to a signed payment

The [external signer](../../contrib/ltc-shrincs/pqdesc/wallet.py) derives ML-DSA-44 keys for receive and change. It exports public descriptors with checksums. Hybrid exports also carry the Schnorr public key. A fresh process uses the backup, signing mode and a known three-index window per branch to find the original outputs, including two payments beyond an unused index.

### What the two finalizers produced

| Transaction | ML-DSA-44 | With Schnorr |
|---|---|---|
| One input, payment and change | 1,073 vB · v0 | 1,097 vB · v0 |
| Two inputs, payment and change | 2,049 vB · v2 | 2,098 vB · v2 |
| Two change inputs, one output | 2,006 vB · v2 | 2,055 vB · v0 |

The versions refer to the partially signed Bitcoin transaction (PSBT) format. Python and Litecoin Core's [finalizepsbt](../../src/psbt.cpp) extracted byte-identical transactions from each signed packet. Two nodes confirmed all six payments per run. A third node without `-regtestpq` declined finalization. The second run used a portable build of liboqs for recovery.

The [tests](../../contrib/ltc-shrincs/pqdesc/regtest.py) also checked a wrong backup, altered previous outputs, changed payments, invalid signatures and a missing Schnorr co-signature. The signer receives an approved payment plan from the harness. A product would need an independent way to verify that plan and a discovery policy for arbitrary wallet histories.

### Core finalization across suites

Core finalized PSBT v0 and v2 for all three v4 suites, alone and with Schnorr. The [test](../../contrib/ltc-shrincs/pqdesc/core_finalizer.py) matched the signer's transaction bytes. Two nodes confirmed six payments. A third node without the flag declined finalization. Weight-based sizes were 1,030/1,054 vB for ML-DSA-44, 488/512 for Falcon and 167/191 for SQIsign (alone/hybrid). Core rejected altered, missing, short and ambiguous fields. The Falcon and SQIsign IDs are regtest extensions.

### What transfers from Bitcoin's PQDESC draft

An [offline check](https://github.com/BerkanYildiz/litecoin/blob/016f670702a08a43fbd22358c1a58f47e00d4d9b/doc/shrincs/recovery/pqdesc/results.txt) reproduced the four [published cases](https://github.com/quantova-inc/pq-sign-vectors/blob/47918733a71cb0a56225e7d1bfb235fd9c45314e/bitcoin-pqdesc/vectors.json) at [draft 77f6856](https://github.com/bitcoin/bips/pull/2409/commits/77f685607b256fc78f72171b8c6b4782374deeed). Go and Python matched the keys, descriptor checksums, leaf commitments and unsigned PSBTs. Changing the branch to `360h/1h/0h` produced checksums `#cgv40rzx` for ML-DSA-44 and `#s9me7k5v` for SLH-DSA-SHA2-128s. liboqs also matched the ML-DSA change key.

> The six offline signature checks used a stand-in message. SLH-DSA was tested only offline. The Litecoin payments use v4 commitments, the Litecoin spend digest and separate Schnorr fields. This experiment makes no claim of Bitcoin consensus compatibility.

## Preparing a migration in Litecoin Core

If a quantum attack or AI-assisted cryptanalysis weakens one scheme, an owner may need to move funds from a restored wallet. We tested whether Core could find deposits protected by different keys and show the fee before asking an external signer to authorize the transfer.

### From a backup to a fee quote

An ordinary Core wallet paid one test LTC to each of two v4 addresses. One required ML-DSA-44 and Schnorr, the other padded Falcon-512 and Schnorr. The original signer had exited. A new process restored 12 public key pairs from the test backup using a second build of liboqs 0.17.0.

Core derived each address and a checksummed watch descriptor with `getregtestpqinfo`. A fresh SQLite wallet imported those descriptors and found both deposits. The [wallet RPC](../../src/wallet/rpc/regtestpq.cpp) `walletcreatepqmigrationpsbt` excluded locked and unconfirmed coins. Reopening the wallet produced the same unsigned preview.

### What the signer received

| Transfer | PSBT | Unsigned | Signed | On chain |
|---|---|---|---|---|
| Both inputs to Falcon | v0 | 2,616 B | 5,864 B | 1,513 vB |
| Both inputs to Falcon | v2 | 2,653 B | 5,901 B | 1,513 vB |
| Falcon to ML-DSA | v0 | 1,132 B | 1,879 B | 512 vB |
| Falcon to ML-DSA | v2 | 1,161 B | 1,908 B | 512 vB |

The [packet sizes](figures/pq-core-wallet.csv) count bytes before base64 encoding. Core finalized both formats for each transfer. The [test](../../contrib/ltc-shrincs/pqdesc/wallet_migration.py) broadcast one transaction per transfer. Two nodes confirmed both. At ten litoshis per vB, the fees matched the previews at **15,130 and 5,120 litoshis**. A second restore found the Falcon output on the change branch before the return transfer.

### Who approves the payment?

The signer rebuilt the payment from another node's unspent outputs, its own destination path and the agreed fee rate. It rejected a changed amount, destination or fee. The harness supplied approval in code. The wallet only prepared the packet. Combining these inputs publicly linked the deposits.

> The [wallet test](../../contrib/ltc-shrincs/pqdesc/README.md) used a Windows wallet build, full history and a fixed search range. Private keys stayed with the signer. Watching a script alone does not establish that the owner can spend it.

## Spending from an older wallet backup

A Litecoin owner may need to change signature schemes if quantum computers or AI-assisted cryptanalysis weaken one of them. A backup can be years older than the last payment. The wallet needs to find that payment and prove it can still spend it.

### The backup came first

We backed up an encrypted Litecoin Core wallet before it had any experimental addresses. We then created new addresses and moved funds between them. Each payment needed two signatures, one from Schnorr and one from ML-DSA-44 or Falcon-512.

In the [desktop wallet](../../src/qt/regtestpqdialog.cpp), we approved a transfer to the second Falcon address. After restoring the original backup, we chose **Recover addresses** and checked the first two addresses of each type. Core found the payment. The restored wallet signed a return transfer and both test nodes confirmed it.

### What the transfers cost

| Confirmed transfer | Inputs | Size | Fee in litoshis |
|---|---|---|---|
| Restored ML-DSA to Falcon | 2 | 2,055 vB | 20,550 |
| Falcon to ML-DSA after a passphrase change | 1 | 512 vB | 5,120 |
| Desktop approval, ML-DSA to Falcon | 1 | 1,054 vB | 10,540 |
| Older backup, Falcon to ML-DSA | 1 | 512 vB | 5,120 |

The [test](../../contrib/ltc-shrincs/pqdesc/native_wallet.py) drove the Windows interface automatically on a private chain. The [fees](figures/pq-native-wallet.csv) used ten litoshis per virtual byte (vB), the unit used to price transaction size. Changing the fee cleared approval. Cancelling sent nothing. Core refused to sign with a damaged key record.

### What the owner still needs

The [wallet](../../src/wallet/regtestpq.cpp) uses a secret in the encrypted backup to recreate the same keys in the same order. No signing counter is needed. Two wallets running at once recovered all 80 of their addresses without overlap. Both signing keys share one wallet, so an attacker controlling the unlocked wallet could obtain both.

> **Keep the encrypted wallet file and its passphrase.** Recovery checks 20 addresses of each type by default, up to 256. A shorter search can miss payments. Keys generated randomly by the earlier prototype still need a backup that contains them. This is a regtest experiment.

## Recovering two keys from one phrase

If quantum computing or AI-assisted cryptanalysis weakens one signature scheme, the owner still needs both keys to move a hybrid payment. We tested whether a replacement wallet could recover the keys and spend the change without a signing counter.

### One public backup, two implementations

A Python signer using liboqs derived 48 addresses from one public 24-word BIP39 example. We funded 36 addresses and closed the signer. A separate Go process knew the same public example and fixed transaction layout. The only information we sent it was the funding transaction ID.

**All 48 addresses matched.** We compared the full public keys and spending rules for ten receive addresses and two change addresses in each of four modes. The wrong passphrase found no funds. Core refused to finalize a hybrid payment when we removed one Schnorr signature.

Go spent the 36 deposits in eight payments. We closed Go and started another liboqs signer. It recovered the eight change outputs and spent them in four payments. Two nodes confirmed all twelve. We repeated the test with a portable liboqs build for the return payments.

### What the second signature costs

| Signing method | One input | Eight inputs | Go signing, one input |
|---|---:|---:|---:|
| Falcon-512 | 488 vB | 3,524 vB | 0.468–0.474 ms |
| Falcon-512 + Schnorr | 512 vB | 3,720 vB | 0.741–0.749 ms |
| ML-DSA-44 | 1,030 vB | 7,862 vB | 0.138–0.142 ms |
| ML-DSA-44 + Schnorr | 1,054 vB | 8,058 vB | 0.396–0.423 ms |

Each transaction had one output. Each input required its own proof. Times are the two Windows desktop medians for signing with keys and messages in memory. Eight-input hybrid signing took 5.97–6.14 ms for Falcon and 3.14–3.17 ms for ML-DSA. The [test method](../../contrib/ltc-shrincs/pqdesc/profile/mnemonic.md) gives the paths and timing procedure.

> Only the phrase-to-seed step follows BIP39. The rest uses our experimental profile. This test adds no mnemonic import to Litecoin Core. Its native encrypted wallet still needs the wallet backup and passphrase.

## Falcon signing below 32 KiB

**The Falcon hybrid used 25,484 bytes of RAM with transaction review enabled.** The previous signing implementation used 50,600 bytes with the same checks. The smaller build passed with a 28 KiB budget and failed at 24 KiB.

![Observed RAM for three emulated hybrid signing configurations](figures/signer-memory.svg)

**Figure 14.** Writable storage plus the deepest observed stack write. Each row includes transaction review, key generation and signing. The [measurements](figures/signer-memory.csv) also cover one input and both schemes without Schnorr.

### What changed

We kept the key generator that reproduced the earlier Falcon backups. We used the smaller signing workspace from [Thomas Pornin’s alternate implementation](https://github.com/pornin/c-fn-dsa-alt/tree/77e4870ae03a1f2202e7e7c14b569f6d73ef769f) and retained the original Falcon key decoding, message hashing and padded signature format. Both nodes used the existing verifier.

With just the cryptographic operations, the Falcon hybrid fell from 47,400 to 22,284 bytes. Adding review brought the new total to 25,484 bytes. Without Schnorr it used 25,348 bytes. The two signing operations reuse stack space.

### Where the cost moved

With review enabled, Falcon hybrid code and constants grew from 197,680 to 242,104 bytes. The ML-DSA hybrid needed 62,428 bytes of RAM and 101,168 bytes of code and constants. Devices with little storage may favor a different trade-off.

> Stack measurements can miss untouched bytes. The budgets exclude the operating system, physical display, transport and secure storage. They establish feasibility for this emulator build only.

## Reviewing a payment on the signer

A compromised computer could show the owner one payment while asking a device to sign another. Our earlier emulator took a digest from the computer. The new signer reads the transaction, calculates the fee and builds the message to sign itself.

### What the owner can check

The signer hashes the funding transaction and checks that every input refers to it. It adds the referenced amounts and subtracts the output amount to find the fee. It converts the output script into a full regtest address. The following text came from the emulated display buffer during the eight-input Falcon hybrid test.

```text
REGTEST
Send 7.99980000 LTC
Fee 0.00020000 LTC
Inputs 8
To rltc1ypmqjlp5vgexvvyytqnv2sgujhtzrcjau7fy7q0wt3v8dpddtsdmszv0zv3
Approve or reject
```

One simulated approval covered all eight inputs. The signer checked that the transaction and its parent still matched the reviewed bytes before signing each input. A change between signatures cancelled the remaining authorization. A new review was required even if the computer restored the original bytes.

### What passed and what failed

Each full run confirmed eight payments on two nodes. We tested one and eight inputs for Falcon and ML-DSA, each alone and with Schnorr. Core finalized both PSBT versions to identical bytes for each payment.

Each run rejected 132 malformed requests. Separate checks covered cancellation, a wrong signing key, changes to the recipient or fee after review and attempts to reuse a completed approval. The [test harness](../../contrib/ltc-shrincs/pqdesc/arm/README.md) compares every displayed field and signing digest with an independent calculation.

> The signer handles one funding transaction and one output. The host still supplies test key material, randomness and simulated button events. Real hardware testing must cover key isolation, trusted display and input, timing, power loss and physical attacks.

## What a rescan cannot recover

A wallet can find an unspent output even when another device has already signed a payment that spends it. The chain cannot reveal a signature that stayed on that device. We tested this case using the executable specification from [the SHRINCS draft](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/impl/shrincs.py) and one fixed public regtest key.

### Two messages under one public key

| Step | Observation |
|---|---|
| First signer | Reproduced the 548-byte depth-one signature at counter zero and exited without broadcasting. |
| Second signer | Found the same unspent output. Restored the key and tree parameters without signing history. |
| Fee change | Increased the fee by 10,000 litoshis and signed the new digest with the stateless path. The signature was 5,777 bytes. |
| Confirmation | Two nodes confirmed the new 1,552 vB payment. The original 245 vB transaction stayed offline. |

The [recovery test](../../contrib/ltc-shrincs/pqdesc/shrincs_recovery.py) selected the stateless path explicitly. Both signatures verified under the original public key. The signer used counter zero only for the fixed first message. This demonstrates a fallback when a user has the key material but no trustworthy signing history.

### A wallet policy for lost state

Wallet software should handle the decision automatically. If signing history is uncertain, disable compact signing for the affected key. Keep that decision across restarts, rescans and subsequent deposits. Use the stateless path to move funds to a fresh key. Show the user the larger fee before signing. A rescan alone cannot justify resetting a counter.

Falcon has a different recovery requirement. It needs no signing history, but the replacement wallet must reproduce the original key generator. The [Go comparison](https://github.com/BerkanYildiz/litecoin/tree/a3ff0fbbbf856105a39ccc9f4f934e7834517da9/contrib/ltc-shrincs/interop) recovered and spent all six ML-DSA hybrid outputs under the earlier backup profile. That profile and the PQDESC experiment use separate derivation rules.

> The tests use disposable keys and known profiles. Persistent wallet policy, real hardware signing and recovery across independent wallet products remain open.

## Why we would avoid SHRINCS as the default

A wallet can sign a transaction and lose power before it broadcasts. After a restore, the coins still look unspent. The seed can recover the keys, but a rescan cannot tell the wallet which one-time keys signed messages offline.

The [BIP 363 authors](https://github.com/SHRINCS/bips/blob/0e04c857ad30c1fd26f7875e1981f64cf35f0c91/bip-0363/docs/state.md) explain why this matters. Signing two different messages with the same one-time key can enable forgery. Losing the counter is manageable if the wallet knows it has lost it. A stale copy that looks current is harder to handle.

![Final payment sizes before and after restoring a wallet](figures/recovery.svg)

**Figure 15.** Two nodes confirmed 21 payments on each of three fresh chains. Each payment spent one test LTC and had one 34-byte output script. The hybrids require both signatures. SHRINCS accepts either of its two paths.

### Where the interruption matters

The [recovery benchmark](../../contrib/ltc-shrincs/pqdesc/recovery_test.py) stopped a signer before and after committing a reservation. The first interruption left counter zero available. The second consumed it, even without a signature. With a trusted journal, the next payment used 249 vB. A signed but unbroadcast payment had the same result.

Restoring an old snapshot, recovering from a backup alone or using a second copy called for stateless signing in our test. At ten litoshi per vB, the fee rose from 2,450 to 15,520 litoshi. The Falcon and ML-DSA hybrids stayed at 5,120 and 10,540 litoshi. See [all 63 measurements](figures/recovery.csv).

> **Recommendation.** Keep stateful signing out of ordinary Litecoin wallets. Its size advantage depends on detecting stale state. Stateless SHRINCS preserves hash-based security assumptions but costs more space than either tested hybrid.

The [test design](../../contrib/ltc-shrincs/pqdesc/README.md) uses an independent record to recognize a rollback. A deployed signer would need a way to protect that record. These tests cover software processes on one host. They measure recovery costs without estimating wallet failure rates or testing physical hardware.

## How the results varied across hosts

The [Linux runs](https://github.com/BerkanYildiz/litecoin/tree/8994a85166d5a5ffd466be43476da186b54171ff/doc/shrincs/linux) used the node at [7f71853](https://github.com/BerkanYildiz/litecoin/commit/7f71853ad9dcd625e3831731fb643492205d768d), before the PSBT changes. Each of four jobs reproduced the 19 size and policy rows and passed 1,184 native tests. The jobs covered 1,764 timing batches and 32 blocks containing 68,200 payments.

### Median hybrid verification time in microseconds

| Ubuntu 24.04 host | ML-DSA-44 + Schnorr | Falcon-512 + Schnorr |
|---|---|---|
| AMD EPYC 9V74 | 55.8 | 73.7 |
| Arm Neoverse N2, first | 76.7 | 63.5 |
| Intel Xeon 8573C | 55.5 | 78.3 |
| Arm Neoverse N2, repeat | 77.0 | 64.4 |

Each cell summarizes 21 batch means on a four-vCPU runner. The [first run](https://github.com/BerkanYildiz/litecoin/actions/runs/48985704375) and [repeat](https://github.com/BerkanYildiz/litecoin/actions/runs/48987276897) used different x86 processors. ML-DSA verified faster on these two x86 runners. Falcon verified faster on the two Arm runs and the Windows host. Implementation, compiler and host all matter.

### Which evidence belongs to which revision?

The second Linux run replayed Windows vectors and generated fresh spends on both architectures. Windows nodes then replayed the Linux results. Those tests used the Go and liboqs signers. Each block workload ran once per job. The separate Windows block study used 48 blocks containing 102,300 payments.

The [earlier Windows runs](https://github.com/BerkanYildiz/litecoin/blob/016f670702a08a43fbd22358c1a58f47e00d4d9b/doc/shrincs/recovery/results.txt) cover the Falcon restore, Go key substitution check, SHRINCS fallback and ML-DSA PSBT tests. The walletless build passed **117 selected native cases** and the existing v3, v4 and hybrid recovery tests. The 19-spend table matched the previous measurements.

> The earlier 1,184-case Linux results cover a different revision. The PSBT changes still need full cross-platform testing. No result here establishes production readiness or cryptographic security.

## Evidence and limits

The research fork starts from Litecoin Core [24.x at 8ea3727](https://github.com/litecoin-project/litecoin/commit/8ea37272881ecb70ea788fe1997f9620fb40c473). The original Windows comparison used liboqs for signing and verification, the Python framework for Schnorr signatures and Core’s secp256k1 library to verify them. Later checks added Go and Bouncy Castle. The table below describes the original comparison revision.

### What the checks establish

| Check | Result and boundary |
|---|---|
| Native tests | 60 selected cases passed, covering scripts, transaction checks, caches, signature operation counts, network gating and SHRINCS vectors. |
| Build and network | A separate build without liboqs rejected the v4 flag and passed the v3 test. The enabled build refused the v4 flag on mainnet, testnet and signet. |
| Stateless spends | Both nodes confirmed 19 cases. One received the completed block with an empty mempool. The mining node disconnected and reconsidered the block. |
| Negative cases | Changed signatures, lengths, keys, mode, amount and input ordering failed. Invalid blocks were rejected independently of mempool policy. |
| Regression | The v3 test confirmed all four original payments. Reference vectors regenerated exactly. CLTV, NULLDUMMY, CSV activation and SegWit P2P tests also passed. |
| Scope | The original run used a walletless Windows build. The prior v3 wallet and MWEB demo remains separate. These checks cover a subset of Core's suite. |

### What should happen next?

Test migration on independent wallets with pruned history, longer reorganizations and stale backups. Review public-key reconstruction separately, including resource cost and canonical encoding.

Repeat the block measurements on slower CPUs with varied keys, transaction shapes and MWEB activity. Review the Falcon profile with independent wallet and hardware implementers. Review suite binding and randomness requirements. Exercise PSBT handling across platforms and verify that lost signing state stays disabled after restarts.

**Decision.** Falcon with Schnorr warrants further testing for its balance of weight and verification time. ML-DSA remains a standardized reference. SQIsign's verification cost deserves attention before its small witness can translate into a practical capacity estimate. No algorithm is selected for activation.

## Reproducing the study

Use a clean checkout with the [Unix dependencies](../build-unix.md). Install the shared liboqs revision in the [build guide](../../contrib/ltc-shrincs/comparison.md), set its pkg-config path and point `LTC_REGTEST_OQS_LIB` at the library. Keep the original results separate.

### Build and test

```sh
python3 -m pip install blake3 ./test/functional/litecoin_scrypt
./autogen.sh
./configure --without-gui --disable-wallet --without-bdb \
  --disable-fuzz-binary --enable-bench --enable-regtest-pq
make -j4 -C src litecoind litecoin-cli test/test_litecoin bench/bench_pq
src/test/test_litecoin --run_test=shrincs_tests
python3 test/functional/feature_shrincs.py
python3 test/functional/feature_pq.py --pq-results=spends.csv
src/bench/bench_pq > batches.csv
python3 contrib/ltc-shrincs/restore.py
python3 contrib/ltc-shrincs/discovery.py --report=discovery.json
python3 contrib/ltc-shrincs/pqdesc/regtest.py --configfile=test/config.ini
python3 contrib/ltc-shrincs/bench_blocks.py --results=blocks.csv
python3 doc/shrincs/generate_figures.py
```

Use `--restore-lib` for the second build as described in the guide. Run benchmarks separately on an idle host. Use a new CSV path for each run. Fresh keys change transaction IDs. The figure generator checks the recorded data and leaves new trials separate.

### Data and source index

| Artifact | Where to look |
|---|---|
| [Native benchmark](../../src/bench/pq.cpp) | Key generation, signing and verification loops. |
| [Functional test](../../test/functional/feature_pq.py) | Funding, signing, mutation checks and 19 payments. |
| [Native verifier](../../src/script/regtest_pq.cpp) | Suite selection, key commitment and both signatures. |
| [SHRINCS signing guide](../../contrib/ltc-shrincs/README.md) | Pinned reference vectors, wallet migration and peg-out. |
| [Recovery guide](../../contrib/ltc-shrincs/pqdesc/README.md) | SQLite wallet build, PSBT, Falcon and SHRINCS recovery tests. |
| [Falcon profile](../../contrib/ltc-shrincs/pqdesc/profile/README.md) | Deterministic mapping, vectors and two test runs. |
| [Figure generator](generate_figures.py) | Raw sizes, summary statistics and charts. |
| [Migration guide](../../contrib/ltc-shrincs/comparison.md) | Grouped inputs, reconstruction and restart tests. |

> Regtest only. Never send real LTC to any of these experimental witness programs.
