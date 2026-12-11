# Post-quantum payments on Litecoin

Research whitepaper • 11 December 2026 • Independent regtest implementation on Litecoin Core 24.x

> **Use only disposable regtest coins.** The rules in this paper are inactive on public networks. A node without these rules can accept a spend of this witness version without checking a signature. Never transfer real LTC to the experimental scripts.

## What does a smaller signature buy?

**Abstract.** Can a Litecoin wallet keep the cost of a post-quantum payment near the cost of a Taproot payment, even if a user restores an old backup? This paper tests a hash-based signature with two ways to spend the same coin. The shorter path needs a trustworthy record of previous signing attempts. The longer path works after loss of that record, provided the owner still has the key material and parameters.

A one-input, one-output transaction takes **245 virtual bytes** with the shortest SHRINCS signature. That is 2.21 times a 111 vB Taproot payment. The same transaction takes **1,552 vB** in recovery mode. Compared with a modeled 1,030 vB ML-DSA-44 spend, the short path saves 76% of fee-paying size and the recovery path costs 51% more.

### Findings at a glance

| Question | Result | Interpretation |
|---|---|---|
| Can an output stay small? | 34-byte script | A hash commits to a 48-byte key. |
| Can ten payments share signing cost? | 675 vB total | One short signature and eleven outputs. |
| What if a backup is stale? | 5,777-byte signature | Spend statelessly and rotate keys. |
| Does MWEB inherit protection? | No | The experiment covers the base chain. |

### Scope of the experiment

The fork adds a verifier, an opt-in validation rule, transaction fixtures and an external signing demonstration. It asks what a specific witness design costs. It leaves network activation, production key custody and migration of unclaimed coins to separate proposals. None of the measurements establish cryptographic security.

**Recommendation.** Continue testing short hash-based spends alongside a standardized stateless alternative. A wallet should offer the short path only when it can keep state across crashes and restores. The decision should depend on backup reliability as much as speed.

## The threat and the migration window

Litecoin's common payment signatures use elliptic curves. A sufficiently capable quantum computer could use Shor's algorithm to solve the underlying discrete logarithm problem. The migration problem starts when a public key becomes visible. There is no agreed date for such a machine, and this work assumes no particular arrival time.

### What changes when a key becomes public?

| Existing output | Exposure | Consequence for migration |
|---|---|---|
| Bare public key or Taproot | Visible in the output | Move early, while the key still authorizes a reliable transfer. |
| Fresh P2WPKH | A key hash is visible | The spend reveals the key before confirmation. |
| Reused key | An earlier spend may reveal it | Checking only the current address type misses exposure. |
| MWEB coin | Different curve-based construction | Review ownership and value conservation together. |

A hash can delay disclosure. It cannot protect the interval between a public spend and final settlement if an adversary can break the revealed key quickly enough. A voluntary transfer still depends on the security of the old key until the new output settles. A wallet upgrade alone cannot change an existing output's spending conditions.

### Why leave mining alone?

Changing Litecoin's Scrypt proof of work would leave every existing spending key unchanged. Quantum search affects hash-based work differently from the effect of Shor's algorithm on curve signatures. This experiment changes authorization only. It makes no prediction about future mining economics or hash-function lifetimes.

### Boundaries of the claim

The proposed output requires a valid SHRINCS signature on an enforcing node. Its security depends on the draft construction, its parameters, correct software and safe signing. A stolen seed remains sufficient to spend. A recovery signature cannot repair an earlier misuse of a one-time signing key.

See [BIP 360 on key exposure](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), [Litecoin's MWEB analysis](../mweb/quantum_resistance.md) and [NIST's post-quantum program](https://csrc.nist.gov/projects/post-quantum-cryptography).

## One output with two signing modes

![A transfer into a 32-byte key commitment and its two spending paths](figures/migration.svg)

**Figure 1.** Only the first transfer uses the original coin's spending condition. The new output commits to both signing modes. The recipient can choose a mode later without asking the sender for a different address.

### Structure of the public key

The [SHRINCS v0.2.0 draft](https://github.com/SHRINCS/shrincs-bip/blob/dca921a87d3829b432669bca73ca5086ef8f8b5f/SHRINCS.md) encodes a 16-byte public seed, a 16-byte stateless root and a 16-byte stateful root. Both signing modes bind the other root. Revealing one public key lets a node verify either path against a single output commitment.

The stateful path uses a Winternitz one-time signature and an authentication path through a variable-depth Merkle tree. Its size increases with depth. A short proof is easiest when a wallet uses fresh keys and signs infrequently with each key.

The stateless path uses a forest of small hash trees and a five-layer hypertree. Its parameters differ from the standardized SLH-DSA parameter sets. SHRINCS targets NIST category 1. It is an experimental proposal without NIST approval.

> **Critical assumption.** Nodes cannot tell whether a signer used a one-time key for a different, unpublished transaction. The wallet must keep this promise even when nothing appears on the blockchain.

## The exact regtest spending rule

**Network boundary.** Only a node started with both `-regtest` and `-regtestshrincs=1` applies this rule. Use a fresh data directory and matching peers. The option selects a consensus rule for that chain from the start. Changing the option does not revalidate a previously accepted history.

### Encoding

| Field | Encoding |
|---|---|
| Witness program | Native version 3, 32 bytes. Script bytes are `53 20` followed by the commitment. |
| Commitment | Tagged SHA-256 of the raw 48-byte public key, using `Litecoin/Regtest/SHRINCS/Key`. |
| Witness | Exactly two items in order, raw signature then raw public key. No annex, algorithm prefix or trailing hash-type byte. |
| Message | Tagged SHA-256 of the 32-byte default Taproot key-path digest, using `Litecoin/Regtest/SHRINCS/Spend`. |
| Verification | SHRINCS v0.2.0 with an empty context. A malformed length, key mismatch or failed verification rejects the spend. |

For a tag T, the prefix is SHA256(T) concatenated with itself. Hash the prefix followed by the raw payload. The inner digest uses [BIP 341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) with epoch zero, `SIGHASH_DEFAULT`, no annex and no script extension. It covers version, lock time, base-chain outpoints, spent amounts and scripts, sequences, input index and all base-chain outputs. It provides no independent authentication of MWEB kernels.

### Why a dedicated version?

The experiment uses the existing [Bech32m encoding](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) and a private choice of version 3 to keep the rule distinct from the version 2 proposal in BIP 360. This choice reserves no version on Litecoin. Wrapped programs, other lengths and other versions retain their existing handling. There is no classical key path to bypass the hash-based check.

Policy accepts the recognized input only under the experiment and charges 32 signature-operation units. Block validation separately enforces the witness rule. The [interpreter](../../src/script/interpreter.cpp) and [verifier](../../src/crypto/shrincs.cpp) are the executable definitions.

## Comparing transaction sizes

![Modeled weight and virtual size by signature algorithm](figures/spend-size.svg)

**Figure 2.** All rows use one input and one output. The P2WPKH output has a 22-byte script, all others have 34. Taproot carries its key in the previous output. SQIsign, Falcon and ML-DSA include a one-byte key type. The dedicated SHRINCS version omits it. The comparison measures cost across distinct security assumptions.

### Where the ninefold estimate comes from

The [Litecoin v0.21.5.8 experiment by AMA-CSharp-Code](https://github.com/litecoin-project/litecoin/issues/1104#issuecomment-7499403569) uses a 1,312-byte ML-DSA-44 public key and 2,420-byte signature. Including lengths and the type byte gives 4,118 weight units (WU), or 1,030 vB. Relative to Taproot, that is 9.28 times the virtual size. It is specific to this transaction shape and encoding.

For the compact example, the stripped transaction is 94 bytes. Add two marker and flag bytes, a witness count, three signature-length bytes, 548 signature bytes, one key-length byte and 48 key bytes. The result is **697 raw bytes**. Under [SegWit accounting](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki), weight is 4 × 94 + 603 = 979 WU. Divide by four and round up to get 245 vB. Nodes still transmit and initially validate the full witness.

## When batching helps

![Virtual bytes per payment for a shared input and one input per payment](figures/batching.svg)

**Figure 3.** A payment service paying ten recipients from one input plus change needs 67.5 vB per recipient. Funding the same payments from ten inputs needs 239.6 vB per recipient. All signatures in this model take the shortest path.

### A cost model for wallet authors

For fewer than 253 inputs and outputs, let I count inputs and O count all outputs, including change. If every output is 34 script bytes and each signature has length S, the stripped transaction has 10 + 41I + 43O bytes. Additional witness bytes equal 2 + I × (S + 53). For mixed depths, sum each input's contribution separately.

| Signed case | Bytes on wire | Weight | Fee size |
|---|---|---|---|
| One compact input, one output | 697 | 979 WU | 245 vB |
| One recovery input, one output | 5,926 | 6,208 WU | 1,552 vB |
| Two compact inputs, one output | 1,339 | 1,744 WU | 436 vB |
| One compact input, eleven outputs | 1,127 | 2,699 WU | 675 vB |

Batching shares a payment's overhead. Each input still needs its own signature. Combining unrelated payments also links recipients publicly. Wallets should make that privacy cost visible and avoid automatic consolidation across accounts. A deeper witness discount would reduce the fee size while leaving the bytes on the network unchanged.

## What verification costs

![Timing observations for three signature sizes, including medians and ranges](figures/verification.svg)

**Figure 4.** Each bar shows the median of 21 batch means, with whiskers spanning their range. The three medians are 108.537, 112.582 and 676.762 microseconds. The recovery path took about 6.2 times as long as the shortest path on this host.

### Measurement protocol

The run used Windows 11, an Intel Xeon E3-1245 v5 at 3.50 GHz, MSVC 19.52.37032, C++17 and `/O2`. Litecoin selected its standard SHA-256 implementation. Each case used a fixed valid vector with a 32-byte message. After 100 warmups, a steady clock measured 21 consecutive batches. [All 63 observations](figures/verification.csv) are preserved.

Timing covers the C++ verifier only. Warm caches, repeated inputs, this compiler and this processor limit generalization. The experiment excludes signing, disk access, transaction digest construction, script dispatch, networking and block propagation. It does not estimate whole-node throughput.

### A provisional limit

At 32 units per input, the existing 80,000-unit block budget allows at most 2,500 such inputs before other operations. Recovery transactions hit the weight bound sooner. Even ignoring the coinbase, only 644 of the 6,208 WU examples fit in four million WU. Real blocks have additional costs. Revisit pricing with full-block trials, including mixed modes, on slower hardware.

## Keeping the wallet recoverable

**The counter belongs to the signer.** A chain rescan cannot discover a canceled payment, an abandoned fee replacement or a partially signed transaction that never left a device. All of these can consume one-time keys. The following design requirements apply to a future production wallet. The demonstration uses fresh disposable keys and implements no persistent counter store.

### A wallet state machine

| Event | Required action |
|---|---|
| First use | Back up the seed, derivation information, tree shape and any pruning parameters. Check that the restored commitment matches. |
| Sign or change a fee | Reserve a fresh leaf exclusively. Advance and durably commit the counter before computing the signature. |
| Crash after reservation | Leave the reserved leaf consumed. Losing capacity is preferable to signing twice with one leaf. |
| Restore, rollback or conflicting devices | Disable stateful signing for that key. Use the stateless path with the original parameters and rotate into a fresh output. |
| Lost seed or missing parameters | Stop. Stateless signing cannot reconstruct missing secrets or guess an unknown tree configuration. |

### What the user should see

After any future activation, a capable wallet could generate fresh receiving addresses, return change automatically and offer a single migration review showing the amount, privacy impact and fee. Existing payees could still receive supported legacy payments while the sender moves their own change. A backup restore should show the larger fee before signing. It must never silently select an unprotected spending path.

### A cost that can surprise small holders

At a hypothetical ten litoshi per vB, an isolated 245 vB payment costs 2,450 litoshi. The recovery version costs 15,520. That difference can make a small coin uneconomic to recover. This branch retains the generic dust policy. A production wallet needs explicit recovery-cost estimates and safeguards for small outputs.

The [reference specification](https://github.com/SHRINCS/shrincs-bip/blob/dca921a87d3829b432669bca73ca5086ef8f8b5f/SHRINCS.md) governs counter safety and per-key usage limits. Multiple independent copies of a seed must never allocate leaves concurrently without a shared, rollback-resistant mechanism.

## Migration across the MWEB boundary

Litecoin's optional MimbleWimble Extension Block (MWEB) adds a separate migration problem. A peg-out turns a withdrawal from MWEB into a transparent base-chain output. That destination can carry the experimental commitment. A payment that stays inside MWEB continues to use its existing cryptography.

### A two-node experiment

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

## Alternatives and Bitcoin research

**Signature size is only one decision criterion.** The cost model holds the payment shape constant while changing the witness. It assumes public keys are revealed on spend. It does not claim that each candidate offers the same security level, wallet ergonomics or implementation maturity.

| Candidate | Public key + signature | Decision for this experiment |
|---|---|---|
| SHRINCS | 48 + 548 to 5,777 B | Test both paths. Compact mode requires durable state. |
| ML-DSA-44 | 1,312 + 2,420 B | Strong comparison point. Standardized, stateless, category 2. |
| Falcon-512 padded | 897 + 666 B | Attractive size. Evaluate signing complexity and device support separately. |
| SQIsign level I | 83 + 200 B | Very small proofs. Benchmark verification and review maturity first. |

Parameters come from the [SHRINCS draft](https://github.com/SHRINCS/shrincs-bip/blob/dca921a87d3829b432669bca73ca5086ef8f8b5f/SHRINCS.md), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [liboqs Falcon data](https://openquantumsafe.org/liboqs/algorithms/sig/falcon.html) and the [SQIsign project](https://sqisign.org/). Only SHRINCS is implemented in this branch.

### Three decisions in the Bitcoin discussion

**Hide keys.** [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) proposes Pay-to-Merkle-Root, removing Taproot's exposed key path. This can reduce long-term exposure. A script that discloses an ordinary public key when spent still faces risk during confirmation.

**Choose signatures.** A [December 2026 design discussion](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) explores SHRINCS, hybrid checks and P-521 in different script leaves. P-521 is still an elliptic curve. Requiring both proofs differs from allowing either proof. An independent curve-only route preserves that route's risks while it remains available.

**Decide what happens to old coins.** [BIP 361](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) explores a migration and retirement policy. Restricting the spending of dormant balances is a separate governance choice. These discussions and the [researchers' prioritization statement](https://delvingbitcoin.org/t/joint-statement-on-post-quantum-signature-prioritization/3166) confer no deployment authority on either network.

## Evidence and limits

The research fork starts from Litecoin Core [24.x at 8ea3727](https://github.com/litecoin-project/litecoin/commit/8ea37272881ecb70ea788fe1997f9620fb40c473). The verifier is a C++17 implementation using Core's SHA-256. An independently maintained [Python reference](https://github.com/SHRINCS/shrincs-bip/blob/dca921a87d3829b432669bca73ca5086ef8f8b5f/impl/shrincs.py) supplies signatures. The offline test reads public fixtures and requires no network download once built.

### What reviewers can check

| Layer | Evidence and limits |
|---|---|
| Primitive | Compare the three compiled vectors and regenerated signatures. Alter a root, message, index or encoded length. The sample covers selected encodings. |
| Policy | Check disabled and enabled behavior, fees, weight and the per-input charge reported in a block template. |
| Consensus | Submit a block containing a changed signature. Confirm rejection separately from relay. Disconnect and reconsider a valid block. |
| Wallet | Exercise change and a matured MWEB withdrawal with new keys. The external demo holds secrets in memory. |
| Cost | Recompute serialized sizes and benchmark verification. The results omit signing latency and wallet storage cost. |

### What would justify another stage?

Obtain independent cryptographic review of the draft and at least one more interoperable implementation. Test crash recovery with hardware-backed state, competing devices, fee replacement and restores. Study resource limits on low-power nodes and validate full blocks. Price recovery and dust under realistic fee conditions. Specify descriptor backups, hardware signing, multisignature workflows and migration of MWEB value before any deployment decision.

### How often can wallets afford recovery?

Suppose a fraction f of single-input payments uses recovery and every other payment uses the shortest possible signature. The mean is 245 + 1,307f vB. At 10% recovery the mean is 375.7 vB. At about 60% it reaches the 1,030 vB ML-DSA-44 comparison. Deeper stateful paths lower that threshold. These scenarios illustrate sensitivity to wallet behavior, with no assumption about actual recovery rates.

### Conclusion

The minimum case reduces the original ninefold estimate to about 2.2 times Taproot for a single payment. Its value depends on how often wallets can safely use that path. The most useful next experiment would measure the distribution of signing depths, retries and restorations across realistic wallet workloads. A single best-case payment cannot predict network capacity.

## Reproducing the study

Use a disposable checkout of [the research branch](https://github.com/BerkanYildiz/litecoin/tree/pq/regtest-shrincs) and a separate regtest data directory. Start with the [Unix build guide](../build-unix.md). The following commands assume installed build dependencies, SQLite wallet support, Python 3.10 or later and an active virtual environment.

### Build and test

```sh
./autogen.sh
./configure --without-gui --without-bdb --enable-bench
make -j4
python3 -m pip install blake3 ./test/functional/litecoin_scrypt
src/test/test_litecoin --run_test='*shrincs*'
python3 test/functional/feature_shrincs.py
src/bench/bench_litecoin -filter='SHRINCS.*'
python3 doc/shrincs/generate_figures.py
```

The native benchmark uses its own sampling protocol. It will produce new timings. The figure generator instead reads the original measurement CSV and recomputes the transaction model. The [signing guide](../../contrib/ltc-shrincs/README.md) includes the pinned source download, digest check, full fixture regeneration and the separate two-node demo.

### Data and source index

| Artifact | How to use it |
|---|---|
| [Model CSV](figures/model.csv) and [generator](generate_figures.py) | Inspect transaction shapes, lengths, weights and rounding in Figures 2 and 3. |
| [Timing CSV](figures/verification.csv) and [benchmark](../../src/bench/shrincs.cpp) | Inspect raw batch means and run a separate benchmark on your host. |
| [Functional test](../../test/functional/feature_shrincs.py) and [vectors](../../contrib/ltc-shrincs/vectors.json) | Recreate the funding transaction and four signed cases. |
| [Native tests](../../src/test/shrincs_tests.cpp) and [wallet demo](../../contrib/ltc-shrincs/demo.py) | Inspect network gating, witness handling and restoration. |

> **Research status.** Independent work for public review. No Litecoin network upgrade is scheduled by this document. The test vectors are public and have no value as secrets.
