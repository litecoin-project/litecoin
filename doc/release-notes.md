Litecoin Core 24.0.1 Release Notes
==================================

This is a one-way upgrade
-------------------------

> [!WARNING]
> **Back up every wallet and the entire data directory before starting
> Litecoin Core 24.0.1.** Shut down the old version completely before copying
> files. Keep these backups separate from future backups.
>
> `litecoind` automatically upgrades older MWEB databases at startup. Loading a
> wallet can also upgrade its MWEB records. **Older versions cannot use the
> upgraded data.** Reinstalling the old software will not undo these changes.
> To [downgrade](#mweb-database-upgrades-and-downgrades), you will need your
> pre-upgrade wallet backups.

Litecoin Core 24.0.1 adds support for MimbleWimble Extension Blocks (MWEB)
to descriptor wallets and partially signed transactions (PSBTs). It improves
synchronization, block validation and wallet recovery. Mainnet is enabled
by default.

Litecoin Core is based on
[Bitcoin Core 24.0.1](release-notes/release-notes-24.0.1.md) and includes
selected fixes from Bitcoin Core 24.1 and 24.2. Litecoin keeps its own
[transaction replacement defaults](#transaction-replacement-defaults).

[Report bugs on GitHub](https://github.com/litecoin-project/litecoin/issues).

How to upgrade
==============

After completing the backups, run the installer on Windows, replace
`/Applications/Litecoin-Qt.app` on macOS, or replace `litecoind` and
`litecoin-qt` on Linux.

MWEB database upgrades and downgrades
-------------------------------------

- **The node database upgrade is one-way.** When v24 finds legacy MWEB
  records, the GUI asks for confirmation and `litecoind` upgrades them
  automatically at startup. Older versions cannot use the upgraded database.
- **Wallet records can also change on load.** The wallet upgrades older MWEB
  coin and transaction records, including transactions stored under their
  first kernel hash. Wallets that write these records require v24 or later,
  even if they still use legacy keys. The upgrade removes stored per-output
  MWEB spend keys. The wallet derives them when signing.

To downgrade, restore the pre-upgrade data directory or download the
blockchain again in a fresh directory. Use compatible pre-upgrade wallet
backups. Downloading the blockchain cannot restore wallets.

Legacy and descriptor wallets
-----------------------------

Existing legacy wallets remain supported. Upgrading the node does not convert
them to descriptor wallets. New wallets use SQLite and descriptors by default.
Applications that depend on legacy RPCs such as `importmulti` or `dumpprivkey`
can still pass `descriptors=false` to `createwallet`.

Wallets from before 0.21.2 are no longer upgraded for MWEB when they are
loaded. Until you run the `upgradewallet` RPC, they don't give out MWEB
addresses, and their balance doesn't include MWEB coins. This also applies to
old backups. Run `rescanblockchain` after the upgrade to find MWEB coins that
the wallet has already received.

The experimental `migratewallet` RPC converts an unencrypted legacy wallet to
a descriptor wallet. It creates a `<wallet name>-<timestamp>.legacy.bak`
backup and may create separate `_watchonly` and `_solvables` wallets.
Encrypted wallet migration is currently unsupported. Back up all resulting
wallets after migration and keep the original backup for recovery.

Migration preserves MWEB history, receiving addresses and imported keys.
Address book labels and purposes survive a restart, including in the
`_watchonly` and `_solvables` wallets. The legacy wallet file is only replaced
when migration is complete, so a failed or interrupted migration leaves it
intact. See [MWEB wallet migration](mweb/migration.md) for details.

Settings and startup
--------------------

- Remove the obsolete `-rescan` startup option. Use `rescanblockchain` to
  request a wallet rescan.
- The node reads `banlist.json` and ignores `banlist.dat`. If you maintain
  manual bans, record them with `listbanned` before upgrading and reapply
  missing entries with `setban`.
- Node settings changed in the GUI, including pruning and proxy settings,
  are saved in `settings.json` and also apply to `litecoind`. They take
  precedence over `litecoin.conf`. Command-line options take precedence over
  both files.
- By default the wallet refuses to load a file whose recorded genesis block
  belongs to a different network.
- With fee estimation enabled, the node writes `fee_estimates.dat` hourly
  and at shutdown. On startup it ignores files older than 60 hours.
  After a long shutdown, `estimatesmartfee` may report insufficient data
  until the node observes more transactions and blocks. The debug option
  `-acceptstalefeeestimates=1` loads older estimates on regtest only.
- `litecoind -daemonwait` waits for initialization to finish before returning.
  `litecoin-cli -rpcwaittimeout` limits how long `-rpcwait` waits for the RPC
  server. The new `-addrinfo` option shows address counts by network.
- `litecoin-cli -getinfo` now prints a human-readable summary. Scripts that
  parse JSON should call the individual RPCs, such as `getblockchaininfo`
  and `getnetworkinfo`, directly.

Notable changes in 24.0.1
=========================

Descriptors and wallet recovery
-------------------------------

- [MWEB descriptors](mweb/mweb-descriptors.md) support a range of addresses
  or a single address. A watch-only `mweb(...)` descriptor contains the
  private scan key and a public spend key. **Keep it confidential.** It lets
  the holder identify incoming payments and see amounts.
- New descriptor wallets use separate MWEB receive and change descriptors
  and generate a fresh address for automatic MWEB change. When recovering
  from descriptors, **restore both** and preserve their `internal` flags.
  Migrated wallets still recognize the legacy fixed change address.
- [`listdescriptors`](descriptors.md) exports hardened paths with `h` and
  uses `next_index` for ranged descriptors. Its `descriptors` array can be
  passed directly to `importdescriptors`, even after the keypool is exhausted.
- The Receive tab lets you choose the address type. New descriptor wallets
  support both `mweb` and Taproot (`bech32m`) in `getnewaddress`.
  Taproot descriptors accept `multi_a()` and `sortedmulti_a()`. Watch-only
  wallets can track Miniscript policies in `wsh()` descriptors.
- Restore wallet backups from the GUI or with `restorewallet`. Builds with
  experimental external signer support can use `-signer`, `enumeratesigners`
  and `walletdisplayaddress`.
- A wallet newer than the chain tip can now load without rescanning older
  blocks, even on a pruned node.
- Locking an encrypted wallet now wipes the buffer holding its decrypted
  master key.
- Legacy wallets with MWEB keychains reject seed replacement with `sethdseed`.
  They also exclude transparent outputs paid directly to MWEB spend keys
  from the spendable balance.
- MWEB range proofs now bind nonce generation to the output message. During
  a rescan, senders may recognize older outgoing payments without being able
  to recover their amounts from the proofs. Recipient scanning is unchanged.

Payments and transaction history
--------------------------------

- The GUI, `send` and `sendmany` can pay transparent and MWEB recipients in
  one transaction. Fee subtraction applies only to the selected recipients.
  The Send tab automatically handles transfers into MWEB (peg-ins) and
  back to the main chain (peg-outs). The separate Advanced MWEB controls
  have been removed. Coin Control lets you select MWEB coins and copy their
  output IDs.
- `sendall` spends eligible coins or a specified set of inputs without
  creating change. It can combine transparent and MWEB funds. Any amount
  left after fixed payments and fees is split among recipients for whom
  no amount was specified. MWEB coins of 0 stay in the wallet unless you
  select them.
- The wallet refuses to send 0 to an MWEB address, which 0.21 allowed.
- The wallet can try grouping inputs by address to avoid partial spends
  without consuming an extra change address. This applies to transparent
  and MWEB change.
- To select an MWEB coin, pass `{"mweb_out":"<output-id>"}` using the
  64-character hexadecimal ID from `listunspent`. Use this form in `send`,
  `sendall`, `walletcreatefundedpsbt` and `lockunspent`. Transparent inputs
  use `txid` and `vout`. Locks can survive restarts with `persistent=true`.
- Legacy and descriptor wallets count a received MWEB output once, even
  when a rescan finds it before the full transaction arrives. A shared
  kernel alone cannot confirm an entire payment. The GUI and
  `listwallettransactions` track conflicts across reorganizations and avoid
  duplicate entries for peg-outs. The six-block peg-out maturity rule remains
  in effect.
- Wallet sync and rescans now look up the transactions an MWEB block can
  affect, avoiding a scan of the entire wallet for every block.
- Balance and history queries now skip conflicted HogEx transactions after
  a reorganization, fixing a wallet crash.
- The GUI's Overview tab shows only the five most recent transactions,
  even as new payments arrive.

Partially signed transactions
-----------------------------

- `createpsbt` and `walletcreatefundedpsbt` **default to PSBT version 2**.
  MWEB requires version 2. For transparent transactions, pass `psbt_version=0`
  for compatibility with older signers or `joinpsbts`.
- `converttopsbt` and "Create Unsigned" in the GUI use version 0 for
  transparent transactions, and version 2 for MWEB transactions. `send` and
  `sendall` with `psbt=true` always use version 2, which Litecoin Core 0.21
  and Electrum-LTC 4.8.3 cannot read.
- The GUI now loads binary `.psbt` files without dropping bytes that match
  whitespace characters.
- `createpsbt` accepts `mweb_out` inputs and treats transparent destinations
  as peg-outs when all inputs are MWEB. Use `walletcreatefundedpsbt` to mix
  transparent and MWEB inputs or fund an MWEB payment. `createrawtransaction`
  and `fundrawtransaction` cannot create or fund MWEB drafts.
- Treat MWEB PSBTs as private. They can contain amounts, scan keys and
  shared secrets that are hidden in a normal broadcast transaction. With the
  scan key (view key), anyone can see all MWEB transactions and amounts of the
  wallet, so the GUI shows a warning if a PSBT contains it.
- `utxoupdatepsbt` and `combinepsbt` handle MWEB input data. `decodepsbt` and
  `analyzepsbt` account for peg-ins, peg-outs and kernel fees. The wallet
  checks that amounts balance, peg-ins match their kernels and input data
  agrees with known coins. It refuses to complete a partially signed MWEB
  component.
- The wallet refuses to sign a PSBT with an MWEB fee above `-maxtxfee`.
  Whatever the outputs of an MWEB draft leave over becomes its fee, so a
  missing change output could otherwise go to the miners unnoticed.
- PSBT parsing rejects `non_witness_utxo` on MWEB inputs and checks
  previous-output indexes before use.
- **Review externally signed peg-ins carefully.** The creator of a peg-in
  kernel can change the MWEB outputs even after the transparent inputs are
  signed. By default, `walletprocesspsbt` refuses to sign those inputs if
  another wallet created the kernel. Only set `trust_mweb_signer=true` if
  you trust that signer. The GUI asks for confirmation. For already signed
  MWEB outputs, `decodepsbt` sets `outputs[].mweb.unverified` because it cannot
  verify the stated amounts and recipients.

MWEB transaction identifiers
----------------------------

- For a complete MWEB-only transaction, including a pure peg-out, the
  wallet and RPCs use the BLAKE3 hash of the full MWEB transaction for both
  `txid` and `wtxid`. Litecoin Core 0.21 used the first kernel hash.
  Applications that store transaction IDs should refresh them from the
  wallet. Individual kernel IDs remain available in `vkern[].kernel_id`.
- For a transaction with both transparent and MWEB data, the `txid` stays
  the same. The relay `wtxid` now covers the attached MWEB payload. Blocks
  carry MWEB data separately, so their witness commitments are unchanged.

MWEB relay compatibility
------------------------

MWEB peers can advertise
[`NODE_MWEB_TXID`](mweb/serialization.md#mweb-only-transaction-relay)
(service bit 22) alongside `NODE_MWEB` to use the full transaction hash for
MWEB-only announcements and requests. Older MWEB peers and light clients
use the first kernel hash. This negotiation is independent of `wtxidrelay`.
The legacy ID works only for relay while the transaction is in the mempool.
RPC lookups still require the full transaction ID.

Synchronization, validation and storage
---------------------------------------

- Nodes check cumulative work before permanently storing a chain of headers.
  This can require downloading the headers twice during initial sync. Scrypt
  proof-of-work checks run in parallel and skip known headers. If a peer
  disconnects during either phase, another preferred peer can resume the sync.
  The `presynced_headers` field in `getpeerinfo` reports progress. The node
  releases the memory used to buffer headers when synchronization ends.
- The node computes the `peers.dat` checksum as it writes the file, preventing
  checksum mismatches if the peer address list changes during a save.
- Compact blocks can be downloaded concurrently from multiple peers, improving
  recovery when a peer withholds a block.
- Nodes check MWEB bodies against the committed header, revalidate bodies
  read from disk and defer fast relay until the block connects. A mismatched
  body can be discarded without permanently rejecting the valid block with
  the same hash. Duplicate deliveries preserve the original source.
- Nodes retry downloads after discarding invalid MWEB data, bound peg-out
  counts before allocating memory and send compact filters as buffer space
  becomes available. `-debug=net` no longer logs full transaction and block
  hex during sync.
- The node retains the mainnet rules from 0.21.5.8 for MWEB input metadata,
  frozen outputs, kernel lock heights and nonempty peg-out and extra-data
  fields.
- MWEB memory use counts toward chainstate and mempool limits. Nodes limit
  witness stack allocations, repeated orphan processing and requests for
  MWEB state across peers.
  Transactions that have left the mempool may return `notfound` when requested.
- Pruned nodes [compact spent history](mweb/store.md#spent-history-compaction)
  in MWEB while retaining data needed for reorganizations back to the
  pruning boundary. Compaction needs temporary disk space and can resume
  after interruption. Unpruned nodes retain the full history.
- Networking supports I2P through `-i2psam`, CJDNS through `-cjdnsreachable`
  and NAT-PMP port mapping through `-natpmp`. Tor v2 onion services are no
  longer supported.
- Incoming Tor connections now have their own default port, 9334 (testnet:
  19336, signet: 39336, regtest: 19445), instead of sharing the P2P port. If
  `HiddenServicePort` in your `torrc` points to `127.0.0.1:9333`, change it to
  `127.0.0.1:9334`. Otherwise, the node still accepts these connections but
  no longer recognizes them as Tor.
- With `-i2pacceptincoming=0`, each successful outbound I2P connection uses a
  fresh address. If a connection attempt fails, the node can reuse the
  session. The node requests one tunnel in each direction for transient
  sessions and three in each direction for persistent sessions.

MWEB mempool and mining policy
------------------------------

- Standard relay limits each transaction to 1,000 MWEB inputs and 4,000
  MWEB weight units. The wallet refuses to create a payment above either
  limit. Split it across multiple transactions.
- Mempool admission, eviction and relay ranking count each MWEB weight
  unit as 100 virtual bytes. At the default minimum relay rate the charge
  remains 100 litoshis per unit. A higher mempool minimum now applies to
  MWEB weight too, and the wallet adjusts its fee calculation accordingly.
- Transactions that share an MWEB kernel or create the same MWEB output
  conflict in the mempool. Connecting a block removes conflicting entries.
  The mempool also rejects peg-outs to peg-in scripts.
- Package validation rejects transactions that duplicate MWEB outputs or
  kernels across a package. After blocks connect or disconnect, the mempool
  maintains dependencies and corrects ancestor and descendant totals. The
  cache of mined MWEB transactions kept for reorganizations is memory-limited.
- Block assembly accounts for MWEB fees in package selection and checks
  aggregate input and weight limits. Mining software must continue to
  include both `segwit` and `mweb` in the `getblocktemplate` rules and
  preserve the final transaction that commits to the extension block
  (HogEx) and its dependencies. See the
  [MWEB mining guide](mweb/mining-changes.md).

Dormant MWEB peg-out-only mode
------------------------------

**There is no scheduled activation.** The `mwebexit` deployment (bit 5)
is disabled by default on every network and omitted from `getdeploymentinfo`
while disabled. Upgrading leaves ordinary MWEB payments and peg-ins available.

If activated, the [peg-out-only rules](mweb/consensus.md#pegout-only-mode)
would prohibit peg-ins and new MWEB outputs, including change. Ordinary
wallet sends would use transparent coins only. The wallet would continue
scanning existing coins.

The `sweepmweb` RPC and the **Sweep MWEB** button on the Send tab are
available only in this mode. By default, the RPC signs and submits a
transaction that sends all available confirmed MWEB funds, less fees,
to one transparent address. Use `inputs` to select a subset of coins or
`psbt=true` to prepare an unsigned transaction for offline signing.

**A [sweep](mweb/quantum_resistance.md#wallet-behavior) discloses each selected
input's amount and original blinding factor, even in an unsigned PSBT.**
Broadcasting makes those details public permanently. You must explicitly
set `confirm_reveal=true` in the `sweepmweb` options and again when signing
a sweep with `walletprocesspsbt`. The GUI asks for confirmation.

Main-chain data-carrier policy
------------------------------

- Main-chain transactions may now contain multiple `OP_RETURN` outputs.
  The default `-datacarriersize` is 100,000 bytes across all their
  scriptPubKeys, including `OP_RETURN` and push opcodes but excluding output
  serialization overhead. The 400,000-weight-unit standard transaction limit
  still applies. These are relay and mining policies only.
- `-datacarrier=0` disables data-carrier relay and mining. Setting
  `-datacarriersize=83` allows 83 bytes in total across any number of
  main-chain outputs. The rejection reason for exceeding the main-chain
  budget has changed from `scriptpubkey` to `datacarrier`.
- MWEB peg-out scripts retain their restrictions. A peg-out `OP_RETURN` is
  limited to 83 script bytes, or a smaller configured data-carrier limit, and
  must be the transaction's only `OP_RETURN`, including main-chain outputs and
  peg-outs from every kernel. Disabling data carriers also disables them for
  peg-outs. Peg-out script-type, dust, and bare-multisig checks still apply.
- `getmempoolinfo` now returns `maxdatacarriersize`, the configured main-chain
  aggregate budget or 0 when disabled, and `permitbaremultisig`.

Transaction replacement defaults
--------------------------------

- Litecoin Core keeps transaction replacement disabled by default
  (`-mempoolreplacement=0`, `-mempoolfullrbf=0`). Set `-mempoolreplacement=1`
  for opt-in replace-by-fee (RBF). Setting `-mempoolfullrbf=1` allows
  replacements without requiring a signal, even when opt-in RBF is off.
  `getmempoolinfo` reports both settings as `enablerbf` and `fullrbf`.
- Wallet signaling defaults to off (`-walletrbf=0`). An explicit `fee_rate`
  in `sendtoaddress` or `sendmany` enables signaling on transparent inputs
  unless you also specify `replaceable=false`.
- `bumpfee` and `psbtbumpfee` now ignore abandoned descendants. A child
  transaction that leaves the mempool can still block a fee increase until
  you abandon it with `abandontransaction`.
- **`createrawtransaction` and `createpsbt` signal RBF when both `replaceable`
  and the transparent input's `sequence` are omitted.** They select sequence
  `0xfffffffd`. Pass `replaceable=false` to opt out and check any explicit
  input sequences.

RPC and REST compatibility
--------------------------

Clients upgrading from 0.21 should check the following response changes.

| Interface | What to use in v24 |
| --- | --- |
| `getblockchaininfo` | Query `getdeploymentinfo` for soft fork status. The `softforks` field was removed. |
| `getpeerinfo` | Use `connection_type` and `permissions`. The `addnode`, `whitelisted` and `banscore` fields were removed. |
| Decoded scripts | Use `address` when available and `desc` for the descriptor. The `addresses` and `reqSigs` fields were removed. |
| Verbose mempool entries | Use `fees.base`, `fees.modified`, `fees.ancestor` and `fees.descendant`. All four are in LTC. The removed `ancestorfees` and `descendantfees` fields were in litoshis. |
| MWEB mempool entries | The nested `mweb` object was removed. Read `mwebweight`, `ancestormwebweight` and `descendantmwebweight` directly from the entry. |
| Decoded transactions | Look for `output_id` on MWEB inputs and outputs in `vin` and `vout`. The `ismweb` flag is gone from these entries. Transaction weight fields are `weight` and `mweb_weight`. |
| Wallet history | The old `partial_mweb` object was removed. Individual entries can identify an MWEB output by `mweb_out` or a peg-out by `pegout` (`kernel_id:position`). |

- `gettransaction`, `listtransactions` and `listsinceblock` include `wtxid`
  and can report `parent_descs` on receipts. `listsinceblock` accepts
  `include_change`. The `receivedby` RPCs count mature coinbase receipts and
  accept `include_immature_coinbase`.
- The `maxfeerate` limit of `sendrawtransaction` and `testmempoolaccept` also
  applies to MWEB weight, at 100 virtual bytes per unit.
- `testmempoolaccept` checks packages of up to 25 transactions, with parents
  first. `gettxspendingprevout` finds mempool spends of specified outpoints.
  `simulaterawtransaction` estimates a transaction's effect on wallet balance.
- `getblock` verbosity 3 adds input `prevout` data for unpruned blocks on
  the active chain. `getblockfrompeer` requests a block from a specific peer.
  The optional `-coinstatsindex` enables historical `gettxoutsetinfo` queries.
- Keep `-rpcserialversion=2` (the default) to include MWEB data in raw
  transaction and block hex. Versions 0 and 1 omit MWEB data.
- `getpeerinfo` skips peers that disconnect before the node can collect
  their statistics.
- `createmultisig` rejects `"unknown"` as an address type. `validateaddress`
  and `getaddressinfo` report more specific errors for malformed Bech32,
  Bech32m and MWEB addresses.
- The help for `createwallet`, `loadwallet`, `unloadwallet` and `restorewallet`
  clarifies that the `warning` string can contain multiple messages separated
  by newlines.
- The [REST](REST-interface.md) endpoints `/rest/headers/` and
  `/rest/blockfilterheaders/` accept a `count` query parameter, defaulting
  to five. Both endpoints return HTTP 400 for malformed URIs. The old
  paths with the count embedded are deprecated.

Builds and test networks
------------------------

- Release builds use Guix. Building from source requires a C++17 compiler,
  OpenSSL and libfmt. SQLite enables descriptor wallets and Berkeley DB
  enables legacy wallets. The standalone `libbitcoinconsensus` library
  does not validate MWEB.
- The locked memory allocator now includes the standard headers needed to
  build with GCC 13.
- Custom signets can use `-signetchallenge` and `-signetseednode`. On
  regtest, MWEB addresses now start with `rmweb1` and the option
  `-testactivationheight=segwit@<height>` replaces `-segwitheight`.

Credits
=======

Thanks to the Litecoin Core and Bitcoin Core contributors, reviewers,
translators, and testers.
