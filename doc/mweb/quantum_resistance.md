# MWEB pegout-only mode

The [Litecoin migration proposal](https://gist.github.com/DavidBurkett/51db30d6cfc614cc29ce24a87c7ef3de) includes a contingency for withdrawing existing MWEB funds if confidential transactions can no longer safely protect the supply.

The `mwebexit` versionbits deployment uses bit 5 and is disabled by default on every network. There is no scheduled activation. Enabling it on a public network would require a separate deployment decision. For a future miner-signaled deployment, use time-based parameters. Litecoin's height-based deployment logic can force lock-in at timeout.

## What a withdrawal proves

An MWEB output stores a commitment to its amount. A withdrawing wallet reveals the amount and the original blinding factor used **before** the switch operation. Nodes repeat that operation and compare the result to the commitment on the actual unspent coin. They also check that the disclosed inputs pay for all pegouts and fees exactly. No new MWEB outputs can be created.

For example, a withdrawal spending inputs of 2 LTC and 3 LTC with a fee of 0.001 LTC must pay out 4.999 LTC. The balance held in HogEx falls by 5 LTC. The [consensus rules](consensus.md#pegout-only-mode) apply to the whole extension block, so independent withdrawals can still be aggregated.

This protects value accounting subject to the binding of the switch openings and the integrity of the pre-activation UTXO set. The opening itself conveys no authority to spend. The existing input and kernel signatures and stealth checks still authorize spending. Individual coins remain dependent on secp256k1, as ordinary Litecoin coins do. This deployment supplies no post-quantum ownership protection and cannot correct past inflation.

## Wallet behavior

When the rules apply to the next block, ordinary sends use transparent coins only. New MWEB addresses, pegins, MWEB payments and MWEB change are disabled. Existing balances, scanning and coin recovery remain available.

**Privacy warning** — both the PSBT and the broadcast transaction disclose every selected input's amount and original blinding factor. Anyone receiving the PSBT can see these details. Broadcasting makes them public permanently. Combining inputs can link them to each other and to the payout. Cancelling a withdrawal or reorganizing the chain cannot revoke a disclosure.

In Qt, choose **Sweep MWEB** on the Send tab, enter a transparent destination and review the payout and fee. The PSBT dialog supports signing, broadcasting, copying and saving.

Use the following RPCs to prepare and sign an unsigned PSBTv2.

```sh
litecoin-cli sweepmweb "<transparent-address>" '{"confirm_reveal":true,"psbt":true}'
litecoin-cli -named walletprocesspsbt psbt="<unsigned-psbt>" confirm_reveal=true
litecoin-cli finalizepsbt "<signed-psbt>"
litecoin-cli sendrawtransaction "<final-hex>"
```

Omit `psbt` to sign and submit directly. The default selects available confirmed, unlocked MWEB coins. Use `"inputs":[{"mweb_out":"<output-id>"}]` to select a subset, including when the full sweep exceeds relay limits. Use `fee_rate` in litoshis per virtual byte for the transparent output or choose `conf_target` and `estimate_mode`. The MWEB weight fee is added separately. The destination receives the selected total less the fee, with no change. Normal pegout maturity applies.

A watch-only wallet can prepare a sweep. A signer needs the corresponding wallet keys and address data. The public key exchange information in the PSBT allows an offline wallet with the matching active keychain to recover the shared secret locally. Check the payout and fee before signing. No extra ownership proof or wallet migration is required. A coin for which the wallet cannot recover a matching pre-switch blind cannot be swept.

## Regtest

Run `test/functional/mweb_exit.py` to exercise a time-based transition using `-vbparams=mwebexit:<start-time>:9223372036854775807`. The test activates MWEB first and funds coins under the original rules. Check `getdeploymentinfo` for the next block's deployment status. A disabled deployment is omitted from that RPC.
