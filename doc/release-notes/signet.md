Signet and mining
-----------------

- Litecoin Core keeps the existing Signet genesis, challenge, difficulty,
  ports and deployment settings. MWEB remains disabled on Signet.
- `getblockchaininfo` and `getmininginfo` now report `signet_challenge` on
  Signet. Include `"rules": ["signet", "mweb", "segwit"]` in Signet
  `getblocktemplate` requests. Missing rules now return an error before a
  long poll waits for a new block.
- When MWEB is active, `generateblock` places the requested transactions
  between the coinbase and the mandatory final HogEx transaction.
- The Signet miner preserves MWEB template data and reports rejected block
  submissions as errors. The faucet helper now requires an explicit
  `--faucet` URL. See the [Signet tools guide](../../contrib/signet/README.md).
