Signet
------

Litecoin Core now uses `OP_TRUE` (`51`) as the default Signet challenge.
Use `-signet` for directories with a genesis hash starting with `41b5ad04`.
For legacy directories with a genesis hash starting with `5557c281`, add
`-signetlegacy`. Preserve any custom `-signetchallenge` in both cases.
See [Signet directory selection](../../SIGNET.md#reuse-an-existing-directory).

`getblockchaininfo` and `getmininginfo` report `signet_challenge` on Signet.
`-signetseednode` accepts multiple seed addresses.
