Signet
------

The default Litecoin Signet now matches Litecoin Core Plus and uses
`OP_TRUE` (`51`). Existing Core Plus directories can use `-signet`.
For a directory created by the previous litecoin-patched Signet, add
`-signetlegacy`. Preserve any custom `-signetchallenge` in both cases.
See [Signet directory selection](../../SIGNET.md#reuse-an-existing-directory).

`getblockchaininfo` and `getmininginfo` report `signet_challenge` on Signet.
`-signetseednode` accepts multiple seed addresses.
