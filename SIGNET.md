# Litecoin Signet

Select Signet with `-signet` or `-chain=signet` in `litecoind`, `litecoin-qt` and
`litecoin-cli`. Litecoin Core uses `OP_TRUE` (`51`) as the default Signet
challenge, so local mining needs no signing key.
The P2P and RPC ports default to `39335` and `39332`. The local target for
incoming onion connections is `127.0.0.1:39336` so the IPv4 listener can use
`39335`. Address prefixes are `tltc` for Bech32 and `tmweb` for MWEB.

## Reuse an existing directory

Stop the previous client and back up the directory, including the wallets.
Use a copy for the first start. Newer database formats may prevent a downgrade.
Set `-datadir` to the **parent** of the existing `signet` folder and keep the
original `-blocksdir` setting if you used one.

| Litecoin Core network | Daemon options | Genesis hash |
| --- | --- | --- |
| Default Signet | `-signet` | `41b5ad040995f9deab05f0a61c0e992164f6e689a8ea32a4b7450bd313210a43` |
| Legacy Signet | `-signet -signetlegacy` | `5557c281d5f0f394bd38c9c4c6bd641d2920ffae34a3c7713da43eb2ce80a4aa` |

For example, if Litecoin Core stored default Signet data in `D:\Litecoin\signet`, run

```powershell
litecoind -signet -datadir="D:\Litecoin"
```

If the node pruned old blocks, keep its `prune` setting in `litecoin.conf`
or pass the same value at startup. Use `-prune=1` for manual pruning or the
previous size target in MiB for automatic pruning. For a manually
pruned Litecoin Core directory, run

```powershell
litecoind -signet -datadir="D:\Litecoin" -prune=1
```

If pruning is disabled after blocks have been pruned, startup fails with a
request to reindex. Restore the pruning setting to reuse the directory
without redownloading the chain. Check `pruned` and `pruneheight` in
`getblockchaininfo`.

For a directory created on the legacy Signet, run

```powershell
litecoind -signet -signetlegacy -datadir="D:\Litecoin"
```

You can save `signetlegacy=1` in the `[signet]` section of that directory's
`litecoin.conf`. Legacy mode keeps the earlier default challenge, fixed
difficulty and deployment rules. For either network, keep any custom
`-signetchallenge=<hex>` used when the directory was created.

Check the genesis with `litecoin-cli -signet getblockhash 0` and the current
tip and challenge with `getblockchaininfo`. Pass the same `-datadir` to the
CLI if you use a custom path. If the node reports a mismatch, check the
directory, legacy setting and challenge before trying again. A reindex cannot
convert one network's history into the other. Use separate data directories
to run both networks.

## Custom networks and peers

Set `-signetchallenge=<hex>` once with a nonempty hexadecimal script. Nodes
must agree on both the genesis and the challenge. The challenge determines
the network message start bytes. The default is `54d26fbd`.

There are no built-in seeds. Repeat `-signetseednode=<host[:port]>` to request
peer addresses from specific nodes on Signet. You can also use `-seednode`,
`-addnode` or `-connect`.

After a long pause, a Litecoin Core peer may still be in initial block download
and ignore the first request for headers. When that peer announces a new
block, this node retries the unanswered request once on the same connection.
If the network remains idle, connect to a peer with a current tip.

## Mining

With a loaded wallet on the default Signet, run

```powershell
$address = litecoin-cli -signet getnewaddress
litecoin-cli -signet generatetoaddress 1 $address
```

To choose which ordinary transactions to mine, use `generateblock` with
an ordered list or `[]` for an empty list. After MWEB activates, the node
automatically puts the mandatory HogEx transaction last. Leave it out of
the list.

Both `getblockchaininfo` and `getmininginfo` return the active script in
`signet_challenge`. For a challenge that requires signing, see the
[Signet miner guide](contrib/signet/README.md).

### Migrating Litecoin Core RPC clients

- Add `signet` to the `getblocktemplate` request alongside `segwit` and `mweb`.
  The request object is `{"rules":["segwit","mweb","signet"]}`. Include all
  three rules on long polls too. Incomplete template requests return error
  `-8` immediately, even with a current `longpollid`. Successful responses
  include `!signet` in `rules` and the script in `signet_challenge`. When the
  template contains `mweb`, preserve both that payload and the final HogEx
  transaction when constructing the block.
- For MWEB activation, read `deployments.mweb.active` from `getdeploymentinfo`.
  Older Litecoin Core builds report this under `softforks.mweb.active` in `getblockchaininfo`.

## Local migration tests

On Windows, run the Qt startup and shutdown test from PowerShell at the
repository root. Adjust the executable paths for your build. The test uses
a temporary directory, a loopback RPC port, no wallet and no peer connections.
It checks the default Signet genesis and challenge before requesting a clean
shutdown. If it fails, it prints the directory containing the logs.

```powershell
.\test\functional\windows_signet_qt.ps1 -QtExe .\src\qt\litecoin-qt.exe -CliExe .\src\litecoin-cli.exe
```

Run the following commands from a built checkout. The first test needs an
isolated network with ports `39335` and `39336` free. The other tests use the
`012e` Signet block file ending at height `6047` and the checked-in block
at height `6048`. Set `HISTORY` to that block file and `LITECOIN_CORE_DAEMON` to the
`litecoind` executable from the Litecoin Core build that created the history.

```sh
python3 test/functional/feature_signet.py --signet-default-listener
python3 test/functional/feature_signet_mweb.py --signet-history="$HISTORY"
python3 test/functional/feature_signet_mweb.py --signet-history="$HISTORY" --litecoin-core-daemon="$LITECOIN_CORE_DAEMON"
```

The second command replays activation with this build. The third uses the supplied
Litecoin Core daemon to create full and pruned directories, then opens both
with this build. Both use temporary directories and leave the original
history alone.
