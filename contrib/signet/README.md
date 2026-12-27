Contents
========
See [Litecoin Signet](../../SIGNET.md) for network selection and existing data directories.

getcoins.py
===========

On the [default Litecoin Signet](../../SIGNET.md#mining), you can generate
blocks locally to fund a wallet. If your network operates a compatible
faucet, set `FAUCET_URL` to its claim endpoint and `ADDRESS` to your
receiving address. From the repository root, run

```sh
python3 contrib/signet/getcoins.py --faucet "$FAUCET_URL" --addr "$ADDRESS"
```

The script needs Python's `requests` package. It sends `address`, `amount`
and `password` as form fields. Use `--amount` to change the default request
of 0.001 LTC. Supply `--password` or a `--captcha` URL if the faucet requires
one. Displaying a captcha also requires ImageMagick.

Omit `--addr` to request a new Bech32 address from a loaded wallet using
`litecoin-cli -signet`. Use `--cmd` to specify the CLI path. Arguments after
`--` replace the default `-signet` arguments, so include `-signet` there when
specifying a custom directory or wallet.

miner
=====

Use `miner` with a wallet that can satisfy the Signet challenge. The helper
imports Python's `blake3` package and the repository's `litecoin_scrypt`
extension. With a C++ compiler and the Python and OpenSSL development headers
installed, run these commands from the repository root in the Python
environment you will use for mining.

```sh
python3 -m pip install blake3 setuptools
(cd test/functional/litecoin_scrypt && python3 setup.py build_ext --build-lib ..)
python3 contrib/signet/miner --help
```

Pass each of `--cli` and `--grind-cmd` as one command string. Inside that
string, put single or double quotes around paths that contain spaces.
Backslashes are literal. The miner adds `-signet` to the CLI arguments.

For example, in PowerShell with a loaded Signet wallet, adjust the paths
and run these commands from the repository root.

```powershell
$bin = 'C:\Program Files\Litecoin\daemon'
$data = 'D:\Test Signet'
$address = & "$bin\litecoin-cli.exe" -signet "-datadir=$data" getnewaddress
$cli = "'$bin\litecoin-cli.exe' -datadir='$data'"
$grind = "'$bin\litecoin-util.exe' grind"
python contrib/signet/miner --cli="$cli" generate --address="$address" --min-nbits --grind-cmd="$grind"
```

The `calibrate` subcommand estimates a difficulty target for your hardware.

    cd src/
    MINER="../contrib/signet/miner"
    GRIND="./litecoin-util grind"
    $MINER calibrate --grind-cmd="$GRIND"
    nbits=1e00f403 for 25s average mining time

It defaults to estimating an nbits value resulting in 25s average time to find a block, but the --seconds parameter can be used to pick a different target, or the --nbits parameter can be used to estimate how long it will take for a given difficulty.

To mine the first block in your custom chain, you can run:

    CLI="./litecoin-cli -conf=mysignet.conf"
    ADDR=$($CLI -signet getnewaddress)
    NBITS=1e00f403
    $MINER --cli="$CLI" generate --grind-cmd="$GRIND" --address="$ADDR" --nbits=$NBITS

This will mine a single block with a backdated timestamp designed to allow 100 blocks to be mined as quickly as possible, so that it is possible to do transactions.

Adding the --ongoing parameter will then cause the signet miner to create blocks indefinitely. It will pick the time between blocks so that difficulty is adjusted to match the provided --nbits value.

    $MINER --cli="$CLI" generate --grind-cmd="$GRIND" --address="$ADDR" --nbits=$NBITS --ongoing

Other options
-------------

The --debug and --quiet options are available to control how noisy the signet miner's output is. Note that the --debug, --quiet and --cli parameters must all appear before the subcommand (generate, calibrate, etc) if used.

Use `--max-blocks=N` to stop after N accepted blocks. If `submitblock`
rejects a block, `generate` reports the reason and exits with a nonzero
status, including in `--ongoing` mode. Rejected blocks do not count toward N.

Use `--set-block-time=<unix-seconds>` for a single block. Without a
difficulty option, the miner uses `--min-nbits` to estimate the next block
time. The template still sets the difficulty. The timestamp must exceed
median time past and can be at most two hours in the future.

Instead of using a single address, a ranged descriptor may be provided via the --descriptor parameter, with the reward for the block at height H being sent to the H'th address generated from the descriptor.

Use `--min-nbits` to target the minimum difficulty from the active Signet genesis header. This selects `1f00ffff` on the default network and `207fffff` with `-signetlegacy`.

By default, the signet miner mines blocks at fixed intervals with minimal variation. If you want blocks to appear more randomly, as they do in mainnet, specify the --poisson option.

Combine `--ongoing` with `--multiminer` to split work across miners. Give
each miner its own assignment. For equal shares, use `--multiminer=1/3`,
`--multiminer=2/3` and `--multiminer=3/3`. For shares of 10%, 45% and 45%,
use `--multiminer=1-10/100`, `--multiminer=11-55/100` and
`--multiminer=56-100/100`. The previous block hash determines who mines
each subsequent block, so one miner can receive several turns in a row.

By default, a worker starts mining immediately, even when `--multiminer`
assigns the next block to another worker. Until it mines its first accepted
block, it ignores the schedule and `--backup-delay`. Workers that restart
together may therefore compete for the same block. Set `--standby-delay`
above zero to make a worker wait from startup.

Once the schedule applies, a backup miner waits five minutes after another
miner's block is due before taking over. Set `--backup-delay` in seconds to
stagger backups, for example 300 for the first and 360 for the second.

Set `--standby-delay=<seconds>` to wait before mining as a backup. With
only the genesis block present, the delay starts when the miner first sees
genesis. It keeps checking the tip while waiting. If another miner finds
the first block, the standby miner schedules from the new tip instead.

Advanced usage
--------------

The `generate` command turns a block template into a PSBT, signs it and
places the solution in the coinbase. It then solves the block and submits it
to the node. Once MWEB activates, `genpsbt` and `solvepsbt` preserve the
template's `mweb` payload along with its HogEx transaction.

To run these steps individually, use

    $CLI -signet getblocktemplate '{"rules": ["signet","mweb","segwit"]}' |
      $MINER --cli="$CLI" genpsbt --address="$ADDR" |
      $CLI -signet -stdin walletprocesspsbt |
      jq -r .psbt |
      $MINER --cli="$CLI" solvepsbt --grind-cmd="$GRIND" |
      $CLI -signet -stdin submitblock

This is intended to allow you to replace part of the pipeline for further experimentation (eg, to sign the block with a hardware wallet).

