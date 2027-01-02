# LIP005 pool client

Use `pool.py` to prepare a Litecoin block template and check the finished block against your choices. Each pool owns a local JSON policy file. The client uses the Python 3 standard library and defaults to `litecoin-cli -regtest` with the frozen v3 profile. It never signs, mines, submits a block or changes node settings.

## Start with an ordinary template

Run these commands from the source root with this build's `litecoin-cli` on your path. To use another binary or data directory, put `--cli /path/to/litecoin-cli --datadir /path/to/node` before the policy filename. See [regtest activation](../../doc/lips/implementation.md#regtest-activation) for node setup.

```sh
python3 contrib/lip005/pool.py pool-a.json init
python3 contrib/lip005/pool.py pool-a.json inspect
python3 contrib/lip005/pool.py pool-a.json template > job.json
```

`init` creates a new file with the node's wire-order Litecoin genesis and an empty `registrations` object. It refuses to overwrite an existing file. `inspect` shows the saved policy, observed tips, selected operations and exact template request. By default the client requests an ordinary template before activation and advertises the `lip005` rule once the next block enforces it.

## Opt in to LIP005 signaling

To signal readiness on a private regtest deployment, add the top-level boolean `"signal": true` to the policy. Keep any existing `profile` pin and registration choices. A minimal regtest example follows.

```json
{
  "networkgenesis": "f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853",
  "registrations": {},
  "signal": true
}
```

The client queries `getdeploymentinfo` for the same Litecoin parent as `getlip005info`. When BIP9 or BIP8 reports `status_next` of `started` or `locked_in`, the request adds `lip005` to `rules` and `inspect` shows the bit number in `signal`. At the first signaling boundary, Core still reports the current status as `defined` and omits the bit. The client reads it from `vbavailable["!lip005"]` on a template for that parent. No peg instructions are sent before enforcement.

Keep the top three version bits at `001` and the indicated bit set when assembling signaling work. The client checks the template's advertised bit and version. `check` also verifies the assembled header. Once `nextactive` is true, normal registration, voting and payout choices apply regardless of `signal`. Remove `signal` or set it to `false` to turn off voluntary signaling. Refresh work after changing the policy. This setting leaves disabled deployments unchanged.

## Preview a candidate LIP-0009 profile

<a id="preview-a-candidate-lip007-profile"></a>

To reproduce the production manifest offline, save all eight fields below in `candidate.json`. This example uses synthetic regtest inputs for checking the encoding. Public activation remains disabled and no public parameters are selected.

```json
{
  "networkgenesis": "f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853",
  "algorithm": 1,
  "aux": true,
  "genesis_time": 0,
  "initial_target": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "limit": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "spacing": 60,
  "epoch": 60
}
```

Use 64 lowercase hex characters in wire order for each 32-byte value. Reverse the bytes of Litecoin's displayed genesis hash. Targets are little-endian integers with `0 < initial_target <= limit`. Choose algorithm 1 for Scrypt or 2 for SHA256d. Only Scrypt permits `aux: true`. Use integers for `genesis_time` (0 through 2⁶⁴−2), `spacing` in seconds (1 through 2⁶⁴−1) and `epoch` in blocks (2 through 2³²−1). The product `(epoch - 1) * spacing` must be at least four seconds.

```sh
python3 contrib/lip005/profile_config.py candidate.json --chain regtest --slot 7 --name Trial
```

This prints the manifest, rules digest, sidechain genesis and complete registration script without contacting a node. Compare them against the reviewed candidate before using a pool policy. The production manifest binds the Litecoin network, so even matching the v3 work parameters gives a different sidechain genesis. Running this tool does not install the profile in Core.

## Use a candidate with a local node

```sh
python3 contrib/lip005/pool.py --chain regtest --profile candidate.json trial.json init
python3 contrib/lip005/pool.py --chain regtest --profile candidate.json trial.json inspect
```

Use the same options for `template`, `check` and `watch`. The chain choices are `regtest`, `test` and `main`. Outside regtest, `--profile` is required. The profile network must match the selected chain and the node's actual genesis. `init` pins the rules digest in the policy's `profile` field. Keep this field and `networkgenesis` unchanged. Use a separate policy for each candidate. A profile mismatch invalidates saved work and causes `watch` to emit a stop record.

A profile-bound policy checks the genesis, rules digest, algorithm and AuxPoW flag of every selected live registration, including explicit sidechain pins. Unrelated registrations can coexist. The client still waits for Core's `nextactive` flag before including any LIP005 instructions. Request selection additionally requires an eligible LIP-0009 instance with the matching compiled profile. The stock regtest node uses the frozen v3 profile.

## Save choices

Edit the JSON file. Keep the generated `networkgenesis` and use registration IDs from `getlip005info.slots`. The example uses the [frozen fixtures](../../doc/lips/vectors.json). Replace their IDs with the ones on your branch.

```json
{
  "networkgenesis": "f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853",
  "registrations": {
    "33015f2b58bd61f3400730de1c4e12ca74757d9c6e72741b1e5077e4ee630e07": {
      "requests": ["5277d0cd6d168f3e5450a87cbfa93ad01775c8b3c9406788f23f95bfea9593aa"],
      "vote": "cca6873273f349db4828ad398d18074c3241b472ace53adb2011c30ba0fd2c3e",
      "payout": "cca6873273f349db4828ad398d18074c3241b472ace53adb2011c30ba0fd2c3e"
    }
  }
}
```

Every choice is optional. Remove a field to stop requesting that operation. IDs use 64 lowercase hexadecimal characters in wire order. Litecoin parent hashes use Core display order.

| Field in a registration | Meaning |
| --- | --- |
| `requests` | Propose exactly these 1–64 distinct request IDs together, sorted by ID. The client pages through `listlip007requests`, checks request IDs, reservations and totals, and defers the whole bundle if any request is absent, funds are insufficient or this vote leaves no capacity. |
| `vote` | Support the named pending bundle ID. Alternatively use `"oppose"` or `"abstain"` for every contest on this registration until removed. |
| `payout` | Request direct inclusion only for this bundle ID during its authorization window. Ordinary mempool selection still applies to other transactions. |
| `ack` | Acknowledge only the open lifecycle vote with this ID. Copy the final 64 characters of `getlip005registration.vote.ackscript`. A later retirement attempt has a different ID. |
| `retire` | Open retirement on this specific Litecoin parent hash while the registration is active with no lifecycle vote. |

To propose a new registration, add a top-level `"register": {"slot": 7, "name": "Regtest", "tip": "PARENT_HASH"}` with the actual parent. The client uses the selected candidate's commitment or, by default, the fixed v3 genesis, rules digest, Scrypt and AuxPoW flag. It skips registration if the slot is occupied or any proposed, active or retiring registration already uses that genesis. Other eligible choices still apply.

After mining, read the new registration ID and its acknowledgment from Core. Similarly, after proposing a bundle, obtain its actual ID from `getlip005registration.pending` and verify its contents with `getlip005bundle` before adding a vote or payout. Both IDs depend on the mined block and actual coinbase output index.

The LIP-0009 node for `requests` defaults to the Litecoin node. Pass `--sidechain ID=/path/to/node` once per registration to use another data directory or track its tip. This also works with an empty `registrations` object. Use the same options for every command. The selected sidechain must be eligible and report the same Litecoin parent. Explicit votes and payouts alone use the Litecoin view unless a sidechain is specified. Operators remain responsible for verifying user consent and the supporting sidechain history.

On every run the client reads the active branch again. A payment or expiry leaves the saved choice dormant. Disconnecting a payment restores scheduling when authorization returns. Disconnecting approval resumes voting if the same bundle is pending. A successor in a reused slot inherits nothing. The client orders votes, proposals and lifecycle messages by processing phase, with registration IDs sorted within each phase. It rejects a script set above Core's coinbase budget.

## Check and refresh work

Keep the complete `job.json`. Its `template` is Core's response. Assemble a block using the [pool contract](../../doc/lips/implementation.md#pool-and-block-template-contract). Include each returned script exactly once at zero value after miner outputs and before the witness commitment. Preserve the transactions, witnesses, HogEx and MWEB data. For SegWit jobs, `check` requires the coinbase witness to contain one 32-byte zero value and the effective commitment script to match `default_witness_commitment` exactly. Save full block hex to `block.hex`.

```sh
python3 contrib/lip005/pool.py pool-a.json check job.json block.hex
python3 contrib/lip005/pool.py pool-a.json watch
```

Require `valid: true` before distributing work. The client compares ordered scripts and payout triples, checks payout bytes against `createlip005payout`, compares the non-coinbase bytes, asks Core to validate the assembled proposal and rechecks the tips. The pool handles coinbase construction and any independent LIP-0009 AuxPoW checks.

`watch` emits one JSON job per line and checks for tip or policy changes every two seconds. A `stop` record invalidates previous work, including on RPC errors. Wait for a fresh job and repeat validation. Stop dispatch if the process exits. Use `template` to request a fresh transaction selection on an unchanged parent.

Run `python3 contrib/lip005/test_pool.py` for offline tests. The [escrow functional test](../../test/functional/feature_lip005_escrow.py) runs the CLI on a real withdrawal proposal and its first vote. The `--multi-payouts` run reopens the saved policy after payment, rolls back through authorization, then checks that replaying the payment clears the instructions.
