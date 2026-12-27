# LIP005 pool client for regtest

Use `pool.py` to prepare a Litecoin block template and check the finished block against your choices. Each pool owns one local JSON file per network. The client reads Core through `litecoin-cli -regtest` and the Python 3 standard library. It never signs, mines, submits a block or changes node settings.

## Start with an ordinary template

Run these commands from the source root with this build's `litecoin-cli` on your path. To use another binary or data directory, put `--cli /path/to/litecoin-cli --datadir /path/to/node` before the policy filename. See [regtest activation](../../doc/lips/implementation.md#regtest-activation) for node setup.

```sh
python3 contrib/lip005/pool.py pool-a.json init
python3 contrib/lip005/pool.py pool-a.json inspect
python3 contrib/lip005/pool.py pool-a.json template > job.json
```

`init` creates a new file with the node's wire-order Litecoin genesis and an empty `registrations` object. It refuses to overwrite an existing file. `inspect` shows the saved policy, observed tips, selected operations and exact template request. An empty selection produces an ordinary template. The client advertises the `lip005` rule only when the next block enforces it.

## Save choices

Edit the JSON file. Keep the generated `networkgenesis` and use registration IDs from `getlip005info.slots`. The example uses the [frozen fixtures](../../doc/lips/vectors.json). Replace their IDs with the ones on your branch.

```json
{
  "networkgenesis": "f916c456fc51df627885d7d674ed02dc88a225adb3f02ad13eb4938ff3270853",
  "registrations": {
    "1db1b6df9e4b6e318c599f310b125fe56b2fd07c9b3c082c2c255147e7998577": {
      "requests": ["d1de1ccd57f21c4a1389c1b2341cc4844e642198f23ac2b82352b3c0c483e833"],
      "vote": "a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b",
      "payout": "a8955f6b06291adaca2acab24cdf56274645c3d3013720c0aa532b969aa5834b"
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

To propose a new v3 registration, add a top-level `"register": {"slot": 7, "name": "Regtest", "tip": "PARENT_HASH"}` with the actual parent. The client uses the fixed v3 genesis, rules digest, Scrypt and AuxPoW flag. It skips registration if the slot is occupied or any proposed, active or retiring registration already uses that genesis. Other eligible choices still apply.

After mining, read the new registration ID and its acknowledgment from Core. Similarly, after proposing a bundle, obtain its actual ID from `getlip005registration.pending` and verify its contents with `getlip005bundle` before adding a vote or payout. Both IDs depend on the mined block and actual coinbase output index.

The LIP007 node for `requests` defaults to the Litecoin node. Pass `--sidechain ID=/path/to/node` once per registration to use another data directory or track its tip. This also works with an empty `registrations` object. Use the same options for every command. The selected sidechain must be eligible and report the same Litecoin parent. Explicit votes and payouts alone use the Litecoin view unless a sidechain is specified. Operators remain responsible for verifying user consent and the supporting sidechain history.

On every run the client reads the active branch again. A payment or expiry leaves the saved choice dormant. Disconnecting a payment restores scheduling when authorization returns. Disconnecting approval resumes voting if the same bundle is pending. A successor in a reused slot inherits nothing. The client orders votes, proposals and lifecycle messages by processing phase, with registration IDs sorted within each phase. It rejects a script set above Core's coinbase budget.

## Check and refresh work

Keep the complete `job.json`. Its `template` is Core's response. Assemble a block using the [pool contract](../../doc/lips/implementation.md#pool-and-block-template-contract). Include each returned script exactly once at zero value after miner outputs and before the witness commitment. Preserve the transactions, witnesses, HogEx and MWEB data. For SegWit jobs, `check` requires the coinbase witness to contain one 32-byte zero value and the effective commitment script to match `default_witness_commitment` exactly. Save full block hex to `block.hex`.

```sh
python3 contrib/lip005/pool.py pool-a.json check job.json block.hex
python3 contrib/lip005/pool.py pool-a.json watch
```

Require `valid: true` before distributing work. The client compares ordered scripts and payout triples, checks payout bytes against `createlip005payout`, compares the non-coinbase bytes, asks Core to validate the assembled proposal and rechecks the tips. The pool handles coinbase construction and any independent LIP007 AuxPoW checks.

`watch` emits one JSON job per line and checks for tip or policy changes every two seconds. A `stop` record invalidates previous work, including on RPC errors. Wait for a fresh job and repeat validation. Stop dispatch if the process exits. Use `template` to request a fresh transaction selection on an unchanged parent.

Run `python3 contrib/lip005/test_pool.py` for offline tests. The [escrow functional test](../../test/functional/feature_lip005_escrow.py) runs the CLI on a real withdrawal proposal and its first vote. The `--multi-payouts` run reopens the saved policy after payment, rolls back through authorization, then checks that replaying the payment clears the instructions.
