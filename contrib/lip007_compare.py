#!/usr/bin/env python3
"""Capture a funded, quiescent regtest rehearsal or compare two captures offline.

Matching captures establish agreement at the sampled tips only. Record machine
independence and build provenance separately.
"""

import argparse
from decimal import Decimal
import json
from pathlib import Path
import re
import subprocess


GENESIS = "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9"
WIRE_GENESIS = bytes.fromhex(GENESIS)[::-1].hex()
CHAIN = "chain blocks headers bestblockhash chainwork initialblockdownload"
PEG = "slot state activation vaultbalance outpoint"
SIDE = "scope tips heights reference litecoinlag eligible syncing state"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def identifier(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16) != 0


def select(obj, fields):
    return {key: obj[key] for key in fields.split()}


def validate(report):
    """Recheck eligibility and consistency even when both files are identical."""
    def fields(obj, names):
        require(isinstance(obj, dict) and set(obj) == set(names.split()), "Invalid capture fields")

    fields(report, "format litecoin lip005 lip007")
    require(report["format"] == "lip007-regtest-v1", "Unknown capture format")
    chain, peg, side = report["litecoin"], report["lip005"], report["lip007"]
    fields(chain, CHAIN + " genesis hash_serialized_2")
    fields(peg, PEG + " deployment activationheight")
    fields(side, SIDE)
    fields(side["scope"], "networkgenesis registration")
    fields(side["tips"], "litecoin sidechain")
    fields(side["heights"], "litecoin sidechain")
    fields(side["reference"], "hash height")
    fields(peg["outpoint"], "txid vout")

    scope = side["scope"]
    require(chain["chain"] == "regtest" and chain["genesis"] == GENESIS and
            scope["networkgenesis"] == WIRE_GENESIS, "Wrong network")
    require(all(identifier(h) for h in (scope["registration"], chain["bestblockhash"], chain["chainwork"],
                                        chain["hash_serialized_2"], peg["activation"], peg["outpoint"]["txid"],
                                        side["tips"]["sidechain"])), "Invalid identifier or digest")
    height = chain["blocks"]
    require(all(type(n) is int for n in (height, chain["headers"], peg["slot"], peg["activationheight"],
                                         peg["vaultbalance"], peg["outpoint"]["vout"], side["litecoinlag"],
                                         side["reference"]["height"], *side["heights"].values())), "Invalid number")
    require(chain["initialblockdownload"] is False and chain["headers"] == height, "Litecoin still syncing")
    require(peg["deployment"] in ("fixed", "bip8", "bip9") and 0 < peg["activationheight"] <= height and
            0 <= peg["slot"] < 256 and peg["state"] == side["state"] == "active", "Inactive registration")
    require(peg["vaultbalance"] > 0 and 0 <= peg["outpoint"]["vout"] < 2**32, "Expected a funded vault")
    require(side["eligible"] is True and side["syncing"] is False and side["heights"]["sidechain"] > 0,
            "Expected a synchronized, eligible sidechain beyond genesis")
    require(side["litecoinlag"] == 0 and side["reference"]["height"] == side["heights"]["litecoin"] == height and
            side["reference"]["hash"] == side["tips"]["litecoin"] == chain["bestblockhash"], "Stale Litecoin view")


def capture(rpc, registration):
    require(identifier(registration), "Expected a lowercase wire-order registration ID")
    chain = select(rpc("getblockchaininfo"), CHAIN)
    require(chain["chain"] == "regtest" and rpc("getblockhash", "0") == GENESIS, "Expected Litecoin regtest")
    scope = {"networkgenesis": WIRE_GENESIS, "registration": registration}
    side = rpc("getlip007info", json.dumps(scope))
    require(side["scope"] == scope and "reason" not in side, "Wrong or unsupported sidechain")
    tip = chain["bestblockhash"]
    info = rpc("getlip005info")
    reg = rpc("getlip005registration", registration, tip)
    deployment = rpc("getdeploymentinfo")
    require(deployment["hash"] == tip and deployment["height"] == chain["blocks"], "Stale deployment")
    dep = deployment["deployments"].get("lip005")
    if dep is not None:
        require(dep["active"] is True and dep["height"] == info["activationheight"], "Deployment mismatch")
    require(info["network"] == "regtest" and info["nextactive"] is True and
            info["slots"][reg["slot"]] == registration, "Wrong LIP005 network, deployment or slot")
    require(reg["outpoint"] and reg["vaultbalance"] > 0, "Expected a funded vault")
    output = rpc("gettxout", reg["outpoint"]["txid"], str(reg["outpoint"]["vout"]), "false")
    require(output and output["bestblock"] == tip and output["value"] * 100_000_000 == reg["vaultbalance"],
            "Vault disagrees with the confirmed Litecoin UTXO")
    utxo = rpc("gettxoutsetinfo", "hash_serialized_2")
    require(all(obj["bestblock"] == tip and obj["height"] == chain["blocks"] for obj in (info, reg, utxo)),
            "Stale Litecoin snapshot")
    require(side == rpc("getlip007info", json.dumps(scope)) and chain == select(rpc("getblockchaininfo"), CHAIN),
            "Tips changed during capture. Pause mining and retry")
    report = {
        "format": "lip007-regtest-v1",
        "litecoin": dict(chain, genesis=GENESIS, hash_serialized_2=utxo["hash_serialized_2"]),
        "lip005": dict(select(reg, PEG), deployment=dep["type"] if dep else "fixed", activationheight=info["activationheight"]),
        "lip007": select(side, SIDE),
    }
    validate(report)
    return report


def compare(left, right):
    validate(left)
    validate(right)
    changes = [f"{group}.{key}" for group in ("litecoin", "lip005", "lip007")
               for key in sorted(left[group]) if left[group][key] != right[group][key]]
    require(not changes, "Different fields: " + ", ".join(changes))


def local_rpc(args):
    require(args.datadir.is_dir(), "Expected an existing rehearsal data directory")
    cli = [str(args.cli.resolve()), "-regtest", f"-datadir={args.datadir.resolve()}", "-rpcconnect=127.0.0.1"]
    if args.rpcport is not None:
        require(1 <= args.rpcport <= 65535, "Invalid local RPC port")
        cli.append(f"-rpcport={args.rpcport}")

    def call(method, *params):
        result = subprocess.run([*cli, method, *params], capture_output=True, timeout=120)
        require(result.returncode == 0, f"Local {method} failed")
        data = result.stdout.decode().strip()
        return data if method == "getblockhash" else json.loads(data, parse_float=Decimal)

    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    live = commands.add_parser("capture", help="Query an already running local regtest node")
    live.add_argument("--cli", type=Path, required=True, help="Path to litecoin-cli")
    live.add_argument("--datadir", type=Path, required=True)
    live.add_argument("--rpcport", type=int)
    live.add_argument("--registration", required=True)
    live.add_argument("--output", type=Path, required=True, help="New JSON file")
    offline = commands.add_parser("compare", help="Compare two JSON captures without contacting a node")
    offline.add_argument("files", nargs=2, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "capture":
            report = capture(local_rpc(args), args.registration)
            with args.output.open("x", encoding="utf-8") as out:
                json.dump(report, out, indent=2, sort_keys=True)
                out.write("\n")
        else:
            compare(*(json.loads(path.read_text(encoding="utf-8")) for path in args.files))
            print("Captures agree at both tips. Host independence is unverified.")
    except FileExistsError:
        parser.error("Output file already exists")
    except (OSError, subprocess.TimeoutExpired):
        parser.error("File or local CLI operation failed")
    except (KeyError, TypeError, IndexError, json.JSONDecodeError, UnicodeError):
        parser.error("Invalid capture or local RPC response")
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
