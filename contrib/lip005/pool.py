# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.
"""Build and check Litecoin templates from an explicit LIP005 pool policy."""

import argparse
from functools import lru_cache
import json
from pathlib import Path
import re
from struct import pack, unpack
import subprocess
import time

if __package__:
    from .profile_config import NETWORKS, hash256, identifier, load, load_profile, require
else:
    from profile_config import NETWORKS, hash256, identifier, load, load_profile, require


# The frozen v3 regtest profile in doc/lips/regtest.md.
GENESIS = "d7a9d7fffaab69d7089426c1c8c69500c532714adf7b262ec62cecf575dc8c3e"
RULES = "52c16d6f14cbe2c3dafc2b3b60ef175498e01e52303bd4fc9b2e24ad2e519c97"
PAGE_SIZE = 64


def validate(policy):
    require(isinstance(policy, dict)
            and set(policy) <= {"networkgenesis", "registrations", "register", "profile", "signal"}
            and isinstance(policy.get("registrations"), dict), "Invalid pool policy")
    require(isinstance(policy.get("signal", False), bool), "signal must be a boolean")
    identifier(policy.get("networkgenesis"))
    if "profile" in policy:
        identifier(policy["profile"])
    if "register" in policy:
        item = policy["register"]
        require(isinstance(item, dict) and set(item) == {"tip", "slot", "name"}
                and isinstance(item["slot"], int) and not isinstance(item["slot"], bool) and 0 <= item["slot"] <= 255
                and isinstance(item["name"], str) and re.fullmatch("[ -~]{1,32}", item["name"]),
                "Registration requires a parent tip, slot and printable ASCII name")
        identifier(item["tip"])
    for reg, choices in policy["registrations"].items():
        identifier(reg)
        require(isinstance(choices, dict) and set(choices) <= {"retire", "ack", "requests", "vote", "payout"},
                "Unknown registration choice")
        for name, value in choices.items():
            if name == "requests":
                require(isinstance(value, list) and 1 <= len(value) <= 64, "Select 1 to 64 requests")
                require(len(set(map(identifier, value))) == len(value), "Duplicate request ID")
            elif name != "vote" or value not in ("abstain", "oppose"):
                identifier(value)


def script(kind, body):
    payload = b"LIP5\x01" + bytes([kind]) + body
    size = len(payload)
    require(size <= 8192, "Oversized LIP005 message")
    if size < 76:
        push = bytes([size])
    elif size <= 255:
        push = pack("<BB", 76, size)
    else:
        push = pack("<BH", 77, size)
    return (b"\x6a" + push + payload).hex()


def network(rpc):
    return identifier(rpc("getblockhash", 0))[::-1].hex()


def side_tip(rpc, scope, tip):
    info = rpc("getlip007info", scope)
    require(info["scope"] == scope and info["eligible"] and not info["syncing"]
            and info["tips"]["litecoin"] == tip and info["tips"]["sidechain"],
            "Stale or unavailable LIP007 view")
    return info["tips"]["sidechain"]


def registration_genesis(proposal):
    # The variable-length name precedes a fixed suffix of genesis[32],
    # rules[32], algorithm[2] and aux[1] in Core's registration script.
    return bytes.fromhex(proposal)[-67:-35].hex()


def capacity(rpc, reg, pending, vote, info):
    """For conditional admission apply this pool's vote before counting survivors."""
    height = info["height"] + 1
    threshold = info["parameters"]["approvalscore"]
    survivors = 0
    for bid in pending:
        bundle = rpc("getlip005bundle", reg, bid, info["bestblock"])
        score = bundle["score"]
        if vote and vote != "abstain":
            score = score + 1 if vote == bid else max(0, score - 1)
        if score >= threshold:
            return False
        remaining = bundle["lastvote"] - height
        if remaining > 0 and score + remaining >= threshold:
            survivors += 1
    return survivors < info["parameters"]["maxpending"]


def bundle_script(side, scope, tips, requests, balance, has_capacity):
    """Collect the exact requested set across pages, or defer the entire proposal."""
    wanted = sorted(requests)
    entries = bytearray()
    after = None
    total = fees = 0
    reg = identifier(scope["registration"])
    while wanted:
        page = side("listlip007requests", scope, tips, after, PAGE_SIZE)
        require(page.get("status") != "stale" and page["scope"] == scope and page["tips"] == tips,
                "Stale LIP007 request page")
        if page["admission"] == "blocked" or (after is None and page["admission"] == "conditional" and not has_capacity()):
            return None
        for item in page["items"]:
            q = item["request"]
            require(after is None or q > after, "Unordered LIP007 page")
            after = q
            if q > wanted[0]:
                return None
            if q != wanted[0]:
                continue
            terms = bytes.fromhex(item["terms"])
            require(len(terms) in (83, 95), "Invalid LIP007 request terms")
            net, fee = unpack("<QQ", terms[-16:])
            require(item["phase"] == "unbundled" and not item["cancelled"] and item["reserved"] == net + fee
                    and hash256(b"LIP5/request" + reg + terms) == identifier(q), "Inconsistent LIP007 candidate")
            entries.extend(identifier(q) + terms)
            total += net
            fees += fee
            wanted.pop(0)
            if not wanted:
                break
        if len(page["items"]) < PAGE_SIZE:
            break
    if wanted or total + fees > balance:
        return None
    return script(5, reg + bytes([len(requests)]) + entries + pack("<QQ", total, fees))


def signal_bit(rpc, info, rules):
    """Resolve the next block's versionbit from the same Litecoin parent."""
    parent = info["bestblock"]
    status = rpc("getdeploymentinfo", parent)
    require(status["hash"] == parent and status["height"] == info["height"], "Stale deployment state")
    deployment = status["deployments"].get("lip005")
    if deployment is None:
        return None  # Disabled or fixed-height regtest.
    mode = deployment["type"]
    require(mode in ("bip8", "bip9") and deployment["active"] is False, "Inconsistent LIP005 deployment")
    details = deployment[mode]
    if details["status_next"] in ("defined", "failed"):
        return None
    require(details["status_next"] in ("started", "locked_in"), "Unexpected LIP005 deployment state")
    if details["status"] == "defined" and details["status_next"] == "started":
        # getdeploymentinfo only reports the bit for the current block. At
        # this first boundary, pin it from the next template before saving work.
        template = rpc("getblocktemplate", {"rules": rules + ["lip005"]})
        require(template["previousblockhash"] == parent, "Stale signaling template")
        bit = template["vbavailable"].get("!lip005")
    else:
        bit = details.get("bit")
    require(type(bit) is int and 0 <= bit < 29, "Invalid LIP005 signaling bit")
    return bit


def plan(policy, rpc, sides=None, *, profile=None):
    """Rebuild from parent state. Never consume a choice because a block was observed."""
    validate(policy)
    require(policy.get("profile") == (profile.rules if profile else None), "Pool policy profile mismatch")
    expected_network = profile.networkgenesis if profile else NETWORKS["regtest"]
    require(expected_network == policy["networkgenesis"] == network(rpc), "Wrong Litecoin network")
    info = rpc("getlip005info")
    tip = info["bestblock"]
    height = info["height"] + 1
    rules = ["segwit", "mweb"]
    request = {"rules": rules}

    def scope_for(reg):
        return {"registration": reg, "networkgenesis": policy["networkgenesis"]}

    # An explicit pin applies independently of the saved mining choices.
    sides = sides or {}
    if profile:
        for side in sides.values():
            require(network(side) == expected_network, "Wrong Litecoin network on sidechain node")
    tips = {reg: side_tip(side, scope_for(reg), tip) for reg, side in sides.items()}
    actions = {}
    result = {"policy": policy, "tip": tip, "sidechains": tips, "selected": actions, "request": request}
    if not info["nextactive"]:
        if policy.get("signal"):
            bit = signal_bit(rpc, info, rules)
            if bit is not None:
                result["signal"] = bit
                rules.append("lip005")
        return result
    rules.append("lip005")

    @lru_cache(maxsize=None)
    def registration(reg):
        return rpc("getlip005registration", reg, tip)

    if profile:
        for reg in set(sides).union(policy["registrations"]):
            if reg in info["slots"]:
                # Match exactly the four fields checked by ProfileSpec::Matches.
                require(bytes.fromhex(registration(reg)["proposal"]).endswith(profile.commitment),
                        f"Registration {reg} does not match the selected profile")

    votes, proposals, lifecycle, payouts = [], [], [], []
    opening = policy.get("register")
    genesis = profile.genesis if profile else GENESIS
    if (opening and opening["tip"] == tip and info["slots"][opening["slot"]] is None
            and not any(registration_genesis(registration(reg)["proposal"]) == genesis
                        for reg in info["slots"] if reg is not None)):
        if profile:
            lifecycle.append(profile.registration_script(opening["slot"], opening["name"]))
        else:
            name = opening["name"].encode("ascii")
            lifecycle.append(script(1, bytes([opening["slot"], len(name)]) + name
                                    + bytes.fromhex(GENESIS + RULES) + b"\x01\x00\x01"))
        result["register"] = True
    for reg, choices in sorted(policy["registrations"].items()):
        if reg not in info["slots"]:
            continue
        state = registration(reg)
        selected = actions[reg] = []
        current = state["vote"]
        if "ack" in choices and current and current["lastvote"] >= height:
            ack = script(3, identifier(choices["ack"]))
            if current["ackscript"] == ack:
                lifecycle.append(ack)
                selected.append("ack")
        if state["state"] not in ("active", "retiring"):
            continue
        if choices.get("retire") == tip and state["state"] == "active" and not current:
            lifecycle.append(script(2, identifier(reg)))
            selected.append("retire")
        if "requests" in choices and reg not in tips:
            tips[reg] = side_tip(rpc, scope_for(reg), tip)
        authorized = state["authorized"]
        if authorized:
            if choices.get("payout") == authorized:
                bundle = rpc("getlip005bundle", reg, authorized, tip)
                if bundle["approvedheight"] < height <= bundle["lastpayout"]:
                    payouts.append({"id": reg, "bundle": authorized})
                    selected.append("payout")
            continue  # No new proposals even in the payment or expiry block.
        pending = state["pending"]
        vote = choices.get("vote")
        if pending and (vote in pending or vote in ("oppose", "abstain")):
            ballot = {"oppose": b"\x02", "abstain": b"\x00"}.get(vote)
            if ballot is None:
                ballot = b"\x01" + identifier(vote)
            votes.append(script(6, identifier(reg) + ballot))
            selected.append("vote")
        else:
            vote = None
        if "requests" in choices:
            pair = {"litecoin": tip, "sidechain": tips[reg]}
            proposal = bundle_script(sides.get(reg, rpc), scope_for(reg), pair, choices["requests"],
                                     state["vaultbalance"], lambda: capacity(rpc, reg, pending, vote, info))
            if proposal:
                proposals.append(proposal)
                selected.append("requests")
    scripts = votes + proposals + lifecycle
    if scripts or payouts:
        require(sum(len(s) // 2 for s in scripts) <= info["parameters"]["maxcoinbasebytes"],
                "Coinbase script budget exceeded. Select fewer instructions.")
        request["lip005"] = {"tip": tip, "scripts": scripts, "payouts": payouts}
    return result


def fresh(view, rpc, sides=None):
    for reg, expected in view["sidechains"].items():
        scope = {"registration": reg, "networkgenesis": view["policy"]["networkgenesis"]}
        actual = side_tip((sides or {}).get(reg, rpc), scope, view["tip"])
        require(actual == expected, "Stale sidechain job")
    require(rpc("getlip005info")["bestblock"] == view["tip"], "Stale Litecoin job")


def enforcing(view):
    return "signal" not in view and "lip005" in view["request"]["rules"]


def check_signal(version, bit):
    # Only versions with prefix 001 count. Leave other deployment bits alone.
    require(type(version) is int and version >> 29 == 1 and version & (1 << bit), "Missing LIP005 signal")


def compare(view, block_template, rpc):
    require(block_template["previousblockhash"] == view["tip"], "Wrong template parent")
    if "signal" in view:
        bit = block_template.get("vbavailable", {}).get("!lip005")
        require(type(bit) is int and bit == view["signal"], "Wrong template signaling bit")
        check_signal(block_template.get("version"), bit)
    active = enforcing(view)
    require(block_template["rules"].count("!lip005") == int(active), "Wrong template deployment rules")
    instructions = view["request"].get("lip005")
    if not instructions:
        require("lip005" not in block_template, "Unrequested peg instructions")
        return
    payouts = []
    txs = block_template["transactions"]
    require(len(txs) >= len(instructions["payouts"]), "Missing payout transaction")
    for index, pair in enumerate(instructions["payouts"]):
        payout = rpc("createlip005payout", pair["id"], pair["bundle"], view["tip"])
        txid = hash256(bytes.fromhex(payout["hex"]))[::-1].hex()
        require(txs[index]["data"] == payout["hex"] and txs[index]["txid"] == txid
                and sum(tx["txid"] == txid for tx in txs) == 1, "Payout transaction mismatch")
        payouts.append({**pair, "txid": txid})
    require(block_template.get("lip005") == {**instructions, "payouts": payouts},
            "Template changed pool instructions")


def template(view, rpc, sides=None):
    result = rpc("getblocktemplate", view["request"])
    compare(view, result, rpc)
    fresh(view, rpc, sides)
    return {"plan": view, "template": result}


def check(view, job, block_hex, rpc, sides=None):
    """Require the saved transaction bytes and Core's final proposal validation."""
    require(job["plan"] == view, "Policy or tips changed. Rebuild the job.")
    result = job["template"]
    compare(view, result, rpc)
    block = bytes.fromhex(block_hex)
    require(block[4:36] == identifier(view["tip"])[::-1], "Wrong final block parent")
    if "signal" in view:
        check_signal(int.from_bytes(block[:4], "little"), view["signal"])
    count = 1 + len(result["transactions"])
    if count < 253:
        prefix = bytes([count])
    elif count <= 65535:
        prefix = pack("<BH", 253, count)
    else:
        prefix = pack("<BI", 254, count)
    tail = b"".join(bytes.fromhex(tx["data"]) for tx in result["transactions"])
    if "mweb" in result:
        tail += b"\x01" + bytes.fromhex(result["mweb"])
    require(block.startswith(prefix, 80) and block.endswith(tail), "Changed transactions or MWEB data")
    # Decode exactly the bytes between the transaction count and the frozen suffix.
    # A suffix comparison alone could miss changes to the first transaction.
    coinbase = block[80 + len(prefix):len(block) - len(tail)]
    decoded = rpc("decoderawtransaction", coinbase.hex(), True)
    require(len(decoded["vin"]) == 1 and "coinbase" in decoded["vin"][0], "Invalid coinbase")
    if "!segwit" in result["rules"]:
        require(decoded["vin"][0].get("txinwitness") == ["00" * 32], "Changed witness reserved value")
    if "!segwit" in result["rules"] or "default_witness_commitment" in result:
        # Core uses the last output with this prefix and at least 38 bytes.
        scripts = (out["scriptPubKey"]["hex"] for out in reversed(decoded["vout"]))
        actual = next((s for s in scripts if len(s) >= 76 and s.startswith("6a24aa21a9ed")), None)
        require(actual and actual == result.get("default_witness_commitment"), "Changed or missing witness commitment")
    proposal = {"mode": "proposal", "data": block.hex()}
    if enforcing(view):
        # Also reject unexpected peg messages in an otherwise ordinary template.
        proposal["lip005"] = result.get("lip005", {"tip": view["tip"], "scripts": [], "payouts": []})
    reason = rpc("getblocktemplate", proposal)
    require(reason is None, f"Proposal rejected: {reason}")
    fresh(view, rpc, sides)


def client(binary, datadir, chain="regtest"):
    flag = {"main": "-chain=main", "test": "-testnet", "regtest": "-regtest"}[chain]
    command = [binary, flag, "-stdin"]
    if datadir:
        command.append("-datadir=" + datadir)

    def call(method, *args):
        # Use stdin for complete templates and blocks, beyond OS argument limits.
        lines = [arg if isinstance(arg, str) else json.dumps(arg) for arg in args]
        reply = subprocess.run(command + [method], input="\n".join(lines).encode(),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if reply.returncode:
            raise ValueError(reply.stderr.decode(errors="replace").strip())
        data = reply.stdout.decode().strip()
        if method == "getblockhash" or (method == "getblocktemplate" and args[0].get("mode") == "proposal"):
            return data or None
        return json.loads(data)

    return call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", choices=NETWORKS, default="regtest")
    parser.add_argument("--profile", type=Path, help="Candidate LIP007 profile JSON (required outside regtest)")
    parser.add_argument("--cli", default="litecoin-cli")
    parser.add_argument("--datadir", help="Litecoin data directory")
    parser.add_argument("--sidechain", action="append", default=[], metavar="ID=DATADIR",
                        help="Pin this registration to the LIP007 tip at a separate node")
    parser.add_argument("policy", type=Path)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("init", help="Create a new neutral policy on this network")
    commands.add_parser("inspect", help="Reconcile saved choices and show the next template request")
    commands.add_parser("template", help="Get a checked template with its plan")
    commands.add_parser("watch", help="Emit a replacement job on a tip or policy change")
    verify = commands.add_parser("check", help="Check a saved job against an assembled block")
    verify.add_argument("job", type=Path)
    verify.add_argument("block", type=Path, help="File containing full Litecoin block hex")
    args = parser.parse_args()
    if not args.command:
        parser.error("Choose a command")
    if args.chain != "regtest" and args.profile is None:
        parser.error("--profile is required outside regtest")
    expected_network = NETWORKS[args.chain]

    def selected_profile():
        return load_profile(args.profile, expected_network) if args.profile else None

    rpc = client(args.cli, args.datadir, args.chain)
    sides = {}
    for entry in args.sidechain:
        reg, _, datadir = entry.partition("=")
        identifier(reg)
        require(datadir and reg not in sides, "Expected a unique ID=DATADIR")
        sides[reg] = client(args.cli, datadir, args.chain)
    if args.command == "init":
        profile = selected_profile()
        require(network(rpc) == expected_network, "Wrong Litecoin network")
        policy = {"networkgenesis": expected_network, "registrations": {}}
        if profile:
            policy["profile"] = profile.rules
        with args.policy.open("x", encoding="utf-8") as output:
            print(json.dumps(policy, indent=2), file=output)
        return

    previous = None
    while True:
        try:
            view = plan(load(args.policy), rpc, sides, profile=selected_profile())
            if args.command == "inspect":
                fresh(view, rpc, sides)
                print(json.dumps(view, indent=2))
            elif args.command == "check":
                check(view, load(args.job), args.block.read_text(encoding="ascii").strip(), rpc, sides)
                print(json.dumps({"valid": True, "tip": view["tip"]}))
            elif view != previous:
                if previous is not None:
                    print(json.dumps({"stop": "Pool policy or tips changed"}), flush=True)
                print(json.dumps(template(view, rpc, sides)), flush=True)
                previous = view
        except (OSError, ValueError, KeyError, TypeError) as exc:
            if args.command != "watch":
                parser.exit(1, f"{exc}\n")
            previous = None
            print(json.dumps({"stop": str(exc)}), flush=True)
        if args.command != "watch":
            return
        time.sleep(2)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error))
