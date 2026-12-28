#!/usr/bin/env python3
"""Check inactive LIP005 and LIP007 defaults on offline, genesis-only Litecoin nodes."""

import argparse
import json
from pathlib import Path
import socket
import subprocess
import tempfile


GENESIS = {
    "main": "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2",
    "test": "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0",
    "signet": "5557c281d5f0f394bd38c9c4c6bd641d2920ffae34a3c7713da43eb2ce80a4aa",
}
REJECTIONS = {
    "-lip005height=1": "-lip005height is only available on regtest",
    "-lip007registration=" + "ab" * 32: "-lip007registration requires regtest with -lip005height or a private LIP005 versionbits schedule",
}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def check_network(bindir, datadir, chain):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    common = [f"-datadir={datadir}", f"-chain={chain}", f"-rpcport={port}"]
    node = [bindir / "litecoind", *common, "-disablewallet", "-networkactive=0",
            "-connect=0", "-listen=0", "-listenonion=0", "-dnsseed=0", "-fixedseeds=0",
            "-discover=0", "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", "-printtoconsole=0"]
    cli = [bindir / "litecoin-cli", *common, "-rpcconnect=127.0.0.1", "-rpcclienttimeout=20"]

    def rpc(method, *options):
        result = subprocess.run([*cli, *options, method], capture_output=True, text=True, timeout=90)
        require(result.returncode == 0, f"{chain} {method} failed: {result.stderr}")
        return result.stdout if method == "stop" else json.loads(result.stdout)

    def inspect():
        proc = subprocess.Popen(node)
        try:
            net = rpc("getnetworkinfo", "-rpcwait", "-rpcwaittimeout=60")
            require(net["networkactive"] is False and net["connections"] == 0, f"{chain} has networking enabled")
            info = rpc("getblockchaininfo")
            deployments = rpc("getdeploymentinfo")
            peg = rpc("getlip005info")
            require(info["chain"] == peg["network"] == chain, f"Wrong network for {chain}")
            require(info["blocks"] == deployments["height"] == peg["height"] == 0, f"{chain} not at genesis")
            require(info["bestblockhash"] == deployments["hash"] == peg["bestblock"] == GENESIS[chain],
                    f"{chain} genesis hash mismatch")
            require("lip005" not in deployments["deployments"] and "lip007" not in deployments["deployments"],
                    f"{chain} advertises public deployment")
            require(peg["activationheight"] is None and peg["nextactive"] is False, f"{chain} peg enabled")
            require(peg["slots"] == [None] * 256, f"{chain} registrations at genesis")
            rpc("stop")
            require(proc.wait(timeout=60) == 0, f"{chain} shutdown failed")
            return deployments, peg
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=60)

    initial = inspect()
    require(inspect() == initial, f"{chain} deployment or peg state changed at restart")
    for option, error in REJECTIONS.items():
        result = subprocess.run([*node, option], capture_output=True, text=True, timeout=45)
        output = result.stderr + result.stdout
        require(result.returncode > 0 and error in output, f"{chain} unexpected result for {option}: {output}")
    print(f"PASS {chain} genesis {GENESIS[chain]} | no peers | LIP005 off | 256 empty slots | "
          "restart matched | height and registration overrides rejected", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindir", required=True, type=Path, help="Directory containing litecoind and litecoin-cli")
    parser.add_argument("--chains", nargs="+", choices=GENESIS, default=list(GENESIS))
    args = parser.parse_args()
    for chain in args.chains:
        with tempfile.TemporaryDirectory(prefix=f"lip005-{chain}-") as path:
            check_network(args.bindir.resolve(), Path(path), chain)


if __name__ == "__main__":
    main()
