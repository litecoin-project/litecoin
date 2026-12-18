#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Repeat the 4,096-key public backup test in a new scratch directory."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="New directory for public test data")
    parser.add_argument("--configfile", required=True, type=Path)
    parser.add_argument("--restore-lib", type=Path, help="Optional second build of liboqs 0.17.0")
    parser.add_argument("--jobs", type=int, default=3, help="Number of isolated liboqs workers")
    parser.add_argument("--holdout", action="store_true", help="Run the separate validation set")
    args = parser.parse_args()
    if not __debug__ or not os.environ.get("LTC_REGTEST_OQS_LIB"):
        parser.error("Enable assertions and set LTC_REGTEST_OQS_LIB")
    work = args.work.resolve()
    work.mkdir(parents=True)
    extra = ["--holdout"] if args.holdout else []
    python = sys.executable
    project = HERE.parent / "falcon" / "FalconRestore.csproj"
    dll = project.parent / "bin/Release/net10.0/FalconRestore.dll"
    go = work / ("profile.exe" if os.name == "nt" else "profile")
    subprocess.run(["dotnet", "restore", project, "--locked-mode"], check=True)
    subprocess.run(["dotnet", "build", project, "-c", "Release", "--no-restore"], check=True)
    subprocess.run([python, HERE / "go/build.py", go], check=True)

    # Each signer starts from the public fixture. Only the messages cross the process boundary.
    for mode in ("create", "restore"):
        cmd = [python, HERE / "corpus.py", mode, work, "--jobs", str(args.jobs), *extra]
        if mode == "restore" and args.restore_lib:
            cmd.extend(["--oqs-lib", args.restore_lib])
        subprocess.run(cmd, check=True)
    bc_mode = "--holdout" if args.holdout else "--corpus"
    for name, tool in (("bc", ["dotnet", dll, bc_mode]), ("go", [go, *extra])):
        with (work / "messages.json").open("rb") as messages, (work / (name + ".json")).open("xb") as out:
            subprocess.run(tool, stdin=messages, stdout=out, check=True)
    subprocess.run([python, HERE / "confirm.py", "--configfile", args.configfile, "--work", work, *extra], check=True)


if __name__ == "__main__":
    main()
