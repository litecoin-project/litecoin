#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Build the pure Go compatibility experiment in a disposable module copy."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PIN = "887777bf6f3a49056e8c892d0ee688039e4b52e048979041df6c6a7b92ef4c27"


def legacy_solver(source):
    """Keep the original Go code intact and build a second solver with submission parameters."""
    if sha256(source).hexdigest() != PIN:
        raise ValueError("Unexpected go-fn-dsa v0.2.0 solver source")
    text = source.decode("ascii")
    text = text.replace("1, 1, 2, 3, 4, 8, 14, 27, 53, 104, 207", "1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209")
    text = text.replace("1, 2, 3, 6, 11, 21, 40, 78, 155, 308", "2, 2, 5, 7, 12, 21, 40, 78, 157, 308")
    # Keep both the intermediate equation checks and the final NTRU verification.
    start = text.index("// We now reduce these")
    end = text.index("// Output F is already", start)
    old = text[start:end].replace("use_sub_ntt :=", "use_sub_ntt =")
    text = text[:start] + """
    var t2 []uint32
    use_sub_ntt := false
    if depth >= 2 {
        if !falconReduce(logn, depth, ft, gt, Ft, Gt, slen, llen) { return false }
    } else {
    """ + old + "}\n" + text[end:]
    names = re.findall(r"^(?:func|var|const) (\w+)", text, re.M)
    return re.sub(r"\b(" + "|".join(names) + r")\b", r"legacy_\1", text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    env = dict(os.environ, CGO_ENABLED="0", GOWORK="off")
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp)
        for name in ("go.mod", "go.sum", "main.go", "mnemonic.go"):
            shutil.copyfile(HERE / name, stage / name)

        def run(*cmd):
            subprocess.run(cmd, check=True, cwd=stage, env=env)

        run("go", "mod", "vendor")
        run("go", "mod", "verify")
        pkg = stage / "vendor/github.com/pornin/go-fn-dsa/fndsa"
        code = legacy_solver((pkg / "kgen_ntru.go").read_bytes())
        (pkg / "ltc_ntru.go").write_bytes(code.encode())
        for name in ("compat", "reduce"):
            shutil.copyfile(HERE / (name + ".go.in"), pkg / ("ltc_" + name + ".go"))
        run("go", "vet", "-mod=vendor", "./...")
        run("go", "build", "-mod=vendor", "-trimpath", "-o", str(args.output.resolve()), ".")


if __name__ == "__main__":
    main()
