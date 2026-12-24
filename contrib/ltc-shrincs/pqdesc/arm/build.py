#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Build four Cortex-M4 regtest fixtures from PQClean and the local Litecoin checkout."""

import argparse
from hashlib import sha256
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ALT_SOURCES = ("sign_core", "sign_sampler", "sign_fpoly", "sign_fpr", "sign_mq2", "mq", "sha3")
HEADERS = {
    "unistd.h": "#include <stddef.h>",
    "assert.h": "#define assert(x) ((void)0)",
    "stdlib.h": """#include <stddef.h>
void *malloc(size_t);
void *realloc(void *,size_t);
void free(void *);
_Noreturn void abort(void);
_Noreturn void exit(int);""",
    "stdio.h": """#define stderr ((void*)0)
#define fprintf(...) ((void)0)""",
    "string.h": """#include <stddef.h>
void *memcpy(void *,const void *,size_t);
void *memmove(void *,const void *,size_t);
void *memset(void *,int,size_t);
int memcmp(const void *, const void *, size_t);""",
}

LAYOUT = """ENTRY(create_key)
SECTIONS {
 _start = create_key;
 . = 0x08000000;
 .text : { *(.text*) *(.rodata*) }
 . = 0x20040000;
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) }
}
"""


def check_sources(tree, files, expected):
    """Pin C inputs independently of checkout line endings."""
    digest = sha256()
    for name in sorted(files):
        source = (tree / name).read_bytes().replace(b"\r\n", b"\n")
        digest.update(name.encode("ascii") + b"\x00" + source + b"\x00")
    if digest.hexdigest() != expected:
        raise ValueError(f"Unexpected source revision in {tree}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clean", type=Path, help="PQClean source tree")
    parser.add_argument("output", type=Path, help="New scratch directory")
    parser.add_argument("--zig", type=Path, required=True, help="Path to Zig 0.14.1")
    parser.add_argument("--compact", type=Path, help="Pinned c-fn-dsa-alt tree for Falcon signing")
    parser.add_argument("--falcon-only", action="store_true")
    parser.add_argument("--review", action="store_true", help="Require device review and approval")
    args = parser.parse_args()
    zig, clean, output = args.zig.resolve(), args.clean.resolve(), args.output.resolve()
    if subprocess.check_output([zig, "version"], text=True).strip() != "0.14.1":
        parser.error("Use Zig 0.14.1 to reproduce the measurements")
    secp = HERE.parents[3] / "src/secp256k1"
    common = clean / "common"
    parts = ("common", "crypto_sign/falcon-padded-512/clean", "crypto_sign/ml-dsa-44/clean")
    files = [p.relative_to(clean).as_posix() for part in parts for p in (clean / part).glob("*")
             if p.suffix in (".h", ".c")]
    check_sources(clean, files, "3a5922466868c0d1ec853a8c23f2e8cfb550edce422a47c1e87bc55ff66f7168")
    if args.compact:
        alt = args.compact.resolve()
        sources = [name + ".c" for name in ALT_SOURCES]
        check_sources(alt, sources + ["sign.c", "fndsa.h", "inner.h", "sign_inner.h"],
                      "7d744fc43cfc534a476e11e0b537f1b491fb95bdf16f9c15603387b7815eeba7")
    output.mkdir(parents=True)
    for filename, code in HEADERS.items():
        (output / filename).write_text(code + "\n", encoding="ascii")
    layout = LAYOUT.replace("create_key", "begin_review") if args.review else LAYOUT
    (output / "layout.ld").write_text(layout, encoding="ascii")
    for mode in (2, 0x82, 1, 0x81):
        falcon = (mode & 0x7f) == 2
        if args.falcon_only and not falcon:
            continue
        pq = clean / "crypto_sign" / ("falcon-padded-512" if falcon else "ml-dsa-44") / "clean"
        cmd = [zig, "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m4", "-mfloat-abi=soft",
               "-O2", "-fno-builtin", "-ffreestanding", "-fno-stack-protector", "-nostdlib", "-DNDEBUG",
               "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-Wl,-T,layout.ld",
               "-include", "string.h", "-I.", "-I", common,
               common / "fips202.c", *sorted(pq.glob("*.c"))]
        if args.review:
            cmd += ["-DREVIEW", "-Wl,-u,approve", "-Wl,-u,reject", "-Wl,-u,sign_next", HERE / "review.c"]
        else:
            cmd += ["-Wl,-u,sign_pq", HERE / "fixture.c"]
        if falcon:
            cmd += ["-DFALCON"]
            if args.compact:
                cmd += ["-DCOMPACT", "-I", alt, "-I", clean / "crypto_sign", HERE / "compact.c"]
                cmd += [alt / name for name in sources]
        cmd += ["-I", pq, "-I", secp / "include", "-I", secp / "src"]
        if mode & 0x80:
            cmd += ["-DHYBRID", "-DENABLE_MODULE_SCHNORRSIG", "-DENABLE_MODULE_EXTRAKEYS",
                    "-DECMULT_GEN_PREC_BITS=2", "-DECMULT_WINDOW_SIZE=4",
                    secp / "src/secp256k1.c", secp / "src/precomputed_ecmult_gen.c"]
            if not args.review:
                cmd += ["-Wl,-u,sign_schnorr"]
        subprocess.run(cmd + ["-o", f"suite-{mode}.elf"], cwd=output, check=True)


if __name__ == "__main__":
    main()
