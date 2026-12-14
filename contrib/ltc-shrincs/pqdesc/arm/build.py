#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Build four Cortex-M4 regtest fixtures from PQClean and the local Litecoin checkout."""

import argparse
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clean", type=Path, help="PQClean source tree")
    parser.add_argument("output", type=Path, help="New scratch directory")
    parser.add_argument("--zig", type=Path, required=True, help="Path to Zig 0.14.1")
    args = parser.parse_args()
    zig, clean, output = args.zig.resolve(), args.clean.resolve(), args.output.resolve()
    if subprocess.check_output([zig, "version"], text=True).strip() != "0.14.1":
        parser.error("Use Zig 0.14.1 to reproduce the measurements")
    secp = HERE.parents[3] / "src/secp256k1"
    common = clean / "common"
    output.mkdir(parents=True)
    for filename, code in HEADERS.items():
        (output / filename).write_text(code + "\n", encoding="ascii")
    (output / "layout.ld").write_text(LAYOUT, encoding="ascii")
    for mode in (2, 0x82, 1, 0x81):
        falcon = (mode & 0x7f) == 2
        pq = clean / "crypto_sign" / ("falcon-padded-512" if falcon else "ml-dsa-44") / "clean"
        cmd = [zig, "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_m4", "-mfloat-abi=soft",
               "-O2", "-fno-builtin", "-ffreestanding", "-fno-stack-protector", "-nostdlib", "-DNDEBUG",
               "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections", "-Wl,-T,layout.ld", "-Wl,-u,sign_pq",
               "-include", "string.h", "-I.", "-I", common, "-I", pq,
               HERE / "fixture.c", common / "fips202.c", *sorted(pq.glob("*.c"))]
        if falcon:
            cmd += ["-DFALCON"]
        if mode & 0x80:
            cmd += ["-DHYBRID", "-DENABLE_MODULE_SCHNORRSIG", "-DENABLE_MODULE_EXTRAKEYS",
                    "-DECMULT_GEN_PREC_BITS=2", "-DECMULT_WINDOW_SIZE=4", "-Wl,-u,sign_schnorr",
                    "-I", secp / "include", "-I", secp / "src",
                    secp / "src/secp256k1.c", secp / "src/precomputed_ecmult_gen.c"]
        subprocess.run(cmd + ["-o", f"suite-{mode}.elf"], cwd=output, check=True)


if __name__ == "__main__":
    main()
