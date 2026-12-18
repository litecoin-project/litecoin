#!/usr/bin/env python3
# Copyright (c) 2026 The Litecoin Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Measure stack writes and writable sections in a freestanding Cortex-M4 process."""

import os

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC
from unicorn import UC_ERR_WRITE_UNMAPPED, UC_ERR_READ_UNMAPPED, UC_HOOK_MEM_INVALID, UC_PROT_WRITE
from unicorn.arm_const import UC_CPU_ARM_CORTEX_M4, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_R0

FLASH, STACK, DATA = 0x08000000, 0x20000000, 0x20040000
END = FLASH + 0x1ffff0


class BudgetExceeded(Exception):
    """The stack touched the guard region below its allocation."""


class Cortex:
    """Reserve static storage first and put the descending stack above an unmapped guard."""

    def __init__(self, image, kib):
        self.cpu = cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        cpu.mem_map(FLASH, 2 << 20, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_map(DATA, 16384, UC_PROT_READ | UC_PROT_WRITE)
        self.static = self.code = 0
        with image.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            self.syms = {s.name: (s["st_value"], s["st_size"]) for s in symbols.iter_symbols() if s.name}
            for section in elf.iter_sections():
                if not section["sh_flags"] & 2 or not section.data_size:
                    continue
                addr = section["sh_addr"]
                end = addr + section.data_size
                if FLASH <= addr < end <= END:
                    self.code = max(self.code, end - FLASH)
                elif DATA <= addr < end <= DATA + 16384:
                    self.static = max(self.static, end - DATA)
                else:
                    raise ValueError(f"Unknown section {section.name}")
                cpu.mem_write(addr, section.data())
        self.static = (self.static + 7) & ~7
        cpu.mem_map(STACK, kib * 1024, UC_PROT_READ | UC_PROT_WRITE)
        self.stack = kib * 1024 - self.static
        self.writes = {}
        self.guard = False
        cpu.hook_add(UC_HOOK_MEM_INVALID, self.guard_access)

    def guard_access(self, cpu, access, address, size, value, user):
        """A PUSH can fault before its updated SP becomes visible."""
        self.guard = STACK - 131072 <= address < STACK
        return False

    def put(self, name, data):
        addr, size = self.syms[name]
        if len(data) > size:
            raise ValueError(name)
        self.cpu.mem_write(addr, data.ljust(size, b"\x00"))

    def get(self, name):
        return bytes(self.cpu.mem_read(*self.syms[name]))

    def run(self, name, *, declined=False):
        if "begin_review" in self.syms and name not in ("begin_review", "approve", "reject", "sign_next"):
            raise ValueError("No direct signing entry in a review build")
        cpu = self.cpu
        self.guard = False
        cpu.mem_write(STACK, b"\xa5" * self.stack)
        cpu.reg_write(UC_ARM_REG_SP, STACK + self.stack)
        cpu.reg_write(UC_ARM_REG_LR, END | 1)
        try:
            cpu.emu_start(self.syms[name][0], END, timeout=30000000)
        except UcError as error:
            sp = cpu.reg_read(UC_ARM_REG_SP)
            if (self.guard and error.errno in (UC_ERR_WRITE_UNMAPPED, UC_ERR_READ_UNMAPPED)
                    and STACK - 131072 <= sp < STACK + 256):
                raise BudgetExceeded(name) from error
            raise
        if cpu.reg_read(UC_ARM_REG_PC) != END or cpu.reg_read(UC_ARM_REG_SP) != STACK + self.stack:
            raise RuntimeError(f"{name} did not return normally")
        if cpu.reg_read(UC_ARM_REG_R0) != int(declined):
            raise RuntimeError(f"Unexpected result from {name}, declined={declined}")
        depth = len(cpu.mem_read(STACK, self.stack).lstrip(b"\xa5"))
        self.writes[name] = max(depth, self.writes.get(name, 0))

    def sign(self, seed, scalar, digest):
        self.put("coins", seed)
        self.run("create_key")
        self.put("digest", digest)
        self.put("coins", os.urandom(96))
        self.run("sign_pq")
        if scalar:
            self.put("scalar", scalar)
            self.put("coins", os.urandom(96))
            self.run("sign_schnorr")
