"""The emulated board: runs the real machine code in Unicorn and applies one fault.

A "step" is one executed instruction. Step n means that n instructions have finished
and instruction n (counting from 0) is next.
"""
import json
from array import array
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from unicorn import (UC_ARCH_ARM, UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED, UC_HOOK_CODE, UC_MODE_MCLASS,
                     UC_MODE_THUMB, UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_READ, Uc, UcError)
from unicorn import arm_const as A

ROOT = Path(__file__).resolve().parent.parent
FLASH, FLASH_SIZE = 0x08000000, 0x40000
SLOT, SLOT_SIZE = 0x08040000, 0x10000
RAM, RAM_SIZE = 0x20000000, 0x10000
MARKER = RAM + 0xF00

ACCEPTED, REJECTED, CRASHED, HUNG = "accepted", "rejected", "crashed", "hung"

REGS = {f"r{i}": getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)}
REGS |= {"sb": A.UC_ARM_REG_R9, "sl": A.UC_ARM_REG_R10, "fp": A.UC_ARM_REG_R11, "ip": A.UC_ARM_REG_R12,
         "sp": A.UC_ARM_REG_SP, "lr": A.UC_ARM_REG_LR}
CORE = [getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)] + [
    A.UC_ARM_REG_SP, A.UC_ARM_REG_LR, A.UC_ARM_REG_PC, A.UC_ARM_REG_XPSR]  # XPSR last: it holds the IT state
CONDITIONS = {  # condition code -> test on the N, Z, C, V flags
    0: lambda n, z, c, v: z, 1: lambda n, z, c, v: not z, 2: lambda n, z, c, v: c, 3: lambda n, z, c, v: not c,
    4: lambda n, z, c, v: n, 5: lambda n, z, c, v: not n, 6: lambda n, z, c, v: v, 7: lambda n, z, c, v: not v,
    8: lambda n, z, c, v: c and not z, 9: lambda n, z, c, v: not c or z, 10: lambda n, z, c, v: n == v,
    11: lambda n, z, c, v: n != v, 12: lambda n, z, c, v: not z and n == v, 13: lambda n, z, c, v: z or n != v,
    14: lambda *f: True}


class Program:
    """One compiled bootloader: its code, its symbols and what each instruction writes."""

    def __init__(self, name):
        self.name = name
        folder = ROOT / "build" / name
        self.code = (folder / "boot.bin").read_bytes()
        info = json.loads((folder / "map.json").read_text())
        self.symbols, self.functions = info["symbols"], info["functions"]
        self.lines = {int(a): frames for a, frames in info["lines"].items()}
        self.launch, self.halt = self.symbols["launch_image"], self.symbols["halt_device"]
        self.insns = {}
        self._disassemble(info["marks"])

    def _disassemble(self, marks):
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
        md.detail = True
        ends = [a for a, _ in marks[1:]] + [FLASH + len(self.code)]
        for (start, kind), end in zip(marks, ends):
            if kind != "t":
                continue
            block, it = self.code[start - FLASH:end - FLASH], 0
            for i in md.disasm(block, start):
                writes = []
                for r in i.regs_access()[1]:
                    reg = i.reg_name(r)
                    if reg in REGS and reg not in writes:
                        writes.append(reg)
                self.insns[i.address] = (i.size, tuple(writes), f"{i.mnemonic} {i.op_str}".strip(), it)
                op = int.from_bytes(i.bytes[:2], "little")
                if i.size == 2 and op & 0xFF00 == 0xBF00 and op & 0xF:
                    it = op & 0xFF
                elif it:
                    it = (it & 0xE0) | ((it << 1) & 0x1F) if it & 7 else 0

    def where(self, addr):
        """(C function, file, line) of an address. For inlined code: the innermost function."""
        frames = self.lines.get(addr)
        return tuple(frames[0]) if frames else ("?", "?", 0)

    def symbol(self, addr):
        """The compiled function that contains an address."""
        for start, size, name in self.functions:
            if start <= addr < start + max(size, 2):
                return name
        return "?"


class Board:
    """A Cortex-M4 with flash, an image slot and RAM. Nothing else exists, not even a clock."""

    def __init__(self, program, slot, run_image=False):
        self.p = program
        uc = self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(A.UC_CPU_ARM_CORTEX_M4)
        uc.mem_map(FLASH, FLASH_SIZE, UC_PROT_READ | UC_PROT_EXEC)
        # The slot can only be read, so a wild jump into it shows up as its own kind of crash.
        uc.mem_map(SLOT, SLOT_SIZE, UC_PROT_READ | (UC_PROT_EXEC if run_image else 0))
        uc.mem_map(RAM, RAM_SIZE, UC_PROT_ALL)
        uc.mem_write(FLASH, program.code)
        uc.mem_write(SLOT, slot + b"\xff" * (SLOT_SIZE - len(slot)))
        uc.ctl_exits_enabled(True)
        uc.ctl_set_exits([program.halt] if run_image else [program.launch, program.halt])
        self.reset()

    def reset(self):
        """Do what the processor does at power-on: read the stack pointer and the first address."""
        self.uc.mem_write(RAM, bytes(RAM_SIZE))
        for r in REGS.values():
            self.uc.reg_write(r, 0)
        sp, pc = (int.from_bytes(self.p.code[i:i + 4], "little") for i in (0, 4))
        self.uc.reg_write(A.UC_ARM_REG_SP, sp)
        self.uc.reg_write(A.UC_ARM_REG_PC, pc)

    @property
    def pc(self):
        return self.uc.reg_read(A.UC_ARM_REG_PC) & ~1

    def ended(self):
        """The outcome if the program has reached one of its two end points."""
        pc = self.pc
        return ACCEPTED if pc == self.p.launch else REJECTED if pc == self.p.halt else None

    def run(self, steps):
        """Run up to this many instructions, or until an end point."""
        self.uc.emu_start(self.pc | 1, 0, count=steps)

    def save(self):
        """Everything this program can change: the core registers, the flags and RAM.
        (Unicorn's own contexts can't be moved between emulators, so they aren't used.)"""
        return tuple(self.uc.reg_read(r) for r in CORE), bytes(self.uc.mem_read(RAM, RAM_SIZE))

    def load(self, state):
        self.uc.mem_write(RAM, state[1])
        for r, v in zip(CORE, state[0]):
            self.uc.reg_write(r, v | 1 if r == A.UC_ARM_REG_PC else v)

    # ---- the fault model -------------------------------------------------------------
    #
    # Unicorn can't stop inside an IT (if-then) block: it always runs to the end of the block.
    # So faults inside a block are done by hand. The board stops at the "it" instruction, and
    # the instructions of the block are then carried out one at a time, with their condition
    # checked here. tests/test_harness.py compares this with Unicorn's own run of the block.

    def in_block(self, addr):
        return self.p.insns.get(addr, (0, 0, 0, 0))[3] != 0

    def _move_past(self, addr):
        self.uc.reg_write(A.UC_ARM_REG_PC, (addr + self.p.insns[addr][0]) | 1)

    def _block_step(self):
        """Carry out one instruction of an IT block, if its condition holds. True if it ran."""
        pc = self.pc
        size, _, text, it = self.p.insns[pc]
        flags = self.uc.reg_read(A.UC_ARM_REG_XPSR)
        if not CONDITIONS[it >> 4](*((flags >> b) & 1 for b in (31, 30, 29, 28))):
            self._move_past(pc)
            return False
        self.run(1)  # the IT state is clear here, so this runs without a condition
        # Inside a block, 2-byte instructions leave the flags alone, except for comparisons.
        if size == 2 and not text.startswith(("cmp", "cmn", "tst")):
            self.uc.reg_write(A.UC_ARM_REG_XPSR, flags)
        return True

    def enter_block(self, addr):
        """Move from an "it" instruction to an instruction inside its block."""
        self._move_past(self.pc)
        while self.pc != addr:
            self._block_step()

    def leave_block(self):
        while self.in_block(self.pc) and self.ended() is None:
            self._block_step()

    def skip(self):
        """Fault type 1: the next instruction is not carried out. The processor moves past it."""
        pc = self.pc
        self._move_past(pc)
        if self.in_block(pc):
            self.leave_block()

    def zero(self, reg):
        """Fault type 2: carry out the next instruction, then its result in one register becomes 0."""
        inside = self.in_block(self.pc)
        self._block_step() if inside else self.run(1)
        self.uc.reg_write(REGS[reg], 0)
        if inside:
            self.leave_block()

    def finish(self, steps):
        """Run on after a fault and say what happened: (outcome, detail)."""
        try:
            if self.ended() is None:
                self.run(steps)
        except UcError as e:
            return CRASHED, self.crash_reason(e)
        return self.ended() or HUNG, ""

    def crash_reason(self, e):
        if e.errno in (UC_ERR_FETCH_PROT, UC_ERR_FETCH_UNMAPPED) and SLOT <= self.pc < SLOT + SLOT_SIZE:
            # A Cortex-M only runs code at an address whose lowest bit was set. Without it, a real chip faults too.
            thumb = self.uc.reg_read(A.UC_ARM_REG_XPSR) >> 24 & 1
            return "jumped into the image slot" + ("" if thumb else " (not a valid code address)")
        return str(e).split("(")[-1].rstrip(")")

    # ---- the normal run --------------------------------------------------------------

    def trace(self):
        """Run from power-on to the end and list the address of every instruction."""
        seen = array("I")
        hook = self.uc.hook_add(UC_HOOK_CODE, lambda uc, addr, size, data: seen.append(addr))
        self.reset()
        self.run(0)
        self.uc.hook_del(hook)
        return seen, self.ended()


def load_images():
    folder = ROOT / "firmware/images"
    index = json.loads((folder / "index.json").read_text())
    blob = (folder / "altered.bin").read_bytes()
    altered = [(a["name"], a["kind"], blob[a["offset"]:a["offset"] + a["size"]]) for a in index["altered"]]
    return (folder / "good.bin").read_bytes(), altered
