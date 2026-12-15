#!/usr/bin/env python3
"""Emulator-based cycle estimate of the A (basemul) and B (poly_frommsg) trigger
windows for simpleserial-mlkem768-clean. Use a hardware-measured A pulse length
(adc_mul=1: one target clock per sample) to sanity-check the A estimate; B's
cycle estimate remains approximate and needs its own hardware pulse check.

Unicorn gives instruction counts, not cycles. We disassemble every executed
instruction in each trigger window with Capstone and apply an approximate
Cortex-M4 (0 wait-state) cycle cost, using the REAL executed order to detect
taken branches (pipeline refill). Do not reuse calibration numbers measured
with the retired poly_tomsg-trigger firmware.

Run from the repo root under WSL:
  PYTHONPATH=/mnt/c/Users/imcas/ChipWhisperer/cwenv/Lib/site-packages \
  python3 tools/emu_trigger_cycles.py \
    firmware/mcu/simpleserial-mlkem/simpleserial-mlkem768-clean-CW308_STM32F4.elf \
    --out traces/meta-emulator-trigger-cycles-mlkem768-clean-O3.json
"""
import argparse
import json
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from unicorn.arm_const import (UC_CPU_ARM_CORTEX_M4, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)
import capstone
from kyber_py.ml_kem import ML_KEM_768 as KEM

FLASH, RAM = 0x08000000, 0x20000000
SK, CT, SS = RAM + 0x2C000, RAM + 0x2E000, RAM + 0x2F800
STACK_TOP = RAM + 0x2B000
GPIO_LO, GPIO_HI = 0x40020000, 0x40022C00
STOP = FLASH + 0xFFFF0


def cortex_m4_cycles(insn, taken_branch):
    """Approximate Cortex-M4 (0 wait-state) cycle cost of one instruction.

    taken_branch: True if the NEXT executed instruction was not the fall-through
    (used for pipeline-refill penalty). Returns (cycles, category)."""
    m = insn.mnemonic.lower()
    ops = insn.op_str.lower()
    nregs = ops.count(",") + 1 if "{" in ops else 0  # regs in a reg-list {...}

    # Load/store multiple, push/pop: 1 + N registers (+1 if pop pc -> also a branch)
    if m.startswith(("ldm", "pop")):
        c = 1 + nregs
        return (c, "ldm/pop")
    if m.startswith(("stm", "push")):
        return (1 + nregs, "stm/push")
    if m.startswith(("ldrd", "strd")):
        return (3, "ldrd/strd")
    if m.startswith("ldr"):
        return (2, "ldr")
    if m.startswith("str"):
        return (2, "str")
    # Multiply: single 32x32 is 1 cycle on M4; MAC/long-accumulate are 2
    if m.startswith(("mla", "mls", "smlal", "umlal")):
        return (2, "mac")
    if m.startswith(("mul", "smull", "umull", "smul", "smla")):
        return (1, "mul")
    if m.startswith(("udiv", "sdiv")):
        return (8, "div")  # data dependent 2..12; coarse midpoint (none expected here)
    # Branches: base 1, +P pipeline refill (approx 2) when taken
    if m.startswith(("bl", "blx", "bx")):
        return (1 + 2, "call/bx")  # always redirects -> refill
    if m == "b" or m.startswith("b."):
        return (1 + (2 if taken_branch else 0), "branch")
    if m.startswith("cb"):  # cbz/cbnz
        return (1 + (2 if taken_branch else 0), "branch")
    if m.startswith("it"):
        return (1, "it")
    return (1, "other")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.elf, "rb") as f:
        elf = ELFFile(f)
        syms = {s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()}
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        mu.mem_map(FLASH, 0x100000)
        mu.mem_map(RAM, 0x30000)
        mu.mem_map(0x40000000, 0x80000)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
                mu.mem_write(seg["p_vaddr"], seg.data())

    dec = [n for n in syms if n.endswith("crypto_kem_dec") and not n.startswith("__")]
    assert len(dec) == 1, dec
    entry = syms[dec[0]]

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = False

    state = {"phase": 0}          # gpio writes seen: 1=A_hi 2=A_lo 3=B_hi 4=B_lo
    in_win = {"A": False, "B": False}
    # per window: list of (addr, size) in executed order
    win = {"A": [], "B": []}

    def on_gpio(mu, access, addr, size, value, user):
        state["phase"] += 1
        p = state["phase"]
        if p == 1:
            in_win["A"] = True
        elif p == 2:
            in_win["A"] = False
        elif p == 3:
            in_win["B"] = True
        elif p == 4:
            in_win["B"] = False

    def on_code(mu, addr, size, user):
        if in_win["A"]:
            win["A"].append((addr, size))
        elif in_win["B"]:
            win["B"].append((addr, size))

    mu.hook_add(UC_HOOK_MEM_WRITE, on_gpio, begin=GPIO_LO, end=GPIO_HI)
    mu.hook_add(UC_HOOK_CODE, on_code)

    # one decapsulation with a valid ciphertext (trigger windows are data-independent)
    ek, dk = KEM.keygen()
    key, ct = KEM.encaps(ek)
    mu.mem_write(SK, dk); mu.mem_write(CT, ct); mu.mem_write(SS, bytes(32))
    mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
    mu.reg_write(UC_ARM_REG_R0, SS); mu.reg_write(UC_ARM_REG_R1, CT); mu.reg_write(UC_ARM_REG_R2, SK)
    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
    mu.emu_start(entry | 1, STOP)
    got = bytes(mu.mem_read(SS, 32))

    result = {"elf": args.elf, "decaps_match": got == key}
    for w in ("A", "B"):
        instrs = win[w]
        total_cyc = 0
        cat = {}
        n = len(instrs)
        for i, (addr, size) in enumerate(instrs):
            code = bytes(mu.mem_read(addr, size))
            insn = next(md.disasm(code, addr), None)
            if insn is None:
                total_cyc += 1; cat["undisasm"] = cat.get("undisasm", 0) + 1
                continue
            taken = False
            if i + 1 < n:
                nxt = instrs[i + 1][0]
                taken = (nxt != addr + size)
            c, k = cortex_m4_cycles(insn, taken)
            total_cyc += c
            cat[k] = cat.get(k, 0) + 1
        result[w] = {"instructions": n, "model_cycles": total_cyc,
                     "categories": dict(sorted(cat.items()))}

    with open(args.out, "w") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    print("wrote", args.out)


if __name__ == "__main__":
    main()
