"""SKEV Fix: single source of truth for every in-memory patch.

Builds the patch table (src/patches_gen.h) from the fix definitions below and checks every patch site against an
unmodified SKEstivalVersus.exe (Steam build, SHA-256 b717305f...0960861). The exe is only read, never changed.

  pip install -r tools/requirements.txt
  python tools/verify_patches.py --exe "<game folder>/SKEstivalVersus.exe"
      verify, and check that the committed src/patches_gen.h is exactly what this script generates.
      Writes only into build/ (a stub disassembly listing).
  python tools/verify_patches.py --exe <exe> --write-header
      maintainers: also (re)write src/patches_gen.h, only if every check passes.
  python tools/verify_patches.py --exe <exe> --compat-only
      for an exe changed by another tool: checks SizeOfImage, TimeDateStamp and that every byte our fixes rely on
      is still the original. Writes nothing at all.
Exit code 0 only if every check passes.

Checks: exe SHA-256, SizeOfImage, TimeDateStamp; per site: expected bytes, no base relocation in the range,
site start/end are instruction boundaries in a linear disassembly of the containing .pdata range, no direct
call/jmp/jcc and no 4-aligned dword in the image (jump tables are RVA dwords) pointing into the interior of a
replaced range; every exe address a stub jumps to is an instruction boundary; CG_B site counts 26 / 84;
every stub disassembles cleanly to its full length and its short jumps land on instruction starts;
the number of fixes and sites.
"""
import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import skev_pe  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXE_SHA = "b717305fff987a9a882286d7d6e5cba5cbbb26cbdb6342fda995abfe00960861"
SIZE_OF_IMAGE = 0x1067000
TIMESTAMP = 0x58F075F7
EXPECTED_COUNTS = (7, 122)    # fixes, sites

REG = {n: i for i, n in enumerate("rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split())}

# ---- runtime symbols the stubs reference (C side fills g_syms[] in this order) ----
SYMS = ["SYM_DUMMY_FLAGS", "SYM_DUMMY_MODEL", "SYM_HITS", "SYM_LASTQ", "SYM_P8A21_PROCEED",
        "FN_P8A_CASE0", "FN_P8A_CASE1", "FN_P8A_FINDFAIL", "FN_P8A21_START", "FN_P8A21_WAIT",
        "FN_FRAME_TICK", "FN_FREEZE_ENTER"]
S = {n: i for i, n in enumerate(SYMS)}
FX_REL32_EXE, FX_ABS64_SYM = 1, 2

# 4-aligned dwords equal to an interior RVA that were checked by hand and are NOT jump-table entries
# (0xE9380's only jump table is at 0xE9C1C, 20 entries, none of these). Exact (address, value) pairs.
DWORD_ALLOW = {
    (0x5A4404, 0xE9800): ".rdata arithmetic sequence (stride 0xF000), data",
    (0x5A5780, 0xE9800): ".rdata arithmetic sequence (stride 0xF000), data",
    (0x5A57B8, 0xE9800): ".rdata arithmetic sequence (stride 0xF000), data",
    (0x5AF04C, 0xE9817): ".rdata arithmetic-like sequence, data",
    (0x59C528, 0xE982B): ".rdata table of mixed values, data",
    (0x1A2204, 0xE98F8): "inside an instruction stream of 0x1a2000-area code, not a table",
}
# (branch site, interior target) pairs checked by hand: the branch itself sits in code the patch makes dead.
BRANCH_ALLOW = {}
# leaf functions without their own .pdata entry: linear-disassembly start for boundary checks
LEAF_STARTS = [0x28B760]

# hit-counter slots (u32 g_hits[], u64 g_lastq[])
HIT_CGA, HIT_CGA2, HIT_CGC1, HIT_CGC2, HIT_CGB0 = 0, 1, 2, 3, 4


class Asm:
    def __init__(self):
        self.b = bytearray()
        self.fix = []      # (offset, kind, arg, addend)
        self.labels = {}
        self.j8 = []       # (pos of rel8, label)
        self.j32 = []      # (pos of rel32, label)
        self.exe_targets = []

    def raw(self, *bs):
        for x in bs:
            self.b += bytes(x) if not isinstance(x, int) else bytes([x])

    def label(self, n):
        self.labels[n] = len(self.b)

    def jcc8(self, op, lab):
        self.b += bytes([op, 0])
        self.j8.append((len(self.b) - 1, lab))

    def jcc32(self, op, lab):                    # op = short opcode 0x7x -> 0F 8x rel32
        self.b += bytes([0x0F, op + 0x10, 0, 0, 0, 0])
        self.j32.append((len(self.b) - 4, lab))

    def jmp_exe(self, rva):
        self.b.append(0xE9)
        self.fix.append((len(self.b), FX_REL32_EXE, rva, 0))
        self.b += b"\0" * 4
        self.exe_targets.append(rva)

    def imm64_sym(self, reg, sym, add=0):
        r = REG[reg]
        self.b += bytes([0x48 | (r >> 3), 0xB8 + (r & 7)])
        self.fix.append((len(self.b), FX_ABS64_SYM, S[sym], add))
        self.b += b"\0" * 8

    def push(self, reg):
        r = REG[reg]
        self.b += (bytes([0x41]) if r >= 8 else b"") + bytes([0x50 + (r & 7)])

    def pop(self, reg):
        r = REG[reg]
        self.b += (bytes([0x41]) if r >= 8 else b"") + bytes([0x58 + (r & 7)])

    def test_rr(self, reg):
        r = REG[reg]
        self.b += bytes([0x48 | (r >> 3) << 2 | (r >> 3), 0x85, 0xC0 | (r & 7) << 3 | (r & 7)])

    def count(self, slot):                       # lock inc dword [g_hits+4*slot]; preserves rax, not flags
        self.push("rax")
        self.imm64_sym("rax", "SYM_HITS", 4 * slot)
        self.raw(0xF0, 0xFF, 0x00)
        self.pop("rax")

    def store_q(self, src, slot):               # g_lastq[slot] = src (src != rcx); preserves rcx
        self.push("rcx")
        self.imm64_sym("rcx", "SYM_LASTQ", 8 * slot)
        r = REG[src]
        self.raw(0x48 | (r >> 3) << 2, 0x89, (r & 7) << 3 | 1)   # mov [rcx], src
        self.pop("rcx")

    def callc(self, fn):
        """C-call wrapper: flags + all GPRs saved as a Regs block (C may edit it), xmm0-5 saved, 16-aligned."""
        self.raw(0x9C)
        for r in "r15 r14 r13 r12 r11 r10 r9 r8 rdi rsi rbp rbx rdx rcx rax".split():
            self.push(r)
        self.raw(0x48, 0x89, 0xE3)                     # mov rbx, rsp
        self.raw(0x48, 0x83, 0xE4, 0xF0)               # and rsp, -16
        self.raw(0x48, 0x81, 0xEC, 0x80, 0, 0, 0)      # sub rsp, 0x80
        for i in range(6):                             # movdqu [rsp+0x20+16i], xmmi
            self.raw(0xF3, 0x0F, 0x7F, 0x44 | i << 3, 0x24, 0x20 + 16 * i)
        self.raw(0x48, 0x89, 0xD9)                     # mov rcx, rbx  (Regs*)
        self.imm64_sym("rax", fn)
        self.raw(0xFF, 0xD0)                           # call rax
        for i in range(6):
            self.raw(0xF3, 0x0F, 0x6F, 0x44 | i << 3, 0x24, 0x20 + 16 * i)
        self.raw(0x48, 0x89, 0xDC)                     # mov rsp, rbx
        for r in "rax rcx rdx rbx rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split():
            self.pop(r)
        self.raw(0x9D)

    def done(self):
        for pos, lab in self.j8:
            d = self.labels[lab] - (pos + 1)
            assert -128 <= d <= 127, lab
            self.b[pos] = d & 0xFF
        for pos, lab in self.j32:
            struct.pack_into("<i", self.b, pos, self.labels[lab] - (pos + 4))
        return self


# ---------------------------------------------------------------- fix definitions
FIXES = []          # dict(key, ini, default, desc, sites=[...]) ; site = dict(rva, expect, kind, repl|stub, note)
STUBS = []          # Asm objects


def stub(a):
    STUBS.append(a.done())
    return len(STUBS) - 1


def site_jmp(rva, expect, a, note):
    return dict(rva=rva, expect=bytes.fromhex(expect), kind=1, stub=stub(a), note=note)


def site_call(rva, expect, a, note):
    return dict(rva=rva, expect=bytes.fromhex(expect), kind=2, stub=stub(a), note=note)


def site_bytes(rva, expect, repl, note):
    e, r = bytes.fromhex(expect), bytes.fromhex(repl)
    assert len(e) == len(r)
    return dict(rva=rva, expect=e, kind=0, repl=r, note=note)


def build_fixes(pe):
    # HEAP: CHeapOrgAllocator::Alloc fit test, 32 -> 64 bit. In place.
    FIXES.append(dict(key="HEAP", ini="HeapFix", default=1, desc="arena allocator 64-bit fit test (crash root cause)",
                      sites=[site_bytes(0x261EE1, "8b4908 03ce 413b4910 0f93c0 84c0 0f84af000000",
                                        "488b4908 4803ce 493b4910 0f82b2000000 0f1f00",
                                        "mov rcx,[rcx+8]; add rcx,rsi; cmp rcx,[r9+0x10]; jb 0x261fa4; nop3")]))

    # P8A: Shinobi Dojo leaderboard wait
    s = []
    a = Asm(); a.callc("FN_P8A_CASE0"); a.raw(0xB8, 1, 0, 0, 0); a.jmp_exe(0x174818)
    s.append(site_jmp(0x174813, "b801000000", a, "hub state 2 case 0: start timer; mov eax,1"))
    a = Asm(); a.callc("FN_P8A_CASE1"); a.jmp_exe(0x174A86)
    s.append(site_jmp(0x174823, "48833dedbacd0000 0f8455020000", a,
                      "hub state 2 case 1: C decides sub-state (2 found / 4 failed-or-timeout / unchanged)"))
    a = Asm(); a.callc("FN_P8A_FINDFAIL"); a.raw(bytes.fromhex("c78198000000e8030000")); a.jmp_exe(0x28B76F)
    s.append(site_jmp(0x28B765, "c78198000000e8030000", a, "LeaderboardFindResult failure path: log, original store"))
    a = Asm(); a.callc("FN_P8A21_START"); a.raw(bytes.fromhex("4489bb08020000")); a.jmp_exe(0x186200)
    s.append(site_jmp(0x1861F9, "4489bb08020000", a, "state 21 sub 0 -> 1: start timer; original store"))
    a = Asm()
    a.jcc32(0x75, "cont")                              # ZF from cmp [rdi],rsi: handle != 0 -> continue loop
    a.callc("FN_P8A21_WAIT")
    a.push("rax"); a.imm64_sym("rax", "SYM_P8A21_PROCEED"); a.raw(0x80, 0x38, 0x00); a.pop("rax")
    a.jcc8(0x75, "cont")
    a.jmp_exe(0x187167)
    a.label("cont"); a.jmp_exe(0x18621C)
    s.append(site_jmp(0x186216, "0f844b0f0000", a, "state 21 sub 1 wait: je 0x187167 unless C says proceed"))
    FIXES.append(dict(key="P8A", ini="P8A_DojoLeaderboardTimeout", default=1,
                      desc="Shinobi Dojo: leaderboard lookup failure/timeout exit", sites=s))

    # CG_A: resource lookup guard + node-pointer sanity
    s = []
    a = Asm()
    a.raw(bytes.fromhex("420fbf940392000000"))      # movsx edx, word [rbx+r8+0x92]
    a.raw(bytes.fromhex("42f644031004"))            # test byte [rbx+r8+0x10], 4
    a.jcc8(0x74, "bad")
    a.raw(bytes.fromhex("4a837c036800"))            # cmp qword [rbx+r8+0x68], 0
    a.jcc8(0x75, "back")
    a.label("bad"); a.raw(0x31, 0xD2)               # xor edx, edx -> existing "cmp edx,2; jl skip"
    a.count(HIT_CGA); a.store_q("r10", HIT_CGA)
    a.label("back"); a.jmp_exe(0xF1F0B)
    s.append(site_jmp(0xF1F02, "420fbf940392000000", a, "skip resource entry unless loaded && objs != NULL"))
    a = Asm()
    a.raw(bytes.fromhex("4c8b8188000000"))          # mov r8, [rcx+0x88]
    a.raw(0x9C); a.push("rax")
    a.raw(0x4C, 0x89, 0xC0)                         # mov rax, r8
    a.raw(0x48, 0xC1, 0xE8, 0x2F)                   # shr rax, 47
    a.jcc8(0x75, "bad")
    a.raw(0x49, 0x81, 0xF8, 0x00, 0x00, 0x01, 0x00)  # cmp r8, 0x10000
    a.jcc8(0x73, "ok")                              # jae ok
    a.test_rr("r8"); a.jcc8(0x74, "ok")             # NULL: game's own test handles it
    a.label("bad"); a.count(HIT_CGA2); a.store_q("r8", HIT_CGA2); a.raw(0x45, 0x31, 0xC0)   # xor r8d, r8d
    a.label("ok"); a.pop("rax"); a.raw(0x9D)
    a.jmp_exe(0xF1F45)
    s.append(site_jmp(0xF1F3E, "4c8b8188000000", a, "node array pointer: non-canonical / < 64K -> treat as NULL"))
    FIXES.append(dict(key="CG_A", ini="CG_A_ResourceLookupGuard", default=1, desc="crash A guard", sites=s))

    # CG_B: enumerate slot-pointer loads
    import capstone
    from capstone import x86
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    s = []
    counts = []
    for (lo, hi, want) in ((0xE8C30, 0xE9024, 26), (0xE9380, 0xE9C90, 84)):
        n = 0
        for i in md.disasm(pe.read(lo, hi - lo), 0x140000000 + lo):
            if i.mnemonic != "mov" or len(i.operands) != 2:
                continue
            d, src = i.operands
            if d.type != x86.X86_OP_REG or src.type != x86.X86_OP_MEM or src.size != 8:
                continue
            m = src.mem
            if not m.index or not m.base or m.scale != 1 or m.disp not in (-0x108, -0x100, 0xF8, 0x100, 0xC0):
                continue
            rva = i.address - 0x140000000
            reg = i.reg_name(d.reg)
            slot = HIT_CGB0 + len(s)
            a = Asm()
            a.raw(i.bytes); a.raw(0x9C); a.test_rr(reg); a.jcc8(0x75, "ok")
            a.count(slot)
            a.imm64_sym(reg, "SYM_DUMMY_MODEL" if m.disp == 0xC0 else "SYM_DUMMY_FLAGS")
            a.label("ok"); a.raw(0x9D); a.jmp_exe(rva + len(i.bytes))
            s.append(site_jmp(rva, i.bytes.hex(), a, f"{i.mnemonic} {i.op_str}"))
            n += 1
        counts.append((lo, n, want))
    FIXES.append(dict(key="CG_B", ini="CG_B_ZakoNullGuard", default=1, desc="crash B guard (NULL slot pointers)",
                      sites=s, counts=counts))

    # CG_C: CreateParts guard
    s = []
    a = Asm()
    a.raw(0x9C); a.test_rr("rbx"); a.jcc8(0x75, "ok")
    a.count(HIT_CGC1)
    a.push("rax"); a.raw(bytes.fromhex("488b842408010000")); a.store_q("rax", HIT_CGC1); a.pop("rax")  # [rsp+0x108]
    a.imm64_sym("rbx", "SYM_DUMMY_MODEL")
    a.label("ok"); a.raw(0x9D); a.raw(bytes.fromhex("8bbb54040000")); a.jmp_exe(0xEA92F)
    s.append(site_jmp(0xEA929, "8bbb54040000", a, "CreateParts: NULL model -> zeroed dummy model; log caller"))
    a = Asm()
    a.raw(0x9C); a.test_rr("rbp"); a.jcc8(0x75, "ok")
    a.count(HIT_CGC2)
    a.push("rax"); a.raw(bytes.fromhex("488b842488000000")); a.store_q("rax", HIT_CGC2); a.pop("rax")  # [rsp+0x88]
    a.imm64_sym("rbp", "SYM_DUMMY_MODEL")
    a.label("ok"); a.raw(0x9D); a.raw(bytes.fromhex("448bb554040000")); a.jmp_exe(0xEA331)
    s.append(site_jmp(0xEA32A, "448bb554040000", a, "0xEA310 size calc: NULL model -> zeroed dummy model"))
    FIXES.append(dict(key="CG_C", ini="CG_C_CreatePartsGuard", default=1, desc="crash C guard", sites=s))

    # TICK (call-site retarget, tail jump: runs before the limiter, sees the previous frame's delta)
    a = Asm(); a.callc("FN_FRAME_TICK"); a.jmp_exe(0x26CAE0)
    FIXES.append(dict(key="TICK", ini=None, default=1, desc="once-per-frame drain/diagnostics tick",
                      sites=[site_call(0x258CAB, "e8303e0100", a, "call 0x26cae0 -> stub (tail jump)")]))
    # DIAG_P5: freeze call counter (call-site retarget, tail jump into 0x13b570)
    a = Asm(); a.callc("FN_FREEZE_ENTER"); a.jmp_exe(0x13B570)
    FIXES.append(dict(key="DIAG_P5", ini="DIAG_P5_FreezeLog", default=0, desc="60-FPS soft-lock diagnostics (log only)",
                      sites=[site_call(0x80661, "e80aaf0b00", a, "call 0x13b570 -> stub (tail jump)")]))


# ---------------------------------------------------------------- checks
# ---------------------------------------------------------------- checks
def check_header_fields(pe, errs):
    if pe.timestamp != TIMESTAMP or pe.size_of_image != SIZE_OF_IMAGE:
        errs.append(f"not the supported game build: TimeDateStamp {pe.timestamp:#x}, SizeOfImage {pe.size_of_image:#x} "
                    f"(want {TIMESTAMP:#x} / {SIZE_OF_IMAGE:#x})")


def check_site_bytes(pe, errs):
    for f in FIXES:
        for st in f["sites"]:
            r, n = st["rva"], len(st["expect"])
            got = pe.read(r, n)
            if got != st["expect"]:
                errs.append(f"{f['key']} {r:#x}: bytes {got.hex()} != {st['expect'].hex()}")


def check_counts(errs):
    nfix, nsite = len(FIXES), sum(len(f["sites"]) for f in FIXES)
    if (nfix, nsite) != EXPECTED_COUNTS:
        errs.append(f"{nfix} fixes / {nsite} sites, expected {EXPECTED_COUNTS[0]} / {EXPECTED_COUNTS[1]}")


def full_checks(pe, errs):
    import capstone
    rel = set(pe.relocs())
    ix = skev_pe.branch_index(pe)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # dwords anywhere in .text/.rdata that equal an interior RVA (jump-table entries are RVA dwords)
    interior = {}
    for f in FIXES:
        for st in f["sites"]:
            for a in range(st["rva"] + 1, st["rva"] + len(st["expect"])):
                interior[a] = (f["key"], st["rva"])
    dword_hits = {}
    for name, va, vsz, rptr, rsz in pe.sections:
        if name not in (".text", ".rdata"):
            continue
        blob = pe.data[rptr:rptr + rsz]
        for o in range(0, len(blob) - 3, 4):
            v = struct.unpack_from("<I", blob, o)[0]
            if v in interior:
                dword_hits.setdefault(v, []).append(va + o)

    boundary_cache = {}

    def boundaries(rva):
        leaf = [x for x in LEAF_STARTS if x <= rva < x + 0x40]
        if leaf:
            b, e = leaf[0], leaf[0] + 0x40
        else:
            c = skev_pe.containing(ix, rva)
            if not c:
                return None
            b, e = c[1]
        if (b, e) not in boundary_cache:
            boundary_cache[(b, e)] = {i.address - skev_pe.BASE for i in md.disasm(pe.read(b, e - b), skev_pe.BASE + b)} | {e}
        return boundary_cache[(b, e)]

    for f in FIXES:
        for st in f["sites"]:
            r, n = st["rva"], len(st["expect"])
            if any(x in rel for x in range(r - 7, r + n)):
                errs.append(f"{f['key']} {r:#x}: relocation overlaps")
            bd = boundaries(r)
            if bd is None or r not in bd or (r + n) not in bd:
                errs.append(f"{f['key']} {r:#x}: not on instruction boundaries")
            for a in range(r + 1, r + n):
                for site, kind in ix["xref"].get(a, []):
                    if (site, a) in BRANCH_ALLOW:
                        continue
                    if kind in ("call", "jmp") or kind.startswith("j") or kind.startswith("loop"):
                        errs.append(f"{f['key']} {r:#x}: branch ({kind}) from {site:#x} into interior {a:#x}")
                bad = [x for x in dword_hits.get(a, []) if (x, a) not in DWORD_ALLOW]
                if bad:
                    errs.append(f"{f['key']} {r:#x}: dword(s) at {[hex(x) for x in bad[:4]]} equal interior {a:#x}")
        for lo, got, want in f.get("counts", []):
            if got != want:
                errs.append(f"CG_B site count in {lo:#x}: {got} != {want}")

    # stubs: decode with fake placement, every byte covered, short jumps hit instruction starts
    listing = []
    for si, a in enumerate(STUBS):
        code = bytearray(a.b)
        fake = 0x150000000 + si * 0x400
        for off, kind, arg, add in a.fix:
            if kind == FX_REL32_EXE:
                struct.pack_into("<i", code, off, (skev_pe.BASE + arg) - (fake + off + 4))
            else:
                struct.pack_into("<Q", code, off, 0x7FFE00000000 + arg * 0x1000 + add)
        ins = list(md.disasm(bytes(code), fake))
        starts = {i.address - fake for i in ins}
        if sum(i.size for i in ins) != len(code):
            errs.append(f"stub {si}: decode covers {sum(i.size for i in ins)} of {len(code)} bytes")
        for pos, lab in a.j8 + a.j32:
            if a.labels[lab] not in starts and a.labels[lab] != len(code):
                errs.append(f"stub {si}: label {lab} not an instruction start")
        for t in a.exe_targets:
            bd = boundaries(t)
            if bd is None or t not in bd:
                errs.append(f"stub {si}: exit {t:#x} not an instruction boundary")
        listing.append((si, ins, fake))
    return listing


def write_listing(path, listing):
    with open(path, "w", encoding="utf-8", newline="\n") as fo:
        fo.write("# Generated by tools/verify_patches.py - stub disassembly (fake addresses: exe base 0x140000000,\n"
                 "# stub i at 0x150000000+0x400*i, data symbols 0x7FFE00000000+id*0x1000+addend)\n")
        for f in FIXES:
            fo.write(f"\n## {f['key']} ({f['desc']}), {len(f['sites'])} site(s)\n")
            for st in f["sites"]:
                fo.write(f"- site {st['rva']:#x} [{st['expect'].hex(' ')}] kind={['bytes', 'jmp', 'call'][st['kind']]}: {st['note']}\n")
                if st["kind"] == 0:
                    fo.write(f"    -> {st['repl'].hex(' ')}\n")
                else:
                    si, ins, fake = listing[st["stub"]]
                    for i in ins:
                        fo.write(f"    {i.address - fake:04x}: {i.bytes.hex(' '):<40} {i.mnemonic} {i.op_str}\n")


def header_text():
    L = ["// GENERATED by tools/verify_patches.py - do not edit. Single source of truth for all patches.",
         "// Each site holds the original bytes it expects (checked before anything is changed) and the new bytes or",
         "// the stub (our own code) it jumps to.",
         "#pragma once", "#include <stdint.h>",
         f"#define SKEV_SIZE_OF_IMAGE 0x{SIZE_OF_IMAGE:X}u", f"#define SKEV_TIMESTAMP 0x{TIMESTAMP:X}u",
         f"#define SKEV_EXE_SHA256 \"{EXE_SHA}\"",
         "#define SKEV_VERIFY_OK 1",
         "enum { " + ", ".join(f"{n} = {i}" for i, n in enumerate(SYMS)) + f", SYM_COUNT = {len(SYMS)} }};",
         f"enum {{ HIT_CGA = {HIT_CGA}, HIT_CGA2 = {HIT_CGA2}, HIT_CGC1 = {HIT_CGC1}, HIT_CGC2 = {HIT_CGC2}, "
         f"HIT_CGB0 = {HIT_CGB0}, HIT_COUNT = {HIT_CGB0 + len(next(f for f in FIXES if f['key'] == 'CG_B')['sites'])} }};",
         "struct PFixup { uint16_t off; uint8_t kind; uint32_t arg; uint32_t addend; };",
         "struct PStub { const uint8_t* code; uint16_t len; const PFixup* fix; uint16_t nfix; };",
         "struct PSite { uint32_t rva; uint8_t len; uint8_t kind; const uint8_t* expect; const uint8_t* repl; int16_t stub; };",
         "struct PFix { const char* key; const char* ini; int def; const char* desc; const PSite* sites; int nsites; };"]
    for si, a in enumerate(STUBS):
        L.append(f"static const uint8_t stub{si}_code[] = {{{','.join(f'0x{x:02X}' for x in a.b)}}};")
        L.append(f"static const PFixup stub{si}_fix[] = {{{','.join(f'{{{o},{k},{g},{d}}}' for o, k, g, d in a.fix) or '{0,0,0,0}'}}};")
    L.append("static const PStub g_stubs[] = {" + ",".join(
        f"{{stub{si}_code,{len(a.b)},stub{si}_fix,{len(a.fix)}}}" for si, a in enumerate(STUBS)) + "};")
    for fi, f in enumerate(FIXES):
        rows = []
        for k, st in enumerate(f["sites"]):
            L.append(f"static const uint8_t f{fi}s{k}_e[] = {{{','.join(f'0x{x:02X}' for x in st['expect'])}}};")
            if st["kind"] == 0:
                L.append(f"static const uint8_t f{fi}s{k}_r[] = {{{','.join(f'0x{x:02X}' for x in st['repl'])}}};")
            rows.append(f"{{0x{st['rva']:X},{len(st['expect'])},{st['kind']},f{fi}s{k}_e,"
                        f"{f'f{fi}s{k}_r' if st['kind'] == 0 else '0'},{st.get('stub', -1)}}}")
        L.append(f"static const PSite fix{fi}_sites[] = {{" + ",".join(rows) + "};")
    L.append("static const PFix g_fixes[] = {" + ",".join(
        f"{{\"{f['key']}\",{('\"' + f['ini'] + '\"') if f['ini'] else '0'},{f['default']},\"{f['desc']}\",fix{fi}_sites,{len(f['sites'])}}}"
        for fi, f in enumerate(FIXES)) + "};")
    L.append(f"#define FIX_COUNT {len(FIXES)}")
    return "\n".join(L) + "\n"


def summary():
    nsites = sum(len(f["sites"]) for f in FIXES)
    print(f"fixes {len(FIXES)}, sites {nsites}, stubs {len(STUBS)}, stub bytes {sum(len(a.b) for a in STUBS)}")
    for f in FIXES:
        print(f"  {f['key']:8} {len(f['sites']):3} site(s)  {f['desc']}")


def parse_args(argv):
    ap = argparse.ArgumentParser(description="Generate and verify the SKEV Fix patch table.")
    ap.add_argument("--exe", help="path to SKEstivalVersus.exe (default: GAME_DIR environment variable + exe name)")
    ap.add_argument("--compat-only", action="store_true", help="exe changed by another tool: check our sites only, write nothing")
    ap.add_argument("--write-header", action="store_true", help="(re)write the header if every check passes")
    ap.add_argument("--header", default=str(ROOT / "src" / "patches_gen.h"), help="header path (default src/patches_gen.h)")
    ap.add_argument("--out", default=str(ROOT / "build"), help="folder for the listing (default build/)")
    a = ap.parse_args(argv)
    if not a.exe:
        gd = os.environ.get("GAME_DIR")
        if not gd:
            ap.error("give --exe <path to SKEstivalVersus.exe> (or set GAME_DIR)")
        a.exe = str(Path(gd) / "SKEstivalVersus.exe")
    if a.compat_only and a.write_header:
        ap.error("--compat-only writes nothing; it cannot be combined with --write-header")
    return a


def main(argv=None):
    a = parse_args(sys.argv[1:] if argv is None else argv)
    pe = skev_pe.PE(a.exe)
    errs = []
    check_header_fields(pe, errs)
    build_fixes(pe)
    check_counts(errs)
    check_site_bytes(pe, errs)
    summary()
    if a.compat_only:
        nsites = sum(len(f["sites"]) for f in FIXES)
        sha = hashlib.sha256(pe.data).hexdigest()
        print(f"compat-only: exe sha256 {sha} ({'original' if sha == EXE_SHA else 'changed by another tool'})")
        if errs:
            print("FAILED:")
            for e in errs:
                print("  " + e)
            sys.exit(1)
        print(f"COMPAT OK: all {nsites} sites of {len(FIXES)} fixes have their original bytes; nothing written")
        return
    sha = hashlib.sha256(pe.data).hexdigest()
    if sha != EXE_SHA:
        errs.append(f"exe sha256 {sha} is not the original Steam file {EXE_SHA} "
                    "(changed by another tool? try --compat-only)")
    listing = full_checks(pe, errs)
    text = header_text()
    hdr = Path(a.header)
    if not errs:
        if a.write_header:
            hdr.parent.mkdir(parents=True, exist_ok=True)
            with open(hdr, "w", encoding="utf-8", newline="\n") as fo:
                fo.write(text)
            print(f"wrote {hdr}")
        elif not hdr.exists() or hdr.read_bytes().replace(b"\r\n", b"\n") != text.encode():
            errs.append(f"{hdr} is not what this script generates (run with --write-header to update it)")
        else:
            print(f"{hdr.name} matches the generated table")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    write_listing(out / "stub_listing.txt", listing)
    if errs:
        print("FAILED:")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
