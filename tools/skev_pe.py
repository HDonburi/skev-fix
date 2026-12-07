"""Small read-only PE helpers for tools/verify_patches.py (needs capstone for the branch index).

The exe is only ever read. Nothing here writes files.
"""
import struct
from pathlib import Path

BASE = 0x140000000


class PE:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        d = self.data
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        if d[pe:pe + 4] != b"PE\0\0":
            raise ValueError(f"{self.path.name}: not a PE file")
        nsec = struct.unpack_from("<H", d, pe + 6)[0]
        optsz = struct.unpack_from("<H", d, pe + 20)[0]
        opt = pe + 24
        self.timestamp = struct.unpack_from("<I", d, pe + 8)[0]
        self.size_of_image = struct.unpack_from("<I", d, opt + 56)[0]
        self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
        self.dirs = [struct.unpack_from("<II", d, opt + 112 + 8 * i) for i in range(16)]
        self.sections = []
        so = opt + optsz
        for i in range(nsec):
            name = d[so + 40 * i: so + 40 * i + 8].rstrip(b"\0").decode()
            vsz, va, rsz, rptr = struct.unpack_from("<IIII", d, so + 40 * i + 8)
            self.sections.append((name, va, vsz, rptr, rsz))

    def off(self, rva):
        for name, va, vsz, rptr, rsz in self.sections:
            if va <= rva < va + max(vsz, rsz):
                if rva - va >= rsz:
                    return None  # virtual-only part
                return rptr + (rva - va)
        raise ValueError(f"RVA {rva:#x} not in any section")

    def read(self, rva, n):
        o = self.off(rva)
        return self.data[o:o + n]

    def cstr(self, rva, maxlen=512):
        b = self.read(rva, maxlen)
        return b.split(b"\0", 1)[0].decode("latin-1")

    def imports(self):
        """[(IAT slot RVA, dll, function)]"""
        rva, size = self.dirs[1]
        out = []
        i = 0
        while True:
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", self.read(rva + 20 * i, 20))
            if name_rva == 0:
                break
            dll = self.cstr(name_rva)
            j = 0
            src = ilt or iat
            while True:
                ent = struct.unpack_from("<Q", self.read(src + 8 * j, 8))[0]
                if ent == 0:
                    break
                nm = f"#ord{ent & 0xFFFF}" if ent >> 63 else self.cstr((ent & 0x7FFFFFFF) + 2)
                out.append((iat + 8 * j, dll, nm))
                j += 1
            i += 1
        return out

    def relocs(self):
        rva, size = self.dirs[5]
        out = []
        p = 0
        while p < size:
            page, blk = struct.unpack_from("<II", self.read(rva + p, 8))
            if blk == 0:
                break
            for k in range((blk - 8) // 2):
                e = struct.unpack_from("<H", self.read(rva + p + 8 + 2 * k, 2))[0]
                if e >> 12:
                    out.append(page + (e & 0xFFF))
            p += blk
        return out


def functions(pe):
    """.pdata entries: [(begin, end, unwind)]"""
    rva, size = pe.dirs[3]
    return [struct.unpack_from("<III", pe.read(rva + 12 * i, 12)) for i in range(size // 12)]


def chained_root(pe, funcs):
    """Map each .pdata entry to its root function (follows UNW_FLAG_CHAININFO)."""
    by_begin = {b: (b, e, u) for b, e, u in funcs}
    roots = {}
    for b, e, u in funcs:
        cur = (b, e, u)
        for _ in range(16):
            if cur[2] & 1:
                break
            ub = pe.read(cur[2] & ~1, 4)
            if not (ub[0] >> 3) & 0x4:
                break
            cnt = ub[2]
            off = (cur[2] & ~1) + 4 + 2 * ((cnt + 1) & ~1)
            pb, pe_, pu = struct.unpack_from("<III", pe.read(off, 12))
            cur = by_begin.get(pb, (pb, pe_, pu))
        roots[b] = cur[0]
    return roots


def branch_index(pe):
    """In-memory index of direct branches and RIP-relative references: {target RVA: [(site RVA, mnemonic)]}.
    Covers call, jmp and conditional jumps inside every .pdata function range."""
    import capstone
    from capstone import x86
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    funcs = functions(pe)
    xref = {}
    for b, e, u in funcs:
        for ins in md.disasm(pe.read(b, e - b), b):
            for op in ins.operands:
                tgt = None
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    tgt = ins.address + ins.size + op.mem.disp
                elif op.type == x86.X86_OP_IMM and (ins.group(x86.X86_GRP_JUMP) or ins.group(x86.X86_GRP_CALL)):
                    tgt = op.imm
                if tgt is not None:
                    xref.setdefault(tgt, []).append((ins.address, ins.mnemonic))
    return dict(funcs=funcs, roots=chained_root(pe, funcs), xref=xref)


def containing(ix, rva):
    """(root function, (begin, end) of the .pdata range) for an RVA, or None."""
    for b, e, u in ix["funcs"]:
        if b <= rva < e:
            return ix["roots"].get(b, b), (b, e)
    return None
