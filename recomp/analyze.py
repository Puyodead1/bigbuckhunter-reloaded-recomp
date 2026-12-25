"""Static analysis of the cabinet binaries for recompilation: recursive-descent
disassembly of one i386 ELF module (the executable or a shared library at a chosen base).

Derived from the FunHouse / Sketch Book recompiler; additions for this game:
  - shared libraries (ET_DYN): every address is relocated by the module's load base, and
    PIC PLT stubs (jmp [ebx+n]) are recognised
  - function entries from exported symbols, .eh_frame FDEs and relocation targets, on top of
    call targets, code pointers in data and prologue scanning

Program fields after analyze():
  insns   : addr -> capstone insn (every reachable instruction)
  funcs   : set of function entry addresses
  jtables : addr of indirect jmp -> list of target addrs
  imports : plt stub addr -> symbol name
"""
import struct, sys, collections
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import capstone
from capstone import x86_const as X

PROLOGUE = bytes([0x55, 0x89, 0xE5])   # push ebp; mov ebp, esp
NORETURN = {"exit", "_exit", "abort", "longjmp", "siglongjmp", "__assert_fail", "pthread_exit",
            "__cxa_throw", "__cxa_rethrow", "_Unwind_Resume", "__throw_logic_error", "__stack_chk_fail"}
SKIP_SECS = (".text", ".plt", ".init", ".fini", ".bss", ".dynsym", ".dynstr", ".hash", ".gnu.version",
             ".gnu.version_r", ".gnu.version_d", ".interp", ".note.ABI-tag", ".dynamic", ".got", ".got.plt",
             ".eh_frame", ".eh_frame_hdr", ".gcc_except_table", ".comment", ".symtab", ".strtab", ".shstrtab")


def mnem(ins):
    """mnemonic without the lock/bnd/notrack prefixes ('repz ret' is ret)"""
    m = ins.mnemonic
    for p in ("lock ", "bnd ", "notrack "):
        if m.startswith(p):
            m = m[len(p):]
    return "ret" if m in ("repz ret", "rep ret") else m


class Program:
    def __init__(self, path, base=0, name=None):
        self.path = path
        self.name = name or path.replace("\\", "/").split("/")[-1]
        self.base = base
        self.f = open(path, "rb")
        self.elf = ELFFile(self.f)
        self.is_exe = self.elf.header["e_type"] == "ET_EXEC"
        if self.is_exe:
            self.base = base = 0
        self.segs = []  # (vaddr, filesz, memsz, data, flags), vaddr includes the base
        for s in self.elf.iter_segments():
            if s["p_type"] == "PT_LOAD":
                self.segs.append((s["p_vaddr"] + base, s["p_filesz"], s["p_memsz"], bytearray(s.data()), s["p_flags"]))
        self.secs = {}
        for s in self.elf.iter_sections():
            if s["sh_addr"]:
                self.secs[s.name] = (s["sh_addr"] + base, s["sh_size"])
        self.text_lo, sz = self.secs[".text"]
        self.text_hi = self.text_lo + sz
        self.code_ranges = [self.secs[n] for n in (".init", ".plt", ".plt.got", ".text", ".fini") if n in self.secs]
        self.code_lo = min(lo for lo, _ in self.code_ranges)
        self.code_hi = max(lo + n for lo, n in self.code_ranges)
        self.entry = self.elf.header["e_entry"] + base if self.is_exe else None
        self.dynsym = self.elf.get_section_by_name(".dynsym")
        # _GLOBAL_OFFSET_TABLE_ (what ebx holds in PIC code)
        self.pltgot = None
        for t in self.elf.get_section_by_name(".dynamic").iter_tags():
            if t.entry.d_tag == "DT_PLTGOT":
                self.pltgot = t.entry.d_val + base
        self.got = self.pltgot or (self.secs.get(".got.plt") or self.secs[".got"])[0]
        self.imports = self._plt_imports()
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.md.detail = True

    # ---- memory access on the (relocated) file image
    def read(self, addr, n):
        for va, fs, ms, data, fl in self.segs:
            if va <= addr and addr + n <= va + ms:
                off = addr - va
                b = bytes(data[off:off + n])
                return b + b"\0" * (n - len(b))
        # a decode window may run past the end of a segment (newer toolchains put .text at its end)
        if n == 16:
            for va, fs, ms, data, fl in self.segs:
                if va <= addr < va + ms:
                    off = addr - va
                    b = bytes(data[off:off + n])
                    return b + b"\0" * (n - len(b))
        return None

    def u32(self, addr):
        b = self.read(addr, 4)
        return None if b is None else struct.unpack("<I", b)[0]

    def put32(self, addr, v):
        for va, fs, ms, data, fl in self.segs:
            if va <= addr and addr + 4 <= va + fs:
                struct.pack_into("<I", data, addr - va, v & 0xffffffff)
                return True
        return False

    def is_code(self, a):
        return any(lo <= a < lo + sz for lo, sz in self.code_ranges)

    def relocs(self):
        """(offset, type, symbol name, symbol value or None, symbol type) for .rel.dyn and .rel.plt"""
        out = []
        for n in (".rel.dyn", ".rel.plt"):
            s = self.elf.get_section_by_name(n)
            if not isinstance(s, RelocationSection):
                continue
            for r in s.iter_relocations():
                sym = self.dynsym.get_symbol(r["r_info_sym"]) if r["r_info_sym"] else None
                val = None
                if sym is not None and sym["st_shndx"] != "SHN_UNDEF":
                    val = sym["st_value"] + self.base
                out.append((r["r_offset"] + self.base, r["r_info_type"], sym.name if sym else "", val,
                            sym["st_info"]["type"] if sym else None))
        return out

    def exports(self):
        """name -> (addr, type, size) of defined global/weak dynamic symbols"""
        out = {}
        for s in self.dynsym.iter_symbols():
            if s.name and s["st_shndx"] != "SHN_UNDEF" and s["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK"):
                out[s.name] = (s["st_value"] + self.base, s["st_info"]["type"], s["st_size"])
        return out

    def _plt_imports(self):
        """map PLT stub address -> imported symbol name, via .rel.plt + GOT (absolute or ebx-relative)."""
        imp = {}
        relplt = self.elf.get_section_by_name(".rel.plt")
        got_to_name = {}
        if relplt:
            for r in relplt.iter_relocations():
                got_to_name[r["r_offset"] + self.base] = self.dynsym.get_symbol(r["r_info_sym"]).name
        # .plt.got stubs jump through GOT slots filled by GLOB_DAT relocations (imports whose
        # address is also taken)
        reldyn = self.elf.get_section_by_name(".rel.dyn")
        if isinstance(reldyn, RelocationSection):
            for r in reldyn.iter_relocations():
                if r["r_info_type"] == 6 and r["r_info_sym"]:          # R_386_GLOB_DAT
                    got_to_name.setdefault(r["r_offset"] + self.base, self.dynsym.get_symbol(r["r_info_sym"]).name)
        self.got_to_name = got_to_name
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = True
        stubs = []
        if ".plt" in self.secs:
            plt_lo, plt_sz = self.secs[".plt"]
            stubs += range(plt_lo + 16, plt_lo + plt_sz, 16)
        if ".plt.got" in self.secs:
            lo, sz = self.secs[".plt.got"]
            stubs += range(lo, lo + sz, 8)
        for a in stubs:
            ins = next(md.disasm(self.read(a, 6), a), None)
            if ins is None or ins.mnemonic != "jmp" or ins.operands[0].type != X.X86_OP_MEM:
                continue
            m = ins.operands[0].mem
            if m.base == 0:
                slot = m.disp & 0xffffffff
            elif ins.reg_name(m.base) == "ebx":
                slot = (self.got + m.disp) & 0xffffffff
            else:
                continue
            if slot in got_to_name:
                imp[a] = got_to_name[slot]
        return imp

    @staticmethod
    def _uleb(data, p):
        r = s = 0
        while True:
            b = data[p]; p += 1; r |= (b & 0x7f) << s; s += 7
            if b < 0x80:
                return r, p

    @staticmethod
    def _sleb(data, p):
        r = s = 0
        while True:
            b = data[p]; p += 1; r |= (b & 0x7f) << s; s += 7
            if b < 0x80:
                if b & 0x40:
                    r -= 1 << s
                return r, p

    def _enc(self, data, p, enc, addr):
        """read a DW_EH_PE-encoded value at data[p] (which lives at address addr)."""
        f = enc & 0x0f
        if f in (0x00, 0x03):
            v = struct.unpack_from("<I", data, p)[0]; n = 4
        elif f == 0x0b:
            v = struct.unpack_from("<i", data, p)[0]; n = 4
        elif f == 0x02:
            v = struct.unpack_from("<H", data, p)[0]; n = 2
        elif f == 0x0a:
            v = struct.unpack_from("<h", data, p)[0]; n = 2
        elif f == 0x01:
            v, q = self._uleb(data, p); n = q - p
        elif f == 0x09:
            v, q = self._sleb(data, p); n = q - p
        else:
            raise ValueError("pointer encoding %x" % enc)
        if (enc & 0x70) == 0x10:
            v += addr
        return v & 0xffffffff, p + n      # absolute pointers: the image is already relocated

    def eh_frame_starts(self):
        """function start addresses from .eh_frame FDEs; also fills self.lsda (start -> LSDA addr)."""
        out = set()
        self.lsda = {}
        if ".eh_frame" not in self.secs:
            return out
        lo, sz = self.secs[".eh_frame"]
        data = self.read(lo, sz)
        cies = {}
        off = 0
        while off + 8 <= len(data):
            length = struct.unpack_from("<I", data, off)[0]
            if length == 0:
                break
            if length == 0xffffffff:
                return out
            cid = struct.unpack_from("<I", data, off + 4)[0]
            body = off + 8
            if cid == 0:
                # CIE: version, augmentation string, code/data align, ra reg, augmentation data
                p = body + 1
                aug = b""
                while data[p] != 0:
                    aug += bytes([data[p]]); p += 1
                p += 1
                _, p = self._uleb(data, p); _, p = self._sleb(data, p)
                p += 1  # return address register (version 1: one byte)
                enc, lenc = 0, 0xff
                if aug.startswith(b"z"):
                    _, p = self._uleb(data, p)
                    for ch in aug[1:]:
                        if ch == ord("R"):
                            enc = data[p]; p += 1
                        elif ch == ord("P"):
                            penc = data[p]; p += 1
                            _, p = self._enc(data, p, penc & 0x7f, lo + p)
                        elif ch == ord("L"):
                            lenc = data[p]; p += 1
                cies[off] = (enc, lenc, aug.startswith(b"z"))
            else:
                enc, lenc, z = cies.get(body - 4 - cid, (0, 0xff, False))
                v, p = self._enc(data, body, enc, lo + body)
                _, p = self._enc(data, p, enc & 0x0f, lo + p)        # pc_range
                if self.is_code(v):
                    out.add(v)
                    if z:
                        _, p = self._uleb(data, p)
                        if lenc != 0xff:
                            la, _ = self._enc(data, p, lenc, lo + p)
                            if la:
                                self.lsda[v] = la
            off += 4 + length
        return out

    def landing_pads(self, func, la):
        """landing pad addresses in an LSDA (.gcc_except_table)"""
        data = self.read(la, 4096) or b""
        p = 0
        lpenc = data[p]; p += 1
        lpstart = func
        if lpenc != 0xff:
            lpstart, p = self._enc(data, p, lpenc, la + p)
        tenc = data[p]; p += 1
        if tenc != 0xff:
            _, p = self._uleb(data, p)
        csenc = data[p]; p += 1
        cslen, p = self._uleb(data, p)
        end = p + cslen
        pads = set()
        while p < end:
            _, p = self._enc(data, p, csenc & 0x0f, 0)     # start
            _, p = self._enc(data, p, csenc & 0x0f, 0)     # length
            lp, p = self._enc(data, p, csenc & 0x0f, 0)
            _, p = self._uleb(data, p)                      # action
            if lp:
                pads.add((lpstart + lp) & 0xffffffff)
        return pads

    def decode(self, a):
        b = self.read(a, 16)
        if b is None:
            return None
        try:
            return next(self.md.disasm(b, a))
        except StopIteration:
            return None

    # ---- recursive descent
    def analyze(self, extra_entries=(), symbols=None):
        """symbols: optional name -> addr map of every recompiled module, to apply relocations
        to the image first (so code pointers in data are real addresses)."""
        self.insns = {}
        self.funcs = set()
        self.jtables = {}
        self.bad = []
        self.badfuncs = set()
        self.bad_starts = set()
        work = []

        def add_func(a):
            if self.is_code(a) and a not in self.funcs:
                self.funcs.add(a)
                work.append(a)

        # relocate the image (RELATIVE always; symbolic ones when the symbol is ours)
        self.reloc_targets = set()
        for off, t, name, val, st in self.relocs():
            if t == 8:  # R_386_RELATIVE
                v = self.u32(off)
                if v is not None:
                    self.put32(off, v + self.base)
                    self.reloc_targets.add((v + self.base) & 0xffffffff)
            elif t in (1, 6, 7):  # R_386_32 / GLOB_DAT / JMP_SLOT
                tgt = val if val is not None else (symbols or {}).get(name)
                if tgt is not None and self.is_code(tgt):
                    self.reloc_targets.add(tgt)

        if self.entry:
            add_func(self.entry)
        for n in (".init", ".fini"):
            if n in self.secs:
                add_func(self.secs[n][0])
        for n in (".ctors", ".dtors", ".init_array", ".fini_array"):
            if n in self.secs:
                lo, sz = self.secs[n]
                for a in range(lo, lo + sz, 4):
                    v = self.u32(a)
                    if v and self.is_code(v):
                        add_func(v)
        for name, (a, typ, size) in self.exports().items():
            if typ == "STT_FUNC":
                add_func(a)
        for a in self.eh_frame_starts():
            add_func(a)
        # C++ landing pads: only reached through the unwinder, decoded with their function
        self.landing = {}
        for f, la in self.lsda.items():
            try:
                pads = {x for x in self.landing_pads(f, la) if self.is_code(x)}
            except (ValueError, IndexError, struct.error):
                continue
            if pads:
                self.landing[f] = pads
        for a in self.reloc_targets:
            add_func(a)
        for a in self.imports:
            add_func(a)
        for a in extra_entries:
            add_func(a)
        # code pointers in data (aligned words) and in instruction immediates: only taken as
        # function entries if they land on an instruction boundary once all code is decoded
        self.data_ptrs = set()
        for n, (lo, sz) in self.secs.items():
            if n in SKIP_SECS or n.startswith(".rel"):
                continue
            blob = self.read(lo, sz)
            if blob is None:
                continue
            for k in range(0, sz - 3, 4 if (lo % 4) == 0 else 1):
                v = struct.unpack_from("<I", blob, k)[0]
                if self.text_lo <= v < self.text_hi:
                    self.data_ptrs.add((lo + k, v))
        self.imm_ptrs = set()
        self.gapfill = set()

        lo_t, sz_t = self.secs[".text"]
        text = self.read(lo_t, sz_t)
        phase = 0
        while True:
            if not work:
                covered = bytearray(sz_t)
                for ia, ii in self.insns.items():
                    if lo_t <= ia < self.text_hi:
                        covered[ia - lo_t:ia - lo_t + ii.size] = b"\1" * ii.size
                if phase == 0:
                    # every 'push ebp; mov ebp, esp' not inside decoded code starts a function
                    k = text.find(PROLOGUE)
                    while k >= 0:
                        if not covered[k]:
                            add_func(lo_t + k)
                        k = text.find(PROLOGUE, k + 1)
                    phase = 1
                    continue
                if phase == 1:
                    # gap fill: gcc's .text is all code and alignment padding, so the first
                    # non-padding instruction after decoded code starts a function that is only
                    # reached through a pointer (or is dead)
                    k = 0
                    while k < sz_t:
                        if covered[k]:
                            k += 1
                            continue
                        e = k
                        while e < sz_t and not covered[e]:
                            e += 1
                        a = lo_t + k
                        while a < lo_t + e:
                            ins = self.decode(a)
                            if ins is None or not self._is_pad(ins):
                                break
                            a += ins.size
                        if a < lo_t + e and a not in self.funcs and a not in self.bad_starts:
                            self.gapfill.add(a)
                            add_func(a)
                        k = e
                    if work:
                        continue
                    phase = 2
                if phase == 2:
                    for a, v in self.data_ptrs:
                        if v in self.insns:
                            add_func(v)
                    for v in self.imm_ptrs:
                        if v in self.insns:
                            add_func(v)
                    phase = 3
                    if work:
                        continue
                break
            fa = work.pop()
            nbad = len(self.bad)
            stack = [fa] + sorted(self.landing.get(fa, ()))
            while stack:
                a = stack.pop()
                prev = []
                while True:
                    if a in self.insns:
                        break
                    if not self.is_code(a):
                        self.bad.append((a, "out of code"))
                        break
                    ins = self.decode(a)
                    if ins is None:
                        self.bad.append((a, "decode fail"))
                        break
                    self.insns[a] = ins
                    prev = (prev + [ins])[-12:]
                    m = mnem(ins)
                    nxt = a + ins.size
                    # immediates pointing into text => potential code pointers
                    if m not in ("call", "jmp") and not m.startswith("j") and not m.startswith("loop"):
                        for op in ins.operands:
                            if op.type == X.X86_OP_IMM and self.text_lo <= (op.imm & 0xffffffff) < self.text_hi:
                                self.imm_ptrs.add(op.imm & 0xffffffff)
                    if m == "call":
                        op = ins.operands[0]
                        if op.type == X.X86_OP_IMM:
                            t = op.imm & 0xffffffff
                            if t != nxt:
                                add_func(t)
                            if t in self.imports and self.imports[t] in NORETURN:
                                break
                        a = nxt
                        continue
                    if m in ("ret", "retf", "hlt", "iret", "iretd", "ud2"):
                        break
                    if m == "jmp":
                        op = ins.operands[0]
                        if op.type == X.X86_OP_IMM:
                            t = op.imm & 0xffffffff
                            if t in self.imports:
                                break
                            stack.append(t)
                        else:
                            tg = self._jtable(ins) or self._jtable_reg(prev)
                            if tg:
                                self.jtables[a] = tg
                                stack.extend(tg)
                        break
                    if m.startswith("j") or m.startswith("loop") or m in ("jecxz", "jcxz"):
                        stack.append(ins.operands[0].imm & 0xffffffff)
                        a = nxt
                        continue
                    a = nxt
            if len(self.bad) > nbad:
                self.badfuncs.add(fa)
        # gap-fill guesses that ran into undecodable bytes were not code
        for f in self.badfuncs & self.gapfill:
            self.funcs.discard(f)
        return self

    def _is_pad(self, ins):
        m = ins.mnemonic
        if m in ("nop", "int3"):
            return True
        if m in ("lea", "mov") and len(ins.operands) == 2 and ins.operands[0].type == X.X86_OP_REG:
            o = ins.operands[1]
            r = ins.operands[0].reg
            if o.type == X.X86_OP_MEM and o.mem.base == r and o.mem.index in (0, X.X86_REG_EIZ) and o.mem.disp == 0:
                return True   # lea esi, [esi + 0] / lea edi, [edi + eiz*1]
            if o.type == X.X86_OP_REG and o.reg == r:
                return True   # mov esi, esi
        return False

    def _jtable_reg(self, prev):
        """Switch through a register:  cmp X, N ; ja default ; <load entry into r> ; jmp r
        Loads seen: mov r,[idx*4+T] / mov r,[r+T] after shl r,2 / add r,T then mov r,[r] /
        PIC: mov r,[B+idx*4+d] or lea r,[B+d] ; mov r,[r+idx*4], then add r,B (B holds the GOT,
        entries are GOT-relative)."""
        if len(prev) < 3:
            return None
        j = prev[-1]
        if j.operands[0].type != X.X86_OP_REG:
            return None
        r = j.operands[0].reg
        body = prev[:-1]
        # bound: the last cmp with an immediate followed by ja/jae (or jbe/jb to the default)
        n = None
        for k in range(len(body) - 1, 0, -1):
            jc = body[k]
            if jc.mnemonic not in ("ja", "jae", "jbe", "jb"):
                continue
            cm = None
            for q in range(k - 1, max(-1, k - 5), -1):    # moves may sit between the cmp and the jcc
                if body[q].mnemonic in ("mov", "lea", "movzx", "movsx"):
                    continue
                cm = body[q]
                break
            if cm is not None and cm.mnemonic == "cmp" and cm.operands[1].type == X.X86_OP_IMM:
                imm = cm.operands[1].imm & ((1 << (8 * cm.operands[0].size)) - 1)
                n = imm + 1 if jc.mnemonic in ("ja", "jbe") else imm
                body = body[k + 1:]
                break
        if n is None or n <= 0 or n > 4096:
            return None
        pic = False
        tbl = None
        lea_d = None
        add_t = 0
        for ins in body:
            o = ins.operands
            if len(o) != 2 or o[0].type != X.X86_OP_REG or o[0].reg != r:
                continue
            m = ins.mnemonic
            if m == "lea" and o[1].type == X.X86_OP_MEM and o[1].mem.base and not o[1].mem.index:
                lea_d = o[1].mem.disp            # lea r, [B + d]
            elif m == "mov" and o[1].type == X.X86_OP_MEM:
                mm = o[1].mem
                if mm.base == 0 and mm.index and mm.scale == 4:
                    tbl = mm.disp & 0xffffffff   # [idx*4 + T]
                elif mm.base == r and not mm.index:
                    tbl = (add_t + mm.disp) & 0xffffffff   # shl r,2 ; mov r,[r+T]  /  add r,T ; mov r,[r]
                elif mm.base == r and mm.index and lea_d is not None:
                    tbl = ("pic", lea_d)         # [r + idx*4], r = B + d
                elif mm.base and mm.index and mm.scale == 4:
                    tbl = ("pic", mm.disp)       # [B + idx*4 + d]
                add_t = 0
            elif m == "add" and o[1].type == X.X86_OP_IMM:
                add_t = o[1].imm & 0xffffffff
            elif m == "add" and o[1].type == X.X86_OP_REG:
                pic = True
        if tbl is None:
            return None
        if isinstance(tbl, tuple):
            if not pic or self.pltgot is None:
                return None
            base = (self.pltgot + tbl[1]) & 0xffffffff
            out = []
            for k in range(n):
                v = self.u32(base + 4 * k)
                if v is None:
                    return None
                out.append((self.pltgot + v) & 0xffffffff)
        else:
            out = [self.u32(tbl + 4 * k) for k in range(n)]
        return out if all(v is not None and self.is_code(v) for v in out) else None
    def _jtable(self, ins):
        op = ins.operands[0]
        if op.type != X.X86_OP_MEM:
            return None
        mem = op.mem
        if mem.base == 0 and mem.index != 0 and mem.scale == 4:
            tbl = mem.disp & 0xffffffff
            out = []
            a = tbl
            while True:
                v = self.u32(a)
                if v is None or not (self.text_lo <= v < self.text_hi):
                    break
                out.append(v)
                a += 4
                if len(out) > 1024:
                    break
            return out or None
        return None


def report(p):
    covered = sum(i.size for i in p.insns.values())
    print(p.name, "base", hex(p.base), "entry", p.entry and hex(p.entry), "plt imports", len(p.imports))
    print("funcs", len(p.funcs), "insns", len(p.insns), "bytes covered", covered, "of text", p.text_hi - p.text_lo)
    print("jump tables", len(p.jtables))
    print("functions with landing pads", len(p.landing), "pads", sum(len(v) for v in p.landing.values()))
    print("bad", [(hex(a), w) for a, w in p.bad[:30]], len(p.bad))
    mn = collections.Counter(i.mnemonic for i in p.insns.values())
    print("mnemonics", len(mn))
    print(" ".join(f"{k}:{v}" for k, v in sorted(mn.items(), key=lambda x: -x[1])))
    ij = [hex(a) + " " + i.op_str for a, i in p.insns.items() if i.mnemonic == "jmp" and i.operands[0].type != X.X86_OP_IMM
          and a not in p.jtables and a not in p.imports]
    print("unresolved indirect jmps", len(ij), ij[:30])
    segs = collections.Counter(i.reg_name(o.mem.segment) for i in p.insns.values() for o in i.operands
                               if o.type == X.X86_OP_MEM and o.mem.segment)
    print("segment overrides", dict(segs))


if __name__ == "__main__":
    base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0
    report(Program(sys.argv[1], base).analyze())
