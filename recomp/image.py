#!/usr/bin/env python3
"""image.py - turn the guest modules' data into part of the exe.

The recompiled code reads the guest program's constants and globals at their original addresses,
so that memory must hold the original contents at startup. This tool takes, from each module,
only what the running program needs:

  - the contents of its allocated data sections (.rodata, .data, .eh_frame, .got, ...), with the
    module's base already applied to every R_386_RELATIVE pointer: no machine code (.text, .init,
    .plt, .fini) and no ELF metadata (headers, .dynsym, .dynstr, hash tables, relocation tables)
  - a table of the symbols it defines (for the global symbol scope, dladdr, copy relocations)
  - a table of the pointers that must be bound by name at startup (imports and interposable
    references), its initialisers, TLS block and unwind table location

and writes them as image.S (the data, .incbin of one blob per module) and image.c (the tables).
No ELF file is part of the exe.

usage: image.py OUTDIR name=path[@base] ...
"""
import os
import struct
import sys

from elftools.elf.elffile import ELFFile

R_386_RELATIVE = 8
PT_NAMES = {"PT_LOAD": 1, "PT_DYNAMIC": 2, "PT_TLS": 7, "PT_GNU_EH_FRAME": 0x6474E550}
SKIP_TYPES = {"SHT_DYNSYM", "SHT_STRTAB", "SHT_HASH", "SHT_GNU_HASH", "SHT_GNU_versym",
              "SHT_GNU_verneed", "SHT_GNU_verdef", "SHT_REL", "SHT_RELA", "SHT_NOTE",
              "SHT_DYNAMIC", "SHT_NOBITS", "SHT_SYMTAB"}
SHF_ALLOC, SHF_EXEC = 2, 4
DT = {"DT_INIT": 12, "DT_PLTGOT": 3, "DT_INIT_ARRAY": 25, "DT_INIT_ARRAYSZ": 27}


def fnv(b):
    h = 2166136261
    for x in b:
        h = ((h ^ x) * 16777619) & 0xFFFFFFFF
    return h


def cstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def load(name, path, base):
    raw = open(path, "rb").read()
    elf = ELFFile(open(path, "rb"))
    is_exe = elf.header["e_type"] == "ET_EXEC"
    bias = 0 if is_exe else base
    segs = [s for s in elf.iter_segments()]
    loads = [s for s in segs if s["p_type"] == "PT_LOAD"]
    lo = min(s["p_vaddr"] for s in loads) & ~0xFFF
    hi = (max(s["p_vaddr"] + s["p_memsz"] for s in loads) + 0xFFF) & ~0xFFF
    mem = bytearray(hi - lo)
    for s in loads:
        o = s["p_vaddr"] - lo
        mem[o:o + s["p_filesz"]] = raw[s["p_offset"]:s["p_offset"] + s["p_filesz"]]

    def rd(a):
        return struct.unpack_from("<I", mem, a - lo)[0]

    def wr(a, v):
        struct.pack_into("<I", mem, a - lo, v & 0xFFFFFFFF)

    # what the image keeps: allocated sections with contents that are neither code nor metadata
    keep, code, zero = [], [], []
    for sec in elf.iter_sections():
        h = sec.header
        if not (h["sh_flags"] & SHF_ALLOC) or h["sh_size"] == 0:
            continue
        rng = (h["sh_addr"], h["sh_addr"] + h["sh_size"])
        if h["sh_flags"] & SHF_EXEC:
            code.append(rng)
        elif h["sh_type"] == "SHT_NOBITS":
            zero.append(rng)                # .bss: reserved and zeroed at startup, nothing stored
        elif h["sh_type"] not in SKIP_TYPES:
            keep.append(rng)
    keep.sort()

    def kept(a, rngs):
        return any(k0 <= a and a + 4 <= k1 for k0, k1 in rngs)

    # dynamic symbols (+ version hidden bits)
    dynsym = elf.get_section_by_name(".dynsym")
    symdata = dynsym.data()
    strtab = elf.get_section_by_name(".dynstr").data()
    vs = elf.get_section_by_name(".gnu.version")
    versym = vs.data() if vs is not None else None
    nsym = len(symdata) // 16

    def sym(i):
        st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", symdata, i * 16)
        e = strtab.index(b"\0", st_name)
        hidden = bool(versym and struct.unpack_from("<H", versym, i * 2)[0] & 0x8000)
        return dict(name=strtab[st_name:e].decode(), value=st_value, size=st_size, bind=st_info >> 4,
                    type=st_info & 15, defined=st_shndx != 0, hidden=hidden)

    syms = [sym(i) for i in range(nsym)]
    # global, weak and GNU-unique (10: libstdc++'s empty-string storage, locale ids...) definitions
    exports = [(i, s) for i, s in enumerate(syms) if i and s["defined"] and s["bind"] in (1, 2, 10) and s["type"] != 6]

    # relocations: RELATIVE ones are applied here; the rest are bound at startup
    rels = []
    for sec in elf.iter_sections():
        if sec.header["sh_type"] != "SHT_REL" or not (sec.header["sh_flags"] & SHF_ALLOC):
            continue
        d = sec.data()
        for k in range(0, len(d), 8):
            off, info = struct.unpack_from("<II", d, k)
            t, si = info & 0xFF, info >> 8
            if t == 0:
                continue
            if not kept(off, keep) and (t == R_386_RELATIVE or not kept(off, zero)):
                raise SystemExit("%s: relocation at %#x is outside the kept data" % (name, off))
            if t == R_386_RELATIVE:
                wr(off, rd(off) + bias)
                continue
            s = syms[si] if si else dict(name="", value=0, size=0, bind=0, type=0, defined=False, hidden=False)
            rels.append((off + bias, t, s["bind"], 1 if s["defined"] else 0, s["value"], s["size"], s["name"] if si else None))

    dyn = {}
    for s in segs:
        if s["p_type"] == "PT_DYNAMIC":
            for tag in s.iter_tags():
                dyn[tag.entry.d_tag] = tag.entry.d_val
    tls = [s for s in segs if s["p_type"] == "PT_TLS"]
    ehf = [s for s in segs if s["p_type"] == "PT_GNU_EH_FRAME"]

    for c0, c1 in code:                     # no machine code goes in, not even in a gap
        mem[c0 - lo:c1 - lo] = bytes(c1 - c0)

    # merge kept ranges into chunks (small gaps are filled in, so the count stays low)
    chunks = []
    for k0, k1 in keep:
        if chunks and k0 - chunks[-1][1] <= 64:
            chunks[-1][1] = max(chunks[-1][1], k1)
        else:
            chunks.append([k0, k1])
    blob = bytearray()
    ctab = []
    for k0, k1 in chunks:
        while len(blob) % 4:
            blob.append(0)
        ctab.append((k0 + bias, k1 - k0, len(blob)))
        blob += mem[k0 - lo:k1 - lo]

    phdrs = []
    for s in segs:
        t = PT_NAMES.get(s["p_type"])
        if t is None or t == 2:
            continue
        phdrs.append((t, 0, s["p_vaddr"], s["p_paddr"], s["p_filesz"], s["p_memsz"], s["p_flags"], s["p_align"]))

    return dict(
        name=name, is_exe=is_exe, bias=bias, lo=lo + bias, hi=hi + bias, size=len(raw), hash=fnv(raw),
        entry=elf.header["e_entry"] if is_exe else 0,
        init=(dyn["DT_INIT"] + bias) if "DT_INIT" in dyn else 0,
        init_array=(dyn["DT_INIT_ARRAY"] + bias) if "DT_INIT_ARRAY" in dyn else 0,
        init_arraysz=dyn.get("DT_INIT_ARRAYSZ", 0),
        pltgot=(dyn["DT_PLTGOT"] + bias) if "DT_PLTGOT" in dyn else 0,
        eh_frame_hdr=(ehf[0]["p_vaddr"] + bias) if ehf else 0,
        tls=(tls[0]["p_vaddr"] + bias, tls[0]["p_filesz"], tls[0]["p_memsz"], tls[0]["p_align"]) if tls else None,
        phdrs=phdrs, chunks=ctab, blob=bytes(blob), exports=exports, rels=rels,
        code_bytes=sum(b - a for a, b in code))


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    mods = []
    for spec in sys.argv[2:]:
        name, rest = spec.split("=", 1)
        path, _, base = rest.partition("@")
        mods.append(load(name, path, int(base, 16) if base else 0))

    with open(os.path.join(out, "image.S"), "w") as f:
        f.write('.section .rdata,"dr"\n')
        for i, m in enumerate(mods):
            bp = os.path.join(out, "img%d.bin" % i)
            open(bp, "wb").write(m["blob"])
            f.write('.balign 16\n.globl _img_data%d\n_img_data%d: .incbin "%s"\n' % (i, i, os.path.abspath(bp).replace("\\", "/")))

    with open(os.path.join(out, "image.c"), "w") as f:
        f.write("/* generated by recomp/image.py: the guest modules' data and link tables */\n")
        f.write('#include "image.h"\n\n')
        for i, m in enumerate(mods):
            f.write("extern const unsigned char img_data%d[];\n" % i)
            f.write("static const ImgChunk chunks%d[] = {\n" % i)
            for va, n, off in m["chunks"]:
                f.write("  {0x%08xu, %du, %du},\n" % (va, n, off))
            f.write("};\nstatic const ImgPhdr phdrs%d[] = {\n" % i)
            for p in m["phdrs"]:
                f.write("  {%du, %du, 0x%08xu, 0x%08xu, %du, %du, %du, %du},\n" % p)
            f.write("};\nstatic const ImgSym syms%d[] = {\n" % i)
            for _, s in m["exports"]:
                f.write("  {%s, 0x%08xu, %du, %d, %d},\n" % (cstr(s["name"]), s["value"] + m["bias"], s["size"],
                                                           s["type"], 1 if s["hidden"] else 0))
            f.write("  {0}\n};\nstatic const ImgRel rels%d[] = {\n" % i)
            for off, t, b, d, v, sz, nm in m["rels"]:
                f.write("  {0x%08xu, %d, %d, %d, 0x%08xu, %du, %s},\n" % (off, t, b, d, v, sz, cstr(nm) if nm is not None else "0"))
            f.write("  {0}\n};\n\n")
        f.write("const GuestImage guest_images[] = {\n")
        for i, m in enumerate(mods):
            t = m["tls"] or (0, 0, 0, 0)
            f.write('  {%s, %d, 0x%08xu, 0x%08xu, 0x%08xu, %du, 0x%08xu,\n'
                    % (cstr(m["name"]), m["is_exe"], m["bias"], m["lo"], m["hi"], m["size"], m["hash"]))
            f.write('   0x%08xu, 0x%08xu, 0x%08xu, %du, 0x%08xu, 0x%08xu,\n'
                    % (m["entry"], m["init"], m["init_array"], m["init_arraysz"], m["pltgot"], m["eh_frame_hdr"]))
            f.write('   %d, 0x%08xu, %du, %du, %du,\n' % (1 if m["tls"] else 0, t[0], t[1], t[2], t[3]))
            f.write('   img_data%d, chunks%d, %d, phdrs%d, %d, syms%d, %d, rels%d, %d},\n'
                    % (i, i, len(m["chunks"]), i, len(m["phdrs"]), i, len(m["exports"]), i, len(m["rels"])))
        f.write("  {0}\n};\n")

    for m in mods:
        print("  image %-16s %7d KB data (%d chunks), %5d symbols, %5d bindings; %7d KB machine code left out"
              % (m["name"], len(m["blob"]) // 1024, len(m["chunks"]), len(m["exports"]), len(m["rels"]),
                 m["code_bytes"] // 1024))


if __name__ == "__main__":
    main()
