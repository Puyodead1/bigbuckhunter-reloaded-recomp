"""Static recompiler for the cabinet binaries: i386 ELF -> C.

Derived from the FunHouse / Sketch Book recompilers. Every reachable guest instruction of the
game and of the libraries it links against (libstdc++.so.6, libgcc_s.so.1, libcrypto, libssl)
is translated to C that works on a CPU context (registers, lazy flags, x87 stack, MMX and
SSE registers). Guest addresses are host addresses: at run time the runtime maps each module's
data at the address it was recompiled for, so memory operands are plain pointer dereferences.
Nothing in the original files is executed: their bytes are only data.

Calls between modules and into the C library go through the modules' own PLT stubs, which are
translated like any other code; the GOT slots they jump through are filled at load time with
either a recompiled guest function or a host (Win32) implementation of the Linux interface, and
rt_jmp_ind() tells the two apart.

usage: python3 recomp.py OUTDIR name=path@base ...
       (the executable has no @base; it is recompiled at its link address)
"""
import os, re, sys, struct, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze import Program, NORETURN
from capstone import x86_const as X

# guest functions replaced with C (address -> body)
PATCHES = {
}
# Per-build overrides, keyed by (module name, FNV-1a of the file). Behaviour is changed only here,
# never by patching guest bytes. src/override.c refers to everything by name; guest.h maps the names
# to this build's addresses:
#   ovr:  not translated; override.c defines O_<name> (= F_<addr>)
#   wrap: translated as W_<name> (= G_<addr>); override.c defines O_<name> (= F_<addr>), which may
#         call W_<name>
#   call: guest functions override.c calls: C_<name> (= F_<addr>)
#   addr: guest addresses override.c uses (data, function pointers it passes): A_<name>
OVERRIDES = [
    # Aladdin/Sentinel HASP wrapper layer -> software dongle
    ("ovr", "hasp_open"),          # dongle open (login)
    ("ovr", "hasp_login_vc"),      # login with vendor code
    ("ovr", "hasp_read"),          # read dongle memory
    ("ovr", "hasp_read_flag"),     # read a 4-byte flag cell
    ("ovr", "hasp_read_cell"),     # read a 4-byte cell
    ("ovr", "hasp_write"),         # write dongle memory
    ("ovr", "hasp_write_flag"),    # write a 4-byte flag cell
    ("ovr", "hasp_write_cell"),    # write a 4-byte cell (varargs)
    ("ovr", "hasp_logout"),
    ("ovr", "hasp_id"),            # hasp_get_sessioninfo keyinfo
    ("ovr", "hasp4_read"),         # legacy HASP4 read
    ("ovr", "hasp_decrypt"),
    ("ovr", "hasp_encrypt"),
    ("ovr", "hasp_alive"),
    ("ovr", "dongle_watchdog"),    # dongle noise watchdog thread
    ("ovr", "dongle_reinit"),      # ReInitAladdinDongles (restarts aksusbd)
    # files: the data is installed decrypted
    ("ovr", "read_encrypted"),     # read an encrypted data file -> plain read
    ("ovr", "filetest_init"),      # FileTestInit: decrypts and loads the eFileMaps
    ("ovr", "filetest"),           # FileTest: SHA-1 of a file vs. its eFileMap entry
    # one process: the ptrace guardian in main() answers as its forked child
    ("ovr", "guardian"),
    # input: mouse and keyboard instead of the IR guns and the I/O board
    ("ovr", "dev_flags"),          # development flags (0 in a cabinet build)
    ("ovr", "gun_thread"),         # IR gun connection manager thread: scans USB for FTDI guns
    ("ovr", "free_camera"),        # development free camera
    ("wrap", "input_map_setup"),   # input mappings: keys for coin, start, test, volume added
    ("call", "read_file"),         # read a whole file through given malloc/free
    ("call", "table_init"), ("call", "list_init"), ("call", "list_setup"),
    ("call", "filetest_init_done"),
    ("call", "input_map_add"),
    ("addr", "free"), ("addr", "malloc"),       # the game's free() and malloc() thunks
    ("addr", "filetest_fn1"), ("addr", "filetest_fn2"), ("addr", "filetest_fn3"),
    ("addr", "filetest_fn4"), ("addr", "filetest_fn5"),
    ("addr", "hasp_handle2"),      # the game's second dongle handle
    ("addr", "filetest_ready"), ("addr", "filetest_t1"), ("addr", "filetest_t2"),
    ("addr", "filetest_t3"), ("addr", "filetest_t4"), ("addr", "filetest_list"),
    ("addr", "guardian_pid"), ("addr", "fork_pid"),
    ("addr", "gun_thread_stopped"),
    ("addr", "input_map_count"),
]
BBHR_1022 = {
    "hasp_open": 0x082ED260, "hasp_login_vc": 0x082ED480, "hasp_read": 0x082ED5A0,
    "hasp_read_flag": 0x082ED6A0, "hasp_read_cell": 0x082ED7D0, "hasp_write": 0x082ED850,
    "hasp_write_flag": 0x082ED930, "hasp_write_cell": 0x082EDA10, "hasp_logout": 0x082EDA90,
    "hasp_id": 0x082EDBB0, "hasp4_read": 0x082EDD80, "hasp_decrypt": 0x082EDED0,
    "hasp_encrypt": 0x082EE050, "hasp_alive": 0x082EDF40, "dongle_watchdog": 0x081F5A70,
    "dongle_reinit": 0x081F57A0, "read_encrypted": 0x081F4D10, "filetest_init": 0x081F9CB0,
    "filetest": 0x081F97B0, "guardian": 0x083622BD, "dev_flags": 0x080CDA40,
    "gun_thread": 0x085225C3, "free_camera": 0x0822BB00, "input_map_setup": 0x081359D0,
    "read_file": 0x083739B6, "table_init": 0x0836641A, "list_init": 0x083637DD,
    "list_setup": 0x083641CE, "filetest_init_done": 0x081ED480, "input_map_add": 0x081F7790,
    "free": 0x082063E0, "malloc": 0x081F4A60, "filetest_fn1": 0x081F9370, "filetest_fn2": 0x081F9380,
    "filetest_fn3": 0x081F9390, "filetest_fn4": 0x081F93A0, "filetest_fn5": 0x081F93B0,
    "hasp_handle2": 0x09232AB4, "filetest_ready": 0x08CCC798, "filetest_t1": 0x08CCC7C4,
    "filetest_t2": 0x08CCC7B0, "filetest_t3": 0x08CCC79C, "filetest_t4": 0x08CCC784,
    "filetest_list": 0x08CCC7D8, "guardian_pid": 0x09352A64, "fork_pid": 0x09352A60,
    "gun_thread_stopped": 0x08F750AC, "input_map_count": 0x08CC3F74,
}
BBHR_1033 = {
    "hasp_open": 0x082EFA10, "hasp_login_vc": 0x082EFC30, "hasp_read": 0x082EFD50,
    "hasp_read_flag": 0x082EFE50, "hasp_read_cell": 0x082EFF80, "hasp_write": 0x082F0000,
    "hasp_write_flag": 0x082F00E0, "hasp_write_cell": 0x082F01C0, "hasp_logout": 0x082F0240,
    "hasp_id": 0x082F0360, "hasp4_read": 0x082F0530, "hasp_decrypt": 0x082F0680,
    "hasp_encrypt": 0x082F0800, "hasp_alive": 0x082F06F0, "dongle_watchdog": 0x081F81D0,
    "dongle_reinit": 0x081F7F00, "read_encrypted": 0x081F7470, "filetest_init": 0x081FC410,
    "filetest": 0x081FBF10, "guardian": 0x08364A6D, "dev_flags": 0x080CE390,
    "gun_thread": 0x08524D73, "free_camera": 0x0822E260, "input_map_setup": 0x08136E30,
    "read_file": 0x08376166, "table_init": 0x08368BCA, "list_init": 0x08365F8D,
    "list_setup": 0x0836697E, "filetest_init_done": 0x081EFBE0, "input_map_add": 0x081F9EF0,
    "free": 0x08208B40, "malloc": 0x081F71C0, "filetest_fn1": 0x081FBAD0, "filetest_fn2": 0x081FBAE0,
    "filetest_fn3": 0x081FBAF0, "filetest_fn4": 0x081FBB00, "filetest_fn5": 0x081FBB10,
    "hasp_handle2": 0x09237134, "filetest_ready": 0x08CD0DD8, "filetest_t1": 0x08CD0E04,
    "filetest_t2": 0x08CD0DF0, "filetest_t3": 0x08CD0DDC, "filetest_t4": 0x08CD0DC4,
    "filetest_list": 0x08CD0E18, "guardian_pid": 0x093570E4, "fork_pid": 0x093570E0,
    "gun_thread_stopped": 0x08F796EC, "input_map_count": 0x08CC85B4,
}
BUILDS = {
    ("game", 0x2e85c77f): ("10.22", BBHR_1022),
    ("game", 0x8b073f4a): ("10.33", BBHR_1033),
}
SETJMP = {"_setjmp", "setjmp", "__sigsetjmp", "sigsetjmp"}
UNIMPL_STATS = {}

REG32 = {"eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7}
REG16 = {"ax": 0, "cx": 1, "dx": 2, "bx": 3, "sp": 4, "bp": 5, "si": 6, "di": 7}
REG8L = {"al": 0, "cl": 1, "dl": 2, "bl": 3}
REG8H = {"ah": 0, "ch": 1, "dh": 2, "bh": 3}
SEGS = ("cs", "ds", "es", "fs", "gs", "ss")


def creg(name):
    if name in REG32:
        return "c->r[%d].d" % REG32[name]
    if name in REG16:
        return "c->r[%d].w" % REG16[name]
    if name in REG8L:
        return "c->r[%d].b.l" % REG8L[name]
    if name in REG8H:
        return "c->r[%d].b.h" % REG8H[name]
    raise Unhandled("register " + name)


class Unhandled(Exception):
    pass


SZ = {1: 0, 2: 1, 4: 2}
UT = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}
ST = {1: "s8", 2: "s16", 4: "s32", 8: "s64"}
MASKV = {1: 0xff, 2: 0xffff, 4: 0xffffffff}
SIGN = {1: "0x80u", 2: "0x8000u", 4: "0x80000000u"}

# flag op kinds (must match rt/cpu.h)
K_ADD, K_ADC, K_SUB, K_SBB, K_LOGIC, K_INC, K_DEC, K_SHL, K_SHR, K_SAR, K_MUL, K_BT, K_FLAGS = range(13)
KF = K_FLAGS * 4 + 2

CC = {"je": "E", "jne": "NE", "jb": "B", "jae": "AE", "jbe": "BE", "ja": "A", "jl": "L", "jge": "GE",
      "jle": "LE", "jg": "G", "js": "S", "jns": "NS", "jp": "P", "jnp": "NP", "jo": "O", "jno": "NO"}
SETCC = {"set" + k[1:]: v for k, v in CC.items()}
CMOV = {"cmov" + k[1:]: v for k, v in CC.items()}
# instructions that set every flag the lazy scheme tracks without reading any
FULL_WRITERS = {"add", "sub", "cmp", "test", "and", "or", "xor", "neg", "imul", "mul", "sahf", "popfd", "popf"}
# instructions that read flags (or keep some of them, which needs the old values)
FLAG_READERS = {"adc", "sbb", "inc", "dec", "rcl", "rcr", "rol", "ror", "bt", "bts", "btr", "btc", "bsf", "bsr",
                "shld", "shrd", "clc", "stc", "cmc", "pushfd", "pushf", "lahf", "salc", "into", "loope", "loopne",
                "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu",
                "daa", "das", "aaa", "aas", "cmpxchg", "xadd"}
SHIFTS = {"shl", "sal", "shr", "sar"}
STRING_OPS = {0xA4: "movs", 0xA5: "movs", 0xA6: "cmps", 0xA7: "cmps", 0xAA: "stos", 0xAB: "stos",
              0xAC: "lods", 0xAD: "lods", 0xAE: "scas", 0xAF: "scas"}
PREFIXES = (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3)


# Registers live in C locals (Reg R_0..R_7) inside each function, so the compiler can keep them
# in host registers: a guest memory store can't alias a local, while it can alias the CPU struct.
# The CPU struct is brought up to date (spilled) where other code reads it, before calls, returns
# and runtime helpers that use registers, and the locals are reloaded after anything that may
# change it. The instruction emitters write c->r[N]; gen_func_body rewrites that to R_N and turns
# the markers below into the stores and loads.
SPILL = "\x01"
RELOAD = "\x02"
RSUB = re.compile(r"c->r\[(\d)\]")
SYNC_CALL = re.compile(r"((?:[FG]_[0-9a-f]{8}\(c\)|rt_(?:divzero|unimpl|trap|portio|cpuid|rdtsc|rep_movs|rep_stos|"
                       r"call_ind|jmp_ind|eh_return)\([^;]*\));)")
REG_WRITE = re.compile(r"R_(\d)\.(?:d|w|b\.l|b\.h)\s*(?:<<|>>|[-+*/%&|^])?=(?!=)|(?:\+\+|--)\s*R_(\d)\.|"
                       r"R_(\d)\.(?:d|w|b\.l|b\.h)\s*(?:\+\+|--)")
REG_USE = re.compile(r"R_(\d)\.")


def split_prefix(i):
    b = bytes(i.bytes)
    k = 0
    while k < len(b) and b[k] in PREFIXES:
        k += 1
    if k + 1 < len(b) and b[k] == 0x9B and 0xD8 <= b[k + 1] <= 0xDF:
        k += 1          # fwait folded into fstsw / fstcw / finit / fclex / fsave / fstenv
    return b[:k], b[k:]


def norm(i):
    """mnemonic without lock/bnd/notrack prefixes, and whether it was locked."""
    m = i.mnemonic
    lock = False
    for p in ("lock ", "bnd ", "notrack "):
        if m.startswith(p):
            lock = lock or p == "lock "
            m = m[len(p):]
    if m in ("repz ret", "rep ret"):
        m = "ret"
    return m, lock


class Gen:
    def __init__(self, p, tag):
        self.p = p
        self.tag = tag
        self.ins = p.insns
        self.imports = p.imports
        self.funcs = sorted(f for f in p.funcs if f in p.insns)
        self.fset = set(self.funcs)
        # PLT stubs for setjmp: the call site saves the host context there
        self.setjmp_stubs = {a for a, n in p.imports.items() if n in SETJMP}
        self.ovr = set()
        self.wrap = set()

    def fname(self, a):
        return "F_%08x" % a

    # ---------------------------------------------------------------- function bodies
    def body(self, entry):
        """intra-procedural reachability from entry (and the function's C++ landing pads)."""
        seen = set()
        targets = set(self.p.landing.get(entry, ()))
        work = [entry] + sorted(targets)
        while work:
            a = work.pop()
            while a not in seen:
                i = self.ins.get(a)
                if i is None:
                    raise Unhandled("no instruction at %x" % a)
                seen.add(a)
                m, _ = norm(i)
                nxt = a + i.size
                if m == "call":
                    op = i.operands[0]
                    if op.type == X.X86_OP_IMM:
                        t = op.imm & 0xffffffff
                        if t in self.imports and self.imports[t] in NORETURN:
                            break
                    a = nxt
                    continue
                if m in ("ret", "retf", "hlt", "iret", "iretd", "ud2", "int3", "int1", "int", "into"):
                    break
                if m == "jmp":
                    op = i.operands[0]
                    if op.type == X.X86_OP_IMM:
                        t = op.imm & 0xffffffff
                        if t in self.fset and t != entry:
                            break                       # tail call
                        targets.add(t)
                        work.append(t)
                    else:
                        for t in self.p.jtables.get(a, ()):
                            targets.add(t)
                            work.append(t)
                    break
                if m in CC or m in ("jecxz", "jcxz", "loop", "loope", "loopne"):
                    t = i.operands[0].imm & 0xffffffff
                    targets.add(t)
                    work.append(t)
                    a = nxt
                    continue
                a = nxt
        return sorted(seen), targets

    # ---------------------------------------------------------------- operands
    def addr(self, i, op):
        m = op.mem
        if m.segment and i.reg_name(m.segment) in ("fs", "gs"):
            seg = i.reg_name(m.segment)
            return "(rt_%s_base() + %s)" % (seg, self._ea(i, m))
        return self._ea(i, m)

    def _ea(self, i, m):
        parts = []
        if m.base:
            parts.append(creg(i.reg_name(m.base)))
        if m.index and i.reg_name(m.index) != "eiz":
            r = creg(i.reg_name(m.index))
            parts.append(r if m.scale == 1 else "%s*%d" % (r, m.scale))
        d = m.disp & 0xffffffff
        if d or not parts:
            parts.append("0x%xu" % d)
        return "(u32)(" + " + ".join(parts) + ")"

    def rd(self, i, op, size=None):
        size = size or op.size
        if op.type == X.X86_OP_REG:
            n = i.reg_name(op.reg)
            if n in SEGS:
                return "0x2bu"
            return creg(n)
        if op.type == X.X86_OP_IMM:
            return "0x%xu" % (op.imm & MASKV[size])
        return "M%d(%s)" % (size * 8, self.addr(i, op))

    def wr(self, i, op, val, size=None):
        size = size or op.size
        if op.type == X.X86_OP_REG:
            n = i.reg_name(op.reg)
            if n in SEGS:
                return "/* segment load ignored */"
            return "%s = (%s)(%s);" % (creg(n), UT[size], val)
        return "M%d(%s) = (%s)(%s);" % (size * 8, self.addr(i, op), UT[size], val)

    # ---------------------------------------------------------------- flag liveness
    def flags_live(self, a, body_set, labels):
        """are flags produced by the instruction at a possibly read later?"""
        i = self.ins[a]
        n = a + i.size
        for _ in range(64):
            if n not in body_set or n in labels:
                return True
            j = self.ins[n]
            m, _ = norm(j)
            if m in CC or m in SETCC or m in CMOV or m in FLAG_READERS:
                return True
            if m in FULL_WRITERS:
                return False
            if m in ("call", "ret"):
                return False
            if m == "jmp" or m.startswith("rep") or m.startswith("j"):
                return True
            if m in SHIFTS:
                if j.operands[1].type == X.X86_OP_IMM and (j.operands[1].imm & 31):
                    return False
                return True
            if m.startswith("f") and m not in ("fld", "fstp", "fst", "fild", "fxch", "fmul", "fadd", "fsub",
                                               "fdiv", "fmulp", "faddp", "fsubp", "fdivp", "fsubr", "fdivr",
                                               "fsubrp", "fdivrp", "fldz", "fld1", "fchs", "fabs", "fistp",
                                               "fist", "fldcw", "fnstcw", "fnstsw", "fucom", "fucomp", "fucompp"):
                return True     # fcomi & co. write eflags; fcmov reads them
            n = n + j.size
        return True

    # ---------------------------------------------------------------- codegen helpers
    def setf(self, kind, size, a, b, r, live, cf=None):
        if not live:
            return ""
        s = "fop=%d; fa=(u32)(%s); fb=(u32)(%s); fr=(u32)(%s);" % (kind * 4 + SZ[size], a, b, r)
        if cf is not None:
            s += " fcf=(%s);" % cf
        return s

    def setflags(self, e):
        """flags from a materialised eflags value (CF 0, PF 2, ZF 6, SF 7, OF 11)"""
        return "{ u32 e_ = (%s); fop=%d; fa=0; fb=0; fr=e_; fcf=e_ & 1; }" % (e, KF)

    def cond(self, cc):
        return "CC_%s(fop,fa,fb,fr,fcf)" % cc

    EFL = "EFL(fop,fa,fb,fr,fcf)"

    # ---------------------------------------------------------------- functions
    def gen_func(self, entry):
        if entry in PATCHES:
            return "void %s(CPU *c) {\n  ENTER(c, 0x%08xu);\n  %s\n}" % (self.fname(entry), entry, PATCHES[entry])
        if entry in self.ovr:
            return "/* %s: provided by the runtime (src/override.c) */" % self.fname(entry)
        if entry in self.wrap:
            # translated as G_<addr>; the runtime's F_<addr> (override.c's O_<name>) wraps it
            saved = self.fname
            self.fname = lambda a, s=saved: ("G_%08x" % a) if a == entry else s(a)
            try:
                return self.gen_func_body(entry)
            finally:
                self.fname = saved
        return self.gen_func_body(entry)

    def gen_func_body(self, entry):
        addrs, targets = self.body(entry)
        body_set = set(addrs)
        labels = set(targets)
        fall_goto = {}
        for k, a in enumerate(addrs):
            i = self.ins[a]
            m, _ = norm(i)
            nxt = a + i.size
            ends = m in ("ret", "retf", "hlt", "jmp", "iret", "iretd", "ud2", "int3", "int1", "int", "into") or \
                (m == "call" and i.operands[0].type == X.X86_OP_IMM and self.imports.get(i.operands[0].imm & 0xffffffff) in NORETURN)
            if not ends and (k + 1 >= len(addrs) or addrs[k + 1] != nxt):
                if nxt not in body_set:
                    raise Unhandled("fallthrough out of body %x" % a)
                fall_goto[a] = nxt
                labels.add(nxt)
        # functions that switch stacks (the C++ unwinder's __builtin_eh_return): a ret with a
        # different stack pointer than on entry is a non-local jump
        self.eh = any(self._sets_esp(self.ins[a]) for a in addrs)
        pads = sorted(self.p.landing.get(entry, ()))
        out = []
        if pads:
            # the unwinder resumes this function at a landing pad: rt_eh_return longjmps back to
            # this frame, which runs the body again from the pad
            out.append("static __attribute__((noinline)) void B_%08x(CPU *c, u32 start_);" % entry)
            out.append("void %s(CPU *c) {" % self.fname(entry))
            out.append("  ENTER(c, 0x%08xu);" % entry)
            out.append("  EHRec r_; rt_eh_push(c, &r_, 0x%08xu); u32 s_ = 0x%08xu;" % (entry, entry))
            out.append("  if (__builtin_setjmp(r_.buf)) s_ = r_.target;")
            out.append("  B_%08x(c, s_);" % entry)
            out.append("  rt_eh_pop(c, &r_);")
            out.append("}")
            out.append("static void B_%08x(CPU *c, u32 start_) {" % entry)
        else:
            out.append("void %s(CPU *c) {" % self.fname(entry))
        # translate, with registers as locals and sync markers around calls
        codes = {}
        writes = {}
        used = 0
        for a in addrs:
            i = self.ins[a]
            try:
                code = self.gen_insn(entry, a, i, body_set, labels)
            except Unhandled as e:
                code = "rt_unimpl(c, 0x%xu); return; /* %s */" % (a, str(e).replace("*/", "* /"))
                self.n_unimpl += 1
                k = " ".join(str(e).split()[:2])
                UNIMPL_STATS[k] = UNIMPL_STATS.get(k, 0) + 1
            code = RSUB.sub(r"R_\1", code)
            code = SYNC_CALL.sub(lambda mo: "{ " + SPILL + mo.group(1) + RELOAD + " }", code)
            w = 0
            for mo in REG_WRITE.finditer(code):
                w |= 1 << int(next(g for g in mo.groups() if g is not None))
            writes[a] = w
            for mo in REG_USE.finditer(code):
                used |= 1 << int(mo.group(1))
            codes[a] = code
        if self.eh:
            used |= 1 << 4
        # which locals may differ from the CPU struct at each instruction (forward, union at joins)
        dirty_in = {a: None for a in addrs}
        work = [entry] + [q for q in pads if q in dirty_in]
        for a in work:
            dirty_in[a] = 0
        while work:
            a = work.pop()
            d = dirty_in[a] | writes[a]
            # a call spills and reloads on every path through it; other syncs (a division
            # check, a jump table's fallback) are conditional, so the locals stay dirty
            out_d = d
            if norm(self.ins[a])[0] == "call" and SPILL in codes[a] and RELOAD in codes[a]:
                out_d = 0       # what the call instruction writes after its reload stays dirty
                for mo in REG_WRITE.finditer(codes[a].rsplit(RELOAD, 1)[1]):
                    out_d |= 1 << int(next(g for g in mo.groups() if g is not None))
            for s in self._succs(entry, a, body_set):
                old = dirty_in.get(s)
                if s not in dirty_in:
                    continue
                new = out_d if old is None else (old | out_d)
                if new != old:
                    dirty_in[s] = new
                    work.append(s)
        spill_all = lambda m: " ".join("c->r[%d] = R_%d;" % (k, k) for k in range(8) if m >> k & 1) + " "
        reload_all = " " + " ".join("R_%d = c->r[%d];" % (k, k) for k in range(8) if used >> k & 1)
        # the function body
        if used:
            out.append("  Reg %s;" % ", ".join("R_%d = c->r[%d]" % (k, k) for k in range(8) if used >> k & 1))
        out.append("  u32 fop=0, fa=0, fb=0, fr=0, fcf=0; (void)fop; (void)fa; (void)fb; (void)fr; (void)fcf;")
        if not pads:
            out.append("  ENTER(c, 0x%08xu);" % entry)
        if self.eh:
            out.append("  u32 esp0 = R_4.d;")
        if pads:
            out.append("  switch (start_) { %s default: break; }" % " ".join("case 0x%08xu: goto L_%08x;" % (q, q) for q in pads))
        if addrs and addrs[0] != entry:
            labels.add(entry)
            out.append("  goto L_%08x;" % entry)
        for a in addrs:
            i = self.ins[a]
            if a in labels:
                out.append("L_%08x:;" % a)
            d = dirty_in[a]
            sp = 0xff if d is None else (d | writes[a])
            code = codes[a].replace(SPILL, spill_all(sp & used)).replace(RELOAD, reload_all)
            out.append("  /* %08x %s %s */ %s" % (a, i.mnemonic, i.op_str.replace("*/", "* /"), code))
            if a in fall_goto:
                out.append("  goto L_%08x;" % fall_goto[a])
        out.append("}")
        return "\n".join(out)

    def _succs(self, entry, a, body_set):
        """successors of the instruction at a inside the function body"""
        i = self.ins[a]
        m, _ = norm(i)
        nxt = a + i.size
        if m in ("ret", "retf", "hlt", "iret", "iretd", "ud2", "int3", "int1", "int", "into"):
            return ()
        if m == "call":
            op = i.operands[0]
            if op.type == X.X86_OP_IMM and self.imports.get(op.imm & 0xffffffff) in NORETURN:
                return ()
            return (nxt,)
        if m == "jmp":
            op = i.operands[0]
            if op.type == X.X86_OP_IMM:
                t = op.imm & 0xffffffff
                if t in self.fset and t != entry:
                    return ()
                return (t,)
            return tuple(self.p.jtables.get(a, ()))
        if m in CC or m in ("jecxz", "jcxz", "loop", "loope", "loopne"):
            return (i.operands[0].imm & 0xffffffff, nxt)
        return (nxt,)

    def _sets_esp(self, i):
        m, _ = norm(i)
        if m in ("mov", "lea") and len(i.operands) == 2 and i.operands[0].type == X.X86_OP_REG \
                and i.reg_name(i.operands[0].reg) == "esp":
            o = i.operands[1]
            if o.type == X.X86_OP_REG:
                return i.reg_name(o.reg) != "ebp"
            if o.type == X.X86_OP_MEM and m == "lea":
                return i.reg_name(o.mem.base) not in ("ebp", "esp")
        return False

    # ---------------------------------------------------------------- instructions
    def gen_insn(self, entry, a, i, body_set, labels):
        m, lock = norm(i)
        ops = i.operands
        nxt = a + i.size
        live = lambda: self.flags_live(a, body_set, labels)
        pre, rest = split_prefix(i)
        if rest and rest[0] in STRING_OPS and not any(o.type == X.X86_OP_REG and i.reg_name(o.reg).startswith(("xmm", "mm")) for o in ops):
            return self.gen_string(i, pre, rest[0], live)
        if rest and 0xD8 <= rest[0] <= 0xDF:
            return self.gen_fpu(i, a, rest)
        if any(o.type == X.X86_OP_REG and i.reg_name(o.reg).startswith(("xmm", "mm")) for o in ops) or \
                m in ("emms", "movq", "movd", "movdqa", "movdqu", "movaps", "movups", "movapd", "movupd") or \
                m in SSE_SCALAR or \
                (m.startswith("p") and not m.startswith("prefetch") and
                 m not in ("push", "pop", "pushal", "popal", "pushad", "popad", "pushfd", "popfd", "pushf", "popf", "pause")):
            return self.gen_vec(i, a, m)
        code = self.gen_int(entry, a, i, m, ops, nxt, live)
        if lock or (m == "xchg" and any(o.type == X.X86_OP_MEM for o in ops)):
            return "rt_lock(); %s rt_unlock();" % code
        return code

    def gen_int(self, entry, a, i, m, ops, nxt, live):
        if m == "mov":
            if ops[0].type == X.X86_OP_REG and i.reg_name(ops[0].reg) in SEGS:
                return "/* segment load ignored */"
            if ops[0].type == X.X86_OP_REG and i.reg_name(ops[0].reg).startswith(("cr", "dr")):
                raise Unhandled("control register")
            if ops[1].type == X.X86_OP_REG and i.reg_name(ops[1].reg).startswith(("cr", "dr")):
                raise Unhandled("control register")
            return self.wr(i, ops[0], self.rd(i, ops[1], ops[0].size))
        if m == "lea":
            return self.wr(i, ops[0], self._ea(i, ops[1].mem))
        if m == "movzx":
            return self.wr(i, ops[0], "(%s)%s" % (UT[ops[1].size], self.rd(i, ops[1])))
        if m == "movsx":
            return self.wr(i, ops[0], "(%s)(%s)(%s)%s" % (UT[ops[0].size], ST[ops[0].size], ST[ops[1].size], self.rd(i, ops[1])))
        if m == "push":
            s = ops[0].size if ops[0].type != X.X86_OP_IMM else (2 if i.prefix[2] == 0x66 else 4)
            if ops[0].type == X.X86_OP_REG and i.reg_name(ops[0].reg) in SEGS:
                s = 4
            return "{ u32 v = %s; c->r[4].d -= %d; M%d(c->r[4].d) = (%s)v; }" % (self.rd(i, ops[0], s), s, s * 8, UT[s])
        if m == "pop":
            s = ops[0].size
            return "{ u32 v = M%d(c->r[4].d); c->r[4].d += %d; %s }" % (s * 8, s, self.wr(i, ops[0], "v"))
        if m in ("pushal", "pushad"):
            return "{ u32 t = c->r[4].d; " + " ".join("c->r[4].d -= 4; M32(c->r[4].d) = %s;" % ("t" if k == 4 else "c->r[%d].d" % k) for k in range(8)) + " }"
        if m in ("popal", "popad"):
            return "{ " + " ".join(("c->r[%d].d = M32(c->r[4].d); " % k if k != 4 else "") + "c->r[4].d += 4;" for k in range(7, -1, -1)) + " }"
        if m in ("pushfd", "pushf"):
            return "{ u32 v = %s | 0x202u | (c->df << 10); c->r[4].d -= 4; M32(c->r[4].d) = v; }" % self.EFL
        if m in ("popfd", "popf"):
            return "{ u32 v = M32(c->r[4].d); c->r[4].d += 4; c->df = (v >> 10) & 1; %s }" % self.setflags("v & 0x8d5u")
        if m == "lahf":
            return "c->r[0].b.h = (u8)((%s & 0xd5u) | 2u);" % self.EFL
        if m == "sahf":
            return self.setflags("(%s & 0x800u) | (c->r[0].b.h & 0xd5u)" % self.EFL)
        if m in ("clc", "stc", "cmc"):
            e = {"clc": "%s & ~1u", "stc": "%s | 1u", "cmc": "%s ^ 1u"}[m] % self.EFL
            return self.setflags(e)
        if m == "cld":
            return "c->df = 0;"
        if m == "std":
            return "c->df = 1;"
        if m == "salc":
            return "c->r[0].b.l = CF(fop,fa,fb,fr,fcf) ? 0xff : 0;"
        if m == "leave":
            return "c->r[4].d = c->r[5].d; c->r[5].d = M32(c->r[4].d); c->r[4].d += 4;"
        if m == "enter":
            if ops[1].imm & 31:
                raise Unhandled("enter with nesting")
            return "c->r[4].d -= 4; M32(c->r[4].d) = c->r[5].d; c->r[5].d = c->r[4].d; c->r[4].d -= %du;" % (ops[0].imm & 0xffff)
        if m in ("add", "sub", "cmp", "and", "or", "xor", "test", "adc", "sbb"):
            s = ops[0].size
            ut = UT[s]
            A = self.rd(i, ops[0])
            B = self.rd(i, ops[1], s)
            lv = live()
            if m == "add":
                return "{ %s x = %s, y = %s, r = x + y; %s %s }" % (ut, A, B, self.wr(i, ops[0], "r"), self.setf(K_ADD, s, "x", "y", "r", lv))
            if m == "sub":
                if ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
                    return "{ %s %s }" % (self.wr(i, ops[0], "0"), self.setf(K_SUB, s, "0", "0", "0", lv))
                return "{ %s x = %s, y = %s, r = x - y; %s %s }" % (ut, A, B, self.wr(i, ops[0], "r"), self.setf(K_SUB, s, "x", "y", "r", lv))
            if m == "cmp":
                return "{ %s x = %s, y = %s, r = x - y; (void)r; %s }" % (ut, A, B, self.setf(K_SUB, s, "x", "y", "r", lv))
            if m == "adc":
                return "{ %s x = %s, y = %s; u32 ci = CF(fop,fa,fb,fr,fcf); %s r = x + y + ci; %s %s }" % (ut, A, B, ut, self.wr(i, ops[0], "r"), self.setf(K_ADC, s, "x", "y", "r", lv, "ci"))
            if m == "sbb":
                return "{ %s x = %s, y = %s; u32 ci = CF(fop,fa,fb,fr,fcf); %s r = x - y - ci; %s %s }" % (ut, A, B, ut, self.wr(i, ops[0], "r"), self.setf(K_SBB, s, "x", "y", "r", lv, "ci"))
            op = {"and": "&", "or": "|", "xor": "^", "test": "&"}[m]
            if m == "xor" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
                return "{ %s %s }" % (self.wr(i, ops[0], "0"), self.setf(K_LOGIC, s, "0", "0", "0", lv))
            if m == "test":
                return "{ %s r = %s %s %s; (void)r; %s }" % (ut, A, op, B, self.setf(K_LOGIC, s, "0", "0", "r", lv))
            return "{ %s r = %s %s %s; %s %s }" % (ut, A, op, B, self.wr(i, ops[0], "r"), self.setf(K_LOGIC, s, "0", "0", "r", lv))
        if m in ("inc", "dec"):
            s = ops[0].size
            ut = UT[s]
            lv = live()
            k, o = (K_INC, "+") if m == "inc" else (K_DEC, "-")
            pre = "u32 oc = CF(fop,fa,fb,fr,fcf); " if lv else ""
            return "{ %s%s r = %s %s 1; %s %s }" % (pre, ut, self.rd(i, ops[0]), o, self.wr(i, ops[0], "r"), self.setf(k, s, "0", "0", "r", lv, "oc"))
        if m == "neg":
            s = ops[0].size
            ut = UT[s]
            return "{ %s y = %s, r = (%s)(0 - y); %s %s }" % (ut, self.rd(i, ops[0]), ut, self.wr(i, ops[0], "r"), self.setf(K_SUB, s, "0", "y", "r", live()))
        if m == "not":
            return self.wr(i, ops[0], "~%s" % self.rd(i, ops[0]))
        if m in SHIFTS:
            s = ops[0].size
            ut, st = UT[s], ST[s]
            n = self.rd(i, ops[1], 1) if len(ops) > 1 and ops[1].type != X.X86_OP_IMM else "%du" % ((ops[1].imm if len(ops) > 1 else 1) & 31)
            lv = live()
            if m in ("shl", "sal"):
                expr, kind = "(%s)((u32)x << n)" % ut, K_SHL
            elif m == "shr":
                expr, kind = "(%s)((u32)x >> n)" % ut, K_SHR
            else:
                expr, kind = "(%s)((s32)(%s)x >> n)" % (ut, st), K_SAR
            fl = self.setf(kind, s, "x", "n", "r", lv)
            return "{ u32 n = (%s) & 31; if (n) { %s x = %s; %s r = %s; %s %s } }" % (n, ut, self.rd(i, ops[0]), ut, expr, self.wr(i, ops[0], "r"), fl)
        if m in ("rol", "ror"):
            s = ops[0].size
            ut = UT[s]
            bits = s * 8
            n = self.rd(i, ops[1], 1) if len(ops) > 1 and ops[1].type != X.X86_OP_IMM else "%du" % ((ops[1].imm if len(ops) > 1 else 1) & 31)
            if m == "rol":
                rot = "(%s)((x << k) | (x >> ((%d - k) & %d)))" % (ut, bits, bits - 1)
                fl = "u32 cf_ = r & 1, of_ = ((r >> %d) & 1) ^ cf_;" % (bits - 1)
            else:
                rot = "(%s)((x >> k) | (x << ((%d - k) & %d)))" % (ut, bits, bits - 1)
                fl = "u32 cf_ = (r >> %d) & 1, of_ = cf_ ^ ((r >> %d) & 1);" % (bits - 1, bits - 2)
            flags = self.setflags("(%s & ~0x801u) | cf_ | (of_ << 11)" % self.EFL) if live() else ""
            return "{ u32 n = (%s) & 31; if (n) { u32 k = n %% %d; %s x = %s; %s r = %s; %s %s (void)cf_; (void)of_; %s } }" % (
                n, bits, ut, self.rd(i, ops[0]), ut, rot, self.wr(i, ops[0], "r"), fl, flags)
        if m in ("rcl", "rcr"):
            s = ops[0].size
            ut = UT[s]
            bits = s * 8
            n = self.rd(i, ops[1], 1) if len(ops) > 1 and ops[1].type != X.X86_OP_IMM else "%du" % ((ops[1].imm if len(ops) > 1 else 1) & 31)
            if m == "rcl":
                step = "u32 nc = (x >> %d) & 1; x = (%s)((x << 1) | cf_); cf_ = nc;" % (bits - 1, ut)
                of = "((x >> %d) & 1) ^ cf_" % (bits - 1)
            else:
                step = "u32 nc = x & 1; x = (%s)((x >> 1) | (cf_ << %d)); cf_ = nc;" % (ut, bits - 1)
                of = "((x >> %d) ^ (x >> %d)) & 1" % (bits - 1, bits - 2)
            return ("{ u32 n = ((%s) & 31) %% %d; if (n) { %s x = %s; u32 cf_ = CF(fop,fa,fb,fr,fcf); while (n--) { %s } %s %s } }"
                    % (n, bits + 1, ut, self.rd(i, ops[0]), step, self.wr(i, ops[0], "x"),
                       self.setflags("(%s & ~0x801u) | cf_ | ((%s) << 11)" % (self.EFL, of))))
        if m in ("shld", "shrd"):
            s = ops[0].size
            ut = UT[s]
            bits = s * 8
            n = self.rd(i, ops[2], 1) if ops[2].type != X.X86_OP_IMM else "%du" % (ops[2].imm & 31)
            x, y = self.rd(i, ops[0]), self.rd(i, ops[1])
            if m == "shld":
                r = "(%s)(((u64)x << n) | ((u64)y >> (%d - n)))" % (ut, bits)
                cf = "(u32)((x >> (%d - n)) & 1)" % bits
            else:
                r = "(%s)(((u64)x >> n) | ((u64)y << (%d - n)))" % (ut, bits)
                cf = "(u32)((x >> (n - 1)) & 1)"
            return ("{ u32 n = (%s) & 31; if (n) { %s x = %s, y = %s; %s r = %s; %s %s } }"
                    % (n, ut, x, y, ut, r, self.wr(i, ops[0], "r"),
                       self.setflags("SZP(r, %d) | %s | ((((r ^ x) >> %d) & 1) << 11)" % (bits, cf, bits - 1))))
        if m == "imul":
            lv = live()
            if len(ops) == 1:
                s = ops[0].size
                if s == 4:
                    return "{ s64 p = (s64)(s32)c->r[0].d * (s32)%s; c->r[0].d = (u32)p; c->r[2].d = (u32)(p >> 32); %s }" % (self.rd(i, ops[0]), self.setf(K_MUL, 4, "0", "0", "(u32)p", lv, "p != (s64)(s32)p"))
                if s == 2:
                    return "{ s32 p = (s32)(s16)c->r[0].w * (s16)%s; c->r[0].w = (u16)p; c->r[2].w = (u16)(p >> 16); %s }" % (self.rd(i, ops[0]), self.setf(K_MUL, 2, "0", "0", "(u32)p", lv, "p != (s32)(s16)p"))
                return "{ s32 p = (s32)(s8)c->r[0].b.l * (s8)%s; c->r[0].w = (u16)p; %s }" % (self.rd(i, ops[0]), self.setf(K_MUL, 1, "0", "0", "(u32)p", lv, "p != (s32)(s8)p"))
            s = ops[0].size
            if len(ops) == 2:
                x, y = self.rd(i, ops[0]), self.rd(i, ops[1])
            else:
                x, y = self.rd(i, ops[1]), self.rd(i, ops[2], s)
            st = ST[s]
            return "{ s64 p = (s64)(%s)%s * (s64)(%s)%s; %s %s }" % (st, x, st, y, self.wr(i, ops[0], "p"), self.setf(K_MUL, s, "0", "0", "(u32)p", lv, "p != (s64)(%s)p" % st))
        if m == "mul":
            s = ops[0].size
            lv = live()
            if s == 4:
                return "{ u64 p = (u64)c->r[0].d * %s; c->r[0].d = (u32)p; c->r[2].d = (u32)(p >> 32); %s }" % (self.rd(i, ops[0]), self.setf(K_MUL, 4, "0", "0", "(u32)p", lv, "(p >> 32) != 0"))
            if s == 2:
                return "{ u32 p = (u32)c->r[0].w * %s; c->r[0].w = (u16)p; c->r[2].w = (u16)(p >> 16); %s }" % (self.rd(i, ops[0]), self.setf(K_MUL, 2, "0", "0", "p", lv, "(p >> 16) != 0"))
            return "{ u32 p = (u32)c->r[0].b.l * %s; c->r[0].w = (u16)p; %s }" % (self.rd(i, ops[0]), self.setf(K_MUL, 1, "0", "0", "p", lv, "(p >> 8) != 0"))
        if m in ("div", "idiv"):
            s = ops[0].size
            d = self.rd(i, ops[0])
            if m == "div":
                if s == 4:
                    return "{ u32 d = %s; u64 n = ((u64)c->r[2].d << 32) | c->r[0].d; if (!d || (n / d) >> 32) rt_divzero(c, 0x%xu); c->r[0].d = (u32)(n / d); c->r[2].d = (u32)(n %% d); }" % (d, a)
                if s == 2:
                    return "{ u32 d = %s; u32 n = ((u32)c->r[2].w << 16) | c->r[0].w; if (!d || (n / d) >> 16) rt_divzero(c, 0x%xu); c->r[0].w = (u16)(n / d); c->r[2].w = (u16)(n %% d); }" % (d, a)
                return "{ u32 d = %s; u32 n = c->r[0].w; if (!d || (n / d) >> 8) rt_divzero(c, 0x%xu); c->r[0].b.l = (u8)(n / d); c->r[0].b.h = (u8)(n %% d); }" % (d, a)
            if s == 4:
                return "{ s64 d = (s32)%s; s64 n = (s64)(((u64)c->r[2].d << 32) | c->r[0].d); if (!d || (d == -1 && n == INT64_MIN)) rt_divzero(c, 0x%xu); s64 q = n / d; if (q != (s32)q) rt_divzero(c, 0x%xu); c->r[0].d = (u32)q; c->r[2].d = (u32)(n %% d); }" % (d, a, a)
            if s == 2:
                return "{ s32 d = (s16)%s; s32 n = (s32)(((u32)c->r[2].w << 16) | c->r[0].w); if (!d) rt_divzero(c, 0x%xu); s32 q = n / d; if (q != (s16)q) rt_divzero(c, 0x%xu); c->r[0].w = (u16)q; c->r[2].w = (u16)(n %% d); }" % (d, a, a)
            return "{ s32 d = (s8)%s; s32 n = (s16)c->r[0].w; if (!d) rt_divzero(c, 0x%xu); s32 q = n / d; if (q != (s8)q) rt_divzero(c, 0x%xu); c->r[0].b.l = (u8)q; c->r[0].b.h = (u8)(n %% d); }" % (d, a, a)
        if m == "cdq":
            return "c->r[2].d = (u32)((s32)c->r[0].d >> 31);"
        if m == "cwde":
            return "c->r[0].d = (u32)(s32)(s16)c->r[0].w;"
        if m == "cwd":
            return "c->r[2].w = (u16)((s16)c->r[0].w >> 15);"
        if m == "cbw":
            return "c->r[0].w = (u16)(s16)(s8)c->r[0].b.l;"
        if m == "xchg":
            if ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg:
                return ";"
            return "{ %s t = %s; %s %s }" % (UT[ops[0].size], self.rd(i, ops[0]), self.wr(i, ops[0], self.rd(i, ops[1])), self.wr(i, ops[1], "t"))
        if m == "xadd":
            s = ops[0].size
            ut = UT[s]
            return "{ %s x = %s, y = %s, r = x + y; %s %s %s }" % (ut, self.rd(i, ops[0]), self.rd(i, ops[1]), self.wr(i, ops[1], "x"), self.wr(i, ops[0], "r"), self.setf(K_ADD, s, "x", "y", "r", True))
        if m == "cmpxchg":
            s = ops[0].size
            ut = UT[s]
            acc = {1: "c->r[0].b.l", 2: "c->r[0].w", 4: "c->r[0].d"}[s]
            return "{ %s x = %s, y = %s, r = x - y; %s if (x == y) { %s } else { %s = y; } }" % (ut, acc, self.rd(i, ops[0]), self.setf(K_SUB, s, "x", "y", "r", True), self.wr(i, ops[0], self.rd(i, ops[1])), acc)
        if m == "bswap":
            return self.wr(i, ops[0], "__builtin_bswap32(%s)" % self.rd(i, ops[0]))
        if m in ("bsf", "bsr"):
            s = ops[0].size
            fn = "__builtin_ctz(v)" if m == "bsf" else "(31 - __builtin_clz(v))"
            return "{ u32 v = %s; if (v) { %s %s } else { %s } }" % (
                self.rd(i, ops[1]), self.wr(i, ops[0], fn), self.setflags("%s & ~0x40u" % self.EFL), self.setflags("%s | 0x40u" % self.EFL))
        if m in ("bt", "bts", "btr", "btc"):
            s = ops[0].size
            upd = {"bt": "", "bts": "w_ |= 1u << b;", "btr": "w_ &= ~(1u << b);", "btc": "w_ ^= 1u << b;"}[m]
            if ops[0].type == X.X86_OP_REG:
                b = "(%s) & %d" % (self.rd(i, ops[1]), s * 8 - 1)
                wb = self.wr(i, ops[0], "w_") if upd else ""
                return "{ u32 b = %s; u32 w_ = %s; u32 bit = (w_ >> b) & 1; %s %s %s }" % (b, self.rd(i, ops[0]), upd, wb, self.setflags("(%s & ~1u) | bit" % self.EFL))
            base = self.addr(i, ops[0])
            if ops[1].type == X.X86_OP_IMM:
                p = base
                b = "%du" % (ops[1].imm & (s * 8 - 1))
                if s == 2:
                    return "{ u32 b = %s; u32 w_ = M16(%s); u32 bit = (w_ >> b) & 1; %s %s %s }" % (b, p, upd, "M16(%s) = (u16)w_;" % p if upd else "", self.setflags("(%s & ~1u) | bit" % self.EFL))
                return "{ u32 b = %s; u32 p = %s; u32 w_ = M32(p); u32 bit = (w_ >> b) & 1; %s %s %s }" % (b, p, upd, "M32(p) = w_;" if upd else "", self.setflags("(%s & ~1u) | bit" % self.EFL))
            return ("{ s32 bi = (s32)%s; u32 p = %s + (u32)((bi >> 5) * 4); u32 b = bi & 31; u32 w_ = M32(p); u32 bit = (w_ >> b) & 1; %s %s %s }"
                    % (self.rd(i, ops[1], 4) if ops[1].size == 4 else "(s16)" + self.rd(i, ops[1]), base, upd, "M32(p) = w_;" if upd else "", self.setflags("(%s & ~1u) | bit" % self.EFL)))
        if m in SETCC:
            return self.wr(i, ops[0], self.cond(SETCC[m]))
        if m in CMOV:
            return "if (%s) { %s }" % (self.cond(CMOV[m]), self.wr(i, ops[0], self.rd(i, ops[1])))
        if m == "xlatb":
            return "c->r[0].b.l = M8(c->r[3].d + c->r[0].b.l);"
        if m in ("nop", "wait", "fwait", "pause", "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2", "lfence", "sfence", "mfence"):
            return ";"
        if m in ("endbr32", "endbr64", "incsspd", "incsspq", "rstorssp", "saveprevssp", "setssbsy", "clrssbsy"):
            return ";"                     # CET: no shadow stack here
        if m in ("rdsspd", "rdsspq"):
            return self.wr(i, ops[0], "0")      # 0 = shadow stack not enabled
        if m == "tzcnt":
            s = ops[0].size
            return "{ u32 v = %s; u32 r = v ? (u32)__builtin_ctz(v) : %du; %s %s }" % (
                self.rd(i, ops[1]), s * 8, self.wr(i, ops[0], "r"),
                self.setflags("(%s & ~0x41u) | (v ? 0u : 1u) | (r ? 0u : 0x40u)" % self.EFL))
        if m in ("rdrand", "rdseed"):
            # report no random number (CF=0): callers fall back to another source
            return "%s %s" % (self.wr(i, ops[0], "0"), self.setflags("%s & ~1u" % self.EFL))
        if m == "cpuid":
            return "rt_cpuid(c);"
        if m == "rdtsc":
            return "rt_rdtsc(c);"
        if m in ("in", "out", "insb", "insw", "insd", "outsb", "outsw", "outsd"):
            return "rt_portio(c, 0x%xu);" % a
        if m in ("hlt", "int3", "int1", "int", "into", "ud2", "iret", "iretd", "retf", "cli", "sti", "lcall", "ljmp",
                 "lds", "les", "lfs", "lgs", "lss", "bound", "arpl", "aaa", "aas", "daa", "das", "aam", "aad", "sysenter"):
            return "rt_trap(c, 0x%xu); return;" % a
        # ---------------- control flow
        if m in CC:
            t = ops[0].imm & 0xffffffff
            return "if (%s) goto L_%08x;" % (self.cond(CC[m]), t)
        if m in ("jecxz", "jcxz"):
            t = ops[0].imm & 0xffffffff
            r = "c->r[1].d" if m == "jecxz" else "c->r[1].w"
            return "if (!%s) goto L_%08x;" % (r, t)
        if m in ("loop", "loope", "loopne"):
            t = ops[0].imm & 0xffffffff
            extra = {"loop": "", "loope": " && %s" % self.cond("E"), "loopne": " && %s" % self.cond("NE")}[m]
            return "if (--c->r[1].d%s) goto L_%08x;" % (extra, t)
        if m == "jmp":
            op = ops[0]
            if op.type == X.X86_OP_IMM:
                t = op.imm & 0xffffffff
                if t in self.fset and t != entry:
                    return "%s(c); return;" % self.fname(t)
                return "goto L_%08x;" % t
            tg = self.p.jtables.get(a)
            tv = self.rd(i, op)
            if tg:
                cases = " ".join("case 0x%08xu: goto L_%08x;" % (t, t) for t in sorted(set(tg)))
                return "{ u32 t = %s; switch (t) { %s default: rt_jmp_ind(c, t, 0x%xu); return; } }" % (tv, cases, a)
            return "{ u32 t = %s; rt_jmp_ind(c, t, 0x%xu); return; }" % (tv, a)
        if m == "call":
            op = ops[0]
            push = "c->r[4].d -= 4; M32(c->r[4].d) = 0x%xu; " % nxt
            if op.type == X.X86_OP_IMM:
                t = op.imm & 0xffffffff
                if t == nxt:
                    return push + "/* call $+5 */"
                if t in self.setjmp_stubs:
                    # the guest stack (and so the guest registers) at this call are what the matching
                    # longjmp restores; the host context is saved right here, in this function's frame
                    return push + SPILL + ("if (__builtin_setjmp(rt_setjmp_prep(c, M32(c->r[4].d + 4), %d))) { rt_setjmp_back(c); "
                                           % (self.imports[t] in ("__sigsetjmp", "sigsetjmp"))) + RELOAD + " } else c->r[0].d = 0; c->r[4].d += 4;"
                if t not in self.fset:
                    raise Unhandled("call to unknown target %x" % t)
                s = push + "%s(c);" % self.fname(t)
                if t in self.imports and self.imports[t] in NORETURN:
                    s += " return;"
                return s
            # the target operand is read before the return address is pushed (call [esp+n])
            return "{ u32 t_ = %s; %srt_call_ind(c, t_); }" % (self.rd(i, op), push)
        if m == "ret":
            n = (ops[0].imm & 0xffff) if ops else 0
            r = "c->r[4].d += %d; %sreturn;" % (4 + n, SPILL)
            if self.eh:
                return "if (c->r[4].d != esp0) { rt_eh_return(c); return; } " + r
            return r
        if m.startswith("f"):
            raise Unhandled("x87 form")
        raise Unhandled("%s %s" % (m, i.op_str))

    # ---------------------------------------------------------------- string instructions
    def gen_string(self, i, pre, op, live):
        kind = STRING_OPS[op]
        sz = 1 if op % 2 == 0 else (2 if 0x66 in pre else 4)
        rep = 0xF3 in pre
        repne = 0xF2 in pre
        M = "M%d" % (sz * 8)
        acc = {1: "c->r[0].b.l", 2: "c->r[0].w", 4: "c->r[0].d"}[sz]
        step = "(c->df ? -%d : %d)" % (sz, sz)
        if kind == "movs":
            if rep:
                return "rt_rep_movs(c, %d);" % sz
            return "%s(c->r[7].d) = %s(c->r[6].d); c->r[7].d += %s; c->r[6].d += %s;" % (M, M, step, step)
        if kind == "stos":
            if rep:
                return "rt_rep_stos(c, %d);" % sz
            return "%s(c->r[7].d) = %s; c->r[7].d += %s;" % (M, acc, step)
        if kind == "lods":
            one = "%s = %s(c->r[6].d); c->r[6].d += %s;" % (acc, M, step)
            if rep:
                return "while (c->r[1].d) { %s c->r[1].d--; }" % one
            return one
        ut = UT[sz]
        f = "fop=%d; fa=x; fb=y; fr=(%s)(x-y);" % (K_SUB * 4 + SZ[sz], ut)
        if kind == "cmps":
            one = "%s x = %s(c->r[6].d), y = %s(c->r[7].d); c->r[6].d += %s; c->r[7].d += %s; %s" % (ut, M, M, step, step, f)
        else:
            one = "%s x = %s, y = %s(c->r[7].d); c->r[7].d += %s; %s" % (ut, acc, M, step, f)
        if rep or repne:
            brk = "if (x != y) break;" if rep else "if (x == y) break;"
            return "while (c->r[1].d) { %s c->r[1].d--; %s }" % (one, brk)
        return "{ %s }" % one

    # ---------------------------------------------------------------- MMX / SSE
    def vreg(self, i, op):
        n = i.reg_name(op.reg)
        if n.startswith("xmm"):
            return "c->x[%d]" % int(n[3:])
        if n.startswith("mm"):
            return "c->mm[%d]" % int(n[2:])
        return None

    def vsrc(self, i, op, width):
        """expression declaring 'Vec s' with the source operand (zero-extended)"""
        if op.type == X.X86_OP_REG:
            v = self.vreg(i, op)
            if v:
                return "Vec s = %s;" % v
            return "Vec s = {0}; s.d[0] = %s;" % self.rd(i, op, 4)
        if op.type == X.X86_OP_IMM:
            return "Vec s = {0}; s.q[0] = %du;" % (op.imm & 0xff)
        a = self.addr(i, op)
        n = op.size or width
        if n == 16:
            return "Vec s; s.q[0] = M64(%s); s.q[1] = M64((%s) + 8);" % (a, a)
        if n == 8:
            return "Vec s = {0}; s.q[0] = M64(%s);" % a
        return "Vec s = {0}; s.d[0] = M32(%s);" % a

    def gen_vec(self, i, a, m):
        ops = i.operands
        d = ops[0] if ops else None
        so = ops[1] if len(ops) > 1 else None
        if m == "emms":
            return ";"
        dv = self.vreg(i, d) if d is not None and d.type == X.X86_OP_REG else None
        width = 16 if (dv and dv.startswith("c->x")) or (so is not None and so.type == X.X86_OP_REG and i.reg_name(so.reg).startswith("xmm")) else 8
        # moves
        if m in ("movq", "movd", "movdqa", "movdqu", "movaps", "movups", "movapd", "movupd"):
            if dv:
                if so.type == X.X86_OP_REG and not self.vreg(i, so):
                    return "%s.q[0] = %s; %s" % (dv, self.rd(i, so, 4), "%s.q[1] = 0;" % dv if dv.startswith("c->x") else "")
                src = self.vsrc(i, so, width)
                if m in ("movq", "movd") and dv.startswith("c->x"):
                    keep = "s.q[1] = 0;" if not (so.type == X.X86_OP_REG and m == "movq" and False) else ""
                    if m == "movd":
                        return "{ %s s.d[1] = 0; s.q[1] = 0; %s = s; }" % (src, dv)
                    return "{ %s s.q[1] = 0; %s = s; }" % (src, dv)
                if m == "movd":
                    return "{ %s s.d[1] = 0; %s.q[0] = s.q[0]; }" % (src, dv)
                if dv.startswith("c->mm"):
                    return "{ %s %s.q[0] = s.q[0]; }" % (src, dv)
                return "{ %s %s = s; }" % (src, dv)
            sv = self.vreg(i, so)
            if d.type == X.X86_OP_REG:
                return self.wr(i, d, "%s.d[0]" % sv, 4)
            ad = self.addr(i, d)
            if m == "movd":
                return "M32(%s) = %s.d[0];" % (ad, sv)
            if m == "movq":
                return "M64(%s) = %s.q[0];" % (ad, sv)
            return "M64(%s) = %s.q[0]; M64((%s) + 8) = %s.q[1];" % (ad, sv, ad, sv)
        # scalar SSE float ops on xmm (kept from the FunHouse recompiler)
        if m in SSE_SCALAR or m.endswith(("ss", "sd")) and not m.startswith("p"):
            return self.gen_sse(i, a, m)
        if m == "pshufw" or m == "pshufd":
            imm = ops[2].imm & 0xff
            lanes = 4
            fld = "w" if m == "pshufw" else "d"
            body = " ".join("r.%s[%d] = s.%s[%d];" % (fld, k, fld, (imm >> (2 * k)) & 3) for k in range(lanes))
            return "{ %s Vec r = %s; %s %s = r; }" % (self.vsrc(i, so, width), dv, body, dv)
        r = self.gen_packed(i, a, m, d, so, dv, width)
        if r is not None:
            return r
        if m in VEC_OPS:
            fn = VEC_OPS[m]
            return "{ %s %s(&%s, &s, %d); }" % (self.vsrc(i, so, width), fn, dv, width)
        if m in VEC_SHIFT:
            fn = VEC_SHIFT[m]
            if so.type == X.X86_OP_IMM:
                return "%s(&%s, %du, %d);" % (fn, dv, so.imm & 0xff, width)
            return "{ %s %s(&%s, s.q[0] > 255 ? 255u : (u32)s.q[0], %d); }" % (self.vsrc(i, so, width), fn, dv, width)
        if m == "pmovmskb":
            return "{ Vec s = %s; u32 r = 0; for (int k = 0; k < %d; k++) r |= (u32)(s.b[k] >> 7) << k; %s }" % (self.vreg(i, so), width, self.wr(i, d, "r", 4))
        if m == "pextrw":
            return self.wr(i, d, "%s.w[%d]" % (self.vreg(i, so), ops[2].imm & (width // 2 - 1)), 4)
        if m == "pinsrw":
            return "%s.w[%d] = (u16)%s;" % (dv, ops[2].imm & (width // 2 - 1), self.rd(i, so, 2) if so.type != X.X86_OP_REG else self.rd(i, so, 4))
        raise Unhandled("vector %s %s" % (m, i.op_str))

    # packed SSE/SSE2 float ops, half-register moves, conversions, 128-bit byte shifts
    def gen_packed(self, i, a, m, d, so, dv, width):
        ops = i.operands
        def lanes(fld, n, expr):
            # r = copy of dst, s = source; expr uses r.F[k] and s.F[k] with {k}
            body = " ".join(expr.format(k=k, f=fld) for k in range(n))
            return "{ %s Vec r = %s; %s %s = r; }" % (self.vsrc(i, so, 16), dv, body, dv)
        AR = {"add": "+", "sub": "-", "mul": "*", "div": "/"}
        base, suf = m[:-2], m[-2:]
        if suf in ("ps", "pd") and dv:
            fld, n = ("f", 4) if suf == "ps" else ("dd", 2)
            if base in AR:
                return lanes(fld, n, "r.{f}[{k}] = r.{f}[{k}] %s s.{f}[{k}];" % AR[base])
            if base == "min":
                return lanes(fld, n, "r.{f}[{k}] = r.{f}[{k}] < s.{f}[{k}] ? r.{f}[{k}] : s.{f}[{k}];")
            if base == "max":
                return lanes(fld, n, "r.{f}[{k}] = r.{f}[{k}] > s.{f}[{k}] ? r.{f}[{k}] : s.{f}[{k}];")
            if base == "sqrt":
                return lanes(fld, n, "r.{f}[{k}] = %s(s.{f}[{k}]);" % ("sqrtf" if suf == "ps" else "sqrt"))
            if base == "rsqrt":
                return lanes(fld, n, "r.{f}[{k}] = 1.0f / sqrtf(s.{f}[{k}]);")
            if base == "rcp":
                return lanes(fld, n, "r.{f}[{k}] = 1.0f / s.{f}[{k}];")
            if base.startswith("cmp"):
                pred = base[3:]
                P = {"eq": "x == y", "lt": "x < y", "le": "x <= y", "unord": "x != x || y != y",
                     "neq": "!(x == y)", "nlt": "!(x < y)", "nle": "!(x <= y)", "ord": "x == x && y == y"}
                if pred not in P:
                    return None
                if suf == "ps":
                    return lanes("f", 4, "{{ float x = r.f[{k}], y = s.f[{k}]; r.d[{k}] = (%s) ? 0xFFFFFFFFu : 0; }}" % P[pred])
                return lanes("dd", 2, "{{ double x = r.dd[{k}], y = s.dd[{k}]; r.q[{k}] = (%s) ? ~0ull : 0; }}" % P[pred])
        if m == "shufps":
            imm = ops[2].imm & 0xff
            return "{ %s Vec t = %s, r; r.d[0] = t.d[%d]; r.d[1] = t.d[%d]; r.d[2] = s.d[%d]; r.d[3] = s.d[%d]; %s = r; }" % (
                self.vsrc(i, so, 16), dv, imm & 3, (imm >> 2) & 3, (imm >> 4) & 3, (imm >> 6) & 3, dv)
        if m == "shufpd":
            imm = ops[2].imm & 0xff
            return "{ %s Vec t = %s, r; r.q[0] = t.q[%d]; r.q[1] = s.q[%d]; %s = r; }" % (
                self.vsrc(i, so, 16), dv, imm & 1, (imm >> 1) & 1, dv)
        if m == "unpcklps":
            return "{ %s Vec t = %s, r; r.d[0] = t.d[0]; r.d[1] = s.d[0]; r.d[2] = t.d[1]; r.d[3] = s.d[1]; %s = r; }" % (self.vsrc(i, so, 16), dv, dv)
        if m == "unpckhps":
            return "{ %s Vec t = %s, r; r.d[0] = t.d[2]; r.d[1] = s.d[2]; r.d[2] = t.d[3]; r.d[3] = s.d[3]; %s = r; }" % (self.vsrc(i, so, 16), dv, dv)
        if m == "unpcklpd":
            return "{ %s %s.q[1] = s.q[0]; }" % (self.vsrc(i, so, 16), dv)
        if m == "unpckhpd":
            return "{ %s %s.q[0] = %s.q[1]; %s.q[1] = s.q[1]; }" % (self.vsrc(i, so, 16), dv, dv, dv)
        if m in ("movhps", "movhpd", "movlps", "movlpd"):
            k = 1 if m.startswith("movh") else 0
            if dv:
                return "%s.q[%d] = M64(%s);" % (dv, k, self.addr(i, so))
            return "M64(%s) = %s.q[%d];" % (self.addr(i, d), self.vreg(i, so), k)
        if m == "movhlps":
            return "%s.q[0] = %s.q[1];" % (dv, self.vreg(i, so))
        if m == "movlhps":
            return "%s.q[1] = %s.q[0];" % (dv, self.vreg(i, so))
        if m in ("movmskps", "movmskpd"):
            sv = self.vreg(i, so)
            e = ("(%s.d[0] >> 31) | (%s.d[1] >> 31) << 1 | (%s.d[2] >> 31) << 2 | (%s.d[3] >> 31) << 3" % (sv, sv, sv, sv)
                 if m == "movmskps" else "(u32)(%s.q[0] >> 63) | (u32)(%s.q[1] >> 63) << 1" % (sv, sv))
            return self.wr(i, d, e, 4)
        CV = {
            "cvtps2pd": "r.dd[0] = s.f[0]; r.dd[1] = s.f[1];",
            "cvtpd2ps": "r.f[0] = (float)s.dd[0]; r.f[1] = (float)s.dd[1]; r.q[1] = 0;",
            "cvtdq2ps": "for (int k = 0; k < 4; k++) r.f[k] = (float)s.sd[k];",
            "cvtdq2pd": "r.dd[0] = s.sd[0]; r.dd[1] = s.sd[1];",
            "cvtps2dq": "for (int k = 0; k < 4; k++) r.d[k] = rt_cvt_i32(s.f[k], 0);",
            "cvttps2dq": "for (int k = 0; k < 4; k++) r.d[k] = rt_cvt_i32(s.f[k], 1);",
            "cvtpd2dq": "r.d[0] = rt_cvt_i32(s.dd[0], 0); r.d[1] = rt_cvt_i32(s.dd[1], 0); r.q[1] = 0;",
            "cvttpd2dq": "r.d[0] = rt_cvt_i32(s.dd[0], 1); r.d[1] = rt_cvt_i32(s.dd[1], 1); r.q[1] = 0;",
        }
        if m in CV and dv:
            return "{ %s Vec r = {0}; %s %s = r; }" % (self.vsrc(i, so, 16), CV[m], dv)
        if m in ("psrldq", "pslldq"):
            n = so.imm & 0xff
            if n > 15:
                return "%s.q[0] = %s.q[1] = 0;" % (dv, dv)
            if m == "psrldq":
                return "{ Vec t = %s, r = {0}; for (int k = 0; k < %d; k++) r.b[k] = t.b[k + %d]; %s = r; }" % (dv, 16 - n, n, dv)
            return "{ Vec t = %s, r = {0}; for (int k = %d; k < 16; k++) r.b[k] = t.b[k - %d]; %s = r; }" % (dv, n, n, dv)
        return None

    def xr(self, i, op):
        return "c->x[%d]" % int(i.reg_name(op.reg)[3:])

    def isx(self, i, op):
        return op is not None and op.type == X.X86_OP_REG and i.reg_name(op.reg).startswith("xmm")

    def xsrc(self, i, op, k):
        if self.isx(i, op):
            return "%s.%s[0]" % (self.xr(i, op), "dd" if k == "d" else "f")
        if op.type == X.X86_OP_REG:
            return "(%s)(s32)%s" % ("double" if k == "d" else "float", self.rd(i, op, 4))
        return ("MF64(%s)" if k == "d" else "MF32(%s)") % self.addr(i, op)

    def gen_sse(self, i, a, m):
        ops = i.operands
        d = ops[0]
        so = ops[1] if len(ops) > 1 else None
        x = self.xr(i, d) if self.isx(i, d) else None
        if m in ("movsd", "movss"):
            k, M = ("q", "M64") if m == "movsd" else ("d", "M32")
            if x and self.isx(i, so):
                return "%s.%s[0] = %s.%s[0];" % (x, k, self.xr(i, so), k)
            if x:
                z = ("%s.q[1] = 0;" % x) if m == "movsd" else ("%s.d[1] = %s.d[2] = %s.d[3] = 0;" % (x, x, x))
                return "%s.%s[0] = %s(%s); %s" % (x, k, M, self.addr(i, so), z)
            return "%s(%s) = %s.%s[0];" % (M, self.addr(i, d), self.xr(i, so), k)
        if m in ("cvtsi2sd", "cvtsi2ss"):
            return "%s.%s[0] = (%s)(s32)%s;" % (x, "dd" if m.endswith("sd") else "f", "double" if m.endswith("sd") else "float", self.rd(i, so, 4))
        if m in ("cvttsd2si", "cvttss2si", "cvtsd2si", "cvtss2si"):
            v = self.xsrc(i, so, "d" if "sd" in m else "f")
            conv = "(s32)v" if "tt" in m else "(s32)rint(v)"
            return "{ double v = %s; %s }" % (v, self.wr(i, d, "(v > -2147483649.0 && v < 2147483648.0) ? (u32)%s : 0x80000000u" % conv, 4))
        if m == "cvtsd2ss":
            return "%s.f[0] = (float)%s;" % (x, self.xsrc(i, so, "d"))
        if m == "cvtss2sd":
            return "%s.dd[0] = (double)%s;" % (x, self.xsrc(i, so, "f"))
        ar = {"add": "+", "sub": "-", "mul": "*", "div": "/"}
        if m[:3] in ar and m[3:] in ("ss", "sd"):
            k = "f" if m.endswith("ss") else "d"
            f = "f" if k == "f" else "dd"
            return "%s.%s[0] = %s.%s[0] %s %s;" % (x, f, x, f, ar[m[:3]], self.xsrc(i, so, k))
        if m in ("minss", "maxss", "minsd", "maxsd"):
            k = "f" if m.endswith("ss") else "d"
            f = "f" if k == "f" else "dd"
            op = "<" if m.startswith("min") else ">"
            return "{ double y = %s; if (!(%s.%s[0] %s y)) %s.%s[0] = y; }" % (self.xsrc(i, so, k), x, f, op, x, f)
        if m in ("sqrtsd", "sqrtss"):
            k = "d" if m == "sqrtsd" else "f"
            return "%s.%s[0] = sqrt%s(%s);" % (x, "dd" if k == "d" else "f", "" if k == "d" else "f", self.xsrc(i, so, k))
        if m in ("ucomiss", "ucomisd", "comiss", "comisd"):
            k = "f" if m.endswith("ss") else "d"
            t = "float" if k == "f" else "double"
            return ("{ %s x = %s.%s[0], y = %s; u32 f = (x != x || y != y) ? 0x45u : x < y ? 0x01u : x == y ? 0x40u : 0u; %s }"
                    % (t, x, "f" if k == "f" else "dd", self.xsrc(i, so, k), self.setflags("f")))
        LOG = {"xorps": "^", "xorpd": "^", "andps": "&", "andpd": "&", "orps": "|", "orpd": "|"}
        if m in LOG:
            if self.isx(i, so) and so.reg == d.reg and LOG[m] == "^":
                return "%s.q[0] = %s.q[1] = 0;" % (x, x)
            return "{ %s %s.q[0] %s= s.q[0]; %s.q[1] %s= s.q[1]; }" % (self.vsrc(i, so, 16), x, LOG[m], x, LOG[m])
        if m in ("andnps", "andnpd"):
            return "{ %s %s.q[0] = ~%s.q[0] & s.q[0]; %s.q[1] = ~%s.q[1] & s.q[1]; }" % (self.vsrc(i, so, 16), x, x, x, x)
        raise Unhandled("sse %s %s" % (m, i.op_str))

    # ---------------------------------------------------------------- x87 (decoded from the opcode)
    def stn(self, i, op):
        n = i.reg_name(op.reg)
        return int(n[3]) if "(" in n else 0

    def memop(self, i):
        for o in i.operands:
            if o.type == X.X86_OP_MEM:
                return o
        return None

    def gen_fpu(self, i, a, rest):
        op = rest[0]
        modrm = rest[1]
        mod = modrm >> 6
        reg = (modrm >> 3) & 7
        rm = modrm & 7
        if mod != 3:
            mo = self.memop(i)
            ad = self.addr(i, mo)
            if op in (0xD8, 0xDC, 0xDA, 0xDE):
                src = {0xD8: "(f80)MF32(%s)", 0xDC: "(f80)MF64(%s)", 0xDA: "(f80)*(s32 *)(uintptr_t)%s",
                       0xDE: "(f80)*(s16 *)(uintptr_t)%s"}[op] % ad
                if reg in (2, 3):
                    return "{ f80 v = %s; FCOM(ST(0), v);%s }" % (src, " FPOP();" if reg == 3 else "")
                e = {0: "ST(0) + v", 1: "ST(0) * v", 4: "ST(0) - v", 5: "v - ST(0)", 6: "ST(0) / v", 7: "v / ST(0)"}[reg]
                return "{ f80 v = %s; ST(0) = %s; }" % (src, e)
            if op == 0xD9:
                if reg == 0:
                    return "{ f80 v = (f80)MF32(%s); FPUSH(v); }" % ad
                if reg in (2, 3):
                    return "MF32(%s) = (float)ST(0);%s" % (ad, " FPOP();" if reg == 3 else "")
                if reg == 4:
                    return "rt_fldenv(c, %s);" % ad
                if reg == 5:
                    return "c->fcw = M16(%s);" % ad
                if reg == 6:
                    return "rt_fnstenv(c, %s);" % ad
                if reg == 7:
                    return "M16(%s) = c->fcw;" % ad
            if op == 0xDB:
                if reg == 0:
                    return "{ f80 v = (f80)*(s32 *)(uintptr_t)%s; FPUSH(v); }" % ad
                if reg == 1:
                    return "M32(%s) = (u32)rt_fist32t(ST(0)); FPOP();" % ad
                if reg in (2, 3):
                    return "M32(%s) = (u32)rt_fist32(c, ST(0));%s" % (ad, " FPOP();" if reg == 3 else "")
                if reg == 5:
                    return "{ f80 v = MF80(%s); FPUSH(v); }" % ad
                if reg == 7:
                    return "MF80(%s) = ST(0); FPOP();" % ad
            if op == 0xDD:
                if reg == 0:
                    return "{ f80 v = (f80)MF64(%s); FPUSH(v); }" % ad
                if reg == 1:
                    return "*(s64 *)(uintptr_t)(%s) = rt_fist64t(ST(0)); FPOP();" % ad
                if reg in (2, 3):
                    return "MF64(%s) = (double)ST(0);%s" % (ad, " FPOP();" if reg == 3 else "")
                if reg == 4:
                    return "rt_frstor(c, %s);" % ad
                if reg == 6:
                    return "rt_fnsave(c, %s);" % ad
                if reg == 7:
                    return "M16(%s) = FSW();" % ad
            if op == 0xDF:
                if reg == 0:
                    return "{ f80 v = (f80)*(s16 *)(uintptr_t)%s; FPUSH(v); }" % ad
                if reg == 1:
                    return "M16(%s) = (u16)rt_fist16(rt_fist32t(ST(0))); FPOP();" % ad
                if reg in (2, 3):
                    return "M16(%s) = (u16)rt_fist16(rt_fist32(c, ST(0)));%s" % (ad, " FPOP();" if reg == 3 else "")
                if reg == 5:
                    return "{ f80 v = (f80)*(s64 *)(uintptr_t)%s; FPUSH(v); }" % ad
                if reg == 7:
                    return "*(s64 *)(uintptr_t)(%s) = rt_fist64(c, ST(0)); FPOP();" % ad
                if reg == 6:
                    return "rt_fbstp(c, %s); FPOP();" % ad
            raise Unhandled("x87 %02x /%d" % (op, reg))
        # register forms
        if op == 0xD8:
            if reg in (2, 3):
                return "FCOM(ST(0), ST(%d));%s" % (rm, " FPOP();" if reg == 3 else "")
            e = {0: "ST(0) + ST(%d)", 1: "ST(0) * ST(%d)", 4: "ST(0) - ST(%d)", 5: "ST(%d) - ST(0)",
                 6: "ST(0) / ST(%d)", 7: "ST(%d) / ST(0)"}[reg] % rm
            return "ST(0) = %s;" % e
        if op in (0xDC, 0xDE):
            pop = " FPOP();" if op == 0xDE else ""
            if op == 0xDE and modrm == 0xD9:
                return "FCOM(ST(0), ST(1)); FPOP(); FPOP();"
            if reg in (2, 3):
                return "FCOM(ST(0), ST(%d));%s" % (rm, " FPOP();" if reg == 3 or op == 0xDE else "")
            e = {0: "ST(%d) + ST(0)", 1: "ST(%d) * ST(0)", 4: "ST(0) - ST(%d)", 5: "ST(%d) - ST(0)",
                 6: "ST(0) / ST(%d)", 7: "ST(%d) / ST(0)"}[reg] % rm
            return "ST(%d) = %s;%s" % (rm, e, pop)
        if op == 0xD9:
            if reg == 0:
                return "{ f80 v = ST(%d); FPUSH(v); }" % rm
            if reg == 1:
                return "{ f80 t = ST(0); ST(0) = ST(%d); ST(%d) = t; }" % (rm, rm)
            simple = {0xD0: ";", 0xE0: "ST(0) = -ST(0);", 0xE1: "ST(0) = fabsl(ST(0));",
                      0xE4: "FCOM(ST(0), 0.0L);", 0xE5: "rt_fxam(c);",
                      0xE8: "FPUSH(1.0L);", 0xE9: "FPUSH(3.321928094887362347870L);", 0xEA: "FPUSH(1.442695040888963407360L);",
                      0xEB: "FPUSH(3.141592653589793238462L);", 0xEC: "FPUSH(0.301029995663981195214L);",
                      0xED: "FPUSH(0.693147180559945309417L);", 0xEE: "FPUSH(0.0L);",
                      0xF0: "ST(0) = exp2l(ST(0)) - 1.0L;",
                      0xF1: "ST(1) = ST(1) * log2l(ST(0)); FPOP();",
                      0xF2: "ST(0) = tanl(ST(0)); FPUSH(1.0L); c->fsw &= ~0x400;",
                      0xF3: "ST(1) = atan2l(ST(1), ST(0)); FPOP();",
                      0xF4: "{ int e; f80 m_ = frexpl(ST(0), &e); ST(0) = (f80)(e - 1); FPUSH(m_ * 2.0L); }",
                      0xF5: "ST(0) = remainderl(ST(0), ST(1)); c->fsw &= ~0x400;",
                      0xF6: "c->top = (c->top - 1) & 7;", 0xF7: "c->top = (c->top + 1) & 7;",
                      0xF8: "ST(0) = fmodl(ST(0), ST(1)); c->fsw &= ~0x400;",
                      0xF9: "ST(1) = ST(1) * log2l(ST(0) + 1.0L); FPOP();",
                      0xFA: "ST(0) = sqrtl(ST(0));",
                      0xFB: "{ f80 v = ST(0); ST(0) = sinl(v); FPUSH(cosl(v)); c->fsw &= ~0x400; }",
                      0xFC: "ST(0) = rt_frndint(c, ST(0));",
                      0xFD: "ST(0) = ldexpl(ST(0), (int)truncl(ST(1)));",
                      0xFE: "ST(0) = sinl(ST(0)); c->fsw &= ~0x400;", 0xFF: "ST(0) = cosl(ST(0)); c->fsw &= ~0x400;"}
            if modrm in simple:
                return simple[modrm]
        if op in (0xDA, 0xDB) and reg <= 3:
            cc = {(0xDA, 0): "B", (0xDA, 1): "E", (0xDA, 2): "BE", (0xDA, 3): "P",
                  (0xDB, 0): "AE", (0xDB, 1): "NE", (0xDB, 2): "A", (0xDB, 3): "NP"}[(op, reg)]
            return "if (%s) ST(0) = ST(%d);" % (self.cond(cc), rm)
        if op == 0xDA and modrm == 0xE9:
            return "FCOM(ST(0), ST(1)); FPOP(); FPOP();"
        if op == 0xDB:
            if modrm == 0xE2:
                return "c->fsw &= 0x7f00;"
            if modrm == 0xE3:
                return "c->fcw = 0x37f; c->fsw = 0; c->top = 0;"
            if reg in (5, 6):
                return self.setflags("%s & ~0x8c5u | FCOMI(ST(0), ST(%d))" % (self.EFL, rm))
        if op == 0xDF:
            if modrm == 0xE0:
                return "c->r[0].w = FSW();"
            if reg in (5, 6):
                return self.setflags("%s & ~0x8c5u | FCOMI(ST(0), ST(%d))" % (self.EFL, rm)) + " FPOP();"
            if reg == 0:
                return "FPOP();"
        if op == 0xDD:
            if reg == 0:
                return ";"
            if reg in (2, 3):
                return "ST(%d) = ST(0);%s" % (rm, " FPOP();" if reg == 3 else "")
            if reg in (4, 5):
                return "FCOM(ST(0), ST(%d));%s" % (rm, " FPOP();" if reg == 5 else "")
        raise Unhandled("x87 %02x %02x" % (op, modrm))


SSE_SCALAR = {"movsd", "movss", "cvtsi2sd", "cvtsi2ss", "cvttsd2si", "cvttss2si", "cvtsd2si", "cvtss2si",
              "cvtsd2ss", "cvtss2sd", "ucomiss", "ucomisd", "comiss", "comisd", "xorps", "xorpd", "andps",
              "andpd", "orps", "orpd", "andnps", "andnpd"}
# packed integer ops: name -> rt/vec.h function (dst, src, width in bytes)
VEC_OPS = {}
for _n in ("paddb", "paddw", "paddd", "paddq", "psubb", "psubw", "psubd", "psubq", "paddusb", "paddusw", "paddsb",
           "paddsw", "psubusb", "psubusw", "psubsb", "psubsw", "pand", "pandn", "por", "pxor", "pcmpeqb", "pcmpeqw",
           "pcmpeqd", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pmullw", "pmulhw", "pmulhuw", "pmuludq", "pmaddwd",
           "punpcklbw", "punpcklwd", "punpckldq", "punpcklqdq", "punpckhbw", "punpckhwd", "punpckhdq", "punpckhqdq",
           "packsswb", "packuswb", "packssdw", "pavgb", "pavgw", "pminub", "pmaxub", "pminsw", "pmaxsw", "psadbw"):
    VEC_OPS[_n] = "v_" + _n
VEC_SHIFT = {n: "v_" + n for n in ("psllw", "pslld", "psllq", "psrlw", "psrld", "psrlq", "psraw", "psrad")}


def fnv(data):
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xffffffff
    return h


def main():
    outdir = sys.argv[1]
    specs = sys.argv[2:]
    os.makedirs(outdir, exist_ok=True)
    for f in os.listdir(outdir):
        if f.endswith((".c", ".h")):
            os.remove(os.path.join(outdir, f))
    allf = []          # (addr, fname)
    decls = []
    names = []         # the game build's override names (OVERRIDES) -> addresses
    modinfo = []
    lpads = []
    total_unimpl = 0
    errors_ovr = []
    for spec in specs:
        name, rest = spec.split("=", 1)
        path, _, base = rest.partition("@")
        base = int(base, 16) if base else 0
        tag = "".join(ch if ch.isalnum() else "_" for ch in name.split(".")[0])
        p = Program(path, base, name).analyze()
        g = Gen(p, tag)
        g.n_unimpl = 0
        with open(path, "rb") as fh:
            raw = fh.read()
        if name == "game":
            if (name, fnv(raw)) not in BUILDS:
                print("game: unknown build (FNV %08x): recomp.py has no override table for it" % fnv(raw), file=sys.stderr)
                return 1
            version, b = BUILDS[(name, fnv(raw))]
            print("game: version %s" % version, file=sys.stderr)
            names.append('#define GAME_VERSION "%s"' % version)
            for kind, n in OVERRIDES:
                a = b[n]
                if kind in ("ovr", "wrap", "call") and a not in g.fset:
                    print("game: %s %s (%08x) is not a function start" % (kind, n, a), file=sys.stderr)
                    errors_ovr.append(a)
                if kind == "ovr":
                    g.ovr.add(a); names.append("#define O_%s F_%08x" % (n, a))
                elif kind == "wrap":
                    g.wrap.add(a); decls.append("void G_%08x(CPU *c);" % a)
                    names.append("#define O_%s F_%08x\n#define W_%s G_%08x" % (n, a, n, a))
                elif kind == "call":
                    names.append("#define C_%s F_%08x" % (n, a))
                else:
                    names.append("#define A_%s 0x%08xu" % (n, a))
        lo = min(s[0] for s in p.segs)
        hi = max(s[0] + s[2] for s in p.segs)
        modinfo.append((name, p.is_exe, p.base, len(raw), fnv(raw), p.code_lo, p.code_hi, lo, hi))
        NF = max(1, len(p.insns) // 25000)
        chunks = [[] for _ in range(NF)]
        sizes = [0] * NF
        errors = 0
        for f in g.funcs:
            try:
                t = g.gen_func(f)
            except Unhandled as e:
                print("%s: function %x not translated: %s" % (name, f, e), file=sys.stderr)
                errors += 1
                t = "void %s(CPU *c) { rt_unimpl(c, 0x%xu); }" % (g.fname(f), f)
            k = sizes.index(min(sizes))
            chunks[k].append(t)
            sizes[k] += len(t)
            allf.append((f, g.fname(f)))
            decls.append("void %s(CPU *c);" % g.fname(f))
            for q in p.landing.get(f, ()):
                lpads.append((q, f))
        for k, ch in enumerate(chunks):
            with open(os.path.join(outdir, "%s_%02d.c" % (tag, k)), "w", newline="\n") as fh:
                fh.write('#include "cpu.h"\n#include "guest.h"\n\n')
                fh.write("\n\n".join(ch))
                fh.write("\n")
        print("%s: %d functions, %d instructions, %d files, %d untranslated functions, %d untranslated instructions"
              % (name, len(g.funcs), len(p.insns), NF, errors, g.n_unimpl), file=sys.stderr)
        total_unimpl += errors
    allf.sort()
    with open(os.path.join(outdir, "guest.h"), "w", newline="\n") as fh:
        fh.write("#pragma once\n" + "\n".join(decls) + "\n\n/* this game build's addresses for src/override.c */\n"
                 + "\n".join(names) + "\n")
    with open(os.path.join(outdir, "dispatch.c"), "w", newline="\n") as fh:
        fh.write('#include "cpu.h"\n#include "guest.h"\n')
        fh.write("const DispEnt guest_dispatch[] = {\n")
        for a, n in allf:
            fh.write("  {0x%08xu, %s},\n" % (a, n))
        fh.write("};\nconst int guest_dispatch_n = %d;\n" % len(allf))
        fh.write("const GuestModule guest_modules[] = {\n")
        for name, is_exe, base, size, h, clo, chi, lo, hi in modinfo:
            fh.write('  {"%s", %d, 0x%08xu, %du, 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu},\n'
                     % (name, is_exe, base, size, h, clo, chi, lo, hi))
        fh.write("};\nconst int guest_nmodules = %d;\n" % len(modinfo))
        fh.write("typedef struct { u32 pad, fn; } LandingPad;\nconst LandingPad guest_lpads[] = {\n")
        for q, f in sorted(lpads):
            fh.write("  {0x%08xu, 0x%08xu},\n" % (q, f))
        fh.write("  {0xffffffffu, 0}\n};\nconst int guest_lpads_n = %d;\n" % len(lpads))
    for k, v in sorted(UNIMPL_STATS.items(), key=lambda x: -x[1]):
        print("  unimpl %6d  %s" % (v, k), file=sys.stderr)
    print("done", file=sys.stderr)
    return 1 if errors_ovr else 0


if __name__ == "__main__":
    sys.exit(main())
