"""Minimal ELF64 (x86-64) reader: sections, symbols, relocations.

Used to check the generated layouts against the user's own Linux binary
(class sizes passed to operator new before a constructor call) and to
read the Linux vtables (slot order and the functions in them).
"""
import struct
import shutil
import subprocess

SHT_SYMTAB, SHT_DYNSYM, SHT_RELA = 2, 11, 4
R_X86_64_64, R_X86_64_RELATIVE, R_X86_64_JUMP_SLOT, R_X86_64_GLOB_DAT = 1, 8, 7, 6


class Section:
    __slots__ = ("name", "type", "addr", "offset", "size", "link", "entsize", "flags")


class Symbol:
    __slots__ = ("name", "value", "size", "type", "bind", "shndx")


class Elf:
    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise ValueError("not a little-endian ELF64 file")
        self.data = data
        (self.e_type, self.machine) = struct.unpack_from("<HH", data, 16)
        (shoff,) = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        self.sections = []
        for i in range(shnum):
            o = shoff + i * shentsize
            s = Section()
            (nm, s.type, s.flags, s.addr, s.offset, s.size, s.link, _info, _al,
             s.entsize) = struct.unpack_from("<IIQQQQIIQQ", data, o)
            s.name = nm
            self.sections.append(s)
        if shnum:
            strtab = self.sections[shstrndx]
            for s in self.sections:
                s.name = self._str(strtab, s.name)
        self.by_name = {s.name: s for s in self.sections}
        self.symbols = []
        for s in self.sections:
            if s.type in (SHT_SYMTAB, SHT_DYNSYM):
                self.symbols.extend(self._syms(s))
        self.dynsyms = list(self._syms(self.by_name[".dynsym"])) if ".dynsym" in self.by_name else []

    def _str(self, sec, off):
        o = sec.offset + off
        e = self.data.index(b"\x00", o)
        return self.data[o:e].decode("utf-8", "replace")

    def _syms(self, sec):
        strtab = self.sections[sec.link]
        for i in range(sec.size // 24):
            o = sec.offset + i * 24
            nm, info, _other, shndx, value, size = struct.unpack_from("<IBBHQQ", self.data, o)
            sym = Symbol()
            sym.name = self._str(strtab, nm)
            sym.value, sym.size, sym.type, sym.bind, sym.shndx = value, size, info & 0xF, info >> 4, shndx
            yield sym

    def section_for(self, addr):
        for s in self.sections:
            if s.addr and s.addr <= addr < s.addr + s.size and s.type != 8:  # not NOBITS
                return s
        return None

    def read(self, addr, n):
        s = self.section_for(addr)
        if s is None:
            return None
        o = s.offset + (addr - s.addr)
        return self.data[o:o + n]

    def relocations(self):
        """Map address -> resolved value for RELATIVE / 64 / JUMP_SLOT relocs."""
        out = {}
        for s in self.sections:
            if s.type != SHT_RELA:
                continue
            symsec = self.sections[s.link] if s.link else None
            syms = list(self._syms(symsec)) if symsec is not None and symsec.type in (SHT_SYMTAB, SHT_DYNSYM) else []
            for i in range(s.size // 24):
                off, info, addend = struct.unpack_from("<QQq", self.data, s.offset + i * 24)
                rtype, rsym = info & 0xFFFFFFFF, info >> 32
                if rtype == R_X86_64_RELATIVE:
                    out[off] = ("addr", addend)
                elif rtype in (R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT) and rsym < len(syms):
                    sym = syms[rsym]
                    if sym.value:
                        out[off] = ("addr", sym.value + (addend if rtype == R_X86_64_64 else 0))
                    else:
                        out[off] = ("import", sym.name)
        return out


def demangle_all(names):
    """Demangle with c++filt / llvm-cxxfilt when available."""
    tool = shutil.which("c++filt") or shutil.which("llvm-cxxfilt")
    if not tool or not names:
        return {}
    p = subprocess.run([tool], input="\n".join(names), capture_output=True, text=True)
    out = p.stdout.split("\n")
    return dict(zip(names, out))


def split_scope(qual):
    """'A<B::C>::D::f' -> ('A<B::C>::D', 'f'), at depth 0 of <> and ()."""
    depth = 0
    last = -1
    i = 0
    while i < len(qual):
        c = qual[i]
        if c in "<(":
            depth += 1
        elif c in ">)":
            depth -= 1
        elif c == ":" and depth == 0 and qual[i:i + 2] == "::":
            last = i
            i += 1
        i += 1
    if last < 0:
        return "", qual
    return qual[:last], qual[last + 2:]


def strip_params(d):
    """Drop the trailing parameter list (and cv qualifiers) of a demangled name."""
    depth = 0
    for i in range(len(d) - 1, -1, -1):
        c = d[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
            if depth == 0:
                return d[:i]
    return d


class LinuxBinary:
    def __init__(self, path):
        self.elf = Elf(open(path, "rb").read())
        self.funcs = {}
        self.aliases = {}   # address -> all function symbols there (identical code folding)
        for s in self.elf.symbols:
            if s.type == 2 and s.value:   # STT_FUNC
                self.funcs.setdefault(s.value, s.name)
                al = self.aliases.setdefault(s.value, [])
                if s.name not in al:
                    al.append(s.name)
        self.relocs = self.elf.relocations()

    # ---- operator new sizes -------------------------------------------
    def _plt_targets(self, names):
        """Addresses that a 'call' uses to reach the imported functions named."""
        out = set()
        for s in self.elf.symbols:
            if s.name in names and s.value and s.type == 2:
                out.add(s.value)
        slots = {a for a, (k, v) in self.relocs.items() if k == "import" and v in names}
        for secname in (".plt", ".plt.sec", ".plt.got"):
            sec = self.elf.by_name.get(secname)
            if sec is None:
                continue
            code = self.elf.data[sec.offset:sec.offset + sec.size]
            i = 0
            while True:
                i = code.find(b"\xff\x25", i)
                if i < 0:
                    break
                (rel,) = struct.unpack_from("<i", code, i + 2)
                target = sec.addr + i + 6 + rel
                if target in slots:
                    stub = sec.addr + i
                    entry = stub - (stub - sec.addr) % (16 if secname != ".plt.got" else 8)
                    out.add(entry)
                i += 2
        return out

    def vtable_points(self):
        """{address of first virtual slot: class name} (what a ctor stores)."""
        vts = [s for s in self.elf.symbols if s.name.startswith("_ZTV") and s.value]
        dem = demangle_all([s.name for s in vts])
        out = {}
        for s in vts:
            d = dem.get(s.name, "")
            if d.startswith("vtable for "):
                out[s.value + 16] = d[len("vtable for "):]
        return out

    def new_sizes(self, demangled_ctors):
        """Find 'mov $SIZE,%edi; call operator new' followed by either a call
        to Class::Class or (inlined constructor) a store of Class's vtable.

        Returns {class_name: {size: "vtable"|"ctor"}}. A vtable store is
        exact; a constructor call may be the base part of a derived class
        whose own constructor was inlined, so it can show a larger size."""
        news = self._plt_targets({"_Znwm", "_ZnwmRKSt9nothrow_t"})
        vpoints = self.vtable_points()
        ctor_addr = {}
        for addr, name in self.funcs.items():
            if name in demangled_ctors:
                ctor_addr[addr] = demangled_ctors[name]
        text = self.elf.by_name.get(".text")
        if text is None or not news:
            return {}
        code = self.elf.data[text.offset:text.offset + text.size]
        base = text.addr
        found = {}
        i = 0
        n = len(code)
        while True:
            i = code.find(b"\xe8", i)
            if i < 0 or i + 5 > n:
                break
            (rel,) = struct.unpack_from("<i", code, i + 1)
            tgt = base + i + 5 + rel
            if tgt in news:
                size = None
                # mov $imm32,%edi (bf imm32) right before the call
                if i >= 5 and code[i - 5] == 0xBF:
                    size = struct.unpack_from("<I", code, i - 4)[0]
                if size:
                    end = i + 5
                    for k in range(end, min(end + 80, n - 7)):
                        if code[k] in (0x48, 0x4C) and code[k + 1] == 0x8D and \
                                (code[k + 2] & 0xC7) == 0x05:
                            (d32,) = struct.unpack_from("<i", code, k + 3)
                            t3 = base + k + 7 + d32
                            # must be stored at offset 0 of the new object:
                            # mov %reg,(%rax) right after the lea
                            if t3 in vpoints:
                                reg = ((code[k + 2] >> 3) & 7) | (8 if code[k] == 0x4C else 0)
                                rex = 0x4C if reg >= 8 else 0x48
                                store = bytes((rex, 0x89, (reg & 7) << 3))   # mov %reg,(%rax)
                                if code.find(store, k + 7, k + 7 + 48) >= 0:
                                    found.setdefault(vpoints[t3], {}).setdefault(size, "vtable")
                                    break
                        if code[k] == 0xE8:
                            (r2,) = struct.unpack_from("<i", code, k + 1)
                            t2 = base + k + 5 + r2
                            if t2 in ctor_addr:
                                found.setdefault(ctor_addr[t2], {}).setdefault(size, "ctor")
                                break
                            if t2 in news:
                                break
            i += 1
        return found

    def ctor_classes(self):
        """{mangled ctor symbol: class name} for C1/C2 constructors."""
        names = [nm for nm in set(self.funcs.values())
                 if nm.startswith("_ZN") and ("C1E" in nm or "C2E" in nm)]
        dem = demangle_all(names)
        out = {}
        for m, d in dem.items():
            if not d or d == m:
                continue
            scope, last = split_scope(strip_params(d))
            if not scope:
                continue
            cls_last = split_scope(scope)[1]
            if last == cls_last.split("<")[0]:
                out[m] = scope
        return out

    # ---- vtables -------------------------------------------------------
    def vtables(self, wanted=None):
        """{class name: [slot function names]} from _ZTV symbols (primary group)."""
        vts = [s for s in self.elf.symbols if s.name.startswith("_ZTV") and s.value and s.size]
        dem = demangle_all([s.name for s in vts])
        out = {}
        fdem = None
        for s in vts:
            d = dem.get(s.name, "")
            if not d.startswith("vtable for "):
                continue
            cls = d[len("vtable for "):]
            if wanted is not None and cls.replace(" ", "") not in wanted:
                continue
            slots = []
            for k in range(2, s.size // 8):
                a = s.value + 8 * k
                v = self.relocs.get(a)
                if v is None:
                    raw = self.elf.read(a, 8)
                    val = struct.unpack("<Q", raw)[0] if raw else 0
                    v = ("addr", val)
                kind, val = v
                if kind == "import":
                    slots.append(val)
                    continue
                if val in self.funcs:
                    slots.append(self.aliases[val])
                elif val == 0:
                    slots.append(None)
                else:
                    break  # offset-to-top of a secondary group: stop
            out[cls] = slots
        names = sorted({n for sl in out.values() for x in sl if x
                        for n in (x if isinstance(x, list) else [x])})
        fdem = demangle_all(names)
        # pick, among symbols folded at one address, the one of the class
        # itself, else one whose name matches the overridden slot further up
        for cls, sl in out.items():
            key = cls.replace(" ", "")
            for i, x in enumerate(sl):
                if not isinstance(x, list):
                    continue
                best = x[0]
                for n in x:
                    scope = split_scope(strip_params(fdem.get(n, n)))[0]
                    if scope.replace(" ", "") == key:
                        best = n
                        break
                sl[i] = (best, x) if len(x) > 1 else best
        return out, fdem
