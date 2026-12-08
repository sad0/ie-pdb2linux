"""Drive the conversion: check the MSVC model against the PDB, infer
#pragma pack / explicit alignment per class, then lay out for Linux."""
from .layout import Abi
from .model import Udt, Array


def _deps(t):
    while isinstance(t, Array):
        t = t.elem
    return t if isinstance(t, Udt) else None


class Result:
    __slots__ = ("udt", "pack", "forced_align", "msvc_ok", "msvc_issue", "linux", "notes")

    def __init__(self, udt):
        self.udt = udt
        self.pack = None
        self.forced_align = None
        self.msvc_ok = False
        self.msvc_issue = None
        self.linux = None
        self.notes = []


def compare_msvc(u, lay):
    """Return None if the MSVC model matches the PDB, else a description."""
    if lay.size != u.win_size:
        return "size %d != PDB %d" % (lay.size, u.win_size)
    bases = [f for f in lay.fields if f.kind == "base"]
    nvb = [b for b in u.bases if not b.virtual]
    for b in nvb:
        f = next((f for f in bases if f.type is b.type), None)
        if f is None or f.offset != b.win_offset:
            return "base %s at %s != PDB 0x%x" % (
                b.type.name, "?" if f is None else hex(f.offset), b.win_offset)
    mem = [f for f in lay.fields if f.kind == "member"]
    if len(mem) != len(u.members):
        return "member count"
    for f, m in zip(mem, u.members):
        if m.bit_len is not None:
            if f.offset != m.win_offset or f.bit_offset - f.offset * 8 != m.bit_pos:
                return "bitfield %s" % m.name
        elif f.offset != m.win_offset:
            return "member %s at 0x%x != PDB 0x%x" % (m.name, f.offset, m.win_offset)
    return None


class Converter:
    def __init__(self, model, long_size=None, wchar_size=None, opaque_std=True):
        self.model = model
        self.msvc = Abi("msvc")
        self.linux = Abi("itanium", long_size=long_size, wchar_size=wchar_size,
                         opaque_std=opaque_std)
        self.results = {}

    def run(self):
        for u in self.model.udts:
            self._infer(u)
        for u in self.model.udts:
            r = self.results[id(u)]
            r.linux = self.linux.layout(u)
            r.notes.extend(r.linux.notes)
        return [self.results[id(u)] for u in self.model.udts]

    def _infer(self, u):
        r = self.results.get(id(u))
        if r is not None:
            return r
        r = Result(u)
        self.results[id(u)] = r
        if u.incomplete:
            r.msvc_issue = "incomplete"
            return r
        for m in u.members:
            d = _deps(m.type)
            if d is not None:
                self._infer(d)
        for b in u.bases:
            if isinstance(b.type, Udt):
                self._infer(b.type)
        issue = None
        for pack in (None, 8, 4, 2, 1):
            self.msvc.packs[u] = pack
            self.msvc.cache.pop(id(u), None)
            lay = self.msvc.layout(u)
            issue = compare_msvc(u, lay)
            if issue is None:
                r.pack = pack
                break
            # explicit alignment: offsets right, size rounded up further
            if issue.startswith("size") and u.win_size > lay.size:
                for fa in (16, 32, 64, 128, 256):
                    if u.win_size % fa == 0 and u.win_size - lay.size < fa:
                        self.msvc.forced_align[u] = fa
                        self.msvc.cache.pop(id(u), None)
                        lay2 = self.msvc.layout(u)
                        if compare_msvc(u, lay2) is None:
                            r.pack, r.forced_align, issue = pack, fa, None
                            break
                        del self.msvc.forced_align[u]
                        self.msvc.cache.pop(id(u), None)
                if issue is None:
                    break
        if issue is not None:
            issue = self._fix_member_alignment(u) or issue
            if issue == "ok":
                issue = None
                r.pack = self.msvc.packs.get(u)
        if issue is not None:
            self.msvc.packs[u] = None
            self.msvc.cache.pop(id(u), None)
            r.msvc_issue = issue
        else:
            r.msvc_ok = True
            if r.pack:
                self.linux.packs[u] = r.pack
            if r.forced_align:
                self.linux.forced_align[u] = r.forced_align
        # keep the MSVC size consistent with the PDB for parents
        if r.msvc_issue:
            self.msvc.size_override[u] = u.win_size
        self.msvc.cache.pop(id(u), None)
        return r

    def _fix_member_alignment(self, u):
        """A member type may carry alignas/__declspec(align) that its own
        size does not reveal: raise its alignment until the parent matches."""
        self.msvc.packs[u] = None
        for _ in range(8):
            self.msvc.cache.pop(id(u), None)
            lay = self.msvc.layout(u)
            if compare_msvc(u, lay) is None:
                return "ok"
            mem = [f for f in lay.fields if f.kind == "member"]
            changed = False
            for f, m in zip(mem, u.members):
                if f.offset == m.win_offset or m.bit_len is not None:
                    continue
                d = _deps(m.type)
                if d is None or m.win_offset < f.offset:
                    break
                for fa in (16, 32, 64, 128):
                    if m.win_offset % fa == 0 and m.win_offset - f.offset < fa:
                        self.msvc.forced_align[d] = fa
                        self.linux.forced_align[d] = fa
                        self.results[id(d)].forced_align = fa
                        self.msvc.cache.clear()
                        changed = True
                        break
                break
            if not changed:
                return None
        return None
