"""Record layout for two ABIs.

* "msvc": a model of the Microsoft x64 layout rules. It is only used to
  check that the model reproduces the offsets stored in the PDB, and to
  infer things the PDB does not store directly (#pragma pack, explicit
  alignment).
* "itanium": the x86-64 System V / Itanium C++ ABI rules used by GCC and
  Clang on Linux. This produces the Linux layouts.

Main differences handled (MSVC -> Itanium):
  - tail padding of non-POD base classes is reused on Linux;
  - bit-field allocation (MSVC starts a new unit when the declared type
    changes size; Itanium packs across declared types);
  - virtual bases: no vbptr on Linux, virtual bases go after the
    non-virtual part;
  - member function pointers are 16 bytes on Linux;
  - wchar_t is 4 bytes, long double is 16 bytes (x87, align 16);
  - long is 8 bytes under LP64 (configurable: engines that typedef their
    Win32 integer types to 32-bit keep 4).
"""
from .model import Prim, Pointer, MemberPointer, Array, Func, Enum, Udt


def cap(a, pack):
    """#pragma pack caps the alignment of members, bases and the vptr."""
    return min(a, pack) if pack else a


def align_up(x, a):
    return (x + a - 1) // a * a if a > 1 else x


class Field:
    __slots__ = ("kind", "name", "type", "offset", "bit_offset", "bit_len", "size", "grp")

    def __init__(self, kind, name, type_, offset, size, bit_offset=None, bit_len=None):
        self.kind, self.name, self.type, self.offset, self.size = kind, name, type_, offset, size
        self.bit_offset, self.bit_len = bit_offset, bit_len
        self.grp = ()   # ((group id, alternative index), ...) for anonymous unions

    def __repr__(self):
        b = "" if self.bit_len is None else ":%d@%d" % (self.bit_len, self.bit_offset)
        return "%s %s @0x%x%s" % (self.kind, self.name, self.offset, b)


class Layout:
    def __init__(self, size, align, dsize=None, nvsize=None, nvalign=None, fields=None):
        self.size, self.align = size, align
        self.dsize = size if dsize is None else dsize
        self.nvsize = size if nvsize is None else nvsize
        self.nvalign = align if nvalign is None else nvalign
        self.fields = fields or []
        self.notes = []


# libstdc++ sizes for MSVC STL types whose layout is implementation specific.
# Only the size/alignment is kept; contents become opaque.
LIBSTDCXX_OPAQUE = [
    ("std::basic_string<", 32, 8),
    ("std::list<", 24, 8),
    ("std::map<", 48, 8), ("std::multimap<", 48, 8),
    ("std::set<", 48, 8), ("std::multiset<", 48, 8),
    ("std::unordered_map<", 56, 8), ("std::unordered_set<", 56, 8),
    ("std::unordered_multimap<", 56, 8), ("std::unordered_multiset<", 56, 8),
    ("std::deque<", 80, 8),
    ("std::function<", 32, 8),
    ("std::mutex", 40, 8), ("std::recursive_mutex", 40, 8),
    ("std::condition_variable", 48, 8),
    ("std::thread", 8, 8),
    ("std::shared_ptr<", 16, 8), ("std::weak_ptr<", 16, 8),
    ("std::vector<", 24, 8),
]


class Abi:
    def __init__(self, name, long_size=None, wchar_size=None, opaque_std=True):
        self.name = name
        self.msvc = name == "msvc"
        if self.msvc:
            self.long_size = 4
            self.wchar_size = 2
        else:
            self.long_size = 8 if long_size is None else long_size
            self.wchar_size = 4 if wchar_size is None else wchar_size
        self.use_opaque_std = opaque_std and not self.msvc
        self.cache = {}
        self.packs = {}      # Udt -> inferred pack (None = natural)
        self.forced_align = {}  # Udt -> explicit alignment
        self.size_override = {}  # Udt -> size forced (MSVC model could not match)

    # ---- scalar types -------------------------------------------------
    def prim_size_align(self, p: Prim):
        if p.cat in ("long", "ulong"):
            return self.long_size, self.long_size
        if p.cat == "wchar":
            return self.wchar_size, self.wchar_size
        if p.cat == "ldouble":
            return (8, 8) if self.msvc else (16, 16)
        s = p.win_size
        return s, max(s, 1) if s else 1

    def size_align(self, t):
        lay = self.layout(t)
        return lay.size, lay.align

    def layout(self, t):
        lay = self.cache.get(t)
        if lay is not None:
            return lay
        if isinstance(t, Prim):
            s, a = self.prim_size_align(t)
            lay = Layout(s, a)
        elif isinstance(t, Pointer):
            lay = Layout(8, 8)
        elif isinstance(t, MemberPointer):
            if self.msvc:
                s = t.win_size or 8
                lay = Layout(s, 8 if s >= 8 else 4)
            else:
                lay = Layout(16, 8) if t.is_func else Layout(8, 8)
        elif isinstance(t, Enum):
            u = t.underlying
            lay = self.layout(u) if u is not None else Layout(4, 4)
        elif isinstance(t, Array):
            es, ea = self.size_align(t.elem)
            win_es = MSVC_REF.size_of(t.elem) if not self.msvc else es
            count = t.win_bytes // win_es if win_es else 0
            t.count = count
            lay = Layout(es * count, ea)
        elif isinstance(t, Func):
            lay = Layout(0, 1)
        elif isinstance(t, Udt):
            self.cache[t] = Layout(t.win_size, 1)  # guard against cycles
            lay = self.layout_udt(t)
        else:
            lay = Layout(0, 1)
        self.cache[t] = lay
        return lay

    def size_of(self, t):
        return self.layout(t).size

    # ---- classes ------------------------------------------------------
    def is_dynamic(self, u: Udt):
        if u.own_vfptr or u.has_vbptr:
            return True
        if any(m.mprop in (1, 4, 5, 6) for m in u.methods):
            return True
        return any(isinstance(b.type, Udt) and self.is_dynamic(b.type) for b in u.bases)

    def is_empty(self, u: Udt):
        if u.members or self.is_dynamic(u):
            return False
        return all(isinstance(b.type, Udt) and self.is_empty(b.type) for b in u.bases)

    def is_pod(self, t):
        """POD in the C++03 sense (the Itanium "POD for the purpose of layout")."""
        if isinstance(t, Array):
            return self.is_pod(t.elem)
        if isinstance(t, Pointer):
            return not t.ref
        if not isinstance(t, Udt):
            return True
        key = ("pod", t)
        if key in self.cache:
            return self.cache[key]
        self.cache[key] = True
        r = True
        if t.prop & 0x0002 or t.prop & 0x0020:   # ctor/dtor, operator=
            r = False
        elif t.bases or self.is_dynamic(t):
            r = False
        elif any(m.access in ("private", "protected") for m in t.members):
            r = False
        elif not all(self.is_pod(m.type) for m in t.members):
            r = False
        self.cache[key] = r
        return r

    def opaque_std(self, u: Udt):
        if not self.use_opaque_std:
            return None
        for prefix, s, a in LIBSTDCXX_OPAQUE:
            if u.name.startswith(prefix):
                return s, a
        return None

    def layout_udt(self, u: Udt):
        if u.incomplete:
            lay = Layout(0, 1)
            lay.notes.append("incomplete type (no definition in the PDB)")
            return lay
        op = self.opaque_std(u)
        if op:
            lay = Layout(op[0], op[1], fields=[])
            lay.notes.append("STL type: libstdc++ size used, contents opaque")
            return lay
        pack = self.packs.get(u)
        if u.is_union:
            lay = self._union(u, pack)
        elif self.msvc:
            lay = self._msvc(u, pack)
        else:
            lay = self._itanium(u, pack)
        fa = self.forced_align.get(u)
        if fa and fa > lay.align:
            lay.align = fa
            lay.nvalign = max(lay.nvalign, fa)
            lay.size = align_up(lay.size, fa)
        so = self.size_override.get(u)
        if so is not None:
            lay.size = so
        return lay

    def _member_align(self, t, pack):
        a = self.layout(t).align
        return min(a, pack) if pack else a

    def _union(self, u, pack):
        fields = []
        alts = split_alternatives(u.members, 0)
        gsize, galign = self._group(alts, fields, 0, pack, not self.msvc and False or self.msvc)
        size = align_up(max(gsize, 1), galign)
        return Layout(size, galign, fields=fields)

    def _group(self, alts, fields, start, pack, msvc):
        """Lay out the alternatives of an (anonymous) union starting at
        `start`. Each alternative is a sequence (an anonymous struct when it
        has several members). Returns (size, align) of the union."""
        gsize, galign = 0, 1
        gid = len(fields)
        for k, alt in enumerate(alts):
            n0 = len(fields)
            end, a = self._seq(group_members(alt), fields, start, 1, pack, msvc)
            for f in fields[n0:]:
                f.grp = ((gid, k),) + f.grp
            gsize = max(gsize, end - start)
            galign = max(galign, a)
        return gsize, galign

    # -- Microsoft --
    def _msvc(self, u, pack):
        fields = []
        size, align = 0, 1
        nv_bases = [b for b in u.bases if not b.virtual]
        v_bases = [b for b in u.bases if b.virtual and b.access != "indirect"]
        all_vbases = [b for b in u.bases if b.virtual]
        primary = next((b for b in nv_bases if self.is_dynamic(b.type)), None)
        order = ([primary] if primary else []) + [b for b in nv_bases if b is not primary]
        if primary is None and u.own_vfptr:
            fields.append(Field("vptr", "__vftable", None, 0, 8))
            size, align = 8, cap(8, pack)
        empty_at_zero = False
        for b in order:
            bl = self.layout(b.type)
            if self.is_empty(b.type):
                off = 0 if (size == 0 and not empty_at_zero) else align_up(size, bl.align)
                if off == 0:
                    empty_at_zero = True
                else:
                    size = off + 1
                fields.append(Field("base", b.type.name, b.type, off, bl.nvsize))
                align = max(align, cap(bl.nvalign, pack))
                continue
            off = align_up(size, cap(bl.nvalign, pack))
            fields.append(Field("base", b.type.name, b.type, off, bl.nvsize))
            size = off + bl.nvsize
            align = max(align, cap(bl.nvalign, pack))
        if u.has_vbptr and not any(getattr(b.type, "has_vbptr", False) for b in nv_bases):
            off = align_up(size, cap(8, pack))
            fields.append(Field("vbptr", "__vbtable", None, off, 8))
            size, align = off + 8, max(align, cap(8, pack))
        size, align = self._members(u, fields, size, align, pack, msvc=True)
        nvsize, nvalign = align_up(size, align), align
        size = nvsize
        for b in all_vbases:
            bl = self.layout(b.type)
            off = align_up(size, cap(bl.nvalign, pack))
            fields.append(Field("vbase", b.type.name, b.type, off, bl.nvsize))
            size, align = off + bl.nvsize, max(align, cap(bl.nvalign, pack))
        size = align_up(max(size, 1), align)
        return Layout(size, align, size, nvsize, nvalign, fields)

    # -- Itanium --
    def _itanium(self, u, pack):
        fields = []
        dsize = size = 0
        align = 1
        nv_bases = [b for b in u.bases if not b.virtual]
        primary = next((b for b in nv_bases if self.is_dynamic(b.type)), None)
        if primary is not None:
            bl = self.layout(primary.type)
            fields.append(Field("base", primary.type.name, primary.type, 0, bl.nvsize))
            dsize = size = bl.nvsize
            align = cap(bl.nvalign, pack)
        elif self.is_dynamic(u):
            fields.append(Field("vptr", "__vftable", None, 0, 8))
            dsize = size = 8
            align = cap(8, pack)
        for b in nv_bases:
            if b is primary:
                continue
            bl = self.layout(b.type)
            if self.is_empty(b.type):
                fields.append(Field("base", b.type.name, b.type, 0, 0))
                align = max(align, cap(bl.nvalign, pack))
                size = max(size, 1)
                continue
            off = align_up(dsize, cap(bl.nvalign, pack))
            fields.append(Field("base", b.type.name, b.type, off, bl.nvsize))
            dsize = off + bl.nvsize
            size = max(size, dsize)
            align = max(align, cap(bl.nvalign, pack))
        dsize, align = self._members(u, fields, dsize, align, pack, msvc=False)
        size = max(size, dsize)
        if self.is_pod(u):
            size = align_up(max(size, 1), align)
            dsize = size
        nvsize, nvalign = dsize, align
        vbases = self._all_vbases(u)
        if vbases:
            dsize = max(dsize, size)
            for vb in vbases:
                bl = self.layout(vb)
                if self.is_empty(vb):
                    fields.append(Field("vbase", vb.name, vb, 0, 0))
                    continue
                off = align_up(dsize, cap(bl.nvalign, pack))
                fields.append(Field("vbase", vb.name, vb, off, bl.nvsize))
                dsize = off + bl.nvsize
                size = max(size, dsize)
                align = max(align, cap(bl.nvalign, pack))
        size = align_up(max(size, dsize, 1), align)
        # nvsize is the char-rounded data size of the non-virtual part
        if nvsize == 0 and not u.members and not u.bases and not self.is_dynamic(u):
            nvsize = 0
        return Layout(size, align, dsize, nvsize, nvalign, fields)

    def _all_vbases(self, u, seen=None):
        """Virtual bases in Itanium order (depth-first, left to right)."""
        out = []
        seen = set() if seen is None else seen

        def walk(c):
            for b in c.bases:
                if not isinstance(b.type, Udt):
                    continue
                if b.access == "indirect":
                    continue
                walk(b.type)
                if b.virtual and id(b.type) not in seen:
                    seen.add(id(b.type))
                    out.append(b.type)
        walk(u)
        return out

    # -- data members (shared, with ABI-specific bit-field rules) --
    def _members(self, u, fields, size, align, pack, msvc):
        return self._seq(group_members(u.members), fields, size, align, pack, msvc)

    def _seq(self, items, fields, size, align, pack, msvc):
        bit_end = None      # end (in bits) of the current bit-field run
        unit_start = unit_size = None  # MSVC: current storage unit (bytes)
        unit_prim = None
        for m in items:
            if isinstance(m, list):     # anonymous union: list of alternatives
                if bit_end is not None and not msvc:
                    size = (bit_end + 7) // 8
                bit_end = None
                unit_start = None
                ga = 1
                for alt in m:
                    for x in alt:
                        ga = max(ga, self._member_align(x.type, pack))
                start = align_up(size, ga)
                gsize, galign = self._group(m, fields, start, pack, msvc)
                size = start + align_up(gsize, galign)
                align = max(align, galign)
                continue
            s, natural_a = self.size_align(m.type)
            a = min(natural_a, pack) if pack else natural_a
            if m.bit_len is not None:
                if msvc:
                    if (unit_start is not None and unit_size == s and m.bit_len and
                            bit_end + m.bit_len <= (unit_start + s) * 8):
                        bo = bit_end
                    else:
                        if m.bit_len == 0:
                            unit_start = None
                            bit_end = None
                            continue
                        start = align_up(size, a)
                        unit_start, unit_size, unit_prim = start, s, m.type
                        size = start + s
                        bo = start * 8
                    fields.append(Field("member", m.name, m.type, bo // 8 // s * s if s else 0,
                                        s, bo, m.bit_len))
                    fields[-1].offset = unit_start
                    bit_end = bo + m.bit_len
                    align = max(align, a)
                else:
                    cur = bit_end if bit_end is not None else size * 8
                    unit = a * 8 if not pack else 8
                    if m.bit_len == 0:
                        bit_end = align_up(cur, natural_a * 8)
                        continue
                    if not pack and (cur // (s * 8)) != ((cur + m.bit_len - 1) // (s * 8)):
                        cur = align_up(cur, s * 8)
                    fields.append(Field("member", m.name, m.type, (cur // 8) // a * a,
                                        s, cur, m.bit_len))
                    bit_end = cur + m.bit_len
                    size = (bit_end + 7) // 8
                    if m.name:
                        align = max(align, a)
                continue
            # ordinary member
            if bit_end is not None and not msvc:
                size = (bit_end + 7) // 8
            bit_end = None
            unit_start = None
            off = align_up(size, a)
            fields.append(Field("member", m.name, m.type, off, s))
            size = off + s
            align = max(align, a)
        if bit_end is not None and not msvc:
            size = (bit_end + 7) // 8
        return size, align


def _win_size(m):
    return MSVC_REF.size_of(m.type)


def _bit_cont(m, prev):
    """m continues the bit-field storage unit of prev (same PDB offset)."""
    return (m.bit_len is not None and prev is not None and prev.bit_len is not None
            and m.win_offset == prev.win_offset)


def split_alternatives(members, start):
    """Split union members into alternatives: a member at the union's start
    offset opens a new alternative; members further in continue the
    previous one (they belong to an anonymous struct)."""
    alts = []
    prev = None
    for m in members:
        if not alts or (m.win_offset <= start and not _bit_cont(m, prev)):
            alts.append([m])
        else:
            alts[-1].append(m)
        prev = m
    return alts


def group_members(members):
    """Find anonymous unions inside a struct from the PDB offsets: a member
    whose offset goes back into the space of earlier members starts another
    alternative of an anonymous union. Returns a list whose items are
    members or lists of alternatives."""
    items = []
    i, n = 0, len(members)
    while i < n:
        m = members[i]
        start = m.win_offset
        end = start + max(_win_size(m), 1)
        alts = [[m]]
        j = i + 1
        while j < n:
            mj, prev = members[j], members[j - 1]
            if _bit_cont(mj, prev):
                alts[-1].append(mj)
            elif mj.win_offset == start:
                alts.append([mj])
            elif start < mj.win_offset < end and len(alts) > 1:
                alts[-1].append(mj)
            elif start < mj.win_offset < end and mj.win_offset < prev.win_offset:
                alts[-1].append(mj)
            else:
                # does a later member come back to `start`? then mj is part
                # of the first alternative (an anonymous struct)
                back = next((k for k in range(j, n) if members[k].win_offset == start
                             and not _bit_cont(members[k], members[k - 1])), None)
                if back is not None and len(alts) == 1 and \
                        all(members[k].win_offset > start for k in range(j, back)):
                    alts[-1].append(mj)
                else:
                    break
            end = max(end, mj.win_offset + max(_win_size(mj), 1))
            j += 1
        if len(alts) == 1:
            items.extend(alts[0])
        else:
            items.append(alts)
        i = j
    return items


class _MsvcRef:
    """Lazy MSVC ABI instance used to recover array element counts."""
    abi = None

    def size_of(self, t):
        if _MsvcRef.abi is None:
            _MsvcRef.abi = Abi("msvc")
        if isinstance(t, Udt):
            return t.win_size
        return _MsvcRef.abi.size_of(t)


MSVC_REF = _MsvcRef()
