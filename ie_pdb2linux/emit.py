"""Write the Linux layouts: a JSON description (read by the Ghidra script)
and a C header with explicit offsets (for other tools and for reading)."""
import json
import re

from .elf import split_scope, strip_params

from .model import Prim, Pointer, MemberPointer, Array, Func, Enum, Udt

FORMAT_VERSION = 1


class Emitter:
    def __init__(self, conv, results, vtables=None, vt_demangled=None, linux_sizes=None,
                 linux_names=None):
        self.conv = conv
        self.abi = conv.linux
        self.results = results
        self.vtables = vtables or {}
        self.vt_dem = vt_demangled or {}
        self.linux_sizes = linux_sizes or {}
        self.names = {}       # Udt -> unique emitted name
        self.data_parts = {}  # Udt -> name of its "_data" (nvsize) variant
        self.linux_names = linux_names or {}  # spaceless name -> Linux demangled spelling
        self._assign_names()

    def _assign_names(self):
        seen = {}
        for r in self.results:
            u = r.udt
            n = u.name or "anon_%x" % u.ti
            if n.startswith("<unnamed-") or n.startswith("<anonymous") or n == "<unnamed-tag>":
                n = "anon_%x" % u.ti
            n = self.linux_names.get(n.replace(" ", ""), n)
            if n in seen:
                seen[n] += 1
                n = "%s_%d" % (n, seen[n])
            else:
                seen[n] = 0
            self.names[u] = n

    def tref(self, t):
        if isinstance(t, Prim):
            s, _ = self.abi.prim_size_align(t)
            if t.cat == "void":
                return {"k": "void"}
            return {"k": "prim", "n": t.name, "s": s,
                    "sign": t.cat in ("int", "long"), "float": t.cat in ("float", "ldouble"),
                    "bool": t.cat == "bool", "char": t.name in ("char", "wchar_t", "char16_t", "char32_t")}
        if isinstance(t, Pointer):
            return {"k": "ptr", "t": self.tref(t.target)}
        if isinstance(t, MemberPointer):
            return {"k": "bytes", "s": self.abi.layout(t).size, "n": "memberptr"}
        if isinstance(t, Array):
            self.abi.layout(t)
            return {"k": "arr", "c": t.count or 0, "t": self.tref(t.elem)}
        if isinstance(t, Func):
            return {"k": "func"}
        if isinstance(t, Enum):
            return {"k": "enum", "n": t.name, "s": self.abi.layout(t).size}
        if isinstance(t, Udt):
            if t.incomplete or t not in self.names:
                return {"k": "opaque", "n": t.name}
            d = {"k": "udt", "n": self.names[t]}
            if t.is_union:
                d["union"] = True
            return d
        return {"k": "void"}

    def _vtbl_name(self, u):
        key = u.name.replace(" ", "")
        for cls in self.vtables:
            if cls.replace(" ", "") == key:
                return cls
        return None

    def _slot_names(self, u, memo=None):
        """Name the Linux vtable slots of class u. Slots shared with the
        primary base keep the base's names (this also settles slots whose
        function was folded with an identical one of another class)."""
        memo = {} if memo is None else memo
        if id(u) in memo:
            return memo[id(u)]
        vt_cls = self._vtbl_name(u)
        if vt_cls is None:
            return None
        memo[id(u)] = None
        inherited = None
        nv = [b for b in u.bases if not b.virtual and isinstance(b.type, Udt)]
        prim = next((b.type for b in nv if self.abi.is_dynamic(b.type)), None)
        if prim is not None:
            inherited = self._slot_names(prim, memo)
        slots = []
        for i, sym in enumerate(self.vtables[vt_cls]):
            aliases = None
            if isinstance(sym, tuple):
                sym, aliases = sym
            if sym is None:
                slots.append({"name": "slot_%d" % i, "symbol": None})
                continue
            dem = self.vt_dem.get(sym, sym)
            short = self._short(sym)
            slot = {"name": short, "symbol": sym, "demangled": dem}
            if aliases:
                others = [a for a in aliases if a != sym]
                slot["folded_with"] = [self.vt_dem.get(a, a) for a in others]
                shorts = {self._short(a) for a in aliases}
                own = split_scope(strip_params(dem))[0].replace(" ", "") == vt_cls.replace(" ", "")
                if inherited and i < len(inherited) and not inherited[i]["name"].startswith("slot_"):
                    slot["name"] = inherited[i]["name"]
                elif len(shorts) == 1 or own:
                    pass
                else:
                    slot["name"] = "slot_%d" % i
            slots.append(slot)
        _dedupe([x["name"] for x in slots], slots)
        memo[id(u)] = slots
        return slots

    # ---- anonymous unions -------------------------------------------
    # Ghidra structures cannot hold overlapping fields, so the members of an
    # anonymous union (flattened in the PDB) are folded back into synthetic
    # types named "<Class>::anon_union_<off>" / "...::anon_struct_<n>".
    @staticmethod
    def _end(f):
        if "bits" in f:
            return f["off"] + (f["bit_off"] + f["bits"] + 7) // 8
        return f["off"] + max(f["size"], 1)

    def _fold(self, owner, fields, depth, base, types):
        """Struct fields at nesting `depth`; offsets made relative to base."""
        out = []
        i, n = 0, len(fields)
        while i < n:
            f = fields[i]
            g = f.get("_grp", ())
            if len(g) <= depth:
                d = dict(f, off=f["off"] - base)
                d.pop("_grp", None)
                out.append(d)
                i += 1
                continue
            gid = g[depth][0]
            j = i
            while j < n and len(fields[j].get("_grp", ())) > depth and \
                    fields[j]["_grp"][depth][0] == gid:
                j += 1
            group = fields[i:j]
            start = min(x["off"] for x in group)
            uname = "%s::anon_union_%x" % (owner, start - base)
            members = self._fold_alts(uname, group, depth, start, types)
            usize = max(self._end(x) for x in group) - start
            types.append({"name": uname, "cpp_name": uname, "kind": "union", "size": usize,
                          "align": 1, "fields": members, "synthetic": True})
            out.append({"name": "anon_union_%x" % (start - base), "off": start - base,
                        "size": usize, "type": {"k": "udt", "n": uname, "union": True}})
            i = j
        return out

    def _fold_alts(self, owner, fields, depth, start, types):
        """Union members: one per alternative of the group at `depth`."""
        alts = {}
        order = []
        for f in fields:
            g = f.get("_grp", ())
            k = g[depth][1] if len(g) > depth else len(order)
            if k not in alts:
                alts[k] = []
                order.append(k)
            alts[k].append(f)
        out = []
        for k in order:
            alt = alts[k]
            single = len(alt) == 1 and len(alt[0].get("_grp", ())) <= depth + 1 \
                and alt[0]["off"] == start
            if single:
                d = dict(alt[0], off=0)
                d.pop("_grp", None)
                out.append(d)
                continue
            sname = "%s::anon_struct_%d" % (owner, k)
            sfields = self._fold(sname, alt, depth + 1, start, types)
            ssize = max(self._end(x) for x in alt) - start
            types.append({"name": sname, "cpp_name": sname, "kind": "struct", "size": ssize,
                          "align": 1, "fields": sfields, "synthetic": True})
            out.append({"name": "anon_struct_%d" % k, "off": 0, "size": ssize,
                        "type": {"k": "udt", "n": sname}})
        return out

    def _short(self, sym):
        short = _method_name(self.vt_dem.get(sym, sym))
        if short == "dtor":
            return "dtor_deleting" if "D0E" in sym else "dtor"
        return short

    def to_json(self, meta):
        types = []
        vtbls = []
        for r in self.results:
            u = r.udt
            if u.incomplete:
                continue
            lay = r.linux
            name = self.names[u]
            fields = []
            vt_cls = self._vtbl_name(u)
            for f in lay.fields:
                if f.kind == "vptr":
                    t = {"k": "ptr", "t": {"k": "udt", "n": name + "_vtbl"}} if vt_cls else \
                        {"k": "ptr", "t": {"k": "void"}}
                    fields.append({"name": "__vftable", "off": f.offset, "size": 8, "type": t})
                elif f.kind in ("base", "vbase"):
                    if f.size == 0:
                        continue
                    bl = self.abi.layout(f.type)
                    tn = self.names.get(f.type, f.type.name)
                    if f.size < bl.size:
                        tn = tn + "_data"
                        self.data_parts[f.type] = tn
                    fields.append({"name": ("vbase_" if f.kind == "vbase" else "base_") +
                                   _ident(f.type.name),
                                   "off": f.offset, "size": f.size,
                                   "type": {"k": "udt", "n": tn}, "base": True})
                else:
                    d = {"name": f.name or "field_0x%x" % f.offset, "off": f.offset,
                         "size": f.size, "type": self.tref(f.type)}
                    if f.bit_len is not None:
                        d["bit_off"] = f.bit_offset - f.offset * 8
                        d["bits"] = f.bit_len
                    if f.grp:
                        d["_grp"] = f.grp
                    fields.append(d)
            if u.is_union:
                fields = self._fold_alts(name, fields, 0, 0, types)
            else:
                fields = self._fold(name, fields, 0, 0, types)
            entry = {"name": name, "cpp_name": u.name, "kind": "union" if u.is_union else "struct",
                     "size": lay.size, "align": lay.align, "fields": fields,
                     "windows_size": u.win_size}
            notes = list(r.notes)
            if not r.msvc_ok:
                notes.append("unverified: MSVC model did not reproduce the PDB (%s)" % r.msvc_issue)
            if r.pack:
                notes.append("#pragma pack(%d)" % r.pack)
            if r.forced_align:
                notes.append("explicit alignment %d" % r.forced_align)
            ls = self.linux_sizes.get(u.name.replace(" ", ""))
            if ls:
                from .cli import classify, fmt_seen, plausible
                ls = plausible(ls, lay.align)
            if ls:
                entry["binary_sizes"] = sorted(ls)
                c = classify(lay.size, ls)
                if c == "diff":
                    notes.append("MISMATCH: Linux binary allocates %s bytes" % fmt_seen(ls))
                elif c == "larger":
                    notes.append("binary allocates %s (derived class?)" % fmt_seen(ls))
            if notes:
                entry["notes"] = notes
            types.append(entry)
            if vt_cls:
                slots = self._slot_names(u)
                vtbls.append({"name": name + "_vtbl", "class": name, "slots": slots})
        # base "_data" variants (Itanium nvsize < sizeof: tail padding reused)
        by_name = {t["name"]: t for t in types}
        for u, tn in self.data_parts.items():
            src = by_name.get(self.names.get(u))
            if src is None:
                continue
            nv = self.abi.layout(u).nvsize
            types.append({"name": tn, "cpp_name": u.name + " (base subobject)", "kind": "struct",
                          "size": nv, "align": src["align"],
                          "fields": [f for f in src["fields"] if f["off"] + max(f["size"], 1) <= nv
                                     or ("bits" in f and f["off"] < nv)]})
        enums = [{"name": e.name, "size": self.abi.layout(e).size,
                  "values": [[n, v] for n, v in e.values]} for e in self.conv.model.enums]
        return {"format": FORMAT_VERSION, "meta": meta, "types": types, "enums": enums,
                "vtables": vtbls}

    def write_json(self, path, meta):
        doc = self.to_json(meta)
        with open(path, "w") as f:
            json.dump(doc, f, indent=1)
        return doc


def _method_name(dem):
    from .elf import strip_params, split_scope
    base = strip_params(dem)
    scope, last = split_scope(base)
    if last.startswith("~"):
        return "dtor"
    return last or dem


def _dedupe(names, slots):
    seen = {}
    for i, n in enumerate(names):
        if names.count(n) > 1:
            seen[n] = seen.get(n, 0) + 1
            slots[i]["name"] = "%s_%d" % (n, seen[n])


def _ident(n):
    return re.sub(r"[^A-Za-z0-9_]", "_", n)


# ---------------------------------------------------------------- C header
C_PRIMS = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t", 16: "unsigned __int128"}


def _cdecl(t, name):
    k = t["k"]
    if k == "void":
        return "void " + name
    if k == "prim":
        if t.get("float"):
            base = {4: "float", 8: "double", 16: "long double"}[t["s"]]
        elif t.get("bool"):
            base = "bool" if t["s"] == 1 else C_PRIMS[t["s"]]
        elif t["s"] == 1 and t["n"] == "char":
            base = "char"
        else:
            base = ("int%d_t" % (t["s"] * 8)) if t.get("sign") else C_PRIMS.get(t["s"], "uint8_t")
            if t["s"] == 16:
                base = "__int128" if t.get("sign") else "unsigned __int128"
        return base + " " + name
    if k == "ptr":
        inner = t["t"]
        if inner["k"] in ("func", "void", "opaque"):
            return "void *" + name
        if inner["k"] == "arr":
            return "void *" + name
        return _cdecl(inner, "*" + name)
    if k == "arr":
        return _cdecl(t["t"], "%s[%d]" % (name, t["c"]))
    if k == "enum":
        return "%s %s" % ({1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t"}.get(t["s"], "int32_t"), name)
    if k == "udt":
        return "%s %s %s" % ("union" if t.get("union") else "struct", _ident(t["n"]), name)
    if k == "bytes":
        return "uint8_t %s[%d]" % (name, t["s"])
    return "void *" + name


def write_header(doc, path):
    out = ["/* Generated by ie-pdb2linux. Linux x86-64 (Itanium ABI) layouts.",
           " * Every struct is packed with explicit padding so offsets are exact.",
           " * Bit-fields are emitted as raw storage with a comment. */",
           "#pragma once", "#include <stdint.h>", "#include <stdbool.h>", "#include <stddef.h>", ""]
    types = {t["name"]: t for t in doc["types"]}
    for t in doc["types"]:
        out.append("%s %s;" % (t["kind"], _ident(t["name"])))
    out.append("")
    emitted = set()

    def emit(t):
        if t["name"] in emitted:
            return
        emitted.add(t["name"])
        for f in t["fields"]:
            ft = f["type"]
            while ft["k"] == "arr":
                ft = ft["t"]
            if ft["k"] == "udt" and ft["n"] in types:
                emit(types[ft["n"]])
        out.append("/* %s, size 0x%x%s */" % (t["cpp_name"], t["size"],
                   "".join("; " + n for n in t.get("notes", []))))
        out.append("#pragma pack(push, 1)")
        out.append("%s %s {" % (t["kind"], _ident(t["name"])))
        if t["kind"] == "union":
            for f in t["fields"]:
                if "bits" in f:
                    out.append("    uint8_t %s_bits[%d]; /* bits %d..%d */" % (
                        _ident(f["name"]), f["size"], f["bit_off"], f["bit_off"] + f["bits"] - 1))
                else:
                    out.append("    %s;" % _cdecl(f["type"], _ident(f["name"])))
            out.append("    uint8_t _size[0x%x];" % t["size"])
        else:
            pos = 0
            used = set()
            items = []
            for f in t["fields"]:
                if "bits" in f:
                    b0 = (f["off"] * 8 + f["bit_off"]) // 8
                    b1 = (f["off"] * 8 + f["bit_off"] + f["bits"] + 7) // 8
                    items.append((b0, b1, f))
                else:
                    items.append((f["off"], f["off"] + f["size"], f))
            items.sort(key=lambda x: (x[0], x[1]))
            i = 0
            while i < len(items):
                b0, b1, f = items[i]
                if "bits" in f:
                    group = [f]
                    j = i + 1
                    while j < len(items) and "bits" in items[j][2] and items[j][0] < b1:
                        b1 = max(b1, items[j][1])
                        group.append(items[j][2])
                        j += 1
                    if b0 < pos:
                        b0 = pos
                    if b0 > pos:
                        out.append("    uint8_t _pad_%x[0x%x];" % (pos, b0 - pos))
                    desc = ", ".join("%s:%d@bit%d" % (g["name"], g["bits"],
                                     (g["off"] - b0) * 8 + g["bit_off"]) for g in group)
                    out.append("    uint8_t _bits_%x[%d]; /* 0x%x: %s */" % (b0, b1 - b0, b0, desc))
                    pos = b1
                    i = j
                    continue
                if b0 < pos:
                    i += 1
                    continue
                if b0 > pos:
                    out.append("    uint8_t _pad_%x[0x%x];" % (pos, b0 - pos))
                nm = _ident(f["name"])
                if nm in used:
                    nm = "%s_%x" % (nm, b0)
                used.add(nm)
                out.append("    %s; /* 0x%x */" % (_cdecl(f["type"], nm), b0))
                pos = b1
                i += 1
            if t["size"] > pos:
                out.append("    uint8_t _pad_%x[0x%x];" % (pos, t["size"] - pos))
        out.append("};")
        out.append("#pragma pack(pop)")
        out.append("_Static_assert(sizeof(%s %s) == 0x%x, \"size\");" % (
            t["kind"], _ident(t["name"]), t["size"]))
        out.append("")

    for t in doc["types"]:
        emit(t)
    with open(path, "w") as f:
        f.write("\n".join(out))
