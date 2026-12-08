"""ie-pdb2linux command line.

    python3 -m ie_pdb2linux BaldurII.pdb --linux BaldursGateII -o out/

Reads your own copy of the official Windows PDB, rebuilds every class,
struct and union with the Linux x86-64 (Itanium C++ ABI) layout rules,
optionally checks the result against your own Linux game binary, and
writes:
    out/types.json      layouts + enums + Linux vtables (for the Ghidra script)
    out/types.h         C header with explicit offsets
    out/report.txt      what was checked, what could not be verified
"""
import argparse
import hashlib
import os
import sys
import time

from . import __version__
from .msf import MsfFile, pdb_info
from .tpi import TypeStream
from .model import Model
from .convert import Converter
from .emit import Emitter, write_header


def plausible(seen, align):
    """Drop sizes that cannot be a sizeof of this class (not a multiple of
    its alignment): the mov before operator new then belonged to another
    allocation."""
    return {sz: k for sz, k in seen.items() if align <= 1 or sz % align == 0}


def classify(computed, seen):
    """seen: {size: "vtable"|"ctor"} from the binary.
    ok: computed size observed. larger: only larger sizes, all from
    constructor calls (likely a derived class with an inlined constructor
    calling this base constructor). diff: anything else."""
    if computed in seen:
        return "ok"
    if all(k == "ctor" and sz > computed for sz, k in seen.items()):
        return "larger"
    return "diff"


def fmt_seen(seen):
    return ", ".join("%d%s" % (sz, "" if k == "vtable" else " (ctor call)")
                     for sz, k in sorted(seen.items()))


def build_id(elf):
    sec = elf.by_name.get(".note.gnu.build-id")
    if sec is None:
        return None
    d = elf.data[sec.offset:sec.offset + sec.size]
    namesz, descsz = int.from_bytes(d[0:4], "little"), int.from_bytes(d[4:8], "little")
    off = 12 + (namesz + 3) // 4 * 4
    return d[off:off + descsz].hex()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ie-pdb2linux", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pdb", help="Windows PDB (e.g. BaldurII.pdb from Beamdog's debug files)")
    ap.add_argument("--linux", metavar="ELF", help="your Linux game binary, to verify sizes and read vtables")
    ap.add_argument("-o", "--out", default="out", help="output folder (default: out)")
    ap.add_argument("--long-size", type=int, choices=(4, 8), default=None,
                    help="size of C 'long' on Linux (default: auto with --linux, else 8)")
    ap.add_argument("--wchar-size", type=int, choices=(2, 4), default=4)
    ap.add_argument("--keep-std", action="store_true",
                    help="do not replace MSVC STL types by opaque libstdc++-sized blobs")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    t0 = time.time()
    data = open(a.pdb, "rb").read()
    msf = MsfFile(data)
    ver, sig, age, guid = pdb_info(msf)
    ts = TypeStream(msf.stream(2))
    model = Model(ts)
    print("PDB %s age %d: %d type records, %d classes/structs/unions, %d enums" % (
        guid, age, len(ts.records), len(model.udts), len(model.enums)))

    linux = None
    ctors = sizes = None
    vts, vdem = {}, {}
    if a.linux:
        from .elf import LinuxBinary
        linux = LinuxBinary(a.linux)
        print("Linux binary: %d function symbols" % len(linux.funcs))
        ctors = linux.ctor_classes()
        sizes = {k.replace(" ", ""): v for k, v in linux.new_sizes(ctors).items()}
        print("  %d constructors, %d classes with a size seen at 'operator new'" % (
            len(ctors), len(sizes)))

    def run(long_size):
        conv = Converter(model, long_size=long_size, wchar_size=a.wchar_size,
                         opaque_std=not a.keep_std)
        return conv, conv.run()

    def score(results):
        ok = bad = 0
        for r in results:
            s = sizes.get(r.udt.name.replace(" ", "")) if sizes else None
            s = plausible(s, r.linux.align) if s else None
            if s:
                c = classify(r.linux.size, s)
                if c == "ok":
                    ok += 1
                elif c == "diff":
                    bad += 1
        return ok, bad

    long_size = a.long_size
    if long_size is None and sizes:
        best = None
        for ls in (8, 4):
            conv, results = run(ls)
            sc = score(results)
            print("  long=%d bytes: %d sizes match, %d differ" % (ls, sc[0], sc[1]))
            if best is None or sc[0] > best[1][0]:
                best = (ls, sc, conv, results)
        long_size, _, conv, results = best
        print("  -> using long=%d" % long_size)
    else:
        long_size = long_size or 8
        conv, results = run(long_size)

    if linux is not None:
        wanted = {r.udt.name.replace(" ", "") for r in results}
        vts, vdem = linux.vtables(wanted)
        print("  %d vtables read from the Linux binary" % len(vts))

    os.makedirs(a.out, exist_ok=True)
    meta = {"tool": "ie-pdb2linux", "version": __version__,
            "pdb": {"file": os.path.basename(a.pdb), "guid": guid, "age": age,
                    "sha256": hashlib.sha256(data).hexdigest()},
            "abi": "x86_64 System V / Itanium C++",
            "long_size": long_size, "wchar_size": a.wchar_size}
    if linux is not None:
        meta["linux"] = {"file": os.path.basename(a.linux), "build_id": build_id(linux.elf)}
    lnames = {}
    if linux is not None:
        for n in list(ctors.values()) + list(vts.keys()):
            lnames.setdefault(n.replace(" ", ""), n)
    em = Emitter(conv, results, vts, vdem, sizes, lnames)
    doc = em.write_json(os.path.join(a.out, "types.json"), meta)
    write_header(doc, os.path.join(a.out, "types.h"))
    write_report(os.path.join(a.out, "report.txt"), meta, results, sizes, ts, model)
    write_offset_diff(os.path.join(a.out, "offset-diff.txt"), results)
    unverified = sum(1 for r in results if not r.msvc_ok and not r.udt.incomplete
                     and not r.udt.name.startswith("$"))
    print("Wrote %s/types.json, types.h, report.txt, offset-diff.txt (%d types, %d unverified) in %.1fs" % (
        a.out, len(doc["types"]), unverified, time.time() - t0))
    if sizes:
        ok, bad = score(results)
        print("Check against the Linux binary: %d sizes match, %d differ (see report.txt)" % (ok, bad))
    return 0


def write_offset_diff(path, results):
    """Per class, every member whose offset differs between Windows and Linux."""
    L = ["# Members whose offset differs between Windows (PDB) and Linux (computed)",
         "# class: member  windows_offset -> linux_offset  (delta)", ""]
    n = 0
    for r in results:
        u = r.udt
        if u.incomplete or u.is_union:
            continue
        mem = [f for f in r.linux.fields if f.kind == "member"]
        rows = []
        for f, m in zip(mem, u.members):
            if f.offset != m.win_offset and m.bit_len is None:
                rows.append("    %-40s 0x%-6x -> 0x%-6x (%+d)" % (
                    m.name, m.win_offset, f.offset, f.offset - m.win_offset))
        if rows or r.linux.size != u.win_size:
            n += 1
            L.append("%s  size 0x%x -> 0x%x%s" % (u.name, u.win_size, r.linux.size,
                     "" if r.msvc_ok else "  [unverified]"))
            L.extend(rows)
    L.insert(2, "# %d classes" % n)
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


def write_report(path, meta, results, sizes, ts, model):
    L = []
    L.append("ie-pdb2linux %s report" % meta["version"])
    L.append("PDB %s age %d sha256 %s" % (meta["pdb"]["guid"], meta["pdb"]["age"], meta["pdb"]["sha256"]))
    if "linux" in meta:
        L.append("Linux binary %s build-id %s" % (meta["linux"]["file"], meta["linux"]["build_id"]))
    L.append("long=%d wchar_t=%d" % (meta["long_size"], meta["wchar_size"]))
    L.append("")
    if ts.unparsed:
        L.append("Type records that could not be parsed: %d" % len(ts.unparsed))
        for ti, (k, e) in list(ts.unparsed.items())[:20]:
            L.append("  0x%x leaf 0x%x: %s" % (ti, k, e))
        L.append("")
    bad = [r for r in results if not r.msvc_ok and not r.udt.incomplete
           and not r.udt.name.startswith("$")]   # compiler-generated RTTI helpers
    L.append("Classes where the MSVC model does not reproduce the PDB (Linux layout unverified): %d"
             % len(bad))
    for r in bad:
        L.append("  %s: %s" % (r.udt.name, r.msvc_issue))
    L.append("")
    if sizes:
        groups = {"ok": [], "diff": [], "larger": []}
        for r in results:
            s = sizes.get(r.udt.name.replace(" ", ""))
            s = plausible(s, r.linux.align) if s else None
            if s:
                groups[classify(r.linux.size, s)].append((r, s))
        L.append("Linux binary check (sizes passed to operator new): %d match, %d differ, "
                 "%d only seen larger through a constructor call" % (
                     len(groups["ok"]), len(groups["diff"]), len(groups["larger"])))
        for r, s in groups["diff"]:
            L.append("  DIFF %s: computed %d (0x%x), binary %s, Windows %d%s" % (
                r.udt.name, r.linux.size, r.linux.size, fmt_seen(s), r.udt.win_size,
                "" if r.msvc_ok else " [unverified]"))
        for r, s in groups["larger"]:
            L.append("  larger? %s: computed %d, binary %s (a derived class whose constructor "
                     "was inlined, or Linux-only members)" % (r.udt.name, r.linux.size, fmt_seen(s)))
        for r, s in groups["ok"]:
            L.append("  ok   %s: %d" % (r.udt.name, r.linux.size))
        L.append("")
    changed = [r for r in results if not r.udt.incomplete and r.linux.size != r.udt.win_size]
    L.append("Types whose size differs between Windows and Linux: %d" % len(changed))
    for r in changed:
        L.append("  %s: Windows %d (0x%x) -> Linux %d (0x%x)" % (
            r.udt.name, r.udt.win_size, r.udt.win_size, r.linux.size, r.linux.size))
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


if __name__ == "__main__":
    sys.exit(main())
