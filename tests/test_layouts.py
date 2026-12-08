"""Compare the tool's Linux layouts with the real Linux (DWARF) layouts of
the same source. Run: python3 tests/test_layouts.py [fixture-name ...]"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from ie_pdb2linux.msf import MsfFile           # noqa: E402
from ie_pdb2linux.tpi import TypeStream        # noqa: E402
from ie_pdb2linux.model import Model           # noqa: E402
from ie_pdb2linux.convert import Converter     # noqa: E402
import dwarf_truth                             # noqa: E402


# Known limits: MSVC emits long double as plain double, so the PDB cannot
# tell them apart (Linux long double is 16 bytes).
EXPECTED_FAIL = {"WithLD"}


def norm(n):
    return n.replace(" ", "")


def check(name, verbose=False):
    fx = os.path.join(HERE, "fixtures")
    m = Model(TypeStream(MsfFile(open(os.path.join(fx, name + ".pdb"), "rb").read()).stream(2)))
    results = Converter(m, opaque_std=False).run()
    truth = {norm(k): v for k, v in dwarf_truth.load(os.path.join(fx, name + "_linux.o")).items()}
    fails = 0
    checked = 0
    for r in results:
        u = r.udt
        t = truth.get(norm(u.name))
        if t is None:
            continue
        checked += 1
        errs = []
        if not r.msvc_ok:
            errs.append("msvc model: %s" % r.msvc_issue)
        if r.linux.size != t["size"]:
            errs.append("size %d != %d" % (r.linux.size, t["size"]))
        for f in r.linux.fields:
            if f.kind == "member" and f.name in t["members"]:
                kind, v = t["members"][f.name]
                got = f.bit_offset if kind == "bit" and f.bit_len is not None else f.offset
                if kind == "bit" and f.bit_len is None:
                    got = f.offset * 8
                if got != v:
                    errs.append("%s %s %d != %d" % (f.name, kind, got, v))
            elif f.kind == "base" and norm(f.name) in {norm(k) for k in t["bases"]}:
                want = {norm(k): v for k, v in t["bases"].items()}[norm(f.name)]
                if want is not None and want != f.offset:
                    errs.append("base %s %d != %d" % (f.name, f.offset, want))
        if errs and u.name in EXPECTED_FAIL:
            print("xfail %-27s %s" % (u.name, "; ".join(errs)))
        elif errs:
            fails += 1
            print("FAIL %-28s %s" % (u.name, "; ".join(errs)))
        elif verbose:
            print("ok   %-28s size %d" % (u.name, r.linux.size))
    print("%s: %d types checked, %d failed" % (name, checked, fails))
    return fails


if __name__ == "__main__":
    names = sys.argv[1:] or sorted(f[:-4] for f in os.listdir(os.path.join(HERE, "fixtures"))
                                   if f.endswith(".pdb"))
    v = os.environ.get("VERBOSE") == "1"
    total = sum(check(n, v) for n in names)
    sys.exit(1 if total else 0)
