"""Ground-truth Linux layouts from DWARF (test helper, needs pyelftools)."""
from elftools.elf.elffile import ELFFile


def _name(die):
    a = die.attributes.get("DW_AT_name")
    return a.value.decode() if a else None


def _qualname(die):
    parts = []
    d = die
    while d is not None and d.tag != "DW_TAG_compile_unit":
        n = _name(d)
        if d.tag in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type",
                     "DW_TAG_namespace") and n:
            parts.append(n)
        d = d.get_parent()
    return "::".join(reversed(parts))


def load(path):
    out = {}
    with open(path, "rb") as f:
        elf = ELFFile(f)
        dw = elf.get_dwarf_info()
        for cu in dw.iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag not in ("DW_TAG_structure_type", "DW_TAG_class_type",
                                   "DW_TAG_union_type"):
                    continue
                if "DW_AT_declaration" in die.attributes or "DW_AT_byte_size" not in die.attributes:
                    continue
                name = _qualname(die)
                if not name:
                    continue
                info = {"size": die.attributes["DW_AT_byte_size"].value,
                        "members": {}, "bases": {}}
                for c in die.iter_children():
                    loc = c.attributes.get("DW_AT_data_member_location")
                    off = loc.value if loc and isinstance(loc.value, int) else 0
                    if c.tag == "DW_TAG_member":
                        if "DW_AT_external" in c.attributes or "DW_AT_declaration" in c.attributes:
                            continue
                        bit = c.attributes.get("DW_AT_data_bit_offset")
                        if bit is not None:
                            info["members"][_name(c)] = ("bit", bit.value)
                        else:
                            info["members"][_name(c)] = ("byte", off)
                    elif c.tag == "DW_TAG_inheritance":
                        t = dw.get_DIE_from_refaddr(c.attributes["DW_AT_type"].value + cu.cu_offset)
                        info["bases"][_qualname(t)] = off if loc and isinstance(loc.value, int) else None
                out.setdefault(name, info)
    return out
