# ie-pdb2linux

Linux type layouts for the Infinity Engine Enhanced Editions, made from the
official Windows debug symbols, for use in Ghidra.

Beamdog publishes full Windows PDB files for the 2.7.3 builds (types, class
layouts, line info) at <https://files.beamdog.com/> (`IE_2.7.3.0_Win64_debug.zip`).
The Linux binaries ship with C++ symbol names but without type information,
and their class layouts are *almost* the same as on Windows: a few bytes move
here and there because GCC/Clang (Itanium C++ ABI) and MSVC lay out classes
differently. Those small shifts are what make Windows layouts unreliable on
Linux.

`ie-pdb2linux` reads your PDB, rebuilds every class, struct and union with the
Linux x86-64 rules, checks the result against your own Linux binary, and
writes files that Ghidra (or any other tool) can load.

## Purpose and data policy

This tool exists for **interoperability**: writing mods, script extenders and
other programs that work with the Linux builds of the games, the same way
the Windows PDB already allows on Windows.

* The repository contains **no Beamdog data**: no game binary, no PDB, no
  generated layouts. Everyone downloads the official debug files and uses
  their own copy of the game.
* The outputs (`types.json`, `types.h`) are derived from Beamdog's files:
  keep them for your own use and do not redistribute them.
* The test fixtures in `tests/` are built from small source files written
  for this project.

## Requirements

* Python 3.8+ (standard library only)
* For the binary check: `c++filt` (binutils) or `llvm-cxxfilt`
* Ghidra 10.2 or later for the import script (uses only stable APIs)

## Usage

```sh
# 1. Get BaldurII.pdb (or Baldur.pdb / Icewind.pdb) from IE_2.7.3.0_Win64_debug.zip
# 2. Run the converter on it and on YOUR Linux game binary (same version, 2.7.3)
python3 -m ie_pdb2linux BaldurII.pdb --linux "/path/to/Baldur's Gate II Enhanced Edition/BaldursGateII" -o out
```

This writes:

| file | content |
|---|---|
| `out/types.json` | every struct/class/union with Linux offsets, enums, and the vtables read from your binary |
| `out/types.h` | the same layouts as a C header with explicit padding and size asserts |
| `out/offset-diff.txt` | per class, every member whose offset moves between Windows and Linux (handy when porting Windows offsets) |
| `out/report.txt` | what was checked: classes the model could not verify, size checks against the binary, types whose size changed |

Then in Ghidra:

1. Open your Linux binary and let auto-analysis run (demangler on).
2. Copy `ghidra_scripts/IEPdb2LinuxImport.java` to your `ghidra_scripts`
   folder (or add this repository's folder in the Script Manager).
3. Run **IEPdb2LinuxImport**, pick `out/types.json`.

Types go into categories that mirror the C++ namespaces (`CGameSprite` at the
root, `NS::Thing` in `/NS`), with the names spelled the way the Linux
demangler spells them, so Ghidra matches class structures to class
namespaces. Each class with a vtable gets a `<Class>_vtbl` structure built
from the real Linux vtable (slot order and functions), and its `__vftable`
field points to it.

## How it works

1. **PDB reader** (`msf.py`, `tpi.py`): reads the MSF container and the
   CodeView type records (TPI stream). No external library.
2. **Model check** (`layout.py`, `convert.py`): the MSVC x64 layout rules are
   applied to every class and compared with the offsets stored in the PDB.
   This proves the model understands each class, and reveals what the PDB
   does not store directly: `#pragma pack` values and explicit alignment.
   Classes the model cannot reproduce are listed as *unverified*.
3. **Linux layout**: the same classes are laid out with the Itanium C++ ABI
   rules used by GCC and Clang:
   * tail padding of non-POD base classes is reused (the main source of the
     small Windows/Linux shifts);
   * bit-fields are packed across declared types;
   * no vbptr; virtual bases go after the non-virtual part;
   * member function pointers are 16 bytes, `wchar_t` is 4 bytes;
   * MSVC STL containers become opaque blobs with the libstdc++ size.
   Base subobjects that are shorter than their class (reused tail padding)
   are emitted as `<Class>_data` structures.
4. **Binary check** (`elf.py`): in your Linux binary, every
   `mov $SIZE,%edi; call operator new` followed by a constructor call (or an
   inlined constructor's vtable store) gives the real size of a class. The
   report compares those sizes with the computed layouts. The binary check
   also decides the size of C `long` (8 under LP64; an engine that maps its
   Win32 integer types to 32-bit keeps 4).

## Limits

* MSVC writes `long double` as `double` in the PDB, so a `long double` member
  cannot be told apart (it is 16 bytes on Linux).
* Code that differs between the Windows and Linux builds (`#ifdef _WIN32`,
  Windows-only members, platform types) is not visible in the Windows PDB.
  The binary check is there to catch it: read `report.txt`.
* Third-party SDK structures can use different packing per platform
  (Steamworks callbacks are packed differently on Windows and Linux); those
  come out as *unverified* or follow the Windows packing.
* Only the sizes of classes allocated with `operator new` can be checked
  against the binary; member offsets inside them follow from the ABI rules.

## Results on BG2EE 2.7.3

With the official `BaldurII.pdb` and the retail Linux `BaldursGateII`
(build-id `4247821a…`, the same build as the debug zip):

* 8,609 classes/structs/unions read in about 3 seconds; the MSVC model
  reproduces the PDB for all but 43 of them (Windows SDK, Steamworks and a
  few library types);
* all 330 class sizes that can be read from the binary match
  (`long` detected as 4 bytes: the engine's Win32 integer types stay 32-bit);
* e.g. `CDerivedStats` 0xca8 → 0xca0, `CGameSprite` 0x5388 → 0x5370;
* Ghidra 12.2: 11,513 types imported with no warning, and member functions
  get the right `this` type.

## Tests

```sh
tests/fixtures/build.sh     # optional: rebuild fixtures (needs clang + lld)
python3 tests/test_layouts.py   # compares with real Linux layouts (DWARF, needs pyelftools)
tests/run_e2e.sh            # PDB + Linux executable, checks sizes against operator new
```

The fixtures compile the same C++ source twice: for Windows with clang-cl
(CodeView PDB) and for Linux with clang (DWARF). The DWARF layouts are the
ground truth the tool must reproduce from the PDB alone.

## License

MIT, see `LICENSE`.
