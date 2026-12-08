#!/bin/sh
# Rebuild the test fixtures: a Windows PDB (clang-cl ABI, CodeView) and a
# Linux object (Itanium ABI, DWARF) from the same source.
set -e
cd "$(dirname "$0")"
for src in *.cpp; do
  b="${src%.cpp}"
  clang --target=x86_64-pc-windows-msvc -fms-compatibility -gcodeview -g -fstandalone-debug \
    -fno-exceptions -fno-rtti -c "$src" -o "/tmp/$b.obj"
  lld-link /debug /nodefaultlib /entry:main /subsystem:console /force:unresolved \
    "/out:/tmp/$b.exe" "/pdb:$b.pdb" "/tmp/$b.obj" >/dev/null 2>&1 || true
  clang++ --target=x86_64-linux-gnu -g -fstandalone-debug -fno-exceptions -fno-rtti \
    -c "$src" -o "${b}_linux.o"
done
