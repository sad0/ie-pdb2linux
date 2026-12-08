#!/bin/sh
# Build the end-to-end fixture (Windows PDB + Linux executables at -O0/-O2)
# and check that every size seen at operator new matches the computed layout.
set -e
cd "$(dirname "$0")/e2e"
tmp=$(mktemp -d)
clang --target=x86_64-pc-windows-msvc -fms-compatibility -gcodeview -g -fstandalone-debug \
  -fno-exceptions -fno-rtti -c e2e.cpp -o "$tmp/e2e.obj"
lld-link /debug /nodefaultlib /entry:main /subsystem:console /force:unresolved \
  "/out:$tmp/e2e.exe" "/pdb:$tmp/e2e.pdb" "$tmp/e2e.obj" >/dev/null 2>&1 || true
cd ../..
fail=0
for opt in -O0 -O2; do
  g++ $opt -fno-rtti tests/e2e/e2e.cpp -o "$tmp/e2e_linux"
  out=$(python3 -m ie_pdb2linux "$tmp/e2e.pdb" --linux "$tmp/e2e_linux" -o "$tmp/out")
  echo "$out" | tail -1
  echo "$out" | grep -q "6 sizes match, 0 differ" || fail=1
  echo "#include \"types.h\"" | gcc -fsyntax-only -I "$tmp/out" -x c - || fail=1
done
rm -rf "$tmp"
[ $fail = 0 ] && echo "e2e: OK" || { echo "e2e: FAILED"; exit 1; }
