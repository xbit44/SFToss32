#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NM=${NM:-nm}
OBJDUMP=${OBJDUMP:-llvm-objdump}

required='DeleteFileA@4 ExitProcess@4 GetCommandLineA@0 GetCurrentProcessId@0 GetFileAttributesA@4 GetModuleFileNameA@12 SetConsoleCtrlHandler@8 Sleep@4'
for sym in $required; do
    "$NM" "$ROOT/build/obj/KERNEL_THUNKS.obj" | grep -F " T _$sym" >/dev/null || {
        echo "NO-GO: missing stdcall thunk _$sym"; exit 1;
    }
done

for name in DeleteFileA ExitProcess GetCommandLineA GetCurrentProcessId GetFileAttributesA GetModuleFileNameA SetConsoleCtrlHandler Sleep; do
    "$OBJDUMP" -p "$ROOT/bin/SFTOSS32.EXE" | grep -E "^[[:space:]]+[0-9]+[[:space:]]+$name$" >/dev/null || {
        echo "NO-GO: final PE does not import undecorated KERNEL32 name $name"; exit 1;
    }
done

echo "PASS: decorated i386 stdcall thunks link to undecorated KERNEL32 imports"
