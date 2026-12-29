#!/bin/sh
set -eux
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CLANG=${CLANG:-clang}
LLD=${LLD:-lld-link}
mkdir -p "$ROOT/build/obj" "$ROOT/bin"
rm -f "$ROOT/build/obj"/* "$ROOT/bin/SFTOSS32.EXE"
"$LLD" /dll /noentry /def:"$ROOT/build_support/KERNEL32.DEF" /out:"$ROOT/build/obj/dummy-kernel32.dll" /implib:"$ROOT/build/obj/kernel32.lib" /machine:x86
"$LLD" /dll /noentry /def:"$ROOT/build_support/MSVCRT.DEF" /out:"$ROOT/build/obj/dummy-msvcrt.dll" /implib:"$ROOT/build/obj/msvcrt.lib" /machine:x86
COMMON="--target=i686-pc-windows-msvc -x c -std=gnu11 -O2 -Wall -Wextra -Wpedantic -Werror -ffreestanding -fno-builtin -fno-stack-protector -march=i386 -mno-mmx -mno-sse -mno-sse2 -mfpmath=387 -Werror=date-time -mstack-probe-size=2147483647 -DSFT_NOCRT -D_WIN32_WINNT=0x0501 -DWINVER=0x0501"
"$CLANG" $COMMON -I"$ROOT/src" -fstack-usage -c "$ROOT/src/SFTOSS32.C" -o "$ROOT/build/obj/SFTOSS32.obj"
python3 "$ROOT/build_support/VALIDATE_STACK_USAGE.PY" "$ROOT/build/obj/SFTOSS32.su"
"$CLANG" $COMMON -I"$ROOT/src" -c "$ROOT/src/RUNTIME.C" -o "$ROOT/build/obj/RUNTIME.obj"
"$CLANG" --target=i686-pc-windows-msvc -c "$ROOT/src/KERNEL_THUNKS.S" -o "$ROOT/build/obj/KERNEL_THUNKS.obj"
"$LLD" /nologo /machine:x86 /subsystem:console,5.01 /osversion:5.1 /entry:mainCRTStartup /nodefaultlib /safeseh:no /dynamicbase /nxcompat /timestamp:0 /opt:ref /opt:icf /out:"$ROOT/bin/SFTOSS32.EXE" "$ROOT/build/obj/SFTOSS32.obj" "$ROOT/build/obj/RUNTIME.obj" "$ROOT/build/obj/KERNEL_THUNKS.obj" "$ROOT/build/obj/kernel32.lib" "$ROOT/build/obj/msvcrt.lib"
rm -f "$ROOT/build/obj/dummy-kernel32.dll" "$ROOT/build/obj/dummy-msvcrt.dll"
