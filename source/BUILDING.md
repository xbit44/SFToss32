# Building SFToss32 v1.07 Beta 2

## Release toolchain

The release was cross-compiled on Ubuntu 20.04 x86-64 in WSL with the
[LLVM Ubuntu packages](https://apt.llvm.org/) for focal.

| Tool | Release build or test version |
| --- | --- |
| Clang, LLD and llvm-objdump | 17.0.6, revision `6009708b4367` |
| Package revision | `1:17.0.6~++20231208085846+6009708b4367-1~exp1~20231208085949.74` |
| Host GCC | 9.4.0 with ASan and UBSan |
| Python | 3.8.10 for host tests, 3.12.14 for Windows tests |
| Host zlib | Ubuntu 1.2.11 development files |

Use a POSIX shell, Python 3, nm, sha256sum, awk, grep and the tools above.
The Win32 build needs no system Windows SDK. Put the LLVM tools on PATH as
`clang`, `lld-link` and `llvm-objdump`, or set `CLANG`, `LLD` and `OBJDUMP`
to their executable paths. The thunk test also accepts `NM`.

## Build and verify

Extract the full release into a dedicated directory, or clone the repository.
Run these commands from its root in a clean build directory tree.

```sh
cd source
sh tests/run_all.sh
```

The scripts regenerate files under `source/build` and `source/bin`.
For a build with only the stack check, run `sh build.sh` in `source`.
The output is `source/bin/SFTOSS32.EXE`. The full suite checks the reference
hash. A different compiler revision may change that hash.

## Win32 target

- PE32/i386 console, OS and subsystem 5.01
- Clang target `i686-pc-windows-msvc`, GNU C11 and warnings as errors
- No MMX, SSE or SSE2. The static stack-frame limit is 3072 bytes.
- Project startup and Win32 thunks, KERNEL32.DLL and MSVCRT.DLL imports
- Built-in raw-DEFLATE decoder in `src/RUNTIME.C`. Host zlib is test-only.

## Expected output

```text
Size in bytes   68608
SHA-256         d11d9547d1da93516b00d69518f10c001e06ef4fba2f252306f2b566d643759d
```

Follow [the Windows test instructions](tests/README.md) on the actual EXE.
Matching headers and checksums alone do not establish XP compatibility.
