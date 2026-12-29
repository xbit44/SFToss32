# SPITFIRE Native Win32 Build Standard

**Filename:** `SPITFIRE_WIN32_BUILD_STANDARD.md`  
**Created from:** the exact SFPACK32 artifacts, source, build scripts, reports, and release archives preserved in this thread  
**Primary artifact date:** 2026-07-25  
**Purpose:** prevent Windows loader, runtime, architecture, API, build-layout, and packaging regressions when updating native 32-bit Spitfire utilities.

## Evidence labels used in this document

- **CONFIRMED ARTIFACT FACT** - read directly from a preserved source file, script, executable, report, hash manifest, or ZIP in this thread.
- **TESTED FACT** - the exact named executable was actually launched or exercised on the named Windows system.
- **ASSUMPTION / NOT PROVEN** - plausible or intended, but not demonstrated by the preserved evidence.
- **RECOMMENDATION / REQUIRED GO GATE** - a rule for future builds; it is not represented as a historical fact unless separately labeled.

## Authoritative baselines and an important limitation

There is no single preserved SFPACK32 executable in this thread that was proven on all three requested operating systems.

The two relevant exact baselines are:

1. **SFPACK32 v0.5.4-m3**
   - Exact EXE: `SFPACK32_v0.5.4-m3.EXE`
   - Size: `103936` bytes
   - SHA-256: `54fb1ffdbb058f7b524b04eafea256d578c8219ea534d1e9bdfcca3ac3dab6e7`
   - Exact package: `SFPACK32_v0.5.4-m3_XP32_LAB_TEST.zip`
   - Package SHA-256: `7149dc702cfc549d2e4684a38e988d9fbb46398e12e8d9b441f2fa88194f2271`
   - **TESTED FACT:** launched and exercised on the isolated Windows XP SP2 32-bit Spitfire lab, including help paging, shared-lock behavior, a real write, verified backup, staged commit, post-write verification, clean post-write dry run, and no-op repeat.

2. **SFPACK32 v0.6.0-beta1**
   - Exact EXE: `SFPACK32_v0.6.0-beta1.EXE`
   - Size: `103936` bytes
   - SHA-256: `7a929f23101947e1c4a206b12ba54ea799e89ce263f5d2541b0015afccce0b2e`
   - Exact package: `SFPACK32_v0.6.0-beta1_CLOSED_BETA.zip`
   - Package SHA-256: `fc503d58b39d9efbecbe67ecff79070ccb5db88aae125d0f47b9b1a0538e12b5`
   - **TESTED FACT:** launched on the production 32-bit Windows 7 Spitfire system and completed `/ALL /DRYRUN` and `/ALL /DRYRUN /V`; both reports matched.
   - **NOT PROVEN:** the preserved report does not itself state Service Pack 1. Do not upgrade this to "Windows 7 SP1 passed" without a new explicit OS-version capture.
   - **NOT PROVEN:** the exact 0.6.0-beta1 EXE was not shown running on XP in the preserved evidence. Its XP claim was inherited from 0.5.4-m3 and static equivalence, which is not the same as a real loader test.

`SFPACK32_v0.6.1-beta2.EXE` is not the compatibility baseline for this document. It had not completed the same field-validation cycle in this thread. Later failing EXEs mentioned from another thread are also outside this artifact set and are not diagnosed here.

# 1. Proven operating-system compatibility

## Windows XP SP2 32-bit

**TESTED FACT - PASS for exact v0.5.4-m3.**

Preserved evidence:

- `SFPACK32_REPORT(14).TXT`
- Report SHA-256: `d5d2321b8cb19b5d26fc8b624c7962eca26d31c1180e8f110269de277805dfc7`
- Exact version in report: `0.5.4-m3`
- Real test sequence included:

```bat
SFPACK32.EXE /CONF2 /DRYRUN
SFPACK32.EXE /CONF2 /WRITE /LAB
SFPACK32.EXE /CONF2 /DRYRUN
SFPACK32.EXE /CONF2 /WRITE /LAB
```

Observed results:

- first dry run found one deleted message;
- first write created and verified a timestamped backup;
- staged build and verification passed;
- commit completed;
- post-write verification passed;
- the shared `SFTOSS.BSY` lock was released;
- the following dry run found no changes;
- the repeated write performed no write and created no unnecessary backup;
- `/?` and `/HELP` were also field-tested with paging on XP.

**Compatibility conclusion:** v0.5.4-m3 is the exact XP SP2 loader-and-write-proven binary in this thread.

## Windows 7 32-bit

**TESTED FACT - PASS for exact v0.6.0-beta1 on the production Windows 7 32-bit Spitfire system.**

Preserved evidence:

- `SFPACK32_REPORT(15).TXT`
- Report SHA-256: `59c76fc623613b6c959048a8ae93bdad78ff3f19444d9285f0f955eea478474a`
- Exact version in report: `0.6.0-beta1`
- Commands:

```bat
SFPACK32 /ALL /DRYRUN
SFPACK32 /ALL /DRYRUN /V
```

Both runs reported the same totals:

- 9 conferences scanned;
- 2 needing action;
- 7 deleted messages;
- 1 retained reply link to clear;
- PTR/IDX `949 -> 942`;
- DAT `11273 -> 11265`;
- 2928 estimated bytes reclaimed;
- 0 DANGER records;
- 0 validation errors;
- lock acquired and released.

**Service-pack honesty:** Windows 7 SP1 was the intended target, but the preserved SFPACK32 report does not print `winver` output. Mark the exact service-pack level as **not captured** unless a new screenshot or command transcript proves it.

## Windows 10 32-bit

**NOT PROVEN for SFPACK32 in this thread.**

Windows 10 32-bit was an intended compatibility target and the user operates a separate Windows 10 32-bit BBS environment, but no preserved SFPACK32 report or loader transcript proves that either exact baseline EXE was launched there.

**Required future test:** copy the exact release candidate to Windows 10 32-bit, run the mandatory loader/help/read-only sequence, record `winver`, and retain the report and EXE hash.

## Intended compatibility versus tested compatibility

| System | Intended | Exact binary actually tested | Status |
|---|---:|---|---|
| Windows XP SP2 32-bit | Yes | `0.5.4-m3` | PASS |
| Windows 7 32-bit | Yes | `0.6.0-beta1` | PASS |
| Windows 7 SP1 32-bit | Yes | Service-pack level not captured in preserved report | NOT FULLY PROVEN |
| Windows 10 32-bit | Yes | None preserved | NOT TESTED |

**Required rule:** PE inspection, subsystem `5.01`, and an XP-compatible import list are necessary but never sufficient to claim an OS passed.

# 2. Exact toolchain

## Release compiler and linker

**CONFIRMED ARTIFACT FACT:** the shipped `BUILD_INFO.TXT` records:

- Compiler: `clang-cl 17.0.0`
- Linker: `LLD 17.0.0`
- Windows target: `i686-pc-windows-msvc`
- Build type: cross-compiled from a 64-bit Linux host to 32-bit Windows PE/COFF
- C runtime: none
- Default libraries: disabled
- Runtime DLLs: `KERNEL32.DLL` only

The shipped script hard-codes these tool paths unless environment variables override them:

```text
/usr/local/swift/usr/bin/clang-cl
/usr/local/swift/usr/bin/lld-link
```

## Literal tool output captured from the same tool paths

Command:

```sh
/usr/local/swift/usr/bin/clang-cl --version
```

Output:

```text
clang version 17.0.0 (https://github.com/swiftlang/llvm-project.git 10999b6d034fe318f3d56c83bddb6572593a8bb0)
Target: x86_64-pc-windows-msvc
Thread model: posix
InstalledDir: /usr/local/swift/usr/bin
```

The `Target:` line above is the compiler driver's host/default target. The release command explicitly overrides it. The effective release target was verified with:

```sh
/usr/local/swift/usr/bin/clang --target=i686-pc-windows-msvc -dumpmachine
```

Output:

```text
i686-pc-windows-msvc
```

Command:

```sh
/usr/local/swift/usr/bin/lld-link --version
```

Output:

```text
LLD 17.0.0 (https://github.com/swiftlang/llvm-project.git 10999b6d034fe318f3d56c83bddb6572593a8bb0)
```

Build-time Python command:

```sh
python3 --version
```

Output captured during this verification:

```text
Python 3.13.5
```

Host-regression compiler:

```sh
cc --version
cc -dumpmachine
```

Output:

```text
cc (Debian 14.2.0-19) 14.2.0
x86_64-linux-gnu
```

## Build host

The release package did not preserve a dedicated original-host transcript. A clean rebuild in the same assistant build environment used:

```text
Debian GNU/Linux 13 (trixie)
x86_64
Linux kernel 6.12.13
```

**CONFIRMED REBUILD FACT:** exact shipped source and scripts reproduced the release binary byte-for-byte after normalizing only the PE COFF `TimeDateStamp` field.

**Honesty rule:** retain `uname -a`, `/etc/os-release`, tool versions, and tool hashes in every future release so the original build host is no longer inferred from a later verification.

## Tool binary hashes captured during verification

```text
aa7389d9766be7e61df76cf094ac4f1861fd067e12908d1e9fd5cd7eb2a078f4  /usr/local/swift/usr/bin/clang-cl
5a87fb0aa6b15f972f76a51419ac5d1de8c7807e1a0fdd8dfba900f7d61bbbdd  /usr/local/swift/usr/bin/lld-link
4703a3d15898c0b5d81c3f939e93bdd8ca6116342093fb160ab1e01860dd7d8b  /opt/pyvenv/bin/python3
a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f  /usr/bin/x86_64-linux-gnu-gcc-14
```

## C runtime and dependencies

- **C runtime used:** none.
- **Startup:** project-defined `mainCRTStartup`.
- **Linking:** `/nodefaultlib`.
- **Third-party runtime libraries:** none.
- **Static libraries:** only a generated COFF import library for `KERNEL32.DLL`; it contributes import metadata, not a bundled Windows DLL implementation.
- **Dynamic dependency:** the target system's `KERNEL32.DLL`.
- **.NET:** none.
- **PowerShell:** none.
- **Visual C++ Redistributable:** none.
- **UCRT/MSVCRT:** none.
- **Registry or installer dependency:** none.

No zlib or other third-party source archive was used by this project.

Build-helper artifact hashes for v0.6.0-beta1:

```text
f114bdaec5b0e542710c68ac26d7e3e114cfb35a4b7eae1b47627b29f63496d1  SOURCE/fix-import-names.py
c7459d0948af86d1deb0a49d5cc636f675848d3135af12f03c0319d3bece9418  SOURCE/kernel32.def
365ad1da0e590677fd5e654766b5c949302df89a19193d2a0e5520f4bdccf5dc  SOURCE/build-win32.sh
ce0b85e1639882aa29b6786212d2999dad0c7a523018c2e39f795cc0ba4a4ce3  SOURCE/build-win32-clang.bat
758c9713d7e1f9bede86754142bc1be60d3541c4e12537d6fe60bbafdba8eb04  SOURCE/build-host.sh
```

# 3. Exact build commands

## Exact shipped Unix build script

The successful command sequence was shipped as follows:

```sh
#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)
CLANG=${CLANG:-/usr/local/swift/usr/bin/clang-cl}
LLD=${LLD:-/usr/local/swift/usr/bin/lld-link}
mkdir -p "$ROOT/bin" "$ROOT/build/obj"
"$LLD" /dll /noentry /def:"$HERE/kernel32.def" /out:"$ROOT/build/obj/dummy-kernel32.dll" /implib:"$ROOT/build/obj/kernel32.lib" /machine:x86
python3 "$HERE/fix-import-names.py" "$ROOT/build/obj/kernel32.lib"
"$CLANG" --target=i686-pc-windows-msvc /nologo /c /TC /O2 /GS- /Gs9999999 /W4 /WX /D_WIN32 /DWIN32 /D_WIN32_WINNT=0x0501 /clang:-fno-builtin /Fo"$ROOT/build/obj/sfpack32.obj" "$ROOT/src/sfpack32.c"
"$LLD" /nologo /machine:x86 /subsystem:console,5.01 /entry:mainCRTStartup /nodefaultlib /opt:ref /opt:icf /out:"$ROOT/bin/SFPACK32.EXE" "$ROOT/build/obj/sfpack32.obj" "$ROOT/build/obj/kernel32.lib"
rm -f "$ROOT/build/obj/dummy-kernel32.dll"
```

## Exact expanded commands

### Generate the minimal KERNEL32 import library

```sh
/usr/local/swift/usr/bin/lld-link \
  /dll \
  /noentry \
  /def:build/kernel32.def \
  /out:build/obj/dummy-kernel32.dll \
  /implib:build/obj/kernel32.lib \
  /machine:x86
```

### Correct short-import name handling

```sh
python3 build/fix-import-names.py build/obj/kernel32.lib
```

Successful output:

```text
patched 31 short import objects in build/obj/kernel32.lib
```

### Compile

```sh
/usr/local/swift/usr/bin/clang-cl \
  --target=i686-pc-windows-msvc \
  /nologo \
  /c \
  /TC \
  /O2 \
  /GS- \
  /Gs9999999 \
  /W4 \
  /WX \
  /D_WIN32 \
  /DWIN32 \
  /D_WIN32_WINNT=0x0501 \
  /clang:-fno-builtin \
  /Fobuild/obj/sfpack32.obj \
  src/sfpack32.c
```

### Link

```sh
/usr/local/swift/usr/bin/lld-link \
  /nologo \
  /machine:x86 \
  /subsystem:console,5.01 \
  /entry:mainCRTStartup \
  /nodefaultlib \
  /opt:ref \
  /opt:icf \
  /out:bin/SFPACK32.EXE \
  build/obj/sfpack32.obj \
  build/obj/kernel32.lib
```

## Meaning of every release flag

| Flag | Exact role in this build |
|---|---|
| `--target=i686-pc-windows-msvc` | Produces 32-bit Windows MSVC ABI object code. |
| `/TC` | Treats input as C. |
| `/O2` | Optimized release build. |
| `/GS-` | Disables compiler stack-cookie instrumentation. This avoids CRT/security-cookie dependencies but means the EXE does not have `/GS` stack-cookie protection. |
| `/Gs9999999` | Raises the stack-probe threshold to avoid an external `_chkstk` dependency. |
| `/W4 /WX` | High warnings; warnings are fatal. |
| `/D_WIN32 /DWIN32` | Win32 preprocessor definitions. |
| `/D_WIN32_WINNT=0x0501` | Requests Windows XP declarations. It does not prove that every imported API exists on XP. |
| `/clang:-fno-builtin` | Prevents compiler substitution with unplanned CRT/builtin calls. |
| `/machine:x86` | PE machine type Intel i386. |
| `/subsystem:console,5.01` | Console application with minimum subsystem version 5.01. |
| `/entry:mainCRTStartup` | Uses project startup rather than CRT startup. |
| `/nodefaultlib` | Prevents automatic CRT/default-library linkage. |
| `/opt:ref` | Removes unreferenced code/data. |
| `/opt:icf` | Folds identical COMDATs. |
| `/dll /noentry /def ... /implib ...` | Generates the minimal import library from the project-controlled `kernel32.def`. |

## CPU/instruction-set fact

The command does **not** contain an explicit `/arch:IA32`, `-mno-sse`, or `-mno-sse2` restriction.

A disassembly of the exact v0.6.0-beta1 EXE contains XMM/SSE/SSE2 instructions, including `xorps`, `movups`, `movaps`, `movdqa`, `movdqu`, and `pxor`.

Therefore:

- **CONFIRMED FACT:** the exact proven binary requires an SSE2-capable CPU path in practice.
- **DO NOT CLAIM:** that this baseline runs on every CPU capable of booting XP SP2.
- **REQUIRED FUTURE RULE:** SSE2 or newer instructions must not appear accidentally. Either explicitly approve/document SSE2 as the CPU minimum, or compile with explicit older-CPU restrictions and repeat all loader and functional tests. Static inspection must enforce the chosen policy.

# 4. Final executable properties

The following properties are for the exact closed-beta executable `SFPACK32_v0.6.0-beta1.EXE`, SHA-256 `7a929f23101947e1c4a206b12ba54ea799e89ce263f5d2541b0015afccce0b2e`.

## PE header

| Property | Exact value |
|---|---|
| File size | `103936` bytes (`0x19600`) |
| Format | PE32 (`Magic 0x010B`), not PE32+ |
| Machine | Intel i386 (`IMAGE_FILE_MACHINE_I386`, `0x014C`) |
| COFF characteristics | `0x0102` - executable, 32-bit words |
| Linker version field | `14.0` |
| Entry point RVA | `0x00001000` |
| Image base | `0x00400000` |
| Size of image | `0x0001E000` |
| Size of headers | `0x00000400` |
| Section alignment | `0x00001000` (4096) |
| File alignment | `0x00000200` (512) |
| OS version field | `5.1` |
| Subsystem | Windows CUI / console (`3`) |
| Subsystem version field | `5.1` |
| Checksum | `0` |
| Stack reserve | `0x00100000` (1 MiB) |
| Stack commit | `0x00001000` (4 KiB) |
| Heap reserve | `0x00100000` (1 MiB) |
| Heap commit | `0x00001000` (4 KiB) |
| Number of sections | `4` |
| Export directory | absent |
| CLR runtime header | absent |
| Debug directory | absent |

## Section layout

| Section | Virtual size | RVA | Raw size | File offset | Permissions/characteristics |
|---|---:|---:|---:|---:|---|
| `.text` | `0x13333` | `0x1000` | `0x13400` | `0x400` | code, read, execute; not writable |
| `.rdata` | `0x4081` | `0x15000` | `0x4200` | `0x13800` | initialized data, read-only; not executable |
| `.data` | `0x1711` | `0x1A000` | `0x200` | `0x17A00` | initialized data, read/write; not executable |
| `.reloc` | `0x1808` | `0x1C000` | `0x1A00` | `0x17C00` | initialized data, read-only, discardable; not executable |

**Required layout rule:** no RWX section, no appended development payload, no extra executable data section, and no unusual section layout unless explicitly reviewed and explained.

## Relocations, ASLR, DEP, and exception status

`DllCharacteristics = 0x8540`:

- `DYNAMIC_BASE` - ASLR requested;
- `NX_COMPAT` - DEP/NX compatible;
- `NO_SEH` - executable declares no structured exception handlers;
- `TERMINAL_SERVER_AWARE`.

Relocation directory:

```text
RVA:  0x0001C000
Size: 0x00001808
```

**Required consistency rule:** `DYNAMIC_BASE` must never be set if the relocation directory is absent or stripped. The proven binary has both.

**Stack-protection honesty:** `/GS-` is used, the load-configuration directory is absent, and the binary does not have MSVC stack-cookie protection. DEP/NX is present; `/GS` is not.

## Imported DLLs

Exactly one:

```text
KERNEL32.dll
```

## Imported functions

Exactly 31:

```text
CloseHandle
CreateDirectoryA
CreateFileA
CreateToolhelp32Snapshot
DeleteFileA
ExitProcess
FindClose
FindFirstFileA
FindNextFileA
FlushFileBuffers
GetCommandLineA
GetConsoleMode
GetConsoleScreenBufferInfo
GetCurrentDirectoryA
GetFileAttributesA
GetFileSize
GetLastError
GetLocalTime
GetProcessHeap
GetStdHandle
HeapAlloc
HeapFree
MoveFileExA
Process32First
Process32Next
ReadConsoleInputA
ReadFile
SetConsoleCtrlHandler
SetFilePointer
SetLastError
WriteFile
```

All are available on Windows XP. The exact import table contains no UCRT, MSVCRT, API-set DLL, ADVAPI32, USER32, shell, COM, .NET, or compiler-runtime dependency.

## Exported functions

None.

## Properties necessary for this project's XP-to-Windows-10 design

Necessary but not sufficient:

- PE32/i386, never PE32+;
- console subsystem where appropriate;
- subsystem version `5.01`;
- OS version field `5.1`;
- no API-set DLL imports;
- no UCRT/MSVCRT/VCRUNTIME dependency;
- no CLR header;
- every imported function verified as present on XP;
- relocation data retained when `DYNAMIC_BASE` is set;
- no installer, registry, service, elevation, or runtime installation requirement.

A real loader test remains mandatory.

# 5. Prohibited build characteristics

The following are automatic **NO-GO** conditions unless a documented, project-specific exception is approved before building:

1. PE32+ or `IMAGE_FILE_MACHINE_AMD64` output.
2. x86-64 object files mixed into the link.
3. Subsystem or OS version greater than `5.01` for the XP-targeted build.
4. Imports from `ucrtbase.dll`, `api-ms-win-crt-*`, `vcruntime*.dll`, `msvcp*.dll`, or an unapproved `msvcrt.dll` dependency.
5. Any CLR/.NET runtime header or managed assembly.
6. PowerShell required to run the utility.
7. Any imported API unavailable on Windows XP.
8. Any dependency that must be installed separately.
9. Administrator manifest, service installation, COM registration, or registry requirement unless the tool's design explicitly requires and documents it.
10. `DYNAMIC_BASE` with no valid `.reloc` directory.
11. A writable-and-executable section.
12. An executable section other than the reviewed `.text` layout without a written reason.
13. Appended or binary-injected source, ZIP, JSON, debug, or development payloads inside the EXE.
14. A release EXE produced by patching a placeholder binary instead of compiling and linking the authoritative source.
15. Unreviewed SSE, SSE2, AVX, AVX2, or newer instructions. The exact SFPACK32 baseline contains SSE/SSE2, so future projects must explicitly decide whether SSE2 is approved or remove it and retest.
16. Missing source, missing build script, missing dependency manifest, or source/build directory layout that cannot reproduce the EXE.
17. Packaging from a failed or untested compile simply because static PE inspection looks correct.
18. Giving the sysop an EXE before an actual loader test on XP SP2 32-bit or Windows 7 32-bit.

# 6. Source and binary relationship

## Authoritative v0.6.0-beta1 files and hashes

```text
69e75b42be7cc115f5ad3edfd564b086d49d4fdb5e588396d5be4a77c742b23d  SOURCE/sfpack32.c
365ad1da0e590677fd5e654766b5c949302df89a19193d2a0e5520f4bdccf5dc  SOURCE/build-win32.sh
ce0b85e1639882aa29b6786212d2999dad0c7a523018c2e39f795cc0ba4a4ce3  SOURCE/build-win32-clang.bat
758c9713d7e1f9bede86754142bc1be60d3541c4e12537d6fe60bbafdba8eb04  SOURCE/build-host.sh
f114bdaec5b0e542710c68ac26d7e3e114cfb35a4b7eae1b47627b29f63496d1  SOURCE/fix-import-names.py
c7459d0948af86d1deb0a49d5cc636f675848d3135af12f03c0319d3bece9418  SOURCE/kernel32.def
7a929f23101947e1c4a206b12ba54ea799e89ce263f5d2541b0015afccce0b2e  SFPACK32.EXE
fc503d58b39d9efbecbe67ecff79070ccb5db88aae125d0f47b9b1a0538e12b5  SFPACK32_v0.6.0-beta1_CLOSED_BETA.zip
```

## Clean-room rebuild procedure

The build scripts expect this directory structure:

```text
project-root/
  src/
    sfpack32.c
  build/
    build-win32.sh
    build-win32-clang.bat
    build-host.sh
    fix-import-names.py
    kernel32.def
```

Then:

```sh
cd project-root
sh build/build-host.sh
sh build/build-win32.sh
sha256sum bin/SFPACK32.EXE
```

Successful verification transcript:

```text
$ sh build/build-host.sh
exit=0
$ sh build/build-win32.sh
patched 31 short import objects in build/obj/kernel32.lib
exit=0
```

## Reproducibility result

The exact v0.6.0-beta1 source and build helpers were rebuilt without source changes.

- Raw rebuilt EXE SHA-256: `e3694a97c3ea2d176684ac6bc646bfcade94514187edd988667d7aed838d41a7`
- Packaged EXE SHA-256: `7a929f23101947e1c4a206b12ba54ea799e89ce263f5d2541b0015afccce0b2e`
- File sizes: identical, `103936` bytes.
- Byte differences: only the PE COFF `TimeDateStamp` field.
- After copying the packaged four-byte timestamp into the clean rebuild, the files were byte-for-byte identical and the normalized rebuild hash became the packaged hash.

For this EXE:

- PE header offset: `0x78`
- COFF `TimeDateStamp` offset: `0x80` (`e_lfanew + 8`)

The same check was repeated for v0.5.4-m3. It also rebuilt identically after timestamp normalization.

## Critical packaging defect found in v0.6.0-beta1

The release ZIP flattened all build files into `SOURCE/`, but the scripts refer to `../src/sfpack32.c` and `../build/...`.

Running the shipped script directly from the extracted `SOURCE` directory failed with:

```text
patched 31 short import objects in .../build/obj/kernel32.lib
clang-cl: error: no such file or directory: '.../src/sfpack32.c'
clang-cl: error: no input files
```

This does not invalidate the packaged EXE or source relationship, because rearranging the exact unmodified files into the script's expected `src/` and `build/` layout reproduced the EXE except for timestamp. It **does** mean the package was not a true build-from-clean-extraction package.

**Required future rule:** never flatten the source tree during release packaging. A release candidate is NO-GO unless its own ZIP can be extracted to an empty directory and built unchanged with the included script.

## Timestamp-normalization check

Use this only to prove reproducibility; never modify the release EXE casually:

```python
from pathlib import Path

packaged = Path("packaged/SFPACK32.EXE").read_bytes()
rebuilt = bytearray(Path("rebuild/bin/SFPACK32.EXE").read_bytes())

pe_offset = int.from_bytes(packaged[0x3C:0x40], "little")
timestamp_offset = pe_offset + 8
rebuilt[timestamp_offset:timestamp_offset + 4] = packaged[timestamp_offset:timestamp_offset + 4]

assert bytes(rebuilt) == packaged
print("PASS: identical after PE TimeDateStamp normalization")
```

# 7. Mandatory test order

This order is mandatory. Do not skip directly to feature testing.

## 1. Clean extraction

```sh
rm -rf clean-build
mkdir clean-build
cd clean-build
unzip ../release-candidate.zip
```

Confirm there are no files left from earlier builds.

## 2. Compile unchanged source

Run the package's own build script without editing source, paths, or scripts.

```sh
sh build/build-host.sh
sh build/build-win32.sh
```

Failure to build from the clean extraction is a release-blocking packaging failure.

## 3. Static PE inspection

Verify architecture, subsystem, imports, sections, relocations, CLR absence, CPU instructions, and hashes using Section 8.

## 4. Copy the exact hashed EXE to Windows

Record the hash before transfer and after transfer where tooling permits.

## 5. Real loader test with no arguments

On Windows XP SP2 32-bit or Windows 7 32-bit:

```bat
SFPACK32
ECHO EXIT=%ERRORLEVEL%
```

For v0.6.0-beta1, no arguments should print a usage error and return `2`. The important first result is that Windows loads and starts the EXE instead of showing a loader, entry-point, DLL, or "not a valid Win32 application" error.

## 6. Run version and help before feature tests

```bat
SFPACK32 /VERSION
SFPACK32 /?
SFPACK32 /HELP
SFPACK32 /HELP > SFPACK32_HELP.TXT
```

Verify paging, redirected output, and no report/lock side effects for help/version.

## 7. Run a read-only check

```bat
SFPACK32 /ALL /DRYRUN
SFPACK32 /ALL /DRYRUN /V
```

Compare summary totals. Verify no message files changed.

## 8. Test with synthetic data

Use deliberately controlled PTR/IDX/DAT cases for:

- deleted message;
- retained reply whose deleted parent is purged;
- proven DANGER state;
- bodyless message;
- invalid sizes/ranges;
- DAT overlap;
- pre-existing lock;
- caller-online refusal.

## 9. Test with copied production data

Use a complete copied Spitfire home or at minimum copied `SFMCONF.DAT`, `WORK/SFWHOSON.DAT`, and the full `MESSAGE` directory. Never substitute disconnected sample files for this stage.

## 10. Test normal writes

Create and delete one disposable message in a small copied conference, then:

```bat
SFPACK32 /CONF2 /DRYRUN
SFPACK32 /CONF2 /WRITE
SFPACK32 /CONF2 /DRYRUN
SFPACK32 /CONF2 /WRITE
```

Expected: one write, verified backup, clean follow-up, then no-op repeat with no extra backup.

## 11. Test failure and rollback paths

Force or simulate:

- existing `SFTOSS.BSY`;
- active caller;
- malformed PTR/IDX/DAT size;
- backup failure;
- staging failure;
- commit interruption;
- post-write verification failure;
- controlled Ctrl+C;
- uncontrolled termination and stale-lock recovery.

Verify that owned locks are removed on handled exits, foreign locks are untouched, and rollback restores the original files.

## 12. Test automation

Run the exact production batch/scheduler command in the real directory context. Verify current directory, `/HOME`, logs, exit code handling, lock behavior, and no hidden interactive prompt.

## 13. Bake before release

Run the exact candidate on the intended BBS for a defined bake period. Do not rebuild or relink after the final loader/field test. Package the exact tested EXE by hash.

## Loader-test priority

**REQUIRED GO GATE:** a real loader test on Windows XP SP2 32-bit or Windows 7 32-bit must happen before feature testing, broad Discord distribution, or final release packaging. Static PE inspection does not replace this step.

# 8. Required validation commands and scripts

The following commands were used or are direct, reproducible equivalents of the checks performed on the preserved EXE.

## Hashes

```sh
sha256sum SFPACK32.EXE
sha256sum release-package.zip
find . -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS.TXT
```

Expected v0.6.0-beta1 EXE hash:

```text
7a929f23101947e1c4a206b12ba54ea799e89ce263f5d2541b0015afccce0b2e
```

## Basic architecture

```sh
file SFPACK32.EXE
```

Expected:

```text
PE32 executable for MS Windows 5.01 (console), Intel i386, 4 sections
```

## PE headers, imports, relocations, stack/heap, subsystem

```sh
/usr/local/swift/usr/bin/llvm-objdump -p SFPACK32.EXE
```

## Section layout and permissions

```sh
/usr/local/swift/usr/bin/llvm-objdump -h SFPACK32.EXE
objdump -x SFPACK32.EXE
```

NO-GO if a section is both writable and executable.

## Imports and dependency allowlist

```sh
/usr/local/swift/usr/bin/llvm-objdump -p SFPACK32.EXE \
  | sed -n '/The Import Tables:/,/^$/p'
```

The exact DLL allowlist for this console baseline is:

```text
KERNEL32.dll
```

The exact function allowlist is the 31-name list in Section 4. Any addition requires an XP availability review and a real loader test.

## CLR/.NET check

In `llvm-objdump -p` output, require:

```text
CLR Runtime Header 00000000 00000000
```

## Relocation and ASLR consistency

Require both:

```text
DYNAMIC_BASE
Base Relocation Directory with nonzero RVA and size
```

## CPU instruction scan

```sh
/usr/local/swift/usr/bin/llvm-objdump -d --no-show-raw-insn SFPACK32.EXE > SFPACK32.DISASM.TXT
grep -Ein '\b(xmm|ymm|zmm|movdqa|movdqu|xorps|pxor|avx|v[a-z0-9]+ps)\b' SFPACK32.DISASM.TXT
```

The exact SFPACK32 baseline returns matches because it contains SSE/SSE2. For a future no-SSE2 policy, any match is NO-GO until explained and removed.

## Unsupported Windows API check

Save the following as `validate_imports.py` and run it against `llvm-objdump -p` output:

```python
#!/usr/bin/env python3
import re
import subprocess
import sys
from pathlib import Path

ALLOWED_DLLS = {"kernel32.dll"}
ALLOWED_FUNCTIONS = {
    "CloseHandle", "CreateDirectoryA", "CreateFileA",
    "CreateToolhelp32Snapshot", "DeleteFileA", "ExitProcess",
    "FindClose", "FindFirstFileA", "FindNextFileA",
    "FlushFileBuffers", "GetCommandLineA", "GetConsoleMode",
    "GetConsoleScreenBufferInfo", "GetCurrentDirectoryA",
    "GetFileAttributesA", "GetFileSize", "GetLastError",
    "GetLocalTime", "GetProcessHeap", "GetStdHandle",
    "HeapAlloc", "HeapFree", "MoveFileExA", "Process32First",
    "Process32Next", "ReadConsoleInputA", "ReadFile",
    "SetConsoleCtrlHandler", "SetFilePointer", "SetLastError",
    "WriteFile",
}

exe = Path(sys.argv[1])
out = subprocess.check_output(
    ["/usr/local/swift/usr/bin/llvm-objdump", "-p", str(exe)],
    text=True,
    errors="strict",
)

dlls = {m.group(1).lower() for m in re.finditer(r"DLL Name:\s+(\S+)", out)}
functions = set()
in_imports = False
for line in out.splitlines():
    if "The Import Tables:" in line:
        in_imports = True
    elif in_imports:
        m = re.match(r"\s+\d+\s+([A-Za-z_][A-Za-z0-9_@?]*)\s*$", line)
        if m:
            functions.add(m.group(1))

errors = []
if dlls != ALLOWED_DLLS:
    errors.append(f"DLL set mismatch: {sorted(dlls)}")
extra = functions - ALLOWED_FUNCTIONS
missing = ALLOWED_FUNCTIONS - functions
if extra:
    errors.append(f"unexpected imports: {sorted(extra)}")
if missing:
    errors.append(f"missing expected imports: {sorted(missing)}")
if "CLR Runtime Header" not in out or not re.search(
    r"CLR Runtime Header.*00000000", out
):
    errors.append("CLR header is not confirmed absent")

if errors:
    print("NO-GO")
    for error in errors:
        print(error)
    raise SystemExit(1)
print("PASS: import and CLR policy")
```

## Minimal PE policy check without third-party Python modules

Save as `validate_pe32.py`:

```python
#!/usr/bin/env python3
from pathlib import Path
import struct
import sys

p = Path(sys.argv[1])
b = p.read_bytes()
failures = []

if b[:2] != b"MZ":
    failures.append("missing MZ header")
else:
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    if b[pe:pe + 4] != b"PE\0\0":
        failures.append("missing PE signature")
    else:
        coff = pe + 4
        machine, sections, timestamp, _, _, opt_size, characteristics = \
            struct.unpack_from("<HHIIIHH", b, coff)
        opt = coff + 20
        magic = struct.unpack_from("<H", b, opt)[0]
        os_major, os_minor = struct.unpack_from("<HH", b, opt + 40)
        sub_major, sub_minor = struct.unpack_from("<HH", b, opt + 48)
        subsystem = struct.unpack_from("<H", b, opt + 68)[0]
        dll_chars = struct.unpack_from("<H", b, opt + 70)[0]
        directories = opt + 96
        reloc_rva, reloc_size = struct.unpack_from("<II", b, directories + 5 * 8)
        clr_rva, clr_size = struct.unpack_from("<II", b, directories + 14 * 8)

        if machine != 0x014C:
            failures.append(f"machine is {machine:#x}, expected i386 0x14c")
        if magic != 0x010B:
            failures.append(f"optional-header magic is {magic:#x}, expected PE32")
        if subsystem != 3:
            failures.append(f"subsystem is {subsystem}, expected console 3")
        if (os_major, os_minor) != (5, 1):
            failures.append(f"OS version is {os_major}.{os_minor}, expected 5.1")
        if (sub_major, sub_minor) != (5, 1):
            failures.append(
                f"subsystem version is {sub_major}.{sub_minor}, expected 5.1"
            )
        if clr_rva or clr_size:
            failures.append("CLR header present")
        dynamic_base = bool(dll_chars & 0x0040)
        if dynamic_base and (reloc_rva == 0 or reloc_size == 0):
            failures.append("DYNAMIC_BASE set but relocation directory absent")

        section_table = opt + opt_size
        for i in range(sections):
            off = section_table + i * 40
            name = b[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
            chars = struct.unpack_from("<I", b, off + 36)[0]
            executable = bool(chars & 0x20000000)
            writable = bool(chars & 0x80000000)
            if executable and writable:
                failures.append(f"section {name} is writable and executable")

if failures:
    print("NO-GO")
    for failure in failures:
        print(failure)
    raise SystemExit(1)
print("PASS: PE32/i386/5.01/relocation/section policy")
```

## Package contents

```sh
unzip -l SFPACK32_v0.6.0-beta1_CLOSED_BETA.zip
unzip -t SFPACK32_v0.6.0-beta1_CLOSED_BETA.zip
```

## Clean source-to-EXE consistency

```sh
rm -rf clean-rebuild
mkdir clean-rebuild
cd clean-rebuild
unzip ../release-package.zip
sh build/build-host.sh
sh build/build-win32.sh
sha256sum bin/SFPACK32.EXE
cmp -l bin/SFPACK32.EXE ../known-good/SFPACK32.EXE | head
```

If only the COFF timestamp differs, use the timestamp-normalization script in Section 6 and require exact equality afterward.

## Text packaging checks

ASCII check:

```sh
python3 - <<'PY'
from pathlib import Path
bad = []
for p in Path('.').rglob('*'):
    if p.is_file() and p.suffix.lower() in {'.txt', '.diz', '.bat', '.cmd'}:
        data = p.read_bytes()
        if any(byte >= 128 for byte in data):
            bad.append(str(p))
if bad:
    raise SystemExit('NO-GO non-ASCII docs: ' + ', '.join(bad))
print('PASS: ASCII user-facing docs')
PY
```

CRLF check:

```sh
python3 - <<'PY'
from pathlib import Path
bad = []
for p in Path('.').rglob('*'):
    if p.is_file() and p.suffix.lower() in {'.txt', '.diz', '.bat', '.cmd'}:
        data = p.read_bytes()
        if b'\n' in data and data.count(b'\r\n') != data.count(b'\n'):
            bad.append(str(p))
if bad:
    raise SystemExit('NO-GO non-CRLF Windows text: ' + ', '.join(bad))
print('PASS: CRLF Windows text')
PY
```

# 9. Packaging standard

## Exact v0.6.0-beta1 package contents

The preserved successful closed-beta ZIP contained:

```text
SFPACK32_v0.6.0-beta1_CLOSED_BETA/
  SFPACK32.EXE
  BUILD_INFO.TXT
  RESTORE.TXT
  PACKAGE_CONTENTS.TXT
  FILE_ID.DIZ
  KNOWN_ISSUES.TXT
  INSTALL.TXT
  VALIDATION.TXT
  USAGE.TXT
  README.TXT
  SHA256SUMS.TXT
  RELEASE_NOTES.TXT
  CLOSED_BETA_TESTING.TXT
  SOURCE/
    sfpack32.c
    fix-import-names.py
    build-win32.sh
    build-win32-clang.bat
    kernel32.def
    BUILDING.TXT
    build-host.sh
  TESTCOPY/
    SFPACK32_TESTCOPY.OK
  SAMPLE_OUTPUT/
    HELP_SCREEN.TXT
  DOCS/
    DAT_OVERLAP_FINDING.md
    IDX_CRC_RESEARCH.md
    SFWHOSON_RESEARCH.md
    ARCHITECTURE.md
    PE_IMPORTS_AND_HEADERS.TXT
```

## Required future release contents

Every native Spitfire utility package must include:

1. exact tested EXE;
2. example configuration, when the tool uses configuration;
3. authoritative source;
4. working build scripts preserving the directory layout they expect;
5. `DEPENDENCIES.TXT` with tool versions, commits, tool binary hashes, and all library/source hashes;
6. `README.TXT`, including a Lazy Sysop's Guide when appropriate;
7. `INSTALL.TXT`;
8. `USAGE.TXT`;
9. `RELEASE_NOTES.TXT`;
10. `KNOWN_ISSUES.TXT`;
11. `VALIDATION.TXT` containing actual commands and results;
12. `BUILD_TRANSCRIPT.TXT` containing literal compiler/linker output;
13. `FILE_ID.DIZ`;
14. `PACKAGE_CONTENTS.TXT` or manifest;
15. `SHA256SUMS.TXT` covering every file;
16. static PE/import report;
17. clean-room rebuild result;
18. field-test report naming exact OS, bitness, service pack, command, EXE hash, and result.

## Windows text format

- `.TXT`, `.DIZ`, `.BAT`, and `.CMD`: CRLF line endings.
- User-facing XP documentation: plain 7-bit ASCII where possible.
- Do not rely on UTF-8 rendering in XP Notepad.
- Source `.c`, `.py`, and Unix `.sh` may use LF, but Windows `.BAT` must use CRLF.

The v0.6.0-beta1 package correctly used CRLF for its main `.TXT` documentation, but its `.BAT` file was stored with LF and one Markdown research file contained non-ASCII punctuation. These were not runtime failures, but the next package should correct them.

## Packaging must happen after testing

The package must contain the exact EXE that passed the loader and field tests. Do not compile one more time after testing merely to change a version string or package label. Any rebuild creates a new binary and resets the loader-test requirement.

# 10. Lessons specific to this successful project

## What worked

1. `clang-cl 17.0.0` with explicit `--target=i686-pc-windows-msvc` produced PE32/i386 code.
2. `lld-link 17.0.0` with `/subsystem:console,5.01` and `/machine:x86` produced the required loader header.
3. A project-owned `mainCRTStartup`, `/nodefaultlib`, `/GS-`, `/Gs9999999`, and `-fno-builtin` avoided CRT, UCRT, `_chkstk`, and security-cookie runtime imports.
4. A minimal `kernel32.def` constrained the runtime API surface.
5. `fix-import-names.py` converted COFF short imports to undecorated Windows export names while preserving decorated i386 link symbols.
6. The resulting executable imported only `KERNEL32.DLL` and had no CLR header.
7. Relocations were present while `DYNAMIC_BASE` was enabled.
8. Four conventional sections were produced with no RWX section.
9. The exact source rebuilt to the exact EXE after normalizing only the standard PE timestamp.
10. Real XP and Windows 7 field tests caught issues that static analysis alone could not prove.

## Concrete failed or deficient attempts in this project

### Wrong `SFWHOSON.DAT` path

An early report aborted because it looked for:

```text
C:\SF\SFWHOSON.DAT
```

The correct project rule is:

```text
<HOME>\WORK\SFWHOSON.DAT
```

This was an application-compatibility bug, not a PE loader issue.

### Incorrect exact-size requirement

An early build required `SFWHOSON.DAT` to be exactly `1530` bytes. The actual file was `1536` bytes. The original SFPCKMSG behavior scans the first 255 six-byte records rather than requiring the whole file to have exactly one size. This was corrected.

### Help scrolled off the XP console

`/?` and `/HELP` originally printed the complete text without paging. The field test caught the problem; the working build detects console height, pages interactively, supports Q/Esc, and avoids prompts when redirected.

### Shared-lock race

The earlier design only checked for `SFTOSS.BSY`. It did not own the shared marker, so SFToss32 could theoretically start after the check. The working build atomically creates the same marker with exclusive `CREATE_NEW`, keeps ownership for the whole run, and removes only its own lock.

### v0.6.0 release ZIP build-layout defect

The EXE and source were valid, but the release ZIP flattened `src/` and `build/` into `SOURCE/`. The included build script therefore could not build directly after extraction. This is precisely the kind of packaging mistake the new standard must block.

### Exact new binary versus inherited compatibility

v0.6.0-beta1 changed `/WRITE /LAB` to `/WRITE` and was recompiled. Host regression showed byte-identical message output to v0.5.4-m3, but that did not make the new binary XP-tested. The package itself correctly contained an honesty note requesting a new XP smoke test. Future threads must retain this distinction.

### CPU assumption gap

The build command did not explicitly restrict SSE/SSE2, and the exact binary contains SSE2 instructions. Static PE compatibility and an XP VM test therefore do not prove compatibility with old non-SSE2 XP hardware. Future builds must make CPU policy explicit.

## What is not established by this thread

No preserved SFPACK32 artifact in this thread documents a loader failure such as:

- "not a valid Win32 application";
- missing entry point;
- missing runtime DLL;
- unsupported API loader error.

Do not invent a cause for the separate failing EXEs mentioned from another thread. Analyze those exact binaries and their build logs independently.

# 11. Reusable GO / NO-GO checklist

A coding assistant must complete every item before giving the sysop an executable.

## Source and build

- [ ] GO: authoritative source filename and SHA-256 recorded.
- [ ] GO: every build script/helper hash recorded.
- [ ] GO: compiler, linker, Python/build helpers, versions, commits, target triple, and executable hashes recorded.
- [ ] GO: build host OS, architecture, and kernel recorded at build time.
- [ ] GO: release ZIP builds unchanged from a completely clean extraction.
- [ ] NO-GO: source tree flattened so included scripts cannot find files.
- [ ] NO-GO: EXE created by binary injection, placeholder patching, or post-link payload append.

## PE and runtime

- [ ] GO: PE32 magic `0x10B`.
- [ ] GO: machine `0x014C` i386.
- [ ] GO: console or GUI subsystem matches the application design.
- [ ] GO: XP-targeted build has OS and subsystem versions `5.1`.
- [ ] GO: import DLL/function list reviewed against XP.
- [ ] GO: no CLR header.
- [ ] GO: no UCRT, VCRUNTIME, MSVCP, API-set, or unapproved CRT dependency.
- [ ] GO: relocations present when `DYNAMIC_BASE` is enabled.
- [ ] GO: NX/DEP status recorded.
- [ ] GO: stack/heap settings recorded.
- [ ] GO: section list and permissions recorded; no RWX section.
- [ ] GO: CPU instruction scan completed and CPU minimum explicitly approved.
- [ ] NO-GO: accidental SSE2/AVX or newer instruction requirement.
- [ ] NO-GO: any dependency that requires installation, admin rights, registry setup, or a redistributable without explicit approval.

## Reproducibility

- [ ] GO: clean rebuild completed with zero warnings/errors.
- [ ] GO: rebuilt file size matches.
- [ ] GO: byte differences explained.
- [ ] GO: after normalizing only approved nondeterministic fields, rebuilt EXE is byte-for-byte identical.
- [ ] GO: package manifest and SHA-256 manifest verified.

## Windows loader and field tests

- [ ] GO: exact EXE hash recorded before transfer.
- [ ] GO: actual loader test completed on XP SP2 32-bit or Windows 7 32-bit before feature testing.
- [ ] GO: no-argument launch result recorded.
- [ ] GO: `/VERSION`, `/?`, `/HELP`, and redirected help tested.
- [ ] GO: read-only check tested.
- [ ] GO: synthetic-data tests passed.
- [ ] GO: copied-production-data tests passed.
- [ ] GO: normal write, no-op repeat, backup, commit, verification, and rollback paths passed.
- [ ] GO: lock/refusal and handled-interrupt paths passed.
- [ ] GO: actual production automation command tested.
- [ ] GO: candidate baked without rebuild.
- [ ] NO-GO: claiming XP, Windows 7 SP1, or Windows 10 compatibility solely from PE inspection.
- [ ] NO-GO: distributing a newly rebuilt EXE under test results belonging to a previous hash.

## Packaging

- [ ] GO: exact tested EXE included.
- [ ] GO: source, scripts, config example, dependency info, README, Lazy Sysop guide, install, usage, release notes, known issues, validation report, FILE_ID.DIZ, package manifest, and SHA-256 manifest included.
- [ ] GO: Windows `.TXT`, `.DIZ`, `.BAT`, and `.CMD` files use CRLF.
- [ ] GO: XP-facing documentation is plain ASCII/ANSI where needed.
- [ ] GO: `unzip -t` passes and all internal hashes match.

## Final decision

**GO** only when every applicable GO item is complete and no NO-GO item remains.

**NO-GO** when the exact EXE has not passed a real Windows loader test, when the package cannot rebuild itself from clean extraction, when runtime/import/architecture properties differ from the approved baseline, or when test evidence belongs to a different executable hash.
