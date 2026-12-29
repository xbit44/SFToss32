# Reproducible Windows XP builds

Use this procedure for future Win32 candidates. Each repository stands alone.
The historical release hashes and test reports describe the tagged binaries.
These commands never install or publish a release.

## Build from the repository root

Use a clean checkout on Ubuntu 20.04 amd64, including WSL. The reference host
has Python 3.8.10, dpkg-deb, Bash, file, binutils, GCC 9.4.0 with ASan and
UBSan, and zlib development files. Host tests use the system compiler. The
Win32 compiler, linker, LLVM libraries and disassembler come from five
[locked Ubuntu packages](llvm.lock.json) at LLVM 17.0.6 revision
`6009708b4367`. Keep the cache outside the checkout.

```sh
# First use with an empty cache. Downloads only missing packages.
python3 -B source/xp/build.py "$HOME/sf-llvm17" --fetch

# Offline with a populated cache. This is the normal build command.
python3 -B source/xp/build.py "$HOME/sf-llvm17"
```

The driver verifies all five SHA-256 values before extracting to temporary
storage. It builds in two fresh source trees with different path lengths,
checks both EXEs, runs the project's host tests on the first tree and
compares every EXE byte. A failed check stops the run. A successful run
prints a **new** directory under `source/xp/out/` with the candidate and
`build.json`, which records input hashes, size and EXE SHA-256. Use that
exact path. The source tree may also contain older development binaries.

To verify an independent rebuild, append `--expect SHA256` with the expected
64-digit EXE digest. Keep the build record with the source commit and test
logs. The reproducibility check covers the release EXE only. Debug symbols,
test binaries and ZIP metadata are outside the comparison.

## Compatibility checks

- Target 32-bit Windows XP SP2. Use conservative Pentium-class scalar x86
  with x87 and BSWAP. The compiler uses `-march=i386 -mfpmath=387 -mno-mmx
  -mno-sse -mno-sse2` with the Windows x86 ABI. The PE machine label does
  not promise support for an actual 386.
- Require PE32, OS and subsystem 5.01, a zero timestamp, relocations,
  NX, the project's original GUI/console and dynamic-base settings and
  the [reviewed DLL and function list](target.json). Only the non-writable
  code section may execute. Reject ordinal, delayed and bound imports and CLR.
- Decode the full code section with the pinned llvm-objdump. Stop on missing
  coverage or an unreviewed instruction, including CMOV, MMX, SSE and AVX.
  Review changes against XP before expanding the lists. Keep the common
  driver, checker, negative tests and LLVM lock identical in all four repos.
- Run the Windows tests described in the project's build guide on the exact
  output EXE. Use disposable data. Never run pack or mail tests on a live BBS.

## Before a future release

**XP remains pending after a successful build.** Test this exact EXE in an
isolated 32-bit Windows XP SP2 installation. Use a physical PC or VM and
record the CPU features exposed to Windows. Exercise older hardware without
SSE2 when available. A modern host or an XP VM exposing SSE2 cannot confirm
operation on a non-SSE2 CPU.

1. Copy the candidate into a dedicated program directory with test files.
   Verify the EXE SHA-256 against `build.json` before and after transfer.
2. Check startup, the displayed version, the project-specific operations
   in the build guide and clean exit. An import error, illegal instruction,
   unexpected write or failed check blocks release.
3. Record the date, tester, OS and service pack, CPU, source commit, exact
   EXE digest, steps, observations and result. Keep private data out of logs.
   Require a passing XP result for that digest before packaging. Repeat the
   checks after any binary change. Verify the EXE extracted from the final ZIP
   against this same digest.

The build scripts have no tag, upload, GitHub release or deployment step.
