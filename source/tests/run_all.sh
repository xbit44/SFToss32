#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
case "$#:${1:-}" in
    0:) sh ./build.sh ;;
    1:--test-built) ;;  # The clean build driver already produced this candidate.
    *) echo "Usage: sh tests/run_all.sh [--test-built]" >&2; exit 2 ;;
esac
python3 build_support/VALIDATE_PE.PY bin/SFTOSS32.EXE
sh ./build_support/VALIDATE_STDCALL_THUNKS.SH
python3 build_support/TEST_COMMAND_LINE.PY
python3 build_support/TEST_INFLATER.PY
mkdir -p build/host_tests
for test in SEEN_BY CHRS; do
    cc -x c -std=gnu11 -O1 -g -fsanitize=address,undefined \
      -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie -I src \
      "build_support/TEST_$test.C" -lz -o "build/host_tests/test_$test"
    ASAN_OPTIONS=detect_leaks=1 "build/host_tests/test_$test"
done
[ "$#" -eq 0 ] || exit 0
# Only the historical Beta 2 reproduction checks the released digest.
EXPECTED=d11d9547d1da93516b00d69518f10c001e06ef4fba2f252306f2b566d643759d
ACTUAL=$(sha256sum bin/SFTOSS32.EXE | awk '{print $1}')
[ "$ACTUAL" = "$EXPECTED" ] || {
  echo "NO-GO: rebuilt EXE hash $ACTUAL does not match $EXPECTED"; exit 1;
}
echo "PASS: exact Beta 2 EXE reproduced: $ACTUAL"
