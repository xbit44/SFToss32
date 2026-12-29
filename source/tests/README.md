# SFToss32 v1.07 Beta 2 tests

## Linux build host

Run `sh tests/run_all.sh` from the `source` directory with the
[release tools](../BUILDING.md). The script rebuilds the Win32 program and
checks stack usage, PE headers, DLLs, i386 thunks, command-line parsing,
12 raw-DEFLATE cases and the EXE hash. It runs SEEN-BY and CHRS tests under
AddressSanitizer and UndefinedBehaviorSanitizer.

The CHRS test calls the actual body cleaner. Expected rejection cases print
ERROR diagnostics. The test checks the return values, full output bytes, AREA,
MSGID and REPLY. A failed assertion or sanitizer finding stops the suite.

## Windows

Use Python 3 on a Windows test host. Run from the extracted release root.

```bat
python source\tests\test_windows.py SFTOSS32.EXE
```

To include the upgrade comparison, supply a trusted copy of the original
Beta 1 executable as a second argument.

```bat
python source\tests\test_windows.py SFTOSS32.EXE C:\TEST\BETA1.EXE
```

The test copies the programs into temporary folders and runs them against
generated configuration, conferences, idle nodes and mail. It checks the
actual PTR, DAT, IDX and SIG bytes, threading, rejected retries, duplicate
skips, UNKNOWN remapping, routing guards, an instance lock, a legacy
configuration, an outbound ZIP and suppression of a returning local MSGID.
One case deliberately blocks the processed directory after import. Another
shows why previously saved mail without IDs can duplicate on replay.

The optional comparison uses two generated bundles with 60 and 1 messages.
Three have the reported missing CR. No private packets are needed. For
manual platform checks see the [field plan](../qa/V1.07_BETA2_VALIDATION_PLAN.txt).
