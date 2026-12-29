# SFToss32 v1.07 Beta 2

> For future builds, use the [XP build procedure](source/xp/README.md)
> and [Windows tests](source/BUILDING.md#future-win32-builds). The version,
> hashes and release results below refer to the published beta.

SFToss32 moves FTN Echomail, NetMail and AreaFix traffic between Spitfire v3.7
and a mailer on 32-bit Windows. Use a single link or run multiple networks
with separate addresses, routes and outbound directories.

**[Download the Win32 ZIP with source](https://github.com/xbit44/SFToss32/releases/download/v1.07-beta2/SFToss32-v1.07-beta2.zip)** · [Release and checksums](https://github.com/xbit44/SFToss32/releases/tag/v1.07-beta2) · [Sysop guide](README.txt)

## What changed on December 29, 2026

A missing carriage return after `CHRS: CP1252 2` could leave a bundle in
inbound or silently hide the first short line of text. Beta 2 recognizes
the reported pattern at both lengths. It preserves the leading spaces and
writes a warning to `TOSSER.LOG`.

The tosser now checks the bodies in a packet or ZIP before importing any
messages from that file. Keep your `.SIG` files with the message base.
If a previous run wrote messages without a `MSGID`, check for prior imports
before retrying. [Recovery details](docs/SAFETY_AND_BACKUPS.txt)

Thanks to Stizzed for reporting the problem and providing a reproducible example.

## First run

1. Pause scheduled tosses, scans and mailer pickup. Back up the program, CFG,
   conference files, messages, inbound bundles and UNKNOWN folder.
2. Extract the release ZIP into a dedicated writable directory such as
   `C:\SFTOSS32`. Keep your existing configuration. For a fresh install,
   copy `SFTOSS32.CFG.example` to `SFTOSS32.CFG` and edit the paths and links.
3. Run `SFTOSS32.EXE -check` from that directory and review the results.
   Test with copies first. Follow the [beta checklist](docs/BETA_TESTING.txt)
   before restoring automation.

| Command | What it does |
| --- | --- |
| `-check` | Checks configuration, routing, message bases and node status |
| `-toss` | Imports inbound packets and bundles and retries saved UNKNOWN mail |
| `-scan` | Exports unsent messages to the appropriate mailer drop directory |

## Testing and source

This is a prerelease. The Win32 executable passed synthetic Windows tests on
an x64 host. XP SP2, Windows 7 SP1 and Windows 10 on 32-bit machines still
need Beta 2 field confirmation. See [test results](source/qa/QA_RESULTS.txt)
and [known limits](docs/KNOWN_LIMITATIONS.txt).

The repository holds the [source](source/README.md), [build instructions](source/BUILDING.md)
and [tests](source/tests/README.md). The release ZIP includes the EXE.
Please [report problems](https://github.com/xbit44/SFToss32/issues) with
sanitized logs. Keep real mail, passwords and live configuration files private.

The [beta distribution notice](docs/LICENSE.txt) applies to the program,
source and documentation.
