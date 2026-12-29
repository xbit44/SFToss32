# SFToss32 v1.07 Beta 2 Source

> For future builds, use the [XP build procedure](xp/README.md)
> and [Windows tests](BUILDING.md#future-win32-builds). The version,
> hashes and release results below refer to the published beta.

This source tree builds the executable supplied in the public Beta 2 package.

## Build identity

- Version: 1.07
- Build label: Beta 2
- Purpose: inbound CHRS recovery and body preflight
- Binary modification/injection: none

The inbound cleaner handles a missing CR after CP1252 2 at both short and
long lengths. Packet preflight uses the same cleaner for every body before
any import from that file. The second pass reports recoveries and imports
messages. This costs a second parse and keeps only one cleaned body at a time.

The on-disk formats, MSGID comparison, routing and outbound behavior are
unchanged. Historical field records in docs/ and qa/BETA1_FIELD_RESULTS.txt
describe earlier builds. See qa/QA_RESULTS.txt for Beta 2.

## Main behavior

- `-check`: read-only CFG, conference, message-base, node, and route diagnostics
- `-toss`: inbound packet/bundle import
- `-scan`: outbound echomail and NetMail export
- legacy flat single-link and named multi-link CFG support
- exact inbound destination-AKA ownership
- Net ID-based echomail routing
- destination-zone NetMail routing
- independent per-link bundle publication/commit
- UNKNOWN preservation/retry

See `BUILDING.md` and `tests/README.md`.
