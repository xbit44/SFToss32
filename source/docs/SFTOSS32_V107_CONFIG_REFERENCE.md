# SFToss32 v1.07 Beta 2 Configuration Reference

Beta 2 uses the existing CFG. CHRS recovery and body checks run automatically
on inbound mail. No new switch or directive is required.

SFToss32 v1.07 supports two mutually exclusive configuration styles:

1. Legacy flat single-link directives.
2. Named `[LINK ...]` multi-link sections.

Do not mix the two styles in one file.

## Global directives

Global directives must appear before the first `[LINK ...]` section.

```text
INBOUND <path>
CONFDIR <path>
WORKDIR <path>          ; optional, defaults to <CONFDIR>\WORK
MSGDIR <path>
SYSTEM <BBS name>
KEEPPROCESSED yes|no    ; optional, default yes
PROCESSEDDIR <path>     ; optional
```

`INBOUND` is required for `-toss`. `SYSTEM` is required for `-scan`.
`CONFDIR` and `MSGDIR` are required for all operating modes.

## Named multi-link sections

```text
[LINK <name>]
ADDRESS <zone:net/node[.point]>
HUB <zone:net/node[.point]>
OUTDIR <path>
PKTPW <1-8 characters>      ; optional; omit the entire line for no password
NETMAILZONE <n|n-m>         ; one or more
AREA <Net ID Name>          ; zero or more
```

Link names and AREA matching are case-insensitive. The program normalizes link
names for display. Each AREA must belong to exactly one link. NetMail-zone
ranges may not overlap within or between links.

A link that does not require a packet password must omit `PKTPW` completely.
This is correct:

```text
[LINK ZERONET]
ADDRESS 911:1503/3
HUB 911:1423/0
OUTDIR C:\MAILER\ZERO
NETMAILZONE 911
AREA 0N-TEST
```

This is invalid:

```text
PKTPW
```

## Legacy flat single-link format

```text
INBOUND C:\MAILER\IN
CONFDIR C:\SF
MSGDIR C:\SF\MESSAGE
SYSTEM Example BBS
ADDRESS 1:100/10
HUB 1:100/1
OUTDIR C:\MAILER\FIDO
PKTPW PASSWORD
```

Legacy mode creates one implicit link named `DEFAULT`. `AREA` and
`NETMAILZONE` are not valid in legacy mode. Legacy echomail behavior remains
compatible with the pre-v1.07 single-link configuration.

## Routing rules

* Inbound link: exact packet destination AKA.
* Outbound echomail: conference Net ID Name from `SFMCONF.DAT` matched to one
  link's `AREA` line.
* Outbound NetMail: destination zone matched to exactly one `NETMAILZONE` rule.
* Missing or ambiguous routes fail closed; no fallback link is selected.
* Each link publishes into its own `OUTDIR` and commits independently.

Always run `SFTOSS32.EXE -check` after changing the CFG and before the next
`toss` or `scan`.
