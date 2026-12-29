/*
 * sftoss32.c - Spitfire FidoNet tosser (inbound + outbound, merged)
 *
 * Formerly two separate programs, sftoss.exe (inbound) and
 * sfoutbound.exe (outbound) -- merged into one binary with mode flags,
 * mirroring FreeMail's own -ET (Echo Toss) / -ES (Echo Scan)
 * convention. One shared set of structs/helpers instead of two
 * copies -- the PktHeader bug that shipped in both files at once
 * because sfoutbound.c's copy was pasted from sftoss.c's is exactly
 * the kind of drift this merge closes off for good.
 *
 * -toss (inbound): scans an inbound directory (e.g. c:\irex\in) for
 * arcmail bundles (ZIP files containing one or more FTS-0001 .PKT
 * files) or raw .PKT files sitting loose, parses each message,
 * matches its AREA: tag against SFMCONF.DAT's NetIDName (only for
 * conferences with AllowNetRoute=1), strips FTN kludge/SEEN-BY/PATH
 * lines, does a best-effort UTF-8 -> CP437 conversion, and appends the
 * message into the matching SFMSG<nn>.PTR/.DAT/.IDX using the record
 * layout validated against a live Spitfire install. Netmail (no AREA:
 * tag) is routed to whichever conference has NetMailConf=1 (and,
 * ideally, PublicMsgConf=0 -- see find_netmail_conf). Successfully
 * processed bundle files are moved into a "processed" subfolder of
 * the inbound directory. Anything unrecognized is left alone and
 * logged.
 *
 * -scan (outbound): scans routed conferences (AllowNetRoute=1 OR
 * NetMailConf=1 in SFMCONF.DAT) for locally-authored, not-yet-sent
 * messages (MsgSent=0 in SFMSGxx.PTR), routes each message to a named
 * FTN link, and builds one FTS-0001 packet/bundle per link. Each complete
 * bundle is published to that link's drop directory before only that
 * link's exported messages are marked MsgSent=1. Echomail gets an AREA:
 * tag and SEEN-BY:/PATH:; netmail (parsed
 * from "Name@zone:net/node" embedded in the To: field -- confirmed
 * via real bytes that this is exactly how Spitfire stores a netmail
 * destination) gets neither, but keeps MSGID:/REPLY:/tearline/Origin.
 *
 * All activity from both modes is appended to TOSSER.LOG (in the
 * directory the .exe runs from), in addition to stdout.
 *
 * Usage:
 *   sftoss32.exe -toss [config-file-path]
 *   sftoss32.exe -scan [config-file-path]
 *   sftoss32.exe -check [config-file-path]
 *
 * With no config-file-path, looks for SFTOSS32.CFG in the current
 * directory. One config file serves both modes -- each only requires
 * the directives it actually needs.
 *
 * SFTOSS32.CFG format (one directive per line, case-insensitive
 * keywords, ';' starts a comment):
 *
 * Shared directives outside all LINK blocks:
 *   INBOUND <path>       required for -toss
 *   CONFDIR <path>       required for all modes
 *   WORKDIR <path>       optional; defaults to <CONFDIR>\WORK
 *   MSGDIR  <path>       required for all modes
 *   SYSTEM  <name>       required for -scan
 *   KEEPPROCESSED yes|no optional; default yes
 *   PROCESSEDDIR <path>  optional archive override
 *
 * One or more named links:
 *   [LINK <name>]
 *   ADDRESS <our-addr>   local AKA for this network
 *   HUB     <hub-addr>   physical uplink destination
 *   OUTDIR  <path>       completed-bundle drop directory for this hub
 *   PKTPW   <password>   optional, maximum eight characters
 *   NETMAILZONE <n|n-m>  repeatable; outbound netmail zone routing
 *   AREA <NetIDName>     repeatable; outbound echomail routing
 *
 * Existing flat ADDRESS/HUB/OUTDIR/PKTPW configurations remain supported
 * as one implicit DEFAULT link. AREA and NETMAILZONE require LINK blocks.
 *
 * CONFDIR is where SFMCONF.DAT lives (Spitfire's home dir). WORKDIR is
 * where SFWHOSON.DAT lives and defaults to <CONFDIR>\WORK. MSGDIR is
 * where SFMSGxx.PTR/.DAT/.IDX/.LMR/.SIG/.SEQ live. These are commonly
 * different folders.
 *
 * Known limitations (flagged honestly rather than silently assumed):
 *   - ZIP parsing (inbound) assumes sizes are known up front in the
 *     local file header (general-purpose bit 3 / streaming mode not
 *     handled). Standard for the arcmail tools Irex and most hubs use.
 *   - UTF-8 -> CP437 table covers common accented Latin characters and
 *     typographic punctuation. Anything outside that falls back to
 *     '?'. Extend the table if real traffic shows this happening often.
 *   - The MessageIdx CRCs (FromWhoCRC/ToWhoCRC) use a placeholder
 *     CRC-32, not Spitfire's real (unknown) algorithm.
 *   - Outbound handoff uses per-link drop directories/fileboxes. Traditional
 *     Binkley .FLO trees and FrontDoor/d'Bridge file-attach output are not
 *     implemented in this release.
 */

#define SFTOSS32_VERSION "1.07"
#define SFTOSS32_BUILD_LABEL "Beta 2"
/*
 * Version history:
 *
 * Before the merge, this was two separate programs with independent
 * version lines:
 *
 *   sftoss.exe (inbound), 1.0.0 through 2.03 -- Tier 1 hardening
 *   (dupe detection, single-instance lock, malformed-packet
 *   preservation, threading-corruption fix), the FreeMail-convention
 *   body-storage rewrite (2.0.0), find_netmail_conf's PublicMsgConf
 *   fix (2.01), the PktHeader struct fix (2.02), and the SFTOSS.CFG
 *   config-file switch (2.03).
 *
 *   sfoutbound.exe (outbound), 0.01 through 0.09 -- the whole outbound
 *   pipeline built from scratch: packet/bundle construction, the
 *   NetMail=1 skip-then-real-export arc, the same PktHeader fix
 *   (0.07) that turned out to be the actual root cause blocking every
 *   real send (not the packet password or BinkP session auth, both
 *   real fixes that turned out not to be the blocker), the
 *   SFOUTBOUND.CFG config-file switch (0.04), packet password support
 *   (0.06), a real bundle/entry-naming collision bug (0.05), real
 *   netmail export via "Name@zone:net/node" parsing (0.08), and the
 *   scan-gate fix so a dedicated netmail-only conference actually
 *   gets scanned (0.09).
 *
 * Both lines were proven end-to-end against real traffic before this
 * merge: real threaded echomail, a real AreaFix netmail round trip
 * (password accepted, command parsed, response routed all the way
 * back and displayed correctly), all through a real hub to a real
 * downstream system.
 *
 *   1.0.0 - Merged into sftoss32.exe. One shared copy of every struct
 *           and helper that used to be duplicated across both files
 *           (MsgSystem, MessagePtr, MessageIdx, MessageBody,
 *           PktHeader, ConfEntry, logmsg, load_conf_table, str_upper,
 *           trim) -- reconciled to the more complete version wherever
 *           the two had drifted (ConfEntry's public_msg_conf/
 *           max_line_len, logmsg's single-format-pass approach). One
 *           unified config file (SFTOSS32.CFG) instead of two. Mode
 *           selection via -toss/-scan, mirroring FreeMail's own -ET/
 *           -ES. No functional changes to either mode's actual
 *           behavior -- confirmed via full regression testing against
 *           every real packet and scenario validated under the two
 *           separate programs.
 *   1.01  - Added KEEPPROCESSED yes|no (-toss only, default yes --
 *           unchanged behavior unless set) and PROCESSEDDIR <path> to
 *           control what happens to successfully-processed inbound
 *           files: archive into processed/ (or an overridden
 *           location), or just delete them, matching what most real
 *           tossers do by default rather than accumulating every
 *           packet ever tossed indefinitely.
 *   1.02  - Added a TZUTC: kludge to outbound messages (both echomail
 *           and netmail), computed correctly from the local clock
 *           including DST via portable gmtime()/localtime() comparison
 *           (deliberately not timegm()/mktime() tricks -- confirmed
 *           timegm() doesn't even exist in the MinGW target this
 *           cross-compiles with). Every real inbound message we've
 *           ever studied this whole project carries one; we never
 *           emitted it, and a real receiving system (X-Bit BBS)
 *           showed a wrong "hours ago" figure on a message sent
 *           without one -- the literal displayed date/time was
 *           correct, but converting it to true UTC for a relative-time
 *           display had no offset to work from. Cosmetic/display only,
 *           doesn't affect routing or delivery correctness.
 *   1.03  - Two fixes:
 *           1. -scan now calls wait_for_nodes_free() before touching
 *              anything, same safety check -toss already had. -scan
 *              writes MsgSent=1 directly into .PTR and reads message
 *              bodies from .DAT -- both things a live node could be
 *              actively touching at the same moment -- but this check
 *              had only ever been wired up for -toss, never -scan.
 *           2. Outbound messages now strip high-ASCII bytes (>=0x80)
 *              from the body. Confirmed requirement, not new: SFAME.DOC
 *              states outright that its quote box styles 2/3/4 write
 *              literal CP437 box-drawing bytes into the message body,
 *              and its own author says the mail scanner should strip
 *              or convert them before they reach the real FTN network.
 *              Identified weeks before this build, kept getting
 *              deprioritized until now. Deliberately simple: filters
 *              bytes, never touches a \r. A first attempt tried to be
 *              cleverer -- dropping a line's terminator along with its
 *              content whenever the whole line turned out to be pure
 *              decoration -- to avoid leaving a stray blank line
 *              behind. Testing against a real synthetic quote box
 *              caught a genuine problem with that: dropping the
 *              terminator collapsed the line boundary it was
 *              providing, gluing the real text before and after it
 *              directly together with no separator -- recreating the
 *              tearline-glue failure mode from a different cause. A
 *              decorative row becoming a blank line instead of
 *              disappearing is a minor cosmetic cost, not a tradeoff
 *              worth risking glued text over.
 *   1.04  - High-risk reliability hardening. Added an
 *           atomic cross-mode single-instance lock, fail-closed node checks,
 *           safe empty-body handling, checked/rollback-capable inbound
 *           PTR/IDX/DAT/SIG appends, packet/ZIP failure propagation, strict
 *           packet/body/file I/O checks, atomic outbound bundle publication,
 *           and deferred MsgSent/SIG commits until a complete bundle exists.
 *           Delivery safety is intentionally at-least-once: if the final
 *           post-publication commit fails, the bundle is kept and the run
 *           returns an error rather than risking silent mail loss.
 *           Beta corrections: SFWHOSON.DAT is resolved from WORKDIR
 *           (default <CONFDIR>\WORK), not from the Spitfire home directory,
 *           and its signed UserNo value uses -1 as the idle sentinel.
 *   1.05  - Safety/correctness follow-up: console-interrupt lock cleanup and
 *           richer lock ownership data, exact busy-node diagnostics,
 *           strict conference/netmail configuration validation, message-base
 *           preflight and rollback verification, full 16-bit DAT-range guards,
 *           FTN private-attribute import, non-truncating inbound line handling,
 *           exactly one blank line before the outbound tearline, and a new
 *           read-only -check diagnostic mode. Beta 5 completion polish adds
 *           DAT-capacity notices at 80/90/95 percent with SFPCKMSG guidance,
 *           corrects the empty-scan completion label, aggregates unrelated
 *           inbound-file noise without changing valid packet detection, and
 *           initially used a one-space separator line; Build 2 replaces that
 *           with two true empty packet lines so one survives hub cleanup.
 *   1.06  - Added strict raw-packet and ZIP-entry destination ownership
 *           checks. Foreign packets remain untouched, mixed local/foreign
 *           bundles fail closed, and filename checks are no longer treated
 *           as proof that an inbound packet belongs to this tosser.
 *   1.07  - Multi-network support. Adds named LINK blocks, per-link AKA,
 *           hub, password and outbound drop directory, NetID-based echomail
 *           routing, destination-zone netmail routing, duplicate/ambiguous
 *           route checks, independent per-link publication/commit, and
 *           FreeMail-style UNKNOWN message preservation and automatic retry.
 *           Beta 2 recovers joined CP1252 text and checks inbound bodies
 *           before any imports from a packet or ZIP.
 */

#ifdef SFT_NOCRT
#include "WIN32_COMPAT.H"
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <ctype.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <zlib.h>
#ifdef _WIN32
#include <direct.h>
#include <io.h>
#include <windows.h>
#define MKDIR(p) _mkdir(p)
#define SLEEP_SECONDS(s) Sleep((s) * 1000)
#define OPEN_EXCLUSIVE(path) _open((path), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE)
#define WRITE_FD(fd, buf, len) _write((fd), (buf), (unsigned int)(len))
#define CLOSE_FD(fd) _close(fd)
#define FILE_FD(f) _fileno(f)
#define TRUNCATE_FD(fd, size) _chsize((fd), (long)(size))
#define PROCESS_ID() ((unsigned long)GetCurrentProcessId())
#else
#include <unistd.h>
#define MKDIR(p) mkdir(p, 0777)
#define SLEEP_SECONDS(s) sleep(s)
#define OPEN_EXCLUSIVE(path) open((path), O_WRONLY | O_CREAT | O_EXCL, 0600)
#define WRITE_FD(fd, buf, len) write((fd), (buf), (len))
#define CLOSE_FD(fd) close(fd)
#define FILE_FD(f) fileno(f)
#define TRUNCATE_FD(fd, size) ftruncate((fd), (off_t)(size))
#define PROCESS_ID() ((unsigned long)getpid())
#endif
#endif

/* ---------- on-disk record layouts (validated against a live system) ---------- */
#pragma pack(push, 1)

typedef struct {
    int16_t  MSec;
    uint8_t  NetMailConf;
    uint8_t  MDesc_len;    char MDesc[40];
    uint8_t  MEqual, PublicMsgConf, AllowDelete, PackUnReceived;
    uint16_t DaysOld;
    uint8_t  DelOldThdMsg;
    uint16_t NoOfLines;
    uint8_t  ReadOnly;
    int16_t  PrivSec[5];
    uint8_t  Extra[46];
    uint8_t  AllowNetRoute, MarkAsSent;
    uint8_t  NetIDName_len; char NetIDName[15];
} MsgSystem;    /* 128 bytes */

typedef struct {
    uint8_t  MDate_len;      char MDate[17];
    uint8_t  FromWho_len;    char FromWho[30];
    uint8_t  ToWho_len;      char ToWho[30];
    uint8_t  OrgTo_len;      char OrgTo[30];
    uint8_t  Subject_len;    char Subject[40];
    uint8_t  NetMail, MsgSent, PurgeWhenSent, ThreadMsg, ThreadStart,
             Private, Deleted, Received;
    uint16_t Where;
    uint16_t NumberofRecords;
    int16_t  Conference;
    int32_t  MsgNumber;
    int32_t  OrgMsgNumber;
    uint8_t  FireNetReserved[41];
    uint8_t  NetRoute_len;   char NetRoute[16];
    uint8_t  Extra[24];
} MessagePtr;   /* 256 bytes */

typedef struct {
    int32_t FromWhoCRC, ToWhoCRC, MsgNumber, OrgMsgNumber;
} MessageIdx;   /* 16 bytes */

typedef struct {
    uint8_t len;
    char    MsgData[127];
} MessageBody;  /* 128 bytes */

/* FIXED: this struct was wrong from the start of the project, in two
 * compounding ways -- confirmed by tracing hpt's (Husky Project's real
 * tosser) actual byte-by-byte packet reading code directly, and cross-
 * checked against SBBSecho's own struct definition:
 *   1. An extra 'serial' uint16 field was inserted right after
 *      prod_code_low that doesn't exist in the real FTS-0001 Type-2+
 *      layout at all -- shifting everything from 'password' onward by
 *      2 bytes relative to where a real reader expects them.
 *   2. The 'cwcopy' field (a byte-swapped copy of the capability word,
 *      used by real readers to confirm "this is a genuine Type-2+
 *      packet") was missing entirely.
 * Net effect: a strict reader (hpt) couldn't validate Type-2+
 * compliance, fell back to the older/simpler Type-2 (FTS-1) layout,
 * and read the zone field from a position that -- in our old struct --
 * fell inside the tail of the password field. That's exactly why a
 * real rejected packet showed a nonsense zone value: it was reading
 * literal password characters as a zone number.
 *
 * This layout is hpt's confirmed real read order, byte for byte. Zone
 * is written at BOTH the early position (offset 34, what hpt actually
 * reads) and the late position (offset 46, what SBBSecho's own struct
 * treats as canonical) -- same value in both places, for correctness
 * regardless of which convention a given reader follows. */
typedef struct {
    uint16_t orig_node, dest_node, year, month, day, hour, minute, second, baud;
    uint16_t pkt_type, orig_net, dest_net;
    uint8_t  prod_code_low, prod_rev_major;
    uint8_t  password[8];
    uint16_t orig_zone, dest_zone;      /* early position -- hpt reads zone from HERE */
    uint16_t aux_net;
    uint16_t cwcopy;                    /* byte-swapped copy of cword -- Type-2+ signal */
    uint8_t  prod_code_high, prod_rev_minor;
    uint16_t cword;                     /* capability word, validated against cwcopy */
    uint16_t orig_zone2, dest_zone2;    /* late position -- some readers treat this as canonical */
    uint16_t orig_point, dest_point;
    uint8_t  product_specific[4];
} PktHeader;    /* 58 bytes */

typedef struct {
    char from[36];
    char to[36];
    char subject[72];
    char date[20];
    uint16_t times_read;
    uint16_t dest_node;
    uint16_t orig_node;
    uint16_t cost;
    uint16_t orig_net;
    uint16_t dest_net;
    uint16_t dest_zone;
    uint16_t orig_zone;
    uint16_t dest_point;
    uint16_t orig_point;
    uint16_t reply_to;
    uint16_t attr;
    uint16_t next_reply;
} FidoMsgHeader; /* standard Fido/Opus *.MSG header: 190 bytes */

#pragma pack(pop)

/* ---------- logging / process cleanup ---------- */
static FILE *g_log = NULL;
static char g_active_lockpath[512] = "";
static char g_unknown_dir[512] = "";
static void get_exe_dir(char *out, size_t outsz);
static __attribute__((noinline)) unsigned char *read_whole_file(const char *path, size_t *out_len);

#ifdef _WIN32
static BOOL WINAPI sftoss_console_handler(DWORD event_type) {
    if (event_type == CTRL_C_EVENT || event_type == CTRL_BREAK_EVENT ||
        event_type == CTRL_CLOSE_EVENT || event_type == CTRL_LOGOFF_EVENT ||
        event_type == CTRL_SHUTDOWN_EVENT) {
        if (g_active_lockpath[0]) DeleteFileA(g_active_lockpath);
        return FALSE; /* allow the normal Windows termination path to continue */
    }
    return FALSE;
}
static void install_cleanup_handlers(void) {
    SetConsoleCtrlHandler(sftoss_console_handler, TRUE);
}
#else
static void sftoss_signal_handler(int sig) {
    if (g_active_lockpath[0]) unlink(g_active_lockpath);
    _exit(128 + sig);
}
static void install_cleanup_handlers(void) {
    signal(SIGINT, sftoss_signal_handler);
    signal(SIGTERM, sftoss_signal_handler);
}
#endif

static void logmsg(const char *fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    time_t t = time(NULL);
    struct tm *tmv = localtime(&t);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tmv);

    printf("[%s] %s\n", ts, buf);
    if (g_log) {
        fprintf(g_log, "[%s] %s\n", ts, buf);
        fflush(g_log);
    }
}

/* ---------- conference table ---------- */
#define MAX_CONFS 200
typedef struct {
    int conf_num;              /* 1-based */
    char description[41];      /* conference description */
    char netid[16];            /* uppercased, null-terminated */
    int allow_net_route;
    int net_mail_conf;
    int public_msg_conf;       /* "Public Messages Only" -- used alongside
                                 * net_mail_conf to tell a genuine private
                                 * netmail area apart from an echomail
                                 * conference that merely allows netmail-
                                 * style addressing too (see find_netmail_conf) */
    int max_line_len;          /* from NoOfLines field -- UI calls this "Maximum Msg Length".
                                 * Parsed but currently unused: body chunking is now a fixed
                                 * 127-byte flat chop (FreeMail's convention), not a per-
                                 * conference word-wrap width. Kept around in case it's
                                 * needed again -- cheap to parse, costs nothing idle. */
} ConfEntry;

static ConfEntry g_confs[MAX_CONFS];
static int g_conf_count = 0;
static int g_netmail_conf = -1;

static void str_upper(char *s) {
    for (; *s; s++) *s = (char)toupper((unsigned char)*s);
}

/* ---------- SFTOSS.CFG loader ---------- */

/* ---------- address parsing: "zone:net/node" or "zone:net/node.point" ---------- */
typedef struct { int zone, net, node, point; } FtnAddr;

static int parse_addr(const char *s, FtnAddr *out) {
    out->zone = out->net = out->node = out->point = 0;
    int n = sscanf(s, "%d:%d/%d.%d", &out->zone, &out->net, &out->node, &out->point);
    if (n < 3) {
        n = sscanf(s, "%d:%d/%d", &out->zone, &out->net, &out->node);
        if (n < 3) return -1;
    }
    return 0;
}

/* Unified configuration. Legacy flat ADDRESS/HUB/OUTDIR/PKTPW remains
 * supported as one implicit link. Multi-network configurations use named
 * [LINK ...] blocks. */
#define MAX_LINKS 16
#define MAX_LINK_AREAS 256
#define MAX_ZONE_RANGES 32

typedef struct {
    int first;
    int last;
} ZoneRange;

typedef struct {
    char name[32];
    char outdir[256];
    char pkt_password[9];
    FtnAddr our_addr;
    FtnAddr hub_addr;
    char areas[MAX_LINK_AREAS][16];
    int area_count;
    ZoneRange zones[MAX_ZONE_RANGES];
    int zone_count;
    int have_address, have_hub, have_outdir;
} LinkConfig;

typedef struct {
    char inbound[256];
    char confdir[256];
    char workdir[256];
    char msgdir[256];
    char system_name[64];
    char processed_dir[256];
    int keep_processed;
    int have_inbound, have_confdir, have_msgdir, have_system;

    /* Legacy fields are retained for source/binary compatibility and are
     * converted to links[0] after parsing. */
    char outdir[256];
    char pkt_password[9];
    FtnAddr our_addr;
    FtnAddr hub_addr;
    int have_outdir, have_address, have_hub;

    int link_count;
    int block_mode;
    int legacy_link_directives;
    LinkConfig links[MAX_LINKS];
} Sftoss32Config;

static Sftoss32Config *g_runtime_cfg = NULL;

static Sftoss32Config g_runtime_config;

/* Trims leading/trailing whitespace and CR/LF in place. */
static char *trim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    size_t l = strlen(s);
    while (l > 0 && (s[l-1] == '\r' || s[l-1] == '\n' || s[l-1] == ' ' || s[l-1] == '\t')) s[--l] = 0;
    return s;
}

static int set_config_text(char *dest, size_t destsz, const char *value,
                           const char *directive) {
    size_t len = strlen(value);
    if (len == 0) {
        logmsg("Config directive %s has an empty value\n", directive);
        return -1;
    }
    if (len >= destsz) {
        logmsg("Config directive %s is too long (maximum %lu characters)\n",
                directive, (unsigned long)(destsz - 1));
        return -1;
    }
    memcpy(dest, value, len + 1);
    return 0;
}

static void normalize_config_path(char *path) {
#ifdef _WIN32
    for (char *p = path; *p; p++) if (*p == '/') *p = '\\';
#else
    (void)path;
#endif
}

static int addr_equal(const FtnAddr *a, const FtnAddr *b) {
    return a->zone == b->zone && a->net == b->net &&
           a->node == b->node && a->point == b->point;
}

static int parse_zone_range(const char *value, ZoneRange *out) {
    char *end = NULL;
    long first = strtol(value, &end, 10);
    if (end == value || first < 1 || first > 65535) return -1;
    while (*end == ' ' || *end == '\t') end++;
    long last = first;
    if (*end == '-') {
        const char *p = end + 1;
        while (*p == ' ' || *p == '\t') p++;
        char *end2 = NULL;
        last = strtol(p, &end2, 10);
        if (end2 == p || last < 1 || last > 65535) return -1;
        while (*end2 == ' ' || *end2 == '\t') end2++;
        if (*end2) return -1;
    } else if (*end) {
        return -1;
    }
    if (last < first) return -1;
    out->first = (int)first;
    out->last = (int)last;
    return 0;
}

static int add_link_area(LinkConfig *link, const char *value) {
    if (!link) {
        logmsg("Internal config error: AREA has no active LINK\n");
        return -1;
    }
    if (link->area_count >= MAX_LINK_AREAS) {
        logmsg("Too many AREA directives in link %s (maximum %d)\n",
                link->name, MAX_LINK_AREAS);
        return -1;
    }
    char area[16];
    if (set_config_text(area, sizeof(area), value, "AREA") != 0) return -1;
    str_upper(area);
    for (int i = 0; i < link->area_count; i++) {
        if (strcmp(link->areas[i], area) == 0) {
            logmsg("Duplicate AREA '%s' in link %s\n", area, link->name);
            return -1;
        }
    }
    memcpy(link->areas[link->area_count++], area, sizeof(area));
    return 0;
}

static int finalize_legacy_link(Sftoss32Config *cfg) {
    if (!cfg->legacy_link_directives) return 0;
    if (cfg->block_mode) {
        logmsg("Cannot mix legacy ADDRESS/HUB/OUTDIR/PKTPW directives with [LINK ...] blocks\n");
        return -1;
    }
    cfg->link_count = 1;
    LinkConfig *l = &cfg->links[0];
    memset(l, 0, sizeof(*l));
    snprintf(l->name, sizeof(l->name), "DEFAULT");
    l->our_addr = cfg->our_addr;
    l->hub_addr = cfg->hub_addr;
    l->have_address = cfg->have_address;
    l->have_hub = cfg->have_hub;
    l->have_outdir = cfg->have_outdir;
    snprintf(l->outdir, sizeof(l->outdir), "%s", cfg->outdir);
    snprintf(l->pkt_password, sizeof(l->pkt_password), "%s", cfg->pkt_password);
    return 0;
}

static __attribute__((noinline)) int load_config(const char *path, Sftoss32Config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->keep_processed = 1;
    int parse_errors = 0;
    int current_link = -1;
    FILE *f = fopen(path, "r");
    if (!f) {
        logmsg("Could not open config file: %s\n", path);
        return -1;
    }

    char line[512];
    int line_no = 0;
    while (fgets(line, sizeof(line), f)) {
        line_no++;
        char *p = trim(line);
        if (*p == 0 || *p == ';') continue;

        if (*p == '[') {
            char *close = strchr(p, ']');
            if (!close || trim(close + 1)[0]) {
                logmsg("Malformed section header on config line %d\n", line_no);
                parse_errors++;
                continue;
            }
            *close = 0;
            char *inside = trim(p + 1);
            if (strncasecmp(inside, "LINK", 4) != 0 ||
                (inside[4] != ' ' && inside[4] != '\t')) {
                logmsg("Unknown config section [%s] on line %d\n", inside, line_no);
                parse_errors++;
                continue;
            }
            char *name = trim(inside + 4);
            if (!name[0] || strlen(name) >= sizeof(cfg->links[0].name)) {
                logmsg("Invalid or too-long LINK name on line %d\n", line_no);
                parse_errors++;
                continue;
            }
            if (cfg->legacy_link_directives) {
                logmsg("Cannot mix legacy link directives with [LINK ...] blocks (line %d)\n", line_no);
                parse_errors++;
                continue;
            }
            if (cfg->link_count >= MAX_LINKS) {
                logmsg("Too many LINK sections (maximum %d)\n", MAX_LINKS);
                parse_errors++;
                continue;
            }
            for (int i = 0; i < cfg->link_count; i++) {
                if (strcasecmp(cfg->links[i].name, name) == 0) {
                    logmsg("Duplicate LINK name '%s'\n", name);
                    parse_errors++;
                }
            }
            current_link = cfg->link_count++;
            memset(&cfg->links[current_link], 0, sizeof(cfg->links[current_link]));
            snprintf(cfg->links[current_link].name, sizeof(cfg->links[current_link].name), "%s", name);
            str_upper(cfg->links[current_link].name);
            cfg->block_mode = 1;
            continue;
        }

        char keyword[32] = "";
        int kw_len = 0;
        while (p[kw_len] && p[kw_len] != ' ' && p[kw_len] != '\t' && kw_len < 31) kw_len++;
        memcpy(keyword, p, kw_len);
        keyword[kw_len] = 0;
        str_upper(keyword);
        char *value = trim(p + kw_len);

        if (strcmp(keyword, "INBOUND") == 0) {
            if (current_link >= 0) { logmsg("INBOUND must be outside LINK blocks (line %d)\n", line_no); parse_errors++; }
            else if (set_config_text(cfg->inbound, sizeof(cfg->inbound), value, "INBOUND") == 0) cfg->have_inbound = 1;
            else parse_errors++;
        } else if (strcmp(keyword, "CONFDIR") == 0) {
            if (current_link >= 0) { logmsg("CONFDIR must be outside LINK blocks (line %d)\n", line_no); parse_errors++; }
            else if (set_config_text(cfg->confdir, sizeof(cfg->confdir), value, "CONFDIR") == 0) cfg->have_confdir = 1;
            else parse_errors++;
        } else if (strcmp(keyword, "WORKDIR") == 0) {
            if (current_link >= 0) { logmsg("WORKDIR must be outside LINK blocks (line %d)\n", line_no); parse_errors++; }
            else if (set_config_text(cfg->workdir, sizeof(cfg->workdir), value, "WORKDIR") != 0) parse_errors++;
        } else if (strcmp(keyword, "MSGDIR") == 0) {
            if (current_link >= 0) { logmsg("MSGDIR must be outside LINK blocks (line %d)\n", line_no); parse_errors++; }
            else if (set_config_text(cfg->msgdir, sizeof(cfg->msgdir), value, "MSGDIR") == 0) cfg->have_msgdir = 1;
            else parse_errors++;
        } else if (strcmp(keyword, "SYSTEM") == 0) {
            if (current_link >= 0) { logmsg("SYSTEM must be outside LINK blocks (line %d)\n", line_no); parse_errors++; }
            else if (set_config_text(cfg->system_name, sizeof(cfg->system_name), value, "SYSTEM") == 0) cfg->have_system = 1;
            else parse_errors++;
        } else if (strcmp(keyword, "KEEPPROCESSED") == 0) {
            if (current_link >= 0) { logmsg("KEEPPROCESSED must be outside LINK blocks (line %d)\n", line_no); parse_errors++; continue; }
            char valupper[16];
            snprintf(valupper, sizeof(valupper), "%s", value); str_upper(valupper);
            if (strcmp(valupper, "NO") == 0 || strcmp(valupper, "N") == 0 || strcmp(valupper, "0") == 0) cfg->keep_processed = 0;
            else if (strcmp(valupper, "YES") == 0 || strcmp(valupper, "Y") == 0 || strcmp(valupper, "1") == 0) cfg->keep_processed = 1;
            else { logmsg("Invalid KEEPPROCESSED value '%s'\n", value); parse_errors++; }
        } else if (strcmp(keyword, "PROCESSEDDIR") == 0) {
            if (current_link >= 0) { logmsg("PROCESSEDDIR must be outside LINK blocks (line %d)\n", line_no); parse_errors++; }
            else if (set_config_text(cfg->processed_dir, sizeof(cfg->processed_dir), value, "PROCESSEDDIR") != 0) parse_errors++;
        } else if (strcmp(keyword, "ADDRESS") == 0 || strcmp(keyword, "HUB") == 0 ||
                   strcmp(keyword, "OUTDIR") == 0 || strcmp(keyword, "PKTPW") == 0 ||
                   strcmp(keyword, "AREA") == 0 || strcmp(keyword, "NETMAILZONE") == 0) {
            LinkConfig *l = NULL;
            if (current_link >= 0) l = &cfg->links[current_link];
            else {
                if (cfg->block_mode) {
                    logmsg("%s must be inside a LINK block in multi-link mode (line %d)\n", keyword, line_no);
                    parse_errors++;
                    continue;
                }
                if (strcmp(keyword, "AREA") == 0 || strcmp(keyword, "NETMAILZONE") == 0) {
                    logmsg("%s requires [LINK ...] block syntax (line %d)\n", keyword, line_no);
                    parse_errors++;
                    continue;
                }
                cfg->legacy_link_directives = 1;
            }

            if (strcmp(keyword, "ADDRESS") == 0) {
                FtnAddr a;
                if (parse_addr(value, &a) != 0) { logmsg("Invalid ADDRESS value: %s\n", value); parse_errors++; }
                else if (l) { l->our_addr = a; l->have_address = 1; }
                else { cfg->our_addr = a; cfg->have_address = 1; }
            } else if (strcmp(keyword, "HUB") == 0) {
                FtnAddr a;
                if (parse_addr(value, &a) != 0) { logmsg("Invalid HUB value: %s\n", value); parse_errors++; }
                else if (l) { l->hub_addr = a; l->have_hub = 1; }
                else { cfg->hub_addr = a; cfg->have_hub = 1; }
            } else if (strcmp(keyword, "OUTDIR") == 0) {
                if (l) { if (set_config_text(l->outdir, sizeof(l->outdir), value, "OUTDIR") == 0) l->have_outdir = 1; else parse_errors++; }
                else { if (set_config_text(cfg->outdir, sizeof(cfg->outdir), value, "OUTDIR") == 0) cfg->have_outdir = 1; else parse_errors++; }
            } else if (strcmp(keyword, "PKTPW") == 0) {
                if (strlen(value) > 8) { logmsg("PKTPW may contain at most 8 characters\n"); parse_errors++; }
                else if (l) { if (set_config_text(l->pkt_password, sizeof(l->pkt_password), value, "PKTPW") != 0) parse_errors++; }
                else { if (set_config_text(cfg->pkt_password, sizeof(cfg->pkt_password), value, "PKTPW") != 0) parse_errors++; }
            } else if (strcmp(keyword, "AREA") == 0) {
                if (!l) {
                    logmsg("AREA requires an active [LINK ...] block (line %d)\n", line_no);
                    parse_errors++;
                } else if (add_link_area(l, value) != 0) parse_errors++;
            } else {
                ZoneRange zr;
                if (!l) {
                    logmsg("NETMAILZONE requires an active [LINK ...] block (line %d)\n", line_no);
                    parse_errors++;
                } else if (parse_zone_range(value, &zr) != 0) {
                    logmsg("Invalid NETMAILZONE value '%s'\n", value);
                    parse_errors++;
                } else if (l->zone_count >= MAX_ZONE_RANGES) {
                    logmsg("Too many NETMAILZONE directives in link %s\n", l->name);
                    parse_errors++;
                } else {
                    l->zones[l->zone_count++] = zr;
                }
            }
        } else {
            logmsg("Warning: unrecognized config directive '%s' -- ignored\n", keyword);
        }
    }
    if (fclose(f) != 0) {
        logmsg("Could not close config file cleanly: %s\n", path);
        return -1;
    }
    if (finalize_legacy_link(cfg) != 0) parse_errors++;
    if (parse_errors) return -1;

    if (!cfg->workdir[0] && cfg->have_confdir) {
#ifdef _WIN32
        int n = snprintf(cfg->workdir, sizeof(cfg->workdir), "%s\\WORK", cfg->confdir);
#else
        int n = snprintf(cfg->workdir, sizeof(cfg->workdir), "%s/WORK", cfg->confdir);
#endif
        if (n < 0 || (size_t)n >= sizeof(cfg->workdir)) {
            logmsg("Derived WORKDIR path is too long\n");
            return -1;
        }
    }
    normalize_config_path(cfg->inbound);
    normalize_config_path(cfg->confdir);
    normalize_config_path(cfg->workdir);
    normalize_config_path(cfg->msgdir);
    normalize_config_path(cfg->processed_dir);
    for (int i = 0; i < cfg->link_count; i++) normalize_config_path(cfg->links[i].outdir);
    return 0;
}

static __attribute__((noinline)) int require_toss_fields(Sftoss32Config *cfg) {
    int ok = 1;
    if (!cfg->have_inbound) { logmsg("Config missing required INBOUND directive (needed for -toss)\n"); ok = 0; }
    if (!cfg->have_confdir) { logmsg("Config missing required CONFDIR directive\n"); ok = 0; }
    if (!cfg->have_msgdir)  { logmsg("Config missing required MSGDIR directive\n"); ok = 0; }
    if (cfg->link_count < 1) { logmsg("Config must define at least one FTN link/address\n"); ok = 0; }
    return ok;
}

static __attribute__((noinline)) int require_scan_fields(Sftoss32Config *cfg) {
    int ok = 1;
    if (!cfg->have_system)  { logmsg("Config missing required SYSTEM directive (needed for -scan)\n"); ok = 0; }
    if (!cfg->have_confdir) { logmsg("Config missing required CONFDIR directive\n"); ok = 0; }
    if (!cfg->have_msgdir)  { logmsg("Config missing required MSGDIR directive\n"); ok = 0; }
    if (cfg->link_count < 1) { logmsg("Config must define at least one FTN link\n"); ok = 0; }
    for (int i = 0; i < cfg->link_count; i++) {
        LinkConfig *l = &cfg->links[i];
        if (!l->have_address) { logmsg("LINK %s missing ADDRESS\n", l->name); ok = 0; }
        if (!l->have_hub) { logmsg("LINK %s missing HUB\n", l->name); ok = 0; }
        if (!l->have_outdir) { logmsg("LINK %s missing OUTDIR\n", l->name); ok = 0; }
        if (cfg->block_mode && l->zone_count < 1) { logmsg("LINK %s missing NETMAILZONE\n", l->name); ok = 0; }
    }
    return ok;
}

static void copy_pascal_text(char *out, size_t outsz,
                             uint8_t stored_len, const char *stored, size_t stored_cap) {
    size_t len = stored_len;
    if (len > stored_cap) len = stored_cap;
    if (len >= outsz) len = outsz - 1;
    memcpy(out, stored, len);
    out[len] = 0;
    while (len > 0 && (out[len - 1] == ' ' || out[len - 1] == '\t' ||
                       out[len - 1] == '\r' || out[len - 1] == '\n'))
        out[--len] = 0;
    size_t lead = 0;
    while (out[lead] == ' ' || out[lead] == '\t') lead++;
    if (lead) memmove(out, out + lead, strlen(out + lead) + 1);
}

static __attribute__((noinline)) int require_check_fields(Sftoss32Config *cfg) {
    int ok = 1;
    if (!cfg->have_confdir) { logmsg("Config missing required CONFDIR directive\n"); ok = 0; }
    if (!cfg->have_msgdir)  { logmsg("Config missing required MSGDIR directive\n"); ok = 0; }
    if (cfg->link_count < 1) { logmsg("Config must define at least one FTN link/address\n"); ok = 0; }
    return ok;
}

static int load_conf_table(const char *confdir) {
    char path[512];
    int pn = snprintf(path, sizeof(path), "%s/SFMCONF.DAT", confdir);
    if (pn < 0 || (size_t)pn >= sizeof(path)) {
        logmsg("FATAL: CONFDIR path is too long to locate SFMCONF.DAT");
        return -1;
    }

    FILE *f = fopen(path, "rb");
    if (!f) {
        logmsg("FATAL: could not open %s", path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        logmsg("FATAL: could not size %s", path);
        fclose(f);
        return -1;
    }
    long file_size = ftell(f);
    if (file_size < 0 || (file_size % (long)sizeof(MsgSystem)) != 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        logmsg("FATAL: %s is not aligned to %lu-byte MsgSystem records",
               path, (unsigned long)sizeof(MsgSystem));
        fclose(f);
        return -1;
    }
    long record_count = file_size / (long)sizeof(MsgSystem);
    if (record_count == 0) {
        logmsg("FATAL: %s contains no conference records", path);
        fclose(f);
        return -1;
    }
    if (record_count > MAX_CONFS) {
        logmsg("FATAL: %s contains %ld conferences; build limit is %d",
               path, record_count, MAX_CONFS);
        fclose(f);
        return -1;
    }

    g_conf_count = 0;
    g_netmail_conf = -1;
    MsgSystem rec;
    for (int conf_num = 1; conf_num <= (int)record_count; conf_num++) {
        if (fread(&rec, sizeof(rec), 1, f) != 1) {
            logmsg("FATAL: short read in %s at conference %d", path, conf_num);
            fclose(f);
            return -1;
        }
        ConfEntry *e = &g_confs[g_conf_count];
        memset(e, 0, sizeof(*e));
        e->conf_num = conf_num;
        e->allow_net_route = rec.AllowNetRoute ? 1 : 0;
        e->net_mail_conf   = rec.NetMailConf ? 1 : 0;
        e->public_msg_conf = rec.PublicMsgConf ? 1 : 0;
        e->max_line_len    = rec.NoOfLines ? rec.NoOfLines : 79;
        if (e->max_line_len > 127) e->max_line_len = 127;
        copy_pascal_text(e->description, sizeof(e->description),
                         rec.MDesc_len, rec.MDesc, sizeof(rec.MDesc));
        copy_pascal_text(e->netid, sizeof(e->netid),
                         rec.NetIDName_len, rec.NetIDName, sizeof(rec.NetIDName));
        str_upper(e->netid);
        g_conf_count++;
    }
    if (fclose(f) != 0) {
        logmsg("FATAL: could not close %s cleanly", path);
        return -1;
    }
    logmsg("Loaded %d conference(s) from SFMCONF.DAT", g_conf_count);
    return 0;
}

static int valid_area_tag(const char *tag) {
    if (!tag || !tag[0]) return 0;
    if (strcmp(tag, "*") == 0) return 1;
    for (const unsigned char *p = (const unsigned char *)tag; *p; p++) {
        if (*p <= 0x20 || *p == 0x7f || *p == ':') return 0;
    }
    return 1;
}

/* Validates routing before any message-base operation. A duplicate AREA tag
 * or ambiguous dedicated netmail conference is unsafe because first-match
 * behavior can silently route a message to the wrong Spitfire conference. */
static int find_conf_index_by_area_tag(const char *tag) {
    char upper_tag[32];
    snprintf(upper_tag, sizeof(upper_tag), "%s", tag ? tag : "");
    str_upper(upper_tag);
    for (int i = 0; i < g_conf_count; i++) {
        if (g_confs[i].allow_net_route && strcmp(g_confs[i].netid, upper_tag) == 0)
            return i;
    }
    return -1;
}

static int link_has_area(const LinkConfig *link, const char *tag) {
    char upper[16];
    snprintf(upper, sizeof(upper), "%s", tag ? tag : "");
    str_upper(upper);
    for (int i = 0; i < link->area_count; i++)
        if (strcmp(link->areas[i], upper) == 0) return 1;
    return 0;
}

static int find_link_by_area(const Sftoss32Config *cfg, const char *tag) {
    if (!cfg || cfg->link_count < 1) return -1;
    if (!cfg->block_mode) return 0;
    int found = -1;
    for (int i = 0; i < cfg->link_count; i++) {
        if (link_has_area(&cfg->links[i], tag)) {
            if (found >= 0) return -2;
            found = i;
        }
    }
    return found;
}

static int find_link_by_netmail_zone(const Sftoss32Config *cfg, int zone) {
    if (!cfg || cfg->link_count < 1) return -1;
    if (!cfg->block_mode) return 0;
    int found = -1;
    for (int i = 0; i < cfg->link_count; i++) {
        for (int j = 0; j < cfg->links[i].zone_count; j++) {
            if (zone >= cfg->links[i].zones[j].first && zone <= cfg->links[i].zones[j].last) {
                if (found >= 0 && found != i) return -2;
                found = i;
            }
        }
    }
    return found;
}

static int packet_dest_addr(const PktHeader *hdr, FtnAddr *out) {
    if (!hdr || !out) return -1;
    out->zone = hdr->dest_zone2 ? hdr->dest_zone2 : hdr->dest_zone;
    out->net = hdr->dest_net;
    out->node = hdr->dest_node;
    out->point = hdr->dest_point;
    return 0;
}

static int packet_orig_addr(const PktHeader *hdr, FtnAddr *out) {
    if (!hdr || !out) return -1;
    out->zone = hdr->orig_zone2 ? hdr->orig_zone2 : hdr->orig_zone;
    out->net = hdr->orig_net;
    out->node = hdr->orig_node;
    out->point = hdr->orig_point;
    return 0;
}

static int packet_dest_matches_link(const PktHeader *hdr, const LinkConfig *link) {
    FtnAddr d;
    packet_dest_addr(hdr, &d);
    if (d.net != link->our_addr.net || d.node != link->our_addr.node ||
        d.point != link->our_addr.point) return 0;
    /* Preserve v1.06 compatibility: a zero packet zone may match the configured
     * AKA when net/node/point agree. A nonzero zone must match exactly. */
    return d.zone == 0 || link->our_addr.zone == 0 || d.zone == link->our_addr.zone;
}

static int find_link_by_packet_dest(const Sftoss32Config *cfg, const PktHeader *hdr) {
    int found = -1;
    for (int i = 0; cfg && i < cfg->link_count; i++) {
        if (packet_dest_matches_link(hdr, &cfg->links[i])) {
            if (found >= 0) return -2;
            found = i;
        }
    }
    return found;
}

static int packet_password_matches(const PktHeader *hdr, const LinkConfig *link) {
    if (!link->pkt_password[0]) return 1;
    char got[9];
    memcpy(got, hdr->password, 8);
    got[8] = 0;
    for (int i = 7; i >= 0 && (got[i] == 0 || got[i] == ' '); i--) got[i] = 0;
    return strcasecmp(got, link->pkt_password) == 0;
}

/* Validates both Spitfire's conference map and the configured link map before
 * any message-base operation. */
static int validate_conference_configuration(int verbose) {
    int errors = 0;
    int narrow_matches[MAX_CONFS], narrow_count = 0;
    int broad_matches[MAX_CONFS], broad_count = 0;
    g_netmail_conf = -1;

    for (int i = 0; i < g_conf_count; i++) {
        ConfEntry *e = &g_confs[i];
        if (verbose && (e->allow_net_route || e->net_mail_conf)) {
            logmsg("  conf %d: '%s'  AREA=%s  route=%s  netmail=%s  public-only=%s",
                   e->conf_num, e->description[0] ? e->description : "(unnamed)",
                   e->netid[0] ? e->netid : "(none)",
                   e->allow_net_route ? "yes" : "no",
                   e->net_mail_conf ? "yes" : "no",
                   e->public_msg_conf ? "yes" : "no");
        }

        if (e->allow_net_route && !valid_area_tag(e->netid)) {
            logmsg("ERROR: routed conference %d ('%s') has an empty or malformed NetIDName/AREA tag",
                   e->conf_num, e->description);
            errors++;
        }
        if (e->netid[0]) {
            for (int j = 0; j < i; j++) {
                if (g_confs[j].netid[0] && strcmp(g_confs[j].netid, e->netid) == 0) {
                    logmsg("ERROR: duplicate Net ID '%s' in conferences %d and %d",
                           e->netid, g_confs[j].conf_num, e->conf_num);
                    errors++;
                }
            }
        }

        if (e->net_mail_conf) {
            broad_matches[broad_count++] = e->conf_num;
            if (!e->public_msg_conf) narrow_matches[narrow_count++] = e->conf_num;
        }
    }

    if (narrow_count == 1) g_netmail_conf = narrow_matches[0];
    else if (narrow_count > 1) {
        logmsg("ERROR: multiple conferences qualify as dedicated netmail areas");
        errors++;
    } else if (broad_count == 1) {
        g_netmail_conf = broad_matches[0];
        logmsg("WARNING: using conference %d as the sole NetMailConf conference", g_netmail_conf);
    } else if (broad_count > 1) {
        logmsg("ERROR: netmail routing is ambiguous: multiple NetMailConf conferences exist");
        errors++;
    }
    return errors ? -1 : 0;
}

static int validate_link_configuration(Sftoss32Config *cfg, int verbose) {
    int errors = 0;
    if (!cfg || cfg->link_count < 1) {
        logmsg("ERROR: no FTN links are configured");
        return -1;
    }
    for (int i = 0; i < cfg->link_count; i++) {
        LinkConfig *l = &cfg->links[i];
        if (!l->have_address) { logmsg("ERROR: LINK %s is missing ADDRESS", l->name); errors++; }
        if (!l->have_hub) { logmsg("ERROR: LINK %s is missing HUB", l->name); errors++; }
        if (!l->have_outdir) { logmsg("ERROR: LINK %s is missing OUTDIR", l->name); errors++; }
        if (cfg->block_mode && l->zone_count == 0) { logmsg("ERROR: LINK %s is missing NETMAILZONE", l->name); errors++; }
        if (verbose) {
            logmsg("  [%s] address=%d:%d/%d.%d hub=%d:%d/%d.%d out=%s password=%s areas=%d zone-rules=%d",
                   l->name, l->our_addr.zone, l->our_addr.net, l->our_addr.node, l->our_addr.point,
                   l->hub_addr.zone, l->hub_addr.net, l->hub_addr.node, l->hub_addr.point,
                   l->outdir[0] ? l->outdir : "(missing)", l->pkt_password[0] ? "set" : "none",
                   l->area_count, l->zone_count);
        }
        for (int a = 0; a < l->zone_count; a++) for (int b = a + 1; b < l->zone_count; b++) {
            if (l->zones[a].first <= l->zones[b].last && l->zones[b].first <= l->zones[a].last) {
                logmsg("ERROR: overlapping NETMAILZONE rules inside LINK %s", l->name);
                errors++;
            }
        }
        for (int j = i + 1; j < cfg->link_count; j++) {
            LinkConfig *r = &cfg->links[j];
            if (strcasecmp(l->name, r->name) == 0) { logmsg("ERROR: duplicate LINK name %s", l->name); errors++; }
            if (l->have_address && r->have_address && addr_equal(&l->our_addr, &r->our_addr)) {
                logmsg("ERROR: links %s and %s use the same local ADDRESS", l->name, r->name); errors++;
            }
            if (l->have_hub && r->have_hub && addr_equal(&l->hub_addr, &r->hub_addr)) {
                logmsg("ERROR: links %s and %s use the same HUB", l->name, r->name); errors++;
            }
            if (l->outdir[0] && r->outdir[0] && strcasecmp(l->outdir, r->outdir) == 0) {
                logmsg("ERROR: links %s and %s use the same OUTDIR", l->name, r->name); errors++;
            }
            for (int a = 0; a < l->area_count; a++) {
                if (link_has_area(r, l->areas[a])) {
                    logmsg("ERROR: AREA %s is assigned to both %s and %s", l->areas[a], l->name, r->name);
                    errors++;
                }
            }
            for (int a = 0; a < l->zone_count; a++) for (int b = 0; b < r->zone_count; b++) {
                if (l->zones[a].first <= r->zones[b].last && r->zones[b].first <= l->zones[a].last) {
                    logmsg("ERROR: NETMAILZONE ranges overlap between %s and %s", l->name, r->name);
                    errors++;
                }
            }
        }
        for (int a = 0; a < l->area_count; a++) {
            int ci = find_conf_index_by_area_tag(l->areas[a]);
            if (ci < 0) {
                logmsg("ERROR: LINK %s AREA %s does not exist as a routed Net ID in SFMCONF.DAT", l->name, l->areas[a]);
                errors++;
            }
        }
    }
    if (cfg->block_mode) {
        for (int i = 0; i < g_conf_count; i++) {
            ConfEntry *e = &g_confs[i];
            if (!e->allow_net_route || strcmp(e->netid, "*") == 0) continue;
            int li = find_link_by_area(cfg, e->netid);
            if (li < 0) {
                logmsg("ERROR: routed conference %d AREA %s is not assigned to any LINK",
                       e->conf_num, e->netid);
                errors++;
            }
        }
    }
    return errors ? -1 : 0;
}

static int find_conf_by_area_tag(const char *tag) {
    char upper_tag[32];
    strncpy(upper_tag, tag, sizeof(upper_tag) - 1);
    upper_tag[sizeof(upper_tag) - 1] = 0;
    str_upper(upper_tag);

    for (int i = 0; i < g_conf_count; i++) {
        if (!g_confs[i].allow_net_route) continue;
        if (strcmp(g_confs[i].netid, upper_tag) == 0)
            return g_confs[i].conf_num;
    }
    return -1;
}

/* Mirrors SBBSecho's convention: a conference whose NetIDName is exactly
 * "*" is the catch-all "bad echo" bin for anything with no real match. */
static void log_bad_area(const char *msgdir, const char *tag) {
    char path[512];
    snprintf(path, sizeof(path), "%s/BADAREAS.LST", msgdir);
    FILE *f = fopen(path, "a");
    if (!f) return;
    time_t t = time(NULL);
    struct tm *tmv = localtime(&t);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tmv);
    fprintf(f, "%s  %s\n", ts, tag);
    fclose(f);
}

static int find_netmail_conf(void) {
    return g_netmail_conf;
}

/* ---------- MSGID-based duplicate detection ---------- */

/* One flat append-only file per conference: SFMSGxx.SIG, one MSGID per
 * line. Small personal-network traffic volumes make a linear scan
 * perfectly fine -- no need for anything fancier. Messages with no
 * MSGID at all (older/nonstandard tossers) can't be dupe-checked this
 * way and are always imported, same as FreeMail's behavior when
 * SIGDIR isn't configured. */

/* .SIG format is now "MSGID<TAB>MsgNumber" per line -- the MsgNumber lets
 * us resolve a REPLY: kludge's parent MSGID back to a real local message
 * number, so replies can get a correct OrgMsgNumber instead of a
 * self-reference (see find_parent_msgnum below). */

static int is_dupe(const char *msgdir, int conf, const char *msgid) {
    if (!msgid[0]) return 0; /* nothing to check against */
    char path[512];
    snprintf(path, sizeof(path), "%s/SFMSG%02d.SIG", msgdir, conf);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
        char *tab = strchr(line, '\t');
        if (tab) *tab = 0; /* compare only the MSGID portion */
        if (strcmp(line, msgid) == 0) { found = 1; break; }
    }
    fclose(f);
    return found;
}

static int get_path_state(const char *path, int *existed, long *size_out) {
    struct stat st;
    if (stat(path, &st) == 0) {
        if (st.st_size < 0 || st.st_size > LONG_MAX) return -1;
        *existed = 1;
        *size_out = (long)st.st_size;
        return 0;
    }
    if (errno == ENOENT) {
        *existed = 0;
        *size_out = 0;
        return 0;
    }
    return -1;
}

static FILE *open_update_or_create(const char *path) {
    FILE *f = fopen(path, "r+b");
    if (!f && errno == ENOENT) f = fopen(path, "w+b");
    return f;
}

static int truncate_path_to(const char *path, int existed, long original_size) {
    if (!existed && original_size == 0) {
        if (remove(path) == 0 || errno == ENOENT) return 0;
        return -1;
    }
    FILE *f = fopen(path, "r+b");
    if (!f) return -1;
    int rc = TRUNCATE_FD(FILE_FD(f), original_size);
    if (fclose(f) != 0) rc = -1;
    return rc;
}

static int verify_path_state(const char *path, int expected_existed,
                             long expected_size) {
    int existed = 0;
    long size = 0;
    if (get_path_state(path, &existed, &size) != 0) return -1;
    if (existed != expected_existed) return -1;
    if (expected_existed && size != expected_size) return -1;
    return 0;
}

static int rollback_path_and_verify(const char *path, int existed,
                                    long original_size) {
    if (truncate_path_to(path, existed, original_size) != 0) return -1;
    return verify_path_state(path, existed, original_size);
}

static int write_sig_line(FILE *f, const char *msgid, int32_t msgnum) {
    if (!msgid || !msgid[0]) return 0;
    if (fprintf(f, "%s\t%d\n", msgid, msgnum) < 0) return -1;
    return 0;
}

/* Looks up a parent MSGID (from a REPLY: kludge) against this
 * conference's .SIG tracking file and returns its local MsgNumber, or
 * -1 if that parent isn't known locally (very common -- most echoes
 * arrive without their full reply history). -1 means "safe fallback to
 * non-threaded", never "self-reference". */
static int32_t find_parent_msgnum(const char *msgdir, int conf, const char *parent_msgid) {
    if (!parent_msgid[0]) return -1;
    char path[512];
    snprintf(path, sizeof(path), "%s/SFMSG%02d.SIG", msgdir, conf);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    int32_t result = -1;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = 0;
        if (strcmp(line, parent_msgid) == 0) {
            result = (int32_t)atol(tab + 1);
            break;
        }
    }
    fclose(f);
    return result;
}

/* ---------- single-instance lock ---------- */

#define STALE_LOCK_SECONDS (30 * 60)

static void read_lock_description(const char *path, char *out, size_t outsz) {
    out[0] = 0;
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (fgets(out, (int)outsz, f)) {
        size_t len = strlen(out);
        while (len > 0 && (out[len - 1] == '\r' || out[len - 1] == '\n'))
            out[--len] = 0;
    }
    fclose(f);
}

static int acquire_lock(const char *msgdir, const char *mode,
                        char *lockpath_out, size_t outsz) {
    int pn = snprintf(lockpath_out, outsz, "%s/SFTOSS.BSY", msgdir);
    if (pn < 0 || (size_t)pn >= outsz) {
        logmsg("ERROR: MSGDIR path is too long to create SFTOSS.BSY");
        return 0;
    }

    for (int attempt = 0; attempt < 2; attempt++) {
        int fd = OPEN_EXCLUSIVE(lockpath_out);
        if (fd >= 0) {
            char text[160];
            int n = snprintf(text, sizeof(text),
                             "sftoss32 %s %s mode=%s pid=%lu started=%ld\n",
                             SFTOSS32_VERSION, SFTOSS32_BUILD_LABEL, mode,
                             PROCESS_ID(), (long)time(NULL));
            int write_ok = n >= 0 && (size_t)n < sizeof(text) &&
                           WRITE_FD(fd, text, (size_t)n) == n;
            int close_ok = CLOSE_FD(fd) == 0;
            if (!write_ok || !close_ok) {
                remove(lockpath_out);
                return 0;
            }
            snprintf(g_active_lockpath, sizeof(g_active_lockpath), "%s", lockpath_out);
            return 1;
        }

        if (errno != EEXIST) {
            logmsg("ERROR: could not create lock %s: errno=%d", lockpath_out, errno);
            return 0;
        }

        struct stat st;
        if (stat(lockpath_out, &st) != 0) continue;
        double age = difftime(time(NULL), st.st_mtime);
        if (age < STALE_LOCK_SECONDS) {
            char owner[192];
            read_lock_description(lockpath_out, owner, sizeof(owner));
            if (owner[0])
                logmsg("Lock owner: %s", owner);
            return 0;
        }

        logmsg("Found a stale lock file (%.0f minutes old) -- clearing it",
               age / 60.0);
        if (remove(lockpath_out) != 0 && errno != ENOENT) return 0;
    }
    return 0;
}

static void release_lock(const char *lockpath) {
    if (lockpath && lockpath[0] && remove(lockpath) != 0 && errno != ENOENT) {
        logmsg("WARNING: could not remove lock file %s", lockpath);
        return;
    }
    if (lockpath && strcmp(g_active_lockpath, lockpath) == 0)
        g_active_lockpath[0] = 0;
}

/* ---------- SFWHOSON.DAT: wait for all nodes to be free ---------- */

#define MAX_WAIT_SECONDS (5 * 60)

#pragma pack(push, 1)
typedef struct {
    int16_t user_no;
    uint8_t mode;
    uint8_t dbytes[3];
} NodesDat; /* 6 bytes */
#pragma pack(pop)

/* Returns 1 when all nodes are free, 0 when a caller is present, and -1
 * when the status file cannot be validated. A signed UserNo of -1 is idle;
 * zero and every positive value are real 0-based SFUSERS record numbers. */
static int all_nodes_free(const char *workdir, int *out_checked,
                          int *out_busy_node, int16_t *out_user_no,
                          uint8_t *out_mode) {
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/SFWHOSON.DAT", workdir);
    *out_checked = 0;
    *out_busy_node = 0;
    *out_user_no = -1;
    *out_mode = 0;

    if (n < 0 || (size_t)n >= sizeof(path)) {
        logmsg("ERROR: WORKDIR path is too long to locate SFWHOSON.DAT");
        return -1;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        logmsg("ERROR: could not open %s to verify that all Spitfire nodes are free", path);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        logmsg("ERROR: could not seek %s", path);
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz <= 0 || (sz % (long)sizeof(NodesDat)) != 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        logmsg("ERROR: %s has an invalid size or could not be read", path);
        fclose(f);
        return -1;
    }

    int count = (int)(sz / (long)sizeof(NodesDat));
    *out_checked = count;
    for (int i = 0; i < count; i++) {
        unsigned char rec[sizeof(NodesDat)];
        if (fread(rec, 1, sizeof(rec), f) != sizeof(rec)) {
            logmsg("ERROR: short read while checking %s", path);
            fclose(f);
            return -1;
        }
        int16_t user_no = (int16_t)(rec[0] | ((uint16_t)rec[1] << 8));
        if (user_no != -1) {
            *out_busy_node = i + 1;
            *out_user_no = user_no;
            *out_mode = rec[2];
            fclose(f);
            return 0;
        }
    }
    if (fclose(f) != 0) return -1;
    return 1;
}

static int wait_for_nodes_free(const char *workdir) {
    int waited = 0;
    for (;;) {
        int checked = 0, busy_node = 0;
        int16_t user_no = -1;
        uint8_t mode = 0;
        int status = all_nodes_free(workdir, &checked, &busy_node, &user_no, &mode);
        if (status == 1) {
            logmsg("Node check: %d node record(s), all idle", checked);
            return 1;
        }
        if (status < 0) {
            logmsg("Aborting: unable to verify that Spitfire nodes are free");
            return 0;
        }
        if (waited >= MAX_WAIT_SECONDS) {
            logmsg("Aborting: node %d remained in use by UserNo %d "
                   "(Mode=0x%02X) for %d minutes",
                   busy_node, (int)user_no, (unsigned)mode,
                   MAX_WAIT_SECONDS / 60);
            return 0;
        }
        logmsg("Node %d is in use by UserNo %d (Mode=0x%02X) -- "
               "waiting 10 seconds and rechecking SFWHOSON.DAT...",
               busy_node, (int)user_no, (unsigned)mode);
        SLEEP_SECONDS(10);
        waited += 10;
    }
}

/* ---------- message writer (same logic validated in sftest_post) ---------- */

static uint32_t crc32_simple(const char *s) {
    uint32_t crc = 0xFFFFFFFFu;
    for (; *s; s++) {
        crc ^= (uint8_t)*s;
        for (int i = 0; i < 8; i++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return ~crc;
}

static uint32_t crc32_bytes(const unsigned char *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t n = 0; n < len; n++) {
        crc ^= data[n];
        for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return ~crc;
}

static void set_pstr(uint8_t *lenbyte, char *buf, int bufsize, const char *src) {
    int len = (int)strlen(src);
    if (len > bufsize) len = bufsize;
    *lenbyte = (uint8_t)len;
    memset(buf, 0, bufsize);
    memcpy(buf, src, len);
}

/* Chops the already-cleaned body (0x01-separated, from clean_ftn_body)
 * into flat 127-byte MessageBody records -- a pure byte count, no
 * awareness of word or line boundaries at all. This intentionally
 * matches FreeMail's real behavior exactly: confirmed by actually
 * running FREEMAIL.EXE under DOSBox against real traffic and reading
 * its SFMSGxx.DAT output back byte-for-byte. Every record came out at
 * exactly 127 bytes except the last, with words routinely split mid-
 * record. That's fine -- Spitfire's reader reassembles the full
 * continuous stream and reflows it itself, using the embedded 0x01
 * bytes as the real line breaks, not the record boundaries.
 *
 * An earlier version of this tosser assumed the opposite -- that each
 * record had to be a complete, pre-wrapped display line, since that's
 * how natively-composed (SFAME) messages are stored -- and built a
 * word-wrapping chunker specifically to avoid splitting words across
 * records. That assumption is what this replaces: it happened to look
 * right for non-threaded mail, but broke down for threaded messages,
 * which turned out to hit a different, continuous-reflow display path
 * that this convention was never designed for in the first place. */
static char **chop_body_into_records(const char *body, size_t body_len, int *out_count) {
    if (body_len > SIZE_MAX - 126) return NULL;
    size_t count_sz = body_len == 0 ? 1 : (body_len + 126) / 127;
    if (count_sz > INT_MAX || count_sz > SIZE_MAX / sizeof(char *)) return NULL;
    int count = (int)count_sz;

    char **records = calloc((size_t)count, sizeof(char *));
    if (!records) return NULL;

    if (body_len == 0) {
        records[0] = calloc(1, 1); /* one real, initialized empty record */
        if (!records[0]) { free(records); return NULL; }
        *out_count = 1;
        return records;
    }

    size_t offset = 0;
    for (int i = 0; i < count; i++) {
        size_t take = body_len - offset;
        if (take > 127) take = 127;
        records[i] = malloc(take + 1);
        if (!records[i]) {
            for (int j = 0; j < i; j++) free(records[j]);
            free(records);
            return NULL;
        }
        memcpy(records[i], body + offset, take);
        records[i][take] = 0;
        offset += take;
    }
    *out_count = count;
    return records;
}

/* returns 0 on success */
/* One scan of the current .PTR file does two things at once:
 *   1. Finds the highest MsgNumber actually in use, so new messages get
 *      max+1 rather than record-count+1. These two can diverge as soon
 *      as anything is deleted without renumbering -- which is exactly
 *      how sfmsgdel.exe (and Spitfire's own delete, and SFPCKMSG) work.
 *      Using record-count+1 after any such deletion can reassign a
 *      MsgNumber that's still in active use by a surviving message.
 *   2. Confirms whether a candidate parent MsgNumber (from .SIG
 *      tracking, which is never cleaned up on deletion) still actually
 *      exists in THIS file and isn't marked Deleted. .SIG can easily
 *      point at a message that's since been purged or flagged deleted;
 *      trusting it blindly would recreate the exact "OrgMsgNumber points
 *      at something that doesn't exist" DANGER pattern the scanner
 *      flags. A parent that's merely marked Deleted (but not yet
 *      physically purged) is also treated as invalid here, since it's
 *      liable to disappear on the next pack/delete anyway. */
typedef struct {
    int ptr_existed, dat_existed, idx_existed;
    long ptr_size, dat_size, idx_size;
    long ptr_records, dat_records, idx_records;
} MessageBaseState;

/* Read-only structural check. It intentionally allows IDX to trail PTR because
 * real Spitfire-native posts have been observed with that benign condition.
 * IDX ahead of PTR, misaligned files, or a live pointer outside DAT are unsafe. */
static void log_dat_capacity_notice(int conf, long dat_records) {
    const unsigned long capacity = 65536ul;
    if (dat_records < 0) return;

    unsigned long used = (unsigned long)dat_records;
    unsigned tenths = (unsigned)((used * 1000ul + capacity / 2ul) / capacity);
    const char *level = NULL;
    const char *action = NULL;

    if (used >= capacity) {
        level = "FULL";
        action = "no further inbound message can be appended";
    } else if (used * 100u >= capacity * 95u) {
        level = "URGENT";
        action = "pack this conference as soon as possible";
    } else if (used * 100u >= capacity * 90u) {
        level = "WARNING";
        action = "packing is strongly recommended";
    } else if (used * 100u >= capacity * 80u) {
        level = "NOTICE";
        action = "plan to pack this conference soon";
    } else {
        return;
    }

    logmsg("  %s: conf %d DAT capacity is %ld/65536 records (%u.%u%%); %s",
           level, conf, dat_records, tenths / 10u, tenths % 10u, action);
    logmsg("          Back up the message directory, then run SFPCKMSG /CONF%d to reclaim deleted/purged DAT records.",
           conf);
}

static int inspect_message_base(const char *msgdir, int conf,
                                int verbose, MessageBaseState *state_out) {
    char ptr_path[512], dat_path[512], idx_path[512];
    if (snprintf(ptr_path, sizeof(ptr_path), "%s/SFMSG%02d.PTR", msgdir, conf) >= (int)sizeof(ptr_path) ||
        snprintf(dat_path, sizeof(dat_path), "%s/SFMSG%02d.DAT", msgdir, conf) >= (int)sizeof(dat_path) ||
        snprintf(idx_path, sizeof(idx_path), "%s/SFMSG%02d.IDX", msgdir, conf) >= (int)sizeof(idx_path)) {
        logmsg("ERROR: message-base path is too long for conference %d", conf);
        return -1;
    }

    MessageBaseState st;
    memset(&st, 0, sizeof(st));
    if (get_path_state(ptr_path, &st.ptr_existed, &st.ptr_size) != 0 ||
        get_path_state(dat_path, &st.dat_existed, &st.dat_size) != 0 ||
        get_path_state(idx_path, &st.idx_existed, &st.idx_size) != 0) {
        logmsg("ERROR: could not inspect message-base files for conference %d", conf);
        return -1;
    }

    if ((st.ptr_size % (long)sizeof(MessagePtr)) != 0 ||
        (st.idx_size % (long)sizeof(MessageIdx)) != 0 ||
        (st.dat_size % (long)sizeof(MessageBody)) != 0) {
        logmsg("ERROR: conference %d has a non-record-aligned PTR, IDX, or DAT file", conf);
        return -1;
    }

    st.ptr_records = st.ptr_size / (long)sizeof(MessagePtr);
    st.idx_records = st.idx_size / (long)sizeof(MessageIdx);
    st.dat_records = st.dat_size / (long)sizeof(MessageBody);

    if (st.ptr_records == 0 && (st.idx_records != 0 || st.dat_records != 0)) {
        logmsg("ERROR: conference %d has IDX/DAT data but no PTR records", conf);
        return -1;
    }
    if (st.idx_records > st.ptr_records) {
        logmsg("ERROR: conference %d IDX has %ld records but PTR has only %ld",
               conf, st.idx_records, st.ptr_records);
        return -1;
    }
    if (st.idx_records < st.ptr_records && verbose) {
        logmsg("WARNING: conference %d IDX trails PTR by %ld record(s); "
               "this can be a Spitfire-native quirk, but should be monitored",
               conf, st.ptr_records - st.idx_records);
    }
    if (st.dat_records > (long)UINT16_MAX + 1L) {
        logmsg("ERROR: conference %d DAT has %ld records, beyond Spitfire's "
               "16-bit addressable range", conf, st.dat_records);
        return -1;
    }

    if (st.ptr_records > 0) {
        FILE *pf = fopen(ptr_path, "rb");
        if (!pf) {
            logmsg("ERROR: could not open %s for preflight", ptr_path);
            return -1;
        }
        for (long i = 0; i < st.ptr_records; i++) {
            MessagePtr mp;
            if (fread(&mp, sizeof(mp), 1, pf) != 1) {
                logmsg("ERROR: short PTR read in conference %d at record %ld", conf, i);
                fclose(pf);
                return -1;
            }
            if (mp.Deleted) continue;
            if (mp.NumberofRecords == 0) {
                logmsg("ERROR: conference %d message #%d has zero body records",
                       conf, mp.MsgNumber);
                fclose(pf);
                return -1;
            }
            uint32_t body_end = (uint32_t)mp.Where + (uint32_t)mp.NumberofRecords;
            if (body_end > (uint32_t)st.dat_records) {
                logmsg("ERROR: conference %d message #%d points past DAT "
                       "(Where=%u, Records=%u, DAT records=%ld)",
                       conf, mp.MsgNumber, (unsigned)mp.Where,
                       (unsigned)mp.NumberofRecords, st.dat_records);
                fclose(pf);
                return -1;
            }
        }
        if (fclose(pf) != 0) {
            logmsg("ERROR: could not close %s after preflight", ptr_path);
            return -1;
        }
    }

    if (verbose) {
        logmsg("  conf %d message base: PTR=%ld IDX=%ld DAT=%ld record(s) -- OK",
               conf, st.ptr_records, st.idx_records, st.dat_records);
        log_dat_capacity_notice(conf, st.dat_records);
    }
    if (state_out) *state_out = st;
    return 0;
}

static int preflight_all_ftn_message_bases(const char *msgdir, int verbose) {
    int errors = 0;
    for (int i = 0; i < g_conf_count; i++) {
        if (!g_confs[i].allow_net_route && !g_confs[i].net_mail_conf) continue;
        if (inspect_message_base(msgdir, g_confs[i].conf_num, verbose, NULL) != 0)
            errors++;
    }
    return errors ? -1 : 0;
}

static void scan_ptr_for_numbering(const char *ptr_path, int32_t parent_candidate,
                                   int32_t *max_msgnum_out, int *parent_valid_out) {
    *max_msgnum_out = 0;
    *parent_valid_out = 0;
    FILE *f = fopen(ptr_path, "rb");
    if (!f) return;
    MessagePtr rec;
    while (fread(&rec, sizeof(rec), 1, f) == 1) {
        if (rec.MsgNumber > *max_msgnum_out) *max_msgnum_out = rec.MsgNumber;
        if (parent_candidate > 0 && rec.MsgNumber == parent_candidate && !rec.Deleted) {
            *parent_valid_out = 1;
        }
    }
    fclose(f);
}

static __attribute__((noinline)) int append_message(const char *msgdir, int conf,
                           const char *from, const char *to, const char *orgto,
                           const char *subject, const char *mdate,
                           int is_netmail, int is_private,
                           int32_t parent_msgnum, const char *netroute,
                           const char *body, size_t body_len, const char *msgid,
                           int32_t *written_msgnum_out)
{
    char ptr_path[512], dat_path[512], idx_path[512], sig_path[512];
    snprintf(ptr_path, sizeof(ptr_path), "%s/SFMSG%02d.PTR", msgdir, conf);
    snprintf(dat_path, sizeof(dat_path), "%s/SFMSG%02d.DAT", msgdir, conf);
    snprintf(idx_path, sizeof(idx_path), "%s/SFMSG%02d.IDX", msgdir, conf);
    snprintf(sig_path, sizeof(sig_path), "%s/SFMSG%02d.SIG", msgdir, conf);

    int32_t max_msgnum = 0;
    int parent_valid = 0;
    scan_ptr_for_numbering(ptr_path, parent_msgnum, &max_msgnum, &parent_valid);
    if (parent_msgnum > 0 && !parent_valid) {
        logmsg("  parent MSGID resolved to MsgNumber %d via .SIG tracking, but that message no longer "
               "exists (or is marked Deleted) in the current message base -- storing as non-threaded (safe fallback)",
               parent_msgnum);
    }

    MessageBaseState base_state;
    if (inspect_message_base(msgdir, conf, 0, &base_state) != 0) {
        logmsg("ERROR: conference %d failed message-base preflight; refusing to append", conf);
        return -1;
    }
    int ptr_existed = base_state.ptr_existed;
    int dat_existed = base_state.dat_existed;
    int idx_existed = base_state.idx_existed;
    int sig_existed = 0;
    long ptr_size = base_state.ptr_size;
    long dat_size = base_state.dat_size;
    long idx_size = base_state.idx_size;
    long sig_size = 0;
    if (msgid && msgid[0] &&
        get_path_state(sig_path, &sig_existed, &sig_size) != 0) {
        logmsg("ERROR: could not inspect SIG file for conf %d", conf);
        return -1;
    }

    long existing_body_records = base_state.dat_records;
    int line_count = 0;
    char **lines = chop_body_into_records(body, body_len, &line_count);
    if (!lines || line_count <= 0) {
        logmsg("ERROR: out of memory while preparing message body for conf %d", conf);
        return -1;
    }
    if (existing_body_records > 65535L ||
        line_count > 65535 ||
        (unsigned long)existing_body_records + (unsigned long)line_count > 65536ul) {
        logmsg("ERROR: conf %d append would exceed Spitfire's 16-bit DAT address range; refusing to append", conf);
        for (int i = 0; i < line_count; i++) free(lines[i]);
        free(lines);
        return -1;
    }

    MessagePtr mp;
    memset(&mp, 0, sizeof(mp));
    set_pstr(&mp.MDate_len,   mp.MDate,   sizeof(mp.MDate),   mdate);
    set_pstr(&mp.FromWho_len, mp.FromWho, sizeof(mp.FromWho), from);
    set_pstr(&mp.ToWho_len,   mp.ToWho,   sizeof(mp.ToWho),   to);
    set_pstr(&mp.OrgTo_len,   mp.OrgTo,   sizeof(mp.OrgTo),   orgto);
    set_pstr(&mp.Subject_len, mp.Subject, sizeof(mp.Subject), subject);

    mp.NetMail       = is_netmail ? 1 : 0;
    mp.MsgSent       = 1;
    mp.PurgeWhenSent = 0;
    mp.Private       = is_private ? 1 : 0; /* FTN attribute bit 0x0001 */
    mp.Deleted       = 0;
    mp.Received      = 1;
    mp.Where           = (uint16_t)existing_body_records;
    mp.NumberofRecords = (uint16_t)line_count;
    mp.Conference      = (int16_t)conf;
    if (max_msgnum == INT32_MAX) {
        logmsg("ERROR: conf %d has reached the signed 32-bit MsgNumber limit", conf);
        for (int i = 0; i < line_count; i++) free(lines[i]);
        free(lines);
        return -1;
    }
    mp.MsgNumber       = max_msgnum + 1;

    /* Never create ThreadMsg=1 with a self-referencing OrgMsgNumber. */
    if (parent_msgnum > 0 && parent_valid && parent_msgnum != mp.MsgNumber) {
        mp.ThreadMsg = 1;
        mp.ThreadStart = 0;
        mp.OrgMsgNumber = parent_msgnum;
    } else {
        mp.ThreadMsg = 0;
        mp.ThreadStart = 1;
        mp.OrgMsgNumber = mp.MsgNumber;
    }
    set_pstr(&mp.NetRoute_len, mp.NetRoute, sizeof(mp.NetRoute), netroute);

    MessageIdx mi;
    mi.FromWhoCRC   = (int32_t)crc32_simple(from);
    mi.ToWhoCRC     = (int32_t)crc32_simple(to);
    mi.MsgNumber    = mp.MsgNumber;
    mi.OrgMsgNumber = mp.OrgMsgNumber;

    FILE *datf = NULL, *idxf = NULL, *ptrf = NULL, *sigf = NULL;
    int ok = 0;
    datf = open_update_or_create(dat_path);
    idxf = open_update_or_create(idx_path);
    ptrf = open_update_or_create(ptr_path);
    if (msgid && msgid[0]) sigf = open_update_or_create(sig_path);
    if (!datf || !idxf || !ptrf || ((msgid && msgid[0]) && !sigf)) {
        logmsg("ERROR: could not open all conf %d message-base files for a checked append", conf);
        goto append_cleanup;
    }
    if (fseek(datf, dat_size, SEEK_SET) != 0 ||
        fseek(idxf, idx_size, SEEK_SET) != 0 ||
        fseek(ptrf, ptr_size, SEEK_SET) != 0 ||
        (sigf && fseek(sigf, sig_size, SEEK_SET) != 0)) {
        logmsg("ERROR: could not seek to append positions for conf %d", conf);
        goto append_cleanup;
    }

    for (int i = 0; i < line_count; i++) {
        MessageBody rec;
        memset(&rec, 0, sizeof(rec));
        size_t take = strlen(lines[i]);
        if (take > 127) take = 127;
        rec.len = (uint8_t)take;
        memcpy(rec.MsgData, lines[i], take);
        if (fwrite(&rec, sizeof(rec), 1, datf) != 1) {
            logmsg("ERROR: DAT write failed while appending conf %d", conf);
            goto append_cleanup;
        }
    }
    if (fwrite(&mi, sizeof(mi), 1, idxf) != 1 ||
        fwrite(&mp, sizeof(mp), 1, ptrf) != 1 ||
        (sigf && write_sig_line(sigf, msgid, mp.MsgNumber) != 0) ||
        fflush(datf) != 0 || fflush(idxf) != 0 || fflush(ptrf) != 0 ||
        (sigf && fflush(sigf) != 0)) {
        logmsg("ERROR: checked message-base append failed for conf %d", conf);
        goto append_cleanup;
    }
    ok = 1;

append_cleanup:
    for (int i = 0; i < line_count; i++) free(lines[i]);
    free(lines);
    if (datf && fclose(datf) != 0) ok = 0;
    if (idxf && fclose(idxf) != 0) ok = 0;
    if (ptrf && fclose(ptrf) != 0) ok = 0;
    if (sigf && fclose(sigf) != 0) ok = 0;

    if (!ok) {
        int rollback_failed = 0;
        if (rollback_path_and_verify(dat_path, dat_existed, dat_size) != 0) rollback_failed = 1;
        if (rollback_path_and_verify(idx_path, idx_existed, idx_size) != 0) rollback_failed = 1;
        if (rollback_path_and_verify(ptr_path, ptr_existed, ptr_size) != 0) rollback_failed = 1;
        if (msgid && msgid[0] &&
            rollback_path_and_verify(sig_path, sig_existed, sig_size) != 0)
            rollback_failed = 1;
        if (rollback_failed) {
            logmsg("CRITICAL: conf %d append failed and at least one rollback also failed; message base requires inspection", conf);
        } else {
            logmsg("  conf %d append failed; DAT/IDX/PTR/SIG restored to their original sizes", conf);
        }
        return -1;
    }

    if (written_msgnum_out) *written_msgnum_out = mp.MsgNumber;
    logmsg("  -> wrote conf %d msg #%d  From='%s' To='%s' Subj='%s' (%d records)",
           conf, mp.MsgNumber, from, to, subject, line_count);
    return 0;
}

/* ---------- best-effort UTF-8 -> CP437 ---------- */

static unsigned char u2cp437(unsigned int cp) {
    /* Common accented Latin-1 range + a few typographic characters.
     * Not exhaustive -- extend if real traffic shows gaps. */
    switch (cp) {
        case 0x00C7: return 0x80; /* Ç */
        case 0x00FC: return 0x81; /* ü */
        case 0x00E9: return 0x82; /* é */
        case 0x00E2: return 0x83; /* â */
        case 0x00E4: return 0x84; /* ä */
        case 0x00E0: return 0x85; /* à */
        case 0x00E5: return 0x86; /* å */
        case 0x00E7: return 0x87; /* ç */
        case 0x00EA: return 0x88; /* ê */
        case 0x00EB: return 0x89; /* ë */
        case 0x00E8: return 0x8A; /* è */
        case 0x00EF: return 0x8B; /* ï */
        case 0x00EE: return 0x8C; /* î */
        case 0x00EC: return 0x8D; /* ì */
        case 0x00C4: return 0x8E; /* Ä */
        case 0x00C5: return 0x8F; /* Å */
        case 0x00C9: return 0x90; /* É */
        case 0x00F4: return 0x93; /* ô */
        case 0x00F6: return 0x94; /* ö */
        case 0x00F2: return 0x95; /* ò */
        case 0x00FB: return 0x96; /* û */
        case 0x00F9: return 0x97; /* ù */
        case 0x00FF: return 0x98; /* ÿ */
        case 0x00D6: return 0x99; /* Ö */
        case 0x00DC: return 0x9A; /* Ü */
        case 0x00F1: return 0xA4; /* ñ */
        case 0x00D1: return 0xA5; /* Ñ */
        case 0x00BF: return 0xA8; /* ¿ */
        case 0x00A1: return 0xAD; /* ¡ */
        case 0x2018: case 0x2019: return 0x27; /* smart single quotes -> ' */
        case 0x201C: case 0x201D: return 0x22; /* smart double quotes -> " */
        case 0x2013: case 0x2014: return 0x2D; /* en/em dash -> - */
        case 0x2026: return 0x2E; /* ellipsis -> . (only first of three; caller may want "..." instead) */
        default:
            return (cp < 0x80) ? (unsigned char)cp : '?';
    }
}

/* decodes UTF-8 src into CP437 dst (dst must be at least as large as src) */
static size_t utf8_to_cp437(const unsigned char *src, size_t srclen, char *dst) {
    size_t si = 0, di = 0;
    while (si < srclen) {
        unsigned char c = src[si];
        unsigned int cp;
        int extra;
        if (c < 0x80) { cp = c; extra = 0; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; }
        else { si++; dst[di++] = '?'; continue; }

        if (si + extra >= srclen + 1 && extra > 0 && si + extra >= srclen) {
            dst[di++] = '?'; si++; continue;
        }
        int ok = 1;
        for (int k = 1; k <= extra; k++) {
            if (si + k >= srclen || (src[si + k] & 0xC0) != 0x80) { ok = 0; break; }
            cp = (cp << 6) | (src[si + k] & 0x3F);
        }
        if (!ok) { dst[di++] = '?'; si++; continue; }
        dst[di++] = (char)u2cp437(cp);
        si += extra + 1;
    }
    return di;
}

/* ---------- FTN body processing: strip kludges/SEEN-BY/PATH ---------- */

static int starts_with_ci(const char *s, const char *prefix) {
    size_t prefix_len = strlen(prefix);
    return strlen(s) >= prefix_len &&
           strncasecmp(s, prefix, prefix_len) == 0;
}

/* extracts AREA tag (if any) into area_out, MSGID (if any) into msgid_out,
 * and returns a newly malloc'd cleaned body (visible-only) with the given
 * length in *out_len. charset should be "UTF-8" or NULL/other (treated as
 * CP437/ASCII passthrough). */
#define MAX_FTN_LOGICAL_LINE (64u * 1024u)

static int copy_kludge_value(char *dest, size_t destsz, const char *value,
                             const char *field_name) {
    size_t len = strlen(value);
    if (len >= destsz) {
        logmsg("ERROR: inbound %s value is too long (%lu bytes; maximum %lu)",
               field_name, (unsigned long)len, (unsigned long)(destsz - 1));
        return -1;
    }
    memcpy(dest, value, len + 1);
    return 0;
}

/* The missing CR can hide a short line even when the value fits in charset.
 * Recognize only the observed designation and at least two leading spaces.
 * Keep the spaces in the visible text. Never guess at binary/control data. */
static int parse_chrs(const char *value, char *charset, size_t size,
                      const char **joined) {
    static const char designation[] = "CP1252 2";
    const size_t len = sizeof(designation) - 1;
    *joined = NULL;
    if (strncmp(value, designation, len) == 0 &&
        value[len] == ' ' && value[len + 1] == ' ') {
        int has_text = 0;
        for (const unsigned char *p = (const unsigned char *)value + len; *p; ++p) {
            if (*p < 0x20 || *p > 0x7e) {
                logmsg("ERROR: ambiguous non-printable text after CHRS: CP1252 2");
                return -1;
            }
            if (*p != ' ') has_text = 1;
        }
        if (has_text) {
            *joined = value + len;
            value = designation;
        }
    }
    return copy_kludge_value(charset, size, value, "CHRS");
}

/* Extracts AREA/MSGID/REPLY and returns a visible-only body. No logical line
 * is silently truncated: an unusually large line is either preserved exactly
 * or rejected with a clear error before the source packet is moved. */
static __attribute__((noinline)) char *clean_ftn_body(const char *raw, size_t raw_len,
                             char *area_out, size_t area_out_sz,
                             char *msgid_out, size_t msgid_out_sz,
                             char *reply_to_out, size_t reply_to_out_sz,
                             size_t *out_len, int report_recovery)
{
    area_out[0] = 0;
    msgid_out[0] = 0;
    reply_to_out[0] = 0;
    *out_len = 0;
    char charset[32] = "";

    if (raw_len > SIZE_MAX - 16) return NULL;
    char *tmp = malloc(raw_len + 1);
    if (!tmp) return NULL;
    memcpy(tmp, raw, raw_len);
    tmp[raw_len] = 0;

    char *result = malloc(raw_len + 16);
    if (!result) {
        free(tmp);
        return NULL;
    }
    size_t rlen = 0;
    char *line = tmp;
    char *end = tmp + raw_len;
    int first_line = 1;

    while (line < end) {
        char *lineend = line;
        while (lineend < end && *lineend != '\r' && *lineend != '\n') lineend++;
        size_t linelen = (size_t)(lineend - line);

        char *next = lineend;
        if (next < end && (*next == '\r' || *next == '\n')) {
            char first = *next;
            char other = (first == '\r') ? '\n' : '\r';
            next++;
            if (next < end && *next == other) next++;
        }

        if (linelen > MAX_FTN_LOGICAL_LINE) {
            logmsg("ERROR: inbound logical line is %lu bytes; safety limit is %u",
                   (unsigned long)linelen, (unsigned)MAX_FTN_LOGICAL_LINE);
            free(result);
            free(tmp);
            return NULL;
        }

        char *linebuf = malloc(linelen + 1);
        if (!linebuf) {
            free(result);
            free(tmp);
            return NULL;
        }
        memcpy(linebuf, line, linelen);
        linebuf[linelen] = 0;

        if (first_line && linelen >= 5 && starts_with_ci(linebuf, "AREA:")) {
            char *value = linebuf + 5;
            while (*value == ' ') value++;
            size_t len = strlen(value);
            while (len > 0 && (value[len - 1] == ' ' || value[len - 1] == '\t'))
                value[--len] = 0;
            if (!valid_area_tag(value) || len >= area_out_sz) {
                logmsg("ERROR: inbound AREA tag is empty, malformed, or too long: '%s'", value);
                free(linebuf);
                free(result);
                free(tmp);
                return NULL;
            }
            memcpy(area_out, value, len + 1);
            free(linebuf);
            line = next;
            first_line = 0;
            continue;
        }
        first_line = 0;

        if (linelen > 0 && (unsigned char)linebuf[0] == 0x01) {
            if (linelen >= 6 && starts_with_ci(linebuf + 1, "CHRS:")) {
                char *value = linebuf + 1 + 5;
                while (*value == ' ') value++;
                const char *joined;
                if (parse_chrs(value, charset, sizeof(charset), &joined) != 0) {
                    free(linebuf); free(result); free(tmp); return NULL;
                }
                if (joined) {
                    /* The removed control prefix more than pays for the separator. */
                    size_t n = strlen(joined);
                    memcpy(result + rlen, joined, n);
                    rlen += n;
                    result[rlen++] = 0x01;
                    if (report_recovery)
                        logmsg("WARNING: recovered joined visible text after CHRS: CP1252 2");
                }
            } else if (linelen >= 7 && starts_with_ci(linebuf + 1, "MSGID:")) {
                char *value = linebuf + 1 + 6;
                while (*value == ' ') value++;
                if (copy_kludge_value(msgid_out, msgid_out_sz, value, "MSGID") != 0) {
                    free(linebuf); free(result); free(tmp); return NULL;
                }
            } else if (linelen >= 7 && starts_with_ci(linebuf + 1, "REPLY:")) {
                char *value = linebuf + 1 + 6;
                while (*value == ' ') value++;
                if (copy_kludge_value(reply_to_out, reply_to_out_sz, value, "REPLY") != 0) {
                    free(linebuf); free(result); free(tmp); return NULL;
                }
            }
            free(linebuf);
            line = next;
            continue;
        }

        if ((linelen >= 8 && starts_with_ci(linebuf, "SEEN-BY:")) ||
            (linelen >= 5 && starts_with_ci(linebuf, "PATH:"))) {
            free(linebuf);
            line = next;
            continue;
        }

        memcpy(result + rlen, linebuf, linelen);
        rlen += linelen;
        result[rlen++] = 0x01;
        free(linebuf);
        line = next;
    }

    free(tmp);

    if (strncasecmp(charset, "UTF-8", 5) == 0) {
        char *conv = malloc(rlen + 1);
        if (!conv) {
            free(result);
            return NULL;
        }
        size_t clen = utf8_to_cp437((unsigned char *)result, rlen, conv);
        free(result);
        result = conv;
        rlen = clen;
    }

    result[rlen] = 0;
    *out_len = rlen;
    return result;
}

/* ---------- FTS datetime -> Spitfire-style date string ---------- */

/* Converts an FTS-0001 message datetime string, e.g. "07 Jul 26  09:52:46",
 * into the Spitfire display format validated earlier, e.g. "07/07/26 09:52am".
 * Falls back to passing the input through (truncated to fit) if it doesn't
 * parse as expected, rather than failing the whole message over a date. */
static void fts_datetime_to_spitfire(const char *fts, char *out, size_t outsz) {
    static const char *months[] = {
        "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"
    };
    int day = 0, year = 0, hour = 0, min = 0, sec = 0;
    char monname[8] = {0};

    int n = sscanf(fts, "%d %7s %d %d:%d:%d", &day, monname, &year, &hour, &min, &sec);
    if (n != 6) {
        snprintf(out, outsz, "%.*s", (int)outsz - 1, fts);
        return;
    }
    int mon = 0;
    for (int i = 0; i < 12; i++) {
        if (strcasecmp(monname, months[i]) == 0) { mon = i + 1; break; }
    }
    if (mon == 0) {
        snprintf(out, outsz, "%.*s", (int)outsz - 1, fts);
        return;
    }
    if (day < 1 || day > 31 || hour < 0 || hour > 23 || min < 0 || min > 59 ||
        sec < 0 || sec > 60 || year < 0) {
        snprintf(out, outsz, "%.*s", (int)outsz - 1, fts);
        return;
    }
    if (year > 1900) year %= 100; /* just in case a 4-digit year ever shows up */
    if (year > 99) year %= 100;

    const char *ampm = "am";
    int h12 = hour;
    if (hour == 0) h12 = 12;
    else if (hour == 12) ampm = "pm";
    else if (hour > 12) { h12 = hour - 12; ampm = "pm"; }

    if (outsz < 18) {
        if (outsz) out[0] = 0;
        return;
    }
    out[0]  = (char)('0' + mon / 10);
    out[1]  = (char)('0' + mon % 10);
    out[2]  = '/';
    out[3]  = (char)('0' + day / 10);
    out[4]  = (char)('0' + day % 10);
    out[5]  = '/';
    out[6]  = (char)('0' + year / 10);
    out[7]  = (char)('0' + year % 10);
    out[8]  = ' ';
    out[9]  = (char)('0' + h12 / 10);
    out[10] = (char)('0' + h12 % 10);
    out[11] = ':';
    out[12] = (char)('0' + min / 10);
    out[13] = (char)('0' + min % 10);
    out[14] = ampm[0];
    out[15] = ampm[1];
    out[16] = 0;
}

/* ---------- .PKT parsing ---------- */

/* Sanity-checks that this buffer actually looks like an FTS-0001 packet,
 * rather than just being "long enough to have a header". Cheap, coarse
 * checks -- packet type must be 2, year must be plausible, and the very
 * first message-type word (right after the header) must be the real
 * end-of-packet marker (0) or start-of-message marker (2). Anything else
 * (garbage headers from unrelated files sitting in the same inbound
 * folder -- e.g. inter-BBS door-game packets) gets rejected here instead
 * of being silently swept into processed/. */
static int supported_inbound_name(const char *s) {
    if (!s || strlen(s) != 12) return 0;
    for (int i = 0; i < 8; i++) if (!isxdigit((unsigned char)s[i])) return 0;
    if (s[8] != '.') return 0;
    char ext[4] = { (char)tolower((unsigned char)s[9]),
                    (char)tolower((unsigned char)s[10]),
                    (char)tolower((unsigned char)s[11]), 0 };
    if (strcmp(ext, "pkt") == 0 || strcmp(ext, "zip") == 0) return 1;
    int day = (ext[0]=='m'&&ext[1]=='o') || (ext[0]=='t'&&ext[1]=='u') ||
              (ext[0]=='w'&&ext[1]=='e') || (ext[0]=='t'&&ext[1]=='h') ||
              (ext[0]=='f'&&ext[1]=='r') || (ext[0]=='s'&&ext[1]=='a') ||
              (ext[0]=='s'&&ext[1]=='u');
    return day && isalnum((unsigned char)ext[2]);
}

static int looks_like_valid_pkt(const unsigned char *data, size_t len) {
    if (len < sizeof(PktHeader) + 2) return 0;
    PktHeader hdr;
    memcpy(&hdr, data, sizeof(hdr));
    if (hdr.pkt_type != 2) return 0;
    if (hdr.year < 1990 || hdr.year > 2100) return 0;
    if (hdr.month > 11) return 0;
    if (hdr.day < 1 || hdr.day > 31) return 0;
    uint16_t first_msgtype;
    memcpy(&first_msgtype, data + sizeof(PktHeader), 2);
    if (first_msgtype != 0 && first_msgtype != 2) return 0;
    return 1;
}

static void save_bad_packet(const char *baddir, const unsigned char *data, size_t len, const char *reason) {
    MKDIR(baddir);
    time_t t = time(NULL);
    char path[600];
    snprintf(path, sizeof(path), "%s/BAD_%ld.PKT", baddir, (long)t);
    FILE *f = fopen(path, "wb");
    if (!f) {
        logmsg("  ERROR: could not save bad packet for review (tried %s)", path);
        return;
    }
    fwrite(data, 1, len, f);
    fclose(f);
    logmsg("  saved unprocessable packet data to %s for review (%s)", path, reason);
}


static uint32_t fnv1a_bytes(const unsigned char *data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) { h ^= data[i]; h *= 16777619u; }
    return h;
}

static int ensure_unknown_dir(void) {
    if (!g_unknown_dir[0]) {
        static char exedir[512];
        get_exe_dir(exedir, sizeof(exedir));
        int n = snprintf(g_unknown_dir, sizeof(g_unknown_dir), "%s/UNKNOWN", exedir);
        if (n < 0 || (size_t)n >= sizeof(g_unknown_dir)) {
            logmsg("FATAL: executable path is too long to create UNKNOWN directory");
            return -1;
        }
        normalize_config_path(g_unknown_dir);
    }
    struct stat st;
    if (stat(g_unknown_dir, &st) != 0) {
        if (MKDIR(g_unknown_dir) != 0 && errno != EEXIST) {
            logmsg("FATAL: could not create UNKNOWN directory %s", g_unknown_dir);
            return -1;
        }
    } else if (!S_ISDIR(st.st_mode)) {
        logmsg("FATAL: UNKNOWN path exists but is not a directory: %s", g_unknown_dir);
        return -1;
    }
    char probe[600];
    snprintf(probe, sizeof(probe), "%s/SFTOSS.$$$", g_unknown_dir);
    FILE *f = fopen(probe, "wb");
    if (!f) { logmsg("FATAL: UNKNOWN directory is not writable: %s", g_unknown_dir); return -1; }
    int ok = (fputc(0, f) != EOF && fclose(f) == 0 && remove(probe) == 0);
    if (!ok) { logmsg("FATAL: UNKNOWN directory write test failed: %s", g_unknown_dir); return -1; }
    return 0;
}

static int read_file_equals(const char *path, const unsigned char *data, size_t len) {
    size_t got_len = 0;
    unsigned char *got = read_whole_file(path, &got_len);
    if (!got) return 0;
    int eq = got_len == len && memcmp(got, data, len) == 0;
    free(got);
    return eq;
}

static int save_unknown_message(const PktHeader *pkt, uint16_t onet, uint16_t onode,
                                uint16_t attr, const char *datetime_s,
                                const char *to_s, const char *from_s,
                                const char *subj_s, const unsigned char *raw_text,
                                size_t raw_len, const char *area_tag) {
    if (ensure_unknown_dir() != 0) return -1;
    FidoMsgHeader mh;
    memset(&mh, 0, sizeof(mh));
    snprintf(mh.from, sizeof(mh.from), "%s", from_s);
    snprintf(mh.to, sizeof(mh.to), "%s", to_s);
    snprintf(mh.subject, sizeof(mh.subject), "%s", subj_s);
    snprintf(mh.date, sizeof(mh.date), "%s", datetime_s);
    FtnAddr dest, orig;
    packet_dest_addr(pkt, &dest);
    packet_orig_addr(pkt, &orig);
    mh.dest_node = (uint16_t)dest.node;
    mh.dest_net = (uint16_t)dest.net;
    mh.dest_zone = (uint16_t)dest.zone;
    mh.dest_point = (uint16_t)dest.point;
    mh.orig_node = onode;
    mh.orig_net = onet;
    mh.orig_zone = (uint16_t)orig.zone;
    mh.orig_point = (uint16_t)orig.point;
    mh.attr = attr;

    size_t total = sizeof(mh) + raw_len + 1;
    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) return -1;
    memcpy(blob, &mh, sizeof(mh));
    memcpy(blob + sizeof(mh), raw_text, raw_len);
    blob[total - 1] = 0;
    uint32_t base = fnv1a_bytes(blob, total);

    char final_path[600], temp_path[620];
    int saved = 0;
    for (uint32_t attempt = 0; attempt < 65536u; attempt++) {
        uint32_t id = base + attempt;
        snprintf(final_path, sizeof(final_path), "%s/%08X.MSG", g_unknown_dir, id);
        struct stat st;
        if (stat(final_path, &st) == 0) {
            if (read_file_equals(final_path, blob, total)) {
                logmsg("  AREA:%s already preserved as %s", area_tag, final_path);
                saved = 1;
                break;
            }
            continue;
        }
        snprintf(temp_path, sizeof(temp_path), "%s/%08X.TMP", g_unknown_dir, id);
        remove(temp_path);
        FILE *f = fopen(temp_path, "wb");
        if (!f) break;
        int ok = 1;
        if (fwrite(blob, 1, total, f) != total) ok = 0;
        if (ok && fflush(f) != 0) ok = 0;
        if (fclose(f) != 0) ok = 0;
        if (!ok) { remove(temp_path); break; }
        if (rename(temp_path, final_path) != 0) { remove(temp_path); continue; }
        logmsg("  unknown AREA:%s saved as %s", area_tag, final_path);
        saved = 1;
        break;
    }
    free(blob);
    return saved ? 0 : -1;
}

static int extract_area_tag(const unsigned char *text, size_t len,
                            char *out, size_t outsz) {
    out[0] = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && text[end] != '\r' && text[end] != '\n') end++;
        size_t n = end - pos;
        if (n >= 5 && strncasecmp((const char *)text + pos, "AREA:", 5) == 0) {
            size_t a = pos + 5;
            while (a < end && (text[a] == ' ' || text[a] == '\t')) a++;
            size_t b = a;
            while (b < end && text[b] > 0x20) b++;
            size_t take = b - a;
            if (take >= outsz) take = outsz - 1;
            memcpy(out, text + a, take); out[take] = 0; str_upper(out);
            return out[0] ? 1 : -1;
        }
        pos = end;
        while (pos < len && (text[pos] == '\r' || text[pos] == '\n')) pos++;
    }
    return 0;
}

/* Preflights one packet without touching Spitfire. Returns link index >=0,
 * -1 invalid, -2 malformed, -3 foreign, -4 password mismatch, -5 wrong-link
 * AREA mapping, or -6 ambiguous destination. */
static int preflight_pkt_buffer(const unsigned char *data, size_t len) {
    if (!looks_like_valid_pkt(data, len)) return -1;
    PktHeader hdr; memcpy(&hdr, data, sizeof(hdr));
    int link_idx = find_link_by_packet_dest(g_runtime_cfg, &hdr);
    if (link_idx == -2) return -6;
    if (link_idx < 0) return -3;
    if (!packet_password_matches(&hdr, &g_runtime_cfg->links[link_idx])) return -4;

    size_t off = sizeof(PktHeader);
    int msg_count = 0;
    while (off + 2 <= len) {
        uint16_t msgtype; memcpy(&msgtype, data + off, 2);
        if (msgtype == 0) return link_idx;
        if (msgtype != 2 || off + 14 > len) return -2;
        size_t q = off + 14;
        for (int i = 0; i < 4; i++) {
            const unsigned char *nul = (const unsigned char *)memchr(data + q, 0, len - q);
            if (!nul) return -2;
            q = (size_t)(nul - data) + 1;
        }
        const unsigned char *nul = (const unsigned char *)memchr(data + q, 0, len - q);
        if (!nul) return -2;
        size_t text_len = (size_t)(nul - (data + q));
        char area[32];
        int ar = extract_area_tag(data + q, text_len, area, sizeof(area));
        if (ar < 0) return -2;
        if (ar > 0) {
            int ci = find_conf_index_by_area_tag(area);
            if (ci >= 0) {
                int expected = find_link_by_area(g_runtime_cfg, area);
                if (expected < 0 || expected != link_idx) return -5;
            }
        }
        /* A later bad body must not cause repeated appends of earlier mail
         * without MSGIDs. ZIP preflight visits every entry before writing.
         * Use the actual cleaner, one message at a time, without double
         * logging recoveries. Keep the existing AREA ownership check above. */
        char msgid[128], reply[128];
        size_t clean_len;
        ++msg_count;
        char *body = clean_ftn_body((const char *)data + q, text_len,
                                    area, sizeof(area), msgid, sizeof(msgid),
                                    reply, sizeof(reply), &clean_len, 0);
        if (!body) {
            logmsg("  ERROR: message %d failed body preflight, no import from this packet", msg_count);
            return -2;
        }
        free(body);
        off = (size_t)(nul - data) + 1;
    }
    return -2;
}

/* Imports one already-parsed FTN message. Unknown AREA messages are saved in
 * standard *.MSG form and treated as safely handled. */
static __attribute__((noinline)) int import_ftn_message(const PktHeader *hdr, int link_idx,
                              uint16_t onet, uint16_t onode, uint16_t attr,
                              const char *datetime_s, const char *to_s,
                              const char *from_s, const char *subj_s,
                              const unsigned char *text_start, size_t text_len,
                              const char *msgdir, int msg_count) {
    char area_tag[32], msgid[128], reply_to[128];
    size_t clean_len = 0;
    char *clean_body = clean_ftn_body((const char *)text_start, text_len,
                                      area_tag, sizeof(area_tag),
                                      msgid, sizeof(msgid),
                                      reply_to, sizeof(reply_to), &clean_len, 1);
    if (!clean_body) {
        logmsg("  ERROR: could not allocate/clean message body");
        return -1;
    }
    int looks_like_reply = reply_to[0] || starts_with_ci(subj_s, "re:");
    char netroute[24];
    snprintf(netroute, sizeof(netroute), "%u/%u", onet, onode);

    int conf = -1;
    int is_netmail = 0;
    if (area_tag[0]) {
        conf = find_conf_by_area_tag(area_tag);
        if (conf < 0) {
            log_bad_area(msgdir, area_tag);
            if (save_unknown_message(hdr, onet, onode, attr, datetime_s,
                                     to_s, from_s, subj_s, text_start,
                                     text_len, area_tag) != 0) {
                logmsg("  ERROR: could not preserve unknown AREA:%s; source packet will be retained", area_tag);
                free(clean_body);
                return -1;
            }
            logmsg("  msg %d: AREA:%s is not configured -- preserved in UNKNOWN for automatic retry",
                   msg_count, area_tag);
            free(clean_body);
            return 1;
        }
        int expected_link = find_link_by_area(g_runtime_cfg, area_tag);
        if (expected_link < 0 || expected_link != link_idx) {
            logmsg("  ERROR: AREA:%s belongs to a different link; packet must be retained", area_tag);
            free(clean_body);
            return -2;
        }
    } else {
        is_netmail = 1;
        conf = find_netmail_conf();
        if (conf < 0) {
            logmsg("  msg %d: netmail with no dedicated NetMailConf conference -- SKIPPED", msg_count);
            free(clean_body);
            return 1;
        }
    }

    if (msgid[0] && is_dupe(msgdir, conf, msgid)) {
        logmsg("  msg %d: duplicate (MSGID %s already seen in conf %d) -- SKIPPED",
               msg_count, msgid, conf);
        free(clean_body);
        return 1;
    }

    int32_t parent_msgnum = -1;
    if (reply_to[0]) {
        parent_msgnum = find_parent_msgnum(msgdir, conf, reply_to);
        if (parent_msgnum < 0)
            logmsg("  msg %d: reply parent %s not found in conf %d -- storing non-threaded",
                   msg_count, reply_to, conf);
    } else if (looks_like_reply) {
        logmsg("  msg %d: reply-like subject without REPLY kludge -- storing non-threaded", msg_count);
    }

    char sf_date[18];
    fts_datetime_to_spitfire(datetime_s, sf_date, sizeof(sf_date));
    int32_t written_msgnum = 0;
    int is_private = (attr & 0x0001u) ? 1 : 0;
    int rc = append_message(msgdir, conf, from_s, to_s, to_s, subj_s, sf_date,
                            is_netmail, is_private, parent_msgnum, netroute,
                            clean_body, clean_len, msgid, &written_msgnum);
    free(clean_body);
    if (rc != 0) {
        logmsg("  msg %d: message-base append failed", msg_count);
        return -1;
    }
    logmsg("  [%s] imported msg %d into conf %d as #%d%s",
           g_runtime_cfg->links[link_idx].name, msg_count, conf,
           (int)written_msgnum, is_netmail ? " (netmail)" : "");
    return 1;
}

/* Parses and imports a packet that has already passed packet-level preflight. */
static int process_pkt_buffer_preflighted(const unsigned char *data, size_t len,
                                          const char *msgdir, const char *baddir,
                                          int link_idx) {
    PktHeader hdr; memcpy(&hdr, data, sizeof(hdr));
    FtnAddr orig, dest;
    packet_orig_addr(&hdr, &orig); packet_dest_addr(&hdr, &dest);
    logmsg("  [%s] packet: orig %d:%d/%d.%d -> dest %d:%d/%d.%d",
           g_runtime_cfg->links[link_idx].name,
           orig.zone, orig.net, orig.node, orig.point,
           dest.zone, dest.net, dest.node, dest.point);

    size_t off = sizeof(PktHeader);
    int msg_count = 0;
    int write_failed = 0;
    while (off + 2 <= len) {
        uint16_t msgtype; memcpy(&msgtype, data + off, 2);
        if (msgtype == 0) break;
        if (msgtype != 2 || off + 14 > len) {
            save_bad_packet(baddir, data, len, "unexpected/truncated message header");
            return write_failed ? 3 : 2;
        }
        uint16_t onet, onode, attr;
        memcpy(&onode, data + off + 2, 2);
        memcpy(&onet, data + off + 6, 2);
        memcpy(&attr, data + off + 10, 2);
        size_t q = off + 14;
        const unsigned char *fields[4]; size_t flens[4];
        for (int i = 0; i < 4; i++) {
            const unsigned char *nul = (const unsigned char *)memchr(data + q, 0, len - q);
            if (!nul) { save_bad_packet(baddir, data, len, "truncated message string field"); return write_failed ? 3 : 2; }
            fields[i] = data + q; flens[i] = (size_t)(nul - (data + q));
            q = (size_t)(nul - data) + 1;
        }
        const unsigned char *text_nul = (const unsigned char *)memchr(data + q, 0, len - q);
        if (!text_nul) { save_bad_packet(baddir, data, len, "truncated message text"); return write_failed ? 3 : 2; }
        size_t text_len = (size_t)(text_nul - (data + q));
        off = (size_t)(text_nul - data) + 1;
        msg_count++;

        char datetime_s[64], to_s[64], from_s[64], subj_s[128];
        snprintf(datetime_s, sizeof(datetime_s), "%.*s", (int)flens[0], fields[0]);
        snprintf(to_s, sizeof(to_s), "%.*s", (int)flens[1], fields[1]);
        snprintf(from_s, sizeof(from_s), "%.*s", (int)flens[2], fields[2]);
        snprintf(subj_s, sizeof(subj_s), "%.*s", (int)flens[3], fields[3]);

        int rc = import_ftn_message(&hdr, link_idx, onet, onode, attr,
                                    datetime_s, to_s, from_s, subj_s,
                                    data + q, text_len, msgdir, msg_count);
        if (rc == -2) return 5;
        if (rc < 0) write_failed = 1;
    }
    logmsg("  [%s] %d message(s) parsed", g_runtime_cfg->links[link_idx].name, msg_count);
    return write_failed ? 3 : 1;
}

/* Returns 0 invalid/unrelated, 1 processed, 2 corrupt preserved, 3 write error,
 * 4 valid foreign packet retained, 5 policy/password/wrong-link error retained. */
static int process_pkt_buffer(const unsigned char *data, size_t len,
                              const char *msgdir, const char *baddir) {
    int pf = preflight_pkt_buffer(data, len);
    if (pf >= 0) return process_pkt_buffer_preflighted(data, len, msgdir, baddir, pf);
    if (pf == -1) {
        logmsg("  does not look like a valid FTS-0001 packet -- untouched");
        return 0;
    }
    if (pf == -2) {
        logmsg("  ERROR: malformed FTS-0001 packet -- retained for review");
        return 5;
    }
    PktHeader hdr; memset(&hdr, 0, sizeof(hdr));
    if (len >= sizeof(hdr)) memcpy(&hdr, data, sizeof(hdr));
    FtnAddr d; packet_dest_addr(&hdr, &d);
    if (pf == -3) {
        logmsg("  foreign packet destination %d:%d/%d.%d does not match any configured ADDRESS -- untouched",
               d.zone, d.net, d.node, d.point);
        return 4;
    }
    if (pf == -4) logmsg("  ERROR: packet password does not match the selected link -- retained untouched");
    else if (pf == -5) logmsg("  ERROR: packet contains an AREA assigned to a different link -- retained untouched");
    else logmsg("  ERROR: packet destination matches more than one configured link -- retained untouched");
    return 5;
}

/* ---------- ZIP reading (local file headers, stored + deflate only) ---------- */

#define MAX_ZIP_ENTRY_SIZE (64u * 1024u * 1024u)

/* Returns 1 when every packet entry was handled, 0 when this was not a usable
 * packet bundle, and 2 when the original ZIP must be retained after an error. */
typedef struct {
    unsigned char *data;
    size_t len;
    int allocated;
    int link_idx;
} InboundZipPacket;

static void free_zip_packets(InboundZipPacket *pkts, size_t count) {
    if (!pkts) return;
    for (size_t i = 0; i < count; i++) if (pkts[i].allocated) free(pkts[i].data);
    free(pkts);
}

/* v1.06-style all-or-nothing ZIP preflight, extended for multiple configured
 * local AKAs. A bundle may contain several packets, but all must belong to the
 * same configured link before any Spitfire append begins. */
static int process_zip_buffer(const unsigned char *data, size_t len,
                              const char *msgdir, const char *baddir) {
    size_t off = 0, count = 0;
    int saw_header = 0;
    while (off + 30 <= len) {
        uint32_t sig; memcpy(&sig, data + off, 4);
        if (sig != 0x04034b50u) break;
        saw_header = 1;
        uint16_t flags, method, fnlen, extralen;
        uint32_t csize, usize;
        memcpy(&flags, data + off + 6, 2); memcpy(&method, data + off + 8, 2);
        memcpy(&csize, data + off + 18, 4); memcpy(&usize, data + off + 22, 4);
        memcpy(&fnlen, data + off + 26, 2); memcpy(&extralen, data + off + 28, 2);
        size_t name_off = off + 30;
        if (name_off > len || fnlen > len - name_off || extralen > len - name_off - fnlen) {
            logmsg("  ERROR: truncated ZIP entry header -- bundle retained"); return 2;
        }
        size_t data_off = name_off + fnlen + extralen;
        if (csize > len - data_off || (flags & 1u) || (flags & 8u) ||
            usize > MAX_ZIP_ENTRY_SIZE || (method != 0 && method != 8)) {
            logmsg("  ERROR: unsupported, encrypted, streaming, oversized, or truncated ZIP entry -- retained"); return 2;
        }
        if (fnlen < 4 || data[name_off + fnlen - 4] != '.' ||
            tolower(data[name_off + fnlen - 3]) != 'p' ||
            tolower(data[name_off + fnlen - 2]) != 'k' ||
            tolower(data[name_off + fnlen - 1]) != 't') {
            logmsg("  ERROR: ARCmail bundle contains a non-.PKT entry -- no entries imported"); return 2;
        }
        count++;
        off = data_off + csize;
    }
    if (!saw_header || count == 0) return 0;
    if (count > 4096 || count > SIZE_MAX / sizeof(InboundZipPacket)) {
        logmsg("  ERROR: unreasonable ZIP packet count -- retained"); return 2;
    }
    InboundZipPacket *pkts = (InboundZipPacket *)calloc(count, sizeof(*pkts));
    if (!pkts) { logmsg("  ERROR: out of memory preflighting ZIP -- retained"); return 2; }

    off = 0; size_t idx = 0;
    while (idx < count && off + 30 <= len) {
        uint16_t method, fnlen, extralen; uint32_t csize, usize;
        memcpy(&method, data + off + 8, 2); memcpy(&csize, data + off + 18, 4);
        memcpy(&usize, data + off + 22, 4); memcpy(&fnlen, data + off + 26, 2);
        memcpy(&extralen, data + off + 28, 2);
        size_t name_off = off + 30, data_off = name_off + fnlen + extralen;
        logmsg("  ZIP entry: %.*s (method=%u, %u -> %u bytes)",
               (int)fnlen, data + name_off, (unsigned)method,
               (unsigned)csize, (unsigned)usize);
        if (method == 0) {
            if (csize != usize) { free_zip_packets(pkts, count); return 2; }
            pkts[idx].data = (unsigned char *)(data + data_off);
            pkts[idx].len = usize;
        } else {
            unsigned char *out = (unsigned char *)malloc(usize ? usize : 1);
            if (!out) { free_zip_packets(pkts, count); return 2; }
            z_stream zs; memset(&zs, 0, sizeof(zs));
            zs.next_in = (Bytef *)(data + data_off); zs.avail_in = csize;
            zs.next_out = out; zs.avail_out = usize;
            int irc = inflateInit2(&zs, -MAX_WBITS);
            int zrc = irc == Z_OK ? inflate(&zs, Z_FINISH) : irc;
            if (irc == Z_OK) inflateEnd(&zs);
            if (irc != Z_OK || zrc != Z_STREAM_END || zs.total_out != usize) {
                free(out); free_zip_packets(pkts, count);
                logmsg("  ERROR: ZIP packet inflate failed -- no entries imported"); return 2;
            }
            pkts[idx].data = out; pkts[idx].len = usize; pkts[idx].allocated = 1;
        }
        idx++; off = data_off + csize;
    }
    if (idx != count) { free_zip_packets(pkts, count); return 2; }

    int selected_link = -1, local_count = 0, foreign_count = 0;
    for (size_t i = 0; i < count; i++) {
        int pf = preflight_pkt_buffer(pkts[i].data, pkts[i].len);
        pkts[i].link_idx = pf;
        if (pf >= 0) {
            local_count++;
            if (selected_link < 0) selected_link = pf;
            else if (selected_link != pf) {
                logmsg("  ERROR: ZIP contains packets for multiple configured links -- no entries imported");
                free_zip_packets(pkts, count); return 2;
            }
        } else if (pf == -3) foreign_count++;
        else {
            const char *why = pf == -4 ? "packet password mismatch" :
                              pf == -5 ? "AREA belongs to another link" :
                              pf == -6 ? "ambiguous packet destination" :
                              "invalid/malformed packet";
            logmsg("  ERROR: ZIP preflight failed: %s -- no entries imported", why);
            free_zip_packets(pkts, count); return 2;
        }
    }
    if (local_count && foreign_count) {
        logmsg("  ERROR: ZIP mixes local and foreign packets -- no entries imported and bundle retained");
        free_zip_packets(pkts, count); return 2;
    }
    if (!local_count && foreign_count) {
        logmsg("  ZIP contains only packets for unconfigured addresses -- bundle left untouched");
        free_zip_packets(pkts, count); return 4;
    }

    for (size_t i = 0; i < count; i++) {
        int rc = process_pkt_buffer_preflighted(pkts[i].data, pkts[i].len,
                                                msgdir, baddir, selected_link);
        if (rc != 1 && rc != 2) {
            logmsg("  ERROR: local ZIP packet processing failed -- bundle retained");
            free_zip_packets(pkts, count); return 2;
        }
    }
    free_zip_packets(pkts, count);
    return 1;
}

static unsigned char *read_whole_file(const char *path, size_t *out_len) {
    *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    size_t size = (size_t)sz;
    unsigned char *buf = malloc(size ? size : 1);
    if (!buf) { fclose(f); return NULL; }
    if (size && fread(buf, 1, size, f) != size) {
        free(buf);
        fclose(f);
        return NULL;
    }
    if (fclose(f) != 0) { free(buf); return NULL; }
    *out_len = size;
    return buf;
}

/* Directory the running .exe itself lives in -- the log goes here, not in
 * the inbound packet folder, so it doesn't get mixed in with data files
 * that the directory scan has to know to skip. */
static void get_exe_dir(char *out, size_t outsz) {
#ifdef _WIN32
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, path, sizeof(path));
    if (n == 0 || n >= sizeof(path)) { snprintf(out, outsz, "."); return; }
    char *slash = strrchr(path, '\\');
    if (!slash) slash = strrchr(path, '/');
    if (slash) *slash = 0; else path[0] = 0;
    snprintf(out, outsz, "%s", path[0] ? path : ".");
#else
    /* best-effort for native/dev builds only -- the shipped binary is Windows */
    char path[1024];
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0) { snprintf(out, outsz, "."); return; }
    path[n] = 0;
    char *slash = strrchr(path, '/');
    if (slash) *slash = 0; else path[0] = 0;
    snprintf(out, outsz, "%s", path[0] ? path : ".");
#endif
}

static int directory_exists(const char *path) {
    struct stat st;
    return path && path[0] && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int ends_with_ci(const char *s, const char *suffix) {
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && strcasecmp(s + a - b, suffix) == 0;
}

static int retry_unknown_messages(const char *msgdir) {
    if (ensure_unknown_dir() != 0) return -1;
    DIR *d = opendir(g_unknown_dir);
    if (!d) { logmsg("FATAL: could not open UNKNOWN directory %s", g_unknown_dir); return -1; }
    struct dirent *ent;
    int imported = 0, errors = 0, waiting = 0;
    while ((ent = readdir(d)) != NULL) {
        if (!ends_with_ci(ent->d_name, ".MSG")) continue;
        char path[800]; snprintf(path, sizeof(path), "%s/%s", g_unknown_dir, ent->d_name);
        size_t len = 0; unsigned char *buf = read_whole_file(path, &len);
        if (!buf || len < sizeof(FidoMsgHeader) + 1 || buf[len - 1] != 0) {
            logmsg("UNKNOWN retry: malformed file retained: %s", path);
            free(buf); errors++; continue;
        }
        FidoMsgHeader mh; memcpy(&mh, buf, sizeof(mh));
        size_t body_len = len - sizeof(mh) - 1;
        const unsigned char *body = buf + sizeof(mh);
        char area[32];
        int ar = extract_area_tag(body, body_len, area, sizeof(area));
        if (ar <= 0) {
            logmsg("UNKNOWN retry: %s has no valid AREA tag -- retained", path);
            free(buf); errors++; continue;
        }
        int ci = find_conf_index_by_area_tag(area);
        if (ci < 0) { waiting++; free(buf); continue; }
        int link_idx = find_link_by_area(g_runtime_cfg, area);
        if (link_idx < 0) { waiting++; free(buf); continue; }

        PktHeader ph; memset(&ph, 0, sizeof(ph));
        ph.pkt_type = 2;
        ph.dest_node = mh.dest_node; ph.dest_net = mh.dest_net;
        ph.dest_zone = ph.dest_zone2 = mh.dest_zone; ph.dest_point = mh.dest_point;
        ph.orig_node = mh.orig_node; ph.orig_net = mh.orig_net;
        ph.orig_zone = ph.orig_zone2 = mh.orig_zone; ph.orig_point = mh.orig_point;
        int dest_link = find_link_by_packet_dest(g_runtime_cfg, &ph);
        if (dest_link != link_idx) {
            logmsg("UNKNOWN retry: AREA:%s now maps to [%s], but %s was saved for a different local AKA -- retained",
                   area, g_runtime_cfg->links[link_idx].name, path);
            free(buf); errors++; continue;
        }

        mh.from[35] = mh.to[35] = mh.subject[71] = mh.date[19] = 0;
        int rc = import_ftn_message(&ph, link_idx, mh.orig_net, mh.orig_node, mh.attr,
                                    mh.date, mh.to, mh.from, mh.subject,
                                    body, body_len, msgdir, imported + 1);
        if (rc > 0) {
            if (remove(path) != 0) {
                logmsg("UNKNOWN retry: imported AREA:%s but could not remove %s", area, path);
                errors++;
            } else {
                logmsg("UNKNOWN retry: AREA:%s imported from %s and removed", area, ent->d_name);
                imported++;
            }
        } else {
            logmsg("UNKNOWN retry: import failed for %s -- retained", path);
            errors++;
        }
        free(buf);
    }
    closedir(d);
    if (imported || waiting || errors)
        logmsg("UNKNOWN retry summary: %d imported, %d still waiting, %d error(s)", imported, waiting, errors);
    return errors ? -1 : 0;
}

static __attribute__((noinline)) int do_check_run(Sftoss32Config *cfgptr) {
    g_runtime_cfg = cfgptr;
    static char exedir[512];
    get_exe_dir(exedir, sizeof(exedir));
    static char logpath[1024];
    snprintf(logpath, sizeof(logpath), "%s/TOSSER.LOG", exedir);
    g_log = fopen(logpath, "a");

    logmsg("=== sftoss32 v%s %s -check starting (read-only diagnostics) ===",
           SFTOSS32_VERSION, SFTOSS32_BUILD_LABEL);
    logmsg("Config dir: %s   Work dir: %s   Message dir: %s",
           cfgptr->confdir, cfgptr->workdir, cfgptr->msgdir);

    int errors = 0;
    if (!directory_exists(cfgptr->confdir)) {
        logmsg("ERROR: CONFDIR does not exist or is not a directory: %s",
               cfgptr->confdir);
        errors++;
    }
    if (!directory_exists(cfgptr->workdir)) {
        logmsg("ERROR: WORKDIR does not exist or is not a directory: %s",
               cfgptr->workdir);
        errors++;
    }
    if (!directory_exists(cfgptr->msgdir)) {
        logmsg("ERROR: MSGDIR does not exist or is not a directory: %s",
               cfgptr->msgdir);
        errors++;
    }
    if (cfgptr->have_inbound && !directory_exists(cfgptr->inbound)) {
        logmsg("ERROR: INBOUND does not exist or is not a directory: %s",
               cfgptr->inbound);
        errors++;
    }
    for (int i = 0; i < cfgptr->link_count; i++) {
        if (cfgptr->links[i].have_outdir && !directory_exists(cfgptr->links[i].outdir)) {
            logmsg("ERROR: [%s] OUTDIR does not exist or is not a directory: %s",
                   cfgptr->links[i].name, cfgptr->links[i].outdir);
            errors++;
        }
    }

    if (errors == 0 && load_conf_table(cfgptr->confdir) == 0) {
        if (validate_conference_configuration(1) != 0) errors++;
        if (validate_link_configuration(cfgptr, 1) != 0) errors++;
        if (preflight_all_ftn_message_bases(cfgptr->msgdir, 1) != 0) errors++;
    } else if (errors == 0) {
        errors++;
    }

    static char lockpath[512];
    if (snprintf(lockpath, sizeof(lockpath), "%s/SFTOSS.BSY",
                 cfgptr->msgdir) < (int)sizeof(lockpath)) {
        struct stat st;
        if (stat(lockpath, &st) == 0) {
            char owner[192];
            read_lock_description(lockpath, owner, sizeof(owner));
            logmsg("ERROR: an SFTOSS.BSY lock already exists%s%s",
                   owner[0] ? ": " : "", owner);
            errors++;
        }
    }

    int checked = 0, busy_node = 0;
    int16_t user_no = -1;
    uint8_t mode = 0;
    int node_status = all_nodes_free(cfgptr->workdir, &checked, &busy_node,
                                     &user_no, &mode);
    if (node_status < 0) {
        errors++;
    } else if (node_status == 0) {
        logmsg("NOT SAFE TO TOSS/SCAN: node %d is occupied by UserNo %d "
               "(Mode=0x%02X)", busy_node, (int)user_no, (unsigned)mode);
        errors++;
    } else {
        logmsg("Node status: %d record(s), all idle", checked);
    }

    for (int i = 0; i < cfgptr->link_count; i++) {
        LinkConfig *l = &cfgptr->links[i];
        logmsg("[%s] Local=%d:%d/%d.%d Hub=%d:%d/%d.%d OUTDIR=%s",
               l->name, l->our_addr.zone, l->our_addr.net, l->our_addr.node, l->our_addr.point,
               l->hub_addr.zone, l->hub_addr.net, l->hub_addr.node, l->hub_addr.point,
               l->outdir[0] ? l->outdir : "(none)");
    }
    if (cfgptr->have_system) logmsg("Origin system name: %s", cfgptr->system_name);

    if (errors) {
        logmsg("=== sftoss32 -check FAILED: %d issue(s) require attention ===",
               errors);
    } else {
        logmsg("=== sftoss32 -check PASSED: configuration and FTN message bases look safe ===");
    }
    if (g_log) fclose(g_log);
    g_log = NULL;
    return errors ? 1 : 0;
}

static __attribute__((noinline)) int do_toss_run(Sftoss32Config *cfgptr) {
    g_runtime_cfg = cfgptr;
    const char *inbound = cfgptr->inbound;
    const char *confdir = cfgptr->confdir;
    const char *workdir = cfgptr->workdir;
    const char *msgdir  = cfgptr->msgdir;

    static char exedir[512];
    get_exe_dir(exedir, sizeof(exedir));
    static char logpath[1024];
    snprintf(logpath, sizeof(logpath), "%s/TOSSER.LOG", exedir);
    g_log = fopen(logpath, "a");

    logmsg("=== sftoss32 v%s %s -toss run starting ===",
           SFTOSS32_VERSION, SFTOSS32_BUILD_LABEL);
    logmsg("Inbound dir: %s   Config dir: %s   Work dir: %s   Message dir: %s", inbound, confdir, workdir, msgdir);
    logmsg("Processed files: %s", cfgptr->keep_processed ? "kept (archived)" : "deleted after processing");

    static char lockpath[512];
    if (!acquire_lock(msgdir, "-toss", lockpath, sizeof(lockpath))) {
        logmsg("Aborting: another instance appears to already be running (%s exists and looks fresh). "
               "If you're sure nothing else is running, it'll auto-clear after %d minutes, "
               "or delete it manually.", lockpath, STALE_LOCK_SECONDS / 60);
        if (g_log) fclose(g_log);
        return 1;
    }

    if (load_conf_table(confdir) != 0 ||
        validate_conference_configuration(0) != 0 ||
        validate_link_configuration(cfgptr, 0) != 0) {
        logmsg("Aborting: conference configuration validation failed");
        release_lock(lockpath);
        if (g_log) fclose(g_log);
        return 1;
    }

    if (!wait_for_nodes_free(workdir)) {
        release_lock(lockpath);
        if (g_log) fclose(g_log);
        return 1;
    }
    if (preflight_all_ftn_message_bases(msgdir, 0) != 0) {
        logmsg("Aborting: one or more FTN conference message bases failed preflight");
        release_lock(lockpath);
        if (g_log) fclose(g_log);
        return 1;
    }
    if (ensure_unknown_dir() != 0 || retry_unknown_messages(msgdir) != 0) {
        logmsg("Aborting inbound scan because UNKNOWN storage/retry is not safe");
        release_lock(lockpath);
        if (g_log) fclose(g_log);
        return 1;
    }

    static char processed_dir[512];
    if (cfgptr->keep_processed) {
        if (cfgptr->processed_dir[0]) {
            snprintf(processed_dir, sizeof(processed_dir), "%s", cfgptr->processed_dir);
        } else {
            snprintf(processed_dir, sizeof(processed_dir), "%s/processed", inbound);
        }
        MKDIR(processed_dir);
    }

    static char baddir[512];
    snprintf(baddir, sizeof(baddir), "%s/badmsgs", inbound);

    DIR *d = opendir(inbound);
    if (!d) {
        logmsg("FATAL: could not open inbound dir %s", inbound);
        release_lock(lockpath);
        if (g_log) fclose(g_log);
        return 1;
    }

    struct dirent *ent;
    int files_processed = 0;
    int processing_errors = 0;
    int unrelated_files_ignored = 0;
    while ((ent = readdir(d)) != NULL) {
        static char full[600];
        snprintf(full, sizeof(full), "%s/%s", inbound, ent->d_name);
        struct stat st;
        if (stat(full, &st) != 0) continue;
        if (!(st.st_mode & S_IFREG)) continue; /* skip dirs (processed/, .., .) */
        if (!supported_inbound_name(ent->d_name)) {
            unrelated_files_ignored++;
            continue;
        }
        if (strcasecmp(ent->d_name, "TOSSER.LOG") == 0) continue;

        size_t len;
        unsigned char *buf = read_whole_file(full, &len);
        if (!buf) {
            logmsg("Could not read inbound file %s; skipping", ent->d_name);
            continue;
        }

        int is_zip = len >= 4 && buf[0] == 'P' && buf[1] == 'K' &&
                     buf[2] == 0x03 && buf[3] == 0x04;
        int is_pkt = !is_zip && looks_like_valid_pkt(buf, len);
        if (!is_zip && !is_pkt) {
            /* Use the same content validator that packet processing uses.
             * This suppresses repetitive door-game/other-file noise without
             * relying on filename extensions or skipping any valid packet. */
            unrelated_files_ignored++;
            free(buf);
            continue;
        }

        logmsg("Found: %s", ent->d_name);
        int recognized = 1;
        if (is_zip) {
            int status = process_zip_buffer(buf, len, msgdir, baddir);
            recognized = (status == 1);
            if (status == 2) {
                processing_errors = 1;
                logmsg("  retaining ZIP in inbound because preflight or import failed");
            }
        } else {
            int status = process_pkt_buffer(buf, len, msgdir, baddir);
            recognized = (status == 1 || status == 2);
            if (status == 3 || status == 5) {
                processing_errors = 1;
                logmsg("  retaining packet in inbound because validation or append failed");
            }
        }
        free(buf);

        if (recognized) {
            if (cfgptr->keep_processed) {
                static char dest[1024];
                snprintf(dest, sizeof(dest), "%s/%s", processed_dir, ent->d_name);
                /* Windows rename() refuses to overwrite an existing destination
                 * (unlike POSIX) -- clear it first so re-running against a
                 * name that's already in processed/ doesn't just warn and
                 * leave the file sitting in the inbound dir forever. */
                if (stat(dest, &st) == 0) {
                    remove(dest);
                }
                if (rename(full, dest) != 0) {
                    logmsg("  ERROR: processed but could not move to %s; source remains inbound", dest);
                    processing_errors = 1;
                    recognized = 0;
                } else {
                    logmsg("  moved to %s", dest);
                }
            } else {
                if (remove(full) != 0) {
                    logmsg("  ERROR: processed but could not delete %s", full);
                    processing_errors = 1;
                    recognized = 0;
                } else {
                    logmsg("  deleted (KEEPPROCESSED no)");
                }
            }
            if (recognized) files_processed++;
        }
    }
    closedir(d);

    if (unrelated_files_ignored > 0) {
        logmsg("Ignored %d unrelated inbound file(s) (not ZIP bundles or valid FTS-0001 packets).",
               unrelated_files_ignored);
    }
    logmsg("=== sftoss32 -toss run complete: %d file(s) processed ===", files_processed);
    release_lock(lockpath);
    if (g_log) fclose(g_log);
    return processing_errors ? 1 : 0;
}

/* ============================================================
 * OUTBOUND (-scan): builds packets from Spitfire's local base
 * ============================================================ */

static int parse_netmail_recipient(const char *toname, char *name_out, size_t name_out_sz,
                                    FtnAddr *addr_out) {
    const char *at = strrchr(toname, '@');
    if (!at) return -1;
    if (parse_addr(at + 1, addr_out) != 0) return -1;

    size_t namelen = (size_t)(at - toname);
    if (namelen >= name_out_sz) namelen = name_out_sz - 1;
    memcpy(name_out, toname, namelen);
    name_out[namelen] = 0;
    return 0;
}
static int next_serial(const char *msgdir, uint32_t *out_value) {
    char path[512];
    snprintf(path, sizeof(path), "%s/SFOUTBOUND.SEQ", msgdir);
    uint32_t val = 0;
    FILE *f = fopen(path, "r");
    if (f) {
        char seqline[64];
        if (fgets(seqline, sizeof(seqline), f)) {
            char *endp = NULL;
            unsigned long parsed = strtoul(seqline, &endp, 10);
            if (endp == seqline || parsed > UINT32_MAX) { fclose(f); return -1; }
            val = (uint32_t)parsed;
        } else if (!feof(f)) { fclose(f); return -1; }
        if (fclose(f) != 0) return -1;
    } else if (errno != ENOENT) {
        return -1;
    }
    if (val == UINT32_MAX) val = 0;
    val++;
    f = fopen(path, "w");
    if (!f) return -1;
    int ok = fprintf(f, "%u\n", val) >= 0 && fflush(f) == 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) return -1;
    *out_value = val;
    return 0;
}

/* ---------- .SIG file: same format sftoss.c writes (MSGID<TAB>MsgNumber per line) ---------- */

static int sig_append(const char *msgdir, int conf, const char *msgid, int32_t msgnum) {
    char path[512];
    snprintf(path, sizeof(path), "%s/SFMSG%02d.SIG", msgdir, conf);
    FILE *f = fopen(path, "a");
    if (!f) return -1;
    int ok = write_sig_line(f, msgid, msgnum) == 0 && fflush(f) == 0;
    if (fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

/* NOTE: if sig_append() succeeds but mark_sent() then fails, this
 * message keeps a stale SIG entry from the failed attempt. A future
 * reply's REPLY: kludge may cite that MSGID rather than the retry's --
 * both were genuinely transmitted, so this is a linkage ambiguity,
 * not data loss.
 *
 * Reverse lookup: given a local MsgNumber, find its tracked real network
 * MSGID (if any). Needed to build a REPLY: kludge -- the .SIG file maps
 * MSGID->MsgNumber for lookups going the other direction (sftoss's own
 * use), so this just scans it the other way. Returns 1 and fills
 * msgid_out if found, 0 otherwise (message was never assigned a tracked
 * MSGID -- e.g. it's a purely local post that hasn't itself been
 * exported yet, so nothing can reply to it over the network truthfully). */
static int sig_find_msgid_for_msgnum(const char *msgdir, int conf, int32_t msgnum,
                                      char *msgid_out, size_t msgid_out_sz) {
    char path[512];
    snprintf(path, sizeof(path), "%s/SFMSG%02d.SIG", msgdir, conf);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = 0;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        int32_t n = atol(tab + 1);
        if (n == msgnum) {
            *tab = 0;
            snprintf(msgid_out, msgid_out_sz, "%s", line);
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

/* ---------- body reconstruction -- SEE HONESTY NOTE AT TOP OF FILE ---------- */

/* Concatenates a message's raw MessageBody records exactly as stored --
 * no separator inserted between records, since record boundaries are
 * just an arbitrary 127-byte chop, not meaningful line breaks (same
 * conclusion as the inbound side, now confirmed for outbound too). Then
 * converts every embedded 0x01 byte to a real \r. CONFIRMED correct:
 * verified against a real Spitfire-composed message run through
 * FreeMail's own -ES outbound scan -- FreeMail performs this identical
 * conversion when building a network-bound packet. */
static char *body_from_records(const char *dat_path, uint16_t where, uint16_t count,
                                size_t *out_len) {
    *out_len = 0;
    FILE *f = fopen(dat_path, "rb");
    if (!f) return NULL;

    size_t cap = (size_t)count * 127u + 1u;
    char *out = malloc(cap);
    if (!out) { fclose(f); return NULL; }
    size_t olen = 0;

    if (fseek(f, (long)where * (long)sizeof(MessageBody), SEEK_SET) != 0) {
        free(out); fclose(f); return NULL;
    }
    for (uint16_t i = 0; i < count; i++) {
        MessageBody rec;
        if (fread(&rec, sizeof(rec), 1, f) != 1) {
            free(out); fclose(f); return NULL;
        }
        size_t take = rec.len;
        if (take > 127) take = 127;
        memcpy(out + olen, rec.MsgData, take);
        olen += take;
    }
    if (fclose(f) != 0) { free(out); return NULL; }

    for (size_t i = 0; i < olen; i++) if (out[i] == 0x01) out[i] = '\r';
    out[olen] = 0;
    *out_len = olen;
    return out;
}

/* Strips high-ASCII bytes (>=0x80) from a \r-separated body. Confirmed
 * requirement, not a guess: SFAME.DOC states outright that quote box
 * styles 2/3/4 write literal CP437 box-drawing bytes into the message
 * body, and its own author says the mail scanner should strip or
 * convert them before they reach the real FTN network -- this was
 * identified weeks before it got built, kept getting deprioritized.
 *
 * Deliberately simple: filters bytes, never touches a \r. An earlier
 * version tried to be cleverer -- dropping a line's terminator along
 * with its content when the whole line turned out to be pure
 * decoration (all box-drawing, nothing else) -- to avoid leaving a
 * stray blank line behind. Testing caught a real problem with that:
 * dropping the terminator collapsed the line boundary it was
 * providing, gluing the real text before and after it directly
 * together with no separator at all -- recreating the exact tearline-
 * glue failure mode this project spent significant effort fixing
 * early on, just from a different cause. A pure-decoration row
 * becoming a blank line instead of disappearing is a minor cosmetic
 * cost; glued text is not an acceptable tradeoff for avoiding it. */
static char *strip_high_ascii(const char *body, size_t body_len, size_t *out_len) {
    char *out = malloc(body_len + 1);
    if (!out) { *out_len = 0; return NULL; }
    size_t olen = 0;
    for (size_t i = 0; i < body_len; i++) {
        unsigned char c = (unsigned char)body[i];
        if (c < 0x80 || c == '\r') out[olen++] = (char)c;
    }
    *out_len = olen;
    return out;
}

/* Builds the tearline/Origin/SEEN-BY/PATH trailer, matching the real
 * format confirmed by a real FreeMail -ES run byte-for-byte:
 *   --- sftoss/sfoutbound <version>
 *    * Origin: <system name> (<our address>)
 *   SEEN-BY: <our net>/<our node> <hub node>              (same net)
 *   SEEN-BY: <our net>/<our node> <hub net>/<hub node>    (different net)
 *   [kludge]PATH: <net>/<our node>
 * SEEN-BY is a plain visible line; PATH is 0x01-prefixed (a real
 * kludge), exactly as FreeMail produced it and exactly what our own
 * sftoss.c already expects to strip on the inbound side.
 *
 * Test Build 4 fixes a real cross-net routing bug found in the first
 * two-link field scan: the old code always abbreviated the hub to only
 * its node number. That is valid only when both systems share a net
 * (for example 105/46 81). With 1503/3 -> 1423/0 it incorrectly emitted
 * 1503/3 0, which denotes 1503/0. A different-net hub must retain its
 * full net/node pair. */
static void build_trailer(char *out, size_t outsz, const char *system_name,
                           FtnAddr *from, FtnAddr *to, int is_netmail) {
    if (is_netmail) {
        /* SEEN-BY:/PATH: are echomail-specific loop/dupe prevention --
         * meaningless for point-to-point netmail, so omitted. */
        snprintf(out, outsz,
                 "--- sftoss32 %s\r"
                 " * Origin: %s (%d:%d/%d)\r",
                 SFTOSS32_VERSION, system_name, from->zone, from->net, from->node);
    } else if (from->net == to->net) {
        snprintf(out, outsz,
                 "--- sftoss32 %s\r"
                 " * Origin: %s (%d:%d/%d)\r"
                 "SEEN-BY: %d/%d %d\r"
                 "\x01PATH: %d/%d\r",
                 SFTOSS32_VERSION, system_name, from->zone, from->net, from->node,
                 from->net, from->node, to->node,
                 from->net, from->node);
    } else {
        snprintf(out, outsz,
                 "--- sftoss32 %s\r"
                 " * Origin: %s (%d:%d/%d)\r"
                 "SEEN-BY: %d/%d %d/%d\r"
                 "\x01PATH: %d/%d\r",
                 SFTOSS32_VERSION, system_name, from->zone, from->net, from->node,
                 from->net, from->node, to->net, to->node,
                 from->net, from->node);
    }
}

/* ---------- FTS datetime formatting (reverse of sftoss.c's fts_datetime_to_spitfire) ---------- */

/* Portable UTC offset calculation using only standard gmtime()/localtime()
 * comparison -- deliberately avoids timegm()/mktime() tricks, since
 * timegm() doesn't even exist in the MinGW target this cross-compiles
 * with (confirmed directly, not assumed). Tested against real
 * timezones spanning both signs and a UTC day-boundary crossing. */
static long compute_tz_offset_minutes(time_t t) {
    struct tm gm = *gmtime(&t);
    struct tm local = *localtime(&t);
    long diff_minutes = (local.tm_hour - gm.tm_hour) * 60 + (local.tm_min - gm.tm_min);
    int day_diff = local.tm_mday - gm.tm_mday;
    /* handle midnight/month-wraparound: a day-of-month difference of
     * exactly 1 in the expected direction means local is a real day off
     * from UTC; a difference outside [-1,1] means a month boundary was
     * crossed (e.g. UTC day 1 vs local day 31 of the previous month) */
    if (day_diff == 1 || day_diff < -1) diff_minutes += 1440;
    else if (day_diff == -1 || day_diff > 1) diff_minutes -= 1440;
    return diff_minutes;
}

/* Formats as "+HHMM"/"-HHMM", matching the real TZUTC kludge convention
 * confirmed in actual inbound traffic from SBBSecho (e.g. "-0700"). */
static void format_tz_offset(char *out, size_t outsz, long offset_minutes) {
    char sign = offset_minutes < 0 ? '-' : '+';
    long abs_min = offset_minutes < 0 ? -offset_minutes : offset_minutes;
    snprintf(out, outsz, "%c%02ld%02ld", sign, abs_min / 60, abs_min % 60);
}

static void now_to_fts_datetime(char *out, size_t outsz) {
    static const char *months[] = {
        "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"
    };
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    snprintf(out, outsz, "%02d %s %02d  %02d:%02d:%02d",
             tm->tm_mday, months[tm->tm_mon], tm->tm_year % 100,
             tm->tm_hour, tm->tm_min, tm->tm_sec);
}

/* ---------- packet/message assembly ---------- */

/* Appends one FTS-0001 message (type-2 header + 4 null-terminated fields
 * + body, all null-terminated per spec) to a growable buffer. */
static int append_message_bytes(char **buf, size_t *len, size_t *cap,
                                  FtnAddr *from, FtnAddr *to,
                                  const char *fromname, const char *toname,
                                  const char *subject, const char *fts_date,
                                  uint16_t attr,
                                  const char *body, size_t body_len) {
    uint16_t msgtype = 2, cost = 0;
    size_t fixed = 2 + 12 + strlen(fts_date) + 1 + strlen(toname) + 1 +
                   strlen(fromname) + 1 + strlen(subject) + 1 + 1;
    if (body_len > SIZE_MAX - fixed || *len > SIZE_MAX - (fixed + body_len)) return -1;
    size_t need = fixed + body_len;
    if (*len + need > *cap) {
        size_t newcap = (*len + need) * 2 + 256;
        if (newcap < *len + need) newcap = *len + need;
        char *grown = realloc(*buf, newcap);
        if (!grown) return -1;
        *buf = grown;
        *cap = newcap;
    }
    char *p = *buf + *len;

    memcpy(p, &msgtype, 2); p += 2;
    uint16_t onode = (uint16_t)from->node, dnode = (uint16_t)to->node;
    uint16_t onet  = (uint16_t)from->net,  dnet  = (uint16_t)to->net;
    memcpy(p, &onode, 2); p += 2;
    memcpy(p, &dnode, 2); p += 2;
    memcpy(p, &onet,  2); p += 2;
    memcpy(p, &dnet,  2); p += 2;
    memcpy(p, &attr,  2); p += 2;
    memcpy(p, &cost,  2); p += 2;

    size_t l;
    l = strlen(fts_date) + 1; memcpy(p, fts_date, l); p += l;
    l = strlen(toname)   + 1; memcpy(p, toname,   l); p += l;
    l = strlen(fromname) + 1; memcpy(p, fromname, l); p += l;
    l = strlen(subject)  + 1; memcpy(p, subject,  l); p += l;
    memcpy(p, body, body_len); p += body_len;
    *p++ = 0;
    *len = (size_t)(p - *buf);
    return 0;
}

static __attribute__((noinline)) int write_pkt_file(const char *path, FtnAddr *from, FtnAddr *to,
                           const char *pkt_password,
                           const char *msgbuf, size_t msgbuf_len) {
    PktHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    if (!tm) return -1;

    hdr.orig_node = (uint16_t)from->node;
    hdr.dest_node = (uint16_t)to->node;
    hdr.year = (uint16_t)(tm->tm_year + 1900);
    hdr.month = (uint16_t)tm->tm_mon;
    hdr.day = (uint16_t)tm->tm_mday;
    hdr.hour = (uint16_t)tm->tm_hour;
    hdr.minute = (uint16_t)tm->tm_min;
    hdr.second = (uint16_t)tm->tm_sec;
    hdr.pkt_type = 2;
    hdr.orig_net = (uint16_t)from->net;
    hdr.dest_net = (uint16_t)to->net;
    if (pkt_password && pkt_password[0]) {
        size_t pwlen = strlen(pkt_password);
        if (pwlen > sizeof(hdr.password)) pwlen = sizeof(hdr.password);
        memcpy(hdr.password, pkt_password, pwlen);
    }
    hdr.orig_zone = (uint16_t)from->zone;
    hdr.dest_zone = (uint16_t)to->zone;
    hdr.cwcopy = 0x0100;
    hdr.cword = 0x0001;
    hdr.orig_zone2 = (uint16_t)from->zone;
    hdr.dest_zone2 = (uint16_t)to->zone;
    hdr.orig_point = (uint16_t)from->point;
    hdr.dest_point = (uint16_t)to->point;

    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    uint16_t endmarker = 0;
    int ok = fwrite(&hdr, sizeof(hdr), 1, f) == 1 &&
             fwrite(msgbuf, 1, msgbuf_len, f) == msgbuf_len &&
             fwrite(&endmarker, sizeof(endmarker), 1, f) == 1 &&
             fflush(f) == 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) remove(path);
    return ok ? 0 : -1;
}

/* ---------- minimal ZIP writer (stored/uncompressed entries only) ---------- */

static int write_bytes(FILE *f, const void *data, size_t size) {
    return size == 0 || fwrite(data, 1, size, f) == size;
}

static __attribute__((noinline)) int zip_one_file(const char *zip_path, const char *entry_name,
                        const unsigned char *data, size_t data_len) {
    if (data_len > UINT32_MAX || strlen(entry_name) > UINT16_MAX) return -1;
    FILE *f = fopen(zip_path, "wb");
    if (!f) return -1;
    int ok = 1;

    uint32_t crc = crc32_bytes(data, data_len);
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    if (!tm) ok = 0;
    uint16_t dos_time = tm ? (uint16_t)(((tm->tm_hour & 0x1F) << 11) |
                                        ((tm->tm_min & 0x3F) << 5) |
                                        ((tm->tm_sec / 2) & 0x1F)) : 0;
    uint16_t dos_date = tm ? (uint16_t)((((tm->tm_year + 1900 - 1980) & 0x7F) << 9) |
                                        (((tm->tm_mon + 1) & 0x0F) << 5) |
                                        (tm->tm_mday & 0x1F)) : 0;

    long lfh_offset = ftell(f);
    uint32_t sig = 0x04034b50;
    uint16_t version = 20, flags = 0, method = 0;
    uint16_t namelen = (uint16_t)strlen(entry_name), extralen = 0;
    uint32_t csize = (uint32_t)data_len, usize = (uint32_t)data_len;

#define W(v) do { if (ok && !write_bytes(f, &(v), sizeof(v))) ok = 0; } while (0)
    W(sig); W(version); W(flags); W(method); W(dos_time); W(dos_date); W(crc);
    W(csize); W(usize); W(namelen); W(extralen);
    if (ok && !write_bytes(f, entry_name, namelen)) ok = 0;
    if (ok && !write_bytes(f, data, data_len)) ok = 0;

    long cdir_offset = ok ? ftell(f) : -1;
    uint32_t cdsig = 0x02014b50;
    uint16_t vmadeby = 20, vneeded = 20, comlen = 0, disknum = 0, iattr = 0;
    uint32_t eattr = 0, lfh_off32 = (uint32_t)lfh_offset;
    W(cdsig); W(vmadeby); W(vneeded); W(flags); W(method); W(dos_time); W(dos_date);
    W(crc); W(csize); W(usize); W(namelen); W(extralen); W(comlen); W(disknum);
    W(iattr); W(eattr); W(lfh_off32);
    if (ok && !write_bytes(f, entry_name, namelen)) ok = 0;

    long cdir_end = ok ? ftell(f) : -1;
    if (lfh_offset < 0 || cdir_offset < 0 || cdir_end < cdir_offset ||
        (unsigned long)cdir_offset > UINT32_MAX ||
        (unsigned long)(cdir_end - cdir_offset) > UINT32_MAX) ok = 0;
    uint32_t eocdsig = 0x06054b50;
    uint16_t disknum2 = 0, cdstartdisk = 0, cdcount_disk = 1, cdcount_total = 1;
    uint32_t cdsize32 = (uint32_t)(cdir_end - cdir_offset), cdoff32 = (uint32_t)cdir_offset;
    uint16_t zcomlen = 0;
    W(eocdsig); W(disknum2); W(cdstartdisk); W(cdcount_disk); W(cdcount_total);
    W(cdsize32); W(cdoff32); W(zcomlen);
#undef W

    if (ok && fflush(f) != 0) ok = 0;
    if (fclose(f) != 0) ok = 0;
    if (!ok) remove(zip_path);
    return ok ? 0 : -1;
}

/* ---------- arcmail bundle naming ----------
 * FIXED (was a real bug): the filename base used to come from XORing
 * from->net/from->node/to->node (all constant for a given sysop) with
 * the current timestamp, then truncating to 24 bits. Since the only
 * varying input was the timestamp, and XOR against near-constant values
 * doesn't scramble bits well, nearby-in-time runs produced visibly
 * similar filenames -- confirmed directly from real testing output:
 * 30217a2e, 30d4042e, 30d9d92e, 30d8c02e all sharing a "30d..." prefix.
 * That's a real collision risk, not just a cosmetic pattern -- traced
 * back as the likely cause of a real "remote already has this file"
 * report from the hub on what should have been a brand new bundle.
 *
 * Fixed by dropping the hash entirely: the raw 32-bit Unix timestamp
 * (8 hex digits, no XOR/truncation) is used directly as the filename
 * base. A timestamp already has full, naturally non-repeating entropy
 * across time on its own -- no need to combine it with anything else.
 * This also matches what real inbound bundle names actually look like
 * (4ecbea01.we0, 4ec5d301.we0, etc. -- plain 8 hex digits, no visible
 * address-derived pattern). The day-of-week + sequence-letter suffix
 * loop (already correct, unchanged) still handles the rare case of two
 * bundles built in the exact same second. */

static __attribute__((noinline)) void build_bundle_name(const char *outbound_dir, FtnAddr *from, FtnAddr *to, char *out, size_t outsz) {
    (void)from; (void)to; /* no longer used for naming -- kept in the
                              signature so callers don't need to change */
    static const char *daycode[7] = {"su","mo","tu","we","th","fr","sa"};
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    const char *dc = daycode[tm->tm_wday];

    for (int seq = 0; seq < 36; seq++) {
        char seqchar = seq < 10 ? (char)('0' + seq) : (char)('a' + (seq - 10));
        char name[64];
        snprintf(name, sizeof(name), "%08x.%s%c", (uint32_t)t, dc, seqchar);
        static char full[600];
        snprintf(full, sizeof(full), "%s/%s", outbound_dir, name);
        struct stat st;
        if (stat(full, &st) != 0) {
            snprintf(out, outsz, "%s", name);
            return;
        }
    }
    /* fallback, shouldn't realistically happen */
    snprintf(out, outsz, "%08x.%s9", (uint32_t)t, dc);
}

/* ---------- mark a specific .PTR record MsgSent=1 in place ---------- */

static int mark_sent(const char *ptr_path, long record_index) {
    FILE *f = fopen(ptr_path, "r+b");
    if (!f) return -1;
    long offset = record_index * (long)sizeof(MessagePtr) + (long)offsetof(MessagePtr, MsgSent);
    uint8_t one = 1;
    int ok = fseek(f, offset, SEEK_SET) == 0 &&
             fwrite(&one, 1, 1, f) == 1 &&
             fflush(f) == 0;
    if (fclose(f) != 0) ok = 0;
    return ok ? 0 : -1;
}

static int read_sent_flag(const char *ptr_path, long record_index, int *is_sent) {
    *is_sent = 0;
    FILE *f = fopen(ptr_path, "rb");
    if (!f) return -1;
    long offset = record_index * (long)sizeof(MessagePtr) +
                  (long)offsetof(MessagePtr, MsgSent);
    uint8_t value = 0;
    int ok = fseek(f, offset, SEEK_SET) == 0 &&
             fread(&value, 1, 1, f) == 1;
    if (fclose(f) != 0) ok = 0;
    if (!ok) return -1;
    *is_sent = value ? 1 : 0;
    return 0;
}


typedef struct {
    char ptr_path[512];
    long record_index;
    int conf;
    int32_t msgnum;
    char msgid[128];
} PendingExport;

static int add_pending_export(PendingExport **items, size_t *count, size_t *cap,
                              const char *ptr_path, long record_index, int conf,
                              int32_t msgnum, const char *msgid) {
    if (*count == *cap) {
        size_t newcap = *cap ? *cap * 2 : 32;
        if (newcap < *cap || newcap > SIZE_MAX / sizeof(PendingExport)) return -1;
        PendingExport *grown = realloc(*items, newcap * sizeof(PendingExport));
        if (!grown) return -1;
        *items = grown;
        *cap = newcap;
    }
    PendingExport *pe = &(*items)[(*count)++];
    snprintf(pe->ptr_path, sizeof(pe->ptr_path), "%s", ptr_path);
    pe->record_index = record_index;
    pe->conf = conf;
    pe->msgnum = msgnum;
    snprintf(pe->msgid, sizeof(pe->msgid), "%s", msgid);
    return 0;
}

/* Builds header + visible body + two true empty packet lines + trailer.
 * Existing trailing CR/LF bytes are normalized so repeated scans cannot stack
 * additional blank lines. Live testing showed that the hub/receiving path
 * removes one empty line immediately before a tearline, so the outbound packet
 * deliberately carries two: final-body-byte + "\r\r\r---". The expected
 * received display therefore retains exactly one visible blank line. */
static char *assemble_outbound_text(const char *header,
                                    const char *body, size_t body_len,
                                    const char *trailer, size_t *out_len) {
    static const char body_trailer_separator[] = "\r\r\r";
    const size_t separator_len = sizeof(body_trailer_separator) - 1u;

    while (body_len > 0 &&
           (body[body_len - 1] == '\r' || body[body_len - 1] == '\n'))
        body_len--;

    size_t header_len = strlen(header);
    size_t trailer_len = strlen(trailer);
    if (header_len > SIZE_MAX - body_len ||
        header_len + body_len > SIZE_MAX - separator_len ||
        header_len + body_len + separator_len > SIZE_MAX - trailer_len)
        return NULL;

    size_t total = header_len + body_len + separator_len + trailer_len;
    char *out = malloc(total + 1);
    if (!out) return NULL;

    size_t pos = 0;
    memcpy(out + pos, header, header_len); pos += header_len;
    if (body_len) { memcpy(out + pos, body, body_len); pos += body_len; }
    memcpy(out + pos, body_trailer_separator, separator_len); pos += separator_len;
    memcpy(out + pos, trailer, trailer_len); pos += trailer_len;
    out[pos] = 0;
    *out_len = pos;
    return out;
}

/* ---------- multi-link outbound pipeline ---------- */
typedef struct {
    LinkConfig *link;
    char *pktbuf;
    size_t pktbuf_len, pktbuf_cap;
    PendingExport *pending;
    size_t pending_count, pending_cap;
    int message_count;
    int published;
    int failed;
} OutboundJob;

static void free_outbound_jobs(OutboundJob *jobs, int count) {
    if (!jobs) return;
    for (int i = 0; i < count; i++) {
        free(jobs[i].pktbuf);
        free(jobs[i].pending);
    }
    free(jobs);
}

static __attribute__((noinline)) int commit_outbound_job(const char *msgdir, OutboundJob *job) {
    int errors = 0;
    for (size_t i = 0; i < job->pending_count; i++) {
        PendingExport *pe = &job->pending[i];
        char sig_path[512]; int sig_existed = 0; long sig_size = 0;
        int n = snprintf(sig_path, sizeof(sig_path), "%s/SFMSG%02d.SIG", msgdir, pe->conf);
        if (n < 0 || (size_t)n >= sizeof(sig_path) ||
            get_path_state(sig_path, &sig_existed, &sig_size) != 0) {
            logmsg("[%s] ERROR: bundle exists, but SIG state could not be inspected for conf %d msg #%d; left unsent",
                   job->link->name, pe->conf, pe->msgnum);
            errors = 1; continue;
        }
        if (sig_append(msgdir, pe->conf, pe->msgid, pe->msgnum) != 0) {
            logmsg("[%s] ERROR: bundle exists, but SIG append failed for conf %d msg #%d; left unsent",
                   job->link->name, pe->conf, pe->msgnum);
            errors = 1; continue;
        }
        if (mark_sent(pe->ptr_path, pe->record_index) != 0) {
            int actually_sent = 0;
            if (read_sent_flag(pe->ptr_path, pe->record_index, &actually_sent) == 0 && actually_sent) continue;
            if (rollback_path_and_verify(sig_path, sig_existed, sig_size) != 0)
                logmsg("[%s] CRITICAL: MsgSent and SIG rollback both failed for conf %d msg #%d",
                       job->link->name, pe->conf, pe->msgnum);
            else
                logmsg("[%s] ERROR: could not mark conf %d msg #%d sent; SIG rolled back and message remains retryable",
                       job->link->name, pe->conf, pe->msgnum);
            errors = 1;
        }
    }
    return errors ? -1 : 0;
}

static __attribute__((noinline)) void safe_link_token(const char *name, char *out, size_t outsz) {
    size_t n = 0;
    for (; *name && n + 1 < outsz; name++) {
        unsigned char c = (unsigned char)*name;
        out[n++] = isalnum(c) ? (char)toupper(c) : '_';
    }
    out[n] = 0;
    if (!out[0]) snprintf(out, outsz, "LINK");
}

static __attribute__((noinline)) int publish_outbound_job(const char *msgdir, OutboundJob *job, int job_index) {
    if (job->message_count == 0) return 0;
    char token[40]; safe_link_token(job->link->name, token, sizeof(token));
    char pkt_tmp[700];
    snprintf(pkt_tmp, sizeof(pkt_tmp), "%s/SFOUT_%02d_%s.PKT", msgdir, job_index, token);
    remove(pkt_tmp);
    if (write_pkt_file(pkt_tmp, &job->link->our_addr, &job->link->hub_addr,
                       job->link->pkt_password, job->pktbuf, job->pktbuf_len) != 0) {
        logmsg("[%s] ERROR: could not write temporary packet %s", job->link->name, pkt_tmp);
        return -1;
    }
    size_t pktsize = 0; unsigned char *pktdata = read_whole_file(pkt_tmp, &pktsize);
    if (!pktdata) { remove(pkt_tmp); logmsg("[%s] ERROR: could not read back temporary packet", job->link->name); return -1; }
    if (remove(pkt_tmp) != 0) logmsg("[%s] WARNING: could not remove temporary packet %s", job->link->name, pkt_tmp);

    char bundle_name[64];
    build_bundle_name(job->link->outdir, &job->link->our_addr, &job->link->hub_addr,
                      bundle_name, sizeof(bundle_name));
    char bundle_path[700], bundle_tmp[720];
    snprintf(bundle_path, sizeof(bundle_path), "%s/%s", job->link->outdir, bundle_name);
    snprintf(bundle_tmp, sizeof(bundle_tmp), "%s.tmp", bundle_path);
    remove(bundle_tmp);
    char entry_name[32];
    snprintf(entry_name, sizeof(entry_name), "%08x.pkt", (uint32_t)time(NULL) + (uint32_t)job_index);
    if (zip_one_file(bundle_tmp, entry_name, pktdata, pktsize) != 0) {
        free(pktdata); logmsg("[%s] ERROR: could not build temporary bundle %s", job->link->name, bundle_tmp); return -1;
    }
    free(pktdata);
    if (rename(bundle_tmp, bundle_path) != 0) {
        remove(bundle_tmp); logmsg("[%s] ERROR: could not atomically publish bundle %s", job->link->name, bundle_path); return -1;
    }
    job->published = 1;
    logmsg("[%s] Published %s (%lu-byte packet, %d message(s))",
           job->link->name, bundle_path, (unsigned long)pktsize, job->message_count);
    if (commit_outbound_job(msgdir, job) != 0) return -2;
    logmsg("[%s] committed %d exported message(s)", job->link->name, job->message_count);
    return 1;
}

static int queue_outbound_message(OutboundJob *job, const char *ptr_path,
                                  long record_index, int conf, int32_t msgnum,
                                  const char *msgid, FtnAddr *message_dest,
                                  const char *fromname, const char *toname,
                                  const char *subject, const char *fts_date,
                                  uint16_t attr, const char *body, size_t body_len) {
    if (!job->pktbuf) {
        job->pktbuf_cap = 4096;
        job->pktbuf = (char *)malloc(job->pktbuf_cap);
        if (!job->pktbuf) return -1;
    }
    if (append_message_bytes(&job->pktbuf, &job->pktbuf_len, &job->pktbuf_cap,
                             &job->link->our_addr, message_dest,
                             fromname, toname, subject, fts_date, attr,
                             body, body_len) != 0) return -1;
    if (add_pending_export(&job->pending, &job->pending_count, &job->pending_cap,
                           ptr_path, record_index, conf, msgnum, msgid) != 0) return -1;
    job->message_count++;
    return 0;
}

static __attribute__((noinline)) int do_scan_run(Sftoss32Config *cfgptr) {
    if (!cfgptr || cfgptr->link_count < 1 || cfgptr->link_count > MAX_LINKS) {
        logmsg("Aborting: invalid or empty link configuration");
        return 1;
    }
    g_runtime_cfg = cfgptr;
    const char *confdir = cfgptr->confdir, *workdir = cfgptr->workdir;
    const char *msgdir = cfgptr->msgdir, *system_name = cfgptr->system_name;
    static char exedir[512], logpath[1024]; get_exe_dir(exedir, sizeof(exedir));
    snprintf(logpath, sizeof(logpath), "%s/TOSSER.LOG", exedir); g_log = fopen(logpath, "a");
    logmsg("=== sftoss32 v%s %s -scan run starting ===", SFTOSS32_VERSION, SFTOSS32_BUILD_LABEL);
    logmsg("Config dir: %s   Work dir: %s   Message dir: %s   Links: %d",
           confdir, workdir, msgdir, cfgptr->link_count);

    static char lockpath[512]; lockpath[0] = 0;
    if (!acquire_lock(msgdir, "-scan", lockpath, sizeof(lockpath))) {
        logmsg("Aborting: another sftoss32 instance appears to be running (%s)", lockpath);
        if (g_log) fclose(g_log);
        return 1;
    }
    if (load_conf_table(confdir) != 0 || validate_conference_configuration(0) != 0 ||
        validate_link_configuration(cfgptr, 0) != 0) {
        logmsg("Aborting: conference/link configuration validation failed");
        release_lock(lockpath); if (g_log) fclose(g_log); return 1;
    }
    for (int i = 0; i < cfgptr->link_count; i++) {
        LinkConfig *l = &cfgptr->links[i];
        logmsg("[%s] local=%d:%d/%d.%d hub=%d:%d/%d.%d out=%s password=%s",
               l->name, l->our_addr.zone, l->our_addr.net, l->our_addr.node, l->our_addr.point,
               l->hub_addr.zone, l->hub_addr.net, l->hub_addr.node, l->hub_addr.point,
               l->outdir, l->pkt_password[0] ? "set" : "none");
        if (!directory_exists(l->outdir)) {
            logmsg("ERROR: [%s] OUTDIR does not exist: %s", l->name, l->outdir);
            release_lock(lockpath); if (g_log) fclose(g_log); return 1;
        }
    }
    if (!wait_for_nodes_free(workdir) || preflight_all_ftn_message_bases(msgdir, 0) != 0) {
        logmsg("Aborting: nodes or FTN message bases are not safe");
        release_lock(lockpath); if (g_log) fclose(g_log); return 1;
    }

    OutboundJob *jobs = (OutboundJob *)calloc((size_t)cfgptr->link_count, sizeof(*jobs));
    if (!jobs) { release_lock(lockpath); if (g_log) fclose(g_log); return 1; }
    for (int i = 0; i < cfgptr->link_count; i++) jobs[i].link = &cfgptr->links[i];
    int build_failed = 0;

    for (int ci = 0; ci < g_conf_count && !build_failed; ci++) {
        ConfEntry *ce = &g_confs[ci];
        if (!ce->allow_net_route && !ce->net_mail_conf) continue;
        static char ptr_path[512], dat_path[512];
        snprintf(ptr_path, sizeof(ptr_path), "%s/SFMSG%02d.PTR", msgdir, ce->conf_num);
        snprintf(dat_path, sizeof(dat_path), "%s/SFMSG%02d.DAT", msgdir, ce->conf_num);
        FILE *pf = fopen(ptr_path, "rb"); if (!pf) continue;
        long idx = 0; MessagePtr mp;
        while (fread(&mp, sizeof(mp), 1, pf) == 1) {
            long this_idx = idx++;
            if (mp.Deleted || mp.MsgSent) continue;
            int link_idx = -1; FtnAddr final_dest; memset(&final_dest, 0, sizeof(final_dest));
            static char fromname[31], toname[31], toname_raw[31], subject[41];
            snprintf(fromname, sizeof(fromname), "%.*s", mp.FromWho_len, mp.FromWho);
            snprintf(toname_raw, sizeof(toname_raw), "%.*s", mp.ToWho_len, mp.ToWho);
            snprintf(subject, sizeof(subject), "%.*s", mp.Subject_len, mp.Subject);

            if (mp.NetMail) {
                if (parse_netmail_recipient(toname_raw, toname, sizeof(toname), &final_dest) != 0) {
                    logmsg("msg #%d conf %d: netmail To '%s' has no parseable @address -- left unsent",
                           mp.MsgNumber, ce->conf_num, toname_raw); continue;
                }
                link_idx = find_link_by_netmail_zone(cfgptr, final_dest.zone);
                if (link_idx < 0) {
                    logmsg("msg #%d conf %d: no unique NETMAILZONE route for destination %d:%d/%d -- left unsent",
                           mp.MsgNumber, ce->conf_num, final_dest.zone, final_dest.net, final_dest.node); continue;
                }
            } else {
                snprintf(toname, sizeof(toname), "%s", toname_raw);
                link_idx = find_link_by_area(cfgptr, ce->netid);
                if (link_idx < 0) {
                    logmsg("ERROR: conf %d AREA %s has no unique LINK route", ce->conf_num, ce->netid);
                    build_failed = 1; break;
                }
            }
            if (link_idx < 0 || link_idx >= cfgptr->link_count) {
                logmsg("ERROR: conf %d resolved to invalid LINK index %d", ce->conf_num, link_idx);
                build_failed = 1;
                break;
            }
            if (!mp.NetMail) final_dest = cfgptr->links[link_idx].hub_addr;
            OutboundJob *job = &jobs[link_idx];
            if (!job->link) {
                logmsg("ERROR: outbound LINK job %d was not initialized", link_idx);
                build_failed = 1;
                break;
            }
            size_t body_len = 0; char *body_text = body_from_records(dat_path, mp.Where, mp.NumberofRecords, &body_len);
            if (!body_text) { logmsg("[%s] msg #%d conf %d: could not read body -- left unsent", job->link->name, mp.MsgNumber, ce->conf_num); continue; }
            size_t stripped_len = 0; char *stripped = strip_high_ascii(body_text, body_len, &stripped_len); free(body_text);
            if (!stripped) { build_failed = 1; break; }
            body_text = stripped; body_len = stripped_len;

            uint32_t serial; if (next_serial(msgdir, &serial) != 0) { free(body_text); build_failed = 1; break; }
            static char msgid[64]; snprintf(msgid, sizeof(msgid), "%d:%d/%d %08x",
                                     job->link->our_addr.zone, job->link->our_addr.net,
                                     job->link->our_addr.node, serial);
            static char tzutc[16]; format_tz_offset(tzutc, sizeof(tzutc), compute_tz_offset_minutes(time(NULL)));
            static char reply_kludge[128]; reply_kludge[0] = 0;
            if (mp.ThreadMsg && mp.OrgMsgNumber != mp.MsgNumber) {
                static char parent_msgid[64];
                if (sig_find_msgid_for_msgnum(msgdir, ce->conf_num, mp.OrgMsgNumber, parent_msgid, sizeof(parent_msgid)))
                    snprintf(reply_kludge, sizeof(reply_kludge), "\x01REPLY: %s\r", parent_msgid);
            }
            static char header[512];
            if (mp.NetMail) snprintf(header, sizeof(header), "\x01MSGID: %s\r\x01TZUTC: %s\r%s", msgid, tzutc, reply_kludge);
            else snprintf(header, sizeof(header), "AREA:%s\r\x01MSGID: %s\r\x01TZUTC: %s\r%s", ce->netid, msgid, tzutc, reply_kludge);
            static char trailer[256];
            build_trailer(trailer, sizeof(trailer), system_name, &job->link->our_addr,
                          mp.NetMail ? &final_dest : &job->link->hub_addr, mp.NetMail ? 1 : 0);
            size_t full_len = 0; char *full_body = assemble_outbound_text(header, body_text, body_len, trailer, &full_len); free(body_text);
            if (!full_body) { build_failed = 1; break; }
            static char fts_date[32]; now_to_fts_datetime(fts_date, sizeof(fts_date));
            FtnAddr message_dest = mp.NetMail ? final_dest : job->link->hub_addr;
            if (queue_outbound_message(job, ptr_path, this_idx, ce->conf_num, mp.MsgNumber,
                                       msgid, &message_dest, fromname, toname, subject, fts_date,
                                       mp.Private ? 0x0001u : 0u, full_body, full_len) != 0) {
                free(full_body); build_failed = 1; break;
            }
            free(full_body);
            logmsg("[%s] queued conf %d msg #%d%s MSGID=%s",
                   job->link->name, ce->conf_num, mp.MsgNumber,
                   mp.NetMail ? " NETMAIL" : "", msgid);
        }
        if (ferror(pf)) build_failed = 1;
        if (fclose(pf) != 0) build_failed = 1;
    }

    if (build_failed) {
        logmsg("ERROR: outbound build failed before publication; no links committed");
        free_outbound_jobs(jobs, cfgptr->link_count); release_lock(lockpath); if (g_log) fclose(g_log); return 1;
    }
    int total = 0; for (int i = 0; i < cfgptr->link_count; i++) total += jobs[i].message_count;
    if (!total) {
        logmsg("Nothing to export -- no unsent messages found in any routed conference.");
        free_outbound_jobs(jobs, cfgptr->link_count); release_lock(lockpath); if (g_log) fclose(g_log); return 0;
    }

    int run_errors = 0, committed = 0;
    for (int i = 0; i < cfgptr->link_count; i++) {
        int rc = publish_outbound_job(msgdir, &jobs[i], i);
        if (rc < 0) { jobs[i].failed = 1; run_errors = 1; }
        else if (rc > 0) committed += jobs[i].message_count;
    }
    logmsg("=== sftoss32 -scan complete: %d queued, %d committed%s ===",
           total, committed, run_errors ? "; one or more links remain unsent/retryable" : "");
    free_outbound_jobs(jobs, cfgptr->link_count);
    release_lock(lockpath); if (g_log) fclose(g_log); return run_errors ? 1 : 0;
}

/* ============================================================
 * main(): mode dispatch (mirrors FreeMail's -ET/-ES convention)
 * ============================================================ */

int main(int argc, char **argv) {
    install_cleanup_handlers();
    if (argc < 2) {
        logmsg("Usage: %s -toss|-scan|-check [config-file-path]\n", argv[0]);
        logmsg("  -toss   inbound: scan packets into the Spitfire message base\n");
        logmsg("  -scan   outbound: scan the message base and build packets to send\n");
        logmsg("  -check  read-only: validate config, node status, and FTN message bases\n");
        logmsg("With no config-file-path, looks for SFTOSS32.CFG in the current directory.\n");
        return 1;
    }
    const char *mode = argv[1];
    const char *cfg_path = (argc >= 3) ? argv[2] : "SFTOSS32.CFG";

    Sftoss32Config *cfg = &g_runtime_config;
    if (load_config(cfg_path, cfg) != 0) {
        return 1;
    }

    if (strcmp(mode, "-toss") == 0) {
        if (!require_toss_fields(cfg)) return 1;
        return do_toss_run(cfg);
    } else if (strcmp(mode, "-scan") == 0) {
        if (!require_scan_fields(cfg)) return 1;
        return do_scan_run(cfg);
    } else if (strcmp(mode, "-check") == 0) {
        if (!require_check_fields(cfg)) return 1;
        return do_check_run(cfg);
    } else {
        logmsg("Unknown mode '%s' -- expected -toss, -scan, or -check\n", mode);
        return 1;
    }
}
