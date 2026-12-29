/* Compile with -x c, like the existing SEEN-BY regression. */
#define main sftoss32_program_main
#include "../src/SFTOSS32.C"
#undef main
#include <assert.h>

#define HEAD "AREA:TEST\r\001MSGID: 1:2/3 12345678\r\001REPLY: 1:2/3 12345677\r"
#define CHRS "\001CHRS: "
#define CP "CP1252 2"

static void check(const char *raw, const char *expected) {
    char area[32], id[128], reply[128];
    size_t n;
    char *out = clean_ftn_body(raw, strlen(raw), area, sizeof(area),
                               id, sizeof(id), reply, sizeof(reply), &n, 0);
    if (!expected) {
        assert(out == NULL && n == 0);
        return;
    }
    assert(out && n == strlen(expected) && !memcmp(out, expected, n + 1));
    assert(!strcmp(area, "TEST") && !strcmp(id, "1:2/3 12345678"));
    assert(!strcmp(reply, "1:2/3 12345677"));
    free(out);
}

int main(void) {
    const char *text = "Synthetic visible text that must not be dropped or changed";
    char raw[512], expected[512];
    assert(strlen(CP "  ") + strlen(text) == 68);
    snprintf(raw, sizeof(raw), HEAD CHRS CP "  %s\rNext line.\r", text);
    snprintf(expected, sizeof(expected), "  %s\001Next line.\001", text);
    check(raw, expected);
    snprintf(raw, sizeof(raw), HEAD CHRS CP "\r  %s\rNext line.\r", text);
    check(raw, expected);

    /* Include both sides of the old 31-byte limit and the smallest repair. */
    for (int n = 1; n <= 160; ++n) {
        char tail[161];
        memset(tail, 'x', n);
        tail[n] = 0;
        snprintf(raw, sizeof(raw), HEAD "Before\r" CHRS CP "  %s\r\nAfter", tail);
        snprintf(expected, sizeof(expected), "Before\001  %s\001After\001", tail);
        check(raw, expected);
    }
    check(HEAD CHRS CP "   Hello!  ", "   Hello!  \001");
    check(HEAD CHRS CP "\rBody\rSEEN-BY: 2/3\r\001PATH: 2/3\r", "Body\001");
    check(HEAD CHRS CP "  \rBody", "Body\001");
    check(HEAD CHRS "UTF-8 4\rCaf\303\251\r", "Caf\202\001");
    check(HEAD CHRS "1234567890123456789012345678901\rBody", "Body\001");
    check(HEAD CHRS "12345678901234567890123456789012\rBody", NULL);
    check(HEAD CHRS CP "  Bad\tline", NULL);
    check(HEAD CHRS CP "  Bad\001line", NULL);
    check(HEAD CHRS CP "  Bad\177line", NULL);
    check(HEAD CHRS CP "  Bad\200line", NULL);
    check(HEAD CHRS CP "  An overlong line with a control\002byte", NULL);
    check(HEAD CHRS CP " one space is not a reliable split", NULL);
    check(HEAD CHRS "CP1252 3  different level and overlong", NULL);
    check(HEAD CHRS "cp1252 2  different spelling and overlong", NULL);
    check(HEAD CHRS CP "                                  ", NULL);
    char too_long[129];
    memset(too_long, 'X', 128);
    too_long[128] = 0;
    snprintf(expected, sizeof(expected), HEAD "\001MSGID: %s", too_long);
    check(expected, NULL);
    snprintf(expected, sizeof(expected), HEAD "\001REPLY: %s", too_long);
    check(expected, NULL);

    /* The same logical-line limit applies before any recovery. */
    const size_t prefix = strlen(CHRS CP);
    char *max = malloc(strlen(HEAD) + MAX_FTN_LOGICAL_LINE + 3);
    char *want = malloc(MAX_FTN_LOGICAL_LINE + 2);
    assert(max && want);
    strcpy(max, HEAD CHRS CP);
    size_t len = MAX_FTN_LOGICAL_LINE - prefix;
    memset(want, 'A', len);
    want[0] = want[1] = ' ';
    memcpy(max + strlen(HEAD) + prefix, want, len);
    max[strlen(HEAD) + MAX_FTN_LOGICAL_LINE] = 0;
    want[len] = 1;
    want[len + 1] = 0;
    check(max, want);
    strcat(max, "B");
    check(max, NULL);
    free(max);
    free(want);
    puts("PASS: CHRS, AREA, MSGID, REPLY, UTF-8, whitespace and size limits");
    return 0;
}
