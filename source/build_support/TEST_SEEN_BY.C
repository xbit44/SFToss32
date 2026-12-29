#define main sftoss32_program_main
#include "../src/SFTOSS32.C"
#undef main

static int expect_equal(const char *label, const char *got, const char *expected) {
    if (strcmp(got, expected) == 0) {
        printf("PASS: %s\n", label);
        return 0;
    }
    fprintf(stderr, "FAIL: %s\nEXPECTED: %s\nGOT:      %s\n", label, expected, got);
    return 1;
}

int main(void) {
    char out[1024];
    int failures = 0;
    FtnAddr fido_from = {1, 105, 46, 0};
    FtnAddr fido_hub  = {1, 105, 81, 0};
    FtnAddr zero_from = {911, 1503, 3, 0};
    FtnAddr zero_hub  = {911, 1423, 0, 0};

    build_trailer(out, sizeof(out), "32-Bit BBS", &fido_from, &fido_hub, 0);
    failures += expect_equal(
        "same-net SEEN-BY abbreviation retained",
        out,
        "--- sftoss32 1.07\r"
        " * Origin: 32-Bit BBS (1:105/46)\r"
        "SEEN-BY: 105/46 81\r"
        "\x01PATH: 105/46\r");

    build_trailer(out, sizeof(out), "32-Bit BBS", &zero_from, &zero_hub, 0);
    failures += expect_equal(
        "cross-net hub keeps full net/node",
        out,
        "--- sftoss32 1.07\r"
        " * Origin: 32-Bit BBS (911:1503/3)\r"
        "SEEN-BY: 1503/3 1423/0\r"
        "\x01PATH: 1503/3\r");

    build_trailer(out, sizeof(out), "32-Bit BBS", &zero_from, &zero_hub, 1);
    failures += expect_equal(
        "netmail remains without SEEN-BY or PATH",
        out,
        "--- sftoss32 1.07\r"
        " * Origin: 32-Bit BBS (911:1503/3)\r");

    return failures ? 1 : 0;
}
