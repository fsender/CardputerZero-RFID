/*
 * ChameleonUltra-compatible darkside solver wrapper.
 *
 * Usage: darkside <uid> <nt> <ks> <par> [nr ar]
 * Numeric arguments may be decimal or 0x-prefixed hexadecimal.
 * Prints one "KeyN: <12 hex digits>" line per candidate.
 *
 * The bundled nonce2key helper uses a different argument order
 * (uid nt par ks [nr ar]); this wrapper keeps the historical
 * darkside interface working for existing scripts.
 */
#include "crapto1/crapto1.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool parse_number(const char *text, uint64_t *value) {
    char *end = NULL;
    unsigned long long parsed;
    if (text == NULL || *text == '\0') {
        return false;
    }
    parsed = strtoull(text, &end, 0);
    if (end == text || *end != '\0') {
        /* Accept bare hexadecimal such as 44F028F55E27 as a convenience. */
        parsed = strtoull(text, &end, 16);
        if (end == text || *end != '\0') {
            return false;
        }
    }
    *value = (uint64_t)parsed;
    return true;
}

int main(int argc, char **argv) {
    uint64_t uid = 0, nt = 0, ks_info = 0, par_info = 0, nr = 0, ar = 0;

    if (argc != 5 && argc != 7) {
        fprintf(stderr, "Usage: %s <uid> <nt> <ks> <par> [nr ar]\n", argv[0]);
        return 1;
    }
    if (!parse_number(argv[1], &uid) || !parse_number(argv[2], &nt) ||
        !parse_number(argv[3], &ks_info) || !parse_number(argv[4], &par_info)) {
        fprintf(stderr, "Invalid numeric argument\n");
        return 1;
    }
    if (argc == 7 && (!parse_number(argv[5], &nr) || !parse_number(argv[6], &ar))) {
        fprintf(stderr, "Invalid nr/ar argument\n");
        return 1;
    }

    uint8_t ks[8] = {0};
    uint8_t par[8][8] = {{0}};
    nr &= 0xFFFFFF1F;

    for (uint32_t pos = 0; pos < 8; pos++) {
        ks[7 - pos] = (uint8_t)((ks_info >> (pos * 8)) & 0x0F);
        uint8_t par_byte = (uint8_t)((par_info >> (pos * 8)) & 0xFF);
        for (uint8_t bit = 0; bit < 8; bit++) {
            par[7 - pos][bit] = (uint8_t)((par_byte >> bit) & 1);
        }
    }

    struct Crypto1State *states = lfsr_common_prefix((uint32_t)nr, (uint32_t)ar, ks, par, par_info == 0);
    if (states == NULL) {
        fprintf(stderr, "No candidates found\n");
        return 2;
    }

    uint32_t count = 0;
    for (struct Crypto1State *state = states; state->odd != 0 || state->even != 0; state++) {
        uint64_t key = 0;
        lfsr_rollback_word(state, (uint32_t)(uid ^ nt), 0);
        crypto1_get_lfsr(state, &key);
        printf("Key%" PRIu32 ": %012" PRIX64 "\n", count++, key & UINT64_C(0xFFFFFFFFFFFF));
    }

    free(states);
    if (count == 0) {
        fprintf(stderr, "No candidates found\n");
        return 2;
    }
    return 0;
}
