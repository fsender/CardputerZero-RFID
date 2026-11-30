#include "crapto1/crapto1.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static bool parse_u32(const char *text, uint32_t *value) {
    unsigned int parsed = 0;
    if (sscanf(text, "%x", &parsed) != 1) {
        return false;
    }
    *value = (uint32_t)parsed;
    return true;
}

static bool parse_u64(const char *text, uint64_t *value) {
    unsigned long long parsed = 0;
    if (sscanf(text, "%llx", &parsed) != 1) {
        return false;
    }
    *value = (uint64_t)parsed;
    return true;
}

int main(int argc, char **argv) {
    uint32_t uid = 0;
    uint32_t nt = 0;
    uint32_t nr = 0;
    uint32_t ar = 0;
    uint64_t par_info = 0;
    uint64_t ks_info = 0;

    if (argc != 5 && argc != 7) {
        fprintf(stderr, "Usage: %s <uid> <nt> <par> <ks> [nr ar]\n", argv[0]);
        return 1;
    }
    if (!parse_u32(argv[1], &uid) || !parse_u32(argv[2], &nt) ||
        !parse_u64(argv[3], &par_info) || !parse_u64(argv[4], &ks_info)) {
        fprintf(stderr, "Invalid hex argument\n");
        return 1;
    }
    if (argc == 7 && (!parse_u32(argv[5], &nr) || !parse_u32(argv[6], &ar))) {
        fprintf(stderr, "Invalid nr/ar hex argument\n");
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

    struct Crypto1State *states = lfsr_common_prefix(nr, ar, ks, par, par_info == 0);
    if (states == NULL) {
        fprintf(stderr, "No candidates found\n");
        return 2;
    }

    uint32_t count = 0;
    for (struct Crypto1State *state = states; state->odd != 0 || state->even != 0; state++) {
        uint64_t key = 0;
        lfsr_rollback_word(state, uid ^ nt, 0);
        crypto1_get_lfsr(state, &key);
        printf("%012" PRIx64 "\n", key & UINT64_C(0xFFFFFFFFFFFF));
        count++;
    }

    free(states);
    if (count == 0) {
        fprintf(stderr, "No candidates found\n");
        return 2;
    }
    return 0;
}