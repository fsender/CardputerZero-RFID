/* Deterministic synthetic solver input; never reads a card or old backup. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "crapto1.h"
#include "parity.h"
static uint32_t rng = 0xdeadbeef;
static uint32_t random_word(void) {
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng;
}
static uint32_t encrypt(uint32_t plain, uint8_t *parity) {
    struct Crypto1State *state = crypto1_create(UINT64_C(0x0123456789ab));
    uint32_t encrypted = 0; *parity = 0;
    for (int shift=24; shift>=0; shift-=8) {
        uint8_t byte = plain >> shift;
        uint8_t stream = crypto1_byte(state, byte ^ (0x11223344U >> shift), 0);
        encrypted = (encrypted << 8) | (byte ^ stream);
        *parity = (*parity << 1) | (oddparity8(byte) ^ filter(state->odd));
    }
    crypto1_destroy(state); return encrypted;
}
static void be32(FILE *fp, uint32_t value) {
    for (int shift=24; shift>=0; shift-=8) fputc(value >> shift, fp);
}
int main(int argc,char **argv) {
    if (argc != 2) return 1;
    FILE *fp=fopen(argv[1],"wb"); if(!fp) return 1;
    be32(fp,0x11223344);fputc(3,fp);fputc(0,fp);
    for(unsigned i=0;i<12000;i++) {
        uint8_t pa,pb;
        uint32_t a=encrypt(random_word(),&pa),b=encrypt(random_word(),&pb);
        be32(fp,a);be32(fp,b);fputc((pa<<4)|pb,fp);
    }
    return fclose(fp) != 0;
}
