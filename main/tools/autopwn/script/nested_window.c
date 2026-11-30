/* Bounded ordinary nested recovery. All output is unverified candidates. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include "crapto1/crapto1.h"
int main(int argc,char **argv) {
 if(argc!=8) return 2;
 uint32_t uid=strtoul(argv[1],0,0),n0=strtoul(argv[2],0,0),enc=strtoul(argv[3],0,0);
 uint32_t n1=strtoul(argv[4],0,0),enc1=strtoul(argv[5],0,0);
 int center=atoi(argv[6]),radius=atoi(argv[7]);
 if(center<radius || center+radius>65535 || radius<0 || radius>32) return 2;
 uint64_t emitted[64];unsigned count=0;
 for(int d=center-radius;d<=center+radius;d++) {
  uint32_t nt=prng_successor(n0,d),input=nt^uid;
  struct Crypto1State *states=lfsr_recovery32(nt^enc,input);
  if(!states)return 3;
  for(struct Crypto1State *s=states;s->odd || s->even;s++) {
   lfsr_rollback_word(s,input,0);uint64_t key;crypto1_get_lfsr(s,&key);
   struct Crypto1State *test=crypto1_create(key);
   if(!test){free(states);return 3;}
   uint32_t plain=enc1^crypto1_word(test,enc1^uid,1);
   crypto1_destroy(test);
   if(!validate_prng_nonce(plain))continue;
   int distance=nonce_distance(n1,plain);
   if(distance<center-radius || distance>center+radius)continue;
   unsigned j;for(j=0;j<count;j++)if(emitted[j]==key)break;
   if(j<count)continue;
   if(count==64){free(states);return 4;}
   emitted[count++]=key;printf("CANDIDATE %012" PRIX64 "\n",key);
  }
  free(states);
 }
 return 0;
}
