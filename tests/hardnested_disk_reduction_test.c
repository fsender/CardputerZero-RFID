#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "hardnested_disk_reduction.h"
typedef struct { size_t next, total; } progress_state;
static void check_progress(size_t completed,size_t total,void *context) {
    progress_state *state=context;
    assert(completed==state->next++);
    assert(total==state->total);
}
int main(void) {
    enum { N=5,T=7,W=1031 };
    uint32_t expected[N][W],actual[N][W],original[N][W],table[T][W];
    uint32_t *targets[N],*tables[T],counts[N];
    uint8_t use[N*T];
    for(int j=0;j<T;j++) {tables[j]=table[j];for(int k=0;k<W;k++) table[j][k]=(uint32_t)(rand()*65537U+rand());}
    tables[3]=NULL;
    for(int i=0;i<N;i++) {
        targets[i]=actual[i];
        for(int k=0;k<W;k++)expected[i][k]=actual[i][k]=(uint32_t)(rand()*65537U+rand());
        for(int j=0;j<T;j++) {
            use[i*T+j]=(i+j)%3!=0;
            if(use[i*T+j]&&tables[j])for(int k=0;k<W;k++)expected[i][k]&=tables[j][k];
        }
    }
    memcpy(original,actual,sizeof(original));
    const size_t tile_sizes[]={1,64,W,W+17};
    for(size_t tile_index=0;tile_index<sizeof(tile_sizes)/sizeof(tile_sizes[0]);tile_index++) {
    const size_t tile_words=tile_sizes[tile_index];
    for(int reporting=0;reporting<3;reporting++) {
        memcpy(actual,original,sizeof(actual));
        progress_state progress={0,(W+tile_words-1)/tile_words};
        if(reporting==2)
            assert(rfid_intersect_tiles_ram(targets,N,tables,T,use,W,tile_words,counts,check_progress,&progress));
        else if(reporting==1)
            rfid_intersect_tiles_progress(targets,N,tables,T,use,W,tile_words,counts,check_progress,&progress);
        else
            rfid_intersect_tiles(targets,N,tables,T,use,W,tile_words,counts);
        if(reporting) assert(progress.next==progress.total+1);
        for(int i=0;i<N;i++) {
            assert(memcmp(actual[i],expected[i],sizeof(actual[i]))==0);
            uint32_t total=0;for(int k=0;k<W;k++)total+=__builtin_popcount(expected[i][k]);
            assert(counts[i]==total);
        }
    }
    }
    puts("PASS tiled intersections preserve values/counts and report every tile in order");
}
