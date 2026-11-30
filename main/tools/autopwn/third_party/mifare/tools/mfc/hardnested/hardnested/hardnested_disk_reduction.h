/* Exact, cache-bounded intersection order for file-mapped state arrays. */
#ifndef RFID_HARDNESTED_DISK_REDUCTION_H
#define RFID_HARDNESTED_DISK_REDUCTION_H
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
/* use[target * table_count + table] selects constraints. AND is associative:
 * tiling changes traversal only, preserving every state and its final count. */
typedef void (*rfid_tile_progress_fn)(size_t completed, size_t total, void *context);
static inline void rfid_intersect_tiles_progress(uint32_t **targets, size_t target_count,
        uint32_t **tables, size_t table_count, const uint8_t *use,
        size_t words, size_t tile_words, uint32_t *counts,
        rfid_tile_progress_fn progress, void *context) {
    const size_t total_tiles=words/tile_words+(words%tile_words != 0);
    for (size_t i=0;i<target_count;i++) counts[i]=0;
    if (progress) progress(0,total_tiles,context);
    for (size_t offset=0;offset<words;offset+=tile_words) {
        size_t length=words-offset < tile_words ? words-offset : tile_words;
        for (size_t i=0;i<target_count;i++) {
            uint32_t *target=targets[i]+offset;
            for (size_t j=0;j<table_count;j++) {
                if (!tables[j] || !use[i*table_count+j]) continue;
                const uint32_t *table=tables[j]+offset;
                for (size_t k=0;k<length;k++) target[k] &= table[k];
            }
            for (size_t k=0;k<length;k++) counts[i] += __builtin_popcount(target[k]);
        }
        if (progress) progress(offset/tile_words+1,total_tiles,context);
    }
}
/* Stage each table slice once, then intersect an anonymous RAM scratch tile.
 * No file-backed load/store remains in the repeated inner intersections.
 * Allocation failure leaves every target untouched, permitting legacy fallback. */
static inline int rfid_intersect_tiles_ram(uint32_t **targets, size_t target_count,
        uint32_t **tables, size_t table_count, const uint8_t *use,
        size_t words, size_t tile_words, uint32_t *counts,
        rfid_tile_progress_fn progress, void *context) {
    if (!tile_words || table_count > SIZE_MAX / tile_words / sizeof(uint32_t)) return 0;
    uint32_t *table_cache=malloc(table_count*tile_words*sizeof(uint32_t));
    uint32_t *scratch=malloc(tile_words*sizeof(uint32_t));
    if (!table_cache || !scratch) { free(table_cache); free(scratch); return 0; }
    const size_t total_tiles=words/tile_words+(words%tile_words != 0);
    for (size_t i=0;i<target_count;i++) counts[i]=0;
    if (progress) progress(0,total_tiles,context);
    for (size_t offset=0;offset<words;offset+=tile_words) {
        const size_t length=words-offset < tile_words ? words-offset : tile_words;
        for (size_t j=0;j<table_count;j++)
            if (tables[j]) memcpy(table_cache+j*tile_words,tables[j]+offset,length*sizeof(uint32_t));
        for (size_t i=0;i<target_count;i++) {
            memcpy(scratch,targets[i]+offset,length*sizeof(uint32_t));
            for (size_t j=0;j<table_count;j++) {
                if (!tables[j] || !use[i*table_count+j]) continue;
                const uint32_t *restrict table=table_cache+j*tile_words;
                uint32_t *restrict target=scratch;
                for (size_t k=0;k<length;k++) target[k] &= table[k];
            }
            for (size_t k=0;k<length;k++) counts[i] += __builtin_popcount(scratch[k]);
            memcpy(targets[i]+offset,scratch,length*sizeof(uint32_t));
        }
        if (progress) progress(offset/tile_words+1,total_tiles,context);
    }
    free(scratch); free(table_cache);
    return 1;
}
static inline void rfid_intersect_tiles(uint32_t **targets, size_t target_count,
        uint32_t **tables, size_t table_count, const uint8_t *use,
        size_t words, size_t tile_words, uint32_t *counts) {
    rfid_intersect_tiles_progress(targets,target_count,tables,table_count,use,
                                 words,tile_words,counts,NULL,NULL);
}
#endif
