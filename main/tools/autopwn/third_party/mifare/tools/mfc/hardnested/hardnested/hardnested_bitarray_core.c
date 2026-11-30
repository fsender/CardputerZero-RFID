//-----------------------------------------------------------------------------
// Copyright (C) 2016, 2017 by piwi
//
// This code is licensed to you under the terms of the GNU GPL, version 2 or,
// at your option, any later version. See the LICENSE.txt file for the text of
// the license.ch b
//-----------------------------------------------------------------------------
// Implements a card only attack based on crypto text (encrypted nonces
// received during a nested authentication) only. Unlike other card only
// attacks this doesn't rely on implementation errors but only on the
// inherent weaknesses of the crypto1 cypher. Described in
//   Carlo Meijer, Roel Verdult, "Ciphertext-only Cryptanalysis on Hardened
//   Mifare Classic Cards" in Proceedings of the 22nd ACM SIGSAC Conference on
//   Computer and Communications Security, 2015
//-----------------------------------------------------------------------------
// some helper functions which can benefit from SIMD instructions or other special instructions
//

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "hardnested_bitarray_core.h"
#include "hardnested_bf_core.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#if defined(__linux__)
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#endif
#ifndef __APPLE__
#include <malloc.h>
#endif

//// this needs to be compiled several times for each instruction set.
//// For each instruction set, define a dedicated function name:
//#if defined (__AVX512F__)
//#define MALLOC_BITARRAY malloc_bitarray_AVX512
//#define FREE_BITARRAY free_bitarray_AVX512
//#define BITCOUNT bitcount_AVX512
//#define COUNT_STATES count_states_AVX512
//#define BITARRAY_AND bitarray_AND_AVX512
//#define BITARRAY_LOW20_AND bitarray_low20_AND_AVX512
//#define COUNT_BITARRAY_AND count_bitarray_AND_AVX512
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_AVX512
//#define BITARRAY_AND4 bitarray_AND4_AVX512
//#define BITARRAY_OR bitarray_OR_AVX512
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_AVX512
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_AVX512
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_AVX512
//#elif defined (__AVX2__)
//#define MALLOC_BITARRAY malloc_bitarray_AVX2
//#define FREE_BITARRAY free_bitarray_AVX2
//#define BITCOUNT bitcount_AVX2
//#define COUNT_STATES count_states_AVX2
//#define BITARRAY_AND bitarray_AND_AVX2
//#define BITARRAY_LOW20_AND bitarray_low20_AND_AVX2
//#define COUNT_BITARRAY_AND count_bitarray_AND_AVX2
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_AVX2
//#define BITARRAY_AND4 bitarray_AND4_AVX2
//#define BITARRAY_OR bitarray_OR_AVX2
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_AVX2
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_AVX2
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_AVX2
//#elif defined (__AVX__)
//#define MALLOC_BITARRAY malloc_bitarray_AVX
//#define FREE_BITARRAY free_bitarray_AVX
//#define BITCOUNT bitcount_AVX
//#define COUNT_STATES count_states_AVX
//#define BITARRAY_AND bitarray_AND_AVX
//#define BITARRAY_LOW20_AND bitarray_low20_AND_AVX
//#define COUNT_BITARRAY_AND count_bitarray_AND_AVX
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_AVX
//#define BITARRAY_AND4 bitarray_AND4_AVX
//#define BITARRAY_OR bitarray_OR_AVX
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_AVX
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_AVX
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_AVX
//#elif defined (__SSE2__)
//#define MALLOC_BITARRAY malloc_bitarray_SSE2
//#define FREE_BITARRAY free_bitarray_SSE2
//#define BITCOUNT bitcount_SSE2
//#define COUNT_STATES count_states_SSE2
//#define BITARRAY_AND bitarray_AND_SSE2
//#define BITARRAY_LOW20_AND bitarray_low20_AND_SSE2
//#define COUNT_BITARRAY_AND count_bitarray_AND_SSE2
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_SSE2
//#define BITARRAY_AND4 bitarray_AND4_SSE2
//#define BITARRAY_OR bitarray_OR_SSE2
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_SSE2
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_SSE2
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_SSE2
//#elif defined (__MMX__)
//#define MALLOC_BITARRAY malloc_bitarray_MMX
//#define FREE_BITARRAY free_bitarray_MMX
//#define BITCOUNT bitcount_MMX
//#define COUNT_STATES count_states_MMX
//#define BITARRAY_AND bitarray_AND_MMX
//#define BITARRAY_LOW20_AND bitarray_low20_AND_MMX
//#define COUNT_BITARRAY_AND count_bitarray_AND_MMX
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_MMX
//#define BITARRAY_AND4 bitarray_AND4_MMX
//#define BITARRAY_OR bitarray_OR_MMX
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_MMX
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_MMX
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_MMX
//#elif defined (__ARM_NEON) && !defined (NOSIMD_BUILD)
//#define MALLOC_BITARRAY malloc_bitarray_NEON
//#define FREE_BITARRAY free_bitarray_NEON
//#define BITCOUNT bitcount_NEON
//#define COUNT_STATES count_states_NEON
//#define BITARRAY_AND bitarray_AND_NEON
//#define BITARRAY_LOW20_AND bitarray_low20_AND_NEON
//#define COUNT_BITARRAY_AND count_bitarray_AND_NEON
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_NEON
//#define BITARRAY_AND4 bitarray_AND4_NEON
//#define BITARRAY_OR bitarray_OR_NEON
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_NEON
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_NEON
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_NEON
//#else
//#define MALLOC_BITARRAY malloc_bitarray_NOSIMD
//#define FREE_BITARRAY free_bitarray_NOSIMD
//#define BITCOUNT bitcount_NOSIMD
//#define COUNT_STATES count_states_NOSIMD
//#define BITARRAY_AND bitarray_AND_NOSIMD
//#define BITARRAY_LOW20_AND bitarray_low20_AND_NOSIMD
//#define COUNT_BITARRAY_AND count_bitarray_AND_NOSIMD
//#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_NOSIMD
//#define BITARRAY_AND4 bitarray_AND4_NOSIMD
//#define BITARRAY_OR bitarray_OR_NOSIMD
//#define COUNT_BITARRAY_AND2 count_bitarray_AND2_NOSIMD
//#define COUNT_BITARRAY_AND3 count_bitarray_AND3_NOSIMD
//#define COUNT_BITARRAY_AND4 count_bitarray_AND4_NOSIMD
//#endif


#ifndef __BIGGEST_ALIGNMENT__
#include <stddef.h>
static const size_t __BIGGEST_ALIGNMENT__ = _Alignof(long double);
#endif

#ifdef _MSC_VER
#include <intrin.h> // For __popcnt64
unsigned int __builtin_popcountl(unsigned long long x) {
    return __popcnt64(x);
}
#endif

#ifdef _MSC_VER
#include <Windows.h>
#define atomic_add(num, val) (InterlockedExchangeAdd(num, val) + val)
#else
#define atomic_add __sync_fetch_and_add
#endif

#define MALLOC_BITARRAY malloc_bitarray_NOSIMD
#define FREE_BITARRAY free_bitarray_NOSIMD
#define BITCOUNT bitcount_NOSIMD
#define COUNT_STATES count_states_NOSIMD
#define BITARRAY_AND bitarray_AND_NOSIMD
#define BITARRAY_LOW20_AND bitarray_low20_AND_NOSIMD
#define COUNT_BITARRAY_AND count_bitarray_AND_NOSIMD
#define COUNT_BITARRAY_LOW20_AND count_bitarray_low20_AND_NOSIMD
#define BITARRAY_AND4 bitarray_AND4_NOSIMD
#define BITARRAY_OR bitarray_OR_NOSIMD
#define COUNT_BITARRAY_AND2 count_bitarray_AND2_NOSIMD
#define COUNT_BITARRAY_AND3 count_bitarray_AND3_NOSIMD
#define COUNT_BITARRAY_AND4 count_bitarray_AND4_NOSIMD

// typedefs and declaration of functions:
typedef uint32_t *malloc_bitarray_t(uint32_t);
malloc_bitarray_t malloc_bitarray_AVX512, malloc_bitarray_AVX2, malloc_bitarray_AVX, malloc_bitarray_SSE2, malloc_bitarray_MMX, malloc_bitarray_NOSIMD, malloc_bitarray_NEON, malloc_bitarray_dispatch;
typedef void free_bitarray_t(uint32_t *);
free_bitarray_t free_bitarray_AVX512, free_bitarray_AVX2, free_bitarray_AVX, free_bitarray_SSE2, free_bitarray_MMX, free_bitarray_NOSIMD, free_bitarray_NEON, free_bitarray_dispatch;
typedef uint32_t bitcount_t(uint32_t);
bitcount_t bitcount_AVX512, bitcount_AVX2, bitcount_AVX, bitcount_SSE2, bitcount_MMX, bitcount_NOSIMD, bitcount_NEON, bitcount_dispatch;
typedef uint32_t count_states_t(uint32_t *);
count_states_t count_states_AVX512, count_states_AVX2, count_states_AVX, count_states_SSE2, count_states_MMX, count_states_NOSIMD, count_states_NEON, count_states_dispatch;
typedef void bitarray_AND_t(uint32_t[], uint32_t[]);
bitarray_AND_t bitarray_AND_AVX512, bitarray_AND_AVX2, bitarray_AND_AVX, bitarray_AND_SSE2, bitarray_AND_MMX, bitarray_AND_NOSIMD, bitarray_AND_NEON, bitarray_AND_dispatch;
typedef void bitarray_low20_AND_t(uint32_t *, uint32_t *);
bitarray_low20_AND_t bitarray_low20_AND_AVX512, bitarray_low20_AND_AVX2, bitarray_low20_AND_AVX, bitarray_low20_AND_SSE2, bitarray_low20_AND_MMX, bitarray_low20_AND_NOSIMD, bitarray_low20_AND_NEON, bitarray_low20_AND_dispatch;
typedef uint32_t count_bitarray_AND_t(uint32_t *, uint32_t *);
count_bitarray_AND_t count_bitarray_AND_AVX512, count_bitarray_AND_AVX2, count_bitarray_AND_AVX, count_bitarray_AND_SSE2, count_bitarray_AND_MMX, count_bitarray_AND_NOSIMD, count_bitarray_AND_NEON, count_bitarray_AND_dispatch;
typedef uint32_t count_bitarray_low20_AND_t(uint32_t *, uint32_t *);
count_bitarray_low20_AND_t count_bitarray_low20_AND_AVX512, count_bitarray_low20_AND_AVX2, count_bitarray_low20_AND_AVX, count_bitarray_low20_AND_SSE2, count_bitarray_low20_AND_MMX, count_bitarray_low20_AND_NOSIMD, count_bitarray_low20_AND_NEON, count_bitarray_low20_AND_dispatch;
typedef void bitarray_AND4_t(uint32_t *, uint32_t *, uint32_t *, uint32_t *);
bitarray_AND4_t bitarray_AND4_AVX512, bitarray_AND4_AVX2, bitarray_AND4_AVX, bitarray_AND4_SSE2, bitarray_AND4_MMX, bitarray_AND4_NOSIMD, bitarray_AND4_NEON, bitarray_AND4_dispatch;
typedef void bitarray_OR_t(uint32_t[], uint32_t[]);
bitarray_OR_t bitarray_OR_AVX512, bitarray_OR_AVX2, bitarray_OR_AVX, bitarray_OR_SSE2, bitarray_OR_MMX, bitarray_OR_NOSIMD, bitarray_OR_NEON, bitarray_OR_dispatch;
typedef uint32_t count_bitarray_AND2_t(uint32_t *, uint32_t *);
count_bitarray_AND2_t count_bitarray_AND2_AVX512, count_bitarray_AND2_AVX2, count_bitarray_AND2_AVX, count_bitarray_AND2_SSE2, count_bitarray_AND2_MMX, count_bitarray_AND2_NOSIMD, count_bitarray_AND2_NEON, count_bitarray_AND2_dispatch;
typedef uint32_t count_bitarray_AND3_t(uint32_t *, uint32_t *, uint32_t *);
count_bitarray_AND3_t count_bitarray_AND3_AVX512, count_bitarray_AND3_AVX2, count_bitarray_AND3_AVX, count_bitarray_AND3_SSE2, count_bitarray_AND3_MMX, count_bitarray_AND3_NOSIMD, count_bitarray_AND3_NEON, count_bitarray_AND3_dispatch;
typedef uint32_t count_bitarray_AND4_t(uint32_t *, uint32_t *, uint32_t *, uint32_t *);
count_bitarray_AND4_t count_bitarray_AND4_AVX512, count_bitarray_AND4_AVX2, count_bitarray_AND4_AVX, count_bitarray_AND4_SSE2, count_bitarray_AND4_MMX, count_bitarray_AND4_NOSIMD, count_bitarray_AND4_NEON, count_bitarray_AND4_dispatch;


inline uint32_t *MALLOC_BITARRAY(uint32_t x) {
#if defined (_WIN32)
    return __builtin_assume_aligned(_aligned_malloc((x), __BIGGEST_ALIGNMENT__), __BIGGEST_ALIGNMENT__);
#elif defined (__APPLE__)
    uint32_t *allocated_memory;
    if (posix_memalign((void **)&allocated_memory, __BIGGEST_ALIGNMENT__, x)) {
        return NULL;
    } else {
        return __builtin_assume_aligned(allocated_memory, __BIGGEST_ALIGNMENT__);
    }
#else
    return __builtin_assume_aligned(memalign(__BIGGEST_ALIGNMENT__, (x)), __BIGGEST_ALIGNMENT__);
#endif
}


inline void FREE_BITARRAY(uint32_t *x) {
#ifdef _WIN32
    _aligned_free(x);
#else
    free(x);
#endif
}


inline uint32_t BITCOUNT(uint32_t a) {
    return __builtin_popcountl(a);
}


inline uint32_t COUNT_STATES(uint32_t *A) {
    uint32_t count = 0;
    for (uint32_t i = 0; i < (1 << 19); i++) {
        count += BITCOUNT(A[i]);
    }
    return count;
}


inline void BITARRAY_AND(uint32_t *restrict A, uint32_t *restrict B) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    for (uint32_t i = 0; i < (1 << 19); i++) {
        A[i] &= B[i];
    }
}


inline void BITARRAY_LOW20_AND(uint32_t *restrict A, uint32_t *restrict B) {
    uint16_t *a = (uint16_t *)__builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    uint16_t *b = (uint16_t *)__builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);

    for (uint32_t i = 0; i < (1 << 20); i++) {
        if (!b[i]) {
            a[i] = 0;
        }
    }
}


inline uint32_t COUNT_BITARRAY_AND(uint32_t *restrict A, uint32_t *restrict B) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    uint32_t count = 0;
    for (uint32_t i = 0; i < (1 << 19); i++) {
        A[i] &= B[i];
        count += BITCOUNT(A[i]);
    }
    return count;
}


inline uint32_t COUNT_BITARRAY_LOW20_AND(uint32_t *restrict A, uint32_t *restrict B) {
    uint16_t *a = (uint16_t *)__builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    uint16_t *b = (uint16_t *)__builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    uint32_t count = 0;

    for (uint32_t i = 0; i < (1 << 20); i++) {
        if (!b[i]) {
            a[i] = 0;
        }
        count += BITCOUNT(a[i]);
    }
    return count;
}


inline void BITARRAY_AND4(uint32_t *restrict A, uint32_t *restrict B, uint32_t *restrict C, uint32_t *restrict D) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    C = __builtin_assume_aligned(C, __BIGGEST_ALIGNMENT__);
    D = __builtin_assume_aligned(D, __BIGGEST_ALIGNMENT__);
    for (uint32_t i = 0; i < (1 << 19); i++) {
        A[i] = B[i] & C[i] & D[i];
    }
}


inline void BITARRAY_OR(uint32_t *restrict A, uint32_t *restrict B) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    for (uint32_t i = 0; i < (1 << 19); i++) {
        A[i] |= B[i];
    }
}


inline uint32_t COUNT_BITARRAY_AND2(uint32_t *restrict A, uint32_t *restrict B) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    uint32_t count = 0;
    for (uint32_t i = 0; i < (1 << 19); i++) {
        count += BITCOUNT(A[i] & B[i]);
    }
    return count;
}


inline uint32_t COUNT_BITARRAY_AND3(uint32_t *restrict A, uint32_t *restrict B, uint32_t *restrict C) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    C = __builtin_assume_aligned(C, __BIGGEST_ALIGNMENT__);
    uint32_t count = 0;
    for (uint32_t i = 0; i < (1 << 19); i++) {
        count += BITCOUNT(A[i] & B[i] & C[i]);
    }
    return count;
}


inline uint32_t COUNT_BITARRAY_AND4(uint32_t *restrict A, uint32_t *restrict B, uint32_t *restrict C, uint32_t *restrict D) {
    A = __builtin_assume_aligned(A, __BIGGEST_ALIGNMENT__);
    B = __builtin_assume_aligned(B, __BIGGEST_ALIGNMENT__);
    C = __builtin_assume_aligned(C, __BIGGEST_ALIGNMENT__);
    D = __builtin_assume_aligned(D, __BIGGEST_ALIGNMENT__);
    uint32_t count = 0;
    for (uint32_t i = 0; i < (1 << 19); i++) {
        count += BITCOUNT(A[i] & B[i] & C[i] & D[i]);
    }
    return count;
}


//#ifdef NOSIMD_BUILD

// pointers to functions:
malloc_bitarray_t *malloc_bitarray_function_p = &malloc_bitarray_dispatch;
free_bitarray_t *free_bitarray_function_p = &free_bitarray_dispatch;
bitcount_t *bitcount_function_p = &bitcount_dispatch;
count_states_t *count_states_function_p = &count_states_dispatch;
bitarray_AND_t *bitarray_AND_function_p = &bitarray_AND_dispatch;
bitarray_low20_AND_t *bitarray_low20_AND_function_p = &bitarray_low20_AND_dispatch;
count_bitarray_AND_t *count_bitarray_AND_function_p = &count_bitarray_AND_dispatch;
count_bitarray_low20_AND_t *count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_dispatch;
bitarray_AND4_t *bitarray_AND4_function_p = &bitarray_AND4_dispatch;
bitarray_OR_t *bitarray_OR_function_p = &bitarray_OR_dispatch;
count_bitarray_AND2_t *count_bitarray_AND2_function_p = &count_bitarray_AND2_dispatch;
count_bitarray_AND3_t *count_bitarray_AND3_function_p = &count_bitarray_AND3_dispatch;
count_bitarray_AND4_t *count_bitarray_AND4_function_p = &count_bitarray_AND4_dispatch;

// determine the available instruction set at runtime and call the correct function
uint32_t *malloc_bitarray_dispatch(uint32_t x) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) malloc_bitarray_function_p = &malloc_bitarray_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) malloc_bitarray_function_p = &malloc_bitarray_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) malloc_bitarray_function_p = &malloc_bitarray_AVX2;
//            else if (__builtin_cpu_supports("avx")) malloc_bitarray_function_p = &malloc_bitarray_AVX;
//            else if (__builtin_cpu_supports("sse2")) malloc_bitarray_function_p = &malloc_bitarray_SSE2;
//            else if (__builtin_cpu_supports("mmx")) malloc_bitarray_function_p = &malloc_bitarray_MMX;
//            else
//#endif
//                malloc_bitarray_function_p = &malloc_bitarray_NOSIMD;
    malloc_bitarray_function_p = &malloc_bitarray_NOSIMD;
    // call the most optimized function for this CPU
    return (*malloc_bitarray_function_p)(x);
}

void free_bitarray_dispatch(uint32_t *x) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) free_bitarray_function_p = &free_bitarray_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) free_bitarray_function_p = &free_bitarray_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) free_bitarray_function_p = &free_bitarray_AVX2;
//            else if (__builtin_cpu_supports("avx")) free_bitarray_function_p = &free_bitarray_AVX;
//            else if (__builtin_cpu_supports("sse2")) free_bitarray_function_p = &free_bitarray_SSE2;
//            else if (__builtin_cpu_supports("mmx")) free_bitarray_function_p = &free_bitarray_MMX;
//            else
//#endif
//                free_bitarray_function_p = &free_bitarray_NOSIMD;
    free_bitarray_function_p = &free_bitarray_NOSIMD;
    // call the most optimized function for this CPU
    (*free_bitarray_function_p)(x);
}

uint32_t bitcount_dispatch(uint32_t a) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) bitcount_function_p = &bitcount_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) bitcount_function_p = &bitcount_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) bitcount_function_p = &bitcount_AVX2;
//            else if (__builtin_cpu_supports("avx")) bitcount_function_p = &bitcount_AVX;
//            else if (__builtin_cpu_supports("sse2")) bitcount_function_p = &bitcount_SSE2;
//            else if (__builtin_cpu_supports("mmx")) bitcount_function_p = &bitcount_MMX;
//            else
//#endif
//                bitcount_function_p = &bitcount_NOSIMD;
    bitcount_function_p = &bitcount_NOSIMD;
    // call the most optimized function for this CPU
    return (*bitcount_function_p)(a);
}

uint32_t count_states_dispatch(uint32_t *bitarray) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) count_states_function_p = &count_states_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) count_states_function_p = &count_states_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) count_states_function_p = &count_states_AVX2;
//            else if (__builtin_cpu_supports("avx")) count_states_function_p = &count_states_AVX;
//            else if (__builtin_cpu_supports("sse2")) count_states_function_p = &count_states_SSE2;
//            else if (__builtin_cpu_supports("mmx")) count_states_function_p = &count_states_MMX;
//            else
//#endif
//                count_states_function_p = &count_states_NOSIMD;
    count_states_function_p = &count_states_NOSIMD;
    // call the most optimized function for this CPU
    return (*count_states_function_p)(bitarray);
}

void bitarray_AND_dispatch(uint32_t *A, uint32_t *B) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) bitarray_AND_function_p = &bitarray_AND_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) bitarray_AND_function_p = &bitarray_AND_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) bitarray_AND_function_p = &bitarray_AND_AVX2;
//            else if (__builtin_cpu_supports("avx")) bitarray_AND_function_p = &bitarray_AND_AVX;
//            else if (__builtin_cpu_supports("sse2")) bitarray_AND_function_p = &bitarray_AND_SSE2;
//            else if (__builtin_cpu_supports("mmx")) bitarray_AND_function_p = &bitarray_AND_MMX;
//            else
//#endif
//                bitarray_AND_function_p = &bitarray_AND_NOSIMD;
    bitarray_AND_function_p = &bitarray_AND_NOSIMD;
    // call the most optimized function for this CPU
    (*bitarray_AND_function_p)(A, B);
}

void bitarray_low20_AND_dispatch(uint32_t *A, uint32_t *B) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) bitarray_low20_AND_function_p = &bitarray_low20_AND_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) bitarray_low20_AND_function_p = &bitarray_low20_AND_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) bitarray_low20_AND_function_p = &bitarray_low20_AND_AVX2;
//            else if (__builtin_cpu_supports("avx")) bitarray_low20_AND_function_p = &bitarray_low20_AND_AVX;
//            else if (__builtin_cpu_supports("sse2")) bitarray_low20_AND_function_p = &bitarray_low20_AND_SSE2;
//            else if (__builtin_cpu_supports("mmx")) bitarray_low20_AND_function_p = &bitarray_low20_AND_MMX;
//            else
//#endif
//                bitarray_low20_AND_function_p = &bitarray_low20_AND_NOSIMD;
    bitarray_low20_AND_function_p = &bitarray_low20_AND_NOSIMD;
    // call the most optimized function for this CPU
    (*bitarray_low20_AND_function_p)(A, B);
}

uint32_t count_bitarray_AND_dispatch(uint32_t *A, uint32_t *B) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) count_bitarray_AND_function_p = &count_bitarray_AND_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) count_bitarray_AND_function_p = &count_bitarray_AND_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) count_bitarray_AND_function_p = &count_bitarray_AND_AVX2;
//            else if (__builtin_cpu_supports("avx")) count_bitarray_AND_function_p = &count_bitarray_AND_AVX;
//            else if (__builtin_cpu_supports("sse2")) count_bitarray_AND_function_p = &count_bitarray_AND_SSE2;
//            else if (__builtin_cpu_supports("mmx")) count_bitarray_AND_function_p = &count_bitarray_AND_MMX;
//            else
//#endif
//                count_bitarray_AND_function_p = &count_bitarray_AND_NOSIMD;
    count_bitarray_AND_function_p = &count_bitarray_AND_NOSIMD;
    // call the most optimized function for this CPU
    return (*count_bitarray_AND_function_p)(A, B);
}

uint32_t count_bitarray_low20_AND_dispatch(uint32_t *A, uint32_t *B) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_AVX2;
//            else if (__builtin_cpu_supports("avx")) count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_AVX;
//            else if (__builtin_cpu_supports("sse2")) count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_SSE2;
//            else if (__builtin_cpu_supports("mmx")) count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_MMX;
//            else
//#endif
//                count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_NOSIMD;
    count_bitarray_low20_AND_function_p = &count_bitarray_low20_AND_NOSIMD;
    // call the most optimized function for this CPU
    return (*count_bitarray_low20_AND_function_p)(A, B);
}

void bitarray_AND4_dispatch(uint32_t *A, uint32_t *B, uint32_t *C, uint32_t *D) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) bitarray_AND4_function_p = &bitarray_AND4_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) bitarray_AND4_function_p = &bitarray_AND4_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) bitarray_AND4_function_p = &bitarray_AND4_AVX2;
//            else if (__builtin_cpu_supports("avx")) bitarray_AND4_function_p = &bitarray_AND4_AVX;
//            else if (__builtin_cpu_supports("sse2")) bitarray_AND4_function_p = &bitarray_AND4_SSE2;
//            else if (__builtin_cpu_supports("mmx")) bitarray_AND4_function_p = &bitarray_AND4_MMX;
//            else
//#endif
//                bitarray_AND4_function_p = &bitarray_AND4_NOSIMD;
    bitarray_AND4_function_p = &bitarray_AND4_NOSIMD;
    // call the most optimized function for this CPU
    (*bitarray_AND4_function_p)(A, B, C, D);
}

void bitarray_OR_dispatch(uint32_t *A, uint32_t *B) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) bitarray_OR_function_p = &bitarray_OR_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) bitarray_OR_function_p = &bitarray_OR_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) bitarray_OR_function_p = &bitarray_OR_AVX2;
//            else if (__builtin_cpu_supports("avx")) bitarray_OR_function_p = &bitarray_OR_AVX;
//            else if (__builtin_cpu_supports("sse2")) bitarray_OR_function_p = &bitarray_OR_SSE2;
//            else if (__builtin_cpu_supports("mmx")) bitarray_OR_function_p = &bitarray_OR_MMX;
//            else
//#endif
//                bitarray_OR_function_p = &bitarray_OR_NOSIMD;
    bitarray_OR_function_p = &bitarray_OR_NOSIMD;
    // call the most optimized function for this CPU
    (*bitarray_OR_function_p)(A, B);
}

uint32_t count_bitarray_AND2_dispatch(uint32_t *A, uint32_t *B) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) count_bitarray_AND2_function_p = &count_bitarray_AND2_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) count_bitarray_AND2_function_p = &count_bitarray_AND2_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) count_bitarray_AND2_function_p = &count_bitarray_AND2_AVX2;
//            else if (__builtin_cpu_supports("avx")) count_bitarray_AND2_function_p = &count_bitarray_AND2_AVX;
//            else if (__builtin_cpu_supports("sse2")) count_bitarray_AND2_function_p = &count_bitarray_AND2_SSE2;
//            else if (__builtin_cpu_supports("mmx")) count_bitarray_AND2_function_p = &count_bitarray_AND2_MMX;
//            else
//#endif
//                count_bitarray_AND2_function_p = &count_bitarray_AND2_NOSIMD;
    count_bitarray_AND2_function_p = &count_bitarray_AND2_NOSIMD;
    // call the most optimized function for this CPU
    return (*count_bitarray_AND2_function_p)(A, B);
}

uint32_t count_bitarray_AND3_dispatch(uint32_t *A, uint32_t *B, uint32_t *C) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) count_bitarray_AND3_function_p = &count_bitarray_AND3_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) count_bitarray_AND3_function_p = &count_bitarray_AND3_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) count_bitarray_AND3_function_p = &count_bitarray_AND3_AVX2;
//            else if (__builtin_cpu_supports("avx")) count_bitarray_AND3_function_p = &count_bitarray_AND3_AVX;
//            else if (__builtin_cpu_supports("sse2")) count_bitarray_AND3_function_p = &count_bitarray_AND3_SSE2;
//            else if (__builtin_cpu_supports("mmx")) count_bitarray_AND3_function_p = &count_bitarray_AND3_MMX;
//            else
//#endif
//                count_bitarray_AND3_function_p = &count_bitarray_AND3_NOSIMD;
    count_bitarray_AND3_function_p = &count_bitarray_AND3_NOSIMD;
    // call the most optimized function for this CPU
    return (*count_bitarray_AND3_function_p)(A, B, C);
}

uint32_t count_bitarray_AND4_dispatch(uint32_t *A, uint32_t *B, uint32_t *C, uint32_t *D) {
//#if defined(COMPILER_HAS_SIMD_NEON)
//    if (arm_has_neon()) count_bitarray_AND4_function_p = &count_bitarray_AND4_NEON;
//    else
//#endif
//
//#if defined(COMPILER_HAS_SIMD_AVX512)
//        if (__builtin_cpu_supports("avx512f")) count_bitarray_AND4_function_p = &count_bitarray_AND4_AVX512;
//        else
//#endif
//#if defined(COMPILER_HAS_SIMD_X86)
//            if (__builtin_cpu_supports("avx2")) count_bitarray_AND4_function_p = &count_bitarray_AND4_AVX2;
//            else if (__builtin_cpu_supports("avx")) count_bitarray_AND4_function_p = &count_bitarray_AND4_AVX;
//            else if (__builtin_cpu_supports("sse2")) count_bitarray_AND4_function_p = &count_bitarray_AND4_SSE2;
//            else if (__builtin_cpu_supports("mmx")) count_bitarray_AND4_function_p = &count_bitarray_AND4_MMX;
//            else
//#endif
//                count_bitarray_AND4_function_p = &count_bitarray_AND4_NOSIMD;
    count_bitarray_AND4_function_p = &count_bitarray_AND4_NOSIMD;
    // call the most optimized function for this CPU
    return (*count_bitarray_AND4_function_p)(A, B, C, D);
}


///////////////////////////////////////////////77
// Entries to dispatched function calls

#if defined(__linux__)
/* Optional disk backing leaves every bit operation unchanged. MAP_SHARED is
 * essential: private/COW mappings would consume anonymous RAM/swap on writes.
 * Each disk mapping owns an unlinked, preallocated regular file. Optional
 * initialization writeback retains a bounded descriptor queue; legacy mode
 * closes descriptors after allocation. Registry entries are small and
 * protected because candidate generation may allocate from worker threads. */
typedef struct disk_bitarray {
    uint32_t *address;
    size_t length;
    bool in_ram;
    int fd;
    bool queued;
    bool range_writeback;
    struct disk_bitarray *writeback_next;
    struct disk_bitarray *next;
} disk_bitarray;
static disk_bitarray *disk_bitarrays;
static pthread_mutex_t disk_bitarray_mutex = PTHREAD_MUTEX_INITIALIZER;
static bool bitarray_prefer_ram;
static size_t bitarray_live_ram_bytes;
static disk_bitarray *writeback_first, *writeback_last;
static size_t writeback_bytes, writeback_count;

/* Invalid/oversized budgets disable optional modes instead of wrapping. */
static size_t bitarray_env_mib(const char *name) {
    const char *value = getenv(name);
    if (!value || *value < '0' || *value > '9') return 0;
    char *end;
    errno = 0;
    unsigned long long mib = strtoull(value, &end, 10);
    if (errno || *end || mib > SIZE_MAX / (1024U * 1024U)) return 0;
    return (size_t)mib * (1024U * 1024U);
}

/* Caller holds disk_bitarray_mutex. This window covers completed initialization
 * only: later writes to old mappings remain the compute phase's responsibility.
 * At most 16 queued descriptors plus the current and in-flight new mapping are
 * retained. Allocation may wait for the oldest writes when either bound fills. */
static void unlink_writeback(disk_bitarray *entry) {
    disk_bitarray **cursor = &writeback_first;
    disk_bitarray *previous = NULL;
    while (*cursor && *cursor != entry) {
        previous = *cursor;
        cursor = &(*cursor)->writeback_next;
    }
    if (!*cursor) return;
    *cursor = entry->writeback_next;
    if (writeback_last == entry) writeback_last = previous;
    writeback_bytes -= entry->length;
    writeback_count--;
    entry->queued = false;
    entry->writeback_next = NULL;
}

static int finish_writeback(disk_bitarray *entry) {
    if (entry->range_writeback &&
            sync_file_range(entry->fd, 0, (off64_t)entry->length,
                            SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE |
                            SYNC_FILE_RANGE_WAIT_AFTER) != 0) {
        if (errno != ENOSYS && errno != EINVAL) return -1;
        entry->range_writeback = false;
    }
    if (!entry->range_writeback && msync(entry->address, entry->length, MS_SYNC) != 0)
        return -1;
    if (madvise(entry->address, entry->length, MADV_DONTNEED) != 0) return -1;
    close(entry->fd);
    entry->fd = -1;
    unlink_writeback(entry);
    return 0;
}

static int queue_writeback(disk_bitarray *entry) {
    if (entry->queued || entry->fd < 0) return 0;
    entry->range_writeback = true;
    if (sync_file_range(entry->fd, 0, (off64_t)entry->length, SYNC_FILE_RANGE_WRITE) != 0) {
        if (errno != ENOSYS && errno != EINVAL) return -1;
        entry->range_writeback = false;
    }
    entry->queued = true;
    entry->writeback_next = NULL;
    if (writeback_last) writeback_last->writeback_next = entry;
    else writeback_first = entry;
    writeback_last = entry;
    writeback_bytes += entry->length;
    writeback_count++;
    return 0;
}

static uint32_t *malloc_ram_bitarray(uint32_t bytes) {
    if (!bytes) return NULL;
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0 || (size_t)bytes > SIZE_MAX - ((size_t)page_size - 1)) return NULL;
    const size_t length = ((size_t)bytes + page_size - 1) / page_size * page_size;
    disk_bitarray *entry = malloc(sizeof(*entry));
    if (!entry) return NULL;
    pthread_mutex_lock(&disk_bitarray_mutex);
    const size_t budget = bitarray_env_mib("RFID_HARDNESTED_RAM_MIB");
    if (!bitarray_prefer_ram || bitarray_live_ram_bytes > budget ||
            length > budget - bitarray_live_ram_bytes) {
        pthread_mutex_unlock(&disk_bitarray_mutex);
        free(entry);
        return NULL;
    }
    void *address = mmap(NULL, length, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (address == MAP_FAILED) {
        pthread_mutex_unlock(&disk_bitarray_mutex);
        free(entry);
        return NULL;
    }
    entry->address = address;
    entry->length = length;
    entry->in_ram = true;
    entry->fd = -1;
    entry->queued = false;
    entry->writeback_next = NULL;
    entry->next = disk_bitarrays;
    disk_bitarrays = entry;
    bitarray_live_ram_bytes += length;
    pthread_mutex_unlock(&disk_bitarray_mutex);
    return address;
}

static uint32_t *malloc_disk_bitarray(const char *directory, uint32_t bytes) {
    if (!bytes) { errno = EINVAL; return NULL; }
    char filename[PATH_MAX];
    int chars = snprintf(filename, sizeof(filename), "%s/rfid-hardnested-XXXXXX", directory);
    if (chars < 0 || (size_t)chars >= sizeof(filename)) { errno = ENAMETOOLONG; return NULL; }
    disk_bitarray *entry = malloc(sizeof(*entry));
    if (!entry) return NULL;
    int fd = mkstemp(filename);
    if (fd < 0) { free(entry); return NULL; }
    /* Check the actual file's filesystem, including any symlink resolution. */
    struct stat st;
    struct statfs fs;
    int failure = 0;
    if (fstat(fd, &st) != 0 || fstatfs(fd, &fs) != 0) failure = errno;
    else if (!S_ISREG(st.st_mode) || fs.f_type == TMPFS_MAGIC || fs.f_type == RAMFS_MAGIC)
        failure = EINVAL;
    if (unlink(filename) != 0 && !failure) failure = errno;
    if (!failure) failure = posix_fallocate(fd, 0, (off_t)bytes);
    void *address = MAP_FAILED;
    if (!failure) {
        address = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (address == MAP_FAILED) failure = errno;
    }
    if (failure) { close(fd); free(entry); errno = failure; return NULL; }
    const size_t window = bitarray_env_mib("RFID_HARDNESTED_WRITEBACK_MIB");
    entry->address = address;
    entry->length = bytes;
    entry->in_ram = false;
    entry->fd = window ? fd : -1;
    entry->queued = false;
    entry->writeback_next = NULL;
    if (!window) close(fd);
    pthread_mutex_lock(&disk_bitarray_mutex);
    disk_bitarray *previous = disk_bitarrays;
    while (previous && previous->in_ram) previous = previous->next;
    if (window) {
        /* Schedule the previous initialized array while the caller fills the new
         * one. Shared mappings preserve data across PTE reclamation. */
        while (previous && !previous->queued && previous->length > SIZE_MAX - writeback_bytes &&
                !failure && writeback_first)
            if (finish_writeback(writeback_first) != 0) failure = errno;
        if (!failure && previous && previous->fd >= 0 && queue_writeback(previous) != 0) failure = errno;
        /* A previous legacy allocation has no descriptor; flush it synchronously. */
        if (!failure && previous && previous->fd < 0 &&
                (msync(previous->address, previous->length, MS_SYNC) != 0 ||
                 madvise(previous->address, previous->length, MADV_DONTNEED) != 0)) failure = errno;
        while (!failure && (writeback_bytes > window || writeback_count > 16))
            if (finish_writeback(writeback_first) != 0) failure = errno;
    } else {
        /* Default behavior remains one synchronous flush per preceding array. */
        while (!failure && writeback_first)
            if (finish_writeback(writeback_first) != 0) failure = errno;
        if (!failure && previous &&
                (msync(previous->address, previous->length, MS_SYNC) != 0 ||
                 madvise(previous->address, previous->length, MADV_DONTNEED) != 0)) failure = errno;
        if (!failure && previous && previous->fd >= 0) {
            close(previous->fd);
            previous->fd = -1;
        }
    }
    if (failure) {
        pthread_mutex_unlock(&disk_bitarray_mutex);
        if (entry->fd >= 0) close(entry->fd);
        munmap(address, bytes);
        free(entry);
        errno = failure;
        return NULL;
    }
    entry->next = disk_bitarrays;
    disk_bitarrays = entry;
    pthread_mutex_unlock(&disk_bitarray_mutex);
    return address;
}
#endif

void bitarray_set_ram_preference(bool prefer_ram) {
#if defined(__linux__)
    pthread_mutex_lock(&disk_bitarray_mutex);
    bitarray_prefer_ram = prefer_ram;
    pthread_mutex_unlock(&disk_bitarray_mutex);
#else
    (void)prefer_ram;
#endif
}

size_t bitarray_ram_bytes(void) {
#if defined(__linux__)
    pthread_mutex_lock(&disk_bitarray_mutex);
    const size_t bytes = bitarray_live_ram_bytes;
    pthread_mutex_unlock(&disk_bitarray_mutex);
    return bytes;
#else
    return 0;
#endif
}

uint32_t *malloc_bitarray(uint32_t x) {
    const char *directory = getenv("RFID_HARDNESTED_DISK_DIR");
    if (directory && *directory) {
#if defined(__linux__)
        uint32_t *ram = malloc_ram_bitarray(x);
        if (ram) return ram;
        return malloc_disk_bitarray(directory, x);
#else
        errno = ENOTSUP;
        return NULL;
#endif
    }
    return (*malloc_bitarray_function_p)(x);
}

void free_bitarray(uint32_t *x) {
    if (!x) return;
#if defined(__linux__)
    pthread_mutex_lock(&disk_bitarray_mutex);
    disk_bitarray **cursor = &disk_bitarrays;
    while (*cursor && (*cursor)->address != x) cursor = &(*cursor)->next;
    if (*cursor) {
        disk_bitarray *entry = *cursor;
        *cursor = entry->next;
        if (entry->in_ram) bitarray_live_ram_bytes -= entry->length;
        if (entry->queued) unlink_writeback(entry);
        if (entry->fd >= 0) close(entry->fd);
        munmap(entry->address, entry->length);
        free(entry);
        pthread_mutex_unlock(&disk_bitarray_mutex);
        return;
    }
    pthread_mutex_unlock(&disk_bitarray_mutex);
#endif
    (*free_bitarray_function_p)(x);
}

uint32_t bitcount(uint32_t a) {
    return (*bitcount_function_p)(a);
}

uint32_t count_states(uint32_t *A) {
    return (*count_states_function_p)(A);
}

void bitarray_AND(uint32_t *A, uint32_t *B) {
    (*bitarray_AND_function_p)(A, B);
}

void bitarray_low20_AND(uint32_t *A, uint32_t *B) {
    (*bitarray_low20_AND_function_p)(A, B);
}

uint32_t count_bitarray_AND(uint32_t *A, uint32_t *B) {
    return (*count_bitarray_AND_function_p)(A, B);
}

uint32_t count_bitarray_low20_AND(uint32_t *A, uint32_t *B) {
    return (*count_bitarray_low20_AND_function_p)(A, B);
}

void bitarray_AND4(uint32_t *A, uint32_t *B, uint32_t *C, uint32_t *D) {
    (*bitarray_AND4_function_p)(A, B, C, D);
}

void bitarray_OR(uint32_t *A, uint32_t *B) {
    (*bitarray_OR_function_p)(A, B);
}

uint32_t count_bitarray_AND2(uint32_t *A, uint32_t *B) {
    return (*count_bitarray_AND2_function_p)(A, B);
}

uint32_t count_bitarray_AND3(uint32_t *A, uint32_t *B, uint32_t *C) {
    return (*count_bitarray_AND3_function_p)(A, B, C);
}

uint32_t count_bitarray_AND4(uint32_t *A, uint32_t *B, uint32_t *C, uint32_t *D) {
    return (*count_bitarray_AND4_function_p)(A, B, C, D);
}

//#endif
//
