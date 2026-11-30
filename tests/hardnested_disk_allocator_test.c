/* Small ARM/Linux allocator check: never starts a cryptographic solve. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "hardnested_bitarray_core.h"
#if defined(__linux__)
#include <pthread.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <dirent.h>
#include <fcntl.h>

/* Build with -DRFID_TEST_WRITEBACK_WRAP -Wl,--wrap=sync_file_range to
 * exercise unsupported-kernel fallback and genuine I/O failure propagation. */
#ifdef RFID_TEST_WRITEBACK_WRAP
static int range_failure, range_wait_failure;
int __real_sync_file_range(int fd, off64_t offset, off64_t length, unsigned int flags);
int __wrap_sync_file_range(int fd, off64_t offset, off64_t length, unsigned int flags) {
    if (range_failure) { errno = range_failure; return -1; }
    if (range_wait_failure && (flags & SYNC_FILE_RANGE_WAIT_AFTER)) {
        errno = range_wait_failure; return -1;
    }
    return __real_sync_file_range(fd, offset, length, flags);
}
#endif

static size_t count_fds(void) {
    DIR *directory = opendir("/proc/self/fd");
    assert(directory);
    size_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(directory)))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) count++;
    closedir(directory);
    return count;
}

static void check_writeback(const char *directory) {
    uint32_t *arrays[40];
    setenv("RFID_HARDNESTED_DISK_DIR", directory, 1);
    bitarray_set_ram_preference(false);
    const size_t initial_fds = count_fds();
    const char *windows[] = {"32", "1"};
    for (size_t mode=0;mode<sizeof(windows)/sizeof(*windows);mode++) {
        setenv("RFID_HARDNESTED_WRITEBACK_MIB", windows[mode], 1);
        const uint32_t bytes = mode ? 2*1024*1024 : 4096;
        for (int i=0;i<40;i++) {
            arrays[i] = malloc_bitarray(bytes);
            assert(arrays[i]);
            for (size_t j=0;j<bytes/sizeof(uint32_t);j++) arrays[i][j] = (uint32_t)(i*7919+j);
            assert(count_fds() <= initial_fds + 17);
        }
        for (int parity=0;parity<2;parity++) {
            for (int i=parity;i<40;i+=2) {
                for (size_t j=0;j<bytes/sizeof(uint32_t);j++) assert(arrays[i][j] == (uint32_t)(i*7919+j));
                free_bitarray(arrays[i]);
            }
        }
        assert(count_fds() == initial_fds);
    }
    /* Transition to legacy drains the queue and releases retained descriptors. */
    setenv("RFID_HARDNESTED_WRITEBACK_MIB", "32", 1);
    arrays[0] = malloc_bitarray(4096);
    arrays[1] = malloc_bitarray(4096);
    assert(arrays[0] && arrays[1]);
    unsetenv("RFID_HARDNESTED_WRITEBACK_MIB");
    arrays[2] = malloc_bitarray(4096);
    assert(arrays[2] && count_fds() == initial_fds);
    for (int i=0;i<3;i++) free_bitarray(arrays[i]);
#ifdef RFID_TEST_WRITEBACK_WRAP
    setenv("RFID_HARDNESTED_WRITEBACK_MIB", "1", 1);
    range_failure = EINVAL;
    arrays[0] = malloc_bitarray(2*1024*1024);
    assert(arrays[0]);
    arrays[0][0] = 0x12345678;
    arrays[1] = malloc_bitarray(4096);
    assert(arrays[1] && arrays[0][0] == 0x12345678);
    free_bitarray(arrays[0]); free_bitarray(arrays[1]);
    range_failure = EIO;
    arrays[0] = malloc_bitarray(4096);
    assert(arrays[0]); arrays[0][0] = 0x87654321;
    errno = 0;
    assert(malloc_bitarray(4096) == NULL && errno == EIO);
    assert(arrays[0][0] == 0x87654321);
    free_bitarray(arrays[0]);
    range_failure = 0;
    range_wait_failure = EIO;
    arrays[0] = malloc_bitarray(2*1024*1024);
    assert(arrays[0]); arrays[0][0] = 0xabcdef01;
    errno = 0;
    assert(malloc_bitarray(4096) == NULL && errno == EIO);
    assert(arrays[0][0] == 0xabcdef01);
    free_bitarray(arrays[0]);
    range_wait_failure = 0;
#endif
    unsetenv("RFID_HARDNESTED_WRITEBACK_MIB");
    assert(count_fds() == initial_fds);
}

static void *allocate_one(void *unused) {
    (void)unused;
    return malloc_bitarray(1024*1024);
}

static void check_ram_tier(const char *directory) {
    const uint32_t bytes = 2*1024*1024;
    bitarray_set_ram_preference(true);
    unsetenv("RFID_HARDNESTED_RAM_MIB");
    uint32_t *disk = malloc_bitarray(bytes);
    assert(disk && bitarray_ram_bytes() == 0);
    free_bitarray(disk);

    setenv("RFID_HARDNESTED_RAM_MIB", "1", 1);
    uint32_t *tiny = malloc_bitarray(1);
    assert(tiny && bitarray_ram_bytes() >= 1 && bitarray_ram_bytes() <= 1024*1024);
    free_bitarray(tiny);
    assert(bitarray_ram_bytes() == 0);
    errno = 0;
    assert(malloc_bitarray(0) == NULL && errno == EINVAL);
    setenv("RFID_HARDNESTED_RAM_MIB", "4", 1);
    uint32_t *a = malloc_bitarray(bytes), *b = malloc_bitarray(bytes);
    assert(a && b && bitarray_ram_bytes() == 2*bytes);
    disk = malloc_bitarray(bytes);
    assert(disk && bitarray_ram_bytes() == 2*bytes);
    for (uint32_t i=0;i<bytes/sizeof(*a);i++) {
        a[i] = 0xaaaaaaaaU;
        b[i] = disk[i] = 0xccccccccU;
    }
    assert(count_bitarray_AND(a,b) == (1U<<22));
    assert(count_bitarray_AND(disk,b) == (1U<<23));
    for (uint32_t i=0;i<bytes/sizeof(*a);i++) assert(a[i] == 0x88888888U);
    bitarray_set_ram_preference(false);
    uint32_t *extra = malloc_bitarray(4096);
    assert(extra && bitarray_ram_bytes() == 2*bytes);
    free_bitarray(extra);
    free_bitarray(b);
    assert(bitarray_ram_bytes() == bytes);
    bitarray_set_ram_preference(true);
    b = malloc_bitarray(bytes);
    assert(b && bitarray_ram_bytes() == 2*bytes);
    /* Backing and accounting survive environment/preference changes. */
    unsetenv("RFID_HARDNESTED_DISK_DIR");
    bitarray_set_ram_preference(false);
    free_bitarray(a); free_bitarray(b); free_bitarray(disk);
    assert(bitarray_ram_bytes() == 0);
    setenv("RFID_HARDNESTED_DISK_DIR", directory, 1);
    bitarray_set_ram_preference(true);
    const char *invalid[] = {"0", "-1", "bad", "4junk", "18446744073709551616"};
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);i++) {
        setenv("RFID_HARDNESTED_RAM_MIB", invalid[i], 1);
        disk = malloc_bitarray(4096);
        assert(disk && bitarray_ram_bytes() == 0);
        free_bitarray(disk);
    }
    setenv("RFID_HARDNESTED_RAM_MIB", "4", 1);
    pthread_t workers[8];
    void *allocations[8];
    for (int i=0;i<8;i++) assert(pthread_create(&workers[i], NULL, allocate_one, NULL) == 0);
    for (int i=0;i<8;i++) {
        assert(pthread_join(workers[i], &allocations[i]) == 0);
        assert(allocations[i]);
    }
    assert(bitarray_ram_bytes() == 4*1024*1024);
    for (int i=0;i<8;i++) free_bitarray(allocations[i]);
    assert(bitarray_ram_bytes() == 0);
    setenv("RFID_HARDNESTED_DISK_DIR", "/nonexistent/rfid", 1);
    a = malloc_bitarray(4*1024*1024);
    assert(a && bitarray_ram_bytes() == 4*1024*1024);
    assert(malloc_bitarray(4096) == NULL);
    assert(bitarray_ram_bytes() == 4*1024*1024);
    free_bitarray(a);
    assert(bitarray_ram_bytes() == 0);
    bitarray_set_ram_preference(false);
    unsetenv("RFID_HARDNESTED_RAM_MIB");
    setenv("RFID_HARDNESTED_DISK_DIR", directory, 1);
}
#endif
int main(int argc, char **argv) {
    assert(argc == 2);
    uint32_t *arrays[8];
    unsetenv("RFID_HARDNESTED_DISK_DIR");
    uint32_t *heap = malloc_bitarray(4096);
    assert(heap); heap[0] = 1234; assert(heap[0] == 1234); free_bitarray(heap);
    setenv("RFID_HARDNESTED_DISK_DIR", argv[1], 1);
    for (int i=0;i<8;i++) {
        arrays[i] = malloc_bitarray(2*1024*1024);
        assert(arrays[i]);
        for (int j=0;j<524288;j++) arrays[i][j] = (uint32_t)(j ^ (i*7919));
    }
    for (int i=0;i<8;i++) {
        for (int j=0;j<524288;j++) assert(arrays[i][j] == (uint32_t)(j ^ (i*7919)));
        free_bitarray(arrays[i]);
    }
#if defined(__linux__)
    check_ram_tier(argv[1]);
    check_writeback(argv[1]);
    /* /tmp is disk-backed on some developer hosts; reject verified tmpfs only. */
    const char *ramdirs[] = {"/tmp", "/dev/shm"};
    for (size_t i=0;i<sizeof(ramdirs)/sizeof(*ramdirs);i++) {
        struct statfs fs;
        if (statfs(ramdirs[i], &fs) == 0 &&
                (fs.f_type == TMPFS_MAGIC || fs.f_type == RAMFS_MAGIC)) {
            setenv("RFID_HARDNESTED_DISK_DIR", ramdirs[i], 1);
            errno=0; assert(malloc_bitarray(4096)==NULL); assert(errno==EINVAL);
        }
    }
#endif
    setenv("RFID_HARDNESTED_DISK_DIR", "/nonexistent/rfid", 1);
    assert(malloc_bitarray(4096)==NULL);
    puts("PASS heap, disk paging/contents/free, bounded RAM tier, concurrent budget, bitarray counts, writeback window/FD cleanup, tmpfs rejection and missing directory");
    return 0;
}
