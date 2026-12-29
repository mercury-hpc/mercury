/**
 * Copyright (c) 2026 Gluesys Inc.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef MERCURY_RANDOM_H
#define MERCURY_RANDOM_H

#include "mercury_util_config.h"

#include <stdint.h>
#ifdef _WIN32
#    include <windows.h>
#else
#    include <sys/time.h>
#    include <time.h>
#    include <unistd.h>
#endif

/*********************/
/* Public Prototypes */
/*********************/

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Get a start value for a counter that should not start at the same value in
 * every process. It comes from the current time, the process ID and the address
 * of the object that has the counter. Two values are likely to differ, but this
 * is not guaranteed. Not for cryptographic use.
 *
 * \param obj [IN]              pointer to the object that has the counter
 *
 * \return 64-bit value
 */
static HG_UTIL_INLINE uint64_t
hg_random_start(const void *obj);

/*---------------------------------------------------------------------------*/
static HG_UTIL_INLINE uint64_t
hg_random_mix(uint64_t x)
{
    x += UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);

    return x ^ (x >> 31);
}

/*---------------------------------------------------------------------------*/
static HG_UTIL_INLINE uint64_t
hg_random_start(const void *obj)
{
    uint64_t now, pid;
#ifdef _WIN32
    FILETIME ft;
    LARGE_INTEGER t;

    GetSystemTimeAsFileTime(&ft);
    QueryPerformanceCounter(&t);
    now = (((uint64_t) ft.dwHighDateTime << 32) | ft.dwLowDateTime) +
          (uint64_t) t.QuadPart;
    pid = (uint64_t) GetCurrentProcessId();
#else
#    if defined(HG_UTIL_HAS_TIME_H) && defined(HG_UTIL_HAS_CLOCK_GETTIME)
    struct timespec ts = {0, 0};

    (void) clock_gettime(CLOCK_REALTIME, &ts);
    now = (uint64_t) ts.tv_sec * 1000000000 + (uint64_t) ts.tv_nsec;
#    else
    struct timeval tv = {0, 0};

    (void) gettimeofday(&tv, NULL);
    now = (uint64_t) tv.tv_sec * 1000000 + (uint64_t) tv.tv_usec;
#    endif
    pid = (uint64_t) getpid();
#endif

    return hg_random_mix(
        hg_random_mix(hg_random_mix(now) ^ pid) ^ (uint64_t) (uintptr_t) obj);
}

#ifdef __cplusplus
}
#endif

#endif /* MERCURY_RANDOM_H */
