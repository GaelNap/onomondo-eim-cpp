// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Minimal assertion helpers for the test binaries.

#pragma once

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

static int g_test_failures = 0;

#define CHECK(cond)                                                                              \
    do {                                                                                         \
        if (!(cond)) {                                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK failed: " << #cond << "\n";     \
            g_test_failures++;                                                                   \
        }                                                                                        \
    } while (0)

#define CHECK_EQ(a, b)                                                                           \
    do {                                                                                         \
        auto va = (a);                                                                           \
        auto vb = (b);                                                                           \
        if (!(va == vb)) {                                                                       \
            std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK_EQ failed: " << #a << " == "    \
                      << #b << " (" << va << " vs " << vb << ")\n";                              \
            g_test_failures++;                                                                   \
        }                                                                                        \
    } while (0)

static inline int test_result(const char *name)
{
    if (g_test_failures == 0) {
        std::printf("%s: all tests passed\n", name);
        return 0;
    }
    std::printf("%s: %d test(s) FAILED\n", name, g_test_failures);
    return 1;
}
