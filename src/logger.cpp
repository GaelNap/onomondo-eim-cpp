// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "logger.hpp"

#include <atomic>
#include <cstdio>
#include <ctime>
#include <mutex>

namespace eim {
namespace logger {

static std::atomic<LogLevel> g_level{LogLevel::Notice};
static std::mutex g_mutex;

void set_level(LogLevel level)
{
    g_level = level;
}

LogLevel level_from_string(const std::string &name)
{
    if (name == "debug")
        return LogLevel::Debug;
    if (name == "info")
        return LogLevel::Info;
    if (name == "notice")
        return LogLevel::Notice;
    if (name == "error")
        return LogLevel::Error;
    return LogLevel::Notice;
}

static const char *level_name(LogLevel level)
{
    switch (level) {
    case LogLevel::Debug:
        return "DEBUG";
    case LogLevel::Info:
        return "INFO";
    case LogLevel::Notice:
        return "NOTICE";
    case LogLevel::Error:
        return "ERROR";
    }
    return "?";
}

void log(LogLevel level, const std::string &message)
{
    if (level < g_level.load())
        return;
    char timestr[32];
    std::time_t now = std::time(nullptr);
    std::tm tm_buf;
    localtime_r(&now, &tm_buf);
    std::strftime(timestr, sizeof(timestr), "%Y-%m-%d %H:%M:%S", &tm_buf);
    std::lock_guard<std::mutex> lock(g_mutex);
    std::fprintf(stderr, "%s [%s] %s\n", timestr, level_name(level), message.c_str());
    std::fflush(stderr);
}

} // namespace logger
} // namespace eim
