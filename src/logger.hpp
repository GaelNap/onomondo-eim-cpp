// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <sstream>
#include <string>

namespace eim {

enum class LogLevel { Debug = 0, Info = 1, Notice = 2, Error = 3 };

namespace logger {

void set_level(LogLevel level);
LogLevel level_from_string(const std::string &name);
void log(LogLevel level, const std::string &message);

template <typename... Args> std::string format(Args &&...args)
{
    std::ostringstream ss;
    (ss << ... << args);
    return ss.str();
}

} // namespace logger

// Convenience macros; arguments are only evaluated when the level is enabled
// (the check happens inside log(), evaluation is cheap enough here).
#define LOG_DEBUG(...) ::eim::logger::log(::eim::LogLevel::Debug, ::eim::logger::format(__VA_ARGS__))
#define LOG_INFO(...) ::eim::logger::log(::eim::LogLevel::Info, ::eim::logger::format(__VA_ARGS__))
#define LOG_NOTICE(...) ::eim::logger::log(::eim::LogLevel::Notice, ::eim::logger::format(__VA_ARGS__))
#define LOG_ERROR(...) ::eim::logger::log(::eim::LogLevel::Error, ::eim::logger::format(__VA_ARGS__))

} // namespace eim
