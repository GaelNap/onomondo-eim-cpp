// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "event_bus.hpp"

#include <condition_variable>
#include <ctime>
#include <deque>
#include <mutex>

namespace eim {
namespace events {

namespace {

constexpr size_t RING_CAPACITY = 4096;

std::mutex g_mutex;
std::condition_variable g_cv;
std::deque<Event> g_ring;
uint64_t g_next_id = 1;

} // namespace

uint64_t publish(const std::string &kind, Json data)
{
    uint64_t id;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        Event event;
        event.id = g_next_id++;
        event.timestamp = static_cast<long>(std::time(nullptr));
        event.kind = kind;
        event.data = std::move(data);
        id = event.id;
        g_ring.push_back(std::move(event));
        while (g_ring.size() > RING_CAPACITY)
            g_ring.pop_front();
    }
    g_cv.notify_all();
    return id;
}

std::vector<Event> wait_since(uint64_t since_id, int timeout_ms, bool &gap)
{
    std::unique_lock<std::mutex> lock(g_mutex);
    auto has_news = [&] { return !g_ring.empty() && g_ring.back().id > since_id; };
    if (!has_news() && timeout_ms > 0)
        g_cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), has_news);

    // The oldest retained id tells whether the caller fell behind the ring.
    gap = since_id != 0 && !g_ring.empty() && g_ring.front().id > since_id + 1;

    std::vector<Event> out;
    for (const Event &event : g_ring) {
        if (event.id > since_id)
            out.push_back(event);
    }
    return out;
}

uint64_t last_id()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    return g_next_id - 1;
}

void reset()
{
    std::lock_guard<std::mutex> lock(g_mutex);
    g_ring.clear();
    g_next_id = 1;
}

} // namespace events
} // namespace eim
