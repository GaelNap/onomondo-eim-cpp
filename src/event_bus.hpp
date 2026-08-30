// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// In-process event bus: the publish point for everything the live demo UI
// watches (order state transitions, device activity, ESipa/ES9+ traffic).
// Consumers long-poll via wait_since(); the bounded ring buffer keeps the
// recent history so a reconnecting client can resync, and reports a gap
// when it fell behind.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace eim {
namespace events {

using Json = nlohmann::json;

struct Event {
    uint64_t id = 0; // strictly increasing
    long timestamp = 0;
    std::string kind; // orderState, deviceSeen, esipaRx, esipaTx, es9pTx, es9pRx
    Json data;
};

// Publish an event (thread-safe). Returns the assigned event id.
uint64_t publish(const std::string &kind, Json data);

// Return all events with id > since_id, waiting up to timeout_ms for the
// first one. "gap" is set when since_id has already been evicted from the
// ring buffer (the caller missed events and should resync its full state).
std::vector<Event> wait_since(uint64_t since_id, int timeout_ms, bool &gap);

// Most recently assigned event id (0 if none yet).
uint64_t last_id();

// Reset the bus (tests).
void reset();

} // namespace events
} // namespace eim
