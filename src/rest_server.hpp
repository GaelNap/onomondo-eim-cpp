// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// REST API server (replaces the cowboy listener with rest_handler.erl).

#pragma once

#include <memory>

namespace httplib {
class Server;
}

namespace eim {
namespace rest {

class Server {
public:
    Server();
    ~Server();

    // Start listening (blocking). Uses the REST parameters from the global
    // configuration.
    bool listen();
    // Bind to the configured address/port without accepting connections yet.
    // Returns the bound port (useful with port 0 in tests) or -1 on error.
    int bind();
    // Accept connections after a successful bind() (blocking).
    bool listen_after_bind();
    void stop();

private:
    std::unique_ptr<httplib::Server> server_;
};

} // namespace rest
} // namespace eim
