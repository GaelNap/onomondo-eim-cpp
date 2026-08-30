// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// ESipa HTTP(S) server (replaces the cowboy listener with
// esipa_asn1_http_handler.erl, esipa_json_handler.erl, esipa_middleware.erl
// and esipa_infopage.erl).

#pragma once

#include <memory>
#include <string>

namespace httplib {
class Server;
}

namespace eim {
namespace esipa {

class Server {
public:
    Server();
    ~Server();

    // Start listening (blocking). Uses the ESipa parameters from the global
    // configuration. Returns false when the server could not be started.
    bool listen();
    // Bind to the configured address/port without accepting connections yet.
    // Returns the bound port (useful with port 0 in tests) or -1 on error.
    int bind();
    // Accept connections after a successful bind() (blocking).
    bool listen_after_bind();
    void stop();

private:
    std::unique_ptr<httplib::Server> server_;
    // Opaque TLS/SNI state (extra SSL_CTXs and name mapping); must outlive
    // the server since the OpenSSL servername callback points into it.
    std::shared_ptr<void> tls_state_;
};

} // namespace esipa
} // namespace eim
