// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Application startup (replaces onomondo_eim_app.erl).

#include <csignal>
#include <cstdio>
#include <thread>

#include "config.hpp"
#include "db.hpp"
#include "esipa_server.hpp"
#include "logger.hpp"
#include "rest_server.hpp"

namespace {

eim::esipa::Server *g_esipa_server = nullptr;
eim::rest::Server *g_rest_server = nullptr;

void handle_signal(int)
{
    if (g_esipa_server != nullptr)
        g_esipa_server->stop();
    if (g_rest_server != nullptr)
        g_rest_server->stop();
}

} // namespace

int main(int argc, char **argv)
{
    std::string config_path = "config/eim.json";
    if (argc > 1)
        config_path = argv[1];

    try {
        eim::set_config(eim::Config::load(config_path));
    } catch (const std::exception &e) {
        std::fprintf(stderr, "cannot load configuration %s: %s\n", config_path.c_str(), e.what());
        return 1;
    }
    eim::logger::set_level(eim::logger::level_from_string(eim::config().log_level));
    LOG_NOTICE("eIM! version:", eim::EIM_VERSION);

    // Startup database
    try {
        eim::db::init(eim::config().db_path);
    } catch (const std::exception &e) {
        LOG_ERROR("cannot initialize database: ", e.what());
        return 1;
    }

    // Startup ESipa server
    eim::esipa::Server esipa_server;
    if (esipa_server.bind() < 0) {
        LOG_ERROR("cannot bind ESipa server to ", eim::config().esipa_ip, ":",
                  eim::config().esipa_port);
        return 1;
    }

    // Startup REST server
    eim::rest::Server rest_server;
    if (rest_server.bind() < 0) {
        LOG_ERROR("cannot bind REST server to ", eim::config().rest_ip, ":",
                  eim::config().rest_port);
        return 1;
    }

    g_esipa_server = &esipa_server;
    g_rest_server = &rest_server;
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::thread esipa_thread([&esipa_server] { esipa_server.listen_after_bind(); });
    rest_server.listen_after_bind();

    esipa_server.stop();
    esipa_thread.join();
    eim::db::shutdown();
    return 0;
}
