// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Application configuration (replaces the Erlang sys.config). The
// configuration is read from a JSON file, see config/eim.json.

#pragma once

#include <string>
#include <vector>

namespace eim {

struct Config {
    std::string esipa_ip = "127.0.0.1";
    int esipa_port = 8000;
    bool esipa_ssl_disable = false;
    std::string esipa_ssl_cert = "config/sample_ssl_cert.crt";
    std::string esipa_ssl_key = "config/sample_ssl_cert.key";
    std::string rest_ip = "127.0.0.1";
    int rest_port = 8080;
    std::string eim_id = "eIM";
    bool es9p_ssl_disable = false;
    std::string eim_cert = "config/sample_eim_cert_nist.crt";
    std::string eim_key = "config/sample_eim_cert_nist.key";
    long counter_value = 1;
    bool consumer_euicc = true;
    long rest_timeout_stuck = 300;
    long rest_timeout_noshow = 1800;
    long rest_timeout_expired = 86400;
    std::vector<std::string> root_ci_certs;
    std::string db_path = "db/onomondo_eim.db";
    std::string log_level = "notice";
    std::string webui_path = "webui";

    // Load the configuration from a JSON file. Throws std::runtime_error
    // when the file cannot be read or parsed.
    static Config load(const std::string &path);
};

// Global configuration accessors (set once at startup).
const Config &config();
void set_config(const Config &cfg);

// Version of the onomondo_eim application.
extern const char *const EIM_VERSION;

} // namespace eim
