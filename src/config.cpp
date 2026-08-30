// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "config.hpp"

#include <stdexcept>

#include <nlohmann/json.hpp>

#include "utils.hpp"

namespace eim {

const char *const EIM_VERSION = "0.0.2";

static Config g_config;

const Config &config()
{
    return g_config;
}

void set_config(const Config &cfg)
{
    g_config = cfg;
}

Config Config::load(const std::string &path)
{
    nlohmann::json j = nlohmann::json::parse(read_file(path));
    Config cfg;
    cfg.esipa_ip = j.value("esipa_ip", cfg.esipa_ip);
    cfg.esipa_port = j.value("esipa_port", cfg.esipa_port);
    cfg.esipa_ssl_disable = j.value("esipa_ssl_disable", cfg.esipa_ssl_disable);
    cfg.esipa_ssl_cert = j.value("esipa_ssl_cert", cfg.esipa_ssl_cert);
    cfg.esipa_ssl_key = j.value("esipa_ssl_key", cfg.esipa_ssl_key);
    cfg.esipa_ssl_chain = j.value("esipa_ssl_chain", cfg.esipa_ssl_chain);
    cfg.esipa_ssl_groups = j.value("esipa_ssl_groups", cfg.esipa_ssl_groups);
    cfg.esipa_ssl_strict_sni = j.value("esipa_ssl_strict_sni", cfg.esipa_ssl_strict_sni);
    if (j.contains("esipa_sni_certs")) {
        for (const auto &entry : j["esipa_sni_certs"]) {
            Config::SniCert sni;
            sni.name = entry.value("name", std::string());
            sni.cert = entry.value("cert", std::string());
            sni.key = entry.value("key", std::string());
            if (sni.name.empty() || sni.cert.empty() || sni.key.empty())
                throw std::runtime_error("esipa_sni_certs entries need name, cert and key");
            cfg.esipa_sni_certs.push_back(std::move(sni));
        }
    }
    cfg.rest_ip = j.value("rest_ip", cfg.rest_ip);
    cfg.rest_port = j.value("rest_port", cfg.rest_port);
    cfg.eim_id = j.value("eim_id", cfg.eim_id);
    cfg.eim_id_type = j.value("eim_id_type", cfg.eim_id_type);
    cfg.eim_fqdn = j.value("eim_fqdn", cfg.eim_fqdn);
    cfg.eim_tls_trust_cert = j.value("eim_tls_trust_cert", cfg.eim_tls_trust_cert);
    cfg.smdp_default_address = j.value("smdp_default_address", cfg.smdp_default_address);
    cfg.eid_auto_register = j.value("eid_auto_register", cfg.eid_auto_register);
    cfg.esipa_max_body = j.value("esipa_max_body", cfg.esipa_max_body);
    cfg.esipa_v10_compat = j.value("esipa_v10_compat", cfg.esipa_v10_compat);
    cfg.esipa_notification_200 = j.value("esipa_notification_200", cfg.esipa_notification_200);
    cfg.admin_protocol_strict = j.value("admin_protocol_strict", cfg.admin_protocol_strict);
    cfg.es9p_ssl_disable = j.value("es9p_ssl_disable", cfg.es9p_ssl_disable);
    cfg.eim_cert = j.value("eim_cert", cfg.eim_cert);
    cfg.eim_key = j.value("eim_key", cfg.eim_key);
    cfg.counter_value = j.value("counter_value", cfg.counter_value);
    cfg.consumer_euicc = j.value("consumer_euicc", cfg.consumer_euicc);
    cfg.rest_timeout_stuck = j.value("rest_timeout_stuck", cfg.rest_timeout_stuck);
    cfg.rest_timeout_download = j.value("rest_timeout_download", cfg.rest_timeout_download);
    cfg.work_grace = j.value("work_grace", cfg.work_grace);
    cfg.trace_keep = j.value("trace_keep", cfg.trace_keep);
    cfg.rest_timeout_noshow = j.value("rest_timeout_noshow", cfg.rest_timeout_noshow);
    cfg.rest_json_enable = j.value("rest_json_enable", cfg.rest_json_enable);
    cfg.rest_timeout_expired = j.value("rest_timeout_expired", cfg.rest_timeout_expired);
    if (j.contains("root_ci_certs")) {
        for (const auto &entry : j["root_ci_certs"])
            cfg.root_ci_certs.push_back(entry.get<std::string>());
    }
    cfg.db_path = j.value("db_path", cfg.db_path);
    cfg.log_level = j.value("log_level", cfg.log_level);
    cfg.webui_path = j.value("webui_path", cfg.webui_path);
    return cfg;
}

} // namespace eim
