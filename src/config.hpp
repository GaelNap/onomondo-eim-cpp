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
    // An additional server name -> certificate mapping for TLS SNI
    // (see esipa_sni_certs in config/eim.json).
    struct SniCert {
        std::string name; // server name (FQDN), matched case-insensitively
        std::string cert; // certificate (or chain) file, leaf first
        std::string key;  // private key file
    };

    std::string esipa_ip = "127.0.0.1";
    int esipa_port = 8000;
    bool esipa_ssl_disable = false;
    std::string esipa_ssl_cert = "config/sample_ssl_cert.crt";
    std::string esipa_ssl_key = "config/sample_ssl_cert.key";
    // Optional certificate chain file (leaf first, then intermediates/CA).
    // When set it is used instead of esipa_ssl_cert.
    std::string esipa_ssl_chain;
    // TLS supported groups (SGP.32 2.6.3.2: secp256r1 SHALL, brainpoolP256r1
    // MAY). Widen to "P-256:brainpoolP256r1" for a brainpool leaf.
    std::string esipa_ssl_groups = "P-256";
    // SGP.32 2.6.5: when true, a TLS server_name that matches neither
    // eim_fqdn nor an esipa_sni_certs entry aborts the handshake with a
    // fatal unrecognized_name(112) alert. When false (default) the default
    // certificate is served and the mismatch is logged.
    bool esipa_ssl_strict_sni = false;
    std::vector<SniCert> esipa_sni_certs;
    std::string rest_ip = "127.0.0.1";
    int rest_port = 8080;
    std::string eim_id = "eIM";
    // eimIdType of the eimId above: "oid", "fqdn" or "proprietary".
    std::string eim_id_type = "proprietary";
    // The eIM's FQDN: the TLS default domain / expected SNI value and (for
    // eim_id_type != fqdn) the eimFqdn provisioned to the eUICC. Falls back
    // to esipa_ip when unset (with a startup warning).
    std::string eim_fqdn;
    // Certificate provisioned as trustedPublicKeyDataTls (the TLS trust
    // anchor the IPA pins). Defaults to esipa_ssl_cert when unset.
    std::string eim_tls_trust_cert;
    // Default SM-DP+ address, e.g. used to compose activation codes from a
    // matching ID. Never hardcode an SM-DP+ address in code.
    std::string smdp_default_address;
    // Auto-register an eUICC on its first GetEimPackageRequest and queue the
    // card-initialization orders (demo-friendly). When false, an unknown EID
    // is answered with eimPackageError eidNotFound(2).
    bool eid_auto_register = true;
    // Maximum accepted ESipa HTTP request body size in bytes. Enforced at
    // the HTTP layer only - IPA->eIM messages are small; the large payloads
    // (BoundProfilePackages) flow eIM->IPA and through Tlv::parse, which
    // must stay uncapped.
    long esipa_max_body = 256 * 1024;
    // Tolerate SGP.32 v1.0-hybrid framing where disambiguation from v1.2 is
    // deterministic (set from the live-card dialect matrix). Encoders always
    // emit v1.2.
    bool esipa_v10_compat = false;
    // Fallback: answer ESipa HandleNotification with HTTP 200 instead of the
    // spec-required 204 No Content, in case the IPA rejects 204.
    bool esipa_notification_200 = false;
    // Enforce the exact X-Admin-Protocol value (gsma/rsp/v2.1.0) on every
    // POST. When false, other values are accepted and logged; the response
    // always echoes the pinned value.
    bool admin_protocol_strict = true;
    bool es9p_ssl_disable = false;
    std::string eim_cert = "config/sample_eim_cert_nist.crt";
    std::string eim_key = "config/sample_eim_cert_nist.key";
    long counter_value = 1;
    bool consumer_euicc = true;
    long rest_timeout_stuck = 300;
    // A direct download waits on a card + SM-DP+ round trip; its order must
    // not be force-finished on the generic stuck timeout.
    long rest_timeout_download = 1800;
    // Grace period before a pending work item under a re-polling connection
    // is force-finished as stuckOrder (SGP.32 3.1.1.1 keep-alive polling).
    long work_grace = 60;
    // Number of protocol trace rows to retain (per-order message history for
    // the live UI).
    long trace_keep = 2000;
    long rest_timeout_noshow = 1800;
    // Legacy JSON REST API (deprecated, D6): default off; the operator
    // ASN.1 channel (/op/asn1) and the web UI are always available. This
    // switch and the JSON API will be removed in the next release.
    bool rest_json_enable = false;
    long rest_timeout_expired = 86400;
    std::vector<std::string> root_ci_certs;
    std::string db_path = "db/onomondo_eim.db";
    std::string log_level = "notice";
    // The built web UI (npm run build -> webui/dist), served at /ui/ on the
    // REST port.
    std::string webui_path = "webui/dist";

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
