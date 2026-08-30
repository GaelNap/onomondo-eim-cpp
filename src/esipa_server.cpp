// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "esipa_server.hpp"

#include <algorithm>
#include <cctype>
#include <set>
#include <stdexcept>
#include <vector>

#include <httplib.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "config.hpp"
#include "db.hpp"
#include "esipa_handler.hpp"
#include "logger.hpp"
#include "tlv.hpp"

namespace eim {
namespace esipa {

namespace {

// "X-Admin-Protocol" header field SHALL be set to v2.1.0 in both HTTP
// request and HTTP response (see esipa_middleware.erl).
constexpr const char *ADMIN_PROTOCOL = "gsma/rsp/v2.1.0";
constexpr const char *CONTENT_TYPE_ASN1 = "application/x-gsma-rsp-asn1";

void set_response_headers(httplib::Response &res)
{
    res.set_header("X-Admin-Protocol", ADMIN_PROTOCOL);
}

// The client connection is identified by its remote address and port. This
// takes the role of the Erlang process id: the IPAd is expected to keep the
// connection open for the duration of a procedure (see GSMA SGP.32, section
// 3.1.1.1), and a lost connection is recovered via the transactionId
// binding, exactly as in the Erlang implementation.
std::string request_pid(const httplib::Request &req)
{
    return req.remote_addr + ":" + std::to_string(req.remote_port);
}

// Human-readable message name for the trace/live view.
const char *tag_name_for_trace(uint32_t tag_value)
{
    switch (tag_value) {
    case 0xBF39: return "InitiateAuthentication";
    case 0xBF3A: return "GetBoundProfilePackage";
    case 0xBF3B: return "AuthenticateClient";
    case 0xBF3D: return "HandleNotification";
    case 0xBF41: return "CancelSession";
    case 0xBF4F: return "GetEimPackage";
    case 0xBF50: return "ProvideEimPackageResult";
    default: return "Message";
    }
}

// SGP.32 Section 6.1.1: Any function execution request using ASN.1 binding
// SHALL be sent to the generic HTTP path 'gsma/rsp2/asn1'.
void handle_asn1_request(const httplib::Request &req, httplib::Response &res)
{
    set_response_headers(res);
    if (req.get_header_value("Content-Type") != CONTENT_TYPE_ASN1) {
        res.status = 415;
        res.set_content("Unsupported content-type", CONTENT_TYPE_ASN1);
        return;
    }

    std::string pid = request_pid(req);
    // SGP.32 6.1: the client SHALL send a User-Agent of gsma-rsp-ipad or
    // gsma-rsp-ipae; log it (server behavior on violation is unspecified).
    std::string user_agent = req.get_header_value("User-Agent");
    if (!user_agent.empty())
        LOG_INFO("ESipa request User-Agent: ", user_agent, ", Peer=", pid);
    try {
        Bytes body(req.body.begin(), req.body.end());
        Tlv request_tlv = Tlv::parse_all(body);
        LOG_INFO("Handling incoming IPAd request, Peer=", pid);
        LOG_DEBUG("Rx ESipa ASN.1, Peer=", pid, ", IpaToEim=", binary_to_hex(body));

        db::trace_add("esipaRx", pid, tag_name_for_trace(request_tlv.tag), body);
        HandlerResult result = handle_asn1(pid, request_tlv);
        if (result.unsupported) {
            res.status = 400;
            res.set_content("Unsupported Request", CONTENT_TYPE_ASN1);
            return;
        }
        LOG_DEBUG("Tx ESipa ASN.1, Peer=", pid, ", EimToIpa=", binary_to_hex(result.response));
        if (!result.response.empty()) {
            uint32_t tx_tag = 0;
            try {
                tx_tag = Tlv::parse_all(result.response).tag;
            } catch (const std::exception &) {
            }
            db::trace_add("esipaTx", pid, tag_name_for_trace(tx_tag), result.response);
        }
        if (result.no_content && !config().esipa_notification_200) {
            // SGP.22 v2.7 6.3 via SGP.32 6.1: Notification MEP -> 204 with an
            // empty body; no Content-Type on an empty body (SGP.22 6.2).
            res.status = 204;
            return;
        }
        res.status = 200;
        res.set_content(std::string(result.response.begin(), result.response.end()),
                        CONTENT_TYPE_ASN1);
    } catch (const std::exception &e) {
        // Mirrors the terminate/3 handling of esipa_asn1_http_handler.erl:
        // finish a potentially pending work item and reply with 500.
        db::work_finish(pid, db::Json::array({db::Json{{"procedureError", "abortedOrder"}}}),
                        e.what());
        LOG_INFO("Handling of IPAd request terminated unexpectedly, Reason=", e.what(),
                 ", Pid=", pid);
        res.status = 500;
        res.set_content("Internal Server Error", CONTENT_TYPE_ASN1);
    }
}

// SGP.32 Section 6.4.1: the JSON binding of the ESipa interface is not
// implemented (replaces esipa_json_handler.erl).
void handle_json_request(const httplib::Request &req, httplib::Response &res)
{
    static const std::set<std::string> esipa_endpoints = {
        "/gsma/rsp2/esipa/initiateAuthentication",
        "/gsma/rsp2/esipa/authenticateClient",
        "/gsma/rsp2/esipa/getBoundProfilePackage",
        "/gsma/rsp2/esipa/transferEimPackage",
        "/gsma/rsp2/esipa/getEimPackage",
        "/gsma/rsp2/esipa/provideEimPackageResult",
        "/gsma/rsp2/esipa/handleNotification",
        "/gsma/rsp2/esipa/cancelSession",
    };
    if (esipa_endpoints.count(req.path) != 0) {
        res.status = 501;
        res.set_content("{}", "application/json");
    } else {
        res.status = 404;
        res.set_content("Not Found", "text/plain");
    }
}

void setup_routes(httplib::Server &server)
{
    // Middleware equivalent: every POST request must carry the
    // X-Admin-Protocol header (see esipa_middleware.erl).
    server.set_pre_routing_handler(
        [](const httplib::Request &req, httplib::Response &res) {
            if (req.method == "POST" &&
                req.get_header_value("x-admin-protocol") != ADMIN_PROTOCOL) {
                if (config().admin_protocol_strict) {
                    res.status = 400;
                    res.set_content("Unsupported x-admin-protocol", "text/plain");
                    return httplib::Server::HandlerResponse::Handled;
                }
                // Lenient mode (future-proofing towards v1.3 semantics):
                // accept and log; the response still echoes the pinned value.
                LOG_INFO("Accepting non-standard X-Admin-Protocol '",
                         req.get_header_value("x-admin-protocol"), "'");
            }
            return httplib::Server::HandlerResponse::Unhandled;
        });

    // Bound the accepted request body size (IPA->eIM ESipa messages are
    // small; hostile TLV lengths are additionally caught by Tlv::parse).
    server.set_payload_max_length(static_cast<size_t>(config().esipa_max_body));

    server.Post("/gsma/rsp2/asn1", handle_asn1_request);
    server.Post(R"(/gsma/rsp2/esipa/.*)", handle_json_request);
    server.Get("/", [](const httplib::Request &, httplib::Response &res) {
        // Testpage to allow for an easy confirmation that the eIM is
        // reachable (replaces esipa_infopage.erl).
        res.set_content("eIM working!", "text/plain");
    });
}

// --- TLS server setup (SGP.32 sections 2.6.3.2 and 2.6.5) -----------------
//
// The ESipa TLS server must present an ECDSA certificate (the mandated
// cipher suites are TLS_ECDHE_ECDSA_*), enforce a TLS 1.2 floor and support
// the server_name (SNI) extension: an eIM server that supports SNI SHALL
// select the certificate by the requested name, answer an unrecognized FQDN
// with a fatal unrecognized_name(112) alert (config esipa_ssl_strict_sni)
// and serve a default-domain certificate when server_name is absent.
// Name matching is case-insensitive (see the SGP.22 v2.7 section 6.2 NOTE:
// devices typically lowercase the FQDN in SNI but are not mandated to).

std::string lowercased(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

// State referenced by the OpenSSL servername callback. Owned by the Server
// object (via shared_ptr<void>) so it outlives all TLS sessions.
struct TlsSniState {
    std::string default_name; // lowercased eim_fqdn (may be empty)
    bool strict = false;
    // Additional server names with their own certificate contexts.
    std::vector<std::pair<std::string, SSL_CTX *>> extra;

    ~TlsSniState()
    {
        for (auto &entry : extra)
            SSL_CTX_free(entry.second);
    }
};

// Hardening + certificate setup shared by the default context and every
// per-SNI-name context. The httplib callback constructor applies NO
// defaults, so everything the path-based constructor would set (see
// httplib.h SSLServer::SSLServer) must be re-applied here.
bool setup_tls_ctx(SSL_CTX &ctx, const std::string &cert, const std::string &key)
{
    const Config &cfg = config();
    SSL_CTX_set_options(&ctx, SSL_OP_NO_COMPRESSION |
                                  SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION |
                                  SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (SSL_CTX_set_min_proto_version(&ctx, TLS1_2_VERSION) != 1)
        return false;
    // TLS 1.2: only the SGP.32 2.6.3.2 mandated ECDHE-ECDSA GCM suites.
    if (SSL_CTX_set_cipher_list(&ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:"
                                      "ECDHE-ECDSA-AES256-GCM-SHA384") != 1)
        return false;
    // TLS 1.3: the mandated AES-GCM suites.
    if (SSL_CTX_set_ciphersuites(&ctx, "TLS_AES_128_GCM_SHA256:"
                                       "TLS_AES_256_GCM_SHA384") != 1)
        return false;
    if (!cfg.esipa_ssl_groups.empty() &&
        SSL_CTX_set1_groups_list(&ctx, cfg.esipa_ssl_groups.c_str()) != 1) {
        LOG_ERROR("Invalid esipa_ssl_groups: ", cfg.esipa_ssl_groups);
        return false;
    }
    if (SSL_CTX_use_certificate_chain_file(&ctx, cert.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(&ctx, key.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(&ctx) != 1) {
        LOG_ERROR("Cannot load TLS certificate/key: ", cert, " / ", key);
        return false;
    }
    // SGP.32 2.6.3.2 / 2.6.4.4: the certificate must be ECDSA - an RSA
    // certificate can never complete a handshake against the mandated
    // ECDHE-ECDSA suites and fails silently before any request is logged.
    if (X509 *x = SSL_CTX_get0_certificate(&ctx)) {
        EVP_PKEY *pkey = X509_get0_pubkey(x);
        if (pkey && EVP_PKEY_base_id(pkey) != EVP_PKEY_EC)
            LOG_ERROR("ESipa TLS certificate ", cert, " is not ECDSA - a conformant "
                      "IPA offering only the mandated ECDHE-ECDSA cipher suites "
                      "CANNOT complete the TLS handshake with this certificate");
    }
    return true;
}

int sni_servername_cb(SSL *ssl, int *al, void *arg)
{
    auto *state = static_cast<TlsSniState *>(arg);
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!name || !*name) {
        // No server_name: serve the default-domain certificate.
        return SSL_TLSEXT_ERR_OK;
    }
    std::string requested = lowercased(name);
    if (!state->default_name.empty() && requested == state->default_name)
        return SSL_TLSEXT_ERR_OK;
    for (const auto &entry : state->extra) {
        if (requested == entry.first) {
            SSL_set_SSL_CTX(ssl, entry.second);
            return SSL_TLSEXT_ERR_OK;
        }
    }
    if (state->strict) {
        LOG_INFO("TLS SNI: rejecting unrecognized server name '", requested,
                 "' with fatal unrecognized_name alert");
        *al = SSL_AD_UNRECOGNIZED_NAME; // 112, per SGP.32 2.6.5
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    LOG_INFO("TLS SNI: unrecognized server name '", requested,
             "', serving the default certificate (esipa_ssl_strict_sni=false)");
    return SSL_TLSEXT_ERR_OK;
}

} // namespace

Server::Server()
{
    const Config &cfg = config();
    if (cfg.esipa_ssl_disable) {
        LOG_NOTICE("Starting ESipa HTTP server at ", cfg.esipa_ip, ":", cfg.esipa_port, "...");
        server_ = std::make_unique<httplib::Server>();
        setup_routes(*server_);
        return;
    }

    const std::string &cert =
        cfg.esipa_ssl_chain.empty() ? cfg.esipa_ssl_cert : cfg.esipa_ssl_chain;
    if (cert.find("sample_ssl_cert") != std::string::npos)
        LOG_NOTICE("ESipa TLS uses the shipped RSA sample certificate - a real "
                   "IPA cannot connect; generate an ECDSA chain with "
                   "contrib/make_eim_certificate.sh");
    if (cfg.eim_fqdn.empty())
        LOG_NOTICE("Config eim_fqdn is not set - TLS SNI has no default domain "
                   "name; using the certificate for every requested name");

    auto state = std::make_shared<TlsSniState>();
    state->default_name = lowercased(cfg.eim_fqdn);
    state->strict = cfg.esipa_ssl_strict_sni;
    for (const auto &sni : cfg.esipa_sni_certs) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx || !setup_tls_ctx(*ctx, sni.cert, sni.key)) {
            if (ctx)
                SSL_CTX_free(ctx);
            throw std::runtime_error("Cannot set up TLS context for SNI name " + sni.name);
        }
        state->extra.emplace_back(lowercased(sni.name), ctx);
    }
    tls_state_ = state;

    LOG_NOTICE("Starting ESipa HTTPs server at ", cfg.esipa_ip, ":", cfg.esipa_port,
               "... certificate: ", cert, " key: ", cfg.esipa_ssl_key,
               " sni-default: ", cfg.eim_fqdn.empty() ? "(any)" : cfg.eim_fqdn,
               cfg.esipa_ssl_strict_sni ? " (strict)" : "");
    TlsSniState *state_ptr = state.get();
    server_ = std::make_unique<httplib::SSLServer>(
        [state_ptr, cert](SSL_CTX &ctx) {
            const Config &c = config();
            if (!setup_tls_ctx(ctx, cert, c.esipa_ssl_key))
                return false;
            SSL_CTX_set_tlsext_servername_callback(&ctx, sni_servername_cb);
            SSL_CTX_set_tlsext_servername_arg(&ctx, state_ptr);
            return true;
        });
    setup_routes(*server_);
}

Server::~Server() = default;

bool Server::listen()
{
    return server_->listen(config().esipa_ip, config().esipa_port);
}

int Server::bind()
{
    const Config &cfg = config();
    if (cfg.esipa_port == 0)
        return server_->bind_to_any_port(cfg.esipa_ip);
    return server_->bind_to_port(cfg.esipa_ip, cfg.esipa_port) ? cfg.esipa_port : -1;
}

bool Server::listen_after_bind()
{
    return server_->listen_after_bind();
}

void Server::stop()
{
    server_->stop();
}

} // namespace esipa
} // namespace eim
