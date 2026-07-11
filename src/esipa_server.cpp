// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "esipa_server.hpp"

#include <set>

#include <httplib.h>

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
    try {
        Bytes body(req.body.begin(), req.body.end());
        Tlv request_tlv = Tlv::parse_all(body);
        LOG_INFO("Handling incoming IPAd request, Peer=", pid);
        LOG_DEBUG("Rx ESipa ASN.1, Peer=", pid, ", IpaToEim=", binary_to_hex(body));

        HandlerResult result = handle_asn1(pid, request_tlv);
        if (result.unsupported) {
            res.status = 400;
            res.set_content("Unsupported Request", CONTENT_TYPE_ASN1);
            return;
        }
        LOG_DEBUG("Tx ESipa ASN.1, Peer=", pid, ", EimToIpa=", binary_to_hex(result.response));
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
                res.status = 400;
                res.set_content("Unsupported x-admin-protocol", "text/plain");
                return httplib::Server::HandlerResponse::Handled;
            }
            return httplib::Server::HandlerResponse::Unhandled;
        });

    server.Post("/gsma/rsp2/asn1", handle_asn1_request);
    server.Post(R"(/gsma/rsp2/esipa/.*)", handle_json_request);
    server.Get("/", [](const httplib::Request &, httplib::Response &res) {
        // Testpage to allow for an easy confirmation that the eIM is
        // reachable (replaces esipa_infopage.erl).
        res.set_content("eIM working!", "text/plain");
    });
}

} // namespace

Server::Server()
{
    const Config &cfg = config();
    if (cfg.esipa_ssl_disable) {
        LOG_NOTICE("Starting ESipa HTTP server at ", cfg.esipa_ip, ":", cfg.esipa_port, "...");
        server_ = std::make_unique<httplib::Server>();
    } else {
        LOG_NOTICE("Starting ESipa HTTPs server at ", cfg.esipa_ip, ":", cfg.esipa_port,
                   "... certificate: ", cfg.esipa_ssl_cert, " key: ", cfg.esipa_ssl_key);
        server_ = std::make_unique<httplib::SSLServer>(cfg.esipa_ssl_cert.c_str(),
                                                       cfg.esipa_ssl_key.c_str());
    }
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
