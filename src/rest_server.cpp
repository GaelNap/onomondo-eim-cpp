// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "rest_server.hpp"

#include <set>
#include <unistd.h>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "asn1_interp.hpp"
#include "config.hpp"
#include "db.hpp"
#include "eim_cfg.hpp"
#include "logger.hpp"
#include "utils.hpp"

namespace eim {
namespace rest {

namespace {

using Json = nlohmann::json;

const std::set<std::string> FACILITIES = {"download", "psmo", "eco", "edr", "euicc"};

bool valid_facility(const std::string &facility)
{
    return FACILITIES.count(facility) != 0;
}

// Create a new resource and return its identifier (via a redirect to the
// lookup URL, so clients that follow redirects directly receive the
// resource).
void handle_create(const httplib::Request &req, httplib::Response &res,
                   const std::string &facility)
{
    LOG_INFO("REST: creating new REST resource, Peer=", req.remote_addr,
             ", Resource=", req.body, ", Facility=", facility);
    Json content = Json::parse(req.body, nullptr, false);
    if (content.is_discarded() || !content.is_object() || !content.contains("eidValue") ||
        !content["eidValue"].is_string() || !content.contains("order")) {
        res.status = 400;
        res.set_content("{\"status\": \"error\"}", "application/json");
        return;
    }
    std::string eid_value = content["eidValue"].get<std::string>();
    std::optional<std::string> resource_id =
        db::rest_create(facility, eid_value, content["order"]);
    if (!resource_id) {
        res.status = 500;
        res.set_content("{\"status\": \"error\"}", "application/json");
        return;
    }
    std::string location = "/" + facility + "/lookup/" + *resource_id;
    LOG_INFO("REST: responding to client, Peer=", req.remote_addr, ", ResourceId=", *resource_id,
             ", Response:", location);
    res.set_redirect(location, 303);
}

// Lookup a specific resource and output it to the requestor
void handle_lookup(const httplib::Request &req, httplib::Response &res,
                   const std::string &facility, const std::string &resource_id)
{
    LOG_INFO("REST: client requests REST resource for lookup, Peer=", req.remote_addr,
             ", ResourceId=", resource_id, ", Facility=", facility);
    std::optional<db::RestRow> row = db::rest_lookup(resource_id, facility);
    Json response;
    if (row) {
        // Here a "resource" refers to the parameters that the REST API user
        // has originally submitted during create.
        Json resource = {{"eidValue", row->eid_value}, {"order", row->order}};
        Bytes debuginfo(row->debuginfo.begin(), row->debuginfo.end());
        response = Json{
            {"status", row->status},
            {"timestamp", std::to_string(row->timestamp)},
            {"resource", resource},
            {"outcome", row->outcome},
            {"debuginfo", binary_to_hex(debuginfo)},
        };
    } else {
        response = Json{{"status", "absent"}};
    }
    std::string body = response.dump();
    LOG_INFO("REST: responding to client, Peer=", req.remote_addr, ", ResourceId=", resource_id,
             ", Response:", body);
    res.set_content(body, "application/json");
}

// Delete a specific resource
void handle_delete(const httplib::Request &req, httplib::Response &res,
                   const std::string &facility, const std::string &resource_id)
{
    LOG_INFO("REST: client requests REST resource for delete, Peer=", req.remote_addr,
             ", ResourceId=", resource_id, ", Facility=", facility);
    Json response;
    if (db::rest_delete(resource_id, facility))
        response = Json{{"status", "deleted"}};
    else
        response = Json{{"status", "absent"}};
    std::string body = response.dump();
    LOG_INFO("REST: responding to client, Peer=", req.remote_addr, ", ResourceId=", resource_id,
             ", Response:", body);
    res.set_content(body, "application/json");
}

// Output a list of all pending resources to the requestor
void handle_list(const httplib::Request &req, httplib::Response &res,
                 const std::string &facility)
{
    LOG_INFO("REST: client requests REST resource list, Peer=", req.remote_addr,
             ", Facility=", facility);
    Json response = Json{{"resourceIdList", db::rest_list(facility)}};
    res.set_content(response.dump(), "application/json");
}

// Lookup a resource and additionally return the raw result data (the last
// ESipa message received from the eSIM) together with its interpretation
// according to the SGP.32 v1.2 ASN.1 definitions. Used by the web UI.
void handle_interpret(const httplib::Request &req, httplib::Response &res,
                      const std::string &facility, const std::string &resource_id)
{
    LOG_INFO("REST: client requests REST resource interpretation, Peer=", req.remote_addr,
             ", ResourceId=", resource_id, ", Facility=", facility);
    std::optional<db::RestRow> row = db::rest_lookup(resource_id, facility);
    Json response;
    if (!row) {
        response = Json{{"status", "absent"}};
        res.set_content(response.dump(), "application/json");
        return;
    }
    response = Json{
        {"status", row->status},
        {"timestamp", std::to_string(row->timestamp)},
        {"resource", Json{{"eidValue", row->eid_value}, {"order", row->order}}},
        {"outcome", row->outcome},
        {"rawData", nullptr},
        {"interpretation", nullptr},
    };
    if (!row->debuginfo.empty()) {
        // The debuginfo usually contains the hex encoded DER of the last
        // ESipa message; for internal errors it contains a plain text
        // description instead.
        bool is_hex = row->debuginfo.size() % 2 == 0 &&
                      row->debuginfo.find_first_not_of("0123456789ABCDEFabcdef") ==
                          std::string::npos;
        if (is_hex) {
            response["rawData"] = row->debuginfo;
            response["interpretation"] = asn1_interp::interpret_esipa_message_hex(row->debuginfo);
        } else {
            response["rawData"] = nullptr;
            response["interpretation"] = Json{{"error", row->debuginfo}};
        }
    }
    res.set_content(response.dump(), "application/json");
}

// Serve the order management web UI (a self contained HTML page).
void handle_ui(const httplib::Request &, httplib::Response &res)
{
    try {
        res.set_content(read_file(config().webui_path + "/index.html"), "text/html");
    } catch (const std::exception &e) {
        LOG_ERROR("REST: cannot serve web UI: ", e.what());
        res.status = 404;
        res.set_content("web UI not found (check the webui_path configuration)", "text/plain");
    }
}

// Output a list with basic information about the eIM instance
void handle_info(const httplib::Request &req, httplib::Response &res)
{
    LOG_INFO("REST: client requests info, Peer=", req.remote_addr);
    const Config &cfg = config();
    char hostname[256] = {0};
    gethostname(hostname, sizeof(hostname) - 1);

    Json root_ci_certs = Json::array();
    for (const std::string &path : cfg.root_ci_certs) {
        try {
            root_ci_certs.push_back(read_file(path));
        } catch (const std::exception &e) {
            LOG_ERROR("cannot read root CI certificate ", path, ": ", e.what());
        }
    }

    Json info;
    try {
        info = Json{
            {"hostname", hostname},
            {"node", std::string("onomondo_eim@") + hostname},
            {"vsn", EIM_VERSION},
            {"eimId", cfg.eim_id},
            {"esipaIp", cfg.esipa_ip},
            {"esipaPort", cfg.esipa_port},
            {"esipaSslCert", read_file(cfg.esipa_ssl_cert)},
            {"eimCert", read_file(cfg.eim_cert)},
            {"rootCiCerts", root_ci_certs},
            {"addInitialEimRequest", gen_eim_configuration_data(EimConfigStyle::Request)},
            {"eimConfigurationData", gen_eim_configuration_data(EimConfigStyle::Single)},
            {"counterValue", cfg.counter_value},
            {"consumerEuicc", cfg.consumer_euicc},
        };
    } catch (const std::exception &e) {
        LOG_ERROR("REST: cannot generate info page: ", e.what());
        res.status = 500;
        res.set_content("{\"status\": \"error\"}", "application/json");
        return;
    }
    res.set_content(info.dump(), "application/json");
}

void setup_routes(httplib::Server &server)
{
    server.Post(R"(/([^/]+)/create/?)", [](const httplib::Request &req, httplib::Response &res) {
        std::string facility = req.matches[1];
        if (!valid_facility(facility)) {
            res.status = 404;
            return;
        }
        handle_create(req, res, facility);
    });
    server.Get(R"(/([^/]+)/lookup/([^/]+))",
               [](const httplib::Request &req, httplib::Response &res) {
                   std::string facility = req.matches[1];
                   if (!valid_facility(facility)) {
                       res.status = 404;
                       return;
                   }
                   handle_lookup(req, res, facility, req.matches[2]);
               });
    server.Get(R"(/([^/]+)/delete/([^/]+))",
               [](const httplib::Request &req, httplib::Response &res) {
                   std::string facility = req.matches[1];
                   if (!valid_facility(facility)) {
                       res.status = 404;
                       return;
                   }
                   handle_delete(req, res, facility, req.matches[2]);
               });
    server.Get(R"(/([^/]+)/list/?)", [](const httplib::Request &req, httplib::Response &res) {
        std::string facility = req.matches[1];
        if (!valid_facility(facility)) {
            res.status = 404;
            return;
        }
        handle_list(req, res, facility);
    });
    server.Get(R"(/([^/]+)/interpret/([^/]+))",
               [](const httplib::Request &req, httplib::Response &res) {
                   std::string facility = req.matches[1];
                   if (!valid_facility(facility)) {
                       res.status = 404;
                       return;
                   }
                   handle_interpret(req, res, facility, req.matches[2]);
               });
    server.Get("/ui", handle_ui);
    server.Get("/", handle_info);
}

} // namespace

Server::Server()
{
    const Config &cfg = config();
    LOG_NOTICE("Starting REST HTTP server at ", cfg.rest_ip, ":", cfg.rest_port, "...");
    server_ = std::make_unique<httplib::Server>();
    setup_routes(*server_);
}

Server::~Server() = default;

bool Server::listen()
{
    return server_->listen(config().rest_ip, config().rest_port);
}

int Server::bind()
{
    const Config &cfg = config();
    if (cfg.rest_port == 0)
        return server_->bind_to_any_port(cfg.rest_ip);
    return server_->bind_to_port(cfg.rest_ip, cfg.rest_port) ? cfg.rest_port : -1;
}

bool Server::listen_after_bind()
{
    return server_->listen_after_bind();
}

void Server::stop()
{
    server_->stop();
}

} // namespace rest
} // namespace eim
