// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "rest_server.hpp"

#include <ctime>
#include <filesystem>
#include <set>
#include <unistd.h>

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "asn1_interp.hpp"
#include "config.hpp"
#include "db.hpp"
#include "eim_cfg.hpp"
#include "logger.hpp"
#include "op_server.hpp"
#include "utils.hpp"

namespace eim {
namespace rest {

namespace {

using Json = nlohmann::json;

const std::set<std::string> FACILITIES = {"download", "psmo", "eco", "edr", "euicc", "ipaconfig"};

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

    // Download-order scope checks at create time (never burn a poll cycle
    // on an order that cannot complete):
    //   * contactSmds is descoped - this eIM has no ES11' client and SM-DS
    //     retrieval is out of scope (see doc/plan, decision M-D8);
    //   * confirmation-code-protected activation codes are descoped - the
    //     eIM does not compute hashCc (M-D9). The CC flag is the fifth
    //     $-separated activation-code field ("1$smdp$matchingId[$oid[$1]]").
    if (facility == "download" && content["order"].is_object() &&
        content["order"].contains("download") && content["order"]["download"].is_object()) {
        const Json &dl = content["order"]["download"];
        if (dl.contains("contactSmds")) {
            res.status = 400;
            res.set_content("{\"status\": \"error\", \"reason\": "
                            "\"contactSmds (SM-DS) is not supported by this eIM\"}",
                            "application/json");
            return;
        }
        if (dl.contains("activationCode") && dl["activationCode"].is_string()) {
            std::string ac = dl["activationCode"].get<std::string>();
            std::vector<std::string> parts;
            size_t pos = 0;
            while (pos <= ac.size()) {
                size_t next = ac.find('$', pos);
                if (next == std::string::npos)
                    next = ac.size();
                parts.push_back(ac.substr(pos, next - pos));
                pos = next + 1;
            }
            if (parts.size() >= 5 && parts[4] == "1") {
                res.status = 400;
                res.set_content("{\"status\": \"error\", \"reason\": "
                                "\"confirmation-code-protected downloads are not "
                                "supported by this eIM\"}",
                                "application/json");
                return;
            }
        }
    }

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

// Decode the MCC/MNC from an rPLMN (3 octets coded as defined in 3GPP TS
// 24.008, section 10.5.1.3).
Json decode_rplmn(const std::string &rplmn_hex)
{
    try {
        Bytes plmn = hex_to_binary(rplmn_hex);
        if (plmn.size() != 3)
            return Json();
        auto digit = [](uint8_t nibble) { return std::string(1, "0123456789?????F"[nibble & 0x0f]); };
        std::string mcc = digit(plmn[0]) + digit(plmn[0] >> 4) + digit(plmn[1]);
        std::string mnc = digit(plmn[2]) + digit(plmn[2] >> 4);
        if ((plmn[1] >> 4) != 0x0f)
            mnc += digit(plmn[1] >> 4);
        return Json{{"mcc", mcc}, {"mnc", mnc}};
    } catch (const std::exception &) {
        return Json();
    }
}

Json device_to_json(const db::DeviceRow &device)
{
    long now = static_cast<long>(std::time(nullptr));
    Json out = Json{
        {"eidValue", device.eid_value},
        {"label", device.label},
        {"firstSeen", device.first_seen},
        {"lastSeen", device.last_seen},
        {"lastEvent", device.last_event},
        {"secondsSinceLastSeen", now - device.last_seen},
        {"rplmn", device.rplmn},
        {"info", device.info},
        {"profiles", device.profiles},
    };
    Json plmn = decode_rplmn(device.rplmn);
    if (!plmn.is_null())
        out["plmn"] = plmn;
    return out;
}

// List all devices (eUICCs) that ever contacted this eIM.
void handle_device_list(const httplib::Request &, httplib::Response &res)
{
    Json devices = Json::array();
    for (const db::DeviceRow &device : db::device_list())
        devices.push_back(device_to_json(device));
    res.set_content(Json{{"devices", devices}}.dump(), "application/json");
}

// Full device information for the device page of the web UI.
void handle_device_info(const httplib::Request &, httplib::Response &res,
                        const std::string &eid_value)
{
    std::optional<db::DeviceRow> device = db::device_get(eid_value);
    if (!device) {
        res.status = 404;
        res.set_content("{\"status\": \"absent\"}", "application/json");
        return;
    }
    Json out = device_to_json(*device);
    // add the eUICC master data kept by the eIM
    Json euicc = Json::object();
    if (auto counter = db::euicc_param_get(eid_value, "counterValue"))
        euicc["counterValue"] = *counter;
    if (auto token = db::euicc_param_get(eid_value, "associationToken"))
        euicc["associationToken"] = *token;
    if (auto consumer = db::euicc_param_get(eid_value, "consumerEuicc"))
        euicc["consumerEuicc"] = *consumer;
    if (auto algo = db::euicc_param_get(eid_value, "signAlgo"))
        euicc["signAlgo"] = *algo;
    if (auto pubkey = db::euicc_param_get(eid_value, "signPubKey"))
        euicc["signPubKeySet"] = pubkey->is_string() && !pubkey->get<std::string>().empty();
    out["euicc"] = euicc;
    bool consumer = euicc.value("consumerEuicc", false);
    out["euiccType"] = consumer ? "GSMA_SGP_22 (consumer, IoT emulation)" : "GSMA_SGP_32";
    out["eimId"] = config().eim_id;
    res.set_content(out.dump(), "application/json");
}

// Set the custom label of a device.
void handle_device_label(const httplib::Request &req, httplib::Response &res,
                         const std::string &eid_value)
{
    Json body = Json::parse(req.body, nullptr, false);
    if (body.is_discarded() || !body.is_object() || !body.contains("label") ||
        !body["label"].is_string()) {
        res.status = 400;
        res.set_content("{\"status\": \"error\"}", "application/json");
        return;
    }
    if (!db::device_set_label(eid_value, body["label"].get<std::string>())) {
        res.status = 404;
        res.set_content("{\"status\": \"absent\"}", "application/json");
        return;
    }
    res.set_content("{\"status\": \"ok\"}", "application/json");
}

// The web UI is a Vite build (webui_path, see doc/webui.md) served as static
// files. The page loads its scripts and styles through relative URLs
// (./assets/...), which only resolve below the trailing slash - /ui itself
// redirects there.
const std::string UI_MOUNT = "/ui/";

// index.html keeps its name across builds and must be revalidated on every
// load; Vite names everything under assets/ after its content hash, so the
// file behind such a URL never changes.
const char *const UI_CACHE_PAGE = "no-cache";
const char *const UI_CACHE_ASSETS = "public, max-age=31536000, immutable";

// cpp-httplib answers a request for a directory below a mount point with a
// redirect that drops the mount point (/ui/assets -> /assets/, and
// /ui//assets -> //assets/, which a browser reads as another host). The UI
// links no directory, so such a request is simply not found.
bool is_ui_directory(const std::string &webui_path, const std::string &path)
{
    if (path.size() <= UI_MOUNT.size() || path.compare(0, UI_MOUNT.size(), UI_MOUNT) != 0)
        return false;
    std::error_code ec;
    return std::filesystem::is_directory(webui_path + "/" + path.substr(UI_MOUNT.size()), ec);
}

void setup_ui_routes(httplib::Server &server)
{
    const std::string webui_path = config().webui_path;
    std::error_code ec;
    const bool has_index = std::filesystem::is_regular_file(webui_path + "/index.html", ec);
    // The UI sources (webui/) also have an index.html, but it loads /src/main.js,
    // which only the Vite dev server can provide; a build always has assets/.
    const bool has_assets = std::filesystem::is_directory(webui_path + "/assets", ec);
    std::string missing;
    if (!has_index)
        missing = webui_path + "/index.html does not exist";
    else if (!has_assets)
        missing = webui_path + " has no assets/ directory - it looks like the UI sources "
                               "(webui/), not their build (webui/dist)";

    if (missing.empty()) {
        // The mount points are tried in order: the content-hashed assets first.
        server.set_mount_point(UI_MOUNT + "assets/", webui_path + "/assets",
                               {{"Cache-Control", UI_CACHE_ASSETS}});
        server.set_mount_point(UI_MOUNT, webui_path, {{"Cache-Control", UI_CACHE_PAGE}});
    } else {
        LOG_NOTICE("REST: web UI not served: ", missing, " - build it with 'npm ci && npm run "
                   "build' and point webui_path at webui/dist, see doc/webui.md");
    }

    server.set_pre_routing_handler(
        [webui_path](const httplib::Request &req, httplib::Response &res) {
            if (!is_ui_directory(webui_path, req.path))
                return httplib::Server::HandlerResponse::Unhandled;
            res.status = 404;
            return httplib::Server::HandlerResponse::Handled;
        });

    server.Get("/ui", [](const httplib::Request &, httplib::Response &res) {
        res.set_redirect(UI_MOUNT, httplib::StatusCode::MovedPermanently_301);
    });
    // Only reached when no build is mounted.
    server.Get(UI_MOUNT, [missing](const httplib::Request &, httplib::Response &res) {
        res.status = 404;
        res.set_content("onomondo-eim: the web UI is not built (" + missing +
                            ").\n\n"
                            "Build it in the onomondo-eim source tree (needs Node.js and npm, "
                            "see doc/webui.md):\n\n"
                            "    npm ci && npm run build\n\n"
                            "or through CMake:\n\n"
                            "    cmake --build build --target webui\n\n"
                            "then restart the eIM. The webui_path configuration parameter "
                            "selects the directory that is served (the build output, "
                            "webui/dist).\n",
                        "text/plain");
    });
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
    // The operator ASN.1 channel shares this listener; /op/... is fixed and
    // never clashes with the facility routes below.
    op::setup_routes(server);
    setup_ui_routes(server);

    // The legacy JSON REST API is deprecated (default off, removed in the
    // next release) - the operator ASN.1 channel above replaces it. The
    // web UI above and the info page below stay available either way.
    if (!config().rest_json_enable) {
        LOG_NOTICE("REST: legacy JSON API disabled (rest_json_enable=false)");
        server.Get("/", handle_info);
        return;
    }
    LOG_NOTICE("REST: legacy JSON API enabled - it is deprecated and will be "
               "removed in the next release");

    // Note: the device routes must be registered before the generic
    // /{facility}/... routes, cpp-httplib matches in registration order.
    server.Get("/device/list", handle_device_list);
    server.Get(R"(/device/info/([0-9A-Fa-f]+))",
               [](const httplib::Request &req, httplib::Response &res) {
                   handle_device_info(req, res, req.matches[1]);
               });
    server.Post(R"(/device/label/([0-9A-Fa-f]+))",
                [](const httplib::Request &req, httplib::Response &res) {
                    handle_device_label(req, res, req.matches[1]);
                });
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
