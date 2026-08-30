// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "es9p_client.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include "config.hpp"
#include "db.hpp"
#include "logger.hpp"

namespace eim {
namespace es9p {

namespace {

using Json = nlohmann::json;

// Depending on whether SSL is enabled or disabled we get a different HTTP
// prefix.
std::string make_http_prefix()
{
    return config().es9p_ssl_disable ? "http://" : "https://";
}

// Send an ES9+ HTTP request in JSON format over HTTP binding, see GSMA
// SGP.22 section 6.5 for details on the HTTP function binding in JSON.
// Returns the HTTP status code and the decoded response body (Json() when
// there was no JSON body).
std::pair<int, Json> make_req_json(const std::string &base_url, const std::string &function,
                                   Json body, const std::string &pid)
{
    std::string origin = make_http_prefix() + base_url;
    std::string path = "/gsma/rsp2/es9plus/" + function;

    // SGP.22 v2.7 6.5.1.1: "HTTP messages for ES9+ and ES11 SHALL not
    // contain the <JSON requestHeader>" - the header member belongs to
    // ES2+/ES4/... functions only, never to ES9+.
    (void)pid;
    std::string req_body = body.dump();

    httplib::Client client(origin);
    // TODO: actually verify the certificate by providing a custom root CA
    // certificate (the Erlang implementation used verify_none as well).
    client.enable_server_certificate_verification(false);
    client.set_connection_timeout(10, 0);
    client.set_read_timeout(60, 0);

    // SGP.22 v2.7 6.2: the request SHALL carry a User-Agent (the eIM plays
    // the LPA role on ES9+', SGP.32 section 6; extra information may follow
    // a semicolon) and the X-Admin-Protocol header.
    httplib::Headers headers = {
        {"X-Admin-Protocol", "gsma/rsp/v2.1.0"},
        {"User-Agent", "gsma-rsp-lpad; onomondo-eim"},
    };

    LOG_DEBUG("Tx ES9+ JSON, URL=", origin, path, ", ReqBody=", req_body);
    httplib::Result result =
        client.Post(path, headers, req_body, "application/json;charset=UTF-8");
    if (!result) {
        LOG_ERROR("ES9+ request to ", origin, path, " failed");
        return {503, Json()};
    }
    LOG_DEBUG("Rx ES9+ JSON, URL=", origin, path, ", StatusCode=", result->status,
              ", RespBody=", result->body);

    // TODO: verify response headers X-Admin-Protocol and Content-Type
    if (result->status != 200)
        return {result->status, Json()};
    if (result->body.empty()) {
        // Normally an empty response is sent with a status code 204, (see
        // also SGP.22 Section 6.3), but for the sake of compatibility, let's
        // accept it anyway.
        LOG_NOTICE("received empty ES9+ message with status code 200 (should be 204), URL=",
                   origin, path);
        return {result->status, Json()};
    }
    Json parsed = Json::parse(result->body, nullptr, false);
    if (parsed.is_discarded()) {
        LOG_ERROR("ES9+ response from ", origin, path, " is not valid JSON");
        return {result->status, Json()};
    }
    return {result->status, parsed};
}

bool executed_success(const Json &response)
{
    // In JSON the concept of xyzOk/xyzError members like in the ASN.1
    // definition does not exist; the execution status is carried in the
    // response header, see also SGP.22, section 6.5.1.4.
    return response.is_object() && response.contains("header") &&
           response["header"].is_object() &&
           response["header"].value(
               "/functionExecutionStatus/status"_json_pointer, std::string()) ==
               "Executed-Success";
}

std::optional<Bytes> field_b64(const Json &response, const char *key)
{
    if (!response.contains(key) || !response[key].is_string())
        return std::nullopt;
    try {
        return base64_decode(response[key].get<std::string>());
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

std::optional<Bytes> field_hex(const Json &response, const char *key)
{
    if (!response.contains(key) || !response[key].is_string())
        return std::nullopt;
    try {
        return hex_to_binary(response[key].get<std::string>());
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

} // namespace

std::optional<InitiateAuthenticationOk>
initiate_authentication(const std::string &base_url, const Bytes &euicc_challenge,
                        const std::string &smdp_address, const Bytes &euicc_info1_tlv,
                        const std::string &pid)
{
    Json body = {
        {"euiccChallenge", base64_encode(euicc_challenge)},
        {"smdpAddress", smdp_address},
        {"euiccInfo1", base64_encode(euicc_info1_tlv)},
    };
    auto [status, response] = make_req_json(base_url, "initiateAuthentication", body, pid);
    (void)status;
    if (!executed_success(response))
        return std::nullopt;

    InitiateAuthenticationOk ok;
    auto transaction_id = field_hex(response, "transactionId");
    auto server_signed1 = field_b64(response, "serverSigned1");
    auto server_signature1 = field_b64(response, "serverSignature1");
    auto euicc_ci_pkid = field_b64(response, "euiccCiPKIdToBeUsed");
    auto server_certificate = field_b64(response, "serverCertificate");
    if (!transaction_id || !server_signed1 || !server_signature1 || !euicc_ci_pkid ||
        !server_certificate)
        return std::nullopt;
    ok.transaction_id = *transaction_id;
    ok.server_signed1_tlv = *server_signed1;
    ok.server_signature1 = *server_signature1;
    ok.euicc_ci_pkid_to_be_used = *euicc_ci_pkid;
    ok.server_certificate_tlv = *server_certificate;
    return ok;
}

std::optional<AuthenticateClientOk>
authenticate_client(const std::string &base_url, const Bytes &transaction_id,
                    const Bytes &authenticate_server_response_tlv, const std::string &pid)
{
    Json body = {
        {"transactionId", binary_to_hex(transaction_id)},
        {"authenticateServerResponse", base64_encode(authenticate_server_response_tlv)},
    };
    auto [status, response] = make_req_json(base_url, "authenticateClient", body, pid);
    (void)status;
    if (!executed_success(response))
        return std::nullopt;

    AuthenticateClientOk ok;
    auto resp_transaction_id = field_hex(response, "transactionId");
    auto profile_metadata = field_b64(response, "profileMetadata");
    auto smdp_signed2 = field_b64(response, "smdpSigned2");
    auto smdp_signature2 = field_b64(response, "smdpSignature2");
    auto smdp_certificate = field_b64(response, "smdpCertificate");
    if (!resp_transaction_id || !profile_metadata || !smdp_signed2 || !smdp_signature2 ||
        !smdp_certificate)
        return std::nullopt;
    ok.transaction_id = *resp_transaction_id;
    ok.profile_metadata_tlv = *profile_metadata;
    ok.smdp_signed2_tlv = *smdp_signed2;
    ok.smdp_signature2 = *smdp_signature2;
    ok.smdp_certificate_tlv = *smdp_certificate;
    return ok;
}

std::optional<GetBoundProfilePackageOk>
get_bound_profile_package(const std::string &base_url, const Bytes &transaction_id,
                          const Bytes &prepare_download_response_tlv, const std::string &pid)
{
    Json body = {
        {"transactionId", binary_to_hex(transaction_id)},
        {"prepareDownloadResponse", base64_encode(prepare_download_response_tlv)},
    };
    auto [status, response] = make_req_json(base_url, "getBoundProfilePackage", body, pid);
    (void)status;
    if (!executed_success(response))
        return std::nullopt;

    GetBoundProfilePackageOk ok;
    auto resp_transaction_id = field_hex(response, "transactionId");
    auto bpp = field_b64(response, "boundProfilePackage");
    if (!resp_transaction_id || !bpp)
        return std::nullopt;
    ok.transaction_id = *resp_transaction_id;
    ok.bound_profile_package_tlv = *bpp;
    return ok;
}

bool cancel_session(const std::string &base_url, const Bytes &transaction_id,
                    const Bytes &cancel_session_response_tlv, const std::string &pid)
{
    Json body = {
        {"transactionId", binary_to_hex(transaction_id)},
        {"cancelSessionResponse", base64_encode(cancel_session_response_tlv)},
    };
    auto [status, response] = make_req_json(base_url, "cancelSession", body, pid);
    (void)status;
    // This function has no output data
    return executed_success(response);
}

bool handle_notification(const std::string &base_url, const Bytes &pending_notification_tlv,
                         const std::string &pid)
{
    Json body = {
        {"pendingNotification", base64_encode(pending_notification_tlv)},
    };
    // Live view: the ES9+ leg is shown as the DER payload, never as the JSON
    // envelope (the operator does not see JSON; the raw envelope stays in
    // the debug log of make_req_json).
    db::trace_add("es9pTx", pid, "HandleNotification -> " + base_url,
                  pending_notification_tlv);
    auto [status, response] = make_req_json(base_url, "handleNotification", body, pid);
    (void)response;
    // SGP.22 Section 6.3: "A normal notification function execution status
    // (MEP Notification) SHALL be indicated by the HTTP status code '204'
    // (No Content) with an empty HTTP response body". Some SM-DP+ servers
    // return 200 instead, accept it for the sake of compatibility.
    return status == 204 || status == 200;
}

} // namespace es9p
} // namespace eim
