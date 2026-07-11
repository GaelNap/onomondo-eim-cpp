// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Port of the Erlang common test suites (onomondo_eim_SUITE.erl and
// esipa_asn1_handler_SUITE.erl) plus an end-to-end REST -> ESipa flow test.

#include <thread>

#include <httplib.h>

#include "test_common.hpp"

#include "config.hpp"
#include "db.hpp"
#include "esipa_handler.hpp"
#include "esipa_server.hpp"
#include "esipa_tags.hpp"
#include "rest_server.hpp"

using namespace eim;
using Json = nlohmann::json;

// esipa_asn1_handler_SUITE:get_eim_package_no_pending
static void test_get_eim_package_no_pending()
{
    Bytes eid = hex_to_binary("1032547698BADCFEEFCDAB8967452301");
    Tlv request =
        Tlv::make(tag::GetEimPackageRequest, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)});
    esipa::HandlerResult result = esipa::handle_asn1("test-pid", request);
    CHECK(!result.unsupported);
    // Expected: getEimPackageResponse with eimPackageError
    // noEimPackageAvailable(1)
    CHECK_EQ(binary_to_hex(result.response), "BF4F03020101");
}

// onomondo_eim_SUITE:eim_info_endpoint
static void test_eim_info_endpoint(int port)
{
    httplib::Client client("127.0.0.1", port);
    httplib::Result result = client.Get("/");
    CHECK(result && result->status == 200);
    if (result)
        CHECK_EQ(result->body, "eIM working!");
}

// onomondo_eim_SUITE:esipa_rejects_missing_protocol
static void test_esipa_rejects_missing_protocol(int port)
{
    httplib::Client client("127.0.0.1", port);
    httplib::Result result = client.Post("/gsma/rsp2/asn1", "", "application/x-gsma-rsp-asn1");
    CHECK(result && result->status == 400);
    if (result)
        CHECK_EQ(result->body, "Unsupported x-admin-protocol");
}

// End-to-end: create a PSMO order via the REST API, fetch it via the ESipa
// interface and observe the status changes on the REST API.
static void test_psmo_end_to_end(int esipa_port, int rest_port)
{
    const std::string eid_hex = "89882119900000000000000000000005";

    // create the order
    httplib::Client rest_client("127.0.0.1", rest_port);
    std::string resource = "{ \"eidValue\" : \"" + eid_hex +
                           "\", \"order\" : { \"psmo\" : [ { \"enable\" : { \"iccid\" : "
                           "\"989444999999990920F3\", \"rollback\" : false } } ] } }";
    httplib::Result created = rest_client.Post("/psmo/create/", resource, "application/json");
    CHECK(created && created->status == 303);
    if (!created)
        return;
    std::string location = created->get_header_value("Location");
    CHECK(location.rfind("/psmo/lookup/", 0) == 0);
    std::string resource_id = location.substr(std::string("/psmo/lookup/").size());

    // the fresh order is in status new
    httplib::Result looked_up = rest_client.Get(location);
    CHECK(looked_up && looked_up->status == 200);
    Json status = Json::parse(looked_up->body);
    CHECK_EQ(status["status"], "new");
    CHECK_EQ(status["resource"]["eidValue"], eid_hex);

    // the order appears in the list
    httplib::Result listed = rest_client.Get("/psmo/list/");
    CHECK(listed && listed->status == 200);
    Json list = Json::parse(listed->body);
    CHECK(list["resourceIdList"].size() == 1);
    CHECK_EQ(list["resourceIdList"][0], resource_id);

    // the IPAd asks for the eIM package
    Bytes eid = hex_to_binary(eid_hex);
    Tlv request =
        Tlv::make(tag::GetEimPackageRequest, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)});
    Bytes request_bytes = request.encode();
    httplib::Client esipa_client("127.0.0.1", esipa_port);
    // The IPAd keeps its connection open for the duration of a procedure
    // (the connection identifies the work item, see GSMA SGP.32, section
    // 3.1.1.1).
    esipa_client.set_keep_alive(true);
    httplib::Headers headers = {{"X-Admin-Protocol", "gsma/rsp/v2.1.0"}};
    httplib::Result package = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(request_bytes.begin(), request_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(package && package->status == 200);
    if (!package)
        return;
    Bytes response(package->body.begin(), package->body.end());
    Tlv response_tlv = Tlv::parse_all(response);
    CHECK_EQ(response_tlv.tag, tag::GetEimPackageResponse);
    // the response carries a signed euiccPackageRequest for the PSMO order
    Tlv package_request = response_tlv.get(tag::EuiccPackageRequest);
    Tlv package_signed = package_request.get(tag::SEQUENCE);
    CHECK_EQ(binary_to_hex(package_signed.get(tag::APP_ICCID).value), eid_hex);
    Tlv psmo_list = package_signed.get(tag::CTX_C0);
    CHECK_EQ(psmo_list.children().size(), static_cast<size_t>(1));
    CHECK_EQ(psmo_list.children()[0].tag, tag::CTX_C3); // enable
    CHECK(package_request.find(tag::APP_SIGNATURE).has_value());

    // the order is now in status work
    looked_up = rest_client.Get(location);
    CHECK(looked_up && looked_up->status == 200);
    status = Json::parse(looked_up->body);
    CHECK_EQ(status["status"], "work");

    // the eSIM executes the package and reports the result
    // (provideEimPackageResult with an euiccPackageResultSigned; the
    // counterValue and eimTransactionId are taken from the received
    // package; the signature is not checked for consumer eUICCs)
    Tlv counter_value = package_signed.get(tag::CTX_1);
    Tlv package_transaction_id = package_signed.get(tag::CTX_2);
    Tlv euicc_result = Tlv::make(tag::SEQUENCE,
                                 std::vector<Tlv>{Tlv::make_integer(tag::CTX_3, 0)}); // enable ok
    Tlv result_data = Tlv::make(tag::SEQUENCE,
                                std::vector<Tlv>{
                                    Tlv::make_string(tag::CTX_0, config().eim_id),
                                    counter_value,
                                    package_transaction_id,
                                    Tlv::make_integer(tag::CTX_3, 1),
                                    euicc_result,
                                });
    Tlv result_signed = Tlv::make(tag::CTX_C0,
                                  std::vector<Tlv>{
                                      result_data,
                                      Tlv::make(tag::APP_SIGNATURE, hex_to_binary("00")),
                                  });
    Tlv provide_result = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::EuiccPackageResult, std::vector<Tlv>{result_signed})});
    Bytes provide_bytes = provide_result.encode();
    httplib::Result provided = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(provide_bytes.begin(), provide_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(provided && provided->status == 200);
    if (provided) {
        // ProvideEimPackageResultResponse: empty 'BF50' SEQUENCE
        Bytes response_bytes(provided->body.begin(), provided->body.end());
        CHECK_EQ(binary_to_hex(response_bytes), "BF5000");
    }

    // the order is done and carries the result as outcome
    looked_up = rest_client.Get(location);
    status = Json::parse(looked_up->body);
    CHECK_EQ(status["status"], "done");
    CHECK_EQ(status["outcome"].dump(), R"([{"enableResult":"ok"}])");

    // the interpret endpoint returns the raw result data with its SGP.32
    // v1.2 interpretation
    httplib::Result interpreted = rest_client.Get("/psmo/interpret/" + resource_id);
    CHECK(interpreted && interpreted->status == 200);
    Json interpretation = Json::parse(interpreted->body);
    CHECK_EQ(interpretation["status"], "done");
    CHECK_EQ(interpretation["rawData"], binary_to_hex(provide_bytes));
    CHECK_EQ(interpretation["interpretation"]["name"], "provideEimPackageResult");
    std::string tree = interpretation["interpretation"].dump();
    CHECK(tree.find("euiccPackageResultSigned") != std::string::npos);
    CHECK(tree.find("\"enableResult\"") != std::string::npos);
    CHECK(tree.find("\"meaning\":\"ok\"") != std::string::npos);

    // the web UI is served
    httplib::Result ui = rest_client.Get("/ui");
    CHECK(ui && ui->status == 200);
    if (ui)
        CHECK(ui->body.find("onomondo-eim") != std::string::npos);

    // an unsupported ESipa request is answered with 400
    Tlv bogus = Tlv::make(0xBF7F, std::vector<Tlv>{});
    Bytes bogus_bytes = bogus.encode();
    httplib::Result unsupported = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(bogus_bytes.begin(), bogus_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(unsupported && unsupported->status == 400);
    if (unsupported)
        CHECK_EQ(unsupported->body, "Unsupported Request");

    // ...and the completed order is unaffected by it
    looked_up = rest_client.Get(location);
    status = Json::parse(looked_up->body);
    CHECK_EQ(status["status"], "done");

    // wrong content type is answered with 415
    httplib::Result wrong_type =
        esipa_client.Post("/gsma/rsp2/asn1", headers, "{}", "application/json");
    CHECK(wrong_type && wrong_type->status == 415);

    // the JSON binding endpoints are not implemented
    httplib::Result json_binding = esipa_client.Post("/gsma/rsp2/esipa/initiateAuthentication",
                                                     headers, "{}", "application/json");
    CHECK(json_binding && json_binding->status == 501);

    // delete the order
    httplib::Result deleted = rest_client.Get("/psmo/delete/" + resource_id);
    CHECK(deleted && deleted->status == 200);
    CHECK_EQ(Json::parse(deleted->body)["status"], "deleted");
    looked_up = rest_client.Get(location);
    CHECK_EQ(Json::parse(looked_up->body)["status"], "absent");

    // the info page can be generated
    httplib::Result info = rest_client.Get("/");
    CHECK(info && info->status == 200);
    Json info_json = Json::parse(info->body);
    CHECK_EQ(info_json["eimId"], config().eim_id);
    CHECK(info_json.contains("addInitialEimRequest"));
    CHECK(info_json.contains("eimConfigurationData"));
}

// End-to-end download flow against a mock SM-DP+: REST download order ->
// ESipa getEimPackage -> profileDownloadTriggerRequest -> ESipa
// initiateAuthentication -> ES9+ initiateAuthentication (JSON) -> ESipa
// initiateAuthenticationResponseEsipa.
static void test_download_flow(int esipa_port, int rest_port)
{
    const std::string eid_hex = "89044045118427484800000000011628";
    const std::string activation_code = "1$smdp.example.com$TEST";

    // Mock SM-DP+ (ES9+ JSON binding)
    httplib::Server smdp;
    std::string es9_request_body;
    smdp.Post("/gsma/rsp2/es9plus/initiateAuthentication",
              [&es9_request_body](const httplib::Request &req, httplib::Response &res) {
                  es9_request_body = req.body;
                  Json response = {
                      {"header",
                       {{"functionExecutionStatus", {{"status", "Executed-Success"}}}}},
                      {"transactionId", "A1B2C3"},
                      {"serverSigned1", base64_encode(hex_to_binary("3003800101"))},
                      {"serverSignature1", base64_encode(hex_to_binary("DEAD"))},
                      {"euiccCiPKIdToBeUsed", base64_encode(hex_to_binary("F54172BD"))},
                      {"serverCertificate", base64_encode(hex_to_binary("3003020100"))},
                  };
                  res.set_content(response.dump(), "application/json;charset=UTF-8");
              });
    int smdp_port = smdp.bind_to_any_port("127.0.0.1");
    CHECK(smdp_port > 0);
    std::thread smdp_thread([&smdp] { smdp.listen_after_bind(); });
    std::string smdp_address = "127.0.0.1:" + std::to_string(smdp_port);

    // create the download order
    httplib::Client rest_client("127.0.0.1", rest_port);
    std::string resource = "{ \"eidValue\" : \"" + eid_hex +
                           "\", \"order\" : { \"download\" : { \"activationCode\" : \"" +
                           activation_code + "\" } } }";
    httplib::Result created = rest_client.Post("/download/create/", resource, "application/json");
    CHECK(created && created->status == 303);

    httplib::Client esipa_client("127.0.0.1", esipa_port);
    esipa_client.set_keep_alive(true);
    httplib::Headers headers = {{"X-Admin-Protocol", "gsma/rsp/v2.1.0"}};

    // the IPAd asks for the eIM package and receives the download trigger
    Tlv request = Tlv::make(tag::GetEimPackageRequest,
                            std::vector<Tlv>{Tlv::make(tag::APP_ICCID, hex_to_binary(eid_hex))});
    Bytes request_bytes = request.encode();
    httplib::Result package = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(request_bytes.begin(), request_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(package && package->status == 200);
    if (!package)
        return;
    Tlv package_tlv = Tlv::parse_all(Bytes(package->body.begin(), package->body.end()));
    Tlv trigger = package_tlv.get(tag::ProfileDownloadTriggerRequest);
    Tlv download_data = trigger.get(tag::CTX_C0);
    CHECK_EQ(download_data.get(tag::CTX_0).as_string(), activation_code);

    // the IPAd initiates the authentication with the SM-DP+ via the eIM
    Bytes challenge = hex_to_binary("00112233445566778899AABBCCDDEEFF");
    Tlv euicc_info1 = Tlv::make(tag::EUICCInfo1,
                                std::vector<Tlv>{Tlv::make(tag::CTX_2, hex_to_binary("020200"))});
    Tlv init_auth = Tlv::make(tag::InitiateAuthenticationRequestEsipa,
                              std::vector<Tlv>{
                                  Tlv::make(tag::CTX_1, challenge),
                                  Tlv::make_string(tag::CTX_3, smdp_address),
                                  euicc_info1,
                              });
    Bytes init_auth_bytes = init_auth.encode();
    httplib::Result auth_response = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(init_auth_bytes.begin(), init_auth_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(auth_response && auth_response->status == 200);
    if (!auth_response)
        return;

    // the mock SM-DP+ received the pass-through DER objects in base64
    Json es9_request = Json::parse(es9_request_body, nullptr, false);
    CHECK(es9_request.is_object());
    CHECK_EQ(es9_request["smdpAddress"], smdp_address);
    CHECK_EQ(es9_request["euiccChallenge"], base64_encode(challenge));
    CHECK_EQ(es9_request["euiccInfo1"], base64_encode(euicc_info1.encode()));
    CHECK_EQ(es9_request["header"]["functionRequesterIdentifier"], config().eim_id);

    // the ESipa response carries the SM-DP+ data
    Tlv esipa_response =
        Tlv::parse_all(Bytes(auth_response->body.begin(), auth_response->body.end()));
    CHECK_EQ(esipa_response.tag, tag::InitiateAuthenticationResponseEsipa);
    Tlv ok = esipa_response.get(tag::CTX_C0);
    CHECK_EQ(binary_to_hex(ok.get(tag::CTX_0).value), "A1B2C3");
    CHECK_EQ(binary_to_hex(ok.get(tag::SEQUENCE).encode()), "3003800101");
    CHECK_EQ(binary_to_hex(ok.get(tag::APP_SIGNATURE).value), "DEAD");
    CHECK_EQ(binary_to_hex(ok.get(tag::OCTET_STRING).value), "F54172BD");

    smdp.stop();
    smdp_thread.join();
}

int main()
{
    Config cfg;
    cfg.db_path = "build/test_eim.db";
    cfg.esipa_ssl_disable = true;
    cfg.es9p_ssl_disable = true;
    cfg.esipa_port = 0; // pick a free port
    cfg.rest_port = 0;
    set_config(cfg);
    remove(cfg.db_path.c_str());
    db::init(cfg.db_path);

    esipa::Server esipa_server;
    int esipa_port = esipa_server.bind();
    CHECK(esipa_port > 0);
    std::thread esipa_thread([&esipa_server] { esipa_server.listen_after_bind(); });

    rest::Server rest_server;
    int rest_port = rest_server.bind();
    CHECK(rest_port > 0);
    std::thread rest_thread([&rest_server] { rest_server.listen_after_bind(); });

    test_get_eim_package_no_pending();
    test_eim_info_endpoint(esipa_port);
    test_esipa_rejects_missing_protocol(esipa_port);
    test_psmo_end_to_end(esipa_port, rest_port);
    test_download_flow(esipa_port, rest_port);

    esipa_server.stop();
    rest_server.stop();
    esipa_thread.join();
    rest_thread.join();
    db::shutdown();
    return test_result("test_eim");
}
