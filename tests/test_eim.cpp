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
#include "event_bus.hpp"
#include "esipa_tags.hpp"
#include "rest_server.hpp"

using namespace eim;
using Json = nlohmann::json;

// Card initialization: an unknown eUICC polls the eIM for the very first
// time. The eIM automatically queues an eUICC data request and a
// listProfileInfo PSMO; their results populate the device page.
static void test_card_initialization()
{
    const std::string eid_hex = "1032547698BADCFEEFCDAB8967452301";
    Bytes eid = hex_to_binary(eid_hex);
    Tlv request =
        Tlv::make(tag::GetEimPackageRequest, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)});

    // 1st poll: the eIM creates the device and hands out the eUICC data
    // request of the card initialization
    esipa::HandlerResult r1 = esipa::handle_asn1("init-pid", request);
    Tlv resp1 = Tlv::parse_all(r1.response);
    CHECK_EQ(resp1.tag, tag::GetEimPackageResponse);
    Tlv edr = resp1.get(tag::IpaEuiccDataRequest);
    CHECK_EQ(binary_to_hex(edr.get(tag::APP_TAG_LIST).value), "BF22A888A9A5A6");
    CHECK(db::device_get(eid_hex).has_value());

    // the eSIM answers with its card data (euiccInfo2 with firmware version
    // 147.17.16 and the ETSI TS 102 226 extended card resources,
    // ipaCapabilities and deviceInfo with the IMEI)
    Bytes resources = encode_tlvs(std::vector<Tlv>{
        Tlv::make_integer(tag::CTX_1, 12),      // installed applications
        Tlv::make_integer(tag::CTX_2, 143396),  // free non volatile memory
        Tlv::make_integer(tag::CTX_3, 6249),    // free volatile memory
    });
    Tlv iot_info = Tlv::make(0xB4, std::vector<Tlv>{Tlv::make(
        tag::CTX_C0, std::vector<Tlv>{Tlv::make(tag::OCTET_STRING, hex_to_binary("010200"))})});
    Tlv euicc_info2 = Tlv::make(tag::EUICCInfo2,
                                std::vector<Tlv>{
                                    Tlv::make(tag::CTX_3, hex_to_binary("931110")), // 147.17.16
                                    Tlv::make(tag::CTX_4, resources),
                                    iot_info,
                                });
    Tlv ipa_capabilities = Tlv::make(tag::CTX_C8,
                                     std::vector<Tlv>{
                                         Tlv::make(tag::CTX_0, hex_to_binary("0040")),
                                         Tlv::make(tag::CTX_1, hex_to_binary("0080")),
                                     });
    Tlv device_info = Tlv::make(tag::CTX_C9,
                                std::vector<Tlv>{
                                    Tlv::make(tag::CTX_0, hex_to_binary("35923271")),
                                    Tlv::make(tag::CTX_2, hex_to_binary("53292317003676F0")),
                                });
    Tlv ipa_euicc_data =
        Tlv::make(tag::CTX_C0, std::vector<Tlv>{euicc_info2, ipa_capabilities, device_info});
    Tlv data_response = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::IpaEuiccDataResponse, std::vector<Tlv>{ipa_euicc_data})});
    esipa::HandlerResult r2 = esipa::handle_asn1("init-pid", data_response);
    CHECK_EQ(binary_to_hex(r2.response), "BF50023000");

    std::optional<db::DeviceRow> device = db::device_get(eid_hex);
    CHECK(device.has_value());
    if (device) {
        CHECK_EQ(device->info.value("cardVersion", ""), "147.17.16");
        CHECK_EQ(device->info.value("ipaVersion", ""), "1.2.0");
        CHECK_EQ(device->info.value("imei", ""), "359232710063670");
        CHECK_EQ(device->info.value("freeNonVolatileMemory", 0), 143396);
        CHECK_EQ(device->info.value("freeVolatileMemory", 0), 6249);
        CHECK_EQ(device->info.value("installedApplications", 0), 12);
        CHECK_EQ(device->info["supportedProtocols"].dump(), R"(["ipaRetrieveHttps"])");
        CHECK_EQ(device->info["ipaFeatures"].dump(), R"(["indirectRspServerCommunication"])");
        CHECK_EQ(device->last_event, "EUICC DATA RESPONSE");
    }

    // 2nd poll: the eIM hands out the listProfileInfo package
    esipa::HandlerResult r3 = esipa::handle_asn1("init-pid", request);
    Tlv resp3 = Tlv::parse_all(r3.response);
    Tlv package_request = resp3.get(tag::EuiccPackageRequest);
    Tlv package_signed = package_request.get(tag::SEQUENCE);
    Tlv psmo_list = package_signed.get(tag::CTX_C0);
    CHECK_EQ(psmo_list.children().at(0).tag, tag::ProfileInfoListRequest);

    // the eSIM reports the installed profiles
    Tlv profile = Tlv::make(tag::ProfileInfo,
                            std::vector<Tlv>{
                                Tlv::make(tag::APP_ICCID, hex_to_binary("8932042000011444702F")),
                                Tlv::make_integer(tag::ProfileState, 1),
                                Tlv::make_string(0x91, "BICS"),
                                Tlv::make_integer(0x95, 2),
                            });
    Tlv list_result =
        Tlv::make(tag::ProfileInfoListResponse,
                  std::vector<Tlv>{Tlv::make(tag::CTX_C0, std::vector<Tlv>{profile})});
    Tlv euicc_result = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{list_result});
    Tlv result_data = Tlv::make(tag::SEQUENCE,
                                std::vector<Tlv>{
                                    Tlv::make_string(tag::CTX_0, config().eim_id),
                                    package_signed.get(tag::CTX_1), // counterValue
                                    package_signed.get(tag::CTX_2), // transactionId
                                    Tlv::make_integer(tag::CTX_3, 1),
                                    euicc_result,
                                });
    Tlv result_signed = Tlv::make(tag::CTX_C0,
                                  std::vector<Tlv>{
                                      result_data,
                                      Tlv::make(tag::APP_SIGNATURE, hex_to_binary("00")),
                                  });
    Tlv package_result = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::EuiccPackageResult, std::vector<Tlv>{result_signed})});
    esipa::handle_asn1("init-pid", package_result);

    device = db::device_get(eid_hex);
    CHECK(device.has_value());
    if (device) {
        CHECK_EQ(device->profiles.size(), static_cast<size_t>(1));
        CHECK_EQ(device->profiles[0].value("iccid", ""), "8932042000011444702F");
        CHECK_EQ(device->profiles[0].value("profileState", ""), "enabled");
        CHECK_EQ(device->profiles[0].value("serviceProviderName", ""), "BICS");
        CHECK_EQ(device->profiles[0].value("profileClass", ""), "operational");
    }

    // 3rd poll: the initialization is complete, no eIM package is pending
    // (this is the original esipa_asn1_handler_SUITE:get_eim_package_no_pending
    // expectation)
    esipa::HandlerResult r4 = esipa::handle_asn1("init-pid", request);
    CHECK(!r4.unsupported);
    CHECK_EQ(binary_to_hex(r4.response), "BF4F03020101");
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
    bool in_list = false;
    for (const Json &entry : list["resourceIdList"])
        in_list = in_list || entry == resource_id;
    CHECK(in_list);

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
    // v1.2 framing (6.3.2.7): optional leading eidValue '5A', then the
    // chosen EimPackageResult alternative directly under BF50.
    Tlv provide_result = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid),
                         Tlv::make(tag::EuiccPackageResult, std::vector<Tlv>{result_signed})});
    Bytes provide_bytes = provide_result.encode();
    httplib::Result provided = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(provide_bytes.begin(), provide_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(provided && provided->status == 200);
    if (provided) {
        // The EPR carried seqNumber 1: the response acknowledges it -
        // ProvideEimPackageResultResponse { eimAcknowledgements { 1 } }
        // (SGP.32 5.14.6), values in request order.
        Bytes response_bytes(provided->body.begin(), provided->body.end());
        CHECK_EQ(binary_to_hex(response_bytes), "BF5006BF5303800101");
    }

    // the order is done and carries the result as outcome
    looked_up = rest_client.Get(location);
    status = Json::parse(looked_up->body);
    CHECK_EQ(status["status"], "done");
    CHECK_EQ(status["outcome"].dump(), R"([{"enableResult":"ok"}])");

    // A REPLAYED EuiccPackageResult (same seqNumber) is discarded but still
    // acknowledged, and does not disturb the finished order.
    httplib::Result replayed = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(provide_bytes.begin(), provide_bytes.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(replayed && replayed->status == 200);
    if (replayed) {
        Bytes response_bytes(replayed->body.begin(), replayed->body.end());
        CHECK_EQ(binary_to_hex(response_bytes), "BF5006BF5303800101");
    }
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

    // the device endpoints know the eUICC (created on its first poll)
    httplib::Result device_list = rest_client.Get("/device/list");
    CHECK(device_list && device_list->status == 200);
    CHECK(device_list->body.find(eid_hex) != std::string::npos);
    httplib::Result device_info = rest_client.Get("/device/info/" + eid_hex);
    CHECK(device_info && device_info->status == 200);
    Json device_json = Json::parse(device_info->body);
    CHECK_EQ(device_json["lastEvent"], "EUICC PACKAGE RESULT");
    CHECK_EQ(device_json["euiccType"], "GSMA_SGP_22 (consumer, IoT emulation)");
    // custom label round trip
    httplib::Result label_set = rest_client.Post("/device/label/" + eid_hex,
                                                 R"({"label":"lab device"})", "application/json");
    CHECK(label_set && label_set->status == 200);
    device_info = rest_client.Get("/device/info/" + eid_hex);
    CHECK_EQ(Json::parse(device_info->body)["label"], "lab device");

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
    // SGP.22 v2.7 6.5.1.1: no JSON requestHeader on ES9+.
    CHECK(!es9_request.contains("header"));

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


// SGP.32 v1.2 6.3.2.6: eimPackageError values for EID validation, and the
// graceful-degrade rule for unsupported compact messages (never HTTP 500).
static void test_eid_validation_and_compact_degrade(int esipa_port, int rest_port)
{
    httplib::Client client("127.0.0.1", esipa_port);
    httplib::Headers headers = {{"X-Admin-Protocol", "gsma/rsp/v2.1.0"}};
    auto post = [&](const Bytes &body) {
        return client.Post("/gsma/rsp2/asn1", headers,
                           std::string(body.begin(), body.end()),
                           "application/x-gsma-rsp-asn1");
    };

    // Missing eidValue -> eimPackageError missingEid(4).
    Bytes no_eid = Tlv::make(tag::GetEimPackageRequest, std::vector<Tlv>{}).encode();
    httplib::Result res = post(no_eid);
    CHECK(res && res->status == 200);
    if (res)
        CHECK_EQ(binary_to_hex(Bytes(res->body.begin(), res->body.end())), "BF4F03020104");

    // Malformed (short) eidValue -> invalidEid(3).
    Bytes short_eid =
        Tlv::make(tag::GetEimPackageRequest,
                  std::vector<Tlv>{Tlv::make(tag::APP_ICCID, hex_to_binary("0102"))})
            .encode();
    res = post(short_eid);
    CHECK(res && res->status == 200);
    if (res)
        CHECK_EQ(binary_to_hex(Bytes(res->body.begin(), res->body.end())), "BF4F03020103");

    // Unknown EID with auto-registration disabled -> eidNotFound(2).
    Config cfg = config();
    cfg.eid_auto_register = false;
    set_config(cfg);
    Bytes unknown =
        Tlv::make(tag::GetEimPackageRequest,
                  std::vector<Tlv>{Tlv::make(
                      tag::APP_ICCID, hex_to_binary("99999999999999999999999999999999"))})
            .encode();
    res = post(unknown);
    CHECK(res && res->status == 200);
    if (res)
        CHECK_EQ(binary_to_hex(Bytes(res->body.begin(), res->body.end())), "BF4F03020102");
    cfg.eid_auto_register = true;
    set_config(cfg);

    // An unsupported compact PendingNotification inside HandleNotificationEsipa
    // is skipped gracefully: 204 No Content (the Notification MEP status),
    // never a 500.
    Bytes compact =
        Tlv::make(tag::HandleNotificationEsipa,
                  std::vector<Tlv>{Tlv::make(tag::CTX_C0, hex_to_binary("8001AA"))})
            .encode();
    res = post(compact);
    CHECK(res && res->status == 204);
    if (res)
        CHECK(res->body.empty());

    // v1.2 pendingNotification [0] wrapper: BF3D { A0 { A1 <compact> } } -
    // the wrapper is unwrapped and the unsupported compact alternative is
    // skipped gracefully with 204.
    Bytes wrapped =
        Tlv::make(tag::HandleNotificationEsipa,
                  std::vector<Tlv>{Tlv::make(
                      tag::CTX_C0,
                      std::vector<Tlv>{Tlv::make(tag::CTX_C1, hex_to_binary("AABB"))})})
            .encode();
    res = post(wrapped);
    CHECK(res && res->status == 204);

    // v1.2 GetEimPackageRequest fields: notifyStateChange [0] +
    // stateChangeCause [1] + rPLMN [2]. The state change queues at most ONE
    // eDR refresh order, deduplicated against pending eDRs.
    const std::string sc_eid_hex = "89882119900000000000000000000077";
    Bytes sc_eid = hex_to_binary(sc_eid_hex);
    auto notify_poll = [&]() {
        Bytes body = Tlv::make(tag::GetEimPackageRequest,
                               std::vector<Tlv>{
                                   Tlv::make(tag::APP_ICCID, sc_eid),
                                   Tlv::make_null(tag::CTX_0),
                                   Tlv::make_integer(tag::CTX_1, 4), // reset
                                   Tlv::make(tag::CTX_2, hex_to_binary("02F810")),
                               })
                           .encode();
        return post(body);
    };
    res = notify_poll(); // first contact: registers device + card-init orders
    CHECK(res && res->status == 200);
    res = notify_poll(); // state change with an eDR already pending: no extra
    CHECK(res && res->status == 200);
    res = notify_poll();
    CHECK(res && res->status == 200);
    // exactly one pending eDR (the card-init one; the refresh was deduped)
    httplib::Client rest_probe("127.0.0.1", rest_port);
    httplib::Result edr_list = rest_probe.Get("/edr/list/");
    CHECK(edr_list && edr_list->status == 200);
    if (edr_list) {
        int edr_count = 0;
        Json list = Json::parse(edr_list->body);
        for (const Json &entry : list["resourceIdList"]) {
            httplib::Result lu = rest_probe.Get("/edr/lookup/" + entry.get<std::string>());
            if (lu && Json::parse(lu->body)["resource"]["eidValue"] == sc_eid_hex)
                edr_count++;
        }
        CHECK_EQ(edr_count, 1);
    }

    // Oversized request body is rejected at the HTTP layer.
    Bytes big(static_cast<size_t>(config().esipa_max_body) + 1024, 0x00);
    res = post(big);
    CHECK(res && res->status == 413);
}


// Direct profile download (SGP.32 3.2.3.1): the eIM sends the BF54 trigger
// with an eimTransactionId and receives the BF54 result - it never talks to
// the SM-DP+ in this flow (the IPA posts the ES9+ notification itself).
static void test_direct_download(int esipa_port, int rest_port)
{
    const std::string eid_hex = "89882119900000000000000000000088";
    httplib::Client rest_client("127.0.0.1", rest_port);
    httplib::Client esipa_client("127.0.0.1", esipa_port);
    esipa_client.set_keep_alive(true);
    httplib::Headers headers = {{"X-Admin-Protocol", "gsma/rsp/v2.1.0"}};

    // contactSmds is rejected at create (M-D8: no ES11' client).
    httplib::Result rejected = rest_client.Post(
        "/download/create/",
        "{\"eidValue\":\"" + eid_hex + "\",\"order\":{\"download\":{\"contactSmds\":{}}}}",
        "application/json");
    CHECK(rejected && rejected->status == 400);

    // A confirmation-code-protected activation code is rejected at create
    // (M-D9: the eIM does not compute hashCc).
    rejected = rest_client.Post(
        "/download/create/",
        "{\"eidValue\":\"" + eid_hex +
            "\",\"order\":{\"download\":{\"activationCode\":"
            "\"1$smdp.example.com$CODE$$1\"}}}",
        "application/json");
    CHECK(rejected && rejected->status == 400);

    // Create a direct download order with a plain activation code.
    httplib::Result created = rest_client.Post(
        "/download/create/",
        "{\"eidValue\":\"" + eid_hex +
            "\",\"order\":{\"download\":{\"activationCode\":"
            "\"1$smdp.example.com$MATCH\"}}}",
        "application/json");
    CHECK(created && created->status == 303);
    if (!created)
        return;
    std::string location = created->get_header_value("Location");
    std::string resource_id = location.substr(std::string("/download/lookup/").size());

    // Complete the card-init orders quickly: poll them away on separate
    // connections (fresh pids) so the download is the next new order...
    // simpler: the download order was created first for THIS eid, so the
    // very first poll returns it - but auto-registration also queues the
    // card-init orders at first contact, and those were created earlier by
    // rest row order? No: the download order was created BEFORE the device
    // was ever seen, so device_touch on the first poll queues card-init
    // orders AFTER it - the download is delivered first (ORDER BY rowid).
    Bytes eid = hex_to_binary(eid_hex);
    Bytes poll = Tlv::make(tag::GetEimPackageRequest,
                           std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)})
                     .encode();
    httplib::Result package = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(poll.begin(), poll.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(package && package->status == 200);
    if (!package)
        return;
    Tlv response_tlv = Tlv::parse_all(Bytes(package->body.begin(), package->body.end()));
    CHECK_EQ(response_tlv.tag, tag::GetEimPackageResponse);
    // ProfileDownloadTriggerRequest: BF54 { A0 { 80 <AC> } 82 <tid> }
    Tlv trigger = response_tlv.get(tag::ProfileDownloadTriggerRequest);
    Tlv download_data = trigger.get(tag::CTX_C0);
    Tlv activation_code = download_data.get(tag::CTX_0);
    CHECK_EQ(activation_code.as_string(), "1$smdp.example.com$MATCH");
    Tlv eim_tid = trigger.get(tag::CTX_2);
    CHECK_EQ(eim_tid.value.size(), static_cast<size_t>(16));

    // While the download is pending, a re-poll on the SAME connection must
    // NOT destroy the order: the card gets "no package available".
    httplib::Result repoll = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(poll.begin(), poll.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(repoll && repoll->status == 200);
    if (repoll) {
        Bytes body(repoll->body.begin(), repoll->body.end());
        CHECK_EQ(binary_to_hex(body), "BF4F03020101"); // noEimPackageAvailable
    }
    httplib::Result pending = rest_client.Get(location);
    CHECK(pending && Json::parse(pending->body)["status"] == "work");

    // The card reports the result: BF50 { 5A eid, BF54 { 82 tid, BF37 PIR } }.
    Tlv metadata = Tlv::make(
        tag::NotificationMetadata,
        std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, 12),
                         Tlv::make_string(tag::UTF8STRING, "smdp.example.com")});
    Tlv pir_data = Tlv::make(tag::ProfileInstallationResultData,
                             std::vector<Tlv>{Tlv::make(tag::CTX_0, hex_to_binary("A1B2C3")),
                                              metadata,
                                              Tlv::make(tag::SEQUENCE, std::vector<Tlv>{})});
    Tlv pir = Tlv::make(tag::ProfileInstallationResult, std::vector<Tlv>{pir_data});
    Tlv trigger_result =
        Tlv::make(tag::ProfileDownloadTriggerResult,
                  std::vector<Tlv>{Tlv::make(tag::CTX_2, eim_tid.value), pir});
    Bytes provide = Tlv::make(tag::ProvideEimPackageResult,
                              std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid), trigger_result})
                        .encode();
    httplib::Result provided = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(provide.begin(), provide.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(provided && provided->status == 200);

    // The order finished with the installation result as outcome.
    httplib::Result done = rest_client.Get(location);
    CHECK(done && done->status == 200);
    if (done) {
        Json status = Json::parse(done->body);
        CHECK_EQ(status["status"], "done");
        CHECK(status["outcome"].dump().find("profileInstallationResult") != std::string::npos);
    }

    // An error-arm result on a fresh order: profileDownloadError with
    // reason ecallActive(104) and an opaque errorResponse.
    created = rest_client.Post(
        "/download/create/",
        "{\"eidValue\":\"" + eid_hex +
            "\",\"order\":{\"download\":{\"contactDefaultSmdp\":true}}}",
        "application/json");
    CHECK(created && created->status == 303);
    location = created->get_header_value("Location");
    httplib::Client esipa_client2("127.0.0.1", esipa_port);
    esipa_client2.set_keep_alive(true);
    package = esipa_client2.Post("/gsma/rsp2/asn1", headers,
                                 std::string(poll.begin(), poll.end()),
                                 "application/x-gsma-rsp-asn1");
    CHECK(package && package->status == 200);
    if (!package)
        return;
    response_tlv = Tlv::parse_all(Bytes(package->body.begin(), package->body.end()));
    // Depending on what is still queued this may be a card-init order; poll
    // until the BF54 contactDefaultSmdp trigger appears.
    for (int i = 0; i < 4 && !response_tlv.find(tag::ProfileDownloadTriggerRequest); i++) {
        httplib::Client drain("127.0.0.1", rest_port); // separate pid per drain
        httplib::Client esipa_drain("127.0.0.1", esipa_port);
        package = esipa_drain.Post("/gsma/rsp2/asn1", headers,
                                   std::string(poll.begin(), poll.end()),
                                   "application/x-gsma-rsp-asn1");
        CHECK(package && package->status == 200);
        response_tlv = Tlv::parse_all(Bytes(package->body.begin(), package->body.end()));
    }
    trigger = response_tlv.get(tag::ProfileDownloadTriggerRequest);
    // contactDefaultSmdp: BF54 { A0 { 81 00 } 82 <tid> }
    download_data = trigger.get(tag::CTX_C0);
    CHECK(download_data.find(tag::CTX_1).has_value());
    eim_tid = trigger.get(tag::CTX_2);
    Tlv error_result = Tlv::make(
        tag::ProfileDownloadTriggerResult,
        std::vector<Tlv>{
            Tlv::make(tag::CTX_2, eim_tid.value),
            Tlv::make(tag::SEQUENCE,
                      std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, 104),
                                       Tlv::make(tag::OCTET_STRING, hex_to_binary("DEAD"))})});
    provide = Tlv::make(tag::ProvideEimPackageResult, std::vector<Tlv>{error_result}).encode();
    // The result arrives via HandleNotificationEsipa (the other legal path):
    // BF3D { BF50 { BF54 ... } } - two levels - answered 204.
    Bytes via_notification =
        Tlv::make(tag::HandleNotificationEsipa,
                  std::vector<Tlv>{Tlv::parse_all(provide)})
            .encode();
    provided = esipa_client2.Post("/gsma/rsp2/asn1", headers,
                                  std::string(via_notification.begin(), via_notification.end()),
                                  "application/x-gsma-rsp-asn1");
    CHECK(provided && provided->status == 204);
    done = rest_client.Get(location);
    CHECK(done && done->status == 200);
    if (done) {
        Json status = Json::parse(done->body);
        CHECK_EQ(status["status"], "done");
        std::string outcome = status["outcome"].dump();
        CHECK(outcome.find("ecallActive") != std::string::npos);
        CHECK(outcome.find("DEAD") != std::string::npos);
    }
}


// The event bus + trace feed the live UI: order state transitions and every
// ESipa message must surface as events and per-order trace rows.
static void test_events_and_trace(int esipa_port, int rest_port)
{
    uint64_t before = events::last_id();

    const std::string eid_hex = "89882119900000000000000000000099";
    httplib::Client rest_client("127.0.0.1", rest_port);
    httplib::Result created = rest_client.Post(
        "/psmo/create/",
        "{\"eidValue\":\"" + eid_hex +
            "\",\"order\":{\"psmo\":[{\"getRAT\":{}}]}}",
        "application/json");
    CHECK(created && created->status == 303);
    std::string location = created->get_header_value("Location");
    std::string resource_id = location.substr(std::string("/psmo/lookup/").size());

    bool gap = false;
    auto batch = events::wait_since(before, 0, gap);
    bool saw_new = false;
    for (const auto &event : batch)
        if (event.kind == "orderState" && event.data["resourceId"] == resource_id &&
            event.data["status"] == "new")
            saw_new = true;
    CHECK(saw_new);

    // Poll once: the ESipa exchange lands in the trace, associated with the
    // order, and surfaces as esipaRx/esipaTx events.
    Bytes eid = hex_to_binary(eid_hex);
    Bytes poll = Tlv::make(tag::GetEimPackageRequest,
                           std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)})
                     .encode();
    httplib::Client esipa_client("127.0.0.1", esipa_port);
    httplib::Headers headers = {{"X-Admin-Protocol", "gsma/rsp/v2.1.0"}};
    httplib::Result package = esipa_client.Post(
        "/gsma/rsp2/asn1", headers, std::string(poll.begin(), poll.end()),
        "application/x-gsma-rsp-asn1");
    CHECK(package && package->status == 200);

    batch = events::wait_since(before, 0, gap);
    int esipa_events = 0;
    for (const auto &event : batch)
        if (event.kind == "esipaRx" || event.kind == "esipaTx")
            esipa_events++;
    CHECK(esipa_events >= 2);

    // Trace rows exist for the device (the GetEimPackage rx precedes the
    // work item, the tx follows it - eid association applies to the latter).
    Json rows = db::trace_query("", eid_hex, 0);
    CHECK(rows.is_array());
    CHECK(!rows.empty());
    // and the whole-trace view includes rx and tx rows
    Json all = db::trace_query("", "", 0);
    int rx = 0, tx = 0;
    for (const Json &row : all) {
        if (row["direction"] == "esipaRx")
            rx++;
        if (row["direction"] == "esipaTx")
            tx++;
    }
    CHECK(rx > 0);
    CHECK(tx > 0);
}

// The operator ASN.1 channel: one DER verb per POST /op/asn1, response is
// the same-tag alternative. Exercises createOrder (DER payload -> internal
// order), getOrder (incl. the stored orderDer), getInfo, pollEvents,
// getTrace and deleteOrder.
static void test_op_channel(int rest_port)
{
    const char *content_type = "application/x-onomondo-eimop-asn1";
    httplib::Client client("127.0.0.1", rest_port);
    auto op_post = [&](const Tlv &request) {
        Bytes encoded = request.encode();
        httplib::Result res = client.Post("/op/asn1",
                                          std::string(encoded.begin(), encoded.end()),
                                          content_type);
        CHECK(res && res->status == 200);
        CHECK(res->get_header_value("Content-Type") == content_type);
        Bytes body(res->body.begin(), res->body.end());
        return Tlv::parse_all(body);
    };

    uint64_t before = events::last_id();
    const std::string eid_hex = "898821199000000000000000000000aa";

    // createOrder: psmo with a single getRAT, submitted as EuiccPackage DER.
    Tlv payload = Tlv::make(tag::CTX_C0, std::vector<Tlv>{Tlv::make(tag::CTX_C6, Bytes{})});
    Tlv create = Tlv::make(tag::CTX_C2,
                           std::vector<Tlv>{Tlv::make_string(tag::CTX_0, "psmo"),
                                            Tlv::make(tag::CTX_1, hex_to_binary(eid_hex)),
                                            payload});
    Tlv created = op_post(create);
    CHECK(created.tag == tag::CTX_C2);
    std::optional<Tlv> rid = created.find(tag::CTX_0);
    CHECK(rid.has_value());
    CHECK(!created.find(tag::CTX_1).has_value()); // no error
    std::string resource_id = rid->as_string();

    // getOrder returns the record with the verbatim order DER.
    Tlv got = op_post(Tlv::make(
        tag::CTX_C1, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, resource_id)}));
    CHECK(got.tag == tag::CTX_C1);
    std::vector<Tlv> records = got.children();
    CHECK(records.size() == 1);
    CHECK(records[0].find(tag::CTX_1)->as_string() == "psmo");
    CHECK(records[0].find(tag::CTX_3)->as_string() == "new");
    CHECK(records[0].find(tag::CTX_5)->value == payload.encode());

    // listOrders (unfiltered) includes it.
    Tlv listed = op_post(Tlv::make(tag::CTX_C0, std::vector<Tlv>{}));
    bool found = false;
    for (const Tlv &record : listed.children())
        if (record.find(tag::CTX_0)->as_string() == resource_id)
            found = true;
    CHECK(found);

    // getInfo carries the configured identity and the BF57/eCO DER blobs.
    Tlv info = op_post(Tlv::make(tag::CTX_C7, std::vector<Tlv>{}));
    CHECK(info.tag == tag::CTX_C7);
    CHECK(info.find(tag::CTX_0)->as_string() == config().eim_id);
    CHECK(info.find(tag::CTX_4).has_value());
    CHECK(info.find(tag::CTX_5).has_value());

    // pollEvents (no wait): the orderState event for the create is there.
    Tlv polled = op_post(Tlv::make(
        tag::CTX_C8,
        std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, static_cast<int64_t>(before)),
                         Tlv::make_integer(tag::CTX_1, 0)}));
    CHECK(polled.tag == tag::CTX_C8);
    CHECK(polled.find(tag::CTX_1)->value == Bytes{0x00}); // no gap
    bool saw_order_event = false;
    for (const Tlv &event : polled.find(tag::CTX_C2)->children()) {
        std::optional<Tlv> event_rid = event.find(tag::CTX_3);
        if (event.find(tag::CTX_2)->as_string() == "orderState" && event_rid &&
            event_rid->as_string() == resource_id)
            saw_order_event = true;
    }
    CHECK(saw_order_event);

    // getTrace: earlier tests produced traffic; the DER records decode.
    Tlv trace = op_post(Tlv::make(tag::CTX_C9, std::vector<Tlv>{}));
    CHECK(trace.tag == tag::CTX_C9);
    CHECK(!trace.children().empty());
    CHECK(trace.children()[0].find(tag::CTX_7).has_value());

    // Unsupported payload alternatives are rejected with an error.
    Tlv bad = op_post(Tlv::make(
        tag::CTX_C2,
        std::vector<Tlv>{Tlv::make_string(tag::CTX_0, "download"),
                         Tlv::make(tag::CTX_1, hex_to_binary(eid_hex)),
                         Tlv::make(tag::CTX_C0, std::vector<Tlv>{Tlv::make(
                                                    tag::CTX_C2, Bytes{})})}));
    CHECK(!bad.find(tag::CTX_0).has_value());
    CHECK(bad.find(tag::CTX_1).has_value()); // contactSmds rejected

    // Custom orders: ipaconfig DER passthrough and euicc parameter ops.
    Tlv ipacfg = op_post(Tlv::make(
        tag::CTX_C2,
        std::vector<Tlv>{
            Tlv::make_string(tag::CTX_0, "ipaconfig"),
            Tlv::make(tag::CTX_1, hex_to_binary(eid_hex)),
            Tlv::make(tag::CTX_C0,
                      std::vector<Tlv>{Tlv::make(tag::CTX_C1, std::vector<Tlv>{})})}));
    CHECK(ipacfg.find(tag::CTX_0).has_value());
    Tlv euicc_order = op_post(Tlv::make(
        tag::CTX_C2,
        std::vector<Tlv>{
            Tlv::make_string(tag::CTX_0, "euicc"),
            Tlv::make(tag::CTX_1, hex_to_binary(eid_hex)),
            Tlv::make(tag::SEQUENCE,
                      std::vector<Tlv>{Tlv::make(tag::CTX_C0, std::vector<Tlv>{}),
                                       Tlv::make_integer(tag::CTX_1, 7)})}));
    CHECK(euicc_order.find(tag::CTX_0).has_value());

    // deleteOrder.
    Tlv deleted = op_post(Tlv::make(
        tag::CTX_C3, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, resource_id)}));
    CHECK(deleted.find(tag::BOOLEAN)->value == Bytes{0xFF});
    Tlv gone = op_post(Tlv::make(
        tag::CTX_C1, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, resource_id)}));
    CHECK(gone.children().empty());
}

// Audit order over the operator channel: the eIM re-runs the card
// initialization of the device known from test_card_initialization, the
// card answers with changed data, and the audit completes with a report of
// the discrepancies - stored on the order and on the device.
static void test_audit_order(int rest_port)
{
    const char *content_type = "application/x-onomondo-eimop-asn1";
    httplib::Client client("127.0.0.1", rest_port);
    auto op_post = [&](const Tlv &request) {
        Bytes encoded = request.encode();
        httplib::Result res = client.Post("/op/asn1",
                                          std::string(encoded.begin(), encoded.end()),
                                          content_type);
        CHECK(res && res->status == 200);
        Bytes body(res->body.begin(), res->body.end());
        return Tlv::parse_all(body);
    };
    auto get_order = [&](const std::string &resource_id) {
        Tlv got = op_post(Tlv::make(
            tag::CTX_C1, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, resource_id)}));
        CHECK(got.children().size() == 1);
        return got.children().at(0);
    };

    uint64_t before = events::last_id();
    // the device populated by test_card_initialization (firmware 147.17.16,
    // one enabled BICS profile)
    const std::string eid_hex = "1032547698BADCFEEFCDAB8967452301";
    Bytes eid = hex_to_binary(eid_hex);

    // createOrder audit with an empty AuditRequest (both steps)
    Tlv created = op_post(Tlv::make(
        tag::CTX_C2, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, "audit"),
                                      Tlv::make(tag::CTX_1, eid),
                                      Tlv::make(tag::SEQUENCE, std::vector<Tlv>{})}));
    CHECK(!created.find(tag::CTX_1).has_value());
    std::optional<Tlv> rid = created.find(tag::CTX_0);
    CHECK(rid.has_value());
    if (!rid)
        return;
    std::string audit_id = rid->as_string();

    // the fresh audit is pending with two steps that are not started
    Tlv record = get_order(audit_id);
    CHECK_EQ(record.get(tag::CTX_1).as_string(), "audit");
    CHECK_EQ(record.get(tag::CTX_3).as_string(), "new");
    CHECK(!record.find(tag::CTX_9).has_value()); // the audit is nobody's step
    Tlv report = record.get(tag::CTX_C8);
    CHECK_EQ(report.get(tag::CTX_2).as_string(), "pending");
    CHECK_EQ(report.get(tag::CTX_C5).children().size(), static_cast<size_t>(2));
    CHECK_EQ(report.get(tag::CTX_C5).children().at(0).get(tag::CTX_0).as_string(), "edr");
    CHECK_EQ(report.get(tag::CTX_C5).children().at(0).get(tag::CTX_2).as_string(), "new");
    // the step orders carry the audit id
    Tlv step = get_order(report.get(tag::CTX_C5).children().at(0).get(tag::CTX_1).as_string());
    CHECK_EQ(step.get(tag::CTX_1).as_string(), "edr");
    CHECK_EQ(step.get(tag::CTX_9).as_string(), audit_id);
    // listOrders filtered by the audit facility lists it
    Tlv listed = op_post(Tlv::make(
        tag::CTX_C0, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, "audit")}));
    bool found = false;
    for (const Tlv &entry : listed.children())
        if (entry.get(tag::CTX_0).as_string() == audit_id)
            found = true;
    CHECK(found);

    // the card polls: the first step (eUICC data request) is delivered
    Tlv request =
        Tlv::make(tag::GetEimPackageRequest, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)});
    esipa::HandlerResult r1 = esipa::handle_asn1("audit-pid", request);
    Tlv resp1 = Tlv::parse_all(r1.response);
    Tlv edr = resp1.get(tag::IpaEuiccDataRequest);
    CHECK_EQ(binary_to_hex(edr.get(tag::APP_TAG_LIST).value), "BF22A888A9A5A6");
    CHECK_EQ(get_order(audit_id).get(tag::CTX_3).as_string(), "work");

    // the card reports a newer firmware and less free memory (IMEI unchanged)
    Bytes resources = encode_tlvs(std::vector<Tlv>{
        Tlv::make_integer(tag::CTX_1, 12),
        Tlv::make_integer(tag::CTX_2, 140000),
        Tlv::make_integer(tag::CTX_3, 6249),
    });
    Tlv iot_info = Tlv::make(0xB4, std::vector<Tlv>{Tlv::make(
        tag::CTX_C0, std::vector<Tlv>{Tlv::make(tag::OCTET_STRING, hex_to_binary("010200"))})});
    Tlv euicc_info2 = Tlv::make(tag::EUICCInfo2,
                                std::vector<Tlv>{
                                    Tlv::make(tag::CTX_3, hex_to_binary("931111")), // 147.17.17
                                    Tlv::make(tag::CTX_4, resources),
                                    iot_info,
                                });
    Tlv ipa_capabilities = Tlv::make(tag::CTX_C8,
                                     std::vector<Tlv>{
                                         Tlv::make(tag::CTX_0, hex_to_binary("0040")),
                                         Tlv::make(tag::CTX_1, hex_to_binary("0080")),
                                     });
    Tlv device_info = Tlv::make(tag::CTX_C9,
                                std::vector<Tlv>{
                                    Tlv::make(tag::CTX_0, hex_to_binary("35923271")),
                                    Tlv::make(tag::CTX_2, hex_to_binary("53292317003676F0")),
                                });
    Tlv ipa_euicc_data =
        Tlv::make(tag::CTX_C0, std::vector<Tlv>{euicc_info2, ipa_capabilities, device_info});
    Tlv data_response = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::IpaEuiccDataResponse, std::vector<Tlv>{ipa_euicc_data})});
    esipa::HandlerResult r2 = esipa::handle_asn1("audit-pid", data_response);
    CHECK_EQ(binary_to_hex(r2.response), "BF50023000");
    // still running: the profiles step is pending
    CHECK_EQ(get_order(audit_id).get(tag::CTX_3).as_string(), "work");

    // the card polls again: the listProfileInfo step
    esipa::HandlerResult r3 = esipa::handle_asn1("audit-pid", request);
    Tlv package_signed =
        Tlv::parse_all(r3.response).get(tag::EuiccPackageRequest).get(tag::SEQUENCE);
    CHECK_EQ(package_signed.get(tag::CTX_C0).children().at(0).tag, tag::ProfileInfoListRequest);

    // the BICS profile is now disabled and a second profile appeared
    Tlv profile1 = Tlv::make(tag::ProfileInfo,
                             std::vector<Tlv>{
                                 Tlv::make(tag::APP_ICCID, hex_to_binary("8932042000011444702F")),
                                 Tlv::make_integer(tag::ProfileState, 0),
                                 Tlv::make_string(0x91, "BICS"),
                                 Tlv::make_integer(0x95, 2),
                             });
    Tlv profile2 = Tlv::make(tag::ProfileInfo,
                             std::vector<Tlv>{
                                 Tlv::make(tag::APP_ICCID, hex_to_binary("8944000000000000001F")),
                                 Tlv::make_integer(tag::ProfileState, 1),
                                 Tlv::make_string(0x91, "Onomondo"),
                                 Tlv::make_integer(0x95, 2),
                             });
    Tlv list_result = Tlv::make(
        tag::ProfileInfoListResponse,
        std::vector<Tlv>{Tlv::make(tag::CTX_C0, std::vector<Tlv>{profile1, profile2})});
    Tlv result_data = Tlv::make(tag::SEQUENCE,
                                std::vector<Tlv>{
                                    Tlv::make_string(tag::CTX_0, config().eim_id),
                                    package_signed.get(tag::CTX_1), // counterValue
                                    package_signed.get(tag::CTX_2), // transactionId
                                    // seqNumber 2: the card-init result used 1
                                    Tlv::make_integer(tag::CTX_3, 2),
                                    Tlv::make(tag::SEQUENCE, std::vector<Tlv>{list_result}),
                                });
    Tlv result_signed = Tlv::make(tag::CTX_C0,
                                  std::vector<Tlv>{
                                      result_data,
                                      Tlv::make(tag::APP_SIGNATURE, hex_to_binary("00")),
                                  });
    esipa::handle_asn1("audit-pid", Tlv::make(tag::ProvideEimPackageResult,
                                              std::vector<Tlv>{Tlv::make(
                                                  tag::EuiccPackageResult,
                                                  std::vector<Tlv>{result_signed})}));

    // the audit is done: complete, with the discrepancies reported
    record = get_order(audit_id);
    CHECK_EQ(record.get(tag::CTX_3).as_string(), "done");
    CHECK_EQ(record.get(tag::CTX_C7).get(tag::CTX_0).as_integer(), 1); // success
    report = record.get(tag::CTX_C8);
    CHECK_EQ(report.get(tag::CTX_2).as_string(), "complete");
    CHECK(report.find(tag::CTX_1).has_value()); // finishedAt
    int64_t discrepancies = report.get(tag::CTX_3).as_integer();
    CHECK(discrepancies >= 4);
    CHECK(report.get(tag::CTX_4).as_integer() > discrepancies); // unchanged fields too
    std::vector<Tlv> steps = report.get(tag::CTX_C5).children();
    CHECK_EQ(steps.size(), static_cast<size_t>(2));
    for (const Tlv &step : steps) {
        CHECK_EQ(step.get(tag::CTX_2).as_string(), "done");
        CHECK_EQ(step.get(tag::CTX_3).as_integer(), 1);
    }
    std::string version_kind, imei_kind, state_before, state_after, added_after;
    for (const Tlv &entry : report.get(tag::CTX_C6).children()) {
        std::string field = entry.get(tag::CTX_0).as_string();
        int64_t kind = entry.get(tag::CTX_1).as_integer();
        if (field == "card.cardVersion") {
            version_kind = kind == 1 ? "changed" : "?";
            CHECK_EQ(entry.get(tag::CTX_2).as_string(), "147.17.16");
            CHECK_EQ(entry.get(tag::CTX_3).as_string(), "147.17.17");
            CHECK_EQ(entry.get(tag::CTX_4).as_string(), "edr");
        } else if (field == "card.imei") {
            imei_kind = kind == 0 ? "unchanged" : "?";
        } else if (field == "profile[8932042000011444702F].profileState") {
            CHECK_EQ(kind, 1);
            state_before = entry.get(tag::CTX_2).as_string();
            state_after = entry.get(tag::CTX_3).as_string();
        } else if (field == "profile[8944000000000000001F]") {
            CHECK_EQ(kind, 2); // added
            added_after = entry.get(tag::CTX_3).as_string();
        }
    }
    CHECK_EQ(version_kind, "changed");
    CHECK_EQ(imei_kind, "unchanged");
    CHECK_EQ(state_before, "enabled");
    CHECK_EQ(state_after, "disabled");
    CHECK_EQ(added_after, "Onomondo · enabled");

    // the device page data shows the new values ...
    std::optional<db::DeviceRow> device = db::device_get(eid_hex);
    CHECK(device.has_value());
    if (device) {
        CHECK_EQ(device->info.value("cardVersion", ""), "147.17.17");
        CHECK_EQ(device->profiles.size(), static_cast<size_t>(2));
    }
    // ... and getDevice carries the last audit with its entries
    Tlv got_device = op_post(Tlv::make(
        tag::CTX_C5, std::vector<Tlv>{Tlv::make(tag::CTX_0, eid)}));
    CHECK(got_device.children().size() == 1);
    if (got_device.children().size() == 1) {
        Tlv last_audit = got_device.children().at(0).get(tag::CTX_C9);
        CHECK_EQ(last_audit.get(tag::CTX_0).as_string(), audit_id);
        Tlv device_report = last_audit.get(tag::CTX_C1);
        CHECK_EQ(device_report.get(tag::CTX_3).as_integer(), discrepancies);
        CHECK(device_report.find(tag::CTX_C6).has_value());
    }
    // listDevices carries the summary only
    Tlv devices = op_post(Tlv::make(tag::CTX_C4, std::vector<Tlv>{}));
    bool summary_seen = false;
    for (const Tlv &entry : devices.children()) {
        if (binary_to_hex(entry.get(tag::CTX_0).value) != eid_hex)
            continue;
        Tlv last_audit = entry.get(tag::CTX_C9);
        Tlv summary = last_audit.get(tag::CTX_C1);
        CHECK_EQ(summary.get(tag::CTX_2).as_string(), "complete");
        CHECK(!summary.find(tag::CTX_C6).has_value());
        summary_seen = true;
    }
    CHECK(summary_seen);

    // the audit completion surfaced as an orderState event
    Tlv polled = op_post(Tlv::make(
        tag::CTX_C8,
        std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, static_cast<int64_t>(before)),
                         Tlv::make_integer(tag::CTX_1, 0)}));
    bool saw_done = false;
    for (const Tlv &event : polled.get(tag::CTX_C2).children()) {
        std::optional<Tlv> event_rid = event.find(tag::CTX_3);
        std::optional<Tlv> status = event.find(tag::CTX_6);
        if (event_rid && event_rid->as_string() == audit_id && status &&
            status->as_string() == "done")
            saw_done = true;
    }
    CHECK(saw_done);

    // a malformed AuditRequest is rejected
    Tlv bad = op_post(Tlv::make(
        tag::CTX_C2, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, "audit"),
                                      Tlv::make(tag::CTX_1, eid),
                                      Tlv::make(tag::CTX_C0, std::vector<Tlv>{})}));
    CHECK(!bad.find(tag::CTX_0).has_value());
    CHECK(bad.find(tag::CTX_1).has_value());

    // deleting the audit order removes it (its steps are done already)
    Tlv deleted = op_post(Tlv::make(
        tag::CTX_C3, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, audit_id)}));
    CHECK(deleted.get(tag::BOOLEAN).value == Bytes{0xFF});
}

int main()
{
    Config cfg;
    cfg.db_path = "build/test_eim.db";
    cfg.esipa_ssl_disable = true;
    cfg.es9p_ssl_disable = true;
    cfg.esipa_port = 0; // pick a free port
    cfg.rest_port = 0;
    cfg.rest_json_enable = true; // legacy JSON API still covered until removal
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

    test_card_initialization();
    test_eim_info_endpoint(esipa_port);
    test_esipa_rejects_missing_protocol(esipa_port);
    test_eid_validation_and_compact_degrade(esipa_port, rest_port);
    test_psmo_end_to_end(esipa_port, rest_port);
    test_download_flow(esipa_port, rest_port);
    test_direct_download(esipa_port, rest_port);
    test_events_and_trace(esipa_port, rest_port);
    test_op_channel(rest_port);
    test_audit_order(rest_port);

    esipa_server.stop();
    rest_server.stop();
    esipa_thread.join();
    rest_thread.join();
    db::shutdown();
    return test_result("test_eim");
}
