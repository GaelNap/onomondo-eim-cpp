// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "test_common.hpp"

#include "config.hpp"
#include "db.hpp"
#include "esipa_tags.hpp"
#include "rest_utils.hpp"

using namespace eim;
using Json = nlohmann::json;

static const char *EID_HEX = "89882119900000000000000000000005";

static void test_psmo_order()
{
    // NB: listProfileInfo before the state-changing PSMOs - a package with
    // listProfileInfo after enable/disable/delete is rejected at build time
    // (SGP.32 2.11.1.1.3, tested below).
    Json order = Json::parse(R"({"psmo": [
        {"listProfileInfo": {"searchCriteria": {"iccid": "989444999999990920F3"},
                             "tagList": "5A9F70"}},
        {"getRAT": {}},
        {"configureAutoEnable": {"autoEnableFlag": true, "smdpAddress": "smdp.example.com"}},
        {"enable": {"iccid": "989444999999990920F3", "rollback": false}},
        {"disable": {"iccid": "989444999999990920F3"}},
        {"delete": {"iccid": "989444999999990920F3"}}
    ]})");
    Bytes eid = hex_to_binary(EID_HEX);
    Bytes transaction_id = hex_to_binary("00112233445566778899AABBCCDDEEFF");
    std::optional<Tlv> package = rest_utils::psmo_order_to_euiccPackageSigned(order, eid,
                                                                              transaction_id);
    CHECK(package.has_value());
    CHECK_EQ(package->tag, tag::SEQUENCE);
    // eimId [0]
    CHECK_EQ(package->get(tag::CTX_0).as_string(), config().eim_id);
    // eidValue '5A'
    CHECK_EQ(binary_to_hex(package->get(tag::APP_ICCID).value), EID_HEX);
    // counterValue [1] was ticked from the configured start value
    CHECK(package->get(tag::CTX_1).as_integer() > config().counter_value);
    // transactionId [2]
    CHECK_EQ(binary_to_hex(package->get(tag::CTX_2).value), "00112233445566778899AABBCCDDEEFF");
    // euiccPackage: psmoList [A0] with 6 entries
    Tlv psmo_list = package->get(tag::CTX_C0);
    std::vector<Tlv> psmos = psmo_list.children();
    CHECK_EQ(psmos.size(), static_cast<size_t>(6));
    // listProfileInfo [45]: searchCriteria [0] with iccid alternative + tagList '5C'
    CHECK_EQ(binary_to_hex(psmos[0].encode()), "BF2D13A00C5A0A989444999999990920F35C035A9F70");
    // getRAT [6]: empty
    CHECK_EQ(binary_to_hex(psmos[1].encode()), "A600");
    // configureAutoEnable/configureImmediateEnable [7]: flag [0] NULL + address [2]
    CHECK_EQ(binary_to_hex(psmos[2].encode()),
             "A71480008210736D64702E6578616D706C652E636F6D");
    // enable [3] without rollback: only the iccid child
    CHECK_EQ(binary_to_hex(psmos[3].encode()), "A30C5A0A989444999999990920F3");
    CHECK_EQ(psmos[4].tag, tag::CTX_C4);
    CHECK_EQ(psmos[5].tag, tag::CTX_C5);

    // 2.11.1.1.3 ordering constraints are enforced at build time:
    Json bad_order = Json::parse(R"({"psmo": [
        {"delete": {"iccid": "989444999999990920F3"}},
        {"listProfileInfo": {}}
    ]})");
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(bad_order, eid, transaction_id));
    bad_order = Json::parse(R"({"psmo": [
        {"enable": {"iccid": "989444999999990920F3", "rollback": false}},
        {"enable": {"iccid": "989444999999990921F3", "rollback": false}}
    ]})");
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(bad_order, eid, transaction_id));
    bad_order = Json::parse(R"({"psmo": [
        {"enable": {"iccid": "989444999999990920F3", "rollback": true}},
        {"delete": {"iccid": "989444999999990921F3"}}
    ]})");
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(bad_order, eid, transaction_id));

    // v1.2 additions: setDefaultDpAddress (BF65 { 80 <utf8> }, cross-checked
    // against the compiled official module) and the configureImmediateEnable
    // rename (same tags as configureAutoEnable).
    Json v12_order = Json::parse(R"({"psmo": [
        {"setDefaultDpAddress": {"defaultDpAddress": "dp.x"}},
        {"configureImmediateEnable": {"immediateEnableFlag": true}}
    ]})");
    std::optional<Tlv> v12 =
        rest_utils::psmo_order_to_euiccPackageSigned(v12_order, eid, transaction_id);
    CHECK(v12.has_value());
    if (v12) {
        std::vector<Tlv> entries = v12->get(tag::CTX_C0).children();
        CHECK_EQ(binary_to_hex(entries.at(0).encode()), "BF6506800464702E78");
        CHECK_EQ(binary_to_hex(entries.at(1).encode()), "A7028000");
    }

    // enable with rollback carries the rollbackFlag NULL
    Json rollback_order = Json::parse(
        R"({"psmo": [{"enable": {"iccid": "989444999999990920F3", "rollback": true}}]})");
    package = rest_utils::psmo_order_to_euiccPackageSigned(rollback_order, eid, transaction_id);
    CHECK(package.has_value());
    Tlv enable = package->get(tag::CTX_C0).children().at(0);
    CHECK_EQ(binary_to_hex(enable.encode()), "A30E5A0A989444999999990920F30500");

    // v1.2 fallback attribute PSMOs
    Json fallback_order = Json::parse(R"({"psmo": [
        {"setFallbackAttribute": {"iccid": "989444999999990920F3"}},
        {"unsetFallbackAttribute": {}}
    ]})");
    package = rest_utils::psmo_order_to_euiccPackageSigned(fallback_order, eid, transaction_id);
    CHECK(package.has_value());
    std::vector<Tlv> fallback_psmos = package->get(tag::CTX_C0).children();
    CHECK_EQ(binary_to_hex(fallback_psmos.at(0).encode()), "A80C5A0A989444999999990920F3");
    CHECK_EQ(binary_to_hex(fallback_psmos.at(1).encode()), "A900");

    // ...and their result codes
    Tlv fallback_results = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                        Tlv::make_integer(0x8D, 0),
                                                        Tlv::make_integer(0x8E, 3),
                                                    });
    Tlv fallback_signed = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                       Tlv::make_string(tag::CTX_0, "eIM"),
                                                       Tlv::make_integer(tag::CTX_1, 2),
                                                       Tlv::make_integer(tag::CTX_3, 1),
                                                       fallback_results,
                                                   });
    CHECK_EQ(rest_utils::euiccPackageResultDataSigned_to_outcome(fallback_signed).dump(),
             R"([{"setFallbackAttributeResult":"ok"},{"unsetFallbackAttributeResult":"fallbackProfileEnabled"}])");

    // malformed orders are rejected
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(Json::parse(R"({"psmo": [{"bad": {}}]})"),
                                                        eid, transaction_id)
               .has_value());
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(
               Json::parse(R"({"psmo": [{"setFallbackAttribute": {}}]})"), eid, transaction_id)
               .has_value());
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(
               Json::parse(R"({"psmo": [{"enable": {"iccid": "9894"}}]})"), eid, transaction_id)
               .has_value());
    CHECK(!rest_utils::psmo_order_to_euiccPackageSigned(Json::parse(R"({"eco": []})"), eid,
                                                        transaction_id)
               .has_value());
}

static void test_eco_order()
{
    Bytes eid = hex_to_binary(EID_HEX);
    Bytes transaction_id = hex_to_binary("A0A1A2A3");
    // A minimal EimConfigurationData: SEQUENCE { eimId [0] "eIM" }
    Json order = Json::parse(R"({"eco": [
        {"addEim": {"eimConfigurationData": "3005800365494D"}},
        {"deleteEim": {"eimId": "otherEim"}},
        {"updateEim": {"eimConfigurationData": "3005800365494D"}},
        {"listEim": {}}
    ]})");
    std::optional<Tlv> package = rest_utils::eco_order_to_euiccPackageSigned(order, eid,
                                                                             transaction_id);
    CHECK(package.has_value());
    Tlv eco_list = package->get(tag::CTX_C1);
    std::vector<Tlv> ecos = eco_list.children();
    CHECK_EQ(ecos.size(), static_cast<size_t>(4));
    // addEim [8]: the EimConfigurationData SEQUENCE implicitly re-tagged
    CHECK_EQ(binary_to_hex(ecos[0].encode()), "A805800365494D");
    CHECK_EQ(binary_to_hex(ecos[1].encode()), "A90A80086F7468657245696D");
    CHECK_EQ(binary_to_hex(ecos[2].encode()), "AA05800365494D");
    CHECK_EQ(binary_to_hex(ecos[3].encode()), "AB00");
}

// Register eIM / Update eIM with structured EimConfigurationData members
// (the format submitted by the web UI form).
static void test_structured_eco_order()
{
    Bytes eid = hex_to_binary(EID_HEX);
    Bytes transaction_id = hex_to_binary("A0A1A2A3");
    // minimal fake SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID 1.2 },
    // BIT STRING }
    const std::string spki_hex = "3009300306012A030200FF";
    // eimIdType oid + eimFqdn: with a non-fqdn id type the eimFqdn SHALL be
    // provided (2.11.1.1.1) - and with eimIdType fqdn it SHALL NOT (tested
    // below). Mirrors the demo identity (an OID-typed eimId).
    Json order = Json::parse(R"({"eco": [{"addEim": {
        "eimId": "1.3.6.1.4.1.3.66666.1.800.10",
        "eimFqdn": "eim.example.com",
        "eimIdType": "oid",
        "counterValue": 0,
        "associationToken": -1,
        "eimPublicKey": ")" + spki_hex + R"(",
        "eimSupportedProtocols": ["eimRetrieveHttps", "eimInjectHttps"],
        "euiccCiPKId": "F54172BDF98A95D65CBEB88A38A1C11D800A85C3",
        "indirectProfileDownload": true
    }}]})");
    std::optional<Tlv> package = rest_utils::eco_order_to_euiccPackageSigned(order, eid,
                                                                             transaction_id);
    CHECK(package.has_value());
    Tlv eco = package->get(tag::CTX_C1).children().at(0);
    CHECK_EQ(eco.tag, tag::CTX_C8); // addEim
    Tlv cfg(tag::SEQUENCE, eco.value);
    CHECK_EQ(cfg.get(tag::CTX_0).as_string(), "1.3.6.1.4.1.3.66666.1.800.10");
    CHECK_EQ(cfg.get(tag::CTX_1).as_string(), "eim.example.com");
    CHECK_EQ(cfg.get(tag::CTX_2).as_integer(), 1);  // eimIdTypeOid

    // 2.11.1.1.1 / 3.4.2 field rules are enforced at build time: eimFqdn
    // with eimIdType fqdn is redundant and rejected...
    Json bad_eco = Json::parse(R"({"eco": [{"addEim": {
        "eimId": "eim.example.com", "eimFqdn": "eim.example.com",
        "eimIdType": "fqdn", "counterValue": 0,
        "eimPublicKey": ")" + spki_hex + R"("}}]})");
    CHECK(!rest_utils::eco_order_to_euiccPackageSigned(bad_eco, eid, transaction_id));
    // ...an addEim without key material is rejected...
    bad_eco = Json::parse(R"({"eco": [{"addEim": {
        "eimId": "x", "eimFqdn": "eim.example.com", "counterValue": 0}}]})");
    CHECK(!rest_utils::eco_order_to_euiccPackageSigned(bad_eco, eid, transaction_id));
    // ...and an updateEim SHALL NOT carry an associationToken.
    bad_eco = Json::parse(R"({"eco": [{"updateEim": {
        "eimId": "x", "eimFqdn": "eim.example.com", "counterValue": 1,
        "associationToken": 5}}]})");
    CHECK(!rest_utils::eco_order_to_euiccPackageSigned(bad_eco, eid, transaction_id));
    CHECK_EQ(cfg.get(tag::CTX_3).as_integer(), 0);  // counterValue
    CHECK_EQ(cfg.get(tag::CTX_4).as_integer(), -1); // associationToken
    // eimPublicKeyData [5]: explicit wrapper around eimPublicKey [0]
    CHECK_EQ(binary_to_hex(cfg.get(tag::CTX_C5).encode()), "A50BA009300306012A030200FF");
    // eimSupportedProtocol [7]: bits 0 (retrieveHttps) and 2 (injectHttps)
    CHECK_EQ(binary_to_hex(cfg.get(tag::CTX_7).encode()), "870205A0");
    CHECK_EQ(binary_to_hex(cfg.get(tag::CTX_8).value),
             "F54172BDF98A95D65CBEB88A38A1C11D800A85C3");
    CHECK(cfg.find(tag::CTX_9).has_value()); // indirectProfileDownload NULL

    // a PEM certificate lands in the eimCertificate [1] alternative
    const std::string cert_hex = "300E300306012A300306012A030200FF";
    std::string pem = "-----BEGIN CERTIFICATE-----\n" +
                      base64_encode(hex_to_binary(cert_hex)) +
                      "\n-----END CERTIFICATE-----\n";
    Json pem_order = Json{{"eco", Json::array({Json{{"updateEim",
        Json{{"eimId", "myEim"}, {"tlsCertificate", pem}}}}})}};
    package = rest_utils::eco_order_to_euiccPackageSigned(pem_order, eid, transaction_id);
    CHECK(package.has_value());
    Tlv update = package->get(tag::CTX_C1).children().at(0);
    CHECK_EQ(update.tag, tag::CTX_C10); // updateEim
    Tlv tls = Tlv(tag::SEQUENCE, update.value).get(tag::CTX_C6);
    CHECK_EQ(binary_to_hex(tls.encode()), "A610A10E300306012A300306012A030200FF");

    // malformed structured orders are rejected
    CHECK(!rest_utils::eco_order_to_euiccPackageSigned(
               Json::parse(R"({"eco": [{"addEim": {"eimFqdn": "no.eim.id"}}]})"), eid,
               transaction_id)
               .has_value());
    CHECK(!rest_utils::eco_order_to_euiccPackageSigned(
               Json::parse(R"({"eco": [{"addEim": {"eimId": "x", "eimIdType": "bad"}}]})"), eid,
               transaction_id)
               .has_value());
    CHECK(!rest_utils::eco_order_to_euiccPackageSigned(
               Json::parse(
                   R"({"eco": [{"addEim": {"eimId": "x", "eimSupportedProtocols": ["bad"]}}]})"),
               eid, transaction_id)
               .has_value());
}

static void test_edr_order()
{
    Json order = Json::parse(R"({"edr": {"tagList": "BF20BF22"}})");
    std::optional<Tlv> request = rest_utils::edr_order_to_ipaEuiccDataRequest(order);
    CHECK(request.has_value());
    CHECK_EQ(binary_to_hex(request->encode()), "BF52065C04BF20BF22");
    CHECK(!rest_utils::edr_order_to_ipaEuiccDataRequest(Json::parse(R"({"edr": {}})")).has_value());

    // with the optional euiccCiPKId (SubjectKeyIdentifier, native '04' tag)
    Json pkid_order = Json::parse(R"({"edr": {"tagList": "BF22",
        "euiccCiPKId": "F54172BDF98A95D65CBEB88A38A1C11D800A85C3"}})");
    request = rest_utils::edr_order_to_ipaEuiccDataRequest(pkid_order);
    CHECK(request.has_value());
    CHECK_EQ(binary_to_hex(request->encode()),
             "BF521A5C02BF220414F54172BDF98A95D65CBEB88A38A1C11D800A85C3");
    CHECK(!rest_utils::edr_order_to_ipaEuiccDataRequest(
               Json::parse(R"({"edr": {"tagList": "BF22", "euiccCiPKId": "XY"}})"))
               .has_value());
    CHECK(!rest_utils::edr_order_to_ipaEuiccDataRequest(
               Json::parse(R"({"edr": {"tagList": "BF22", "bogus": 1}})"))
               .has_value());
}

// Custom IPAe applet configuration orders (ipaconfig facility).
static void test_ipaconfig_order()
{
    Bytes eid = hex_to_binary(EID_HEX);
    Bytes transaction_id = hex_to_binary("00112233445566778899AABBCCDDEEFF");
    Json order = Json::parse(R"({"ipaconfig": [
        {"writeDefaultProfileConfig": {
            "pollingConfig": {
                "pollingAtPowerOn": true, "pollingAtMCCChange": false,
                "pollingAtDeviceTrigViaApdu": true,
                "regularPollingPeriod": 24, "pollingAfterPowerOnCount": 3
            },
            "resilienceConfig": {
                "triggerFallbackUnreachableEim": true,
                "fallbackMechanismType": "roundRobin",
                "ignoreNSEDuringMonitoring": 5,
                "fallbackAfterStatusCount": 10
            }
        }}
    ]})");
    std::optional<Tlv> request =
        rest_utils::ipaconfig_order_to_ipaConfigRequestSigned(order, eid, transaction_id);
    CHECK(request.has_value());
    CHECK_EQ(request->tag, tag::SEQUENCE);
    CHECK_EQ(request->get(tag::CTX_0).as_string(), config().eim_id);
    CHECK_EQ(binary_to_hex(request->get(tag::APP_ICCID).value), EID_HEX);
    CHECK_EQ(binary_to_hex(request->get(tag::CTX_2).value),
             "00112233445566778899AABBCCDDEEFF");

    // writeOperationList [1] with a single writeDefaultProfileConfig [4]
    std::vector<Tlv> operations = request->get(tag::CTX_C1).children();
    CHECK_EQ(operations.size(), static_cast<size_t>(1));
    CHECK_EQ(operations[0].tag, tag::CTX_C4);
    // pollingConfig [0]: pollingType 'F0' flags + 'D1'/'D5' counters
    Tlv polling = operations[0].get(tag::CTX_C0);
    Tlv polling_type = polling.get(0xF0);
    CHECK_EQ(binary_to_hex(polling_type.get(tag::CTX_1).value), "FF"); // pollingAtPowerOn
    CHECK_EQ(binary_to_hex(polling_type.get(tag::CTX_2).value), "00"); // pollingAtMCCChange
    CHECK_EQ(binary_to_hex(polling_type.get(tag::CTX_7).value), "FF"); // deviceTrigViaApdu
    CHECK_EQ(binary_to_hex(polling.get(0xD1).value), "0018"); // regularPollingPeriod 24
    CHECK_EQ(binary_to_hex(polling.get(0xD5).value), "0003"); // pollingAfterPowerOnCount
    // resilienceConfig [1]: 'D8' counter + ResilienceBehavior 'FA'
    Tlv resilience = operations[0].get(tag::CTX_C1);
    CHECK_EQ(binary_to_hex(resilience.get(0xD8).value), "000A");
    Tlv behavior = resilience.get(0xFA);
    CHECK_EQ(binary_to_hex(behavior.get(tag::CTX_1).value), "FF"); // triggerFallback
    CHECK_EQ(binary_to_hex(behavior.get(tag::CTX_3).value), "01"); // roundRobin
    CHECK_EQ(binary_to_hex(behavior.get(tag::CTX_4).value), "05"); // ignoreNSE

    // read operations travel in the readOperationList [0]
    Json read_order = Json::parse(
        R"({"ipaconfig": [{"readIpaConfig": {}}, {"readDefaultProfileConfig": {}}]})");
    request = rest_utils::ipaconfig_order_to_ipaConfigRequestSigned(read_order, eid,
                                                                    transaction_id);
    CHECK(request.has_value());
    std::vector<Tlv> read_operations = request->get(tag::CTX_C0).children();
    CHECK_EQ(read_operations.size(), static_cast<size_t>(2));
    CHECK_EQ(binary_to_hex(read_operations[0].encode()), "A100");
    CHECK_EQ(binary_to_hex(read_operations[1].encode()), "A300");

    // read and write operations cannot be mixed in one request
    CHECK(!rest_utils::ipaconfig_order_to_ipaConfigRequestSigned(
               Json::parse(R"({"ipaconfig": [{"readIpaConfig": {}},
                               {"writeIpaConfig": {"connectionRetries": 3}}]})"),
               eid, transaction_id)
               .has_value());
    CHECK(!rest_utils::ipaconfig_order_to_ipaConfigRequestSigned(
               Json::parse(R"({"ipaconfig": [{"bogus": {}}]})"), eid, transaction_id)
               .has_value());

    // IpaConfigResult: success with a writeDefaultProfileConfigResult
    // carrying the merged configuration
    Tlv merged_type = Tlv::make(0xF0, std::vector<Tlv>{Tlv(tag::CTX_1, Bytes{0xFF})});
    Tlv merged_polling = Tlv::make(tag::CTX_C0,
                                   std::vector<Tlv>{merged_type, Tlv(0xD5, Bytes{0x00, 0x03})});
    Tlv merged_data = Tlv::make(tag::CTX_C0, std::vector<Tlv>{merged_polling});
    Tlv result_data = Tlv::make(tag::CTX_C4, std::vector<Tlv>{merged_data});
    Tlv result_list = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{result_data});
    Tlv success = Tlv::make(tag::CTX_C0,
                            std::vector<Tlv>{Tlv(tag::CTX_0, transaction_id), result_list});
    Tlv result = Tlv::make(tag::IpaConfigResult, std::vector<Tlv>{success});
    CHECK_EQ(rest_utils::transactionId_from_ipaConfigResult(result),
             "00112233445566778899AABBCCDDEEFF");
    CHECK_EQ(rest_utils::ipaConfigResult_to_outcome(result).dump(),
             R"([{"writeDefaultProfileConfigResult":{"config":{"pollingConfig":{"pollingAfterPowerOnCount":3,"pollingAtPowerOn":true}},"result":"ok"}}])");

    // ...and an error result
    Tlv error = Tlv::make(
        tag::IpaConfigResult,
        std::vector<Tlv>{Tlv::make(tag::CTX_C1,
                                   std::vector<Tlv>{Tlv::make_integer(tag::INTEGER, 2)})});
    CHECK_EQ(rest_utils::transactionId_from_ipaConfigResult(error), "");
    CHECK_EQ(rest_utils::ipaConfigResult_to_outcome(error).dump(),
             R"([{"ipaConfigError":"eimSignatureInvalid"}])");
}

static void test_outcomes()
{
    // EuiccPackageResultDataSigned ::= SEQUENCE { eimId [0], counterValue
    // [1], transactionId [2], seqNumber [3], euiccResult SEQUENCE OF ... }
    // with euiccResult = [ enableResult ok, deleteEimResult eimNotFound,
    // processingTerminated interruption ]
    Tlv euicc_result = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                    Tlv::make_integer(tag::CTX_3, 0),
                                                    Tlv::make_integer(tag::CTX_9, 1),
                                                    Tlv::make_integer(tag::INTEGER, 3),
                                                });
    Tlv data_signed = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                   Tlv::make_string(tag::CTX_0, "eIM"),
                                                   Tlv::make_integer(tag::CTX_1, 2),
                                                   Tlv::make_integer(tag::CTX_3, 1),
                                                   euicc_result,
                                               });
    Json outcome = rest_utils::euiccPackageResultDataSigned_to_outcome(data_signed);
    CHECK_EQ(outcome.dump(),
             R"([{"enableResult":"ok"},{"deleteEimResult":"eimNotFound"},{"processingTerminated":"interruption"}])");

    // ProfileInstallationResult with successResult
    Tlv metadata = Tlv::make(tag::NotificationMetadata,
                             std::vector<Tlv>{
                                 Tlv::make_integer(tag::CTX_0, 1),
                                 Tlv::make(tag::CTX_1, hex_to_binary("0520")),
                                 Tlv::make_string(tag::UTF8STRING, "smdp.example.com"),
                                 Tlv::make(tag::APP_ICCID, hex_to_binary("989444999999990920F3")),
                             });
    Tlv success = Tlv::make(tag::CTX_C0, std::vector<Tlv>{});
    Tlv final_result = Tlv::make(tag::CTX_C2, std::vector<Tlv>{success});
    Tlv result_data = Tlv::make(tag::ProfileInstallationResultData,
                                std::vector<Tlv>{
                                    Tlv::make(tag::CTX_0, hex_to_binary("A1A2A3")),
                                    metadata,
                                    Tlv::make_oid(tag::OID, "1.2.3.4"),
                                    final_result,
                                });
    Tlv pir = Tlv::make(tag::ProfileInstallationResult,
                        std::vector<Tlv>{result_data,
                                         Tlv::make(tag::APP_SIGNATURE, hex_to_binary("00"))});
    Json pir_outcome = rest_utils::profileInstallationResult_to_outcome(pir);
    CHECK_EQ(pir_outcome.dump(),
             R"([{"profileInstallationResult":{"finalResult":"successResult","iccid":"989444999999990920F3"}}])");

    // cancelSession outcomes
    CHECK_EQ(rest_utils::cancelSessionResponse_to_outcome(true).dump(),
             R"([{"cancelSessionResult":"ok"}])");
    CHECK_EQ(rest_utils::cancelSessionResponse_to_outcome(false).dump(),
             R"([{"cancelSessionResult":"undefinedError"}])");

    // ipaEuiccDataResponse: ipaEuiccData with defaultSmdpAddress and
    // associationToken
    Tlv ipa_euicc_data = Tlv::make(tag::CTX_C0,
                                   std::vector<Tlv>{
                                       Tlv::make_string(tag::CTX_0, "smdp.example.com"),
                                       Tlv::make_integer(tag::CTX_4, 7),
                                   });
    Json edr_outcome = rest_utils::ipaEuiccDataResponse_to_outcome(ipa_euicc_data);
    CHECK_EQ(edr_outcome.dump(),
             R"([{"euiccDataResult":{"edrResult":"ok","euiccData":{"associationToken":7,"defaultSmdpAddress":"smdp.example.com"}}}])");

    Tlv ipa_error = Tlv::make_integer(tag::CTX_1, 1);
    CHECK_EQ(rest_utils::ipaEuiccDataResponse_to_outcome(ipa_error).dump(),
             R"([{"euiccDataResult":{"edrResult":"incorrectTagList"}}])");
}

// "Applet management" orders on the euicc facility: read the current
// parameters and update them.
static void test_applet_parameter_orders()
{
    // read order: the outcome carries the current parameter snapshot
    std::optional<std::string> read_id =
        db::rest_create("euicc", EID_HEX, Json::parse(R"({"euicc": [{"read": true}]})"));
    CHECK(read_id.has_value());
    db::euicc_setparam(); // normally invoked by the recurring timer
    std::optional<db::RestRow> row = db::rest_lookup(*read_id, "euicc");
    CHECK(row.has_value());
    if (row) {
        CHECK_EQ(row->status, "done");
        CHECK(row->outcome.is_array() && row->outcome.size() == 1);
        const Json &params = row->outcome[0]["appletParameters"];
        CHECK(params.contains("counterValue"));
        CHECK(params.contains("associationToken"));
        CHECK(params.contains("consumerEuicc"));
        CHECK_EQ(params.value("signAlgo", ""), "prime256v1");
    }

    // update order: set a parameter and read it back
    std::optional<std::string> update_id = db::rest_create(
        "euicc", EID_HEX, Json::parse(R"({"euicc": [{"associationToken": 42}]})"));
    CHECK(update_id.has_value());
    db::euicc_setparam();
    row = db::rest_lookup(*update_id, "euicc");
    CHECK(row && row->outcome.dump() == R"([{"euiccUpdateResult":"ok"}])");
    std::optional<Json> token = db::euicc_param_get(EID_HEX, "associationToken");
    CHECK(token && token->get<long>() == 42);
}

int main()
{
    Config cfg;
    cfg.db_path = "build/test_rest_utils.db";
    set_config(cfg);
    remove(cfg.db_path.c_str());
    db::init(cfg.db_path);
    // The counterValue tick in the package generation needs a euicc entry.
    db::rest_create("psmo", EID_HEX, Json::object());

    test_psmo_order();
    test_eco_order();
    test_structured_eco_order();
    test_edr_order();
    test_ipaconfig_order();
    test_outcomes();
    test_applet_parameter_orders();

    db::shutdown();
    return test_result("test_rest_utils");
}
