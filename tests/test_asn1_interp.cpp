// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "test_common.hpp"

#include "asn1_interp.hpp"
#include "esipa_tags.hpp"
#include "tlv.hpp"

using namespace eim;
using Json = nlohmann::json;

// find a node by name in an interpretation tree (depth first)
static Json find_node(const Json &node, const std::string &name)
{
    if (node.is_object() && node.value("name", "") == name)
        return node;
    if (node.is_object() && node.contains("children")) {
        for (const Json &child : node["children"]) {
            Json found = find_node(child, name);
            if (!found.is_null())
                return found;
        }
    }
    return Json();
}

static void test_euicc_package_result()
{
    // ProvideEimPackageResult with an euiccPackageResultSigned carrying an
    // enableResult ok(0), a setFallbackAttributeResult
    // fallbackProfileEnabled(3) and a processingTerminated interruption(3)
    Tlv euicc_result = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                    Tlv::make_integer(tag::CTX_3, 0),
                                                    Tlv::make_integer(0x8D, 3),
                                                    Tlv::make_integer(tag::INTEGER, 3),
                                                });
    Tlv data_signed = Tlv::make(tag::SEQUENCE,
                                std::vector<Tlv>{
                                    Tlv::make_string(tag::CTX_0, "myEim"),
                                    Tlv::make_integer(tag::CTX_1, 42),
                                    Tlv::make(tag::CTX_2, hex_to_binary("A1B2")),
                                    Tlv::make_integer(tag::CTX_3, 7),
                                    euicc_result,
                                });
    Tlv result_signed = Tlv::make(tag::CTX_C0,
                                  std::vector<Tlv>{
                                      data_signed,
                                      Tlv::make(tag::APP_SIGNATURE, hex_to_binary("DEAD")),
                                  });
    Tlv message = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::EuiccPackageResult, std::vector<Tlv>{result_signed})});

    Json tree = asn1_interp::interpret_esipa_message(message.encode());
    CHECK_EQ(tree["name"], "provideEimPackageResult");
    CHECK_EQ(tree["type"], "ProvideEimPackageResult");
    CHECK_EQ(tree["tag"], "BF50");

    CHECK(!find_node(tree, "euiccPackageResultSigned").is_null());
    CHECK_EQ(find_node(tree, "eimId")["value"], "myEim");
    CHECK_EQ(find_node(tree, "counterValue")["value"], 42);
    CHECK_EQ(find_node(tree, "eimTransactionId")["value"], "A1B2");
    CHECK_EQ(find_node(tree, "seqNumber")["value"], 7);

    Json enable_result = find_node(tree, "enableResult");
    CHECK_EQ(enable_result["value"], 0);
    CHECK_EQ(enable_result["meaning"], "ok");

    // v1.2-only result types must be interpreted as well
    Json fallback = find_node(tree, "setFallbackAttributeResult");
    CHECK_EQ(fallback["meaning"], "fallbackProfileEnabled");
    Json terminated = find_node(tree, "processingTerminated");
    CHECK_EQ(terminated["meaning"], "interruption");
    Json signature = find_node(tree, "euiccSignEPR");
    CHECK_EQ(signature["value"], "DEAD");
}

static void test_list_profile_info_result()
{
    // listProfileInfoResult with one ProfileInfo (iccid + state + name)
    Tlv profile_info = Tlv::make(tag::ProfileInfo,
                                 std::vector<Tlv>{
                                     Tlv::make(tag::APP_ICCID, hex_to_binary("989444999999990920F3")),
                                     Tlv::make_integer(tag::ProfileState, 1),
                                     Tlv::make_string(0x92, "TestProfile"),
                                 });
    Tlv list_ok = Tlv::make(tag::CTX_C0, std::vector<Tlv>{profile_info});
    Tlv list_result = Tlv::make(tag::ProfileInfoListResponse, std::vector<Tlv>{list_ok});
    Tlv euicc_result = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{list_result});
    Tlv data_signed = Tlv::make(tag::SEQUENCE,
                                std::vector<Tlv>{
                                    Tlv::make_string(tag::CTX_0, "eIM"),
                                    Tlv::make_integer(tag::CTX_1, 1),
                                    Tlv::make_integer(tag::CTX_3, 1),
                                    euicc_result,
                                });
    Tlv result_signed = Tlv::make(tag::CTX_C0,
                                  std::vector<Tlv>{
                                      data_signed,
                                      Tlv::make(tag::APP_SIGNATURE, hex_to_binary("00")),
                                  });
    Tlv message = Tlv::make(
        tag::ProvideEimPackageResult,
        std::vector<Tlv>{Tlv::make(tag::EuiccPackageResult, std::vector<Tlv>{result_signed})});

    Json tree = asn1_interp::interpret_esipa_message(message.encode());
    Json state = find_node(tree, "profileState");
    CHECK_EQ(state["value"], 1);
    CHECK_EQ(state["meaning"], "enabled");
    CHECK_EQ(find_node(tree, "profileName")["value"], "TestProfile");
    CHECK_EQ(find_node(tree, "iccid")["value"], "989444999999990920F3");
}

static void test_ipa_euicc_data_error_v12()
{
    // v1.2 style IpaEuiccDataResponseError (a SEQUENCE, unlike v1.0 where
    // the error was a plain INTEGER)
    Tlv error = Tlv::make(tag::CTX_C1,
                          std::vector<Tlv>{
                              Tlv::make(tag::CTX_0, hex_to_binary("0102")),
                              Tlv::make_integer(tag::INTEGER, 104),
                          });
    Tlv message =
        Tlv::make(tag::ProvideEimPackageResult,
                  std::vector<Tlv>{Tlv::make(tag::IpaEuiccDataResponse, std::vector<Tlv>{error})});
    Json tree = asn1_interp::interpret_esipa_message(message.encode());
    CHECK(!find_node(tree, "ipaEuiccDataResponseError").is_null());
    Json code = find_node(tree, "ipaEuiccDataErrorCode");
    CHECK_EQ(code["value"], 104);
    CHECK_EQ(code["meaning"], "ecallActive");
}

static void test_get_eim_package_request()
{
    Tlv message = Tlv::make(
        tag::GetEimPackageRequest,
        std::vector<Tlv>{
            Tlv::make(tag::APP_ICCID, hex_to_binary("89882119900000000000000000000005"))});
    Json tree = asn1_interp::interpret_esipa_message(message.encode());
    CHECK_EQ(tree["name"], "getEimPackageRequest");
    CHECK_EQ(find_node(tree, "eidValue")["value"], "89882119900000000000000000000005");
}

static void test_robustness()
{
    // malformed input must not throw
    Json tree = asn1_interp::interpret_esipa_message_hex("BF50");
    CHECK(tree.contains("error"));
    tree = asn1_interp::interpret_esipa_message_hex("XYZ");
    CHECK(tree.contains("error"));
    tree = asn1_interp::interpret_esipa_message(Bytes{});
    CHECK(tree.contains("error"));
    // unknown message type is dumped generically
    tree = asn1_interp::interpret_esipa_message_hex("BF7E03020101");
    CHECK_EQ(tree["name"], "unknown message");
}

int main()
{
    test_euicc_package_result();
    test_list_profile_info_result();
    test_ipa_euicc_data_error_v12();
    test_get_eim_package_request();
    test_robustness();
    return test_result("test_asn1_interp");
}
