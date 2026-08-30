// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "test_common.hpp"

#include "config.hpp"
#include "crypto_utils.hpp"
#include "db.hpp"
#include "eim_cfg.hpp"
#include "esipa_tags.hpp"
#include "tlv.hpp"

using namespace eim;
using Json = nlohmann::json;

static const char *EID_HEX = "89882119900000000000000000000005";

static void test_der_plain_roundtrip()
{
    // A DER encoded ECDSA signature (r=1, s=2)
    Bytes der = hex_to_binary("3006020101020102");
    Bytes plain = crypto::der_to_plain(der);
    CHECK_EQ(plain.size(), static_cast<size_t>(64));
    CHECK_EQ(plain[31], 0x01);
    CHECK_EQ(plain[63], 0x02);
    CHECK_EQ(binary_to_hex(crypto::plain_to_der(plain)), "3006020101020102");
}

static void test_association_token()
{
    CHECK_EQ(binary_to_hex(crypto::enc_association_token(1)), "840101");
    CHECK_EQ(binary_to_hex(crypto::enc_association_token(256)), "84020100");
}

static void test_sign_and_verify()
{
    // Sign an EuiccPackageSigned with the sample eIM key and verify the
    // signature with the matching public key (installed as the "eUICC"
    // public key, so the verification code path is exercised end-to-end).
    Tlv package_signed = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                      Tlv::make_string(tag::CTX_0, "eIM"),
                                                      Tlv::make_integer(tag::CTX_1, 2),
                                                  });
    Bytes signature = crypto::sign_euiccPackageSigned(package_signed.encode(), EID_HEX);
    CHECK_EQ(signature.size(), static_cast<size_t>(64));

    // Install the eIM public key as eUICC signing key
    Bytes spki = crypto::spki_from_pem_cert_file(config().eim_cert);
    Tlv spki_tlv = Tlv::parse_all(spki);
    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey BIT
    // STRING }: the public key point is the BIT STRING content without the
    // leading unused-bits octet.
    Tlv bit_string = spki_tlv.get(tag::BIT_STRING);
    Bytes point(bit_string.value.begin() + 1, bit_string.value.end());
    CHECK(db::euicc_param_set(EID_HEX, "signPubKey", binary_to_hex(point)));
    CHECK(db::euicc_param_set(EID_HEX, "signAlgo", "prime256v1"));
    CHECK(db::euicc_param_set(EID_HEX, "consumerEuicc", false));

    // Build an euiccPackageResultSigned alternative signed with the same key
    // over the same style of message (data || associationToken TLV).
    Bytes epr_signature = crypto::sign_euiccPackageSigned(package_signed.encode(), EID_HEX);
    Tlv result_signed = Tlv::make(tag::CTX_C0,
                                  std::vector<Tlv>{
                                      package_signed,
                                      Tlv::make(tag::APP_SIGNATURE, epr_signature),
                                  });
    CHECK(crypto::verify_euiccPackageResultSigned(result_signed, EID_HEX));

    // A manipulated message must not verify
    Tlv bad_package = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                   Tlv::make_string(tag::CTX_0, "eIM"),
                                                   Tlv::make_integer(tag::CTX_1, 3),
                                               });
    Tlv bad_result = Tlv::make(tag::CTX_C0,
                               std::vector<Tlv>{
                                   bad_package,
                                   Tlv::make(tag::APP_SIGNATURE, epr_signature),
                               });
    CHECK(!crypto::verify_euiccPackageResultSigned(bad_result, EID_HEX));

    // Consumer eUICCs skip the signature check
    CHECK(db::euicc_param_set(EID_HEX, "consumerEuicc", true));
    CHECK(crypto::verify_euiccPackageResultSigned(bad_result, EID_HEX));

    // euiccPackageErrorUnsigned has no signature
    Tlv unsigned_error = Tlv::make(tag::CTX_C2, std::vector<Tlv>{});
    CHECK(crypto::verify_euiccPackageResultSigned(unsigned_error, EID_HEX));
}

static void test_eim_configuration_data()
{
    // The generated configuration data must decode as EimConfigurationData
    std::string single_hex = gen_eim_configuration_data(EimConfigStyle::Single);
    Tlv single = Tlv::parse_all(hex_to_binary(single_hex));
    CHECK_EQ(single.tag, tag::SEQUENCE);
    CHECK_EQ(single.get(tag::CTX_0).as_string(), config().eim_id);
    CHECK_EQ(single.get(tag::CTX_1).as_string(),
             config().esipa_ip + ":" + std::to_string(config().esipa_port));
    CHECK_EQ(single.get(tag::CTX_3).as_integer(), config().counter_value);
    CHECK_EQ(single.get(tag::CTX_4).as_integer(), -1);
    // eimPublicKeyData [5] with the eimPublicKey [0] alternative
    Tlv pubkey_data = single.get(tag::CTX_C5);
    Tlv pubkey = pubkey_data.get(tag::CTX_C0);
    CHECK(pubkey.find(tag::BIT_STRING).has_value());

    // ...and as AddInitialEimRequest ('BF57')
    std::string request_hex = gen_eim_configuration_data(EimConfigStyle::Request);
    Tlv request = Tlv::parse_all(hex_to_binary(request_hex));
    CHECK_EQ(request.tag, tag::AddInitialEimRequest);
    Tlv list = request.get(tag::CTX_C0);
    CHECK_EQ(binary_to_hex(list.value), single_hex);
}


static void test_verify_over_received_bytes()
{
    // A card may emit legal-BER-but-not-DER encodings; the signature covers
    // the bytes it SENT, so verification must use the received encoding and
    // not a DER re-encode (which would fail as an invalid signature).
    CHECK(db::euicc_param_set(EID_HEX, "consumerEuicc", false));

    Tlv package_signed = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                      Tlv::make_string(tag::CTX_0, "eIM"),
                                                      Tlv::make_integer(tag::CTX_1, 7),
                                                  });
    // Re-encode the SEQUENCE with a non-minimal (long form) length.
    Bytes der = package_signed.encode();
    Bytes non_minimal;
    non_minimal.push_back(0x30);
    non_minimal.push_back(0x81);
    non_minimal.push_back(static_cast<uint8_t>(der.size() - 2));
    non_minimal.insert(non_minimal.end(), der.begin() + 2, der.end());

    // The "eUICC" signs exactly the bytes it sends.
    Bytes signature = crypto::sign_euiccPackageSigned(non_minimal, EID_HEX);
    Tlv sig_tlv = Tlv::make(tag::APP_SIGNATURE, signature);
    Bytes alt_content = non_minimal;
    Bytes sig_enc = sig_tlv.encode();
    alt_content.insert(alt_content.end(), sig_enc.begin(), sig_enc.end());
    Bytes alt_encoded = Tlv(tag::CTX_C0, alt_content).encode();

    Tlv received = Tlv::parse_all(alt_encoded);
    // Sanity: the parsed data child re-encodes differently than received.
    Tlv data_child = received.get(tag::SEQUENCE);
    CHECK(data_child.encode() != data_child.raw_encoding());
    // ... and verification still succeeds because it uses the raw bytes.
    CHECK(crypto::verify_euiccPackageResultSigned(received, EID_HEX));
}

int main()
{
    Config cfg;
    cfg.db_path = "build/test_crypto.db";
    set_config(cfg);
    remove(cfg.db_path.c_str());
    db::init(cfg.db_path);
    db::rest_create("psmo", EID_HEX, Json::object()); // creates the euicc entry

    test_der_plain_roundtrip();
    test_association_token();
    test_sign_and_verify();
    test_verify_over_received_bytes();
    test_eim_configuration_data();

    db::shutdown();
    return test_result("test_crypto");
}
