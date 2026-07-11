// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "eim_cfg.hpp"

#include "config.hpp"
#include "crypto_utils.hpp"
#include "esipa_tags.hpp"
#include "tlv.hpp"

namespace eim {

std::string gen_eim_configuration_data(EimConfigStyle style)
{
    const Config &cfg = config();

    // The subjectPublicKeyInfo of the eIM certificate; the curve check
    // (prime256v1/brainpoolP256r1) happens inside spki_from_pem_cert_file.
    Bytes spki = crypto::spki_from_pem_cert_file(cfg.eim_cert);
    // eimPublicKeyData [5] CHOICE { eimPublicKey SubjectPublicKeyInfo, ... }:
    // explicit [5] wrapper around the implicitly tagged [0] alternative.
    Tlv spki_tlv = Tlv::parse_all(spki);
    Tlv eim_public_key(tag::CTX_C0, spki_tlv.value);
    Tlv eim_public_key_data = Tlv::make(tag::CTX_C5, std::vector<Tlv>{eim_public_key});

    std::string eim_fqdn = cfg.esipa_ip + ":" + std::to_string(cfg.esipa_port);

    // EimConfigurationData ::= SEQUENCE {
    //   eimId [0], eimFqdn [1], counterValue [3], associationToken [4],
    //   eimPublicKeyData [5] }
    // The associationToken -1 instructs the eUICC to calculate an
    // association token.
    Tlv eim_configuration_data = Tlv::make(
        tag::SEQUENCE,
        std::vector<Tlv>{
            Tlv::make_string(tag::CTX_0, cfg.eim_id),
            Tlv::make_string(tag::CTX_1, eim_fqdn),
            Tlv::make_integer(tag::CTX_3, cfg.counter_value),
            Tlv::make_integer(tag::CTX_4, -1),
            eim_public_key_data,
        });

    Bytes encoded;
    if (style == EimConfigStyle::Request) {
        // AddInitialEimRequest ::= [87] SEQUENCE {
        //   eimConfigurationDataList [0] SEQUENCE OF EimConfigurationData }
        Tlv list = Tlv::make(tag::CTX_C0, std::vector<Tlv>{eim_configuration_data});
        encoded = Tlv::make(tag::AddInitialEimRequest, std::vector<Tlv>{list}).encode();
    } else {
        encoded = eim_configuration_data.encode();
    }
    return binary_to_hex(encoded);
}

} // namespace eim
