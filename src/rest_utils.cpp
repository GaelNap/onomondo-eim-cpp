// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "rest_utils.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>

#include "config.hpp"
#include "db.hpp"
#include "esipa_tags.hpp"
#include "logger.hpp"

namespace eim {
namespace rest_utils {

namespace {

// Parse a hex string member of a JSON object. Returns std::nullopt when the
// member is missing or malformed.
std::optional<Bytes> json_hex(const Json &obj, const char *key)
{
    if (!obj.is_object() || !obj.contains(key) || !obj[key].is_string())
        return std::nullopt;
    try {
        return hex_to_binary(obj[key].get<std::string>());
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

// Psmo ::= CHOICE { enable [3], disable [4], delete [5], listProfileInfo
// [45], getRAT [6], configureAutoEnable [7] }
std::optional<Tlv> psmo_to_asn_enable(const Json &psmo)
{
    std::optional<Bytes> iccid = json_hex(psmo, "iccid");
    if (!iccid || !psmo.contains("rollback") || !psmo["rollback"].is_boolean()) {
        LOG_ERROR("REST: order with bad enable PSMO: ", psmo.dump());
        return std::nullopt;
    }
    std::vector<Tlv> children{Tlv::make(tag::APP_ICCID, *iccid)};
    if (psmo["rollback"].get<bool>())
        children.push_back(Tlv::make_null(tag::NUL)); // rollbackFlag NULL
    return Tlv::make(tag::CTX_C3, children);
}

std::optional<Tlv> psmo_to_asn_disable(const Json &psmo)
{
    std::optional<Bytes> iccid = json_hex(psmo, "iccid");
    if (!iccid || psmo.size() != 1) {
        LOG_ERROR("REST: order with bad disable PSMO: ", psmo.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C4, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, *iccid)});
}

std::optional<Tlv> psmo_to_asn_delete(const Json &psmo)
{
    std::optional<Bytes> iccid = json_hex(psmo, "iccid");
    if (!iccid || psmo.size() != 1) {
        LOG_ERROR("REST: order with bad delete PSMO: ", psmo.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C5, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, *iccid)});
}

std::optional<Tlv> psmo_to_asn_listProfileInfo(const Json &psmo)
{
    if (!psmo.is_object()) {
        LOG_ERROR("REST: order with bad listProfilesInfo PSMO: ", psmo.dump());
        return std::nullopt;
    }
    std::vector<Tlv> children;
    if (psmo.contains("searchCriteria")) {
        const Json &sc = psmo["searchCriteria"];
        // searchCriteria [0] CHOICE { isdpAid '4F', iccid '5A',
        // profileClass '95' }: explicit [0] wrapper around the alternative.
        std::optional<Tlv> alternative;
        if (auto isdp_aid = json_hex(sc, "isdpAid"))
            alternative = Tlv::make(tag::APP_ISDP_AID, *isdp_aid);
        else if (auto iccid = json_hex(sc, "iccid"))
            alternative = Tlv::make(tag::APP_ICCID, *iccid);
        else if (sc.is_object() && sc.contains("profileClass") && sc["profileClass"].is_string()) {
            try {
                long profile_class = std::stol(sc["profileClass"].get<std::string>(), nullptr, 16);
                alternative = Tlv::make_integer(0x95, profile_class);
            } catch (const std::exception &) {
            }
        }
        if (!alternative) {
            LOG_ERROR("REST: order with bad listProfilesInfo PSMO: ", psmo.dump());
            return std::nullopt;
        }
        children.push_back(Tlv::make(tag::CTX_C0, std::vector<Tlv>{*alternative}));
    }
    if (psmo.contains("tagList")) {
        std::optional<Bytes> tag_list = json_hex(psmo, "tagList");
        if (!tag_list) {
            LOG_ERROR("REST: order with bad listProfilesInfo PSMO: ", psmo.dump());
            return std::nullopt;
        }
        children.push_back(Tlv::make(tag::APP_TAG_LIST, *tag_list));
    }
    return Tlv::make(tag::ProfileInfoListRequest, children);
}

std::optional<Tlv> psmo_to_asn_getRAT(const Json &psmo)
{
    if (!psmo.is_object() || !psmo.empty()) {
        LOG_ERROR("REST: order with bad getRAT PSMO: ", psmo.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C6, std::vector<Tlv>{});
}

// setFallbackAttribute [8] SEQUENCE {iccid} / unsetFallbackAttribute [9]
// SEQUENCE {} (GSMA SGP.32 v1.2 PSMOs)
std::optional<Tlv> psmo_to_asn_setFallbackAttribute(const Json &psmo)
{
    std::optional<Bytes> iccid = json_hex(psmo, "iccid");
    if (!iccid || psmo.size() != 1) {
        LOG_ERROR("REST: order with bad setFallbackAttribute PSMO: ", psmo.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C8, std::vector<Tlv>{Tlv::make(tag::APP_ICCID, *iccid)});
}

std::optional<Tlv> psmo_to_asn_unsetFallbackAttribute(const Json &psmo)
{
    if (!psmo.is_object() || !psmo.empty()) {
        LOG_ERROR("REST: order with bad unsetFallbackAttribute PSMO: ", psmo.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C9, std::vector<Tlv>{});
}

std::optional<Tlv> psmo_to_asn_configureAutoEnable(const Json &psmo);

// setDefaultDpAddress [101] SetDefaultDpAddressRequest ::= 'BF65' SEQUENCE {
// defaultDpAddress [0] UTF8String } (automatic tag; empty string clears the
// default). Cross-checked DER: BF65 { 80 <utf8> }.
std::optional<Tlv> psmo_to_asn_setDefaultDpAddress(const Json &psmo)
{
    if (!psmo.is_object() || !psmo.contains("defaultDpAddress") ||
        !psmo["defaultDpAddress"].is_string()) {
        LOG_ERROR("REST: order with bad setDefaultDpAddress PSMO: ", psmo.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::SetDefaultDpAddressRequest,
                     std::vector<Tlv>{Tlv::make_string(
                         tag::CTX_0, psmo["defaultDpAddress"].get<std::string>())});
}

// v1.2 rename of configureAutoEnable: same tags ([7] / [0][1][2]), new field
// names (immediateEnableFlag/defaultSmdpOid/defaultSmdpAddress). The legacy
// configureAutoEnable/autoEnableFlag dialect stays accepted as input until
// the operator surface is fully DER-native.
std::optional<Tlv> psmo_to_asn_configureImmediateEnable(const Json &psmo)
{
    Json normalized = psmo;
    if (normalized.is_object() && normalized.contains("immediateEnableFlag")) {
        normalized["autoEnableFlag"] = normalized["immediateEnableFlag"];
        normalized.erase("immediateEnableFlag");
    }
    if (normalized.is_object() && normalized.contains("defaultSmdpOid")) {
        normalized["smdpOid"] = normalized["defaultSmdpOid"];
        normalized.erase("defaultSmdpOid");
    }
    if (normalized.is_object() && normalized.contains("defaultSmdpAddress")) {
        normalized["smdpAddress"] = normalized["defaultSmdpAddress"];
        normalized.erase("defaultSmdpAddress");
    }
    return psmo_to_asn_configureAutoEnable(normalized);
}

std::optional<Tlv> psmo_to_asn_configureAutoEnable(const Json &psmo)
{
    if (!psmo.is_object() || !psmo.contains("autoEnableFlag") ||
        !psmo["autoEnableFlag"].is_boolean()) {
        LOG_ERROR("REST: order with bad configureAutoEnable PSMO: ", psmo.dump());
        return std::nullopt;
    }
    std::vector<Tlv> children;
    if (psmo["autoEnableFlag"].get<bool>())
        children.push_back(Tlv::make_null(tag::CTX_0)); // autoEnableFlag [0] NULL
    if (psmo.contains("smdpOid")) {
        if (!psmo["smdpOid"].is_string()) {
            LOG_ERROR("REST: order with bad configureAutoEnable PSMO: ", psmo.dump());
            return std::nullopt;
        }
        try {
            children.push_back(Tlv::make_oid(tag::CTX_1, psmo["smdpOid"].get<std::string>()));
        } catch (const std::exception &) {
            LOG_ERROR("REST: order with bad configureAutoEnable PSMO: ", psmo.dump());
            return std::nullopt;
        }
    }
    if (psmo.contains("smdpAddress")) {
        if (!psmo["smdpAddress"].is_string()) {
            LOG_ERROR("REST: order with bad configureAutoEnable PSMO: ", psmo.dump());
            return std::nullopt;
        }
        children.push_back(Tlv::make_string(tag::CTX_2, psmo["smdpAddress"].get<std::string>()));
    }
    return Tlv::make(tag::CTX_C7, children);
}

// Decode key material given either as PEM text ("-----BEGIN ...") or as a
// hex string into raw DER. Returns std::nullopt on malformed input.
std::optional<Bytes> key_material_to_der(const std::string &text)
{
    if (text.find("-----BEGIN") != std::string::npos) {
        std::istringstream stream(text);
        std::string line, b64;
        bool inside = false;
        while (std::getline(stream, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
                line.pop_back();
            if (line.rfind("-----BEGIN", 0) == 0) {
                inside = true;
                continue;
            }
            if (line.rfind("-----END", 0) == 0)
                break;
            if (inside)
                b64 += line;
        }
        try {
            return base64_decode(b64);
        } catch (const std::exception &) {
            return std::nullopt;
        }
    }
    std::string hex = text;
    hex.erase(std::remove_if(hex.begin(), hex.end(),
                             [](unsigned char c) { return std::isspace(c); }),
              hex.end());
    try {
        return hex_to_binary(hex);
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

// Build the eimPublicKeyData [5] / trustedPublicKeyDataTls [6] member of an
// EimConfigurationData: an explicitly tagged CHOICE around eimPublicKey [0]
// (SubjectPublicKeyInfo) or eimCertificate [1] (X.509 Certificate), both
// implicitly re-tagged SEQUENCEs. The key material is given as PEM or hex
// DER; a SubjectPublicKeyInfo (SEQUENCE { AlgorithmIdentifier, BIT STRING })
// is told apart from a Certificate by its structure.
std::optional<Tlv> key_data_to_asn(uint32_t wrapper_tag, const Json &value)
{
    if (!value.is_string())
        return std::nullopt;
    std::optional<Bytes> der = key_material_to_der(value.get<std::string>());
    if (!der)
        return std::nullopt;
    try {
        Tlv parsed = Tlv::parse_all(*der);
        if (parsed.tag != tag::SEQUENCE)
            return std::nullopt;
        std::vector<Tlv> children = parsed.children();
        bool is_spki = children.size() == 2 && children[0].tag == tag::SEQUENCE &&
                       children[1].tag == tag::BIT_STRING;
        Tlv alternative(is_spki ? tag::CTX_C0 : tag::CTX_C1, parsed.value);
        return Tlv::make(wrapper_tag, std::vector<Tlv>{alternative});
    } catch (const std::exception &) {
        return std::nullopt;
    }
}

// DER encode a named BIT STRING from the set bit numbers (X.680 style: bit 0
// = MSB of the first content octet, trailing zero bits truncated).
Tlv make_bitstring(uint32_t tag_value, const std::vector<unsigned> &set_bits)
{
    if (set_bits.empty())
        return Tlv(tag_value, Bytes{0x00});
    unsigned highest = *std::max_element(set_bits.begin(), set_bits.end());
    Bytes content(2 + highest / 8, 0);
    content[0] = static_cast<uint8_t>(7 - highest % 8); // unused bits in the last octet
    for (unsigned bit : set_bits)
        content[1 + bit / 8] |= 0x80 >> (bit % 8);
    return Tlv(tag_value, content);
}

// EimSupportedProtocol ::= BIT STRING { eimRetrieveHttps(0),
// eimRetrieveCoaps(1), eimInjectHttps(2), eimInjectCoaps(3),
// eimProprietary(4) }
std::optional<Tlv> supported_protocols_to_asn(const Json &protocols)
{
    static const std::initializer_list<std::pair<const char *, unsigned>> names = {
        {"eimRetrieveHttps", 0}, {"eimRetrieveCoaps", 1}, {"eimInjectHttps", 2},
        {"eimInjectCoaps", 3},   {"eimProprietary", 4},
    };
    if (!protocols.is_array())
        return std::nullopt;
    std::vector<unsigned> bits;
    for (const Json &entry : protocols) {
        if (!entry.is_string())
            return std::nullopt;
        bool found = false;
        for (const auto &[name, bit] : names) {
            if (entry.get<std::string>() == name) {
                bits.push_back(bit);
                found = true;
                break;
            }
        }
        if (!found)
            return std::nullopt;
    }
    return make_bitstring(tag::CTX_7, bits);
}

// EimIdType ::= INTEGER { eimIdTypeOid(1), eimIdTypeFqdn(2),
// eimIdTypeProprietary(3) }; accepts the short/full names or the number.
std::optional<long> eim_id_type_value(const Json &value)
{
    if (value.is_number_integer()) {
        long v = value.get<long>();
        return (v >= 1 && v <= 3) ? std::optional<long>(v) : std::nullopt;
    }
    if (!value.is_string())
        return std::nullopt;
    const std::string name = value.get<std::string>();
    if (name == "oid" || name == "eimIdTypeOid")
        return 1;
    if (name == "fqdn" || name == "eimIdTypeFqdn")
        return 2;
    if (name == "proprietary" || name == "eimIdTypeProprietary")
        return 3;
    return std::nullopt;
}

// Build an EimConfigurationData SEQUENCE either from a complete hex DER blob
// ("eimConfigurationData" member, the classic format) or from the structured
// members submitted by the web UI Register eIM / Update eIM form.
std::optional<Tlv> eim_configuration_data_to_asn(const Json &eco)
{
    if (!eco.is_object())
        return std::nullopt;

    if (eco.contains("eimConfigurationData")) {
        if (!eco["eimConfigurationData"].is_string() || eco.size() != 1)
            return std::nullopt;
        try {
            Bytes der = hex_to_binary(eco["eimConfigurationData"].get<std::string>());
            Tlv cfg = Tlv::parse_all(der);
            if (cfg.tag != tag::SEQUENCE)
                return std::nullopt;
            return cfg;
        } catch (const std::exception &) {
            return std::nullopt;
        }
    }

    // EimConfigurationData ::= SEQUENCE { eimId [0], eimFqdn [1], eimIdType
    // [2], counterValue [3], associationToken [4], eimPublicKeyData [5],
    // trustedPublicKeyDataTls [6], eimSupportedProtocol [7], euiccCiPKId [8],
    // indirectProfileDownload [9] NULL }
    if (!eco.contains("eimId") || !eco["eimId"].is_string())
        return std::nullopt;
    size_t known = 1;
    std::vector<Tlv> children{Tlv::make_string(tag::CTX_0, eco["eimId"].get<std::string>())};
    if (eco.contains("eimFqdn")) {
        if (!eco["eimFqdn"].is_string())
            return std::nullopt;
        children.push_back(Tlv::make_string(tag::CTX_1, eco["eimFqdn"].get<std::string>()));
        known++;
    }
    if (eco.contains("eimIdType")) {
        std::optional<long> id_type = eim_id_type_value(eco["eimIdType"]);
        if (!id_type)
            return std::nullopt;
        children.push_back(Tlv::make_integer(tag::CTX_2, *id_type));
        known++;
    }
    if (eco.contains("counterValue")) {
        if (!eco["counterValue"].is_number_integer())
            return std::nullopt;
        children.push_back(Tlv::make_integer(tag::CTX_3, eco["counterValue"].get<long>()));
        known++;
    }
    if (eco.contains("associationToken")) {
        // -1 instructs the eUICC to calculate an association token
        if (!eco["associationToken"].is_number_integer())
            return std::nullopt;
        children.push_back(Tlv::make_integer(tag::CTX_4, eco["associationToken"].get<long>()));
        known++;
    }
    if (eco.contains("eimPublicKey")) {
        std::optional<Tlv> key_data = key_data_to_asn(tag::CTX_C5, eco["eimPublicKey"]);
        if (!key_data)
            return std::nullopt;
        children.push_back(*key_data);
        known++;
    }
    if (eco.contains("tlsCertificate")) {
        std::optional<Tlv> key_data = key_data_to_asn(tag::CTX_C6, eco["tlsCertificate"]);
        if (!key_data)
            return std::nullopt;
        children.push_back(*key_data);
        known++;
    }
    if (eco.contains("eimSupportedProtocols")) {
        std::optional<Tlv> protocols = supported_protocols_to_asn(eco["eimSupportedProtocols"]);
        if (!protocols)
            return std::nullopt;
        children.push_back(*protocols);
        known++;
    }
    if (eco.contains("euiccCiPKId")) {
        std::optional<Bytes> pkid = json_hex(eco, "euiccCiPKId");
        if (!pkid)
            return std::nullopt;
        children.push_back(Tlv::make(tag::CTX_8, *pkid));
        known++;
    }
    if (eco.contains("indirectProfileDownload")) {
        if (!eco["indirectProfileDownload"].is_boolean())
            return std::nullopt;
        if (eco["indirectProfileDownload"].get<bool>())
            children.push_back(Tlv::make_null(tag::CTX_9));
        known++;
    }
    if (eco.size() != known)
        return std::nullopt;
    return Tlv::make(tag::SEQUENCE, children);
}

// Eco ::= CHOICE { addEim [8], deleteEim [9], updateEim [10], listEim [11] }
std::optional<Tlv> eco_to_asn_addEim(const Json &eco, uint32_t choice_tag)
{
    // Build-time field rules (SGP.32 2.11.1.1.2 / 3.4.2) - an invalid eCO
    // otherwise burns a counterValue and fails on-card with commandError.
    // They apply to the structured form only; a complete hex
    // eimConfigurationData blob is taken as-is.
    if (eco.is_object() && !eco.contains("eimConfigurationData")) {
        const bool is_add = choice_tag == tag::CTX_C8;
        if (is_add &&
            (!eco.contains("eimId") || !eco.contains("counterValue") ||
             !(eco.contains("eimPublicKey") || eco.contains("tlsCertificate")))) {
            LOG_ERROR("REST: addEim requires eimId, counterValue and eimPublicKeyData: ",
                      eco.dump());
            return std::nullopt;
        }
        // eimFqdn SHALL be provided iff eimIdType is not fqdn (2.11.1.1.1).
        std::string id_type = eco.value("eimIdType", std::string("proprietary"));
        if (id_type == "fqdn" && eco.contains("eimFqdn")) {
            LOG_ERROR("REST: eimFqdn SHALL NOT be provided with eimIdType fqdn "
                      "(redundant with eimId): ", eco.dump());
            return std::nullopt;
        }
        if (is_add && id_type != "fqdn" && !eco.contains("eimFqdn")) {
            LOG_ERROR("REST: eimFqdn is required when eimIdType is not fqdn: ", eco.dump());
            return std::nullopt;
        }
        // 3.4.2: an updateEim carries no associationToken.
        if (!is_add && eco.contains("associationToken")) {
            LOG_ERROR("REST: updateEim SHALL NOT carry an associationToken: ", eco.dump());
            return std::nullopt;
        }
    }
    // The Eco CHOICE alternative is the implicitly re-tagged
    // EimConfigurationData SEQUENCE.
    std::optional<Tlv> cfg = eim_configuration_data_to_asn(eco);
    if (!cfg) {
        LOG_ERROR("REST: order with bad addEim/updateEim eCO: ", eco.dump());
        return std::nullopt;
    }
    return Tlv(choice_tag, cfg->value);
}

std::optional<Tlv> eco_to_asn_deleteEim(const Json &eco)
{
    if (!eco.is_object() || !eco.contains("eimId") || !eco["eimId"].is_string() ||
        eco.size() != 1) {
        LOG_ERROR("REST: order with bad deleteEim eCO: ", eco.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C9,
                     std::vector<Tlv>{Tlv::make_string(tag::CTX_0, eco["eimId"].get<std::string>())});
}

std::optional<Tlv> eco_to_asn_listEim(const Json &eco)
{
    if (!eco.is_object() || !eco.empty()) {
        LOG_ERROR("REST: order with bad listEim eCO: ", eco.dump());
        return std::nullopt;
    }
    return Tlv::make(tag::CTX_C11, std::vector<Tlv>{});
}

// ---------------------------------------------------------------------
// ipaconfig facility: custom IPAe applet configuration (see the custom
// IpaConfigRequest/IpaConfigResult definitions in
// asn1/sgp.32-1.2-Final_IPAe_configuration.asn). All types below live in an
// AUTOMATIC TAGS module; untagged SEQUENCE members/CHOICE alternatives
// therefore carry automatic context tags.
// ---------------------------------------------------------------------

// BOOLEAN content with a context tag.
Tlv make_boolean(uint32_t tag_value, bool value)
{
    return Tlv(tag_value, Bytes{static_cast<uint8_t>(value ? 0xFF : 0x00)});
}

// OCTET STRING (SIZE(octets)) holding an unsigned integer, big endian
// (Octet1/Octet2 of the applet configuration data).
std::optional<Tlv> make_sized_octet_integer(uint32_t tag_value, const Json &value, size_t octets)
{
    if (!value.is_number_integer())
        return std::nullopt;
    long v = value.get<long>();
    if (v < 0 || (octets < 8 && v >= (1L << (8 * octets))))
        return std::nullopt;
    return Tlv(tag_value, lpad_binary(integer_to_bytes(static_cast<uint64_t>(v)), 0, octets));
}

// Interpret an Octet1/Octet2/OctetTo16 content as an unsigned integer.
std::optional<int64_t> octet_integer(const Tlv &tlv)
{
    if (tlv.value.empty() || tlv.value.size() > 8)
        return std::nullopt;
    int64_t v = 0;
    for (uint8_t byte : tlv.value)
        v = (v << 8) | byte;
    return v;
}

// The trigger flags of ReasonForPollingType ([1]..[9] BOOLEAN OPTIONAL).
struct PollingFlag {
    const char *name;
    uint32_t tag;
};
const PollingFlag POLLING_FLAGS[] = {
    {"pollingAtPowerOn", tag::CTX_1},          {"pollingAtMCCChange", tag::CTX_2},
    {"pollingAtMNCChange", tag::CTX_3},        {"pollingAtImeiChange", tag::CTX_4},
    {"pollingAtRegularPeriod", tag::CTX_5},    {"pollingAtFallback", tag::CTX_6},
    {"pollingAtDeviceTrigViaApdu", tag::CTX_7}, {"pollingAtDeviceTrigViaStk", tag::CTX_8},
    {"pollingAtRemoteTrig", tag::CTX_9},
};

// The numeric members of PollingConfigData ('D1'..'D7', Octet2/OctetTo16
// coded with two octets).
struct PollingCounter {
    const char *name;
    uint32_t tag;
};
const PollingCounter POLLING_COUNTERS[] = {
    {"regularPollingPeriod", 0xD1},
    {"pollingInterval", 0xD2},
    {"pollingAfterStatusCountAtPowerToPLI", 0xD3},
    {"pollingAfterStatusCountAtPowerOn", 0xD4},
    {"pollingAfterPowerOnCount", 0xD5},
    {"pollingAfterStatusCountAtMccChange", 0xD6},
    {"pollingAfterStatusCountAtMncChange", 0xD7},
};

// PollingConfigData ::= SEQUENCE { pollingType [PRIVATE 16]
// ReasonForPollingType, regularPollingPeriod [PRIVATE 17] .. [PRIVATE 23] }.
// The JSON object carries the trigger flags and the counters side by side;
// re-tag the resulting SEQUENCE value with the wanted member tag.
std::optional<Tlv> polling_config_to_asn(const Json &cfg, uint32_t member_tag)
{
    if (!cfg.is_object())
        return std::nullopt;
    size_t known = 0;
    std::vector<Tlv> flags;
    for (const PollingFlag &flag : POLLING_FLAGS) {
        if (!cfg.contains(flag.name))
            continue;
        if (!cfg[flag.name].is_boolean())
            return std::nullopt;
        flags.push_back(make_boolean(flag.tag, cfg[flag.name].get<bool>()));
        known++;
    }
    // pollingType 'F0' is a mandatory member (the trigger flags mask)
    std::vector<Tlv> children{Tlv::make(0xF0, flags)};
    for (const PollingCounter &counter : POLLING_COUNTERS) {
        if (!cfg.contains(counter.name))
            continue;
        std::optional<Tlv> value = make_sized_octet_integer(counter.tag, cfg[counter.name], 2);
        if (!value)
            return std::nullopt;
        children.push_back(*value);
        known++;
    }
    if (cfg.size() != known)
        return std::nullopt;
    return Tlv(member_tag, Tlv::make(tag::SEQUENCE, children).value);
}

// ResilienceConfigData ::= SEQUENCE { fallbackAfterStatusCount [PRIVATE 24],
// rollbackAfterStatusCount [PRIVATE 25], resilienceBehavior [PRIVATE 26] }.
// The members of the nested ResilienceBehavior are given flattened in the
// same JSON object.
std::optional<Tlv> resilience_config_to_asn(const Json &cfg, uint32_t member_tag)
{
    if (!cfg.is_object())
        return std::nullopt;
    size_t known = 0;
    std::vector<Tlv> children;
    if (cfg.contains("fallbackAfterStatusCount")) {
        std::optional<Tlv> value =
            make_sized_octet_integer(0xD8, cfg["fallbackAfterStatusCount"], 2);
        if (!value)
            return std::nullopt;
        children.push_back(*value);
        known++;
    }
    if (cfg.contains("rollbackAfterStatusCount")) {
        std::optional<Tlv> value =
            make_sized_octet_integer(0xD9, cfg["rollbackAfterStatusCount"], 2);
        if (!value)
            return std::nullopt;
        children.push_back(*value);
        known++;
    }
    // ResilienceBehavior ::= SEQUENCE { triggerFallbackUnreachableEim [1]
    // BOOLEAN, triggerRollbackUnreachableEim [2] BOOLEAN,
    // fallbackMechanismType [3] Octet1, ignoreNSEDuringMonitoring [4] Octet1 }
    std::vector<Tlv> behavior;
    if (cfg.contains("triggerFallbackUnreachableEim")) {
        if (!cfg["triggerFallbackUnreachableEim"].is_boolean())
            return std::nullopt;
        behavior.push_back(
            make_boolean(tag::CTX_1, cfg["triggerFallbackUnreachableEim"].get<bool>()));
        known++;
    }
    if (cfg.contains("triggerRollbackUnreachableEim")) {
        if (!cfg["triggerRollbackUnreachableEim"].is_boolean())
            return std::nullopt;
        behavior.push_back(
            make_boolean(tag::CTX_2, cfg["triggerRollbackUnreachableEim"].get<bool>()));
        known++;
    }
    if (cfg.contains("fallbackMechanismType")) {
        // '00': fallback attribute as defined in SGP.32, '01': round robin
        const Json &type = cfg["fallbackMechanismType"];
        long value;
        if (type.is_string() && type.get<std::string>() == "fallbackAttribute")
            value = 0;
        else if (type.is_string() && type.get<std::string>() == "roundRobin")
            value = 1;
        else if (type.is_number_integer() && type.get<long>() >= 0 && type.get<long>() <= 1)
            value = type.get<long>();
        else
            return std::nullopt;
        behavior.push_back(Tlv(tag::CTX_3, Bytes{static_cast<uint8_t>(value)}));
        known++;
    }
    if (cfg.contains("ignoreNSEDuringMonitoring")) {
        std::optional<Tlv> value =
            make_sized_octet_integer(tag::CTX_4, cfg["ignoreNSEDuringMonitoring"], 1);
        if (!value)
            return std::nullopt;
        behavior.push_back(*value);
        known++;
    }
    if (!behavior.empty())
        children.push_back(Tlv::make(tag::ResilienceBehavior, behavior));
    if (cfg.size() != known || children.empty())
        return std::nullopt;
    return Tlv(member_tag, Tlv::make(tag::SEQUENCE, children).value);
}

// IpaProfileConfigData ::= SEQUENCE { pollingConfig [0] PollingConfigData
// OPTIONAL, resilienceConfig [1] ResilienceConfigData OPTIONAL } (automatic
// tags), re-tagged with the wanted member/alternative tag.
std::optional<Tlv> profile_config_to_asn(const Json &data, uint32_t member_tag)
{
    if (!data.is_object())
        return std::nullopt;
    size_t known = 0;
    std::vector<Tlv> children;
    if (data.contains("pollingConfig")) {
        std::optional<Tlv> polling = polling_config_to_asn(data["pollingConfig"], tag::CTX_C0);
        if (!polling)
            return std::nullopt;
        children.push_back(*polling);
        known++;
    }
    if (data.contains("resilienceConfig")) {
        std::optional<Tlv> resilience =
            resilience_config_to_asn(data["resilienceConfig"], tag::CTX_C1);
        if (!resilience)
            return std::nullopt;
        children.push_back(*resilience);
        known++;
    }
    if (data.size() != known || children.empty())
        return std::nullopt;
    return Tlv(member_tag, Tlv::make(tag::SEQUENCE, children).value);
}

// IpaConfigurationData ::= SEQUENCE { connectionRetries [PRIVATE 1] Octet1
// OPTIONAL, smartRetryDelay [PRIVATE 2] Octet2 OPTIONAL }
std::optional<Tlv> ipa_configuration_data_to_asn(const Json &data, uint32_t member_tag)
{
    if (!data.is_object())
        return std::nullopt;
    size_t known = 0;
    std::vector<Tlv> children;
    if (data.contains("connectionRetries")) {
        std::optional<Tlv> value = make_sized_octet_integer(0xC1, data["connectionRetries"], 1);
        if (!value)
            return std::nullopt;
        children.push_back(*value);
        known++;
    }
    if (data.contains("smartRetryDelay")) {
        std::optional<Tlv> value = make_sized_octet_integer(0xC2, data["smartRetryDelay"], 2);
        if (!value)
            return std::nullopt;
        children.push_back(*value);
        known++;
    }
    if (data.size() != known || children.empty())
        return std::nullopt;
    return Tlv(member_tag, Tlv::make(tag::SEQUENCE, children).value);
}

// Convert one entry of an ipaconfig order into a
// ReadIpaConfigOperation/WriteIpaConfigOperation alternative. "is_read"
// reports which of the two CHOICEs the entry belongs to.
std::optional<Tlv> ipaconfig_operation_to_asn(const Json &entry, bool &is_read)
{
    if (!entry.is_object() || entry.size() != 1) {
        LOG_ERROR("REST: order with unknown/unsupported ipaconfig operation: ", entry.dump());
        return std::nullopt;
    }
    auto it = entry.begin();
    const std::string kind = it.key();
    const Json &params = it.value();
    std::optional<Tlv> converted;

    // ReadIpaConfigOperation ::= CHOICE { readIpaConfig [1] SEQUENCE {},
    // readDefaultProfileConfig [3] SEQUENCE {}, readSpecificProfileConfig [5]
    // SEQUENCE { iccid '5A' } }
    is_read = true;
    if (kind == "readIpaConfig") {
        if (!params.is_object() || !params.empty())
            converted = std::nullopt;
        else
            converted = Tlv::make(tag::CTX_C1, std::vector<Tlv>{});
    } else if (kind == "readDefaultProfileConfig") {
        if (!params.is_object() || !params.empty())
            converted = std::nullopt;
        else
            converted = Tlv::make(tag::CTX_C3, std::vector<Tlv>{});
    } else if (kind == "readSpecificProfileConfig") {
        std::optional<Bytes> iccid = json_hex(params, "iccid");
        if (!iccid || params.size() != 1)
            converted = std::nullopt;
        else
            converted = Tlv::make(tag::CTX_C5,
                                  std::vector<Tlv>{Tlv::make(tag::APP_ICCID, *iccid)});
    }
    // WriteIpaConfigOperation ::= CHOICE { writeIpaConfig [2]
    // IpaConfigurationData, writeDefaultProfileConfig [4]
    // IpaProfileConfigData, addOrUpdateSpecificProfileConfig [6] SEQUENCE {
    // iccid '5A', specificProfileConfigData IpaProfileConfigData },
    // deleteSpecificProfileConfig [7] SEQUENCE { iccid '5A' } }
    else if (kind == "writeIpaConfig") {
        is_read = false;
        converted = ipa_configuration_data_to_asn(params, tag::CTX_C2);
    } else if (kind == "writeDefaultProfileConfig") {
        is_read = false;
        converted = profile_config_to_asn(params, tag::CTX_C4);
    } else if (kind == "addOrUpdateSpecificProfileConfig") {
        is_read = false;
        std::optional<Bytes> iccid = json_hex(params, "iccid");
        std::optional<Tlv> config;
        if (params.is_object() && params.contains("specificProfileConfigData"))
            config = profile_config_to_asn(params["specificProfileConfigData"], tag::SEQUENCE);
        if (!iccid || !config || params.size() != 2)
            converted = std::nullopt;
        else
            converted = Tlv::make(tag::CTX_C6,
                                  std::vector<Tlv>{Tlv::make(tag::APP_ICCID, *iccid), *config});
    } else if (kind == "deleteSpecificProfileConfig") {
        is_read = false;
        std::optional<Bytes> iccid = json_hex(params, "iccid");
        if (!iccid || params.size() != 1)
            converted = std::nullopt;
        else
            converted = Tlv::make(tag::CTX_C7,
                                  std::vector<Tlv>{Tlv::make(tag::APP_ICCID, *iccid)});
    } else {
        LOG_ERROR("REST: order with unknown/unsupported ipaconfig operation: ", entry.dump());
        return std::nullopt;
    }

    if (!converted)
        LOG_ERROR("REST: order with bad ipaconfig operation: ", entry.dump());
    return converted;
}

// Format the EuiccPackageSigned SEQUENCE around a generated euiccPackage
// CHOICE (psmoList/ecoList).
std::optional<Tlv> format_euiccPackageSigned(const std::optional<Tlv> &euicc_package,
                                             const Bytes &eid_value, const Bytes &transaction_id)
{
    if (!euicc_package)
        return std::nullopt;
    std::optional<long> counter = db::euicc_counter_tick(binary_to_hex(eid_value));
    if (!counter)
        return std::nullopt;
    // EuiccPackageSigned ::= SEQUENCE { eimId [0], eidValue '5A',
    // counterValue [1], transactionId [2], euiccPackage }
    return Tlv::make(tag::SEQUENCE,
                     std::vector<Tlv>{
                         Tlv::make_string(tag::CTX_0, config().eim_id),
                         Tlv::make(tag::APP_ICCID, eid_value),
                         Tlv::make_integer(tag::CTX_1, *counter),
                         Tlv::make(tag::CTX_2, transaction_id),
                         *euicc_package,
                     });
}

// Convert a single order entry like {"enable": {...}} using the given
// per-operation conversion.
template <typename Fn>
std::optional<std::vector<Tlv>> convert_order_list(const Json &order, const char *list_key, Fn fn)
{
    if (!order.is_object() || !order.contains(list_key) || !order[list_key].is_array())
        return std::nullopt;
    std::vector<Tlv> out;
    for (const Json &entry : order[list_key]) {
        std::optional<Tlv> converted = fn(entry);
        if (!converted) {
            // At least one entry has failed the conversion from JSON to ASN.1
            return std::nullopt;
        }
        out.push_back(*converted);
    }
    return out;
}

const char *profile_state_name(int64_t v)
{
    switch (v) {
    case 0:
        return "disabled";
    case 1:
        return "enabled";
    default:
        return nullptr;
    }
}

Json member_or_skip_int(Json &obj, const char *key, const Tlv &parent, uint32_t child_tag,
                        const char *(*namefn)(int64_t))
{
    std::optional<Tlv> child = parent.find(child_tag);
    if (!child)
        return Json();
    int64_t v = child->as_integer();
    if (namefn != nullptr) {
        const char *name = namefn(v);
        if (name != nullptr) {
            obj[key] = name;
            return Json();
        }
    }
    obj[key] = v;
    return Json();
}

// ProfileInfo ('E3') to JSON
Json profile_info_to_json(const Tlv &profile_info)
{
    Json out = Json::object();
    if (auto iccid = profile_info.find(tag::APP_ICCID))
        out["iccid"] = binary_to_hex(iccid->value);
    if (auto isdp_aid = profile_info.find(tag::APP_ISDP_AID))
        out["isdpAid"] = binary_to_hex(isdp_aid->value);
    member_or_skip_int(out, "profileState", profile_info, tag::ProfileState, profile_state_name);
    if (auto nickname = profile_info.find(tag::ProfileNickname))
        out["profileNickname"] = nickname->as_string();
    if (auto spn = profile_info.find(0x91))
        out["serviceProviderName"] = spn->as_string();
    if (auto name = profile_info.find(0x92))
        out["profileName"] = name->as_string();
    member_or_skip_int(out, "iconType", profile_info, 0x93, [](int64_t v) -> const char * {
        return v == 0 ? "jpg" : (v == 1 ? "png" : nullptr);
    });
    if (auto icon = profile_info.find(0x94))
        out["icon"] = binary_to_hex(icon->value);
    member_or_skip_int(out, "profileClass", profile_info, 0x95, [](int64_t v) -> const char * {
        switch (v) {
        case 0:
            return "test";
        case 1:
            return "provisioning";
        case 2:
            return "operational";
        default:
            return nullptr;
        }
    });
    // SGP.32 v1.2 flags: fallbackAttribute [38] '9F26' BOOLEAN,
    // fallbackAllowed [103] '9F67' BOOLEAN, ecallIndication [123] '9F7B'
    // BOOLEAN - the fallback PSMOs are orderable, so their state must be
    // visible.
    if (auto fallback = profile_info.find(tag::FallbackAttribute))
        out["fallbackAttribute"] = fallback->as_integer() != 0;
    if (auto fallback_allowed = profile_info.find(tag::FallbackAllowed))
        out["fallbackAllowed"] = fallback_allowed->as_integer() != 0;
    if (auto ecall = profile_info.find(tag::EcallIndication))
        out["ecallIndication"] = ecall->as_integer() != 0;
    // TODO: also extract useful information from the following (optional)
    // fields: notificationConfigurationInfo, profileOwner, dpProprietaryData,
    // profilePolicyRules, serviceSpecificDataStoredInEuicc
    return out;
}

Json result_to_json_listProfileInfoResult(const Tlv &list_profile_info_result)
{
    // SGP32-ProfileInfoListResponse ::= CHOICE { profileInfoListOk [A0]
    // SEQUENCE OF ProfileInfo, profileInfoListError [81] }
    std::vector<Tlv> alts = list_profile_info_result.children();
    if (alts.size() == 1 && alts[0].tag == tag::CTX_C0) {
        Json list = Json::array();
        for (const Tlv &profile_info : alts[0].children())
            list.push_back(profile_info_to_json(profile_info));
        return Json{{"listProfileInfoResult",
                     Json{{"finalResult", "successResult"}, {"profileInfoList", list}}}};
    }
    return Json{{"listProfileInfoResult", Json{{"finalResult", "errorResult"}}}};
}

Json result_to_json_listEimResult(const Tlv &list_eim_result)
{
    // ListEimResult ::= CHOICE { eimIdList [A0] SEQUENCE OF EimIdInfo,
    // listEimError [81] }
    std::vector<Tlv> alts = list_eim_result.children();
    if (alts.size() == 1 && alts[0].tag == tag::CTX_C0) {
        Json list = Json::array();
        for (const Tlv &eim_id_info : alts[0].children()) {
            Json entry = Json::object();
            if (auto eim_id = eim_id_info.find(tag::CTX_0))
                entry["eimId"] = eim_id->as_string();
            if (auto eim_id_type = eim_id_info.find(tag::CTX_4)) {
                entry["eimIdType"] =
                    named_integer(eim_id_type->as_integer(), {{1, "eimIdTypeOid"},
                                                              {2, "eimIdTypeFqdn"},
                                                              {3, "eimIdTypeProprietary"}});
            }
            list.push_back(entry);
        }
        return Json{
            {"listEimResult", Json{{"finalResult", "successResult"}, {"eimIdList", list}}}};
    }
    return Json{{"listEimResult", Json{{"finalResult", "errorResult"}}}};
}

Json result_to_json_addEimResult(const Tlv &add_eim_result)
{
    // AddEimResult ::= CHOICE { associationToken [4] INTEGER,
    // addEimResultCode INTEGER }
    std::vector<Tlv> alts = add_eim_result.children();
    if (alts.size() == 1 && alts[0].tag == tag::CTX_4) {
        return Json{{"addEimResult", Json{{"addEimResultCode", "ok"},
                                          {"associationToken", alts[0].as_integer()}}}};
    }
    if (alts.size() == 1 && alts[0].tag == tag::INTEGER) {
        return Json{{"addEimResult",
                     Json{{"addEimResultCode",
                           named_integer(alts[0].as_integer(), {{0, "ok"},
                                                                {1, "insufficientMemory"},
                                                                {3, "ciPKUnknown"},
                                                                {5, "invalidAssociationToken"},
                                                                {6, "counterValueOutOfRange"},
                                                                {7, "commandError"},
                                                                {127, "undefinedError"}})}}}};
    }
    return Json{{"addEimResult", Json{{"addEimResultCode", "malformedResult"}}}};
}

Json result_to_json_getRATResult(const Tlv &get_rat_result)
{
    // RulesAuthorisationTable ::= SEQUENCE OF ProfilePolicyAuthorisationRule
    // (the [6] choice alternative implicitly re-tags the outer SEQUENCE OF,
    // so the children here are the ProfilePolicyAuthorisationRule entries)
    Json table = Json::array();
    for (const Tlv &rule : get_rat_result.children()) {
        Json entry = Json::object();
        Json operators = Json::array();
        std::optional<Tlv> ppr_ids = rule.find(tag::CTX_0);
        std::optional<Tlv> allowed_operators = rule.find(tag::CTX_C1);
        std::optional<Tlv> ppr_flags = rule.find(tag::CTX_2);
        entry["pprUpdateControl"] = ppr_ids && ppr_ids->bitstring_bit(0);
        entry["ppr1"] = ppr_ids && ppr_ids->bitstring_bit(1);
        entry["ppr2"] = ppr_ids && ppr_ids->bitstring_bit(2);
        if (allowed_operators) {
            for (const Tlv &op : allowed_operators->children()) {
                Json op_json = Json::object();
                if (auto mcc_mnc = op.find(tag::CTX_0))
                    op_json["mccMnc"] = binary_to_hex(mcc_mnc->value);
                if (auto gid1 = op.find(tag::CTX_1))
                    op_json["gid1"] = binary_to_hex(gid1->value);
                if (auto gid2 = op.find(tag::CTX_2))
                    op_json["gid2"] = binary_to_hex(gid2->value);
                operators.push_back(op_json);
            }
        }
        entry["allowedOperators"] = operators;
        entry["consentRequired"] = ppr_flags && ppr_flags->bitstring_bit(0);
        table.push_back(entry);
    }
    return Json{{"getRATResult", table}};
}

Json euicc_result_data_to_json(const Tlv &result_data)
{
    // v1.2 result vocabularies (Annex C). named_integer renders unknown
    // values as plain numbers, so codes a future release adds never throw.
    static const std::initializer_list<std::pair<int64_t, const char *>> enable_result_names = {
        {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInDisabledState"},
        {3, "disallowedByPolicy"}, {5, "catBusy"}, {20, "rollbackNotAvailable"},
        {127, "undefinedError"}};
    static const std::initializer_list<std::pair<int64_t, const char *>> disable_result_names = {
        {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInEnabledState"},
        {3, "disallowedByPolicy"}, {5, "catBusy"}, {127, "undefinedError"}};
    static const std::initializer_list<std::pair<int64_t, const char *>> delete_result_names = {
        {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInDisabledState"},
        {3, "disallowedByPolicy"}, {20, "rollbackNotAvailable"},
        {21, "returnFallbackProfile"}, {127, "undefinedError"}};

    switch (result_data.tag) {
    case tag::CTX_3: // enableResult
        return Json{{"enableResult", named_integer(result_data.as_integer(), enable_result_names)}};
    case tag::CTX_4: // disableResult
        return Json{{"disableResult", named_integer(result_data.as_integer(), disable_result_names)}};
    case tag::CTX_5: // deleteResult
        return Json{{"deleteResult", named_integer(result_data.as_integer(), delete_result_names)}};
    case tag::ProfileInfoListResponse: // listProfileInfoResult
        return result_to_json_listProfileInfoResult(result_data);
    case tag::CTX_C6: // getRATResult
        return result_to_json_getRATResult(result_data);
    case tag::CTX_7: // configureImmediateEnableResult (v1.2 name)
        return Json{{"configureImmediateEnableResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {1, "insufficientMemory"},
                                    {5, "commandError"}, {7, "commandError"},
                                    {127, "undefinedError"}})}};
    case tag::SetDefaultDpAddressRequest: { // setDefaultDpAddressResult 'BF65'
        std::optional<Tlv> code = result_data.find(tag::CTX_0);
        return Json{{"setDefaultDpAddressResult",
                     named_integer(code ? code->as_integer() : 127,
                                   {{0, "ok"}, {127, "undefinedError"}})}};
    }
    case tag::CTX_C8: // addEimResult
        return result_to_json_addEimResult(result_data);
    case tag::CTX_9: // deleteEimResult
        return Json{{"deleteEimResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {1, "eimNotFound"}, {2, "lastEimDeleted"},
                                    {7, "commandError"}, {127, "undefinedError"}})}};
    case tag::CTX_10: // updateEimResult
        return Json{{"updateEimResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {1, "eimNotFound"}, {3, "ciPKUnknown"},
                                    {6, "counterValueOutOfRange"}, {7, "commandError"},
                                    {127, "undefinedError"}})}};
    case tag::CTX_C11: // listEimResult
        return result_to_json_listEimResult(result_data);
    case tag::CTX_12: // rollbackResult
        return Json{{"rollbackResult",
                     named_integer(result_data.as_integer(), {{0, "ok"}, {127, "undefinedError"}})}};
    case tag::CTX_13: // setFallbackAttributeResult (SGP.32 v1.2)
        return Json{{"setFallbackAttributeResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "fallbackNotAllowed"},
                                    {3, "fallbackProfileEnabled"}, {127, "undefinedError"}})}};
    case tag::CTX_14: // unsetFallbackAttributeResult (SGP.32 v1.2)
        return Json{{"unsetFallbackAttributeResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {2, "noFallbackAttribute"},
                                    {3, "fallbackProfileEnabled"}, {7, "commandError"},
                                    {127, "undefinedError"}})}};
    case tag::INTEGER: // processingTerminated
        return Json{{"processingTerminated",
                     named_integer(result_data.as_integer(),
                                   {{1, "resultSizeOverflow"}, {2, "unknownOrDamagedCommand"},
                                    {3, "interruption"}, {127, "undefinedError"}})}};
    default:
        return Json{{"error", "malformedResult"}};
    }
}

// -- decoding of the IpaConfigResult data back to JSON --

// PollingConfigData to JSON (reverse of polling_config_to_asn).
Json polling_config_to_json(const Tlv &polling_config)
{
    Json out = Json::object();
    if (auto polling_type = polling_config.find(0xF0)) {
        for (const PollingFlag &flag : POLLING_FLAGS) {
            if (auto value = polling_type->find(flag.tag))
                out[flag.name] = !value->value.empty() && value->value[0] != 0;
        }
    }
    for (const PollingCounter &counter : POLLING_COUNTERS) {
        if (auto value = polling_config.find(counter.tag)) {
            if (auto number = octet_integer(*value))
                out[counter.name] = *number;
        }
    }
    return out;
}

// ResilienceConfigData to JSON (reverse of resilience_config_to_asn, the
// ResilienceBehavior members flattened).
Json resilience_config_to_json(const Tlv &resilience_config)
{
    Json out = Json::object();
    if (auto fallback = resilience_config.find(0xD8)) {
        if (auto number = octet_integer(*fallback))
            out["fallbackAfterStatusCount"] = *number;
    }
    if (auto rollback = resilience_config.find(0xD9)) {
        if (auto number = octet_integer(*rollback))
            out["rollbackAfterStatusCount"] = *number;
    }
    if (auto behavior = resilience_config.find(tag::ResilienceBehavior)) {
        if (auto trigger = behavior->find(tag::CTX_1))
            out["triggerFallbackUnreachableEim"] = !trigger->value.empty() &&
                                                   trigger->value[0] != 0;
        if (auto trigger = behavior->find(tag::CTX_2))
            out["triggerRollbackUnreachableEim"] = !trigger->value.empty() &&
                                                   trigger->value[0] != 0;
        if (auto type = behavior->find(tag::CTX_3)) {
            if (auto number = octet_integer(*type))
                out["fallbackMechanismType"] = *number == 0   ? Json("fallbackAttribute")
                                               : *number == 1 ? Json("roundRobin")
                                                              : Json(*number);
        }
        if (auto ignore = behavior->find(tag::CTX_4)) {
            if (auto number = octet_integer(*ignore))
                out["ignoreNSEDuringMonitoring"] = *number;
        }
    }
    return out;
}

// IpaProfileConfigData to JSON.
Json profile_config_data_to_json(const Tlv &data)
{
    Json out = Json::object();
    if (auto polling = data.find(tag::CTX_C0))
        out["pollingConfig"] = polling_config_to_json(*polling);
    if (auto resilience = data.find(tag::CTX_C1))
        out["resilienceConfig"] = resilience_config_to_json(*resilience);
    return out;
}

// IpaConfigurationData to JSON.
Json ipa_configuration_data_to_json(const Tlv &data)
{
    Json out = Json::object();
    if (auto retries = data.find(0xC1)) {
        if (auto number = octet_integer(*retries))
            out["connectionRetries"] = *number;
    }
    if (auto delay = data.find(0xC2)) {
        if (auto number = octet_integer(*delay))
            out["smartRetryDelay"] = *number;
    }
    return out;
}

// One IpaConfigResultData CHOICE entry ([1]..[7], explicit wrappers around
// the per-operation result CHOICEs) to JSON.
Json ipa_config_result_data_to_json(const Tlv &result_data)
{
    struct ResultSpec {
        uint32_t tag;
        const char *name;
        bool profile_config; // data alternative is an IpaProfileConfigData
        std::initializer_list<std::pair<int64_t, const char *>> errors;
    };
    static const std::initializer_list<std::pair<int64_t, const char *>> plain_errors = {
        {127, "undefinedError"}};
    static const std::initializer_list<std::pair<int64_t, const char *>> iccid_errors = {
        {1, "iccidOrAidNotFound"}, {127, "undefinedError"}};
    static const ResultSpec specs[] = {
        {tag::CTX_C1, "readIpaConfigResult", false, plain_errors},
        {tag::CTX_C2, "writeIpaConfigResult", false, plain_errors},
        {tag::CTX_C3, "readDefaultProfileConfigResult", true, plain_errors},
        {tag::CTX_C4, "writeDefaultProfileConfigResult", true, plain_errors},
        {tag::CTX_C5, "readSpecificProfileConfig", true, iccid_errors},
        {tag::CTX_C6, "addOrUpdateSpecificProfileConfig", true, iccid_errors},
    };

    // deleteSpecificProfileConfigResult [7] ::= CHOICE { ok [0] NULL,
    // errorCode [1] }
    if (result_data.tag == tag::CTX_C7) {
        std::vector<Tlv> alts = result_data.children();
        if (alts.size() == 1 && alts[0].tag == tag::CTX_0)
            return Json{{"deleteSpecificProfileConfig", Json{{"result", "ok"}}}};
        if (alts.size() == 1 && alts[0].tag == tag::CTX_1)
            return Json{{"deleteSpecificProfileConfig",
                         Json{{"result", named_integer(alts[0].as_integer(), iccid_errors)}}}};
        return Json{{"deleteSpecificProfileConfig", Json{{"result", "malformedResult"}}}};
    }

    for (const ResultSpec &spec : specs) {
        if (result_data.tag != spec.tag)
            continue;
        // the per-operation results are CHOICEs of the (merged) configuration
        // data [0] and an errorCode [1]
        std::vector<Tlv> alts = result_data.children();
        if (alts.size() == 1 && alts[0].tag == tag::CTX_C0) {
            Json config = spec.profile_config ? profile_config_data_to_json(alts[0])
                                              : ipa_configuration_data_to_json(alts[0]);
            return Json{{spec.name, Json{{"result", "ok"}, {"config", config}}}};
        }
        if (alts.size() == 1 && alts[0].tag == tag::CTX_1)
            return Json{{spec.name,
                         Json{{"result", named_integer(alts[0].as_integer(), spec.errors)}}}};
        return Json{{spec.name, Json{{"result", "malformedResult"}}}};
    }
    return Json{{"error", "malformedResult"}};
}

} // namespace

Json named_integer(int64_t value,
                   const std::initializer_list<std::pair<int64_t, const char *>> &names)
{
    for (const auto &[num, name] : names) {
        if (num == value)
            return Json(name);
    }
    return Json(value);
}

Json euicc_package_error_code(int64_t value)
{
    return named_integer(value, {{3, "invalidEid"},
                                 {4, "replayError"},
                                 {6, "counterValueOutOfRange"},
                                 {15, "sizeOverflow"},
                                 {127, "undefinedError"}});
}

Json eim_package_error(int64_t value)
{
    return named_integer(value, {{1, "invalidPackageFormat"},
                                 {2, "unknownPackage"},
                                 {127, "undefinedError"}});
}

std::optional<Tlv> psmo_order_to_euiccPackageSigned(const Json &order, const Bytes &eid_value,
                                                    const Bytes &transaction_id)
{
    auto convert = [](const Json &psmo_order) -> std::optional<Tlv> {
        if (!psmo_order.is_object() || psmo_order.size() != 1) {
            LOG_ERROR("REST: order with unknown/unsupported PSMO: ", psmo_order.dump());
            return std::nullopt;
        }
        auto it = psmo_order.begin();
        const std::string kind = it.key();
        const Json &psmo = it.value();
        if (kind == "enable")
            return psmo_to_asn_enable(psmo);
        if (kind == "disable")
            return psmo_to_asn_disable(psmo);
        if (kind == "delete")
            return psmo_to_asn_delete(psmo);
        if (kind == "listProfileInfo")
            return psmo_to_asn_listProfileInfo(psmo);
        if (kind == "getRAT")
            return psmo_to_asn_getRAT(psmo);
        if (kind == "configureImmediateEnable")
            return psmo_to_asn_configureImmediateEnable(psmo);
        if (kind == "configureAutoEnable") // deprecated v1.0 name
            return psmo_to_asn_configureImmediateEnable(psmo);
        if (kind == "setDefaultDpAddress")
            return psmo_to_asn_setDefaultDpAddress(psmo);
        if (kind == "setFallbackAttribute")
            return psmo_to_asn_setFallbackAttribute(psmo);
        if (kind == "unsetFallbackAttribute")
            return psmo_to_asn_unsetFallbackAttribute(psmo);
        LOG_ERROR("REST: order with unknown/unsupported PSMO: ", psmo_order.dump());
        return std::nullopt;
    };

    std::optional<std::vector<Tlv>> psmo_list = convert_order_list(order, "psmo", convert);
    if (!psmo_list)
        return std::nullopt;

    // Package ordering constraints (SGP.32 2.11.1.1.3), validated at build
    // time so an invalid combination never burns a counterValue on-card:
    // at most one enable, at most one disable, no listProfileInfo after a
    // state-changing PSMO, and no enable-with-rollback combined with a
    // delete (the rollback target must not be deleted; without knowing the
    // currently enabled profile the combination is blocked conservatively).
    {
        int enables = 0, disables = 0;
        bool state_changed = false, rollback_enable = false, has_delete = false, bad = false;
        const Json &list = order["psmo"];
        for (const Json &entry : list) {
            if (!entry.is_object() || entry.size() != 1)
                continue;
            const std::string kind = entry.begin().key();
            if (kind == "enable") {
                enables++;
                state_changed = true;
                const Json &psmo = entry.begin().value();
                if (psmo.is_object() && psmo.value("rollback", false))
                    rollback_enable = true;
            } else if (kind == "disable") {
                disables++;
                state_changed = true;
            } else if (kind == "delete") {
                has_delete = true;
                state_changed = true;
            } else if (kind == "listProfileInfo" && state_changed) {
                LOG_ERROR("REST: listProfileInfo after a state-changing PSMO "
                          "(2.11.1.1.3): ", order.dump());
                bad = true;
            }
        }
        if (enables > 1 || disables > 1) {
            LOG_ERROR("REST: more than one enable/disable PSMO in a package "
                      "(2.11.1.1.3): ", order.dump());
            bad = true;
        }
        if (rollback_enable && has_delete) {
            LOG_ERROR("REST: enable-with-rollback combined with delete "
                      "(the rollback target must not be deleted): ", order.dump());
            bad = true;
        }
        if (bad)
            return std::nullopt;
    }

    // EuiccPackage ::= CHOICE { psmoList [A0] SEQUENCE OF Psmo, ecoList [A1] }
    Tlv euicc_package = Tlv::make(tag::CTX_C0, *psmo_list);
    return format_euiccPackageSigned(euicc_package, eid_value, transaction_id);
}

std::optional<Tlv> eco_order_to_euiccPackageSigned(const Json &order, const Bytes &eid_value,
                                                   const Bytes &transaction_id)
{
    auto convert = [](const Json &eco_order) -> std::optional<Tlv> {
        if (!eco_order.is_object() || eco_order.size() != 1) {
            LOG_ERROR("REST: order with unknown/unsupported eCO: ", eco_order.dump());
            return std::nullopt;
        }
        auto it = eco_order.begin();
        const std::string kind = it.key();
        const Json &eco = it.value();
        if (kind == "addEim")
            return eco_to_asn_addEim(eco, tag::CTX_C8);
        if (kind == "deleteEim")
            return eco_to_asn_deleteEim(eco);
        if (kind == "updateEim")
            return eco_to_asn_addEim(eco, tag::CTX_C10);
        if (kind == "listEim")
            return eco_to_asn_listEim(eco);
        LOG_ERROR("REST: order with unknown/unsupported eCO: ", eco_order.dump());
        return std::nullopt;
    };

    std::optional<std::vector<Tlv>> eco_list = convert_order_list(order, "eco", convert);
    if (!eco_list)
        return std::nullopt;
    Tlv euicc_package = Tlv::make(tag::CTX_C1, *eco_list);
    return format_euiccPackageSigned(euicc_package, eid_value, transaction_id);
}

std::optional<Tlv> edr_order_to_ipaEuiccDataRequest(const Json &order)
{
    if (!order.is_object() || !order.contains("edr") || !order["edr"].is_object())
        return std::nullopt;
    const Json &edr = order["edr"];
    std::optional<Bytes> tag_list = json_hex(edr, "tagList");
    if (!tag_list)
        return std::nullopt;
    // IpaEuiccDataRequest v1.2 ::= [82] SEQUENCE { tagList '5C',
    //   euiccCiPKIdentifierToBeUsed OCTET STRING ('04') OPTIONAL,
    //   searchCriteriaNotification [1] CHOICE { seqNumber [0],
    //     profileManagementOperation [1] } OPTIONAL,
    //   searchCriteriaEuiccPackageResult [2] CHOICE { seqNumber [0] } OPT,
    //   eimTransactionId [3] '83' OPTIONAL }
    // Cross-checked DER: BF52 { 5C .. 04 .. A1{80 ..} A2{80 ..} 83 .. }.
    size_t known = 1;
    std::vector<Tlv> children{Tlv::make(tag::APP_TAG_LIST, *tag_list)};
    // v1.2 name euiccCiPKIdentifierToBeUsed; the v1.0 name euiccCiPKId is
    // still accepted as input.
    for (const char *key : {"euiccCiPKIdentifierToBeUsed", "euiccCiPKId"}) {
        if (edr.contains(key)) {
            std::optional<Bytes> pkid = json_hex(edr, key);
            if (!pkid)
                return std::nullopt;
            children.push_back(Tlv::make(tag::OCTET_STRING, *pkid));
            known++;
            break;
        }
    }
    if (edr.contains("searchCriteriaNotification")) {
        const Json &sc = edr["searchCriteriaNotification"];
        std::optional<Tlv> alternative;
        if (sc.is_object() && sc.contains("seqNumber") && sc["seqNumber"].is_number_integer())
            alternative = Tlv::make_integer(tag::CTX_0, sc["seqNumber"].get<long>());
        else if (sc.is_object() && sc.contains("profileManagementOperation")) {
            std::optional<Bytes> bits = json_hex(sc, "profileManagementOperation");
            if (bits)
                alternative = Tlv::make(tag::CTX_1, *bits);
        }
        if (!alternative)
            return std::nullopt;
        children.push_back(Tlv::make(tag::CTX_C1, std::vector<Tlv>{*alternative}));
        known++;
    }
    if (edr.contains("searchCriteriaEuiccPackageResult")) {
        const Json &sc = edr["searchCriteriaEuiccPackageResult"];
        if (!sc.is_object() || !sc.contains("seqNumber") || !sc["seqNumber"].is_number_integer())
            return std::nullopt;
        children.push_back(Tlv::make(
            tag::CTX_C2,
            std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, sc["seqNumber"].get<long>())}));
        known++;
    }
    if (edr.size() != known)
        return std::nullopt;
    return Tlv::make(tag::IpaEuiccDataRequest, children);
}

std::optional<Tlv> ipaconfig_order_to_ipaConfigRequestSigned(const Json &order,
                                                             const Bytes &eid_value,
                                                             const Bytes &transaction_id)
{
    // Custom-order passthrough (operator ASN.1 channel): the order carries
    // the IpaConfigOperation DER verbatim.
    if (order.is_object() && order.contains("ipaconfigDer") && order["ipaconfigDer"].is_string()) {
        try {
            Bytes der = hex_to_binary(order["ipaconfigDer"].get<std::string>());
            Tlv operation_list = Tlv::parse_all(der);
            if (operation_list.tag != tag::CTX_C0 && operation_list.tag != tag::CTX_C1)
                throw std::runtime_error("not an IpaConfigOperation");
            return Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                                Tlv::make_string(tag::CTX_0, config().eim_id),
                                                Tlv::make(tag::APP_ICCID, eid_value),
                                                Tlv::make(tag::CTX_2, transaction_id),
                                                operation_list,
                                            });
        } catch (const std::exception &e) {
            LOG_ERROR("REST: bad ipaconfig DER passthrough order: ", e.what());
            return std::nullopt;
        }
    }
    if (!order.is_object() || !order.contains("ipaconfig") || !order["ipaconfig"].is_array() ||
        order["ipaconfig"].empty()) {
        LOG_ERROR("REST: malformed ipaconfig order: ", order.dump());
        return std::nullopt;
    }
    // IpaConfigOperation ::= CHOICE { readOperationList [0] SEQUENCE OF
    // ReadIpaConfigOperation, writeOperationList [1] SEQUENCE OF
    // WriteIpaConfigOperation }: read and write operations cannot be mixed
    // within one request.
    std::vector<Tlv> operations;
    bool list_is_read = false;
    for (const Json &entry : order["ipaconfig"]) {
        bool is_read = false;
        std::optional<Tlv> converted = ipaconfig_operation_to_asn(entry, is_read);
        if (!converted)
            return std::nullopt;
        if (!operations.empty() && is_read != list_is_read) {
            LOG_ERROR("REST: ipaconfig order mixes read and write operations: ", order.dump());
            return std::nullopt;
        }
        list_is_read = is_read;
        operations.push_back(*converted);
    }
    Tlv operation_list = Tlv::make(list_is_read ? tag::CTX_C0 : tag::CTX_C1, operations);

    // IpaConfigRequestSigned ::= SEQUENCE { eimId [0], eidValue '5A',
    // eimTransactionId [2], ipaConfigOperation }
    return Tlv::make(tag::SEQUENCE, std::vector<Tlv>{
                                        Tlv::make_string(tag::CTX_0, config().eim_id),
                                        Tlv::make(tag::APP_ICCID, eid_value),
                                        Tlv::make(tag::CTX_2, transaction_id),
                                        operation_list,
                                    });
}

std::string transactionId_from_ipaConfigResult(const Tlv &ipa_config_result)
{
    // IpaConfigResult ::= [PRIVATE 10] CHOICE { ipaConfigSuccessResult [0],
    // ipaConfigErrorResult [1] }; both alternatives carry the OPTIONAL
    // eimTransactionId [0].
    std::vector<Tlv> alternatives = ipa_config_result.children();
    if (alternatives.size() != 1)
        return "";
    std::optional<Tlv> transaction_id = alternatives[0].find(tag::CTX_0);
    if (!transaction_id)
        return "";
    return binary_to_hex(transaction_id->value);
}

Json ipaConfigResult_to_outcome(const Tlv &ipa_config_result)
{
    std::vector<Tlv> alternatives = ipa_config_result.children();
    if (alternatives.size() != 1)
        return Json::array({Json{{"ipaConfigError", "malformedResult"}}});
    const Tlv &alternative = alternatives[0];

    if (alternative.tag == tag::CTX_C1 /* ipaConfigErrorResult */) {
        std::optional<Tlv> error_code = alternative.find(tag::INTEGER);
        Json code = error_code ? named_integer(error_code->as_integer(),
                                               {{1, "eimNotFound"},
                                                {2, "eimSignatureInvalid"},
                                                {3, "invalidEid"},
                                                {104, "ecallActive"},
                                                {127, "undefinedError"}})
                               : Json("undefinedError");
        return Json::array({Json{{"ipaConfigError", code}}});
    }
    if (alternative.tag != tag::CTX_C0 /* ipaConfigSuccessResult */)
        return Json::array({Json{{"ipaConfigError", "malformedResult"}}});

    // IpaConfigSuccessResult ::= SEQUENCE { eimTransactionId [0] OPTIONAL,
    // ipaConfigResultDataList SEQUENCE OF IpaConfigResultData }
    Json outcome = Json::array();
    std::optional<Tlv> result_list = alternative.find(tag::SEQUENCE);
    if (!result_list)
        return outcome;
    for (const Tlv &result_data : result_list->children())
        outcome.push_back(ipa_config_result_data_to_json(result_data));
    return outcome;
}

Json euiccPackageResultDataSigned_to_outcome(const Tlv &data_signed)
{
    // EuiccPackageResultDataSigned ::= SEQUENCE { eimId [0], counterValue
    // [1], transactionId [2], seqNumber [3], euiccResult SEQUENCE OF
    // EuiccResultData }
    Json outcome = Json::array();
    std::optional<Tlv> euicc_result = data_signed.find(tag::SEQUENCE);
    if (!euicc_result)
        return outcome;
    for (const Tlv &result_data : euicc_result->children())
        outcome.push_back(euicc_result_data_to_json(result_data));
    return outcome;
}

Json profileInstallationResult_to_outcome(const Tlv &profile_installation_result)
{
    try {
        Tlv data = profile_installation_result.get(tag::ProfileInstallationResultData);
        Tlv final_result = data.get(tag::CTX_C2);
        std::vector<Tlv> alts = final_result.children();
        if (alts.size() == 1 && alts[0].tag == tag::CTX_C0 /* successResult */) {
            Tlv metadata = data.get(tag::NotificationMetadata);
            Tlv iccid = metadata.get(tag::APP_ICCID);
            return Json::array(
                {Json{{"profileInstallationResult",
                       Json{{"finalResult", "successResult"},
                            {"iccid", binary_to_hex(iccid.value)}}}}});
        }
    } catch (const std::exception &) {
    }
    return Json::array(
        {Json{{"profileInstallationResult", Json{{"finalResult", "errorResult"}}}}});
}

Json cancelSessionResponse_to_outcome(bool ok)
{
    if (ok)
        return Json::array({Json{{"cancelSessionResult", "ok"}}});
    return Json::array({Json{{"cancelSessionResult", "undefinedError"}}});
}

int64_t result_class(const std::string &status, const Json &outcome)
{
    if (status != "done")
        return 0; // pending
    if (!outcome.is_array() || outcome.empty())
        return 3; // failure (done without outcome)
    int ok = 0, bad = 0;
    for (const Json &entry : outcome) {
        if (!entry.is_object() || entry.empty()) {
            bad++;
            continue;
        }
        auto first = entry.begin();
        const std::string key = first.key();
        const Json &value = first.value();
        if (key == "procedureError") {
            std::string reason = value.is_string() ? value.get<std::string>() : "";
            if (reason == "stuckOrder" || reason == "noshowOrder")
                return 5; // timeout
            if (reason == "abortedOrder")
                return 6; // aborted
            return 4;     // procedureError
        }
        bool entry_ok = false;
        if (value.is_string()) {
            entry_ok = value == "ok";
        } else if (value.is_object()) {
            // e.g. {"profileInstallationResult":{"finalResult":"successResult"}}
            // or {"euiccDataResult":{"edrResult":"ok"}}; an audit report is
            // successful when all of its steps were.
            if (key == "auditReport") {
                std::string audit_status = value.value("status", "");
                if (audit_status == "complete")
                    entry_ok = true;
                else if (audit_status == "partial") {
                    ok++;
                    bad++;
                    continue;
                }
            }
            for (auto member = value.begin(); member != value.end(); ++member) {
                if (*member == "ok" || *member == "successResult")
                    entry_ok = true;
            }
        }
        entry_ok ? ok++ : bad++;
    }
    if (bad == 0)
        return 1; // success
    if (ok > 0)
        return 2; // partialSuccess
    return 3;     // failure
}

Json ipaEuiccDataResponse_to_outcome(const Tlv &response_alt)
{
    if (response_alt.tag == tag::CTX_C0 /* ipaEuiccData */) {
        Json data = Json::object();
        // IpaEuiccData ::= SEQUENCE { defaultSmdpAddress [0], euiccInfo1
        // [32], euiccInfo2 [34], rootSmdsAddress [3], associationToken [4],
        // eumCertificate [5], euiccCertificate [6], ipaCapabilities [8],
        // deviceInfo [9], notificationsList [43] }
        // defaultSmdpAddress: [1] '81' in v1.2, [0] '80' in v1.0.
        if (auto smdp = response_alt.find(tag::CTX_1))
            data["defaultSmdpAddress"] = smdp->as_string();
        else if (auto smdp_v10 = response_alt.find(tag::CTX_0))
            data["defaultSmdpAddress"] = smdp_v10->as_string();
        if (auto info1 = response_alt.find(tag::EUICCInfo1))
            data["euiccInfo1"] = binary_to_hex(info1->encode());
        if (auto info2 = response_alt.find(tag::EUICCInfo2))
            data["euiccInfo2"] = binary_to_hex(info2->encode());
        if (auto smds = response_alt.find(tag::CTX_3))
            data["rootSmdsAddress"] = smds->as_string();
        if (auto token = response_alt.find(tag::CTX_4))
            data["associationToken"] = token->as_integer();
        // The certificates and the further SEQUENCE members below are
        // implicitly re-tagged in IpaEuiccData; re-tag them back to their
        // native SEQUENCE tag so the hex output matches the plain DER
        // encoding of the respective type.
        if (auto eum_cert = response_alt.find(tag::CTX_C5))
            data["eumCertificate"] = binary_to_hex(Tlv(tag::SEQUENCE, eum_cert->value).encode());
        if (auto euicc_cert = response_alt.find(tag::CTX_C6))
            data["euiccCertificate"] =
                binary_to_hex(Tlv(tag::SEQUENCE, euicc_cert->value).encode());
        // ipaCapabilities: 'A8' per 2.11.1.2; some cards answer the pre-v1.2
        // primitive '88' form - accept both (mirrors capture_ipa_euicc_data).
        std::optional<Tlv> ipa_caps = response_alt.find(tag::CTX_C8);
        if (!ipa_caps)
            ipa_caps = response_alt.find(tag::CTX_8);
        if (ipa_caps)
            data["ipaCapabilities"] = binary_to_hex(Tlv(tag::SEQUENCE, ipa_caps->value).encode());
        if (auto device_info = response_alt.find(tag::CTX_C9))
            data["deviceInfo"] = binary_to_hex(Tlv(tag::SEQUENCE, device_info->value).encode());
        // notificationsList: v1.2 [0] 'A0' PendingNotificationList; v1.0
        // [43] 'BF2B' RetrieveNotificationsListResponse (the hex output
        // carries the list/alternative encoding).
        if (auto notifications = response_alt.find(tag::CTX_C0))
            data["notificationsList"] = binary_to_hex(notifications->value);
        else if (auto notifications_v10 =
                     response_alt.find(tag::RetrieveNotificationsListResponse))
            data["notificationsList"] = binary_to_hex(notifications_v10->value);
        if (auto tid = response_alt.find(tag::CTX_7))
            data["eimTransactionId"] = binary_to_hex(tid->value);
        return Json::array(
            {Json{{"euiccDataResult", Json{{"edrResult", "ok"}, {"euiccData", data}}}}});
    }
    if (response_alt.tag == tag::CTX_C1 /* ipaEuiccDataResponseError (v1.2) */) {
        // SEQUENCE { eimTransactionId [0] OPTIONAL, ipaEuiccDataErrorCode }
        std::optional<Tlv> code = response_alt.find(tag::INTEGER);
        Json error = named_integer(code ? code->as_integer() : 127,
                                   {{1, "incorrectTagList"},
                                    {5, "euiccCiPKIdNotFound"},
                                    {104, "ecallActive"},
                                    {127, "undefinedError"}});
        return Json::array({Json{{"euiccDataResult", Json{{"edrResult", error}}}}});
    }
    if (response_alt.tag == tag::CTX_1 /* ipaEuiccDataError (v1.0, permanent leniency) */) {
        Json error = named_integer(response_alt.as_integer(), {{1, "incorrectTagList"},
                                                               {5, "euiccCiPKIdNotFound"},
                                                               {104, "ecallActive"},
                                                               {127, "undefinedError"}});
        return Json::array({Json{{"euiccDataResult", Json{{"edrResult", error}}}}});
    }
    return Json::array({Json{{"euiccDataResult", Json{{"edrResult", "undefinedError"}}}}});
}

} // namespace rest_utils
} // namespace eim
