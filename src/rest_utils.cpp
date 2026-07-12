// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "rest_utils.hpp"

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

// Eco ::= CHOICE { addEim [8], deleteEim [9], updateEim [10], listEim [11] }
std::optional<Tlv> eco_to_asn_addEim(const Json &eco, uint32_t choice_tag)
{
    if (!eco.is_object() || !eco.contains("eimConfigurationData") ||
        !eco["eimConfigurationData"].is_string()) {
        LOG_ERROR("REST: order with bad addEim/updateEim eCO: ", eco.dump());
        return std::nullopt;
    }
    try {
        // The order carries a DER encoded EimConfigurationData (SEQUENCE) in
        // hex; the Eco CHOICE alternative is the implicitly re-tagged
        // SEQUENCE.
        Bytes der = hex_to_binary(eco["eimConfigurationData"].get<std::string>());
        Tlv cfg = Tlv::parse_all(der);
        if (cfg.tag != tag::SEQUENCE)
            throw std::runtime_error("EimConfigurationData must be a SEQUENCE");
        return Tlv(choice_tag, cfg.value);
    } catch (const std::exception &e) {
        LOG_ERROR("REST: order with bad addEim/updateEim eCO: ", eco.dump(), " (", e.what(), ")");
        return std::nullopt;
    }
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
    if (auto nickname = profile_info.find(0x90))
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
    static const std::initializer_list<std::pair<int64_t, const char *>> profile_result_names = {
        {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInDisabledState"},
        {127, "undefinedError"}};
    static const std::initializer_list<std::pair<int64_t, const char *>> disable_result_names = {
        {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInEnabledState"},
        {127, "undefinedError"}};

    switch (result_data.tag) {
    case tag::CTX_3: // enableResult
        return Json{{"enableResult", named_integer(result_data.as_integer(), profile_result_names)}};
    case tag::CTX_4: // disableResult
        return Json{{"disableResult", named_integer(result_data.as_integer(), disable_result_names)}};
    case tag::CTX_5: // deleteResult
        return Json{{"deleteResult", named_integer(result_data.as_integer(), profile_result_names)}};
    case tag::ProfileInfoListResponse: // listProfileInfoResult
        return result_to_json_listProfileInfoResult(result_data);
    case tag::CTX_C6: // getRATResult
        return result_to_json_getRATResult(result_data);
    case tag::CTX_7: // configureAutoEnableResult
        return Json{{"configureAutoEnableResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {1, "insufficientMemory"}, {7, "commandError"},
                                    {127, "undefinedError"}})}};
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
    case 0x8D: // setFallbackAttributeResult (SGP.32 v1.2)
        return Json{{"setFallbackAttributeResult",
                     named_integer(result_data.as_integer(),
                                   {{0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "fallbackNotAllowed"},
                                    {3, "fallbackProfileEnabled"}, {127, "undefinedError"}})}};
    case 0x8E: // unsetFallbackAttributeResult (SGP.32 v1.2)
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
        if (kind == "configureAutoEnable")
            return psmo_to_asn_configureAutoEnable(psmo);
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
    // TODO: also add support for the two optional parameters
    // SubjectKeyIdentifier and searchCriteria
    if (!order.is_object() || !order.contains("edr"))
        return std::nullopt;
    std::optional<Bytes> tag_list = json_hex(order["edr"], "tagList");
    if (!tag_list || order["edr"].size() != 1)
        return std::nullopt;
    // IpaEuiccDataRequest ::= [82] SEQUENCE { tagList '5C', ... }
    return Tlv::make(tag::IpaEuiccDataRequest,
                     std::vector<Tlv>{Tlv::make(tag::APP_TAG_LIST, *tag_list)});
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

Json ipaEuiccDataResponse_to_outcome(const Tlv &response_alt)
{
    if (response_alt.tag == tag::CTX_C0 /* ipaEuiccData */) {
        Json data = Json::object();
        // IpaEuiccData ::= SEQUENCE { defaultSmdpAddress [0], euiccInfo1
        // [32], euiccInfo2 [34], rootSmdsAddress [3], associationToken [4],
        // eumCertificate [5], euiccCertificate [6], ipaCapabilities [8],
        // deviceInfo [9], notificationsList [43] }
        if (auto smdp = response_alt.find(tag::CTX_0))
            data["defaultSmdpAddress"] = smdp->as_string();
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
        if (auto ipa_caps = response_alt.find(tag::CTX_C8))
            data["ipaCapabilities"] = binary_to_hex(Tlv(tag::SEQUENCE, ipa_caps->value).encode());
        if (auto device_info = response_alt.find(tag::CTX_C9))
            data["deviceInfo"] = binary_to_hex(Tlv(tag::SEQUENCE, device_info->value).encode());
        // notificationsList [43] is an explicitly tagged CHOICE; the hex
        // output carries the encoding of the chosen alternative.
        if (auto notifications = response_alt.find(tag::RetrieveNotificationsListResponse))
            data["notificationsList"] = binary_to_hex(notifications->value);
        return Json::array(
            {Json{{"euiccDataResult", Json{{"edrResult", "ok"}, {"euiccData", data}}}}});
    }
    if (response_alt.tag == tag::CTX_1 /* ipaEuiccDataError */) {
        Json error = named_integer(response_alt.as_integer(), {{1, "incorrectTagList"},
                                                               {5, "euiccCiPKIdNotFound"},
                                                               {127, "undefinedError"}});
        return Json::array({Json{{"euiccDataResult", Json{{"edrResult", error}}}}});
    }
    return Json::array({Json{{"euiccDataResult", Json{{"edrResult", "undefinedError"}}}}});
}

} // namespace rest_utils
} // namespace eim
