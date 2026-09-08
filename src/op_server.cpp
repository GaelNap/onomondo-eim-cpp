// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "op_server.hpp"

#include <httplib.h>

#include "audit.hpp"
#include "config.hpp"
#include "db.hpp"
#include "eim_cfg.hpp"
#include "esipa_tags.hpp"
#include "event_bus.hpp"
#include "logger.hpp"
#include "rest_utils.hpp"
#include "tlv.hpp"

namespace eim {
namespace op {

namespace {

using Json = nlohmann::json;

constexpr const char *CONTENT_TYPE_OP = "application/x-onomondo-eimop-asn1";

// ---------------------------------------------------------------------------
// DER order payload -> internal order (the inverse of the rest_utils
// builders). The operator submits the SGP.32 v1.2 payload types verbatim;
// the eIM decodes them into the internal order representation the delivery
// pipeline works on. Unknown or unsupported alternatives yield nullopt.

std::optional<Json> psmo_from_asn(const Tlv &psmo)
{
    switch (psmo.tag) {
    case tag::CTX_C3: { // enable
        std::optional<Tlv> iccid = psmo.find(tag::APP_ICCID);
        if (!iccid)
            return std::nullopt;
        return Json{{"enable", Json{{"iccid", binary_to_hex(iccid->value)},
                                    {"rollback", psmo.find(tag::NUL).has_value()}}}};
    }
    case tag::CTX_C4: { // disable
        std::optional<Tlv> iccid = psmo.find(tag::APP_ICCID);
        if (!iccid)
            return std::nullopt;
        return Json{{"disable", Json{{"iccid", binary_to_hex(iccid->value)}}}};
    }
    case tag::CTX_C5: { // delete
        std::optional<Tlv> iccid = psmo.find(tag::APP_ICCID);
        if (!iccid)
            return std::nullopt;
        return Json{{"delete", Json{{"iccid", binary_to_hex(iccid->value)}}}};
    }
    case tag::ProfileInfoListRequest: { // listProfileInfo
        Json fields = Json::object();
        if (std::optional<Tlv> sc = psmo.find(tag::CTX_C0)) {
            std::vector<Tlv> alternatives = sc->children();
            if (alternatives.size() != 1)
                return std::nullopt;
            const Tlv &alternative = alternatives[0];
            if (alternative.tag == tag::APP_ICCID)
                fields["searchCriteria"] = Json{{"iccid", binary_to_hex(alternative.value)}};
            else if (alternative.tag == tag::APP_ISDP_AID)
                fields["searchCriteria"] = Json{{"isdpAid", binary_to_hex(alternative.value)}};
            else
                return std::nullopt;
        }
        if (std::optional<Tlv> tag_list = psmo.find(tag::APP_TAG_LIST))
            fields["tagList"] = binary_to_hex(tag_list->value);
        return Json{{"listProfileInfo", fields}};
    }
    case tag::CTX_C6: // getRAT
        return Json{{"getRAT", Json::object()}};
    case tag::CTX_C7: { // configureImmediateEnable
        Json fields = Json::object();
        fields["immediateEnableFlag"] = psmo.find(tag::CTX_0).has_value();
        if (std::optional<Tlv> address = psmo.find(tag::CTX_2))
            fields["defaultSmdpAddress"] = address->as_string();
        return Json{{"configureImmediateEnable", fields}};
    }
    case tag::CTX_C8: { // setFallbackAttribute
        std::optional<Tlv> iccid = psmo.find(tag::APP_ICCID);
        if (!iccid)
            return std::nullopt;
        return Json{{"setFallbackAttribute", Json{{"iccid", binary_to_hex(iccid->value)}}}};
    }
    case tag::CTX_C9: // unsetFallbackAttribute
        return Json{{"unsetFallbackAttribute", Json::object()}};
    case tag::SetDefaultDpAddressRequest: { // setDefaultDpAddress 'BF65'
        std::optional<Tlv> address = psmo.find(tag::CTX_0);
        if (!address)
            return std::nullopt;
        return Json{{"setDefaultDpAddress",
                     Json{{"defaultDpAddress", address->as_string()}}}};
    }
    default:
        return std::nullopt;
    }
}

std::optional<Json> eco_from_asn(const Tlv &eco)
{
    switch (eco.tag) {
    case tag::CTX_C8: // addEim: the value IS an EimConfigurationData SEQUENCE
        return Json{{"addEim",
                     Json{{"eimConfigurationData",
                           binary_to_hex(Tlv(tag::SEQUENCE, eco.value).encode())}}}};
    case tag::CTX_C10: // updateEim
        return Json{{"updateEim",
                     Json{{"eimConfigurationData",
                           binary_to_hex(Tlv(tag::SEQUENCE, eco.value).encode())}}}};
    case tag::CTX_C9: { // deleteEim { eimId [0] }
        std::optional<Tlv> eim_id = eco.find(tag::CTX_0);
        if (!eim_id)
            return std::nullopt;
        return Json{{"deleteEim", Json{{"eimId", eim_id->as_string()}}}};
    }
    case tag::CTX_C11: // listEim
        return Json{{"listEim", Json::object()}};
    default:
        return std::nullopt;
    }
}

// Decode the operator payload for the given facility into the internal
// order JSON. Returns nullopt with an error string on failure.
std::optional<Json> order_from_payload(const std::string &facility, const Tlv &payload,
                                       std::string &error)
{
    if (facility == "psmo" || facility == "eco") {
        // EuiccPackage ::= CHOICE { psmoList [A0], ecoList [A1] }
        uint32_t expected = facility == "psmo" ? tag::CTX_C0 : tag::CTX_C1;
        if (payload.tag != expected) {
            error = "payload must be the EuiccPackage " + facility + "List alternative";
            return std::nullopt;
        }
        Json list = Json::array();
        for (const Tlv &entry : payload.children()) {
            std::optional<Json> converted =
                facility == "psmo" ? psmo_from_asn(entry) : eco_from_asn(entry);
            if (!converted) {
                error = "unsupported " + facility + " alternative";
                return std::nullopt;
            }
            list.push_back(*converted);
        }
        if (list.empty()) {
            error = "empty package";
            return std::nullopt;
        }
        return Json{{facility, list}};
    }
    if (facility == "edr") {
        if (payload.tag != tag::IpaEuiccDataRequest) {
            error = "payload must be an IpaEuiccDataRequest";
            return std::nullopt;
        }
        Json fields = Json::object();
        std::optional<Tlv> tag_list = payload.find(tag::APP_TAG_LIST);
        if (!tag_list) {
            error = "IpaEuiccDataRequest without tagList";
            return std::nullopt;
        }
        fields["tagList"] = binary_to_hex(tag_list->value);
        if (std::optional<Tlv> pkid = payload.find(tag::OCTET_STRING))
            fields["euiccCiPKIdentifierToBeUsed"] = binary_to_hex(pkid->value);
        if (std::optional<Tlv> sc = payload.find(tag::CTX_C1)) {
            if (std::optional<Tlv> seq = sc->find(tag::CTX_0))
                fields["searchCriteriaNotification"] =
                    Json{{"seqNumber", seq->as_integer()}};
            else if (std::optional<Tlv> op_bits = sc->find(tag::CTX_1))
                fields["searchCriteriaNotification"] =
                    Json{{"profileManagementOperation", binary_to_hex(op_bits->value)}};
        }
        if (std::optional<Tlv> sc = payload.find(tag::CTX_C2)) {
            if (std::optional<Tlv> seq = sc->find(tag::CTX_0))
                fields["searchCriteriaEuiccPackageResult"] =
                    Json{{"seqNumber", seq->as_integer()}};
        }
        return Json{{"edr", fields}};
    }
    if (facility == "download") {
        // ProfileDownloadData as on the wire: explicit A0 wrapper.
        if (payload.tag != tag::CTX_C0) {
            error = "payload must be the wrapped ProfileDownloadData";
            return std::nullopt;
        }
        std::vector<Tlv> alternatives = payload.children();
        if (alternatives.size() != 1) {
            error = "malformed ProfileDownloadData";
            return std::nullopt;
        }
        const Tlv &alternative = alternatives[0];
        if (alternative.tag == tag::CTX_0) {
            std::string ac = alternative.as_string();
            // M-D9: no hashCc - reject confirmation-code-protected codes
            // (fifth $-separated field set to 1).
            int dollars = 0;
            size_t cc_pos = std::string::npos;
            for (size_t i = 0; i < ac.size(); i++) {
                if (ac[i] == '$' && ++dollars == 4)
                    cc_pos = i;
            }
            if (cc_pos != std::string::npos && ac.substr(cc_pos + 1) == "1") {
                error = "confirmation-code-protected downloads are not supported";
                return std::nullopt;
            }
            return Json{{"download", Json{{"activationCode", ac}}}};
        }
        if (alternative.tag == tag::CTX_1)
            return Json{{"download", Json{{"contactDefaultSmdp", true}}}};
        if (alternative.tag == tag::CTX_C2 || alternative.tag == tag::CTX_2) {
            error = "contactSmds (SM-DS) is not supported by this eIM";
            return std::nullopt;
        }
        error = "unsupported ProfileDownloadData alternative";
        return std::nullopt;
    }
    if (facility == "ipaconfig") {
        // IpaConfigOperation CHOICE: readOperationList [0] / writeOperationList
        // [1]. Stored verbatim - the delivery pipeline wraps it into the
        // signed IpaConfigRequest (custom order passthrough).
        if (payload.tag != tag::CTX_C0 && payload.tag != tag::CTX_C1) {
            error = "payload must be an IpaConfigOperation (read or write list)";
            return std::nullopt;
        }
        if (payload.children().empty()) {
            error = "empty operation list";
            return std::nullopt;
        }
        return Json{{"ipaconfigDer", binary_to_hex(payload.encode())}};
    }
    if (facility == "euicc") {
        // SEQUENCE OF EuiccParamOp (local eIM parameter store).
        if (payload.tag != tag::SEQUENCE) {
            error = "payload must be a SEQUENCE OF EuiccParamOp";
            return std::nullopt;
        }
        Json params = Json::array();
        for (const Tlv &op : payload.children()) {
            switch (op.tag) {
            case tag::CTX_C0:
                params.push_back(Json{{"read", true}});
                break;
            case tag::CTX_1:
                params.push_back(Json{{"counterValue", op.as_integer()}});
                break;
            case tag::CTX_2:
                params.push_back(Json{{"associationToken", op.as_integer()}});
                break;
            case tag::CTX_3:
                params.push_back(
                    Json{{"consumerEuicc", !op.value.empty() && op.value[0] != 0}});
                break;
            case tag::CTX_4:
                params.push_back(Json{{"signAlgo", op.as_string()}});
                break;
            case tag::CTX_5:
                params.push_back(Json{{"signPubKey", binary_to_hex(op.value)}});
                break;
            default:
                error = "unsupported EuiccParamOp alternative";
                return std::nullopt;
            }
        }
        if (params.empty()) {
            error = "empty parameter list";
            return std::nullopt;
        }
        return Json{{"euicc", params}};
    }
    error = "facility not available on the operator channel";
    return std::nullopt;
}

// ---------------------------------------------------------------------------
// Response encoding helpers.

Tlv utf8(uint32_t t, const std::string &value)
{
    return Tlv::make_string(t, value);
}

// The OrderResultSummary result class of the order (shared with the audit
// module, which classifies its step orders the same way).
int64_t classify_outcome(const db::RestRow &row)
{
    return rest_utils::result_class(row.status, row.outcome);
}

Tlv order_record(const db::RestRow &row)
{
    std::vector<Tlv> fields{
        utf8(tag::CTX_0, row.resource_id),
        utf8(tag::CTX_1, row.facility),
        Tlv::make(tag::CTX_2, hex_to_binary(row.eid_value)),
        utf8(tag::CTX_3, row.status),
        Tlv::make_integer(tag::CTX_4, row.timestamp),
    };
    if (!row.order_der.empty())
        fields.push_back(Tlv::make(tag::CTX_5, hex_to_binary(row.order_der)));
    if (!row.debuginfo.empty()) {
        // debuginfo carries the last ESipa message for the order as hex
        try {
            fields.push_back(Tlv::make(tag::CTX_6, hex_to_binary(row.debuginfo)));
        } catch (const std::exception &) {
            // non-hex debug text: omitted from the DER record
        }
    }
    Tlv summary = Tlv::make(
        tag::CTX_C7, std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, classify_outcome(row))});
    fields.push_back(summary);
    // auditReport [8]: the before/after comparison of an audit order (a
    // live step summary while the audit is still running).
    if (row.facility == "audit")
        fields.push_back(audit::report_to_asn(tag::CTX_C8, audit::report_from_row(row), true));
    // auditId [9]: the audit this order is a step of.
    if (row.order.is_object() && row.order.contains("auditId") && row.order["auditId"].is_string())
        fields.push_back(utf8(tag::CTX_9, row.order["auditId"].get<std::string>()));
    return Tlv::make(tag::SEQUENCE, fields);
}

// lastAudit [9] of a DeviceRecord: the last completed audit of the device
// (listDevices carries the summary only, getDevice the steps and entries).
std::optional<Tlv> last_audit_field(const db::DeviceRow &device, bool with_details)
{
    const Json &last = device.last_audit;
    if (!last.is_object() || !last.contains("resourceId") || !last["resourceId"].is_string() ||
        !last.contains("report") || !last["report"].is_object())
        return std::nullopt;
    return Tlv::make(tag::CTX_C9,
                     std::vector<Tlv>{utf8(tag::CTX_0, last["resourceId"].get<std::string>()),
                                      audit::report_to_asn(tag::CTX_C1, last["report"],
                                                           with_details)});
}

Tlv device_record(const db::DeviceRow &device)
{
    std::vector<Tlv> fields{
        Tlv::make(tag::CTX_0, hex_to_binary(device.eid_value)),
    };
    if (!device.label.empty())
        fields.push_back(utf8(tag::CTX_1, device.label));
    fields.push_back(Tlv::make_integer(tag::CTX_2, device.first_seen));
    fields.push_back(Tlv::make_integer(tag::CTX_3, device.last_seen));
    if (!device.last_event.empty())
        fields.push_back(utf8(tag::CTX_4, device.last_event));
    if (!device.rplmn.empty())
        fields.push_back(Tlv::make(tag::CTX_5, hex_to_binary(device.rplmn)));
    return Tlv::make(tag::SEQUENCE, fields);
}

// profiles [7] of a DeviceRecord: the installed profiles collected by
// listProfileInfo (carried by listDevices and getDevice alike).
std::optional<Tlv> profiles_field(const db::DeviceRow &device)
{
    if (!device.profiles.is_array() || device.profiles.empty())
        return std::nullopt;
    std::vector<Tlv> profiles;
    for (const Json &profile : device.profiles) {
        if (!profile.is_object())
            continue;
        std::vector<Tlv> entry;
        auto add_str = [&](uint32_t t, const char *key) {
            if (profile.contains(key) && profile[key].is_string())
                entry.push_back(utf8(t, profile[key].get<std::string>()));
        };
        auto add_bool = [&](uint32_t t, const char *key) {
            if (profile.contains(key) && profile[key].is_boolean() && profile[key].get<bool>())
                entry.push_back(Tlv::make(t, Bytes{0xFF}));
        };
        add_str(tag::CTX_0, "iccid");
        add_str(tag::CTX_1, "serviceProviderName");
        add_str(tag::CTX_2, "profileName");
        add_str(tag::CTX_3, "profileClass");
        add_str(tag::CTX_4, "profileState");
        add_bool(tag::CTX_5, "fallbackAttribute");
        add_bool(tag::CTX_6, "ecallIndication");
        profiles.push_back(Tlv::make(tag::SEQUENCE, entry));
    }
    return Tlv::make(tag::CTX_C7, profiles);
}

// Full DeviceRecord for getDevice: the base record plus the card detail
// (DeviceCardInfo/ProfileRecord/EuiccAssociation, see the operator module).
Tlv device_record_full(const db::DeviceRow &device)
{
    Tlv record = device_record(device);
    std::vector<Tlv> fields = record.children();

    const Json &info = device.info;
    if (info.is_object() && !info.empty()) {
        std::vector<Tlv> detail;
        auto add_str = [&](uint32_t t, const char *key) {
            if (info.contains(key) && info[key].is_string())
                detail.push_back(utf8(t, info[key].get<std::string>()));
        };
        auto add_list = [&](uint32_t t, const char *key) {
            if (!info.contains(key) || !info[key].is_array())
                return;
            std::vector<Tlv> entries;
            for (const Json &entry : info[key])
                if (entry.is_string())
                    entries.push_back(utf8(tag::UTF8STRING, entry.get<std::string>()));
            detail.push_back(Tlv::make(t, entries));
        };
        auto add_int = [&](uint32_t t, const char *key) {
            if (info.contains(key) && info[key].is_number_integer())
                detail.push_back(Tlv::make_integer(t, info[key].get<int64_t>()));
        };
        add_str(tag::CTX_0, "cardVersion");
        add_str(tag::CTX_1, "imei");
        add_list(tag::CTX_C2, "supportedProtocols");
        add_list(tag::CTX_C3, "ipaFeatures");
        add_str(tag::CTX_4, "ipaVersion");
        add_str(tag::CTX_5, "ipaMode");
        add_int(tag::CTX_6, "freeNonVolatileMemory");
        add_int(tag::CTX_7, "freeVolatileMemory");
        add_str(tag::CTX_8, "sasAccreditationNumber");
        add_int(tag::CTX_9, "installedApplications");
        fields.push_back(Tlv::make(tag::CTX_C6, detail));
    }

    if (std::optional<Tlv> profiles = profiles_field(device))
        fields.push_back(*profiles);

    std::vector<Tlv> euicc;
    if (std::optional<Json> counter = db::euicc_param_get(device.eid_value, "counterValue"))
        if (counter->is_number_integer())
            euicc.push_back(Tlv::make_integer(tag::CTX_0, counter->get<int64_t>()));
    if (std::optional<Json> token = db::euicc_param_get(device.eid_value, "associationToken"))
        if (token->is_number_integer())
            euicc.push_back(Tlv::make_integer(tag::CTX_1, token->get<int64_t>()));
    if (std::optional<Json> consumer = db::euicc_param_get(device.eid_value, "consumerEuicc"))
        euicc.push_back(Tlv::make(
            tag::CTX_2, Bytes{consumer->is_boolean() && consumer->get<bool>()
                                  ? uint8_t(0xFF) : uint8_t(0x00)}));
    if (std::optional<Json> pubkey = db::euicc_param_get(device.eid_value, "signPubKey"))
        euicc.push_back(Tlv::make(
            tag::CTX_3, Bytes{pubkey->is_string() && !pubkey->get<std::string>().empty()
                                  ? uint8_t(0xFF) : uint8_t(0x00)}));
    if (std::optional<Json> algo = db::euicc_param_get(device.eid_value, "signAlgo"))
        if (algo->is_string())
            euicc.push_back(utf8(tag::CTX_4, algo->get<std::string>()));
    if (!euicc.empty())
        fields.push_back(Tlv::make(tag::CTX_C8, euicc));

    if (std::optional<Tlv> last_audit = last_audit_field(device, true))
        fields.push_back(*last_audit);

    return Tlv::make(tag::SEQUENCE, fields);
}

Tlv event_record(const events::Event &event)
{
    std::vector<Tlv> fields{
        Tlv::make_integer(tag::CTX_0, static_cast<int64_t>(event.id)),
        Tlv::make_integer(tag::CTX_1, event.timestamp),
        utf8(tag::CTX_2, event.kind),
    };
    auto add_string = [&](uint32_t t, const char *key) {
        if (event.data.contains(key) && event.data[key].is_string() &&
            !event.data[key].get<std::string>().empty())
            fields.push_back(utf8(t, event.data[key].get<std::string>()));
    };
    add_string(tag::CTX_3, "resourceId");
    add_string(tag::CTX_4, "facility");
    add_string(tag::CTX_5, "eidValue");
    add_string(tag::CTX_6, "status");
    add_string(tag::CTX_7, "kind"); // message name for traffic events... see below
    if (event.data.contains("der") && event.data["der"].is_string()) {
        try {
            fields.push_back(
                Tlv::make(tag::CTX_8, hex_to_binary(event.data["der"].get<std::string>())));
        } catch (const std::exception &) {
        }
    }
    return Tlv::make(tag::SEQUENCE, fields);
}

Tlv trace_record(const Json &row)
{
    std::vector<Tlv> fields{
        Tlv::make_integer(tag::CTX_0, row["id"].get<long>()),
        Tlv::make_integer(tag::CTX_1, row["ts"].get<long>()),
        utf8(tag::CTX_2, row["direction"].get<std::string>()),
        utf8(tag::CTX_3, row["kind"].get<std::string>()),
    };
    if (!row["pid"].get<std::string>().empty())
        fields.push_back(utf8(tag::CTX_4, row["pid"].get<std::string>()));
    if (!row["eidValue"].get<std::string>().empty())
        fields.push_back(utf8(tag::CTX_5, row["eidValue"].get<std::string>()));
    if (!row["resourceId"].get<std::string>().empty())
        fields.push_back(utf8(tag::CTX_6, row["resourceId"].get<std::string>()));
    fields.push_back(Tlv::make(tag::CTX_7, hex_to_binary(row["der"].get<std::string>())));
    return Tlv::make(tag::SEQUENCE, fields);
}

const char *const FACILITIES[] = {"download", "psmo", "eco", "edr", "euicc", "ipaconfig", "audit"};

// ---------------------------------------------------------------------------
// Verb handlers. Each returns the response alternative content TLV (same
// outer tag as the request alternative).

Tlv handle_list_orders(const Tlv &request)
{
    std::vector<std::string> facilities;
    if (std::optional<Tlv> facility = request.find(tag::CTX_0)) {
        facilities.push_back(facility->as_string());
    } else {
        for (const char *facility : FACILITIES)
            facilities.push_back(facility);
    }
    std::vector<Tlv> records;
    for (const std::string &facility : facilities) {
        for (const std::string &resource_id : db::rest_list(facility)) {
            if (std::optional<db::RestRow> row = db::rest_lookup(resource_id, facility))
                records.push_back(order_record(*row));
        }
    }
    return Tlv::make(tag::CTX_C0, records);
}

Tlv handle_get_order(const Tlv &request)
{
    std::vector<Tlv> fields;
    if (std::optional<Tlv> resource_id = request.find(tag::CTX_0)) {
        for (const char *facility : FACILITIES) {
            if (std::optional<db::RestRow> row =
                    db::rest_lookup(resource_id->as_string(), facility)) {
                fields.push_back(order_record(*row));
                break;
            }
        }
    }
    return Tlv::make(tag::CTX_C1, fields);
}

Tlv handle_create_order(const Tlv &request)
{
    auto error_response = [](const std::string &message) {
        return Tlv::make(tag::CTX_C2, std::vector<Tlv>{utf8(tag::CTX_1, message)});
    };
    std::optional<Tlv> facility = request.find(tag::CTX_0);
    std::optional<Tlv> eid_value = request.find(tag::CTX_1);
    if (!facility || !eid_value || eid_value->value.size() != 16)
        return error_response("facility and a 16-octet eidValue are required");
    // The payload is the third child (its tag depends on the facility).
    std::vector<Tlv> children = request.children();
    if (children.size() < 3)
        return error_response("missing payload");
    const Tlv &payload = children[2];

    std::string error;
    std::optional<std::string> resource_id;
    if (facility->as_string() == "audit") {
        // An audit order is a container: it snapshots the device record and
        // spawns the card initialization orders as its steps (audit.hpp).
        std::optional<audit::Scope> scope = audit::scope_from_payload(payload, error);
        if (!scope)
            return error_response(error);
        resource_id = audit::create(binary_to_hex(eid_value->value), *scope, error);
        if (!resource_id)
            return error_response(error);
    } else {
        std::optional<Json> order = order_from_payload(facility->as_string(), payload, error);
        if (!order)
            return error_response(error);
        resource_id =
            db::rest_create(facility->as_string(), binary_to_hex(eid_value->value), *order);
    }
    if (!resource_id)
        return error_response("cannot create order");
    db::rest_set_order_der(*resource_id, binary_to_hex(payload.encode()));
    LOG_INFO("OP: created ", facility->as_string(), " order ", *resource_id,
             " from DER payload");
    return Tlv::make(tag::CTX_C2, std::vector<Tlv>{utf8(tag::CTX_0, *resource_id)});
}

Tlv handle_delete_order(const Tlv &request)
{
    bool deleted = false;
    if (std::optional<Tlv> resource_id = request.find(tag::CTX_0)) {
        for (const char *facility : FACILITIES)
            deleted = deleted || db::rest_delete(resource_id->as_string(), facility);
    }
    return Tlv::make(tag::CTX_C3,
                     std::vector<Tlv>{Tlv::make(tag::BOOLEAN, Bytes{deleted ? uint8_t(0xFF)
                                                                            : uint8_t(0x00)})});
}

Tlv handle_list_devices()
{
    std::vector<Tlv> records;
    for (const db::DeviceRow &device : db::device_list()) {
        Tlv record = device_record(device);
        // the fleet list carries the installed profiles and the audit
        // summary (no steps/entries) - enough for the fleet overview
        std::vector<Tlv> fields = record.children();
        if (std::optional<Tlv> profiles = profiles_field(device))
            fields.push_back(*profiles);
        if (std::optional<Tlv> last_audit = last_audit_field(device, false))
            fields.push_back(*last_audit);
        records.push_back(Tlv::make(tag::SEQUENCE, fields));
    }
    return Tlv::make(tag::CTX_C4, records);
}

Tlv handle_get_device(const Tlv &request)
{
    std::vector<Tlv> fields;
    if (std::optional<Tlv> eid_value = request.find(tag::CTX_0)) {
        if (std::optional<db::DeviceRow> device =
                db::device_get(binary_to_hex(eid_value->value)))
            fields.push_back(device_record_full(*device));
    }
    return Tlv::make(tag::CTX_C5, fields);
}

Tlv handle_set_device_label(const Tlv &request)
{
    bool ok = false;
    std::optional<Tlv> eid_value = request.find(tag::CTX_0);
    std::optional<Tlv> label = request.find(tag::CTX_1);
    if (eid_value && label)
        ok = db::device_set_label(binary_to_hex(eid_value->value), label->as_string());
    return Tlv::make(tag::CTX_C6,
                     std::vector<Tlv>{Tlv::make(tag::BOOLEAN,
                                                Bytes{ok ? uint8_t(0xFF) : uint8_t(0x00)})});
}

Tlv handle_get_info()
{
    const Config &cfg = config();
    std::vector<Tlv> fields{
        utf8(tag::CTX_0, cfg.eim_id),
        utf8(tag::CTX_1, cfg.eim_id_type),
    };
    if (!cfg.eim_fqdn.empty())
        fields.push_back(utf8(tag::CTX_2, cfg.eim_fqdn));
    fields.push_back(utf8(tag::CTX_3, EIM_VERSION));
    try {
        fields.push_back(Tlv::make(
            tag::CTX_4, hex_to_binary(gen_eim_configuration_data(EimConfigStyle::Single))));
        fields.push_back(Tlv::make(
            tag::CTX_5, hex_to_binary(gen_eim_configuration_data(EimConfigStyle::Request))));
    } catch (const std::exception &e) {
        LOG_ERROR("OP: cannot generate eIM configuration data: ", e.what());
    }
    if (!cfg.smdp_default_address.empty())
        fields.push_back(utf8(tag::CTX_6, cfg.smdp_default_address));
    return Tlv::make(tag::CTX_C7, fields);
}

Tlv handle_poll_events(const Tlv &request)
{
    int64_t since_id = 0;
    int64_t max_wait_ms = 25000;
    if (std::optional<Tlv> since = request.find(tag::CTX_0))
        since_id = since->as_integer();
    if (std::optional<Tlv> wait = request.find(tag::CTX_1))
        max_wait_ms = std::min<int64_t>(wait->as_integer(), 30000);

    bool gap = false;
    std::vector<events::Event> batch =
        events::wait_since(static_cast<uint64_t>(since_id), static_cast<int>(max_wait_ms), gap);
    std::vector<Tlv> event_tlvs;
    uint64_t last = static_cast<uint64_t>(since_id);
    for (const events::Event &event : batch) {
        event_tlvs.push_back(event_record(event));
        last = event.id;
    }
    return Tlv::make(
        tag::CTX_C8,
        std::vector<Tlv>{
            Tlv::make_integer(tag::CTX_0, static_cast<int64_t>(last)),
            Tlv::make(tag::CTX_1, Bytes{gap ? uint8_t(0xFF) : uint8_t(0x00)}),
            Tlv::make(tag::CTX_C2, event_tlvs),
        });
}

Tlv handle_get_trace(const Tlv &request)
{
    std::string resource_id, eid_value;
    long since_id = 0;
    if (std::optional<Tlv> rid = request.find(tag::CTX_0))
        resource_id = rid->as_string();
    if (std::optional<Tlv> eid = request.find(tag::CTX_1))
        eid_value = binary_to_hex(eid->value);
    if (std::optional<Tlv> since = request.find(tag::CTX_2))
        since_id = static_cast<long>(since->as_integer());
    Json rows = db::trace_query(resource_id, eid_value, since_id);
    std::vector<Tlv> records;
    for (const Json &row : rows)
        records.push_back(trace_record(row));
    return Tlv::make(tag::CTX_C9, records);
}

void handle_op_request(const httplib::Request &req, httplib::Response &res)
{
    if (req.get_header_value("Content-Type") != CONTENT_TYPE_OP) {
        res.status = 415;
        res.set_content("Unsupported content-type", "text/plain");
        return;
    }
    try {
        Bytes body(req.body.begin(), req.body.end());
        Tlv request = Tlv::parse_all(body);
        Tlv response;
        switch (request.tag) {
        case tag::CTX_C0: response = handle_list_orders(request); break;
        case tag::CTX_C1: response = handle_get_order(request); break;
        case tag::CTX_C2: response = handle_create_order(request); break;
        case tag::CTX_C3: response = handle_delete_order(request); break;
        case tag::CTX_C4: response = handle_list_devices(); break;
        case tag::CTX_C5: response = handle_get_device(request); break;
        case tag::CTX_C6: response = handle_set_device_label(request); break;
        case tag::CTX_C7: response = handle_get_info(); break;
        case tag::CTX_C8: response = handle_poll_events(request); break;
        case tag::CTX_C9: response = handle_get_trace(request); break;
        default:
            res.status = 400;
            res.set_content("Unsupported operator request", "text/plain");
            return;
        }
        Bytes encoded = response.encode();
        res.status = 200;
        res.set_content(std::string(encoded.begin(), encoded.end()), CONTENT_TYPE_OP);
    } catch (const std::exception &e) {
        LOG_ERROR("OP: request failed: ", e.what());
        res.status = 500;
        res.set_content("Internal Server Error", "text/plain");
    }
}

} // namespace

void setup_routes(httplib::Server &server)
{
    server.Post("/op/asn1", handle_op_request);
}

} // namespace op
} // namespace eim
