// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "audit.hpp"

#include <algorithm>
#include <ctime>
#include <set>

#include "esipa_handler.hpp"
#include "esipa_tags.hpp"
#include "logger.hpp"
#include "rest_utils.hpp"

namespace eim {
namespace audit {

namespace {

long now_seconds()
{
    return static_cast<long>(std::time(nullptr));
}

// A snapshot stores text only: every device.info / ProfileInfo member is
// rendered the way the report shows it, so "changed" means "would read
// differently to the operator".
std::string value_text(const Json &value)
{
    if (value.is_string())
        return value.get<std::string>();
    if (value.is_boolean())
        return value.get<bool>() ? "true" : "false";
    if (value.is_number_integer())
        return std::to_string(value.get<int64_t>());
    if (value.is_null())
        return "";
    if (value.is_array()) {
        std::string out;
        for (const Json &entry : value) {
            if (!out.empty())
                out += ", ";
            out += value_text(entry);
        }
        return out;
    }
    return value.dump();
}

// 3-octet BCD PLMN coding (3GPP TS 24.008): MCC2 MCC1 | MNC3 MCC3 | MNC2 MNC1
std::string plmn_text(const std::string &rplmn_hex)
{
    if (rplmn_hex.size() != 6)
        return rplmn_hex;
    const std::string &d = rplmn_hex;
    std::string mcc{d[1], d[0], d[3]};
    std::string mnc{d[5], d[4]};
    if (d[2] != 'F' && d[2] != 'f')
        mnc.push_back(d[2]);
    return "MCC " + mcc + " / MNC " + mnc;
}

std::string text_of(const Json &object, const char *key)
{
    if (object.is_object() && object.contains(key) && object[key].is_string())
        return object[key].get<std::string>();
    return "";
}

// One-line summary of a profile snapshot: "IoT EU 5MB · enabled · BICS".
std::string profile_summary(const std::string &iccid, const Json &profile)
{
    std::string name = text_of(profile, "profileName");
    if (name.empty())
        name = text_of(profile, "profileNickname");
    if (name.empty())
        name = text_of(profile, "serviceProviderName");
    if (name.empty())
        name = iccid;
    std::string out = name;
    std::string state = text_of(profile, "profileState");
    if (!state.empty())
        out += " · " + state;
    std::string spn = text_of(profile, "serviceProviderName");
    if (!spn.empty() && spn != name)
        out += " · " + spn;
    return out;
}

Json entry(const std::string &field, const char *kind, const std::optional<std::string> &before,
           const std::optional<std::string> &after, const char *step)
{
    Json out = Json{{"field", field}, {"kind", kind}, {"step", step}};
    if (before)
        out["before"] = *before;
    if (after)
        out["after"] = *after;
    return out;
}

// Compare the members of two flat text objects, one entry per member of
// their union (members are visited in key order - nlohmann's object is a
// sorted map - so the report is stable).
void compare_members(Json &entries, const Json &before, const Json &after,
                     const std::string &prefix, const char *step)
{
    std::set<std::string> keys;
    if (before.is_object())
        for (auto it = before.begin(); it != before.end(); ++it)
            keys.insert(it.key());
    if (after.is_object())
        for (auto it = after.begin(); it != after.end(); ++it)
            keys.insert(it.key());
    for (const std::string &key : keys) {
        bool in_before = before.is_object() && before.contains(key);
        bool in_after = after.is_object() && after.contains(key);
        std::optional<std::string> b, a;
        if (in_before)
            b = value_text(before[key]);
        if (in_after)
            a = value_text(after[key]);
        const char *kind = "unchanged";
        if (in_before && !in_after)
            kind = "removed";
        else if (!in_before && in_after)
            kind = "added";
        else if (*b != *a)
            kind = "changed";
        entries.push_back(entry(prefix + key, kind, b, a, step));
    }
}

const Json &audit_member(const Json &order)
{
    static const Json empty = Json::object();
    if (order.is_object() && order.contains("audit") && order["audit"].is_object())
        return order["audit"];
    return empty;
}

// Complete an audit whose steps all finished: compare the recorded "before"
// snapshot with the device record as it is now (the children updated it
// before they were finished), store the report as the order outcome and on
// the device.
void finish(const db::RestRow &row, const Json &steps, size_t ok_steps)
{
    const Json &audit = audit_member(row.order);
    Scope scope = scope_from_order(row.order);
    Json before = audit.contains("before") ? audit["before"] : Json::object();
    Json after = snapshot(row.eid_value);
    Json entries = diff(before, after, scope);
    int64_t discrepancies = 0;
    for (const Json &e : entries)
        if (e.value("kind", "") != "unchanged")
            discrepancies++;
    const char *status = "failed";
    if (steps.size() > 0 && ok_steps == steps.size())
        status = "complete";
    else if (ok_steps > 0)
        status = "partial";
    Json report = Json{
        {"startedAt", audit.value("startedAt", row.timestamp)},
        {"finishedAt", now_seconds()},
        {"status", status},
        {"discrepancies", discrepancies},
        {"checked", static_cast<int64_t>(entries.size())},
        {"steps", steps},
        {"entries", entries},
    };
    db::rest_set_status(row.resource_id, "done", Json::array({Json{{"auditReport", report}}}),
                        "");
    db::device_set_last_audit(row.eid_value,
                              Json{{"resourceId", row.resource_id}, {"report", report}});
    LOG_NOTICE("Audit: ", status, ", eID=", row.eid_value, ", Order=", row.resource_id,
               ", checked=", entries.size(), ", discrepancies=", discrepancies);
}

} // namespace

int64_t kind_code(const std::string &kind)
{
    if (kind == "changed")
        return 1;
    if (kind == "added")
        return 2;
    if (kind == "removed")
        return 3;
    return 0;
}

std::optional<Scope> scope_from_payload(const Tlv &payload, std::string &error)
{
    // AuditRequest ::= SEQUENCE { cardData [0] BOOLEAN DEFAULT TRUE,
    //                             profiles [1] BOOLEAN DEFAULT TRUE }
    if (payload.tag != tag::SEQUENCE) {
        error = "payload must be an AuditRequest SEQUENCE";
        return std::nullopt;
    }
    Scope scope;
    std::vector<Tlv> members;
    try {
        members = payload.children();
    } catch (const std::exception &) {
        error = "malformed AuditRequest";
        return std::nullopt;
    }
    for (const Tlv &member : members) {
        bool set = !member.value.empty() && member.value[0] != 0;
        if (member.tag == tag::CTX_0)
            scope.card_data = set;
        else if (member.tag == tag::CTX_1)
            scope.profiles = set;
        else {
            error = "unsupported AuditRequest member";
            return std::nullopt;
        }
    }
    if (!scope.card_data && !scope.profiles) {
        error = "empty audit scope";
        return std::nullopt;
    }
    return scope;
}

Scope scope_from_order(const Json &order)
{
    Scope scope;
    const Json &audit = audit_member(order);
    scope.card_data = audit.value("cardData", true);
    scope.profiles = audit.value("profiles", true);
    return scope;
}

Json snapshot(const std::string &eid_hex)
{
    Json snap = Json{{"card", Json::object()},
                     {"device", Json::object()},
                     {"euicc", Json::object()},
                     {"profiles", Json::object()}};
    std::optional<db::DeviceRow> device = db::device_get(eid_hex);
    if (!device)
        return snap;
    if (device->info.is_object())
        for (auto it = device->info.begin(); it != device->info.end(); ++it)
            snap["card"][it.key()] = value_text(it.value());
    if (!device->rplmn.empty())
        snap["device"]["rplmn"] = plmn_text(device->rplmn);
    // The eUICC signing key is learned from the certificates delivered by
    // the eUICC data request (the replay counter and association token are
    // eIM bookkeeping that the steps themselves advance - not audited).
    if (std::optional<Json> algo = db::euicc_param_get(eid_hex, "signAlgo"))
        if (algo->is_string() && !algo->get<std::string>().empty())
            snap["euicc"]["signAlgo"] = *algo;
    if (std::optional<Json> key = db::euicc_param_get(eid_hex, "signPubKey"))
        if (key->is_string() && !key->get<std::string>().empty())
            snap["euicc"]["signPubKey"] = *key;
    if (device->profiles.is_array()) {
        size_t index = 0;
        for (const Json &profile : device->profiles) {
            index++;
            if (!profile.is_object())
                continue;
            std::string iccid = text_of(profile, "iccid");
            if (iccid.empty())
                iccid = "#" + std::to_string(index);
            Json members = Json::object();
            for (auto it = profile.begin(); it != profile.end(); ++it)
                if (it.key() != "iccid")
                    members[it.key()] = value_text(it.value());
            snap["profiles"][iccid] = members;
        }
    }
    return snap;
}

Json diff(const Json &before, const Json &after, const Scope &scope)
{
    Json entries = Json::array();
    auto group = [](const Json &snap, const char *name) -> Json {
        if (snap.is_object() && snap.contains(name) && snap[name].is_object())
            return snap[name];
        return Json::object();
    };
    if (scope.card_data) {
        compare_members(entries, group(before, "card"), group(after, "card"), "card.", "edr");
        compare_members(entries, group(before, "euicc"), group(after, "euicc"), "euicc.", "edr");
        compare_members(entries, group(before, "device"), group(after, "device"), "device.",
                        "edr");
    }
    if (scope.profiles) {
        Json profiles_before = group(before, "profiles");
        Json profiles_after = group(after, "profiles");
        std::set<std::string> iccids;
        for (auto it = profiles_before.begin(); it != profiles_before.end(); ++it)
            iccids.insert(it.key());
        for (auto it = profiles_after.begin(); it != profiles_after.end(); ++it)
            iccids.insert(it.key());
        for (const std::string &iccid : iccids) {
            bool in_before = profiles_before.contains(iccid);
            bool in_after = profiles_after.contains(iccid);
            std::string field = "profile[" + iccid + "]";
            if (in_before && in_after) {
                compare_members(entries, profiles_before[iccid], profiles_after[iccid],
                                field + ".", "psmo");
            } else if (in_after) {
                entries.push_back(entry(field, "added", std::nullopt,
                                        profile_summary(iccid, profiles_after[iccid]), "psmo"));
            } else {
                entries.push_back(entry(field, "removed",
                                        profile_summary(iccid, profiles_before[iccid]),
                                        std::nullopt, "psmo"));
            }
        }
    }
    return entries;
}

std::optional<std::string> create(const std::string &eid_hex, const Scope &scope,
                                  std::string &error)
{
    if (!scope.card_data && !scope.profiles) {
        error = "empty audit scope";
        return std::nullopt;
    }
    // Everything below happens under the database lock: a child order must
    // not be delivered (and finished) before the audit knows about it.
    db::Guard guard;
    // The master data row is part of the snapshot (signing key); make sure
    // it exists before the first snapshot is taken rather than letting the
    // audit order's creation add it in between.
    db::euicc_ensure(eid_hex);
    Json audit = Json{{"cardData", scope.card_data},
                      {"profiles", scope.profiles},
                      {"startedAt", now_seconds()},
                      {"before", snapshot(eid_hex)},
                      {"steps", Json::array()}};
    std::optional<std::string> resource_id =
        db::rest_create("audit", eid_hex, Json{{"audit", audit}});
    if (!resource_id) {
        error = "cannot create audit order";
        return std::nullopt;
    }
    // The children are the card initialization orders, tagged with the
    // audit they belong to (the delivery pipeline ignores the extra member).
    if (scope.card_data) {
        Json child = Json{{"edr", Json{{"tagList", esipa::CARD_INIT_EDR_TAGLIST}}},
                          {"auditId", *resource_id}};
        if (std::optional<std::string> child_id = db::rest_create("edr", eid_hex, child))
            audit["steps"].push_back(Json{{"facility", "edr"}, {"resourceId", *child_id}});
    }
    if (scope.profiles) {
        Json child = Json{
            {"psmo", Json::array({Json{{"listProfileInfo",
                                         Json{{"tagList", esipa::CARD_INIT_PROFILE_TAGLIST}}}}})},
            {"auditId", *resource_id}};
        if (std::optional<std::string> child_id = db::rest_create("psmo", eid_hex, child))
            audit["steps"].push_back(Json{{"facility", "psmo"}, {"resourceId", *child_id}});
    }
    if (audit["steps"].empty()) {
        db::rest_delete(*resource_id, "audit");
        error = "cannot create the audit steps";
        return std::nullopt;
    }
    db::rest_update_order(*resource_id, Json{{"audit", audit}});
    LOG_NOTICE("Audit: scheduled, eID=", eid_hex, ", Order=", *resource_id,
               ", steps=", audit["steps"].size());
    return resource_id;
}

void on_order_status(const std::string &resource_id, const std::string &facility,
                     const std::string &status, const Json &order)
{
    (void)facility;
    if (!order.is_object() || !order.contains("auditId") || !order["auditId"].is_string())
        return;
    const std::string audit_id = order["auditId"].get<std::string>();
    db::Guard guard;
    std::optional<db::RestRow> row = db::rest_lookup(audit_id, "audit");
    if (!row || row->status == "done")
        return; // the audit is gone or already reported
    if (status == "work") {
        // the first step reached the card: the audit is in progress
        if (row->status == "new")
            db::rest_set_status(audit_id, "work", Json::array(), "");
        return;
    }
    if (status != "done" && status != "deleted")
        return;
    const Json &audit = audit_member(row->order);
    if (!audit.contains("steps") || !audit["steps"].is_array() || audit["steps"].empty())
        return; // not linked yet
    Json steps = Json::array();
    size_t ok = 0;
    for (const Json &step : audit["steps"]) {
        std::string step_facility = step.value("facility", "");
        std::string step_id = step.value("resourceId", "");
        std::optional<db::RestRow> child = db::rest_lookup(step_id, step_facility);
        if (!child || (step_id == resource_id && status == "deleted")) {
            // removed by the operator: counts as a failed step (aborted)
            steps.push_back(Json{{"facility", step_facility},
                                 {"resourceId", step_id},
                                 {"status", "deleted"},
                                 {"resultClass", 6}});
            continue;
        }
        if (child->status != "done")
            return; // still running: the audit waits for it
        int64_t result_class = rest_utils::result_class(child->status, child->outcome);
        if (result_class == 1)
            ok++;
        steps.push_back(Json{{"facility", step_facility},
                             {"resourceId", step_id},
                             {"status", "done"},
                             {"resultClass", result_class}});
    }
    finish(*row, steps, ok);
}

Json report_from_row(const db::RestRow &row)
{
    if (row.status == "done") {
        if (row.outcome.is_array())
            for (const Json &item : row.outcome)
                if (item.is_object() && item.contains("auditReport"))
                    return item["auditReport"];
        // done without a report: the audit was finished by hand
        return Json{{"startedAt", audit_member(row.order).value("startedAt", row.timestamp)},
                    {"finishedAt", row.timestamp},
                    {"status", "failed"},
                    {"discrepancies", 0},
                    {"checked", 0},
                    {"steps", Json::array()},
                    {"entries", Json::array()}};
    }
    // running: the live state of the steps, no comparison yet
    const Json &audit = audit_member(row.order);
    Json steps = Json::array();
    if (audit.contains("steps") && audit["steps"].is_array()) {
        for (const Json &step : audit["steps"]) {
            std::string step_facility = step.value("facility", "");
            std::string step_id = step.value("resourceId", "");
            Json out = Json{{"facility", step_facility}, {"resourceId", step_id}};
            std::optional<db::RestRow> child = db::rest_lookup(step_id, step_facility);
            if (child) {
                out["status"] = child->status;
                if (child->status == "done")
                    out["resultClass"] = rest_utils::result_class(child->status, child->outcome);
            } else {
                out["status"] = "deleted";
            }
            steps.push_back(out);
        }
    }
    return Json{{"startedAt", audit.value("startedAt", row.timestamp)},
                {"status", "pending"},
                {"discrepancies", 0},
                {"checked", 0},
                {"steps", steps},
                {"entries", Json::array()}};
}

Tlv report_to_asn(uint32_t outer_tag, const Json &report, bool with_details)
{
    std::vector<Tlv> fields{
        Tlv::make_integer(tag::CTX_0, report.value("startedAt", int64_t(0))),
    };
    if (report.contains("finishedAt") && report["finishedAt"].is_number_integer())
        fields.push_back(Tlv::make_integer(tag::CTX_1, report["finishedAt"].get<int64_t>()));
    fields.push_back(Tlv::make_string(tag::CTX_2, report.value("status", "pending")));
    fields.push_back(Tlv::make_integer(tag::CTX_3, report.value("discrepancies", int64_t(0))));
    fields.push_back(Tlv::make_integer(tag::CTX_4, report.value("checked", int64_t(0))));
    if (with_details) {
        std::vector<Tlv> steps;
        if (report.contains("steps") && report["steps"].is_array()) {
            for (const Json &step : report["steps"]) {
                std::vector<Tlv> members{
                    Tlv::make_string(tag::CTX_0, step.value("facility", "")),
                    Tlv::make_string(tag::CTX_1, step.value("resourceId", "")),
                    Tlv::make_string(tag::CTX_2, step.value("status", "")),
                };
                if (step.contains("resultClass") && step["resultClass"].is_number_integer())
                    members.push_back(
                        Tlv::make_integer(tag::CTX_3, step["resultClass"].get<int64_t>()));
                steps.push_back(Tlv::make(tag::SEQUENCE, members));
            }
        }
        fields.push_back(Tlv::make(tag::CTX_C5, steps));
        std::vector<Tlv> entries;
        if (report.contains("entries") && report["entries"].is_array()) {
            for (const Json &e : report["entries"]) {
                std::vector<Tlv> members{
                    Tlv::make_string(tag::CTX_0, e.value("field", "")),
                    Tlv::make_integer(tag::CTX_1, kind_code(e.value("kind", "unchanged"))),
                };
                if (e.contains("before") && e["before"].is_string())
                    members.push_back(Tlv::make_string(tag::CTX_2, e["before"].get<std::string>()));
                if (e.contains("after") && e["after"].is_string())
                    members.push_back(Tlv::make_string(tag::CTX_3, e["after"].get<std::string>()));
                if (e.contains("step") && e["step"].is_string())
                    members.push_back(Tlv::make_string(tag::CTX_4, e["step"].get<std::string>()));
                entries.push_back(Tlv::make(tag::SEQUENCE, members));
            }
        }
        fields.push_back(Tlv::make(tag::CTX_C6, entries));
    }
    return Tlv::make(outer_tag, fields);
}

} // namespace audit
} // namespace eim
