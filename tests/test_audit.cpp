// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Audit orders: the device snapshot, the before/after comparison, the
// operator payload decoding and the DER encoding of the report.

#include "test_common.hpp"

#include "audit.hpp"
#include "config.hpp"
#include "db.hpp"
#include "esipa_tags.hpp"

using namespace eim;
using Json = nlohmann::json;

static const Json *find_entry(const Json &entries, const std::string &field)
{
    for (const Json &entry : entries)
        if (entry.value("field", "") == field)
            return &entry;
    return nullptr;
}

static void test_scope_from_payload()
{
    std::string error;
    // an empty AuditRequest re-runs both steps
    std::optional<audit::Scope> scope =
        audit::scope_from_payload(Tlv::make(tag::SEQUENCE, std::vector<Tlv>{}), error);
    CHECK(scope.has_value());
    if (scope) {
        CHECK(scope->card_data);
        CHECK(scope->profiles);
    }
    // profiles [1] FALSE: card data only
    scope = audit::scope_from_payload(
        Tlv::make(tag::SEQUENCE, std::vector<Tlv>{Tlv::make(tag::CTX_1, Bytes{0x00})}), error);
    CHECK(scope.has_value());
    if (scope) {
        CHECK(scope->card_data);
        CHECK(!scope->profiles);
    }
    // both switched off: rejected
    scope = audit::scope_from_payload(
        Tlv::make(tag::SEQUENCE, std::vector<Tlv>{Tlv::make(tag::CTX_0, Bytes{0x00}),
                                                   Tlv::make(tag::CTX_1, Bytes{0x00})}),
        error);
    CHECK(!scope.has_value());
    CHECK_EQ(error, "empty audit scope");
    // not a SEQUENCE: rejected
    scope = audit::scope_from_payload(Tlv::make(tag::CTX_C0, std::vector<Tlv>{}), error);
    CHECK(!scope.has_value());
    // unknown member: rejected
    scope = audit::scope_from_payload(
        Tlv::make(tag::SEQUENCE, std::vector<Tlv>{Tlv::make(tag::CTX_5, Bytes{0xFF})}), error);
    CHECK(!scope.has_value());
}

static void test_snapshot_and_diff()
{
    const std::string eid = "89000000000000000000000000000AAA";
    db::device_touch(eid, "GET EIM PACKAGE REQUEST", "02F810");
    db::euicc_ensure(eid); // as the card initialization orders would have
    db::device_update_info(eid, Json{{"cardVersion", "147.17.16"},
                                     {"imei", "359232710063670"},
                                     {"freeNonVolatileMemory", 143396},
                                     {"ipaFeatures", Json::array({"indirectRspServerCommunication"})},
                                     {"supportedProtocols", Json::array({"ipaRetrieveHttps"})}});
    db::device_set_profiles(eid, Json::array({Json{{"iccid", "8932042000011444702F"},
                                                   {"profileState", "enabled"},
                                                   {"serviceProviderName", "BICS"},
                                                   {"profileName", "IoT EU 5MB"}},
                                              Json{{"iccid", "894902000021920578F7"},
                                                   {"profileState", "disabled"},
                                                   {"profileName", "M2M Backup"}}}));
    db::euicc_param_set(eid, "signPubKey", Json("04AABB"));

    Json before = audit::snapshot(eid);
    // (value() lookups: operator[] would insert missing members into the snapshot)
    CHECK_EQ(before["card"].value("cardVersion", ""), "147.17.16");
    CHECK_EQ(before["card"].value("freeNonVolatileMemory", ""), "143396"); // rendered as text
    CHECK_EQ(before["card"].value("ipaFeatures", ""), "indirectRspServerCommunication");
    CHECK_EQ(before["device"].value("rplmn", ""), "MCC 208 / MNC 01");
    CHECK_EQ(before["euicc"].value("signPubKey", ""), "04AABB");
    CHECK_EQ(before["euicc"].value("signAlgo", ""), "prime256v1");
    CHECK(before["profiles"].contains("8932042000011444702F"));
    CHECK_EQ(before["profiles"]["8932042000011444702F"].value("profileState", ""), "enabled");
    CHECK(!before["profiles"]["8932042000011444702F"].contains("iccid"));

    // the card reports changed data: newer firmware, less free memory, the
    // first profile disabled, the backup profile gone, a new profile
    db::device_update_info(eid, Json{{"cardVersion", "147.17.17"},
                                     {"freeNonVolatileMemory", 140000},
                                     {"svn", "2.5.0"}});
    db::device_set_profiles(eid, Json::array({Json{{"iccid", "8932042000011444702F"},
                                                   {"profileState", "disabled"},
                                                   {"serviceProviderName", "BICS"},
                                                   {"profileName", "IoT EU 5MB"}},
                                              Json{{"iccid", "8944000000000000001F"},
                                                   {"profileState", "enabled"},
                                                   {"serviceProviderName", "Onomondo"}}}));
    db::device_touch(eid, "GET EIM PACKAGE REQUEST", "62F220"); // moved to MCC 262 / MNC 02
    Json after = audit::snapshot(eid);

    audit::Scope scope;
    Json entries = audit::diff(before, after, scope);
    CHECK(entries.is_array());

    const Json *e = find_entry(entries, "card.cardVersion");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "changed");
        CHECK_EQ((*e)["before"], "147.17.16");
        CHECK_EQ((*e)["after"], "147.17.17");
        CHECK_EQ((*e)["step"], "edr");
    }
    e = find_entry(entries, "card.imei");
    CHECK(e != nullptr);
    if (e)
        CHECK_EQ((*e)["kind"], "unchanged");
    e = find_entry(entries, "card.freeNonVolatileMemory");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "changed");
        CHECK_EQ((*e)["after"], "140000");
    }
    e = find_entry(entries, "card.svn");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "added");
        CHECK(!e->contains("before"));
        CHECK_EQ((*e)["after"], "2.5.0");
    }
    e = find_entry(entries, "device.rplmn");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "changed");
        CHECK_EQ((*e)["after"], "MCC 262 / MNC 02");
    }
    e = find_entry(entries, "euicc.signPubKey");
    CHECK(e != nullptr);
    if (e)
        CHECK_EQ((*e)["kind"], "unchanged");
    e = find_entry(entries, "profile[8932042000011444702F].profileState");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "changed");
        CHECK_EQ((*e)["before"], "enabled");
        CHECK_EQ((*e)["after"], "disabled");
        CHECK_EQ((*e)["step"], "psmo");
    }
    e = find_entry(entries, "profile[8932042000011444702F].profileName");
    CHECK(e != nullptr);
    if (e)
        CHECK_EQ((*e)["kind"], "unchanged");
    e = find_entry(entries, "profile[894902000021920578F7]");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "removed");
        CHECK_EQ((*e)["before"], "M2M Backup · disabled");
        CHECK(!e->contains("after"));
    }
    e = find_entry(entries, "profile[8944000000000000001F]");
    CHECK(e != nullptr);
    if (e) {
        CHECK_EQ((*e)["kind"], "added");
        CHECK_EQ((*e)["after"], "Onomondo · enabled");
    }
    // a removed profile has no per-member entries
    CHECK(find_entry(entries, "profile[894902000021920578F7].profileState") == nullptr);

    // scope: profiles only -> no card entries at all
    audit::Scope profiles_only;
    profiles_only.card_data = false;
    Json profile_entries = audit::diff(before, after, profiles_only);
    CHECK(find_entry(profile_entries, "card.cardVersion") == nullptr);
    CHECK(find_entry(profile_entries, "profile[8932042000011444702F].profileState") != nullptr);

    // report encoding: AuditReport with steps and entries, and the compact
    // form without them
    Json report = Json{{"startedAt", 1700000000},
                       {"finishedAt", 1700000042},
                       {"status", "complete"},
                       {"discrepancies", 6},
                       {"checked", static_cast<int64_t>(entries.size())},
                       {"steps", Json::array({Json{{"facility", "edr"},
                                                   {"resourceId", "abc"},
                                                   {"status", "done"},
                                                   {"resultClass", 1}}})},
                       {"entries", entries}};
    Tlv full = audit::report_to_asn(tag::CTX_C8, report, true);
    CHECK_EQ(full.tag, tag::CTX_C8);
    CHECK_EQ(full.get(tag::CTX_2).as_string(), "complete");
    CHECK_EQ(full.get(tag::CTX_3).as_integer(), 6);
    CHECK_EQ(full.get(tag::CTX_1).as_integer(), 1700000042);
    CHECK_EQ(full.get(tag::CTX_C5).children().size(), static_cast<size_t>(1));
    CHECK_EQ(full.get(tag::CTX_C6).children().size(), entries.size());
    // re-parse the DER and look at one entry
    Tlv parsed = Tlv::parse_all(full.encode());
    bool found = false;
    for (const Tlv &entry : parsed.get(tag::CTX_C6).children()) {
        if (entry.get(tag::CTX_0).as_string() == "card.cardVersion") {
            found = true;
            CHECK_EQ(entry.get(tag::CTX_1).as_integer(), 1); // changed
            CHECK_EQ(entry.get(tag::CTX_2).as_string(), "147.17.16");
            CHECK_EQ(entry.get(tag::CTX_3).as_string(), "147.17.17");
            CHECK_EQ(entry.get(tag::CTX_4).as_string(), "edr");
        }
    }
    CHECK(found);
    Tlv compact = audit::report_to_asn(tag::CTX_C1, report, false);
    CHECK(!compact.find(tag::CTX_C5).has_value());
    CHECK(!compact.find(tag::CTX_C6).has_value());
    CHECK_EQ(compact.get(tag::CTX_4).as_integer(), static_cast<int64_t>(entries.size()));
}

// The order lifecycle without a card: create -> the steps are regular
// orders tagged with the audit -> the audit follows its steps and completes
// with the report as outcome, also stored on the device.
static void test_order_lifecycle()
{
    const std::string eid = "89000000000000000000000000000BBB";
    db::device_touch(eid, "GET EIM PACKAGE REQUEST");
    db::device_update_info(eid, Json{{"cardVersion", "1.0.0"}});
    db::device_set_profiles(eid, Json::array());

    std::string error;
    audit::Scope scope;
    std::optional<std::string> audit_id = audit::create(eid, scope, error);
    CHECK(audit_id.has_value());
    if (!audit_id)
        return;
    std::optional<db::RestRow> row = db::rest_lookup(*audit_id, "audit");
    CHECK(row.has_value());
    if (!row)
        return;
    CHECK_EQ(row->status, "new");
    Json steps = row->order["audit"]["steps"];
    CHECK_EQ(steps.size(), static_cast<size_t>(2));
    CHECK_EQ(steps[0]["facility"], "edr");
    CHECK_EQ(steps[1]["facility"], "psmo");
    // the steps are ordinary orders carrying the audit id
    std::optional<db::RestRow> edr = db::rest_lookup(steps[0]["resourceId"], "edr");
    CHECK(edr.has_value());
    if (edr) {
        CHECK_EQ(edr->order["auditId"], *audit_id);
        CHECK_EQ(edr->order["edr"]["tagList"], "BF22A888A9A5A6");
    }
    // a pending audit reports its steps live
    Json pending = audit::report_from_row(*row);
    CHECK_EQ(pending["status"], "pending");
    CHECK_EQ(pending["steps"].size(), static_cast<size_t>(2));
    CHECK_EQ(pending["steps"][0]["status"], "new");

    // the audit itself is never delivered to the card: work_fetch skips it
    // and hands out the eDR step first
    std::optional<db::WorkItem> work = db::work_fetch(eid, "audit-test-pid");
    CHECK(work.has_value());
    if (work)
        CHECK_EQ(work->facility, "edr");
    row = db::rest_lookup(*audit_id, "audit");
    CHECK_EQ(row->status, "work"); // the first step reached the card

    // the eDR step completes with changed card data
    db::device_update_info(eid, Json{{"cardVersion", "1.0.1"}});
    CHECK(db::work_finish("audit-test-pid",
                          Json::array({Json{{"euiccDataResult", Json{{"edrResult", "ok"}}}}}),
                          ""));
    row = db::rest_lookup(*audit_id, "audit");
    CHECK_EQ(row->status, "work"); // still waiting for the profiles step

    // the profiles step completes with one new profile
    work = db::work_fetch(eid, "audit-test-pid");
    CHECK(work.has_value());
    if (work)
        CHECK_EQ(work->facility, "psmo");
    db::device_set_profiles(eid, Json::array({Json{{"iccid", "8944000000000000001F"},
                                                   {"profileState", "enabled"}}}));
    CHECK(db::work_finish(
        "audit-test-pid",
        Json::array({Json{{"listProfileInfoResult", Json{{"finalResult", "successResult"}}}}}),
        ""));

    row = db::rest_lookup(*audit_id, "audit");
    CHECK_EQ(row->status, "done");
    Json report = audit::report_from_row(*row);
    CHECK_EQ(report["status"], "complete");
    CHECK_EQ(report["discrepancies"], 2);
    CHECK_EQ(report["steps"].size(), static_cast<size_t>(2));
    CHECK_EQ(report["steps"][0]["resultClass"], 1);
    const Json *e = find_entry(report["entries"], "card.cardVersion");
    CHECK(e != nullptr && (*e)["kind"] == "changed" && (*e)["after"] == "1.0.1");
    e = find_entry(report["entries"], "profile[8944000000000000001F]");
    CHECK(e != nullptr && (*e)["kind"] == "added");
    // stored on the device as the last audit
    std::optional<db::DeviceRow> device = db::device_get(eid);
    CHECK(device.has_value());
    if (device) {
        CHECK_EQ(device->last_audit["resourceId"], *audit_id);
        CHECK_EQ(device->last_audit["report"]["discrepancies"], 2);
    }

    // A second audit whose profiles step is deleted by the operator ends as
    // partial: the deleted step counts as aborted.
    audit_id = audit::create(eid, scope, error);
    CHECK(audit_id.has_value());
    if (!audit_id)
        return;
    row = db::rest_lookup(*audit_id, "audit");
    steps = row->order["audit"]["steps"];
    CHECK(db::rest_delete(steps[1]["resourceId"], "psmo"));
    row = db::rest_lookup(*audit_id, "audit");
    CHECK_EQ(row->status, "new"); // the eDR step is still pending
    work = db::work_fetch(eid, "audit-test-pid");
    CHECK(work.has_value() && work->facility == "edr");
    CHECK(db::work_finish("audit-test-pid",
                          Json::array({Json{{"euiccDataResult", Json{{"edrResult", "ok"}}}}}),
                          ""));
    row = db::rest_lookup(*audit_id, "audit");
    CHECK_EQ(row->status, "done");
    report = audit::report_from_row(*row);
    CHECK_EQ(report["status"], "partial");
    CHECK_EQ(report["steps"][1]["status"], "deleted");
    CHECK_EQ(report["steps"][1]["resultClass"], 6);
    CHECK_EQ(report["discrepancies"], 0);
    // no profile entries: that step did not run, so nothing was verified
    // there - the card entries are compared though
    CHECK(find_entry(report["entries"], "card.cardVersion") != nullptr);

    // an audit with an empty scope is refused
    audit::Scope none;
    none.card_data = false;
    none.profiles = false;
    CHECK(!audit::create(eid, none, error).has_value());
}

int main()
{
    Config cfg;
    cfg.db_path = "build/test_audit.db";
    set_config(cfg);
    remove(cfg.db_path.c_str());
    db::init(cfg.db_path);

    test_scope_from_payload();
    test_snapshot_and_diff();
    test_order_lifecycle();

    db::shutdown();
    return test_result("test_audit");
}
