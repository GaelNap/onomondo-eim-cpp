// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Audit orders ("audit" facility): re-run the card initialization of a
// device the eIM already knows - the eUICC data request (euiccInfo2,
// ipaCapabilities, deviceInfo, certificates) and the listProfileInfo PSMO
// (installed profiles) - and report every discrepancy between what the eIM
// had on record before the audit and what the card reports now.
//
// An audit order never travels to the card itself: it spawns one child
// order per step (a regular edr / psmo order tagged with the audit's
// resourceId), takes a snapshot of the device record before the children
// run, and completes - through the database status hook - once the last
// child finished, with the before/after comparison as its outcome. The
// device record keeps the last completed report so the device page can
// highlight what changed.

#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "db.hpp"
#include "tlv.hpp"

namespace eim {
namespace audit {

using Json = nlohmann::json;

// Which card-initialization collections an audit re-runs.
struct Scope {
    bool card_data = true; // eUICC data request (euiccInfo2, ipaCapabilities, deviceInfo, certs)
    bool profiles = true;  // listProfileInfo PSMO (installed profiles)
};

// Decode the operator payload of an audit order: the AuditRequest SEQUENCE
// of EimOperatorDefinitions.asn (cardData [0] / profiles [1], both
// DEFAULT TRUE). Returns nullopt with an error text for a malformed payload.
std::optional<Scope> scope_from_payload(const Tlv &payload, std::string &error);

// The scope recorded in an audit order's JSON ({"audit": {...}}).
Scope scope_from_order(const Json &order);

// Everything the card initialization fills in for a device, as a canonical
// snapshot of text values:
//   {"card": {<device.info member>: text, ...},      (eUICC data request)
//    "device": {"rplmn": "MCC .. / MNC .."},          (GetEimPackageRequest)
//    "euicc": {"signAlgo": .., "signPubKey": ..},     (learned from the certificates)
//    "profiles": {<iccid>: {<ProfileInfo member>: text, ...}}} (listProfileInfo)
Json snapshot(const std::string &eid_hex);

// Compare two snapshots within the given scope. Returns the report entries:
// [{"field": "card.cardVersion", "kind": "unchanged|changed|added|removed",
//   "before": text?, "after": text?, "step": "edr|psmo"}, ...]
// A profile that appeared or disappeared yields a single "profile[<iccid>]"
// entry (added/removed) carrying a one-line summary of the profile.
Json diff(const Json &before, const Json &after, const Scope &scope);

// Create an audit order for the device plus its child orders. Returns the
// resourceId of the audit order, or nullopt with an error text.
std::optional<std::string> create(const std::string &eid_hex, const Scope &scope,
                                  std::string &error);

// Database hook, invoked on every order status change (status "deleted"
// when the order was removed): drives the audit an order belongs to.
void on_order_status(const std::string &resource_id, const std::string &facility,
                     const std::string &status, const Json &order);

// The AuditReport of an audit order (see EimOperatorDefinitions.asn). A
// running audit gets a live report with status "pending" and the current
// state of its steps.
Json report_from_row(const db::RestRow &row);

// Encode an AuditReport with the given outer tag. Without details the steps
// and entries are omitted (the compact form of listDevices).
Tlv report_to_asn(uint32_t outer_tag, const Json &report, bool with_details);

// Numeric AuditEntry kind (unchanged(0), changed(1), added(2), removed(3)).
int64_t kind_code(const std::string &kind);

} // namespace audit
} // namespace eim
