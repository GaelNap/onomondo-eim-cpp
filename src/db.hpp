// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Database layer (replaces mnesia_db.erl). Uses SQLite for persistence.
//
// Three tables are kept:
//  * rest:  persistent, holds the REST resources (orders) with their status.
//  * work:  volatile (cleared on startup), holds items that are worked on.
//  * euicc: persistent, holds eUICC master data (counterValue etc.).

#pragma once

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include "utils.hpp"

namespace eim {
namespace db {

using Json = nlohmann::json;

struct RestRow {
    std::string resource_id;
    std::string facility;
    std::string eid_value;
    Json order;
    std::string status; // "new", "work" or "done"
    long timestamp = 0;
    Json outcome;
    std::string debuginfo;
    std::string order_der; // hex of the operator-submitted order payload DER
};

struct WorkItem {
    std::string pid;
    std::string resource_id;
    std::string transaction_id; // hex, empty when unbound
    std::string eid_value;      // hex
    std::string facility;       // only filled in by work_fetch
    Json order;
    Json state;
};

// Initialize database schema, clear the (volatile) work table and mark all
// REST resources that were in status "work" as aborted. Also starts the
// recurring cleanup/euicc_setparam timers.
void init(const std::string &db_path);

// Stop the recurring timers (for orderly shutdown/tests).
void shutdown();

// -- REST functions, to be called by the REST server --

// Create a REST resource (order). Returns the assigned resourceId.
std::optional<std::string> rest_create(const std::string &facility, const std::string &eid_value,
                                       const Json &order);
// Lookup a REST resource. Returns std::nullopt when absent.
std::optional<RestRow> rest_lookup(const std::string &resource_id, const std::string &facility);

// Store the operator-submitted order payload DER (hex) for a rest row.
void rest_set_order_der(const std::string &resource_id, const std::string &order_der_hex);
// Replace the order JSON of a rest row (used to link an audit to its steps).
bool rest_update_order(const std::string &resource_id, const Json &order);
// Set the status of a rest row (new/work/done) together with its outcome
// and debug info. Publishes the orderState event and drives the audit the
// order may belong to (audit::on_order_status).
bool rest_set_status(const std::string &resource_id, const std::string &status,
                     const Json &outcome, const std::string &debuginfo);
// Delete a REST resource. Returns true when deleted, false when absent.
bool rest_delete(const std::string &resource_id, const std::string &facility);
// List the resource identifiers of currently present REST resources.
std::vector<std::string> rest_list(const std::string &facility);

// -- work functions, to be called by the eIM code --

// Fetch the next pending order for the given eUICC and start working on it.
// Returns std::nullopt when there is no pending order.
std::optional<WorkItem> work_fetch(const std::string &eid_value, const std::string &pid);
// Bind a work item to a transactionId (bi-directional, see mnesia_db.erl).
bool work_bind(const std::string &pid, const std::string &transaction_id);
// Pick up a work item that is in progress. When a transaction_id is given the
// work item is bound to it first.
std::optional<WorkItem> work_pickup(const std::string &pid, const std::string &transaction_id);
// Update the state of a work item.
bool work_update(const std::string &pid, const Json &state);
// Finish an order: remove the work item, mark the REST resource "done".
bool work_finish(const std::string &pid, const Json &outcome, const std::string &debuginfo);

// -- euicc functions --

// Create the eUICC master data entry of an EID unless it exists already
// (rest_create does this implicitly for every order).
void euicc_ensure(const std::string &eid_value);
// Get an incremented counterValue (and persist it).
std::optional<long> euicc_counter_tick(const std::string &eid_value);
// Get an eUICC parameter by name (counterValue, consumerEuicc,
// associationToken, signPubKey, signAlgo).
std::optional<Json> euicc_param_get(const std::string &eid_value, const std::string &name);
// Set an eUICC parameter by name.
bool euicc_param_set(const std::string &eid_value, const std::string &name, const Json &value);

// -- device master data (populated from ESipa traffic) --

struct DeviceRow {
    std::string eid_value;
    std::string label;
    long first_seen = 0;
    long last_seen = 0;
    std::string last_event;
    std::string rplmn; // hex, MCC/MNC of the last registered PLMN (if reported)
    Json info;         // parsed card data (euiccInfo2, deviceInfo, ipaCapabilities, ...)
    Json profiles;     // installed profiles (from listProfileInfo results)
    Json last_audit;   // last completed audit: {"resourceId", "report"} (see audit.hpp)
};

// Scoped database lock: a sequence of database operations that must not be
// interleaved with the work of another thread (e.g. creating an audit order
// and its child orders) holds one of these. The lock is recursive, so the
// individual db functions may be called while it is held.
class Guard {
public:
    Guard();
    ~Guard();
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
};

// Record ESipa activity of an eUICC: updates lastSeen/lastEvent (and the
// rPLMN when given) and creates the device entry when the EID is seen for
// the very first time. Returns true when the device was newly created.
// A built-and-delivered eUICC package awaiting its result: survives an eIM
// restart so a late EuiccPackageResult can still find its order.
struct PendingPackage {
    std::string eid_value;
    long counter_value = 0;
    std::string resource_id;
};

void pending_package_add(const std::string &eim_transaction_id, const std::string &eid_value,
                         long counter_value, const std::string &resource_id);
std::optional<PendingPackage> pending_package_find(const std::string &eim_transaction_id);
void pending_package_remove(const std::string &eim_transaction_id);

// Append outcome entries to an existing rest resource (late results).
bool rest_append_outcome(const std::string &resource_id, const Json &entries);

// Protocol trace: per-order/per-device message history for the live UI.
void trace_add(const std::string &direction, const std::string &pid, const std::string &kind,
               const Bytes &der);
Json trace_query(const std::string &resource_id, const std::string &eid_value, long since_id);

// Whether an order of the given facility is pending (status new or work)
// for the given EID - used to deduplicate auto-queued refresh orders.
bool has_pending_order(const std::string &eid_value, const std::string &facility);

// Whether the given EID already exists in the device table.
bool device_known(const std::string &eid_value);

bool device_touch(const std::string &eid_value, const std::string &event,
                  const std::string &rplmn_hex = "");
// Merge the given members into the parsed card data of the device.
bool device_update_info(const std::string &eid_value, const Json &patch);
// Replace the installed profiles list of the device.
bool device_set_profiles(const std::string &eid_value, const Json &profiles);
// Set the custom label of the device.
bool device_set_label(const std::string &eid_value, const std::string &label);
// Store the last completed audit of the device ({"resourceId", "report"}).
bool device_set_last_audit(const std::string &eid_value, const Json &last_audit);
std::optional<DeviceRow> device_get(const std::string &eid_value);
std::vector<DeviceRow> device_list();

// -- recurring maintenance (also invoked by the internal timer) --

void cleanup();
void euicc_setparam();

} // namespace db
} // namespace eim
