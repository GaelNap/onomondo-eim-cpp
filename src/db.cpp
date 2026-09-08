// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "db.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <ctime>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <thread>

#include <sqlite3.h>

#include "audit.hpp"
#include "config.hpp"
#include "event_bus.hpp"
#include "logger.hpp"
#include "utils.hpp"

namespace eim {
namespace db {

namespace {

sqlite3 *g_db = nullptr;
std::recursive_mutex g_mutex;
std::thread g_timer_thread;
std::atomic<bool> g_timer_running{false};
std::condition_variable g_timer_cv;
std::mutex g_timer_mutex;

long now_seconds()
{
    return static_cast<long>(std::time(nullptr));
}

void exec(const std::string &sql)
{
    char *errmsg = nullptr;
    if (sqlite3_exec(g_db, sql.c_str(), nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : "unknown sqlite error";
        sqlite3_free(errmsg);
        throw std::runtime_error("sqlite: " + msg);
    }
}

// Small RAII helper around sqlite3_stmt with positional binds.
class Stmt {
public:
    explicit Stmt(const std::string &sql)
    {
        if (sqlite3_prepare_v2(g_db, sql.c_str(), -1, &stmt_, nullptr) != SQLITE_OK)
            throw std::runtime_error(std::string("sqlite prepare: ") + sqlite3_errmsg(g_db));
    }
    ~Stmt()
    {
        sqlite3_finalize(stmt_);
    }
    Stmt &bind(int idx, const std::string &text)
    {
        sqlite3_bind_text(stmt_, idx, text.c_str(), -1, SQLITE_TRANSIENT);
        return *this;
    }
    Stmt &bind(int idx, long value)
    {
        sqlite3_bind_int64(stmt_, idx, value);
        return *this;
    }
    bool step()
    {
        int rc = sqlite3_step(stmt_);
        if (rc == SQLITE_ROW)
            return true;
        if (rc == SQLITE_DONE)
            return false;
        throw std::runtime_error(std::string("sqlite step: ") + sqlite3_errmsg(g_db));
    }
    sqlite3_stmt *get() { return stmt_; }
    std::string column_text(int idx)
    {
        const unsigned char *text = sqlite3_column_text(stmt_, idx);
        return text ? reinterpret_cast<const char *>(text) : "";
    }
    long column_long(int idx)
    {
        return static_cast<long>(sqlite3_column_int64(stmt_, idx));
    }

private:
    sqlite3_stmt *stmt_ = nullptr;
};

Json parse_json_or(const std::string &text, const Json &fallback)
{
    if (text.empty())
        return fallback;
    Json parsed = Json::parse(text, nullptr, false);
    if (parsed.is_discarded())
        return fallback;
    return parsed;
}

} // namespace

// Set the status of an item in the rest table.
bool rest_set_status(const std::string &resource_id, const std::string &status,
                     const Json &outcome, const std::string &debuginfo)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    std::string facility, eid_value;
    Json order;
    {
        Stmt info("SELECT facility, eidValue, orderJson FROM rest WHERE resourceId=?1");
        info.bind(1, resource_id);
        if (info.step()) {
            facility = info.column_text(0);
            eid_value = info.column_text(1);
            order = parse_json_or(info.column_text(2), Json());
        }
    }
    bool changed = false;
    {
        Stmt stmt("UPDATE rest SET status=?1, timestamp=?2, outcome=?3, debuginfo=?4 "
                  "WHERE resourceId=?5");
        stmt.bind(1, status).bind(2, now_seconds()).bind(3, outcome.dump()).bind(4, debuginfo).bind(5, resource_id);
        stmt.step();
        changed = sqlite3_changes(g_db) == 1;
    }
    if (changed) {
        events::publish("orderState", Json{{"resourceId", resource_id},
                                           {"facility", facility},
                                           {"eidValue", eid_value},
                                           {"status", status}});
        // An order that belongs to an audit advances the audit.
        audit::on_order_status(resource_id, facility, status, order);
    }
    return changed;
}

namespace {

// Create a new eUICC master data entry unless it already exists.
void euicc_create_if_not_exist(const std::string &eid_value)
{
    {
        Stmt check("SELECT eidValue FROM euicc WHERE eidValue=?1");
        check.bind(1, eid_value);
        if (check.step())
            return;
    }
    Stmt stmt("INSERT INTO euicc (eidValue, counterValue, consumerEuicc, associationToken, "
              "signPubKey, signAlgo) VALUES (?1, ?2, ?3, 1, '', 'prime256v1')");
    stmt.bind(1, eid_value).bind(2, config().counter_value).bind(3, static_cast<long>(config().consumer_euicc ? 1 : 0));
    stmt.step();
    LOG_INFO("eUICC: creating new master data entry, eID=", eid_value);
}

// There may be corner cases where the order gets stuck because the other
// entity suddenly stops responding. When it remains stalled for too long we
// remove the related work item and put an appropriate outcome into the rest
// table.
void mark_stuck(long timeout)
{
    long now = now_seconds();
    std::vector<std::string> stuck;
    {
        // Per-facility timeout: a direct download legitimately waits on a
        // card + SM-DP+ round trip and uses the (longer) download timeout;
        // everything else uses the generic stuck timeout.
        // An audit order is never delivered itself: its lifecycle follows
        // its step orders, which are subject to the timeouts.
        Stmt stmt("SELECT resourceId FROM rest WHERE status='work' AND facility!='audit' AND "
                  "((facility='download' AND ?1 - timestamp > ?3) OR "
                  " (facility!='download' AND ?1 - timestamp > ?2))");
        stmt.bind(1, now).bind(2, timeout).bind(3, config().rest_timeout_download);
        while (stmt.step())
            stuck.push_back(stmt.column_text(0));
    }
    for (const std::string &resource_id : stuck) {
        {
            Stmt del("DELETE FROM work WHERE resourceId=?1");
            del.bind(1, resource_id);
            del.step();
        }
        rest_set_status(resource_id, "done", Json::array({Json{{"procedureError", "stuckOrder"}}}), "");
    }
}

// Orders that are never picked up by the IPAd/eUICC ("no show") get marked as
// done with an appropriate outcome after a (long) timeout.
void mark_noshow(long timeout)
{
    long now = now_seconds();
    std::vector<std::string> noshow;
    {
        Stmt stmt("SELECT resourceId FROM rest WHERE status='new' AND facility!='audit' AND "
                  "?1 - timestamp > ?2");
        stmt.bind(1, now).bind(2, timeout);
        while (stmt.step())
            noshow.push_back(stmt.column_text(0));
    }
    for (const std::string &resource_id : noshow)
        rest_set_status(resource_id, "done", Json::array({Json{{"procedureError", "noshowOrder"}}}), "");
}

// Orders that stay in status "done" for too long get deleted silently (the
// REST API user apparently lost interest).
void delete_expired(long timeout)
{
    long now = now_seconds();
    Stmt stmt("DELETE FROM rest WHERE status='done' AND ?1 - timestamp > ?2");
    stmt.bind(1, now).bind(2, timeout);
    stmt.step();
}

// Process one "euicc" facility parameter, e.g. {"counterValue": 10}. The
// special parameter {"read": true} does not update anything but reports the
// current parameters as outcome ("read applet parameters" order of the web
// UI).
// Handle one parameter of a euicc-facility order and return its outcome
// entry. The caller accumulates the entries of all parameters into the
// order outcome (an order with several parameters used to keep only the
// last parameter's result).
Json handle_euicc_param(const std::string &eid_value, const Json &param)
{
    if (!param.is_object() || param.size() != 1)
        return Json{{"euiccUpdateResult", "badParamFormat"}};
    auto it = param.begin();
    const std::string name = it.key();
    const Json &value = it.value();
    if (name == "read") {
        Json parameters = Json::object();
        for (const char *key : {"counterValue", "consumerEuicc", "associationToken", "signPubKey",
                                "signAlgo"}) {
            if (std::optional<Json> current = euicc_param_get(eid_value, key))
                parameters[key] = *current;
        }
        return Json{{"appletParameters", parameters}};
    }
    if (euicc_param_set(eid_value, name, value))
        return Json{{"euiccUpdateResult", "ok"}};
    return Json{{"euiccUpdateResult", "badParam"}};
}

void timer_loop()
{
    std::unique_lock<std::mutex> lock(g_timer_mutex);
    while (g_timer_running) {
        // Next cleanup/euicc procedure cycle in 10 secs.
        g_timer_cv.wait_for(lock, std::chrono::seconds(10), [] { return !g_timer_running.load(); });
        if (!g_timer_running)
            break;
        try {
            cleanup();
            euicc_setparam();
        } catch (const std::exception &e) {
            LOG_ERROR("Cleanup: database error: ", e.what());
        }
    }
}

} // namespace

// Current schema version, stored in PRAGMA user_version. Bump together
// with a new case in migrate_schema().
constexpr int SCHEMA_VERSION = 5;

static int get_user_version()
{
    Stmt stmt("PRAGMA user_version");
    if (stmt.step())
        return static_cast<int>(stmt.column_long(0));
    return 0;
}

// Schema migrations: databases created by older eIM versions are upgraded
// in place. The CREATE TABLE IF NOT EXISTS statements in init() only cover
// a fresh database; every change to an existing table adds a version step
// here.
static void migrate_schema()
{
    int version = get_user_version();
    if (version > SCHEMA_VERSION)
        throw std::runtime_error("database schema version " + std::to_string(version) +
                                 " is newer than this eIM understands");
    // version 0 -> 1: baseline (the tables created in init()); nothing to do.
    if (version < 2) {
        // v2 (result bookkeeping): the per-eUICC sequence number store
        // (SGP.32 2.11.2.1/3.3.1; -1 = no result seen yet - note that not
        // even an eUICC Memory Reset resets the card's counter, SGP.22 3.5)
        // and the persistent pending-package registry that lets a late
        // EuiccPackageResult find its order across an eIM restart.
        bool has_seq = false;
        {
            Stmt stmt("SELECT COUNT(*) FROM pragma_table_info('euicc') "
                      "WHERE name='seqNumber'");
            if (stmt.step())
                has_seq = stmt.column_long(0) != 0;
        }
        if (!has_seq)
            exec("ALTER TABLE euicc ADD COLUMN seqNumber INTEGER NOT NULL DEFAULT -1");
        exec("CREATE TABLE IF NOT EXISTS pending_package ("
             " eimTransactionId TEXT PRIMARY KEY,"
             " eidValue TEXT NOT NULL,"
             " counterValue INTEGER NOT NULL,"
             " resourceId TEXT NOT NULL,"
             " createdAt INTEGER NOT NULL)");
    }
    if (version < 3) {
        // v3 (live demo): the protocol trace - per-order message history
        // that survives a page refresh (previously only the LAST ESipa
        // message per order was retained in rest.debuginfo).
        exec("CREATE TABLE IF NOT EXISTS trace ("
             " id INTEGER PRIMARY KEY AUTOINCREMENT,"
             " ts INTEGER NOT NULL,"
             " direction TEXT NOT NULL," // esipaRx/esipaTx/es9pTx/es9pRx
             " pid TEXT NOT NULL DEFAULT '',"
             " eidValue TEXT NOT NULL DEFAULT '',"
             " resourceId TEXT NOT NULL DEFAULT '',"
             " kind TEXT NOT NULL DEFAULT '',"
             " der BLOB)");
    }
    if (version < 4) {
        // v4 (operator ASN.1 channel): the original order payload DER (hex),
        // so the operator channel can return orders exactly as submitted.
        bool has_der = false;
        {
            Stmt stmt("SELECT COUNT(*) FROM pragma_table_info('rest') "
                      "WHERE name='orderDer'");
            if (stmt.step())
                has_der = stmt.column_long(0) != 0;
        }
        if (!has_der)
            exec("ALTER TABLE rest ADD COLUMN orderDer TEXT NOT NULL DEFAULT ''");
    }
    if (version < 5) {
        // v5 (audit orders): the last completed audit report of a device
        // (JSON {"resourceId", "report"}), kept on the device so the device
        // page can highlight discrepancies after the audit order expired.
        bool has_audit = false;
        {
            Stmt stmt("SELECT COUNT(*) FROM pragma_table_info('device') "
                      "WHERE name='lastAudit'");
            if (stmt.step())
                has_audit = stmt.column_long(0) != 0;
        }
        if (!has_audit)
            exec("ALTER TABLE device ADD COLUMN lastAudit TEXT NOT NULL DEFAULT ''");
    }
    if (version != SCHEMA_VERSION) {
        exec("PRAGMA user_version = " + std::to_string(SCHEMA_VERSION));
        LOG_NOTICE("    database schema migrated: version ", version, " -> ", SCHEMA_VERSION);
    }
}

void init(const std::string &db_path)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);

    std::filesystem::path path(db_path);
    if (path.has_parent_path())
        std::filesystem::create_directories(path.parent_path());

    if (g_db != nullptr) {
        sqlite3_close(g_db);
        g_db = nullptr;
    }
    if (sqlite3_open(db_path.c_str(), &g_db) != SQLITE_OK)
        throw std::runtime_error("cannot open database: " + db_path);
    LOG_NOTICE("    sqlite database opened (", db_path, ")");

    // The rest table is persistent, so even after a crash it will be possible
    // to inspect pending orders.
    exec("CREATE TABLE IF NOT EXISTS rest ("
         " resourceId TEXT PRIMARY KEY,"
         " facility TEXT NOT NULL,"
         " eidValue TEXT NOT NULL,"
         " orderJson TEXT NOT NULL,"
         " status TEXT NOT NULL,"
         " timestamp INTEGER NOT NULL,"
         " outcome TEXT NOT NULL,"
         " debuginfo TEXT NOT NULL)");

    // The work table only contains intermediate results. When the eIM is
    // restarted all work in progress is dropped intentionally, since such
    // state would have become inconsistent anyway.
    exec("DROP TABLE IF EXISTS work");
    exec("CREATE TABLE work ("
         " pid TEXT PRIMARY KEY,"
         " resourceId TEXT NOT NULL,"
         " transactionId TEXT NOT NULL,"
         " eidValue TEXT NOT NULL,"
         " orderJson TEXT NOT NULL,"
         " state TEXT NOT NULL,"
         " createdAt INTEGER NOT NULL DEFAULT 0)");

    // The device table stores everything the eIM learns about a device from
    // the ESipa traffic: connection history and the card data collected
    // during the card initialization (see esipa_handler.cpp).
    exec("CREATE TABLE IF NOT EXISTS device ("
         " eidValue TEXT PRIMARY KEY,"
         " label TEXT NOT NULL DEFAULT '',"
         " firstSeen INTEGER NOT NULL,"
         " lastSeen INTEGER NOT NULL,"
         " lastEvent TEXT NOT NULL DEFAULT '',"
         " rplmn TEXT NOT NULL DEFAULT '',"
         " info TEXT NOT NULL DEFAULT '{}',"
         " profiles TEXT NOT NULL DEFAULT '[]',"
         " lastAudit TEXT NOT NULL DEFAULT '')");

    // The euicc table stores the eUICC master data, such as the eID and the
    // counterValue that is required for the replay protection.
    exec("CREATE TABLE IF NOT EXISTS euicc ("
         " eidValue TEXT PRIMARY KEY,"
         " counterValue INTEGER NOT NULL,"
         " consumerEuicc INTEGER NOT NULL,"
         " associationToken INTEGER NOT NULL,"
         " signPubKey TEXT NOT NULL,"
         " signAlgo TEXT NOT NULL)");

    // Schema migrations. The CREATE TABLE IF NOT EXISTS statements above
    // only cover a fresh database; every change to an existing table goes
    // through a PRAGMA user_version step here so that databases created by
    // older versions upgrade in place.
    migrate_schema();

    // Mark all items that were in state "work" as "done" with an appropriate
    // outcome: their processing was interrupted by a crash/restart of the
    // eIM. The API user is expected to delete the item and (if necessary)
    // re-submit the order.
    // (An audit order in status work follows its step orders: aborting the
    // steps completes the audit with a failed report.)
    std::vector<std::string> aborted;
    {
        Stmt stmt("SELECT resourceId FROM rest WHERE status='work' AND facility!='audit'");
        while (stmt.step())
            aborted.push_back(stmt.column_text(0));
    }
    for (const std::string &resource_id : aborted)
        rest_set_status(resource_id, "done", Json::array({Json{{"procedureError", "abortedOrder"}}}),
                        "");

    // Start recurring event cycles
    if (!g_timer_running) {
        g_timer_running = true;
        g_timer_thread = std::thread(timer_loop);
    }
}

void shutdown()
{
    if (g_timer_running) {
        {
            std::lock_guard<std::mutex> lock(g_timer_mutex);
            g_timer_running = false;
        }
        g_timer_cv.notify_all();
        if (g_timer_thread.joinable())
            g_timer_thread.join();
    }
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    if (g_db != nullptr) {
        sqlite3_close(g_db);
        g_db = nullptr;
    }
}

std::optional<std::string> rest_create(const std::string &facility, const std::string &eid_value,
                                       const Json &order)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    euicc_create_if_not_exist(eid_value);
    std::string resource_id = uuid_v4();
    Stmt stmt("INSERT INTO rest (resourceId, facility, eidValue, orderJson, status, timestamp, "
              "outcome, debuginfo) VALUES (?1, ?2, ?3, ?4, 'new', ?5, '[]', '')");
    stmt.bind(1, resource_id).bind(2, facility).bind(3, eid_value).bind(4, order.dump()).bind(5, now_seconds());
    stmt.step();
    events::publish("orderState", Json{{"resourceId", resource_id},
                                       {"facility", facility},
                                       {"eidValue", eid_value},
                                       {"status", "new"}});
    return resource_id;
}

std::optional<RestRow> rest_lookup(const std::string &resource_id, const std::string &facility)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT status, timestamp, eidValue, orderJson, outcome, debuginfo, orderDer "
              "FROM rest WHERE resourceId=?1 AND facility=?2");
    stmt.bind(1, resource_id).bind(2, facility);
    if (!stmt.step())
        return std::nullopt;
    RestRow row;
    row.resource_id = resource_id;
    row.facility = facility;
    row.status = stmt.column_text(0);
    row.timestamp = stmt.column_long(1);
    row.eid_value = stmt.column_text(2);
    row.order = parse_json_or(stmt.column_text(3), Json());
    row.outcome = parse_json_or(stmt.column_text(4), Json::array());
    row.debuginfo = stmt.column_text(5);
    row.order_der = stmt.column_text(6);
    return row;
}

void rest_set_order_der(const std::string &resource_id, const std::string &order_der_hex)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("UPDATE rest SET orderDer=?1 WHERE resourceId=?2");
    stmt.bind(1, order_der_hex).bind(2, resource_id);
    stmt.step();
}

bool rest_update_order(const std::string &resource_id, const Json &order)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("UPDATE rest SET orderJson=?1 WHERE resourceId=?2");
    stmt.bind(1, order.dump()).bind(2, resource_id);
    stmt.step();
    return sqlite3_changes(g_db) == 1;
}

Guard::Guard()
{
    g_mutex.lock();
}

Guard::~Guard()
{
    g_mutex.unlock();
}

bool rest_delete(const std::string &resource_id, const std::string &facility)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Json order;
    {
        Stmt check("SELECT orderJson FROM rest WHERE resourceId=?1 AND facility=?2");
        check.bind(1, resource_id).bind(2, facility);
        if (!check.step())
            return false;
        order = parse_json_or(check.column_text(0), Json());
    }
    {
        Stmt del("DELETE FROM rest WHERE resourceId=?1");
        del.bind(1, resource_id);
        del.step();
    }
    // There may be an orphaned work item now, which we must also remove. This
    // will also kill the order in case it is currently in progress.
    {
        Stmt delwork("DELETE FROM work WHERE resourceId=?1");
        delwork.bind(1, resource_id);
        delwork.step();
    }
    // A removed audit step counts as a failed step of its audit.
    audit::on_order_status(resource_id, facility, "deleted", order);
    return true;
}

std::vector<std::string> rest_list(const std::string &facility)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    std::vector<std::string> out;
    Stmt stmt("SELECT resourceId FROM rest WHERE facility=?1");
    stmt.bind(1, facility);
    while (stmt.step())
        out.push_back(stmt.column_text(0));
    return out;
}

std::optional<WorkItem> work_fetch(const std::string &eid_value, const std::string &pid)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);

    // One connection works on one item at a time - but SGP.32 3.1.1.1 has
    // the IPA polling on a keep-alive connection, so a re-poll while an
    // item is legitimately outstanding must NOT destroy it:
    //   * a pending direct download waits on the card + SM-DP+ and stays
    //     pending until its own (long) timeout - the poll gets "nothing
    //     new" instead;
    //   * any other item survives a configurable grace period before it is
    //     force-finished as stuckOrder (a lost/ignored response).
    {
        Stmt check("SELECT resourceId, createdAt, "
                   "(SELECT facility FROM rest WHERE rest.resourceId = work.resourceId) "
                   "FROM work WHERE pid=?1");
        check.bind(1, pid);
        if (check.step()) {
            long age = now_seconds() - check.column_long(1);
            std::string facility = check.column_text(2);
            if (facility == "download") {
                LOG_INFO("Work: download pending for this connection, no new work item, "
                         "Pid=", pid);
                return std::nullopt;
            }
            if (age <= config().work_grace) {
                LOG_INFO("Work: item still within grace period (", age, "s), no new work "
                         "item, Pid=", pid);
                return std::nullopt;
            }
            work_finish(pid, Json::array({Json{{"procedureError", "stuckOrder"}}}), "");
        }
    }

    // Read the next pending REST resource from the rest table and create a
    // related work item. (The euicc facility is handled locally by
    // euicc_setparam and is never dispatched to a remote party; an audit
    // order is a container for its step orders, see audit.hpp.)
    // Deliver queued orders in creation order (rowid) - without ORDER BY
    // the sequence would depend on SQLite storage details, which is
    // directly visible when the operator queues several orders at once.
    Stmt stmt("SELECT resourceId, facility, orderJson FROM rest WHERE eidValue=?1 AND "
              "status='new' AND facility NOT IN ('euicc', 'audit') ORDER BY rowid LIMIT 1");
    stmt.bind(1, eid_value);
    if (!stmt.step()) {
        LOG_INFO("Work: no work item in database, EidValue=", eid_value, ", Pid=", pid);
        return std::nullopt;
    }
    WorkItem item;
    item.pid = pid;
    item.resource_id = stmt.column_text(0);
    item.eid_value = eid_value;
    item.facility = stmt.column_text(1);
    item.order = parse_json_or(stmt.column_text(2), Json());
    item.state = Json();

    Stmt ins("INSERT INTO work (pid, resourceId, transactionId, eidValue, orderJson, state, "
             "createdAt) VALUES (?1, ?2, '', ?3, ?4, '', ?5)");
    ins.bind(1, pid)
        .bind(2, item.resource_id)
        .bind(3, eid_value)
        .bind(4, item.order.dump())
        .bind(5, now_seconds());
    ins.step();
    rest_set_status(item.resource_id, "work", Json::array(), "");

    LOG_INFO("Work: fetching new work item, EidValue=", eid_value, ", Pid=", pid,
             ", Facility=", item.facility, ", Order=", item.order.dump());
    return item;
}

bool work_bind(const std::string &pid, const std::string &transaction_id)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);

    // A transactionId/eimTransactionId is the stronger correlation key: a
    // result carrying one belongs to the order that was BUILT with it,
    // regardless of which connection delivers it (reconnects, NAT rebinds,
    // interleaved orders on one keep-alive connection). Only when no item
    // carries this id is the connection's own unbound item bound to it.
    {
        Stmt find("SELECT pid FROM work WHERE transactionId=?1 AND transactionId != ''");
        find.bind(1, transaction_id);
        if (find.step()) {
            std::string owner = find.column_text(0);
            if (owner == pid)
                return true;
            // Repoint the matched item to this connection. If this
            // connection still holds a different delivered item, the card
            // has evidently abandoned it - finish it as stuckOrder first
            // (one item per connection; pid is the primary key).
            {
                Stmt check("SELECT 1 FROM work WHERE pid=?1");
                check.bind(1, pid);
                if (check.step())
                    work_finish(pid, Json::array({Json{{"procedureError", "stuckOrder"}}}),
                                "");
            }
            Stmt stmt("UPDATE work SET pid=?1 WHERE transactionId=?2");
            stmt.bind(1, pid).bind(2, transaction_id);
            stmt.step();
            LOG_INFO("Work: bound work item to PID, Pid=", pid,
                     ", TransactionId=", transaction_id);
            return true;
        }
    }

    // No item carries this id yet: bind the connection's own item. An item
    // that already carries a DIFFERENT binding is never overwritten - a
    // stray notification (e.g. a ProfileInstallationResult delivered as a
    // pendingNotification) must not steal the correlation of the order the
    // connection is currently bound to.
    Stmt stmt("UPDATE work SET transactionId=?1 WHERE pid=?2 AND "
              "(transactionId='' OR transactionId=?1)");
    stmt.bind(1, transaction_id).bind(2, pid);
    stmt.step();
    if (sqlite3_changes(g_db) == 1) {
        LOG_INFO("Work: bound work item to transactionId, Pid=", pid,
                 ", TransactionId=", transaction_id);
        return true;
    }

    LOG_ERROR("Work: cannot bind work item, transactionId nor PID found, Pid=", pid,
              ", TransactionId=", transaction_id);
    return false;
}

std::optional<WorkItem> work_pickup(const std::string &pid, const std::string &transaction_id)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);

    if (!transaction_id.empty()) {
        if (!work_bind(pid, transaction_id))
            return std::nullopt;
    }

    Stmt stmt("SELECT resourceId, transactionId, eidValue, orderJson, state FROM work "
              "WHERE pid=?1");
    stmt.bind(1, pid);
    if (!stmt.step()) {
        LOG_ERROR("Work: no work item found under specified Pid, already finished?, "
                  "not fetched?, Pid=", pid);
        return std::nullopt;
    }
    WorkItem item;
    item.pid = pid;
    item.resource_id = stmt.column_text(0);
    item.transaction_id = stmt.column_text(1);
    item.eid_value = stmt.column_text(2);
    item.order = parse_json_or(stmt.column_text(3), Json());
    item.state = parse_json_or(stmt.column_text(4), Json());
    return item;
}

bool work_update(const std::string &pid, const Json &state)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("UPDATE work SET state=?1 WHERE pid=?2");
    stmt.bind(1, state.dump()).bind(2, pid);
    stmt.step();
    if (sqlite3_changes(g_db) == 1) {
        LOG_INFO("Work: updating work item, Pid=", pid, ", State=", state.dump());
        return true;
    }
    LOG_ERROR("Work: cannot update, database error, Pid=", pid);
    return false;
}

bool work_finish(const std::string &pid, const Json &outcome, const std::string &debuginfo)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    std::string resource_id;
    {
        Stmt stmt("SELECT resourceId FROM work WHERE pid=?1");
        stmt.bind(1, pid);
        if (!stmt.step()) {
            LOG_ERROR("Work: cannot finish work item, database error, Pid=", pid,
                      ", Outcome=", outcome.dump());
            return false;
        }
        resource_id = stmt.column_text(0);
    }
    {
        Stmt del("DELETE FROM work WHERE pid=?1");
        del.bind(1, pid);
        del.step();
    }
    bool ok = rest_set_status(resource_id, "done", outcome, debuginfo);
    if (ok)
        LOG_INFO("Work: finishing work item, Pid=", pid, ", Outcome=", outcome.dump());
    return ok;
}

void euicc_ensure(const std::string &eid_value)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    euicc_create_if_not_exist(eid_value);
}

std::optional<long> euicc_counter_tick(const std::string &eid_value)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    long counter = 0;
    {
        Stmt stmt("SELECT counterValue FROM euicc WHERE eidValue=?1");
        stmt.bind(1, eid_value);
        if (!stmt.step()) {
            LOG_ERROR("eUICC: cannot increment counterValue, database error, eID=", eid_value);
            return std::nullopt;
        }
        counter = stmt.column_long(0) + 1;
    }
    Stmt upd("UPDATE euicc SET counterValue=?1 WHERE eidValue=?2");
    upd.bind(1, counter).bind(2, eid_value);
    upd.step();
    LOG_INFO("eUICC: incrementing counterValue, eID=", eid_value, ", counter=", counter);
    return counter;
}

std::optional<Json> euicc_param_get(const std::string &eid_value, const std::string &name)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT counterValue, consumerEuicc, associationToken, signPubKey, signAlgo, "
              "seqNumber FROM euicc WHERE eidValue=?1");
    stmt.bind(1, eid_value);
    if (!stmt.step()) {
        LOG_ERROR("eUICC: cannot read eUICC parameter, eID=", eid_value, ", name=", name);
        return std::nullopt;
    }
    Json value;
    if (name == "counterValue")
        value = stmt.column_long(0);
    else if (name == "consumerEuicc")
        value = stmt.column_long(1) != 0;
    else if (name == "associationToken")
        value = stmt.column_long(2);
    else if (name == "signPubKey")
        value = stmt.column_text(3);
    else if (name == "signAlgo")
        value = stmt.column_text(4);
    else if (name == "seqNumber")
        value = stmt.column_long(5);
    else {
        LOG_ERROR("eUICC: cannot read eUICC parameter, eID=", eid_value, ", name=", name);
        return std::nullopt;
    }
    LOG_INFO("eUICC: reading eUICC parameter, eID=", eid_value, ", name=", name,
             ", value=", value.dump());
    return value;
}

bool euicc_param_set(const std::string &eid_value, const std::string &name, const Json &value)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    std::string sql;
    if (name == "counterValue")
        sql = "UPDATE euicc SET counterValue=?1 WHERE eidValue=?2";
    else if (name == "consumerEuicc")
        sql = "UPDATE euicc SET consumerEuicc=?1 WHERE eidValue=?2";
    else if (name == "associationToken")
        sql = "UPDATE euicc SET associationToken=?1 WHERE eidValue=?2";
    else if (name == "signPubKey")
        sql = "UPDATE euicc SET signPubKey=?1 WHERE eidValue=?2";
    else if (name == "signAlgo")
        sql = "UPDATE euicc SET signAlgo=?1 WHERE eidValue=?2";
    else if (name == "seqNumber")
        sql = "UPDATE euicc SET seqNumber=?1 WHERE eidValue=?2";
    else
        return false;

    try {
        Stmt stmt(sql);
        if (name == "counterValue" || name == "associationToken" || name == "seqNumber") {
            if (!value.is_number_integer())
                return false;
            stmt.bind(1, value.get<long>());
        } else if (name == "consumerEuicc") {
            if (!value.is_boolean())
                return false;
            stmt.bind(1, static_cast<long>(value.get<bool>() ? 1 : 0));
        } else {
            if (!value.is_string())
                return false;
            stmt.bind(1, value.get<std::string>());
        }
        stmt.bind(2, eid_value);
        stmt.step();
        if (sqlite3_changes(g_db) != 1) {
            LOG_ERROR("eUICC: cannot write eUICC parameter, eID=", eid_value, ", name=", name);
            return false;
        }
    } catch (const std::exception &e) {
        LOG_ERROR("eUICC: cannot write eUICC parameter, eID=", eid_value, ", name=", name, ": ",
                  e.what());
        return false;
    }
    LOG_INFO("eUICC: writing eUICC parameter, eID=", eid_value, ", name=", name,
             ", value=", value.dump());
    return true;
}

void pending_package_add(const std::string &eim_transaction_id, const std::string &eid_value,
                         long counter_value, const std::string &resource_id)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    // One outstanding package per order: a re-polled order is rebuilt with a
    // fresh eimTransactionId, so drop any earlier row for the same resource.
    {
        Stmt del("DELETE FROM pending_package WHERE resourceId=?1");
        del.bind(1, resource_id);
        del.step();
    }
    Stmt stmt("INSERT OR REPLACE INTO pending_package "
              "(eimTransactionId, eidValue, counterValue, resourceId, createdAt) "
              "VALUES (?1, ?2, ?3, ?4, ?5)");
    stmt.bind(1, eim_transaction_id)
        .bind(2, eid_value)
        .bind(3, counter_value)
        .bind(4, resource_id)
        .bind(5, static_cast<long>(time(nullptr)));
    stmt.step();
}

std::optional<PendingPackage> pending_package_find(const std::string &eim_transaction_id)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT eidValue, counterValue, resourceId FROM pending_package "
              "WHERE eimTransactionId=?1");
    stmt.bind(1, eim_transaction_id);
    if (!stmt.step())
        return std::nullopt;
    PendingPackage entry;
    entry.eid_value = stmt.column_text(0);
    entry.counter_value = stmt.column_long(1);
    entry.resource_id = stmt.column_text(2);
    return entry;
}

void pending_package_remove(const std::string &eim_transaction_id)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("DELETE FROM pending_package WHERE eimTransactionId=?1");
    stmt.bind(1, eim_transaction_id);
    stmt.step();
}

bool rest_append_outcome(const std::string &resource_id, const Json &entries)
{
    // Used for late results (e.g. the rollback follow-up EuiccPackageResult,
    // SGP.32 3.3.2/5.9.16, which arrives with the same counterValue and an
    // incremented seqNumber after the order already finished).
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT outcome FROM rest WHERE resourceId=?1");
    stmt.bind(1, resource_id);
    if (!stmt.step())
        return false;
    Json outcome = parse_json_or(stmt.column_text(0), Json::array());
    if (!outcome.is_array())
        outcome = Json::array({outcome});
    if (entries.is_array()) {
        for (const Json &entry : entries)
            outcome.push_back(entry);
    } else {
        outcome.push_back(entries);
    }
    Stmt upd("UPDATE rest SET outcome=?1, timestamp=?2 WHERE resourceId=?3");
    upd.bind(1, outcome.dump()).bind(2, static_cast<long>(time(nullptr))).bind(3, resource_id);
    upd.step();
    return sqlite3_changes(g_db) == 1;
}

void trace_add(const std::string &direction, const std::string &pid, const std::string &kind,
               const Bytes &der)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    // Associate the row with the connection's current work item when one
    // exists (per-order message timeline).
    std::string resource_id, eid_value;
    {
        Stmt work("SELECT resourceId, eidValue FROM work WHERE pid=?1");
        work.bind(1, pid);
        if (work.step()) {
            resource_id = work.column_text(0);
            eid_value = work.column_text(1);
        }
    }
    {
        Stmt stmt("INSERT INTO trace (ts, direction, pid, eidValue, resourceId, kind, der) "
                  "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)");
        stmt.bind(1, now_seconds()).bind(2, direction).bind(3, pid).bind(4, eid_value)
            .bind(5, resource_id).bind(6, kind);
        sqlite3_bind_blob(stmt.get(), 7, der.data(), static_cast<int>(der.size()),
                          SQLITE_TRANSIENT);
        stmt.step();
    }
    // Bound the table (config trace_keep newest rows survive).
    Stmt prune("DELETE FROM trace WHERE id <= (SELECT MAX(id) FROM trace) - ?1");
    prune.bind(1, config().trace_keep);
    prune.step();
    events::publish(direction, Json{{"pid", pid},
                                    {"kind", kind},
                                    {"der", binary_to_hex(der)}});
}

Json trace_query(const std::string &resource_id, const std::string &eid_value, long since_id)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    std::string sql = "SELECT id, ts, direction, pid, eidValue, resourceId, kind, der "
                      "FROM trace WHERE id > ?1";
    if (!resource_id.empty())
        sql += " AND resourceId = ?2";
    else if (!eid_value.empty())
        sql += " AND eidValue = ?2";
    sql += " ORDER BY id";
    Stmt stmt(sql);
    stmt.bind(1, since_id);
    if (!resource_id.empty())
        stmt.bind(2, resource_id);
    else if (!eid_value.empty())
        stmt.bind(2, eid_value);
    Json out = Json::array();
    while (stmt.step()) {
        const void *blob = sqlite3_column_blob(stmt.get(), 7);
        int len = sqlite3_column_bytes(stmt.get(), 7);
        Bytes der(static_cast<const uint8_t *>(blob), static_cast<const uint8_t *>(blob) + len);
        out.push_back(Json{{"id", stmt.column_long(0)},
                           {"ts", stmt.column_long(1)},
                           {"direction", stmt.column_text(2)},
                           {"pid", stmt.column_text(3)},
                           {"eidValue", stmt.column_text(4)},
                           {"resourceId", stmt.column_text(5)},
                           {"kind", stmt.column_text(6)},
                           {"der", binary_to_hex(der)}});
    }
    return out;
}

bool has_pending_order(const std::string &eid_value, const std::string &facility)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT 1 FROM rest WHERE eidValue=?1 AND facility=?2 AND "
              "status IN ('new','work')");
    stmt.bind(1, eid_value).bind(2, facility);
    return stmt.step();
}

bool device_known(const std::string &eid_value)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT 1 FROM device WHERE eidValue=?1");
    stmt.bind(1, eid_value);
    return stmt.step();
}

bool device_touch(const std::string &eid_value, const std::string &event,
                  const std::string &rplmn_hex)
{
    events::publish("deviceSeen", Json{{"eidValue", eid_value}, {"event", event}});
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    long now = now_seconds();
    bool created = false;
    {
        Stmt check("SELECT eidValue FROM device WHERE eidValue=?1");
        check.bind(1, eid_value);
        if (!check.step()) {
            Stmt ins("INSERT INTO device (eidValue, firstSeen, lastSeen, lastEvent) "
                     "VALUES (?1, ?2, ?2, ?3)");
            ins.bind(1, eid_value).bind(2, now).bind(3, event);
            ins.step();
            LOG_NOTICE("Device: first connection of unknown eUICC, eID=", eid_value);
            created = true;
        }
    }
    if (!created) {
        if (rplmn_hex.empty()) {
            Stmt upd("UPDATE device SET lastSeen=?1, lastEvent=?2 WHERE eidValue=?3");
            upd.bind(1, now).bind(2, event).bind(3, eid_value);
            upd.step();
        } else {
            Stmt upd("UPDATE device SET lastSeen=?1, lastEvent=?2, rplmn=?3 WHERE eidValue=?4");
            upd.bind(1, now).bind(2, event).bind(3, rplmn_hex).bind(4, eid_value);
            upd.step();
        }
    } else if (!rplmn_hex.empty()) {
        Stmt upd("UPDATE device SET rplmn=?1 WHERE eidValue=?2");
        upd.bind(1, rplmn_hex).bind(2, eid_value);
        upd.step();
    }
    return created;
}

bool device_update_info(const std::string &eid_value, const Json &patch)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Json info = Json::object();
    {
        Stmt stmt("SELECT info FROM device WHERE eidValue=?1");
        stmt.bind(1, eid_value);
        if (!stmt.step())
            return false;
        info = parse_json_or(stmt.column_text(0), Json::object());
    }
    if (!info.is_object())
        info = Json::object();
    for (auto it = patch.begin(); it != patch.end(); ++it)
        info[it.key()] = it.value();
    Stmt upd("UPDATE device SET info=?1 WHERE eidValue=?2");
    upd.bind(1, info.dump()).bind(2, eid_value);
    upd.step();
    LOG_INFO("Device: updating card data, eID=", eid_value, ", patch=", patch.dump());
    return true;
}

bool device_set_profiles(const std::string &eid_value, const Json &profiles)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt upd("UPDATE device SET profiles=?1 WHERE eidValue=?2");
    upd.bind(1, profiles.dump()).bind(2, eid_value);
    upd.step();
    if (sqlite3_changes(g_db) != 1)
        return false;
    LOG_INFO("Device: updating installed profiles, eID=", eid_value);
    return true;
}

bool device_set_label(const std::string &eid_value, const std::string &label)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt upd("UPDATE device SET label=?1 WHERE eidValue=?2");
    upd.bind(1, label).bind(2, eid_value);
    upd.step();
    return sqlite3_changes(g_db) == 1;
}

bool device_set_last_audit(const std::string &eid_value, const Json &last_audit)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt upd("UPDATE device SET lastAudit=?1 WHERE eidValue=?2");
    upd.bind(1, last_audit.dump()).bind(2, eid_value);
    upd.step();
    return sqlite3_changes(g_db) == 1;
}

static DeviceRow device_from_stmt(Stmt &stmt)
{
    DeviceRow row;
    row.eid_value = stmt.column_text(0);
    row.label = stmt.column_text(1);
    row.first_seen = stmt.column_long(2);
    row.last_seen = stmt.column_long(3);
    row.last_event = stmt.column_text(4);
    row.rplmn = stmt.column_text(5);
    row.info = parse_json_or(stmt.column_text(6), Json::object());
    row.profiles = parse_json_or(stmt.column_text(7), Json::array());
    row.last_audit = parse_json_or(stmt.column_text(8), Json());
    return row;
}

std::optional<DeviceRow> device_get(const std::string &eid_value)
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    Stmt stmt("SELECT eidValue, label, firstSeen, lastSeen, lastEvent, rplmn, info, profiles, "
              "lastAudit FROM device WHERE eidValue=?1");
    stmt.bind(1, eid_value);
    if (!stmt.step())
        return std::nullopt;
    return device_from_stmt(stmt);
}

std::vector<DeviceRow> device_list()
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    std::vector<DeviceRow> out;
    Stmt stmt("SELECT eidValue, label, firstSeen, lastSeen, lastEvent, rplmn, info, profiles, "
              "lastAudit FROM device ORDER BY lastSeen DESC");
    while (stmt.step())
        out.push_back(device_from_stmt(stmt));
    return out;
}

void cleanup()
{
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    mark_stuck(config().rest_timeout_stuck);
    mark_noshow(config().rest_timeout_noshow);
    delete_expired(config().rest_timeout_expired);
}

void euicc_setparam()
{
    // An eUICC procedure in the context of this module has nothing to do
    // with any of the procedures specified in GSMA SGP.22 or SGP.32. Here an
    // eUICC procedure is a virtual procedure where parameters in the euicc
    // table are set.
    std::lock_guard<std::recursive_mutex> lock(g_mutex);
    struct Pending {
        std::string resource_id;
        std::string eid_value;
        Json order;
    };
    std::vector<Pending> pending;
    {
        Stmt stmt("SELECT resourceId, eidValue, orderJson FROM rest WHERE status='new' AND "
                  "facility='euicc'");
        while (stmt.step())
            pending.push_back({stmt.column_text(0), stmt.column_text(1),
                               parse_json_or(stmt.column_text(2), Json())});
    }
    for (const Pending &entry : pending) {
        euicc_create_if_not_exist(entry.eid_value);
        if (entry.order.is_object() && entry.order.contains("euicc") &&
            entry.order["euicc"].is_array()) {
            Json outcome = Json::array();
            for (const Json &param : entry.order["euicc"])
                outcome.push_back(handle_euicc_param(entry.eid_value, param));
            rest_set_status(entry.resource_id, "done", outcome, "");
        } else {
            rest_set_status(entry.resource_id, "done",
                            Json::array({Json{{"procedureError", "badOrder"}}}), "");
        }
    }
}

} // namespace db
} // namespace eim
