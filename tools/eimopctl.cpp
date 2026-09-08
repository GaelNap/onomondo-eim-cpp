// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// eimopctl: command-line client for the eIM operator ASN.1 channel
// (POST /op/asn1, see asn1/EimOperatorDefinitions.asn). No JSON travels on
// this wire - orders are submitted as SGP.32 v1.2 DER payloads and results
// come back as protocol DER.

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include <httplib.h>

#include "esipa_tags.hpp"
#include "tlv.hpp"

using namespace eim;

namespace {

const char *const CONTENT_TYPE_OP = "application/x-onomondo-eimop-asn1";

void usage()
{
    std::cerr <<
        "usage: eimopctl [-s host:port] <command> [args]\n"
        "\n"
        "commands:\n"
        "  list-orders [FACILITY]          list orders (psmo|eco|edr|download|...)\n"
        "  get-order RESOURCE_ID           show one order (incl. result class)\n"
        "  create-order FACILITY EID DER   create an order; DER is the SGP.32\n"
        "                                  payload as hex, or @file (binary DER)\n"
        "  delete-order RESOURCE_ID        delete an order\n"
        "  list-devices                    list known devices\n"
        "  get-device EID                  show one device\n"
        "  set-label EID LABEL             set a device label\n"
        "  audit EID [card-data|profiles]  audit a device: re-run the card\n"
        "                                  initialization (both steps by default)\n"
        "                                  and report the discrepancies\n"
        "  info                            eIM identity + provisioning DER blobs\n"
        "  poll [SINCE_ID [WAIT_MS]]       long-poll the live event stream\n"
        "  watch                           poll forever, printing events\n"
        "  trace [RESOURCE_ID]             protocol trace (all, or one order)\n"
        "\n"
        "default server: 127.0.0.1:8080 (override with -s or EIMOP_SERVER)\n";
}

std::string result_class_name(int64_t result_class)
{
    switch (result_class) {
    case 0: return "pending";
    case 1: return "success";
    case 2: return "partialSuccess";
    case 3: return "failure";
    case 4: return "procedureError";
    case 5: return "timeout";
    case 6: return "aborted";
    default: return "unknown(" + std::to_string(result_class) + ")";
    }
}

std::string fmt_time(int64_t ts)
{
    char buf[32];
    time_t t = static_cast<time_t>(ts);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return buf;
}

// One transaction: send the request alternative, expect the same-tag
// response alternative back.
Tlv transact(httplib::Client &client, const Tlv &request)
{
    Bytes encoded = request.encode();
    httplib::Result res = client.Post("/op/asn1", std::string(encoded.begin(), encoded.end()),
                                      CONTENT_TYPE_OP);
    if (!res)
        throw std::runtime_error("cannot reach the eIM operator endpoint");
    if (res->status != 200)
        throw std::runtime_error("HTTP " + std::to_string(res->status) + ": " + res->body);
    Bytes body(res->body.begin(), res->body.end());
    Tlv response = Tlv::parse_all(body);
    if (response.tag != request.tag)
        throw std::runtime_error("response alternative does not match the request");
    return response;
}

const char *audit_kind_name(int64_t kind)
{
    switch (kind) {
    case 0: return "unchanged";
    case 1: return "CHANGED";
    case 2: return "ADDED";
    case 3: return "REMOVED";
    default: return "?";
    }
}

// Print an AuditReport (auditReport [8] of an OrderRecord / lastAudit [9]
// of a DeviceRecord).
void print_audit_report(const Tlv &report, const char *indent)
{
    std::string status = report.find(tag::CTX_2) ? report.find(tag::CTX_2)->as_string() : "?";
    int64_t discrepancies = report.find(tag::CTX_3) ? report.find(tag::CTX_3)->as_integer() : 0;
    int64_t checked = report.find(tag::CTX_4) ? report.find(tag::CTX_4)->as_integer() : 0;
    printf("%saudit: %s, %lld discrepancies in %lld fields", indent, status.c_str(),
           static_cast<long long>(discrepancies), static_cast<long long>(checked));
    if (std::optional<Tlv> started = report.find(tag::CTX_0))
        printf(", started %s", fmt_time(started->as_integer()).c_str());
    if (std::optional<Tlv> finished = report.find(tag::CTX_1))
        printf(", finished %s", fmt_time(finished->as_integer()).c_str());
    printf("\n");
    if (std::optional<Tlv> steps = report.find(tag::CTX_C5)) {
        for (const Tlv &step : steps->children()) {
            std::string rc = step.find(tag::CTX_3)
                                 ? result_class_name(step.find(tag::CTX_3)->as_integer())
                                 : "-";
            printf("%s  step %-5s %-36s  %-6s  %s\n", indent,
                   step.find(tag::CTX_0)->as_string().c_str(),
                   step.find(tag::CTX_1)->as_string().c_str(),
                   step.find(tag::CTX_2)->as_string().c_str(), rc.c_str());
        }
    }
    if (std::optional<Tlv> entries = report.find(tag::CTX_C6)) {
        for (const Tlv &entry : entries->children()) {
            int64_t kind = entry.find(tag::CTX_1) ? entry.find(tag::CTX_1)->as_integer() : 0;
            if (kind == 0)
                continue; // unchanged fields are not listed
            std::string before = entry.find(tag::CTX_2) ? entry.find(tag::CTX_2)->as_string() : "-";
            std::string after = entry.find(tag::CTX_3) ? entry.find(tag::CTX_3)->as_string() : "-";
            printf("%s  %-9s %-40s  %s  ->  %s\n", indent, audit_kind_name(kind),
                   entry.find(tag::CTX_0)->as_string().c_str(), before.c_str(), after.c_str());
        }
    }
}

void print_order(const Tlv &record, bool full)
{
    std::string resource_id = record.find(tag::CTX_0)->as_string();
    std::string facility = record.find(tag::CTX_1)->as_string();
    std::string eid = binary_to_hex(record.find(tag::CTX_2)->value);
    std::string status = record.find(tag::CTX_3)->as_string();
    int64_t ts = record.find(tag::CTX_4)->as_integer();
    std::string result_class = "-";
    if (std::optional<Tlv> summary = record.find(tag::CTX_C7))
        if (std::optional<Tlv> rc = summary->find(tag::CTX_0))
            result_class = result_class_name(rc->as_integer());
    printf("%-36s  %-8s  %-6s  %-14s  %s  %s\n", resource_id.c_str(), facility.c_str(),
           status.c_str(), result_class.c_str(), fmt_time(ts).c_str(), eid.c_str());
    if (!full)
        return;
    if (std::optional<Tlv> der = record.find(tag::CTX_5))
        printf("  order DER:  %s\n", binary_to_hex(der->value).c_str());
    if (std::optional<Tlv> der = record.find(tag::CTX_6))
        printf("  result DER: %s\n", binary_to_hex(der->value).c_str());
    if (std::optional<Tlv> report = record.find(tag::CTX_C8))
        print_audit_report(*report, "  ");
}

void print_device(const Tlv &record)
{
    std::string eid = binary_to_hex(record.find(tag::CTX_0)->value);
    std::string label = record.find(tag::CTX_1) ? record.find(tag::CTX_1)->as_string() : "";
    int64_t last_seen = record.find(tag::CTX_3)->as_integer();
    std::string last_event =
        record.find(tag::CTX_4) ? record.find(tag::CTX_4)->as_string() : "";
    std::string rplmn =
        record.find(tag::CTX_5) ? binary_to_hex(record.find(tag::CTX_5)->value) : "";
    printf("%s  last %s  %-16s  rPLMN %-6s  %s\n", eid.c_str(),
           fmt_time(last_seen).c_str(), last_event.c_str(),
           rplmn.empty() ? "-" : rplmn.c_str(), label.c_str());
    if (std::optional<Tlv> last_audit = record.find(tag::CTX_C9)) {
        if (std::optional<Tlv> report = last_audit->find(tag::CTX_C1)) {
            printf("  last audit %s\n", last_audit->find(tag::CTX_0)->as_string().c_str());
            print_audit_report(*report, "  ");
        }
    }
}

void print_event(const Tlv &event)
{
    int64_t id = event.find(tag::CTX_0)->as_integer();
    int64_t ts = event.find(tag::CTX_1)->as_integer();
    std::string kind = event.find(tag::CTX_2)->as_string();
    std::ostringstream line;
    line << "#" << id << "  " << fmt_time(ts) << "  " << kind;
    auto append = [&](uint32_t t, const char *label) {
        if (std::optional<Tlv> field = event.find(t))
            line << "  " << label << "=" << field->as_string();
    };
    append(tag::CTX_3, "order");
    append(tag::CTX_4, "facility");
    append(tag::CTX_5, "eid");
    append(tag::CTX_6, "status");
    append(tag::CTX_7, "msg");
    if (std::optional<Tlv> der = event.find(tag::CTX_8))
        line << "  der=" << binary_to_hex(der->value);
    printf("%s\n", line.str().c_str());
}

Bytes payload_from_arg(const std::string &arg)
{
    if (!arg.empty() && arg[0] == '@') {
        std::ifstream in(arg.substr(1), std::ios::binary);
        if (!in)
            throw std::runtime_error("cannot open " + arg.substr(1));
        std::ostringstream ss;
        ss << in.rdbuf();
        std::string data = ss.str();
        return Bytes(data.begin(), data.end());
    }
    return hex_to_binary(arg);
}

int64_t poll_once(httplib::Client &client, int64_t since_id, int64_t wait_ms)
{
    Tlv response = transact(
        client, Tlv::make(tag::CTX_C8,
                          std::vector<Tlv>{Tlv::make_integer(tag::CTX_0, since_id),
                                           Tlv::make_integer(tag::CTX_1, wait_ms)}));
    if (response.find(tag::CTX_1)->value == Bytes{0xFF})
        printf("(gap: events were missed, resync full state)\n");
    for (const Tlv &event : response.find(tag::CTX_C2)->children())
        print_event(event);
    return response.find(tag::CTX_0)->as_integer();
}

int run(int argc, char **argv)
{
    std::string server = "127.0.0.1:8080";
    if (const char *env = getenv("EIMOP_SERVER"))
        server = env;
    int arg = 1;
    if (arg < argc && strcmp(argv[arg], "-s") == 0) {
        if (arg + 1 >= argc) {
            usage();
            return 2;
        }
        server = argv[arg + 1];
        arg += 2;
    }
    if (arg >= argc) {
        usage();
        return 2;
    }
    std::string command = argv[arg++];
    std::vector<std::string> args(argv + arg, argv + argc);

    httplib::Client client("http://" + server);
    client.set_read_timeout(60, 0);

    if (command == "list-orders") {
        std::vector<Tlv> fields;
        if (!args.empty())
            fields.push_back(Tlv::make_string(tag::CTX_0, args[0]));
        Tlv response = transact(client, Tlv::make(tag::CTX_C0, fields));
        for (const Tlv &record : response.children())
            print_order(record, false);
    } else if (command == "get-order") {
        if (args.size() != 1) { usage(); return 2; }
        Tlv response = transact(
            client,
            Tlv::make(tag::CTX_C1, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, args[0])}));
        if (response.children().empty()) {
            printf("not found\n");
            return 1;
        }
        print_order(response.children()[0], true);
    } else if (command == "create-order") {
        if (args.size() != 3) { usage(); return 2; }
        Bytes payload_der = payload_from_arg(args[2]);
        Tlv payload = Tlv::parse_all(payload_der);
        Tlv response = transact(
            client, Tlv::make(tag::CTX_C2,
                              std::vector<Tlv>{Tlv::make_string(tag::CTX_0, args[0]),
                                               Tlv::make(tag::CTX_1, hex_to_binary(args[1])),
                                               payload}));
        if (std::optional<Tlv> error = response.find(tag::CTX_1)) {
            fprintf(stderr, "error: %s\n", error->as_string().c_str());
            return 1;
        }
        printf("%s\n", response.find(tag::CTX_0)->as_string().c_str());
    } else if (command == "delete-order") {
        if (args.size() != 1) { usage(); return 2; }
        Tlv response = transact(
            client,
            Tlv::make(tag::CTX_C3, std::vector<Tlv>{Tlv::make_string(tag::CTX_0, args[0])}));
        bool deleted = response.find(tag::BOOLEAN)->value == Bytes{0xFF};
        printf("%s\n", deleted ? "deleted" : "not found");
        return deleted ? 0 : 1;
    } else if (command == "list-devices") {
        Tlv response = transact(client, Tlv::make(tag::CTX_C4, std::vector<Tlv>{}));
        for (const Tlv &record : response.children())
            print_device(record);
    } else if (command == "get-device") {
        if (args.size() != 1) { usage(); return 2; }
        Tlv response = transact(
            client, Tlv::make(tag::CTX_C5, std::vector<Tlv>{Tlv::make(
                                               tag::CTX_0, hex_to_binary(args[0]))}));
        if (response.children().empty()) {
            printf("not found\n");
            return 1;
        }
        print_device(response.children()[0]);
    } else if (command == "set-label") {
        if (args.size() != 2) { usage(); return 2; }
        Tlv response = transact(
            client, Tlv::make(tag::CTX_C6,
                              std::vector<Tlv>{Tlv::make(tag::CTX_0, hex_to_binary(args[0])),
                                               Tlv::make_string(tag::CTX_1, args[1])}));
        printf("%s\n", response.find(tag::BOOLEAN)->value == Bytes{0xFF} ? "ok" : "not found");
    } else if (command == "audit") {
        if (args.empty() || args.size() > 2) { usage(); return 2; }
        // AuditRequest ::= SEQUENCE { cardData [0] BOOLEAN DEFAULT TRUE,
        //                             profiles [1] BOOLEAN DEFAULT TRUE }
        std::vector<Tlv> scope;
        if (args.size() == 2 && args[1] == "card-data")
            scope.push_back(Tlv::make(tag::CTX_1, Bytes{0x00}));
        else if (args.size() == 2 && args[1] == "profiles")
            scope.push_back(Tlv::make(tag::CTX_0, Bytes{0x00}));
        else if (args.size() == 2) { usage(); return 2; }
        Tlv response = transact(
            client, Tlv::make(tag::CTX_C2,
                              std::vector<Tlv>{Tlv::make_string(tag::CTX_0, "audit"),
                                               Tlv::make(tag::CTX_1, hex_to_binary(args[0])),
                                               Tlv::make(tag::SEQUENCE, scope)}));
        if (std::optional<Tlv> error = response.find(tag::CTX_1)) {
            fprintf(stderr, "error: %s\n", error->as_string().c_str());
            return 1;
        }
        printf("%s\n", response.find(tag::CTX_0)->as_string().c_str());
    } else if (command == "info") {
        Tlv response = transact(client, Tlv::make(tag::CTX_C7, std::vector<Tlv>{}));
        printf("eimId:      %s\n", response.find(tag::CTX_0)->as_string().c_str());
        printf("eimIdType:  %s\n", response.find(tag::CTX_1)->as_string().c_str());
        if (std::optional<Tlv> fqdn = response.find(tag::CTX_2))
            printf("eimFqdn:    %s\n", fqdn->as_string().c_str());
        printf("version:    %s\n", response.find(tag::CTX_3)->as_string().c_str());
        if (std::optional<Tlv> smdp = response.find(tag::CTX_6))
            printf("smdpDefault: %s\n", smdp->as_string().c_str());
        if (std::optional<Tlv> der = response.find(tag::CTX_4))
            printf("eimConfigurationData: %s\n", binary_to_hex(der->value).c_str());
        if (std::optional<Tlv> der = response.find(tag::CTX_5))
            printf("addInitialEimRequest: %s\n", binary_to_hex(der->value).c_str());
    } else if (command == "poll") {
        int64_t since = args.size() > 0 ? std::stoll(args[0]) : 0;
        int64_t wait = args.size() > 1 ? std::stoll(args[1]) : 25000;
        int64_t last = poll_once(client, since, wait);
        printf("(last event id: %lld)\n", static_cast<long long>(last));
    } else if (command == "watch") {
        int64_t since = 0;
        for (;;)
            since = poll_once(client, since, 25000);
    } else if (command == "trace") {
        std::vector<Tlv> fields;
        if (!args.empty())
            fields.push_back(Tlv::make_string(tag::CTX_0, args[0]));
        Tlv response = transact(client, Tlv::make(tag::CTX_C9, fields));
        for (const Tlv &record : response.children()) {
            int64_t ts = record.find(tag::CTX_1)->as_integer();
            std::string direction = record.find(tag::CTX_2)->as_string();
            std::string name = record.find(tag::CTX_3)->as_string();
            printf("%s  %-8s  %-32s  %s\n", fmt_time(ts).c_str(), direction.c_str(),
                   name.c_str(), binary_to_hex(record.find(tag::CTX_7)->value).c_str());
        }
    } else {
        usage();
        return 2;
    }
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    try {
        return run(argc, argv);
    } catch (const std::exception &e) {
        fprintf(stderr, "eimopctl: %s\n", e.what());
        return 1;
    }
}
