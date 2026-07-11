// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Schema driven interpretation of DER encoded ESipa messages. The schema is
// derived from the GSMA SGP.32 v1.2 ASN.1 definitions
// (asn1/sgp.32-1.2-Final_IPAe_configuration.asn) and is used to render raw
// result data received from the eSIM in a human readable form on the web UI.

#pragma once

#include <nlohmann/json.hpp>

#include "utils.hpp"

namespace eim {
namespace asn1_interp {

using Json = nlohmann::json;

// Interpret a DER encoded EsipaMessageFromIpaToEim (the raw data the eIM
// received from the eSIM/IPAd). Returns an annotated tree:
//
//   { "name": "provideEimPackageResult", "type": "ProvideEimPackageResult",
//     "tag": "BF50", "length": 123, "children": [ ... ] }
//
// Leaf nodes carry "value" (decoded integer/string/hex) and, where the
// schema defines named values or bits, a "meaning". Data objects that are
// not part of the schema are still dumped as raw TLV nodes with
// name "unknown". Never throws: on malformed input a node with an "error"
// member is returned.
Json interpret_esipa_message(const Bytes &der);

// Interpret a raw hex string (convenience wrapper; accepts the debuginfo
// content stored in the rest table).
Json interpret_esipa_message_hex(const std::string &hex);

} // namespace asn1_interp
} // namespace eim
