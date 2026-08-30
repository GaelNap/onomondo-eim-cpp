// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Operator ASN.1 channel: one DER EimOperatorRequest per POST /op/asn1,
// answered with the EimOperatorResponse alternative of the same tag (see
// asn1/EimOperatorDefinitions.asn). This is the operator surface that
// replaces the JSON REST API - order payloads are the SGP.32 v1.2 types
// verbatim, results are raw protocol DER; no JSON travels on this wire.

#pragma once

namespace httplib {
class Server;
}

namespace eim {
namespace op {

// Register the /op/asn1 route on the given (REST) server.
void setup_routes(httplib::Server &server);

} // namespace op
} // namespace eim
