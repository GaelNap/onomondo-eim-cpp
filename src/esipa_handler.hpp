// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// ESipa ASN.1 function handler (replaces esipa_asn1_handler.erl,
// esipa_asn1_handler_utils.erl and esipa_asn1_codec.erl).

#pragma once

#include <stdexcept>
#include <string>

#include "tlv.hpp"

namespace eim {
namespace esipa {

struct HandlerResult {
    // Set when the request type is unsupported: the HTTP layer answers with
    // status 400.
    bool unsupported = false;
    // Encoded EsipaMessageFromEimToIpa. May be empty: some ESipa functions
    // (handleNotificationEsipa) have no response data.
    Bytes response;
    // SGP.22 v2.7 6.3 (via SGP.32 6.1): the Notification MEP SHALL be
    // answered with HTTP 204 No Content and an empty body.
    bool no_content = false;
};

// Internal error while handling a request; the HTTP layer turns this into a
// 500 response and finishes a potentially pending work item.
class HandlerError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// tagLists of the two card initialization orders queued for an unknown
// eUICC (also the steps of an audit order, see audit.hpp): the eUICC data
// request collecting euiccInfo2, ipaCapabilities, deviceInfo and the
// certificates, and the listProfileInfo PSMO collecting the profiles.
extern const char *const CARD_INIT_EDR_TAGLIST;
extern const char *const CARD_INIT_PROFILE_TAGLIST;

// Handle a decoded EsipaMessageFromIpaToEim. "pid" identifies the client
// connection (it takes the role of the Erlang process id as work item key).
// Throws HandlerError (or std::runtime_error for malformed input) on
// failure.
HandlerResult handle_asn1(const std::string &pid, const Tlv &request);

} // namespace esipa
} // namespace eim
