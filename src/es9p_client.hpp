// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Implementation of the SGP.22 ES9+ Interface Client (replaces
// es9p_client.erl). Only the JSON binding of the ES9+ HTTP interface is
// used (see GSMA SGP.22, section 6.5).
//
// The philosophy here is to pass through the DER encoded data objects that
// arrive on the ESipa interface: the JSON binding of ES9+ transports the
// very same DER objects in base64, so no transcoding is necessary.

#pragma once

#include <optional>
#include <string>

#include "utils.hpp"

namespace eim {
namespace es9p {

// GSMA SGP.22, section 6.5.2.6: ES9+.InitiateAuthentication
struct InitiateAuthenticationOk {
    Bytes transaction_id;            // raw bytes (JSON carries hex)
    Bytes server_signed1_tlv;        // DER TLV of ServerSigned1 (SEQUENCE)
    Bytes server_signature1;         // signature content octets
    Bytes euicc_ci_pkid_to_be_used;  // octet string content
    Bytes server_certificate_tlv;    // DER TLV of Certificate (SEQUENCE)
};
std::optional<InitiateAuthenticationOk>
initiate_authentication(const std::string &base_url, const Bytes &euicc_challenge,
                        const std::string &smdp_address, const Bytes &euicc_info1_tlv,
                        const std::string &pid);

// GSMA SGP.22, section 6.5.2.8: ES9+.AuthenticateClient
struct AuthenticateClientOk {
    Bytes transaction_id;
    Bytes profile_metadata_tlv; // DER TLV of StoreMetadataRequest ('BF25')
    Bytes smdp_signed2_tlv;     // DER TLV of SmdpSigned2 (SEQUENCE)
    Bytes smdp_signature2;      // signature content octets
    Bytes smdp_certificate_tlv; // DER TLV of Certificate (SEQUENCE)
};
std::optional<AuthenticateClientOk>
authenticate_client(const std::string &base_url, const Bytes &transaction_id,
                    const Bytes &authenticate_server_response_tlv, const std::string &pid);

// GSMA SGP.22, section 6.5.2.7: ES9+.GetBoundProfilePackage
struct GetBoundProfilePackageOk {
    Bytes transaction_id;
    Bytes bound_profile_package_tlv; // DER TLV of BoundProfilePackage ('BF36')
};
std::optional<GetBoundProfilePackageOk>
get_bound_profile_package(const std::string &base_url, const Bytes &transaction_id,
                          const Bytes &prepare_download_response_tlv, const std::string &pid);

// GSMA SGP.22, section 6.5.2.10: ES9+.CancelSession. Returns true on
// Executed-Success.
bool cancel_session(const std::string &base_url, const Bytes &transaction_id,
                    const Bytes &cancel_session_response_tlv, const std::string &pid);

// GSMA SGP.22, section 6.5.2.9: ES9+.HandleNotification. There is no
// response data defined for this function; returns true when the SM-DP+
// acknowledged the notification.
bool handle_notification(const std::string &base_url, const Bytes &pending_notification_tlv,
                         const std::string &pid);

} // namespace es9p
} // namespace eim
