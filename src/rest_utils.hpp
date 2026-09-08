// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Conversion between REST API JSON orders and the ASN.1 (TLV) data objects
// exchanged on the ESipa interface, and between ESipa results and the JSON
// outcomes reported on the REST API (replaces esipa_rest_utils.erl).

#pragma once

#include <optional>
#include <string>

#include <nlohmann/json.hpp>

#include "tlv.hpp"

namespace eim {
namespace rest_utils {

using Json = nlohmann::json;

// Generate an EuiccPackageSigned (SEQUENCE TLV) from a PSMO order.
// Returns std::nullopt when the order is malformed.
std::optional<Tlv> psmo_order_to_euiccPackageSigned(const Json &order, const Bytes &eid_value,
                                                    const Bytes &transaction_id);

// Generate an EuiccPackageSigned (SEQUENCE TLV) from an eCO order.
std::optional<Tlv> eco_order_to_euiccPackageSigned(const Json &order, const Bytes &eid_value,
                                                   const Bytes &transaction_id);

// Generate an IpaEuiccDataRequest ('BF52' TLV) from an eDR order.
std::optional<Tlv> edr_order_to_ipaEuiccDataRequest(const Json &order);

// Generate an IpaConfigRequestSigned (SEQUENCE TLV) from an ipaconfig order
// (custom IPAe applet configuration, see the IpaConfigRequest definition in
// asn1/sgp.32-1.2-Final_IPAe_configuration.asn).
std::optional<Tlv> ipaconfig_order_to_ipaConfigRequestSigned(const Json &order,
                                                             const Bytes &eid_value,
                                                             const Bytes &transaction_id);

// Extract the eimTransactionId (hex) from an IpaConfigResult ('EA' TLV).
// Returns an empty string when not present.
std::string transactionId_from_ipaConfigResult(const Tlv &ipa_config_result);

// Generate a JSON outcome from an IpaConfigResult ('EA' TLV).
Json ipaConfigResult_to_outcome(const Tlv &ipa_config_result);

// Generate a JSON outcome from an EuiccPackageResultDataSigned (SEQUENCE TLV).
Json euiccPackageResultDataSigned_to_outcome(const Tlv &data_signed);

// Generate a JSON outcome from a ProfileInstallationResult ('BF37' TLV).
Json profileInstallationResult_to_outcome(const Tlv &profile_installation_result);

// Generate a JSON outcome from a CancelSessionResponse; ok tells whether the
// IPAd reported cancelSessionResponseOk.
Json cancelSessionResponse_to_outcome(bool ok);

// Generate a JSON outcome from an IpaEuiccDataResponse alternative (the TLV
// inside the 'BF52' wrapper: ipaEuiccData [A0] or ipaEuiccDataError [81]).
Json ipaEuiccDataResponse_to_outcome(const Tlv &response_alt);

// Map a named INTEGER value to its symbolic name (mirrors the Erlang asn1ct
// behaviour of decoding named INTEGERs to atoms). Returns a JSON string for
// known values and a JSON number for unknown ones.
Json named_integer(int64_t value, const std::initializer_list<std::pair<int64_t, const char *>> &names);

// Symbolic name for an EuiccPackageErrorCode.
Json euicc_package_error_code(int64_t value);

// Symbolic name for an eimPackageError (ProvideEimPackageResult).
Json eim_package_error(int64_t value);

// Classify an order (its status and outcome list) into the operator
// channel's ResultClass: pending(0), success(1), partialSuccess(2),
// failure(3), procedureError(4), timeout(5), aborted(6).
int64_t result_class(const std::string &status, const Json &outcome);

} // namespace rest_utils
} // namespace eim
