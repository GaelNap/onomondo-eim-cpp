// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Cryptographic helpers (replaces crypto_utils.erl), based on OpenSSL.

#pragma once

#include <optional>
#include <string>

#include "tlv.hpp"
#include "utils.hpp"

namespace eim {
namespace crypto {

// Convert an ECDSA signature from DER encoded format to plain format (r||s,
// each 32 bytes, see also BSI TR03111 5.2.1).
Bytes der_to_plain(const Bytes &der_signature);

// Convert an ECDSA signature from plain format to DER encoded format.
Bytes plain_to_der(const Bytes &plain_signature);

// Sign an encoded EuiccPackageSigned with the configured eIM key. The
// signature covers the concatenation of the encoded EuiccPackageSigned and
// the BER-TLV encoded associationToken of the eUICC (see also GSMA SGP.32,
// section 2.11.2.1). Returns the signature in plain format. Throws
// std::runtime_error on failure.
Bytes sign_euiccPackageSigned(const Bytes &euicc_package_signed_der, const std::string &eid_hex);

// Verify the signature of an EuiccPackageResult (euiccPackageResultSigned or
// euiccPackageErrorSigned alternative, given as the TLV of the chosen
// alternative). Returns true when the signature is valid (or when no check
// is applicable, e.g. consumer eUICCs and unsigned errors).
bool verify_euiccPackageResultSigned(const Tlv &euicc_package_result_alt,
                                     const std::string &eid_hex);

// Store the eUICC public key extracted from the eUICC certificate contained
// in an AuthenticateResponseOk, unless a public key is already stored. The
// certificate chain (root CI -> EUM -> eUICC) is verified first. Both
// certificates are passed as raw DER (SEQUENCE tag).
bool store_euicc_pubkey(const Bytes &eum_cert_der, const Bytes &euicc_cert_der,
                        const std::string &eid_hex);

// Extract the raw DER encoded SubjectPublicKeyInfo from a PEM certificate
// file, verifying that the certificate uses one of the allowed curves
// (prime256v1 or brainpoolP256r1). Throws std::runtime_error otherwise.
Bytes spki_from_pem_cert_file(const std::string &path);

// BER-TLV encode the association token IE ('84' tag).
Bytes enc_association_token(long association_token);

} // namespace crypto
} // namespace eim
