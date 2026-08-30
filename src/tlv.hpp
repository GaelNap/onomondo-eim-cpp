// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Generic BER/DER TLV codec. This replaces the Erlang asn1ct generated
// codecs. The SGP.32 / SGP.22 messages handled by the eIM are worked on as
// TLV trees; the tag constants and the mapping of ASN.1 definitions to
// concrete tags are collected in esipa_tags.hpp.

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "utils.hpp"

namespace eim {

// A single BER/DER TLV data object. The tag is stored in its encoded form,
// e.g. 0xBF39 for [57] (constructed, context), 0x80 for [0] (primitive,
// context), 0x30 for SEQUENCE, 0x5F37 for [APPLICATION 55].
//
// "value" always holds the complete (encoded) content octets of the data
// object. For constructed data objects the children can be parsed from the
// value on demand. Since DER encoding is canonical, re-encoding a parsed
// TLV always reproduces the original input.
class Tlv {
public:
    Tlv() = default;
    Tlv(uint32_t tag, Bytes value) : tag(tag), value(std::move(value)) {}

    uint32_t tag = 0;
    Bytes value;
    // Original encoding (tag + length + value) as received from the wire.
    // Empty for TLVs built via the make_*() constructors. parse() reads
    // BER-leniently while encode() writes DER, so for legal-BER-but-not-DER
    // input the two differ - signature verification MUST use raw_encoding().
    Bytes raw;

    bool constructed() const;

    // Encode this TLV (tag + length + value).
    Bytes encode() const;

    // The received bytes when this TLV was parsed from the wire, or a DER
    // re-encode for TLVs that were built locally.
    Bytes raw_encoding() const { return raw.empty() ? encode() : raw; }

    // Parse a single TLV from data at the given offset. Advances offset past
    // the parsed TLV. Throws std::runtime_error on malformed input.
    static Tlv parse(const Bytes &data, size_t &offset);

    // Parse a single TLV that is expected to cover the whole input.
    static Tlv parse_all(const Bytes &data);

    // Parse the value of this (constructed) TLV into child TLVs.
    std::vector<Tlv> children() const;

    // Find the first child with the given tag. Returns std::nullopt when not
    // present.
    std::optional<Tlv> find(uint32_t child_tag) const;

    // Like find(), but throws std::runtime_error when the child is missing.
    Tlv get(uint32_t child_tag) const;

    // -- constructors for building messages --

    // Constructed TLV from child TLVs.
    static Tlv make(uint32_t tag, const std::vector<Tlv> &children);
    // Primitive TLV from raw content bytes.
    static Tlv make(uint32_t tag, const Bytes &content);
    // Primitive TLV holding a UTF8String/octet content given as std::string.
    static Tlv make_string(uint32_t tag, const std::string &content);
    // INTEGER content (two's complement, minimal length) with a custom tag.
    static Tlv make_integer(uint32_t tag, int64_t value);
    // NULL content with a custom tag.
    static Tlv make_null(uint32_t tag);
    // OBJECT IDENTIFIER content from dotted string notation (e.g. "1.2.840").
    static Tlv make_oid(uint32_t tag, const std::string &dotted);

    // -- content interpretation helpers --

    // Interpret the content octets as a two's complement INTEGER.
    int64_t as_integer() const;
    // Interpret the content octets as a string.
    std::string as_string() const;
    // Interpret the content as a BIT STRING and test whether the named bit
    // (bit 0 = MSB of the first content octet, X.680 style) is set.
    bool bitstring_bit(unsigned bit) const;
};

// Encode a list of TLVs back to back (e.g. the content of a SEQUENCE).
Bytes encode_tlvs(const std::vector<Tlv> &tlvs);

} // namespace eim
