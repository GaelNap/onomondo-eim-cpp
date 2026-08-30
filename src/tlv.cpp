// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "tlv.hpp"

#include <stdexcept>

namespace eim {

// Return the encoded tag bytes for a tag value stored in "encoded" form
// (e.g. 0xBF39 -> {0xBF, 0x39}).
static Bytes tag_bytes(uint32_t tag)
{
    Bytes out;
    if (tag > 0xffffff)
        out.push_back(static_cast<uint8_t>(tag >> 24));
    if (tag > 0xffff)
        out.push_back(static_cast<uint8_t>((tag >> 16) & 0xff));
    if (tag > 0xff)
        out.push_back(static_cast<uint8_t>((tag >> 8) & 0xff));
    out.push_back(static_cast<uint8_t>(tag & 0xff));
    return out;
}

bool Tlv::constructed() const
{
    Bytes tb = tag_bytes(tag);
    return (tb[0] & 0x20) != 0;
}

Bytes Tlv::encode() const
{
    Bytes out = tag_bytes(tag);
    size_t len = value.size();
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else {
        Bytes lenbytes = integer_to_bytes(len);
        out.push_back(static_cast<uint8_t>(0x80 | lenbytes.size()));
        out.insert(out.end(), lenbytes.begin(), lenbytes.end());
    }
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

Tlv Tlv::parse(const Bytes &data, size_t &offset)
{
    const size_t start = offset;
    if (offset >= data.size())
        throw std::runtime_error("TLV parse: no data");

    // Tag (support multi byte tags up to 4 bytes)
    uint32_t tag = data[offset];
    size_t taglen = 1;
    if ((data[offset] & 0x1f) == 0x1f) {
        // high tag number form
        do {
            if (offset + taglen >= data.size())
                throw std::runtime_error("TLV parse: truncated tag");
            tag = (tag << 8) | data[offset + taglen];
            taglen++;
            if (taglen > 4)
                throw std::runtime_error("TLV parse: tag too long");
        } while (data[offset + taglen - 1] & 0x80);
    }
    offset += taglen;

    // Length
    if (offset >= data.size())
        throw std::runtime_error("TLV parse: truncated length");
    size_t len = data[offset];
    offset++;
    if (len == 0x80)
        throw std::runtime_error("TLV parse: indefinite length not supported");
    if (len > 0x80) {
        size_t lenlen = len & 0x7f;
        if (lenlen > sizeof(size_t) || lenlen > data.size() - offset)
            throw std::runtime_error("TLV parse: invalid length of length");
        len = 0;
        for (size_t i = 0; i < lenlen; i++)
            len = (len << 8) | data[offset + i];
        offset += lenlen;
    }

    // NB: compare against the remaining bytes instead of "offset + len >
    // data.size()" - a hostile 8-byte length near SIZE_MAX would make the
    // addition wrap around and bypass the check.
    if (len > data.size() - offset)
        throw std::runtime_error("TLV parse: truncated value");

    Tlv tlv;
    tlv.tag = tag;
    tlv.value.assign(data.begin() + offset, data.begin() + offset + len);
    offset += len;
    // Keep the original encoding: the input is parsed BER-leniently, but
    // encode() always produces DER. For a non-minimally-encoded length the
    // two differ, and anything that verifies a signature over these bytes
    // must use raw_encoding(), never a re-encode.
    tlv.raw.assign(data.begin() + start, data.begin() + offset);
    return tlv;
}

Tlv Tlv::parse_all(const Bytes &data)
{
    size_t offset = 0;
    Tlv tlv = parse(data, offset);
    if (offset != data.size())
        throw std::runtime_error("TLV parse: excess data after TLV");
    return tlv;
}

std::vector<Tlv> Tlv::children() const
{
    std::vector<Tlv> out;
    size_t offset = 0;
    while (offset < value.size())
        out.push_back(parse(value, offset));
    return out;
}

std::optional<Tlv> Tlv::find(uint32_t child_tag) const
{
    for (const Tlv &child : children()) {
        if (child.tag == child_tag)
            return child;
    }
    return std::nullopt;
}

Tlv Tlv::get(uint32_t child_tag) const
{
    std::optional<Tlv> child = find(child_tag);
    if (!child)
        throw std::runtime_error("TLV: missing mandatory child " + binary_to_hex(tag_bytes(child_tag)));
    return *child;
}

Tlv Tlv::make(uint32_t tag, const std::vector<Tlv> &children)
{
    return Tlv(tag, encode_tlvs(children));
}

Tlv Tlv::make(uint32_t tag, const Bytes &content)
{
    return Tlv(tag, content);
}

Tlv Tlv::make_string(uint32_t tag, const std::string &content)
{
    return Tlv(tag, Bytes(content.begin(), content.end()));
}

Tlv Tlv::make_integer(uint32_t tag, int64_t value)
{
    // two's complement, minimal number of octets
    Bytes content;
    bool more = true;
    while (more) {
        content.insert(content.begin(), static_cast<uint8_t>(value & 0xff));
        int64_t rest = value >> 8;
        uint8_t msb = content[0] & 0x80;
        more = !((rest == 0 && !msb) || (rest == -1 && msb));
        value = rest;
    }
    return Tlv(tag, content);
}

Tlv Tlv::make_null(uint32_t tag)
{
    return Tlv(tag, Bytes{});
}

Tlv Tlv::make_oid(uint32_t tag, const std::string &dotted)
{
    std::vector<uint64_t> arcs;
    size_t pos = 0;
    while (pos < dotted.size()) {
        size_t next = dotted.find('.', pos);
        if (next == std::string::npos)
            next = dotted.size();
        arcs.push_back(std::stoull(dotted.substr(pos, next - pos)));
        pos = next + 1;
    }
    if (arcs.size() < 2)
        throw std::runtime_error("invalid OBJECT IDENTIFIER: " + dotted);
    Bytes content;
    auto push_base128 = [&content](uint64_t v) {
        Bytes tmp;
        tmp.insert(tmp.begin(), static_cast<uint8_t>(v & 0x7f));
        v >>= 7;
        while (v) {
            tmp.insert(tmp.begin(), static_cast<uint8_t>(0x80 | (v & 0x7f)));
            v >>= 7;
        }
        content.insert(content.end(), tmp.begin(), tmp.end());
    };
    push_base128(arcs[0] * 40 + arcs[1]);
    for (size_t i = 2; i < arcs.size(); i++)
        push_base128(arcs[i]);
    return Tlv(tag, content);
}

int64_t Tlv::as_integer() const
{
    if (value.empty() || value.size() > 8)
        throw std::runtime_error("TLV: cannot interpret content as integer");
    int64_t out = (value[0] & 0x80) ? -1 : 0;
    for (uint8_t b : value)
        out = (out << 8) | b;
    return out;
}

std::string Tlv::as_string() const
{
    return std::string(value.begin(), value.end());
}

bool Tlv::bitstring_bit(unsigned bit) const
{
    if (value.empty())
        return false;
    // first content octet is the number of unused bits in the last octet
    size_t byte_idx = 1 + bit / 8;
    if (byte_idx >= value.size())
        return false;
    return (value[byte_idx] & (0x80 >> (bit % 8))) != 0;
}

Bytes encode_tlvs(const std::vector<Tlv> &tlvs)
{
    Bytes out;
    for (const Tlv &tlv : tlvs) {
        Bytes enc = tlv.encode();
        out.insert(out.end(), enc.begin(), enc.end());
    }
    return out;
}

} // namespace eim
