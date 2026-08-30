// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "test_common.hpp"

#include "esipa_tags.hpp"
#include "tlv.hpp"

using namespace eim;

static void test_parse_encode_roundtrip()
{
    // GetEimPackageRequest ::= [79] SEQUENCE { eidValue '5A' } as it would
    // arrive on the wire: BF4F 12 5A 10 <16 bytes eid>
    Bytes eid = hex_to_binary("89882119900000000000000000000005");
    Tlv request = Tlv::make(tag::GetEimPackageRequest,
                            std::vector<Tlv>{Tlv::make(tag::APP_ICCID, eid)});
    Bytes encoded = request.encode();
    CHECK_EQ(binary_to_hex(encoded), "BF4F125A1089882119900000000000000000000005");

    Tlv parsed = Tlv::parse_all(encoded);
    CHECK_EQ(parsed.tag, tag::GetEimPackageRequest);
    CHECK(parsed.constructed());
    Tlv eid_tlv = parsed.get(tag::APP_ICCID);
    CHECK_EQ(binary_to_hex(eid_tlv.value), "89882119900000000000000000000005");
    CHECK(!eid_tlv.constructed());
}

static void test_long_length()
{
    // 200 byte value forces the long length form (81 C8)
    Bytes value(200, 0xAB);
    Tlv tlv = Tlv::make(tag::OCTET_STRING, value);
    Bytes encoded = tlv.encode();
    CHECK_EQ(encoded[0], 0x04);
    CHECK_EQ(encoded[1], 0x81);
    CHECK_EQ(encoded[2], 200);
    Tlv parsed = Tlv::parse_all(encoded);
    CHECK_EQ(parsed.value.size(), static_cast<size_t>(200));

    Bytes big(300, 0xCD);
    Tlv tlv2 = Tlv::make(tag::OCTET_STRING, big);
    Bytes encoded2 = tlv2.encode();
    CHECK_EQ(encoded2[1], 0x82);
    CHECK_EQ(Tlv::parse_all(encoded2).value.size(), static_cast<size_t>(300));
}

static void test_multibyte_tags()
{
    // 5F37 (APPLICATION 55, primitive) and 9F70 (context 112, primitive)
    Tlv sig = Tlv::make(tag::APP_SIGNATURE, hex_to_binary("0102"));
    CHECK_EQ(binary_to_hex(sig.encode()), "5F37020102");
    Tlv state = Tlv::make_integer(tag::ProfileState, 1);
    CHECK_EQ(binary_to_hex(state.encode()), "9F700101");
    CHECK_EQ(Tlv::parse_all(state.encode()).tag, tag::ProfileState);
}

static void test_integers()
{
    CHECK_EQ(binary_to_hex(Tlv::make_integer(tag::INTEGER, 0).encode()), "020100");
    CHECK_EQ(binary_to_hex(Tlv::make_integer(tag::INTEGER, 127).encode()), "02017F");
    CHECK_EQ(binary_to_hex(Tlv::make_integer(tag::INTEGER, 128).encode()), "02020080");
    CHECK_EQ(binary_to_hex(Tlv::make_integer(tag::INTEGER, -1).encode()), "0201FF");
    CHECK_EQ(binary_to_hex(Tlv::make_integer(tag::INTEGER, 256).encode()), "02020100");
    CHECK_EQ(Tlv::parse_all(hex_to_binary("0201FF")).as_integer(), -1);
    CHECK_EQ(Tlv::parse_all(hex_to_binary("02020080")).as_integer(), 128);
}

static void test_oid()
{
    // 1.2.840.10045.2.1 (id-ecPublicKey) -> 06 07 2A 86 48 CE 3D 02 01
    Tlv oid = Tlv::make_oid(tag::OID, "1.2.840.10045.2.1");
    CHECK_EQ(binary_to_hex(oid.encode()), "06072A8648CE3D0201");
}

static void test_bitstring()
{
    // BIT STRING '00000101'B with 0 unused bits: bits 5 and 7 set
    Tlv bits(tag::BIT_STRING, hex_to_binary("0005"));
    CHECK(!bits.bitstring_bit(0));
    CHECK(bits.bitstring_bit(5));
    CHECK(!bits.bitstring_bit(6));
    CHECK(bits.bitstring_bit(7));
    CHECK(!bits.bitstring_bit(20));
}

static void test_malformed()
{
    bool threw = false;
    try {
        Tlv::parse_all(hex_to_binary("BF4F10"));
    } catch (const std::exception &) {
        threw = true;
    }
    CHECK(threw);

    threw = false;
    try {
        // trailing garbage
        Tlv::parse_all(hex_to_binary("0101FF00"));
    } catch (const std::exception &) {
        threw = true;
    }
    CHECK(threw);
}


static void test_hostile_lengths()
{
    // A hostile 8-byte length near SIZE_MAX must be rejected, not wrap the
    // offset+len overflow check and read out of bounds.
    Bytes hostile = hex_to_binary("0488FFFFFFFFFFFFFFFF");
    bool threw = false;
    try {
        Tlv::parse_all(hostile);
    } catch (const std::exception &) {
        threw = true;
    }
    CHECK(threw);

    // Length-of-length longer than size_t is rejected.
    Bytes lenlen = hex_to_binary("04890101010101010101FF");
    threw = false;
    try {
        Tlv::parse_all(lenlen);
    } catch (const std::exception &) {
        threw = true;
    }
    CHECK(threw);

    // Truncated value is rejected.
    Bytes truncated = hex_to_binary("040401");
    threw = false;
    try {
        Tlv::parse_all(truncated);
    } catch (const std::exception &) {
        threw = true;
    }
    CHECK(threw);
}

static void test_ber_non_minimal_raw_encoding()
{
    // Legal BER, not DER: '04 81 03 AABBCC' uses the long length form for a
    // 3-byte value. parse() accepts it, encode() re-writes minimal DER, and
    // raw_encoding() preserves the received bytes - the difference is what
    // signature verification must be careful about.
    Bytes ber = hex_to_binary("048103AABBCC");
    Tlv parsed = Tlv::parse_all(ber);
    CHECK_EQ(binary_to_hex(parsed.value), "AABBCC");
    CHECK_EQ(binary_to_hex(parsed.encode()), "0403AABBCC");         // DER
    CHECK_EQ(binary_to_hex(parsed.raw_encoding()), "048103AABBCC"); // as received

    // A locally built TLV has no raw bytes; raw_encoding() falls back to DER.
    Tlv built = Tlv::make(tag::OCTET_STRING, hex_to_binary("AABBCC"));
    CHECK_EQ(binary_to_hex(built.raw_encoding()), "0403AABBCC");

    // Children parsed out of a constructed value keep their raw slices too.
    Bytes outer = hex_to_binary("3006048103AABBCC");
    Tlv seq = Tlv::parse_all(outer);
    CHECK_EQ(binary_to_hex(seq.children()[0].raw_encoding()), "048103AABBCC");
}

int main()
{
    test_parse_encode_roundtrip();
    test_hostile_lengths();
    test_ber_non_minimal_raw_encoding();
    test_long_length();
    test_multibyte_tags();
    test_integers();
    test_oid();
    test_bitstring();
    test_malformed();
    return test_result("test_tlv");
}
