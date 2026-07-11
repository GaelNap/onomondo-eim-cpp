// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "test_common.hpp"

#include "utils.hpp"

using namespace eim;

int main()
{
    // hex conversion
    CHECK_EQ(binary_to_hex(Bytes{0x01, 0xAB, 0xFF}), "01ABFF");
    CHECK_EQ(binary_to_hex(hex_to_binary("01abff")), "01ABFF");
    CHECK_EQ(binary_to_hex(hex_to_binary("")), "");
    bool threw = false;
    try {
        hex_to_binary("0G");
    } catch (const std::exception &) {
        threw = true;
    }
    CHECK(threw);

    // integer_to_bytes
    CHECK_EQ(binary_to_hex(integer_to_bytes(0)), "00");
    CHECK_EQ(binary_to_hex(integer_to_bytes(255)), "FF");
    CHECK_EQ(binary_to_hex(integer_to_bytes(256)), "0100");
    CHECK_EQ(binary_to_hex(integer_to_bytes(65536)), "010000");

    // lpad_binary
    CHECK_EQ(binary_to_hex(lpad_binary(Bytes{0x01}, 0x00, 4)), "00000001");
    CHECK_EQ(binary_to_hex(lpad_binary(Bytes{1, 2, 3, 4, 5}, 0x00, 4)), "0102030405");

    // base64
    CHECK_EQ(base64_encode(Bytes{}), "");
    CHECK_EQ(base64_encode(Bytes{'f', 'o', 'o'}), "Zm9v");
    CHECK_EQ(base64_encode(Bytes{'f', 'o'}), "Zm8=");
    CHECK_EQ(base64_encode(Bytes{'f'}), "Zg==");
    CHECK_EQ(binary_to_hex(base64_decode("Zm9vYg==")), "666F6F62");
    CHECK_EQ(binary_to_hex(base64_decode(base64_encode(hex_to_binary("00FF10203040")))),
             "00FF10203040");

    // uuid
    std::string uuid = uuid_v4();
    CHECK_EQ(uuid.size(), static_cast<size_t>(36));
    CHECK_EQ(uuid[8], '-');
    CHECK_EQ(uuid[13], '-');
    CHECK_EQ(uuid[14], '4');
    CHECK(uuid != uuid_v4());

    // random_bytes
    CHECK_EQ(random_bytes(16).size(), static_cast<size_t>(16));
    CHECK(random_bytes(16) != random_bytes(16));

    return test_result("test_utils");
}
