// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "utils.hpp"

#include <fstream>
#include <sstream>
#include <stdexcept>

#include <openssl/rand.h>

namespace eim {

static const char HEXDIGITS[] = "0123456789ABCDEF";

std::string binary_to_hex(const Bytes &data)
{
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(HEXDIGITS[b >> 4]);
        out.push_back(HEXDIGITS[b & 0x0f]);
    }
    return out;
}

static int hex_digit_to_int(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c |= 0x20;
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    throw std::runtime_error("invalid hex digit");
}

Bytes hex_to_binary(const std::string &hexstr)
{
    if (hexstr.size() % 2 != 0)
        throw std::runtime_error("hex string with odd number of digits");
    Bytes out;
    out.reserve(hexstr.size() / 2);
    for (size_t i = 0; i < hexstr.size(); i += 2)
        out.push_back(static_cast<uint8_t>(hex_digit_to_int(hexstr[i]) * 16 +
                                           hex_digit_to_int(hexstr[i + 1])));
    return out;
}

Bytes integer_to_bytes(uint64_t value)
{
    Bytes out;
    do {
        out.insert(out.begin(), static_cast<uint8_t>(value & 0xff));
        value >>= 8;
    } while (value != 0);
    return out;
}

Bytes lpad_binary(const Bytes &data, uint8_t padding, size_t length)
{
    if (data.size() >= length)
        return data;
    Bytes out(length - data.size(), padding);
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

static const char B64ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const Bytes &data)
{
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < data.size()) {
        uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out.push_back(B64ALPHABET[(n >> 18) & 63]);
        out.push_back(B64ALPHABET[(n >> 12) & 63]);
        out.push_back(B64ALPHABET[(n >> 6) & 63]);
        out.push_back(B64ALPHABET[n & 63]);
        i += 3;
    }
    if (i + 1 == data.size()) {
        uint32_t n = data[i] << 16;
        out.push_back(B64ALPHABET[(n >> 18) & 63]);
        out.push_back(B64ALPHABET[(n >> 12) & 63]);
        out.append("==");
    } else if (i + 2 == data.size()) {
        uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
        out.push_back(B64ALPHABET[(n >> 18) & 63]);
        out.push_back(B64ALPHABET[(n >> 12) & 63]);
        out.push_back(B64ALPHABET[(n >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

static int b64_value(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

Bytes base64_decode(const std::string &encoded)
{
    Bytes out;
    uint32_t buf = 0;
    int bits = 0;
    for (char c : encoded) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ')
            continue;
        int v = b64_value(c);
        if (v < 0)
            throw std::runtime_error("invalid base64 character");
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xff));
        }
    }
    return out;
}

Bytes random_bytes(size_t n)
{
    Bytes out(n);
    if (RAND_bytes(out.data(), static_cast<int>(n)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return out;
}

std::string uuid_v4()
{
    Bytes b = random_bytes(16);
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant 10
    static const char *hex = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (size_t i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out.push_back('-');
        out.push_back(hex[b[i] >> 4]);
        out.push_back(hex[b[i] & 0x0f]);
    }
    return out;
}

std::string read_file(const std::string &path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        throw std::runtime_error("cannot read file: " + path);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace eim
