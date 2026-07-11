// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace eim {

using Bytes = std::vector<uint8_t>;

// Converts a binary into a printable hex-string (uppercase).
std::string binary_to_hex(const Bytes &data);

// Converts a printable hex-string to a binary. Throws std::runtime_error on
// malformed input (odd length, non-hex characters).
Bytes hex_to_binary(const std::string &hexstr);

// Convert an integer into its big-endian byte representation (minimal length,
// at least one byte).
Bytes integer_to_bytes(uint64_t value);

// Pad a binary from the left with the specified padding byte up to the given
// length.
Bytes lpad_binary(const Bytes &data, uint8_t padding, size_t length);

// Base64 encoding/decoding (standard alphabet, with padding).
std::string base64_encode(const Bytes &data);
Bytes base64_decode(const std::string &encoded);

// Generate a random version 4 UUID string, e.g.
// "8a901bd9-f203-4eae-bcba-12dee32f4444".
std::string uuid_v4();

// Generate n cryptographically random bytes.
Bytes random_bytes(size_t n);

// Read a whole file into a string. Throws std::runtime_error when the file
// cannot be read.
std::string read_file(const std::string &path);

} // namespace eim
