// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// Generation of the eIM configuration data (replaces eim_cfg.erl).

#pragma once

#include <string>

namespace eim {

enum class EimConfigStyle {
    Request, // formatted as AddInitialEimRequest
    Single,  // formatted as EimConfigurationData only
};

// Generate the eIM configuration data as an uppercase hex string. Throws
// std::runtime_error when the eIM certificate cannot be processed.
std::string gen_eim_configuration_data(EimConfigStyle style);

} // namespace eim
