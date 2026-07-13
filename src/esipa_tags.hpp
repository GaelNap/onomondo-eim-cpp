// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// DER tag constants for the SGP.32 (ESipa) and SGP.22 (ES9+/RSP) messages
// handled by the eIM. The ASN.1 sources these tags are derived from live in
// asn1/SGP32Definitions.asn1 and asn1/RSPDefinitions.asn1 (both modules use
// AUTOMATIC TAGS). The naming convention is TAG_<Type>[_<field>].

#pragma once

#include <cstdint>

namespace eim {
namespace tag {

// universal tags
constexpr uint32_t BOOLEAN = 0x01;
constexpr uint32_t INTEGER = 0x02;
constexpr uint32_t BIT_STRING = 0x03;
constexpr uint32_t OCTET_STRING = 0x04;
constexpr uint32_t NUL = 0x05;
constexpr uint32_t OID = 0x06;
constexpr uint32_t UTF8STRING = 0x0C;
constexpr uint32_t SEQUENCE = 0x30;

// context tags (short hand)
constexpr uint32_t CTX_0 = 0x80; // [0] primitive
constexpr uint32_t CTX_1 = 0x81;
constexpr uint32_t CTX_2 = 0x82;
constexpr uint32_t CTX_3 = 0x83;
constexpr uint32_t CTX_4 = 0x84;
constexpr uint32_t CTX_5 = 0x85;
constexpr uint32_t CTX_6 = 0x86;
constexpr uint32_t CTX_7 = 0x87;
constexpr uint32_t CTX_8 = 0x88;
constexpr uint32_t CTX_9 = 0x89;
constexpr uint32_t CTX_10 = 0x8A;
constexpr uint32_t CTX_12 = 0x8C;
constexpr uint32_t CTX_C0 = 0xA0; // [0] constructed
constexpr uint32_t CTX_C1 = 0xA1;
constexpr uint32_t CTX_C2 = 0xA2;
constexpr uint32_t CTX_C3 = 0xA3;
constexpr uint32_t CTX_C4 = 0xA4;
constexpr uint32_t CTX_C5 = 0xA5;
constexpr uint32_t CTX_C6 = 0xA6;
constexpr uint32_t CTX_C7 = 0xA7;
constexpr uint32_t CTX_C8 = 0xA8;
constexpr uint32_t CTX_C9 = 0xA9;
constexpr uint32_t CTX_C10 = 0xAA;
constexpr uint32_t CTX_C11 = 0xAB;

// application tags used by SGP.22/SGP.32
constexpr uint32_t APP_ISDP_AID = 0x4F;   // [APPLICATION 15] isd-p AID
constexpr uint32_t APP_ICCID = 0x5A;      // [APPLICATION 26] Iccid / Octet16 eidValue
constexpr uint32_t APP_TAG_LIST = 0x5C;   // [APPLICATION 28] tagList
constexpr uint32_t APP_SIGNATURE = 0x5F37; // [APPLICATION 55] signature

// EsipaMessageFromIpaToEim / EsipaMessageFromEimToIpa alternatives
constexpr uint32_t InitiateAuthenticationRequestEsipa = 0xBF39;  // [57]
constexpr uint32_t InitiateAuthenticationResponseEsipa = 0xBF39; // [57]
constexpr uint32_t AuthenticateClientRequestEsipa = 0xBF3B;      // [59]
constexpr uint32_t AuthenticateClientResponseEsipa = 0xBF3B;     // [59]
constexpr uint32_t GetBoundProfilePackageRequestEsipa = 0xBF3A;  // [58]
constexpr uint32_t GetBoundProfilePackageResponseEsipa = 0xBF3A; // [58]
constexpr uint32_t CancelSessionRequestEsipa = 0xBF41;           // [65]
constexpr uint32_t CancelSessionResponseEsipa = 0xBF41;          // [65]
constexpr uint32_t HandleNotificationEsipa = 0xBF3D;             // [61]
constexpr uint32_t TransferEimPackageResponse = 0xBF4E;          // [78]
constexpr uint32_t GetEimPackageRequest = 0xBF4F;                // [79]
constexpr uint32_t GetEimPackageResponse = 0xBF4F;               // [79]
constexpr uint32_t ProvideEimPackageResult = 0xBF50;             // [80]
constexpr uint32_t ProvideEimPackageResultResponse = 0xBF50;     // [80]

// SGP.32 data objects
constexpr uint32_t EuiccPackageRequest = 0xBF51;      // [81]
constexpr uint32_t EuiccPackageResult = 0xBF51;       // [81]
constexpr uint32_t IpaEuiccDataRequest = 0xBF52;      // [82]
constexpr uint32_t IpaEuiccDataResponse = 0xBF52;     // [82]
constexpr uint32_t EimAcknowledgements = 0xBF53;      // [83]
constexpr uint32_t ProfileDownloadTriggerRequest = 0xBF54; // [84]
constexpr uint32_t ProfileDownloadTriggerResult = 0xBF54;  // [84]
constexpr uint32_t AddInitialEimRequest = 0xBF57;     // [87]

// custom data objects (IPAe applet configuration, see
// asn1/sgp.32-1.2-Final_IPAe_configuration.asn)
constexpr uint32_t IpaConfigRequest = 0xEA; // [PRIVATE 10]
constexpr uint32_t IpaConfigResult = 0xEA;  // [PRIVATE 10]

// SGP.22 data objects (also used within SGP.32 messages)
constexpr uint32_t EUICCInfo1 = 0xBF20;             // [32]
constexpr uint32_t PrepareDownloadResponse = 0xBF21; // [33]
constexpr uint32_t EUICCInfo2 = 0xBF22;             // [34]
constexpr uint32_t StoreMetadataRequest = 0xBF25;   // [37]
constexpr uint32_t ProfileInstallationResultData = 0xBF27; // [39]
constexpr uint32_t RetrieveNotificationsListResponse = 0xBF2B; // [43]
constexpr uint32_t ProfileInfoListRequest = 0xBF2D; // [45]
constexpr uint32_t ProfileInfoListResponse = 0xBF2D; // [45]
constexpr uint32_t NotificationMetadata = 0xBF2F;   // [47]
constexpr uint32_t BoundProfilePackage = 0xBF36;    // [54]
constexpr uint32_t ProfileInstallationResult = 0xBF37; // [55]
constexpr uint32_t AuthenticateServerResponse = 0xBF38; // [56]
constexpr uint32_t CancelSessionResponse = 0xBF41;  // [65]
constexpr uint32_t ProfileInfo = 0xE3;              // [PRIVATE 3]
constexpr uint32_t ProfileState = 0x9F70;           // [112]

} // namespace tag
} // namespace eim
