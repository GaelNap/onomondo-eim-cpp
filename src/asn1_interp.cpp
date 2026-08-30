// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// The schema tables below are hand derived from
// asn1/sgp.32-1.2-Final_IPAe_configuration.asn (GSMA SGP.32 v1.2). Each
// TypeSpec describes how to render one ASN.1 type; FieldSpec lists the
// SEQUENCE members or CHOICE alternatives with their DER tags.

#include "asn1_interp.hpp"

#include "tlv.hpp"

namespace eim {
namespace asn1_interp {

namespace {

enum class Kind {
    Sequence,
    Choice,     // when the type has its own tag the TLV is the wrapper around the alternative
    SequenceOf,
    Integer,    // plain or with named values ("meaning")
    Utf8String,
    OctetString,
    BitString,  // named bits
    Boolean,
    Null,
    Oid,
    Any, // opaque DER blob (e.g. X.509 Certificate, SGP.22 structures)
};

struct TypeSpec;

struct FieldSpec {
    uint32_t tag; // encoded DER tag; 0 = untagged CHOICE reference (match by alternative tags)
    const char *name;
    const TypeSpec *type;
};

struct NamedValue {
    int64_t value;
    const char *name;
};

struct TypeSpec {
    const char *name;
    Kind kind;
    const FieldSpec *fields = nullptr; // Sequence/Choice
    size_t nfields = 0;
    const TypeSpec *elem = nullptr; // SequenceOf
    const NamedValue *values = nullptr; // Integer named values / BitString named bits
    size_t nvalues = 0;
};

#define FIELDS(arr) arr, sizeof(arr) / sizeof((arr)[0])
#define VALUES(arr) nullptr, 0, nullptr, arr, sizeof(arr) / sizeof((arr)[0])

// -- primitive helper types --

const TypeSpec T_Integer{"INTEGER", Kind::Integer};
const TypeSpec T_Utf8{"UTF8String", Kind::Utf8String};
const TypeSpec T_Octet{"OCTET STRING", Kind::OctetString};
const TypeSpec T_Null{"NULL", Kind::Null};
const TypeSpec T_Bool{"BOOLEAN", Kind::Boolean};
const TypeSpec T_Oid{"OBJECT IDENTIFIER", Kind::Oid};
const TypeSpec T_TransactionId{"TransactionId", Kind::OctetString};
const TypeSpec T_Certificate{"Certificate", Kind::Any};
const TypeSpec T_Any{"ANY", Kind::Any};

// -- named INTEGER types (section 2.11.2.1 of SGP.32 v1.2) --

const NamedValue V_EnableProfileResult[] = {
    {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInDisabledState"},
    {3, "disallowedByPolicy"}, {5, "catBusy"}, {20, "rollbackNotAvailable"},
    {127, "undefinedError"}};
const TypeSpec T_EnableProfileResult{"EnableProfileResult", Kind::Integer,
                                     VALUES(V_EnableProfileResult)};

const NamedValue V_DisableProfileResult[] = {
    {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInEnabledState"},
    {3, "disallowedByPolicy"}, {5, "catBusy"}, {127, "undefinedError"}};
const TypeSpec T_DisableProfileResult{"DisableProfileResult", Kind::Integer,
                                      VALUES(V_DisableProfileResult)};

const NamedValue V_DeleteProfileResult[] = {
    {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "profileNotInDisabledState"},
    {3, "disallowedByPolicy"}, {20, "rollbackNotAvailable"}, {21, "returnFallbackProfile"},
    {127, "undefinedError"}};
const TypeSpec T_DeleteProfileResult{"DeleteProfileResult", Kind::Integer,
                                     VALUES(V_DeleteProfileResult)};

const NamedValue V_ConfigureImmediateEnableResult[] = {
    {0, "ok"}, {1, "insufficientMemory"}, {7, "commandError"}, {127, "undefinedError"}};
const TypeSpec T_ConfigureImmediateEnableResult{"ConfigureImmediateEnableResult", Kind::Integer,
                                                VALUES(V_ConfigureImmediateEnableResult)};

const NamedValue V_AddEimResultCode[] = {
    {0, "ok"}, {1, "insufficientMemory"}, {2, "associatedEimAlreadyExists"}, {3, "ciPKUnknown"},
    {5, "invalidAssociationToken"}, {6, "counterValueOutOfRange"}, {7, "commandError"},
    {127, "undefinedError"}};
const TypeSpec T_AddEimResultCode{"AddEimResultCode", Kind::Integer, VALUES(V_AddEimResultCode)};

const NamedValue V_DeleteEimResult[] = {
    {0, "ok"}, {1, "eimNotFound"}, {2, "lastEimDeleted"}, {7, "commandError"},
    {127, "undefinedError"}};
const TypeSpec T_DeleteEimResult{"DeleteEimResult", Kind::Integer, VALUES(V_DeleteEimResult)};

const NamedValue V_UpdateEimResult[] = {
    {0, "ok"}, {1, "eimNotFound"}, {3, "ciPKUnknown"}, {6, "counterValueOutOfRange"},
    {7, "commandError"}, {127, "undefinedError"}};
const TypeSpec T_UpdateEimResult{"UpdateEimResult", Kind::Integer, VALUES(V_UpdateEimResult)};

const NamedValue V_ListEimError[] = {{127, "undefinedError"}};
const TypeSpec T_ListEimError{"ListEimError", Kind::Integer, VALUES(V_ListEimError)};

const NamedValue V_RollbackProfileResult[] = {{0, "ok"}, {127, "undefinedError"}};
const TypeSpec T_RollbackProfileResult{"RollbackProfileResult", Kind::Integer,
                                       VALUES(V_RollbackProfileResult)};

const NamedValue V_SetFallbackAttributeResult[] = {
    {0, "ok"}, {1, "iccidOrAidNotFound"}, {2, "fallbackNotAllowed"},
    {3, "fallbackProfileEnabled"}, {127, "undefinedError"}};
const TypeSpec T_SetFallbackAttributeResult{"SetFallbackAttributeResult", Kind::Integer,
                                            VALUES(V_SetFallbackAttributeResult)};

const NamedValue V_UnsetFallbackAttributeResult[] = {
    {0, "ok"}, {2, "noFallbackAttribute"}, {3, "fallbackProfileEnabled"}, {7, "commandError"},
    {127, "undefinedError"}};
const TypeSpec T_UnsetFallbackAttributeResult{"UnsetFallbackAttributeResult", Kind::Integer,
                                              VALUES(V_UnsetFallbackAttributeResult)};

const NamedValue V_ProcessingTerminated[] = {
    {1, "resultSizeOverflow"}, {2, "unknownOrDamagedCommand"}, {3, "interruption"},
    {127, "undefinedError"}};
const TypeSpec T_ProcessingTerminated{"ProcessingTerminated", Kind::Integer,
                                      VALUES(V_ProcessingTerminated)};

const NamedValue V_SetDefaultDpAddressResult[] = {{0, "ok"}, {127, "undefinedError"}};
const TypeSpec T_SetDefaultDpAddressResultCode{"SetDefaultDpAddressResult", Kind::Integer,
                                               VALUES(V_SetDefaultDpAddressResult)};

const NamedValue V_EuiccPackageErrorCode[] = {
    {3, "invalidEid"}, {4, "replayError"}, {6, "counterValueOutOfRange"}, {15, "sizeOverflow"},
    {104, "ecallActive"}, {127, "undefinedError"}};
const TypeSpec T_EuiccPackageErrorCode{"EuiccPackageErrorCode", Kind::Integer,
                                       VALUES(V_EuiccPackageErrorCode)};

const NamedValue V_ProfileInfoListError[] = {
    {1, "incorrectInputValues"}, {11, "profileChangeOngoing"}, {127, "undefinedError"}};
const TypeSpec T_ProfileInfoListError{"ProfileInfoListError", Kind::Integer,
                                      VALUES(V_ProfileInfoListError)};

const NamedValue V_IpaEuiccDataErrorCode[] = {
    {1, "incorrectTagList"}, {5, "euiccCiPKIdNotFound"}, {104, "ecallActive"},
    {127, "undefinedError"}};
const TypeSpec T_IpaEuiccDataErrorCode{"IpaEuiccDataErrorCode", Kind::Integer,
                                       VALUES(V_IpaEuiccDataErrorCode)};

const NamedValue V_EimPackageError[] = {
    {1, "invalidPackageFormat"}, {2, "unknownPackage"}, {127, "undefinedError"}};
const TypeSpec T_EimPackageError{"EimPackageError", Kind::Integer, VALUES(V_EimPackageError)};

const NamedValue V_EimIdType[] = {
    {1, "eimIdTypeOid"}, {2, "eimIdTypeFqdn"}, {3, "eimIdTypeProprietary"}};
const TypeSpec T_EimIdType{"EimIdType", Kind::Integer, VALUES(V_EimIdType)};

const NamedValue V_ProfileState[] = {{0, "disabled"}, {1, "enabled"}};
const TypeSpec T_ProfileState{"ProfileState", Kind::Integer, VALUES(V_ProfileState)};

const NamedValue V_IconType[] = {{0, "jpg"}, {1, "png"}};
const TypeSpec T_IconType{"IconType", Kind::Integer, VALUES(V_IconType)};

const NamedValue V_ProfileClass[] = {{0, "test"}, {1, "provisioning"}, {2, "operational"}};
const TypeSpec T_ProfileClass{"ProfileClass", Kind::Integer, VALUES(V_ProfileClass)};

const NamedValue V_BppCommandId[] = {
    {0, "initialiseSecureChannel"}, {1, "configureISDP"}, {2, "storeMetadata"},
    {3, "storeMetadata2"}, {4, "replaceSessionKeys"}, {5, "loadProfileElements"}};
const TypeSpec T_BppCommandId{"BppCommandId", Kind::Integer, VALUES(V_BppCommandId)};

const NamedValue V_ErrorReason[] = {
    {1, "incorrectInputValues"}, {2, "invalidSignature"}, {3, "invalidTransactionId"},
    {4, "unsupportedCrtValues"}, {5, "unsupportedRemoteOperationType"},
    {6, "unsupportedProfileClass"}, {7, "scp03tStructureError"}, {8, "scp03tSecurityError"},
    {9, "installFailedDueToIccidAlreadyExistsOnEuicc"},
    {10, "installFailedDueToInsufficientMemoryForProfile"},
    {11, "installFailedDueToInterruption"}, {12, "installFailedDueToPEProcessingError"},
    {13, "installFailedDueToDataMismatch"}, {14, "testProfileInstallFailedDueToInvalidNaaKey"},
    {15, "pprNotAllowed"}, {127, "installFailedDueToUnknownError"}};
const TypeSpec T_ErrorReason{"ErrorReason", Kind::Integer, VALUES(V_ErrorReason)};

const NamedValue V_CancelSessionResponseError[] = {
    {5, "invalidTransactionId"}, {127, "undefinedError"}};
const TypeSpec T_CancelSessionResponseError{"CancelSessionResponseError", Kind::Integer,
                                            VALUES(V_CancelSessionResponseError)};

const NamedValue V_NotificationsListResultError[] = {{127, "undefinedError"}};
const TypeSpec T_NotificationsListResultError{"NotificationsListResultError", Kind::Integer,
                                              VALUES(V_NotificationsListResultError)};

const NamedValue V_ProfileDownloadErrorReason[] = {{104, "ecallActive"}, {127, "undefinedError"}};
const TypeSpec T_ProfileDownloadErrorReason{"ProfileDownloadErrorReason", Kind::Integer,
                                            VALUES(V_ProfileDownloadErrorReason)};

// -- named BIT STRING types --

const NamedValue V_PprIds[] = {{0, "pprUpdateControl"}, {1, "ppr1"}, {2, "ppr2"}};
const TypeSpec T_PprIds{"PprIds", Kind::BitString, VALUES(V_PprIds)};

const NamedValue V_PprFlags[] = {{0, "consentRequired"}};
const TypeSpec T_PprFlags{"PprFlags", Kind::BitString, VALUES(V_PprFlags)};

const NamedValue V_NotificationEvent[] = {
    {0, "notificationInstall"}, {1, "notificationLocalEnable"}, {2, "notificationLocalDisable"},
    {3, "notificationLocalDelete"}, {4, "notificationRpmEnable"}, {5, "notificationRpmDisable"},
    {6, "notificationRpmDelete"}, {7, "loadRpmPackageResult"}};
const TypeSpec T_NotificationEvent{"NotificationEvent", Kind::BitString,
                                   VALUES(V_NotificationEvent)};

const NamedValue V_IpaFeatures[] = {
    {0, "directRspServerCommunication"}, {1, "indirectRspServerCommunication"},
    {2, "eimDownloadDataHandling"}, {3, "eimCtxParams1Generation"},
    {4, "eimProfileMetadataVerification"}, {5, "minimizeEsipaBytes"}};
const TypeSpec T_IpaFeatures{"IpaFeatures", Kind::BitString, VALUES(V_IpaFeatures)};

const NamedValue V_IpaSupportedProtocols[] = {
    {0, "ipaRetrieveHttps"}, {1, "ipaRetrieveCoaps"}, {2, "ipaInjectHttps"},
    {3, "ipaInjectCoaps"}, {4, "ipaProprietary"}};
const TypeSpec T_IpaSupportedProtocols{"IpaSupportedProtocols", Kind::BitString,
                                       VALUES(V_IpaSupportedProtocols)};

// -- SGP.22 style structures used inside the results --

const FieldSpec F_OperatorId[] = {
    {0x80, "mccMnc", &T_Octet},
    {0x81, "gid1", &T_Octet},
    {0x82, "gid2", &T_Octet},
};
const TypeSpec T_OperatorId{"OperatorId", Kind::Sequence, FIELDS(F_OperatorId)};
const TypeSpec T_OperatorIdList{"SEQUENCE OF OperatorId", Kind::SequenceOf, nullptr, 0,
                                &T_OperatorId};

const FieldSpec F_ProfilePolicyAuthorisationRule[] = {
    {0x80, "pprIds", &T_PprIds},
    {0xA1, "allowedOperators", &T_OperatorIdList},
    {0x82, "pprFlags", &T_PprFlags},
};
const TypeSpec T_ProfilePolicyAuthorisationRule{"ProfilePolicyAuthorisationRule", Kind::Sequence,
                                                FIELDS(F_ProfilePolicyAuthorisationRule)};
const TypeSpec T_RulesAuthorisationTable{"RulesAuthorisationTable", Kind::SequenceOf, nullptr, 0,
                                         &T_ProfilePolicyAuthorisationRule};

const FieldSpec F_ProfileInfo[] = {
    {0x5A, "iccid", &T_Octet},
    {0x4F, "isdpAid", &T_Octet},
    {0x9F70, "profileState", &T_ProfileState},
    {0x90, "profileNickname", &T_Utf8},
    {0x91, "serviceProviderName", &T_Utf8},
    {0x92, "profileName", &T_Utf8},
    {0x93, "iconType", &T_IconType},
    {0x94, "icon", &T_Octet},
    {0x95, "profileClass", &T_ProfileClass},
    {0xB6, "notificationConfigurationInfo", &T_Any},
    {0xB7, "profileOwner", &T_OperatorId},
    {0xB8, "dpProprietaryData", &T_Any},
    {0x99, "profilePolicyRules", &T_PprIds},
    {0xBF22, "serviceSpecificDataStoredInEuicc", &T_Any},
    {0x9F7B, "ecallIndication", &T_Bool},
    {0x9F26, "fallbackAttribute", &T_Bool},
    {0x9F67, "fallbackAllowed", &T_Bool},
};
const TypeSpec T_ProfileInfo{"ProfileInfo", Kind::Sequence, FIELDS(F_ProfileInfo)};
const TypeSpec T_ProfileInfoList{"SEQUENCE OF ProfileInfo", Kind::SequenceOf, nullptr, 0,
                                 &T_ProfileInfo};

const FieldSpec F_ProfileInfoListResponse[] = {
    {0xA0, "profileInfoListOk", &T_ProfileInfoList},
    {0x81, "profileInfoListError", &T_ProfileInfoListError},
};
const TypeSpec T_ProfileInfoListResponse{"ProfileInfoListResponse", Kind::Choice,
                                         FIELDS(F_ProfileInfoListResponse)};

// -- NotificationMetadata / PendingNotification (SGP.22) --

const FieldSpec F_NotificationMetadata[] = {
    {0x80, "seqNumber", &T_Integer},
    {0x81, "profileManagementOperation", &T_NotificationEvent},
    {0x0C, "notificationAddress", &T_Utf8},
    {0x5A, "iccid", &T_Octet},
};
const TypeSpec T_NotificationMetadata{"NotificationMetadata", Kind::Sequence,
                                      FIELDS(F_NotificationMetadata)};

const FieldSpec F_SuccessResult[] = {
    {0x4F, "aid", &T_Octet},
    {0x04, "simaResponse", &T_Octet},
};
const TypeSpec T_SuccessResult{"SuccessResult", Kind::Sequence, FIELDS(F_SuccessResult)};

const FieldSpec F_ErrorResult[] = {
    {0x80, "bppCommandId", &T_BppCommandId},
    {0x81, "errorReason", &T_ErrorReason},
    {0x82, "simaResponse", &T_Octet},
};
const TypeSpec T_ErrorResult{"ErrorResult", Kind::Sequence, FIELDS(F_ErrorResult)};

const FieldSpec F_FinalResult[] = {
    {0xA0, "successResult", &T_SuccessResult},
    {0xA1, "errorResult", &T_ErrorResult},
};
const TypeSpec T_FinalResult{"FinalResult", Kind::Choice, FIELDS(F_FinalResult)};

const FieldSpec F_ProfileInstallationResultData[] = {
    {0x80, "transactionId", &T_TransactionId},
    {0xBF2F, "notificationMetadata", &T_NotificationMetadata},
    {0x06, "smdpOid", &T_Oid},
    {0xA2, "finalResult", &T_FinalResult},
};
const TypeSpec T_ProfileInstallationResultData{"ProfileInstallationResultData", Kind::Sequence,
                                               FIELDS(F_ProfileInstallationResultData)};

const FieldSpec F_ProfileInstallationResult[] = {
    {0xBF27, "profileInstallationResultData", &T_ProfileInstallationResultData},
    {0x5F37, "euiccSignPIR", &T_Octet},
};
const TypeSpec T_ProfileInstallationResult{"ProfileInstallationResult", Kind::Sequence,
                                           FIELDS(F_ProfileInstallationResult)};

const FieldSpec F_OtherSignedNotification[] = {
    {0xBF2F, "tbsOtherNotification", &T_NotificationMetadata},
    {0x5F37, "euiccNotificationSignature", &T_Octet},
    {0x30, "euiccCertificate", &T_Certificate},
    {0x30, "eumCertificate", &T_Certificate},
};
const TypeSpec T_OtherSignedNotification{"OtherSignedNotification", Kind::Sequence,
                                         FIELDS(F_OtherSignedNotification)};

const FieldSpec F_PendingNotification[] = {
    {0xBF37, "profileInstallationResult", &T_ProfileInstallationResult},
    {0x30, "otherSignedNotification", &T_OtherSignedNotification},
    {0xA0, "compactProfileInstallationResult", &T_Any},
    {0xA1, "compactOtherSignedNotification", &T_Any},
};
const TypeSpec T_PendingNotification{"PendingNotification", Kind::Choice,
                                     FIELDS(F_PendingNotification)};
const TypeSpec T_PendingNotificationList{"PendingNotificationList", Kind::SequenceOf, nullptr, 0,
                                         &T_PendingNotification};

// -- EuiccPackageResult (SGP.32 v1.2, section 2.11.2.1) --

const FieldSpec F_SetDefaultDpAddressResponse[] = {
    {0x80, "setDefaultDpAddressResult", &T_SetDefaultDpAddressResultCode},
};
const TypeSpec T_SetDefaultDpAddressResponse{"SetDefaultDpAddressResponse", Kind::Sequence,
                                             FIELDS(F_SetDefaultDpAddressResponse)};

const FieldSpec F_AddEimResult[] = {
    {0x84, "associationToken", &T_Integer},
    {0x02, "addEimResultCode", &T_AddEimResultCode},
};
const TypeSpec T_AddEimResult{"AddEimResult", Kind::Choice, FIELDS(F_AddEimResult)};

const FieldSpec F_EimIdInfo[] = {
    {0x80, "eimId", &T_Utf8},
    {0x82, "eimIdType", &T_EimIdType},
};
const TypeSpec T_EimIdInfo{"EimIdInfo", Kind::Sequence, FIELDS(F_EimIdInfo)};
const TypeSpec T_EimIdInfoList{"SEQUENCE OF EimIdInfo", Kind::SequenceOf, nullptr, 0,
                               &T_EimIdInfo};

const FieldSpec F_ListEimResult[] = {
    {0xA0, "eimIdList", &T_EimIdInfoList},
    {0x81, "listEimError", &T_ListEimError},
};
const TypeSpec T_ListEimResult{"ListEimResult", Kind::Choice, FIELDS(F_ListEimResult)};

const FieldSpec F_EuiccResultData[] = {
    {0x83, "enableResult", &T_EnableProfileResult},
    {0x84, "disableResult", &T_DisableProfileResult},
    {0x85, "deleteResult", &T_DeleteProfileResult},
    {0xBF2D, "listProfileInfoResult", &T_ProfileInfoListResponse},
    {0xA6, "getRATResult", &T_RulesAuthorisationTable},
    {0x87, "configureImmediateEnableResult", &T_ConfigureImmediateEnableResult},
    {0xA8, "addEimResult", &T_AddEimResult},
    {0x89, "deleteEimResult", &T_DeleteEimResult},
    {0x8A, "updateEimResult", &T_UpdateEimResult},
    {0xAB, "listEimResult", &T_ListEimResult},
    {0x8C, "rollbackResult", &T_RollbackProfileResult},
    {0x8D, "setFallbackAttributeResult", &T_SetFallbackAttributeResult},
    {0x8E, "unsetFallbackAttributeResult", &T_UnsetFallbackAttributeResult},
    {0x02, "processingTerminated", &T_ProcessingTerminated},
    {0xBF65, "setDefaultDpAddressResult", &T_SetDefaultDpAddressResponse},
};
const TypeSpec T_EuiccResultData{"EuiccResultData", Kind::Choice, FIELDS(F_EuiccResultData)};
const TypeSpec T_EuiccResultList{"SEQUENCE OF EuiccResultData", Kind::SequenceOf, nullptr, 0,
                                 &T_EuiccResultData};

const FieldSpec F_EuiccPackageResultDataSigned[] = {
    {0x80, "eimId", &T_Utf8},
    {0x81, "counterValue", &T_Integer},
    {0x82, "eimTransactionId", &T_TransactionId},
    {0x83, "seqNumber", &T_Integer},
    {0x30, "euiccResult", &T_EuiccResultList},
};
const TypeSpec T_EuiccPackageResultDataSigned{"EuiccPackageResultDataSigned", Kind::Sequence,
                                              FIELDS(F_EuiccPackageResultDataSigned)};

const FieldSpec F_EuiccPackageResultSigned[] = {
    {0x30, "euiccPackageResultDataSigned", &T_EuiccPackageResultDataSigned},
    {0x5F37, "euiccSignEPR", &T_Octet},
};
const TypeSpec T_EuiccPackageResultSigned{"EuiccPackageResultSigned", Kind::Sequence,
                                          FIELDS(F_EuiccPackageResultSigned)};

const FieldSpec F_EuiccPackageErrorDataSigned[] = {
    {0x80, "eimId", &T_Utf8},
    {0x81, "counterValue", &T_Integer},
    {0x82, "eimTransactionId", &T_TransactionId},
    {0x02, "euiccPackageErrorCode", &T_EuiccPackageErrorCode},
};
const TypeSpec T_EuiccPackageErrorDataSigned{"EuiccPackageErrorDataSigned", Kind::Sequence,
                                             FIELDS(F_EuiccPackageErrorDataSigned)};

const FieldSpec F_EuiccPackageErrorSigned[] = {
    {0x30, "euiccPackageErrorDataSigned", &T_EuiccPackageErrorDataSigned},
    {0x5F37, "euiccSignEPE", &T_Octet},
};
const TypeSpec T_EuiccPackageErrorSigned{"EuiccPackageErrorSigned", Kind::Sequence,
                                         FIELDS(F_EuiccPackageErrorSigned)};

const FieldSpec F_EuiccPackageErrorUnsigned[] = {
    {0x80, "eimId", &T_Utf8},
    {0x82, "eimTransactionId", &T_TransactionId},
    {0x84, "associationToken", &T_Integer},
};
const TypeSpec T_EuiccPackageErrorUnsigned{"EuiccPackageErrorUnsigned", Kind::Sequence,
                                           FIELDS(F_EuiccPackageErrorUnsigned)};

const FieldSpec F_EuiccPackageResult[] = {
    {0xA0, "euiccPackageResultSigned", &T_EuiccPackageResultSigned},
    {0xA1, "euiccPackageErrorSigned", &T_EuiccPackageErrorSigned},
    {0xA2, "euiccPackageErrorUnsigned", &T_EuiccPackageErrorUnsigned},
};
const TypeSpec T_EuiccPackageResult{"EuiccPackageResult", Kind::Choice,
                                    FIELDS(F_EuiccPackageResult)};
const TypeSpec T_EuiccPackageResultList{"EuiccPackageResultList", Kind::SequenceOf, nullptr, 0,
                                        &T_EuiccPackageResult};

// -- RetrieveNotificationsListResponse ('BF2B') --

const FieldSpec F_NotificationAndEprList[] = {
    {0xA0, "notificationList", &T_PendingNotificationList},
    {0xA1, "euiccPackageResultList", &T_EuiccPackageResultList},
};
const TypeSpec T_NotificationAndEprList{"NotificationAndEprList", Kind::Sequence,
                                        FIELDS(F_NotificationAndEprList)};

const FieldSpec F_RetrieveNotificationsListResponse[] = {
    {0xA0, "notificationList", &T_PendingNotificationList},
    {0x81, "notificationsListResultError", &T_NotificationsListResultError},
    {0xA2, "euiccPackageResultList", &T_EuiccPackageResultList},
    {0xA3, "notificationAndEprList", &T_NotificationAndEprList},
};
const TypeSpec T_RetrieveNotificationsListResponse{"RetrieveNotificationsListResponse",
                                                   Kind::Choice,
                                                   FIELDS(F_RetrieveNotificationsListResponse)};

// -- IpaEuiccDataResponse (SGP.32 v1.2, section 2.11.2.2) --

const FieldSpec F_IpaCapabilities[] = {
    {0x80, "ipaFeatures", &T_IpaFeatures},
    {0x81, "ipaSupportedProtocols", &T_IpaSupportedProtocols},
};
const TypeSpec T_IpaCapabilities{"IpaCapabilities", Kind::Sequence, FIELDS(F_IpaCapabilities)};

const FieldSpec F_IpaEuiccData[] = {
    {0xA0, "notificationsList", &T_PendingNotificationList},
    {0x81, "defaultSmdpAddress", &T_Utf8},
    {0xA2, "euiccPackageResultList", &T_EuiccPackageResultList},
    {0xBF20, "euiccInfo1", &T_Any},
    {0xBF22, "euiccInfo2", &T_Any},
    {0x83, "rootSmdsAddress", &T_Utf8},
    {0x84, "associationToken", &T_Integer},
    {0xA5, "eumCertificate", &T_Certificate},
    {0xA6, "euiccCertificate", &T_Certificate},
    {0x87, "eimTransactionId", &T_TransactionId},
    {0xA8, "ipaCapabilities", &T_IpaCapabilities},
    {0xA9, "deviceInfo", &T_Any},
};
const TypeSpec T_IpaEuiccData{"IpaEuiccData", Kind::Sequence, FIELDS(F_IpaEuiccData)};

const FieldSpec F_IpaEuiccDataResponseError[] = {
    {0x80, "eimTransactionId", &T_TransactionId},
    {0x02, "ipaEuiccDataErrorCode", &T_IpaEuiccDataErrorCode},
};
const TypeSpec T_IpaEuiccDataResponseError{"IpaEuiccDataResponseError", Kind::Sequence,
                                           FIELDS(F_IpaEuiccDataResponseError)};

const FieldSpec F_IpaEuiccDataResponse[] = {
    {0xA0, "ipaEuiccData", &T_IpaEuiccData},
    {0xA1, "ipaEuiccDataResponseError", &T_IpaEuiccDataResponseError},
    // v1.0 eUICCs report the error as a plain INTEGER
    {0x81, "ipaEuiccDataError (v1.0)", &T_IpaEuiccDataErrorCode},
};
const TypeSpec T_IpaEuiccDataResponse{"IpaEuiccDataResponse", Kind::Choice,
                                      FIELDS(F_IpaEuiccDataResponse)};

// -- ProfileDownloadTriggerResult ('BF54') --

const FieldSpec F_ProfileDownloadError[] = {
    {0x80, "profileDownloadErrorReason", &T_ProfileDownloadErrorReason},
    {0x04, "errorResponse", &T_Octet},
};
const TypeSpec T_ProfileDownloadError{"ProfileDownloadError", Kind::Sequence,
                                      FIELDS(F_ProfileDownloadError)};

const FieldSpec F_ProfileDownloadTriggerResult[] = {
    {0x82, "eimTransactionId", &T_TransactionId},
    {0xBF37, "profileInstallationResult", &T_ProfileInstallationResult},
    {0x30, "profileDownloadError", &T_ProfileDownloadError},
};
const TypeSpec T_ProfileDownloadTriggerResult{"ProfileDownloadTriggerResult", Kind::Sequence,
                                              FIELDS(F_ProfileDownloadTriggerResult)};

// -- IpaConfigResult ('EA', custom IPAe applet configuration) --

const NamedValue V_IpaConfigResultErrorCode[] = {
    {1, "eimNotFound"}, {2, "eimSignatureInvalid"}, {3, "invalidEid"}, {104, "ecallActive"},
    {127, "undefinedError"}};
const TypeSpec T_IpaConfigResultErrorCode{"IpaConfigResultErrorCode", Kind::Integer,
                                          VALUES(V_IpaConfigResultErrorCode)};

const NamedValue V_IpaConfigDataErrorCode[] = {{127, "undefinedError"}};
const TypeSpec T_IpaConfigDataErrorCode{"errorCode", Kind::Integer,
                                        VALUES(V_IpaConfigDataErrorCode)};

const NamedValue V_IpaProfileConfigErrorCode[] = {
    {1, "iccidOrAidNotFound"}, {127, "undefinedError"}};
const TypeSpec T_IpaProfileConfigErrorCode{"errorCode", Kind::Integer,
                                           VALUES(V_IpaProfileConfigErrorCode)};

const FieldSpec F_ReasonForPollingType[] = {
    {0x81, "pollingAtPowerOn", &T_Bool},
    {0x82, "pollingAtMCCChange", &T_Bool},
    {0x83, "pollingAtMNCChange", &T_Bool},
    {0x84, "pollingAtImeiChange", &T_Bool},
    {0x85, "pollingAtRegularPeriod", &T_Bool},
    {0x86, "pollingAtFallback", &T_Bool},
    {0x87, "pollingAtDeviceTrigViaApdu", &T_Bool},
    {0x88, "pollingAtDeviceTrigViaStk", &T_Bool},
    {0x89, "pollingAtRemoteTrig", &T_Bool},
};
const TypeSpec T_ReasonForPollingType{"ReasonForPollingType", Kind::Sequence,
                                      FIELDS(F_ReasonForPollingType)};

const FieldSpec F_PollingConfigData[] = {
    {0xF0, "pollingType", &T_ReasonForPollingType},
    {0xD1, "regularPollingPeriod", &T_Octet},
    {0xD2, "pollingInterval", &T_Octet},
    {0xD3, "pollingAfterStatusCountAtPowerToPLI", &T_Octet},
    {0xD4, "pollingAfterStatusCountAtPowerOn", &T_Octet},
    {0xD5, "pollingAfterPowerOnCount", &T_Octet},
    {0xD6, "pollingAfterStatusCountAtMccChange", &T_Octet},
    {0xD7, "pollingAfterStatusCountAtMncChange", &T_Octet},
};
const TypeSpec T_PollingConfigData{"PollingConfigData", Kind::Sequence,
                                   FIELDS(F_PollingConfigData)};

const FieldSpec F_ResilienceBehavior[] = {
    {0x81, "triggerFallbackUnreachableEim", &T_Bool},
    {0x82, "triggerRollbackUnreachableEim", &T_Bool},
    {0x83, "fallbackMechanismType", &T_Octet},
    {0x84, "ignoreNSEDuringMonitoring", &T_Octet},
};
const TypeSpec T_ResilienceBehavior{"ResilienceBehavior", Kind::Sequence,
                                    FIELDS(F_ResilienceBehavior)};

const FieldSpec F_ResilienceConfigData[] = {
    {0xD8, "fallbackAfterStatusCount", &T_Octet},
    {0xD9, "rollbackAfterStatusCount", &T_Octet},
    {0xFA, "resilienceBehavior", &T_ResilienceBehavior},
};
const TypeSpec T_ResilienceConfigData{"ResilienceConfigData", Kind::Sequence,
                                      FIELDS(F_ResilienceConfigData)};

const FieldSpec F_IpaConfigurationData[] = {
    {0xC1, "connectionRetries", &T_Octet},
    {0xC2, "smartRetryDelay", &T_Octet},
};
const TypeSpec T_IpaConfigurationData{"IpaConfigurationData", Kind::Sequence,
                                      FIELDS(F_IpaConfigurationData)};

const FieldSpec F_IpaProfileConfigData[] = {
    {0xA0, "pollingConfig", &T_PollingConfigData},
    {0xA1, "resilienceConfig", &T_ResilienceConfigData},
};
const TypeSpec T_IpaProfileConfigData{"IpaProfileConfigData", Kind::Sequence,
                                      FIELDS(F_IpaProfileConfigData)};

const FieldSpec F_RWIpaConfigResult[] = {
    {0xA0, "ipaConfigurationData", &T_IpaConfigurationData},
    {0x81, "errorCode", &T_IpaConfigDataErrorCode},
};
const TypeSpec T_RWIpaConfigResult{"Read/WriteIpaConfigResult", Kind::Choice,
                                   FIELDS(F_RWIpaConfigResult)};

const FieldSpec F_ProfileConfigResult[] = {
    {0xA0, "profileConfigData", &T_IpaProfileConfigData},
    {0x81, "errorCode", &T_IpaProfileConfigErrorCode},
};
const TypeSpec T_ProfileConfigResult{"ProfileConfigResult", Kind::Choice,
                                     FIELDS(F_ProfileConfigResult)};

const FieldSpec F_DeleteSpecificProfileConfigResult[] = {
    {0x80, "ok", &T_Null},
    {0x81, "errorCode", &T_IpaProfileConfigErrorCode},
};
const TypeSpec T_DeleteSpecificProfileConfigResult{"DeleteSpecificProfileConfigResult",
                                                   Kind::Choice,
                                                   FIELDS(F_DeleteSpecificProfileConfigResult)};

const FieldSpec F_IpaConfigResultData[] = {
    {0xA1, "readIpaConfigResult", &T_RWIpaConfigResult},
    {0xA2, "writeIpaConfigResult", &T_RWIpaConfigResult},
    {0xA3, "readDefaultProfileConfigResult", &T_ProfileConfigResult},
    {0xA4, "writeDefaultProfileConfigResult", &T_ProfileConfigResult},
    {0xA5, "readSpecificProfileConfig", &T_ProfileConfigResult},
    {0xA6, "addOrUpdateSpecificProfileConfig", &T_ProfileConfigResult},
    {0xA7, "deleteSpecificProfileConfig", &T_DeleteSpecificProfileConfigResult},
};
const TypeSpec T_IpaConfigResultData{"IpaConfigResultData", Kind::Choice,
                                     FIELDS(F_IpaConfigResultData)};
const TypeSpec T_IpaConfigResultDataList{"SEQUENCE OF IpaConfigResultData", Kind::SequenceOf,
                                         nullptr, 0, &T_IpaConfigResultData};

const FieldSpec F_IpaConfigSuccessResult[] = {
    {0x80, "eimTransactionId", &T_TransactionId},
    {0x30, "ipaConfigResultDataList", &T_IpaConfigResultDataList},
};
const TypeSpec T_IpaConfigSuccessResult{"IpaConfigSuccessResult", Kind::Sequence,
                                        FIELDS(F_IpaConfigSuccessResult)};

const FieldSpec F_IpaConfigErrorResult[] = {
    {0x80, "eimTransactionId", &T_TransactionId},
    {0x02, "errorCode", &T_IpaConfigResultErrorCode},
};
const TypeSpec T_IpaConfigErrorResult{"IpaConfigErrorResult", Kind::Sequence,
                                      FIELDS(F_IpaConfigErrorResult)};

const FieldSpec F_IpaConfigResult[] = {
    {0xA0, "ipaConfigSuccessResult", &T_IpaConfigSuccessResult},
    {0xA1, "ipaConfigErrorResult", &T_IpaConfigErrorResult},
};
const TypeSpec T_IpaConfigResult{"IpaConfigResult", Kind::Choice, FIELDS(F_IpaConfigResult)};

// -- ePRAndNotifications (part of ProvideEimPackageResult) --

const FieldSpec F_EPRAndNotifications[] = {
    {0xBF51, "euiccPackageResult", &T_EuiccPackageResult},
    {0xA0, "notificationList", &T_PendingNotificationList},
    {0xBF2B, "notificationList (v1.0)", &T_RetrieveNotificationsListResponse},
};
const TypeSpec T_EPRAndNotifications{"ePRAndNotifications", Kind::Sequence,
                                     FIELDS(F_EPRAndNotifications)};

// -- StateChangeCause (SGP.32 v1.2, section 6.3.2.6) --

const NamedValue V_StateChangeCause[] = {
    {0, "otherEim"},        {1, "fallback"},  {2, "emergencyProfile"},
    {3, "local"},           {4, "reset"},     {5, "immediateEnableProfile"},
    {6, "deviceChange"},    {127, "undefined"},
};
const TypeSpec T_StateChangeCause{"StateChangeCause", Kind::Integer, nullptr, 0, nullptr,
                                  V_StateChangeCause,
                                  sizeof(V_StateChangeCause) / sizeof(V_StateChangeCause[0])};

// -- EimPackageResultResponseError (v1.2, part of ProvideEimPackageResult) --

const FieldSpec F_EimPackageResultResponseError[] = {
    {0x80, "eimTransactionId", &T_TransactionId},
    {0x02, "eimPackageResultErrorCode", &T_EimPackageError},
};
const TypeSpec T_EimPackageResultResponseError{"EimPackageResultResponseError", Kind::Sequence,
                                               FIELDS(F_EimPackageResultResponseError)};

// -- ProvideEimPackageResult ('BF50') --
//
// v1.2 (6.3.2.7): [80] SEQUENCE { eidValue '5A' OPTIONAL, eimPackageResult
// <untagged CHOICE> } - the chosen alternative appears DIRECTLY under BF50
// (no extra nesting level); a bare euiccPackageResult without eidValue is
// byte-identical to the v1.0 encoding.

const FieldSpec F_ProvideEimPackageResult[] = {
    {0x5A, "eidValue", &T_Octet},
    {0xBF51, "euiccPackageResult", &T_EuiccPackageResult},
    {0x30, "ePRAndNotifications", &T_EPRAndNotifications},
    {0xBF52, "ipaEuiccDataResponse", &T_IpaEuiccDataResponse},
    {0xBF54, "profileDownloadTriggerResult", &T_ProfileDownloadTriggerResult},
    {0xA0, "eimPackageResultResponseError", &T_EimPackageResultResponseError},
    {0x02, "eimPackageError (v1.0)", &T_EimPackageError},
    {0xEA, "ipaConfigResult", &T_IpaConfigResult},
};
const TypeSpec T_ProvideEimPackageResult{"ProvideEimPackageResult", Kind::Choice,
                                         FIELDS(F_ProvideEimPackageResult)};

// -- HandleNotificationEsipa ('BF3D') --

// The v1.2 pendingNotification [0] arm is an EXPLICIT A0 wrapper around the
// chosen PendingNotification alternative.
const FieldSpec F_PendingNotificationWrapper[] = {
    {0xBF37, "profileInstallationResult", &T_ProfileInstallationResult},
    {0x30, "otherSignedNotification", &T_OtherSignedNotification},
    {0xA0, "compactProfileInstallationResult", &T_Any},
    {0xA1, "compactOtherSignedNotification", &T_Any},
};
const TypeSpec T_PendingNotificationWrapper{"PendingNotification", Kind::Choice,
                                            FIELDS(F_PendingNotificationWrapper)};

const FieldSpec F_HandleNotificationEsipa[] = {
    // v1.2 (6.3.2.4): BF3D { A0 { <PendingNotification> } } or
    // BF3D { BF50 { ... } } - the [80] arm is an implicit re-tag of a type
    // already tagged [80], so the wire is two levels, not three.
    {0xA0, "pendingNotification", &T_PendingNotificationWrapper},
    {0xBF50, "provideEimPackageResult", &T_ProvideEimPackageResult},
    // v1.0-flat alternatives (deterministic leniency)
    {0xBF37, "profileInstallationResult (v1.0)", &T_ProfileInstallationResult},
    {0x30, "otherSignedNotification (v1.0)", &T_OtherSignedNotification},
    {0xA1, "compactOtherSignedNotification (v1.0)", &T_Any},
    {0xBF51, "euiccPackageResult (v1.0)", &T_EuiccPackageResult},
    {0x30, "ePRAndNotifications (v1.0)", &T_EPRAndNotifications},
    {0xBF52, "ipaEuiccDataResponse (v1.0)", &T_IpaEuiccDataResponse},
    {0xBF54, "profileDownloadTriggerResult (v1.0)", &T_ProfileDownloadTriggerResult},
    {0x02, "eimPackageError (v1.0)", &T_EimPackageError},
    {0xEA, "ipaConfigResult (v1.0)", &T_IpaConfigResult},
};
const TypeSpec T_HandleNotificationEsipa{"HandleNotificationEsipa", Kind::Choice,
                                         FIELDS(F_HandleNotificationEsipa)};

// -- GetEimPackageRequest ('BF4F') --

const FieldSpec F_GetEimPackageRequest[] = {
    {0x5A, "eidValue", &T_Octet},
    {0x80, "notifyStateChange", &T_Null},
    // v1.2: [1] is stateChangeCause and rPLMN moved to [2]; a 3-octet [1]
    // from a v1.0 card is really an rPLMN.
    {0x81, "stateChangeCause", &T_StateChangeCause},
    {0x82, "rPLMN", &T_Octet},
};
const TypeSpec T_GetEimPackageRequest{"GetEimPackageRequest", Kind::Sequence,
                                      FIELDS(F_GetEimPackageRequest)};

// -- remaining IPAd -> eIM messages (top level fields only) --

const FieldSpec F_InitiateAuthenticationRequestEsipa[] = {
    {0x81, "euiccChallenge", &T_Octet},
    {0x83, "smdpAddress", &T_Utf8},
    {0xBF20, "euiccInfo1", &T_Any},
    {0x82, "eimTransactionId", &T_TransactionId},
};
const TypeSpec T_InitiateAuthenticationRequestEsipa{"InitiateAuthenticationRequestEsipa",
                                                    Kind::Sequence,
                                                    FIELDS(F_InitiateAuthenticationRequestEsipa)};

const FieldSpec F_AuthenticateServerResponse[] = {
    {0xA0, "authenticateResponseOk", &T_Any},
    {0xA1, "authenticateResponseError", &T_Any},
    {0xA2, "compactAuthenticateResponseOk", &T_Any},
};
const TypeSpec T_AuthenticateServerResponse{"AuthenticateServerResponse", Kind::Choice,
                                            FIELDS(F_AuthenticateServerResponse)};

const FieldSpec F_AuthenticateClientRequestEsipa[] = {
    {0x80, "transactionId", &T_TransactionId},
    {0xBF38, "authenticateServerResponse", &T_AuthenticateServerResponse},
};
const TypeSpec T_AuthenticateClientRequestEsipa{"AuthenticateClientRequestEsipa", Kind::Sequence,
                                                FIELDS(F_AuthenticateClientRequestEsipa)};

const FieldSpec F_PrepareDownloadResponse[] = {
    {0xA0, "downloadResponseOk", &T_Any},
    {0xA1, "downloadResponseError", &T_Any},
    {0xA2, "compactDownloadResponseOk", &T_Any},
};
const TypeSpec T_PrepareDownloadResponse{"PrepareDownloadResponse", Kind::Choice,
                                         FIELDS(F_PrepareDownloadResponse)};

const FieldSpec F_GetBoundProfilePackageRequestEsipa[] = {
    {0x80, "transactionId", &T_TransactionId},
    {0xBF21, "prepareDownloadResponse", &T_PrepareDownloadResponse},
};
const TypeSpec T_GetBoundProfilePackageRequestEsipa{"GetBoundProfilePackageRequestEsipa",
                                                    Kind::Sequence,
                                                    FIELDS(F_GetBoundProfilePackageRequestEsipa)};

const FieldSpec F_CancelSessionResponse[] = {
    {0xA0, "cancelSessionResponseOk", &T_Any},
    {0x81, "cancelSessionResponseError", &T_CancelSessionResponseError},
    {0xA2, "compactCancelSessionResponseOk", &T_Any},
};
const TypeSpec T_CancelSessionResponse{"CancelSessionResponse", Kind::Choice,
                                       FIELDS(F_CancelSessionResponse)};

const FieldSpec F_CancelSessionRequestEsipa[] = {
    {0x80, "transactionId", &T_TransactionId},
    {0xA1, "cancelSessionResponse", &T_CancelSessionResponse},
};
const TypeSpec T_CancelSessionRequestEsipa{"CancelSessionRequestEsipa", Kind::Sequence,
                                           FIELDS(F_CancelSessionRequestEsipa)};

const FieldSpec F_TransferEimPackageResponse[] = {
    {0xBF51, "euiccPackageResult", &T_EuiccPackageResult},
    {0x30, "ePRAndNotifications", &T_EPRAndNotifications},
    {0xBF52, "ipaEuiccDataResponse", &T_IpaEuiccDataResponse},
    {0x05, "eimPackageReceived", &T_Null},
    {0x02, "eimPackageError", &T_EimPackageError},
};
const TypeSpec T_TransferEimPackageResponse{"TransferEimPackageResponse", Kind::Choice,
                                            FIELDS(F_TransferEimPackageResponse)};

// -- EsipaMessageFromIpaToEim (root) --

const FieldSpec F_EsipaMessageFromIpaToEim[] = {
    {0xBF39, "initiateAuthenticationRequestEsipa", &T_InitiateAuthenticationRequestEsipa},
    {0xBF3B, "authenticateClientRequestEsipa", &T_AuthenticateClientRequestEsipa},
    {0xBF3A, "getBoundProfilePackageRequestEsipa", &T_GetBoundProfilePackageRequestEsipa},
    {0xBF41, "cancelSessionRequestEsipa", &T_CancelSessionRequestEsipa},
    {0xBF3D, "handleNotificationEsipa", &T_HandleNotificationEsipa},
    {0xBF4E, "transferEimPackageResponse", &T_TransferEimPackageResponse},
    {0xBF4F, "getEimPackageRequest", &T_GetEimPackageRequest},
    {0xBF50, "provideEimPackageResult", &T_ProvideEimPackageResult},
};

// -- interpretation engine --

std::string tag_hex(uint32_t tag)
{
    Bytes bytes;
    if (tag > 0xffffff)
        bytes.push_back(static_cast<uint8_t>(tag >> 24));
    if (tag > 0xffff)
        bytes.push_back(static_cast<uint8_t>((tag >> 16) & 0xff));
    if (tag > 0xff)
        bytes.push_back(static_cast<uint8_t>((tag >> 8) & 0xff));
    bytes.push_back(static_cast<uint8_t>(tag & 0xff));
    return binary_to_hex(bytes);
}

Json interpret_node(const Tlv &tlv, const char *name, const TypeSpec &type);

// Generic dump for data objects not covered by the schema.
Json dump_generic(const Tlv &tlv, const char *name)
{
    Json node;
    node["name"] = name;
    node["tag"] = tag_hex(tlv.tag);
    node["length"] = tlv.value.size();
    if (tlv.constructed()) {
        Json children = Json::array();
        try {
            for (const Tlv &child : tlv.children())
                children.push_back(dump_generic(child, "unknown"));
            node["children"] = children;
            return node;
        } catch (const std::exception &) {
            // constructed flag set but the content is no TLV list; fall
            // through to the raw hex dump
        }
    }
    node["value"] = binary_to_hex(tlv.value);
    return node;
}

const char *named_value(const TypeSpec &type, int64_t value)
{
    for (size_t i = 0; i < type.nvalues; i++) {
        if (type.values[i].value == value)
            return type.values[i].name;
    }
    return nullptr;
}

// Pick the CHOICE alternative for a TLV. Alternatives with the same tag
// (e.g. otherSignedNotification vs. ePRAndNotifications, both untagged
// SEQUENCEs) are disambiguated by the tag of the first contained data
// object.
const FieldSpec *match_alternative(const Tlv &tlv, const FieldSpec *fields, size_t nfields)
{
    const FieldSpec *first_match = nullptr;
    for (size_t i = 0; i < nfields; i++) {
        if (fields[i].tag != tlv.tag)
            continue;
        if (first_match == nullptr)
            first_match = &fields[i];
        // disambiguate by first child tag
        if (fields[i].type->kind == Kind::Sequence && fields[i].type->nfields > 0) {
            try {
                std::vector<Tlv> children = tlv.children();
                if (!children.empty() && children[0].tag == fields[i].type->fields[0].tag)
                    return &fields[i];
            } catch (const std::exception &) {
            }
        }
    }
    return first_match;
}

Json interpret_sequence(const Tlv &tlv, const TypeSpec &type)
{
    Json children = Json::array();
    size_t field_idx = 0;
    std::vector<Tlv> actual;
    try {
        actual = tlv.children();
    } catch (const std::exception &e) {
        Json node;
        node["error"] = std::string("cannot parse content: ") + e.what();
        children.push_back(node);
        return children;
    }
    for (const Tlv &child : actual) {
        // find the next schema field matching this child (fields are in
        // definition order, OPTIONAL fields are skipped when absent)
        size_t match = SIZE_MAX;
        for (size_t j = field_idx; j < type.nfields; j++) {
            if (type.fields[j].tag == child.tag) {
                match = j;
                break;
            }
        }
        if (match == SIZE_MAX) {
            // also allow out-of-order fields (lenient towards non canonical
            // encoders)
            for (size_t j = 0; j < field_idx && j < type.nfields; j++) {
                if (type.fields[j].tag == child.tag) {
                    match = j;
                    break;
                }
            }
        }
        if (match == SIZE_MAX) {
            children.push_back(dump_generic(child, "unknown"));
        } else {
            children.push_back(
                interpret_node(child, type.fields[match].name, *type.fields[match].type));
            field_idx = match + 1;
        }
    }
    return children;
}

Json interpret_node(const Tlv &tlv, const char *name, const TypeSpec &type)
{
    Json node;
    node["name"] = name;
    node["type"] = type.name;
    node["tag"] = tag_hex(tlv.tag);
    node["length"] = tlv.value.size();

    try {
        switch (type.kind) {
        case Kind::Sequence:
            node["children"] = interpret_sequence(tlv, type);
            break;
        case Kind::Choice: {
            std::vector<Tlv> children = tlv.children();
            Json alternatives = Json::array();
            for (const Tlv &child : children) {
                const FieldSpec *alternative = match_alternative(child, type.fields, type.nfields);
                if (alternative == nullptr)
                    alternatives.push_back(dump_generic(child, "unknown"));
                else
                    alternatives.push_back(
                        interpret_node(child, alternative->name, *alternative->type));
            }
            node["children"] = alternatives;
            break;
        }
        case Kind::SequenceOf: {
            Json elements = Json::array();
            for (const Tlv &child : tlv.children()) {
                if (type.elem->kind == Kind::Choice) {
                    // A SEQUENCE OF an untagged CHOICE: each element is one
                    // of the alternatives.
                    const FieldSpec *alternative =
                        match_alternative(child, type.elem->fields, type.elem->nfields);
                    if (alternative == nullptr)
                        elements.push_back(dump_generic(child, "unknown"));
                    else
                        elements.push_back(
                            interpret_node(child, alternative->name, *alternative->type));
                } else {
                    elements.push_back(interpret_node(child, type.elem->name, *type.elem));
                }
            }
            node["children"] = elements;
            break;
        }
        case Kind::Integer: {
            int64_t value = tlv.as_integer();
            node["value"] = value;
            if (const char *meaning = named_value(type, value))
                node["meaning"] = meaning;
            break;
        }
        case Kind::Utf8String:
            node["value"] = tlv.as_string();
            break;
        case Kind::OctetString:
            node["value"] = binary_to_hex(tlv.value);
            break;
        case Kind::BitString: {
            node["value"] = binary_to_hex(tlv.value);
            std::string bits;
            for (size_t i = 0; i < type.nvalues; i++) {
                if (tlv.bitstring_bit(static_cast<unsigned>(type.values[i].value))) {
                    if (!bits.empty())
                        bits += ", ";
                    bits += type.values[i].name;
                }
            }
            node["meaning"] = bits.empty() ? "(no bits set)" : bits;
            break;
        }
        case Kind::Boolean:
            node["value"] = !tlv.value.empty() && tlv.value[0] != 0;
            break;
        case Kind::Null:
            node["value"] = nullptr;
            break;
        case Kind::Oid: {
            // decode dotted OID notation
            std::string dotted;
            size_t i = 0;
            uint64_t arc = 0;
            bool first = true;
            while (i < tlv.value.size()) {
                arc = (arc << 7) | (tlv.value[i] & 0x7f);
                if (!(tlv.value[i] & 0x80)) {
                    if (first) {
                        dotted += std::to_string(arc / 40) + "." + std::to_string(arc % 40);
                        first = false;
                    } else {
                        dotted += "." + std::to_string(arc);
                    }
                    arc = 0;
                }
                i++;
            }
            node["value"] = dotted;
            break;
        }
        case Kind::Any:
            if (tlv.constructed()) {
                Json dump = dump_generic(tlv, name);
                if (dump.contains("children"))
                    node["children"] = dump["children"];
                else
                    node["value"] = binary_to_hex(tlv.value);
            } else {
                node["value"] = binary_to_hex(tlv.value);
            }
            break;
        }
    } catch (const std::exception &e) {
        node["error"] = e.what();
        node["value"] = binary_to_hex(tlv.value);
    }
    return node;
}

} // namespace

Json interpret_esipa_message(const Bytes &der)
{
    if (der.empty()) {
        Json node;
        node["error"] = "no data";
        return node;
    }
    Tlv tlv;
    try {
        tlv = Tlv::parse_all(der);
    } catch (const std::exception &e) {
        Json node;
        node["error"] = std::string("cannot parse DER: ") + e.what();
        return node;
    }
    for (const FieldSpec &alternative : F_EsipaMessageFromIpaToEim) {
        if (alternative.tag == tlv.tag)
            return interpret_node(tlv, alternative.name, *alternative.type);
    }
    return dump_generic(tlv, "unknown message");
}

Json interpret_esipa_message_hex(const std::string &hex)
{
    try {
        return interpret_esipa_message(hex_to_binary(hex));
    } catch (const std::exception &e) {
        Json node;
        node["error"] = std::string("invalid hex input: ") + e.what();
        return node;
    }
}

} // namespace asn1_interp
} // namespace eim
