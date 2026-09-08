// Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-only

#include "esipa_handler.hpp"

#include <nlohmann/json.hpp>

#include "config.hpp"
#include "crypto_utils.hpp"
#include "db.hpp"
#include "es9p_client.hpp"
#include "esipa_tags.hpp"
#include "logger.hpp"
#include "rest_utils.hpp"

namespace eim {
namespace esipa {

// eDR tagList for card initialization / refresh: euiccInfo2 (BF22),
// ipaCapabilities (A8 per SGP.32 v1.2 2.11.1.2 - plus the pre-v1.2 '88'
// form some cards honor instead; unknown tagList entries are ignored
// without error, so requesting both is safe), deviceInfo (A9),
// eumCertificate (A5), euiccCertificate (A6).
const char *const CARD_INIT_EDR_TAGLIST = "BF22A888A9A5A6";
// listProfileInfo tagList: iccid, state, spn, name, class + the v1.2
// fallback/ecall flags (fallbackAttribute 9F26, fallbackAllowed 9F67,
// ecallIndication 9F7B) so the device page can show them.
const char *const CARD_INIT_PROFILE_TAGLIST = "5A9F709192959F269F679F7B";

namespace {

using Json = nlohmann::json;

Json procedure_error(const char *code)
{
    return Json::array({Json{{"procedureError", code}}});
}

db::WorkItem must_pickup(const std::string &pid, const std::string &transaction_id_hex)
{
    std::optional<db::WorkItem> work = db::work_pickup(pid, transaction_id_hex);
    if (!work)
        throw HandlerError("no work item for pid " + pid);
    return *work;
}

// ---------------------------------------------------------------------
// card initialization / device data capture
// ---------------------------------------------------------------------

// Format a VersionType (3 octets) as "x.y.z".
std::string version_str(const Bytes &version)
{
    if (version.size() != 3)
        return binary_to_hex(version);
    return std::to_string(version[0]) + "." + std::to_string(version[1]) + "." +
           std::to_string(version[2]);
}

// Decode a nibble swapped BCD string (IMEI coding, see 3GPP TS 23.003).
std::string decode_bcd_swapped(const Bytes &data)
{
    static const char *digits = "0123456789ABCDEF";
    std::string out;
    for (uint8_t byte : data) {
        out.push_back(digits[byte & 0x0f]);
        out.push_back(digits[byte >> 4]);
    }
    while (!out.empty() && out.back() == 'F')
        out.pop_back();
    return out;
}

// Collect the set bits of a named BIT STRING into a JSON string array.
Json bitstring_names(const Tlv &bits, std::initializer_list<const char *> names)
{
    Json out = Json::array();
    unsigned bit = 0;
    for (const char *name : names) {
        if (bits.bitstring_bit(bit))
            out.push_back(name);
        bit++;
    }
    return out;
}

// Parse the card data contained in an IpaEuiccData ([A0] alternative of the
// IpaEuiccDataResponse) and store it in the device table. This is what
// populates the device page of the web UI; the data is requested from the
// card automatically during the card initialization (see
// handle_getEimPackage).
void capture_ipa_euicc_data(const Tlv &ipa_euicc_data, const std::string &eid_hex)
{
    Json patch = Json::object();

    if (auto euicc_info2 = ipa_euicc_data.find(tag::EUICCInfo2)) {
        patch["euiccInfo2"] = binary_to_hex(euicc_info2->encode());
        // SGP32-EUICCInfo2 ::= [34] SEQUENCE { profileVersion [1], svn [2],
        // euiccFirmwareVer [3], extCardResource [4], ...,
        // sasAcreditationNumber UTF8String, ipaMode [16],
        // iotSpecificInfo [20] }
        if (auto profile_version = euicc_info2->find(tag::CTX_1))
            patch["profileVersion"] = version_str(profile_version->value);
        if (auto svn = euicc_info2->find(tag::CTX_2))
            patch["svn"] = version_str(svn->value);
        if (auto firmware = euicc_info2->find(tag::CTX_3))
            patch["cardVersion"] = version_str(firmware->value);
        if (auto sas = euicc_info2->find(tag::UTF8STRING))
            patch["sasAccreditationNumber"] = sas->as_string();
        if (auto ipa_mode = euicc_info2->find(tag::IpaMode))
            patch["ipaMode"] = ipa_mode->as_integer() == 1 ? "IPAe" : "IPAd";
        if (auto iot_info = euicc_info2->find(tag::IotSpecificInfo)) {
            // IoTSpecificInfo ::= SEQUENCE { iotVersion [0] SEQUENCE OF
            // VersionType }: the first entry is the SGP.32 version
            // supported by the eUICC (aka the IPA version).
            if (auto iot_version = iot_info->find(tag::CTX_C0)) {
                std::vector<Tlv> versions = iot_version->children();
                if (!versions.empty())
                    patch["ipaVersion"] = version_str(versions[0].value);
            }
        }
        if (auto resources = euicc_info2->find(tag::CTX_4)) {
            // extCardResource (ETSI TS 102 226): '81' number of installed
            // applications, '82' free non volatile memory, '83' free
            // volatile memory
            try {
                for (const Tlv &entry : resources->children()) {
                    if (entry.tag == tag::CTX_1)
                        patch["installedApplications"] = entry.as_integer();
                    else if (entry.tag == tag::CTX_2)
                        patch["freeNonVolatileMemory"] = entry.as_integer();
                    else if (entry.tag == tag::CTX_3)
                        patch["freeVolatileMemory"] = entry.as_integer();
                }
            } catch (const std::exception &) {
                // extCardResource is not parseable as TLV list; keep raw
                patch["extCardResource"] = binary_to_hex(resources->value);
            }
        }
    }

    // ipaCapabilities [8]: constructed [A8]; some encoders use the
    // primitive coded tag '88' as printed in the SGP.32 tables.
    std::optional<Tlv> ipa_caps = ipa_euicc_data.find(tag::CTX_C8);
    if (!ipa_caps)
        ipa_caps = ipa_euicc_data.find(tag::CTX_8);
    if (ipa_caps) {
        if (auto features = ipa_caps->find(tag::CTX_0)) {
            patch["ipaFeatures"] = bitstring_names(
                *features, {"directRspServerCommunication", "indirectRspServerCommunication",
                            "eimDownloadDataHandling", "eimCtxParams1Generation",
                            "eimProfileMetadataVerification", "minimizeEsipaBytes"});
        }
        if (auto protocols = ipa_caps->find(tag::CTX_1)) {
            patch["supportedProtocols"] = bitstring_names(
                *protocols, {"ipaRetrieveHttps", "ipaRetrieveCoaps", "ipaInjectHttps",
                             "ipaInjectCoaps", "ipaProprietary"});
        }
    }

    if (auto device_info = ipa_euicc_data.find(tag::CTX_C9)) {
        // DeviceInfo ::= SEQUENCE { tac [0], deviceCapabilities [1],
        // imei [2] OPTIONAL }
        if (auto tac = device_info->find(tag::CTX_0))
            patch["tac"] = binary_to_hex(tac->value);
        if (auto imei = device_info->find(tag::CTX_2))
            patch["imei"] = decode_bcd_swapped(imei->value);
    }

    // defaultSmdpAddress: [1] '81' in v1.2, [0] '80' in v1.0.
    std::optional<Tlv> smdp = ipa_euicc_data.find(tag::CTX_1);
    if (!smdp)
        smdp = ipa_euicc_data.find(tag::CTX_0);
    if (smdp)
        patch["defaultSmdpAddress"] = smdp->as_string();
    if (auto token = ipa_euicc_data.find(tag::CTX_4))
        patch["associationToken"] = token->as_integer();

    if (!patch.empty())
        db::device_update_info(eid_hex, patch);
}

// Store the installed profiles reported in a listProfileInfoResult. The
// outcome JSON already carries the decoded profile list, so it is captured
// from there.
void capture_profiles_from_outcome(const Json &outcome, const std::string &eid_hex)
{
    if (!outcome.is_array())
        return;
    for (const Json &entry : outcome) {
        if (!entry.is_object() || !entry.contains("listProfileInfoResult"))
            continue;
        const Json &result = entry["listProfileInfoResult"];
        if (result.value("finalResult", "") == "successResult" &&
            result.contains("profileInfoList"))
            db::device_set_profiles(eid_hex, result["profileInfoList"]);
    }
}

// Queue the card initialization orders for a newly seen eUICC: an eUICC
// data request collecting euiccInfo2, ipaCapabilities, deviceInfo and the
// certificates, plus a listProfileInfo PSMO for the installed profiles.
// The card picks these up with its next GetEimPackageRequest polls; the
// results populate the device page of the web UI. (An audit order re-runs
// exactly these two collections for a known device, see audit.hpp.)
void create_card_init_orders(const std::string &eid_hex)
{
    LOG_NOTICE("Device: scheduling card initialization orders, eID=", eid_hex);
    Json edr_order = Json{{"edr", Json{{"tagList", CARD_INIT_EDR_TAGLIST}}}};
    db::rest_create("edr", eid_hex, edr_order);
    Json psmo_order = Json{
        {"psmo", Json::array({Json{
                     {"listProfileInfo", Json{{"tagList", CARD_INIT_PROFILE_TAGLIST}}}}})}};
    db::rest_create("psmo", eid_hex, psmo_order);
}

std::string state_smdp_address(const db::WorkItem &work)
{
    if (!work.state.is_object() || !work.state.contains("smdpAddress") ||
        !work.state["smdpAddress"].is_string())
        throw HandlerError("work item without smdpAddress in state");
    return work.state["smdpAddress"].get<std::string>();
}

// GSMA SGP.32, section 6.3.2.1
HandlerResult handle_initiateAuthentication(const std::string &pid, const Tlv &request)
{
    db::WorkItem work = must_pickup(pid, "");

    // euiccInfo1 is an optional field in initiateAuthenticationRequestEsipa;
    // it is only missing in case the IPA capability minimizeEsipaBytes is
    // used, an optional feature that this eIM does not support, so we can
    // expect euiccInfo1 to be always present.
    Tlv euicc_challenge = request.get(tag::CTX_1);
    Tlv smdp_address = request.get(tag::CTX_3);
    Tlv euicc_info1 = request.get(tag::EUICCInfo1);
    std::string base_url = smdp_address.as_string();

    Json state = work.state.is_object() ? work.state : Json::object();
    state["smdpAddress"] = base_url;
    db::work_update(pid, state);

    // perform ES9+ request
    std::optional<es9p::InitiateAuthenticationOk> es9_resp = es9p::initiate_authentication(
        base_url, euicc_challenge.value, base_url, euicc_info1.encode(), pid);

    HandlerResult result;
    if (es9_resp) {
        db::work_bind(pid, binary_to_hex(es9_resp->transaction_id));
        // TODO: matchingId and ctxParams1 are optional fields in the ESipa
        // InitiateAuthenticationOkEsipa and either one of them should be
        // populated in case an activation code is used (which we do), see
        // GSMA SGP.32, section 3.1.2.3 and the corresponding remark in the
        // original esipa_asn1_handler.erl.
        std::vector<Tlv> ok_fields{
            Tlv::make(tag::CTX_0, es9_resp->transaction_id),
            Tlv::parse_all(es9_resp->server_signed1_tlv),
            Tlv::make(tag::APP_SIGNATURE, es9_resp->server_signature1),
            Tlv::make(tag::OCTET_STRING, es9_resp->euicc_ci_pkid_to_be_used),
            Tlv::parse_all(es9_resp->server_certificate_tlv),
        };
        Tlv ok = Tlv::make(tag::CTX_C0, ok_fields);
        result.response =
            Tlv::make(tag::InitiateAuthenticationResponseEsipa, std::vector<Tlv>{ok}).encode();
    } else {
        if (!db::work_finish(pid, procedure_error("initiateAuthenticationError"),
                             binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
        Tlv error = Tlv::make_integer(tag::CTX_1, 127); // initiateAuthenticationErrorEsipa
        result.response =
            Tlv::make(tag::InitiateAuthenticationResponseEsipa, std::vector<Tlv>{error}).encode();
    }
    return result;
}

// GSMA SGP.32, section 6.3.2.2
HandlerResult handle_authenticateClient(const std::string &pid, const Tlv &request)
{
    Tlv transaction_id = request.get(tag::CTX_0);
    db::WorkItem work = must_pickup(pid, binary_to_hex(transaction_id.value));
    std::string base_url = state_smdp_address(work);

    // authenticateServerResponse [56] SGP32-AuthenticateServerResponse:
    // explicitly tagged CHOICE, the alternatives carry the automatic tags
    // [0] authenticateResponseOk, [1] authenticateResponseError,
    // [2] compactAuthenticateResponseOk.
    Tlv auth_server_response = request.get(tag::AuthenticateServerResponse);
    std::vector<Tlv> alternatives = auth_server_response.children();
    if (alternatives.size() != 1)
        throw HandlerError("malformed authenticateServerResponse");
    const Tlv &alternative = alternatives[0];

    if (alternative.tag == tag::CTX_C0 /* authenticateResponseOk */) {
        // drive-by store the eUICC public key so that we can use it later to
        // sign PSMOs or eCOs. AuthenticateResponseOk ::= SEQUENCE {
        // euiccSigned1, euiccSignature1 '5F37', euiccCertificate,
        // eumCertificate }: the two certificates are the two SEQUENCE
        // children following the signature.
        std::vector<Tlv> children = alternative.children();
        if (children.size() >= 4 && children[2].tag == tag::SEQUENCE &&
            children[3].tag == tag::SEQUENCE) {
            crypto::store_euicc_pubkey(children[3].encode(), children[2].encode(),
                                       work.eid_value);
        }
    } else if (alternative.tag == tag::CTX_C1 /* authenticateResponseError */) {
        if (!db::work_finish(pid, procedure_error("authenticateResponseError"),
                             binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
    } else {
        // IPA Capability "minimizeEsipaBytes" (optional) is not supported by
        // this eIM. Answer with the function's error alternative instead of
        // failing the HTTP exchange - a stray compact message must never
        // kill the session (SGP.32 graceful-degrade, see doc/conformance.md).
        LOG_NOTICE("Unsupported compactAuthenticateResponseOk (minimizeEsipaBytes), Pid=", pid);
        db::work_finish(pid, procedure_error("unsupportedCompactFormat"),
                        binary_to_hex(request.encode()));
        HandlerResult result;
        Tlv error = Tlv::make_integer(tag::CTX_2, 127); // authenticateClientErrorEsipa
        result.response =
            Tlv::make(tag::AuthenticateClientResponseEsipa, std::vector<Tlv>{error}).encode();
        return result;
    }

    // The ES9+ AuthenticateServerResponse ('BF38' tagged CHOICE with the
    // same automatic tags) is byte-identical to the received ESipa field,
    // so it can be passed through as-is.
    std::optional<es9p::AuthenticateClientOk> es9_resp = es9p::authenticate_client(
        base_url, transaction_id.value, auth_server_response.encode(), pid);

    HandlerResult result;
    if (es9_resp) {
        // AuthenticateClientOkDPEsipa ::= SEQUENCE { transactionId [0],
        // profileMetaData [37], smdpSigned2, smdpSignature2 '5F37',
        // smdpCertificate }
        std::vector<Tlv> ok_fields{
            Tlv::make(tag::CTX_0, es9_resp->transaction_id),
            Tlv::parse_all(es9_resp->profile_metadata_tlv),
            Tlv::parse_all(es9_resp->smdp_signed2_tlv),
            Tlv::make(tag::APP_SIGNATURE, es9_resp->smdp_signature2),
            Tlv::parse_all(es9_resp->smdp_certificate_tlv),
        };
        Tlv ok = Tlv::make(tag::CTX_C0, ok_fields); // authenticateClientOkDPEsipa
        result.response =
            Tlv::make(tag::AuthenticateClientResponseEsipa, std::vector<Tlv>{ok}).encode();
    } else {
        if (!db::work_finish(pid, procedure_error("authenticateClientError"),
                             binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
        Tlv error = Tlv::make_integer(tag::CTX_2, 127); // authenticateClientErrorEsipa
        result.response =
            Tlv::make(tag::AuthenticateClientResponseEsipa, std::vector<Tlv>{error}).encode();
    }
    return result;
}

// GSMA SGP.32, section 6.3.2.3
HandlerResult handle_getBoundProfilePackage(const std::string &pid, const Tlv &request)
{
    Tlv transaction_id = request.get(tag::CTX_0);
    db::WorkItem work = must_pickup(pid, binary_to_hex(transaction_id.value));
    std::string base_url = state_smdp_address(work);

    // prepareDownloadResponse [33] SGP32-PrepareDownloadResponse: explicitly
    // tagged CHOICE with alternatives [0] downloadResponseOk, [1]
    // downloadResponseError, [2] compactDownloadResponseOk.
    Tlv prepare_download_response = request.get(tag::PrepareDownloadResponse);
    std::vector<Tlv> alternatives = prepare_download_response.children();
    if (alternatives.size() != 1)
        throw HandlerError("malformed prepareDownloadResponse");
    const Tlv &alternative = alternatives[0];

    if (alternative.tag == tag::CTX_C2 /* compactDownloadResponseOk */) {
        // IPA Capability "minimizeEsipaBytes" (optional) is not supported by
        // this eIM - degrade gracefully instead of failing the session.
        LOG_NOTICE("Unsupported compactDownloadResponseOk (minimizeEsipaBytes), Pid=", pid);
        db::work_finish(pid, procedure_error("unsupportedCompactFormat"),
                        binary_to_hex(request.encode()));
        HandlerResult result;
        Tlv error = Tlv::make_integer(tag::CTX_1, 127); // getBoundProfilePackageErrorEsipa
        result.response =
            Tlv::make(tag::GetBoundProfilePackageResponseEsipa, std::vector<Tlv>{error}).encode();
        return result;
    }
    if (alternative.tag == tag::CTX_C1 /* downloadResponseError */) {
        if (!db::work_finish(pid, procedure_error("downloadResponseError"),
                             binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
    }

    std::optional<es9p::GetBoundProfilePackageOk> es9_resp = es9p::get_bound_profile_package(
        base_url, transaction_id.value, prepare_download_response.encode(), pid);

    HandlerResult result;
    if (es9_resp) {
        // (in case IPA Capability minimizeEsipaBytes is used, the
        // transactionId has to be removed, however, this eIM does not
        // support the IPA capability minimizeEsipaBytes)
        std::vector<Tlv> ok_fields{
            Tlv::make(tag::CTX_0, es9_resp->transaction_id),
            Tlv::parse_all(es9_resp->bound_profile_package_tlv),
        };
        Tlv ok = Tlv::make(tag::CTX_C0, ok_fields); // getBoundProfilePackageOkEsipa
        result.response =
            Tlv::make(tag::GetBoundProfilePackageResponseEsipa, std::vector<Tlv>{ok}).encode();
    } else {
        if (!db::work_finish(pid, procedure_error("getBoundProfilePackageError"),
                             binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
        Tlv error = Tlv::make_integer(tag::CTX_1, 127); // getBoundProfilePackageErrorEsipa
        result.response =
            Tlv::make(tag::GetBoundProfilePackageResponseEsipa, std::vector<Tlv>{error}).encode();
    }
    return result;
}

// GSMA SGP.32, section 6.3.2.5
HandlerResult handle_cancelSession(const std::string &pid, const Tlv &request)
{
    // CancelSessionRequestEsipa ::= [65] SEQUENCE { transactionId [0],
    // cancelSessionResponse [1] SGP32-CancelSessionResponse }
    Tlv transaction_id = request.get(tag::CTX_0);
    db::WorkItem work = must_pickup(pid, binary_to_hex(transaction_id.value));
    std::string base_url = state_smdp_address(work);

    Tlv cancel_session_response = request.get(tag::CTX_C1);
    std::vector<Tlv> alternatives = cancel_session_response.children();
    if (alternatives.size() != 1)
        throw HandlerError("malformed cancelSessionResponse");
    const Tlv &alternative = alternatives[0];
    if (alternative.tag == tag::CTX_C2 /* compactCancelSessionResponseOk */) {
        // IPA Capability "minimizeEsipaBytes" (optional) is not supported by
        // this eIM - degrade gracefully instead of failing the session.
        LOG_NOTICE("Unsupported compactCancelSessionResponseOk (minimizeEsipaBytes), Pid=", pid);
        db::work_finish(pid, procedure_error("unsupportedCompactFormat"),
                        binary_to_hex(request.encode()));
        HandlerResult result;
        Tlv error = Tlv::make_integer(tag::CTX_1, 127); // cancelSessionError
        result.response =
            Tlv::make(tag::CancelSessionResponseEsipa, std::vector<Tlv>{error}).encode();
        return result;
    }
    bool response_ok = alternative.tag == tag::CTX_C0 /* cancelSessionResponseOk */;

    // The SGP.22 CancelSessionResponse is the 'BF41' tagged CHOICE around
    // the same alternatives.
    Bytes es9_cancel_session_response =
        Tlv::make(tag::CancelSessionResponse, std::vector<Tlv>{alternative}).encode();
    bool es9_ok =
        es9p::cancel_session(base_url, transaction_id.value, es9_cancel_session_response, pid);

    Json outcome = rest_utils::cancelSessionResponse_to_outcome(response_ok);
    if (!db::work_finish(pid, outcome, binary_to_hex(request.encode())))
        throw HandlerError("cannot finish work item");

    // CancelSessionResponseEsipa ::= [65] CHOICE { cancelSessionOk
    // SGP32-CancelSessionOk (empty SEQUENCE), cancelSessionError INTEGER }
    HandlerResult result;
    Tlv esipa_alternative = es9_ok ? Tlv::make(tag::CTX_C0, std::vector<Tlv>{})
                                   : Tlv::make_integer(tag::CTX_1, 127);
    result.response =
        Tlv::make(tag::CancelSessionResponseEsipa, std::vector<Tlv>{esipa_alternative}).encode();
    return result;
}

HandlerResult handle_provideEimPackageResult(const std::string &pid, const Tlv &content);

// Handle a single SGP32-PendingNotification alternative (see GSMA SGP.32,
// section 6.3.2.4).
// Extract the seqNumber from a PendingNotification's NotificationMetadata
// ('BF2F' -> seqNumber [0]).
std::optional<int64_t> notification_seq_number(const Tlv &notification)
{
    try {
        std::optional<Tlv> metadata;
        if (notification.tag == tag::ProfileInstallationResult) {
            if (auto data = notification.find(tag::ProfileInstallationResultData))
                metadata = data->find(tag::NotificationMetadata);
        } else {
            metadata = notification.find(tag::NotificationMetadata);
        }
        if (metadata) {
            if (auto seq = metadata->find(tag::CTX_0))
                return seq->as_integer();
        }
    } catch (const std::exception &) {
    }
    return std::nullopt;
}

void handle_pendingNotification(const std::string &pid, const Tlv &notification,
                                const Bytes &debug_encoded, std::vector<int64_t> *acks = nullptr)
{
    // SGP.32 5.14.6: everything delivered (and processed or discarded) in a
    // ProvideEimPackageResult is acknowledged by seqNumber so the eUICC can
    // remove it. The HandleNotificationEsipa path never acknowledges
    // (acks == nullptr there).
    if (acks) {
        if (std::optional<int64_t> seq = notification_seq_number(notification))
            acks->push_back(*seq);
    }
    if (notification.tag == tag::ProfileInstallationResult) {
        Tlv data = notification.get(tag::ProfileInstallationResultData);
        Tlv transaction_id = data.get(tag::CTX_0);
        Tlv metadata = data.get(tag::NotificationMetadata);
        // notificationAddress is the untagged UTF8String member of
        // NotificationMetadata
        Tlv notification_address = metadata.get(tag::UTF8STRING);
        std::string base_url = notification_address.as_string();

        // Under normal circumstances, the ProfileInstallationResult is sent
        // as the last message of the sub-procedure Profile Installation (see
        // also GSMA SGP.22, section 3.1.3.3). The eIM uses the result data
        // contained in this message to conclude the download and to make the
        // download results available to the REST API user. However, in rare
        // cases it is possible that a ProfileInstallationResult is received
        // way too late as part of the procedure Notification Delivery to
        // Notification Receivers (see also GSMA SGP.32, section 3.7). By
        // then the context in the eIM may be long gone. The eIM will be
        // unable to match the ProfileInstallationResult to any context but
        // it will forward it to the SMDP+ anyway.
        if (db::work_bind(pid, binary_to_hex(transaction_id.value))) {
            // A work item exists, forward the ProfileInstallationResult and
            // make its contents available to the REST API user
            if (es9p::handle_notification(base_url, notification.encode(), pid)) {
                Json outcome = rest_utils::profileInstallationResult_to_outcome(notification);
                db::work_finish(pid, outcome, binary_to_hex(debug_encoded));
            } else {
                db::work_finish(pid, procedure_error("handleNotificationError"),
                                binary_to_hex(debug_encoded));
            }
        } else {
            // No work item exists, forward the ProfileInstallationResult
            es9p::handle_notification(base_url, notification.encode(), pid);
        }
        return;
    }
    if (notification.tag == tag::SEQUENCE /* otherSignedNotification */) {
        // OtherSignedNotification ::= SEQUENCE { tbsOtherNotification
        // NotificationMetadata 'BF2F', ... }
        Tlv tbs_other_notification = notification.get(tag::NotificationMetadata);
        Tlv notification_address = tbs_other_notification.get(tag::UTF8STRING);
        es9p::handle_notification(notification_address.as_string(), notification.encode(), pid);
        return;
    }
    // IPA Capability "minimizeEsipaBytes" (optional) is not supported by
    // this eIM: a compact notification cannot be restored to its full form
    // (the eIM lacks the session data the restore needs), so it is logged
    // and skipped - never answered with an HTTP error that would abort the
    // whole exchange.
    (void)debug_encoded;
    LOG_NOTICE("Skipping unsupported compact PendingNotification "
               "(minimizeEsipaBytes), Tag=", notification.tag, ", Pid=", pid);
}

// GSMA SGP.32 v1.2, section 6.3.2.4:
//   HandleNotificationEsipa ::= [61] CHOICE {
//     pendingNotification [0] PendingNotification,
//     provideEimPackageResult [80] ProvideEimPackageResult }
// The [80] arm is an IMPLICIT re-tag of a type already tagged [80]: the
// wire is BF3D { BF50 { ... } } - TWO levels, not three. The [0] arm is an
// EXPLICIT A0 wrapper around the chosen PendingNotification alternative.
HandlerResult handle_handleNotification(const std::string &pid, const Tlv &request)
{
    std::vector<Tlv> alternatives = request.children();
    if (alternatives.size() != 1)
        throw HandlerError("malformed handleNotificationEsipa");
    const Tlv &alternative = alternatives[0];

    HandlerResult result;
    // 6.3.2.4: no response data; the HTTP layer answers 204 No Content.
    result.no_content = true;

    if (alternative.tag == tag::ProvideEimPackageResult) {
        // v1.2 provideEimPackageResult arm. The spec forbids
        // ePRAndNotifications inside this arm; the BF50 handler stays
        // lenient, we only log the violation.
        if (alternative.find(tag::SEQUENCE))
            LOG_NOTICE("ePRAndNotifications inside HandleNotificationEsipa "
                       "(forbidden by 6.3.2.4), processing leniently, Pid=", pid);
        handle_provideEimPackageResult(pid, alternative);
        return result;
    }

    if (alternative.tag == tag::CTX_C0) {
        // Either the v1.2 pendingNotification [0] wrapper (single child that
        // is a PendingNotification alternative) or a v1.0-flat
        // compactProfileInstallationResult (children A0 + 5F37). The child
        // structure disambiguates deterministically.
        std::vector<Tlv> inner;
        try {
            inner = alternative.children();
        } catch (const std::exception &) {
            inner.clear();
        }
        bool v12_wrapper =
            inner.size() == 1 &&
            (inner[0].tag == tag::ProfileInstallationResult || inner[0].tag == tag::SEQUENCE ||
             inner[0].tag == tag::CTX_C0 || inner[0].tag == tag::CTX_C1);
        if (v12_wrapper) {
            handle_pendingNotification(pid, inner[0], request.encode());
        } else {
            // v1.0-flat compact form: skipped gracefully (see
            // handle_pendingNotification).
            handle_pendingNotification(pid, alternative, request.encode());
        }
        return result;
    }

    // v1.0-flat pendingNotification alternatives directly under BF3D. This
    // leniency is deterministic (v1.2 only ever carries A0 or BF50 here),
    // so it is always accepted.
    bool is_pending_notification =
        alternative.tag == tag::ProfileInstallationResult ||
        alternative.tag == tag::CTX_C1 /* compactOtherSignedNotification */ ||
        // otherSignedNotification vs (v1.0-flat) ePRAndNotifications: both
        // untagged SEQUENCEs, disambiguated by the first member
        // (NotificationMetadata 'BF2F' vs EuiccPackageResult 'BF51').
        (alternative.tag == tag::SEQUENCE &&
         alternative.find(tag::NotificationMetadata).has_value());

    if (is_pending_notification) {
        handle_pendingNotification(pid, alternative, request.encode());
    } else {
        // v1.0-flat provideEimPackageResult content directly under BF3D.
        handle_provideEimPackageResult(pid, request);
    }
    return result;
}

// GSMA SGP.32, section 6.3.2.6
HandlerResult handle_getEimPackage(const std::string &pid, const Tlv &request)
{
    // EID validation (SGP.32 v1.2 6.3.2.6 eimPackageError values): absent ->
    // missingEid(4), wrong size -> invalidEid(3), unknown while
    // auto-registration is off -> eidNotFound(2).
    auto eim_package_error = [](int64_t code) {
        HandlerResult result;
        result.response = Tlv::make(tag::GetEimPackageResponse,
                                    std::vector<Tlv>{Tlv::make_integer(tag::INTEGER, code)})
                              .encode();
        return result;
    };
    std::optional<Tlv> eid_value = request.find(tag::APP_ICCID);
    if (!eid_value) {
        LOG_NOTICE("GetEimPackageRequest without eidValue, Pid=", pid);
        return eim_package_error(4); // missingEid
    }
    if (eid_value->value.size() != 16) {
        LOG_NOTICE("GetEimPackageRequest with malformed eidValue, Pid=", pid);
        return eim_package_error(3); // invalidEid
    }
    std::string eid_hex = binary_to_hex(eid_value->value);
    if (!config().eid_auto_register && !db::device_known(eid_hex)) {
        LOG_NOTICE("GetEimPackageRequest from unknown EID ", eid_hex,
                   " (eid_auto_register=false), Pid=", pid);
        return eim_package_error(2); // eidNotFound
    }

    // GetEimPackageRequest v1.2 (6.3.2.6): notifyStateChange [0] NULL,
    // stateChangeCause [1] INTEGER (new in v1.2), rPLMN [2] (moved from [1]).
    // v1.0-compat: under esipa_v10_compat a 3-octet [1] is an rPLMN (a
    // StateChangeCause INTEGER is 1 octet, a PLMN is always 3).
    std::optional<Tlv> notify_state_change = request.find(tag::CTX_0);
    std::optional<Tlv> state_change_cause = request.find(tag::CTX_1);
    std::optional<Tlv> rplmn = request.find(tag::CTX_2);
    if (config().esipa_v10_compat && !rplmn && state_change_cause &&
        state_change_cause->value.size() == 3) {
        rplmn = state_change_cause;
        state_change_cause = std::nullopt;
    }
    // 5.14.5: stateChangeCause is mandatory when notifyStateChange is
    // present - log a violation, stay lenient.
    if (notify_state_change && !state_change_cause)
        LOG_NOTICE("notifyStateChange without stateChangeCause (5.14.5 violation), ",
                   "EidValue=", eid_hex, ", Pid=", pid);

    std::string event = "GET EIM PACKAGE REQUEST";
    if (notify_state_change) {
        event += " (STATE CHANGE";
        if (state_change_cause)
            event += ", cause " + std::to_string(state_change_cause->as_integer());
        event += ")";
    }

    // Track the device activity. When the EID is seen for the very first
    // time, the eUICC is unknown on eIM side: queue the card initialization
    // orders so that this (and the following) GetEimPackageRequest polls
    // collect the card data shown on the device page.
    bool first_seen = db::device_touch(eid_hex, event, rplmn ? binary_to_hex(rplmn->value) : "");
    if (first_seen)
        create_card_init_orders(eid_hex);

    // notifyStateChange: the card asks the eIM to refresh its records.
    // Auto-queue ONE eDR refresh - deduplicated against pending eDRs, so a
    // card that sets the flag on every poll cannot queue an unbounded
    // stream of refresh orders.
    if (notify_state_change && !first_seen && !db::has_pending_order(eid_hex, "edr")) {
        LOG_NOTICE("Device reports state change, scheduling eDR refresh, eID=", eid_hex);
        db::rest_create("edr", eid_hex, Json{{"edr", Json{{"tagList", CARD_INIT_EDR_TAGLIST}}}});
    }

    std::optional<db::WorkItem> work = db::work_fetch(eid_hex, pid);

    Tlv response_alternative = Tlv::make_integer(tag::INTEGER, 1); // noEimPackageAvailable
    if (work) {
        auto package_error = [&](const char *code) {
            if (!db::work_finish(pid, procedure_error(code), binary_to_hex(request.encode())))
                throw HandlerError("cannot finish work item");
            return Tlv::make_integer(tag::INTEGER, 127); // undefinedError
        };

        if (work->facility == "download") {
            // ProfileDownloadTriggerRequest ::= [84] SEQUENCE {
            //   profileDownloadData [0] ProfileDownloadData OPTIONAL,
            //   eimTransactionId [2] TransactionId OPTIONAL }
            // The [0] tags a CHOICE, so it is EXPLICIT: the wire is
            // BF54 { A0 { <alternative> } 82 <tid> }. Under DIRECT download
            // the eimTransactionId is the ONLY correlation handle the eIM
            // controls (2.11.1.3: the IPA SHALL echo it in the result) - the
            // eIM never sees the SM-DP+ TransactionId.
            std::optional<Tlv> download_data;
            const Json &order = work->order;
            if (order.is_object() && order.contains("download") &&
                order["download"].is_object()) {
                const Json &dl = order["download"];
                if (dl.contains("activationCode") && dl["activationCode"].is_string()) {
                    download_data = Tlv::make(
                        tag::CTX_C0,
                        std::vector<Tlv>{Tlv::make_string(
                            tag::CTX_0, dl["activationCode"].get<std::string>())});
                } else if (dl.contains("contactDefaultSmdp") &&
                           dl["contactDefaultSmdp"].is_boolean() &&
                           dl["contactDefaultSmdp"].get<bool>()) {
                    download_data = Tlv::make(
                        tag::CTX_C0, std::vector<Tlv>{Tlv::make_null(tag::CTX_1)});
                }
            }
            if (download_data) {
                Bytes eim_transaction_id = random_bytes(16);
                std::string tid_hex = binary_to_hex(eim_transaction_id);
                db::work_bind(pid, tid_hex);
                db::work_update(pid, Json{{"eimTransactionId", tid_hex}});
                // Registry entry so the BF54 result finds this order across
                // reconnects and eIM restarts (counterValue not applicable).
                db::pending_package_add(tid_hex, eid_hex, 0, work->resource_id);
                response_alternative = Tlv::make(
                    tag::ProfileDownloadTriggerRequest,
                    std::vector<Tlv>{*download_data,
                                     Tlv::make(tag::CTX_2, eim_transaction_id)});
            } else {
                response_alternative = package_error("badOrder");
            }
        } else if (work->facility == "psmo" || work->facility == "eco") {
            Bytes transaction_id = random_bytes(16);
            db::work_bind(pid, binary_to_hex(transaction_id));
            std::optional<Tlv> package_signed =
                work->facility == "psmo"
                    ? rest_utils::psmo_order_to_euiccPackageSigned(work->order, eid_value->value,
                                                                   transaction_id)
                    : rest_utils::eco_order_to_euiccPackageSigned(work->order, eid_value->value,
                                                                  transaction_id);
            if (!package_signed) {
                response_alternative =
                    package_error(work->facility == "psmo" ? "badPsmo" : "badEco");
            } else {
                // Record the BUILT package: its counterValue is what the
                // result must echo (the global counter may tick further),
                // and the persistent registry lets a late result find this
                // order across reconnects and eIM restarts.
                if (auto built_counter = package_signed->find(tag::CTX_1)) {
                    db::work_update(pid,
                                    Json{{"counterValue", built_counter->as_integer()},
                                         {"eimTransactionId", binary_to_hex(transaction_id)}});
                    db::pending_package_add(binary_to_hex(transaction_id), eid_hex,
                                            static_cast<long>(built_counter->as_integer()),
                                            work->resource_id);
                }
                Bytes signature =
                    crypto::sign_euiccPackageSigned(package_signed->encode(), eid_hex);
                // EuiccPackageRequest ::= [81] SEQUENCE { euiccPackageSigned,
                // eimSignature '5F37' }
                response_alternative = Tlv::make(
                    tag::EuiccPackageRequest,
                    std::vector<Tlv>{*package_signed, Tlv::make(tag::APP_SIGNATURE, signature)});
            }
        } else if (work->facility == "edr") {
            std::optional<Tlv> data_request =
                rest_utils::edr_order_to_ipaEuiccDataRequest(work->order);
            if (!data_request) {
                response_alternative = package_error("badEdr");
            } else {
                // Append eimTransactionId [3] '83' (v1.2) and bind it so the
                // IpaEuiccDataResponse can be correlated across reconnects.
                Bytes eim_transaction_id = random_bytes(16);
                std::string tid_hex = binary_to_hex(eim_transaction_id);
                db::work_bind(pid, tid_hex);
                db::pending_package_add(tid_hex, eid_hex, 0, work->resource_id);
                Bytes value = data_request->value;
                Bytes tid_tlv = Tlv::make(tag::CTX_3, eim_transaction_id).encode();
                value.insert(value.end(), tid_tlv.begin(), tid_tlv.end());
                response_alternative = Tlv(tag::IpaEuiccDataRequest, value);
            }
        } else if (work->facility == "ipaconfig") {
            // custom IPAe applet configuration (see the ipaConfigRequest
            // alternative of the GetEimPackageResponse in
            // asn1/sgp.32-1.2-Final_IPAe_configuration.asn)
            Bytes transaction_id = random_bytes(16);
            db::work_bind(pid, binary_to_hex(transaction_id));
            std::optional<Tlv> request_signed =
                rest_utils::ipaconfig_order_to_ipaConfigRequestSigned(work->order,
                                                                      eid_value->value,
                                                                      transaction_id);
            if (!request_signed) {
                response_alternative = package_error("badIpaConfig");
            } else {
                // The eimSignature follows the EuiccPackageRequest convention
                // (signature over the signed part concatenated with the
                // associationToken IE).
                Bytes signature =
                    crypto::sign_euiccPackageSigned(request_signed->encode(), eid_hex);
                // IpaConfigRequest ::= [PRIVATE 10] SEQUENCE {
                //   ipaConfigRequestSigned, eimSignature '5F37' }
                response_alternative = Tlv::make(
                    tag::IpaConfigRequest,
                    std::vector<Tlv>{*request_signed, Tlv::make(tag::APP_SIGNATURE, signature)});
            }
        } else {
            response_alternative = package_error("badOrder");
        }
    }

    HandlerResult result;
    result.response =
        Tlv::make(tag::GetEimPackageResponse, std::vector<Tlv>{response_alternative}).encode();
    return result;
}

// Extract the transactionId from an EuiccPackageResult alternative
// (euiccPackageResultSigned [A0] / euiccPackageErrorSigned [A1]).
std::string transactionId_from_euiccPackageResult(const Tlv &package_result_alt)
{
    if (package_result_alt.tag != tag::CTX_C0 && package_result_alt.tag != tag::CTX_C1)
        return "";
    std::optional<Tlv> data = package_result_alt.find(tag::SEQUENCE);
    if (!data)
        return "";
    std::optional<Tlv> transaction_id = data->find(tag::CTX_2);
    if (!transaction_id)
        return "";
    return binary_to_hex(transaction_id->value);
}

// Handle an EuiccPackageResult: everything from the handling of the work
// items down to signature checks and the generation of an appropriate
// outcome for the REST API.
void handle_euiccPackageResult(const std::string &pid, const Tlv &package_result,
                               const Bytes &debug_encoded, std::vector<int64_t> *acks = nullptr)
{
    // The 'BF51' wrapper carries one alternative: euiccPackageResultSigned
    // [A0], euiccPackageErrorSigned [A1] or euiccPackageErrorUnsigned [A2].
    std::vector<Tlv> alternatives = package_result.children();
    if (alternatives.size() != 1)
        throw HandlerError("malformed euiccPackageResult");
    const Tlv &alternative = alternatives[0];

    std::string transaction_id_hex = transactionId_from_euiccPackageResult(alternative);

    // Locate the pending package: the live work item first, then the
    // persistent registry (a late result - e.g. after an eIM restart, or the
    // rollback follow-up EPR of SGP.32 3.3.2 that arrives with the same
    // counterValue and an incremented seqNumber after the order finished).
    std::optional<db::WorkItem> work = db::work_pickup(pid, transaction_id_hex);
    std::optional<db::PendingPackage> registered;
    if (!transaction_id_hex.empty())
        registered = db::pending_package_find(transaction_id_hex);
    std::string eid_value = work ? work->eid_value
                                 : (registered ? registered->eid_value : std::string());
    if (eid_value.empty()) {
        LOG_NOTICE("EuiccPackageResult matches no work item and no registered package, "
                   "TransactionId=", transaction_id_hex, ", Pid=", pid);
        return;
    }
    db::device_touch(eid_value, "EUICC PACKAGE RESULT");

    if (!crypto::verify_euiccPackageResultSigned(alternative, eid_value)) {
        if (work)
            db::work_finish(pid, procedure_error("euiccSignatureInvalid"),
                            binary_to_hex(debug_encoded));
        return;
    }

    // Sequence number gate (SGP.32 2.11.2.1 / 3.3.1 step 11): a result whose
    // seqNumber is not greater than the last processed one is a replay -
    // discarded, but still acknowledged so the eUICC removes it.
    std::optional<Tlv> data;
    std::optional<int64_t> seq_number;
    if (alternative.tag == tag::CTX_C0 || alternative.tag == tag::CTX_C1) {
        data = alternative.find(tag::SEQUENCE);
        if (!data)
            throw HandlerError("malformed euiccPackageResult");
        if (auto seq = data->find(tag::CTX_3))
            seq_number = seq->as_integer();
    }
    if (seq_number) {
        if (acks)
            acks->push_back(*seq_number);
        std::optional<Json> stored = db::euicc_param_get(eid_value, "seqNumber");
        if (stored && stored->is_number_integer() && *seq_number <= stored->get<long>()) {
            LOG_NOTICE("Discarding replayed EuiccPackageResult, SeqNumber=", *seq_number,
                       ", StoredSeqNumber=", stored->get<long>(), ", eID=", eid_value);
            return; // discarded-but-acked; a live work item stays pending
        }
        db::euicc_param_set(eid_value, "seqNumber", Json(*seq_number));
    }

    Json outcome;
    if (data) {
        // Verify the counterValue reported by the IPAd against the counter
        // recorded for the BUILT package (work item state / registry) - the
        // global stored counter may have ticked further for a rebuilt or
        // subsequent package. Fallback: the global counter (legacy).
        bool counter_ok = false;
        std::optional<Tlv> counter_value = data->find(tag::CTX_1);
        std::optional<long> expected;
        if (work && work->state.is_object() && work->state.contains("counterValue") &&
            work->state["counterValue"].is_number_integer())
            expected = work->state["counterValue"].get<long>();
        else if (registered)
            expected = registered->counter_value;
        else if (std::optional<Json> counter_eim = db::euicc_param_get(eid_value, "counterValue");
                 counter_eim && counter_eim->is_number_integer())
            expected = counter_eim->get<long>();
        if (counter_value && expected && counter_value->as_integer() == *expected) {
            counter_ok = true;
        } else if (counter_value && expected) {
            LOG_ERROR("invalid euiccPackageResultSigned, counterValue mismatch: ",
                      "CounterValueIpad=", counter_value->as_integer(),
                      ", CounterValueEim=", *expected);
        }

        if (!counter_ok) {
            outcome = Json::array(
                {Json{{"euiccPackageErrorCode", "counterValueMismatch"}}});
        } else if (alternative.tag == tag::CTX_C0) {
            outcome = rest_utils::euiccPackageResultDataSigned_to_outcome(*data);
            // keep the installed profiles shown on the device page current
            capture_profiles_from_outcome(outcome, eid_value);
        } else {
            std::optional<Tlv> error_code = data->find(tag::INTEGER);
            Json code = error_code ? rest_utils::euicc_package_error_code(error_code->as_integer())
                                   : Json("undefinedError");
            outcome = Json::array({Json{{"euiccPackageErrorCode", code}}});
        }
    } else {
        // euiccPackageErrorUnsigned
        outcome = Json::array({Json{{"euiccPackageErrorCode", "undefinedError"}}});
    }

    if (work) {
        db::work_finish(pid, outcome, binary_to_hex(debug_encoded));
    } else if (registered) {
        // Late result: annotate the original order's outcome (e.g. the
        // rollback follow-up EPR).
        LOG_NOTICE("Late EuiccPackageResult appended to order ", registered->resource_id,
                   " (rollback follow-up or post-restart delivery), eID=", eid_value);
        db::rest_append_outcome(registered->resource_id, outcome);
    }
}

// GSMA SGP.32 v1.2, section 2.11.2.3: ProfileDownloadTriggerResult (BF54)
// reports the outcome of a DIRECT profile download:
//   [84] SEQUENCE { eimTransactionId [2] OPTIONAL, CHOICE {
//     profileInstallationResult [55] ProfileInstallationResult,
//     profileDownloadError SEQUENCE { profileDownloadErrorReason [0]
//       INTEGER { ecallActive(104), undefinedError(127) },
//       errorResponse OCTET STRING OPTIONAL } } }
// The eIM's duty here is correlation and outcome recording ONLY
// (5.14.6/5.14.7: "manage the eIM Packages pending for the eUICC"): in
// direct mode the IPA posts the ES9+ HandleNotification itself (3.2.3.1
// step 14) - forwarding from this path would risk double delivery.
void handle_profileDownloadTriggerResult(const std::string &pid, const Tlv &result,
                                         const Bytes &debug_encoded)
{
    std::optional<Tlv> tid = result.find(tag::CTX_2);
    std::string tid_hex = tid ? binary_to_hex(tid->value) : "";

    Json outcome;
    if (std::optional<Tlv> pir = result.find(tag::ProfileInstallationResult)) {
        outcome = rest_utils::profileInstallationResult_to_outcome(*pir);
    } else if (std::optional<Tlv> error = result.find(tag::SEQUENCE)) {
        std::optional<Tlv> reason = error->find(tag::CTX_0);
        Json entry = Json{{"profileDownloadErrorReason",
                           rest_utils::named_integer(reason ? reason->as_integer() : 127,
                                                     {{104, "ecallActive"},
                                                      {127, "undefinedError"}})}};
        // 2.11.2.3: the errorResponse content for a JSON-bound ES9+ error is
        // FFS - keep it opaque.
        if (std::optional<Tlv> error_response = error->find(tag::OCTET_STRING))
            entry["errorResponse"] = binary_to_hex(error_response->value);
        outcome = Json::array({Json{{"profileDownloadError", entry}}});
    } else {
        outcome = Json::array({Json{{"profileDownloadError",
                                     Json{{"profileDownloadErrorReason", "undefinedError"}}}}});
    }

    std::optional<db::WorkItem> work = db::work_pickup(pid, tid_hex);
    if (work) {
        db::device_touch(work->eid_value, "PROFILE DOWNLOAD TRIGGER RESULT");
        db::work_finish(pid, outcome, binary_to_hex(debug_encoded));
        return;
    }
    // Late result (reconnect under a new pid + lost binding, or an eIM
    // restart): the registry still knows the order.
    if (!tid_hex.empty()) {
        if (std::optional<db::PendingPackage> registered = db::pending_package_find(tid_hex)) {
            db::device_touch(registered->eid_value, "PROFILE DOWNLOAD TRIGGER RESULT");
            LOG_NOTICE("Late ProfileDownloadTriggerResult appended to order ",
                       registered->resource_id, ", Pid=", pid);
            db::rest_append_outcome(registered->resource_id, outcome);
            db::pending_package_remove(tid_hex);
            return;
        }
    }
    LOG_NOTICE("ProfileDownloadTriggerResult matches no order, TransactionId=", tid_hex,
               ", Pid=", pid);
}

// GSMA SGP.32 v1.2, section 6.3.2.7:
//   ProvideEimPackageResult ::= [80] SEQUENCE {
//     eidValue [APPLICATION 26] Octet16 OPTIONAL,
//     eimPackageResult EimPackageResult }
// where eimPackageResult is an UNTAGGED CHOICE member - the chosen
// alternative (BF51 / 30 / BF52 / BF54 / A0 error / vendor EA) appears
// DIRECTLY under BF50; v1.2 adds no extra nesting level. A v1.2 message
// carrying a bare euiccPackageResult without eidValue is byte-identical to
// the v1.0 encoding, so dialect handling is per-arm, not per-message.
HandlerResult handle_provideEimPackageResult(const std::string &pid, const Tlv &request)
{
    // seqNumbers of everything delivered in this call (results and
    // notifications, processed or discarded) - echoed back as
    // EimAcknowledgements in request order (SGP.32 5.14.6).
    std::vector<int64_t> acks;

    std::vector<Tlv> alternatives = request.children();
    // v1.2: consume an optional leading eidValue (also a work-item recovery
    // key next to pid/transactionId).
    std::string eid_hint;
    if (!alternatives.empty() && alternatives[0].tag == tag::APP_ICCID) {
        eid_hint = binary_to_hex(alternatives[0].value);
        db::device_touch(eid_hint, "PROVIDE EIM PACKAGE RESULT");
        alternatives.erase(alternatives.begin());
    }
    if (alternatives.size() != 1)
        throw HandlerError("malformed provideEimPackageResult");
    const Tlv &alternative = alternatives[0];

    if (alternative.tag == tag::EuiccPackageResult) {
        handle_euiccPackageResult(pid, alternative, request.encode(), &acks);
    } else if (alternative.tag == tag::SEQUENCE /* ePRAndNotifications */) {
        // Handle the euiccPackageResult first,
        Tlv package_result = alternative.get(tag::EuiccPackageResult);
        handle_euiccPackageResult(pid, package_result, request.encode(), &acks);
        // then forward the notifications. v1.2 (the 30 arm's second child):
        // notificationList [0] 'A0' = PendingNotificationList directly.
        // v1.0: notificationList [43] 'BF2B' RetrieveNotificationsListResponse
        // (an explicitly tagged CHOICE). The second child disambiguates the
        // two dialects deterministically.
        if (std::optional<Tlv> v12_list = alternative.find(tag::CTX_C0)) {
            for (const Tlv &notification : v12_list->children())
                handle_pendingNotification(pid, notification, request.encode(), &acks);
        } else if (std::optional<Tlv> v10_list =
                       alternative.find(tag::RetrieveNotificationsListResponse)) {
            std::vector<Tlv> list_alternatives = v10_list->children();
            if (list_alternatives.size() == 1 && list_alternatives[0].tag == tag::CTX_C0) {
                for (const Tlv &notification : list_alternatives[0].children())
                    handle_pendingNotification(pid, notification, request.encode(), &acks);
            } else if (list_alternatives.size() == 1 && list_alternatives[0].tag == tag::CTX_1) {
                LOG_NOTICE("Ipad is reporting a problem to retrieve notifications, ",
                           "NotificationsListResultError=", list_alternatives[0].as_integer(),
                           ", Pid=", pid);
            } else {
                LOG_NOTICE("RetrieveNotificationsListResponse with unhandled object, Pid=", pid);
            }
        } else {
            LOG_NOTICE("ePRAndNotifications without notification list, Pid=", pid);
        }
    } else if (alternative.tag == tag::CTX_C0 /* eimPackageResultResponseError (v1.2) */) {
        // EimPackageResultResponseError ::= SEQUENCE {
        //   eimTransactionId [0] TransactionId OPTIONAL, code INTEGER }
        std::optional<Tlv> tid = alternative.find(tag::CTX_0);
        std::optional<Tlv> code = alternative.find(tag::INTEGER);
        db::WorkItem work = must_pickup(pid, tid ? binary_to_hex(tid->value) : "");
        Json outcome = Json::array(
            {Json{{"eimPackageError",
                   rest_utils::eim_package_error(code ? code->as_integer() : 127)}}});
        if (!db::work_finish(pid, outcome, binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
    } else if (alternative.tag == tag::IpaEuiccDataResponse) {
        // drive-by store the eUICC public key so that we can use it later to
        // sign PSMOs or eCOs. Correlate by the echoed eimTransactionId when
        // present ('87' in the data arm, '80' in the v1.2 error arm) - pid
        // alone breaks across reconnects.
        std::string tid_hex;
        if (std::optional<Tlv> data_arm = alternative.find(tag::CTX_C0)) {
            if (auto tid = data_arm->find(tag::CTX_7))
                tid_hex = binary_to_hex(tid->value);
        } else if (std::optional<Tlv> error_arm = alternative.find(tag::CTX_C1)) {
            if (auto tid = error_arm->find(tag::CTX_0))
                tid_hex = binary_to_hex(tid->value);
        }
        db::WorkItem work = must_pickup(pid, tid_hex);
        db::device_touch(work.eid_value, "EUICC DATA RESPONSE");
        std::vector<Tlv> data_alternatives = alternative.children();
        if (data_alternatives.size() != 1)
            throw HandlerError("malformed ipaEuiccDataResponse");
        const Tlv &data_alternative = data_alternatives[0];
        if (data_alternative.tag == tag::CTX_C0 /* ipaEuiccData */) {
            std::optional<Tlv> eum_cert = data_alternative.find(tag::CTX_C5);
            std::optional<Tlv> euicc_cert = data_alternative.find(tag::CTX_C6);
            // We need the eumCertificate and the euiccCertificate, if one of
            // the two is missing, we can not proceed (the certificates are
            // implicitly re-tagged SEQUENCEs).
            if (eum_cert && euicc_cert) {
                crypto::store_euicc_pubkey(Tlv(tag::SEQUENCE, eum_cert->value).encode(),
                                           Tlv(tag::SEQUENCE, euicc_cert->value).encode(),
                                           work.eid_value);
            }
            // capture the card data shown on the device page
            capture_ipa_euicc_data(data_alternative, work.eid_value);

            // v1.2 IpaEuiccData: notificationsList [0] 'A0' is a
            // PendingNotificationList - forward each entry so notifications
            // fetched via eDR actually reach their Notification Receivers.
            if (auto notifications = data_alternative.find(tag::CTX_C0)) {
                for (const Tlv &notification : notifications->children())
                    handle_pendingNotification(pid, notification, request.encode(), &acks);
            }
            // euiccPackageResultList [2] 'A2': orphan EuiccPackageResults.
            // Matching them to their orders needs the persistent
            // pending-package registry (result-bookkeeping milestone); until
            // then their presence is logged.
            if (auto epr_list = data_alternative.find(tag::CTX_C2)) {
                LOG_NOTICE("IpaEuiccData carries euiccPackageResultList (",
                           epr_list->children().size(),
                           " entries) - orphan EPR matching pending, Pid=", pid);
            }
        }
        Json outcome = rest_utils::ipaEuiccDataResponse_to_outcome(data_alternative);
        db::work_finish(pid, outcome, binary_to_hex(request.encode()));
    } else if (alternative.tag == tag::IpaConfigResult) {
        // Result of a custom IPAe applet configuration request (ipaconfig
        // facility), see the IpaConfigResult definition in
        // asn1/sgp.32-1.2-Final_IPAe_configuration.asn.
        std::string transaction_id_hex =
            rest_utils::transactionId_from_ipaConfigResult(alternative);
        db::WorkItem work = must_pickup(pid, transaction_id_hex);
        db::device_touch(work.eid_value, "IPA CONFIG RESULT");
        Json outcome = rest_utils::ipaConfigResult_to_outcome(alternative);
        if (!db::work_finish(pid, outcome, binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
    } else if (alternative.tag == tag::ProfileDownloadTriggerResult) {
        handle_profileDownloadTriggerResult(pid, alternative, request.encode());
    } else if (alternative.tag == tag::INTEGER /* eimPackageError (v1.0) */) {
        Json outcome = Json::array(
            {Json{{"eimPackageError", rest_utils::eim_package_error(alternative.as_integer())}}});
        if (!db::work_finish(pid, outcome, binary_to_hex(request.encode())))
            throw HandlerError("cannot finish work item");
    } else {
        throw HandlerError("malformed provideEimPackageResult");
    }

    // ProvideEimPackageResultResponse ::= [80] CHOICE {
    //   eimAcknowledgements [83], emptyResponse SEQUENCE {},
    //   provideEimPackageResultError INTEGER } (v1.2 6.3.2.7).
    // Acknowledge the seqNumbers processed (or discarded) in this call, in
    // request order, so the eUICC removes the stored results/notifications
    // (SGP.32 5.14.6) - without acks the card may re-deliver them forever.
    HandlerResult result;
    Tlv response_alternative = Tlv::make(tag::SEQUENCE, std::vector<Tlv>{}); // emptyResponse
    if (!acks.empty()) {
        std::vector<Tlv> entries;
        for (int64_t seq : acks)
            entries.push_back(Tlv::make_integer(tag::CTX_0, seq));
        response_alternative = Tlv::make(tag::EimAcknowledgements, entries);
    }
    result.response = Tlv::make(tag::ProvideEimPackageResultResponse,
                                std::vector<Tlv>{response_alternative})
                          .encode();
    return result;
}

} // namespace

HandlerResult handle_asn1(const std::string &pid, const Tlv &request)
{
    switch (request.tag) {
    case tag::InitiateAuthenticationRequestEsipa:
        return handle_initiateAuthentication(pid, request);
    case tag::AuthenticateClientRequestEsipa:
        return handle_authenticateClient(pid, request);
    case tag::GetBoundProfilePackageRequestEsipa:
        return handle_getBoundProfilePackage(pid, request);
    case tag::CancelSessionRequestEsipa:
        return handle_cancelSession(pid, request);
    case tag::HandleNotificationEsipa:
        return handle_handleNotification(pid, request);
    case tag::GetEimPackageRequest:
        return handle_getEimPackage(pid, request);
    case tag::ProvideEimPackageResult:
        return handle_provideEimPackageResult(pid, request);
    default:
        // Unsupported request
        db::work_finish(pid, procedure_error("abortedOrder"), "unsupported");
        LOG_INFO("Handling of IPAd request failed, the request type is unsupported, Pid=", pid);
        HandlerResult result;
        result.unsupported = true;
        return result;
    }
}

} // namespace esipa
} // namespace eim
