/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * OP.buildPayload (webui/src/op-client.js) for every facility and order
 * kind. The expected DER is what the eIM's own encoders in
 * src/rest_utils.cpp (psmo/eco/edr/ipaconfig) and src/esipa_handler.cpp
 * (download) produce for the same logical order, and what
 * order_from_payload() in src/op_server.cpp decodes back into that order;
 * the vectors also pinned in tests/test_rest_utils.cpp are marked. Inputs
 * the C++ encoders reject are rejected here too.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";

import { TLV } from "../../webui/src/tlv.js";
import { OP } from "../../webui/src/op-client.js";

const ICCID = "989444999999990920F3";
const ICCID2 = "989444999999990921F3";
const PKID = "F54172BDF98A95D65CBEB88A38A1C11D800A85C3";
const EIM_ID = "1.3.6.1.4.1.3.66666.1.800.10";
// minimal SubjectPublicKeyInfo / Certificate shapes (tests/test_rest_utils.cpp)
const SPKI = "3009300306012A030200FF";
const CERT = "300E300306012A300306012A030200FF";

const configFile = name => new URL("../../config/" + name, import.meta.url);
const payloadHex = (facility, order) => TLV.hex(TLV.encode(OP.buildPayload(facility, order)));
const pem = (label, hex) => "-----BEGIN " + label + "-----\n" +
    Buffer.from(hex, "hex").toString("base64").replace(/(.{64})/g, "$1\n") +
    "\n-----END " + label + "-----\n";
const utf8Hex = text => TLV.hex(new TextEncoder().encode(text));
// DER TLV in hex, short or 0x81/0x82 length form
const derHex = (tagHex, contentHex) => {
  const length = contentHex.length / 2;
  const lengthHex = length < 0x80 ? length.toString(16).padStart(2, "0")
                  : length < 0x100 ? "81" + length.toString(16).padStart(2, "0")
                  : "82" + length.toString(16).padStart(4, "0");
  return tagHex + lengthHex.toUpperCase() + contentHex;
};

function expectPayloads(facility, cases) {
  for (const [name, order, expected] of cases) {
    it(name, () => assert.equal(payloadHex(facility, order), expected));
  }
}

function expectRejected(facility, cases) {
  for (const [name, order, error] of cases) {
    it("rejects " + name, () => assert.throws(() => OP.buildPayload(facility, order), error));
  }
}

describe("psmo: EuiccPackage psmoList", () => {
  expectPayloads("psmo", [
    ["enable", { psmo: [{ enable: { iccid: ICCID, rollback: false } }] },
     "A00EA30C5A0A989444999999990920F3"], // test_rest_utils.cpp
    ["enable with rollback", { psmo: [{ enable: { iccid: ICCID, rollback: true } }] },
     "A010A30E5A0A989444999999990920F30500"], // test_rest_utils.cpp
    ["disable", { psmo: [{ disable: { iccid: ICCID } }] },
     "A00EA40C5A0A989444999999990920F3"],
    ["delete", { psmo: [{ delete: { iccid: ICCID } }] },
     "A00EA50C5A0A989444999999990920F3"],
    ["listProfileInfo without parameters", { psmo: [{ listProfileInfo: {} }] },
     "A003BF2D00"],
    ["listProfileInfo by ICCID with tagList",
     { psmo: [{ listProfileInfo: { searchCriteria: { iccid: ICCID }, tagList: "5A9F70" } }] },
     "A016BF2D13A00C5A0A989444999999990920F35C035A9F70"], // test_rest_utils.cpp
    ["listProfileInfo by ISD-P AID",
     { psmo: [{ listProfileInfo: { searchCriteria: { isdpAid: "A0000005591010FFFFFFFF8900001100" } } }] },
     "A017BF2D14A0124F10A0000005591010FFFFFFFF8900001100"],
    ["listProfileInfo with tagList only", { psmo: [{ listProfileInfo: { tagList: "5A4F9F70" } }] },
     "A009BF2D065C045A4F9F70"],
    ["getRAT", { psmo: [{ getRAT: {} }] }, "A002A600"], // test_rest_utils.cpp
    ["configureImmediateEnable with flag and address",
     { psmo: [{ configureImmediateEnable: { immediateEnableFlag: true, defaultSmdpAddress: "smdp.example.com" } }] },
     "A016A71480008210736D64702E6578616D706C652E636F6D"], // test_rest_utils.cpp
    ["configureImmediateEnable with flag",
     { psmo: [{ configureImmediateEnable: { immediateEnableFlag: true } }] },
     "A004A7028000"], // test_rest_utils.cpp
    ["configureImmediateEnable without flag",
     { psmo: [{ configureImmediateEnable: { immediateEnableFlag: false } }] },
     "A002A700"],
    ["setFallbackAttribute", { psmo: [{ setFallbackAttribute: { iccid: ICCID } }] },
     "A00EA80C5A0A989444999999990920F3"], // test_rest_utils.cpp
    ["unsetFallbackAttribute", { psmo: [{ unsetFallbackAttribute: {} }] },
     "A002A900"], // test_rest_utils.cpp
    ["setDefaultDpAddress", { psmo: [{ setDefaultDpAddress: { defaultDpAddress: "dp.x" } }] },
     "A009BF6506800464702E78"], // test_rest_utils.cpp
    ["setDefaultDpAddress clearing the address",
     { psmo: [{ setDefaultDpAddress: { defaultDpAddress: "" } }] },
     "A005BF65028000"],
    ["a batch in submission order",
     { psmo: [{ listProfileInfo: { tagList: "5A" } }, { getRAT: {} },
              { enable: { iccid: ICCID, rollback: false } }, { disable: { iccid: ICCID2 } }] },
     "A024BF2D035C015AA600A30C5A0A989444999999990920F3A40C5A0A989444999999990921F3"],
    ["one enable, one disable and a delete",
     { psmo: [{ disable: { iccid: ICCID2 } }, { enable: { iccid: ICCID, rollback: false } },
              { delete: { iccid: ICCID2 } }] },
     "A02AA40C5A0A989444999999990921F3A30C5A0A989444999999990920F3A50C5A0A989444999999990921F3"],
  ]);

  // package ordering constraints, SGP.32 2.11.1.1.3
  expectRejected("psmo", [
    ["two enables", { psmo: [{ enable: { iccid: ICCID, rollback: false } },
                             { enable: { iccid: ICCID2, rollback: false } }] },
     /more than one enable\/disable/],
    ["two disables", { psmo: [{ disable: { iccid: ICCID } }, { disable: { iccid: ICCID2 } }] },
     /more than one enable\/disable/],
    ["listProfileInfo after a state change",
     { psmo: [{ delete: { iccid: ICCID } }, { listProfileInfo: {} }] },
     /listProfileInfo after a state-changing PSMO/],
    ["enable with rollback combined with delete",
     { psmo: [{ enable: { iccid: ICCID, rollback: true } }, { delete: { iccid: ICCID2 } }] },
     /rollback cannot be combined with delete/],
    ["an unknown PSMO", { psmo: [{ bogus: {} }] }, /unsupported PSMO: bogus/],
    ["a profileClass search criterion",
     { psmo: [{ listProfileInfo: { searchCriteria: { profileClass: "01" } } }] },
     /unsupported listProfileInfo search criteria/],
    ["a malformed ICCID", { psmo: [{ disable: { iccid: "98944" } }] }, /bad hex string/],
  ]);
});

describe("eco: EuiccPackage ecoList", () => {
  expectPayloads("eco", [
    ["addEim from raw EimConfigurationData",
     { eco: [{ addEim: { eimConfigurationData: "3005800365494D" } }] },
     "A107A805800365494D"], // test_rest_utils.cpp
    ["updateEim from raw EimConfigurationData",
     { eco: [{ updateEim: { eimConfigurationData: "3005800365494D" } }] },
     "A107AA05800365494D"], // test_rest_utils.cpp
    ["deleteEim", { eco: [{ deleteEim: { eimId: "otherEim" } }] },
     "A10CA90A80086F7468657245696D"], // test_rest_utils.cpp
    ["listEim", { eco: [{ listEim: {} }] }, "A102AB00"], // test_rest_utils.cpp
    ["deleteEim + listEim", { eco: [{ deleteEim: { eimId: "old" } }, { listEim: {} }] },
     "A109A90580036F6C64AB00"],
    ["addEim from every structured field", { eco: [{ addEim: {
      eimId: EIM_ID, eimFqdn: "eim.example.com", eimIdType: "oid",
      counterValue: 0, associationToken: -1, eimPublicKey: SPKI,
      eimSupportedProtocols: ["eimRetrieveHttps", "eimInjectHttps"],
      euiccCiPKId: PKID, indirectProfileDownload: true } }] },
     "A163A861801C312E332E362E312E342E312E332E36363636362E312E3830302E3130" +
     "810F65696D2E6578616D706C652E636F6D8201018301008401FF" +
     "A50BA009300306012A030200FF870205A08814" + PKID + "8900"], // test_rest_utils.cpp
    ["addEim with eimIdType fqdn, PEM key and certificate, all protocols",
     { eco: [{ addEim: {
       eimId: "eim.example.com", eimIdType: "fqdn", counterValue: 5, associationToken: 7,
       eimPublicKey: pem("PUBLIC KEY", SPKI), tlsCertificate: pem("CERTIFICATE", CERT),
       eimSupportedProtocols: ["eimProprietary", "eimInjectCoaps", "eimRetrieveCoaps",
                               "eimRetrieveHttps", "eimInjectHttps"] } }] },
     "A13FA83D800F65696D2E6578616D706C652E636F6D820102830105840107" +
     "A50BA009300306012A030200FFA610A10E300306012A300306012A030200FF870203F8"],
    ["addEim with eimIdType proprietary and one protocol", { eco: [{ addEim: {
      eimId: "myEim", eimFqdn: "eim.example.com", eimIdType: "proprietary", counterValue: 1,
      eimPublicKey: SPKI, eimSupportedProtocols: ["eimRetrieveCoaps"] } }] },
     "A131A82F80056D7945696D810F65696D2E6578616D706C652E636F6D820103830101" +
     "A50BA009300306012A030200FF87020640"],
    ["addEim with the full eimIdType name", { eco: [{ addEim: {
      eimId: "x", eimFqdn: "f", eimIdType: "eimIdTypeOid", counterValue: 1, eimPublicKey: SPKI } }] },
     "A11BA819800178810166820101830101A50BA009300306012A030200FF"],
    ["addEim with an empty protocol list", { eco: [{ addEim: {
      eimId: "x", eimFqdn: "f", counterValue: 1, eimPublicKey: SPKI, eimSupportedProtocols: [] } }] },
     "A11BA819800178810166830101A50BA009300306012A030200FF870100"],
    ["updateEim with a PEM certificate",
     { eco: [{ updateEim: { eimId: "myEim", tlsCertificate: pem("CERTIFICATE", CERT) } }] },
     "A11BAA1980056D7945696DA610A10E300306012A300306012A030200FF"], // test_rest_utils.cpp
    ["updateEim with eimId only", { eco: [{ updateEim: { eimId: "x" } }] }, "A105AA03800178"],
    ["updateEim with eimIdType fqdn",
     { eco: [{ updateEim: { eimId: "e.x", eimIdType: "fqdn", counterValue: 2 } }] },
     "A10DAA0B8003652E78820102830102"],
    ["updateEim with an empty eimFqdn", { eco: [{ updateEim: { eimId: "x", eimFqdn: "" } }] },
     "A107AA058001788100"],
    ["updateEim with indirectProfileDownload false",
     { eco: [{ updateEim: { eimId: "x", indirectProfileDownload: false } }] },
     "A105AA03800178"],
    ["updateEim with PEM text around the block", { eco: [{ updateEim: {
      eimId: "x", eimPublicKey: "Public-Key: (256 bit)\n" + pem("PUBLIC KEY", SPKI) + "trailer\n" } }] },
     "A112AA10800178A50BA009300306012A030200FF"],
    ["updateEim with spaced hex key material",
     { eco: [{ updateEim: { eimId: "x", eimPublicKey: "30 09 30 03 06 01 2A\n03 02 00 FF" } }] },
     "A112AA10800178A50BA009300306012A030200FF"],
  ]);

  it("addEim with the demo signing key is the eIM's own EimConfigurationData", () => {
    // the same SEQUENCE eim_cfg.cpp builds (getInfo eimConfigurationData)
    // for eim_cert config/demo_eim_sign.crt and ESipa at 127.0.0.1:8000
    const certificate = new X509Certificate(readFileSync(configFile("demo_eim_sign.crt")));
    const spki = certificate.publicKey.export({ type: "spki", format: "der" });
    const spkiContent = TLV.hex(TLV.parseAll(spki).value);
    const expected = "801C" + utf8Hex(EIM_ID) + "810E" + utf8Hex("127.0.0.1:8000") +
        "830101" + "8401FF" + derHex("A5", derHex("A0", spkiContent));
    const payload = OP.buildPayload("eco", { eco: [{ addEim: {
      eimId: EIM_ID, eimFqdn: "127.0.0.1:8000", counterValue: 1, associationToken: -1,
      eimPublicKey: certificate.publicKey.export({ type: "spki", format: "pem" }) } }] });
    assert.equal(TLV.hex(TLV.encode(payload)), derHex("A1", derHex("A8", expected)));
  });

  it("puts a real certificate into the Certificate alternative verbatim", () => {
    const certificatePem = readFileSync(configFile("demo_eim_sign.crt"), "utf8");
    const certificateDer = new X509Certificate(certificatePem).raw;
    const payload = OP.buildPayload("eco", { eco: [{ addEim: {
      eimId: "x", eimFqdn: "eim.example.com", eimIdType: "oid", counterValue: 300,
      eimPublicKey: certificatePem, tlsCertificate: certificatePem } }] });
    const addEim = TLV.parseAll(TLV.encode(payload)).children[0];
    for (const wrapper of [0xA5, 0xA6]) {
      const alternative = TLV.find(addEim, wrapper).children[0];
      assert.equal(alternative.tag, 0xA1);
      assert.equal(TLV.hex(alternative.value), TLV.hex(TLV.parseAll(certificateDer).value));
    }
    assert.equal(TLV.hex(TLV.find(addEim, 0x83).value), "012C");
  });

  it("takes the first certificate of a PEM chain", () => {
    const chainPem = readFileSync(configFile("demo_eim_tls_chain.crt"), "utf8");
    const leaf = chainPem.slice(0, chainPem.indexOf("-----END CERTIFICATE-----") + 25);
    const leafDer = new X509Certificate(leaf).raw;
    const payload = OP.buildPayload("eco", { eco: [{ updateEim: { eimId: "x", tlsCertificate: chainPem } }] });
    const tls = TLV.find(TLV.parseAll(TLV.encode(payload)).children[0], 0xA6);
    assert.equal(TLV.hex(tls.children[0].value), TLV.hex(TLV.parseAll(leafDer).value));
  });

  // the build-time field rules of eco_to_asn_addEim() in src/rest_utils.cpp
  expectRejected("eco", [
    ["addEim without key material",
     { eco: [{ addEim: { eimId: "x", eimFqdn: "f", eimIdType: "oid", counterValue: 1 } }] },
     /addEim requires eimId, counterValue and eimPublicKeyData/],
    ["addEim without counterValue",
     { eco: [{ addEim: { eimId: "x", eimFqdn: "f", eimIdType: "oid", eimPublicKey: SPKI } }] },
     /addEim requires eimId, counterValue and eimPublicKeyData/],
    ["addEim without eimId", { eco: [{ addEim: { eimFqdn: "no.eim.id", counterValue: 1, eimPublicKey: SPKI } }] },
     /addEim requires eimId/],
    ["eimFqdn together with eimIdType fqdn", { eco: [{ addEim: {
      eimId: "e.x", eimFqdn: "e.x", eimIdType: "fqdn", counterValue: 1, eimPublicKey: SPKI } }] },
     /eimFqdn SHALL NOT be provided with eimIdType fqdn/],
    ["addEim with eimIdType oid but no eimFqdn", { eco: [{ addEim: {
      eimId: "x", eimIdType: "oid", counterValue: 1, eimPublicKey: SPKI } }] },
     /eimFqdn is required when eimIdType is not fqdn/],
    ["updateEim with an associationToken", { eco: [{ updateEim: {
      eimId: "x", eimFqdn: "f", counterValue: 1, associationToken: 5 } }] },
     /updateEim SHALL NOT carry an associationToken/],
    ["updateEim from a raw EimConfigurationData with an associationToken",
     { eco: [{ updateEim: { eimConfigurationData: "3009800178830101" + "8401FF" } }] },
     /updateEim SHALL NOT carry an associationToken/],
    ["an unknown eimIdType", { eco: [{ addEim: {
      eimId: "x", eimFqdn: "f", eimIdType: "bad", counterValue: 1, eimPublicKey: SPKI } }] },
     /unknown eimIdType bad/],
    ["an unknown protocol", { eco: [{ addEim: {
      eimId: "x", eimFqdn: "f", counterValue: 1, eimPublicKey: SPKI, eimSupportedProtocols: ["bad"] } }] },
     /unknown protocol bad/],
    ["key material that is no SEQUENCE",
     { eco: [{ updateEim: { eimId: "x", eimPublicKey: "0401AA" } }] },
     /key\/certificate DER must be a SEQUENCE/],
    ["raw EimConfigurationData that is no SEQUENCE",
     { eco: [{ addEim: { eimConfigurationData: "0401AA" } }] },
     /eimConfigurationData must be a DER SEQUENCE/],
    ["an unknown eCO", { eco: [{ bogus: {} }] }, /unsupported eCO: bogus/],
  ]);

  it("accepts eimIdType as a number", () => {
    assert.equal(payloadHex("eco", { eco: [{ addEim: {
      eimId: "x", eimFqdn: "f", eimIdType: 1, counterValue: 1, eimPublicKey: SPKI } }] }),
                 "A11BA819800178810166820101830101A50BA009300306012A030200FF");
  });
});

describe("edr: IpaEuiccDataRequest", () => {
  expectPayloads("edr", [
    ["tagList", { edr: { tagList: "BF20BF22" } }, "BF52065C04BF20BF22"], // test_rest_utils.cpp
    ["tagList and euiccCiPKIdentifierToBeUsed", { edr: { tagList: "BF22", euiccCiPKId: PKID } },
     "BF521A5C02BF220414" + PKID], // test_rest_utils.cpp
  ]);
});

describe("download: ProfileDownloadData with its explicit [0] wrapper", () => {
  expectPayloads("download", [
    ["activation code", { download: { activationCode: "1$smdp.example.com$MATCH" } },
     "A01A80183124736D64702E6578616D706C652E636F6D244D41544348"],
    ["contactDefaultSmdp", { download: { contactDefaultSmdp: true } }, "A0028100"],
  ]);
});

describe("ipaconfig: IpaConfigOperation", () => {
  expectPayloads("ipaconfig", [
    ["every read operation", { ipaconfig: [
      { readIpaConfig: {} }, { readDefaultProfileConfig: {} },
      { readSpecificProfileConfig: { iccid: ICCID } }] },
     "A012A100A300A50C5A0A989444999999990920F3"],
    ["writeDefaultProfileConfig with polling and resilience configuration", { ipaconfig: [
      { writeDefaultProfileConfig: {
        pollingConfig: { pollingAtPowerOn: true, pollingAtMCCChange: false,
                         pollingAtDeviceTrigViaApdu: true, regularPollingPeriod: 24,
                         pollingAfterPowerOnCount: 3 },
        resilienceConfig: { triggerFallbackUnreachableEim: true, fallbackMechanismType: "roundRobin",
                            ignoreNSEDuringMonitoring: 5, fallbackAfterStatusCount: 10 } } }] },
     "A128A426A013F0098101FF8201008701FFD1020018D5020003" +
     "A10FD802000AFA098101FF830101840105"], // test_rest_utils.cpp
    ["writeDefaultProfileConfig as the Applet V3 form sends it", { ipaconfig: [
      { writeDefaultProfileConfig: {
        pollingConfig: { pollingAtMCCChange: true, pollingAtMNCChange: false, pollingAtPowerOn: true,
                         pollingAtImeiChange: false, pollingAtRegularPeriod: true,
                         pollingAtDeviceTrigViaApdu: true, pollingAtDeviceTrigViaStk: false,
                         pollingAfterPowerOnCount: 2, pollingInterval: 300, regularPollingPeriod: 1440,
                         pollingAfterStatusCountAtPowerToPLI: 65535 },
        resilienceConfig: { triggerFallbackUnreachableEim: false, triggerRollbackUnreachableEim: true,
                            fallbackMechanismType: "fallbackAttribute", ignoreNSEDuringMonitoring: 255,
                            fallbackAfterStatusCount: 256, rollbackAfterStatusCount: 0 } } }] },
     "A143A441A027F0158101FF8201FF8301008401008501FF8701FF880100" +
     "D10205A0D202012CD302FFFFD5020002" +
     "A116D8020100D9020000FA0C8101008201FF8301008401FF"],
    ["every polling flag and counter", { ipaconfig: [
      { writeDefaultProfileConfig: { pollingConfig: {
        pollingAtPowerOn: true, pollingAtMCCChange: true, pollingAtMNCChange: true,
        pollingAtImeiChange: true, pollingAtRegularPeriod: true, pollingAtFallback: true,
        pollingAtDeviceTrigViaApdu: true, pollingAtDeviceTrigViaStk: true, pollingAtRemoteTrig: true,
        regularPollingPeriod: 1, pollingInterval: 2, pollingAfterStatusCountAtPowerToPLI: 3,
        pollingAfterStatusCountAtPowerOn: 4, pollingAfterPowerOnCount: 5,
        pollingAfterStatusCountAtMccChange: 6, pollingAfterStatusCountAtMncChange: 7 } } }] },
     "A13DA43BA039F01B8101FF8201FF8301FF8401FF8501FF8601FF8701FF8801FF8901FF" +
     "D1020001D2020002D3020003D4020004D5020005D6020006D7020007"],
    ["polling configuration without flags (pollingType is mandatory)", { ipaconfig: [
      { writeDefaultProfileConfig: { pollingConfig: { regularPollingPeriod: 60 } } }] },
     "A10AA408A006F000D102003C"],
    ["fallbackMechanismType given as a number", { ipaconfig: [
      { writeDefaultProfileConfig: { resilienceConfig: { fallbackMechanismType: 1 } } }] },
     "A109A407A105FA03830101"],
    ["addOrUpdateSpecificProfileConfig and deleteSpecificProfileConfig", { ipaconfig: [
      { addOrUpdateSpecificProfileConfig: { iccid: ICCID, specificProfileConfigData: {
        resilienceConfig: { fallbackAfterStatusCount: 3 } } } },
      { deleteSpecificProfileConfig: { iccid: ICCID2 } }] },
     "A124A6145A0A989444999999990920F33006A104D8020003A70C5A0A989444999999990921F3"],
    ["writeIpaConfig (IpaConfigurationData)", { ipaconfig: [
      { writeIpaConfig: { connectionRetries: 3, smartRetryDelay: 600 } }] },
     "A109A207C10103C2020258"],
    ["writeIpaConfig with connectionRetries only", { ipaconfig: [
      { writeIpaConfig: { connectionRetries: 255 } }] },
     "A105A203C101FF"],
  ]);

  expectRejected("ipaconfig", [
    ["mixed read and write operations", { ipaconfig: [
      { readIpaConfig: {} }, { deleteSpecificProfileConfig: { iccid: ICCID } }] },
     /cannot mix read and write ipaconfig operations/],
    ["an Octet2 counter above 65535", { ipaconfig: [
      { writeDefaultProfileConfig: { pollingConfig: { regularPollingPeriod: 70000 } } }] },
     /regularPollingPeriod must be an integer in 0\.\.65535/],
    ["a negative counter", { ipaconfig: [
      { writeDefaultProfileConfig: { resilienceConfig: { fallbackAfterStatusCount: -1 } } }] },
     /fallbackAfterStatusCount must be an integer in 0\.\.65535/],
    ["an Octet1 value above 255", { ipaconfig: [
      { writeDefaultProfileConfig: { resilienceConfig: { ignoreNSEDuringMonitoring: 256 } } }] },
     /ignoreNSEDuringMonitoring must be an integer in 0\.\.255/],
    ["connectionRetries above 255", { ipaconfig: [{ writeIpaConfig: { connectionRetries: 256 } }] },
     /connectionRetries must be an integer in 0\.\.255/],
    ["an empty IpaConfigurationData", { ipaconfig: [{ writeIpaConfig: {} }] },
     /empty IPA configuration/],
    ["an empty resilience configuration", { ipaconfig: [
      { writeDefaultProfileConfig: { resilienceConfig: {} } }] },
     /empty resilience configuration/],
    ["an empty profile configuration", { ipaconfig: [{ writeDefaultProfileConfig: {} }] },
     /empty profile configuration/],
    ["an unknown fallbackMechanismType", { ipaconfig: [
      { writeDefaultProfileConfig: { resilienceConfig: { fallbackMechanismType: "bogus" } } }] },
     /unknown fallbackMechanismType bogus/],
    ["an unknown operation", { ipaconfig: [{ bogus: {} }] },
     /unsupported ipaconfig operation: bogus/],
  ]);
});

describe("euicc: SEQUENCE OF EuiccParamOp", () => {
  expectPayloads("euicc", [
    ["every parameter operation", { euicc: [
      { read: true }, { counterValue: 7 }, { associationToken: -1 }, { consumerEuicc: true },
      { consumerEuicc: false }, { signAlgo: "prime256v1" }, { signPubKey: "04ABCD" }] },
     "301FA0008101078201FF8301FF830100840A7072696D653235367631850304ABCD"],
  ]);

  expectRejected("euicc", [
    ["an unknown parameter", { euicc: [{ bogus: 1 }] }, /unsupported applet parameter: bogus/],
  ]);
});

it("rejects an unknown facility", () => {
  assert.throws(() => OP.buildPayload("custom", {}), /unsupported facility: custom/);
});
