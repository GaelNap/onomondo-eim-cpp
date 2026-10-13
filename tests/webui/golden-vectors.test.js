/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * DER vectors pinned on the C++ side, asserted byte for byte against the
 * browser codec and payload builders:
 *  - contrib/asn1_crosscheck.py (verified with asn1tools against the
 *    official SGP.32 v1.2 module),
 *  - test_op_channel() in tests/test_eim.cpp (the operator ASN.1 channel).
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { TLV } from "../../webui/src/tlv.js";
import { OP } from "../../webui/src/op-client.js";

const encodeHex = node => TLV.hex(TLV.encode(node));
const parseHex = hex => TLV.parseAll(TLV.unhex(hex));
const ZERO_EID = "00".repeat(16);

describe("contrib/asn1_crosscheck.py vectors", () => {
  it("GetEimPackageRequest with rPLMN", () => {
    const der = "BF4F175A10" + ZERO_EID + "820302F810";
    assert.equal(encodeHex(TLV.make(0xBF4F, [
      TLV.prim(0x5A, TLV.unhex(ZERO_EID)),
      TLV.prim(0x82, TLV.unhex("02F810")),
    ])), der);
    const request = parseHex(der);
    assert.equal(TLV.hex(TLV.find(request, 0x5A).value), ZERO_EID);
    assert.equal(TLV.hex(TLV.find(request, 0x82).value), "02F810");
  });

  it("GetEimPackageRequest with notifyStateChange and stateChangeCause", () => {
    const der = "BF4F175A10" + ZERO_EID + "8000810101";
    assert.equal(encodeHex(TLV.make(0xBF4F, [
      TLV.prim(0x5A, TLV.unhex(ZERO_EID)),
      TLV.prim(0x80, new Uint8Array(0)),
      TLV.makeInt(0x81, 1),
    ])), der);
    assert.equal(TLV.int(TLV.find(parseHex(der), 0x81)), 1);
  });

  it("ProfileDownloadTriggerRequest with an activation code", () => {
    const der = "BF5420A01A80183124736D64702E6578616D706C652E636F6D244D415443488202A1B2";
    const payload = OP.buildPayload("download", {
      download: { activationCode: "1$smdp.example.com$MATCH" },
    });
    assert.equal(encodeHex(TLV.make(0xBF54, [payload, TLV.prim(0x82, TLV.unhex("A1B2"))])), der);
    const request = parseHex(der);
    assert.equal(TLV.str(TLV.find(TLV.find(request, 0xA0), 0x80)), "1$smdp.example.com$MATCH");
  });

  it("ProfileDownloadTriggerRequest with contactDefaultSmdp", () => {
    const payload = OP.buildPayload("download", { download: { contactDefaultSmdp: true } });
    assert.equal(encodeHex(TLV.make(0xBF54, [payload])), "BF5404A0028100");
  });

  it("ProvideEimPackageResultResponse with eimAcknowledgements", () => {
    const der = "BF5009BF5306800107800108";
    assert.equal(encodeHex(TLV.make(0xBF50, [
      TLV.make(0xBF53, [TLV.makeInt(0x80, 7), TLV.makeInt(0x80, 8)]),
    ])), der);
    assert.deepEqual(TLV.findAll(TLV.find(parseHex(der), 0xBF53), 0x80).map(TLV.int), [7, 8]);
  });

  it("ProvideEimPackageResultResponse with emptyResponse", () => {
    assert.equal(encodeHex(TLV.make(0xBF50, [TLV.make(0x30, [])])), "BF50023000");
  });

  it("EimAcknowledgements and StateChangeCause", () => {
    assert.equal(encodeHex(TLV.make(0xBF53, [TLV.makeInt(0x80, 1)])), "BF5303800101");
    assert.equal(encodeHex(TLV.makeInt(0x02, 4)), "020104");
  });

  it("EimConfigurationData of the demo identity", () => {
    const der = "303A801C312E332E362E312E342E312E332E36363636362E312E3830302E3130" +
                "811165696D2E6C6F63616C2E6465732E636F6D820101830101840101";
    const cfg = parseHex(der);
    assert.equal(TLV.str(TLV.find(cfg, 0x80)), "1.3.6.1.4.1.3.66666.1.800.10");
    assert.equal(TLV.str(TLV.find(cfg, 0x81)), "eim.local.des.com");
    assert.deepEqual([0x82, 0x83, 0x84].map(tag => TLV.int(TLV.find(cfg, tag))), [1, 1, 1]);
    // the raw-DER path of the addEim builder carries it verbatim
    const eco = OP.buildPayload("eco", { eco: [{ addEim: { eimConfigurationData: der } }] });
    assert.equal(encodeHex(eco), "A13CA83A" + der.slice(4));
  });
});

describe("tests/test_eim.cpp operator channel vectors", () => {
  const EID = "898821199000000000000000000000AA";

  it("psmo getRAT as EuiccPackage psmoList", () => {
    const payload = OP.buildPayload("psmo", { psmo: [{ getRAT: {} }] });
    assert.equal(encodeHex(payload), "A002A600");
    assert.equal(encodeHex(TLV.make(0xA2, [
      TLV.makeStr(0x80, "psmo"), TLV.prim(0x81, TLV.unhex(EID)), payload,
    ])), "A21C800470736D6F8110" + EID + "A002A600");
  });

  it("ipaconfig readIpaConfig as readOperationList", () => {
    const payload = OP.buildPayload("ipaconfig", { ipaconfig: [{ readIpaConfig: {} }] });
    assert.equal(encodeHex(payload), "A002A100");
  });

  it("euicc read + counterValue 7 as SEQUENCE OF EuiccParamOp", () => {
    const payload = OP.buildPayload("euicc", { euicc: [{ read: true }, { counterValue: 7 }] });
    assert.equal(encodeHex(payload), "3005A000810107");
  });

  it("verb requests", () => {
    assert.equal(encodeHex(TLV.make(0xA0, [])), "A000");
    assert.equal(encodeHex(TLV.make(0xA7, [])), "A700");
    assert.equal(encodeHex(TLV.make(0xA9, [])), "A900");
    assert.equal(encodeHex(TLV.make(0xA8, [TLV.makeInt(0x80, 0), TLV.makeInt(0x81, 0)])),
                 "A806800100810100");
  });
});
