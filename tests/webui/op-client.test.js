/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * The operator ASN.1 channel client (webui/src/op-client.js) against a
 * mocked fetch: the request DER of every verb, the decoding of responses
 * per asn1/EimOperatorDefinitions.asn, and the REST-shaped adapter the page
 * code talks to. The *_CAPTURED responses were recorded from the C++ eIM
 * (src/op_server.cpp).
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { TLV } from "../../webui/src/tlv.js";
import { OP } from "../../webui/src/op-client.js";

const CONTENT_TYPE = "application/x-onomondo-eimop-asn1";
const EID = "898821199000000000000000000000AA";
const EID2 = "89882119900000000000000000000005";
const NOW = 1791931700; // seconds
const RID = "c09f6750-7483-48e5-b7d9-9a7dddf7fda1";

const utf8Hex = text => TLV.hex(new TextEncoder().encode(text));
const der = node => TLV.hex(TLV.encode(node));
const str = (tag, text) => TLV.makeStr(tag, text);
const int = (tag, number) => TLV.makeInt(tag, number);
const oct = (tag, hex) => TLV.prim(tag, TLV.unhex(hex));
const bool = (tag, value) => TLV.makeBool(tag, value);
const seq = (tag, children) => TLV.make(tag, children);

const GET_DEVICE_CAPTURED =
    "A56230608010898821199000000000000000000000AA810862656E63682D3032" +
    "82046ACEB51283046ACEB51F84174745542045494D205041434B414745205245" +
    "5155455354850302F810A8188001028101018201FF830100840A7072696D6532" +
    "35367631";
const GET_ORDER_CAPTURED =
    "A15A3058802463303966363735302D373438332D343865352D623764392D3961" +
    "3764646466376664613181036564728210898821199000000000000000000000" +
    "AA83036E657784046ACEB52C8509BF52065C04BF20BF22A703800100";
const POLL_EVENTS_CAPTURED =
    "A87180010E810100A269306780010E81046ACEB52C820A6F7264657253746174" +
    "65832463303966363735302D373438332D343865352D623764392D3961376464" +
    "6466376664613184036564728520383938383231313939303030303030303030" +
    "303030303030303030303030414186036E6577";
const GET_TRACE_CAPTURED =
    "A981F030819D80010281046ACEB512820765736970615478830D47657445696D" +
    "5061636B616765840F3132372E302E302E313A35333939368520383938383231" +
    "3139393030303030303030303030303030303030303030304141862430396633" +
    "643661392D376462352D346431662D626563312D653361306364613634626464" +
    "8721BF4F1EBF521B5C07BF22A888A9A5A68310F07F9A7C2BE97292E5D158B133" +
    "4B15B8304E80010381046ACEB51F820765736970615278830D47657445696D50" +
    "61636B616765840F3132372E302E302E313A3432333138871ABF4F175A108988" +
    "21199000000000000000000000AA820302F810";
const CREATE_ERROR_CAPTURED =
    "A2398137636F6E6669726D6174696F6E2D636F64652D70726F74656374656420" +
    "646F776E6C6F61647320617265206E6F7420737570706F72746564";

// Swap fetch for the rest of the test. A plain property swap rather than
// t.mock.method: fetch is an accessor property on some Node.js versions.
const REAL_FETCH = Object.getOwnPropertyDescriptor(globalThis, "fetch");
function replaceFetch(t, impl) {
  Object.defineProperty(globalThis, "fetch",
                        { value: impl, writable: true, configurable: true, enumerable: true });
  t.after(() => Object.defineProperty(globalThis, "fetch", REAL_FETCH));
}

// Replace fetch for the duration of one test. `answer` maps the request
// DER (hex) to the response: a hex string, or {status, hex}.
function mockOperator(t, answer) {
  const requests = [];
  replaceFetch(t, async (url, options) => {
    const hex = TLV.hex(options.body);
    requests.push({ url, method: options.method, contentType: options.headers["Content-Type"],
                    body: options.body, hex });
    let reply = typeof answer === "function" ? answer(hex) : answer;
    if (typeof reply === "string") reply = { hex: reply };
    return new Response(TLV.unhex(reply.hex || ""),
                        { status: reply.status || 200, headers: { "Content-Type": CONTENT_TYPE } });
  });
  return requests;
}

function orderRecord({ resourceId = RID, facility = "psmo", status = "new", timestamp = NOW,
                       orderDer, resultDer, resultClass }) {
  const fields = [str(0x80, resourceId), str(0x81, facility), oct(0x82, EID),
                  str(0x83, status), int(0x84, timestamp)];
  if (orderDer) fields.push(oct(0x85, orderDer));
  if (resultDer) fields.push(oct(0x86, resultDer));
  if (resultClass !== undefined) fields.push(seq(0xA7, [int(0x80, resultClass)]));
  return seq(0x30, fields);
}

describe("transport", () => {
  it("POSTs one DER request to /op/asn1", async t => {
    const requests = mockOperator(t, der(seq(0xA7, [str(0x80, "eIM"), str(0x81, "proprietary"),
                                                    str(0x83, "0.0.2")])));
    assert.equal((await OP.info()).eimId, "eIM");
    assert.equal(requests.length, 1);
    assert.equal(requests[0].url, "/op/asn1");
    assert.equal(requests[0].method, "POST");
    assert.equal(requests[0].contentType, CONTENT_TYPE);
    assert.ok(requests[0].body instanceof Uint8Array);
    assert.equal(requests[0].hex, "A700");
  });

  it("rejects a non-2xx answer", async t => {
    mockOperator(t, { status: 500, hex: "" });
    await assert.rejects(OP.listDevices(), /operator endpoint answered HTTP 500/);
  });

  it("rejects a response with another alternative than the request", async t => {
    mockOperator(t, "A100");
    await assert.rejects(OP.listOrders(), /response\/request tag mismatch/);
  });

  it("rejects malformed response DER", async t => {
    mockOperator(t, "A005");
    await assert.rejects(OP.listDevices(), /truncated TLV/);
    mockOperator(t, "A400A400");
    await assert.rejects(OP.listDevices(), /trailing bytes after TLV/);
  });

  it("passes network errors on", async t => {
    replaceFetch(t, async () => { throw new TypeError("fetch failed"); });
    await assert.rejects(OP.info(), /fetch failed/);
  });
});

describe("verb requests", () => {
  const verbs = [
    ["listOrders()", () => OP.listOrders(), "A000", "A000", []],
    ["listOrders(facility)", () => OP.listOrders("psmo"), "A006800470736D6F", "A000", []],
    ["getOrder", () => OP.getOrder("r1"), "A10480027231", "A100", null],
    ["createOrder",
     () => OP.createOrder("psmo", EID, OP.buildPayload("psmo", { psmo: [{ getRAT: {} }] })),
     "A21C800470736D6F8110" + EID + "A002A600", "A20480027231", "r1"],
    ["deleteOrder", () => OP.deleteOrder("r1"), "A30480027231", "A3030101FF", true],
    ["listDevices", () => OP.listDevices(), "A400", "A400", []],
    ["getDevice", () => OP.getDevice(EID.toLowerCase()), "A5128010" + EID, "A500", null],
    ["setLabel", () => OP.setLabel(EID, "bench-01"),
     "A61C8010" + EID + "8108" + utf8Hex("bench-01"), "A6030101FF", true],
    ["pollEvents", () => OP.pollEvents(11, 0), "A80680010B810100", "A80880010B810100A200",
     { lastId: 11, gap: false, events: [] }],
    ["pollEvents with a long wait", () => OP.pollEvents(0, 25000), "A807800100810261A8",
     "A808800100810100A200", { lastId: 0, gap: false, events: [] }],
    ["getTrace()", () => OP.getTrace(), "A900", "A900", []],
    ["getTrace(eid)", () => OP.getTrace(null, EID, 0), "A9128110" + EID, "A900", []],
    ["getTrace(resourceId, eid, sinceId)", () => OP.getTrace("r1", EID, 300),
     "A91A800272318110" + EID + "8202012C", "A900", []],
  ];
  for (const [name, call, requestHex, responseHex, expected] of verbs) {
    it(name, async t => {
      const requests = mockOperator(t, responseHex);
      assert.deepEqual(await call(), expected);
      assert.deepEqual(requests.map(request => request.hex), [requestHex]);
    });
  }
});

describe("response decoding", () => {
  it("listOrders: OrderRecord incl. optional DER and result summary", async t => {
    mockOperator(t, der(seq(0xA0, [
      orderRecord({ resourceId: "r1", status: "done", orderDer: "A002A600",
                    resultDer: "BF5105A003020101", resultClass: 2 }),
      orderRecord({ resourceId: "r2", facility: "edr", status: "work", timestamp: 0 }),
    ])));
    assert.deepEqual(await OP.listOrders(), [
      { resourceId: "r1", facility: "psmo", eidValue: EID, status: "done", timestamp: NOW,
        orderDer: "A002A600", resultDer: "BF5105A003020101", resultClass: "partialSuccess" },
      { resourceId: "r2", facility: "edr", eidValue: EID, status: "work", timestamp: 0,
        orderDer: null, resultDer: null, resultClass: "pending" },
    ]);
  });

  it("maps every ResultClass", async t => {
    const names = ["pending", "success", "partialSuccess", "failure", "procedureError",
                   "timeout", "aborted", "unknown"];
    mockOperator(t, der(seq(0xA0, names.map((name, index) =>
        orderRecord({ resourceId: name, resultClass: index })))));
    assert.deepEqual((await OP.listOrders()).map(order => order.resultClass), names);
  });

  it("getOrder: a record encoded by the eIM", async t => {
    mockOperator(t, GET_ORDER_CAPTURED);
    assert.deepEqual(await OP.getOrder(RID), {
      resourceId: RID, facility: "edr", eidValue: EID, status: "new", timestamp: 1791931692,
      orderDer: "BF52065C04BF20BF22", resultDer: null, resultClass: "pending",
    });
  });

  it("createOrder: the error alternative rejects with its text", async t => {
    mockOperator(t, CREATE_ERROR_CAPTURED);
    await assert.rejects(
        OP.createOrder("download", EID, OP.buildPayload("download", {
          download: { activationCode: "1$a.b$C$$1" } })),
        { message: "confirmation-code-protected downloads are not supported" });
  });

  it("deleteOrder and setLabel: BOOLEAN FALSE", async t => {
    mockOperator(t, hex => hex.slice(0, 2) + "03010100");
    assert.equal(await OP.deleteOrder("r1"), false);
    assert.equal(await OP.setLabel(EID, "x"), false);
  });

  it("listDevices: DeviceRecord, PLMN and last-seen age", async t => {
    t.mock.method(Date, "now", () => NOW * 1000);
    mockOperator(t, der(seq(0xA4, [
      seq(0x30, [oct(0x80, EID), str(0x81, "bench"), int(0x82, 100), int(0x83, NOW - 10),
                 str(0x84, "EUICC PACKAGE RESULT"), oct(0x85, "130014")]),
      seq(0x30, [oct(0x80, EID2), int(0x82, 5), int(0x83, 0)]),
      seq(0x30, [oct(0x80, EID2), int(0x82, 5), int(0x83, NOW + 60), oct(0x85, "02F810")]),
    ])));
    const empty = { info: {}, profiles: [], euicc: {}, euiccType: "GSMA_SGP_32" };
    assert.deepEqual(await OP.listDevices(), [
      { eidValue: EID, label: "bench", firstSeen: 100, lastSeen: NOW - 10,
        lastEvent: "EUICC PACKAGE RESULT", rplmn: "130014", secondsSinceLastSeen: 10,
        plmn: { mcc: "310", mnc: "410" }, ...empty },
      { eidValue: EID2, label: "", firstSeen: 5, lastSeen: 0, lastEvent: "", rplmn: "",
        secondsSinceLastSeen: null, ...empty },
      { eidValue: EID2, label: "", firstSeen: 5, lastSeen: NOW + 60, lastEvent: "",
        rplmn: "02F810", secondsSinceLastSeen: 0, plmn: { mcc: "208", mnc: "01" }, ...empty },
    ]);
  });

  it("getDevice: a record encoded by the eIM, with the eUICC association", async t => {
    t.mock.method(Date, "now", () => NOW * 1000);
    mockOperator(t, GET_DEVICE_CAPTURED);
    assert.deepEqual(await OP.getDevice(EID), {
      eidValue: EID, label: "bench-02", firstSeen: 1791931666, lastSeen: 1791931679,
      lastEvent: "GET EIM PACKAGE REQUEST", rplmn: "02F810", secondsSinceLastSeen: 21,
      plmn: { mcc: "208", mnc: "01" }, info: {}, profiles: [],
      euicc: { counterValue: 2, associationToken: 1, consumerEuicc: true, signPubKeySet: false,
               signAlgo: "prime256v1" },
      euiccType: "GSMA_SGP_22 (consumer, IoT emulation)",
    });
  });

  it("getDevice: DeviceCardInfo and ProfileRecords", async t => {
    t.mock.method(Date, "now", () => NOW * 1000);
    mockOperator(t, der(seq(0xA5, [seq(0x30, [
      oct(0x80, EID), int(0x82, NOW - 100), int(0x83, NOW),
      seq(0xA6, [
        str(0x80, "SGP.32 v1.2"), str(0x81, "353456789012345"),
        seq(0xA2, [str(0x0C, "eimRetrieveHttps"), str(0x0C, "eimInjectHttps")]),
        seq(0xA3, [str(0x0C, "directRspServerCommunication")]),
        str(0x84, "1.2.0"), str(0x85, "ipae"), int(0x86, 131072), int(0x87, 4096),
        str(0x88, "SAS-1234"), int(0x89, 3),
      ]),
      seq(0xA7, [
        seq(0x30, [str(0x80, "989444999999990920F3"), str(0x81, "Operator"), str(0x82, "Main"),
                   str(0x83, "operational"), str(0x84, "enabled"), bool(0x85, true), bool(0x86, false)]),
        seq(0x30, [str(0x80, "989444999999990921F3"), str(0x84, "disabled")]),
      ]),
      seq(0xA8, [bool(0x82, false), bool(0x83, true)]),
    ])])));
    const device = await OP.getDevice(EID);
    assert.deepEqual(device.info, {
      cardVersion: "SGP.32 v1.2", imei: "353456789012345",
      supportedProtocols: ["eimRetrieveHttps", "eimInjectHttps"],
      ipaFeatures: ["directRspServerCommunication"], ipaVersion: "1.2.0", ipaMode: "ipae",
      freeNonVolatileMemory: 131072, freeVolatileMemory: 4096, sasAccreditationNumber: "SAS-1234",
      installedApplications: 3,
    });
    assert.deepEqual(device.profiles, [
      { iccid: "989444999999990920F3", serviceProviderName: "Operator", profileName: "Main",
        profileClass: "operational", profileState: "enabled", fallbackAttribute: true,
        ecallIndication: false },
      { iccid: "989444999999990921F3", profileState: "disabled" },
    ]);
    assert.deepEqual(device.euicc, { consumerEuicc: false, signPubKeySet: true });
    assert.equal(device.euiccType, "GSMA_SGP_32");
    assert.equal(device.plmn, undefined);
  });

  it("info: EimInfo with and without the optional members", async t => {
    mockOperator(t, der(seq(0xA7, [
      str(0x80, "1.3.6.1.4.1.3.66666.1.800.10"), str(0x81, "oid"), str(0x82, "eim.local.des.com"),
      str(0x83, "0.0.2"), oct(0x84, "3005800365494D"), oct(0x85, "BF570AA0083006800465494D31"),
      str(0x86, "smdp.example.com"),
    ])));
    assert.deepEqual(await OP.info(), {
      eimId: "1.3.6.1.4.1.3.66666.1.800.10", eimIdType: "oid", vsn: "0.0.2",
      eimFqdn: "eim.local.des.com", eimConfigurationData: "3005800365494D",
      addInitialEimRequest: "BF570AA0083006800465494D31", smdpDefaultAddress: "smdp.example.com",
    });
    t.mock.restoreAll();
    mockOperator(t, der(seq(0xA7, [str(0x80, "eIM"), str(0x81, "proprietary"), str(0x83, "0.0.2")])));
    assert.deepEqual(await OP.info(), { eimId: "eIM", eimIdType: "proprietary", vsn: "0.0.2" });
  });

  it("pollEvents: an event encoded by the eIM", async t => {
    mockOperator(t, POLL_EVENTS_CAPTURED);
    assert.deepEqual(await OP.pollEvents(13, 0), {
      lastId: 14, gap: false, events: [{
        id: 14, ts: 1791931692, kind: "orderState", resourceId: RID, facility: "edr",
        eidValue: EID, status: "new",
      }],
    });
  });

  it("pollEvents: a gap and a traffic event with its DER", async t => {
    mockOperator(t, der(seq(0xA8, [int(0x80, 300), bool(0x81, true), seq(0xA2, [
      seq(0x30, [int(0x80, 300), int(0x81, NOW), str(0x82, "esipaRx"), str(0x85, EID),
                 str(0x87, "GetEimPackage"), oct(0x88, "BF4F125A10" + EID2)]),
    ])])));
    assert.deepEqual(await OP.pollEvents(100, 25000), {
      lastId: 300, gap: true, events: [{
        id: 300, ts: NOW, kind: "esipaRx", eidValue: EID, name: "GetEimPackage",
        der: "BF4F125A10" + EID2,
      }],
    });
  });

  it("getTrace: TraceEntries encoded by the eIM", async t => {
    mockOperator(t, GET_TRACE_CAPTURED);
    assert.deepEqual(await OP.getTrace(null, null, 1), [
      { id: 2, ts: 1791931666, direction: "esipaTx", name: "GetEimPackage",
        der: "BF4F1EBF521B5C07BF22A888A9A5A68310F07F9A7C2BE97292E5D158B1334B15B8",
        pid: "127.0.0.1:53996", eidValue: EID, resourceId: "09f3d6a9-7db5-4d1f-bec1-e3a0cda64bdd" },
      { id: 3, ts: 1791931679, direction: "esipaRx", name: "GetEimPackage",
        der: "BF4F175A10" + EID + "820302F810", pid: "127.0.0.1:42318" },
    ]);
  });
});

describe("REST-surface adapter", () => {
  async function call(url, options) {
    const response = await OP.adapter(url, options);
    return { ok: response.ok, status: response.status, url: response.url,
             body: await response.json() };
  }
  const post = body => ({ method: "POST", headers: { "Content-Type": "application/json" },
                          body: JSON.stringify(body) });

  it("/ -> getInfo", async t => {
    const requests = mockOperator(t, der(seq(0xA7, [str(0x80, "eIM"), str(0x81, "proprietary"),
                                                    str(0x83, "0.0.2")])));
    assert.deepEqual(await call("/"), { ok: true, status: 200, url: "",
      body: { eimId: "eIM", eimIdType: "proprietary", vsn: "0.0.2" } });
    assert.equal(requests[0].hex, "A700");
  });

  it("/device/list -> listDevices (query string ignored)", async t => {
    mockOperator(t, der(seq(0xA4, [seq(0x30, [oct(0x80, EID), int(0x82, 1), int(0x83, 0)])])));
    const { status, body } = await call("/device/list?refresh=1");
    assert.equal(status, 200);
    assert.deepEqual(body.devices.map(device => device.eidValue), [EID]);
  });

  it("/device/info/<eid> -> getDevice, 404 when absent", async t => {
    const requests = mockOperator(t, hex => hex.includes(EID)
        ? der(seq(0xA5, [seq(0x30, [oct(0x80, EID), int(0x82, 1), int(0x83, 0)])])) : "A500");
    const found = await call("/device/info/" + EID);
    assert.equal(found.status, 200);
    assert.equal(found.body.eidValue, EID);
    assert.deepEqual(await call("/device/info/" + EID2),
                     { ok: false, status: 404, url: "", body: { status: "absent" } });
    assert.deepEqual(requests.map(request => request.hex), ["A5128010" + EID, "A5128010" + EID2]);
  });

  it("/device/label/<eid> -> setDeviceLabel", async t => {
    const requests = mockOperator(t, hex => hex.includes(EID) ? "A6030101FF" : "A603010100");
    assert.deepEqual(await call("/device/label/" + EID, post({ label: "bench-02" })),
                     { ok: true, status: 200, url: "", body: { status: "ok" } });
    assert.equal(requests[0].hex, "A61C8010" + EID + "8108" + utf8Hex("bench-02"));
    assert.deepEqual((await call("/device/label/" + EID2, post({ label: "x" }))).body,
                     { status: "absent" });
  });

  it("/<facility>/create -> createOrder with the built payload, 303 to the lookup", async t => {
    const requests = mockOperator(t, der(seq(0xA2, [str(0x80, RID)])));
    assert.deepEqual(await call("/psmo/create/", post({ eidValue: EID, order: { psmo: [{ getRAT: {} }] } })),
                     { ok: true, status: 303, url: "/psmo/lookup/" + RID, body: { status: "created" } });
    assert.equal(requests[0].hex, "A21C800470736D6F8110" + EID + "A002A600");
    const eco = await call("/eco/create", post({ eidValue: EID, order: { eco: [{ listEim: {} }] } }));
    assert.equal(eco.url, "/eco/lookup/" + RID);
    assert.equal(requests[1].hex, "A21B800365636F8110" + EID + "A102AB00");
  });

  it("/<facility>/create: the eIM's error text as a 400", async t => {
    mockOperator(t, CREATE_ERROR_CAPTURED);
    assert.deepEqual(
        await call("/download/create/", post({ eidValue: EID, order: { download: { activationCode: "1$a.b$C$$1" } } })),
        { ok: false, status: 400, url: "",
          body: { status: "error", message: "confirmation-code-protected downloads are not supported" } });
  });

  it("/<facility>/create: an order the builder rejects never reaches the eIM", async t => {
    const requests = mockOperator(t, "A200");
    const result = await call("/psmo/create/", post({ eidValue: EID, order: { psmo: [
      { delete: { iccid: "989444999999990920F3" } }, { listProfileInfo: {} }] } }));
    assert.equal(result.status, 400);
    assert.match(result.body.message, /listProfileInfo after a state-changing PSMO/);
    assert.equal(requests.length, 0);
  });

  it("/<facility>/list -> listOrders(facility)", async t => {
    const requests = mockOperator(t, der(seq(0xA0, [orderRecord({ resourceId: "r1" }),
                                                    orderRecord({ resourceId: "r2" })])));
    assert.deepEqual((await call("/psmo/list/")).body, { resourceIdList: ["r1", "r2"] });
    assert.equal(requests[0].hex, "A006800470736D6F");
  });

  for (const verb of ["lookup", "interpret"]) {
    it(`/<facility>/${verb}/<id> -> getOrder with decoded trees`, async t => {
      const requests = mockOperator(t, der(seq(0xA1, [orderRecord({
        resourceId: "r1", status: "done", timestamp: NOW, orderDer: "A002A600",
        resultDer: "BF5105A003020101", resultClass: 1 })])));
      assert.deepEqual(await call(`/psmo/${verb}/r1`), { ok: true, status: 200, url: "", body: {
        status: "done", timestamp: String(NOW), resource: { eidValue: EID }, resultClass: "success",
        orderDer: "A002A600", rawData: "BF5105A003020101",
        orderTree: { name: "DO", tag: "A0", children: [{ name: "DO", tag: "A6" }] },
        interpretation: { name: "EuiccPackage / EuiccPackageResult", tag: "BF51", children: [
          { name: "DO", tag: "A0", children: [{ name: "INTEGER", tag: "02", value: 1 }] }] },
      } });
      assert.equal(requests[0].hex, "A10480027231");
    });
  }

  it("lookup: an order of another facility or none at all is absent", async t => {
    mockOperator(t, hex => hex === "A10480027231" ? der(seq(0xA1, [orderRecord({ resourceId: "r1" })]))
                                                  : "A100");
    assert.deepEqual(await call("/eco/lookup/r1"),
                     { ok: false, status: 404, url: "", body: { status: "absent" } });
    assert.equal((await call("/psmo/lookup/r2")).status, 404);
  });

  it("lookup: DER that does not parse leaves the tree empty", async t => {
    mockOperator(t, der(seq(0xA1, [orderRecord({ resourceId: "r1", orderDer: "A005", resultDer: "FF" })])));
    const { status, body } = await call("/psmo/lookup/r1");
    assert.equal(status, 200);
    assert.equal(body.orderTree, null);
    assert.equal(body.interpretation, null);
    assert.equal(body.rawData, "FF");
  });

  it("/<facility>/delete/<id> -> deleteOrder", async t => {
    const requests = mockOperator(t, hex => hex === "A30480027231" ? "A3030101FF" : "A303010100");
    assert.deepEqual((await call("/psmo/delete/r1")).body, { status: "deleted" });
    assert.deepEqual((await call("/psmo/delete/r2")).body, { status: "absent" });
    assert.deepEqual(requests.map(request => request.hex), ["A30480027231", "A30480027232"]);
  });

  it("unknown paths are a 404 without traffic", async t => {
    const requests = mockOperator(t, "A700");
    assert.deepEqual(await call("/nope"), { ok: false, status: 404, url: "", body: { status: "error" } });
    assert.equal((await call("/PSMO/list/")).status, 404);
    assert.equal(requests.length, 0);
  });

  it("transport errors become a 400 with the reason", async t => {
    mockOperator(t, { status: 502, hex: "" });
    assert.deepEqual(await call("/device/list"), { ok: false, status: 400, url: "",
      body: { status: "error", message: "operator endpoint answered HTTP 502" } });
    t.mock.restoreAll();
    replaceFetch(t, async () => { throw new TypeError("fetch failed"); });
    assert.deepEqual((await call("/")).body, { status: "error", message: "fetch failed" });
  });
});
