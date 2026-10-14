/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Client for the eIM operator ASN.1 channel (POST /op/asn1, see
 * asn1/EimOperatorDefinitions.asn). All operator traffic is DER - the JS
 * objects handed to the page are a browser-local representation only.
 *
 * opAdapter() additionally emulates the retired JSON REST surface for the
 * existing page code: same paths, same response shapes - but every byte on
 * the wire is ASN.1.
 */

import { TLV } from "./tlv.js";

export const OP = (() => {
  const CONTENT_TYPE = "application/x-onomondo-eimop-asn1";

  /* ---- request tags (EimOperatorRequest/Response alternatives) ---- */
  const V_LIST_ORDERS = 0xA0, V_GET_ORDER = 0xA1, V_CREATE_ORDER = 0xA2,
        V_DELETE_ORDER = 0xA3, V_LIST_DEVICES = 0xA4, V_GET_DEVICE = 0xA5,
        V_SET_LABEL = 0xA6, V_GET_INFO = 0xA7, V_POLL_EVENTS = 0xA8,
        V_GET_TRACE = 0xA9;

  async function transact(request) {
    const body = TLV.encode(request);
    const res = await fetch("/op/asn1", {
      method: "POST", headers: { "Content-Type": CONTENT_TYPE }, body: body,
    });
    if (!res.ok) throw new Error("operator endpoint answered HTTP " + res.status);
    const data = new Uint8Array(await res.arrayBuffer());
    const response = TLV.parseAll(data);
    if (response.tag !== request.tag) throw new Error("response/request tag mismatch");
    return response;
  }

  /* ---- record decoders ---- */

  const RESULT_CLASSES = ["pending", "success", "partialSuccess", "failure",
                          "procedureError", "timeout", "aborted"];

  function decodeOrder(record) {
    const summary = TLV.find(record, 0xA7);
    const rc = summary ? TLV.find(summary, 0x80) : null;
    return {
      resourceId: TLV.str(TLV.find(record, 0x80)),
      facility: TLV.str(TLV.find(record, 0x81)),
      eidValue: TLV.hex(TLV.find(record, 0x82).value),
      status: TLV.str(TLV.find(record, 0x83)),
      timestamp: TLV.int(TLV.find(record, 0x84)),
      orderDer: TLV.find(record, 0x85) ? TLV.hex(TLV.find(record, 0x85).value) : null,
      resultDer: TLV.find(record, 0x86) ? TLV.hex(TLV.find(record, 0x86).value) : null,
      resultClass: rc ? (RESULT_CLASSES[TLV.int(rc)] || "unknown") : "pending",
    };
  }

  function decodeStrList(node) {
    return (node.children || []).map(TLV.str);
  }

  function decodeDevice(record) {
    const device = {
      eidValue: TLV.hex(TLV.find(record, 0x80).value),
      label: TLV.find(record, 0x81) ? TLV.str(TLV.find(record, 0x81)) : "",
      firstSeen: TLV.int(TLV.find(record, 0x82)),
      lastSeen: TLV.int(TLV.find(record, 0x83)),
      lastEvent: TLV.find(record, 0x84) ? TLV.str(TLV.find(record, 0x84)) : "",
      rplmn: TLV.find(record, 0x85) ? TLV.hex(TLV.find(record, 0x85).value) : "",
      info: {}, profiles: [], euicc: {},
    };
    device.secondsSinceLastSeen = device.lastSeen
        ? Math.max(0, Math.floor(Date.now() / 1000) - device.lastSeen) : null;
    if (device.rplmn.length === 6) device.plmn = decodePlmn(device.rplmn);

    const info = TLV.find(record, 0xA6); // DeviceCardInfo
    if (info) {
      const grab = (t, key, kind) => {
        const f = TLV.find(info, t);
        if (!f) return;
        device.info[key] = kind === "int" ? TLV.int(f)
                         : kind === "list" ? decodeStrList(f) : TLV.str(f);
      };
      grab(0x80, "cardVersion"); grab(0x81, "imei");
      grab(0xA2, "supportedProtocols", "list"); grab(0xA3, "ipaFeatures", "list");
      grab(0x84, "ipaVersion"); grab(0x85, "ipaMode");
      grab(0x86, "freeNonVolatileMemory", "int"); grab(0x87, "freeVolatileMemory", "int");
      grab(0x88, "sasAccreditationNumber"); grab(0x89, "installedApplications", "int");
    }
    const profiles = TLV.find(record, 0xA7);
    if (profiles) {
      for (const entry of profiles.children || []) {
        const profile = {};
        const grab = (t, key) => {
          const f = TLV.find(entry, t);
          if (f) profile[key] = TLV.str(f);
        };
        grab(0x80, "iccid"); grab(0x81, "serviceProviderName");
        grab(0x82, "profileName"); grab(0x83, "profileClass"); grab(0x84, "profileState");
        const fallback = TLV.find(entry, 0x85), ecall = TLV.find(entry, 0x86);
        if (fallback) profile.fallbackAttribute = TLV.bool(fallback);
        if (ecall) profile.ecallIndication = TLV.bool(ecall);
        device.profiles.push(profile);
      }
    }
    const euicc = TLV.find(record, 0xA8);
    if (euicc) {
      const counter = TLV.find(euicc, 0x80), token = TLV.find(euicc, 0x81);
      if (counter) device.euicc.counterValue = TLV.int(counter);
      if (token) device.euicc.associationToken = TLV.int(token);
      const consumer = TLV.find(euicc, 0x82);
      if (consumer) device.euicc.consumerEuicc = TLV.bool(consumer);
      const pk = TLV.find(euicc, 0x83);
      if (pk) device.euicc.signPubKeySet = TLV.bool(pk);
      const algo = TLV.find(euicc, 0x84);
      if (algo) device.euicc.signAlgo = TLV.str(algo);
    }
    device.euiccType = device.euicc.consumerEuicc
        ? "GSMA_SGP_22 (consumer, IoT emulation)" : "GSMA_SGP_32";
    return device;
  }

  function decodePlmn(hex6) {
    // 3-octet BCD PLMN coding (TS 24.008): MCC2 MCC1 | MNC3 MCC3 | MNC2 MNC1
    const d = hex6.split("");
    const mcc = d[1] + d[0] + d[3];
    let mnc = d[5] + d[4];
    if (d[2].toUpperCase() !== "F") mnc += d[2];
    return { mcc: mcc, mnc: mnc };
  }

  function decodeEvent(node) {
    const event = {
      id: TLV.int(TLV.find(node, 0x80)),
      ts: TLV.int(TLV.find(node, 0x81)),
      kind: TLV.str(TLV.find(node, 0x82)),
    };
    const grab = (t, key) => {
      const f = TLV.find(node, t);
      if (f) event[key] = TLV.str(f);
    };
    grab(0x83, "resourceId"); grab(0x84, "facility"); grab(0x85, "eidValue");
    grab(0x86, "status"); grab(0x87, "name");
    const der = TLV.find(node, 0x88);
    if (der) event.der = TLV.hex(der.value);
    return event;
  }

  function decodeTraceEntry(node) {
    const entry = {
      id: TLV.int(TLV.find(node, 0x80)),
      ts: TLV.int(TLV.find(node, 0x81)),
      direction: TLV.str(TLV.find(node, 0x82)),
      name: TLV.str(TLV.find(node, 0x83)),
      der: TLV.hex(TLV.find(node, 0x87).value),
    };
    const grab = (t, key) => {
      const f = TLV.find(node, t);
      if (f) entry[key] = TLV.str(f);
    };
    grab(0x84, "pid"); grab(0x85, "eidValue"); grab(0x86, "resourceId");
    return entry;
  }

  /* ---- verbs ---- */

  async function listOrders(facility) {
    const fields = facility ? [TLV.makeStr(0x80, facility)] : [];
    const response = await transact(TLV.make(V_LIST_ORDERS, fields));
    return (response.children || []).map(decodeOrder);
  }
  async function getOrder(resourceId) {
    const response = await transact(
        TLV.make(V_GET_ORDER, [TLV.makeStr(0x80, resourceId)]));
    return response.children && response.children.length
        ? decodeOrder(response.children[0]) : null;
  }
  async function createOrder(facility, eidHex, payloadNode) {
    const response = await transact(TLV.make(V_CREATE_ORDER, [
      TLV.makeStr(0x80, facility),
      TLV.prim(0x81, TLV.unhex(eidHex)),
      payloadNode,
    ]));
    const error = TLV.find(response, 0x81);
    if (error) throw new Error(TLV.str(error));
    return TLV.str(TLV.find(response, 0x80));
  }
  async function deleteOrder(resourceId) {
    const response = await transact(
        TLV.make(V_DELETE_ORDER, [TLV.makeStr(0x80, resourceId)]));
    return TLV.bool(TLV.find(response, 0x01));
  }
  async function listDevices() {
    const response = await transact(TLV.make(V_LIST_DEVICES, []));
    return (response.children || []).map(decodeDevice);
  }
  async function getDevice(eidHex) {
    const response = await transact(
        TLV.make(V_GET_DEVICE, [TLV.prim(0x80, TLV.unhex(eidHex))]));
    return response.children && response.children.length
        ? decodeDevice(response.children[0]) : null;
  }
  async function setLabel(eidHex, label) {
    const response = await transact(TLV.make(V_SET_LABEL, [
      TLV.prim(0x80, TLV.unhex(eidHex)), TLV.makeStr(0x81, label)]));
    return TLV.bool(TLV.find(response, 0x01));
  }
  async function info() {
    const response = await transact(TLV.make(V_GET_INFO, []));
    const out = {
      eimId: TLV.str(TLV.find(response, 0x80)),
      eimIdType: TLV.str(TLV.find(response, 0x81)),
      vsn: TLV.str(TLV.find(response, 0x83)),
    };
    const fqdn = TLV.find(response, 0x82);
    if (fqdn) out.eimFqdn = TLV.str(fqdn);
    const cfg = TLV.find(response, 0x84);
    if (cfg) out.eimConfigurationData = TLV.hex(cfg.value);
    const bf57 = TLV.find(response, 0x85);
    if (bf57) out.addInitialEimRequest = TLV.hex(bf57.value);
    const smdp = TLV.find(response, 0x86);
    if (smdp) out.smdpDefaultAddress = TLV.str(smdp);
    return out;
  }
  async function pollEvents(sinceId, maxWaitMs) {
    const response = await transact(TLV.make(V_POLL_EVENTS, [
      TLV.makeInt(0x80, sinceId), TLV.makeInt(0x81, maxWaitMs)]));
    return {
      lastId: TLV.int(TLV.find(response, 0x80)),
      gap: TLV.bool(TLV.find(response, 0x81)),
      events: (TLV.find(response, 0xA2).children || []).map(decodeEvent),
    };
  }
  async function getTrace(resourceId, eidHex, sinceId) {
    const fields = [];
    if (resourceId) fields.push(TLV.makeStr(0x80, resourceId));
    if (eidHex) fields.push(TLV.prim(0x81, TLV.unhex(eidHex)));
    if (sinceId) fields.push(TLV.makeInt(0x82, sinceId));
    const response = await transact(TLV.make(V_GET_TRACE, fields));
    return (response.children || []).map(decodeTraceEntry);
  }

  /* ---- order payload builders (internal order JSON -> SGP.32 DER) ---- */

  function iccidNode(hex) { return TLV.prim(0x5A, TLV.unhex(hex)); }

  function buildPsmo(op) {
    const kind = Object.keys(op)[0];
    const params = op[kind];
    switch (kind) {
    case "enable": {
      const children = [iccidNode(params.iccid)];
      if (params.rollback) children.push(TLV.prim(0x05, new Uint8Array(0)));
      return TLV.make(0xA3, children);
    }
    case "disable": return TLV.make(0xA4, [iccidNode(params.iccid)]);
    case "delete": return TLV.make(0xA5, [iccidNode(params.iccid)]);
    case "listProfileInfo": {
      const children = [];
      if (params.searchCriteria) {
        if (params.searchCriteria.iccid)
          children.push(TLV.make(0xA0, [iccidNode(params.searchCriteria.iccid)]));
        else if (params.searchCriteria.isdpAid)
          children.push(TLV.make(0xA0, [TLV.prim(0x4F, TLV.unhex(params.searchCriteria.isdpAid))]));
        else throw new Error("unsupported listProfileInfo search criteria");
      }
      if (params.tagList) children.push(TLV.prim(0x5C, TLV.unhex(params.tagList)));
      return TLV.make(0xBF2D, children);
    }
    case "getRAT": return TLV.make(0xA6, []);
    case "configureImmediateEnable": {
      const children = [];
      if (params.immediateEnableFlag) children.push(TLV.prim(0x80, new Uint8Array(0)));
      if (params.defaultSmdpAddress) children.push(TLV.makeStr(0x82, params.defaultSmdpAddress));
      return TLV.make(0xA7, children);
    }
    case "setFallbackAttribute": return TLV.make(0xA8, [iccidNode(params.iccid)]);
    case "unsetFallbackAttribute": return TLV.make(0xA9, []);
    case "setDefaultDpAddress":
      return TLV.make(0xBF65, [TLV.makeStr(0x80, params.defaultDpAddress)]);
    }
    throw new Error("unsupported PSMO: " + kind);
  }

  // Package ordering constraints (SGP.32 2.11.1.1.3), the same checks the
  // eIM applies when it builds the package: an invalid combination would
  // only fail at delivery.
  function checkPsmoPackage(list) {
    let enables = 0, disables = 0;
    let stateChanged = false, rollbackEnable = false, hasDelete = false;
    for (const op of list) {
      const kind = Object.keys(op)[0];
      if (kind === "enable") {
        enables++;
        stateChanged = true;
        if (op.enable.rollback) rollbackEnable = true;
      } else if (kind === "disable") {
        disables++;
        stateChanged = true;
      } else if (kind === "delete") {
        hasDelete = true;
        stateChanged = true;
      } else if (kind === "listProfileInfo" && stateChanged) {
        throw new Error("listProfileInfo after a state-changing PSMO (SGP.32 2.11.1.1.3)");
      }
    }
    if (enables > 1 || disables > 1)
      throw new Error("more than one enable/disable PSMO in a package (SGP.32 2.11.1.1.3)");
    if (rollbackEnable && hasDelete)
      throw new Error("enable with rollback cannot be combined with delete " +
                      "(the rollback target must not be deleted)");
  }

  // PEM (the first BEGIN/END block, text around it is ignored) or hex DER.
  function pemOrHexToDer(content) {
    if (content.includes("-----BEGIN")) {
      const block = content.match(/-----BEGIN[^-]*-----([\s\S]*?)-----END/);
      if (!block) throw new Error("malformed PEM");
      const bin = atob(block[1].replace(/\s+/g, ""));
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    return TLV.unhex(content);
  }

  // Re-tag a DER SEQUENCE (SubjectPublicKeyInfo or Certificate) as the
  // automatic-tag CHOICE alternative [0]/[1] inside eimPublicKeyData /
  // trustedPublicKeyDataTls, content bytes verbatim. A SubjectPublicKeyInfo
  // is SEQUENCE { AlgorithmIdentifier SEQUENCE, BIT STRING }; anything else
  // is taken as a Certificate.
  function keyDataChoice(der) {
    const node = TLV.parseAll(der);
    if (node.tag !== 0x30) throw new Error("key/certificate DER must be a SEQUENCE");
    const isSpki = node.children && node.children.length === 2 &&
        node.children[0].tag === 0x30 && node.children[1].tag === 0x03;
    return { tag: isSpki ? 0xA0 : 0xA1, value: node.value };
  }

  const EIM_PROTOCOL_BITS = {
    eimRetrieveHttps: 0, eimRetrieveCoaps: 1, eimInjectHttps: 2,
    eimInjectCoaps: 3, eimProprietary: 4,
  };
  const EIM_ID_TYPES = {
    oid: 1, fqdn: 2, proprietary: 3,
    eimIdTypeOid: 1, eimIdTypeFqdn: 2, eimIdTypeProprietary: 3,
  };
  const EIM_ID_TYPE_FQDN = 2;

  // EimIdType from its short/full name or number.
  function eimIdTypeValue(value) {
    const number = typeof value === "string" ? EIM_ID_TYPES[value] : value;
    if (number !== 1 && number !== 2 && number !== 3)
      throw new Error("unknown eimIdType " + value);
    return number;
  }

  // Named BIT STRING content from the set bit numbers (bit 0 = MSB of the
  // first content octet, trailing zero bits truncated).
  function bitString(bits) {
    if (!bits.length) return new Uint8Array([0]);
    const maxBit = Math.max(...bits);
    const bytes = new Uint8Array(1 + (maxBit >> 3) + 1);
    bytes[0] = 7 - (maxBit & 7); // unused bits in the last octet
    for (const bit of bits) bytes[1 + (bit >> 3)] |= 0x80 >> (bit & 7);
    return bytes;
  }

  // Field rules for the structured form (SGP.32 2.11.1.1.1 / 2.11.1.1.2 /
  // 3.4.2), as enforced by the eIM's own builder: an invalid eCO otherwise
  // burns a counterValue and fails on-card with commandError.
  function checkEimConfigRules(cfg, isAdd) {
    if (isAdd && (cfg.eimId === undefined || cfg.counterValue === undefined ||
                  (cfg.eimPublicKey === undefined && cfg.tlsCertificate === undefined)))
      throw new Error("addEim requires eimId, counterValue and eimPublicKeyData");
    const idType = cfg.eimIdType === undefined ? 3 : eimIdTypeValue(cfg.eimIdType);
    if (idType === EIM_ID_TYPE_FQDN && cfg.eimFqdn !== undefined)
      throw new Error("eimFqdn SHALL NOT be provided with eimIdType fqdn (redundant with eimId)");
    if (isAdd && idType !== EIM_ID_TYPE_FQDN && cfg.eimFqdn === undefined)
      throw new Error("eimFqdn is required when eimIdType is not fqdn");
    if (!isAdd && cfg.associationToken !== undefined)
      throw new Error("updateEim SHALL NOT carry an associationToken");
  }

  // The EimConfigurationData content octets: a raw DER SEQUENCE taken as-is,
  // or built from the structured form fields.
  function buildEimConfigValue(cfg, isAdd) {
    if (cfg.eimConfigurationData !== undefined) {
      const raw = TLV.parseAll(TLV.unhex(cfg.eimConfigurationData));
      if (raw.tag !== 0x30) throw new Error("eimConfigurationData must be a DER SEQUENCE");
      if (!isAdd && TLV.find(raw, 0x84))
        throw new Error("updateEim SHALL NOT carry an associationToken");
      return raw.value;
    }
    checkEimConfigRules(cfg, isAdd);
    const children = [TLV.makeStr(0x80, cfg.eimId)];
    if (cfg.eimFqdn !== undefined) children.push(TLV.makeStr(0x81, cfg.eimFqdn));
    if (cfg.eimIdType !== undefined) children.push(TLV.makeInt(0x82, eimIdTypeValue(cfg.eimIdType)));
    if (cfg.counterValue !== undefined) children.push(TLV.makeInt(0x83, cfg.counterValue));
    if (cfg.associationToken !== undefined) children.push(TLV.makeInt(0x84, cfg.associationToken));
    if (cfg.eimPublicKey !== undefined) {
      const choice = keyDataChoice(pemOrHexToDer(cfg.eimPublicKey));
      children.push(TLV.make(0xA5, [choice]));
    }
    if (cfg.tlsCertificate !== undefined) {
      const choice = keyDataChoice(pemOrHexToDer(cfg.tlsCertificate));
      children.push(TLV.make(0xA6, [choice]));
    }
    if (cfg.eimSupportedProtocols !== undefined) {
      const bits = cfg.eimSupportedProtocols.map(p => {
        if (!Object.hasOwn(EIM_PROTOCOL_BITS, p)) throw new Error("unknown protocol " + p);
        return EIM_PROTOCOL_BITS[p];
      });
      children.push(TLV.prim(0x87, bitString(bits)));
    }
    if (cfg.euiccCiPKId !== undefined) children.push(TLV.prim(0x88, TLV.unhex(cfg.euiccCiPKId)));
    if (cfg.indirectProfileDownload) children.push(TLV.prim(0x89, new Uint8Array(0)));
    return TLV.concat(children.map(TLV.encode));
  }

  function buildEco(op) {
    const kind = Object.keys(op)[0];
    const params = op[kind];
    switch (kind) {
    case "addEim": return TLV.prim(0xA8, buildEimConfigValue(params, true));
    case "updateEim": return TLV.prim(0xAA, buildEimConfigValue(params, false));
    case "deleteEim": return TLV.make(0xA9, [TLV.makeStr(0x80, params.eimId)]);
    case "listEim": return TLV.make(0xAB, []);
    }
    throw new Error("unsupported eCO: " + kind);
  }

  /* -- vendor IPAe configuration (see the IPAe configuration module) -- */

  const POLLING_FLAGS = {
    pollingAtPowerOn: 0x81, pollingAtMCCChange: 0x82, pollingAtMNCChange: 0x83,
    pollingAtImeiChange: 0x84, pollingAtRegularPeriod: 0x85, pollingAtFallback: 0x86,
    pollingAtDeviceTrigViaApdu: 0x87, pollingAtDeviceTrigViaStk: 0x88,
    pollingAtRemoteTrig: 0x89,
  };
  const POLLING_COUNTERS = {
    regularPollingPeriod: 0xD1, pollingInterval: 0xD2,
    pollingAfterStatusCountAtPowerToPLI: 0xD3, pollingAfterStatusCountAtPowerOn: 0xD4,
    pollingAfterPowerOnCount: 0xD5, pollingAfterStatusCountAtMccChange: 0xD6,
    pollingAfterStatusCountAtMncChange: 0xD7,
  };

  // Octet1/Octet2 member holding an unsigned big-endian integer.
  function octetInt(tag, value, octets, name) {
    if (!Number.isInteger(value) || value < 0 || value >= 2 ** (8 * octets))
      throw new Error(name + " must be an integer in 0.." + (2 ** (8 * octets) - 1));
    const bytes = new Uint8Array(octets);
    for (let i = octets - 1; i >= 0; i--) { bytes[i] = value & 0xFF; value >>>= 8; }
    return TLV.prim(tag, bytes);
  }

  // '00': fallback attribute as defined in SGP.32, '01': round robin
  const FALLBACK_MECHANISMS = { fallbackAttribute: 0, roundRobin: 1 };

  function buildPollingConfig(cfg, memberTag) {
    const flags = [];
    for (const [name, tag] of Object.entries(POLLING_FLAGS))
      if (cfg[name] !== undefined) flags.push(TLV.makeBool(tag, cfg[name]));
    const children = [TLV.make(0xF0, flags)];
    for (const [name, tag] of Object.entries(POLLING_COUNTERS))
      if (cfg[name] !== undefined) children.push(octetInt(tag, cfg[name], 2, name));
    return { tag: memberTag, children: children };
  }

  function buildResilienceConfig(cfg, memberTag) {
    const children = [];
    if (cfg.fallbackAfterStatusCount !== undefined)
      children.push(octetInt(0xD8, cfg.fallbackAfterStatusCount, 2, "fallbackAfterStatusCount"));
    if (cfg.rollbackAfterStatusCount !== undefined)
      children.push(octetInt(0xD9, cfg.rollbackAfterStatusCount, 2, "rollbackAfterStatusCount"));
    const behavior = [];
    if (cfg.triggerFallbackUnreachableEim !== undefined)
      behavior.push(TLV.makeBool(0x81, cfg.triggerFallbackUnreachableEim));
    if (cfg.triggerRollbackUnreachableEim !== undefined)
      behavior.push(TLV.makeBool(0x82, cfg.triggerRollbackUnreachableEim));
    if (cfg.fallbackMechanismType !== undefined) {
      const type = cfg.fallbackMechanismType;
      const value = typeof type === "string" ? FALLBACK_MECHANISMS[type] : type;
      if (value !== 0 && value !== 1) throw new Error("unknown fallbackMechanismType " + type);
      behavior.push(TLV.prim(0x83, new Uint8Array([value])));
    }
    if (cfg.ignoreNSEDuringMonitoring !== undefined)
      behavior.push(octetInt(0x84, cfg.ignoreNSEDuringMonitoring, 1, "ignoreNSEDuringMonitoring"));
    if (behavior.length) children.push(TLV.make(0xFA, behavior));
    if (!children.length) throw new Error("empty resilience configuration");
    return { tag: memberTag, children: children };
  }

  // IpaConfigurationData ::= SEQUENCE { connectionRetries [PRIVATE 1]
  // Octet1, smartRetryDelay [PRIVATE 2] Octet2 } (both OPTIONAL)
  function buildIpaConfigurationData(data, memberTag) {
    const children = [];
    if (data.connectionRetries !== undefined)
      children.push(octetInt(0xC1, data.connectionRetries, 1, "connectionRetries"));
    if (data.smartRetryDelay !== undefined)
      children.push(octetInt(0xC2, data.smartRetryDelay, 2, "smartRetryDelay"));
    if (!children.length) throw new Error("empty IPA configuration");
    return { tag: memberTag, children: children };
  }

  function buildProfileConfig(data, memberTag) {
    const children = [];
    if (data.pollingConfig) children.push(buildPollingConfig(data.pollingConfig, 0xA0));
    if (data.resilienceConfig) children.push(buildResilienceConfig(data.resilienceConfig, 0xA1));
    if (!children.length) throw new Error("empty profile configuration");
    return { tag: memberTag, children: children };
  }

  function buildIpaConfigOperation(ops) {
    // read and write operations cannot be mixed within one request
    const reads = [], writes = [];
    for (const op of ops) {
      const kind = Object.keys(op)[0];
      const params = op[kind];
      switch (kind) {
      case "readIpaConfig": reads.push(TLV.make(0xA1, [])); break;
      case "readDefaultProfileConfig": reads.push(TLV.make(0xA3, [])); break;
      case "readSpecificProfileConfig":
        reads.push(TLV.make(0xA5, [iccidNode(params.iccid)])); break;
      case "writeIpaConfig":
        writes.push(buildIpaConfigurationData(params, 0xA2)); break;
      case "writeDefaultProfileConfig":
        writes.push(buildProfileConfig(params, 0xA4)); break;
      case "addOrUpdateSpecificProfileConfig":
        writes.push(TLV.make(0xA6, [iccidNode(params.iccid),
            buildProfileConfig(params.specificProfileConfigData, 0x30)]));
        break;
      case "deleteSpecificProfileConfig":
        writes.push(TLV.make(0xA7, [iccidNode(params.iccid)])); break;
      default: throw new Error("unsupported ipaconfig operation: " + kind);
      }
    }
    if (reads.length && writes.length)
      throw new Error("cannot mix read and write ipaconfig operations");
    return reads.length ? TLV.make(0xA0, reads) : TLV.make(0xA1, writes);
  }

  function buildEuiccParams(params) {
    const ops = [];
    for (const param of params) {
      const kind = Object.keys(param)[0];
      const value = param[kind];
      switch (kind) {
      case "read": ops.push(TLV.make(0xA0, [])); break;
      case "counterValue": ops.push(TLV.makeInt(0x81, value)); break;
      case "associationToken": ops.push(TLV.makeInt(0x82, value)); break;
      case "consumerEuicc": ops.push(TLV.makeBool(0x83, value)); break;
      case "signAlgo": ops.push(TLV.makeStr(0x84, value)); break;
      case "signPubKey": ops.push(TLV.prim(0x85, TLV.unhex(value))); break;
      default: throw new Error("unsupported applet parameter: " + kind);
      }
    }
    return TLV.make(0x30, ops);
  }

  // Build the operator createOrder payload DER node from the internal order
  // object the page's forms produce ({psmo: [...]}, {download: {...}}, ...).
  function buildPayload(facility, order) {
    if (facility === "psmo") {
      checkPsmoPackage(order.psmo);
      return TLV.make(0xA0, order.psmo.map(buildPsmo));
    }
    if (facility === "eco")
      return TLV.make(0xA1, order.eco.map(buildEco));
    if (facility === "edr") {
      const children = [TLV.prim(0x5C, TLV.unhex(order.edr.tagList))];
      if (order.edr.euiccCiPKId)
        children.push(TLV.prim(0x04, TLV.unhex(order.edr.euiccCiPKId)));
      return TLV.make(0xBF52, children);
    }
    if (facility === "download") {
      if (order.download.activationCode)
        return TLV.make(0xA0, [TLV.makeStr(0x80, order.download.activationCode)]);
      return TLV.make(0xA0, [TLV.prim(0x81, new Uint8Array(0))]);
    }
    if (facility === "ipaconfig")
      return buildIpaConfigOperation(order.ipaconfig);
    if (facility === "euicc")
      return buildEuiccParams(order.euicc);
    throw new Error("unsupported facility: " + facility);
  }

  /* ---- REST-surface adapter for the existing page code ----
   * Emulates the retired JSON API paths over the operator DER channel.
   * Returns fetch-Response-like objects: {ok, status, url, json()}. */

  function jsonResponse(body, status, url) {
    return { ok: (status || 200) < 400, status: status || 200, url: url || "",
             json: async () => body };
  }

  async function adapter(url, options) {
    const path = url.split("?")[0];
    let match;
    try {
      if (path === "/")
        return jsonResponse(await info());
      if (path === "/device/list") {
        const devices = await listDevices();
        return jsonResponse({ devices: devices });
      }
      if ((match = path.match(/^\/device\/info\/([0-9A-Fa-f]+)$/))) {
        const device = await getDevice(match[1]);
        return device ? jsonResponse(device) : jsonResponse({ status: "absent" }, 404);
      }
      if ((match = path.match(/^\/device\/label\/([0-9A-Fa-f]+)$/))) {
        const body = JSON.parse(options.body);
        const ok = await setLabel(match[1], body.label);
        return jsonResponse({ status: ok ? "ok" : "absent" }, ok ? 200 : 404);
      }
      if ((match = path.match(/^\/([a-z]+)\/create\/?$/))) {
        const facility = match[1];
        const body = JSON.parse(options.body);
        const payload = buildPayload(facility, body.order);
        const resourceId = await createOrder(facility, body.eidValue, payload);
        return jsonResponse({ status: "created" }, 303,
                            "/" + facility + "/lookup/" + resourceId);
      }
      if ((match = path.match(/^\/([a-z]+)\/list\/?$/))) {
        const orders = await listOrders(match[1]);
        return jsonResponse({ resourceIdList: orders.map(o => o.resourceId) });
      }
      if ((match = path.match(/^\/([a-z]+)\/(lookup|interpret)\/(.+)$/))) {
        const order = await getOrder(match[3]);
        if (!order || order.facility !== match[1])
          return jsonResponse({ status: "absent" }, 404);
        const detail = {
          status: order.status,
          timestamp: String(order.timestamp),
          resource: { eidValue: order.eidValue },
          resultClass: order.resultClass,
          orderDer: order.orderDer,
          rawData: order.resultDer,
          orderTree: null, interpretation: null,
        };
        try {
          if (order.orderDer)
            detail.orderTree = TLV.tree(TLV.parseAll(TLV.unhex(order.orderDer)));
        } catch (e) {}
        try {
          if (order.resultDer)
            detail.interpretation = TLV.tree(TLV.parseAll(TLV.unhex(order.resultDer)));
        } catch (e) {}
        return jsonResponse(detail);
      }
      if ((match = path.match(/^\/([a-z]+)\/delete\/(.+)$/))) {
        const deleted = await deleteOrder(match[2]);
        return jsonResponse({ status: deleted ? "deleted" : "absent" });
      }
    } catch (error) {
      return jsonResponse({ status: "error", message: String(error.message || error) }, 400);
    }
    return jsonResponse({ status: "error" }, 404);
  }

  return { transact, listOrders, getOrder, createOrder, deleteOrder,
           listDevices, getDevice, setLabel, info, pollEvents, getTrace,
           buildPayload, adapter };
})();
