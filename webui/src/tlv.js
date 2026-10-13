/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * BER/DER TLV codec for the browser - the JS sibling of src/tlv.cpp. Tags
 * are numbers in the same uint32 convention (0x5A, 0xBF4F, ...); values are
 * Uint8Array. A node is { tag, value } (primitive) or { tag, children }
 * (constructed); parse() fills both where possible.
 */


export const TLV = (() => {

  function unhex(hex) {
    const clean = hex.replace(/\s+/g, "");
    if (!/^([0-9A-Fa-f]{2})*$/.test(clean)) throw new Error("bad hex string");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++)
      out[i] = parseInt(clean.substr(2 * i, 2), 16);
    return out;
  }

  function hex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  }

  function tagBytes(tag) {
    const out = [];
    if (tag > 0xFFFFFF) out.push((tag >>> 24) & 0xFF);
    if (tag > 0xFFFF) out.push((tag >>> 16) & 0xFF);
    if (tag > 0xFF) out.push((tag >>> 8) & 0xFF);
    out.push(tag & 0xFF);
    return out;
  }

  function lenBytes(len) {
    if (len < 0x80) return [len];
    const tmp = [];
    let v = len;
    while (v > 0) { tmp.unshift(v & 0xFF); v >>>= 8; }
    return [0x80 | tmp.length, ...tmp];
  }

  function isConstructedTag(tag) {
    const first = tag > 0xFFFF ? (tag >>> 16) & 0xFF
                : tag > 0xFF ? (tag >>> 8) & 0xFF : tag & 0xFF;
    return (first & 0x20) !== 0;
  }

  // node: {tag, value?:Uint8Array, children?:[node]}. children win when set.
  function encode(node) {
    let content;
    if (Array.isArray(node.children))
      content = concat(node.children.map(encode));
    else
      content = node.value || new Uint8Array(0);
    const head = [...tagBytes(node.tag), ...lenBytes(content.length)];
    const out = new Uint8Array(head.length + content.length);
    out.set(head, 0);
    out.set(content, head.length);
    return out;
  }

  function concat(arrays) {
    const total = arrays.reduce((n, a) => n + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) { out.set(a, offset); offset += a.length; }
    return out;
  }

  // Parse ONE TLV at offset; returns {node, next}.
  function parseOne(data, offset) {
    const start = offset;
    if (offset >= data.length) throw new Error("truncated TLV (tag)");
    let tag = data[offset];
    const constructed = (data[offset] & 0x20) !== 0;
    if ((data[offset] & 0x1F) === 0x1F) { // multi-byte tag, at most 4 octets
      let tagLength = 1;
      do {
        offset++;
        if (offset >= data.length) throw new Error("truncated TLV (tag)");
        if (++tagLength > 4) throw new Error("TLV tag too long");
        tag = tag * 256 + data[offset]; // not "<< 8": 4-octet tags exceed int32
      } while (data[offset] & 0x80);
    }
    offset++;
    if (offset >= data.length) throw new Error("truncated TLV (length)");
    let len = data[offset++];
    if (len & 0x80) {
      const n = len & 0x7F;
      if (n === 0 || n > 4) throw new Error("unsupported TLV length");
      len = 0;
      for (let i = 0; i < n; i++) {
        if (offset >= data.length) throw new Error("truncated TLV (length)");
        len = len * 256 + data[offset++];
      }
    }
    if (len > data.length - offset) throw new Error("truncated TLV (value)");
    const value = data.slice(offset, offset + len);
    const node = { tag, value, constructed, raw: data.slice(start, offset + len) };
    if (constructed) {
      try {
        node.children = parseList(value);
      } catch (e) {
        node.children = null; // constructed but not parseable as TLV list
      }
    }
    return { node, next: offset + len };
  }

  function parseList(data) {
    const out = [];
    let offset = 0;
    while (offset < data.length) {
      const { node, next } = parseOne(data, offset);
      out.push(node);
      offset = next;
    }
    return out;
  }

  function parseAll(data) {
    const { node, next } = parseOne(data, 0);
    if (next !== data.length) throw new Error("trailing bytes after TLV");
    return node;
  }

  function find(node, tag) {
    for (const child of node.children || [])
      if (child.tag === tag) return child;
    return null;
  }
  function findAll(node, tag) {
    return (node.children || []).filter(child => child.tag === tag);
  }

  function make(tag, children) { return { tag, children: children || [] }; }
  function prim(tag, value) { return { tag, value }; }
  function makeStr(tag, s) { return { tag, value: new TextEncoder().encode(s) }; }
  function makeInt(tag, n) {
    let v = BigInt(n);
    const negative = v < 0n;
    const bytes = [];
    if (v === 0n) bytes.push(0);
    while (v !== 0n && v !== -1n) { bytes.unshift(Number(v & 0xFFn)); v >>= 8n; }
    if (negative) { if (bytes.length === 0 || !(bytes[0] & 0x80)) bytes.unshift(0xFF); }
    else if (bytes[0] & 0x80) bytes.unshift(0);
    return { tag, value: new Uint8Array(bytes) };
  }
  function makeBool(tag, b) { return { tag, value: new Uint8Array([b ? 0xFF : 0x00]) }; }

  function str(node) { return new TextDecoder().decode(node.value); }
  function int(node) {
    let v = 0n;
    const negative = node.value.length > 0 && (node.value[0] & 0x80);
    for (const byte of node.value) v = (v << 8n) | BigInt(byte);
    if (negative) v -= 1n << BigInt(8 * node.value.length);
    return Number(v);
  }
  function bool(node) { return node.value.length > 0 && node.value[0] !== 0; }

  /* Well-known SGP.32/SGP.22 tag names for display (top-level oriented -
   * context tags inside structures are shown numerically). */
  const TAG_NAMES = {
    0xBF20: "EUICCInfo1", 0xBF22: "EUICCInfo2", 0xBF25: "StoreMetadataRequest",
    0xBF27: "ProfileInstallationResultData", 0xBF2B: "RetrieveNotificationsListResponse",
    0xBF2D: "ProfileInfoList (listProfileInfo)", 0xBF2F: "NotificationMetadata",
    0xBF36: "BoundProfilePackage", 0xBF37: "ProfileInstallationResult",
    0xBF38: "AuthenticateServerResponse",
    0xBF39: "InitiateAuthentication (ESipa)", 0xBF3A: "GetBoundProfilePackage (ESipa)",
    0xBF3B: "AuthenticateClient (ESipa)", 0xBF3D: "HandleNotification (ESipa)",
    0xBF41: "CancelSession", 0xBF42: "IpaeActivation",
    0xBF4E: "TransferEimPackage", 0xBF4F: "GetEimPackage (ESipa)",
    0xBF50: "ProvideEimPackageResult (ESipa)",
    0xBF51: "EuiccPackage / EuiccPackageResult", 0xBF52: "IpaEuiccData",
    0xBF53: "EimAcknowledgements", 0xBF54: "ProfileDownloadTrigger",
    0xBF55: "GetEimConfigurationData", 0xBF56: "GetCertsRequest",
    0xBF57: "AddInitialEim", 0xBF58: "ProfileRollback",
    0xBF5A: "ImmediateEnable", 0xBF5B: "EnableEmergencyProfile",
    0xBF5C: "DisableEmergencyProfile", 0xBF5F: "GetConnectivityParameters",
    0xBF64: "EuiccMemoryReset", 0xBF65: "SetDefaultDpAddress",
    0xBF7F: "CustomIpaService", 0xEA: "IpaConfigRequest/Result",
    0x5A: "ICCID / EID", 0x4F: "ISD-P AID", 0x5C: "tagList", 0x5F37: "signature",
    0xE3: "ProfileInfo", 0x9F70: "profileState", 0x90: "nickname/ipaMode",
    0x91: "serviceProviderName", 0x92: "profileName", 0x95: "profileClass",
    0x9F26: "fallbackAttribute", 0x9F67: "fallbackAllowed", 0x9F7B: "ecallIndication",
    0x30: "SEQUENCE", 0x02: "INTEGER", 0x01: "BOOLEAN", 0x04: "OCTET STRING",
    0x0C: "UTF8String", 0x05: "NULL", 0x06: "OBJECT IDENTIFIER", 0x03: "BIT STRING",
  };

  function tagName(tag) {
    return TAG_NAMES[tag] || null;
  }
  function tagHex(tag) {
    return hex(new Uint8Array(tagBytes(tag)));
  }

  // Convert a parsed node into the render-tree shape the web UI displays:
  // {name, tag, value?, children?}
  function tree(node) {
    const out = { name: tagName(node.tag) || "DO", tag: tagHex(node.tag) };
    if (node.children && node.children.length) {
      out.children = node.children.map(tree);
    } else if (node.tag === 0x0C) {
      out.value = str(node);
    } else if (node.tag === 0x02) {
      out.value = int(node);
    } else if (node.tag === 0x01) {
      out.value = bool(node);
    } else if (node.tag === 0x05) {
      out.value = null;
    } else if (node.value && node.value.length) {
      out.value = hex(node.value);
    }
    return out;
  }

  return { unhex, hex, encode, parseAll, parseList, find, findAll,
           make, prim, makeStr, makeInt, makeBool, str, int, bool,
           tagName, tagHex, tree, concat };
})();
