/* Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Unit tests of the browser BER/DER TLV codec (webui/src/tlv.js). Where the
 * C++ codec (src/tlv.cpp) has pinned vectors in tests/test_tlv.cpp, the
 * same bytes are asserted here.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { TLV } from "../../webui/src/tlv.js";

const encodeHex = node => TLV.hex(TLV.encode(node));
const parseHex = hex => TLV.parseAll(TLV.unhex(hex));
const filled = (length, byte = 0xAB) => new Uint8Array(length).fill(byte);

describe("hex helpers", () => {
  it("unhex accepts both cases and ignores whitespace", () => {
    assert.deepEqual(TLV.unhex("0a Bc\n\tFF"), new Uint8Array([0x0A, 0xBC, 0xFF]));
    assert.deepEqual(TLV.unhex(""), new Uint8Array(0));
  });

  it("unhex rejects odd lengths and non-hex digits", () => {
    assert.throws(() => TLV.unhex("ABC"), /bad hex string/);
    assert.throws(() => TLV.unhex("0G"), /bad hex string/);
  });

  it("hex emits upper case", () => {
    assert.equal(TLV.hex(new Uint8Array([0x00, 0x0F, 0xAB])), "000FAB");
    assert.equal(TLV.hex([]), "");
  });

  it("concat joins byte arrays", () => {
    assert.deepEqual(TLV.concat([TLV.unhex("01"), new Uint8Array(0), TLV.unhex("0203")]),
                     TLV.unhex("010203"));
  });
});

describe("length forms", () => {
  const forms = [
    [0, "0400"], [1, "0401"], [127, "047F"],
    [128, "048180"], [255, "0481FF"],
    [256, "04820100"], [300, "0482012C"], [65535, "0482FFFF"],
    [65536, "0483010000"],
  ];
  for (const [length, head] of forms) {
    it(`${length} content octets: header ${head}`, () => {
      const der = TLV.encode(TLV.prim(0x04, filled(length)));
      assert.equal(TLV.hex(der.subarray(0, head.length / 2)), head);
      assert.equal(der.length, head.length / 2 + length);
      const node = TLV.parseAll(der);
      assert.equal(node.tag, 0x04);
      assert.deepEqual(node.value, filled(length));
      assert.deepEqual(node.raw, der);
    });
  }

  it("parses the four-octet length form", () => {
    assert.equal(TLV.hex(parseHex("048400000003AABBCC").value), "AABBCC");
  });

  it("parses a non-minimal BER length but re-encodes DER (raw keeps the input)", () => {
    const node = parseHex("048103AABBCC");
    assert.equal(TLV.hex(node.value), "AABBCC");
    assert.equal(encodeHex(node), "0403AABBCC");
    assert.equal(TLV.hex(node.raw), "048103AABBCC");
    const outer = parseHex("3006048103AABBCC");
    assert.equal(TLV.hex(outer.children[0].raw), "048103AABBCC");
  });

  it("rejects the indefinite and over-long length forms", () => {
    assert.throws(() => parseHex("3080"), /unsupported TLV length/);
    assert.throws(() => parseHex("04850000000001AA"), /unsupported TLV length/);
    assert.throws(() => parseHex("0488FFFFFFFFFFFFFFFF"), /unsupported TLV length/);
    assert.throws(() => parseHex("04890101010101010101FF"), /unsupported TLV length/);
  });
});

describe("tags", () => {
  const multiByte = [
    ["BF54", 0xBF54, true], ["5F37", 0x5F37, false], ["9F70", 0x9F70, false],
    ["BF7F", 0xBF7F, true], ["BF8100", 0xBF8100, true], ["BF818000", 0xBF818000, true],
  ];
  for (const [tagHex, tag, constructed] of multiByte) {
    it(`${tagHex} round-trips`, () => {
      const der = constructed
          ? TLV.encode(TLV.make(tag, [TLV.prim(0x80, TLV.unhex("01"))]))
          : TLV.encode(TLV.prim(tag, TLV.unhex("01")));
      assert.equal(TLV.hex(der.subarray(0, tagHex.length / 2)), tagHex);
      const node = TLV.parseAll(der);
      assert.equal(node.tag, tag);
      assert.equal(node.constructed, constructed);
      assert.equal(TLV.tagHex(node.tag), tagHex);
      assert.deepEqual(TLV.encode(node), der);
    });
  }

  it("matches the C++ codec vectors", () => {
    assert.equal(encodeHex(TLV.prim(0x5F37, TLV.unhex("0102"))), "5F37020102");
    assert.equal(encodeHex(TLV.makeInt(0x9F70, 1)), "9F700101");
    assert.equal(parseHex("9F700101").tag, 0x9F70);
    const eid = "89882119900000000000000000000005";
    const request = parseHex("BF4F125A10" + eid);
    assert.equal(request.tag, 0xBF4F);
    assert.equal(request.constructed, true);
    assert.equal(TLV.hex(TLV.find(request, 0x5A).value), eid);
    assert.equal(TLV.find(request, 0x5A).constructed, false);
    assert.equal(encodeHex(TLV.make(0xBF4F, [TLV.prim(0x5A, TLV.unhex(eid))])), "BF4F125A10" + eid);
  });

  it("rejects tags longer than four octets", () => {
    assert.throws(() => parseHex("BF8180800100"), /tag too long/);
  });

  it("names well-known tags", () => {
    assert.equal(TLV.tagName(0xBF54), "ProfileDownloadTrigger");
    assert.equal(TLV.tagName(0x5F37), "signature");
    assert.equal(TLV.tagName(0x9F70), "profileState");
    assert.equal(TLV.tagName(0xBF7F), "CustomIpaService");
    assert.equal(TLV.tagName(0x81), null);
    assert.equal(TLV.tagHex(0x5A), "5A");
  });
});

describe("constructed and primitive nodes", () => {
  it("parses the children of a constructed node", () => {
    const node = parseHex("A0058001055C00");
    assert.equal(node.constructed, true);
    assert.equal(node.children.length, 2);
    assert.equal(node.children[0].tag, 0x80);
    assert.equal(node.children[0].constructed, false);
    assert.equal(node.children[0].children, undefined);
    assert.equal(TLV.hex(node.children[0].value), "05");
    assert.equal(node.children[1].tag, 0x5C);
    assert.deepEqual(node.children[1].value, new Uint8Array(0));
  });

  it("does not look into primitive values", () => {
    const node = parseHex("0403800105");
    assert.equal(node.constructed, false);
    assert.equal(node.children, undefined);
    assert.equal(TLV.hex(node.value), "800105");
  });

  it("keeps a constructed value that is no TLV list", () => {
    const node = parseHex("A00201FF");
    assert.equal(node.constructed, true);
    assert.equal(node.children, null);
    assert.equal(TLV.hex(node.value), "01FF");
    assert.equal(encodeHex(node), "A00201FF");
    assert.equal(TLV.find(node, 0x01), null);
  });

  it("encodes children in preference to value, and nothing as empty", () => {
    assert.equal(encodeHex({ tag: 0x30, value: TLV.unhex("AA"), children: [] }), "3000");
    assert.equal(encodeHex({ tag: 0x30, value: TLV.unhex("0500") }), "30020500");
    assert.equal(encodeHex({ tag: 0x05 }), "0500");
    assert.equal(encodeHex(TLV.make(0xA6)), "A600");
  });

  it("re-encodes a parsed DER structure byte for byte", () => {
    const der = "BF2D1DA018E3165A0A989444999999990920F39F7001019104536F6D65020100";
    assert.equal(encodeHex(parseHex(der)), der);
  });

  it("parseList splits concatenated TLVs", () => {
    const list = TLV.parseList(TLV.unhex("800101A1008201FF"));
    assert.deepEqual(list.map(node => node.tag), [0x80, 0xA1, 0x82]);
    assert.deepEqual(TLV.parseList(new Uint8Array(0)), []);
  });

  it("find returns the first match, findAll every match", () => {
    const node = TLV.make(0x30, [TLV.makeInt(0x80, 1), TLV.makeInt(0x81, 2), TLV.makeInt(0x80, 3)]);
    assert.equal(TLV.int(TLV.find(node, 0x80)), 1);
    assert.deepEqual(TLV.findAll(node, 0x80).map(TLV.int), [1, 3]);
    assert.equal(TLV.find(node, 0x82), null);
    assert.deepEqual(TLV.findAll(TLV.prim(0x04, TLV.unhex("00")), 0x80), []);
  });
});

describe("malformed input", () => {
  const cases = [
    ["", /truncated TLV \(tag\)/],
    ["BF", /truncated TLV \(tag\)/],
    ["BF81", /truncated TLV \(tag\)/],
    ["5A", /truncated TLV \(length\)/],
    ["5A81", /truncated TLV \(length\)/],
    ["5A8201", /truncated TLV \(length\)/],
    ["5A820100", /truncated TLV \(value\)/],
    ["5A0501", /truncated TLV \(value\)/],
    ["040401", /truncated TLV \(value\)/],
    ["BF4F10", /truncated TLV \(value\)/],
    ["BF4F105A", /truncated TLV \(value\)/],
    ["0101FF00", /trailing bytes after TLV/],
    ["5A00 5A00", /trailing bytes after TLV/],
  ];
  for (const [hex, error] of cases) {
    it(`rejects "${hex}"`, () => assert.throws(() => parseHex(hex), error));
  }

  it("parseList rejects a truncated element", () => {
    assert.throws(() => TLV.parseList(TLV.unhex("8001018002")), /truncated TLV \(value\)/);
  });
});

describe("INTEGER", () => {
  const vectors = [
    [0, "00"], [1, "01"], [127, "7F"], [128, "0080"], [255, "00FF"], [256, "0100"],
    [32767, "7FFF"], [32768, "008000"], [-1, "FF"], [-128, "80"], [-129, "FF7F"],
    [-256, "FF00"], [-32768, "8000"], [2 ** 40, "010000000000"], [-(2 ** 40), "FF0000000000"],
  ];
  for (const [number, contentHex] of vectors) {
    it(`${number} <-> ${contentHex}`, () => {
      const node = TLV.makeInt(0x02, number);
      assert.equal(TLV.hex(node.value), contentHex);
      assert.equal(TLV.int(node), number);
      assert.equal(TLV.int(parseHex(encodeHex(node))), number);
    });
  }

  it("matches the C++ codec vectors", () => {
    assert.equal(encodeHex(TLV.makeInt(0x02, 0)), "020100");
    assert.equal(encodeHex(TLV.makeInt(0x02, 127)), "02017F");
    assert.equal(encodeHex(TLV.makeInt(0x02, 128)), "02020080");
    assert.equal(encodeHex(TLV.makeInt(0x02, -1)), "0201FF");
    assert.equal(encodeHex(TLV.makeInt(0x02, 256)), "02020100");
    assert.equal(TLV.int(parseHex("0201FF")), -1);
    assert.equal(TLV.int(parseHex("02020080")), 128);
  });

  it("accepts BigInt input and decodes non-minimal content", () => {
    assert.equal(TLV.hex(TLV.makeInt(0x02, 2n ** 40n).value), "010000000000");
    assert.equal(TLV.int(TLV.prim(0x02, TLV.unhex("00007F"))), 127);
    assert.equal(TLV.int(TLV.prim(0x02, TLV.unhex("FFFF"))), -1);
    assert.equal(TLV.int(TLV.prim(0x02, new Uint8Array(0))), 0);
  });

  it("rejects non-integral numbers", () => {
    assert.throws(() => TLV.makeInt(0x02, 1.5), RangeError);
  });
});

describe("BOOLEAN", () => {
  it("encodes TRUE as FF and FALSE as 00", () => {
    assert.equal(encodeHex(TLV.makeBool(0x01, true)), "0101FF");
    assert.equal(encodeHex(TLV.makeBool(0x01, false)), "010100");
  });

  it("decodes any non-zero octet as TRUE", () => {
    assert.equal(TLV.bool(parseHex("0101FF")), true);
    assert.equal(TLV.bool(parseHex("010101")), true);
    assert.equal(TLV.bool(parseHex("010100")), false);
    assert.equal(TLV.bool(parseHex("0100")), false);
  });
});

describe("UTF8String", () => {
  it("encodes the UTF-8 octets, not the UTF-16 length", () => {
    const text = "Grüße – \u{1F600}";
    const node = TLV.makeStr(0x0C, text);
    assert.deepEqual(node.value, new TextEncoder().encode(text));
    assert.equal(node.value.length, 16);
    assert.equal(encodeHex(node).slice(0, 4), "0C10");
    assert.equal(TLV.str(parseHex(encodeHex(node))), text);
  });

  it("handles ASCII and the empty string", () => {
    assert.equal(encodeHex(TLV.makeStr(0x80, "psmo")), "800470736D6F");
    assert.equal(encodeHex(TLV.makeStr(0x0C, "")), "0C00");
    assert.equal(TLV.str(parseHex("0C00")), "");
  });
});

describe("tree()", () => {
  it("renders names, tags and typed values", () => {
    const node = TLV.make(0xBF2D, [
      TLV.make(0xA0, [
        TLV.make(0xE3, [
          TLV.prim(0x5A, TLV.unhex("989444999999990920F3")),
          TLV.makeInt(0x9F70, 1),
          TLV.makeStr(0x90, "nick"),
        ]),
      ]),
      TLV.makeStr(0x0C, "ä"),
      TLV.makeInt(0x02, -2),
      TLV.makeBool(0x01, true),
      TLV.prim(0x05, new Uint8Array(0)),
      TLV.prim(0x04, new Uint8Array(0)),
      TLV.make(0xA6, []),
      TLV.prim(0xDF20, TLV.unhex("CAFE")),
    ]);
    assert.deepEqual(TLV.tree(parseHex(encodeHex(node))), {
      name: "ProfileInfoList (listProfileInfo)", tag: "BF2D", children: [
        { name: "DO", tag: "A0", children: [
          { name: "ProfileInfo", tag: "E3", children: [
            { name: "ICCID / EID", tag: "5A", value: "989444999999990920F3" },
            { name: "profileState", tag: "9F70", value: "01" },
            { name: "nickname/ipaMode", tag: "90", value: "6E69636B" },
          ] },
        ] },
        { name: "UTF8String", tag: "0C", value: "ä" },
        { name: "INTEGER", tag: "02", value: -2 },
        { name: "BOOLEAN", tag: "01", value: true },
        { name: "NULL", tag: "05", value: null },
        { name: "OCTET STRING", tag: "04" },
        { name: "DO", tag: "A6" },
        { name: "DO", tag: "DF20", value: "CAFE" },
      ],
    });
  });

  it("shows a constructed value that is no TLV list as hex", () => {
    assert.deepEqual(TLV.tree(parseHex("A00201FF")), { name: "DO", tag: "A0", value: "01FF" });
  });
});
