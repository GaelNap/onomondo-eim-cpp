#!/usr/bin/env python3
# Copyright (c) 2025 Onomondo ApS & sysmocom - s.f.m.c. GmbH. All rights reserved.
#
# SPDX-License-Identifier: AGPL-3.0-only
#
# Cross-check the reference ASN.1 modules with asn1tools (dev-only
# dependency): compiles the official SGP.32 v1.2 module together with its
# imports and round-trips a set of representative values. This is the only
# oracle for the hand-rolled TLV codec that was not written by the same
# hands - it catches wrong tags, wrong nesting depth and DEFAULT-on-the-wire
# classes of bugs that hand-made fixtures cannot.
#
# Exits 77 (the ctest SKIP_RETURN_CODE) when asn1tools is not importable.
#
# Caveats (recorded in doc/conformance.md): asn1tools cannot resolve X.681
# information object classes, so open types (VendorSpecificExtension) are
# treated as opaque OCTET STRINGs; and UICCCapability is imported directly
# from PEDefinitions since asn1tools does not follow re-exports.

import binascii
import os
import re
import sys
import tempfile

try:
    import asn1tools
except ImportError:
    print("asn1_crosscheck: asn1tools not available - SKIP")
    sys.exit(77)

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def patch_common(text):
    """Substitute the X.681 open-type constructs asn1tools cannot parse."""
    text = text.replace("OPENTYPE.&typeId", "OBJECT IDENTIFIER")
    text = text.replace("OPENTYPE.&Type", "OCTET STRING")
    text = re.sub(r"OPENTYPE ::= CLASS \{[^}]*\}[^\n]*\n(\s*WITH SYNTAX \{[^}]*\}\s*\n)?",
                  "", text)
    return text


def patch_sgp32(text):
    text = patch_common(text)
    # UICCCapability is defined in PEDefinitions; the official IMPORTS pulls
    # it from RSPDefinitions (a re-export asn1tools does not follow).
    text = re.sub(r"\bUICCCapability\s*,", "", text, count=1)
    text = text.replace(
        "IMPORTS Certificate, SubjectPublicKeyInfo FROM",
        "IMPORTS UICCCapability FROM PEDefinitions {joint-iso-itu-t(2) "
        "international-organizations(23) tca(143) euicc-profile(1) "
        "spec-version(1) version-three(3)}\n"
        "Certificate, SubjectPublicKeyInfo FROM")
    return text


def pe_stub():
    """Minimal PEDefinitions module: only UICCCapability is imported (the
    full PEDefinitions uses value-list DEFAULTs asn1tools cannot parse)."""
    pe = open(os.path.join(ROOT, "asn1/PEDefinitions.asn1")).read()
    m = re.search(r"UICCCapability ::= BIT STRING \{.*?\n\}", pe, re.S)
    if not m:
        raise RuntimeError("UICCCapability not found in PEDefinitions.asn1")
    return ("PEDefinitions {joint-iso-itu-t(2) international-organizations(23) "
            "tca(143) euicc-profile(1) spec-version(1) version-three(3)}\n"
            "DEFINITIONS AUTOMATIC TAGS EXTENSIBILITY IMPLIED ::=\nBEGIN\n"
            + m.group(0) + "\nEND\n")


def compile_spec():
    sources = [
        patch_sgp32(open(os.path.join(ROOT, "asn1/SGP32Definitions.asn1")).read()),
        patch_common(open(os.path.join(ROOT, "asn1/RSPDefinitions.asn1")).read()),
        patch_common(open(os.path.join(ROOT, "asn1/PKIX1Explicit88.asn1")).read()),
        patch_common(open(os.path.join(ROOT, "asn1/PKIX1Implicit88.asn1")).read()),
        pe_stub(),
    ]
    tmpfiles = []
    try:
        for content in sources:
            f = tempfile.NamedTemporaryFile("w", suffix=".asn", delete=False)
            f.write(content)
            f.close()
            tmpfiles.append(f.name)
        return asn1tools.compile_files(tmpfiles, "der")
    finally:
        for name in tmpfiles:
            os.unlink(name)


# Representative value-notation vectors: (type, value, expected DER hex or
# None to only require a clean encode/decode round trip). The explicit
# expectations pin encodings the eIM emits or parses by hand.
VECTORS = [
    ("GetEimPackageRequest",
     {"eidValue": bytes(16), "rPLMN": bytes([0x02, 0xF8, 0x10])},
     "bf4f175a1000000000000000000000000000000000820302f810"),
    ("GetEimPackageRequest",
     {"eidValue": bytes(16), "notifyStateChange": None, "stateChangeCause": 1},
     "bf4f175a10000000000000000000000000000000008000810101"),
    # Direct-download trigger: BF54 { A0 { 80 <AC> } 82 <tid> } - the [0] on
    # the ProfileDownloadData CHOICE is EXPLICIT, hence the A0 wrapper.
    ("ProfileDownloadTriggerRequest",
     {"profileDownloadData": ("activationCode", "1$smdp.example.com$MATCH"),
      "eimTransactionId": bytes.fromhex("a1b2")},
     "bf5420a01a80183124736d64702e6578616d706c652e636f6d244d415443488202a1b2"),
    # contactDefaultSmdp keeps the same explicit wrapper: BF54 { A0 { 81 00 } }.
    ("ProfileDownloadTriggerRequest",
     {"profileDownloadData": ("contactDefaultSmdp", None)},
     "bf5404a0028100"),
    ("ProvideEimPackageResultResponse",
     ("eimAcknowledgements", [7, 8]),
     "bf5009bf5306800107800108"),
    ("ProvideEimPackageResultResponse",
     ("emptyResponse", {}),
     "bf50023000"),
    ("EimAcknowledgements", [1], None),
    ("StateChangeCause", 4, None),
    ("EimConfigurationData",
     {"eimId": "1.3.6.1.4.1.3.66666.1.800.10",
      "eimFqdn": "eim.local.des.com",
      "eimIdType": 1,  # eimIdTypeOid
      "counterValue": 1,
      "associationToken": 1},
     None),
]


def main():
    spec = compile_spec()
    failures = 0
    for typename, value, expected_hex in VECTORS:
        try:
            der = spec.encode(typename, value)
        except Exception as e:
            print(f"FAIL encode {typename}: {e}")
            failures += 1
            continue
        got = binascii.hexlify(der).decode()
        if expected_hex is not None and got != expected_hex:
            print(f"FAIL {typename}: encoded {got}, expected {expected_hex}")
            failures += 1
            continue
        try:
            spec.decode(typename, der)
        except Exception as e:
            print(f"FAIL decode {typename}: {e}")
            failures += 1
            continue
        print(f"OK {typename}: {got}")
    if failures:
        print(f"asn1_crosscheck: {failures} FAILURE(S)")
        return 1
    print("asn1_crosscheck: all vectors OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
