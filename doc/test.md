Currently the unit test setup consists of a set of tests registered with
`ctest`, mostly test binaries built with the project:

* `test_tlv`: BER/DER TLV codec
* `test_utils`: hex/base64/uuid helper functions
* `test_rest_utils`: conversion between REST JSON orders and ASN.1 data objects
* `test_crypto`: ECDSA signing/verification and eIM configuration data generation
* `test_eim`: HTTP level tests of the ESipa and REST interfaces, including an
  end-to-end PSMO flow, a profile download flow against a mock SM-DP+, the
  operator ASN.1 channel and the serving of the web UI build at `/ui/`
* `webui_js`: unit tests of the web UI JavaScript (`tests/webui`, run with
  `node:test`: TLV codec, operator channel client and order payload builders,
  DER vectors shared with the C++ side); reported as skipped when no Node.js
  >= 20.19 is found
* `crosscheck_asn1`: checks DER vectors against the ASN.1 reference modules
  with python3 `asn1tools`; reported as skipped when that is not installed

Run the tests using:

```
$ cmake -S . -B build
$ cmake --build build -j$(nproc)
$ ctest --test-dir build --output-on-failure
```

`npm test` runs the same web UI tests without CMake. They need only Node.js,
no npm packages, so `npm ci` is not required for them.

Test runs can be limited in scope:

```
$ ctest --test-dir build -R test_tlv
```

Neither CMake nor ctest support file watching, a cross platform alternative
is [`watchexec`](https://github.com/watchexec/watchexec)

ex watching source files and rerunning tests:

```
$ watchexec -e cpp,hpp "cmake --build build --target all && ctest --test-dir build"
```
