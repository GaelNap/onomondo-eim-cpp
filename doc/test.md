Currently the unit test setup consists of a set of test binaries built with
the project and executed through `ctest`:

* `test_tlv`: BER/DER TLV codec
* `test_utils`: hex/base64/uuid helper functions
* `test_rest_utils`: conversion between REST JSON orders and ASN.1 data objects
* `test_crypto`: ECDSA signing/verification and eIM configuration data generation
* `test_eim`: HTTP level tests of the ESipa and REST interfaces, including an
  end-to-end PSMO flow and a profile download flow against a mock SM-DP+

Run the tests using:

```
$ cmake -S . -B build
$ cmake --build build -j$(nproc)
$ ctest --test-dir build --output-on-failure
```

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
