### Building and Running

onomondo-eim is written in C++17 and built with CMake.

#### Build dependencies

* a C++17 compiler (gcc or clang)
* cmake (>= 3.16)
* OpenSSL development headers (libssl-dev)
* SQLite3 development headers (libsqlite3-dev)

On a Debian/Ubuntu system the dependencies can be installed with:

```
$ apt-get install build-essential cmake libssl-dev libsqlite3-dev
```

Two further dependencies are vendored in the `third_party/` directory and do
not have to be installed:

* [cpp-httplib](https://github.com/yhirose/cpp-httplib) (HTTP/HTTPS server and client)
* [nlohmann/json](https://github.com/nlohmann/json) (JSON)

The web UI (see [webui.md](webui.md)) is built separately with
[Vite](https://vite.dev) and additionally needs:

* Node.js ^20.19.0 or >= 22.12.0, with npm

(The Node.js package of a distribution may be older than that; see
https://nodejs.org for current releases.) Node.js is not needed to build or
run the eIM itself - only to build the UI it serves.

#### Building

```
$ cmake -S . -B build
$ cmake --build build -j$(nproc)
```

This produces the `build/onomondo_eim` executable.

The web UI is built from the source tree with npm (or, equivalently, with
the opt-in CMake target `webui`):

```
$ npm ci && npm run build                # or: cmake --build build --target webui
```

This produces `webui/dist`, which the eIM serves at `/ui/` (see `webui_path`
below). Without it the eIM runs normally, `/ui/` then only explains how to
build the UI.

#### Running

```
$ ./build/onomondo_eim [CONFIG_FILE]
```

When no configuration file is given, `config/eim.json` is used. For local
development without TLS, use the dev configuration:

```
$ ./build/onomondo_eim config/eim.dev.json
```

A typical output after startup:

```
2026-02-27 11:06:29 [NOTICE] eIM! version:0.0.2
2026-02-27 11:06:29 [NOTICE]     sqlite database opened (db/onomondo_eim.db)
2026-02-27 11:06:29 [NOTICE] Starting ESipa HTTPs server at 127.0.0.1:8000... certificate: config/sample_ssl_cert.crt key: config/sample_ssl_cert.key
2026-02-27 11:06:29 [NOTICE] Starting REST HTTP server at 127.0.0.1:8080...
```

(To run onomondo-eim under the control of `systemd`, the example service file
/contrib/onomondo-eim.service may be used)

To verify that the ESipa interface is reachable it can be probed using a
web-browser. In the example above, the ESipa interface runs on 127.0.0.1, port
8000 and uses SSL. It can be probed by typing "https://127.0.0.1:8000/" into
the address line of a web-browser. The result should be the string "eIM
working!". The REST interface can be probed with the same method (see section
`eIM Information`).

#### ASN.1 definitions

The ASN.1 modules in `asn1/` (GSMA SGP.22, SGP.32 and PKIX) are kept as the
authoritative reference for the protocol messages. Unlike the earlier Erlang
implementation, the C++ implementation does not compile them into code:
the eIM operates directly on the BER/DER TLV structures (see `src/tlv.hpp`),
and the tag constants derived from these modules are collected in
`src/esipa_tags.hpp`.

Configuration
-------------

The user relevant configuration files can be found in the `./config`
directory. In the default configuration onomondo-eim will start with all
services bound to local host. The configuration is a single JSON file; the
default is `config/eim.json`.

### Configuration parameters

* `esipa_ip`: Configure on which network interface the ESipa interface should listen.
* `esipa_port`: Configure the port number where the ESipa interface should listen.
* `esipa_ssl_disable`: Set this to true to use HTTP instead of HTTPs. This is a debug feature intended for lab setups to
simplify the creation of protocol traces.
* `esipa_ssl_cert`: Configure the location of the SSL certificate.
* `esipa_ssl_key`: Configure the location of the SSL private key.
* `rest_ip`: Configure on which network interface the REST API interface should listen.
* `rest_port`: Configure the port number where the REST API interface should listen.
* `eim_id`: Configure the `eimId` of the eIM instance.
* `es9p_ssl_disable`: Set this to true to use HTTP instead of HTTPs. This is a debug feature intended for lab setups to
simplify the creation of protocol traces.
* `eim_cert`: Configure the location of the certificate that is used for verification of eUICC packages.
* `eim_key`: Configure the location of the private key that is used for signing eUICC packages.
* `counter_value`: Set the start value of the replay protection counter (eUICC packages).
* `consumer_euicc`: Set to true in case the remote ends use a consumer eUICC together with an IoT eUICC emulation mode.
* `rest_timeout_stuck`: Configure timeout until an order/procedure (e.g. profile download) must finish.
* `rest_timeout_noshow`: Configure timeout until an order/procedure must start.
* `rest_timeout_expired`: Configure timeout until the REST API user must lookup/delete the order via the REST API
* `root_ci_certs`: Configure root certificates of the eUICC CI (to verify EUM and eUICC certificate)
* `db_path`: Configure the location of the SQLite database file.
* `webui_path`: Configure the directory that contains the built web UI (`index.html` and `assets/`, the output of
`npm run build`), served at `/ui/` on the REST port. The default is `webui/dist` (relative to the working directory
of the eIM). Configurations from before the Vite build that set it to `webui` (the sources) must be changed to
`webui/dist`. See [webui.md](webui.md).
* `log_level`: Configure the log level (`debug`, `info`, `notice` or `error`). The default setting is `notice`. For
lab testing, the log level may be set to `info` for moderate verbosity and `debug` for increased verbosity (includes
all message contents).

#### Timeout Behavior

The three REST API related timeouts (`rest_timeout_`) ensure that the underlying REST database of the REST API won't
overflow over time in case REST API users fail to monitor their orders and most importantly, delete their orders when
done.

* The timeout `rest_timeout_stuck` guards against stuck orders. Orders may get stuck due to communication errors between
  SMDP+ or IPAd. When a procedure is stuck for too long it gets marked as done and an appropriate `procedureError` code
  is communicated to the REST API user. Since a procedure usually won't take more than a few minutes (usually below one
  minute) 300 sec. would be a good compromise here.

* The timeout `rest_timeout_noshow` guards against IPAd/eUICCs that fail to show up. When an order is placed the IPAd
  is expected to poll the eIM within a reasonable amount of time. When the IPAd fails to poll for some reason, the
  order gets marked as done and an appropriate 'procedureError' code is communicated to the REST API user. Usually the
  polling is triggered through some side channel or the polling happens periodically. Depending on the situation the
  timeout may be set to several hours or even days. In any case it should not be lower than `rest_timeout_stuck` for
  obvious reasons. A recommended timeout value would be 1800 (30 min).

* The timeout `rest_timeout_expired` guards against careless REST API users. As mentioned already, the REST API user is
  expected to carefully monitor his orders and delete them on his own responsibility. However, it may be that a REST
  API user fails to monitor an order he created. To prevent the database from gradually overflowing, such orders will
  be expired. This means they are deleted silently. Depending on the situation and the quality of the tooling that
  operates the REST API, this timeout can be set generously (hours, days or even weeks). In any case, the timeout should
  not be set lower than `rest_timeout_noshow` for obvious reasons. A recommended timeout value would be 86400 (24h)

#### Consumer eUICCs

Consumer eUICCs are normally not used in an eIM/IPAd infrastructure. They are intended to be used in consumer devices
where the user controls the eUICC directly using an LPA software. However, it is still possible to use a consumer
eUICC like an IoT eUICC when the remote IPAd supports an IoT eUICC emulation mode. Unfortunately the emulation will
lack some features, this is in particular the cryptographic signing of the PSMOs / eCOs exchanged between the eIM and
the IoT eUICC emulation. To get around this, the eIM must know which eUICC is a real IoT eUICC and which eUICC is
actually a consumer eUICC hiding behind an IoT eUICC emulation.

Onomondo-eim supports the simultaneous usage of IoT eUICCs and consumer eUICCs. The type of the eUICC must be set for
each eUICC via the REST API once, if it differs from the default set with the configuration option `consumer_euicc`.

For larger installations, where both flavours of eUICCs are used, it is recommended to run two dedicated eIM
instances, one for each eUICC flavor.
