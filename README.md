# Onomondo eIM
onomondo-eim is a C++ based eIM (Remote provisioning and management of the eUICC in IoT Devices, see also SGP.31)
implementation. Besides an ES9+ (SMDP+) and an ESipa (IPA) interface it features an ASN.1 operator channel that
allows an operator to perform management tasks on the eUICC (profile download, execution of PSMOs, eCOs, eUICC data
requests and custom vendor orders) - see [doc/operator_api.md](doc/operator_api.md).

This code implements **SGP.32 v1.2** (ESipa ASN.1 binding over HTTP, eUICC packages, eDR, direct profile download,
TLS with SNI per section 2.6.5). Except for the outbound ES9+ interface (whose SGP.22 binding is JSON by
specification), no JSON is used on any wire: ESipa, the operator channel and the web UI all speak DER-encoded ASN.1.

Interfaces
----------

### ESipa

The ESipa interface of onomondo-eim is implemented as an HTTP server interface (see also GSMA SGP.32, section 6.1) that
uses ASN.1 function bindings (see also GSMA SGP.32, section 6.3. The HTTP client (IPAd) on the remote end is expected to
establish the connection with the ESipa.GetEimPackage request and keep it open at least until the related procedure
ends with the ESipa.HandleNotifications request (see also GSMA SGP.32, section 3.1.1.1, figure 5)

### ES9+

The ES9+ interface of onomondo-eim is implemented as a HTTP client interface (see also GSMA SGP.22, section 5.6). that
uses the JSON function bindings (see also GSMA SGP.22, section 6.5).

### Operator ASN.1 channel

The operator channel (`POST /op/asn1`) is a custom DER interface used by the eIM operator to manage a fleet of
eUICCs: orders (as SGP.32 v1.2 payloads, verbatim), devices, live events and the protocol trace. An **audit**
order re-runs the card initialization of a known device (eUICC data request + listProfileInfo) and reports every
discrepancy between the record and what the card reports now; the report stays on the device. A command line
client is included (`build/eimopctl`). See [doc/operator_api.md](doc/operator_api.md).

The former JSON REST API is deprecated and disabled by default (`rest_json_enable`); it will be removed in the
next release.

### Web UI

A browser based operator console (served at `http://127.0.0.1:8080/ui` by default), styled after the comXplorer
trace analyzer (dark workspace, tab bar, side panel with activity cards, filterable one-line rows that unfold to
the hex dump and ASN.1 table of every message), to manage the device fleet, create PSMO/eCO/eDR/download, custom
(applet configuration) and audit orders, and follow live states and results: the UI long-polls the operator event
stream, marks the values an audit found changed on the device page, shows a live protocol timeline and talks to
the eIM exclusively over the operator ASN.1 channel. (see also [Web UI](doc/webui.md))

`contrib/run_demo.sh` starts the eIM and opens the UI as a desktop app window (Chromium `--app` mode) or in the
default browser.

The UI can also be previewed standalone (demo mode, no C++ backend needed): `npm install && npm run dev` locally
(a Vite file server on http://localhost:3000; `npm run serve` is the zero-dependency alternative), or open the
`webui/` folder - a self-contained preview project - in the browser:

* Bolt.new: `https://bolt.new/github.com/GaelNap/onomondo-eim-cpp/tree/main/webui`
* StackBlitz: `https://stackblitz.com/github/GaelNap/onomondo-eim-cpp/tree/main/webui`

(replace `main` by the branch to preview; see [doc/webui.md](doc/webui.md) for the details).


Getting Started
---------------

### Installing build dependencies

Required to compile and run the onomondo_eim application:

    * a C++17 compiler (gcc or clang)
    * cmake (>= 3.16)
    * OpenSSL (libssl-dev)
    * SQLite3 (libsqlite3-dev)

Build and run with:

```
  cmake -S . -B build
  cmake --build build -j$(nproc)
  ./build/onomondo_eim
```

Required to run the restop.py tool:

* python3
  * [requests](https://pypi.org/project/requests/)

```
  pip3 install requests
```

Documentation
-------------

* [Build](doc/build.md)
* [REST API](doc/rest_api.md)
* [Web UI](doc/webui.md)
* [Database](doc/database.md)
* [Examples](doc/examples.md)
