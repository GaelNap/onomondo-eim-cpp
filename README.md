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
eUICCs: orders (as SGP.32 v1.2 payloads, verbatim), devices, live events and the protocol trace. A command line
client is included (`build/eimopctl`). See [doc/operator_api.md](doc/operator_api.md).

The former JSON REST API is deprecated and disabled by default (`rest_json_enable`); it will be removed in the
next release.

### Web UI

A browser based UI (served at `http://127.0.0.1:8080/ui/` by default) to manage the device fleet, create
PSMO/eCO/eDR/download and custom (applet configuration) orders, and follow live states and results: the UI
long-polls the operator event stream, shows a live protocol timeline (every ESipa/ES9+ message with its DER and
ASN.1 tree) and talks to the eIM exclusively over the operator ASN.1 channel. (see also [Web UI](doc/webui.md))

The UI is a [Vite](https://vite.dev) 8 + [Tailwind CSS](https://tailwindcss.com) 4 project (sources in `webui/`)
and has to be built before the eIM can serve it - once, and again after every change of its sources. This needs
Node.js ^20.19.0 or >= 22.12.0 with npm:

```
  npm ci
  npm run build
```

The build output (`webui/dist`, configuration parameter `webui_path`) is served by the eIM at `/ui/`;
`cmake --build build --target webui` runs the same two steps. `contrib/run_demo.sh` brings the eIM build and the
UI build up to date (an incremental CMake build; `npm ci` when needed and `npm run build` when a suitable Node.js is
available, otherwise an existing `webui/dist` is served with a warning), starts the eIM and opens the UI as a
desktop app window (Chromium `--app` mode) or in the default browser.

For UI development, `npm run dev` starts the Vite dev server (`http://localhost:5173/`, reloads on every source
change) and forwards the operator channel (`/op`) to the eIM at `EIM_URL` (default `http://127.0.0.1:8080`).
When no eIM answers there, the UI switches to its demo mode (captured data, simulated orders), so it can be
previewed without the C++ backend - also on Bolt.new / StackBlitz: import the repository and run `npm run dev`.


Getting Started
---------------

### Installing build dependencies

Required to compile and run the onomondo_eim application:

    * a C++17 compiler (gcc or clang)
    * cmake (>= 3.16)
    * OpenSSL (libssl-dev)
    * SQLite3 (libsqlite3-dev)

Required to build the web UI (not needed for the eIM itself):

    * Node.js ^20.19.0 or >= 22.12.0, with npm

Build and run with:

```
  cmake -S . -B build
  cmake --build build -j$(nproc)
  npm ci && npm run build        # the web UI, served at /ui/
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
