# Onomondo eIM
onomondo-eim is a C++ based eIM (Remote provisioning and management of the eUICC in IoT Devices, see also SGP.31)
implementation. Besides an ES9+ (SMDP+) and an ESipa (IPAd) interface it also features a REST API that allows an API
user to perform management tasks on the eUICC (profile download, execution of PSMOs, eCOs and eUICC data requests).

This code currently implements SGP.32 v1.0, an early version
of the GSMA specifications which did never get used in production.  The only SAS-SM accredited eUICCs
implemented the later SGP.32 v1.2. For differences, see
this [summary of SGP.32 changes](https://osmocom.org/projects/sim-card-related/wiki/GSMA_SGP32_ChangeLog).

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

### REST API

The REST API is a custom interface that is used by the eIM operator to manage a fleet of eUICCs. It is implemented
as a HTTP server and uses JSON formatted requests and responses. (see also section `REST API`)

### Web UI

A browser based UI (served at `http://127.0.0.1:8080/ui` by default) to manage the device fleet and to create
PSMO/eCO/applet orders and inspect their results, including a field-by-field interpretation of the raw ESipa result
data according to the GSMA SGP.32 v1.2 ASN.1 definitions. (see also [Web UI](doc/webui.md))

The UI can also be previewed standalone (demo mode, no C++ backend needed): `node webui/serve.js` locally, or import
the repository into Bolt.new / StackBlitz which picks up the root `package.json` automatically.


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
