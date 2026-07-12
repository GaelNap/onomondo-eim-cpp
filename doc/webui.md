Web UI
------

onomondo-eim ships with a small web UI to create and monitor eUICC orders.
It is served by the REST API server:

```
http://<rest_ip>:<rest_port>/ui        (default: http://127.0.0.1:8080/ui)
```

The page is a single self contained HTML file (`webui/index.html`, location
configurable via the `webui_path` configuration parameter) and talks to the
regular REST API of the eIM, so everything shown in the UI can also be done
with plain HTTP requests (see [REST API](rest_api.md)).

### Devices (home page)

The home page lists all devices (eUICCs) known to this eIM. A device appears
automatically the first time its IPAd polls the eIM with an
ESipa.GetEimPackageRequest — no manual registration is needed. Since such an
eUICC is unknown on eIM side, the eIM reacts to the first poll by scheduling
two *card initialization* orders:

1. an eUICC data request (eDR) collecting `euiccInfo2`, `ipaCapabilities`,
   `deviceInfo` and the EUM/eUICC certificates, and
2. a `listProfileInfo` PSMO collecting the installed profiles.

The card picks these up with its next polls; the results populate the device
page. The collected data is refreshed whenever a later eDR or
`listProfileInfo` order completes.

### Device page

Clicking an EID opens the device page with four sections:

* **Overall information**: EID, card version (`euiccFirmwareVer`), IMEI (from
  `deviceInfo`), supported protocols and IPA version/mode (from
  `ipaCapabilities`/`iotSpecificInfo`), free non-volatile and volatile
  memory (from the ETSI TS 102 226 `extCardResource`), and an editable
  custom label. MSISDN/IMSI are not visible at ESipa level and are shown
  as "-".
* **Card status**: connection indicator (Live/Recent/Offline based on the
  last ESipa activity), last event, last registered PLMN (MCC/MNC from the
  `rPLMN` field of the GetEimPackageRequest), dates of first/last
  connection, time since last connection and the eUICC type.
* **Installed Profiles**: ICCID, service provider, profile name, profile
  class and state of each profile reported by `listProfileInfo`.
* **Applet Configuration**: the IPA capabilities (feature/protocol flags)
  and the eIM association data (replay protection counter, association
  token, consumer eUICC flag, learned eUICC signing key).

The `Create order` button jumps to the order page with the EID prefilled;
the order list is then filtered to that device.

The underlying REST endpoints are:

* `GET /device/list`: all known devices,
* `GET /device/info/{eid}`: full device information,
* `POST /device/label/{eid}` with `{"label": "..."}`: set the custom label.

### Creating orders

The left panel creates PSMO (Profile State Management Operation) or eCO (eIM
Configuration Operation) orders:

* Enter the `EID` of the target eUICC (32 hex digits).
* Select the order type (`PSMO order` / `eCO order`).
* Add one or more operations. Each operation exposes its specific
  parameters:
  * PSMO: `enable` (ICCID, rollback flag), `disable` (ICCID), `delete`
    (ICCID), `listProfileInfo` (search criteria, tag list), `getRAT`,
    `configureAutoEnable` (auto enable flag, SM-DP+ OID/address)
  * eCO: `addEim` / `updateEim` (EimConfigurationData as hex DER, with a
    helper button that fills in the configuration data of this eIM
    instance), `deleteEim` (eimId), `listEim`
* Press `Create order`.

A created order stays **PENDING** until the eSIM (IPAd) polls the eIM with
an ESipa.GetEimPackageRequest. At that point the order switches to
**IN PROGRESS**; when the eSIM reports the result of the eUICC package
(ESipa.ProvideEimPackageResult) the order becomes **DONE**.

### Order results

Clicking an order expands its details:

* **Order (as submitted)**: the original JSON order.
* **Outcome (result of order)**: the JSON outcome as reported on the REST
  API.
* **Result raw data**: the last ESipa message received from the eSIM for
  this order, as hex encoded DER.
* **Interpretation**: the same raw data decoded field by field according to
  the GSMA SGP.32 v1.2 ASN.1 definitions
  (`asn1/sgp.32-1.2-Final_IPAe_configuration.asn`). Named INTEGER values and
  BIT STRING flags are shown with their symbolic meaning (e.g.
  `enableResult = 0 — ok`).

The interpretation is produced server side by the
`GET /{facility}/interpret/{resourceId}` endpoint, which returns the same
data as `lookup` plus the `rawData` (hex) and `interpretation` (annotated
tree) members. The schema of the interpreter lives in
`src/asn1_interp.cpp`.
