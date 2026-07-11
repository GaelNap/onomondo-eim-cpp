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
