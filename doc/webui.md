Web UI
------

onomondo-eim ships with a small web UI to create and monitor eUICC orders.
It is served by the REST API server:

```
http://<rest_ip>:<rest_port>/ui        (default: http://127.0.0.1:8080/ui)
```

The page (`webui/index.html` plus `webui/js/tlv.js` and
`webui/js/op-client.js`, location configurable via the `webui_path`
configuration parameter) talks to the eIM exclusively over the operator
ASN.1 channel (`POST /op/asn1`, DER only - see
[operator_api.md](operator_api.md)), so everything shown in the UI can also
be done with `build/eimopctl` or plain DER requests.

The UI is live: it long-polls the operator event stream, so order states,
device activity and the **Protocol** page (a timeline of every ESipa/ES9+
message, expandable to the raw DER and its ASN.1 tree) update the moment
the eSIM talks to the eIM - no manual refresh needed.

`contrib/run_demo.sh` builds/starts the eIM and opens the UI as a desktop
app window (Chromium `--app` mode when available, browser tab otherwise).

### Previewing the UI without the eIM (demo mode)

The UI can be viewed standalone, without building or running the C++
backend. When no eIM REST API is reachable, the page automatically switches
to **demo mode** (indicated by a banner): it serves a dataset captured from
a live onomondo-eim instance (`webui/demo-data.js`), so the device pages
and the order results — including raw ESipa data and its SGP.32 v1.2
interpretation — are authentic backend output. Orders created in demo mode
are simulated locally: a fake eSIM "polls" a few seconds later and
completes them (PENDING &rarr; IN&nbsp;PROGRESS &rarr; DONE).

Ways to preview:

* **Local, with node**:

  ```
  $ node webui/serve.js        # or: npm run dev
  ```

  then open http://localhost:3000

* **Local, any static server**:

  ```
  $ cd webui && python3 -m http.server 3000
  ```

* **Bolt.new / StackBlitz**: import the GitHub repository; the root
  `package.json` makes it run `node webui/serve.js` automatically (`dev`
  script). Open the preview and the UI starts in demo mode.

To refresh the demo dataset after UI/backend changes, run a local eIM with
a simulated card and re-capture (see the capture notes in the dataset file
header). When the same page is served by a running eIM (at `/ui`), the
backend is detected and the demo mode stays off.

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

The `Create order` button (on a device page or on the orders page) opens the
order creation page. The order type is selected through a drop down menu
with three groups:

* **PSMO**: Download Profile, Enable Profile, Disable Profile, Delete
  Profile, Get eUICC Data, List Profile Info, Update Profile Fallback
  Attribute
* **eCO**: Register eIM, Update eIM, List eIM, Delete eIM
* **Applet management**: Read Applet Parameters, Update Applet Parameters,
  Update Applet V3 Configuration

Each order type exposes its specific input fields. **Download Profile**
follows the classic layout: `Download Using` selects between a matching ID
and a raw activation code. With `Matching ID` selected, the activation code
handed to the eSIM is composed as `1$<SM-DP+ address>$<matching ID>`. The
`Advanced Configuration` toggle reveals the `Download Mode Hint` (Direct =
contact SM-DP+ directly, Indirect = via eIM); the hint is stored with the
order for documentation purposes, the download mode is ultimately decided
by the IPA capabilities of the card.

`Update Profile Fallback Attribute` maps to the SGP.32 v1.2
`setFallbackAttribute`/`unsetFallbackAttribute` PSMOs.

**Get eUICC Data** creates an eUICC data request (eDR): the `Data List`
check boxes select the requested data objects (the tag list is assembled
from the selection), the optional `EUICC CiPKId` field carries the CI
public key identifier the eUICC shall use for signature creation.

**List Profile Info** queries the installed profiles; the
`Default Queried Data` check boxes (all enabled by default) select the
returned `ProfileInfo` members, including the SGP.32 v1.2 emergency
profile and fallback attributes.

**Register eIM**/**Update eIM** build the `EimConfigurationData` from
individual fields: the eIM ID type (OID/FQDN/Proprietary), `eIM FQDN` and
`eIM ID`, the security options (counter value, association token request,
EUICC CI PKId, indirect profile download), the `eIM Public Key` and
`TLS Certificate` file drop zones (PEM or DER files, max 1MB) and the
`eIM Supported Protocols` check boxes. Alternatively a complete hex DER
`EimConfigurationData` can be pasted (a helper button fills in the
configuration of this eIM instance).

The **applet management** orders `Read Applet Parameters` and
`Update Applet Parameters` operate on the eIM-local eUICC parameters (the
`euicc` facility): reading reports the current counter value, association
token, consumer eUICC flag and signing key as the order outcome; updating
changes them.

**Update Applet V3 Configuration** (the `ipaconfig` facility) sends a
signed `writeDefaultProfileConfig` operation of the custom
`IpaConfigRequest` to the card
(`asn1/sgp.32-1.2-Final_IPAe_configuration.asn`). The `Polling Parameters`
section configures the polling trigger flags, counters and the polling
local interface (`Disabled`/`STK Menu`/`APDU`/`APDU and STK Menu` mapping
to the device trigger flags); the `Fallback Settings` section configures
the fallback/rollback triggers, the service status counts and the fallback
mechanism type (fallback attribute or round robin). Either section can be
excluded with its check box at the top of the form.

`⊕ Add Order` queues the currently configured operation so that several
operations of the same category are combined into a single order (one
signed eUICC package); it is disabled for order types that always travel
alone (Download Profile, Get eUICC Data). `Create Order` submits and
returns to the order list of the device.

A created order stays **PENDING** until the eSIM (IPAd) polls the eIM with
an ESipa.GetEimPackageRequest. At that point the order switches to
**IN PROGRESS**; when the eSIM reports the result of the eUICC package
(ESipa.ProvideEimPackageResult) the order becomes **DONE**. (The
`Read/Update Applet Parameters` orders are executed locally by the eIM and
complete within a few seconds.)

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
