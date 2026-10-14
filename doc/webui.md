Web UI
------

onomondo-eim ships with a web UI to manage the device fleet and to create
and monitor eUICC orders. It is served by the REST API server:

```
http://<rest_ip>:<rest_port>/ui/       (default: http://127.0.0.1:8080/ui/)
```

The UI talks to the eIM exclusively over the operator ASN.1 channel
(`POST /op/asn1`, DER only - see [operator_api.md](operator_api.md)), so
everything shown in the UI can also be done with `build/eimopctl` or plain
DER requests.

The UI is live: it long-polls the operator event stream, so order states,
device activity and the **Protocol** page (a timeline of every ESipa/ES9+
message, expandable to the raw DER and its ASN.1 tree) update the moment
the eSIM talks to the eIM - no manual refresh needed.

`contrib/run_demo.sh` brings the eIM build and the UI build up to date (an
incremental CMake build; `npm ci` when needed and `npm run build` when a
suitable Node.js is available - without one, or when the build fails, an
existing `webui/dist` is served with a warning), starts the eIM and opens
the UI as a desktop app window (Chromium `--app` mode when available,
browser tab otherwise).

### Sources and toolchain

The UI is a [Vite](https://vite.dev) 8 project styled with
[Tailwind CSS](https://tailwindcss.com) 4 (through the `@tailwindcss/vite`
plugin). The npm project (`package.json`, `package-lock.json`,
`vite.config.js`) lives in the repository root, the sources in `webui/`:

* `webui/index.html`: the page shell and the entry point of the build,
* `webui/src/main.js`: the page logic (hash routed pages, order forms,
  demo mode),
* `webui/src/op-client.js`: the operator ASN.1 channel client,
* `webui/src/tlv.js`: the BER/DER TLV codec (the JS sibling of
  `src/tlv.cpp`),
* `webui/src/style.css`: the stylesheet (Tailwind CSS entry point; the design
  tokens live in its `@theme` block as `--color-*` and `--font-mono`),
* `webui/src/demo-data.js`: the demo dataset (only loaded in demo mode).

Building or developing the UI requires Node.js ^20.19.0 or >= 22.12.0 (the
requirement of Vite 8) with npm; `npm ci` refuses to install on an older
Node.js (`engine-strict` in `.npmrc`). The eIM itself builds and runs
without Node.js.

### Building

```
$ npm ci              # install the toolchain pinned in package-lock.json
$ npm run build       # build the UI into webui/dist
```

`cmake --build build --target webui` runs the same two commands (an opt-in
target, not part of the default build).

The output in `webui/dist` consists of static files only: `index.html` and
the scripts and the stylesheet in `assets/`, whose file names carry a hash
of their content. The page references its assets through relative URLs, so
the same build works below `/ui/` on the eIM and at `/` on other web
servers (the operator channel is always requested at `/op/asn1` of the
serving host). `webui/dist` is not tracked by git; rebuild it after
changing the sources.

### How the eIM serves the UI

The REST server serves the directory configured as `webui_path` (default
`webui/dist`, relative to the working directory of the eIM) as static files
below `/ui/`, whether or not the legacy JSON API is enabled
(`rest_json_enable`). `/ui` redirects to `/ui/`.

* `index.html` is sent with `Cache-Control: no-cache`, so browsers
  revalidate it on every load and pick up a new build right away. The files
  in `assets/` never change under their (content hashed) names and are sent
  with `Cache-Control: public, max-age=31536000, immutable`.
* Only files inside `webui_path` are served; paths leading outside of it,
  directories and missing files are answered with 404.
* When `index.html` or the `assets/` directory is missing - for example
  when `webui_path` still points at the UI sources (`webui`, the default
  before the Vite build) - the eIM logs a notice at startup and `/ui/`
  answers with a plain text explanation of how to build the UI.

The eIM looks for `webui_path` when it starts: restart it after building
the UI for the first time. Later rebuilds are served without a restart.

### Development server and preview

```
$ npm run dev         # Vite dev server: http://localhost:5173/
$ npm run preview     # serves the build in webui/dist: http://localhost:4173/
```

`npm run dev` serves the sources directly and updates the page on every
change; `npm run preview` serves the production build (run `npm run build`
first). Both forward the operator channel (`/op/...`) to the eIM at
`EIM_URL` (default `http://127.0.0.1:8080`, the default REST port):

```
$ EIM_URL=http://192.0.2.10:8080 npm run dev
```

### Previewing the UI without the eIM (demo mode)

The UI can be viewed standalone, without building or running the C++
backend. When no eIM answers the operator channel, the page automatically
switches to **demo mode** (indicated by a banner): it serves a dataset
captured from a live onomondo-eim instance (`webui/src/demo-data.js`), so
the device pages and the order results - including raw ESipa data - are
authentic backend output. Orders created in demo mode are simulated
locally: a fake eSIM "polls" a few seconds later and completes them
(PENDING &rarr; IN&nbsp;PROGRESS &rarr; DONE).

Ways to preview:

* **Local, with Node.js**: `npm run dev` (or `npm run preview`) while no eIM
  is running at `EIM_URL`.
* **Local, any static server** on a build:

  ```
  $ cd webui/dist && python3 -m http.server 3000
  ```

  then open http://localhost:3000/

* **Bolt.new / StackBlitz**: import the GitHub repository and run
  `npm run dev` (the `dev` script of the root `package.json`). Open the
  preview and the UI starts in demo mode.

To refresh the demo dataset after UI/backend changes, run a local eIM with
a simulated card and re-capture (see the capture notes in the dataset file
header). When the page is served by a running eIM (at `/ui/`), or the dev
server reaches one at `EIM_URL`, the backend is detected and the demo mode
stays off.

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

The underlying operator channel verbs are `listDevices` (all known
devices), `getDevice` (full device information) and `setDeviceLabel` (the
custom label), see [operator_api.md](operator_api.md).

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
`eIM Supported Protocols` check boxes. The form follows the field rules of
SGP.32 (2.11.1.1, 3.4.2), the same ones the eIM applies:

* with eIM ID type FQDN the eIM ID is the FQDN, so the `eIM FQDN` field is
  hidden and not sent; Register eIM requires it for the other types,
* Register eIM needs the `eIM Public Key` (or a `TLS Certificate`),
* the association token request is offered for Register eIM only.

Alternatively a complete hex DER `EimConfigurationData` can be pasted. It
is sent as it is, except that an Update eIM carrying an associationToken
is refused. On the Register eIM form a helper button fills in the
configuration of this eIM instance.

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

Clicking an order expands its details (fetched with the `getOrder` verb of
the operator channel):

* **Order (as submitted, SGP.32 v1.2 DER)**: the order payload as hex
  encoded DER together with its decoded TLV tree (in demo mode: the
  captured order).
* **Result**: the result class of the order as classified by the eIM (in
  demo mode: the captured outcome).
* **Result raw data**: the last ESipa message received from the eSIM for
  this order, as hex encoded DER.
* **Interpretation**: the same raw data decoded into its TLV tree, with
  the well-known SGP.32/SGP.22 tags named (decoded in the browser by
  `webui/src/tlv.js`; in demo mode: the captured interpretation).

The legacy JSON API (`rest_json_enable`) additionally offers a field by
field interpretation according to the GSMA SGP.32 v1.2 ASN.1 definitions
at `GET /{facility}/interpret/{resourceId}` (schema in
`src/asn1_interp.cpp`).
