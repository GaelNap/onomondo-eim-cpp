Web UI
------

onomondo-eim ships with a web UI to manage the device fleet, create and
monitor eUICC orders, audit devices and follow the protocol flow live. It
is served by the REST API server:

```
http://<rest_ip>:<rest_port>/ui        (default: http://127.0.0.1:8080/ui)
```

The page (`webui/index.html` plus `webui/js/tlv.js` and
`webui/js/op-client.js`, location configurable via the `webui_path`
configuration parameter) talks to the eIM exclusively over the operator
ASN.1 channel (`POST /op/asn1`, DER only - see
[operator_api.md](operator_api.md)), so everything shown in the UI can also
be done with `build/eimopctl` or plain DER requests. No framework, no build
step.

### Look and feel

The console follows the comXplorer trace analyzer (the `card-trace`
repository): a dark workspace with a **tab bar** (Devices, Orders,
Protocol), a **side panel** on the right with the eIM identity, the device
under test, the primary actions and dismissable **activity cards** (order
created, audit started, audit complete, order done), **stat tiles** at the
top of every page, **chips and pills** for values and states, a **filter
input** on every list, and **one-line rows that unfold** to the byte level:
every DER blob is shown as an offset/hex/ASCII dump with a copy button and
as an ASN.1 table (field, tag, value, meaning). Kind badges color the
facilities (psmo, eco, download, edr, euicc, ipaconfig, audit) and the
protocol directions (IPA &rarr; eIM, eIM &rarr; IPA, eIM &rarr; SM-DP+).

The UI is live: it long-polls the operator event stream, so order states,
device activity, audit results and the **Protocol** page update the moment
the eSIM talks to the eIM - no manual refresh needed. The tab bar shows the
state of the event stream (live / retrying / demo).

`contrib/run_demo.sh` builds/starts the eIM and opens the UI as a desktop
app window (Chromium `--app` mode when available, browser tab otherwise).

### Previewing the UI without the eIM (demo mode)

The UI can be viewed standalone, without building or running the C++
backend. When no eIM operator endpoint is reachable, the page automatically
switches to **demo mode** (indicated by a banner): it serves a dataset
captured from a live onomondo-eim instance (`webui/demo-data.js`), so the
device pages and the order results - including raw ESipa data and its
SGP.32 v1.2 interpretation - are authentic backend output. Orders created
in demo mode are simulated locally: a fake eSIM "polls" a few seconds later
and completes them (PENDING &rarr; IN&nbsp;PROGRESS &rarr; DONE). An audit
is simulated the same way (the fake card reports slightly changed memory
figures), and the main demo device carries a completed audit with a few
discrepancies so the report and the markers can be seen right away.

The `webui/` folder is a self-contained preview project: its
`package.json` starts a Vite development server (`vite.config.mjs`, port
3000) that serves `index.html`, `demo-data.js` and `js/*.js` exactly as
they are - Vite is only used as a file server, the UI still has no build
step. The root `package.json` runs the same server from the repository
root. Ways to preview:

* **Local, with node** (once: `npm install`):

  ```
  $ npm run dev                # Vite file server, http://localhost:3000
  $ npm run serve              # zero-dependency alternative: node webui/serve.js
  ```

* **Local, any static server**:

  ```
  $ cd webui && python3 -m http.server 3000
  ```

* **Bolt.new**: open the `webui/` folder of the branch to preview, e.g.

  ```
  https://bolt.new/github.com/GaelNap/onomondo-eim-cpp/tree/main/webui
  ```

  (or *Import from URL* in Bolt with the GitHub URL of that folder). Bolt
  installs Vite and starts `npm run dev`; the preview panel opens on port
  3000 with the UI in demo mode. Importing the whole repository works as
  well (the root `package.json` starts the same server) but is heavier -
  the C++ sources, the vendored libraries and the GSMA PDFs come along;
  `.bolt/ignore` keeps them out of the AI context and `.bolt/prompt`
  tells Bolt what the project is. If the preview panel stays empty, run
  `npm run dev` in Bolt's terminal (or ask Bolt to start the dev server).

* **StackBlitz**: `.stackblitzrc` starts `npm run dev` after the install:

  ```
  https://stackblitz.com/github/GaelNap/onomondo-eim-cpp/tree/main/webui
  ```

Replace `main` by the branch to preview (a `/tree/<branch>` segment; the
`webui` path opens only the preview project).

To refresh the demo dataset after UI/backend changes, run a local eIM with
a simulated card and re-capture (see the capture notes in the dataset file
header). When the same page is served by a running eIM (at `/ui`), the
backend is detected and the demo mode stays off.

### Devices (home page)

The home page lists all devices (eUICCs) known to this eIM. A device appears
automatically the first time its IPAd polls the eIM with an
ESipa.GetEimPackageRequest - no manual registration is needed. Since such an
eUICC is unknown on eIM side, the eIM reacts to the first poll by scheduling
two *card initialization* orders:

1. an eUICC data request (eDR) collecting `euiccInfo2`, `ipaCapabilities`,
   `deviceInfo` and the EUM/eUICC certificates, and
2. a `listProfileInfo` PSMO collecting the installed profiles.

The card picks these up with its next polls; the results populate the device
page. The collected data is refreshed whenever a later eDR or
`listProfileInfo` order completes - and on demand by an **audit** (below).

The stat tiles count the devices, the ones polling right now, the installed
profiles and the audited devices (with the number of devices whose last
audit found discrepancies). The table shows the EID, label, connection
state (Live/Recent/Offline from the last ESipa activity), last event, last
and first connection, the installed profiles (total and enabled) and the
result of the last audit. Clicking a row opens the device page.

### Device page (device under test)

The device page starts with the EID, the custom label (editable), the
connection pill, the IPA mode/version and the action buttons (Refresh,
Orders, **Audit device**, Create order), followed by four stat tiles
(connection, profiles, free memory, last audit) and these sections:

* **Card identity**: EID, card version (`euiccFirmwareVer`), profile
  version, SVN, IMEI and TAC (from `deviceInfo`), IPA version/mode (from
  `ipaCapabilities`/`iotSpecificInfo`), SAS accreditation number, default
  SM-DP+ address. MSISDN/IMSI are not visible at ESipa level and are shown
  as "-".
* **Card status**: connection indicator, last event, last registered PLMN
  (MCC/MNC from the `rPLMN` field of the GetEimPackageRequest), dates of
  first/last connection, time since last connection, the eUICC type and
  the supported protocols.
* **Memory & capabilities**: free non-volatile and volatile memory and the
  number of installed applications (from the ETSI TS 102 226
  `extCardResource`), plus the IPA capabilities (feature/protocol flags).
* **eIM association & resilience**: replay protection counter, association
  token, consumer eUICC flag, learned eUICC signing key and algorithm.
* **Audit**: the last audit of the device (see below) - or the running one
  with the live state of its steps.
* **Installed profiles**: ICCID, service provider, profile name, class,
  state and the fallback/eCall flags of each profile reported by
  `listProfileInfo`.

Every value the last audit found changed carries a **changed**, **new** or
**removed** marker (hover for the value on record before the audit), so the
home page of the device under test shows the new values *and* what differs
from what the eIM had on record. The side panel repeats the device, its
connection and its last audit result while the device, its orders or the
order creation page are shown.

### Auditing a device

An **audit** re-runs the card initialization for a device the eIM already
knows and reports every discrepancy between the record and what the card
reports now. It is created with the **Audit device** button (device page or
side panel), or as the `Audit Device` order type of the order creation
page, where the scope can be limited to the card data (eUICC data request)
or the installed profiles (`listProfileInfo`).

The audit order itself never travels to the card: the eIM snapshots the
device record, spawns the two card-initialization orders as its *steps*
(regular `edr`/`psmo` orders marked "audit step" in the order list) and
completes when the last step finished. The device page shows the running
audit with the state of each step (waiting for poll, on the card, done).

The **report** is the outcome of the audit order and is kept on the device:

* the status (`complete` when every step succeeded, `partial` when a step
  failed or was deleted, `failed` when none succeeded), the number of
  discrepancies and of compared fields, the start/finish times and the
  steps with their result class;
* one entry per compared field, grouped by origin - card data (eUICC data
  request), eIM association (learned signing key), device (registered PLMN)
  and one group per installed profile - with the change kind (unchanged,
  changed, added, removed), the value on record **before** the audit and
  the value reported by the card **after** it. A profile that appeared or
  disappeared is a single added/removed entry with a one-line summary.

By default only the discrepancies are listed; `All N fields` shows the
unchanged ones too. `Report (.txt)` and `JSON` download the report (the
text form lists the discrepancies first, then every compared field). The
report is also printed by `eimopctl get-order` / `get-device`.

### Creating orders

The `Create order` button (on a device page, the orders page or the side
panel) opens the order creation page. The order type is selected through a
drop down menu with four groups:

* **PSMO**: Download Profile, Enable Profile, Disable Profile, Delete
  Profile, Get eUICC Data, List Profile Info, Update Profile Fallback
  Attribute
* **eCO**: Register eIM, Update eIM, List eIM, Delete eIM
* **Applet management**: Read Applet Parameters, Update Applet Parameters,
  Update Applet V3 Configuration
* **Audit**: Audit Device

Each order type exposes its specific input fields. Below the form, the
**payload preview** shows - live, as the fields are edited - the SGP.32
v1.2 DER that `createOrder` will submit (facility, size, hex, copy button),
or the reason the form is still incomplete.

**Download Profile** follows the classic layout: `Download using` selects
between a matching ID and a raw activation code. With `Matching ID`
selected, the activation code handed to the eSIM is composed as
`1$<SM-DP+ address>$<matching ID>`; the SM-DP+ address is prefilled from
the `smdp_default_address` configuration. The `Advanced configuration`
toggle reveals the `Download mode hint` (Direct = contact SM-DP+ directly,
Indirect = via eIM); the hint is stored with the order for documentation
purposes, the download mode is ultimately decided by the IPA capabilities
of the card.

`Update Profile Fallback Attribute` maps to the SGP.32 v1.2
`setFallbackAttribute`/`unsetFallbackAttribute` PSMOs.

**Get eUICC Data** creates an eUICC data request (eDR): the `Data list`
check boxes select the requested data objects (the tag list is assembled
from the selection), the optional `EUICC CiPKId` field carries the CI
public key identifier the eUICC shall use for signature creation.

**List Profile Info** queries the installed profiles; the
`Default queried data` check boxes (all enabled by default) select the
returned `ProfileInfo` members, including the SGP.32 v1.2 emergency
profile and fallback attributes.

**Register eIM**/**Update eIM** build the `EimConfigurationData` from
individual fields: the eIM ID type (OID/FQDN/Proprietary), `eIM FQDN` and
`eIM ID`, the security options (counter value, association token request,
EUICC CI PKId, indirect profile download), the `eIM public key` and
`TLS certificate` file drop zones (PEM or DER files, max 1MB) and the
`eIM supported protocols` check boxes. Alternatively a complete hex DER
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
(`asn1/sgp.32-1.2-Final_IPAe_configuration.asn`). The `Polling parameters`
section configures the polling trigger flags, counters and the polling
local interface (`Disabled`/`STK Menu`/`APDU`/`APDU and STK Menu` mapping
to the device trigger flags); the `Fallback settings` section configures
the fallback/rollback triggers, the service status counts and the fallback
mechanism type (fallback attribute or round robin). Either section can be
excluded with its check box at the top of the form.

**Audit Device** (the `audit` facility) creates an audit order with the
selected scope (card data and/or installed profiles); see *Auditing a
device* above.

`Add operation` queues the currently configured operation so that several
operations of the same category are combined into a single order (one
signed eUICC package); it is disabled for order types that always travel
alone (Download Profile, Get eUICC Data, Audit Device). `Create order`
submits and returns to the order list of the device.

A created order stays **PENDING** until the eSIM (IPAd) polls the eIM with
an ESipa.GetEimPackageRequest. At that point the order switches to
**IN PROGRESS**; when the eSIM reports the result of the eUICC package
(ESipa.ProvideEimPackageResult) the order becomes **DONE**. (The
`Read/Update Applet Parameters` orders are executed locally by the eIM and
complete within a few seconds; an audit order follows its step orders.)

### Orders page

The orders page is one line per order - status, facility (with an
"audit step" marker on the steps of an audit), EID, resourceId, last
change and result class (for an audit: the number of discrepancies). The
filter input and the facility chips narrow the list; `Unfold all`/`Fold
all` toggle every line. Clicking a line unfolds its details:

* **Order (as submitted)**: the SGP.32 v1.2 DER payload as a hex dump and
  as an ASN.1 table.
* **Result**: the result class.
* **Result raw data**: the last ESipa message received from the eSIM for
  this order, as a hex dump.
* **Interpretation**: the same message decoded as an ASN.1 table (tag names
  from the SGP.32/SGP.22 registry in `webui/js/tlv.js`).
* for an **audit** order: the audit report (steps, discrepancies, exports)
  and the `AuditRequest` as submitted.

Buttons link to the protocol trace of the order and to the device, and
delete the order.

### Protocol page

The protocol page is the live timeline of every ESipa/ES9+ message (time,
direction, message name, EID, order, size), filterable, newest first;
clicking a line unfolds the message as a hex dump and an ASN.1 table. The
`protocol trace` button of an order shows the messages of that order only.
