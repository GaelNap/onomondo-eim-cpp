# Track B — Demo UI (desktop app + web UI) with live states and live results

**Revision 2.** Scope: the operator-facing demo surface — order creation for every PSMO,
every eCO, and custom orders (vendor `ipaconfig` `EA` and `CustomIpaService` BF7F), live
order-state and live result views with field-by-field SGP.32 v1.2 ASN.1 interpretation, as a
web UI **and** a desktop app, with demo-mode parity — under the constraint **JSON only on
ES9+; the operator neither uses nor sees JSON anywhere else** (signed off at Tier 3).

Decision ids in this document are prefixed **B-** after the R2 namespace cleanup;
master-plan decisions are **M-D<n>**.

Baseline: the ESipa wire is already pure ASN.1. What is still JSON and operator-visible is
the REST order API (`src/rest_server.cpp`), the order/outcome dialect (`src/rest_utils.cpp`),
the interpretation-tree transport, and the web UI itself (`webui/index.html`, 3 s JSON
polling, no push channel). No desktop app; no live-event hook (logger is stderr-only).

**R2 re-scope:** the download form collapses to an activation-code field; the live trace
loses the ES9+ session legs and must make a *direct* download legible from two messages;
custom orders move to the host-agent control endpoint; rig controls and bridge health grow in
importance because one card and agent-driven polling drive the entire demo.

## B0. Design decisions

| # | Decision | Resolution |
|---|---|---|
| B-D1 | Operator channel format | DER-encoded ASN.1 over HTTP, decoded client-side: a small `EimOperatorDefinitions` module reusing SGP.32 v1.2 types **verbatim** as order payloads. Collapses the duplicated JSON dialect — an order *is* a DER `EuiccPackage`/`IpaEuiccDataRequest`/`ProfileDownloadData`/`IpaConfigOperation` |
| B-D2 | Live update mechanism | **ASN.1 long-poll** (`pollEvents`, server parks ≤25 s on a condition variable). WebSocket is out (vendored cpp-httplib has none); SSE's text framing would force a second wire format. Long-poll keeps ONE format across browser and desktop. SSE documented as a fallback over the same bus |
| B-D3 | Where interpretation runs | Client-side JS interpreter over raw DER, generated from a **single schema source** shared with the C++ interpreter (which stays the reference implementation for tests and the CLI) |
| B-D4 | CustomIpaService carrier | **The host agent's control endpoint** (master M-D3). The agent already speaks APDUs to the IPAeService applet, which is what BF7F was designed for. No vendor confirmation needed to proceed; the signed ESipa vendor arm is a possible later addition |
| B-D5 | Desktop packaging | C++ webview wrapper (`webview/webview`, single-header) spawning the eIM and opening `/ui`. Zero new toolchains, no CORS, ~200 lines. **Linux first** (webkit2gtk); Tauri v2 recorded as the alternative if signed installers are ever needed |
| B-D6 | Fate of the JSON REST API | **Signed off:** compiled but default-off (`rest_json_enable=false`) for one release, then deleted. `restop.py`/`tryme_*.sh` deprecated in-tree, replaced by `eimopctl` |
| B-D7 | Config file | `config/eim.json` stays (local file, not an operator channel) — master M-D4 Tier 3, signed off |
| B-D8 | Auth/exposure | Default bind 127.0.0.1; optional `X-Op-Token`; config-gated CORS. Demo-grade, documented; remote use without TLS ships DER + token in clear |

---

## U1. Operator ASN.1 protocol — replaces the JSON REST API

### U1.1 Operator ASN.1 module — S/M
- `asn1/EimOperatorDefinitions.asn` (reference-only) + `src/op_tags.hpp`:
  - `EimOperatorRequest ::= CHOICE { createOrder, getOrder, listOrders, deleteOrder,
    listDevices, getDevice, setDeviceLabel, getInfo, pollEvents, getTrace, bridgeControl }`
    with a matching response CHOICE (same-tag pairing, ESipa §6.3.1 style).
  - `OrderPayload ::= CHOICE { euiccPackage, ipaEuiccDataRequest, profileDownloadData,
    ipaConfigOperation, customIpaService, euiccParams }` — SGP.32 v1.2 / vendor types
    **verbatim**; the server adds eimId/eidValue/counterValue/eimTransactionId and the
    signature at build time.
  - `OrderRecord ::= SEQUENCE { resourceId, eidValue, state, timestamp, payload,
    resultSummary OPTIONAL, resultDer OCTET STRING OPTIONAL }`.
  - `OrderResultSummary ::= SEQUENCE { resultClass ENUMERATED {success, partialSuccess,
    failure, procedureError, timeout, aborted}, code INTEGER OPT, detail UTF8String OPT }` —
    computed once at `work_finish`; kills the UI's fragile outcome-regex.
  - `DeviceRecord` carrying label/first/lastSeen/lastEvent/rplmn plus the **raw captured DER**
    (euiccInfo2, ipaCapabilities, deviceInfo, ProfileInfoListResponse, certs) — decoded
    client-side.
  - `Event` (U2), `TraceEntry` (U2.2), `BridgeStatus` (U4.5).

### U1.2 Operator HTTP server — M/L
- `src/op_server.cpp/.hpp` + `src/op_handler.cpp`: single `POST /op/asn1`, Content-Type
  `application/x-onomondo-eimop-asn1` (exact match else 415), one DER request per POST,
  dispatch on outer tag. Keep `GET /ui`, `GET /demo-data.js`, and a **plain-text** `GET /`
  info page. JSON facility routes behind `rest_json_enable=false`. Drop the 303-redirect
  create and the GET-delete.
- **Acceptance:** `tests/test_op_server.cpp` drives create→list→get→delete for every payload
  kind over real HTTP with DER bodies; 415/400/401 paths; zero JSON bytes on the wire.

### U1.3 DER-first storage migration — M *(the ONE migration, at M5)*
- Shared step with track A (A8.1 Tier 2) — **one migration, one milestone, one encoding**:
  `rest.orderJson` → `orderDer BLOB` + `payloadKind TEXT`; `rest.outcome` → `resultDer BLOB` +
  `resultClass/resultCode`; `work` likewise — via A3.1's `PRAGMA user_version` machinery.
  Clients submit DER payloads; the server validates, wraps and signs at delivery; the eIM's
  own card-init auto-orders are built directly as DER. Existing rows: read `orderJson` when
  `orderDer` is absent.

### U1.4 CORS + token guard — S
### U1.5 `eimopctl` CLI — S/M
- `tools/eimopctl.cpp`: subcommands for every operator verb; orders from CLI fields or
  `@file.der`; output as hex + interpreted tree. Replaces `restop.py`/`tryme_*.sh`;
  **`contrib/live_smoke.sh` is ported to it at M5** so gate G2 keeps a driver once the JSON
  REST API goes default-off. Generates the golden fixtures for U3.3 and track C's V2.2.

---

## U2. Live event channel

### U2.1 In-process event bus — S
- `src/event_bus.cpp/.hpp`: monotonic `eventId`, bounded ring (~4096), `publish`,
  `wait_since(id, timeout)`. Kinds: orderState, deviceSeen, esipaRx/Tx, es9pTx/Rx,
  bridgeStatus. Ring overflow sets a `gap` flag that triggers a client resync.

### U2.2 Emit points + protocol trace table — S/M
- Publish from `db.cpp` on every rest-row state change (including the stuck/noshow/expired
  timer transitions), from `esipa_server.cpp` for every Rx/Tx DER (the same bytes as the
  existing debug hex-dump), from `es9p_client.cpp` for notification forwarding (the extracted
  DER, not the JSON envelope — the operator sees the ES9+ leg as interpreted ASN.1; the raw
  JSON stays in debug logs), and from `device_touch`.
- Add SQLite `trace (id, ts, direction, pid, eid, resourceId, kind, der)` so per-order message
  history survives refresh — today only the *last* ESipa message per order is kept. Bounded by
  `trace_keep`.
- Include A3.1's rollback-second-EPR event so the UI can mark a superseded result.

### U2.3 `pollEvents` long-poll — S
- `pollEvents { sinceId, maxWait ≤30 s, filter? }` parks on `wait_since`; empty SEQUENCE on
  timeout. Raise the cpp-httplib worker pool (each parked poll and each ESipa session holds a
  worker thread — fine for a demo, documented as the scaling limit).
- **Acceptance:** a state transition reaches the UI within <300 ms; disconnect during park
  leaks no threads.

### U2.4 Bridge/agent events — S
- The agent's control endpoint (A6.1) is polled or pushes into the same bus:
  reader present, card present, IPAe active, last poll trigger, TLS handshake outcome.
  This is what U4.5 renders.

---

## U3. Client-side ASN.1 toolkit

### U3.1 Single-source interpreter schema + generators — M/L *(lands M3)*
- Extract `src/asn1_interp.cpp`'s hand-maintained tables into a declarative file +
  `tools/gen_interp_tables.py` emitting BOTH `src/asn1_interp_tables.inc` and
  `webui/js/asn1-schema.gen.js` (committed; no UI build step). The new
  `EsipaMessageFromEimToIpa` tables are authored **directly in this format** — one authoring,
  two consumers.
- **Explicit new-table authoring (sized separately, M):** the current interpreter models
  EUICCInfo2, EUICCInfo1, DeviceInfo and compact notifications as opaque "Any". The device
  pages (U4.4) need real tables for **EUICCInfo2 (~20 fields, named bits, nested
  IoTSpecificInfo), IpaCapabilities and DeviceInfo**. Without this, U4.4's acceptance is
  unreachable. (The ES9+-adjacent types shrink to what notification forwarding shows:
  ProfileInstallationResult internals and NotificationMetadata.)
- **Acceptance:** regenerated C++ tables reproduce today's `test_asn1_interp` output
  bit-identically before any schema change; JS and C++ produce equal trees for a golden corpus
  (gate G3).

### U3.2 JS TLV codec — S
- `webui/js/tlv.js`: faithful port of `src/tlv.cpp` semantics, ~300 lines, zero deps,
  browser + Node. Node tests mirror `tests/test_tlv.cpp`.

### U3.3 Order builders (form → DER) — M
- One builder per order kind producing `OrderPayload` DER:
  - **PSMOs (all nine, v1.2):** enable{iccid, rollbackFlag}, disable, delete, listProfileInfo
    (searchCriteria + tagList incl. the v1.2 defaults), getRAT, configureImmediateEnable,
    setFallbackAttribute, unsetFallbackAttribute, **setDefaultDpAddress** (new — absent from
    the current UI).
  - **eCOs:** addEim/updateEim from the structured EimConfigurationData form (keep the PEM/DER
    dropzones; enforce **`eimFqdn` present iff `eimIdType != fqdn`** — the SHALL NOT case is a
    real provisioning failure on a single card; omit `indirectProfileDownload [9]` entirely),
    deleteEim, listEim.
  - **Download trigger — simplified.** Two input modes as today: a raw **activation code**,
    or a **matching ID** composed as `1$<smdp>$<matchingId>` with the SM-DP+ address
    prefilled from config **`smdp_default_address`** (dev default:
    `icedemo-testlab.stg.ondemandconnectivity.com`) and editable — the address is a
    parameter, never a literal in code. Client-side format check and CC-flag rejection
    (M-D9). The builder emits `BF54 { A0 { 80 <AC> } 82 <eimTransactionId> }`. `contactDefaultSmdp`
    remains available as a secondary mode, emitting `BF54 { A0 { 81 00 } 82 <tid> }` — note
    the explicit `A0` wrapper, since `ProfileDownloadData` is a CHOICE. **Removed:**
    `contactSmds` (M-D8), the empty trigger (indirect-only), and the "Download Mode Hint"
    radio at `webui/index.html:834-838` — which must also be purged from
    `webui/demo-data.js:874` (`"downloadModeHint": "direct"`), or U7's parity acceptance
    renders a captured order carrying a field the builder no longer knows.
  - **eDR:** v1.2 shape with split criteria and `euiccCiPKIdentifierToBeUsed`; the
    ipaCapabilities checkbox emits tag `A8` (matrix-gated per A2.7); the CI PK Identifier is
    **truncated when the device advertises `minimizeEsipaBytes`** (A4.4).
  - **ipaconfig (`EA`)** and **CustomIpaService** (U4.2).
  - **Package-level validation** per §2.11.1.1.3, surfaced as form errors before submit.
- **Acceptance:** builder DER equals a golden fixture from the C++ builder path (via
  `eimopctl`) for every order kind.

### U3.4 JS interpreter + tree renderer — M
- `webui/js/interp.js`: schema-walker over `tlv.js` + the generated schema, **both
  directions**, plus operator-module types and the vendor families. Per-node hex toggle and
  copy-DER.
- **Acceptance:** golden-tree equality with C++ (gate G3); a live PSMO run shows every message
  fully annotated (`enableResult 0 — ok`, `ecallActive 104`).

---

## U4. Web UI rework

Keep: hash router, connection badges, dropzones, demo-mode activation, visual language.
Replace: `apiFetch` JSON calls with `webui/js/op-client.js` (DER over `POST /op/asn1` +
long-poll with AbortController reconnect); split inline JS into `webui/js/*.js`. No framework,
no bundler.

### U4.1 Order-creation page — M
- Extend `ORDER_TYPES` with setDefaultDpAddress, configureImmediateEnable, the simplified
  download form, v1.2 eDR criteria. Every form gets a **live DER preview pane** (hex +
  interpreted tree of exactly what will be submitted). Keep the batching chips (they map 1:1
  onto `SEQUENCE OF Psmo/Eco`).
- **Acceptance:** preview DER == submitted DER == (after server wrap) the package inside the
  signed BF51 on the wire, asserted via the trace in the e2e test.

### U4.2 Custom orders: CustomIpaService group — M
- Catalogue-driven from `webui/js/custom-ipa-catalog.js`: all arms with request params and
  result meanings, generated from the same table as the builder and interpreter entries.
  Encoding facts the catalogue must carry (A7.3): the three-level `BF7F { A0 { arm } }`
  framing, **per-direction arm numbering** (`storeProfileMetaDataRequest` is `[37]` as a
  request and `[14]` as a result — one bidirectional map cannot express this), and lenient
  decoding of the `getAndResetIPAdStateChange` result tag (`93` or `B3`).
- Submit path: the **agent control endpoint** (B-D4). No config gate needed for the agent
  path; the optional ESipa vendor arm stays behind `custom_ipa_service_enable`.

### U4.3 Live orders + protocol trace — M
- Order list driven by `orderState` events (replacing the 6-facility poll + N+1 interpret
  fan-out). Expanding an order shows: (1) the submitted payload interpreted; (2) a **live
  message timeline** from `getTrace(resourceId)` plus incremental events, each row expandable
  to its annotated tree; (3) the structured result summary; (4) a state ribbon
  created → queued → delivered → result received (sig ✓/counter ✓) → processed → acknowledged,
  with a **superseded-by-rollback** annotation when A3.1's second EPR arrives.
- **Making a *direct* download legible — the R2 design problem.** The eIM sees only two
  messages: the BF54 trigger going out and the BF54 result coming back. Between them the card
  talks to the SM-DP+ without the eIM. So the download view is built from three sources
  instead of a protocol trace:
  1. **The two ESipa messages**, fully interpreted, with the elapsed time between them shown
     as a live counter — the honest primary signal.
  2. **Agent-sourced progress**, when the agent can supply it: the vendor arms
     `getSmdpTransactionId` (proves a session with the SM-DP+ started),
     `getProfileMetaDataRequest` (the profile metadata the card stored, i.e. the download
     reached metadata exchange) and `getProfileDownloadErrorResult` (a stored failure the
     BF54 result may summarize more tersely). These render as timeline rows marked
     **"via agent — not an ESipa message"** so the operator can never confuse them with
     protocol evidence.
  3. **Notification arrivals**, when the card is configured for §3.7 alternative 2b: the
     ProfileInstallationResult reaching the eIM as a pendingNotification and being forwarded
     over ES9+ is a real, interpretable ESipa event and completes the story. When the card is
     on 2a (posts directly to the SM-DP+), the UI must say so rather than appear stalled —
     A0.1 probe O3 records which mode is in play, and the device page shows it.
- A pending download carries an explicit "waiting on card + SM-DP+" state with the
  per-facility timeout (A3.5) shown as a deadline — otherwise the UI would show a live
  download being force-finished as `stuckOrder` after 300 s.

### U4.4 Devices/fleet pages on raw DER — S/M
- Panels render by client-side decoding of the raw euiccInfo2/ipaCapabilities/deviceInfo/
  ProfileInfo DER via the U3.1 schema. Show v1.2 additions (iotSpecificInfo, ipaMode,
  per-profile fallback/ecall badges), the notification mode from probe O3, and the
  capability bits the order forms gate on.

### U4.5 Rig controls + bridge health — S *(promoted in R2)*
- A status strip: **reader present · card present · IPAe active · last poll · TLS**, from
  U2.4's events. Buttons for "trigger poll now" and "simulate roaming (MCC change)" wired to
  the agent control endpoint. With one card and agent-driven polling, this is the difference
  between a demo that looks live and one that looks hung — and it is the first place to look
  when nothing arrives.

### U4.6 eIM identity panel — S *(new in R2, concretized in R3)*
- Show what the eIM presents and what the card was provisioned with: eimId (the OID
  `1.3.6.1.4.1.3.66666.1.800.10`), `eimIdType = oid`, `eimFqdn = eim.local.des.com` (present
  — required for a non-fqdn id type), the TLS certificate's CN / SAN dNSName / registeredID
  and curve, and the interpreted `eimConfigurationData`, including `trustedPublicKeyDataTls`
  (the anchor the card holds) and the **absence** of `indirectProfileDownload`.

---

## U5. C++ asn1_interp: v1.2 framing + second direction — M
- With U3.1 in place, update the tables in the **same commits** as the A2 handler migration:
  ProvideEimPackageResult per A2.3's corrected model (untagged CHOICE directly under BF50,
  optional leading `5A`, per-arm dialect); HandleNotificationEsipa as **two levels**
  (`BF3D { BF50 { … } }` — A2.5); GetEimPackageRequest stateChangeCause + rPLMN [2];
  PendingNotificationList `A0`; IpaEuiccData v1.2 layout. Add the `EsipaMessageFromEimToIpa`
  root and the vendor families. The `ProfileDownloadTriggerResult` table
  (`asn1_interp.cpp:509-524`) is already correct and wired into both parents — leave it.

## U6. Desktop app + demo launcher — S/M
- `desktop/main.cpp` + vendored `third_party/webview.h`: an `onomondo-eim-desktop` target that
  optionally launches the eIM, opens a native window on `/ui`, and shuts the child down on
  exit. Same-origin — no CORS, no second UI copy.
- **One "run the demo" command:** `contrib/run_demo.sh` starts eIM + host agent together,
  checks rig preconditions via the agent's status endpoint, and opens the UI. Target OS
  pinned: Linux (webkit2gtk + pcscd, documented in `doc/build.md`).

## U7. Demo-mode parity — M
- `eimopctl capture-demo` snapshots devices, orders, trace DER and info into
  `webui/demo-data.js` (a JS module of hex-DER strings — not JSON). Refresh the dataset from
  the real rig with at least one order per facility **including ipaconfig and one direct
  download**, and purge the removed `downloadModeHint` field.
- `webui/js/demo-sim.js` implements the operator verbs incl. `pollEvents`, and synthesizes
  **result DER** per order kind so demo orders get real interpretation trees (today
  rawData/interpretation are null in demo mode, and `writeDefaultProfileConfig` demos as a
  failed order). The simulated download walks the same trigger → wait → result arc as the live
  one, including the agent-sourced rows, so the demo teaches the real shape.

## U8. Tests, CI hooks, docs — M
- `tests/test_op_server.cpp`; Node tests (`node --test`, zero deps) for tlv.js, builders vs
  golden DER, JS interp vs C++ goldens (gate G3), demo-sim lifecycle.
- **No-JSON audit (gate G4):** capture all operator + ESipa traffic of a full PSMO + download
  run and assert no `application/json` and no JSON bodies except the mocked ES9+ leg.
- Docs: new `doc/operator_api.md`; update `doc/webui.md`, `doc/build.md`; **rewrite
  `doc/examples.md` onto `eimopctl`** (every flow there uses the deprecated JSON API);
  **update `doc/database.md`** for the A3/U1.3 schema changes; add a **consolidated
  configuration reference** covering the new keys (`esipa_v10_compat`, `eid_auto_register`,
  `eim_fqdn`, `eim_id_type`, `esipa_ssl_chain`, `esipa_ssl_groups`, `esipa_ssl_strict_sni`,
  `eim_tls_trust_cert`, `admin_protocol_strict`, `custom_ipa_service_enable`,
  `rest_json_enable`, `op_token`, `op_cors_allow_origin`, `trace_keep`, the per-facility
  timeouts) with coherent `eim.json` vs `eim.dev.json` profiles, both exercised in CI.

---

## Dependencies & sequencing

1. **U1.1 + U2.1** first (protocol + bus define every other interface); U3.1/U3.2 in parallel.
2. **U1.2/U1.3/U2.2/U2.3/U1.5** next — the backend is usable via `eimopctl` before any UI
   work, which also gives track A a scripting surface for the M6 live download tests.
3. **U3.3/U3.4 → U4.x**; **U5 lock-stepped with the A2 framing migration** (same-commit table
   updates).
4. **U6** once `/ui` renders the new pages; **U7** after U3/U4; **U8** continuous.

Cross-track dependencies: the agent control endpoint (A6.1) for U4.2/U4.5 and U4.3's
agent-sourced rows; `EimAcknowledgements` (A3.2) for the ribbon's final stage; the single
storage migration (U1.3 = A8.1 Tier 2, M5); the per-facility download timeout (A3.5), without
which U4.3 shows live downloads force-finished; probe O3 (A0.1) for U4.3's notification story
and U4.4's mode display.
