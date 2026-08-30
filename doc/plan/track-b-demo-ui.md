# Track B — Demo UI (desktop app + web UI) with live states and live results

Scope: the operator-facing demo surface — order creation for every PSMO, every eCO, and
custom orders (vendor `ipaconfig` `EA` facility + vendor `CustomIpaService` BF7F), live
order-state and live result views with field-by-field SGP.32 v1.2 ASN.1 interpretation,
delivered as a web UI **and** a desktop app, with demo-mode parity — all under the
constraint **JSON only on ES9+; the operator neither uses nor sees JSON anywhere else**.

Baseline (verified): the ESipa wire is already pure ASN.1. What is still JSON and
operator-visible is the entire REST order API (`src/rest_server.cpp`), the order/outcome
dialect (`src/rest_utils.cpp`), the interpretation-tree transport
(`GET /{facility}/interpret/{id}`), and the web UI itself (`webui/index.html`, 3 s JSON
polling, no push channel). There is no desktop app and no live-event hook (logger is
stderr-only). Sizing: **S** < 0.5 day, **M** = 1–3 days, **L** > 3 days.

## U0. Design decisions (recommendations)

| # | Decision | Recommendation |
|---|---|---|
| D1 | Operator channel format | **DER-encoded ASN.1 operator protocol over HTTP, decoded client-side**: a small module (`EimOperatorDefinitions`) that reuses SGP.32 v1.2 types **verbatim** as order payloads and returns raw protocol DER as results. Collapses the duplicated JSON dialect: an order *is* a DER `EuiccPackage`/`IpaEuiccDataRequest`/`ProfileDownloadData`/`IpaConfigOperation`, byte-identical to what goes on ESipa after server-side signing/wrapping |
| D2 | Live update mechanism | **ASN.1 long-poll** (`pollEvents` verb; server parks the handler on a condition variable up to ~25 s, responds with a DER `SEQUENCE OF Event`). WebSocket is out (vendored cpp-httplib has none — grep-verified); SSE is feasible but its text framing would force hex/base64-in-text, a second wire format. Long-poll keeps ONE format, works identically from browser `fetch()` (ArrayBuffer) and the desktop shell. SSE stays a documented fallback over the same event bus |
| D3 | Where interpretation runs | **Client-side JS interpreter over raw DER**, generated from a **single schema source** shared with the C++ interpreter (which stays as the reference implementation for tests and the CLI). The wire carries only DER |
| D4 | CustomIpaService carrier | Signed vendor envelope as ESipa arms following the `EA` precedent, pending applet-vendor confirmation (track A, A7.2); UI forms + builders + interpreter built now; the submit path targets the ESipa arm when `custom_ipa_service_enable` is on, else the **bridge-APDU fallback** via the bridge control endpoint (A6.1) |
| D5 | Desktop packaging | **C++ webview wrapper** (`webview/webview`, single-header MIT; WebView2/WebKitGTK/WKWebView) as a CMake target that optionally spawns the eIM and opens `http://127.0.0.1:8080/ui`. Zero new toolchains, no CORS, ~200 lines. **Target OS: Linux first** (webkit2gtk documented in `doc/build.md`); Windows/macOS builds later via the same header, or Tauri v2 if signed installers/auto-update become a requirement. Electron rejected |
| D6 | Fate of the JSON REST API | **Keep compiled but default-off** (`rest_json_enable=false`) for one release, then delete. `contrib/restop.py`/`tryme_*.sh` are deprecated in-tree and replaced by `eimopctl` (U1.5) — they are **not** ported to any new JSON dialect |
| D7 | Config file | `config/eim.json` stays (local file, not an operator channel); recorded in D4-Tier 3 (track A). INI/TOML swap is an S-sized isolated change if required |
| D8 | Auth/exposure | Default bind 127.0.0.1. Optional shared-secret header (`X-Op-Token`, config `op_token`) on every operator POST; config-gated CORS (`op_cors_allow_origin`) with OPTIONS preflight. Demo-grade, not production auth; remote use without TLS ships DER + token cleartext — documented |

---

## U1. Operator ASN.1 protocol — replaces the JSON REST API

### U1.1 Operator ASN.1 module — S/M
- New `asn1/EimOperatorDefinitions.asn` (reference-only) + `src/op_tags.hpp`. Content:
  - `EimOperatorRequest ::= CHOICE { createOrder, getOrder, listOrders, deleteOrder,
    listDevices, getDevice, setDeviceLabel, getInfo, pollEvents, getTrace, triggerBridge? }`
    with a matching `EimOperatorResponse` CHOICE (same-tag pairing, ESipa §6.3.1 style).
  - `OrderPayload ::= CHOICE { euiccPackage EuiccPackage, ipaEuiccDataRequest
    IpaEuiccDataRequest, profileDownloadData ProfileDownloadData, ipaConfigOperation …,
    customIpaService CustomIpaServiceRequest, euiccParams … }` — SGP.32 v1.2 / vendor
    types **verbatim**; the server adds eimId/eidValue/counterValue/eimTransactionId and
    the signature at build time exactly as today.
  - `OrderRecord ::= SEQUENCE { resourceId, eidValue, state ENUMERATED, timestamp,
    payload OrderPayload, resultSummary OrderResultSummary OPTIONAL,
    resultDer OCTET STRING OPTIONAL }` — resultDer is the raw last ESipa message; the
    client interprets it itself.
  - `OrderResultSummary ::= SEQUENCE { resultClass ENUMERATED {success, partialSuccess,
    failure, procedureError, timeout, aborted}, code INTEGER OPT, detail UTF8String OPT }`
    — computed server-side once at `work_finish`; kills the UI's fragile outcome-regex.
  - `DeviceRecord` carrying label/first/lastSeen/lastEvent/rplmn plus the **raw captured
    DER** objects (euiccInfo2 BF22, ipaCapabilities A8, deviceInfo A9, profiles as
    ProfileInfoListResponse, certs A5/A6) — decoded client-side with the shared schema.
  - `Event` (U2), `TraceEntry` (U2.2).
- **Acceptance:** reviews clean against Annex C names/tags; every order kind expressible;
  a DER example per request round-trips through `tlv.cpp` in a unit test.

### U1.2 Operator HTTP server — M/L
- New `src/op_server.cpp/.hpp` + `src/op_handler.cpp` (evolving `rest_server.cpp`):
  single `POST /op/asn1`, Content-Type `application/x-onomondo-eimop-asn1` (exact match,
  else 415), one DER `EimOperatorRequest` per POST, dispatch on outer tag (mirrors
  `esipa_handler.cpp:808-833`). Keep `GET /ui`, `GET /demo-data.js`, and a **plain-text**
  `GET /` info page (the DER `getInfo` response carries
  `eimConfigurationData`/`addInitialEimRequest` as OCTET STRINGs). JSON facility routes
  stay behind `rest_json_enable=false` (D6). Drop the odd REST shapes (303-redirect
  create, GET-delete).
- **Acceptance:** `tests/test_op_server.cpp` drives create→list→get→delete for one order
  of every payload kind over real HTTP with DER bodies; 415/400/401 paths; the webui demo
  flow carries zero JSON bytes on the wire (asserted on captured traffic).

### U1.3 DER-first storage migration — M (the ONE migration; lands M5)
- Owned jointly with track A (A8.1 Tier 2) — **a single step, single milestone (M5),
  single encoding**: `rest.orderJson` → `orderDer BLOB` + `payloadKind TEXT`;
  `rest.outcome` → `resultDer BLOB` + `resultClass/resultCode`; `work` likewise — using
  the `PRAGMA user_version` migration machinery introduced in A3.1. Ingestion model:
  clients (UI builders / `eimopctl`) submit DER payloads; the server validates + wraps +
  (at delivery time) signs; the server's own card-init auto-orders are built directly as
  DER via the builder library. Existing rows: keep reading orderJson when orderDer is
  absent.
- **Acceptance:** full PSMO/eCO/edr/ipaconfig/download end-to-end tests pass on the new
  columns; no JSON written for new orders; malformed orders rejected at create with 400
  (never reach the card, never burn a counter).

### U1.4 CORS + token guard — S
- Per D8: optional `X-Op-Token` check; `OPTIONS /op/asn1` preflight + CORS headers only
  when configured.

### U1.5 `eimopctl` CLI — S/M
- New `tools/eimopctl.cpp` (links the core, reuses `tlv.cpp` + op codec): subcommands for
  every operator verb; orders from CLI fields or `@file.der`; output as hex + interpreted
  tree via `asn1_interp`. Replaces `restop.py`/`tryme_*.sh`; **`contrib/live_smoke.sh` is
  ported to it at M5** (gate G2 keeps a driver when JSON REST goes default-off). Also
  satisfies SGP.33-3 Annex G.1 ("provider SHALL provide the capability to prepare eUICC
  Packages").
- **Acceptance:** `eimopctl create-psmo --eid … enable --iccid … --rollback` → order
  visible in UI; used by at least one ctest; generates the golden fixtures for V2.2/U3.3.

---

## U2. Live event channel (backend)

### U2.1 In-process event bus — S
- New `src/event_bus.cpp/.hpp`: monotonically increasing `eventId`, bounded ring buffer
  (~4096), `publish(Event)`, `wait_since(id, timeout)`. Event kinds: orderState,
  deviceSeen, esipaRx/Tx {pid, eid?, resourceId?, der}, es9pTx/Rx {fn, smdpAddress, der},
  bridge/status. Ring overflow reports a `gap` flag the client uses to resync.
- **Why:** there is no hook at all today; "watch LIVE states" is impossible without a
  publish point.

### U2.2 Emit points + protocol trace table — S/M
- Publish from `db.cpp` on every rest-row state change (create/work/done incl.
  stuck/noshow/expired transitions), from `esipa_server.cpp` for every Rx/Tx DER (same
  bytes as the existing debug hex-dump), from `es9p_client.cpp` for every ES9+ call (the
  **extracted DER objects**, not the JSON envelope — the operator sees the ES9+ leg as
  interpreted ASN.1; the raw JSON envelope stays in debug logs only), and from
  `device_touch`. Add SQLite `trace` table `(id PK, ts, direction, pid, eid, resourceId,
  kind, der BLOB)` so the per-order **message history** survives refresh (today only the
  LAST ESipa message per order is retained in `debuginfo`). Bounded by config
  `trace_keep`. Include the A3.1 rollback-second-EPR event so the UI can show a
  superseded result.
- **Acceptance:** one PSMO end-to-end produces the expected ordered event sequence; trace
  rows queryable via `getTrace{resourceId|eid, sinceId}`.

### U2.3 `pollEvents` long-poll — S
- Operator verb `pollEvents { sinceId, maxWait ≤30 s, filter? }`; parks on
  `event_bus::wait_since`; empty SEQUENCE on timeout. Bump the cpp-httplib worker pool
  (each parked poll and each ESipa session holds a worker thread — fine for a demo,
  documented as the scaling limit). Feasibility verified: httplib handlers may block;
  chunked providers exist for the SSE fallback.
- **Acceptance:** UI sees new→work→done within <300 ms of the ESipa transition (e2e
  test, generous CI multipliers); disconnect during park doesn't leak threads.

---

## U3. Client-side ASN.1 toolkit (shared schema, JS codec, builders, interpreter)

### U3.1 Single-source interpreter schema + generators — M/L
- Extract the hand-maintained tables of `src/asn1_interp.cpp` (TypeSpec/FieldSpec, named
  INTEGERs, named bits) into a declarative file (`asn1/interp_schema.py` or `.toml`) +
  `tools/gen_interp_tables.py` emitting BOTH `src/asn1_interp_tables.inc` and
  `webui/js/asn1-schema.gen.js` (committed; no UI build step). Lands at **M3**,
  before/with the A2 framing changes, and the new `EsipaMessageFromEimToIpa` tables are
  authored **directly in this schema format** (one authoring for C++ and JS).
- **Includes explicit new-table authoring (sized separately: M):** the current interp
  models EUICCInfo2, EUICCInfo1, DeviceInfo and compact notifications as opaque "Any" —
  the device pages (U4.4) and ES9+ leg rendering need real tables for
  **EUICCInfo2 (~20 fields incl. named bits + nested IoTSpecificInfo), IpaCapabilities,
  DeviceInfo, and the ES9+-adjacent types (ServerSigned1, SmdpSigned2,
  ProfileInstallationResult internals)**. Without this the "correct decoded capabilities"
  acceptance is unreachable.
- **Acceptance:** regenerated C++ tables reproduce today's `test_asn1_interp` output
  bit-identically before any schema change; JS and C++ interpreters produce equal trees
  for a golden DER corpus (gate G3).

### U3.2 JS TLV codec — S
- `webui/js/tlv.js`: faithful port of `src/tlv.cpp` semantics (~300 lines, zero deps,
  browser + Node). Node unit tests mirror `tests/test_tlv.cpp`.

### U3.3 Order builders (form → DER) — M/L
- `webui/js/builders.js`, one builder per order kind producing the `OrderPayload` DER:
  - **PSMOs (all nine, v1.2):** enable{iccid, rollbackFlag}, disable, delete,
    listProfileInfo (searchCriteria + tagList incl. v1.2 defaults
    5A/4F/9F70/91/92/95/9F7B/9F26/9F67), getRAT, configureImmediateEnable,
    setFallbackAttribute, unsetFallbackAttribute, **setDefaultDpAddress (new — missing
    from the current UI entirely)**.
  - **eCOs:** addEim/updateEim from the structured EimConfigurationData form (keep the
    PEM/DER dropzones; add `indirectProfileDownload [9]`; enforce the
    eimFqdn-iff-idType≠fqdn and updateEim no-associationToken rules client-side),
    deleteEim, listEim.
  - **Download trigger:** activationCode / contactDefaultSmdp / empty request
    (eimDownloadDataHandling case, shown only when the device's capability bit is set).
    **`contactSmds` is not offered** (descoped, decision D8 in the master plan).
    CC-flagged activation codes rejected client-side with the D9 message.
  - **eDR:** v1.2 shape with split `searchCriteriaNotification` /
    `searchCriteriaEuiccPackageResult` and `euiccCiPKIdentifierToBeUsed`; the
    ipaCapabilities checkbox emits tag `A8` (matrix-gated, per A2.7).
  - **ipaconfig (vendor `EA`):** all read/write ops incl. the existing
    writeDefaultProfileConfig forms; no read/write mixing.
  - **CustomIpaService:** U4.2.
  - **Package-level validation** per §2.11.1.1.3 (≤1 enable, ≤1 disable, no
    listProfileInfo after state change, no psmo/eco mixing, no rollback-enable +
    delete-of-target) surfaced as form errors before submit.
- **Acceptance:** for every order kind, builder DER equals a golden fixture generated by
  the C++ builder path (via `eimopctl`); invalid combinations blocked with a
  spec-referenced message.

### U3.4 JS interpreter + tree renderer — M
- `webui/js/interp.js`: schema-walker over `tlv.js` + `asn1-schema.gen.js`, **both
  directions** (IpaToEim and EimToIpa — the eIM→IPA direction has no interpreter today),
  plus operator-module types, ES9+ DER payloads and the vendor families. Upgrade
  `renderTree`: same node shape, add per-node hex toggle and copy-DER.
- **Acceptance:** golden-tree equality with C++ (gate G3); a live PSMO run shows every
  message in the trace fully annotated (e.g. `enableResult 0 — ok`, `ecallActive 104`).

---

## U4. Web UI rework (reuse webui/index.html where sensible)

Keep: hash router + page map, connection badges, dropzones, demo-mode activation pattern,
visual language. Replace: all `apiFetch` JSON calls with `webui/js/op-client.js` (DER over
`POST /op/asn1` + long-poll loop with AbortController reconnect); split inline JS into
`webui/js/*.js` — still no framework, no bundler.

### U4.1 Order-creation page: complete v1.2 catalogue — M
- Extend `ORDER_TYPES` with setDefaultDpAddress, configureImmediateEnable (renamed), the
  supported download-trigger modes, v1.2 eDR criteria; every form gets a **live DER
  preview pane** (hex + interpreted tree of exactly what will be submitted/signed). Keep
  the batching UX (maps 1:1 onto `SEQUENCE OF Psmo/Eco`).
- **Acceptance:** every supported row of the order catalogue creatable; preview DER ==
  submitted DER == (after server wrap) the euiccPackage inside the signed BF51 on the
  wire (asserted via trace in the e2e test).

### U4.2 Custom orders: CustomIpaService group — M
- New "Custom applet (BF7F)" order group, **catalogue-driven**: a declarative table in
  `webui/js/custom-ipa-catalog.js` with all 22 arms (arm number, name, request params,
  result type/meanings — incl. customIpaProfileDownload with file upload + block
  splitter, storeProfileMetaData via dropzone, verifyEimSignature with magicOk(85)).
  Forms render from the table; builder + interpreter entries generated from the same
  table. Submit path: ESipa vendor arm when `custom_ipa_service_enable` is on;
  **bridge-APDU fallback** via the bridge control endpoint otherwise (config-gated,
  demo-only). The two suspect tag derivations are verified against the real applet
  before default-enabling.

### U4.3 Live orders + protocol trace view — M
- Rework the orders page onto the event stream: order list updates from `orderState`
  events (replaces the 6-facility poll + N+1 interpret fan-out every 3 s). Expanding an
  order shows: (1) submitted payload (interpreted DER), (2) **live message timeline** from
  `getTrace(resourceId)` + incremental events — each ESipa/ES9+ message a row (direction
  arrow, timestamp, name) expandable to the full annotated tree, (3) result summary from
  `resultClass/code` (regex heuristic deleted), (4) fine-grained state ribbon:
  created → queued → delivered → result received (signature ✓/✗, counter ✓/✗) →
  processed → acknowledged — with a **superseded-by-rollback** annotation when the A3.1
  second EPR arrives; the "acknowledged" stage degrades gracefully until A3.2 lands.
  Auto-refresh checkbox becomes a "pause live" toggle.
- **Acceptance:** with the real IPAe polling, a created enable order visibly walks the
  ribbon and the timeline grows in real time; killing the backend mid-order shows
  reconnect + `sinceId` gap resync.

### U4.4 Devices/fleet pages on raw DER — S/M
- Device page panels render by client-side decoding of the raw
  euiccInfo2/ipaCapabilities/deviceInfo/ProfileInfo DER in `DeviceRecord` via the U3.1
  schema (which explicitly includes those tables). Show v1.2 additions: iotSpecificInfo
  (iotVersion, ecallSupported, fallbackSupported), ipaMode, per-profile
  fallbackAttribute/fallbackAllowed/ecallIndication badges. Keep label editing.
- **Acceptance:** device page for the real eUICC shows correct decoded capabilities incl.
  the `minimizeEsipaBytes` bit.

### U4.5 Rig controls + bridge health — S
- A status strip showing **bridge connected / card present / IPAe active** (from the
  bridge control endpoint's status, surfaced as bus events), plus "trigger poll now" and
  "simulate roaming (MCC change)" buttons wired to the bridge control endpoint (A6.1).
  Config-gated, demo-only. Without these the demo's liveness depends on the card's
  polling timer or manual resets — the most likely demo failure mode.

---

## U5. C++ asn1_interp: v1.2 framing + second direction — M
- With the U3.1 schema in place, update the tables to true v1.2 framing **in the same
  commits as the A2 handler migration**: ProvideEimPackageResult per the corrected A2.3
  model (untagged CHOICE directly under BF50, optional leading 5A, per-arm dialect),
  HandleNotificationEsipa A0/BF50 wrappers, GetEimPackageRequest stateChangeCause + rPLMN
  [2], PendingNotificationList A0 forms, IpaEuiccData v1.2 layout — keeping lenient
  "(v1.0)" dual arms where harmless. Add the `EsipaMessageFromEimToIpa` root and the
  vendor/custom families.
- **Acceptance:** `test_asn1_interp` extended with v1.2-framed fixtures for all changed
  messages, both directions; golden parity with JS (gate G3 in CI).

---

## U6. Desktop app + demo launcher — S/M
- New `desktop/main.cpp` + `desktop/CMakeLists.txt` + vendored `third_party/webview.h`:
  an `onomondo-eim-desktop` target that (a) optionally launches `onomondo_eim` with a
  bundled config, (b) opens a native window on `http(s)://<rest_ip:port>/ui`, (c) shuts
  the child down on exit. Same-origin by construction — no CORS, no second UI copy.
- **Single "run the demo" story:** `contrib/run_demo.sh` (and a desktop-app option) that
  starts eIM + PC/SC bridge together, checks the rig preconditions (reader present, card
  present, IPAe active — via the bridge status), and opens the UI. The UI's bridge-health
  strip (U4.5) covers runtime. Target OS pinned: Linux (webkit2gtk + pcscd documented in
  `doc/build.md`); other OSes later.
- **Acceptance:** one command from a clean checkout (deps installed) to a window showing
  live orders against the PC/SC IPAe; clean exit stops both processes.

---

## U7. Demo-mode parity — M
- 1. **Capture tool**: `eimopctl capture-demo` snapshots devices, orders, trace DER and
  info from a live eIM into `webui/demo-data.js` (a JS module of hex-DER strings —
  JS source, not JSON; nothing operator-visible).
- 2. **Dataset refresh** from the real rig: a genuine device, at least one order per
  facility **including ipaconfig** (missing today) and, when enabled, a CustomIpaService
  order.
- 3. **Demo simulator** `webui/js/demo-sim.js`: implements the operator verbs incl.
  `pollEvents` (synthetic event stream with the existing 4 s/9 s lifecycle) and
  synthesizes **result DER** per order kind from the U3.3 builders' result-side
  counterparts + captured snippets — demo-created orders get real interpretation trees
  (today rawData/interpretation are null in demo mode, and `writeDefaultProfileConfig`
  demos as a failed order).
- 4. Demo banner/activation kept (probe `getInfo`); `webui/serve.js` still serves the
  standalone preview (Bolt.new/StackBlitz path unchanged).
- **Acceptance:** with no backend, every order type can be created, walks
  new→work→done live, and shows an annotated result tree; `node webui/serve.js` works
  from a clean checkout.

---

## U8. Tests, CI hooks, docs — M
- `tests/test_op_server.cpp` (U1/U2 flows) in ctest; Node-based `webui/test/*.test.js`
  (`node --test`, zero deps: tlv.js, builders vs golden DER, interpreter vs C++ goldens,
  demo-sim lifecycle) wired as a ctest that skips without node.
- **No-JSON audit (gate G4):** route all operator + ESipa traffic of a full PSMO +
  download run through a capturing proxy and assert no `application/json` content type
  and no JSON bodies anywhere except the mocked ES9+ leg.
- Docs: new `doc/operator_api.md` (module + verb reference; replaces the stale
  `doc/rest_api.md`), update `doc/webui.md`, `doc/build.md` (desktop target, generator,
  rig deps), **`doc/examples.md` rewritten onto `eimopctl`** (all its flows use the
  deprecated JSON API today), **`doc/database.md` updated** for the A3/U1.3 schema
  changes, plus a **consolidated configuration reference** for the ~12 new config keys
  (`esipa_v10_compat`, `eid_auto_register`, `eim_fqdn`, `eim_id_type`,
  `eim_tls_trust_cert`, `admin_protocol_strict`, `custom_ipa_service_enable`,
  `rest_json_enable`, `op_token`, `op_cors_allow_origin`, `trace_keep`, desktop/webui
  keys) with coherent `eim.json` vs `eim.dev.json` profiles (CI runs both).

---

## Dependencies & sequencing

1. **U1.1 + U2.1 first** (protocol + event bus define every other interface); U3.1/U3.2
   start in parallel.
2. **U1.2/U1.3/U2.2/U2.3 next** (backend usable via `eimopctl` before any UI work — also
   the early scripting surface for track A's live tests).
3. **U3.3/U3.4 → U4.x** (UI); **U5 lock-stepped with the A2 framing migration** (hard
   cross-track constraint: same-commit table updates).
4. **U6** once `/ui` renders the new pages; **U7** after U3/U4; **U8** continuous.

Cross-track dependencies: structured ES9+ errors (A5.4 — events carry them),
EimAcknowledgements (A3.2 — the "acknowledged" ribbon stage), the single storage
migration (U1.3 = A8.1 Tier 2, at M5), the bridge control endpoint (A6.1 — U4.5 buttons
and the D4 fallback), and the conformance record (A8.2).
