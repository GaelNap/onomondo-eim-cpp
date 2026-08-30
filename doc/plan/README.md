# SGP.32 v1.2 ASN.1 migration & live demo UI — master plan

This directory is the structured plan for taking onomondo-eim from its current state to:

* **Goal 1 — eIM working in ASN.1 (SGP.32 v1.2):** the ESipa interface speaks the SGP.32
  v1.2 ASN.1 binding against a **real IPAe inside an eUICC in a USB PC/SC reader**. JSON
  exists on exactly one wire: ES9+ toward the SM-DP+ (SGP.22 JSON binding, as the spec
  requires). The operator neither uses nor sees JSON anywhere else.
* **Goal 2 — local demo UI (desktop app + web UI):** create orders for **every PSMO, every
  eCO and custom orders** (the vendor `ipaconfig` facility and the vendor
  `CustomIpaService` BF7F interface), and watch **live order states and live results** with
  field-by-field ASN.1 interpretation of every message in both directions.

Reading order:

| File | Content |
|---|---|
| `README.md` (this file) | Current state, invariants, headline decisions, combined milestones, operator actions, top risks |
| [`track-a-core-esipa-v12.md`](track-a-core-esipa-v12.md) | Core eIM migration to the SGP.32 v1.2 ASN.1 wire (workstreams A0–A8) |
| [`track-b-demo-ui.md`](track-b-demo-ui.md) | Operator ASN.1 channel, live event stream, web UI, desktop app, demo mode (U1–U8) |
| [`track-c-validation-rig.md`](track-c-validation-rig.md) | Fixtures, IPAe simulator, module cross-check, SGP.33-3 mapping, PC/SC rig runbook, risk register (V1–V5) |

Sizing convention used everywhere: **S** < 0.5 day, **M** = 1–3 days, **L** > 3 days.

---

## 1. Where the code actually stands (verified on this branch)

The good news: this is a **completion**, not a rewrite.

* **ESipa is already ASN.1.** `src/esipa_server.cpp` serves a single
  `POST /gsma/rsp2/asn1` (Content-Type `application/x-gsma-rsp-asn1`, mandatory
  `X-Admin-Protocol: gsma/rsp/v2.1.0`), one DER TLV per request, TLS on by default. The
  eight JSON-binding ESipa endpoints deliberately answer 501. Encoding/decoding is a
  hand-rolled BER/DER codec (`src/tlv.cpp`) plus hand-checked message shapes in
  `src/esipa_handler.cpp`, with all tags centralized in `src/esipa_tags.hpp`.
* **ES9+ is SGP.22 JSON with byte-identical DER passthrough** (`src/es9p_client.*`) —
  exactly the one place JSON is allowed to stay.
* **But the dialect is a v1.0/v1.2 hybrid.** The bundled `asn1/SGP32Definitions.asn1` is
  the v1.0 module; framing of `ProvideEimPackageResult`, `HandleNotificationEsipa` and
  `GetEimPackageRequest` is v1.0-era; there are no acknowledgements, no seqNumber checks,
  no `eimTransactionId` correlation, no `ProfileDownloadTriggerResult`, and compact
  (`minimizeEsipaBytes`) forms kill the session with HTTP 500. Meanwhile v1.2 pieces
  already exist: `setFallbackAttribute`/`unsetFallbackAttribute`, the v1.2-derived
  result interpreter (`src/asn1_interp.cpp`), and the vendor `ipaconfig` (`EA`) facility.
* **The operator surface is JSON end-to-end**: REST API (`src/rest_server.cpp`), the
  order/outcome dialect (`src/rest_utils.cpp`, ~1.4k lines of JSON↔TLV), and the web UI
  (`webui/index.html`, JSON polling every 3 s, no push channel). There is **no desktop
  app** and **no live-event hook anywhere** (logger is stderr-only).
* **The v1.2 truth is in-repo but unused**: `asn1/sgp.32-1.2-Final_IPAe_configuration.asn`
  contains the official v1.2 `SGP32Definitions` module **plus** the vendor
  `CustomIpaService` (BF7F, 22 operations) and `IpaConfigRequest` (`EA`) interfaces —
  the catalogue that "custom orders" maps onto.

The single most plan-shaping unknown is **not in the repo at all**: what the real card
actually speaks (true v1.2 vs v1.0-hybrid framing), which capabilities it advertises
(`minimizeEsipaBytes` decides an entire workstream), and how its HTTP reaches the eIM
(in-card TLS over BIP vs an SCP81-style host agent). That is why the plan front-loads a
ground-truth probe (A0/V5) before any framing change.

## 2. Architecture invariants

1. **One wire format per surface.** ESipa: DER only. ES9+: SGP.22 JSON envelope with DER
   payloads passed through byte-identically — never transcoded, never re-encoded.
   Operator channel: DER only (new, replaces the JSON REST API). Browser/desktop UI:
   decodes DER client-side; the annotated tree is a presentation artifact, not a wire format.
2. **Keep the hand-rolled TLV codec; no ASN.1 compiler codegen** (decision D1 in track A).
   Byte-exact passthrough is what keeps eUICC/SM-DP+ signatures valid; the codec gets
   hardening, fixtures, and an independent `asn1tools` cross-check instead of replacement.
3. **The eIM must keep working against the real card at every milestone.** Every milestone
   ends with the scripted live-smoke gate green on the PC/SC rig.
4. **Single schema source.** The interpreter tables (C++ and JS) and the tag registry are
   generated from one declarative schema; handler, interpreter and UI change in lock-step
   commits.

## 3. Headline decisions (recommendations; sign-off in §6)

| # | Decision | Recommendation |
|---|---|---|
| D1 | TLV codec strategy | Keep hand-rolled `tlv.cpp`; harden + fixture tests + `asn1tools` cross-check. Revisit only if fixtures keep missing encoding bugs (track A, A1.1) |
| D2 | `minimizeEsipaBytes` (compact forms) | Graceful degrade now (no more HTTP 500); full compact-restore **only if** the M1 probe shows the card advertises the bit (track A, A5.6) |
| D3 | CustomIpaService (BF7F) transport | Signed vendor envelope as new ESipa arms, following the existing `EA` precedent — pending written applet-vendor confirmation; PC/SC-bridge APDU path as immediate demo fallback (track A, A7.2) |
| D4 | "No JSON" scope | Tier 1: no JSON bytes on any wire except ES9+ (incl. text/plain 501 stubs). Tier 2: DER is the stored source of truth for orders/results. Tier 3 (JSON stays, invisible): `config/eim.json`, internal SQLite convenience columns, ES9+ envelope. Needs your sign-off (track A, A8.1) |
| D5 | Operator channel | Small operator ASN.1 module (`EimOperatorRequest/Response` over `POST /op/asn1`) reusing SGP.32 v1.2 types verbatim as order payloads; replaces the JSON REST API (kept compiled but default-off for one release) (track B, D1/D6) |
| D6 | Live updates | ASN.1 long-poll (`pollEvents` verb, server parks up to ~25 s on an in-process event bus). One wire format, works from browser `fetch()` and desktop identically; cpp-httplib has no WebSocket and SSE would force a second (text) format (track B, D2) |
| D7 | Desktop app | C++ webview wrapper (`webview/webview`, single header) as a new CMake target that spawns the eIM + opens `/ui`. Zero new toolchains, no CORS, same bytes as the web UI. Tauri v2 recorded as the later alternative if installers/auto-update are needed (track B, D5) |
| D8 | SM-DS / `contactSmds` | **Descope for the demo**: no ES11' client. UI form gated off, order rejected at create with a clear message, defined ESipa error if a DS-bound session ever arrives. Revisit only if you need SM-DS (track A, A5.1) |
| D9 | Confirmation-code downloads | **Excluded** (documented): the eIM does not compute `hashCc`; CC-protected profiles are out of demo scope. Revisit on demand (track A, A5.3) |
| D10 | HandleNotification HTTP status | 204 No Content (v1.2-valid, v1.3-required), config fallback to 200 if the card/bridge misbehaves (track A, A2.5) |

## 4. Combined milestone plan

Two tracks run in parallel from M3 on (core/protocol vs UI/tooling); validation items land
in the same commits as the production changes they verify. Full details and gate
definitions (G0–G5) in track C.

| # | Name | Content (core / UI / validation) | Demoable outcome |
|---|---|---|---|
| **M0** | Operator prerequisites | The §5 action list: vendor bridge/tooling + docs, incumbent eIM credentials, 2nd/3rd test eUICC ordered, SM-DP+ test access, missing GSMA docs, applet-vendor questions sent | Unblocked M1 |
| **M1** | Ground truth & rig | PC/SC bridge bring-up incl. ES10b command mode; TLS suite/cert-type check; **eIM identity takeover** from the incumbent Erlang eIM; live-card probe + golden captures (taken at the eIM's ESipa choke point); dialect & capability matrix (`doc/ipae-dialect.md`); live-smoke gate script; v1.2 reference modules; CI lane 1; demo-friendly `pollingConfig` cadence set | Current eIM completes card-init + one PSMO on the **real card**; the three plan-critical unknowns (dialect, capabilities, transport model) answered in writing |
| **M2** | Hardened baseline + simulator v1 | Tag registry completion; TLV/HTTP hardening (body-size cap at the HTTP layer, depth caps, verify-over-received-bytes); compact→graceful error; v1.2 EID error codes; DB migration machinery (`PRAGMA user_version`) + `work_fetch` ORDER BY + `euicc`-facility outcome fix; IPAe simulator (retrieval loop) + mock SM-DP+ extraction; `asn1tools` cross-check bootstrap; operator-module draft + event bus (backend only) | Same card behavior, provably; hostile-input tests green; first simulator-driven scenarios in CI |
| **M3** | v1.2 framing cutover | Message-by-message re-framing of BF4F/BF50/BF3D/BF39/BF52 with corrected per-arm dialect handling; `esipa_v10_compat` per the M1 matrix; interpreter tables (both directions, incl. newly authored EUICCInfo2/DeviceInfo/IpaCapabilities tables) regenerated from the new **single-source schema**; dual-dialect fixtures; vendor-`EA` regression fence first | Real card runs card-init + enable/disable + ipaconfig in migrated framing; interpreter shows v1.2 fields. **The** risky milestone — per-message live gating |
| **M4** | Result bookkeeping | seqNumber store + replay/gap rules incl. the **rollback second-EPR** case; persistent pending-package registry (survives eIM restart); `EimAcknowledgements` emission; `eimTransactionId` correlation everywhere; transposed SGP.33-3 behaviour suite; signing KATs | Card stops re-delivering after acks; replay/gap EPRs discarded-but-acked; SGP.33-3-derived tests green |
| **M5** | Full catalogue + operator ASN.1 channel + storage | PSMO/eCO/edr v1.2 completion (`setDefaultDpAddress`, `configureImmediateEnable`, split edr criteria — **no JSON-dialect shims**); operator DER API + `eimopctl` CLI; event emit points + trace table + long-poll; **the one** DER-first storage migration (orders/results as BLOBs); live smoke ported to `eimopctl`; JSON REST default-off | Every order kind creatable via `eimopctl` over pure DER; live events + per-order trace watchable in a terminal against the real card |
| **M6** | Download path + ES9+ errors | `eimTransactionId` trigger flow; `ProfileDownloadTriggerResult`; per-session download cache (matchingId/ctxParams1 closure); capability gating; structured ES9+ error surfacing (no more blanket 127); compact-restore **only if** M1 demanded it; SM-DS + CC-downloads descoped per D8/D9 | Indirect profile download end-to-end on the real card; SM-DP+ failures surface as mapped enums, visible in the trace |
| **M7** | Live demo UI + desktop | JS TLV codec + builders + interpreter (golden parity with C++); order-creation page with live DER preview; live orders + protocol-timeline view; device pages on raw DER; bridge status indicator + "trigger poll"/"simulate roaming" buttons (bridge control endpoint); desktop webview app + single-command demo launcher | Browser **and** desktop app show an order walking created→queued→delivered→result(sig ✓/counter ✓)→acknowledged live, every message annotated field-by-field |
| **M8** | Provisioning, security-on, custom orders | Spec-profile certificates (ECDSA P-256 TLS cert, CERT.EIM.ECDSA/TLS profiles); v1.2-complete `EimConfigurationData` incl. `trustedPublicKeyDataTls`; EPR signature verification ON for the real card; CustomIpaService facility + UI forms (vendor-confirmed arms, bridge-APDU fallback); recovery runbook rehearsed; second card in hand | Card re-provisioned with TLS-pinned config; verification enabled; BF7F orders round-trip (`isIpaeActive`, `getIpaeAppletVersion`) |
| **M9** | Demo parity + conformance record | Demo-mode capture tool + simulator with real interpretation trees; remaining no-JSON tier-1 leftovers (text/plain stubs); conformance deviation + traceability docs; consolidated config reference; `doc/examples.md`/`doc/database.md` refresh; **no-JSON audit gate green** | Offline demo with full parity; auditable "JSON only on ES9+" statement; docs complete |

**Effort estimate:** 86–114 focused engineer-days ≈ 17–23 engineer-weeks; with two
developers (core vs UI/tooling, parallel from M3) roughly **10–13 calendar weeks**; single
developer ~18–22 weeks. Swing factors: bridge availability (±1 week, M1) and
`minimizeEsipaBytes` (±2 weeks, M6) — both resolved by the M1 probe.

## 5. What only you can provide (M0 — start these now)

1. **Vendor bridge/tooling + IPAe integration documentation.** Something already connected
   this card to the vendor's Erlang eIM — obtain it before committing to build
   `contrib/ipae_bridge.py` from scratch, and confirm the transport model (in-card TLS
   over BIP vs SCP81-style host agent) with the applet vendor in writing.
2. **Incumbent eIM credentials.** The card is almost certainly still associated with the
   previous eIM. Obtain its `eimId`, eIM signing key (SK.EIM.ECDSA), current
   `counterValue` and `associationToken` — or decide up-front to re-provision via a signed
   `deleteEim` / memory reset. Without this, **every signed package fails** at M1.
3. **≥2 identical test eUICCs** (ideally 3). The association with a single card is the one
   asset a bad milestone can damage; procurement has lead time.
4. **SM-DP+ test access**: staged test profiles / activation codes, and confirmation the
   SM-DP+ accepts this eIM's TLS posture — the indirect-download demo depends on it.
5. **Applet-vendor confirmations** for CustomIpaService: the eIM→card transport for BF7F,
   the two suspect result tags (`getAndResetIPAdStateChange` '93' vs 'B3'; the [37]→[14]
   request/result pairing), and `magicOk(85)` semantics.
6. **Missing GSMA documents**: SGP.22 v2.x (multiple decisions lean on it), SGP.23 v1.15,
   SGP.26 v3.0.2 (test certs/keys).

## 6. Decisions needing your sign-off

* **D4 JSON scope** — confirm Tier 3 (config file, internal DB columns, ES9+ envelope stay
  JSON, invisible to you). If you also want the config file converted (INI/TOML), it is an
  S-sized isolated change.
* **D8 SM-DS descope** and **D9 confirmation-code descope** — confirm both are out of demo
  scope.
* **Security de-scopes for the demo** (each currently deliberate, listed in track A §A6 /
  track C §risks): ES9+ TLS server verification is disabled today; eIM private key is an
  unencrypted PEM re-read per signature; no SNI; no CRL/EID-scope chain checks; operator
  channel auth is a demo-grade shared token on localhost. Confirm demo-grade is acceptable
  or a hardening pass gets its own milestone.
* **D6 fate of the JSON REST API** — default-off at M5, deleted one release later; confirm
  no external consumer beyond `contrib/restop.py`/`tryme_*.sh`/webui exists.

## 7. Top risks (full register in track C)

| Risk | Why it matters | Mitigation |
|---|---|---|
| Card speaks v1.0-hybrid, not strict v1.2 | Strict cutover would break the only real client | M1 probe first; `esipa_v10_compat` per-arm leniency; per-message live gating at M3 |
| Card still associated with the old eIM | Every signed package fails until identity/counter takeover | M0 action 2; documented takeover/recovery ladder before M1 |
| Transport model unknown (in-card TLS vs host agent) | Shapes the entire bridge and the TLS-pinning provisioning | M1 pins it empirically; both models documented with distinct bring-up paths |
| TLS handshake failure at first contact | SGP.32 mandates ECDHE-**ECDSA** suites; an RSA sample cert fails silently | M1 checklist: cert key-type + `openssl s_client` with mandated suites; ECDSA P-256 cert generated before provisioning |
| Hand-rolled TLV pitfalls | BER-lenient parse + DER re-encode → signatures verified over re-encoded bytes fail as "invalid signature" | Verify-over-received-bytes fix; hostile-input tests; ASan lane; `asn1tools` cross-check |
| CustomIpaService unknowns | No defined eIM transport; two suspect tag derivations | Vendor confirmation gates the ESipa path; bridge-APDU fallback keeps the demo |
| Single-card rig fragility | Counter desync / provisioning accident can brick the association | Recovery runbook incl. ES10b bridge commands (BF55/BF57/BF64); ≥2 cards; simulator keeps development unblocked |
