# SGP.32 v1.2 ASN.1 migration & live demo UI — master plan

**Revision 3** — every open question is now answered; nothing blocks M1a. R2 re-scoped
after the operator answered the six prerequisites; R3 folds in the final four answers
(in-card TLS, the concrete eIM identity, the SGP.26 v1.5 key material, the staged SM-DP+).

Goals:

* **Goal 1 — eIM working in ASN.1 (SGP.32 v1.2):** the ESipa interface speaks the SGP.32
  v1.2 ASN.1 binding against a **real IPAe inside an eUICC in a USB PC/SC reader**, over
  **TLS with server authentication and SNI**. JSON exists on exactly one wire: ES9+ toward
  the SM-DP+ (notification forwarding only). The operator neither uses nor sees JSON
  anywhere else.
* **Goal 2 — local demo UI (desktop app + web UI):** create orders for **every PSMO, every
  eCO and custom orders** (the vendor `ipaconfig` facility and the vendor
  `CustomIpaService` BF7F interface), and watch **live order states and live results** with
  field-by-field ASN.1 interpretation of every message in both directions.

| File | Content |
|---|---|
| `README.md` (this file) | Answers, current state, invariants, decisions, milestones, remaining asks, top risks |
| [`track-a-core-esipa-v12.md`](track-a-core-esipa-v12.md) | Core eIM migration to the SGP.32 v1.2 ASN.1 wire, TLS/SNI, direct download (A0–A8) |
| [`track-b-demo-ui.md`](track-b-demo-ui.md) | Operator ASN.1 channel, live event stream, web UI, desktop app, demo mode (U1–U8) |
| [`track-c-validation-rig.md`](track-c-validation-rig.md) | Fixtures, IPAe simulator, SGP.33-3 mapping, PC/SC rig, milestones, risk register (V1–V5) |

Sizing convention: **S** < 0.5 day, **M** = 1–3 days, **L** > 3 days.

## 0. Execution status

Implemented on `claude/sgp32v1-2-ASN1` (all builds green, ctest 8/8 incl. the
`asn1tools` cross-check):

* **M1a** done — TLS/SNI server (SSL_CTX callback, mandated ECDSA-GCM suites,
  strict-SNI option), parameterized `contrib/make_eim_certificate.sh`, demo
  chain for the fixed identity committed.
* **M2** done — DB migration machinery, TLV/HTTP hardening, official v1.2
  ASN.1 module extracted/validated, `asn1_crosscheck.py` oracle,
  non-destructive tid-first `work_bind`.
* **M3** done — v1.2 ESipa framing cutover (two-level BF3D, BF50 v1.2
  shapes, 204 responses, per-arm dispatch), interpreter sync.
* **M4** done — seqNumber store, EimAcknowledgements, restart-surviving
  pending-package registry, eimTransactionId correlation, order lifetime.
* **M6** done — direct download path (trigger result handling, per-facility
  timeout), ES9+ conformance (no requestHeader, User-Agent, 204).
* **M5** done — v1.2 catalogue completion; event bus + persistent protocol
  trace; **operator ASN.1 channel** (`/op/asn1`, `EimOperatorDefinitions.asn`)
  incl. custom orders (ipaconfig DER passthrough, euicc parameter ops) and
  full device card detail; `eimopctl` CLI; JSON REST default-off
  (`rest_json_enable`).
* **M7** done in its web form — JS TLV codec + operator-channel client, the
  web UI runs entirely on DER with live event-driven updates and a live
  protocol timeline; desktop delivery via `contrib/run_demo.sh`
  (Chromium `--app` window). A native webview wrapper remains optional.
* **M7 follow-up** done — the web UI restyled after the comXplorer trace
  analyzer (tab bar, side panel with activity cards, stat tiles, filterable
  one-line rows unfolding to hex dump + ASN.1 table, live DER payload
  preview), and the **audit facility** (`audit` orders re-run the card
  initialization of a known device as step orders and report every
  discrepancy; `AuditReport` on the operator channel, `lastAudit` on the
  device, `eimopctl audit`, device-page markers, demo-mode simulation).
* **M1b, M8 (BF7F bridge, signature-verification-on), M9** remain — they
  need the physical PC/SC rig and the real card.

---

## 1. Operator answers (R2)

| # | Question | Answer | Effect on the plan |
|---|---|---|---|
| 1 | Transport model | **SCP81-style host agent** | GT-1 resolved in principle — but see the open question in §5.1: SCP81's own architecture puts the TLS client **inside the card**, which the vendor ASN.1 corroborates. Bridge scope rewritten (A6.1) |
| 2 | eIM identity takeover | **Re-provision via signed deleteEim / memory reset — easy** | The credential-hunt blocker disappears. A0.2 becomes a short re-provisioning step; risk R3 removed |
| 3 | Test cards | **One card, working perfectly** | Two-card procurement dropped. The recovery runbook (V5.3) becomes the sole protection — and is now cheap, because re-provisioning is easy |
| 4 | SM-DP+ | Staged activation codes typed into the download form. **No indirect download for now** | The whole indirect relay (ESipa InitiateAuthentication / AuthenticateClient / GetBoundProfilePackage / CancelSession + the ES9+ session legs) drops out of scope. M6 shrinks from ~9–13 days to ~4–6. Compact-form restore mostly disappears |
| 5 | CustomIpaService tags | No vendor info — **follow the `.asn` file** | Resolved by machine-derivation instead: 43 of 44 arms agree with X.690; the one mismatch is decode-only, so lenient decoding settles it (A7.3) |
| 6 | Missing GSMA documents | **SGP.22 v2.7, SGP.23 v1.16, SGP.26 v3.0.2 committed** | Closes three open questions outright (204-vs-200, ES9+ binding rules, cert profiles) and supplies a defined eIM certificate pair. Residual: the SGP.26 key ZIP is not in the repo |

**Sign-offs recorded:** D4 JSON scope = Tier 3 · D8 (SM-DS) and D9 (confirmation codes)
descoped · demo-grade security accepted **with the addition of mandatory TLS server
authentication and SNI on ESipa** · JSON REST API retired after one default-off release.

### R3 answers (the four questions from R2 §5)

| # | Question | Answer | Effect |
|---|---|---|---|
| 1 | Where does TLS terminate? | **In-card**, and the card already holds the operator's chain anchor in `trustedPublicKeyDataTls` | Probe O1 becomes a confirmation, not a question. The agent is a pure **bearer relay** (CAT/BIP loop); the *card* sends SNI; the card also runs TLS to the SM-DP+ for the direct download, so the "agent's TLS posture" question dissolves — the agent only does DNS + TCP for whatever destination the card opens |
| 2 | eIM identity | `eimIdType = oid`, eimId = **`1.3.6.1.4.1.3.66666.1.800.10`**, eimFqdn = **`eim.local.des.com`**. The operator generates the chain and runs their own `AddInitialEim` (BF57) flow | Certificate parameters are now concrete (A6.2); the EimConfigurationData branch flips — with `eimIdType != fqdn`, **`eimFqdn [1]` SHALL be provided** (the R2 omit-rule applied only to the fqdn type); the bridge's BF57 provisioning shrinks to a convenience since the operator has their own path |
| 3 | SGP.26 companion | **`doc/SGP.26_v1.5-2026_files.zip` committed** (+ the v1.5 PDF) | Full CI→EUM→eUICC test chains **with private keys**, both curves, plus ready-made *Invalid Test Cases* (bad curve/signature/expired/EKU/keyUsage) — the simulator and the crypto tests use real GSMA material, verifying against the `sgp26_test_root_ci_cert_*.crt` files already shipped in `config/`. No eIM certificates (those are v3.x-only), which is moot: the operator issues their own chain |
| 4 | SM-DP+ | Staged codes point at `icedemo-testlab.stg.ondemandconnectivity.com`; **it must be a parameter**; the FQDN resolves from the agent host | New config key `smdp_default_address` — used to prefill the download form's matching-ID composer and by test tooling; never hardcoded anywhere in code. Reachability confirmed |

### What the new documents settled

* **HTTP 204 vs 200 — closed.** SGP.22 v2.7 §6.3: the Notification MEP **SHALL** be
  `204 No Content` with an empty body; "other 2xx SHALL not be used". SGP.32 §6.1 makes
  ESipa follow SGP.22 §6, and §6.4.1 Table 24 classifies `ESipa.HandleNotification` as
  MEP Notification. Today `esipa_server.cpp:67` answers 200 with a content type set.
* **A real SHALL-violation in the current code.** SGP.22 v2.7 §6.5.1.1: "HTTP messages for
  ES9+ and ES11 SHALL not contain the `<JSON requestHeader>`." `src/es9p_client.cpp:37-41`
  injects `body["header"]` on all five ES9+ functions, and `tests/test_eim.cpp:436` asserts
  the violating behaviour. Fixed in A5.7.
* **The eIM's ES9+ duty survives direct-only download.** SGP.32 §3.7 makes notification
  delivery (direct to SM-DP+ vs via the eIM) an IPA configuration choice **independent** of
  how the profile was downloaded. So `es9p_client` stays — reduced to `HandleNotification`.
* **A defined eIM certificate pair exists.** SGP.26 v3.0.2 §3.6 specifies CERT.EIM.ECDSA
  and CERT.EIM.TLS (serials, validity, `CN=eim.example.com`, `C=DE`, EKU serverAuth+clientAuth,
  SAN `RID:2.999.20` + `DNS:eim.example.com`). The v3.x key ZIP is not in the repo, but the
  **v1.5 companion ZIP now is** — CI/EUM/eUICC/SM-DP+ chains with private keys on both curves,
  plus negative-test certificate trees. It carries no eIM certificates (v3.x-only), which is
  moot: the operator issues the eIM chain and the card already trusts its anchor.

## 2. Where the code stands

This remains a **completion, not a rewrite**.

* **ESipa is already ASN.1**: one `POST /gsma/rsp2/asn1`, one DER TLV per request, TLS on by
  default; the JSON ESipa endpoints answer 501. Hand-rolled BER/DER codec (`src/tlv.cpp`).
* **The dialect is a v1.0/v1.2 hybrid**: v1.0 framing for `BF50`/`BF3D`/`BF4F`, no
  acknowledgements, no seqNumber checks, no `eimTransactionId`; `ProfileDownloadTriggerResult`
  throws → HTTP 500. v1.2 pieces already exist (fallback PSMOs, the result interpreter — which
  *already* carries a correct `ProfileDownloadTriggerResult` table at `asn1_interp.cpp:509`,
  the vendor `EA` facility).
* **The operator surface is JSON end-to-end**; there is no desktop app and no live-event hook.
* **The ESipa TLS certificate is RSA** (`config/sample_ssl_cert.crt`: `rsaEncryption`,
  2048-bit, `sha256WithRSAEncryption`). SGP.32 §2.6.3.2 mandates `TLS_ECDHE_ECDSA_*` suites
  and §2.6.4.4 permits only `ecPublicKey` (prime256v1 or brainpoolP256r1) in CERT.EIM.TLS.
  **The shipped certificate cannot satisfy a conformant IPA** — it fails in the handshake,
  before anything reaches the log.

## 3. Architecture invariants

1. **One wire format per surface.** ESipa: DER only, over TLS with server auth + SNI.
   ES9+: SGP.22 JSON envelope, notification forwarding only, DER payload passed through
   byte-identically. Operator channel: DER only. UI: decodes DER client-side.
2. **Keep the hand-rolled TLV codec** (A-D1) — byte-exact passthrough is what keeps
   eUICC/SM-DP+ signatures valid. Safety comes from hardening, fixtures, and an independent
   `asn1tools` cross-check against the official module.
3. **The eIM must keep working against the real card at every milestone** — one card, so
   every milestone ends with the scripted live-smoke gate green, and the recovery runbook is
   rehearsed before anything touches the card's eIM configuration.
4. **Single schema source** for the interpreter tables (C++ and JS) and the tag registry;
   handler, interpreter and UI change in lock-step commits.
5. **Descoped code is not deleted.** The indirect-download relay must keep compiling and must
   not regress; it is simply not invested in, not exercised by the demo, and not gated on.

## 4. Decisions

Decision ids are namespaced by track (**M-**master, **A-**track A, **B-**track B, **V-**track C)
after the R2 id collision cleanup.

| # | Decision | Resolution |
|---|---|---|
| M-D1 | TLV codec strategy | Keep hand-rolled; harden, fixture, cross-check with `asn1tools` |
| M-D2 | Compact forms (`minimizeEsipaBytes`) | **Mostly dropped.** The session-leg compacts are indirect-only. Required: the S-sized "never HTTP 500 on a compact message" degrade, plus the eDR encoder rule (truncated CI PK Identifier) which §2.11.1.2 imposes regardless of download mode. `CompactOtherSignedNotification` restore is a cheap optional add |
| M-D3 | CustomIpaService (BF7F) transport | **Bridge APDU path is now primary** — the host agent already talks to the IPAeService applet, which is what BF7F was designed for ("interface between IPAeService applet and IPAe applet", vendor `.asn:15`). The signed ESipa vendor arm becomes an optional later addition |
| M-D4 | "No JSON" scope | **Tier 3, signed off.** No JSON on any wire except ES9+; DER is the stored source of truth; JSON remains only in `config/eim.json`, internal DB convenience columns and the ES9+ envelope |
| M-D5 | Operator channel | Operator ASN.1 module over `POST /op/asn1`, reusing SGP.32 v1.2 types verbatim |
| M-D6 | Live updates | ASN.1 long-poll (`pollEvents`) over an in-process event bus |
| M-D7 | Desktop app | C++ webview wrapper; Linux (webkit2gtk) first |
| M-D8 | SM-DS / `contactSmds` | **Descoped.** Rejected at create, form gated off, defined ESipa error if a DS-bound session arrives |
| M-D9 | Confirmation-code downloads | **Descoped.** CC-flagged activation codes rejected at create |
| M-D10 | HandleNotification HTTP status | **204 No Content, empty body** — now a citable SHALL (SGP.22 §6.3). Config fallback to 200 retained, default off |
| M-D11 | Transport model | **SCP81-style host agent, in-card TLS confirmed (R3).** The agent is a bearer relay: CAT/BIP loop, DNS + TCP connects for the destinations the card opens (eIM and SM-DP+ alike). The card sends SNI and validates the eIM certificate against its provisioned anchor |
| M-D12 | Download mode | **Direct only.** Indirect relay descoped but kept compiling. `indirectProfileDownload [9]` **omitted** from EimConfigurationData (it is a presence flag with no false encoding) |
| M-D13 | ESipa TLS | **Server authentication mandatory; SNI implemented** to SGP.32 §2.6.5's conditional SHALLs (the section makes support a SHOULD; opting in makes its rules binding). ECDSA certificate required |

## 5. Remaining items (R3 — nothing blocking)

All prerequisites and questions are answered. What remains is execution plus two
verify-early details:

1. **CN content for `eimIdType = oid`.** SGP.32 §4.3 makes `eimId` the CN of both eIM
   certificates — read literally, `CN = 1.3.6.1.4.1.3.66666.1.800.10`. TLS hostname
   verification normally matches **SAN dNSName** (`eim.local.des.com`), so an OID-valued CN
   should be harmless — but if the card's TLS stack matches CN instead of SAN, the handshake
   fails. Since certificates are cheap to regenerate and the anchor is already on the card:
   generate with `CN = <the OID>`, `C = <country>`, SAN `DNS:eim.local.des.com` +
   `RID:1.3.6.1.4.1.3.66666.1.800.10`, and run the very first TLS handshake test against the
   **real card** early in M1b. If it rejects, regenerate with `CN = eim.local.des.com` and
   record the deviation from §4.3 in `doc/conformance.md`.
2. **Curve match.** The certificate keys must be on the curve family the card's TLS stack
   expects (prime256v1 or brainpoolP256r1) — presumably known from how the anchor was
   provisioned; confirmed by the same first-handshake test.

## 6. Milestone plan

M0 is gone — its content is answered. TLS/SNI moves to the front because it gates the very
first contact. M6 shrinks with indirect dropped. Re-provisioning is now easy, so the former
"risky provisioning" milestone loses its danger and moves earlier.

| # | Name | Content | Demoable outcome |
|---|---|---|---|
| **M1a** | Certificates & TLS bring-up | Generate the §2.6.4.4 ECDSA chain for the fixed identity (eimId = OID `1.3.6.1.4.1.3.66666.1.800.10`, FQDN `eim.local.des.com`) under the anchor the card already trusts (A6.2); switch the ESipa server to the `SSL_CTX` callback constructor with mandated-suite pinning, TLS 1.2 floor and **SNI**, default domain `eim.local.des.com` (A6.4); verify with `openssl s_client -servername` restricted to the mandated suites | The eIM presents a conformant, SNI-selected ECDSA certificate; the handshake a real IPA would attempt succeeds from a test client |
| **M1b** | Ground truth on the card | Bearer-relay agent bring-up (A6.1: CAT/BIP loop + ES10b read/reset); **confirm** in-card TLS (probe O1, expected `91 XX` → OPEN CHANNEL) and run the first real-card handshake (the CN/SAN check, §5); re-provision via the operator's own BF57 flow (A0.2); golden captures at the ESipa choke point; dialect + capability matrix; notification-mode probe (§3.7 2a vs 2b) | Card polls this eIM over TLS and completes card-init + one PSMO; dialect, capabilities and notification mode are recorded facts |
| **M2** | Hardened baseline + simulator | Tag registry; TLV/HTTP hardening (body cap at the HTTP layer, not in `Tlv::parse` — the BPP is re-parsed); compact→graceful error; v1.2 EID errors; DB migration machinery, `work_fetch` ordering + the non-destructive `work_bind` fix; IPAe simulator; `asn1tools` cross-check | Same card behaviour, provably; hostile-input tests green; first simulator scenarios in CI |
| **M3** | v1.2 framing cutover | Message-by-message re-framing of BF4F/BF50/BF3D/BF52 (**note: `BF3D → BF50` is two levels, not three** — A2.5); 204 empty responses; interpreter tables regenerated from the single schema source; vendor `EA` fence first | Card runs card-init, enable/disable and ipaconfig in v1.2 framing. The risky milestone — per-message live gating |
| **M4** | Result bookkeeping | seqNumber store incl. the rollback second-EPR case; restart-surviving pending-package registry; acknowledgements; `eimTransactionId` plumbing (now load-bearing — it is the *only* download correlation key the eIM controls); dispatch determinism | Card stops re-delivering after acks; replay/gap EPRs discarded-but-acked; SGP.33-3 behaviour suite green |
| **M5** | Full catalogue + operator channel | PSMO/eCO/eDR v1.2 completion incl. the truncated CI PK Identifier rule; operator DER API + `eimopctl`; event bus, emit points, trace table, long-poll; the single DER-first storage migration; JSON REST default-off | Every order kind creatable over pure DER; live events and per-order trace in a terminal against the real card |
| **M6** | Direct download | `ProfileDownloadTriggerRequest` with `eimTransactionId`; `ProfileDownloadTriggerResult` (**the blocking defect today** — it throws → HTTP 500 → order aborted); per-facility download timeout; ES9+ notification forwarding conformance (User-Agent, no requestHeader) | A staged activation code typed into the UI installs a profile on the real card, and the result is reported and interpreted |
| **M7** | Live demo UI + desktop | JS TLV/builders/interpreter with golden parity; order page with live DER preview; live orders + protocol timeline; device pages on raw DER; bridge status + rig controls; desktop app + one-command demo launcher | Browser **and** desktop show an order walking created → queued → delivered → result → acknowledged, live, fully annotated |
| **M8** | Custom orders + security-on | CustomIpaService via the bridge (`.asn`-verbatim, per-direction arm tables, lenient decode of the one inconsistent result tag); EPR signature verification ON; chain hardening | BF7F orders round-trip (`isIpaeActive`, `getIpaeAppletVersion`); verification enabled against the real card |
| **M9** | Demo parity + conformance record | Demo capture tool and simulator with real interpretation trees; text/plain 501 stubs; conformance + traceability docs; consolidated config reference; `examples.md`/`database.md` refresh | Offline demo with full parity; no-JSON audit green; deviations documented |

**Effort:** ~70–92 focused engineer-days ≈ 14–18 engineer-weeks (down from 86–114 — indirect
download, compact restore and the second-card work are gone). Two developers ≈ **8–11
calendar weeks**; single developer ~15–18 weeks. Remaining swing factor: the bearer-relay
agent (±1–2 weeks at M1b) — in-card TLS is confirmed, so the agent must implement the full
CAT/BIP loop unless vendor tooling for it already exists.

## 7. Top risks

| Risk | Impact | Mitigation |
|---|---|---|
| **TLS/cert mismatch at first contact** — wrong curve, or a card that matches CN instead of SAN against an OID-valued CN | high | The anchor question is answered (R3: on-card). M1a generates to profile; M1b's first action is a real-card handshake test; regeneration is cheap (§5) |
| **Card speaks v1.0-hybrid, not strict v1.2** | high | M1b probe first; per-arm `esipa_v10_compat` leniency; per-message live gating at M3 |
| **One card is now the only card** — a provisioning accident or counter desync stops all hardware gating | high | Recovery runbook rehearsed before M1b (and it is cheap now: deleteEim / memory reset). Note SGP.22 §3.5 — a memory reset does **not** reset notification sequence numbers. The simulator keeps development unblocked while the rig is down |
| **Direct download leaves the eIM nearly blind** — it sees only the trigger and the result, so a failed download has little detail | medium | The demo compensates by surfacing the trigger→result timeline, notification arrivals and, where available, the vendor download arms via the bridge (track B, U4.3) |
| Hand-rolled TLV pitfalls (verify over re-encoded bytes, same-tag misdispatch) | high | Verify over received bytes; hostile-input tests; ASan; independent `asn1tools` cross-check |
| `work_bind` overwrites an existing binding | medium | Made non-destructive at M2 (A3.3) — under direct-only a PIR arriving on the same connection would otherwise silently steal the download order's correlation |
