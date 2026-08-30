# SGP.32 v1.2 ASN.1 migration & live demo UI — master plan

**Revision 2** — re-scoped after the operator answered the open prerequisites. See
[§1 Answers](#1-operator-answers-r2) for what changed and why.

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
  SAN `RID:2.999.20` + `DNS:eim.example.com`). The key material lives in a companion ZIP
  that is **not** in the repo — see §5.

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
| M-D11 | Transport model | **SCP81-style host agent** confirmed by the operator. Where TLS terminates (in-card vs in-agent) is an M1 probe — see §5.1 |
| M-D12 | Download mode | **Direct only.** Indirect relay descoped but kept compiling. `indirectProfileDownload [9]` **omitted** from EimConfigurationData (it is a presence flag with no false encoding) |
| M-D13 | ESipa TLS | **Server authentication mandatory; SNI implemented** to SGP.32 §2.6.5's conditional SHALLs (the section makes support a SHOULD; opting in makes its rules binding). ECDSA certificate required |

## 5. Remaining operator actions

Six of six prerequisites are answered. Four things remain, two of which are decisions only
you can make.

### 5.1 Confirm where TLS terminates — and which CA the card trusts

You said TLS is "set up on the eUICC/IPA side" and that you will generate the eIM chain.
Two questions follow, and they change what you generate:

* **Where does the TLS client run?** In classic SCP81 (GlobalPlatform Amendment B) the
  *card* is the HTTP/TLS client and the host agent only provides the bearer. The vendor
  ASN.1 corroborates this: it has **no arm anywhere that moves an HTTP body into or out of
  the card** — the only bulk arms are `customIpaProfileDownload` (inbound BPP) and the
  opaque download-error blob. SGP.32 §2.11.1.1.1's NOTE ("`trustedCertificateTls` is needed
  if the IoT Device uses the IPAe" while "the IPAd MAY ignore this field") only makes sense
  if code inside the eUICC validates the server certificate. **If TLS is in-card, the card
  needs your eIM chain's anchor provisioned in `trustedPublicKeyDataTls`,** and the card —
  not the agent — sends SNI. A0.1's probe O1 settles it in minutes: a `91 XX` status word
  followed by a FETCH yielding OPEN CHANNEL means in-card TLS; a persistent `90 00` with no
  proactive session means the agent terminates TLS.
* **Which CA must the eIM chain to?** SGP.32 §2.7.3 leaves eIM certificate issuance out of
  scope — "this CA MAY be public or private" — so any chain works *provided the card trusts
  it*. If the card already carries a trust anchor, the eIM certificate must chain to that
  one. If it carries the SGP.26 Variant O test CI, the SGP.26 ZIP (below) gives you a
  ready-made pair.

### 5.2 Generate the eIM certificates to the SGP.32 §2.6.4.4 profile

The shipped sample is RSA and cannot work. CERT.EIM.TLS requires:

* `ecPublicKey`, **prime256v1 or brainpoolP256r1** — match the curve your card's CI chain uses;
* `CN = <eimId>` **and** `C = <country>`, both mandatory;
* `keyUsage` critical = `digitalSignature`;
* `subjectAltName` non-critical with **at least one dNSName and exactly one registeredID**;
* authority key identifier present, non-critical.

Pick the eIM FQDN now — it becomes the SAN dNSName, the SNI value the IPA sends, and the
`eim_id`. **If you set `eim_id_type = fqdn`, then `eimFqdn [1]` must be omitted from
EimConfigurationData** (§2.11.1.1.1: "SHALL NOT be provided if eimIdType is eimIdTypeFqdn").
The current `eim_id` is the placeholder `"eIM"`.

### 5.3 Obtain the SGP.26 companion ZIP (optional but high value)

`SGP.26_v3.x-YYYYMMDD_Files.ZIP` carries all certificates, CRLs and keys; the PDF has none.
It would give you a conformant CERT.EIM.TLS/CERT.EIM.ECDSA pair off the shelf and let the
test fixtures be signed with real GSMA test keys instead of generated ones.

### 5.4 Confirm the SM-DP+ TLS posture for the agent

Under direct download the **host agent**, not the eIM, connects to the SM-DP+ — so the
"ES9+ TLS verification off" sign-off (which applies to the eIM's notification-forwarding
client) does not carry over. Confirm which SM-DP+ your staged activation codes point at,
that its FQDN resolves from the agent host, and what CA its TLS certificate chains to.

## 6. Milestone plan

M0 is gone — its content is answered. TLS/SNI moves to the front because it gates the very
first contact. M6 shrinks with indirect dropped. Re-provisioning is now easy, so the former
"risky provisioning" milestone loses its danger and moves earlier.

| # | Name | Content | Demoable outcome |
|---|---|---|---|
| **M1a** | Certificates & TLS bring-up | Choose the eIM FQDN/eimId; generate the §2.6.4.4 ECDSA chain (A6.2); switch the ESipa server to the `SSL_CTX` callback constructor with mandated-suite pinning, TLS 1.2 floor and **SNI** (A6.4); verify with `openssl s_client -servername` restricted to the mandated suites | The eIM presents a conformant, SNI-selected ECDSA certificate; the handshake a real IPA would attempt succeeds from a test client |
| **M1b** | Ground truth on the card | Bridge bring-up (A6.1) incl. ES10b mode; probe O1 to settle where TLS terminates; re-provision the card to this eIM (A0.2); golden captures at the ESipa choke point; dialect + capability matrix; notification-mode probe (§3.7 2a vs 2b); live-smoke gate script | Card polls this eIM over TLS and completes card-init + one PSMO; the dialect, capabilities and transport model are recorded facts |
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
calendar weeks**; single developer ~15–18 weeks. Remaining swing factor: the bridge (±1 week
at M1b), and a larger one if probe O1 returns in-card TLS with no existing vendor bearer
tooling.

## 7. Top risks

| Risk | Impact | Mitigation |
|---|---|---|
| **TLS/cert misconfiguration blocks first contact** — RSA sample cert vs mandated ECDHE-ECDSA; wrong curve; chain the card does not trust | high | M1a happens *before* any card contact: conformant ECDSA chain + `openssl s_client` verification with `-servername` and restricted ciphersuites. §5.1's anchor question answered first |
| **Card speaks v1.0-hybrid, not strict v1.2** | high | M1b probe first; per-arm `esipa_v10_compat` leniency; per-message live gating at M3 |
| **One card is now the only card** — a provisioning accident or counter desync stops all hardware gating | high | Recovery runbook rehearsed before M1b (and it is cheap now: deleteEim / memory reset). Note SGP.22 §3.5 — a memory reset does **not** reset notification sequence numbers. The simulator keeps development unblocked while the rig is down |
| **No vendor arm moves HTTP bodies in/out of the card** — the host-agent model has an unexplained gap | high | Probe O1 at M1b settles in-card vs host TLS; if in-card, the bearer is the vendor's own SCP81/BIP mechanism and the agent's job shrinks to relaying bytes (§5.1) |
| **Direct download leaves the eIM nearly blind** — it sees only the trigger and the result, so a failed download has little detail | medium | The demo compensates by surfacing the trigger→result timeline, notification arrivals and, where available, the vendor download arms via the bridge (track B, U4.3) |
| Hand-rolled TLV pitfalls (verify over re-encoded bytes, same-tag misdispatch) | high | Verify over received bytes; hostile-input tests; ASan; independent `asn1tools` cross-check |
| `work_bind` overwrites an existing binding | medium | Made non-destructive at M2 (A3.3) — under direct-only a PIR arriving on the same connection would otherwise silently steal the download order's correlation |
