# Track C — Validation, test strategy, PC/SC rig, milestones and risks

Scope: how tracks A and B prove themselves — unit-test evolution in `tests/`, round-trip
verification against the official v1.2 ASN.1 module, a card-free IPAe simulator for CI,
the SGP.33-3 conformance mapping, the real-hardware demo loop on the PC/SC rig, and the
risk register. Sizing: **S** < 0.5 day, **M** = 1–3 days, **L** > 3 days.

Baseline facts (verified):
- 6 ctest binaries exist (test_tlv, test_utils, test_rest_utils, test_asn1_interp,
  test_crypto, test_eim with in-process servers + mock SM-DP+). No framework, no CI
  config in the repo.
- Zero coverage today for: web-UI JS, demo mode, eco/edr/euicc/ipaconfig over HTTP,
  timeouts, acknowledgements, v1.2 framing, fault paths.
- SGP.33-3 v1.2 targets the eIM as IUT but is mostly FFS; its only executable ESipa
  behaviour test presumes the **JSON** binding — no executable ASN.1-binding coverage
  exists in GSMA test specs today.
- SGP.22 v2.x, SGP.23 v1.15 and SGP.26 v3.0.2 artifacts are **not** in the repo
  (operator action, master plan §5.6).

---

## V1 — Test infrastructure: fixtures, simulator, mocks, CI

### V1.1 Golden fixture corpus + capture/replay conventions — M
- `tests/fixtures/` with three families + `tests/fixtures/README.md`:
  1. **Live captures** (from A0.1, taken at the eIM's ESipa choke point): per message one
     `.der` + a metadata sidecar (direction, timestamp, HTTP headers, source).
  2. **Spec-derived vectors**: SGP.33-3 Annex D constants transposed from value notation
     to DER (`ENABLE_PROFILE1`, `R_EPR_EPR_OK`, `R_EPR_EPR_OK_NOTIF_EN1`,
     `R_EPR_EPR_ERR_EID`, `PENDING_NOTIF_EN1`, `EIM_ACK_EN1`, …) re-signed with generated
     test keys (SGP.26 private keys are not in-repo).
  3. **Synthetic edge vectors**: v1.0-framed twins of every re-framed message (for the A2
     per-arm dialect tests), BER non-minimal-length variants, unknown-trailing-tag
     variants (EXTENSIBILITY), hostile-length TLVs, and the deliberately ambiguous
     `81 01 xx` vs `81 03 xxxxxx` GetEimPackageRequest case.
- **Replay canonicalization rule:** captures contain nondeterministic fields (random
  eimTransactionId, counterValue, seqNumber, signatures) — replay assertions compare
  **interpretation trees with volatile fields masked**, raw-byte equality only for fully
  deterministic messages (e.g. `BF4F 02 01 01`, `BF50 30 00`).

### V1.2 IPAe simulator: virtual eUICC + ESipa ASN.1 client — L
- New `tests/ipae_sim.hpp/.cpp` (linked into test binaries, not shipped):
  1. **VirtualEuicc**: EID, generated test chain CI→EUM→eUICC (prime256v1 and
     brainpoolP256r1 variants; root injected via `root_ci_certs` config — hermetic),
     counterValue store per eimId, shared notification/EPR seqNumber counter, profile
     table, pending-EPR/notification store, eIM Configuration Data incl.
     associationToken. Consumes an `EuiccPackageRequest` DER, verifies the eIM signature
     over `DER(euiccPackageSigned)||'84'-token` (the KAT counterpart that catches
     sign/verify asymmetry), executes psmoList/ecoList per the SGP.32 semantics
     (sequential-until-error, ≤1 enable/disable, listProfileInfo-after-state-change →
     `profileChangeOngoing(11)`), emits a signed `EuiccPackageResult` with next
     seqNumber, honors ack processing (deletes stored items on acked seq).
  2. **IpaeClient**: drives the retrieval loop over real HTTP against the in-process
     ESipa server; also the download legs (BF39/BF3B/BF3A/BF41) against the mock SM-DP+.
     Configurable headers (User-Agent `gsma-rsp-ipae`, X-Admin-Protocol variants).
  3. **Fault-injection knobs**: wrong EPR signature; replayed seq; seq gap; wrong
     counterValue; `ecallActive(104)`; `processingTerminated`; unknown EuiccResultData
     arm; **framing dialect selector v1.0/v1.2** (drives the A2 compat tests);
     **rollback second-EPR emission** (same counter/eimTransactionId, seq+1, appended
     `rollbackResult` — pins A3.1); notifyStateChange with/without stateChangeCause
     (pins the A2.1 conditional); compact* emission (pins A5.6 graceful degrade); BER
     non-minimal lengths inside results (pins verify-over-received-bytes); unknown
     trailing TLVs; mid-procedure reconnect (pid change → eimTransactionId pickup);
     oversized bodies.
  4. **Capability profile**: configurable IpaCapabilities bits covering the A5.5 gating
     matrix.
- **Why:** no card in CI; all ESep and ESipa SGP.33-3 cases are FFS, so this simulator IS
  the executable coverage of SGP.32 §2.11.x/3.3.x/5.13.x/5.14.x, substituting for
  S_eUICC/S_IPA of the SGP.33-3 test environment.
- Build incrementally: retrieval loop at M2, download legs at M6.

### V1.3 Mock SM-DP+ extraction + ES9+ fault matrix — M
- Extract the inline mock of `tests/test_eim.cpp:358-450` into `tests/mock_smdp.*`:
  scripted per-function responses plus faults (`functionExecutionStatus=Failed` with
  configurable subject/reason/message — feeds A5.4 mapping tests; malformed JSON; 200 vs
  204 on handleNotification; TLS on/off; wrong transactionId; slow responses). Add a
  **notification-receiver assertion API** (which handleNotification bodies arrived at
  which base_url) for the SGP.33-3 routing checkpoints. Until SGP.23 v1.15 is obtained,
  the SGP.33-3 summaries provide the priority error matrix (9 InitiateAuthentication,
  18 AuthenticateClient, 7 GetBoundProfilePackage, 9 HandleNotification sequences).

### V1.4 CI wiring + the two-lane gate model — M
- **Lane 1 (every commit, hermetic):** `.github/workflows/ci.yml` — Linux build
  (RelWithDebInfo + Debug/ASan+UBSan), `ctest --output-on-failure`, node JS tests when
  present, the asn1tools cross-check when Python available. No card, no network beyond
  localhost.
- **Lane 2 (nightly/manual, hardware):** `contrib/live_smoke.sh` on the rig — a
  per-milestone gate, never a commit gate; results recorded in the milestone PR. The
  script grows with the milestones and is **ported to `eimopctl` at M5**.
- **Gates:** G0 build+ctest; G1 simulator suite; G2 live smoke on the rig; G3 C++/JS
  interpreter golden parity; G4 no-JSON audit; G5 asn1tools cross-check.

---

## V2 — Unit-test updates in `tests/*.cpp`

Each item lands **in the same commit** as the production change it verifies.

### V2.1 test_tlv.cpp — codec hardening (with A1.4) — S/M
- Hostile 8-byte length near SIZE_MAX; length-of-length > sizeof(size_t); HTTP-layer
  body-size rejection (not in `Tlv::parse` — the BPP passthrough must keep working, with
  a test proving a large BPP still parses); nesting-depth cap; BER non-minimal round-trip
  documenting the re-encode difference; multi-byte tag boundaries (0xBF65, 0x9F7B,
  0x5F37); primitive 0x88 vs constructed 0xA8 ipaCapabilities cases.

### V2.2 test_rest_utils.cpp — builder library v1.2 completion (with A4) — M/L
- `setDefaultDpAddress` encode + result decode; `configureImmediateEnable` rename;
  package ordering-constraint validation (→`badPsmo`); **table-driven result-enum test**
  over the complete Annex C catalogue + the open-integer rule (unknown → `unknown(<n>)`,
  never a throw); edr v1.2 criteria combinations; `EimIdInfo.eimIdType` 0x82/0x84
  fallback; eCO field rules (→`badEco`). No JSON-dialect compatibility tests — the
  builder library's inputs are the structured create-time parameters (A4 note).

### V2.3 test_asn1_interp.cpp — v1.2 framing fixtures, both directions (with A2/U5) — M/L
- One fixture per re-framed message in **both** dialects, modeled on the corrected A2.3
  dispatch (untagged CHOICE directly under BF50; optional leading 5A; the `30` arm's
  second-child disambiguation; the bare-INTEGER v1.0 error arm), HandleNotificationEsipa
  wrappers, GetEimPackageRequest stateChangeCause cases, IpaEuiccData v1.2 layout, plus
  the `EsipaMessageFromEimToIpa` direction. Goldens serialized to
  `tests/fixtures/goldens/` for the JS parity gate (G3).

### V2.4 test_crypto.cpp — signing KATs and chain checks (with A6.4/6.5) — M
- KAT from the Annex D `ENABLE_PROFILE1` shape with a committed test key; **zero-token
  case asserting the literal suffix `84 01 00`**; EPR verification over received bytes
  (BER-non-minimal fixture must verify after A1.4 and fail before it — regression pin);
  chain validation (expired, basicConstraints/keyUsage, brainpool + NIST + mixed-curve
  pinning); EimConfigurationData round-trip for the A6.3 fields.

### V2.5 test_eim scenario suite on the simulator — L (spread M3–M6)
- v1.2 framing e2e for card-init, enable+rollback, eCO listEim, edr v1.2, ipaconfig;
  ack semantics (BF53 seq order; replayed-seq discarded-but-acked; gap discarded;
  HandleNotificationEsipa never acked, 204-empty with the 200 config fallback);
  **rollback second-EPR** end-to-end (order outcome annotated, event emitted); EID error
  paths (4/3/2 + `eidNotFound` EPR error); recovery (mid-procedure reconnect →
  eimTransactionId pickup; **eIM restart → late EPR still matched via the pending-package
  registry**); timeout paths (stuck/noshow/expired via shrunk config); download flow v1.2
  (three supported trigger kinds + contactSmds rejected at create; omitted smdpAddress;
  mismatch errors 50/51/52; ProfileDownloadTriggerResult both arms **with an assertion
  that no ES9+ call is issued from the BF54 path**; CC-flagged AC rejected at create;
  ES9+ fault matrix → mapped enums); header/HTTP conformance; compact degrade (never
  HTTP 500); multi-order dispatch order (A3.4 ORDER BY).

### V2.6 New suites: operator channel, web UI, no-JSON audit — M
- `tests/test_op_server.cpp` (DER API flows, 415/400/401, long-poll latency, ring-gap
  resync, trace content); `webui/test/*.test.js` (tlv.js, builders vs golden DER, JS
  interp vs C++ goldens = G3, demo-sim lifecycle); **no-JSON audit** (G4): capture all
  operator + ESipa traffic of a full PSMO + download run and assert no
  `application/json` and no JSON bodies anywhere except the mock-SM-DP+ leg.

---

## V3 — Round-trip verification against the official v1.2 module — M/L
- `contrib/asn1_crosscheck.py` (Python + `asn1tools`, dev-only): compiles the cleaned
  reference modules (A1.2) and runs two directions:
  - **our-encode → module-decode:** every DER emitted by our builders (dumped by a
    `tests/dump_vectors` helper) must decode under the compiled module and re-encode
    byte-identically (DER canonicality);
  - **module-encode → our-decode:** value-notation vectors (incl. OPTIONAL permutations
    and extension tails) DER-encoded by asn1tools, fed through our handlers (via the
    simulator) and `asn1_interp` — no errors, no mislabeled fields.
- Registered as a ctest that SKIPs without python3/asn1tools; runs in CI lane 1. Doubles
  as A1.2's module-cleanliness check. Caveat recorded: asn1tools is not authoritative for
  EXTENSIBILITY IMPLIED semantics/open types — disagreements triaged against Annex C
  text; the Annex D BF64/BF5F erratum pinned by explicit vectors.
- **Why:** the only independent oracle for ~25 hand-made wire changes; catches exactly
  the class of bug (wrong tag, wrong nesting, DEFAULT-on-the-wire) that fixtures made by
  the same hands cannot. Gate **G5**; a seeded mutation must be caught.

---

## V4 — SGP.33-3 v1.2 mapping

### V4.1 Declaration matrix (first — scopes everything) — S
Recorded in `doc/conformance.md`: O_S_TRID **Yes** (eimTransactionId in every package,
A3.3); O_S_PKG_RETRIEVAL **Yes** (retrieval is the only mode); O_S_ESIPA_HTTPS **Yes**;
IUT_RSP_VERSION "2.1.0"; IUT_EIM_ADDRESS = new `eim_fqdn`; IUT_EIM_ID = `eim_id`;
IUT_TLS_VERSION 1.2 with the mandated ECDHE-ECDSA suites — **verified at M1** against the
actual server cert/key type (A6.2), not deferred.

### V4.2 Coverage map — S
| SGP.33-3 area | Spec status | Strategy |
|---|---|---|
| ESep PSMO/eCO (4.2.1–9) | FFS | Substitute: simulator scenarios (V2.5) written against the referenced SGP.32 clauses; real-card lane-2 runs substitute for S_eUICC |
| ES9+' (4.2.10–15) | executable via SGP.23 | Approximate now (V1.3 fault matrix from the SGP.33-3 summaries), verbatim later when SGP.23/SGP.26 arrive |
| ES11' (4.2.16–18) | executable via SGP.23 | **N/I — SM-DS descoped (D8)**; `contactSmds` rejected at create; recorded in conformance.md |
| ESipa (4.2.19–29) | FFS | Substitute: V2.5 is the de-facto coverage (tracked risk R14) |
| 5.x TC_eIM_ProfileEnable_TLS_eIM_Pkg_Retrieval | executable, JSON binding | **Transpose (V4.3)** onto the ASN.1 binding |
| Annex D fixtures | value notation | Transposed to DER (V1.1) |
| Annex G.1 package-preparation capability | requirement | Satisfied by the operator API + `eimopctl` |

### V4.3 The transposed behaviour test — `tests/test_pkg_retrieval.cpp` — M
Port the five sequences 1:1 onto the ASN.1 binding via the simulator: (1) enable via
ProvideEimPackageResult with field-set assertions on the EuiccPackageRequest and
**ack values matching request seq order**, ES9+' HandleNotification routed to
#TEST_DP_ADDRESS1; (2) enable via HandleNotificationEsipa, HTTP **204 empty**;
(3)/(4) enable-with-implicit-disable variants — 3 acked seqs, notifications to two
different SM-DP+ addresses in any order; (5) unknown-EID EPR →
`provideEimPackageResultError: eidNotFound`. Each sequence runs with and without
eimTransactionId (O_S_TRID branches). Green vs simulator from M4; executed manually on
the rig in lane 2.

### V4.4 Conformance caveat — S
Formal SGP.33-3 execution as written requires the ESipa JSON binding. Position:
operator-required binding and GSMA conformance are two distinct validation targets — we
fully serve the first and keep the second recoverable (501 stubs + the transposed suite).
Same record as A8.2.

### V4.5 Traceability matrix — S, continuous
`doc/test-traceability.md`: SGP.32 v1.2 clause / SGP.33-3 TC id (incl. FFS ids) / our
test name(s) + fixture(s); updated per milestone. The auditable answer to "how do you
know v1.2 is done".

---

## V5 — Real-hardware demo loop (PC/SC rig)

### V5.1 The moving parts, made explicit
The IPAe lives **inside** the eUICC; a card in a PC/SC reader has no clock and no
network. Someone must play the "IoT device":

```
[eUICC in PC/SC reader]          [host bridge process]             [eIM]              [SM-DP+]
 ISD-R + IPAe (+ vendor           contrib/ipae_bridge.py            onomondo_eim       real or
 IPAeService applet;              (A6.1)                            ESipa HTTPS :8000  mock
 eIM cfg data incl.        APDU   - reset / TERMINAL PROFILE   TCP  op API     :8080
 trustedPublicKeyDataTls) <-----> - SELECT ISD-R ('E1' FCI)   <--->                 <--JSON-->
                                  - IpaeActivationRequest BF42
                                  - ES10b mode: BF55/BF57/BF64
                                  - CAT loop: STATUS, FETCH,
                                    TERMINAL RESPONSE, ENVELOPE
                                  - BIP: OPEN/SEND/RECEIVE/CLOSE
                                    CHANNEL <-> host TCP socket
                                  - local control endpoint
                                    (trigger/status, for the UI)
```

- **What triggers a poll:** the IPAe's own polling logic, governed by the vendor
  `pollingConfig` (power-on count, regular period, MCC/MNC change, STK/APDU trigger). On
  the rig: **card reset** (pollingAfterPowerOn), elapsed timer events (regular period),
  changed PROVIDE LOCAL INFORMATION responses (fake MCC change = "simulate roaming"),
  REFRESH. These are exactly the backends of the UI's rig-control buttons (U4.5), served
  by the bridge's control endpoint.
- **Demo latency engineering:** "live states" is meaningless if the card polls every N
  hours — an M1 bring-up step sets a demo-appropriate `regularPollingPeriod` (and
  power-on counts) via the `ipaconfig` facility, and `doc/demo-rig.md` documents the
  expected order→execution latency (bounded by the poll trigger, not eIM processing).
- **Transport models (ground-truth question GT-1, answered at M1):**
  - **(A) in-card TLS over BIP:** the IPAe runs the TLS client inside the card (this is
    why `trustedPublicKeyDataTls` exists for IPAe + eimRetrieveHttps); the bridge
    shuttles opaque bytes. The eIM sees a normal TLS client — which is why the golden
    captures are taken at the eIM, and why the M1 TLS suite/cert check (A6.2) can
    hard-block the very first contact.
  - **(B) SCP81-like host agent:** a host process terminates HTTP(S) and exchanges
    bodies with the card via the vendor IPAeService applet (the CustomIpaService
    content-type arms strongly suggest this). If (B): call
    `setOutgoingDataContentType(contentTypeASN1)` once at bring-up — a provisioning
    checklist item, verified at runtime by the eIM's User-Agent/content-type logs.
- **IPAe deactivation:** activation is BF42; deactivation rules (§3.8.4 — e.g. an IPAd
  Terminal Capability appearing) are documented in the rig doc for recovery scenarios.

### V5.2 Rig bring-up checklist + demo loop script — M
`doc/demo-rig.md` + `contrib/live_smoke.sh` steps:
1. Reader present (`pcsc_scan`), card ATR recorded.
2. **TLS pre-check:** ESipa server cert is ECDSA P-256; `openssl s_client` offering only
   the mandated ECDHE-ECDSA suites completes a handshake (A6.2).
3. SELECT ISD-R → record `E1` FCI bits; confirm ES10b is reachable from the host.
4. IPAe activation (BF42) if not active.
5. **eIM association check (takeover-aware):** read the card's eIM Configuration Data via
   the bridge's BF55 command. If associated with the incumbent eIM → execute the A0.2
   takeover decision (reuse credentials, or old-eIM-signed deleteEim / BF64 memory reset,
   then AddInitialEim with this eIM's hex from `GET /`). Never assume a virgin card.
6. Content binding check: first request logged with `User-Agent: gsma-rsp-ipae` and
   `Content-Type: application/x-gsma-rsp-asn1` (model (B): set the content type first).
7. Set the demo `pollingConfig` cadence (V5.1) and record expected latency.
8. Demo loop: create order (`eimopctl`/UI) → trigger poll (control endpoint) → watch
   live events → `done` with ok outcome.
9. Teardown capture: counterValue, expected seqNumber, association state — appended to
   the rig log so counter drift across sessions is visible.
- **Acceptance:** a person who is not the author runs the demo loop from the doc in
  <15 min on a prepared rig.

### V5.3 Recovery runbook (protects the cards) — S text + procurement lead time
In `doc/demo-rig.md`: (a) back up the current AddInitialEimRequest hex + eIM key pair
before any provisioning change; (b) recovery ladder: signed `updateEim` → signed
`deleteEim` + re-AddInitialEim (`lastEimDeleted` re-opens AddInitialEim) →
`EuiccMemoryReset(resetEimConfigData)` via the bridge's BF64 → vendor escalation — each
rung mapped to a concrete bridge command; (c) counter desync: `euicc` facility manual
counterValue override after reading the card's stored value; (d) the incumbent-eIM
takeover alternatives (A0.2); (e) **procure ≥2 identical test eUICCs** before the M8
provisioning changes — raise at M1, lead time applies.

---

## Combined milestone table

See the master plan §4 for the authoritative M0–M9 table (content, demoable outcomes).
Gate mapping: every milestone requires G0+G2; G1 from M2; G5 from M2 (bootstrap) / M3
(full); G3 from M3 (bootstrap) / M7 (full); G4 from M9. Storage-migration ownership is
resolved: **the one DER-first migration lands at M5** (U1.3 = A8.1 Tier 2); M9 carries
only the leftovers (text/plain stubs, outcome regeneration, conformance docs).

**Effort:** 86–114 focused engineer-days ≈ 17–23 engineer-weeks; two developers
(core vs UI/tooling, parallel from M3, except the U3.1/U5 lock-step commits) ≈ 10–13
calendar weeks; single developer ~18–22 weeks. Swing factors: bridge availability
(±1 week, M1), minimizeEsipaBytes (±2 weeks, M6).

---

## Risk register

| # | Risk | L | I | Mitigation / trigger |
|---|---|---|---|---|
| R1 | Vendor IPAe speaks v1.0-hybrid, not strict v1.2 — cutover breaks the only real client | M | H | M1 probe first; per-arm `esipa_v10_compat` leniency with twin fixtures; per-message live gating at M3. Trigger: captures decode as v1.0 shapes |
| R2 | Transport model unknown (GT-1) — wrong assumption invalidates the bridge + TLS-pinning plan | M | H | M1 pins it empirically; both models documented with distinct bring-up paths; `trustedPublicKeyDataTls` provisioning deferred to M8. Trigger: no TLS ClientHello in bridge traffic |
| R3 | Card associated with the incumbent eIM — every signed package fails until takeover | H | H | M0 credential action + A0.2 takeover step + V5.2 step 5; recovery ladder incl. old-eIM deleteEim. Trigger: signature/counter errors on the first signed package |
| R4 | TLS handshake failure at first contact (RSA sample cert vs mandated ECDHE-ECDSA suites) | M | H | A6.2 cert-type + s_client check in the M1 checklist; ECDSA P-256 certs generated before provisioning. Trigger: silent connection drop at first poll |
| R5 | CustomIpaService unknowns: no defined eIM transport; two suspect tag derivations; magicOk semantics | H | M | Written applet confirmation gates the ESipa path; bridge-APDU fallback keeps the demo; loopback stub tests keep code exercised. Trigger: vendor reply or first live BF7F attempt |
| R6 | Hand-rolled TLV pitfalls: verify-over-re-encoded-bytes, overflow edge, same-tag CHOICE misdispatch | M | H | A1.4 + V2.1 hostile inputs + ASan lane; V3 cross-check (G5); same-tag disambiguation pinned in V2.3. Trigger: `euiccSignatureInvalid` from a card whose chain verifies |
| R7 | Cert/curve mismatches: card chain may not reach configured roots; brainpool vs NIST; `consumer_euicc=true` masks it all until M8 | M | H | M1 capture includes A5/A6 certs → offline chain check immediately; V2.4 covers both curves + mixed chains; manual pubkey override as fallback. Trigger: offline `openssl verify` failure |
| R8 | Signature-input regressions (v1.1 change; zero-token `84 01 00`; DB seeds token=1) | M | H | V2.4 KATs pin both token cases; A6.5 "unconfigured" token state; simulator independently verifies our signatures. Trigger: KAT red or card rejects packages |
| R9 | Counter/seq desync: counter ticks at build; shared seq space; wrong acks → infinite re-delivery or premature deletion; rollback second-EPR mishandled as replay | M | M | A3.1 counter-in-work-item + registry + rollback rule; replay/gap/rollback tests (M4); rig log records counter/seq at teardown. Trigger: counterValueMismatch/replay outcomes, or re-delivery after ack |
| R10 | Spec ambiguities: 204 vs 200 (SGP.22 not in repo); §5.14.3 metadata wording; Annex D BF5F/BF64 duplicate; ES9+ errorResponse FFS | H | L–M | 204 with config fallback, live-gated; procedure text preferred, noted in conformance.md; Annex C tags only, pinned by V3 vectors. Trigger: card/bridge errors on 204 |
| R11 | Dual-binding SHALL deviation (ASN.1-only ESipa) | certain | L | Documented deviation + transposed suite (V4.3/V4.4); JSON binding recoverable behind the 501 stubs. Trigger: future certification/interop request |
| R12 | minimizeEsipaBytes surprise → unplanned L-sized compact-restore | L–M | H | Answered at M1 (A8 capability via the corrected tagList); graceful degrade ships at M2 regardless; +2 weeks budgeted at M6. Trigger: capability capture |
| R13 | Test-oracle drift across four hand-maintained schema consumers | M | M | U3.1 single-source generation + G3 parity; V3 cross-check (G5); lock-step-commit rule in review checklist. Trigger: G3/G5 red |
| R14 | Single-card rig fragility: provisioning/counter accidents brick the association; lane 2 is a single point of failure | M | H | V5.3 runbook rehearsed before M8; backups; **≥2 cards by M6**; simulator keeps development unblocked. Trigger: any failed provisioning step |
| R15 | Missing GSMA artifacts (SGP.22/SGP.23/SGP.26) | H | M | V1.3 approximates the ES9+ matrix; fixtures re-signed with generated chains; M0 action to obtain the documents. Trigger: known gap |
| R16 | Future SGP.33-3 releases define the FFS cases differently | M | L–M | V4.5 traceability matrix makes the delta review mechanical; open-integer enums + EXTENSIBILITY-tolerant decoding minimize rework. Trigger: GSMA publication |
| R17 | Long-poll/timer flakiness in CI | M | L | Deterministic event injection; shrunk config timers; generous CI multipliers; retry-once only for the two latency tests. Trigger: intermittent lane-1 failures |
| R18 | Demo liveness depends on the card's polling cadence | M | M | V5.1 latency engineering (demo pollingConfig at M1) + U4.5 trigger buttons via the bridge control endpoint. Trigger: multi-minute order latency in rehearsal |
| R19 | Dev/prod config drift as ~12 new keys land (verification-off defaults leaking into the demo) | M | M | Consolidated config reference + coherent `eim.json` vs `eim.dev.json` (U8); CI runs both profiles; startup warnings for consumer_euicc=true / sample certs (A6.4). Trigger: startup warnings in rig logs |

## Open decisions (this track)

| # | Decision | Recommendation |
|---|---|---|
| V-D1 | TLV fuzzing scope | libFuzzer target (`tests/fuzz_tlv.cpp`, `-DEIM_FUZZ=ON`) at M2, run ad hoc; the V2.1 hostile corpus is the accepted minimum |
| V-D2 | Obtain SGP.22/SGP.23/SGP.26 | Yes — M0 operator action; until then the approximated matrix is marked "approximate" in the traceability matrix |
| V-D3 | Python/asn1tools as dev/CI dependency | Accept (dev-only, ctest SKIPs when absent) |
| V-D4 | Replay assertion style | Masked interpretation-tree equality; raw-byte only for deterministic messages |
| V-D5 | Hardware-lane cadence | Nightly if the rig can be dedicated, else per-milestone-cut + per-M3-commit; owner = whoever holds the reader; never a commit gate |
| V-D6 | Card procurement | Order a 2nd (ideally 3rd) identical test eUICC at M0/M1 — the cheapest insurance in the plan |
