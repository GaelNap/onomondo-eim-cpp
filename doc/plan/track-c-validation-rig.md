# Track C — Validation, PC/SC rig, milestones and risks

**Revision 2.** Scope: how tracks A and B prove themselves — unit-test evolution, round-trip
verification against the official v1.2 module, a card-free IPAe simulator for CI, the
SGP.33-3 mapping, the real-hardware demo loop, the combined milestone plan and the risk
register. Sizing: **S** < 0.5 day, **M** = 1–3 days, **L** > 3 days.

Baseline: 6 ctest binaries exist; no CI config in the repo; zero coverage for web-UI JS, demo
mode, eco/edr/euicc/ipaconfig over HTTP, timeouts, acknowledgements, v1.2 framing or fault
paths. SGP.33-3 v1.2 targets the eIM as IUT but is mostly FFS.

**R2 re-scope:** the mock SM-DP+ shrinks to the notification leg; TLS/SNI verification moves
to the front of the rig checklist; with **one card**, the recovery runbook becomes the sole
hardware protection — cheap, because re-provisioning is easy.

**R3:** the **SGP.26 v1.5 companion ZIP** is now committed (`doc/SGP.26_v1.5-2026_files.zip`,
plus the v1.5 PDF): full CI→EUM→eUICC and SM-DP+ test chains **with private keys** on both
curves, and *Invalid Test Cases* trees (invalid curve / signature / expired / EKU / keyUsage /
missing critical extension). The test CI certificates match the
`config/sgp26_test_root_ci_cert_*.crt` files already listed in `root_ci_certs`, so
ZIP-derived chains verify against the shipped trust store with no injection. No eIM
certificates (v3.x-only) — moot, the operator issues the eIM chain. In-card TLS is confirmed,
so the rig checklist's probe steps become confirmations.

---

## V1 — Test infrastructure

### V1.1 Golden fixture corpus — M
- `tests/fixtures/` with three families and a conventions README:
  1. **Live captures** (from A0.1, taken at the ESipa choke point): per message a `.der` plus
     a metadata sidecar.
  2. **Spec-derived vectors**: SGP.33-3 Annex D constants transposed to DER, **signed with
     the real SGP.26 v1.5 test keys from the committed ZIP** (SK_CI/SK_EUM/SK_EUICC, both
     curves) — chains verify against the `sgp26_test_root_ci_cert_*.crt` already in
     `root_ci_certs`, hermetically and with zero config injection. A small extraction step
     (cmake or a fixture-loader) pulls the needed files from
     `doc/SGP.26_v1.5-2026_files.zip` at test time; the 455 files are not committed
     individually. The v3.x eIM-certificate profiles (SGP.26 v3.0.2 §3.6) remain
     reference-only — no v3.x keys, and none needed.
  3. **Synthetic edge vectors**: v1.0-framed twins of every re-framed message, BER
     non-minimal lengths, unknown trailing tags, hostile lengths, the ambiguous
     `81 01 xx` vs `81 03 xxxxxx` GetEimPackageRequest case, and a **`BF3D { BF50 { BF54 … } }`
     byte-prefix fixture** pinning A2.5's two-level model.
- **Replay rule:** captures contain nondeterministic fields (eimTransactionId, counterValue,
  seqNumber, signatures) — assert on **interpretation trees with volatile fields masked**;
  raw-byte equality only for deterministic messages (`BF4F 02 01 01`, `BF50 30 00`).

### V1.2 IPAe simulator — L *(reduced in R2)*
- `tests/ipae_sim.*`: a **VirtualEuicc** (CI→EUM→eUICC chains from the **SGP.26 v1.5 ZIP**,
  both curves — real GSMA test material, verifying against the shipped trust store; generated
  chains remain a fallback for cases the ZIP lacks; counterValue store; shared
  notification/EPR seqNumber counter; profile table; eIM configuration data) that verifies the
  eIM's signature over `DER(euiccPackageSigned)||'84'-token`, executes psmoList/ecoList per
  SGP.32 semantics, emits signed EuiccPackageResults and honours acks; and an **IpaeClient**
  driving the retrieval loop over real HTTP against the in-process ESipa server.
- **Direct-download mode** replaces the indirect session legs: the client answers a BF54
  trigger by returning a BF54 result over **both** delivery paths (BF50 and
  `BF3D { BF50 { … } }`) so A2.5 and A5.2 are covered.
- **Fault knobs:** wrong EPR signature; replayed seq; seq gap; wrong counterValue;
  `ecallActive(104)`; `processingTerminated`; **rollback second-EPR** (same
  counter/eimTransactionId, seq+1, appended `rollbackResult`); notifyStateChange with and
  without stateChangeCause; framing dialect selector v1.0/v1.2; compact emission (asserting
  the graceful degrade, never HTTP 500); BER non-minimal lengths; unknown trailing TLVs;
  mid-procedure reconnect; **a keep-alive re-poll while an order is outstanding** (pins
  A3.5's `work_fetch` fix for both a download and a PSMO); **a PIR delivered as a
  pendingNotification on a connection already bound to a download** (pins A3.3's `work_bind`
  fix); oversized bodies.
- **Capability profiles** covering A4.4's truncated CI PK Identifier gate and A5.5.
- Dropped with indirect: the AuthenticateClient/GetBoundProfilePackage/CancelSession legs and
  the compact-restore vectors.

### V1.3 Mock SM-DP+ — S *(shrunk in R2)*
- Extract the inline mock into `tests/mock_smdp.*`, scoped to what direct-only leaves: the
  **ES9+ HandleNotification** leg. Assertions: the request body is exactly
  `{"pendingNotification": "<base64 DER>"}` with **no `header` member** (SGP.22 §6.5.1.1 —
  pins A5.7's SHALL fix), a `User-Agent` is present (§6.2), the response is 204 with an empty
  body, and a notification-receiver API records which bodies arrived at which base_url so the
  SGP.33-3 routing checkpoints (enable → address 1, disable → address 2, any order) can be
  asserted. Fault scripts: non-2xx, malformed body, TLS on/off, slow response (exercising the
  timeout that A5.8 notes sits inside the ESipa response path).
- Dropped: the 9+18+7 InitiateAuthentication/AuthenticateClient/GetBoundProfilePackage error
  matrices — those served the indirect relay.

### V1.4 CI + the two-lane gate model — M
- **Lane 1 (every commit, hermetic):** Linux build (RelWithDebInfo + Debug/ASan+UBSan),
  `ctest`, node JS tests when present, the `asn1tools` cross-check when Python is available.
- **Lane 2 (per-milestone, hardware):** `contrib/live_smoke.sh` on the rig — never a commit
  gate; results recorded in the milestone PR. Ported to `eimopctl` at M5.
- **Gates:** G0 build+ctest · G1 simulator suite · G2 live smoke · G3 C++/JS interpreter
  parity · G4 no-JSON audit · G5 `asn1tools` cross-check · **G6 TLS/SNI handshake checklist**
  (new — §2.6.5 has no GSMA test, so this is its only verification).

---

## V2 — Unit-test updates

Each item lands **in the same commit** as the production change it verifies.

- **V2.1 `test_tlv.cpp`** (with A1.4) — S/M: hostile 8-byte length; length-of-length overflow;
  HTTP-layer body rejection **with a test proving a large BPP still parses** (the cap must not
  live in `Tlv::parse`); nesting-depth cap; BER non-minimal round-trip documenting the
  re-encode difference; multi-byte tag boundaries (`BF65`, `BF7F`, `9F7B`, `5F37`); primitive
  `88` vs constructed `A8`.
- **V2.2 `test_rest_utils.cpp`** (with A4) — M: `setDefaultDpAddress`;
  `configureImmediateEnable`; package ordering constraints → `badPsmo`; a table-driven
  result-enum test over the Annex C catalogue plus the open-integer rule; eDR v1.2 criteria
  **including the capability-gated truncated CI PK Identifier**; `eimIdType` `82`/`84`;
  eCO rules including **`eimFqdn` absent when `eimIdType` is fqdn** (asserting tag `0x81` does
  not appear) and **`indirectProfileDownload` never emitted** (tag `0x89` absent).
- **V2.3 `test_asn1_interp.cpp`** (with A2/U5) — M/L: one fixture per re-framed message in both
  dialects, modeled on A2.3's corrected dispatch; the **two-level** `BF3D { BF50 { … } }`
  case; GetEimPackageRequest stateChangeCause disambiguation; IpaEuiccData v1.2 layout; the
  `EsipaMessageFromEimToIpa` direction. Goldens serialized for the JS parity gate G3.
- **V2.4 `test_crypto.cpp`** (with A6.5/A6.6) — M: the Annex D `ENABLE_PROFILE1` KAT; the
  **zero-token case asserting the literal suffix `84 01 00`**; EPR verification over received
  bytes (a BER-non-minimal fixture must verify after A1.4 and fail before it); chain
  validation using the ZIP's **Invalid Test Cases** trees where they fit (invalid curve /
  signature / expired / EKU / keyUsage / missing critical extension) plus generated cases for
  the rest (basicConstraints, mixed-curve pinning);
  EimConfigurationData round-trip for A6.3's fields **including `trustedPublicKeyDataTls`
  encoded as `A6 { A0 <SPKI> }` / `A6 { A1 <Certificate> }`**.
- **V2.5 scenario suite on the simulator** — L (M3–M6): v1.2 framing e2e; ack semantics (BF53
  order, replay discarded-but-acked, gap discarded, HandleNotificationEsipa never acked and
  answered **204 empty** with the 200 fallback also tested); rollback second-EPR; EID error
  paths; recovery (reconnect, **eIM restart → late result matched via the pending-package
  registry**); timeout paths **including the two A3.5 regressions (download and PSMO)**;
  direct download (both delivery paths for the BF54 result; `profileDownloadError` both
  reasons; `errorResponse` preserved as opaque hex and **not** decoded; **an assertion that no
  ES9+ call is issued from the BF54 path**); notification forwarding conformance (A5.7);
  header/HTTP conformance; compact degrade never HTTP 500.
- **V2.6 operator channel, web UI, no-JSON audit** — M: `test_op_server.cpp`; node tests;
  gate G4.
- **V2.7 TLS/SNI unit + integration tests** — S *(new)*: after A6.4's constructor switch,
  assert the negotiated version floor is still TLS 1.2, that only the mandated suites are
  offered, that a known server name selects the expected certificate, that an unknown name
  produces a fatal `unrecognized_name(112)`, that an absent `server_name` gets the default
  certificate, and that name matching is **case-insensitive** (SGP.22 §6.2 NOTE).

---

## V3 — Round-trip verification against the official module — M/L
- `contrib/asn1_crosscheck.py` (Python + `asn1tools`, dev-only) compiles the cleaned reference
  modules (A1.2) and runs both directions: every DER our builders emit must decode under the
  compiled module and re-encode byte-identically; and value-notation vectors encoded by
  asn1tools must pass through our handlers and interpreter without error or mislabeling.
  Registered as a ctest that SKIPs without python3/asn1tools. Doubles as A1.2's
  module-cleanliness check.
- **Why:** the only independent oracle for hand-made wire changes — it catches wrong tags,
  wrong nesting depth and DEFAULT-on-the-wire, which fixtures made by the same hands cannot.
  Caveat: asn1tools is not authoritative for EXTENSIBILITY IMPLIED or open types; disagreements
  are triaged against the Annex C text. Gate **G5**; a seeded mutation must be caught.

---

## V4 — SGP.33-3 mapping

### V4.1 Declaration matrix — S
`doc/conformance.md`: O_S_TRID **Yes** · O_S_PKG_RETRIEVAL **Yes** (retrieval only) ·
O_S_ESIPA_HTTPS **Yes** · IUT_RSP_VERSION "2.1.0" · IUT_EIM_ADDRESS = `eim_fqdn` ·
IUT_EIM_ID = `eim_id`. **IUT_TLS_VERSION**: Annex D defines it as the *highest* version the
eIM supports, so declare 1.3 if TLS 1.3 is enabled and 1.2 otherwise — declaring "1.2" for a
server that also does 1.3 understates it. Note that Annex G.1 requires the eIM to be
configured with `#CERT_EIM_TLS` "for NIST and optionally for BRP", and that `#CERT_EIM_TLS`
is referenced but has **no defining row** in SGP.33-3 v1.2 — SGP.26 §3.6 supplies the profile.
Note also that Annex A's `#S_TLS_CIPHER_SUITE` falls back to a CBC suite that SGP.32 §2.6.3.2
never lists and SGP.22 §2.6.6 forbids clients from supporting: pinning the GCM suites only is
stricter than, and compatible with, both.

### V4.2 Coverage map — S
| Area | Spec status | Strategy |
|---|---|---|
| ESep PSMO/eCO (4.2.1–9) | FFS | Substitute: simulator scenarios (V2.5) against the referenced SGP.32 clauses |
| ES9+' (4.2.10–15) | executable via SGP.23 v1.16 — **now in repo** | Scoped to the **HandleNotification** family: SGP.32 §6 makes the eIM the LPA role on ES9+', so SGP.23's "LPAd Interfaces" (§4.4.x) family is ours and the "SM-DP+ Interfaces" family is not. The InitiateAuthentication/AuthenticateClient/GetBoundProfilePackage sequences are descoped with indirect download |
| ES11' (4.2.16–18) | executable | **N/I — SM-DS descoped (M-D8)** |
| ESipa (4.2.19–29) | FFS | Substitute: V2.5 is the de-facto coverage |
| §5 TC_eIM_ProfileEnable_TLS_eIM_Pkg_Retrieval | executable, JSON binding | **Transpose (V4.3)** onto the ASN.1 binding |
| §2.6.5 SNI | **no test exists** (zero SNI references in SGP.33-3 v1.2) | Our own checklist, gate G6 |
| Annex G.1 package-preparation capability | requirement on us | Satisfied by the operator API + `eimopctl` |

### V4.3 Transposed behaviour test — M
Port the five sequences onto the ASN.1 binding via the simulator: enable via
ProvideEimPackageResult with field-set assertions and **acks matching request seq order**,
with the ES9+' HandleNotification routed to the expected address; enable via
HandleNotificationEsipa asserting **204 empty**; the two enable-with-implicit-disable variants
(3 acked seqs, notifications to two addresses in any order); and unknown-EID →
`provideEimPackageResultError: eidNotFound`. Each runs with and without eimTransactionId.

### V4.4 Conformance caveats — S
Formal SGP.33-3 execution requires the ESipa JSON binding; ASN.1-only is a documented
deviation kept recoverable behind the 501 stubs. Record alongside it the descopes (M-D8, M-D9,
M-D12), the 204 inference chain (A2.5), SNI implemented to §2.6.5's conditional SHALLs with no
test coverage, and the two spec contradictions logged in A3.6 and A4.4.

### V4.5 Traceability matrix — S, continuous
`doc/test-traceability.md`: SGP.32 clause / SGP.33-3 TC id / our test + fixture.

---

## V5 — Real-hardware demo loop (PC/SC rig)

### V5.1 The moving parts
The IPAe lives **inside** the eUICC; a card in a reader has no clock and no network. The
operator has confirmed an **SCP81-style host agent** plays the IoT device:

```
[eUICC in PC/SC reader]        [host agent]                  [eIM]                [SM-DP+]
 ISD-R + IPAe (+ vendor         contrib/ipae_bridge.py        onomondo_eim         staged
 IPAeService applet;      APDU  - SELECT ISD-R, E1 FCI   TCP  ESipa HTTPS :8000    test
 eIM cfg data)           <----> - IpaeActivation BF42   <-->  op API      :8080    profiles
                                - ES10b: BF55/BF57/BF64                         <--JSON-->
                                - CAT/BIP bearer relay                           (notifications
                                - local control endpoint                          only)
```

- **TLS terminates in-card (confirmed in R3).** Classic SCP81: the card is the HTTP/TLS
  client, the agent provides the bearer, relaying opaque bytes through the CAT/BIP loop. The
  **card** sends SNI (`eim.local.des.com`) and validates the eIM certificate against the
  anchor it already holds. For the direct download the card runs TLS to the SM-DP+ the same
  way — the agent just resolves and connects whatever destination OPEN CHANNEL names
  (`icedemo-testlab.stg.ondemandconnectivity.com` confirmed resolvable from the agent host).
  Probe O1 stays in the checklist as a confirmation (expected: `91 XX` → FETCH → OPEN
  CHANNEL); a deviation is a stop-and-reassess finding.
- **What triggers a poll:** the IPAe's polling logic under the vendor `pollingConfig`
  (power-on count, regular period, MCC/MNC change, STK/APDU trigger). On the rig that means
  card reset, elapsed timers, faked PROVIDE LOCAL INFORMATION responses, and REFRESH — the
  backends of the UI's rig controls (U4.5).
- **Demo latency:** an M1b step sets a demo-appropriate `regularPollingPeriod` via the
  `ipaconfig` facility and records the expected order→execution latency, which is bounded by
  the poll trigger, not by eIM processing.

### V5.2 Rig bring-up checklist — M
`doc/demo-rig.md` + `contrib/live_smoke.sh`:
1. **TLS first, before any card contact** (M1a): the ESipa certificate is ECDSA on the
   card-anchor's curve with the §2.6.4.4 profile (CN = the eimId OID, C, SAN
   `DNS:eim.local.des.com` + `RID:1.3.6.1.4.1.3.66666.1.800.10`); then
   `openssl s_client -servername <fqdn> -ciphersuites … -cipher ECDHE-ECDSA-AES128-GCM-SHA256`
   completes a handshake and presents the expected chain; an unknown `-servername` produces a
   fatal `unrecognized_name`; an omitted one gets the default certificate; a mixed-case name
   still matches. **Gate G6.**
2. Reader present (`pcsc_scan`), ATR recorded.
3. SELECT ISD-R → `E1` FCI bits; confirm ES10b reachability from the host.
4. **Probe O1 confirmation** (status words / proactive session) → expect in-card TLS; record.
5. IPAe activation (BF42) if not active.
6. **Association:** read the card's eIM configuration data (BF55, probe O2) and confirm the
   provisioned TLS anchor matches the operator's chain. Re-provision to this eIM via signed
   `deleteEim` or `EuiccMemoryReset(resetEimConfigData)`, then the **operator's own BF57
   flow** with the `addInitialEimRequest` hex from `GET /` (A0.2). Seed
   counterValue/associationToken. Remember: a memory reset does **not** reset the
   notification sequence counter (SGP.22 §3.5).
7. Content binding: first request logged with `User-Agent: gsma-rsp-ipae` and
   `Content-Type: application/x-gsma-rsp-asn1`. Read `getIncomingDataContentType` to learn what
   the applet believes it is receiving, and call `setOutgoingDataContentType(contentTypeASN1)`
   then confirm the next applet-produced body is DER. (There is no `getOutgoingDataContentType`
   arm — the two arms address opposite directions and a write cannot be read back.)
8. **Probe O3:** notification mode — do notifications arrive over ESipa (§3.7 alt 2b) or go
   straight to the SM-DP+ (2a)? Record it; U4.3 and U4.4 display it.
9. Set the demo polling cadence; record expected latency.
10. Demo loop: create order → trigger poll → watch live events → `done`.
11. Teardown capture: counterValue, expected seqNumber, association state — appended to the
    rig log so drift across sessions is visible.
- **Acceptance:** someone other than the author runs the loop from the doc in <15 min.

### V5.3 Recovery runbook — S *(the sole hardware protection now)*
With one card, this is the only thing standing between a bad step and a stalled project — but
it is cheap, because the operator can re-provision at will. In `doc/demo-rig.md`:
(a) back up the AddInitialEimRequest hex and the eIM key pair before any provisioning change;
(b) ladder, each rung a concrete agent command: signed `updateEim` → signed `deleteEim` +
re-`AddInitialEim` (`lastEimDeleted` re-opens it) → `EuiccMemoryReset(resetEimConfigData)`
(BF64) → vendor escalation; (c) counter desync: manual counterValue override via the `euicc`
facility after reading the card's stored value; (d) rehearse the full ladder **before M1b**,
while nothing depends on the card yet — this is the cheapest insurance available and replaces
the dropped second-card recommendation; (e) the simulator (V1.2) keeps all development
unblocked whenever the rig is unavailable.

---

## Milestone view

The authoritative M1a–M9 table is in the master plan §6. Gate mapping: every milestone
requires G0 + G2; **G6 gates M1a** (and is re-run whenever certificates or SNI configuration
change); G1 from M2; G5 from M2 (bootstrap) / M3 (full); G3 from M3 (bootstrap) / M7 (full);
G4 from M9.

Step placement for the steps introduced or moved in R2: **A6.2/A6.4 → M1a**; A0.1/A0.2/A6.1 →
M1b; A3.1/A3.2/A3.3/A3.4/A3.6 → M4; A5.1/A5.2/A5.5/A5.7/A5.8 and **A3.5** → M6;
A2.9 and A5.6 → M3; A6.5/A6.6 and A7.x → M8. The single storage migration (U1.3 = A8.1
Tier 2) is at **M5** and nowhere else.

**Effort:** ~70–92 focused engineer-days ≈ 14–18 engineer-weeks, down from 86–114. What
went: the indirect relay and its session cache (A5.3), the ES9+ session-leg error matrix
(A5.4), compact restore (most of A5.6), the ES9+ delegated-test breadth, and the second-card
work. What arrived: TLS/SNI (A6.2/A6.4/V2.7/G6), the `work_bind` and `work_fetch`/timeout
defects (A3.3/A3.5), and A5.7's ES9+ conformance fixes. Two developers ≈ **8–11 calendar
weeks**; single developer ~15–18 weeks.

---

## Risk register (R2)

**Removed:** incumbent-eIM credentials (re-provisioning is easy); missing GSMA documents
(all obtained, incl. the v1.5 key ZIP); CustomIpaService transport uncertainty; the
host-agent HTTP-body gap and the agent's SM-DP+ TLS posture (both dissolved by confirmed
in-card TLS — the card runs every TLS session and the agent only relays); minimizeEsipaBytes
as an L-sized surprise.

| # | Risk | L | I | Mitigation / trigger |
|---|---|---|---|---|
| R1 | **TLS/certificate mismatch at first contact** — wrong curve, or the card matches CN instead of SAN against the OID-valued CN | M | H | Anchor settled (R3: on-card). M1a generates to profile; gate G6's `s_client` matrix; the first M1b action is a real-card handshake with cheap regeneration as the fallback (A6.2 CN caveat). Trigger: handshake failure or silence at the first poll |
| R2 | Card speaks v1.0-hybrid, not strict v1.2 | M | H | A0.1 probe O4 before any framing change; per-arm `esipa_v10_compat`; per-message live gating at M3 |
| R3 | **One card is the only card** — a provisioning accident or counter desync stops all hardware gating | M | H | V5.3 rehearsed **before** M1b; backups; the simulator keeps development moving. Note that a memory reset does not reset the notification counter |
| R5 | **Direct download leaves the eIM nearly blind** — two messages, no protocol trace between them | M | M | U4.3's three-source download view (ESipa messages + clearly-labelled agent-sourced rows + notification arrivals); probe O3 tells the UI whether notifications will arrive at all |
| R6 | Hand-rolled TLV pitfalls: verify over re-encoded bytes, same-tag misdispatch, length overflow | M | H | A1.4; hostile-input tests; ASan lane; `asn1tools` cross-check (G5). Trigger: `euiccSignatureInvalid` from a card whose chain verifies |
| R7 | **Order-lifetime defects kill live work** — the 300 s stuck timeout and `work_fetch`'s blanket force-finish destroy in-flight downloads *and* PSMOs on keep-alive connections | H | M | A3.5 fixes both with regression tests for each facility; U4.3 shows the deadline. Trigger: orders finishing as `stuckOrder` while the card is still working |
| R8 | **`work_bind` overwrites an existing binding** — a PIR arriving on a connection bound to a download silently steals its correlation | M | M | A3.3's non-destructive bind + separate identifier column; regression test |
| R9 | Cert/curve mismatch on the *signing* chain (eUICC chain may be brainpool while defaults assume NIST; `consumer_euicc=true` masks it until M8) | M | H | Offline chain check on A0.1's captured certificates at M1b, not M8; V2.4 covers both curves |
| R10 | Signature-input regressions (zero-token must be literal `84 01 00`; the DB seeds token=1) | M | H | V2.4 KATs; A6.6's "unconfigured" token state; the simulator verifies our signatures independently |
| R11 | Counter/seq desync; rollback second-EPR mishandled as a replay | M | M | A3.1's registry + rollback rule; V2.5 tests; rig log records counter/seq at teardown |
| R12 | Spec contradictions: §2.11.1.1.2 vs §3.4.2 on updateEim; §4.1 vs §2.11.1.2 on minimizeEsipaBytes scope; `errorResponse` FFS | H | L–M | Each recorded in `doc/conformance.md` with the implemented reading stated (A3.6, A4.4); `errorResponse` kept opaque |
| R13 | Dual-binding SHALL deviation (ASN.1-only ESipa) | certain | L | Documented; JSON binding recoverable behind the 501 stubs |
| R14 | Test-oracle drift across the schema consumers | M | M | U3.1 single-source generation + G3; G5 cross-check; lock-step-commit rule |
| R15 | ~~SGP.26 key material missing~~ **resolved in R3** — the v1.5 ZIP supplies CI/EUM/eUICC/SM-DP+ keys on both curves; only the v3.x eIM-certificate keys remain absent, and none are needed | — | — | Fixtures and the simulator use the real v1.5 chains |
| R16 | Long-poll/timer flakiness in CI | M | L | Deterministic event injection; shrunk config timers; generous CI multipliers |
| R17 | Demo liveness depends on the polling cadence | M | M | V5.1's cadence step at M1b + U4.5's trigger buttons |
| R18 | Dev/prod config drift as the new keys land (verification-off defaults leaking into the demo) | M | M | Consolidated config reference (U8); CI runs both profiles; startup warnings for `consumer_euicc=true` and sample certificates |

## Open decisions

| # | Decision | Recommendation |
|---|---|---|
| V-D1 | TLV fuzzing | libFuzzer target at M2, run ad hoc; the V2.1 hostile corpus is the accepted minimum |
| V-D2 | SGP.26 companion ZIP | **Resolved (R3):** the v1.5 ZIP is committed and carries the test keys; the v3.x ZIP (eIM certs) is not needed — the operator issues the eIM chain |
| V-D3 | Python/asn1tools as a dev/CI dependency | Accept (dev-only; ctest SKIPs when absent) |
| V-D4 | Replay assertion style | Masked interpretation-tree equality; raw bytes only for deterministic messages |
| V-D5 | Hardware-lane cadence | Per-milestone-cut plus per-M3-commit; never a commit gate |
