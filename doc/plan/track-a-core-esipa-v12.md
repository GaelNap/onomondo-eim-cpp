# Track A — Core eIM migration to SGP.32 v1.2 ASN.1

**Revision 2.** Scope: the eIM server proper — ESipa wire, TLS/SNI, eUICC package
build/sign/verify, direct profile download, notification forwarding, IPAe interop, vendor
extensions, JSON containment. Demo UI is track B; fixtures, rig and risks are track C.
Sizing: **S** < 0.5 day, **M** = 1–3 days, **L** > 3 days.

Baseline: the branch already serves the ESipa ASN.1 binding (single `POST /gsma/rsp2/asn1`,
one DER `EsipaMessageFromIpaToEim` per request; JSON ESipa answers 501). What it speaks is a
**v1.0/v1.2 hybrid**: v1.0 framing for BF50/BF3D/BF4F, no acks/seqNumbers/eimTransactionId,
`ProfileDownloadTriggerResult` unimplemented — plus v1.2 fallback PSMOs and the vendor `EA`
facility. The migration is framing and bookkeeping, not a transport rewrite.

**R2 re-scope:** direct-only download removes the indirect relay from scope; TLS server
authentication + SNI becomes a first-class early workstream; re-provisioning replaces the
identity-takeover hunt.

**R3 answers folded in:** TLS terminates **in-card** and the card already holds the
operator's chain anchor — the agent is a pure bearer relay, and probes O1/O2 become
confirmations. The eIM identity is fixed: `eimIdType = oid`,
eimId = `1.3.6.1.4.1.3.66666.1.800.10`, eimFqdn = `eim.local.des.com`. The operator runs
their own `AddInitialEim` (BF57) flow. The staged SM-DP+
(`icedemo-testlab.stg.ondemandconnectivity.com`) is parameterized as
`smdp_default_address`, never hardcoded.

---

## A0 — Ground truth and card association

### A0.1 Live-card probe and golden capture — M
- **What:** bring the eIM up against the real card through the host agent and capture, **at
  the eIM's ESipa handler** (the existing hex-dump choke point — capture there regardless of
  where TLS terminates): the exact `GetEimPackageRequest`, `ProvideEimPackageResult` and
  `HandleNotificationEsipa` DER, the `User-Agent` and `X-Admin-Protocol` values, and an
  `IpaEuiccDataResponse`. Probe the eDR tagList with **`A8`** for ipaCapabilities (the
  §2.11.1.2 value) *and* `88` (what `esipa_handler.cpp:193` bakes in today) — unknown tagList
  tags are ignored without error, so requesting only the wrong one silently returns nothing.
  Store under `tests/fixtures/live/`. Record the `ipaFeatures` bits, `ipaSupportedProtocols`,
  and the eUICC/EUM certificates (A5/A6) for an immediate offline chain check.
- **Probes that settle plan-shaping questions:**
  - **O1 — confirm in-card TLS (answered in R3, verify anyway).** Expected: a `91 XX`
    status word followed by a FETCH yielding OPEN CHANNEL (SGP.22 §5.7.2) — the card runs
    the TLS client over BIP. A deviation from this expectation is a stop-and-reassess
    finding, not a branch the plan carries anymore.
  - **O2 — confirm the provisioned anchor.** Read `GetEimConfigurationData` (BF55) and
    check `trustedPublicKeyDataTls [6]` (tag `A6`) matches the operator's chain anchor;
    then run the **first real-card TLS handshake** against the M1a certificate — this is
    the CN-vs-SAN check (A6.2): if the card's stack matches CN rather than SAN dNSName, the
    OID-valued CN fails and the certificate is regenerated with `CN = eim.local.des.com`
    (deviation from §4.3 recorded in `doc/conformance.md`).
  - **O3 — notification mode.** SGP.32 §3.7 alternatives 2a (IPA posts ES9+ directly) vs 2b
    (via the eIM). This is an IPA configuration choice **independent of download mode**, so it
    decides whether `es9p_client` is exercised at all in the demo. Observe whether
    notifications arrive over ESipa.
  - **O4** — dialect: v1.0-hybrid vs true v1.2 framing for BF50/BF3D/BF4F.
- **Acceptance:** fixtures checked in; `doc/ipae-dialect.md` records the dialect matrix,
  capability bits, the honored ipaCapabilities tagList byte, and O1–O4's answers.
- **Depends on:** A6.2/A6.4 (a conformant TLS certificate) and A6.1 (the agent).

### A0.2 Card association — re-provision to this eIM — S
- **What:** the operator can re-provision easily **and has their own working BF57 flow**
  (generate the AddInitialEim payload, send it into the eUICC). The route: a `deleteEim`
  signed by the incumbent eIM, or `EuiccMemoryReset(resetEimConfigData)` (BF64), then the
  operator's `AddInitialEim` with this eIM's configuration data from `GET /`
  (`lastEimDeleted` re-opens AddInitialEim per §2.10.2). Seed the `euicc` table's
  counterValue/associationToken to match what the card reports. The bridge's own BF57
  command (A6.1) becomes a convenience for scripted recovery, not a prerequisite.
- **Note (SGP.22 §3.5):** an eUICC Memory Reset does **not** reset the notification sequence
  number counter — there is a single counter per eUICC, unaffected by reset. A3.1's seqNumber
  store must therefore not assume a fresh card starts at zero.
- **Acceptance:** one PSMO package signed by this eIM verifies on the card; the exact command
  sequence is recorded in `doc/demo-rig.md` (track C, V5.3).

### A0.3 Regression gate — S
- **What:** `contrib/live_smoke.sh`: (1) `ctest` green; (2) a fresh EID triggers the two
  card-init auto-orders and both complete `done`; (3) one enable/disable PSMO round trip;
  (4) from M6, one direct download with a staged activation code. Ported to `eimopctl` at M5
  when the JSON REST API goes default-off.

---

## A1 — ASN.1 module strategy and codec

### A1.1 DECISION A-D1: keep the hand-rolled TLV codec — no codegen
- **Why:** byte-exact passthrough keeps eUICC/SM-DP+ signatures valid; the in-repo v1.2 module
  is not compilable as-is; `EXTENSIBILITY IMPLIED` suits a lenient hand parser. Safety comes
  from A1.4 hardening plus track C's fixtures and `asn1tools` cross-check (gate G5), which
  give an *independent* oracle. Revisit trigger recorded in `doc/asn1-strategy.md`.

### A1.2 Reference modules cleanup (reference-only) — M
- Replace `asn1/SGP32Definitions.asn1` (v1.0) with the official v1.2 module from SGP.32 v1.2
  Annex C; archive the v1.0 file for diffing. Split the vendor blocks (CustomIpaService BF7F,
  IpaConfigRequest/Result `EA`) into `asn1/VendorExtensions.asn` with the import conflict
  fixed; keep the vendor-provided file untouched. Take tags from **Annex C only** — Annex D
  has a known erratum (`BF64` EuiccMemoryReset vs `BF5F` GetConnectivityParameters duplicated).
- **Acceptance:** `grep -c configureAutoEnable asn1/SGP32Definitions.asn1` = 0; the modules
  compile in `asn1tools` with zero errors.

### A1.3 esipa_tags.hpp completion — S
- Named constants for every tag the migration touches (`BF42`, `BF55`, `BF56`, `BF58`, `BF5A`,
  `BF64`, `BF65`, `BF7F`, `E1`, `0x8B/0x8D/0x8E`), replacing the raw literals in
  rest_utils/esipa_handler (`0x90` ipaMode, `0xB4` iotSpecificInfo, `0xFA` resilienceBehavior,
  `0x9F7B/0x9F26/0x9F67` profile flags).

### A1.4 TLV codec + HTTP hardening — M
- (a) Fix the `offset + len` overflow with an explicit `len > data.size() - offset` check.
- (b) Enforce the request-body size cap **at the ESipa HTTP layer** (httplib payload limit),
  **not** inside `Tlv::parse` — the BoundProfilePackage is re-parsed through the codec
  (`esipa_handler.cpp:367`) and a global parse cap would abort large payloads. A test must
  prove a large BPP still parses.
- (c) Nesting-depth cap for `children()` walks used by asn1_interp.
- (d) Verify signatures over the **original received value bytes** (a slice of the request
  body), not re-encoded TLVs — touchpoints at `esipa_handler.cpp:650-709`. BER-lenient read +
  DER re-encode currently means a card emitting legal-BER-but-not-DER results fails
  verification silently as `euiccSignatureInvalid`.

---

## A2 — ESipa message framing: v1.0-hybrid → v1.2

Mechanism: config `esipa_v10_compat` (default **false**, set from A0.1's matrix). Decoders
always accept v1.2 and tolerate v1.0 where disambiguation is deterministic; encoders always
emit v1.2. Interpreter tables change in the **same commit** as each handler change, via the
single-source schema (track B, U3.1) which lands at M3 before these changes.

### A2.1 GetEimPackageRequest (BF4F) v1.2 parse — M
- Parse `eidValue 5A`, `notifyStateChange [0]` (NULL), **new** `stateChangeCause [1]`
  (INTEGER), `rPLMN [2]` (moved from [1]). Tolerate the vendor `[PRIVATE 11]` field and
  unknown trailing tags. v1.0-compat: under the flag, tag `81` of length 3 is an rPLMN (a
  StateChangeCause is 1 octet; a PLMN is 3). Validate the §5.14.5 conditional —
  `stateChangeCause` is mandatory when `notifyStateChange` is present — logged and tolerated,
  pinned by a test.
- On `notifyStateChange`: mark cached device info stale and auto-queue **one** eDR refresh —
  only if no auto-queued eDR for that EID is already `new`/`work`, rate-limited per EID (a
  card resetting repeatedly during agent development must not queue an unbounded stream).

### A2.2 GetEimPackageResponse error handling — S
- EID validation: absent → `missingEid(4)`; not 16 octets → `invalidEid(3)`; unknown with
  auto-registration off → `eidNotFound(2)`; empty queue → `noEimPackageAvailable(1)`.
  Config `eid_auto_register` (default true).

### A2.3 ProvideEimPackageResult (BF50) re-framing — L
- v1.2 shape: `BF50 SEQUENCE { eidValue 5A OPTIONAL, eimPackageResult EimPackageResult }`
  where `eimPackageResult` is an **untagged CHOICE member** — the chosen alternative
  (`euiccPackageResult BF51`, `ePRAndNotifications 30`, `ipaEuiccDataResponse BF52`,
  `profileDownloadTriggerResult BF54`, `eimPackageResultResponseError A0`, vendor
  `ipaConfigResult EA`) appears **directly under BF50; v1.2 adds no extra nesting level.**
  A v1.2 BF50 carrying a bare euiccPackageResult with no eidValue is byte-identical to v1.0.
- Rework `handle_provideEimPackageResult`: consume an optional leading `5A`; dispatch on the
  remaining child's tag directly. **Dialect handling is per-arm, not per-message:** `5A`
  present or the `A0` error arm ⇒ v1.2-only; a bare `02` INTEGER ⇒ the v1.0-only
  `eimPackageError`; the `30` arm is the one genuine same-tag case — decode its
  notificationList as `A0` PendingNotificationList (v1.2), falling back to `BF2B` under the
  compat flag (distinguished by the sequence's *second* child); `BF51/BF52/BF54/EA` are
  dialect-identical here.
- `eimPackageResultResponseError A0`: decode `SEQUENCE { eimTransactionId 80 OPT, code 02 }`.

### A2.4 ProvideEimPackageResultResponse + acknowledgements slot — S
- Response CHOICE: `BF50 { BF53 SEQUENCE OF [0] INTEGER }` (acks, A3.2), `BF50 { 30 00 }`
  (emptyResponse — replaces today's empty-content BF50), or `BF50 { 02 xx }`
  (provideEimPackageResultError). Until A3 lands, emit `emptyResponse`.

### A2.5 HandleNotificationEsipa (BF3D) — wrappers and 204 — M
- **Wire model (corrected in R2).** The module defines
  `HandleNotificationEsipa ::= [61] CHOICE { pendingNotification [0] PendingNotification,
  provideEimPackageResult [80] ProvideEimPackageResult }` and `ProvideEimPackageResult` is
  itself `[80] SEQUENCE`. An **IMPLICIT `[80]` over a type already tagged `[80]` is a no-op
  re-tag** — the vendor module's own comment on the arm says `-- Tag 'BF50'`. So the wire is
  **two levels: `BF3D { BF50 { … } }`**, not three. Route the `BF50` child straight to A2.3
  (rejecting `ePRAndNotifications` here as `invalidPackageFormat`, per spec); route an `A0`
  child to `handle_pendingNotification` on its single child. Add a golden fixture asserting
  the byte prefix `BF3D <len> BF50 <len> …`.
- **HTTP 204.** SGP.22 v2.7 §6.3: the Notification MEP **SHALL** answer `204 No Content` with
  an empty body, and "other 2xx SHALL not be used"; SGP.32 §6.1 makes ESipa follow SGP.22 §6
  and §6.4.1 Table 24 classifies `ESipa.HandleNotification` as MEP Notification. Today
  `esipa_server.cpp:67-69` answers 200 *and* sets a content type on an empty body (§6.2: the
  response Content-Type SHOULD NOT be set when the body is empty). Fix both. Config fallback
  to 200 retained, **default off**, in case the vendor IPAe rejects 204 — live-verified at M3.
  Record in `doc/conformance.md` that the citation chain for the ASN.1 binding is an
  inheritance inference (Table 24 sits in the JSON-binding section), strongly implied rather
  than literally stated.

### A2.6 InitiateAuthenticationRequestEsipa — S *(reduced: indirect descoped)*
- Under direct-only the eIM never receives this message. Keep the handler compiling and
  behaviourally unchanged; add `eimTransactionId [2]` parsing only if it is free. **Do not**
  build the session cache, the optional-input filling or the capability-driven
  matchingId/ctxParams1 generation (formerly A5.3) — descoped with M-D12.

### A2.7 IpaEuiccDataResponse + IpaEuiccData v1.2 layout — M
- Error arm: accept `A1 SEQUENCE { eimTransactionId 80 OPT, code 02 }` (v1.2) and keep the
  plain `81` INTEGER as permanent leniency; add `ecallActive(104)`.
- Data arm: `notificationsList A0` (feed each entry through `handle_pendingNotification`),
  `defaultSmdpAddress 81` (was 80), `euiccPackageResultList A2` (iterate through the A2.3 EPR
  handler), `eimTransactionId 87`. v1.0-compat: `80` = defaultSmdpAddress, `BF2B` = old list.
- **Request side:** change the card-init eDR tagList (`esipa_handler.cpp:193`) and the UI's
  EDR list from `88` to `A8` per §2.11.1.2, matrix-gated on A0.1. **In the same commit** add
  the `CTX_8` fallback to `rest_utils::ipaEuiccDataResponse_to_outcome` (`rest_utils.cpp:1414`
  checks only `CTX_C8` today, so an `88`-encoded ipaCapabilities decodes for the device page
  but silently vanishes from the order outcome) — and make the capability store read through
  one helper so the two paths cannot diverge.

### A2.8 HTTP layer conformance — S
- Log and expose `User-Agent` (`gsma-rsp-ipad|gsma-rsp-ipae`); accept non-`gsma/rsp/v2.1.0`
  `X-Admin-Protocol` values leniently behind `admin_protocol_strict` (default strict) while
  always echoing the pinned value.

### A2.9 Conformance notes for the framing decisions — S
- Record in `doc/conformance.md`: the 204 inference chain (A2.5), the `esipa_v10_compat`
  leniency window, and the ASN.1-only ESipa deviation (A8.2). Lands at M3 with the framing.

---

## A3 — Result bookkeeping: seqNumbers, acknowledgements, correlation

### A3.1 seqNumber store + pending-package registry — M/L *(M4)*
- Introduce `PRAGMA user_version`-based migrations in `db.cpp` first (today `db::init` only
  does `CREATE TABLE IF NOT EXISTS`); every later schema change uses it.
- Add `seqNumber` to the `euicc` table. Note A0.2: a memory reset does not reset the card's
  counter, so never assume a re-provisioned card starts at zero.
- Add a **persistent pending-package registry** `(eid, counterValue, eimTransactionId,
  resourceId, createdAt)`: the volatile `work` table is cleared at startup with in-flight
  orders force-finished, so a late result for a package built before a restart could never be
  matched. Rows written at build, consumed on match, expired with the order.
- EPR path order (§3.3.1 step 11): verify signature → locate the pending package → require
  `seqNumber > stored` else discard-but-ack → update → process. Parse `seqNumber [3]`
  (ignored today).
- **Rollback second-EPR (§3.3.2, §5.9.16):** after `ES10b.ProfileRollback` the eUICC issues a
  *second* EPR with the same eimId/counterValue/eimTransactionId, an **incremented** seqNumber
  and an appended `rollbackResult [12]` — possibly after the first already finished the order.
  Accept it, annotate the outcome, emit a distinct event so the UI can show the superseded
  state.
- Counter check: compare against the counter recorded for the built package, not the global
  stored value, so a rebuilt package cannot desync verification.

### A3.2 EimAcknowledgements emission — M *(M4)*
- Collect the seqNumbers processed in one ProvideEimPackageResult — the EPR's own plus each
  notification's (`NotificationMetadata BF2F → seqNumber [0]`) — including discarded items,
  and return `BF50 { BF53 { 80 xx … } }`. Never ack on the HandleNotificationEsipa path.
- Without acks the card never removes stored results and may re-deliver forever.

### A3.3 eimTransactionId plumbing + non-destructive binding — M *(M4; gates M6)*
- Rename the package-structure `transactionId` to `eimTransactionId` in code/comments (tag
  unchanged; the SM-DP+ TransactionId stays distinct). Emit it in EuiccPackageSigned (done),
  IpaEuiccDataRequest (A4.4), ProfileDownloadTriggerRequest (A5.1) and IpaConfigRequestSigned
  (done). Prefer eimTransactionId matching over pid matching in all result paths.
- **Under direct-only this is load-bearing, not cosmetic:** the eIM never sees an ES9+
  exchange, so it never learns the SM-DP+ TransactionId — `eimTransactionId` is the *only*
  correlation handle it controls for the entire download facility.
- **Fix `db::work_bind` (defect).** `db.cpp:444-455` does
  `UPDATE work SET transactionId=?1 WHERE pid=?2` unconditionally — it overwrites any existing
  binding. `handle_pendingNotification` calls it with the **SM-DP+** TransactionId for every
  PIR. Under direct-only on a keep-alive connection this is newly reachable: the eIM hands out
  a BF54 trigger bound to its own id, the IPA delivers the PIR as a pendingNotification
  (permitted by §3.7/§3.3.1), and the download order's correlation is silently stolen.
  Make `work_bind` refuse to overwrite a non-empty `transactionId` — or better, give the
  eIM's own id its own column so the two identifier spaces cannot collide — and make the
  pendingNotification bind lookup-only. Regression test required.

### A3.4 Dispatch determinism + euicc-facility outcome fix — S *(M4)*
- `db::work_fetch` has no `ORDER BY`, so with several queued orders the delivery order relies
  on SQLite row order; add `ORDER BY rowid`. And the `euicc` facility overwrites the outcome
  per parameter in a multi-parameter order (`db.cpp:787-788`), keeping only the last —
  accumulate instead.

### A3.5 Order lifetime: per-facility timeout + non-destructive `work_fetch` — M *(M6)*
- **Defect 1:** `db::mark_stuck` (`db.cpp:135-153`) force-finishes any `work` row older than
  `rest_timeout_stuck` (default **300 s**). A direct download waits on a human-scale
  SM-DP+ round trip plus card install; 300 s will force-finish live downloads as
  `stuckOrder`. Add per-facility timeouts with a generous download default.
- **Defect 2:** `db::work_fetch` (`db.cpp:404-412`) force-finishes any existing work item under
  the same PID as `stuckOrder`. This is facility-agnostic: §3.1.1.1's "poll until
  noEimPackageAvailable" loop means a PSMO order handed out on a keep-alive connection is
  destroyed by the very next `GetEimPackageRequest` on that connection, exactly like a
  download. Replace the blanket force-finish with: return the existing item unchanged when the
  caller is re-polling, and force-finish only an unbound item past its per-facility timeout.
  Regression tests for **both** a download and a PSMO.

### A3.6 Conformance record for the eCO field-rule contradiction — S *(M4)*
- §2.11.1.1.2 says updating `eimPublicKeyData` "SHALL NOT be permitted", while §3.4.2 step 1
  lists it among the fields that make an `updateEim` valid and defines the failure as
  lowering `counterValue` *while eimPublicKeyData is not updated*. Record the contradiction in
  `doc/conformance.md` and implement §3.4.2's reading (it is the eUICC's own procedure, so it
  is what the card enforces). Note alongside it that §2.11.1.1.2 provides no way to un-set
  `indirectProfileDownload` — re-provision instead.

---

## A4 — eUICC Package (PSMO/eCO/eDR) v1.2 completion

The JSON order dialect is **not** extended: at M5 the operator channel becomes DER-native and
the JSON REST API goes default-off. `rest_utils`' converters survive as the **builder
library** invoked at create time. No dual member names, no `contrib/rest_api_*_schema.json`
updates; the stale contrib scripts are deprecated in favour of `eimopctl`.

### A4.1 PSMO set completion — M
- Add the `setDefaultDpAddress` encoder (`BF65 SEQUENCE { defaultDpAddress UTF8String }`,
  empty = clear) and its result decoder; rename `configureAutoEnable` →
  `configureImmediateEnable` (tags unchanged, v1.2 field names).

### A4.2 Package ordering-constraint validation — S
- Reject (outcome `badPsmo`) >1 enable, >1 disable, listProfileInfo after a state change, or
  enable-with-rollback combined with delete. Today an invalid combination burns a counter
  value and fails on-card with a confusing per-operation error.

### A4.3 Result-enum vocabulary — M
- Extend Enable/Disable/Delete/AddEim result enums and `EuiccPackageErrorCode` (+`ecallActive`
  104) per Annex C; decode `EimIdInfo.eimIdType` at `82` (v1.2) with `84` fallback. Treat all
  result enums as **open integers**: unknown → `unknown(<n>)`, never a throw.

### A4.4 IpaEuiccDataRequest (eDR) v1.2 — M
- Rename `euiccCiPKId` → `euiccCiPKIdentifierToBeUsed`; add `searchCriteriaNotification [1]`,
  `searchCriteriaEuiccPackageResult [2]`, `eimTransactionId [3]`.
- **`minimizeEsipaBytes` still applies here, despite direct-only.** §2.11.1.2: the full 20-byte
  CI PK Identifier "SHALL be sent to an IPA without IPA Capability minimizeEsipaBytes and the
  CI Public Key Identifier in truncated form SHALL be sent to an IPA with" it. That is an
  *encoder* obligation on a request the plan keeps. Implement the capability-gated truncation
  and record in `doc/conformance.md` that §4.1's bullet nesting (which places
  minimizeEsipaBytes under indirect download) is contradicted by §2.11.1.2 and §2.11.2.2 —
  treat the capability as in scope for the eDR path regardless of download mode.

### A4.5 listProfileInfo defaults + ProfileInfo v1.2 fields — S
- Empty tagList → emit none (the card applies its default); decode `ecallIndication 9F7B`,
  `fallbackAttribute 9F26`, `fallbackAllowed 9F67`; extend the card-init tagList accordingly.

### A4.6 eCO / EimConfigurationData validation — S
- Build-time rules: addEim requires eimId + counterValue + eimPublicKeyData; **`eimFqdn [1]`
  is required iff `eimIdType != fqdn` and SHALL NOT be present when it is**; updateEim per the
  §3.4.2 reading chosen in A3.6. Unit test asserting tag `0x81` is absent when eimIdType is
  fqdn.

---

## A5 — Direct profile download + notification forwarding

**Invariant:** ES9+ stays SGP.22 JSON, isolated behind byte-identical DER passthrough.
Under direct-only the eIM's download role collapses to two messages: it **sends**
`ProfileDownloadTriggerRequest` (BF54, inside GetEimPackageResponse) and **receives**
`ProfileDownloadTriggerResult` (BF54) — which may arrive over **either**
`ProvideEimPackageResult` (BF50) **or** `HandleNotificationEsipa` (BF3D → BF50, per A2.5), so
both arms must be accepted. `ESipa.InitiateAuthentication`/`AuthenticateClient`/
`GetBoundProfilePackage`/`CancelSession` are never used (§3.2.3.1 vs §3.2.3.2).

### A5.1 ProfileDownloadTriggerRequest — S
- The existing builder (`esipa_handler.cpp:556-565`) already emits a v1.2-correct
  `BF54 { A0 { 80 <activationCode> } }` — `[0]` tags a CHOICE so it is EXPLICIT, hence the
  `A0` wrapper. Only `eimTransactionId [2]` (tag `0x82`) is missing; add it and bind it into
  the work item (today `work_update()` binds nothing).
- `contactDefaultSmdp [1] NULL` uses the same explicit wrapper: the wire is
  **`BF54 { A0 { 81 00 } 82 <eimTransactionId> }`** — not `BF54 { 81 00 }`. Add both shapes to
  the golden fixtures.
- The **empty trigger** (no profileDownloadData) is legal only with `eimDownloadDataHandling`
  and means "continue with the *indirect* download" — **descoped** with M-D12.
  `contactSmds` — descoped with M-D8, rejected at create with a clear message.

### A5.2 ProfileDownloadTriggerResult — M *(the blocking defect)*
- Today `esipa_handler.cpp:783-788` throws `HandlerError` on this tag, which
  `esipa_server.cpp:70-79` turns into **HTTP 500 plus a forced
  `work_finish(…, "abortedOrder")`**. Nothing about direct download can work until this is
  implemented.
- Decode `eimTransactionId [2]`, then either `profileInstallationResult [55] BF37` — reuse
  `rest_utils::profileInstallationResult_to_outcome` (`rest_utils.cpp:1360-1378`) verbatim —
  or `profileDownloadError SEQUENCE { profileDownloadErrorReason [0] INTEGER
  {ecallActive(104), undefinedError(127)}, errorResponse OCTET STRING OPTIONAL }`. Keep
  `errorResponse` as opaque hex in debuginfo: §2.11.2.3 says its content for a JSON-bound ES9+
  error "is FFS" — **do not build a decoder for it.**
- **This path never forwards to the SM-DP+.** §5.14.6/§5.14.7 assign the eIM only "manage the
  eIM Packages pending for the eUICC" here — no forwarding, no signature verification, no
  seqNumber handling — and §3.2.3.1 step 14 has the IPA POST the ES9+ HandleNotification
  itself. Forwarding from BF54 would risk double delivery. Asserted by a test that no ES9+
  call is issued from this path.
- The interpreter already has a correct `T_ProfileDownloadTriggerResult` table
  (`asn1_interp.cpp:509-524`) wired into both parent messages — no interpreter work needed in
  this direction.

### A5.3 *(descoped)* Per-session download cache
- Indirect-only (it existed to fill omitted smdpAddress/euiccInfo1 and to generate
  matchingId/ctxParams1 for the relayed session). Descoped with M-D12. The
  `matchingId`/`ctxParams1` TODO at `esipa_handler.cpp:233-237` stays open and documented.

### A5.4 *(descoped)* ES9+ session-leg error mapping
- The subject/reason → ESipa enum mapping served InitiateAuthentication/AuthenticateClient/
  GetBoundProfilePackage. Descoped. What replaces it for the demo: A5.2's
  `profileDownloadErrorReason` and, for notification forwarding, A5.7's status handling.

### A5.5 Capability gating (reduced) — S
- Persist decoded `ipaCapabilities` per EID as first-class parsed storage behind one helper
  (shared with A2.7). Used to reject a download order when the card advertises neither direct
  nor indirect RSP-server communication, and to gate A4.4's truncated CI PK Identifier.

### A5.6 minimizeEsipaBytes — graceful degrade only — S
- **A-D2 resolved by direct-only:** the session-leg compacts (`compactEuiccSigned1/2`,
  `compactCancelSessionResponseOk`) are indirect-only and drop out. Replace every compact
  `HandlerError`/500 with the proper per-function ESipa error so a stray compact message can
  never kill the session — and stop there. `compactProfileInstallationResult` restore is
  **structurally impossible** for a direct-only eIM (it never sees smdpOid, StoreMetadataRequest
  or the full ISD-P AID), so it is rejected with a clear error rather than restored.
  `CompactOtherSignedNotification` restore is cheap and optional (it needs certificate storage
  the eIM does not keep today) — schedule only if A0.1 shows the card emitting compacts.

### A5.7 ES9+ client request conformance — S *(M6)*
- **SHALL-violation to fix.** SGP.22 v2.7 §6.5.1.1: "HTTP messages for ES9+ and ES11 SHALL not
  contain the `<JSON requestHeader>`." `es9p_client.cpp:37-41` injects
  `body["header"] = {functionRequesterIdentifier, functionCallIdentifier}` on all five
  functions, and `tests/test_eim.cpp:436` asserts the violating behaviour — fix both.
- Add the required `User-Agent` (§6.2: `gsma-rsp-lpad`, extra info allowed after a semicolon;
  the eIM plays the LPA role on ES9+' per SGP.32 §6) — `es9p_client.cpp:50-52` sends none.
  Close the response-header validation TODO at `es9p_client.cpp:65`.
- `HandleNotification` request body is exactly `{"pendingNotification": "<base64 DER>"}` with
  **no response message** defined (§6.5.2.9, §5.6.4 Table 44) — expect and accept 204.

### A5.8 Notification forwarding semantics — S *(M6)*
- §5.7.4: the eIM forwards on receipt of an ESipa.HandleNotification **or** a
  ProvideEimPackageResult containing a PendingNotification; for an OtherSignedNotification the
  target is the `NotificationAddress` in the NotificationMetadata — with no download-mode
  qualifier. This is why `es9p_client` survives direct-only.
- **Ordering note:** §3.7 Figure 27 draws the eIM acking the IPA *before* forwarding, with the
  IPA removing the notification on that ack; the procedure text imposes no ordering. Today
  `esipa_handler.cpp:483 → 456-471` forwards synchronously and then returns — safer against
  loss, but it puts a 10 s/60 s ES9+ timeout inside the ESipa response path. Keep the current
  ordering, document the trade-off, and make the timeout configurable.

---

## A6 — TLS, certificates, host agent, provisioning

### A6.1 PC/SC host agent — bearer relay (settled in R3) — M/L
- **Shape settled:** TLS terminates in-card, so the agent is a **bearer relay** in the
  classic SCP81 sense — it never sees plaintext HTTP and never composes an HTTP message.
  Requirements:
  - **CAT/BIP loop:** TERMINAL PROFILE negotiation, STATUS polling, FETCH / TERMINAL
    RESPONSE / ENVELOPE, and the BIP command set — OPEN CHANNEL (the agent resolves the
    requested destination via DNS and opens the TCP socket — toward the eIM's ESipa port
    *and* toward the SM-DP+ for the direct download; `icedemo-testlab.stg.ondemandconnectivity.com`
    is confirmed resolvable from the agent host), SEND DATA / RECEIVE DATA / CLOSE CHANNEL,
    EVENT DOWNLOAD (data available / channel status). SGP.32 Annex A.2 Table 26 lists the
    mandated command set.
  - `SELECT ISD-R` + `E1` FCI read (ipaeSupported/enabledProfile bits);
    `IpaeActivationRequest BF42`.
  - **ES10b command mode** via STORE DATA (SGP.22 §5.7.2): `BF55` GetEimConfigurationData
    (probe O2), `BF64` EuiccMemoryReset, and `BF57` AddInitialEim as scripted-recovery
    convenience (the operator has their own BF57 flow, A0.2).
  - A **local control endpoint** (HTTP on localhost: trigger-reset, refresh, set-MCC/PLMN,
    send-BF7F-APDU, status incl. open-channel/TLS-session observations) for the UI's rig
    controls and the M-D3 custom-order path.
- **What the agent is *not*:** it has no TLS stack of its own toward the eIM or the SM-DP+,
  no ES9+ client, and no BPP handling — the card does all of that inside the TLS tunnel.
  The former host-terminated-TLS branch is retired; its one useful leftover is diagnostic:
  the CustomIpaService header-advisory arms remain useful as bring-up probes — read
  `getIncomingDataContentType [7]` to learn what the applet believes the eIM sends, and call
  `setOutgoingDataContentType(contentTypeASN1) [8]` once so the applet emits DER (the two
  arms address opposite directions; a write cannot be read back).
- **Acceptance:** the agent activates the IPAe, sustains a full poll cycle (OPEN CHANNEL to
  the eIM, TLS ClientHello visible at the eIM with `server_name = eim.local.des.com`,
  request/response relayed, CLOSE CHANNEL), executes a BF55 read, and answers its control
  endpoint's status call.

### A6.2 eIM certificates to the §2.6.4.4 profile — M *(M1a; identity fixed in R3)*
- The shipped `config/sample_ssl_cert.crt` is **RSA 2048** and cannot satisfy a conformant
  IPA: §2.6.3.2 mandates `TLS_ECDHE_ECDSA_*` (TLS 1.2) / `TLS_AES_*_GCM_*` (TLS 1.3) and
  §2.6.4.4 permits only `ecPublicKey` on prime256v1 or brainpoolP256r1.
- **Concrete identity (operator-supplied):**
  - `eimIdType = oid`; **eimId = `1.3.6.1.4.1.3.66666.1.800.10`**;
    **eimFqdn = `eim.local.des.com`** (with `eimIdType != fqdn`, `eimFqdn [1]` SHALL be
    provided — §2.11.1.1.1; the R2 omit-rule applied only to the fqdn type).
  - **CERT.EIM.TLS:** ECDSA on the curve family of the anchor the card holds; per §4.3
    `CN = <eimId>` = the OID string, plus mandatory `C = <country>`; `keyUsage` critical =
    `digitalSignature`; SAN non-critical with `DNS:eim.local.des.com` **and**
    `RID:1.3.6.1.4.1.3.66666.1.800.10`; AKI present. **CN caveat:** TLS hostname
    verification normally matches SAN dNSName, so the OID-valued CN should be harmless —
    but the very first real-card handshake (A0.1 probe O2, early M1b) verifies it; if the
    card's stack matches CN, regenerate with `CN = eim.local.des.com` and record the §4.3
    deviation in `doc/conformance.md`. Certificates are cheap; the anchor stays fixed.
  - **CERT.EIM.ECDSA** (package signing) per §2.6.4.3, same CN rule, issued under the same
    operator chain.
  - The SNI name the card sends and the default TLS domain are both `eim.local.des.com`
    (A6.4).
- **Issuance:** the operator issues the chain under the anchor already provisioned on the
  card (`trustedPublicKeyDataTls`) — conformant per §2.7.3 ("this CA MAY be public or
  private"). The SGP.26 **v1.5** ZIP now in `doc/` carries no eIM certificates (v3.x-only)
  and is not needed here; its value is test material (track C).
- Extend `contrib/make_eim_certificate.sh` to generate both certificates to this profile
  from config (`eim_id`, `eim_id_type`, `eim_fqdn`, country, curve); wire into
  `config/eim.json`; startup warning when a non-EC or sample certificate is configured.

### A6.3 v1.2-complete EimConfigurationData — M
- Extend `gen_eim_configuration_data` to emit, for the fixed identity:
  `eimId [0]` = `1.3.6.1.4.1.3.66666.1.800.10` (UTF8String, dotted form),
  `eimFqdn [1]` = `eim.local.des.com` (**required** — `eimIdType != fqdn`),
  `eimIdType [2]` = oid, `eimSupportedProtocol [7]` = eimRetrieveHttps,
  `trustedPublicKeyDataTls [6]`, `euiccCiPKId [8]` (optional). **Omit
  `indirectProfileDownload [9]`** — presence flag, no false encoding; `eim_cfg.cpp:36-44`
  already omits it; add a comment and a unit test asserting tag `0x89` never appears.
- `trustedPublicKeyDataTls [6]` is `CHOICE { trustedEimPkTls SubjectPublicKeyInfo,
  trustedCertificateTls Certificate }` — wire `A6 { A0 <SPKI> }` or `A6 { A1 <Certificate> }`
  (AUTOMATIC TAGS: explicit [6] over the CHOICE). **The card already holds the operator's
  anchor**, so emitting [6] matters for *future* re-provisioning and for the `GET /` export
  the operator's BF57 flow consumes — populate it with the operator's anchor certificate
  (config `eim_tls_trust_cert`). It stays rotatable via a signed `updateEim`.
- **New config key `smdp_default_address`** (dev default:
  `icedemo-testlab.stg.ondemandconnectivity.com`): prefills the download form's matching-ID
  composer (`1$<smdp>$<matchingId>`, track B U3.3) and feeds test tooling. Grep-gate in CI:
  the FQDN literal appears in config files only, never in `src/` or `webui/`.

### A6.4 ESipa TLS server: SNI, suite pinning, version floor — M *(M1a)*
- **Normative level, stated honestly:** §2.6.5 says "the eIM Server and the IPA **SHOULD**
  support this mechanism. An eIM Server and an IPA that support this mechanism SHALL comply
  with this section." The operator has elected to support it, which makes the section's rules
  binding on us: support the `server_name` extension to select the certificate; abort an
  unrecognized FQDN with a **fatal `unrecognized_name(112)`** alert; serve a default-domain
  certificate when `server_name` is absent — the default domain is **`eim.local.des.com`**,
  which is also the SNI value the card sends (= `eimFqdn`); keep domain names within DNS
  length limits.
- **Implementation.** Switch `esipa_server.cpp:140` from the `cert_path/key_path` constructor
  to `SSLServer(const std::function<bool(SSL_CTX&)>&)` (`third_party/httplib.h:1926/9248`),
  then in the callback: `SSL_CTX_use_certificate_chain_file` + `SSL_CTX_use_PrivateKey_file`,
  `SSL_CTX_set_min_proto_version(TLS1_2_VERSION)`,
  `SSL_CTX_set_cipher_list` / `SSL_CTX_set_ciphersuites` pinned to the mandated suites,
  `SSL_CTX_set1_groups_list`, and
  `SSL_CTX_set_tlsext_servername_callback` + `SSL_CTX_set_tlsext_servername_arg` selecting
  cert/key per requested name.
- **Trap:** the callback constructor applies **no defaults**, unlike the path constructor.
  Re-apply what `httplib.h:9195-9199` sets — `SSL_OP_NO_COMPRESSION |
  SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION` — plus `SSL_OP_CIPHER_SERVER_PREFERENCE`, and
  note the callback receives a CTX built from `TLS_method()` rather than
  `TLS_server_method()`. Add a ctest asserting the negotiated floor is still TLS 1.2 after the
  switch.
- **Case-insensitivity:** SGP.22 §6.2 NOTE warns that devices typically lowercase the SNI FQDN
  but are not mandated to — the servername callback must compare case-insensitively.
- **Curves:** default `esipa_ssl_groups` to `"P-256"`, widened to
  `"P-256:brainpoolP256r1"` when a brainpool leaf is configured (a TLS 1.2 ECDSA
  brainpoolP256r1 certificate requires that group to be offered). Note that some OpenSSL
  builds reject `brainpoolP256r1tls13`.
- **New config keys:** `esipa_ssl_chain`, `esipa_ssl_groups`, `esipa_ssl_strict_sni`,
  and a server-name → cert/key map for multi-name serving.
- **Verification (V5.2):** `openssl s_client -servername <fqdn> -ciphersuites …
  -cipher ECDHE-ECDSA-AES128-GCM-SHA256`, plus an unknown-name run expecting
  `unrecognized_name`. No GSMA conformance test covers §2.6.5 — SGP.33-3 v1.2 has zero SNI
  references — so the rig checklist is the only verification.

### A6.5 Real-eUICC security defaults — M *(M8)*
- Flip `consumer_euicc` to **false** in `config/eim.json` (true in `eim.dev.json`) so EPR
  signature verification is on; extend `verify_euicc_cert` with validity-period,
  basicConstraints and keyUsage checks; confirm the configured root CI covers the card's chain
  — run that check offline against A0.1's captured A5/A6 certificates at M1b, not at M8.

### A6.6 Signing-rule KATs — S
- The code already signs `DER(euiccPackageSigned) || '84'-TLV(token)`. Add KATs including the
  **zero-token case asserting the literal suffix `84 01 00`** (add an "unconfigured" token
  state distinct from value 0 — the DB seeds 1), plus a known-answer test from the SGP.33-3
  Annex D `ENABLE_PROFILE1` fixture.

---

## A7 — Vendor extensions

### A7.1 ipaconfig (`EA`) regression fence — S
- Pin the vendor facility's wire behaviour with fixtures **before** A2.3 lands: under v1.2
  framing `ipaConfigRequest EA` stays a GetEimPackageResponse arm and `ipaConfigResult EA` is
  an EimPackageResult arm inside the BF50 SEQUENCE.

### A7.2 DECISION M-D3: CustomIpaService transport — bridge APDU primary
- BF7F is, by the vendor module's own comment (`.asn:15`), the "interface between IPAeService
  applet and IPAe applet" — an intra-device interface. With an SCP81-style host agent already
  speaking APDUs to that applet, **the agent is the natural carrier**: custom orders are
  submitted through the agent's control endpoint (A6.1). The signed ESipa vendor arm (the
  former option (a)) remains a possible later addition if the applet turns out to route it,
  but it is no longer on the critical path and needs no vendor confirmation to proceed.

### A7.3 `custom` facility implementation — M *(reduced from L)*
- Implement the catalogue **verbatim from the `.asn` file**, with three encoding facts that
  were machine-derived against X.690 and must be honoured:
  - **Framing is three levels:** `BF7F <len> A0 <len> <arm TLV>`. The wrapper's single
    component is an untagged CHOICE, so automatic tagging applies **explicitly** — the `A0`
    comments at `.asn:18/21` are correct. Emitting `BF7F { arm }` without the `A0` is wrong.
  - **Arm numbering is per-direction.** `storeProfileMetaDataRequest` is request arm
    `[37]` = `BF25` but result arm `[14]` = `8E` — the only arm whose request and result
    numbers differ, and not forced by a collision. The codec's arm table must be keyed per
    direction; one bidirectional map cannot express it. (The request arm's `[37]` IMPLICIT
    over `StoreMetadataRequest`, itself `[37] SEQUENCE`, is another no-op re-tag: the bytes
    are the unmodified SGP.22 `BF25` TLV. The read-back arm `[15]` returns `AF { BF25 … }`.)
  - **The one inconsistent tag is decode-only, so leniency settles it.** Of 44 arms, 43 agree
    with the DER identifier derived from X.690; the exception is the
    `getAndResetIPAdStateChange` **result** `[19]`, commented `93` where the derivation gives
    `B3` (constructed, because the result type is a SEQUENCE) — and the file's own `[15]`
    comment `AF` proves the author does set the constructed bit correctly elsewhere. Since this
    arm is a *result*, the eIM only ever decodes it: **accept both `93` and `B3`**, and record
    which the card actually emits. No decision needed, no vendor dependency.
    Inner encoding: because `eimId` carries an explicit `[0]`, automatic tagging is off for
    that SEQUENCE, so `stateChangeCause` keeps the UNIVERSAL INTEGER tag `02` — the wire is
    `B3 { 02 <cause> [80 <eimId>] }`, not `80 <cause>`.
- `customIpaProfileDownload` is a 1:1 wrapper of `ES10b.LoadBoundProfilePackage` (SGP.22
  §5.7.6: blocks of ≤255 bytes; §2.5.5's segmentation list; the block number resets at each
  segment, which is why `blockNumber` is an explicit field).
- **Acceptance:** table-driven encode/decode tests for all arms; `isIpaeActive` and
  `getIpaeAppletVersion` round-trip against the real card through the agent.

---

## A8 — JSON removal / containment outside ES9+

### A8.1 M-D4: scope — **signed off at Tier 3**
- **Tier 1 (wires):** ESipa ASN.1-only (done); ES9+ keeps SGP.22 JSON for notification
  forwarding. Remaining: the ESipa JSON-binding 501 stubs reply `text/plain` instead of
  `application/json` `{}` (M9).
- **Tier 2 (stored truth):** DER. **One** storage migration, at **M5**, shared with track B
  (U1.3): `rest.orderJson` → `orderDer BLOB` + `payloadKind`, `rest.outcome` → `resultDer
  BLOB` + `resultClass/resultCode`, `work` likewise. Orders validated and encoded at create
  time (fixing the lazy-validation/burned-counter class); counterValue and eimTransactionId
  stay out of the stored template and are patched in at build. M9 keeps only outcome
  regeneration and the conformance write-up.
- **Tier 3 (invisible internals, JSON stays):** `config/eim.json`, SQLite convenience columns,
  the ES9+ envelope. Confirmed by the operator.

### A8.2 Conformance deviation record — S
- `doc/conformance.md`: SGP.32 §6 requires both ESipa bindings; this eIM implements ASN.1
  only (JSON endpoints answer 501). Record alongside it: the SM-DS (M-D8) and
  confirmation-code (M-D9) descopes, the indirect-download descope (M-D12), the 204 inference
  chain (A2.5), SNI implemented to §2.6.5's conditional SHALLs with no GSMA test coverage, the
  §2.11.1.1.2 vs §3.4.2 contradiction (A3.6), and the §4.1 vs §2.11.1.2 minimizeEsipaBytes
  scoping contradiction (A4.4).

---

## Interfaces to the other tracks

- **Track B:** all ESipa rx/tx funnels through the single `handle_asn1_request` choke point —
  the event bus attaches there. The `EsipaMessageFromEimToIpa` interpreter tables are authored
  directly in the U3.1 schema format. Order forms gain `setDefaultDpAddress`,
  `configureImmediateEnable`, eDR filters, and the activation-code download trigger; custom
  orders route through the agent control endpoint (A7.2). A3.5's per-facility timeout is what
  keeps a live download from being force-finished under the UI.
- **Track C:** A0.1 fixtures and A6.6 KATs seed the corpus; A0.3's live smoke is gate G2; the
  `asn1tools` cross-check doubles as A1.2's module-cleanliness check; A6.4's SNI has no GSMA
  test, so V5.2's checklist is its only verification.
