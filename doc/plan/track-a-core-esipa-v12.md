# Track A — Core eIM migration to SGP.32 v1.2 ASN.1

Scope: the eIM server proper (ESipa wire, eUICC package build/sign/verify, ES9+ boundary,
IPAe interop, vendor extensions, JSON removal). The demo UI and live-event transport are
track B; the test harness, rig and risk register are track C. Sizing: **S** < 0.5 day,
**M** = 1–3 days, **L** > 3 days.

Baseline (verified): the branch already serves the ESipa ASN.1 binding (single
`POST /gsma/rsp2/asn1`, one DER `EsipaMessageFromIpaToEim` per request; the JSON ESipa
binding answers 501) and ES9+ stays SGP.22 JSON with byte-identical DER passthrough. What
it speaks today is a **v1.0/v1.2 hybrid dialect**: v1.0 framing for BF50/BF3D/BF4F, v1.0
IpaEuiccData layout expectations, no acks/seqNumbers, no eimTransactionId — plus v1.2
fallback-attribute PSMOs and the vendor `EA` ipaconfig facility. The migration is mostly
*framing and bookkeeping*, not a transport rewrite.

---

## A0 — Ground truth against the real eUICC (first; everything keys off it)

### A0.1 Live-card probe and golden capture
- **What:** bring up the current eIM against the real IPAe in the PC/SC reader (via the
  bridge, A6.1 — obtain the vendor's existing tooling first, master plan §5). Capture at
  least one full poll cycle **at the eIM's ESipa handler** (the existing hex-dump choke
  point in `esipa_server.cpp` — capture there regardless of whether the bridge can see
  plaintext): exact `GetEimPackageRequest` DER, `ProvideEimPackageResult` DER, a
  `HandleNotificationEsipa` DER, `User-Agent` and `X-Admin-Protocol` values, and an
  `IpaEuiccDataResponse`. Probe the eDR with tagList entry **`A8`** for ipaCapabilities
  (the SGP.32 v1.2 §2.11.1.2 value) *and additionally* `88` (the byte currently baked into
  `create_card_init_orders`, `src/esipa_handler.cpp:193`) to characterize which one the
  card honors — unknown tagList tags are ignored without error, so requesting only the
  wrong one silently returns nothing. Store captures under `tests/fixtures/live/`. Decode
  `ipaCapabilities`: record the `ipaFeatures` bits — especially `minimizeEsipaBytes`,
  `eimDownloadDataHandling`, `eimCtxParams1Generation`, `indirectRspServerCommunication` —
  and `ipaSupportedProtocols`.
- **Why:** three plan-critical unknowns are only answerable from the card: (a) v1.0-hybrid
  vs true v1.2 framing for BF50/BF3D/BF4F; (b) `minimizeEsipaBytes` (decides whether A5.6
  compact-restore is needed at all); (c) re-delivery behavior for unacknowledged results
  (urgency of A3).
- **Acceptance:** fixtures checked in; one-page dialect matrix (message → observed
  framing) in `doc/ipae-dialect.md`; capability bits recorded; the honored
  ipaCapabilities tagList byte recorded.
- **Size:** M (S if the vendor bridge exists and works).
- **Prerequisite:** the M1 takeover step below — with the card associated to the incumbent
  eIM, packages signed by this eIM fail verification on-card until identity/counter are
  aligned.

### A0.2 eIM identity takeover (new — blocker without it)
- **What:** the card was operated against the vendor's Erlang eIM and almost certainly
  arrives associated with that eIM identity; an eUICC with an associated eIM refuses
  unsigned configuration (SGP.32 §2.10.1). Two paths:
  (a) **reuse**: import the incumbent's `eimId`, SK.EIM.ECDSA, current `counterValue` and
  `associationToken` — point `eim_key`/`eim_id` in `config/eim.json` at the incumbent
  credentials and seed the `euicc` table via the existing `euicc` facility
  (`doc/examples.md`) with the card's counter/token;
  (b) **re-provision**: a `deleteEim` signed by the OLD eIM (or
  `EuiccMemoryReset(resetEimConfigData)` via the bridge's ES10b mode, A6.1), then
  `ES10b.AddInitialEim` with this eIM's data (`lastEimDeleted` re-opens AddInitialEim per
  §2.10.2).
- **Acceptance:** one PSMO package signed by this eIM verifies on the card
  (EuiccPackageResult returned, not a signature/counter error); the decision + credentials
  handling recorded in `doc/demo-rig.md` (track C, V5.3 runbook).
- **Size:** S–M (dominated by obtaining credentials — operator action).

### A0.3 Regression gate definition (used by every later step)
- **What:** script the "still works against the card" gate: (1) `ctest` all green;
  (2) live smoke: fresh EID triggers the two card-init auto-orders
  (`esipa_handler.cpp:190-198`) and both complete `done` with ok outcomes; (3) one
  enable+rollback / disable PSMO round trip; (4) if a test activation code is available,
  one indirect download completes with `successResult`. Ships as `contrib/live_smoke.sh`
  driving the REST API initially; **ported to `eimopctl` at M5** when the JSON REST API
  goes default-off (track B, U1.5).
- **Acceptance:** exits 0 against the current branch before any migration change lands.
- **Size:** S.

---

## A1 — ASN.1 module strategy and codec

### A1.1 DECISION D1: keep the hand-rolled TLV codec; no ASN.1 compiler codegen
- **Recommendation (decide now; revisit trigger recorded):** keep `src/tlv.cpp` +
  `src/esipa_tags.hpp` + hand-checked shapes. Do **not** introduce asn1c/OSS codegen.
- **Why:** (a) the passthrough architecture (SM-DP+/eUICC DER blobs re-emitted
  byte-identical) is exactly what keeps eUICC/SM-DP+ signatures valid; a
  decode-to-struct/re-encode pipeline risks byte-exactness everywhere and forces a rewrite
  of es9p passthrough, crypto inputs and asn1_interp. (b) the v1.2 module in-repo is not
  compilable as-is (duplicate `VendorSpecificExtension` vs its own IMPORTS, open types,
  PDU aliases); asn1c handles SGP.22's information-object patterns poorly. (c) the wire
  deltas are ~25 well-understood tag/shape changes; `EXTENSIBILITY IMPLIED` is naturally
  satisfied by the lenient hand parser. Safety comes from A1.4 hardening + track C's
  fixtures and `asn1tools` cross-check (gate G5), which give an *independent* oracle.
- **Acceptance:** decision + revisit trigger ("two or more A2 steps ship encoding bugs the
  fixtures did not catch → re-evaluate codegen for the decode direction only") recorded in
  `doc/asn1-strategy.md`.

### A1.2 Reference modules cleanup (reference-only, never compiled)
- **What:** replace `asn1/SGP32Definitions.asn1` (v1.0) with the official v1.2 module from
  SGP.32 v1.2 Annex C; archive the v1.0 file as `asn1/archive/SGP32Definitions-v1.0.asn1`
  for diffing. Split the vendor file: create `asn1/VendorExtensions.asn` with only the
  vendor blocks (CustomIpaService BF7F, IpaConfigRequest/Result `EA`, the OID-keyed
  extension block), import conflict fixed; keep the original
  `sgp.32-1.2-Final_IPAe_configuration.asn` untouched as the vendor-provided artifact.
  Document the manual sync rule (tags.hpp / handlers / asn1_interp reference .asn
  file+line) in `doc/asn1-strategy.md`; note the Annex D erratum (`BF64` =
  EuiccMemoryReset, `BF5F` = GetConnectivityParameters — take tags from Annex C only).
- **Acceptance:** `grep -c configureAutoEnable asn1/SGP32Definitions.asn1` = 0; vendor
  module compiles in `asn1tools` with zero errors (doubles as track C's V3 bootstrap).
- **Size:** M.

### A1.3 esipa_tags.hpp completion for v1.2
- **What:** add named constants for every tag the migration touches
  (`0x8B/0x8D/0x8E`, `BF42` IpaeActivation, `BF55` GetEimConfigurationData, `BF56`
  GetCerts, `BF58` ProfileRollback, `BF5A` ImmediateEnable, `BF5B..BF5F` emergency/
  connectivity family, `BF64` EuiccMemoryReset, `BF65` SetDefaultDpAddress, `BF7F`
  CustomIpaService, `E1` ISDRPropTemplateIoT), and replace the raw literals scattered in
  rest_utils/esipa_handler (`0x90` ipaMode, `0xB4` iotSpecificInfo, `0xFA`
  resilienceBehavior, `0x9F7B/0x9F26/0x9F67` profile flags).
- **Acceptance:** `grep -nE '0x(8D|8E|90|B4|FA)\b' src/*.cpp` shows no raw protocol-tag
  literals outside esipa_tags.hpp; build green.
- **Size:** S.

### A1.4 TLV codec + HTTP-layer hardening (behavior-preserving)
- **What:** (a) fix the theoretical `offset + len` overflow in `src/tlv.cpp` with an
  explicit `len > data.size() - offset` check; (b) enforce a configurable request-body
  size cap **at the ESipa HTTP layer** (`httplib` payload limit in `esipa_server.cpp`,
  bounding only IPA→eIM traffic) — NOT inside `Tlv::parse`: the BoundProfilePackage from
  the SM-DP+ *is* re-parsed through the codec (`esipa_handler.cpp:367`) and a global parse
  cap would abort large downloads mid-flight; (c) add a nesting-depth cap for
  `children()` walks used by asn1_interp; (d) where signatures are verified, verify over
  the **original received value bytes** (slice of the request body), not re-encoded TLVs —
  touchpoints: `crypto::verify_euiccPackageResultSigned` callers in
  `esipa_handler.cpp:650-709`. BER-lenient read + DER re-encode currently means a card
  emitting legal-BER-but-not-DER results fails verification silently as
  `euiccSignatureInvalid`.
- **Acceptance:** new `tests/test_tlv.cpp` cases (hostile 8-byte length, deep nesting,
  non-minimal-length round-trip documenting the re-encode difference) pass; test_crypto
  passes with a non-minimal-length EPR fixture; a large BPP still flows through the
  download path.
- **Size:** M.

---

## A2 — ESipa message framing: v1.0-hybrid → v1.2 (message by message)

General mechanism: config key `esipa_v10_compat` (bool, default **false**; set from the
A0 dialect matrix). Decoders always accept v1.2 and, where disambiguation is
deterministic, tolerate v1.0 when the flag is set. Encoders always emit v1.2.
`src/asn1_interp.cpp` tables change **in the same commit** as each handler change — via
the single-source schema (track B, U3.1), which lands at M3 before/with these table
changes so nothing is authored twice.

### A2.1 GetEimPackageRequest (BF4F) v1.2 parse
- **What (`esipa_handler.cpp:519-540`):** parse `eidValue 5A`, `notifyStateChange [0]`
  (NULL), **new** `stateChangeCause [1]` (INTEGER enum), `rPLMN [2]` (moves from [1]).
  Tolerate/ignore the vendor `[PRIVATE 11]` field and unknown trailing tags
  (EXTENSIBILITY IMPLIED). v1.0-compat: when the flag is set and tag `81` has length 3,
  treat as rPLMN (a StateChangeCause INTEGER is 1 octet; a PLMN is 3). Validate the
  conditional: `stateChangeCause` is mandatory when `notifyStateChange` is present —
  a violation is logged and tolerated (lenient), pinned by a test. Implement
  `notifyStateChange`: mark cached device info stale and auto-queue **one** `edr` refresh
  order — only if no auto-queued edr for that EID is already in status new/work, and
  rate-limited per EID (a card resetting repeatedly during bridge development must not
  queue an unbounded stream); record `stateChangeCause` into the `device` table for the
  UI.
- **Acceptance:** unit test with stateChangeCause + rPLMN; dedup test (three polls with
  notifyStateChange → one queued edr); device page shows both fields; live smoke green.
- **Size:** M.

### A2.2 GetEimPackageResponse error handling + EID validation
- **What:** validate the incoming EID: absent → `missingEid(4)`; not 16 octets →
  `invalidEid(3)`; unknown with auto-registration disabled → `eidNotFound(2)`; else keep
  today's behavior (auto-register + card-init orders) and `noEimPackageAvailable(1)` on an
  empty queue. Config `eid_auto_register` (default true — demo-friendly).
- **Why:** v1.2 extends the eimPackageError enum; wrong-EID → `eidNotFound` is the one
  externally-testable SGP.33-3 error path.
- **Acceptance:** unit tests for all four codes; SGP.33-3-derived wrong-EID sequence
  passes on the ASN.1 binding.
- **Size:** S.

### A2.3 ProvideEimPackageResult (BF50) request re-framing — the big one
- **What (`esipa_handler.cpp:712-804`):** v1.2 shape is
  `BF50 SEQUENCE { eidValue 5A OPTIONAL, eimPackageResult EimPackageResult }` where
  `eimPackageResult` is an **untagged CHOICE member** — the chosen alternative
  (`euiccPackageResult BF51`, `ePRAndNotifications 30`, `ipaEuiccDataResponse BF52`,
  `profileDownloadTriggerResult BF54`, `eimPackageResultResponseError A0`, vendor
  `ipaConfigResult EA`) appears **directly under BF50; v1.2 adds no extra nesting
  level**. A v1.2 BF50 carrying a bare euiccPackageResult with no eidValue is
  byte-identical to the v1.0 encoding. Rework `handle_provideEimPackageResult`:
  1. If the first child is `5A`, consume `eidValue` (use for `device_touch` and as a
     work-item recovery key alongside pid/eimTransactionId).
  2. Dispatch on the remaining child's tag directly. **Dialect handling is per-arm, not
     per-message:** `5A` present or `A0` error arm ⇒ v1.2-only shapes; a bare `02` INTEGER
     ⇒ the v1.0-only `eimPackageError`; the `30` arm is the one genuine same-tag case —
     decode its notificationList as `A0` PendingNotificationList (v1.2), falling back to
     the old `BF2B` RetrieveNotificationsListResponse unwrapping only under
     `esipa_v10_compat` (distinguished by the 30-sequence's *second* child: `A0` vs
     `BF2B`); `BF51/BF52/BF54/EA` arms are dialect-identical at this level and need no
     flag.
  3. `eimPackageResultResponseError A0`: decode the SEQUENCE
     `{ eimTransactionId 80 OPT, code 02 }`; map to outcome keyed by the echoed
     eimTransactionId when present.
- **Why:** SGP.32 v1.2 §6.3.2.7 — the single largest wire-breaking change; everything the
  card sends after executing a package arrives here.
- **Acceptance:** unit tests: v1.2-framed EPR (with and without leading 5A),
  EPR+notifications (both notificationList encodings), IpaEuiccDataResponse,
  eimPackageResultResponseError, vendor EA result — each finishing the right order; the
  A0 golden capture decodes; interp renders each; live smoke green.
- **Size:** L.

### A2.4 ProvideEimPackageResultResponse re-framing + acknowledgements slot
- **What (`esipa_handler.cpp:798-803`):** response becomes a CHOICE:
  `BF50 { BF53 SEQUENCE OF [0] INTEGER }` (eimAcknowledgements, A3.2),
  `BF50 { 30 00 }` (emptyResponse — replaces today's empty-content BF50), or
  `BF50 { 02 xx }` (provideEimPackageResultError: eidNotFound/invalidEid/missingEid).
  Until A3 lands, emit `emptyResponse`.
- **Acceptance:** wire test asserts `BF50 30 00` (pre-A3) and `BF50 BF53 ...` (post-A3);
  card accepts the response (live smoke).
- **Size:** S.

### A2.5 HandleNotificationEsipa (BF3D) explicit wrappers + 204
- **What (`esipa_handler.cpp:483-516`, `esipa_server.cpp:60-68`):** v1.2 content is
  `pendingNotification [0] A0 { <PendingNotification alt> }` or
  `provideEimPackageResult [80] BF50 { ... }`. Outer child `A0` → unwrap, run
  `handle_pendingNotification` on its single child; outer `BF50` → route to A2.3
  (rejecting ePRAndNotifications here as invalidPackageFormat, per spec). v1.0-compat
  (flag): keep the flattened detection for BF37/30 first-children. Compact-shaped `A0`
  content is rejected gracefully per A5.6, never 500. HTTP response becomes
  **204 No Content** (v1.2-valid, v1.3-mandated) with config fallback to 200 if the card
  or bridge chokes (decision D10).
- **Acceptance:** unit tests for both wrappers; capture-derived fixture decodes; the IPAe
  accepts 204 in live smoke.
- **Size:** M.

### A2.6 InitiateAuthenticationRequestEsipa: eimTransactionId + optional inputs
- **What (`esipa_handler.cpp:209-257`):** parse optional `eimTransactionId [2]`; when
  present, correlate to the ProfileDownloadTriggerRequest that carried it (new
  `work_pickup_by_eim_tid`); unknown id → `invalidEimTransactionId(52)`. Make
  `smdpAddress`/`euiccInfo1` truly optional: fill from the A5.3 session cache / stored
  device data (needed for `eimDownloadDataHandling` IPAs); graceful distinct error until
  A5 lands. Extend error mapping beyond hardwired 127 (A5.4).
- **Acceptance:** trigger with eimTransactionId → initiateAuthentication with the same id
  binds to the same order; wrong id → error 52.
- **Size:** M.

### A2.7 IpaEuiccDataResponse + IpaEuiccData v1.2 layout
- **What (`esipa_handler.cpp:747-771` + `capture_ipa_euicc_data` +
  `rest_utils.cpp:1387-1432`):**
  - Error arm: accept `A1 SEQUENCE { eimTransactionId 80 OPT, code 02 }` (v1.2) and keep
    plain `81` INTEGER as permanent leniency (the existing dual-dialect arm); add
    `ecallActive(104)` to the outcome vocabulary.
  - Data arm: read `notificationsList A0` (PendingNotificationList — feed each entry
    through `handle_pendingNotification` so notifications fetched by edr are actually
    forwarded), `defaultSmdpAddress 81` (was 80), `euiccPackageResultList A2` (iterate
    through the A2.3 EPR handler — orphan EPRs finish their orders via the pending-package
    registry, A3.1), `eimTransactionId 87`. Keep BF20/BF22/83/84/A5/A6/A8/A9 as-is.
  - v1.0-compat: `80` = defaultSmdpAddress, `BF2B` = old notificationsList (flag-gated).
  - Fix the **request side** too: change the card-init edr tagList
    (`esipa_handler.cpp:193`) and the web-UI EDR checkbox list from `88` to `A8` for
    ipaCapabilities per §2.11.1.2 — gated on the A0.1 matrix if the real card turns out to
    require `88` (response-side decoding already tolerates both).
- **Acceptance:** A0 capture decodes into correct device.info; unit tests for both error
  encodings; euiccPackageResultList entries finish pending orders; card-init returns
  ipaCapabilities with the corrected tagList against the real card.
- **Size:** M.

### A2.8 HTTP layer conformance touches
- **What (`esipa_server.cpp`):** (a) log + expose `User-Agent`
  (`gsma-rsp-ipad|gsma-rsp-ipae`) into device state — don't enforce; (b) accept
  non-`gsma/rsp/v2.1.0` `X-Admin-Protocol` values leniently behind
  `admin_protocol_strict` (default strict = today's 400) and always echo
  `gsma/rsp/v2.1.0` (the pinned value is confirmed correct for v1.2; v1.3 changes
  semantics, so leniency future-proofs).
- **Acceptance:** test additions for UA logging and lenient header handling.
- **Size:** S.

---

## A3 — Result bookkeeping: seqNumbers, acknowledgements, counters

### A3.1 Per-eUICC sequence-number store + pending-package registry + verification order
- **What:**
  - Add `seqNumber INTEGER NOT NULL DEFAULT 0` to the `euicc` table via the new
    schema-migration machinery (introduce `PRAGMA user_version`-based migrations in
    `db.cpp` first — `db::init` today only does `CREATE TABLE IF NOT EXISTS`; every later
    schema change in this plan uses it).
  - Add a **persistent pending-package registry** table
    `pending_package(eid, counterValue, eimTransactionId, resourceId, createdAt)`: today
    the volatile `work` table is cleared at startup with in-flight orders force-finished,
    so a late EPR for a package built before an eIM restart could never be matched or
    counter-verified. Rows are written at package build, consumed on EPR match, expired
    with the order.
  - In the A2.3 EPR path implement the spec order (§3.3.1 step 11): verify eUICC signature
    → locate pending package by counterValue/eimTransactionId (work table, then registry)
    → require `seqNumber > stored` else discard-but-ack → update stored seqNumber →
    process results. Parse `seqNumber [3]` out of EuiccPackageResultDataSigned (currently
    ignored).
  - **Rollback second-EPR rule (§3.3.2, §5.9.16):** after `ES10b.ProfileRollback` the
    eUICC issues a *second* EPR with the **same** eimId/counterValue/eimTransactionId, an
    **incremented** seqNumber and an appended `rollbackResult [12]` — possibly after the
    first EPR already finished the order. The replay logic must accept it (same counter,
    higher seq, rollbackResult present), append/annotate the order outcome, and emit a
    distinct event so the UI can show the superseded state (track B, U4.3).
  - Change the counter check from equality-with-global-stored to equality-with-the-counter
    recorded for the built package (stored at build time) so a re-polled/rebuilt package
    cannot desync verification.
- **Acceptance:** unit tests: replayed EPR (same seq) discarded-but-acked; out-of-order
  seq discarded; rebuilt-package counter verifies; rollback second-EPR accepted and
  annotated; EPR arriving after an eIM restart still finishes its order via the registry.
- **Size:** M–L.

### A3.2 EimAcknowledgements emission
- **What:** collect seqNumbers of everything processed in one ProvideEimPackageResult
  call — the EPR's own plus each notification's (`NotificationMetadata BF2F →
  seqNumber [0]`, also inside ProfileInstallationResult metadata) — including discarded
  items, and return them as `BF50 { BF53 { 80 xx ... } }` per A2.4. Never ack on the
  HandleNotificationEsipa path. Persist the acked set per EID only for UI/debug.
- **Why:** SGP.32 §5.14.6; without acks the card never removes stored EPRs/notifications
  and may re-deliver forever. SGP.33-3 checks ack order matches request order.
- **Acceptance:** SGP.33-3 Annex D-derived fixture produces acks matching request seq
  order; live smoke shows the card stops re-delivering after ack.
- **Size:** M.

### A3.3 eimTransactionId plumbing + correlation preference
- **What:** rename the package-structure `transactionId` to `eimTransactionId` in
  code/comments (tag unchanged; SM-DP+ TransactionId stays distinct); include it in built
  EuiccPackageSigned (done), IpaEuiccDataRequest (A4.4), ProfileDownloadTriggerRequest
  (A5.1), vendor IpaConfigRequestSigned (done). All result paths prefer eimTransactionId
  matching over pid matching where present (fixes the pid-only IpaEuiccDataResponse pickup
  fragility across reconnects/NAT).
- **Acceptance:** edr order completes when the result arrives on a new connection
  (client-socket switch simulated in test_eim).
- **Size:** M.

### A3.4 Dispatch determinism + euicc-facility fix (small standing defects)
- **What:** (a) `db::work_fetch` has no ORDER BY — with several queued orders per EID the
  delivery order relies on SQLite row order; add `ORDER BY rowid` (creation order) and a
  test. (b) the `euicc` facility overwrites the outcome per param in a multi-param order
  (`db.cpp:787-788`) keeping only the last result — accumulate instead; visible in the
  UI's batched "Update Applet Parameters" form.
- **Size:** S.

---

## A4 — eUICC Package (PSMO/eCO/eDR) v1.2 completion

Note: the JSON order dialect is **not** extended for v1.2 — at the same milestone (M5)
the operator channel becomes DER-native and the JSON REST API goes default-off (track B,
D6). `rest_utils`' converters survive as the **builder library** invoked at create time
(shared by `eimopctl`, the server's auto-orders, and golden-fixture generation); no dual
member names, no `contrib/rest_api_*_schema.json` updates, no tryme-script ports — the
stale contrib scripts are marked deprecated and replaced by `eimopctl`.

### A4.1 PSMO set completion and renames
- **What (`rest_utils.cpp:36-169, 1166-1203`):** add the `setDefaultDpAddress` encoder
  (`BF65 SEQUENCE { defaultDpAddress UTF8String }`, empty = clear) and its result decoder;
  rename `configureAutoEnable` → `configureImmediateEnable` in the builder library
  (tags unchanged, field names per v1.2).
- **Acceptance:** round-trip tests; card executes setDefaultDpAddress (result ok or a
  spec error, not unknownOrDamagedCommand — live check).
- **Size:** M.

### A4.2 Package ordering-constraint validation at build time
- **What:** reject (outcome `badPsmo`) packages with >1 enable, >1 disable,
  listProfileInfo after enable/disable/delete, or enable-with-rollback combined with
  delete (conservatively blocked; the spec forbids deleting the rollback target).
- **Why:** §2.11.1.1.3 — an invalid combination currently burns a counter value and fails
  on-card with a confusing per-op error.
- **Size:** S.

### A4.3 Result-enum vocabulary extension (decoders)
- **What (`rest_utils.cpp:939-1001`):** extend EnableProfileResult
  (+disallowedByPolicy 3, catBusy 5, rollbackNotAvailable 20), DisableProfileResult
  (+3, 5), DeleteProfileResult (+3, 20, returnFallbackProfile 21), AddEimResult
  (+associatedEimAlreadyExists 2), EuiccPackageErrorCode (+ecallActive 104); decode
  `EimIdInfo.eimIdType` at `82` (v1.2) with `84` fallback (v1.0). Treat all result enums
  as **open integers**: unknown value → `unknown(<n>)`, never a throw (v1.3 adds codes).
- **Acceptance:** table-driven test over the full Annex C enum catalogue.
- **Size:** M.

### A4.4 IpaEuiccDataRequest (edr) v1.2 fields
- **What (`rest_utils.cpp:1235-1259`):** rename `euiccCiPKId` →
  `euiccCiPKIdentifierToBeUsed`; add `searchCriteriaNotification [1]`,
  `searchCriteriaEuiccPackageResult [2]`, `eimTransactionId [3]` (auto-generated). The
  UI's edr form grows the two filter groups (track B, U3.3).
- **Why:** the v1.1 searchCriteria split — the v1.0 single-criteria shape no longer exists
  on the wire; filters enable targeted notification/EPR recovery.
- **Size:** M.

### A4.5 listProfileInfo defaults + ProfileInfo v1.2 fields
- **What:** empty tagList → emit none (card applies its spec default); extend the
  ProfileInfo decoder and `capture_profiles_from_outcome` with `ecallIndication 9F7B`,
  `fallbackAttribute 9F26`, `fallbackAllowed 9F67`; extend the card-init listProfileInfo
  tagList with `9F269F679F7B` so the device page shows fallback/ecall state.
- **Size:** S.

### A4.6 eCO / EimConfigurationData build-time validation
- **What:** verify `eim_configuration_data_to_asn` (`rest_utils.cpp:301-392`) against the
  v1.2 module; add rules: addEim requires eimId+counterValue+eimPublicKeyData; eimFqdn
  required iff eimIdType ≠ fqdn; updateEim forbids associationToken and counter-lowering
  without a new key (outcome `badEco`).
- **Size:** S.

---

## A5 — Profile download path (indirect via IPAe) + ES9+ boundary

Invariant: **ES9+ stays SGP.22 JSON, isolated behind es9p_client's base64-DER
passthrough.** Nothing here transcodes; the ESipa side stays DER end-to-end.

### A5.1 ProfileDownloadTriggerRequest v1.2
- **What (`esipa_handler.cpp:549-568` + builders):** generate an eimTransactionId per
  download order, emit as `[2]`; support trigger kinds: activation code (today),
  `contactDefaultSmdp [1] NULL`, and the empty trigger (no profileDownloadData — legal
  only when the IPA advertises `eimDownloadDataHandling`; gate on stored capabilities,
  keep the AC at the eIM for A5.3). **`contactSmds` is descoped (decision D8):** no ES11'
  client exists or is planned; the order kind is rejected at create with a clear message,
  the UI form is gated off, and a DS-bound session arriving at ESipa gets a defined error
  (`undefinedError` + log) rather than undefined behavior. Recorded in
  `doc/conformance.md`.
- **Acceptance:** unit tests for the three supported trigger encodings + the contactSmds
  rejection; indirect download live smoke passes with eimTransactionId echoed.
- **Size:** M.

### A5.2 ProfileDownloadTriggerResult support (currently HandlerError → 500)
- **What (`esipa_handler.cpp:783-788`):** implement the BF54 result inside
  EimPackageResult/HandleNotification: decode `eimTransactionId`, then
  `profileInstallationResult BF37` or `profileDownloadError 30`. **This path never
  forwards the PIR to the SM-DP+**: BF54 is the *direct-download* reporting vehicle — in
  an indirect session the PIR reaches the eIM as a pendingNotification and is forwarded
  there (existing `handle_pendingNotification` path); forwarding from BF54 would risk
  double delivery of a PIR the IPA already sent over ES9+. The eIM's duty here is
  correlation via eimTransactionId, order outcome recording, and pending-package queue
  management (§5.14.6).
- **Acceptance:** unit tests both arms; ecallActive surfaces as a distinct outcome; no
  ES9+ call issued from the BF54 path (asserted against the mock SM-DP+).
- **Size:** M.

### A5.3 Per-session download cache
- **What:** extend `work.state` into a real session cache: smdpAddress, activationCode +
  parsed matchingId/OID, serverSigned1, serverCertificate, euiccCiPKIdentifierToBeUsed,
  smdpSigned2, smdpCertificate, profileMetadata, transactionId, eimTransactionId (hex
  DER). Use it to: fill omitted smdpAddress/euiccInfo1 in InitiateAuthentication (A2.6);
  populate `matchingId`/`ctxParams1` in InitiateAuthenticationOkEsipa per the capability
  matrix (matchingId when eimDownloadDataHandling=1 & eimCtxParams1Generation=0;
  ctxParams1 generated from matchingId+deviceInfo when eimCtxParams1Generation=1); verify
  serverSigned1.serverAddress when the IPA didn't supply smdpAddress
  (→ smdpAddressMismatch(50)); verify AC OID vs serverCertificate
  (→ smdpOidMismatch(51)). **Confirmation-code downloads are excluded (decision D9):**
  the eIM does not compute `hashCc`; a CC-flagged activation code is rejected at order
  create with a clear message. Documented in `doc/conformance.md`.
- **Why:** closes the matchingId/ctxParams1 TODO carried from the Erlang port
  (`esipa_handler.cpp:233-237`) — required for a real IPAe whose capabilities offload AC
  handling to the eIM.
- **Acceptance:** download flow with mock SM-DP+ where the IPAe omits smdpAddress;
  mismatch cases return 50/51; ctxParams1 emitted when the capability bit demands it;
  CC-flagged AC rejected at create.
- **Size:** L.

### A5.4 ES9+ error surfacing (replaces blanket 127)
- **What (`es9p_client.cpp/.hpp` + esipa_handler):** carry
  `functionExecutionStatus.statusCodeData` (subjectCode/reasonCode/message) through the
  es9p result types; map subject/reason to the per-function ESipa error enums per the
  SGP.32 §5.14.x tables (unknown → 127); surface subject/reason/message into the order
  outcome + debuginfo. The only es9p_client change in the migration; the JSON binding is
  untouched.
- **Acceptance:** mock SM-DP+ Failed statuses yield the mapped enum on ESipa and the
  subject/reason in the outcome.
- **Size:** M.

### A5.5 Capability gating layer
- **What:** persist decoded `ipaCapabilities` per EID as first-class parsed storage; add
  `eim::capabilities(eid)` used by A5.1 (empty-trigger legality), A5.3
  (ctxParams1/matchingId decisions, `eimProfileMetadataVerification` → withhold metadata +
  verify vs RAT at the eIM — implemented only if the A0 probe shows the bit set, else
  stubbed with a clear log), A5.6 (minimize handling).
- **Size:** M (L if eimProfileMetadataVerification turns out set).

### A5.6 minimizeEsipaBytes: graceful degrade now, restore only if needed
- **DECISION D2 (gated on A0):** if the real IPAe does **not** advertise
  minimizeEsipaBytes: replace every compact* `HandlerError`/500 with the proper
  per-function ESipa error so a stray compact message cannot kill the session — and stop.
  If it **does**: implement byte-exact restore of
  EuiccSigned1/EuiccSigned2/PendingNotification/CancelSessionResponseOk from the A5.3
  cache + euiccInfo2/certs (§5.14.2/3/7/8) — a full L-sized sub-project (+2 weeks at M6).
- **Acceptance:** compact fixture no longer yields HTTP 500; if restore is built:
  restored DER signature-verifies against a synthetic compact fixture.
- **Size:** S (degrade) / L (full restore).

---

## A6 — IPAe-specific behavior, provisioning, certificates

### A6.1 PC/SC host bridge (contrib tooling; prerequisite of A0)
- **What:** obtain the vendor's existing bridge/tooling first (master plan §5.1); build or
  extend `contrib/ipae_bridge.py` to cover, depending on the transport model the vendor
  confirms (both documented in track C, V5.1):
  - model A (in-card TLS over BIP): a CAT/BIP proactive loop — TERMINAL PROFILE,
    FETCH/TERMINAL RESPONSE/ENVELOPE, OPEN/SEND/RECEIVE CHANNEL bridged to a TCP socket
    toward the ESipa port (bridge sees only ciphertext);
  - model B (SCP81-like host agent): the vendor's admin-agent APDU protocol carrying HTTP
    bodies (the CustomIpaService content-type arms strongly suggest this model — if so,
    call `setOutgoingDataContentType(contentTypeASN1)` once at bring-up).
  Plus, in either model:
  - **ES10b command mode** via STORE DATA (SGP.22 §5.7.2 transport): `BF55`
    GetEimConfigurationData (verify what the card actually holds before/after
    provisioning), `BF57` AddInitialEim, `BF64` EuiccMemoryReset, optionally
    RetrieveNotificationsList — the recovery runbook (track C, V5.3) is not executable
    without them; verify at M1 that the card exposes ES10b to the host at all;
  - `SELECT ISD-R` + `E1` FCI read (ipaeSupported/enabledProfile bits) and
    `IpaeActivationRequest BF42`;
  - a **local control endpoint** (HTTP on localhost: trigger-reset, refresh, set-MCC/PLMN,
    send-BF7F-APDU, status) so the demo UI's "trigger poll" / "simulate roaming" buttons
    and the D3 custom-order fallback have an invocation path (track B, U4.x; config-gated,
    demo-only).
- **Acceptance:** bridge activates IPAe on the test eUICC, completes one GetEimPackage
  poll against the local eIM, executes one ES10b read (BF55), and answers its control
  endpoint's status call.
- **Size:** M–L (the M1 swing factor; substantially smaller if vendor tooling exists).

### A6.2 Spec-profile certificates (new — before any provisioning)
- **What:** SGP.32 §2.6.3.2 mandates TLS_ECDHE_**ECDSA**_* suites, so the ESipa server
  cert must be ECDSA P-256 — the shipped `config/sample_ssl_cert.*` key type is checked at
  M1 (`openssl s_client` offering only the mandated suites against the ESipa port; an
  in-card TLS client fails an RSA cert silently). Extend
  `contrib/make_eim_certificate.sh` (or a new script) to generate: an ECDSA P-256 ESipa
  TLS cert, plus CERT.EIM.ECDSA (CN = configured `eim_id`) and CERT.EIM.TLS (SAN
  dNSName + registeredID, EKU) matching the SGP.32 §2.6.4 profiles — replacing the
  openssl-default "Internet Widgits" samples before A6.3 writes a trust anchor onto the
  card. Wire into `config/eim.json`.
- **Size:** S–M.

### A6.3 v1.2-complete EimConfigurationData generation (eim_cfg)
- **What (`src/eim_cfg.cpp` + config):** extend `gen_eim_configuration_data` to emit
  `eimIdType [2]` (config `eim_id_type`), a real `eimFqdn [1]` (new config `eim_fqdn`,
  fallback to esipa_ip:port with a startup warning), `eimSupportedProtocol [7]` =
  eimRetrieveHttps (config bitset), `trustedPublicKeyDataTls [6]` carrying the ESipa TLS
  cert (config `eim_tls_trust_cert`, default = `esipa_ssl_cert`) — **required** for
  IPAe + eimRetrieveHttps per §2.11.1.1.1, `euiccCiPKId [8]` (optional),
  `indirectProfileDownload [9]` (default true). Keep the AddInitialEimRequest export for
  out-of-band provisioning via the bridge.
- **Acceptance:** decoded blob shows all configured fields; provisioning the test eUICC
  with the new blob yields a working TLS retrieval loop.
- **Size:** M.

### A6.4 Real-eUICC security defaults
- **What:** flip `consumer_euicc` default to **false** in `config/eim.json` (keep true in
  `eim.dev.json`) so EPR signature verification is ON for the real IoT eUICC; extend
  `verify_euicc_cert` with notBefore/notAfter + basicConstraints/keyUsage checks; ensure
  the root CI covering the test eUICC's chain is configured (the M1 capture includes
  A5/A6 certs — run the offline chain check immediately, not at M8). Startup warning when
  consumer_euicc=true or sample certs are detected.
- **Acceptance:** live smoke passes with verification enabled; expired-cert fixture
  rejected.
- **Size:** M.

### A6.5 Signing-rule conformance tests (confirmatory)
- **What:** the code already signs `DER(euiccPackageSigned) || '84'-TLV(token)` and
  verifies `DER(dataSigned) || token` — matching v1.2. Add explicit KATs: zero-token case
  must use literal `84 01 00` (add an "unconfigured" token state distinct from value 0 —
  the DB currently seeds 1), plus a known-answer test from the SGP.33-3 Annex D
  `ENABLE_PROFILE1` fixture with committed test keys.
- **Size:** S.

---

## A7 — Vendor extensions: preserve ipaconfig, add CustomIpaService

### A7.1 ipaconfig (`EA`) regression fence across the re-framing
- **What:** pin the vendor facility's wire behavior with fixtures **before** A2 lands:
  under v1.2 framing `ipaConfigRequest EA` stays a GetEimPackageResponse arm and
  `ipaConfigResult EA` is an EimPackageResult arm inside the BF50 SEQUENCE (the vendor
  module already models it that way). Update the EA path + interp in the A2.3 commit.
- **Size:** S.

### A7.2 DECISION D3: transport for CustomIpaService (BF7F)
- **Problem:** BF7F is defined as the intra-card IPAeService↔IPAe interface; it is not an
  EsipaMessage alternative and has no eIM transport. Options:
  (a) **ESipa vendor arms following the `EA` precedent** — `customIpaServiceRequest BF7F`
  in GetEimPackageResponse / `customIpaServiceResponse BF7F` in EimPackageResult, wrapped
  in a signed envelope mirroring IpaConfigRequestSigned. Requires the vendor applet to
  route the arm — **written confirmation required**;
  (b) host-side APDU path: the bridge sends CustomIpaServiceRequest APDUs directly (via
  its control endpoint, A6.1), bypassing the eIM;
  (c) tunneling BF7F inside `EA` operations — rejected (schema abuse).
- **Recommendation:** implement **(a)** as the target behind config
  `custom_ipa_service_enable` (default false), only after vendor confirmation; ship
  **(b)** via the bridge control endpoint as the immediate demo fallback (the UI's custom
  order form can target either path). Record in `doc/vendor-extensions.md`.

### A7.3 `custom` facility implementation
- **What (given D3=a):** new facility `custom` (same order lifecycle): order payloads
  covering the 22 request arms of the vendor module (resetScp03tSessionKeys,
  customIpaProfileDownload chunks, initialize/uninitializeIpae, content-type get/set,
  getSmdpTransactionId, isEcallActive, isIpaeActive, storeProfileMetaDataRequest
  ([37]→result [14] pairing), getProfileMetaDataRequest,
  store/getProfileDownloadErrorResult, swapNoReset, getAndResetIPAdStateChange,
  getIpaeAppletVersion, sendRefresh, per-profile config CRUD, verifyEimSignature with
  magicOk(85) semantics); encoders/decoders in new `src/custom_ipa.cpp/.hpp`; handler
  arms; interp tables both directions. **Verify the two flagged tag inconsistencies with
  the applet first** (getAndResetIPAdStateChange '93' vs derived 'B3'; the [37]/[14]
  pairing).
- **Acceptance:** table-driven encode/decode tests for all arms; at least
  isIpaeActive + getIpaeAppletVersion round-trip against the real card via the chosen
  transport.
- **Size:** L.

---

## A8 — JSON removal / containment outside ES9+

### A8.1 DECISION D4: scope of "no JSON anywhere else" (needs sign-off)
- **Tier 1 — protocol wires (required):** ESipa ASN.1-only (done); ES9+ keeps SGP.22
  JSON. Remaining: the ESipa JSON-binding 501 stubs reply `text/plain` instead of
  `application/json` `{}` so no JSON bytes ever leave the ESipa port (lands M9).
- **Tier 2 — order/outcome source of truth:** DER is the stored truth. **One** storage
  migration (owned jointly with track B, U1.3; lands at **M5**): `rest.orderJson` →
  `orderDer BLOB` + `payloadKind`, `rest.outcome` → `resultDer BLOB` +
  `resultClass/resultCode`, `work` likewise — via the A3.1 migration machinery. Orders
  are validated + encoded **at create time** (fixes the lazy-validation/burned-counter
  class; counterValue and eimTransactionId stay out of the stored template and are
  patched in at build/signing time). `rest_utils`' JSON→TLV converters shrink to the
  builder library + result classification. What remains for M9 is only: outcome
  regeneration from stored result DER, the text/plain stubs, and the conformance write-up.
- **Tier 3 — invisible internals (recommend keep JSON, record decision):**
  `config/eim.json`, SQLite device-info convenience columns, and the ES9+ envelope. The
  nlohmann dependency cannot be removed while ES9+ is JSON. If the config file must also
  convert, it is an isolated S-sized change.
- **Operator channel TLS note:** the DER operator channel binds to 127.0.0.1 by default;
  if CORS/remote use is enabled (track B, D8), orders and the op token travel cleartext
  unless the REST/op port gets TLS — documented constraint, demo-grade.

### A8.2 Conformance deviation record (ESipa JSON binding)
- **What:** `doc/conformance.md`: SGP.32 v1.2 §6 requires an eIM to support BOTH ESipa
  bindings; this eIM deliberately implements ASN.1 only. Include the SGP.33-3
  consequence (its only executable ESipa behaviour test presumes the JSON binding; our
  validation transposes its checkpoints onto ASN.1 — track C, V4), the SM-DS (D8) and
  confirmation-code (D9) descopes, and the CoAP precedent (ASN.1-only is the rule there)
  as supporting rationale.
- **Size:** S.

---

## Interfaces handed to the other tracks

- **Track B (UI):** all ESipa rx/tx funnels through the single
  `esipa_server.cpp handle_asn1_request` choke point — the event bus attaches there;
  the interp's `EsipaMessageFromEimToIpa` direction is authored **in the U3.1
  single-source schema format** (one authoring, two consumers); A5.4 delivers structured
  ES9+ errors for the live view; order forms gain setDefaultDpAddress,
  configureImmediateEnable, edr filters, the supported download-trigger kinds, and the
  `custom` facility.
- **Track C (validation):** A0 fixtures + A6.5 KATs + the SGP.33-3 Annex D
  transpositions seed the corpus; A0.3's live smoke is gate G2; the `asn1tools`
  cross-check doubles as A1.2's module cleanliness check.
