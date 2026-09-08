# Operator ASN.1 channel

The operator channel is the management interface of onomondo-eim: it is how
an operator (human via `eimopctl` or the web UI, or an external system)
creates orders, watches devices, and follows the live protocol flow. It
replaces the legacy JSON REST API (see the deprecation note at the end) -
no JSON travels on this wire, everything is DER-encoded ASN.1.

## Transport

One request per `POST /op/asn1` on the REST server port, with
`Content-Type: application/x-onomondo-eimop-asn1`. The body is one DER
`EimOperatorRequest`; the response body is the `EimOperatorResponse`
alternative with the *same* tag (the pairing style of ESipa, SGP.32
section 6.3.1). The module is `asn1/EimOperatorDefinitions.asn`
(reference-only - the implementation is a hand-rolled TLV codec, see
`src/op_server.cpp`, `webui/js/op-client.js` and `tools/eimopctl.cpp`).

## Verbs

| tag | verb           | purpose |
|-----|----------------|---------|
| A0  | listOrders     | all orders, optionally filtered by facility |
| A1  | getOrder       | one order incl. the submitted DER, result DER and result class |
| A2  | createOrder    | create an order from a facility + EID + SGP.32 v1.2 DER payload |
| A3  | deleteOrder    | delete an order |
| A4  | listDevices    | device fleet (EID, label, seen times, last event, rPLMN) |
| A5  | getDevice      | one device incl. the collected card detail (info, profiles, eUICC association) |
| A6  | setDeviceLabel | set the custom device label |
| A7  | getInfo        | eIM identity plus the provisioning blobs: `eimConfigurationData` DER (for a signed addEim eCO) and the complete `ES10b.AddInitialEim` (BF57) request |
| A8  | pollEvents     | long-poll the live event stream (order state changes, device activity, every ESipa/ES9+ message) |
| A9  | getTrace       | the persistent protocol trace, optionally per order or per EID |

## Order payloads

The `createOrder` payload is the SGP.32 v1.2 type **verbatim** - the order
IS the DER the eIM later wraps and signs onto the ESipa wire:

| facility  | payload |
|-----------|---------|
| psmo      | `EuiccPackage` psmoList alternative (`A0`, containing Psmo CHOICEs) |
| eco       | `EuiccPackage` ecoList alternative (`A1`, containing Eco CHOICEs) |
| edr       | `IpaEuiccDataRequest` (`BF52`) without eimTransactionId - the eIM appends it at delivery |
| download  | `ProfileDownloadData` wrapped as on the wire (explicit `A0`; activation code or contactDefaultSmdp; SM-DS and confirmation-code-protected codes are rejected) |
| ipaconfig | vendor `IpaConfigOperation` (`A0` read list / `A1` write list) - passed through verbatim into the signed IpaConfigRequest (this is the "custom order" mechanism) |
| euicc     | `SEQUENCE OF EuiccParamOp` - the local eIM parameter store (replay counter, association token, signing key, ...) |
| audit     | `AuditRequest` - `SEQUENCE { cardData [0] BOOLEAN DEFAULT TRUE, profiles [1] BOOLEAN DEFAULT TRUE }`; an empty SEQUENCE (`30 00`) audits everything |

Example: a psmo getRAT order payload is `A0 02 A6 00`.

## Audit orders

An audit re-runs the card initialization of a device the eIM already knows
- the eUICC data request (euiccInfo2, ipaCapabilities, deviceInfo,
certificates) and the listProfileInfo PSMO (installed profiles) - and
reports every discrepancy between the device record before the audit and
what the card reports now.

* `createOrder` with facility `audit` snapshots the device record and
  creates one **step order** per scope member: a regular `edr` order and a
  regular `psmo` (listProfileInfo) order for the same EID. The step orders
  carry `auditId [9]` in their `OrderRecord`; the audit order itself is a
  container that never travels to the card and is not subject to the
  stuck/noshow timeouts - it follows its steps.
* The audit is `new` until the first step reaches the card (`work`), and
  `done` once the last step finished (a step deleted by the operator counts
  as an aborted step). Completion publishes an `orderState` event of
  facility `audit` and status `done`.
* `getOrder`/`listOrders` return the audit's `OrderRecord` with
  `auditReport [8]` (`AuditReport`): `startedAt`, `finishedAt`, `status`
  (`pending` while running, then `complete` / `partial` / `failed`
  depending on how many steps succeeded), the number of `discrepancies`,
  the number of `checked` fields, the `steps` (facility, resourceId,
  status, result class) and the `entries`. Each `AuditEntry` names one
  compared field, its `kind` (`unchanged(0)`, `changed(1)`, `added(2)`,
  `removed(3)`), the value on record `before` the audit, the value reported
  by the card `after` it, and the `step` that collected it.
* Fields are named by their origin: `card.<member>` for the `device.info`
  members collected by the eUICC data request (e.g. `card.cardVersion`,
  `card.imei`, `card.freeNonVolatileMemory`, `card.ipaFeatures`,
  `card.euiccInfo2` - the raw DER), `euicc.signAlgo` / `euicc.signPubKey`
  for the signing key learned from the certificates, `device.rplmn` for
  the last registered PLMN reported with the polls, and
  `profile[<iccid>].<member>` for every `ProfileInfo` member of an
  installed profile. A profile that appeared or disappeared is a single
  `profile[<iccid>]` entry (added/removed) whose value is a one-line
  summary. The eIM's own replay counter and association token are not
  audited (the steps themselves advance them).
* The last completed report is stored on the device: `getDevice` returns
  `lastAudit [9]` (resourceId + the full report), `listDevices` the same
  with the report summary only (no steps/entries). `listDevices` also
  carries the installed profiles now.

## Events and trace

`pollEvents` parks the request until something happens (bounded by
`maxWaitMs`, at most 30 s) and reports a `gap` flag when the caller fell
behind the in-memory ring buffer and should resync its full state. Event
kinds: `orderState`, `deviceSeen`, `esipaRx`, `esipaTx`, `es9pTx`; the
traffic events carry the message name and full DER.

`getTrace` returns the same message history from the persistent trace
table (survives restarts; pruned to `trace_keep` rows, default 2000).

## eimopctl

`build/eimopctl` is the command-line client:

```
eimopctl [-s host:port] <command> [args]

eimopctl info
eimopctl create-order psmo 89049032... A002A600      # getRAT
eimopctl create-order download 89049032... A01A8018313.... # activation code
eimopctl audit 89049032... [card-data|profiles]      # audit a device (both steps by default)
eimopctl list-orders
eimopctl get-order <resourceId>                      # prints the audit report of an audit order
eimopctl get-device 89049032...                      # incl. the last audit of the device
eimopctl watch                                       # live event stream
eimopctl trace [<resourceId>]
```

The server defaults to `127.0.0.1:8080` (override with `-s` or the
`EIMOP_SERVER` environment variable). DER payloads are given as hex or as
`@file` (raw binary DER).

## JSON REST API deprecation

The legacy JSON REST API (`doc/rest_api.md`) is **disabled by default**
(`rest_json_enable: false`) and will be removed in the next release. The
web UI and this operator channel are unaffected by the switch. Re-enabling
it for one transitional release: set `"rest_json_enable": true` in the
configuration.
