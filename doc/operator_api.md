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
`src/op_server.cpp`, `webui/src/op-client.js` and `tools/eimopctl.cpp`).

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

Example: a psmo getRAT order payload is `A0 02 A6 00`.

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
eimopctl list-orders
eimopctl get-order <resourceId>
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
