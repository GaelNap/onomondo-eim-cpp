Database
--------

To keep state, onomondo-eim uses an SQLite database. The database file is automatically created on the first startup
(location configurable via `db_path`, default `db/onomondo_eim.db`). The database contains the tables `rest`,
`work`, `euicc`, `device`, `pending_package` and `trace`; the schema version is kept in `PRAGMA user_version`
(currently 5) and older databases are migrated in place at startup.

### `rest` Table

In this table the rest resources are stored along with their status information. This is also the table where the REST
API user is maintaining the REST resources in. The column names are similar to the field names used on the REST API
interface.

* `resourceId`: the `resourceId` used to identify REST resources. The database automatically assigns a unique
  `resourceId` and returns it to the REST API user.
* `facility`: defines the `facility` to which the REST resource is associated.
* `eidValue`: contains the `EID` of the eUICC to which the `order` is associated.
* `orderJson`: the specific `order` that the REST API has submitted (JSON)
* `status`: overall status of the order (can be `new`, `work` or `done`)
* `timestamp`: unix-timestamp of when the last `status` change occurred
* `outcome`: the `outcome` of the execution of the `order` (JSON)
* `debuginfo`: additional debug information, usually contains the last message seen on ESipa (for debug purpose only)
* `orderDer`: the order payload DER (hex) as submitted on the operator channel

An `audit` order (see `doc/operator_api.md`) is a container: its `orderJson` holds the scope, the snapshot of the
device record taken at creation (`before`) and its `steps` (the resourceIds of the `edr`/`psmo` orders it
spawned, which carry an `auditId` member in their own `orderJson`). It is never handed out to the card and is not
subject to the stuck/noshow timeouts; it is finished by the database status hook once its last step finished,
with the audit report (`{"auditReport": {...}}`) as `outcome`.

Example: displaying the contents of the `rest` table with the sqlite3 command line tool
```
$ sqlite3 -header db/onomondo_eim.db "SELECT * FROM rest;"
resourceId|facility|eidValue|orderJson|status|timestamp|outcome|debuginfo
398b29df-0239-4bbf-afda-ff2394472d7e|download|89034011022310000000000006803372|{"download":{"activationCode":"1$smdpp.test.rsp.sysmocom.de$TS48V1-A-UNIQUE"}}|new|1719406618|[]|
b307a73c-ef55-4454-b5b4-64a29d191084|psmo|89034011022310000000000006803372|{"psmo":[{"enable":{"iccid":"989444999999990920F3","rollback":false}}]}|new|1719406842|[]|
```

### `work` Table

The `status` in the `rest` table is changed from `new` to `work` as soon as the related procedure begins to execute.
To maintain the state of the specific procedure the `work` table is used. This table is cleared on every startup,
which means that its contents are volatile. The state in the `work` table is only valuable during the execution of the
procedure and a restart of the eIM while a procedure is running will forcefully terminate the procedure anyway.

The entries in the `work` table are always associated to a specific client connection (identified by the remote
address and port of the HTTP client). It is important that the HTTP client keeps the connection open until the
procedure has ended. This means that each request that is part of the current procedure must be done within the same
connection. Otherwise it will not be possible to match the request with an entry in the `work` table. However, in
ESipa most of the requests contain a `transactionId`. In case the connection identifier (`pid`) can not be matched,
the eIM will automatically search for an entry that matches the `transactionId` from the request. If found, the
`pid` in the work table is updated and the procedure may proceed. This mechanism is intended to recover from an
unintended interruption of a connection.

The `work` table maintains the following columns:

* `pid`: contains the identifier of the client connection (remote address and port)
* `resourceId`: the `resourceId` of the related REST resource in the rest table.
* `transactionId`: the `transactionId` of the ESipa request (hex string)
* `eidValue`: the EID of the related eUICC
* `orderJson`: a copy of the `order` from the `rest` table
* `state`: a procedure specific state (not to be confused with the `status` column of the `rest` table)

Example: displaying the contents of the `work` table with the sqlite3 command line tool
```
$ sqlite3 -header db/onomondo_eim.db "SELECT * FROM work;"
pid|resourceId|transactionId|eidValue|orderJson|state
127.0.0.1:39518|f1c35e08-5f33-4ee5-9c28-521a27f5bed2|C5F0DDFF99E14CE3B2BC820A940CE405|89882119900000000000000000000005|{"download":{"activationCode":"1$smdpp.test.rsp.sysmocom.de$TS48V1-A-UNIQUE"}}|{"smdpAddress":"smdpp.test.rsp.sysmocom.de"}
```

### `euicc` Table

The `euicc` table contains the eUICC master data. This is in particular the EID and other meta information that is
required for the eIM to operate. The data in this table is usually automatically collected and updated by the eIM.
However, there may be situations where the REST API user wants to update certain parameters of the `euicc` table.
This is why the REST API allows to modify the contents of the `euicc` table via `orders` from the `euicc` `facility`

The `euicc` table maintains the following columns:

* `eidValue`: the EID of the related eUICC
* `counterValue`: the counter value that is used when signing eUICC packages
* `consumerEuicc`: a flag to tell the eIM that the eUICC on the remote end is a consumer eUICC using an IoT eUICC
emulation mode.
* `associationToken`: an integer number to associate an eIM configuration on the eUICC with this eIM
* `signPubKey`: set the public key used to verify eUICC package responses (only relevant for IoT eUICCs)
* `signAlgo`: set the algorithm used to verify eUICC package responses (only relevant for IoT eUICCs)

Example: displaying the contents of the `euicc` table with the sqlite3 command line tool
```
$ sqlite3 -header db/onomondo_eim.db "SELECT * FROM euicc;"
eidValue|counterValue|consumerEuicc|associationToken|signPubKey|signAlgo
89123456789027484800000000011628|1000|0|1|04BD2C55B28B4E801CA0B14F1912345676C7FF49764C88A2934C695912345F647549F3F16060BD9C8D793D95|prime256v1
89123456900000000000000000000005|12|1|1||prime256v1
```

#### eUICC Public Key

The eUICC public key information (`signPubKey` and `signAlgo`) can be set via the `euicc` facility of the REST API.
However, it is not necessary to do so. In case no `signPubKey` is set, onomondo-eim will automatically learn the
the public key information from the eUICC certificate that is exchanged during a profile download or an eUICC data
request.

#### Entry Creation

As already mentioned, the eIM will automatically collect the information needed to populate the `euicc` table. The
process begins with the first appearance of a new eID on the REST API. This means that the eIM will automatically
create an entry for a new eUICC only as a consequence of REAT API operations. ESipa requests from an unknown eID
will have no effect.

### `device` Table

The `device` table stores everything the eIM learns about a device from the ESipa traffic: `eidValue`, the custom
`label`, `firstSeen`/`lastSeen`/`lastEvent`, the last registered PLMN (`rplmn`), the parsed card data collected by
the card initialization (`info`, JSON), the installed profiles (`profiles`, JSON) and the last completed audit of
the device (`lastAudit`, JSON `{"resourceId", "report"}` - kept here so the device page can still highlight the
discrepancies after the audit order itself expired).

### Restart Behavior

In case the onomondo_eim instance restarts (either normally or due to a system crash). All orders that are currently
in progress (`status` = `work`) are terminated. Since the `work` table is cleared on startup it will naturally lose
its contents. When onomondo-eim restarts it will go through the `rest` table to set the status of each rest resource
that still has its `status` set to `work` to `done`. To make the REST API user aware of the situation an appropriate
`procedureError` code is set as well (`abortedOrder`).
