# NothingDNS Zone Management API Reference

> Reference for the zone and record endpoints.
> Base URL: `http://127.0.0.1:8080/api/v1`
> Authentication, roles, rate limits and the general error format are described
> in [API_REFERENCE.md](API_REFERENCE.md).

---

## Authentication and roles

Send a token with every request:

```
Authorization: Bearer <token>
```

The `ndns_token` session cookie is accepted for `GET` requests only; `POST`,
`PUT` and `DELETE` must use the `Authorization` header.

| Role | Zone endpoints |
|------|----------------|
| `admin` | Everything, including `POST /zones/reload` |
| `operator` | Everything except `POST /zones/reload` |
| `viewer` | **No access** (every zone endpoint returns `403 Operator role required`) |

There is no per-zone access control: an operator can change every zone.

---

## Endpoints overview

| Method | Endpoint | Role | Description |
|--------|----------|------|-------------|
| `GET` | `/zones` | operator | List all zones |
| `POST` | `/zones` | operator | Create a zone |
| `GET` | `/zones/{zone}` | operator | Zone details |
| `DELETE` | `/zones/{zone}` | operator | Delete a zone |
| `GET` | `/zones/{zone}/records` | operator | List records |
| `POST` | `/zones/{zone}/records` | operator | Add a record |
| `PUT` | `/zones/{zone}/records` | operator | Replace a record |
| `DELETE` | `/zones/{zone}/records` | operator | Delete records |
| `GET` | `/zones/{zone}/soa` | operator | Read the SOA fields |
| `PUT` | `/zones/{zone}/soa` | operator | Edit the SOA fields |
| `GET` | `/zones/{zone}/export` | operator | Export as a BIND zone file |
| `POST` | `/zones/{zone}/ptr-bulk` | operator | Bulk PTR generation for an IPv4 range |
| `GET` | `/zones/{zone}/ptr6-lookup` | operator | IPv6 PTR lookup |
| `POST` | `/zones/reload` | admin | Reload one zone from its file |
| `GET` | `/zones/transfers` | operator | Secondary zone status (see [API_REFERENCE.md](API_REFERENCE.md#16-zone-transfers)) |

Any other sub-path under `/zones/{zone}/` returns `404 {"error":"Not found"}`.

---

## Zone names, persistence and clustering

**Zone names in paths.** Zones are stored lowercase with a trailing dot
(`example.com.`). Use that exact form in paths.

- `GET /zones/{zone}`, `POST /zones/{zone}/ptr-bulk` and
  `GET /zones/{zone}/ptr6-lookup` look the name up **exactly**: `example.com`
  (no dot) or `Example.com.` returns 404.
- `DELETE /zones/{zone}`, `POST /zones/reload?zone=`, the `/records` and
  `/soa` endpoints and `/export` normalise the name (lowercase, trailing dot added), so
  `example.com` also works there.
- A zone name that is itself `reload` or `transfers` cannot be addressed with
  `GET /zones/{zone}` because those paths are separate routes.

**Owner names.** Record `name` fields may be relative to the zone (`www`) or
absolute (`www.example.com.`). They are lowercased and stored as absolute
names; responses always show absolute names.

**Persistence.** Every successful zone or record change is:

1. applied in memory and served immediately;
2. written to the zone's file when it has one: record changes to the file the
   zone was loaded from (a `zones:` entry or `zone_dir`), new zones to
   `<zone_dir>/<zone>.zone` when `zone_dir` is configured. The file is
   rewritten in canonical form, so comments, `$INCLUDE` and `$GENERATE`
   lines in it are not kept;
3. saved to the embedded database under `storage.data_dir` (when configured).
   A zone without a file is reloaded from there at start. For a zone with a
   file the database copy is a backup: at start it replaces the file's zone
   only when its SOA serial is newer (a change whose file write failed), and
   it is not restored once the file is removed from the configuration.

File and database write failures are logged but do not fail the request.
The SOA serial is bumped (`YYYYMMDDnn`; plain `+1` in a Raft cluster) on
every record or SOA change.

**Raft clusters.** When the cluster runs in Raft mode, create zone, delete
zone, the four record operations and SOA edits are proposed through Raft and applied on
every node before the API answers. A node that is not the leader answers
`421 {"error":"not the Raft leader; retry against <leader>"}`; other replication
failures return `503`. `ptr-bulk` proposes each of its records the same way.

---

## GET /zones

List all loaded zones (at most 5000).

### Request

```bash
curl -s http://127.0.0.1:8080/api/v1/zones -H "Authorization: Bearer $TOKEN"
```

### Response

**200 OK**
```json
{
  "zones": [
    {"name": "example.com.", "serial": 2024010101, "records": 12},
    {"name": "apidoc.test.", "serial": 2026091605, "records": 4}
  ],
  "total": 2
}
```

| Field | Type | Description |
|-------|------|-------------|
| `zones` | array | Zone summaries, in no particular order |
| `zones[].name` | string | Zone origin (lowercase, trailing dot) |
| `zones[].serial` | uint32 | SOA serial (0 when the zone has no SOA) |
| `zones[].records` | int | Number of records, including SOA and NS |
| `total` | int | Number of zones before capping |
| `truncated` | bool | Present and `true` only when more than 5000 zones exist |

---

## POST /zones

Create an authoritative zone with an SOA and NS records.

### Request

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/zones \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name": "example.org.",
    "ttl": 3600,
    "admin_email": "hostmaster.example.org.",
    "nameservers": ["ns1.example.org.", "ns2.example.org."]
  }'
```

### Request fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | **Yes** | Zone origin. Lowercased and a trailing dot is added. The root and reserved names are rejected. |
| `nameservers` | string[] | **Yes** | At least one. The first one becomes the SOA MNAME; each becomes an NS record at the apex. Dotted names are taken as fully qualified (`ns1.example.org` → `ns1.example.org.`), single labels are relative to the zone (`ns1` → `ns1.example.org.`). |
| `admin_email` | string | No | Administrator address, as `user@domain` or in DNS form (`hostmaster.example.org.`). Converted to the SOA RNAME; defaults to `hostmaster.<zone>`. A user part containing dots (`first.last@…`) is rejected with `400`. |
| `ttl` | uint32 | No | Default TTL, also used for the SOA and NS records. `0` or omitted means 3600. |
| `refresh` | uint32 | No | SOA refresh; `3600` when omitted. |
| `retry` | uint32 | No | SOA retry; `600` when omitted. Must be shorter than `refresh`. |
| `expire` | uint32 | No | SOA expire; `604800` when omitted. Must be longer than `refresh`. |
| `minimum` | uint32 | No | SOA minimum, the negative-caching TTL (RFC 2308); `86400` when omitted. |

The SOA gets serial `1`. The timers follow the rules of
[`PUT /zones/{zone}/soa`](#put-zoneszonesoa); change them later there.

### Response

**201 Created**
```json
{
  "message": "Zone example.org. created",
  "name": "example.org."
}
```

`message` and `name` echo the name exactly as sent (without normalisation).

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `Zone name is required` | Missing `name` |
| `400` | `At least one nameserver is required` | Missing or empty `nameservers` |
| `400` | `invalid admin email "first.last@example.org": ...` | `admin_email` cannot be expressed as an SOA RNAME |
| `400` | `SOA retry (3600) must be shorter than refresh (3600)` etc. | SOA timers fail validation |
| `400` | `Invalid request body` | Malformed JSON or body over 64 KiB |
| `409` | `zone example.org. already exists` | Duplicate |
| `409` | `invalid zone origin` / `zone origin "..." is reserved and cannot be created` | Bad name |
| `421` | `not the Raft leader; ...` | Raft follower |
| `503` | `Zone manager not available` / replication error | Subsystem unavailable |

---

## GET /zones/{zone}

Zone details. The name must match exactly (lowercase, trailing dot).

### Request

```bash
curl -s http://127.0.0.1:8080/api/v1/zones/example.com. -H "Authorization: Bearer $TOKEN"
```

### Response

**200 OK**
```json
{
  "name": "example.com.",
  "serial": 2024010101,
  "records": 12,
  "soa": {
    "mname": "ns1.example.com.",
    "rname": "admin.example.com.",
    "ttl": 3600,
    "serial": 2024010101,
    "refresh": 3600,
    "retry": 900,
    "expire": 86400,
    "minimum": 300
  },
  "nameservers": ["ns1.example.com.", "ns2.example.com."]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Zone origin |
| `serial` | uint32 | SOA serial (omitted when 0) |
| `records` | int | Total record count |
| `soa` | object | SOA fields (as in [`GET /zones/{zone}/soa`](#get-zoneszonesoa)); omitted when the zone has no SOA |
| `nameservers` | string[] | Apex NS targets; `null` when none |

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `404` | `Zone example.com not found` | Unknown zone, or the name was not given in exact form |

---

## DELETE /zones/{zone}

Delete a zone with all its records.

The zone is removed from memory and from the embedded database. Its zone file is
deleted only when it lives inside `zone_dir` (where API-created zones are
written). A zone loaded from a file listed under `zones:` in the config keeps
its file and comes back on the next restart — remove it from the config as well
to delete it permanently.

### Request

```bash
curl -s -X DELETE http://127.0.0.1:8080/api/v1/zones/example.org. -H "Authorization: Bearer $TOKEN"
```

### Response

**200 OK**
```json
{
  "message": "Zone example.org. deleted"
}
```

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `404` | `zone example.org. not found` | Unknown zone, or the zone file in `zone_dir` could not be deleted |
| `421` | `not the Raft leader; ...` | Raft follower |

---

## GET /zones/{zone}/records

List the records of a zone (at most 5000).

### Request

```bash
curl -s "http://127.0.0.1:8080/api/v1/zones/example.com./records?name=www" \
  -H "Authorization: Bearer $TOKEN"
```

### Query parameters

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `name` | string | No | Owner name, relative (`www`) or absolute (`www.example.com.`). **Exact match**, not a prefix search. |

There is no `type` filter; filter on the client.

### Response

**200 OK**
```json
{
  "records": [
    {"name": "www.example.com.", "type": "A", "ttl": 3600, "class": "IN", "data": "192.0.2.10"},
    {"name": "www.example.com.", "type": "AAAA", "ttl": 3600, "class": "IN", "data": "2001:db8::10"}
  ],
  "total": 2
}
```

| Field | Type | Description |
|-------|------|-------------|
| `records` | array | Records, in no particular order; `[]` when nothing matches |
| `records[].name` | string | Absolute owner name |
| `records[].type` | string | Record type |
| `records[].ttl` | uint32 | TTL in seconds |
| `records[].class` | string | Class (normally `IN`) |
| `records[].data` | string | RDATA in presentation form (the SOA record is included, as `mname rname serial refresh retry expire minimum`) |
| `total` | int | Number of matching records before capping |
| `truncated` | bool | Present and `true` only when more than 5000 records match |

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `404` | `zone example.com. not found` | Unknown zone |

---

## POST /zones/{zone}/records

Add one record.

### Request

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/zones/example.com./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A", "ttl": 3600, "data": "192.0.2.10"}'
```

### Request fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | **Yes** | Owner name, relative or absolute. Must not contain `;`, space, tab, `"`, `(`, `)` or control characters. |
| `type` | string | **Yes** | Record type (case-insensitive; stored upper-case). `SOA` is refused. |
| `data` | string | **Yes** | RDATA in presentation form. Must not contain CR, LF or NUL. |
| `ttl` | uint32 | No | `0` or omitted: the zone's default TTL, or 3600 |

The class is always `IN`. Adding a record does not replace existing records
with the same name and type; it appends another one.

**Validation.** The type and RDATA must be readable by the zone-file parser
(the record is written to the zone file, and an unreadable zone file would stop
the server from starting): unknown types, `TYPEnnn` and malformed RDATA such as
`{"type":"A","data":"not-an-ip"}` are rejected with `400`. A record that would
duplicate an existing one, a CNAME next to other data (RRSIG/NSEC excepted) or
other data next to a CNAME is rejected with `409` (RFC 1034 §3.6.2,
RFC 2181 §5/§10.1).

### Common data formats

| Type | `data` example |
|------|----------------|
| `A` | `192.0.2.1` |
| `AAAA` | `2001:db8::1` |
| `CNAME` | `www.example.com.` |
| `MX` | `10 mail.example.com.` |
| `TXT` | `v=spf1 include:_spf.example.com -all` (no surrounding quotes; the zone-file writer adds and escapes them). Text that contains a double quote is read as BIND presentation form — `"a b" "c d"` is two character-strings, and `k="v"` is the two strings `k=` and `v`; send a value with literal quotes as `"k=\"v\""` |
| `NS` | `ns1.example.com.` |
| `PTR` | `host.example.com.` |
| `SRV` | `10 5 5269 xmpp.example.com.` |
| `CAA` | `0 issue "letsencrypt.org"` |

**Names inside RDATA** (CNAME/NS/PTR/DNAME targets, MX/SRV/NAPTR/KX targets
and the other name fields) are stored absolute, like `nameservers` on zone
create: a trailing dot is kept, a dotted name is fully qualified
(`target.example.org` → `target.example.org.`), and a single label or `@` is
relative to the zone (`mx` → `mx.example.com.`). Records list with the stored
form. `old_data` on update and `data` on delete match either the stored form
or the text the record was added with.

### Response

**201 Created**
```json
{
  "message": "Record added"
}
```

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `name, type, and data are required` | Missing field |
| `400` | `Invalid request body` | Malformed JSON |
| `400` | `unsupported record type or data: ...` / `unsupported record type "..."` / `invalid record type "..."` / `record data contains a control character` | Type or RDATA the zone-file parser cannot read back |
| `400` | `the SOA record is managed by the server ...` | `type` is `SOA` (the SOA is owned by the zone; its serial is bumped on every change) |
| `409` | `record already exists: www A 192.0.2.10` | Duplicate RR |
| `409` | `www already has A data; a CNAME cannot coexist with other records` / `www is a CNAME; other records cannot be added at that name` | CNAME exclusivity |
| `404` | `zone example.com. not found` | Unknown zone |
| `404` | `Not found` / name validation message | Forbidden characters in `name` or `data` (reported as 404) |
| `421` | `not the Raft leader; ...` | Raft follower |

---

## PUT /zones/{zone}/records

Replace one existing record. The first record whose owner name and type match
and whose RDATA equals `old_data` (case-insensitive) is replaced by the new
record.

### Request

```bash
curl -s -X PUT http://127.0.0.1:8080/api/v1/zones/example.com./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A", "old_data": "192.0.2.10", "data": "192.0.2.11", "ttl": 3600}'
```

### Request fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | **Yes** | Owner name, relative or absolute |
| `type` | string | **Yes** | Record type |
| `old_data` | string | **Yes** | Current RDATA of the record to replace |
| `data` | string | **Yes** | New RDATA |
| `ttl` | uint32 | No | New TTL. When omitted the record keeps its current TTL; an explicit `0` stores TTL 0. |

### Response

**200 OK**
```json
{
  "message": "Record updated"
}
```

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `name, type, old_data, and data are required` | Missing field |
| `400` | `unsupported record type or data: ...` (and the other validation messages of `POST`) | New RDATA the zone-file parser cannot read back |
| `400` | `the SOA record is managed by the server ...` | `type` is `SOA` |
| `409` | `record already exists: www A 192.0.2.11` | `data` equals another record of the same RRset |
| `404` | `record not found: ...` | No record matches `name`, `type` and `old_data` |
| `404` | `zone example.com. not found` | Unknown zone |
| `404` | `no records found for www.example.com.` | No records at that name |
| `404` | `record not found: www.example.com. A 192.0.2.99` | No record matches `old_data` |
| `421` | `not the Raft leader; ...` | Raft follower |

---

## DELETE /zones/{zone}/records

Delete one record, or all records of one type at one owner name:

- With `data`: only the record whose RDATA equals `data` is removed (compared in
  canonical form: domain names in RDATA case-insensitively, TXT exactly); the
  other records of the RRset stay. No match → `404`.
- Without `data`: the whole RRset (every record of `type` at `name`) is removed.

The SOA record and the zone-apex NS RRset cannot be deleted (`400`); change
the apex NS records with `PUT`. In a Raft cluster a single-record delete must
not be used until every node runs a release that supports it — an older node
deletes the whole RRset instead.

### Request

```bash
curl -s -X DELETE http://127.0.0.1:8080/api/v1/zones/example.com./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A", "data": "192.0.2.10"}'
```

### Request fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | **Yes** | Owner name, relative or absolute |
| `type` | string | **Yes** | Record type (case-insensitive) |
| `data` | string | No | RDATA of the single record to delete. Omit (or leave blank) to delete the whole RRset. |

### Response

**200 OK**
```json
{
  "message": "Record deleted"
}
```

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `name and type are required` | Missing field |
| `400` | `the SOA record is managed by the server ...` | `type` is `SOA` |
| `400` | `the zone apex NS RRset cannot be deleted; update the NS record instead` | `type` is `NS` at the zone apex (with or without `data`) |
| `404` | `record not found: www A 192.0.2.99` | `data` given but no record of the RRset matches it |
| `404` | `zone example.com. not found` | Unknown zone |
| `404` | `no records found for www.example.com.` | No records at that name |
| `404` | `no A record found for www.example.com.` | No record of that type |
| `421` | `not the Raft leader; ...` | Raft follower |

---

## GET /zones/{zone}/soa

Read the zone's SOA fields.

### Request

```bash
curl -s http://127.0.0.1:8080/api/v1/zones/example.com./soa -H "Authorization: Bearer $TOKEN"
```

### Response

**200 OK**
```json
{
  "mname": "ns1.example.com.",
  "rname": "admin.example.com.",
  "ttl": 3600,
  "serial": 2024010101,
  "refresh": 3600,
  "retry": 600,
  "expire": 604800,
  "minimum": 86400
}
```

| Field | Type | Description |
|-------|------|-------------|
| `mname` | string | Primary nameserver |
| `rname` | string | Administrator mailbox in DNS form (`admin.example.com.` is `admin@example.com`) |
| `ttl` | uint32 | TTL the SOA record is served with |
| `serial` | uint32 | Current serial |
| `refresh`, `retry`, `expire` | uint32 | Secondary timers, in seconds |
| `minimum` | uint32 | Negative-caching TTL (RFC 2308), in seconds |

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `404` | `zone not found: example.com.` | Unknown zone |
| `409` | `zone has no SOA record: example.com.` | The zone has no SOA |

---

## PUT /zones/{zone}/soa

Change SOA fields. Only the fields in the body change; the others keep their
value. The serial cannot be set: the server bumps it, so the
`transfer.also_notify` secondaries are notified and transfer the change. The
answer is served at once, including negative answers with the new `minimum`.

### Request

```bash
curl -s -X PUT http://127.0.0.1:8080/api/v1/zones/example.com./soa \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"rname": "dns@example.com", "minimum": 300}'
```

### Request fields

At least one field is required.

| Field | Type | Description |
|-------|------|-------------|
| `mname` | string | Primary nameserver. Dotted names are taken as fully qualified, single labels are relative to the zone. |
| `rname` | string | Administrator address, as `user@domain` or in DNS form. A user part containing dots is rejected. |
| `ttl` | uint32 | TTL of the SOA record |
| `refresh` | uint32 | Seconds between a secondary's serial checks |
| `retry` | uint32 | Seconds before a failed check is retried |
| `expire` | uint32 | Seconds after which a secondary that cannot reach the primary stops answering |
| `minimum` | uint32 | Negative-caching TTL |

Rules: every value is at most `2147483647`; `refresh`, `retry` and `expire`
are greater than zero; `retry` is shorter than `refresh`; `expire` is longer
than `refresh`. They apply to the SOA as it is after the change, so an edit of
one field can fail because of another field's current value.

### Response

**200 OK** with the new SOA, in the form of `GET /zones/{zone}/soa`.

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `no SOA field to update` | Empty body |
| `400` | `the SOA serial is managed by the server ...` | `serial` in the body |
| `400` | `SOA retry (3600) must be shorter than refresh (3600)` and similar | A value fails the rules above |
| `400` | `invalid admin email ...` / `SOA mname ...` | Bad name or address |
| `400` | `Invalid request body` | Malformed JSON, an unknown field, a negative value or one over 2^32-1 |
| `404` | `zone not found: example.com.` | Unknown zone |
| `409` | `zone has no SOA record: example.com.` | The zone has no SOA |
| `421` | `not the Raft leader; ...` | Raft follower |
| `503` | replication error | The Raft write failed, or the edit was rejected when applied |

In a Raft cluster every node must run a release with SOA edits (newer than
1.3.1) before one is made: an older node keeps its old SOA until it next
installs a snapshot. Likewise an older node creates a zone with the default
timers when `POST /zones` sets them.

---

## GET /zones/{zone}/export

Export a zone in BIND format.

### Request

```bash
curl -s http://127.0.0.1:8080/api/v1/zones/example.com./export \
  -H "Authorization: Bearer $TOKEN" -o example.com.zone
```

### Response

**200 OK**

Headers: `Content-Type: text/plain; charset=utf-8` and
`Content-Disposition: attachment; filename="example.com.zone"` (characters
other than `a-z`, `0-9`, `-` and `.` in the file name are replaced by `_`).

```
$ORIGIN apidoc.test.
$TTL 3600

@	3600	IN	SOA	ns1.apidoc.test. hostmaster.apidoc.test. (
		2026091604	; serial
		3600	; refresh
		600	; retry
		604800	; expire
		86400	; minimum
	)

@	3600	IN	NS	ns1.apidoc.test.

mail	600	IN	MX	10 mx.apidoc.test.
www	3600	IN	A	192.0.2.45
```

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `404` | `zone example.com. not found` | Unknown zone |

---

## POST /zones/{zone}/ptr-bulk

Generate PTR records (and optionally forward A records) for every address in
an IPv4 range.

### Request (preview)

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/zones/2.0.192.in-addr.arpa./ptr-bulk \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "cidr": "192.0.2.0/30",
    "pattern": "host-[A]-[B]-[C]-[D].example.com.",
    "addA": true,
    "preview": true
  }'
```

### Request (apply)

Send the same body with `"preview": false` (or without `preview`).

### Path parameter

`{zone}` must be the exact name of an existing `in-addr.arpa.` zone, such as
`2.0.192.in-addr.arpa.` for a /24.

### Request fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `cidr` | string | **Yes** | IPv4 CIDR, at most 65536 addresses (/16). The network must lie inside the reverse zone (for a /24 zone the prefix must be /24 or longer and match the zone's octets). Every address in the range is processed, including network and broadcast addresses. |
| `pattern` | string | **Yes** | Up to 255 characters; must contain `[A]`, `[B]`, `[C]` and `[D]`. The result is a host name, always treated as absolute (a missing trailing dot is added), used as PTR target and, with `addA`, as the A record owner. A result that is not a valid DNS name is rejected with 400. |
| `addA` | bool | No | Also create forward A records named by the pattern. Each A record is added to the most specific loaded zone that contains the name (e.g. `example.com.` for `host-1.example.com.`). If no loaded zone contains a generated name, the request (preview included) fails with 400 and nothing is written. |
| `override` | bool | No | Replace existing PTR (and A) records instead of skipping them |
| `preview` | bool | No | Only report what would change |

For `192.0.2.1`, `[A]` = `192`, `[B]` = `0`, `[C]` = `2`, `[D]` = `1`.
Created records have TTL 3600.

### Preview response

**200 OK**
```json
{
  "preview": true,
  "total": 4,
  "willAdd": 4,
  "willAddA": 4,
  "willSkip": 0,
  "willOverride": 0,
  "changes": [
    {
      "ip": "192.0.2.1",
      "ptrName": "host-192-0-2-1.example.com.",
      "aName": "host-192-0-2-1.example.com.",
      "aZone": "example.com.",
      "action": "add",
      "ptrExist": false,
      "revRecord": "1"
    }
  ]
}
```

| Field | Description |
|-------|-------------|
| `changes[].action` | `add`, `override` (existing PTR and `override: true`) or `skip` (existing PTR, no override) |
| `changes[].ptrName` | Generated name (PTR target) |
| `changes[].revRecord` | PTR owner name relative to the zone (`1` for `1.2.0.192.in-addr.arpa.`) |
| `changes[].oldPtr`, `oldA` | Existing values, when present |
| `changes[].aName`, `aZone`, `aExist` | Present only with `addA`; `aZone` is the forward zone that receives the A record |
| `willOverride` | Counts both PTR and A overrides |

### Apply response

**200 OK**
```json
{
  "added": 4,
  "addedA": 4,
  "exists": 0,
  "existsA": 0,
  "skipped": 0
}
```

| Field | Type | Description |
|-------|------|-------------|
| `added` | int | PTR records created |
| `addedA` | int | A records created |
| `exists` | int | PTR records that could not be added |
| `existsA` | int | A records that already existed (and were kept) or could not be added |
| `skipped` | int | Addresses skipped because a PTR existed and `override` was false (no PTR and no A written for them) |

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `cidr and pattern are required` | Missing field |
| `400` | `pattern too long` | Pattern over 255 characters |
| `400` | `Invalid CIDR: ...` | Unparseable CIDR |
| `400` | `Only IPv4 CIDR is supported` | IPv6 range |
| `400` | `CIDR too large (max /16)` | More than 65536 addresses |
| `400` | `Pattern must contain [A], [B], [C], [D] placeholders` | Placeholder missing |
| `400` | `Pattern produces an invalid host name "..."` | Generated name is not a valid DNS name |
| `400` | `No zone is authoritative for ...; create the forward zone before adding A records` | `addA` with a name outside every loaded zone |
| `400` | `zone ... is not a reverse DNS zone (.in-addr.arpa)` | Not a reverse zone |
| `400` | `CIDR network 198.51.100.0 does not belong to reverse zone 2.0.192.in-addr.arpa.` | Range outside the zone |
| `400` | `CIDR prefix /16 is too small for zone ... (minimum /24)` | Range wider than the zone |
| `404` | `Zone 2.0.192.in-addr.arpa. not found` | Unknown zone (exact name required) |
| `500` | `Failed to delete existing PTR record: ...` | Override failed part-way; earlier changes stay applied |

---

## GET /zones/{zone}/ptr6-lookup

Find the PTR record of an IPv6 address in an `ip6.arpa.` zone. Read-only.

### Request

```bash
curl -s "http://127.0.0.1:8080/api/v1/zones/8.b.d.0.1.0.0.2.ip6.arpa./ptr6-lookup?ip=2001:db8::1" \
  -H "Authorization: Bearer $TOKEN"
```

### Query parameters

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `ip` | string | **Yes** | IPv6 address (IPv4 and IPv4-mapped addresses are rejected) |

### Response (found)

**200 OK**
```json
{
  "ip": "2001:db8::1",
  "ptr": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
  "ptrFQDN": "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
  "target": "www.example.com.",
  "ttl": 3600,
  "found": true
}
```

### Response (not found)

**200 OK**
```json
{
  "ip": "2001:db8::2",
  "ptr": "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
  "ptrFQDN": "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
  "found": false
}
```

| Field | Type | Description |
|-------|------|-------------|
| `ip` | string | The address as sent |
| `ptr` | string | Nibble-reversed name without trailing dot |
| `ptrFQDN` | string | Same name with trailing dot |
| `target` | string | PTR target (only when found) |
| `ttl` | uint32 | TTL (only when found) |
| `found` | bool | Whether a PTR record exists |

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `IP parameter is required` | Missing `ip` |
| `400` | `Invalid IPv6 address` | Not an IPv6 address |
| `400` | `Zone is not an IPv6 reverse zone (must end with ip6.arpa.)` | Wrong zone type |
| `404` | `Zone ... not found` | Unknown zone (exact name required) |

---

## POST /zones/reload

Re-read one zone from the file it was loaded from, without restarting.
**Admin only.** Zones created through the API without `zone_dir` have no file
and cannot be reloaded. To reload every zone and the rest of the configuration,
use `POST /api/v1/config/reload`.

### Request

```bash
curl -s -X POST "http://127.0.0.1:8080/api/v1/zones/reload?zone=example.com." \
  -H "Authorization: Bearer $TOKEN"
```

### Query parameters

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `zone` | string | **Yes** | Zone name; case and the trailing dot do not matter |

### Response

**200 OK**
```json
{
  "message": "Zone example.com. reloaded"
}
```

### Error responses

| Status | Error | Cause |
|--------|-------|-------|
| `400` | `Missing zone parameter` | No `zone` |
| `403` | `Admin role required` | Caller is not an admin |
| `500` | `zone example.com. not found` | Unknown zone, or a zone without a file |
| `500` | parse/validation error, or `Failed to reload zone` | Zone file invalid or unreadable |
| `503` | `Zone manager not available` | Subsystem unavailable |

---

## Common error format

All errors are JSON:

```json
{
  "error": "Error description"
}
```

| Status | Meaning |
|--------|---------|
| `200` | Success |
| `201` | Created |
| `400` | Bad request (validation error, malformed JSON, body over 64 KiB) |
| `401` | Missing or invalid token, or cookie-only authentication on a write |
| `403` | Role too low |
| `404` | Zone, record or sub-path not found |
| `405` | Method not allowed |
| `409` | Conflict (zone already exists, invalid zone name, duplicate record, CNAME exclusivity) |
| `421` | Write sent to a Raft follower |
| `429` | API rate limit (100 requests per minute per client IP) |
| `500` | Internal error (reload failure, partial bulk PTR failure) |
| `503` | Zone manager or Raft replication unavailable |

Error texts that contain `/` are replaced by a generic message such as
`Not found`.

---

## Security notes

- **Global RBAC.** Operators can change every zone; there is no per-zone
  isolation.
- **Input hygiene.** Owner names containing zone-file syntax characters and
  RDATA containing newlines or NUL are rejected, so a request cannot inject
  lines into a zone file. Record type and RDATA must also parse as a zone-file
  record (`400` otherwise), so an API write cannot make the zone file
  unloadable.
- **Export file names** are sanitised.
- **Body limit.** Request bodies are limited to 64 KiB.
- **Logging.** The API logs one line per request (method, path, status,
  latency). Bulk PTR runs also log a summary. There is no separate audit log of
  zone changes.

---

## Example: complete zone workflow

### 1. Create a zone

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/zones \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name": "example.org.",
    "ttl": 3600,
    "admin_email": "hostmaster.example.org.",
    "nameservers": ["ns1.example.org.", "ns2.example.org."]
  }'
```

### 2. Add records

```bash
# A record (relative owner name)
curl -s -X POST http://127.0.0.1:8080/api/v1/zones/example.org./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A", "ttl": 3600, "data": "192.0.2.1"}'

# MX record at the apex
curl -s -X POST http://127.0.0.1:8080/api/v1/zones/example.org./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "example.org.", "type": "MX", "ttl": 3600, "data": "10 mail.example.org."}'

# TXT record (no surrounding quotes)
curl -s -X POST http://127.0.0.1:8080/api/v1/zones/example.org./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "example.org.", "type": "TXT", "ttl": 3600, "data": "v=spf1 include:_spf.example.org -all"}'
```

### 3. List zones and records

```bash
curl -s http://127.0.0.1:8080/api/v1/zones -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/api/v1/zones/example.org. -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/api/v1/zones/example.org./records -H "Authorization: Bearer $TOKEN"
curl -s "http://127.0.0.1:8080/api/v1/zones/example.org./records?name=www" -H "Authorization: Bearer $TOKEN"
```

### 4. Change a record (always send `ttl`)

```bash
curl -s -X PUT http://127.0.0.1:8080/api/v1/zones/example.org./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A", "old_data": "192.0.2.1", "data": "192.0.2.2", "ttl": 3600}'
```

### 5. Export the zone

```bash
curl -s http://127.0.0.1:8080/api/v1/zones/example.org./export \
  -H "Authorization: Bearer $TOKEN" -o example.org.zone
```

### 6. Delete records

```bash
# one record of the RRset
curl -s -X DELETE http://127.0.0.1:8080/api/v1/zones/example.org./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A", "data": "192.0.2.10"}'

# the whole RRset
curl -s -X DELETE http://127.0.0.1:8080/api/v1/zones/example.org./records \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "www", "type": "A"}'
```

### 7. Delete the zone

```bash
curl -s -X DELETE http://127.0.0.1:8080/api/v1/zones/example.org. -H "Authorization: Bearer $TOKEN"
```
