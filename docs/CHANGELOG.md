# Changelog

All notable changes to NothingDNS are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.6.10] — 2027-01-02

Fixes for servers that resolve names themselves (`resolution.recursive`) and validate DNSSEC. Upgrading is recommended for them.

### Fixed

- **A query for the CNAME record of a name below a DNAME was answered with NXDOMAIN** if the target of the DNAME has no such name, although the answer contains the CNAME. It is NOERROR now, as from BIND.
- **IPv6 reverse names and other long names were not resolved** (SERVFAIL) with `resolution.recursive` and the default settings: each query sent for query name minimisation counted towards `max_depth` (10). Such queries no longer count, at most 10 are sent per name, and the full name follows (RFC 9156).
- **Names behind a server that fails a minimised query were not resolved**: the server is now asked for the full name before it is given up.
- **A signed wildcard CNAME got SERVFAIL** with `resolution.recursive` and DNSSEC validation: the proof that belongs to it was lost when the CNAME was followed.
- **Signed names below an alias got SERVFAIL if the target of the alias could not be resolved**, such as `_acme-challenge.www` while `www` points to a name that is gone.
- **Existing names were denied from the NSEC cache** in signed zones: a name without records of its own but with names below it got NXDOMAIN instead of an empty answer, and the DS record of a signed zone was reported as missing.
- **A forged or unsigned record of a signed zone was accepted if an alias in an unsigned zone led to it.** Such an answer is SERVFAIL now. It was never marked as validated.
- A query for a DNAME record now follows a CNAME like a query for any other type.

## [1.6.9] — 2027-01-01

Secondaries get changes of large zones faster, and BIND secondaries with many zones no longer have transfers refused. Upgrading is recommended for servers with BIND secondaries.

### Fixed

- **BIND secondaries with many zones had transfers refused**: BIND keeps the connection of a transfer open for about 5 seconds, and the server closed every new one once an address had 64 (DNS over TLS: 100), although the others were idle. The connection that has been idle the longest is closed instead now.
- **A very large `cache.size` kept the server from starting**: room for all entries was reserved at start, although the value is only a limit, so a mistyped number in the dashboard or the configuration used up the memory. The cache now grows with its entries.
- **RPZ rules added through the API with the action `passthru` or `tcp-only` blocked the name.** These names from policy files were taken for `NXDOMAIN`; now they have the same meaning as in a file.

### Changed

- **Record edits through the API and the dashboard reach secondaries as an incremental transfer (IXFR)** in zones of at least 1000 names. Until now only Dynamic DNS did, and every other edit made the secondary fetch the whole zone. Changes of the SOA fields and reloaded zone files still cause a full transfer.
- **Encrypted cluster snapshots need less memory at start**: the file is read in one piece of its own size. One that exceeds the limit of 1 GiB is refused without being read.

## [1.6.8] — 2026-12-31

A record or zone with an invalid name could keep the server from starting again. Upgrading is recommended for everyone who edits zones through the API, the dashboard or Dynamic DNS and keeps them in files.

### Fixed

- **A record or zone with an invalid name kept the server from starting again**, for example the record `-foo` or `a..b`, or the zone `-z.test`. The API, and Dynamic DNS for records, accepted such names although they are never served, and with `zone_dir` or a zone file the next start failed at that line. A record named `$ttl` changed the default TTL of the zone instead. These names are refused now, as is Dynamic DNS data that cannot be served. **If a start already fails for this reason, remove the line named in the error message from the zone file.**
- **Some records had another value after a restart**, if they were added through the API with `;`, parentheses or only partly with quotes, and the zone is kept in a file: `CAA 0 issue ca.example;x=1` lost everything from the semicolon on. Records are now written so that they are read back unchanged. **Records already cut off have to be entered again.**
- **A stored secondary zone or cluster snapshot with a name such as `$x` could not be loaded.** Only that record is left out now.

## [1.6.7] — 2026-12-31

Fixes for editing zones and records and for the Go, Python and TypeScript SDKs, and a security update of the libraries used for tracing. Servers with `tracing.enabled: true` should be upgraded.

### Fixed

- **Changing a record to the value of another one in the same set stored that record twice.** The change is refused now, as it already was for a changed name.
- **A new zone could get name servers or a contact address that are not valid domain names**, and the same name server twice. Invalid names are refused, and duplicates are left out.
- **HINFO records without quotes** were refused if a space was escaped (`a\ b`).
- **LOC records**: sizes and precisions are rounded once instead of digit by digit (`1.45m` became `2m`), and altitudes and sizes just outside the permitted range are refused.
- **Go, Python and TypeScript SDKs**: a response in an unexpected form gives an error instead of empty or zero values, and invalid base URLs, headers and timeouts are reported before a request is sent.

### Security

- **OpenTelemetry libraries updated to 1.48.0** (GHSA-g3pw-h497-xqr9, GHSA-fjhj-hvgg-j937, GHSA-49pp-h3pg-v763). They are used only with `tracing.enabled: true`; malformed exporter headers could put credentials in the log.

## [1.6.6] — 2026-12-30

Fixes for zone files, the configuration parser, `dnsctl`, the dashboard and the SDKs. Version 1.6.5 was not published on its own: this release contains all of its changes as well.

### Fixed

- **Text records with escapes but without quotes were served wrong**: `TXT v=DKIM1\; p=…` had the backslash in the answer, `a\ b` was split into two strings, and `\065` was served as those four characters. They are now read as in RFC 1035 §5.1. **Check such records after the upgrade if you had worked around this.** Records in quotes were not affected.
- **Valid zone files were refused**: `$INCLUDE "file"` with quotes, `$GENERATE` with the nibble formats `n` and `N` (for IPv6 reverse zones), and SVCB/HTTPS records whose `mandatory` keys are not in ascending order. `\$` in `$GENERATE` now gives a literal `$`.
- **A CAA value without quotes lost repeated spaces.**
- **Valid YAML was refused in the configuration file**: lists and mappings in brackets that span several lines, plain values that begin with a number (`123 Main`), a list inside a list, an indented document, and the country code `NO` as a key of the GeoDNS settings.
- **A query for a name with a non-ASCII character could be answered from the wrong zone**, for example with the Kelvin sign instead of the letter `k`. Flushing a name from the cache had the same fault.
- **`dnsctl dig` showed the wrong status for extended response codes** (BADVERS, BADCOOKIE), printed the EDNS record as an ordinary one, and always showed the class `IN`.
- **`dnsctl dnssec keys` showed no key tag and no KSK/ZSK flags.** Large counters are no longer printed as `1e+06`.
- **`dnsctl cache flush ""` emptied the whole cache**, for example in a script with an unset variable. It is an error now, and so are extra arguments to `dnsctl record remove`, which were ignored.
- **Dashboard**: the 10-second limit of a request did not cover the reading of the response, and the warning about a network open to everyone was missing for `192.0.2.1/0` and similar spellings.
- **Go SDK: `Zones.PTRBulk` without `Preview` wrote the records**, although its documentation and the other SDKs preview by default. **Set `Preview` to `false` to write them.**
- **C#, Go, Python and TypeScript SDKs**: the timeout covers the whole response, errors keep the HTTP status if the response is cut off, unexpected responses give an SDK error, and base URLs, queries and headers are handled more strictly.

## [1.6.5] — 2026-12-30

Secondaries now load zones from BIND with its default settings, and many zones at once. Encrypted DNS connections (DoT, DoQ, DoWS) no longer wait for one slow query, and a shutdown no longer waits for other servers. Upgrading is recommended for everyone, above all for secondaries.

### Fixed

- **DNS over TLS: one name whose servers do not answer held back every other answer on the same connection**, by about 5 seconds for each such name. Phones ("Private DNS") and systemd-resolved send all their queries over one connection, so all their lookups waited. Up to 16 queries per connection are now answered at the same time, as over TCP, and answers can arrive in a different order than the queries (RFC 7766, RFC 7858). DNS over WebSocket had the same fault and works the same way now.
- **Zone transfers over the DNS-over-TLS listener never worked**: the server sent the first message and then nothing, and `dig` refused to ask because the server did not select the ALPN protocol `dot`. AXFR and IXFR now work there, with the same `transfer.allow_list` and TSIG rules as over TCP. The XoT listener was not affected.
- **DNS over TCP: a client that did not read its answers for more than 30 seconds got a corrupt stream afterwards**: a partly sent answer was followed by the next one. The server now closes such a connection.
- **Answers signed with TSIG failed verification over the encrypted transports if the query asked for padding**: the padding was added after signing. Signed answers are no longer padded.
- **HTTP requests that took longer than 10 seconds got a broken connection instead of their response.** With the default settings this happened to DoH clients whenever the only upstream server was silent (they now get SERVFAIL), and to a configuration reload with very large zones, which was applied all the same. The export of a large zone over a slow connection was cut off after 10 seconds. The 10 seconds now apply to each 64 KiB of a response, not to the whole request.
- **Zone transfers over XoT were cut off after 60 seconds**, so that a large zone never reached a secondary behind a slow connection. The limit now applies to each message.
- **A shutdown or a reload waited for a health check in progress when an upstream server did not answer**: up to 10 seconds, or longer with a larger `resolution.timeout`.
- **A secondary could not load zones from BIND and other primaries that put more than 512 records into one message**, which BIND does with its default settings for zones of short records, for example with 3,000 `A` records: every transfer failed with `too many answer records`. A transfer message may now have as many records as fit.
- **A secondary with many zones loaded only a part of them at start**: it requested all zones at once, and the primary refused the connections above its limit (NothingDNS: 64 per address). In our test with 300 zones of 3,000 records, 220 to 240 of them waited 5 minutes for the next attempt. Now at most 10 zones are transferred from one primary at the same time, and the others wait for their turn.
- **A shutdown waited for a zone transfer in progress**: 27 seconds if the primary did not answer, and if the transfer took longer than `shutdown_timeout` (30 seconds), the remaining shutdown steps were skipped, among them the last attempt to save zones that could not be written before. Transfers are now ended at once; the zone is fetched again after the start.
- **Zones with more than a million records could not be transferred to a secondary**, although the server can serve them. The limit is 10 million now.
- **DNS over QUIC: a query that gets no answer, for example because of an RPZ rule with the action `DROP`, looked like an answered one**: the server ended the stream normally but empty. To a client that is a protocol error for which RFC 9250 has it close the connection, with all its other queries. The server now resets that one stream (`DOQ_INTERNAL_ERROR`).
- **DNS over QUIC: an answer that took 30 seconds or more to find was not sent**, for example SERVFAIL for a silent upstream server with `resolution.timeout: 15s`. The limit of 30 seconds now applies to the sending only.
- **DNS over QUIC: one query waiting for an upstream server delayed a shutdown**, by about 9 seconds with the default settings and longer with a larger `resolution.timeout`, possibly beyond the point at which Docker or systemd kills the server.
- **DNS over QUIC: a message without a question got no answer.** It gets FORMERR now, as over the other transports.
- **Some records changed or got lost on the way to a secondary or into a saved zone file**, for example `AAAA ::ffff:192.0.2.1`: the secondary loaded the zone without that record and without a warning.
- **Zone files with valid records were refused, or served with other data**: `TXT \# 2 0161` (RFC 3597 notation) was served as the text itself, `MX \# …`, service parameters with spaces (`alpn="a b"`) and an IPv4-mapped `ipv6hint` were errors, and so was a zone whose SOA record is in a file loaded with `$INCLUDE`.
- **Turning the cache off while answers were being stored could leave some of them in it.** Flushing the name `.` from the cache removed nothing.

### Added

- **Zone transfers over DNS over QUIC** (RFC 9250 §5.7): AXFR and IXFR requests were refused there. The rules are those for TCP: `transfer.allow_list` and TSIG.

### Changed

- **Zone transfers over TCP and DoT put many records into one message** (RFC 5936 §2.2) instead of one. Large zones transfer faster and with about a third less data.

## [1.6.4] — 2026-12-29

A blocklist, RPZ or GeoIP source that is missing or cannot be downloaded no longer keeps the server from starting or a reload from being applied. Upgrading is recommended if you use any of them.

### Fixed

- **A blocklist URL that could not be downloaded kept the server from starting**: it waited up to 30 seconds for each URL without answering any query, and then ended. A reload was refused for the same reason, so that zone changes were not applied either. A start or reload now waits at most 5 seconds for the lists. Downloads that take longer, or that fail and are repeated, go on in the background with a warning in the log. At a start the names of such a list are not blocked until it has arrived; after a reload its previous entries stay in use.
- **A missing or unreadable blocklist, RPZ or GeoIP file kept the server from starting**, and a reload with one was refused, so that zone changes were not applied either. The server now runs without the file and logs a warning (`NOT USED`): **the names in it are not blocked until a reload finds it again**. If the file was read before, a reload keeps its previous content. `-validate-config` warns about such files; `-validate-production-config` still refuses them.
- **The examples for `blocklist.urls` could not work**: they had host names, but only public IP addresses are accepted, and the server did not start with them although `-validate-config` called the configuration valid. Such a URL is now reported by `-validate-config` and in the log, and the server runs without that list. The documentation shows how to use lists that have a host name.

## [1.6.3] — 2026-12-29

A single query or client could stop the answers to everyone: servers that do not answer kept all workers busy, and a configuration reload waited for every query in progress. Upgrading is recommended for everyone.

### Fixed

- **A few queries per second for names whose DNS servers do not answer could stop all UDP answers**, those for local zones included: each such query occupied a worker for 5 to 20 seconds, and the number of workers was fixed (`udp_workers`, by default 4 per CPU core and socket). In our test with 8 workers, 10 queries per second from one client were enough. This affected servers with `resolution.recursive: true`, and forwarding ones whose upstream servers were all silent. The server now adds workers while its own ones wait. At most 4096 queries wait for other servers at the same time; further ones for names that are not cached get SERVFAIL at once.
- **With `resolution.recursive: true`, one silent nameserver of a zone made many of its names fail**, although the zone's other nameservers worked: about half of the queries ended in SERVFAIL after 5 seconds if one of two was silent. The next nameserver is now asked as well after half a second (a tenth of `resolution.timeout`, at least 200 ms), and the first good answer is used.
- **A configuration reload (SIGHUP, the API or the dashboard) could stop all answers**, those for local zones included: it waited for every query in progress, and new queries waited for the reload. One query to a silent upstream server was enough for a pause of 9 seconds. A client that sent queries over TCP and did not read the answers extended it for as long as it kept doing so (no answer within the 35 seconds of our test). Changing `cookie.enabled` at runtime had the same effect. Queries in progress now finish with the settings they started with, and nothing waits for them.
- **In a Raft cluster with `cluster.forward_updates`, a reload at the moment an UPDATE was being forwarded could stop the server for good**: the two waited for each other.
- **SIGHUP ended the server while it was still starting**, for example `systemctl reload` right after a start with large zone files, and systemd did not start it again. The reload is now carried out as soon as the server is ready.

## [1.6.2] — 2026-12-29

For servers that forward to two or more upstream servers: when one of them stops answering, the others now take over within about a second. Upgrading is recommended for them.

### Fixed

- **One silent upstream server could stop nearly all forwarded answers for 10 seconds**, although others were configured: queries waited 10 seconds for it, longer than clients do, and under load (1,500 queries per second in our test) they occupied every worker, so that some queries for local zones went unanswered too. Now another healthy server is asked as well after 1 second (a fifth of `resolution.timeout`, at least 200 ms), the first good answer is used, and new queries avoid a server while it is late. A server that takes longer than a second therefore causes some queries to be sent to two servers.
- **With two upstream servers of which one had failed, every query met the failed one** instead of every second, until it was marked unhealthy.
- **A zone was served unsigned if its signing key has the key tag 0**, a valid tag that about one key in 65,536 has. The log said `DNSSEC key tag must not be zero`. Keys made with `dnsctl` were rarely affected, because it does not generate such keys.

## [1.6.1] — 2026-12-28

Corrects `config.example.yaml`: several of its examples kept the server from starting, or did nothing, once they were turned on. If you copied `upstream.quic` from it: that setting does not exist, and your queries to upstream servers are not encrypted.

### Fixed

- **The blocklist could not be turned on in `config.example.yaml`**: with `enabled: true` and `files:` or `urls:` left empty (only comments below it), the server did not start, because the empty list was read as one empty entry. The same holds for `rpz.files`, `cluster.seed_nodes`, `transfer.allow_list` (empty: nobody may transfer) and `transfer.also_notify`.
- **Examples in `config.example.yaml` that did not work when their `#` were removed**: `acl`, `transfer.allow_list` and `slave_zones` ended in a parse error, and `server.quic` lacked its certificate. **`upstream.quic` was shown although it does not exist**: it was ignored with a warning, and queries to upstream servers went out unencrypted. DoT (`server.tls`) now has an example. The `acl` example refused every client: it had a `deny` rule only, and clients that match no rule are refused. It now ends with an `allow` rule.

## [1.6.0] — 2026-12-28

Fixes a loss of zones that 1.5.3 and earlier versions have, and lets configurations start again that 1.5.3 refused. Upgrading is recommended for everyone.

If `nothingdns_zones_unsaved` is above 0, repair the disk before you restart the server: a restart loses the changes that are not saved yet.

### Added

- **Metric `nothingdns_zones_unsaved`**: zones with a change that could not be written to disk and that a restart would lose. The Helm chart has an alert on it (`NothingDNSZonesUnsaved`).
- **`dnssec.signing.renew_serial`**: secondaries of a zone the server signs kept signatures until they expired (30 days by default) if the zone did not change, and validating resolvers then rejected their answers. With this setting the server raises the serial in time, so that secondaries fetch new signatures. It is off by default because it rewrites the zone files, without their comments; the server warns at start if it signs zones and transfers are configured.

### Fixed

- **The persistent zone database could lose every zone in it**: if its directory was away for a moment (an unmounted volume) while a zone was changed, the next change after it was back replaced the database with that one zone. Zones that have no zone file were then gone after a restart.
- **A zone created while `zone_dir` could not be written was gone after a restart**, although the persistent database had it.
- **A zone change that could not be written to disk stayed unsaved after the disk was repaired**, until the zone's next change; a restart lost it. It is now written again every 30 seconds and at shutdown, and the log names zones whose changes are lost.
- **Settings that 1.5.2 ignored no longer keep the server from starting or reloading.** 1.5.3 refused them; now the server runs as 1.5.2 did and logs a warning, also with `-validate-config`:
  - an `acl` rule whose `networks:` or `types:` is empty or cannot be read (`any`, or two networks in one string). As in 1.5.2 **such a rule matches every client or query type**, so look for `THE RULE MATCHES EVERY` in the log. A single valid value (`networks: 10.0.0.0/8`) is still applied, as in 1.5.3.
  - with `dnssec.enabled: false`, an invalid `dnssec.signing`: `signature_validity` falls back to `720h`, NSEC3 `iterations` above 150 to 0, an unknown key type to `zsk`; a key without `private_key` is skipped, and without any key the zones are served unsigned.
  - an unknown `cluster.consensus_mode`, for example `Raft`: the node runs as `swim`, without Raft replication.
  - a signing key that cannot be loaded, when only zones in `views` use it: they are served unsigned.

## [1.5.3] — 2026-12-28

Bug fixes, several of them against data loss. Some settings that were ignored are now errors: read "Changed" before upgrading.

### Changed

Run `nothingdns -validate-config` before upgrading; these are now errors instead of being ignored:

- an `acl` rule with `networks:` or `types:` present but empty (see the first entry below)
- `-config` naming a file that does not exist
- an unknown `cluster.consensus_mode`, for example `Raft`
- an invalid `dnssec.signing` section while `dnssec.enabled` is `false`, for example `signature_validity: 30d` (write `720h`)

A second server on the same `storage.data_dir` (without that setting: the same `zone_dir` or working directory) now refuses to start.

A server with `slave_zones` now answers `SERVFAIL` for the names of such a zone until its first transfer and after it expires, instead of asking the upstream servers or answering `REFUSED`.

`cache.enabled: false` now really turns the cache off, and `dnssec.signing.signature_validity` now also applies to answers.

A cluster without `peers` (Raft) or without `encryption_key` and a missing `dnssec.trust_anchor` file already stopped the server at start; `-validate-config` and reload now report them as well.

Go, Python, TypeScript, Java and C# SDK: the fields of a planned change in the bulk PTR preview were renamed (see below).

Helm chart:

- `replicaCount` above 1 or autoscaling is refused while `persistence.enabled` is on: the pods shared one volume and lost each other's zones. Install one release per node.
- `networkPolicy.ingressRules` is now applied as written, `ports` included. The API, DoT and XoT ports used to be open to everyone whatever the rules said.
- `config.cluster.bind_addr` defaults to the pod's IP.

### Fixed

- **Installers could destroy data**: `setup.sh` without a terminal (`curl ... | bash`) replaced an existing configuration. In `install.sh`, answering "y" to "Overwrite config?" generated a new storage key and discarded the old one, so the zone database could not be opened any more. A reinstall also deleted all dashboard users when `/etc/nothingdns/credentials` had no password. Configurations are now kept or backed up, and the storage key and the users always stay.
- **`install.sh` stopped with an error under cron, cloud-init and Ansible**, and without root it took a running NothingDNS for a foreign DNS server on port 53.
- **`update.sh` could leave the server stopped**: it stopped the service before all downloads were verified, and did not go back when the new version failed to start. It now downloads first, keeps the old binaries as `*.backup` and restores them.
- **`uninstall.sh` deleted the storage key while keeping the encrypted data.**
- **`backup.sh` wrote archives that everyone on the host could read**, secrets included, and archives with links that `restore.sh` refused. `restore.sh` left a configuration that the service user could not read.
- **`health-check.sh` reported DNS as healthy** when the answer was `SERVFAIL` or `REFUSED`.
- **Helm chart and Kubernetes manifests**: with TLS on the HTTP port, the probes failed and the pod was restarted forever. DoT never listened. Nodes of a cluster could not find each other. The "down" alert never fired. Port 53 could not be bound on some container runtimes. The plain manifests referred to a volume that does not exist, blocked the public upstream servers and cut off every other pod in the namespace.
- **Two servers on one `storage.data_dir` lost each other's zones**: each kept its own copy and the last write won, although both had confirmed the changes. The second one now refuses to start.
- **`-validate-config` approved clusters that could not start.** The sample configurations `deploy/production.yaml`, `staging.yaml` and `config-node{1,2,3}.yaml` were among them. They now start; `staging.yaml` is no longer an open resolver, and `production.yaml` answers loopback clients and every query type.
- **Bulk PTR preview in the SDKs**: every field except `action` was empty, because the SDKs read names that the server does not send. They now have `ip`, `ptrName`, `revRecord`, `ptrExist`, `oldPtr` and the A record fields. The documented pattern `host-{ip}` was refused by the server; it is `[A]-[B]-[C]-[D]`. The Python, Java and C# user models now have `config_defined`.
- **Names in a secondary zone without data were answered from elsewhere**: while a zone under `slave_zones` had never been transferred, or had expired, its names were sent to the upstream servers or answered from the parent zone, so clients got the public address of an internal name, or none. The answer is now `SERVFAIL`, and clients ask the next name server.
- **Zone names without the final dot** got `404` from `GET /api/v1/zones/{zone}`, `ptr-bulk` and `ptr6-lookup`, and a record added that way got a TTL of 3600 instead of the zone's default.
- **A Raft node that could not remove a zone file kept serving the deleted zone**, even after a restart, while the other nodes no longer had it. The zone now goes out of service on every node, and the log names the file that is left.
- **Deleting a zone whose file cannot be removed answered `404`**, as if the zone were gone, although it stayed in service. The answer is now `500`, and the log gives the reason.
- **`GET /api/v1/zones` listed the zones in random order**, and with more than 5000 zones, different ones each time. They are now sorted by name.
- **Operations guide**: commands and API calls that do not exist were replaced, and the emergency ACL no longer refuses everyone.
- **`scripts/health-check.sh <host>:<port>`** asked the local machine for DNS and metrics instead of that host.
- **`install.ps1` left the configuration with its secret readable by every local user.**
- **An ACL rule could match every client**: `networks: 10.0.0.0/8` or `types: A`, written as one value instead of a list, was dropped without a message, and a rule without networks matches everyone. An `allow` rule meant for one network then let all clients in, and a `deny` rule locked all of them out. One value is now read as a list of one, and an empty `networks:` or `types:` is refused.
- **A missing configuration file started a server without its settings**: with `-config` naming a file that is not there, the server started on the built-in defaults, with no zones and no ACL, and did not say so. It now refuses to start. Without `-config`, the documented `/etc/nothingdns/nothingdns.yaml` is now used when there is no `config.yaml` in the working directory.
- **`server.http` without `bind` listened on a random port**: the documented default `:8080` is now used.
- **Online signing with only a ZSK, or a key without `type`**: the `DNSKEY` records were served unsigned, and validating resolvers rejected the whole zone. Such a key now signs everything, and `dnsctl dnssec sign-zone` accepts it too.
- **`dnssec.signing.signature_validity` had no effect on answers**: signatures made at query time were always valid for 30 days; only transferred zones used the setting.
- **`dnssec.signing` was not checked while `dnssec.enabled` is `false`**: a bad `signature_validity` was silently replaced by the default.
- **DNS64 turned off through the API could not be turned on again after a restart or reload**: the answer said to set it in the config file, where it already was.
- **Private and host-name upstreams from the config file could not be removed** through the API or the dashboard.
- **`cache.enabled: false` had no effect.**
- **`GET /api/v1/status` left out `healthy` when the cluster is unhealthy**, so `dnsctl server status` showed nothing in exactly that case.
- **`rrl.rate_limit` and `rrl.max_table_size` were reported as unknown keys** although they are applied.
- **Zones that carry their own signatures broke when `dnssec.signing` was on**: with online signing enabled for other zones, a zone signed with `dnsctl dnssec sign-zone` (or signed elsewhere) was signed again with the server's keys, which its `DNSKEY` records do not name. Validating resolvers rejected every answer. Such a zone is now served and transferred with its own signatures.
- **`DNSKEY` records in a zone file broke online signing**: if the zone file contained `DNSKEY` records, even those of the configured keys, they were served alone and signed with the wrong key, and validating resolvers rejected the whole zone. They are now published together with the configured keys and signed with the KSK.
- **Online signing with more or fewer keys than one KSK and one ZSK**: with two KSKs configured for a rollover, only one of them, picked at random, signed the `DNSKEY` records, so resolvers failed now and then while the parent's `DS` names just one. With two ZSKs, or two algorithms, only one signed the data. With a single KSK and no ZSK the data was not signed at all. Every configured key now signs, and a single KSK signs everything, as in `dnsctl dnssec sign-zone` and signed transfers. Answers grow by one signature per record set while two ZSKs are configured.
- **Zones configured only in a split-horizon view were not signed**: with `dnssec.signing.enabled`, only the zones under `zones` got signatures and a `DNSKEY`. A zone listed only under `views` was served unsigned, without a warning, so validating resolvers rejected it if its parent publishes a `DS`. Such zones are now signed with the configured keys, also when a reload adds them, and `-validate-config` checks the keys for them. View zones that carry their own signatures are served as before.
- **Aliases outside a split-horizon view ignored the client's view**: with `www.example.com CNAME host.corp.example` in a zone outside the views and `corp.example` in the client's view, the client got the public address of `host.corp.example`, or none, although a query for that name itself gave the view's address. The target now gets the address of the client's view, behind wildcard CNAME and DNAME records too.
- **`DS` queries for a zone that only a view holds**: when the server hosts the parent zone outside the view, a client in the view was told that there is no `DS`, so validating resolvers could not build the chain of trust. The parent zone now answers, as it does without views.
- **RPZ `CNAME` rules ignored the client's view**: a client in a split-horizon view that was redirected to a name in one of the view's zones (`bad.example CNAME portal.corp.example.`) got the public address of that name, or none. It now gets the address its view has.
- **Wildcard CNAME and DNAME targets in another zone were answered by the wrong zone**: the target was looked up in the alias's own zone first, then in the zones outside any view. In a split-horizon view, an alias to a name in another zone of the same view (`*.apps.corp.example CNAME host.other.example`) therefore got the address from the public zone or the upstream servers instead of the view's own. Without views, a target in a child zone hosted on the same server got `NXDOMAIN`, or no address. The target is now answered as for a plain CNAME: by the most specific zone, inside the view first.

## [1.5.2] — 2026-12-27

Bug fixes. After upgrading from 1.5.1:

- If you use GeoDNS rules, clients that reach a rule's name through an alias (`www CNAME cdn`) start to get regional answers.
- A secondary that already differs from its primary is not repaired by the upgrade; the first entry below says when that can have happened and what to do.

### Fixed

- **Secondaries could end up with a different zone after a primary's zone went back to an older serial**: the changes recorded for incremental transfers (IXFR) were kept when a zone was deleted and created again, or when an older zone file was loaded. If the new zone then reached a recorded serial through the API or the dashboard, a secondary could be sent the old zone's changes. It then had the primary's serial but not its data, so it saw nothing to fetch. The recorded changes are now dropped when the serial goes back or the zone is removed, and the secondary gets the full zone. Upgrading does not repair a secondary that already differs: change any record on the primary through the API or the dashboard once.
- **CNAMEs in a child zone were not followed when the server also hosts the parent zone**: with both `example.com` and `sub.example.com` loaded, a query for the address of an alias in `sub.example.com` was passed on to `example.com`. That answered with a referral to `sub.example.com`, or with `NXDOMAIN` if it has no delegation for it, so the alias did not work. It is now followed as in any other zone, in split-horizon views too.
- **GeoDNS rules were skipped behind an alias**: with `www CNAME cdn` in a zone and a rule for `cdn`, only a query for `cdn` itself got the regional address. A query for `www` got the address in the zone file, the same for every client, or `NXDOMAIN` if the name existed only in the rule. The same happened behind wildcard CNAME and DNAME records and in split-horizon views. Rules now apply at the end of the alias as well, so clients that use such an alias start to get regional answers.
- **GeoDNS rules of type `CNAME` answered only CNAME queries**: an address query for the name got an empty answer, or followed the CNAME in the zone file instead of the rule. The rule's CNAME is now followed for every record type the name has no data for in the zone, except at the zone apex.

## [1.5.1] — 2026-12-27

Security updates and bug fixes. Before upgrading from 1.5.0:

- Run `nothingdns -validate-config`. A `shutdown_timeout` of zero or less, and with tracing enabled a `tracing.endpoint` that is not a valid `http://` or `https://` URL, are now errors.
- Raft clusters: read "Clearing the log of an older release" in `docs/SPECIFICATION.md` §10.4 first. The first start still finds the old log.
- Scripts that change zones through a Raft cluster's API can now get `404`, `409` or `503` where the answer used to be a success.
- Searches of the query log for `reload.complete`, or for accepted NOTIFYs, may need an update.

### Security

- **Built with Go 1.27.5 and `golang.org/x/net` v0.64.0**: they fix the six vulnerabilities `govulncheck` reported in code the server calls (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052). Releases up to and including 1.5.0 are built with the affected versions. `golang.org/x/sys`, `x/crypto` and `x/text` moved along with them.
- **Dashboard build tools updated**: Vite 8.4.6, and the `parse5` and `semver` packages used by the build and tests, clear all `npm audit` findings. They affected the development server and tooling, not the dashboard that is served.

### Fixed

- **A dead upstream failed queries although another one was healthy**: with plain `upstream.servers`, a query went to one server only. A server counts as healthy until its third consecutive failure, so when it went down the queries that hit it got SERVFAIL (or a stale answer) while the other servers were working. A failed query is now retried once on another healthy server, chosen by the same strategy. A server that does not answer at all still costs its UDP and TCP timeouts first.
- **An open circuit breaker ended the query** (`upstream.anycast_groups` only): after five failures a target's breaker stays open for up to 30 seconds, and the target can count as healthy in that time (a health check found a standalone server working again, or the failures came from failed-over queries, which do not count against its health). A query that selected such a target, or was failed over to one, was refused although other targets were available. It now moves on to the next target whose breaker is closed.
- **Failover missed the other anycast groups**: with several `anycast_groups`, failover could settle on the group of the backend that had just failed and give up, or pick an unhealthy backend there, while another group had a healthy one. The failed backend is now left out before the group is chosen.
- **One mismatched TCP reply could take a working upstream out of use**: after a reply with the wrong ID, question or QR bit, the TCP connection went back to the pool. If its stream was one reply behind, every later query sent on it failed as well, and three of those marked the upstream unhealthy. Such a connection is now closed; only a connection that completed its exchange is reused.
- **A dead failover target kept counting as healthy** (`upstream.anycast_groups` only): a failed query on the target that was failed over to was recorded in its circuit breaker but not in its health state, so it stayed eligible until health checks noticed. Both are now updated, as for the target tried first.
- **`nothingdns_responses_total` missed many responses**: queries refused by the ACL or the rate limiter, answers from the blocklist or an RPZ rule, and malformed queries were answered but not counted, and a cached answer that was then blocked counted as NOERROR. Every response is now counted once, with the RCODE that was sent. Totals rise accordingly, and alerts on the SERVFAIL share (such as the Helm chart's) see a larger, correct denominator.
- **`nothingdns_upstream_queries_total` credited every query to the first configured server**: the `server` label now names the server or anycast backend that was asked (it was the anycast IP before), and prefetches, DNSSEC lookups and failovers are counted too.
- **Metrics history latency was the average since start**: `latency_ms` in `GET /api/v1/metrics/history`, and the upstream latency on the dashboard, barely moved on a server that had been up for a while. Each sample now averages the queries of its own minute.
- **A slow metrics scraper could hold up queries**: the exporter sent its output while holding a lock every query needs. It now renders the text first. A scrape taken under load can also no longer report a histogram bucket above `+Inf`.
- **Monitoring docs used metrics that do not exist**: the PromQL and alert examples in the operations, performance and Helm docs named `nothingdns_errors_total`, `nothingdns_latency_seconds_bucket`, `nothingdns_cache_queries_total` and others that the server never exported, so those alerts could not fire.
- **`health_check` of an anycast group was ignored**: `upstream.anycast_groups[].health_check` was read and validated, but every group was checked at the global `upstream.health_check` interval. A group with its own value is now checked at that interval.
- **An unresponsive trace collector could cost the login sessions at shutdown** (`tracing.enabled` only): the last spans were sent without a time limit and before the session tokens were saved, so with a collector that did not answer, shutdown ran into `shutdown_timeout` and `token_persistence_path` was not written. Spans are now sent last, for at most 5 seconds and at most half of the time left.
- **`OTEL_EXPORTER_OTLP_ENDPOINT` with a path sent spans to the wrong URL**: the variable is a base URL, so `https://collector/otlp` now means `https://collector/otlp/v1/traces`. A value that already ends in `/v1/traces` keeps working.
- **`tracing.level: none` still traced every query**: it now turns tracing off. `basic`, `detailed` and `verbose` record the same spans, which the docs now say.
- **An unusable `tracing.endpoint` was accepted**: spans then went to `localhost:4318` or nowhere. With tracing enabled, an endpoint that is not a valid `http://` or `https://` URL is now a configuration error. The Helm chart's example also named the collector's gRPC port (4317); it is 4318.
- **A DNS-over-QUIC connection could stop answering after 100 queries**: when a client's end-of-stream marker arrived separately from its query, the finished stream kept counting against the limit of 100 open streams, and the client could not send any more on that connection. A finished stream is now released when that marker arrives, or after 2 seconds without it.
- **DNS-over-QUIC clients could open unidirectional streams**, which the protocol does not use: the intended limit of none was read as the library's default of 100.
- **`memory_limit_mb` cleared the cache only once**: a cache that refilled before the next check (10 seconds), and so kept memory use at the critical level (95% of the limit), was not cleared again and could outgrow the limit. It is now cleared again, unless the last time did not bring memory use down.
- **`shutdown_timeout` of zero or less skipped the graceful shutdown**: the server exited at once, without saving login sessions. Such a value is now a configuration error.
- **The query log recorded refused NOTIFYs as accepted** (`logging.query_log`): a NOTIFY answered REFUSED (source not allowed) or NOTAUTH (unknown zone) got `action=accepted`. It is now `action=rejected`.
- **The query log recorded failed reloads as complete**: a reload that failed, by SIGHUP or through the API, was logged as `action=reload.complete` with an `error=` field. It is now `action=reload.failed`, still with the error. Update any search that relied on the old text.
- **Entries missing from the query log went unnoticed**: when the disk was full or the log could not keep up, entries were lost and nothing said so. The server log now gets a warning with the number of missing entries, at most once a minute and at shutdown.
- **A full disk could merge two query log entries**: when a write stopped partway, the next entry continued on the same line. It now starts on its own line.
- **A dynamic update could be served but not saved**: when the response to the first UPDATE after a start or reload could not be sent (the client had reset its connection), the change was applied in memory but not written to disk or to the IXFR journal until a later UPDATE. A restart before that lost it. Raft clusters were not affected.
- **Query log entries of one request had different `req=` values**: the entries of a transfer, NOTIFY or UPDATE now carry the same value as the query entry of that request, and so do the matching server log lines.
- **Secondaries could permanently miss a change made through the API**: only dynamic updates are recorded for incremental transfers (IXFR). When a record was changed through the API, the dashboard or a zone-file reload between two dynamic updates, a secondary that had not yet fetched it was sent the two updates without that change, and counted as up to date. It now gets the full zone. Upgrading does not repair a secondary that already missed a change: change any record on the primary through the API or the dashboard once, and the secondaries fetch the full zone.
- **Dynamic updates of record types without a name (`TYPE65280`) did not reach secondaries over IXFR**: such a record was left out of the incremental transfer. It is now included, and a recorded change that cannot be sent leads to a full transfer instead of being skipped.
- **Incremental transfers left an outdated ZONEMD digest on secondaries** (`zonemd: true`): the new digest was not part of the transfer, so a secondary that checks it would find the zone invalid. Such zones are now always transferred in full.
- **An expired secondary zone could stay down until a restart**: when a zone listed in `slave_zones` expired and its primary had been rebuilt with a lower serial, every transfer was refused as outdated although the expired copy was no longer served. An expired zone is now fetched in full and any serial is accepted. Before expiry a lower serial is still refused.
- **A change could wait on a primary that was behind** (`slave_zones[].masters` with several entries): a refresh ended at the first primary that answered, even if it had nothing new, so a change announced by another primary was not fetched until the first one had it. The other primaries are now asked too.
- **A secondary waited out the transfer timeout when it was up to date**: if the primary kept the connection open, each "no change" answer took `slave_zones[].timeout` (30 seconds by default), and new NOTIFYs and a shutdown had to wait for it. The answer now ends the transfer at once.
- **Secondary zones without data were listed as "synced"**: the API (`GET /api/v1/zones/transfers`) and the dashboard now show `pending` for a zone that was never transferred or has expired.
- **Unchanged secondary zones were transferred in full at every refresh** (`transfer_type: axfr`, or a primary without IXFR): the primary's SOA is now queried first, and the zone is transferred only if the serial differs. If the primary does not give an authoritative (and, with a TSIG key, signed) answer to that query, the zone is transferred as before. A zone edited on the primary without a new serial is therefore no longer picked up at a refresh.
- **A failed primary went unnoticed while another one answered** (`slave_zones[].masters`): the log now has a warning that names it. A primary that cannot be connected to is also no longer tried a second time in the same refresh.
- **Restarting a Raft cluster node could bring deleted records back**: followers never saved a snapshot, so a restart replayed every change since they joined on top of the zone files that already contained them (the leader did the same for changes made before its first snapshot). A record replaced by a dynamic update could be served again next to its replacement, and the SOA serial ran ahead of the other nodes', so a secondary that uses several of them could refuse newer data. The follower's log also grew without limit. Every node now saves snapshots and replays only what came after. **Upgrade**: the first start still finds the old log; follow "Clearing the log of an older release" in `docs/SPECIFICATION.md` §10.4, which also repairs nodes that already differ.
- **A Raft snapshot cut a zone off from its zone file**: after a node restored one, at a restart or when catching up, later changes no longer reached the file, and a configuration reload went back to the old data in it. The restored zone is now written to its file and stays tied to it.
- **Starting a Raft node could delete zone files**: a file put into `zone_dir` while the node was down was removed, because the cluster did not know the zone. The file is now kept and a warning names it; the zone is still not served until it is created through the API or the configuration is reloaded. In a Raft cluster this now applies to every node, as does the rule that an edit made to a zone file while the node is down is not used: until now followers read such files.
- **Dead Raft peers were reported alive**: a peer that had answered once stayed `alive` for good, so `GET /api/v1/cluster/status`, the dashboard, `nothingdns_cluster_nodes_alive` and `nothingdns_cluster_healthy` did not change when nodes failed, and the Helm chart's cluster alert could not fire. A peer that has been silent for 6 seconds now counts as `suspect`.
- **A Raft cluster reported refused zone changes as successful**: the API checked only that a change was replicated, not that the zones accepted it. Creating a zone that exists or is reserved was answered `201`, and deleting or changing a zone or record that does not exist `200` or `201`, although nothing changed. The answers are now the same as on a standalone server (`404`, `409`). Scripts that relied on the old success answers need a check for these. Bulk PTR counts a refused record under `exists` instead of `added`.
- **A change lost in a Raft leader change was reported as successful**: when the leader was replaced before a change was committed, and the new leader's change took its place in the log, the caller was told that its own change had been made. It now gets `503`, as when a change cannot be replicated in time. After a `503` a change may still have been made; look before you retry.

### Deprecated

- **`upstream.failover_timeout`** never had an effect: failover starts as soon as a query to a server fails, and `resolution.timeout` bounds each attempt. The key is still accepted, with a warning at start and on reload, and is gone from the shipped configs, the installers, the Helm chart and the dashboard. You can delete it from your configuration.

## [1.5.0] — 2026-12-05

This release also contains every change listed under 1.5.0-rc.1 below. Read its upgrade notes before upgrading from 1.4.x.

### Security

- **No known vulnerabilities in called code**: `govulncheck ./...` reports no called vulnerabilities for this release (built with Go 1.27.4).
- **A client could make the cache answer another name** (cache poisoning, denial of service): a DNS label may contain any byte, a dot included, so the two-label name `{www.example}.{com}` is a different name from `www.example.com`. Both were keyed alike in the shared answer cache and the RFC 9520 failure cache, while the forwarder asked upstream about the name exactly as the client sent it. One query for the dotted-label name, from any client allowed to recurse, stored its NXDOMAIN (or SERVFAIL) under `www.example.com`, and every client was then refused that name for the negative-cache TTL. Cache keys now escape a `.` or `\` inside a label (RFC 1035 §5.1), and the failure-cache key no longer trims the name (a first label starting with a space octet also collided), so different names never share an entry; ordinary names keep their answer-cache keys. Forwarding was affected whatever the `idna` settings (IDNA validation sees the same ambiguous name); the iterative resolver resolved the real name instead, so it answered the odd name wrongly but planted nothing.

### Fixed

- **mDNS answered questions of any class**: a query for the configured `mdns.hostname` in class CHAOS (or any class other than IN) was answered with the IN address record. RFC 6762 §6 requires the record class to match the question class unless that is ANY; such questions are now ignored (QU-bit IN and ANY questions are still answered).
- **mDNS re-announced every 30 seconds and announced a new name only once**: RFC 6762 §8.3 requires at least two announcements one second apart when a record is registered, and forbids regular periodic announcements. The hostname (and any registered service) was announced once, then re-multicast every 30 s for as long as the server ran. It is now announced twice, one second apart, and afterwards only answered when asked; the second announcement is skipped if the responder stops or the record is withdrawn or changed in that second.
- **mDNS did not withdraw its name on shutdown**: stopping the server left the announced `mdns.hostname` (and any registered service) in neighbours' caches until the TTL ran out. A clean stop now multicasts a TTL-0 goodbye for the hostname's address record, with the same data (RFC 6762 §10.1), and the existing TTL-0 goodbye for each registered service.
- **mDNS service goodbyes did not remove the service's SRV and TXT records**: RFC 6762 §10.1 says a goodbye repeats the record's data with a TTL of 0, and neighbours match on that data. The goodbye sent when a service was unregistered (or the responder stopped) carried a placeholder SRV (port 0, empty target) and an empty TXT, so neighbours kept the real SRV and TXT records until their TTL ran out. The goodbye now repeats the announced SRV and TXT data. Unregistering a name that was never registered no longer multicasts anything.
- **mDNS sent a service's TXT record in a different order on most sends**: the TXT strings were built in Go map order, which changes from call to call, so a service with two or more TXT keys published a different TXT record in each announcement and answer. Neighbours cached each variant as a separate record, and the goodbye could remove only one of them. The keys are now sent in a fixed order: a `txtvers` key first (RFC 6763 §6.7), then the rest sorted, so every send carries the same TXT data.
- **mDNS sent unique records without the cache-flush bit**: RFC 6762 §10.2 requires the cache-flush bit on the host's own unique records (A, AAAA, SRV, TXT) in responses to port 5353. Without it, a neighbour that had cached an old address or TXT for the name kept it next to the new one until its TTL ran out. Announcements and mDNS answers now set the bit. It is still never set on the shared DNS-SD PTR record or in legacy unicast replies (§6.7).
- **mDNS services probed their host name instead of their own name**: before announcing, a responder probes the names it is about to claim (RFC 6762 §8.1). A registered service claims SRV and TXT records at its instance name (for example `Printer._ipp._tcp.local.`), but it probed its target host name instead. That name belongs to the target host, and the service's own name was never checked. Services now probe their instance name.
- **mDNS ignored replies to its probes and took names other hosts already used**: before claiming `mdns.hostname` (or a service name), the responder sent three probe queries but never looked at the replies. When another host answered for that name, the responder still announced it. Since the cache-flush bit is now set, each such announcement also made neighbours drop the other host's address. RFC 6762 §8.1 says the prober MUST defer to the host that answers. Any reply naming the probed name, of any record type, that arrives while probing now counts as a conflict, with or without `mdns.browser`. The name is then not claimed: the server logs the existing "mDNS: not announcing …" warning and does not answer for it. This includes another NothingDNS node with the same `mdns.hostname` on the same link. A responder on the same machine is not detected, because the probes are sent with multicast loopback off. Replies that arrive before the first probe are ignored. No new name is picked automatically.
- **mDNS names registered before the responder started were never checked or announced**: RFC 6762 §8 requires a responder to probe and announce its names whenever it starts. A hostname or service registered before `Start` (or kept across a `Stop` and `Start`) was marked as probed even though no socket existed to probe with, and was never announced. `Start` now probes each such name again and announces it twice, one second apart. If another host answers for it, the registration is dropped and a warning is logged. Until its probe finishes, the name is not answered and gets no goodbye on stop. The server itself starts the responder before registering `mdns.hostname`, so this affects only code that uses the `mdns` package directly.

## [1.5.0-rc.1] — 2026-12-01

### Security

- **OpenTelemetry was updated to 1.47.0**: fixes GO-2026-6974, an
  `AttributeValueLengthLimit` bypass through runs of U+FFFD replacement runes
  in the tracing SDK. `govulncheck ./...` reports no called vulnerabilities
  for this release candidate.
- **Dashboard dependencies were updated**: React Router 8.5.3 fixes three
  route-manifest/deserialization/HTML-escaping advisories, and cross-spawn
  7.1.2 fixes Windows batch-file command injection. minimatch 11.0.10 fixes a
  quadratic wildcard-pattern compile path and incorrect literal escaping. The
  dashboard build now requires Node.js 22.22 or newer, matching React Router's
  supported runtime.
- **Built with Go 1.27.4**: fixes GO-2026-6859, a crash of HTTP/1 servers through a header race in `net/http`'s `MaxBytesReader`, which the API, dashboard, DoH and ODoH endpoints use. The release image builds from `golang:1.27.4-alpine`.

### Changed

Run `nothingdns -validate-config` before upgrading: some configurations and inputs that loaded before are now rejected.

- **Stricter configuration loading**: YAML flow collections need commas between items (`[a, b]`, `{a: 1, b: 2}`; `[a b]` is a load error instead of being read as one item); `metrics.path: /health` is refused because it shadows the health endpoint; a negative `cache.stale_grace_secs` and a non-scalar `tracing.sample_rate` are load errors.
- **Malformed DNS messages are refused**: a query with bytes after its last section, more EDNS options than the protocol limit, RDATA whose lengths run past the record, or an NSEC/NSEC3 type bitmap that is not in canonical form is treated as malformed (UDP queries are dropped, as for other unparsable packets) instead of being parsed partially. An ODoH message with trailing bytes is refused the same way.
- **API request bodies must be a single JSON value**: data after the JSON object is a 400 error.
- **Key and anchor checks**: an Ed25519 private key file whose public half does not match its seed, and an ECDSA key on the wrong curve for its algorithm, are refused at load. `dnsctl dnssec keygen --type` accepts only `KSK` or `ZSK` (anything else used to create a ZSK), and `dnsctl dnssec` trust anchor verification exits non-zero when an anchor is not currently valid.
- **Zone transfers over DoT**: AXFR and IXFR are accepted over DNS-over-TLS (port 853 on the DoT listener) as well as TCP, under the same transfer ACL and TSIG rules; they were refused as if sent over UDP.

### Fixed

- **DNS64 did not apply to zones this server hosts**: an IPv4-only name in a local zone answered NODATA to a AAAA query, so IPv6-only clients behind NAT64 could not reach it, while forwarded names were synthesized. RFC 6147 §5.1 has an authoritative DNS64 examine its own data; local names, in global zones and in split-horizon views (each view synthesizing from its own A records), directly or through an in-zone CNAME chain, now get a synthesized AAAA, with the same exclusion, CD-bit, TTL and RPZ rules as forwarded answers: an RPZ rule triggered by the A answer behind the synthesis answers the query (NXDOMAIN, DROP, TCP-only), and one that answered the AAAA query is not replaced by a synthesized address.
- **RPZ Local Data was not answered as specified** (draft-vixie-dnsop-dns-rpz-00 §3.6): a CNAME with a wildcard target (`bad.example.com CNAME *.garden.example.net.`) was sent literally instead of as `bad.example.com.garden.example.net.` (a name too long once rewritten is answered YXDOMAIN); a policy record of any type other than A, AAAA and CNAME (TXT, MX, …) blocked the name with NXDOMAIN instead of answering that type with the record and other types with NODATA, and multi-word RDATA was cut at its first space; and an IP trigger (`rpz-ip`, `rpz-client-ip`, `rpz-nsip`) with several local-data records served only the first. DNAME and DNSSEC records are refused as local data. The `TXT "drop"`, `"passthru"` and `"tcp-only"` shorthands are unchanged.
- **The deprecated RPZ PASSTHRU encoding was a CNAME to itself**: a rule whose CNAME points at its own trigger name (`ok.example.com CNAME ok.example.com.`), the PASSTHRU form older policy zones still use (draft-vixie-dnsop-dns-rpz-00 §10), answered the name with a CNAME to itself instead of exempting it from a wider rule. It is read as PASSTHRU now.
- **RPZ files ignored `$TTL`**: the directive was skipped as a malformed line (and counted as a parse error), so records stating no TTL were answered with TTL 0. It now sets their TTL (RFC 2308 §4).
- **Local CNAMEs to outside names were not followed with only the iterative resolver**: a server resolving with `resolution.recursive` and no upstream servers answered an alias such as `www CNAME cdn.example.net.` with the bare CNAME (RA=1) unless the target was already cached, so stub resolvers, which do not chase CNAMEs themselves, got no address. The target is now resolved iteratively, as a direct query for it is (the resolver is preferred when upstream servers are also configured, as in the rest of the pipeline).
- **RPZ response rules skipped answers already in the cache**: an `rpz-ip`, NSIP or NSDNAME rule (or a CNAME target listed as a QNAME trigger) loaded by a reload applied only to newly resolved answers; cached and stale answers kept being served until they expired. They are now checked on every cache hit and stale answer, as blocklist CNAME inspection already was.
- **Prefetch stripped DNSSEC signatures from cached answers**: on a forwarding server without a validator, the refresh of an entry cached for DO=1 clients was sent without the DO bit, so the RRSIGs were replaced by an unsigned answer and every DO=1 client (a validating stub or downstream resolver) got the answer without signatures until it expired. The refresh now asks with the DO bit of the entry it refreshes.
- **An RPZ response-IP rule could be bypassed through the cache**: when a local zone's CNAME pointed outside the server's zones, the target's upstream answer was cached under the target's own name without RPZ response checks, and cached answers are served without them. After one query for the alias, anyone asking for the target directly got an address an `rpz-ip`, NSIP or NSDNAME rule blocks. Such answers are no longer cached (as for prefetch refreshes); an RPZ walled-garden target is still resolved without RPZ checks, as the RPZ specification requires.
- **RPZ PASSTHRU exceptions did not hold, and rule precedence ignored the specification** (draft-vixie-dnsop-dns-rpz-00 §5): only one matching rule may decide a response, even a PASSTHRU, ranked by policy zone and then by trigger type (client IP, QNAME, response IP, NSDNAME, NSIP). A QNAME or client-IP `rpz-passthru` only let the query continue, so a response-IP, NSDNAME or NSIP rule of the same or a later zone still blocked the exempted name or client; it now outranks them, and a client's exemption is not cached for other clients. Within a zone the longest IP prefix now wins, so a `/32` PASSTHRU exception holds against a `/24` block whatever their order in the file; between zones listed in `rpz.files` the earlier file wins (zones in `rpz.zones` are still ranked by `priority`).
- **Standard RPZ IPv6 and client-IP triggers were ignored**: IPv6 response-IP, client-IP and NSIP triggers were read only as reversed hex nibbles, not in the encoding of the RPZ specification (draft-vixie-dnsop-dns-rpz-00 §4.1.1) that BIND and published policy feeds use — the address's 16-bit words reversed, `zz` for `::` (`128.3.zz.db8.2001.rpz-ip` is 2001:db8::3/128) — and client-IP triggers were recognised only as `.rpz-clientip`, not the specified `.rpz-client-ip`. Such rules were dropped without a match. Both are read now; the nibble form and `.rpz-clientip` still load, except that an owner of exactly eight single-hex-digit labels that is also a valid word encoding (no run of two zero labels) is now read as words.
- **RPZ rules written as `name CNAME .` (no TTL, no class) were skipped**: the RPZ file reader required four fields, so a record with the optional TTL and class left out — common in hand-written and published policy zones — was logged as malformed and never blocked anything. TTL and class are optional again (RFC 1035 §5.1).
- **RPZ files with absolute owner names never matched a QNAME**: a policy zone written in full (`bad.example.com.rpz.example.com. CNAME .`, as an AXFR dump or `named-compilezone` writes it) produced a rule for `bad.example.com.rpz.example.com` instead of `bad.example.com`. Absolute QNAME owners below the zone's SOA owner (or the `$ORIGIN` of an `@` SOA) are now read relative to it. IP and NSDNAME triggers were not affected.
- **RPZ files in `named-compilezone` layout lost rules**: an indented record (no owner, so the previous owner's, RFC 1035 §5.1) was read as a rule for the name `IN`, and relative owners after a `$ORIGIN` below the policy zone (`$ORIGIN example.net.rpz.example.com.` then `bad CNAME .`, or `$ORIGIN rpz-ip.…` then `32.1.2.0.192 CNAME .`) became triggers for the bare label. Both are now read as the zone file means them.
- **Relative names in RPZ record data discarded `$ORIGIN`**: a policy-zone redirect such as `bad CNAME sink` pointed at `sink.` instead of `sink.<origin>.`, and relative domain-name fields in Local Data such as PTR, MX, SRV, NAPTR and IPSECKEY were likewise served in the root zone. Master-file names in both fixed and conditional RDATA fields now follow the active origin (RFC 1035 §5.1); absolute names and RPZ control CNAMEs are unchanged.
- **Online-signed negative answers carried NSEC/NSEC3 records with the zone's `$TTL`**: RFC 9077 requires the lesser of the SOA MINIMUM and the SOA TTL. A resolver doing aggressive NSEC caching (RFC 8198) therefore kept denying a newly added name for `$TTL` (often a day) instead of the negative TTL. Denial records of NXDOMAIN, NODATA, insecure-delegation and wildcard answers now use the negative TTL, as `dnsctl`/offline signing already did.
- **A presigned NSEC3 zone's referral to an unsigned child carried no proof that the child has no DS**: the proof was rebuilt as an NSEC chain, which the zone's stored signatures do not cover, so it was dropped (RFC 4035 §3.1.4.1). Referrals from presigned zones now carry the zone's own stored NSEC/NSEC3 record and its RRSIG, as the DS answer for the cut already did.
- **Presigned NSEC3 zones signed with opt-out sometimes answered with a Bogus proof**: which names the proof chain held depended on which stored NSEC3 record happened to be read first (`dnsctl dnssec sign-zone` flags only the unsigned delegation's record). One bad pick stayed in use until the zone changed, and validators got SERVFAIL for the unsigned delegations. The chain is now exactly the zone's stored NSEC3 records.
- **Presigned zones in a key or algorithm rollover served Bogus wildcard, DNAME, CNAME-chain and referral answers**: those answers carried only the first stored RRSIG of each RRset, while direct answers carried all of them. During a rollover the first one can be by a key that is not (yet) in the DNSKEY RRset (RFC 6781 §4.1.4), so validators rejected the answer. Every stored RRSIG is now included (RFC 4035 §3.1.1).
- **Signing a large zone with NSEC3 took time quadratic in its size**: the type list of each NSEC3 record was gathered by scanning every record of the zone once per name. This ran in `dnsctl dnssec sign-zone --nsec3` and on every AXFR/IXFR of an online-signed NSEC3 zone (4,000 names: 228 ms → 6 ms; 40,000 names were on the order of 20 s per transfer). The output is unchanged.
- **A secondary that verifies ZONEMD rejected every transfer of an online-signed zone with `zonemd` enabled**: the transfer added signatures and the NSEC/NSEC3 chain but kept the ZONEMD digest computed over the unsigned zone, while RFC 8976 has it cover the zone as transferred. The digest is now recomputed over the signed stream and its RRSIG renewed (AXFR, and IXFR answered with the full zone).
- **Zone transfers over XoT (`server.xot`, RFC 9103) sent an online-signed zone unsigned**: AXFR over TCP and DoT carried DNSKEY, RRSIGs and the NSEC/NSEC3 chain, but the XoT listener built its own stream without them, so an XoT secondary served the zone unsigned and validators rejected its answers while the parent publishes a DS. XoT now sends the zone signed, and an IXFR that would be a diff sends the full signed zone, as over TCP.
- **XoT transfer responses carried no question section**: RFC 5936 §2.2.1 requires the first message of an AXFR response to copy the query's question, and AXFR over TCP did; the XoT listener sent every AXFR/IXFR message with an empty question section, which strict secondaries can reject. The first message now carries the question.
- **After a restart a secondary could keep records its primary had deleted**: a slave zone is reloaded from its persisted file, whose text form of some records differs from the transferred one (a TXT string containing `;`, an HTTPS/SVCB `alpn` list). IXFR deletions compared that text, so deleting such a record did nothing; the secondary then held the primary's serial and never re-transferred, serving the stale record indefinitely. Deletions now match records by value.
- **Loading a standard hosts-file blocklist broke `localhost` and every `.local` name**: the header of lists such as StevenBlack/hosts (`127.0.0.1 localhost`, `127.0.0.1 local`, `::1 ip6-localhost`, …) was read as names to block, so `localhost` got NXDOMAIN instead of the local RFC 6761 answer and `local` — matched as a parent — blocked every `*.local` name, including an Active Directory style zone this server hosts (the blocklist is applied before local zones). Those header lines are now skipped in file and URL sources; a name added through the API is still blocked.
- **A blocklist in an unsupported syntax loaded as if it worked**: Adblock (`||ads.example.com^`), wildcard (`*.example.com`) and regex lines were stored as entries that can never match, so such a list reported its full entry count at start and on the dashboard while blocking nothing. Lines that are not domain names are now skipped, and a warning names the source, how many lines were skipped and the first one.
- **A corrupt GeoIP database could make each lookup allocate over a gigabyte**: the MMDB reader preallocated maps and arrays with the entry count from the value's header (up to about 16.8 million) before reading any entry, so a damaged record cost about 1.3 GB and several seconds on every query that reached it. A container claiming more entries than the bytes left is now rejected, and memory follows the entries actually read.
- **A slave did not say that a persisted zone file holds a CNAME next to other data**: the zone is still served, but the start-up log now carries the warning (as for replicated zone data), and a file without an SOA or apex NS set is refused with a log line instead of being served.
- **A TSIG-signed UPDATE adding a CNAME, MX, NS or PTR into its own zone was refused with NOTAUTH**: `nsupdate -y … add c.example.com. CNAME www.example.com.` failed, because the MAC was checked against a re-encoding of the received message, and BIND (and others) compress the names inside the RDATA of those types while this server did not. TSIG now verifies the bytes as received (RFC 8945 §5.3) — UPDATE, NOTIFY, signed queries, and the responses of a signed AXFR/IXFR from another primary (including its unsigned intermediate messages). Records whose RDATA holds no name (A, TXT, SRV) were never affected, so the failure looked random.
- **An upstream DoT server with a private CA could not be verified**: the CA of a TLS profile was set as a client-certificate CA, which an outgoing connection ignores, instead of as the trust root, so the upstream's certificate was checked against the system roots.
- **Renaming a record through the API left it under its old name**: until the next reload the live zone answered the old owner and returned NODATA for the new one.
- **A storage write could be invisible after a restart**: when the write-ahead log ended in a full-length but corrupt entry, new entries were appended after it and recovery stopped at the corrupt one. Recovery now truncates at the first entry whose checksum fails. Persisted KV data, Raft snapshots and Raft hard state with trailing bytes are rejected instead of half-read.
- **Signing a zone that already held some DNSKEYs dropped the other configured keys** from the DNSKEY RRset, so signatures made with those keys could not be verified.
- **Prefetch refreshed a cache entry only once**: a refreshed entry was stored marked as already prefetched and was never prefetched again.
- **Lowering `cache.size` at runtime did not evict**: the cache kept its old size until entries expired.
- **Root hints files listing addresses before the NS record** lost those addresses.
- **Loopback reverse names**: queries for types other than PTR at `1.0.0.127.in-addr.arpa.` and the `::1` reverse name were forwarded upstream instead of answered NODATA locally.
- **An XoT secondary that was ahead of this server got a lone SOA**, which told it that it was up to date; it now gets the full zone, as over TCP.
- **Response rate limiting let the first amplifying response of a new client through without penalty**, and very small `max_buckets` settings for RRL and the rate limiter evicted incorrectly.
- **Login lockout could be avoided by spacing attempts**: the periodic cleanup dropped the failed-attempt counters of every user and address not yet locked out, so failures spread across cleanup runs never added up to a lockout. Counters now live for the lockout period after the last attempt. Sessions restored from disk at start could also exceed `max_sessions_per_user` (the newest ones are kept).
- **Creating a zone through the API** validated and qualified only the first nameserver name; every listed nameserver is now checked and stored the same way.
- **`dnsctl dig` over TCP accepted a response for a different question** with a matching ID.
- **Cluster metrics kept reporting nodes that had left the cluster.**
- **DoH `Cache-Control`** now also honours the SOA of the authority section when the answer section is not empty.
- **mDNS service names were case-sensitive** in the service cache.
- **Error responses from the transport layer** now echo the request's OPCODE, RD and CD bits.
- **Shutdown and lifecycle**: the cache, upstream and security managers are stopped on every exit path, a signal-triggered shutdown runs its callbacks once, starting the API server twice is an error, and a NOTIFY received during shutdown no longer panics.
- **Hardening**: data races and shared-slice aliasing fixed in GeoDNS rules, split-horizon views, mDNS registrations, RPZ and slave-zone configuration, root hints, resolver info, the NSEC aggressive cache, the iterative resolver swap on reload, ZONEMD computation, IXFR journal inputs and runtime/server configuration snapshots; truncated upstream responses are released back to the pool; DNS64 recognises a synthesised address only when its RFC 6052 u-octet and suffix are zero; DNS padding, DNSSL and RDNSS options are bounds-checked; RFC 7901 CHAIN options are encoded as a single name; the load generator no longer panics on a negative workload.

## [1.4.1] — 2026-11-01

### Fixed

- **A cluster node upgraded to 1.4.0 could not start** (`restore raft snapshot at index N: parse zone …: invalid A RDATA "…"`): 1.4.0 refuses zone files with records the server cannot serve, and applied the same check to the zone data it replicates itself. Earlier releases kept such records (for example an `A` record whose data is a hostname) in zones they loaded and exported them in Raft snapshots, so a node restoring such a snapshot at start exited. Zone data from a Raft snapshot, a gossip zone push or a persisted slave zone file is now read leniently again: a record that cannot be served is skipped with a warning naming the zone and the record (it was never answered), and a name holding a CNAME next to other data is kept with a warning. Zone files listed in the configuration are still checked strictly; run `nothingdns -validate-config` before upgrading, because a zone file with such a record stops the server at start.

## [1.4.0] — 2026-11-01

### Added

- **Edit a zone's SOA from the dashboard and the API** ([#19](https://github.com/NothingDNS/NothingDNS/issues/19)): before, changing the admin e-mail or a timer meant editing the zone file over SSH.
  - `GET`/`PUT /api/v1/zones/{zone}/soa` read and change MNAME, RNAME (as `user@domain`), the SOA TTL, refresh, retry, expire and minimum. Omitted fields keep their value. The serial is bumped, not set, so `also_notify` secondaries are notified and transfer the change.
  - Values are checked: at most 2^31-1, refresh/retry/expire non-zero, retry shorter than refresh, expire longer than refresh.
  - `POST /api/v1/zones` takes optional `refresh`, `retry`, `expire` and `minimum`.
  - The zone editor has an **Edit SOA** action.
  - The SDKs gain `GetSOA`/`get_soa`/`getSOA` and `UpdateSOA`/`update_soa`/`updateSOA`, and the SOA timers on zone create (Go, Python, TypeScript, Java, C#).
  - `dnsctl zone soa <zone> [field=value ...]` shows the SOA or changes the given fields.
  - In a Raft cluster the edit is replicated. Upgrade every node first: an older node keeps its SOA (and creates new zones with the default timers) until its next snapshot.
- **Blocklist CNAME inspection** (`blocklist.cname_inspection`, on by default): an upstream or resolver answer whose CNAME chain leads to a listed name is blocked like the name itself (NXDOMAIN, EDE Filtered), so a tracker served under a first-party name (CNAME cloaking) is caught. Cached and stale answers, cache prefetch refreshes and the A answer behind a DNS64 synthesis are checked too, so a target listed later also blocks chains already in the cache and is not kept fresh by prefetch. Answers from local zones are not inspected. Set `cname_inspection: false` for the previous behaviour; the setting is applied on reload.

### Fixed

- **A deposed Raft leader went on reporting itself as leader**: a leader that stepped down on seeing a newer term (from an AppendEntries response, a vote request or a snapshot reply) changed its Raft state without a leadership notification, so `IsLeader` kept returning true and `leader_id` kept naming the node itself. `GET /api/v1/cluster/status`, `/cluster/nodes` and the dashboard showed several leaders at once, and such a node acted as leader where it decides by that flag (it did not forward writes to the real leader). Leadership is now read from the Raft state itself, and the known leader is cleared when the term advances until the new leader is heard from.
- **A zone file with a record the server cannot serve loaded without it**: `x A 999.1.1.1`, an `MX` without a preference or an empty `A` loaded with no error and the record was silently never answered, a second `SOA` was served as an extra SOA in every `SOA` answer, an owner label over 63 octets (or a name over 253) was accepted, and a name could hold a `CNAME` next to other data. Each is now a load error at its line (`invalid A RDATA "999.1.1.1"`, `multiple SOA records`, `invalid owner name`, `has a CNAME and other data`), as in BIND; a reload with such a file is refused and the running zone stays as it was. `dnsctl dnssec sign-zone` and `-validate-config` report it too.
- **New usernames had no length limit**: a name of any length was accepted and stored. Creating a user now refuses names over 128 bytes. Users already stored keep working.
- **`/api/v1/status` accepted every HTTP method**: a POST, PUT, DELETE or PATCH answered 200 like a GET, while every other read-only endpoint answers 405. It now serves GET and HEAD only.
- **`/api/openapi.json`, `/api/docs`, `/api/docs/app.js` and `/.well-known/odoh-config` accepted every HTTP method**: like `/api/v1/status` before, a POST, PUT, DELETE or PATCH answered 200. They serve GET and HEAD only now. The `/health`, `/livez` and `/readyz` probes still accept any method on purpose.
- **Zone record listings came back in a different order on every call**: `GET /api/v1/zones/{zone}/records` (and `dnsctl record list`) walked a map, so the order changed between calls and, once the list was cut at its maximum size, a different subset was shown each time. Records are now listed apex first, then by owner name.
- **`dnsctl dnssec sign-zone` threw away the keys it generated**: with no key files in `--keydir` it generated a KSK and a ZSK, signed the zone and kept nothing, so the zone could never be re-signed with the same keys (the DS at the parent would stop matching) and `--keysize` was ignored for generated RSA keys. The generated keys are now written to `--keydir` (BIND-style `K<zone>+<alg>+<tag>.key/.private`) and reused by the next run. `dnsctl help dnssec` also lists `status`, `keys` and `validate-zone`.
- **`dnsctl dig` always printed "Query time: ~0ms"**: the line was a constant. It now shows the measured time in milliseconds, like BIND dig.
- **Every failed UPDATE prerequisite was answered NXRRSET**: RFC 2136 §2.4 gives each its own RCODE. A "name must be in use" prerequisite on a missing name now gets NXDOMAIN, "name must not be in use" on an existing name YXDOMAIN, and "RRset must not exist" on an existing RRset YXRRSET; the other prerequisites stay NXRRSET. BIND `nsupdate` shows the right status now.
- **A slave logged nothing about its transfers**: a successful transfer, an unreachable master and the expiry of the zone (SOA EXPIRE) all passed silently, so a slave that lost its master quietly stopped refreshing and then stopped answering. It now logs each transfer (info), each failed attempt (warn) and, once per EXPIRE window, that the zone expired and is not served until a transfer succeeds (error).
- **A TSIG on an ordinary query was ignored**: the server answered a query whose TSIG had a forged MAC or an unknown key, and answered a correctly signed one without signing the answer (BIND `dig -y`: "Couldn't verify signature: expected a TSIG"). As RFC 8945 requires, the TSIG of a query is now verified against `transfer.tsig_keys` (an unknown key or a bad MAC gets NOTAUTH) and the answer is signed with the same key, truncated if needed so message and signature fit the client's limit. Transfers, NOTIFY and UPDATE already did this. A query that carries a TSIG while no key is configured now gets NOTAUTH too.
- **`dnsctl dnssec sign-zone --nsec3` produced no NSEC3PARAM**: RFC 5155 §7.3 requires the record at the apex of an NSEC3-signed zone — an authoritative server serving the signed zone reads the hash parameters from it — so such a zone could not be served with its denial proofs. Signing with NSEC3 now publishes a signed NSEC3PARAM, listed in the apex NSEC3. Re-sign zones signed with NSEC3 before this change.
- **Zone signing needed validation turned on**: `dnssec.signing.enabled` signed zones only when `dnssec.enabled` (the resolver-side validator) was on as well, so an authoritative server that turned validation off served every zone unsigned with a config that validated. Signing now depends only on `dnssec.signing.enabled`.
- **Signatures made at query time started "now"**: their inception was the current second, so a validator whose clock is even a second behind found them not yet valid — seen with BIND `delv` on the same host. They now start an hour in the past (RFC 6781 §4.4.2.2), like zones signed with `dnsctl dnssec sign-zone`.
- **Zones carrying their own signatures were served without them**: a zone signed offline (`dnsctl dnssec sign-zone`) or a secondary's copy of a signed zone (from this server or another primary under `slave_zones`) holds its RRSIG and NSEC records, but answers left them out — a DO=1 query got the RRset without its RRSIG and a negative answer no NSEC proof — so validators rejected every answer from such a zone. Answers now carry the stored RRSIGs and negative answers the stored NSEC proofs (validated with BIND `delv`). NSEC3-signed zones get their stored NSEC3 proofs.
- **Secondaries of a DNSSEC-signed zone served it unsigned**: the server signs zones at query time, but a zone transfer carried only the unsigned records, so a secondary answered without signatures — which validating resolvers reject once the parent publishes a DS. AXFR now carries the DNSKEY RRset, the RRSIGs and the NSEC/NSEC3 chain, and an IXFR of a signed zone sends the full signed zone instead of a diff. The transferred signatures last `dnssec.signing.signature_validity` (30 days by default); a secondary refreshes them only when the serial changes, so bump it (`dnsctl zone soa <zone> ...` or any change) well before then.
- **Resolution failures were not cached**: every client retry of a name whose upstream (or authority) failed was sent out again, so a broken zone or a dead upstream turned retries into a query storm. As RFC 9520 requires, a failure — no answer, an unusable answer, SERVFAIL/REFUSED, or a DNSSEC validation failure — is now remembered for 5 seconds per name, type and CD bit; meanwhile clients get stale data if serve-stale has it, or SERVFAIL with EDE 13 (Cached Error).
- **A client's EDNS options were forwarded to the upstream servers**: the forwarded query carried the client's own OPT record — its EDNS Client Subnet (documented as never forwarded), the DNS cookie it holds for this server, Padding — and any other additional record such as a TSIG. OPT is hop-by-hop (RFC 6891 §6.1.1): the upstream query now carries only this server's own OPT, advertising 1232 bytes (DNS Flag Day 2020) with the client's DO bit.
- **ACL and rate-limit refusals did not say why**: a client denied by the ACL, or over the per-client rate limit, got a bare REFUSED, while recursion and RRL refusals carry an Extended DNS Error. ACL denials now carry EDE 18 (Prohibited) and rate-limit refusals EDE 0 "rate limited" (RFC 8914), for clients that send EDNS.
- **Special-use names were forwarded upstream**: `localhost.`, `invalid.`, `test.` and `.onion` queries went to the upstream servers or the root — a privacy leak for `.onion` names, and a wait on an answer that is fixed. They are now answered locally, as RFC 6761 and RFC 7686 ask: `localhost.` and names below it resolve to `127.0.0.1`/`::1`, the others are NXDOMAIN, and the loopback reverse names give `localhost.`. A zone you configure for one of these names is still served.
- **`dnsctl blocklist sources` always failed** with `invalid JSON response: cannot unmarshal array`: the endpoint answers a list, and dnsctl expected an object. It now lists each source with its type, domain count and state.
- **ANY answers from a signed zone were unsigned**: an ANY query (over TCP, with DO=1) for a name holding several types got all of them without a single RRSIG — the server tried to sign them as one RRset, which fails — so validating clients rejected the answer. Each RRset of an ANY answer (exact or wildcard) is now signed on its own.
- **Signed zones served in two split-horizon views rebuilt their NSEC chain on every negative answer**: the views' zones share an origin and so one cached chain, and each negative answer for the other view replaced it — a walk of the whole zone per NXDOMAIN/NODATA (about 28 ms each for a 20,000-name zone, a 200-fold slowdown). Each view's zone now keeps its own cached chain.
- **DSO sessions were cut before their inactivity timeout ran out**: a DNS Stateful Operations session is aborted only after five seconds or twice its inactivity timeout, whichever is greater (RFC 8490 §6.4.1), but the server closed it at one timeout, and the transport's fixed 30 s idle limit still applied to a connection with a session — so with `dso.session_timeout` above 15 s, an idle client was disconnected before it was due to close. A session's connection now follows the session's timers.
- **A GeoDNS name without a record in the zone file answered NXDOMAIN for every other type**: `geo.example.com` answered its rule's A record, but AAAA (or any other type) got NXDOMAIN, which denies the whole name — resolvers that cache it per RFC 8020, or synthesize it from cached NSEC records (RFC 8198), then stopped returning the A as well. Such a name now exists in its zone: other types get NODATA, names above it are empty non-terminals, and in a signed zone the NSEC chain includes it. A rule added by a reload is not hidden by a negative answer cached before.
- **GeoDNS answers in a DNSSEC-signed zone were unsigned**: a DO=1 query for a GeoDNS name got its A/AAAA without an RRSIG, so validating resolvers rejected the answer as Bogus and the name did not resolve for them. GeoDNS answers are now signed with the zone's active ZSK like every other answer from the zone.
- **DNS64 gave up when the AAAA lookup failed**: an AAAA answer of SERVFAIL, REFUSED or another error was returned as is, so an IPv6-only client got no address for a name whose server mishandles AAAA queries. As RFC 6147 §5.1.2 requires, such an answer now counts as an empty one and the AAAA is synthesized from the A record; if the A lookup fails too, the original error is returned. NXDOMAIN is still never synthesized.
- **Go and Java SDKs: a zone serial above 2147483647 broke decoding**: a serial is an unsigned 32-bit number, but the SDKs held it in a 32-bit-capable `int` — the Go SDK failed the whole call on 32-bit platforms, and the Java SDK read such a serial wrongly. The `Serial` fields of `SOA`, `Zone`, `ZoneDetail` and `SlaveZone` are now `int64` (Go) and `getSerial()` returns `long` (Java). This is a source-level change for code that stores the serial in an `int`.
- **The mDNS responder answered nothing**: `mdns.enabled` started it, but `mdns.hostname` was never registered, so no query was ever answered. The hostname is now announced and answered with the IPv4 address the host uses to reach the mDNS group. Answers also follow RFC 6762: sent to the multicast group with ID 0 (unicast only when the query asks for it with the QU bit), legacy one-shot queries get their ID back and a TTL of at most 10 s, and an AAAA question for an IPv4 host no longer gets an A record. IPv6 multicast and `mdns.browser` remain unsupported (documented in `config.example.yaml`).
- **Oblivious DoH answers revealed their size to the proxy**: the ODoH target sent every answer without padding, so the proxy — which knows the client — could tell answers apart by the ciphertext length. Answers are now padded with zeros to a multiple of 468 bytes (RFC 9230 §11, RFC 8467), up to the 65535-byte message limit.
- **TCP, DoT, DoH and DoQ clients got BADCOOKIE for a stale DNS server cookie**: a cookie the server no longer accepts (most often one issued before a restart, which picks a new secret) was answered BADCOOKIE on every transport, so each such client needed a retry, and one that kept its old cookie retried without end. Over connection transports the query is now answered normally with a fresh cookie, as RFC 7873 §5.2.3 recommends; UDP still gets BADCOOKIE.
- **Answers over encrypted transports were not padded**: a query carrying the EDNS Padding option must get a padded answer (RFC 7830 §4; RFC 9250 §5.4), or the answer size can reveal the name asked for. DoT and DoQ never padded, and DoH and DNS-over-WebSocket did not either — the API server built its DoH handler without padding. DoT, DoQ, and DoH and DoWS served over HTTPS now pad such answers (RFC 8467 468-byte blocks plus a random offset, within the 65535-byte limit). Unpadded queries, plain UDP/TCP and cleartext HTTP stay unpadded (RFC 7830 §6).
- **A record change made while a config reload ran was lost** (1.3.1 write-back): a reload reads the zone files first and installs them only after preparing the rest (upstreams, blocklist downloads), which can take seconds. A change made through the API, the dashboard or DDNS in that window was written to the file, but the reload installed the copy it had read before: the change disappeared from service, and the next change removed it from the file too. A file that changed after it was read is now read again when the reload applies it; if it no longer parses, the running zone is kept.
- **A config reload could lose a record change whose write to the zone file failed** (1.3.1 write-back): the change was kept in memory and in the persistent database, but a reload served the older file, and the next change then overwrote the database copy. A reload now keeps such a zone and retries the write; otherwise the file is loaded as before. Two changes saved at the same moment could also leave the file without one of them; zone file writes are now serialised.
- **A zone file whose SOA comes before its first `$ORIGIN` loaded as the wrong zone**: the zone name was taken from the first `$ORIGIN`, so a file written with absolute names that used `$ORIGIN` only for a later section (`$ORIGIN sub.example.com.`) was served as `sub.example.com.`, without its own apex records. An SOA before the first `$ORIGIN` now names the zone; a file with no `$ORIGIN` at all (such as `dig AXFR` output) loads under its SOA owner instead of being refused.
- **Out-of-zone records in a zone file are ignored with a warning** (as BIND does): a record such as `foo.example.org. A …` in the `example.com.` file — or one under a later `$ORIGIN` outside the zone — was served as authoritative data of the zone, sent in AXFR/IXFR and signed into its NSEC/NSEC3 chain. It is now skipped at load and logged as `zone: <file>:<line>: ignoring out-of-zone record …`; the rest of the file loads as before. `dnsctl dnssec sign-zone` leaves such records out of the signed zone with the same warning on stderr.
- **A name in record data sent without its trailing dot changed meaning after a restart**: `target.example.org` in a CNAME/MX/SRV/NS/… added through the API or the dashboard was answered as `target.example.org.`, but written to the zone file as is, where it reads as `target.example.org.example.com.` — so after a restart, an export or a Raft snapshot the record pointed somewhere else. Such names are now stored absolute when the record is added or updated (a dotted name is fully qualified, a single label is relative to the zone, as for `nameservers`). Records added before this change keep their stored text; re-save a record whose target lacks the trailing dot (an update with the same old and new data, e.g. `dnsctl record update <zone> <name> <type> <data> <data>`, stores it qualified).

### Removed

- The unused `internal/catalog` package (RFC 9432 catalog zones). It was never wired into the server; `catalog.enabled: true` is still refused at config validation.

## [1.3.1] — 2026-10-26

### Fixed

- **Record changes to zones listed under `zones:` were lost on restart**: without `zone_dir`, a change made through the dashboard or the API was saved only to the persistent database, while the zone was loaded from its unchanged file at start, so every change since the file was last written was silently reverted. Changes are now written back to the zone's own file (rewritten in canonical form; existing permissions are kept). At start, a database copy with a newer SOA serial than the file, such as a change made by an earlier version, is restored and written to the file with a warning.
- **A zone removed from `zones:` came back from the persistent database** if it had been changed through the API. The database copy of a file-backed zone is now marked as a backup and is not restored once the file is no longer configured. Copies written by earlier versions get the mark when the zone is next loaded from its file.

## [1.3.0] — 2026-10-24

### Added

- **Password changes from the dashboard** ([#18](https://github.com/NothingDNS/NothingDNS/issues/18)): before, a password could only be changed through the localhost-only bootstrap endpoint, which needed SSH access to the server.
  - Every user can change their own password with **Change password** in the sidebar (`POST /api/v1/auth/password`, current password required). Their other sessions are signed out and the current one continues with a new token.
  - Admins can reset another user's password and change their role from the Users page (`PUT /api/v1/auth/users/{username}`). That user's sessions are revoked.
  - Users defined in the config file stay read-only (409).
  - `install.sh` now says that the password in `/etc/nothingdns/credentials` is only the initial one.
  - The SDKs gain `ChangePassword`/`change_password`/`changePassword` and `UpdateUser`/`update_user`/`updateUser` (Go, Python, TypeScript, Java, C#).
- **Slave zones survive a restart**: each transferred zone is kept in `<journal data dir>/slave-zones/*.zone` and loaded on start, so a slave restarted while its master is unreachable keeps serving the zone, and its first transfer is incremental. EXPIRE counts from the file's last refresh, so an expired zone is not loaded.
- **Opt-in pprof listener** (`metrics.pprof_bind`): serves `/debug/pprof/*` on a private mux at a loopback `host:port`. It is off by default and independent of `metrics.enabled`. A non-loopback or malformed address fails `-validate-config`.
- **Per-name cache flush**: `POST /api/v1/cache/flush?name=` (and `dnsctl cache flush <name>`) now removes only that name's entries (all types, with and without DO) and reports the count. Before, the parameter was ignored and the whole cache was emptied. The SDKs gain `FlushName`/`flush_name`/`flushName`.
- **`dnsctl dig +cd`** is implemented; unsupported options are rejected instead of ignored.

### Changed

- **Records API docs**: `docs/API_ZONES.md` now says how a TXT `data` containing a double quote is read (BIND presentation form: `k="v"` becomes the strings `k=` and `v`) and how to send literal quotes.

- **UDP listeners default to auto**: `server.udp_listeners` unset (or 0) now
  opens 4 `SO_REUSEPORT` sockets per UDP address on Linux hosts with at least 4
  CPUs (1 elsewhere); `udp_listeners: 1` keeps a single socket. About +50% local
  authoritative UDP throughput (docs/PERFORMANCE.md). The per-client cap
  `udp_rate_per_ip` is kept per socket, so with the default cap a client using
  many source ports can reach up to N times it.
- **IPv6 clients are limited per /64**: the query rate limiter, the UDP transport rate limit, per-client TCP/DoT/DoQ connection caps, and API login/request throttling group IPv6 clients by /64 instead of by single address.
- **Raft clusters bump SOA serials deterministically**: zone changes applied through Raft use a plain RFC 1982 increment, so every replica ends with the same serial for the same data. Standalone and SWIM servers keep the `YYYYMMDDNN` form. Mixed-version note in `docs/SPECIFICATION.md` §10.4.
- **Stricter loading**: zone files reject an unknown token before the record type, an unterminated quoted string, a non-apex SOA, and a zone whose only NS records belong to a delegation. Mis-shaped `rpz.zones`, `geodns.rules`, `upstream.anycast_groups` and `cluster.peers` lists, GeoDNS rules that produce no records, and a `cluster.rpc` TLS block without `tls_ca_cert_file` are config load errors. Each of these used to load with data or a feature silently dropped. Run `-validate-config` before upgrading.
- **Performance**: faster `FindZones` (one allocation, none on a miss), a cached online-denial chain with binary-searched neighbours, log formatting skipped below the active level, and audit and dashboard query events only built when someone reads them.
- **Documentation** now matches the code: the spec, the CLI, API and metrics references, and the performance figures. Automatic DNSSEC key rollover is documented as not implemented; the server signs with the keys in `dnssec.signing.keys`.

### Fixed

Results of further audit rounds, including:

- **Zone files**: BIND unit TTLs (`1h30m`) and SOA timers written with units, RFC 3597 generic RDATA and `TYPE<n>` records, default TTLs without `$TTL`, inherited owners and `$INCLUDE` origins per RFC 1035 §5.1, `$ORIGIN` sections, upper-case `$GENERATE` X radix, exact quoted RDATA, and lower-cased origins. `AddRecord` rejects duplicates atomically and RRset TTLs stay uniform.
- **Protocol**: TXT, HINFO, URI, CAA and NAPTR round-trip through their RFC 1035 text form (string boundaries kept, control octets escaped), CAA tags are validated, A/AAAA text must match its address family, keyless IPSECKEY parses, and empty labels are rejected.
- **ZONEMD**: hash algorithms are numbered per RFC 8976, the record is attached on every load path and re-digested when streaming AXFR and XoT.
- **DNSSEC**: zones restored from the database or added after start are signed. A retiring key is held until its replacement is active. A key tag collision is an error instead of silently replacing a key.
- **Zone transfer and DDNS**: UPDATE validation (FORMERR for malformed ANY/NONE RRs, prerequisite TTLs, meta types and foreign classes), RDATA matched by value with case-sensitive character strings, a TTL applied to the whole RRset, the journal records what an UPDATE changed, out-of-zone records are dropped from slave transfers, IXFR handles a client that is ahead, and TSIG requires CLASS ANY and TTL 0.
- **Cache**: TTL handling per RFC 2308 §5 and RFC 8767 §4, stale answers on upstream SERVFAIL, prefetch wired end to end, and authoritative cache hits logged as cached.
- **Upstream and resolver**: failover picks a different target, standalone servers back up anycast groups, a stale idle TCP connection never fails a query, and iterative responses must have QR=1.
- **Cluster**: zone installs from peers are validated (a payload without `$ORIGIN` could install as the root zone), and KV entries without a parseable SOA are skipped. Zone persistence is ordered against deletes, and KV-restored and `zone_dir` zones survive a reload.
- **Other subsystems**: DSO keepalive and inactivity timers (RFC 8490), DNS64 exclusion and RRSIG handling (RFC 6147), NSEC ancestor-delegation and DNAME rules (RFC 6840), case-insensitive GeoDNS rule keys, RPZ rule replacement and NSDNAME deletion, blocklist inline comments and source removal, IDNA length limit and U+0130 mapping, and control characters neutralised in text logs.
- **API, CLI and dashboard**: record data the authoritative path would not serve is rejected, the zone detail lists apex NS from the records, `dnsctl zone reload` accepts any name spelling, `dnsctl dig` checks response IDs, `dnsctl sign-zone` uses the server's zone parser, and the dashboard validates server JSON with Zod and clears the session on a download 401.

### Security

- **Go 1.27.3** (root `go.mod` toolchain, Docker builder): fixes GO-2026-6809 in `crypto/x509`, which was reachable from every TLS surface (DoT, DoH, HTTPS API, XoT). `govulncheck ./...` reports no reachable vulnerabilities.
- **TSIG secrets are redacted** from `GET /api/v1/config`. Before, an Operator-role user could read `transfer.tsig_keys` secrets, which also authorize dynamic updates.
- **Dashboard dependencies**: zod 4.6.7 (GHSA-mrhx-c7xc-m3w5, shipped in the dashboard bundle). vite 8.3.5, vitest 4.1.12 and undici 7.30.1 are build- and test-time only. `npm audit` reports 0 vulnerabilities.

## [1.2.19] — 2026-10-10

### Added

- **Authoritative answer cache**: answers from local zones (exact matches, wildcard expansions, NXDOMAIN and NODATA) are now cached and served as cache hits. Before this change they were rebuilt on every query and never counted as hits. Local zones still take priority: the cache sits inside the authoritative stage, so cached upstream data never shadows a zone. Entries are keyed by the zone's identity and content generation, so any record change (API, DDNS, AXFR/IXFR, reload) is served immediately and never stale. A reload whose zone file did not change keeps the zone's cached answers. Record TTLs are served as published. Entries are never persisted, prefetched or served stale. Answers signed on the fly for DO=1 clients and the signer's DNSKEY/NSEC3PARAM sets are not cached. In-zone CNAME chains are still answered without the cache.
- **Management API client SDKs** for Python, TypeScript, Go, C# and Java under `sdk/`, with test suites.

### Fixed

Results of a multi-round evidence audit across every subsystem, including:

- **Protocol**: legacy algorithm 1 key tags, URI RDATA wire format (RFC 7553), and SVCB/HTTPS and RDATA offset bounds.
- **DNSSEC**: every RRSIG is tried before an RRset is called Bogus (RFC 4035 §5.3.3). NSEC chains are ordered in canonical wire order. Negative answers keep their denial proofs for DO=1 clients. Wildcard answers are signed at the wildcard owner and carry the no-closer-match proof. Fixes to the validator, signer and trust anchors.
- **Request pipeline**: wildcard CNAMEs now apply to every query type. RPZ QNAME triggers now match CNAME targets. RPZ local data is answered as RRsets, QNAME policy priority is honoured, and NSDNAME/NSIP triggers are separate. Fixes to the DNS64 and resolver stages.
- **Zone files**: `$GENERATE` templates keep quoted strings verbatim. Quoted parentheses no longer open continuations. An explicit zero SOA TTL is preserved.
- **Zone transfer and DDNS**: journal entries survive serial rollover. DDNS side effects are ordered against shutdown and never dropped. Fixes to NOTIFY and TSIG.
- **Upstream**: forwarded replies must carry the QR bit and the original question. The Windows connection liveness probe is deadline-bounded.
- **Cluster**: fixes to gossip, Raft and zone replication. Raft refuses to boot when its persisted state is unreadable.
- **Transports and auth**: fixes to DoH (extended rcodes in JSON), ODoH (RFC 9230 §6.2 response AEAD), QUIC, WebSocket (close-frame echo), mDNS and authentication.
- **IDNA**: IDNA2008 conformance. ACE prefixes are matched case-insensitively.
- **Configuration**: loading is stricter and consistent with runtime behaviour. `transfer.journal_dir` is now read.
- **API and dashboard**: fixes to REST handlers, auth and contracts, and API RRL control. RPZ override data, config-defined users and record delete errors are fixed in the dashboard.
- **OpenTelemetry**: response status survives a failed flush, and recorder draining is locked.

### Security

- **Go 1.26.9 and golang.org/x/net v0.60.0**: the minimum Go version (root `go.mod`, Docker builder) is now 1.26.9, which fixes the net/http (HTTP/2), crypto/tls, mime/multipart and html/template advisories GO-2026-6599 through GO-2026-6617; x/net v0.60.0 fixes the HTTP/2 ones in the vendored HTTP/2 code (x/crypto, x/sys and x/text move with it). `govulncheck ./...` reports no reachable vulnerabilities.
- **Dashboard build**: `source-map-js` updated past GHSA-68fv-2mgg-jv7q (build-time dependency; the embedded dashboard is unchanged).

### Changed

- **CI no longer runs on every push or pull request**: the Go, web, SDK and container workflows run only when triggered manually (`workflow_dispatch`) or when a `v*` release tag is pushed; the release workflow still runs when a GitHub release is published. Run the local checks before pushing. See `docs/TESTING.md` "CI Testing".

## [1.2.18] — 2026-09-28

### Fixed

- **Cluster page stacked nodes as membership grew**: labels sat outside the circles on a fixed canvas, and the same members were listed again under Cluster Nodes. The page is now one diagram of member cards (name, role, address). Selecting a card shows region, zone, HTTP address and weight beside the diagram. The orbit grows with the node count so cards do not overlap.

Also included from `main` since 1.2.17:

- Truncated IXFR is rejected unless it ends with the zone SOA, so a partial diff cannot advance the slave serial.
- Aggressive NSEC cache entries are scoped to their zone apex.
- Empty-non-terminal index is rebuilt from the live zone after record changes.
- Delegation glue matches when the NS target and the glue name differ only by case.
- `dnsctl record update` no longer clears TTL when the flag is omitted.
- Blocklist source ids that contain `+` can be removed and toggled.
- Gossip ignores a membership update whose sender id does not match the claimed node.
- Token validation returns one generic invalid-token error.
- Unknown query types share a single `OTHER` metrics label.
- Zone, RPZ and blocklist reloads keep the previous data if a file fails to load.
- DoT shutdown no longer deadlocks on the per-IP connection lock.

## [1.2.17] — 2026-09-25

### Changed

- **UDP query throughput**: shipped configs set `server.udp_rate_per_ip: 0`,
  which turns off the silent per-client cap (built-in default 100 queries/s,
  dropped with no response). The disabled cap skips the reader lock.
  `install.sh` writes the key into an existing config on upgrade when it is
  absent; an explicit value is left as-is. Optional `server.udp_listeners`
  opens extra `SO_REUSEPORT` sockets (default 1).

## [1.2.16] — 2026-09-25

### Fixed

- **Startup fail: encrypted `data.db` without `storage.encryption_key`**: install
  now generates and persists the key (YAML + `/etc/nothingdns/credentials`
  `storage_encryption_key`), restores it into config on upgrade when missing,
  and refuses to restart with a clear recovery hint if `data.db` is AES-GCM
  encrypted and no key can be found. Daemon error text points at the same fix.

## [1.2.15] — 2026-09-25

### Fixed

- **Reverted 1.2.13/1.2.14 wildcard expansion**: auto-expanding `0.0.0.0` into
  per-IP listeners caused production regressions (secondary TCP refused /
  unstable upgrades). Listen binding is back to a single wildcard fold.
- **Secondary /32 UDP answers** remain fixed via Linux `IP_PKTINFO` sticky
  source on the wildcard socket (verified by `scripts/test-multiip-udp.sh`:
  dig UDP+TCP on primary and secondary, sticky source IP, tcpdump).

## [1.2.14] — 2026-09-25

### Fixed

- **Secondary IP went dark after 1.2.13 when not listed on an interface**:
  expanding `0.0.0.0`/`::` no longer drops the wildcard catch-all. Concrete
  interface IPs still get dedicated listeners for sticky UDP source; unlisted
  / floating provider IPs keep working via the wildcard + `IP_PKTINFO`.

## [1.2.13] — 2026-09-25

### Fixed

- **UDP on secondary host IPs still timed out after 1.2.12 on some hosts**:
  `bind: [0.0.0.0]` / `::` is now expanded to the host's concrete interface
  addresses (plus loopback) so each IP gets its own UDP/TCP listener. Combined
  with Linux `IP_PKTINFO` sticky source (including ifindex), replies leave with
  the same local address the query arrived on. Link-local and multicast
  addresses are skipped.
- **TCP per-client connection cap**: raised `TCPMaxConnectionsPerIP` from 10 to
  64 so dig/browser bursts and shared-NAT clients are less likely to hit an
  immediate close that looks like a dig timeout.

## [1.2.12] — 2026-09-24

### Fixed

- **UDP on secondary / alias host IPs timed out**: with `bind: [0.0.0.0]` the
  server accepted queries on extra `/32` addresses but replied from the primary
  IP, so clients dropped the response (TCP still worked). Linux UDP sockets now
  use `IP_PKTINFO` / `IPV6_RECVPKTINFO` so replies keep the inbound local
  address as the source.

## [1.2.11] — 2026-09-24

### Changed

- **HTTP API rate limit is configurable** under `server.http`:
  `api_rate_limit` (default **600**/window, was hardcoded 100) and
  `api_rate_window_secs` (default 60). Cap `api_rate_limit` at 100000.
  Does not affect DNS RRL.

## [1.2.10] — 2026-09-24

### Fixed

- **Cluster Topology missing link to the top follower**: healthy Raft edges used
  a horizontal SVG `linearGradient`, which paints nothing on a vertical line
  (zero-width object bounding box). Links now use a solid stroke from circle
  edge to edge so every follower — including the top one — shows a connector.

## [1.2.9] — 2026-09-23

### Fixed

- **Cluster Topology diagram clipped nodes**: with 2+ followers the bottom
  node (and its labels) were cut off by `overflow:hidden`. Followers with
  two peers now sit left/right of the leader, the SVG viewBox is padded for
  labels, and bottom-half nodes place text above the circle.

## [1.2.8] — 2026-09-23

### Fixed

- Same installer credentials fix as 1.2.7, **locally verified** before release:
  fresh bootstrap, secret refresh, reinstall keep, and stale-`users.json`
  reclaim all write `username`/`password` and print them at finish.

### Added

- `scripts/test-install-credentials.sh` — local no-sudo integration harness for
  the installer credential/bootstrap flow (used to gate this release).

## [1.2.7] — 2026-09-23

### Fixed

- **Installer finish banner and credentials omitted username/password**:
  bootstrap now writes `username` + `password` into `/etc/nothingdns/credentials`
  before calling the API, retries while the HTTP API comes up, and on
  "Old password required" (stale `users.json`) resets runtime users once and
  retries. The installation summary always prints Dashboard URL, Username, and
  Password when those lines are present.

## [1.2.6] — 2026-09-23

### Fixed

- **Installer could leave no usable admin password**: rewriting
  `/etc/nothingdns/credentials` with only `api_auth_secret` wiped a previous
  admin password; a later bootstrap then failed with "Old password required"
  when `users.json` already had an admin. Credentials now preserve
  username/password across secret refresh, bootstrap passwords are longer
  (≥16), responses are handled explicitly, and the finish summary always
  points at the credentials file.

## [1.2.5] — 2026-09-23

### Fixed

- **`curl | bash` install fell back to 5353 on Ubuntu**: stdin is a pipe so the
  installer treated the session as non-interactive and refused to free the
  `systemd-resolved` stub. Prompts now use `/dev/tty` when available, and when
  only the resolved stub (127.0.0.53/54) holds port 53 the installer frees it
  automatically and continues on port 53. Other DNS packages still require a
  TTY choice or `NOTHINGDNS_STOP_HOST_DNS=1`.

## [1.2.4] — 2026-09-23

Installer readiness for Raft clustering, a Raft-aware cluster topology in the
dashboard, and clearer port-53 takeover during install on Ubuntu and similar hosts.

### Added

- **Raft topology in the dashboard and API**: `GET /api/v1/cluster/nodes` returns
  configured Raft peers (not only the local gossip self-entry) with `role`
  (`leader` / `follower` / `candidate`). The Cluster page draws a leader-centric
  topology diagram and labels members. Status `node_count` / `alive_count` match
  the peer set.
- **Installer prepares cluster data dirs**: `install.sh` / `setup.sh` create
  `/var/lib/nothingdns/cluster` owned by the `nothingdns` user (`0750`), and the
  default config sets `cluster.data_dir` / `consensus_mode: raft` (still
  `enabled: false`). Docker image includes `/data/cluster` for UID 1000.

### Changed

- **Port 53 conflict UX**: when another DNS process holds port 53, the installer
  identifies process/pid/unit (e.g. Ubuntu `systemd-resolved`), offers to free
  port 53 (stop/disable known DNS units; resolved stub-only), or install on
  5353. If freeing fails, previous DNS is restored and install completes on
  5353. Non-interactive installs still require `NOTHINGDNS_STOP_HOST_DNS=1` to
  take over port 53.

## [1.2.3] — 2026-09-18

### Fixed

- **Dashboard hard refresh logged users out**: the bearer token is kept only in
  memory (not `localStorage`) for XSS resistance, so Ctrl+F5 cleared
  `isAuthenticated` even though the HttpOnly `ndns_token` cookie was still
  valid. The SPA now calls `GET /api/v1/auth/session` on load to rebuild the
  in-memory bearer from that cookie before showing the login screen.

## [1.2.2] — 2026-09-17

Dashboard and API improvements for live operations: ACL rule editing, answer
RDATA in the live query stream, working Metrics History charts, a clearer path
to the API explorer, and runtime-persisted settings that do not need a restart.

### Added

- **ACL Rules CRUD in the dashboard**: the ACL page can add, edit and remove
  general ACL rules (ALLOW / DENY / REDIRECT) via `PUT /api/v1/acl`, alongside
  the existing recursion allow list. Changes persist in `access_policy.json`.
- **Answer RDATA in the live query stream and query log**: each event now
  carries a short summary of answer records (type and RDATA), so the Dashboard
  live stream and Query Log show what was returned, not only the question.
- **Runtime config overrides (`runtime_overrides.json`)**: hot-reloadable
  tunables changed through `PUT /api/v1/config/*` (logging level, RRL, cache,
  resolution, DNS64/cookie toggles, upstream server list) are saved under
  `<storage.data_dir>/runtime_overrides.json` and re-applied over the YAML at
  start and on every reload.
- **Settings UI for no-restart options**: Resolution, Upstream, Rate Limit,
  DNS64 and DNS Cookie pages can edit the live config and persist it without
  rewriting the YAML file.
- **API Docs entry points**: the API explorer (`/api/docs`) is linked from the
  sidebar and prominently from About, not only a footer line.

### Fixed

- **Metrics History charts drew flat / empty bars**: the bar chart used
  `h-full` inside a flex `items-end` container (height collapsed to 0), and the
  series were cumulative counters rather than per-minute rates. Charts now use
  absolute pixel heights and delta-based per-minute values.

## [1.2.1] — 2026-09-17

Fixes found by testing a real installation end to end: DNSSEC false SERVFAILs,
local zones hidden by cached upstream answers, records lost on restart, host
DNS broken by the installer, and a set of dashboard and API defects. No
configuration changes are required to upgrade.

### Fixed

- **Local zones hidden by cached upstream data**: the cache and the aggressive NSEC cache (RFC 8198) were consulted before the server's own zones, so an upstream NXDOMAIN or NSEC proof for a parent name — the root proving `.lan`, `.test` or `.internal` does not exist, or the public view of a split-horizon domain — made local zones answer NXDOMAIN to every client allowed recursion. Split-horizon views, authoritative zones and in-zone CNAMEs are now resolved before the caches.
- **Records whose owner starts with `_` lost on restart**: zones stored in the persistent database skipped every owner name beginning with an underscore as metadata when loaded, so SRV (`_sip._tcp`), DMARC (`_dmarc`), DKIM (`_domainkey`) and ACME (`_acme-challenge`) records disappeared after a restart and were removed permanently by the next change to the zone.
- **Negative answers had TTL 0 after a restart**: the SOA TTL was not restored for zones loaded from the persistent database (or received by zone transfer), so NXDOMAIN/NODATA answers, AXFR and zone exports carried TTL 0. The negative-answer SOA TTL now follows RFC 2308 (the lesser of the SOA TTL and MINIMUM).
- **CAA values served with literal quotes**: `0 issue "letsencrypt.org"` was served as `"\"letsencrypt.org\""`. Quoted CAA values are now parsed as character-strings.
- **Zone export dropped NS records and double-quoted TXT**: exports of zones created or loaded through the API had no NS records and wrote TXT values as `"\"v=spf1 ...\""`, so re-importing the file broke the zone.
- **Bulk PTR wrote forward A records into the reverse zone**: with "Also add A records", names such as `host-192-0-2-1.example.com` became `host-192-0-2-1.example.com.2.0.192.in-addr.arpa.` in the reverse zone. Pattern names are now absolute host names, A records go to the loaded zone that contains each name, and a name outside every loaded zone is rejected before anything is written.
- **RPZ could not be enabled from the dashboard or API**: without `rpz.enabled: true` in the config there was no RPZ engine, so Enable and Add Rule always failed with 503. Rules entered with a trailing dot (`bad.example.`) never matched.
- **Response EDNS OPT record**: recursive answers passed the upstream's OPT record through (DO=1 and a 512-byte payload even when the client had not set DO) and could carry an OPT to non-EDNS clients. Responses now carry an OPT only for EDNS requests, with the request's DO bit (RFC 3225) and this server's payload size.
- **Dashboard dialogs rendered inline**: the Create Zone, Add/Edit Record and Bulk PTR forms were always visible on the page instead of opening as dialogs.
- **Dashboard records table**: long record names wrapped onto several lines, long values pushed the edit/delete buttons out of view, and rows appeared in a different order on every load. Names stay on one line, values wrap, and records are sorted (SOA and NS first, then by name hierarchy with numeric ordering).
- **Viewer role in the dashboard**: viewers were offered pages whose API calls they are not allowed to make (every page showed "Operator role required"). They now see the Dashboard live stream and About only, and the live stream of a previous session (with unmasked client IPs) is cleared on logout.
- **Query log**: `/api/v1/queries` and the Query Log page now list the newest queries first.
- **Upstreams page**: showed a single aggregate entry named `direct-upstream`. `GET /api/v1/upstreams` now also returns each configured server with its health and last query latency, and the page lists them.
- **Settings → Logging**: after changing the log level at runtime the page kept showing the config-file level and could not switch back to it; `GET /api/v1/config` now reports the level in effect.
- **Unknown API paths**: any unknown path under `/api/` returned the dashboard HTML with status 200; it now returns `404 {"error":"Not found"}`.
- **Misleading startup warning**: "No users configured. Default admin account created." was logged on every start even when users were loaded from the users file.

- **DNSSEC: false SERVFAIL for names inside signed zones**: the chain of trust was built down to the query name, so every name that is not itself a zone cut (`www.isc.org`, `deb.debian.org`, `security.debian.org`, `gouv.fr`) failed with "DS empty … but no authenticated denial proof". The chain now ends at the zone that signed the answer (RRSIG signer, in bailiwick of the query name). Empty DS answers are classified from the parent's authenticated NSEC/NSEC3 or signed CNAME as not-a-zone-cut, name error or insecure delegation; anything else still fails closed as a downgrade attempt.
- **DNSSEC: NXDOMAIN under NSEC3 zones and cross-zone CNAMEs**: nonexistent names in NSEC3-signed zones (`.tr`, `.nl`) and CNAME targets signed by another zone (`www.iana.org`, `www.gov.uk`, `www.sidn.nl`) now validate each RRset against its own signer's chain instead of returning SERVFAIL. A DS query the upstream answers with SERVFAIL is treated as a fetch failure (Indeterminate), and DS records for other owners are ignored.
- **install.sh left the host without DNS**: taking over port 53 stopped `systemd-resolved` before downloading the release (so the download itself failed) and left `/etc/resolv.conf` pointing at the dead `127.0.0.53` stub. The installer now downloads and verifies first, keeps `systemd-resolved` running with only `DNSStubListener=no`, points `/etc/resolv.conf` at resolved's upstream servers, repairs hosts already broken this way, and restores the previous resolver setup if NothingDNS fails to start. `uninstall.sh` re-enables the stub; `setup.sh` warns when port 53 is taken and prints the safe steps.
- **Logging: rotated log files stopped receiving writes**: the shipped logrotate rules moved the open `query.log`/`server.log` aside and only sent a reload, which does not reopen them, so new lines went to the rotated file and were lost at the next rotation. The rules now use `copytruncate`; `install.sh` rewrites existing rules.
- **Logging: `logging.output` file paths and package-level log calls**: `output` accepted a file path in docs and examples but always wrote to stdout. It now accepts `stdout`, `stderr` or an absolute file path (validated, as is `query_log_file`). Log lines from the API, dashboard and config packages ignored `logging.level`, `format` and `output`; they now use the configured logger.
- **Query log RCODE**: the query log's `rcode=` field was always empty, and the dashboard query log showed NOERROR for NXDOMAIN, SERVFAIL and other answers. Both now record the RCODE of the response actually sent.
- **ACL rules accept single IPs; redirect targets validated**: ACL `networks` accept bare IPs (as `/32`/`/128`) like `allow_recursion`, and a `redirect` rule must name a domain (IP addresses and empty targets are rejected by config validation and the API).

## [1.2.0] — 2026-09-17

Recursion allow list with dashboard management, a verified API reference and
explorer, and fixes for ODoH, zone management, IP privacy and user errors.
See **Upgrade notes** before upgrading.

### Added

- **Recursion allow list (`allow_recursion`)**: recursion — upstream forwarding, iterative resolution and cached answers — is now controlled separately from the general ACL. Clients outside the list still receive answers from the server's own zones; other names are refused (REFUSED, EDE 18 "Prohibited", RA=0), and the shared cache is not served to them. The general `acl` keeps applying to every query.
- **Dashboard: "Allow Recursion" on the ACL page**: administrators can add and remove networks (CIDRs or single IPs), with confirmation before opening recursion to `0.0.0.0/0`/`::/0` or removing the last network. Backed by the new `GET/PUT /api/v1/acl/recursion` endpoint; `GET /api/v1/acl` also returns the recursion list and whether changes persist.
- **Persistent access policy**: ACL and recursion changes made through the API or dashboard are saved to `<storage.data_dir>/access_policy.json` (mode 0600) and survive restarts and SIGHUP reloads; the file overrides `acl`/`allow_recursion` from the config file. A failed save rolls the change back.

### Changed

- **Default: authoritative answers for everyone, recursion for local networks**: with no `acl` and no `allow_recursion`, every client can query the server's own zones and only loopback/private networks may recurse. Previously a forwarding server with no ACL was an open resolver, and a recursive server with no ACL refused every client including its own zones. Installer, Docker and example configs now express the local-network restriction as `allow_recursion` instead of a general ACL.
- Configs that already have `acl` rules but no `allow_recursion` keep their behaviour: every client the ACL admits may recurse.

### Fixed

- **ACL rules could not be added from the API when none were configured**: the server installed no ACL checker, so `PUT /api/v1/acl` answered 503. A checker now always exists; rules added at runtime refuse unmatched clients exactly like configured rules.
- **ACL changes made through the API were lost on restart or reload**; they are now persisted (see above).
- The ACL page listed DROP and REFUSE actions the server does not support; it now shows ALLOW, DENY and REDIRECT.
- **`blocklist.base_dir` was never read from the config file** (regression from 1.1.11): the field existed but the loader did not parse it, so adding blocklist files through the API always failed. It is now parsed.
- **ODoH target mode could not start**: the config only accepts the RFC 9180 KEM id 32 (0x0020) while the runtime compared against a private ordinal (4), so every ODoH-enabled server exited with "unsupported HPKE suite". `internal/odoh` now uses RFC 9180 ids for KEMs and AEADs. **AEAD ids changed accordingly**: `1` = AES-128-GCM (default), `2` = AES-256-GCM; `3` (ChaCha20-Poly1305) is rejected. Previously `1` selected AES-256-GCM and `3` AES-128-GCM.
- **API explorer works in browsers**: `/api/docs` loaded Swagger UI from unpkg.com, which the server's own CSP (`script-src 'self'`) blocked, so the page stayed blank. It is now a self-contained explorer served from `/api/docs/app.js` (no CDN, no third-party script in the authenticated origin), linked from the dashboard's About page.
- **Record updates without `ttl` reset the TTL to 0**: `PUT /api/v1/zones/{zone}/records` now keeps the record's current TTL when `ttl` is omitted; an explicit `0` is still honoured. Updating a record that does not exist returns `404`.
- **Zones created without `admin_email` lost their SOA after a restart**: the SOA RNAME was empty, leaving six RDATA fields the persistence layer could not parse back. RNAME now defaults to `hostmaster.<zone>`, `user@domain` addresses are converted, SOA/NS names without a trailing dot are qualified, and an address that cannot be an RNAME (dots in the user part) is rejected with `400`.
- **Deleting a zone deleted config-owned zone files**: `DELETE /api/v1/zones/{zone}` removed the zone's file even when it was listed under `zones:` in the config. Only files inside `zone_dir` are removed now; config-listed files are kept.
- **Client IPs were not masked for non-admins** in `/api/dashboard/queries` and the `/ws` live stream (open to viewers), unlike `/api/v1/queries`. Both now mask the last octet or group for non-admins.
- **Invalid user input returned 409**: creating a user (or bootstrapping) with a too-short password returned `409 Conflict`; validation errors now return `400`, and `409` is reserved for a taken username.
- **CI npm audit never failed**: with `web/.nsprc` present the audit output was piped into `head`, discarding its exit status. The obsolete allowlist (react-router 8.3.0 fixes GHSA-qwww-vcr4-c8h2) is removed and the audit is strict.

### Documentation

- `docs/API_REFERENCE.md` rewritten and verified against the handlers: every route with method, required role, request and response bodies, status codes, authentication (bearer, session cookie, legacy token, bootstrap), ACL and recursion, DNS privacy transports and known issues. `docs/API_ZONES.md` corrected (zone endpoints require the operator role; `POST /zones/reload` requires admin), and the OpenAPI spec documents every route with its required role.
- `docs/CLI_REFERENCE.md` documents `dnsctl server bootstrap`; `docs/CONFIG_REFERENCE.md` documents `allow_recursion` and the access policy file; supported versions updated in `SECURITY.md`.

### Removed

- Personal editor/agent tooling and internal planning notes from version control (`.cursorrules`, `.windsurfrules`, `.wrongstack/`, `.project/`), the unused `.githooks/` copy, and the outdated `.github/CONTRIBUTING.md` (it claimed a zero-dependency policy and shadowed the root `CONTRIBUTING.md` on GitHub). `.gitignore` now covers common editor, AI-assistant and agent state directories.

### Upgrade notes

- **Recursion is limited by default.** Configs with neither `acl` nor `allow_recursion` now answer their own zones for everyone but recurse only for loopback and private networks. Add `allow_recursion` (or use the dashboard's ACL page) if public clients must recurse. Configs with `acl` rules and no `allow_recursion` behave as before.
- **ODoH AEAD ids follow RFC 9180**: `1` = AES-128-GCM (default), `2` = AES-256-GCM; `3` is rejected. Previously `1` meant AES-256-GCM and `3` AES-128-GCM.
- **Access policy file**: after the first ACL or recursion change on the dashboard, `<storage.data_dir>/access_policy.json` overrides `acl` and `allow_recursion` in the config file. Delete it to return to the config.
- **Zone deletion keeps config-listed files**: remove the zone from `zones:` as well to delete it permanently.
- **User creation errors**: validation failures now return `400` instead of `409`.

## [1.1.12] — 2026-09-16

Installation release. install.sh, setup.sh, update.sh, config.sh and
uninstall.sh were exercised on Ubuntu 24.04 under systemd, Docker Compose was
run from a bare compose file, the Helm chart was rendered and its config
validated, and install.ps1's config generation was run under PowerShell 7.
A fresh install with the previous scripts produced a server that did not
start.

### Fixed — installation

- **Installer configs made the server exit at startup**: `install.sh`, `setup.sh`, `install.ps1` and `deploy/config-node{1,2,3}.yaml` enabled metrics on `:9153` without `auth_token`, which the server refuses — while `-validate-config` reported the file as valid. Generated configs now bind metrics to `127.0.0.1:9153`, the node configs take `auth_token` from `NOTHINGDNS_METRICS_AUTH_TOKEN`, and `-validate-config` rejects a non-loopback metrics bind without a token.
- **Metrics without a token work on loopback**: the error message already said "bind metrics to localhost only", but the server refused that too, and the handler answered 401 to local scrapers. A tokenless endpoint is now allowed on loopback and serves only loopback peers.
- **systemd service could not start**: it ran as `nobody:nogroup` (no `nogroup` on RHEL) while the config was root-owned `0600`, the binary was installed `0700` via `mktemp` + `mv`, and there was no `WorkingDirectory`, so the IXFR journal store failed on the read-only `/`. The scripts now create a `nothingdns` system user, install binaries with `install -m 0755`, own `/var/lib/nothingdns` and `/var/log/nothingdns` by that user, keep the config `root:nothingdns 0640`, set `storage.data_dir: /var/lib/nothingdns`, and the units (including `deploy/nothingdns.service`) use `WorkingDirectory=/var/lib/nothingdns`.
- **Dashboard users were lost on restart**: users created through the bootstrap endpoint, the dashboard or the API lived only in memory, so the installer's admin password stopped working after the first restart. They are now persisted to `server.http.users_file` (default `<storage.data_dir>/users.json`, mode 0600); config-defined users keep precedence and are never written there.
- **`setup.sh` aborted immediately**: `${#missing[@}` is a bash "bad substitution" error in the prerequisite check.
- **`install.sh` could delete the installed binary**: re-running it on an up-to-date system removed `/usr/local/bin/nothingdns` and then skipped the download. It also compared `1.1.11` with `v1.1.11` and always reported an available upgrade, matched `:5353` as port 53, turned `port: 5353` into `port: 535353` on re-runs, wrote the config without `sudo`, printed the admin password to stdout, and required an unused `gzip`.
- **`update.sh` installed unverified binaries**: it now checks `SHA256SUMS` like the installers, validates the current config with the new binary before stopping the service, and uses bare-semver version comparison.
- **`config.sh` validation never worked**: it called a non-existent `--validate` flag and relied on PyYAML. It now uses `nothingdns -validate-config`, refuses to reload an invalid config, and handles the root-owned config with `sudo`.
- **Generated configs were open resolvers** and used an unknown `upstream.timeout` key: installer configs now carry an ACL for loopback and private networks.
- **Windows install could not succeed**: releases had no Windows binaries (now built for `windows/amd64` and `windows/arm64`), `RandomNumberGenerator.GetBytes(int)` does not exist on Windows PowerShell 5.1, and `Out-File -Encoding UTF8` wrote a byte order mark.
- **A UTF-8 BOM hid the first config section**: `\ufeffserver` was treated as an unknown key, so `server:` was silently ignored. The loader strips the BOM.
- **Docker quick start failed**: `docker-compose.yml` mounted `./config.example.yaml` (a directory once Docker creates the missing path) whose relative zone path does not exist in the container, and `/data` was root-owned while the container runs as UID 1000. The image now ships `deploy/docker/nothingdns.yaml` as its default config and a `/data` owned by UID 1000.
- **No way to create the first admin in Docker**: bootstrap only accepts localhost, and the scratch image has no shell or curl. New `dnsctl server bootstrap` (password from stdin or `NOTHINGDNS_ADMIN_PASSWORD`) works via `docker exec -i nothingdns dnsctl server bootstrap`.
- **Helm installed an old image**: `appVersion` was `1.0.0`, the default image tag. It now tracks the release, enforced by `TestHelmChartAppVersionMatchesVersionFile`.
- **`deploy/staging.yaml` refused every query**: its allow rule was limited to QTYPE `ANY`.

### Fixed — server

- **DNS listens on every `server.bind` address**: only the first entry was used and the rest were silently ignored, so `bind: [127.0.0.1, 192.168.0.18]` never answered on the second address. Each address (and each `udp_bind` / `tcp_bind` entry) now gets its own listener. A wildcard (`0.0.0.0` / `::`) already covers every local address through a dual-stack socket, so other entries on the same port are folded into it instead of failing with "address already in use".
- **Example config answers local queries**: the sample ACL allowed only RFC 1918 ranges, so `dig @127.0.0.1` against the shipped `config.example.yaml` returned REFUSED. Loopback (`127.0.0.0/8`, `::1/128`) is now allowed.
- **config: plain scalars may start with a colon**: the YAML tokenizer treated the leading `:` of an unquoted `- ::1/128` as a mapping indicator and failed to parse. A colon is now an indicator only when followed by whitespace, end of line or a flow indicator.
- **Version fallback matches the release**: binaries built without `-ldflags` reported `v1.1.4`. The fallback now tracks `VERSION`, enforced by `TestVersionFallbackMatchesVersionFile`.

### Added

- `scripts/validate-shipped-configs.sh`, run in CI: validates `config.example.yaml`, `deploy/*.yaml`, the Docker and Kubernetes configs, and the configs generated by `install.sh`, `setup.sh` and `install.ps1` with the real binary. CI also runs shellcheck on the install scripts.

### Upgrade notes

- Existing systemd installs keep running as before. To move to the new layout, re-run `install.sh` (config and credentials are kept) or create the `nothingdns` user, `chown` `/var/lib/nothingdns`, and add `storage.data_dir: /var/lib/nothingdns` to the config.
- A config with metrics enabled on a non-loopback address and no `auth_token` now fails `-validate-config` (it already failed at startup).
- Users previously created at runtime were never saved; create them once more after upgrading and they will persist.

## [1.1.11] — 2026-09-16

Security scan release. 1.1.9 and 1.1.10 were documented but never tagged;
their fixes ship in this release as well.

### Security

- **Message pool: DoH, DNS-over-WebSocket and DoQ writers no longer double-Release responses**: `ResponseWriter.Write` in `doh.dohResponseWriter`, `doh.wsResponseWriter` and the DoQ adapter called `msg.Release()` on the message the pipeline owns and releases itself at stage exit. The resulting double `Put` could hand the same `*protocol.Message` to two concurrent requests — responses mixed between clients. Writers now leave ownership with the caller. Caught by the race detector in `internal/doh`.
- **DNS-over-WebSocket releases each query per frame**: a `defer query.Release()` inside the read loop held every query of a long-lived connection until it closed (unbounded per-connection memory). Each query is now served and released in `serveQuery`.
- **Blocklist API: runtime file sources require `blocklist.base_dir`**: `BaseDir` (VULN-067) was never wired from config, so an admin API call could make the server read any process-visible path. New `blocklist.base_dir` config key; `POST /api/v1/blocklists` with a `file` is rejected unless it is set, and the file is opened via its symlink-resolved path.
- **Resolver: no TXID 0 exemption**: `sendQuery` accepted responses with ID 0, which a blind spoofer could always send. Responses must now echo the query ID.
- **deps**: `google.golang.org/grpc` v1.83.2 (GO-2026-6443, indirect via the OTLP exporter), `golang.org/x/net` v0.58.0; web `vitest` / `@vitest/coverage-v8` 4.1.11 (path traversal in `@vitest/mocker`, dev only).

### Fixed

- **cache: hot-reload no longer races with lookups**: `UpdateConfig` wrote TTL/prefetch/stale settings that `Get`/`Set` read lock-free. The configuration is now an immutable snapshot behind `atomic.Pointer`.
- **reload: whole reloads are serialized**: the lock added in 1.1.10 covered only the final pointer swap, so concurrent SIGHUP + API reloads could both snapshot and stop the same managers and leak one new set. The duplicate `Stop()` of the old security manager is removed.
- **upstream: `QueryContext` returns promptly on cancellation**: it waited for the upstream timeout (plus TCP fallback) after ctx was cancelled. The query now runs on a copy of the message and a late response is released in the background. Guarded by `TestQueryContextReturnsPromptlyOnCancel`.
- **dnssec: chain links hold detached DS records** instead of records from a released pooled message.
- **web: TXT/CAA quoting escapes backslashes where needed**: a trailing backslash swallowed the closing quote; `quoteDNSString` / `stripOuterQuotes` are now exact inverses while `\.`-style escapes pass through.
- **CI**: gofmt drift, staticcheck/errorlint findings, a `sync.Pool` identity assumption in `TestUpstreamPoolTypeConsistency` that failed under `-race`, and a hardcoded asset hash in `TestSPAHandlerCacheControl`. The pinned staticcheck moves to 2026.2.1 (Go 1.26 aware).

### Upgrade notes

- Adding blocklist **files** through the API now requires `blocklist.base_dir`. Files listed in the config are unaffected unless `base_dir` is set, in which case they must live inside it.

## [1.1.10] — 2026-09-10

### Fixed

- **Protocol: pooled `Name` structs are no longer recycled**: records sharing one `*Name` each called `Name.Release()`, putting the same struct into `namePool` once per record; later `ParseName` calls received that struct again and the last writer clobbered every other name's content. `Name.Release()` now returns only the wire buffer (already decoupled via a local header Put) and leaves the struct to the GC. Root cause of the order-dependent `TestGenerateNSEC3_OptOutClassification`, `TestBuildChainWithDelegation`, and resolver DNAME synthesis failures.
- **Protocol: `UnpackMessage` enforces the zero-length section invariant at pool Get**: a pooled `*Message` mutated by a user after `Release()` carried leftover Questions across pool cycles, so a single-question wire message unpacked with duplicate questions (order-dependent `TestServeDNS_DNS64Synthesis` SERVFAIL, "got 2" question mismatch). All four section slices are truncated right after `messagePool.Get()`; dropped leftovers are simply GC-reclaimed.
- **Protocol: RFC 6891 extended RCODEs reconstructed at unpack**: `UnpackMessage` read only the 4-bit header RCODE, so upstream EDNS extended codes were misread — BADVERS (16) unpacked as NOERROR (0) and BADCOOKIE (23) as YXRRSET (7). The OPT record's TTL now contributes `EXTENDED-RCODE << 4` via the existing `ParseEDNS0Header` helper (extended byte 0 responses are unchanged). Covered by `TestUnpackMessage_ReconstructsExtendedRCODE`.
- **cmd: BADCOOKIE responses now carry the extended RCODE on the wire**: the cookie stage set RCODE 23 in memory, but `SetEDNS0` builds the OPT TTL with extended byte 0, so external clients decoded the response as YXRRSET (7). The stage now writes `BuildEDNSTTL(RcodeBadCookie>>4, …)`, mirroring the BADVERS site in the request-policy stage. Asserted by `TestServeDNS_DNSCookie_Invalid`.
- **dnssec: three pooled-message leaks fixed in the chain-build fetchers**: `fetchDNSKEY`, `fetchDNSKEYAndSigs`, and `fetchNSEC3PARAM` leaked one pooled `*Message` per call and returned records that `Release()` would zero; every path now Releases the message and returned records are detached via a `detachRecord` helper. Regression-tested by the four `fetch*_pool_leak_test.go` suites.
- **odoh: the target snapshots the response wire at Write and no longer double-Releases**: the ODoH target packed the inner handler's response *after* the pipeline had Released it at stage exit (empty/corrupted ODoH answers under concurrency) and Released it a second time (double-Put into `messagePool`). `odohResponseWriter` now captures the wire inside `Write` and the target never reads or Releases the handler's message. Guarded by `TestODoHTarget_PipelineReleasedResponseEncrypted`.
- **doh: JSON responses snapshotted via `Message.Copy`**: `jsonResponseWriter` held the handler's response pointer while the JSON handler encoded *and* Released it after the pipeline's stage-exit Release — upstream-path `application/dns-json` answers were Status-0/empty and the pooled message was double-Put. The writer now stores a detached `Message.Copy()`.
- **resolver: DNAME synthesis deep-copies owner and rdata**: the synthesized DNAME record shared its `*Name` and `*RDataDNAME` with the pooled upstream response, which `Release()` then recycled; the copy is now fully detached.
- **cmd: test fixtures under single ownership**: `mockUpstream`, `mockResolverTransport`, and the dnssec/ODoH stubs return detached per-call copies (shared templates were put into `messagePool` while still in use — the dirt source behind several order-dependent failures), `mockResolverTransport` echoes the query TXID per the resolver's RFC 5452 binding, and `captureWriter` snapshots with `Message.Copy()` (wire round-trips normalize extended RCODEs).
- **deps: `golang.org/x/crypto` upgraded to v0.56.0** (with companion `x/text` v0.41.0): fixes three `x/crypto/ssh` advisories — GO-2026-6355/CVE-2026-56855 and GO-2026-6354/CVE-2026-78662 (malicious-peer channel-message deadlocks) and GO-2026-6303/CVE-2026-56854 (source-address restrictions in `Permissions` silently ignored on the `PasswordCallback`/`KeyboardInteractive`/`NoClientAuth`/GSSAPI auth paths). GO-2026-5932 (the unmaintained-by-design `x/crypto/openpgp` package) has no fixed version and remains, but is unreachable here: nothing in the repo imports `openpgp` and govulncheck's symbol analysis reports zero reachability. Verified by a govulncheck rescan (0 symbol/package findings, one module-level residual) and the full test suite.
- **util: text-format log injection fixed**: `formatText` sanitized field values but interpolated the raw `msg` — attacker-influenced error strings (the established `util.Warnf("…: %v", err)` pattern) forged fake log entries on the default TextFormat path (the JSON format was safe via `json.Marshal`). The same CR/LF replacement now applies to the message. Guarded by `TestWarnfMsgSanitizedInTextFormat`.
- **config: the ODoH KEM whitelist accepts the implemented suite and validates it unconditionally**: `isValidODoHKEM` accepted only KEM 4 (no standard HPKE KEM) while the odoh runtime implements KEM 0x0020, so every validator-accepted ODoH config was rejected by the runtime — and a garbage KEM behind a configured `target_url` skipped the suite check entirely. The whitelist now accepts 0x0020 and the suite validation runs whenever ODoH is enabled. Covered by `validation_odoh_test.go`.
- **config: unknown keys inside sequence items are now reported**: `walkUnknownKeys` descended only into mapping children, so a typo'd key inside any list-of-structs section (`dnssec.signing.keys`, `slave_zones`, `upstreams`) was silently ignored — the exact failure the check exists to close. The walk now descends into sequence items against the element type. Guarded by `TestWarnUnknownNestedKeys_SequenceItems`.
- **config: single-quoted YAML strings handle the doubled-quote escape**: `readQuotedString` terminated at the first quote of the pair instead of implementing YAML 1.2 §7.3.1's `''` → `'` rule, so any single-quoted config value containing an escaped quote (e.g. `key: 'it''s'`) mis-tokenized into a truncated value plus garbage tokens. The doubling escape is now implemented, correctly scoped to single-quoted strings only. Guarded by `TestSingleQuotedStringHandlesDoubledQuote`.
- **transfer: DDNS updates apply atomically per RFC 2136 §3.4.2**: `ApplyUpdate` ran operations sequentially and returned on the first error, leaving prior operations applied in memory while the serial bump was skipped — the change was invisible to secondaries, unjournaled, and vanished on restart. Every add is now validated before any mutation. Guarded by `TestApplyUpdateIsAtomicOnMalformedRData`.
- **transfer: AXFR responses no longer release the pooled messages they return from**: `receiveAXFRResponse` appended pooled-message record pointers to the returned slice while deferring `msg.Release()` — the deferred releases gutted every returned record before the caller read it (live via the slave's AXFR refresh at slave.go:455). The messages are intentionally left for the garbage collector. Guarded by `TestAXFRClientReturnsIntactRecords`.
- **transfer: an up-to-date single-SOA IXFR response is terminal**: `receiveIXFRResponse` required two SOAs to terminate, so the RFC 1995 §2 up-to-date response fell through to a spurious EOF transport error — every up-to-date IXFR refresh failed. A single-SOA message is now always terminal; the same function also no longer releases pooled messages whose records it returns. Guarded by `TestIXFRClientHandlesUpToDateSingleSOA`.
- **dashboard: proper Cache-Control headers for the SPA**: `SPAHandler` set no Cache-Control at all — browsers heuristic-cached `index.html`, and after a redeploy the cached stale index requested rotated content-hashed assets that 404'd. `/assets/*` now serves `immutable` (Vite content-hashed), the unhashed root files and the index fallback serve `no-cache`. Guarded by `TestSPAHandlerCacheControl`.
- **api: 405 responses carry the RFC 7231 §6.5.5 `Allow` header**: `requireMethod` — the chokepoint for every 405 across all API routes — wrote the status without the mandated header. Guarded by `TestRequireMethodSetsAllowHeader`.
- **api: the config-redaction boundary is regression-guarded**: the boundary's only protection was an in-code comment citing `TestConfigGet_RedactsSecrets`, which had never been written. The test now exists: nine secret-bearing fields seeded through the real `handleConfigGet`, asserting none reach the response.
- **web: an explicit TTL 0 in the zone-editor's inline TTL edit is preserved**: `parseInt(v, 10) || r.ttl` treated an explicit no-caching TTL of 0 as falsy and silently reverted it to the record's previous value on every inline save. The `Number.isNaN` guard now preserves the explicit 0. Guarded by the inline-edit regression test in `index.test.tsx`.
- **transfer: XoT AXFR/IXFR responses echo the query ID**: `sendAXFRResponse` hardcoded `ID: 0` on every stream message, violating RFC 5936 §2.2 — compliant secondaries (including this project's own slave client) reject the mismatched stream, so XoT transfers failed end-to-end. Responses now carry the query's ID. Guarded by `TestXoTServerSendAXFRResponseEchoesRequestID`.
- **transfer: the canonical record sort is O(n log n)**: `sortRecordsCanonically` ran a quadratic selection sort (with two `strings.ToLower(String())` conversions per comparison) on the full zone record set during every AXFR/IXFR generation — a 20,000-record zone measured 9.44s on the transfer path. `sort.Slice` with the same comparator completes in 4.59ms. Guarded by `TestSortRecordsCanonicallyHandles20kRecordZone`.
- **zone: `UpdateRecord` validates RData (parity with `AddRecord`)**: the update path accepted injection-shaped RDATA — storable through the API zones-records PUT or the cluster Raft apply — and wrote it verbatim into the zone file on the next persist. `UpdateRecord` now runs the same `ValidateRecordData` pre-pass `AddRecord` always did. Guarded by `TestUpdateRecordRejectsInjectionShapedRData`.
- **cache: NSEC denial-proof entries survive their source message's release**: `AddFromResponse` stored the NSEC Owner/NextDomain/TypeBitMap as shared references into the pooled upstream response that the pipeline releases at stage exit, leaving cached entries reading freed wire bytes — synthesized NXDOMAIN answers carried empty owners and range checks missed. The fields are now detached copies. Guarded by `TestNSECCacheEntriesSurviveSourceMessageRelease`.

## [1.1.9] — 2026-09-08

### Fixed

- **Protocol: pooled Name buffers now released on all short-buffer Unpack paths**: in every `Unpack` method that allocates a temporary `Name` via `UnpackName` before validating the offset or rdlength, the pooled `Name` was leaked if the subsequent bounds check failed. Patches added `name.Release()` before early returns on `ErrBufferTooSmall` and rdlength-overflow in: `RDataCNAME`, `RDataDNAME`, `RDataNS`, `RDataPTR`, `RDataSOA` (MName/RName), `RDataSRV`, `RDataRP`, `RDataAFSDB`, `RDataKX`, `RDataNAPTR`, `RDataIPSECKEY`, `RDataHIP`, `RDataNSEC`, `RDataRRSIG`, and `RDataSVCB`. The `releaseWireNameBuffer` function also fixed to pass `*[]byte` so `pool.Put` reclaims the actual element.
- **`sync.Pool` buffer leaks fixed across the codebase**: pooled `*[]byte` write buffers were not returned in `server/handler.go` and `upstream/loadbalancer.go` when `writeMsgUDP` or `WriteMsgUDP` received an undersized buffer; pooled `*Message` was leaked in `doh.Handler.serveJSON` after JSON encoding, `odoh.ServeTarget` after response encoding, `cache.evict/replace/clear`, `resolver.DNAME` synthesis, `upstream.queryTCP`, `load.sendQuery` (TCP and UDP), and `dnsctl cmdDig` after response printing. All paths now call `Release()` on the pooled object on every exit path.
- **Seven independent bug fixes**: `serialIsNewer` (likely incorrect timestamp comparison), `BindPort` fallback added to five cluster gossip broadcast functions that only called `BindPort` without acting on its return value, `sync.Pool` map-range safety corrected in dnssec cache eviction (`f13b5ff`) and filter `pruneStale` (`9e693ca`), IXFR journal EOF safety, env var expansion for empty keys, and upstream load balancing rounding.
- **`internal/zone`: `parseGenerateRange` integer overflow guard**: `maxEnd - start + 1` computed with `int` could overflow for large `$GENERATE` ranges on 32-bit platforms. Now checked before use.
- **RCODE 6 (YXDOMAIN, RFC 2136) added to `rcodeToString`**: `cmd/nothingdns` now correctly maps RCODE 6 to its string name in responses and logs.
- **Cluster gossip: `BindPort` fallback added to broadcast functions**: five gossip broadcast functions only called `BindPort` but ignored its return value; fallback port selection now works correctly when the primary port is unavailable.

## [1.1.8] — 2026-08-19

### Fixed
- **Path-less OTLP endpoints no longer 404**: `otlptracehttp.WithEndpointURL` exports to the URL exactly as given, so a `tracing.endpoint` like `http://jaeger:4318` (no path) sent every span batch to `/` and the collector answered 404 — spans silently never arrived. `withOTLPPath()` now appends the OTLP/HTTP default `/v1/traces` when the configured URL has no path; explicit paths are preserved verbatim and query strings survive. `CONFIG_REFERENCE.md` and `config.example.yaml` document the normalization. Regression-tested via `TestWithOTLPPath` and `TestTracerEndpointNormalized`.

## [1.1.7] — 2026-08-19

### Changed
- **Tracing migrated to the official OpenTelemetry SDK** (`internal/otel/`): the hand-rolled tracer, OTLP JSON exporter, and Jaeger exporter are replaced by a facade over `go.opentelemetry.io/otel` — `sdktrace.TracerProvider` with `ParentBased(TraceIDRatioBased)` sampling, `BatchSpanProcessor` + `otlptracehttp` exporter (OTLP/HTTP+protobuf) when an endpoint is configured, and a bounded in-memory recorder otherwise. **W3C TraceContext propagation** (`traceparent`/`tracestate`) is now extracted/injected by the HTTP middleware, so inbound requests join upstream traces and downstream calls continue them. New `tracing:` config section (`enabled`, `level`, `sample_rate`, `endpoint`; falls back to `OTEL_EXPORTER_OTLP_*` env vars). The consumer-facing API (`Tracer`/`Span`/`Attr`/`StartSpan`/`EndSpan`/`Middleware`) is unchanged; `Tracer.Shutdown` is wired into graceful server shutdown. Direct deps: `go.opentelemetry.io/otel`, `otel/sdk`, `otel/trace`, `otlptracehttp`.

## [1.1.6] — 2026-08-19

### Added

- **Grafana dashboard shipped** (`deploy/grafana/nothingdns-overview.json`):
  13-panel overview covering query rate and per-record-type traffic, cache
  hit ratio, blocklist and rate-limit counters, upstream queries by server,
  p50/p95/p99 latency (`histogram_quantile` over
  `nothingdns_query_duration_seconds`), UDP/TCP transport counters, and
  cluster health/nodes/gossip. Every metric name was validated against a
  live production `/metrics` scrape before shipping.

### Fixed

- **Helm PrometheusRule alert expressions validated against live metrics;
  three stale metric names corrected**: the error-rate, latency, and
  cluster-node alerts referenced metric names the server never emits, so
  they could never fire (or would misfire). `nothingdns_dns_requests_total{rcode="SERVFAIL"}`
  → `nothingdns_responses_total{rcode="2"}` (SERVFAIL is rcode 2; the label
  is numeric), `nothingdns_dns_request_duration_seconds_bucket` →
  `nothingdns_query_duration_seconds_bucket`, and `nothingdns_cluster_nodes`
  → `nothingdns_cluster_nodes_alive`. The error-rate expression was also
  fixed for vector matching: `sum(rate(...))` on both sides, since dividing
  the rcode-filtered series by the unfiltered one divides SERVFAIL by
  itself. All alert expressions verified against a live production
  `/metrics` scrape.

- **dnsctl `dnssec status` and `dnssec keys` now under test**: the last two
  dnsctl DNSSEC subcommands with zero coverage (`cmdDNSSECStatus`,
  `cmdDNSSECKeys`) gain success, error, empty-list, and table-rendering
  tests via the package's HTTP-transport mock. Both functions now at 100%
  statement coverage; `cmd/dnsctl` package coverage 86.9% → 89.0%.

## [1.1.5] — 2026-08-19

### Fixed

- **Version strings now have one canonical format across all build
  paths**: release binaries built by `scripts/build-release.sh` reported
  `v1.1.4` (the raw git-describe tag) while container images built by the
  Dockerfile reported `1.1.4` (the VERSION-file form), and the startup
  log consequently printed `vv1.1.4`. The canonical form is bare semver
  without the `v` prefix: the script now strips it (`VERSION="${VERSION#v}"`),
  and `util.Version` normalizes itself at init so any `-X` injection of a
  `v`-prefixed tag cannot reintroduce the mismatch. The compile-time
  fallback in `version.go` is also synced to `1.1.4`. Covered by new
  unit tests (`TestNormalizeVersion`, `TestVersionIsBareSemver`).

## [1.1.4] — 2026-08-19

### Fixed

- **Official container images now report the released version**: the
  Dockerfile never passed `-X` to inject `util.Version` at build time —
  unlike `scripts/build-release.sh`, which stamps release binaries — so
  every published GHCR image reported the stale compile-time default
  (`1.1.1`), including the v1.1.3 image. The image build now takes the
  version from the `VERSION` build-arg (defaulting to the `VERSION` file
  in the build context) and passes it to both binary builds via
  `-X github.com/nothingdns/nothingdns/internal/util.Version`.

## [1.1.3] — 2026-08-19

### Security

- **Cluster gossip now rejects Leader/Heartbeat frames from impostor
  senders**: `handleLeader` and `handleHeartbeat` accepted any
  AEAD-authenticated gossip peer's announcement naming an arbitrary
  `LeaderID`. A compromised keyring peer could forge a higher-term
  announcement naming a victim node, get adopted by every follower
  (`adopt=true` on higher term), and then pass the
  `msg.From == currentLeader` gate on forged ZoneUpdate/ConfigSync
  frames — full cluster takeover. Only the leader itself may announce
  its leadership or send heartbeats (`msg.From == payload.LeaderID`),
  mirroring the impostor checks already present in
  handlePing/handleAck/handleZoneUpdate.
- **Go toolchain 1.26.5 → 1.26.6**: clears all six Go standard-library
  vulnerabilities flagged by `govulncheck` (GO-2026-5972 `encoding/asn1`
  unbounded recursion via DNSSEC private-key parsing, GO-2026-5026
  IDNA/punycode validation, plus four more reachable through `net/http`,
  `crypto/x509`, and the standard library). Applies to the root `go.mod`,
  `web/go.mod`, and the Dockerfile build stage (`golang:1.26.6-alpine`).
  Post-upgrade scan: 0 vulnerabilities affecting code paths.
- **AXFR/IXFR clients now enforce a 512 MiB aggregate transfer cap**:
  `receiveAXFRResponse`/`receiveIXFRResponse` tracked only a 1M-record
  safety limit, which admitted gigabytes of RDATA from a hostile or
  misbehaving master before tripping — unbounded memory growth on the
  slave. The wire-byte total is now capped at `maxTransferBytes`
  (512 MiB, comfortably above the largest real-world zones) and the
  transfer aborts with a descriptive error when exceeded.

### Fixed

- **`transfer.allow_list` now also authorizes RFC 1996 NOTIFY**: the NOTIFY
  handler's allow list was never populated in production (only tests called
  `AddNotifyAllowed`), so every incoming NOTIFY was refused and NOTIFY-triggered
  slave-zone replication was silently broken. The transfer allow list is now
  shared authorization for AXFR/IXFR and NOTIFY — a master permitted for
  transfers may send NOTIFY, and sources not in the list are refused
  (deny-by-default when the list is empty).
- **NOTIFY responses with mismatched transaction IDs are now rejected**:
  `SendNOTIFY` never compared the response's transaction ID against the
  request's, so a spoofed or stale reply carrying the wrong ID was accepted
  as success. The random TXID (RFC 1996 §3.2.2 / RFC 1035 §4.1.1) exists
  precisely to bind a reply to its request; the sender now enforces it.
- **DNSSEC key rollover no longer mints duplicate replacement keys**:
  `maybeRolloverZSK`/`maybeRolloverKSK` only inspected ACTIVE keys, so once
  a rollover triggered (active key inside `PublishSafety` of `Retire`),
  every scheduler tick generated another replacement — an unbounded pile of
  Published-but-inactive keys accumulating over the safety window. A
  pending-key guard (`hasPendingZSK`/`hasPendingKSK`) now waits for the
  in-flight replacement to activate before considering another rollover.
- **NSEC3 opt-out now engages for unsigned delegations (RFC 5155 §6.1.1)**:
  `generateNSEC3` treated the presence of any non-NS record — including
  RRSIG — as making a delegation "secure". A signed parent always carries
  RRSIGs over the delegation NS RRset, so every delegation was classified
  secure and the opt-out flag never engaged, bloating the NSEC3 chain.
  Opt-out now applies only to unsigned delegations (NS, no SOA, no DS, no
  other records); the zone apex and signed delegations are never opt-out.
- **TCP responses no longer set TC when only Additional records are dropped
  (RFC 2181 §9)**: `packFramedDNSPayload` pre-set `TC=1` before calling
  `Truncate`, so a response needing only its Additional section trimmed
  (OPT, glue) went out with TC set even though no required data was
  omitted — inconsistent with the UDP writer. `Truncate`'s own RFC 2181 §9
  logic (set TC only when Answer/Authority records are dropped or the
  message still doesn't fit) now decides.

### Changed

- **Helm chart: preStop hook + 45s termination grace period**: the
  Deployment now sleeps 5s in preStop before SIGTERM reaches the
  process, letting Kubernetes deregister the endpoint first so in-flight
  DNS queries finish and TCP/DoT/DoH sessions close cleanly instead of
  truncating client transfers on rollout. `terminationGracePeriodSeconds: 45`
  accommodates the 5s hook plus the default 30s `shutdown_timeout`
  with headroom.
- **geodns: removed a dead identical-argument retry in `mmdbLookup`**: the
  retry re-ran the MMDB decode with the same arguments after a failure — a
  duplicate of the same error, never a recovery. A single decode at the
  spec-computed absolute offset (`record_value - node_count +
  search_tree_size`) is correct; a comment now documents why no retry
  exists.

## [1.1.1] — 2026-08-05

### Security

- **react-router 7.18.2 → 8.3.0**: closes GHSA-qwww-vcr4-c8h2 (RSC mode
  CSRF bypass). React Router v8 removes the `react-router-dom` re-export
  package — all imports now source from `react-router` directly.
- **undici 7.28.0 → 7.29.0**: closes 5 advisories (CRLF injection, cookie
  attribute injection, cross-user info disclosure ×2, response
  desynchronization).
- **brace-expansion**: closes DoS bypass (GHSA-rgw5-rvv9-x895).

## [1.1.0] — 2026-08-05

### Security

- **SSRF fail-closed + DNS rebinding pinning** in upstream API
  (`validateAndPinUpstream`): the PUT `/api/v1/upstreams` handler
  previously allowed unresolvable hostnames through (fail-open),
  enabling DNS rebinding attacks. Now resolves once, validates all IPs,
  and pins the resolved IP literal into `Server.Address` so `net.Dial`
  never re-resolves the hostname.
- **`IsPrivateIP` gaps fixed**: `0.0.0.0/8` (routes to localhost on
  Linux), `100.64.0.0/10` (CGNAT, RFC 6598), and IPv6 `::` (unspecified)
  were missing from the private-IP check, allowing SSRF bypass via
  `0.0.0.0:53`.
- **gosec annotations** added for all protocol-mandated SHA-1 usage
  (NSEC3 RFC 5155, DS digest RFC 4034, WebSocket RFC 6455, TSIG
  RFC 4635) and TLS configs (validated by `ValidateTLSProfile`).

### Fixed

- **DoQ `Serve()`/`Addr()` data race**: the root accept goroutine was
  registered (`wg.Add`) without holding `closeMu`, racing against
  `Stop()` which clears the listener under the lock. Classic
  `Add`/`Wait` panic. Now holds `closeMu` across the startup check.
- **`Truncate()` O(n²)→O(n)**: the DNS message truncation algorithm
  called `WireLength()` (full re-serialization) on every loop
  iteration. Replaced with a running byte counter that subtracts each
  removed record's cached `WireLength()`.
- **bodyclose**: 5 unclosed `http.Response.Body` leaks in integration
  tests.
- **errcheck**: 2 unhandled `SetDeadline` calls in load-tester and TLS
  server.
- **advisory-monitor CI workflow**: YAML heredoc indentation caused
  `actionlint` to fail parsing the workflow file.

### Added

- **XoT port separation**: DoT (:853) and XoT now have distinct
  listeners (XoT defaults to :8853) with a config validator that
  rejects bind collisions. Wired across Dockerfile, Helm, and deploy
  configs.
- **`transfer.journal_dir`** config option for custom IXFR journal path.
- **Backup/restore scripts**: `scripts/backup.sh`, `scripts/restore.sh`,
  and `scripts/backup-restore-smoke.sh` (CI round-trip verification).
  Makefile targets: `backup`, `restore`, `backup-restore-test`.
- **Helm PodMonitor** template for Prometheus Operator.
- **ServiceMonitor hardening**: fail guards that validate
  `config.metrics.enabled` and namespace scoping before rendering.
- **Config parser conformance tests** (634 lines) covering YAML scalar,
  sequence, comment, and nesting edge cases.
- **Web page tests** (9 files, 1,364 lines) covering all dashboard pages.
- **CI**: `go mod verify` step, helm template validation for monitoring
  and XoT, backup/restore smoke test.

### Changed

- **`NewCacheManager`**: removed misleading always-nil error return;
  updated all callers.
- **`writePacket`** / **`readFull`**: removed unused `int` return values;
  simplified to return `error` only.
- **`react-router-dom`** bumped 7.17.0 → 7.18.2.
- **Dialog accessibility**: `aria-describedby` is now conditional,
  preserving Radix auto-linking when a `DialogDescription` is present.

## [1.0.0] — 2026-07-15

### Security

- **Go toolchain bump 1.26.4 → 1.26.5** across the root module,
  embedded web module, and Docker builder to pull in the patched
  `crypto/tls` stdlib release for GO-2026-5856. `govulncheck` is
  expected to pass on CI with the patched toolchain.
- **Go toolchain bump 1.26.2 → 1.26.4** across the root module and
  embedded web module to pull in patched stdlib releases.
- **Web tooling Babel pin**: `web/package.json` now overrides transitive
  `@babel/core` to `7.29.7`, resolving GHSA-4x5r-pxfx-6jf8 /
  CVE-2026-49356 in development/build tooling. `npm audit --audit-level=low`
  is clean after the lockfile update.
- **Data race on `enabled` flag** in `RateLimiter`, `RRL`, and
  `Blocklist`: hot-path predicate read the bool without a lock while
  `SetEnabled`/`Reload` wrote it under the package mutex. Converted
  to `sync/atomic.Bool` — wait-free reads, visibility-guaranteed
  writes.
- **GOST DS digest type 3 explicitly rejected** (previous
  `hashGOST94` used a placeholder S-box that produced
  non-conformant hashes — silent miscompare risk). Deprecated by
  RFC 8624 §3.2 anyway.

### Added

#### Dashboard and management API

- **Real active-client metric**: the management metrics API now reports
  connected dashboard/websocket clients, and the embedded React dashboard
  displays it as a first-class status tile.
- **Web build token guard**: `npm run build` in `web/` now runs
  `scripts/verify-css-tokens.mjs` so required design-system color tokens
  cannot disappear silently.

#### Real implementations replacing previous honest-fail stubs

- **F127/F129 — DSO TLV wire-format pipeline (RFC 8490)**:
  `protocol.Message.RawBody` captures DSO bodies; `OpcodeDSO=6`
  constant. `extractTLVs` enforces RFC 8490 §5.2 (DSO opcode +
  zero section counts). `SendKeepalive` frames a real DSO
  keepalive TLV + DNS header + TCP length prefix and writes to the
  session connection.
- **F138 — Real MaxMind DB binary-format parser**
  (`internal/geodns/mmdb.go`, ~440 LOC) with the MMDB §1.4 IPv4-in-
  IPv6 expansion, all 15 type codes, 24/28/32-bit record sizes, and
  MSB-first BST traversal. Earlier follow-up fixed a
  data-pointer arithmetic bug (was double-adding `treeBytes`).
- **F122 — RFC 9180 HPKE base mode + RFC 9230 ODoH wire format**
  (`internal/odoh/hpke.go` + `rfc9230.go`). Hand-rolled with
  Go stdlib only (`crypto/ecdh` X25519, `crypto/hkdf` HKDF-SHA256,
  `crypto/aes`+`crypto/cipher` AES-GCM). HPKE math validated
  byte-for-byte against RFC 9180 §A.1 test vectors (DHKEM
  shared_secret, KeySchedule base_nonce, AEAD seal[0]). Full
  Client→Proxy→Target→handler round-trip green.

#### Raft consensus

- **Leader-redirect error type**: `*raft.ErrNotLeader` now carries
  the known leader's `NodeID` so admin clients calling
  `AddNodeViaLeader` / `RemoveNodeViaLeader` on a follower can
  retry directly against the leader instead of probing every peer.
  Followers track `leaderID` from `AppendEntries.LeaderID`.

#### Test infrastructure

- **Fuzz harnesses** for all attacker-controlled wire-format
  parsers (none run by default; invoke with `-fuzz=Name`):
  - `protocol`: FuzzUnpackMessage, FuzzUnpackName,
    FuzzUnpackResourceRecord
  - `zone`: FuzzParseZoneFile
  - `dso`: FuzzUnpackTLV, FuzzHandleDSORequest
  - `odoh`: FuzzParseODoHMessage, FuzzParseConfigContents,
    FuzzDecryptQuery
  Local 3-minute runs reached 25M+ iterations on
  `FuzzUnpackMessage` with zero panics.
- **CI fuzz job**: `go.yml` runs each target 30s on every PR with
  corpus caching; on any panic, the corpus and any
  `internal/*/testdata/fuzz` artifacts are uploaded.
- **mmdb_writer_test.go**: small in-memory MMDB binary-format
  writer so unit tests can produce real fixtures the production
  parser decodes, replacing six tests that were skipped because
  hand-crafted bytes from the honest-fail era didn't form valid
  records.

### Fixed

- **DNSSEC validation end-to-end**: direct handler and pipeline serving
  paths now both perform DNSSEC validation correctly, including chain
  building, DS authentication, and denial proof handling.
- **Resolver cache correctness**: side records no longer clobber primary
  cache entries, and negative DNSSEC denial proofs are preserved instead
  of being dropped during cache writes.
- **Extended DNS Error codes**: protocol constants and OPT handling now
  align with the IANA EDE registry.
- **Management API hardening**: cache-disable requests are rejected
  explicitly, duration headers are parsed safely, server configuration is
  populated consistently, and API responses use stronger error handling.
- **Web dashboard UX and record editing**: pages now show real error/empty
  states with mutation feedback and accessibility fixes; the zone editor
  uses stable record identity/edit semantics instead of ambiguous display
  values.
- **Blocklist plain-domain input**: file loading now accepts simple
  domain-per-line blocklists in addition to hosts-style entries.
- **JoinSeed nil-deref before Start**: calling `Cluster.JoinSeed`
  on a non-started cluster panicked because the gossip layer
  reached `gp.conn.WriteToUDP` on a nil conn. Added an explicit
  "cluster must be started" guard.
- **MMDB pointer arithmetic** (`internal/geodns/mmdb.go`):
  `mmdbLookup` returned `rec - nodeCount - 16 + treeBytes` and the
  caller in `geodns.go` added `treeBytes + 16` on top, double-adding
  the tree size. Records were decoded from an offset 12+ bytes
  past the real one. Replaced with the canonical
  `abs_file_offset = treeBytes + (rec - nodeCount)` formula used
  by MaxMind-DB-Reader-python.
- **DNSSL multi-label encoder** (`internal/resolver/rdnss.go`):
  `encodeDNSSLLabel` was a single-label calculator misnamed and
  called with full domains. Renamed to `encodeDNSSLDomain`, split
  on ".", and the RFC 8106 §5.2 8-byte padding fixed.
- **NSEC3 closest-encloser SECURE test** rebuilt with a 3-record
  fixture satisfying RFC 5155 §8.4 (closest encloser exact match +
  next-closer cover + wildcard cover). Was a stale skip.
- **KV Close-with-active-tx** stale skip: F060 changed
  `Begin` to hold the store lock for tx lifetime, so `Close` now
  blocks on in-flight tx. Replaced the skip with a real
  concurrency test that exercises the new behavior.

### Coverage

Lifted across multiple packages:

| Package | Before | After | Δ |
|---|---|---|---|
| filter | 57.8% | 92.4% | +34.6 |
| geodns | 70.3% | 85.0% | +14.7 |
| cluster/raft | 51.9% | 63.8% | +11.9 |
| api | 79.2% | 82.3% | +3.1 |
| dso | 89.1% | 91.9% | +2.8 |
| cmd/nothingdns | 69.3% | 71.3% | +2.0 |

### Removed

- Dead code: legacy `hashGOST94` (placeholder S-box),
  `loadMMDBFromBytes`, `mocks.go` → `mocks_test.go` (test-only
  symbols no longer shipped in the production binary),
  `ErrMMDBNotSupported` sentinel (LoadMMDB returns specific decode
  errors now), unused `DynamicDNSHandler.closed` field.
- Stale `web/go.mod` artifact, orphaned `web/pnpm-workspace.yaml`.
- Coverage `.out` files from git tracking (already gitignored).
- `docs/archive/NOTHING.md`, `docs/archive/PRODUCTION_READINESS.md` moved to `docs/legacy/`.

### Refactored

- **Hot-reload logic extraction**: SIGHUP handler and `/config/reload` API
  callback consolidated into `reloadConfig()` in `cmd/nothingdns/reload.go`.
  Net **-116 lines** in `main.go`. (Phase 2-A)
- **Handler sub-structs**: 12 flat `integratedHandler` fields grouped into
  `SecurityComponents` (7) and `TransferComponents` (5) sub-structs.
  ~365 net lines removed across 15 files. (Phase 2-B)
- **Codebase audit**: Full static analysis (security-check, bug-hunter) with
  8 code-quality fixes, 6 infrastructure cleanups, 4 documentation corrections.
  `go vet ./...` and all tests pass after fixes.

### Testing

- **Frontend unit test suite**: Vitest v4 + React Testing Library v16 with
  jsdom environment. 51 tests across 8 files covering the API client
  (`api.ts`), auth store (`authStore.ts`), configuration mutation hooks,
  theme context, `ErrorBoundary`, `ErrorState`/`EmptyState`, `ConfirmDialog`,
  and utility functions. Wired into CI via `npm test` in the web workflow.
  (Phase 3-A)

## [0.1.1] — 2026-04-12

### Added

#### E2E Tests
- **DoT (DNS over TLS) Tests**: Full test suite with self-signed certificates for TLS handshake, multiple connections, connection reuse, and error handling
- **AXFR/IXFR Zone Transfer Tests**: Comprehensive tests for full zone transfers (AXFR) and incremental zone transfers (IXFR) with real TCP streaming
- **Real Server Tests**: UDP/TCP server tests with concurrent query handling, graceful shutdown, and panic recovery
- **DoH (DNS over HTTPS) Tests**: HTTP-based DNS query tests with POST and GET methods

#### Web UI
- **Error Handling**: Fixed 401 API error handling with proper non-JSON response parsing
- **WebSocket Reconnection**: Added exponential backoff with maximum 10 retry attempts
- **Race Condition Fixes**: Fixed RAF cleanup race condition in query-log page using cancellation pattern
- **Key Prop Issues**: Fixed React key prop warnings in dashboard and top-domains components

### Fixed

#### Web UI
- `api.ts`: Fixed 401 errors not being caught properly for non-JSON responses
- `useWebSocket.ts`: Fixed token double-encoding issue and improved reconnection logic
- `query-log.tsx`: Fixed index-as-key warnings, fixed RAF cleanup race condition
- `dashboard.tsx`: Fixed key prop issues
- `blocklist.tsx`: Fixed total_rules display using `!= null` instead of `??`
- `upstreams.tsx`: Fixed health bar to show success percentage (queries/total) instead of failure percentage
- `zone-editor.tsx`: Fixed deleteSelected to track failures with alert, fixed deleteRecord revert on API failure

### Changed
- **Pre-commit Hook**: Improved version-sensitive checks and local CI validation

## [0.1.0] — 2026-04-05

### Added

#### Protocol
- **DNAME (RFC 6672)**: Full DNAME record support with chain following in the resolver and synthesis in authoritative responses. DNAME at a superdomain synthesizes a CNAME for matching subdomains.
- **NSEC3 Hardening (RFC 5155)**: NSEC3 validation now verifies the type bitmap for exact hash matches per RFC 5155 §8.2. NSEC3PARAM records are fetched during chain building to validate algorithm and iteration parameters.
- **IXFR Journal Persistence**: IXFR incremental transfer journal is persisted to disk via `KVJournalStore` (file-per-serial layout under `dataDir/ixfr-journals/<zone>/<serial>.journal`). Reloaded on restart.

#### Performance
- **Response Buffer Pooling**: UDP and TCP response paths now use `sync.Pool` for zero-alloc buffer reuse. `UDPServer.responsePool` and `TCPServer.responsePool` eliminate per-query heap allocations in the hot path.
- **KVStore Read Lock Fix**: `KVStore.Begin(false)` now acquires a read lock instead of a write lock for read-only transactions, allowing concurrent readers.
- **ZoneStore RWMutex**: `ZoneStore` upgraded from `sync.Mutex` to `sync.RWMutex`, enabling concurrent read access for `LoadZone` and `ListZones`.
- **DNSSEC Validation Cache**: `Validator` now caches validation results by `(name, qtype)` with a 5-minute TTL, avoiding repeated cryptographic chain building.

#### Storage
- **WAL Journal**: Write-Ahead Log for zone changes enables crash recovery by replaying committed entries on startup.
- **KV Store Persistence**: Custom B-tree based KV store with transaction support, atomic disk persistence via `gob` encoding, and `ZoneStore` for zone-scoped key storage.

### Changed
- **`go vet ./...`**: Zero warnings. All code passes strict static analysis.
- **Build**: current release builds use `scripts/build-release.sh` via `make build-release`, producing `nothingdns` and `dnsctl` assets for Linux and macOS amd64/arm64 plus `SHA256SUMS`.

### Fixed
- `KVStore.Rollback()`: Fixed to handle read-only transactions without spurious write-lock acquisition.
- Phase 4.6 IXFR completeness: `generateIncrementalIXFR` now loads from persistent journal when in-memory journal is empty.

### Security
- See [SECURITY.md](SECURITY.md) for responsible disclosure policy.

### Dependencies
**Minimal external dependencies.** Core DNS logic is hand-rolled; current external modules are limited to necessary DoQ/platform/crypto/network support.
