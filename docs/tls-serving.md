# TLS and automatic certificates

Current transport/concurrency additions are described in [Modern HTTP](modern-http.md).
The dated results and earlier limits below describe their recorded revisions.

The CA client supports bounded IPv4/IPv6 fallback: at most eight distinct
addresses are tried 250 ms apart, sharing one 30-second request deadline. It
authenticates the original CA hostname regardless of which address connects.
`acme_failure_detail` logs fixed `stage`, `transport`, `reason` and numeric
`http_status` fields, without CA response bodies or credentials.

To check outbound DNS/TCP/public trust before a cutover without issuing anything:

```sh
cargo +1.99.1 run --offline --locked --release --manifest-path server/Cargo.toml \
  --example acme_probe -- production
```

This reads the directory and nonce only. It does not test incoming TLS-ALPN-01
validation or prove that a public certificate can be issued. Run it under the
deployment's actual service restrictions as well as from an ordinary shell.

Linux service sandboxes must allow `openat2`; systemd's `RestrictSUIDSGID=yes`
blocks it. Retain a dedicated nonroot UID, `NoNewPrivileges=yes`, minimal
capabilities, private state and write restrictions, and validate the full service
sandbox before stopping an existing server. See the
[systemd setting](https://freedesktop.org/software/systemd/man/latest/systemd.exec.html#RestrictSUIDSGID=).

PathWard serves HTTP/1.1 through rustls on Linux 5.6+ and continuously obtains and
renews certificates with ACME TLS-ALPN-01. Existing KDL `tls "auto"` declarations
are activated by `serve-tls`; `serve-http` remains explicitly loopback-only.

```sh
make server-setup
make server-build
# Parent directory must already exist, belong to root/service UID, and be private
# or non-group/world-writable. The final cache directory is created as 0700.
server/target/release/pathward-server serve-tls /etc/pathward/Pathward.kdl \
  /var/lib/pathward/staging --accept-terms --acme staging \
  --listen 0.0.0.0:8443 --contact mailto:admin@example.com
```

Configure DNS for every site and forward public TCP/443 directly to this TLS
listener (8443 in the example). TLS-ALPN-01 cannot pass through a proxy that
terminates TLS. Optional `--http-listen 0.0.0.0:8080` adds a redirect-only public
HTTP listener; forward TCP/80 there. See [redirect operation](production-basics.md).
DNS-01 and HTTP-01 are not implemented. No deployment, DNS mutation, firewall change or public issuance is
performed by building/testing this repository.

Staging is the default and its certificates are not publicly trusted. After
validating the setup, select `--acme production` with a **separate** private cache
such as `/var/lib/pathward/production`. `--accept-terms` explicitly accepts the
selected CA's subscriber terms. Do not use a disposable cache in production.
The directory binds to the CA, sorted configured domains and contact; changing
that identity requires a separate directory. By default the set of hosts is
fixed during reload. Publications, roots, headers and redirects support
transactional reload. By default one SAN certificate covers
the 1–16 configured DNS names. Each name in a certificate must validate.

Use repeated `--acme-group` options to renew sets of names independently.
For example, `--acme-group example.org,www.example.org --acme-group app.example.org`
assigns three configured sites to two workers. List each configured hostname
exactly once. Each group has its own persisted account and certificate, renewal
backoff and TLS-ALPN challenge. TCP TLS and QUIC select the group by exact SNI.
The monitor checks the certificate validity of each group serving active sites.
A group undergoing an unsuccessful renewal continues serving its last valid
certificate until expiry while the other workers can issue and renew.

Use a separately provisioned private cache when migrating from the original
single-certificate layout. The grouped cache locks its parent and binds it to
the CA and contact. Child directory names derive from the sorted DNS names,
so reordering groups reuses their existing certificates. Preserve the original
cache for rollback. Changing the configured identity set requires restarting
the server. Exercise the new grouping against a staging CA before ordering
production certificates.

## Changing which hosts are active

To reserve names for future activation, start `serve-tls` with
`--dynamic-hosts` and explicit `--acme-group` options that cover all active
sites and all reserved names. For example, `--acme-group example.org
--acme-group app.example.org --dynamic-hosts` can serve only `example.org`
at first. **ACME can issue and renew for both names immediately.** Set up
DNS and TLS-ALPN-01 forwarding for every reserved name before starting.

After issuance, add the `app.example.org` site to the KDL and perform a
regular reload. A change in the active hostname set requires currently valid
certificates covering all candidate sites. Unreserved names and failed file
preflights leave the old snapshot in place. Removing a site withdraws it from
ordinary certificate selection. The ACME worker can still answer its scoped
challenge while that name is reserved. Updating the reservation list itself
requires restarting with the new certificate groups and matching storage.

Dynamic mode disables QUIC tickets and early data so a resumed session cannot
span withdrawal and reactivation. New connections still require a valid Retry
for their current address and UDP port.

## Private storage and certificate selection

The process must be able to read configuration/content and own its private cache;
run under a dedicated unprivileged service UID. Choose an unprivileged listener
and use administrator-managed port forwarding or socket capabilities. Do not run
the whole service as root merely to bind 443. Cache ancestors must be service/root
owned, without group/other write permission; root-owned sticky temporary
directories are permitted for tests. No symlink components or public-root overlap.
Existing directory/file modes must be exactly 0700/0600. Use trusted local storage,
trusted procfs/mount namespace and a reliable synchronized system clock.

Account and certificate private keys are stored in hidden single-link regular
files, with bounded reads, no-follow descriptor resolution, exclusive process
locking and atomic durable replacement. The complete certificate key+chain is
one record. Interrupted writes leave either the old or new record; a validated
private incomplete staging inode is removed on restart. Storage errors fail
closed. Permission protection is not at-rest encryption or protection from root,
same-UID processes, malicious backups, swap or hardware failure.

Each certificate group has a worker that polls continuously, renews in the last third of certificate
lifetime and retries failures with an exponential local delay of 60 seconds
to one hour. [ACME retry policy](acme-resilience.md) covers CA deferrals up
to 24 hours, polling deadlines and one immediate re-signing on an explicit
`badNonce` rejection.
It persists the account before contacting the CA and each checked certificate
before activation. A valid cached certificate serves immediately after restart.
If renewal fails, the valid old identity stays active. Missing/expired identities
refuse ordinary TLS handshakes while ACME validation remains available. A failed
write cannot activate a new identity. The CLI emits redacted lifecycle/failure
events on stderr; connect these to your supervisor's alerting. No automatic
external notification is configured by PathWard.

TLS requires configured SNI and a matching HTTP authority. TCP supports HTTP/2
and HTTP/1.1, and the dedicated `acme-tls/1` listener path handles certificate
validation. TCP TLS uses TLS 1.2/1.3 with the ring provider and disables tickets
and early data. Opt-in HTTP/3 has separate resumption and early-data rules.
[QUIC address changes and early data](modern-http.md#quic-address-changes-and-early-data).
TCP handshakes have a
5-second total deadline including queue time and a 128 KiB input limit. The
four ordinary workers and startup-profile queue bound handshakes and upstream
work; [staged delivery](delivery.md) collects HTTP heads and sends completed
responses independently under finite connection and byte budgets. [Admission gates](production-basics.md#admission-limits-and-test-scope) now bound
per-peer concurrency and rate before TLS. Validation connections share these
limits with ordinary traffic. Check the [capacity profile](nat-capacity.md)
when a proxy or NAT presents many clients under one address. Sustained
denial-of-service protection still requires deployment controls.

See [audit and proof boundaries](tls-audit.md) and
[remaining deployment work](production-readiness.md). To reproduce the local CA
test, explicitly run `make acme-test-setup` then `make acme-integration` on Linux.
Pebble can open three validation connections per group at once. The two-group
test uses the standard six-connection peer limit. Its polling client binds
`127.0.0.2` so that it cannot consume a validation slot on `127.0.0.1`.

For SIGHUP reload, SIGTERM/SIGINT draining, redacted JSON logging and the optional
loopback `--monitor` endpoints, see [runtime operation](runtime.md).
For supervised upgrades with redirects, monitoring and managed publication,
see [worker handoff](worker-handoff.md).
A standby worker requires an existing valid certificate for each group.
It reads the cache without writing, then takes exclusive renewal locks and
loads the latest durable certificates when the previous worker releases them.
