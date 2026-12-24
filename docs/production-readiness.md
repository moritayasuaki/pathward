# Production readiness

PathWard serves static files and proxies requests to local applications on Linux.
`serve-http` binds loopback HTTP/1.1 only. `serve-tls` supports public HTTP/1.1
and HTTP/2 over TLS, opt-in experimental HTTP/3 and an optional plaintext
redirect-only listener. See [Modern HTTP](modern-http.md) for protocol limits.
Dated test results below describe their recorded revisions.

The [isolated Linux run](reliability-validation.json) passed 93 selected tests
on 2026-12-16. It covered local CA retries, precompressed assets, file worker
cancellation, HTTP/2 and HTTP/3 WebSockets, upstream reuse, TLS identity
changes and HTTP and HTTPS worker replacement. The replacement used a fresh
copy of the same build. See the separate [cross-version tests](worker-handoff.md#repeating-the-process-tests) for the compatibility boundaries.
109 other server library tests were outside this guest selection.

The [P2 run](p2-validation.json) passed 116 selected tests in a separate Linux VM
boot. It included the pool's sleep guard and a lost POST during reload and
replacement. The [verification guide](verification-bounds.md) explains how
the proofs relate to these tests and which assumptions remain.

The [upgrade lab](worker-upgrade-validation.json) passed 125 selected tests
under QEMU instruction-counted guest time (88 other server tests excluded).
The lab used one merged release and three development snapshots. The merged
release required a planned restart in both directions. Two compatible builds
served a fresh HTTP/3 connection on the same port while a POST completed on
the old connection. Rollback repeated the exchange in reverse.

The [host-clock investigation](worker-wall-clock-validation.json) matched
all 47 long timer gaps in two interrupted runs to host maintenance sleep and
wake events. Each gap lasted 8.417–9.243 seconds. The initial HTTP/1.1 503
fell inside one gap. Another gap followed successful forward retirement.
The earlier fixture timed out before confirming rollback and did not identify
the blocked operation. Its client could stop processing QUIC while waiting
on the supervisor or wait for an origin connection after a local rejection.

On an awake host, the original binaries passed all 125 selected tests.
The revised worker passed five complete upgrade and rollback rounds in a
networkless Linux VM using the host clock. Four used distinct HTTP/3 builds
and one used the same build. All 40 process test executions and 118 other
selected tests passed. Both kinds of Retry address change returned
`INVALID_TOKEN` in every round. The harness recorded no gap over 250 ms.

In the separate held-POST case, the successor finished in 87–240 ms.
The origin observed EOF 4.974–5.253 seconds after the activation event,
with no duplicate request. The worker's five-second deadline uses its
own observation of shutdown. Scheduling and event delivery affect the
external measurement. Completion across host suspension remains outside
the guarantee. Repeat with the intended release pair before deployment.

## Implemented

- Mixed denial/local/redirect/proxy routing with explicit scopes, final local
  failures, per-host time/body/concurrency budgets and cross-generation admission.
  [Routing, limits and audit](routing-and-limits.md).

- Explicit whole-host reverse proxy to a numeric loopback HTTP application, with
  bounded body buffering, strict framing, regenerated forwarding fields, TLS/Host
  checks and atomic upstream/header reload. [Local backend pools](reverse-proxy.md#local-backend-pools)
  support health checks, draining and failover before the first write. Before
  enabling pools on Linux, configure the sleep coordinator and run the
  [read-only preflight](pool-platform-contract.md#read-only-pool-preflight).

- P0.1: automatic HTTP→HTTPS and configured exact/component-prefix 301/308
  redirects to configured hosts, with validated query preservation.
- P0.2: allowlisted scoped response headers, including CSP/HSTS; framing/control
  injection rejected and HSTS suppressed on plaintext.
- P0.3: explicit-manifest generation, serving-opener file preflight, private Unix
  control socket, expected generation/digest activation, durable restore/stop on
  failure and checked rollback. No recursive publication or automatic release GC.
- P0.4: shared global/per-peer concurrency/rate gates, bounded peer table,
  deterministic 100,000-input HTTP mutation corpus and bounded Linux load tests.
  [Guide](production-basics.md), [risk assessment](deployment-risk.md),
  [integration and extracted-proof audit](production-basics-audit.md).

- [Worker replacement](worker-handoff.md) with Linux QUIC routing, HTTP redirects,
  loopback monitoring and private control,
  [verified precompressed files](static-performance.md), [fixed HTTPS origins
  and upstream reuse](upstream-transports.md) and [WebSockets over HTTP/2
  and HTTP/3](streaming.md#extended-connect).

- Transactional publication/root reload and retention after failure,
  SIGTERM/SIGINT draining, bounded redacted JSON logging, loopback-only health,
  readiness and Prometheus metrics. [Operation and limits](runtime.md).
- Extracted generation-switch and readiness contracts with failure/stop/overflow
  proofs and native Linux signal/concurrency regression tests.

- TLS 1.2/1.3 with configured SNI and Host agreement, isolated TLS-ALPN-01,
  private 0700/0600 account/certificate storage, atomic durable writes, fixed-origin
  bounded ACME requests, automatic renewal, expiry refusal and restart reuse.
- Additional extracted Lean contracts for TLS identity, secret metadata,
  persist-before-activation and renewal arithmetic; local Pebble lifecycle tests.

- Static GET/HEAD with exact virtual-host and publication selection, unchanged
  path bytes and separately validated queries. Publishing a directory URL
  grants exactly that spelling, without an implicit index or child grants.
- Linux descriptor-based file opening with `openat2` confinement, symlink/mount
  rejection, O_PATH type checks, checked procfs reopening, regular/single-link/
  size policy and stable inode selection. There is no fallback on unsupported OSes.
- Strict request framing, bounded HTTP/1.1 connection reuse, multiplexed HTTP/2
  and HTTP/3 streams, cooperative workers, socket deadlines and bounded file
  copying. See the [HTTP guide](http-serving.md#resource-bounds) for static
  HTTP/1.1 limits and [capacity profiles](nat-capacity.md) for admission limits.
- Additional Lean proofs for the pure request/dispatch/file-metadata decisions.
  The parser, adapters, std and Linux kernel are reviewed/tested trusted code.

The [completed one-hour overlap soak](soak-testing.md) exercised configuration churn,
rollback and real local ACME renewals under slow-peer load, with resource and
content-consistency assertions. The 2026-11-01 review-fix run passed 57,598
ordinary-load requests, 36,010 fresh post-commit probes (including 7,202 revoked-URL
checks), and 80 renewals. Public Host ports are validated independently of internal
forwarding ports, and final RSS growth is asserted before reporting success.
The [proof registry](../proofs/registry.json) lists audited statements and
their axioms. See the [roadmap](../proofs/roadmap.json) for remaining proof goals.

## Still required before public production serving

1. **Deployment-specific certificate operation.** Test staging with the real DNS,
   TCP/443 path, service UID, clock and durable storage. Monitor redacted renewal/
   expiry events externally. [ACME retry handling](acme-resilience.md) is
   bounded. ARI, revocation/OCSP, contact updates and key rollover are absent.
   The default certificate covers all configured sites. Repeated
   `--acme-group` options
   assign independent certificate and renewal workers to exact sets of names.
   HTTP-01/DNS-01 and wildcard domains are absent.
2. **Deployment and content ownership.** Enforce a service-owned configuration,
   roots and key store, with least privilege. Use trusted local filesystems and
   immutable releases; the current opener does not make concurrent file writes
   immutable or prove inode-content provenance. Root identity is pinned until
   successful reload or restart. Configure process/supervisor resource budgets, especially for blocking
   filesystem I/O that socket deadlines cannot interrupt. Review the chosen
   deployment filesystem and kernel/seccomp/procfs setup.
3. **Operations integration.** Connect the implemented JSON logs and loopback
   metrics to a collector, alert manager and service supervisor. Choose expiry,
   overload, reload-failure and missing-file/error thresholds; test alerts and
   forced-stop behavior. Managed startup/activation and server `check` preflight
   files; ordinary SIGHUP validates roots/rules and denies missing files per request.
   [Dynamic hosts](runtime.md#dynamic-hosts) permit changes within an approved certificate set.
4. **Load and protocol hardening.** Perform broader coverage-guided fuzzing,
   prolonged race/stress testing and realistic throughput/slow-storage testing.
   Evaluate the explicit [capacity profiles](nat-capacity.md) and
   [24-browser rehearsal](browser-capacity.md) against same-NAT
   clients, cold assets and reconnect bursts; neither profile establishes an
   application user-count guarantee. Test HTTP/1.1 reuse and multiplexed
   connections under the intended load. Add bandwidth fairness where needed.
   Opt-in WebSocket/SSE is implemented with bounded buffers and cancellation;
   realistic application streaming load/reconnect tests remain required. The bounded
   local proxy regenerates forwarding fields and does not trust incoming chains. IPv6 transport is supported for loopback binding,
   but configured authorities remain DNS-style names rather than IPv6 literals.
5. **Deployment-specific HTTP parity.** Single byte ranges, conditional requests,
   weak metadata validators, typed cache policies and explicit directory URLs are
   implemented; see [site compatibility](site-compatibility.md). Check the actual
   manifest, runtime-generated assets and legacy URLs. If enabling gzip or zstd,
   check [compression eligibility and limits](modern-http.md#http-compression).
   Multipart ranges, strong If-Range validation, implicit indexes and
   percent-encoded or Unicode static paths remain unsupported.

The [TLS integration audit](tls-audit.md) records how the actual implementation
addresses the historical candidate findings without using its high-level runtime.
The [HTTP/file audit](http-audit.md) remains relevant to confinement. A clean
advisory scan does not replace integration review.

## Deliberate limitations

[Local backend pools](reverse-proxy.md#local-backend-pools) provide HTTP health
checks, round-robin selection and per-route drain for interchangeable replicas.
Remaining limits include general-purpose streaming, arbitrary WebSocket extensions,
context-takeover compression, cross-machine load balancing,
dynamic upstream discovery, authentication, wildcard
domains, environment expansion, includes, recursive directory grants or implicit indexes.
The KDL profile supports ordinary quoted values and line comments, with 1 MiB,
16 sites and 4096 exact mappings per site. Explicit directory URLs are supported;
static publication/redirect paths remain ASCII and reject percent encoding and hidden components.
Files are limited to 1 GiB. See [site compatibility](site-compatibility.md) for
single byte ranges, cache policies and explicit resource discovery routes.
Unicode filenames and broader KDL syntax remain unsupported.

The [isolated migration rehearsal](staging-rehearsal.md) now exercises real Linux
filesystem storage, resource-limited supervision, actual static content/security
headers and Caddy rollback. Shared proxy replacement remains blocked until actual application requirements
and the [proxy limitations](reverse-proxy.md) are reconciled and rehearsed. The next
milestone is deployment-specific public DNS/443 and CA validation with a dedicated
service UID, external collectors/alerts and an explicitly reviewed route scope.

The [streaming guide and audit](streaming.md) records the WebSocket/SSE opt-ins,
global 16/per-peer eight stream caps, finite session budgets and trusted implementation boundary.
