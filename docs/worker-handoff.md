# Replacing a serving worker

The opt-in supervisor keeps fixed listening sockets open across replacement.
On Linux this includes the HTTP redirect, loopback monitor, private Unix
control socket and optional same-port HTTP/3. The old worker
finishes admitted requests with a bounded drain. Neither accepted application
work nor TLS session state moves to another process. A client whose request
has already reached an upstream must not assume it is safe to retry.

## Operating envelope

- Use Linux with procfs, an administrator-controlled absolute worker path, a
  trusted configuration and immutable content releases. The parent pins the
  executable file and checks its owner and mode. Authenticate and review the
  release before installing it. This check cannot determine its provenance.
- The first transition from an unsupervised server needs a planned restart.
  Subsequent replacements keep the same listening socket, CLI and configuration
  digest. The supervisor itself stays running.
- Use `serve-http` on loopback or `serve-tls` for public traffic. Only TLS
  accepts `--http-listen` or `--experimental-http3`. Use fixed, nonzero ports.
  A change to the parent, listener set, addresses or flags needs a planned
  restart. Earlier TCP and HTTP/3 workers remain usable with their original
  listener sets. Both sides must support bundle v1 for any additional role.
- Allow capacity for the parent and two workers. Rate limits and warm socket
  caches are per process. New connections may wait in the listener backlog.
  The normal five-second worker drain still applies. Long streams, queued
  requests, idle keepalives and slow responses can end at the boundary.

## Example

Run the supervisor under the intended unprivileged service account.

```sh
/opt/pathward/supervisor supervise /opt/pathward/current-worker \
  serve-http /etc/pathward/site.kdl 127.0.0.1:8080
```

For TLS, use the same argument order with
`serve-tls CONFIG CACHE --accept-terms --listen 127.0.0.1:8443` and the normal
ACME settings. Keep a known-good executable for rollback. Use the stable
parent PID for signals, with no concurrent release or configuration writers.

1. Wait for `WORKER_ACTIVE` and check a fresh request. To update the
   configuration in standalone file mode, atomically publish the file and send
   the parent SIGHUP. In managed mode use the private control commands below.
   Wait for confirmation. A binary update cannot also apply a new KDL file.
2. Install the reviewed executable under a new filename on the same filesystem,
   then atomically rename it over the worker path. Never modify an executing
   binary in place. Send the parent SIGUSR2.
3. Check for a new `WORKER_ACTIVE` PID, then `WORKER_DRAINED` for the previous
   PID. Test the expected response, certificate and application status.
   `WORKER_REJECTED` leaves the previous worker serving. A drain failure is
   reported separately. Restore the previous file before the next replacement
   if the candidate was rejected.
4. To roll back after a successful switch, restore the known-good worker with
   another atomic rename and send SIGUSR2 again. Send SIGTERM to the parent for
   a normal stop.

A candidate can accept a request before the parent receives its acknowledgment.
Even a rejected candidate might already have sent an upstream request. Avoid
automatic retries for mutations whose outcome is unknown. See the
[request ownership proof](verification-bounds.md#worker-overlap-and-lost-replies).

A replacement failure after activation, a dead supervisor, or a broken
filesystem still requires an external service manager and a recovery plan.
There is no automatic post-activation rollback in this command.

## Managed listeners on Linux

Use an initialized control directory, a separate provisioned certificate
cache and the matching ACME settings. For example, a staging service can run

```sh
/opt/pathward/supervisor supervise /opt/pathward/current-worker \
  serve-tls /var/lib/pathward/control/.config /var/lib/pathward/tls \
  --accept-terms --acme staging --listen 127.0.0.1:8443 \
  --http-listen 127.0.0.1:8080 --experimental-http3 \
  --monitor 127.0.0.1:9090 --control-dir /var/lib/pathward/control
```

The supervisor creates the sockets once. Bundle v1 sends tagged descriptors
on a private Unix socket pair. The worker checks each listening address,
requires a loopback monitor, and verifies the control directory against its
own confined open. The parent checks the role set, device and inode for each
resource, the configuration digest and its nonzero generation before
activation. A worker that lacks this protocol fails preparation. To return
to an older standalone binary, restore its original unit with a planned
restart.

- Redirect and primary accepts share one worker activation gate. Both can
  briefly serve the same revision in two workers. Do not count a new PID as
  evidence that every old application request has finished.
- The old monitor must stop accepting and finish its current probe before
  the successor gets its turn. The socket remains bound while probes queue.
  New metrics describe the active process. Its counters start afresh and do
  not include work still draining on its predecessor. During final shutdown
  the last worker answers `/healthz` with 200 and `/readyz` with 503 while
  draining network requests.
- The parent keeps the exclusive directory lock and the mode-0600
  `control.sock` listener. It alone accepts publication connections. Both
  processes run as the same trusted service user.
  It passes one connected stream to the active worker, waits for the
  resulting generation and digest, and never forwards the same stream
  again. Reload, control and switch decisions are serialized. Requests may
  queue or time out during preparation. Check `status` and the actual revision
  before deciding what to do after a lost reply.
- Use `status`, `activate` and `rollback` with `--control-dir`. A worker switch
  preserves the compare-and-swap token. Returning to older content increments
  the generation. A full service restart starts a new generation sequence,
  so refresh all expectations after a restart. Do not edit `.config` by hand.

Point the service manager at the stable parent and send signals to that
PID. Ensure that its sandbox permits executable pinning through procfs,
descriptor passing and child processes. Worker upgrade and publication
rollback are independent operations. See the [publication limits](native-publication.md)
when updating the hosting and publisher binaries.

## HTTP/3 on Linux

```sh
/opt/pathward/supervisor supervise /opt/pathward/current-worker \
  serve-tls /etc/pathward/site.kdl /var/lib/pathward/tls --accept-terms \
  --acme staging --listen 127.0.0.1:8443 --experimental-http3
```

Use a provisioned cache and the correct CA selection for that cache. The
example uses loopback and the staging CA. Check TCP and UDP reachability
separately. A service sandbox must allow Unix socket pairs, descriptor
passing and polling. No routing socket exists on the filesystem.

The parent owns the public UDP socket. Each worker receives one end of a
private connected datagram pair over its control channel. The versioned
worker command and acknowledgment prevent a TCP-only binary from becoming
a QUIC worker. A compatible candidate must construct its Quinn endpoint
before signaling readiness. The parent publishes the new UDP route after
the activation acknowledgment and before asking the old worker to drain.

- The [router](../server/src/quic_handoff/router.rs) reads the first QUIC v1
  destination connection ID. Each 20-byte server ID has a random 12-byte
  nonce and an 8-byte HMAC-SHA256 prefix over it, keyed for this process
  incarnation. Rollback uses a fresh key. A matching ID routes only to its
  live owner. A double match is dropped. An unmatched Initial goes to the
  active worker. Other unmatched packets and other versions are dropped.
- The router does not decrypt requests, issue tokens or grant admission.
  [Quinn receives](../server/src/quic_handoff.rs) the original peer IP and
  port, local destination IP and ECN. Retry stays mandatory even for TLS
  resumption. Existing connections can change paths under Quinn's normal
  migration checks. A handshake crossing the switch can require a new
  connection. Never assume this authorizes replaying a POST.
- The retiring worker stops accepting streams, sends GOAWAY with the first
  unprocessed stream ID and continues polling accepted exchanges and QUIC
  transport for up to five seconds. It can finish sooner if clients close.
  The worker checks the deadline between connection polls. On expiry it
  releases unfinished exchanges and their origin sockets before waiting for
  the final QUIC close packets. After worker exit or forced termination the
  parent removes the old route before publishing the drain result.
- The router keeps only active and draining workers. It uses bounded batches
  and nonblocking sockets. Congestion can drop packets. There is extra
  copying, tag computation and one polling thread. Budget for the parent,
  socket buffers and two workers. The local tests do not measure line rate.

## Scope of verification

The [managed listener validation record](managed-worker-validation.json)
covers two builds of the new protocol and rejection of a pre-bundle worker.
The isolated Linux guests used cached test certificates. One repeated the
upgrade, rollback and final shutdown with wildcard TCP 80 and TCP/UDP 443.
This checks the listener topology. Public routing, real certificate issuance
and the service manager's production sandbox still require separate checks.

The [Lean model](verification-bounds.md#managed-listeners-and-control-requests)
covers the acceptance conditions, one dispatch per accepted control stream
and stale publication tokens within one supervisor lifetime. Linux socket
identity, lock behavior and descriptor transfer are operating system assumptions.

## Repeating the process tests

Run these tests as a non-root user inside an isolated Linux lab with procfs
and working loopback. Use only reviewed executables for the guest architecture.
Ordinary `make server-check` exercises same-build replacement. The following
also exercises a pre-supervisor release and an older TCP supervisor.

```sh
PATHWARD_RELEASE_BIN=/lab/standalone-server \
PATHWARD_PREVIOUS_BIN=/lab/tcp-supervisor-server \
PATHWARD_COMPAT_BIN=/lab/earlier-h3-worker \
make upgrade-check
```

`PATHWARD_COMPAT_BIN` is optional. Supplying a distinct binary exercises live
HTTP/3 upgrade and rollback across two builds of the same worker protocol.
Omitting it runs that part with the current binary on both sides.
Set `PATHWARD_MANAGED_COMPAT_BIN` to a distinct bundle-v1 build for the
[combined listener test](../server/tests/handoff/managed.rs). Set
`PATHWARD_LEGACY_BIN` to a pre-bundle worker to test rejection. The fixture
checks the same control socket inode, competing publications and stale
tokens across replacement in both directions, including during a held POST.
It also checks the monitor during final shutdown.

The standalone release uses a planned stop/start in each direction. The older
TCP supervisor stays running during TLS worker upgrade and rollback. The
[Linux tests](../server/tests/handoff.rs) also reject incompatible candidates,
check cached identity material, and hold an in-flight POST while a new
connection completes a separate request. Test the specific deployment pair
before production. Keep the old service definition for restart-based rollback.

For timing checks use a fully awake host, normal guest clocks and a VM with
only loopback networking. Sample host wall and monotonic clocks independently
of the guest, for example every 50 ms. Record gaps over 250 ms and compare
them with host power events. Keep failed runs in the record. Repeat an
interrupted run in a fresh VM. A sleeping host can consume the entire
five-second allowance without giving either process a chance to run.

To see successful test output, add `--show-output` to the test executable's
arguments. Each `HTTP3_OVERLAP_CONFIRMED` line follows both response bodies,
the exact GOAWAY boundary, retirement of the original PID, a request on the
successor connection and the ACME writer check. A separate test holds a POST
open at its origin. `HTTP3_HELD_POST_CLOSED` records the successor's response
time and the old socket's EOF relative to the new `WORKER_ACTIVE` event. The
test checks that the response finishes first and that no second copy of the
POST arrives. These intervals include guest scheduling and log delivery.

## Readiness and certificate ownership

A private socket pair carries the listener's device/inode and KDL digest, then
activation and drain acknowledgments. The candidate opens all publications and
starts the worker threads before waiting for permission to accept. The parent
requires a matching listener and revision. It waits for the candidate's
accept loop before draining the previous worker. These are local readiness
signals. They cannot establish external reachability or application health.

For TLS the incumbent holds the exclusive ACME locks. A replacement first
opens existing bound stores read-only. Missing accounts or currently unusable
certificates reject preparation. Once the old worker leaves, the new renewal
threads must acquire every lock, recheck account keys and reload the latest
persisted certificates. Failure to claim ownership within 30 seconds stops the
new service. Avoid upgrades during issuance or active validation challenges.
No CA traffic is needed to test this flow with locally generated certificates.

[Extracted decisions](../proofs/OperationProofs.lean) require all readiness
conditions before the supervisor authorizes retirement. The kernel's descriptor
semantics, process scheduling, IPC delivery, installation trust and application
behavior remain assumptions. See the [process tests](../server/tests/handoff.rs) and [cross-version Linux validation record](worker-upgrade-validation.json).
