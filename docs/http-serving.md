# HTTP serving and Linux file opening

This guide describes static files served by `pathward-server serve-http` over
loopback HTTP/1.1. The public [TLS/ACME mode](tls-serving.md) uses the same
publication rules and Linux file opener for HTTP/1.1, HTTP/2 and
[opt-in experimental HTTP/3](modern-http.md#connection-protocols).
Sites can also combine [proxy, static and denial rules](routing-and-limits.md).
See the
[HTTP/file audit](http-audit.md) and [remaining production work](production-readiness.md).

## Run on Linux

Linux 5.6+ with `openat2` available and an ordinary trusted procfs mounted at
`/proc` is required. There is no weaker fallback on an old kernel, a restrictive
seccomp profile, macOS, Windows, or a system without usable procfs. Linux x86-64
is exercised by CI; local macOS runs portable tests and cross-checks Linux code.

```sh
make server-setup  # Explicit Rust 1.99.1/tool dependency setup.
make server-build
server/target/release/pathward-server serve-http examples/Pathward.kdl 127.0.0.1:8080
```

The example root is `/srv/www`: create that directory and its declared files,
or change `root` in a private configuration file. No repository or live hosting
files are deployed by these commands. Test with the configured hostname:

```sh
curl -H 'Host: example.com' http://127.0.0.1:8080/
curl -I -H 'Host: example.com' http://127.0.0.1:8080/style.css
```

`serve-http` explicitly selects plaintext HTTP. The address defaults to
`127.0.0.1:8080`; literal loopback IPv4/IPv6 addresses are accepted. Port `0`
selects an ephemeral port, printed at startup. Non-loopback addresses are rejected
before the CLI binds. In this HTTP-only mode, the CLI explicitly
reports that automatic TLS is not active. Nothing is automatically exposed on
ports 80/443 or deployed to an existing host.

## HTTP behavior

- `serve-http` requires HTTP/1.1 with strict CRLF and request-line spacing.
  Static routes accept GET and HEAD. Other methods reaching the static method
  check receive 405 with `Allow: GET, HEAD`. HEAD sends no body and ignores Range.
- Exactly one Host header. Hostnames are ASCII DNS-style names, folded to
  lowercase for exact configured-host selection. An optional decimal port must
  match the loopback listener's port. In TLS mode the public authority ports
  are 443 for HTTPS and 80 for the optional plaintext redirect listener.
  Omitted ports are accepted. IP-literal IPv6
  Host values, wildcard/trailing-dot hosts, malformed ports and duplicate Host
  fields are rejected. Unknown hosts receive 421.
- The request target is origin-form only. The verified core takes the byte prefix
  before the first `?` without rewriting or percent decoding. The query may contain
  visible ASCII except `#`. Static authorization ignores the query, and configured
  301/308 redirects preserve it. The target limit is 8192 bytes including the
  query, with at most 4096 bytes for the canonical path.
- Static lookup requires an exact publication and returns 404 on a miss.
  Publishing `/guide/` grants neither `/guide` nor any children. Configure a
  redirect explicitly if both spellings should work. Only the declared relative
  target reaches the opener. There are no implicit indexes or directory listings.
- Static requests cannot carry bodies. Transfer-Encoding, Trailer, Upgrade and
  Expect are rejected. Content-Length may be absent or a single canonical `0`;
  duplicate lengths and other values are rejected. Unsupported Connection tokens
  are rejected. `Forwarded`/`X-Forwarded-*` are ignored, not trusted for routing.
- Finite HTTP/1.1 responses allow [sequential connection reuse](modern-http.md#connection-protocols)
  by default. Each exchange uses a fresh configuration snapshot and rate credit.
  `Connection: close` ends reuse. Pipelining is unsupported. Static requests
  with extra bytes already read after the head are rejected.
- Common static content types, `X-Content-Type-Options: nosniff`, Date and exact
  Content-Length are emitted. Unknown extensions use `application/octet-stream`.
  Cache policy defaults to `no-store`. Published files support
  [single byte ranges, conditional requests and weak validators](site-compatibility.md#static-representations).
  Eligible responses can use [opt-in gzip or zstd](modern-http.md#http-compression).

The parser and HTTP framing adapter are source-reviewed and tested. The Lean
proofs cover the extracted pure dispatch decisions, not the complete HTTP parser,
response serialization, socket implementation or connection scheduler.

## File-opening strategy and trust assumptions

1. Startup pins each configured absolute document root as a directory descriptor.
   `openat2` rejects symlinks in every root component. A root may itself be on a
   deliberately configured filesystem; mounts below it are not granted.
2. The relative target is revalidated, then opened with `O_PATH` and
   `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`.
   This asks the kernel to enforce containment, including resolution races, in
   one lookup. There is no canonicalize/check/open sequence or retry with weaker
   flags. Kernel errors, including uncertainty during a rename race, deny access.
3. Descriptor metadata must describe a regular file, exactly one hard link, and
   a size no greater than **1 GiB**. O_PATH does not first open a FIFO/device for
   data I/O. A symlink descriptor that Linux can return with O_PATH/NOFOLLOW also
   fails the regular-file check.
4. While retaining the pinned descriptor, the adapter reopens its inode through
   the process's trusted `/proc/self/fd/N` entry with RDONLY/CLOEXEC/NONBLOCK. It
   checks descriptor metadata again. The verified policy requires the same
   device/inode/size and the same regular-file/link-count/size constraints.
   The original attacker-controlled target path is never opened again.
5. GET reads from this descriptor, not a freshly resolved path. It transmits at
   most the admitted size; growth is not appended, and truncation closes the
   response. HEAD opens and checks the same resource but sends no file data.

All PathWard crates forbid their own unsafe code. Rustix, std and the Linux
kernel implement the descriptor operations and remain trusted. Procfs and the
mount namespace must be controlled by the service administrator; this is not a
boundary against a privileged process that can replace procfs or inspect/change
the server's descriptor table or memory.

Use service-controlled **local regular files and directories**. Confinement does
not establish file-content provenance or immutability: someone who can write an
allowed file can replace its content, and a privileged writer can change mounts.
A link count of one at the two observations is a policy check, not a proof that
an inode has never had another name or cannot be linked later. Do not grant an
untrusted uploader write access to a published tree. In-place concurrent writes
can change bytes during a response; publish immutable releases or separately
coordinate writers. The opener does not snapshot file bytes or hash their content.

The root descriptor is a capability to the directory opened at startup. Renaming
or replacing the configured root pathname does not retarget the running server;
it continues to use the original directory until successful reload or restart. File descriptors also
retain their admitted inode across later renames. Plan deployments accordingly.

## Resource bounds

| Resource | Bound |
| --- | --- |
| Request head | 16 KiB, at most 32 headers |
| Request target | 8192 bytes including query |
| File size | 1 GiB at admission |
| Ordinary handlers | 4 cooperative worker threads and a separate I/O thread |
| Admitted ordinary connections, global / per peer | 12 / 6 standard, 256 / 192 shared-NAT |
| HTTP/1.1 reuse | Up to 100 exchanges, 120-second admission window and 5-second idle timeout |
| Request-head deadline | 5 seconds for header collection; separate 5-second ready queue |
| Static response deadline | 120 seconds total; 5 seconds without output progress |
| Error response deadline | 1 second |
| Body-copy buffer | 16 KiB per active response |

The accept loop has at most one additional socket while enqueueing; the kernel
also owns its bounded listen backlog. There is no per-request thread creation. See [staged delivery](delivery.md) for
retained-response byte bounds, shutdown and TLS phase accounting.
Output progress resets the idle timeout while the total deadline stays fixed. Filesystem lookup,
metadata and read syscalls on a blocked device/FUSE/network filesystem cannot be
interrupted by these socket deadlines. Slow/untrusted storage is outside this
implementation's hard-time guarantee; use trusted local storage and an external
service supervisor. The [capacity profiles](nat-capacity.md) bound concurrency
and request rates without guaranteeing bandwidth fairness.

`Server::serve` accepts a programmatic shutdown flag. The CLI now connects
SIGTERM/SIGINT to draining and SIGHUP to atomic publication/root reload. Structured
logs and optional loopback monitoring are described in [runtime operation](runtime.md).

## Verification

`make check` tests the core, configuration and server, compares regenerated
Rust extraction with the checked-in model, and checks Lean proofs and axioms
against the [proof registry](../proofs/registry.json).
On Linux, server tests exercise real TCP serving, virtual-host isolation,
GET/HEAD/query behavior, malformed framing, limits, excess connections, symlinks,
hard links, special files, pinned roots and directory/symlink replacement races.
`python3 scripts/linux_mount_check.py` additionally runs the bind-mount regression
as root in a private mount namespace; it is intended for the disposable Linux CI
runner. `python3 scripts/http_smoke.py` tests the built release CLI.

Linux behavior is not emulated by the macOS stub: unsupported platforms return
an error. The kernel's confinement guarantees are exercised by integration tests
and source/API review, not asserted as Lean theorems about the OS.

## Production basics extension

See [production basics](production-basics.md) for response headers, configured
redirects, managed deployment preflight/activation/rollback, and the additional
global/per-peer connection and rate gates. The TLS mode can optionally bind a
public plaintext redirect-only listener; HTTP file serving stays loopback-only.
