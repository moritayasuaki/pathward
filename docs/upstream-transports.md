# Fixed HTTPS backends and HTTP/1.1 connection reuse

This configuration forwards only the `/api` subtree. Replace the example address
and hostname with those of the intended application.

```kdl
site "app.example" {
    tls "auto"
    proxy-path "/api"
    reverse-proxy-https "origin.example" "192.0.2.45:8443"
    proxy-keepalive "on"
    proxy-timeout "connect" "2s"
}
```

Both directives are optional. `reverse-proxy` keeps its loopback-only HTTP
policy. Either type of fixed backend can opt into reuse. Omitting
`proxy-keepalive` or setting it to `"off"` preserves one socket per exchange.
Use these options for finite exchanges with a single upstream. They exclude
route overrides, resource discovery, health-checked pools, WebSocket and SSE.
Existing deny, static publication and `proxy-path` selection rules still apply.
Omitting `proxy-path` delegates all otherwise eligible paths to the application.

## Trust and addresses

The administrator specifies both the dial address and the TLS identity.
The first argument is a lowercase DNS name with a dotted suffix. It cannot
match a configured frontend hostname. The second argument is one canonical
numeric socket address, including a nonzero port. Private IPv4 and unique-local
IPv6 destinations are allowed. No resolver, request header or redirect can
supply a new destination. A change of address requires a configuration reload.

PathWard uses the configured name for SNI and certificate verification. The
HTTPS Host field uses that name plus the port when it differs from 443.
X-Forwarded-Host retains the validated frontend authority. A certificate must
chain to a root in the existing WebPKI root set. There is no configurable
verification bypass or fallback to plaintext. The connection deadline includes
TCP and TLS. The upstream speaks HTTP/1.1. Private trust roots, client
certificates, DNS discovery and upstream HTTP/2 are outside this implementation.

The application receives regular request headers, including credentials, and
the original request target and body. Review the upstream's ownership before
granting it a route. HTTPS authenticates the application but cannot confirm its
authorization policies or correct response framing.

## Reuse and retirement

Each site in each snapshot owns an idle list of at most four sockets, capped
by the site's connection limit. There is one in-flight exchange per socket.
Each checkout enforces a five-second idle limit, a 60-second connection age
and a maximum of 32 exchanges. The existing health loop also removes expired
idle sockets. No capacity is transferred between sites or generations.

Requests carrying Authorization or Cookie and HEAD requests use fresh sockets
and close them after the exchange. A socket can return to the idle list only
after a successful, length-delimited HTTP/1.1 response. Bodyless, chunked and
close-delimited responses, closing or unknown connection tokens, Set-Cookie
and authentication challenges disqualify it. The transport checks for pending
plaintext, partial TLS records, queued TCP bytes, closure and I/O errors before
storage and again before checkout. A peer can still close or send unsolicited
data after the last check. Enable reuse only for a trusted, compliant backend
that does not associate client identity with the connection.

A failed exchange never triggers an automatic replay, even on a stale socket.
The origin may have processed a write before its reply was lost. Reload and
shutdown retire managed upstreams under the same lock used for their first
nonblocking application write. Pending writes that lose the race fail closed.
An exchange that already started can finish, but cannot repopulate the retired
idle list. A reply arriving during shutdown still requires its full response
credit within the existing deadline and the worker drain window. Connect,
timeout and framing errors use the ordinary proxy error
responses. See [proxy limits and trust](reverse-proxy.md).

## Verification

The [reuse predicate](../src/proxy.rs) is part of the extracted Rust core.
Rustls, WebPKI, configuration parsing, clock sampling, I/O, mutex ownership
and the association of a socket with a site remain adapter assumptions.
The [TLS tests](../server/src/upstream_transport_tests.rs) install a local
test root only in the fixture. They verify identity and Host handling, two
exchanges on one TLS connection, certificate refusal, and idle checkout.
[Socket tests](../server/src/proxy_tests.rs) cover opt-in behavior, credential
exclusions, reload, a delayed POST reply during drain and a lost POST reply.
No external application is required.
