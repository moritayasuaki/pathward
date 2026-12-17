# ACME renewal and retry policy

Each certificate group runs one worker. It starts renewal during the last third
of the certificate lifetime. The last valid certificate remains active while a
new order is pending or a renewal fails. Activation still requires an exact
name set, a matching key, current validity and durable storage. A missing or
expired certificate cannot authorize a normal handshake.

## When a CA asks us to wait

The worker reads a single `Retry-After` field of up to 128 bytes. It accepts
unsigned decimal seconds and HTTP dates. Date delays are rounded up once using
the wall clock, then timers use the monotonic clock. Missing, duplicate, stale
or malformed hints leave the local delay in effect.

| Activity | Local wait | Effect of a CA hint |
| --- | --- | --- |
| Pending authorization | At least 1 second | Use the longer delay, including the associated challenge response |
| Pending or processing order | At least 2 seconds | Use the longer delay before requesting order status |
| Failed renewal | 60 seconds, then double to a 3,600-second limit | Use the longer delay up to 86,400 seconds |

A very large numeric value is treated as a long deferral. The worker abandons
an order if the next poll cannot fit within its original 10-minute budget.
It carries the hint into the next renewal delay. Each HTTPS request has its
own 30-second limit within this budget. A successful finalize response is
followed by status checks even if the CA reports `ready` a second time.
The worker never extends the challenge certificate's validity.

Success resets the local failure counter. The schedule is in memory per worker
and resets on process restart. Check the `acme_failed` event's `value` for
the retry delay in seconds and `acme_failure_detail` for the stage, reason
and HTTP status. A deferral beyond the order budget uses `poll_deferred`.
The 24-hour upper bound can shorten a longer CA hint. Operators should monitor
expiry and follow CA instructions for unusually long rate limits.

## When the CA rejects a nonce

Every signed request, including account creation, allows one immediate
re-signing under all of these conditions.

- The same trusted HTTPS origin returned HTTP 400 and one
  `application/problem+json` content type.
- The problem object has the exact type
  `urn:ietf:params:acme:error:badNonce`.
- The response includes a single nonempty, unpadded base64url
  `Replay-Nonce` different from the rejected value.
- No `Retry-After` field is present.

The second POST uses the response's nonce, the same account key and exactly the
same URL and payload. A further rejection, a response lost after writing or
an ambiguous response returns control to the renewal scheduler. Neither the
problem body nor the nonce is written to diagnostic logs. This recovery applies
only to ACME. Proxy writes do not use it.

## Verification boundary

The pure [Rust gates](../src/tls.rs) cover the conditions for re-signing and
the bounds on renewal delays. The [loopback CA tests](../vendor/rustls-acme/src/retry_tests.rs)
verify both signatures, nonce replacement, an unchanged payload, a second
rejection, an explicit deferral and a lost response over TLS. The
[Linux test](../server/src/acme_retry_tests.rs) exercises a repeated
`ready` response with a 7,200-second hint and checks the existing identity
and cache. A standby test also verifies that only the active manager can
write, and that promotion loads a newer certificate persisted during handoff.
External CA behavior, timekeeping, the HTTP/JSON parser and
cryptographic operations remain trusted.

See [ACME replay protection](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.5),
[rate limits](https://www.rfc-editor.org/rfc/rfc8555.html#section-6.6) and
[order processing](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4).
