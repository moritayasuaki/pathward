# QUIC Retry and amplification

Keep Retry for fresh HTTP/3 connections, including TLS resumption. The server
requires proof that the client can receive a packet at its current IP **and**
UDP port before opening a connection or spending regular admission credits.
Multiple requests can reuse the same confirmed connection. Moving an established
connection uses Quinn's separate migration protocol.

## What the listener does

In Quinn 0.11.12 with quinn-proto 0.11.19, a returned Retry is validated and
cannot be retried. A valid IP-only NEW_TOKEN is validated but still retryable.
PathWard disables issuing and accepting NEW_TOKEN explicitly. The
[listener](../server/src/http3.rs) also checks both flags before admission.

| Incoming | Action |
| --- | --- |
| Validated and no further Retry allowed | Apply ordinary admission, even if all challenge credits are spent |
| Retry allowed and both buckets have credit | Spend one credit in each bucket and request a Retry |
| Other | Ignore silently, including an unexpected Retry API failure |

The [challenge budget](../server/src/admission.rs) is local to the UDP listener.
It uses the configured capacity profile with independent balances.

| Profile | Listener per second | Listener burst | Source slot per second | Source slot burst |
| --- | ---: | ---: | ---: | ---: |
| Standard | 64 | 128 | 8 | 16 |
| Shared NAT | 512 | 512 | 256 | 384 |

A keyed hash maps IPv4 addresses and IPv6 /64 prefixes into 256 fixed slots.
IPv4-mapped IPv6 shares the IPv4 slot. Changing ports gives no extra credit.
Collisions share a slot, so unrelated clients can experience delays. A large
burst can also exhaust the listener budget and delay new legitimate handshakes.
Reload retains the listener's state. A restart creates full buckets.
In [supervised HTTP/3 mode](worker-handoff.md#http3-on-linux) each worker
has its own buckets and Retry keys. Replacement starts a fresh budget. The
router sends any given datagram to at most one worker. An outstanding Retry
can expire at the handoff. A client may need a fresh handshake.
The loop handles up to eight Initials or one validated candidate before
polling existing connections again.

Monitor the rates of `pathward_quic_retry_challenges_total` (Retry requests
accepted by Quinn) and `pathward_quic_retry_dropped_total` (ignored attempts).
Both omit peer identifiers. They cover only Initials that reach this gate.
Quinn handles version negotiation and invalid Retry tokens internally.
If a NAT changes the port during Retry, Quinn can return `INVALID_TOKEN`.
The limiter preserves that rejection. An application must still handle a failed
connection without automatically replaying writes.

## Handshake diagnostics

Scrape the optional loopback monitor. The following names all start with
`pathward_quic_`. Counts cover the whole listener and carry no peer, token,
hostname or connection identifiers.

| Suffix | Observation |
| --- | --- |
| `retry_challenges_total` | Quinn accepted a request to send Retry |
| `retry_dropped_total` | The Retry gate ignored an Initial |
| `invalid_token_observed_total` | Quinn reported rejection of an invalid Retry token before dispatch |
| `address_validated_total` | A validated, non-retryable peer reached normal admission |
| `admission_rejected_total` | Ordinary admission refused that peer |
| `handshakes_started_total` | A handshake obtained its admission permit |
| `handshakes_total{outcome="confirmed"}` | The server observed handshake completion with no pending close |
| `handshakes_total{outcome="timeout"}` | A timeout occurred before confirmation |
| `handshakes_total{outcome="failed"}` | Another error occurred before confirmation, including an unserved SNI |
| `handshakes_total{outcome="abandoned"}` | The future ended without another outcome, including cancellation |

A rejected packet can be retransmitted. One client connection can therefore
produce multiple observed token events. The counter also depends on a specific
quinn-proto 0.11.19 debug call site. Zero means no matching event was seen.
Recheck the port-change test on every Quinn upgrade. No observation can grant
admission. The legacy aggregate I/O counters can overlap these diagnostics.

Each started handshake records its first outcome, including an implicit final
drop. Compare totals on an idle listener after tasks have finished. Active
handshakes, non-atomic scrapes and process termination can leave a gap.
Use a fresh client trace to attribute a failure to a request. The counters
alone cannot identify a changed UDP port or distinguish a particular VPN.

[HTTP/3 proofs](../proofs/Http3Proofs.lean) check the extracted gate,
advertisement and terminal outcome decisions. The reload and event sequence
proofs model snapshot lookup and final drop. Quinn's flags, delivery of debug
events, task and lock lifetimes, atomic increments and wire serialization are
outside those proofs.

## Isolated Linux validation

On 2026-12-16, all [36 selected tests](http3-controls-validation.json) passed
as an unprivileged user in a QEMU guest with only loopback networking. A UDP
port change during Retry produced a token rejection before admission. A
separate test completed 24 fresh handshakes from one address. Reload tests
covered [per-site advertisement](modern-http.md#per-site-http3-advertisement),
including withdrawal, restoration and an invalid candidate. The guest ran
13 selected server tests and both configuration and generation suites.

## Loopback comparison

On 2026-12-13, 12 paired trials on macOS arm64 with Rust 1.99.1 each delivered 1,200 UDP
payload bytes to the server before measuring its response. The test offered
an artificial 8 KiB unidirectional stream when the transport allowed an
early server flight. It never invoked an HTTP handler. The measurements
exclude IP and UDP headers.

| Test condition | Server UDP payload bytes | What was withheld |
| --- | ---: | --- |
| PathWard gate | 108 in every trial | Retry response stayed in the relay |
| Start TLS on an unvalidated path without Retry | 3,600 in every trial | All replies stayed in the relay until a 100 ms quiet period |
| Accept a single-use IP token on a different port | 9,445–9,458 | The relay held the client's Handshake and 1-RTT packets |

The last two alternatives exist only in the test. Starting TLS without Retry
creates handshake state before reachability is established. Quinn checks for
remaining credit when starting another datagram in `Connection::poll_transmit`.
The measured 3,600 bytes do not establish a strict bound for every packet size.
A single-use token prevents a second use, but the first use can already lift
the limit on a different port. An independent test enabled acceptance of such a
token in Quinn and confirmed that PathWard still requested Retry.

[RFC 9000 §8](https://www.rfc-editor.org/rfc/rfc9000.html#section-8) sets a
three-times limit before address validation. [Section 8.1.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1.3)
allows future-connection tokens to use IP continuity. PathWard deliberately
requires the stronger port check. The large flight is a test of that local
policy and does not indicate an RFC violation or a deployed response.

The [port-change test](../server/src/http3_retry_tests.rs) reproduced
`INVALID_TOKEN` in 24 of 24 trials. Separately, 24 concurrent handshakes
sharing one IP completed under the shared NAT profile. A client returning
the last available challenge completed the handshake while a subsequent
excess Initial received zero bytes over 100 ms.
The [HTTP/3 test](../server/src/http3_early_tests.rs) checks that a TLS
ticket still requires a new challenge and that a confirmed connection can be
reused without one.

```sh
cargo +1.99.1 test --offline --locked --manifest-path server/Cargo.toml --lib http3:: -- --nocapture --test-threads=1
```

## What Lean verifies

[RetryRustProofs](../proofs/RetryRustProofs.lean) uses five decisions extracted
from [Rust](../src/release.rs). The proofs cover the initial rate, burst and
credit, the conversion from elapsed nanoseconds to whole milliseconds, the
refill and timestamp flag, the address gate, and the paired debit. Each
successful debit counts even when Quinn fails to issue the challenge.

For either capacity profile, `configured_retry_bound` proves that every
finite sequence of calls for one bucket satisfies

```text
1,000,000,000 × charged challenges
    ≤ 1,000,000,000 × burst + rate × elapsed nanoseconds
```

Time starts at listener creation. The standard source slot can spend at
most 16 challenges immediately and 20 in the first half second. A sub-ms
sample keeps the previous timestamp. A refill credits at most 60,000 ms
and the balance never exceeds the burst. The proof models either the listener
or a single slot, allowing any balance in the other bucket. A restart starts
a new interval. An admission decision depends on the validation flags
supplied by Quinn.

## Connecting the byte ledger to UDP

Run `make retry-trace-check` after the normal verification setup. This
also runs in `make proof-check`. The [loopback test](../server/src/http3_retry_tests.rs)
wraps Quinn's real UDP socket on one local endpoint. Four ports on the same
IP each send seven Initials and withhold the Retry replies. It advances the
budget clock by 500 ms after exhaustion. The test checks 20 replies and eight
drops and compares attempted payload lengths with bytes received by the relays.

The [trace check](../scripts/check_retry_traces.mjs) preserves the global
order of all 48 receives and send attempts. A separate fixture records the
Retry and INVALID_TOKEN response across a change of UDP port. Neither log
includes addresses or packet contents. Both pass through the original
per-path checker and the [batch checker](../proofs/AmplificationProofs.lean).
The second checker also covers prefixes within a segmented buffer and
failed send attempts. A 3,601-byte send after a 1,200-byte receive fails
immediately. Later credit cannot erase that failure. See the
[verification guide](verification-bounds.md#quic-before-address-validation).

The clock samples, IP normalization, slot selection, serialization of the
listener loop and completeness of socket observations remain assumptions.
The loopback check covers the recorded unvalidated paths. A general proof
covering all Quinn sends, including internal error responses, coalescing,
retransmission, validation and migration, remains open in the
[roadmap](../proofs/roadmap.json).
