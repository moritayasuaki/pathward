# What the P2 proofs cover

The [proof registry](../proofs/registry.json) records the statement, location,
scope and axiom dependencies of each theorem. The [roadmap](../proofs/roadmap.json)
tracks the remaining implementation assumptions. The results below are
safety properties. They hold at finite prefixes, including when a request
stalls or the process does not finish a transition.

## QUIC before address validation

Consider two UDP ports on one IP. The first receives a 1,200-byte datagram.
The checker allows up to 3,600 bytes of attempts back to that port. The
other port still has zero credit. A failed attempt stays charged. The
checker rejects an excess immediately, even if the next receive would
restore the balance.

[AmplificationProofs](../proofs/AmplificationProofs.lean) checks a single
endpoint's ordered buffers. The key is the IP, port and unvalidated epoch.
Reusing a retired path requires a new epoch. Each row records one direction,
a total UDP payload length and the length of every datagram in that buffer.
Coalesced QUIC packets count once as a UDP payload. A segmented transmit or
receive may have a short last datagram.

- `check_exact` equates global acceptance with correct row shapes and
  acceptance of the expanded log for every key.
- `every_datagram_prefix` bounds attempts even partway through a batch.
  `no_credit_transfer` rules out spending another key's credit.
- `submitted_prefix_bounded` carries the bound to a socket that may omit
  individual attempted segments. It assumes the socket submits each at most
  once and preserves order. It says nothing about duplication in transit.

The [trace check](../scripts/check_retry_traces.mjs) runs two loopback
fixtures. One records interleaved challenges on four ports. The other moves
a client to a new port during Retry and records Quinn's error response.
The tests keep both endpoints unvalidated throughout. They label ports
without recording real addresses. Synthetic boundary cases cover segmentation,
inconsistent lengths and fresh epochs even on hosts without UDP offload.
The [observer](../server/src/http3_retry_tests.rs) is test-only. Completeness,
eligible receive classification, epoch changes and the production transport
remain trust boundaries. Strict Retry validation still requires both IP and port.

## Memory and concurrency across reloads

[ResourceProofs](../proofs/ResourceProofs.lean) uses separate ledgers for
independently synchronized resources. One ledger contains all generations
of a serving worker. The acquisition steps require successful decisions from
the extracted Rust gates. The counter always equals the sum of the live
reservations. A shrink returns exactly the difference. A cancelled file job
can retain credit until the last owner releases it.

| Resource | One worker | One peer in that worker | Two workers during replacement |
| --- | ---: | ---: | ---: |
| Ordinary admission, standard | 12 | 6 | 24 |
| Ordinary admission, shared NAT | 256 | 192 | 512 |
| Long-lived relays | 16 | 8 | 32 |
| Multiplexed admission waiters | 64 | No extra peer gate | 128 |
| Charged delivery storage | 256 MiB | 192 MiB | 512 MiB |

Ordinary permits include connections and multiplexed work. These rows can
overlap on the same request. A peer uses the admission key, including IPv4
mapping and IPv6 prefix normalization. The two-worker column assumes the
same startup profile and two independent ledgers. Reloading one worker
does not double its allowance.

`charged_memory_one_worker` and `charged_memory_during_handoff` cover
the modeled parts of a reservation. These include prepared heads and bodies,
two bounded copies of an upstream body during assembly, and file blocks
plus a transfer chunk. Each reservation contributes at most once. A full
file window charges 144 KiB for two 64 KiB blocks and a 16 KiB chunk,
in addition to the head. Stacks, allocator overhead, caches, transport
buffers, other protocol copies and the kernel are outside this calculation.
**These numbers cannot be used as a process RSS limit.**

The [component test](../server/src/resource_tests.rs) holds actual permits
through a configuration reload. It exercises the server's service, relay and
waiting quotas, and separately supplies the same admission and delivery
objects used by a serving loop. A barrier makes the cancellation occur
after work starts. It reserves byte counts without allocating hundreds of
MiB. Real ownership, final drops, normalized keys and serialized counter
updates still need a faithful adapter.

## Worker overlap and lost replies

[ReplacementProofs](../proofs/ReplacementProofs.lean) models reload,
candidate staging, replacement, rejection, rollback to older executable
code, and drain. A process incarnation has a fresh identifier even if the
binary is reused. A request keeps its original owner, method, host, target
and policy revision. Its spent flag remains part of the proof history after
the request ends. The server does not keep an unbounded request archive.

- `revision_change_requires_reload` excludes a hidden policy change during
  a binary replacement. `overlap_pins_incumbent_policy` covers the interval
  when a candidate can accept before the supervisor receives its acknowledgment.
- `grant_from_pinned_publication` requires an allowed route and an explicit
  publication under the pinned root, with the matching host and method.
  `denied_stays_closed` excludes file grants and proxy dispatch for a denied
  request. New requests use the newly committed policy. An existing request
  may finish under the previous policy.
- `at_most_one_submission` and `no_replay_after_write` bound first dispatches
  per original request. A pool may wait before any bytes are accepted.
  An ambiguous first-write error spends the permission. Fixed backends use
  the extracted `begin_dispatch` rule. A managed connection consumes its
  permission before checkout or connect, so failed attempts can be charged
  even when no application bytes reach the origin. Partial writes continue
  on the same socket.
- `dispatch_before_rejection` constructs a history in which a candidate
  sends a request and then fails acknowledgment. Rejection does not establish
  that the upstream saw nothing. `rejected_request_isolated` preserves that
  request's original owner and spent flag.

The [Linux process test](../server/tests/handoff.rs) holds a POST after its
body arrives at the origin. It reloads a narrower policy, rejects a candidate
with the stale policy, replaces the worker, and closes the origin's response
direction without a reply. It checks both the original socket and the accept
queue for another request. The test also checks the explicit file mapping
and denied POST before and after replacement.

These results assume unique request ownership, an immutable publication and
consistent interpretation of each revision by trusted binaries. They exclude
client retries, independent discovery probes and application transaction
semantics. The candidate inherits the TCP listener and, for HTTP/3, a
private datagram socket. The public UDP socket stays with the supervisor.

## Managed listeners and control requests

[ManagedProofs](../proofs/ManagedProofs.lean) models one supervisor lifetime.
It distinguishes worker lifetimes from the publication generation used by
the control socket. The older [replacement model](../proofs/ReplacementProofs.lean)
uses a worker-local generation starting at one to reason about request
ownership. Its reset rule does not describe managed publication.

- `bundle_exact` checks the extracted Rust predicate for the primary,
  redirect, monitor and control roles. A disabled role must match on both
  sides. `approved_exact` combines this predicate with route publication.
  A candidate must report the same revision and nonzero generation, pass
  compatibility checks and acknowledge that it is accepting.
- `switch_preserves_publication` and `history_ordered` cover arbitrary
  interleavings of serialized commands, reloads, worker changes and retirements.
  A binary switch preserves both fields. A revision change requires a higher
  generation. `stale_after_change` shows that even a return to the original
  revision after a binary rollback cannot make an old generation current.
- `dispatch_exact` checks the extracted control gate. The model sends each
  accepted connection to the installed active worker only. A standby or
  retiring worker cannot receive it. During replacement or shutdown the gate
  stays closed. A control step leaves routing unchanged and consumes its
  connection ordinal even on failure. `no_redispatch` shows every later
  dispatch uses a higher ordinal. The ordinal is a proof device. A client
  reconnecting creates a separate request.

These results assume the supervisor serializes the decisions, compares
the correct socket identities and passes each accepted descriptor at most
once. They trust status reports from reviewed workers, the IPC channel and
the operating system. The model excludes restart of the supervisor and
does not prove that a command completed when its response was lost.

## Retaining older publications

[PublicationProofs](../proofs/PublicationProofs.lean) checks the extracted
`retention_allowed` subtraction against addition on unbounded natural
numbers. Every prefix of a reserved batch fits. At 1,024 entries only
reuse without additions passes that count check. An excessive inventory
fails even for a zero-size batch. Storage and other limits apply independently.
The proof assumes accurate counts under the writer lock, including correct
metadata exemptions, cache hits and a bound on actual additions. It does
not prove directory enumeration or crash recovery of partial files.

## HTTP/3 ownership across versions

[HandoffProofs](../proofs/HandoffProofs.lean) separates routing, address
validation and stream retirement. The model uses the extracted Rust
`drain_incumbent`, `retry_gate`, `retirement_close` and `multiplex_slot`
decisions. The packet parser, supervisor and wire protocol are tested adapters.

- `publish_exact` requires protocol compatibility and activation on the same
  listener and revision. `incompatible_keeps_routes` preserves the incumbent.
  `routed_owner` and `ambiguous_drop` constrain the destination to one live
  worker. A new Initial with no match is routed to the active worker.
  `no_reassignment` for established traffic assumes no different generation
  verifies this ID. That assumption is stronger than probabilistic MAC security.
- `no_validation_transfer` and `retired_retry_denied` require a valid returned
  Retry for the issuing worker and exact source IP and port. Trust includes
  kernel address metadata, preservation by the private channel and Quinn's
  token validation. A routing tag never supplies this evidence.
- `queued_reply_expires` models the live-owner check before a queued send.
  `draining_slots` prevents new work and early retirement with active work
  before the stop deadline. The five-second limit does not guarantee delivery.
  `goaway_exact` assumes in-order bidirectional stream acceptance and the
  100-request ceiling. Both shutdown paths have tests for stream 0 and
  GOAWAY ID 4, following [RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2).

The [handoff guide](worker-handoff.md) describes compatible builds and the
planned restart for older releases. These proofs assume trusted workers,
fresh process keys, correct serialization, IPC and atomic lock snapshots.
They do not establish availability, application completion, or client behavior.

## Rechecking

After the existing setup, run `make proof-check` to re-extract the Rust
rules and check Lean, the inventory and the loopback traces. Run
`make server-check` on Linux for the process and component tests and
`make dependency-audit` for the pinned dependency graphs. To replay observed
rows from a successful isolated guest run, use
`node scripts/check_retry_traces.mjs --log /path/to/verification.log` after
building `AmplificationProofs`. The guest log must contain the two trace lines
and the success marker. See the [P2 test record](p2-validation.json) and
[worker upgrade run](worker-upgrade-validation.json). The
[host-clock repetitions](worker-wall-clock-validation.json) exercise
the five-second stop decision with a live, unfinished POST. Actual elapsed
time between a log event and an origin observing EOF depends on scheduling.
The proofs do not bound that interval.
