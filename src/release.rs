//! Manifest correspondence and durable release activation decisions.
use crate::{rules::valid_target, same_path, valid_path};

/// Each flag includes the expected role and presence, even when disabled.
/// Generation zero indicates a failed state read. Never adopt it on handoff.
pub fn handoff_bundle(
    primary: bool,
    redirect: bool,
    monitor: bool,
    control: bool,
    same_revision: bool,
    expected_generation: u64,
    observed_generation: u64,
) -> bool {
    primary
        && redirect
        && monitor
        && control
        && same_revision
        && expected_generation != 0
        && observed_generation == expected_generation
}

/// The serialized supervisor sends a control command only to its active worker.
pub fn control_dispatch(installed: bool, accepting: bool, replacing: bool, stopping: bool) -> bool {
    installed && accepting && !replacing && !stopping
}

/// The incumbent is only drained after the new generation acknowledges
/// readiness on the same listener with the same published revision.
pub fn drain_incumbent(
    same_listener: bool,
    same_revision: bool,
    ready: bool,
    accepting: bool,
    stopping: bool,
) -> bool {
    same_listener && same_revision && ready && accepting && !stopping
}

/// Changing the active hostname set requires a pre-authorized certificate
/// set. Merely naming a host in a reload cannot authorize an ACME order.
pub fn activate_hosts(unchanged: bool, dynamic: bool, authorized: bool, current: bool) -> bool {
    unchanged || (dynamic && authorized && current)
}

/// The adapter supplies one entry from the explicit manifest. No discovery.
pub fn generated_rule(url: &[u8], target: &[u8], entry: &[u8], root_alias: bool) -> bool {
    if url.is_empty() {
        return false;
    }
    let (_, suffix) = url.split_at(1);
    valid_path(url)
        && valid_target(target)
        && same_path(target, entry)
        && if root_alias {
            same_path(url, b"/")
        } else {
            same_path(suffix, target)
        }
}

/// Revision bytes are lowercase SHA-256 hex computed by the trusted adapter.
pub fn commit_allowed(
    current: &[u8],
    expected: &[u8],
    prepared: bool,
    persisted: bool,
    draining: bool,
) -> bool {
    current.len() == 64 && same_path(current, expected) && prepared && persisted && !draining
}

/// Admission is evaluated under one adapter lock, with monotonic time accounting.
pub fn admission_allowed(active: u64, per_peer: u64, tokens: u64, draining: bool) -> bool {
    !draining && active < 12 && per_peer < 6 && tokens > 0
}

/// Fixed diagnostic code for the same gate: 0 allows; 1 drains; 2/3 bound
/// global/peer occupancy; 4 requires credit. No client data enters the code.
pub fn admission_rejection(active: u64, per_peer: u64, tokens: u64, draining: bool) -> u64 {
    if draining {
        1
    } else if active >= 12 {
        2
    } else if per_peer >= 6 {
        3
    } else if tokens == 0 {
        4
    } else {
        0
    }
}

/// Separate running-work quota; queued connections still count toward admission.
pub fn dispatch_allowed(running: u64, peer_running: u64, draining: bool) -> bool {
    !draining && running < 4 && peer_running < 2
}

/// Explicit startup-only capacity profile; running workers and deadlines are unchanged.
pub fn capacity_global(shared_nat: bool) -> u64 {
    if shared_nat { 256 } else { 12 }
}
pub fn capacity_peer(shared_nat: bool) -> u64 {
    if shared_nat { 192 } else { 6 }
}
pub fn capacity_queue(shared_nat: bool) -> u64 {
    if shared_nat { 252 } else { 8 }
}
pub fn capacity_rate(shared_nat: bool, peer: bool) -> u64 {
    if shared_nat {
        if peer { 256 } else { 512 }
    } else if peer {
        8
    } else {
        64
    }
}
pub fn capacity_burst(shared_nat: bool, peer: bool) -> u64 {
    if shared_nat {
        if peer { 384 } else { 512 }
    } else if peer {
        16
    } else {
        128
    }
}
pub fn capacity_rejection(
    active: u64,
    per_peer: u64,
    tokens: u64,
    draining: bool,
    shared_nat: bool,
) -> u64 {
    if draining {
        1
    } else if active >= capacity_global(shared_nat) {
        2
    } else if per_peer >= capacity_peer(shared_nat) {
        3
    } else if tokens == 0 {
        4
    } else {
        0
    }
}
/// A reload/activation must never silently replace live admission accounting.
pub fn capacity_reload_allowed(current: bool, candidate: bool) -> bool {
    current == candidate
}

/// Staging handoff gate. The adapter hashes the inspected binaries, configuration,
/// explicit content manifest and listener plan, then rechecks immediately before
/// stopping the fallback. Evidence and the OS handoff remain trusted I/O.
pub fn migration_allowed(
    current: &[u8],
    inspected: &[u8],
    candidate_ready: bool,
    parity: bool,
    rollback_ready: bool,
    isolated: bool,
) -> bool {
    current.len() == 64
        && same_path(current, inspected)
        && candidate_ready
        && parity
        && rollback_ready
        && isolated
}

/// Per-second rate, whole-token burst and initial milli-token balance.
pub fn capacity_bucket(shared_nat: bool, peer: bool) -> (u64, u64, u64) {
    let rate = capacity_rate(shared_nat, peer);
    let burst = capacity_burst(shared_nat, peer);
    (rate, burst, burst * 1000)
}

/// Whole elapsed milliseconds, bounded before narrowing to the credit type.
pub fn capacity_millis(elapsed_ns: u128) -> u64 {
    let ms = elapsed_ns / 1_000_000;
    if ms >= 60_000 { 60_000 } else { ms as u64 }
}

/// Return the updated milli-token balance and whether to advance the timestamp.
/// Keep sub-millisecond intervals until at least one whole millisecond accrues.
/// The profile bounds also keep every intermediate product and sum in u64.
pub fn capacity_refill(credit: u64, rate: u64, burst: u64, elapsed_ns: u128) -> (u64, bool) {
    if rate > 512 || burst > 512 || credit > 512_000 {
        return (0, false);
    }
    let ms = capacity_millis(elapsed_ns);
    let total = credit + ms * rate;
    let limit = burst * 1000;
    let balance = if limit <= total { limit } else { total };
    (balance, ms > 0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryGate {
    CheckLimits,
    CheckBudget,
    Ignore,
}

/// A retryable Initial may carry only IP validation. Only the returned
/// challenge may proceed directly to ordinary admission.
pub fn retry_gate(validated: bool, may_retry: bool) -> RetryGate {
    if may_retry {
        RetryGate::CheckBudget
    } else if validated {
        RetryGate::CheckLimits
    } else {
        RetryGate::Ignore
    }
}

/// Terminal observations only. A later connection error must never
/// reclassify an already recorded handshake. No outcome grants admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicHandshakeOutcome {
    AlreadyRecorded,
    Confirmed,
    Timeout,
    Failed,
    Abandoned,
}

pub fn quic_handshake_outcome(
    already_recorded: bool,
    confirmed: bool,
    timed_out: bool,
    failed: bool,
) -> QuicHandshakeOutcome {
    if already_recorded {
        QuicHandshakeOutcome::AlreadyRecorded
    } else if confirmed {
        QuicHandshakeOutcome::Confirmed
    } else if timed_out {
        QuicHandshakeOutcome::Timeout
    } else if failed {
        QuicHandshakeOutcome::Failed
    } else {
        QuicHandshakeOutcome::Abandoned
    }
}

/// Compute both balances for one challenge, or leave both untouched.
pub fn retry_take(global: u64, peer: u64) -> Option<(u64, u64)> {
    if global < 1000 || peer < 1000 {
        None
    } else {
        Some((global - 1000, peer - 1000))
    }
}
