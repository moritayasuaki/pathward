import RetryRustProofs

open Aeneas Aeneas.Std RustM pathward
namespace Http3Proofs

/-- No alternate destination can be supplied by an origin or a request. -/
theorem announce_exact (tls enabled : Bool) (listener port : U16) :
    response.http3_advertisement tls listener enabled = ok (.Announce port) ↔
      tls = true ∧ listener ≠ 0#u16 ∧ enabled = true ∧ listener = port := by
  cases tls <;> cases enabled <;> by_cases h : listener = 0#u16 <;>
    simp [response.http3_advertisement, h]

theorem clear_exact (tls enabled : Bool) (listener : U16) :
    response.http3_advertisement tls listener enabled = ok .Clear ↔
      tls = true ∧ listener ≠ 0#u16 ∧ enabled = false := by
  cases tls <;> cases enabled <;> by_cases h : listener = 0#u16 <;>
    simp [response.http3_advertisement, h]

theorem plaintext_omits (enabled : Bool) (port : U16) :
    response.http3_advertisement false port enabled = ok .Omit := by rfl

theorem no_listener_omits (tls enabled : Bool) :
    response.http3_advertisement tls 0#u16 enabled = ok .Omit := by
  cases tls <;> rfl

/-- A validated but retryable Initial still does not reach ordinary limits. -/
theorem admission_gate_exact (validated retryable : Bool) :
    release.retry_gate validated retryable = ok .CheckLimits ↔
      validated = true ∧ retryable = false := by
  constructor
  · intro h
    cases validated <;> cases retryable <;> first | exact ⟨rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl⟩
    rfl

/-- Model a site lookup in the immutable snapshot selected by the real
    generation check. The adapter supplies the two maps and the checked site. -/
def afterReload (c e : U64) (prepared identity isolated draining : Bool)
    (old next : Nat → Bool) (site : Nat) (tls : Bool) (port : U16) :
    RustM response.Http3Advertisement := do
  let g ← runtime.commit_generation c e prepared identity isolated draining
  response.http3_advertisement tls port (if g = c then old site else next site)

theorem reload_selects_exact_policy (c e : U64) (p i s d : Bool)
    (old next : Nat → Bool) (site : Nat) (tls : Bool) (port : U16) :
    afterReload c e p i s d old next site tls port =
      response.http3_advertisement tls port
        (if RuntimeProofs.commitPolicy c e p i s d then next site else old site) := by
  by_cases h : RuntimeProofs.commitPolicy c e p i s d
  · obtain ⟨g, hg, hv⟩ := RuntimeProofs.commit_contract c e p i s d
    rw [if_pos h] at hv
    have changed : g ≠ c := by
      intro he
      rw [he] at hv
      omega
    rw [if_pos h]
    simp [afterReload, hg, changed]
  · simp [afterReload, RuntimeProofs.failed_retains c e p i s d h, h]

theorem unrelated_site_unchanged (c e : U64) (p i s d : Bool)
    (old next : Nat → Bool) (site : Nat) (tls : Bool) (port : U16)
    (same : next site = old site) :
    afterReload c e p i s d old next site tls port =
      response.http3_advertisement tls port (old site) := by
  rw [reload_selects_exact_policy, same]
  split <;> rfl

theorem confirmation_exact (done confirmed timeout failed : Bool) :
    release.quic_handshake_outcome done confirmed timeout failed = ok .Confirmed ↔
      done = false ∧ confirmed = true := by
  constructor
  · intro h
    cases done <;> cases confirmed <;> cases timeout <;> cases failed <;>
      first | exact ⟨rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl⟩
    rfl

theorem timeout_exact (done confirmed timeout failed : Bool) :
    release.quic_handshake_outcome done confirmed timeout failed = ok .Timeout ↔
      done = false ∧ confirmed = false ∧ timeout = true := by
  constructor
  · intro h
    cases done <;> cases confirmed <;> cases timeout <;> cases failed <;>
      first | exact ⟨rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl⟩
    rfl

theorem recorded_stays_recorded (confirmed timeout failed : Bool) :
    release.quic_handshake_outcome true confirmed timeout failed = ok .AlreadyRecorded := by rfl

/-- One record per guard. The final drop is implicit even for an unpolled future. -/
inductive Event where
  | confirmed | timeout | failed

def finish (recorded : Bool) : Event → RustM release.QuicHandshakeOutcome
  | .confirmed => release.quic_handshake_outcome recorded true false false
  | .timeout => release.quic_handshake_outcome recorded false true true
  | .failed => release.quic_handshake_outcome recorded false false true

def records : Bool → List Event → RustM (List release.QuicHandshakeOutcome)
  | recorded, [] => do
      let out ← release.quic_handshake_outcome recorded false false false
      match out with
      | .AlreadyRecorded => ok []
      | other => ok [other]
  | recorded, event :: rest => do
      let out ← finish recorded event
      let tail ← records true rest
      match out with
      | .AlreadyRecorded => ok tail
      | other => ok (other :: tail)

theorem recorded_suffix_silent (events : List Event) :
    records true events = ok [] := by
  induction events with
  | nil => rfl
  | cons e es ih =>
    rw [records, ih]
    cases e <;> rfl

def firstOutcome : List Event → release.QuicHandshakeOutcome
  | [] => .Abandoned
  | .confirmed :: _ => .Confirmed
  | .timeout :: _ => .Timeout
  | .failed :: _ => .Failed

theorem exactly_one_outcome (events : List Event) :
    records false events = ok [firstOutcome events] := by
  cases events with
  | nil => rfl
  | cons e es =>
    rw [records, recorded_suffix_silent]
    cases e <;> rfl

end Http3Proofs
