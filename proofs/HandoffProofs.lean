import Http3Proofs
import OperationProofs

open Aeneas Aeneas.Std RustM pathward
namespace HandoffProofs

/- A generation denotes one worker lifetime, including a fresh lifetime when
   restoring an older executable. It is neither a PID nor a field on the wire.
   A successful switch exposes ONE routing snapshot to each datagram. -/
structure Routes where
  active : Nat
  retiring : Option Nat

structure Report where
  compatible : Bool
  sameListener : Bool
  sameRevision : Bool
  ready : Bool
  accepting : Bool
  stopping : Bool

def publish (r : Routes) (candidate : Nat) (a : Report) : Option Routes :=
  if r.retiring = none ∧ candidate ≠ r.active ∧ a.compatible = true then
    match release.drain_incumbent a.sameListener a.sameRevision a.ready a.accepting a.stopping with
    | .ok b => if b then some ⟨candidate, some r.active⟩ else none
    | .fail _ | .div => none
  else none

theorem publish_exact (r : Routes) (candidate : Nat) (a : Report) (next : Routes) :
    publish r candidate a = some next ↔
      r.retiring = none ∧ candidate ≠ r.active ∧ a.compatible = true ∧
      a.sameListener = true ∧ a.sameRevision = true ∧ a.ready = true ∧
      a.accepting = true ∧ a.stopping = false ∧ next = ⟨candidate, some r.active⟩ := by
  constructor
  · unfold publish
    split
    · rename_i checked
      split
      · rename_i b h
        cases b with
        | false => intro out; cases out
        | true =>
          obtain ⟨l, v, rd, ac, s⟩ := (OperationProofs.drain_exact ..).mp h
          intro out
          exact ⟨checked.1, checked.2.1, checked.2.2, l, v, rd, ac, s, (Option.some.inj out).symm⟩
      · intro out; cases out
      · intro out; cases out
    · intro out; cases out
  · rintro ⟨clear, fresh, good, l, v, rd, ac, s, rfl⟩
    rw [publish, if_pos ⟨clear, fresh, good⟩,
      (OperationProofs.drain_exact ..).mpr ⟨l, v, rd, ac, s⟩]
    rfl

/-- No publication means retain the complete routing snapshot. -/
theorem incompatible_keeps_routes (r : Routes) (candidate : Nat) (a : Report)
    (oldProtocol : a.compatible = false) :
    (publish r candidate a).getD r = r := by
  have bad : ¬ (r.retiring = none ∧ candidate ≠ r.active ∧ a.compatible = true) := by
    intro h
    cases oldProtocol.symm.trans h.2.2
  rw [publish, if_neg bad]
  rfl

/- 'matches' reports the result of verifying this packet's DCID with one
   worker's CID key. Parsing the header, verifying the MAC and obtaining the
   source address are adapter duties. No uniqueness property is assumed. -/
structure Packet where
  initial : Bool
  matchesKey : Nat → Bool
  peer : RetryProofs.Path

def current (active : Nat) (p : Packet) : Option Nat :=
  if p.matchesKey active || p.initial then some active else none

def route (r : Routes) (p : Packet) : Option Nat :=
  match r.retiring with
  | none => current r.active p
  | some old =>
      if p.matchesKey old then
        if p.matchesKey r.active then none else some old
      else current r.active p

theorem ambiguous_drop (active old : Nat) (p : Packet)
    (oldKey : p.matchesKey old = true) (activeKey : p.matchesKey active = true) :
    route ⟨active, some old⟩ p = none := by
  unfold route
  dsimp only
  rw [if_pos oldKey, if_pos activeKey]

theorem unmatched_exact (r : Routes) (p : Packet) (active : p.matchesKey r.active = false)
    (retiring : ∀ old, r.retiring = some old → p.matchesKey old = false) :
    route r p = if p.initial then some r.active else none := by
  unfold route
  cases h : r.retiring with
  | none => rw [current, active, Bool.false_or]
  | some old =>
    dsimp only
    rw [if_neg (Bool.eq_false_iff.mp (retiring old h)), current, active, Bool.false_or]

/-- A single dispatch has at most one destination. Any packet other than a
    fresh Initial must authenticate its destination under a live CID key. -/
theorem routed_owner (r : Routes) (p : Packet) (owner : Nat) (sent : route r p = some owner) :
    (owner = r.active ∨ r.retiring = some owner) ∧
      (p.matchesKey owner = true ∨ p.initial = true ∧ owner = r.active) := by
  have active : current r.active p = some owner →
      owner = r.active ∧ (p.matchesKey owner = true ∨ p.initial = true ∧ owner = r.active) := by
    unfold current
    split
    · rename_i yes
      intro out
      cases Option.some.inj out
      cases k : p.matchesKey r.active with
      | true => exact ⟨rfl, .inl rfl⟩
      | false =>
        rw [k, Bool.false_or] at yes
        exact ⟨rfl, .inr ⟨yes, rfl⟩⟩
    · intro out; cases out
  unfold route at sent
  split at sent
  · exact ⟨.inl (active sent).1, (active sent).2⟩
  · rename_i old retired
    split at sent
    · rename_i matchesOld
      split at sent
      · cases sent
      · cases Option.some.inj sent
        exact ⟨.inr retired, .inl matchesOld⟩
    · exact ⟨.inl (active sent).1, (active sent).2⟩

/-- Without assuming cryptographic uniqueness, redirecting an established
    packet to a different worker would require a match under that worker's key. -/
theorem no_reassignment (r : Routes) (p : Packet) (issuer owner : Nat)
    (established : p.initial = false)
    (exclusive : ∀ w, p.matchesKey w = true → w = issuer)
    (sent : route r p = some owner) : owner = issuer := by
  rcases (routed_owner r p owner sent).2 with h | h
  · exact exclusive owner h
  · cases established.symm.trans h.1

theorem switch_preserves_owner (r next : Routes) (candidate : Nat) (a : Report)
    (switched : publish r candidate a = some next)
    (p : Packet) (oldKey : p.matchesKey r.active = true)
    (newKey : p.matchesKey candidate = false) : route next p = some r.active := by
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := (publish_exact ..).mp switched
  unfold route
  dsimp only
  rw [if_pos oldKey, if_neg (Bool.eq_false_iff.mp newKey)]

theorem switch_routes_fresh_initial (r next : Routes) (candidate : Nat) (a : Report)
    (switched : publish r candidate a = some next)
    (p : Packet) (initial : p.initial = true) (oldKey : p.matchesKey r.active = false) :
    route next p = some candidate := by
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := (publish_exact ..).mp switched
  unfold route
  dsimp only
  rw [if_neg (Bool.eq_false_iff.mp oldKey), current, initial, Bool.or_true]
  rfl

/- A healthy drain keeps the retiring worker addressable until exit or the
   parent's deadline. The timer models checks, not a scheduling guarantee. -/
def pollDrain (r : Routes) (healthy : Bool) (now deadline : Nat) : Routes :=
  if healthy = true ∧ now < deadline then r else {r with retiring := none}

theorem during_drain (r : Routes) (p : Packet) (now deadline : Nat)
    (before : now < deadline) :
    route (pollDrain r true now deadline) p = route r p := by
  rw [pollDrain, if_pos ⟨rfl, before⟩]

theorem expired_drain_drops_old (r : Routes) (p : Packet) (now deadline : Nat)
    (healthy : Bool) (expired : deadline ≤ now)
    (established : p.initial = false) (notCurrent : p.matchesKey r.active = false) :
    route (pollDrain r healthy now deadline) p = none := by
  rw [pollDrain, if_neg (fun h => (Nat.not_lt_of_le expired) h.2)]
  unfold route
  dsimp only
  rw [current, notCurrent, established]
  rfl

/-- Even a queued reply from a lane captured by an earlier poll must pass
    the current table's identity test immediately before a UDP send. -/
def maySend (r : Routes) (queued : Nat) : Bool :=
  decide (r.active = queued ∨ r.retiring = some queued)

theorem queued_reply_expires (r : Routes) (old now deadline : Nat) (healthy : Bool)
    (different : r.active ≠ old) (retained : r.retiring = some old)
    (expired : deadline ≤ now) :
    maySend r old = true ∧ maySend (pollDrain r healthy now deadline) old = false := by
  constructor
  · exact decide_eq_true (.inr retained)
  · rw [pollDrain, if_neg (fun h => (Nat.not_lt_of_le expired) h.2)]
    apply decide_eq_false
    intro h
    cases h with
    | inl same => exact different same
    | inr absent => cases absent

/- Model the two flags presented to the extracted gate. An IP-bound token
   can set the first flag only. A returned Retry must authenticate under the
   selected worker's token key for the original IP and UDP port. Whether
   Quinn supplies these flags faithfully remains a transport assumption.
   These checks concern new connections, not migration of existing ones. -/
inductive Evidence where
  | retryable (validated : Bool)
  | returned (issuer : Nat) (original : RetryProofs.Path) (authentic : Bool)

def flags (owner : Nat) (source : RetryProofs.Path) : Evidence → Bool × Bool
  | .retryable v => (v, true)
  | .returned issuer original valid =>
      (if issuer = owner ∧ original = source then valid else false, false)

def check (r : Routes) (p : Packet) (e : Evidence) (owner : Nat) (draining : Bool) : Prop :=
  route r p = some owner ∧ p.initial = true ∧ draining = false ∧
    release.retry_gate (flags owner p.peer e).1 (flags owner p.peer e).2 = ok .CheckLimits

theorem limits_require_returned_retry (r : Routes) (p : Packet) (e : Evidence)
    (owner : Nat) (draining : Bool) :
    check r p e owner draining ↔
      route r p = some owner ∧ p.initial = true ∧ draining = false ∧
      e = .returned owner p.peer true := by
  constructor
  · rintro ⟨sent, i, d, gate⟩
    obtain ⟨v, m⟩ := (Http3Proofs.admission_gate_exact ..).mp gate
    refine ⟨sent, i, d, ?_⟩
    cases e with
    | retryable => cases m
    | returned issuer original valid =>
      dsimp only [flags] at v
      split at v
      · rename_i same
        obtain ⟨rfl, rfl⟩ := same
        cases v
        rfl
      · cases v
  · rintro ⟨sent, i, d, rfl⟩
    refine ⟨sent, i, d, (Http3Proofs.admission_gate_exact ..).mpr ⟨?_, rfl⟩⟩
    dsimp only [flags]
    rw [if_pos ⟨rfl, rfl⟩]

theorem no_validation_transfer (r : Routes) (p : Packet) (owner issuer : Nat)
    (original : RetryProofs.Path) (valid draining : Bool)
    (changed : issuer ≠ owner ∨ original.1 ≠ p.peer.1 ∨ original.2 ≠ p.peer.2) :
    ¬ check r p (.returned issuer original valid) owner draining := by
  intro h
  obtain ⟨_, _, _, same⟩ := (limits_require_returned_retry ..).mp h
  cases same
  rcases changed with h | h | h <;> exact h rfl

/-- A retired worker's Retry may be carried by an Initial that falls back to
    a new owner. The routing fallback cannot transfer its validation. -/
theorem retired_retry_denied (active issuer : Nat) (original : RetryProofs.Path)
    (p : Packet) (owner : Nat) (valid draining : Bool) (gone : issuer ≠ active) :
    ¬ check ⟨active, none⟩ p (.returned issuer original valid) owner draining := by
  intro h
  rcases (routed_owner _ _ _ h.1).1 with same | absent
  · exact no_validation_transfer _ _ _ _ _ _ _ (.inl (fun eq => gone (eq.trans same))) h
  · cases absent

/-- Retirement retains ongoing exchanges during the five-second grace but
    grants no new stream slot. This is a pair of extracted Rust decisions.
    Transport failure and separate request deadlines can still end a task. -/
theorem draining_slots (quiet retired active stopped seen age : U64)
    (ongoing : active ≠ 0#u64) (before : stopped < 5000#u64) :
    delivery.retirement_close true quiet retired active false true stopped = ok false ∧
    delivery.multiplex_slot active seen age true = ok false := by
  refine ⟨?_, rfl⟩
  unfold delivery.retirement_close
  have time : ¬ (stopped ≥ 5000#u64) := fun h => Nat.not_le_of_gt before h
  rw [if_pos rfl, if_neg time, if_pos rfl, if_neg ongoing]
  split <;> first | rfl | (split <;> rfl)

/- Model h3.shutdown(1) for client bidirectional streams. Quinn reports them
   in index order. In the absence of any accepted stream the first request ID
   is zero. Otherwise h3 adds one to the last index, saturating at 2^60 - 1.
   Both local and peer shutdown use this offset. -/
def goaway : Nat → Nat
  | 0 => 0
  | last + 1 => 4 * min (last + 1) (1152921504606846975)

theorem goaway_exact (seen index : Nat) (bounded : seen ≤ 100) :
    4 * index < goaway seen ↔ index < seen := by
  have boundary : goaway seen = 4 * seen := by
    cases seen with
    | zero => rfl
    | succ last =>
      rw [goaway, Nat.min_eq_left (Nat.le_trans bounded (by decide : 100 ≤ 1152921504606846975))]
  rw [boundary]
  constructor
  · intro h
    exact Nat.lt_of_not_ge (fun le => Nat.not_le_of_gt h (Nat.mul_le_mul_left 4 le))
  · exact fun lt => Nat.mul_lt_mul_of_pos_left lt (by decide)

end HandoffProofs
