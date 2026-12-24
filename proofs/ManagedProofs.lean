import HandoffProofs
import RuntimeProofs

open Aeneas Aeneas.Std RustM pathward HandoffProofs
namespace ManagedProofs

theorem bundle_exact (primary redirect monitor control revision : Bool) (expected seen : U64) :
    release.handoff_bundle primary redirect monitor control revision expected seen = ok true ↔
    primary = true ∧ redirect = true ∧ monitor = true ∧ control = true ∧
      revision = true ∧ expected ≠ 0#u64 ∧ seen = expected := by
  constructor
  · intro pass
    cases primary <;> cases redirect <;> cases monitor <;> cases control <;> cases revision <;>
      try cases pass
    change (if expected != 0#u64 then ok (decide (seen = expected)) else ok false) = ok true at pass
    split at pass
    next nz => exact ⟨rfl, rfl, rfl, rfl, rfl, bne_iff_ne.mp nz, of_decide_eq_true (RustM.ok.inj pass)⟩
    next => cases pass
  · rintro ⟨rfl, rfl, rfl, rfl, rfl, nz, same⟩
    subst seen
    change (if expected != 0#u64 then ok (decide (expected = expected)) else ok false) = ok true
    rw [if_pos (bne_iff_ne.mpr nz), decide_eq_true rfl]

theorem dispatch_exact (installed accepting replacing stopping : Bool) :
    release.control_dispatch installed accepting replacing stopping = ok true ↔
      installed = true ∧ accepting = true ∧ replacing = false ∧ stopping = false := by
  constructor
  · intro h
    cases installed <;> cases accepting <;> cases replacing <;> cases stopping <;>
      first | exact ⟨rfl, rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl, rfl⟩
    rfl

/-- One supervisor lifetime. Worker epochs and publication generations are
    independent. The ordinal numbers accepted control connections in order,
    including connections for which the supervisor never receives a reply. -/
structure State where
  routes : Routes
  generation : U64
  revision : Nat
  ordinal : Nat

structure Candidate where
  worker : Nat
  generation : U64
  revision : Nat
  primary : Bool
  redirect : Bool
  monitor : Bool
  control : Bool
  compatible : Bool
  ready : Bool
  accepting : Bool
  stopping : Bool

/-- An optional role matches only if presence and identity agree with the
    incumbent. The report is checked before publishing the new QUIC routes. -/
def Approved (s : State) (c : Candidate) (r : Routes) : Prop :=
  release.handoff_bundle c.primary c.redirect c.monitor c.control
    (decide (c.revision = s.revision)) s.generation c.generation = ok true ∧
  publish s.routes c.worker ⟨c.compatible, c.primary, decide (c.revision = s.revision),
    c.ready, c.accepting, c.stopping⟩ = some r

theorem approved_exact (s : State) (c : Candidate) (r : Routes) :
    Approved s c r ↔
      c.primary = true ∧ c.redirect = true ∧ c.monitor = true ∧ c.control = true ∧
      c.revision = s.revision ∧ s.generation ≠ 0#u64 ∧ c.generation = s.generation ∧
      s.routes.retiring = none ∧ c.worker ≠ s.routes.active ∧ c.compatible = true ∧
      c.ready = true ∧ c.accepting = true ∧ c.stopping = false ∧
      r = ⟨c.worker, some s.routes.active⟩ := by
  unfold Approved
  rw [bundle_exact, publish_exact]
  constructor
  · rintro ⟨⟨p, d, m, u, rev, nz, gen⟩, clear, fresh, compat, _, _, ready, ack, run, routes⟩
    exact ⟨p, d, m, u, of_decide_eq_true rev, nz, gen, clear, fresh, compat, ready, ack, run, routes⟩
  · rintro ⟨p, d, m, u, rev, nz, gen, clear, fresh, compat, ready, ack, run, routes⟩
    exact ⟨⟨p, d, m, u, decide_eq_true rev, nz, gen⟩, clear, fresh, compat, p,
      decide_eq_true rev, ready, ack, run, routes⟩

/-- The supervisor owns the control listener. If present, only the current
    active worker's channel may receive an accepted connection. -/
def destination (r : Routes) (installed accepting replacing stopping : Bool) : Option Nat :=
  match release.control_dispatch installed accepting replacing stopping with
  | .ok pass => if pass then some r.active else none
  | .fail _ | .div => none

theorem dispatch_exclusive (r : Routes) (worker : Nat) (i a b c : Bool)
    (sent : destination r i a b c = some worker) : worker = r.active := by
  cases i <;> cases a <;> cases b <;> cases c <;>
    first | exact (Option.some.inj sent).symm | cases sent

theorem control_fenced (s : State) (c : Candidate) (r : Routes)
    (switched : Approved s c r) (i a b d : Bool) :
    destination s.routes i a b d ≠ some c.worker ∧
    destination r i a b d ≠ some s.routes.active := by
  rcases (approved_exact ..).mp switched with
    ⟨_, _, _, _, _, _, _, _, fresh, _, _, _, _, rfl⟩
  exact ⟨fun h => fresh (dispatch_exclusive _ _ _ _ _ _ h),
    fun h => fresh (dispatch_exclusive _ _ _ _ _ _ h).symm⟩

theorem control_quiet (r : Routes) (i a b c : Bool)
    (quiet : i = false ∨ a = false ∨ b = true ∨ c = true) :
    destination r i a b c = none := by
  rcases quiet with rfl | rfl | rfl | rfl
  · rfl
  · cases i <;> rfl
  · cases i <;> cases a <;> rfl
  · cases i <;> cases a <;> cases b <;> rfl

def updated (s : State) (next : U64) (revision ordinal : Nat) : State :=
  { s with
    generation := next
    ordinal := ordinal
    revision := if next = s.generation then s.revision else revision }

/-- A step linearizes at one supervisor decision. A dispatch consumes one
    connected socket before any result is observed. The label carries its
    ordinal and destination worker. A read or failed mutation retains the
    existing generation. A signal reload consumes no control connection. -/
inductive Step : State → Option (Nat × Nat) → State → Prop where
  | install (s : State) (c : Candidate) (r : Routes)
      (approved : Approved s c r) :
      Step s none ⟨r, c.generation, c.revision, s.ordinal⟩
  | reap (s : State) :
      Step s none { s with routes := ⟨s.routes.active, none⟩ }
  | reload (s : State) (revision : Nat) (expected next : U64) (p i k d : Bool)
      (applied : runtime.commit_generation s.generation expected p i k d = ok next) :
      Step s none (updated s next revision s.ordinal)
  | send (s : State) (revision : Nat) (expected next : U64) (installed a b c p i k d : Bool)
      (sent : destination s.routes installed a b c = some s.routes.active)
      (applied : runtime.commit_generation s.generation expected p i k d = ok next) :
      Step s (some (s.ordinal, s.routes.active)) (updated s next revision (s.ordinal + 1))

theorem switch_preserves_publication {s t : State} {event : Option (Nat × Nat)}
    (step : Step s event t) (change : s.routes.active ≠ t.routes.active) :
    event = none ∧ s.generation = t.generation ∧ s.revision = t.revision := by
  cases step with
  | install c r approved =>
    rcases (approved_exact ..).mp approved with ⟨_, _, _, _, rev, _, gen, _⟩
    exact ⟨rfl, gen.symm, rev.symm⟩
  | _ => exact (change rfl).elim

theorem dispatch_consumes_one {s t : State} {n w : Nat} (step : Step s (some (n, w)) t) :
    n = s.ordinal ∧ w = s.routes.active ∧ t.ordinal = n + 1 ∧ t.routes = s.routes := by
  cases step
  exact ⟨rfl, rfl, rfl, rfl⟩

inductive History : State → State → Prop where
  | refl (s : State) : History s s
  | snoc {s t u : State} {event : Option (Nat × Nat)} (past : History s t)
      (step : Step t event u) : History s u

def Ordered (s t : State) : Prop :=
  s.generation.val ≤ t.generation.val ∧
  (s.generation = t.generation → s.revision = t.revision) ∧ s.ordinal ≤ t.ordinal

theorem update_ordered {s : State} {next expected : U64} {p i k d : Bool}
    (revision ordinal : Nat) (count : s.ordinal ≤ ordinal)
    (applied : runtime.commit_generation s.generation expected p i k d = ok next) :
    Ordered s (updated s next revision ordinal) := by
  obtain ⟨v, hv, progress⟩ := RuntimeProofs.commit_contract s.generation expected p i k d
  have eq := RustM.ok.inj (hv.symm.trans applied)
  subst next
  refine ⟨?_, ?_, count⟩
  · change s.generation.val ≤ v.val
    split at progress <;> omega
  · intro same
    change s.generation = v at same
    simp [updated, same]

theorem step_ordered {s t : State} {event : Option (Nat × Nat)}
    (step : Step s event t) : Ordered s t := by
  cases step with
  | install c r approved =>
    rcases (approved_exact ..).mp approved with ⟨_, _, _, _, rev, _, gen, _⟩
    exact ⟨Nat.le_of_eq (congrArg (·.val) gen.symm), fun _ => rev.symm, Nat.le_refl _⟩
  | reap => exact ⟨Nat.le_refl _, fun _ => rfl, Nat.le_refl _⟩
  | reload _ _ _ _ _ _ _ applied => exact update_ordered _ _ (Nat.le_refl _) applied
  | send _ _ _ _ _ _ _ _ _ _ _ _ applied => exact update_ordered _ _ (Nat.le_succ _) applied

theorem history_ordered {s t : State} (past : History s t) : Ordered s t := by
  induction past with
  | refl => exact ⟨Nat.le_refl _, fun _ => rfl, Nat.le_refl _⟩
  | @snoc t u event _ step ih =>
    obtain ⟨a, b, c⟩ := ih
    obtain ⟨d, e, f⟩ := step_ordered step
    refine ⟨a.trans d, ?_, c.trans f⟩
    intro equal
    have mid : s.generation = t.generation := by
      apply UScalar.eq_of_val_eq
      exact Nat.le_antisymm a (d.trans (Nat.le_of_eq (congrArg (·.val) equal.symm)))
    exact (b mid).trans (e (mid.symm.trans equal))

/-- The conclusion also holds after returning to the original digest,
    even if an older executable has been reinstalled in the meantime. -/
theorem stale_after_change {first changed last : State}
    (before : History first changed) (after : History changed last)
    (change : first.revision ≠ changed.revision) (p i k d : Bool) :
    first.generation.val < last.generation.val ∧
    runtime.commit_generation last.generation first.generation p i k d = ok last.generation := by
  obtain ⟨a, b, _⟩ := history_ordered before
  have ne : first.generation.val ≠ changed.generation.val :=
    fun eq => change (b (UScalar.eq_of_val_eq eq))
  have later := Nat.lt_of_lt_of_le (Nat.lt_of_le_of_ne a ne) (history_ordered after).1
  refine ⟨later, RuntimeProofs.stale_retains _ _ _ _ _ _ ?_⟩
  intro equal
  exact Nat.ne_of_lt later (congrArg (·.val) equal.symm)

/-- No later dispatch can reuse a consumed connection, across any number
    of switches, failed commands and control replies lost in transit. -/
theorem no_redispatch {s t u v : State} {n m w x : Nat}
    (first : Step s (some (n, w)) t) (between : History t u)
    (second : Step u (some (m, x)) v) : n < m := by
  have h := (history_ordered between).2.2
  rw [(dispatch_consumes_one first).2.2.1, ← (dispatch_consumes_one second).1] at h
  exact h

end ManagedProofs
