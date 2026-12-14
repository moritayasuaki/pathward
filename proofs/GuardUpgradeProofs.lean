import RecoveryProofs
open Aeneas Aeneas.Std RustM pathward recovery
namespace GuardUpgradeProofs

def decision (base target : U64) (a b ready compatible stable : Bool) : UpgradeAction :=
  if ready = true ∧ compatible = true ∧ stable = true ∧
      base.val < 18446744073709551615 ∧ target.val = base.val + 1 then
    if a = true ∧ b = true then .Reject
    else if b = true then .Finish else if a = true then .Install else .Reject
  else .Reject

theorem action_eq (base target : U64) (a b ready compatible stable : Bool) :
    upgrade_action base target a b ready compatible stable = ok (decision base target a b ready compatible stable) := by
  by_cases hb : base.val < 18446744073709551615
  · have hm : base ≠ core.num.U64.MAX := by
      intro h; have hv := congrArg UScalar.val h
      simp [core.num.U64.MAX, U64.rMax] at hv
      omega
    obtain ⟨v, hv, hvv, _⟩ := WP.spec_imp_exists (U64.add_bv_spec (x := base) (y := 1#u64) (by scalar_tac))
    have he : target = v ↔ target.val = base.val + 1 := by
      constructor
      · intro h; subst target; simpa using hvv
      · intro h; apply UScalar.eq_of_val_eq; simpa using h.trans hvv.symm
    cases a <;> cases b <;> cases ready <;> cases compatible <;> cases stable <;>
      simp_all [upgrade_action, decision]
    all_goals split <;> rfl
  · have hm : base = core.num.U64.MAX := by
      apply UScalar.eq_of_val_eq
      simp [core.num.U64.MAX, U64.rMax]
      scalar_tac
    cases a <;> cases b <;> cases ready <;> cases compatible <;> cases stable <;>
      simp_all [upgrade_action, decision]

theorem install_iff (base target : U64) (a b r c s : Bool) :
    upgrade_action base target a b r c s = ok .Install ↔
      r = true ∧ c = true ∧ s = true ∧ base.val < 18446744073709551615 ∧
      target.val = base.val + 1 ∧ a = true ∧ b = false := by
  rw [action_eq]
  cases a <;> cases b <;> simp [decision]
  split <;> simp_all

theorem finish_iff (base target : U64) (a b r c s : Bool) :
    upgrade_action base target a b r c s = ok .Finish ↔
      r = true ∧ c = true ∧ s = true ∧ base.val < 18446744073709551615 ∧
      target.val = base.val + 1 ∧ a = false ∧ b = true := by
  rw [action_eq]
  cases a <;> cases b <;> simp [decision]
  split <;> simp_all

theorem unready_rejects (base target : U64) (a b c s : Bool) :
    upgrade_action base target a b false c s = ok .Reject := rfl

theorem incompatible_rejects (base target : U64) (a b r s : Bool) :
    upgrade_action base target a b r false s = ok .Reject := by cases r <;> rfl

theorem pending_cutover_rejects (base target : U64) (a b r c : Bool) :
    upgrade_action base target a b r c false = ok .Reject := by cases r <;> cases c <;> rfl

theorem stale_request_rejects (base target : U64) (r c s : Bool) :
    upgrade_action base target false false r c s = ok .Reject := by
  rw [action_eq]; simp [decision]

theorem ambiguous_identity_rejects (base target : U64) (r c s : Bool) :
    upgrade_action base target true true r c s = ok .Reject := by
  rw [action_eq]; simp [decision]

theorem exhausted_epoch_rejects (target : U64) (a b r c s : Bool) :
    upgrade_action 18446744073709551615#u64 target a b r c s = ok .Reject := by
  rw [action_eq]; simp [decision]

theorem cannot_skip_or_rewind (base target : U64) (a b r c s : Bool)
    (wrong : target.val ≠ base.val + 1) :
    upgrade_action base target a b r c s = ok .Reject := by
  rw [action_eq]; simp [decision, wrong]

theorem installed_retry_only_finishes (base target : U64)
    (next : target.val = base.val + 1) :
    upgrade_action base target false true true true true = ok .Finish := by
  have bound := U64.lt_succ_max target
  rw [next] at bound
  have space : base.val < 18446744073709551615 := Nat.lt_of_succ_lt_succ bound
  rw [finish_iff]; simp [space, next]

theorem install_strictly_increases_epoch (base target : U64) (a b r c s : Bool)
    (h : upgrade_action base target a b r c s = ok .Install) : base.val < target.val := by
  have hs := (install_iff ..).mp h; omega

/-- Durable immutable bundles, atomic pointer replacement, and compatible unit
adoption are assumptions of this transition model, not filesystem theorems. -/
structure State where
  /-- A generation at a durable/acknowledged boundary, not an unsynced observation. -/
  current : Nat
  ready : Bool
  linked : Bool
  receipt : Bool
  application : Nat
  deriving DecidableEq

def safe (base application : Nat) (s : State) : Prop :=
  (s.current = base ∨ s.current = base + 1) ∧
  (s.current = base + 1 → s.ready = true ∧ s.linked = true) ∧
  s.application = application

def complete (s : State) : State := {s with receipt := true}

inductive Step (base : Nat) : State → State → Prop
  | stage (s) : Step base s {s with ready := true}
  | adopt (s) (h : s.ready = true) : Step base s {s with linked := true}
  | activate (s) (h : s.ready = true ∧ s.linked = true ∧ s.current = base) :
      Step base s {s with current := base + 1}
  | finish (s) (h : s.current = base + 1) : Step base s (complete s)
  | interrupt (s) : Step base s s

inductive Run (base : Nat) : State → State → Prop
  | refl (s) : Run base s s
  | next {a b c} : Run base a b → Step base b c → Run base a c

theorem initial_safe (base app : Nat) : safe base app ⟨base, false, false, false, app⟩ :=
  ⟨Or.inl rfl, fun h => False.elim ((Nat.ne_of_lt (Nat.lt_succ_self base)) h), rfl⟩

theorem step_preserves_safe (base app : Nat) (a b : State)
    (h : safe base app a) (step : Step base a b) : safe base app b := by
  cases step with
  | stage => exact ⟨h.1, fun next => ⟨rfl, (h.2.1 next).2⟩, h.2.2⟩
  | adopt ready => exact ⟨h.1, fun _ => ⟨ready, rfl⟩, h.2.2⟩
  | activate checks => exact ⟨Or.inr rfl, fun _ => ⟨checks.1, checks.2.1⟩, h.2.2⟩
  | finish | interrupt => exact h

theorem every_interrupted_prefix_safe (base app : Nat) (a b : State)
    (h : safe base app a) (run : Run base a b) : safe base app b := by
  induction run with
  | refl => exact h
  | next prior step ih => exact step_preserves_safe _ _ _ _ ih step

theorem step_never_decreases_epoch (base : Nat) (a b : State) (h : Step base a b) : a.current ≤ b.current := by
  cases h with
  | activate checks => exact Nat.le.step (Nat.le_of_eq checks.2.2)
  | stage | adopt | finish | interrupt => exact Nat.le_refl _

theorem run_never_decreases_epoch (base : Nat) (a b : State) (h : Run base a b) : a.current ≤ b.current := by
  induction h with
  | refl => exact Nat.le_refl _
  | next prior step ih => exact Nat.le_trans ih (step_never_decreases_epoch _ _ _ step)

theorem retries_are_idempotent (s : State) : complete (complete s) = complete s := rfl

/-- Before directory fsync a power cut may retain either complete pointer.
Both bundles and all adoption links were durable before activation began. -/
def recoveredActivation (base app : Nat) (targetSurvived : Bool) : State :=
  ⟨if targetSurvived then base + 1 else base, true, true, false, app⟩

theorem interrupted_activation_preserves_safe (base app : Nat) (targetSurvived : Bool) :
    safe base app (recoveredActivation base app targetSurvived) := by
  cases targetSurvived
  · exact ⟨Or.inl rfl, fun _ => ⟨rfl, rfl⟩, rfl⟩
  · exact ⟨Or.inr rfl, fun _ => ⟨rfl, rfl⟩, rfl⟩

theorem upgrade_preserves_application (base app : Nat) (a b : State)
    (h : safe base app a) (run : Run base a b) : b.application = app :=
  (every_interrupted_prefix_safe _ _ _ _ h run).2.2

end GuardUpgradeProofs
