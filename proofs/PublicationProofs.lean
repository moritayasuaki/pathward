import PlanMigrationProofs
open Aeneas Aeneas.Std RustM pathward
namespace PublicationProofs

theorem mapping_iff (c s y : Bool) :
    publication.mapping_allowed c s y = ok true ↔ c = true ∧ (s = true ∨ y = true) := by
  cases c <;> cases s <;> cases y <;>
    apply Iff.trans ⟨RustM.ok.inj, congrArg RustM.ok⟩ <;> decide
theorem unselected_file_denied (c : Bool) :
    publication.mapping_allowed c false false = ok false := by cases c <;> rfl
theorem noncanonical_mapping_denied (s y : Bool) :
    publication.mapping_allowed false s y = ok false := rfl

theorem receipt_iff (p b r s f : Bool) (a o n : U64) :
    publication.receipt_allowed p b r s f a o n = ok true ↔
    p = true ∧ b = true ∧ r = true ∧ s = true ∧ f = true ∧ a.val < o.val ∧ o.val ≤ n.val := by
  constructor
  · intro accepted
    cases p <;> cases b <;> cases r <;> cases s <;> cases f <;> try cases accepted
    change (if a.val < o.val then ok (decide (o.val ≤ n.val)) else ok false) = ok true at accepted
    split at accepted
    next later => exact ⟨rfl, rfl, rfl, rfl, rfl, later, of_decide_eq_true (RustM.ok.inj accepted)⟩
    next => cases accepted
  · rintro ⟨rfl, rfl, rfl, rfl, rfl, later, current⟩
    change (if a.val < o.val then ok (decide (o.val ≤ n.val)) else ok false) = ok true
    rw [if_pos later, decide_eq_true current]
theorem old_receipt_denied (p b r s f : Bool) (a o n : U64) (old : o.val ≤ a.val) :
    publication.receipt_allowed p b r s f a o n ≠ ok true := by
  intro h
  rcases (receipt_iff ..).mp h with ⟨_, _, _, _, _, ha, _⟩
  exact Nat.not_lt_of_le old ha
theorem future_receipt_denied (p b r s f : Bool) (a o n : U64) (future : n.val < o.val) :
    publication.receipt_allowed p b r s f a o n ≠ ok true := by
  intro h
  rcases (receipt_iff ..).mp h with ⟨_, _, _, _, _, _, hn⟩
  exact Nat.not_lt_of_le hn future
theorem previous_boot_denied (p r s f : Bool) (a o n : U64) :
    publication.receipt_allowed p false r s f a o n ≠ ok true := by
  intro h
  exact Bool.noConfusion ((receipt_iff ..).mp h).2.1
theorem changed_policy_denied (b r s f : Bool) (a o n : U64) :
    publication.receipt_allowed false b r s f a o n ≠ ok true := by
  intro h
  exact Bool.noConfusion ((receipt_iff ..).mp h).1
theorem wrong_revision_denied (p b s f : Bool) (a o n : U64) :
    publication.receipt_allowed p b false s f a o n ≠ ok true := by
  intro h
  exact Bool.noConfusion ((receipt_iff ..).mp h).2.2.1
theorem wrong_source_denied (p b r f : Bool) (a o n : U64) :
    publication.receipt_allowed p b r false f a o n ≠ ok true := by
  intro h
  exact Bool.noConfusion ((receipt_iff ..).mp h).2.2.2.1
theorem changed_file_set_denied (p b r s : Bool) (a o n : U64) :
    publication.receipt_allowed p b r s false a o n ≠ ok true := by
  intro h
  exact Bool.noConfusion ((receipt_iff ..).mp h).2.2.2.2.1
theorem receipt_time_order (p b r s f : Bool) (a o n : U64)
    (h : publication.receipt_allowed p b r s f a o n = ok true) : a.val < n.val := by
  rcases (receipt_iff ..).mp h with ⟨_, _, _, _, _, ha, hn⟩
  exact Nat.lt_of_lt_of_le ha hn

theorem collection_iff (s b o p e : Bool) :
    publication.collection_allowed s b o p e = ok true ↔
    s = true ∧ b = true ∧ o = true ∧ p = false ∧ e = true := by
  cases s <;> cases b <;> cases o <;> cases p <;> cases e <;>
    apply Iff.trans ⟨RustM.ok.inj, congrArg RustM.ok⟩ <;> decide
theorem same_boot_collection_denied (s o p e : Bool) :
    publication.collection_allowed s false o p e ≠ ok true := by
  cases s <;> intro h <;> cases h
theorem protected_collection_denied (s b o e : Bool) :
    publication.collection_allowed s b o true e ≠ ok true := by
  cases s <;> cases b <;> cases o <;> intro h <;> cases h
theorem unobserved_collection_denied (s b p e : Bool) :
    publication.collection_allowed s b false p e ≠ ok true := by
  cases s <;> cases b <;> intro h <;> cases h
theorem changed_member_collection_denied (s b o p : Bool) :
    publication.collection_allowed s b o p false ≠ ok true := by
  cases s <;> cases b <;> cases o <;> cases p <;> intro h <;> cases h
theorem busy_collection_denied (b o p e : Bool) :
    publication.collection_allowed false b o p e ≠ ok true := by
  intro h
  cases h

/-- A distinct set of expected keys already fills any equally sized collection
covering it. The same counting argument applies to a final marking pass. -/
theorem no_extra_key {xs ys : List Nat} (unique : xs.Nodup) (same : xs.length = ys.length)
    (covered : ∀ x, x ∈ xs → x ∈ ys) (z : Nat) (absent : z ∉ xs) : z ∉ ys := by
  have removeOne {x : Nat} {ys : List Nat} (m : x ∈ ys) :
      ∃ rest : List Nat, rest.length + 1 = ys.length ∧ ∀ k, k ∈ ys → x ≠ k → k ∈ rest := by
    induction m with
    | head tail =>
      refine ⟨tail, rfl, ?_⟩
      intro k mem ne
      cases mem with
      | head => exact False.elim (ne rfl)
      | tail _ mem => exact mem
    | tail y m ih =>
      obtain ⟨rest, len, keep⟩ := ih
      refine ⟨y :: rest, congrArg Nat.succ len, ?_⟩
      intro k mem ne
      cases mem with
      | head => exact List.Mem.head _
      | tail _ mem => exact List.Mem.tail _ (keep _ mem ne)
  have count {a b : List Nat} (u : a.Nodup) (sub : ∀ x, x ∈ a → x ∈ b) :
      a.length ≤ b.length := by
    induction u generalizing b with
    | nil => exact Nat.zero_le _
    | @cons x a distinct _ ih =>
      obtain ⟨rest, len, keep⟩ := removeOne (sub x (List.Mem.head _))
      have smaller := ih (b := rest) (fun k m => keep k (sub k (List.Mem.tail _ m)) (distinct k m))
      exact Nat.le_trans (Nat.succ_le_succ smaller) (Nat.le_of_eq len)
  intro added
  have distinct : (z :: xs).Nodup := List.Pairwise.cons (fun _ m eq => absent (eq.symm ▸ m)) unique
  have contra : (z :: xs).length ≤ ys.length := by
    apply count distinct
    intro x m
    cases m with
    | head => exact added
    | tail _ m => exact covered x m
  exact Nat.not_succ_le_self xs.length (Nat.le_trans contra (Nat.le_of_eq same.symm))

-- Constructive lookup avoids the default list membership instance's axioms.
def hasKey : List Nat → Nat → Bool
  | [], _ => false
  | x :: xs, k => if k = x then true else hasKey xs k

theorem has_key_iff (keys : List Nat) (k : Nat) : hasKey keys k = true ↔ k ∈ keys := by
  induction keys with
  | nil => exact ⟨fun h => Bool.noConfusion h, fun h => nomatch h⟩
  | cons x xs ih =>
    rw [hasKey]
    split
    · next eq => exact ⟨fun _ => eq.symm ▸ List.mem_cons_self, fun _ => rfl⟩
    · next ne =>
      refine ⟨fun h => List.Mem.tail _ (ih.mp h), ?_⟩
      intro h
      cases h with
      | head => exact False.elim (ne rfl)
      | tail _ mem => exact ih.mpr mem

/-- Parsed object keys are distinct. Key and SHA field values are opaque
identifiers, with comparison supplied by the JSON adapter. -/
structure FileMap where
  keys : List Nat
  distinct : keys.Nodup
  digest : Nat → Nat

def lookupDigest (files : FileMap) (k : Nat) : Option Nat :=
  if hasKey files.keys k then some (files.digest k) else none

/-- Model the count and per-key checks in admin/src/publication.rs::acknowledged.
The actual SHA field is inspected only on a successful key lookup. -/
def checkFiles (expected actual : FileMap) : Bool :=
  if expected.keys.length = actual.keys.length then
    expected.keys.all fun k => hasKey actual.keys k && decide (actual.digest k = expected.digest k)
  else false

theorem file_check_exact (expected actual : FileMap) (check : checkFiles expected actual = true)
    (key : Nat) : lookupDigest actual key = lookupDigest expected key := by
  have both {x y : Bool} (h : (x && y) = true) : x = true ∧ y = true := by
    cases x <;> cases y <;> cases h
    exact ⟨rfl, rfl⟩
  have every (xs : List Nat) (f : Nat → Bool) (all : xs.all f = true) (k : Nat) (mem : k ∈ xs) :
      f k = true := by
    induction mem with
    | head => exact (both all).1
    | tail _ _ ih => exact ih (both all).2
  unfold checkFiles at check
  split at check
  · next size =>
    have compared (k : Nat) (mem : k ∈ expected.keys) :
        hasKey actual.keys k = true ∧ actual.digest k = expected.digest k := by
      obtain ⟨present, same⟩ := both (every _ _ check k mem)
      exact ⟨present, of_decide_eq_true same⟩
    unfold lookupDigest
    split
    · next present =>
      have arrives : ∀ k, k ∈ expected.keys → k ∈ actual.keys :=
        fun k m => (has_key_iff _ _).mp (compared _ m).1
      have mem := (has_key_iff _ _).mp present
      split
      · next wanted => exact congrArg some (compared key ((has_key_iff _ _).mp wanted)).2
      · next missing =>
        exact False.elim (no_extra_key expected.distinct size arrives key
          (fun m => missing ((has_key_iff _ _).mpr m)) mem)
    · next missing =>
      split
      · next wanted => exact False.elim (missing (compared key ((has_key_iff _ _).mp wanted)).1)
      · rfl
  · cases check

/-- A successful extracted gate with the modeled file comparison agrees at
every key at the time of observation. Later activations remain possible. -/
theorem matching_receipt_has_exact_digests (p b r s : Bool) (a o n : U64)
    (expected actual : FileMap)
    (h : publication.receipt_allowed p b r s (checkFiles expected actual) a o n = ok true)
    (key : Nat) : lookupDigest actual key = lookupDigest expected key :=
  file_check_exact _ _ ((receipt_iff ..).mp h).2.2.2.2.1 key

theorem matching_receipt_cannot_add_file (p b r s : Bool) (a o n : U64)
    (expected actual : FileMap)
    (h : publication.receipt_allowed p b r s (checkFiles expected actual) a o n = ok true)
    (key : Nat) (absent : lookupDigest expected key = none) : lookupDigest actual key = none :=
  (matching_receipt_has_exact_digests _ _ _ _ _ _ _ _ _ h key).trans absent

theorem matching_receipt_follows_switch (p b r s f : Bool) (a o n : U64)
    (h : publication.receipt_allowed p b r s f a o n = ok true) : a.val < o.val :=
  ((receipt_iff ..).mp h).2.2.2.2.2.1

/-- Model BTreeSet insertion and the passes in admin/src/collection.rs.
The adapter supplies the seed keys and all successfully resolved references.
The proof allows duplicate seeds, repeated references and cycles. -/
def markKeys : List Nat → List Nat → List Nat
  | xs, [] => xs
  | xs, k :: ks => markKeys (if hasKey xs k then xs else k :: xs) ks

theorem mark_keys_distinct (xs ys : List Nat) (unique : xs.Nodup) :
    (markKeys xs ys).Nodup := by
  induction ys generalizing xs with
  | nil => exact unique
  | cons k ks ih =>
    rw [markKeys]
    apply ih
    split
    · exact unique
    · next missing =>
      exact List.Pairwise.cons (fun _ m eq => missing ((has_key_iff _ _).mpr (eq.symm ▸ m))) unique

theorem mark_keys_include (xs ys : List Nat) (x : Nat) (h : x ∈ xs ∨ x ∈ ys) :
    x ∈ markKeys xs ys := by
  induction ys generalizing xs with
  | nil =>
    cases h with
    | inl m => exact m
    | inr m => cases m
  | cons k ks ih =>
    rw [markKeys]
    apply ih
    cases h with
    | inl m =>
      left
      split
      · exact m
      · exact List.Mem.tail _ m
    | inr m =>
      cases m with
      | head =>
        left
        split
        · next found => exact (has_key_iff _ _).mp found
        · exact List.Mem.head _
      | tail _ mem => exact Or.inr mem

def markedKeys (seeds : List Nat) (refs : Nat → List Nat) : Nat → List Nat
  | 0 => markKeys [] seeds
  | n + 1 =>
    let xs := markedKeys seeds refs n
    markKeys xs (xs.flatMap refs)

theorem marked_keys_distinct (seeds : List Nat) (refs : Nat → List Nat) (n : Nat) :
    (markedKeys seeds refs n).Nodup := by
  induction n with
  | zero => exact mark_keys_distinct _ _ List.Pairwise.nil
  | succ n ih => exact mark_keys_distinct _ _ ih

theorem marking_keeps_seeds (seeds : List Nat) (refs : Nat → List Nat) (n x : Nat)
    (seed : x ∈ seeds) : x ∈ markedKeys seeds refs n := by
  induction n with
  | zero => exact mark_keys_include _ _ _ (Or.inr seed)
  | succ n ih => exact mark_keys_include _ _ _ (Or.inl ih)

/-- At the first unchanged size the returned set is closed under every
resolved reference. This argument applies to any completed final pass. -/
theorem marking_closed_at_stop (seeds : List Nat) (refs : Nat → List Nat) (n : Nat)
    (stop : (markedKeys seeds refs (n+1)).length = (markedKeys seeds refs n).length)
    (x y : Nat) (parent : x ∈ markedKeys seeds refs (n+1)) (edge : y ∈ refs x) :
    y ∈ markedKeys seeds refs (n+1) := by
  let xs := markedKeys seeds refs n
  have covered : ∀ z, z ∈ xs → z ∈ markedKeys seeds refs (n+1) :=
    fun z m => mark_keys_include _ _ _ (Or.inl m)
  have prior : x ∈ xs := by
    by_cases h : hasKey xs x = true
    · exact (has_key_iff _ _).mp h
    · exact False.elim (no_extra_key (marked_keys_distinct _ _ _) stop.symm covered x
        (fun m => h ((has_key_iff _ _).mpr m)) parent)
  have found (keys : List Nat) (mem : x ∈ keys) : y ∈ keys.flatMap refs := by
    induction mem with
    | head => exact List.mem_append_left _ edge
    | tail _ _ ih => exact List.mem_append_right _ ih
  exact mark_keys_include _ _ _ (Or.inr (found xs prior))

/-- A move to trash and each partial unlink are separate interruption points.
Protected roots must remain in the live namespace throughout every prefix. -/
structure Storage where
  live : Nat → Bool
  trash : Nat → Bool
def Protected (roots : Nat → Bool) (s : Storage) : Prop :=
  ∀ x, roots x = true → s.live x = true
inductive Step (roots : Nat → Bool) : Storage → Storage → Prop
  | move (s id) (observed unchanged : Bool)
      (gate : publication.collection_allowed true true observed (roots id) unchanged = ok true) :
      Step roots s
      ⟨PlanMigrationProofs.remove s.live id, fun x => if x = id then true else s.trash x⟩
  | unlink (s id) : Step roots s ⟨s.live, PlanMigrationProofs.remove s.trash id⟩
  | interrupted (s) : Step roots s s
theorem collection_step_preserves_live_roots (roots : Nat → Bool) (a b : Storage)
    (h : Protected roots a) (step : Step roots a b) : Protected roots b := by
  cases step with
  | move id observed unchanged gate =>
    exact PlanMigrationProofs.remove_preserves_roots _ _ _ h ((collection_iff ..).mp gate).2.2.2.1
  | unlink => exact h
  | interrupted => exact h
inductive Run (roots : Nat → Bool) : Storage → Storage → Prop
  | nil (s) : Run roots s s
  | cons {a b c} : Run roots a b → Step roots b c → Run roots a c
theorem every_interrupted_prefix_preserves_roots (roots : Nat → Bool) (a b : Storage)
    (h : Protected roots a) (run : Run roots a b) : Protected roots b := by
  induction run with
  | nil => exact h
  | cons _ step ih => exact collection_step_preserves_live_roots _ _ _ ih step

/-- The Rust loop returns the set *after* the pass whose count did not
change. Use that set for each modeled move and each interruption. -/
theorem transitive_dependencies_survive (seeds : List Nat) (refs : Nat → List Nat) (n : Nat)
    (stop : (markedKeys seeds refs (n+1)).length = (markedKeys seeds refs n).length)
    (a b : Storage) (safe : Protected (hasKey (markedKeys seeds refs (n+1))) a)
    (run : Run (hasKey (markedKeys seeds refs (n+1))) a b)
    (x : Nat) (reachable : PlanMigrationProofs.Reachable
      (fun k => k ∈ seeds) (fun u v => v ∈ refs u) x) : b.live x = true := by
  apply every_interrupted_prefix_preserves_roots _ _ _ safe run x
  refine PlanMigrationProofs.reachable_is_marked _ _ _ ?_ ?_ x reachable
  · exact fun k h => (has_key_iff _ _).mpr (marking_keeps_seeds _ _ _ _ h)
  · exact fun u v m edge => (has_key_iff _ _).mpr (marking_closed_at_stop _ _ _ stop u v
      ((has_key_iff _ _).mp m) edge)

theorem partial_unlink_retry_idempotent (s : Storage) (id x : Nat) :
    PlanMigrationProofs.remove (PlanMigrationProofs.remove s.trash id) id x =
    PlanMigrationProofs.remove s.trash id x := PlanMigrationProofs.remove_retry_idempotent _ _ _

/-- The capacity test is total even for an already excessive inventory or
    additions so large that summing them as machine integers would wrap. -/
theorem retention_eq (retained additions limit : U64) :
    publication.retention_allowed retained additions limit =
      ok (decide (retained.val + additions.val ≤ limit.val)) := by
  unfold publication.retention_allowed
  by_cases fits : retained.val ≤ limit.val
  · rw [if_pos (show retained ≤ limit from fits),
        show limit - retained = UScalar.sub limit retained from rfl,
        UScalar.sub, if_neg (Nat.not_lt_of_le fits)]
    change ok (decide (additions.val ≤ (limit.val - retained.val) % 18446744073709551616)) = _
    have small : limit.val - retained.val < 18446744073709551616 :=
      Nat.lt_of_le_of_lt (Nat.sub_le _ _) limit.bv.toFin.isLt
    -- Use the bounded branch of Nat.mod and elementary induction to keep
    -- the capacity calculation independent of logical extensions.
    have bounded : ∀ n : Nat, n < 18446744073709551616 → n % 18446744073709551616 = n := by
      intro n h
      cases n with
      | zero => rfl
      | succ n =>
        change (if 18446744073709551616 ≤ n.succ then n.succ.modCore (18446744073709551616) else n.succ) = n.succ
        exact if_neg (Nat.not_le_of_lt h)
    rw [bounded _ small]
    have capacity : ∀ a b : Nat, a ≤ b → a + (b - a) = b := by
      intro a
      induction a with
      | zero => intro b _; exact Nat.zero_add b
      | succ a ih =>
        intro b h
        cases b with
        | zero => exact (Nat.not_succ_le_zero _ h).elim
        | succ b => rw [Nat.succ_sub_succ_eq_sub, Nat.succ_add, ih _ (Nat.le_of_succ_le_succ h)]
    have total := capacity _ _ fits
    by_cases h : additions.val ≤ limit.val - retained.val
    · have bound := Nat.le_trans (Nat.add_le_add_left h retained.val) (Nat.le_of_eq total)
      rw [decide_eq_true h, decide_eq_true bound]
    · have no : ¬ retained.val + additions.val ≤ limit.val :=
        fun bound => h (Nat.le_of_not_lt fun lt =>
          Nat.not_lt_of_le (bound.trans (Nat.le_of_eq total.symm)) (Nat.add_lt_add_left lt _))
      rw [decide_eq_false h, decide_eq_false no]
  · have no : ¬ retained.val + additions.val ≤ limit.val :=
      fun bound => fits ((Nat.le_add_right _ _).trans bound)
    rw [if_neg (show ¬ retained ≤ limit from fits), decide_eq_false no]

theorem retention_prefix_bounded (retained additions limit : U64) (written : Nat)
    (allowed : publication.retention_allowed retained additions limit = ok true)
    (partialCount : written ≤ additions.val) : retained.val + written ≤ limit.val := by
  rw [retention_eq] at allowed
  exact Nat.le_trans (Nat.add_le_add_left partialCount _) (of_decide_eq_true (RustM.ok.inj allowed))

theorem full_inventory_only_reuse (additions : U64) :
    publication.retention_allowed 1024#u64 additions 1024#u64 = ok true ↔ additions.val = 0 := by
  simp [retention_eq]

theorem excessive_inventory_closed (retained additions limit : U64)
    (exceeded : limit.val < retained.val) :
    publication.retention_allowed retained additions limit = ok false := by
  have no : ¬ retained.val + additions.val ≤ limit.val :=
    fun bound => Nat.not_le_of_lt exceeded ((Nat.le_add_right _ _).trans bound)
  rw [retention_eq, decide_eq_false no]

end PublicationProofs
