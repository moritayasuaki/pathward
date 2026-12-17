import RetryProofs

open RetryProofs

namespace AmplificationProofs

/- One local endpoint. Tags distinguish remote addresses and UDP ports.
   Reopening a path after validation or retirement requires a fresh epoch.
   The adapter supplies only unvalidated traffic, credits each eligible
   received datagram once and records every transmission attempt in order. -/
abbrev Key := Path × Nat
abbrev Row := Bool × Nat

structure Batch where
  ip : Nat
  port : Nat
  epoch : Nat
  incoming : Bool
  bytes : Nat
  segments : List Nat

def key (b : Batch) : Key := ((b.ip, b.port), b.epoch)

/-- One segment per UDP payload. Multiple QUIC packets coalesced in a
    datagram contribute its length once. GRO and GSO use a list of lengths
    including the possibly shorter last segment. -/
abbrev Shape (b : Batch) :=
  b.segments.sum = b.bytes ∧ 0 < b.bytes ∧
  b.segments.all (fun n => decide (0 < n ∧ n ≤ 65535)) = true

def replace (s : Key → Credit) (k : Key) (c : Credit) (q : Key) : Credit :=
  if q = k then c else s q

/-- Check socket buffers in global observation order. A retransmission or
    repeated offer after WouldBlock is a new debit even for identical data.
    A malformed batch or an overdraw rejects the trace immediately. -/
def checkFrom (s : Key → Credit) : List Batch → Bool
  | [] => true
  | b :: bs =>
    let next := charge (s (key b)) (b.incoming, b.bytes)
    if Shape b ∧ Bounded next then checkFrom (replace s (key b) next) bs else false

def check := checkFrom (fun _ => ⟨0, 0⟩)

def expand (incoming : Bool) : List Nat → List Row → List Row
  | [], rest => rest
  | n :: ns, rest => (incoming, n) :: expand incoming ns rest

/-- Reference log in individual datagrams for one path epoch. -/
def project (k : Key) : List Batch → List Row
  | [] => []
  | b :: bs =>
    if k = key b then expand b.incoming b.segments (project k bs) else project k bs

theorem combine_charges (c : Credit) (i : Bool) (x y : Nat) :
    charge (charge c (i, x)) (i, y) = charge c (i, x + y) := by
  cases i <;> dsimp [charge] <;> rw [Nat.add_assoc]

/-- Checking just the total is exact for a single-direction buffer.
    Receive prefixes increase credit and transmit prefixes only spend it. -/
theorem segments_exact (c : Credit) (i : Bool) (ns : List Nat) (rest : List Row)
    (initial : Bounded c) :
    accountsFrom c (expand i ns rest) = true ↔
      Bounded (charge c (i, ns.sum)) ∧ accountsFrom (charge c (i, ns.sum)) rest = true := by
  induction ns generalizing c with
  | nil =>
    have zero : charge c (i, ([] : List Nat).sum) = c := by cases i <;> rfl
    rw [zero]
    exact ⟨fun h => ⟨initial, h⟩, fun h => h.2⟩
  | cons n ns ih =>
    rw [expand, accountsFrom, List.sum_cons]
    split
    · rename_i first
      have equiv := ih _ first
      rw [combine_charges] at equiv
      exact equiv
    · rename_i over
      constructor
      · intro h; contradiction
      · intro h
        apply False.elim
        apply over
        cases i
        · exact Nat.le_trans (Nat.add_le_add_left (Nat.le_add_right n ns.sum) c.sent) h.1
        · exact Nat.le_trans initial (Nat.mul_le_mul_left 3 (Nat.le_add_right c.received n))

/-- Equivalence excludes both silent overdraw and accidental denial
    caused by mixing distinct paths into the same ledger. -/
theorem check_exact (s : Key → Credit) (bs : List Batch)
    (initial : ∀ k, Bounded (s k)) :
    checkFrom s bs = true ↔
      (∀ b ∈ bs, Shape b) ∧ ∀ k, accountsFrom (s k) (project k bs) = true := by
  induction bs generalizing s with
  | nil => exact ⟨fun _ => ⟨(fun _ h => nomatch h), fun _ => rfl⟩, fun _ => rfl⟩
  | cons b bs ih =>
    let c := charge (s (key b)) (b.incoming, b.bytes)
    have advance (fits : Bounded c) : ∀ k, Bounded (replace s (key b) c k) := by
      intro k
      unfold replace
      split
      · exact fits
      · exact initial k
    have here (shape : Shape b) :
        accountsFrom (s (key b)) (project (key b) (b :: bs)) = true ↔
          Bounded c ∧ accountsFrom c (project (key b) bs) = true := by
      rw [project, if_pos rfl]
      have equiv := segments_exact (s (key b)) b.incoming b.segments (project (key b) bs) (initial _)
      rw [shape.1] at equiv
      exact equiv
    constructor
    · intro h
      rw [checkFrom] at h
      split at h
      · rename_i good
        obtain ⟨shapes, runs⟩ := (ih _ (advance good.2)).mp h
        constructor
        · intro a mem
          cases mem with
          | head => exact good.1
          | tail _ rest => exact shapes _ rest
        · intro k
          have run := runs k
          by_cases same : k = key b
          · subst k
            rw [replace, if_pos rfl] at run
            exact (here good.1).mpr ⟨good.2, run⟩
          · rw [replace, if_neg same] at run
            rw [project, if_neg same]
            exact run
      · contradiction
    · rintro ⟨shapes, runs⟩
      have shape := shapes b List.mem_cons_self
      obtain ⟨fits, suffix⟩ := (here shape).mp (runs (key b))
      rw [checkFrom]
      rw [if_pos ⟨shape, fits⟩]
      refine (ih _ (advance fits)).mpr ⟨fun a h => shapes a (List.mem_cons_of_mem b h), ?_⟩
      intro k
      by_cases same : k = key b
      · subst k
        rw [replace, if_pos rfl]
        exact suffix
      · rw [replace, if_neg same]
        have run := runs k
        rw [project, if_neg same] at run
        exact run

theorem every_batch_prefix (bs : List Batch) (n : Nat) (accepted : check bs = true) :
    check (bs.take n) = true := by
  suffices go : ∀ (xs : List Batch) (s : Key → Credit) (m : Nat),
      checkFrom s xs = true → checkFrom s (xs.take m) = true from go bs _ n accepted
  intro xs
  induction xs with
  | nil => intro s m _; cases m <;> rfl
  | cons b bs ih =>
    intro s m h
    cases m with
    | zero => rfl
    | succ m =>
      rw [checkFrom] at h
      rw [List.take_succ_cons, checkFrom]
      split at h
      · rename_i good
        rw [if_pos good]
        exact ih _ m h
      · contradiction

/-- Prefixes can end in the middle of a segmented buffer. -/
theorem every_datagram_prefix (bs : List Batch) (k : Key) (n : Nat)
    (accepted : check bs = true) :
    Bounded (((project k bs).take n).foldl charge ⟨0, 0⟩) := by
  exact checked_prefix_bounded _ n
    (((check_exact _ bs (fun _ => by decide)).mp accepted).2 k)

/-- The first observed event on a new IP, port or epoch cannot be a send,
    irrespective of credit accumulated by earlier keys. -/
theorem no_credit_transfer (prior rest : List Batch) (b : Batch)
    (unrelated : ∀ a ∈ prior, key a ≠ key b) (outgoing : b.incoming = false) :
    check (prior ++ b :: rest) = false := by
  suffices go : ∀ (s : Key → Credit), s (key b) = ⟨0, 0⟩ →
      checkFrom s (prior ++ b :: rest) = false from go _ rfl
  induction prior with
  | nil =>
    intro s zero
    rw [List.nil_append, checkFrom, zero, outgoing]
    split
    · rename_i impossible
      have under : 0 + b.bytes ≤ 0 := impossible.2
      rw [Nat.zero_add] at under
      exact False.elim ((Nat.not_le_of_gt impossible.1.2.1) under)
    · rfl
  | cons a prior ih =>
    intro s zero
    rw [List.cons_append, checkFrom]
    split
    · have different := unrelated a List.mem_cons_self
      apply ih (fun q h => unrelated q (List.mem_cons_of_mem a h))
      rw [replace, if_neg (Ne.symm different)]
      exact zero
    · rfl

/-- At the socket boundary each attempted segment may be submitted once
    or omitted. Receive order and eligible lengths stay fixed. An omitted
    send does not restore credit in the original check. This relation does
    not describe packet duplication or reordering later in the network. -/
inductive Submitted : List Row → List Row → Prop where
  | nil : Submitted [] []
  | receive {xs ys n} : Submitted xs ys → Submitted ((true, n) :: xs) ((true, n) :: ys)
  | sent {xs ys n} : Submitted xs ys → Submitted ((false, n) :: xs) ((false, n) :: ys)
  | omitted {xs ys n} : Submitted xs ys → Submitted ((false, n) :: xs) ys

theorem submission_preserves_credit {offered sent : List Row} (sub : Submitted offered sent)
    (r attempted actual : Nat) (debit : actual ≤ attempted)
    (accepted : accountsFrom ⟨r, attempted⟩ offered = true) :
    accountsFrom ⟨r, actual⟩ sent = true := by
  induction sub generalizing r attempted actual with
  | nil => rfl
  | @receive xs ys n _ ih =>
    rw [accountsFrom] at accepted
    split at accepted
    · rename_i fits
      have received : Bounded (charge ⟨r, actual⟩ (true, n)) := Nat.le_trans debit fits
      rw [accountsFrom, if_pos received]
      exact ih (r + n) _ _ debit accepted
    · contradiction
  | @sent xs ys n _ ih =>
    rw [accountsFrom] at accepted
    split at accepted
    · rename_i fits
      have paid := Nat.add_le_add_right debit n
      have permitted : Bounded (charge ⟨r, actual⟩ (false, n)) := Nat.le_trans paid fits
      rw [accountsFrom, if_pos permitted]
      exact ih r _ _ paid accepted
    · contradiction
  | @omitted xs ys n _ ih =>
    rw [accountsFrom] at accepted
    split at accepted
    · exact ih r _ _ (Nat.le_trans debit (Nat.le_add_right attempted n)) accepted
    · contradiction

theorem submitted_prefix_bounded (bs : List Batch) (k : Key) (sent : List Row) (n : Nat)
    (accepted : check bs = true) (sub : Submitted (project k bs) sent) :
    Bounded ((sent.take n).foldl charge ⟨0, 0⟩) := by
  have charged := ((check_exact _ bs (fun _ => by decide)).mp accepted).2 k
  exact checked_prefix_bounded sent n
    (submission_preserves_credit sub 0 0 0 (Nat.le_refl _) charged)

end AmplificationProofs
