import Init

namespace RetryProofs

/- Abstract model only. Each path is an opaque IP and UDP port on one local
   endpoint, in a single unvalidated epoch. All received bytes are eligible,
   sends include all datagram bytes, and ledger updates are atomic. Neither
   the transport implementation nor cryptographic checks are verified here. -/
abbrev Path := Nat × Nat
def ipToken (issued peer : Path) (unused : Bool) : Bool :=
  if issued.1 = peer.1 then unused else false

theorem ip_token_does_not_imply_same_port (issued peer : Path)
    (ip : issued.1 = peer.1) (port : issued.2 ≠ peer.2) :
    ipToken issued peer true = true ∧ issued ≠ peer := by
  exact ⟨by rw [ipToken, if_pos ip], fun h => port (congrArg Prod.snd h)⟩

structure Credit where
  received : Nat
  sent : Nat
  deriving DecidableEq

abbrev Bounded (c : Credit) := c.sent ≤ 3 * c.received
abbrev Ledger := Path → Credit

inductive Event where
  | receive (path : Path) (bytes : Nat)
  | send (path : Path) (bytes : Nat)

def step (s : Ledger) (e : Event) (p : Path) : Credit :=
  match e with
  | .receive q n => if p = q then ⟨(s p).received + n, (s p).sent⟩ else s p
  | .send q n =>
    let next : Credit := ⟨(s p).received, (s p).sent + n⟩
    if p = q ∧ Bounded next then next else s p

theorem other_path_has_no_effect (s : Ledger) (p q : Path) (n : Nat)
    (different : p ≠ q) :
    step s (.receive q n) p = s p ∧ step s (.send q n) p = s p := by
  constructor
  · dsimp only [step]
    exact if_neg different
  · dsimp only [step]
    exact if_neg (fun h => different h.1)

theorem step_preserves_credit (s : Ledger) (e : Event) (p : Path)
    (h : Bounded (s p)) : Bounded (step s e p) := by
  cases e with
  | receive q n =>
    dsimp only [step]
    split
    · exact Nat.le_trans h (Nat.mul_le_mul_left 3 (Nat.le_add_right (s p).received n))
    · exact h
  | send q n =>
    dsimp only [step]
    split
    · exact ‹_ ∧ _›.2
    · exact h

theorem every_prefix_bounded (events : List Event) (n : Nat) (p : Path) :
    Bounded (((events.take n).foldl step (fun _ => ⟨0, 0⟩)) p) := by
  suffices all : ∀ (xs : List Event) (s : Ledger), Bounded (s p) →
      Bounded ((xs.foldl step s) p) from all (events.take n) _ (by decide)
  intro xs
  induction xs with
  | nil => exact fun _ h => h
  | cons e xs ih => exact fun s h => ih (step s e) (step_preserves_credit s e p h)

/-- Hypothetical bypass that spends an IP token once and omits the byte gate. -/
def unchecked (issued peer : Path) (unused : Bool) (c : Credit) (n : Nat) : Bool × Credit :=
  if ipToken issued peer unused then (false, ⟨c.received, c.sent + n⟩) else (unused, c)

theorem one_use_is_insufficient :
    let once := unchecked (1, 44300) (1, 44301) true ⟨1200, 0⟩ 3601
    once.1 = false ∧ unchecked (1, 44300) (1, 44301) once.1 once.2 1 = once ∧
      ¬ Bounded once.2 := by decide

/- Atomic transition model. Quinn supplies the flags. Admission means only
   permission to try the usual connection gates. Credit is in milli-tokens. -/
inductive Action where
  | checkLimits | retry | ignore

def choose (validated mayRetry : Bool) (global peer : Nat) : Action :=
  if validated = true ∧ mayRetry = false then .checkLimits
  else if mayRetry = true ∧ 1000 ≤ global ∧ 1000 ≤ peer then .retry
  else .ignore

def challenges : Action → Nat
  | .checkLimits => 0
  | .retry => 1
  | .ignore => 0

def debit (credit : Nat) (a : Action) := credit - 1000 * challenges a

-- Keep subtraction constructive on the pinned toolchain.
theorem debit_exact {n c : Nat} (h : n ≤ c) : n + (c - n) = c := by
  induction n generalizing c with
  | zero => exact Nat.zero_add _
  | succ n ih =>
    cases c with
    | zero => exact False.elim (Nat.not_succ_le_zero _ h)
    | succ c => rw [Nat.succ_sub_succ, Nat.succ_add, ih (Nat.le_of_succ_le_succ h)]

theorem returned_retry_ignores_budget (g p : Nat) :
    choose true false g p = .checkLimits := by rfl

theorem admit_requires_path_check (v m : Bool) (g p : Nat)
    (h : choose v m g p = .checkLimits) : v = true ∧ m = false := by
  unfold choose at h
  split at h
  · assumption
  · split at h <;> contradiction

theorem retry_requires_both_credits (v m : Bool) (g p : Nat)
    (h : choose v m g p = .retry) : m = true ∧ 1000 ≤ g ∧ 1000 ≤ p := by
  unfold choose at h
  split at h
  · contradiction
  · split at h
    · assumption
    · contradiction

theorem retry_charges_both (v m : Bool) (g p : Nat)
    (h : choose v m g p = .retry) :
    1000 + debit g (choose v m g p) = g ∧ 1000 + debit p (choose v m g p) = p := by
  obtain ⟨_, hg, hp⟩ := retry_requires_both_credits v m g p h
  rw [h]
  exact ⟨debit_exact hg, debit_exact hp⟩

/- Track one bucket across the attempts that consult it. The other bucket
   may have arbitrary available credit on each attempt. Refill is the
   allowed increase before saturation, supplied by the clock model. -/
structure Attempt where
  validated : Bool
  mayRetry : Bool
  refill : Nat
  other : Nat

def attempt (watchPeer : Bool) (credit : Nat) (e : Attempt) :=
  if watchPeer then choose e.validated e.mayRetry e.other credit
  else choose e.validated e.mayRetry credit e.other

theorem debit_conserves_credit (watchPeer : Bool) (c : Nat) (e : Attempt) :
    1000 * challenges (attempt watchPeer c e) + debit c (attempt watchPeer c e) = c := by
  apply debit_exact
  cases h : attempt watchPeer c e with
  | checkLimits | ignore => exact Nat.zero_le c
  | retry =>
    cases watchPeer
    · exact (retry_requires_both_credits _ _ c e.other h).2.1
    · exact (retry_requires_both_credits _ _ e.other c h).2.2

def cap (burst total : Nat) := if burst ≤ total then burst else total

def retryCount (watchPeer : Bool) (burst initial : Nat) : List Attempt → Nat
  | [] => 0
  | e :: es =>
    let available := cap burst (initial + e.refill)
    let a := attempt watchPeer available e
    challenges a + retryCount watchPeer burst (debit available a) es

def refills : List Attempt → Nat
  | [] => 0
  | e :: es => e.refill + refills es

theorem retries_bounded (watchPeer : Bool) (burst initial : Nat) (es : List Attempt) :
    1000 * retryCount watchPeer burst initial es ≤ initial + refills es := by
  induction es generalizing initial with
  | nil => exact Nat.zero_le _
  | cons e es ih =>
    let c := cap burst (initial + e.refill)
    let a := attempt watchPeer c e
    rw [retryCount, Nat.mul_add, refills, ← Nat.add_assoc initial]
    apply Nat.le_trans (Nat.add_le_add_left (ih (debit c a)) (1000 * challenges a))
    rw [← Nat.add_assoc, debit_conserves_credit]
    apply Nat.add_le_add_right
    unfold c cap
    split
    · assumption
    · exact Nat.le_refl _

/- The trace of one bucket consists of calls to RetryBudget.take.
   Both the global bucket and the selected slot are consulted on each call.
   Timestamps are nanoseconds since an arbitrary common origin. -/
-- Keep the arithmetic constructive, including the division bound.
theorem product_assoc (x y z : Nat) : x * y * z = x * (y * z) := by
  induction z with
  | zero => rfl
  | succ z ih => rw [Nat.mul_succ, Nat.mul_succ y, Nat.mul_add, ih]

theorem division_floor_bound (x d : Nat) : d * (x / d) ≤ x := by
  change d * x.div d ≤ x
  rw [Nat.div.eq_def]
  split
  · rename_i pos
    suffices go : ∀ fuel x (h : x < fuel), d * Nat.div.go d pos fuel x h ≤ x from
      go _ _ _
    intro fuel
    induction fuel with
    | zero => exact fun x h => False.elim (Nat.not_succ_le_zero _ h)
    | succ fuel ih =>
      intro x h
      rw [Nat.div.go.eq_1]
      split
      · rename_i enough
        rw [Nat.mul_succ, Nat.add_comm]
        exact Nat.le_trans (Nat.add_le_add_left (ih _ _) _) (Nat.le_of_eq (debit_exact enough))
      · exact Nat.zero_le _
  · exact Nat.zero_le _

structure Sample where
  now : Nat  -- nanoseconds on one clock
  validated : Bool
  other : Nat  -- other bucket's available milli-tokens

def ms (last now : Nat) := cap 60000 ((now - last) / 1000000)
def advance (last now : Nat) := if ms last now = 0 then last else now

theorem elapsed_add (a b c : Nat) (ab : a ≤ b) (bc : b ≤ c) :
    (b - a) + (c - b) = c - a := by
  have cancel (x y z : Nat) (h : x + y = x + z) : y = z := by
    induction x with
    | zero => rw [Nat.zero_add, Nat.zero_add] at h; exact h
    | succ x ih =>
      rw [Nat.succ_add, Nat.succ_add] at h
      exact ih (Nat.succ.inj h)
  apply cancel a
  rw [← Nat.add_assoc, debit_exact ab, debit_exact bc, debit_exact (Nat.le_trans ab bc)]

theorem refill_interval_bound (last now stop : Nat) (start : last ≤ stop) (observed : now ≤ stop) :
    last ≤ advance last now ∧ advance last now ≤ stop ∧
      1000000 * ms last now ≤ advance last now - last := by
  have bound : 1000000 * ms last now ≤ now - last := by
    refine Nat.le_trans ?_ (division_floor_bound (now - last) 1000000)
    apply Nat.mul_le_mul_left
    unfold ms cap
    split
    · assumption
    · exact Nat.le_refl _
  unfold advance
  split
  · rename_i zero
    rw [zero]
    exact ⟨Nat.le_refl _, start, Nat.zero_le _⟩
  · rename_i positive
    refine ⟨?_, observed, bound⟩
    cases Nat.le_total last now with
    | inl h => exact h
    | inr h =>
      have zero : now - last = 0 := by
        have h' := Nat.sub_le_sub_right h last
        rw [Nat.sub_self] at h'
        exact Nat.eq_zero_of_le_zero h'
      rw [zero] at bound
      have one : 1 * ms last now ≤ 1000000 * ms last now :=
        Nat.mul_le_mul_right _ (by decide)
      rw [Nat.one_mul] at one
      exact False.elim (positive (Nat.eq_zero_of_le_zero (Nat.le_trans one bound)))

-- All these samples are retryable. The other bucket can only veto a challenge.
def trace (rate last : Nat) : List Sample → List Attempt
  | [] => []
  | e :: es =>
    ⟨e.validated, true, ms last e.now * rate, e.other⟩ :: trace rate (advance last e.now) es

theorem timed_refills (rate start stop : Nat) (es : List Sample) (initial : start ≤ stop)
    (seen : ∀ e ∈ es, e.now ≤ stop) :
    1000000 * refills (trace rate start es) ≤ (stop - start) * rate := by
  induction es generalizing start with
  | nil => exact Nat.zero_le _
  | cons e es ih =>
    obtain ⟨a,b,t⟩ := refill_interval_bound start e.now stop initial (seen e List.mem_cons_self)
    have tail := ih (advance start e.now) b (fun x mem => seen x (List.mem_cons_of_mem _ mem))
    rw [trace, refills, Nat.mul_add]
    change 1000000 * (ms start e.now * rate) + _ ≤ _
    rw [← product_assoc]
    apply Nat.le_trans (Nat.add_le_add (Nat.mul_le_mul_right rate t) tail)
    rw [Nat.mul_comm _ rate, Nat.mul_comm (stop - _) rate, ← Nat.mul_add, elapsed_add _ _ _ a b,
      Nat.mul_comm rate]
    exact Nat.le_refl _

-- burst is whole tokens, rate is tokens per second, stop and start are ns.
-- The result applies to each prefix, for either bucket, starting from creation.
theorem challenges_by_time (peer : Bool) (burst rate start stop : Nat)
    (es : List Sample) (initial : start ≤ stop) (seen : ∀ e ∈ es, e.now ≤ stop) :
    1000000 * (1000 * retryCount peer (burst * 1000) (burst * 1000) (trace rate start es)) ≤
      1000000 * (burst * 1000) + (stop - start) * rate := by
  apply Nat.le_trans (Nat.mul_le_mul_left 1000000 (retries_bounded _ _ _ _))
  rw [Nat.mul_add]
  exact Nat.add_le_add_left (timed_refills rate start stop es initial seen) _

theorem balance_bounded (burst total : Nat) : cap burst total ≤ burst := by
  unfold cap
  split
  · exact Nat.le_refl _
  · exact Nat.le_of_not_ge ‹_›

/-- Socket log for one unvalidated path. True counts eligible received bytes,
    false charges every attempted send, including unsuccessful attempts. -/
def charge (c : Credit) (row : Bool × Nat) : Credit :=
  if row.1 then ⟨c.received + row.2, c.sent⟩ else ⟨c.received, c.sent + row.2⟩

def accountsFrom (c : Credit) : List (Bool × Nat) → Bool
  | [] => true
  | row :: rows =>
    let next := charge c row
    if Bounded next then accountsFrom next rows else false

def accounts := accountsFrom ⟨0, 0⟩

def pathEvent (p : Path) (row : Bool × Nat) : Event :=
  if row.1 then .receive p row.2 else .send p row.2

/-- Every checked prefix charges the same bytes as the reference ledger.
    In particular, no attempted send disappears behind a denied transition. -/
theorem checked_prefix_matches (p : Path) (rows : List (Bool × Nat)) (n : Nat)
    (ok : accounts rows = true) :
    (rows.take n).foldl charge ⟨0, 0⟩ =
      (((rows.map (pathEvent p)).take n).foldl step (fun _ => ⟨0, 0⟩)) p := by
  suffices go : ∀ (xs : List (Bool × Nat)) (k : Nat) (s : Ledger),
      accountsFrom (s p) xs = true →
      (xs.take k).foldl charge (s p) = (((xs.map (pathEvent p)).take k).foldl step s) p from
    go rows n (fun _ => ⟨0, 0⟩) ok
  intro xs
  induction xs with
  | nil => intro k s _; cases k <;> rfl
  | cons row xs ih =>
    intro k s accepted
    cases k with
    | zero => rfl
    | succ k =>
      rw [accountsFrom] at accepted
      split at accepted
      · rename_i fits
        have same : charge (s p) row = step s (pathEvent p row) p := by
          rcases row with ⟨incoming, bytes⟩
          cases incoming
          · exact (if_pos ⟨rfl, fits⟩).symm
          · exact (if_pos rfl).symm
        rw [same] at accepted
        change (xs.take k).foldl charge (charge (s p) row) = _
        rw [same]
        exact ih k _ accepted
      · contradiction

theorem checked_prefix_bounded (rows : List (Bool × Nat)) (n : Nat)
    (ok : accounts rows = true) :
    Bounded ((rows.take n).foldl charge ⟨0, 0⟩) := by
  rw [checked_prefix_matches (0, 0) rows n ok]
  exact every_prefix_bounded _ n (0, 0)

theorem overbudget_trace_rejected :
    accounts [(true, 1200), (false, 3601)] = false := by decide

end RetryProofs
