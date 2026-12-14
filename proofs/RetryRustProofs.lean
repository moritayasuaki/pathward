import ReleaseProofs
import RetryProofs

open Aeneas Aeneas.Std RustM pathward RetryProofs
namespace RetryRustProofs

/-- Whole milliseconds are clamped before the cast, even for a maximal duration. -/
theorem millis_eq (elapsed : U128) :
    ∃ t, release.capacity_millis elapsed = ok t ∧ t.val = cap 60000 (elapsed.val / 1000000) := by
  obtain ⟨q, hq, value, _⟩ := WP.spec_imp_exists
    (U128.div_bv_spec elapsed (y := 1000000#u128) (by decide))
  change q.val = elapsed.val / 1000000 at value
  rw [← value]
  by_cases high : 60000 ≤ q.val
  · refine ⟨60000#u64, ?_, ?_⟩
    · simp [release.capacity_millis, hq, high]
    · rw [cap, if_pos high]; rfl
  · refine ⟨UScalar.cast .U64 q, ?_, ?_⟩
    · simp [release.capacity_millis, hq, high]
    · rw [cap, if_neg high]
      simp [UScalar.cast_val_eq, UScalarTy.numBits]
      omega

/-- No arithmetic failure or wrap can occur with a live profile and a balance
    up to its burst. The output flag governs the Instant update in Bucket. -/
theorem refill_eq (c r b : U64) (elapsed : U128)
    (rate : r.val ≤ 512) (burst : b.val ≤ 512) (balance : c.val ≤ b.val * 1000) :
    ∃ t moved, release.capacity_refill c r b elapsed = ok (t, moved) ∧
      t.val = cap (b.val * 1000) (c.val + cap 60000 (elapsed.val / 1000000) * r.val) ∧
      moved = decide (0 < cap 60000 (elapsed.val / 1000000)) := by
  obtain ⟨m, hm, mv⟩ := millis_eq elapsed
  have bound : m.val * r.val ≤ 60000 * 512 :=
    Nat.mul_le_mul (mv.symm ▸ balance_bounded _ _) rate
  obtain ⟨amount, ha, av, _⟩ := WP.spec_imp_exists
    (U64.mul_bv_spec (x := m) (y := r) (by rw [U64.max_eq]; omega))
  obtain ⟨total, ht, tv, _⟩ := WP.spec_imp_exists
    (U64.add_bv_spec (x := c) (y := amount) (by rw [U64.max_eq]; omega))
  obtain ⟨limit, hl, lv, _⟩ := WP.spec_imp_exists
    (U64.mul_bv_spec (x := b) (y := 1000#u64) (by simp [U64.max_eq]; omega))
  change limit.val = b.val * 1000 at lv
  have small : c.val ≤ 512000 := by omega
  rw [← mv, ← av, ← tv, ← lv]
  by_cases capped : limit.val ≤ total.val
  · exact ⟨limit, decide (0 < m.val), by
      simp [release.capacity_refill, Nat.not_lt.mpr rate, Nat.not_lt.mpr burst,
        Nat.not_lt.mpr small, hm, ha, ht, hl, capped], if_pos capped |>.symm, rfl⟩
  · exact ⟨total, decide (0 < m.val), by
      simp [release.capacity_refill, Nat.not_lt.mpr rate, Nat.not_lt.mpr burst,
        Nat.not_lt.mpr small, hm, ha, ht, hl, capped], if_neg capped |>.symm, rfl⟩

/-- Compose the listener gate with both debits. g and p are post-refill
    balances when Retry is possible. The other branches skip the buckets. -/
def dispatch (v m : Bool) (g p : U64) : RustM (Action × U64 × U64) := do
  let gate ← release.retry_gate v m
  match gate with
  | .CheckLimits => ok (.checkLimits, g, p)
  | .Ignore => ok (.ignore, g, p)
  | .CheckBudget =>
    let paid ← release.retry_take g p
    match paid with
    | none => ok (.ignore, g, p)
    | some (x, y) => ok (.retry, x, y)

theorem dispatch_eq (v m : Bool) (g p : U64) :
    let action := choose v m g.val p.val
    ∃ x y, dispatch v m g p = ok (action, x, y) ∧
      x.val = debit g.val action ∧ y.val = debit p.val action := by
  cases m with
  | false => cases v <;> exact ⟨g, p, rfl, rfl, rfl⟩
  | true =>
    by_cases global : 1000 ≤ g.val
    · by_cases peer : 1000 ≤ p.val
      · obtain ⟨x, hx, xv, _⟩ := WP.spec_imp_exists
          (U64.sub_bv_spec (x := g) (y := 1000#u64) (by simpa using global))
        obtain ⟨y, hy, yv, _⟩ := WP.spec_imp_exists
          (U64.sub_bv_spec (x := p) (y := 1000#u64) (by simpa using peer))
        exact ⟨x, y, by simp [dispatch, release.retry_gate, release.retry_take,
          Nat.not_lt.mpr global, Nat.not_lt.mpr peer, hx, hy, choose, global, peer],
          by simp [choose, global, peer, debit, challenges, xv],
          by simp [choose, global, peer, debit, challenges, yv]⟩
      · refine ⟨g, p, ?_, ?_, ?_⟩ <;>
          simp [dispatch, release.retry_gate, release.retry_take, Nat.not_lt.mpr global,
            Nat.lt_of_not_ge peer, choose, peer, debit, challenges]
    · refine ⟨g, p, ?_, ?_, ?_⟩ <;>
        simp [dispatch, release.retry_gate, release.retry_take, Nat.lt_of_not_ge global,
          choose, global, debit, challenges]

/-- Observe one bucket's balance in the actual pair. The other balance can
    vary arbitrarily between calls, including when different slots collide. -/
def watch (peer v : Bool) (c other : U64) : RustM (Action × U64) := do
  if peer then
    let (a, _, p) ← dispatch v true other c
    ok (a, p)
  else
    let (a, g, _) ← dispatch v true c other
    ok (a, g)

theorem watch_eq (peer v : Bool) (c other : U64) (increase : Nat) :
    let a := attempt peer c.val ⟨v, true, increase, other.val⟩
    ∃ next, watch peer v c other = ok (a, next) ∧ next.val = debit c.val a := by
  cases peer with
  | false =>
    obtain ⟨x, y, result, left, _⟩ := dispatch_eq v true c other
    exact ⟨x, by simp [watch, result, attempt], left⟩
  | true =>
    obtain ⟨x, y, result, _, right⟩ := dispatch_eq v true other c
    exact ⟨y, by simp [watch, result, attempt], right⟩

/-- One listener lifetime. Each row records a call to RetryBudget.take.
    The adapter supplies a duration since the previous stored Instant. The
    timestamp changes only on the extracted refill flag. A challenge counts
    even if the subsequent call to Quinn fails. -/
inductive Calls (peer : Bool) (r b : U64) : Nat → U64 → List Sample → Nat → Prop where
  | nil (last c) : Calls peer r b last c [] 0
  | cons {last now : Nat} {v : Bool} {c available other next : U64} {moved : Bool}
      {elapsed : U128} {a : Action} {rest count}
      (clock : elapsed.val = now - last)
      (refilled : release.capacity_refill c r b elapsed = ok (available, moved))
      (result : watch peer v available other = ok (a, next))
      (tail : Calls peer r b (if moved then now else last) next rest count) :
      Calls peer r b last c (⟨now, v, other.val⟩ :: rest) (challenges a + count)

/-- The transition model counts exactly the challenges charged by both
    extracted functions. The balance bound is preserved at each call. -/
theorem calls_match {peer : Bool} {r b c : U64} {last count : Nat} {es : List Sample}
    (rate : r.val ≤ 512) (burst : b.val ≤ 512) (balance : c.val ≤ b.val * 1000)
    (run : Calls peer r b last c es count) :
    count = retryCount peer (b.val * 1000) c.val (trace r.val last es) := by
  induction run with
  | nil => rfl
  | @cons last now v c available other next moved elapsed a rest count clock filled paid tail ih =>
    obtain ⟨t, flag, out, val, movedEq⟩ := refill_eq c r b elapsed rate burst balance
    rw [filled] at out
    cases out
    rw [clock] at val movedEq
    have time : (if moved then now else last) = advance last now := by
      rw [movedEq]
      unfold advance ms
      cases cap 60000 ((now - last) / 1000000) <;> rfl
    obtain ⟨after, chosen, debited⟩ :=
      watch_eq peer v available other (ms last now * r.val)
    rw [paid] at chosen
    cases chosen
    have bound : next.val ≤ b.val * 1000 := by
      rw [debited]
      exact Nat.le_trans (Nat.sub_le _ _) (val.symm ▸ balance_bounded _ _)
    have suffix := ih bound
    rw [time, debited] at suffix
    rw [trace, retryCount]
    change challenges _ + count = challenges (attempt _ (cap _ (_ + ms last now * r.val)) _) + _
    rw [suffix]
    unfold ms
    rw [val]

theorem bucket_eq (shared peer : Bool) :
    ∃ r b c, release.capacity_bucket shared peer = ok (r, b, c) ∧
      r.val ≤ 512 ∧ b.val ≤ 512 ∧ c.val = b.val * 1000 := by
  have rate := ReleaseProofs.capacity_rate_eq shared peer
  have burst := ReleaseProofs.capacity_burst_eq shared peer
  obtain ⟨_, hr, _, hb, _⟩ :=
    ReleaseProofs.capacity_credit_bounded shared peer _ _ rate burst
  generalize (if shared then (if peer then 384#u64 else 512#u64)
    else (if peer then 16#u64 else 128#u64)) = b at burst hb
  obtain ⟨c, hc, cv, _⟩ := WP.spec_imp_exists
    (U64.mul_bv_spec (x := b) (y := 1000#u64) (by simp [U64.max_eq]; omega))
  exact ⟨_, b, c, by simp only [release.capacity_bucket, rate, burst, bind_tc_ok, hc], hr, hb, cv⟩

/-- Per listener or per slot, starting full, for either capacity profile.
    10^9 times challenges ≤ 10^9 times burst + rate times elapsed nanoseconds. -/
theorem configured_retry_bound (shared peer : Bool) (r b c : U64) (start stop count : Nat)
    (es : List Sample)
    (created : release.capacity_bucket shared peer = ok (r, b, c))
    (window : start ≤ stop) (seen : ∀ e ∈ es, e.now ≤ stop)
    (run : Calls peer r b start c es count) :
    1000000 * (1000 * count) ≤ 1000000 * (b.val * 1000) + (stop - start) * r.val := by
  obtain ⟨r', b', c', init, rate, burst, full⟩ := bucket_eq shared peer
  rw [created] at init
  cases init
  rw [calls_match rate burst (Nat.le_of_eq full) run, full]
  exact challenges_by_time peer b.val r.val start stop es window seen

end RetryRustProofs
