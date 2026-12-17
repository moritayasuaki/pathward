import DeliveryProofs

open Aeneas Aeneas.Std RustM pathward

namespace ResourceProofs

/- Project each worker trace onto one independently locked counter family.
Ordinary permits include multiplexed subrequests as well as connections.
A peer is a normalized admission key. A generation is the ordinal of the
reload at acquisition, independent of the request's configuration snapshot.
The waiting queue has one process-wide counter, with no extra peer gate.
We assume serialized counter updates, unique ownership of each list occurrence,
and final release only when the last reference to that charge goes away. -/
inductive Pool where
  | ordinary
  | relay
  | storage
  | waiting

def globalCap (pool : Pool) (shared : Bool) : Nat :=
  match pool with
  | .ordinary => if shared then 256 else 12
  | .relay => 16
  | .storage => 268435456
  | .waiting => 64

def peerCap (pool : Pool) (shared : Bool) : Nat :=
  match pool with
  | .ordinary => if shared then 192 else 6
  | .relay => 8
  | .storage => 201326592
  | .waiting => 64

/-- Each constructor requires success from the actual extracted Rust gate. -/
inductive Grant : Pool → Bool → U64 → U64 → Nat → Prop
  | ordinary (shared : Bool) (g p tokens : U64) (draining : Bool)
      (gate : release.capacity_rejection g p tokens draining shared = ok 0#u64) :
      Grant .ordinary shared g p 1
  | relay (shared : Bool) (g p : U64) (stopped : Bool)
      (gate : streaming.peer_admission g p stopped = ok true) :
      Grant .relay shared g p 1
  | storage (shared : Bool) (g p n : U64) (draining : Bool)
      (gate : delivery.reserve_allowed g p n draining = ok true) :
      Grant .storage shared g p n.val
  | waiting (shared : Bool) (g p : U64)
      (gate : delivery.task_slot g = ok true) :
      Grant .waiting shared g p 1

theorem grant_fits (k : Pool) (shared : Bool) (g p : U64) (n : Nat)
    (gate : Grant k shared g p n) (part : p.val ≤ g.val) :
    g.val + n ≤ globalCap k shared ∧ p.val + n ≤ peerCap k shared := by
  cases gate with
  | ordinary =>
    rename_i tokens draining h
    have h' := (ReleaseProofs.capacity_accepts_exactly _ _ _ _ _).mp h
    simp only [globalCap, peerCap]
    omega
  | relay =>
    rename_i stopped h
    have h' := StreamingProofs.peer_bounded _ _ _ h
    exact ⟨h'.1, h'.2.1⟩
  | storage =>
    rename_i n draining h
    have h' := DeliveryProofs.reserve_bounded _ _ _ _ h
    exact ⟨h'.1, h'.2.1⟩
  | waiting =>
    rename_i h
    have h' := DeliveryProofs.tasks_bounded _ h
    exact ⟨h', by change p.val + 1 ≤ 64; omega⟩

structure Ticket where
  peer : Nat
  generation : Nat
  bytes : Nat
  retained : Bool

def units (k : Pool) (t : Ticket) : Nat :=
  match k with
  | .storage => t.bytes
  | _ => 1

/-- The global row is none. All generations contribute to every row. -/
def bill (k : Pool) (row : Option Nat) (t : Ticket) : Nat :=
  match row with
  | none => units k t
  | some i => if i = t.peer then units k t else 0

def usage (k : Pool) (row : Option Nat) (entries : List Ticket) : Nat :=
  (entries.map (bill k row)).sum

theorem peer_part_of_total (k : Pool) (i : Nat) (entries : List Ticket) :
    usage k (some i) entries ≤ usage k none entries := by
  induction entries with
  | nil => exact Nat.le_refl 0
  | cons e rest ih =>
    unfold usage
    rw [List.map_cons, List.map_cons, List.sum_cons, List.sum_cons]
    refine Nat.add_le_add ?_ ih
    change (if i = e.peer then units k e else 0) ≤ units k e
    split
    · exact Nat.le_refl _
    · exact Nat.zero_le _

structure Book where
  shared : Bool
  generation : Nat
  live : List Ticket
  count : Option Nat → Nat

def empty (shared : Bool) : Book := ⟨shared, 0, [], fun _ => 0⟩

def cap (k : Pool) (shared : Bool) : Option Nat → Nat
  | none => globalCap k shared
  | some _ => peerCap k shared

def Valid (k : Pool) (b : Book) : Prop :=
  ∀ row, b.count row = usage k row b.live ∧ b.count row ≤ cap k b.shared row

/-- Last-owner drop removes one ticket. A successful shrink releases only
the difference. A deferred job keeps the full debit on cancellation. -/
inductive Return : Pool → Ticket → List Ticket → Prop
  | drop (k : Pool) (t : Ticket) : Return k t []
  | shrink (i gen : Nat) (old new : U64)
      (gate : delivery.shrink_allowed old new = ok true) :
      Return .storage ⟨i, gen, old.val, false⟩ [⟨i, gen, new.val, false⟩]
  | cancel (i gen n : Nat) : Return .storage ⟨i, gen, n, false⟩ [⟨i, gen, n, true⟩]

theorem return_never_adds (k : Pool) (t : Ticket) (kept : List Ticket)
    (r : Return k t kept) (row : Option Nat) :
    usage k row kept ≤ bill k row t := by
  cases r with
  | drop => exact Nat.zero_le _
  | shrink i gen old new gate =>
    have h := DeliveryProofs.shrink_cannot_add_credit _ _ gate
    unfold usage
    rw [List.map_cons, List.sum_cons, List.map_nil, List.sum_nil, Nat.add_zero]
    cases row with
    | none => exact h
    | some j =>
      change (if j = i then new.val else 0) ≤ (if j = i then old.val else 0)
      by_cases same : j = i
      · rw [if_pos same, if_pos same]
        exact h
      · rw [if_neg same, if_neg same]
  | cancel =>
    unfold usage
    rw [List.map_cons, List.sum_cons, List.map_nil, List.sum_nil, Nat.add_zero]
    cases row <;> exact Nat.le_refl _

def bookIn (k : Pool) (b : Book) (t : Ticket) : Book :=
  { b with live := t :: b.live, count := fun row => b.count row + bill k row t }

def bookOut (k : Pool) (b : Book) (l r : List Ticket) (t : Ticket) (kept : List Ticket) : Book :=
  { b with
    live := l ++ (kept ++ r)
    count := fun row => b.count row - (bill k row t - usage k row kept) }

inductive Step (k : Pool) : Book → Book → Prop
  | acquire (b : Book) (i n : Nat) (g p : U64)
      (hg : g.val = b.count none) (hp : p.val = b.count (some i))
      (gate : Grant k b.shared g p (units k ⟨i, b.generation, n, false⟩)) :
      Step k b (bookIn k b ⟨i, b.generation, n, false⟩)
  | reclaim (b : Book) (l r : List Ticket) (t : Ticket) (kept : List Ticket)
      (atSlot : b.live = l ++ t :: r) (change : Return k t kept) :
      Step k b (bookOut k b l r t kept)
  | reload (b : Book) (next : Bool)
      (gate : release.capacity_reload_allowed b.shared next = ok true) :
      Step k b { b with shared := next, generation := b.generation + 1 }

theorem step_preserves_accounting (k : Pool) (b c : Book) (step : Step k b c)
    (v : Valid k b) : Valid k c ∧ c.shared = b.shared := by
  cases step with
  | acquire i n g p hg hp gate =>
    have part : p.val ≤ g.val := by
      rw [hg, hp, (v none).1, (v (some i)).1]
      exact peer_part_of_total _ _ _
    obtain ⟨global, peer⟩ := grant_fits _ _ _ _ _ gate part
    refine ⟨fun row => ⟨?_, ?_⟩, rfl⟩
    · simp only [bookIn, (v row).1, usage, List.map_cons, List.sum_cons]
      exact Nat.add_comm _ _
    · cases row with
      | none => rw [hg] at global; exact global
      | some j =>
        by_cases h : j = i
        · subst j
          rw [hp] at peer
          change b.count (some i) + (if i = i then units k ⟨i, b.generation, n, false⟩ else 0)
            ≤ peerCap k b.shared
          rw [if_pos rfl]
          exact peer
        · change b.count (some j) + (if j = i then units k ⟨i, b.generation, n, false⟩ else 0)
            ≤ peerCap k b.shared
          rw [if_neg h, Nat.add_zero]
          exact (v (some j)).2
  | reclaim l r t kept atSlot change =>
    refine ⟨fun row => ⟨?_, ?_⟩, rfl⟩
    · have h := return_never_adds k t kept change row
      have adjust (x y z w : Nat) (hw : w ≤ y) :
          x + (y + z) - (y - w) = x + (w + z) := by omega
      simp only [bookOut, (v row).1, atSlot, usage, List.map_append, List.map_cons,
        List.sum_append, List.sum_cons]
      exact adjust (usage k row l) (bill k row t) (usage k row r) (usage k row kept) h
    · exact Nat.le_trans (Nat.sub_le (b.count row) (bill k row t - usage k row kept)) (v row).2
  | reload next gate =>
    have h := ReleaseProofs.capacity_reload_unchanged _ _ gate
    subst next
    exact ⟨v, rfl⟩

inductive Reach (k : Pool) (shared : Bool) : Book → Prop
  | boot : Reach k shared (empty shared)
  | next {b c : Book} (past : Reach k shared b) (step : Step k b c) : Reach k shared c

theorem every_prefix_accounted (k : Pool) (shared : Bool) (b : Book)
    (trace : Reach k shared b) : Valid k b ∧ b.shared = shared := by
  induction trace with
  | boot => exact ⟨fun _ => ⟨rfl, Nat.zero_le _⟩, rfl⟩
  | next past step ih =>
    obtain ⟨v, h⟩ := step_preserves_accounting _ _ _ step ih.1
    exact ⟨v, h.trans ih.2⟩

theorem aggregate_bound (k : Pool) (shared : Bool) (b : Book) (row : Option Nat)
    (trace : Reach k shared b) : usage k row b.live ≤ cap k shared row := by
  obtain ⟨v, h⟩ := every_prefix_accounted _ _ _ trace
  rw [← (v row).1, ← h]
  exact (v row).2

/-- Two live workers have independent budgets, including during the drain.
This assumes the supervisor never overlaps more than two serving processes. -/
theorem overlap_bound (k : Pool) (shared : Bool) (old new : Book) (row : Option Nat)
    (a : Reach k shared old) (b : Reach k shared new) :
    usage k row (old.live ++ new.live) ≤ cap k shared row + cap k shared row := by
  have ha := aggregate_bound _ _ _ row a
  have hb := aggregate_bound _ _ _ row b
  simp only [usage, List.map_append, List.sum_append]
  exact Nat.add_le_add ha hb

theorem count_units (k : Pool) (xs : List Ticket) (one : ∀ t, units k t = 1) :
    usage k none xs = xs.length := by
  induction xs with
  | nil => rfl
  | cons t rest ih =>
    simp only [usage, List.map_cons, List.sum_cons, List.length_cons] at ih ⊢
    rw [ih, Nat.add_comm]
    exact congrArg (rest.length + ·) (one t)

theorem concurrency_by_worker (shared : Bool) (ordinary relay waiting : Book)
    (a : Reach .ordinary shared ordinary) (r : Reach .relay shared relay)
    (q : Reach .waiting shared waiting) :
    ordinary.live.length ≤ (if shared then 256 else 12) ∧
    relay.live.length ≤ 16 ∧ waiting.live.length ≤ 64 := by
  have ha := aggregate_bound _ _ _ none a
  have hr := aggregate_bound _ _ _ none r
  have hq := aggregate_bound _ _ _ none q
  rw [count_units .ordinary _ (fun _ => rfl)] at ha
  rw [count_units .relay _ (fun _ => rfl)] at hr
  rw [count_units .waiting _ (fun _ => rfl)] at hq
  exact ⟨ha, hr, hq⟩

/-- A cancelled request can outlive its connection in a file worker. No
second shrink or cancellation can take this occurrence's reservation. -/
theorem retained_until_drop (i gen n : Nat) (kept : List Ticket)
    (r : Return .storage ⟨i, gen, n, true⟩ kept) : kept = [] := by
  cases r
  rfl

theorem cancellation_keeps_credit (b : Book) (l r : List Ticket) (i gen n : Nat)
    (row : Option Nat) :
    (bookOut .storage b l r ⟨i, gen, n, false⟩ [⟨i, gen, n, true⟩]).count row =
      b.count row := by
  let live : Ticket := ⟨i, gen, n, false⟩
  let retained : Ticket := ⟨i, gen, n, true⟩
  have same : bill .storage row live = bill .storage row retained := by cases row <;> rfl
  change b.count row - (bill .storage row live - usage .storage row [retained]) = b.count row
  unfold usage
  rw [List.map_cons, List.sum_cons, List.map_nil, List.sum_nil, Nat.add_zero,
    same, Nat.sub_self, Nat.sub_zero]

theorem release_exact (k : Pool) (b : Book) (l r : List Ticket) (t : Ticket)
    (row : Option Nat) (v : Valid k b) (atSlot : b.live = l ++ t :: r) :
    (bookOut k b l r t []).count row + bill k row t = b.count row := by
  have enough : bill k row t ≤ b.count row := by
    rw [(v row).1, atSlot]
    unfold usage
    rw [List.map_append, List.sum_append, List.map_cons, List.sum_cons]
    exact Nat.le_trans (Nat.le_add_right _ _) (Nat.le_add_left _ _)
  change b.count row - (bill k row t - usage k row []) + bill k row t = b.count row
  unfold usage
  rw [List.map_nil, List.sum_nil, Nat.sub_zero]
  exact Nat.sub_add_cancel enough

/- Logical byte components for a chosen set of live delivery reservations.
One file reservation covers two disjoint blocks and one transfer chunk.
An upstream response may need two body copies while being assembled. Once
shrunk, a prepared buffer is charged only its head and boxed body lengths.
Other tickets can be omitted from the measured subset while still debiting
the full ledger. These bounds exclude allocator overhead, task stacks, caches,
additional protocol copies, kernel queues, and uncharged memory. -/
inductive Payload : Nat → Nat → Prop
  | ignored (credit : Nat) : Payload credit 0
  | prepared (head body : Nat) : Payload (head + body) (head + body)
  | file (head count current ahead chunk : Nat)
      (now : current ≤ 65536) (next : ahead ≤ 65536) (distinct : current + ahead ≤ count)
      (transfer : chunk ≤ 16384) (fromBlock : chunk ≤ current) :
      Payload (head + (min count 131072 + min count 16384)) (head + current + ahead + chunk)
  | upstream (head : Nat) (body credit : U64) (bounded : head ≤ 262144)
      (gate : delivery.response_storage body credit = ok true) :
      Payload credit.val (head + 2 * body.val)

theorem payload_fits (credit bytes : Nat) (h : Payload credit bytes) : bytes ≤ credit := by
  cases h with
  | ignored => exact Nat.zero_le _
  | prepared => exact Nat.le_refl _
  | file head count current ahead chunk now next distinct transfer fromBlock =>
    rw [Nat.add_assoc head, Nat.add_assoc head]
    exact Nat.add_le_add (Nat.le_refl _) (Nat.add_le_add
      (Nat.le_min.mpr ⟨distinct, Nat.add_le_add now next⟩)
      (Nat.le_min.mpr ⟨Nat.le_trans fromBlock (Nat.le_trans (Nat.le_add_right _ _) distinct), transfer⟩))
  | upstream head body credit bounded gate =>
    have bound := DeliveryProofs.response_storage_covers_copies _ _ gate
    rw [Nat.add_comm]
    exact Nat.le_trans (Nat.add_le_add (Nat.le_refl _) bounded) bound.1

/-- Each reservation may contribute once, even when several owners hold it. -/
inductive Components : List Ticket → Nat → Prop
  | empty : Components [] 0
  | add (t : Ticket) (rest : List Ticket) (bytes others : Nat)
      (covered : Payload t.bytes bytes) (tail : Components rest others) :
      Components (t :: rest) (bytes + others)

theorem components_fit (xs : List Ticket) (n : Nat) (counted : Components xs n) :
    n ≤ usage .storage none xs := by
  induction counted with
  | empty => exact Nat.le_refl _
  | add t rest bytes others covered tail ih =>
    simp only [usage, List.map_cons, List.sum_cons, bill, units] at ih ⊢
    exact Nat.add_le_add (payload_fits _ _ covered) ih

theorem charged_memory_one_worker (shared : Bool) (b : Book) (n : Nat)
    (trace : Reach .storage shared b) (measured : Components b.live n) :
    n ≤ 268435456 :=
  Nat.le_trans (components_fit _ _ measured) (aggregate_bound _ _ _ none trace)

theorem charged_memory_during_handoff (shared : Bool) (old new : Book) (n : Nat)
    (a : Reach .storage shared old) (b : Reach .storage shared new)
    (measured : Components (old.live ++ new.live) n) : n ≤ 268435456 + 268435456 :=
  Nat.le_trans (components_fit _ _ measured) (overlap_bound _ _ _ _ none a b)

end ResourceProofs
