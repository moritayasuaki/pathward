import OperationProofs
import RuntimeProofs
import UpstreamProofs

open Aeneas Aeneas.Std RustM pathward
namespace ReplacementProofs

/- An epoch names one process lifetime, not a PID or a binary version. Restoring
   an older executable follows the same switch path and starts a fresh epoch.
   Revision numbers name complete KDL digests. The model assumes that reviewed
   binaries interpret the same immutable release consistently. -/
structure Worker where
  epoch : Nat
  binary : Nat
  revision : Nat
  generation : U64
  draining : Bool

def replacement (old : Worker) (serial binary revision : Nat) (sameListener ready accepting : Bool) :
    Worker :=
  match release.drain_incumbent sameListener (decide (revision = old.revision))
      ready accepting old.draining with
  | .ok true => ⟨serial + 1, binary, revision, 1#u64, false⟩
  | _ => old

theorem handoff_or_rollback (old : Worker) (serial bin rev : Nat) (listen ready ack : Bool) :
    let next := replacement old serial bin rev listen ready ack
    next = old ∨ (next.revision = old.revision ∧ next.epoch = serial + 1 ∧
      next.binary = bin ∧ next.generation = 1#u64 ∧ listen = true ∧
      ready = true ∧ ack = true ∧ old.draining = false) := by
  dsimp only [replacement]
  split
  · rename_i gate
    obtain ⟨hl, hr, hp, ha, hd⟩ := (OperationProofs.drain_exact ..).mp gate
    exact .inr ⟨of_decide_eq_true hr, rfl, rfl, rfl, hl, hp, ha, hd⟩
  · exact .inl rfl

theorem mismatched_revision_rejected (old : Worker) (serial bin rev : Nat) (listen ready ack : Bool)
    (hne : rev ≠ old.revision) : replacement old serial bin rev listen ready ack = old := by
  unfold replacement
  split
  · rename_i gate
    exact (hne (of_decide_eq_true ((OperationProofs.drain_exact ..).mp gate).2.1)).elim
  · rfl

/-- A failed preflight leaves the incumbent alone. A successful replacement
    models the supervisor's decision to drain. In-flight work can continue. -/
inductive Control (serial : Nat) : Worker → Option Nat → Worker → Option Nat → Nat → Prop
  | reload (w : Worker) (revision : Nat) (expected next : U64) (prepared identity isolated : Bool)
      (result : runtime.commit_generation w.generation expected prepared identity isolated
        w.draining = ok next) :
      Control serial w none (if next = w.generation then w else
        { w with generation := next, revision }) none serial
  | stage (w : Worker) (binary revision : Nat)
      (running : w.draining = false) (same : revision = w.revision) :
      Control serial w none w (some binary) serial
  | switch (w : Worker) (binary : Nat) (ack : Bool) :
      Control serial w (some binary) (replacement w serial binary w.revision true true ack)
        none (serial + 1)
  | reject (w : Worker) : Control serial w none w none serial
  | stop (w : Worker) : Control serial w none { w with draining := true } none serial

theorem revision_change_requires_reload {a b : Worker} {serial last : Nat} {p q : Option Nat}
    (step : Control serial a p b q last)
    (changed : b.revision ≠ a.revision) :
    b.epoch = a.epoch ∧ b.binary = a.binary ∧ a.draining = false ∧
      b.generation.val = a.generation.val + 1 := by
  cases step with
  | reload revision expected next prepared identity isolated result =>
    split at changed
    · exact (changed rfl).elim
    · rename_i diff
      have valid : RuntimeProofs.commitPolicy a.generation expected prepared identity isolated
          a.draining := by
        by_contra denied
        rw [RuntimeProofs.failed_retains _ _ _ _ _ _ denied] at result
        cases result
        exact diff rfl
      obtain ⟨n, hn, progress⟩ := RuntimeProofs.commit_contract a.generation expected prepared
        identity isolated a.draining
      rw [result] at hn
      cases hn
      rw [if_neg diff]
      rw [if_pos valid] at progress
      exact ⟨rfl, rfl, valid.2.2.2.1, progress⟩
  | switch binary ack =>
    rcases handoff_or_rollback a serial binary a.revision true true ack with eq | h
    · exact (changed (congrArg Worker.revision eq)).elim
    · exact (changed h.1).elim
  | reject | stop | stage => exact (changed rfl).elim

/-- Wait is the only effect known to have accepted no bytes and still eligible
    to attempt a first write. Errors and zero writes conservatively consume it. -/
def charge : upstream.FirstIo → Bool
  | .Wait => false
  | .Written _ | .Failed => true

theorem first_effect_balance {W : Type} (writer : upstream.FirstWriter W)
    (members : Slice U32) (idx : Usize) (gate : upstream.FirstWriteGate) (sent spent : Bool)
    (event : upstream.FirstIo) (w w' : W)
    (out : upstream.guarded_first_write writer members idx gate sent w =
      ok (some event, spent, w')) :
    sent.toNat + (charge event).toNat = spent.toNat := by
  have permit := UpstreamProofs.effect_result_requires_permission writer members idx gate sent
    w event spent w' out
  rw [UpstreamProofs.allowed_executes_one_write writer members idx gate sent w permit] at out
  have fresh := permit.2.2.2.2.2.1
  subst sent
  cases io : writer.write_once w with
  | div | fail => rw [io] at out; cases out
  | ok pair =>
    rcases pair with ⟨outcome, next⟩
    rw [io, bind_tc_ok] at out
    cases outcome with
    | Wait | Failed => cases out; rfl
    | Written n =>
      by_cases zero : n.val = 0
      · have hf : (ok (some upstream.FirstIo.Failed, true, next)) = ok (some event, spent, w') := by
          simpa [zero] using out
        cases hf
        rfl
      · have hw : ok (some (.Written n), true, next) = ok (some event, spent, w') := by
          cases hn : n.val with
          | zero => exact (zero hn).elim
          | succ => simpa [hn] using out
        cases hw
        rfl

/- A pool dispatch is the extracted effect itself. For single upstream
   connections the adapter's one call with terminal failure is modeled by
   begin_dispatch. No application submission occurs on a connect-only failure
   or a separate read-only discovery probe. -/
inductive Attempt : Bool → Bool → Bool → Prop
  | pool {W : Type} (writer : upstream.FirstWriter W) (members : Slice U32)
      (idx : Usize) (gate : upstream.FirstWriteGate) (sent spent : Bool)
      (event : upstream.FirstIo) (w w' : W)
      (out : upstream.guarded_first_write writer members idx gate sent w =
        ok (some event, spent, w')) : Attempt sent (charge event) spent
  | fixed (sent spent : Bool) (out : upstream.begin_dispatch sent = ok (true, spent)) :
      Attempt sent true spent

theorem attempt_balance {sent billed spent : Bool} (attempt : Attempt sent billed spent) :
    sent.toNat + billed.toNat = spent.toNat := by
  cases attempt with
  | pool writer members idx gate _ _ event w w' out =>
      exact first_effect_balance writer members idx gate sent spent event w w' out
  | fixed _ _ out => cases sent <;> cases spent <;> first | rfl | cases out

structure Request where
  method : Slice U8
  host : Slice U8
  target : Slice U8

/-- Snapshot data and route predicates for this request. The root denotes
    the pinned file authority. Only the ordinary grant is modeled here. -/
structure Policy where
  root : Nat
  host : Slice U8
  files : Slice rules.Publication
  valid : Bool
  denied : Bool
  localPath : Bool
  redirect : Bool
  proxy : Bool

def route (p : Policy) : RustM routing.Route :=
  routing.select p.valid p.denied p.localPath p.redirect p.proxy

structure Ticket where
  owner : Worker
  request : Request

abbrev View := Nat → Request → Policy

def policy (view : View) (ticket : Ticket) : Policy :=
  view ticket.owner.revision ticket.request

/-- Historical request IDs are unique across workers. Entries remain as ghost
    records after cancellation or completion. Neither request transfer nor
    replay of a request from storage is part of the supervisor protocol. -/
structure World where
  active : Worker
  pending : Option Nat
  serial : Nat
  slots : Nat → Option (Ticket × Bool)

/-- Between sending A and reading its acknowledgment either accept loop
    can own the request. Rejecting the candidate consumes its serial too. -/
def candidate (s : World) (binary : Nat) : Worker :=
  ⟨s.serial + 1, binary, s.active.revision, 1#u64, false⟩

inductive Source (s : World) : Worker → Prop
  | incumbent : Source s s.active
  | overlap (binary : Nat) (staged : s.pending = some binary) : Source s (candidate s binary)

def put (s : World) (id : Nat) (t : Ticket) (sent : Bool) : World :=
  { s with slots := fun k => if k = id then some (t, sent) else s.slots k }

def pinned (s : World) (id : Nat) (t : Ticket) : Prop := ∃ sent, s.slots id = some (t, sent)

def balance (s : World) (id : Nat) : Nat := match s.slots id with
  | none => 0
  | some (_, sent) => sent.toNat

inductive Observation where
  | change
  | bind (id : Nat)
  | grant (id epoch root : Nat) (g : serving.Grant)
  | dispatch (id epoch : Nat) (billed : Bool)

/-- Project arbitrary concurrent work onto binding a snapshot, file grants and
    first-write effects. Payload continuations on the same socket are not
    new first writes. The supervisor only passes a listening socket. -/
inductive Step (view : View) (s : World) : Observation → World → Prop
  | change (next : Worker) (pending : Option Nat) (last : Nat)
      (moved : Control s.serial s.active s.pending next pending last) :
      Step view s .change { s with active := next, pending, serial := last }
  | bind (id : Nat) (request : Request) (owner : Worker) (source : Source s owner)
      (running : s.active.draining = false) (fresh : s.slots id = none) :
      Step view s (.bind id) (put s id ⟨owner, request⟩ false)
  | grant (id : Nat) (t : Ticket) (g : serving.Grant) (pin : pinned s id t)
      (localRoute : route (policy view t) = ok .Static)
      (granted : serving.authorize t.request.method t.request.host (policy view t).host
        t.request.target (policy view t).files = ok (some g)) :
      Step view s (.grant id t.owner.epoch (policy view t).root g) s
  | dispatch (id : Nat) (t : Ticket) (sent billed spent : Bool)
      (pin : s.slots id = some (t, sent)) (remote : route (policy view t) = ok .Proxy)
      (attempt : Attempt sent billed spent) :
      Step view s (.dispatch id t.owner.epoch billed) (put s id t spent)

inductive History (view : View) : World → List Observation → World → Prop
  | start (s : World) : History view s [] s
  | more {s m t e es} (first : Step view s e m) (rest : History view m es t) :
      History view s (e :: es) t

def debit (id : Nat) : Observation → Nat
  | .dispatch j _ billed => if id = j then billed.toNat else 0
  | _ => 0

def submissions (id : Nat) : List Observation → Nat
  | [] => 0
  | e :: es => debit id e + submissions id es

variable {view : View} {s u : World} {e : Observation} {es : List Observation}
  {id : Nat} {t : Ticket}

theorem step_balance (step : Step view s e u) (id : Nat) :
    balance s id + debit id e = balance u id := by
  cases step with
  | change | grant => rfl
  | bind j _ _ _ _ fresh =>
    by_cases same : id = j
    · subst j
      simp [balance, debit, put, fresh]
    · simp [balance, debit, put, same]
  | dispatch j t sent billed spent pin _ attempt =>
    by_cases same : id = j
    · subst j
      simpa [balance, debit, put, pin] using attempt_balance attempt
    · simp [balance, debit, put, same]

theorem history_balance (h : History view s es u) (id : Nat) :
    balance s id + submissions id es = balance u id := by
  induction h with
  | start => rfl
  | more first _ ih =>
    rw [submissions, ← Nat.add_assoc, step_balance first, ih]

theorem submission_budget (h : History view s es u) (id : Nat) :
    balance s id + submissions id es ≤ 1 := by
  rw [history_balance h id]
  unfold balance
  cases u.slots id with
  | none => exact Nat.zero_le _
  | some p =>
    rcases p with ⟨_, b⟩
    cases b
    · exact Nat.zero_le _
    · exact Nat.le_refl _

theorem at_most_one_submission (h : History view s es u) (id : Nat) :
    submissions id es ≤ 1 := Nat.le_trans (Nat.le_add_left ..) (submission_budget h id)

theorem no_replay_after_write (h : History view s es u) (spent : s.slots id = some (t, true)) :
    submissions id es = 0 := by
  have total := submission_budget h id
  have used : balance s id = 1 := by simp [balance, spent]
  omega

theorem step_preserves_pin (step : Step view s e u) (pin : pinned s id t) :
    pinned u id t := by
  obtain ⟨b, held⟩ := pin
  cases step with
  | change | grant => exact ⟨b, held⟩
  | bind j _ _ _ _ fresh =>
    by_cases same : id = j
    · subst j; rw [fresh] at held; cases held
    · exact ⟨b, by simp [put, same, held]⟩
  | dispatch j ticket _ _ spent current _ _ =>
    by_cases same : id = j
    · subst j
      rw [held] at current
      cases current
      exact ⟨spent, by simp [put]⟩
    · exact ⟨b, by simp [put, same, held]⟩

theorem history_preserves_pin (h : History view s es u) (pin : pinned s id t) :
    pinned u id t := by
  induction h with
  | start => exact pin
  | more first _ ih => exact ih (step_preserves_pin first pin)

theorem event_with_pin (h : History view s es u) (pin : pinned s id t) (seen : e ∈ es) :
    ∃ x y, pinned x id t ∧ Step view x e y := by
  induction h with
  | start => cases seen
  | more first _ ih =>
    cases seen with
    | head => exact ⟨_, _, pin, first⟩
    | tail _ later => exact ih (step_preserves_pin first pin) later

theorem no_rebinding (h : History view s es u) (pin : pinned s id t) :
    Observation.bind id ∉ es := by
  intro seen
  obtain ⟨_, _, ⟨_, held⟩, step⟩ := event_with_pin h pin seen
  cases step with
  | bind _ _ _ _ _ fresh => rw [fresh] at held; cases held

theorem pin_unique {t' : Ticket} (p : pinned s id t) (p' : pinned s id t') :
    t = t' := by
  obtain ⟨_, h⟩ := p
  obtain ⟨_, h'⟩ := p'
  rw [h] at h'
  cases h'
  rfl

theorem grant_from_pinned_publication (h : History view s es u) (pin : pinned s id t)
    {epoch root : Nat} {g : serving.Grant} (seen : Observation.grant id epoch root g ∈ es) :
    let pol := policy view t
    epoch = t.owner.epoch ∧ root = pol.root ∧ pol.valid = true ∧ pol.denied = false ∧
    t.request.host.val = pol.host.val ∧
    (t.request.method.val = ServingProofs.getBytes ∨ t.request.method.val = ServingProofs.headBytes) ∧
    g.send_body = (t.request.method.val == ServingProofs.getBytes) ∧
    RulesProofs.targetCanonical g.target.val = true ∧
    ∃ path, serving.request_path t.request.target = ok (some path) ∧
      PathwardProofs.canonical path.val = true ∧
      ∃ pair ∈ pol.files.val, path.val = pair.path.val ∧ pair.target = g.target := by
  obtain ⟨_, _, held, step⟩ := event_with_pin h pin seen
  cases step with
  | grant _ ticket _ original localRoute granted =>
    have same := pin_unique held original
    subst ticket
    obtain ⟨method, host, send, _⟩ := (ServingProofs.authorize_contract ..).mp granted
    have valid : (policy view t).valid = true := by
      cases hvalid : (policy view t).valid with
      | true => rfl
      | false => unfold route at localRoute; rw [hvalid, RoutingProofs.malformed_denied] at localRoute
                 cases localRoute
    have allow : (policy view t).denied = false := by
      cases hd : (policy view t).denied with
      | false => rfl
      | true => unfold route at localRoute; rw [hd, RoutingProofs.denial_first] at localRoute
                cases localRoute
    exact ⟨rfl, rfl, valid, allow, host, method, send, ServingProofs.granted_target_safe _ _ _ _ _ _ granted⟩

theorem dispatch_from_pinned_route (h : History view s es u) (pin : pinned s id t)
    {epoch : Nat} {billed : Bool} (seen : Observation.dispatch id epoch billed ∈ es) :
    let pol := policy view t
    epoch = t.owner.epoch ∧ pol.valid = true ∧ pol.denied = false ∧
      pol.localPath = false ∧ pol.redirect = false ∧ pol.proxy = true := by
  obtain ⟨_, _, held, step⟩ := event_with_pin h pin seen
  cases step with
  | dispatch _ ticket sent _ _ current remote _ =>
    have same := pin_unique held ⟨sent, current⟩
    subst ticket
    exact ⟨rfl, (RoutingProofs.proxy_contract ..).mp remote⟩

theorem denied_stays_closed (h : History view s es u) (pin : pinned s id t)
    (denied : (policy view t).denied = true) :
    (∀ epoch root g, Observation.grant id epoch root g ∉ es) ∧
    (∀ epoch billed, Observation.dispatch id epoch billed ∉ es) := by
  constructor
  · intro epoch root g seen
    have blocked := (grant_from_pinned_publication h pin seen).2.2.2.1
    rw [denied] at blocked
    cases blocked
  · intro epoch billed seen
    have blocked := (dispatch_from_pinned_route h pin seen).2.2.1
    rw [denied] at blocked
    cases blocked

theorem overlap_pins_incumbent_policy {owner : Worker} (source : Source s owner)
    (request : Request) (projection : View) :
    policy projection ⟨owner, request⟩ = projection s.active.revision request := by
  cases source <;> rfl

theorem rejection_consumes_epoch {binary : Nat} (staged : s.pending = some binary) :
    Step view s .change {s with pending := none, serial := s.serial + 1} := by
  refine Step.change s.active none (s.serial + 1) ?_
  have moved := Control.switch (serial := s.serial) s.active binary false
  have keeps : replacement s.active s.serial binary s.active.revision true true false = s.active := by
    unfold replacement
    rw [OperationProofs.no_early_retirement]
  rw [keeps, ← staged] at moved
  exact moved

theorem rejected_request_isolated {binary : Nat} {request : Request}
    (spent : s.slots id = some (⟨candidate s binary, request⟩, true))
    (h : History view {s with pending := none, serial := s.serial + 1} es u) :
    pinned u id ⟨candidate s binary, request⟩ ∧ Observation.bind id ∉ es ∧
      submissions id es = 0 := by
  have pin : pinned {s with pending := none, serial := s.serial + 1} id
      ⟨candidate s binary, request⟩ := ⟨true, spent⟩
  exact ⟨history_preserves_pin h pin, no_rebinding h pin, no_replay_after_write h spent⟩

/-- A failure of the activation acknowledgment can occur after a first
    application write. Exhibit the whole prefix, including the rejection. -/
theorem dispatch_before_rejection {binary : Nat} (request : Request)
    (staged : s.pending = some binary) (running : s.active.draining = false)
    (fresh : s.slots id = none) (remote : route (view s.active.revision request) = ok .Proxy) :
    ∃ final, History view s [.bind id, .dispatch id (s.serial + 1) true, .change] final ∧
      final.active = s.active ∧ final.pending = none ∧ final.serial = s.serial + 1 ∧
      final.slots id = some (⟨candidate s binary, request⟩, true) := by
  let ticket : Ticket := ⟨candidate s binary, request⟩
  let registered := put s id ticket false
  let written := put registered id ticket true
  have bound : Step view s (.bind id) registered :=
    .bind id request _ (.overlap binary staged) running fresh
  have sent : Step view registered (.dispatch id (s.serial + 1) true) written :=
    .dispatch id ticket false true true (by simp [registered, put]) remote (.fixed false true rfl)
  have refused : Step view written .change {written with pending := none, serial := written.serial + 1} :=
    rejection_consumes_epoch (binary := binary) staged
  exact ⟨_, .more bound (.more sent (.more refused (.start _))), rfl, rfl, rfl,
    by simp [written, put, ticket]⟩

end ReplacementProofs
