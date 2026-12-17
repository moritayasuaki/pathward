import Generated.Pathward

open Aeneas Aeneas.Std RustM pathward

namespace OperationProofs

theorem nonce_retry_exact (used : Bool) (status : U16) (problem fresh deferred : Bool) :
    tls.bad_nonce_retry used status problem fresh deferred = ok true ↔
    used = false ∧ status = 400#u16 ∧ problem = true ∧ fresh = true ∧ deferred = false := by
  cases used <;> cases problem <;> cases fresh <;> cases deferred <;>
    by_cases h : status = 400#u16 <;> simp [tls.bad_nonce_retry, h]

theorem nonce_retry_once (status : U16) (problem fresh deferred : Bool) :
    tls.bad_nonce_retry true status problem fresh deferred = ok false := by rfl

theorem delay_bounds (b hint : U64) :
    ∃ d, tls.renewal_delay b hint = ok d ∧
      60 ≤ d.val ∧ d.val ≤ 86400 ∧ min hint.val 86400 ≤ d.val ∧
      min b.val 3600 ≤ d.val := by
  simp [tls.renewal_delay]
  split_ifs <;> simp_all <;> split_ifs <;> simp_all <;> omega

theorem drain_exact (listener revision ready accepting stopping : Bool) :
    release.drain_incumbent listener revision ready accepting stopping = ok true ↔
      listener = true ∧ revision = true ∧ ready = true ∧ accepting = true ∧ stopping = false := by
  constructor
  · intro h
    cases listener <;> cases revision <;> cases ready <;> cases accepting <;> cases stopping <;>
      first | exact ⟨rfl, rfl, rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl, rfl, rfl⟩
    rfl

theorem no_early_retirement (listener revision ready stopping : Bool) :
    release.drain_incumbent listener revision ready false stopping = ok false := by
  cases listener <;> cases revision <;> cases ready <;> rfl

theorem changed_hosts_exact (dynamic authorized current : Bool) :
    release.activate_hosts false dynamic authorized current = ok true ↔
      dynamic = true ∧ authorized = true ∧ current = true := by
  constructor
  · intro h
    cases dynamic <;> cases authorized <;> cases current <;>
      first | exact ⟨rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl⟩
    rfl

theorem reuse_exact (v finite length keep quiet fresh : Bool) :
    proxy.idle_reuse v finite length keep quiet fresh = ok true ↔
      v = true ∧ finite = true ∧ length = true ∧ keep = true ∧ quiet = true ∧ fresh = true := by
  constructor
  · intro h
    cases v <;> cases finite <;> cases length <;> cases keep <;> cases quiet <;> cases fresh <;>
      first | exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
    rfl

theorem sidecar_exact (original sidecar same stable negotiated ranged : Bool) :
    response.precompressed_allowed original sidecar same stable negotiated ranged = ok true ↔
      original = true ∧ sidecar = true ∧ same = true ∧ stable = true ∧ negotiated = true ∧ ranged = false := by
  constructor
  · intro h
    cases original <;> cases sidecar <;> cases same <;> cases stable <;> cases negotiated <;> cases ranged <;>
      first | exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
    rfl

theorem tunnel_exact (connect ws early framed routed enabled : Bool) :
    streaming.extended_connect connect ws early framed routed enabled = ok true ↔
      connect = true ∧ ws = true ∧ early = false ∧ framed = false ∧ routed = true ∧ enabled = true := by
  constructor
  · intro h
    cases connect <;> cases ws <;> cases early <;> cases framed <;> cases routed <;> cases enabled <;>
      first | exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩ | cases h
  · rintro ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
    rfl

theorem early_cannot_tunnel (connect ws framed routed enabled : Bool) :
    streaming.extended_connect connect ws true framed routed enabled = ok false := by
  cases connect <;> cases ws <;> rfl

end OperationProofs
