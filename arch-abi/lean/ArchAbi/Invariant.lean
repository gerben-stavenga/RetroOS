import ArchAbi.Spec

/-!
# Part II — Global Machine Invariants (`ArchAbi.Invariant`)

`ValidState` is the inductive invariant maintained across **every** `ArchOp` — on both
success and failure/retry paths. It formalizes six guarantees that kernel code can rely on
unconditionally at every point in execution:

1. **`active_live`**: the current `s.active` space always has lifecycle `.active`.
2. **`active_unique`**: at most one address space is `.active` on a core at any time.
3. **`dead_spaces_empty`**: every `.uncreated` and `.destroyed` space has `.absent` everywhere.
4. **`mapped_addrs_valid`**: no non-absent mapping ever exists outside `validUserPage`.
5. **`shared_is_shared_resource`**: every `.shared` mapping references a `.sharedResource`
   resource in `s.ledger` — never a caller-owned resource.
6. **`canonical_shared_data`**: all nonshared entries are the same zero placeholder.
   The abstract machine does not store the contents of caller-owned memory.

> **Guidance for Kernel Authors — What You Must Uphold vs. What `arch` Guarantees**
>
> - **Kernel precondition**: when installing a `.shared` mapping via `replace_mappings` or
>   `fill_mappings`, only pass physical frames marked `.sharedResource` (e.g., VGA/framebuffer
>   or explicit IPC/DMA apertures). Unauthorized frames are rejected with
>   `MappingError::InvalidFrame`.
> - **Backend guarantee**: `init_valid`, `step_preserves_valid`, and
>   `runAbstract_preserves_valid` prove that no sequence of operations can ever break
>   `ValidState`, even across partial `NeedPages` failures or invalid-address errors.
-/

namespace ArchAbi.Invariant

open ArchAbi.Spec ArchAbi.Machine

/-- Global inductive invariant on `ArchAbi.Machine.MachineState`. -/
structure ValidState {SpaceId Regs Fx Data : Type}
    (s : MachineState SpaceId Regs Fx Data) : Prop where
  active_live :
    s.lifecycle s.active = .active
  active_unique :
    ∀ sid, s.lifecycle sid = .active → sid = s.active
  dead_spaces_empty :
    ∀ sid va, (s.lifecycle sid = .uncreated ∨ s.lifecycle sid = .destroyed) →
      s.spaces sid va = .absent
  mapped_addrs_valid :
    ∀ sid va, s.spaces sid va ≠ .absent → validUserPage va
  shared_is_shared_resource :
    ∀ sid va acc nx f, s.spaces sid va = .shared acc nx f →
      s.ledger f = .sharedResource
  canonical_shared_data :
    ∀ f, s.ledger f ≠ .sharedResource → s.sharedRam f = s.zeroData

/-- Corollary: in any valid state, no shared mapping ever aliases a caller-owned resource. -/
theorem valid_shared_not_caller {SpaceId Regs Fx Data : Type}
    {s : MachineState SpaceId Regs Fx Data} (hv : ValidState s)
    {sid : SpaceId} {va : BitVec 64} {acc : Access} {nx : Bool} {f : BitVec 64}
    (hm : s.spaces sid va = .shared acc nx f) :
    s.ledger f ≠ .callerOwned := by
  rw [hv.shared_is_shared_resource sid va acc nx f hm]
  intro h; cases h

/-- Canonical empty initial machine state (witnesses non-vacuity of `ValidState`). -/
def initMachineState {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId) :
    MachineState SpaceId Regs Fx Data where
  active    := initActive
  lifecycle := fun sid => if sid = initActive then .active else .uncreated
  spaces    := fun _ _ => .absent
  sharedRam := fun _ => zeroData
  ledger    := initLedger
  zeroData  := zeroData
  regs      := initRegs
  fx        := initFx

theorem init_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (initActive : SpaceId) (zeroData : Data) (initRegs : Regs) (initFx : Fx)
    (initLedger : BitVec 64 → FrameOwner SpaceId) :
    ValidState (initMachineState initActive zeroData initRegs initFx initLedger) where
  active_live := by simp [initMachineState]
  active_unique := by
    intro sid h
    simp only [initMachineState] at h
    split at h
    · assumption
    · cases h
  dead_spaces_empty := by intro _ _ _; rfl
  mapped_addrs_valid := by intro _ _ h; exact absurd rfl h
  shared_is_shared_resource := by intro _ _ _ _ _ h; cases h
  canonical_shared_data := by intro _ _; rfl

-- ============================================================================
-- Helper preservation lemmas
-- ============================================================================

theorem setActivePage_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {s : MachineState SpaceId Regs Fx Data} (hv : ValidState s)
    {va : BitVec 64} {m : Mapping Data}
    (hva : m ≠ .absent → validUserPage va)
    (hauth : authorizedMapping s m) :
    ValidState (setActivePage s va m) where
  active_live := hv.active_live
  active_unique := hv.active_unique
  dead_spaces_empty := by
    intro sid a hdead
    simp only [setActivePage] at hdead ⊢
    split
    · next h =>
      rcases h with ⟨rfl, _⟩
      rcases hdead with h1 | h1 <;> (rw [hv.active_live] at h1; cases h1)
    · exact hv.dead_spaces_empty sid a hdead
  mapped_addrs_valid := by
    intro sid a hne
    simp only [setActivePage] at hne
    split at hne
    · next h =>
      rcases h with ⟨_, rfl⟩
      exact hva hne
    · exact hv.mapped_addrs_valid sid a hne
  shared_is_shared_resource := by
    intro sid a acc nx f hm
    simp only [setActivePage] at hm ⊢
    split at hm
    · rw [hm] at hauth
      exact hauth
    · exact hv.shared_is_shared_resource sid a acc nx f hm
  canonical_shared_data := hv.canonical_shared_data

theorem applyGuestOp_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {s : MachineState SpaceId Regs Fx Data} (hv : ValidState s) (op : GuestOp Data) :
    ValidState (applyGuestOp s op) := by
  cases op with
  | nop => exact hv
  | trap => exact hv
  | write va val =>
    simp only [applyGuestOp]
    cases hm : s.spaces s.active va with
    | absent => exact hv
    | intercepted => exact hv
    | reserved acc nx =>
      cases acc with
      | noAccess | readOnly => exact hv
      | writable =>
        exact setActivePage_preserves_valid hv
          (fun _ => hv.mapped_addrs_valid s.active va (by rw [hm]; intro h; cases h))
          trivial
    | privatePage acc nx _ =>
      cases acc with
      | noAccess | readOnly => exact hv
      | writable =>
        exact setActivePage_preserves_valid hv
          (fun _ => hv.mapped_addrs_valid s.active va (by rw [hm]; intro h; cases h))
          trivial
    | shared acc nx frame =>
      cases acc with
      | noAccess | readOnly => exact hv
      | writable =>
        exact {
          active_live := hv.active_live
          active_unique := hv.active_unique
          dead_spaces_empty := hv.dead_spaces_empty
          mapped_addrs_valid := hv.mapped_addrs_valid
          shared_is_shared_resource := hv.shared_is_shared_resource
          canonical_shared_data := by
            intro f hf
            have hne : f ≠ frame := by
              intro heq; subst f
              exact hf (hv.shared_is_shared_resource s.active va .writable nx frame hm)
            simp [hne, hv.canonical_shared_data f hf]
        }

theorem applyGuestOps_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (ops : List (GuestOp Data)) (hv : ValidState s) :
    ValidState (applyGuestOps s ops) := by
  induction ops generalizing s with
  | nil => exact hv
  | cons op rest ih => exact ih _ (applyGuestOp_preserves_valid hv op)

theorem replacePrefix_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat)
    (hv : ValidState s) :
    ValidState (replacePrefix s start entries limit idx).1 := by
  induction entries generalizing s limit idx with
  | nil => exact hv
  | cons e rest ih =>
    simp only [replacePrefix]
    cases limit with
    | some k =>
      cases k with
      | zero => exact hv
      | succ k' =>
        by_cases hva : isValidUserPage (pageAddr start idx) = true
        · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          by_cases hauth : isAuthorized s e = true
          · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            have hvalidva : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
            have hauthP : authorizedMapping s e := by
              cases e with
              | shared _ _ f => simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
              | _ => trivial
            exact ih _ _ _ (setActivePage_preserves_valid hv (fun _ => hvalidva) hauthP)
          · simp [hauth, hv]
        · simp [hva, hv]
    | none =>
      by_cases hva : isValidUserPage (pageAddr start idx) = true
      · simp only [hva, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        by_cases hauth : isAuthorized s e = true
        · simp only [hauth, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hvalidva : validUserPage (pageAddr start idx) := (isValidUserPage_iff _).mp hva
          have hauthP : authorizedMapping s e := by
            cases e with
            | shared _ _ f => simp [isAuthorized, authorizedMapping] at hauth ⊢; exact hauth
            | _ => trivial
          exact ih _ _ _ (setActivePage_preserves_valid hv (fun _ => hvalidva) hauthP)
        · simp [hauth, hv]
      · simp [hva, hv]

theorem editOnePage_authorized {SpaceId Regs Fx Data : Type}
    {s : MachineState SpaceId Regs Fx Data} (hv : ValidState s)
    (va : BitVec 64) (edit : EditKind) :
    authorizedMapping s (editOnePage s.zeroData s.sharedRam edit (s.spaces s.active va)) := by
  cases edit with
  | reserveZero _ _ _ => trivial
  | commitZero => trivial
  | discard =>
    cases hm : s.spaces s.active va <;> trivial
  | protect _ _ _ =>
    cases hm : s.spaces s.active va with
    | shared acc nx f => exact hv.shared_is_shared_resource s.active va acc nx f hm
    | _ => trivial
  | makePrivate =>
    cases hm : s.spaces s.active va <;> trivial

theorem editPrefix_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat)
    (hv : ValidState s)
    (hrange : ∀ k, k < rem → validUserPage (pageAddr start (idx + k))) :
    ValidState (editPrefix s start edit rem limit idx).1 := by
  induction rem generalizing s limit idx with
  | zero => exact hv
  | succ r ih =>
    simp only [editPrefix]
    have hva : validUserPage (pageAddr start idx) := by
      have h0 := hrange 0 (Nat.zero_lt_succ r)
      simpa using h0
    have hnextRange : ∀ k, k < r → validUserPage (pageAddr start (idx + 1 + k)) := by
      intro k hk
      have h := hrange (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    cases limit with
    | some k =>
      cases k with
      | zero => exact hv
      | succ k' =>
        have hv1 := setActivePage_preserves_valid hv (fun _ => hva)
          (editOnePage_authorized hv (pageAddr start idx) edit)
        exact ih _ _ _ hv1 hnextRange
    | none =>
      have hv1 := setActivePage_preserves_valid hv (fun _ => hva)
        (editOnePage_authorized hv (pageAddr start idx) edit)
      exact ih _ _ _ hv1 hnextRange

theorem snapshotRange_authorized {SpaceId Regs Fx Data : Type}
    {s : MachineState SpaceId Regs Fx Data} (hv : ValidState s)
    (src : BitVec 64) (count : Nat) :
    ∀ e ∈ snapshotRange s src count, authorizedMapping s e := by
  induction count with
  | zero => simp [snapshotRange]
  | succ n ih =>
    intro e he
    simp only [snapshotRange, List.mem_append, List.mem_singleton] at he
    rcases he with h1 | rfl
    · exact ih e h1
    · cases hm : s.spaces s.active (pageAddr src n) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial

theorem writeEntries_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat)
    (hv : ValidState s)
    (hrange : ∀ k, k < entries.length → validUserPage (pageAddr dst (idx + k)))
    (hauth : ∀ e ∈ entries, authorizedMapping s e) :
    ValidState (writeEntries s dst entries idx) := by
  induction entries generalizing s idx with
  | nil => exact hv
  | cons e rest ih =>
    simp only [writeEntries]
    have hva : validUserPage (pageAddr dst idx) := by
      have h0 := hrange 0 (by simp)
      simpa using h0
    have hv1 := setActivePage_preserves_valid hv (fun _ => hva) (hauth e (by simp))
    refine ih _ (idx + 1) hv1 ?_ ?_
    · intro k hk
      have h := hrange (k + 1) (by simp; omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    · intro e' he'
      exact hauth e' (by simp [he'])

theorem swapPairs_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (a b : BitVec 64)
    (rem idx : Nat) (hv : ValidState s)
    (ha : ∀ k, k < rem → validUserPage (pageAddr a (idx + k)))
    (hb : ∀ k, k < rem → validUserPage (pageAddr b (idx + k))) :
    ValidState (swapPairs s a b rem idx) := by
  induction rem generalizing s idx with
  | zero => exact hv
  | succ r ih =>
    simp only [swapPairs]
    have hva : validUserPage (pageAddr a idx) := by simpa using ha 0 (Nat.zero_lt_succ r)
    have hvb : validUserPage (pageAddr b idx) := by simpa using hb 0 (Nat.zero_lt_succ r)
    have hauthA : authorizedMapping s (s.spaces s.active (pageAddr a idx)) := by
      cases hm : s.spaces s.active (pageAddr a idx) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    have hauthB : authorizedMapping s (s.spaces s.active (pageAddr b idx)) := by
      cases hm : s.spaces s.active (pageAddr b idx) with
      | shared acc nx f => exact hv.shared_is_shared_resource _ _ _ _ _ hm
      | _ => trivial
    have hv1 := setActivePage_preserves_valid hv (fun _ => hva) hauthB
    have hauthA1 : authorizedMapping (setActivePage s (pageAddr a idx) (s.spaces s.active (pageAddr b idx)))
        (s.spaces s.active (pageAddr a idx)) := hauthA
    have hv2 := setActivePage_preserves_valid hv1 (fun _ => hvb) hauthA1
    refine ih _ (idx + 1) hv2 ?_ ?_
    · intro k hk
      have h := ha (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h
    · intro k hk
      have h := hb (k + 1) (by omega)
      have heq : idx + (k + 1) = idx + 1 + k := by omega
      rwa [heq] at h

theorem snapshotRange_length {SpaceId Regs Fx Data : Type}
    (s : MachineState SpaceId Regs Fx Data) (src : BitVec 64) (count : Nat) :
    (snapshotRange s src count).length = count := by
  induction count with
  | zero => rfl
  | succ n ih => simp [snapshotRange, ih]

-- ============================================================================
-- Main Inductive Invariant Preservation Theorems
-- ============================================================================

/-- **Every `ArchOp` preserves `ValidState`** (both success and failure/retry paths). -/
theorem step_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (op : ArchOp SpaceId Regs Fx Data)
    (hv : ValidState s) :
    ValidState (step s op).1 := by
  cases op with
  | createSpace sid =>
    simp only [step]
    cases hlc : s.lifecycle sid with
    | uncreated =>
      refine {
        active_live := by
          have hne : s.active ≠ sid := by
            intro heq; have h1 := hv.active_live; rw [heq, hlc] at h1; cases h1
          simp [hne, hv.active_live]
        active_unique := by
          intro x hx
          by_cases hxs : x = sid
          · subst hxs; simp at hx
          · simp only [hxs, ↓reduceIte] at hx
            exact hv.active_unique x hx
        dead_spaces_empty := by
          intro x a hx
          by_cases hxs : x = sid
          · subst hxs; simp at hx
          · simp only [hxs, ↓reduceIte] at hx ⊢
            exact hv.dead_spaces_empty x a hx
        mapped_addrs_valid := by
          intro x a hne
          by_cases hxs : x = sid
          · subst hxs; simp at hne
          · simp only [hxs, ↓reduceIte] at hne
            exact hv.mapped_addrs_valid x a hne
        canonical_shared_data := hv.canonical_shared_data
        shared_is_shared_resource := by
          intro x a acc nx f hm
          by_cases hxs : x = sid
          · subst hxs; simp at hm
          · simp only [hxs, ↓reduceIte] at hm
            exact hv.shared_is_shared_resource x a acc nx f hm
      }
    | active | parked | destroyed => exact hv

  | activate incoming =>
    simp only [step]
    cases hlc : s.lifecycle incoming with
    | parked =>
      have hne : incoming ≠ s.active := by
        intro heq; subst heq; rw [hv.active_live] at hlc; cases hlc
      refine {
        active_live := by simp
        active_unique := by
          intro x hx
          by_cases hxi : x = incoming
          · exact hxi
          · simp only [hxi, ↓reduceIte] at hx
            by_cases hxa : x = s.active
            · simp only [hxa, ↓reduceIte] at hx; cases hx
            · simp only [hxa, ↓reduceIte] at hx
              exact absurd (hv.active_unique x hx) hxa
        dead_spaces_empty := by
          intro x a hx
          by_cases hxi : x = incoming
          · subst hxi; simp at hx
          · simp only [hxi, ↓reduceIte] at hx
            by_cases hxa : x = s.active
            · subst hxa; simp at hx
            · simp only [hxa, ↓reduceIte] at hx
              exact hv.dead_spaces_empty x a hx
        mapped_addrs_valid := hv.mapped_addrs_valid
        canonical_shared_data := hv.canonical_shared_data
        shared_is_shared_resource := hv.shared_is_shared_resource
      }
    | uncreated | active | destroyed => exact hv

  | userFork child =>
    simp only [step]
    cases hlc : s.lifecycle child with
    | parked =>
      refine {
        active_live := hv.active_live
        active_unique := hv.active_unique
        dead_spaces_empty := by
          intro x a hx
          by_cases hxc : x = child
          · subst hxc; rcases hx with h1 | h1 <;> rw [hlc] at h1 <;> cases h1
          · simp only [hxc, ↓reduceIte]
            exact hv.dead_spaces_empty x a hx
        mapped_addrs_valid := by
          intro x a hne
          by_cases hxc : x = child
          · simp only [hxc, ↓reduceIte] at hne
            exact hv.mapped_addrs_valid s.active a hne
          · simp only [hxc, ↓reduceIte] at hne
            exact hv.mapped_addrs_valid x a hne
        canonical_shared_data := hv.canonical_shared_data
        shared_is_shared_resource := by
          intro x a acc nx f hm
          by_cases hxc : x = child
          · simp only [hxc, ↓reduceIte] at hm
            exact hv.shared_is_shared_resource s.active a acc nx f hm
          · simp only [hxc, ↓reduceIte] at hm
            exact hv.shared_is_shared_resource x a acc nx f hm
      }
    | uncreated | active | destroyed => exact hv

  | destroySpace sid =>
    simp only [step]
    cases hlc : s.lifecycle sid with
    | parked =>
      have hne : s.active ≠ sid := by
        intro heq; subst heq; rw [hv.active_live] at hlc; cases hlc
      refine {
        active_live := by simp [hne, hv.active_live]
        active_unique := by
          intro x hx
          by_cases hxs : x = sid
          · subst hxs; simp at hx
          · simp only [hxs, ↓reduceIte] at hx
            exact hv.active_unique x hx
        dead_spaces_empty := by
          intro x a hx
          by_cases hxs : x = sid
          · subst hxs; simp
          · simp only [hxs, ↓reduceIte] at hx ⊢
            exact hv.dead_spaces_empty x a hx
        mapped_addrs_valid := by
          intro x a hne'
          by_cases hxs : x = sid
          · subst hxs; simp at hne'
          · simp only [hxs, ↓reduceIte] at hne'
            exact hv.mapped_addrs_valid x a hne'
        canonical_shared_data := hv.canonical_shared_data
        shared_is_shared_resource := by
          intro x a acc nx f hm
          by_cases hxs : x = sid
          · subst hxs; simp at hm
          · simp only [hxs, ↓reduceIte] at hm
            exact hv.shared_is_shared_resource x a acc nx f hm
      }
    | uncreated | active | destroyed => exact hv

  | freeUserPages =>
    simp only [step]
    refine {
      active_live := hv.active_live
      active_unique := hv.active_unique
      dead_spaces_empty := by
        intro x a hx
        by_cases hxa : x = s.active
        · simp [hxa]
        · simp only [hxa, ↓reduceIte]
          exact hv.dead_spaces_empty x a hx
      mapped_addrs_valid := by
        intro x a hne
        by_cases hxa : x = s.active
        · simp [hxa] at hne
        · simp only [hxa, ↓reduceIte] at hne
          exact hv.mapped_addrs_valid x a hne
      canonical_shared_data := by
        intro f hf
        apply hv.canonical_shared_data f
        intro hs
        exact hf (by simp [hs])
      shared_is_shared_resource := by
        intro x a acc nx f hm
        by_cases hxa : x = s.active
        · simp [hxa] at hm
        · simp only [hxa, ↓reduceIte] at hm
          have hsr := hv.shared_is_shared_resource x a acc nx f hm
          simp [hsr]
    }

  | replaceMappings start entries budget =>
    exact replacePrefix_preserves_valid s start entries budget 0 hv

  | fillMappings start count entry budget =>
    exact replacePrefix_preserves_valid s start (List.replicate count entry) budget 0 hv

  | editMappings start count edit budget =>
    simp only [step]
    by_cases hrange : isValidUserRange start count = true
    · simp only [hrange, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases editPrecheck s start edit count with
      | some _ => exact hv
      | none =>
        have hvr := (isValidUserRange_iff start count).mp hrange
        exact editPrefix_preserves_valid s start edit count budget 0 hv
          (fun k hk => by simpa using hvr k hk)
    · simp [hrange, hv]

  | aliasMappings src dst count budget =>
    simp only [step]
    by_cases hr : (isValidUserRange src count && isValidUserRange dst count) = true
    · have hsrc : isValidUserRange src count = true := (Bool.and_eq_true _ _).mp hr |>.1
      have hdst : isValidUserRange dst count = true := (Bool.and_eq_true _ _).mp hr |>.2
      simp only [hsrc, hdst, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      cases budget with
      | some _ => exact hv
      | none =>
        have hvr := (isValidUserRange_iff dst count).mp hdst
        refine writeEntries_preserves_valid s dst (snapshotRange s src count) 0 hv ?_ ?_
        · intro k hk
          rw [snapshotRange_length] at hk
          simpa using hvr k hk
        · exact snapshotRange_authorized hv src count
    · simp only [Bool.and_eq_true, not_and] at hr
      by_cases hs : isValidUserRange src count = true
      · have hd : isValidUserRange dst count = false := by
          cases h : isValidUserRange dst count
          · rfl
          · exact absurd h (hr hs)
        simp [hs, hd, hv]
      · have hsf : isValidUserRange src count = false := by
          cases h : isValidUserRange src count <;> simp_all
        simp [hsf, hv]

  | swapMappings a b count budget =>
    simp only [step]
    by_cases hr : (isValidUserRange a count && isValidUserRange b count) = true
    · have ha : isValidUserRange a count = true := (Bool.and_eq_true _ _).mp hr |>.1
      have hb : isValidUserRange b count = true := (Bool.and_eq_true _ _).mp hr |>.2
      simp only [ha, hb, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      cases budget with
      | some _ => exact hv
      | none =>
        have hvra := (isValidUserRange_iff a count).mp ha
        have hvrb := (isValidUserRange_iff b count).mp hb
        exact swapPairs_preserves_valid s a b count 0 hv
          (fun k hk => by simpa using hvra k hk)
          (fun k hk => by simpa using hvrb k hk)
    · simp only [Bool.and_eq_true, not_and] at hr
      by_cases ha : isValidUserRange a count = true
      · have hbf : isValidUserRange b count = false := by
          cases h : isValidUserRange b count
          · rfl
          · exact absurd h (hr ha)
        simp [ha, hbf, hv]
      · have haf : isValidUserRange a count = false := by
          cases h : isValidUserRange a count <;> simp_all
        simp [haf, hv]

  | supplyPages donated reclaimed =>
    simp only [step]
    refine {
      active_live := hv.active_live
      active_unique := hv.active_unique
      dead_spaces_empty := hv.dead_spaces_empty
      mapped_addrs_valid := hv.mapped_addrs_valid
      canonical_shared_data := by
        intro f hf
        apply hv.canonical_shared_data f
        intro hs
        exact hf (by simp [applySupplyLedger, hs])
      shared_is_shared_resource := by
        intro x a acc nx f hm
        have hsr := hv.shared_is_shared_resource x a acc nx f hm
        simp [applySupplyLedger, hsr]
    }

  | execute maxTime eff =>
    simp only [step]
    by_cases h0 : maxTime == 0
    · simp [h0, hv]
    · simp only [h0, Bool.false_eq_true, ↓reduceIte]
      have hv1 := applyGuestOps_preserves_valid s eff.writes hv
      exact {
        active_live := hv1.active_live
        active_unique := hv1.active_unique
        dead_spaces_empty := hv1.dead_spaces_empty
        mapped_addrs_valid := hv1.mapped_addrs_valid
        canonical_shared_data := hv1.canonical_shared_data
        shared_is_shared_resource := hv1.shared_is_shared_resource
      }

  | switchFx _ =>
    exact {
      active_live := hv.active_live
      active_unique := hv.active_unique
      dead_spaces_empty := hv.dead_spaces_empty
      mapped_addrs_valid := hv.mapped_addrs_valid
      canonical_shared_data := hv.canonical_shared_data
      shared_is_shared_resource := hv.shared_is_shared_resource
    }

/-- **Global Inductive Invariant Theorem**:
    `ValidState(s) ⟹ ValidState(runAbstract(s, ops).1)` for any interleaved
    sequence of architecture operations. -/
theorem runAbstract_preserves_valid {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (ops : List (ArchOp SpaceId Regs Fx Data))
    (hv : ValidState s) :
    ValidState (runAbstract s ops).1 := by
  induction ops generalizing s with
  | nil => exact hv
  | cons op rest ih =>
    simp only [runAbstract]
    exact ih _ (step_preserves_valid s op hv)

end ArchAbi.Invariant
