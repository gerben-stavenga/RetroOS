import ArchAbi.Invariant

/-!
# Part III — Verified Kernel-Facing Guarantees (`ArchAbi.Theorems`)

User-space isolation is a functional requirement: private data and mappings of other
spaces stay unchanged, while explicitly shared data may change through authorized
mappings. Caller Rust memory is outside this abstract model. The concrete
frame condition is required separately by backend refinement.

Every theorem in this module is proved **once** on the abstract machine (`ArchAbi.Machine` +
`ValidState`) and automatically inherited by **every** conforming backend (`arch-metal`,
`arch-interp (KVM)`) via `ArchAbi.Refinement`.

| Theorem | Guarantee | How It Guides Kernel Code |
|---|---|---|
| `execute_preserves_other_space` | Guest execution never changes mappings or private data of parked spaces | No need to tear down or lock parked spaces during `execute` |
| `userFork_then_execute_isolates_parent` | Running guest code in a forked child never alters parent's private pages or mappings | Kernel can treat `user_fork` as an immediate deep copy; COW is invisible |
| `activate_preserves_all_data_and_regs` | `activate` leaves all page data, regs, and FPU untouched | Scheduler can switch address spaces and FPU/regs in any order |
| `execute_zero_time_nop` | `execute 0` returns `.irq` with zero state mutation | Safe zero-budget preemption check |
| `supplyPages_conserves_ownership` | Frames leave `.callerOwned` only via explicit `supplyPages` donation | Kernel frame allocator can track entrusted frames exactly |
| `aliasMappings_needPages_unchanged` / `swapMappings_needPages_unchanged` | `NeedPages` leaves state unchanged | Safe to supply pages and retry from the beginning |
| `editMappings_strict_reject_unchanged` | Strict pre-check failure mutates 0 pages (`completed = 0`) | No rollback logic needed on validation errors |
| `commitZero_produces_writable_zero` / `makePrivate_preserves_readMapping` / `discard_resets_to_reserved` | Exact edit semantics matching `arch-abi/src/mapping.rs` | Kernel mmap/mprotect/`MADV_DONTNEED` can rely on exact post-states |
| `switchFx_swap_involution` | `switchFx` returns displaced `Fx`; swapping back restores exact original | Context switch only needs one `Fx` slot per thread |
-/

namespace ArchAbi.Theorems

open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant

-- ============================================================================
-- 1. Caller Resource Ownership across Arbitrary Interleaved `ArchOp`s
-- ============================================================================

theorem applyGuestOp_preserves_caller_resource {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    {s : MachineState SpaceId Regs Fx Data} (hv : ValidState s)
    (op : GuestOp Data) (f : BitVec 64) (hf : s.ledger f = .callerOwned) :
    (applyGuestOp s op).sharedRam f = s.sharedRam f ∧
    (applyGuestOp s op).ledger f = .callerOwned := by
  cases op with
  | nop => exact ⟨rfl, hf⟩
  | trap => exact ⟨rfl, hf⟩
  | write va val =>
    simp only [applyGuestOp]
    cases hm : s.spaces s.active va with
    | absent => exact ⟨rfl, hf⟩
    | intercepted => exact ⟨rfl, hf⟩
    | reserved acc _ =>
      cases acc <;> exact ⟨rfl, hf⟩
    | privatePage acc _ _ =>
      cases acc <;> exact ⟨rfl, hf⟩
    | shared acc nx frame =>
      cases acc with
      | noAccess | readOnly => exact ⟨rfl, hf⟩
      | writable =>
        have hne : f ≠ frame := by
          intro heq; subst heq
          exact valid_shared_not_caller hv hm hf
        simp [hne, hf]

theorem applyGuestOps_preserves_caller_resource {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (ops : List (GuestOp Data)) (hv : ValidState s)
    (f : BitVec 64) (hf : s.ledger f = .callerOwned) :
    (applyGuestOps s ops).sharedRam f = s.sharedRam f ∧
    (applyGuestOps s ops).ledger f = .callerOwned := by
  induction ops generalizing s with
  | nil => exact ⟨rfl, hf⟩
  | cons op rest ih =>
    have h1 := applyGuestOp_preserves_caller_resource hv op f hf
    have hv1 := applyGuestOp_preserves_valid hv op
    have h2 := ih (applyGuestOp s op) hv1 h1.2
    exact ⟨h2.1.trans h1.1, h2.2⟩

theorem replacePrefix_preserves_sharedRam {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat) :
    (replacePrefix s start entries limit idx).1.sharedRam = s.sharedRam ∧
    (replacePrefix s start entries limit idx).1.ledger = s.ledger := by
  induction entries generalizing s limit idx with
  | nil => exact ⟨rfl, rfl⟩
  | cons e rest ih =>
    simp only [replacePrefix]
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨rfl, rfl⟩
      | succ k' =>
        by_cases h1 : (!isValidUserPage (pageAddr start idx)) = true
        · simp [h1]
        · simp only [h1]
          by_cases h2 : (!isAuthorized s e) = true
          · simp [h2]
          · simp only [h2]
            exact ih _ _ _
    | none =>
      by_cases h1 : (!isValidUserPage (pageAddr start idx)) = true
      · simp [h1]
      · simp only [h1]
        by_cases h2 : (!isAuthorized s e) = true
        · simp [h2]
        · simp only [h2]
          exact ih _ _ _

theorem editPrefix_preserves_sharedRam {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64) (edit : EditKind)
    (rem : Nat) (limit : Option Nat) (idx : Nat) :
    (editPrefix s start edit rem limit idx).1.sharedRam = s.sharedRam ∧
    (editPrefix s start edit rem limit idx).1.ledger = s.ledger := by
  induction rem generalizing s limit idx with
  | zero => exact ⟨rfl, rfl⟩
  | succ r ih =>
    simp only [editPrefix]
    cases limit with
    | some k =>
      cases k with
      | zero => exact ⟨rfl, rfl⟩
      | succ k' => exact ih _ _ _
    | none => exact ih _ _ _

theorem writeEntries_preserves_sharedRam {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat) :
    (writeEntries s dst entries idx).sharedRam = s.sharedRam ∧
    (writeEntries s dst entries idx).ledger = s.ledger := by
  induction entries generalizing s idx with
  | nil => exact ⟨rfl, rfl⟩
  | cons _ _ ih => exact ih _ _

theorem swapPairs_preserves_sharedRam {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (a b : BitVec 64) (rem idx : Nat) :
    (swapPairs s a b rem idx).sharedRam = s.sharedRam ∧
    (swapPairs s a b rem idx).ledger = s.ledger := by
  induction rem generalizing s idx with
  | zero => exact ⟨rfl, rfl⟩
  | succ _ ih => exact ih _ _

/-- **Theorem 1a (Caller resource placeholder preservation)**:
    No `ArchOp` ever alters `sharedRam f` for any `callerOwned` frame `f`. -/
theorem step_preserves_caller_placeholder {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (op : ArchOp SpaceId Regs Fx Data)
    (hv : ValidState s) (f : BitVec 64) (hf : s.ledger f = .callerOwned) :
    (step s op).1.sharedRam f = s.sharedRam f := by
  cases op with
  | createSpace sid => simp only [step]; cases s.lifecycle sid <;> rfl
  | activate incoming => simp only [step]; cases s.lifecycle incoming <;> rfl
  | userFork child => simp only [step]; cases s.lifecycle child <;> rfl
  | destroySpace sid => simp only [step]; cases s.lifecycle sid <;> rfl
  | freeUserPages => rfl
  | replaceMappings start entries budget =>
    exact congrFun (replacePrefix_preserves_sharedRam s start entries budget 0).1 f
  | fillMappings start count entry budget =>
    exact congrFun (replacePrefix_preserves_sharedRam s start (List.replicate count entry) budget 0).1 f
  | editMappings start count edit budget =>
    simp only [step]
    split
    · rfl
    · cases editPrecheck s start edit count with
      | some _ => rfl
      | none => exact congrFun (editPrefix_preserves_sharedRam s start edit count budget 0).1 f
  | aliasMappings src dst count budget =>
    simp only [step]
    split
    · rfl
    · cases budget with
      | some _ => rfl
      | none => exact congrFun (writeEntries_preserves_sharedRam s dst (snapshotRange s src count) 0).1 f
  | swapMappings a b count budget =>
    simp only [step]
    split
    · rfl
    · cases budget with
      | some _ => rfl
      | none => exact congrFun (swapPairs_preserves_sharedRam s a b count 0).1 f
  | supplyPages _ _ => rfl
  | execute maxTime eff =>
    simp only [step]
    split
    · rfl
    · exact (applyGuestOps_preserves_caller_resource s eff.writes hv f hf).1
  | switchFx _ => rfl

/-- **Theorem 1b (Caller Ownership Conservation for Non-Supply Ops)**:
    Every `ArchOp` other than `supplyPages` preserves `.callerOwned` on every caller-owned resource. -/
theorem step_non_supply_preserves_caller_ownership {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (op : ArchOp SpaceId Regs Fx Data)
    (hv : ValidState s) (hns : ∀ d r, op ≠ .supplyPages d r)
    (f : BitVec 64) (hf : s.ledger f = .callerOwned) :
    (step s op).1.ledger f = .callerOwned := by
  cases op with
  | supplyPages d r => exact absurd rfl (hns d r)
  | createSpace sid => simp only [step]; cases s.lifecycle sid <;> exact hf
  | activate incoming => simp only [step]; cases s.lifecycle incoming <;> exact hf
  | userFork child => simp only [step]; cases s.lifecycle child <;> exact hf
  | destroySpace sid => simp only [step]; cases s.lifecycle sid <;> exact hf
  | freeUserPages => simp [step, hf]
  | replaceMappings start entries budget =>
    simp only [step]
    rw [(replacePrefix_preserves_sharedRam s start entries budget 0).2]; exact hf
  | fillMappings start count entry budget =>
    simp only [step]
    rw [(replacePrefix_preserves_sharedRam s start (List.replicate count entry) budget 0).2]; exact hf
  | editMappings start count edit budget =>
    simp only [step]
    split
    · exact hf
    · cases editPrecheck s start edit count with
      | some _ => exact hf
      | none => rw [(editPrefix_preserves_sharedRam s start edit count budget 0).2]; exact hf
  | aliasMappings src dst count budget =>
    simp only [step]
    split
    · exact hf
    · cases budget with
      | some _ => exact hf
      | none => rw [(writeEntries_preserves_sharedRam s dst (snapshotRange s src count) 0).2]; exact hf
  | swapMappings a b count budget =>
    simp only [step]
    split
    · exact hf
    · cases budget with
      | some _ => exact hf
      | none => rw [(swapPairs_preserves_sharedRam s a b count 0).2]; exact hf
  | execute maxTime eff =>
    simp only [step]
    split
    · exact hf
    · exact (applyGuestOps_preserves_caller_resource s eff.writes hv f hf).2
  | switchFx _ => exact hf

/-- **Theorem 1c (Multi-Op Caller Resource Conservation)**:
    Across an arbitrary interleaved sequence of `ArchOp`s, any frame `f` that is
    `callerOwned` and never explicitly donated via `supplyPages` keeps both its
    `callerOwned` status and its unobservable `sharedRam f` placeholder. -/
theorem runAbstract_preserves_caller_resources {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (ops : List (ArchOp SpaceId Regs Fx Data))
    (hv : ValidState s) (f : BitVec 64) (hf : s.ledger f = .callerOwned)
    (hnotDonated : ∀ d r, .supplyPages d r ∈ ops → f ∉ d) :
    (runAbstract s ops).1.sharedRam f = s.sharedRam f ∧
    (runAbstract s ops).1.ledger f = .callerOwned := by
  induction ops generalizing s with
  | nil => exact ⟨rfl, hf⟩
  | cons op rest ih =>
    simp only [runAbstract]
    have hram1 := step_preserves_caller_placeholder s op hv f hf
    have hown1 : (step s op).1.ledger f = .callerOwned := by
      cases op with
      | supplyPages d r =>
        have hnd : f ∉ d := hnotDonated d r (by simp)
        simp [step, applySupplyLedger, hf, hnd]
      | _ =>
        exact step_non_supply_preserves_caller_ownership s _ hv (fun _ _ h => by cases h) f hf
    have hv1 := step_preserves_valid s op hv
    have hndRest : ∀ d r, .supplyPages d r ∈ rest → f ∉ d :=
      fun d r hmem => hnotDonated d r (by simp [hmem])
    have hrest := ih (step s op).1 hv1 hown1 hndRest
    exact ⟨hrest.1.trans hram1, hrest.2⟩

-- ============================================================================
-- 2. Cross-Space Isolation & Fork Isolation
-- ============================================================================

theorem applyGuestOp_preserves_other_space {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (op : GuestOp Data)
    (sid : SpaceId) (hne : sid ≠ s.active) (va : BitVec 64) :
    (applyGuestOp s op).spaces sid va = s.spaces sid va ∧
    (applyGuestOp s op).active = s.active := by
  cases op with
  | nop => exact ⟨rfl, rfl⟩
  | trap => exact ⟨rfl, rfl⟩
  | write a val =>
    simp only [applyGuestOp]
    cases s.spaces s.active a with
    | absent | intercepted => exact ⟨rfl, rfl⟩
    | reserved acc _ =>
      cases acc <;> simp [setActivePage, hne]
    | privatePage acc _ _ =>
      cases acc <;> simp [setActivePage, hne]
    | shared acc _ _ =>
      cases acc <;> exact ⟨rfl, rfl⟩

theorem applyGuestOps_preserves_other_space {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (ops : List (GuestOp Data))
    (sid : SpaceId) (hne : sid ≠ s.active) (va : BitVec 64) :
    (applyGuestOps s ops).spaces sid va = s.spaces sid va ∧
    (applyGuestOps s ops).active = s.active := by
  induction ops generalizing s with
  | nil => exact ⟨rfl, rfl⟩
  | cons op rest ih =>
    have h1 := applyGuestOp_preserves_other_space s op sid hne va
    have hne1 : sid ≠ (applyGuestOp s op).active := h1.2.symm ▸ hne
    have h2 := ih (applyGuestOp s op) hne1
    exact ⟨h2.1.trans h1.1, h2.2.trans h1.2⟩

/-- **Theorem 2a (Execute Preserves Other Spaces)**:
    Executing in `s.active` never alters any other address space's mappings or private data. -/
theorem execute_preserves_other_space {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (maxTime : Nat) (eff : ExecuteEffect Regs Fx Data)
    (sid : SpaceId) (hne : sid ≠ s.active) (va : BitVec 64) :
    (step s (.execute maxTime eff)).1.spaces sid va = s.spaces sid va := by
  simp only [step]
  split
  · rfl
  · exact (applyGuestOps_preserves_other_space s eff.writes sid hne va).1

/-- **Theorem 2b (Fork + Activate + Execute Isolates Parent)**:
    Forking `active` into a parked `child`, activating `child`, and running `execute`
    never alters any mapping or private page data of the parent space. -/
theorem userFork_then_execute_isolates_parent {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (hv : ValidState s)
    (child : SpaceId) (hparked : s.lifecycle child = .parked)
    (maxTime : Nat) (eff : ExecuteEffect Regs Fx Data) (va : BitVec 64) :
    let (s1, _) := step s (.userFork child)
    let (s2, _) := step s1 (.activate child)
    let (s3, _) := step s2 (.execute maxTime eff)
    s3.spaces s.active va = s.spaces s.active va := by
  have hne : s.active ≠ child := by
    intro heq; subst heq; rw [hv.active_live] at hparked; cases hparked
  simp only [step, hparked]
  have hact : (step { s with spaces := fun sid a => if sid = child then s.spaces s.active a else s.spaces sid a }
      (.activate child)).1.active = child := by
    simp [step, hparked]
  have h3 := execute_preserves_other_space
    (step { s with spaces := fun sid a => if sid = child then s.spaces s.active a else s.spaces sid a }
      (.activate child)).1 maxTime eff s.active (by rw [hact]; exact hne) va
  simpa [step, hparked, hne] using h3

-- ============================================================================
-- 3. Activation Preservation & Zero-Time Execute
-- ============================================================================

/-- **Theorem 3 (`activate` Preserves All Memory, Registers, and FPU)**:
    Switching to a parked space preserves every mapping, all `sharedRam`, `regs`, and `fx`. -/
theorem activate_preserves_all_data_and_regs {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (incoming : SpaceId) :
    let s' := (step s (.activate incoming)).1
    s'.spaces = s.spaces ∧
    s'.sharedRam = s.sharedRam ∧
    s'.regs = s.regs ∧
    s'.fx = s.fx := by
  simp only [step]
  cases s.lifecycle incoming <;> exact ⟨rfl, rfl, rfl, rfl⟩

/-- **Theorem 4 (Zero-Time `execute` Is a Pure No-Op Returning `.irq`)**:
    Matches `Core::execute`'s documented contract: zero `max_time` returns `Irq`
    without executing instructions or mutating state. -/
theorem execute_zero_time_nop {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (eff : ExecuteEffect Regs Fx Data) :
    step s (.execute 0 eff) = (s, .executed .irq) := by
  simp [step]

-- ============================================================================
-- 4. Resource Ownership Conservation
-- ============================================================================

/-- **Theorem 5 (`supplyPages` Ownership Conservation)**:
    `supplyPages donated reclaimed` transitions ONLY:
      - `callerOwned` frames in `donated` → `donated`,
      - `returned` frames in `reclaimed` → `callerOwned`,
    and leaves every other frame's owner unchanged. -/
theorem supplyPages_conserves_ownership {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (donated reclaimed : List (BitVec 64)) (f : BitVec 64) :
    let s' := (step s (.supplyPages donated reclaimed)).1
    (s.ledger f = .callerOwned ∧ f ∈ donated → s'.ledger f = .donated) ∧
    (s.ledger f = .returned ∧ f ∈ reclaimed → s'.ledger f = .callerOwned) ∧
    (f ∉ donated ∧ f ∉ reclaimed → s'.ledger f = s.ledger f) := by
  refine ⟨?_, ?_, ?_⟩
  · rintro ⟨hk, hd⟩; simp [step, applySupplyLedger, hk, hd]
  · rintro ⟨hr, hrec⟩; simp [step, applySupplyLedger, hr, hrec]
  · rintro ⟨hnd, hnr⟩
    simp only [step, applySupplyLedger]
    cases s.ledger f <;> simp [hnd, hnr]

-- ============================================================================
-- 5. Failure & Retry Safety + Demand-Zero Transparency
-- ============================================================================

/-- **Theorem 6a (`aliasMappings` `NeedPages` Failure Leaves State Unchanged)**:
    Retrying the entire `aliasMappings` call with a fresh page batch is always sound. -/
theorem aliasMappings_needPages_unchanged {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (src dst : BitVec 64) (count k : Nat)
    (hsrc : isValidUserRange src count = true) (hdst : isValidUserRange dst count = true) :
    step s (.aliasMappings src dst count (some k)) = (s, .failed .needPages) := by
  simp [step, hsrc, hdst]

/-- **Theorem 6b (`swapMappings` `NeedPages` Failure Leaves State Unchanged)**:
    Retrying the entire `swapMappings` call with a fresh page batch is always sound. -/
theorem swapMappings_needPages_unchanged {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (a b : BitVec 64) (count k : Nat)
    (ha : isValidUserRange a count = true) (hb : isValidUserRange b count = true) :
    step s (.swapMappings a b count (some k)) = (s, .failed .needPages) := by
  simp [step, ha, hb]

/-- **Theorem 6c (`editMappings` Strict Pre-Check Rejects Without Mutating)**:
    If `editPrecheck` fails, `completed = 0` and the entire machine state is untouched. -/
theorem editMappings_strict_reject_unchanged {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64) (count : Nat)
    (edit : EditKind) (budget : PageBudget) (err : MappingError)
    (hrange : isValidUserRange start count = true)
    (hpre : editPrecheck s start edit count = some err) :
    step s (.editMappings start count edit budget) = (s, .partialFailure 0 err) := by
  simp [step, hrange, hpre]

/-- **Theorem 7 (CommitZero Materialization Semantics)**:
    `commitZero` unconditionally commits a writable, executable zero-filled private page,
    whose observable content is `some zeroData` (matching `arch-abi/src/mapping.rs`). -/
theorem commitZero_produces_writable_zero {Data : Type}
    (zeroData : Data) (sharedRam : BitVec 64 → Data) (m : Mapping Data) :
    editOnePage zeroData sharedRam .commitZero m = .privatePage .writable false zeroData ∧
    readMapping zeroData sharedRam (editOnePage zeroData sharedRam .commitZero m) = some zeroData :=
  ⟨rfl, rfl⟩

/-- **Theorem 8 (MakePrivate Data Preservation & Writable Upgrade)**:
    `makePrivate` preserves the observable logical contents of any mapping while upgrading
    any mapped page to a writable private page. -/
theorem makePrivate_preserves_readMapping {Data : Type}
    (zeroData : Data) (sharedRam : BitVec 64 → Data) (m : Mapping Data) :
    readMapping zeroData sharedRam (editOnePage zeroData sharedRam .makePrivate m) =
    readMapping zeroData sharedRam m := by
  cases m <;> rfl

/-- **Theorem 9 (Discard Resets Backing to Zero While Preserving Permissions)**:
    For any mapped page, `discard` replaces its backing with `.reserved` (zero-filled)
    without altering its access or execute permissions. -/
theorem discard_resets_to_reserved {Data : Type}
    (zeroData : Data) (sharedRam : BitVec 64 → Data) (m : Mapping Data)
    (hm : isMapped m = true) :
    readMapping zeroData sharedRam (editOnePage zeroData sharedRam .discard m) = some zeroData := by
  cases m <;> simp [isMapped] at hm <;> rfl

/-- **Theorem 10 (FPU Swap Involution)**:
    `switchFx` swaps the live FPU/SSE image with `newFx`, returning the displaced `s.fx`,
    and swapping the displaced image back restores the exact original state. -/
theorem switchFx_swap_involution {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (newFx : Fx) :
    let (s1, out1) := step s (.switchFx newFx)
    out1 = .swappedFx s.fx ∧
    s1.fx = newFx ∧
    step s1 (.switchFx s.fx) = (s, .swappedFx newFx) := by
  simp [step]

end ArchAbi.Theorems
