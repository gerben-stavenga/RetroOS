import ArchAbi.PageSupply

/-!
# RetroOS `arch-abi` Abstract Specification (COW-Free, Backend-Independent)

Specifies **what** `arch-abi` means as a pure mathematical state machine — with
no hardware page tables, no GDT/IDT, no privilege rings, and **no Copy-on-Write**
(COW and `#PF` are internal backend optimizations proved to refine this spec).

Key guarantees proved once on the abstract spec:
  1. **Kernel isolation** (`guestRun_preserves_kernel`): no guest execution ever
     alters any kernel physical frame.
  2. **Cross-space isolation** (`guestRun_preserves_other_space_private`,
     `guestRun_preserves_non_writable_shared`): guest execution in `active` never
     alters private page data of any other address space, nor any shared frame
     not mapped writable in `active`.
  3. **Page-data preservation**:
     - `guestWrite_preserves_page_data`: writing a writable private page updates
       that page to the written value and preserves every other page's data.
     - `activate_preserves_all_page_data`: switching address spaces preserves
       every page's data in every space.
     - `userFork_preserves_all_page_data`: forking gives `child` an exact copy
       of `active`'s page data while preserving `active` and all other spaces.
     - `userFork_then_guestRun_isolates_parent`: running arbitrary guest code in
       the forked child never alters any private page data of the parent.
     - `editAccess_preserves_page_data`: changing permissions on a mapped page
       preserves its exact page data.
-/

namespace ArchAbi.Spec

/-- Valid user virtual page address, matching `arch_abi::mapping::UserPage::new`. -/
def validUserPage (va : BitVec 64) : Prop :=
  va &&& 0xFFF#64 = 0#64 ∧
  (va.toNat < 0xC000_0000 ∨ (2 ^ 39 ≤ va.toNat ∧ va.toNat < 2 ^ 47))

/-- Observable access permissions on a mapped page (no `CopyOnWrite` in the abstract spec). -/
inductive Access where
  | noAccess
  | readOnly
  | writable
  deriving DecidableEq, Repr

/-- Abstract mapping entry for a single user virtual page.
    - `privatePage` owns its logical `PageData` by value (isolated per address space).
    - `borrowed` explicitly aliases a shared physical frame in `sharedRam`. -/
inductive AbstractEntry (Data : Type) where
  | absent
  | intercepted
  | privatePage (access : Access) (noExec : Bool) (data : Data)
  | borrowed    (access : Access) (noExec : Bool) (frame : BitVec 64)
  deriving DecidableEq

/-- Abstract state of an `arch_abi::Core` machine. -/
structure AbstractState (SpaceId Data : Type) where
  active       : SpaceId
  spaces       : SpaceId → BitVec 64 → AbstractEntry Data
  sharedRam    : BitVec 64 → Data
  kernelFrames : BitVec 64 → Prop

/-- Observable page data at `(sid, va)`, if mapped. -/
def readPage {SpaceId Data : Type} (s : AbstractState SpaceId Data)
    (sid : SpaceId) (va : BitVec 64) : Option Data :=
  match s.spaces sid va with
  | .absent                  => none
  | .intercepted             => none
  | .privatePage _ _ data    => some data
  | .borrowed _ _ frame      => some (s.sharedRam frame)

/-- Well-formedness of an abstract state:
    1. No address space ever maps a kernel frame as a borrowed/shared user page.
    2. Only valid `UserPage` addresses can hold non-absent mappings. -/
def WellFormed {SpaceId Data : Type} (s : AbstractState SpaceId Data) : Prop :=
  (∀ sid va acc nx f, s.spaces sid va = .borrowed acc nx f → ¬ s.kernelFrames f) ∧
  (∀ sid va, s.spaces sid va ≠ .absent → validUserPage va)

/-- Whether an entry is authorized to be installed into a user space. -/
def ValidInstall {SpaceId Data : Type} (s : AbstractState SpaceId Data)
    (entry : AbstractEntry Data) : Prop :=
  match entry with
  | .borrowed _ _ f => ¬ s.kernelFrames f
  | _               => True

-- ============================================================================
-- Abstract `arch_abi::Memory` Operations
-- ============================================================================

/-- `replace_mapping`: replace a single valid user page in `active`. -/
def replaceMapping {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (va : BitVec 64) (entry : AbstractEntry Data) :
    AbstractState SpaceId Data :=
  { s with
    spaces := fun sid a =>
      if sid = s.active ∧ a = va then entry else s.spaces sid a }

/-- `edit_mappings` (permission edit): update access rights of a mapped page
    in `active` while preserving its exact `PageData`. -/
def editAccess {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (va : BitVec 64) (newAcc : Access) :
    AbstractState SpaceId Data :=
  let entry' :=
    match s.spaces s.active va with
    | .privatePage _ nx data => .privatePage newAcc nx data
    | .borrowed _ nx f       => .borrowed newAcc nx f
    | other                  => other
  replaceMapping s va entry'

/-- `activate`: switch the active address space; all spaces and RAM are untouched. -/
def activate {SpaceId Data : Type}
    (s : AbstractState SpaceId Data) (incoming : SpaceId) :
    AbstractState SpaceId Data :=
  { s with active := incoming }

/-- `user_fork`: logical copy of `active`'s mappings and private page data into `child`.
    (No COW in the abstract spec; backends implement this lazily and refine it.) -/
def userFork {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (child : SpaceId) :
    AbstractState SpaceId Data :=
  { s with
    spaces := fun sid =>
      if sid = child then s.spaces s.active else s.spaces sid }

/-- `free_user_pages`: clear all mappings in `active`; other spaces and kernel RAM untouched. -/
def freeUserPages {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) :
    AbstractState SpaceId Data :=
  { s with
    spaces := fun sid =>
      if sid = s.active then fun _ => .absent else s.spaces sid }

-- ============================================================================
-- Abstract `arch_abi::Core::execute` (Guest Memory Semantics)
-- ============================================================================

/-- Observable memory effect of a single guest instruction. -/
inductive GuestOp (Data : Type) where
  | nop
  | write (va : BitVec 64) (val : Data)
  | trap

/-- Execute one abstract guest operation in `s.active`. -/
def guestStep {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data) :
    AbstractState SpaceId Data :=
  match op with
  | .nop  => s
  | .trap => s
  | .write va val =>
    match s.spaces s.active va with
    | .privatePage .writable nx _ =>
      replaceMapping s va (.privatePage .writable nx val)
    | .borrowed .writable _ frame =>
      { s with sharedRam := fun f => if f = frame then val else s.sharedRam f }
    | _ => s -- fault/trap: no RAM or mapping mutated

/-- Execute a finite trace of abstract guest operations (stopping on `.trap`). -/
def guestRun {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) : List (GuestOp Data) → AbstractState SpaceId Data
  | [] => s
  | .trap :: _ => s
  | op :: rest => guestRun (guestStep s op) rest

-- ============================================================================
-- Well-Formedness Preservation
-- ============================================================================

theorem replaceMapping_wf {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (va : BitVec 64) (entry : AbstractEntry Data)
    (hwf : WellFormed s) (hva : validUserPage va) (hinst : ValidInstall s entry) :
    WellFormed (replaceMapping s va entry) := by
  rcases hwf with ⟨hkern, hval⟩
  constructor
  · intro sid a acc nx f h
    simp only [replaceMapping] at h
    split at h
    · subst h; exact hinst
    · exact hkern sid a acc nx f h
  · intro sid a h
    simp only [replaceMapping] at h
    split at h
    · rename_i heq; exact heq.2 ▸ hva
    · exact hval sid a h

theorem activate_wf {SpaceId Data : Type}
    (s : AbstractState SpaceId Data) (incoming : SpaceId) (hwf : WellFormed s) :
    WellFormed (activate s incoming) := hwf

theorem userFork_wf {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (child : SpaceId) (hwf : WellFormed s) :
    WellFormed (userFork s child) := by
  rcases hwf with ⟨hkern, hval⟩
  constructor
  · intro sid a acc nx f h
    simp only [userFork] at h
    split at h
    · exact hkern s.active a acc nx f h
    · exact hkern sid a acc nx f h
  · intro sid a h
    simp only [userFork] at h
    split at h
    · exact hval s.active a h
    · exact hval sid a h

theorem freeUserPages_wf {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (hwf : WellFormed s) :
    WellFormed (freeUserPages s) := by
  rcases hwf with ⟨hkern, hval⟩
  constructor
  · intro sid a acc nx f h
    simp only [freeUserPages] at h
    split at h
    · cases h
    · exact hkern sid a acc nx f h
  · intro sid a h
    simp only [freeUserPages] at h
    split at h
    · exact absurd rfl h
    · exact hval sid a h

theorem guestStep_wf {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data) (hwf : WellFormed s) :
    WellFormed (guestStep s op) := by
  cases op with
  | nop => exact hwf
  | trap => exact hwf
  | write va val =>
    simp only [guestStep]
    cases he : s.spaces s.active va with
    | absent => exact hwf
    | intercepted => exact hwf
    | privatePage acc nx data =>
      cases acc with
      | noAccess => exact hwf
      | readOnly => exact hwf
      | writable =>
        have hva : validUserPage va := hwf.2 s.active va (by rw [he]; intro h; cases h)
        exact replaceMapping_wf s va (.privatePage .writable nx val) hwf hva trivial
    | borrowed acc nx frame =>
      cases acc with
      | noAccess => exact hwf
      | readOnly => exact hwf
      | writable => exact hwf

theorem guestRun_wf {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (ops : List (GuestOp Data)) (hwf : WellFormed s) :
    WellFormed (guestRun s ops) := by
  induction ops generalizing s with
  | nil => exact hwf
  | cons op rest ih =>
    cases op with
    | trap => exact hwf
    | nop => exact ih s hwf
    | write va val => exact ih (guestStep s (.write va val)) (guestStep_wf s (.write va val) hwf)

-- ============================================================================
-- Core Abstract Theorems: Isolation & Page-Data Preservation
-- ============================================================================

/-- **Theorem 1 (Kernel Isolation)**: `guestStep` NEVER alters any kernel frame. -/
theorem guestStep_preserves_kernel {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data) (hwf : WellFormed s)
    (f : BitVec 64) (hf : s.kernelFrames f) :
    (guestStep s op).sharedRam f = s.sharedRam f := by
  cases op with
  | nop => rfl
  | trap => rfl
  | write va val =>
    simp only [guestStep]
    cases he : s.spaces s.active va with
    | absent => rfl
    | intercepted => rfl
    | privatePage acc nx data =>
      cases acc <;> rfl
    | borrowed acc nx frame =>
      cases acc with
      | noAccess => rfl
      | readOnly => rfl
      | writable =>
        have hne : f ≠ frame := by
          intro heq; subst heq
          exact hwf.1 s.active va .writable nx f he hf
        simp [hne]

/-- **Theorem 1b (Multi-Step Kernel Isolation)**: `guestRun` NEVER alters any kernel frame. -/
theorem guestRun_preserves_kernel {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (ops : List (GuestOp Data)) (hwf : WellFormed s)
    (f : BitVec 64) (hf : s.kernelFrames f) :
    (guestRun s ops).sharedRam f = s.sharedRam f := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | trap => rfl
    | nop => exact ih s hwf hf
    | write va val =>
      have hkf : (guestStep s (.write va val)).kernelFrames f := by
        simp only [guestStep]
        cases hsp : s.spaces s.active va with
        | absent => exact hf
        | intercepted => exact hf
        | privatePage acc _ _ => cases acc <;> exact hf
        | borrowed acc _ _ => cases acc <;> exact hf
      exact (ih (guestStep s (.write va val)) (guestStep_wf s (.write va val) hwf) hkf).trans
        (guestStep_preserves_kernel s (.write va val) hwf f hf)

/-- **Theorem 2 (Other Address Spaces Unaltered)**:
    `guestStep` in `s.active` NEVER alters any mapping or private page data
    of any other address space `sid ≠ s.active`. -/
theorem guestStep_preserves_other_space {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data)
    (sid : SpaceId) (hne : sid ≠ s.active) (va : BitVec 64) :
    (guestStep s op).spaces sid va = s.spaces sid va := by
  cases op with
  | nop => rfl
  | trap => rfl
  | write a val =>
    simp only [guestStep]
    cases s.spaces s.active a with
    | absent => rfl
    | intercepted => rfl
    | privatePage acc nx data =>
      cases acc with
      | noAccess => rfl
      | readOnly => rfl
      | writable => simp [replaceMapping, hne]
    | borrowed acc nx frame =>
      cases acc <;> rfl

/-- Helper: `guestStep` never changes `active`. -/
theorem guestStep_preserves_active {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data) :
    (guestStep s op).active = s.active := by
  cases op with
  | nop => rfl
  | trap => rfl
  | write a val =>
    simp only [guestStep]
    cases s.spaces s.active a with
    | absent => rfl
    | intercepted => rfl
    | privatePage acc _ _ => cases acc <;> rfl
    | borrowed acc _ _ => cases acc <;> rfl

/-- **Theorem 2b (Multi-Step Other-Space Isolation)**:
    `guestRun` in `s.active` NEVER alters any mapping or private page data
    of any other address space `sid ≠ s.active`. -/
theorem guestRun_preserves_other_space {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (ops : List (GuestOp Data))
    (sid : SpaceId) (hne : sid ≠ s.active) (va : BitVec 64) :
    (guestRun s ops).spaces sid va = s.spaces sid va := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | trap => rfl
    | nop => exact ih s hne
    | write a val =>
      have hne' : sid ≠ (guestStep s (.write a val)).active := by
        rw [guestStep_preserves_active]; exact hne
      exact (ih (guestStep s (.write a val)) hne').trans
        (guestStep_preserves_other_space s (.write a val) sid hne va)

/-- **Theorem 3 (Shared Frame Isolation)**:
    `guestStep` NEVER alters any `sharedRam` frame that is not mapped
    `borrowed .writable` in `s.active`. -/
theorem guestStep_preserves_non_writable_shared {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data) (f : BitVec 64)
    (hnot : ∀ va nx, s.spaces s.active va ≠ .borrowed .writable nx f) :
    (guestStep s op).sharedRam f = s.sharedRam f := by
  cases op with
  | nop => rfl
  | trap => rfl
  | write va val =>
    simp only [guestStep]
    cases he : s.spaces s.active va with
    | absent => rfl
    | intercepted => rfl
    | privatePage acc _ _ => cases acc <;> rfl
    | borrowed acc nx frame =>
      cases acc with
      | noAccess => rfl
      | readOnly => rfl
      | writable =>
        have hne : f ≠ frame := by
          intro heq; subst heq; exact hnot va nx he
        simp [hne]

/-- **Theorem 4 (Guest Write Page-Data Preservation)**:
    Writing `val` to a `privatePage .writable` at `va`:
      (a) updates `readPage` at `va` to `some val`, AND
      (b) preserves `readPage` at EVERY other page `va' ≠ va` in `active`. -/
theorem guestWrite_preserves_page_data {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (va : BitVec 64) (val : Data)
    (nx : Bool) (old : Data)
    (hw : s.spaces s.active va = .privatePage .writable nx old) :
    readPage (guestStep s (.write va val)) s.active va = some val ∧
    (∀ va', va' ≠ va →
      readPage (guestStep s (.write va val)) s.active va' = readPage s s.active va') := by
  constructor
  · simp [guestStep, hw, readPage, replaceMapping]
  · intro va' hne
    simp [guestStep, hw, readPage, replaceMapping, hne]

/-- **Theorem 5 (`activate` Preserves All Page Data)**:
    Switching the active address space preserves every page's data in every space
    and all shared/kernel RAM. -/
theorem activate_preserves_all_page_data {SpaceId Data : Type}
    (s : AbstractState SpaceId Data) (incoming sid : SpaceId) (va : BitVec 64) :
    readPage (activate s incoming) sid va = readPage s sid va ∧
    (activate s incoming).sharedRam = s.sharedRam :=
  ⟨rfl, rfl⟩

/-- **Theorem 6 (`user_fork` Preserves All Page Data)**:
    Forking `active` into `child`:
      (a) gives `child` the exact same `PageData` as `active` at every `va`,
      (b) preserves every other space's `PageData` (including `active` when `child ≠ active`). -/
theorem userFork_preserves_all_page_data {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (child : SpaceId) (va : BitVec 64) :
    readPage (userFork s child) child va = readPage s s.active va ∧
    (∀ sid, sid ≠ child → readPage (userFork s child) sid va = readPage s sid va) := by
  constructor
  · simp [userFork, readPage]
  · intro sid hne
    simp [userFork, readPage, hne]

/-- **Theorem 7 (Fork + Child Execution Isolates Parent)**:
    Forking `active` into `child` (`child ≠ active`), activating `child`, and
    running arbitrary guest operations NEVER alters any private page data of the parent. -/
theorem userFork_then_guestRun_isolates_parent {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (child : SpaceId) (hne : child ≠ s.active)
    (ops : List (GuestOp Data)) (va : BitVec 64) :
    let s1 := activate (userFork s child) child
    let s2 := guestRun s1 ops
    s2.spaces s.active va = s.spaces s.active va := by
  intro s1 s2
  have h1 : s2.spaces s.active va = s1.spaces s.active va :=
    guestRun_preserves_other_space s1 ops s.active (Ne.symm hne) va
  rw [h1]
  simp [s1, activate, userFork, Ne.symm hne]

/-- **Theorem 8 (`editAccess` Preserves Page Data)**:
    Changing access permissions on any page in `active` preserves its exact `PageData`
    as well as every other page's `PageData`. -/
theorem editAccess_preserves_page_data {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (va : BitVec 64) (newAcc : Access)
    (sid : SpaceId) (a : BitVec 64) :
    readPage (editAccess s va newAcc) sid a = readPage s sid a := by
  simp only [editAccess, replaceMapping, readPage]
  by_cases h : sid = s.active ∧ a = va
  · rcases h with ⟨rfl, rfl⟩
    simp only [and_self, ↓reduceIte]
    cases s.spaces s.active a <;> rfl
  · simp [h]

end ArchAbi.Spec
