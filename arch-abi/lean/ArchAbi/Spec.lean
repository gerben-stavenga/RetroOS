import ArchAbi.PageSupply

/-!
# Part I — The `arch-abi` Abstract Machine Specification

This file is both the **formal Lean 4 specification** and the **human-readable reference**
for `arch-abi` (`arch-abi/src/`). It defines *what* an `arch` backend must do as a pure,
backend-independent mathematical state machine — with **no** hardware page tables, **no**
GDT/IDT, **no** privilege rings, and **no** Copy-on-Write (COW).

The abstract machine describes **user address spaces only**. There is no kernel
address space and no representation of the caller's Rust memory. The contents
of private pages belong to individual user spaces; explicitly shared resources
are the only shared data visible in the model. Resource identifiers in the
ownership ledger describe transfers through the Rust API, not the caller's
address space. Nonshared entries of the total shared-data function are canonical
zero placeholders, as required by `ValidState`.

Preserving the caller's Rust memory is a separate, mandatory concrete backend
refinement obligation; it is not derived from abstract user-space isolation.

COW, hardware `#PF` traps, multi-level x86 page tables, and KVM mailbox transport are all
internal backend mechanisms proved elsewhere (`arch-metal/lean`) to refine this specification.

> **Guidance for Kernel Authors — Mental Model**
>
> When writing kernel code against `arch_abi::Core`, `arch_abi::Memory`, and `arch_abi::X86`,
> you never need to reason about hardware page tables, TLB shootdowns, COW refcounts, or
> whether you are running on bare-metal (`arch-metal`) or hosted KVM (`arch-interp`).
> Reason strictly against the abstract `MachineState` below:
> - Every `privatePage` belongs exclusively to one address space by value.
> - Every `reserved` page reads as `zeroData` and materializes into a `privatePage` on write.
> - Every `shared` page aliases an explicitly authorized `.sharedResource` frame in `sharedRam`.
> - Private memory is independent across address spaces; shared memory is accessible only through explicitly authorized mappings.

## 1.1 Valid User Addresses & Minimal Core Model (`ArchAbi.Spec`)

User virtual addresses (`validUserPage`) must be 4 KiB-aligned and lie in one of the two
architecturally permitted user windows:
- **Low 32-bit compatibility window**: `[0, 0xC000_0000)` (below the 3 GiB user-window limit), or
- **High 64-bit user window**: `[512 GiB, 128 TiB)` (`[2^39, 2^47)`).

> **Guidance for Kernel Authors — Address Validation**
>
> Always construct user addresses via `UserPage::new` / `UserPage::offset`. Any range that
> touches or crosses `[0xC000_0000, 2^39)` or `≥ 2^47` is rejected with
> `MappingError::InvalidAddress` without changing out-of-range mappings.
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

/-- Minimal user-space state: only logical mappings and explicitly authorized shared resources.
    Entries of `sharedRam` outside `sharedResources` are unobservable placeholders. -/
structure AbstractState (SpaceId Data : Type) where
  active       : SpaceId
  spaces       : SpaceId → BitVec 64 → AbstractEntry Data
  sharedRam    : BitVec 64 → Data
  sharedResources : BitVec 64 → Prop

/-- Observable page data at `(sid, va)`, if mapped. -/
def readPage {SpaceId Data : Type} (s : AbstractState SpaceId Data)
    (sid : SpaceId) (va : BitVec 64) : Option Data :=
  match s.spaces sid va with
  | .absent                  => none
  | .intercepted             => none
  | .privatePage _ _ data    => some data
  | .borrowed _ _ frame      => some (s.sharedRam frame)

/-- Well-formedness of an abstract state:
    1. Every borrowed/shared mapping names an explicitly authorized shared resource.
    2. Only valid `UserPage` addresses can hold non-absent mappings. -/
def WellFormed {SpaceId Data : Type} (s : AbstractState SpaceId Data) : Prop :=
  (∀ sid va acc nx f, s.spaces sid va = .borrowed acc nx f → s.sharedResources f) ∧
  (∀ sid va, s.spaces sid va ≠ .absent → validUserPage va)

/-- Whether an entry is authorized to be installed into a user space. -/
def ValidInstall {SpaceId Data : Type} (s : AbstractState SpaceId Data)
    (entry : AbstractEntry Data) : Prop :=
  match entry with
  | .borrowed _ _ f => s.sharedResources f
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

/-- `free_user_pages`: clear all mappings in `active`; other spaces and shared resources untouched. -/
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

/-- **Theorem 1 (Shared Resource Authorization)**: a guest step leaves unshared entries unchanged. -/
theorem guestStep_preserves_unshared {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (op : GuestOp Data) (hwf : WellFormed s)
    (f : BitVec 64) (hf : ¬ s.sharedResources f) :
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
          exact hf (hwf.1 s.active va .writable nx f he)
        simp [hne]

/-- **Theorem 1b (Shared Resource Authorization Over Traces)**: unshared entries stay unchanged. -/
theorem guestRun_preserves_unshared {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : AbstractState SpaceId Data) (ops : List (GuestOp Data)) (hwf : WellFormed s)
    (f : BitVec 64) (hf : ¬ s.sharedResources f) :
    (guestRun s ops).sharedRam f = s.sharedRam f := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih =>
    cases op with
    | trap => rfl
    | nop => exact ih s hwf hf
    | write va val =>
      have hkf : ¬ (guestStep s (.write va val)).sharedResources f := by
        simp only [guestStep]
        cases hsp : s.spaces s.active va with
        | absent => exact hf
        | intercepted => exact hf
        | privatePage acc _ _ => cases acc <;> exact hf
        | borrowed acc _ _ => cases acc <;> exact hf
      exact (ih (guestStep s (.write va val)) (guestStep_wf s (.write va val) hwf) hkf).trans
        (guestStep_preserves_unshared s (.write va val) hwf f hf)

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
    and all shared resources. -/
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


/-!
## 1.2 Complete Architecture Machine (`ArchAbi.Machine`)

The full `arch-abi` contract extends the minimal core with:
1. **Five observable mapping kinds (`Mapping`)**: `absent`, `intercepted`, `reserved`
   (demand-zero), `privatePage`, and `shared`.
2. **Backing-resource ownership ledger (`FrameOwner`)**: tracks whether each supplied resource identifier is
   `unallocated`, `callerOwned`, `donated` (entrusted to `arch`), `privateBacking sid`,
   `sharedResource` (explicitly shared MMIO/DMA/framebuffer), or `returned` (retired by `arch`
   and ready for kernel reclamation via `supply_pages`).
3. **Address-space lifecycle (`SpaceLifecycle`)**: enforces Rust move semantics
   (`uncreated → parked ↔ active → parked → destroyed`).
4. **All 13 state-mutating operations (`ArchOp`)** covering `Core`, `Memory`, and `X86::switch_fx`.

> **Guidance for Kernel Authors — Ownership & Lifecycle Rules**
>
> - **Don't touch donated frames**: once a `callerOwned` frame is passed to `supply_pages` and
>   accepted (`.donated`), the kernel must not read or reuse it until `supply_pages` hands it
>   back (`.returned → .callerOwned`).
> - **Park before fork or destroy**: `user_fork(child)` and `destroy_space(sid)` require the
>   target space to be `.parked` (not `.active`, `.uncreated`, or `.destroyed`).
> - **Free active space on exit**: call `free_user_pages()` while the exiting thread's space is
>   still `.active`, switch away with `activate()`, then reap with `destroy_space()`.
-/

namespace ArchAbi.Machine

open ArchAbi.Spec

/-- Page-aligned virtual address arithmetic: `start + k * 4096`. -/
def pageAddr (start : BitVec 64) (k : Nat) : BitVec 64 :=
  start + BitVec.ofNat 64 (k * 4096)

/-- Whether `[start, start + count * 4096)` is a valid contiguous user range
    (every page in the range satisfies `validUserPage`, and it does not cross
    the gap between permitted user windows at `0xC000_0000`). -/
def validUserRange (start : BitVec 64) (count : Nat) : Prop :=
  ∀ k, k < count → validUserPage (pageAddr start k)

/-- All 5 observable abstract mapping kinds (no COW, no page tables, no refcounts):
    - `absent`: unmapped
    - `intercepted`: access produces an architectural event
    - `reserved`: logical zero-filled private memory awaiting materialization
    - `privatePage`: independent logical memory (read-only when `access = .readOnly`,
      writable when `access = .writable`, no-access when `access = .noAccess`)
    - `shared`: explicitly aliased physical frame in `sharedRam` -/
inductive Mapping (Data : Type) where
  | absent
  | intercepted
  | reserved    (access : Access) (noExec : Bool)
  | privatePage (access : Access) (noExec : Bool) (data : Data)
  | shared      (access : Access) (noExec : Bool) (frame : BitVec 64)
  deriving DecidableEq

/-- Observable logical page data at a mapping, given `zeroData` for reserved pages
    and `sharedRam` for explicitly shared frames. -/
def readMapping {Data : Type} (zeroData : Data) (sharedRam : BitVec 64 → Data) :
    Mapping Data → Option Data
  | .absent                  => none
  | .intercepted             => none
  | .reserved _ _            => some zeroData
  | .privatePage _ _ data    => some data
  | .shared _ _ frame        => some (sharedRam frame)

/-- Whether a mapping currently holds logical memory (non-absent, non-intercepted). -/
def isMapped {Data : Type} : Mapping Data → Bool
  | .absent | .intercepted => false
  | _                      => true

/-- Abstract backing-resource ownership ledger. Resource identifiers represent explicit
    transfers across the Rust ABI; caller-owned resources have no observable data.
    This does not describe the caller's address space or physical memory layout. -/
inductive FrameOwner (SpaceId : Type) where
  | unallocated
  | callerOwned
  | donated
  | privateBacking (sid : SpaceId)
  | sharedResource
  | returned
  deriving DecidableEq

/-- Address-space lifecycle matching Rust `Memory::AddressSpace` move semantics:
    `uncreated → parked ↔ active → parked → destroyed`. -/
inductive SpaceLifecycle where
  | uncreated
  | active
  | parked
  | destroyed
  deriving DecidableEq, Repr

/-- I/O operand width, matching `arch_abi::IoSize`. -/
inductive IoSize where
  | byte | word | dword
  deriving DecidableEq, Repr

/-- Observable architectural outcome of `Core::execute`, matching `arch_abi::KernelEvent`. -/
inductive KernelEvent where
  | irq
  | pageFault (addr : BitVec 64)
  | exception (vector : UInt8)
  | softInt (vector : UInt8)
  | syscall
  | hlt
  | ioIn (port : UInt16) (size : IoSize)
  | ioOut (port : UInt16) (size : IoSize)
  | ins (size : IoSize) (rep : Bool) (addr32 : Bool)
  | outs (size : IoSize) (rep : Bool) (addr32 : Bool)
  | fault
  | vifWindow (entryIp : UInt32) (vifWasOn : Bool)
  | debugTrap
  deriving DecidableEq, Repr

/-- Mapping failure reasons, matching `arch_abi::mapping::MappingError`. -/
inductive MappingError where
  | invalidAddress
  | alreadyMapped
  | invalidFrame
  | unsupported
  | needPages
  deriving DecidableEq, Repr

/-- Policy for unmapped pages during `edit_mappings(Protect)`, matching `arch_abi::mapping::Missing`. -/
inductive MissingPolicy where
  | skip
  | reject
  deriving DecidableEq, Repr

/-- Range-edit operations, matching `arch_abi::mapping::Edit`. -/
inductive EditKind where
  | reserveZero (access : Access) (noExec : Bool) (onlyIfVacant : Bool)
  | commitZero
  | protect (access : Access) (noExec : Bool) (missing : MissingPolicy)
  | discard
  | makePrivate
  deriving DecidableEq, Repr

/-- Observable outcome of any `ArchOp`. -/
inductive OpOutcome (SpaceId Fx : Type) where
  | ok
  | executed (event : KernelEvent)
  | swappedActive (displaced : SpaceId)
  | swappedFx (displaced : Fx)
  | failed (err : MappingError)
  | partialFailure (completed : Nat) (err : MappingError)
  | supplied (accepted : Nat) (reclaimed : Nat)
  deriving DecidableEq

/-- Abstract effect of a `Core::execute` call: a finite sequence of observable
    guest memory writes (bounded by `maxTime`), resulting register/FPU state,
    and the terminating `KernelEvent`. -/
structure ExecuteEffect (Regs Fx Data : Type) where
  writes   : List (GuestOp Data)
  postRegs : Regs
  postFx   : Fx
  event    : KernelEvent

/-- Explicit failure/budget hint for operations that consume supplied pages:
    `none` means sufficient pages were supplied; `some k` means the supply ran
    out after `k` pages (`NeedPages`). -/
abbrev PageBudget := Option Nat

/-- Complete set of state-mutating operations exposed by `arch_abi::Core`, `Memory`,
    and `X86` FPU switching. -/
inductive ArchOp (SpaceId Regs Fx Data : Type) where
  | createSpace (sid : SpaceId)
  | activate (incoming : SpaceId)
  | userFork (child : SpaceId)
  | destroySpace (sid : SpaceId)
  | freeUserPages
  | replaceMappings (start : BitVec 64) (entries : List (Mapping Data)) (budget : PageBudget)
  | fillMappings (start : BitVec 64) (count : Nat) (entry : Mapping Data) (budget : PageBudget)
  | editMappings (start : BitVec 64) (count : Nat) (edit : EditKind) (budget : PageBudget)
  | aliasMappings (src dst : BitVec 64) (count : Nat) (budget : PageBudget)
  | swapMappings (a b : BitVec 64) (count : Nat) (budget : PageBudget)
  | supplyPages (donated : List (BitVec 64)) (reclaimed : List (BitVec 64))
  | execute (maxTime : Nat) (effect : ExecuteEffect Regs Fx Data)
  | switchFx (newFx : Fx)

/-- Complete user-visible abstract state of a single `arch_abi::Core` machine.
    Only authorized shared resources have meaningful contents in `sharedRam`.
    Other entries are opaque placeholders; no caller memory is part of the view. -/
structure MachineState (SpaceId Regs Fx Data : Type) where
  active    : SpaceId
  lifecycle : SpaceId → SpaceLifecycle
  spaces    : SpaceId → BitVec 64 → Mapping Data
  sharedRam : BitVec 64 → Data
  ledger    : BitVec 64 → FrameOwner SpaceId
  zeroData  : Data
  regs      : Regs
  fx        : Fx

/-- Observable page data at `(sid, va)`. -/
def readPage {SpaceId Regs Fx Data : Type}
    (s : MachineState SpaceId Regs Fx Data) (sid : SpaceId) (va : BitVec 64) : Option Data :=
  readMapping s.zeroData s.sharedRam (s.spaces sid va)

/-- Whether a `Mapping` is authorized to be installed into `s`:
    shared mappings must name an explicitly authorized `sharedResource`. -/
def authorizedMapping {SpaceId Regs Fx Data : Type}
    (s : MachineState SpaceId Regs Fx Data) : Mapping Data → Prop
  | .shared _ _ f => s.ledger f = .sharedResource
  | _             => True

/-- Decidable check for `authorizedMapping` when `SpaceId` has `DecidableEq`. -/
def isAuthorized {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) : Mapping Data → Bool
  | .shared _ _ f => decide (s.ledger f = .sharedResource)
  | _             => true

/-- Decidable check for `validUserPage`. -/
def isValidUserPage (va : BitVec 64) : Bool :=
  (va &&& 0xFFF#64 == 0#64) &&
  (va.toNat < 0xC000_0000 || (2 ^ 39 ≤ va.toNat && va.toNat < 2 ^ 47))

theorem isValidUserPage_iff (va : BitVec 64) :
    isValidUserPage va = true ↔ validUserPage va := by
  simp [isValidUserPage, validUserPage]

/-- Decidable check that `[start, start + count * 4096)` is a valid user range. -/
def isValidUserRange (start : BitVec 64) : Nat → Bool
  | 0     => true
  | n + 1 => isValidUserRange start n && isValidUserPage (pageAddr start n)

theorem isValidUserRange_iff (start : BitVec 64) (count : Nat) :
    isValidUserRange start count = true ↔ validUserRange start count := by
  induction count with
  | zero =>
    simp [isValidUserRange, validUserRange]
  | succ n ih =>
    constructor
    · intro h k hk
      simp only [isValidUserRange, Bool.and_eq_true] at h
      by_cases hkn : k < n
      · exact ih.mp h.1 k hkn
      · have hkeq : k = n := by omega
        subst hkeq
        exact (isValidUserPage_iff _).mp h.2
    · intro h
      simp only [isValidUserRange, Bool.and_eq_true]
      exact ⟨ih.mpr (fun k hk => h k (by omega)), (isValidUserPage_iff _).mpr (h n (by omega))⟩

-- ============================================================================
-- Helper transitions for range and memory operations
-- ============================================================================

/-- Update a single page in `s.active`. -/
def setActivePage {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (va : BitVec 64) (m : Mapping Data) :
    MachineState SpaceId Regs Fx Data :=
  { s with
    spaces := fun sid a =>
      if sid = s.active ∧ a = va then m else s.spaces sid a }

/-- Apply one abstract guest memory write in `s.active`.
    - Writing a writable `privatePage` updates that page's private data.
    - Writing a writable `reserved` page materializes it as a writable `privatePage`.
    - Writing a writable `shared` page updates `sharedRam frame`.
    - Any other access (absent, intercepted, read-only, no-access) leaves state unchanged. -/
def applyGuestOp {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) : GuestOp Data → MachineState SpaceId Regs Fx Data
  | .nop  => s
  | .trap => s
  | .write va val =>
    match s.spaces s.active va with
    | .privatePage .writable nx _ =>
      setActivePage s va (.privatePage .writable nx val)
    | .reserved .writable nx =>
      setActivePage s va (.privatePage .writable nx val)
    | .shared .writable _ frame =>
      { s with sharedRam := fun f => if f = frame then val else s.sharedRam f }
    | _ => s

/-- Fold a list of guest memory operations. -/
def applyGuestOps {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId] :
    MachineState SpaceId Regs Fx Data → List (GuestOp Data) → MachineState SpaceId Regs Fx Data
  | s, [] => s
  | s, op :: rest => applyGuestOps (applyGuestOp s op) rest

/-- Apply a prefix of `replaceMappings` (at most `limit` entries, stopping at the
    first invalid address or unauthorized frame). -/
def replacePrefix {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (entries : List (Mapping Data)) (limit : Option Nat) (idx : Nat) :
    MachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx :=
  match entries with
  | [] => (s, .ok)
  | e :: rest =>
    match limit with
    | some 0 => (s, .partialFailure idx .needPages)
    | _ =>
      let va := pageAddr start idx
      if !isValidUserPage va then
        (s, .partialFailure idx .invalidAddress)
      else if !isAuthorized s e then
        (s, .partialFailure idx .invalidFrame)
      else
        let nextLimit := limit.map (· - 1)
        replacePrefix (setActivePage s va e) start rest nextLimit (idx + 1)

/-!
## 1.3 Range-Edit, Alias, Swap & Supply Semantics

`editOnePage` specifies the exact per-page semantics of `arch_abi::mapping::edit_range`
(`arch-abi/src/mapping.rs`):

| `EditKind` | Pre-check (`editPrecheck`) | Resulting mapping | Allocates frame? |
|---|---|---|---|
| `reserveZero acc nx onlyIfVacant` | If `onlyIfVacant`, every page must be `.absent` (`AlreadyMapped`) | `.reserved acc nx` | No (0) |
| `commitZero` | Range valid | `.privatePage .writable false zeroData` (always writable & executable) | Yes (1/page) |
| `protect acc nx missing` | If `missing = .reject`, every page must be mapped (`InvalidAddress`) | Updates `access`/`noExec`, keeps backing & data | No (0) |
| `discard` | Every page must be mapped (`InvalidAddress`) | `.reserved acc nx` (resets data to zero, keeps permissions) | No (0) |
| `makePrivate` | Every page must be mapped (`InvalidAddress`) | `.privatePage .writable nx data` (upgrades to writable private copy) | Yes (1/page) |

> **Guidance for Kernel Authors — Strict Pre-Validation & `NeedPages` Retry**
>
> - For strict edits (`reserveZero` with `only_if_vacant = true`, `protect` with
>   `Missing::Reject`, `discard`, `makePrivate`), `editPrecheck` validates the **entire** range
>   before the first mutation: a validation error always reports `completed = 0` and leaves
>   state untouched.
> - On `MappingError::NeedPages`, `replace_mappings`, `fill_mappings`, and `edit_mappings`
>   report the exact `completed` prefix so the kernel can supply more pages and resume at
>   `start.offset(completed)`.
> - By contrast, `alias_mappings` and `swap_mappings` are **all-or-nothing** on `NeedPages`:
>   retry the entire call from `start` after supplying more pages.
-/

/-- Apply a single-page `EditKind` transformation in `s.active`
    (matching `arch_abi::mapping::edit_range` in `arch-abi/src/mapping.rs`):
    - `reserveZero`: installs a demand-zero `.reserved acc nx` mapping.
    - `commitZero`: unconditionally commits a writable, executable (`noExec := false`)
      private zero-filled page (even if previously absent/read-only/shared).
    - `protect`: updates permissions on any mapped page while keeping its backing/data.
    - `discard`: replaces any mapped page's backing with the shared zero page
      (`.reserved acc nx`) while preserving its access and execute permissions.
    - `makePrivate`: makes any mapped page a writable private copy, preserving its
      `noExec` bit and observable page data. -/
def editOnePage {Data : Type} (zeroData : Data) (sharedRam : BitVec 64 → Data)
    (edit : EditKind) (cur : Mapping Data) : Mapping Data :=
  match edit with
  | .reserveZero acc nx _ => .reserved acc nx
  | .commitZero => .privatePage .writable false zeroData
  | .protect acc nx _ =>
    match cur with
    | .reserved _ _          => .reserved acc nx
    | .privatePage _ _ data  => .privatePage acc nx data
    | .shared _ _ frame      => .shared acc nx frame
    | other                  => other
  | .discard =>
    match cur with
    | .reserved acc nx       => .reserved acc nx
    | .privatePage acc nx _  => .reserved acc nx
    | .shared acc nx _       => .reserved acc nx
    | other                  => other
  | .makePrivate =>
    match cur with
    | .reserved _ nx         => .privatePage .writable nx zeroData
    | .privatePage _ nx data => .privatePage .writable nx data
    | .shared _ nx frame     => .privatePage .writable nx (sharedRam frame)
    | other                  => other

/-- Strict pre-validation for `editMappings` (matches `arch_abi::mapping::edit_range`):
    validates the entire range before the first mutation. -/
def editPrecheck {SpaceId Regs Fx Data : Type}
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (edit : EditKind) : Nat → Option MappingError
  | 0 => none
  | n + 1 =>
    match editPrecheck s start edit n with
    | some err => some err
    | none =>
      let cur := s.spaces s.active (pageAddr start n)
      match edit with
      | .reserveZero _ _ true =>
        match cur with
        | .absent => none
        | _       => some .alreadyMapped
      | .protect _ _ .reject | .discard | .makePrivate =>
        if isMapped cur then none else some .invalidAddress
      | _ => none

/-- Apply `editMappings` over `count` pages starting at `idx`, stopping if `limit` hits 0. -/
def editPrefix {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (start : BitVec 64)
    (edit : EditKind) (remaining : Nat) (limit : Option Nat) (idx : Nat) :
    MachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx :=
  match remaining with
  | 0 => (s, .ok)
  | rem + 1 =>
    match limit with
    | some 0 => (s, .partialFailure idx .needPages)
    | _ =>
      let va := pageAddr start idx
      let cur := s.spaces s.active va
      let next := editOnePage s.zeroData s.sharedRam edit cur
      editPrefix (setActivePage s va next) start edit rem (limit.map (· - 1)) (idx + 1)

/-- Snapshot a contiguous source range before `aliasMappings` (gives exact memmove
    overlap semantics independent of direction). -/
def snapshotRange {SpaceId Regs Fx Data : Type}
    (s : MachineState SpaceId Regs Fx Data) (src : BitVec 64) :
    Nat → List (Mapping Data)
  | 0     => []
  | n + 1 => snapshotRange s src n ++ [s.spaces s.active (pageAddr src n)]

/-- Write a list of entries into `s.active` starting at `dst + idx * 4096`. -/
def writeEntries {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (dst : BitVec 64)
    (entries : List (Mapping Data)) (idx : Nat) : MachineState SpaceId Regs Fx Data :=
  match entries with
  | []        => s
  | e :: rest => writeEntries (setActivePage s (pageAddr dst idx) e) dst rest (idx + 1)

/-- Ascending pairwise swap of `[a, a+count)` and `[b, b+count)` in `s.active`
    (exact ascending-order semantics, including overlapping ranges). -/
def swapPairs {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) (a b : BitVec 64) :
    Nat → Nat → MachineState SpaceId Regs Fx Data
  | 0, _       => s
  | n + 1, idx =>
    let va := pageAddr a idx
    let vb := pageAddr b idx
    let ma := s.spaces s.active va
    let mb := s.spaces s.active vb
    let s1 := setActivePage s va mb
    let s2 := setActivePage s1 vb ma
    swapPairs s2 a b n (idx + 1)

/-- Update the frame ownership ledger for `supplyPages`:
    - `callerOwned` frames in `donated` transition to `donated`.
    - `returned` frames in `reclaimed` transition to `callerOwned`.
    All other frames keep their existing owner. -/
def applySupplyLedger {SpaceId : Type}
    (ledger : BitVec 64 → FrameOwner SpaceId)
    (donated reclaimed : List (BitVec 64)) : BitVec 64 → FrameOwner SpaceId :=
  fun f =>
    match ledger f with
    | .callerOwned => if f ∈ donated then .donated else .callerOwned
    | .returned    => if f ∈ reclaimed then .callerOwned else .returned
    | other        => other

/-- Count how many frames in `donated` were actually `callerOwned` and accepted. -/
def countAccepted {SpaceId : Type} [DecidableEq SpaceId]
    (ledger : BitVec 64 → FrameOwner SpaceId) (donated : List (BitVec 64)) : Nat :=
  donated.countP (fun f => decide (ledger f = .callerOwned))

/-- Count how many frames in `reclaimed` were actually `returned` and reclaimed. -/
def countReclaimed {SpaceId : Type} [DecidableEq SpaceId]
    (ledger : BitVec 64 → FrameOwner SpaceId) (reclaimed : List (BitVec 64)) : Nat :=
  reclaimed.countP (fun f => decide (ledger f = .returned))

/-!
## 1.4 Complete Abstract Transition Function (`step` and `runAbstract`)

`step s op` defines the exact observable state transition and `OpOutcome` for all 13 `ArchOp`s.
Notable contracts for kernel authors:
- **`activate incoming`**: swaps the active space and returns `.swappedActive displaced`.
  Registers and FPU/SSE state are untouched (the kernel switches them independently).
- **`switchFx newFx`**: swaps the live FPU/SSE image and returns `.swappedFx oldFx`
  (matching `fn switch_fx(&mut self, fx: &mut Self::Fx)`).
- **`execute 0 eff`**: immediately returns `.executed .irq` without mutating memory, registers,
  or FPU state — safe to use as a timer-preemption check.
- **`supplyPages donated reclaimed`**: transfers `callerOwned` frames in `donated` to `.donated`
  and `returned` frames in `reclaimed` back to `.callerOwned`, reporting `.supplied acc recl`.
-/

/-- Single-step abstract transition for every operation in `ArchOp`. -/
def step {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) :
    ArchOp SpaceId Regs Fx Data → MachineState SpaceId Regs Fx Data × OpOutcome SpaceId Fx
  | .createSpace sid =>
    match s.lifecycle sid with
    | .uncreated =>
      ({ s with
          lifecycle := fun x => if x = sid then .parked else s.lifecycle x,
          spaces    := fun x a => if x = sid then .absent else s.spaces x a },
       .ok)
    | _ => (s, .failed .unsupported)

  | .activate incoming =>
    match s.lifecycle incoming with
    | .parked =>
      let displaced := s.active
      ({ s with
          active    := incoming,
          lifecycle := fun x =>
            if x = incoming then .active
            else if x = displaced then .parked
            else s.lifecycle x },
       .swappedActive displaced)
    | _ => (s, .failed .unsupported)

  | .userFork child =>
    match s.lifecycle child with
    | .parked =>
      ({ s with
          spaces := fun sid a =>
            if sid = child then s.spaces s.active a else s.spaces sid a },
       .ok)
    | _ => (s, .failed .unsupported)

  | .destroySpace sid =>
    match s.lifecycle sid with
    | .parked =>
      ({ s with
          lifecycle := fun x => if x = sid then .destroyed else s.lifecycle x,
          spaces    := fun x a => if x = sid then .absent else s.spaces x a },
       .ok)
    | _ => (s, .failed .unsupported)

  | .freeUserPages =>
    ({ s with
        spaces := fun sid a => if sid = s.active then .absent else s.spaces sid a,
        ledger := fun f =>
          if s.ledger f = .privateBacking s.active then .returned else s.ledger f },
     .ok)

  | .replaceMappings start entries budget =>
    replacePrefix s start entries budget 0

  | .fillMappings start count entry budget =>
    replacePrefix s start (List.replicate count entry) budget 0

  | .editMappings start count edit budget =>
    if !isValidUserRange start count then
      (s, .partialFailure 0 .invalidAddress)
    else
      match editPrecheck s start edit count with
      | some err => (s, .partialFailure 0 err)
      | none     => editPrefix s start edit count budget 0

  | .aliasMappings src dst count budget =>
    if !isValidUserRange src count || !isValidUserRange dst count then
      (s, .failed .invalidAddress)
    else
      match budget with
      | some _ => (s, .failed .needPages)
      | none   =>
        let snap := snapshotRange s src count
        (writeEntries s dst snap 0, .ok)

  | .swapMappings a b count budget =>
    if !isValidUserRange a count || !isValidUserRange b count then
      (s, .failed .invalidAddress)
    else
      match budget with
      | some _ => (s, .failed .needPages)
      | none   => (swapPairs s a b count 0, .ok)

  | .supplyPages donated reclaimed =>
    let acc := countAccepted s.ledger donated
    let recl := countReclaimed s.ledger reclaimed
    ({ s with ledger := applySupplyLedger s.ledger donated reclaimed },
     .supplied acc recl)

  | .execute maxTime eff =>
    if maxTime == 0 then
      (s, .executed .irq)
    else
      let s1 := applyGuestOps s eff.writes
      ({ s1 with regs := eff.postRegs, fx := eff.postFx },
       .executed eff.event)

  | .switchFx newFx =>
    ({ s with fx := newFx }, .swappedFx s.fx)

/-- Run an arbitrary interleaved sequence of architecture operations, collecting
    the final state and the list of observable outcomes. -/
def runAbstract {SpaceId Regs Fx Data : Type} [DecidableEq SpaceId]
    (s : MachineState SpaceId Regs Fx Data) :
    List (ArchOp SpaceId Regs Fx Data) →
    MachineState SpaceId Regs Fx Data × List (OpOutcome SpaceId Fx)
  | [] => (s, [])
  | op :: rest =>
    let (s1, out) := step s op
    let (sFinal, outs) := runAbstract s1 rest
    (sFinal, out :: outs)

end ArchAbi.Machine
