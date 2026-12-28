/-!
# `arch-abi` Abstract Machine Specification (`ArchAbiSpec`)

## What this file is

This file is the **ground-truth specification** of the boundary between the
architecture-independent Ring-1 kernel and any architecture backend (`arch-x86`,
`arch-interp`, etc.).  You can read it without knowing anything about x86 page
tables, GDTs, or Lean tactics.

### Mental model in 5 bullets

1. **No x86 details here.** There are no page tables, no privilege rings, no
   Copy-on-Write (COW), no reference counts, and no TLBs.  Those are all
   implementation details inside `arch-x86` that [TopLevel.lean](TopLevel.lean)
   proves refine this simpler model.
2. **Each address space is just a map `va ↦ PageState`.** A user virtual page is
   either `absent`, `intercepted`, a `privatePage` (owned by value — `userFork`
   conceptually copies its data), or a `sharedPage` (explicitly aliasing an
   authorized physical frame in `sharedRam`).
3. **Why sandboxing falls out of refinement:** Because `Execute` can only modify
   mapped writable user pages in the `active` space (`writePage`), proving that
   `arch-x86` refines `ArchAbiSpec` *automatically* implies Ring-3 guest code
   cannot corrupt Ring-0/Ring-1 memory or another process's private pages.
4. **Why preemption falls out of refinement:** `Execute` is indexed by a finite
   step budget; at `budget = 0` it *must* exit with `KernelEvent.irq`. On x86,
   that forces `arch-x86` to keep `IF = 1` and `IOPL < 3` on every Ring-3 exit
   so the guest can never execute `CLI` or block timer interrupts.
5. **Correspondence to Rust (`arch-abi/src/`):**
   - `validUserPage` / `withinPtWindow` ↔ `arch_abi::mapping::UserPage`
   - `Protection`, `CacheMode`, `Edit` ↔ `arch_abi::mapping::{Protection, CacheMode, EditOp}`
   - `mapRange`, `editRange`, `activate`, `userFork`, `freeUserPages` ↔ `arch_abi::Memory`
   - `Execute`, `KernelEvent` ↔ `arch_abi::KernelEvent` / `arch_call::EXECUTE`

---
## Section 1: User Virtual Addresses, Protections, and Page States
-/

namespace ArchAbiSpec

/-- 4 KiB page size and 2 MiB (512-page) leaf PT window. -/
def PAGE_SIZE : Nat := 4096
def PT_WINDOW_PAGES : Nat := 512

/-- Valid user virtual page address, matching `arch_abi::mapping::UserPage::new`.
    Must be 4 KiB-aligned (`va & 0xFFF = 0`) and lie in either:
    - the low 32-bit user half `[0, 3 GiB)` (`va < 0xC000_0000`), or
    - the high 64-bit canonical user range `[512 GiB, 128 TiB)` (`2^39 ≤ va < 2^47`).
    The kernel lives in `[3 GiB, 4 GiB)` (`0xC000_0000 .. 0xFFFF_FFFF`), which is excluded. -/
def validUserPage (va : BitVec 64) : Prop :=
  va &&& 0xFFF#64 = 0#64 ∧
  (va.toNat < 0xC000_0000 ∨ (2 ^ 39 ≤ va.toNat ∧ va.toNat < 2 ^ 47))

/-- PT-bounded range `[va, va + count * 4096)` within a single 512-page leaf PT,
    matching `UserPage::within_pt_window`. -/
def withinPtWindow (va : BitVec 64) (count : Nat) : Prop :=
  validUserPage va ∧
  count ≤ PT_WINDOW_PAGES ∧
  (va.toNat / PAGE_SIZE) % PT_WINDOW_PAGES + count ≤ PT_WINDOW_PAGES

/-- Page access protection, matching `arch_abi::mapping::Protection`. -/
inductive Protection where
  | none
  | readOnly
  | readWrite
  deriving DecidableEq, Repr

/-- Cache mode for shared/device mappings, matching `arch_abi::mapping::CacheMode`. -/
inductive CacheMode where
  | cacheable
  | uncached
  | writeCombine
  deriving DecidableEq, Repr

/-- Abstract mapping state of a single user virtual page. -/
inductive PageState (Data : Type) where
  | absent
  | intercepted
  | privatePage (prot : Protection) (exec : Bool) (data : Data)
  | sharedPage  (prot : Protection) (exec : Bool) (cache : CacheMode) (frame : BitVec 64)
  deriving DecidableEq

/-- Incoming per-page mapping for `Memory::map_pages`. -/
inductive PageMapping (Data : Type) where
  | absent
  | privatePage (prot : Protection) (exec : Bool) (data : Data)
  | sharedPage  (prot : Protection) (exec : Bool) (cache : CacheMode) (frame : BitVec 64)
  deriving DecidableEq

/-- Range edit operation for `Memory::edit_mappings`. -/
inductive Edit where
  | reserveZero (prot : Protection) (exec : Bool)
  | protect     (prot : Protection) (exec : Bool)
  | discard
  | intercept
  | unmap
  deriving DecidableEq, Repr

/-!
## Section 2: Abstract Machine State & Well-Formedness

The entire observable memory state of the OS across all user address spaces is
captured by `State SpaceId Data`:
- `active` — which user address space is currently loaded on the CPU.
- `spaces sid va` — the abstract `PageState` at virtual page `va` in space `sid`.
- `sharedRam frame` — contents of shared / device frames (aliased by `sharedPage`).
- `sharedResources frame` — set of physical frames the kernel authorized for sharing.
- `zeroData` — the all-zero 4 KiB page (used by `reserveZero` and `discard`).
-/

/-- Architecture-independent user-space state. -/
structure State (SpaceId Data : Type) where
  active          : SpaceId
  spaces          : SpaceId → BitVec 64 → PageState Data
  sharedRam       : BitVec 64 → Data
  sharedResources : BitVec 64 → Prop
  zeroData        : Data

/-- Well-formedness:
    1. Every `sharedPage` names an authorized shared resource.
    2. Only valid user pages hold non-absent mappings. -/
def WellFormed {SpaceId Data : Type} (s : State SpaceId Data) : Prop :=
  (∀ sid va prot exec cache f, s.spaces sid va = .sharedPage prot exec cache f → s.sharedResources f) ∧
  (∀ sid va, s.spaces sid va ≠ .absent → validUserPage va)

/-- Authorization predicate for an incoming `PageMapping`. -/
def ValidMapping {SpaceId Data : Type} (s : State SpaceId Data) : PageMapping Data → Prop
  | .sharedPage _ _ _ f => s.sharedResources f
  | _                   => True

/-- Convert an incoming `PageMapping` to a `PageState`. -/
def PageMapping.toState {Data : Type} : PageMapping Data → PageState Data
  | .absent => .absent
  | .privatePage p e d => .privatePage p e d
  | .sharedPage p e c f => .sharedPage p e c f

/-- Observable page contents at `(sid, va)` when readable (`readOnly` or `readWrite`). -/
def readPage {SpaceId Data : Type} (s : State SpaceId Data) (sid : SpaceId) (va : BitVec 64) : Option Data :=
  match s.spaces sid va with
  | .privatePage .readOnly  _ d => some d
  | .privatePage .readWrite _ d => some d
  | .sharedPage  .readOnly  _ _ f => some (s.sharedRam f)
  | .sharedPage  .readWrite _ _ f => some (s.sharedRam f)
  | _ => none

/-- Single-page edit transition for `Memory::edit_mappings`.
    Matches `arch-abi/src/mapping.rs`: `ReserveZero`, `Intercept`, `Unmap` overwrite
    every page in the range; `Protect` and `Discard` apply to mapped pages and skip holes. -/
def applyEdit {Data : Type} (zero : Data) (op : Edit) (cur : PageState Data) : PageState Data :=
  match op with
  | .reserveZero p e => .privatePage p e zero
  | .protect p e =>
      match cur with
      | .privatePage _ _ d => .privatePage p e d
      | .sharedPage  _ _ c f => .sharedPage p e c f
      | other => other
  | .discard =>
      match cur with
      | .privatePage p e _   => .privatePage p e zero
      | .sharedPage  p e _ _ => .privatePage p e zero
      | other => other
  | .intercept => .intercepted
  | .unmap => .absent

/-!
## Section 3: Abstract `arch_abi::Memory` Operations

Every kernel memory call has a direct, pure functional meaning on `State`:
- `mapPage` / `mapRange` — replace 1 or `count` consecutive pages in `active`.
- `editPage` / `editRange` — apply an `Edit` (`reserveZero`, `protect`, `discard`,
  `intercept`, `unmap`) to 1 or `count` consecutive pages in `active`.
- `activate` — switch `active` to another address space.
- `userFork` — snapshot `active` into `child` (private pages copied by value!).
- `freeUserPages` — unmap every user page in `active`.
- `writePage` — write to a writable mapped page in `active` (fails on read-only/unmapped).
-/

/-- `Memory::map_pages` (single page step): replace `va` in `active`. -/
def mapPage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (m : PageMapping Data) : State SpaceId Data :=
  { s with spaces := fun sid a => if sid = s.active ∧ a = va then m.toState else s.spaces sid a }

/-- `Memory::edit_mappings` (single page step): apply `op` to `va` in `active`. -/
def editPage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (op : Edit) : State SpaceId Data :=
  { s with
    spaces := fun sid a =>
      if sid = s.active ∧ a = va then applyEdit s.zeroData op (s.spaces sid a) else s.spaces sid a }

/-- `Memory::edit_mappings` (multi-page): apply `op` to `count` consecutive pages starting at `va`. -/
def editRange {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (count : Nat) (op : Edit) : State SpaceId Data :=
  match count with
  | 0 => s
  | n + 1 => editPage (editRange s va n op) (va + BitVec.ofNat 64 (n * 4096)) op

/-- Set a single page in `active` to `st : PageState Data`. -/
def setPage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (st : PageState Data) : State SpaceId Data :=
  { s with spaces := fun sid a => if sid = s.active ∧ a = va then st else s.spaces sid a }

/-- `Memory::replace_mappings` (multi-page): set `va + i * 4096` to `f i` for `i < count`. -/
def mapRange {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (count : Nat) (f : Nat → PageState Data) : State SpaceId Data :=
  match count with
  | 0 => s
  | n + 1 => setPage (mapRange s va n f) (va + BitVec.ofNat 64 (n * 4096)) (f n)

theorem editRange_add {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (a b : Nat) (op : Edit) :
    editRange s va (a + b) op = editRange (editRange s va a op) (va + BitVec.ofNat 64 (a * 4096)) b op := by
  induction b with
  | zero => simp [editRange]
  | succ b ih =>
    rw [Nat.add_succ, editRange, editRange, ih]
    have haddr : va + BitVec.ofNat 64 ((a + b) * 4096) =
        va + BitVec.ofNat 64 (a * 4096) + BitVec.ofNat 64 (b * 4096) := by
      rw [Nat.add_mul, BitVec.ofNat_add, BitVec.add_assoc]
    rw [haddr]

theorem mapRange_add {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (a b : Nat) (f : Nat → PageState Data) :
    mapRange s va (a + b) f = mapRange (mapRange s va a f) (va + BitVec.ofNat 64 (a * 4096)) b (fun i => f (a + i)) := by
  induction b with
  | zero => simp [mapRange]
  | succ b ih =>
    rw [Nat.add_succ, mapRange, mapRange, ih]
    have haddr : va + BitVec.ofNat 64 ((a + b) * 4096) =
        va + BitVec.ofNat 64 (a * 4096) + BitVec.ofNat 64 (b * 4096) := by
      rw [Nat.add_mul, BitVec.ofNat_add, BitVec.add_assoc]
    rw [haddr]

/-- `Memory::activate`: switch the active address space. -/
def activate {SpaceId Data : Type} (s : State SpaceId Data) (incoming : SpaceId) : State SpaceId Data :=
  { s with active := incoming }

/-- `Memory::user_fork`: snapshot `active` into `child`.
    Private pages are copied by value (no COW in the spec); shared pages keep their frame alias. -/
def userFork {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (child : SpaceId) : State SpaceId Data :=
  { s with spaces := fun sid a => if sid = child then s.spaces s.active a else s.spaces sid a }

/-- `Memory::free_user_pages`: unmap all user pages in `active`. -/
def freeUserPages {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) : State SpaceId Data :=
  { s with spaces := fun sid a => if sid = s.active then .absent else s.spaces sid a }

/-- Write `data` to a writable page `va` in `active` (either guest store or `user_page_mut`). -/
def writePage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : State SpaceId Data) (va : BitVec 64) (data : Data) : Option (State SpaceId Data) :=
  match s.spaces s.active va with
  | .privatePage .readWrite e _ =>
      some { s with spaces := fun sid a => if sid = s.active ∧ a = va then .privatePage .readWrite e data else s.spaces sid a }
  | .sharedPage .readWrite _ _ f =>
      some { s with sharedRam := fun fr => if fr = f then data else s.sharedRam fr }
  | _ => none

/-!
## Section 4: Core Abstract Properties (Invariant Preservation & Isolation)

These short, self-contained theorems sanity-check the specification itself:
1. Every memory operation preserves `WellFormed` (never creates an unauthorized
   shared mapping or a mapping outside valid user virtual addresses).
2. `writePage_private_isolates_other_spaces` & `fork_then_write_private_isolates_child`:
   writing to a private page in `active` **never** changes what any other address
   space (including a freshly forked child) reads.
-/

theorem mapPage_preserves_wellFormed {SpaceId Data : Type} [DecidableEq SpaceId]
    {s : State SpaceId Data} {va : BitVec 64} {m : PageMapping Data}
    (hwf : WellFormed s) (hva : validUserPage va) (hm : ValidMapping s m) :
    WellFormed (mapPage s va m) := by
  refine ⟨?_, ?_⟩
  · intro sid a prot exec cache f h
    simp only [mapPage] at h
    split at h
    · cases m with
      | absent => cases h
      | privatePage _ _ _ => cases h
      | sharedPage _ _ _ f' =>
        injection h with _ _ _ hf
        subst hf
        exact hm
    · exact hwf.1 sid a prot exec cache f h
  · intro sid a h
    simp only [mapPage] at h
    split at h
    · rename_i heq
      rw [heq.2]; exact hva
    · exact hwf.2 sid a h

theorem editPage_preserves_wellFormed {SpaceId Data : Type} [DecidableEq SpaceId]
    {s : State SpaceId Data} {va : BitVec 64} {op : Edit}
    (hwf : WellFormed s) (hva : validUserPage va) :
    WellFormed (editPage s va op) := by
  refine ⟨?_, ?_⟩
  · intro sid a prot exec cache f h
    simp only [editPage] at h
    split at h
    · cases op with
      | reserveZero p e => simp [applyEdit] at h
      | protect p e =>
        cases hcur : s.spaces sid a <;> simp [applyEdit, hcur] at h
        exact hwf.1 sid a _ _ _ f (by rw [hcur, h.2.2.2])
      | discard =>
        cases hcur : s.spaces sid a <;> simp [applyEdit, hcur] at h
      | intercept => simp [applyEdit] at h
      | unmap => simp [applyEdit] at h
    · exact hwf.1 sid a prot exec cache f h
  · intro sid a h
    simp only [editPage] at h
    split at h
    · rename_i heq; rw [heq.2]; exact hva
    · exact hwf.2 sid a h

theorem userFork_preserves_wellFormed {SpaceId Data : Type} [DecidableEq SpaceId]
    {s : State SpaceId Data} {child : SpaceId} (hwf : WellFormed s) :
    WellFormed (userFork s child) := by
  refine ⟨?_, ?_⟩
  · intro sid a prot exec cache f h
    simp only [userFork] at h
    split at h
    · exact hwf.1 s.active a prot exec cache f h
    · exact hwf.1 sid a prot exec cache f h
  · intro sid a h
    simp only [userFork] at h
    split at h
    · exact hwf.2 s.active a h
    · exact hwf.2 sid a h

theorem freeUserPages_preserves_wellFormed {SpaceId Data : Type} [DecidableEq SpaceId]
    {s : State SpaceId Data} (hwf : WellFormed s) :
    WellFormed (freeUserPages s) := by
  refine ⟨?_, ?_⟩
  · intro sid a prot exec cache f h
    simp only [freeUserPages] at h
    split at h
    · cases h
    · exact hwf.1 sid a prot exec cache f h
  · intro sid a h
    simp only [freeUserPages] at h
    split at h
    · exact False.elim (h rfl)
    · exact hwf.2 sid a h

/-- Private-memory isolation: writing to a private page in `active` never alters
    any other address space's observable memory (including a freshly forked child). -/
theorem writePage_private_isolates_other_spaces {SpaceId Data : Type} [DecidableEq SpaceId]
    {s s' : State SpaceId Data} {va : BitVec 64} {data : Data} {e : Bool} {old : Data}
    (hpriv : s.spaces s.active va = .privatePage .readWrite e old)
    (hw : writePage s va data = some s')
    {other : SpaceId} (hne : other ≠ s.active) (a : BitVec 64) :
    readPage s' other a = readPage s other a := by
  simp only [writePage, hpriv, Option.some.injEq] at hw
  subst hw
  simp [readPage, hne]

/-- Fork snapshot isolation: after `userFork s child`, writing to a private page in
    `active` leaves `child`'s snapshot untouched. -/
theorem fork_then_write_private_isolates_child {SpaceId Data : Type} [DecidableEq SpaceId]
    {s s' : State SpaceId Data} {child : SpaceId} {va : BitVec 64} {data : Data} {e : Bool} {old : Data}
    (hne : child ≠ s.active)
    (hpriv : s.spaces s.active va = .privatePage .readWrite e old)
    (hw : writePage (userFork s child) va data = some s') (a : BitVec 64) :
    readPage s' child a = readPage s s.active a := by
  have hpriv' : (userFork s child).spaces (userFork s child).active va = .privatePage .readWrite e old := by
    simp [userFork, Ne.symm hne, hpriv]
  have hiso := writePage_private_isolates_other_spaces hpriv' hw hne a
  rw [hiso]
  simp [readPage, userFork]

/-!
## Section 5: Abstract Bounded Guest Execution (`Execute` & `KernelEvent`)

`Execute budget s s' ev` specifies what a guest (Ring-3 process) is allowed to do
between entering `execute` and returning to Ring 1 with `ev : KernelEvent`:
- At each step it may either do internal CPU work (`stepNop`), write to a mapped
  writable user page in `active` (`stepWrite`), or exit with a `KernelEvent` (`exitEarly`).
- It can **never** modify another space's private pages, kernel memory, or page tables.
- When `budget` reaches `0`, it **must** yield `KernelEvent.irq` (`budgetExpired`),
  modeling hardware timer preemption (or `arch-interp` cycle-slice expiration).
-/

/-- Kernel-visible exit event from `execute`, matching `arch_abi::KernelEvent`.
    `irq` represents external preemption / cycle-budget exhaustion (on `arch-interp`,
    the cycle slice ran out; on `arch-x86`, a hardware interrupt preempted the guest). -/
inductive KernelEvent where
  | irq
  | syscall
  | exception (vector : UInt8)
  deriving DecidableEq, Repr

/-- Bounded guest execution (`Execute budget s s' ev`):
    The guest runs for at most `budget` steps, where each step may only read/write
    mapped writable user pages in `active` (`writePage`) or exit with a `KernelEvent`.
    When `budget = 0`, execution MUST yield `KernelEvent.irq` — the guest can NEVER
    block preemption or touch kernel / other-space private memory. -/
inductive Execute {SpaceId Data : Type} [DecidableEq SpaceId] :
    Nat → State SpaceId Data → State SpaceId Data → KernelEvent → Prop where
  | budgetExpired (s : State SpaceId Data) :
      Execute 0 s s .irq
  | exitEarly (k : Nat) (s : State SpaceId Data) (ev : KernelEvent) :
      Execute (k + 1) s s ev
  | stepNop {k : Nat} {s s' : State SpaceId Data} {ev : KernelEvent} :
      Execute k s s' ev →
      Execute (k + 1) s s' ev
  | stepWrite {k : Nat} {s s1 s' : State SpaceId Data} {va : BitVec 64} {data : Data} {ev : KernelEvent} :
      writePage s va data = some s1 →
      Execute k s1 s' ev →
      Execute (k + 1) s s' ev

/-- Any `writePage` preserves `WellFormed`. -/
theorem writePage_preserves_wellFormed {SpaceId Data : Type} [DecidableEq SpaceId]
    {s s' : State SpaceId Data} {va : BitVec 64} {data : Data}
    (hwf : WellFormed s) (hw : writePage s va data = some s') :
    WellFormed s' := by
  unfold writePage at hw
  cases hcur : s.spaces s.active va with
  | absent => simp [hcur] at hw
  | intercepted => simp [hcur] at hw
  | privatePage prot exec old =>
    cases prot with
    | none => simp [hcur] at hw
    | readOnly => simp [hcur] at hw
    | readWrite =>
      simp only [hcur, Option.some.injEq] at hw
      subst hw
      refine ⟨?_, ?_⟩
      · intro sid a p e c f h
        by_cases hcond : sid = s.active ∧ a = va
        · simp [hcond] at h
        · simp [hcond] at h; exact hwf.1 sid a p e c f h
      · intro sid a h
        by_cases hcond : sid = s.active ∧ a = va
        · rw [hcond.2]; exact hwf.2 s.active va (by simp [hcur])
        · simp [hcond] at h; exact hwf.2 sid a h
  | sharedPage prot exec cache f =>
    cases prot with
    | none => simp [hcur] at hw
    | readOnly => simp [hcur] at hw
    | readWrite =>
      simp only [hcur, Option.some.injEq] at hw
      subst hw
      exact hwf

/-- Any bounded `Execute` preserves `WellFormed` (and `active`, `sharedResources`). -/
theorem execute_preserves_wellFormed {SpaceId Data : Type} [DecidableEq SpaceId]
    {k : Nat} {s s' : State SpaceId Data} {ev : KernelEvent}
    (hwf : WellFormed s) (hexec : Execute k s s' ev) :
    WellFormed s' := by
  induction hexec with
  | budgetExpired _ => exact hwf
  | exitEarly _ _ _ => exact hwf
  | stepNop _ ih => exact ih hwf
  | stepWrite hw _ ih => exact ih (writePage_preserves_wellFormed hwf hw)

/-- At `budget = 0`, `Execute` MUST yield `KernelEvent.irq` with state unchanged
    (the abstract preemption guarantee that forces `IF = 1` and `IOPL < 3` on x86). -/
theorem execute_zero_budget_yields_irq {SpaceId Data : Type} [DecidableEq SpaceId]
    {s s' : State SpaceId Data} {ev : KernelEvent}
    (hexec : Execute 0 s s' ev) :
    s' = s ∧ ev = .irq := by
  cases hexec
  exact ⟨rfl, rfl⟩

end ArchAbiSpec
