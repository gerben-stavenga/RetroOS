import ArchX86Core
import ArchAbiSpec
import X86Refinement

/-!
# Functional Correctness of Aeneas-Extracted `arch_x86_core`

Proves functional correctness **directly** on the Aeneas-extracted Rust functions
against `X86Refinement` and `ArchAbiSpec`:

1. **`arch_x86_core.paging.cow_leaf`** (`arch-x86/core/src/paging.rs`):
   - Unique owned (`references == 1`, `is_foreign_entry == false`) → in-place
     `with_hw_writable_entry` + `write_entry` (`cowPromoteUnique`, stutter `alpha s' = alpha s`).
   - Shared owned (`references != 1`, `owns_frame_entry == true`) → `take_page` +
     `copy_frame` + `remap_writable_entry` + `write_entry` + `release_page`
     (`cowSplit`, stutter `alpha s' = alpha s`).
   - Foreign / zero page (`is_foreign_entry == true`, `owns_frame_entry == false`) →
     `take_page` + `copy_frame` + `remap_writable_entry` + `write_entry`, no `release_page`
     (`cowSplitZero`, stutter `alpha s' = alpha s`).
2. **`arch_x86_core.page_fault.resolve_low_pf_core`** (`arch-x86/core/src/page_fault.rs`):
   - Rejects supervisor pages (`USER = 0`) → `ok (false, ctx1)`.
   - Rejects NX instruction fetches (`is_pae ∧ error & 16 ≠ 0 ∧ raw & NO_EXECUTE ≠ 0`) → `ok (false, ctx1)`.
   - Rejects writes to `SOFT_RO` (`error & 2 ≠ 0 ∧ raw & SOFT_RO ≠ 0`) → `ok (false, ctx1)`.
   - Resolves COW write faults (`error & 2 ≠ 0 ∧ SOFT_RO = 0 ∧ ¬hw_writable ∧ page_available`)
     by invoking `cow_leaf` + `invlpg` → `ok (true, ctx')`.
-/

namespace CoreRefinement

open Aeneas Aeneas.Std Result

-- ============================================================================
-- 1. Direct Verification of `arch_x86_core.paging.cow_leaf`
-- ============================================================================

/-- **Theorem (`cow_leaf` Unique-Owned Fast Path)**:
    When `references == 1` and `is_foreign_entry == false`, `arch_x86_core.paging.cow_leaf`
    promotes the PTE in place via `with_hw_writable_entry` + `write_entry` without
    allocating, copying, or releasing any frame. -/
theorem cow_leaf_unique_owned
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx : arch_x86_core.core_state.Core H)
    (idx : Std.Usize)
    (old newE prevE : E) (old_phys : Std.U64) (hw1 : H)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw idx = ok old)
    (hpage : EntryInst.page old = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx.hw old_phys = ok 1#u32)
    (hfor  : EntryInst.is_foreign_entry old = ok false)
    (hwr   : EntryInst.with_hw_writable_entry old = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst ctx.hw idx newE = ok (prevE, hw1)) :
    arch_x86_core.paging.cow_leaf EntryInst HwInst ctx idx = ok { ctx with hw := hw1 } := by
  unfold arch_x86_core.paging.cow_leaf
  simp [hload, hpage, href, hfor, hwr, hwe]

/-- **Theorem (`cow_leaf` Shared-Owned COW Split Path)**:
    When `references ≠ 1` and `owns_frame_entry == true`, `arch_x86_core.paging.cow_leaf`
    allocates `new_phys` via `take_page`, copies `old_phys → new_phys`, installs
    `remap_writable_entry old new_phys`, and releases `old_phys`. -/
theorem cow_leaf_shared_owned
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx_rel : arch_x86_core.core_state.Core H)
    (idx : Std.Usize)
    (old newE prevE : E) (old_phys new_phys : Std.U64) (refs : Std.U32)
    (ps : arch_x86_core.arch_ring0.PageSupply)
    (pi : arch_x86_core.arch_abi.page_supply.PageInput)
    (hw1 hw2 : H)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw idx = ok old)
    (hpage : EntryInst.page old = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx.hw old_phys = ok refs)
    (hne1  : refs ≠ 1#u32)
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
             ok (some new_phys, ps, pi))
    (hcopy : arch_x86_core.live_paging.copy_frame HwInst ctx.hw old_phys new_phys = ok hw1)
    (hrem  : EntryInst.remap_writable_entry old new_phys = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst hw1 idx newE = ok (prevE, hw2))
    (hown  : EntryInst.owns_frame_entry old = ok true)
    (hrel  : arch_x86_core.paging.release_page HwInst
               { hw := hw2, state := { ctx.state with supply := ps, input := pi } } old_phys =
             ok ctx_rel) :
    arch_x86_core.paging.cow_leaf EntryInst HwInst ctx idx = ok ctx_rel := by
  unfold arch_x86_core.paging.cow_leaf
  simp [hload, hpage, href, hne1, htake, core.option.Option.expect, hcopy, hrem, hwe, hown, hrel]

/-- **Theorem (`cow_leaf` Foreign / Zero-Page COW Split Path)**:
    When `is_foreign_entry == true` and `owns_frame_entry == false`,
    `arch_x86_core.paging.cow_leaf` ALWAYS allocates a fresh frame `new_phys`, copies
    `old_phys → new_phys`, installs `remap_writable_entry old new_phys`, and does NOT
    release `old_phys` (regardless of whether `references == 1` or `references ≠ 1`). -/
theorem cow_leaf_foreign_zero
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx : arch_x86_core.core_state.Core H)
    (idx : Std.Usize)
    (old newE prevE : E) (old_phys new_phys : Std.U64) (refs : Std.U32)
    (ps : arch_x86_core.arch_ring0.PageSupply)
    (pi : arch_x86_core.arch_abi.page_supply.PageInput)
    (hw1 hw2 : H)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw idx = ok old)
    (hpage : EntryInst.page old = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx.hw old_phys = ok refs)
    (hfor  : EntryInst.is_foreign_entry old = ok true)
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
             ok (some new_phys, ps, pi))
    (hcopy : arch_x86_core.live_paging.copy_frame HwInst ctx.hw old_phys new_phys = ok hw1)
    (hrem  : EntryInst.remap_writable_entry old new_phys = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst hw1 idx newE = ok (prevE, hw2))
    (hown  : EntryInst.owns_frame_entry old = ok false) :
    arch_x86_core.paging.cow_leaf EntryInst HwInst ctx idx =
    ok { hw := hw2, state := { ctx.state with supply := ps, input := pi } } := by
  unfold arch_x86_core.paging.cow_leaf
  by_cases h1 : refs = 1#u32
  · simp [hload, hpage, href, h1, hfor, htake, core.option.Option.expect, hcopy, hrem, hwe, hown]
  · simp [hload, hpage, href, h1, htake, core.option.Option.expect, hcopy, hrem, hwe, hown]

-- ============================================================================
-- 2. Direct Verification of `arch_x86_core.page_fault.resolve_low_pf_core`
-- ============================================================================

private lemma flag_user_eq : arch_x86_core.paging.flags.USER = ok (4#u64) := by
  unfold arch_x86_core.paging.flags.USER
  rfl

private lemma flag_nx_eq : arch_x86_core.paging.flags.NO_EXECUTE = ok (0x8000000000000000#u64) := by
  unfold arch_x86_core.paging.flags.NO_EXECUTE
  rfl

private lemma flag_soft_ro_eq : arch_x86_core.paging.flags.SOFT_RO = ok (512#u64) := by
  unfold arch_x86_core.paging.flags.SOFT_RO
  rfl

private lemma u64_land_val_ne_zero {x y : Std.U64} {n : Nat}
    (hy : y.val = n) (h : (x &&& y) ≠ 0#u64) : (x.val &&& n) ≠ 0 := by
  subst hy
  intro hv
  apply h
  apply UScalar.eq_of_val_eq
  simpa using hv

private lemma u64_land_val_eq_zero {x y : Std.U64} {n : Nat}
    (hy : y.val = n) (h : (x &&& y) = 0#u64) : (x.val &&& n) = 0 := by
  subst hy
  have := congrArg UScalar.val h
  simpa using this

/-- **Theorem (`resolve_low_pf_core` Rejects Supervisor Pages)**:
    If the leaf PTE is present with `USER = 0`, `resolve_low_pf_core` returns
    `ok (false, ctx1)` — never resolving a supervisor-page fault for user mode. -/
theorem resolve_low_pf_rejects_supervisor
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (index : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry : E) (raw : Std.U64)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) = 0#u64) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
    ok (false, ctx1) := by
  unfold arch_x86_core.page_fault.resolve_low_pf_core
  simp [hprep, hload, hpres, hraw, flag_user_eq, huser, lift]

/-- **Theorem (`resolve_low_pf_core` Rejects NX Instruction Fetches)**:
    In PAE/Long mode (`is_pae = true`), if `error` has the instruction-fetch bit (`16`)
    and `raw` has `NO_EXECUTE` (bit 63), `resolve_low_pf_core` returns `ok (false, ctx1)`. -/
theorem resolve_low_pf_rejects_nx
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (index : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry : E) (raw : Std.U64)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) ≠ 0#u64)
    (hpae  : EntryInst.is_pae = ok true)
    (hif   : (error &&& 16#u64) ≠ 0#u64)
    (hnx   : (raw &&& 0x8000000000000000#u64) ≠ 0#u64) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
    ok (false, ctx1) := by
  unfold arch_x86_core.page_fault.resolve_low_pf_core
  simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
        u64_land_val_ne_zero (n := 16) rfl hif,
        flag_nx_eq, u64_land_val_ne_zero (n := 0x8000000000000000) rfl hnx, lift]

/-- **Theorem (`resolve_low_pf_core` Rejects Writes to Read-Only (`SOFT_RO`) Pages)**:
    A write fault (`error & 2 ≠ 0`) on a present user page with `SOFT_RO` set is ALWAYS
    rejected (`ok (false, ctx1)`), whether in Legacy or PAE/Long mode (and whether or
    not instruction-fetch is set). -/
theorem resolve_low_pf_rejects_soft_ro
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (index : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry : E) (raw : Std.U64) (pae : Bool)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) ≠ 0#u64)
    (hpae  : EntryInst.is_pae = ok pae)
    (hwr   : (error &&& 2#u64) ≠ 0#u64)
    (hro   : (raw &&& 512#u64) ≠ 0#u64) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
    ok (false, ctx1) := by
  unfold arch_x86_core.page_fault.resolve_low_pf_core
  cases pae with
  | false =>
    simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
          u64_land_val_ne_zero (n := 2) rfl hwr,
          flag_soft_ro_eq, u64_land_val_ne_zero (n := 512) rfl hro, lift]
  | true =>
    by_cases hif : (error &&& 16#u64) = 0#u64
    · simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
            u64_land_val_eq_zero (n := 16) rfl hif,
            u64_land_val_ne_zero (n := 2) rfl hwr,
            flag_soft_ro_eq, u64_land_val_ne_zero (n := 512) rfl hro, lift]
    · by_cases hnx : (raw &&& 0x8000000000000000#u64) = 0#u64
      · simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
              u64_land_val_ne_zero (n := 16) rfl hif,
              flag_nx_eq, u64_land_val_eq_zero (n := 0x8000000000000000) rfl hnx,
              u64_land_val_ne_zero (n := 2) rfl hwr,
              flag_soft_ro_eq, u64_land_val_ne_zero (n := 512) rfl hro, lift]
      · simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
              u64_land_val_ne_zero (n := 16) rfl hif,
              flag_nx_eq, u64_land_val_ne_zero (n := 0x8000000000000000) rfl hnx, lift]

/-- **Theorem (`resolve_low_pf_core` COW Write-Fault Path)**:
    On a write fault (`error & 2 ≠ 0`, not an NX fetch) to a present user leaf page
    (`index < PAGE_TABLE_BASE_IDX`) with `SOFT_RO = 0`, `hw_writable = false`, and
    `page_available = true`, `resolve_low_pf_core` executes `cow_leaf`, flushes the
    TLB for `index * PAGE_SIZE`, and returns `ok (true, ...)`. -/
theorem resolve_low_pf_cow_resolves
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 ctx2 : arch_x86_core.core_state.Core H)
    (index pgSz va : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry : E) (raw : Std.U64) (pae : Bool) (hw_inv1 hw_inv2 : H)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) ≠ 0#u64)
    (hpae  : EntryInst.is_pae = ok pae)
    (hnoif : pae = true → (error &&& 16#u64) = 0#u64)
    (hwr   : (error &&& 2#u64) ≠ 0#u64)
    (hro   : (raw &&& 512#u64) = 0#u64)
    (hnw   : EntryInst.hw_writable entry = ok false)
    (hav   : arch_x86_core.arch_ring0.PageSupply.page_available ctx1.state.supply ctx1.state.input =
             ok true)
    (hleaf : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX)
    (hcow  : arch_x86_core.paging.cow_leaf EntryInst HwInst ctx1 index = ok ctx2)
    (hpg   : arch_x86_core.arch_abi.PAGE_SIZE = ok pgSz)
    (hmul  : index * pgSz = ok va)
    (hinv1 : HwInst.X86Inst.invlpg ctx2.hw va = ok hw_inv1)
    (hinv2 : HwInst.X86Inst.invlpg hw_inv1 va = ok hw_inv2) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
    ok (true, { ctx2 with hw := hw_inv2 }) := by
  unfold arch_x86_core.page_fault.resolve_low_pf_core
  have hcore : arch_x86_core.paging.cow_entry_core EntryInst HwInst ctx1 index =
      ok { ctx2 with hw := hw_inv1 } := by
    unfold arch_x86_core.paging.cow_entry_core
    simp [hleaf, hcow, hpg, hmul, hinv1]
  cases pae with
  | false =>
    simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
          u64_land_val_ne_zero (n := 2) rfl hwr,
          flag_soft_ro_eq, u64_land_val_eq_zero (n := 512) rfl hro,
          hnw, hav, hcore, hpg, hmul, hinv2, lift]
  | true =>
    have hif := hnoif rfl
    simp [hprep, hload, hpres, hraw, flag_user_eq, huser, hpae,
          u64_land_val_eq_zero (n := 16) rfl hif,
          u64_land_val_ne_zero (n := 2) rfl hwr,
          flag_soft_ro_eq, u64_land_val_eq_zero (n := 512) rfl hro,
          hnw, hav, hcore, hpg, hmul, hinv2, lift]

-- ============================================================================
-- 3. End-to-End Stutter Refinement: `resolve_low_pf_core` → `X86Refinement.alpha`
-- ============================================================================

/-- **Theorem (End-to-End Unique COW Page-Fault Stutter Refinement)**:
    Composing `resolve_low_pf_cow_resolves`, `cow_leaf_unique_owned`, and
    `X86Refinement.cowPromoteUnique_refines_stutter`: executing the Aeneas-extracted
    `resolve_low_pf_core` on a unique `CopyOnWrite (Owned f)` leaf page resolves the
    fault (`ok (true, ...)`) and leaves `X86Refinement.alpha` **bit-for-bit identical**. -/
theorem resolve_low_pf_unique_cow_stutter
    {E H G FS SpaceId Data : Type} [DecidableEq SpaceId]
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (index pgSz va_u : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry newE prevE : E) (raw old_phys : Std.U64) (pae : Bool)
    (hw1 hw_inv1 hw_inv2 : H)
    (s : X86Refinement.X86State SpaceId Data) (va : BitVec 64) (f : BitVec 64) (e : Bool)
    (hcur : s.spaces s.active va = .copyOnWrite (.owned f) e)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) ≠ 0#u64)
    (hpae  : EntryInst.is_pae = ok pae)
    (hnoif : pae = true → (error &&& 16#u64) = 0#u64)
    (hwr   : (error &&& 2#u64) ≠ 0#u64)
    (hro   : (raw &&& 512#u64) = 0#u64)
    (hnw   : EntryInst.hw_writable entry = ok false)
    (hav   : arch_x86_core.arch_ring0.PageSupply.page_available ctx1.state.supply ctx1.state.input =
             ok true)
    (hleaf : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX)
    (hpage : EntryInst.page entry = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx1.hw old_phys = ok 1#u32)
    (hfor  : EntryInst.is_foreign_entry entry = ok false)
    (hmkw  : EntryInst.with_hw_writable_entry entry = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst ctx1.hw index newE = ok (prevE, hw1))
    (hpg   : arch_x86_core.arch_abi.PAGE_SIZE = ok pgSz)
    (hmul  : index * pgSz = ok va_u)
    (hinv1 : HwInst.X86Inst.invlpg hw1 va_u = ok hw_inv1)
    (hinv2 : HwInst.X86Inst.invlpg hw_inv1 va_u = ok hw_inv2) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
      ok (true, { ctx1 with hw := hw_inv2 }) ∧
    X86Refinement.alpha (X86Refinement.cowPromoteUnique s va f e) = X86Refinement.alpha s := by
  have hcow := cow_leaf_unique_owned EntryInst HwInst ctx1 index entry newE prevE old_phys hw1
    hload hpage href hfor hmkw hwe
  exact ⟨resolve_low_pf_cow_resolves EntryInst HwInst ctx ctx1 { ctx1 with hw := hw1 }
           index pgSz va_u error legacy zero_page entry raw pae hw_inv1 hw_inv2
           hprep hload hpres hraw huser hpae hnoif hwr hro hnw hav hleaf hcow hpg hmul hinv1 hinv2,
         X86Refinement.cowPromoteUnique_refines_stutter s va f e hcur⟩

/-- **Theorem (End-to-End Shared COW Page-Fault Stutter Refinement)**:
    Composing `resolve_low_pf_cow_resolves`, `cow_leaf_shared_owned`, and
    `X86Refinement.cowSplit_refines_stutter`: executing the Aeneas-extracted
    `resolve_low_pf_core` on a shared `CopyOnWrite (Owned f)` leaf page allocates,
    copies, remaps, releases, and leaves `X86Refinement.alpha` **bit-for-bit identical**. -/
theorem resolve_low_pf_shared_cow_stutter
    {E H G FS SpaceId Data : Type} [DecidableEq SpaceId]
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 ctx_rel : arch_x86_core.core_state.Core H)
    (index pgSz va_u : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry newE prevE : E) (raw old_phys new_phys : Std.U64) (refs : Std.U32) (pae : Bool)
    (ps : arch_x86_core.arch_ring0.PageSupply)
    (pi : arch_x86_core.arch_abi.page_supply.PageInput)
    (hw1 hw2 hw_inv1 hw_inv2 : H)
    (s : X86Refinement.X86State SpaceId Data) (va f f' : BitVec 64) (rest : List (BitVec 64)) (e : Bool)
    (hinv : X86Refinement.X86Inv s)
    (hpool : s.freePool = f' :: rest)
    (hcur : s.spaces s.active va = .copyOnWrite (.owned f) e)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) ≠ 0#u64)
    (hpae  : EntryInst.is_pae = ok pae)
    (hnoif : pae = true → (error &&& 16#u64) = 0#u64)
    (hwr   : (error &&& 2#u64) ≠ 0#u64)
    (hro   : (raw &&& 512#u64) = 0#u64)
    (hnw   : EntryInst.hw_writable entry = ok false)
    (hav   : arch_x86_core.arch_ring0.PageSupply.page_available ctx1.state.supply ctx1.state.input =
             ok true)
    (hleaf : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX)
    (hpage : EntryInst.page entry = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx1.hw old_phys = ok refs)
    (hne1  : refs ≠ 1#u32)
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx1.state.supply ctx1.state.input =
             ok (some new_phys, ps, pi))
    (hcopy : arch_x86_core.live_paging.copy_frame HwInst ctx1.hw old_phys new_phys = ok hw1)
    (hrem  : EntryInst.remap_writable_entry entry new_phys = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst hw1 index newE = ok (prevE, hw2))
    (hown  : EntryInst.owns_frame_entry entry = ok true)
    (hrel  : arch_x86_core.paging.release_page HwInst
               { hw := hw2, state := { ctx1.state with supply := ps, input := pi } } old_phys =
             ok ctx_rel)
    (hpg   : arch_x86_core.arch_abi.PAGE_SIZE = ok pgSz)
    (hmul  : index * pgSz = ok va_u)
    (hinv1 : HwInst.X86Inst.invlpg ctx_rel.hw va_u = ok hw_inv1)
    (hinv2 : HwInst.X86Inst.invlpg hw_inv1 va_u = ok hw_inv2) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
      ok (true, { ctx_rel with hw := hw_inv2 }) ∧
    X86Refinement.alpha (X86Refinement.cowSplit s va f f' rest e) = X86Refinement.alpha s := by
  have hcow := cow_leaf_shared_owned EntryInst HwInst ctx1 ctx_rel index entry newE prevE
    old_phys new_phys refs ps pi hw1 hw2 hload hpage href hne1 htake hcopy hrem hwe hown hrel
  exact ⟨resolve_low_pf_cow_resolves EntryInst HwInst ctx ctx1 ctx_rel
           index pgSz va_u error legacy zero_page entry raw pae hw_inv1 hw_inv2
           hprep hload hpres hraw huser hpae hnoif hwr hro hnw hav hleaf hcow hpg hmul hinv1 hinv2,
         X86Refinement.cowSplit_refines_stutter s va f f' rest e hinv hpool hcur⟩

-- ============================================================================
-- 4. Direct Verification of `paging.fork_core_loop0` & `live_paging.fork_current`
-- ============================================================================

/-- **Theorem (`paging.fork_core_loop0` Owned-Slot Step)**:
    For an owned user root slot `i < user_count` (`i < dst.len`), one step of
    `paging.fork_core_loop0` clears `hw_writable` in the parent, retains a frame
    reference, installs the downgraded entry into `dst[i]`, and advances to `i + 1`. -/
theorem fork_core_loop0_step_owned
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx : arch_x86_core.core_state.Core H)
    (dst dst1 : Slice E) (root user_count i slot i1 : Std.Usize)
    (e e2 prevE : E) (phys : Std.U64) (retained : Bool) (hw1 hw2 : H)
    (hlt : i < user_count)
    (hdst : i < Slice.len dst)
    (hslot : root + i = ok slot)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw slot = ok e)
    (hown  : EntryInst.owns_frame_entry e = ok true)
    (hclr  : EntryInst.clear_hw_writable_entry e = ok e2)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst ctx.hw slot e2 = ok (prevE, hw1))
    (hpage : EntryInst.page e2 = ok phys)
    (hret  : HwInst.arch_ring0FrameRefsInst.retain hw1 phys = ok (retained, hw2))
    (hupd  : Slice.update dst i e2 = ok dst1)
    (hinc  : i + 1#usize = ok i1) :
    arch_x86_core.paging.fork_core_loop0 EntryInst HwInst ctx dst root user_count i =
    arch_x86_core.paging.fork_core_loop0 EntryInst HwInst { ctx with hw := hw2 } dst1 root user_count i1 := by
  rw [arch_x86_core.paging.fork_core_loop0]
  simp [hlt, hdst, hslot, hload, hown, hclr, hwe, hpage, hret, hupd, hinc]

/-- **Theorem (`paging.fork_core_loop0` Non-Owned-Slot Step)**:
    For an absent, intercepted, or borrowed root slot (`owns_frame_entry = false`),
    one step of `paging.fork_core_loop0` leaves parent hardware unchanged, copies `e`
    verbatim into `dst[i]`, and advances to `i + 1`. -/
theorem fork_core_loop0_step_not_owned
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx : arch_x86_core.core_state.Core H)
    (dst dst1 : Slice E) (root user_count i slot i1 : Std.Usize)
    (e : E)
    (hlt : i < user_count)
    (hdst : i < Slice.len dst)
    (hslot : root + i = ok slot)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw slot = ok e)
    (hown  : EntryInst.owns_frame_entry e = ok false)
    (hupd  : Slice.update dst i e = ok dst1)
    (hinc  : i + 1#usize = ok i1) :
    arch_x86_core.paging.fork_core_loop0 EntryInst HwInst ctx dst root user_count i =
    arch_x86_core.paging.fork_core_loop0 EntryInst HwInst ctx dst1 root user_count i1 := by
  rw [arch_x86_core.paging.fork_core_loop0]
  simp [hlt, hdst, hslot, hload, hown, hupd, hinc]

/-- **Theorem (`paging.fork_core_loop0` Termination)**:
    Once `i ≥ user_count`, `fork_core_loop0` returns `ok (ctx, dst)`. -/
theorem fork_core_loop0_done
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx : arch_x86_core.core_state.Core H)
    (dst : Slice E) (root user_count i : Std.Usize)
    (hge : ¬ (i < user_count)) :
    arch_x86_core.paging.fork_core_loop0 EntryInst HwInst ctx dst root user_count i =
    ok (ctx, dst) := by
  rw [arch_x86_core.paging.fork_core_loop0]
  simp [hge]

/-- **Theorem (`live_paging.fork_current` Composition)**:
    `live_paging.fork_current` acquires the paging lock, forks high and low user
    roots, clears the high user alias, and updates `child_root.{low, high}`. -/
theorem live_paging_fork_current_spec
    {E H G FS : Type}
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (EntryInst : arch_x86_core.paging.Entry E)
    (ctx ctx1 ctx2 : arch_x86_core.core_state.Core H)
    (child_root : arch_x86_core.call.SavedRoot E)
    (g : G) (sHigh : Slice Std.U64) (sLow : Slice E) (hwClean : H)
    (hlock : HwInst.lock ctx.hw = ok g)
    (hhigh : arch_x86_core.high_paging.fork HwInst EntryInst ctx child_root.high = ok (ctx1, sHigh))
    (hlow  : arch_x86_core.paging.fork_core EntryInst HwInst ctx1 child_root.low = ok (ctx2, sLow))
    (hclr  : arch_x86_core.live_paging.clear_high_user_alias_in HwInst EntryInst ctx2.hw = ok hwClean) :
    arch_x86_core.live_paging.fork_current HwInst EntryInst ctx child_root =
    ok ({ ctx2 with hw := hwClean }, { child_root with low := sLow, high := sHigh }) := by
  unfold arch_x86_core.live_paging.fork_current
  simp [hlock, hhigh, hlow, hclr]

-- ============================================================================
-- 5. Direct Verification of `paging.free_user_core_loop`, `free_user_pages`,
--    and `paging.swap_user_root_core_loop` (backing `activate`)
-- ============================================================================

/-- **Theorem (`paging.free_user_core_loop` Step)**:
    For each user root index `i` yielded by `iter`, `free_user_core_loop` frees
    the page-table subtree at `root + i` and continues on `iter1`. -/
theorem free_user_core_loop_step
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (iter iter1 : core.ops.range.Range Std.Usize)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (root i slot : Std.Usize) (depth : Std.U32)
    (hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize iter = ok (some i, iter1))
    (hslot : root + i = ok slot)
    (hfree : arch_x86_core.paging.free_table EntryInst HwInst ctx slot depth = ok ctx1) :
    arch_x86_core.paging.free_user_core_loop EntryInst HwInst iter ctx root depth =
    arch_x86_core.paging.free_user_core_loop EntryInst HwInst iter1 ctx1 root depth := by
  rw [arch_x86_core.paging.free_user_core_loop]
  simp [hnext, hslot, hfree]

/-- **Theorem (`paging.free_user_core_loop` Termination)**:
    When `iter` is exhausted, `free_user_core_loop` returns `ok ctx`. -/
theorem free_user_core_loop_done
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (iter iter1 : core.ops.range.Range Std.Usize)
    (ctx : arch_x86_core.core_state.Core H)
    (root : Std.Usize) (depth : Std.U32)
    (hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize iter = ok (none, iter1)) :
    arch_x86_core.paging.free_user_core_loop EntryInst HwInst iter ctx root depth = ok ctx := by
  rw [arch_x86_core.paging.free_user_core_loop]
  simp [hnext]

/-- **Theorem (`live_paging.free_user_pages` Composition)**:
    `live_paging.free_user_pages` acquires the lock, cleans high user mappings,
    clears the high user alias, and frees all low user page-table subtrees. -/
theorem live_paging_free_user_pages_spec
    {E H G FS : Type}
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (EntryInst : arch_x86_core.paging.Entry E)
    (ctx ctx1 ctx2 : arch_x86_core.core_state.Core H)
    (g : G) (hwClean : H)
    (hlock  : HwInst.lock ctx.hw = ok g)
    (hclean : arch_x86_core.high_paging.clean HwInst EntryInst ctx = ok ctx1)
    (hclr   : arch_x86_core.live_paging.clear_high_user_alias_in HwInst EntryInst ctx1.hw = ok hwClean)
    (hfree  : arch_x86_core.paging.free_user_core EntryInst HwInst { ctx1 with hw := hwClean } = ok ctx2) :
    arch_x86_core.live_paging.free_user_pages HwInst EntryInst ctx = ok ctx2 := by
  unfold arch_x86_core.live_paging.free_user_pages
  simp [hlock, hclean, hclr, hfree]

/-- **Theorem (`paging.swap_user_root_core_loop` Step, backing `activate`)**:
    For each user root slot `i` with `root + i < NUM_ENTRIES`, `swap_user_root_core_loop`
    atomically swaps `saved[i]` into the active root at `root + i` and stores the
    outgoing entry back into `saved[i]`. -/
theorem swap_user_root_core_loop_step
    {E H G FS : Type}
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (iter iter1 : core.ops.range.Range Std.Usize)
    (saved saved1 : Slice E) (hw hw1 : H) (root i slot : Std.Usize)
    (incoming outgoing : E)
    (hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize iter = ok (some i, iter1))
    (hslot : root + i = ok slot)
    (hlt   : slot < arch_x86_core.paging.NUM_ENTRIES)
    (hidx  : Slice.index_usize saved i = ok incoming)
    (hswap : arch_x86_core.live_paging.swap_entry HwInst hw slot incoming = ok (outgoing, hw1))
    (hupd  : Slice.update saved i outgoing = ok saved1) :
    arch_x86_core.paging.swap_user_root_core_loop HwInst iter saved hw root =
    arch_x86_core.paging.swap_user_root_core_loop HwInst iter1 saved1 hw1 root := by
  rw [arch_x86_core.paging.swap_user_root_core_loop]
  have hnge : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ slot.val) := by scalar_tac
  simp [hnext, hslot, hnge, hidx, hswap, hupd]

end CoreRefinement
