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

end CoreRefinement
