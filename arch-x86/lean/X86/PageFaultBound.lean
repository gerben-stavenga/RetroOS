/-
  RetroOS End-to-End Page-Fault Reserve Bound Proofs (Aeneas -> Lean 4)
  =====================================================================

  Directly verifies the real Rust page-fault handlers in `arch-x86/src/pf.rs`
  (`arch_x86_core.pf.handle_low_pf_guarded`, `arch_x86_core.pf.handle_high_pf_guarded`) built
  directly on `crate::paging` (`paging.PagingOps`, `paging.HighTableOps`) and
  `arch_abi.backend.page_supply.PageSupplyOps`:
    1. `handle_low_pf_e32_guarded_never_ooms`: Legacy 32-bit `#PF` consumes ≤ 2
       reserve pages and NEVER panics when `reserve ≥ 2` (≤ `FAULT_PAGES = 6`).
    2. `handle_low_pf_e64_guarded_never_ooms`: PAE/Compat 64-bit `#PF` consumes ≤ 3
       reserve pages and NEVER panics when `reserve ≥ 3` (≤ `FAULT_PAGES = 6`).
    3. `handle_high_pf_guarded_never_ooms`: Long-mode high 47-bit `#PF` consumes ≤ 4
       reserve pages and NEVER panics when `reserve ≥ 4` (≤ `FAULT_PAGES = 6`).
    4. `monitor_two_page_pae_never_ooms`: Two consecutive PAE low faults starting
       from `reserve ≥ 6` (`FAULT_PAGES`) both succeed without panicking
       (`3 + 3 = 6 ≤ FAULT_PAGES`).
-/

import Aeneas
import X86.ArchX86Core

open Aeneas Aeneas.Std Result ControlFlow
open arch_x86_core arch_x86_core.pf

set_option maxHeartbeats 800000
set_option maxRecDepth 2048

namespace X86.PageFaultBound

-- ============================================================================
-- 0. Small Constants & Step Lemmas
-- ============================================================================

private theorem usize_max_ge_2m : 2000000 ≤ UScalar.max .Usize := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

private theorem u64_and_511_cast_usize_lt_512 (x : Std.U64) :
    (UScalar.cast .Usize (x &&& 511#u64)).val < 512 := by
  have hmax := usize_max_ge_2m
  have h1 : (x &&& 511#u64).val ≤ 511 := by
    change (x.bv &&& (511 : BitVec 64)).toNat ≤ 511
    have hle : (x.bv &&& (511 : BitVec 64)).toNat ≤ (511 : BitVec 64).toNat :=
      Nat.and_le_right
    simpa using hle
  simp only [UScalar.cast_val_eq]
  have hlt : (x &&& 511#u64).val < 2 ^ UScalarTy.Usize.numBits := by
    simp only [UScalar.max] at hmax; omega
  rw [Nat.mod_eq_of_lt hlt]
  omega

@[local step] private theorem u64_shr_8 (x : Std.U64) : (x >>> 8#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_12 (x : Std.U64) : (x >>> 12#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_16 (x : Std.U64) : (x >>> 16#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_21 (x : Std.U64) : (x >>> 21#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_24 (x : Std.U64) : (x >>> 24#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_30 (x : Std.U64) : (x >>> 30#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_32 (x : Std.U64) : (x >>> 32#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_39 (x : Std.U64) : (x >>> 39#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_40 (x : Std.U64) : (x >>> 40#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_48 (x : Std.U64) : (x >>> 48#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_56 (x : Std.U64) : (x >>> 56#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_8 (x : Std.U64) : (x <<< 8#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_12 (x : Std.U64) : (x <<< 12#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_16 (x : Std.U64) : (x <<< 16#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_24 (x : Std.U64) : (x <<< 24#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_32 (x : Std.U64) : (x <<< 32#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_40 (x : Std.U64) : (x <<< 40#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_48 (x : Std.U64) : (x <<< 48#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_56 (x : Std.U64) : (x <<< 56#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shr_8 (x : Std.U32) : (x >>> 8#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shr_16 (x : Std.U32) : (x >>> 16#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shr_24 (x : Std.U32) : (x >>> 24#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shl_8 (x : Std.U32) : (x <<< 8#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shl_16 (x : Std.U32) : (x <<< 16#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shl_24 (x : Std.U32) : (x <<< 24#i32) ⦃ _ => True ⦄ := by step*

@[local step] private theorem PRESENT_spec : paging.flags.PRESENT ⦃ _ => True ⦄ := by
  unfold paging.flags.PRESENT; step*
@[local step] private theorem READ_WRITE_spec : paging.flags.READ_WRITE ⦃ _ => True ⦄ := by
  unfold paging.flags.READ_WRITE; step*
@[local step] private theorem USER_spec : paging.flags.USER ⦃ _ => True ⦄ := by
  unfold paging.flags.USER; step*
@[local step] private theorem SOFT_RO_spec : paging.flags.SOFT_RO ⦃ _ => True ⦄ := by
  unfold paging.flags.SOFT_RO; step*
@[local step] private theorem NO_ACCESS_spec : paging.flags.NO_ACCESS ⦃ _ => True ⦄ := by
  unfold paging.flags.NO_ACCESS; step*
@[local step] private theorem FOREIGN_spec : paging.flags.FOREIGN ⦃ _ => True ⦄ := by
  unfold paging.flags.FOREIGN; step*
@[local step] private theorem NO_EXECUTE_spec : paging.flags.NO_EXECUTE ⦃ _ => True ⦄ := by
  unfold paging.flags.NO_EXECUTE; step*
@[local step] private theorem BLOCKED_spec : arch_x86_core.pf.BLOCKED ⦃ _ => True ⦄ := by
  unfold arch_x86_core.pf.BLOCKED; step*
@[local step] private theorem RESERVED_spec : arch_x86_core.pf.RESERVED ⦃ _ => True ⦄ := by
  unfold arch_x86_core.pf.RESERVED; step*
@[local step] private theorem HIGH_START_spec : arch_x86_core.pf.HIGH_START ⦃ _ => True ⦄ := by
  unfold arch_x86_core.pf.HIGH_START; step*
@[local step] private theorem HIGH_END_spec : arch_x86_core.pf.HIGH_END ⦃ _ => True ⦄ := by
  unfold arch_x86_core.pf.HIGH_END; step*

-- ============================================================================
-- 1. Supply & Hardware I/O Specifications
-- ============================================================================

/-- Specification of a `PageSupplyOps` implementation matching `SupplyCore`'s
    fault-mode reserve accounting (`FAULT_PAGES = 6`). -/
structure SupplySpec {S : Type _} (sOps : arch_abi.backend.page_supply.PageSupplyOps S) where
  depth : S → Nat
  reserve : S → Nat
  faultPages : S → Nat
  references_ok : ∀ s p, sOps.references s p ⦃ _ => True ⦄
  retain_ok : ∀ s p, sOps.retain s p ⦃ (_, s') =>
    depth s' = depth s ∧
    reserve s' = reserve s ∧
    faultPages s' = faultPages s ⦄
  take_page_ok : ∀ s input,
    depth s ≠ 0 →
    1 ≤ reserve s →
    sOps.take_page s input ⦃ (o, s', _) =>
      (∃ p, o = some p) ∧
      depth s' = depth s ∧
      reserve s' = reserve s - 1 ∧
      faultPages s' = faultPages s + 1 ⦄
  release_page_link_ok : ∀ s p,
    sOps.release_page_link s p ⦃ (_, s') =>
      depth s' = depth s ∧
      reserve s ≤ reserve s' ∧
      faultPages s' = faultPages s ⦄
  fault_enter_ok : ∀ s,
    depth s = 0 →
    sOps.fault_enter s ⦃ s' =>
      depth s' = 1 ∧
      reserve s' = reserve s ∧
      faultPages s' = 0 ⦄
  fault_exit_ok : ∀ s,
    depth s = 1 →
    faultPages s ≤ 6 →
    sOps.fault_exit s ⦃ s' =>
      depth s' = 0 ∧
      reserve s' = reserve s ∧
      faultPages s' = faultPages s ⦄

/-- Totality and slice-length preservation for low-4GiB `paging.PagingOps`. -/
structure TotalLowOps {H E : Type _} (ops : paging.PagingOps H E) : Prop where
  publish_kernel_root_ok : ∀ hw slot e, ops.publish_kernel_root hw slot e ⦃ _ => True ⦄
  temp_swap_in_ok : ∀ hw entries frame,
    ops.temp_swap_in hw entries frame ⦃ (_, _, entries') => entries'.length = entries.length ⦄
  invlpg_ok : ∀ hw i, ops.invlpg hw i ⦃ _ => True ⦄
  invalidate_tlb_ok : ∀ hw, ops.invalidate_tlb hw ⦃ _ => True ⦄
  flush_tlb_ok : ∀ hw cpu entries,
    ops.flush_tlb hw cpu entries ⦃ (_, _, entries') => entries'.length = entries.length ⦄

/-- Totality for long-mode high-47-bit `paging.HighTableOps`. -/
structure TotalHighOps {H : Type _} (ops : paging.HighTableOps H) : Prop where
  read_root_ok : ∀ hw i, ops.read_root hw i ⦃ _ => True ⦄
  write_root_ok : ∀ hw i e, ops.write_root hw i e ⦃ _ => True ⦄
  temp_swap_in_ok : ∀ hw frame, ops.temp_swap_in hw frame ⦃ _ => True ⦄
  invalidate_tlb_ok : ∀ hw, ops.invalidate_tlb hw ⦃ _ => True ⦄

-- ============================================================================
-- 2. Tactic Infrastructure & Byte/Entry Step Lemmas
-- ============================================================================

@[local step] private theorem option_expect_some_ok {α : Type _} (o : Option α) (msg : Str)
    {x : α} (hs : o = some x) :
    core.option.Option.expect o msg ⦃ r => r = x ⦄ := by
  subst hs
  simp [core.option.Option.expect]

open Lean Elab Tactic in
local elab "unpack_prods" : tactic => withMainContext do
  for ldecl in ← getLCtx do
    if ldecl.isImplementationDetail then continue
    let ty ← Meta.whnf ldecl.type
    if ty.isAppOfArity ``Prod 2 then
      let g ← getMainGoal
      let subgoals ← g.cases ldecl.fvarId
      replaceMainGoal (subgoals.toList.map (·.mvarId))
      return
  throwError "no prod hyp"

private theorem result_bind_assoc {α β γ : Type _} (x : Result α) (f : α → Result β) (g : β → Result γ) :
    (do let a ← (do let b ← x; f b); g a) = (do let b ← x; let a ← f b; g a) := by
  exact bind_assoc x f g

private theorem spec_ite {α : Type _} (c : Prop) [Decidable c] (a b : Result α) (P : α → Prop)
    (ht : c → a ⦃ P ⦄) (hf : ¬c → b ⦃ P ⦄) :
    (if c then a else b) ⦃ P ⦄ := by
  by_cases h : c <;> simp [h, ht, hf]

private theorem spec_bind_ite {α β : Type _} (c : Prop) [Decidable c] (a b : Result α)
    (k : α → Result β) (P : β → Prop)
    (ht : c → (do let x ← a; k x) ⦃ P ⦄) (hf : ¬c → (do let x ← b; k x) ⦃ P ⦄) :
    (do let x ← (if c then a else b); k x) ⦃ P ⦄ := by
  by_cases h : c <;> simp [h, ht, hf]

local syntax "pf_walk" : tactic
local macro_rules
  | `(tactic| pf_walk) => `(tactic|
      first
        | (unpack_prods <;> pf_walk)
        | (dsimp only <;> pf_walk)
        | (step <;> pf_walk)
        | (simp only [lift, result_bind_assoc, Std.bind_ok, WP.spec_ok] <;> pf_walk)
        | (apply spec_ite <;> (intro _; first | (exfalso; (first | contradiction | omega | (simp_all only [Bool.false_eq_true, not_true_eq_false, not_false_eq_true]; done))) | pf_walk))
        | (apply spec_bind_ite <;> (intro _; first | (exfalso; (first | contradiction | omega | (simp_all only [Bool.false_eq_true, not_true_eq_false, not_false_eq_true]; done))) | pf_walk))
        | (split <;> (first | (exfalso; (first | contradiction | omega | (simp_all only [Bool.false_eq_true, not_true_eq_false, not_false_eq_true]; done))) | pf_walk))
        | ((try dsimp only at *); (repeat apply And.intro); all_goals ((try simp only [Slice.set_length]); (try exact ⟨_, rfl⟩); (try assumption); (try trivial); (try omega); (try scalar_tac))))

@[local step] private theorem read_le_u64_ok (b : Slice Std.U8) (off : Std.Usize)
    (h : off.val + 7 < b.length) :
    paging.read_le_u64 b off ⦃ _ => True ⦄ := by
  unfold paging.read_le_u64
  step*

@[local step] private theorem write_le_u64_ok (b : Slice Std.U8) (off : Std.Usize) (v : Std.U64)
    (h : off.val + 7 < b.length) :
    paging.write_le_u64 b off v ⦃ b' => b'.length = b.length ⦄ := by
  unfold paging.write_le_u64
  step*
  all_goals (simp_all; first | done | omega)

@[local step] private theorem read_le_u32_ok (b : Slice Std.U8) (off : Std.Usize)
    (h : off.val + 3 < b.length) :
    paging.read_le_u32 b off ⦃ _ => True ⦄ := by
  unfold paging.read_le_u32
  step*

@[local step] private theorem write_le_u32_ok (b : Slice Std.U8) (off : Std.Usize) (v : Std.U32)
    (h : off.val + 3 < b.length) :
    paging.write_le_u32 b off v ⦃ b' => b'.length = b.length ⦄ := by
  unfold paging.write_le_u32
  step*
  all_goals simp_all

@[local step] private theorem core_cpu_mode_ne_ok (a b : paging.CoreCpuMode) :
    core.cmp.PartialEq.ne.trait_default paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode a b ⦃ _ => True ⦄ := by
  cases a <;> cases b <;>
    simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
      paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq]

-- Entry64 direct methods
@[local step] private theorem entry64_page_num_ok (e : paging.Entry64) :
    paging.Entry64.page_num e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.page_num; step*
@[local step] private theorem entry64_is_present_ok (e : paging.Entry64) :
    paging.Entry64.is_present e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.is_present; step*
@[local step] private theorem entry64_is_no_access_ok (e : paging.Entry64) :
    paging.Entry64.is_no_access e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.is_no_access; step*
@[local step] private theorem entry64_is_foreign_ok (e : paging.Entry64) :
    paging.Entry64.is_foreign e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.is_foreign; step*
@[local step] private theorem entry64_clear_hw_writable_ok (e : paging.Entry64) :
    paging.Entry64.clear_hw_writable e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.clear_hw_writable; step*
@[local step] private theorem entry64_with_hw_writable_ok (e : paging.Entry64) :
    paging.Entry64.with_hw_writable e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.with_hw_writable; step*
@[local step] private theorem entry64_owns_frame_ok (e : paging.Entry64) :
    paging.Entry64.owns_frame e ⦃ _ => True ⦄ := by
  unfold paging.Entry64.owns_frame; pf_walk

-- Entry32 trait methods
@[local step] private theorem e32_is_pae_ok :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae ⦃ b => b = false ⦄ := by
  simp [paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae]
@[local step] private theorem e32_epp_ok :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.epp ⦃ n => n = 1024#usize ⦄ := by
  simp [paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae]
@[local step] private theorem e32_addr_mask_ok :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.addr_mask ⦃ _ => True ⦄ := by
  simp [paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae]
@[local step] private theorem e32_raw_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e ⦃ _ => True ⦄ := by
  simp [paging.Entry32.Insts.Arch_x86_corePagingEntry.raw]
@[local step] private theorem e32_from_raw_ok (v : Std.U64) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw v ⦃ _ => True ⦄ := by
  unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw; step*
@[local step] private theorem e32_swap_ok (e : paging.Entry32) (v : Std.U64) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.swap e v ⦃ _ => True ⦄ := by
  unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.swap; step*
@[local step] private theorem e32_addr_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.addr e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_page_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.page e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_present_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.present e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_hw_writable_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.hw_writable e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_is_no_access_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.is_no_access_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_is_foreign_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.is_foreign_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_owns_frame_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.owns_frame_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_clear_hw_writable_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_with_hw_writable_ok (e : paging.Entry32) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_remap_writable_ok (e : paging.Entry32) (p : Std.U64) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.remap_writable_entry e p ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_from_ne_bytes_ok (s : Slice Std.U8) (hs : 4 ≤ s.length) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.from_ne_bytes s ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e32_write_ne_bytes_ok (e : paging.Entry32) (s : Slice Std.U8) (hs : 4 ≤ s.length) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.write_ne_bytes e s ⦃ s' => s'.length = s.length ⦄ := by
  pf_walk

-- Entry64 trait methods
@[local step] private theorem e64_is_pae_ok :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae ⦃ b => b = true ⦄ := by
  simp [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae]
@[local step] private theorem e64_epp_ok :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.epp ⦃ n => n = 512#usize ⦄ := by
  simp [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae]
@[local step] private theorem e64_addr_mask_ok :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.addr_mask ⦃ _ => True ⦄ := by
  simp [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae]
@[local step] private theorem e64_raw_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e ⦃ _ => True ⦄ := by
  simp [paging.Entry64.Insts.Arch_x86_corePagingEntry.raw]
@[local step] private theorem e64_from_raw_ok (v : Std.U64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw v ⦃ _ => True ⦄ := by
  simp [paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw]
@[local step] private theorem e64_swap_ok (e : paging.Entry64) (v : Std.U64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.swap e v ⦃ _ => True ⦄ := by
  simp [paging.Entry64.Insts.Arch_x86_corePagingEntry.swap]
@[local step] private theorem e64_addr_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.addr e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_page_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.page e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_present_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.present e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_hw_writable_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.hw_writable e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_hw_writable_default_ok (e : paging.Entry64) :
    paging.Entry.hw_writable.default paging.Entry64.Insts.Arch_x86_corePagingEntry e ⦃ _ => True ⦄ :=
  e64_hw_writable_ok e
@[local step] private theorem e64_is_no_access_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.is_no_access_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_is_foreign_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.is_foreign_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_owns_frame_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_clear_hw_writable_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_with_hw_writable_ok (e : paging.Entry64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry e ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_remap_writable_ok (e : paging.Entry64) (p : Std.U64) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.remap_writable_entry e p ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_remap_writable_default_ok (e : paging.Entry64) (p : Std.U64) :
    paging.Entry.remap_writable_entry.default paging.Entry64.Insts.Arch_x86_corePagingEntry e p ⦃ _ => True ⦄ :=
  e64_remap_writable_ok e p
@[local step] private theorem e64_from_ne_bytes_ok (s : Slice Std.U8) (hs : 8 ≤ s.length) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.from_ne_bytes s ⦃ _ => True ⦄ := by
  pf_walk
@[local step] private theorem e64_write_ne_bytes_ok (e : paging.Entry64) (s : Slice Std.U8) (hs : 8 ≤ s.length) :
    paging.Entry64.Insts.Arch_x86_corePagingEntry.write_ne_bytes e s ⦃ s' => s'.length = s.length ⦄ := by
  pf_walk

@[local step] private theorem new_entry_e32_ok (ppage : Std.U64) (rw user nx : Bool) :
    arch_x86_core.pf.new_entry paging.Entry32.Insts.Arch_x86_corePagingEntry ppage rw user nx ⦃ _ => True ⦄ := by
  unfold arch_x86_core.pf.new_entry
  cases rw <;> cases user <;> cases nx <;>
    (simp only [lift, Std.bind_ok, ↓reduceIte, Bool.false_eq_true]; step*)

@[local step] private theorem new_entry_e64_ok (ppage : Std.U64) (rw user nx : Bool) :
    arch_x86_core.pf.new_entry paging.Entry64.Insts.Arch_x86_corePagingEntry ppage rw user nx ⦃ _ => True ⦄ := by
  unfold arch_x86_core.pf.new_entry
  cases rw <;> cases user <;> cases nx <;>
    (simp only [lift, Std.bind_ok, ↓reduceIte, Bool.false_eq_true]; step*)

-- ============================================================================
-- 3. Low-4GiB Paging Helpers (`kernel_root_slot`, `write_entry`, `cow_entry_core`, `prep_table`)
-- ============================================================================

private theorem recursive_idx_legacy :
    paging.recursive_idx_for_mode 2#usize 1024#usize ⦃ r => r = 787200#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold paging.recursive_idx_for_mode paging.recursive_idx_for_mode_loop paging.PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 2 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787200))
  · rintro ⟨idx, d⟩ hinv
    unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 2#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr ⟨by omega, by omega⟩, by omega⟩
    · have hge : ¬(d < 2#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

private theorem recursive_idx_pae :
    paging.recursive_idx_for_mode 3#usize 512#usize ⦃ r => r = 787971#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold paging.recursive_idx_for_mode paging.recursive_idx_for_mode_loop paging.PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 3 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787968) ∨
      (d.val = 3 ∧ idx.val = 787971))
  · rintro ⟨idx, d⟩ hinv
    unfold paging.recursive_idx_for_mode_loop.body paging.PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 3#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
    · have hlt : d < 3#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr (Or.inr ⟨by omega, by omega⟩), by omega⟩
    · have hge : ¬(d < 3#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

@[local step] private theorem kernel_root_slot_e32_ok (idx : Std.Usize) :
    paging.kernel_root_slot paging.Entry32.Insts.Arch_x86_corePagingEntry idx ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  have hrec := recursive_idx_legacy
  unfold paging.kernel_root_slot paging.root_base_for_mode paging.PAGE_TABLE_BASE_IDX
  pf_walk

@[local step] private theorem kernel_root_slot_e64_ok (idx : Std.Usize) :
    paging.kernel_root_slot paging.Entry64.Insts.Arch_x86_corePagingEntry idx ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  have hrec := recursive_idx_pae
  unfold paging.kernel_root_slot paging.root_base_for_mode paging.PAGE_TABLE_BASE_IDX
  pf_walk

@[local step] private theorem write_entry_e32_ok {H : Type _}
    (pOps : paging.PagingOps H paging.Entry32) (htot : TotalLowOps pOps)
    (entries : Slice paging.Entry32) (hw : H) (idx : Std.Usize) (incoming : paging.Entry32)
    (hidx : idx.val < entries.length) :
    paging.write_entry paging.Entry32.Insts.Arch_x86_corePagingEntry pOps entries hw idx incoming
      ⦃ (_, entries', _) => entries'.length = entries.length ⦄ := by
  have hpub := htot.publish_kernel_root_ok
  unfold paging.write_entry paging.write_live_entry
  step with Slice.index_mut_usize_spec as ⟨p, ht, hback⟩
  rcases p with ⟨t, back⟩
  dsimp only at ht hback ⊢
  simp only [paging.Entry32.Insts.Arch_x86_corePagingEntry.raw,
    paging.Entry32.Insts.Arch_x86_corePagingEntry.swap,
    paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, lift, Std.bind_ok]
  step as ⟨o⟩
  cases o with
  | none =>
    simp only [WP.spec_ok, hback]
    simp
  | some slot =>
    step as ⟨hw1⟩
    simp only [hback, Slice.set_length]

@[local step] private theorem write_entry_e64_ok {H : Type _}
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (entries : Slice paging.Entry64) (hw : H) (idx : Std.Usize) (incoming : paging.Entry64)
    (hidx : idx.val < entries.length) :
    paging.write_entry paging.Entry64.Insts.Arch_x86_corePagingEntry pOps entries hw idx incoming
      ⦃ (_, entries', _) => entries'.length = entries.length ⦄ := by
  have hpub := htot.publish_kernel_root_ok
  unfold paging.write_entry paging.write_live_entry
  step with Slice.index_mut_usize_spec as ⟨p, ht, hback⟩
  rcases p with ⟨t, back⟩
  dsimp only at ht hback ⊢
  simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
    paging.Entry64.Insts.Arch_x86_corePagingEntry.swap,
    paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, Std.bind_ok]
  step as ⟨o⟩
  cases o with
  | none =>
    simp only [WP.spec_ok, hback]
    simp
  | some slot =>
    step as ⟨hw1⟩
    simp only [hback, Slice.set_length]

private theorem release_page_low_ok {E S H : Type _}
    (eInst : paging.Entry E)
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H E) (htot : TotalLowOps pOps)
    (entries : Slice E) (supply : S) (hw : H) (page : Std.U64) :
    paging.release_page_low eInst sOps pOps entries supply hw page ⦃ (entries', s', _) =>
      entries'.length = entries.length ∧
      hsup.depth s' = hsup.depth supply ∧
      hsup.reserve supply ≤ hsup.reserve s' ∧
      hsup.faultPages s' = hsup.faultPages supply ⦄ := by
  have hrel := hsup.release_page_link_ok
  have hswap := htot.temp_swap_in_ok
  unfold paging.release_page_low
  step as ⟨o, supply1, hd1, hr1, hf1⟩
  cases o with
  | none =>
    simp only [WP.spec_ok]
    exact ⟨rfl, hd1, hr1, hf1⟩
  | some next =>
    step as ⟨p1, back1, entries1, hlen1⟩
    rcases p1 with ⟨saved, buf⟩
    step as ⟨s, to_slice_mut_back, hs, hback⟩
    step as ⟨s1, hs1⟩
    step as ⟨p2, back2, entries2, hlen2⟩
    rcases p2 with ⟨_, a⟩
    simp
    exact ⟨hlen2.trans hlen1, hd1, hr1, hf1⟩

@[local step] private theorem copy_phys_page_low_ok {E H : Type _}
    (eInst : paging.Entry E) (pOps : paging.PagingOps H E) (htot : TotalLowOps pOps)
    (entries : Slice E) (hw : H) (src dst : Std.U64) :
    paging.copy_phys_page_low eInst pOps entries hw src dst ⦃ (entries', _) =>
      entries'.length = entries.length ⦄ := by
  have hswap := htot.temp_swap_in_ok
  unfold paging.copy_phys_page_low
  step as ⟨p1, back1, entries1, hlen1⟩
  rcases p1 with ⟨saved, buf⟩
  step as ⟨s, to_slice_mut_back, hs, hback⟩
  step as ⟨s1, hs1⟩
  step as ⟨s2, hs2⟩
  step as ⟨p2, back2, entries2, hlen2⟩
  rcases p2 with ⟨_, buf1⟩
  step as ⟨s3, to_slice_mut_back1, hs3, hback1⟩
  step as ⟨s4, hs4⟩
  step as ⟨s5, hs5⟩
  step as ⟨p3, back3, entries3, hlen3⟩
  rcases p3 with ⟨_, a⟩
  simp
  exact hlen3.trans (hlen2.trans hlen1)

private theorem share_and_copy_low_e32_ok {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry32) (htot : TotalLowOps pOps)
    (entries : Slice paging.Entry32) (supply : S) (hw : H)
    (old_phys : Std.U64) (child_base : Std.Usize)
    (hcb : child_base.val + 1024 ≤ entries.length) :
    paging.share_and_copy_from_phys_low paging.Entry32.Insts.Arch_x86_corePagingEntry sOps pOps
      entries supply hw old_phys child_base ⦃ (entries', s', _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve s' = hsup.reserve supply ∧
        hsup.faultPages s' = hsup.faultPages supply ⦄ := by
  have hmax := usize_max_ge_2m
  have hret := hsup.retain_ok
  have hswap := htot.temp_swap_in_ok
  unfold paging.share_and_copy_from_phys_low paging.share_and_copy_from_phys_low_loop arch_abi.PAGE_SIZE
  simp only [paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step as ⟨sz, hsz⟩
  have hsz4 : sz.val = 4 := by omega
  step as ⟨p, back, entries1, hlen1⟩
  rcases p with ⟨saved, buf⟩
  have hloop :
      loop (fun (entries1, supply1, buf1, i1) =>
        paging.share_and_copy_from_phys_low_loop.body
          paging.Entry32.Insts.Arch_x86_corePagingEntry sOps child_base 1024#usize sz entries1
          supply1 buf1 i1)
        (entries1, supply, buf, 0#usize)
      ⦃ (entries2, s1, _) =>
        entries2.length = entries.length ∧
        hsup.depth s1 = hsup.depth supply ∧
        hsup.reserve s1 = hsup.reserve supply ∧
        hsup.faultPages s1 = hsup.faultPages supply ⦄ := by
    apply loop.spec_decr_nat
      (measure := fun ((_, _, _, i) : Slice paging.Entry32 × S × Array Std.U8 4096#usize × Std.Usize) =>
        1024 - i.val)
      (inv := fun ((e, s, _, i) : Slice paging.Entry32 × S × Array Std.U8 4096#usize × Std.Usize) =>
        i.val ≤ 1024 ∧
        e.length = entries.length ∧
        hsup.depth s = hsup.depth supply ∧
        hsup.reserve s = hsup.reserve supply ∧
        hsup.faultPages s = hsup.faultPages supply)
    · rintro ⟨e1, s1, b1, i1⟩ ⟨hi1, hle1, hd1, hr1, hf1⟩
      unfold paging.share_and_copy_from_phys_low_loop.body
      dsimp only
      by_cases hlt : i1 < 1024#usize
      · simp only [hlt, ↓reduceIte]
        have hi1_lt : i1.val < 1024 := by scalar_tac
        step as ⟨off, hoff⟩
        step as ⟨i2, hi2⟩
        step as ⟨s, hs⟩
        pf_walk
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
        exact ⟨hle1, hd1, hr1, hf1⟩
    · exact ⟨by scalar_tac, hlen1, rfl, rfl, rfl⟩
  step with hloop as ⟨entries2, s1, buf1, hlen2, hd1, hr1, hf1⟩
  step as ⟨p2, back1, entries3, hlen3⟩
  rcases p2 with ⟨_, a⟩
  simp
  exact ⟨hlen3.trans hlen2, hd1, hr1, hf1⟩

private theorem share_and_copy_low_e64_ok {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (entries : Slice paging.Entry64) (supply : S) (hw : H)
    (old_phys : Std.U64) (child_base : Std.Usize)
    (hcb : child_base.val + 512 ≤ entries.length) :
    paging.share_and_copy_from_phys_low paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps
      entries supply hw old_phys child_base ⦃ (entries', s', _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve s' = hsup.reserve supply ∧
        hsup.faultPages s' = hsup.faultPages supply ⦄ := by
  have hmax := usize_max_ge_2m
  have hret := hsup.retain_ok
  have hswap := htot.temp_swap_in_ok
  unfold paging.share_and_copy_from_phys_low paging.share_and_copy_from_phys_low_loop arch_abi.PAGE_SIZE
  simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae, ↓reduceIte, Std.bind_ok]
  step as ⟨sz, hsz⟩
  have hsz8 : sz.val = 8 := by omega
  step as ⟨p, back, entries1, hlen1⟩
  rcases p with ⟨saved, buf⟩
  have hloop :
      loop (fun (entries1, supply1, buf1, i1) =>
        paging.share_and_copy_from_phys_low_loop.body
          paging.Entry64.Insts.Arch_x86_corePagingEntry sOps child_base 512#usize sz entries1
          supply1 buf1 i1)
        (entries1, supply, buf, 0#usize)
      ⦃ (entries2, s1, _) =>
        entries2.length = entries.length ∧
        hsup.depth s1 = hsup.depth supply ∧
        hsup.reserve s1 = hsup.reserve supply ∧
        hsup.faultPages s1 = hsup.faultPages supply ⦄ := by
    apply loop.spec_decr_nat
      (measure := fun ((_, _, _, i) : Slice paging.Entry64 × S × Array Std.U8 4096#usize × Std.Usize) =>
        512 - i.val)
      (inv := fun ((e, s, _, i) : Slice paging.Entry64 × S × Array Std.U8 4096#usize × Std.Usize) =>
        i.val ≤ 512 ∧
        e.length = entries.length ∧
        hsup.depth s = hsup.depth supply ∧
        hsup.reserve s = hsup.reserve supply ∧
        hsup.faultPages s = hsup.faultPages supply)
    · rintro ⟨e1, s1, b1, i1⟩ ⟨hi1, hle1, hd1, hr1, hf1⟩
      unfold paging.share_and_copy_from_phys_low_loop.body
      dsimp only
      by_cases hlt : i1 < 512#usize
      · simp only [hlt, ↓reduceIte]
        have hi1_lt : i1.val < 512 := by scalar_tac
        step as ⟨off, hoff⟩
        step as ⟨i2, hi2⟩
        step as ⟨s, hs⟩
        pf_walk
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
        exact ⟨hle1, hd1, hr1, hf1⟩
    · exact ⟨by scalar_tac, hlen1, rfl, rfl, rfl⟩
  step with hloop as ⟨entries2, s1, buf1, hlen2, hd1, hr1, hf1⟩
  step as ⟨p2, back1, entries3, hlen3⟩
  rcases p2 with ⟨_, a⟩
  simp
  exact ⟨hlen3.trans hlen2, hd1, hr1, hf1⟩

private theorem cow_leaf_e32_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry32) (htot : TotalLowOps pOps)
    (entries : Slice paging.Entry32) (supply : S)
    (input : arch_abi.page_supply.PageInput) (hw : H) (idx : Std.Usize)
    (hidx : idx.val < entries.length)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    paging.cow_leaf paging.Entry32.Insts.Arch_x86_corePagingEntry sOps pOps entries supply input hw idx
      ⦃ (entries', s', _, _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have href := hsup.references_ok
  have htake := hsup.take_page_ok
  have hrel := release_page_low_ok paging.Entry32.Insts.Arch_x86_corePagingEntry sOps hsup pOps htot
  unfold paging.cow_leaf
  pf_walk

private theorem cow_leaf_e64_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (entries : Slice paging.Entry64) (supply : S)
    (input : arch_abi.page_supply.PageInput) (hw : H) (idx : Std.Usize)
    (hidx : idx.val < entries.length)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    paging.cow_leaf paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps entries supply input hw idx
      ⦃ (entries', s', _, _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have href := hsup.references_ok
  have htake := hsup.take_page_ok
  have hrel := release_page_low_ok paging.Entry64.Insts.Arch_x86_corePagingEntry sOps hsup pOps htot
  unfold paging.cow_leaf
  pf_walk

set_option maxHeartbeats 1600000 in
private theorem cow_entry_core_e32_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry32) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry32) (supply : S)
    (input : arch_abi.page_supply.PageInput) (hw : H) (idx : Std.Usize)
    (hent : 0xC0300 ≤ entries.length)
    (hidx : idx.val < 0xC0300)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    paging.cow_entry_core paging.Entry32.Insts.Arch_x86_corePagingEntry sOps pOps
      cpu entries supply input hw idx ⦃ (_, entries', s', _, _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have hmax := usize_max_ge_2m
  have href := hsup.references_ok
  have htake := hsup.take_page_ok
  have hinv := htot.invlpg_ok
  have hinv_tlb := htot.invalidate_tlb_ok
  have hflush := htot.flush_tlb_ok
  have hleaf := cow_leaf_e32_bound sOps hsup pOps htot
  have hshare := share_and_copy_low_e32_ok sOps hsup pOps htot
  have hrel := release_page_low_ok paging.Entry32.Insts.Arch_x86_corePagingEntry sOps hsup pOps htot
  unfold paging.cow_entry_core paging.PAGE_TABLE_BASE_IDX
  pf_walk

set_option maxHeartbeats 1600000 in
private theorem cow_entry_core_e64_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry64) (supply : S)
    (input : arch_abi.page_supply.PageInput) (hw : H) (idx : Std.Usize)
    (hent : 0xC0603 ≤ entries.length)
    (hidx : idx.val < 0xC0603)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    paging.cow_entry_core paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps
      cpu entries supply input hw idx ⦃ (_, entries', s', _, _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have hmax := usize_max_ge_2m
  have href := hsup.references_ok
  have htake := hsup.take_page_ok
  have hinv := htot.invlpg_ok
  have hinv_tlb := htot.invalidate_tlb_ok
  have hflush := htot.flush_tlb_ok
  have hleaf := cow_leaf_e64_bound sOps hsup pOps htot
  have hshare := share_and_copy_low_e64_ok sOps hsup pOps htot
  have hrel := release_page_low_ok paging.Entry64.Insts.Arch_x86_corePagingEntry sOps hsup pOps htot
  unfold paging.cow_entry_core paging.PAGE_TABLE_BASE_IDX
  pf_walk

private theorem prep_table_e32_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry32) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry32) (supply : S)
    (input : arch_abi.page_supply.PageInput) (hw : H)
    (slot : Std.Usize) (user : Bool) (zero_page : Std.U64)
    (hent : 0xC0300 ≤ entries.length)
    (hslot : slot.val < 0xC0300)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    arch_x86_core.pf.prep_table paging.Entry32.Insts.Arch_x86_corePagingEntry sOps pOps
      cpu entries supply input hw slot user zero_page ⦃ (_, entries', s', _, _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have hflush := htot.flush_tlb_ok
  have hcow := cow_entry_core_e32_bound sOps hsup pOps htot
  unfold arch_x86_core.pf.prep_table
  pf_walk

private theorem prep_table_e64_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry64) (supply : S)
    (input : arch_abi.page_supply.PageInput) (hw : H)
    (slot : Std.Usize) (user : Bool) (zero_page : Std.U64)
    (hent : 0xC0603 ≤ entries.length)
    (hslot : slot.val < 0xC0603)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    arch_x86_core.pf.prep_table paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps
      cpu entries supply input hw slot user zero_page ⦃ (_, entries', s', _, _) =>
        entries'.length = entries.length ∧
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have hflush := htot.flush_tlb_ok
  have hcow := cow_entry_core_e64_bound sOps hsup pOps htot
  unfold arch_x86_core.pf.prep_table
  pf_walk

-- ============================================================================
-- 4. High-47-Bit Paging Helpers (`high_table_core`, `cow_high_leaf_pf`, `resolve_high_leaf_pf`)
-- ============================================================================

@[local step] private theorem high_read_table_ok {H : Type _}
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (hw : H) (frame : Std.U64) (index : Std.Usize) (hidx : index.val < 512) :
    paging.high_read_table hOps hw frame index ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  have hswap := htot.temp_swap_in_ok
  unfold paging.high_read_table
  pf_walk

@[local step] private theorem high_write_table_ok {H : Type _}
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (hw : H) (frame : Std.U64) (index : Std.Usize) (entry : paging.Entry64) (hidx : index.val < 512) :
    paging.high_write_table hOps hw frame index entry ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  have hswap := htot.temp_swap_in_ok
  unfold paging.high_write_table
  pf_walk

@[local step] private theorem high_fill_table_loop_ok (fill : paging.Entry64)
    (buf : Array Std.U8 4096#usize) (index : Std.Usize) (hidx : index.val ≤ 512) :
    paging.high_fill_table_loop fill buf index ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  unfold paging.high_fill_table_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : paging.Entry64 × Array Std.U8 4096#usize × Std.Usize) => 512 - i.val)
    (inv := fun ((_, _, i) : paging.Entry64 × Array Std.U8 4096#usize × Std.Usize) => i.val ≤ 512)
  · rintro ⟨f1, b1, i1⟩ hi1
    unfold paging.high_fill_table_loop.body
    dsimp only
    by_cases hlt : i1 < 512#usize
    · simp only [hlt, ↓reduceIte]
      have hi1_lt : i1.val < 512 := by scalar_tac
      step as ⟨s, to_slice_mut_back, hs, _⟩
      step as ⟨off, hoff⟩
      step as ⟨s1, _⟩
      step as ⟨index1, hindex1⟩
      exact ⟨by omega, by omega⟩
    · simp only [hlt, ↓reduceIte, WP.spec_ok]
  · exact hidx

@[local step] private theorem high_fill_table_ok {H : Type _}
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (hw : H) (frame : Std.U64) (fill : paging.Entry64) :
    paging.high_fill_table hOps hw frame fill ⦃ _ => True ⦄ := by
  have hswap := htot.temp_swap_in_ok
  unfold paging.high_fill_table
  pf_walk

@[local step] private theorem high_copy_phys_page_ok {H : Type _}
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (hw : H) (src dst : Std.U64) :
    paging.high_copy_phys_page hOps hw src dst ⦃ _ => True ⦄ := by
  have hswap := htot.temp_swap_in_ok
  unfold paging.high_copy_phys_page
  step as ⟨p1, back1⟩
  rcases p1 with ⟨saved, buf⟩
  step as ⟨s, to_slice_mut_back, hs, hback⟩
  step as ⟨s1, hs1⟩
  step as ⟨s2, hs2⟩
  step as ⟨p2, back2⟩
  rcases p2 with ⟨_, buf1⟩
  step as ⟨s3, to_slice_mut_back1, hs3, hback1⟩
  step as ⟨s4, hs4⟩
  step as ⟨s5, hs5⟩
  step as ⟨p3, back3⟩

private theorem release_page_high_ok {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (supply : S) (hw : H) (page : Std.U64) :
    paging.release_page_high sOps hOps supply hw page ⦃ (s', _) =>
      hsup.depth s' = hsup.depth supply ∧
      hsup.reserve supply ≤ hsup.reserve s' ∧
      hsup.faultPages s' = hsup.faultPages supply ⦄ := by
  have hrel := hsup.release_page_link_ok
  have hswap := htot.temp_swap_in_ok
  unfold paging.release_page_high
  step as ⟨o, supply1, hd1, hr1, hf1⟩
  cases o with
  | none =>
    simp only [WP.spec_ok]
    exact ⟨hd1, hr1, hf1⟩
  | some next =>
    step as ⟨p1, back1⟩
    rcases p1 with ⟨saved, buf⟩
    step as ⟨s, to_slice_mut_back, hs, _⟩
    step as ⟨s1, _⟩
    step as ⟨p2, back2⟩
    rcases p2 with ⟨_, a⟩
    exact ⟨hd1, hr1, hf1⟩

private theorem high_table_core_loop_ok {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (supply : S) (hw : H) (old_page page : Std.U64) (index : Std.Usize)
    (hidx : index.val ≤ 512) :
    paging.high_table_core_loop sOps hOps supply hw old_page page index ⦃ (s', _) =>
      hsup.depth s' = hsup.depth supply ∧
      hsup.reserve s' = hsup.reserve supply ∧
      hsup.faultPages s' = hsup.faultPages supply ⦄ := by
  have hmax := usize_max_ge_2m
  have hret := hsup.retain_ok
  unfold paging.high_table_core_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : S × H × Std.Usize) => 512 - i.val)
    (inv := fun ((s, _, i) : S × H × Std.Usize) =>
      i.val ≤ 512 ∧
      hsup.depth s = hsup.depth supply ∧
      hsup.reserve s = hsup.reserve supply ∧
      hsup.faultPages s = hsup.faultPages supply)
  · rintro ⟨s1, hw1, i1⟩ ⟨hi1, hd1, hr1, hf1⟩
    unfold paging.high_table_core_loop.body
    dsimp only
    pf_walk
  · exact ⟨hidx, rfl, rfl, rfl⟩

private theorem high_table_core_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (supply : S) (input : arch_abi.page_supply.PageInput) (entry : paging.Entry64) (hw : H)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    paging.high_table_core sOps hOps supply input entry hw ⦃ (o, s', _, _, _) =>
      (∃ p, o = some p) ∧
      hsup.depth s' = hsup.depth supply ∧
      hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
      hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have href := hsup.references_ok
  have htake := hsup.take_page_ok
  have hloop := high_table_core_loop_ok sOps hsup hOps htot
  have hrel := release_page_high_ok sOps hsup hOps htot
  unfold paging.high_table_core
  pf_walk

private theorem cow_high_leaf_pf_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (e0 : paging.Entry64) (supply : S) (input : arch_abi.page_supply.PageInput) (hw : H)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    arch_x86_core.pf.cow_high_leaf_pf sOps hOps e0 supply input hw ⦃ (_, s', _, _) =>
      hsup.depth s' = hsup.depth supply ∧
      hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
      hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have href := hsup.references_ok
  have htake := hsup.take_page_ok
  have hrel := release_page_high_ok sOps hsup hOps htot
  unfold arch_x86_core.pf.cow_high_leaf_pf
  pf_walk

private theorem resolve_high_leaf_pf_bound {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (pt_frame : Std.U64) (i0 : Std.Usize) (write_access execute : Bool)
    (supply : S) (input : arch_abi.page_supply.PageInput) (hw : H)
    (hi0 : i0.val < 512)
    (hdepth : hsup.depth supply ≠ 0)
    (hres : 1 ≤ hsup.reserve supply) :
    arch_x86_core.pf.resolve_high_leaf_pf sOps hOps pt_frame i0 write_access execute supply input hw
      ⦃ (_, s', _, _) =>
        hsup.depth s' = hsup.depth supply ∧
        hsup.reserve supply - 1 ≤ hsup.reserve s' ∧
        hsup.faultPages s' ≤ hsup.faultPages supply + 1 ⦄ := by
  have hcow := cow_high_leaf_pf_bound sOps hsup hOps htot
  unfold arch_x86_core.pf.resolve_high_leaf_pf
  pf_walk

-- ============================================================================
-- 5. End-to-End Guarded Page-Fault Reserve Bounds (Main Theorems)
-- ============================================================================

set_option maxHeartbeats 2400000 in
/-- **Legacy 32-bit `#PF` never OOMs or panics**:
    Starting from `depth = 0` and `reserve ≥ 2` (in particular `≥ FAULT_PAGES = 6`),
    `handle_low_pf_guarded` with `Entry32` succeeds (`ok`), consumes ≤ 2 reserve
    pages, restores `depth = 0`, and never triggers any `expect` or `FAULT_PAGES`
    assertion. -/
theorem handle_low_pf_e32_guarded_never_ooms {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry32) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry32)
    (supply : S) (input : arch_abi.page_supply.PageInput) (hw : H)
    (index : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (hent : 0xC0300 ≤ entries.length)
    (hidx : index.val < 0xC0000)
    (hdepth : hsup.depth supply = 0)
    (hres_ge : 2 ≤ hsup.reserve supply) :
    arch_x86_core.pf.handle_low_pf_guarded paging.Entry32.Insts.Arch_x86_corePagingEntry sOps pOps
      cpu entries supply input hw index error legacy zero_page ⦃ res =>
        let entries' := res.2.2.1
        let supply' := res.2.2.2.1
        entries'.length = entries.length ∧
        hsup.depth supply' = 0 ∧
        hsup.reserve supply - 2 ≤ hsup.reserve supply' ∧
        hsup.faultPages supply' ≤ 2 ⦄ := by
  have hmax := usize_max_ge_2m
  have henter := hsup.fault_enter_ok
  have hexit := hsup.fault_exit_ok
  have hinv := htot.invlpg_ok
  have hprep := prep_table_e32_bound sOps hsup pOps htot
  have hcow := cow_entry_core_e32_bound sOps hsup pOps htot
  unfold arch_x86_core.pf.handle_low_pf_guarded arch_x86_core.pf.resolve_low_pf_core paging.PAGE_TABLE_BASE_IDX
  simp only [paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  pf_walk

set_option maxHeartbeats 2400000 in
/-- **PAE/Compat 64-bit `#PF` never OOMs or panics**:
    Starting from `depth = 0` and `reserve ≥ 3` (in particular `≥ FAULT_PAGES = 6`),
    `handle_low_pf_guarded` with `Entry64` succeeds (`ok`), consumes ≤ 3 reserve
    pages, restores `depth = 0`, and never triggers any `expect` or `FAULT_PAGES`
    assertion. -/
theorem handle_low_pf_e64_guarded_never_ooms {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry64)
    (supply : S) (input : arch_abi.page_supply.PageInput) (hw : H)
    (index : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (hent : 0xC0603 ≤ entries.length)
    (hidx : index.val < 0xC0000)
    (hdepth : hsup.depth supply = 0)
    (hres_ge : 3 ≤ hsup.reserve supply) :
    arch_x86_core.pf.handle_low_pf_guarded paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps
      cpu entries supply input hw index error legacy zero_page ⦃ res =>
        let entries' := res.2.2.1
        let supply' := res.2.2.2.1
        entries'.length = entries.length ∧
        hsup.depth supply' = 0 ∧
        hsup.reserve supply - 3 ≤ hsup.reserve supply' ∧
        hsup.faultPages supply' ≤ 3 ⦄ := by
  have hmax := usize_max_ge_2m
  have henter := hsup.fault_enter_ok
  have hexit := hsup.fault_exit_ok
  have hinv := htot.invlpg_ok
  have hprep := prep_table_e64_bound sOps hsup pOps htot
  have hcow := cow_entry_core_e64_bound sOps hsup pOps htot
  unfold arch_x86_core.pf.handle_low_pf_guarded arch_x86_core.pf.resolve_low_pf_core paging.PAGE_TABLE_BASE_IDX
  simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae, ↓reduceIte, Std.bind_ok]
  pf_walk

/-- **Long-mode high 47-bit `#PF` never OOMs or panics**:
    Starting from `depth = 0` and `reserve ≥ 4` (in particular `≥ FAULT_PAGES = 6`),
    `handle_high_pf_guarded` succeeds (`ok`), consumes ≤ 4 reserve pages (PDPT + PD +
    PT + leaf), restores `depth = 0`, and never triggers any `expect` or `FAULT_PAGES`
    assertion. -/
theorem handle_high_pf_guarded_never_ooms {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (hOps : paging.HighTableOps H) (htot : TotalHighOps hOps)
    (address : Std.U64) (write_access execute : Bool)
    (supply : S) (input : arch_abi.page_supply.PageInput) (hw : H)
    (hdepth : hsup.depth supply = 0)
    (hres_ge : 4 ≤ hsup.reserve supply) :
    arch_x86_core.pf.handle_high_pf_guarded sOps hOps address write_access execute supply input hw ⦃ res =>
      let supply' := res.2.1
      hsup.depth supply' = 0 ∧
      hsup.reserve supply - 4 ≤ hsup.reserve supply' ∧
      hsup.faultPages supply' ≤ 4 ⦄ := by
  have hmax := usize_max_ge_2m
  have henter := hsup.fault_enter_ok
  have hexit := hsup.fault_exit_ok
  have hrr := htot.read_root_ok
  have hwr := htot.write_root_ok
  have hinv := htot.invalidate_tlb_ok
  have h512 := u64_and_511_cast_usize_lt_512
  have hht := high_table_core_bound sOps hsup hOps htot
  have hleaf := resolve_high_leaf_pf_bound sOps hsup hOps htot
  unfold arch_x86_core.pf.handle_high_pf_guarded arch_x86_core.pf.resolve_high_pf_core
  pf_walk

/-- **Corollary: two consecutive PAE low page faults (e.g. a 2-page unaligned
    stack write in Ring-0 `monitor()`) never OOM or panic** when starting from
    `reserve ≥ FAULT_PAGES` (6): `3 + 3 = 6 ≤ 6`. -/
theorem monitor_two_page_pae_never_ooms {S H : Type _}
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (hsup : SupplySpec sOps)
    (pOps : paging.PagingOps H paging.Entry64) (htot : TotalLowOps pOps)
    (cpu : paging.CpuPaging) (entries : Slice paging.Entry64)
    (idx1 idx2 : Std.Usize) (err1 err2 : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (supply : S) (input : arch_abi.page_supply.PageInput) (hw : H)
    (hent : 0xC0603 ≤ entries.length)
    (hidx1 : idx1.val < 0xC0000) (hidx2 : idx2.val < 0xC0000)
    (hdepth : hsup.depth supply = 0)
    (hres_ge : 6 ≤ hsup.reserve supply) :
    (do
      let (_, cpu1, entries1, s1, in1, hw1) ←
        arch_x86_core.pf.handle_low_pf_guarded paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps
          cpu entries supply input hw idx1 err1 legacy zero_page
      arch_x86_core.pf.handle_low_pf_guarded paging.Entry64.Insts.Arch_x86_corePagingEntry sOps pOps
        cpu1 entries1 s1 in1 hw1 idx2 err2 legacy zero_page) ⦃ res =>
        res.2.2.1.length = entries.length ∧
        hsup.depth res.2.2.2.1 = 0 ∧
        hsup.reserve supply - 6 ≤ hsup.reserve res.2.2.2.1 ⦄ := by
  have h1 := handle_low_pf_e64_guarded_never_ooms sOps hsup pOps htot
    cpu entries supply input hw idx1 err1 legacy zero_page hent hidx1 hdepth (by omega)
  step as ⟨b1, cpu1, entries1, s1, in1, hw1, hlen1, hd1, hr1, _⟩
  have h2 := handle_low_pf_e64_guarded_never_ooms sOps hsup pOps htot
    cpu1 entries1 s1 in1 hw1 idx2 err2 legacy zero_page (by omega) hidx2 hd1 (by omega)
  step with h2 as ⟨res2, hlen2, hd2, hr2, _⟩
  exact ⟨by omega, hd2, by omega⟩

end X86.PageFaultBound
