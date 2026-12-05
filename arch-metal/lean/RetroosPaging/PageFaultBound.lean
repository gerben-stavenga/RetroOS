/-
  RetroOS End-to-End Page-Fault Reserve Bound Proofs (Aeneas -> Lean 4)
  =====================================================================

  Directly verifies the real Rust page-fault handlers in `arch-abi/src/pf_core.rs`
  calling the real `arch-abi/src/page_supply_core.rs` functions (`take_page_core`,
  `release_page_core`, `SupplyCore.fault_enter`, `SupplyCore.fault_exit`) with
  NO mock allocator trait:
    1. `handle_low_pf_e32_guarded_never_ooms`: Legacy 32-bit `#PF` consumes ≤ 2
       reserve pages and NEVER panics when `reserve.count ≥ FAULT_PAGES` (6).
    2. `handle_low_pf_e64_guarded_never_ooms`: PAE/Compat 64-bit `#PF` consumes ≤ 3
       reserve pages and NEVER panics when `reserve.count ≥ FAULT_PAGES` (6).
    3. `handle_high_pf_guarded_never_ooms`: Long-mode high 47-bit `#PF` consumes ≤ 4
       reserve pages and NEVER panics when `reserve.count ≥ FAULT_PAGES` (6).
    4. `monitor_two_page_pae_never_ooms`: Two consecutive PAE low faults starting
       from `reserve.count ≥ FAULT_PAGES` (6) both succeed without panicking
       (3 + 3 = 6 ≤ FAULT_PAGES).
-/

import Aeneas
import RetroosPaging.PfCore

open Aeneas Aeneas.Std Result ControlFlow
open pf_core

set_option maxHeartbeats 800000

namespace RetroosPaging.PageFaultBound

-- ============================================================================
-- 0. Small Constants & Step Lemmas
-- ============================================================================

@[local simp] private theorem fault_pages_val :
    page_supply_core.FAULT_PAGES.val = 6 := by
  unfold page_supply_core.FAULT_PAGES; decide

@[local simp] private theorem supply_capacity_val :
    page_supply_core.SUPPLY_CAPACITY.val = 64 := by
  unfold page_supply_core.SUPPLY_CAPACITY; decide

private theorem usize_max_ge_c0603 : 0xC0603 ≤ UScalar.max .Usize := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

private theorem u64_cast_usize_val (x : Std.U64) (hx : x.val ≤ 64) :
    (UScalar.cast .Usize x).val = x.val := by
  have hmax := usize_max_ge_c0603
  simp only [UScalar.cast_val_eq]
  have hpos : 0 < 2 ^ UScalarTy.Usize.numBits := by simp
  have hlt : x.val < 2 ^ UScalarTy.Usize.numBits := by
    simp only [UScalar.max] at hmax; omega
  exact Nat.mod_eq_of_lt hlt

private theorem uscalar_eq_of_val {ty : UScalarTy} {a b : UScalar ty} (h : a.val = b.val) :
    a = b := by
  cases a; cases b
  simp only [UScalar.val] at h
  congr
  exact BitVec.eq_of_toNat_eq h

@[local step] private theorem u64_shr_12 (x : Std.U64) : (x >>> 12#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_21 (x : Std.U64) : (x >>> 21#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_30 (x : Std.U64) : (x >>> 30#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shr_39 (x : Std.U64) : (x >>> 39#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u64_shl_12 (x : Std.U64) : (x <<< 12#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shr_12 (x : Std.U32) : (x >>> 12#i32) ⦃ _ => True ⦄ := by step*
@[local step] private theorem u32_shl_12 (x : Std.U32) : (x <<< 12#i32) ⦃ _ => True ⦄ := by step*

@[local step] private theorem PRESENT_spec : pf_core.PRESENT ⦃ _ => True ⦄ := by
  unfold pf_core.PRESENT; step*
@[local step] private theorem READ_WRITE_spec : pf_core.READ_WRITE ⦃ _ => True ⦄ := by
  unfold pf_core.READ_WRITE; step*
@[local step] private theorem USER_spec : pf_core.USER ⦃ _ => True ⦄ := by
  unfold pf_core.USER; step*
@[local step] private theorem BLOCKED_spec : pf_core.BLOCKED ⦃ _ => True ⦄ := by
  unfold pf_core.BLOCKED; step*
@[local step] private theorem SOFT_RO_spec : pf_core.SOFT_RO ⦃ _ => True ⦄ := by
  unfold pf_core.SOFT_RO; step*
@[local step] private theorem RESERVED_spec : pf_core.RESERVED ⦃ _ => True ⦄ := by
  unfold pf_core.RESERVED; step*
@[local step] private theorem FOREIGN_spec : pf_core.FOREIGN ⦃ _ => True ⦄ := by
  unfold pf_core.FOREIGN; step*
@[local step] private theorem NO_EXECUTE_spec : pf_core.NO_EXECUTE ⦃ _ => True ⦄ := by
  unfold pf_core.NO_EXECUTE; step*
@[local step] private theorem HIGH_START_spec : pf_core.HIGH_START ⦃ _ => True ⦄ := by
  unfold pf_core.HIGH_START; step*
@[local step] private theorem HIGH_END_spec : pf_core.HIGH_END ⦃ _ => True ⦄ := by
  unfold pf_core.HIGH_END; step*
@[local step] private theorem new_entry32_ok (ppage : Std.U64) (rw user : Bool) :
    pf_core.new_entry32 ppage rw user ⦃ _ => True ⦄ := by
  unfold pf_core.new_entry32
  cases rw <;> cases user <;> (simp only [lift, Std.bind_ok, ↓reduceIte, Bool.false_eq_true]; step*)
@[local step] private theorem new_entry64_ok (ppage : Std.U64) (rw user nx : Bool) :
    pf_core.new_entry64 ppage rw user nx ⦃ _ => True ⦄ := by
  unfold pf_core.new_entry64
  cases rw <;> cases user <;> cases nx <;> (simp only [lift, Std.bind_ok, ↓reduceIte, Bool.false_eq_true]; step*)

-- ============================================================================
-- 1. Total Hardware I/O Predicates (No Mock Allocator!)
-- ============================================================================

structure TotalSupplyOps {H : Type} (ops : page_supply_core.SupplyMemOps H) : Prop where
  read_link_ok : ∀ hw p, ops.read_link hw p ⦃ _ => True ⦄
  write_link_ok : ∀ hw p n, ops.write_link hw p n ⦃ _ => True ⦄
  acquire_ok : ∀ hw p, ops.acquire hw p ⦃ _ => True ⦄
  release_shared_ok : ∀ hw p, ops.release_shared hw p ⦃ _ => True ⦄

structure TotalLow32Ops {H : Type} (ops : pf_core.LowPfOps32 H) : Prop where
  supply : TotalSupplyOps ops.page_supply_coreSupplyMemOpsInst
  read_entry_ok : ∀ hw i, ops.read_entry hw i ⦃ _ => True ⦄
  write_entry_ok : ∀ hw i e, ops.write_entry hw i e ⦃ _ => True ⦄
  replace_mapping_ok : ∀ hw i e, ops.replace_mapping hw i e ⦃ _ => True ⦄
  get_ref_count_ok : ∀ hw p, ops.get_ref_count hw p ⦃ _ => True ⦄
  copy_phys_page_ok : ∀ hw s d, ops.copy_phys_page hw s d ⦃ _ => True ⦄
  share_and_copy_ok : ∀ hw p b, ops.share_and_copy_from_phys hw p b ⦃ _ => True ⦄
  invlpg_ok : ∀ hw i, ops.invlpg hw i ⦃ _ => True ⦄
  invalidate_tlb_ok : ∀ hw, ops.invalidate_tlb hw ⦃ _ => True ⦄
  flush_tlb_ok : ∀ hw, ops.flush_tlb hw ⦃ _ => True ⦄

structure TotalLow64Ops {H : Type} (ops : pf_core.LowPfOps64 H) : Prop where
  supply : TotalSupplyOps ops.page_supply_coreSupplyMemOpsInst
  read_entry_ok : ∀ hw i, ops.read_entry hw i ⦃ _ => True ⦄
  write_entry_ok : ∀ hw i e, ops.write_entry hw i e ⦃ _ => True ⦄
  replace_mapping_ok : ∀ hw i e, ops.replace_mapping hw i e ⦃ _ => True ⦄
  get_ref_count_ok : ∀ hw p, ops.get_ref_count hw p ⦃ _ => True ⦄
  copy_phys_page_ok : ∀ hw s d, ops.copy_phys_page hw s d ⦃ _ => True ⦄
  share_and_copy_ok : ∀ hw p b, ops.share_and_copy_from_phys hw p b ⦃ _ => True ⦄
  invlpg_ok : ∀ hw i, ops.invlpg hw i ⦃ _ => True ⦄
  invalidate_tlb_ok : ∀ hw, ops.invalidate_tlb hw ⦃ _ => True ⦄
  flush_tlb_ok : ∀ hw, ops.flush_tlb hw ⦃ _ => True ⦄

structure TotalHighOps {H : Type} (ops : pf_core.HighPfOps H) : Prop where
  supply : TotalSupplyOps ops.page_supply_coreSupplyMemOpsInst
  read_root_ok : ∀ hw i, ops.read_root hw i ⦃ _ => True ⦄
  write_root_ok : ∀ hw i e, ops.write_root hw i e ⦃ _ => True ⦄
  read_table_ok : ∀ hw f i, ops.read_table hw f i ⦃ _ => True ⦄
  write_table_ok : ∀ hw f i e, ops.write_table hw f i e ⦃ _ => True ⦄
  fill_table_ok : ∀ hw f v, ops.fill_table hw f v ⦃ _ => True ⦄
  copy_phys_page_ok : ∀ hw s d, ops.copy_phys_page hw s d ⦃ _ => True ⦄
  get_ref_count_ok : ∀ hw p, ops.get_ref_count hw p ⦃ _ => True ⦄
  inc_shared_count_ok : ∀ hw p, ops.inc_shared_count hw p ⦃ _ => True ⦄
  flush_tlb_ok : ∀ hw, ops.flush_tlb hw ⦃ _ => True ⦄

-- ============================================================================
-- 2. Real `take_page_core`, `release_page_core`, `fault_enter`, `fault_exit`
-- ============================================================================

@[local step] private theorem take_page_fault_ok {H : Type}
    (ops : page_supply_core.SupplyMemOps H) (htot : TotalSupplyOps ops)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize) :
    page_supply_core.take_page_core ops supply input hw ⦃ (o, s', _, _) =>
      (∃ p, o = some p) ∧
      s'.fault_depth = supply.fault_depth ∧
      s'.reserve.count.val = supply.reserve.count.val - 1 ∧
      s'.fault_pages_current.val = supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val = supply.fault_pages_used.val + 1 ∧
      s'.returned_count = supply.returned_count ⦄ := by
  unfold page_supply_core.take_page_core
  have hne : supply.fault_depth ≠ 0#usize := by intro h; apply hdepth; scalar_tac
  simp only [hne, bne_iff_ne, ne_eq, not_false_eq_true, ↓reduceIte]
  unfold page_supply_core.ReserveCore.pop
  have hrc_ne : supply.reserve.count ≠ 0#u64 := by intro h; scalar_tac
  simp only [hrc_ne, ↓reduceIte]
  step as ⟨c', hc'⟩
  have hcast := u64_cast_usize_val c' (by omega)
  simp only [lift, Std.bind_ok]
  step as ⟨p, _⟩
  step as ⟨cur', hcur'⟩
  step as ⟨used', hused'⟩
  have ha := htot.acquire_ok hw p
  step as ⟨hw1⟩
  exact ⟨⟨p, rfl⟩, by omega, by omega, by omega⟩

@[local step] private theorem release_page_fault_ok {H : Type}
    (ops : page_supply_core.SupplyMemOps H) (htot : TotalSupplyOps ops)
    (supply : page_supply_core.SupplyCore) (page : Std.U64) (hw : H)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    page_supply_core.release_page_core ops supply page hw ⦃ (s', _) =>
      s'.fault_depth = supply.fault_depth ∧
      s'.fault_pages_current = supply.fault_pages_current ∧
      s'.fault_pages_used = supply.fault_pages_used ∧
      supply.reserve.count.val ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  unfold page_supply_core.release_page_core
  have hrel := htot.release_shared_ok hw page
  step as ⟨freed, hw1⟩
  cases freed with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨rfl, rfl, rfl, Nat.le_refl _, hres_le, Nat.le_succ _⟩
  | true =>
    simp only [↓reduceIte]
    unfold page_supply_core.ReserveCore.len
    have hcast := u64_cast_usize_val supply.reserve.count hres_le
    simp only [Std.bind_ok]
    split
    · rename_i hlt
      have hlt_val : supply.reserve.count.val < 64 := by have := supply_capacity_val; scalar_tac
      unfold page_supply_core.ReserveCore.push
      simp only [lift, Std.bind_ok]
      have hlt_cap : UScalar.cast .Usize supply.reserve.count < page_supply_core.SUPPLY_CAPACITY := by
        have := supply_capacity_val; scalar_tac
      step
      step as ⟨_, _⟩
      step as ⟨c', hc'⟩
      exact ⟨by omega, by omega, by omega⟩
    · rename_i hge
      have hw_l := htot.write_link_ok hw1 page supply.returned_head
      step as ⟨hw2⟩
      step as ⟨ret', hret'⟩
      exact ⟨Nat.le_refl _, hres_le, by omega⟩

@[local step] private theorem fault_enter_from_zero (s : page_supply_core.SupplyCore)
    (hdepth : s.fault_depth.val = 0) :
    page_supply_core.SupplyCore.fault_enter s ⦃ s' =>
      s'.fault_depth.val = 1 ∧
      s'.fault_pages_current.val = 0 ∧
      s'.reserve = s.reserve ∧
      s'.fault_pages_used = s.fault_pages_used ∧
      s'.returned_count = s.returned_count ⦄ := by
  unfold page_supply_core.SupplyCore.fault_enter
  have h0 : s.fault_depth = 0#usize := by
    cases h : s.fault_depth; simp only [UScalar.val] at hdepth; congr
    exact BitVec.eq_of_toNat_eq (by rw [h] at hdepth; exact hdepth)
  simp only [h0, ↓reduceIte, Std.bind_ok]
  have hmax := usize_max_ge_c0603
  step as ⟨d1, hd1⟩
  exact ⟨by omega, by scalar_tac⟩

@[local step] private theorem fault_exit_from_one (s : page_supply_core.SupplyCore)
    (hdepth : s.fault_depth.val = 1)
    (hcur : s.fault_pages_current.val ≤ 6) :
    page_supply_core.SupplyCore.fault_exit s ⦃ s' =>
      s'.fault_depth.val = 0 ∧
      s'.reserve = s.reserve ∧
      s'.fault_pages_current = s.fault_pages_current ∧
      s'.fault_pages_used = s.fault_pages_used ∧
      s'.returned_count = s.returned_count ⦄ := by
  unfold page_supply_core.SupplyCore.fault_exit
  step as ⟨d0, hd0⟩
  have h0 : d0 = 0#usize := uscalar_eq_of_val (by scalar_tac)
  simp only [h0, ↓reduceIte]
  have hle_fp : s.fault_pages_current ≤ page_supply_core.FAULT_PAGES := by
    have := fault_pages_val; scalar_tac
  split <;> (simp only [Std.bind_ok]; step; scalar_tac)

-- ============================================================================
-- 3. Single-Step COW / Table Privatization Bounds (≤ 1 page each)
-- ============================================================================

@[local step] private theorem option_expect_some_ok {α : Type} (o : Option α) (msg : Str)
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

private theorem result_bind_assoc {α β γ : Type} (x : Result α) (f : α → Result β) (g : β → Result γ) :
    (do let a ← (do let b ← x; f b); g a) = (do let b ← x; let a ← f b; g a) := by
  exact bind_assoc x f g

private theorem spec_ite {α : Type} (c : Prop) [Decidable c] (a b : Result α) (P : α → Prop)
    (ht : c → a ⦃ P ⦄) (hf : ¬c → b ⦃ P ⦄) :
    (if c then a else b) ⦃ P ⦄ := by
  by_cases h : c <;> simp [h, ht, hf]

private theorem spec_bind_ite {α β : Type} (c : Prop) [Decidable c] (a b : Result α)
    (k : α → Result β) (P : β → Prop)
    (ht : c → (do let x ← a; k x) ⦃ P ⦄) (hf : ¬c → (do let x ← b; k x) ⦃ P ⦄) :
    (do let x ← (if c then a else b); k x) ⦃ P ⦄ := by
  by_cases h : c <;> simp [h, ht, hf]

local syntax "pf_walk" : tactic
local macro_rules
  | `(tactic| pf_walk) => `(tactic|
      first
        | (unpack_prods; pf_walk)
        | (simp only [lift, result_bind_assoc, Std.bind_ok, WP.spec_ok]; pf_walk)
        | (step; pf_walk)
        | (apply spec_ite <;> (intro _; pf_walk))
        | (apply spec_bind_ite <;> (intro _; pf_walk))
        | (split <;> pf_walk)
        | (repeat constructor; all_goals (try simp_all; try omega; try trivial)))

@[local step] private theorem cow_low_e32_pf_bound {H : Type}
    (ops : pf_core.LowPfOps32 H) (htot : TotalLow32Ops ops)
    (idx : Std.Usize) (supply : page_supply_core.SupplyCore)
    (input : page_supply_core.BatchCore) (hw : H)
    (hidx_bound : idx.val < 0xC0300)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    pf_core.cow_low_e32_pf ops idx supply input hw ⦃ (s', _, _) =>
      s'.fault_depth = supply.fault_depth ∧
      supply.reserve.count.val - 1 ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.fault_pages_current.val ≤ supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val ≤ supply.fault_pages_used.val + 1 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  have hmax := usize_max_ge_c0603
  have hsup := htot.supply
  have h1 := htot.read_entry_ok
  have h2 := htot.write_entry_ok
  have h3 := htot.get_ref_count_ok
  have h4 := htot.copy_phys_page_ok
  have h5 := htot.share_and_copy_ok
  have h6 := htot.invlpg_ok
  have h7 := htot.invalidate_tlb_ok
  have h8 := htot.flush_tlb_ok
  unfold pf_core.cow_low_e32_pf pf_core.PAGE_TABLE_BASE_IDX
  pf_walk

@[local step] private theorem cow_low_e64_pf_bound {H : Type}
    (ops : pf_core.LowPfOps64 H) (htot : TotalLow64Ops ops)
    (idx : Std.Usize) (supply : page_supply_core.SupplyCore)
    (input : page_supply_core.BatchCore) (hw : H)
    (hidx_bound : idx.val < 0xC0603)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    pf_core.cow_low_e64_pf ops idx supply input hw ⦃ (s', _, _) =>
      s'.fault_depth = supply.fault_depth ∧
      supply.reserve.count.val - 1 ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.fault_pages_current.val ≤ supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val ≤ supply.fault_pages_used.val + 1 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  have hmax := usize_max_ge_c0603
  have hsup := htot.supply
  have h1 := htot.read_entry_ok
  have h2 := htot.write_entry_ok
  have h3 := htot.get_ref_count_ok
  have h4 := htot.copy_phys_page_ok
  have h5 := htot.share_and_copy_ok
  have h6 := htot.invlpg_ok
  have h7 := htot.invalidate_tlb_ok
  have h8 := htot.flush_tlb_ok
  unfold pf_core.cow_low_e64_pf pf_core.PAGE_TABLE_BASE_IDX
  pf_walk

@[local step] private theorem prep_table_e64_pf_bound {H : Type}
    (ops : pf_core.LowPfOps64 H) (htot : TotalLow64Ops ops)
    (slot : Std.Usize) (user : Bool) (zero_page : Std.U64)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hslot : slot.val < 0xC0603)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    pf_core.prep_table_e64_pf ops slot user zero_page supply input hw ⦃ (s', _, _) =>
      s'.fault_depth = supply.fault_depth ∧
      supply.reserve.count.val - 1 ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.fault_pages_current.val ≤ supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val ≤ supply.fault_pages_used.val + 1 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  have h1 := htot.read_entry_ok
  have h2 := htot.replace_mapping_ok
  have h3 := htot.flush_tlb_ok
  unfold pf_core.prep_table_e64_pf
  pf_walk

@[local step] private theorem high_privatize_loop_ok {H : Type}
    (ops : pf_core.HighPfOps H) (htot : TotalHighOps ops)
    (pres : Std.U64) (hw : H) (old_page page : Std.U64) (idx : Std.Usize)
    (hidx : idx.val ≤ 512) :
    pf_core.high_privatize_table_pf_loop ops pres hw old_page page idx ⦃ _ => True ⦄ := by
  have h1 := htot.read_table_ok
  have h2 := htot.write_table_ok
  have h3 := htot.inc_shared_count_ok
  unfold pf_core.high_privatize_table_pf_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : H × Std.Usize) => 512 - i.val)
    (inv := fun ((_, i) : H × Std.Usize) => i.val ≤ 512)
  · rintro ⟨hw1, i1⟩ hi1
    unfold pf_core.high_privatize_table_pf_loop.body
    dsimp only
    pf_walk
  · exact hidx

@[local step] private theorem high_privatize_table_pf_bound {H : Type}
    (ops : pf_core.HighPfOps H) (htot : TotalHighOps ops)
    (entry : Std.U64) (supply : page_supply_core.SupplyCore)
    (input : page_supply_core.BatchCore) (hw : H)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    pf_core.high_privatize_table_pf ops entry supply input hw ⦃ (_, _, s', _, _) =>
      s'.fault_depth = supply.fault_depth ∧
      supply.reserve.count.val - 1 ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.fault_pages_current.val ≤ supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val ≤ supply.fault_pages_used.val + 1 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  have hsup := htot.supply
  have h1 := htot.fill_table_ok
  have h2 := htot.get_ref_count_ok
  unfold pf_core.high_privatize_table_pf
  pf_walk

@[local step] private theorem cow_high_leaf_pf_bound {H : Type}
    (ops : pf_core.HighPfOps H) (htot : TotalHighOps ops)
    (e0 : Std.U64) (supply : page_supply_core.SupplyCore)
    (input : page_supply_core.BatchCore) (hw : H)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    pf_core.cow_high_leaf_pf ops e0 supply input hw ⦃ (_, s', _, _) =>
      s'.fault_depth = supply.fault_depth ∧
      supply.reserve.count.val - 1 ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.fault_pages_current.val ≤ supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val ≤ supply.fault_pages_used.val + 1 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  have hsup := htot.supply
  have h1 := htot.copy_phys_page_ok
  have h2 := htot.get_ref_count_ok
  unfold pf_core.cow_high_leaf_pf
  pf_walk

@[local step] private theorem resolve_high_leaf_pf_bound {H : Type}
    (ops : pf_core.HighPfOps H) (htot : TotalHighOps ops)
    (pt_frame : Std.U64) (i0 : Std.Usize) (write_access execute : Bool)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hdepth : supply.fault_depth.val ≠ 0)
    (hres_pos : 1 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hcur : supply.fault_pages_current.val < UScalar.max .Usize)
    (hused : supply.fault_pages_used.val < UScalar.max .Usize)
    (hret : supply.returned_count.val < UScalar.max .Usize) :
    pf_core.resolve_high_leaf_pf ops pt_frame i0 write_access execute supply input hw ⦃ (_, s', _, _) =>
      s'.fault_depth = supply.fault_depth ∧
      supply.reserve.count.val - 1 ≤ s'.reserve.count.val ∧
      s'.reserve.count.val ≤ 64 ∧
      s'.fault_pages_current.val ≤ supply.fault_pages_current.val + 1 ∧
      s'.fault_pages_used.val ≤ supply.fault_pages_used.val + 1 ∧
      s'.returned_count.val ≤ supply.returned_count.val + 1 ⦄ := by
  have h1 := htot.read_table_ok
  have h2 := htot.write_table_ok
  unfold pf_core.resolve_high_leaf_pf
  pf_walk

-- ============================================================================
-- 4. End-to-End Guarded Page-Fault Reserve Bounds (Main Theorems!)
-- ============================================================================

/-- **Legacy 32-bit `#PF` never OOMs or panics**:
    Starting from `can_fault()` (`fault_depth = 0`, `reserve.count ≥ FAULT_PAGES = 6`),
    `handle_low_pf_e32_guarded` succeeds (`ok`), consumes ≤ 2 reserve pages, restores
    `fault_depth = 0`, and never triggers any `expect` or `FAULT_PAGES` assertion. -/
theorem handle_low_pf_e32_guarded_never_ooms {H : Type}
    (ops : pf_core.LowPfOps32 H) (htot : TotalLow32Ops ops)
    (index : Std.Usize) (error zero_page : Std.U64)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hidx : index.val < 0xC0000)
    (hdepth : supply.fault_depth.val = 0)
    (hres_ge : 2 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hused : supply.fault_pages_used.val + 2 ≤ UScalar.max .Usize)
    (hret : supply.returned_count.val + 2 ≤ UScalar.max .Usize) :
    pf_core.handle_low_pf_e32_guarded ops index error zero_page supply input hw ⦃ res =>
      let supply' := res.2.1
      supply'.fault_depth.val = 0 ∧
      supply.reserve.count.val - 2 ≤ supply'.reserve.count.val ∧
      supply'.reserve.count.val ≤ 64 ∧
      supply'.fault_pages_current.val ≤ 2 ∧
      supply'.fault_pages_used.val ≤ supply.fault_pages_used.val + 2 ∧
      supply'.returned_count.val ≤ supply.returned_count.val + 2 ⦄ := by
  have hmax := usize_max_ge_c0603
  have h1 := htot.read_entry_ok
  have h2 := htot.replace_mapping_ok
  have h3 := htot.invlpg_ok
  have h4 := htot.flush_tlb_ok
  unfold pf_core.handle_low_pf_e32_guarded pf_core.resolve_low_pf_e32_core pf_core.PAGE_TABLE_BASE_IDX
  pf_walk

/-- **PAE/Compat 64-bit `#PF` never OOMs or panics**:
    Starting from `can_fault()` (`fault_depth = 0`, `reserve.count ≥ FAULT_PAGES = 6`),
    `handle_low_pf_e64_guarded` succeeds (`ok`), consumes ≤ 3 reserve pages, restores
    `fault_depth = 0`, and never triggers any `expect` or `FAULT_PAGES` assertion. -/
theorem handle_low_pf_e64_guarded_never_ooms {H : Type}
    (ops : pf_core.LowPfOps64 H) (htot : TotalLow64Ops ops)
    (index : Std.Usize) (error : Std.U64) (legacy nx_enabled is_pae : Bool) (zero_page : Std.U64)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hidx : index.val < 0xC0000)
    (hdepth : supply.fault_depth.val = 0)
    (hres_ge : 3 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hused : supply.fault_pages_used.val + 3 ≤ UScalar.max .Usize)
    (hret : supply.returned_count.val + 3 ≤ UScalar.max .Usize) :
    pf_core.handle_low_pf_e64_guarded ops index error legacy nx_enabled is_pae zero_page supply input hw ⦃ res =>
      let supply' := res.2.1
      supply'.fault_depth.val = 0 ∧
      supply.reserve.count.val - 3 ≤ supply'.reserve.count.val ∧
      supply'.reserve.count.val ≤ 64 ∧
      supply'.fault_pages_current.val ≤ 3 ∧
      supply'.fault_pages_used.val ≤ supply.fault_pages_used.val + 3 ∧
      supply'.returned_count.val ≤ supply.returned_count.val + 3 ⦄ := by
  have hmax := usize_max_ge_c0603
  have h1 := htot.read_entry_ok
  have h2 := htot.replace_mapping_ok
  have h3 := htot.invlpg_ok
  have h4 := htot.flush_tlb_ok
  unfold pf_core.handle_low_pf_e64_guarded pf_core.resolve_low_pf_e64_core pf_core.PAGE_TABLE_BASE_IDX
  pf_walk

/-- **Long-mode high 47-bit `#PF` never OOMs or panics**:
    Starting from `can_fault()` (`fault_depth = 0`, `reserve.count ≥ FAULT_PAGES = 6`),
    `handle_high_pf_guarded` succeeds (`ok`), consumes ≤ 4 reserve pages (PDPT + PD +
    PT + leaf), restores `fault_depth = 0`, and never triggers any `expect` or
    `FAULT_PAGES` assertion. -/
theorem handle_high_pf_guarded_never_ooms {H : Type}
    (ops : pf_core.HighPfOps H) (htot : TotalHighOps ops)
    (address : Std.U64) (write_access execute : Bool)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hdepth : supply.fault_depth.val = 0)
    (hres_ge : 4 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hused : supply.fault_pages_used.val + 4 ≤ UScalar.max .Usize)
    (hret : supply.returned_count.val + 4 ≤ UScalar.max .Usize) :
    pf_core.handle_high_pf_guarded ops address write_access execute supply input hw ⦃ res =>
      let supply' := res.2.1
      supply'.fault_depth.val = 0 ∧
      supply.reserve.count.val - 4 ≤ supply'.reserve.count.val ∧
      supply'.reserve.count.val ≤ 64 ∧
      supply'.fault_pages_current.val ≤ 4 ∧
      supply'.fault_pages_used.val ≤ supply.fault_pages_used.val + 4 ∧
      supply'.returned_count.val ≤ supply.returned_count.val + 4 ⦄ := by
  have hmax := usize_max_ge_c0603
  have hsup := htot.supply
  have h1 := htot.read_root_ok
  have h2 := htot.write_root_ok
  have h3 := htot.read_table_ok
  have h4 := htot.write_table_ok
  have h5 := htot.copy_phys_page_ok
  have h6 := htot.get_ref_count_ok
  have h7 := htot.flush_tlb_ok
  unfold pf_core.handle_high_pf_guarded pf_core.resolve_high_pf_core
  pf_walk

/-- **Corollary: two consecutive PAE low page faults (e.g. a 2-page unaligned
    stack write in Ring-0 `monitor()`) never OOM or panic** when starting from
    `reserve.count ≥ FAULT_PAGES` (6): `3 + 3 = 6 ≤ 6`. -/
theorem monitor_two_page_pae_never_ooms {H : Type}
    (ops : pf_core.LowPfOps64 H) (htot : TotalLow64Ops ops)
    (idx1 idx2 : Std.Usize) (err1 err2 : Std.U64) (legacy nx_enabled is_pae : Bool) (zero_page : Std.U64)
    (supply : page_supply_core.SupplyCore) (input : page_supply_core.BatchCore) (hw : H)
    (hidx1 : idx1.val < 0xC0000) (hidx2 : idx2.val < 0xC0000)
    (hdepth : supply.fault_depth.val = 0)
    (hres_ge : 6 ≤ supply.reserve.count.val)
    (hres_le : supply.reserve.count.val ≤ 64)
    (hused : supply.fault_pages_used.val + 6 ≤ UScalar.max .Usize)
    (hret : supply.returned_count.val + 6 ≤ UScalar.max .Usize) :
    (do
      let (_, s1, in1, hw1) ← pf_core.handle_low_pf_e64_guarded ops idx1 err1 legacy nx_enabled is_pae zero_page supply input hw
      pf_core.handle_low_pf_e64_guarded ops idx2 err2 legacy nx_enabled is_pae zero_page s1 in1 hw1) ⦃ res =>
        res.2.1.fault_depth.val = 0 ∧
        res.2.1.reserve.count.val ≤ 64 ⦄ := by
  have h1 := handle_low_pf_e64_guarded_never_ooms ops htot idx1 err1 legacy nx_enabled is_pae zero_page
    supply input hw hidx1 hdepth (by omega) hres_le (by omega) (by omega)
  step as ⟨b1, s1, in1, hw1, hd1, hr1_lo, hr1_hi, _, hu1, hret1⟩
  have h2 := handle_low_pf_e64_guarded_never_ooms ops htot idx2 err2 legacy nx_enabled is_pae zero_page
    s1 in1 hw1 hidx2 hd1 (by omega) hr1_hi (by omega) (by omega)
  step with h2
  simp_all

end RetroosPaging.PageFaultBound
