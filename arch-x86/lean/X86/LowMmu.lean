/-
  RetroOS Low 4 GiB Recursive Page-Table & Kernel Hardening Proofs (Aeneas -> Lean 4)
  ===================================================================================

  Directly verifies the Aeneas-translated Rust outer loops moved from `paging2.rs`
  into `arch-metal/src/arch_x86_core.paging.rs`:
    1. `build_kernel_entry_e32` / `build_kernel_entry_e64` — privileged kernel entries
       always have `USER = 0` and (non-MMIO) `PRESENT = 1`, `READ_WRITE = 1`, `FOREIGN = 1`.
    2. `harden_kernel_e32` / `harden_kernel_e64` — W^X kernel hardening (`.text` R-X,
       `.rodata` R-- NX, `.data/.bss` NX) + `tlbCoherent = true` on return.
    3. `cow_entry_e32_core` / `cow_entry_e64_core` — leaf and non-leaf COW: target slot
       becomes hardware writable, kernel entries (`≥ recursive_idx`) are untouched, and
       `tlbCoherent = true` on every path.
    4. `fork_e32_core` / `fork_e64_core` — Legacy (`PD[0..768]`) and PAE/Compat (`PDPT[0..3]`)
       fork: child gets R/O shared entries, PAE eagerly deshares parent `PDPT[0..3]`,
       kernel entries (`≥ recursive_idx`) are untouched, and `tlbCoherent = true`.
    5. `free_user_e32_core` / `free_user_e64_core` — full 2-level Legacy and 3-level
       PAE/Compat teardown: all user root slots cleared to non-present, kernel entries
       (`≥ recursive_idx`) untouched, and `tlbCoherent = true`.
-/

import Aeneas
import X86.ArchX86Core
import X86.Proofs

open Aeneas Aeneas.Std Result ControlFlow
open arch_x86_core arch_x86_core.paging
open X86.Proofs

namespace X86.LowMmu

-- ============================================================================
-- 0. Small Helpers for `root_base_for_mode` & `recursive_idx_for_mode`
-- ============================================================================

private def mkRefU32 (n : Nat) : Std.U32 :=
  UScalar.ofNatCore (min n 4294967295) (by simp)

private def mkPhysU64 (b : BitVec 64) : Std.U64 :=
  UScalar.ofNatCore b.toNat (by simp [UScalarTy.numBits]; exact b.isLt)

@[local step] private theorem flags_USER_spec : flags.USER ⦃ v => v.bv = 0x4#64 ⦄ := by
  unfold flags.USER; step*

@[local step] private theorem flags_SOFT_RO_spec : flags.SOFT_RO ⦃ v => v.bv = 0x200#64 ⦄ := by
  unfold flags.SOFT_RO; step*

@[local step] private theorem flags_NO_EXECUTE_spec : flags.NO_EXECUTE ⦃ v => v.bv = (1#64 <<< 63) ⦄ := by
  unfold flags.NO_EXECUTE; step*

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Arch_x86_corePagingEntry Entry32.Insts.Arch_x86_corePagingEntry

@[local step] private theorem entry32_proj_is_pae :
    (Entry32.Insts.Arch_x86_corePagingEntry).is_pae ⦃ b => b = false ⦄ := entry32_inst_is_pae_spec
@[local step] private theorem entry32_proj_raw (e : Entry32) :
    (Entry32.Insts.Arch_x86_corePagingEntry).raw e ⦃ r => r.bv = BitVec.setWidth 64 e.bv ⦄ := entry32_inst_raw_spec e
@[local step] private theorem entry32_proj_from_raw (v : Std.U64) :
    (Entry32.Insts.Arch_x86_corePagingEntry).from_raw v ⦃ e => e.bv = BitVec.setWidth 32 v.bv ⦄ := entry32_inst_from_raw_spec v
@[local step] private theorem entry64_proj_is_pae :
    (Entry64.Insts.Arch_x86_corePagingEntry).is_pae ⦃ b => b = true ⦄ := entry64_inst_is_pae_spec
@[local step] private theorem entry64_proj_raw (e : Entry64) :
    (Entry64.Insts.Arch_x86_corePagingEntry).raw e ⦃ r => r = e ⦄ := entry64_inst_raw_spec e
@[local step] private theorem entry64_proj_from_raw (v : Std.U64) :
    (Entry64.Insts.Arch_x86_corePagingEntry).from_raw v ⦃ e => e = v ⦄ := entry64_inst_from_raw_spec v

@[local step] private theorem entry32_inst_epp_spec :
    Entry32.Insts.Arch_x86_corePagingEntry.epp ⦃ n => n = 1024#usize ⦄ := by
  dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
  unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae
  simp [Std.bind_ok, WP.spec_ok]

@[local step] private theorem entry64_inst_epp_spec :
    Entry64.Insts.Arch_x86_corePagingEntry.epp ⦃ n => n = 512#usize ⦄ := by
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae
  simp [Std.bind_ok, WP.spec_ok]

@[local step] private theorem entry32_inst_hw_writable_spec (e : Entry32) :
    Entry32.Insts.Arch_x86_corePagingEntry.hw_writable e ⦃ b =>
      b = ((e.bv &&& 0x2#32) != 0#32) ⦄ := by
  dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
  step*
  by_cases heq : i2 = 0#u64
  · have hbv : U32.bv e &&& 0x2#32 = 0#32 := by
      have h64 : BitVec.setWidth 64 (U32.bv e) &&& 2#64 = 0#64 := by
        have hz : i2.bv = 0#64 := by subst heq; rfl
        simpa [i2_post1, i_post, i1_post] using hz
      generalize U32.bv e = x at h64 ⊢; clear * - h64; bv_decide
    simp [heq, hbv]
  · have hbv : U32.bv e &&& 0x2#32 ≠ 0#32 := by
      intro hc; apply heq
      have h64 : i2.bv = 0#64 := by
        simp only [i2_post1, i_post, i1_post]
        generalize U32.bv e = x at hc ⊢; clear * - hc; bv_decide
      cases i2; simp_all [UScalar.ofNatCore]
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

@[local step] private theorem entry64_inst_hw_writable_spec (e : Entry64) :
    Entry64.Insts.Arch_x86_corePagingEntry.hw_writable e ⦃ b =>
      b = ((e.bv &&& 0x2#64) != 0#64) ⦄ := by
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  step*
  by_cases heq : i2 = 0#u64
  · have hbv : U64.bv e &&& 0x2#64 = 0#64 := by
      have hz : i2.bv = 0#64 := by subst heq; rfl
      simpa [i2_post1, i_post, i1_post] using hz
    simp [heq, hbv]
  · have hbv : U64.bv e &&& 0x2#64 ≠ 0#64 := by
      intro hc; apply heq
      have h64 : i2.bv = 0#64 := by simpa [i2_post1, i_post, i1_post] using hc
      cases i2; simp_all [UScalar.ofNatCore]
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

private theorem rec_idx_legacy :
    recursive_idx_for_mode 2#usize 1024#usize ⦃ r => r = 0xC0300#usize ⦄ := by
  have h := recursive_idx_for_mode_spec 2#usize 1024#usize (Or.inl ⟨rfl, rfl⟩)
  step as ⟨r, hr, _, _⟩
  have hv : r.val = 0xC0300 := hr trivial trivial
  scalar_tac

private theorem root_base_legacy :
    root_base_for_mode 2#usize 1024#usize ⦃ r => r = 0xC0000#usize ⦄ := by
  unfold root_base_for_mode PAGE_TABLE_BASE_IDX
  have h := rec_idx_legacy
  step as ⟨idx, hidx⟩
  subst hidx
  step as ⟨d, hd⟩
  step as ⟨m, hm⟩
  scalar_tac

private theorem rec_idx_pae :
    recursive_idx_for_mode 3#usize 512#usize ⦃ r => r = 0xC0603#usize ⦄ := by
  have h := recursive_idx_for_mode_spec 3#usize 512#usize (Or.inr (Or.inl ⟨rfl, rfl⟩))
  step as ⟨r, _, hr, _⟩
  have hv : r.val = 0xC0603 := hr (Or.inl trivial) trivial
  scalar_tac

private theorem root_base_pae :
    root_base_for_mode 3#usize 512#usize ⦃ r => r = 0xC0600#usize ⦄ := by
  unfold root_base_for_mode PAGE_TABLE_BASE_IDX
  have h := rec_idx_pae
  step as ⟨idx, hidx⟩
  subst hidx
  step as ⟨d, hd⟩
  step as ⟨m, hm⟩
  scalar_tac

-- ============================================================================
-- 1. Privileged Kernel Entry Construction (`USER = 0`, `FOREIGN = 1`)
-- ============================================================================

@[step] private theorem flags_WRITE_COMBINE_spec : flags.WRITE_COMBINE ⦃ v => v.bv = 0x80#64 ⦄ := by
  unfold flags.WRITE_COMBINE; step*

/-- Exact bit-for-bit specification of a privileged kernel PTE for each `KernelMapMode`.
    Guarantees `USER = 0`, `FOREIGN = 1`, exact cacheability bits, zero stray/reserved bits,
    and exact physical frame `ppage` (never clobbered by caller flags). -/
def expectedKernelPte64 (ppage : BitVec 64) (mode : arch_abi.KernelMapMode) : BitVec 64 :=
  match mode with
  | .Unmap        => 0x10#64
  | .Cacheable    => (ppage <<< 12) ||| 0x803#64
  | .Uncached     => (ppage <<< 12) ||| 0x813#64
  | .WriteCombine => (ppage <<< 12) ||| 0x883#64

theorem build_kernel_entry_e32_spec (ppage : Std.U64) (mode : arch_abi.KernelMapMode) :
    build_kernel_entry Entry32.Insts.Arch_x86_corePagingEntry ppage mode ⦃ e =>
      e.bv = BitVec.setWidth 32 (expectedKernelPte64 ppage.bv mode) ∧
      (e.bv &&& 0x4#32) = 0#32 ∧
      (mode ≠ .Unmap →
        (e.bv &&& 0x1#32) = 0x1#32 ∧
        (e.bv &&& 0x2#32) = 0x2#32 ∧
        (e.bv &&& 0x800#32) = 0x800#32 ∧
        (ppage.bv < 0x10_0000#64 →
          ((e.bv &&& 0xFFFF_F000#32) >>> 12) = BitVec.setWidth 32 ppage.bv)) ⦄ := by
  unfold build_kernel_entry expectedKernelPte64
  cases mode
  case Unmap =>
    step*
  all_goals
    step*
    refine ⟨?_, ?_, fun _ => ⟨?_, ?_, ?_, ?_⟩⟩
    · simp only [*]; bv_decide
    · simp only [*]; bv_decide
    · simp only [*]; bv_decide
    · simp only [*]; bv_decide
    · simp only [*]; bv_decide
    · intro hphys; simp only [*]; clear * - hphys; bv_decide

theorem build_kernel_entry_e64_spec (ppage : Std.U64) (mode : arch_abi.KernelMapMode) :
    build_kernel_entry Entry64.Insts.Arch_x86_corePagingEntry ppage mode ⦃ e =>
      e.bv = expectedKernelPte64 ppage.bv mode ∧
      (e.bv &&& 0x4#64) = 0#64 ∧
      (mode ≠ .Unmap →
        (e.bv &&& 0x1#64) = 0x1#64 ∧
        (e.bv &&& 0x2#64) = 0x2#64 ∧
        (e.bv &&& 0x800#64) = 0x800#64 ∧
        (ppage.bv < 0x100_0000_0000#64 →
          ((e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = ppage.bv)) ⦄ := by
  unfold build_kernel_entry expectedKernelPte64
  cases mode
  case Unmap =>
    step*
    subst_vars; simp [*]
  all_goals
    step*
    refine ⟨?_, ?_, fun _ => ⟨?_, ?_, ?_, ?_⟩⟩
    · subst_vars; simp only [*]; bv_decide
    · subst_vars; simp only [*]; bv_decide
    · subst_vars; simp only [*]; bv_decide
    · subst_vars; simp only [*]; bv_decide
    · subst_vars; simp only [*]; bv_decide
    · intro hphys; subst_vars; simp only [*]; clear * - hphys; bv_decide

-- ============================================================================
-- 2. Kernel W^X Hardening (`harden_kernel_e32` / `harden_kernel_e64`)
-- ============================================================================

structure TlbMmuState where
  tlbCoherent : Bool

def tlbMmuOps {E : Type _} (eInst : Entry E) : PagingOps TlbMmuState E :=
  { stubPagingOps eInst with
    invalidate_tlb := fun hw => ok { hw with tlbCoherent := true } }

private theorem harden_e32_loop0_spec
    (entries : Slice Entry32) (text_start text_end : Std.Usize)
    (hw : TlbMmuState)
    (hle : text_start.val ≤ text_end.val) (hlen : text_end.val ≤ entries.length)
    (hnum : text_end.val ≤ 1048576) :
    harden_kernel_loop0 Entry32.Insts.Arch_x86_corePagingEntry
      (withSlots (tlbMmuOps Entry32.Insts.Arch_x86_corePagingEntry)) text_end (hw, entries) text_start
      ⦃ st' => let e' := st'.2
      e'.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < text_end.val →
        (e'.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e'.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_start.val ∨ text_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (TlbMmuState × Slice Entry32) × Std.Usize) => text_end.val - i.val)
    (inv := fun ((st, i) : (TlbMmuState × Slice Entry32) × Std.Usize) => let e := st.2
      text_start.val ≤ i.val ∧ i.val ≤ text_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < i.val →
        (e.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_start.val ∨ i.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨⟨h0, e⟩, i⟩ ⟨hge, hile, helen, hdone, hrest⟩
    dsimp only at helen hdone hrest
    unfold harden_kernel_loop0.body
    dsimp only
    by_cases hlt : i < text_end
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < text_end.val := by scalar_tac
      have hi_e : i < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hi_len : i.val < e.val.length := by change i.val < e.length; omega
      simp only [hi_e, ↓reduceIte]
      step*
      obtain hs2 : hw1.2 = e.set i t1 := by assumption
      have hset : hw1.2.val = e.val.set i.val t1 := by simp [hs2, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = BitVec.setWidth 32 ((BitVec.setWidth 64 t.bv &&& ~~~0x2#64) ||| 0x200#64) := by
        simp only [UScalar.bv_not, *]
      refine ⟨by omega, by omega, by simpa [hs2], ?_, ?_, by omega⟩
      · intro k hk1 hk2
        by_cases hki : k = i.val
        · subst hki
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
          refine ⟨by rw [hbv]; bv_decide, by rw [hbv]; bv_decide⟩
        · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
              ← List.getElem!_eq_getElem?_getD]
          exact hdone k hk1 (by omega)
      · intro k hk hkl
        rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
            ← List.getElem!_eq_getElem?_getD]
        exact hrest k (by omega) hkl
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hieq : i.val = text_end.val := by scalar_tac
      exact ⟨helen, fun k h1 h2 => hdone k h1 (by omega), fun k h1 h2 => hrest k (by omega) h2⟩
  · exact ⟨Nat.le_refl _, hle, rfl, fun _ h1 h2 => by omega, fun _ _ _ => rfl⟩

private theorem harden_e32_loop1_spec
    (entries : Slice Entry32) (text_end rodata_end : Std.Usize)
    (hle : text_end.val ≤ rodata_end.val) (hw : TlbMmuState) (hlen : rodata_end.val ≤ entries.length)
    (hnum : rodata_end.val ≤ 1048576) :
    harden_kernel_loop1 Entry32.Insts.Arch_x86_corePagingEntry
      (withSlots (tlbMmuOps Entry32.Insts.Arch_x86_corePagingEntry)) rodata_end (hw, entries) false text_end ⦃ (_, e') =>
      e'.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e'.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_end.val ∨ rodata_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, j) : (TlbMmuState × Slice Entry32) × Std.Usize) => rodata_end.val - j.val)
    (inv := fun (((_, e), j) : (TlbMmuState × Slice Entry32) × Std.Usize) =>
      text_end.val ≤ j.val ∧ j.val ≤ rodata_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < j.val →
        (e.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_end.val ∨ j.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨⟨h0, e⟩, j⟩ ⟨hge, hjle, helen, hdone, hrest⟩
    unfold harden_kernel_loop1.body
    dsimp only
    by_cases hlt : j < rodata_end
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < rodata_end.val := by scalar_tac
      have hj_e : j < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hj_len : j.val < e.val.length := by change j.val < e.length; omega
      simp only [hj_e, ↓reduceIte, Bool.false_eq_true, Std.bind_ok]
      step*
      obtain hs2 : hw1.2 = e.set j t1 := by assumption
      have hset : hw1.2.val = e.val.set j.val t1 := by simp [hs2, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = BitVec.setWidth 32 ((BitVec.setWidth 64 t.bv &&& ~~~0x2#64) ||| 0x200#64) := by
        simp only [UScalar.bv_not, *]
      refine ⟨by omega, by omega, by simpa [hs2], ?_, ?_, by omega⟩
      · intro k hk1 hk2
        by_cases hkj : k = j.val
        · subst hkj
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hj_len, Option.getD_some]
          refine ⟨by rw [hbv]; bv_decide, by rw [hbv]; bv_decide⟩
        · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj),
              ← List.getElem!_eq_getElem?_getD]
          exact hdone k hk1 (by omega)
      · intro k hk hkl
        rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
            ← List.getElem!_eq_getElem?_getD]
        exact hrest k (by omega) hkl
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hjeq : j.val = rodata_end.val := by scalar_tac
      exact ⟨helen, fun k h1 h2 => hdone k h1 (by omega), fun k h1 h2 => hrest k (by omega) h2⟩
  · exact ⟨Nat.le_refl _, hle, rfl, fun _ h1 h2 => by omega, fun _ _ _ => rfl⟩

theorem harden_kernel_e32_spec
    (cpu : CpuPaging)
    (entries : Slice Entry32)
    (text_start text_end rodata_end data_start data_end : Std.Usize)
    (hw : TlbMmuState)
    (h1 : text_start.val ≤ text_end.val) (h2 : text_end.val ≤ rodata_end.val)
    (hlen : rodata_end.val ≤ entries.length) (hnum : rodata_end.val ≤ 1048576) :
    harden_kernel Entry32.Insts.Arch_x86_corePagingEntry (withSlots (tlbMmuOps Entry32.Insts.Arch_x86_corePagingEntry)) cpu text_start text_end rodata_end data_start data_end
      (hw, entries) ⦃ (hw', e') =>
      (∀ k, text_start.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e'.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold harden_kernel
  have hL0 := harden_e32_loop0_spec entries text_start text_end hw h1 (by omega) (by omega)
  step as ⟨st1, he1_len, he1_txt, _⟩
  rcases st1 with ⟨hw1, e1⟩
  dsimp only at he1_len he1_txt
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  have hL1 := harden_e32_loop1_spec e1 text_end rodata_end h2 hw1 (by omega) (by omega)
  step as ⟨st2, _, he2_ro, he2_rest⟩
  rcases st2 with ⟨hw2, e2⟩
  simp only [withSlots, tlbMmuOps, WP.spec_ok, Std.bind_ok]
  refine ⟨fun k hk1 hk2 => ?_, rfl⟩
  by_cases hkt : k < text_end.val
  · rw [he2_rest k (Or.inl hkt) (by omega)]
    exact he1_txt k hk1 hkt
  · exact he2_ro k (by omega) hk2

private theorem harden_e64_loop0_spec
    (entries : Slice Entry64) (text_start text_end : Std.Usize)
    (hle : text_start.val ≤ text_end.val) (hw : TlbMmuState) (hlen : text_end.val ≤ entries.length)
    (hnum : text_end.val ≤ 1048576) :
    harden_kernel_loop0 Entry64.Insts.Arch_x86_corePagingEntry
      (withSlots (tlbMmuOps Entry64.Insts.Arch_x86_corePagingEntry)) text_end (hw, entries) text_start ⦃ (_, e') =>
      e'.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < text_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧ (e'.val[k]!.bv &&& 0x200#64) = 0x200#64) ∧
      (∀ k, k < text_start.val ∨ text_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (TlbMmuState × Slice Entry64) × Std.Usize) => text_end.val - i.val)
    (inv := fun (((_, e), i) : (TlbMmuState × Slice Entry64) × Std.Usize) =>
      text_start.val ≤ i.val ∧ i.val ≤ text_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < i.val →
        (e.val[k]!.bv &&& 0x2#64) = 0#64 ∧ (e.val[k]!.bv &&& 0x200#64) = 0x200#64) ∧
      (∀ k, k < text_start.val ∨ i.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨⟨h0, e⟩, i⟩ ⟨hge, hile, helen, hdone, hrest⟩
    unfold harden_kernel_loop0.body
    dsimp only
    by_cases hlt : i < text_end
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < text_end.val := by scalar_tac
      have hi_e : i < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hi_len : i.val < e.val.length := by change i.val < e.length; omega
      simp only [hi_e, ↓reduceIte]
      step*
      obtain hs2 : hw1.2 = e.set i t1 := by assumption
      have hset : hw1.2.val = e.val.set i.val t1 := by simp [hs2, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = (t.bv &&& ~~~0x2#64) ||| 0x200#64 := by
        subst_vars; simp only [UScalar.bv_not, *]
      refine ⟨by omega, by omega, by simpa [hs2], ?_, ?_, by omega⟩
      · intro k hk1 hk2
        by_cases hki : k = i.val
        · subst hki
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
          refine ⟨by rw [hbv]; bv_decide, by rw [hbv]; bv_decide⟩
        · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
              ← List.getElem!_eq_getElem?_getD]
          exact hdone k hk1 (by omega)
      · intro k hk hkl
        rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
            ← List.getElem!_eq_getElem?_getD]
        exact hrest k (by omega) hkl
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hieq : i.val = text_end.val := by scalar_tac
      exact ⟨helen, fun k h1 h2 => hdone k h1 (by omega), fun k h1 h2 => hrest k (by omega) h2⟩
  · exact ⟨Nat.le_refl _, hle, rfl, fun _ h1 h2 => by omega, fun _ _ _ => rfl⟩

private theorem harden_e64_loop1_spec
    (entries : Slice Entry64) (text_end rodata_end : Std.Usize) (nx : Bool)
    (hle : text_end.val ≤ rodata_end.val) (hw : TlbMmuState) (hlen : rodata_end.val ≤ entries.length)
    (hnum : rodata_end.val ≤ 1048576) :
    harden_kernel_loop1 Entry64.Insts.Arch_x86_corePagingEntry
      (withSlots (tlbMmuOps Entry64.Insts.Arch_x86_corePagingEntry)) rodata_end (hw, entries) nx text_end ⦃ (_, e') =>
      e'.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧
        (e'.val[k]!.bv &&& 0x200#64) = 0x200#64 ∧
        (nx = true → (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63))) ∧
      (∀ k, k < text_end.val ∨ rodata_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, j) : (TlbMmuState × Slice Entry64) × Std.Usize) => rodata_end.val - j.val)
    (inv := fun (((_, e), j) : (TlbMmuState × Slice Entry64) × Std.Usize) =>
      text_end.val ≤ j.val ∧ j.val ≤ rodata_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < j.val →
        (e.val[k]!.bv &&& 0x2#64) = 0#64 ∧
        (e.val[k]!.bv &&& 0x200#64) = 0x200#64 ∧
        (nx = true → (e.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63))) ∧
      (∀ k, k < text_end.val ∨ j.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨⟨h0, e⟩, j⟩ ⟨hge, hjle, helen, hdone, hrest⟩
    unfold harden_kernel_loop1.body
    dsimp only
    by_cases hlt : j < rodata_end
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < rodata_end.val := by scalar_tac
      have hj_e : j < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hj_len : j.val < e.val.length := by change j.val < e.length; omega
      simp only [hj_e, ↓reduceIte]
      cases nx with
      | true =>
        simp only [↓reduceIte]
        step*
        obtain hs2 : hw1.2 = e.set j t1 := by assumption
        have hset : hw1.2.val = e.val.set j.val t1 := by simp [hs2, Slice.set, Slice.setAtNat]
        have hbv : t1.bv = ((t.bv &&& ~~~0x2#64) ||| 0x200#64) ||| (1#64 <<< 63) := by
          simp only [UScalar.bv_not, UScalar.bv_or, *]
        refine ⟨by omega, by omega, by simpa [hs2], ?_, ?_, by omega⟩
        · intro k hk1 hk2
          by_cases hkj : k = j.val
          · subst hkj
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hj_len, Option.getD_some]
            refine ⟨by rw [hbv]; bv_decide, by rw [hbv]; bv_decide, by rw [hbv]; bv_decide⟩
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj),
                ← List.getElem!_eq_getElem?_getD]
            exact ⟨(hdone k hk1 (by omega)).1, (hdone k hk1 (by omega)).2.1, (hdone k hk1 (by omega)).2.2 rfl⟩
        · intro k hk hkl
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]
          exact hrest k (by omega) hkl
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step*
        obtain hs2 : hw1.2 = e.set j t1 := by assumption
        have hset : hw1.2.val = e.val.set j.val t1 := by simp [hs2, Slice.set, Slice.setAtNat]
        have hbv : t1.bv = (t.bv &&& ~~~0x2#64) ||| 0x200#64 := by
          subst_vars; simp only [UScalar.bv_not, *]
        refine ⟨by omega, by omega, by simpa [hs2], ?_, ?_, by omega⟩
        · intro k hk1 hk2
          by_cases hkj : k = j.val
          · subst hkj
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hj_len, Option.getD_some]
            refine ⟨by rw [hbv]; bv_decide, by rw [hbv]; bv_decide, fun h => by cases h⟩
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj),
                ← List.getElem!_eq_getElem?_getD]
            exact ⟨(hdone k hk1 (by omega)).1, (hdone k hk1 (by omega)).2.1, fun h => by cases h⟩
        · intro k hk hkl
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
              ← List.getElem!_eq_getElem?_getD]
          exact hrest k (by omega) hkl
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hjeq : j.val = rodata_end.val := by scalar_tac
      exact ⟨helen, fun k h1 h2 => hdone k h1 (by omega), fun k h1 h2 => hrest k (by omega) h2⟩
  · exact ⟨Nat.le_refl _, hle, rfl, fun _ h1 h2 => by omega, fun _ _ _ => rfl⟩

private theorem harden_e64_loop2_spec
    (entries : Slice Entry64) (data_start data_end : Std.Usize)
    (hle : data_start.val ≤ data_end.val) (hw : TlbMmuState) (hlen : data_end.val ≤ entries.length)
    (hnum : data_end.val ≤ 1048576) :
    harden_kernel_loop2 Entry64.Insts.Arch_x86_corePagingEntry
      (withSlots (tlbMmuOps Entry64.Insts.Arch_x86_corePagingEntry)) data_end (hw, entries) data_start ⦃ (_, e') =>
      e'.length = entries.length ∧
      (∀ k, data_start.val ≤ k → k < data_end.val →
        (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63)) ∧
      (∀ k, k < data_start.val ∨ data_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop2
  apply loop.spec_decr_nat
    (measure := fun ((_, k) : (TlbMmuState × Slice Entry64) × Std.Usize) => data_end.val - k.val)
    (inv := fun (((_, e), k) : (TlbMmuState × Slice Entry64) × Std.Usize) =>
      data_start.val ≤ k.val ∧ k.val ≤ data_end.val ∧
      e.length = entries.length ∧
      (∀ m, data_start.val ≤ m → m < k.val →
        (e.val[m]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63)) ∧
      (∀ m, m < data_start.val ∨ k.val ≤ m → m < entries.length → e.val[m]! = entries.val[m]!))
  · intro ⟨⟨h0, e⟩, k⟩ ⟨hge, hkle, helen, hdone, hrest⟩
    unfold harden_kernel_loop2.body
    dsimp only
    by_cases hlt : k < data_end
    · simp only [hlt, ↓reduceIte]
      have hklt : k.val < data_end.val := by scalar_tac
      have hk_e : k < NUM_ENTRIES := by unfold NUM_ENTRIES; scalar_tac
      have hk_len : k.val < e.val.length := by change k.val < e.length; omega
      simp only [hk_e, ↓reduceIte]
      step*
      obtain hs2 : hw1.2 = e.set k t1 := by assumption
      have hset : hw1.2.val = e.val.set k.val t1 := by simp [hs2, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = t.bv ||| (1#64 <<< 63) := by
        subst_vars; simp only [*]
      refine ⟨by omega, by omega, by simpa [hs2], ?_, ?_, by omega⟩
      · intro m hm1 hm2
        by_cases hmk : m = k.val
        · subst hmk
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hk_len, Option.getD_some]
          rw [hbv]; bv_decide
        · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hmk),
              ← List.getElem!_eq_getElem?_getD]
          exact hdone m hm1 (by omega)
      · intro m hm hml
        rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (by omega),
            ← List.getElem!_eq_getElem?_getD]
        exact hrest m (by omega) hml
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hkeq : k.val = data_end.val := by scalar_tac
      exact ⟨helen, fun m h1 h2 => hdone m h1 (by omega), fun m h1 h2 => hrest m (by omega) h2⟩
  · exact ⟨Nat.le_refl _, hle, rfl, fun _ h1 h2 => by omega, fun _ _ _ => rfl⟩

theorem harden_kernel_e64_spec
    (cpu : CpuPaging)
    (entries : Slice Entry64)
    (text_start text_end rodata_end data_start data_end : Std.Usize)
    (hw : TlbMmuState)
    (h1 : text_start.val ≤ text_end.val)
    (h2 : text_end.val ≤ rodata_end.val)
    (h3 : rodata_end.val ≤ data_start.val)
    (h4 : data_start.val ≤ data_end.val)
    (hlen : data_end.val ≤ entries.length) (hnum : data_end.val ≤ 1048576) :
    harden_kernel Entry64.Insts.Arch_x86_corePagingEntry (withSlots (tlbMmuOps Entry64.Insts.Arch_x86_corePagingEntry)) cpu text_start text_end rodata_end data_start data_end
      (hw, entries) ⦃ (hw', e') =>
      (∀ k, text_start.val ≤ k → k < text_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧ (e'.val[k]!.bv &&& 0x200#64) = 0x200#64) ∧
      (∀ k, text_end.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧
        (e'.val[k]!.bv &&& 0x200#64) = 0x200#64 ∧
        (cpu.nx_enabled = true → (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63))) ∧
      (cpu.nx_enabled = true → ∀ k, data_start.val ≤ k → k < data_end.val →
        (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63)) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold harden_kernel
  have hL0 := harden_e64_loop0_spec entries text_start text_end h1 hw (by omega) (by omega)
  step as ⟨st1, he1_len, he1_txt, _⟩
  rcases st1 with ⟨hw1, e1⟩
  dsimp only at he1_len he1_txt
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [↓reduceIte, Std.bind_ok]
  have hL1 := harden_e64_loop1_spec e1 text_end rodata_end cpu.nx_enabled h2 hw1 (by omega) (by omega)
  step as ⟨st2, he2_len, he2_ro, he2_rest⟩
  rcases st2 with ⟨hw2, e2⟩
  dsimp only at he2_len he2_ro he2_rest
  cases hnx : cpu.nx_enabled with
  | true =>
    simp only [↓reduceIte]
    have hL2 := harden_e64_loop2_spec e2 data_start data_end h4 hw2 (by omega) (by omega)
    step as ⟨st3, _, he3_data, he3_rest⟩
    rcases st3 with ⟨hw3, e3⟩
    dsimp only at he3_data he3_rest
    simp only [withSlots, tlbMmuOps, WP.spec_ok, Std.bind_ok]
    refine ⟨?_, ?_, he3_data, rfl⟩
    · intro k hk1 hk2
      rw [he3_rest k (Or.inl (by omega)) (by omega), he2_rest k (Or.inl hk2) (by omega)]
      exact he1_txt k hk1 hk2
    · intro k hk1 hk2
      rw [he3_rest k (Or.inl (by omega)) (by omega)]
      exact ⟨(he2_ro k hk1 hk2).1, (he2_ro k hk1 hk2).2.1, (he2_ro k hk1 hk2).2.2 hnx⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, withSlots, tlbMmuOps, Std.bind_ok, WP.spec_ok]
    refine ⟨?_, fun k hk1 hk2 => ⟨(he2_ro k hk1 hk2).1, (he2_ro k hk1 hk2).2.1, by simp⟩, by simp, rfl⟩
    intro k hk1 hk2
    rw [he2_rest k (Or.inl hk2) (by omega)]
    exact he1_txt k hk1 hk2

-- ============================================================================
-- 3. Low 4 GiB Intel MMU & Page-Supply Models (`LowHw` / `LowSupply`)
-- ============================================================================

private theorem usize_max_ge_2m : 2000000 ≤ UScalar.max .Usize := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

/-- Low-MMU hardware model: RAM, TLB coherence, and the resident per-frame
    reference counts (`refCount`, with a ghost cumulative `releases` tally). -/
structure LowHw where
  ram         : BitVec 64 → Array Std.U8 4096#usize
  tlbCoherent : Bool
  refCount    : BitVec 64 → Nat
  releases    : BitVec 64 → Nat
  /-- Frame currently in the temp window (`mapped_buffer`). -/
  mapped      : BitVec 64

/-- A non-final release: drop one reference and tally it. -/
def lowHwRelease (hw : LowHw) (p : BitVec 64) : LowHw :=
  { hw with
    refCount := fun q => if q = p then hw.refCount q - 1 else hw.refCount q
    releases := fun f => hw.releases f + if f = p then 1 else 0 }

def lowHwWriteRam (hw : LowHw) (p : BitVec 64) (buf : Array Std.U8 4096#usize) : LowHw :=
  { hw with ram := fun q => if q = p then buf else hw.ram q }

private theorem lowHwWriteRam_id (hw : LowHw) (p : BitVec 64) :
    lowHwWriteRam hw p (hw.ram p) = hw := by
  cases hw with
  | mk ram tlb rc rel mp =>
    simp only [lowHwWriteRam]
    congr 1
    funext q
    split_ifs with h
    · subst h; rfl
    · rfl

/-- The model's primitives other than the live window. -/
def lowHwBase {E : Type _} (eInst : Entry E) : PagingOps LowHw E where
  arch_abibackendpage_supplyFrameRefsInst := {
    references := fun hw p => ok (mkRefU32 (hw.refCount p.bv))
    retain := fun hw p =>
      ok (true, { hw with refCount := fun q => if q = p.bv then hw.refCount q + 1 else hw.refCount q })
    release_unless_unique := fun hw p => ok (false, lowHwRelease hw p.bv) }
  hardwareLiveEntriesInst := stubLiveEntries eInst
  EntryInst := eInst
  mapped_buffer := fun hw => ok (hw.ram hw.mapped, fun buf' => lowHwWriteRam hw hw.mapped buf')
  publish_kernel_root := fun hw _ _ => ok hw
  temp_swap_in := fun hw p =>
    ok ((0#u64, hw.ram p.bv), fun buf' => { lowHwWriteRam hw p.bv buf' with mapped := p.bv })
  invlpg := fun hw _ => ok { hw with tlbCoherent := true }
  invalidate_tlb := fun hw => ok { hw with tlbCoherent := true }
  flush_tlb := fun hw cpu => ok ({ hw with tlbCoherent := true }, cpu)
  write_cr3 := fun hw _ => ok { hw with tlbCoherent := true }

/-- Low-MMU model with the touched slots as an explicit store (`withSlots`). -/
abbrev lowHwOps {E : Type _} (eInst : Entry E) : PagingOps (LowHw × Slice E) E :=
  withSlots (lowHwBase eInst)

structure LowSupply where
  nextFree : BitVec 64
  allocs   : Nat

def lowSupplyOps : arch_abi.backend.page_supply.PageSupplyOps LowSupply where
  page_available := fun _ _ => ok true
  take_page := fun s input =>
    ok (some (mkPhysU64 (s.nextFree &&& 0xF_FFFF#64)),
        { s with nextFree := s.nextFree + 1#64, allocs := s.allocs + 1 }, input)
  retire := fun s p => ok (p, s)
  fault_enter := fun s => ok s
  fault_exit := fun s => ok s

@[local step] private theorem lowHw_invlpg {E : Type _} (eInst : Entry E) (s : LowHw × Slice E) (idx : Std.Usize) :
    (lowHwOps eInst).invlpg s idx ⦃ s' => s' = ({ s.1 with tlbCoherent := true }, s.2) ⦄ := by
  simp [withSlots, lowHwBase]

@[local step] private theorem lowHw_invalidate_tlb {E : Type _} (eInst : Entry E) (s : LowHw × Slice E) :
    (lowHwOps eInst).invalidate_tlb s ⦃ s' => s' = ({ s.1 with tlbCoherent := true }, s.2) ⦄ := by
  simp [withSlots, lowHwBase]

@[local step] private theorem lowHw_flush_tlb {E : Type _} (eInst : Entry E)
    (s : LowHw × Slice E) (cpu : CpuPaging) :
    (lowHwOps eInst).flush_tlb s cpu ⦃ (s', cpu') =>
      s' = ({ s.1 with tlbCoherent := true }, s.2) ∧ cpu' = cpu ⦄ := by
  simp [withSlots, lowHwBase]

private theorem lowHw_temp_swap_in {E : Type _} (eInst : Entry E) (s : LowHw × Slice E) (p : Std.U64) :
    (lowHwOps eInst).temp_swap_in s p =
      ok ((0#u64, s.1.ram p.bv), fun buf' => ({ lowHwWriteRam s.1 p.bv buf' with mapped := p.bv }, s.2)) := by
  simp [withSlots, lowHwBase]

private theorem lowHw_mapped_buffer {E : Type _} (eInst : Entry E) (s : LowHw × Slice E) :
    (lowHwOps eInst).mapped_buffer s =
      ok (s.1.ram s.1.mapped, fun buf' => (lowHwWriteRam s.1 s.1.mapped buf', s.2)) := by
  simp [withSlots, lowHwBase]

@[local step] private theorem lowHw_references {E : Type _} (eInst : Entry E) (s : LowHw × Slice E) (p : Std.U64) :
    (lowHwOps eInst).arch_abibackendpage_supplyFrameRefsInst.references s p ⦃ r => r = mkRefU32 (s.1.refCount p.bv) ⦄ := by
  simp [withSlots, lowHwBase]

@[local step] private theorem lowHw_retain {E : Type _} (eInst : Entry E) (s : LowHw × Slice E) (p : Std.U64) :
    (lowHwOps eInst).arch_abibackendpage_supplyFrameRefsInst.retain s p ⦃ (_, s') =>
      s' = ({ s.1 with refCount := fun q => if q = p.bv then s.1.refCount q + 1 else s.1.refCount q }, s.2) ⦄ := by
  simp [withSlots, lowHwBase]

@[local step] private theorem lowSupply_take_page (s : LowSupply) (input : arch_abi.page_supply.PageInput) :
    lowSupplyOps.take_page s input ⦃ (opt, s', input') =>
      opt = some (mkPhysU64 (s.nextFree &&& 0xF_FFFF#64)) ∧
      s' = { s with nextFree := s.nextFree + 1#64, allocs := s.allocs + 1 } ∧
      input' = input ⦄ := by
  simp [lowSupplyOps]

private theorem low_write_entry_e32 (entries : Slice Entry32) (hw : LowHw)
    (idx : Std.Usize) (incoming : Entry32) (hidx : idx.val < entries.length) :
    write_entry Entry32.Insts.Arch_x86_corePagingEntry (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      (hw, entries) idx incoming ⦃ (out, (hw', entries')) =>
      out = entries.val[idx.val]! ∧
      entries' = entries.set idx incoming ∧
      hw' = hw ⦄ :=
  write_entry_e32_spec (lowHwBase Entry32.Insts.Arch_x86_corePagingEntry) (fun _ _ _ => rfl)
    entries hw idx incoming hidx

private theorem low_write_entry_e64 (entries : Slice Entry64) (hw : LowHw)
    (idx : Std.Usize) (incoming : Entry64) (hidx : idx.val < entries.length) :
    write_entry Entry64.Insts.Arch_x86_corePagingEntry (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      (hw, entries) idx incoming ⦃ (out, (hw', entries')) =>
      out = entries.val[idx.val]! ∧
      entries' = entries.set idx incoming ∧
      hw' = hw ⦄ :=
  write_entry_e64_spec (lowHwBase Entry64.Insts.Arch_x86_corePagingEntry) (fun _ _ _ => rfl)
    entries hw idx incoming hidx

private theorem low_release_page {E : Type _} (eInst : Entry E)
    (entries : Slice E) (s : LowSupply) (hw : LowHw) (p : Std.U64) :
    release_page_low eInst lowSupplyOps (lowHwOps eInst) s (hw, entries) p ⦃ (_, (hw', entries')) =>
      entries' = entries ∧ hw' = lowHwRelease hw p.bv ⦄ := by
  have h := release_page_low_none_spec eInst lowSupplyOps (lowHwOps eInst) s (hw, entries)
    (lowHwRelease hw p.bv, entries) p (withSlots_release _ _ _ entries _ rfl)
  exact WP.spec_mono h (fun r ⟨_, h3⟩ => by rcases r with ⟨_, hw', e'⟩; cases h3; exact ⟨rfl, rfl⟩)

private theorem low_replace_mapping_e32 (entries : Slice Entry32) (s : LowSupply) (hw : LowHw)
    (idx : Std.Usize) (incoming : Entry32) (hidx : idx.val < entries.length) :
    replace_mapping_low Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      s (hw, entries) idx incoming ⦃ (_, (hw', entries')) =>
      entries' = entries.set idx incoming ∧ hw'.tlbCoherent = hw.tlbCoherent ⦄ := by
  unfold replace_mapping_low
  step with low_write_entry_e32 entries hw idx incoming hidx as ⟨out, wst, _, he1, hhw1⟩
  rcases wst with ⟨hw1, entries1⟩
  dsimp only at he1 hhw1
  subst he1; subst hhw1
  step as ⟨b, _⟩
  cases b with
  | true =>
    simp only [↓reduceIte]
    step as ⟨p, _⟩
    step with low_release_page Entry32.Insts.Arch_x86_corePagingEntry (entries.set idx incoming) s hw1 p as ⟨s2, rst, hr1, hr2⟩
    rcases rst with ⟨hw2, e2⟩
    exact ⟨hr1, by rw [hr2]; rfl⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨rfl, rfl⟩

private theorem low_replace_mapping_e64 (entries : Slice Entry64) (s : LowSupply) (hw : LowHw)
    (idx : Std.Usize) (incoming : Entry64) (hidx : idx.val < entries.length) :
    replace_mapping_low Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      s (hw, entries) idx incoming ⦃ (_, (hw', entries')) =>
      entries' = entries.set idx incoming ∧ hw'.tlbCoherent = hw.tlbCoherent ⦄ := by
  unfold replace_mapping_low
  step with low_write_entry_e64 entries hw idx incoming hidx as ⟨out, wst, _, he1, hhw1⟩
  rcases wst with ⟨hw1, entries1⟩
  dsimp only at he1 hhw1
  subst he1; subst hhw1
  step as ⟨b, _⟩
  cases b with
  | true =>
    simp only [↓reduceIte]
    step as ⟨p, _⟩
    step with low_release_page Entry64.Insts.Arch_x86_corePagingEntry (entries.set idx incoming) s hw1 p as ⟨s2, rst, hr1, hr2⟩
    rcases rst with ⟨hw2, e2⟩
    exact ⟨hr1, by rw [hr2]; rfl⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨rfl, rfl⟩

private theorem read_le_u32_total (s : Slice Std.U8) (hs : s.length = 4) :
    read_le_u32 s 0#usize ⦃ _ => True ⦄ := by
  unfold read_le_u32
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 4 := hs
  step*

private theorem write_le_u32_total (s : Slice Std.U8) (v : Std.U32) (hs : s.length = 4) :
    write_le_u32 s 0#usize v ⦃ s' => s'.length = 4 ⦄ := by
  unfold write_le_u32
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 4 := hs
  step*
  · scalar_tac
  · simp [Slice.set, Slice.setAtNat, *]

private theorem read_le_u64_total (s : Slice Std.U8) (hs : s.length = 8) :
    read_le_u64 s 0#usize ⦃ _ => True ⦄ := by
  unfold read_le_u64
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 8 := hs
  step*

private theorem write_le_u64_total (s : Slice Std.U8) (v : Std.U64) (hs : s.length = 8) :
    write_le_u64 s 0#usize v ⦃ s' => s'.length = 8 ⦄ := by
  unfold write_le_u64
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 8 := hs
  step*
  all_goals scalar_tac

/-- Fork's retain pass over the copied child table terminates (it only bumps
    reference counts; the child entries are read, never written). -/
private theorem low_share_loop1_e32 (entries : Slice Entry32) (hw : LowHw)
    (child_base n : Std.Usize) (hbound : child_base.val + n.val ≤ entries.length) :
    share_and_copy_from_phys_low_loop1 Entry32.Insts.Arch_x86_corePagingEntry
      (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry) (hw, entries) child_base n 0#usize ⦃ s' => s'.2 = entries ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (LowHw × Slice Entry32) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : (LowHw × Slice Entry32) × Std.Usize) => st.2 = entries ∧ i.val ≤ n.val)
  · intro ⟨⟨h_cur, e_cur⟩, i⟩ ⟨he, hile⟩
    dsimp only at he
    subst he
    unfold share_and_copy_from_phys_low_loop1.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      step as ⟨idx, hidx⟩
      step with store_load_spec as ⟨e, _⟩
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨pg, _⟩
        step with lowHw_retain Entry32.Insts.Arch_x86_corePagingEntry (h_cur, e_cur) pg as ⟨rr, hrr⟩
        rcases rr with ⟨_, hw2⟩
        dsimp only at hrr
        subst hrr
        step as ⟨i2, hi2⟩
        refine ⟨by omega, by omega⟩
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨i2, hi2⟩
        refine ⟨by omega, by omega⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
  · exact ⟨rfl, by simp⟩

/-- Fork's retain pass over the copied child table terminates (it only bumps
    reference counts; the child entries are read, never written). -/
private theorem low_share_loop1_e64 (entries : Slice Entry64) (hw : LowHw)
    (child_base n : Std.Usize) (hbound : child_base.val + n.val ≤ entries.length) :
    share_and_copy_from_phys_low_loop1 Entry64.Insts.Arch_x86_corePagingEntry
      (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry) (hw, entries) child_base n 0#usize ⦃ s' => s'.2 = entries ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (LowHw × Slice Entry64) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : (LowHw × Slice Entry64) × Std.Usize) => st.2 = entries ∧ i.val ≤ n.val)
  · intro ⟨⟨h_cur, e_cur⟩, i⟩ ⟨he, hile⟩
    dsimp only at he
    subst he
    unfold share_and_copy_from_phys_low_loop1.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      step as ⟨idx, hidx⟩
      step with store_load_spec as ⟨e, _⟩
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨pg, _⟩
        step with lowHw_retain Entry64.Insts.Arch_x86_corePagingEntry (h_cur, e_cur) pg as ⟨rr, hrr⟩
        rcases rr with ⟨_, hw2⟩
        dsimp only at hrr
        subst hrr
        step as ⟨i2, hi2⟩
        refine ⟨by omega, by omega⟩
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨i2, hi2⟩
        refine ⟨by omega, by omega⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
  · exact ⟨rfl, by simp⟩

private theorem low_share_and_copy_e32
    (entries : Slice Entry32) (hw : LowHw)
    (old_phys : Std.U64) (child_base : Std.Usize)
    (hbound : child_base.val + 1024 ≤ entries.length) :
    share_and_copy_from_phys_low Entry32.Insts.Arch_x86_corePagingEntry
      (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry) (hw, entries) old_phys child_base ⦃ (_, entries') =>
      entries'.length = entries.length ∧
      (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + 1024) →
        entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low
  step as ⟨n, hn⟩; subst hn
  unfold arch_abi.PAGE_SIZE
  step as ⟨sz, hsz⟩
  have hsz_eq : sz = 4#usize := by scalar_tac
  subst hsz_eq
  rw [lowHw_temp_swap_in, Std.bind_ok]
  dsimp only
  have hloop : ∀ h0 : LowHw,
      share_and_copy_from_phys_low_loop0 Entry32.Insts.Arch_x86_corePagingEntry
        (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry) (h0, entries) child_base 1024#usize 4#usize 0#usize ⦃ (_, entries') =>
        entries'.length = entries.length ∧
        (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + 1024) →
          entries'.val[k]! = entries.val[k]!) ⦄ := by
    intro h0
    unfold share_and_copy_from_phys_low_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : (LowHw × Slice Entry32) × Std.Usize) => 1024 - i.val)
      (inv := fun (((_, e), i) : (LowHw × Slice Entry32) × Std.Usize) =>
        i.val ≤ 1024 ∧ e.length = entries.length ∧
        (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + 1024) →
          e.val[k]! = entries.val[k]!))
    · intro ⟨⟨h_cur, e_cur⟩, i⟩ ⟨hile, helen, hpres⟩
      unfold share_and_copy_from_phys_low_loop0.body
      dsimp only
      by_cases hilt : i < 1024#usize
      · simp only [hilt, ↓reduceIte]
        have hi_lt : i.val < 1024 := hilt
        rw [lowHw_mapped_buffer, Std.bind_ok]
        dsimp only
        step as ⟨off, hoff⟩
        step as ⟨off_end, hoff_end⟩
        step as ⟨sl, _, hsl_len'⟩
        have hsl_len : sl.length = 4 := by omega
        have hfrom : Entry32.Insts.Arch_x86_corePagingEntry.from_ne_bytes sl ⦃ _ => True ⦄ := by
          dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
          unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae Entry32.Insts.Arch_x86_corePagingEntry.from_raw
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, lift]
          step with read_le_u32_total sl hsl_len as ⟨_⟩
        step with hfrom as ⟨e_raw⟩
        step as ⟨bown, _⟩
        cases bown with
        | true =>
          simp only [↓reduceIte]
          step as ⟨e2, _⟩
          step as ⟨sb1, _, hsl1_len', _⟩
          rcases sb1 with ⟨sl1, back1⟩
          dsimp only at hsl1_len'
          have hsl1_len : sl1.length = 4 := by omega
          have hwrite : Entry32.Insts.Arch_x86_corePagingEntry.write_ne_bytes e2 sl1 ⦃ s' => s'.length = 4 ⦄ := by
            dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
            unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae Entry32.Insts.Arch_x86_corePagingEntry.raw
            simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, lift]
            exact write_le_u32_total sl1 _ hsl1_len
          step with hwrite as ⟨sl2, _⟩
          step as ⟨idx_dst, hidx_dst⟩
          have hdst_lt : idx_dst.val < e_cur.length := by omega
          step with store_swap_spec as ⟨_, nst, _, _, he_next⟩
          rcases nst with ⟨h_next, e_next⟩
          dsimp only at he_next
          step as ⟨i_next, hi_next⟩
          have hset : e_next.val = e_cur.val.set idx_dst.val e2 := by
            simp [he_next, Slice.set, Slice.setAtNat]
          refine ⟨by omega, by simpa [he_next], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx_dst.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨idx_dst, hidx_dst⟩
          have hdst_lt : idx_dst.val < e_cur.length := by omega
          step with store_swap_spec as ⟨_, nst, _, _, he_next⟩
          rcases nst with ⟨h_next, e_next⟩
          dsimp only at he_next
          step as ⟨i_next, hi_next⟩
          have hset : e_next.val = e_cur.val.set idx_dst.val e_raw := by
            simp [he_next, Slice.set, Slice.setAtNat]
          refine ⟨by omega, by simpa [he_next], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx_dst.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
        simp only [WP.spec_ok]
        exact ⟨helen, hpres⟩
    · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl⟩
  step with hloop _ as ⟨st2, hlen', hpres'⟩
  rcases st2 with ⟨h2, e2⟩
  dsimp only at hlen' hpres'
  rw [lowHw_temp_swap_in, Std.bind_ok]
  dsimp only
  step with low_share_loop1_e32 e2 _ child_base 1024#usize (by scalar_tac) as ⟨st3, hst3⟩
  rcases st3 with ⟨h3, e3⟩
  try dsimp only at hst3
  subst hst3
  exact ⟨hlen', hpres'⟩

private theorem low_share_and_copy_e64
    (entries : Slice Entry64) (hw : LowHw)
    (old_phys : Std.U64) (child_base : Std.Usize)
    (hbound : child_base.val + 512 ≤ entries.length) :
    share_and_copy_from_phys_low Entry64.Insts.Arch_x86_corePagingEntry
      (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry) (hw, entries) old_phys child_base ⦃ (_, entries') =>
      entries'.length = entries.length ∧
      (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + 512) →
        entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low
  step as ⟨n, hn⟩; subst hn
  unfold arch_abi.PAGE_SIZE
  step as ⟨sz, hsz⟩
  have hsz_eq : sz = 8#usize := by scalar_tac
  subst hsz_eq
  rw [lowHw_temp_swap_in, Std.bind_ok]
  dsimp only
  have hloop : ∀ h0 : LowHw,
      share_and_copy_from_phys_low_loop0 Entry64.Insts.Arch_x86_corePagingEntry
        (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry) (h0, entries) child_base 512#usize 8#usize 0#usize ⦃ (_, entries') =>
        entries'.length = entries.length ∧
        (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + 512) →
          entries'.val[k]! = entries.val[k]!) ⦄ := by
    intro h0
    unfold share_and_copy_from_phys_low_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : (LowHw × Slice Entry64) × Std.Usize) => 512 - i.val)
      (inv := fun (((_, e), i) : (LowHw × Slice Entry64) × Std.Usize) =>
        i.val ≤ 512 ∧ e.length = entries.length ∧
        (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + 512) →
          e.val[k]! = entries.val[k]!))
    · intro ⟨⟨h_cur, e_cur⟩, i⟩ ⟨hile, helen, hpres⟩
      unfold share_and_copy_from_phys_low_loop0.body
      dsimp only
      by_cases hilt : i < 512#usize
      · simp only [hilt, ↓reduceIte]
        have hi_lt : i.val < 512 := hilt
        rw [lowHw_mapped_buffer, Std.bind_ok]
        dsimp only
        step as ⟨off, hoff⟩
        step as ⟨off_end, hoff_end⟩
        step as ⟨sl, _, hsl_len'⟩
        have hsl_len : sl.length = 8 := by omega
        have hfrom : Entry64.Insts.Arch_x86_corePagingEntry.from_ne_bytes sl ⦃ _ => True ⦄ := by
          dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
          unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.from_raw
          simp only [↓reduceIte, Std.bind_ok]
          step with read_le_u64_total sl hsl_len as ⟨_⟩
        step with hfrom as ⟨e_raw⟩
        step as ⟨bown, _⟩
        cases bown with
        | true =>
          simp only [↓reduceIte]
          step as ⟨e2, _⟩
          step as ⟨sb1, _, hsl1_len', _⟩
          rcases sb1 with ⟨sl1, back1⟩
          dsimp only at hsl1_len'
          have hsl1_len : sl1.length = 8 := by omega
          have hwrite : Entry64.Insts.Arch_x86_corePagingEntry.write_ne_bytes e2 sl1 ⦃ s' => s'.length = 8 ⦄ := by
            dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
            unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.raw
            simp only [↓reduceIte, Std.bind_ok]
            exact write_le_u64_total sl1 e2 hsl1_len
          step with hwrite as ⟨sl2, _⟩
          step as ⟨idx_dst, hidx_dst⟩
          have hdst_lt : idx_dst.val < e_cur.length := by omega
          step with store_swap_spec as ⟨_, nst, _, _, he_next⟩
          rcases nst with ⟨h_next, e_next⟩
          dsimp only at he_next
          step as ⟨i_next, hi_next⟩
          have hset : e_next.val = e_cur.val.set idx_dst.val e2 := by
            simp [he_next, Slice.set, Slice.setAtNat]
          refine ⟨by omega, by simpa [he_next], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx_dst.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨idx_dst, hidx_dst⟩
          have hdst_lt : idx_dst.val < e_cur.length := by omega
          step with store_swap_spec as ⟨_, nst, _, _, he_next⟩
          rcases nst with ⟨h_next, e_next⟩
          dsimp only at he_next
          step as ⟨i_next, hi_next⟩
          have hset : e_next.val = e_cur.val.set idx_dst.val e_raw := by
            simp [he_next, Slice.set, Slice.setAtNat]
          refine ⟨by omega, by simpa [he_next], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx_dst.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
        simp only [WP.spec_ok]
        exact ⟨helen, hpres⟩
    · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl⟩
  step with hloop _ as ⟨st2, hlen', hpres'⟩
  rcases st2 with ⟨h2, e2⟩
  dsimp only at hlen' hpres'
  rw [lowHw_temp_swap_in, Std.bind_ok]
  dsimp only
  step with low_share_loop1_e64 e2 _ child_base 512#usize (by scalar_tac) as ⟨st3, hst3⟩
  rcases st3 with ⟨h3, e3⟩
  try dsimp only at hst3
  subst hst3
  exact ⟨hlen', hpres'⟩

private theorem low_free_leaf_table_e32
    (entries : Slice Entry32) (s : LowSupply) (hw : LowHw)
    (child_base epp : Std.Usize) (hbound : child_base.val + epp.val ≤ entries.length) :
    free_leaf_table Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps
      (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry) s (hw, entries) child_base epp ⦃ (_, (_, entries')) =>
      entries'.length = entries.length ∧
      (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + epp.val) →
        entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold free_leaf_table free_leaf_table_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, j) : LowSupply × (LowHw × Slice Entry32) × Std.Usize) => epp.val - j.val)
    (inv := fun ((_, (_, e), j) : LowSupply × (LowHw × Slice Entry32) × Std.Usize) =>
      j.val ≤ epp.val ∧ e.length = entries.length ∧
      (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + epp.val) →
        e.val[k]! = entries.val[k]!))
  · intro ⟨s_cur, ⟨h_cur, e_cur⟩, j⟩ ⟨hjle, helen, hpres⟩
    unfold free_leaf_table_loop.body
    dsimp only
    by_cases hjlt : j < epp
    · simp only [hjlt, ↓reduceIte]
      have hj_lt : j.val < epp.val := hjlt
      step as ⟨idx, hidx⟩
      have hidx_lt : idx.val < e_cur.length := by omega
      step with store_load_spec as ⟨e, _⟩
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨z0, _⟩
        step with low_write_entry_e32 e_cur h_cur idx z0 hidx_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        subst he1; subst hhw1
        have hset : (e_cur.set idx z0).val = e_cur.val.set idx.val z0 := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨b1, _⟩
        cases b1 with
        | true =>
          simp only [↓reduceIte]
          step as ⟨p, _⟩
          step with low_release_page Entry32.Insts.Arch_x86_corePagingEntry (e_cur.set idx z0) s_cur hw1 p as ⟨s2, rst, hr1, hr2⟩
          rcases rst with ⟨hw2, e2⟩
          try dsimp only at hr1 hr2
          subst hr1; subst hr2
          step as ⟨j1, hj1⟩
          refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨j1, hj1⟩
          refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨b1, _⟩
        cases b1 with
        | true =>
          simp only [↓reduceIte]
          step as ⟨z0, _⟩
          step with low_write_entry_e32 e_cur h_cur idx z0 hidx_lt as ⟨w, _, he1, hhw1⟩
          rcases w with ⟨_, hw1, e1⟩
          subst he1; subst hhw1
          have hset : (e_cur.set idx z0).val = e_cur.val.set idx.val z0 := by
            simp [Slice.set, Slice.setAtNat]
          step as ⟨b2, _⟩
          cases b2 with
          | true =>
            simp only [↓reduceIte]
            step as ⟨p, _⟩
            step with low_release_page Entry32.Insts.Arch_x86_corePagingEntry (e_cur.set idx z0) s_cur hw1 p as ⟨s2, rst, hr1, hr2⟩
            rcases rst with ⟨hw2, e2⟩
            try dsimp only at hr1 hr2
            subst hr1; subst hr2
            step as ⟨j1, hj1⟩
            refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
            intro k hk hnot
            have hne : k ≠ idx.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
                ← List.getElem!_eq_getElem?_getD]
            exact hpres k hk hnot
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
            step as ⟨j1, hj1⟩
            refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
            intro k hk hnot
            have hne : k ≠ idx.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
                ← List.getElem!_eq_getElem?_getD]
            exact hpres k hk hnot
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨j1, hj1⟩
          exact ⟨by omega, helen, hpres, by omega⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hjlt)]
      simp only [WP.spec_ok]
      exact ⟨helen, hpres⟩
  · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl⟩

private theorem low_free_leaf_table_e64
    (entries : Slice Entry64) (s : LowSupply) (hw : LowHw)
    (child_base epp : Std.Usize) (hbound : child_base.val + epp.val ≤ entries.length) :
    free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps
      (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry) s (hw, entries) child_base epp ⦃ (_, (_, entries')) =>
      entries'.length = entries.length ∧
      (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + epp.val) →
        entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold free_leaf_table free_leaf_table_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, j) : LowSupply × (LowHw × Slice Entry64) × Std.Usize) => epp.val - j.val)
    (inv := fun ((_, (_, e), j) : LowSupply × (LowHw × Slice Entry64) × Std.Usize) =>
      j.val ≤ epp.val ∧ e.length = entries.length ∧
      (∀ k, k < entries.length → ¬(child_base.val ≤ k ∧ k < child_base.val + epp.val) →
        e.val[k]! = entries.val[k]!))
  · intro ⟨s_cur, ⟨h_cur, e_cur⟩, j⟩ ⟨hjle, helen, hpres⟩
    unfold free_leaf_table_loop.body
    dsimp only
    by_cases hjlt : j < epp
    · simp only [hjlt, ↓reduceIte]
      have hj_lt : j.val < epp.val := hjlt
      step as ⟨idx, hidx⟩
      have hidx_lt : idx.val < e_cur.length := by omega
      step with store_load_spec as ⟨e, _⟩
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨z0, _⟩
        step with low_write_entry_e64 e_cur h_cur idx z0 hidx_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        subst he1; subst hhw1
        have hset : (e_cur.set idx z0).val = e_cur.val.set idx.val z0 := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨b1, _⟩
        cases b1 with
        | true =>
          simp only [↓reduceIte]
          step as ⟨p, _⟩
          step with low_release_page Entry64.Insts.Arch_x86_corePagingEntry (e_cur.set idx z0) s_cur hw1 p as ⟨s2, rst, hr1, hr2⟩
          rcases rst with ⟨hw2, e2⟩
          try dsimp only at hr1 hr2
          subst hr1; subst hr2
          step as ⟨j1, hj1⟩
          refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨j1, hj1⟩
          refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
          intro k hk hnot
          have hne : k ≠ idx.val := by omega
          rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hpres k hk hnot
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨b1, _⟩
        cases b1 with
        | true =>
          simp only [↓reduceIte]
          step as ⟨z0, _⟩
          step with low_write_entry_e64 e_cur h_cur idx z0 hidx_lt as ⟨w, _, he1, hhw1⟩
          rcases w with ⟨_, hw1, e1⟩
          subst he1; subst hhw1
          have hset : (e_cur.set idx z0).val = e_cur.val.set idx.val z0 := by
            simp [Slice.set, Slice.setAtNat]
          step as ⟨b2, _⟩
          cases b2 with
          | true =>
            simp only [↓reduceIte]
            step as ⟨p, _⟩
            step with low_release_page Entry64.Insts.Arch_x86_corePagingEntry (e_cur.set idx z0) s_cur hw1 p as ⟨s2, rst, hr1, hr2⟩
            rcases rst with ⟨hw2, e2⟩
            try dsimp only at hr1 hr2
            subst hr1; subst hr2
            step as ⟨j1, hj1⟩
            refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
            intro k hk hnot
            have hne : k ≠ idx.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
                ← List.getElem!_eq_getElem?_getD]
            exact hpres k hk hnot
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
            step as ⟨j1, hj1⟩
            refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], ?_, by omega⟩
            intro k hk hnot
            have hne : k ≠ idx.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
                ← List.getElem!_eq_getElem?_getD]
            exact hpres k hk hnot
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨j1, hj1⟩
          exact ⟨by omega, helen, hpres, by omega⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hjlt)]
      simp only [WP.spec_ok]
      exact ⟨helen, hpres⟩
  · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl⟩

-- ============================================================================
-- 4. COW Entry Proofs (`cow_entry_e32_core` / `cow_entry_e64_core`)
-- ============================================================================

private theorem entry32_with_hw_writable_bit (e : Entry32) :
    Entry32.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x2#32) = 0x2#32 ⦄ := by
  have h := entry32_inst_with_hw_writable_spec e
  exact WP.spec_mono h (fun _ h' => h'.1)

private theorem entry64_with_hw_writable_bit (e : Entry64) :
    Entry64.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x2#64) = 0x2#64 ⦄ := by
  have h := entry64_inst_with_hw_writable_spec e
  exact WP.spec_mono h (fun _ h' => h'.1)

/-- The copy goes through the temp window only: slots and release tallies stay. -/
private theorem low_copy_phys_page {E : Type _} (eInst : Entry E) (es : Slice E) (hw : LowHw) (src dst : Std.U64) :
    copy_phys_page_low eInst (lowHwOps eInst) (hw, es) src dst ⦃ st =>
      st.2 = es ∧ ∀ f, st.1.releases f = hw.releases f ⦄ := by
  unfold copy_phys_page_low
  generalize Array.repeat 4096#usize 0#u8 = z0
  rw [lowHw_temp_swap_in, Std.bind_ok]
  simp only [lift, Array.to_slice_mut, Array.to_slice, Std.bind_ok]
  step as ⟨s2, _⟩
  rw [lowHw_temp_swap_in, Std.bind_ok]
  step as ⟨s5, _⟩
  rw [lowHw_temp_swap_in, Std.bind_ok]
  simp [WP.spec_ok, lowHwWriteRam]

private theorem low_cow_leaf_e32 (entries : Slice Entry32) (supply : LowSupply)
    (input : arch_abi.page_supply.PageInput) (hw : LowHw) (idx : Std.Usize)
    (hidx : idx.val < entries.length) :
    cow_leaf Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      supply input (hw, entries) idx ⦃ (_, _, (_, entries')) =>
      entries'.length = entries.length ∧
      (entries'.val[idx.val]!.bv &&& 0x2#32) = 0x2#32 ∧
      (∀ k, k < entries.length → k ≠ idx.val → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have h := cow_leaf_e32_spec lowSupplyOps (lowHwBase Entry32.Insts.Arch_x86_corePagingEntry)
    (fun h p => min (h.refCount p) 4294967295)
    (fun s => s.allocs)
    (fun h => h.releases)
    (fun _ _ _ => rfl)
    (fun es h s d => low_copy_phys_page Entry32.Insts.Arch_x86_corePagingEntry es h s d)
    (fun h p => by simp [lowHwBase, mkRefU32])
    (fun s inp => by
      simp only [lowSupplyOps, WP.spec_ok]
      refine ⟨mkPhysU64 (s.nextFree &&& 0xF_FFFF#64), rfl, ?_, rfl⟩
      change (s.nextFree &&& 0xF_FFFF#64) < 0x10_0000#64
      bv_decide)
    (fun h p => ⟨_, rfl, fun _ => rfl⟩)
    entries supply input hw idx hidx
  exact WP.spec_mono h (fun _ hr => ⟨hr.1, hr.2.2.1, hr.2.1⟩)

private theorem low_cow_leaf_e64 (entries : Slice Entry64) (supply : LowSupply)
    (input : arch_abi.page_supply.PageInput) (hw : LowHw) (idx : Std.Usize)
    (hidx : idx.val < entries.length) :
    cow_leaf Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      supply input (hw, entries) idx ⦃ (_, _, (_, entries')) =>
      entries'.length = entries.length ∧
      (entries'.val[idx.val]!.bv &&& 0x2#64) = 0x2#64 ∧
      (∀ k, k < entries.length → k ≠ idx.val → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have h := cow_leaf_e64_spec lowSupplyOps (lowHwBase Entry64.Insts.Arch_x86_corePagingEntry)
    (fun h p => min (h.refCount p) 4294967295)
    (fun s => s.allocs)
    (fun h => h.releases)
    (fun _ _ _ => rfl)
    (fun es h s d => low_copy_phys_page Entry64.Insts.Arch_x86_corePagingEntry es h s d)
    (fun h p => by simp [lowHwBase, mkRefU32])
    (fun s inp => by
      simp only [lowSupplyOps, WP.spec_ok]
      refine ⟨mkPhysU64 (s.nextFree &&& 0xF_FFFF#64), rfl, ?_, rfl⟩
      change (s.nextFree &&& 0xF_FFFF#64) < 0x100_0000_0000#64
      bv_decide)
    (fun h p => ⟨_, rfl, fun _ => rfl⟩)
    entries supply input hw idx hidx
  exact WP.spec_mono h (fun _ hr => ⟨hr.1, hr.2.2.1, hr.2.1⟩)

/-- `cow_entry_core` (32-bit) makes `entries[idx]` hardware writable, preserves every
    directory/kernel slot (`k ≥ 0xC0000`, `k ≠ idx`), and leaves `tlbCoherent = true`. -/
theorem cow_entry_e32_core_spec (cpu : CpuPaging) (entries : Slice Entry32)
    (supply : LowSupply) (input : arch_abi.page_supply.PageInput)
    (hw : LowHw) (idx : Std.Usize)
    (hidx : idx.val < 0xC0300) (hlen : 0xC0300 ≤ entries.length) :
    cow_entry_core Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      cpu supply input (hw, entries) idx ⦃ (_, _, _, (hw', entries')) =>
      entries'.length = entries.length ∧
      (entries'.val[idx.val]!.bv &&& 0x2#32) = 0x2#32 ∧
      (∀ k, 0xC0000 ≤ k → k ≠ idx.val → k < entries.length → entries'.val[k]! = entries.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  have hmax := usize_max_ge_2m
  have hidx_lt : idx.val < entries.length := by omega
  unfold cow_entry_core
  by_cases hleaf : idx < PAGE_TABLE_BASE_IDX
  · simp only [hleaf, ↓reduceIte]
    step with low_cow_leaf_e32 entries supply input hw idx hidx_lt as ⟨s1, in1, st1, hlen', hrw', hne'⟩
    rcases st1 with ⟨hw1, e1⟩
    try dsimp only at hlen' hrw' hne'
    step as ⟨hw2, hhw2⟩; subst hhw2
    exact ⟨hlen', hrw', fun k _ hne hkl => hne' k hkl hne, rfl⟩
  · simp only [hleaf, ↓reduceIte]
    have hge_base : 0xC0000 ≤ idx.val := by
      have : ¬ (idx.val < 0xC0000) := by
        intro h; exact hleaf (by unfold PAGE_TABLE_BASE_IDX; scalar_tac)
      omega
    step as ⟨cur, _⟩
    step as ⟨old_phys, _⟩
    step as ⟨rc, hrc_eq⟩; subst hrc_eq
    by_cases hrc : mkRefU32 (hw.refCount old_phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      step as ⟨bfor, _⟩
      cases bfor with
      | true =>
        simp only [↓reduceIte]
        unfold PAGE_TABLE_BASE_IDX
        step as ⟨i1, hi1⟩
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (idx.val - 0xC0000) * 1024 := by scalar_tac
        step as ⟨i3, _⟩
        step as ⟨i4, _⟩
        step as ⟨ub, _⟩
        step as ⟨opt, s1, in1, hopt, hs1, hin1⟩
        subst hopt
        simp only [core.option.Option.expect, ofOption, Std.bind_ok]
        step as ⟨i5, hi5⟩
        step as ⟨i6, hi6⟩
        step as ⟨i7, hi7⟩
        step as ⟨i8, hi8⟩
        step as ⟨i9, _, hi9_bv⟩
        step as ⟨i10, _, hi10_bv⟩
        step as ⟨new_e, hnew_e⟩
        have hnew_rw : (new_e.bv &&& 0x2#32) = 0x2#32 := by
          simp only [hnew_e, hi10_bv, hi9_bv, hi8]; bv_decide
        step with low_write_entry_e32 entries hw idx new_e hidx_lt as ⟨_, wst, _, he1, hhw1⟩
        rcases wst with ⟨hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        have he1_len : (entries.set idx new_e).length = entries.length := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨hw2, hhw2⟩; subst hhw2
        step with low_share_and_copy_e32 (entries.set idx new_e) { hw1 with tlbCoherent := true }
          old_phys cb (by omega) as ⟨st3, hsc_len, hsc_pres⟩
        rcases st3 with ⟨hw3, e2⟩
        try dsimp only at hsc_len hsc_pres
        step as ⟨bowns, _⟩
        cases bowns with
        | true =>
          simp only [↓reduceIte]
          step with low_release_page Entry32.Insts.Arch_x86_corePagingEntry e2 s1 hw3 old_phys as ⟨s3, rst, hrel1, hrel2⟩
          rcases rst with ⟨hw4, e3⟩
          try dsimp only at hrel1 hrel2
          subst hrel1; subst hrel2
          step as ⟨st5, cpu1, hfl1, hfl2⟩
          subst hfl1
          dsimp only
          refine ⟨by omega, ?_, ?_, rfl⟩
          · rw [hsc_pres idx.val (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_self hidx_lt, hnew_rw]
          · intro k hk hne hkl
            rw [hsc_pres k (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_ne hne.symm]
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨st5, cpu1, hfl1, hfl2⟩
          subst hfl1
          dsimp only
          refine ⟨by omega, ?_, ?_, rfl⟩
          · rw [hsc_pres idx.val (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_self hidx_lt, hnew_rw]
          · intro k hk hne hkl
            rw [hsc_pres k (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_ne hne.symm]
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step with entry32_with_hw_writable_bit cur as ⟨e_rw, he_rw⟩
        step with low_write_entry_e32 entries hw idx e_rw hidx_lt as ⟨_, wst, _, he1, hhw1⟩
        rcases wst with ⟨hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        step as ⟨hw2, hhw2⟩; subst hhw2
        refine ⟨by simp [Slice.set, Slice.setAtNat], ?_, ?_, rfl⟩
        · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self hidx_lt, he_rw]
        · intro k _ hne _
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne hne.symm]
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step as ⟨i1, hi1⟩
      step as ⟨epp, hepp⟩; subst hepp
      step as ⟨cb, hcb⟩
      have hcb_val : cb.val = (idx.val - 0xC0000) * 1024 := by scalar_tac
      step as ⟨i3, _⟩
      step as ⟨i4, _⟩
      step as ⟨ub, _⟩
      step as ⟨opt, s1, in1, hopt, hs1, hin1⟩
      subst hopt
      simp only [core.option.Option.expect, ofOption, Std.bind_ok]
      step as ⟨i5, hi5⟩
      step as ⟨i6, hi6⟩
      step as ⟨i7, hi7⟩
      step as ⟨i8, hi8⟩
      step as ⟨i9, _, hi9_bv⟩
      step as ⟨i10, _, hi10_bv⟩
      step as ⟨new_e, hnew_e⟩
      have hnew_rw : (new_e.bv &&& 0x2#32) = 0x2#32 := by
        simp only [hnew_e, hi10_bv, hi9_bv, hi8]; bv_decide
      step with low_write_entry_e32 entries hw idx new_e hidx_lt as ⟨_, wst, _, he1, hhw1⟩
      rcases wst with ⟨hw1, e1⟩
      try dsimp only at he1 hhw1
      subst he1; subst hhw1
      have he1_len : (entries.set idx new_e).length = entries.length := by
        simp [Slice.set, Slice.setAtNat]
      step as ⟨hw2, hhw2⟩; subst hhw2
      step with low_share_and_copy_e32 (entries.set idx new_e) { hw1 with tlbCoherent := true }
        old_phys cb (by omega) as ⟨st3, hsc_len, hsc_pres⟩
      rcases st3 with ⟨hw3, e2⟩
      try dsimp only at hsc_len hsc_pres
      step as ⟨bowns, _⟩
      cases bowns with
      | true =>
        simp only [↓reduceIte]
        step with low_release_page Entry32.Insts.Arch_x86_corePagingEntry e2 s1 hw3 old_phys as ⟨s3, rst, hrel1, hrel2⟩
        rcases rst with ⟨hw4, e3⟩
        try dsimp only at hrel1 hrel2
        subst hrel1; subst hrel2
        step as ⟨st5, cpu1, hfl1, hfl2⟩
        subst hfl1
        dsimp only
        refine ⟨by omega, ?_, ?_, rfl⟩
        · rw [hsc_pres idx.val (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self hidx_lt, hnew_rw]
        · intro k hk hne hkl
          rw [hsc_pres k (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne hne.symm]
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨st5, cpu1, hfl1, hfl2⟩
        subst hfl1
        dsimp only
        refine ⟨by omega, ?_, ?_, rfl⟩
        · rw [hsc_pres idx.val (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self hidx_lt, hnew_rw]
        · intro k hk hne hkl
          rw [hsc_pres k (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne hne.symm]

/-- `cow_entry_core` (64-bit) makes `entries[idx]` hardware writable, preserves every
    PDPT/kernel slot (`k ≥ 0xC0600`, `k ≠ idx`), and leaves `tlbCoherent = true`. -/
theorem cow_entry_e64_core_spec (cpu : CpuPaging) (entries : Slice Entry64)
    (supply : LowSupply) (input : arch_abi.page_supply.PageInput)
    (hw : LowHw) (idx : Std.Usize)
    (hidx : idx.val < 0xC0603) (hlen : 0xC0603 ≤ entries.length) :
    cow_entry_core Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      cpu supply input (hw, entries) idx ⦃ (_, _, _, (hw', entries')) =>
      entries'.length = entries.length ∧
      (entries'.val[idx.val]!.bv &&& 0x2#64) = 0x2#64 ∧
      (∀ k, 0xC0600 ≤ k → k ≠ idx.val → k < entries.length → entries'.val[k]! = entries.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  have hmax := usize_max_ge_2m
  have hidx_lt : idx.val < entries.length := by omega
  unfold cow_entry_core
  by_cases hleaf : idx < PAGE_TABLE_BASE_IDX
  · simp only [hleaf, ↓reduceIte]
    step with low_cow_leaf_e64 entries supply input hw idx hidx_lt as ⟨s1, in1, st1, hlen', hrw', hne'⟩
    rcases st1 with ⟨hw1, e1⟩
    try dsimp only at hlen' hrw' hne'
    step as ⟨hw2, hhw2⟩; subst hhw2
    exact ⟨hlen', hrw', fun k _ hne hkl => hne' k hkl hne, rfl⟩
  · simp only [hleaf, ↓reduceIte]
    have hge_base : 0xC0000 ≤ idx.val := by
      have : ¬ (idx.val < 0xC0000) := by
        intro h; exact hleaf (by unfold PAGE_TABLE_BASE_IDX; scalar_tac)
      omega
    step as ⟨cur, _⟩
    step as ⟨old_phys, _⟩
    step as ⟨rc, hrc_eq⟩; subst hrc_eq
    by_cases hrc : mkRefU32 (hw.refCount old_phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      step as ⟨bfor, _⟩
      cases bfor with
      | true =>
        simp only [↓reduceIte]
        unfold PAGE_TABLE_BASE_IDX
        step as ⟨i1, hi1⟩
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (idx.val - 0xC0000) * 512 := by scalar_tac
        step as ⟨i3, _⟩
        step as ⟨i4, _⟩
        step as ⟨ub, _⟩
        step as ⟨opt, s1, in1, hopt, hs1, hin1⟩
        subst hopt
        simp only [core.option.Option.expect, ofOption, Std.bind_ok]
        step as ⟨i5, hi5⟩
        step as ⟨i6, hi6⟩
        step as ⟨i7, hi7⟩
        step as ⟨i8, hi8⟩
        step as ⟨i9, _, hi9_bv⟩
        step as ⟨i10, _, hi10_bv⟩
        step as ⟨new_e, hnew_e⟩
        have hnew_rw : (new_e.bv &&& 0x2#64) = 0x2#64 := by
          subst hnew_e; simp only [hi10_bv, hi9_bv, hi8]; bv_decide
        step with low_write_entry_e64 entries hw idx new_e hidx_lt as ⟨_, wst, _, he1, hhw1⟩
        rcases wst with ⟨hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        have he1_len : (entries.set idx new_e).length = entries.length := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨hw2, hhw2⟩; subst hhw2
        step with low_share_and_copy_e64 (entries.set idx new_e) { hw1 with tlbCoherent := true }
          old_phys cb (by omega) as ⟨st3, hsc_len, hsc_pres⟩
        rcases st3 with ⟨hw3, e2⟩
        try dsimp only at hsc_len hsc_pres
        step as ⟨bowns, _⟩
        cases bowns with
        | true =>
          simp only [↓reduceIte]
          step with low_release_page Entry64.Insts.Arch_x86_corePagingEntry e2 s1 hw3 old_phys as ⟨s3, rst, hrel1, hrel2⟩
          rcases rst with ⟨hw4, e3⟩
          try dsimp only at hrel1 hrel2
          subst hrel1; subst hrel2
          step as ⟨st5, cpu1, hfl1, hfl2⟩
          subst hfl1
          dsimp only
          refine ⟨by omega, ?_, ?_, rfl⟩
          · rw [hsc_pres idx.val (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_self hidx_lt, hnew_rw]
          · intro k hk hne hkl
            rw [hsc_pres k (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_ne hne.symm]
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          step as ⟨st5, cpu1, hfl1, hfl2⟩
          subst hfl1
          dsimp only
          refine ⟨by omega, ?_, ?_, rfl⟩
          · rw [hsc_pres idx.val (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_self hidx_lt, hnew_rw]
          · intro k hk hne hkl
            rw [hsc_pres k (by omega) (by omega)]
            simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_ne hne.symm]
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step with entry64_with_hw_writable_bit cur as ⟨e_rw, he_rw⟩
        step with low_write_entry_e64 entries hw idx e_rw hidx_lt as ⟨_, wst, _, he1, hhw1⟩
        rcases wst with ⟨hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        step as ⟨hw2, hhw2⟩; subst hhw2
        refine ⟨by simp [Slice.set, Slice.setAtNat], ?_, ?_, rfl⟩
        · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self hidx_lt, he_rw]
        · intro k _ hne _
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne hne.symm]
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step as ⟨i1, hi1⟩
      step as ⟨epp, hepp⟩; subst hepp
      step as ⟨cb, hcb⟩
      have hcb_val : cb.val = (idx.val - 0xC0000) * 512 := by scalar_tac
      step as ⟨i3, _⟩
      step as ⟨i4, _⟩
      step as ⟨ub, _⟩
      step as ⟨opt, s1, in1, hopt, hs1, hin1⟩
      subst hopt
      simp only [core.option.Option.expect, ofOption, Std.bind_ok]
      step as ⟨i5, hi5⟩
      step as ⟨i6, hi6⟩
      step as ⟨i7, hi7⟩
      step as ⟨i8, hi8⟩
      step as ⟨i9, _, hi9_bv⟩
      step as ⟨i10, _, hi10_bv⟩
      step as ⟨new_e, hnew_e⟩
      have hnew_rw : (new_e.bv &&& 0x2#64) = 0x2#64 := by
        subst hnew_e; simp only [hi10_bv, hi9_bv, hi8]; bv_decide
      step with low_write_entry_e64 entries hw idx new_e hidx_lt as ⟨_, wst, _, he1, hhw1⟩
      rcases wst with ⟨hw1, e1⟩
      try dsimp only at he1 hhw1
      subst he1; subst hhw1
      have he1_len : (entries.set idx new_e).length = entries.length := by
        simp [Slice.set, Slice.setAtNat]
      step as ⟨hw2, hhw2⟩; subst hhw2
      step with low_share_and_copy_e64 (entries.set idx new_e) { hw1 with tlbCoherent := true }
        old_phys cb (by omega) as ⟨st3, hsc_len, hsc_pres⟩
      rcases st3 with ⟨hw3, e2⟩
      try dsimp only at hsc_len hsc_pres
      step as ⟨bowns, _⟩
      cases bowns with
      | true =>
        simp only [↓reduceIte]
        step with low_release_page Entry64.Insts.Arch_x86_corePagingEntry e2 s1 hw3 old_phys as ⟨s3, rst, hrel1, hrel2⟩
        rcases rst with ⟨hw4, e3⟩
        try dsimp only at hrel1 hrel2
        subst hrel1; subst hrel2
        step as ⟨st5, cpu1, hfl1, hfl2⟩
        subst hfl1
        dsimp only
        refine ⟨by omega, ?_, ?_, rfl⟩
        · rw [hsc_pres idx.val (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self hidx_lt, hnew_rw]
        · intro k hk hne hkl
          rw [hsc_pres k (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne hne.symm]
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨st5, cpu1, hfl1, hfl2⟩
        subst hfl1
        dsimp only
        refine ⟨by omega, ?_, ?_, rfl⟩
        · rw [hsc_pres idx.val (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self hidx_lt, hnew_rw]
        · intro k hk hne hkl
          rw [hsc_pres k (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne hne.symm]

-- ============================================================================
-- 5. Fork Proofs (`fork_e32_core` / `fork_e64_core`)
-- ============================================================================

private theorem fork_e32_loop_spec (entries : Slice Entry32)
    (dst : Slice Entry32) (hw : LowHw)
    (hlen_e : 0xC0300 ≤ entries.length) (hlen_d : 768 ≤ dst.length) :
    fork_core_loop0 Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      dst (hw, entries) 0xC0000#usize 768#usize 0#usize ⦃ (dst', (_, entries')) =>
      entries'.length = entries.length ∧
      dst'.length = dst.length ∧
      (∀ k, k < 768 → dst'.val[k]! = entries'.val[0xC0000 + k]!) ∧
      (∀ k, 0xC0300 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold fork_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : Slice Entry32 × (LowHw × Slice Entry32) × Std.Usize) => 768 - i.val)
    (inv := fun ((d, (_, e), i) : Slice Entry32 × (LowHw × Slice Entry32) × Std.Usize) =>
      i.val ≤ 768 ∧ e.length = entries.length ∧ d.length = dst.length ∧
      (∀ k, k < i.val → d.val[k]! = e.val[0xC0000 + k]!) ∧
      (∀ k, 0xC0300 ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨d_cur, ⟨h_cur, e_cur⟩, i⟩ ⟨hile, helen, hdlen, hdone, hkern⟩
    unfold fork_core_loop0.body
    dsimp only
    by_cases hlt : i < 768#usize
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < 768 := hilt_val (by scalar_tac)
      have hi_d : i < d_cur.len := by scalar_tac
      have hi_len : i.val < d_cur.val.length := by change i.val < d_cur.length; omega
      simp only [hi_d, ↓reduceIte]
      step as ⟨i2, hi2⟩
      have hi2_val : i2.val = 0xC0000 + i.val := by scalar_tac
      have hi2_lt : i2.val < e_cur.length := by omega
      step with store_load_spec as ⟨e0, he0⟩
      try dsimp only at he0
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨e2, _⟩
        step with low_write_entry_e32 e_cur h_cur i2 e2 hi2_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        dsimp only at he1 hhw1
        subst he1; subst hhw1
        step as ⟨p, _⟩
        step with lowHw_retain Entry32.Insts.Arch_x86_corePagingEntry _ p as ⟨rs, hrs⟩
        rcases rs with ⟨_, hw3⟩
        try dsimp only at hrs
        subst hrs
        try dsimp only
        step as ⟨d1, hd1⟩
        step as ⟨i3, hi3⟩
        have hset_e : (e_cur.set i2 e2).val = e_cur.val.set i2.val e2 := by
          simp [Slice.set, Slice.setAtNat]
        have hset_d : d1.val = d_cur.val.set i.val e2 := by
          simp [hd1, Slice.set, Slice.setAtNat]
        refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], by simpa [hd1], ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, hset_e, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
            rw [← hi2_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi2_lt, Option.getD_some]
          · have hne : 0xC0000 + k ≠ i2.val := by omega
            simp only [hset_d, hset_e, List.getElem!_eq_getElem?_getD,
              List.getElem?_set_ne (Ne.symm hki), List.getElem?_set_ne hne.symm]
            simpa [List.getElem!_eq_getElem?_getD] using hdone k (by omega)
        · intro k hk hkl
          have hne : k ≠ i2.val := by omega
          rw [hset_e, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hkern k hk hkl
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨d1, hd1⟩
        step as ⟨i3, hi3⟩
        have hset_d : d1.val = d_cur.val.set i.val e0 := by
          simp [hd1, Slice.set, Slice.setAtNat]
        refine ⟨by omega, helen, by simpa [hd1], ?_, hkern, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
            rw [← hi2_val]; exact he0
          · rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hieq : i.val = 768 := by scalar_tac
      exact ⟨helen, hdlen, fun k hk => hdone k (by omega), hkern⟩
  · exact ⟨by scalar_tac, rfl, rfl, fun _ h => by scalar_tac, fun _ _ _ => rfl⟩
where
  hilt_val {a : Nat} (h : a < 768) : a < 768 := h

/-- Legacy 32-bit `fork_core`:
    - Copies every user root slot `PD[0..768]` into `dst[0..768]`.
    - Leaves every kernel entry (`k ≥ 0xC0300`, i.e., `recursive_idx`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem fork_e32_core_spec (cpu : CpuPaging) (entries : Slice Entry32)
    (supply : LowSupply) (input : arch_abi.page_supply.PageInput)
    (dst : Slice Entry32) (hw : LowHw)
    (hlen_e : 0xC0300 ≤ entries.length) (hlen_d : 768 ≤ dst.length) :
    fork_core Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      cpu supply input dst (hw, entries) ⦃ (_, _, _, dst', (hw', entries')) =>
      entries'.length = entries.length ∧
      (∀ k, k < 768 → dst'.val[k]! = entries'.val[0xC0000 + k]!) ∧
      (∀ k, 0xC0300 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold fork_core
  step as ⟨bpae, hbpae⟩; subst hbpae
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩; subst hepp
  have hroot := root_base_legacy
  step as ⟨root, hroot_eq⟩; subst hroot_eq
  have hrec := rec_idx_legacy
  step as ⟨rec_idx, hrec_eq⟩; subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 768#usize := by scalar_tac
  subst huc_eq
  step with fork_e32_loop_spec entries dst hw hlen_e hlen_d as ⟨d1, st1, helen1, _, husr, hkern⟩
  rcases st1 with ⟨hw1, e1⟩
  try dsimp only at helen1 husr hkern
  step as ⟨stf, cpu1, hfl1, _⟩
  subst hfl1
  try dsimp only
  exact ⟨helen1, husr, hkern, rfl⟩

private theorem fork_e64_loop0_spec (entries : Slice Entry64)
    (dst : Slice Entry64) (hw : LowHw)
    (hlen_e : 0xC0603 ≤ entries.length) (hlen_d : 3 ≤ dst.length) :
    fork_core_loop0 Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      dst (hw, entries) 0xC0600#usize 3#usize 0#usize ⦃ (dst', (_, entries')) =>
      entries'.length = entries.length ∧
      dst'.length = dst.length ∧
      (∀ k, k < 3 → dst'.val[k]! = entries'.val[0xC0600 + k]!) ∧
      (∀ k, 0xC0603 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold fork_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : Slice Entry64 × (LowHw × Slice Entry64) × Std.Usize) => 3 - i.val)
    (inv := fun ((d, (_, e), i) : Slice Entry64 × (LowHw × Slice Entry64) × Std.Usize) =>
      i.val ≤ 3 ∧ e.length = entries.length ∧ d.length = dst.length ∧
      (∀ k, k < i.val → d.val[k]! = e.val[0xC0600 + k]!) ∧
      (∀ k, 0xC0603 ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨d_cur, ⟨h_cur, e_cur⟩, i⟩ ⟨hile, helen, hdlen, hdone, hkern⟩
    unfold fork_core_loop0.body
    dsimp only
    by_cases hlt : i < 3#usize
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < 3 := by scalar_tac
      have hi_d : i < d_cur.len := by scalar_tac
      have hi_len : i.val < d_cur.val.length := by change i.val < d_cur.length; omega
      simp only [hi_d, ↓reduceIte]
      step as ⟨i2, hi2⟩
      have hi2_val : i2.val = 0xC0600 + i.val := by scalar_tac
      have hi2_lt : i2.val < e_cur.length := by omega
      step with store_load_spec as ⟨e0, he0⟩
      try dsimp only at he0
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨e2, _⟩
        step with low_write_entry_e64 e_cur h_cur i2 e2 hi2_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        dsimp only at he1 hhw1
        subst he1; subst hhw1
        step as ⟨p, _⟩
        step with lowHw_retain Entry64.Insts.Arch_x86_corePagingEntry _ p as ⟨rs, hrs⟩
        rcases rs with ⟨_, hw3⟩
        try dsimp only at hrs
        subst hrs
        try dsimp only
        step as ⟨d1, hd1⟩
        step as ⟨i3, hi3⟩
        have hset_e : (e_cur.set i2 e2).val = e_cur.val.set i2.val e2 := by
          simp [Slice.set, Slice.setAtNat]
        have hset_d : d1.val = d_cur.val.set i.val e2 := by
          simp [hd1, Slice.set, Slice.setAtNat]
        refine ⟨by omega, by simpa [Slice.set, Slice.setAtNat], by simpa [hd1], ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, hset_e, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
            rw [← hi2_val, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi2_lt, Option.getD_some]
          · have hne : 0xC0600 + k ≠ i2.val := by omega
            simp only [hset_d, hset_e, List.getElem!_eq_getElem?_getD,
              List.getElem?_set_ne (Ne.symm hki), List.getElem?_set_ne hne.symm]
            simpa [List.getElem!_eq_getElem?_getD] using hdone k (by omega)
        · intro k hk hkl
          have hne : k ≠ i2.val := by omega
          rw [hset_e, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm,
              ← List.getElem!_eq_getElem?_getD]
          exact hkern k hk hkl
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨d1, hd1⟩
        step as ⟨i3, hi3⟩
        have hset_d : d1.val = d_cur.val.set i.val e0 := by
          simp [hd1, Slice.set, Slice.setAtNat]
        refine ⟨by omega, helen, by simpa [hd1], ?_, hkern, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
            rw [← hi2_val]; exact he0
          · rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hieq : i.val = 3 := by scalar_tac
      exact ⟨helen, hdlen, fun k hk => hdone k (by omega), hkern⟩
  · exact ⟨by scalar_tac, rfl, rfl, fun _ h => by scalar_tac, fun _ _ _ => rfl⟩

private theorem fork_e64_loop1_spec (cpu : CpuPaging) (entries : Slice Entry64)
    (supply : LowSupply) (input : arch_abi.page_supply.PageInput) (hw : LowHw)
    (hlen : 0xC0603 ≤ entries.length) :
    fork_core_loop1 Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      cpu supply input (hw, entries) 0xC0600#usize 3#usize 0#usize ⦃ (_, _, _, (_, entries')) =>
      entries'.length = entries.length ∧
      (∀ k, k < 3 → ((entries'.val[0xC0600 + k]!).bv &&& 0x1#64) ≠ 0#64 →
        ((entries'.val[0xC0600 + k]!).bv &&& 0x2#64) = 0x2#64) ∧
      (∀ k, 0xC0603 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold fork_core_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, _, _, _, j) : CpuPaging × LowSupply × arch_abi.page_supply.PageInput × (LowHw × Slice Entry64) × Std.Usize) => 3 - j.val)
    (inv := fun ((_, _, _, (_, e), j) : CpuPaging × LowSupply × arch_abi.page_supply.PageInput × (LowHw × Slice Entry64) × Std.Usize) =>
      j.val ≤ 3 ∧ e.length = entries.length ∧
      (∀ k, k < j.val → ((e.val[0xC0600 + k]!).bv &&& 0x1#64) ≠ 0#64 →
        ((e.val[0xC0600 + k]!).bv &&& 0x2#64) = 0x2#64) ∧
      (∀ k, 0xC0603 ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨c_cur, s_cur, in_cur, ⟨h_cur, e_cur⟩, j⟩ ⟨hjle, helen, hdone, hkern⟩
    unfold fork_core_loop1.body
    dsimp only
    by_cases hlt : j < 3#usize
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < 3 := by scalar_tac
      step as ⟨i, hi⟩
      have hival : i.val = 0xC0600 + j.val := by scalar_tac
      have hilt : i.val < e_cur.length := by omega
      step with store_load_spec as ⟨e0, he0⟩
      have he0_eq : e0 = e_cur.val[i.val]! := by simpa using he0
      step as ⟨b, hb_post⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨brw, hbrw⟩
        cases brw with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          step with cow_entry_e64_core_spec c_cur e_cur s_cur in_cur h_cur i (by omega) (by omega)
            as ⟨c1, s1, in1, st1, hcw_len, hcw_rw, hcw_other, _⟩
          rcases st1 with ⟨h1, e1⟩
          try dsimp only at hcw_len hcw_rw hcw_other
          step as ⟨j1, hj1⟩
          refine ⟨by omega, by omega, ?_, ?_, by omega⟩
          · intro k hk hp
            by_cases hkj : k = j.val
            · subst hkj; rw [← hival]; exact hcw_rw
            · rw [hcw_other (0xC0600 + k) (by omega) (by omega) (by omega)] at hp ⊢
              exact hdone k (by omega) hp
          · intro k hk hkl
            rw [hcw_other k (by omega) (by omega) (by omega)]
            exact hkern k hk hkl
        | true =>
          simp only [↓reduceIte, Std.bind_ok]
          step as ⟨j1, hj1⟩
          refine ⟨by omega, helen, ?_, hkern, by omega⟩
          intro k hk hp
          by_cases hkj : k = j.val
          · subst hkj
            rw [← hival, ← he0_eq]
            have hne : e0.bv &&& 0x2#64 ≠ 0#64 := by
              have : (e0.bv &&& 0x2#64 != 0#64) = true := by simpa using hbrw.symm
              simpa [bne_iff_ne] using this
            bv_decide
          · exact hdone k (by omega) hp
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        step as ⟨j1, hj1⟩
        refine ⟨by omega, helen, ?_, hkern, by omega⟩
        intro k hk hp
        by_cases hkj : k = j.val
        · subst hkj
          exfalso
          rw [← hival, ← he0_eq] at hp
          have : (e0.bv &&& 0x1#64 != 0#64) = false := by
            simpa using hb_post.symm
          exact hp (by simpa [bne_iff_ne] using this)
        · exact hdone k (by omega) hp
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hjeq : j.val = 3 := by scalar_tac
      exact ⟨helen, fun k hk => hdone k (by omega), hkern⟩
  · exact ⟨by scalar_tac, rfl, fun _ h => by scalar_tac, fun _ _ _ => rfl⟩

/-- PAE/Compat 64-bit `fork_core`:
    - In PAE mode (`cpu.mode = .Pae`), eagerly deshares every present parent `PDPT[0..3]`
      entry so `READ_WRITE = 1`.
    - Leaves every kernel entry (`k ≥ 0xC0603`, i.e., `recursive_idx`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem fork_e64_core_spec (cpu : CpuPaging) (entries : Slice Entry64)
    (supply : LowSupply) (input : arch_abi.page_supply.PageInput)
    (dst : Slice Entry64) (hw : LowHw)
    (hlen_e : 0xC0603 ≤ entries.length) (hlen_d : 3 ≤ dst.length) :
    fork_core Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      cpu supply input dst (hw, entries) ⦃ (_, _, _, _, (hw', entries')) =>
      entries'.length = entries.length ∧
      (cpu.mode = CoreCpuMode.Pae →
        ∀ k, k < 3 → ((entries'.val[0xC0600 + k]!).bv &&& 0x1#64) ≠ 0#64 →
          ((entries'.val[0xC0600 + k]!).bv &&& 0x2#64) = 0x2#64) ∧
      (∀ k, 0xC0603 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold fork_core
  step as ⟨bpae, hbpae⟩; subst hbpae
  simp only [↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩; subst hepp
  have hroot := root_base_pae
  step as ⟨root, hroot_eq⟩; subst hroot_eq
  have hrec := rec_idx_pae
  step as ⟨rec_idx, hrec_eq⟩; subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 3#usize := by scalar_tac
  subst huc_eq
  step with fork_e64_loop0_spec entries dst hw hlen_e hlen_d as ⟨d1, st1, helen1, _, _, hkern1⟩
  rcases st1 with ⟨hw1, e1⟩
  try dsimp only at helen1 hkern1
  step as ⟨hw2, hhw2⟩; subst hhw2
  cases hmode : cpu.mode with
  | Pae =>
    have hpeq : CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq CoreCpuMode.Pae CoreCpuMode.Pae = ok true := by
      simp [CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq]
    simp only [hpeq, ↓reduceIte, Std.bind_ok]
    step with fork_e64_loop1_spec cpu e1 supply input { hw1 with tlbCoherent := true } (by omega)
      as ⟨c2, s2, in2, st3, helen2, hpae, hkern2⟩
    rcases st3 with ⟨hw3, e2⟩
    try dsimp only at helen2 hpae hkern2
    step as ⟨stf, cpu2, hfl1, _⟩
    subst hfl1
    try dsimp only
    exact ⟨by omega, hpae, fun k hk hkl => (hkern2 k hk (by omega)).trans (hkern1 k hk hkl), rfl⟩
  | Legacy =>
    have hpeq : CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq CoreCpuMode.Legacy CoreCpuMode.Pae = ok false := by
      simp [CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq, CoreCpuMode.read_discriminant]
    simp only [hpeq, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    step as ⟨stf, cpu1, hfl1, _⟩
    subst hfl1
    try dsimp only
    exact ⟨helen1, (fun h => by cases h), hkern1, rfl⟩
  | Compat =>
    have hpeq : CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq CoreCpuMode.Compat CoreCpuMode.Pae = ok false := by
      simp [CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq, CoreCpuMode.read_discriminant]
    simp only [hpeq, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    step as ⟨stf, cpu1, hfl1, _⟩
    subst hfl1
    try dsimp only
    exact ⟨helen1, (fun h => by cases h), hkern1, rfl⟩

-- ============================================================================
-- 6. Recursive Teardown Proofs (`free_user_e32_core` / `free_user_e64_core`)
-- ============================================================================

private theorem free_pt_e32_spec (entries : Slice Entry32) (supply : LowSupply) (hw : LowHw)
    (pt_idx : Std.Usize) (hlo : 0xC0000 ≤ pt_idx.val) (hhi : pt_idx.val < 0xC0300)
    (hlen : 0xC0300 ≤ entries.length) :
    free_pt_core Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      supply (hw, entries) pt_idx ⦃ (_, (_, entries')) =>
      entries'.length = entries.length ∧
      ((entries'.val[pt_idx.val]!).bv &&& 0x1#32) = 0#32 ∧
      (∀ k, 0xC0000 ≤ k → k ≠ pt_idx.val → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  have hpt_lt : pt_idx.val < entries.length := by omega
  unfold free_pt_core
  step with store_load_spec as ⟨cur, hcur⟩
  have hcur_eq : cur = entries.val[pt_idx.val]! := by simpa using hcur
  step as ⟨b, hb_post⟩
  cases b with
  | true =>
    simp only [↓reduceIte]
    step as ⟨phys, _⟩
    step as ⟨rc, hrc_eq⟩; subst hrc_eq
    by_cases hrc : mkRefU32 (hw.refCount phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step as ⟨brw, _⟩
      cases brw with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step with entry32_with_hw_writable_bit cur as ⟨e_rw, _⟩
        step with low_write_entry_e32 entries hw pt_idx e_rw hpt_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        have he1_len : (entries.set pt_idx e_rw).length = entries.length := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨hw1b, hhw1b⟩; subst hhw1b
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i4, hi4⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 1024 := by scalar_tac
        step with low_free_leaf_table_e32 (entries.set pt_idx e_rw) supply { hw1 with tlbCoherent := true }
          cb 1024#usize (by change cb.val + 1024 ≤ _; omega) as ⟨s2, st2, hfl_len, hfl_pres⟩
        rcases st2 with ⟨hw2, e2⟩
        try dsimp only at hfl_len hfl_pres
        step as ⟨z0, hz0⟩; subst hz0
        step with low_replace_mapping_e32 e2 s2 hw2 pt_idx 0#u32 (by omega) as ⟨s3, strm, hrm1, _⟩
        rcases strm with ⟨hw3, e3⟩
        try dsimp only at hrm1
        subst hrm1
        try dsimp only
        refine ⟨by simp [Slice.set, Slice.setAtNat, hfl_len], ?_, ?_⟩
        · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self (show pt_idx.val < e2.val.length by change pt_idx.val < e2.length; omega)]
        · intro k hk hne hkl
          rw [show (e2.set pt_idx 0#u32).val = e2.val.set pt_idx.val 0#u32 by simp [Slice.set, Slice.setAtNat]]
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
          rw [hfl_pres k (by omega) (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm]
      | true =>
        simp only [↓reduceIte, Std.bind_ok]
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i4, hi4⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 1024 := by scalar_tac
        step with low_free_leaf_table_e32 entries supply hw cb 1024#usize (by change cb.val + 1024 ≤ _; omega) as ⟨s2, st2, hfl_len, hfl_pres⟩
        rcases st2 with ⟨hw2, e2⟩
        try dsimp only at hfl_len hfl_pres
        step as ⟨z0, hz0⟩; subst hz0
        step with low_replace_mapping_e32 e2 s2 hw2 pt_idx 0#u32 (by omega) as ⟨s3, strm, hrm1, _⟩
        rcases strm with ⟨hw3, e3⟩
        try dsimp only at hrm1
        subst hrm1
        try dsimp only
        refine ⟨by simp [Slice.set, Slice.setAtNat, hfl_len], ?_, ?_⟩
        · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self (show pt_idx.val < e2.val.length by change pt_idx.val < e2.length; omega)]
        · intro k hk hne hkl
          rw [show (e2.set pt_idx 0#u32).val = e2.val.set pt_idx.val 0#u32 by simp [Slice.set, Slice.setAtNat]]
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
          exact hfl_pres k hkl (by omega)
    · simp only [hrc, ↓reduceIte, Std.bind_ok]
      step as ⟨z0, hz0⟩; subst hz0
      step with low_replace_mapping_e32 entries supply hw pt_idx 0#u32 hpt_lt as ⟨s1, strm, hrm1, _⟩
      rcases strm with ⟨hw1, e1⟩
      try dsimp only at hrm1
      subst hrm1
      try dsimp only
      refine ⟨by simp [Slice.set, Slice.setAtNat], ?_, ?_⟩
      · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hpt_lt]
      · intro k _ hne _
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    refine ⟨rfl, ?_, fun _ _ _ _ => rfl⟩
    rw [← hcur_eq]
    have : (cur.bv &&& 0x1#32 != 0#32) = false := by
      simpa using hb_post.symm
    simpa [bne_iff_ne] using this

/-- Legacy 32-bit `free_user_core`:
    - Clears every user root slot `PD[0..768]` to non-present.
    - Leaves every kernel entry (`k ≥ 0xC0300`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem free_user_e32_core_spec (entries : Slice Entry32) (supply : LowSupply) (hw : LowHw)
    (hlen : 0xC0300 ≤ entries.length) :
    free_user_core Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
      supply (hw, entries) ⦃ (_, (hw', entries')) =>
      entries'.length = entries.length ∧
      (∀ k, k < 768 → ((entries'.val[0xC0000 + k]!).bv &&& 0x1#32) = 0#32) ∧
      (∀ k, 0xC0300 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  have hmax := usize_max_ge_2m
  unfold free_user_core
  step as ⟨bpae, hbpae⟩; subst hbpae
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩; subst hepp
  have hroot := root_base_legacy
  step as ⟨root, hroot_eq⟩; subst hroot_eq
  have hrec := rec_idx_legacy
  step as ⟨rec_idx, hrec_eq⟩; subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 768#usize := by scalar_tac
  subst huc_eq
  have hL :
      free_user_core_loop Entry32.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry32.Insts.Arch_x86_corePagingEntry)
        false supply (hw, entries) 0xC0000#usize 768#usize 0#usize ⦃ (_, (_, entries1)) =>
        entries1.length = entries.length ∧
        (∀ k, k < 768 → ((entries1.val[0xC0000 + k]!).bv &&& 0x1#32) = 0#32) ∧
        (∀ k, 0xC0300 ≤ k → k < entries.length → entries1.val[k]! = entries.val[k]!) ⦄ := by
    unfold free_user_core_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : LowSupply × (LowHw × Slice Entry32) × Std.Usize) => 768 - i.val)
      (inv := fun ((_, (_, e), i) : LowSupply × (LowHw × Slice Entry32) × Std.Usize) =>
        i.val ≤ 768 ∧ e.length = entries.length ∧
        (∀ k, k < i.val → ((e.val[0xC0000 + k]!).bv &&& 0x1#32) = 0#32) ∧
        (∀ k, 0xC0300 ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
    · intro ⟨s_cur, ⟨h_cur, e_cur⟩, i⟩ ⟨hile, helen, hdone, hkern⟩
      unfold free_user_core_loop.body
      dsimp only
      by_cases hlt : i < 768#usize
      · simp only [hlt, Bool.false_eq_true, ↓reduceIte]
        have hilt : i.val < 768 := by scalar_tac
        step as ⟨i1, hi1⟩
        have hi1_val : i1.val = 0xC0000 + i.val := by scalar_tac
        step with free_pt_e32_spec e_cur s_cur h_cur i1 (by omega) (by omega) (by omega)
          as ⟨s1, st1, h1_len, h1_clr, h1_pres⟩
        rcases st1 with ⟨h1, e1⟩
        try dsimp only at h1_len h1_clr h1_pres
        step as ⟨i2, hi2⟩
        refine ⟨by omega, by omega, ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki; rw [← hi1_val]; exact h1_clr
          · rw [h1_pres (0xC0000 + k) (by omega) (by omega) (by omega)]
            exact hdone k (by omega)
        · intro k hk hkl
          rw [h1_pres k (by omega) (by omega) (by omega)]
          exact hkern k hk hkl
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
        simp only [WP.spec_ok]
        have hieq : i.val = 768 := by scalar_tac
        exact ⟨helen, fun k hk => hdone k (by omega), hkern⟩
    · exact ⟨by scalar_tac, rfl, fun _ h => by scalar_tac, fun _ _ _ => rfl⟩
  step with hL as ⟨s1, st1, helen1, husr, hkern⟩
  rcases st1 with ⟨hw1, e1⟩
  try dsimp only at helen1 husr hkern
  step as ⟨hw2, hhw2⟩; subst hhw2
  try dsimp only
  exact ⟨helen1, husr, hkern, rfl⟩

private theorem free_pt_e64_spec (entries : Slice Entry64) (supply : LowSupply) (hw : LowHw)
    (pt_idx : Std.Usize) (hlo : 0xC0000 ≤ pt_idx.val) (hhi : pt_idx.val < 0xC0600)
    (hlen : 0xC0603 ≤ entries.length) :
    free_pt_core Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      supply (hw, entries) pt_idx ⦃ (_, (_, entries')) =>
      entries'.length = entries.length ∧
      (∀ k, 0xC0600 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  have hpt_lt : pt_idx.val < entries.length := by omega
  unfold free_pt_core
  step with store_load_spec as ⟨cur, _⟩
  step as ⟨b, _⟩
  cases b with
  | true =>
    simp only [↓reduceIte]
    step as ⟨phys, _⟩
    step as ⟨rc, hrc_eq⟩; subst hrc_eq
    by_cases hrc : mkRefU32 (hw.refCount phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step as ⟨brw, _⟩
      cases brw with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step with entry64_with_hw_writable_bit cur as ⟨e_rw, _⟩
        step with low_write_entry_e64 entries hw pt_idx e_rw hpt_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        have he1_len : (entries.set pt_idx e_rw).length = entries.length := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨hw1b, hhw1b⟩; subst hhw1b
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 512 := by scalar_tac
        step with low_free_leaf_table_e64 (entries.set pt_idx e_rw) supply { hw1 with tlbCoherent := true }
          cb 512#usize (by change cb.val + 512 ≤ _; omega) as ⟨s2, st2, hfl_len, hfl_pres⟩
        rcases st2 with ⟨hw2, e2⟩
        try dsimp only at hfl_len hfl_pres
        step as ⟨z0, hz0⟩; subst hz0
        step with low_replace_mapping_e64 e2 s2 hw2 pt_idx 0#u64 (by omega) as ⟨s3, strm, hrm1, _⟩
        rcases strm with ⟨hw3, e3⟩
        try dsimp only at hrm1
        subst hrm1
        try dsimp only
        refine ⟨by simp [Slice.set, Slice.setAtNat, hfl_len], ?_⟩
        intro k hk hkl
        have hne : k ≠ pt_idx.val := by omega
        rw [show (e2.set pt_idx 0#u64).val = e2.val.set pt_idx.val 0#u64 by simp [Slice.set, Slice.setAtNat]]
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
        rw [hfl_pres k (by omega) (by omega)]
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm]
      | true =>
        simp only [↓reduceIte, Std.bind_ok]
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 512 := by scalar_tac
        step with low_free_leaf_table_e64 entries supply hw cb 512#usize (by change cb.val + 512 ≤ _; omega) as ⟨s2, st2, hfl_len, hfl_pres⟩
        rcases st2 with ⟨hw2, e2⟩
        try dsimp only at hfl_len hfl_pres
        step as ⟨z0, hz0⟩; subst hz0
        step with low_replace_mapping_e64 e2 s2 hw2 pt_idx 0#u64 (by omega) as ⟨s3, strm, hrm1, _⟩
        rcases strm with ⟨hw3, e3⟩
        try dsimp only at hrm1
        subst hrm1
        try dsimp only
        refine ⟨by simp [Slice.set, Slice.setAtNat, hfl_len], ?_⟩
        intro k hk hkl
        have hne : k ≠ pt_idx.val := by omega
        rw [show (e2.set pt_idx 0#u64).val = e2.val.set pt_idx.val 0#u64 by simp [Slice.set, Slice.setAtNat]]
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
        exact hfl_pres k hkl (by omega)
    · simp only [hrc, ↓reduceIte, Std.bind_ok]
      step as ⟨z0, hz0⟩; subst hz0
      step with low_replace_mapping_e64 entries supply hw pt_idx 0#u64 hpt_lt as ⟨s1, strm, hrm1, _⟩
      rcases strm with ⟨hw1, e1⟩
      try dsimp only at hrm1
      subst hrm1
      try dsimp only
      refine ⟨by simp [Slice.set, Slice.setAtNat], ?_⟩
      intro k hk _
      have hne : k ≠ pt_idx.val := by omega
      simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact ⟨rfl, fun _ _ _ => rfl⟩

private theorem free_pd_e64_loop_spec (entries : Slice Entry64) (supply : LowSupply) (hw : LowHw)
    (child_base : Std.Usize) (hlo : 0xC0000 ≤ child_base.val) (hhi : child_base.val + 512 ≤ 0xC0600)
    (hlen : 0xC0603 ≤ entries.length) :
    free_pd_core_loop Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      supply (hw, entries) 512#usize child_base 0#usize ⦃ (_, (_, entries')) =>
      entries'.length = entries.length ∧
      (∀ k, 0xC0600 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold free_pd_core_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, j) : LowSupply × (LowHw × Slice Entry64) × Std.Usize) => 512 - j.val)
    (inv := fun ((_, (_, e), j) : LowSupply × (LowHw × Slice Entry64) × Std.Usize) =>
      j.val ≤ 512 ∧ e.length = entries.length ∧
      (∀ k, 0xC0600 ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨s_cur, ⟨h_cur, e_cur⟩, j⟩ ⟨hjle, helen, hpres⟩
    unfold free_pd_core_loop.body
    dsimp only
    by_cases hlt : j < 512#usize
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < 512 := by scalar_tac
      step as ⟨i, hi⟩
      have hival : i.val = child_base.val + j.val := by scalar_tac
      step with free_pt_e64_spec e_cur s_cur h_cur i (by omega) (by omega) (by omega) as ⟨s1, st1, h1_len, h1_pres⟩
      rcases st1 with ⟨h1, e1⟩
      try dsimp only at h1_len h1_pres
      step as ⟨j1, hj1⟩
      exact ⟨by omega, by omega, fun k hk hkl => (h1_pres k hk (by omega)).trans (hpres k hk hkl), by omega⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      exact ⟨helen, hpres⟩
  · exact ⟨by scalar_tac, rfl, fun _ _ _ => rfl⟩

private theorem free_pd_e64_spec (entries : Slice Entry64) (supply : LowSupply) (hw : LowHw)
    (pd_idx : Std.Usize) (hlo : 0xC0600 ≤ pd_idx.val) (hhi : pd_idx.val < 0xC0603)
    (hlen : 0xC0603 ≤ entries.length) :
    free_pd_core Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      supply (hw, entries) pd_idx ⦃ (_, (_, entries')) =>
      entries'.length = entries.length ∧
      ((entries'.val[pd_idx.val]!).bv &&& 0x1#64) = 0#64 ∧
      (∀ k, 0xC0600 ≤ k → k ≠ pd_idx.val → k < entries.length → entries'.val[k]! = entries.val[k]!) ⦄ := by
  have hmax := usize_max_ge_2m
  have hpd_lt : pd_idx.val < entries.length := by omega
  unfold free_pd_core
  step with store_load_spec as ⟨cur, hcur⟩
  have hcur_eq : cur = entries.val[pd_idx.val]! := by simpa using hcur
  step as ⟨b, hb_post⟩
  cases b with
  | true =>
    simp only [↓reduceIte]
    step as ⟨phys, _⟩
    step as ⟨rc, hrc_eq⟩; subst hrc_eq
    by_cases hrc : mkRefU32 (hw.refCount phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step as ⟨brw, _⟩
      cases brw with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step with entry64_with_hw_writable_bit cur as ⟨e_rw, _⟩
        step with low_write_entry_e64 entries hw pd_idx e_rw hpd_lt as ⟨w, _, he1, hhw1⟩
        rcases w with ⟨_, hw1, e1⟩
        try dsimp only at he1 hhw1
        subst he1; subst hhw1
        have he1_len : (entries.set pd_idx e_rw).length = entries.length := by
          simp [Slice.set, Slice.setAtNat]
        step as ⟨hw1b, hhw1b⟩; subst hhw1b
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pd_idx.val - 0xC0000) * 512 := by scalar_tac
        step with free_pd_e64_loop_spec (entries.set pd_idx e_rw) supply { hw1 with tlbCoherent := true }
          cb (by omega) (by omega) (by omega) as ⟨s2, st2, hlp_len, hlp_pres⟩
        rcases st2 with ⟨hw2, e2⟩
        try dsimp only at hlp_len hlp_pres
        step as ⟨z0, hz0⟩; subst hz0
        step with low_replace_mapping_e64 e2 s2 hw2 pd_idx 0#u64 (by omega) as ⟨s3, strm, hrm1, _⟩
        rcases strm with ⟨hw3, e3⟩
        try dsimp only at hrm1
        subst hrm1
        try dsimp only
        refine ⟨by simp [Slice.set, Slice.setAtNat, hlp_len], ?_, ?_⟩
        · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self (show pd_idx.val < e2.val.length by change pd_idx.val < e2.length; omega)]
        · intro k hk hne hkl
          rw [show (e2.set pd_idx 0#u64).val = e2.val.set pd_idx.val 0#u64 by simp [Slice.set, Slice.setAtNat]]
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
          rw [hlp_pres k hk (by omega)]
          simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm]
      | true =>
        simp only [↓reduceIte, Std.bind_ok]
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pd_idx.val - 0xC0000) * 512 := by scalar_tac
        step with free_pd_e64_loop_spec entries supply hw cb (by omega) (by omega) hlen as ⟨s2, st2, hlp_len, hlp_pres⟩
        rcases st2 with ⟨hw2, e2⟩
        try dsimp only at hlp_len hlp_pres
        step as ⟨z0, hz0⟩; subst hz0
        step with low_replace_mapping_e64 e2 s2 hw2 pd_idx 0#u64 (by omega) as ⟨s3, strm, hrm1, _⟩
        rcases strm with ⟨hw3, e3⟩
        try dsimp only at hrm1
        subst hrm1
        try dsimp only
        refine ⟨by simp [Slice.set, Slice.setAtNat, hlp_len], ?_, ?_⟩
        · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_self (show pd_idx.val < e2.val.length by change pd_idx.val < e2.length; omega)]
        · intro k hk hne hkl
          rw [show (e2.set pd_idx 0#u64).val = e2.val.set pd_idx.val 0#u64 by simp [Slice.set, Slice.setAtNat]]
          rw [List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
          exact hlp_pres k hk hkl
    · simp only [hrc, ↓reduceIte]
      step as ⟨z0, hz0⟩; subst hz0
      step with low_replace_mapping_e64 entries supply hw pd_idx 0#u64 hpd_lt as ⟨s1, strm, hrm1, _⟩
      rcases strm with ⟨hw1, e1⟩
      try dsimp only at hrm1
      subst hrm1
      try dsimp only
      refine ⟨by simp [Slice.set, Slice.setAtNat], ?_, ?_⟩
      · simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hpd_lt]
      · intro k _ hne _
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    refine ⟨rfl, ?_, fun _ _ _ _ => rfl⟩
    rw [← hcur_eq]
    have : (cur.bv &&& 0x1#64 != 0#64) = false := by
      simpa using hb_post.symm
    simpa [bne_iff_ne] using this

/-- PAE/Compat 64-bit `free_user_core`:
    - Clears every low user root slot `PDPT[0..3]` to non-present.
    - Leaves every kernel entry (`k ≥ 0xC0603`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem free_user_e64_core_spec (entries : Slice Entry64) (supply : LowSupply) (hw : LowHw)
    (hlen : 0xC0603 ≤ entries.length) :
    free_user_core Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
      supply (hw, entries) ⦃ (_, (hw', entries')) =>
      entries'.length = entries.length ∧
      (∀ k, k < 3 → ((entries'.val[0xC0600 + k]!).bv &&& 0x1#64) = 0#64) ∧
      (∀ k, 0xC0603 ≤ k → k < entries.length → entries'.val[k]! = entries.val[k]!) ∧
      hw'.tlbCoherent = true ⦄ := by
  have hmax := usize_max_ge_2m
  unfold free_user_core
  step as ⟨bpae, hbpae⟩; subst hbpae
  simp only [↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩; subst hepp
  have hroot := root_base_pae
  step as ⟨root, hroot_eq⟩; subst hroot_eq
  have hrec := rec_idx_pae
  step as ⟨rec_idx, hrec_eq⟩; subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 3#usize := by scalar_tac
  subst huc_eq
  have hL :
      free_user_core_loop Entry64.Insts.Arch_x86_corePagingEntry lowSupplyOps (lowHwOps Entry64.Insts.Arch_x86_corePagingEntry)
        true supply (hw, entries) 0xC0600#usize 3#usize 0#usize ⦃ (_, (_, entries1)) =>
        entries1.length = entries.length ∧
        (∀ k, k < 3 → ((entries1.val[0xC0600 + k]!).bv &&& 0x1#64) = 0#64) ∧
        (∀ k, 0xC0603 ≤ k → k < entries.length → entries1.val[k]! = entries.val[k]!) ⦄ := by
    unfold free_user_core_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : LowSupply × (LowHw × Slice Entry64) × Std.Usize) => 3 - i.val)
      (inv := fun ((_, (_, e), i) : LowSupply × (LowHw × Slice Entry64) × Std.Usize) =>
        i.val ≤ 3 ∧ e.length = entries.length ∧
        (∀ k, k < i.val → ((e.val[0xC0600 + k]!).bv &&& 0x1#64) = 0#64) ∧
        (∀ k, 0xC0603 ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
    · intro ⟨s_cur, ⟨h_cur, e_cur⟩, i⟩ ⟨hile, helen, hdone, hkern⟩
      unfold free_user_core_loop.body
      dsimp only
      by_cases hlt : i < 3#usize
      · simp only [hlt, ↓reduceIte]
        have hilt : i.val < 3 := by scalar_tac
        step as ⟨i1, hi1⟩
        have hi1_val : i1.val = 0xC0600 + i.val := by scalar_tac
        step with free_pd_e64_spec e_cur s_cur h_cur i1 (by omega) (by omega) (by omega)
          as ⟨s1, st1, h1_len, h1_clr, h1_pres⟩
        rcases st1 with ⟨h1, e1⟩
        try dsimp only at h1_len h1_clr h1_pres
        step as ⟨i2, hi2⟩
        refine ⟨by omega, by omega, ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki; rw [← hi1_val]; exact h1_clr
          · rw [h1_pres (0xC0600 + k) (by omega) (by omega) (by omega)]
            exact hdone k (by omega)
        · intro k hk hkl
          rw [h1_pres k (by omega) (by omega) (by omega)]
          exact hkern k hk hkl
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
        simp only [WP.spec_ok]
        have hieq : i.val = 3 := by scalar_tac
        exact ⟨helen, fun k hk => hdone k (by omega), hkern⟩
    · exact ⟨by scalar_tac, rfl, fun _ h => by scalar_tac, fun _ _ _ => rfl⟩
  step with hL as ⟨s1, st1, helen1, husr, hkern⟩
  rcases st1 with ⟨hw1, e1⟩
  try dsimp only at helen1 husr hkern
  step as ⟨hw2, hhw2⟩; subst hhw2
  try dsimp only
  exact ⟨helen1, husr, hkern, rfl⟩

end X86.LowMmu
