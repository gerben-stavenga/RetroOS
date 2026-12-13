/-
  RetroOS Low 4 GiB Recursive Page-Table & Kernel Hardening Proofs (Aeneas -> Lean 4)
  ===================================================================================

  Directly verifies the Aeneas-translated Rust outer loops moved from `paging2.rs`
  into `arch-metal/src/paging_core.rs`:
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
import X86.PagingCore
import X86.Proofs

open Aeneas Aeneas.Std Result ControlFlow
open paging_core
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
attribute [local semireducible] Entry64.Insts.Paging_coreEntry Entry32.Insts.Paging_coreEntry

@[local step] private theorem entry32_proj_is_pae :
    (Entry32.Insts.Paging_coreEntry).is_pae ⦃ b => b = false ⦄ := entry32_inst_is_pae_spec
@[local step] private theorem entry32_proj_raw (e : Entry32) :
    (Entry32.Insts.Paging_coreEntry).raw e ⦃ r => r.bv = BitVec.setWidth 64 e.bv ⦄ := entry32_inst_raw_spec e
@[local step] private theorem entry32_proj_from_raw (v : Std.U64) :
    (Entry32.Insts.Paging_coreEntry).from_raw v ⦃ e => e.bv = BitVec.setWidth 32 v.bv ⦄ := entry32_inst_from_raw_spec v
@[local step] private theorem entry64_proj_is_pae :
    (Entry64.Insts.Paging_coreEntry).is_pae ⦃ b => b = true ⦄ := entry64_inst_is_pae_spec
@[local step] private theorem entry64_proj_raw (e : Entry64) :
    (Entry64.Insts.Paging_coreEntry).raw e ⦃ r => r = e ⦄ := entry64_inst_raw_spec e
@[local step] private theorem entry64_proj_from_raw (v : Std.U64) :
    (Entry64.Insts.Paging_coreEntry).from_raw v ⦃ e => e = v ⦄ := entry64_inst_from_raw_spec v

@[local step] private theorem entry32_inst_epp_spec :
    Entry32.Insts.Paging_coreEntry.epp ⦃ n => n = 1024#usize ⦄ := by
  dsimp only [Entry32.Insts.Paging_coreEntry]
  unfold Entry32.Insts.Paging_coreEntry.is_pae
  simp [Std.bind_ok, WP.spec_ok]

@[local step] private theorem entry64_inst_epp_spec :
    Entry64.Insts.Paging_coreEntry.epp ⦃ n => n = 512#usize ⦄ := by
  dsimp only [Entry64.Insts.Paging_coreEntry]
  unfold Entry64.Insts.Paging_coreEntry.is_pae
  simp [Std.bind_ok, WP.spec_ok]

@[local step] private theorem entry32_inst_hw_writable_spec (e : Entry32) :
    Entry32.Insts.Paging_coreEntry.hw_writable e ⦃ b =>
      b = ((e.bv &&& 0x2#32) != 0#32) ⦄ := by
  dsimp only [Entry32.Insts.Paging_coreEntry]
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
    Entry64.Insts.Paging_coreEntry.hw_writable e ⦃ b =>
      b = ((e.bv &&& 0x2#64) != 0#64) ⦄ := by
  dsimp only [Entry64.Insts.Paging_coreEntry]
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
    build_kernel_entry Entry32.Insts.Paging_coreEntry ppage mode ⦃ e =>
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
    build_kernel_entry Entry64.Insts.Paging_coreEntry ppage mode ⦃ e =>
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
  cpu         : CpuPaging
  tlbCoherent : Bool

def tlbMmuOps {E : Type _} (eInst : Entry E) : PagingOps TlbMmuState E :=
  { stubPagingOps eInst with
    cpu := fun hw => ok hw.cpu
    invalidate_tlb := fun hw => ok { hw with tlbCoherent := true } }

private theorem harden_e32_loop0_spec
    (entries : Slice Entry32) (text_start text_end : Std.Usize)
    (hle : text_start.val ≤ text_end.val) (hlen : text_end.val ≤ entries.length) :
    harden_kernel_loop0 Entry32.Insts.Paging_coreEntry entries text_end text_start ⦃ e' =>
      e'.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < text_end.val →
        (e'.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e'.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_start.val ∨ text_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : Slice Entry32 × Std.Usize) => text_end.val - i.val)
    (inv := fun ((e, i) : Slice Entry32 × Std.Usize) =>
      text_start.val ≤ i.val ∧ i.val ≤ text_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < i.val →
        (e.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_start.val ∨ i.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨e, i⟩ ⟨hge, hile, helen, hdone, hrest⟩
    unfold harden_kernel_loop0.body
    dsimp only
    by_cases hlt : i < text_end
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < text_end.val := by scalar_tac
      have hi_e : i < e.len := by scalar_tac
      have hi_len : i.val < e.val.length := by change i.val < e.length; omega
      simp only [hi_e, ↓reduceIte]
      step*
      have hset : s.val = e.val.set i.val t1 := by simp [s_post, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = BitVec.setWidth 32 ((BitVec.setWidth 64 t.bv &&& ~~~0x2#64) ||| 0x200#64) := by
        simp only [UScalar.bv_not, *]
      refine ⟨by omega, by omega, by simpa [s_post], ?_, ?_, by omega⟩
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
    (hle : text_end.val ≤ rodata_end.val) (hlen : rodata_end.val ≤ entries.length) :
    harden_kernel_loop1 Entry32.Insts.Paging_coreEntry entries rodata_end false text_end ⦃ e' =>
      e'.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e'.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_end.val ∨ rodata_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, j) : Slice Entry32 × Std.Usize) => rodata_end.val - j.val)
    (inv := fun ((e, j) : Slice Entry32 × Std.Usize) =>
      text_end.val ≤ j.val ∧ j.val ≤ rodata_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < j.val →
        (e.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      (∀ k, k < text_end.val ∨ j.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨e, j⟩ ⟨hge, hjle, helen, hdone, hrest⟩
    unfold harden_kernel_loop1.body
    dsimp only
    by_cases hlt : j < rodata_end
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < rodata_end.val := by scalar_tac
      have hj_e : j < e.len := by scalar_tac
      have hj_len : j.val < e.val.length := by change j.val < e.length; omega
      simp only [hj_e, ↓reduceIte, Bool.false_eq_true, Std.bind_ok]
      step*
      have hset : s.val = e.val.set j.val t1 := by simp [s_post, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = BitVec.setWidth 32 ((BitVec.setWidth 64 t.bv &&& ~~~0x2#64) ||| 0x200#64) := by
        simp only [UScalar.bv_not, *]
      refine ⟨by omega, by omega, by simpa [s_post], ?_, ?_, by omega⟩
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
    (entries : Slice Entry32)
    (text_start text_end rodata_end data_start data_end : Std.Usize)
    (hw : TlbMmuState)
    (h1 : text_start.val ≤ text_end.val) (h2 : text_end.val ≤ rodata_end.val)
    (hlen : rodata_end.val ≤ entries.length) :
    harden_kernel Entry32.Insts.Paging_coreEntry (tlbMmuOps Entry32.Insts.Paging_coreEntry) entries text_start text_end rodata_end data_start data_end hw ⦃ (e', hw') =>
      (∀ k, text_start.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#32) = 0#32 ∧ (e'.val[k]!.bv &&& 0x200#32) = 0x200#32) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold harden_kernel
  have hL0 := harden_e32_loop0_spec entries text_start text_end h1 (by omega)
  step as ⟨e1, he1_len, he1_txt, _⟩
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  have hL1 := harden_e32_loop1_spec e1 text_end rodata_end h2 (by omega)
  step as ⟨e2, _, he2_ro, he2_rest⟩
  simp only [tlbMmuOps, WP.spec_ok, Std.bind_ok]
  refine ⟨fun k hk1 hk2 => ?_, rfl⟩
  by_cases hkt : k < text_end.val
  · rw [he2_rest k (Or.inl hkt) (by omega)]
    exact he1_txt k hk1 hkt
  · exact he2_ro k (by omega) hk2

private theorem harden_e64_loop0_spec
    (entries : Slice Entry64) (text_start text_end : Std.Usize)
    (hle : text_start.val ≤ text_end.val) (hlen : text_end.val ≤ entries.length) :
    harden_kernel_loop0 Entry64.Insts.Paging_coreEntry entries text_end text_start ⦃ e' =>
      e'.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < text_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧ (e'.val[k]!.bv &&& 0x200#64) = 0x200#64) ∧
      (∀ k, k < text_start.val ∨ text_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : Slice Entry64 × Std.Usize) => text_end.val - i.val)
    (inv := fun ((e, i) : Slice Entry64 × Std.Usize) =>
      text_start.val ≤ i.val ∧ i.val ≤ text_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_start.val ≤ k → k < i.val →
        (e.val[k]!.bv &&& 0x2#64) = 0#64 ∧ (e.val[k]!.bv &&& 0x200#64) = 0x200#64) ∧
      (∀ k, k < text_start.val ∨ i.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨e, i⟩ ⟨hge, hile, helen, hdone, hrest⟩
    unfold harden_kernel_loop0.body
    dsimp only
    by_cases hlt : i < text_end
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < text_end.val := by scalar_tac
      have hi_e : i < e.len := by scalar_tac
      have hi_len : i.val < e.val.length := by change i.val < e.length; omega
      simp only [hi_e, ↓reduceIte]
      step*
      have hset : s.val = e.val.set i.val t1 := by simp [s_post, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = (t.bv &&& ~~~0x2#64) ||| 0x200#64 := by
        subst_vars; simp only [UScalar.bv_not, *]
      refine ⟨by omega, by omega, by simpa [s_post], ?_, ?_, by omega⟩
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
    (hle : text_end.val ≤ rodata_end.val) (hlen : rodata_end.val ≤ entries.length) :
    harden_kernel_loop1 Entry64.Insts.Paging_coreEntry entries rodata_end nx text_end ⦃ e' =>
      e'.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧
        (e'.val[k]!.bv &&& 0x200#64) = 0x200#64 ∧
        (nx = true → (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63))) ∧
      (∀ k, k < text_end.val ∨ rodata_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, j) : Slice Entry64 × Std.Usize) => rodata_end.val - j.val)
    (inv := fun ((e, j) : Slice Entry64 × Std.Usize) =>
      text_end.val ≤ j.val ∧ j.val ≤ rodata_end.val ∧
      e.length = entries.length ∧
      (∀ k, text_end.val ≤ k → k < j.val →
        (e.val[k]!.bv &&& 0x2#64) = 0#64 ∧
        (e.val[k]!.bv &&& 0x200#64) = 0x200#64 ∧
        (nx = true → (e.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63))) ∧
      (∀ k, k < text_end.val ∨ j.val ≤ k → k < entries.length → e.val[k]! = entries.val[k]!))
  · intro ⟨e, j⟩ ⟨hge, hjle, helen, hdone, hrest⟩
    unfold harden_kernel_loop1.body
    dsimp only
    by_cases hlt : j < rodata_end
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < rodata_end.val := by scalar_tac
      have hj_e : j < e.len := by scalar_tac
      have hj_len : j.val < e.val.length := by change j.val < e.length; omega
      simp only [hj_e, ↓reduceIte]
      cases nx with
      | true =>
        simp only [↓reduceIte]
        step*
        have hset : s.val = e.val.set j.val t1 := by simp [s_post, Slice.set, Slice.setAtNat]
        have hbv : t1.bv = ((t.bv &&& ~~~0x2#64) ||| 0x200#64) ||| (1#64 <<< 63) := by
          simp only [UScalar.bv_not, UScalar.bv_or, *]
        refine ⟨by omega, by omega, by simpa [s_post], ?_, ?_, by omega⟩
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
        have hset : s.val = e.val.set j.val t1 := by simp [s_post, Slice.set, Slice.setAtNat]
        have hbv : t1.bv = (t.bv &&& ~~~0x2#64) ||| 0x200#64 := by
          subst_vars; simp only [UScalar.bv_not, *]
        refine ⟨by omega, by omega, by simpa [s_post], ?_, ?_, by omega⟩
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
    (hle : data_start.val ≤ data_end.val) (hlen : data_end.val ≤ entries.length) :
    harden_kernel_loop2 Entry64.Insts.Paging_coreEntry entries data_end data_start ⦃ e' =>
      e'.length = entries.length ∧
      (∀ k, data_start.val ≤ k → k < data_end.val →
        (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63)) ∧
      (∀ k, k < data_start.val ∨ data_end.val ≤ k → k < entries.length → e'.val[k]! = entries.val[k]!) ⦄ := by
  unfold harden_kernel_loop2
  apply loop.spec_decr_nat
    (measure := fun ((_, k) : Slice Entry64 × Std.Usize) => data_end.val - k.val)
    (inv := fun ((e, k) : Slice Entry64 × Std.Usize) =>
      data_start.val ≤ k.val ∧ k.val ≤ data_end.val ∧
      e.length = entries.length ∧
      (∀ m, data_start.val ≤ m → m < k.val →
        (e.val[m]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63)) ∧
      (∀ m, m < data_start.val ∨ k.val ≤ m → m < entries.length → e.val[m]! = entries.val[m]!))
  · intro ⟨e, k⟩ ⟨hge, hkle, helen, hdone, hrest⟩
    unfold harden_kernel_loop2.body
    dsimp only
    by_cases hlt : k < data_end
    · simp only [hlt, ↓reduceIte]
      have hklt : k.val < data_end.val := by scalar_tac
      have hk_e : k < e.len := by scalar_tac
      have hk_len : k.val < e.val.length := by change k.val < e.length; omega
      simp only [hk_e, ↓reduceIte]
      step*
      have hset : s.val = e.val.set k.val t1 := by simp [s_post, Slice.set, Slice.setAtNat]
      have hbv : t1.bv = t.bv ||| (1#64 <<< 63) := by
        subst_vars; simp only [*]
      refine ⟨by omega, by omega, by simpa [s_post], ?_, ?_, by omega⟩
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
    (entries : Slice Entry64)
    (text_start text_end rodata_end data_start data_end : Std.Usize)
    (hw : TlbMmuState)
    (h1 : text_start.val ≤ text_end.val)
    (h2 : text_end.val ≤ rodata_end.val)
    (h3 : rodata_end.val ≤ data_start.val)
    (h4 : data_start.val ≤ data_end.val)
    (hlen : data_end.val ≤ entries.length) :
    harden_kernel Entry64.Insts.Paging_coreEntry (tlbMmuOps Entry64.Insts.Paging_coreEntry) entries text_start text_end rodata_end data_start data_end hw ⦃ (e', hw') =>
      (∀ k, text_start.val ≤ k → k < text_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧ (e'.val[k]!.bv &&& 0x200#64) = 0x200#64) ∧
      (∀ k, text_end.val ≤ k → k < rodata_end.val →
        (e'.val[k]!.bv &&& 0x2#64) = 0#64 ∧
        (e'.val[k]!.bv &&& 0x200#64) = 0x200#64 ∧
        (hw.cpu.nx_enabled = true → (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63))) ∧
      (hw.cpu.nx_enabled = true → ∀ k, data_start.val ≤ k → k < data_end.val →
        (e'.val[k]!.bv &&& (1#64 <<< 63)) = (1#64 <<< 63)) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold harden_kernel
  have hL0 := harden_e64_loop0_spec entries text_start text_end h1 (by omega)
  step as ⟨e1, he1_len, he1_txt, _⟩
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [↓reduceIte, tlbMmuOps, Std.bind_ok]
  have hL1 := harden_e64_loop1_spec e1 text_end rodata_end hw.cpu.nx_enabled h2 (by omega)
  step as ⟨e2, he2_len, he2_ro, he2_rest⟩
  cases hnx : hw.cpu.nx_enabled with
  | true =>
    simp only [↓reduceIte]
    have hL2 := harden_e64_loop2_spec e2 data_start data_end h4 (by omega)
    step as ⟨e3, _, he3_data, he3_rest⟩
    refine ⟨?_, ?_, he3_data⟩
    · intro k hk1 hk2
      rw [he3_rest k (Or.inl (by omega)) (by omega), he2_rest k (Or.inl hk2) (by omega)]
      exact he1_txt k hk1 hk2
    · intro k hk1 hk2
      rw [he3_rest k (Or.inl (by omega)) (by omega)]
      exact ⟨(he2_ro k hk1 hk2).1, (he2_ro k hk1 hk2).2.1, (he2_ro k hk1 hk2).2.2 hnx⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    refine ⟨?_, fun k hk1 hk2 => ⟨(he2_ro k hk1 hk2).1, (he2_ro k hk1 hk2).2.1, by simp⟩, by simp, rfl⟩
    intro k hk1 hk2
    rw [he2_rest k (Or.inl hk2) (by omega)]
    exact he1_txt k hk1 hk2

-- ============================================================================
-- 3. Low 4 GiB Intel MMU Models (`LowMmu32` / `LowMmu64`)
-- ============================================================================

structure LowMmu32 where
  cpu         : CpuPaging
  entries     : Nat → Entry32
  refCount    : BitVec 64 → Nat
  nextFree    : BitVec 64
  tlbCoherent : Bool

def lowMmuOps32 : PagingOps LowMmu32 Entry32 where
  EntryInst := Entry32.Insts.Paging_coreEntry
  cpu := fun hw => ok hw.cpu
  cpu_mut := fun hw => ok (hw.cpu, fun c => { hw with cpu := c })
  read_entry := fun hw idx => ok (hw.entries idx.val)
  write_entry := fun hw idx e =>
    ok (hw.entries idx.val, { hw with
      entries := fun k => if k = idx.val then e else hw.entries k
      tlbCoherent := false })
  get_ref_count := fun hw page => ok (mkRefU32 (hw.refCount page.bv))
  inc_shared_count := fun hw page =>
    ok { hw with refCount := fun p => if p = page.bv then hw.refCount p + 1 else hw.refCount p }
  release_page := fun hw page =>
    ok { hw with refCount := fun p => if p = page.bv then hw.refCount p - 1 else hw.refCount p }
  alloc_page := fun hw =>
    ok (mkPhysU64 hw.nextFree, { hw with nextFree := hw.nextFree + 1#64 })
  copy_to_fresh_page := fun hw _ =>
    ok (mkPhysU64 hw.nextFree, { hw with nextFree := hw.nextFree + 1#64 })
  zero_phys_page := fun hw _ => ok hw
  share_and_copy_from_phys := fun hw _ _ =>
    ok { hw with tlbCoherent := false }
  free_leaf_slice := fun hw child_base epp =>
    ok { hw with
      entries := fun k => if child_base.val ≤ k ∧ k < child_base.val + epp.val then 0#u32 else hw.entries k }
  invlpg := fun hw _ => ok { hw with tlbCoherent := true }
  invalidate_tlb := fun hw => ok { hw with tlbCoherent := true }
  flush_tlb := fun hw => ok { hw with tlbCoherent := true }
  write_cr3 := fun hw _ => ok { hw with tlbCoherent := true }

@[local step] private theorem low32_read (hw : LowMmu32) (idx : Std.Usize) :
    lowMmuOps32.read_entry hw idx ⦃ e => e = hw.entries idx.val ⦄ := by
  simp [lowMmuOps32]
@[local step] private theorem low32_write (hw : LowMmu32) (idx : Std.Usize) (e : Entry32) :
    lowMmuOps32.write_entry hw idx e ⦃ (old, hw') =>
      old = hw.entries idx.val ∧
      hw' = { hw with entries := fun k => if k = idx.val then e else hw.entries k, tlbCoherent := false } ⦄ := by
  simp [lowMmuOps32]
@[local step] private theorem low32_release (hw : LowMmu32) (p : Std.U64) :
    lowMmuOps32.release_page hw p ⦃ hw' =>
      hw' = { hw with refCount := fun q => if q = p.bv then hw.refCount q - 1 else hw.refCount q } ⦄ := by
  simp [lowMmuOps32]
@[local step] private theorem low32_replace_mapping (hw : LowMmu32) (idx : Std.Usize) (e : Entry32) :
    replace_mapping_low Entry32.Insts.Paging_coreEntry lowMmuOps32 hw idx e ⦃ hw' =>
      hw'.entries = (fun k => if k = idx.val then e else hw.entries k) ∧
      hw'.tlbCoherent = false ⦄ := by
  unfold replace_mapping_low
  step*
@[local step] private theorem low32_rc (hw : LowMmu32) (p : Std.U64) :
    lowMmuOps32.get_ref_count hw p ⦃ r => r = mkRefU32 (hw.refCount p.bv) ⦄ := by
  simp [lowMmuOps32]
@[local step] private theorem low32_free_leaf (hw : LowMmu32) (cb epp : Std.Usize) :
    lowMmuOps32.free_leaf_slice hw cb epp ⦃ hw' =>
      hw' = { hw with entries := fun k => if cb.val ≤ k ∧ k < cb.val + epp.val then 0#u32 else hw.entries k } ⦄ := by
  simp [lowMmuOps32]
@[local step] private theorem low32_inv (hw : LowMmu32) :
    lowMmuOps32.invalidate_tlb hw ⦃ hw' => hw' = { hw with tlbCoherent := true } ⦄ := by
  simp [lowMmuOps32]
@[local step] private theorem low32_flush (hw : LowMmu32) :
    lowMmuOps32.flush_tlb hw ⦃ hw' => hw' = { hw with tlbCoherent := true } ⦄ := by
  simp [lowMmuOps32]

structure LowMmu64 where
  cpu         : CpuPaging
  entries     : Nat → Entry64
  refCount    : BitVec 64 → Nat
  nextFree    : BitVec 64
  tlbCoherent : Bool

def lowMmuOps64 : PagingOps LowMmu64 Entry64 where
  EntryInst := Entry64.Insts.Paging_coreEntry
  cpu := fun hw => ok hw.cpu
  cpu_mut := fun hw => ok (hw.cpu, fun c => { hw with cpu := c })
  read_entry := fun hw idx => ok (hw.entries idx.val)
  write_entry := fun hw idx e =>
    ok (hw.entries idx.val, { hw with
      entries := fun k => if k = idx.val then e else hw.entries k
      tlbCoherent := false })
  get_ref_count := fun hw page => ok (mkRefU32 (hw.refCount page.bv))
  inc_shared_count := fun hw page =>
    ok { hw with refCount := fun p => if p = page.bv then hw.refCount p + 1 else hw.refCount p }
  release_page := fun hw page =>
    ok { hw with refCount := fun p => if p = page.bv then hw.refCount p - 1 else hw.refCount p }
  alloc_page := fun hw =>
    ok (mkPhysU64 hw.nextFree, { hw with nextFree := hw.nextFree + 1#64 })
  copy_to_fresh_page := fun hw _ =>
    ok (mkPhysU64 hw.nextFree, { hw with nextFree := hw.nextFree + 1#64 })
  zero_phys_page := fun hw _ => ok hw
  share_and_copy_from_phys := fun hw _ _ =>
    ok { hw with tlbCoherent := false }
  free_leaf_slice := fun hw child_base epp =>
    ok { hw with
      entries := fun k => if child_base.val ≤ k ∧ k < child_base.val + epp.val then 0#u64 else hw.entries k }
  invlpg := fun hw _ => ok { hw with tlbCoherent := true }
  invalidate_tlb := fun hw => ok { hw with tlbCoherent := true }
  flush_tlb := fun hw => ok { hw with tlbCoherent := true }
  write_cr3 := fun hw _ => ok { hw with tlbCoherent := true }

@[local step] private theorem low64_read (hw : LowMmu64) (idx : Std.Usize) :
    lowMmuOps64.read_entry hw idx ⦃ e => e = hw.entries idx.val ⦄ := by
  simp [lowMmuOps64]
@[local step] private theorem low64_write (hw : LowMmu64) (idx : Std.Usize) (e : Entry64) :
    lowMmuOps64.write_entry hw idx e ⦃ (old, hw') =>
      old = hw.entries idx.val ∧
      hw' = { hw with entries := fun k => if k = idx.val then e else hw.entries k, tlbCoherent := false } ⦄ := by
  simp [lowMmuOps64]
@[local step] private theorem low64_release (hw : LowMmu64) (p : Std.U64) :
    lowMmuOps64.release_page hw p ⦃ hw' =>
      hw' = { hw with refCount := fun q => if q = p.bv then hw.refCount q - 1 else hw.refCount q } ⦄ := by
  simp [lowMmuOps64]
@[local step] private theorem low64_replace_mapping (hw : LowMmu64) (idx : Std.Usize) (e : Entry64) :
    replace_mapping_low Entry64.Insts.Paging_coreEntry lowMmuOps64 hw idx e ⦃ hw' =>
      hw'.entries = (fun k => if k = idx.val then e else hw.entries k) ∧
      hw'.tlbCoherent = false ⦄ := by
  unfold replace_mapping_low
  step*
@[local step] private theorem low64_rc (hw : LowMmu64) (p : Std.U64) :
    lowMmuOps64.get_ref_count hw p ⦃ r => r = mkRefU32 (hw.refCount p.bv) ⦄ := by
  simp [lowMmuOps64]
@[local step] private theorem low64_free_leaf (hw : LowMmu64) (cb epp : Std.Usize) :
    lowMmuOps64.free_leaf_slice hw cb epp ⦃ hw' =>
      hw' = { hw with entries := fun k => if cb.val ≤ k ∧ k < cb.val + epp.val then 0#u64 else hw.entries k } ⦄ := by
  simp [lowMmuOps64]
@[local step] private theorem low64_inv (hw : LowMmu64) :
    lowMmuOps64.invalidate_tlb hw ⦃ hw' => hw' = { hw with tlbCoherent := true } ⦄ := by
  simp [lowMmuOps64]
@[local step] private theorem low64_flush (hw : LowMmu64) :
    lowMmuOps64.flush_tlb hw ⦃ hw' => hw' = { hw with tlbCoherent := true } ⦄ := by
  simp [lowMmuOps64]

-- ============================================================================
-- 4. COW Entry Proofs (`cow_entry_e32_core` / `cow_entry_e64_core`)
-- ============================================================================

private theorem entry32_with_hw_writable_bit (e : Entry32) :
    Entry32.Insts.Paging_coreEntry.with_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x2#32) = 0x2#32 ⦄ := by
  have h := entry32_inst_with_hw_writable_spec e
  exact WP.spec_mono h (fun _ h' => h'.1)

private theorem entry32_remap_writable_bit (e : Entry32) (p : Std.U64) :
    Entry32.Insts.Paging_coreEntry.remap_writable_entry e p ⦃ e' => (e'.bv &&& 0x2#32) = 0x2#32 ⦄ := by
  dsimp only [Entry32.Insts.Paging_coreEntry]
  unfold Entry32.Insts.Paging_coreEntry.is_pae ADDR_MASK_32
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step*
  simp only [UScalar.bv_not, *]; bv_decide

private theorem entry64_with_hw_writable_bit (e : Entry64) :
    Entry64.Insts.Paging_coreEntry.with_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x2#64) = 0x2#64 ⦄ := by
  have h := entry64_inst_with_hw_writable_spec e
  exact WP.spec_mono h (fun _ h' => h'.1)

private theorem entry64_remap_writable_bit (e : Entry64) (p : Std.U64) :
    Entry64.Insts.Paging_coreEntry.remap_writable_entry e p ⦃ e' => (e'.bv &&& 0x2#64) = 0x2#64 ⦄ := by
  dsimp only [Entry64.Insts.Paging_coreEntry]
  unfold Entry64.Insts.Paging_coreEntry.raw Entry64.Insts.Paging_coreEntry.is_pae
    Entry64.Insts.Paging_coreEntry.from_raw ADDR_MASK_64
  simp only [↓reduceIte, Std.bind_ok]
  step*
  simp only [UScalar.bv_not, *]; bv_decide

/-- `cow_entry_core` (32-bit) makes `entries[idx]` hardware writable, preserves every
    other slot (`k ≠ idx`), and leaves the TLB coherent (`tlbCoherent = true`). -/
theorem cow_entry_e32_core_spec (idx : Std.Usize) (hw : LowMmu32)
    (hidx : idx.val < 0xC0300) :
    cow_entry_core Entry32.Insts.Paging_coreEntry lowMmuOps32 idx hw ⦃ hw' =>
      ((hw'.entries idx.val).bv &&& 0x2#32) = 0x2#32 ∧
      (∀ k, k ≠ idx.val → hw'.entries k = hw.entries k) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold cow_entry_core
  simp only [lowMmuOps32, Std.bind_ok]
  by_cases hleaf : idx < PAGE_TABLE_BASE_IDX
  · simp only [hleaf, ↓reduceIte]
    unfold cow_leaf
    simp only [Std.bind_ok]
    step as ⟨old_phys, _⟩
    by_cases hrc : mkRefU32 (hw.refCount old_phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        have hrm := entry32_remap_writable_bit (hw.entries idx.val) (mkPhysU64 hw.nextFree)
        step as ⟨e, he_rw⟩
        step as ⟨b1, _⟩
        cases b1 <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hw1 := entry32_with_hw_writable_bit (hw.entries idx.val)
        step as ⟨e, he_rw⟩
        exact ⟨by simpa, fun k hk => by simp [hk]⟩
    · simp only [hrc, ↓reduceIte]
      have hrm := entry32_remap_writable_bit (hw.entries idx.val) (mkPhysU64 hw.nextFree)
      step as ⟨e, he_rw⟩
      step as ⟨b, _⟩
      cases b <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
  · simp only [hleaf, ↓reduceIte]
    step as ⟨old_phys, _⟩
    have hge_base : 0xC0000 ≤ idx.val := by
      have : ¬ (idx.val < 0xC0000) := by
        intro h; exact hleaf (by unfold PAGE_TABLE_BASE_IDX; scalar_tac)
      omega
    by_cases hrc : mkRefU32 (hw.refCount old_phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        unfold PAGE_TABLE_BASE_IDX
        step*
        refine ⟨?_, fun k hk => by simp [hk]⟩
        simp only [↓reduceIte, *]; bv_decide
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hw1 := entry32_with_hw_writable_bit (hw.entries idx.val)
        step as ⟨e, he_rw⟩
        exact ⟨by simpa, fun k hk => by simp [hk]⟩
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step*
      refine ⟨?_, fun k hk => by simp [hk]⟩
      simp only [↓reduceIte, *]; bv_decide

/-- `cow_entry_core` (64-bit) makes `entries[idx]` hardware writable, preserves every
    other slot (`k ≠ idx`), and leaves the TLB coherent (`tlbCoherent = true`). -/
theorem cow_entry_e64_core_spec (idx : Std.Usize) (hw : LowMmu64)
    (hidx : idx.val < 0xC0603) :
    cow_entry_core Entry64.Insts.Paging_coreEntry lowMmuOps64 idx hw ⦃ hw' =>
      ((hw'.entries idx.val).bv &&& 0x2#64) = 0x2#64 ∧
      (∀ k, k ≠ idx.val → hw'.entries k = hw.entries k) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold cow_entry_core
  simp only [lowMmuOps64, Std.bind_ok]
  by_cases hleaf : idx < PAGE_TABLE_BASE_IDX
  · simp only [hleaf, ↓reduceIte]
    unfold cow_leaf
    simp only [Std.bind_ok]
    step as ⟨old_phys, _⟩
    by_cases hrc : mkRefU32 (hw.refCount old_phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        have hrm := entry64_remap_writable_bit (hw.entries idx.val) (mkPhysU64 hw.nextFree)
        step as ⟨e, he_rw⟩
        step as ⟨b1, _⟩
        cases b1 <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hw1 := entry64_with_hw_writable_bit (hw.entries idx.val)
        step as ⟨e, he_rw⟩
        exact ⟨by simpa, fun k hk => by simp [hk]⟩
    · simp only [hrc, ↓reduceIte]
      have hrm := entry64_remap_writable_bit (hw.entries idx.val) (mkPhysU64 hw.nextFree)
      step as ⟨e, he_rw⟩
      step as ⟨b, _⟩
      cases b <;> (simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok]; step*)
  · simp only [hleaf, ↓reduceIte]
    step as ⟨old_phys, _⟩
    have hge_base : 0xC0000 ≤ idx.val := by
      have : ¬ (idx.val < 0xC0000) := by
        intro h; exact hleaf (by unfold PAGE_TABLE_BASE_IDX; scalar_tac)
      omega
    by_cases hrc : mkRefU32 (hw.refCount old_phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        unfold PAGE_TABLE_BASE_IDX
        step*
        refine ⟨?_, fun k hk => by simp [hk]⟩
        simp only [↓reduceIte, *]; bv_decide
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hw1 := entry64_with_hw_writable_bit (hw.entries idx.val)
        step as ⟨e, he_rw⟩
        exact ⟨by simpa, fun k hk => by simp [hk]⟩
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step*
      refine ⟨?_, fun k hk => by simp [hk]⟩
      simp only [↓reduceIte, *]; bv_decide

-- ============================================================================
-- 5. Fork Proofs (`fork_e32_core` / `fork_e64_core`)
-- ============================================================================

private theorem fork_e32_loop_spec (dst : Slice Entry32) (hw : LowMmu32)
    (hlen : 768 ≤ dst.length) :
    fork_core_loop0 Entry32.Insts.Paging_coreEntry lowMmuOps32 dst hw 0xC0000#usize 768#usize 0#usize ⦃ (dst', hw') =>
      dst'.length = dst.length ∧
      (∀ k, k < 768 → dst'.val[k]! = hw'.entries (0xC0000 + k)) ∧
      (∀ k, 0xC0300 ≤ k → hw'.entries k = hw.entries k) ⦄ := by
  unfold fork_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : Slice Entry32 × LowMmu32 × Std.Usize) => 768 - i.val)
    (inv := fun ((d, h, i) : Slice Entry32 × LowMmu32 × Std.Usize) =>
      i.val ≤ 768 ∧ d.length = dst.length ∧
      (∀ k, k < i.val → d.val[k]! = h.entries (0xC0000 + k)) ∧
      (∀ k, 0xC0300 ≤ k → h.entries k = hw.entries k))
  · intro ⟨d, h, i⟩ ⟨hile, hdlen, hdone, hkern⟩
    unfold fork_core_loop0.body
    dsimp only
    by_cases hlt : i < 768#usize
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < 768 := by scalar_tac
      have hi_d : i < d.len := by scalar_tac
      have hi_len : i.val < d.val.length := by change i.val < d.length; omega
      simp only [hi_d, ↓reduceIte, lowMmuOps32, Std.bind_ok]
      step as ⟨i2, hi2⟩
      have hi2_val : i2.val = 0xC0000 + i.val := by scalar_tac
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨e2, _⟩
        step as ⟨p, _⟩
        step as ⟨s, s_post⟩
        step as ⟨i3, hi3⟩
        have hset : s.val = d.val.set i.val e2 := by simp [s_post, Slice.set, Slice.setAtNat]
        refine ⟨by omega, by simpa [s_post], ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
            simp [hi2_val]
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            have hne : 0xC0000 + k ≠ i2.val := by omega
            simp only [hne, ↓reduceIte]
            exact hdone k (by omega)
        · intro k hk
          have hne : k ≠ i2.val := by omega
          simp only [hne, ↓reduceIte]
          exact hkern k hk
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨s, s_post⟩
        step as ⟨i3, hi3⟩
        have hset : s.val = d.val.set i.val (h.entries i2.val) := by
          simp [s_post, Slice.set, Slice.setAtNat]
        refine ⟨by omega, by simpa [s_post], ?_, hkern, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some, hi2_val]
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hieq : i.val = 768 := by scalar_tac
      exact ⟨hdlen, fun k hk => hdone k (by omega), hkern⟩
  · exact ⟨by scalar_tac, rfl, fun _ h => by scalar_tac, fun _ _ => rfl⟩

/-- Legacy 32-bit `fork_core`:
    - Copies every user root slot `PD[0..768]` into `dst[0..768]`.
    - Leaves every kernel entry (`k ≥ 0xC0300`, i.e., `recursive_idx`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem fork_e32_core_spec (dst : Slice Entry32) (hw : LowMmu32) (hlen : 768 ≤ dst.length) :
    fork_core Entry32.Insts.Paging_coreEntry lowMmuOps32 dst hw ⦃ (dst', hw') =>
      (∀ k, k < 768 → dst'.val[k]! = hw'.entries (0xC0000 + k)) ∧
      (∀ k, 0xC0300 ≤ k → hw'.entries k = hw.entries k) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold fork_core
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩
  subst hepp
  have hroot := root_base_legacy
  step as ⟨root, hroot_eq⟩
  subst hroot_eq
  have hrec := rec_idx_legacy
  step as ⟨rec_idx, hrec_eq⟩
  subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 768#usize := by scalar_tac
  subst huc_eq
  have hL := fork_e32_loop_spec dst hw hlen
  step as ⟨dst1, hw1, _, husr, hkern⟩
  step as ⟨hw2, hhw2⟩
  subst hhw2
  exact ⟨husr, hkern, rfl⟩

private theorem fork_e64_loop0_spec (dst : Slice Entry64) (hw : LowMmu64)
    (hlen : 3 ≤ dst.length) :
    fork_core_loop0 Entry64.Insts.Paging_coreEntry lowMmuOps64 dst hw 0xC0600#usize 3#usize 0#usize ⦃ (dst', hw') =>
      dst'.length = dst.length ∧
      hw'.cpu = hw.cpu ∧
      (∀ k, k < 3 → dst'.val[k]! = hw'.entries (0xC0600 + k)) ∧
      (∀ k, 0xC0603 ≤ k → hw'.entries k = hw.entries k) ⦄ := by
  unfold fork_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, _, i) : Slice Entry64 × LowMmu64 × Std.Usize) => 3 - i.val)
    (inv := fun ((d, h, i) : Slice Entry64 × LowMmu64 × Std.Usize) =>
      i.val ≤ 3 ∧ d.length = dst.length ∧ h.cpu = hw.cpu ∧
      (∀ k, k < i.val → d.val[k]! = h.entries (0xC0600 + k)) ∧
      (∀ k, 0xC0603 ≤ k → h.entries k = hw.entries k))
  · intro ⟨d, h, i⟩ ⟨hile, hdlen, hcpu, hdone, hkern⟩
    unfold fork_core_loop0.body
    dsimp only
    by_cases hlt : i < 3#usize
    · simp only [hlt, ↓reduceIte]
      have hilt : i.val < 3 := by scalar_tac
      have hi_d : i < d.len := by scalar_tac
      have hi_len : i.val < d.val.length := by change i.val < d.length; omega
      simp only [hi_d, ↓reduceIte, lowMmuOps64, Std.bind_ok]
      step as ⟨i2, hi2⟩
      have hi2_val : i2.val = 0xC0600 + i.val := by scalar_tac
      step as ⟨b, _⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨e2, _⟩
        step as ⟨p, _⟩
        step as ⟨s, s_post⟩
        step as ⟨i3, hi3⟩
        have hset : s.val = d.val.set i.val e2 := by simp [s_post, Slice.set, Slice.setAtNat]
        refine ⟨by omega, by simpa [s_post], hcpu, ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some]
            simp [hi2_val]
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            have hne : 0xC0600 + k ≠ i2.val := by omega
            simp only [hne, ↓reduceIte]
            exact hdone k (by omega)
        · intro k hk
          have hne : k ≠ i2.val := by omega
          simp only [hne, ↓reduceIte]
          exact hkern k hk
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨s, s_post⟩
        step as ⟨i3, hi3⟩
        have hset : s.val = d.val.set i.val (h.entries i2.val) := by
          simp [s_post, Slice.set, Slice.setAtNat]
        refine ⟨by omega, by simpa [s_post], hcpu, ?_, hkern, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hi_len, Option.getD_some, hi2_val]
          · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hieq : i.val = 3 := by scalar_tac
      exact ⟨hdlen, hcpu, fun k hk => hdone k (by omega), hkern⟩
  · exact ⟨by scalar_tac, rfl, rfl, fun _ h => by scalar_tac, fun _ _ => rfl⟩

private theorem fork_e64_loop1_spec (hw : LowMmu64) :
    fork_core_loop1 Entry64.Insts.Paging_coreEntry lowMmuOps64 hw 0xC0600#usize 3#usize 0#usize ⦃ hw' =>
      (∀ k, k < 3 → ((hw'.entries (0xC0600 + k)).bv &&& 0x1#64) ≠ 0#64 →
        ((hw'.entries (0xC0600 + k)).bv &&& 0x2#64) = 0x2#64) ∧
      (∀ k, 0xC0603 ≤ k → hw'.entries k = hw.entries k) ⦄ := by
  unfold fork_core_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, j) : LowMmu64 × Std.Usize) => 3 - j.val)
    (inv := fun ((h, j) : LowMmu64 × Std.Usize) =>
      j.val ≤ 3 ∧
      (∀ k, k < j.val → ((h.entries (0xC0600 + k)).bv &&& 0x1#64) ≠ 0#64 →
        ((h.entries (0xC0600 + k)).bv &&& 0x2#64) = 0x2#64) ∧
      (∀ k, 0xC0603 ≤ k → h.entries k = hw.entries k))
  · intro ⟨h, j⟩ ⟨hjle, hdone, hkern⟩
    unfold fork_core_loop1.body
    dsimp only
    by_cases hlt : j < 3#usize
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < 3 := by scalar_tac
      step as ⟨i, hi⟩
      have hival : i.val = 0xC0600 + j.val := by scalar_tac
      step as ⟨e, he⟩
      subst he
      step as ⟨b, hb_post⟩
      cases b with
      | true =>
        simp only [↓reduceIte]
        step as ⟨brw, hbrw⟩
        cases brw with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          step with cow_entry_e64_core_spec i h (by omega) as ⟨h1, h1_rw, h1_other, _⟩
          step as ⟨j1, hj1⟩
          refine ⟨by omega, ?_, ?_, by omega⟩
          · intro k hk hp
            by_cases hkj : k = j.val
            · subst hkj; rw [← hival]; exact h1_rw
            · rw [h1_other (0xC0600 + k) (by omega)] at hp ⊢
              exact hdone k (by omega) hp
          · intro k hk
            rw [h1_other k (by omega)]
            exact hkern k hk
        | true =>
          simp only [↓reduceIte]
          step as ⟨j1, hj1⟩
          refine ⟨by omega, ?_, hkern, by omega⟩
          intro k hk hp
          by_cases hkj : k = j.val
          · subst hkj
            rw [← hival]
            have hne : (h.entries i.val).bv &&& 0x2#64 ≠ 0#64 := by
              have : ((h.entries i.val).bv &&& 0x2#64 != 0#64) = true := by simpa using hbrw.symm
              simpa [bne_iff_ne] using this
            bv_decide
          · exact hdone k (by omega) hp
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step as ⟨j1, hj1⟩
        refine ⟨by omega, ?_, hkern, by omega⟩
        intro k hk hp
        by_cases hkj : k = j.val
        · subst hkj
          exfalso
          rw [← hival] at hp
          have : ((h.entries i.val).bv &&& 0x1#64 != 0#64) = false := by
            simpa using hb_post.symm
          exact hp (by simpa [bne_iff_ne] using this)
        · exact hdone k (by omega) hp
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      have hjeq : j.val = 3 := by scalar_tac
      exact ⟨fun k hk => hdone k (by omega), hkern⟩
  · exact ⟨by scalar_tac, fun _ h => by scalar_tac, fun _ _ => rfl⟩

/-- PAE/Compat 64-bit `fork_core`:
    - In PAE mode (`is_pae_mode = true`), eagerly deshares every present parent `PDPT[0..3]`
      entry so `READ_WRITE = 1`.
    - Leaves every kernel entry (`k ≥ 0xC0603`, i.e., `recursive_idx`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem fork_e64_core_spec (dst : Slice Entry64) (hw : LowMmu64)
    (hlen : 3 ≤ dst.length) :
    fork_core Entry64.Insts.Paging_coreEntry lowMmuOps64 dst hw ⦃ (_, hw') =>
      (hw.cpu.mode = CoreCpuMode.Pae →
        ∀ k, k < 3 → ((hw'.entries (0xC0600 + k)).bv &&& 0x1#64) ≠ 0#64 →
          ((hw'.entries (0xC0600 + k)).bv &&& 0x2#64) = 0x2#64) ∧
      (∀ k, 0xC0603 ≤ k → hw'.entries k = hw.entries k) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold fork_core
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩
  subst hepp
  have hroot := root_base_pae
  step as ⟨root, hroot_eq⟩
  subst hroot_eq
  have hrec := rec_idx_pae
  step as ⟨rec_idx, hrec_eq⟩
  subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 3#usize := by scalar_tac
  subst huc_eq
  have hL0 := fork_e64_loop0_spec dst hw hlen
  step as ⟨dst1, hw1, _, hcpu1, _, hkern1⟩
  step as ⟨hw2, hhw2⟩
  subst hhw2
  have hcpu_step : lowMmuOps64.cpu { hw1 with tlbCoherent := true } ⦃ c => c = hw1.cpu ⦄ := by
    simp [lowMmuOps64]
  step as ⟨cp, hcp⟩
  subst hcp
  cases hmode : hw1.cpu.mode with
  | Pae =>
    have hpeq : CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq CoreCpuMode.Pae CoreCpuMode.Pae = ok true := by
      simp [CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq]
    simp only [hpeq, ↓reduceIte, Std.bind_ok]
    step with fork_e64_loop1_spec { hw1 with tlbCoherent := true } as ⟨hw3, hpae, hkern3⟩
    step as ⟨hw4, hhw4⟩
    subst hhw4
    exact ⟨fun _ => hpae, fun k hk => (hkern3 k hk).trans (hkern1 k hk), rfl⟩
  | Legacy =>
    have hpeq : CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq CoreCpuMode.Legacy CoreCpuMode.Pae = ok false := by
      simp [CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq, CoreCpuMode.read_discriminant]
    simp only [hpeq, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    step as ⟨hw3, hhw3⟩
    subst hhw3
    exact ⟨(fun h => by rw [← hcpu1, hmode] at h; cases h), hkern1, rfl⟩
  | Compat =>
    have hpeq : CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq CoreCpuMode.Compat CoreCpuMode.Pae = ok false := by
      simp [CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq, CoreCpuMode.read_discriminant]
    simp only [hpeq, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    step as ⟨hw3, hhw3⟩
    subst hhw3
    exact ⟨(fun h => by rw [← hcpu1, hmode] at h; cases h), hkern1, rfl⟩

-- ============================================================================
-- 6. Recursive Teardown Proofs (`free_user_e32_core` / `free_user_e64_core`)
-- ============================================================================

private theorem free_pt_e32_spec (pt_idx : Std.Usize) (hw : LowMmu32)
    (hlo : 0xC0000 ≤ pt_idx.val) (hhi : pt_idx.val < 0xC0300) :
    free_pt_core Entry32.Insts.Paging_coreEntry lowMmuOps32 pt_idx hw ⦃ hw' =>
      ((hw'.entries pt_idx.val).bv &&& 0x1#32) = 0#32 ∧
      (∀ k, 0xC0000 ≤ k → k ≠ pt_idx.val → hw'.entries k = hw.entries k) ⦄ := by
  unfold free_pt_core
  step as ⟨cur, hcur⟩
  subst hcur
  step as ⟨b, hb_post⟩
  cases b with
  | true =>
    simp only [↓reduceIte]
    step as ⟨phys, _⟩
    step as ⟨rc, hrc_eq⟩
    subst hrc_eq
    by_cases hrc : mkRefU32 (hw.refCount phys.bv) = 1#u32
    · simp only [hrc, ↓reduceIte]
      unfold PAGE_TABLE_BASE_IDX
      step as ⟨brw, _⟩
      cases brw with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        step with entry32_with_hw_writable_bit (hw.entries pt_idx.val) as ⟨e, _⟩
        step as ⟨hw1a, _, hhw1a⟩; rcases hw1a with ⟨_, hw1a⟩; dsimp only at hhw1a; subst hhw1a
        step as ⟨hw1b, hhw1b⟩; subst hhw1b
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i4, hi4⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 1024 := by scalar_tac
        step as ⟨hw2, hhw2⟩; subst hhw2
        step as ⟨z0, hz0⟩; subst hz0
        step as ⟨hw3, hhw3, _⟩; simp only [hhw3]
        refine ⟨by simp, fun k hk hne => ?_⟩
        simp only [hne, ↓reduceIte]
        have hnot : ¬ (cb.val ≤ k ∧ k < cb.val + 1024) := by omega
        simp [hnot]
      | true =>
        simp only [↓reduceIte]
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i4, hi4⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 1024 := by scalar_tac
        step as ⟨hw2, hhw2⟩; subst hhw2
        step as ⟨z0, hz0⟩; subst hz0
        step as ⟨hw3, hhw3, _⟩; simp only [hhw3]
        refine ⟨by simp, fun k hk hne => ?_⟩
        simp only [hne, ↓reduceIte]
        have hnot : ¬ (cb.val ≤ k ∧ k < cb.val + 1024) := by omega
        simp [hnot]
    · simp only [hrc, ↓reduceIte]
      step as ⟨z0, hz0⟩; subst hz0
      step as ⟨hw1, hhw1, _⟩; simp only [hhw1]
      exact ⟨by simp, fun k _ hne => by simp [hne]⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    refine ⟨?_, fun _ _ _ => trivial⟩
    have : ((hw.entries pt_idx.val).bv &&& 0x1#32 != 0#32) = false := by
      simpa using hb_post.symm
    simpa [bne_iff_ne] using this

/-- Legacy 32-bit `free_user_core`:
    - Clears every user root slot `PD[0..768]` to non-present.
    - Leaves every kernel entry (`k ≥ 0xC0300`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem free_user_e32_core_spec (hw : LowMmu32) :
    free_user_core Entry32.Insts.Paging_coreEntry lowMmuOps32 hw ⦃ hw' =>
      (∀ k, k < 768 → ((hw'.entries (0xC0000 + k)).bv &&& 0x1#32) = 0#32) ∧
      (∀ k, 0xC0300 ≤ k → hw'.entries k = hw.entries k) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold free_user_core
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩
  subst hepp
  have hroot := root_base_legacy
  step as ⟨root, hroot_eq⟩
  subst hroot_eq
  have hrec := rec_idx_legacy
  step as ⟨rec_idx, hrec_eq⟩
  subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 768#usize := by scalar_tac
  subst huc_eq
  have hL :
      free_user_core_loop Entry32.Insts.Paging_coreEntry lowMmuOps32 false hw 0xC0000#usize 768#usize 0#usize ⦃ hw1 =>
        (∀ k, k < 768 → ((hw1.entries (0xC0000 + k)).bv &&& 0x1#32) = 0#32) ∧
        (∀ k, 0xC0300 ≤ k → hw1.entries k = hw.entries k) ⦄ := by
    unfold free_user_core_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : LowMmu32 × Std.Usize) => 768 - i.val)
      (inv := fun ((h, i) : LowMmu32 × Std.Usize) =>
        i.val ≤ 768 ∧
        (∀ k, k < i.val → ((h.entries (0xC0000 + k)).bv &&& 0x1#32) = 0#32) ∧
        (∀ k, 0xC0300 ≤ k → h.entries k = hw.entries k))
    · intro ⟨h, i⟩ ⟨hile, hdone, hkern⟩
      unfold free_user_core_loop.body
      dsimp only
      by_cases hlt : i < 768#usize
      · simp only [hlt, Bool.false_eq_true, ↓reduceIte]
        have hilt : i.val < 768 := by scalar_tac
        step as ⟨i1, hi1⟩
        have hi1_val : i1.val = 0xC0000 + i.val := by scalar_tac
        have hPt := free_pt_e32_spec i1 h (by omega) (by omega)
        step as ⟨h1, h1_clr, h1_pres⟩
        step as ⟨i2, hi2⟩
        refine ⟨by omega, ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki; rw [← hi1_val]; exact h1_clr
          · rw [h1_pres (0xC0000 + k) (by omega) (by omega)]
            exact hdone k (by omega)
        · intro k hk
          rw [h1_pres k (by omega) (by omega)]
          exact hkern k hk
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
        simp only [WP.spec_ok]
        have hieq : i.val = 768 := by scalar_tac
        exact ⟨fun k hk => hdone k (by omega), hkern⟩
    · exact ⟨by scalar_tac, fun _ h => by scalar_tac, fun _ _ => rfl⟩
  step as ⟨hw1, husr, hkern⟩
  simp only [lowMmuOps32, WP.spec_ok]
  exact ⟨husr, hkern, trivial⟩

private theorem free_pt_e64_spec (pt_idx : Std.Usize) (hw : LowMmu64)
    (hlo : 0xC0000 ≤ pt_idx.val) (hhi : pt_idx.val < 0xC0600) :
    free_pt_core Entry64.Insts.Paging_coreEntry lowMmuOps64 pt_idx hw ⦃ hw' =>
      ∀ k, 0xC0600 ≤ k → hw'.entries k = hw.entries k ⦄ := by
  unfold free_pt_core
  step as ⟨cur, hcur⟩; subst hcur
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
        step with entry64_with_hw_writable_bit (hw.entries pt_idx.val) as ⟨e, _⟩
        step as ⟨hw1a, _, hhw1a⟩; rcases hw1a with ⟨_, hw1a⟩; dsimp only at hhw1a; subst hhw1a
        step as ⟨hw1b, hhw1b⟩; subst hhw1b
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 512 := by scalar_tac
        step as ⟨hw2, hhw2⟩; subst hhw2
        step as ⟨z0, hz0⟩; subst hz0
        step as ⟨hw3, hhw3, _⟩; simp only [hhw3]
        rename_i k hk
        have hne : k ≠ pt_idx.val := by omega
        have hnot : ¬ (cb.val ≤ k ∧ k < cb.val + 512) := by omega
        simp [hne, hnot]
      | true =>
        simp only [↓reduceIte]
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pt_idx.val - 0xC0000) * 512 := by scalar_tac
        step as ⟨hw2, hhw2⟩; subst hhw2
        step as ⟨z0, hz0⟩; subst hz0
        step as ⟨hw3, hhw3, _⟩; simp only [hhw3]
        rename_i k hk
        have hne : k ≠ pt_idx.val := by omega
        have hnot : ¬ (cb.val ≤ k ∧ k < cb.val + 512) := by omega
        simp [hne, hnot]
    · simp only [hrc, ↓reduceIte]
      step as ⟨z0, hz0⟩; subst hz0
      step as ⟨hw1, hhw1, _⟩; simp only [hhw1]
      rename_i k hk
      have hne : k ≠ pt_idx.val := by omega
      simp [hne]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    exact fun _ _ => trivial

private theorem free_pd_e64_loop_spec (child_base : Std.Usize) (hw : LowMmu64)
    (hlo : 0xC0000 ≤ child_base.val) (hhi : child_base.val + 512 ≤ 0xC0600) :
    free_pd_core_loop Entry64.Insts.Paging_coreEntry lowMmuOps64 hw 512#usize child_base 0#usize ⦃ hw' =>
      ∀ k, 0xC0600 ≤ k → hw'.entries k = hw.entries k ⦄ := by
  unfold free_pd_core_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, j) : LowMmu64 × Std.Usize) => 512 - j.val)
    (inv := fun ((h, j) : LowMmu64 × Std.Usize) =>
      j.val ≤ 512 ∧ (∀ k, 0xC0600 ≤ k → h.entries k = hw.entries k))
  · intro ⟨h, j⟩ ⟨hjle, hpres⟩
    unfold free_pd_core_loop.body
    dsimp only
    by_cases hlt : j < 512#usize
    · simp only [hlt, ↓reduceIte]
      have hjlt : j.val < 512 := by scalar_tac
      step as ⟨i, hi⟩
      have hival : i.val = child_base.val + j.val := by scalar_tac
      have hPt := free_pt_e64_spec i h (by omega) (by omega)
      step as ⟨h1, h1_pres⟩
      step as ⟨j1, hj1⟩
      exact ⟨by omega, fun k hk => (h1_pres k hk).trans (hpres k hk), by omega⟩
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
      simp only [WP.spec_ok]
      exact hpres
  · exact ⟨by scalar_tac, fun _ _ => rfl⟩

private theorem free_pd_e64_spec (pd_idx : Std.Usize) (hw : LowMmu64)
    (hlo : 0xC0600 ≤ pd_idx.val) (hhi : pd_idx.val < 0xC0603) :
    free_pd_core Entry64.Insts.Paging_coreEntry lowMmuOps64 pd_idx hw ⦃ hw' =>
      ((hw'.entries pd_idx.val).bv &&& 0x1#64) = 0#64 ∧
      (∀ k, 0xC0600 ≤ k → k ≠ pd_idx.val → hw'.entries k = hw.entries k) ⦄ := by
  unfold free_pd_core
  step as ⟨cur, hcur⟩; subst hcur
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
        step with entry64_with_hw_writable_bit (hw.entries pd_idx.val) as ⟨e, _⟩
        step as ⟨hw1a, _, hhw1a⟩; rcases hw1a with ⟨_, hw1a⟩; dsimp only at hhw1a; subst hhw1a
        step as ⟨hw1b, hhw1b⟩; subst hhw1b
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pd_idx.val - 0xC0000) * 512 := by scalar_tac
        step with free_pd_e64_loop_spec cb
          { hw with
            entries := fun k => if k = pd_idx.val then e else hw.entries k
            tlbCoherent := true } (by omega) (by omega) as ⟨hw2, h2_pres⟩
        step as ⟨z0, hz0⟩; subst hz0
        step as ⟨hw3, hhw3, _⟩; simp only [hhw3]
        refine ⟨by simp, fun k hk hne => ?_⟩
        simp only [hne, ↓reduceIte]
        rw [h2_pres k hk]
        simp [hne]
      | true =>
        simp only [↓reduceIte]
        step as ⟨epp, hepp⟩; subst hepp
        step as ⟨i3, hi3⟩
        step as ⟨cb, hcb⟩
        have hcb_val : cb.val = (pd_idx.val - 0xC0000) * 512 := by scalar_tac
        step with free_pd_e64_loop_spec cb hw (by omega) (by omega) as ⟨hw2, h2_pres⟩
        step as ⟨z0, hz0⟩; subst hz0
        step as ⟨hw3, hhw3, _⟩; simp only [hhw3]
        refine ⟨by simp, fun k hk hne => ?_⟩
        simp only [hne, ↓reduceIte]
        exact h2_pres k hk
    · simp only [hrc, ↓reduceIte]
      step as ⟨z0, hz0⟩; subst hz0
      step as ⟨hw1, hhw1, _⟩; simp only [hhw1]
      exact ⟨by simp, fun k _ hne => by simp [hne]⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
    refine ⟨?_, fun _ _ _ => trivial⟩
    have : ((hw.entries pd_idx.val).bv &&& 0x1#64 != 0#64) = false := by
      simpa using hb_post.symm
    simpa [bne_iff_ne] using this

/-- PAE/Compat 64-bit `free_user_core`:
    - Clears every low user root slot `PDPT[0..3]` to non-present.
    - Leaves every kernel entry (`k ≥ 0xC0603`) completely untouched.
    - Leaves `tlbCoherent = true`. -/
theorem free_user_e64_core_spec (hw : LowMmu64) :
    free_user_core Entry64.Insts.Paging_coreEntry lowMmuOps64 hw ⦃ hw' =>
      (∀ k, k < 3 → ((hw'.entries (0xC0600 + k)).bv &&& 0x1#64) = 0#64) ∧
      (∀ k, 0xC0603 ≤ k → hw'.entries k = hw.entries k) ∧
      hw'.tlbCoherent = true ⦄ := by
  unfold free_user_core
  step as ⟨bpae, hbpae⟩
  subst hbpae
  simp only [↓reduceIte, Std.bind_ok]
  step as ⟨epp, hepp⟩
  subst hepp
  have hroot := root_base_pae
  step as ⟨root, hroot_eq⟩
  subst hroot_eq
  have hrec := rec_idx_pae
  step as ⟨rec_idx, hrec_eq⟩
  subst hrec_eq
  step as ⟨uc, huc⟩
  have huc_eq : uc = 3#usize := by scalar_tac
  subst huc_eq
  have hL :
      free_user_core_loop Entry64.Insts.Paging_coreEntry lowMmuOps64 true hw 0xC0600#usize 3#usize 0#usize ⦃ hw1 =>
        (∀ k, k < 3 → ((hw1.entries (0xC0600 + k)).bv &&& 0x1#64) = 0#64) ∧
        (∀ k, 0xC0603 ≤ k → hw1.entries k = hw.entries k) ⦄ := by
    unfold free_user_core_loop
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : LowMmu64 × Std.Usize) => 3 - i.val)
      (inv := fun ((h, i) : LowMmu64 × Std.Usize) =>
        i.val ≤ 3 ∧
        (∀ k, k < i.val → ((h.entries (0xC0600 + k)).bv &&& 0x1#64) = 0#64) ∧
        (∀ k, 0xC0603 ≤ k → h.entries k = hw.entries k))
    · intro ⟨h, i⟩ ⟨hile, hdone, hkern⟩
      unfold free_user_core_loop.body
      dsimp only
      by_cases hlt : i < 3#usize
      · simp only [hlt, ↓reduceIte]
        have hilt : i.val < 3 := by scalar_tac
        step as ⟨i1, hi1⟩
        have hi1_val : i1.val = 0xC0600 + i.val := by scalar_tac
        have hPd := free_pd_e64_spec i1 h (by omega) (by omega)
        step as ⟨h1, h1_clr, h1_pres⟩
        step as ⟨i2, hi2⟩
        refine ⟨by omega, ?_, ?_, by omega⟩
        · intro k hk
          by_cases hki : k = i.val
          · subst hki; rw [← hi1_val]; exact h1_clr
          · rw [h1_pres (0xC0600 + k) (by omega) (by omega)]
            exact hdone k (by omega)
        · intro k hk
          rw [h1_pres k (by omega) (by omega)]
          exact hkern k hk
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hlt)]
        simp only [WP.spec_ok]
        have hieq : i.val = 3 := by scalar_tac
        exact ⟨fun k hk => hdone k (by omega), hkern⟩
    · exact ⟨by scalar_tac, fun _ h => by scalar_tac, fun _ _ => rfl⟩
  step as ⟨hw1, husr, hkern⟩
  simp only [lowMmuOps64, WP.spec_ok]
  exact ⟨husr, hkern, trivial⟩

end X86.LowMmu
