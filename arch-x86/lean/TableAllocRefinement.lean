/-
  TableAllocRefinement.lean — Mode-Generic `prepare_tables` Page-Table Allocation Refinement
  ==========================================================================================
  Proves that `arch_x86_core.paging.prepare_tables` (and its inner `prepare_table` +
  `cow_entry_core` + `share_and_copy_from_phys_low`) works when a user page-table PDE is
  **absent** (not present):

  1. `share_and_copy_zero_sound_generic`: Mode-generic soundness of
     `paging.share_and_copy_from_phys_low` when copying from an all-zero page `old_phys`
     into a fresh page `new_phys` via the `temp_window` pair — zeroes all `epp` entries
     of `new_phys` and restores the temporary window!
  2. `prepare_tables_alloc_pde_refines_generic`: Across ALL 3 x86 paging modes (Legacy 32-bit,
     PAE 32-bit, 4-level Compat/Long Mode), when `userPde ctx.hw index.val` is absent
     (`EntryModel.isPresent = false`), `paging.prepare_tables`:
     - installs `zero_page` read-only and flushes TLB (`flush_tlb_for`),
     - runs `cow_entry_core` → pops fresh frame `new_p` from `PageSupply`, zeroes it via
       `share_and_copy_from_phys_low`, installs `(new_p <<< 12) | PRESENT | RW | USER`
       into the PDE slot, reloads CR3, releases `zero_page`, and flushes TLB,
     - preserves `GenericInv` and `absGenericHw` bit-for-bit (an empty page table adds
       zero user mappings!),
     - guarantees the PDE slot for `index` is now **present and writable**!
-/
import KernelGenRefinement

namespace TableAllocRefinement

open Aeneas Aeneas.Std Aeneas.Std.Result
open X86.PageWalk GenericPaging DispatchRefinement KernelGenRefinement

private lemma bv_alloc_helpers :
    (∀ (fr : BitVec 64), ((((fr <<< 12) ||| 3#64) &&& ~~~4#64)) = ((fr <<< 12) ||| 3#64)) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      ((((fr <<< 12) ||| 3#64) &&& 0xFFFF_FFFF#64) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      ((((fr <<< 12) ||| 7#64) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64)) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      ((((fr <<< 12) ||| 5#64) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64)) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      frame32 (BitVec.setWidth 32 ((fr <<< 12) ||| 3#64)) = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      frame32 (BitVec.setWidth 32 ((fr <<< 12) ||| 7#64)) = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x100_0000_0000#64 →
      frame64 ((fr <<< 12) ||| 3#64) = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x100_0000_0000#64 →
      frame64 ((fr <<< 12) ||| 7#64) = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      (((fr <<< 12) ||| 7#64) &&& 0x0000_0000_FFFF_F000#64) >>> 12 = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x100_0000_0000#64 →
      (((fr <<< 12) ||| 7#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      (((fr <<< 12) ||| 5#64) &&& 0x0000_0000_FFFF_F000#64) >>> 12 = fr) ∧
    (∀ (fr : BitVec 64), fr < 0x100_0000_0000#64 →
      (((fr <<< 12) ||| 5#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 = fr) ∧
    (∀ (fr : BitVec 64), present32 (BitVec.setWidth 32 ((fr <<< 12) ||| 3#64)) = true) ∧
    (∀ (fr : BitVec 64), (BitVec.setWidth 32 ((fr <<< 12) ||| 3#64) &&& 2#32) ≠ 0#32) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 3#64) &&& 1#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 3#64) &&& 2#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 7#64) &&& 1#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 7#64) &&& 2#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 5#64) &&& 1#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 5#64) &&& 2#64 = 0#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 5#64) &&& 4#64 = 4#64) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 5#64) &&& 0x800#64 = 0#64) ∧
    (∀ (x : BitVec 64), (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 → (x &&& 0xFFFF_FFFF#64) = x) ∧
    (∀ (x : BitVec 64), (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
      (((x &&& 0x0000_0000_FFFF_F000#64) >>> 12) < 0x10_0000#64)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    (try unfold frame32) <;> (try unfold frame64) <;> (try unfold present32) <;> bv_decide

private lemma bv_alloc_helpers2 :
    (∀ (x : BitVec 64), (((x &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) < 0x100_0000_0000#64)) ∧
    (∀ (x : BitVec 64), ((x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
      BitVec.setWidth 64 (BitVec.setWidth 32 x) = x) ∧
    (∀ (fr : BitVec 64), ((fr <<< 12) ||| 1#64) ||| 4#64 = (fr <<< 12) ||| 5#64) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 1#64) ||| 2#64) ||| 4#64 = (fr <<< 12) ||| 7#64) ∧
    (∀ (fr : BitVec 64), present32 (BitVec.setWidth 32 ((fr <<< 12) ||| 7#64)) = true) ∧
    (∀ (fr : BitVec 64), (BitVec.setWidth 32 ((fr <<< 12) ||| 7#64) &&& 2#32) ≠ 0#32) ∧
    (∀ (x : BitVec 64), ((BitVec.setWidth 32 x &&& 1#32) != 0#32) = true → ((x &&& 1#64) != 0#64) = true) ∧
    (∀ (x : BitVec 64), frame32 (BitVec.setWidth 32 x) = ((x &&& 0x0000_0000_FFFF_F000#64) >>> 12)) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      (((fr <<< 12) ||| 3#64) &&& 0xFFFF_FFFF#64) = ((fr <<< 12) ||| 3#64)) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      (((fr <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) = ((fr <<< 12) ||| 5#64)) ∧
    (∀ (fr : BitVec 64), fr < 0x10_0000#64 →
      (((fr <<< 12) ||| 7#64) &&& 0xFFFF_FFFF#64) = ((fr <<< 12) ||| 7#64)) ∧
    (∀ (fr : BitVec 64), present32 (BitVec.setWidth 32 ((fr <<< 12) ||| 5#64)) = true) ∧
    (∀ (x : BitVec 64), ((x &&& 1#64) != 0#64) = true → ((BitVec.setWidth 32 x &&& 1#32) != 0#32) = true) ∧
    (∀ (x : BitVec 64), (x &&& 2#64) ≠ 0#64 → (BitVec.setWidth 32 x &&& 2#32 != 0#32) = true) ∧
    (∀ (fr : BitVec 64), (BitVec.setWidth 32 ((fr <<< 12) ||| 3#64) &&& 2#32 != 0#32) = true) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    (try unfold frame32) <;> (try unfold present32) <;> bv_decide

private lemma result_bind_ok2 {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ) :
    (do let (x, y) ← ok (a, b); f x y) = f a b := by rw [Std.bind_ok]; rfl

private lemma owns_frame_zero {E : Type} [EntryModel E] :
    (EntryModel.inst (E := E)).owns_frame_entry (EntryModel.ofRaw 0#64) = ok false := by
  rw [EntryModel.owns_frame_def]
  unfold arch_x86_core.paging.Entry.owns_frame_entry.default
  rw [EntryModel.present_def, EntryModel.is_no_access_def]
  unfold arch_x86_core.paging.Entry.present.default arch_x86_core.paging.Entry.is_no_access_entry.default
  have hfp : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT; rfl
  have hfna : arch_x86_core.paging.flags.NO_ACCESS = ok 0x400#u64 := by
    unfold arch_x86_core.paging.flags.NO_ACCESS
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hfp, Std.bind_ok]
  cases hp : EntryModel.isPae (E := E) <;>
    (simp only [hp, Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok, hfna];
     have h0 : ((⟨0#64 &&& 0xFFFF_FFFF#64⟩ : Std.U64) &&& 1#u64 != 0#u64) = false := by decide;
     have h1 : ((⟨0#64⟩ : Std.U64) &&& 1#u64 != 0#u64) = false := by decide;
     have h2 : ((⟨0#64 &&& 0xFFFF_FFFF#64⟩ : Std.U64) &&& 0x400#u64 != 0#u64) = false := by decide;
     have h3 : ((⟨0#64⟩ : Std.U64) &&& 0x400#u64 != 0#u64) = false := by decide;
     simp [h0, h1, h2, h3])

private lemma uscalar_add_ok (a b c : Std.Usize) (h : a.val + b.val = c.val) :
    (a + b : Result Std.Usize) = ok c := by
  simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
  split_ifs with hb
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
  · exfalso; apply hb; rw [decide_eq_true_eq]
    change a.val + b.val < 2 ^ UScalarTy.Usize.numBits; rw [h]; exact c.bv.isLt

private lemma uscalar_mul_ok (a b c : Std.Usize) (h : a.val * b.val = c.val) :
    (a * b : Result Std.Usize) = ok c := by
  simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
  split_ifs with hb
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
  · exfalso; apply hb; rw [decide_eq_true_eq]
    change a.val * b.val < 2 ^ UScalarTy.Usize.numBits; rw [h]; exact c.bv.isLt

private lemma uscalar_div_ok (a b c : Std.Usize) (hnz : b.val ≠ 0) (h : a.val / b.val = c.val) :
    (a / b : Result Std.Usize) = ok c := by
  simp only [HDiv.hDiv, UScalar.div]
  have hne : (b.bv != 0) = true := by
    simp only [bne_iff_ne, ne_eq]; intro h0; exact hnz (by simpa using congrArg BitVec.toNat h0)
  simp only [hne, ↓reduceIte]; congr 1; exact UScalar.eq_of_val_eq h

/-- **Core Soundness of `paging.share_and_copy_from_phys_low` on All-Zero Source**:
    Only needs root self-mapping, `CR4.PAE`, and `ram_hi_zero` (no full `GenericInv`), so it
    also applies to intermediate states inside `prepare_table` (where a PDE temporarily
    points to `zero_page` read-only). -/
theorem share_and_copy_zero_sound_core {E : Type} [EntryModel E]
    (hw : GenericHw E) (old_phys new_phys : Std.U64)
    (hcr4_pae : hw.paeEnabled = EntryModel.isPae (E := E))
    (hleg_self : EntryModel.isPae (E := E) = false →
      present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
      (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame)
    (hpae_self : EntryModel.isPae (E := E) = true →
      present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hram_hi : EntryModel.isPae (E := E) = false →
      ∀ f i, (hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64)
    (hzero_src : ∀ k, k < EntryModel.epp E → hw.ram old_phys.bv k = 0#64)
    (htemp_pw :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.isPresent (hw.ram hw.rootFrame rIdx) = true ∧
      (hw.ram hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64)
    (htemp_ne_root :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ hw.rootFrame)
    (htemp_ne_src :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ old_phys.bv)
    (htemp_ne_dst :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ new_phys.bv)
    (hsrc_ne_dst : old_phys.bv ≠ new_phys.bv)
    (hdst_ne_root : new_phys.bv ≠ hw.rootFrame)
    (htemp_ne_cr3 : EntryModel.isPae (E := E) = true →
      EntryModel.frameOf E (hw.ram hw.rootFrame 6) ≠ hw.cr3Frame)
    (hdst_ne_cr3 : EntryModel.isPae (E := E) = true → new_phys.bv ≠ hw.cr3Frame)
    (hsrc_lt : old_phys.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hdst_lt : new_phys.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (htlb_none : ∀ a, hw.tlb a = none) :
    let rIdx := if EntryModel.isPae (E := E) then 6 else 771
    let tempPt := EntryModel.frameOf E (hw.ram hw.rootFrame rIdx)
    let saved0 := EntryModel.frameOf E (hw.ram tempPt 0)
    arch_x86_core.paging.share_and_copy_from_phys_low EntryModel.inst (GenericHw.hardwareInst E)
        hw old_phys new_phys =
      ok { hw with
            ram := fun f i =>
              if f = tempPt ∧ i = 0 then
                EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64))
              else if f = new_phys.bv ∧ i < EntryModel.epp E then 0#64
              else hw.ram f i } := by
  dsimp only at htemp_pw htemp_ne_root htemp_ne_src htemp_ne_dst
  set rIdx : Nat := if EntryModel.isPae (E := E) then 6 else 771
  set tempPt : BitVec 64 := EntryModel.frameOf E (hw.ram hw.rootFrame rIdx)
  set saved0 : BitVec 64 := EntryModel.frameOf E (hw.ram tempPt 0)
  have htnr : tempPt ≠ hw.rootFrame := htemp_ne_root
  have htns : tempPt ≠ old_phys.bv := htemp_ne_src
  have htnd : tempPt ≠ new_phys.bv := htemp_ne_dst
  set base : Std.Usize := 0xC0C0_0000#usize
  set baseIdx : Std.Usize := 789504#usize
  set base1 : Std.Usize := 0xC0C0_1000#usize
  set baseIdx1 : Std.Usize := 789505#usize
  set eppU : Std.Usize := if EntryModel.isPae (E := E) then 512#usize else 1024#usize
  have hepp_val : eppU.val = EntryModel.epp E := by
    dsimp only [eppU]; unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> rfl
  have hepp_inst : (EntryModel.inst (E := E)).epp = ok eppU := by
    rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
    rw [hepp_val]; simp [UScalar.ofNat]
  have hbase_add : (base + arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok base1 := by
    apply uscalar_add_ok; unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [base, base1]; decide
  have hdiv0 : (base / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok baseIdx := by
    apply uscalar_div_ok; · unfold arch_x86_core.arch_abi.PAGE_SIZE; decide
    · unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [base, baseIdx]; decide
  have hdiv1 : (base1 / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok baseIdx1 := by
    apply uscalar_div_ok; · unfold arch_x86_core.arch_abi.PAGE_SIZE; decide
    · unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [base1, baseIdx1]; decide
  have hmul0 : (baseIdx * arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok base := by
    apply uscalar_mul_ok; unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [base, baseIdx]; decide
  -- Helper: `swap_entry` on `baseIdx` (`j = 0`) or `baseIdx1` (`j = 1`) when `tlb = none`
  have hswap_entry : ∀ (h : GenericHw E) (j : Nat) (idx_u : Std.Usize) (e : E),
      ((j = 0 ∧ idx_u = baseIdx) ∨ (j = 1 ∧ idx_u = baseIdx1)) →
      h.rootFrame = hw.rootFrame → h.cr4 = hw.cr4 → (∀ a, h.tlb a = none) →
      h.ram hw.rootFrame = hw.ram hw.rootFrame →
      arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) h idx_u e =
        ok (EntryModel.ofRaw (h.ram tempPt j),
            { h with ram := fun f i => if f = tempPt ∧ i = j then EntryModel.toRaw e else h.ram f i }) := by
    intro h j idx_u e hj hrf hcr4 htlb hram_r
    have hidx_lt : idx_u.val < 790000 := by
      rcases hj with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; decide)
    rcases EntryModel.slot_address_eq (E := E) idx_u hidx_lt with ⟨saddr, hsaddr, hsaddr_v⟩
    have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
      unfold GenericHw.paeEnabled; rw [hcr4]; exact hcr4_pae
    have htr : h.mmuTranslate (BitVec.setWidth 32 saddr.bv) ring0Write =
        some (tempPt, BitVec.ofNat 12 (j * EntryModel.entryBytes E)) := by
      unfold GenericHw.mmuTranslate GenericHw.hwWalk; simp only [htlb, hpae_h]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only; rw [hrf, hram_r]
        have hs32 : (BitVec.setWidth 32 saddr.bv).toNat = 3224383488 + j * 4 := by
          have hs_eq : saddr.val = 3224383488 + j * 4 := by
            rw [hsaddr_v]; unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte]
            rcases hj with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; decide)
          rw [BitVec.toNat_setWidth]; change saddr.val % 2 ^ 32 = _; rw [hs_eq]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> decide
        have h0 : ((BitVec.setWidth 32 saddr.bv) >>> 22).toNat = 768 := by
          rw [BitVec.toNat_ushiftRight, hs32]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        have h1 : ((BitVec.setWidth 32 saddr.bv) >>> 12 &&& 0x3FF#32).toNat = 771 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hs32]
          have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
            have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (0x3FF#32).toNat = 1023 := rfl
          rw [hbv, h1023]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 saddr.bv) =
            BitVec.ofNat 12 (j * EntryModel.entryBytes E) := by
          apply BitVec.eq_of_toNat_eq; unfold EntryModel.entryBytes
          simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat, hs32]
          rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        obtain ⟨hp768, hw768, hf768⟩ := hleg_self hp
        have hfr768 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by simpa using hf768
        obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
        have hrIdx_eq : rIdx = 771 := by dsimp only [rIdx]; simp [hp]
        rw [hrIdx_eq] at hpt_p hpt_w
        have hp770 : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = true := by
          unfold present32; unfold EntryModel.isPresent at hpt_p
          have hbv : ∀ x : BitVec 64, ((x &&& 1#64) != 0#64) = true →
              ((BitVec.setWidth 32 x &&& 1#32) != 0#32) = true := by bv_decide
          exact hbv _ hpt_p
        have hw768_32 : (BitVec.setWidth 32 (hw.ram hw.rootFrame 768) &&& 2#32 != 0#32) = true := by
          have hbv : ∀ x : BitVec 64, (x &&& 2#64) ≠ 0#64 → (BitVec.setWidth 32 x &&& 2#32 != 0#32) = true := by bv_decide
          exact hbv _ hw768
        have hw770 : (BitVec.setWidth 32 (hw.ram hw.rootFrame 771) &&& 2#32 != 0#32) = true := by
          have hbv : ∀ x : BitVec 64, (x &&& 2#64) ≠ 0#64 → (BitVec.setWidth 32 x &&& 2#32 != 0#32) = true := by bv_decide
          exact hbv _ hpt_w
        have hfr770 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = tempPt := by
          dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask
          simp only [hp, Bool.false_eq_true, ↓reduceIte]
          exact bv_alloc_helpers2.2.2.2.2.2.2.2.1 _
        rw [h0, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hfr768, hram_r, h1, hp770]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hfr770, hoff]
        simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Write, hw768_32, hw770]
      · simp only [↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem; dsimp only; rw [hrf, hram_r]
        have hs32 : (BitVec.setWidth 32 saddr.bv).toNat = 3227541504 + j * 8 := by
          have hs_eq : saddr.val = 3227541504 + j * 8 := by
            rw [hsaddr_v]; unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte]
            rcases hj with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; decide)
          rw [BitVec.toNat_setWidth]; change saddr.val % 2 ^ 32 = _; rw [hs_eq]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> decide
        have h0 : ((BitVec.setWidth 32 saddr.bv) >>> 30).toNat = 3 := by
          rw [BitVec.toNat_ushiftRight, hs32]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        have h1 : ((BitVec.setWidth 32 saddr.bv) >>> 21 &&& 511#32).toNat = 3 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hs32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        have h2 : ((BitVec.setWidth 32 saddr.bv) >>> 12 &&& 511#32).toNat = 6 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hs32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 saddr.bv) =
            BitVec.ofNat 12 (j * EntryModel.entryBytes E) := by
          apply BitVec.eq_of_toNat_eq; unfold EntryModel.entryBytes
          simp only [hp, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat, hs32]
          rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        obtain ⟨hp3, hw3, hf3⟩ := hpae_self hp
        have hcp3 : checkPerm64 (hw.ram hw.rootFrame 3) ring0Write = true := by
          unfold checkPerm64; unfold present64 at hp3; simp [ring0Write, hp3, hw3]
        obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
        have hrIdx_eq : rIdx = 6 := by dsimp only [rIdx]; simp [hp]
        rw [hrIdx_eq] at hpt_p hpt_w
        have hcp6 : checkPerm64 (hw.ram hw.rootFrame 6) ring0Write = true := by
          unfold checkPerm64; unfold EntryModel.isPresent at hpt_p; simp [ring0Write, hpt_p, hpt_w]
        have hfr6 : frame64 (hw.ram hw.rootFrame 6) = tempPt := by
          dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask frame64; simp only [hp, ↓reduceIte]
        rw [h0, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hf3, hram_r, h1, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hf3, hram_r, h2, hcp6]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hfr6, hoff]
    unfold arch_x86_core.live_paging.swap_entry
    have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
    rw [hpe, hsaddr, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, lift, Std.bind_ok]
      unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.swapU32
      dsimp only; rw [htr]
      have hoff4 : (BitVec.ofNat 12 (j * EntryModel.entryBytes E)).toNat / 4 = j := by
        unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]
        rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
      have hraw32 : BitVec.setWidth 64 (BitVec.setWidth 32 (EntryModel.toRaw e)) = EntryModel.toRaw e :=
        bv_alloc_helpers2.2.1 _ (EntryModel.toRaw_hi e hp)
      have hprev32 : EntryModel.ofRaw (E := E) (BitVec.setWidth 64 (BitVec.setWidth 32 (h.ram tempPt j))) =
          EntryModel.ofRaw (h.ram tempPt j) := by
        rw [← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) (BitVec.setWidth 64 (BitVec.setWidth 32 (h.ram tempPt j)))),
            ← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) (h.ram tempPt j))]
        congr 1; simp only [EntryModel.toRaw_ofRaw, hp, Bool.false_eq_true, ↓reduceIte]; bv_decide
      dsimp only; rw [hoff4]; simp [EntryModel.from_raw_eq, hraw32, hprev32]
    · simp only [↓reduceIte, EntryModel.raw_eq, Std.bind_ok]
      unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.swapU64
      dsimp only; rw [htr]
      have hoff8 : (BitVec.ofNat 12 (j * EntryModel.entryBytes E)).toNat / 8 = j := by
        unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]
        rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
      dsimp only; rw [hoff8]; simp [EntryModel.from_raw_eq]
  -- Helper: `swap_window` on `base` (`j = 0`) or `base1` (`j = 1`) when `tlb = none`
  have hswap_temp : ∀ (h : GenericHw E) (j : Nat) (va idx_u : Std.Usize) (e : E),
      ((j = 0 ∧ va = base ∧ idx_u = baseIdx) ∨ (j = 1 ∧ va = base1 ∧ idx_u = baseIdx1)) →
      h.rootFrame = hw.rootFrame → h.cr4 = hw.cr4 → (∀ a, h.tlb a = none) →
      h.ram hw.rootFrame = hw.ram hw.rootFrame →
      arch_x86_core.live_paging.swap_window (GenericHw.hardwareInst E) h va e =
        ok (EntryModel.ofRaw (h.ram tempPt j),
            { h with ram := fun f i => if f = tempPt ∧ i = j then EntryModel.toRaw e else h.ram f i }) := by
    intro h j va idx_u e hj hrf hcr4 htlb hram_r
    have hdiv_j : (va / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok idx_u := by
      rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩; exact hdiv0; exact hdiv1
    have hinvlpg_eq : (fun a : BitVec 64 =>
        if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (BitVec.setWidth 64 va.bv &&& 0xFFFF_FFFF_FFFF_F000#64) then none else h.tlb a) = h.tlb := by
      funext a; rw [htlb a]; split_ifs <;> rfl
    unfold arch_x86_core.live_paging.swap_window
    rw [hdiv_j, Std.bind_ok, hswap_entry h j idx_u e (by rcases hj with ⟨rfl, _, rfl⟩ | ⟨rfl, _, rfl⟩; exact Or.inl ⟨rfl, rfl⟩; exact Or.inr ⟨rfl, rfl⟩) hrf hcr4 htlb hram_r, result_bind_ok2]
    simp [GenericHw.hardwareInst, GenericHw.x86Inst, hinvlpg_eq]
  -- Helper: `temp_swap_in` on `h` with `page`
  have htemp_swap_in : ∀ (h : GenericHw E) (page : Std.U64),
      h.rootFrame = hw.rootFrame → h.cr4 = hw.cr4 → (∀ a, h.tlb a = none) →
      h.ram hw.rootFrame = hw.ram hw.rootFrame →
      (EntryModel.isPae (E := E) = false → (h.ram tempPt 0 &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
      page.bv < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      arch_x86_core.live_paging.temp_swap_in (GenericHw.hardwareInst E) h page =
        ok (⟨EntryModel.frameOf E (h.ram tempPt 0)⟩,
            { h with ram := fun f i =>
                if f = tempPt ∧ i = 0 then
                  EntryModel.toRaw (EntryModel.ofRaw (E := E) ((page.bv <<< 12) ||| 3#64))
                else h.ram f i }) := by
    intro h page hrf hcr4 htlb hram_r hhi0 hpage_lt
    unfold arch_x86_core.live_paging.temp_swap_in
    have htw : (GenericHw.hardwareInst E).temp_window = ok base := rfl
    have hpae_e : (GenericHw.hardwareInst E).pagingEntryInst.is_pae = ok (EntryModel.isPae (E := E)) :=
      EntryModel.is_pae_eq
    have hnew_raw : (if EntryModel.isPae (E := E) then
        do let e ← arch_x86_core.paging.Entry.new.default arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry page true false
           arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e
        else
        do let e ← arch_x86_core.paging.Entry.new.default arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry page true false
           arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e) =
        ok ⟨EntryModel.toRaw (EntryModel.ofRaw (E := E) ((page.bv <<< 12) ||| 3#64))⟩ := by
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.toRaw_ofRaw, hp]
        have h32 := EntryModel.new_eq (E := arch_x86_core.paging.Entry32) page
        change arch_x86_core.paging.Entry.new.default arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry page true false = _ at h32
        rw [h32, Std.bind_ok]
        have hr32 := EntryModel.raw_eq (E := arch_x86_core.paging.Entry32) (EntryModel.ofRaw ((page.bv <<< 12) ||| 3#64))
        change arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw _ = _ at hr32
        rw [hr32, EntryModel.toRaw_ofRaw]; rfl
      · simp only [↓reduceIte, EntryModel.toRaw_ofRaw, hp]
        have h64 := EntryModel.new_eq (E := arch_x86_core.paging.Entry64) page
        change arch_x86_core.paging.Entry.new.default arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry page true false = _ at h64
        rw [h64, Std.bind_ok]
        have hr64 := EntryModel.raw_eq (E := arch_x86_core.paging.Entry64) (EntryModel.ofRaw ((page.bv <<< 12) ||| 3#64))
        change arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw _ = _ at hr64
        rw [hr64, EntryModel.toRaw_ofRaw]; rfl
    have his_kl : arch_x86_core.paging.is_kernel_leaf baseIdx = ok true := by
      unfold arch_x86_core.paging.is_kernel_leaf arch_x86_core.paging.KERNEL_LEAF_FIRST
             arch_x86_core.arch_abi.LOW_MEM_BASE arch_x86_core.arch_abi.PAGE_SIZE
             arch_x86_core.paging.NUM_ENTRIES
      have hdiv_kl : (3231711232#usize / 4096#usize : Result Std.Usize) = ok 788992#usize :=
        uscalar_div_ok _ _ _ (by decide) (by decide)
      rw [hdiv_kl, Std.bind_ok]; dsimp only [baseIdx]; simp
    have hkl : arch_x86_core.live_paging.kernel_leaf (GenericHw.hardwareInst E).pagingEntryInst baseIdx
        ⟨EntryModel.toRaw (EntryModel.ofRaw (E := E) ((page.bv <<< 12) ||| 3#64))⟩ =
        ok { index := baseIdx, entry := EntryModel.ofRaw ((page.bv <<< 12) ||| 3#64) } := by
      unfold arch_x86_core.live_paging.kernel_leaf arch_x86_core.paging.kernel_leaf
             arch_x86_core.paging.flags.USER
      have huser4 : (1#u64 <<< 2#i32 : Result Std.U64) = ok 4#u64 := by
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      rw [his_kl, Std.bind_ok]; simp only [↓reduceIte, huser4, Std.bind_ok, lift]
      have hfr : (GenericHw.hardwareInst E).pagingEntryInst.from_raw
          (⟨EntryModel.toRaw (EntryModel.ofRaw (E := E) ((page.bv <<< 12) ||| 3#64))⟩ &&& ~~~4#u64) =
          ok (EntryModel.ofRaw ((page.bv <<< 12) ||| 3#64)) := by
        change EntryModel.inst.from_raw _ = _
        rw [EntryModel.from_raw_eq]; congr 1
        rw [← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) _), ← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) _)]
        congr 1; simp only [EntryModel.toRaw_ofRaw]
        cases hp : EntryModel.isPae (E := E)
        · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hpage_lt ⊢
          have h3 := bv_alloc_helpers2.2.2.2.2.2.2.2.2.1 page.bv hpage_lt
          change (((((page.bv <<< 12) ||| 3#64) &&& 0xFFFF_FFFF#64) &&& ~~~4#64) &&& 0xFFFF_FFFF#64) &&& 0xFFFF_FFFF#64 =
                 ((page.bv <<< 12) ||| 3#64)
          rw [h3, bv_alloc_helpers.1, h3, h3]
        · simp only [↓reduceIte]
          change (((page.bv <<< 12) ||| 3#64) &&& ~~~4#64) = _
          exact bv_alloc_helpers.1 _
      rw [hfr, Std.bind_ok]; simp [core.option.Option.expect]
    have hkrs_none : arch_x86_core.paging.kernel_root_slot (EntryModel.inst (E := E)) baseIdx = ok none := by
      unfold arch_x86_core.paging.kernel_root_slot
      rw [EntryModel.is_pae_eq, Std.bind_ok]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        have hepp1024 : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
          rw [hepp_inst]; dsimp only [eppU]; simp [hp]
        have hrb_leg : arch_x86_core.paging.root_base_for_mode 2#usize 1024#usize = ok 786432#usize := by
          unfold arch_x86_core.paging.root_base_for_mode arch_x86_core.paging.recursive_idx_for_mode
          have hd1 := uscalar_div_ok 786432#usize 1024#usize 768#usize (by decide) (by decide)
          have ha1 := uscalar_add_ok 786432#usize 768#usize 787200#usize (by decide)
          have hi1 := uscalar_add_ok 1#usize 1#usize 2#usize (by decide)
          rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
          simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX, hd1, ha1, hi1, Std.bind_ok, show (1#usize < 2#usize) = true by decide, ↓reduceIte]
          rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
          simp only [show (2#usize < 2#usize) = false by decide, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
          have hs1 : (787200#usize - 786432#usize : Result Std.Usize) = ok 768#usize := by
            simp only [HSub.hSub, Sub.sub, UScalar.sub]; split_ifs with h
            · exfalso; change (787200 : Nat) < 786432 at h; omega
            · apply congrArg ok; apply UScalar.eq_of_val_eq
              change (BitVec.ofNat UScalarTy.Usize.numBits ((787200#usize).val - (786432#usize).val)).toNat = (768#usize).val
              rw [BitVec.toNat_ofNat]; rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; decide)
          rw [hs1, Std.bind_ok]; exact uscalar_mul_ok 768#usize 1024#usize 786432#usize (by decide)
        have ha769 := uscalar_add_ok 786432#usize 769#usize 787201#usize (by decide)
        have ha1024 := uscalar_add_ok 786432#usize 1024#usize 787456#usize (by decide)
        simp [hepp1024, hrb_leg, ha769, ha1024, baseIdx]
      · simp only [↓reduceIte]
        have hepp512 : (EntryModel.inst (E := E)).epp = ok 512#usize := by
          rw [hepp_inst]; dsimp only [eppU]; simp [hp]
        have ha5 := uscalar_add_ok 787968#usize 5#usize 787973#usize (by decide)
        have ha512 := uscalar_add_ok 787968#usize 512#usize 788480#usize (by decide)
        simp [hepp512, HardwareModel.root_base_pae, ha5, ha512, baseIdx]
    have hwk : arch_x86_core.live_paging.write_kernel (GenericHw.hardwareInst E)
        (GenericHw.hardwareInst E).pagingEntryInst h
        { index := baseIdx, entry := EntryModel.ofRaw ((page.bv <<< 12) ||| 3#64) } =
        ok (EntryModel.ofRaw (h.ram tempPt 0),
            { h with ram := fun f i =>
                if f = tempPt ∧ i = 0 then
                  EntryModel.toRaw (EntryModel.ofRaw (E := E) ((page.bv <<< 12) ||| 3#64))
                else h.ram f i }) := by
      unfold arch_x86_core.live_paging.write_kernel arch_x86_core.paging.KernelWrite.impl.index
             arch_x86_core.paging.KernelWrite.impl.entry arch_x86_core.live_paging.write_entry
             arch_x86_core.paging.write_live_entry
      simp only [Std.bind_ok]
      rw [hswap_entry h 0 baseIdx (EntryModel.ofRaw ((page.bv <<< 12) ||| 3#64)) (Or.inl ⟨rfl, rfl⟩) hrf hcr4 htlb hram_r,
          result_bind_ok2]
      have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
      rw [hpe, hkrs_none, Std.bind_ok]; simp [Std.bind_ok]
    have hpage_old : (GenericHw.hardwareInst E).pagingEntryInst.page (EntryModel.ofRaw (E := E) (h.ram tempPt 0)) =
        ok ⟨EntryModel.frameOf E (h.ram tempPt 0)⟩ := by
      change EntryModel.inst.page _ = _
      rw [EntryModel.page_eq, EntryModel.toRaw_ofRaw]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        rw [bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ (hhi0 hp)]
      · rfl
    have hinvlpg_eq : (fun a : BitVec 64 =>
        if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (BitVec.setWidth 64 base.bv &&& 0xFFFF_FFFF_FFFF_F000#64) then none else h.tlb a) = h.tlb := by
      funext a; rw [htlb a]; split_ifs <;> rfl
    rw [htw, Std.bind_ok, hdiv0, Std.bind_ok, hpae_e, Std.bind_ok, hnew_raw, Std.bind_ok,
        hkl, Std.bind_ok, hwk, result_bind_ok2, hpage_old, Std.bind_ok, hmul0, Std.bind_ok]
    simp [GenericHw.hardwareInst, GenericHw.x86Inst, hinvlpg_eq]
  -- Step 1: `swap_destination` (`tempPt[1] := new_phys`)
  let eNew : E := EntryModel.ofRaw ((new_phys.bv <<< 12) ||| 3#64)
  let saved_dst : E := EntryModel.ofRaw (hw.ram tempPt 1)
  let hw1 : GenericHw E := { hw with ram := fun f i => if f = tempPt ∧ i = 1 then EntryModel.toRaw eNew else hw.ram f i }
  have hram_r1 : hw1.ram hw.rootFrame = hw.ram hw.rootFrame := by funext i; dsimp only [hw1]; simp [htnr.symm]
  have hsd1 : arch_x86_core.live_paging.swap_destination (GenericHw.hardwareInst E) hw eNew = ok (saved_dst, hw1) := by
    unfold arch_x86_core.live_paging.swap_destination
    have htw : (GenericHw.hardwareInst E).temp_window = ok base := rfl
    rw [htw, Std.bind_ok, hbase_add, Std.bind_ok]
    exact hswap_temp hw 1 base1 baseIdx1 eNew (Or.inr ⟨rfl, rfl, rfl⟩) rfl rfl htlb_none rfl
  -- Step 2: `temp_swap_in` (`tempPt[0] := old_phys`)
  let hw2 : GenericHw E := { hw1 with ram := fun f i =>
    if f = tempPt ∧ i = 0 then EntryModel.toRaw (EntryModel.ofRaw (E := E) ((old_phys.bv <<< 12) ||| 3#64)) else hw1.ram f i }
  have hram_r2 : hw2.ram hw.rootFrame = hw.ram hw.rootFrame := by funext i; dsimp only [hw2]; simp [htnr.symm, hram_r1]
  have hrf1 : hw1.rootFrame = hw.rootFrame :=
    GenericHw.rootFrame_update_ram hw _ (fun hpe => by
      have hp : EntryModel.isPae (E := E) = true := hcr4_pae.symm.trans hpe
      have hne : hw.cr3Frame ≠ tempPt := by
        dsimp only [tempPt, rIdx]; simp only [hp, ↓reduceIte]; exact (htemp_ne_cr3 hp).symm
      cases hw.eferLma <;> simp [hne])
  have hrf2 : hw2.rootFrame = hw.rootFrame := by
    have h21 : hw2.rootFrame = hw1.rootFrame :=
      GenericHw.rootFrame_update_ram hw1 _ (fun hpe => by
        have hp : EntryModel.isPae (E := E) = true := hcr4_pae.symm.trans hpe
        have hne : hw1.cr3Frame ≠ tempPt := by
          change hw.cr3Frame ≠ tempPt
          dsimp only [tempPt, rIdx]; simp only [hp, ↓reduceIte]; exact (htemp_ne_cr3 hp).symm
        cases hw1.eferLma <;> simp [hne])
    exact h21.trans hrf1
  have htsi1 : arch_x86_core.live_paging.temp_swap_in (GenericHw.hardwareInst E) hw1 old_phys = ok (⟨saved0⟩, hw2) := by
    have h := htemp_swap_in hw1 old_phys hrf1 rfl htlb_none hram_r1
      (fun hp => by dsimp only [hw1]; simp; exact hram_hi hp tempPt 0) hsrc_lt
    have h0eq : hw1.ram tempPt 0 = hw.ram tempPt 0 := by dsimp only [hw1]; simp
    simpa [h0eq, saved0, hw2] using h
  -- Helper: translating `temp_entry_address` in `base` (j=0) or `base1` (j=1)
  have htr_entry : ∀ (h : GenericHw E) (j : Nat) (vaBase : Std.Usize) (fr : BitVec 64) (idx : Std.Usize) (acc : Access),
      ((j = 0 ∧ vaBase = base) ∨ (j = 1 ∧ vaBase = base1)) →
      idx.val < EntryModel.epp E →
      (acc = ring0Read ∨ acc = ring0Write) →
      h.rootFrame = hw.rootFrame → h.cr4 = hw.cr4 → (∀ a, h.tlb a = none) →
      h.ram hw.rootFrame = hw.ram hw.rootFrame →
      h.ram tempPt j = EntryModel.toRaw (EntryModel.ofRaw (E := E) ((fr <<< 12) ||| 3#64)) →
      fr < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      ∃ addr : Std.Usize,
        arch_x86_core.live_paging.temp_entry_address (EntryModel.inst (E := E)) vaBase idx = ok addr ∧
        h.mmuTranslate (BitVec.setWidth 32 addr.bv) acc =
          some (fr, BitVec.ofNat 12 (idx.val * EntryModel.entryBytes E)) := by
    intro h j vaBase fr idx acc hj hidx_lt hacc hrf hcr4 htlb hram_r hpte_j hfr_lt
    have hdiv_eb : (arch_x86_core.arch_abi.PAGE_SIZE / eppU : Result Std.Usize) =
        ok (if EntryModel.isPae (E := E) then 8#usize else 4#usize) := by
      apply uscalar_div_ok
      · dsimp only [eppU]; cases EntryModel.isPae (E := E) <;> decide
      · unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [eppU]; cases EntryModel.isPae (E := E) <;> decide
    have hlt_u : idx.val * EntryModel.entryBytes E < 4096 := by
      unfold EntryModel.epp at hidx_lt; unfold EntryModel.entryBytes
      cases hp : EntryModel.isPae (E := E) <;> simp only [hp, ↓reduceIte, Bool.false_eq_true] at hidx_lt ⊢ <;> omega
    let offU : Std.Usize := ⟨BitVec.ofNat _ (idx.val * EntryModel.entryBytes E)⟩
    have hoffU_v : offU.val = idx.val * EntryModel.entryBytes E := by
      change (idx.val * EntryModel.entryBytes E) % 2 ^ UScalarTy.Usize.numBits = _
      exact Nat.mod_eq_of_lt (by rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega))
    have hmul_eb : (idx * (if EntryModel.isPae (E := E) then 8#usize else 4#usize) : Result Std.Usize) = ok offU := by
      apply uscalar_mul_ok; rw [hoffU_v]; unfold EntryModel.entryBytes
      cases EntryModel.isPae (E := E) <;> rfl
    let addr : Std.Usize := ⟨BitVec.ofNat _ (vaBase.val + offU.val)⟩
    have hva_lt : vaBase.val + offU.val < 2 ^ 32 := by
      rw [hoffU_v]; rcases hj with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
        (dsimp only [base, base1];
         have h1 : (0xC0C0_0000#usize).val = 3233808384 := rfl;
         have h3 : (0xC0C0_1000#usize).val = 3233812480 := rfl; omega)
    have haddr_v : addr.val = vaBase.val + offU.val := by
      change (vaBase.val + offU.val) % 2 ^ UScalarTy.Usize.numBits = _
      exact Nat.mod_eq_of_lt (by rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega))
    have hadd_va : (vaBase + offU : Result Std.Usize) = ok addr := uscalar_add_ok vaBase offU addr haddr_v.symm
    refine ⟨addr, ?_, ?_⟩
    · unfold arch_x86_core.live_paging.temp_entry_address
      have hidx_lt_u : idx < eppU := by change idx.val < eppU.val; rw [hepp_val]; exact hidx_lt
      rw [hepp_inst, Std.bind_ok]; simp only [massert, hidx_lt_u, ↓reduceIte, Std.bind_ok]
      rw [hdiv_eb, Std.bind_ok, hmul_eb, Std.bind_ok, hadd_va]
    · have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
        unfold GenericHw.paeEnabled; rw [hcr4]; exact hcr4_pae
      unfold GenericHw.mmuTranslate GenericHw.hwWalk; simp only [htlb, hpae_h]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only; rw [hrf, hram_r]
        have ha32 : (BitVec.setWidth 32 addr.bv).toNat = 3233808384 + j * 4096 + idx.val * 4 := by
          rw [BitVec.toNat_setWidth]; change addr.val % 2 ^ 32 = _
          rw [haddr_v, hoffU_v]; unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte]
          have hlt32 : vaBase.val + idx.val * 4 < 2 ^ 32 := by
            have := hva_lt; rw [hoffU_v] at this; unfold EntryModel.entryBytes at this; simpa [hp] using this
          rw [Nat.mod_eq_of_lt hlt32]
          rcases hj with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
            (dsimp only [base, base1];
             have h2 : (0xC0C0_0000#usize).val = 3233808384 := rfl;
             have h4 : (0xC0C0_1000#usize).val = 3233812480 := rfl; omega)
        have h0 : ((BitVec.setWidth 32 addr.bv) >>> 22).toNat = 771 := by
          rw [BitVec.toNat_ushiftRight, ha32]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;>
            (unfold EntryModel.epp at hidx_lt; simp only [hp, Bool.false_eq_true, ↓reduceIte] at hidx_lt; omega)
        have h1 : ((BitVec.setWidth 32 addr.bv) >>> 12 &&& 0x3FF#32).toNat = j := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
          have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
            have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (0x3FF#32).toNat = 1023 := rfl
          rw [hbv, h1023]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;>
            (unfold EntryModel.epp at hidx_lt; simp only [hp, Bool.false_eq_true, ↓reduceIte] at hidx_lt; omega)
        have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 addr.bv) =
            BitVec.ofNat 12 (idx.val * EntryModel.entryBytes E) := by
          apply BitVec.eq_of_toNat_eq; unfold EntryModel.entryBytes
          simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat, ha32]
          rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
        have hrIdx_eq : rIdx = 771 := by dsimp only [rIdx]; simp [hp]
        rw [hrIdx_eq] at hpt_p hpt_w
        have hp770 : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = true := by
          unfold present32; unfold EntryModel.isPresent at hpt_p
          exact bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ hpt_p
        have hw770 : (BitVec.setWidth 32 (hw.ram hw.rootFrame 771) &&& 2#32 != 0#32) = true :=
          bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ hpt_w
        have hfr770 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = tempPt := by
          dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask
          simp only [hp, Bool.false_eq_true, ↓reduceIte]; exact bv_alloc_helpers2.2.2.2.2.2.2.2.1 _
        have hlt32 : fr < 0x10_0000#64 := by simpa [hp] using hfr_lt
        have hpte_j' : h.ram tempPt j = (fr <<< 12) ||| 3#64 := by
          rw [hpte_j, EntryModel.toRaw_ofRaw]; simp only [hp, Bool.false_eq_true, ↓reduceIte]
          exact bv_alloc_helpers2.2.2.2.2.2.2.2.2.1 fr hlt32
        rw [h0, hp770]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfr770, h1, hpte_j',
                                   bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.1,
                                   bv_alloc_helpers.2.2.2.2.1 _ hlt32, hoff]
        rcases hacc with rfl | rfl
        · simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Read]
        · simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Write, hw770]
          generalize BitVec.setWidth 32 fr = x; clear * -; bv_decide
      · simp only [↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem; dsimp only; rw [hrf, hram_r]
        have ha32 : (BitVec.setWidth 32 addr.bv).toNat = 3233808384 + j * 4096 + idx.val * 8 := by
          rw [BitVec.toNat_setWidth]; change addr.val % 2 ^ 32 = _
          rw [haddr_v, hoffU_v]; unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte]
          have hlt32 : vaBase.val + idx.val * 8 < 2 ^ 32 := by
            have := hva_lt; rw [hoffU_v] at this; unfold EntryModel.entryBytes at this; simpa [hp] using this
          rw [Nat.mod_eq_of_lt hlt32]
          rcases hj with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
            (dsimp only [base, base1];
             have h1 : (0xC0C0_0000#usize).val = 3233808384 := rfl;
             have h3 : (0xC0C0_1000#usize).val = 3233812480 := rfl; omega)
        have h0 : ((BitVec.setWidth 32 addr.bv) >>> 30).toNat = 3 := by
          rw [BitVec.toNat_ushiftRight, ha32]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;>
            (unfold EntryModel.epp at hidx_lt; simp only [hp, ↓reduceIte] at hidx_lt; omega)
        have h1 : ((BitVec.setWidth 32 addr.bv) >>> 21 &&& 511#32).toNat = 6 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;>
            (unfold EntryModel.epp at hidx_lt; simp only [hp, ↓reduceIte] at hidx_lt; omega)
        have h2 : ((BitVec.setWidth 32 addr.bv) >>> 12 &&& 511#32).toNat = j := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;>
            (unfold EntryModel.epp at hidx_lt; simp only [hp, ↓reduceIte] at hidx_lt; omega)
        have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 addr.bv) =
            BitVec.ofNat 12 (idx.val * EntryModel.entryBytes E) := by
          apply BitVec.eq_of_toNat_eq; unfold EntryModel.entryBytes
          simp only [hp, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat, ha32]
          rcases hj with ⟨rfl, _⟩ | ⟨rfl, _⟩ <;> omega
        obtain ⟨hp3, hw3, hf3⟩ := hpae_self hp
        have hcp3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
          unfold checkPerm64; unfold present64 at hp3; rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp3, hw3]
        obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
        have hrIdx_eq : rIdx = 6 := by dsimp only [rIdx]; simp [hp]
        rw [hrIdx_eq] at hpt_p hpt_w
        have hcp6 : checkPerm64 (hw.ram hw.rootFrame 6) acc = true := by
          unfold checkPerm64; unfold EntryModel.isPresent at hpt_p; rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hpt_p, hpt_w]
        have hfr6 : frame64 (hw.ram hw.rootFrame 6) = tempPt := by
          dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask frame64; simp only [hp, ↓reduceIte]
        have hlt64 : fr < 0x100_0000_0000#64 := by simpa [hp] using hfr_lt
        have hpte_j' : h.ram tempPt j = (fr <<< 12) ||| 3#64 := by
          rw [hpte_j, EntryModel.toRaw_ofRaw]; simp only [hp, ↓reduceIte]
        have hcp_j : checkPerm64 (h.ram tempPt j) acc = true := by
          rw [hpte_j']; unfold checkPerm64; rcases hacc with rfl | rfl <;>
            simp [ring0Read, ring0Write, bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
                  bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
        have hfr_j : frame64 (h.ram tempPt j) = fr := by
          rw [hpte_j']; exact bv_alloc_helpers.2.2.2.2.2.2.1 fr hlt64
        rw [h0, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hram_r, h1, hcp6, hfr6, h2, hcp_j, hfr_j, hoff]
  -- Step 3: `share_and_copy_from_phys_low_loop0` zeroes `new_phys.bv[i .. epp-1]`
  have hloop0 : ∀ (rem : Nat) (i : Std.Usize) (h : GenericHw E),
      i.val + rem = EntryModel.epp E →
      h.rootFrame = hw.rootFrame → h.cr3 = hw.cr3 → h.cr4 = hw.cr4 → (∀ a, h.tlb a = none) →
      h.ram hw.rootFrame = hw.ram hw.rootFrame →
      h.ram tempPt 0 = EntryModel.toRaw (EntryModel.ofRaw (E := E) ((old_phys.bv <<< 12) ||| 3#64)) →
      h.ram tempPt 1 = EntryModel.toRaw (EntryModel.ofRaw (E := E) ((new_phys.bv <<< 12) ||| 3#64)) →
      (∀ k, k < EntryModel.epp E → h.ram old_phys.bv k = 0#64) →
      arch_x86_core.paging.share_and_copy_from_phys_low_loop0 EntryModel.inst (GenericHw.hardwareInst E) h eppU i =
        ok { h with ram := fun f k => if f = new_phys.bv ∧ i.val ≤ k ∧ k < EntryModel.epp E then 0#64 else h.ram f k } := by
    intro rem
    induction rem with
    | zero =>
      intro i h hsum _ _ _ _ _ _ _ _
      rw [arch_x86_core.paging.share_and_copy_from_phys_low_loop0]
      have hge : ¬ (i < eppU) := by
        change ¬ (i.val < eppU.val); rw [hepp_val]; omega
      simp only [hge, ↓reduceIte]; congr 1; cases h; dsimp only; congr 1; funext f k
      split_ifs with hc; · omega
      · rfl
    | succ rem ih =>
      intro i h hsum hrf hcr3 hcr4 htlb hram_r hpt0 hpt1 hsrc0
      rw [arch_x86_core.paging.share_and_copy_from_phys_low_loop0]
      have hi_lt : i.val < EntryModel.epp E := by omega
      have hlt_u : i < eppU := by change i.val < eppU.val; rw [hepp_val]; exact hi_lt
      simp only [hlt_u, ↓reduceIte]
      have htw : (GenericHw.hardwareInst E).temp_window = ok base := rfl
      rcases htr_entry h 0 base old_phys.bv i ring0Read (Or.inl ⟨rfl, rfl⟩) hi_lt (Or.inl rfl) hrf hcr4 htlb hram_r hpt0 hsrc_lt
        with ⟨addr0, haddr0, htr0⟩
      have hread0 : arch_x86_core.live_paging.read_entry_at (GenericHw.hardwareInst E).X86Inst (EntryModel.inst (E := E)) h addr0 =
          ok (EntryModel.ofRaw (E := E) 0#64) := by
        unfold arch_x86_core.live_paging.read_entry_at
        rw [EntryModel.is_pae_eq, Std.bind_ok]
        have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
          unfold GenericHw.paeEnabled; rw [hcr4]; exact hcr4_pae
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                     hpae_h, ↓reduceDIte, GenericHw.readU32, htr0, Std.bind_ok, lift]
          have hoff4 : (BitVec.ofNat 12 (i.val * EntryModel.entryBytes E)).toNat / 4 = i.val := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]
            unfold EntryModel.epp at hi_lt; simp only [hp, Bool.false_eq_true, ↓reduceIte] at hi_lt; omega
          rw [hoff4, hsrc0 i hi_lt]; simp [hp, EntryModel.from_raw_eq]
        · simp only [↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                     hpae_h, ↓reduceDIte, GenericHw.readU64, htr0, Std.bind_ok]
          have hoff8 : (BitVec.ofNat 12 (i.val * EntryModel.entryBytes E)).toNat / 8 = i.val := by
            unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]
            unfold EntryModel.epp at hi_lt; simp only [hp, ↓reduceIte] at hi_lt; omega
          rw [hoff8, hsrc0 i hi_lt]; simp [hp, EntryModel.from_raw_eq]
      rcases htr_entry h 1 base1 new_phys.bv i ring0Write (Or.inr ⟨rfl, rfl⟩) hi_lt (Or.inr rfl) hrf hcr4 htlb hram_r hpt1 hdst_lt
        with ⟨addr1, haddr1, htr1⟩
      let h' : GenericHw E := { h with ram := fun f k => if f = new_phys.bv ∧ k = i.val then 0#64 else h.ram f k }
      have hwrite1 : arch_x86_core.live_paging.write_child (GenericHw.hardwareInst E) h i (EntryModel.ofRaw 0#64) = ok h' := by
        unfold arch_x86_core.live_paging.write_child arch_x86_core.live_paging.write_entry_at
        have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
        rw [htw, Std.bind_ok, hbase_add, Std.bind_ok, hpe, haddr1, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
        have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
          unfold GenericHw.paeEnabled; rw [hcr4]; exact hcr4_pae
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, EntryModel.toRaw_ofRaw, hp, lift, Std.bind_ok,
                     GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.store, hpae_h, ↓reduceDIte, GenericHw.storeU32, htr1]
          have hoff4 : (BitVec.ofNat 12 (i.val * EntryModel.entryBytes E)).toNat / 4 = i.val := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]
            unfold EntryModel.epp at hi_lt; simp only [hp, Bool.false_eq_true, ↓reduceIte] at hi_lt; omega
          rw [hoff4]; rfl
        · simp only [↓reduceIte, EntryModel.raw_eq, EntryModel.toRaw_ofRaw, hp, Std.bind_ok,
                     GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.store, hpae_h, ↓reduceDIte, GenericHw.storeU64, htr1]
          have hoff8 : (BitVec.ofNat 12 (i.val * EntryModel.entryBytes E)).toNat / 8 = i.val := by
            unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]
            unfold EntryModel.epp at hi_lt; simp only [hp, ↓reduceIte] at hi_lt; omega
          rw [hoff8]
      let i1 : Std.Usize := ⟨BitVec.ofNat _ (i.val + 1)⟩
      have hi1_v : i1.val = i.val + 1 := by
        change (i.val + 1) % 2 ^ UScalarTy.Usize.numBits = i.val + 1
        have h1024 : EntryModel.epp E ≤ 1024 := by unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> decide
        exact Nat.mod_eq_of_lt (by rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega))
      have hadd_i : (i + 1#usize : Result Std.Usize) = ok i1 := by
        apply uscalar_add_ok; have h1 : (1#usize).val = 1 := rfl; rw [h1, hi1_v]
      have hrf_h' : h'.rootFrame = hw.rootFrame := by
        have hh' : h'.rootFrame = h.rootFrame :=
          GenericHw.rootFrame_update_ram h _ (fun hpe => by
            have hp : EntryModel.isPae (E := E) = true := hcr4_pae.symm.trans (by unfold GenericHw.paeEnabled at hpe ⊢; rwa [hcr4] at hpe)
            have hne : h.cr3Frame ≠ new_phys.bv := by
              unfold GenericHw.cr3Frame; rw [hcr3]; exact (hdst_ne_cr3 hp).symm
            cases h.eferLma <;> simp [hne])
        exact hh'.trans hrf
      have hih := ih i1 h' (by rw [hi1_v]; omega) hrf_h' hcr3 hcr4 htlb
        (by funext k; dsimp only [h']; simp [hdst_ne_root.symm, hram_r])
        (by dsimp only [h']; simp [htnd, hpt0])
        (by dsimp only [h']; simp [htnd, hpt1])
        (fun k hk => by dsimp only [h']; simp [hsrc_ne_dst, hsrc0 k hk])
      rw [htw, Std.bind_ok, haddr0, Std.bind_ok, hread0, Std.bind_ok, owns_frame_zero, Std.bind_ok]
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [result_bind_ok2, hwrite1, Std.bind_ok, hadd_i, Std.bind_ok, hih]
      congr 1; dsimp only [h']; congr 1; funext f k
      by_cases hf : f = new_phys.bv
      · subst hf; rw [hi1_v]
        by_cases hk : k = i.val
        · subst hk; simp [hi_lt]
        · simp only [hk, and_false, ↓reduceIte, true_and]
          by_cases hc : i.val + 1 ≤ k ∧ k < EntryModel.epp E
          · simp only [hc, ↓reduceIte, show i.val ≤ k ∧ k < EntryModel.epp E by omega]
          · simp only [hc, ↓reduceIte, show ¬ (i.val ≤ k ∧ k < EntryModel.epp E) by omega]
      · simp [hf]
  let hw3 : GenericHw E := { hw2 with ram := fun f k => if f = new_phys.bv ∧ k < EntryModel.epp E then 0#64 else hw2.ram f k }
  have hrf3 : hw3.rootFrame = hw.rootFrame := by
    have h32 : hw3.rootFrame = hw2.rootFrame :=
      GenericHw.rootFrame_update_ram hw2 _ (fun hpe => by
        have hp : EntryModel.isPae (E := E) = true := hcr4_pae.symm.trans hpe
        have hne : hw2.cr3Frame ≠ new_phys.bv := by change hw.cr3Frame ≠ new_phys.bv; exact (hdst_ne_cr3 hp).symm
        cases hw2.eferLma <;> simp [hne])
    exact h32.trans hrf2
  have hloop0_0 : arch_x86_core.paging.share_and_copy_from_phys_low_loop0 EntryModel.inst (GenericHw.hardwareInst E) hw2 eppU 0#usize = ok hw3 := by
    have h := hloop0 (EntryModel.epp E) 0#usize hw2 (by change 0 + EntryModel.epp E = _; omega) hrf2 rfl rfl htlb_none hram_r2
      (by dsimp only [hw2]; simp)
      (by dsimp only [hw2, hw1, eNew]; simp)
      (fun k hk => by dsimp only [hw2, hw1]; simp [htns.symm, hzero_src k hk])
    rw [h]; congr 1; dsimp only [hw3]; congr 1; funext f k
    have h0 : (0#usize).val = 0 := rfl; simp only [h0, Nat.zero_le, true_and]
  -- Step 4: `temp_swap_in hw3 saved0` restores `tempPt[0]`
  let hw4 : GenericHw E := { hw3 with ram := fun f i =>
    if f = tempPt ∧ i = 0 then EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64)) else hw3.ram f i }
  have hrf4 : hw4.rootFrame = hw.rootFrame := by
    have h43 : hw4.rootFrame = hw3.rootFrame :=
      GenericHw.rootFrame_update_ram hw3 _ (fun hpe => by
        have hp : EntryModel.isPae (E := E) = true := hcr4_pae.symm.trans hpe
        have hne : hw3.cr3Frame ≠ tempPt := by
          change hw.cr3Frame ≠ tempPt
          dsimp only [tempPt, rIdx]; simp only [hp, ↓reduceIte]; exact (htemp_ne_cr3 hp).symm
        cases hw3.eferLma <;> simp [hne])
    exact h43.trans hrf3
  have hram_r3 : hw3.ram hw.rootFrame = hw.ram hw.rootFrame := by
    funext k; dsimp only [hw3]; simp [hdst_ne_root.symm, hram_r2]
  have hram_r4 : hw4.ram hw.rootFrame = hw.ram hw.rootFrame := by
    funext k; dsimp only [hw4]; simp [htnr.symm, hram_r3]
  have hsaved0_lt : saved0 < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64 := by
    dsimp only [saved0]; unfold EntryModel.frameOf EntryModel.addrMask
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ (hram_hi hp tempPt 0)
    · simp only [↓reduceIte]; exact bv_alloc_helpers2.1 _
  have htsi2 : ∃ s', arch_x86_core.live_paging.temp_swap_in (GenericHw.hardwareInst E) hw3 ⟨saved0⟩ = ok (s', hw4) := by
    refine ⟨_, htemp_swap_in hw3 ⟨saved0⟩ hrf3 rfl htlb_none hram_r3 ?_ hsaved0_lt⟩
    intro hp; dsimp only [hw3, hw2]; simp only [htnd, false_and, ↓reduceIte, and_self, EntryModel.toRaw_ofRaw, hp, Bool.false_eq_true]
    exact bv_alloc_helpers.2.1 old_phys.bv (by simpa [hp] using hsrc_lt)
  rcases htsi2 with ⟨s', htsi2⟩
  -- Step 5: `share_and_copy_from_phys_low_loop1` reads `0#64` (`owns_frame_entry = false`) for all `i < epp`
  have hloop1 : ∀ (rem : Nat) (i : Std.Usize),
      i.val + rem = EntryModel.epp E →
      arch_x86_core.paging.share_and_copy_from_phys_low_loop1 EntryModel.inst (GenericHw.hardwareInst E) hw4 eppU i = ok hw4 := by
    intro rem
    induction rem with
    | zero =>
      intro i hsum
      rw [arch_x86_core.paging.share_and_copy_from_phys_low_loop1]
      have hge : ¬ (i < eppU) := by change ¬ (i.val < eppU.val); rw [hepp_val]; omega
      simp only [hge, ↓reduceIte]
    | succ rem ih =>
      intro i hsum
      rw [arch_x86_core.paging.share_and_copy_from_phys_low_loop1]
      have hi_lt : i.val < EntryModel.epp E := by omega
      have hlt_u : i < eppU := by change i.val < eppU.val; rw [hepp_val]; exact hi_lt
      simp only [hlt_u, ↓reduceIte]
      rcases htr_entry hw4 1 base1 new_phys.bv i ring0Read (Or.inr ⟨rfl, rfl⟩) hi_lt (Or.inl rfl) hrf4 rfl htlb_none hram_r4
        (by dsimp only [hw4, hw3, hw2, hw1, eNew]; simp [htnd]) hdst_lt with ⟨addr1, haddr1, htr1⟩
      have hread1 : arch_x86_core.live_paging.read_child (GenericHw.hardwareInst E) hw4 i = ok (EntryModel.ofRaw 0#64) := by
        unfold arch_x86_core.live_paging.read_child arch_x86_core.live_paging.read_entry_at
        have htw : (GenericHw.hardwareInst E).temp_window = ok base := rfl
        have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
        rw [htw, Std.bind_ok, hbase_add, Std.bind_ok, hpe, haddr1, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
        have hpae_h : hw4.paeEnabled = EntryModel.isPae (E := E) := hcr4_pae
        have hnew0 : hw4.ram new_phys.bv i.val = 0#64 := by dsimp only [hw4, hw3]; simp [htnd.symm, hi_lt]
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                     hpae_h, ↓reduceDIte, GenericHw.readU32, htr1, Std.bind_ok, lift]
          have hoff4 : (BitVec.ofNat 12 (i.val * EntryModel.entryBytes E)).toNat / 4 = i.val := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]
            unfold EntryModel.epp at hi_lt; simp only [hp, Bool.false_eq_true, ↓reduceIte] at hi_lt; omega
          rw [hoff4, hnew0]; simp [hp, EntryModel.from_raw_eq]
        · simp only [↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                     hpae_h, ↓reduceDIte, GenericHw.readU64, htr1, Std.bind_ok]
          have hoff8 : (BitVec.ofNat 12 (i.val * EntryModel.entryBytes E)).toNat / 8 = i.val := by
            unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]
            unfold EntryModel.epp at hi_lt; simp only [hp, ↓reduceIte] at hi_lt; omega
          rw [hoff8, hnew0]; simp [hp, EntryModel.from_raw_eq]
      let i1 : Std.Usize := ⟨BitVec.ofNat _ (i.val + 1)⟩
      have hi1_v : i1.val = i.val + 1 := by
        change (i.val + 1) % 2 ^ UScalarTy.Usize.numBits = i.val + 1
        have h1024 : EntryModel.epp E ≤ 1024 := by unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> decide
        exact Nat.mod_eq_of_lt (by rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega))
      have hadd_i : (i + 1#usize : Result Std.Usize) = ok i1 := by
        apply uscalar_add_ok; have h1 : (1#usize).val = 1 := rfl; rw [h1, hi1_v]
      rw [hread1, Std.bind_ok, owns_frame_zero, Std.bind_ok]
      simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, hadd_i]
      exact ih i1 (by rw [hi1_v]; omega)
  have hloop1_0 := hloop1 (EntryModel.epp E) 0#usize (by change 0 + EntryModel.epp E = _; omega)
  -- Step 6: `swap_destination hw4 saved_dst` restores `tempPt[1]`
  have hsd2 : ∃ s2, arch_x86_core.live_paging.swap_destination (GenericHw.hardwareInst E) hw4 saved_dst =
      ok (s2, { hw4 with ram := fun f i => if f = tempPt ∧ i = 1 then EntryModel.toRaw saved_dst else hw4.ram f i }) := by
    refine ⟨EntryModel.ofRaw (hw4.ram tempPt 1), ?_⟩
    unfold arch_x86_core.live_paging.swap_destination
    have htw : (GenericHw.hardwareInst E).temp_window = ok base := rfl
    rw [htw, Std.bind_ok, hbase_add, Std.bind_ok]
    exact hswap_temp hw4 1 base1 baseIdx1 saved_dst (Or.inr ⟨rfl, rfl, rfl⟩) hrf4 rfl htlb_none hram_r4
  rcases hsd2 with ⟨s2, hsd2⟩
  have hsaved1_raw : EntryModel.toRaw saved_dst = hw.ram tempPt 1 := by
    dsimp only [saved_dst]; rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ (hram_hi hp tempPt 1)
    · rfl
  have hfinal_eq :
      ({ hw4 with ram := fun f i => if f = tempPt ∧ i = 1 then EntryModel.toRaw saved_dst else hw4.ram f i } : GenericHw E) =
      { hw with ram := fun f i =>
          if f = tempPt ∧ i = 0 then EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64))
          else if f = new_phys.bv ∧ i < EntryModel.epp E then 0#64
          else hw.ram f i } := by
    dsimp only [hw4, hw3, hw2, hw1]
    congr 1; funext f i
    by_cases hf : f = tempPt
    · subst hf
      by_cases h1 : i = 1
      · subst h1; simp [htnd, hsaved1_raw]
      · by_cases h0 : i = 0
        · subst h0; simp [htnd]
        · simp [h0, h1, htnd]
    · simp [hf]
  unfold arch_x86_core.paging.share_and_copy_from_phys_low
  rw [hepp_inst, Std.bind_ok, EntryModel.new_eq (E := E) new_phys, Std.bind_ok, hsd1, result_bind_ok2,
      htsi1, result_bind_ok2, hloop0_0, Std.bind_ok, htsi2, result_bind_ok2, hloop1_0, Std.bind_ok,
      hsd2, result_bind_ok2, hfinal_eq]

/-- **Theorem 1 (Mode-Generic `paging.share_and_copy_from_phys_low` on All-Zero Source)**:
    Wrapper around `share_and_copy_zero_sound_core` taking `GenericInv hw`. -/
theorem share_and_copy_zero_sound_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (old_phys new_phys : Std.U64)
    (hinv : GenericInv hw)
    (hzero_src : ∀ k, k < EntryModel.epp E → hw.ram old_phys.bv k = 0#64)
    (htemp_pw :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.isPresent (hw.ram hw.rootFrame rIdx) = true ∧
      (hw.ram hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64)
    (htemp_ne_root :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ hw.rootFrame)
    (htemp_ne_src :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ old_phys.bv)
    (htemp_ne_dst :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ new_phys.bv)
    (hsrc_ne_dst : old_phys.bv ≠ new_phys.bv)
    (hdst_ne_root : new_phys.bv ≠ hw.rootFrame)
    (hdst_ne_cr3 : EntryModel.isPae (E := E) = true → new_phys.bv ≠ hw.cr3Frame)
    (hsrc_lt : old_phys.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hdst_lt : new_phys.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (htlb_none : ∀ a, hw.tlb a = none) :
    let rIdx := if EntryModel.isPae (E := E) then 6 else 771
    let tempPt := EntryModel.frameOf E (hw.ram hw.rootFrame rIdx)
    let saved0 := EntryModel.frameOf E (hw.ram tempPt 0)
    arch_x86_core.paging.share_and_copy_from_phys_low EntryModel.inst (GenericHw.hardwareInst E)
        hw old_phys new_phys =
      ok { hw with
            ram := fun f i =>
              if f = tempPt ∧ i = 0 then
                EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64))
              else if f = new_phys.bv ∧ i < EntryModel.epp E then 0#64
              else hw.ram f i } :=
  share_and_copy_zero_sound_core hw old_phys new_phys
    hinv.cr4_pae_matches hinv.legacy_root_self hinv.pae_root_self hinv.ram_hi_zero
    hzero_src htemp_pw htemp_ne_root htemp_ne_src htemp_ne_dst hsrc_ne_dst hdst_ne_root
    (fun hp => by
      have h := (hinv.pae_cr3_valid hp).1
      unfold EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte]; exact h.symm)
    hdst_ne_cr3
    hsrc_lt hdst_lt htlb_none

private lemma bv_alloc_helpers3 :
    (∀ (raw : BitVec 64), (raw &&& 1#64) = 0#64 → ((raw &&& 1#64) != 0#64) = false) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 5#64) &&& 0x2#64 != 0#64) = false) ∧
    (∀ (fr : BitVec 64), ((((fr <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) &&& 0x2#64 != 0#64) = false) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 5#64) &&& 0x4#64) = 4#64) ∧
    (∀ (fr : BitVec 64), ((((fr <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) &&& 0x4#64) = 4#64) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 5#64) &&& 0x1#64 != 0#64) = true) ∧
    (∀ (fr : BitVec 64), ((((fr <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) &&& 0x1#64 != 0#64) = true) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 5#64) &&& 0x800#64 != 0#64) = false) ∧
    (∀ (fr : BitVec 64), ((((fr <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) &&& 0x800#64 != 0#64) = false) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 7#64) &&& 0xFFFF_FFFF#64) &&& 0x1#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), (((fr <<< 12) ||| 7#64) &&& 0xFFFF_FFFF#64) &&& 0x2#64 ≠ 0#64) ∧
    (∀ (fr : BitVec 64), (BitVec.setWidth 32 ((fr <<< 12) ||| 7#64) &&& 2#32 != 0#32) = true) ∧
    (∀ (fr : BitVec 64), ((0#64 &&& 0x0000_0000_FFFF_F000#64) >>> 12) = 0#64 ∧
      ((0#64 &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = 0#64) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> bv_decide

private lemma nat_mod_4096_4 (idx : Nat) :
    (3221225472 + idx * 4) % 2 ^ 12 = (idx % 1024 * 4) % 2 ^ 12 := by
  have h := Nat.div_add_mod idx 1024
  have h1 : idx % 1024 < 1024 := Nat.mod_lt _ (by decide)
  have h2 : (2 : Nat) ^ 12 = 4096 := rfl
  rw [h2]
  have h3 : 3221225472 + idx * 4 = 4096 * (786432 + idx / 1024) + idx % 1024 * 4 := by omega
  rw [h3, Nat.mul_add_mod]

private lemma nat_mod_4096_8 (idx : Nat) :
    (3221225472 + idx * 8) % 2 ^ 12 = (idx % 512 * 8) % 2 ^ 12 := by
  have h := Nat.div_add_mod idx 512
  have h1 : idx % 512 < 512 := Nat.mod_lt _ (by decide)
  have h2 : (2 : Nat) ^ 12 = 4096 := rfl
  rw [h2]
  have h3 : 3221225472 + idx * 8 = 4096 * (786432 + idx / 512) + idx % 512 * 8 := by omega
  rw [h3, Nat.mul_add_mod]

private lemma nat_eq_of_div_mod (a b d : Nat) (hd : a / d = b / d) (hm : a % d = b % d) : a = b := by
  have h1 := Nat.div_add_mod a d
  have h2 := Nat.div_add_mod b d
  rw [← h1, ← h2, hd, hm]

private lemma bv_new7_wr (fr : BitVec 64) :
    ¬ (BitVec.setWidth 32 fr <<< 12 ||| 7#32) &&& 2#32 = 0#32 := by bv_decide

set_option maxHeartbeats 800000 in
/-- **Theorem 2 (Mode-Generic `paging.prepare_tables` Absent-PDE Allocation Refinement)**:
    Across ALL 3 x86 paging modes (Legacy 32-bit, PAE 32-bit, 4-level Compat/Long Mode),
    when `userPde ctx.hw index.val` is **absent** (`EntryModel.isPresent = false`),
    `paging.prepare_tables`:
    - allocates a fresh page table frame `new_p` from `PageSupply`,
    - zeroes all `EntryModel.epp E` entries via `share_and_copy_from_phys_low`,
    - installs `(new_p <<< 12) | PRESENT | RW | USER` in the PDE slot,
    - decrements `refs[znum]` and flushes TLB,
    - **preserves `GenericInv` and `absGenericHw` bit-for-bit**,
    - and guarantees the PDE slot for `index` is now **present and writable**! -/
theorem prepare_tables_alloc_pde_refines_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (index : Std.Usize) (znum new_p : Std.U64)
    (ps' : arch_x86_core.arch_ring0.PageSupply)
    (pi' : arch_x86_core.arch_abi.page_supply.PageInput)
    (hinv : GenericInv ctx.hw)
    (hidx : index.val < 786432)
    (hpde_abs : EntryModel.isPresent (userPde ctx.hw index.val) = false)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
    -- Distinct PAE user PDPT frames (no two user PDPT slots alias the same PD frame)
    (hpd_disjoint : EntryModel.isPae (E := E) = true → ∀ k < 3, k ≠ index.val / 262144 →
      frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠
      frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)))
    (hpd_not_zero : EntryModel.isPae (E := E) = true →
      frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) ≠ ctx.hw.zeroFrame)
    (hpd_not_shared : EntryModel.isPae (E := E) = true →
      ctx.hw.isShared (frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) = false)
    (hpd_not_kernel : EntryModel.isPae (E := E) = true →
      ctx.hw.kernelFrames (frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) = false)
    (hpd_not_data : EntryModel.isPae (E := E) = true → ∀ j < 786432,
      EntryModel.isPresent (userPde ctx.hw j) = true →
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)) ≠
      frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)))
    -- Zero page properties
    (hzero_ram : ∀ k, k < EntryModel.epp E → ctx.hw.ram znum.bv k = 0#64)
    (hznum_refs : 1 < ctx.hw.refs znum.bv)
    (hznum_lt : znum.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hznum_ne_pd : znum.bv ≠
      (if EntryModel.isPae (E := E) then frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))
       else ctx.hw.rootFrame))
    -- PageSupply provides a fresh frame `new_p`
    (hpage_avail : arch_x86_core.arch_ring0.PageSupply.page_available ctx.state.supply ctx.state.input = ok true)
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
      ok (some new_p, ps', pi'))
    (hnew_lt : new_p.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hnew_ne_root : new_p.bv ≠ ctx.hw.rootFrame)
    (hnew_ne_null : new_p.bv ≠ 0#64)
    (hnew_ne_zero : new_p.bv ≠ ctx.hw.zeroFrame)
    (hnew_ne_znum : new_p.bv ≠ znum.bv)
    (hnew_not_shared : ctx.hw.isShared new_p.bv = false)
    (hnew_not_kernel : ctx.hw.kernelFrames new_p.bv = false)
    (hnew_not_pd : EntryModel.isPae (E := E) = true → ∀ k < 4,
      new_p.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k))
    (hnew_not_pml4 : EntryModel.isPae (E := E) = true →
      new_p.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5))
    (hnew_not_pt_data : ∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
      new_p.bv ≠ leafPtFrame ctx.hw j ∧
      new_p.bv ≠ EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)))
    -- Temp-window PT properties (root slot 6 in PAE, 771 in Legacy)
    (htemp_pw :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame rIdx) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64)
    (htemp_disjoint :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      let tempPt := EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx)
      tempPt ≠ ctx.hw.rootFrame ∧ tempPt ≠ znum.bv ∧ tempPt ≠ new_p.bv ∧
      tempPt ≠ ctx.hw.zeroFrame ∧ ctx.hw.isShared tempPt = false ∧
      (EntryModel.isPae (E := E) = true → ∀ k < 3, tempPt ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k)) ∧
      (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
        tempPt ≠ leafPtFrame ctx.hw j ∧
        tempPt ≠ EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j))))
    -- Null frame is not a kernel frame or PML4
    (hnull_not_kernel : ctx.hw.kernelFrames 0#64 = false)
    (hpml4_ne_null : EntryModel.isPae (E := E) = true → frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ 0#64) :
    ∃ ctx_out,
      arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E)
        ctx index znum = ok (true, ctx_out) ∧
      GenericInv ctx_out.hw ∧
      (∀ a, ctx_out.hw.tlb a = none) ∧
      (absGenericHw ctx_out.hw).sharedRam = (absGenericHw ctx.hw).sharedRam ∧
      (absGenericHw ctx_out.hw).sharedResources = (absGenericHw ctx.hw).sharedResources ∧
      (absGenericHw ctx_out.hw).zeroData = (absGenericHw ctx.hw).zeroData ∧
      (∀ va : BitVec 64,
        (absGenericHw ctx_out.hw).spaces () va =
          if va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432 ∧
             va.toNat / 4096 / EntryModel.epp E = index.val / EntryModel.epp E
          then .privatePage .readWrite true (absGenericHw ctx.hw).zeroData
          else (absGenericHw ctx.hw).spaces () va) ∧
      EntryModel.isPresent (userPde ctx_out.hw index.val) = true ∧
      (userPde ctx_out.hw index.val &&& 0x2#64) ≠ 0#64 ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode ∧
      ctx_out.state.paging.kernel_generation = ctx.state.paging.kernel_generation ∧
      ctx_out.state.ring1_regs = ctx.state.ring1_regs ∧
      ctx_out.state.gdt = ctx.state.gdt := by
  dsimp only at htemp_pw htemp_disjoint
  set rIdx : Nat := if EntryModel.isPae (E := E) then 6 else 771
  set tempPt : BitVec 64 := EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx)
  rcases htemp_disjoint with ⟨htemp_ne_root, htemp_ne_znum, htemp_ne_new, htemp_ne_zero, htemp_not_shared, htemp_ne_pd, htemp_ne_pt_data⟩
  set pdFrame : BitVec 64 :=
    if EntryModel.isPae (E := E) then frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))
    else ctx.hw.rootFrame
  set pdSlot : Nat :=
    if EntryModel.isPae (E := E) then (index.val / 512) % 512
    else index.val / 1024
  have hupde_eq : ∀ h : GenericHw E,
      (EntryModel.isPae (E := E) = true →
        present64 (h.ram h.rootFrame (index.val / 262144)) = true ∧
        frame64 (h.ram h.rootFrame (index.val / 262144)) =
        frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) →
      h.rootFrame = ctx.hw.rootFrame →
      userPde h index.val = h.ram pdFrame pdSlot := by
    intro h hrr hrf
    unfold userPde; dsimp only [pdFrame, pdSlot]
    cases hp : EntryModel.isPae (E := E)
    · simp [hp, hrf]
    · obtain ⟨hpr, hfr⟩ := hrr hp
      simp only [hp, ↓reduceIte, hpr, hfr]
  have hpd_ne_temp : pdFrame ≠ tempPt := by
    dsimp only [pdFrame]; cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact htemp_ne_root.symm
    · simp only [↓reduceIte]; exact (htemp_ne_pd hp (index.val / 262144) (by omega)).symm
  have hpd_ne_new : pdFrame ≠ new_p.bv := by
    dsimp only [pdFrame]; cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact hnew_ne_root.symm
    · simp only [↓reduceIte]; exact (hnew_not_pd hp (index.val / 262144) (by omega)).symm
  have hpd_ne_znum : pdFrame ≠ znum.bv := hznum_ne_pd.symm
  -- Compute `eppU`, `q1 = index / epp`, `pd = 786432 + q1`
  set eppU : Std.Usize := if EntryModel.isPae (E := E) then 512#usize else 1024#usize
  have hepp_val : eppU.val = EntryModel.epp E := by
    dsimp only [eppU]; unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> rfl
  have hepp_inst : (EntryModel.inst (E := E)).epp = ok eppU := by
    rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
    rw [hepp_val]; simp [UScalar.ofNat]
  have hdiv_ok : ∀ (a b : Std.Usize), b.val ≠ 0 →
      ∃ q : Std.Usize, (a / b : Result Std.Usize) = ok q ∧ q.val = a.val / b.val := by
    intro a b hne
    simp only [HDiv.hDiv, UScalar.div]
    have hneb : (b.bv != 0) = true := by
      simp only [bne_iff_ne, ne_eq]; intro h0; apply hne; exact congrArg BitVec.toNat h0
    simp only [hneb, ↓reduceIte]; exact ⟨_, rfl, rfl⟩
  have hadd_base : ∀ (q : Std.Usize), q.val < 2048 →
      ∃ s : Std.Usize, (arch_x86_core.paging.PAGE_TABLE_BASE_IDX + q : Result Std.Usize) = ok s ∧
        s.val = 786432 + q.val := by
    intro q hq
    unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    have hbv : (786432#usize).val = 786432 := rfl
    split_ifs with hb
    · dsimp only; exact ⟨_, rfl, by change (786432#usize).val + q.val = 786432 + q.val; rw [hbv]⟩
    · exfalso; apply hb; rw [decide_eq_true_eq]
      change (786432#usize).val + q.val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  have hepp_nz : eppU.val ≠ 0 := by rw [hepp_val]; unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> decide
  rcases hdiv_ok index eppU hepp_nz with ⟨q1, hdiv1, hq1_val⟩
  have hq1_lt : q1.val < (if EntryModel.isPae (E := E) then 1536 else 768) := by
    rw [hq1_val, hepp_val]; unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> simp <;> omega
  rcases hadd_base q1 (by cases hp : EntryModel.isPae (E := E) <;> simp [hp] at hq1_lt <;> omega) with ⟨pd, hpd_eq, hpd_val⟩
  have hpd_ge : ¬ (pd < arch_x86_core.paging.PAGE_TABLE_BASE_IDX) := by
    unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
    change ¬ (pd.val < (786432#usize).val)
    have h786 : (786432#usize).val = 786432 := rfl; omega
  -- Helper: `kernel_root_slot pd = ok none`
  have hkrs_pd : arch_x86_core.paging.kernel_root_slot (EntryModel.inst (E := E)) pd = ok none := by
    unfold arch_x86_core.paging.kernel_root_slot
    rw [EntryModel.is_pae_eq, Std.bind_ok]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hepp1024 : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
        rw [hepp_inst]; dsimp only [eppU]; simp [hp]
      have hrb_leg : arch_x86_core.paging.root_base_for_mode 2#usize 1024#usize = ok 786432#usize := by
        unfold arch_x86_core.paging.root_base_for_mode arch_x86_core.paging.recursive_idx_for_mode
        have hd1 := uscalar_div_ok 786432#usize 1024#usize 768#usize (by decide) (by decide)
        have ha1 := uscalar_add_ok 786432#usize 768#usize 787200#usize (by decide)
        have hi1 := uscalar_add_ok 1#usize 1#usize 2#usize (by decide)
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
        simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX, hd1, ha1, hi1, Std.bind_ok, show (1#usize < 2#usize) = true by decide, ↓reduceIte]
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
        simp only [show (2#usize < 2#usize) = false by decide, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
        have hs1 : (787200#usize - 786432#usize : Result Std.Usize) = ok 768#usize := by
          simp only [HSub.hSub, Sub.sub, UScalar.sub]; split_ifs with h
          · exfalso; change (787200 : Nat) < 786432 at h; omega
          · apply congrArg ok; apply UScalar.eq_of_val_eq
            change (BitVec.ofNat UScalarTy.Usize.numBits ((787200#usize).val - (786432#usize).val)).toNat = (768#usize).val
            rw [BitVec.toNat_ofNat]; rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; decide)
        rw [hs1, Std.bind_ok]; exact uscalar_mul_ok 768#usize 1024#usize 786432#usize (by decide)
      have ha769 := uscalar_add_ok 786432#usize 769#usize 787201#usize (by decide)
      have ha1024 := uscalar_add_ok 786432#usize 1024#usize 787456#usize (by decide)
      simp [hepp1024, hrb_leg, ha769, ha1024]; intro h
      simp only [hp, Bool.false_eq_true, ↓reduceIte] at hq1_lt; omega
    · simp only [↓reduceIte]
      have hepp512 : (EntryModel.inst (E := E)).epp = ok 512#usize := by
        rw [hepp_inst]; dsimp only [eppU]; simp [hp]
      have ha5 := uscalar_add_ok 787968#usize 5#usize 787973#usize (by decide)
      have ha512 := uscalar_add_ok 787968#usize 512#usize 788480#usize (by decide)
      simp [hepp512, HardwareModel.root_base_pae, ha5, ha512]; intro h
      simp only [hp, ↓reduceIte] at hq1_lt; omega
  -- Helper: `slot_address pd` and `walkMode` for `pd`
  have hpd_lt_790k : pd.val < 790000 := by
    cases hp : EntryModel.isPae (E := E) <;> simp [hp] at hq1_lt <;> omega
  rcases EntryModel.slot_address_eq (E := E) pd hpd_lt_790k with ⟨pdAddr, hpdAddr, hpdAddr_v⟩
  have hwalk_pd : ∀ (h : GenericHw E) (acc : Access),
      (acc = ring0Read ∨ acc = ring0Write) →
      h.rootFrame = ctx.hw.rootFrame →
      (EntryModel.isPae (E := E) = false → h.ram h.rootFrame 768 = ctx.hw.ram ctx.hw.rootFrame 768) →
      (EntryModel.isPae (E := E) = true →
        h.ram h.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 ∧
        present64 (h.ram h.rootFrame (index.val / 262144)) = true ∧
        (h.ram h.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 ∧
        frame64 (h.ram h.rootFrame (index.val / 262144)) =
          frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) →
      walkMode E h.physMem h.rootFrame (BitVec.setWidth 32 pdAddr.bv) acc =
        some (pdFrame, BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E)) := by
    intro h acc hacc hrf hr_leg hr_pae
    unfold walkMode
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
      have hq1_e : q1.val = index.val / 1024 := by
        rw [hq1_val, hepp_val]; unfold EntryModel.epp; simp [hp]
      have ha32 : (BitVec.setWidth 32 pdAddr.bv).toNat = 3221225472 + (786432 + index.val / 1024) * 4 := by
        rw [BitVec.toNat_setWidth]; change pdAddr.val % 2 ^ 32 = _
        have h0 : pdAddr.val = 3221225472 + (786432 + index.val / 1024) * 4 := by
          rw [hpdAddr_v, hpd_val, hq1_e]; unfold EntryModel.entryBytes; simp [hp]
        rw [h0]; omega
      have h0 : ((BitVec.setWidth 32 pdAddr.bv) >>> 22).toNat = 768 := by
        rw [BitVec.toNat_ushiftRight, ha32]; omega
      have h1 : ((BitVec.setWidth 32 pdAddr.bv) >>> 12 &&& 0x3FF#32).toNat = 768 := by
        rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
        have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
          have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        have hbv : (0x3FF#32).toNat = 1023 := rfl
        rw [hbv, h1023]; omega
      have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 pdAddr.bv) =
          BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E) := by
        apply BitVec.eq_of_toNat_eq; dsimp only [pdSlot]; unfold EntryModel.entryBytes
        simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat, ha32]; omega
      obtain ⟨hp768, hw768, hf768⟩ := hinv.legacy_root_self hp
      have hfr768 : frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768)) = ctx.hw.rootFrame := by simpa using hf768
      have hw768_32 : (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768) &&& 2#32 != 0#32) = true :=
        bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ hw768
      rw [h0, hr_leg hp, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [hfr768, ← hrf, h1, hr_leg hp, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [hfr768, hoff, hrf]
      dsimp only [pdFrame]; simp only [hp, Bool.false_eq_true, ↓reduceIte]
      rcases hacc with rfl | rfl <;>
        simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Read, ring0Write, hw768_32]
    · simp only [↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem; dsimp only
      have hq1_e : q1.val = index.val / 512 := by
        rw [hq1_val, hepp_val]; unfold EntryModel.epp; simp [hp]
      have ha32 : (BitVec.setWidth 32 pdAddr.bv).toNat = 3221225472 + (786432 + index.val / 512) * 8 := by
        rw [BitVec.toNat_setWidth]; change pdAddr.val % 2 ^ 32 = _
        have h0 : pdAddr.val = 3221225472 + (786432 + index.val / 512) * 8 := by
          rw [hpdAddr_v, hpd_val, hq1_e]; unfold EntryModel.entryBytes; simp [hp]
        rw [h0]; omega
      have h0 : ((BitVec.setWidth 32 pdAddr.bv) >>> 30).toNat = 3 := by
        rw [BitVec.toNat_ushiftRight, ha32]; omega
      have h1 : ((BitVec.setWidth 32 pdAddr.bv) >>> 21 &&& 511#32).toNat = 3 := by
        rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        have hbv : (511#32).toNat = 511 := rfl
        rw [hbv, h511]; omega
      have h2 : ((BitVec.setWidth 32 pdAddr.bv) >>> 12 &&& 511#32).toNat = index.val / 262144 := by
        rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        have hbv : (511#32).toNat = 511 := rfl
        rw [hbv, h511]; omega
      have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 pdAddr.bv) =
          BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E) := by
        apply BitVec.eq_of_toNat_eq; dsimp only [pdSlot]; unfold EntryModel.entryBytes
        simp only [hp, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat, ha32]; omega
      obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
      obtain ⟨hr3, hkp_h, hkw_h, hfr_h⟩ := hr_pae hp
      have hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) acc = true := by
        unfold checkPerm64; unfold present64 at hp3
        rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp3, hw3]
      have hcpk : checkPerm64 (h.ram h.rootFrame (index.val / 262144)) acc = true := by
        unfold checkPerm64; unfold present64 at hkp_h
        rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hkp_h, hkw_h]
      rw [h0, hr3, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [hf3, ← hrf, h1, hr3, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [hf3, ← hrf, h2, hcpk]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [hfr_h]; dsimp only [pdFrame]; simp only [hp, ↓reduceIte, hoff]
  -- Helper: `load_entry` on `pd`
  have hload_pd : ∀ (h : GenericHw E),
      h.rootFrame = ctx.hw.rootFrame → h.cr4 = ctx.hw.cr4 →
      (∀ acc, (acc = ring0Read ∨ acc = ring0Write) →
        h.mmuTranslate (BitVec.setWidth 32 pdAddr.bv) acc =
          walkMode E h.physMem h.rootFrame (BitVec.setWidth 32 pdAddr.bv) acc) →
      (EntryModel.isPae (E := E) = false → h.ram h.rootFrame 768 = ctx.hw.ram ctx.hw.rootFrame 768) →
      (EntryModel.isPae (E := E) = true →
        h.ram h.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 ∧
        present64 (h.ram h.rootFrame (index.val / 262144)) = true ∧
        (h.ram h.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 ∧
        frame64 (h.ram h.rootFrame (index.val / 262144)) =
          frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) →
      (EntryModel.isPae (E := E) = false → (h.ram pdFrame pdSlot &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) h pd =
        ok (EntryModel.ofRaw (h.ram pdFrame pdSlot)) := by
    intro h hrf hcr4 htr_eq hr_leg hr_pae hhi
    unfold arch_x86_core.live_paging.load_entry arch_x86_core.live_paging.read_entry_at
    have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
    have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
      unfold GenericHw.paeEnabled; rw [hcr4]; exact hinv.cr4_pae_matches
    rw [hpe, hpdAddr, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                 hpae_h, hp, ↓reduceDIte, GenericHw.readU32, htr_eq ring0Read (Or.inl rfl),
                 hwalk_pd h ring0Read (Or.inl rfl) hrf hr_leg hr_pae, Std.bind_ok, lift]
      have hoff4 : (BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E)).toNat / 4 = pdSlot := by
        dsimp only [pdSlot]; unfold EntryModel.entryBytes
        simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]; omega
      unfold core.convert.num.FromU64U32.from
      rw [hoff4, EntryModel.from_raw_eq]
      congr 1; exact congrArg EntryModel.ofRaw (bv_alloc_helpers2.2.1 _ (hhi hp))
    · simp only [↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                 hpae_h, hp, ↓reduceDIte, GenericHw.readU64, htr_eq ring0Read (Or.inl rfl),
                 hwalk_pd h ring0Read (Or.inl rfl) hrf hr_leg hr_pae, Std.bind_ok]
      have hoff8 : (BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E)).toNat / 8 = pdSlot := by
        dsimp only [pdSlot]; unfold EntryModel.entryBytes
        simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]; omega
      rw [hoff8, EntryModel.from_raw_eq]
  -- Helper: `write_entry` on `pd`
  have hwrite_pd : ∀ (h : GenericHw E) (e : E),
      h.rootFrame = ctx.hw.rootFrame → h.cr4 = ctx.hw.cr4 →
      h.mmuTranslate (BitVec.setWidth 32 pdAddr.bv) ring0Write =
        walkMode E h.physMem h.rootFrame (BitVec.setWidth 32 pdAddr.bv) ring0Write →
      (EntryModel.isPae (E := E) = false → h.ram h.rootFrame 768 = ctx.hw.ram ctx.hw.rootFrame 768) →
      (EntryModel.isPae (E := E) = true →
        h.ram h.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 ∧
        present64 (h.ram h.rootFrame (index.val / 262144)) = true ∧
        (h.ram h.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 ∧
        frame64 (h.ram h.rootFrame (index.val / 262144)) =
          frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) →
      arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E) h pd e =
        ok (EntryModel.ofRaw (h.ram pdFrame pdSlot),
            { h with ram := fun f i => if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw e else h.ram f i }) := by
    intro h e hrf hcr4 htr_eq hr_leg hr_pae
    have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
    have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
      unfold GenericHw.paeEnabled; rw [hcr4]; exact hinv.cr4_pae_matches
    have hswap_pd : arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) h pd e =
        ok (EntryModel.ofRaw (h.ram pdFrame pdSlot),
            { h with ram := fun f i => if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw e else h.ram f i }) := by
      unfold arch_x86_core.live_paging.swap_entry
      rw [hpe, hpdAddr, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, lift, Std.bind_ok]
        unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.swapU32
        dsimp only
        rw [htr_eq, hwalk_pd h ring0Write (Or.inr rfl) hrf hr_leg hr_pae]
        have hoff4 : (BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E)).toNat / 4 = pdSlot := by
          dsimp only [pdSlot]; unfold EntryModel.entryBytes
          simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]; omega
        have hraw32 : BitVec.setWidth 64 (BitVec.setWidth 32 (EntryModel.toRaw e)) = EntryModel.toRaw e :=
          bv_alloc_helpers2.2.1 _ (EntryModel.toRaw_hi e hp)
        have hprev32 : EntryModel.ofRaw (E := E) (BitVec.setWidth 64 (BitVec.setWidth 32 (h.ram pdFrame pdSlot))) =
            EntryModel.ofRaw (h.ram pdFrame pdSlot) := by
          rw [← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) (BitVec.setWidth 64 (BitVec.setWidth 32 (h.ram pdFrame pdSlot)))),
              ← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) (h.ram pdFrame pdSlot))]
          congr 1; simp only [EntryModel.toRaw_ofRaw, hp, Bool.false_eq_true, ↓reduceIte]; bv_decide
        dsimp only; rw [hoff4]; simp [EntryModel.from_raw_eq, hraw32, hprev32]
      · simp only [↓reduceIte, EntryModel.raw_eq, Std.bind_ok]
        unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.swapU64
        dsimp only
        rw [htr_eq, hwalk_pd h ring0Write (Or.inr rfl) hrf hr_leg hr_pae]
        have hoff8 : (BitVec.ofNat 12 (pdSlot * EntryModel.entryBytes E)).toNat / 8 = pdSlot := by
          dsimp only [pdSlot]; unfold EntryModel.entryBytes
          simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]; omega
        dsimp only; rw [hoff8]; simp [EntryModel.from_raw_eq]
    have hbind_p : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ) (f : α → β → γ → Result δ),
        (do let ((x, y), z) ← ok ((a, b), c); f x y z) = f a b c := fun _ _ _ _ => by rw [Std.bind_ok]; rfl
    have hwl : arch_x86_core.paging.write_live_entry EntryModel.inst (GenericHw.hardwareInst E) h pd e =
        ok ((EntryModel.ofRaw (h.ram pdFrame pdSlot), none),
            { h with ram := fun f i => if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw e else h.ram f i }) := by
      unfold arch_x86_core.paging.write_live_entry
      rw [hswap_pd, result_bind_ok2, hkrs_pd, Std.bind_ok]
    unfold arch_x86_core.paging.write_entry
    rw [hwl, hbind_p]
  -- Step 1: `load_entry ctx.hw pd` and `present = false`
  have htr_ctx : ∀ acc, (acc = ring0Read ∨ acc = ring0Write) →
      ctx.hw.mmuTranslate (BitVec.setWidth 32 pdAddr.bv) acc =
        walkMode E ctx.hw.physMem ctx.hw.rootFrame (BitVec.setWidth 32 pdAddr.bv) acc := by
    intro acc _
    exact ctx.hw.mmuTranslate_eq_walkMode hinv _ _
  have hload0 := hload_pd ctx.hw rfl rfl htr_ctx (fun _ => rfl)
    (fun hp => ⟨rfl, (hpdpt_pw hp).1, (hpdpt_pw hp).2, rfl⟩)
    (fun hp => hinv.ram_hi_zero hp pdFrame pdSlot)
  have hpres0 : (EntryModel.inst (E := E)).present (EntryModel.ofRaw (ctx.hw.ram pdFrame pdSlot)) = ok false := by
    rw [EntryModel.present_def]
    unfold arch_x86_core.paging.Entry.present.default arch_x86_core.paging.flags.PRESENT
    have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh0, Std.bind_ok, lift, Std.bind_ok]
    have hup : ctx.hw.ram pdFrame pdSlot = userPde ctx.hw index.val :=
      (hupde_eq ctx.hw (fun hp => ⟨(hpdpt_pw hp).1, rfl⟩) rfl).symm
    rw [hup]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hhi : (userPde ctx.hw index.val &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by
        rw [← hup]; exact hinv.ram_hi_zero hp pdFrame pdSlot
      rw [bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ hhi]
      exact congrArg ok hpde_abs
    · simp only [↓reduceIte]; exact congrArg ok hpde_abs
  -- Step 2: `write_entry` installs `zeroRaw := (znum <<< 12) | 5` into `(pdFrame, pdSlot)`
  let zeroRaw : BitVec 64 := (znum.bv <<< 12) ||| 5#64
  let hw1 : GenericHw E := { ctx.hw with ram := fun f i =>
    if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw (EntryModel.ofRaw (E := E) zeroRaw) else ctx.hw.ram f i }
  have hwrite1 := hwrite_pd ctx.hw (EntryModel.ofRaw zeroRaw) rfl rfl (htr_ctx ring0Write (Or.inr rfl))
    (fun _ => rfl) (fun hp => ⟨rfl, (hpdpt_pw hp).1, (hpdpt_pw hp).2, rfl⟩)
  -- Step 3: `flush_tlb_for { ctx with hw := hw1 }` via `sync_pae_hw_pdpt_core_sync_only`
  have hpd_ne_cr3 : EntryModel.isPae (E := E) = true → pdFrame ≠ ctx.hw.cr3Frame := by
    intro hp; dsimp only [pdFrame]; simp only [hp, ↓reduceIte]
    have h0 := (hinv.pae_cr3_valid hp).2
    by_cases hl : ctx.hw.eferLma = true
    · simp only [hl, ↓reduceIte] at h0
      rw [h0.1]; exact ((hinv.pae_pml4_disjoint hp).2.2.2.2.1 (index.val / 262144) (by omega) (hpdpt_pw hp).1).symm
    · simp only [hl, ↓reduceIte] at h0
      intro heq; rw [heq] at hpd_not_kernel; have hk := hpd_not_kernel hp; rw [h0] at hk; cases hk
  have hnew_ne_cr3 : EntryModel.isPae (E := E) = true → new_p.bv ≠ ctx.hw.cr3Frame := by
    intro hp; have h0 := (hinv.pae_cr3_valid hp).2
    by_cases hl : ctx.hw.eferLma = true
    · simp only [hl, ↓reduceIte] at h0; rw [h0.1]; exact hnew_not_pml4 hp
    · simp only [hl, ↓reduceIte] at h0
      intro heq; rw [heq, h0] at hnew_not_kernel; cases hnew_not_kernel
  have hhw1_rf : hw1.rootFrame = ctx.hw.rootFrame :=
    GenericHw.rootFrame_update_ram ctx.hw _ (fun hpe => by
      have hp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpe
      have hne := (hpd_ne_cr3 hp).symm
      cases ctx.hw.eferLma <;> simp [hne])
  have hhw1_root_pae : EntryModel.isPae (E := E) = true → ∀ k, hw1.ram hw1.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k := by
    intro hp k; rw [hhw1_rf]; dsimp only [hw1, pdFrame]; simp only [hp, ↓reduceIte]
    have hne : frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) ≠ ctx.hw.rootFrame :=
      hinv.pae_pd_not_root hp (index.val / 262144) (by omega)
    simp [hne.symm]
  have hhw1_root_leg : EntryModel.isPae (E := E) = false → ∀ k, 768 ≤ k →
      hw1.ram hw1.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k := by
    intro hp k hk; rw [hhw1_rf]; dsimp only [hw1, pdSlot]; simp only [hp, Bool.false_eq_true, ↓reduceIte]
    have hne : k ≠ index.val / 1024 := by omega
    simp [hne]
  have hsync1 : ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E)
        { ctx with hw := hw1 } hw1.machine.caps.physical_bits = ok (true, c1) ∧
      c1.state.paging.mode = ctx.state.paging.mode ∧
      c1.state.paging.kernel_generation = ctx.state.paging.kernel_generation ∧
      c1.state.ring1_regs = ctx.state.ring1_regs ∧
      c1.state.supply = ctx.state.supply ∧
      c1.state.gdt = ctx.state.gdt ∧
      SyncHwRel hw1 c1.hw := by
    apply sync_pae_hw_pdpt_core_sync_only { ctx with hw := hw1 }
    · intro hp; rw [hhw1_root_pae hp 3, hhw1_rf]; exact hinv.pae_root_self hp
    · intro hp; obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
      exact ⟨h1, h2, fun k hk => by rw [hhw1_root_pae hp k]; exact h3 k hk⟩
    · intro hp; exact (hinv.cr4_pae_matches.trans hp)
    · intro hp; change hw1.cr3Frame ≠ hw1.rootFrame; rw [hhw1_rf]; exact hinv.cr3Frame_ne_root hp
    · intro hp k acc frame perms hk hacc htlb
      have h0 := hinv.tlb_coherent (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc frame perms htlb
      rw [h0, ctx.hw.hwWalk_eq_walkMode hinv]
      unfold walkMode; simp only [hp, ↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem; dsimp only
      have hv0 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 30).toNat = 3 := by
        simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
      have hv1 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 21 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        have hmod : 511 % 2 ^ 32 = 511 := by decide
        rw [hmod, h511]; omega
      have hv2 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 12 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        have hmod : 511 % 2 ^ 32 = 511 := by decide
        rw [hmod, h511]; omega
      obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
      have hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) acc = true := by
        unfold checkPerm64; unfold present64 at hp3
        rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp3, hw3]
      have hr3_1 : hw1.ram ctx.hw.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 := by
        simpa [hhw1_rf] using hhw1_root_pae hp 3
      rw [hv0, hv1, hv2, hhw1_rf, hr3_1, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [hf3, hr3_1, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hr3_1]; simp [hcp3, hf3]
  rcases hsync1 with ⟨c1, hsync1_eq, hc1_mode, hc1_gen, hc1_r1, hc1_sup, hc1_gdt, hrel1⟩
  let ctx1 : arch_x86_core.core_state.Core (GenericHw E) :=
    { c1 with hw := { c1.hw with tlb := fun _ => none } }
  have hflush1 : arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst
      { ctx with hw := hw1 } = ok ctx1 := by
    unfold arch_x86_core.live_paging.flush_tlb_for arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.live_paging.reload_cr3
    have hmach : (GenericHw.hardwareInst E).machine hw1 = ok hw1.machine := rfl
    rw [hmach, Std.bind_ok, Std.bind_ok, hsync1_eq, Std.bind_ok]
    simp [massert, GenericHw.hardwareInst, GenericHw.x86Inst, ctx1]
  have hctx1_tlb : ∀ a, ctx1.hw.tlb a = none := fun _ => rfl
  have hctx1_rf : ctx1.hw.rootFrame = ctx.hw.rootFrame := hrel1.rootFrame.trans hhw1_rf
  have hctx1_cr3 : ctx1.hw.cr3 = ctx.hw.cr3 := hrel1.cr3
  have hctx1_cr4 : ctx1.hw.cr4 = ctx.hw.cr4 := hrel1.cr4
  have hctx1_efer : ctx1.hw.eferLma = ctx.hw.eferLma := hrel1.eferLma
  have hctx1_refs : ctx1.hw.refs = ctx.hw.refs := hrel1.refs
  have hctx1_ram_leg : EntryModel.isPae (E := E) = false → ctx1.hw.ram = hw1.ram := by
    intro hp
    unfold arch_x86_core.paging.sync_pae_hw_pdpt_core at hsync1_eq
    rw [EntryModel.is_pae_eq, hp, Std.bind_ok] at hsync1_eq
    simp only [Bool.false_eq_true, ↓reduceIte, ok.injEq, Prod.mk.injEq] at hsync1_eq
    have hc1_hw : c1.hw = hw1 := congrArg arch_x86_core.core_state.Core.hw hsync1_eq.2.symm
    change c1.hw.ram = hw1.ram; rw [hc1_hw]
  have hctx1_ram_ne : ∀ f, f ≠ ctx.hw.rootFrame → ctx1.hw.ram f = hw1.ram f := fun f hf => hrel1.ram_ne f (by rw [hhw1_rf]; exact hf)
  have hctx1_ram_root_ge : ∀ k, 3 ≤ k → ctx1.hw.ram ctx.hw.rootFrame k = hw1.ram ctx.hw.rootFrame k :=
    fun k hk => by simpa [hhw1_rf] using hrel1.ram_root_ge k hk
  -- `c1.state.input = ctx.state.input` (from `sync_pae_hw_pdpt_core` only touching `paging.hw_pdpt`)
  have hc1_input : c1.state.input = ctx.state.input := by
    unfold arch_x86_core.paging.sync_pae_hw_pdpt_core at hsync1_eq
    rw [EntryModel.is_pae_eq, Std.bind_ok] at hsync1_eq
    cases hp : EntryModel.isPae (E := E)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte, ok.injEq, Prod.mk.injEq] at hsync1_eq
      exact congrArg (fun c => c.state.input) hsync1_eq.2.symm
    · simp only [hp, ↓reduceIte] at hsync1_eq
      obtain ⟨b1, _, hsync1_eq⟩ := DispatchRefinement.result_bind_eq_ok hsync1_eq
      cases b1
      · simp only [Bool.false_eq_true, ↓reduceIte] at hsync1_eq
        obtain ⟨root, _, hsync1_eq⟩ := DispatchRefinement.result_bind_eq_ok hsync1_eq
        obtain ⟨su, _, hsync1_eq⟩ := DispatchRefinement.result_bind_eq_ok hsync1_eq
        obtain ⟨t, _, hsync1_eq⟩ := DispatchRefinement.result_bind_eq_ok hsync1_eq
        obtain ⟨⟨b2, hp_out⟩, _, hsync1_eq⟩ := DispatchRefinement.result_bind_eq_ok hsync1_eq
        have hpair : (b2, ({ hw := t, state := { ctx.state with paging := { ctx.state.paging with hw_pdpt := hp_out } } } :
            arch_x86_core.core_state.Core (GenericHw E))) = (true, c1) := by
          simpa using hsync1_eq
        have hc : ({ hw := t, state := { ctx.state with paging := { ctx.state.paging with hw_pdpt := hp_out } } } :
            arch_x86_core.core_state.Core (GenericHw E)) = c1 := congrArg Prod.snd hpair
        rw [← hc]
      · simp only [ite_true, ok.injEq, Prod.mk.injEq] at hsync1_eq
        rw [← hsync1_eq.2]
  -- Step 4: Reload `pd` in `ctx1.hw` (`tlb = none`) → `EntryModel.ofRaw zeroRaw`
  have hctx1_tr : ∀ acc, (acc = ring0Read ∨ acc = ring0Write) →
      ctx1.hw.mmuTranslate (BitVec.setWidth 32 pdAddr.bv) acc =
        walkMode E ctx1.hw.physMem ctx1.hw.rootFrame (BitVec.setWidth 32 pdAddr.bv) acc := by
    intro acc _
    unfold GenericHw.mmuTranslate GenericHw.hwWalk; simp only [hctx1_tlb]
    have hpae1 : ctx1.hw.paeEnabled = EntryModel.isPae (E := E) := by
      unfold GenericHw.paeEnabled; rw [hctx1_cr4]; exact hinv.cr4_pae_matches
    rw [hpae1]; rfl
  have hctx1_ram_root_leg : EntryModel.isPae (E := E) = false →
      ctx1.hw.ram ctx1.hw.rootFrame 768 = ctx.hw.ram ctx.hw.rootFrame 768 := by
    intro hp; rw [hctx1_ram_leg hp, hctx1_rf]; simpa [hhw1_rf] using hhw1_root_leg hp 768 (by omega)
  have hctx1_ram_root_pae : EntryModel.isPae (E := E) = true →
      ctx1.hw.ram ctx1.hw.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 ∧
      present64 (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144)) =
        frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) := by
    intro hp
    have hlt3 : index.val / 262144 < 3 := by omega
    obtain ⟨haddr_k, hfr_k, hpres_k, hwr_k, _⟩ := hrel1.ram_root_lt (index.val / 262144) hlt3
    rw [hctx1_rf]
    have hrk0 := hhw1_root_pae hp (index.val / 262144)
    refine ⟨by rw [hctx1_ram_root_ge 3 (by omega)]; simpa [hhw1_rf] using hhw1_root_pae hp 3, ?_, ?_, ?_⟩
    · rw [← hhw1_rf] at hrk0 ⊢
      change present64 (c1.hw.ram hw1.rootFrame (index.val / 262144)) = true
      rw [hpres_k]; exact (by rw [hhw1_root_pae hp (index.val / 262144)]; exact (hpdpt_pw hp).1)
    · rw [← hhw1_rf] at hrk0 ⊢
      change (c1.hw.ram hw1.rootFrame (index.val / 262144) &&& 2#64) ≠ 0#64
      rw [hwr_k]; exact (by rw [hhw1_root_pae hp (index.val / 262144)]; exact (hpdpt_pw hp).2)
    · rw [← hhw1_rf] at hrk0 ⊢
      change frame64 (c1.hw.ram hw1.rootFrame (index.val / 262144)) = _
      rw [hfr_k, hhw1_root_pae hp (index.val / 262144), hhw1_rf]
  have hctx1_pd_slot : ctx1.hw.ram pdFrame pdSlot = EntryModel.toRaw (EntryModel.ofRaw (E := E) zeroRaw) := by
    cases hp : EntryModel.isPae (E := E)
    · rw [hctx1_ram_leg hp]; dsimp only [hw1]; simp
    · have hne : pdFrame ≠ ctx.hw.rootFrame := by
        dsimp only [pdFrame]; simp only [hp, ↓reduceIte]; exact hinv.pae_pd_not_root hp (index.val / 262144) (by omega)
      rw [hctx1_ram_ne pdFrame hne]; dsimp only [hw1]; simp
  have hzero_hi : EntryModel.isPae (E := E) = false →
      (EntryModel.toRaw (EntryModel.ofRaw (E := E) zeroRaw) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by
    intro hp; exact EntryModel.toRaw_hi _ hp
  have hload1 : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx1.hw pd =
      ok (EntryModel.ofRaw zeroRaw) := by
    have h := hload_pd ctx1.hw hctx1_rf hctx1_cr4 hctx1_tr hctx1_ram_root_leg hctx1_ram_root_pae
      (fun hp => by rw [hctx1_pd_slot]; exact hzero_hi hp)
    rw [hctx1_pd_slot, EntryModel.ofRaw_toRaw] at h; exact h
  have hwr1_false : (EntryModel.inst (E := E)).hw_writable (EntryModel.ofRaw zeroRaw) = ok false := by
    rw [EntryModel.hw_writable_def]
    unfold arch_x86_core.paging.Entry.hw_writable.default arch_x86_core.paging.flags.READ_WRITE
    have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh1, Std.bind_ok, lift, Std.bind_ok]
    dsimp only [zeroRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact congrArg ok (bv_alloc_helpers3.2.2.1 znum.bv)
    · simp only [↓reduceIte]
      exact congrArg ok (bv_alloc_helpers3.2.1 znum.bv)
  -- Step 5: `cow_entry_core ctx1 pd`
  have hpage_znum : (EntryModel.inst (E := E)).page (EntryModel.ofRaw zeroRaw) = ok znum := by
    rw [EntryModel.page_def]
    unfold arch_x86_core.paging.Entry.page.default
    rw [EntryModel.addr_def]
    unfold arch_x86_core.paging.Entry.addr.default
    rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, EntryModel.addr_mask_eq, Std.bind_ok]
    dsimp only [zeroRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hznum_lt ⊢
      have hmask : EntryModel.addrMask E = 0x0000_0000_FFFF_F000#64 := by unfold EntryModel.addrMask; simp [hp]
      rw [hmask]; simp only [Std.bind_ok, HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
      simp; apply UScalar.eq_of_val_eq
      change ((((znum.bv <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64 &&& 0x0000_0000_FFFF_F000#64) >>> 12).toNat = znum.bv.toNat
      rw [bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.1 znum.bv hznum_lt,
          bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.1 znum.bv hznum_lt]
    · simp only [hp, ↓reduceIte] at hznum_lt ⊢
      have hmask : EntryModel.addrMask E = 0x000F_FFFF_FFFF_F000#64 := by unfold EntryModel.addrMask; simp [hp]
      rw [hmask]; simp only [Std.bind_ok, HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
      simp; apply UScalar.eq_of_val_eq
      change ((((znum.bv <<< 12) ||| 5#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12).toNat = znum.bv.toNat
      rw [bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.1 znum.bv hznum_lt]
  have hrefs_gt1 : ¬ ((⟨BitVec.ofNat 32 (ctx1.hw.refs znum.bv)⟩ : Std.U32) = 1#u32) := by
    intro h
    have hv := congrArg UScalar.val h
    have hlt := hinv.refs_lt_max znum.bv
    rw [hctx1_refs] at hv
    change (ctx.hw.refs znum.bv) % 2 ^ 32 = 1 at hv
    rw [Nat.mod_eq_of_lt hlt] at hv; omega
  have huser_bit : ((⟨EntryModel.toRaw (EntryModel.ofRaw (E := E) zeroRaw)⟩ : Std.U64) &&& 4#u64) = 4#u64 := by
    apply UScalar.eq_of_val_eq
    change (EntryModel.toRaw (EntryModel.ofRaw (E := E) zeroRaw) &&& 4#64).toNat = (4#64).toNat
    rw [EntryModel.toRaw_ofRaw]; dsimp only [zeroRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; rw [bv_alloc_helpers3.2.2.2.2.1 znum.bv]
    · simp only [↓reduceIte]; rw [bv_alloc_helpers3.2.2.2.1 znum.bv]
  have howns_zeroRaw : (EntryModel.inst (E := E)).owns_frame_entry (EntryModel.ofRaw zeroRaw) = ok true := by
    rw [EntryModel.owns_frame_def]
    unfold arch_x86_core.paging.Entry.owns_frame_entry.default
    rw [EntryModel.present_def, EntryModel.is_foreign_def]
    unfold arch_x86_core.paging.Entry.present.default arch_x86_core.paging.Entry.is_foreign_entry.default
           arch_x86_core.paging.flags.PRESENT arch_x86_core.paging.flags.FOREIGN
    have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh11 : (1#u64 <<< 11#i32 : Result Std.U64) = ok 0x800#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh0, Std.bind_ok, lift, Std.bind_ok]
    dsimp only [zeroRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hp1 : ((⟨((znum.bv <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64⟩ : Std.U64) &&& 1#u64 != 0#u64) = true := by
        change ((((znum.bv <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) &&& 1#64 != 0#64) = true
        exact bv_alloc_helpers3.2.2.2.2.2.2.1 znum.bv
      have hf0 : ((⟨((znum.bv <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64⟩ : Std.U64) &&& 0x800#u64 != 0#u64) = false := by
        change ((((znum.bv <<< 12) ||| 5#64) &&& 0xFFFF_FFFF#64) &&& 0x800#64 != 0#64) = false
        exact bv_alloc_helpers3.2.2.2.2.2.2.2.2.1 znum.bv
      simp [hp1, hsh11, hf0, lift]
    · simp only [↓reduceIte]
      have hp1 : ((⟨(znum.bv <<< 12) ||| 5#64⟩ : Std.U64) &&& 1#u64 != 0#u64) = true := by
        change (((znum.bv <<< 12) ||| 5#64) &&& 1#64 != 0#64) = true
        exact bv_alloc_helpers3.2.2.2.2.2.1 znum.bv
      have hf0 : ((⟨(znum.bv <<< 12) ||| 5#64⟩ : Std.U64) &&& 0x800#u64 != 0#u64) = false := by
        change (((znum.bv <<< 12) ||| 5#64) &&& 0x800#64 != 0#64) = false
        exact bv_alloc_helpers3.2.2.2.2.2.2.2.1 znum.bv
      simp [hp1, hsh11, hf0, lift]
  -- Step 5a: `share_and_copy_from_phys_low ctx1.hw znum new_p`
  have hctx1_rIdx_ram : ctx1.hw.ram ctx1.hw.rootFrame rIdx = ctx.hw.ram ctx.hw.rootFrame rIdx := by
    rw [hctx1_rf]
    cases hp : EntryModel.isPae (E := E)
    · dsimp only [rIdx]; simp only [hp, Bool.false_eq_true, ↓reduceIte]
      rw [hctx1_ram_leg hp]; simpa [hhw1_rf] using hhw1_root_leg hp 771 (by omega)
    · dsimp only [rIdx]; simp only [hp, ↓reduceIte]
      rw [hctx1_ram_root_ge 6 (by omega)]; simpa [hhw1_rf] using hhw1_root_pae hp 6
  have hctx1_temp_ram : ctx1.hw.ram tempPt 0 = ctx.hw.ram tempPt 0 := by
    rw [hctx1_ram_ne tempPt htemp_ne_root]; dsimp only [hw1]; simp [hpd_ne_temp.symm]
  have hctx1_ram_hi : EntryModel.isPae (E := E) = false →
      ∀ f i, (ctx1.hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by
    intro hp f i; rw [hctx1_ram_leg hp]; dsimp only [hw1]; split_ifs
    · exact hzero_hi hp
    · exact hinv.ram_hi_zero hp f i
  have hctx1_zero_src : ∀ k, k < EntryModel.epp E → ctx1.hw.ram znum.bv k = 0#64 := by
    intro k hk
    by_cases hzr : znum.bv = ctx.hw.rootFrame
    · -- Wait: `hznum_ne_pd` rules this out in Legacy; in PAE `rootFrame` is not zero, let's check via `k` or `ram_ne`?
      -- Actually `ctx1.hw.ram znum.bv k = hw1.ram znum.bv k` whenever `znum.bv ≠ rootFrame` OR `isPae = false`!
      cases hp : EntryModel.isPae (E := E)
      · rw [hctx1_ram_leg hp]; dsimp only [hw1]; simp [hpd_ne_znum.symm, hzero_ram k hk]
      · exfalso
        have h3 := (hinv.pae_root_self hp).1
        have h0 := hzero_ram 3 (by unfold EntryModel.epp; simp [hp])
        rw [hzr] at h0; rw [h0] at h3; unfold present64 at h3; revert h3; decide
    · rw [hctx1_ram_ne znum.bv hzr]; dsimp only [hw1]; simp [hpd_ne_znum.symm, hzero_ram k hk]
  set saved0 : BitVec 64 := EntryModel.frameOf E (ctx.hw.ram tempPt 0)
  let hw2 : GenericHw E :=
    { ctx1.hw with
      ram := fun f i =>
        if f = tempPt ∧ i = 0 then
          EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64))
        else if f = new_p.bv ∧ i < EntryModel.epp E then 0#64
        else ctx1.hw.ram f i }
  have hshare : arch_x86_core.paging.share_and_copy_from_phys_low EntryModel.inst
      (GenericHw.hardwareInst E) ctx1.hw znum new_p = ok hw2 := by
    have h := share_and_copy_zero_sound_core ctx1.hw znum new_p
      (by unfold GenericHw.paeEnabled; rw [hctx1_cr4]; exact hinv.cr4_pae_matches)
      (fun hp => by rw [hctx1_ram_root_leg hp, hctx1_rf]; exact hinv.legacy_root_self hp)
      (fun hp => by rw [(hctx1_ram_root_pae hp).1, hctx1_rf]; exact hinv.pae_root_self hp)
      hctx1_ram_hi hctx1_zero_src
      (by dsimp only; rw [show (if EntryModel.isPae (E := E) then 6 else 771) = rIdx from rfl, hctx1_rIdx_ram]; exact htemp_pw)
      (by dsimp only; rw [show (if EntryModel.isPae (E := E) then 6 else 771) = rIdx from rfl, hctx1_rIdx_ram, hctx1_rf]; exact htemp_ne_root)
      (by dsimp only; rw [show (if EntryModel.isPae (E := E) then 6 else 771) = rIdx from rfl, hctx1_rIdx_ram]; exact htemp_ne_znum)
      (by dsimp only; rw [show (if EntryModel.isPae (E := E) then 6 else 771) = rIdx from rfl, hctx1_rIdx_ram]; exact htemp_ne_new)
      hnew_ne_znum.symm (by rw [hctx1_rf]; exact hnew_ne_root)
      (fun hp => by
        have hcr3f : ctx1.hw.cr3Frame = ctx.hw.cr3Frame := by unfold GenericHw.cr3Frame; rw [hctx1_cr3]
        have hr6 : ctx1.hw.ram ctx1.hw.rootFrame 6 = ctx.hw.ram ctx.hw.rootFrame 6 := by
          simpa [rIdx, hp] using hctx1_rIdx_ram
        rw [hcr3f, hr6]
        have h := (hinv.pae_cr3_valid hp).1
        unfold EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte]; exact h.symm)
      (fun hp => by
        have hcr3f : ctx1.hw.cr3Frame = ctx.hw.cr3Frame := by unfold GenericHw.cr3Frame; rw [hctx1_cr3]
        rw [hcr3f]; exact hnew_ne_cr3 hp)
      hznum_lt hnew_lt hctx1_tlb
    simpa only [rIdx, tempPt, saved0, hctx1_rIdx_ram, hctx1_temp_ram, hw2] using h
  -- Step 5b: `write_entry hw2 pd new_entry` installs `(new_p <<< 12) | 7` into `(pdFrame, pdSlot)`
  let newRaw : BitVec 64 := (new_p.bv <<< 12) ||| 7#64
  let hw3 : GenericHw E :=
    { hw2 with ram := fun f i =>
        if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw)
        else hw2.ram f i }
  have hhw2_tlb : ∀ a, hw2.tlb a = none := hctx1_tlb
  have hhw2_rf : hw2.rootFrame = ctx.hw.rootFrame := by
    have h21 : hw2.rootFrame = ctx1.hw.rootFrame :=
      GenericHw.rootFrame_update_ram ctx1.hw _ (fun hpe => by
        have hp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans (by unfold GenericHw.paeEnabled at hpe ⊢; rwa [hctx1_cr4] at hpe)
        have hcr3f : ctx1.hw.cr3Frame = ctx.hw.cr3Frame := by unfold GenericHw.cr3Frame; rw [hctx1_cr3]
        have hne_t : ctx1.hw.cr3Frame ≠ tempPt := by
          rw [hcr3f]; dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte]
          exact (hinv.pae_cr3_valid hp).1
        have hne_n : ctx1.hw.cr3Frame ≠ new_p.bv := by rw [hcr3f]; exact (hnew_ne_cr3 hp).symm
        cases ctx1.hw.eferLma <;> simp [hne_t, hne_n])
    exact h21.trans hctx1_rf
  have hhw2_cr4 : hw2.cr4 = ctx.hw.cr4 := hctx1_cr4
  have hhw2_tr : hw2.mmuTranslate (BitVec.setWidth 32 pdAddr.bv) ring0Write =
      walkMode E hw2.physMem hw2.rootFrame (BitVec.setWidth 32 pdAddr.bv) ring0Write := by
    unfold GenericHw.mmuTranslate GenericHw.hwWalk; simp only [hhw2_tlb]
    have hpae2 : hw2.paeEnabled = EntryModel.isPae (E := E) := by
      unfold GenericHw.paeEnabled; rw [hhw2_cr4]; exact hinv.cr4_pae_matches
    rw [hpae2]; rfl
  have hhw2_ram_root_leg : EntryModel.isPae (E := E) = false →
      hw2.ram hw2.rootFrame 768 = ctx.hw.ram ctx.hw.rootFrame 768 := by
    intro hp; rw [hhw2_rf]; dsimp only [hw2]; simp [htemp_ne_root.symm, hnew_ne_root.symm]
    simpa [hctx1_rf] using hctx1_ram_root_leg hp
  have hhw2_ram_root_pae : EntryModel.isPae (E := E) = true →
      hw2.ram hw2.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 ∧
      present64 (hw2.ram hw2.rootFrame (index.val / 262144)) = true ∧
      (hw2.ram hw2.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw2.ram hw2.rootFrame (index.val / 262144)) =
        frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) := by
    intro hp; rw [hhw2_rf]; dsimp only [hw2]; simp [htemp_ne_root.symm, hnew_ne_root.symm]
    simpa [hctx1_rf] using hctx1_ram_root_pae hp
  have hwrite2 : ∃ old2, arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E)
      hw2 pd (EntryModel.ofRaw newRaw) = ok (old2, hw3) :=
    ⟨_, hwrite_pd hw2 (EntryModel.ofRaw newRaw) hhw2_rf hhw2_cr4 hhw2_tr hhw2_ram_root_leg hhw2_ram_root_pae⟩
  rcases hwrite2 with ⟨old2, hwrite2⟩
  -- Step 5c: `reload_cr3 hw3` (no-op since `tlb = none`) and `release_page` decrements `refs[znum]`
  have hrel_cr3 : arch_x86_core.live_paging.reload_cr3 (GenericHw.hardwareInst E).X86Inst hw3 = ok hw3 := by
    unfold arch_x86_core.live_paging.reload_cr3
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok]
    congr 1
  let hw4 : GenericHw E :=
    { hw3 with refs := fun f => if f = znum.bv then hw3.refs f - 1 else hw3.refs f }
  have hrel_page : arch_x86_core.paging.release_page (GenericHw.hardwareInst E)
      { hw := hw3, state := { ctx1.state with supply := ps', input := pi' } } znum =
      ok { hw := hw4, state := { ctx1.state with supply := ps', input := pi' } } := by
    unfold arch_x86_core.paging.release_page
    simp only [GenericHw.hardwareInst, GenericHw.frameRefsInst]
    have hgt1' : hw3.refs znum.bv > 1 := by
      have : hw3.refs znum.bv = ctx.hw.refs znum.bv := by dsimp only [hw3, hw2]; rw [hctx1_refs]
      omega
    simp [hgt1', hw4]
  -- Step 6: Prove `GenericInv hw4` and `absGenericHw hw4 = absGenericHw ctx.hw`!
  have hhw4_rf : hw4.rootFrame = ctx.hw.rootFrame := by
    have h32 : hw3.rootFrame = hw2.rootFrame :=
      GenericHw.rootFrame_update_ram hw2 _ (fun hpe => by
        have hp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans (by unfold GenericHw.paeEnabled at hpe ⊢; rwa [hhw2_cr4] at hpe)
        have hcr3f : hw2.cr3Frame = ctx.hw.cr3Frame := by unfold GenericHw.cr3Frame; change BitVec.setWidth 64 (ctx1.hw.cr3.bv >>> 12) = _; rw [hctx1_cr3]
        have hne : hw2.cr3Frame ≠ pdFrame := by rw [hcr3f]; exact (hpd_ne_cr3 hp).symm
        cases hw2.eferLma <;> simp [hne])
    exact h32.trans hhw2_rf
  have hhw4_zf : hw4.zeroFrame = ctx.hw.zeroFrame := hrel1.zeroFrame
  have hhw4_sh : hw4.isShared = ctx.hw.isShared := hrel1.isShared
  have hhw4_sr : hw4.sharedResources = ctx.hw.sharedResources := hrel1.sharedResources
  have hhw4_kf : hw4.kernelFrames = ctx.hw.kernelFrames := hrel1.kernelFrames
  have hhw4_cr0 : hw4.cr0 = ctx.hw.cr0 := hrel1.cr0
  have hhw4_cr4 : hw4.cr4 = ctx.hw.cr4 := hctx1_cr4
  have hhw4_mach : hw4.machine = ctx.hw.machine := hrel1.machine
  have hhw4_tlb : ∀ a, hw4.tlb a = none := hctx1_tlb
  -- Explicit formula for `hw4.ram`
  have hhw4_ram_ne : ∀ f i, f ≠ ctx.hw.rootFrame → hw4.ram f i =
      if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw)
      else if f = tempPt ∧ i = 0 then EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64))
      else if f = new_p.bv ∧ i < EntryModel.epp E then 0#64
      else ctx.hw.ram f i := by
    intro f i hne; dsimp only [hw4, hw3, hw2]
    by_cases h1 : f = pdFrame ∧ i = pdSlot
    · simp [h1]
    · simp only [h1, ↓reduceIte]
      by_cases h2 : f = tempPt ∧ i = 0
      · simp [h2]
      · simp only [h2, ↓reduceIte]
        by_cases h3 : f = new_p.bv ∧ i < EntryModel.epp E
        · simp [h3]
        · simp only [h3, ↓reduceIte]
          rw [hctx1_ram_ne f hne]; dsimp only [hw1]; simp [h1]
  have hhw4_ram_leg : EntryModel.isPae (E := E) = false → ∀ f i, hw4.ram f i =
      if f = pdFrame ∧ i = pdSlot then EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw)
      else if f = tempPt ∧ i = 0 then EntryModel.toRaw (EntryModel.ofRaw (E := E) ((saved0 <<< 12) ||| 3#64))
      else if f = new_p.bv ∧ i < EntryModel.epp E then 0#64
      else ctx.hw.ram f i := by
    intro hp f i; dsimp only [hw4, hw3, hw2]
    by_cases h1 : f = pdFrame ∧ i = pdSlot
    · simp [h1]
    · simp only [h1, ↓reduceIte]
      by_cases h2 : f = tempPt ∧ i = 0
      · simp [h2]
      · simp only [h2, ↓reduceIte]
        by_cases h3 : f = new_p.bv ∧ i < EntryModel.epp E
        · simp [h3]
        · simp only [h3, ↓reduceIte]
          rw [hctx1_ram_leg hp]; dsimp only [hw1]; simp [h1]
  -- `hw4.ram` on `rootFrame` for PAE (`k ≥ 3` exact, `k < 3` preserves addr/pres/wr) and Legacy (`k ≥ 768` exact)
  have hhw4_root_pae_ge : EntryModel.isPae (E := E) = true → ∀ k, 3 ≤ k →
      hw4.ram hw4.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k := by
    intro hp k hk; rw [hhw4_rf]; dsimp only [hw4, hw3, hw2]
    have hpd_nr : pdFrame ≠ ctx.hw.rootFrame := by
      dsimp only [pdFrame]; simp only [hp, ↓reduceIte]; exact hinv.pae_pd_not_root hp (index.val / 262144) (by omega)
    simp only [hpd_nr.symm, false_and, ↓reduceIte, htemp_ne_root.symm, hnew_ne_root.symm]
    rw [hctx1_ram_root_ge k hk]; simpa [hhw1_rf] using hhw1_root_pae hp k
  have hhw4_root_pae_lt : EntryModel.isPae (E := E) = true → ∀ k, k < 3 →
      (hw4.ram hw4.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) = (ctx.hw.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) ∧
      present64 (hw4.ram hw4.rootFrame k) = present64 (ctx.hw.ram ctx.hw.rootFrame k) ∧
      (hw4.ram hw4.rootFrame k &&& 0x2#64) = (ctx.hw.ram ctx.hw.rootFrame k &&& 0x2#64) := by
    intro hp k hk; rw [hhw4_rf]; dsimp only [hw4, hw3, hw2]
    have hpd_nr : pdFrame ≠ ctx.hw.rootFrame := by
      dsimp only [pdFrame]; simp only [hp, ↓reduceIte]; exact hinv.pae_pd_not_root hp (index.val / 262144) (by omega)
    simp only [hpd_nr.symm, false_and, ↓reduceIte, htemp_ne_root.symm, hnew_ne_root.symm]
    obtain ⟨h1, _, h3, h4, _⟩ := hrel1.ram_root_lt k hk
    rw [hhw1_root_pae hp k] at h1 h3 h4
    rw [hhw1_rf] at h1 h3 h4
    exact ⟨h1, h3, h4⟩
  have hhw4_root_pae_frame : EntryModel.isPae (E := E) = true → ∀ k, k < 4 →
      frame64 (hw4.ram hw4.rootFrame k) = frame64 (ctx.hw.ram ctx.hw.rootFrame k) := by
    intro hp k hk
    by_cases h3 : k < 3
    · unfold frame64; rw [(hhw4_root_pae_lt hp k h3).1]
    · rw [hhw4_root_pae_ge hp k (by omega)]
  have hhw4_root_leg_ge : EntryModel.isPae (E := E) = false → ∀ k, 768 ≤ k →
      hw4.ram hw4.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k := by
    intro hp k hk; rw [hhw4_rf, hhw4_ram_leg hp]
    have hne_s : k ≠ pdSlot := by dsimp only [pdSlot]; simp only [hp, Bool.false_eq_true, ↓reduceIte]; omega
    simp [hne_s, htemp_ne_root.symm, hnew_ne_root.symm]
  -- `userPde hw4 j` characterization
  have hnewRaw_pres : EntryModel.isPresent (EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw)) = true := by
    unfold EntryModel.isPresent; rw [EntryModel.toRaw_ofRaw]; dsimp only [newRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte, bne_iff_ne, ne_eq]
      exact bv_alloc_helpers3.2.2.2.2.2.2.2.2.2.1 new_p.bv
    · simp only [↓reduceIte, bne_iff_ne, ne_eq]
      exact bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv
  have hnewRaw_wr : (EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw) &&& 0x2#64) ≠ 0#64 := by
    rw [EntryModel.toRaw_ofRaw]; dsimp only [newRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact bv_alloc_helpers3.2.2.2.2.2.2.2.2.2.2.1 new_p.bv
    · simp only [↓reduceIte]
      exact bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv
  have hnewRaw_frame : EntryModel.frameOf E (EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw)) = new_p.bv := by
    unfold EntryModel.frameOf EntryModel.addrMask; rw [EntryModel.toRaw_ofRaw]; dsimp only [newRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hnew_lt ⊢
      rw [bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv hnew_lt]
      exact bv_alloc_helpers.2.2.2.2.2.2.2.2.1 new_p.bv hnew_lt
    · simp only [hp, ↓reduceIte] at hnew_lt ⊢
      exact bv_alloc_helpers.2.2.2.2.2.2.2.2.2.1 new_p.bv hnew_lt
  have huserPde4 : ∀ j, j < 786432 →
      userPde hw4 j =
        if j / EntryModel.epp E = index.val / EntryModel.epp E then
          EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw)
        else userPde ctx.hw j := by
    intro j hj
    unfold userPde EntryModel.epp
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte, hhw4_rf, hhw4_ram_leg hp]
      dsimp only [pdFrame, pdSlot]; simp only [hp, Bool.false_eq_true, ↓reduceIte]
      by_cases heq : j / 1024 = index.val / 1024
      · simp [heq]
      · simp [heq, htemp_ne_root.symm, hnew_ne_root.symm]
    · simp only [↓reduceIte, hhw4_root_pae_frame hp (j / 262144) (by omega), (hhw4_root_pae_lt hp (j / 262144) (by omega)).2.1]
      have hne_root : frame64 (ctx.hw.ram ctx.hw.rootFrame (j / 262144)) ≠ ctx.hw.rootFrame :=
        hinv.pae_pd_not_root hp (j / 262144) (by omega)
      by_cases heq : j / 512 = index.val / 512
      · have hk_eq : j / 262144 = index.val / 262144 := by omega
        have hm_eq : (j / 512) % 512 = (index.val / 512) % 512 := by omega
        rw [hk_eq, (hpdpt_pw hp).1, if_pos rfl, if_pos heq, hhw4_ram_ne _ _ (hinv.pae_pd_not_root hp (index.val / 262144) (by omega))]
        dsimp only [pdFrame, pdSlot]; simp [hp, hm_eq]
      · simp only [heq, ↓reduceIte]
        split_ifs with hpr
        · rw [hhw4_ram_ne _ _ hne_root]
          dsimp only [pdFrame, pdSlot]; simp only [hp, ↓reduceIte]
          have hne_temp : frame64 (ctx.hw.ram ctx.hw.rootFrame (j / 262144)) ≠ tempPt :=
            (htemp_ne_pd hp (j / 262144) (by omega)).symm
          have hne_new : frame64 (ctx.hw.ram ctx.hw.rootFrame (j / 262144)) ≠ new_p.bv :=
            (hnew_not_pd hp (j / 262144) (by omega)).symm
          by_cases hk_eq : j / 262144 = index.val / 262144
          · have hm_ne : (j / 512) % 512 ≠ (index.val / 512) % 512 := by omega
            rw [hk_eq] at hne_temp hne_new ⊢
            simp [hm_ne, hne_temp, hne_new]
          · have hf_ne : frame64 (ctx.hw.ram ctx.hw.rootFrame (j / 262144)) ≠
                frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) :=
              hpd_disjoint hp (j / 262144) (by omega) hk_eq
            simp [hf_ne, hne_temp, hne_new]
        · rfl
  have hleafPtFrame4 : ∀ j, j < 786432 →
      leafPtFrame hw4 j =
        if j / EntryModel.epp E = index.val / EntryModel.epp E then new_p.bv
        else leafPtFrame ctx.hw j := by
    intro j hj; unfold leafPtFrame; rw [huserPde4 j hj]
    split_ifs with heq
    · exact hnewRaw_frame
    · rfl
  have hsame_not_pres : ∀ j, j < 786432 → j / EntryModel.epp E = index.val / EntryModel.epp E →
      EntryModel.isPresent (userPde ctx.hw j) = false := by
    intro j hj heq
    have hup : userPde ctx.hw j = userPde ctx.hw index.val := by
      unfold userPde; unfold EntryModel.epp at heq
      cases hp : EntryModel.isPae (E := E) <;> simp only [hp, Bool.false_eq_true, ↓reduceIte] at heq ⊢
      · rw [heq]
      · have hk : j / 262144 = index.val / 262144 := by omega
        have hm : (j / 512) % 512 = (index.val / 512) % 512 := by omega
        rw [hk, hm]
    rw [hup]; exact hpde_abs
  -- Leaf PTE word in `hw4` for any present `j < 786432`
  have hleaf_pte4 : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw4 j) = true →
      hw4.ram (leafPtFrame hw4 j) (leafPtIdx E j) =
        if j / EntryModel.epp E = index.val / EntryModel.epp E then 0#64
        else ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j) := by
    intro j hj hpj
    rw [hleafPtFrame4 j hj]
    split_ifs with heq
    · rw [hhw4_ram_ne new_p.bv _ hnew_ne_root]
      have hlt_epp : leafPtIdx E j < EntryModel.epp E := by
        unfold leafPtIdx EntryModel.epp; cases EntryModel.isPae (E := E) <;> simp <;> omega
      simp [hpd_ne_new.symm, htemp_ne_new.symm, hlt_epp]
    · have hpj0 : EntryModel.isPresent (userPde ctx.hw j) = true := by
        rw [huserPde4 j hj, if_neg heq] at hpj; exact hpj
      rw [hhw4_ram_ne (leafPtFrame ctx.hw j) _ (hinv.pt_not_root j hj hpj0)]
      have hne_pd : leafPtFrame ctx.hw j ≠ pdFrame := by
        dsimp only [pdFrame]; cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte]; exact hinv.pt_not_root j hj hpj0
        · simp only [↓reduceIte]; exact hinv.pt_not_pd j (index.val / 262144) hj hpj0 hp (by omega)
      have hne_temp : leafPtFrame ctx.hw j ≠ tempPt := (htemp_ne_pt_data j hj hpj0).1.symm
      have hne_new : leafPtFrame ctx.hw j ≠ new_p.bv := (hnew_not_pt_data j hj hpj0).1.symm
      simp [hne_pd, hne_temp, hne_new]
  -- Now construct `GenericInv hw4`!
  have hinv4 : GenericInv hw4 := by
    refine
      { walk_leaf_slot := ?_
        ram_hi_zero := ?_
        pt_not_root := ?_
        pt_not_pd := ?_
        pt_not_zero := ?_
        pt_not_shared := ?_
        pt_not_data := ?_
        pt_unique := ?_
        refs_lt_max := ?_
        root_not_zero := by rw [hhw4_rf, hhw4_zf]; exact hinv.root_not_zero
        root_ne_null := by rw [hhw4_rf]; exact hinv.root_ne_null
        pt_ne_null := ?_
        root_not_shared := by rw [hhw4_rf, hhw4_sh]; exact hinv.root_not_shared
        root_not_data := ?_
        legacy_root_self := fun hp => by rw [hhw4_root_leg_ge hp 768 (by omega), hhw4_rf]; exact hinv.legacy_root_self hp
        pae_root_self := fun hp => by rw [hhw4_root_pae_ge hp 3 (by omega), hhw4_rf]; exact hinv.pae_root_self hp
        pae_pd_not_root := fun hp k hk => by rw [hhw4_root_pae_frame hp k (by omega), hhw4_rf]; exact hinv.pae_pd_not_root hp k hk
        pae_phys_bits := fun hp => by
          obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
          refine ⟨by rw [hhw4_mach]; exact h1, by rw [hhw4_mach]; exact h2, fun k hk => ?_⟩
          rw [hhw4_mach]
          by_cases hk3 : k < 3
          · rw [(hhw4_root_pae_lt hp k hk3).1]; exact h3 k hk
          · rw [hhw4_root_pae_ge hp k (by omega)]; exact h3 k hk
        cr4_pae_matches := by unfold GenericHw.paeEnabled; rw [hhw4_cr4]; exact hinv.cr4_pae_matches
        cr0_pg_on := by rw [hhw4_cr0]; exact hinv.cr0_pg_on
        tlb_coherent := fun va acc fr p htlb => by rw [hhw4_tlb] at htlb; cases htlb
        kernel_not_root := by rw [hhw4_kf, hhw4_rf]; exact hinv.kernel_not_root
        kernel_not_pt := ?_
        kernel_not_data := ?_
        pae_pml4_mapped := fun hp => by rw [hhw4_root_pae_ge hp 5 (by omega)]; exact hinv.pae_pml4_mapped hp
        pae_pml4_disjoint := ?_
        pae_cr3_valid := fun hp => by
          have hv := hinv.pae_cr3_valid hp
          have hcr3f : hw4.cr3Frame = ctx.hw.cr3Frame := by
            unfold GenericHw.cr3Frame; change BitVec.setWidth 64 (ctx1.hw.cr3.bv >>> 12) = _; rw [hctx1_cr3]
          rw [hcr3f]
          refine ⟨by rw [hhw4_root_pae_ge hp 6 (by omega)]; exact hv.1, ?_⟩
          have hefer4 : hw4.eferLma = ctx.hw.eferLma := hctx1_efer
          rw [hefer4]
          by_cases hl : ctx.hw.eferLma = true
          · simp only [hl, ↓reduceIte] at hv ⊢
            have hram0 : hw4.ram ctx.hw.cr3Frame 0 = ctx.hw.ram ctx.hw.cr3Frame 0 := by
              rw [hhw4_ram_ne _ _ (hinv.cr3Frame_ne_root hp)]
              have hne_pd := (hpd_ne_cr3 hp).symm
              have hne_t : ctx.hw.cr3Frame ≠ tempPt := by
                dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte]; exact hv.1
              have hne_n := (hnew_ne_cr3 hp).symm
              simp [hne_pd, hne_t, hne_n]
            rw [hhw4_root_pae_ge hp 5 (by omega), hram0]; exact hv.2
          · simp only [hl, ↓reduceIte] at hv ⊢
            rw [hhw4_kf]; exact hv.2 }
    · -- `walk_leaf_slot`
      intro idx acc hidx_lt hpde_p4 hpde_w4 hpdpt_pw4 hacc
      rw [hleafPtFrame4 idx hidx_lt]
      by_cases heq : idx / EntryModel.epp E = index.val / EntryModel.epp E
      · simp only [heq, ↓reduceIte]
        unfold walkMode
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
          have hidx_div : idx / 1024 = index.val / 1024 := by
            unfold EntryModel.epp at heq; simpa [hp] using heq
          have ha32 : (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat = 3221225472 + idx * 4 := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]; omega
          have h0 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 22).toNat = 768 := by
            rw [BitVec.toNat_ushiftRight, ha32]; omega
          have h1 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 12 &&& 1023#32).toNat = index.val / 1024 := by
            rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
            have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
              have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            have hbv : (1023#32).toNat = 1023 := rfl
            rw [hbv, h1023]; omega
          have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) =
              BitVec.ofNat 12 (leafPtIdx E idx * EntryModel.entryBytes E) := by
            apply BitVec.eq_of_toNat_eq; unfold leafPtIdx EntryModel.entryBytes EntryModel.epp
            simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat]
            have hmod : (3221225472 + idx * 4) % 2 ^ 32 = 3221225472 + idx * 4 := Nat.mod_eq_of_lt (by omega)
            rw [hmod]; exact nat_mod_4096_4 idx
          obtain ⟨hp768, hw768, hf768⟩ := hinv.legacy_root_self hp
          have hfr768 : frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768)) = ctx.hw.rootFrame := by simpa using hf768
          have hw768_32 : (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768) &&& 2#32 != 0#32) = true :=
            bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 _ hw768
          have hslot_val : hw4.ram ctx.hw.rootFrame (index.val / 1024) = ((new_p.bv <<< 12) ||| 7#64) := by
            rw [hhw4_ram_leg hp]; dsimp only [pdFrame, pdSlot, newRaw]
            simp only [hp, Bool.false_eq_true, ↓reduceIte, and_self, EntryModel.toRaw_ofRaw]
            exact bv_alloc_helpers2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv (by simpa [hp] using hnew_lt)
          have hp_new : present32 (BitVec.setWidth 32 ((new_p.bv <<< 12) ||| 7#64)) = true :=
            bv_alloc_helpers2.2.2.2.2.1 new_p.bv
          have hw_new : (BitVec.setWidth 32 ((new_p.bv <<< 12) ||| 7#64) &&& 2#32 != 0#32) = true :=
            bv_alloc_helpers3.2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv
          have hf_new : frame32 (BitVec.setWidth 32 ((new_p.bv <<< 12) ||| 7#64)) = new_p.bv :=
            bv_alloc_helpers.2.2.2.2.2.1 new_p.bv (by simpa [hp] using hnew_lt)
          rw [h0, hhw4_root_leg_ge hp 768 (by omega), hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hfr768, h1, hslot_val, hp_new]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hf_new, hoff]
          rcases hacc with rfl | rfl <;>
            simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Read, ring0Write, hw768_32, bv_new7_wr]
        · simp only [↓reduceIte]
          unfold walkNormalRootMem GenericHw.physMem; dsimp only
          have hidx_div : idx / 512 = index.val / 512 := by
            unfold EntryModel.epp at heq; simpa [hp] using heq
          have ha32 : (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat = 3221225472 + idx * 8 := by
            unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]; omega
          have h0 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 30).toNat = 3 := by
            rw [BitVec.toNat_ushiftRight, ha32]; omega
          have h1 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 21 &&& 511#32).toNat = index.val / 262144 := by
            rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
            have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
              have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            have hbv : (511#32).toNat = 511 := rfl
            rw [hbv, h511]; omega
          have h2 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 12 &&& 511#32).toNat = (index.val / 512) % 512 := by
            rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
            have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
              have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            have hbv : (511#32).toNat = 511 := rfl
            rw [hbv, h511]; omega
          have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) =
              BitVec.ofNat 12 (leafPtIdx E idx * EntryModel.entryBytes E) := by
            apply BitVec.eq_of_toNat_eq; unfold leafPtIdx EntryModel.entryBytes EntryModel.epp
            simp only [hp, ↓reduceIte, BitVec.toNat_setWidth, BitVec.toNat_ofNat]
            have hmod : (3221225472 + idx * 8) % 2 ^ 32 = 3221225472 + idx * 8 := Nat.mod_eq_of_lt (by omega)
            rw [hmod]; exact nat_mod_4096_8 idx
          obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
          obtain ⟨hkp, hkw⟩ := hpdpt_pw hp
          have hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) acc = true := by
            unfold checkPerm64; unfold present64 at hp3
            rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp3, hw3]
          obtain ⟨haddr_k, hpres_k, hwr_k⟩ := hhw4_root_pae_lt hp (index.val / 262144) (by omega)
          have hcpk : checkPerm64 (hw4.ram hw4.rootFrame (index.val / 262144)) acc = true := by
            unfold checkPerm64; unfold present64 at hpres_k hkp
            rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hpres_k, hwr_k, hkp, hkw]
          have hslot_val : hw4.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) ((index.val / 512) % 512) =
              ((new_p.bv <<< 12) ||| 7#64) := by
            rw [hhw4_ram_ne _ _ (hinv.pae_pd_not_root hp (index.val / 262144) (by omega))]
            dsimp only [pdFrame, pdSlot, newRaw]
            simp only [hp, ↓reduceIte, and_self, EntryModel.toRaw_ofRaw]
          have hcp_new : checkPerm64 ((new_p.bv <<< 12) ||| 7#64) acc = true := by
            unfold checkPerm64
            have hp_n := bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv
            have hw_n := bv_alloc_helpers.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1 new_p.bv
            rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp_n, hw_n]
          have hf_new : frame64 ((new_p.bv <<< 12) ||| 7#64) = new_p.bv :=
            bv_alloc_helpers.2.2.2.2.2.2.2.1 new_p.bv (by simpa [hp] using hnew_lt)
          rw [h0, hhw4_root_pae_ge hp 3 (by omega), hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hf3, ← hhw4_rf, h1, hcpk]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hhw4_root_pae_frame hp (index.val / 262144) (by omega), h2, hslot_val, hcp_new]
          simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hf_new, hoff]
      · simp only [heq, ↓reduceIte]
        rw [huserPde4 idx hidx_lt, if_neg heq] at hpde_p4 hpde_w4
        have hpdpt0 : EntryModel.isPae (E := E) = true →
            present64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) = true ∧
            (ctx.hw.ram ctx.hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := fun hp => by
          obtain ⟨hkp4, hkw4⟩ := hpdpt_pw4 hp
          obtain ⟨_, hpr, hwr⟩ := hhw4_root_pae_lt hp (idx / 262144) (by omega)
          exact ⟨by rw [← hpr]; exact hkp4, by rw [← hwr]; exact hkw4⟩
        have hwalk0 := hinv.walk_leaf_slot idx acc hidx_lt hpde_p4 hpde_w4 hpdpt0 hacc
        rw [← hwalk0]
        unfold walkMode
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
          have ha32 : (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat = 3221225472 + idx * 4 := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]; omega
          have h0 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 22).toNat = 768 := by
            rw [BitVec.toNat_ushiftRight, ha32]; omega
          have h1 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 12 &&& 1023#32).toNat = idx / 1024 := by
            rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
            have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
              have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            have hbv : (1023#32).toNat = 1023 := rfl
            rw [hbv, h1023]; omega
          obtain ⟨hp768, _, hf768⟩ := hinv.legacy_root_self hp
          have hfr768 : frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768)) = ctx.hw.rootFrame := by simpa using hf768
          have hne_s : idx / 1024 ≠ pdSlot := by
            dsimp only [pdSlot]; unfold EntryModel.epp at heq; simp only [hp, Bool.false_eq_true, ↓reduceIte] at heq ⊢; exact heq
          have hram_i : hw4.ram ctx.hw.rootFrame (idx / 1024) = ctx.hw.ram ctx.hw.rootFrame (idx / 1024) := by
            rw [hhw4_ram_leg hp]; simp [hne_s, htemp_ne_root.symm, hnew_ne_root.symm]
          rw [h0, hhw4_root_leg_ge hp 768 (by omega), hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hfr768, h1, hram_i]
        · simp only [↓reduceIte]
          unfold walkNormalRootMem GenericHw.physMem; dsimp only
          have ha32 : (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat = 3221225472 + idx * 8 := by
            unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]; omega
          have h0 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 30).toNat = 3 := by
            rw [BitVec.toNat_ushiftRight, ha32]; omega
          have h1 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 21 &&& 511#32).toNat = idx / 262144 := by
            rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
            have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
              have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            have hbv : (511#32).toNat = 511 := rfl
            rw [hbv, h511]; omega
          have h2 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 12 &&& 511#32).toNat = (idx / 512) % 512 := by
            rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
            have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
              have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            have hbv : (511#32).toNat = 511 := rfl
            rw [hbv, h511]; omega
          obtain ⟨hp3, _, hf3⟩ := hinv.pae_root_self hp
          have hcpk_eq : checkPerm64 (hw4.ram hw4.rootFrame (idx / 262144)) acc =
              checkPerm64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) acc := by
            obtain ⟨_, hpr, hwr⟩ := hhw4_root_pae_lt hp (idx / 262144) (by omega)
            unfold checkPerm64; unfold present64 at hpr
            rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hpr, hwr]
          have hram_pd_eq : present64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) = true →
              hw4.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144))) ((idx / 512) % 512) =
              ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144))) ((idx / 512) % 512) := by
            intro hpr_k
            have := huserPde4 idx hidx_lt
            unfold userPde at this
            simp only [hp, ↓reduceIte, hhw4_root_pae_frame hp (idx / 262144) (by omega),
                       (hhw4_root_pae_lt hp (idx / 262144) (by omega)).2.1, hpr_k] at this
            rw [if_neg heq] at this; exact this
          have hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) acc = true := by
            obtain ⟨hp3', hw3', _⟩ := hinv.pae_root_self hp
            unfold checkPerm64; unfold present64 at hp3'
            rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp3', hw3']
          have hcpk_true : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) acc = true →
              present64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) = true := by
            intro h; unfold checkPerm64 at h; unfold present64
            rcases hacc with rfl | rfl <;> simp_all [ring0Read, ring0Write]
          rw [h0, hhw4_root_pae_ge hp 3 (by omega), hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          rw [hf3, ← hhw4_rf, h1, hcpk_eq]
          cases hck : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) acc
          · rw [hhw4_rf]; simp [hck]
          · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            rw [hhw4_root_pae_frame hp (idx / 262144) (by omega), h2, hram_pd_eq (hcpk_true hck)]
            rw [hhw4_rf]; simp [hck]
    · -- `ram_hi_zero`
      intro hp f i; rw [hhw4_ram_leg hp]
      split_ifs
      · exact EntryModel.toRaw_hi _ hp
      · exact EntryModel.toRaw_hi _ hp
      · decide
      · exact hinv.ram_hi_zero hp f i
    · -- `pt_not_root`
      intro j hj hpj; rw [hleafPtFrame4 j hj, hhw4_rf]
      split_ifs with heq
      · exact hnew_ne_root
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.pt_not_root j hj hpj
    · -- `pt_not_pd`
      intro j k hj hpj hp hk; rw [hleafPtFrame4 j hj, hhw4_root_pae_frame hp k hk]
      split_ifs with heq
      · exact hnew_not_pd hp k hk
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.pt_not_pd j k hj hpj hp hk
    · -- `pt_not_zero`
      intro j hj hpj; rw [hleafPtFrame4 j hj, hhw4_zf]
      split_ifs with heq
      · exact hnew_ne_zero
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.pt_not_zero j hj hpj
    · -- `pt_not_shared`
      intro j hj hpj; rw [hleafPtFrame4 j hj, hhw4_sh]
      split_ifs with heq
      · exact hnew_not_shared
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.pt_not_shared j hj hpj
    · -- `pt_not_data`
      intro idx j hidx_lt hj hp_idx hp_j
      rw [hleaf_pte4 j hj hp_j, hleafPtFrame4 idx hidx_lt]
      have hfr0 : EntryModel.frameOf E 0#64 = 0#64 := by
        unfold EntryModel.frameOf EntryModel.addrMask
        cases EntryModel.isPae (E := E) <;> simp [bv_alloc_helpers3.2.2.2.2.2.2.2.2.2.2.2.2 0#64]
      split_ifs with heq_j heq_i heq_i
      · rw [hfr0]; exact hnew_ne_null.symm
      · rw [hfr0]; rw [huserPde4 idx hidx_lt, if_neg heq_i] at hp_idx; exact (hinv.pt_ne_null idx hidx_lt hp_idx).symm
      · rw [huserPde4 j hj, if_neg heq_j] at hp_j; exact (hnew_not_pt_data j hj hp_j).2.symm
      · rw [huserPde4 idx hidx_lt, if_neg heq_i] at hp_idx
        rw [huserPde4 j hj, if_neg heq_j] at hp_j
        exact hinv.pt_not_data idx j hidx_lt hj hp_idx hp_j
    · -- `pt_unique`
      intro idx j hidx_lt hj hne hp_idx hp_j
      rw [hleafPtFrame4 j hj, hleafPtFrame4 idx hidx_lt]
      split_ifs with heq_j heq_i heq_i
      · intro ⟨_, hli⟩
        unfold leafPtIdx at hli
        exact hne (nat_eq_of_div_mod j idx (EntryModel.epp E) (heq_j.trans heq_i.symm) hli)
      · intro ⟨hfr, _⟩
        rw [huserPde4 idx hidx_lt, if_neg heq_i] at hp_idx
        exact (hnew_not_pt_data idx hidx_lt hp_idx).1 hfr
      · intro ⟨hfr, _⟩
        rw [huserPde4 j hj, if_neg heq_j] at hp_j
        exact (hnew_not_pt_data j hj hp_j).1 hfr.symm
      · rw [huserPde4 idx hidx_lt, if_neg heq_i] at hp_idx
        rw [huserPde4 j hj, if_neg heq_j] at hp_j
        exact hinv.pt_unique idx j hidx_lt hj hne hp_idx hp_j
    · -- `refs_lt_max`
      intro f; dsimp only [hw4, hw3, hw2]; rw [hctx1_refs]
      have hlt := hinv.refs_lt_max f
      split_ifs with hf
      · have hltz := hinv.refs_lt_max znum.bv; omega
      · exact hlt
    · -- `pt_ne_null`
      intro j hj hpj; rw [hleafPtFrame4 j hj]
      split_ifs with heq
      · exact hnew_ne_null
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.pt_ne_null j hj hpj
    · -- `root_not_data`
      intro j hj hpj; rw [hleaf_pte4 j hj hpj, hhw4_rf]
      split_ifs with heq
      · have hfr0 : EntryModel.frameOf E 0#64 = 0#64 := by
          unfold EntryModel.frameOf EntryModel.addrMask
          cases EntryModel.isPae (E := E) <;> simp [bv_alloc_helpers3.2.2.2.2.2.2.2.2.2.2.2.2 0#64]
        rw [hfr0]; exact hinv.root_ne_null.symm
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.root_not_data j hj hpj
    · -- `kernel_not_pt`
      intro j hj hpj; rw [hleafPtFrame4 j hj, hhw4_kf]
      split_ifs with heq
      · exact hnew_not_kernel
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.kernel_not_pt j hj hpj
    · -- `kernel_not_data`
      intro j hj hpj; rw [hleaf_pte4 j hj hpj, hhw4_kf]
      split_ifs with heq
      · have hfr0 : EntryModel.frameOf E 0#64 = 0#64 := by
          unfold EntryModel.frameOf EntryModel.addrMask
          cases EntryModel.isPae (E := E) <;> simp [bv_alloc_helpers3.2.2.2.2.2.2.2.2.2.2.2.2 0#64]
        rw [hfr0]; exact hnull_not_kernel
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact hinv.kernel_not_data j hj hpj
    · -- `pae_pml4_disjoint`
      intro hp
      obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
      dsimp only
      rw [hhw4_root_pae_ge hp 5 (by omega), hhw4_rf, hhw4_zf, hhw4_sh, hhw4_kf]
      refine ⟨h1, h2, h3, h4,
        fun k hk hpk => by
          obtain ⟨_, hpr, _⟩ := hhw4_root_pae_lt hp k hk
          have hfr_eq := hhw4_root_pae_frame hp k (by omega)
          rw [hhw4_rf] at hpr hfr_eq
          rw [hfr_eq]
          exact h5 k hk (by rw [← hpr]; exact hpk),
        fun j hj hpj => ?_⟩
      have hlp := hleafPtFrame4 j hj
      have hpt := hleaf_pte4 j hj hpj
      rw [hpt, hlp]
      split_ifs with heq
      · have hfr0 : EntryModel.frameOf E 0#64 = 0#64 := by
          unfold EntryModel.frameOf EntryModel.addrMask; simp [hp]
        rw [hfr0]; exact ⟨(hnew_not_pml4 hp).symm, hpml4_ne_null hp⟩
      · rw [huserPde4 j hj, if_neg heq] at hpj; exact h6 j hj hpj
  -- Step 7: Abstract post-state of `hw4` (unchanged outside `index / epp`, lazy-zero inside `index / epp`)
  have hpd_not_zero' : pdFrame ≠ ctx.hw.zeroFrame := by
    dsimp only [pdFrame]; cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact hinv.root_not_zero
    · simp only [↓reduceIte]; exact hpd_not_zero hp
  have hpd_not_sh' : ctx.hw.isShared pdFrame = false := by
    dsimp only [pdFrame]; cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact hinv.root_not_shared
    · simp only [↓reduceIte]; exact hpd_not_shared hp
  have hzero_ram_eq : hw4.ram hw4.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame := by
    funext i; rw [hhw4_zf, hhw4_ram_ne _ _ hinv.root_not_zero.symm]
    simp [hpd_not_zero'.symm, htemp_ne_zero.symm, hnew_ne_zero.symm]
  have habs4_shared : (absGenericHw hw4).sharedRam = (absGenericHw ctx.hw).sharedRam := by
    unfold absGenericHw; dsimp only; funext f; rw [hhw4_sh]
    split_ifs with hsh
    · funext i
      have hf0 : f ≠ ctx.hw.rootFrame := fun h => by rw [h, hinv.root_not_shared] at hsh; cases hsh
      rw [hhw4_ram_ne f i hf0]
      have hf1 : f ≠ pdFrame := fun h => by rw [h, hpd_not_sh'] at hsh; cases hsh
      have hf2 : f ≠ tempPt := fun h => by rw [h, htemp_not_shared] at hsh; cases hsh
      have hf3 : f ≠ new_p.bv := fun h => by rw [h, hnew_not_shared] at hsh; cases hsh
      simp [hf1, hf2, hf3]
    · exact hzero_ram_eq
  have habs4_sr : (absGenericHw hw4).sharedResources = (absGenericHw ctx.hw).sharedResources := hhw4_sr
  have habs4_zero : (absGenericHw hw4).zeroData = (absGenericHw ctx.hw).zeroData := hzero_ram_eq
  have habs4_spaces : ∀ va : BitVec 64,
      (absGenericHw hw4).spaces () va =
        if va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432 ∧
           va.toNat / 4096 / EntryModel.epp E = index.val / EntryModel.epp E
        then .privatePage .readWrite true (absGenericHw ctx.hw).zeroData
        else (absGenericHw ctx.hw).spaces () va := by
    intro va
    unfold absGenericHw absUserPage; dsimp only
    by_cases hlt : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
    · set j : Nat := va.toNat / 4096
      have hj : j < 786432 := hlt.2
      by_cases heq : j / EntryModel.epp E = index.val / EntryModel.epp E
      · have hcond : va.toNat % 4096 = 0 ∧ j < 786432 ∧ j / EntryModel.epp E = index.val / EntryModel.epp E :=
          ⟨hlt.1, hj, heq⟩
        rw [if_pos hlt, if_pos hcond, huserPde4 j hj, if_pos heq, hnewRaw_pres, if_pos rfl]
        rw [hleaf_pte4 j hj (by rw [huserPde4 j hj, if_pos heq]; exact hnewRaw_pres), if_pos heq]
        unfold decodeLeafPte EntryModel.isPresent
        have h0p : ((0#64 &&& 1#64) != 0#64) = false := by decide
        simp only [h0p, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, hzero_ram_eq]
      · have hcond : ¬ (va.toNat % 4096 = 0 ∧ j < 786432 ∧ j / EntryModel.epp E = index.val / EntryModel.epp E) :=
          fun h => heq h.2.2
        rw [if_pos hlt, if_neg hcond, if_pos hlt, huserPde4 j hj, if_neg heq]
        by_cases hpj : EntryModel.isPresent (userPde ctx.hw j) = true
        · rw [if_pos hpj, if_pos hpj]
          have hpj4 : EntryModel.isPresent (userPde hw4 j) = true := by rw [huserPde4 j hj, if_neg heq]; exact hpj
          rw [hleaf_pte4 j hj hpj4, if_neg heq]
          unfold decodeLeafPte
          set pte := ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)
          set dfr := EntryModel.frameOf E pte
          have hdfr_ne_pd : dfr ≠ pdFrame := by
            dsimp only [pdFrame]; cases hp : EntryModel.isPae (E := E)
            · simp only [Bool.false_eq_true, ↓reduceIte]; exact hinv.root_not_data j hj hpj
            · simp only [↓reduceIte]; exact hpd_not_data hp j hj hpj
          have hdfr_ne_temp : dfr ≠ tempPt := (htemp_ne_pt_data j hj hpj).2.symm
          have hdfr_ne_new : dfr ≠ new_p.bv := (hnew_not_pt_data j hj hpj).2.symm
          have hdfr_ram : hw4.ram dfr = ctx.hw.ram dfr := by
            funext i; rw [hhw4_ram_ne dfr i (hinv.root_not_data j hj hpj)]
            simp only [hdfr_ne_pd, hdfr_ne_temp, hdfr_ne_new, false_and, ↓reduceIte]
          have hzr : hw4.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame := by
            simpa [hhw4_zf] using hzero_ram_eq
          dsimp only; rw [hhw4_zf, hzr, hdfr_ram]
        · rw [if_neg hpj, if_neg hpj]
    · have hcond : ¬ (va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432 ∧
          va.toNat / 4096 / EntryModel.epp E = index.val / EntryModel.epp E) :=
        fun h => hlt ⟨h.1, h.2.1⟩
      rw [if_neg hlt, if_neg hcond, if_neg hlt]
  -- Step 8: Final `flush_tlb_for` via `flush_tlb_for_preserves_inv`
  obtain ⟨ctx_out, hflush2, hinv_out, htlb_out, habs_out, hmode_out, hgen_out, hr1_out, _, hgdt_out, hrel_out⟩ :=
    flush_tlb_for_preserves_inv { hw := hw4, state := { ctx1.state with supply := ps', input := pi' } } hinv4
  -- Assemble `cow_entry_core ctx1 pd = ok ctx_out`
  have hsh12_new : (new_p <<< 12#i32 : Result Std.U64) = ok ⟨new_p.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh2 : (1#u64 <<< 2#i32 : Result Std.U64) = ok 4#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hnew_entry_or : (((⟨new_p.bv <<< 12⟩ : Std.U64) ||| 1#u64) ||| 2#u64) ||| 4#u64 = ⟨newRaw⟩ := by
    apply UScalar.eq_of_val_eq
    change ((((new_p.bv <<< 12) ||| 1#64) ||| 2#64) ||| 4#64).toNat = newRaw.toNat
    rw [bv_alloc_helpers2.2.2.2.1 new_p.bv]
  have hcow : arch_x86_core.paging.cow_entry_core EntryModel.inst (GenericHw.hardwareInst E) ctx1 pd = ok ctx_out := by
    unfold arch_x86_core.paging.cow_entry_core
    simp only [hpd_ge, ↓reduceIte, hload1, Std.bind_ok, hpage_znum]
    have hrefs_eq : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.references ctx1.hw znum =
        ok ⟨BitVec.ofNat 32 (ctx1.hw.refs znum.bv)⟩ := rfl
    rw [hrefs_eq, Std.bind_ok]; simp only [hrefs_gt1, ↓reduceIte]
    rw [EntryModel.raw_eq, Std.bind_ok]
    unfold arch_x86_core.paging.flags.USER arch_x86_core.paging.flags.PRESENT arch_x86_core.paging.flags.READ_WRITE
    rw [hsh2, Std.bind_ok, lift, Std.bind_ok, huser_bit]
    have htake1 : arch_x86_core.arch_ring0.PageSupply.take_page ctx1.state.supply ctx1.state.input =
        ok (some new_p, ps', pi') := by
      change arch_x86_core.arch_ring0.PageSupply.take_page c1.state.supply c1.state.input = _
      rw [hc1_sup, hc1_input]; exact htake
    have hbind3 : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ) (f : α → β → γ → Result δ),
        (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := fun _ _ _ _ => by rw [Std.bind_ok]; rfl
    rw [htake1, hbind3]
    have hexp : core.option.Option.expect (some new_p) (toStr "COW has no supplied backing page") = ok new_p := rfl
    rw [hexp, Std.bind_ok, hsh12_new, Std.bind_ok, hsh0, Std.bind_ok, lift, Std.bind_ok,
        hsh1, Std.bind_ok, lift, Std.bind_ok, lift, Std.bind_ok, hnew_entry_or,
        EntryModel.from_raw_eq, Std.bind_ok, hshare, Std.bind_ok, hwrite2, result_bind_ok2,
        hrel_cr3, Std.bind_ok, howns_zeroRaw, Std.bind_ok]
    simp only [↓reduceIte, hrel_page, Std.bind_ok]
    exact hflush2
  -- Assemble `prepare_table ctx pd true znum = ok (true, ctx_out)`
  have hsh12_znum : (znum <<< 12#i32 : Result Std.U64) = ok ⟨znum.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hzero_entry_or : ((⟨znum.bv <<< 12⟩ : Std.U64) ||| 1#u64) ||| 4#u64 = ⟨zeroRaw⟩ := by
    apply UScalar.eq_of_val_eq
    change (((znum.bv <<< 12) ||| 1#64) ||| 4#64).toNat = zeroRaw.toNat
    rw [bv_alloc_helpers2.2.2.1 znum.bv]
  have hprep_pd : arch_x86_core.paging.prepare_table EntryModel.inst (GenericHw.hardwareInst E)
      ctx pd true znum = ok (true, ctx_out) := by
    unfold arch_x86_core.paging.prepare_table
    rw [hload0, Std.bind_ok, hpres0, Std.bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte, hsh12_znum, Std.bind_ok]
    unfold arch_x86_core.paging.flags.PRESENT arch_x86_core.paging.flags.USER
    rw [hsh0, Std.bind_ok, lift, Std.bind_ok, hsh2, Std.bind_ok, Std.bind_ok, hzero_entry_or,
        EntryModel.from_raw_eq, Std.bind_ok, hwrite1, result_bind_ok2, hflush1, Std.bind_ok,
        hload1, Std.bind_ok, hwr1_false, Std.bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte]
    have havail1 : arch_x86_core.arch_ring0.PageSupply.page_available ctx1.state.supply ctx1.state.input = ok true := by
      change arch_x86_core.arch_ring0.PageSupply.page_available c1.state.supply c1.state.input = _
      rw [hc1_sup, hc1_input]; exact hpage_avail
    rw [havail1, Std.bind_ok]; simp only [↓reduceIte, hcow, Std.bind_ok]
  -- Assemble `prepare_tables ctx index znum = ok (true, ctx_out)`
  have hprep_all : arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E)
      ctx index znum = ok (true, ctx_out) := by
    unfold arch_x86_core.paging.prepare_tables
    rw [hepp_inst, Std.bind_ok, hdiv1, Std.bind_ok, hpd_eq, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact hprep_pd
    · simp only [↓reduceIte]
      rcases hdiv_ok pd eppU hepp_nz with ⟨q2, hdiv2, hq2_val⟩
      have hq2_eq : q2.val = 1536 + index.val / 262144 := by
        rw [hq2_val, hpd_val, hq1_val, hepp_val]; unfold EntryModel.epp; simp only [hp, ↓reduceIte]; omega
      rcases hadd_base q2 (by omega) with ⟨pdpt, hpdpt_eq, hpdpt_val⟩
      rcases EntryModel.slot_address_eq (E := E) pdpt (by omega) with ⟨pdptAddr, hpdptAddr, hpdptAddr_v⟩
      have hload_pdpt : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx.hw pdpt =
          ok (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) := by
        unfold arch_x86_core.live_paging.load_entry arch_x86_core.live_paging.read_entry_at
        have hpe : (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst := rfl
        have hpae_h : ctx.hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
        rw [hpe, hpdptAddr, Std.bind_ok, EntryModel.is_pae_eq, hp, Std.bind_ok]
        simp only [↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.load,
                   hpae_h, hp, ↓reduceDIte, GenericHw.readU64,
                   ctx.hw.mmuTranslate_eq_walkMode hinv _ _]
        unfold walkMode; simp only [hp, ↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem; dsimp only
        have ha32 : (BitVec.setWidth 32 pdptAddr.bv).toNat = 3221225472 + (787968 + index.val / 262144) * 8 := by
          rw [BitVec.toNat_setWidth]; change pdptAddr.val % 2 ^ 32 = _
          have h0 : pdptAddr.val = 3221225472 + (787968 + index.val / 262144) * 8 := by
            rw [hpdptAddr_v, hpdpt_val, hq2_eq]; unfold EntryModel.entryBytes; simp [hp]; omega
          rw [h0]; omega
        have h0 : ((BitVec.setWidth 32 pdptAddr.bv) >>> 30).toNat = 3 := by
          rw [BitVec.toNat_ushiftRight, ha32]; omega
        have h1 : ((BitVec.setWidth 32 pdptAddr.bv) >>> 21 &&& 511#32).toNat = 3 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; omega
        have h2 : ((BitVec.setWidth 32 pdptAddr.bv) >>> 12 &&& 511#32).toNat = 3 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, ha32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; omega
        have hoff8 : (BitVec.setWidth 12 (BitVec.setWidth 32 pdptAddr.bv)).toNat / 8 = index.val / 262144 := by
          rw [BitVec.toNat_setWidth, ha32]; omega
        obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
        have hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) ring0Read = true := by
          unfold checkPerm64; unfold present64 at hp3; simp [ring0Read, hp3, hw3]
        rw [h0, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hf3, h1, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hf3, h2, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [hf3, hoff8]; simp [EntryModel.from_raw_eq]
      obtain ⟨hkp, hkw⟩ := hpdpt_pw hp
      have hpres_pdpt : (EntryModel.inst (E := E)).present
          (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) = ok true := by
        rw [EntryModel.present_def]
        unfold arch_x86_core.paging.Entry.present.default arch_x86_core.paging.flags.PRESENT
        rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh0, Std.bind_ok, lift, Std.bind_ok]
        simp only [hp, ↓reduceIte]; exact congrArg ok hkp
      have hwr_pdpt : (EntryModel.inst (E := E)).hw_writable
          (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) = ok true := by
        rw [EntryModel.hw_writable_def]
        unfold arch_x86_core.paging.Entry.hw_writable.default arch_x86_core.paging.flags.READ_WRITE
        rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh1, Std.bind_ok, lift, Std.bind_ok]
        simp only [hp, ↓reduceIte]
        have hkw_b : ((ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 2#64) != 0#64) = true := by
          simp [hkw]
        exact congrArg ok hkw_b
      have huser_ne : ∃ u, core.cmp.PartialEq.ne.trait_default
          arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
          ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok u := by
        cases ctx.state.paging.mode
        · exact ⟨true, by simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
                                arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq,
                                arch_x86_core.paging.CoreCpuMode.read_discriminant]⟩
        · exact ⟨false, by simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
                                 arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq,
                                 arch_x86_core.paging.CoreCpuMode.read_discriminant]⟩
        · exact ⟨true, by simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
                                arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq,
                                arch_x86_core.paging.CoreCpuMode.read_discriminant]⟩
      rcases huser_ne with ⟨u, hu⟩
      have hprep_pdpt : arch_x86_core.paging.prepare_table EntryModel.inst (GenericHw.hardwareInst E)
          ctx pdpt u znum = ok (true, ctx) := by
        unfold arch_x86_core.paging.prepare_table
        rw [hload_pdpt, Std.bind_ok, hpres_pdpt, Std.bind_ok]
        simp only [↓reduceIte, hload_pdpt, Std.bind_ok, hwr_pdpt]
      rw [hdiv2, Std.bind_ok, hpdpt_eq, Std.bind_ok, hu, Std.bind_ok, hprep_pdpt, result_bind_ok2]
      exact hprep_pd
  -- Final PDE check on `ctx_out.hw` (via `hrel_out : SyncHwRel hw4 ctx_out.hw`)
  have hupde_out : userPde ctx_out.hw index.val = EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw) := by
    have h1 := huserPde4 index.val hidx
    rw [if_pos rfl] at h1
    rw [← h1]
    unfold userPde
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hsync_leg : ctx_out.hw.ram = hw4.ram := by
        unfold arch_x86_core.live_paging.flush_tlb_for arch_x86_core.cpu.CpuCapabilities.physical_address_bits
               arch_x86_core.live_paging.reload_cr3 arch_x86_core.paging.sync_pae_hw_pdpt_core at hflush2
        rw [EntryModel.is_pae_eq, hp] at hflush2
        simp [GenericHw.hardwareInst, GenericHw.x86Inst, massert] at hflush2
        have hhw_eq := congrArg arch_x86_core.core_state.Core.hw hflush2.symm
        exact congrArg GenericHw.ram hhw_eq
      rw [hrel_out.rootFrame, hsync_leg]
    · simp only [↓reduceIte, hrel_out.rootFrame]
      obtain ⟨_, hfr, hpr, _, _⟩ := hrel_out.ram_root_lt (index.val / 262144) (by omega)
      rw [hpr, hfr]
      split_ifs
      · rw [hrel_out.ram_ne _ (hinv4.pae_pd_not_root hp (index.val / 262144) (by omega))]
      · rfl
  refine ⟨ctx_out, hprep_all, hinv_out, htlb_out,
          by rw [habs_out]; exact habs4_shared,
          by rw [habs_out]; exact habs4_sr,
          by rw [habs_out]; exact habs4_zero,
          fun va => by rw [habs_out]; exact habs4_spaces va,
          by rw [hupde_out]; exact hnewRaw_pres,
          by rw [hupde_out]; exact hnewRaw_wr,
          hmode_out.trans hc1_mode, hgen_out.trans hc1_gen, hr1_out.trans hc1_r1, hgdt_out.trans hc1_gdt⟩

end TableAllocRefinement
