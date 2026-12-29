/-
  HighPfRefinement.lean
  =====================
  Verification of 64-bit `high_paging` fault resolution (`page_fault.resolve_high_pf_core`)
  and `paging.high_read_table` / `paging.high_write_table` / `paging.high_table_core`
  on `GenericHw Entry64` (PAE/Compat/Long mode), complementing already-proved
  `GenericPaging.high_clean_core_clears_walkLong4`.

  Discharges `TopLevel.todo_high_paging_pf_and_fill_refines` with ZERO `sorry`.
-/
import ArchX86Core
import GenericPaging
import ForkCleanRefinement

open Aeneas Aeneas.Std
open Aeneas.Std.Result
open GenericPaging
open ForkCleanRefinement
open X86.PageWalk

namespace HighPfRefinement

-- ============================================================================
-- 1. TLB & High-Table Disjointness Predicates
-- ============================================================================

/-- A 64-bit high page-table frame `fr` is disjoint from all 32-bit low page tables,
    `rootFrame` children (optionally allowing slot `allowK`), `zeroFrame`, shared frames,
    `kernelFrames`, and low user data frames. -/
def HighTableFrameDisjointAt (hw : GenericHw arch_x86_core.paging.Entry64) (fr : BitVec 64) (allowK : Option Nat) : Prop :=
  fr ≠ hw.rootFrame ∧ fr ≠ hw.zeroFrame ∧ hw.isShared fr = false ∧ hw.kernelFrames fr = false ∧
  (∀ k < 512, allowK ≠ some k → fr ≠ frame64 (hw.ram hw.rootFrame k)) ∧
  (∀ idx < 786432, EntryModel.isPresent (userPde hw idx) = true →
    fr ≠ leafPtFrame hw idx ∧
    fr ≠ EntryModel.frameOf arch_x86_core.paging.Entry64
      (hw.ram (leafPtFrame hw idx) (leafPtIdx arch_x86_core.paging.Entry64 idx)))

/-- A user 64-bit high page-table frame (PDPT/PD/PT under `PML4[1..255]`) is disjoint from
    all `rootFrame` children (including the temp-window PT in slot 6) and all low page tables. -/
abbrev HighTableFrameDisjoint (hw : GenericHw arch_x86_core.paging.Entry64) (fr : BitVec 64) : Prop :=
  HighTableFrameDisjointAt hw fr none

/-- The PML4 (`pdIdx = 5`) and temp-window (`pdIdx = 6`) ranges are clean in `hw.tlb`,
    `rootFrame[6]` maps a present, writable, disjoint temp-window page table `tempPt`,
    and `rootFrame[5]` is the unique slot pointing to `pml4`. -/
def HighTlbClean (hw : GenericHw arch_x86_core.paging.Entry64) : Prop :=
  (∀ va : BitVec 32, (va >>> 30).toNat = 3 →
    (((va >>> 21) &&& 0x1FF#32).toNat = 5 ∨ ((va >>> 21) &&& 0x1FF#32).toNat = 6) →
    hw.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = none) ∧
  (present64 (hw.ram hw.rootFrame 6) = true ∧ (hw.ram hw.rootFrame 6 &&& 0x2#64) ≠ 0#64) ∧
  HighTableFrameDisjointAt hw (frame64 (hw.ram hw.rootFrame 6)) (some 6) ∧
  (∀ k < 512, k ≠ 5 → frame64 (hw.ram hw.rootFrame k) ≠ frame64 (hw.ram hw.rootFrame 5))

-- ============================================================================
-- 2. `GenericInv` Preservation under Disjoint-Frame & PML4 Updates
-- ============================================================================

private lemma result_bind_ok {α β : Type} (a : α) (f : α → Result β) :
    (do let x ← ok a; f x) = f a := by
  rw [Std.bind_ok]

private lemma result_bind_ok2 {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ) :
    (do let (x, y) ← ok (a, b); f x y) = f a b := by
  rw [Std.bind_ok]; rfl

private lemma result_bind_ok3 {α β γ δ : Type} (a : α) (b : β) (c : γ) (f : α → β → γ → Result δ) :
    (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := by
  rw [Std.bind_ok]; rfl

private lemma result_bind_ok4 {α β γ δ ε : Type} (a : α) (b : β) (c : γ) (d : δ) (f : α → β → γ → δ → Result ε) :
    (do let (x, y, z, w) ← ok (a, b, c, d); f x y z w) = f a b c d := by
  rw [Std.bind_ok]; rfl

private lemma checkPerm64_of_not_present (e : BitVec 64) (acc : Access)
    (hnp : ¬ present64 e = true) : checkPerm64 e acc = false := by
  unfold checkPerm64; unfold present64 at hnp
  have hf : ((e &&& 1#64) != 0#64) = false := by cases h : ((e &&& 1#64) != 0#64) <;> simp_all
  simp [hf]

private lemma va_pdpt_div (va : BitVec 32) : (va >>> 30).toNat = va.toNat / 2 ^ 30 := by
  simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]

private lemma va_pd_div (va : BitVec 32) : ((va >>> 21) &&& 0x1FF#32).toNat = (va.toNat / 2 ^ 21) % 512 := by
  simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
  have h511 : (0x1FF#32).toNat = 2 ^ 9 - 1 := by decide
  rw [h511, Nat.and_two_pow_sub_one_eq_mod]

/-- Updating any frame `fr` satisfying `HighTableFrameDisjointAt hw fr (some 6)` (either
    `tempPt = frame64 (hw.ram hw.rootFrame 6)` or any user high table) and optionally
    flushing `flushVa` from `hw.tlb` preserves `GenericInv` and `HighTlbClean`. -/
private lemma genericInv_update_disjoint_frame
    (hw : GenericHw arch_x86_core.paging.Entry64) (fr : BitVec 64) (idx : Nat) (val : BitVec 64)
    (flushVa : Option (BitVec 64))
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw)
    (hdisj : HighTableFrameDisjointAt hw fr (some 6)) :
    let hw' : GenericHw arch_x86_core.paging.Entry64 :=
      { hw with
        ram := fun f i => if f = fr ∧ i = idx then val else hw.ram f i,
        tlb := match flushVa with
          | none => hw.tlb
          | some a0 => fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (a0 &&& 0xFFFF_FFFF_FFFF_F000#64)
                                then none else hw.tlb a }
    GenericInv hw' ∧ HighTlbClean hw' := by
  intro hw'
  have hne : ∀ f, f ≠ fr → ∀ i, hw'.ram f i = hw.ram f i := fun f hf i => by dsimp only [hw']; simp [hf]
  have hroot : ∀ k, hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k := fun k => hne hw.rootFrame hdisj.1.symm k
  have hpd_ne : ∀ k < 3, frame64 (hw.ram hw.rootFrame k) ≠ fr := fun k hk =>
    (hdisj.2.2.2.2.1 k (by omega) (by simp; omega)).symm
  have hfr_ne_cr3 : fr ≠ hw.cr3Frame := by
    have hv := (hinv.pae_cr3_valid rfl).2
    by_cases hl : hw.eferLma = true
    · simp only [hl, ↓reduceIte] at hv
      rw [hv.1]; exact hdisj.2.2.2.2.1 5 (by omega) (by simp)
    · simp only [hl, ↓reduceIte] at hv
      intro heq; have hk := hdisj.2.2.2.1; rw [heq, hv] at hk; cases hk
  have hrf_eq : hw'.rootFrame = hw.rootFrame := by
    have h0 : ({ hw with ram := fun f i => if f = fr ∧ i = idx then val else hw.ram f i } : GenericHw _).rootFrame = hw.rootFrame :=
      GenericHw.rootFrame_update_ram hw _ (fun _ => by cases hw.eferLma <;> simp [hfr_ne_cr3.symm])
    exact h0
  have hupde : ∀ j, j < 786432 → userPde hw' j = userPde hw j := fun j hj => by
    unfold userPde; rw [hrf_eq]; dsimp only [hw']
    have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
    simp only [hpae, ↓reduceIte, hdisj.1.symm, false_and]
    by_cases hp : present64 (hw.ram hw.rootFrame (j / 262144)) = true
    · simp only [hp, ↓reduceIte, hpd_ne (j / 262144) (by omega), false_and]
    · simp only [hp, Bool.false_eq_true, ↓reduceIte]
  have hlf : ∀ j, j < 786432 → leafPtFrame hw' j = leafPtFrame hw j := fun j hj => by
    unfold leafPtFrame; rw [hupde j hj]
  have htlb_sub : ∀ a fr0 pr0, hw'.tlb a = some (fr0, pr0) → hw.tlb a = some (fr0, pr0) := by
    intro a fr0 pr0 htc
    dsimp only [hw'] at htc
    cases flushVa with
    | none => exact htc
    | some a0 =>
      dsimp only at htc
      by_cases h : (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (a0 &&& 0xFFFF_FFFF_FFFF_F000#64)
      · simp only [h, ↓reduceIte] at htc; cases htc
      · simp only [h, ↓reduceIte] at htc; exact htc
  have hinv' : GenericInv hw' :=
    { walk_leaf_slot := fun j acc hj hpp hpw hpdpt hacc => by
        rw [hupde j hj] at hpp hpw
        have hpd' := hpdpt rfl; rw [hrf_eq, hroot] at hpd'
        rw [hlf j hj, ← hinv.walk_leaf_slot j acc hj hpp hpw (fun _ => hpd') hacc]
        unfold walkMode walkNormalRootMem GenericHw.physMem
        have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
        have heb : EntryModel.entryBytes arch_x86_core.paging.Entry64 = 8 := rfl
        simp only [hpae, ↓reduceIte, heb, hrf_eq]
        have hpdpt3 : ((BitVec.ofNat 32 (3221225472 + j * 8)) >>> 30).toNat = 3 := by
          simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
          rw [Nat.mod_eq_of_lt (by omega)]; omega
        have hpd_i : (((BitVec.ofNat 32 (3221225472 + j * 8)) >>> 21) &&& 0x1FF#32).toNat = j / 262144 := by
          simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
          rw [Nat.mod_eq_of_lt (by omega)]
          have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
          rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
        obtain ⟨_, _, hf3⟩ := hinv.pae_root_self rfl
        rw [hpdpt3, hpd_i, hroot 3, hf3, hroot (j / 262144)]
        simp only [hne _ (hpd_ne (j / 262144) (by omega))]
      ram_hi_zero := fun hp => by cases hp
      pt_not_root := fun j hj hpp => by rw [hlf j hj, hrf_eq]; exact hinv.pt_not_root j hj (by rwa [hupde j hj] at hpp)
      pt_not_pd := fun j k hj hpp hpe hk => by rw [hlf j hj, hrf_eq, hroot]; exact hinv.pt_not_pd j k hj (by rwa [hupde j hj] at hpp) hpe hk
      pt_not_zero := fun j hj hpp => by rw [hlf j hj]; exact hinv.pt_not_zero j hj (by rwa [hupde j hj] at hpp)
      pt_not_shared := fun j hj hpp => by rw [hlf j hj]; exact hinv.pt_not_shared j hj (by rwa [hupde j hj] at hpp)
      pt_not_data := fun j1 j2 hj1 hj2 hp1 hp2 => by
        rw [hupde j1 hj1] at hp1; rw [hupde j2 hj2] at hp2
        rw [hlf j1 hj1, hlf j2 hj2, hne _ (hdisj.2.2.2.2.2 j2 hj2 hp2).1.symm]
        exact hinv.pt_not_data j1 j2 hj1 hj2 hp1 hp2
      pt_unique := fun j1 j2 hj1 hj2 hne_j hp1 hp2 => by
        rw [hlf j1 hj1, hlf j2 hj2]
        exact hinv.pt_unique j1 j2 hj1 hj2 hne_j (by rwa [hupde j1 hj1] at hp1) (by rwa [hupde j2 hj2] at hp2)
      refs_lt_max := hinv.refs_lt_max
      root_not_zero := by rw [hrf_eq]; exact hinv.root_not_zero
      root_ne_null := by rw [hrf_eq]; exact hinv.root_ne_null
      pt_ne_null := fun j hj hpp => by rw [hlf j hj]; exact hinv.pt_ne_null j hj (by rwa [hupde j hj] at hpp)
      root_not_shared := by rw [hrf_eq]; exact hinv.root_not_shared
      root_not_data := fun j hj hpp => by
        rw [hupde j hj] at hpp; rw [hlf j hj, hrf_eq, hne _ (hdisj.2.2.2.2.2 j hj hpp).1.symm]
        exact hinv.root_not_data j hj hpp
      legacy_root_self := fun hp => by cases hp
      pae_root_self := fun hpe => by
        rw [hrf_eq, hroot 3]; exact hinv.pae_root_self hpe
      pae_pd_not_root := fun hpe k hk => by
        rw [hrf_eq, hroot k]; exact hinv.pae_pd_not_root hpe k hk
      pae_phys_bits := fun hpe => by
        obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hpe
        exact ⟨h1, h2, fun k hk => by rw [hrf_eq, hroot k]; exact h3 k hk⟩
      cr4_pae_matches := hinv.cr4_pae_matches
      cr0_pg_on := hinv.cr0_pg_on
      tlb_coherent := fun va acc f0 pr htc => by
        have htc0 := htlb_sub _ f0 pr htc
        have h1 := hinv.tlb_coherent va acc f0 pr htc0
        rw [h1]
        have hcr4 : (hw.cr4.bv &&& 32#32 != 0#32) = true := hinv.cr4_pae_matches
        have hcr4' : (hw'.cr4.bv &&& 32#32 != 0#32) = true := hcr4
        unfold GenericHw.hwWalk walkNormalRootMem GenericHw.physMem
        simp only [GenericHw.paeEnabled, hcr4, hcr4', ↓reduceIte]
        rw [hrf_eq, hroot]
        have hpdpt_lt : (va >>> 30).toNat < 4 := by rw [va_pdpt_div]; have := va.isLt; omega
        have hpd_ne_fr : frame64 (hw.ram hw.rootFrame (va >>> 30).toNat) ≠ fr :=
          (hdisj.2.2.2.2.1 (va >>> 30).toNat (by omega) (by simp; omega)).symm
        simp only [hne _ hpd_ne_fr]
        by_cases h3 : (va >>> 30).toNat = 3
        · rw [h3]
          obtain ⟨_, _, hf3⟩ := hinv.pae_root_self rfl
          rw [hf3]
          have hpd_lt : (((va >>> 21) &&& 0x1FF#32).toNat) < 512 := by rw [va_pd_div]; omega
          have hpd_ne6 : (((va >>> 21) &&& 0x1FF#32).toNat) ≠ 6 := by
            intro h6; rw [htlb_c.1 va h3 (Or.inr h6)] at htc0; cases htc0
          have hpt_ne : frame64 (hw.ram hw.rootFrame (((va >>> 21) &&& 0x1FF#32).toNat)) ≠ fr :=
            (hdisj.2.2.2.2.1 _ hpd_lt (by intro heq; apply hpd_ne6; exact (Option.some.inj heq).symm)).symm
          simp only [hne _ hpt_ne]
        · have hlt3 : (va >>> 30).toNat < 3 := by omega
          by_cases hp_d : present64 (hw.ram hw.rootFrame (va >>> 30).toNat) = true
          · by_cases hp_p : present64 (hw.ram (frame64 (hw.ram hw.rootFrame (va >>> 30).toNat)) (((va >>> 21) &&& 0x1FF#32).toNat)) = true
            · let j := va.toNat / 4096
              have hj : j < 786432 := by rw [va_pdpt_div] at hlt3; omega
              have hq1 : j / 262144 = (va >>> 30).toNat := by rw [va_pdpt_div]; dsimp only [j]; omega
              have hq2 : (j / 512) % 512 = (((va >>> 21) &&& 0x1FF#32).toNat) := by rw [va_pd_div]; dsimp only [j]; omega
              have hup_p : EntryModel.isPresent (userPde hw j) = true := by
                unfold userPde EntryModel.isPresent
                have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
                simp only [hpae, ↓reduceIte, hq1, hq2, hp_d]; exact hp_p
              have hpt_ne : frame64 (hw.ram (frame64 (hw.ram hw.rootFrame (va >>> 30).toNat)) (((va >>> 21) &&& 0x1FF#32).toNat)) ≠ fr := by
                have h := (hdisj.2.2.2.2.2 j hj hup_p).1.symm
                unfold leafPtFrame userPde at h
                have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
                simp only [hpae, ↓reduceIte, hq1, hq2, hp_d] at h; exact h
              simp only [hne _ hpt_ne]
            · simp only [checkPerm64_of_not_present _ acc hp_p, Bool.not_false, ↓reduceIte]
          · simp only [checkPerm64_of_not_present _ acc hp_d, Bool.not_false, ↓reduceIte]
      kernel_not_root := by rw [hrf_eq]; exact hinv.kernel_not_root
      kernel_not_pt := fun j hj hpp => by rw [hlf j hj]; exact hinv.kernel_not_pt j hj (by rwa [hupde j hj] at hpp)
      kernel_not_data := fun j hj hpp => by
        rw [hupde j hj] at hpp; rw [hlf j hj, hne _ (hdisj.2.2.2.2.2 j hj hpp).1.symm]
        exact hinv.kernel_not_data j hj hpp
      pae_pml4_mapped := fun hpe => by
        rw [hrf_eq, hroot 5]; exact hinv.pae_pml4_mapped hpe
      pae_pml4_disjoint := fun hpe => by
        have hd := hinv.pae_pml4_disjoint hpe
        dsimp only at hd ⊢
        rw [hrf_eq, hroot 5]
        refine ⟨hd.1, hd.2.1, hd.2.2.1, hd.2.2.2.1, fun k hk hpk => by rw [hroot k] at hpk ⊢; exact hd.2.2.2.2.1 k hk hpk, ?_⟩
        intro j hj hpp
        rw [hupde j hj] at hpp; rw [hlf j hj, hne _ (hdisj.2.2.2.2.2 j hj hpp).1.symm]
        exact hd.2.2.2.2.2 j hj hpp
      pae_cr3_valid := fun hpe => by
        have hv := hinv.pae_cr3_valid hpe
        have hcr3f : hw'.cr3Frame = hw.cr3Frame := rfl
        rw [hcr3f, hrf_eq]
        refine ⟨by rw [hroot 6]; exact hv.1, ?_⟩
        rw [show hw'.eferLma = hw.eferLma from rfl]
        by_cases hl : hw.eferLma = true
        · simp only [hl, ↓reduceIte] at hv ⊢
          rw [hroot 5, hne _ hfr_ne_cr3.symm 0]; exact hv.2
        · simp only [hl, ↓reduceIte] at hv ⊢; exact hv.2 }
  have htlb' : HighTlbClean hw' := by
    have hrfk : ∀ k, hw'.ram hw'.rootFrame k = hw.ram hw.rootFrame k := fun k => by rw [hrf_eq]; exact hroot k
    refine ⟨fun va h3 h56 => ?_, ?_, ?_, fun k hk hne5 => ?_⟩
    · dsimp only [hw']
      cases flushVa with
      | none => exact htlb_c.1 va h3 h56
      | some a0 =>
        dsimp only; split_ifs
        · rfl
        · exact htlb_c.1 va h3 h56
    · rw [hrfk 6]; exact htlb_c.2.1
    · obtain ⟨t1, t2, t3, t4, t5, t6⟩ := htlb_c.2.2.1
      refine ⟨by rw [hrfk 6, hrf_eq]; exact t1, by rw [hrfk 6]; exact t2, by rw [hrfk 6]; exact t3, by rw [hrfk 6]; exact t4,
        fun k hk hne6 => by rw [hrfk 6, hrfk k]; exact t5 k hk hne6,
        fun j hj hpj => by
          rw [hupde j hj] at hpj; rw [hrfk 6, hlf j hj, hne _ (hdisj.2.2.2.2.2 j hj hpj).1.symm]
          exact t6 j hj hpj⟩
    · rw [hrfk k, hrfk 5]; exact htlb_c.2.2.2 k hk hne5
  exact ⟨hinv', htlb'⟩

/-- Updating any frame `fr` satisfying `HighTableFrameDisjointAt hw fr allowK` (with
    `allowK = some 5`, `some 6`, or `none`) preserves `absGenericHw` identically. -/
private lemma absGenericHw_update_disjoint_frame
    (hw : GenericHw arch_x86_core.paging.Entry64) (fr : BitVec 64) (idx : Nat) (val : BitVec 64)
    (flushVa : Option (BitVec 64)) (allowK : Option Nat)
    (hallow : ∀ k < 3, allowK ≠ some k)
    (hdisj : HighTableFrameDisjointAt hw fr allowK)
    (hrf_eq : ({ hw with
        ram := fun f i => if f = fr ∧ i = idx then val else hw.ram f i,
        tlb := match flushVa with
          | none => hw.tlb
          | some a0 => fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (a0 &&& 0xFFFF_FFFF_FFFF_F000#64)
                                then none else hw.tlb a } : GenericHw arch_x86_core.paging.Entry64).rootFrame = hw.rootFrame) :
    let hw' : GenericHw arch_x86_core.paging.Entry64 :=
      { hw with
        ram := fun f i => if f = fr ∧ i = idx then val else hw.ram f i,
        tlb := match flushVa with
          | none => hw.tlb
          | some a0 => fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (a0 &&& 0xFFFF_FFFF_FFFF_F000#64)
                                then none else hw.tlb a }
    absGenericHw hw' = absGenericHw hw := by
  intro hw'
  have hne : ∀ f, f ≠ fr → hw'.ram f = hw.ram f := fun f hf => by funext i; dsimp only [hw']; simp [hf]
  have hupde : ∀ j < 786432, userPde hw' j = userPde hw j := fun j hj => by
    unfold userPde
    have hrf' : hw'.rootFrame = hw.rootFrame := hrf_eq
    rw [hrf']; dsimp only [hw']
    have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
    simp only [hpae, ↓reduceIte, hdisj.1.symm, false_and]
    by_cases hp : present64 (hw.ram hw.rootFrame (j / 262144)) = true
    · have hpd_ne : frame64 (hw.ram hw.rootFrame (j / 262144)) ≠ fr :=
        (hdisj.2.2.2.2.1 (j / 262144) (by omega) (hallow _ (by omega))).symm
      simp only [hp, ↓reduceIte, hpd_ne, false_and]
    · simp only [hp, Bool.false_eq_true, ↓reduceIte]
  unfold absGenericHw; congr 1
  · funext _ va; unfold absUserPage; dsimp only
    by_cases h1 : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
    · simp only [h1, and_self, ↓reduceIte, hupde _ h1.2]
      by_cases hpde : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true
      · simp only [hpde, ↓reduceIte]
        have hlpf : leafPtFrame hw' (va.toNat / 4096) = leafPtFrame hw (va.toNat / 4096) := by
          unfold leafPtFrame; rw [hupde _ h1.2]
        have hpt_ne : leafPtFrame hw (va.toNat / 4096) ≠ fr := (hdisj.2.2.2.2.2 _ h1.2 hpde).1.symm
        have hdat_ne : EntryModel.frameOf arch_x86_core.paging.Entry64
            (hw.ram (leafPtFrame hw (va.toNat / 4096)) (leafPtIdx arch_x86_core.paging.Entry64 (va.toNat / 4096))) ≠ fr :=
          (hdisj.2.2.2.2.2 _ h1.2 hpde).2.symm
        rw [hlpf, congrFun (hne _ hpt_ne) _]
        unfold decodeLeafPte; dsimp only
        rw [hne _ hdisj.2.1.symm, hne _ hdat_ne]
      · simp only [hpde, Bool.false_eq_true, ↓reduceIte]
    · simp only [h1, ↓reduceIte]
  · funext f; dsimp only [hw']
    by_cases hf : f = fr
    · subst hf; simp only [hdisj.2.2.1, Bool.false_eq_true, ↓reduceIte]; exact hne _ hdisj.2.1.symm
    · split_ifs
      · exact hne _ hf
      · exact hne _ hdisj.2.1.symm
  · exact hne _ hdisj.2.1.symm

private lemma genericInv_update_pml4_full
    (hw : GenericHw arch_x86_core.paging.Entry64) (idx : Nat) (hidx_ne0 : idx ≠ 0) (val : BitVec 64)
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw) :
    let pml4 := frame64 (hw.ram hw.rootFrame 5)
    let hw' : GenericHw arch_x86_core.paging.Entry64 :=
      { hw with ram := fun f i => if f = pml4 ∧ i = idx then val else hw.ram f i }
    GenericInv hw' ∧ HighTlbClean hw' := by
  intro pml4 hw'
  obtain ⟨hpr, hpz, hps, hpk, hppd, hppt⟩ := hinv.pae_pml4_disjoint rfl
  have hrf_eq : hw'.rootFrame = hw.rootFrame := by
    apply GenericHw.rootFrame_update_ram hw _
    intro _
    by_cases hl : hw.eferLma = true
    · simp only [hl, ↓reduceIte]; exact if_neg (fun h => hidx_ne0 h.2.symm)
    · simp only [hl, ↓reduceIte]
      have hcr3k : hw.kernelFrames hw.cr3Frame = true := by
        have h := (hinv.pae_cr3_valid rfl).2; simp [hl] at h; exact h
      have hne : hw.cr3Frame ≠ pml4 := by
        intro heq; dsimp only [pml4] at heq; rw [← heq, hcr3k] at hpk; cases hpk
      exact if_neg (fun h => hne h.1)
  have hinv_nt : GenericInv (flushTlb hw) :=
    { walk_leaf_slot := hinv.walk_leaf_slot, ram_hi_zero := hinv.ram_hi_zero,
      pt_not_root := hinv.pt_not_root, pt_not_pd := hinv.pt_not_pd,
      pt_not_zero := hinv.pt_not_zero, pt_not_shared := hinv.pt_not_shared,
      pt_not_data := hinv.pt_not_data, pt_unique := hinv.pt_unique,
      refs_lt_max := hinv.refs_lt_max, root_not_zero := hinv.root_not_zero,
      root_ne_null := hinv.root_ne_null, pt_ne_null := hinv.pt_ne_null,
      root_not_shared := hinv.root_not_shared, root_not_data := hinv.root_not_data,
      legacy_root_self := hinv.legacy_root_self, pae_root_self := hinv.pae_root_self,
      pae_pd_not_root := hinv.pae_pd_not_root, pae_phys_bits := hinv.pae_phys_bits,
      cr4_pae_matches := hinv.cr4_pae_matches, cr0_pg_on := hinv.cr0_pg_on,
      tlb_coherent := (fun _ _ _ _ h => by cases h),
      kernel_not_root := hinv.kernel_not_root, kernel_not_pt := hinv.kernel_not_pt,
      kernel_not_data := hinv.kernel_not_data, pae_pml4_mapped := hinv.pae_pml4_mapped,
      pae_pml4_disjoint := hinv.pae_pml4_disjoint, pae_cr3_valid := hinv.pae_cr3_valid }
  obtain ⟨hinv'_nt, _, _⟩ := genericInv_update_pml4 hw hinv_nt (tlbCoherentOnPml4_of_inv hw hinv) rfl idx hidx_ne0 val
  have hne : ∀ f, f ≠ pml4 → ∀ i, hw'.ram f i = hw.ram f i := fun f hf i => by dsimp only [hw']; simp [hf]
  have hroot : ∀ k, hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k := fun k => hne hw.rootFrame hpr.symm k
  have hupde : ∀ j, j < 786432 → userPde hw' j = userPde hw j := fun j hj => by
    unfold userPde
    have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
    have hrfk : ∀ k, hw'.ram hw'.rootFrame k = hw.ram hw.rootFrame k := fun k => by rw [hrf_eq]; exact hroot k
    simp only [hpae, ↓reduceIte, hrfk]
    by_cases hp : present64 (hw.ram hw.rootFrame (j / 262144)) = true
    · simp only [hp, ↓reduceIte]; exact hne _ (hppd (j / 262144) (by omega) hp).symm _
    · simp only [hp, Bool.false_eq_true, ↓reduceIte]
  have hlf : ∀ j, j < 786432 → leafPtFrame hw' j = leafPtFrame hw j := fun j hj => by
    unfold leafPtFrame; rw [hupde j hj]
  refine ⟨
    { walk_leaf_slot := hinv'_nt.walk_leaf_slot, ram_hi_zero := hinv'_nt.ram_hi_zero,
      pt_not_root := hinv'_nt.pt_not_root, pt_not_pd := hinv'_nt.pt_not_pd,
      pt_not_zero := hinv'_nt.pt_not_zero, pt_not_shared := hinv'_nt.pt_not_shared,
      pt_not_data := hinv'_nt.pt_not_data, pt_unique := hinv'_nt.pt_unique,
      refs_lt_max := hinv'_nt.refs_lt_max, root_not_zero := hinv'_nt.root_not_zero,
      root_ne_null := hinv'_nt.root_ne_null, pt_ne_null := hinv'_nt.pt_ne_null,
      root_not_shared := hinv'_nt.root_not_shared, root_not_data := hinv'_nt.root_not_data,
      legacy_root_self := hinv'_nt.legacy_root_self, pae_root_self := hinv'_nt.pae_root_self,
      pae_pd_not_root := hinv'_nt.pae_pd_not_root, pae_phys_bits := hinv'_nt.pae_phys_bits,
      cr4_pae_matches := hinv'_nt.cr4_pae_matches, cr0_pg_on := hinv'_nt.cr0_pg_on,
      tlb_coherent := fun va acc f0 pr htc => by
        have h1 := hinv.tlb_coherent va acc f0 pr htc
        rw [h1]
        have hcr4 : (hw.cr4.bv &&& 32#32 != 0#32) = true := hinv.cr4_pae_matches
        have hcr4' : (hw'.cr4.bv &&& 32#32 != 0#32) = true := hcr4
        unfold GenericHw.hwWalk walkNormalRootMem GenericHw.physMem
        simp only [GenericHw.paeEnabled, hcr4, hcr4', ↓reduceIte]
        rw [hrf_eq, hroot]
        by_cases h3 : (va >>> 30).toNat = 3
        · rw [h3]
          obtain ⟨_, _, hf3⟩ := hinv.pae_root_self rfl
          rw [hf3, hroot]
          by_cases h5 : (((va >>> 21) &&& 0x1FF#32).toNat) = 5
          · rw [htlb_c.1 va h3 (Or.inl h5)] at htc; cases htc
          · have hpd_lt : (((va >>> 21) &&& 0x1FF#32).toNat) < 512 := by rw [va_pd_div]; omega
            have hfr_ne : frame64 (hw.ram hw.rootFrame (((va >>> 21) &&& 0x1FF#32).toNat)) ≠ pml4 :=
              htlb_c.2.2.2 _ hpd_lt h5
            simp only [hne _ hfr_ne]
        · have hpdpt_lt : (va >>> 30).toNat < 4 := by rw [va_pdpt_div]; have := va.isLt; omega
          have hlt3 : (va >>> 30).toNat < 3 := by omega
          by_cases hp_d : present64 (hw.ram hw.rootFrame (va >>> 30).toNat) = true
          · have hpd_ne := (hppd _ hlt3 hp_d).symm
            simp only [hne _ hpd_ne]
            by_cases hp_p : present64 (hw.ram (frame64 (hw.ram hw.rootFrame (va >>> 30).toNat)) (((va >>> 21) &&& 0x1FF#32).toNat)) = true
            · let j := va.toNat / 4096
              have hj : j < 786432 := by rw [va_pdpt_div] at hlt3; omega
              have hq1 : j / 262144 = (va >>> 30).toNat := by rw [va_pdpt_div]; dsimp only [j]; omega
              have hq2 : (j / 512) % 512 = (((va >>> 21) &&& 0x1FF#32).toNat) := by rw [va_pd_div]; dsimp only [j]; omega
              have hup_p : EntryModel.isPresent (userPde hw j) = true := by
                unfold userPde EntryModel.isPresent
                have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
                simp only [hpae, ↓reduceIte, hq1, hq2, hp_d]; exact hp_p
              have hpt_ne : frame64 (hw.ram (frame64 (hw.ram hw.rootFrame (va >>> 30).toNat)) (((va >>> 21) &&& 0x1FF#32).toNat)) ≠ pml4 := by
                have h := (hppt j hj hup_p).1.symm
                unfold leafPtFrame userPde at h
                have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
                simp only [hpae, ↓reduceIte, hq1, hq2, hp_d] at h; exact h
              simp only [hne _ hpt_ne]
            · simp only [checkPerm64_of_not_present _ acc hp_p, Bool.not_false, ↓reduceIte]
          · simp only [checkPerm64_of_not_present _ acc hp_d, Bool.not_false, ↓reduceIte]
      kernel_not_root := hinv'_nt.kernel_not_root, kernel_not_pt := hinv'_nt.kernel_not_pt,
      kernel_not_data := hinv'_nt.kernel_not_data, pae_pml4_mapped := hinv'_nt.pae_pml4_mapped,
      pae_pml4_disjoint := hinv'_nt.pae_pml4_disjoint, pae_cr3_valid := hinv'_nt.pae_cr3_valid },
    ⟨htlb_c.1,
     by have hrf6 : hw'.ram hw'.rootFrame 6 = hw.ram hw.rootFrame 6 := by rw [hrf_eq]; exact hroot 6
        rw [hrf6]; exact htlb_c.2.1,
     by obtain ⟨t1, t2, t3, t4, t5, t6⟩ := htlb_c.2.2.1
        have hrfk : ∀ k, hw'.ram hw'.rootFrame k = hw.ram hw.rootFrame k := fun k => by rw [hrf_eq]; exact hroot k
        refine ⟨by rw [hrfk 6, hrf_eq]; exact t1, by rw [hrfk 6]; exact t2, by rw [hrfk 6]; exact t3, by rw [hrfk 6]; exact t4,
          fun k hk hne6 => by rw [hrfk 6, hrfk k]; exact t5 k hk hne6,
          fun j hj hpj => by
            rw [hupde j hj] at hpj; rw [hrfk 6, hlf j hj, hne _ (hppt j hj hpj).1.symm]
            exact t6 j hj hpj⟩,
     fun k hk hne5 => by
       have hrfk : ∀ k, hw'.ram hw'.rootFrame k = hw.ram hw.rootFrame k := fun m => by rw [hrf_eq]; exact hroot m
       rw [hrfk k, hrfk 5]; exact htlb_c.2.2.2 k hk hne5⟩⟩

-- ============================================================================
-- 3. `temp_swap_in`, `high_read_table`, `high_write_table`, `high_table_core`
-- ============================================================================

private lemma frame64_shl12_or3 (page : Std.U64) (hlt : page.val < 2 ^ 40) :
    frame64 ((page.bv <<< 12) ||| 0x3#64) = page.bv := by
  unfold frame64
  have hhi : (page.bv &&& 0xFFFF_FF00_0000_0000#64) = 0#64 := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_and, BitVec.toNat_ofNat]
    have hmask : 18446742974197923840 % 2 ^ 64 = (2 ^ 24 - 1) * 2 ^ 40 := by decide
    rw [Nat.and_comm, hmask]
    apply Nat.eq_of_testBit_eq; intro k
    simp only [Nat.testBit_and, Nat.zero_testBit]
    by_cases hk : k < 40
    · have h1 : ((2 ^ 24 - 1) * 2 ^ 40).testBit k = false := by
        rw [Nat.testBit_mul_two_pow]; simp [show ¬ (40 ≤ k) by omega]
      rw [h1]; simp
    · have h2 : page.bv.toNat.testBit k = false :=
        Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlt (Nat.pow_le_pow_right (by omega) (by omega)))
      rw [h2]; simp
  generalize page.bv = x at hhi ⊢; clear * - hhi; bv_decide

private lemma mmuTranslate_temp_pte_slot
    (hw : GenericHw arch_x86_core.paging.Entry64)
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw) :
    hw.mmuTranslate (BitVec.ofNat 32 3227541504) ring0Write =
    some (frame64 (hw.ram hw.rootFrame 6), 0#12) := by
  rw [hw.mmuTranslate_eq_walkMode hinv]
  unfold walkMode walkNormalRootMem GenericHw.physMem
  have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
  simp only [hpae, ↓reduceIte]
  obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self rfl
  obtain ⟨hp6, hw6⟩ := htlb_c.2.1
  have hchk3 : checkPerm64 (hw.ram hw.rootFrame 3) ring0Write = true := by
    unfold checkPerm64 ring0Write; unfold present64 at hp3; simp [hp3, bne_iff_ne, hw3]
  have hchk6 : checkPerm64 (hw.ram hw.rootFrame 6) ring0Write = true := by
    unfold checkPerm64 ring0Write; unfold present64 at hp6; simp [hp6, bne_iff_ne, hw6]
  have hpdpt : ((BitVec.ofNat 32 3227541504) >>> 30).toNat = 3 := by decide
  have hpd : (((BitVec.ofNat 32 3227541504) >>> 21) &&& 0x1FF#32).toNat = 3 := by decide
  have hpt : (((BitVec.ofNat 32 3227541504) >>> 12) &&& 0x1FF#32).toNat = 6 := by decide
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 3227541504) = 0#12 := by decide
  rw [hpdpt, hchk3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
  rw [hpd, hchk3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
  rw [hpt, hchk6]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hoff]

/-- `live_paging.temp_swap_in` on `GenericHw Entry64` (`temp_window = 0xC0C0_0000`, `vpage = 789504`)
    swaps `tempPt[0]` to `(page <<< 12) ||| 3`, calls `invlpg 0xC0C0_0000`, and preserves
    `GenericInv`, `HighTlbClean`, and all of `hw.ram hw.rootFrame`. -/
lemma temp_swap_in_generic
    (hw : GenericHw arch_x86_core.paging.Entry64) (page : Std.U64)
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw) :
    let tempPt := frame64 (hw.ram hw.rootFrame 6)
    ∃ old_page hw',
      arch_x86_core.live_paging.temp_swap_in
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw page = ok (old_page, hw') ∧
      old_page.bv = frame64 (hw.ram tempPt 0) ∧
      hw'.rootFrame = hw.rootFrame ∧ hw'.refs = hw.refs ∧
      hw'.zeroFrame = hw.zeroFrame ∧ hw'.isShared = hw.isShared ∧
      hw'.kernelFrames = hw.kernelFrames ∧
      hw'.ram tempPt 0 = (page.bv <<< 12) ||| 0x3#64 ∧
      (∀ f, f ≠ tempPt → hw'.ram f = hw.ram f) ∧
      hw'.ram hw.rootFrame = hw.ram hw.rootFrame ∧
      GenericInv hw' ∧ HighTlbClean hw' ∧
      absGenericHw hw' = absGenericHw hw := by
  intro tempPt
  have hdiv : (0xC0C0_0000#usize / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok 789504#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((4096#usize).bv != 0) = true := by decide
    simp only [hne, ↓reduceIte]; congr 1
  have hnew : arch_x86_core.paging.Entry.new.default
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry page true false =
      ok ⟨(page.bv <<< 12) ||| 0x3#64⟩ := by
    unfold arch_x86_core.paging.Entry.new.default
           arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
           arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
    have hf_p : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hf_rw : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    have hsh : (page <<< 12#i32 : Result Std.U64) = ok ⟨page.bv <<< 12⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; rfl
    simp only [hsh, hf_p, hf_rw, Std.bind_ok, lift, ↓reduceIte, Bool.false_eq_true]
    congr 1; apply UScalar.eq_of_val_eq
    change (((page.bv <<< 12) ||| 1#64) ||| 2#64).toNat = ((page.bv <<< 12) ||| 3#64).toNat
    congr 1; bv_decide
  have hkl : arch_x86_core.live_paging.kernel_leaf
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry 789504#usize ⟨(page.bv <<< 12) ||| 0x3#64⟩ =
      ok { index := 789504#usize, entry := ⟨(page.bv <<< 12) ||| 0x3#64⟩ } := by
    unfold arch_x86_core.live_paging.kernel_leaf arch_x86_core.paging.kernel_leaf
           arch_x86_core.paging.is_kernel_leaf
    have hklf : arch_x86_core.paging.KERNEL_LEAF_FIRST = ok 788992#usize := by
      unfold arch_x86_core.paging.KERNEL_LEAF_FIRST arch_x86_core.arch_abi.LOW_MEM_BASE arch_x86_core.arch_abi.PAGE_SIZE
      simp only [HDiv.hDiv, UScalar.div]
      have hne : ((4096#usize).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; congr 1
    have hfu : arch_x86_core.paging.flags.USER = ok 4#u64 := by unfold arch_x86_core.paging.flags.USER; rfl
    have hge : 789504#usize ≥ 788992#usize := by scalar_tac
    have hlt2 : 789504#usize < arch_x86_core.paging.NUM_ENTRIES := by
      unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
    have hraw : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw ⟨(page.bv <<< 12) ||| 3#64⟩ =
        ok ⟨(page.bv <<< 12) ||| 3#64⟩ := rfl
    have hfrom : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
        (⟨(page.bv <<< 12) ||| 3#64⟩ &&& ~~~4#u64) = ok ⟨(page.bv <<< 12) ||| 3#64⟩ := by
      unfold arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
      congr 1; apply UScalar.eq_of_val_eq
      change (((page.bv <<< 12) ||| 3#64) &&& ~~~4#64).toNat = ((page.bv <<< 12) ||| 3#64).toNat
      congr 1; bv_decide
    simp only [hklf, hge, hlt2, ↓reduceIte, Std.bind_ok, hfu, hraw, hfrom, lift, core.option.Option.expect, decide_true, Result.ofOption]
  let hw1 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw with ram := fun f i => if f = tempPt ∧ i = 0 then (page.bv <<< 12) ||| 0x3#64 else hw.ram f i }
  have hslot : arch_x86_core.live_paging.slot_address
      (EntryModel.inst (E := arch_x86_core.paging.Entry64)) 789504#usize = ok 3227541504#usize := by
    have hmul_u : ∀ (a b c : Std.Usize), a.val * b.val = c.val →
        a.val * b.val < 2 ^ UScalarTy.Usize.numBits → (a * b : Result Std.Usize) = ok c := fun a b c h1 h2 => by
      simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
      split_ifs with h
      · exact congrArg ok (UScalar.eq_of_val_eq h1)
      · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
    have hadd_u : ∀ (a b c : Std.Usize), a.val + b.val = c.val →
        a.val + b.val < 2 ^ UScalarTy.Usize.numBits → (a + b : Result Std.Usize) = ok c := fun a b c h1 h2 => by
      simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
      split_ifs with h
      · exact congrArg ok (UScalar.eq_of_val_eq h1)
      · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
    unfold arch_x86_core.live_paging.slot_address arch_x86_core.x86_defs.NUM_PAGES
           arch_x86_core.x86_defs.PAGE_TABLE_BASE arch_x86_core.arch_abi.PAGE_SIZE
    have hepp : (EntryModel.inst (E := arch_x86_core.paging.Entry64)).epp = ok 512#usize := EntryModel.epp_eq
    have hlt_np : 789504#usize < 1048576#usize := by scalar_tac
    have hnp : (1#usize <<< 20#i32 : Result Std.Usize) = ok 1048576#usize := by
      have h0 : (20#i32).val ≥ 0 := by scalar_tac
      have h20_eq : (20#i32).toNat = 20 := rfl
      have h20 : (20#i32).toNat < UScalarTy.Usize.numBits := by
        rw [h20_eq]; cases System.Platform.numBits_eq <;> simp_all [UScalarTy.numBits]
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft, h0, h20, ↓reduceIte]
      congr 1; apply UScalar.eq_of_val_eq
      change ((1#usize).bv <<< 20).toNat = (1048576#usize).val
      rw [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
      have h1 : (1#usize).bv.toNat = 1 := by change (1#usize).val = 1; scalar_tac
      have h2 : (1048576#usize).val = 1048576 := by scalar_tac
      have h3 : 1048576 < 2 ^ UScalarTy.Usize.numBits := by
        have := (1048576#usize).hBounds; omega
      rw [h1, h2, Nat.mod_eq_of_lt (by omega)]
    have hdiv8 : (4096#usize / 512#usize : Result Std.Usize) = ok 8#usize := by
      simp only [HDiv.hDiv, UScalar.div]
      have hne : ((512#usize).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; congr 1
    have hm2 := hmul_u 789504#usize 8#usize 6316032#usize (by scalar_tac) (by scalar_tac)
    have ha1 := hadd_u 3221225472#usize 6316032#usize 3227541504#usize (by scalar_tac) (by scalar_tac)
    rw [hnp, result_bind_ok]; simp only [massert, hlt_np, ↓reduceIte, Std.bind_ok, hepp, hdiv8, hm2, ha1]
  have hswap : arch_x86_core.live_paging.swap_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw 789504#usize ⟨(page.bv <<< 12) ||| 0x3#64⟩ =
      ok (⟨hw.ram tempPt 0⟩, hw1) := by
    unfold arch_x86_core.live_paging.swap_entry
    have hva32 : BitVec.setWidth 32 (3227541504#usize).bv = BitVec.ofNat 32 3227541504 := by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
      have h1 : (3227541504#usize).bv.toNat = 3227541504 := by change (3227541504#usize).val = _; scalar_tac
      rw [h1]
    have hmmu := mmuTranslate_temp_pte_slot hw hinv htlb_c
    have hsu : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.swap_u64 hw 3227541504#usize ⟨(page.bv <<< 12) ||| 0x3#64⟩ =
        ok (⟨hw.ram tempPt 0⟩, hw1) := by
      change GenericHw.swapU64 hw 3227541504#usize ⟨(page.bv <<< 12) ||| 0x3#64⟩ = _
      unfold GenericHw.swapU64
      rw [hva32, hmmu]; rfl
    have hslot' : arch_x86_core.live_paging.slot_address
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst 789504#usize = ok 3227541504#usize := hslot
    have hisp' : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.is_pae = ok true := rfl
    have hraw' : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.raw ⟨(page.bv <<< 12) ||| 0x3#64⟩ =
        ok ⟨(page.bv <<< 12) ||| 0x3#64⟩ := rfl
    have hfrom' : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.from_raw ⟨hw.ram tempPt 0⟩ =
        ok ⟨hw.ram tempPt 0⟩ := rfl
    rw [hslot', result_bind_ok, hisp', result_bind_ok]
    simp only [↓reduceIte]; rw [hraw', result_bind_ok, hsu, result_bind_ok2, result_bind_ok2, hfrom', result_bind_ok]
  have hmul : (789504#usize * arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok 0xC0C0_0000#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    have h1 : (789504#usize).val * (4096#usize).val = (0xC0C0_0000#usize).val := by scalar_tac
    have h2 : (789504#usize).val * (4096#usize).val < 2 ^ UScalarTy.Usize.numBits := by scalar_tac
    split_ifs with h
    · exact congrArg ok (UScalar.eq_of_val_eq h1)
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  obtain ⟨hinv2, htlb2⟩ := genericInv_update_disjoint_frame hw tempPt 0 ((page.bv <<< 12) ||| 0x3#64)
    (some (BitVec.setWidth 64 (0xC0C0_0000#usize).bv)) hinv htlb_c htlb_c.2.2.1
  let hw2 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw1 with tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) =
        (BitVec.setWidth 64 (0xC0C0_0000#usize).bv &&& 0xFFFF_FFFF_FFFF_F000#64) then none else hw1.tlb a }
  have hrf2_eq : hw2.rootFrame = hw.rootFrame := by
    have hne : hw.cr3Frame ≠ tempPt := (hinv.pae_cr3_valid rfl).1
    apply GenericHw.rootFrame_eq_of_cr3_ram hw hw2 rfl rfl rfl
    intro _; cases hw.eferLma <;> simp [hw2, hw1, hne]
  have habs2 := absGenericHw_update_disjoint_frame hw tempPt 0 ((page.bv <<< 12) ||| 0x3#64)
    (some (BitVec.setWidth 64 (0xC0C0_0000#usize).bv)) (some 6) (fun k hk => by simp; omega) htlb_c.2.2.1 hrf2_eq
  refine ⟨⟨EntryModel.frameOf arch_x86_core.paging.Entry64 (hw.ram tempPt 0)⟩, hw2, ?_,
    rfl, hrf2_eq, rfl, rfl, rfl, rfl,
    by simp [hw2, hw1], fun f hf => by funext i; simp [hw2, hw1, hf],
    by funext i; dsimp only [hw2, hw1]; simp only [ite_eq_right_iff]; intro h; exact absurd h.1.symm htlb_c.2.2.1.1,
    hinv2, htlb2, habs2⟩
  unfold arch_x86_core.live_paging.temp_swap_in
  have htw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).temp_window = ok 0xC0C0_0000#usize := rfl
  have hkrs : arch_x86_core.paging.kernel_root_slot
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst 789504#usize = ok none := by
    unfold arch_x86_core.paging.kernel_root_slot
    have hisp : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.is_pae = ok true := rfl
    have hepp : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.epp = ok 512#usize := EntryModel.epp_eq
    have hrb : arch_x86_core.paging.root_base_for_mode 3#usize 512#usize = ok 787968#usize :=
      HardwareModel.root_base_pae
    have hadd_u : ∀ (a b c : Std.Usize), a.val + b.val = c.val →
        a.val + b.val < 2 ^ UScalarTy.Usize.numBits → (a + b : Result Std.Usize) = ok c := fun a b c h1 h2 => by
      simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
      split_ifs with h
      · exact congrArg ok (UScalar.eq_of_val_eq h1)
      · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
    have ha1 := hadd_u 787968#usize 5#usize 787973#usize (by scalar_tac) (by scalar_tac)
    have ha2 := hadd_u 787968#usize 512#usize 788480#usize (by scalar_tac) (by scalar_tac)
    have hge : 789504#usize ≥ 787973#usize := by scalar_tac
    have hge_end : ¬ (789504#usize < 788480#usize) := by scalar_tac
    rw [hisp, result_bind_ok]; simp only [↓reduceIte]
    rw [result_bind_ok2, hepp, result_bind_ok, hrb, result_bind_ok, ha1, result_bind_ok]
    simp only [hge, ↓reduceIte]; rw [ha2, result_bind_ok]; simp [hge_end]
  have hwk : arch_x86_core.live_paging.write_kernel (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst hw
      { index := 789504#usize, entry := ⟨(page.bv <<< 12) ||| 0x3#64⟩ } =
      ok (⟨hw.ram tempPt 0⟩, hw1) := by
    unfold arch_x86_core.live_paging.write_kernel arch_x86_core.live_paging.write_entry
           arch_x86_core.paging.KernelWrite.impl.index arch_x86_core.paging.KernelWrite.impl.entry
           arch_x86_core.paging.write_live_entry
    rw [result_bind_ok, result_bind_ok, hswap, result_bind_ok2, hkrs, result_bind_ok, result_bind_ok2]; rfl
  have hpg : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.page ⟨hw.ram tempPt 0⟩ =
      ok ⟨EntryModel.frameOf arch_x86_core.paging.Entry64 (hw.ram tempPt 0)⟩ :=
    EntryModel.page_eq _
  have hraw_e : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw ⟨(page.bv <<< 12) ||| 0x3#64⟩ =
      ok ⟨(page.bv <<< 12) ||| 0x3#64⟩ := rfl
  have hinvlpg : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.invlpg hw1 0xC0C0_0000#usize = ok hw2 := rfl
  have hisp' : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst.is_pae = ok true := rfl
  have hkl' : arch_x86_core.live_paging.kernel_leaf
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pagingEntryInst
      789504#usize ⟨(page.bv <<< 12) ||| 0x3#64⟩ =
      ok { index := 789504#usize, entry := ⟨(page.bv <<< 12) ||| 0x3#64⟩ } := hkl
  rw [htw, result_bind_ok, hdiv, result_bind_ok, hisp', result_bind_ok]
  simp only [↓reduceIte]; rw [hnew, result_bind_ok, hraw_e, result_bind_ok, hkl', result_bind_ok,
    hwk, result_bind_ok2, hpg, result_bind_ok, hmul, result_bind_ok, hinvlpg, result_bind_ok]

private lemma temp_entry_address_pae (idx : Std.Usize) (hidx : idx.val < 512) :
    arch_x86_core.live_paging.temp_entry_address
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry 0xC0C0_0000#usize idx =
      ok (UScalar.ofNat (3233808384 + idx.val * 8) (by scalar_tac)) := by
  unfold arch_x86_core.live_paging.temp_entry_address
  have hepp : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.epp = ok 512#usize :=
    EntryModel.epp_eq (E := arch_x86_core.paging.Entry64)
  have hlt : idx < 512#usize := by change idx.val < 512; exact hidx
  have hdiv : (arch_x86_core.arch_abi.PAGE_SIZE / 512#usize : Result Std.Usize) = ok 8#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((512#usize).bv != 0) = true := by decide
    simp only [hne, ↓reduceIte]; congr 1
  let prod : Std.Usize := UScalar.ofNat (idx.val * 8) (by scalar_tac)
  have hprod_val : prod.val = idx.val * 8 := by simp [prod]
  have hmul : (idx * 8#usize : Result Std.Usize) = ok prod := by
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    have h1 : idx.val * (8#usize).val = prod.val := by rw [hprod_val]; scalar_tac
    have h2 : idx.val * (8#usize).val < 2 ^ UScalarTy.Usize.numBits := by scalar_tac
    split_ifs with h
    · exact congrArg ok (UScalar.eq_of_val_eq h1)
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  let sum : Std.Usize := UScalar.ofNat (3233808384 + idx.val * 8) (by scalar_tac)
  have hsum_val : sum.val = 3233808384 + idx.val * 8 := by simp [sum]
  have hadd : (0xC0C0_0000#usize + prod : Result Std.Usize) = ok sum := by
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    have h1 : (0xC0C0_0000#usize).val + prod.val = sum.val := by rw [hprod_val, hsum_val]; scalar_tac
    have h2 : (0xC0C0_0000#usize).val + prod.val < 2 ^ UScalarTy.Usize.numBits := by rw [hprod_val]; scalar_tac
    split_ifs with h
    · exact congrArg ok (UScalar.eq_of_val_eq h1)
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  rw [hepp, result_bind_ok]; simp only [massert, hlt, ↓reduceIte]
  rw [result_bind_ok, hdiv, result_bind_ok, hmul, result_bind_ok, hadd]

private lemma mmuTranslate_temp_slot
    (hw : GenericHw arch_x86_core.paging.Entry64) (frame : Std.U64) (idx : Nat) (acc : Access)
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw) (hidx : idx < 512) (hfr : frame.val < 2 ^ 40)
    (hram_t : hw.ram (frame64 (hw.ram hw.rootFrame 6)) 0 = (frame.bv <<< 12) ||| 0x3#64)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    hw.mmuTranslate (BitVec.ofNat 32 (3233808384 + idx * 8)) acc =
    some (frame.bv, BitVec.ofNat 12 (idx * 8)) := by
  rw [hw.mmuTranslate_eq_walkMode hinv]
  unfold walkMode walkNormalRootMem GenericHw.physMem
  have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
  simp only [hpae, ↓reduceIte]
  obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self rfl
  obtain ⟨hp6, hw6⟩ := htlb_c.2.1
  have hchk3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
    unfold present64 at hp3
    rcases hacc with rfl | rfl
    · unfold checkPerm64 ring0Read; simp [hp3]
    · unfold checkPerm64 ring0Write; simp [hp3, bne_iff_ne, hw3]
  have hchk6 : checkPerm64 (hw.ram hw.rootFrame 6) acc = true := by
    unfold present64 at hp6
    rcases hacc with rfl | rfl
    · unfold checkPerm64 ring0Read; simp [hp6]
    · unfold checkPerm64 ring0Write; simp [hp6, bne_iff_ne, hw6]
  have hchkt : checkPerm64 (hw.ram (frame64 (hw.ram hw.rootFrame 6)) 0) acc = true := by
    rw [hram_t]
    rcases hacc with rfl | rfl
    · unfold checkPerm64 ring0Read; have : (((frame.bv <<< 12) ||| 3#64) &&& 1#64) ≠ 0#64 := by bv_decide
      simp [this]
    · unfold checkPerm64 ring0Write
      have h1 : (((frame.bv <<< 12) ||| 3#64) &&& 1#64) ≠ 0#64 := by bv_decide
      have h2 : (((frame.bv <<< 12) ||| 3#64) &&& 2#64) ≠ 0#64 := by bv_decide
      simp [h1, h2]
  have hfrt : frame64 (hw.ram (frame64 (hw.ram hw.rootFrame 6)) 0) = frame.bv := by
    rw [hram_t]; exact frame64_shl12_or3 frame hfr
  have hpdpt : ((BitVec.ofNat 32 (3233808384 + idx * 8)) >>> 30).toNat = 3 := by
    simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (by omega)]; omega
  have hpd : (((BitVec.ofNat 32 (3233808384 + idx * 8)) >>> 21) &&& 0x1FF#32).toNat = 6 := by
    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (by omega)]
    have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hpt : (((BitVec.ofNat 32 (3233808384 + idx * 8)) >>> 12) &&& 0x1FF#32).toNat = 0 := by
    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (by omega)]
    have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3233808384 + idx * 8)) = BitVec.ofNat 12 (idx * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [Nat.mod_eq_of_lt (show 3233808384 + idx * 8 < 2 ^ 32 by omega),
        Nat.mod_eq_of_lt (show idx * 8 < 2 ^ 12 by omega)]
    omega
  rw [hpdpt, hchk3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
  rw [hpd, hchk6]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [hpt, hchkt]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfrt, hoff]

/-- `paging.high_read_table` on `GenericHw Entry64` succeeds for `idx < 512` and preserves
    `GenericInv`, `HighTlbClean`, `rootFrame`, and all frames other than `tempPt`. -/
lemma high_read_table_generic
    (hw : GenericHw arch_x86_core.paging.Entry64) (frame : Std.U64) (idx : Std.Usize)
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw)
    (hidx : idx.val < 512) (hfr : frame.val < 2 ^ 40)
    (hfr_nt : frame.bv ≠ frame64 (hw.ram hw.rootFrame 6)) :
    let tempPt := frame64 (hw.ram hw.rootFrame 6)
    ∃ entry hw',
      arch_x86_core.paging.high_read_table
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw frame idx = ok (entry, hw') ∧
      entry = ⟨hw.ram frame.bv idx.val⟩ ∧
      hw'.rootFrame = hw.rootFrame ∧ hw'.refs = hw.refs ∧
      hw'.zeroFrame = hw.zeroFrame ∧ hw'.isShared = hw.isShared ∧
      hw'.kernelFrames = hw.kernelFrames ∧
      (∀ f, f ≠ tempPt → hw'.ram f = hw.ram f) ∧
      hw'.ram hw.rootFrame = hw.ram hw.rootFrame ∧
      GenericInv hw' ∧ HighTlbClean hw' ∧
      absGenericHw hw' = absGenericHw hw := by
  intro tempPt
  rcases temp_swap_in_generic hw frame hinv htlb_c
    with ⟨saved, hw1, hsw1, _, hrf1, href1, hzf1, his1, hkf1, hram_t1, hram_o1, hram_r1, hinv1, htlb1, habs1⟩
  have htp1 : frame64 (hw1.ram hw1.rootFrame 6) = tempPt := by rw [hrf1, congrFun hram_r1 6]
  rcases temp_swap_in_generic hw1 saved hinv1 htlb1
    with ⟨_, hw2, hsw2, _, hrf2, href2, hzf2, his2, hkf2, _, hram_o2, hram_r2, hinv2, htlb2, habs2⟩
  have htea := temp_entry_address_pae idx hidx
  let addr : Std.Usize := UScalar.ofNat (3233808384 + idx.val * 8) (by scalar_tac)
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3233808384 + idx.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have : addr.bv.toNat = 3233808384 + idx.val * 8 := by change addr.val = _; simp [addr]
    rw [this]
  have hmmu := mmuTranslate_temp_slot hw1 frame idx.val ring0Read hinv1 htlb1 hidx hfr
    (by rw [htp1]; exact hram_t1) (Or.inl rfl)
  have hoff : (BitVec.ofNat 12 (idx.val * 8)).toNat / 8 = idx.val := by
    rw [BitVec.toNat_ofNat]; omega
  have hcr4_1 : hw1.paeEnabled = true := hinv1.cr4_pae_matches
  have hload : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.load
      arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy hw1 addr =
      ok ⟨hw.ram frame.bv idx.val⟩ := by
    unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.load
    simp only [hcr4_1, ↓reduceIte]
    unfold GenericHw.readU64; rw [haddr_bv, hmmu]; dsimp only; rw [hoff]
    rw [congrFun (hram_o1 frame.bv hfr_nt) idx.val]; simp
  refine ⟨⟨hw.ram frame.bv idx.val⟩, hw2, ?_, rfl,
    hrf2.trans hrf1, href2.trans href1, hzf2.trans hzf1, his2.trans his1, hkf2.trans hkf1,
    fun f hf => by rw [hram_o2 f (by rw [htp1]; exact hf), hram_o1 f hf],
    by rw [← hrf1, hram_r2, hrf1, hram_r1], hinv2, htlb2, habs2.trans habs1⟩
  unfold arch_x86_core.paging.high_read_table
  have htw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).temp_window = ok 0xC0C0_0000#usize := rfl
  rw [hsw1, result_bind_ok2, htw, result_bind_ok, htea, result_bind_ok, hload, result_bind_ok, hsw2, result_bind_ok2]

/-- `paging.high_write_table` on `GenericHw Entry64` writes `entry` to `hw.ram frame idx`
    via hardware `mmuTranslate` + `storeU64` and preserves `GenericInv` & `HighTlbClean`. -/
lemma high_write_table_generic
    (hw : GenericHw arch_x86_core.paging.Entry64) (frame : Std.U64) (idx : Std.Usize)
    (entry : arch_x86_core.paging.Entry64)
    (hinv : GenericInv hw) (htlb_c : HighTlbClean hw)
    (hidx : idx.val < 512) (hfr : frame.val < 2 ^ 40)
    (hdisj : HighTableFrameDisjoint hw frame.bv) :
    let tempPt := frame64 (hw.ram hw.rootFrame 6)
    ∃ hw',
      arch_x86_core.paging.high_write_table
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw frame idx entry = ok hw' ∧
      hw'.rootFrame = hw.rootFrame ∧ hw'.refs = hw.refs ∧
      hw'.zeroFrame = hw.zeroFrame ∧ hw'.isShared = hw.isShared ∧
      hw'.kernelFrames = hw.kernelFrames ∧
      (∀ f, f ≠ tempPt → f ≠ frame.bv → hw'.ram f = hw.ram f) ∧
      (∀ i, hw'.ram frame.bv i = if i = idx.val then entry.bv else hw.ram frame.bv i) ∧
      hw'.ram hw.rootFrame = hw.ram hw.rootFrame ∧
      GenericInv hw' ∧ HighTlbClean hw' ∧
      absGenericHw hw' = absGenericHw hw := by
  intro tempPt
  have hfr_nt : frame.bv ≠ tempPt := hdisj.2.2.2.2.1 6 (by omega) (by simp)
  rcases temp_swap_in_generic hw frame hinv htlb_c
    with ⟨saved, hw1, hsw1, _, hrf1, href1, hzf1, his1, hkf1, hram_t1, hram_o1, hram_r1, hinv1, htlb1, habs1⟩
  have htp1 : frame64 (hw1.ram hw1.rootFrame 6) = tempPt := by rw [hrf1, congrFun hram_r1 6]
  have htea := temp_entry_address_pae idx hidx
  let addr : Std.Usize := UScalar.ofNat (3233808384 + idx.val * 8) (by scalar_tac)
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3233808384 + idx.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have : addr.bv.toNat = 3233808384 + idx.val * 8 := by change addr.val = _; simp [addr]
    rw [this]
  have hmmu := mmuTranslate_temp_slot hw1 frame idx.val ring0Write hinv1 htlb1 hidx hfr
    (by rw [htp1]; exact hram_t1) (Or.inr rfl)
  have hoff : (BitVec.ofNat 12 (idx.val * 8)).toNat / 8 = idx.val := by
    rw [BitVec.toNat_ofNat]; omega
  have hcr4_1 : hw1.paeEnabled = true := hinv1.cr4_pae_matches
  let hw1w : GenericHw arch_x86_core.paging.Entry64 :=
    { hw1 with ram := fun f i => if f = frame.bv ∧ i = idx.val then entry.bv else hw1.ram f i }
  have hstore : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.store
      arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy hw1 addr entry = ok hw1w := by
    unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.store
    simp only [hcr4_1, ↓reduceIte]
    unfold GenericHw.storeU64; rw [haddr_bv, hmmu]; dsimp only; rw [hoff]; simp [hw1w]
  have hupde1 : ∀ j, j < 786432 → userPde hw1 j = userPde hw j := fun j hj => by
    unfold userPde
    have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
    simp only [hpae, ↓reduceIte, hrf1, congrFun hram_r1 (j / 262144)]
    by_cases hp : present64 (hw.ram hw.rootFrame (j / 262144)) = true
    · simp only [hp, ↓reduceIte]
      have hpd_nt : frame64 (hw.ram hw.rootFrame (j / 262144)) ≠ tempPt :=
        (htlb_c.2.2.1.2.2.2.2.1 (j / 262144) (by omega) (by simp; omega)).symm
      exact congrFun (hram_o1 _ hpd_nt) _
    · simp only [hp, Bool.false_eq_true, ↓reduceIte]
  have hlf1 : ∀ j, j < 786432 → leafPtFrame hw1 j = leafPtFrame hw j := fun j hj => by
    unfold leafPtFrame; rw [hupde1 j hj]
  have hdisj1 : HighTableFrameDisjointAt hw1 frame.bv (some 6) :=
    ⟨by rw [hrf1]; exact hdisj.1, by rw [hzf1]; exact hdisj.2.1,
     by rw [his1]; exact hdisj.2.2.1, by rw [hkf1]; exact hdisj.2.2.2.1,
     fun k hk _ => by rw [hrf1, congrFun hram_r1 k]; exact hdisj.2.2.2.2.1 k hk (by simp),
     fun j hj hpj => by
       rw [hupde1 j hj] at hpj; rw [hlf1 j hj]
       have hpt_nt : leafPtFrame hw j ≠ tempPt := (htlb_c.2.2.1.2.2.2.2.2 j hj hpj).1.symm
       rw [congrFun (hram_o1 _ hpt_nt) _]; exact hdisj.2.2.2.2.2 j hj hpj⟩
  obtain ⟨hinv1w, htlb1w⟩ := genericInv_update_disjoint_frame hw1 frame.bv idx.val entry.bv none hinv1 htlb1 hdisj1
  have hrf1w : hw1w.rootFrame = hw1.rootFrame := by
    have hfr_ne_cr3 : frame.bv ≠ hw1.cr3Frame := by
      have hv := (hinv1.pae_cr3_valid rfl).2
      by_cases hl : hw1.eferLma = true
      · simp only [hl, ↓reduceIte] at hv; rw [hv.1]; exact hdisj1.2.2.2.2.1 5 (by omega) (by simp)
      · simp only [hl, ↓reduceIte] at hv; intro heq; have hk := hdisj1.2.2.2.1; rw [heq, hv] at hk; cases hk
    exact GenericHw.rootFrame_update_ram hw1 _ (fun _ => by cases hw1.eferLma <;> simp [hfr_ne_cr3.symm])
  have habs1w := absGenericHw_update_disjoint_frame hw1 frame.bv idx.val entry.bv none (some 6) (fun k hk => by simp; omega) hdisj1 hrf1w
  have htp1w : frame64 (hw1w.ram hw1w.rootFrame 6) = tempPt := by
    have : hw1w.ram hw1.rootFrame 6 = hw1.ram hw1.rootFrame 6 := by
      dsimp only [hw1w]; simp [hrf1, hdisj.1.symm]
    rw [hrf1w, this]; exact htp1
  rcases temp_swap_in_generic hw1w saved hinv1w htlb1w
    with ⟨_, hw2, hsw2, _, hrf2, href2, hzf2, his2, hkf2, _, hram_o2, hram_r2, hinv2, htlb2, habs2⟩
  refine ⟨hw2, ?_, hrf2.trans (hrf1w.trans hrf1), href2.trans href1, hzf2.trans hzf1, his2.trans his1, hkf2.trans hkf1,
    fun f hf hff => by
      rw [hram_o2 f (by rw [htp1w]; exact hf)]
      funext i; dsimp only [hw1w]; simp [hff, congrFun (hram_o1 f hf) i],
    fun i => by
      rw [congrFun (hram_o2 frame.bv (by rw [htp1w]; exact hfr_nt)) i]
      by_cases hi : i = idx.val <;> simp [hw1w, hi, congrFun (hram_o1 frame.bv hfr_nt) i],
    by
      have hroot1w : hw1w.ram hw1w.rootFrame = hw1.ram hw1.rootFrame := by
        rw [hrf1w]; funext k; dsimp only [hw1w]; simp [hrf1, hdisj.1.symm]
      have hrw1 : hw1w.rootFrame = hw.rootFrame := hrf1w.trans hrf1
      rw [← hrw1, hram_r2, hroot1w, hrf1, hrw1]; exact hram_r1,
    hinv2, htlb2, habs2.trans (habs1w.trans habs1)⟩
  unfold arch_x86_core.paging.high_write_table
  have htw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).temp_window = ok 0xC0C0_0000#usize := rfl
  rw [hsw1, result_bind_ok2, htw, result_bind_ok, htea, result_bind_ok, hstore, result_bind_ok, hsw2, result_bind_ok2]

/-- When a 64-bit high table entry is present and uniquely owned (`refs ≤ 1`),
    `paging.high_table_core` returns `ok (some old_page, ctx, entry ||| 2)` with `ctx` unchanged. -/
lemma high_table_core_unique_generic
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (entry : arch_x86_core.paging.Entry64)
    (hpres : (entry.bv &&& 0x1#64) ≠ 0#64)
    (huniq : ctx.hw.refs ((entry.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1) :
    ∃ old_page entry1,
      arch_x86_core.paging.high_table_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx entry =
        ok (some old_page, ctx, entry1) ∧
      old_page.bv = (entry.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 ∧
      old_page.val < 2 ^ 40 ∧
      entry1.bv = entry.bv ||| 0x2#64 := by
  have hisp : arch_x86_core.paging.Entry64.is_present entry = ok true := by
    unfold arch_x86_core.paging.Entry64.is_present
    have hfl : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    rw [hfl, Std.bind_ok]; simp only [lift, Std.bind_ok]
    have hne : (entry &&& 1#u64) ≠ 0#u64 := by
      intro heq; apply hpres; apply BitVec.eq_of_toNat_eq
      have hv := congrArg UScalar.val heq
      simpa [BitVec.toNat_and] using hv
    simp [hne]
  have hpn : arch_x86_core.paging.Entry64.page_num entry =
      ok ⟨(entry.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12⟩ := by
    unfold arch_x86_core.paging.Entry64.page_num
    have ham : arch_x86_core.paging.ADDR_MASK_64 = 0x000F_FFFF_FFFF_F000#u64 := by
      unfold arch_x86_core.paging.ADDR_MASK_64; rfl
    rw [ham]; simp only [bind_ok, lift, HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]; rfl
  let op : Std.U64 := ⟨(entry.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12⟩
  have hop_lt : op.val < 2 ^ 40 := by
    change ((entry.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12).toNat < 2 ^ 40
    simp only [BitVec.toNat_ushiftRight, BitVec.toNat_and, Nat.shiftRight_eq_div_pow]
    have hmask : (0x000F_FFFF_FFFF_F000#64).toNat = 4503599627366400 := by decide
    rw [hmask]
    have hle : (entry.bv.toNat &&& 4503599627366400) ≤ 4503599627366400 := Nat.and_le_right
    omega
  have hnotgt : ¬ ((⟨BitVec.ofNat 32 (ctx.hw.refs op.bv)⟩ : Std.U32) > 1#u32) := by
    change ¬ (ctx.hw.refs op.bv % 2 ^ 32 > 1)
    have hu : ctx.hw.refs op.bv ≤ 1 := huniq
    have := Nat.mod_le (ctx.hw.refs op.bv) (2 ^ 32)
    omega
  have hwhw : arch_x86_core.paging.Entry64.with_hw_writable entry = ok ⟨entry.bv ||| 0x2#64⟩ := by
    unfold arch_x86_core.paging.Entry64.with_hw_writable
    have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    simp only [hfl, Std.bind_ok, lift]; rfl
  refine ⟨op, ⟨entry.bv ||| 0x2#64⟩, ?_, rfl, hop_lt, rfl⟩
  unfold arch_x86_core.paging.high_table_core
  rw [hisp, Std.bind_ok]; simp only [↓reduceIte, hpn, Std.bind_ok]
  dsimp only [op] at hnotgt
  simp only [GenericHw.hardwareInst, GenericHw.frameRefsInst, Std.bind_ok, hnotgt, ↓reduceIte, hwhw]; rfl

-- ============================================================================
-- 4. Main Theorem: `page_fault.resolve_high_pf_core` Preserves `GenericInv`
-- ============================================================================

private lemma shift_mask_lt512 (addr : Std.U64) (shift : Std.U32) (hsh : shift.val < 64) :
    let idx_s : Std.Usize := UScalar.cast .Usize ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64)
    (do let i ← addr >>> shift; let i1 ← lift (i &&& 511#u64); lift (UScalar.cast .Usize i1)) = ok idx_s ∧
    idx_s.val < 512 := by
  have hs : (addr >>> shift : Result Std.U64) = ok ⟨addr.bv >>> shift.val⟩ := by
    change (if shift.val < UScalarTy.U64.numBits then ok ((⟨addr.bv >>> shift.val⟩ : Std.U64)) else fail _) = _
    have hlt64 : shift.val < UScalarTy.U64.numBits := hsh
    simp only [hlt64, ↓reduceIte]
  refine ⟨by simp [hs, lift], ?_⟩
  have hlt512 : ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64).val < 512 := by
    change ((addr.bv >>> shift.val) &&& 511#64).toNat < 512
    rw [BitVec.toNat_and]
    have h511 : (511#64).toNat = 2 ^ 9 - 1 := by decide
    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
  have h1 : (UScalar.cast .Usize ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64)).val ≤
      ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64).val := by
    change (BitVec.setWidth UScalarTy.Usize.numBits (((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64).bv)).toNat ≤ _
    rw [BitVec.toNat_setWidth]; exact Nat.mod_le _ _
  omega

/-- Pure 4-level x86-64 hardware page-table walk from `PML4 = frame64 (hw.ram hw.rootFrame 5)`
    down to the 4 KiB physical page number of `addr` (`PML4[i3] → PDPT[i2] → PD[i1] → PT[i0]`). -/
def highWalkPage (hw : GenericHw arch_x86_core.paging.Entry64) (addr : BitVec 64) : BitVec 64 :=
  let pml4 := frame64 (hw.ram hw.rootFrame 5)
  let pdpt := frame64 (hw.ram pml4 (addr >>> 39).toNat)
  let pd   := frame64 (hw.ram pdpt ((addr >>> 30) &&& 511#64).toNat)
  let pt   := frame64 (hw.ram pd   ((addr >>> 21) &&& 511#64).toNat)
  frame64 (hw.ram pt ((addr >>> 12) &&& 511#64).toNat)

/-- The 4 high page-table frames along `addr`'s 4-level walk (`PML4`, `PDPT`, `PD`, `PT`). -/
def highWalkTables (hw : GenericHw arch_x86_core.paging.Entry64) (addr : BitVec 64) : List (BitVec 64) :=
  let pml4 := frame64 (hw.ram hw.rootFrame 5)
  let pdpt := frame64 (hw.ram pml4 (addr >>> 39).toNat)
  let pd   := frame64 (hw.ram pdpt ((addr >>> 30) &&& 511#64).toNat)
  let pt   := frame64 (hw.ram pd ((addr >>> 21) &&& 511#64).toNat)
  [pml4, pdpt, pd, pt]

/-- Observable high 64-bit user page state (`512 GiB ≤ va < 128 TiB`, i.e. `1 ≤ pml4Idx < 256`)
    via the 4-level x86-64 walk `PML4[i3] → PDPT[i2] → PD[i1] → PT[i0]` + `decodeLeafPte`. -/
def absHighUserPage (hw : GenericHw arch_x86_core.paging.Entry64) (va : BitVec 64) :
    ArchAbiSpec.PageState (Nat → BitVec 64) :=
  let i3 := (va >>> 39).toNat
  if va.toNat % 4096 = 0 ∧ 1 ≤ i3 ∧ i3 < 256 then
    let pml4 := frame64 (hw.ram hw.rootFrame 5)
    let e3   := hw.ram pml4 i3
    if present64 e3 then
      let pdpt := frame64 e3
      let e2   := hw.ram pdpt ((va >>> 30) &&& 511#64).toNat
      if present64 e2 then
        let pd := frame64 e2
        let e1 := hw.ram pd ((va >>> 21) &&& 511#64).toNat
        if present64 e1 then
          let pt := frame64 e1
          let e0 := hw.ram pt ((va >>> 12) &&& 511#64).toNat
          decodeLeafPte hw e0
        else .absent
      else .absent
    else .absent
  else .absent

/-- **Full 64-Bit `ArchAbiSpec.State` Abstraction (`absFullHw64`)**:
    Combines low 3 GiB user space (`absUserPage`, `< 3 GiB`) AND high 64-bit user space
    (`absHighUserPage`, `512 GiB .. 128 TiB`) into a single `ArchAbiSpec.State`. -/
def absFullHw64 (hw : GenericHw arch_x86_core.paging.Entry64) :
    ArchAbiSpec.State Unit (Nat → BitVec 64) where
  active          := ()
  spaces          := fun _ va =>
    if va.toNat / 4096 < 786432 then absUserPage hw va else absHighUserPage hw va
  sharedRam       := fun f => if hw.isShared f then hw.ram f else hw.ram hw.zeroFrame
  sharedResources := hw.sharedResources
  zeroData        := hw.ram hw.zeroFrame

/-- RAM & metadata preservation predicate for `resolve_high_pf_core`:
    outside the temp-window PT (`rootFrame[6]`), RAM is either unchanged or only has
    HW-writable bit `0x2` set on a non-zero entry of one of `highWalkTables`. -/
def HighPfRamPost (hw hw' : GenericHw arch_x86_core.paging.Entry64) (addr : BitVec 64) : Prop :=
  hw'.rootFrame = hw.rootFrame ∧
  hw'.zeroFrame = hw.zeroFrame ∧
  hw'.isShared = hw.isShared ∧
  hw'.ram hw.rootFrame = hw.ram hw.rootFrame ∧
  ∀ f, f ≠ frame64 (hw.ram hw.rootFrame 6) → ∀ i,
    hw'.ram f i = hw.ram f i ∨
    (f ∈ highWalkTables hw addr ∧ hw.ram f i ≠ 0#64 ∧ hw'.ram f i = (hw.ram f i ||| 0x2#64))

private lemma present64_or2 (e : BitVec 64) : present64 (e ||| 0x2#64) = present64 e := by
  unfold present64
  have h : ((e ||| 0x2#64) &&& 1#64) = (e &&& 1#64) := by bv_decide
  rw [h]

private lemma frame64_or2 (e : BitVec 64) : frame64 (e ||| 0x2#64) = frame64 e := by
  unfold frame64; bv_decide

private lemma decodeLeafPte_or2 (hw : GenericHw arch_x86_core.paging.Entry64) (e : BitVec 64)
    (hp : present64 e = true) :
    decodeLeafPte hw (e ||| 0x2#64) = decodeLeafPte hw e := by
  unfold decodeLeafPte EntryModel.isPresent EntryModel.frameOf EntryModel.addrMask
  have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
  have hp1 : ((e &&& 1#64) != 0#64) = true := hp
  have hp2 : (((e ||| 0x2#64) &&& 1#64) != 0#64) = true := by rw [show ((e ||| 0x2#64) &&& 1#64) = (e &&& 1#64) by bv_decide]; exact hp1
  have hnx : ((e ||| 0x2#64) &&& 0x8000_0000_0000_0000#64) = (e &&& 0x8000_0000_0000_0000#64) := by bv_decide
  have hfr : (((e ||| 0x2#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) := by bv_decide
  have hfor : ((e ||| 0x2#64) &&& 0x800#64) = (e &&& 0x800#64) := by bv_decide
  have hro : ((e ||| 0x2#64) &&& 0x200#64) = (e &&& 0x200#64) := by bv_decide
  simp only [hpae, ↓reduceIte, hp1, hp2, hnx, hfr, hfor, hro]

private lemma absFullHw64_of_highPfRamPost
    (hw hw' : GenericHw arch_x86_core.paging.Entry64) (addr : BitVec 64)
    (htlb_c : HighTlbClean hw)
    (habs_low : absGenericHw hw' = absGenericHw hw)
    (hpost : HighPfRamPost hw hw' addr)
    (htables_disj : ∀ (f : BitVec 64) (i : Nat),
      let e := hw.ram f i
      e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
      HighTableFrameDisjoint hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
      hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1)
    (htables_present : ∀ (f : BitVec 64) (i : Nat),
      hw.ram f i ≠ 0#64 → (hw.ram f i &&& 0x1#64) ≠ 0#64)
    (hdata_ne_tables : ∀ (va : BitVec 64),
      let i3 := (va >>> 39).toNat
      va.toNat % 4096 = 0 → 1 ≤ i3 → i3 < 256 →
      let pml4 := frame64 (hw.ram hw.rootFrame 5)
      let e3 := hw.ram pml4 i3
      present64 e3 = true →
      let e2 := hw.ram (frame64 e3) ((va >>> 30) &&& 511#64).toNat
      present64 e2 = true →
      let e1 := hw.ram (frame64 e2) ((va >>> 21) &&& 511#64).toNat
      present64 e1 = true →
      let e0 := hw.ram (frame64 e1) ((va >>> 12) &&& 511#64).toNat
      frame64 e0 ∉ highWalkTables hw addr ∧ frame64 e0 ≠ frame64 (hw.ram hw.rootFrame 6)) :
    absFullHw64 hw' = absFullHw64 hw := by
  obtain ⟨hrf, hzf, his, hrk, hram⟩ := hpost
  have hsp_low : absUserPage hw' = absUserPage hw := by
    have := congrArg (fun s => s.spaces ()) habs_low; exact this
  have hsh_eq : (fun f => if hw'.isShared f then hw'.ram f else hw'.ram hw'.zeroFrame) =
      (fun f => if hw.isShared f then hw.ram f else hw.ram hw.zeroFrame) :=
    congrArg ArchAbiSpec.State.sharedRam habs_low
  have hsr_eq : hw'.sharedResources = hw.sharedResources :=
    congrArg ArchAbiSpec.State.sharedResources habs_low
  have hzd_eq : hw'.ram hw'.zeroFrame = hw.ram hw.zeroFrame :=
    congrArg ArchAbiSpec.State.zeroData habs_low
  have hpml4_nt : frame64 (hw.ram hw.rootFrame 5) ≠ frame64 (hw.ram hw.rootFrame 6) :=
    (htlb_c.2.2.2 6 (by omega) (by omega)).symm
  have hstep_ent : ∀ f i, f ≠ frame64 (hw.ram hw.rootFrame 6) →
      present64 (hw'.ram f i) = present64 (hw.ram f i) ∧
      frame64 (hw'.ram f i) = frame64 (hw.ram f i) := fun f i hf => by
    rcases hram f hf i with h | ⟨_, _, h⟩
    · rw [h]; exact ⟨rfl, rfl⟩
    · rw [h]; exact ⟨present64_or2 _, frame64_or2 _⟩
  have hfr_nt : ∀ f i, present64 (hw.ram f i) = true →
      frame64 (hw.ram f i) ≠ frame64 (hw.ram hw.rootFrame 6) := fun f i hp => by
    have hne0 : hw.ram f i ≠ 0#64 := by
      intro hz; rw [hz] at hp; simp [present64] at hp
    have hp1 : (hw.ram f i &&& 0x1#64) ≠ 0#64 := htables_present f i hne0
    exact (htables_disj f i hne0 hp1).1.2.2.2.2.1 6 (by omega) (by simp)
  unfold absFullHw64
  rw [ArchAbiSpec.State.mk.injEq]
  refine ⟨rfl, ?_, hsh_eq, hsr_eq, hzd_eq⟩
  funext _ va
  by_cases hlo : va.toNat / 4096 < 786432
  · simp only [hlo, ↓reduceIte]; exact congrFun hsp_low va
  · simp only [hlo, ↓reduceIte]
    unfold absHighUserPage
    by_cases hhi : va.toNat % 4096 = 0 ∧ 1 ≤ (va >>> 39).toNat ∧ (va >>> 39).toNat < 256
    · simp only [hhi, and_self, ↓reduceIte, hrf, congrFun hrk 5]
      obtain ⟨hp3, hf3⟩ := hstep_ent (frame64 (hw.ram hw.rootFrame 5)) (va >>> 39).toNat hpml4_nt
      rw [hp3]
      by_cases h3 : present64 (hw.ram (frame64 (hw.ram hw.rootFrame 5)) (va >>> 39).toNat) = true
      · simp only [h3, ↓reduceIte, hf3]
        have hpdpt_nt := hfr_nt (frame64 (hw.ram hw.rootFrame 5)) (va >>> 39).toNat h3
        obtain ⟨hp2, hf2⟩ := hstep_ent _ ((va >>> 30) &&& 511#64).toNat hpdpt_nt
        rw [hp2]
        by_cases h2 : present64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame 5)) (va >>> 39).toNat)) ((va >>> 30) &&& 511#64).toNat) = true
        · simp only [h2, ↓reduceIte, hf2]
          have hpd_nt := hfr_nt _ ((va >>> 30) &&& 511#64).toNat h2
          obtain ⟨hp1, hf1⟩ := hstep_ent _ ((va >>> 21) &&& 511#64).toNat hpd_nt
          rw [hp1]
          by_cases h1 : present64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame 5)) (va >>> 39).toNat)) ((va >>> 30) &&& 511#64).toNat)) ((va >>> 21) &&& 511#64).toNat) = true
          · simp only [h1, ↓reduceIte, hf1]
            have hpt_nt := hfr_nt _ ((va >>> 21) &&& 511#64).toNat h1
            obtain ⟨hd_ntbl, hd_ntemp⟩ := hdata_ne_tables va hhi.1 hhi.2.1 hhi.2.2 h3 h2 h1
            let ptF := frame64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame 5)) (va >>> 39).toNat)) ((va >>> 30) &&& 511#64).toNat)) ((va >>> 21) &&& 511#64).toNat)
            let e0 := hw.ram ptF ((va >>> 12) &&& 511#64).toNat
            have hdec_hw : decodeLeafPte hw' e0 = decodeLeafPte hw e0 := by
              have hd_ram : hw'.ram (frame64 e0) = hw.ram (frame64 e0) := by
                funext k
                rcases hram (frame64 e0) hd_ntemp k with h | ⟨hin, _, _⟩
                · exact h
                · exact absurd hin hd_ntbl
              unfold decodeLeafPte; dsimp only
              have hf_eq : EntryModel.frameOf arch_x86_core.paging.Entry64 e0 = frame64 e0 := rfl
              rw [hf_eq, hd_ram, hzf, show hw'.ram hw.zeroFrame = hw.ram hw.zeroFrame by rwa [hzf] at hzd_eq]
            change decodeLeafPte hw' (hw'.ram ptF ((va >>> 12) &&& 511#64).toNat) = decodeLeafPte hw e0
            rcases hram ptF hpt_nt ((va >>> 12) &&& 511#64).toNat with h | ⟨_, hne0, h⟩
            · rw [h]; exact hdec_hw
            · rw [h, decodeLeafPte_or2 hw' e0 (by
                unfold present64; have := htables_present ptF ((va >>> 12) &&& 511#64).toNat hne0
                simp only [bne_iff_ne]; exact this)]
              exact hdec_hw
          · simp only [h1, Bool.false_eq_true, ↓reduceIte]
        · simp only [h2, Bool.false_eq_true, ↓reduceIte]
      · simp only [h3, Bool.false_eq_true, ↓reduceIte]
    · simp only [hhi, ↓reduceIte]

/-- Auxiliary theorem for `resolve_high_pf_core` also returning `HighPfRamPost`. -/
private theorem resolve_high_pf_core_refines_aux
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (addr : Std.U64) (wr ex : Bool)
    (hinv : GenericInv ctx.hw)
    (htlb_c : HighTlbClean ctx.hw)
    (htables_disj : ∀ (f : BitVec 64) (i : Nat),
      let e := ctx.hw.ram f i
      e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
      HighTableFrameDisjoint ctx.hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
      ctx.hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1)
    (htables_present : ∀ (f : BitVec 64) (i : Nat),
      ctx.hw.ram f i ≠ 0#64 → (ctx.hw.ram f i &&& 0x1#64) ≠ 0#64)
    (hno_foreign_wr : wr = true → ∀ (f : BitVec 64) (i : Nat),
      (ctx.hw.ram f i &&& 0x800#64) = 0#64) :
    ∃ opt ctx',
      arch_x86_core.page_fault.resolve_high_pf_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx') ∧
      GenericInv ctx'.hw ∧
      HighTlbClean ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw ∧
      ctx'.state = ctx.state ∧
      HighPfRamPost ctx.hw ctx'.hw addr.bv ∧
      (∀ p, opt = some p →
        1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
        p.bv = highWalkPage ctx.hw addr.bv) := by
  have hst : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hend : arch_x86_core.high_paging.END = ok 140737488355328#u64 := by
    unfold arch_x86_core.high_paging.END
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  unfold arch_x86_core.page_fault.resolve_high_pf_core
  rw [hst, Std.bind_ok, hend, Std.bind_ok]
  have hcontains : core.ops.range.Range.contains core.cmp.PartialOrdU64 core.cmp.PartialOrdU64
      core.cmp.PartialOrdU64 { start := 549755813888#u64, «end» := 140737488355328#u64 } addr =
      ok (decide (549755813888#u64 ≤ addr ∧ addr < 140737488355328#u64)) := by
    unfold core.ops.range.Range.contains core.cmp.PartialOrdU64
           core.cmp.impls.PartialOrdU64.le core.cmp.impls.PartialOrdU64.lt liftFun2
    simp only [Std.bind_ok]
    by_cases h1 : 549755813888#u64 ≤ addr <;> by_cases h2 : addr < 140737488355328#u64
    · have h1' : 549755813888 ≤ addr.val := by scalar_tac
      have h2' : addr.val < 140737488355328 := by scalar_tac
      simp [h1, h2, h1', h2']
    · have h1' : 549755813888 ≤ addr.val := by scalar_tac
      have h2' : ¬ (addr.val < 140737488355328) := by scalar_tac
      simp [h1, h2, h1', h2']
    · have h1' : ¬ (549755813888 ≤ addr.val) := by scalar_tac
      simp [h1, h2, h1']
    · have h1' : ¬ (549755813888 ≤ addr.val) := by scalar_tac
      simp [h1, h2, h1']
  rw [hcontains, Std.bind_ok]
  by_cases hin : 549755813888#u64 ≤ addr ∧ addr < 140737488355328#u64
  · simp only [hin, and_self, decide_true, ↓reduceIte]
    have hsh39 : (addr >>> 39#i32 : Result Std.U64) = ok ⟨addr.bv >>> 39⟩ := by
      simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]; rfl
    rw [hsh39, Std.bind_ok]; simp only [lift, Std.bind_ok]
    let i3 : Std.Usize := UScalar.cast .Usize (⟨addr.bv >>> 39⟩ : Std.U64)
    have hi3_val : i3.val = (addr.bv >>> 39).toNat := by
      have ha_lt : addr.val < 140737488355328 := by
        have h1 : addr.val < (140737488355328#u64).val := hin.2
        have h2 : (140737488355328#u64).val = 140737488355328 := by scalar_tac
        omega
      have hsh_lt : (addr.bv >>> 39).toNat < 256 := by
        simp only [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]; change addr.val / 2 ^ 39 < 256; omega
      change (BitVec.setWidth UScalarTy.Usize.numBits (addr.bv >>> 39)).toNat = _
      rw [BitVec.toNat_setWidth]
      have h256 : 256 < 2 ^ UScalarTy.Usize.numBits := (256#usize).bv.isLt
      exact Nat.mod_eq_of_lt (by omega)
    have hi3_bounds : 1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 := by
      have ha_ge : 549755813888 ≤ addr.val := by
        have h1 : (549755813888#u64).val ≤ addr.val := hin.1
        have h2 : (549755813888#u64).val = 549755813888 := by scalar_tac
        omega
      have ha_lt : addr.val < 140737488355328 := by
        have h1 : addr.val < (140737488355328#u64).val := hin.2
        have h2 : (140737488355328#u64).val = 140737488355328 := by scalar_tac
        omega
      simp only [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
      change 1 ≤ addr.val / 2 ^ 39 ∧ addr.val / 2 ^ 39 < 256; omega
    have hi3_lt : i3.val < 512 := by omega
    have hpml4 := load_pml4_entry_generic ctx.hw i3 hinv rfl hi3_lt
    rw [hpml4, Std.bind_ok]
    let e3 : Std.U64 := ⟨ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i3.val⟩
    by_cases he3_0 : e3 = 0#u64
    · exact ⟨none, ctx, by change (if e3 = 0#u64 then ok (none, ctx) else _) = _; simp [he3_0],
        hinv, htlb_c, rfl, rfl, ⟨rfl, rfl, rfl, rfl, fun _ _ _ => Or.inl rfl⟩, fun _ h => by cases h⟩
    · simp only [show (⟨ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i3.val⟩ : Std.U64) ≠ 0#u64 from he3_0, ↓reduceIte]
      have he3_ne : e3.bv ≠ 0#64 := fun h => he3_0 (UScalar.eq_of_val_eq (by simpa using congrArg BitVec.toNat h))
      have he3_p := htables_present (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i3.val he3_ne
      obtain ⟨ht0_disj, he3_u⟩ := htables_disj (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i3.val he3_ne he3_p
      rcases high_table_core_unique_generic ctx e3 he3_p he3_u with ⟨table0, e31, hht3, ht0_bv, ht0_lt, he31_bv⟩
      have hset3 := set_pml4_entry_generic ctx.hw i3 e31 hinv rfl hi3_lt
      rw [hht3, result_bind_ok3]
      simp only [core.option.Option.expect, Result.ofOption]
      rw [result_bind_ok, hset3, result_bind_ok]
      let hw0 : GenericHw arch_x86_core.paging.Entry64 :=
        { ctx.hw with ram := fun f i => if f = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ∧ i = i3.val then e31.bv else ctx.hw.ram f i }
      obtain ⟨hinv0, htlb0⟩ := genericInv_update_pml4_full ctx.hw i3.val (by omega) e31.bv hinv htlb_c
      have hrf0 : hw0.rootFrame = ctx.hw.rootFrame := by
        apply GenericHw.rootFrame_update_ram ctx.hw _
        intro _
        by_cases hl : ctx.hw.eferLma = true
        · simp only [hl, ↓reduceIte]; exact if_neg (fun h => by omega)
        · simp only [hl, ↓reduceIte]
          have hcr3k : ctx.hw.kernelFrames ctx.hw.cr3Frame = true := by
            have h := (hinv.pae_cr3_valid rfl).2; simp [hl] at h; exact h
          have hne : ctx.hw.cr3Frame ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5) := by
            intro heq; have hk := (hinv.pae_pml4_disjoint rfl).2.2.2.1; rw [← heq, hcr3k] at hk; cases hk
          exact if_neg (fun h => hne h.1)
      have hpml4_disj_at : HighTableFrameDisjointAt ctx.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5) := by
        obtain ⟨hpr, hpz, hps, hpk, _, hppt⟩ := hinv.pae_pml4_disjoint rfl
        exact ⟨hpr, hpz, hps, hpk, fun k hk hne5 => (htlb_c.2.2.2 k hk (fun h => hne5 (by rw [h]))).symm, hppt⟩
      have habs0 : absGenericHw hw0 = absGenericHw ctx.hw :=
        absGenericHw_update_disjoint_frame ctx.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i3.val e31.bv
          none (some 5) (fun k hk => by simp; omega) hpml4_disj_at hrf0
      -- Helper: `HighTableFrameDisjoint` transfers across updates that preserve `rootFrame`, `leafPtFrame`s, and `zeroFrame`/`isShared`/`kernelFrames`
      have hdisj_of_root : ∀ (hwA : GenericHw arch_x86_core.paging.Entry64) (fr : BitVec 64),
          HighTableFrameDisjoint ctx.hw fr →
          hwA.rootFrame = ctx.hw.rootFrame → hwA.zeroFrame = ctx.hw.zeroFrame →
          hwA.isShared = ctx.hw.isShared → hwA.kernelFrames = ctx.hw.kernelFrames →
          hwA.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
          (∀ k < 3, present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
            hwA.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) = ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k))) →
          (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
            hwA.ram (leafPtFrame ctx.hw j) = ctx.hw.ram (leafPtFrame ctx.hw j)) →
          HighTableFrameDisjoint hwA fr := by
        intro hwA fr hd hrf hzf his hkf hrk hpd hpt
        obtain ⟨d1, d2, d3, d4, d5, d6⟩ := hd
        have hup : ∀ j < 786432, userPde hwA j = userPde ctx.hw j := fun j hj => by
          unfold userPde
          have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
          simp only [hpae, ↓reduceIte, hrf, congrFun hrk (j / 262144)]
          by_cases hpj : present64 (ctx.hw.ram ctx.hw.rootFrame (j / 262144)) = true
          · simp only [hpj, ↓reduceIte]; exact congrFun (hpd (j / 262144) (by omega) hpj) _
          · simp only [hpj, Bool.false_eq_true, ↓reduceIte]
        have hlf : ∀ j < 786432, leafPtFrame hwA j = leafPtFrame ctx.hw j := fun j hj => by
          unfold leafPtFrame; rw [hup j hj]
        refine ⟨by rw [hrf]; exact d1, by rw [hzf]; exact d2, by rw [his]; exact d3, by rw [hkf]; exact d4,
          fun k hk hne6 => by rw [hrf, congrFun hrk k]; exact d5 k hk hne6,
          fun j hj hpj => by
            rw [hup j hj] at hpj; rw [hlf j hj, congrFun (hpt j hj hpj) _]; exact d6 j hj hpj⟩
      -- Unroll 1: `iter = [30, 21]` → `shift = 30`, `iter1 = [21]`
      have hiter_init : ∀ h, Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter
          (Array.make 2#usize [30#u32, 21#u32] h) =
          ok ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) := fun _ => rfl
      have hnext0 : core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next (T := Std.U32) (N := 2#usize)
          ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) =
          ok (some 30#u32, ([21#u32] : core.array.iter.IntoIter Std.U32 2#usize)) := rfl
      have hnext1 : core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next (T := Std.U32) (N := 2#usize)
          ([21#u32] : core.array.iter.IntoIter Std.U32 2#usize) =
          ok (some 21#u32, ([] : core.array.iter.IntoIter Std.U32 2#usize)) := rfl
      have hnext2 : core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next (T := Std.U32) (N := 2#usize)
          ([] : core.array.iter.IntoIter Std.U32 2#usize) =
          ok (none, ([] : core.array.iter.IntoIter Std.U32 2#usize)) := rfl
      -- Unfold `resolve_high_pf_core_loop` once on any `it`
      have hloop_unfold : ∀ (it : core.array.iter.IntoIter Std.U32 2#usize) hwA csA tblA,
          arch_x86_core.page_fault.resolve_high_pf_core_loop
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64) it addr hwA csA tblA =
          (do let (o, iter1) ← core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next it
              match o with
              | none => ok (hwA, csA, tblA, true)
              | some shift =>
                let i ← addr >>> shift; let i1 ← lift (i &&& 511#u64); let idx ← lift (UScalar.cast .Usize i1)
                let (entry, t1) ← arch_x86_core.paging.high_read_table (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hwA tblA idx
                if entry = 0#u64 then ok (t1, csA, tblA, false)
                else do
                  let (o1, ctx1, entry1) ← arch_x86_core.paging.high_table_core (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := t1, state := csA } entry
                  let next ← core.option.Option.expect o1 (toStr "user access has no supplied table page")
                  let t2 ← arch_x86_core.paging.high_write_table (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx1.hw tblA idx entry1
                  arch_x86_core.page_fault.resolve_high_pf_core_loop (GenericHw.hardwareInst arch_x86_core.paging.Entry64) iter1 addr t2 ctx1.state next) := by
        intro it hwA csA tblA
        rw [arch_x86_core.page_fault.resolve_high_pf_core_loop]; rfl
      have hloop_nil : ∀ hwA csA tblA,
          arch_x86_core.page_fault.resolve_high_pf_core_loop
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
            ([] : core.array.iter.IntoIter Std.U32 2#usize) addr hwA csA tblA =
          ok (hwA, csA, tblA, true) := by
        intro hwA csA tblA
        rw [hloop_unfold ([] : core.array.iter.IntoIter Std.U32 2#usize) hwA csA tblA]
        unfold core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next
        dsimp only; rw [Std.bind_ok]; rfl
      have hloop_cons : ∀ (sh : Std.U32) (rest : List Std.U32) hwA csA tblA,
          arch_x86_core.page_fault.resolve_high_pf_core_loop
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
            (sh :: rest) addr hwA csA tblA =
          (do let i ← addr >>> sh; let i1 ← lift (i &&& 511#u64); let idx ← lift (UScalar.cast .Usize i1)
              let (entry, t1) ← arch_x86_core.paging.high_read_table (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hwA tblA idx
              if entry = 0#u64 then ok (t1, csA, tblA, false)
              else do
                let (o1, ctx1, entry1) ← arch_x86_core.paging.high_table_core (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := t1, state := csA } entry
                let next ← core.option.Option.expect o1 (toStr "user access has no supplied table page")
                let t2 ← arch_x86_core.paging.high_write_table (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx1.hw tblA idx entry1
                arch_x86_core.page_fault.resolve_high_pf_core_loop (GenericHw.hardwareInst arch_x86_core.paging.Entry64) rest addr t2 ctx1.state next) := by
        intro sh rest hwA csA tblA
        rw [hloop_unfold (sh :: rest) hwA csA tblA]
        unfold core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next
        dsimp only; rw [Std.bind_ok]; rfl
      -- Helper for a single high-table step (`shift :: rest`)
      have hstep : ∀ (hwA : GenericHw arch_x86_core.paging.Entry64) (tbl : Std.U64) (shift : Std.U32)
          (rest : List Std.U32),
          GenericInv hwA → HighTlbClean hwA → absGenericHw hwA = absGenericHw ctx.hw → tbl.val < 2 ^ 40 →
          HighTableFrameDisjoint ctx.hw tbl.bv →
          hwA.rootFrame = ctx.hw.rootFrame → hwA.refs = ctx.hw.refs →
          hwA.zeroFrame = ctx.hw.zeroFrame → hwA.isShared = ctx.hw.isShared →
          hwA.kernelFrames = ctx.hw.kernelFrames →
          hwA.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
          (∀ k < 3, present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
            hwA.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) = ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k))) →
          (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
            hwA.ram (leafPtFrame ctx.hw j) = ctx.hw.ram (leafPtFrame ctx.hw j)) →
          (∀ f, f ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) → ∀ i,
            hwA.ram f i = ctx.hw.ram f i ∨
            (f ∈ highWalkTables ctx.hw addr.bv ∧ ctx.hw.ram f i ≠ 0#64 ∧ hwA.ram f i = (ctx.hw.ram f i ||| 0x2#64))) →
          tbl.bv ∈ highWalkTables ctx.hw addr.bv →
          shift.val < 64 →
          (∃ hwB,
            arch_x86_core.page_fault.resolve_high_pf_core_loop
              (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
              ((shift :: rest) : core.array.iter.IntoIter Std.U32 2#usize) addr hwA ctx.state tbl =
            ok (hwB, ctx.state, tbl, false) ∧
            GenericInv hwB ∧ HighTlbClean hwB ∧ absGenericHw hwB = absGenericHw ctx.hw ∧
            HighPfRamPost ctx.hw hwB addr.bv) ∨
          (∃ hwB next,
            arch_x86_core.page_fault.resolve_high_pf_core_loop
              (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
              ((shift :: rest) : core.array.iter.IntoIter Std.U32 2#usize) addr hwA ctx.state tbl =
            arch_x86_core.page_fault.resolve_high_pf_core_loop
              (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
              rest addr hwB ctx.state next ∧
            next.bv = frame64 (ctx.hw.ram tbl.bv ((addr.bv >>> shift.val) &&& 511#64).toNat) ∧
            GenericInv hwB ∧ HighTlbClean hwB ∧ absGenericHw hwB = absGenericHw ctx.hw ∧ next.val < 2 ^ 40 ∧
            HighTableFrameDisjoint ctx.hw next.bv ∧
            hwB.rootFrame = ctx.hw.rootFrame ∧ hwB.refs = ctx.hw.refs ∧
            hwB.zeroFrame = ctx.hw.zeroFrame ∧ hwB.isShared = ctx.hw.isShared ∧
            hwB.kernelFrames = ctx.hw.kernelFrames ∧
            hwB.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
            (∀ k < 3, present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
              hwB.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) = ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k))) ∧
            (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
              hwB.ram (leafPtFrame ctx.hw j) = ctx.hw.ram (leafPtFrame ctx.hw j)) ∧
            (∀ f, f ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) → ∀ i,
              hwB.ram f i = ctx.hw.ram f i ∨
              (f ∈ highWalkTables ctx.hw addr.bv ∧ ctx.hw.ram f i ≠ 0#64 ∧ hwB.ram f i = (ctx.hw.ram f i ||| 0x2#64)))) := by
        intro hwA tbl shift rest hinvA htlbA habsA htbl_lt htbl_disj hrfA hrefA hzfA hisA hkfA hrkA hpdA hptA horA htbl_mem hsh_lt
        obtain ⟨hidx_eq, hidx_lt⟩ := shift_mask_lt512 addr shift hsh_lt
        let idx_s : Std.Usize := UScalar.cast .Usize ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64)
        have htpA : frame64 (hwA.ram hwA.rootFrame 6) = frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := by
          rw [hrfA, congrFun hrkA 6]
        have htbl_nt : tbl.bv ≠ frame64 (hwA.ram hwA.rootFrame 6) := by
          rw [htpA]; exact htbl_disj.2.2.2.2.1 6 (by omega) (by simp)
        rcases high_read_table_generic hwA tbl idx_s hinvA htlbA hidx_lt htbl_lt htbl_nt
          with ⟨entry, t1, hrt, hentry_eq, hrf1, href1, hzf1, his1, hkf1, hram_o1, hram_r1, hinv1, htlb1, habs1⟩
        have hs_shift : (addr >>> shift : Result Std.U64) = ok ⟨addr.bv >>> shift.val⟩ := by
          change (if shift.val < UScalarTy.U64.numBits then ok ((⟨addr.bv >>> shift.val⟩ : Std.U64)) else fail _) = _
          have hlt64 : shift.val < UScalarTy.U64.numBits := hsh_lt
          simp only [hlt64, ↓reduceIte]
        by_cases he0 : entry = 0#u64
        · left
          refine ⟨t1, ?_, hinv1, htlb1, habs1.trans habsA,
            hrf1.trans hrfA, hzf1.trans hzfA, his1.trans hisA,
            by rw [← hrfA, hram_r1, hrfA, hrkA],
            fun f hf i => by rw [congrFun (hram_o1 f (by rw [htpA]; exact hf)) i]; exact horA f hf i⟩
          rw [hloop_cons shift rest hwA ctx.state tbl, hs_shift, result_bind_ok]
          simp only [lift, result_bind_ok]
          rw [show UScalar.cast .Usize ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64) = idx_s from rfl]
          rw [hrt, result_bind_ok2]; simp only [he0, ↓reduceIte]
        · right
          have he_ne : entry.bv ≠ 0#64 := fun h => he0 (UScalar.eq_of_val_eq (by simpa using congrArg BitVec.toNat h))
          have htbl_nt0 : tbl.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := htbl_disj.2.2.2.2.1 6 (by omega) (by simp)
          have hraw_or := horA tbl.bv htbl_nt0 idx_s.val
          rw [hentry_eq] at he_ne
          have hctx_ne : ctx.hw.ram tbl.bv idx_s.val ≠ 0#64 := by
            rcases hraw_or with h | ⟨_, hne0, _⟩
            · rwa [← h]
            · exact hne0
          have he_p := htables_present tbl.bv idx_s.val hctx_ne
          obtain ⟨hnext_disj, he_u⟩ := htables_disj tbl.bv idx_s.val hctx_ne he_p
          have hbit_p : (hwA.ram tbl.bv idx_s.val &&& 0x1#64) ≠ 0#64 := by
            rcases hraw_or with h | ⟨_, _, h⟩
            · rw [h]; exact he_p
            · rw [h]; generalize ctx.hw.ram tbl.bv idx_s.val = x at he_p ⊢; clear * - he_p; bv_decide
          have hfr_eq : ((hwA.ram tbl.bv idx_s.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
                        ((ctx.hw.ram tbl.bv idx_s.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) := by
            rcases hraw_or with h | ⟨_, _, h⟩
            · rw [h]
            · rw [h]; generalize ctx.hw.ram tbl.bv idx_s.val = x; clear * -; bv_decide
          have he_u' : t1.refs ((hwA.ram tbl.bv idx_s.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1 := by
            rw [href1, hrefA, hfr_eq]; exact he_u
          rcases high_table_core_unique_generic { hw := t1, state := ctx.state } ⟨hwA.ram tbl.bv idx_s.val⟩ hbit_p he_u'
            with ⟨next, entry1, hht, hnext_bv, hnext_lt, he1_bv⟩
          have hnext_disj' : HighTableFrameDisjoint ctx.hw next.bv := by
            rw [hnext_bv, hfr_eq]; exact hnext_disj
          have hram_r1' : t1.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
            rw [← hrfA, hram_r1, hrfA, hrkA]
          have htp1 : frame64 (t1.ram t1.rootFrame 6) = frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := by
            rw [hrf1, hrfA, congrFun hram_r1' 6]
          have htbl_disj1 : HighTableFrameDisjoint t1 tbl.bv :=
            hdisj_of_root t1 tbl.bv htbl_disj (hrf1.trans hrfA) (hzf1.trans hzfA) (his1.trans hisA) (hkf1.trans hkfA)
              hram_r1'
              (fun k hk hpk => by
                have hpd_nt : frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ frame64 (hwA.ram hwA.rootFrame 6) := by
                  rw [htpA]; exact (htlb_c.2.2.1.2.2.2.2.1 k (by omega) (by simp; omega)).symm
                rw [hram_o1 _ hpd_nt]; exact hpdA k hk hpk)
              (fun j hj hpj => by
                have hpt_nt : leafPtFrame ctx.hw j ≠ frame64 (hwA.ram hwA.rootFrame 6) := by
                  rw [htpA]; exact (htlb_c.2.2.1.2.2.2.2.2 j hj hpj).1.symm
                rw [hram_o1 _ hpt_nt]; exact hptA j hj hpj)
          rcases high_write_table_generic t1 tbl idx_s entry1 hinv1 htlb1 hidx_lt htbl_lt htbl_disj1
            with ⟨t2, hwt2, hrf2, href2, hzf2, his2, hkf2, hram_o2, hram_tbl2, hram_r2, hinv2, htlb2, habs2⟩
          have hidx_val : idx_s.val = ((addr.bv >>> shift.val) &&& 511#64).toNat := by
            have hlt512 : ((addr.bv >>> shift.val) &&& 511#64).toNat < 512 := by
              rw [BitVec.toNat_and]
              have h511 : (511#64).toNat = 2 ^ 9 - 1 := by decide
              rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
            change (BitVec.setWidth UScalarTy.Usize.numBits ((addr.bv >>> shift.val) &&& 511#64)).toNat = _
            rw [BitVec.toNat_setWidth]
            have h512 : 512 < 2 ^ UScalarTy.Usize.numBits := (512#usize).bv.isLt
            exact Nat.mod_eq_of_lt (by omega)
          refine ⟨t2, next, ?_, by rw [hnext_bv, hfr_eq, hidx_val]; rfl,
            hinv2, htlb2, habs2.trans (habs1.trans habsA), hnext_lt, hnext_disj',
            hrf2.trans (hrf1.trans hrfA), href2.trans (href1.trans hrefA),
            hzf2.trans (hzf1.trans hzfA), his2.trans (his1.trans hisA), hkf2.trans (hkf1.trans hkfA),
            by rw [← hrfA, ← hrf1, hram_r2, hrf1, hram_r1, hrfA, hrkA],
            fun k hk hpk => by
              have hpd_nt1 : frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ frame64 (t1.ram t1.rootFrame 6) := by
                rw [htp1]; exact (htlb_c.2.2.1.2.2.2.2.1 k (by omega) (by simp; omega)).symm
              have hpd_ntA : frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ frame64 (hwA.ram hwA.rootFrame 6) := by
                rw [htpA]; exact (htlb_c.2.2.1.2.2.2.2.1 k (by omega) (by simp; omega)).symm
              have hnt : frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ tbl.bv :=
                (htbl_disj.2.2.2.2.1 k (by omega) (by simp)).symm
              rw [hram_o2 _ hpd_nt1 hnt, hram_o1 _ hpd_ntA]; exact hpdA k hk hpk,
            fun j hj hpj => by
              have hpt_nt1 : leafPtFrame ctx.hw j ≠ frame64 (t1.ram t1.rootFrame 6) := by
                rw [htp1]; exact (htlb_c.2.2.1.2.2.2.2.2 j hj hpj).1.symm
              have hpt_ntA : leafPtFrame ctx.hw j ≠ frame64 (hwA.ram hwA.rootFrame 6) := by
                rw [htpA]; exact (htlb_c.2.2.1.2.2.2.2.2 j hj hpj).1.symm
              have hnt : leafPtFrame ctx.hw j ≠ tbl.bv := (htbl_disj.2.2.2.2.2 j hj hpj).1.symm
              rw [hram_o2 _ hpt_nt1 hnt, hram_o1 _ hpt_ntA]; exact hptA j hj hpj,
            fun f hf i => by
              by_cases hft : f = tbl.bv
              · subst hft
                rw [hram_tbl2 i]
                split_ifs with hi
                · subst hi; right; refine ⟨htbl_mem, hctx_ne, ?_⟩
                  rw [he1_bv]
                  rcases hraw_or with h | ⟨_, _, h⟩
                  · rw [h]
                  · rw [h]; generalize ctx.hw.ram tbl.bv idx_s.val = x; clear * -; bv_decide
                · rw [congrFun (hram_o1 tbl.bv (by rw [htpA]; exact hf)) i]; exact horA tbl.bv hf i
              · rw [congrFun (hram_o2 f (by rw [htp1]; exact hf) hft) i,
                    congrFun (hram_o1 f (by rw [htpA]; exact hf)) i]
                exact horA f hf i⟩
          have he0' : (⟨hwA.ram tbl.bv idx_s.val⟩ : Std.U64) ≠ 0#u64 := by rwa [← hentry_eq]
          rw [hloop_cons shift rest hwA ctx.state tbl, hs_shift, result_bind_ok]
          simp only [lift, result_bind_ok]
          rw [show UScalar.cast .Usize ((⟨addr.bv >>> shift.val⟩ : Std.U64) &&& 511#u64) = idx_s from rfl]
          rw [hrt, result_bind_ok2, hentry_eq]; simp only [he0', ↓reduceIte]
          rw [hht, result_bind_ok3]; simp only [core.option.Option.expect, Result.ofOption]
          rw [result_bind_ok, hwt2, result_bind_ok]
      -- Now execute the 2-iteration loop (`[30#u32, 21#u32]`) starting from `(hw0, table0)`
      have hpr0 : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ ctx.hw.rootFrame := (hinv.pae_pml4_disjoint rfl).1
      have hppd0 := (hinv.pae_pml4_disjoint rfl).2.2.2.2.1
      have hppt0 := (hinv.pae_pml4_disjoint rfl).2.2.2.2.2
      have hloop_res :
          (∃ hwF,
            arch_x86_core.page_fault.resolve_high_pf_core_loop
              (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
              ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) addr hw0 ctx.state table0 =
              ok (hwF, ctx.state, table0, false) ∧ GenericInv hwF ∧ HighTlbClean hwF ∧ absGenericHw hwF = absGenericHw ctx.hw ∧
              HighPfRamPost ctx.hw hwF addr.bv) ∨
          (∃ hwF tblF,
            arch_x86_core.page_fault.resolve_high_pf_core_loop
              (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
              ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) addr hw0 ctx.state table0 =
              ok (hwF, ctx.state, tblF, false) ∧ GenericInv hwF ∧ HighTlbClean hwF ∧ absGenericHw hwF = absGenericHw ctx.hw ∧
              HighPfRamPost ctx.hw hwF addr.bv) ∨
          (∃ hwF tblF,
            arch_x86_core.page_fault.resolve_high_pf_core_loop
              (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
              ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) addr hw0 ctx.state table0 =
              ok (hwF, ctx.state, tblF, true) ∧
            tblF.bv = frame64 (ctx.hw.ram
              (frame64 (ctx.hw.ram
                (frame64 (ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (addr.bv >>> 39).toNat))
                ((addr.bv >>> 30) &&& 511#64).toNat))
              ((addr.bv >>> 21) &&& 511#64).toNat) ∧
            GenericInv hwF ∧ HighTlbClean hwF ∧ absGenericHw hwF = absGenericHw ctx.hw ∧ tblF.val < 2 ^ 40 ∧
            HighTableFrameDisjoint ctx.hw tblF.bv ∧
            hwF.rootFrame = ctx.hw.rootFrame ∧ hwF.refs = ctx.hw.refs ∧
            hwF.zeroFrame = ctx.hw.zeroFrame ∧ hwF.isShared = ctx.hw.isShared ∧
            hwF.kernelFrames = ctx.hw.kernelFrames ∧
            hwF.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
            (∀ k < 3, present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
              hwF.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) = ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame k))) ∧
            (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
              hwF.ram (leafPtFrame ctx.hw j) = ctx.hw.ram (leafPtFrame ctx.hw j)) ∧
            (∀ f, f ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) → ∀ i,
              hwF.ram f i = ctx.hw.ram f i ∨
              (f ∈ highWalkTables ctx.hw addr.bv ∧ ctx.hw.ram f i ≠ 0#64 ∧ hwF.ram f i = (ctx.hw.ram f i ||| 0x2#64)))) := by
        have ht0_disj' : HighTableFrameDisjoint ctx.hw table0.bv := by rw [ht0_bv]; exact ht0_disj
        have hpml4_mem : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ∈ highWalkTables ctx.hw addr.bv := by
          unfold highWalkTables; simp
        have ht0_mem : table0.bv ∈ highWalkTables ctx.hw addr.bv := by
          unfold highWalkTables; rw [ht0_bv]; dsimp only [e3]; rw [hi3_val]; simp [frame64]
        rcases hstep hw0 table0 30#u32 [21#u32] hinv0 htlb0 habs0 ht0_lt ht0_disj' hrf0 rfl rfl rfl rfl
            (by funext k; dsimp only [hw0]; simp [hpr0.symm])
            (fun k hk hpk => by funext i; dsimp only [hw0]; simp [(hppd0 k hk hpk).symm])
            (fun j hj hpj => by funext i; dsimp only [hw0]; simp [(hppt0 j hj hpj).1.symm])
            (fun f _ i => by
              dsimp only [hw0]; split_ifs with h
              · rcases h with ⟨rfl, rfl⟩; right; exact ⟨hpml4_mem, he3_ne, he31_bv⟩
              · left; rfl)
            ht0_mem (by scalar_tac)
          with ⟨hw1, hs1, hinv1, htlb1, habs1, hpost1⟩ | ⟨hw1, tbl1, hs1, htbl1_bv, hinv1, htlb1, habs1, ht1_lt, ht1_disj, hrf1, href1, hzf1, his1, hkf1, hrk1, hpd1, hpt1, hor1⟩
        · exact Or.inl ⟨hw1, hs1, hinv1, htlb1, habs1, hpost1⟩
        · have ht1_mem : tbl1.bv ∈ highWalkTables ctx.hw addr.bv := by
            unfold highWalkTables; rw [htbl1_bv, ht0_bv]; dsimp only [e3]; rw [hi3_val]; simp [frame64]
          rcases hstep hw1 tbl1 21#u32 [] hinv1 htlb1 habs1 ht1_lt ht1_disj hrf1 href1 hzf1 his1 hkf1 hrk1 hpd1 hpt1 hor1 ht1_mem (by scalar_tac)
            with ⟨hw2, hs2, hinv2, htlb2, habs2, hpost2⟩ | ⟨hw2, tbl2, hs2, htbl2_bv, hinv2, htlb2, habs2, ht2_lt, ht2_disj, hrf2, href2, hzf2, his2, hkf2, hrk2, hpd2, hpt2, hor2⟩
          · exact Or.inr (Or.inl ⟨hw2, tbl1, hs1.trans hs2, hinv2, htlb2, habs2, hpost2⟩)
          · have htbl2_eq : tbl2.bv = frame64 (ctx.hw.ram
                (frame64 (ctx.hw.ram
                  (frame64 (ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (addr.bv >>> 39).toNat))
                  ((addr.bv >>> 30) &&& 511#64).toNat))
                ((addr.bv >>> 21) &&& 511#64).toNat) := by
              rw [htbl2_bv, htbl1_bv, ht0_bv, ← hi3_val]; rfl
            exact Or.inr (Or.inr ⟨hw2, tbl2, hs1.trans (hs2.trans (hloop_nil hw2 ctx.state tbl2)), htbl2_eq,
              hinv2, htlb2, habs2, ht2_lt, ht2_disj, hrf2, href2, hzf2, his2, hkf2, hrk2, hpd2, hpt2, hor2⟩)
      -- Stitch `hloop_res` with the leaf step!
      have hiter_eval : ∀ (f : core.array.iter.IntoIter Std.U32 2#usize → Result ((Option Std.U64) × arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))),
          (do let iter ← Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter
                (Array.make 2#usize [30#u32, 21#u32] arch_x86_core.page_fault.resolve_high_pf_core._proof_2)
              f iter) = f [30#u32, 21#u32] := fun f => by
        rw [show Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter
              (Array.make 2#usize [30#u32, 21#u32] arch_x86_core.page_fault.resolve_high_pf_core._proof_2) =
              ok ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) from rfl]
        exact result_bind_ok ([30#u32, 21#u32] : core.array.iter.IntoIter Std.U32 2#usize) f
      rw [hiter_eval]
      rcases hloop_res with ⟨hwF, hlp, hinvF, htlbF, habsF, hpostF⟩ | ⟨hwF, tblF, hlp, hinvF, htlbF, habsF, hpostF⟩ |
        ⟨hwF, tblF, hlp, htblF_eq, hinvF, htlbF, habsF, htF_lt, htF_disj, hrfF, hrefF, hzfF, hisF, hkfF, hrkF, hpdF, hptF, horF⟩
      · exact ⟨none, { hw := hwF, state := ctx.state }, by rw [hlp, result_bind_ok4]; rfl,
          hinvF, htlbF, habsF, rfl, hpostF, fun _ h => by cases h⟩
      · exact ⟨none, { hw := hwF, state := ctx.state }, by rw [hlp, result_bind_ok4]; rfl,
          hinvF, htlbF, habsF, rfl, hpostF, fun _ h => by cases h⟩
      · rw [hlp, result_bind_ok4]; simp only [↓reduceIte]
        have hsh12 : (addr >>> 12#i32 : Result Std.U64) = ok ⟨addr.bv >>> 12⟩ := by
          simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]; rfl
        let i0 : Std.Usize := UScalar.cast .Usize ((⟨addr.bv >>> 12⟩ : Std.U64) &&& 511#u64)
        have hi0_val : i0.val = ((addr.bv >>> 12) &&& 511#64).toNat := by
          have hlt512 : ((addr.bv >>> 12) &&& 511#64).toNat < 512 := by
            rw [BitVec.toNat_and]
            have h511 : (511#64).toNat = 2 ^ 9 - 1 := by decide
            rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
          change (BitVec.setWidth UScalarTy.Usize.numBits ((addr.bv >>> 12) &&& 511#64)).toNat = _
          rw [BitVec.toNat_setWidth]
          have h512 : 512 < 2 ^ UScalarTy.Usize.numBits := (512#usize).bv.isLt
          exact Nat.mod_eq_of_lt (by omega)
        have hi0_lt : i0.val < 512 := by
          rw [hi0_val, BitVec.toNat_and]
          have h511 : (511#64).toNat = 2 ^ 9 - 1 := by decide
          rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
        have htpF : frame64 (hwF.ram hwF.rootFrame 6) = frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := by
          rw [hrfF, congrFun hrkF 6]
        have htF_nt : tblF.bv ≠ frame64 (hwF.ram hwF.rootFrame 6) := by
          rw [htpF]; exact htF_disj.2.2.2.2.1 6 (by omega) (by simp)
        rcases high_read_table_generic hwF tblF i0 hinvF htlbF hi0_lt htF_lt htF_nt
          with ⟨e0, t2, hrt2, he0_eq, hrf2, href2, hzf2, his2, hkf2, hram_o2, hram_r2, hinv2, htlb2, habs2⟩
        have htF_disj2 : HighTableFrameDisjoint t2 tblF.bv :=
          hdisj_of_root t2 tblF.bv htF_disj (hrf2.trans hrfF) (hzf2.trans hzfF) (his2.trans hisF) (hkf2.trans hkfF)
            (by rw [← hrfF, hram_r2, hrfF, hrkF])
            (fun k hk hpk => by
              have hpd_nt : frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ frame64 (hwF.ram hwF.rootFrame 6) := by
                rw [htpF]; exact (htlb_c.2.2.1.2.2.2.2.1 k (by omega) (by simp; omega)).symm
              rw [hram_o2 _ hpd_nt]; exact hpdF k hk hpk)
            (fun j hj hpj => by
              have hpt_nt : leafPtFrame ctx.hw j ≠ frame64 (hwF.ram hwF.rootFrame 6) := by
                rw [htpF]; exact (htlb_c.2.2.1.2.2.2.2.2 j hj hpj).1.symm
              rw [hram_o2 _ hpt_nt]; exact hptF j hj hpj)
        rw [hsh12, result_bind_ok]
        rw [hrt2, result_bind_ok2]
        by_cases he0_z : e0 = 0#u64
        · exact ⟨none, { hw := t2, state := ctx.state }, by simp [he0_z],
            hinv2, htlb2, habs2.trans habsF, rfl,
            ⟨hrf2.trans hrfF, hzf2.trans hzfF, his2.trans hisF,
             by rw [← hrfF, hram_r2, hrfF, hrkF],
             fun f hf i => by rw [congrFun (hram_o2 f (by rw [htpF]; exact hf)) i]; exact horF f hf i⟩,
            fun _ h => by cases h⟩
        · simp only [he0_z, ↓reduceIte]
          have hisp_true : arch_x86_core.paging.Entry64.is_present e0 = ok true := by
            have he0_ne : e0.bv ≠ 0#64 := fun h => he0_z (UScalar.eq_of_val_eq (by simpa using congrArg BitVec.toNat h))
            have htbl_nt0 : tblF.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := htF_disj.2.2.2.2.1 6 (by omega) (by simp)
            have hraw_or := horF tblF.bv htbl_nt0 i0.val
            rw [he0_eq] at he0_ne ⊢
            have hctx_ne : ctx.hw.ram tblF.bv i0.val ≠ 0#64 := by
              rcases hraw_or with h | ⟨_, hne0, _⟩
              · rwa [← h]
              · exact hne0
            have hctx_p := htables_present tblF.bv i0.val hctx_ne
            have hbit_p : (hwF.ram tblF.bv i0.val &&& 0x1#64) ≠ 0#64 := by
              rcases hraw_or with h | ⟨_, _, h⟩
              · rw [h]; exact hctx_p
              · rw [h]; generalize ctx.hw.ram tblF.bv i0.val = x at hctx_p ⊢; clear * - hctx_p; bv_decide
            unfold arch_x86_core.paging.Entry64.is_present
            have hfl : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by unfold arch_x86_core.paging.flags.PRESENT; rfl
            rw [hfl, result_bind_ok]; simp only [lift, result_bind_ok]
            have hne_u : ((⟨hwF.ram tblF.bv i0.val⟩ : Std.U64) &&& 1#u64) ≠ 0#u64 := by
              intro h; exact hbit_p (congrArg UScalar.bv h)
            simp [hne_u]
          have hb1_eval : ∀ (f : Bool → Result ((Option Std.U64) × arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))),
              (do let b ← arch_x86_core.paging.Entry64.is_present e0; f b) = f true := fun f => by
            rw [hisp_true]; exact result_bind_ok true f
          rw [hb1_eval]; simp only [↓reduceIte]
          · have hfu : arch_x86_core.paging.flags.USER = ok 4#u64 := by unfold arch_x86_core.paging.flags.USER; rfl
            have hfsr : arch_x86_core.paging.flags.SOFT_RO = ok 0x200#u64 := by unfold arch_x86_core.paging.flags.SOFT_RO; rfl
            have hfnx : arch_x86_core.paging.flags.NO_EXECUTE = ok 0x8000_0000_0000_0000#u64 := by unfold arch_x86_core.paging.flags.NO_EXECUTE; rfl
            have hpn_tot : ∀ e : Std.U64, ∃ p, arch_x86_core.paging.Entry64.page_num e = ok p ∧
                p.bv = (e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 := fun e => by
              unfold arch_x86_core.paging.Entry64.page_num
              have ham : arch_x86_core.paging.ADDR_MASK_64 = 0x000F_FFFF_FFFF_F000#u64 := by unfold arch_x86_core.paging.ADDR_MASK_64; rfl
              rw [ham]
              exact ⟨⟨(e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12⟩, by
                simp only [lift, result_bind_ok, HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]; rfl, rfl⟩
            have hfr_e0 : ((e0.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
                frame64 (ctx.hw.ram tblF.bv ((addr.bv >>> 12) &&& 511#64).toNat) := by
              have htbl_nt0 : tblF.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := htF_disj.2.2.2.2.1 6 (by omega) (by simp)
              have hraw_or := horF tblF.bv htbl_nt0 i0.val
              rw [he0_eq, ← hi0_val]; unfold frame64
              rcases hraw_or with h | ⟨_, _, h⟩
              · rw [h]
              · rw [h]; generalize ctx.hw.ram tblF.bv i0.val = x; clear * -; bv_decide
            have htblF_mem : tblF.bv ∈ highWalkTables ctx.hw addr.bv := by
              unfold highWalkTables; rw [htblF_eq]; simp
            have htp2 : frame64 (t2.ram t2.rootFrame 6) = frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := by
              rw [hrf2, hrfF, ← hrfF, hram_r2, hrfF, congrFun hrkF 6]
            have hwr_finish : ∀ e_in : Std.U64,
                ((e_in.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
                  frame64 (ctx.hw.ram tblF.bv ((addr.bv >>> 12) &&& 511#64).toNat) →
                (e_in.bv = ctx.hw.ram tblF.bv i0.val ∨
                 (ctx.hw.ram tblF.bv i0.val ≠ 0#64 ∧ e_in.bv = (ctx.hw.ram tblF.bv i0.val ||| 0x2#64))) →
                ∃ (opt : Option Std.U64) (ctx' : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
                  (do let t3 ← arch_x86_core.paging.high_write_table (GenericHw.hardwareInst arch_x86_core.paging.Entry64) t2 tblF i0 e_in
                      let p ← arch_x86_core.paging.Entry64.page_num e_in
                      ok (some p, { hw := t3, state := ctx.state })) = ok (opt, ctx') ∧
                  GenericInv ctx'.hw ∧ HighTlbClean ctx'.hw ∧ absGenericHw ctx'.hw = absGenericHw ctx.hw ∧
                  ctx'.state = ctx.state ∧
                  HighPfRamPost ctx.hw ctx'.hw addr.bv ∧
                  (∀ p, opt = some p →
                    1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
                    p.bv = highWalkPage ctx.hw addr.bv) := fun e_in hfr_in hein_or => by
              rcases high_write_table_generic t2 tblF i0 e_in hinv2 htlb2 hi0_lt htF_lt htF_disj2
                with ⟨t3, hwt3, hrf3, _, hzf3, his3, _, hram_o3, hram_tbl3, hram_r3, hinv3, htlb3, habs3⟩
              rcases hpn_tot e_in with ⟨p, hp, hpbv⟩
              refine ⟨some p, { hw := t3, state := ctx.state }, by simp [hwt3, hp],
                hinv3, htlb3, habs3.trans (habs2.trans habsF), rfl,
                ⟨hrf3.trans (hrf2.trans hrfF), hzf3.trans (hzf2.trans hzfF), his3.trans (his2.trans hisF),
                 by rw [← hrfF, ← hrf2, hram_r3, hrf2, hram_r2, hrfF, hrkF],
                 fun f hf i => by
                   by_cases hft : f = tblF.bv
                   · subst hft; rw [hram_tbl3 i]; split_ifs with hi
                     · subst hi; rcases hein_or with h | ⟨hne0, h⟩
                       · left; exact h
                       · right; exact ⟨htblF_mem, hne0, h⟩
                     · rw [congrFun (hram_o2 tblF.bv (by rw [htpF]; exact hf)) i]; exact horF tblF.bv hf i
                   · rw [congrFun (hram_o3 f (by rw [htp2]; exact hf) hft) i,
                         congrFun (hram_o2 f (by rw [htpF]; exact hf)) i]; exact horF f hf i⟩, ?_⟩
              intro p' hp'; cases hp'
              exact ⟨hi3_bounds.1, hi3_bounds.2, by unfold highWalkPage; dsimp only; rw [hpbv, hfr_in, htblF_eq]⟩
            have he0_or : e0.bv = ctx.hw.ram tblF.bv i0.val ∨
                (ctx.hw.ram tblF.bv i0.val ≠ 0#64 ∧ e0.bv = (ctx.hw.ram tblF.bv i0.val ||| 0x2#64)) := by
              have htbl_nt0 : tblF.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := htF_disj.2.2.2.2.1 6 (by omega) (by simp)
              rw [he0_eq]
              rcases horF tblF.bv htbl_nt0 i0.val with h | ⟨_, hne0, h⟩
              · exact Or.inl h
              · exact Or.inr ⟨hne0, h⟩
            have he0_or2 : (e0.bv ||| 0x2#64) = ctx.hw.ram tblF.bv i0.val ∨
                (ctx.hw.ram tblF.bv i0.val ≠ 0#64 ∧ (e0.bv ||| 0x2#64) = (ctx.hw.ram tblF.bv i0.val ||| 0x2#64)) := by
              have he0_ne : e0.bv ≠ 0#64 := fun h => he0_z (UScalar.eq_of_val_eq (by simpa using congrArg BitVec.toNat h))
              rcases he0_or with h | ⟨hne0, h⟩
              · right; refine ⟨by rwa [← h], by rw [h]⟩
              · right; refine ⟨hne0, by rw [h]; generalize ctx.hw.ram tblF.bv i0.val = x; clear * -; bv_decide⟩
            have hwr_deny : ∃ (opt : Option Std.U64) (ctx' : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
                (do let t3 ← arch_x86_core.paging.high_write_table (GenericHw.hardwareInst arch_x86_core.paging.Entry64) t2 tblF i0 e0
                    ok (none, { hw := t3, state := ctx.state })) = ok (opt, ctx') ∧
                GenericInv ctx'.hw ∧ HighTlbClean ctx'.hw ∧ absGenericHw ctx'.hw = absGenericHw ctx.hw ∧
                ctx'.state = ctx.state ∧
                HighPfRamPost ctx.hw ctx'.hw addr.bv ∧
                (∀ p, opt = some p →
                  1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
                  p.bv = highWalkPage ctx.hw addr.bv) := by
              rcases high_write_table_generic t2 tblF i0 e0 hinv2 htlb2 hi0_lt htF_lt htF_disj2
                with ⟨t3, hwt3, hrf3, _, hzf3, his3, _, hram_o3, hram_tbl3, hram_r3, hinv3, htlb3, habs3⟩
              exact ⟨none, { hw := t3, state := ctx.state }, by simp [hwt3],
                hinv3, htlb3, habs3.trans (habs2.trans habsF), rfl,
                ⟨hrf3.trans (hrf2.trans hrfF), hzf3.trans (hzf2.trans hzfF), his3.trans (his2.trans hisF),
                 by rw [← hrfF, ← hrf2, hram_r3, hrf2, hram_r2, hrfF, hrkF],
                 fun f hf i => by
                   by_cases hft : f = tblF.bv
                   · subst hft; rw [hram_tbl3 i]; split_ifs with hi
                     · subst hi; rcases he0_or with h | ⟨hne0, h⟩
                       · left; exact h
                       · right; exact ⟨htblF_mem, hne0, h⟩
                     · rw [congrFun (hram_o2 tblF.bv (by rw [htpF]; exact hf)) i]; exact horF tblF.bv hf i
                   · rw [congrFun (hram_o3 f (by rw [htp2]; exact hf) hft) i,
                         congrFun (hram_o2 f (by rw [htpF]; exact hf)) i]; exact horF f hf i⟩,
                fun _ h => by cases h⟩
            have hfr_e0_rw : (((e0.bv ||| 0x2#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
                frame64 (ctx.hw.ram tblF.bv ((addr.bv >>> 12) &&& 511#64).toNat) := by
              rw [← hfr_e0]; generalize e0.bv = x; clear * -; bv_decide
            have hhw_tot : ∃ b2, arch_x86_core.paging.Entry.hw_writable.default
                arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry e0 = ok b2 := by
              unfold arch_x86_core.paging.Entry.hw_writable.default
              have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by unfold arch_x86_core.paging.flags.READ_WRITE; rfl
              exact ⟨(e0 &&& 2#u64) != 0#u64, by
                dsimp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry]
                unfold arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
                rw [result_bind_ok, hfl, result_bind_ok]; exact result_bind_ok _ _⟩
            have hwr_facts : wr = true →
                arch_x86_core.paging.Entry64.page_num e0 = ok ⟨(hwF.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12⟩ ∧
                arch_x86_core.paging.Entry64.is_foreign e0 = ok false ∧
                ¬ ((⟨BitVec.ofNat 32 (t2.refs ((hwF.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12))⟩ : Std.U32) > 1#u32) ∧
                arch_x86_core.paging.Entry64.with_hw_writable e0 = ok ⟨e0.bv ||| 0x2#64⟩ := by
              intro hwr
              have he0_ne : e0.bv ≠ 0#64 := fun h => he0_z (UScalar.eq_of_val_eq (by simpa using congrArg BitVec.toNat h))
              have htbl_nt0 : tblF.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6) := htF_disj.2.2.2.2.1 6 (by omega) (by simp)
              have hraw_or := horF tblF.bv htbl_nt0 i0.val
              rw [he0_eq] at he0_ne ⊢
              have hctx_ne : ctx.hw.ram tblF.bv i0.val ≠ 0#64 := by
                rcases hraw_or with h | ⟨_, hne0, _⟩
                · rwa [← h]
                · exact hne0
              have hctx_p := htables_present tblF.bv i0.val hctx_ne
              have hctx_u := (htables_disj tblF.bv i0.val hctx_ne hctx_p).2
              have hfor0 := hno_foreign_wr hwr tblF.bv i0.val
              have hfor_e : (hwF.ram tblF.bv i0.val &&& 0x800#64) = 0#64 := by
                rcases hraw_or with h | ⟨_, _, h⟩
                · rw [h]; exact hfor0
                · rw [h]; generalize ctx.hw.ram tblF.bv i0.val = x at hfor0 ⊢; clear * - hfor0; bv_decide
              have hfr_eq : ((hwF.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
                            ((ctx.hw.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) := by
                rcases hraw_or with h | ⟨_, _, h⟩
                · rw [h]
                · rw [h]; generalize ctx.hw.ram tblF.bv i0.val = x; clear * -; bv_decide
              refine ⟨?_, ?_, ?_, ?_⟩
              · unfold arch_x86_core.paging.Entry64.page_num
                have ham : arch_x86_core.paging.ADDR_MASK_64 = 0x000F_FFFF_FFFF_F000#u64 := by unfold arch_x86_core.paging.ADDR_MASK_64; rfl
                rw [ham]; simp only [bind_ok, lift, HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]; rfl
              · unfold arch_x86_core.paging.Entry64.is_foreign
                have hff : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by unfold arch_x86_core.paging.flags.FOREIGN; rfl
                rw [hff, Std.bind_ok]; simp only [lift, Std.bind_ok]
                have h0u : (⟨hwF.ram tblF.bv i0.val⟩ : Std.U64) &&& 0x800#u64 = 0#u64 := by
                  apply UScalar.eq_of_val_eq; change (hwF.ram tblF.bv i0.val).toNat &&& 2048 = 0
                  simpa [BitVec.toNat_and] using congrArg BitVec.toNat hfor_e
                simp [h0u]
              · change ¬ (t2.refs _ % 2 ^ 32 > 1)
                rw [href2, hrefF, hfr_eq]
                have := Nat.mod_le (ctx.hw.refs ((ctx.hw.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12)) (2 ^ 32)
                omega
              · unfold arch_x86_core.paging.Entry64.with_hw_writable
                have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by unfold arch_x86_core.paging.flags.READ_WRITE; rfl
                rw [hfl, result_bind_ok]; simp only [lift, result_bind_ok]; rfl
            have hflag_eval : ∀ (fl : Result Std.U64) (v : Std.U64), fl = ok v →
                ∀ (f : Std.U64 → Result ((Option Std.U64) × arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))),
                  (do let m ← fl; f m) = f v := fun fl v hfl f => by
              rw [hfl]; exact result_bind_ok v f
            rw [hflag_eval _ _ hfu]
            by_cases hu : e0 &&& 4#u64 = 0#u64
            · simp only [hu, ↓reduceIte]; exact hwr_deny
            · simp only [hu, ↓reduceIte]
              cases wr
              · simp only [Bool.false_eq_true, ↓reduceIte]
                cases ex
                · simp only [Bool.false_eq_true, ↓reduceIte, result_bind_ok2]; exact hwr_finish e0 hfr_e0 he0_or
                · simp only [↓reduceIte]; rw [hflag_eval _ _ hfnx]
                  by_cases hnx : (e0 &&& 0x8000_0000_0000_0000#u64 != 0#u64) = true
                  · simp only [hnx, ↓reduceIte]; exact hwr_deny
                  · simp only [hnx, Bool.false_eq_true, ↓reduceIte, result_bind_ok2]; exact hwr_finish e0 hfr_e0 he0_or
              · simp only [↓reduceIte]; rw [hflag_eval _ _ hfsr]
                by_cases hsr : (e0 &&& 0x200#u64 != 0#u64) = true
                · simp only [hsr, ↓reduceIte]; exact hwr_deny
                · simp only [hsr, Bool.false_eq_true, ↓reduceIte]
                  obtain ⟨hpn_e, his_for, hnotgt, hwhw⟩ := hwr_facts rfl
                  have href_eval : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).arch_ring0FrameRefsInst.references
                      t2 ⟨(hwF.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12⟩ =
                      ok ⟨BitVec.ofNat 32 (t2.refs ((hwF.ram tblF.bv i0.val &&& 0x000F_FFFF_FFFF_F000#64) >>> 12))⟩ := rfl
                  rcases hhw_tot with ⟨b2, hb2⟩
                  cases ex
                  · simp only [Bool.false_eq_true, ↓reduceIte]
                    rw [hb2, result_bind_ok]
                    cases b2
                    · simp only [Bool.false_eq_true, ↓reduceIte]
                      rw [hpn_e, result_bind_ok, his_for, result_bind_ok]
                      simp only [Bool.false_eq_true, ↓reduceIte]
                      rw [href_eval, result_bind_ok]; simp only [hnotgt, ↓reduceIte]
                      rw [result_bind_ok2, hwhw, result_bind_ok, result_bind_ok2]
                      exact hwr_finish ⟨e0.bv ||| 0x2#64⟩ hfr_e0_rw he0_or2
                    · simp only [↓reduceIte, result_bind_ok2]; exact hwr_finish e0 hfr_e0 he0_or
                  · simp only [↓reduceIte]; rw [hflag_eval _ _ hfnx]
                    by_cases hnx : (e0 &&& 0x8000_0000_0000_0000#u64 != 0#u64) = true
                    · simp only [hnx, ↓reduceIte]; exact hwr_deny
                    · simp only [hnx, Bool.false_eq_true, ↓reduceIte]
                      rw [hb2, result_bind_ok]
                      cases b2
                      · simp only [Bool.false_eq_true, ↓reduceIte]
                        rw [hpn_e, result_bind_ok, his_for, result_bind_ok]
                        simp only [Bool.false_eq_true, ↓reduceIte]
                        rw [href_eval, result_bind_ok]; simp only [hnotgt, ↓reduceIte]
                        rw [result_bind_ok2, hwhw, result_bind_ok, result_bind_ok2]
                        exact hwr_finish ⟨e0.bv ||| 0x2#64⟩ hfr_e0_rw he0_or2
                      · simp only [↓reduceIte, result_bind_ok2]; exact hwr_finish e0 hfr_e0 he0_or
  · simp only [hin, decide_false, Bool.false_eq_true, ↓reduceIte]
    exact ⟨none, ctx, rfl, hinv, htlb_c, rfl, rfl, ⟨rfl, rfl, rfl, rfl, fun _ _ _ => Or.inl rfl⟩, fun _ h => by cases h⟩

/-- **Theorem (`page_fault.resolve_high_pf_core` Full Post-State Refinement)**: -/
theorem resolve_high_pf_core_refines
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (addr : Std.U64) (wr ex : Bool)
    (hinv : GenericInv ctx.hw)
    (htlb_c : HighTlbClean ctx.hw)
    (htables_disj : ∀ (f : BitVec 64) (i : Nat),
      let e := ctx.hw.ram f i
      e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
      HighTableFrameDisjoint ctx.hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
      ctx.hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1)
    (htables_present : ∀ (f : BitVec 64) (i : Nat),
      ctx.hw.ram f i ≠ 0#64 → (ctx.hw.ram f i &&& 0x1#64) ≠ 0#64)
    (hno_foreign_wr : wr = true → ∀ (f : BitVec 64) (i : Nat),
      (ctx.hw.ram f i &&& 0x800#64) = 0#64) :
    ∃ opt ctx',
      arch_x86_core.page_fault.resolve_high_pf_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx') ∧
      GenericInv ctx'.hw ∧
      HighTlbClean ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw ∧
      ctx'.state = ctx.state ∧
      (∀ p, opt = some p →
        1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
        p.bv = highWalkPage ctx.hw addr.bv) := by
  rcases resolve_high_pf_core_refines_aux ctx addr wr ex hinv htlb_c htables_disj htables_present hno_foreign_wr
    with ⟨opt, ctx', hrun, hinv', htlb', habs', hst', _, hwalk⟩
  exact ⟨opt, ctx', hrun, hinv', htlb', habs', hst', hwalk⟩

/-- **Theorem (`page_fault.resolve_high_pf_core` Full 64-Bit `ArchAbiSpec` Refinement)**:
    Strengthens `resolve_high_pf_core_refines` to prove exact `ArchAbiSpec` stutter refinement
    on `absFullHw64` across BOTH low 3 GiB AND high 64-bit user space (`512 GiB .. 128 TiB`)! -/
theorem resolve_high_pf_core_refines_full
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (addr : Std.U64) (wr ex : Bool)
    (hinv : GenericInv ctx.hw)
    (htlb_c : HighTlbClean ctx.hw)
    (htables_disj : ∀ (f : BitVec 64) (i : Nat),
      let e := ctx.hw.ram f i
      e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
      HighTableFrameDisjoint ctx.hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
      ctx.hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1)
    (htables_present : ∀ (f : BitVec 64) (i : Nat),
      ctx.hw.ram f i ≠ 0#64 → (ctx.hw.ram f i &&& 0x1#64) ≠ 0#64)
    (hno_foreign_wr : wr = true → ∀ (f : BitVec 64) (i : Nat),
      (ctx.hw.ram f i &&& 0x800#64) = 0#64)
    (hdata_ne_tables : ∀ (va : BitVec 64),
      let i3 := (va >>> 39).toNat
      va.toNat % 4096 = 0 → 1 ≤ i3 → i3 < 256 →
      let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
      let e3 := ctx.hw.ram pml4 i3
      present64 e3 = true →
      let e2 := ctx.hw.ram (frame64 e3) ((va >>> 30) &&& 511#64).toNat
      present64 e2 = true →
      let e1 := ctx.hw.ram (frame64 e2) ((va >>> 21) &&& 511#64).toNat
      present64 e1 = true →
      let e0 := ctx.hw.ram (frame64 e1) ((va >>> 12) &&& 511#64).toNat
      frame64 e0 ∉ highWalkTables ctx.hw addr.bv ∧ frame64 e0 ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6)) :
    ∃ opt ctx',
      arch_x86_core.page_fault.resolve_high_pf_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx') ∧
      GenericInv ctx'.hw ∧
      HighTlbClean ctx'.hw ∧
      absFullHw64 ctx'.hw = absFullHw64 ctx.hw ∧
      ctx'.state = ctx.state ∧
      (∀ p, opt = some p →
        1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
        p.bv = highWalkPage ctx.hw addr.bv) := by
  rcases resolve_high_pf_core_refines_aux ctx addr wr ex hinv htlb_c htables_disj htables_present hno_foreign_wr
    with ⟨opt, ctx', hrun, hinv', htlb', habs', hst', hpost', hwalk⟩
  exact ⟨opt, ctx', hrun, hinv', htlb',
    absFullHw64_of_highPfRamPost ctx.hw ctx'.hw addr.bv htlb_c habs' hpost' htables_disj htables_present hdata_ne_tables,
    hst', hwalk⟩

/-- **Theorem (`paging.high_clean_core` Full 64-Bit `ArchAbiSpec` Refinement)**:
    `paging.high_clean_core` zeroes all 255 high user PML4 slots (`PML4[1..255]`),
    clearing every high 64-bit user page in `absFullHw64` (`512 GiB .. 128 TiB`) to `.absent`
    while preserving low 3 GiB user pages, `sharedRam`, `sharedResources`, `zeroData`,
    and flushing the TLB! -/
theorem high_clean_core_refines_full
    (HI : arch_x86_core.hardware.Hardware (GenericHw arch_x86_core.paging.Entry64) arch_x86_core.paging.Entry64 Unit Unit)
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (hread_pml4 : ∀ (hw : GenericHw arch_x86_core.paging.Entry64) (i : Std.Usize), i.val < 256 →
      arch_x86_core.live_paging.pml4_entry HI hw i = ok ⟨hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i.val⟩)
    (hset_pml4 : ∀ (hw : GenericHw arch_x86_core.paging.Entry64) (i : Std.Usize) (v : Std.U64), i.val < 256 →
      arch_x86_core.live_paging.set_pml4_entry HI hw i v =
        ok { hw with ram := fun f j => if f = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ∧ j = i.val then v.bv else hw.ram f j })
    (hrel_pml4 : ∀ (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)) (e : Std.U64),
      HighTableFrameDisjointAt c.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5) →
      ∃ c', arch_x86_core.paging.high_release_core HI c e 3#u32 = ok c' ∧
            c'.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) = c.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) ∧
            c'.hw.rootFrame = c.hw.rootFrame ∧
            c'.hw.ram c.hw.rootFrame = c.hw.ram c.hw.rootFrame ∧
            absGenericHw c'.hw = absGenericHw c.hw ∧
            HighTableFrameDisjointAt c'.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5))
    (hcr3_x86 : HI.X86Inst = GenericHw.x86Inst arch_x86_core.paging.Entry64)
    (hpml4_disj : HighTableFrameDisjointAt ctx.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5))
    (hcr3_ne_pml4 : ∀ (hw : GenericHw arch_x86_core.paging.Entry64),
      HighTableFrameDisjointAt hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5) →
      hw.eferLma = false → hw.cr3Frame ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) :
    ∃ ctx_final,
      arch_x86_core.paging.high_clean_core HI ctx = ok ctx_final ∧
      (∀ va : BitVec 64, 786432 ≤ va.toNat / 4096 →
        (absFullHw64 ctx_final.hw).spaces () va = .absent) ∧
      (∀ va : BitVec 64, va.toNat / 4096 < 786432 →
        (absFullHw64 ctx_final.hw).spaces () va = (absFullHw64 ctx.hw).spaces () va) ∧
      (absFullHw64 ctx_final.hw).sharedRam = (absFullHw64 ctx.hw).sharedRam ∧
      (absFullHw64 ctx_final.hw).sharedResources = (absFullHw64 ctx.hw).sharedResources ∧
      (absFullHw64 ctx_final.hw).zeroData = (absFullHw64 ctx.hw).zeroData ∧
      (∀ a, ctx_final.hw.tlb a = none) := by
  let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
  have hloop : ∀ (n : Nat) (s : Std.Usize) (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
      1 ≤ s.val → s.val ≤ 256 → n = 256 - s.val →
      c.hw.rootFrame = ctx.hw.rootFrame →
      c.hw.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
      absGenericHw c.hw = absGenericHw ctx.hw →
      HighTableFrameDisjointAt c.hw pml4 (some 5) →
      ∃ c', arch_x86_core.paging.high_clean_core_loop HI { start := s, «end» := 256#usize } c = ok c' ∧
            (∀ j, s.val ≤ j → j < 256 → c'.hw.ram pml4 j = 0#64) ∧
            (∀ j, j < s.val ∨ 256 ≤ j → c'.hw.ram pml4 j = c.hw.ram pml4 j) ∧
            c'.hw.rootFrame = ctx.hw.rootFrame ∧
            c'.hw.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
            absGenericHw c'.hw = absGenericHw ctx.hw := by
    intro n
    induction n with
    | zero =>
      intro s c hs1 hs2 hn hrf hrk habs _
      refine ⟨c, ?_, fun j hj1 hj2 => by omega, fun _ _ => rfl, hrf, hrk, habs⟩
      rw [arch_x86_core.paging.high_clean_core_loop]
      have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := s, «end» := 256#usize } = ok (none, { start := s, «end» := 256#usize }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
        simp [show ¬ (s.val < 256) by omega]
      simp [hnext]
    | succ m ih =>
      intro s c hs1 hs2 hn hrf hrk habs hdisj_c
      let s1 : Std.Usize := UScalar.ofNat (s.val + 1) (by scalar_tac)
      have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := s, «end» := 256#usize } = ok (some s, { start := s1, «end» := 256#usize }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
               core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
        have hlt : s.val < 256 := by omega
        have hmax : s.val < UScalar.max UScalarTy.Usize := by scalar_tac
        simp [hlt, hmax]; rfl
      let hw1 : GenericHw arch_x86_core.paging.Entry64 :=
        { c.hw with ram := fun f j => if f = pml4 ∧ j = s.val then 0#64 else c.hw.ram f j }
      have hrf_hw1 : hw1.rootFrame = c.hw.rootFrame := by
        apply GenericHw.rootFrame_update_ram c.hw _
        intro _
        by_cases hl : c.hw.eferLma = true
        · simp only [hl, ↓reduceIte]; exact if_neg (fun h => by omega)
        · have hlf : c.hw.eferLma = false := by cases h : c.hw.eferLma <;> simp_all
          simp only [hlf, Bool.false_eq_true, ↓reduceIte]
          exact if_neg (fun h => hcr3_ne_pml4 c.hw hdisj_c hlf h.1)
      have habs1 : absGenericHw hw1 = absGenericHw c.hw :=
        absGenericHw_update_disjoint_frame c.hw pml4 s.val 0#64 none (some 5)
          (fun k hk => by simp; omega) hdisj_c hrf_hw1
      have hrk1 : hw1.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        funext j; dsimp only [hw1]
        have hne : ctx.hw.rootFrame ≠ pml4 := by rw [← hrf]; exact hdisj_c.1.symm
        simp [hne, hrk]
      have hdisj_hw1 : HighTableFrameDisjointAt hw1 pml4 (some 5) := by
        obtain ⟨d1, d2, d3, d4, d5, d6⟩ := hdisj_c
        have hne : ∀ f, f ≠ pml4 → ∀ i, hw1.ram f i = c.hw.ram f i := fun f hf i => by dsimp only [hw1]; simp [hf]
        have hup : ∀ j < 786432, userPde hw1 j = userPde c.hw j := fun j hj => by
          unfold userPde; have hpae : EntryModel.isPae (E := arch_x86_core.paging.Entry64) = true := rfl
          simp only [hpae, ↓reduceIte, hrf_hw1, hne c.hw.rootFrame d1.symm]
          by_cases hpj : present64 (c.hw.ram c.hw.rootFrame (j / 262144)) = true
          · simp only [hpj, ↓reduceIte]; exact hne _ (d5 (j / 262144) (by omega) (by simp; omega)).symm _
          · simp only [hpj, Bool.false_eq_true, ↓reduceIte]
        have hlf : ∀ j < 786432, leafPtFrame hw1 j = leafPtFrame c.hw j := fun j hj => by
          unfold leafPtFrame; rw [hup j hj]
        refine ⟨by rw [hrf_hw1]; exact d1, d2, d3, d4,
          fun k hk hne5 => by rw [hrf_hw1, hne _ d1.symm]; exact d5 k hk hne5,
          fun j hj hpj => by
            rw [hup j hj] at hpj; rw [hlf j hj, hne _ (d6 j hj hpj).1.symm]; exact d6 j hj hpj⟩
      rcases hrel_pml4 { c with hw := hw1 } ⟨c.hw.ram pml4 s.val⟩ hdisj_hw1
        with ⟨c1, hrel1, hram1, hrf1, hrk_c1, habs_c1, hdisj1⟩
      have hrf1' : c1.hw.rootFrame = ctx.hw.rootFrame := hrf1.trans (hrf_hw1.trans hrf)
      have hrk1' : c1.hw.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        have : hw1.rootFrame = ctx.hw.rootFrame := hrf_hw1.trans hrf
        rw [← this, hrk_c1, this]; exact hrk1
      have hs1_val : s1.val = s.val + 1 := by simp [s1]
      rcases ih s1 c1 (by omega) (by omega) (by omega)
          hrf1' hrk1' (habs_c1.trans (habs1.trans habs)) hdisj1
        with ⟨c_end, hloop_end, hzero_end, hpres_end, hrf_end, hrk_end, habs_end⟩
      refine ⟨c_end, ?_, ?_, ?_, hrf_end, hrk_end, habs_end⟩
      · rw [arch_x86_core.paging.high_clean_core_loop]
        have hset1 : arch_x86_core.live_paging.set_pml4_entry HI c.hw s 0#u64 = ok hw1 :=
          hset_pml4 c.hw s 0#u64 (by omega)
        have hbind2 : ∀ {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ),
            (do let (x, y) ← ok (a, b); f x y) = f a b := fun _ _ _ => by rw [Std.bind_ok]; rfl
        rw [hnext, hbind2]; dsimp only
        rw [hread_pml4 c.hw s (by omega), Std.bind_ok, hset1, Std.bind_ok]
        have hrel1' : arch_x86_core.paging.high_release_core HI { hw := hw1, state := c.state }
            ⟨c.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) s.val⟩ 3#u32 = ok c1 := hrel1
        rw [hrel1', Std.bind_ok, hloop_end]
      · intro j hj1 hj2
        by_cases heq : j = s.val
        · subst heq
          rw [hpres_end s.val (Or.inl (by omega)), congrFun hram1 s.val]
          dsimp only [hw1, pml4]; simp
        · exact hzero_end j (by omega) hj2
      · intro j hj
        rw [hpres_end j (by rcases hj with h | h <;> [exact Or.inl (by omega); exact Or.inr h]),
            congrFun hram1 j]
        dsimp only [hw1, pml4]
        have hne : j ≠ s.val := by rcases hj with h | h <;> omega
        simp [hne]
  rcases hloop 255 1#usize ctx (by scalar_tac) (by scalar_tac) (by scalar_tac) rfl rfl rfl hpml4_disj
    with ⟨ctx1, hloop_eq, hzero1, _, hrf1, hrk1, habs1⟩
  let hw_fin : GenericHw arch_x86_core.paging.Entry64 := { ctx1.hw with tlb := fun _ => none }
  have habs_fin : absGenericHw hw_fin = absGenericHw ctx.hw := habs1
  refine ⟨{ ctx1 with hw := hw_fin }, ?_, ?_, ?_, ?_, ?_, ?_, fun _ => rfl⟩
  · unfold arch_x86_core.paging.high_clean_core arch_x86_core.live_paging.reload_cr3
    rw [hloop_eq, bind_ok, hcr3_x86]; simp [GenericHw.x86Inst]; rfl
  · intro va hva
    unfold absFullHw64; dsimp only
    rw [if_neg (by omega)]
    unfold absHighUserPage
    by_cases hhi : va.toNat % 4096 = 0 ∧ 1 ≤ (va >>> 39).toNat ∧ (va >>> 39).toNat < 256
    · simp only [hhi, and_self, ↓reduceIte]
      have hpml4_fin : frame64 (hw_fin.ram hw_fin.rootFrame 5) = pml4 := by
        have hrf_f : hw_fin.rootFrame = ctx1.hw.rootFrame := rfl
        rw [hrf_f, hrf1]; exact congrArg frame64 (congrFun hrk1 5)
      rw [hpml4_fin, show hw_fin.ram pml4 (va >>> 39).toNat = 0#64 from hzero1 _ hhi.2.1 hhi.2.2]
      simp [present64]
    · simp only [hhi, ↓reduceIte]
  · intro va hva
    unfold absFullHw64; dsimp only
    rw [if_pos hva, if_pos hva]
    exact congrFun (congrArg (fun s => s.spaces ()) habs_fin) va
  · unfold absFullHw64; dsimp only; exact congrArg ArchAbiSpec.State.sharedRam habs_fin
  · unfold absFullHw64; dsimp only; exact congrArg ArchAbiSpec.State.sharedResources habs_fin
  · unfold absFullHw64; dsimp only; exact congrArg ArchAbiSpec.State.zeroData habs_fin

/-- Corollary preserving the legacy signature (`GenericInv` preservation). -/
theorem resolve_high_pf_core_preserves_inv
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (addr : Std.U64) (wr ex : Bool)
    (hinv : GenericInv ctx.hw)
    (htlb_c : HighTlbClean ctx.hw)
    (htables_disj : ∀ (f : BitVec 64) (i : Nat),
      let e := ctx.hw.ram f i
      e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
      HighTableFrameDisjoint ctx.hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
      ctx.hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1)
    (htables_present : ∀ (f : BitVec 64) (i : Nat),
      ctx.hw.ram f i ≠ 0#64 → (ctx.hw.ram f i &&& 0x1#64) ≠ 0#64)
    (hno_foreign_wr : wr = true → ∀ (f : BitVec 64) (i : Nat),
      (ctx.hw.ram f i &&& 0x800#64) = 0#64) :
    ∃ opt ctx',
      arch_x86_core.page_fault.resolve_high_pf_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx') ∧
      GenericInv ctx'.hw := by
  rcases resolve_high_pf_core_refines ctx addr wr ex hinv htlb_c htables_disj htables_present hno_foreign_wr
    with ⟨opt, ctx', hrun, hinv', _⟩
  exact ⟨opt, ctx', hrun, hinv'⟩

end HighPfRefinement
