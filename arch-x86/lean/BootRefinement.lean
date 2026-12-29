/-
  BootRefinement.lean
  ===================
  Discharges `TopLevel.todo_boot_establishes_inv` (the final remaining `todo_*` axiom!):
  Proves the complete boot sequence from `BootEntryPrecondition` (`CR0.PE = 1, CR0.PG = 0`):
    - **Legacy (`Entry32`)**:
      `enable_legacy` → `finish_setup_legacy` → `setup_descriptor_tables`
      establishes `CR0.PG = 1 ∧ GenericInv ∧ GdtSafe`.
    - **PAE (`Entry64`)**:
      `enable_pae` → `finish_setup_pae` → `setup_descriptor_tables`
      establishes `CR0.PG = 1 ∧ GenericInv ∧ GdtSafe`.

  Zero `sorry`, zero custom axioms.
-/
import ArchX86Core
import GenericPaging
import ForkCleanRefinement
import Ring3Isolation

open Aeneas Aeneas.Std
open Aeneas.Std.Result
open GenericPaging
open ForkCleanRefinement
open X86.PageWalk X86.Ring3Isolation

namespace BootRefinement

-- ============================================================================
-- 0. Monadic Bind, `WP.spec`, & Arithmetic Helpers
-- ============================================================================

private lemma result_bind_ok {α β : Type} (a : α) (f : α → Result β) :
    (do let x ← ok a; f x) = f a := by rw [Std.bind_ok]

private lemma result_bind_ok2 {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ) :
    (do let (x, y) ← ok (a, b); f x y) = f a b := by rw [Std.bind_ok]; rfl

private lemma spec_to_ok {α : Type} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ x, m = ok x ∧ p x := by
  cases m with
  | ret x => exact ⟨x, rfl, (WP.spec_ok x).mp h⟩
  | vis e k =>
    cases e with
    | fail err =>
      have hk : vis (RustEffect.Input.fail err) k = fail err := by
        unfold fail
        congr 1; funext x; exact PEmpty.elim x
      rw [hk] at h
      exact False.elim ((WP.spec_fail err).mp h)
  | div => exact False.elim ((WP.spec_div).mp h)

private lemma isize_0_ne_2 : (0#isize = 2#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_1_ne_2 : (1#isize = 2#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_1_ne_0 : (1#isize = 0#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma u64_add_ok (a b : Std.U64) (h : a.val + b.val ≤ UScalar.max .U64) :
    ∃ c : Std.U64, (a + b : Result Std.U64) = ok c ∧ c.val = a.val + b.val :=
  spec_to_ok (UScalar.add_spec h)

private lemma usize_add_ok (a b : Std.Usize) (h : a.val + b.val ≤ UScalar.max .Usize) :
    ∃ c : Std.Usize, (a + b : Result Std.Usize) = ok c ∧ c.val = a.val + b.val :=
  spec_to_ok (UScalar.add_spec h)

private lemma usize_sub_ok (a b : Std.Usize) (h : b.val ≤ a.val) :
    ∃ c : Std.Usize, (a - b : Result Std.Usize) = ok c ∧ c.val = a.val - b.val := by
  rcases spec_to_ok (UScalar.sub_spec (x := a) (y := b) h) with ⟨c, hc, hval, _⟩
  exact ⟨c, hc, hval⟩

private lemma u32_sub_ok (a b : Std.U32) (h : b.val ≤ a.val) :
    ∃ c : Std.U32, (a - b : Result Std.U32) = ok c ∧ c.val = a.val - b.val := by
  rcases spec_to_ok (UScalar.sub_spec (x := a) (y := b) h) with ⟨c, hc, hval, _⟩
  exact ⟨c, hc, hval⟩

private lemma range_next_done (s e : Std.Usize) (h : e.val ≤ s.val) :
    core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := s, «end» := e } =
      ok (none, { start := s, «end» := e }) := by
  have hspec := core.iter.range.IteratorRange.next_UScalar_none_spec
    (ty := .Usize) (cloneInst := core.clone.CloneUsize)
    (partialOrdInst := core.cmp.PartialOrdUsize)
    (fun a b => by simp; rfl)
    { start := s, «end» := e } h
  rcases spec_to_ok hspec with ⟨⟨opt, r'⟩, hres, h1, h2⟩
  subst h1; subst h2; exact hres

private lemma range_next_step (s e : Std.Usize) (h : s.val < e.val) :
    ∃ s1 : Std.Usize,
      core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := s, «end» := e } =
        ok (some s, { start := s1, «end» := e }) ∧
      s1.val = s.val + 1 := by
  have hspec := core.iter.range.IteratorRange.next_UScalar_some_spec
    (ty := .Usize) (cloneInst := core.clone.CloneUsize)
    (partialOrdInst := core.cmp.PartialOrdUsize)
    (fun _ => rfl)
    (fun a b => by simp; rfl)
    { start := s, «end» := e } h
  rcases spec_to_ok hspec with ⟨⟨opt, r'⟩, hres, h1, h2, h3⟩
  cases r' with | mk rs re =>
  dsimp only at h2 h3; subst h1; subst h3
  exact ⟨rs, hres, h2⟩

private lemma array_update_ok {α : Type} {n : Std.Usize} (a : Array α n) (i : Std.Usize) (v : α)
    (hi : i.val < n.val) :
    ∃ a', Array.update a i v = ok a' := by
  have hlt : i.val < a.val.length := by rw [Array.length_eq]; exact hi
  rcases spec_to_ok (Array.update_spec a i v hlt) with ⟨a', ha', _⟩
  exact ⟨a', ha'⟩

-- ============================================================================
-- 1. `boot_paging.enable_legacy` Loop Termination & Success
-- ============================================================================

private lemma entry32_new_ok (page : Std.U64) (w u : Bool) :
    ∃ e : arch_x86_core.paging.Entry32,
      arch_x86_core.paging.Entry.new.default
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry page w u = ok e := by
  unfold arch_x86_core.paging.Entry.new.default
         arch_x86_core.paging.flags.PRESENT
         arch_x86_core.paging.flags.READ_WRITE
         arch_x86_core.paging.flags.USER
         arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
         arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
  have hsh : (page <<< 12#i32 : Result Std.U64) = ok ⟨page.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh2 : (1#u64 <<< 2#i32 : Result Std.U64) = ok 4#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  cases w <;> cases u <;> simp [hsh, hsh0, hsh1, hsh2, lift]

private lemma low_entry32_ok (j : Std.Usize) :
    ∃ e : arch_x86_core.paging.Entry32,
      arch_x86_core.boot_paging.low_entry
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry j = ok e := by
  unfold arch_x86_core.boot_paging.low_entry
  have hsh : (UScalar.cast .U64 j <<< 12#i32 : Result Std.U64) = ok ⟨(UScalar.cast .U64 j).bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hcd : arch_x86_core.paging.flags.CACHE_DISABLE = ok 16#u64 := by
    unfold arch_x86_core.paging.flags.CACHE_DISABLE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [lift, Std.bind_ok, hsh, hsh0, hsh1, hcd, ↓reduceIte, Bool.false_eq_true,
             arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw,
             arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw]
  split_ifs <;> exact ⟨_, rfl⟩

private lemma enable_legacy_loop0_ok :
    ∀ (k : Nat) (s e : Std.Usize) (scratch : Array arch_x86_core.paging.Entry32 1024#usize),
      e.val - s.val = k → e.val ≤ 1024 →
      ∃ scratch',
        arch_x86_core.boot_paging.enable_legacy_loop0 { start := s, «end» := e } scratch =
          ok scratch'
  | 0, s, e, scratch, hk, _ => by
    rw [arch_x86_core.boot_paging.enable_legacy_loop0]
    rw [range_next_done s e (by omega), result_bind_ok2]
    exact ⟨scratch, rfl⟩
  | k + 1, s, e, scratch, hk, he => by
    rw [arch_x86_core.boot_paging.enable_legacy_loop0]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]
    simp only [lift, Std.bind_ok]
    rcases entry32_new_ok (UScalar.cast .U64 s) true false with ⟨ent, hent⟩
    rw [hent, result_bind_ok]
    rcases array_update_ok scratch s ent (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact enable_legacy_loop0_ok k s1 e a (by omega) he

private lemma enable_legacy_loop1_ok :
    ∀ (k : Nat) (s e : Std.Usize) (pt : Array arch_x86_core.paging.Entry32 1024#usize),
      e.val - s.val = k → e.val ≤ 256 →
      ∃ pt',
        arch_x86_core.boot_paging.enable_legacy_loop1 { start := s, «end» := e } pt =
          ok pt'
  | 0, s, e, pt, hk, _ => by
    rw [arch_x86_core.boot_paging.enable_legacy_loop1]
    rw [range_next_done s e (by omega), result_bind_ok2]
    exact ⟨pt, rfl⟩
  | k + 1, s, e, pt, hk, he => by
    rw [arch_x86_core.boot_paging.enable_legacy_loop1]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]
    dsimp only
    rcases low_entry32_ok s with ⟨ent, hent⟩
    rw [hent, result_bind_ok]
    rcases usize_add_ok 512#usize s (by scalar_tac) with ⟨idx, hidx, hidx_v⟩
    rw [hidx, result_bind_ok]
    rcases array_update_ok pt idx ent (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact enable_legacy_loop1_ok k s1 e a (by omega) he

private lemma enable_legacy_loop2_ok :
    ∀ (m : Nat) (s e : Std.Usize)
      (pt1 pt2 : Array arch_x86_core.paging.Entry32 1024#usize) (kpage : Std.U64),
      e.val - s.val = m → e.val ≤ 1280 → kpage.val + 1280 ≤ UScalar.max .U64 →
      ∃ pt1' pt2',
        arch_x86_core.boot_paging.enable_legacy_loop2 { start := s, «end» := e } pt1 pt2 kpage =
          ok (pt1', pt2')
  | 0, s, e, pt1, pt2, kpage, hm, _, _ => by
    rw [arch_x86_core.boot_paging.enable_legacy_loop2]
    rw [range_next_done s e (by omega), result_bind_ok2]
    exact ⟨pt1, pt2, rfl⟩
  | m + 1, s, e, pt1, pt2, kpage, hm, he, hkp => by
    rw [arch_x86_core.boot_paging.enable_legacy_loop2]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]
    simp only [lift, Std.bind_ok]
    have hcast_lt : (UScalar.cast .U64 s).val < 1280 := by scalar_tac
    rcases u64_add_ok kpage (UScalar.cast .U64 s) (by omega) with ⟨pg, hpg, _⟩
    rw [hpg, result_bind_ok]
    rcases entry32_new_ok pg true false with ⟨ent, hent⟩
    rw [hent, result_bind_ok]
    by_cases hlt : s < 256#usize
    · simp only [hlt, ↓reduceIte]
      rcases usize_add_ok 768#usize s (by scalar_tac) with ⟨idx, hidx, hidx_v⟩
      rw [hidx, result_bind_ok]
      rcases array_update_ok pt1 idx ent (by scalar_tac) with ⟨a, ha⟩
      rw [ha, result_bind_ok]
      exact enable_legacy_loop2_ok m s1 e a pt2 kpage (by omega) he hkp
    · simp only [hlt, ↓reduceIte]
      rcases usize_sub_ok s 256#usize (by scalar_tac) with ⟨idx, hidx, hidx_v⟩
      rw [hidx, result_bind_ok]
      rcases array_update_ok pt2 idx ent (by scalar_tac) with ⟨a, ha⟩
      rw [ha, result_bind_ok]
      exact enable_legacy_loop2_ok m s1 e pt1 a kpage (by omega) he hkp

-- ============================================================================
-- 2. `GenericInv` Preservation Under Clearing Root Slot 0 & TLB/CR0/CR4 Updates
-- ============================================================================

private lemma genericInv_flush_tlb {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw) :
    GenericInv (E := E) { hw with tlb := fun _ => none } := {
  walk_leaf_slot := hinv.walk_leaf_slot
  ram_hi_zero := hinv.ram_hi_zero
  pt_not_root := hinv.pt_not_root
  pt_not_pd := hinv.pt_not_pd
  pt_not_zero := hinv.pt_not_zero
  pt_not_shared := hinv.pt_not_shared
  pt_not_data := hinv.pt_not_data
  pt_unique := hinv.pt_unique
  refs_lt_max := hinv.refs_lt_max
  root_not_zero := hinv.root_not_zero
  root_ne_null := hinv.root_ne_null
  pt_ne_null := hinv.pt_ne_null
  root_not_shared := hinv.root_not_shared
  root_not_data := hinv.root_not_data
  legacy_root_self := hinv.legacy_root_self
  pae_root_self := hinv.pae_root_self
  pae_pd_not_root := hinv.pae_pd_not_root
  pae_phys_bits := hinv.pae_phys_bits
  cr4_pae_matches := hinv.cr4_pae_matches
  cr0_pg_on := hinv.cr0_pg_on
  tlb_coherent := fun _ _ _ _ h => by simp at h
  kernel_not_root := hinv.kernel_not_root
  kernel_not_pt := hinv.kernel_not_pt
  kernel_not_data := hinv.kernel_not_data
  pae_pml4_mapped := hinv.pae_pml4_mapped
  pae_pml4_disjoint := hinv.pae_pml4_disjoint
  pae_cr3_valid := hinv.pae_cr3_valid
}

private lemma genericInv_update_cr0_cr4 {E : Type} [EntryModel E] (hw : GenericHw E)
    (c0 c4 : Std.U32) (hinv : GenericInv hw)
    (hpg : (c0.bv &&& 0x8000_0000#32) = 0x8000_0000#32)
    (hpae : ((c4.bv &&& 0x20#32) != 0#32) = hw.paeEnabled) :
    GenericInv (E := E) { hw with cr0 := c0, cr4 := c4 } := by
  let hw' : GenericHw E := { hw with cr0 := c0, cr4 := c4 }
  have hcr4_eq : hw'.paeEnabled = hw.paeEnabled := hpae
  have hrf : hw'.rootFrame = hw.rootFrame := by
    unfold GenericHw.rootFrame; rw [hcr4_eq]; rfl
  have hup : ∀ j, userPde hw' j = userPde hw j := fun j => by unfold userPde; rw [hrf]
  have hlf : ∀ j, leafPtFrame hw' j = leafPtFrame hw j := fun j => by unfold leafPtFrame; rw [hup]
  exact {
    walk_leaf_slot := fun j acc hj hp hw_ hpd hacc => by
      rw [hup] at hp hw_; rw [hrf] at hpd ⊢; rw [hlf]
      exact hinv.walk_leaf_slot j acc hj hp hw_ hpd hacc
    ram_hi_zero := hinv.ram_hi_zero
    pt_not_root := fun j hj hp => by rw [hup] at hp; rw [hlf, hrf]; exact hinv.pt_not_root j hj hp
    pt_not_pd := fun j k hj hp hpe hk => by rw [hup] at hp; rw [hlf, hrf]; exact hinv.pt_not_pd j k hj hp hpe hk
    pt_not_zero := fun j hj hp => by rw [hup] at hp; rw [hlf]; exact hinv.pt_not_zero j hj hp
    pt_not_shared := fun j hj hp => by rw [hup] at hp; rw [hlf]; exact hinv.pt_not_shared j hj hp
    pt_not_data := fun i j hi hj hpi hpj => by rw [hup] at hpi hpj; rw [hlf, hlf]; exact hinv.pt_not_data i j hi hj hpi hpj
    pt_unique := fun i j hi hj hne hpi hpj => by rw [hup] at hpi hpj; rw [hlf, hlf]; exact hinv.pt_unique i j hi hj hne hpi hpj
    refs_lt_max := hinv.refs_lt_max
    root_not_zero := by rw [hrf]; exact hinv.root_not_zero
    root_ne_null := by rw [hrf]; exact hinv.root_ne_null
    pt_ne_null := fun j hj hp => by rw [hup] at hp; rw [hlf]; exact hinv.pt_ne_null j hj hp
    root_not_shared := by rw [hrf]; exact hinv.root_not_shared
    root_not_data := fun j hj hp => by rw [hup] at hp; rw [hlf, hrf]; exact hinv.root_not_data j hj hp
    legacy_root_self := fun hp => by rw [hrf]; exact hinv.legacy_root_self hp
    pae_root_self := fun hp => by rw [hrf]; exact hinv.pae_root_self hp
    pae_pd_not_root := fun hp k hk => by rw [hrf]; exact hinv.pae_pd_not_root hp k hk
    pae_phys_bits := fun hp => by rw [hrf]; exact hinv.pae_phys_bits hp
    cr4_pae_matches := hcr4_eq.trans hinv.cr4_pae_matches
    cr0_pg_on := hpg
    tlb_coherent := fun va acc f perms htlb => by
      have hhw : hw'.hwWalk va acc = hw.hwWalk va acc := by
        unfold GenericHw.hwWalk; rw [hcr4_eq, hrf]; rfl
      rw [hhw]; exact hinv.tlb_coherent va acc f perms htlb
    kernel_not_root := by rw [hrf]; exact hinv.kernel_not_root
    kernel_not_pt := fun j hj hp => by rw [hup] at hp; rw [hlf]; exact hinv.kernel_not_pt j hj hp
    kernel_not_data := fun j hj hp => by rw [hup] at hp; rw [hlf]; exact hinv.kernel_not_data j hj hp
    pae_pml4_mapped := fun hp => by rw [hrf]; exact hinv.pae_pml4_mapped hp
    pae_pml4_disjoint := fun hp => by
      have hd := hinv.pae_pml4_disjoint hp
      rw [hrf]
      refine ⟨hd.1, hd.2.1, hd.2.2.1, hd.2.2.2.1, hd.2.2.2.2.1, fun j hj hpj => ?_⟩
      rw [hup] at hpj; rw [hlf]; exact hd.2.2.2.2.2 j hj hpj
    pae_cr3_valid := fun hp => by rw [hrf]; exact hinv.pae_cr3_valid hp
  }

/-- Clearing user root slot 0 (`ram rootFrame 0 := 0#64`) and flushing the TLB ALWAYS preserves `GenericInv`! -/
lemma genericInv_clear_root0 {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw) :
    GenericInv (E := E)
      { hw with
          ram := fun f i => if f = hw.rootFrame ∧ i = 0 then 0#64 else hw.ram f i,
          tlb := fun _ => none } := by
  let ram' : BitVec 64 → Nat → BitVec 64 :=
    fun f i => if f = hw.rootFrame ∧ i = 0 then 0#64 else hw.ram f i
  let hw' : GenericHw E := { hw with ram := ram', tlb := fun _ => none }
  have hram_ne0 : ∀ i, i ≠ 0 → ram' hw.rootFrame i = hw.ram hw.rootFrame i := by
    intro i hi; simp [ram', hi]
  have hram_nef : ∀ f i, f ≠ hw.rootFrame → ram' f i = hw.ram f i := by
    intro f i hf; simp [ram', hf]
  have hrf : hw'.rootFrame = hw.rootFrame := by
    apply GenericHw.rootFrame_eq_of_cr3_ram hw hw' rfl rfl rfl
    intro hpae
    have hne : hw.cr3Frame ≠ hw.rootFrame := hinv.cr3Frame_ne_root (hinv.cr4_pae_matches.symm.trans hpae)
    split_ifs <;> exact hram_nef hw.cr3Frame _ hne
  have hupde : ∀ idx, idx < 786432 →
      EntryModel.isPresent (userPde hw' idx) = true →
      userPde hw' idx = userPde hw idx ∧
      (EntryModel.isPae (E := E) = true → idx / 262144 ≠ 0) ∧
      (EntryModel.isPae (E := E) = false → idx / 1024 ≠ 0) := by
    intro idx hidx hpr
    unfold userPde at hpr ⊢; rw [hrf] at hpr ⊢
    cases hp : EntryModel.isPae (E := E)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hpr ⊢
      have hne0 : idx / 1024 ≠ 0 := by
        intro h0; simp [hw', ram', h0, EntryModel.isPresent] at hpr
      exact ⟨by simp [hw', ram', hne0], fun h => (by cases h), fun _ => hne0⟩
    · simp only [hp, ↓reduceIte] at hpr ⊢
      have hne0 : idx / 262144 ≠ 0 := by
        intro h0; simp [hw', ram', h0, present64, EntryModel.isPresent] at hpr
      have hpdpte : ram' hw.rootFrame (idx / 262144) = hw.ram hw.rootFrame (idx / 262144) :=
        hram_ne0 _ hne0
      have hpd_nr : frame64 (hw.ram hw.rootFrame (idx / 262144)) ≠ hw.rootFrame :=
        hinv.pae_pd_not_root hp (idx / 262144) (by omega)
      refine ⟨?_, fun _ => hne0, fun h => (by cases h)⟩
      change (if present64 (ram' hw.rootFrame (idx / 262144)) then
                ram' (frame64 (ram' hw.rootFrame (idx / 262144))) ((idx / 512) % 512) else 0#64) = _
      rw [hpdpte, hram_nef _ _ hpd_nr]
  have hlpt : ∀ idx, idx < 786432 →
      EntryModel.isPresent (userPde hw' idx) = true →
      leafPtFrame hw' idx = leafPtFrame hw idx := by
    intro idx hidx hpr; unfold leafPtFrame; rw [(hupde idx hidx hpr).1]
  have hpr_old : ∀ idx, idx < 786432 →
      EntryModel.isPresent (userPde hw' idx) = true →
      EntryModel.isPresent (userPde hw idx) = true := by
    intro idx hidx hpr; rwa [← (hupde idx hidx hpr).1]
  exact {
    walk_leaf_slot := fun idx acc hidx hpr hw_w hpdpt hacc => by
      have ⟨hup, hne_p, hne_l⟩ := hupde idx hidx hpr
      have hpr0 := hpr_old idx hidx hpr
      have hw_w0 : (userPde hw idx &&& 0x2#64) ≠ 0#64 := hup ▸ hw_w
      have hpdpt0 : EntryModel.isPae (E := E) = true →
          present64 (hw.ram hw.rootFrame (idx / 262144)) = true ∧
          (hw.ram hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
        intro hp; have := hpdpt hp; rw [hrf] at this; rw [← hram_ne0 _ (hne_p hp)]; exact this
      have hold := hinv.walk_leaf_slot idx acc hidx hpr0 hw_w0 hpdpt0 hacc
      rw [hlpt idx hidx hpr, hrf, ← hold]
      unfold walkMode
      cases hp : EntryModel.isPae (E := E)
      · simp only [hp, Bool.false_eq_true, ↓reduceIte, EntryModel.entryBytes]
        rw [walkLegacy_eq, walkLegacy_eq]; unfold GenericHw.physMem
        have h1 : (3221225472 + idx * 4) < 2 ^ 32 := by omega
        have hva_hi : (BitVec.ofNat 32 (3221225472 + idx * 4) >>> 22).toNat = 768 := by
          simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt h1]; omega
        have hva_lo : ((BitVec.ofNat 32 (3221225472 + idx * 4) >>> 12) &&& 0x3FF#32).toNat = idx / 1024 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt h1,
              Nat.shiftRight_eq_div_pow, show (0x3FF#32).toNat = 2 ^ 10 - 1 from rfl,
              Nat.and_two_pow_sub_one_eq_mod]
          omega
        have hself : BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame :=
          (hinv.legacy_root_self hp).2.2
        simp only [hw', hva_hi, hva_lo, ram', show (768 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        by_cases hc1 : (!checkPerm32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) acc) = true
        · simp [hc1]
        · simp only [hc1, Bool.false_eq_true, ↓reduceIte, hself, hne_l hp, and_false]
      · simp only [hp, ↓reduceIte, EntryModel.entryBytes]
        unfold walkNormalRootMem GenericHw.physMem
        have h1 : (3221225472 + idx * 8) < 2 ^ 32 := by omega
        have hva_p : (BitVec.ofNat 32 (3221225472 + idx * 8) >>> 30).toNat = 3 := by
          simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt h1]; omega
        have hva_d : ((BitVec.ofNat 32 (3221225472 + idx * 8) >>> 21) &&& 0x1FF#32).toNat = idx / 262144 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt h1,
              Nat.shiftRight_eq_div_pow, show (0x1FF#32).toNat = 2 ^ 9 - 1 from rfl,
              Nat.and_two_pow_sub_one_eq_mod]
          omega
        have hva_t : ((BitVec.ofNat 32 (3221225472 + idx * 8) >>> 12) &&& 0x1FF#32).toNat = (idx / 512) % 512 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt h1,
              Nat.shiftRight_eq_div_pow, show (0x1FF#32).toNat = 2 ^ 9 - 1 from rfl,
              Nat.and_two_pow_sub_one_eq_mod]
          omega
        have hself : frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame := (hinv.pae_root_self hp).2.2
        have hpd_nr : frame64 (hw.ram hw.rootFrame (idx / 262144)) ≠ hw.rootFrame :=
          hinv.pae_pd_not_root hp (idx / 262144) (by omega)
        simp only [hw', hva_p, hva_d, hva_t, ram', show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        by_cases hc1 : (!checkPerm64 (hw.ram hw.rootFrame 3) acc) = true
        · simp [hc1]
        · simp only [hc1, Bool.false_eq_true, ↓reduceIte, hself, hne_p hp, and_false]
          by_cases hc2 : (!checkPerm64 (hw.ram hw.rootFrame (idx / 262144)) acc) = true
          · simp [hc2]
          · simp only [hc2, Bool.false_eq_true, ↓reduceIte, hpd_nr, false_and]
    ram_hi_zero := fun hp f i => by
      dsimp only [hw', ram']
      split_ifs
      · bv_decide
      · exact hinv.ram_hi_zero hp f i
    pt_not_root := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr, hrf]; exact hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
    pt_not_pd := fun idx k hidx hpr hp hk => by
      rw [hlpt idx hidx hpr, hrf]
      by_cases hk0 : k = 0
      · subst hk0
        change leafPtFrame hw idx ≠ frame64 (ram' hw.rootFrame 0)
        have h0 : frame64 (ram' hw.rootFrame 0) = 0#64 := by simp [ram', frame64]
        rw [h0]
        exact hinv.pt_ne_null idx hidx (hpr_old idx hidx hpr)
      · change leafPtFrame hw idx ≠ frame64 (ram' hw.rootFrame k)
        rw [hram_ne0 k hk0]
        exact hinv.pt_not_pd idx k hidx (hpr_old idx hidx hpr) hp hk
    pt_not_zero := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]; exact hinv.pt_not_zero idx hidx (hpr_old idx hidx hpr)
    pt_not_shared := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]; exact hinv.pt_not_shared idx hidx (hpr_old idx hidx hpr)
    pt_not_data := fun idx j hidx hj hpri hprj => by
      rw [hlpt idx hidx hpri, hlpt j hj hprj]
      have hnr := hinv.pt_not_root j hj (hpr_old j hj hprj)
      change EntryModel.frameOf E (ram' (leafPtFrame hw j) (leafPtIdx E j)) ≠ leafPtFrame hw idx
      rw [hram_nef _ _ hnr]
      exact hinv.pt_not_data idx j hidx hj (hpr_old idx hidx hpri) (hpr_old j hj hprj)
    pt_unique := fun idx j hidx hj hne hpri hprj => by
      rw [hlpt idx hidx hpri, hlpt j hj hprj]
      exact hinv.pt_unique idx j hidx hj hne (hpr_old idx hidx hpri) (hpr_old j hj hprj)
    refs_lt_max := hinv.refs_lt_max
    root_not_zero := by rw [hrf]; exact hinv.root_not_zero
    root_ne_null := by rw [hrf]; exact hinv.root_ne_null
    pt_ne_null := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]; exact hinv.pt_ne_null idx hidx (hpr_old idx hidx hpr)
    root_not_shared := by rw [hrf]; exact hinv.root_not_shared
    root_not_data := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr, hrf]
      have hnr := hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
      change EntryModel.frameOf E (ram' (leafPtFrame hw idx) (leafPtIdx E idx)) ≠ hw.rootFrame
      rw [hram_nef _ _ hnr]
      exact hinv.root_not_data idx hidx (hpr_old idx hidx hpr)
    legacy_root_self := fun hp => by
      rw [hrf]; simpa [show (768 : Nat) ≠ 0 by omega] using hinv.legacy_root_self hp
    pae_root_self := fun hp => by
      rw [hrf]; simpa [show (3 : Nat) ≠ 0 by omega] using hinv.pae_root_self hp
    pae_pd_not_root := fun hp k hk => by
      rw [hrf]
      by_cases hk0 : k = 0
      · subst hk0; simp [frame64]; exact hinv.root_ne_null.symm
      · simpa [hk0] using hinv.pae_pd_not_root hp k hk
    pae_phys_bits := fun hp => by
      rw [hrf]
      have ⟨h32, h52, hlt⟩ := hinv.pae_phys_bits hp
      refine ⟨h32, h52, fun k hk => ?_⟩
      by_cases hk0 : k = 0
      · subst hk0
        have hpos : (1#64 <<< hw.machine.caps.physical_bits.val).toNat > 0 := by
          simp only [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, Nat.shiftLeft_eq, one_mul, Nat.mod_self]
          have h1mod : 1 % 2 ^ 64 = 1 := by decide
          rw [h1mod, one_mul]
          have : 2 ^ hw.machine.caps.physical_bits.val < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) (by omega)
          rw [Nat.mod_eq_of_lt this]; exact Nat.two_pow_pos _
        simp only [↓reduceIte]
        exact BitVec.lt_def.mpr (by simpa using hpos)
      · simpa [hk0] using hlt k hk
    cr4_pae_matches := hinv.cr4_pae_matches
    cr0_pg_on := hinv.cr0_pg_on
    tlb_coherent := fun _ _ _ _ h => by simp at h
    kernel_not_root := by rw [hrf]; exact hinv.kernel_not_root
    kernel_not_pt := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]; exact hinv.kernel_not_pt idx hidx (hpr_old idx hidx hpr)
    kernel_not_data := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]
      have hnr := hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
      simp only [hnr, false_and, ↓reduceIte]
      exact hinv.kernel_not_data idx hidx (hpr_old idx hidx hpr)
    pae_pml4_mapped := fun hp => by
      rw [hrf]; simpa [show (5 : Nat) ≠ 0 by omega] using hinv.pae_pml4_mapped hp
    pae_pml4_disjoint := fun hp => by
      have ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
      rw [hrf]; simp only [show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
      refine ⟨h1, h2, h3, h4, ?_, ?_⟩
      · intro k hk hpr
        by_cases hk0 : k = 0
        · subst hk0; simp [present64] at hpr
        · simp only [hk0, and_false, ↓reduceIte] at hpr ⊢; exact h5 k hk hpr
      · intro idx hidx hpr
        rw [hlpt idx hidx hpr]
        have hnr := hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
        simp only [hnr, false_and, ↓reduceIte]
        exact h6 idx hidx (hpr_old idx hidx hpr)
    pae_cr3_valid := fun hp => by
      have hcv := hinv.pae_cr3_valid hp
      have hne_cr3 : hw.cr3Frame ≠ hw.rootFrame := hinv.cr3Frame_ne_root hp
      have hr5 : ram' hw.rootFrame 5 = hw.ram hw.rootFrame 5 := hram_ne0 5 (by omega)
      have hr6 : ram' hw.rootFrame 6 = hw.ram hw.rootFrame 6 := hram_ne0 6 (by omega)
      have hrcr3 : ∀ i, ram' hw.cr3Frame i = hw.ram hw.cr3Frame i := fun i => hram_nef _ i hne_cr3
      have hcr3f : hw'.cr3Frame = hw.cr3Frame := rfl
      rw [hcr3f, hrf]
      change hw.cr3Frame ≠ frame64 (ram' hw.rootFrame 6) ∧ _
      rw [hr6]; refine ⟨hcv.1, ?_⟩
      by_cases hl : hw.eferLma = true
      · simp only [hl, ↓reduceIte, hne_cr3, false_and] at hcv ⊢
        simp only [show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        exact hcv.2
      · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hcv ⊢
        exact hcv.2
  }

-- ============================================================================
-- 3. `paging.harden_kernel`, `finish_setup_legacy`, `finish_setup_pae`
-- ============================================================================

private lemma live_write_root0_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (newE : E)
    (hinv : GenericInv hw) (hslot : slot.val = rootBaseIdx E) :
    arch_x86_core.live_paging.write_entry (GenericHw.hardwareInst E) EntryModel.inst hw slot newE =
      ok (EntryModel.ofRaw (hw.ram hw.rootFrame 0),
          { hw with ram := fun f i => if f = hw.rootFrame ∧ i = 0 then EntryModel.toRaw newE else hw.ram f i }) := by
  have h0_lt : 0 < userRootCount E := by cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, hp]
  have h0_epp : 0 < EntryModel.epp E := by cases hp : EntryModel.isPae (E := E) <;> simp [EntryModel.epp, hp]
  have hsw := ForkCleanRefinement.swap_root_slot_generic hw slot 0 newE hinv h0_epp (by omega)
  have hkr := ForkCleanRefinement.kernel_root_slot_user_root (E := E) slot 0 h0_lt (by omega)
  unfold arch_x86_core.live_paging.write_entry arch_x86_core.paging.write_live_entry
  rw [hsw, result_bind_ok2, hkr, result_bind_ok]
  simp

lemma harden_kernel_preserves_inv {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (ts te re ds de : Std.Usize)
    (hinv : GenericInv ctx.hw)
    (hte : te.val ≤ ts.val) (hre : re.val ≤ te.val) (hde : de.val ≤ ds.val) :
    ∃ ctx',
      arch_x86_core.paging.harden_kernel EntryModel.inst (GenericHw.hardwareInst E)
        ctx ts te re ds de = ok ctx' ∧
      ctx'.hw = { ctx.hw with tlb := fun _ => none } ∧
      GenericInv ctx'.hw := by
  have hmin_le : ∀ a b : Std.Usize, (core.cmp.impls.OrdUsize.min a b).val ≤ a.val := by
    intro a b; unfold core.cmp.impls.OrdUsize.min; split_ifs <;> scalar_tac
  have hloop0 : arch_x86_core.paging.harden_kernel_loop0 EntryModel.inst (GenericHw.hardwareInst E)
      { start := ts, «end» := core.cmp.impls.OrdUsize.min te arch_x86_core.paging.NUM_ENTRIES } ctx = ok ctx := by
    rw [arch_x86_core.paging.harden_kernel_loop0]
    rw [range_next_done _ _ (Nat.le_trans (hmin_le te _) hte), result_bind_ok2]
  have hloop1 : ∀ nx, arch_x86_core.paging.harden_kernel_loop1 EntryModel.inst (GenericHw.hardwareInst E)
      { start := te, «end» := core.cmp.impls.OrdUsize.min re arch_x86_core.paging.NUM_ENTRIES } ctx nx = ok ctx := by
    intro nx
    rw [arch_x86_core.paging.harden_kernel_loop1]
    rw [range_next_done _ _ (Nat.le_trans (hmin_le re _) hre), result_bind_ok2]
  have hloop2 : arch_x86_core.paging.harden_kernel_loop2 EntryModel.inst (GenericHw.hardwareInst E)
      { start := ds, «end» := core.cmp.impls.OrdUsize.min de arch_x86_core.paging.NUM_ENTRIES } ctx = ok ctx := by
    rw [arch_x86_core.paging.harden_kernel_loop2]
    rw [range_next_done _ _ (Nat.le_trans (hmin_le de _) hde), result_bind_ok2]
  refine ⟨{ ctx with hw := { ctx.hw with tlb := fun _ => none } }, ?_, rfl, genericInv_flush_tlb ctx.hw hinv⟩
  unfold arch_x86_core.paging.harden_kernel
  rw [EntryModel.is_pae_eq, result_bind_ok]
  cases hp : EntryModel.isPae (E := E)
  · simp only [Bool.false_eq_true, ↓reduceIte, lift]
    rw [result_bind_ok2, result_bind_ok, hloop0, result_bind_ok, result_bind_ok, hloop1 false, result_bind_ok]
    simp [arch_x86_core.live_paging.reload_cr3, GenericHw.hardwareInst, GenericHw.x86Inst]
  · simp only [↓reduceIte, lift]
    rw [result_bind_ok2, result_bind_ok, hloop0, result_bind_ok, result_bind_ok, hloop1 ctx.state.paging.nx_enabled, result_bind_ok]
    cases ctx.state.paging.nx_enabled
    · simp [arch_x86_core.live_paging.reload_cr3, GenericHw.hardwareInst, GenericHw.x86Inst]
    · simp only [↓reduceIte, result_bind_ok]
      rw [hloop2, result_bind_ok]
      simp [arch_x86_core.live_paging.reload_cr3, GenericHw.hardwareInst, GenericHw.x86Inst]

lemma finish_setup_legacy_preserves_inv
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
    (ts te re ds de : Std.Usize)
    (hinv : GenericInv ctx.hw)
    (hmode : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
    (hte : te.val ≤ ts.val) (hre : re.val ≤ te.val) (hde : de.val ≤ ds.val) :
    ∃ ctx',
      arch_x86_core.boot_paging.finish_setup_legacy
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx ts te re ds de = ok ctx' ∧
      ctx'.hw.cr0 = ctx.hw.cr0 ∧
      GenericInv ctx'.hw := by
  have hrb : arch_x86_core.paging.CpuPaging.root_base ctx.state.paging = ok 786432#usize := by
    unfold arch_x86_core.paging.CpuPaging.root_base
    rw [hmode]; simp only [Std.bind_ok]; exact LegacyHardwareModel.root_base_legacy
  have hwe : arch_x86_core.live_paging.write_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry ctx.hw 786432#usize 0#u32 =
      ok (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame 0),
          { ctx.hw with ram := fun f i => if f = ctx.hw.rootFrame ∧ i = 0 then 0#64 else ctx.hw.ram f i }) := by
    have h0 := live_write_root0_generic (E := arch_x86_core.paging.Entry32) ctx.hw 786432#usize
      (0#u32 : arch_x86_core.paging.Entry32) hinv (by simp [rootBaseIdx, EntryModel.isPae])
    have hraw0 : EntryModel.toRaw (0#u32 : arch_x86_core.paging.Entry32) = 0#64 := rfl
    rw [hraw0] at h0; exact h0
  let hw1 : GenericHw arch_x86_core.paging.Entry32 :=
    { ctx.hw with ram := fun f i => if f = ctx.hw.rootFrame ∧ i = 0 then 0#64 else ctx.hw.ram f i,
                  tlb := fun _ => none }
  have hinv1 : GenericInv hw1 := genericInv_clear_root0 ctx.hw hinv
  have hrem : arch_x86_core.boot_paging.remove_identity_mapping
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry ctx = ok { ctx with hw := hw1 } := by
    unfold arch_x86_core.boot_paging.remove_identity_mapping
    rw [hrb, result_bind_ok]
    have hdef : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.coredefaultDefaultInst.default = ok 0#u32 := rfl
    rw [hdef, result_bind_ok, hwe, result_bind_ok2]
    unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.paging.sync_pae_hw_pdpt_core
           arch_x86_core.live_paging.reload_cr3
    have hisp : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae = ok false := rfl
    simp [GenericHw.hardwareInst, GenericHw.x86Inst, hisp, massert, hw1]
  rcases harden_kernel_preserves_inv { ctx with hw := hw1 } ts te re ds de hinv1 hte hre hde with
    ⟨ctx2, hhk, hhw2, hinv2⟩
  have hhk' : arch_x86_core.paging.harden_kernel
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { ctx with hw := hw1 } ts te re ds de = ok ctx2 := hhk
  refine ⟨ctx2, ?_, ?_, hinv2⟩
  · unfold arch_x86_core.boot_paging.finish_setup_legacy
    rw [hrem, result_bind_ok, hhk']
  · rw [hhw2]

lemma finish_setup_pae_preserves_inv
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (ts te re ds de : Std.Usize)
    (hinv : GenericInv ctx.hw)
    (hmode : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae)
    (hnolm : (ctx.hw.machine.caps.features.bv &&& 4#32) = 0#32)
    (huser_empty : ∀ k : Nat, 1 ≤ k → k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = false)
    (hte : te.val ≤ ts.val) (hre : re.val ≤ te.val) (hde : de.val ≤ ds.val) :
    ∃ ctx',
      arch_x86_core.boot_paging.finish_setup_pae
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx ts te re ds de = ok ctx' ∧
      ctx'.hw.cr0 = ctx.hw.cr0 ∧
      GenericInv ctx'.hw := by
  have hlm_false : arch_x86_core.cpu.CpuCapabilities.long_mode ctx.hw.machine.caps = ok false := by
    unfold arch_x86_core.cpu.CpuCapabilities.long_mode
    have hsh : (1#u32 <<< 2#i32 : Result Std.U32) = ok 4#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    rw [hsh, result_bind_ok]; simp only [lift, Std.bind_ok]
    have h0 : (ctx.hw.machine.caps.features &&& 4#u32) = 0#u32 := by
      apply UScalar.eq_of_val_eq
      change (ctx.hw.machine.caps.features.bv &&& 4#32).toNat = 0; rw [hnolm]; rfl
    simp [h0]
  have hrb : arch_x86_core.paging.CpuPaging.root_base ctx.state.paging = ok 787968#usize := by
    unfold arch_x86_core.paging.CpuPaging.root_base
    rw [hmode]; simp only [Std.bind_ok]; exact HardwareModel.root_base_pae
  let ram1 : BitVec 64 → Nat → BitVec 64 :=
    fun f i => if f = ctx.hw.rootFrame ∧ i = 0 then 0#64 else ctx.hw.ram f i
  let hw1_nt : GenericHw arch_x86_core.paging.Entry64 := { ctx.hw with ram := ram1 }
  let hw1 : GenericHw arch_x86_core.paging.Entry64 := { ctx.hw with ram := ram1, tlb := fun _ => none }
  have hwe : arch_x86_core.live_paging.write_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx.hw 787968#usize 0#u64 =
      ok (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame 0), hw1_nt) := by
    have h0 := live_write_root0_generic (E := arch_x86_core.paging.Entry64) ctx.hw 787968#usize
      (0#u64 : arch_x86_core.paging.Entry64) hinv (by simp [rootBaseIdx, EntryModel.isPae])
    have hraw0 : EntryModel.toRaw (0#u64 : arch_x86_core.paging.Entry64) = 0#64 := rfl
    rw [hraw0] at h0; exact h0
  have hinv1 : GenericInv hw1 := genericInv_clear_root0 ctx.hw hinv
  have hrf1_nt : hw1_nt.rootFrame = ctx.hw.rootFrame := by
    apply GenericHw.rootFrame_eq_of_cr3_ram ctx.hw hw1_nt rfl rfl rfl
    intro _; have hne : ctx.hw.cr3Frame ≠ ctx.hw.rootFrame := hinv.cr3Frame_ne_root rfl
    split_ifs <;> simp [hw1_nt, ram1, hne]
  have htlb1 : TlbCoherentOnRoot hw1_nt :=
    tlbCoherentOnRoot_of_root_self_eq ctx.hw hw1_nt (genericInv_flush_tlb ctx.hw hinv)
      (tlbCoherentOnRoot_of_inv ctx.hw hinv) rfl rfl hrf1_nt (fun k hk => by
        have hk0 : k ≠ 0 := by simp [userRootCount, EntryModel.isPae] at hk; omega
        simp [hw1_nt, ram1, hk0])
  have hload_slot : ∀ (k : Nat) (slot : Std.Usize), k < 4 → slot.val = 787968 + k →
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw1_nt slot =
        ok ⟨hw1_nt.ram hw1_nt.rootFrame k⟩ := by
    intro k slot hk hslot
    exact ForkCleanRefinement.load_root_slot_generic_nt (E := arch_x86_core.paging.Entry64)
      hw1_nt slot k hinv1 htlb1 (by simp [EntryModel.epp, EntryModel.isPae]; omega)
      (by simp [rootBaseIdx, EntryModel.isPae]; omega)
  have hpres64 : ∀ e : Std.U64,
      (do let i ← arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e
          let i1 ← arch_x86_core.paging.flags.PRESENT
          let i2 ← lift (i &&& i1)
          ok (i2 != 0#u64)) = ok (present64 e.bv) := by
    intro e
    have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    unfold arch_x86_core.paging.flags.PRESENT present64
           arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    simp only [Std.bind_ok, hsh0, lift]; rfl
  have hsync0 : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      { start := 0#usize, «end» := 3#usize } hw1_nt 787968#usize false = ok hw1_nt := by
    have hstep_gen : ∀ (n : Nat) (s : Std.Usize),
        3 - s.val = n →
        arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
          { start := s, «end» := 3#usize } hw1_nt 787968#usize false = ok hw1_nt := by
      intro n
      induction n with
      | zero =>
        intro s hs
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
        rw [range_next_done s 3#usize (by scalar_tac), result_bind_ok2]
      | succ n ih =>
        intro s hs
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
        rcases range_next_step s 3#usize (by scalar_tac) with ⟨s1, hnext, hs1⟩
        rw [hnext, result_bind_ok2]
        dsimp only
        rcases usize_add_ok 787968#usize s (by scalar_tac) with ⟨slot, hslot_eq, hslot_v⟩
        rw [hslot_eq, result_bind_ok]
        have hlt_ne : ¬ (slot >= arch_x86_core.paging.NUM_ENTRIES) := by
          unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
        simp only [hlt_ne, ↓reduceIte]
        have hld := hload_slot s.val slot (by scalar_tac) (by scalar_tac)
        rw [hld, result_bind_ok]
        have hnp : present64 (hw1_nt.ram hw1_nt.rootFrame s.val) = false := by
          rw [hrf1_nt]
          by_cases hk0 : s.val = 0
          · simp [hw1_nt, ram1, hk0, present64]
          · have : hw1_nt.ram ctx.hw.rootFrame s.val = ctx.hw.ram ctx.hw.rootFrame s.val := by
              simp [hw1_nt, ram1, hk0]
            rw [this]; exact huser_empty s.val (by omega) (by scalar_tac)
        rw [hpres64, hnp, result_bind_ok]
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact ih s1 (by scalar_tac)
    exact hstep_gen 3 0#usize (by scalar_tac)
  have hsync1 : ∃ hp',
      arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        { start := 0#usize, «end» := 4#usize } hw1_nt ctx.state.paging.hw_pdpt
        ctx.hw.machine.caps.physical_bits 787968#usize = ok (true, hp') := by
    have ⟨hpb32, hpb52, hpb_lt⟩ := hinv1.pae_phys_bits rfl
    have hstep1 : ∀ (n : Nat) (s : Std.Usize) (hp : Array Std.U64 4#usize),
        4 - s.val = n →
        ∃ hp',
          arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1
            arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
            { start := s, «end» := 4#usize } hw1_nt hp
            ctx.hw.machine.caps.physical_bits 787968#usize = ok (true, hp') := by
      intro n
      induction n with
      | zero =>
        intro s hp hs
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
        rw [range_next_done s 4#usize (by scalar_tac), result_bind_ok2]
        exact ⟨hp, rfl⟩
      | succ n ih =>
        intro s hp hs
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
        rcases range_next_step s 4#usize (by scalar_tac) with ⟨s1, hnext, hs1⟩
        rw [hnext, result_bind_ok2]
        dsimp only
        rcases usize_add_ok 787968#usize s (by scalar_tac) with ⟨slot, hslot_eq, hslot_v⟩
        rw [hslot_eq, result_bind_ok]
        have hlt_ne : ¬ (slot >= arch_x86_core.paging.NUM_ENTRIES) := by
          unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
        simp only [hlt_ne, ↓reduceIte]
        have hld := hload_slot s.val slot (by scalar_tac) (by scalar_tac)
        rw [hld, result_bind_ok]
        have hraw : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
            ⟨hw1_nt.ram hw1_nt.rootFrame s.val⟩ = ok ⟨hw1_nt.ram hw1_nt.rootFrame s.val⟩ := rfl
        rw [hraw, result_bind_ok]
        have henc : ∃ v, arch_x86_core.paging.encode_pae_pdpte
            ⟨hw1_nt.ram hw1_nt.rootFrame s.val⟩ ctx.hw.machine.caps.physical_bits = ok (some v) := by
          unfold arch_x86_core.paging.encode_pae_pdpte
          have hnlt32 : ¬ (ctx.hw.machine.caps.physical_bits < 32#u32) := by scalar_tac
          have hngt52 : ¬ (ctx.hw.machine.caps.physical_bits > 52#u32) := by scalar_tac
          have hfl_p : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
            unfold arch_x86_core.paging.flags.PRESENT
            simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
          simp only [hnlt32, hngt52, ↓reduceIte, hfl_p, lift, Std.bind_ok]
          by_cases hp0 : (⟨hw1_nt.ram hw1_nt.rootFrame s.val⟩ &&& 1#u64) = 0#u64
          · simp [hp0]
          · simp only [hp0, ↓reduceIte]
            have hsh : (1#u64 <<< ctx.hw.machine.caps.physical_bits : Result Std.U64) =
                ok ⟨1#64 <<< ctx.hw.machine.caps.physical_bits.val⟩ := by
              simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_UScalar, UScalar.shiftLeft]
              have hlt64 : ctx.hw.machine.caps.physical_bits.val < 64 := by scalar_tac
              simp [hlt64]
            rw [hsh, result_bind_ok]
            have hlt_e := hpb_lt s.val (by scalar_tac)
            have hnge : ¬ ((⟨hw1_nt.ram hw1_nt.rootFrame s.val⟩ &&& arch_x86_core.paging.ADDR_MASK_64) >=
                ⟨1#64 <<< ctx.hw.machine.caps.physical_bits.val⟩) := by
              unfold arch_x86_core.paging.ADDR_MASK_64
              intro hge
              have h1 : (hw1_nt.ram hw1_nt.rootFrame s.val &&& 0x000F_FFFF_FFFF_F000#64).toNat <
                  (1#64 <<< ctx.hw.machine.caps.physical_bits.val).toNat := BitVec.lt_def.mp hlt_e
              have h2 : (1#64 <<< ctx.hw.machine.caps.physical_bits.val).toNat ≤
                  (hw1_nt.ram hw1_nt.rootFrame s.val &&& 0x000F_FFFF_FFFF_F000#64).toNat := hge
              omega
            have hwt : arch_x86_core.paging.flags.WRITE_THROUGH = ok 8#u64 := by
              unfold arch_x86_core.paging.flags.WRITE_THROUGH
              simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
            have hcd : arch_x86_core.paging.flags.CACHE_DISABLE = ok 16#u64 := by
              unfold arch_x86_core.paging.flags.CACHE_DISABLE
              simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
            simp only [hnge, ↓reduceIte, hwt, hcd, lift, Std.bind_ok]
            exact ⟨_, rfl⟩
        rcases henc with ⟨v, hv⟩
        rw [hv, result_bind_ok]
        dsimp only
        rcases array_update_ok hp s v (by scalar_tac) with ⟨hp1, hup⟩
        rw [hup, result_bind_ok]
        exact ih s1 hp1 (by scalar_tac)
    exact hstep1 4 0#usize ctx.state.paging.hw_pdpt (by scalar_tac)
  rcases hsync1 with ⟨hp', hsync1⟩
  let st1 : arch_x86_core.core_state.CoreState :=
    { ctx.state with paging := { ctx.state.paging with hw_pdpt := hp' } }
  have hrem : arch_x86_core.boot_paging.remove_identity_mapping
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx =
      ok { hw := hw1, state := st1 } := by
    unfold arch_x86_core.boot_paging.remove_identity_mapping
    rw [hrb, result_bind_ok]
    have hdef : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.coredefaultDefaultInst.default = ok 0#u64 := rfl
    rw [hdef, result_bind_ok, hwe, result_bind_ok2]
    unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.paging.sync_pae_hw_pdpt_core
           arch_x86_core.live_paging.reload_cr3
    have hmach : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine hw1_nt = ok hw1_nt.machine := rfl
    have hisp : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae = ok true := rfl
    dsimp only
    rw [hmach, result_bind_ok, result_bind_ok, hisp, result_bind_ok]
    simp only [↓reduceIte]
    unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    simp only [hmode, isize_1_ne_0, decide_false, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    rw [hrb, result_bind_ok]
    simp only [isize_1_ne_2, decide_false, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    have hsync0' : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { start := 0#usize, «end» := 3#usize }
        hw1_nt 787968#usize false = ok hw1_nt := hsync0
    have hsync1' : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { start := 0#usize, «end» := 4#usize }
        hw1_nt ctx.state.paging.hw_pdpt ctx.hw.machine.caps.physical_bits 787968#usize =
        ok (true, hp') := hsync1
    rw [hsync0', result_bind_ok, hsync1', result_bind_ok2, result_bind_ok2]
    simp only [massert, ↓reduceIte, Std.bind_ok]
    have hrcr3 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.read_cr3 hw1_nt = ok hw1_nt.cr3 := rfl
    have hwcr3 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.write_cr3 hw1_nt hw1_nt.cr3 = ok hw1 := rfl
    rw [hrcr3, result_bind_ok, hwcr3, result_bind_ok]
    simp [st1, hmode]
  have henx : ∃ st2,
      arch_x86_core.boot_paging.enable_nx
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw1, state := st1 } =
        ok { hw := hw1, state := st2 } := by
    unfold arch_x86_core.boot_paging.enable_nx arch_x86_core.cpu.CpuCapabilities.nx
           arch_x86_core.paging.CpuPaging.is_pae arch_x86_core.x86_defs.efer.NXE
    have hsh3 : (1#u32 <<< 3#i32 : Result Std.U32) = ok 8#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh11 : (1#u64 <<< 11#i32 : Result Std.U64) = ok 0x800#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hsh3, hsh11]
    cases ((hw1.machine.caps.features &&& 8#u32) != 0#u32)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact ⟨st1, rfl⟩
    · simp only [↓reduceIte]
      unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
             arch_x86_core.paging.CoreCpuMode.read_discriminant
      simp [st1, hmode]
  rcases henx with ⟨st2, henx⟩
  have hpat : ∃ st3,
      arch_x86_core.boot_paging.enable_wc_pat
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw1, state := st2 } =
        ok { hw := hw1, state := st3 } := by
    unfold arch_x86_core.boot_paging.enable_wc_pat arch_x86_core.cpu.CpuCapabilities.pat
           arch_x86_core.boot_paging.enable_wc_pat.PAT_WC arch_x86_core.live_paging.reload_cr3
    have hsh4 : (1#u32 <<< 4#i32 : Result Std.U32) = ok 16#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh32a : (255#u64 <<< 32#i32 : Result Std.U64) = ok ⟨255#64 <<< 32⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
    have hsh32b : (1#u64 <<< 32#i32 : Result Std.U64) = ok ⟨1#64 <<< 32⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hsh4, hsh32a, hsh32b]
    cases ((hw1.machine.caps.features &&& 16#u32) != 0#u32)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact ⟨st2, rfl⟩
    · simp only [↓reduceIte]; exact ⟨_, rfl⟩
  rcases hpat with ⟨st3, hpat⟩
  rcases harden_kernel_preserves_inv { hw := hw1, state := st3 } ts te re ds de hinv1 hte hre hde with
    ⟨ctx4, hhk, hhw4, hinv4⟩
  have hhk' : arch_x86_core.paging.harden_kernel
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw1, state := st3 } ts te re ds de = ok ctx4 := hhk
  refine ⟨{ ctx4 with hw := { ctx4.hw with tlb := fun _ => none } }, ?_, ?_,
          genericInv_flush_tlb ctx4.hw hinv4⟩
  · unfold arch_x86_core.boot_paging.finish_setup_pae
    have hmach : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine ctx.hw = ok ctx.hw.machine := rfl
    rw [hmach, result_bind_ok, hlm_false, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    rw [hrem, result_bind_ok, henx, result_bind_ok, hpat, result_bind_ok, hhk', result_bind_ok]
    unfold arch_x86_core.live_paging.reload_cr3
    simp [GenericHw.hardwareInst, GenericHw.x86Inst]
  · simp [hhw4, hw1]

-- ============================================================================
-- 4. `segments.setup_descriptor_tables` Preserves `CR0.PG = 1 ∧ GenericInv` & Establishes `GdtSafe`
-- ============================================================================

private theorem build_runtime_gdt_core_safe_and_tss32
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32) :
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base ⦃ gdt =>
      GdtSafe (gdt.val.map (·.bv)) ∧
      (gdt.val[7]'(by rw [Array.length_eq]; scalar_tac) &&& ~~~(⟨1#64 <<< 41⟩ : Std.U64)) =
        gdt.val[7]'(by rw [Array.length_eq]; scalar_tac) ∧
      (gdt.val[6]'(by rw [Array.length_eq]; scalar_tac) &&& ~~~(⟨1#64 <<< 47⟩ : Std.U64)) =
        gdt.val[6]'(by rw [Array.length_eq]; scalar_tac) ⦄ :=
  WP.spec_and
    (build_runtime_gdt_core_safe tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base)
    (WP.spec_and
      (build_runtime_gdt_core_tss32_bit41 tss32_addr tss32_limit espfix_base espfix_limit_low
        tss64_addr tss64_limit kernel_tls_base)
      (build_runtime_gdt_core_user_cs64_bit47 tss32_addr tss32_limit espfix_base espfix_limit_low
        tss64_addr tss64_limit kernel_tls_base))

private lemma cpu_cr4_ok {E : Type} [EntryModel E] (hw : GenericHw E) :
    ∃ c4, arch_x86_core.cpu.cr4 (GenericHw.hardwareInst E) hw = ok c4 := by
  unfold arch_x86_core.cpu.cr4 arch_x86_core.cpu.CpuCapabilities.cr4
  simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift]
  cases ((hw.machine.caps.features &&& 1#u32) != 0#u32) <;> exact ⟨_, rfl⟩

private lemma cpu_fx_format_ok (paging : arch_x86_core.paging.CpuPaging) (c4 : Std.U32) :
    ∃ ff, arch_x86_core.cpu.fx_format paging c4 = ok ff := by
  unfold arch_x86_core.cpu.fx_format arch_x86_core.x86_defs.cr4.OSFXSR
  have hsh : (1#u32 <<< 9#i32 : Result Std.U32) = ok 0x200#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  rw [hsh, result_bind_ok]; simp only [lift, Std.bind_ok]
  cases ((c4 &&& 0x200#u32) != 0#u32) <;>
    simp only [Bool.false_eq_true, ↓reduceIte] <;>
    (unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
            arch_x86_core.paging.CoreCpuMode.read_discriminant;
     cases paging.mode <;>
       simp only [isize_0_ne_2, isize_1_ne_2, Std.bind_ok] <;>
       exact ⟨_, rfl⟩)

theorem setup_descriptor_tables_preserves_inv_and_gdt_safe {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (stack : Std.U32)
    (hinv : GenericInv ctx.hw)
    (hpg : (ctx.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32)
    (htss_sz : ∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
      1 ≤ (UScalar.cast .U32 sz).val)
    (haddr_ok : ∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) :
    ∃ ctx',
      arch_x86_core.segments.setup_descriptor_tables (GenericHw.hardwareInst E) ctx stack = ok ctx' ∧
      (ctx'.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
      GenericInv ctx'.hw ∧
      GdtSafe (List.map (fun x => x.bv) ctx'.state.gdt.val) := by
  rcases htss_sz with ⟨sz, hsz, hsz_ge1⟩
  rcases u32_sub_ok (UScalar.cast .U32 sz) 1#u32 (by scalar_tac) with ⟨tss_lim, htss_lim, _⟩
  let redirect := Array.repeat 32#usize 0#u8
  have hsh32 : ((core.convert.num.FromU64U16.from arch_x86_core.descriptors.KERNEL_DS : Std.U64) <<< 32#i32 : Result Std.U64) =
      ok ⟨(core.convert.num.FromU64U16.from arch_x86_core.descriptors.KERNEL_DS).bv <<< 32⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  let sp0_32 : Std.U64 := ⟨(core.convert.num.FromU64U16.from arch_x86_core.descriptors.KERNEL_DS).bv <<< 32⟩ |||
    core.convert.num.FromU64U32.from stack
  let sp0_64 : Std.U64 := core.convert.num.FromU64U32.from stack
  rcases haddr_ok _ { ctx.state.tss32 with sp0 := sp0_32, int_redir := redirect } with ⟨tss32_a, htss32_a⟩
  rcases haddr_ok _ { ctx.state.tss64 with sp0 := sp0_64 } with ⟨tss64_a, htss64_a⟩
  rcases haddr_ok _ ctx.state.espfix with ⟨espfix_a, hespfix_a⟩
  have hesp_sub : (arch_x86_core.segments.ESPFIX_SLOT_BYTES - 1#usize : Result Std.Usize) = ok 23#usize := by
    unfold arch_x86_core.segments.ESPFIX_SLOT_BYTES
    rcases usize_sub_ok 24#usize 1#usize (by scalar_tac) with ⟨c, hc, hcv⟩
    rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
  rcases spec_to_ok (build_runtime_gdt_core_safe_and_tss32
    (core.convert.num.FromU64U32.from tss32_a) tss_lim espfix_a (UScalar.cast .U16 23#usize)
    (core.convert.num.FromU64U32.from tss64_a) tss_lim 0#u32) with ⟨gdt, hgdt_eq, hgdt_safe, hgdt7_clr, hgdt6_clr⟩
  have hgt6 : arch_x86_core.descriptors.GDT_USER_CS64 = 6#usize := by
    unfold arch_x86_core.descriptors.GDT_USER_CS64; rfl
  have hlt6 : (6#usize : Std.Usize).val < gdt.val.length := by rw [Array.length_eq]; scalar_tac
  rcases spec_to_ok (Array.index_usize_spec gdt 6#usize hlt6) with ⟨d6, hd6_idx6, hd6_val⟩
  have hd6_idx : Array.index_usize gdt arch_x86_core.descriptors.GDT_USER_CS64 = ok d6 := hgt6.symm ▸ hd6_idx6
  have hd6_clr : (d6 &&& ~~~(⟨1#64 <<< 47⟩ : Std.U64)) = d6 := by
    rw [hd6_val]; exact hgdt6_clr
  have hgdt_upd6 : Array.update gdt arch_x86_core.descriptors.GDT_USER_CS64 (d6 &&& ~~~(⟨1#64 <<< 47⟩ : Std.U64)) = ok gdt := by
    rw [hd6_clr, hgt6]
    rcases spec_to_ok (Array.update_spec gdt 6#usize d6 hlt6) with ⟨gdt', hgdt'_eq, hgdt'_v⟩
    rw [hgdt'_eq]
    congr 1
    have hval_eq : gdt'.val = gdt.val := by
      rw [hgdt'_v, hd6_val]
      simpa [Array.set] using List.set_getElem_self hlt6
    rw [← Array.val_from gdt' (by simp), ← Array.val_from gdt (by simp)]
    simp [hval_eq]
  have hgt7 : arch_x86_core.descriptors.GDT_TSS32 = 7#usize := by
    unfold arch_x86_core.descriptors.GDT_TSS32; rfl
  have hlt7 : (7#usize : Std.Usize).val < gdt.val.length := by rw [Array.length_eq]; scalar_tac
  rcases spec_to_ok (Array.index_usize_spec gdt 7#usize hlt7) with ⟨d7, hd7_idx7, hd7_val⟩
  have hd7_idx : Array.index_usize gdt arch_x86_core.descriptors.GDT_TSS32 = ok d7 := hgt7.symm ▸ hd7_idx7
  have hd7_clr : (d7 &&& ~~~(⟨1#64 <<< 41⟩ : Std.U64)) = d7 := by
    rw [hd7_val]; exact hgdt7_clr
  have hgdt_upd : Array.update gdt arch_x86_core.descriptors.GDT_TSS32 (d7 &&& ~~~(⟨1#64 <<< 41⟩ : Std.U64)) = ok gdt := by
    rw [hd7_clr, hgt7]
    rcases spec_to_ok (Array.update_spec gdt 7#usize d7 hlt7) with ⟨gdt', hgdt'_eq, hgdt'_v⟩
    rw [hgdt'_eq]
    congr 1
    have hval_eq : gdt'.val = gdt.val := by
      rw [hgdt'_v, hd7_val]
      simpa [Array.set] using List.set_getElem_self hlt7
    rw [← Array.val_from gdt' (by simp), ← Array.val_from gdt (by simp)]
    simp [hval_eq]
  let st1 : arch_x86_core.core_state.CoreState :=
    { ctx.state with
        gdt := gdt,
        tss32 := { ctx.state.tss32 with sp0 := sp0_32, int_redir := redirect },
        tss64 := { ctx.state.tss64 with sp0 := sp0_64 } }
  have hlgdt : arch_x86_core.segments.load_gdt (GenericHw.hardwareInst E) { ctx with state := st1 } =
      ok { ctx with state := st1 } := by
    rcases haddr_ok _ gdt with ⟨gdt_a, hgdt_a⟩
    unfold arch_x86_core.segments.load_gdt arch_x86_core.descriptors.GDT_ENTRIES
           arch_x86_core.x86_defs.KERNEL_TLS_SEL
    have hmul : (20#usize * 8#usize : Result Std.Usize) = ok 160#usize := by
      rcases spec_to_ok (UScalar.mul_spec (x := 20#usize) (y := 8#usize) (by scalar_tac)) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hsub : (160#usize - 1#usize : Result Std.Usize) = ok 159#usize := by
      rcases usize_sub_ok 160#usize 1#usize (by scalar_tac) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hmul18 : ((18#u16 : Std.U16) * 8#u16 : Result Std.U16) = ok 144#u16 := by
      rcases spec_to_ok (UScalar.mul_spec (x := 18#u16) (y := 8#u16) (by scalar_tac)) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hktls : arch_x86_core.descriptors.GDT_KERNEL_TLS = 18#usize := by
      unfold arch_x86_core.descriptors.GDT_KERNEL_TLS; rfl
    simp only [st1, hgdt_a, hmul, hsub, hktls, GenericHw.hardwareInst, GenericHw.x86Inst, lift, Std.bind_ok]
    have hcast18 : (UScalar.cast .U16 18#usize : Std.U16) = 18#u16 := by apply UScalar.eq_of_val_eq; scalar_tac
    rw [hcast18, hmul18]; simp
  have hvme_sh : arch_x86_core.x86_defs.cr4.VME = ok 1#u32 := by
    unfold arch_x86_core.x86_defs.cr4.VME
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hosf_sh : arch_x86_core.x86_defs.cr4.OSFXSR = ok 0x200#u32 := by
    unfold arch_x86_core.x86_defs.cr4.OSFXSR
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hosx_sh : arch_x86_core.x86_defs.cr4.OSXMMEXCPT = ok 0x400#u32 := by
    unfold arch_x86_core.x86_defs.cr4.OSXMMEXCPT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hcr4_step : ∃ c4', (c4'.bv &&& 0x20#32) = (ctx.hw.cr4.bv &&& 0x20#32) ∧
      (do
        let m ← (GenericHw.hardwareInst E).machine ctx.hw
        let b ← arch_x86_core.cpu.CpuCapabilities.vme m.caps
        let flags ← if b then do let i11 ← arch_x86_core.x86_defs.cr4.VME; ok (0#u32 ||| i11) else ok 0#u32
        let b1 ← arch_x86_core.cpu.CpuCapabilities.sse m.caps
        let flags1 ← if b1 then do
            let i11 ← arch_x86_core.x86_defs.cr4.OSFXSR
            let i12 ← arch_x86_core.x86_defs.cr4.OSXMMEXCPT
            let i13 ← lift (i11 ||| i12)
            ok (flags ||| i13)
          else ok flags
        if flags1 != 0#u32 then do
          let cr4 ← (GenericHw.hardwareInst E).X86Inst.read_cr4 ctx.hw
          let i11 ← lift (cr4 ||| flags1)
          (GenericHw.hardwareInst E).X86Inst.write_cr4 ctx.hw i11
        else ok ctx.hw) = ok { ctx.hw with cr4 := c4' } := by
    unfold arch_x86_core.cpu.CpuCapabilities.vme arch_x86_core.cpu.CpuCapabilities.sse
    have hsh5 : (1#u32 <<< 5#i32 : Result Std.U32) = ok 32#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh6 : (1#u32 <<< 6#i32 : Result Std.U32) = ok 64#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hsh5, hsh6,
               hvme_sh, hosf_sh, hosx_sh]
    cases ((ctx.hw.machine.caps.features &&& 32#u32) != 0#u32) <;>
    cases ((ctx.hw.machine.caps.features &&& 64#u32) != 0#u32) <;>
      simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    · exact ⟨ctx.hw.cr4, rfl, rfl⟩
    · refine ⟨ctx.hw.cr4 ||| (0#u32 ||| (0x200#u32 ||| 0x400#u32)), ?_, by simp⟩
      change ((ctx.hw.cr4.bv ||| (0#32 ||| (0x200#32 ||| 0x400#32))) &&& 0x20#32) = (ctx.hw.cr4.bv &&& 0x20#32)
      generalize ctx.hw.cr4.bv = c; bv_decide
    · refine ⟨ctx.hw.cr4 ||| (0#u32 ||| 1#u32), ?_, by simp⟩
      change ((ctx.hw.cr4.bv ||| (0#32 ||| 1#32)) &&& 0x20#32) = (ctx.hw.cr4.bv &&& 0x20#32)
      generalize ctx.hw.cr4.bv = c; bv_decide
    · refine ⟨ctx.hw.cr4 ||| ((0#u32 ||| 1#u32) ||| (0x200#u32 ||| 0x400#u32)), ?_, by simp⟩
      change ((ctx.hw.cr4.bv ||| ((0#32 ||| 1#32) ||| (0x200#32 ||| 0x400#32))) &&& 0x20#32) = (ctx.hw.cr4.bv &&& 0x20#32)
      generalize ctx.hw.cr4.bv = c; bv_decide
  rcases hcr4_step with ⟨c4', hc4'_pae, hcr4_do⟩
  have hem_sh : arch_x86_core.x86_defs.cr0.EM = ok (⟨4#32⟩ : Std.U32) := by
    unfold arch_x86_core.x86_defs.cr0.EM
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hmp_sh : arch_x86_core.x86_defs.cr0.MP = ok (⟨2#32⟩ : Std.U32) := by
    unfold arch_x86_core.x86_defs.cr0.MP
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hne_sh : arch_x86_core.x86_defs.cr0.NE = ok (⟨32#32⟩ : Std.U32) := by
    unfold arch_x86_core.x86_defs.cr0.NE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  let c0' : Std.U32 := ((ctx.hw.cr0 &&& ~~~(⟨4#32⟩ : Std.U32)) ||| (⟨2#32⟩ : Std.U32)) ||| (⟨32#32⟩ : Std.U32)
  have hc0'_pg : (c0'.bv &&& 0x8000_0000#32) = 0x8000_0000#32 := by
    change ((((ctx.hw.cr0.bv &&& ~~~4#32) ||| 2#32) ||| 32#32) &&& 0x8000_0000#32) = 0x8000_0000#32
    generalize ctx.hw.cr0.bv = c at hpg ⊢; clear * - hpg; bv_decide
  let hw_f : GenericHw E := { ctx.hw with cr0 := c0', cr4 := c4' }
  have hinv_f : GenericInv hw_f :=
    genericInv_update_cr0_cr4 ctx.hw c0' c4' hinv hc0'_pg (by unfold GenericHw.paeEnabled; rw [hc4'_pae])
  rcases cpu_cr4_ok hw_f with ⟨cf4, hcf4⟩
  rcases cpu_fx_format_ok st1.paging cf4 with ⟨ff, hff⟩
  have hcap : ∃ fx_c, arch_x86_core.cpu.capture_clean_fx (GenericHw.hardwareInst E)
      { hw := hw_f, state := st1 } = ok { hw := hw_f, state := { st1 with clean_fx := fx_c } } := by
    unfold arch_x86_core.cpu.capture_clean_fx arch_x86_core.x86_defs.FxState.zeroed
           arch_x86_core.cpu.save_fx
    simp only [Std.bind_ok]
    rw [hcf4, result_bind_ok, hff, result_bind_ok]
    cases ff <;> simp [GenericHw.hardwareInst, GenericHw.x86Inst]
  rcases hcap with ⟨fx_c, hcap⟩
  have hlpm : arch_x86_core.segments.load_prot_mode_descriptors (GenericHw.hardwareInst E)
      { hw := hw_f, state := { st1 with clean_fx := fx_c } } =
      ok { hw := hw_f, state := { st1 with clean_fx := fx_c } } := by
    rcases haddr_ok _ hw_f.machine.idt32 with ⟨idt_a, hidt_a⟩
    unfold arch_x86_core.segments.load_prot_mode_descriptors arch_x86_core.trap.IDT_ENTRIES
           arch_x86_core.segments.load_task
    have hmul : (64#usize * 8#usize : Result Std.Usize) = ok 512#usize := by
      rcases spec_to_ok (UScalar.mul_spec (x := 64#usize) (y := 8#usize) (by scalar_tac)) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hsub : (512#usize - 1#usize : Result Std.Usize) = ok 511#usize := by
      rcases usize_sub_ok 512#usize 1#usize (by scalar_tac) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hsh47 : (1#u64 <<< 47#i32 : Result Std.U64) = ok ⟨1#64 <<< 47⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
    have hsh41 : (1#u64 <<< 41#i32 : Result Std.U64) = ok ⟨1#64 <<< 41⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift,
               hidt_a, hmul, hsub, hsh47, hsh41, st1]
    rw [hd6_idx, result_bind_ok, hgdt_upd6, result_bind_ok, hd7_idx, result_bind_ok, hgdt_upd, result_bind_ok]
  refine ⟨{ hw := hw_f, state := { st1 with clean_fx := fx_c } }, ?_, hc0'_pg, hinv_f, hgdt_safe⟩
  unfold arch_x86_core.segments.setup_descriptor_tables
  have htp : (GenericHw.hardwareInst E).X86Inst.thread_pointer ctx.hw = ok 0#u32 := rfl
  simp only [lift, Std.bind_ok, hsh32, hsz, htss_lim, htss32_a, htss64_a, hespfix_a, hesp_sub,
             htp, redirect, sp0_32, sp0_64]
  rw [hgdt_eq, result_bind_ok]
  have hlgdt' : arch_x86_core.segments.load_gdt (GenericHw.hardwareInst E)
      { hw := ctx.hw,
        state := { ctx.state with
          gdt := gdt,
          tss32 := { ctx.state.tss32 with sp0 := sp0_32, int_redir := redirect },
          tss64 := { ctx.state.tss64 with sp0 := sp0_64 } } } =
      ok { hw := ctx.hw, state := st1 } := hlgdt
  rw [hlgdt', result_bind_ok]
  have hcr4_eq : (do
      let m ← (GenericHw.hardwareInst E).machine ctx.hw
      let b ← arch_x86_core.cpu.CpuCapabilities.vme m.caps
      let flags ← if b then do let i11 ← arch_x86_core.x86_defs.cr4.VME; ok (0#u32 ||| i11) else ok 0#u32
      let b1 ← arch_x86_core.cpu.CpuCapabilities.sse m.caps
      let flags1 ← if b1 then do
          let i11 ← arch_x86_core.x86_defs.cr4.OSFXSR
          let i12 ← arch_x86_core.x86_defs.cr4.OSXMMEXCPT
          let i13 ← lift (i11 ||| i12)
          ok (flags ||| i13)
        else ok flags
      let t ← if flags1 != 0#u32 then do
          let cr4 ← (GenericHw.hardwareInst E).X86Inst.read_cr4 ctx.hw
          let i11 ← lift (cr4 ||| flags1)
          (GenericHw.hardwareInst E).X86Inst.write_cr4 ctx.hw i11
        else ok ctx.hw
      let cr0 ← (GenericHw.hardwareInst E).X86Inst.read_cr0 t
      let i11 ← arch_x86_core.x86_defs.cr0.EM
      let i12 ← lift (~~~ i11)
      let i13 ← lift (cr0 &&& i12)
      let i14 ← arch_x86_core.x86_defs.cr0.MP
      let i15 ← lift (i13 ||| i14)
      let i16 ← arch_x86_core.x86_defs.cr0.NE
      let i17 ← lift (i15 ||| i16)
      let t1 ← (GenericHw.hardwareInst E).X86Inst.write_cr0 t i17
      let t2 ← (GenericHw.hardwareInst E).X86Inst.fninit t1
      let ctx2 ← arch_x86_core.cpu.capture_clean_fx (GenericHw.hardwareInst E) { hw := t2, state := st1 }
      arch_x86_core.segments.load_prot_mode_descriptors (GenericHw.hardwareInst E) ctx2) =
      ok { hw := hw_f, state := { st1 with clean_fx := fx_c } } := by
    trans (do
      let t ← (do
        let m ← (GenericHw.hardwareInst E).machine ctx.hw
        let b ← arch_x86_core.cpu.CpuCapabilities.vme m.caps
        let flags ← if b then do let i11 ← arch_x86_core.x86_defs.cr4.VME; ok (0#u32 ||| i11) else ok 0#u32
        let b1 ← arch_x86_core.cpu.CpuCapabilities.sse m.caps
        let flags1 ← if b1 then do
            let i11 ← arch_x86_core.x86_defs.cr4.OSFXSR
            let i12 ← arch_x86_core.x86_defs.cr4.OSXMMEXCPT
            let i13 ← lift (i11 ||| i12)
            ok (flags ||| i13)
          else ok flags
        if flags1 != 0#u32 then do
          let cr4 ← (GenericHw.hardwareInst E).X86Inst.read_cr4 ctx.hw
          let i11 ← lift (cr4 ||| flags1)
          (GenericHw.hardwareInst E).X86Inst.write_cr4 ctx.hw i11
        else ok ctx.hw)
      let cr0 ← (GenericHw.hardwareInst E).X86Inst.read_cr0 t
      let i11 ← arch_x86_core.x86_defs.cr0.EM
      let i12 ← lift (~~~ i11)
      let i13 ← lift (cr0 &&& i12)
      let i14 ← arch_x86_core.x86_defs.cr0.MP
      let i15 ← lift (i13 ||| i14)
      let i16 ← arch_x86_core.x86_defs.cr0.NE
      let i17 ← lift (i15 ||| i16)
      let t1 ← (GenericHw.hardwareInst E).X86Inst.write_cr0 t i17
      let t2 ← (GenericHw.hardwareInst E).X86Inst.fninit t1
      let ctx2 ← arch_x86_core.cpu.capture_clean_fx (GenericHw.hardwareInst E) { hw := t2, state := st1 }
      arch_x86_core.segments.load_prot_mode_descriptors (GenericHw.hardwareInst E) ctx2)
    · simp only [Std.bind_assoc]
    · rw [hcr4_do, result_bind_ok]
      have hcr0_tail : (do
          let cr0 ← (GenericHw.hardwareInst E).X86Inst.read_cr0 { ctx.hw with cr4 := c4' }
          let i11 ← arch_x86_core.x86_defs.cr0.EM
          let i12 ← lift (~~~ i11)
          let i13 ← lift (cr0 &&& i12)
          let i14 ← arch_x86_core.x86_defs.cr0.MP
          let i15 ← lift (i13 ||| i14)
          let i16 ← arch_x86_core.x86_defs.cr0.NE
          let i17 ← lift (i15 ||| i16)
          let t1 ← (GenericHw.hardwareInst E).X86Inst.write_cr0 { ctx.hw with cr4 := c4' } i17
          let t2 ← (GenericHw.hardwareInst E).X86Inst.fninit t1
          let ctx2 ← arch_x86_core.cpu.capture_clean_fx (GenericHw.hardwareInst E) { hw := t2, state := st1 }
          arch_x86_core.segments.load_prot_mode_descriptors (GenericHw.hardwareInst E) ctx2) =
          ok { hw := hw_f, state := { st1 with clean_fx := fx_c } } := by
        have hlift : ∀ {α β : Type} (x : α) (f : α → Result β), (do let y ← lift x; f y) = f x :=
          fun _ _ => by simp [lift]
        have hrc0 : (GenericHw.hardwareInst E).X86Inst.read_cr0 { ctx.hw with cr4 := c4' } = ok ctx.hw.cr0 := rfl
        rw [hrc0, result_bind_ok, hem_sh, result_bind_ok, hlift, hlift,
            hmp_sh, result_bind_ok, hlift, hne_sh, result_bind_ok, hlift]
        have hwc0 : (GenericHw.hardwareInst E).X86Inst.write_cr0 { ctx.hw with cr4 := c4' } c0' =
            ok { ctx.hw with cr4 := c4', cr0 := c0' } := rfl
        have hfn : (GenericHw.hardwareInst E).X86Inst.fninit { ctx.hw with cr4 := c4', cr0 := c0' } =
            ok { ctx.hw with cr4 := c4', cr0 := c0' } := rfl
        rw [hwc0, result_bind_ok, hfn, result_bind_ok, hcap, result_bind_ok, hlpm]
      exact hcr0_tail
  simpa [lift] using hcr4_eq

-- ============================================================================
-- 5. Full Honest Boot Proofs (NO `GenericInv` Hypothesis, NO Empty W^X Ranges,
--    AND Full Long-Mode `setup_long_mode_tables` Coverage!)
-- ============================================================================

private lemma entry32_new_val (page : Std.U64) :
    arch_x86_core.paging.Entry.new.default
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry page true false =
      ok ⟨BitVec.setWidth 32 ((page.bv <<< 12) ||| 3#64)⟩ := by
  unfold arch_x86_core.paging.Entry.new.default
         arch_x86_core.paging.flags.PRESENT
         arch_x86_core.paging.flags.READ_WRITE
         arch_x86_core.paging.flags.USER
         arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
         arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
  have hsh : (page <<< 12#i32 : Result Std.U64) = ok ⟨page.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [hsh, hsh0, hsh1, lift, Std.bind_ok, ↓reduceIte, Bool.false_eq_true]
  congr 1; apply UScalar.eq_of_val_eq
  change (BitVec.setWidth 32 ((page.bv <<< 12 ||| 1#64) ||| 2#64)).toNat =
         (BitVec.setWidth 32 (page.bv <<< 12 ||| 3#64)).toNat
  congr 1; generalize page.bv = p; bv_decide

private lemma entry64_new_val (page : Std.U64) :
    arch_x86_core.paging.Entry.new.default
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry page true false =
      ok ⟨(page.bv <<< 12) ||| 3#64⟩ := by
  unfold arch_x86_core.paging.Entry.new.default
         arch_x86_core.paging.flags.PRESENT
         arch_x86_core.paging.flags.READ_WRITE
         arch_x86_core.paging.flags.USER
         arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
         arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
  have hsh : (page <<< 12#i32 : Result Std.U64) = ok ⟨page.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [hsh, hsh0, hsh1, lift, Std.bind_ok, ↓reduceIte, Bool.false_eq_true]
  congr 1; apply UScalar.eq_of_val_eq
  change ((page.bv <<< 12 ||| 1#64) ||| 2#64).toNat = (page.bv <<< 12 ||| 3#64).toNat
  congr 1; generalize page.bv = p; bv_decide

private lemma entry64_new_user_val (page : Std.U64) :
    arch_x86_core.paging.Entry.new.default
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry page true true =
      ok ⟨(page.bv <<< 12) ||| 7#64⟩ := by
  unfold arch_x86_core.paging.Entry.new.default
         arch_x86_core.paging.flags.PRESENT
         arch_x86_core.paging.flags.READ_WRITE
         arch_x86_core.paging.flags.USER
         arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
         arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
  have hsh : (page <<< 12#i32 : Result Std.U64) = ok ⟨page.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh2 : (1#u64 <<< 2#i32 : Result Std.U64) = ok 4#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [hsh, hsh0, hsh1, hsh2, lift, Std.bind_ok, ↓reduceIte]
  congr 1; apply UScalar.eq_of_val_eq
  change (((page.bv <<< 12 ||| 1#64) ||| 2#64) ||| 4#64).toNat = (page.bv <<< 12 ||| 7#64).toNat
  congr 1; generalize page.bv = p; bv_decide

private lemma array_update_val_spec {α : Type} {n : Std.Usize} (a : Array α n) (i : Std.Usize) (v : α)
    (hi : i.val < n.val) :
    ∃ a', Array.update a i v = ok a' ∧
      a'.val = a.val.set i.val v := by
  have hlt : i.val < a.val.length := by rw [Array.length_eq]; exact hi
  rcases spec_to_ok (Array.update_spec a i v hlt) with ⟨a', ha', hv⟩
  exact ⟨a', ha', by rw [hv]; simp [Array.set]⟩

/-- Exact postcondition of `boot_paging.enable_legacy` on a zeroed `root` array:
    installs all 5 boot tables into `hw.ram` via `Hardware::boot_table_page` / `commit_boot_table`,
    writes `CR3 := (hw.bootFrames 0 << 12) as u32`, and sets `CR0 |= PG | WP`. -/
private lemma enable_legacy_boot_spec
    (hw : GenericHw arch_x86_core.paging.Entry32)
    (kernel_phys kernel_pages : Std.Usize)
    (root scratch pt1 pt2 pt_top : Array arch_x86_core.paging.Entry32 1024#usize)
    (hidx0 : hw.bootTableIdx = 0)
    (hroot0 : ∀ i (hi : i < 1024), root.val[i]'(by rw [Array.length_eq]; exact hi) = 0#u32) :
    ∃ hw1 root' scratch' pt1' pt2',
      arch_x86_core.boot_paging.enable_legacy
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
        hw kernel_phys kernel_pages root scratch pt1 pt2 pt_top =
        ok (hw1, root', scratch', pt1', pt2') ∧
      hw1.cr3 = UScalar.cast .U32 (⟨(hw.bootFrames 0).bv <<< 12⟩ : Std.U64) ∧
      hw1.cr0 = ((hw.cr0 ||| 0x8000_0000#u32) ||| 0x0001_0000#u32) ∧
      hw1.cr4 = hw.cr4 ∧ hw1.tlb = (fun _ => none) ∧ hw1.eferLma = hw.eferLma ∧
      hw1.refs = hw.refs ∧ hw1.zeroFrame = hw.zeroFrame ∧
      hw1.isShared = hw.isShared ∧ hw1.kernelFrames = hw.kernelFrames ∧
      hw1.machine = hw.machine ∧
      (∀ i (hi : i < 1024),
        hw1.ram (hw.bootFrames 0).bv i =
          BitVec.setWidth 64 (root'.val[i]'(by rw [Array.length_eq]; exact hi)).bv) ∧
      ((∀ f i, (hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
        ∀ f i, (hw1.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) ∧
      root'.val[768]'(by rw [Array.length_eq]; scalar_tac) =
        ⟨BitVec.setWidth 32 (((hw.bootFrames 0).bv <<< 12) ||| 3#64)⟩ ∧
      root'.val[770]'(by rw [Array.length_eq]; scalar_tac) =
        ⟨BitVec.setWidth 32 (((hw.bootFrames 2).bv <<< 12) ||| 3#64)⟩ ∧
      root'.val[771]'(by rw [Array.length_eq]; scalar_tac) =
        ⟨BitVec.setWidth 32 (((hw.bootFrames 3).bv <<< 12) ||| 3#64)⟩ ∧
      (∀ i (hi : 1 ≤ i ∧ i < 768),
        root'.val[i]'(by rw [Array.length_eq]; scalar_tac) = 0#u32) := by
  unfold arch_x86_core.boot_paging.enable_legacy
         arch_x86_core.x86_defs.cr0.PG arch_x86_core.x86_defs.cr0.WP
  have hdiv : ∃ kp_u : Std.Usize,
      (kernel_phys / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok kp_u ∧
      kp_u.val = kernel_phys.val / 4096 := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE
    rcases UScalar.div_spec (x := kernel_phys) (y := 4096#usize) (by scalar_tac) with ⟨c, hc, hcv⟩
    exact ⟨c, hc, by scalar_tac⟩
  rcases hdiv with ⟨kp_u, hdiv_eq, hkp_u⟩
  rw [hdiv_eq, result_bind_ok]; simp only [lift, Std.bind_ok]
  rcases enable_legacy_loop0_ok 1024 0#usize 1024#usize scratch (by scalar_tac) (by scalar_tac) with ⟨sc1, hsc1⟩
  rw [hsc1, result_bind_ok]
  rcases enable_legacy_loop1_ok 256 0#usize 256#usize pt1 (by scalar_tac) (by scalar_tac) with ⟨p1, hp1⟩
  rw [hp1, result_bind_ok]
  have hbkp : arch_x86_core.boot_paging.BOOT_KERNEL_PAGES = ok 1280#usize := by
    unfold arch_x86_core.boot_paging.BOOT_KERNEL_PAGES
    rcases usize_add_ok 256#usize 1024#usize (by scalar_tac) with ⟨c, hc, hcv⟩
    rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
  rw [hbkp, result_bind_ok]
  let n := core.cmp.impls.OrdUsize.min kernel_pages 1280#usize
  have hn_le : n.val ≤ 1280 := by
    dsimp only [n, core.cmp.impls.OrdUsize.min]; split_ifs <;> scalar_tac
  have hkp' : (UScalar.cast .U64 kp_u).val + 1280 ≤ UScalar.max .U64 := by
    have hlt64 : kernel_phys.val < 2 ^ 64 := by
      have hb := kernel_phys.hBounds
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb] at hb; omega)
    have hlt52 : kp_u.val < 2 ^ 52 := by omega
    scalar_tac
  rcases enable_legacy_loop2_ok n.val 0#usize n p1 pt2 (UScalar.cast .U64 kp_u)
      (by scalar_tac) hn_le hkp' with ⟨p1', p2', hp2⟩
  rw [hp2, result_bind_ok2]
  -- Evaluate the 5 `boot_table_page` calls directly via `GenericHw.hardwareInst`
  let stepRam := fun (r : BitVec 64 → Nat → BitVec 64) (pg : Std.U64)
      (arr : Array arch_x86_core.paging.Entry32 1024#usize) =>
    fun f i =>
      if f = pg.bv then
        if hi : i < (Array.to_slice arr).val.length then
          EntryModel.toRaw ((Array.to_slice arr).val[i]'hi)
        else 0#64
      else r f i
  have hstep_hi : ∀ r pg arr,
      (∀ f i, (r f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
      ∀ f i, (stepRam r pg arr f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by
    intro r pg arr hr f i
    dsimp only [stepRam]; split_ifs
    · change (BitVec.setWidth 64 _ &&& 0xFFFF_FFFF_0000_0000#64) = 0#64
      generalize ((Array.to_slice arr).val[i]'_).bv = x; clear * -; bv_decide
    · clear * -; bv_decide
    · exact hr f i
  have hstep_bt : ∀ (h : GenericHw arch_x86_core.paging.Entry32)
      (arr : Array arch_x86_core.paging.Entry32 1024#usize),
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32).boot_table_page h (Array.to_slice arr) kernel_phys =
        ok (h.bootFrames h.bootTableIdx, { h with ram := stepRam h.ram (h.bootFrames h.bootTableIdx) arr,
                                                  bootTableIdx := h.bootTableIdx + 1 }) :=
    fun _ _ => rfl
  let hw_a : GenericHw arch_x86_core.paging.Entry32 :=
    { hw with ram := stepRam hw.ram (hw.bootFrames 0) root, bootTableIdx := 1 }
  let hw_b : GenericHw arch_x86_core.paging.Entry32 :=
    { hw_a with ram := stepRam hw_a.ram (hw.bootFrames 1) sc1, bootTableIdx := 2 }
  let hw_c : GenericHw arch_x86_core.paging.Entry32 :=
    { hw_b with ram := stepRam hw_b.ram (hw.bootFrames 2) p1', bootTableIdx := 3 }
  let hw_d : GenericHw arch_x86_core.paging.Entry32 :=
    { hw_c with ram := stepRam hw_c.ram (hw.bootFrames 3) p2', bootTableIdx := 4 }
  let hw_e : GenericHw arch_x86_core.paging.Entry32 :=
    { hw_d with ram := stepRam hw_d.ram (hw.bootFrames 4) pt_top, bootTableIdx := 5 }
  have hb0 : (GenericHw.hardwareInst arch_x86_core.paging.Entry32).boot_table_page hw (Array.to_slice root) kernel_phys =
      ok (hw.bootFrames 0, hw_a) := by rw [hstep_bt, hidx0]
  have hb1 : (GenericHw.hardwareInst arch_x86_core.paging.Entry32).boot_table_page hw_a (Array.to_slice sc1) kernel_phys =
      ok (hw.bootFrames 1, hw_b) := rfl
  have hb2 : (GenericHw.hardwareInst arch_x86_core.paging.Entry32).boot_table_page hw_b (Array.to_slice p1') kernel_phys =
      ok (hw.bootFrames 2, hw_c) := rfl
  have hb3 : (GenericHw.hardwareInst arch_x86_core.paging.Entry32).boot_table_page hw_c (Array.to_slice p2') kernel_phys =
      ok (hw.bootFrames 3, hw_d) := rfl
  have hb4 : (GenericHw.hardwareInst arch_x86_core.paging.Entry32).boot_table_page hw_d (Array.to_slice pt_top) kernel_phys =
      ok (hw.bootFrames 4, hw_e) := rfl
  rw [hb0, result_bind_ok2, hb1, result_bind_ok2, hb2, result_bind_ok2,
      hb3, result_bind_ok2, hb4, result_bind_ok2]
  rw [entry32_new_val (hw.bootFrames 1), result_bind_ok]
  rcases array_update_val_spec root 0#usize _ (by scalar_tac) with ⟨r1, hr1, hr1v⟩
  rw [hr1, result_bind_ok, entry32_new_val (hw.bootFrames 0), result_bind_ok]
  rcases array_update_val_spec r1 768#usize _ (by scalar_tac) with ⟨r2, hr2, hr2v⟩
  rw [hr2, result_bind_ok, entry32_new_val (hw.bootFrames 2), result_bind_ok]
  rcases array_update_val_spec r2 770#usize _ (by scalar_tac) with ⟨r3, hr3, hr3v⟩
  rw [hr3, result_bind_ok, entry32_new_val (hw.bootFrames 3), result_bind_ok]
  rcases array_update_val_spec r3 771#usize _ (by scalar_tac) with ⟨r4, hr4, hr4v⟩
  rw [hr4, result_bind_ok, entry32_new_val (hw.bootFrames 4), result_bind_ok]
  rcases array_update_val_spec r4 1023#usize _ (by scalar_tac) with ⟨r5, hr5, hr5v⟩
  rw [hr5, result_bind_ok]
  let hw_f : GenericHw arch_x86_core.paging.Entry32 :=
    { hw_e with ram := stepRam hw_e.ram (hw.bootFrames 0) r5 }
  have hcm : (GenericHw.hardwareInst arch_x86_core.paging.Entry32).commit_boot_table
      hw_e (hw.bootFrames 0) (Array.to_slice r5) = ok hw_f := rfl
  rw [hcm, result_bind_ok]
  have hsh12 : (hw.bootFrames 0 <<< 12#i32 : Result Std.U64) = ok ⟨(hw.bootFrames 0).bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hpg_sh : (1#u32 <<< 31#i32 : Result Std.U32) = ok 0x8000_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hwp_sh : (1#u32 <<< 16#i32 : Result Std.U32) = ok 0x0001_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, hsh12, hpg_sh, hwp_sh]
  refine ⟨_, r5, sc1, p1', p2', rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro i hi
    have hlen : i < (Array.to_slice r5).val.length := by
      simp [Array.to_slice, Array.length_eq, hi]
    dsimp only [hw_f, stepRam]; simp only [↓reduceIte, hlen, ↓reduceDIte]
    simp [Array.to_slice, EntryModel.toRaw]
  · intro hhi
    exact hstep_hi _ _ r5 (hstep_hi _ _ pt_top (hstep_hi _ _ p2' (hstep_hi _ _ p1' (hstep_hi _ _ sc1 (hstep_hi _ _ root hhi)))))
  · simp [hr5v, hr4v, hr3v, hr2v, hr1v, List.getElem_set]
  · simp [hr5v, hr4v, hr3v, hr2v, hr1v, List.getElem_set]
  · simp [hr5v, hr4v, hr3v, hr2v, hr1v, List.getElem_set]
  · intro i ⟨hi1, hi2⟩
    simp only [hr5v, hr4v, hr3v, hr2v, hr1v]
    rw [List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac)]
    exact hroot0 i (by omega)

-- PAE `enable_pae` loops

private lemma low_entry64_ok (j : Std.Usize) :
    ∃ e : arch_x86_core.paging.Entry64,
      arch_x86_core.boot_paging.low_entry
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry j = ok e := by
  unfold arch_x86_core.boot_paging.low_entry
  have hsh : (UScalar.cast .U64 j <<< 12#i32 : Result Std.U64) = ok ⟨(UScalar.cast .U64 j).bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hsh0 : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hcd : arch_x86_core.paging.flags.CACHE_DISABLE = ok 16#u64 := by
    unfold arch_x86_core.paging.flags.CACHE_DISABLE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [lift, Std.bind_ok, hsh, hsh0, hsh1, hcd, ↓reduceIte, Bool.false_eq_true,
             arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
             arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw]
  split_ifs <;> exact ⟨_, rfl⟩

private lemma enable_pae_loop0_ok :
    ∀ (k : Nat) (s e : Std.Usize) (pt : Array arch_x86_core.paging.Entry64 512#usize),
      e.val - s.val = k → e.val ≤ 512 →
      ∃ pt',
        arch_x86_core.boot_paging.enable_pae_loop0 { start := s, «end» := e } pt = ok pt'
  | 0, s, e, pt, hk, _ => by
    rw [arch_x86_core.boot_paging.enable_pae_loop0]
    rw [range_next_done s e (by omega), result_bind_ok2]; exact ⟨pt, rfl⟩
  | k + 1, s, e, pt, hk, he => by
    rw [arch_x86_core.boot_paging.enable_pae_loop0]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]; dsimp only
    rcases usize_add_ok 512#usize s (by scalar_tac) with ⟨i1, hi1, _⟩
    rw [hi1, result_bind_ok]; simp only [lift, Std.bind_ok]
    rw [entry64_new_val, result_bind_ok]
    rcases array_update_ok pt s _ (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact enable_pae_loop0_ok k s1 e a (by omega) he

private lemma enable_pae_loop1_ok :
    ∀ (k : Nat) (s e : Std.Usize) (pt : Array arch_x86_core.paging.Entry64 512#usize),
      e.val - s.val = k → e.val ≤ 256 →
      ∃ pt',
        arch_x86_core.boot_paging.enable_pae_loop1 { start := s, «end» := e } pt = ok pt'
  | 0, s, e, pt, hk, _ => by
    rw [arch_x86_core.boot_paging.enable_pae_loop1]
    rw [range_next_done s e (by omega), result_bind_ok2]; exact ⟨pt, rfl⟩
  | k + 1, s, e, pt, hk, he => by
    rw [arch_x86_core.boot_paging.enable_pae_loop1]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]; dsimp only
    rcases low_entry64_ok s with ⟨ent, hent⟩
    rw [hent, result_bind_ok]
    rcases array_update_ok pt s ent (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact enable_pae_loop1_ok k s1 e a (by omega) he

private lemma enable_pae_loop2_ok :
    ∀ (m : Nat) (s e : Std.Usize)
      (pt1 pt2 pt3 : Array arch_x86_core.paging.Entry64 512#usize) (kpage : Std.U64),
      e.val - s.val = m → e.val ≤ 1280 → kpage.val + 1280 ≤ UScalar.max .U64 →
      ∃ pt1' pt2' pt3',
        arch_x86_core.boot_paging.enable_pae_loop2 { start := s, «end» := e } pt1 pt2 pt3 kpage =
          ok (pt1', pt2', pt3')
  | 0, s, e, pt1, pt2, pt3, kpage, hm, _, _ => by
    rw [arch_x86_core.boot_paging.enable_pae_loop2]
    rw [range_next_done s e (by omega), result_bind_ok2]; exact ⟨pt1, pt2, pt3, rfl⟩
  | m + 1, s, e, pt1, pt2, pt3, kpage, hm, he, hkp => by
    rw [arch_x86_core.boot_paging.enable_pae_loop2]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]; simp only [lift, Std.bind_ok]
    have hcast_lt : (UScalar.cast .U64 s).val < 1280 := by scalar_tac
    rcases u64_add_ok kpage (UScalar.cast .U64 s) (by omega) with ⟨pg, hpg, _⟩
    rw [hpg, result_bind_ok, entry64_new_val, result_bind_ok]
    by_cases hlt1 : s < 256#usize
    · simp only [hlt1, ↓reduceIte]
      rcases usize_add_ok 256#usize s (by scalar_tac) with ⟨idx, hidx, _⟩
      rw [hidx, result_bind_ok]
      rcases array_update_ok pt1 idx _ (by scalar_tac) with ⟨a, ha⟩
      rw [ha, result_bind_ok]
      exact enable_pae_loop2_ok m s1 e a pt2 pt3 kpage (by omega) he hkp
    · simp only [hlt1, ↓reduceIte]
      rcases usize_add_ok 256#usize 512#usize (by scalar_tac) with ⟨lim2, hlim2, hlim2v⟩
      rw [hlim2, result_bind_ok]
      by_cases hlt2 : s < lim2
      · simp only [hlt2, ↓reduceIte]
        rcases usize_sub_ok s 256#usize (by scalar_tac) with ⟨idx, hidx, _⟩
        rw [hidx, result_bind_ok]
        rcases array_update_ok pt2 idx _ (by scalar_tac) with ⟨a, ha⟩
        rw [ha, result_bind_ok]
        exact enable_pae_loop2_ok m s1 e pt1 a pt3 kpage (by omega) he hkp
      · simp only [hlt2, ↓reduceIte]
        rcases usize_sub_ok s 256#usize (by scalar_tac) with ⟨i3, hi3, hi3v⟩
        rw [hi3, result_bind_ok]
        rcases usize_sub_ok i3 512#usize (by scalar_tac) with ⟨i4, hi4, hi4v⟩
        rw [hi4, result_bind_ok]
        rcases array_update_ok pt3 i4 _ (by scalar_tac) with ⟨a, ha⟩
        rw [ha, result_bind_ok]
        exact enable_pae_loop2_ok m s1 e pt1 pt2 a kpage (by omega) he hkp

private lemma enable_pae_loop3_ok :
    ∀ (k : Nat) (s e : Std.Usize) (scratch : Array arch_x86_core.paging.Entry64 512#usize),
      e.val - s.val = k → e.val ≤ 512 →
      ∃ scratch',
        arch_x86_core.boot_paging.enable_pae_loop3 { start := s, «end» := e } scratch = ok scratch'
  | 0, s, e, sc, hk, _ => by
    rw [arch_x86_core.boot_paging.enable_pae_loop3]
    rw [range_next_done s e (by omega), result_bind_ok2]; exact ⟨sc, rfl⟩
  | k + 1, s, e, sc, hk, he => by
    rw [arch_x86_core.boot_paging.enable_pae_loop3]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]; simp only [lift, Std.bind_ok]
    rw [entry64_new_val, result_bind_ok]
    rcases array_update_ok sc s _ (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact enable_pae_loop3_ok k s1 e a (by omega) he

-- Construct `GenericInv` directly from boot tables (empty user space after `remove_identity_mapping`)

private lemma genericInv_of_boot_legacy
    (hw : GenericHw arch_x86_core.paging.Entry32)
    (htlb : hw.tlb = fun _ => none)
    (hpae : hw.paeEnabled = false)
    (hpg : (hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32)
    (hhi : ∀ f i, (hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64)
    (hrefs : ∀ f, hw.refs f < 2 ^ 32)
    (hrz : hw.rootFrame ≠ hw.zeroFrame) (hr0 : hw.rootFrame ≠ 0#64)
    (hrs : hw.isShared hw.rootFrame = false) (hrk : hw.kernelFrames hw.rootFrame = false)
    (hself : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
      (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame)
    (huser0 : ∀ k, k < 768 → EntryModel.isPresent (hw.ram hw.rootFrame k) = false) :
    GenericInv hw := by
  have hno_user : ∀ idx, idx < 786432 →
      EntryModel.isPresent (userPde hw idx) = true → False := by
    intro idx hidx hpr
    have hup : userPde hw idx = hw.ram hw.rootFrame (idx / 1024) := by
      unfold userPde; simp [EntryModel.isPae]
    rw [hup, huser0 (idx / 1024) (by omega)] at hpr; cases hpr
  exact {
    walk_leaf_slot := fun idx _ hidx hpr => (hno_user idx hidx hpr).elim
    ram_hi_zero := fun _ => hhi
    pt_not_root := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_pd := fun idx _ hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_zero := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_shared := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_data := fun idx _ hidx _ hpr => (hno_user idx hidx hpr).elim
    pt_unique := fun idx _ hidx _ _ hpr => (hno_user idx hidx hpr).elim
    refs_lt_max := hrefs
    root_not_zero := hrz
    root_ne_null := hr0
    pt_ne_null := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    root_not_shared := hrs
    root_not_data := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    legacy_root_self := fun _ => hself
    pae_root_self := fun h => by simp [EntryModel.isPae] at h
    pae_pd_not_root := fun h => by simp [EntryModel.isPae] at h
    pae_phys_bits := fun h => by simp [EntryModel.isPae] at h
    cr4_pae_matches := hpae
    cr0_pg_on := hpg
    tlb_coherent := fun _ _ _ _ h => by simp [htlb] at h
    kernel_not_root := hrk
    kernel_not_pt := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    kernel_not_data := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pae_pml4_mapped := fun h => by simp [EntryModel.isPae] at h
    pae_pml4_disjoint := fun h => by simp [EntryModel.isPae] at h
    pae_cr3_valid := fun h => by simp [EntryModel.isPae] at h
  }

private lemma genericInv_of_boot_pae
    (hw : GenericHw arch_x86_core.paging.Entry64)
    (htlb : hw.tlb = fun _ => none)
    (hpae : hw.paeEnabled = true)
    (hpg : (hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32)
    (hrefs : ∀ f, hw.refs f < 2 ^ 32)
    (hrz : hw.rootFrame ≠ hw.zeroFrame) (hr0 : hw.rootFrame ≠ 0#64)
    (hrs : hw.isShared hw.rootFrame = false) (hrk : hw.kernelFrames hw.rootFrame = false)
    (hpb : 32 ≤ hw.machine.caps.physical_bits.val ∧ hw.machine.caps.physical_bits.val ≤ 52 ∧
      (hw.ram hw.rootFrame 3 &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< hw.machine.caps.physical_bits.val))
    (hself : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (huser0 : ∀ k, k < 3 → hw.ram hw.rootFrame k = 0#64)
    (hpml4 : present64 (hw.ram hw.rootFrame 5) = true ∧
      (hw.ram hw.rootFrame 5 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame 5) ≠ hw.rootFrame ∧
      frame64 (hw.ram hw.rootFrame 5) ≠ hw.zeroFrame ∧
      hw.isShared (frame64 (hw.ram hw.rootFrame 5)) = false ∧
      hw.kernelFrames (frame64 (hw.ram hw.rootFrame 5)) = false)
    (hcr3 : hw.cr3Frame ≠ frame64 (hw.ram hw.rootFrame 6) ∧
      if hw.eferLma then
        hw.cr3Frame = frame64 (hw.ram hw.rootFrame 5) ∧
        present64 (hw.ram hw.cr3Frame 0) = true ∧
        (hw.ram hw.cr3Frame 0 &&& 0x2#64) ≠ 0#64 ∧
        (hw.ram hw.cr3Frame 0 &&& 0x4#64) ≠ 0#64 ∧
        (hw.ram hw.cr3Frame 0 &&& 0x8000_0000_0000_0000#64) = 0#64
      else
        hw.kernelFrames hw.cr3Frame = true) :
    GenericInv hw := by
  have hno_user : ∀ idx, idx < 786432 →
      EntryModel.isPresent (userPde hw idx) = true → False := by
    intro idx hidx hpr
    have hup : userPde hw idx = 0#64 := by
      unfold userPde
      simp only [EntryModel.isPae, ↓reduceIte, huser0 (idx / 262144) (by omega), present64]
      rfl
    rw [hup] at hpr; simp [EntryModel.isPresent] at hpr
  exact {
    walk_leaf_slot := fun idx _ hidx hpr => (hno_user idx hidx hpr).elim
    ram_hi_zero := fun h => by simp [EntryModel.isPae] at h
    pt_not_root := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_pd := fun idx _ hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_zero := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_shared := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pt_not_data := fun idx _ hidx _ hpr => (hno_user idx hidx hpr).elim
    pt_unique := fun idx _ hidx _ _ hpr => (hno_user idx hidx hpr).elim
    refs_lt_max := hrefs
    root_not_zero := hrz
    root_ne_null := hr0
    pt_ne_null := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    root_not_shared := hrs
    root_not_data := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    legacy_root_self := fun h => by simp [EntryModel.isPae] at h
    pae_root_self := fun _ => hself
    pae_pd_not_root := fun _ k hk => by rw [huser0 k hk]; simp [frame64]; exact hr0.symm
    pae_phys_bits := fun _ => ⟨hpb.1, hpb.2.1, fun k hk => by
      by_cases hk3 : k = 3
      · subst hk3; exact hpb.2.2
      · rw [huser0 k (by omega)]
        have hpos : (1#64 <<< hw.machine.caps.physical_bits.val).toNat > 0 := by
          simp only [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, Nat.shiftLeft_eq, one_mul, Nat.mod_self]
          have h1mod : 1 % 2 ^ 64 = 1 := by decide
          rw [h1mod, one_mul]
          have : 2 ^ hw.machine.caps.physical_bits.val < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) (by omega)
          rw [Nat.mod_eq_of_lt this]; exact Nat.two_pow_pos _
        exact BitVec.lt_def.mpr (by simpa using hpos)⟩
    cr4_pae_matches := hpae
    cr0_pg_on := hpg
    tlb_coherent := fun _ _ _ _ h => by simp [htlb] at h
    kernel_not_root := hrk
    kernel_not_pt := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    kernel_not_data := fun idx hidx hpr => (hno_user idx hidx hpr).elim
    pae_pml4_mapped := fun _ => ⟨hpml4.1, hpml4.2.1⟩
    pae_pml4_disjoint := fun _ =>
      ⟨hpml4.2.2.1, hpml4.2.2.2.1, hpml4.2.2.2.2.1, hpml4.2.2.2.2.2,
       fun k hk hpr => by rw [huser0 k hk] at hpr; simp [present64] at hpr,
       fun idx hidx hpr => (hno_user idx hidx hpr).elim⟩
    pae_cr3_valid := fun _ => hcr3
  }

-- Helper: `checkPerm32` / `checkPerm64` for Ring-0 read/write on present+writable entry

private lemma checkPerm32_r0 (e : BitVec 32) (acc : Access)
    (hp : present32 e = true) (hw : (BitVec.setWidth 64 e &&& 0x2#64) ≠ 0#64)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    checkPerm32 e acc = true := by
  unfold checkPerm32
  have h1 : (e &&& 1#32) ≠ 0#32 := by simpa [present32] using hp
  have h2 : (e &&& 2#32) ≠ 0#32 := by
    intro h; apply hw; generalize e = x at h ⊢; bv_decide
  rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, h1, h2]

private lemma checkPerm64_r0 (e : BitVec 64) (acc : Access)
    (hp : present64 e = true) (hw : (e &&& 0x2#64) ≠ 0#64)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    checkPerm64 e acc = true := by
  unfold checkPerm64
  have h1 : (e &&& 1#64) ≠ 0#64 := by simpa [present64] using hp
  rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, h1, hw]

-- Legacy boot recursive walk for root slots (`0xC030_0000 + k*4`) and kernel leaf slots (`770..771`)

private lemma walk_legacy_root_slot
    (hw : GenericHw arch_x86_core.paging.Entry32) (k : Nat) (acc : Access)
    (htlb : hw.tlb = fun _ => none) (hpae : hw.paeEnabled = false)
    (hk : k < 1024)
    (hself : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
      (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) acc =
      some (hw.rootFrame, BitVec.ofNat 12 (k * 4)) := by
  unfold GenericHw.mmuTranslate GenericHw.hwWalk
  simp only [htlb, hpae, Bool.false_eq_true, ↓reduceIte]
  rw [walkLegacy_eq]; unfold GenericHw.physMem
  have hlt : 3221225472 + (786432 + k) * 4 < 2 ^ 32 := by omega
  have hhi : (BitVec.ofNat 32 (3221225472 + (786432 + k) * 4) >>> 22).toNat = 768 := by
    simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hlt]; omega
  have hlo : ((BitVec.ofNat 32 (3221225472 + (786432 + k) * 4) >>> 12) &&& 0x3FF#32).toNat = 768 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt,
        Nat.shiftRight_eq_div_pow, show (0x3FF#32).toNat = 2 ^ 10 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]; omega
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) = BitVec.ofNat 12 (k * 4) := by
    apply BitVec.eq_of_toNat_eq; simp [Nat.mod_eq_of_lt hlt]; omega
  have hcp : checkPerm32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) acc = true := by
    refine checkPerm32_r0 _ acc hself.1 ?_ hacc
    have := hself.2.1; generalize hw.ram hw.rootFrame 768 = r at this ⊢; bv_decide
  have hsf : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by
    simpa using hself.2.2
  simp [hhi, hlo, hoff, hcp, hsf]

private lemma walk_legacy_kernel_leaf
    (hw : GenericHw arch_x86_core.paging.Entry32) (slot : Nat) (acc : Access)
    (htlb : hw.tlb = fun _ => none) (hpae : hw.paeEnabled = false)
    (hslot_lo : 788480 ≤ slot) (hslot_hi : slot < 790528)
    (hself : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
      (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame)
    (hpt : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame (slot / 1024))) = true ∧
      (hw.ram hw.rootFrame (slot / 1024) &&& 0x2#64) ≠ 0#64)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + slot * 4)) acc =
      some (BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame (slot / 1024)))),
            BitVec.ofNat 12 ((slot % 1024) * 4)) := by
  unfold GenericHw.mmuTranslate GenericHw.hwWalk
  simp only [htlb, hpae, Bool.false_eq_true, ↓reduceIte]
  rw [walkLegacy_eq]; unfold GenericHw.physMem
  have hlt : 3221225472 + slot * 4 < 2 ^ 32 := by omega
  have hhi : (BitVec.ofNat 32 (3221225472 + slot * 4) >>> 22).toNat = 768 := by
    simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hlt]; omega
  have hlo : ((BitVec.ofNat 32 (3221225472 + slot * 4) >>> 12) &&& 0x3FF#32).toNat = slot / 1024 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt,
        Nat.shiftRight_eq_div_pow, show (0x3FF#32).toNat = 2 ^ 10 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]; omega
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + slot * 4)) = BitVec.ofNat 12 ((slot % 1024) * 4) := by
    apply BitVec.eq_of_toNat_eq; simp [Nat.mod_eq_of_lt hlt]; omega
  have hcp1 : checkPerm32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) acc = true := by
    refine checkPerm32_r0 _ acc hself.1 ?_ hacc
    have := hself.2.1; generalize hw.ram hw.rootFrame 768 = r at this ⊢; bv_decide
  have hcp2 : checkPerm32 (BitVec.setWidth 32 (hw.ram hw.rootFrame (slot / 1024))) acc = true := by
    refine checkPerm32_r0 _ acc hpt.1 ?_ hacc
    have := hpt.2; generalize hw.ram hw.rootFrame (slot / 1024) = r at this ⊢; bv_decide
  have hsf : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by
    simpa using hself.2.2
  simp [hhi, hlo, hoff, hcp1, hcp2, hsf]

-- PAE boot recursive walk for root slots (`0xC060_0000 + k*8`), pml4[0] (`0xC060_5000`), and kernel leaf slots (`5..7`)

private lemma walk_pae_root_slot
    (hw : GenericHw arch_x86_core.paging.Entry64) (k : Nat) (acc : Access)
    (htlb : hw.tlb = fun _ => none) (hpae : hw.paeEnabled = true)
    (hk : k < 512)
    (hself : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc =
      some (hw.rootFrame, BitVec.ofNat 12 (k * 8)) := by
  unfold GenericHw.mmuTranslate GenericHw.hwWalk
  simp only [htlb, hpae, ↓reduceIte]
  unfold walkNormalRootMem GenericHw.physMem
  have hlt : 3221225472 + (787968 + k) * 8 < 2 ^ 32 := by omega
  have hp : (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) >>> 30).toNat = 3 := by
    simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hlt]; omega
  have hd : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) >>> 21) &&& 0x1FF#32).toNat = 3 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt,
        Nat.shiftRight_eq_div_pow, show (0x1FF#32).toNat = 2 ^ 9 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]; omega
  have ht : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) >>> 12) &&& 0x1FF#32).toNat = 3 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt,
        Nat.shiftRight_eq_div_pow, show (0x1FF#32).toNat = 2 ^ 9 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]; omega
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) = BitVec.ofNat 12 (k * 8) := by
    apply BitVec.eq_of_toNat_eq; simp [Nat.mod_eq_of_lt hlt]; omega
  have hcp : checkPerm64 (hw.ram hw.rootFrame 3) acc = true :=
    checkPerm64_r0 _ acc hself.1 hself.2.1 hacc
  simp only [hp, hd, ht, hoff, hcp, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hself.2.2]

private lemma walk_pae_kernel_leaf
    (hw : GenericHw arch_x86_core.paging.Entry64) (slot : Nat) (acc : Access)
    (htlb : hw.tlb = fun _ => none) (hpae : hw.paeEnabled = true)
    (hslot_lo : 788992 ≤ slot) (hslot_hi : slot < 790528)
    (hself : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hpt : present64 (hw.ram hw.rootFrame ((slot / 512) % 512)) = true ∧
      (hw.ram hw.rootFrame ((slot / 512) % 512) &&& 0x2#64) ≠ 0#64)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + slot * 8)) acc =
      some (frame64 (hw.ram hw.rootFrame ((slot / 512) % 512)),
            BitVec.ofNat 12 ((slot % 512) * 8)) := by
  unfold GenericHw.mmuTranslate GenericHw.hwWalk
  simp only [htlb, hpae, ↓reduceIte]
  unfold walkNormalRootMem GenericHw.physMem
  have hlt : 3221225472 + slot * 8 < 2 ^ 32 := by omega
  have hp : (BitVec.ofNat 32 (3221225472 + slot * 8) >>> 30).toNat = 3 := by
    simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hlt]; omega
  have hd : ((BitVec.ofNat 32 (3221225472 + slot * 8) >>> 21) &&& 0x1FF#32).toNat = 3 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt,
        Nat.shiftRight_eq_div_pow, show (0x1FF#32).toNat = 2 ^ 9 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]; omega
  have ht : ((BitVec.ofNat 32 (3221225472 + slot * 8) >>> 12) &&& 0x1FF#32).toNat = (slot / 512) % 512 := by
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt,
        Nat.shiftRight_eq_div_pow, show (0x1FF#32).toNat = 2 ^ 9 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod]; omega
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + slot * 8)) = BitVec.ofNat 12 ((slot % 512) * 8) := by
    apply BitVec.eq_of_toNat_eq; simp [Nat.mod_eq_of_lt hlt]; omega
  have hcp1 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true :=
    checkPerm64_r0 _ acc hself.1 hself.2.1 hacc
  have hcp2 : checkPerm64 (hw.ram hw.rootFrame ((slot / 512) % 512)) acc = true :=
    checkPerm64_r0 _ acc hpt.1 hpt.2 hacc
  simp only [hp, hd, ht, hoff, hcp1, hcp2, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hself.2.2]

-- Generic `slot_address` for any slot `< 790528` (covers all kernel-image & root boot slots)

private lemma slot_address_boot_eq {E : Type} [EntryModel E] (index : Std.Usize) (hidx : index.val < 790528) :
    ∃ addr : Std.Usize,
      arch_x86_core.live_paging.slot_address (EntryModel.inst (E := E)) index = ok addr ∧
      addr.val = 3221225472 + index.val * EntryModel.entryBytes E := by
  have hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE; rfl
  have hadd : ∀ (a b c : Std.Usize), a.val + b.val = c.val →
      a.val + b.val < 2 ^ UScalarTy.Usize.numBits → (a + b : Result Std.Usize) = ok c := by
    intro a b c h1 h2
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with h
    · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  have hmul : ∀ (a b c : Std.Usize), a.val * b.val = c.val →
      a.val * b.val < 2 ^ UScalarTy.Usize.numBits → (a * b : Result Std.Usize) = ok c := by
    intro a b c h1 h2
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with h
    · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  let eb : Std.Usize := if EntryModel.isPae (E := E) then 8#usize else 4#usize
  have heb_val : eb.val = EntryModel.entryBytes E := by
    dsimp only [eb, EntryModel.entryBytes]; cases EntryModel.isPae (E := E) <;> scalar_tac
  have hprod_lt : index.val * eb.val < 2 ^ UScalarTy.Usize.numBits := by
    rw [heb_val]; unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac
  let prod : Std.Usize := UScalar.ofNat (index.val * eb.val) (by
    rw [heb_val]; unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac)
  have hm2 := hmul index eb prod (by simp [prod]) hprod_lt
  have hsum_lt : 3221225472 + prod.val < 2 ^ UScalarTy.Usize.numBits := by
    have : prod.val = index.val * eb.val := by simp [prod]
    rw [this, heb_val]; unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac
  let addr : Std.Usize := UScalar.ofNat (3221225472 + prod.val) (by
    have : prod.val = index.val * eb.val := by simp [prod]
    rw [this, heb_val]; unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac)
  have ha := hadd 3221225472#usize prod addr (by simp [addr]) hsum_lt
  refine ⟨addr, ?_, ?_⟩
  · unfold arch_x86_core.live_paging.slot_address arch_x86_core.x86_defs.NUM_PAGES
           arch_x86_core.x86_defs.PAGE_TABLE_BASE
    have hnum : (1#usize <<< 20#i32 : Result Std.Usize) = ok 1048576#usize := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        simp [UScalarTy.numBits, hnb] <;>
        apply UScalar.eq_of_val_eq <;>
        simp [UScalar.val, hnb]
    have hlt : index < 1048576#usize := by change index.val < 1048576; omega
    have hdiv : (4096#usize / (UScalar.ofNat (EntryModel.epp E) (by
        unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> scalar_tac) : Std.Usize) : Result Std.Usize) = ok eb := by
      simp only [HDiv.hDiv, UScalar.div]
      have hne0 : (((UScalar.ofNat (EntryModel.epp E) (by
          unfold EntryModel.epp; cases EntryModel.isPae (E := E) <;> scalar_tac) : Std.Usize).bv != 0) = true) := by
        simp only [bne_iff_ne, ne_eq]
        intro h0; have := congrArg BitVec.toNat h0
        change (UScalar.ofNat (EntryModel.epp E) _ : Std.Usize).val = 0 at this
        cases hp : EntryModel.isPae (E := E) <;> simp [EntryModel.epp, hp] at this
      simp only [hne0, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
      change 4096 / EntryModel.epp E = eb.val
      dsimp only [eb, EntryModel.epp]; cases EntryModel.isPae (E := E) <;> simp
    rw [hnum, result_bind_ok]
    simp only [massert, hlt, ↓reduceIte, Std.bind_ok, EntryModel.epp_eq, hpg, hdiv, hm2, ha]
  · simp [addr, prod, heb_val]

private lemma load_swap_legacy_of_walk
    (hw : GenericHw arch_x86_core.paging.Entry32) (slot : Std.Usize) (newE : arch_x86_core.paging.Entry32)
    (targetF : BitVec 64) (wordIdx : Nat)
    (hpae : hw.paeEnabled = false) (hidx : slot.val < 790528) (hword : wordIdx < 1024)
    (hwr : hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + slot.val * 4)) ring0Read =
      some (targetF, BitVec.ofNat 12 (wordIdx * 4)))
    (hww : hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + slot.val * 4)) ring0Write =
      some (targetF, BitVec.ofNat 12 (wordIdx * 4))) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry32) hw slot =
      ok ⟨BitVec.setWidth 32 (hw.ram targetF wordIdx)⟩ ∧
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry32) hw slot newE =
      ok (⟨BitVec.setWidth 32 (hw.ram targetF wordIdx)⟩,
          { hw with ram := fun f i => if f = targetF ∧ i = wordIdx then BitVec.setWidth 64 newE.bv else hw.ram f i }) := by
  rcases slot_address_boot_eq (E := arch_x86_core.paging.Entry32) slot hidx with ⟨addr, haddr, haddr_v⟩
  have hva : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + slot.val * 4) := by
    apply BitVec.eq_of_toNat_eq
    have hav : addr.bv.toNat = 3221225472 + slot.val * 4 := by
      simpa [EntryModel.entryBytes, EntryModel.isPae] using haddr_v
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat, hav]
  have hoff : (BitVec.ofNat 12 (wordIdx * 4)).toNat / 4 = wordIdx := by
    have : wordIdx * 4 < 4096 := by omega
    simp [Nat.mod_eq_of_lt this]
  have hload32 : (GenericHw.x86Inst arch_x86_core.paging.Entry32).load core.marker.CopyU32 hw addr =
      ok ⟨BitVec.setWidth 32 (hw.ram targetF wordIdx)⟩ := by
    dsimp only [GenericHw.x86Inst]
    unfold GenericHw.load GenericHw.readU32
    simp only [hpae, Bool.false_eq_true, ↓reduceIte, ↓reduceDIte, hva, hwr, hoff]
  have hswap32 : (GenericHw.x86Inst arch_x86_core.paging.Entry32).swap_u32 hw addr newE =
      ok (⟨BitVec.setWidth 32 (hw.ram targetF wordIdx)⟩,
          { hw with ram := fun f i => if f = targetF ∧ i = wordIdx then BitVec.setWidth 64 newE.bv else hw.ram f i }) := by
    dsimp only [GenericHw.x86Inst]
    unfold GenericHw.swapU32
    simp only [hva, hww, hoff]
  constructor
  · unfold arch_x86_core.live_paging.load_entry arch_x86_core.live_paging.read_entry_at GenericHw.hardwareInst
    dsimp only
    rw [haddr, result_bind_ok, EntryModel.is_pae_eq, result_bind_ok]
    simp only [EntryModel.isPae, Bool.false_eq_true, ↓reduceIte, hload32, result_bind_ok, EntryModel.from_raw_eq]
    congr 1; apply UScalar.eq_of_val_eq
    change (BitVec.setWidth 32 (BitVec.setWidth 64 (BitVec.setWidth 32 (hw.ram targetF wordIdx)))).toNat =
           (BitVec.setWidth 32 (hw.ram targetF wordIdx)).toNat
    simp
  · unfold arch_x86_core.live_paging.swap_entry GenericHw.hardwareInst
    dsimp only
    rw [haddr, result_bind_ok, EntryModel.is_pae_eq, result_bind_ok]
    simp only [EntryModel.isPae, Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, Std.bind_ok, lift]
    have hcast : UScalar.cast .U32 (⟨EntryModel.toRaw newE⟩ : Std.U64) = newE := by
      apply UScalar.eq_of_val_eq
      change (BitVec.setWidth 32 (BitVec.setWidth 64 newE.bv)).toNat = newE.bv.toNat
      simp
    rw [hcast, hswap32, result_bind_ok2]
    simp only [Std.bind_ok, EntryModel.from_raw_eq]
    refine congrArg ok (Prod.ext ?_ rfl)
    apply UScalar.eq_of_val_eq
    change (BitVec.setWidth 32 (BitVec.setWidth 64 (BitVec.setWidth 32 (hw.ram targetF wordIdx)))).toNat =
           (BitVec.setWidth 32 (hw.ram targetF wordIdx)).toNat
    simp

private lemma load_swap_pae_of_walk
    (hw : GenericHw arch_x86_core.paging.Entry64) (slot : Std.Usize) (newE : arch_x86_core.paging.Entry64)
    (targetF : BitVec 64) (wordIdx : Nat)
    (hpae : hw.paeEnabled = true) (hidx : slot.val < 790528) (hword : wordIdx < 512)
    (hwr : hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + slot.val * 8)) ring0Read =
      some (targetF, BitVec.ofNat 12 (wordIdx * 8)))
    (hww : hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + slot.val * 8)) ring0Write =
      some (targetF, BitVec.ofNat 12 (wordIdx * 8))) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw slot =
      ok ⟨hw.ram targetF wordIdx⟩ ∧
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw slot newE =
      ok (⟨hw.ram targetF wordIdx⟩,
          { hw with ram := fun f i => if f = targetF ∧ i = wordIdx then newE.bv else hw.ram f i }) := by
  rcases slot_address_boot_eq (E := arch_x86_core.paging.Entry64) slot hidx with ⟨addr, haddr, haddr_v⟩
  have hva : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + slot.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    have hav : addr.bv.toNat = 3221225472 + slot.val * 8 := by
      simpa [EntryModel.entryBytes, EntryModel.isPae] using haddr_v
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat, hav]
  have hoff : (BitVec.ofNat 12 (wordIdx * 8)).toNat / 8 = wordIdx := by
    have : wordIdx * 8 < 4096 := by omega
    simp [Nat.mod_eq_of_lt this]
  have hload64 : (GenericHw.x86Inst arch_x86_core.paging.Entry64).load core.marker.CopyU64 hw addr =
      ok ⟨hw.ram targetF wordIdx⟩ := by
    dsimp only [GenericHw.x86Inst]
    unfold GenericHw.load GenericHw.readU64
    simp only [hpae, ↓reduceIte, ↓reduceDIte, hva, hwr, hoff]
  have hswap64 : (GenericHw.x86Inst arch_x86_core.paging.Entry64).swap_u64 hw addr newE =
      ok (⟨hw.ram targetF wordIdx⟩,
          { hw with ram := fun f i => if f = targetF ∧ i = wordIdx then newE.bv else hw.ram f i }) := by
    dsimp only [GenericHw.x86Inst]
    unfold GenericHw.swapU64
    simp only [hva, hww, hoff]
  constructor
  · unfold arch_x86_core.live_paging.load_entry arch_x86_core.live_paging.read_entry_at GenericHw.hardwareInst
    dsimp only
    rw [haddr, result_bind_ok, EntryModel.is_pae_eq, result_bind_ok]
    simp only [EntryModel.isPae, ↓reduceIte, hload64, result_bind_ok, EntryModel.from_raw_eq]; rfl
  · unfold arch_x86_core.live_paging.swap_entry GenericHw.hardwareInst
    dsimp only
    rw [haddr, result_bind_ok, EntryModel.is_pae_eq, result_bind_ok]
    simp only [EntryModel.isPae, ↓reduceIte, EntryModel.raw_eq, Std.bind_ok]
    have hraw_eq : (⟨EntryModel.toRaw newE⟩ : Std.U64) = newE := rfl
    rw [hraw_eq, hswap64, result_bind_ok2]
    simp only [Std.bind_ok, EntryModel.from_raw_eq]; rfl

-- Real non-empty `harden_kernel` on kernel-image slots (Legacy + PAE)!

private lemma harden_kernel_step_legacy
    (hw : GenericHw arch_x86_core.paging.Entry32) (slot : Std.Usize) (newE : arch_x86_core.paging.Entry32)
    (htlb : hw.tlb = fun _ => none) (hpae : hw.paeEnabled = false)
    (hslot_lo : 788480 ≤ slot.val) (hslot_hi : slot.val < 790528)
    (hself : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
      (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame)
    (hpt : ∀ idx, (idx = 770 ∨ idx = 771) →
      present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame idx)) = true ∧
      (hw.ram hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame idx))) ≠ hw.rootFrame) :
    let ptF := BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame (slot.val / 1024))))
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry32) hw slot =
      ok ⟨BitVec.setWidth 32 (hw.ram ptF (slot.val % 1024))⟩ ∧
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry32) hw slot newE =
      ok (⟨BitVec.setWidth 32 (hw.ram ptF (slot.val % 1024))⟩,
          { hw with ram := fun f i => if f = ptF ∧ i = slot.val % 1024 then BitVec.setWidth 64 newE.bv else hw.ram f i }) ∧
    ptF ≠ hw.rootFrame := by
  have hdiv : slot.val / 1024 = 770 ∨ slot.val / 1024 = 771 := by omega
  have hpti := hpt (slot.val / 1024) hdiv
  have hwr := walk_legacy_kernel_leaf hw slot.val ring0Read htlb hpae hslot_lo hslot_hi hself ⟨hpti.1, hpti.2.1⟩ (Or.inl rfl)
  have hww := walk_legacy_kernel_leaf hw slot.val ring0Write htlb hpae hslot_lo hslot_hi hself ⟨hpti.1, hpti.2.1⟩ (Or.inr rfl)
  have hls := load_swap_legacy_of_walk hw slot newE _ (slot.val % 1024) hpae hslot_hi (by omega) hwr hww
  exact ⟨hls.1, hls.2, hpti.2.2⟩

private lemma harden_kernel_step_pae
    (hw : GenericHw arch_x86_core.paging.Entry64) (slot : Std.Usize) (newE : arch_x86_core.paging.Entry64)
    (htlb : hw.tlb = fun _ => none) (hpae : hw.paeEnabled = true)
    (hslot_lo : 788992 ≤ slot.val) (hslot_hi : slot.val < 790528)
    (hself : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hpt : ∀ idx, (idx = 5 ∨ idx = 6 ∨ idx = 7) →
      present64 (hw.ram hw.rootFrame idx) = true ∧
      (hw.ram hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw.ram hw.rootFrame idx) ≠ hw.rootFrame) :
    let ptF := frame64 (hw.ram hw.rootFrame ((slot.val / 512) % 512))
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw slot =
      ok ⟨hw.ram ptF (slot.val % 512)⟩ ∧
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw slot newE =
      ok (⟨hw.ram ptF (slot.val % 512)⟩,
          { hw with ram := fun f i => if f = ptF ∧ i = slot.val % 512 then newE.bv else hw.ram f i }) ∧
    ptF ≠ hw.rootFrame := by
  have hdiv : (slot.val / 512) % 512 = 5 ∨ (slot.val / 512) % 512 = 6 ∨ (slot.val / 512) % 512 = 7 := by omega
  have hpti := hpt ((slot.val / 512) % 512) hdiv
  have hwr := walk_pae_kernel_leaf hw slot.val ring0Read htlb hpae hslot_lo hslot_hi hself ⟨hpti.1, hpti.2.1⟩ (Or.inl rfl)
  have hww := walk_pae_kernel_leaf hw slot.val ring0Write htlb hpae hslot_lo hslot_hi hself ⟨hpti.1, hpti.2.1⟩ (Or.inr rfl)
  have hls := load_swap_pae_of_walk hw slot newE _ (slot.val % 512) hpae hslot_hi (by omega) hwr hww
  exact ⟨hls.1, hls.2, hpti.2.2⟩

/-- Updating a RAM frame `f ≠ rootFrame` on a Legacy boot state (empty user space) preserves `GenericInv`. -/
private lemma genericInv_update_nonroot_legacy
    (hw : GenericHw arch_x86_core.paging.Entry32) (f : BitVec 64) (slot : Nat) (v : BitVec 32)
    (hinv : GenericInv hw) (htlb : hw.tlb = fun _ => none) (hf : f ≠ hw.rootFrame)
    (huser0 : ∀ k, k < 768 → EntryModel.isPresent (hw.ram hw.rootFrame k) = false) :
    GenericInv (E := arch_x86_core.paging.Entry32)
      { hw with ram := fun f' i => if f' = f ∧ i = slot then BitVec.setWidth 64 v else hw.ram f' i } := by
  let hw' : GenericHw arch_x86_core.paging.Entry32 :=
    { hw with ram := fun f' i => if f' = f ∧ i = slot then BitVec.setWidth 64 v else hw.ram f' i }
  have hrf : hw'.rootFrame = hw.rootFrame :=
    GenericHw.rootFrame_eq_of_cr3_ram hw hw' rfl rfl rfl (fun hp => by rw [hinv.cr4_pae_matches] at hp; cases hp)
  refine genericInv_of_boot_legacy hw' htlb hinv.cr4_pae_matches hinv.cr0_pg_on ?_ hinv.refs_lt_max
    (hrf ▸ hinv.root_not_zero) (hrf ▸ hinv.root_ne_null) (hrf ▸ hinv.root_not_shared) (hrf ▸ hinv.kernel_not_root) ?_ ?_
  · intro f' i
    dsimp only [hw']; split_ifs
    · generalize v = x; bv_decide
    · exact hinv.ram_hi_zero rfl f' i
  · rw [hrf]; have hne : hw.rootFrame ≠ f := hf.symm
    simpa [hw', hne] using hinv.legacy_root_self rfl
  · intro k hk; rw [hrf]; have hne : hw.rootFrame ≠ f := hf.symm
    simpa [hw', hne] using huser0 k hk

/-- Updating a RAM frame `f ≠ rootFrame, cr3Frame` on a PAE boot state (empty user space) preserves `GenericInv`. -/
private lemma genericInv_update_nonroot_pae
    (hw : GenericHw arch_x86_core.paging.Entry64) (f : BitVec 64) (slot : Nat) (v : BitVec 64)
    (hinv : GenericInv hw) (htlb : hw.tlb = fun _ => none) (hf : f ≠ hw.rootFrame) (hf_cr3 : f ≠ hw.cr3Frame)
    (huser0 : ∀ k, k < 3 → hw.ram hw.rootFrame k = 0#64) :
    GenericInv (E := arch_x86_core.paging.Entry64)
      { hw with ram := fun f' i => if f' = f ∧ i = slot then v else hw.ram f' i } := by
  let hw' : GenericHw arch_x86_core.paging.Entry64 :=
    { hw with ram := fun f' i => if f' = f ∧ i = slot then v else hw.ram f' i }
  have hne : hw.rootFrame ≠ f := hf.symm
  have hne_c : hw.cr3Frame ≠ f := hf_cr3.symm
  have hrf : hw'.rootFrame = hw.rootFrame :=
    GenericHw.rootFrame_eq_of_cr3_ram hw hw' rfl rfl rfl (fun _ => by split_ifs <;> simp [hw', hne_c])
  have hpb := hinv.pae_phys_bits rfl
  have hpml_m := hinv.pae_pml4_mapped rfl
  have hpml_d := hinv.pae_pml4_disjoint rfl
  have hcv := hinv.pae_cr3_valid rfl
  refine genericInv_of_boot_pae hw' htlb hinv.cr4_pae_matches hinv.cr0_pg_on hinv.refs_lt_max
    (hrf ▸ hinv.root_not_zero) (hrf ▸ hinv.root_ne_null) (hrf ▸ hinv.root_not_shared) (hrf ▸ hinv.kernel_not_root)
    ⟨hpb.1, hpb.2.1, by rw [hrf]; simpa [hw', hne] using hpb.2.2 3 (by omega)⟩
    (by rw [hrf]; simpa [hw', hne] using hinv.pae_root_self rfl)
    (fun k hk => by rw [hrf]; simpa [hw', hne] using huser0 k hk)
    ⟨by rw [hrf]; simpa [hw', hne] using hpml_m.1, by rw [hrf]; simpa [hw', hne] using hpml_m.2,
     by rw [hrf]; simpa [hw', hne] using hpml_d.1, by rw [hrf]; simpa [hw', hne] using hpml_d.2.1,
     by rw [hrf]; simpa [hw', hne] using hpml_d.2.2.1, by rw [hrf]; simpa [hw', hne] using hpml_d.2.2.2.1⟩
    (by have hcr3f : hw'.cr3Frame = hw.cr3Frame := rfl; rw [hrf, hcr3f]; simpa [hw', hne, hne_c] using hcv)

/-- Full `harden_kernel` proof for Legacy on ANY kernel-image bounds (`788480 ≤ ts, te, re ≤ 790528`). -/
lemma harden_kernel_boot_legacy
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
    (ts te re ds de : Std.Usize)
    (hinv : GenericInv ctx.hw) (htlb : ctx.hw.tlb = fun _ => none)
    (huser0 : ∀ k, k < 768 → EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame k) = false)
    (hpt : ∀ idx, (idx = 770 ∨ idx = 771) →
      present32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame idx)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame idx))) ≠ ctx.hw.rootFrame)
    (hts : 788480 ≤ ts.val) (hte_lo : 788480 ≤ te.val) (hte_hi : te.val ≤ 790528) (hre_hi : re.val ≤ 790528) :
    ∃ ctx',
      arch_x86_core.paging.harden_kernel
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx ts te re ds de = ok ctx' ∧
      ctx'.hw.cr0 = ctx.hw.cr0 ∧
      GenericInv ctx'.hw := by
  have hmin_le : ∀ a b : Std.Usize, (core.cmp.impls.OrdUsize.min a b).val ≤ a.val := by
    intro a b; unfold core.cmp.impls.OrdUsize.min; split_ifs <;> scalar_tac
  have hloop0 : ∀ (n : Nat) (s e : Std.Usize)
      (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32)),
      e.val - s.val = n → 788480 ≤ s.val → e.val ≤ 790528 →
      GenericInv c.hw → c.hw.tlb = (fun _ => none) →
      c.hw.rootFrame = ctx.hw.rootFrame → c.hw.ram c.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
      c.hw.cr0 = ctx.hw.cr0 →
      ∃ c',
        arch_x86_core.paging.harden_kernel_loop0
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { start := s, «end» := e } c = ok c' ∧
        GenericInv c'.hw ∧ c'.hw.tlb = (fun _ => none) ∧
        c'.hw.rootFrame = ctx.hw.rootFrame ∧ c'.hw.ram c'.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
        c'.hw.cr0 = ctx.hw.cr0 := by
    intro n; induction n with
    | zero =>
      intro s e c hn _ _ hi ht hr hram hc0
      rw [arch_x86_core.paging.harden_kernel_loop0, range_next_done s e (by omega), result_bind_ok2]
      exact ⟨c, rfl, hi, ht, hr, hram, hc0⟩
    | succ n ih =>
      intro s e c hn hs_lo he_hi hi ht hr hram hc0
      rw [arch_x86_core.paging.harden_kernel_loop0]
      rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
      rw [hnext, result_bind_ok2]; dsimp only
      have hpt_c : ∀ idx, (idx = 770 ∨ idx = 771) →
          present32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame idx)) = true ∧
          (c.hw.ram c.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
          BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame idx))) ≠ c.hw.rootFrame := by
        intro idx hidx; rw [hram, hr]; exact hpt idx hidx
      have hstep := fun newE => harden_kernel_step_legacy c.hw s newE
        ht hi.cr4_pae_matches hs_lo (by omega) (hi.legacy_root_self rfl) hpt_c
      have hrw_sh : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
        unfold arch_x86_core.paging.flags.READ_WRITE
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      have hsr_sh : arch_x86_core.paging.flags.SOFT_RO = ok 512#u64 := by
        unfold arch_x86_core.paging.flags.SOFT_RO
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      rw [(hstep 0#u32).1, result_bind_ok]
      have hraw32 : ∀ e : arch_x86_core.paging.Entry32,
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e =
            ok (UScalar.cast .U64 e) := fun _ => rfl
      have hfrom32 : ∀ r : Std.U64,
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw r =
            ok (UScalar.cast .U32 r) := fun r => by
        unfold arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw; simp [lift]
      simp only [hraw32, hfrom32, hrw_sh, hsr_sh, lift, Std.bind_ok]
      let ptF := BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame (s.val / 1024))))
      let v32 : Std.U32 := UScalar.cast .U32 ((UScalar.cast .U64 (⟨BitVec.setWidth 32 (c.hw.ram ptF (s.val % 1024))⟩ : Std.U32) &&& ~~~2#u64) ||| 512#u64)
      have hsw := (hstep v32).2.1
      dsimp only [v32, ptF] at hsw
      rw [hsw, result_bind_ok2]
      have huser_c : ∀ k, k < 768 → EntryModel.isPresent (c.hw.ram c.hw.rootFrame k) = false := by
        intro k hk; rw [hram]; exact huser0 k hk
      let hw_n : GenericHw arch_x86_core.paging.Entry32 :=
        { c.hw with ram := fun f i => if f = ptF ∧ i = s.val % 1024 then BitVec.setWidth 64 v32.bv else c.hw.ram f i }
      have hrf_n : hw_n.rootFrame = c.hw.rootFrame :=
        GenericHw.rootFrame_eq_of_cr3_ram c.hw hw_n rfl rfl rfl (fun hp => by rw [hi.cr4_pae_matches] at hp; cases hp)
      have hram' : hw_n.ram hw_n.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        rw [hrf_n]; funext i; have hne : c.hw.rootFrame ≠ ptF := (hstep 0#u32).2.2.symm
        simp only [hw_n, hne, false_and, ↓reduceIte]; exact congrFun hram i
      have hres := ih s1 e { c with hw := hw_n }
        (by omega) (by omega) he_hi
        (genericInv_update_nonroot_legacy c.hw ptF (s.val % 1024) v32.bv hi ht (hstep 0#u32).2.2 huser_c)
        ht (hrf_n.trans hr) hram' hc0
      simpa only [hw_n, v32, ptF] using hres
  have hloop1 : ∀ (n : Nat) (s e : Std.Usize)
      (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32)),
      e.val - s.val = n → 788480 ≤ s.val → e.val ≤ 790528 →
      GenericInv c.hw → c.hw.tlb = (fun _ => none) →
      c.hw.rootFrame = ctx.hw.rootFrame → c.hw.ram c.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
      c.hw.cr0 = ctx.hw.cr0 →
      ∃ c',
        arch_x86_core.paging.harden_kernel_loop1
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { start := s, «end» := e } c false = ok c' ∧
        GenericInv c'.hw ∧ c'.hw.tlb = (fun _ => none) ∧
        c'.hw.rootFrame = ctx.hw.rootFrame ∧ c'.hw.ram c'.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
        c'.hw.cr0 = ctx.hw.cr0 := by
    intro n; induction n with
    | zero =>
      intro s e c hn _ _ hi ht hr hram hc0
      rw [arch_x86_core.paging.harden_kernel_loop1, range_next_done s e (by omega), result_bind_ok2]
      exact ⟨c, rfl, hi, ht, hr, hram, hc0⟩
    | succ n ih =>
      intro s e c hn hs_lo he_hi hi ht hr hram hc0
      rw [arch_x86_core.paging.harden_kernel_loop1]
      rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
      rw [hnext, result_bind_ok2]; dsimp only
      have hpt_c : ∀ idx, (idx = 770 ∨ idx = 771) →
          present32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame idx)) = true ∧
          (c.hw.ram c.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
          BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame idx))) ≠ c.hw.rootFrame := by
        intro idx hidx; rw [hram, hr]; exact hpt idx hidx
      have hstep := fun newE => harden_kernel_step_legacy c.hw s newE
        ht hi.cr4_pae_matches hs_lo (by omega) (hi.legacy_root_self rfl) hpt_c
      have hrw_sh : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
        unfold arch_x86_core.paging.flags.READ_WRITE
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      have hsr_sh : arch_x86_core.paging.flags.SOFT_RO = ok 512#u64 := by
        unfold arch_x86_core.paging.flags.SOFT_RO
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      rw [(hstep 0#u32).1, result_bind_ok]
      have hraw32 : ∀ e : arch_x86_core.paging.Entry32,
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw e =
            ok (UScalar.cast .U64 e) := fun _ => rfl
      have hfrom32 : ∀ r : Std.U64,
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw r =
            ok (UScalar.cast .U32 r) := fun r => by
        unfold arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw; simp [lift]
      simp only [hraw32, hfrom32, hrw_sh, hsr_sh, lift, Std.bind_ok, Bool.false_eq_true, ↓reduceIte]
      let ptF := BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame (s.val / 1024))))
      let v32 : Std.U32 := UScalar.cast .U32 ((UScalar.cast .U64 (⟨BitVec.setWidth 32 (c.hw.ram ptF (s.val % 1024))⟩ : Std.U32) &&& ~~~2#u64) ||| 512#u64)
      have hsw := (hstep v32).2.1
      dsimp only [v32, ptF] at hsw
      rw [hsw, result_bind_ok2]
      have huser_c : ∀ k, k < 768 → EntryModel.isPresent (c.hw.ram c.hw.rootFrame k) = false := by
        intro k hk; rw [hram]; exact huser0 k hk
      let hw_n : GenericHw arch_x86_core.paging.Entry32 :=
        { c.hw with ram := fun f i => if f = ptF ∧ i = s.val % 1024 then BitVec.setWidth 64 v32.bv else c.hw.ram f i }
      have hrf_n : hw_n.rootFrame = c.hw.rootFrame :=
        GenericHw.rootFrame_eq_of_cr3_ram c.hw hw_n rfl rfl rfl (fun hp => by rw [hi.cr4_pae_matches] at hp; cases hp)
      have hram' : hw_n.ram hw_n.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        rw [hrf_n]; funext i; have hne : c.hw.rootFrame ≠ ptF := (hstep 0#u32).2.2.symm
        simp only [hw_n, hne, false_and, ↓reduceIte]; exact congrFun hram i
      have hres := ih s1 e { c with hw := hw_n }
        (by omega) (by omega) he_hi
        (genericInv_update_nonroot_legacy c.hw ptF (s.val % 1024) v32.bv hi ht (hstep 0#u32).2.2 huser_c)
        ht (hrf_n.trans hr) hram' hc0
      simpa only [hw_n, v32, ptF] using hres
  let e0 := core.cmp.impls.OrdUsize.min te arch_x86_core.paging.NUM_ENTRIES
  let e1 := core.cmp.impls.OrdUsize.min re arch_x86_core.paging.NUM_ENTRIES
  rcases hloop0 (e0.val - ts.val) ts e0 ctx rfl hts (Nat.le_trans (hmin_le te _) hte_hi)
    hinv htlb rfl rfl rfl with ⟨c1, hc1, hinv1, htlb1, hr1, hram1, hcr0_1⟩
  rcases hloop1 (e1.val - te.val) te e1 c1 rfl hte_lo (Nat.le_trans (hmin_le re _) hre_hi)
    hinv1 htlb1 hr1 hram1 hcr0_1 with ⟨c2, hc2, hinv2, _, _, _, hcr0_2⟩
  refine ⟨{ c2 with hw := { c2.hw with tlb := fun _ => none } }, ?_, hcr0_2,
          genericInv_flush_tlb c2.hw hinv2⟩
  unfold arch_x86_core.paging.harden_kernel
  have h1 : arch_x86_core.paging.Entry.is_pae arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry = ok false := rfl
  rw [h1, result_bind_ok]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [result_bind_ok2]
  simp only [lift, Std.bind_ok]
  rw [hc1, result_bind_ok, hc2, result_bind_ok]
  simp [arch_x86_core.live_paging.reload_cr3, GenericHw.hardwareInst, GenericHw.x86Inst]

/-- Full `harden_kernel` proof for PAE on ANY kernel-image bounds (`788992 ≤ ts, te, re, ds, de ≤ 790528`). -/
lemma harden_kernel_boot_pae
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (ts te re ds de : Std.Usize)
    (hinv : GenericInv ctx.hw) (htlb : ctx.hw.tlb = fun _ => none)
    (huser0 : ∀ k, k < 3 → ctx.hw.ram ctx.hw.rootFrame k = 0#64)
    (hpt : ∀ idx, (idx = 5 ∨ idx = 6 ∨ idx = 7) →
      present64 (ctx.hw.ram ctx.hw.rootFrame idx) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame idx) ≠ ctx.hw.rootFrame ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame idx) ≠ ctx.hw.cr3Frame)
    (hts : 788992 ≤ ts.val) (hte_lo : 788992 ≤ te.val) (hte_hi : te.val ≤ 790528)
    (hre_hi : re.val ≤ 790528) (hds : 788992 ≤ ds.val) (hde_hi : de.val ≤ 790528) :
    ∃ ctx',
      arch_x86_core.paging.harden_kernel
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx ts te re ds de = ok ctx' ∧
      ctx'.hw.cr0 = ctx.hw.cr0 ∧
      GenericInv ctx'.hw := by
  have hmin_le : ∀ a b : Std.Usize, (core.cmp.impls.OrdUsize.min a b).val ≤ a.val := by
    intro a b; unfold core.cmp.impls.OrdUsize.min; split_ifs <;> scalar_tac
  have hrw_sh : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsr_sh : arch_x86_core.paging.flags.SOFT_RO = ok 512#u64 := by
    unfold arch_x86_core.paging.flags.SOFT_RO
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hnx_sh : arch_x86_core.paging.flags.NO_EXECUTE = ok ⟨1#64 <<< 63⟩ := by
    unfold arch_x86_core.paging.flags.NO_EXECUTE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  have hloop0 : ∀ (n : Nat) (s e : Std.Usize)
      (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
      e.val - s.val = n → 788992 ≤ s.val → e.val ≤ 790528 →
      GenericInv c.hw → c.hw.tlb = (fun _ => none) →
      c.hw.rootFrame = ctx.hw.rootFrame → c.hw.ram c.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
      c.hw.cr0 = ctx.hw.cr0 → c.hw.cr3Frame = ctx.hw.cr3Frame →
      ∃ c',
        arch_x86_core.paging.harden_kernel_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { start := s, «end» := e } c = ok c' ∧
        GenericInv c'.hw ∧ c'.hw.tlb = (fun _ => none) ∧
        c'.hw.rootFrame = ctx.hw.rootFrame ∧ c'.hw.ram c'.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
        c'.hw.cr0 = ctx.hw.cr0 ∧ c'.hw.cr3Frame = ctx.hw.cr3Frame ∧ c'.state = c.state := by
    intro n; induction n with
    | zero =>
      intro s e c hn _ _ hi ht hr hram hc0 hc3
      rw [arch_x86_core.paging.harden_kernel_loop0, range_next_done s e (by omega), result_bind_ok2]
      exact ⟨c, rfl, hi, ht, hr, hram, hc0, hc3, rfl⟩
    | succ n ih =>
      intro s e c hn hs_lo he_hi hi ht hr hram hc0 hc3
      rw [arch_x86_core.paging.harden_kernel_loop0]
      rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
      rw [hnext, result_bind_ok2]; dsimp only
      have hpt_c : ∀ idx, (idx = 5 ∨ idx = 6 ∨ idx = 7) →
          present64 (c.hw.ram c.hw.rootFrame idx) = true ∧
          (c.hw.ram c.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
          frame64 (c.hw.ram c.hw.rootFrame idx) ≠ c.hw.rootFrame := by
        intro idx hidx; rw [hram, hr]; have h := hpt idx hidx; exact ⟨h.1, h.2.1, h.2.2.1⟩
      let ptF := frame64 (c.hw.ram c.hw.rootFrame ((s.val / 512) % 512))
      have hptF_ne_cr3 : ptF ≠ c.hw.cr3Frame := by
        dsimp only [ptF]; rw [hram, hc3]
        have hidx : (s.val / 512) % 512 = 5 ∨ (s.val / 512) % 512 = 6 ∨ (s.val / 512) % 512 = 7 := by omega
        exact (hpt _ hidx).2.2.2
      have hstep := fun newE => harden_kernel_step_pae c.hw s newE
        ht hi.cr4_pae_matches hs_lo (by omega) (hi.pae_root_self rfl) hpt_c
      rw [(hstep 0#u64).1, result_bind_ok]
      simp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
                 arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
                 hrw_sh, hsr_sh, lift, Std.bind_ok]
      let v64 : Std.U64 := ((⟨c.hw.ram ptF (s.val % 512)⟩ : Std.U64) &&& ~~~2#u64) ||| 512#u64
      have hsw := (hstep v64).2.1
      dsimp only [v64, ptF] at hsw
      rw [hsw, result_bind_ok2]
      have huser_c : ∀ k, k < 3 → c.hw.ram c.hw.rootFrame k = 0#64 := by
        intro k hk; rw [hram]; exact huser0 k hk
      let hw_n : GenericHw arch_x86_core.paging.Entry64 :=
        { c.hw with ram := fun f i => if f = ptF ∧ i = s.val % 512 then v64.bv else c.hw.ram f i }
      have hrf_n : hw_n.rootFrame = c.hw.rootFrame :=
        GenericHw.rootFrame_eq_of_cr3_ram c.hw hw_n rfl rfl rfl (fun _ => by split_ifs <;> simp [hw_n, hptF_ne_cr3.symm])
      have hram' : hw_n.ram hw_n.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        rw [hrf_n]; funext i; have hne : c.hw.rootFrame ≠ ptF := (hstep 0#u64).2.2.symm
        simp only [hw_n, hne, false_and, ↓reduceIte]; exact congrFun hram i
      have hres := ih s1 e { c with hw := hw_n }
        (by omega) (by omega) he_hi
        (genericInv_update_nonroot_pae c.hw ptF (s.val % 512) v64.bv hi ht (hstep 0#u64).2.2 hptF_ne_cr3 huser_c)
        ht (hrf_n.trans hr) hram' hc0 hc3
      simpa only [hw_n, v64, ptF] using hres
  have hloop1 : ∀ (nx : Bool) (n : Nat) (s e : Std.Usize)
      (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
      e.val - s.val = n → 788992 ≤ s.val → e.val ≤ 790528 →
      GenericInv c.hw → c.hw.tlb = (fun _ => none) →
      c.hw.rootFrame = ctx.hw.rootFrame → c.hw.ram c.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
      c.hw.cr0 = ctx.hw.cr0 → c.hw.cr3Frame = ctx.hw.cr3Frame →
      ∃ c',
        arch_x86_core.paging.harden_kernel_loop1
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { start := s, «end» := e } c nx = ok c' ∧
        GenericInv c'.hw ∧ c'.hw.tlb = (fun _ => none) ∧
        c'.hw.rootFrame = ctx.hw.rootFrame ∧ c'.hw.ram c'.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
        c'.hw.cr0 = ctx.hw.cr0 ∧ c'.hw.cr3Frame = ctx.hw.cr3Frame ∧ c'.state = c.state := by
    intro nx n; induction n with
    | zero =>
      intro s e c hn _ _ hi ht hr hram hc0 hc3
      rw [arch_x86_core.paging.harden_kernel_loop1, range_next_done s e (by omega), result_bind_ok2]
      exact ⟨c, rfl, hi, ht, hr, hram, hc0, hc3, rfl⟩
    | succ n ih =>
      intro s e c hn hs_lo he_hi hi ht hr hram hc0 hc3
      rw [arch_x86_core.paging.harden_kernel_loop1]
      rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
      rw [hnext, result_bind_ok2]; dsimp only
      have hpt_c : ∀ idx, (idx = 5 ∨ idx = 6 ∨ idx = 7) →
          present64 (c.hw.ram c.hw.rootFrame idx) = true ∧
          (c.hw.ram c.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
          frame64 (c.hw.ram c.hw.rootFrame idx) ≠ c.hw.rootFrame := by
        intro idx hidx; rw [hram, hr]; have h := hpt idx hidx; exact ⟨h.1, h.2.1, h.2.2.1⟩
      let ptF := frame64 (c.hw.ram c.hw.rootFrame ((s.val / 512) % 512))
      have hptF_ne_cr3 : ptF ≠ c.hw.cr3Frame := by
        dsimp only [ptF]; rw [hram, hc3]
        have hidx : (s.val / 512) % 512 = 5 ∨ (s.val / 512) % 512 = 6 ∨ (s.val / 512) % 512 = 7 := by omega
        exact (hpt _ hidx).2.2.2
      let baseRaw : BitVec 64 := (c.hw.ram ptF (s.val % 512) &&& ~~~2#64) ||| 512#64
      let finalRaw : BitVec 64 := if nx then baseRaw ||| (1#64 <<< 63) else baseRaw
      have hstep := harden_kernel_step_pae c.hw s ⟨finalRaw⟩
        ht hi.cr4_pae_matches hs_lo (by omega) (hi.pae_root_self rfl) hpt_c
      rw [hstep.1, result_bind_ok]
      have hsw := hstep.2.1
      have huser_c : ∀ k, k < 3 → c.hw.ram c.hw.rootFrame k = 0#64 := by
        intro k hk; rw [hram]; exact huser0 k hk
      let hw_n : GenericHw arch_x86_core.paging.Entry64 :=
        { c.hw with ram := fun f i => if f = ptF ∧ i = s.val % 512 then finalRaw else c.hw.ram f i }
      have hrf_n : hw_n.rootFrame = c.hw.rootFrame :=
        GenericHw.rootFrame_eq_of_cr3_ram c.hw hw_n rfl rfl rfl (fun _ => by split_ifs <;> simp [hw_n, hptF_ne_cr3.symm])
      have hinv' := genericInv_update_nonroot_pae c.hw ptF (s.val % 512) finalRaw hi ht hstep.2.2 hptF_ne_cr3 huser_c
      have hram' : hw_n.ram hw_n.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        rw [hrf_n]; funext i; have hne : c.hw.rootFrame ≠ ptF := hstep.2.2.symm
        simp only [hw_n, hne, false_and, ↓reduceIte]; exact congrFun hram i
      cases nx
      · simp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
                   arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
                   hrw_sh, hsr_sh, lift, Std.bind_ok, Bool.false_eq_true, ↓reduceIte]
        have hsw' : arch_x86_core.live_paging.swap_entry
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64) c.hw s
            ((⟨c.hw.ram ptF (s.val % 512)⟩ : Std.U64) &&& ~~~2#u64 ||| 512#u64) = _ := hsw
        dsimp only [ptF, finalRaw, baseRaw] at hsw'
        rw [hsw', result_bind_ok2]
        have hres := ih s1 e { c with hw := hw_n }
          (by omega) (by omega) he_hi hinv' ht (hrf_n.trans hr) hram' hc0 hc3
        simpa only [hw_n, ptF, finalRaw, baseRaw] using hres
      · simp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
                   arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
                   hrw_sh, hsr_sh, hnx_sh, lift, Std.bind_ok, ↓reduceIte]
        have hsw' : arch_x86_core.live_paging.swap_entry
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64) c.hw s
            (((⟨c.hw.ram ptF (s.val % 512)⟩ : Std.U64) &&& ~~~2#u64 ||| 512#u64) ||| ⟨1#64 <<< 63⟩) = _ := hsw
        dsimp only [ptF, finalRaw, baseRaw] at hsw'
        rw [hsw', result_bind_ok2]
        have hres := ih s1 e { c with hw := hw_n }
          (by omega) (by omega) he_hi hinv' ht (hrf_n.trans hr) hram' hc0 hc3
        simpa only [hw_n, ptF, finalRaw, baseRaw] using hres
  have hloop2 : ∀ (n : Nat) (s e : Std.Usize)
      (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
      e.val - s.val = n → 788992 ≤ s.val → e.val ≤ 790528 →
      GenericInv c.hw → c.hw.tlb = (fun _ => none) →
      c.hw.rootFrame = ctx.hw.rootFrame → c.hw.ram c.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame →
      c.hw.cr0 = ctx.hw.cr0 → c.hw.cr3Frame = ctx.hw.cr3Frame →
      ∃ c',
        arch_x86_core.paging.harden_kernel_loop2
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { start := s, «end» := e } c = ok c' ∧
        GenericInv c'.hw ∧ c'.hw.tlb = (fun _ => none) ∧
        c'.hw.rootFrame = ctx.hw.rootFrame ∧ c'.hw.ram c'.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame ∧
        c'.hw.cr0 = ctx.hw.cr0 := by
    intro n; induction n with
    | zero =>
      intro s e c hn _ _ hi ht hr hram hc0 _
      rw [arch_x86_core.paging.harden_kernel_loop2, range_next_done s e (by omega), result_bind_ok2]
      exact ⟨c, rfl, hi, ht, hr, hram, hc0⟩
    | succ n ih =>
      intro s e c hn hs_lo he_hi hi ht hr hram hc0 hc3
      rw [arch_x86_core.paging.harden_kernel_loop2]
      rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
      rw [hnext, result_bind_ok2]; dsimp only
      have hpt_c : ∀ idx, (idx = 5 ∨ idx = 6 ∨ idx = 7) →
          present64 (c.hw.ram c.hw.rootFrame idx) = true ∧
          (c.hw.ram c.hw.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
          frame64 (c.hw.ram c.hw.rootFrame idx) ≠ c.hw.rootFrame := by
        intro idx hidx; rw [hram, hr]; have h := hpt idx hidx; exact ⟨h.1, h.2.1, h.2.2.1⟩
      let ptF := frame64 (c.hw.ram c.hw.rootFrame ((s.val / 512) % 512))
      have hptF_ne_cr3 : ptF ≠ c.hw.cr3Frame := by
        dsimp only [ptF]; rw [hram, hc3]
        have hidx : (s.val / 512) % 512 = 5 ∨ (s.val / 512) % 512 = 6 ∨ (s.val / 512) % 512 = 7 := by omega
        exact (hpt _ hidx).2.2.2
      have hstep := fun newE => harden_kernel_step_pae c.hw s newE
        ht hi.cr4_pae_matches hs_lo (by omega) (hi.pae_root_self rfl) hpt_c
      rw [(hstep 0#u64).1, result_bind_ok]
      simp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
                 arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
                 hnx_sh, lift, Std.bind_ok]
      let v64 : Std.U64 := (⟨c.hw.ram ptF (s.val % 512)⟩ : Std.U64) ||| ⟨1#64 <<< 63⟩
      have hsw := (hstep v64).2.1
      dsimp only [v64, ptF] at hsw
      rw [hsw, result_bind_ok2]
      have huser_c : ∀ k, k < 3 → c.hw.ram c.hw.rootFrame k = 0#64 := by
        intro k hk; rw [hram]; exact huser0 k hk
      let hw_n : GenericHw arch_x86_core.paging.Entry64 :=
        { c.hw with ram := fun f i => if f = ptF ∧ i = s.val % 512 then v64.bv else c.hw.ram f i }
      have hrf_n : hw_n.rootFrame = c.hw.rootFrame :=
        GenericHw.rootFrame_eq_of_cr3_ram c.hw hw_n rfl rfl rfl (fun _ => by split_ifs <;> simp [hw_n, hptF_ne_cr3.symm])
      have hram' : hw_n.ram hw_n.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
        rw [hrf_n]; funext i; have hne : c.hw.rootFrame ≠ ptF := (hstep 0#u64).2.2.symm
        simp only [hw_n, hne, false_and, ↓reduceIte]; exact congrFun hram i
      have hres := ih s1 e { c with hw := hw_n }
        (by omega) (by omega) he_hi
        (genericInv_update_nonroot_pae c.hw ptF (s.val % 512) v64.bv hi ht (hstep 0#u64).2.2 hptF_ne_cr3 huser_c)
        ht (hrf_n.trans hr) hram' hc0 hc3
      simpa only [hw_n, v64, ptF] using hres
  let e0 := core.cmp.impls.OrdUsize.min te arch_x86_core.paging.NUM_ENTRIES
  let e1 := core.cmp.impls.OrdUsize.min re arch_x86_core.paging.NUM_ENTRIES
  let e2 := core.cmp.impls.OrdUsize.min de arch_x86_core.paging.NUM_ENTRIES
  rcases hloop0 (e0.val - ts.val) ts e0 ctx rfl hts (Nat.le_trans (hmin_le te _) hte_hi)
    hinv htlb rfl rfl rfl rfl with ⟨c1, hc1, hinv1, htlb1, hr1, hram1, hcr0_1, hc3_1, hst1⟩
  rcases hloop1 ctx.state.paging.nx_enabled (e1.val - te.val) te e1 c1 rfl hte_lo
    (Nat.le_trans (hmin_le re _) hre_hi) hinv1 htlb1 hr1 hram1 hcr0_1 hc3_1 with
    ⟨c2, hc2, hinv2, htlb2, hr2, hram2, hcr0_2, hc3_2, hst2⟩
  unfold arch_x86_core.paging.harden_kernel
  have h1 : arch_x86_core.paging.Entry.is_pae arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry = ok true := rfl
  rw [h1, result_bind_ok]
  simp only [↓reduceIte]
  rw [result_bind_ok2]
  simp only [lift, Std.bind_ok]
  rw [hc1, result_bind_ok, hc2, result_bind_ok]
  cases hnx : ctx.state.paging.nx_enabled
  · simp only [Bool.false_eq_true, ↓reduceIte]
    refine ⟨{ c2 with hw := { c2.hw with tlb := fun _ => none } }, ?_, hcr0_2,
            genericInv_flush_tlb c2.hw hinv2⟩
    simp [arch_x86_core.live_paging.reload_cr3, GenericHw.hardwareInst, GenericHw.x86Inst]
  · simp only [↓reduceIte]
    rcases hloop2 (e2.val - ds.val) ds e2 c2 rfl hds (Nat.le_trans (hmin_le de _) hde_hi)
      hinv2 htlb2 hr2 hram2 hcr0_2 hc3_2 with ⟨c3, hc3, hinv3, _, _, _, hcr0_3⟩
    rw [hc3, result_bind_ok]
    refine ⟨{ c3 with hw := { c3.hw with tlb := fun _ => none } }, ?_, hcr0_3,
            genericInv_flush_tlb c3.hw hinv3⟩
    simp [arch_x86_core.live_paging.reload_cr3, GenericHw.hardwareInst, GenericHw.x86Inst]

/-- Full `setup_long_mode_tables` proof during PAE boot (when `caps.long_mode() == true`)! -/
private lemma setup_long_mode_tables_boot
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (htlb : ctx.hw.tlb = fun _ => none) (hpae : ctx.hw.paeEnabled = true)
    (hmode : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae)
    (hr_lt : ctx.hw.rootFrame.toNat * 4096 < 2 ^ 64)
    (hself : present64 (ctx.hw.ram ctx.hw.rootFrame 3) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame 3) = ctx.hw.rootFrame)
    (hpml5 : present64 (ctx.hw.ram ctx.hw.rootFrame 5) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame 5 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ ctx.hw.rootFrame)
    (hcr3_ne_root : ctx.hw.cr3Frame ≠ ctx.hw.rootFrame)
    (hpml5_ne_cr3 : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ ctx.hw.cr3Frame) :
    ∃ hw',
      arch_x86_core.boot_paging.setup_long_mode_tables
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx = ok { ctx with hw := hw' } ∧
      hw'.tlb = (fun _ => none) ∧ hw'.paeEnabled = true ∧ hw'.cr0 = ctx.hw.cr0 ∧
      hw'.cr3 = ctx.hw.cr3 ∧ hw'.cr4 = ctx.hw.cr4 ∧ hw'.eferLma = ctx.hw.eferLma ∧
      hw'.rootFrame = ctx.hw.rootFrame ∧
      hw'.zeroFrame = ctx.hw.zeroFrame ∧ hw'.isShared = ctx.hw.isShared ∧
      hw'.kernelFrames = ctx.hw.kernelFrames ∧ hw'.refs = ctx.hw.refs ∧
      hw'.machine = ctx.hw.machine ∧
      (∀ k, k ≠ 4 → hw'.ram hw'.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
      (∀ i, hw'.ram hw'.cr3Frame i = ctx.hw.ram ctx.hw.cr3Frame i) := by
  let pml4F := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
  -- Helper for `load_entry` at root slot `k < 512`
  have hload_r : ∀ (hw : GenericHw arch_x86_core.paging.Entry64) (slot : Std.Usize) (k : Nat),
      hw.tlb = (fun _ => none) → hw.paeEnabled = true →
      present64 (hw.ram hw.rootFrame 3) = true → (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame →
      k < 512 → slot.val = 787968 + k →
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw slot =
        ok ⟨hw.ram hw.rootFrame k⟩ := by
    intro hw slot k htl hpa hs1 hs2 hs3 hk hsv
    have hwr := walk_pae_root_slot hw k ring0Read htl hpa hk ⟨hs1, hs2, hs3⟩ (Or.inl rfl)
    have hww := walk_pae_root_slot hw k ring0Write htl hpa hk ⟨hs1, hs2, hs3⟩ (Or.inr rfl)
    rw [← hsv] at hwr hww
    exact (load_swap_pae_of_walk hw slot 0#u64 hw.rootFrame k hpa (by omega) hk hwr hww).1
  -- 1. `current_root_phys` reads `root[3]` → `rootFrame * 4096`
  have hcur : arch_x86_core.live_paging.current_root_phys
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx =
      ok (UScalar.ofNat (ctx.hw.rootFrame.toNat * 4096) (by scalar_tac)) := by
    have hne_false : core.cmp.PartialEq.ne.trait_default
        arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
        ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok false := by
      unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
             arch_x86_core.paging.CoreCpuMode.read_discriminant
      simp [hmode]
    unfold arch_x86_core.live_paging.current_root_phys arch_x86_core.arch_abi.PAGE_SIZE
    rw [hne_false, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hrec : arch_x86_core.paging.CpuPaging.recursive_idx ctx.state.paging = ok 787971#usize := by
      unfold arch_x86_core.paging.CpuPaging.recursive_idx
      rw [hmode]; simp only [Std.bind_ok]; exact HardwareModel.recursive_idx_pae
    rw [hrec, result_bind_ok]
    rw [hload_r ctx.hw 787971#usize 3 htlb hpae hself.1 hself.2.1 hself.2.2 (by omega) (by scalar_tac), result_bind_ok]
    have hpg : (EntryModel.inst (E := arch_x86_core.paging.Entry64)).page
        ⟨ctx.hw.ram ctx.hw.rootFrame 3⟩ = ok ⟨ctx.hw.rootFrame⟩ := by
      have h0 := EntryModel.page_eq (E := arch_x86_core.paging.Entry64) ⟨ctx.hw.ram ctx.hw.rootFrame 3⟩
      have hfr : EntryModel.frameOf arch_x86_core.paging.Entry64
          (EntryModel.toRaw (⟨ctx.hw.ram ctx.hw.rootFrame 3⟩ : arch_x86_core.paging.Entry64)) =
          ctx.hw.rootFrame := hself.2.2
      rw [hfr] at h0; exact h0
    change (do let i1 ← (EntryModel.inst (E := arch_x86_core.paging.Entry64)).page ⟨ctx.hw.ram ctx.hw.rootFrame 3⟩
               let i2 ← lift (UScalar.cast .U64 4096#usize)
               i1 * i2) = _
    rw [hpg]
    trans ((⟨ctx.hw.rootFrame⟩ : Std.U64) * UScalar.cast .U64 4096#usize)
    · simp only [lift, Bind.bind, Monad.toBind, Std.bind_ok]
    · rcases spec_to_ok (UScalar.mul_spec (x := (⟨ctx.hw.rootFrame⟩ : Std.U64)) (y := UScalar.cast .U64 4096#usize)
        (by change ctx.hw.rootFrame.toNat * (UScalar.cast .U64 4096#usize).val ≤ UScalar.max .U64; scalar_tac)) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq
      change c.val = (UScalar.ofNat (ctx.hw.rootFrame.toNat * 4096) (by scalar_tac)).val
      simp [hcv, UScalar.ofNat]; rfl
  -- 2. `physical_page_in ctx.hw 0xC060_5000` reads `root[5]` → `pml4F`
  have hpml_pg : arch_x86_core.live_paging.physical_page_in
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx.hw 0xC060_5000#usize =
      ok ⟨pml4F⟩ := by
    unfold arch_x86_core.live_paging.physical_page_in arch_x86_core.arch_abi.PAGE_SIZE
    have hdiv : (0xC060_5000#usize / 4096#usize : Result Std.Usize) = ok 787973#usize := by
      rcases UScalar.div_spec (x := 0xC060_5000#usize) (y := 4096#usize) (by scalar_tac) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    rw [hdiv, result_bind_ok]
    rw [hload_r ctx.hw 787973#usize 5 htlb hpae hself.1 hself.2.1 hself.2.2 (by omega) (by scalar_tac), result_bind_ok]
    exact EntryModel.page_eq (E := arch_x86_core.paging.Entry64) ⟨ctx.hw.ram ctx.hw.rootFrame 5⟩
  -- 3. `set_pml4_entry ctx.hw 0 e` writes `ram pml4F 0`
  let hw1 : GenericHw arch_x86_core.paging.Entry64 :=
    { ctx.hw with ram := fun f i => if f = pml4F ∧ i = 0 then (ctx.hw.rootFrame <<< 12) ||| 7#64 else ctx.hw.ram f i }
  have hset_pml4 : arch_x86_core.live_paging.set_pml4_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx.hw 0#usize
      ⟨(ctx.hw.rootFrame <<< 12) ||| 7#64⟩ = ok hw1 := by
    unfold arch_x86_core.live_paging.set_pml4_entry
    have hpw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pml4_window = ok 0xC060_5000#usize := rfl
    have hmul0 : (0#usize * 8#usize : Result Std.Usize) = ok 0#usize := by
      rcases spec_to_ok (UScalar.mul_spec (x := 0#usize) (y := 8#usize) (by scalar_tac)) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hadd0 : (0xC060_5000#usize + 0#usize : Result Std.Usize) = ok 0xC060_5000#usize := by
      rcases usize_add_ok 0xC060_5000#usize 0#usize (by scalar_tac) with ⟨c, hc, hcv⟩
      rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
    have hww : ctx.hw.mmuTranslate (BitVec.setWidth 32 (0xC060_5000#usize : Std.Usize).bv) ring0Write =
        some (pml4F, 0#12) := by
      have h0 : BitVec.setWidth 32 (0xC060_5000#usize : Std.Usize).bv =
          BitVec.ofNat 32 (3221225472 + 788992 * 8) := by
        apply BitVec.eq_of_toNat_eq
        simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
        change (0xC060_5000#usize : Std.Usize).val % 2 ^ 32 = (3221225472 + 788992 * 8) % 2 ^ 32
        scalar_tac
      rw [h0]
      have hwk := walk_pae_kernel_leaf ctx.hw 788992 ring0Write htlb hpae (by omega) (by omega)
        hself ⟨hpml5.1, hpml5.2.1⟩ (Or.inr rfl)
      simpa [pml4F] using hwk
    have hst : (GenericHw.x86Inst arch_x86_core.paging.Entry64).store
        arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy ctx.hw 0xC060_5000#usize
        ⟨(ctx.hw.rootFrame <<< 12) ||| 7#64⟩ = ok hw1 := by
      dsimp only [GenericHw.x86Inst]
      unfold GenericHw.store GenericHw.storeU64
      simp only [hpae, ↓reduceIte, ↓reduceDIte, hww, hw1]; rfl
    have hlt512 : 0#usize < 512#usize := by scalar_tac
    simp only [hpw, hmul0, hadd0, massert, hlt512, ↓reduceIte, Std.bind_ok, lift, GenericHw.hardwareInst, hst]
  -- 4. `write_entry hw1 (787968 + 4) _` writes `ram rootFrame 4`
  let hw2 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw1 with ram := fun f i => if f = hw1.rootFrame ∧ i = 4 then (pml4F <<< 12) ||| 3#64 else hw1.ram f i }
  have hne5 : ctx.hw.rootFrame ≠ pml4F := hpml5.2.2.symm
  have hrf1 : hw1.rootFrame = ctx.hw.rootFrame :=
    GenericHw.rootFrame_eq_of_cr3_ram ctx.hw hw1 rfl rfl rfl (fun _ => by
      have hne : ctx.hw.cr3Frame ≠ pml4F := hpml5_ne_cr3.symm
      split_ifs <;> simp [hw1, hne])
  have hrf2 : hw2.rootFrame = ctx.hw.rootFrame := by
    have h1 := GenericHw.rootFrame_eq_of_cr3_ram hw1 hw2 rfl rfl rfl (fun _ => by
      have hne : hw1.cr3Frame ≠ hw1.rootFrame := by rw [hrf1]; exact hcr3_ne_root
      split_ifs <;> simp [hw2, hne])
    exact h1.trans hrf1
  have hhw1_self : present64 (hw1.ram hw1.rootFrame 3) = true ∧
      (hw1.ram hw1.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw1.ram hw1.rootFrame 3) = hw1.rootFrame := by
    rw [hrf1]; simpa [hw1, hne5] using hself
  have hwe4 : arch_x86_core.live_paging.write_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry hw1 787972#usize
      ⟨(pml4F <<< 12) ||| 3#64⟩ =
      ok (⟨hw1.ram hw1.rootFrame 4⟩, hw2) := by
    unfold arch_x86_core.live_paging.write_entry arch_x86_core.paging.write_live_entry
    have hwr := walk_pae_root_slot hw1 4 ring0Read htlb hpae (by omega) hhw1_self (Or.inl rfl)
    have hww := walk_pae_root_slot hw1 4 ring0Write htlb hpae (by omega) hhw1_self (Or.inr rfl)
    have hsw : arch_x86_core.live_paging.swap_entry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw1 787972#usize
        ⟨(pml4F <<< 12) ||| 3#64⟩ = ok (⟨hw1.ram hw1.rootFrame 4⟩, hw2) :=
      (load_swap_pae_of_walk hw1 787972#usize ⟨(pml4F <<< 12) ||| 3#64⟩ hw1.rootFrame 4
        hpae (by scalar_tac) (by omega) hwr hww).2
    have hkr : arch_x86_core.paging.kernel_root_slot
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry 787972#usize = ok none := by
      unfold arch_x86_core.paging.kernel_root_slot
      have hrb_e : arch_x86_core.paging.root_base_for_mode 3#usize 512#usize = ok 787968#usize :=
        HardwareModel.root_base_pae
      have hepp : (EntryModel.inst (E := arch_x86_core.paging.Entry64)).epp = ok 512#usize := by
        simpa [EntryModel.epp, EntryModel.isPae] using EntryModel.epp_eq (E := arch_x86_core.paging.Entry64)
      have hisp : (EntryModel.inst (E := arch_x86_core.paging.Entry64)).is_pae = ok true := EntryModel.is_pae_eq
      change (do
        let b ← (EntryModel.inst (E := arch_x86_core.paging.Entry64)).is_pae
        let (levels, first) ← if b then ok (3#usize, 5#usize) else ok (2#usize, 769#usize)
        let epp ← (EntryModel.inst (E := arch_x86_core.paging.Entry64)).epp
        let root_base ← arch_x86_core.paging.root_base_for_mode levels epp
        let i ← root_base + first
        if 787972#usize >= i then do
          let i1 ← root_base + epp
          if 787972#usize < i1 then do let i2 ← 787972#usize - root_base; ok (some i2)
          else ok none
        else ok none) = ok none
      rw [hisp, result_bind_ok]; simp only [↓reduceIte, result_bind_ok2]
      rw [hepp, result_bind_ok, hrb_e, result_bind_ok]
      rcases usize_add_ok 787968#usize 5#usize (by scalar_tac) with ⟨c, hc, hcv⟩
      rw [hc, result_bind_ok]
      have hlt : ¬ (787972#usize >= c) := by scalar_tac
      simp [hlt]
    rw [hsw, result_bind_ok2, hkr, result_bind_ok]; simp only [Std.bind_ok]; rfl
  refine ⟨hw2, ?_, htlb, hpae, rfl, rfl, rfl, rfl, hrf2, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · unfold arch_x86_core.boot_paging.setup_long_mode_tables
    rw [hcur, result_bind_ok]
    have hpw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pml4_window = ok 0xC060_5000#usize := rfl
    rw [hpw, result_bind_ok, hpml_pg, result_bind_ok]
    have hshr : (UScalar.ofNat (ctx.hw.rootFrame.toNat * 4096) (by scalar_tac) >>> 12#i32 : Result Std.U64) =
        ok ⟨ctx.hw.rootFrame⟩ := by
      simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
      have hge0 : (12#i32 : Std.I32).val ≥ 0 := by scalar_tac
      have hlt12 : (12#i32 : Std.I32).toNat < UScalarTy.U64.numBits := by scalar_tac
      rw [if_pos hge0, if_pos hlt12]
      congr 1; apply UScalar.eq_of_val_eq
      have h12 : (12#i32 : Std.I32).toNat = 12 := by scalar_tac
      rw [h12]
      show ((UScalar.ofNat (ctx.hw.rootFrame.toNat * 4096) (by scalar_tac)).bv >>> 12).toNat = ctx.hw.rootFrame.toNat
      rw [BitVec.toNat_ushiftRight]
      simp [UScalar.ofNat, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hr_lt]
    rw [hshr, result_bind_ok, entry64_new_user_val, result_bind_ok, hset_pml4, result_bind_ok]
    have hrb : arch_x86_core.paging.CpuPaging.root_base ctx.state.paging = ok 787968#usize := by
      unfold arch_x86_core.paging.CpuPaging.root_base; rw [hmode]; simp only [Std.bind_ok]; exact HardwareModel.root_base_pae
    rw [hrb, result_bind_ok]
    rcases usize_add_ok 787968#usize 4#usize (by scalar_tac) with ⟨r4, hr4, hr4v⟩
    have hr4_eq : r4 = 787972#usize := by apply UScalar.eq_of_val_eq; scalar_tac
    rw [hr4, hr4_eq, result_bind_ok, entry64_new_val, result_bind_ok, hwe4, result_bind_ok2]
  · intro k hk
    rw [hrf2]
    simp only [hw2, hw1, hrf1, hk, and_false, ↓reduceIte, hne5, false_and]
  · intro i
    have hne : ctx.hw.cr3Frame ≠ pml4F := hpml5_ne_cr3.symm
    change hw2.ram ctx.hw.cr3Frame i = ctx.hw.ram ctx.hw.cr3Frame i
    simp only [hw2, hw1, hrf1, hcr3_ne_root, hne, false_and, ↓reduceIte]

/-- **Honest Legacy Boot Theorem (NO `GenericInv` hypothesis, NO fake `rootFrame`, NO `hw1_ram` bridge,
    NO `address_of` aliasing — works even when all boot arrays start all-zero!)**:
    Starting from `BootEntryPrecondition` (`CR0.PE=1, CR0.PG=0, CR4.PAE=0`) and a zeroed `root`,
    `boot_paging.enable_legacy` builds all tables, installs them into `hw1.ram` via
    `Hardware::boot_table_page` / `commit_boot_table`, writes `CR3 := (bootFrames 0 << 12) as u32`
    and `CR0 |= PG | WP`. Directly feeding `hw1` into `finish_setup_legacy` → `setup_descriptor_tables`
    **DERIVES** `CR0.PG = 1 ∧ GenericInv ∧ GdtSafe`. -/
theorem boot_legacy_full
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
    (kernel_phys kernel_pages : Std.Usize)
    (root scratch pt1 pt2 pt_top : Array arch_x86_core.paging.Entry32 1024#usize)
    (ts te re ds de : Std.Usize) (stack : Std.U32)
    (_hpre : (ctx.hw.cr0.bv &&& 0x1#32) = 0x1#32 ∧ (ctx.hw.cr0.bv &&& 0x8000_0000#32) = 0#32)
    (hpae0 : ctx.hw.paeEnabled = false)
    (hidx0 : ctx.hw.bootTableIdx = 0)
    (hroot0 : ∀ i (hi : i < 1024), root.val[i]'(by rw [Array.length_eq]; exact hi) = 0#u32)
    (hhi : ∀ f i, (ctx.hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64)
    (hrefs : ∀ f, ctx.hw.refs f < 2 ^ 32)
    (hr_lt : (ctx.hw.bootFrames 0).val < 2 ^ 20)
    (hpk1_lt : (ctx.hw.bootFrames 2).val < 2 ^ 20) (hpk2_lt : (ctx.hw.bootFrames 3).val < 2 ^ 20)
    (hpk1_ne : (ctx.hw.bootFrames 2).bv ≠ (ctx.hw.bootFrames 0).bv)
    (hpk2_ne : (ctx.hw.bootFrames 3).bv ≠ (ctx.hw.bootFrames 0).bv)
    (hrz : (ctx.hw.bootFrames 0).bv ≠ ctx.hw.zeroFrame) (hr0 : (ctx.hw.bootFrames 0).bv ≠ 0#64)
    (hrs : ctx.hw.isShared (ctx.hw.bootFrames 0).bv = false)
    (hrk : ctx.hw.kernelFrames (ctx.hw.bootFrames 0).bv = false)
    (hmode : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
    (hts : 788480 ≤ ts.val) (hte_lo : 788480 ≤ te.val) (hte_hi : te.val ≤ 790528) (hre_hi : re.val ≤ 790528)
    (htss_sz : ∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
      1 ≤ (UScalar.cast .U32 sz).val)
    (haddr_ok : ∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) :
    ∃ hw1 root' scratch' pt1' pt2' ctx2 ctx3,
      arch_x86_core.boot_paging.enable_legacy
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
        ctx.hw kernel_phys kernel_pages root scratch pt1 pt2 pt_top =
        ok (hw1, root', scratch', pt1', pt2') ∧
      arch_x86_core.boot_paging.finish_setup_legacy
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { ctx with hw := hw1 } ts te re ds de = ok ctx2 ∧
      arch_x86_core.segments.setup_descriptor_tables
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx2 stack = ok ctx3 ∧
      (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
      GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val) := by
  let root_page := ctx.hw.bootFrames 0
  let pt_kernel_page := ctx.hw.bootFrames 2
  let pt_kernel2_page := ctx.hw.bootFrames 3
  rcases enable_legacy_boot_spec ctx.hw kernel_phys kernel_pages root scratch pt1 pt2 pt_top hidx0 hroot0 with
    ⟨hw1, root', scratch', pt1', pt2', hen, h1_cr3, h1_cr0, h1_cr4, h1_tlb, _, h1_refs, h1_zf,
     h1_sh, h1_kf, _, h1_root, h1_hi, hr768, hr770, hr771, hr_user⟩
  have hpae1 : hw1.paeEnabled = false := by unfold GenericHw.paeEnabled; rw [h1_cr4]; exact hpae0
  have hrf1 : hw1.rootFrame = root_page.bv := by
    unfold GenericHw.rootFrame GenericHw.cr3Frame
    simp only [hpae1, Bool.false_eq_true, ↓reduceIte, h1_cr3]
    change BitVec.setWidth 64 ((BitVec.setWidth 32 (root_page.bv <<< 12)) >>> 12) = root_page.bv
    have hlt : root_page.bv < 0x10_0000#64 := BitVec.lt_def.mpr (by simpa using hr_lt)
    generalize root_page.bv = x at hlt ⊢; clear * - hlt; bv_decide
  have hhw1_pg : (hw1.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 := by
    rw [h1_cr0]
    change ((((ctx.hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 0x8000_0000#32) = 0x8000_0000#32)
    generalize ctx.hw.cr0.bv = c; clear * -; bv_decide
  have hbit32_props : ∀ (p : Std.U64), p.val < 2 ^ 20 →
      let w : BitVec 64 := BitVec.setWidth 64 (BitVec.setWidth 32 ((p.bv <<< 12) ||| 3#64))
      present32 (BitVec.setWidth 32 w) = true ∧ (w &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 w)) = p.bv := by
    intro p hp
    have hlt : p.bv < 0x10_0000#64 := BitVec.lt_def.mpr (by simpa using hp)
    refine ⟨?_, ?_, ?_⟩
    · unfold present32; generalize p.bv = x; clear * -; bv_decide
    · generalize p.bv = x; clear * -; bv_decide
    · unfold frame32; generalize p.bv = x at hlt ⊢; clear * - hlt; bv_decide
  have h768_val : hw1.ram hw1.rootFrame 768 = BitVec.setWidth 64 (BitVec.setWidth 32 ((root_page.bv <<< 12) ||| 3#64)) := by
    rw [hrf1, h1_root 768 (by omega), hr768]
  have hself1 : present32 (BitVec.setWidth 32 (hw1.ram hw1.rootFrame 768)) = true ∧
      (hw1.ram hw1.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw1.ram hw1.rootFrame 768))) = hw1.rootFrame := by
    rw [h768_val, hrf1]; exact hbit32_props root_page hr_lt
  -- Step 2: `remove_identity_mapping` clears `root[0] := 0`, establishing `GenericInv hw2`!
  let hw2 : GenericHw arch_x86_core.paging.Entry32 :=
    { hw1 with ram := fun f i => if f = hw1.rootFrame ∧ i = 0 then 0#64 else hw1.ram f i,
               tlb := fun _ => none }
  have hrf2 : hw2.rootFrame = root_page.bv :=
    (GenericHw.rootFrame_eq_of_cr3_ram hw1 hw2 rfl rfl rfl (fun hp => by rw [hpae1] at hp; cases hp)).trans hrf1
  have hrb : arch_x86_core.paging.CpuPaging.root_base ctx.state.paging = ok 786432#usize := by
    unfold arch_x86_core.paging.CpuPaging.root_base; rw [hmode]; simp only [Std.bind_ok]; exact LegacyHardwareModel.root_base_legacy
  have hwe0 : arch_x86_core.live_paging.write_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry hw1 786432#usize 0#u32 =
      ok (⟨BitVec.setWidth 32 (hw1.ram hw1.rootFrame 0)⟩, hw2) := by
    unfold arch_x86_core.live_paging.write_entry arch_x86_core.paging.write_live_entry
    have hwr := walk_legacy_root_slot hw1 0 ring0Read h1_tlb hpae1 (by omega) hself1 (Or.inl rfl)
    have hww := walk_legacy_root_slot hw1 0 ring0Write h1_tlb hpae1 (by omega) hself1 (Or.inr rfl)
    have hsw : arch_x86_core.live_paging.swap_entry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32) hw1 786432#usize 0#u32 =
        ok (⟨BitVec.setWidth 32 (hw1.ram hw1.rootFrame 0)⟩, hw2) := by
      have h0 := (load_swap_legacy_of_walk hw1 786432#usize 0#u32 hw1.rootFrame 0
        hpae1 (by scalar_tac) (by omega) hwr hww).2
      simpa [hw2, h1_tlb] using h0
    have hkr : arch_x86_core.paging.kernel_root_slot
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry 786432#usize = ok none :=
      ForkCleanRefinement.kernel_root_slot_user_root (E := arch_x86_core.paging.Entry32) 786432#usize 0
        (by simp [userRootCount, EntryModel.isPae]) (by simp [rootBaseIdx, EntryModel.isPae])
    rw [hsw, result_bind_ok2, hkr, result_bind_ok]; simp only [Std.bind_ok]; rfl
  have hrem : arch_x86_core.boot_paging.remove_identity_mapping
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry { ctx with hw := hw1 } =
      ok { ctx with hw := hw2 } := by
    unfold arch_x86_core.boot_paging.remove_identity_mapping
    rw [hrb, result_bind_ok]
    have hdef : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.coredefaultDefaultInst.default = ok 0#u32 := rfl
    rw [hdef, result_bind_ok, hwe0, result_bind_ok2]
    unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.paging.sync_pae_hw_pdpt_core
           arch_x86_core.live_paging.reload_cr3
    have hisp : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae = ok false := rfl
    simp [GenericHw.hardwareInst, GenericHw.x86Inst, hisp, massert, hw2]
  -- DERIVE `GenericInv hw2` FROM SCRATCH!
  have huser2 : ∀ k, k < 768 → EntryModel.isPresent (hw2.ram hw2.rootFrame k) = false := by
    intro k hk; rw [hrf2]
    by_cases hk0 : k = 0
    · subst hk0; simp [hw2, hrf1, EntryModel.isPresent]
    · have h0 := hr_user k ⟨by omega, hk⟩
      have hval : hw2.ram root_page.bv k = 0#64 := by
        dsimp only [hw2]; rw [hrf1]
        simp only [hk0, and_false, ↓reduceIte]
        rw [h1_root k (by omega), h0]; rfl
      rw [hval]; rfl
  have hinv2 : GenericInv hw2 := by
    refine genericInv_of_boot_legacy hw2 rfl hpae1 hhw1_pg ?_ (h1_refs.symm ▸ hrefs)
      (hrf2.symm ▸ h1_zf.symm ▸ hrz) (hrf2.symm ▸ hr0) (hrf2.symm ▸ h1_sh.symm ▸ hrs) (hrf2.symm ▸ h1_kf.symm ▸ hrk) ?_ huser2
    · intro f i
      dsimp only [hw2]; split_ifs
      · clear * -; bv_decide
      · exact h1_hi hhi f i
    · rw [hrf2]
      have h2_768 : hw2.ram root_page.bv 768 = hw1.ram hw1.rootFrame 768 := by
        dsimp only [hw2]; rw [hrf1]; simp
      rw [h2_768, ← hrf1]; exact hself1
  have hpt2 : ∀ idx, (idx = 770 ∨ idx = 771) →
      present32 (BitVec.setWidth 32 (hw2.ram hw2.rootFrame idx)) = true ∧
      (hw2.ram hw2.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw2.ram hw2.rootFrame idx))) ≠ hw2.rootFrame := by
    rintro idx (rfl | rfl)
    · rw [hrf2]
      have hval : hw2.ram root_page.bv 770 = BitVec.setWidth 64 (BitVec.setWidth 32 ((pt_kernel_page.bv <<< 12) ||| 3#64)) := by
        dsimp only [hw2]; rw [hrf1]
        simp only [show (770 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        rw [h1_root 770 (by omega), hr770]
      have h := hbit32_props pt_kernel_page hpk1_lt
      rw [hval]; exact ⟨h.1, h.2.1, by rw [h.2.2]; exact hpk1_ne⟩
    · rw [hrf2]
      have hval : hw2.ram root_page.bv 771 = BitVec.setWidth 64 (BitVec.setWidth 32 ((pt_kernel2_page.bv <<< 12) ||| 3#64)) := by
        dsimp only [hw2]; rw [hrf1]
        simp only [show (771 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        rw [h1_root 771 (by omega), hr771]
      have h := hbit32_props pt_kernel2_page hpk2_lt
      rw [hval]; exact ⟨h.1, h.2.1, by rw [h.2.2]; exact hpk2_ne⟩
  -- Step 3: `harden_kernel` on REAL kernel-image bounds!
  rcases harden_kernel_boot_legacy { ctx with hw := hw2 } ts te re ds de hinv2 rfl huser2 hpt2
    hts hte_lo hte_hi hre_hi with ⟨ctx2, hhk, hcr0_2, hinv_c2⟩
  have hfin : arch_x86_core.boot_paging.finish_setup_legacy
      (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { ctx with hw := hw1 } ts te re ds de = ok ctx2 := by
    unfold arch_x86_core.boot_paging.finish_setup_legacy
    rw [hrem, result_bind_ok, hhk]
  -- Step 4: `setup_descriptor_tables`
  rcases setup_descriptor_tables_preserves_inv_and_gdt_safe ctx2 stack hinv_c2 (hcr0_2.symm ▸ hhw1_pg)
    htss_sz haddr_ok with ⟨ctx3, hdesc, hpg3, hinv3, hgdt3⟩
  exact ⟨hw1, root', scratch', pt1', pt2', ctx2, ctx3, hen, hfin, hdesc, hpg3, hinv3, hgdt3⟩

/-- Helper: `encode_pae_pdpte` succeeds for any entry within `physical_bits ∈ [32, 52]`. -/
private lemma encode_pae_pdpte_ok (e : Std.U64) (pb : Std.U32)
    (h32 : 32 ≤ pb.val) (h52 : pb.val ≤ 52)
    (hlt : (e.bv &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< pb.val)) :
    ∃ v, arch_x86_core.paging.encode_pae_pdpte e pb = ok (some v) := by
  unfold arch_x86_core.paging.encode_pae_pdpte
  have hnlt32 : ¬ (pb < 32#u32) := by scalar_tac
  have hngt52 : ¬ (pb > 52#u32) := by scalar_tac
  have hfl_p : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp only [hnlt32, hngt52, ↓reduceIte, hfl_p, lift, Std.bind_ok]
  by_cases hp0 : (e &&& 1#u64) = 0#u64
  · simp [hp0]
  · simp only [hp0, ↓reduceIte]
    have hsh : (1#u64 <<< pb : Result Std.U64) = ok ⟨1#64 <<< pb.val⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_UScalar, UScalar.shiftLeft]
      have hlt64 : pb.val < 64 := by scalar_tac
      simp [hlt64]
    rw [hsh, result_bind_ok]
    have hnge : ¬ ((e &&& arch_x86_core.paging.ADDR_MASK_64) >= ⟨1#64 <<< pb.val⟩) := by
      unfold arch_x86_core.paging.ADDR_MASK_64; intro hge
      have h1 := BitVec.lt_def.mp hlt
      have h2 : (1#64 <<< pb.val).toNat ≤ (e.bv &&& 0x000F_FFFF_FFFF_F000#64).toNat := hge
      omega
    have hwt : arch_x86_core.paging.flags.WRITE_THROUGH = ok 8#u64 := by
      unfold arch_x86_core.paging.flags.WRITE_THROUGH
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hcd : arch_x86_core.paging.flags.CACHE_DISABLE = ok 16#u64 := by
      unfold arch_x86_core.paging.flags.CACHE_DISABLE
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    simp only [hnge, ↓reduceIte, hwt, hcd, lift, Std.bind_ok]; exact ⟨_, rfl⟩

/-- Helper: `sync_pae_hw_pdpt_core` loops succeed on any PAE boot `hw` satisfying `GenericInv` with empty user roots. -/
private lemma sync_pae_pdpt_boot_ok
    (hw : GenericHw arch_x86_core.paging.Entry64) (hp0 : Array Std.U64 4#usize)
    (hinv : GenericInv hw) (huser : ∀ k, k < 3 → hw.ram hw.rootFrame k = 0#64) :
    arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      { start := 0#usize, «end» := 3#usize } hw 787968#usize false = ok hw ∧
    ∃ hp',
      arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        { start := 0#usize, «end» := 4#usize } hw hp0
        hw.machine.caps.physical_bits 787968#usize = ok (true, hp') := by
  have hload2 : ∀ (k : Nat) (slot : Std.Usize), k < 4 → slot.val = 787968 + k →
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw slot =
        ok ⟨hw.ram hw.rootFrame k⟩ := by
    intro k slot hk hslot
    exact ForkCleanRefinement.load_root_slot_generic_nt (E := arch_x86_core.paging.Entry64)
      hw slot k (genericInv_flush_tlb hw hinv) (tlbCoherentOnRoot_of_inv hw hinv) (by simp [EntryModel.epp, EntryModel.isPae]; omega)
      (by simp [rootBaseIdx, EntryModel.isPae]; omega)
  have hpres64 : ∀ e : Std.U64,
      (do let i ← arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw e
          let i1 ← arch_x86_core.paging.flags.PRESENT
          let i2 ← lift (i &&& i1)
          ok (i2 != 0#u64)) = ok (present64 e.bv) := by
    intro e
    have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    unfold arch_x86_core.paging.flags.PRESENT present64
           arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    simp only [Std.bind_ok, hsh0, lift]; rfl
  constructor
  · have hstep0 : ∀ (n : Nat) (s : Std.Usize), 3 - s.val = n →
        arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
          { start := s, «end» := 3#usize } hw 787968#usize false = ok hw := by
      intro n; induction n with
      | zero => intro s hs; rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0, range_next_done s 3#usize (by scalar_tac), result_bind_ok2]
      | succ n ih =>
        intro s hs; rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
        rcases range_next_step s 3#usize (by scalar_tac) with ⟨s1, hnext, hs1⟩
        rw [hnext, result_bind_ok2]; dsimp only
        rcases usize_add_ok 787968#usize s (by scalar_tac) with ⟨slot, hslot_eq, hslot_v⟩
        rw [hslot_eq, result_bind_ok]
        have hlt_ne : ¬ (slot >= arch_x86_core.paging.NUM_ENTRIES) := by
          unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
        simp only [hlt_ne, ↓reduceIte]
        rw [hload2 s.val slot (by scalar_tac) (by scalar_tac), result_bind_ok, hpres64,
            huser s.val (by scalar_tac)]
        simp only [present64, result_bind_ok, Bool.false_eq_true, ↓reduceIte]
        exact ih s1 (by scalar_tac)
    exact hstep0 3 0#usize (by scalar_tac)
  · have ⟨hpb32', hpb52', hpb_lt⟩ := hinv.pae_phys_bits rfl
    have hstep1 : ∀ (n : Nat) (s : Std.Usize) (hp : Array Std.U64 4#usize), 4 - s.val = n →
        ∃ hp',
          arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1
            arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
            { start := s, «end» := 4#usize } hw hp
            hw.machine.caps.physical_bits 787968#usize = ok (true, hp') := by
      intro n; induction n with
      | zero => intro s hp hs; rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1, range_next_done s 4#usize (by scalar_tac), result_bind_ok2]; exact ⟨hp, rfl⟩
      | succ n ih =>
        intro s hp hs; rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
        rcases range_next_step s 4#usize (by scalar_tac) with ⟨s1, hnext, hs1⟩
        rw [hnext, result_bind_ok2]; dsimp only
        rcases usize_add_ok 787968#usize s (by scalar_tac) with ⟨slot, hslot_eq, hslot_v⟩
        rw [hslot_eq, result_bind_ok]
        have hlt_ne : ¬ (slot >= arch_x86_core.paging.NUM_ENTRIES) := by
          unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
        simp only [hlt_ne, ↓reduceIte]
        rw [hload2 s.val slot (by scalar_tac) (by scalar_tac), result_bind_ok]
        have hraw : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
            ⟨hw.ram hw.rootFrame s.val⟩ = ok ⟨hw.ram hw.rootFrame s.val⟩ := rfl
        rw [hraw, result_bind_ok]
        rcases encode_pae_pdpte_ok ⟨hw.ram hw.rootFrame s.val⟩ hw.machine.caps.physical_bits
            hpb32' hpb52' (hpb_lt s.val (by scalar_tac)) with ⟨v, hv⟩
        rw [hv, result_bind_ok]; dsimp only
        rcases array_update_ok hp s v (by scalar_tac) with ⟨hp1, hup⟩
        rw [hup, result_bind_ok]; exact ih s1 hp1 (by scalar_tac)
    exact hstep1 4 0#usize hp0 (by scalar_tac)

/-- Exact value of `encode_pae_pdpte` on a freshly built boot PDPTE `(p << 12) | 3`. -/
private lemma encode_pae_pdpte_boot_val (p : Std.U64) (pb : Std.U32)
    (h32 : 32 ≤ pb.val) (h52 : pb.val ≤ 52) (hp_lt : p.val < 2 ^ 40)
    (hlt : (p.bv <<< 12) < (1#64 <<< pb.val)) :
    arch_x86_core.paging.encode_pae_pdpte ⟨(p.bv <<< 12) ||| 3#64⟩ pb =
      ok (some ⟨(p.bv <<< 12) ||| 1#64⟩) := by
  unfold arch_x86_core.paging.encode_pae_pdpte
  have hnlt32 : ¬ (pb < 32#u32) := by scalar_tac
  have hngt52 : ¬ (pb > 52#u32) := by scalar_tac
  have hfl_p : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hwt : arch_x86_core.paging.flags.WRITE_THROUGH = ok 8#u64 := by
    unfold arch_x86_core.paging.flags.WRITE_THROUGH
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hcd : arch_x86_core.paging.flags.CACHE_DISABLE = ok 16#u64 := by
    unfold arch_x86_core.paging.flags.CACHE_DISABLE
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh : (1#u64 <<< pb : Result Std.U64) = ok ⟨1#64 <<< pb.val⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_UScalar, UScalar.shiftLeft]
    have hlt64 : pb.val < 64 := by scalar_tac
    simp [hlt64]
  have hp_ne : (((⟨(p.bv <<< 12) ||| 3#64⟩ : Std.U64) &&& 1#u64) = 0#u64) = False := by
    simp only [eq_iff_iff, iff_false]; intro h
    have hv := congrArg UScalar.bv h
    change (((p.bv <<< 12) ||| 3#64) &&& 1#64) = 0#64 at hv
    generalize p.bv = x at hv; bv_decide
  have hlt_bv : p.bv < 0x100_0000_0000#64 := BitVec.lt_def.mpr (by simpa using hp_lt)
  have hmask : (((p.bv <<< 12) ||| 3#64) &&& 0x000F_FFFF_FFFF_F000#64) = (p.bv <<< 12) := by
    generalize p.bv = x at hlt_bv ⊢; bv_decide
  have hnge : ¬ (((⟨(p.bv <<< 12) ||| 3#64⟩ : Std.U64) &&& arch_x86_core.paging.ADDR_MASK_64) >= ⟨1#64 <<< pb.val⟩) := by
    unfold arch_x86_core.paging.ADDR_MASK_64; intro hge
    have h1 := BitVec.lt_def.mp hlt
    have h2 : (1#64 <<< pb.val).toNat ≤ (((p.bv <<< 12) ||| 3#64) &&& 0x000F_FFFF_FFFF_F000#64).toNat := hge
    rw [hmask] at h2; omega
  simp only [hnlt32, hngt52, ↓reduceIte, hfl_p, lift, Std.bind_ok, hp_ne, hsh, hnge, hwt, hcd]
  congr 1; congr 1; apply UScalar.eq_of_val_eq
  unfold arch_x86_core.paging.ADDR_MASK_64
  change ((((p.bv <<< 12) ||| 3#64) &&& 0x000F_FFFF_FFFF_F000#64) |||
    (((p.bv <<< 12) ||| 3#64) &&& ((1#64 ||| 8#64) ||| 16#64))).toNat = ((p.bv <<< 12) ||| 1#64).toNat
  congr 1; generalize p.bv = x at hlt_bv ⊢; bv_decide

private lemma encode_pae_pdpte_zero (pb : Std.U32) (h32 : 32 ≤ pb.val) (h52 : pb.val ≤ 52) :
    arch_x86_core.paging.encode_pae_pdpte 0#u64 pb = ok (some 0#u64) := by
  unfold arch_x86_core.paging.encode_pae_pdpte
  have hnlt32 : ¬ (pb < 32#u32) := by scalar_tac
  have hngt52 : ¬ (pb > 52#u32) := by scalar_tac
  have hfl_p : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  simp [hnlt32, hngt52, hfl_p, lift]

/-- Post-enable PAE boot (`finish_setup_pae` → `setup_descriptor_tables`) for any state `hw1`
    whose `CR3` derives `rootFrame = root_page`. -/
private lemma boot_pae_post_enable
    (st0 : arch_x86_core.core_state.CoreState)
    (hw1_ram : GenericHw arch_x86_core.paging.Entry64)
    (root_page pt_k1_page pt_k2_page pt_k3_page : Std.U64)
    (pdptF : BitVec 64) (ts te re ds de : Std.Usize) (stack : Std.U32)
    (hmode0 : st0.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae)
    (htlb1 : hw1_ram.tlb = fun _ => none)
    (hhw1_pg : (hw1_ram.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32)
    (hhw1_pae : hw1_ram.paeEnabled = true)
    (hhw1_efer : hw1_ram.eferLma = false)
    (hhw1_cr3f : hw1_ram.cr3Frame = pdptF)
    (hrf1 : hw1_ram.rootFrame = root_page.bv)
    (hrefs : ∀ f, hw1_ram.refs f < 2 ^ 32)
    (hpb32 : 32 ≤ hw1_ram.machine.caps.physical_bits.val)
    (hpb52 : hw1_ram.machine.caps.physical_bits.val ≤ 52)
    (hr_pb : (root_page.bv <<< 12) < (1#64 <<< hw1_ram.machine.caps.physical_bits.val))
    (hr_lt : root_page.val < 2 ^ 40)
    (hpk1_lt : pt_k1_page.val < 2 ^ 40) (hpk2_lt : pt_k2_page.val < 2 ^ 40)
    (hpk3_lt : pt_k3_page.val < 2 ^ 40)
    (hpk1_ne : pt_k1_page.bv ≠ root_page.bv)
    (hpk2_ne : pt_k2_page.bv ≠ root_page.bv)
    (hpk3_ne : pt_k3_page.bv ≠ root_page.bv)
    (hpk1_z : pt_k1_page.bv ≠ hw1_ram.zeroFrame)
    (hpk1_s : hw1_ram.isShared pt_k1_page.bv = false)
    (hpk1_k : hw1_ram.kernelFrames pt_k1_page.bv = false)
    (hrz : root_page.bv ≠ hw1_ram.zeroFrame) (hr0 : root_page.bv ≠ 0#64)
    (hrs : hw1_ram.isShared root_page.bv = false) (hrk : hw1_ram.kernelFrames root_page.bv = false)
    (hpdpt_disj : pdptF ≠ root_page.bv ∧ hw1_ram.kernelFrames pdptF = true ∧
      pdptF ≠ pt_k1_page.bv ∧ pdptF ≠ pt_k2_page.bv ∧ pdptF ≠ pt_k3_page.bv)
    (h1_val : hw1_ram.ram hw1_ram.rootFrame 1 = 0#64)
    (h2_val : hw1_ram.ram hw1_ram.rootFrame 2 = 0#64)
    (h3_val : hw1_ram.ram hw1_ram.rootFrame 3 = (root_page.bv <<< 12) ||| 3#64)
    (h5_val : hw1_ram.ram hw1_ram.rootFrame 5 = (pt_k1_page.bv <<< 12) ||| 3#64)
    (h6_val : hw1_ram.ram hw1_ram.rootFrame 6 = (pt_k2_page.bv <<< 12) ||| 3#64)
    (h7_val : hw1_ram.ram hw1_ram.rootFrame 7 = (pt_k3_page.bv <<< 12) ||| 3#64)
    (hts : 788992 ≤ ts.val) (hte_lo : 788992 ≤ te.val) (hte_hi : te.val ≤ 790528)
    (hre_hi : re.val ≤ 790528) (hds : 788992 ≤ ds.val) (hde_hi : de.val ≤ 790528)
    (htss_sz : ∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
      1 ≤ (UScalar.cast .U32 sz).val)
    (haddr_ok : ∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) :
    ∃ ctx2 ctx3,
      arch_x86_core.boot_paging.finish_setup_pae
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        { hw := hw1_ram, state := st0 } ts te re ds de = ok ctx2 ∧
      arch_x86_core.segments.setup_descriptor_tables
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx2 stack = ok ctx3 ∧
      (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
      GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val) := by
  have hbit64_props : ∀ (p : Std.U64), p.val < 2 ^ 40 →
      let w : BitVec 64 := (p.bv <<< 12) ||| 3#64
      present64 w = true ∧ (w &&& 0x2#64) ≠ 0#64 ∧ frame64 w = p.bv ∧
      (w &&& 0x000F_FFFF_FFFF_F000#64) = (p.bv <<< 12) := by
    intro p hp
    have hlt : p.bv < 0x100_0000_0000#64 := BitVec.lt_def.mpr (by simpa using hp)
    refine ⟨?_, ?_, ?_, ?_⟩
    · unfold present64; generalize p.bv = x; clear * -; bv_decide
    · generalize p.bv = x; clear * -; bv_decide
    · unfold frame64; generalize p.bv = x at hlt ⊢; clear * - hlt; bv_decide
    · generalize p.bv = x at hlt ⊢; clear * - hlt; bv_decide
  have hself1 : present64 (hw1_ram.ram hw1_ram.rootFrame 3) = true ∧
      (hw1_ram.ram hw1_ram.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw1_ram.ram hw1_ram.rootFrame 3) = hw1_ram.rootFrame := by
    have h := hbit64_props root_page hr_lt
    rw [h3_val, hrf1]; exact ⟨h.1, h.2.1, h.2.2.1⟩
  have hpml5_1 : present64 (hw1_ram.ram hw1_ram.rootFrame 5) = true ∧
      (hw1_ram.ram hw1_ram.rootFrame 5 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw1_ram.ram hw1_ram.rootFrame 5) ≠ hw1_ram.rootFrame := by
    have h := hbit64_props pt_k1_page hpk1_lt
    rw [h5_val, hrf1]; exact ⟨h.1, h.2.1, by rw [h.2.2.1]; exact hpk1_ne⟩
  have hpml5_ne_cr3 : frame64 (hw1_ram.ram hw1_ram.rootFrame 5) ≠ hw1_ram.cr3Frame := by
    have h := hbit64_props pt_k1_page hpk1_lt
    rw [h5_val, h.2.2.1, hhw1_cr3f]; exact hpdpt_disj.2.2.1.symm
  -- Step 2a: optional `setup_long_mode_tables` (handles BOTH `long_mode = true` and `false`!)
  have hlm_step : ∃ hw1a,
      (do let m ← (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine hw1_ram
          let b ← arch_x86_core.cpu.CpuCapabilities.long_mode m.caps
          (if b then arch_x86_core.boot_paging.setup_long_mode_tables
            (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw1_ram, state := st0 }
           else ok { hw := hw1_ram, state := st0 })) = ok { hw := hw1a, state := st0 } ∧
      hw1a.tlb = (fun _ => none) ∧ hw1a.paeEnabled = true ∧ hw1a.cr0 = hw1_ram.cr0 ∧
      hw1a.cr3 = hw1_ram.cr3 ∧ hw1a.eferLma = hw1_ram.eferLma ∧
      hw1a.rootFrame = hw1_ram.rootFrame ∧ hw1a.zeroFrame = hw1_ram.zeroFrame ∧
      hw1a.isShared = hw1_ram.isShared ∧ hw1a.kernelFrames = hw1_ram.kernelFrames ∧
      hw1a.refs = hw1_ram.refs ∧ hw1a.machine = hw1_ram.machine ∧
      (∀ k, k ≠ 4 → hw1a.ram hw1a.rootFrame k = hw1_ram.ram hw1_ram.rootFrame k) ∧
      (∀ i, hw1a.ram hw1a.cr3Frame i = hw1_ram.ram hw1_ram.cr3Frame i) := by
    unfold arch_x86_core.cpu.CpuCapabilities.long_mode
    have hsh2 : (1#u32 <<< 2#i32 : Result Std.U32) = ok 4#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    simp only [GenericHw.hardwareInst, hsh2, lift, Std.bind_ok]
    cases ((hw1_ram.machine.caps.features &&& 4#u32) != 0#u32)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact ⟨hw1_ram, rfl, htlb1, hhw1_pae, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ _ => rfl, fun _ => rfl⟩
    · simp only [↓reduceIte]
      have hrl : hw1_ram.rootFrame.toNat * 4096 < 2 ^ 64 := by
        rw [hrf1]; change root_page.val * 4096 < 2 ^ 64; omega
      have hcr3_nr : hw1_ram.cr3Frame ≠ hw1_ram.rootFrame := by rw [hhw1_cr3f, hrf1]; exact hpdpt_disj.1
      rcases setup_long_mode_tables_boot { hw := hw1_ram, state := st0 } htlb1 hhw1_pae hmode0 hrl hself1 hpml5_1
          hcr3_nr hpml5_ne_cr3 with
        ⟨hw1a, hlm_eq, h1, h2, h3, h3b, _, h3d, h5, h6, h7, h8, h9, h10, h11, h12⟩
      exact ⟨hw1a, hlm_eq, h1, h2, h3, h3b, h3d, h5, h6, h7, h8, h9, h10, h11, h12⟩
  rcases hlm_step with ⟨hw1a, hlm_eq, h1a_tlb, h1a_pae, h1a_cr0, h1a_cr3, h1a_efer, h1a_rf, h1a_zf, h1a_sh, h1a_kf, h1a_refs, h1a_mach, h1a_ram, h1a_cr3ram⟩
  have h1a_cr3f : hw1a.cr3Frame = pdptF := by unfold GenericHw.cr3Frame; rw [h1a_cr3]; exact hhw1_cr3f
  have hself1a : present64 (hw1a.ram hw1a.rootFrame 3) = true ∧
      (hw1a.ram hw1a.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw1a.ram hw1a.rootFrame 3) = hw1a.rootFrame := by
    rw [h1a_ram 3 (by omega), h1a_rf]; exact hself1
  -- Step 2b: `remove_identity_mapping` clears `root[0] := 0`, syncs `hw_pdpt`, DERIVES `GenericInv hw2`!
  let ram2 : BitVec 64 → Nat → BitVec 64 :=
    fun f i => if f = hw1a.rootFrame ∧ i = 0 then 0#64 else hw1a.ram f i
  let hw2 : GenericHw arch_x86_core.paging.Entry64 := { hw1a with ram := ram2, tlb := fun _ => none }
  have h1a_cr3_ne_rf : hw1a.cr3Frame ≠ hw1a.rootFrame := by rw [h1a_cr3f, h1a_rf, hrf1]; exact hpdpt_disj.1
  have hrf2 : hw2.rootFrame = hw1a.rootFrame :=
    GenericHw.rootFrame_eq_of_cr3_ram hw1a hw2 rfl rfl rfl (fun _ => by split_ifs <;> simp [hw2, ram2, h1a_cr3_ne_rf])
  have hrb : arch_x86_core.paging.CpuPaging.root_base st0.paging = ok 787968#usize := by
    unfold arch_x86_core.paging.CpuPaging.root_base; rw [hmode0]; simp only [Std.bind_ok]; exact HardwareModel.root_base_pae
  have hwe0 : arch_x86_core.live_paging.write_entry
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry hw1a 787968#usize 0#u64 =
      ok (⟨hw1a.ram hw1a.rootFrame 0⟩, hw2) := by
    unfold arch_x86_core.live_paging.write_entry arch_x86_core.paging.write_live_entry
    have hwr := walk_pae_root_slot hw1a 0 ring0Read h1a_tlb h1a_pae (by omega) hself1a (Or.inl rfl)
    have hww := walk_pae_root_slot hw1a 0 ring0Write h1a_tlb h1a_pae (by omega) hself1a (Or.inr rfl)
    have hsw : arch_x86_core.live_paging.swap_entry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw1a 787968#usize 0#u64 =
        ok (⟨hw1a.ram hw1a.rootFrame 0⟩, hw2) := by
      have h0 := (load_swap_pae_of_walk hw1a 787968#usize 0#u64 hw1a.rootFrame 0
        h1a_pae (by scalar_tac) (by omega) hwr hww).2
      simpa [hw2, ram2, h1a_tlb] using h0
    have hkr : arch_x86_core.paging.kernel_root_slot
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry 787968#usize = ok none :=
      ForkCleanRefinement.kernel_root_slot_user_root (E := arch_x86_core.paging.Entry64) 787968#usize 0
        (by simp [userRootCount, EntryModel.isPae]) (by simp [rootBaseIdx, EntryModel.isPae])
    rw [hsw, result_bind_ok2, hkr, result_bind_ok]; simp only [Std.bind_ok]; rfl
  have huser2 : ∀ k, k < 3 → hw2.ram hw2.rootFrame k = 0#64 := by
    intro k hk; rw [hrf2]
    by_cases hk0 : k = 0
    · subst hk0; simp [hw2, ram2]
    · have hk_ne4 : k ≠ 4 := by omega
      have h_eq : hw2.ram hw1a.rootFrame k = hw1_ram.ram hw1_ram.rootFrame k := by
        simp only [hw2, ram2, hk0, and_false, ↓reduceIte]; exact h1a_ram k hk_ne4
      rw [h_eq]
      have : k = 1 ∨ k = 2 := by omega
      rcases this with rfl | rfl
      · exact h1_val
      · exact h2_val
  have hinv2 : GenericInv hw2 := by
    have h3_eq : hw2.ram hw2.rootFrame 3 = (root_page.bv <<< 12) ||| 3#64 := by
      rw [hrf2]; simp only [hw2, ram2, show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
      rw [h1a_ram 3 (by omega)]; exact h3_val
    have h5_eq : hw2.ram hw2.rootFrame 5 = (pt_k1_page.bv <<< 12) ||| 3#64 := by
      rw [hrf2]; simp only [hw2, ram2, show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
      rw [h1a_ram 5 (by omega)]; exact h5_val
    have h6_eq : hw2.ram hw2.rootFrame 6 = (pt_k2_page.bv <<< 12) ||| 3#64 := by
      rw [hrf2]; simp only [hw2, ram2, show (6 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
      rw [h1a_ram 6 (by omega)]; exact h6_val
    have hp_r := hbit64_props root_page hr_lt
    have hp_k := hbit64_props pt_k1_page hpk1_lt
    have hp_k2 := hbit64_props pt_k2_page hpk2_lt
    have hrf2_p : hw2.rootFrame = root_page.bv := hrf2.trans (h1a_rf.trans hrf1)
    have hcr3f2 : hw2.cr3Frame = pdptF := h1a_cr3f
    refine genericInv_of_boot_pae hw2 rfl h1a_pae (h1a_cr0.symm ▸ hhw1_pg)
      (h1a_refs.symm ▸ hrefs) (hrf2_p.symm ▸ h1a_zf.symm ▸ hrz) (hrf2_p.symm ▸ hr0)
      (hrf2_p.symm ▸ h1a_sh.symm ▸ hrs) (hrf2_p.symm ▸ h1a_kf.symm ▸ hrk)
      ⟨h1a_mach.symm ▸ hpb32, h1a_mach.symm ▸ hpb52, by rw [h3_eq, hp_r.2.2.2, h1a_mach]; exact hr_pb⟩
      ⟨by rw [h3_eq]; exact hp_r.1, by rw [h3_eq]; exact hp_r.2.1,
       by rw [h3_eq, hp_r.2.2.1, hrf2_p]⟩
      huser2
      ⟨by rw [h5_eq]; exact hp_k.1, by rw [h5_eq]; exact hp_k.2.1,
       by rw [h5_eq, hp_k.2.2.1, hrf2_p]; exact hpk1_ne,
       by rw [h5_eq, hp_k.2.2.1, h1a_zf]; exact hpk1_z,
       by rw [h5_eq, hp_k.2.2.1, h1a_sh]; exact hpk1_s,
       by rw [h5_eq, hp_k.2.2.1, h1a_kf]; exact hpk1_k⟩
      ⟨by rw [h6_eq, hp_k2.2.2.1, hcr3f2]; exact hpdpt_disj.2.2.2.1,
       by have he2 : hw2.eferLma = false := h1a_efer.trans hhw1_efer
          have hkf2 : hw2.kernelFrames = hw1_ram.kernelFrames := h1a_kf
          simp only [he2, Bool.false_eq_true, ↓reduceIte, hcr3f2, hkf2]
          exact hpdpt_disj.2.1⟩
  rcases sync_pae_pdpt_boot_ok hw2 st0.paging.hw_pdpt hinv2 huser2 with ⟨hsync0, hp', hsync1⟩
  let st1 : arch_x86_core.core_state.CoreState :=
    { st0 with paging := { st0.paging with hw_pdpt := hp' } }
  have hrem : arch_x86_core.boot_paging.remove_identity_mapping
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry { hw := hw1a, state := st0 } =
      ok { hw := hw2, state := st1 } := by
    unfold arch_x86_core.boot_paging.remove_identity_mapping
    rw [hrb, result_bind_ok]
    have hdef : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.coredefaultDefaultInst.default = ok 0#u64 := rfl
    rw [hdef, result_bind_ok, hwe0, result_bind_ok2]
    unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.paging.sync_pae_hw_pdpt_core
           arch_x86_core.live_paging.reload_cr3
    have hmach : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine hw2 = ok hw2.machine := rfl
    have hisp : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae = ok true := rfl
    dsimp only; rw [hmach, result_bind_ok, result_bind_ok, hisp, result_bind_ok]; simp only [↓reduceIte]
    unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    simp only [hmode0, isize_1_ne_0, decide_false, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    rw [hrb, result_bind_ok]; simp only [isize_1_ne_2, decide_false]
    rw [hsync0, result_bind_ok, hsync1, result_bind_ok2, result_bind_ok2]
    simp only [massert, ↓reduceIte, Std.bind_ok]
    have hrcr3 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.read_cr3 hw2 = ok hw2.cr3 := rfl
    have hwcr3 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst.write_cr3 hw2 hw2.cr3 = ok hw2 := rfl
    rw [hrcr3, result_bind_ok, hwcr3, result_bind_ok]; simp [st1, hmode0]
  have henx : ∃ st2,
      arch_x86_core.boot_paging.enable_nx
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw2, state := st1 } =
        ok { hw := hw2, state := st2 } := by
    unfold arch_x86_core.boot_paging.enable_nx arch_x86_core.cpu.CpuCapabilities.nx
           arch_x86_core.paging.CpuPaging.is_pae arch_x86_core.x86_defs.efer.NXE
    have hsh3 : (1#u32 <<< 3#i32 : Result Std.U32) = ok 8#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh11 : (1#u64 <<< 11#i32 : Result Std.U64) = ok 0x800#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hsh3, hsh11]
    cases ((hw2.machine.caps.features &&& 8#u32) != 0#u32)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact ⟨st1, rfl⟩
    · simp only [↓reduceIte]
      unfold core.cmp.PartialEq.ne.trait_default core.cmp.PartialEq.ne.default
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
             arch_x86_core.paging.CoreCpuMode.read_discriminant
      simp [st1, hmode0]
  rcases henx with ⟨st2, henx⟩
  have hpat : ∃ st3,
      arch_x86_core.boot_paging.enable_wc_pat
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw2, state := st2 } =
        ok { hw := hw2, state := st3 } := by
    unfold arch_x86_core.boot_paging.enable_wc_pat arch_x86_core.cpu.CpuCapabilities.pat
           arch_x86_core.boot_paging.enable_wc_pat.PAT_WC arch_x86_core.live_paging.reload_cr3
    have hsh4 : (1#u32 <<< 4#i32 : Result Std.U32) = ok 16#u32 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh32a : (255#u64 <<< 32#i32 : Result Std.U64) = ok ⟨255#64 <<< 32⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
    have hsh32b : (1#u64 <<< 32#i32 : Result Std.U64) = ok ⟨1#64 <<< 32⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hsh4, hsh32a, hsh32b]
    cases ((hw2.machine.caps.features &&& 16#u32) != 0#u32)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact ⟨st2, rfl⟩
    · simp only [↓reduceIte]; exact ⟨_, rfl⟩
  rcases hpat with ⟨st3, hpat⟩
  have hrf2_p : hw2.rootFrame = root_page.bv := hrf2.trans (h1a_rf.trans hrf1)
  have hcr3f2 : hw2.cr3Frame = pdptF := h1a_cr3f
  have hpt2 : ∀ idx, (idx = 5 ∨ idx = 6 ∨ idx = 7) →
      present64 (hw2.ram hw2.rootFrame idx) = true ∧
      (hw2.ram hw2.rootFrame idx &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw2.ram hw2.rootFrame idx) ≠ hw2.rootFrame ∧
      frame64 (hw2.ram hw2.rootFrame idx) ≠ hw2.cr3Frame := by
    rintro idx (rfl | rfl | rfl)
    · have h := hbit64_props pt_k1_page hpk1_lt
      have he : hw2.ram hw2.rootFrame 5 = (pt_k1_page.bv <<< 12) ||| 3#64 := by
        rw [hrf2]; simp only [hw2, ram2, show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        rw [h1a_ram 5 (by omega)]; exact h5_val
      exact ⟨by rw [he]; exact h.1, by rw [he]; exact h.2.1,
             by rw [he, h.2.2.1, hrf2_p]; exact hpk1_ne,
             by rw [he, h.2.2.1, hcr3f2]; exact hpdpt_disj.2.2.1.symm⟩
    · have h := hbit64_props pt_k2_page hpk2_lt
      have he : hw2.ram hw2.rootFrame 6 = (pt_k2_page.bv <<< 12) ||| 3#64 := by
        rw [hrf2]; simp only [hw2, ram2, show (6 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        rw [h1a_ram 6 (by omega)]; exact h6_val
      exact ⟨by rw [he]; exact h.1, by rw [he]; exact h.2.1,
             by rw [he, h.2.2.1, hrf2_p]; exact hpk2_ne,
             by rw [he, h.2.2.1, hcr3f2]; exact hpdpt_disj.2.2.2.1.symm⟩
    · have h := hbit64_props pt_k3_page hpk3_lt
      have he : hw2.ram hw2.rootFrame 7 = (pt_k3_page.bv <<< 12) ||| 3#64 := by
        rw [hrf2]; simp only [hw2, ram2, show (7 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
        rw [h1a_ram 7 (by omega)]; exact h7_val
      exact ⟨by rw [he]; exact h.1, by rw [he]; exact h.2.1,
             by rw [he, h.2.2.1, hrf2_p]; exact hpk3_ne,
             by rw [he, h.2.2.1, hcr3f2]; exact hpdpt_disj.2.2.2.2.symm⟩
  rcases harden_kernel_boot_pae { hw := hw2, state := st3 } ts te re ds de hinv2 rfl huser2 hpt2
    hts hte_lo hte_hi hre_hi hds hde_hi with ⟨ctx4, hhk, hcr0_4, hinv4⟩
  let ctx2 : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64) :=
    { ctx4 with hw := { ctx4.hw with tlb := fun _ => none } }
  have hfin : arch_x86_core.boot_paging.finish_setup_pae
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw1_ram, state := st0 } ts te re ds de = ok ctx2 := by
    unfold arch_x86_core.boot_paging.finish_setup_pae
    trans (do
      let ctx_a ← (do
        let m ← (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine hw1_ram
        let b ← arch_x86_core.cpu.CpuCapabilities.long_mode m.caps
        (if b then arch_x86_core.boot_paging.setup_long_mode_tables
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { hw := hw1_ram, state := st0 }
         else ok { hw := hw1_ram, state := st0 }))
      let ctx_b ← arch_x86_core.boot_paging.remove_identity_mapping
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx_a
      let ctx_c ← arch_x86_core.boot_paging.enable_nx
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx_b
      let ctx_d ← arch_x86_core.boot_paging.enable_wc_pat
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx_c
      let ctx_e ← arch_x86_core.paging.harden_kernel
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx_d ts te re ds de
      let hw_f ← arch_x86_core.live_paging.reload_cr3
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64).X86Inst ctx_e.hw
      ok { ctx_e with hw := hw_f })
    · simp only [Std.bind_assoc]
    · rw [hlm_eq, result_bind_ok, hrem, result_bind_ok, henx, result_bind_ok,
          hpat, result_bind_ok, hhk, result_bind_ok]
      unfold arch_x86_core.live_paging.reload_cr3
      simp [GenericHw.hardwareInst, GenericHw.x86Inst, ctx2]
  rcases setup_descriptor_tables_preserves_inv_and_gdt_safe ctx2 stack
    (genericInv_flush_tlb ctx4.hw hinv4) (by show (ctx4.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32; rw [hcr0_4, h1a_cr0]; exact hhw1_pg)
    htss_sz haddr_ok with ⟨ctx3, hdesc, hpg3, hinv3, hgdt3⟩
  exact ⟨ctx2, ctx3, hfin, hdesc, hpg3, hinv3, hgdt3⟩

private lemma enable_pae_boot_spec
    (hw : GenericHw arch_x86_core.paging.Entry64)
    (cpu_paging : arch_x86_core.paging.CpuPaging)
    (kernel_phys kernel_pages trampoline_page : Std.Usize)
    (root scratch pt_pml4 pt_k1 pt_k2 pt_k3 pt_top tramp_pd tramp_pt :
      Array arch_x86_core.paging.Entry64 512#usize)
    (hidx0 : hw.bootTableIdx = 0)
    (hroot0 : ∀ i (hi : i < 512), root.val[i]'(by rw [Array.length_eq]; exact hi) = 0#u64)
    (htramp : trampoline_page.val + 1 < 512)
    (hpb32 : 32 ≤ hw.machine.caps.physical_bits.val)
    (hpb52 : hw.machine.caps.physical_bits.val ≤ 52)
    (hr_pb : ((hw.bootFrames 2).bv <<< 12) < (1#64 <<< hw.machine.caps.physical_bits.val))
    (hscr_pb : ((hw.bootFrames 3).bv <<< 12) < (1#64 <<< hw.machine.caps.physical_bits.val))
    (hr_lt : (hw.bootFrames 2).val < 2 ^ 40) (hscr_lt : (hw.bootFrames 3).val < 2 ^ 40) :
    ∃ hw1 paging1 root' scratch' pt_pml4' pt_k1' pt_k2' pt_k3' tramp_pd' tramp_pt',
      arch_x86_core.boot_paging.enable_pae
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        hw cpu_paging kernel_phys kernel_pages trampoline_page
        hw.machine.caps.physical_bits
        root scratch pt_pml4 pt_k1 pt_k2 pt_k3 pt_top tramp_pd tramp_pt =
        ok (hw1, paging1, root', scratch', pt_pml4', pt_k1', pt_k2', pt_k3', tramp_pd', tramp_pt') ∧
      paging1.mode = arch_x86_core.paging.CoreCpuMode.Pae ∧
      hw1.tlb = (fun _ => none) ∧
      hw1.cr0 = ((hw.cr0 ||| 0x8000_0000#u32) ||| 0x0001_0000#u32) ∧
      hw1.cr3 = hw.bootPdptPhys ∧
      hw1.paeEnabled = true ∧ hw1.eferLma = hw.eferLma ∧
      hw1.refs = hw.refs ∧ hw1.zeroFrame = hw.zeroFrame ∧
      hw1.isShared = hw.isShared ∧ hw1.kernelFrames = hw.kernelFrames ∧
      hw1.machine = hw.machine ∧
      hw1.ram (BitVec.setWidth 64 (hw.bootPdptPhys.bv >>> 12))
        ((hw.bootPdptPhys.bv.toNat % 4096) / 8 + 3) =
        ((hw.bootFrames 2).bv <<< 12) ||| 1#64 ∧
      (∀ (k : Nat) (hk : k < 512),
        (hw.bootFrames 2).bv ≠ BitVec.setWidth 64 (hw.bootPdptPhys.bv >>> 12) →
        hw1.ram (hw.bootFrames 2).bv k = (root'.val[k]'(by rw [Array.length_eq]; exact hk)).bv) ∧
      root'.val[1]'(by rw [Array.length_eq]; scalar_tac) = 0#u64 ∧
      root'.val[2]'(by rw [Array.length_eq]; scalar_tac) = 0#u64 ∧
      root'.val[3]'(by rw [Array.length_eq]; scalar_tac) = ⟨((hw.bootFrames 2).bv <<< 12) ||| 3#64⟩ ∧
      root'.val[5]'(by rw [Array.length_eq]; scalar_tac) = ⟨((hw.bootFrames 5).bv <<< 12) ||| 3#64⟩ ∧
      root'.val[6]'(by rw [Array.length_eq]; scalar_tac) = ⟨((hw.bootFrames 6).bv <<< 12) ||| 3#64⟩ ∧
      root'.val[7]'(by rw [Array.length_eq]; scalar_tac) = ⟨((hw.bootFrames 7).bv <<< 12) ||| 3#64⟩ := by
  let tramp_pt_page := hw.bootFrames 0
  let root_page := hw.bootFrames 2
  let scratch_page := hw.bootFrames 3
  let pt_pml4_page := hw.bootFrames 4
  let pt_k1_page := hw.bootFrames 5
  let pt_k2_page := hw.bootFrames 6
  let pt_k3_page := hw.bootFrames 7
  let pt_top_page := hw.bootFrames 8
  have hpae_sh : (1#u32 <<< 5#i32 : Result Std.U32) = ok 0x20#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hpg_sh : (1#u32 <<< 31#i32 : Result Std.U32) = ok 0x8000_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hwp_sh : (1#u32 <<< 16#i32 : Result Std.U32) = ok 0x0001_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hbind3 : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ) (f : α → β → γ → Result δ),
      (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := fun _ _ _ _ => by rw [Std.bind_ok]; rfl
  rcases usize_add_ok trampoline_page 1#usize (by scalar_tac) with ⟨tp1, htp1, htp1v⟩
  have htp_lt : tp1 < 512#usize := by scalar_tac
  have hma : massert (tp1 < 512#usize) = ok () := by unfold massert; rw [if_pos htp_lt]
  have hdiv : ∃ kp_u : Std.Usize,
      (kernel_phys / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok kp_u ∧
      kp_u.val = kernel_phys.val / 4096 := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE
    rcases UScalar.div_spec (x := kernel_phys) (y := 4096#usize) (by scalar_tac) with ⟨c, hc, hcv⟩
    exact ⟨c, hc, by scalar_tac⟩
  rcases hdiv with ⟨kp_u, hdiv_eq, hkp_u⟩
  let tp_u64 : Std.U64 := UScalar.cast .U64 trampoline_page
  rcases array_update_ok tramp_pt trampoline_page (⟨(tp_u64.bv <<< 12) ||| 3#64⟩ : Std.U64) (by scalar_tac) with ⟨tpt1, htpt1⟩
  rcases u64_add_ok tp_u64 1#u64 (by scalar_tac) with ⟨tp64, htp64, _⟩
  rcases array_update_ok tpt1 tp1 (⟨(tp64.bv <<< 12) ||| 3#64⟩ : Std.U64) (by scalar_tac) with ⟨tpt2, htpt2⟩
  rcases array_update_ok tramp_pd 0#usize (⟨(tramp_pt_page.bv <<< 12) ||| 3#64⟩ : Std.U64) (by scalar_tac) with ⟨tpd1, htpd1⟩
  rcases enable_pae_loop0_ok 512 0#usize 512#usize pt_pml4 (by scalar_tac) (by scalar_tac) with ⟨pml1, hpml1⟩
  rcases enable_pae_loop1_ok 256 0#usize 256#usize pt_k1 (by scalar_tac) (by scalar_tac) with ⟨pk1, hpk1⟩
  have hbkp : arch_x86_core.boot_paging.BOOT_KERNEL_PAGES = ok 1280#usize := by
    unfold arch_x86_core.boot_paging.BOOT_KERNEL_PAGES
    rcases usize_add_ok 256#usize 1024#usize (by scalar_tac) with ⟨c, hc, hcv⟩
    rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
  let n := core.cmp.impls.OrdUsize.min kernel_pages 1280#usize
  have hn_le : n.val ≤ 1280 := by
    dsimp only [n, core.cmp.impls.OrdUsize.min]; split_ifs <;> scalar_tac
  have hkp' : (UScalar.cast .U64 kp_u).val + 1280 ≤ UScalar.max .U64 := by
    have hlt64 : kernel_phys.val < 2 ^ 64 := by
      have hb := kernel_phys.hBounds
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb] at hb; omega)
    have hlt52 : kp_u.val < 2 ^ 52 := by omega
    scalar_tac
  rcases enable_pae_loop2_ok n.val 0#usize n pk1 pt_k2 pt_k3 (UScalar.cast .U64 kp_u)
      (by scalar_tac) hn_le hkp' with ⟨pk1', pk2', pk3', hpk2⟩
  rcases array_update_ok scratch 0#usize ⟨(scratch_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨sc1, hsc1⟩
  rcases array_update_ok sc1 1#usize ⟨(pt_pml4_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨sc2, hsc2⟩
  rcases enable_pae_loop3_ok 510 2#usize 512#usize sc2 (by scalar_tac) (by scalar_tac) with ⟨sc3, hsc3⟩
  rcases array_update_val_spec root 0#usize ⟨(scratch_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r1, hr1, hr1v⟩
  rcases array_update_val_spec r1 3#usize ⟨(root_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r2, hr2, hr2v⟩
  rcases array_update_val_spec r2 4#usize ⟨(pt_pml4_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r3, hr3, hr3v⟩
  rcases array_update_val_spec r3 5#usize ⟨(pt_k1_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r4, hr4, hr4v⟩
  rcases array_update_val_spec r4 6#usize ⟨(pt_k2_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r5, hr5, hr5v⟩
  rcases array_update_val_spec r5 7#usize ⟨(pt_k3_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r6, hr6, hr6v⟩
  rcases array_update_val_spec r6 511#usize ⟨(pt_top_page.bv <<< 12) ||| 3#64⟩ (by scalar_tac) with ⟨r7, hr7, hr7v⟩
  have hr7_0 : r7.val[0]'(by rw [Array.length_eq]; scalar_tac) = ⟨(scratch_page.bv <<< 12) ||| 3#64⟩ := by
    simp [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
  have hr7_1 : r7.val[1]'(by rw [Array.length_eq]; scalar_tac) = 0#u64 := by
    simp only [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
    rw [List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac)]
    exact hroot0 1 (by omega)
  have hr7_2 : r7.val[2]'(by rw [Array.length_eq]; scalar_tac) = 0#u64 := by
    simp only [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
    rw [List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac), List.getElem_set_ne (by scalar_tac),
        List.getElem_set_ne (by scalar_tac)]
    exact hroot0 2 (by omega)
  have hr7_3 : r7.val[3]'(by rw [Array.length_eq]; scalar_tac) = ⟨(root_page.bv <<< 12) ||| 3#64⟩ := by
    simp [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
  have hr7_5 : r7.val[5]'(by rw [Array.length_eq]; scalar_tac) = ⟨(pt_k1_page.bv <<< 12) ||| 3#64⟩ := by
    simp [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
  have hr7_6 : r7.val[6]'(by rw [Array.length_eq]; scalar_tac) = ⟨(pt_k2_page.bv <<< 12) ||| 3#64⟩ := by
    simp [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
  have hr7_7 : r7.val[7]'(by rw [Array.length_eq]; scalar_tac) = ⟨(pt_k3_page.bv <<< 12) ||| 3#64⟩ := by
    simp [hr7v, hr6v, hr5v, hr4v, hr3v, hr2v, hr1v]
  have hidx0_r : Array.index_usize r7 0#usize = ok (r7.val[0]'(by rw [Array.length_eq]; scalar_tac)) := by
    rcases spec_to_ok (Array.index_usize_spec r7 0#usize (by scalar_tac)) with ⟨v, hv, hveq⟩
    rw [hv, hveq]; rfl
  have hidx1_r : Array.index_usize r7 1#usize = ok (r7.val[1]'(by rw [Array.length_eq]; scalar_tac)) := by
    rcases spec_to_ok (Array.index_usize_spec r7 1#usize (by scalar_tac)) with ⟨v, hv, hveq⟩
    rw [hv, hveq]; rfl
  have hidx2_r : Array.index_usize r7 2#usize = ok (r7.val[2]'(by rw [Array.length_eq]; scalar_tac)) := by
    rcases spec_to_ok (Array.index_usize_spec r7 2#usize (by scalar_tac)) with ⟨v, hv, hveq⟩
    rw [hv, hveq]; rfl
  have hidx3_r : Array.index_usize r7 3#usize = ok (r7.val[3]'(by rw [Array.length_eq]; scalar_tac)) := by
    rcases spec_to_ok (Array.index_usize_spec r7 3#usize (by scalar_tac)) with ⟨v, hv, hveq⟩
    rw [hv, hveq]; rfl
  have hcr4_any : ∀ (hw' : GenericHw arch_x86_core.paging.Entry64),
      hw'.machine = hw.machine → hw'.cr4 = hw.cr4 →
      ∃ c4, arch_x86_core.cpu.cr4 (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw' = ok c4 := by
    intro hw' _ _; exact cpu_cr4_ok hw'
  -- Step through `boot_table_page` (×9), `commit_boot_table` (×2), `boot_pdpt_phys` (×1) directly
  let stepRam64 := fun (r : BitVec 64 → Nat → BitVec 64) (pg : Std.U64)
      (arr : Array arch_x86_core.paging.Entry64 512#usize) =>
    fun f i =>
      if f = pg.bv then
        if hi : i < (Array.to_slice arr).val.length then
          EntryModel.toRaw ((Array.to_slice arr).val[i]'hi)
        else 0#64
      else r f i
  let hw_1 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw with ram := stepRam64 hw.ram tramp_pt_page tpt2, bootTableIdx := 1 }
  let hw_2 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_1 with ram := stepRam64 hw_1.ram (hw.bootFrames 1) tpd1, bootTableIdx := 2 }
  let hw_3 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_2 with ram := stepRam64 hw_2.ram root_page root, bootTableIdx := 3 }
  let hw_4 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_3 with ram := stepRam64 hw_3.ram scratch_page scratch, bootTableIdx := 4 }
  let hw_5 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_4 with ram := stepRam64 hw_4.ram pt_pml4_page pml1, bootTableIdx := 5 }
  let hw_6 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_5 with ram := stepRam64 hw_5.ram pt_k1_page pk1', bootTableIdx := 6 }
  let hw_7 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_6 with ram := stepRam64 hw_6.ram pt_k2_page pk2', bootTableIdx := 7 }
  let hw_8 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_7 with ram := stepRam64 hw_7.ram pt_k3_page pk3', bootTableIdx := 8 }
  let hw_9 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_8 with ram := stepRam64 hw_8.ram pt_top_page pt_top, bootTableIdx := 9 }
  let hw_10 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_9 with ram := stepRam64 hw_9.ram scratch_page sc3 }
  let hw_11 : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_10 with ram := stepRam64 hw_10.ram root_page r7 }
  let pdpt_arr : Array Std.U64 4#usize :=
    Array.make 4#usize [⟨(scratch_page.bv <<< 12) ||| 1#64⟩, 0#u64, 0#u64, ⟨(root_page.bv <<< 12) ||| 1#64⟩]
  let pdptF := BitVec.setWidth 64 (hw.bootPdptPhys.bv >>> 12)
  let pdptIdx := (hw.bootPdptPhys.bv.toNat % 4096) / 8
  let hw_pre : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_11 with
        ram := fun f i =>
          if f = pdptF then
            if i = pdptIdx then (pdpt_arr.val[0]'(by rw [Array.length_eq]; decide)).bv
            else if i = pdptIdx + 1 then (pdpt_arr.val[1]'(by rw [Array.length_eq]; decide)).bv
            else if i = pdptIdx + 2 then (pdpt_arr.val[2]'(by rw [Array.length_eq]; decide)).bv
            else if i = pdptIdx + 3 then (pdpt_arr.val[3]'(by rw [Array.length_eq]; decide)).bv
            else hw_11.ram f i
          else hw_11.ram f i }
  rcases cpu_cr4_ok hw_pre with ⟨c4, hc4⟩
  let hw_out : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_pre with
        cr4 := c4 ||| 0x20#u32,
        cr3 := hw.bootPdptPhys,
        tlb := fun _ => none,
        cr0 := (hw.cr0 ||| 0x8000_0000#u32) ||| 0x0001_0000#u32 }
  have hpae_on : hw_out.paeEnabled = true := by
    unfold GenericHw.paeEnabled
    change (((c4.bv ||| 0x20#32) &&& 0x20#32) != 0#32) = true
    generalize c4.bv = c; clear * -; bv_decide
  have hbt0 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw (Array.to_slice tpt2) kernel_phys =
      ok (tramp_pt_page, hw_1) := by dsimp only [GenericHw.hardwareInst]; rw [hidx0]
  have hbt1 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_1 (Array.to_slice tpd1) kernel_phys =
      ok (hw.bootFrames 1, hw_2) := rfl
  have hbt2 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_2 (Array.to_slice root) kernel_phys =
      ok (root_page, hw_3) := rfl
  have hbt3 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_3 (Array.to_slice scratch) kernel_phys =
      ok (scratch_page, hw_4) := rfl
  have hbt4 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_4 (Array.to_slice pml1) kernel_phys =
      ok (pt_pml4_page, hw_5) := rfl
  have hbt5 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_5 (Array.to_slice pk1') kernel_phys =
      ok (pt_k1_page, hw_6) := rfl
  have hbt6 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_6 (Array.to_slice pk2') kernel_phys =
      ok (pt_k2_page, hw_7) := rfl
  have hbt7 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_7 (Array.to_slice pk3') kernel_phys =
      ok (pt_k3_page, hw_8) := rfl
  have hbt8 : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_table_page hw_8 (Array.to_slice pt_top) kernel_phys =
      ok (pt_top_page, hw_9) := rfl
  have hcm_sc : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).commit_boot_table hw_9 scratch_page (Array.to_slice sc3) =
      ok hw_10 := rfl
  have hcm_rt : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).commit_boot_table hw_10 root_page (Array.to_slice r7) =
      ok hw_11 := rfl
  have hbp : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).boot_pdpt_phys hw_11 pdpt_arr kernel_phys =
      ok (hw.bootPdptPhys, hw_pre) := rfl
  have hen : arch_x86_core.boot_paging.enable_pae
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      hw cpu_paging kernel_phys kernel_pages trampoline_page
      hw.machine.caps.physical_bits
      root scratch pt_pml4 pt_k1 pt_k2 pt_k3 pt_top tramp_pd tramp_pt =
      ok (hw_out,
          { cpu_paging with hw_pdpt := pdpt_arr, mode := arch_x86_core.paging.CoreCpuMode.Pae },
          r7, sc3, pml1, pk1', pk2', pk3', tpd1, tpt2) := by
    unfold arch_x86_core.boot_paging.enable_pae
           arch_x86_core.x86_defs.cr4.PAE arch_x86_core.x86_defs.cr0.PG arch_x86_core.x86_defs.cr0.WP
    rw [htp1, result_bind_ok, hma, result_bind_ok, hdiv_eq, result_bind_ok]
    simp only [lift, Std.bind_ok]
    rw [entry64_new_val, result_bind_ok, htpt1, result_bind_ok,
        htp64, result_bind_ok, entry64_new_val, result_bind_ok, htpt2, result_bind_ok,
        hbt0, result_bind_ok2, entry64_new_val, result_bind_ok, htpd1, result_bind_ok,
        hbt1, result_bind_ok2, hpml1, result_bind_ok, hpk1, result_bind_ok, hbkp, result_bind_ok,
        hpk2, hbind3,
        hbt2, result_bind_ok2, hbt3, result_bind_ok2, hbt4, result_bind_ok2,
        hbt5, result_bind_ok2, hbt6, result_bind_ok2, hbt7, result_bind_ok2, hbt8, result_bind_ok2,
        entry64_new_val, result_bind_ok, hsc1, result_bind_ok,
        entry64_new_val, result_bind_ok, hsc2, result_bind_ok,
        hsc3, result_bind_ok, hcm_sc, result_bind_ok,
        result_bind_ok, hr1, result_bind_ok,
        entry64_new_val, result_bind_ok, hr2, result_bind_ok,
        result_bind_ok, hr3, result_bind_ok,
        entry64_new_val, result_bind_ok, hr4, result_bind_ok,
        entry64_new_val, result_bind_ok, hr5, result_bind_ok,
        entry64_new_val, result_bind_ok, hr6, result_bind_ok,
        entry64_new_val, result_bind_ok, hr7, result_bind_ok, hcm_rt, result_bind_ok]
    rw [hidx0_r, hr7_0, result_bind_ok, encode_pae_pdpte_boot_val scratch_page _ hpb32 hpb52 hscr_lt hscr_pb, result_bind_ok]
    simp only [core.option.Option.expect, Result.ofOption, Std.bind_ok]
    rw [hidx1_r, hr7_1, result_bind_ok, encode_pae_pdpte_zero _ hpb32 hpb52, result_bind_ok]
    simp only [Std.bind_ok]
    rw [hidx2_r, hr7_2, result_bind_ok, encode_pae_pdpte_zero _ hpb32 hpb52, result_bind_ok]
    simp only [Std.bind_ok]
    rw [hidx3_r, hr7_3, result_bind_ok, encode_pae_pdpte_boot_val root_page _ hpb32 hpb52 hr_lt hr_pb, result_bind_ok]
    simp only [Std.bind_ok]
    rw [hbp, result_bind_ok2, hc4, result_bind_ok]
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, hpae_sh, hpg_sh, hwp_sh]
    rfl
  refine ⟨hw_out, _, r7, sc3, pml1, pk1', pk2', pk3', tpd1, tpt2, hen, rfl, rfl, rfl, rfl, hpae_on,
          rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, hr7_1, hr7_2, hr7_3, hr7_5, hr7_6, hr7_7⟩
  · dsimp only [hw_out, hw_pre, pdptF, pdptIdx]
    simp only [↓reduceIte,
      show (hw.bootPdptPhys.bv.toNat % 4096) / 8 + 3 ≠ (hw.bootPdptPhys.bv.toNat % 4096) / 8 by omega,
      show (hw.bootPdptPhys.bv.toNat % 4096) / 8 + 3 ≠ (hw.bootPdptPhys.bv.toNat % 4096) / 8 + 1 by omega,
      show (hw.bootPdptPhys.bv.toNat % 4096) / 8 + 3 ≠ (hw.bootPdptPhys.bv.toNat % 4096) / 8 + 2 by omega]
    rfl
  · intro k hk hne
    have hlen : k < (Array.to_slice r7).val.length := by
      simp [Array.to_slice, hk]
    dsimp only [hw_out, hw_pre, hw_11, stepRam64, pdptF, root_page]
    simp only [hne, ↓reduceIte, hlen, ↓reduceDIte]
    simp [Array.to_slice, EntryModel.toRaw]

/-- **Honest PAE + Long-Mode Boot Theorem (NO `GenericInv` hypothesis, NO fake `rootFrame`,
    NO `hw1_ram` bridge, NO `address_of` aliasing — works even when all boot arrays start all-zero,
    AND covers BOTH `long_mode = false` and `true`)**:
    Starting from `BootEntryPrecondition` (`CR0.PE=1, CR0.PG=0, EFER.LMA=0`) and a zeroed `root`,
    `boot_paging.enable_pae` builds all tables, installs them into `hw1.ram` via
    `Hardware::boot_table_page` / `commit_boot_table` / `boot_pdpt_phys`, sets `mode := Pae`,
    enables `CR4.PAE`, loads `CR3 := hw.bootPdptPhys`, and sets `CR0 |= PG | WP`.
    Directly feeding `hw1` into `finish_setup_pae` → `setup_descriptor_tables`
    **DERIVES** `CR0.PG = 1 ∧ GenericInv ∧ GdtSafe`. -/
theorem boot_pae_full
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (kernel_phys kernel_pages trampoline_page : Std.Usize)
    (root scratch pt_pml4 pt_k1 pt_k2 pt_k3 pt_top tramp_pd tramp_pt :
      Array arch_x86_core.paging.Entry64 512#usize)
    (ts te re ds de : Std.Usize) (stack : Std.U32)
    (_hpre : (ctx.hw.cr0.bv &&& 0x1#32) = 0x1#32 ∧ (ctx.hw.cr0.bv &&& 0x8000_0000#32) = 0#32)
    (hefer0 : ctx.hw.eferLma = false)
    (hidx0 : ctx.hw.bootTableIdx = 0)
    (hroot0 : ∀ i (hi : i < 512), root.val[i]'(by rw [Array.length_eq]; exact hi) = 0#u64)
    (htramp : trampoline_page.val + 1 < 512)
    (hrefs : ∀ f, ctx.hw.refs f < 2 ^ 32)
    (hpb32 : 32 ≤ ctx.hw.machine.caps.physical_bits.val)
    (hpb52 : ctx.hw.machine.caps.physical_bits.val ≤ 52)
    (hr_pb : ((ctx.hw.bootFrames 2).bv <<< 12) < (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hscr_pb : ((ctx.hw.bootFrames 3).bv <<< 12) < (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hr_lt : (ctx.hw.bootFrames 2).val < 2 ^ 40) (hscr_lt : (ctx.hw.bootFrames 3).val < 2 ^ 40)
    (hpk1_lt : (ctx.hw.bootFrames 5).val < 2 ^ 40) (hpk2_lt : (ctx.hw.bootFrames 6).val < 2 ^ 40)
    (hpk3_lt : (ctx.hw.bootFrames 7).val < 2 ^ 40)
    (hpk1_ne : (ctx.hw.bootFrames 5).bv ≠ (ctx.hw.bootFrames 2).bv)
    (hpk2_ne : (ctx.hw.bootFrames 6).bv ≠ (ctx.hw.bootFrames 2).bv)
    (hpk3_ne : (ctx.hw.bootFrames 7).bv ≠ (ctx.hw.bootFrames 2).bv)
    (hpk1_z : (ctx.hw.bootFrames 5).bv ≠ ctx.hw.zeroFrame)
    (hpk1_s : ctx.hw.isShared (ctx.hw.bootFrames 5).bv = false)
    (hpk1_k : ctx.hw.kernelFrames (ctx.hw.bootFrames 5).bv = false)
    (hrz : (ctx.hw.bootFrames 2).bv ≠ ctx.hw.zeroFrame) (hr0 : (ctx.hw.bootFrames 2).bv ≠ 0#64)
    (hrs : ctx.hw.isShared (ctx.hw.bootFrames 2).bv = false)
    (hrk : ctx.hw.kernelFrames (ctx.hw.bootFrames 2).bv = false)
    (hpdpt_disj :
      let pdptF := BitVec.setWidth 64 (ctx.hw.bootPdptPhys.bv >>> 12)
      pdptF ≠ (ctx.hw.bootFrames 2).bv ∧ ctx.hw.kernelFrames pdptF = true ∧
      pdptF ≠ (ctx.hw.bootFrames 5).bv ∧ pdptF ≠ (ctx.hw.bootFrames 6).bv ∧
      pdptF ≠ (ctx.hw.bootFrames 7).bv)
    (hts : 788992 ≤ ts.val) (hte_lo : 788992 ≤ te.val) (hte_hi : te.val ≤ 790528)
    (hre_hi : re.val ≤ 790528) (hds : 788992 ≤ ds.val) (hde_hi : de.val ≤ 790528)
    (htss_sz : ∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
      1 ≤ (UScalar.cast .U32 sz).val)
    (haddr_ok : ∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) :
    ∃ hw1 paging1 root' scratch' pt_pml4' pt_k1' pt_k2' pt_k3' tramp_pd' tramp_pt' ctx2 ctx3,
      arch_x86_core.boot_paging.enable_pae
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        ctx.hw ctx.state.paging kernel_phys kernel_pages trampoline_page
        ctx.hw.machine.caps.physical_bits
        root scratch pt_pml4 pt_k1 pt_k2 pt_k3 pt_top tramp_pd tramp_pt =
        ok (hw1, paging1, root', scratch', pt_pml4', pt_k1', pt_k2', pt_k3', tramp_pd', tramp_pt') ∧
      arch_x86_core.boot_paging.finish_setup_pae
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        { hw := hw1, state := { ctx.state with paging := paging1 } } ts te re ds de = ok ctx2 ∧
      arch_x86_core.segments.setup_descriptor_tables
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx2 stack = ok ctx3 ∧
      (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
      GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val) := by
  let root_page := ctx.hw.bootFrames 2
  let pt_k1_page := ctx.hw.bootFrames 5
  let pt_k2_page := ctx.hw.bootFrames 6
  let pt_k3_page := ctx.hw.bootFrames 7
  let pdptF := BitVec.setWidth 64 (ctx.hw.bootPdptPhys.bv >>> 12)
  rcases enable_pae_boot_spec ctx.hw ctx.state.paging kernel_phys kernel_pages trampoline_page
      root scratch pt_pml4 pt_k1 pt_k2 pt_k3 pt_top tramp_pd tramp_pt
      hidx0 hroot0 htramp hpb32 hpb52 hr_pb hscr_pb hr_lt hscr_lt with
    ⟨hw1, paging1, root', scratch', pt_pml4', pt_k1', pt_k2', pt_k3', tramp_pd', tramp_pt',
     hen, hmode1, h1_tlb, h1_cr0, h1_cr3, h1_pae, h1_ef, h1_refs, h1_zf, h1_sh, h1_kf, h1_mach,
     h1_pdpt3, h1_root_r, hr1, hr2, hr3, hr5, hr6, hr7⟩
  have hhw1_pg : (hw1.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 := by
    rw [h1_cr0]
    change ((((ctx.hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 0x8000_0000#32) = 0x8000_0000#32)
    generalize ctx.hw.cr0.bv = c; clear * -; bv_decide
  have h1_cr3f : hw1.cr3Frame = pdptF := by unfold GenericHw.cr3Frame; rw [h1_cr3]
  have hpdpt3_fr : frame64 (hw1.ram pdptF ((hw1.cr3.bv.toNat % 4096) / 8 + 3)) = root_page.bv := by
    rw [h1_cr3, h1_pdpt3]; unfold frame64
    have hlt : root_page.bv < 0x100_0000_0000#64 := BitVec.lt_def.mpr (by simpa using hr_lt)
    generalize root_page.bv = x at hlt ⊢; clear * - hlt; bv_decide
  have hrf1 : hw1.rootFrame = root_page.bv := by
    unfold GenericHw.rootFrame
    simp only [h1_pae, h1_ef.trans hefer0, Bool.false_eq_true, ↓reduceIte, h1_cr3f]
    exact hpdpt3_fr
  have hroot_read : ∀ (k : Nat) (hk : k < 512), hw1.ram hw1.rootFrame k = (root'.val[k]'(by rw [Array.length_eq]; exact hk)).bv := by
    intro k hk; rw [hrf1]
    exact h1_root_r k hk hpdpt_disj.1.symm
  rcases boot_pae_post_enable { ctx.state with paging := paging1 } hw1
      root_page pt_k1_page pt_k2_page pt_k3_page pdptF ts te re ds de stack
      hmode1 h1_tlb hhw1_pg h1_pae (h1_ef.trans hefer0) h1_cr3f hrf1
      (h1_refs.symm ▸ hrefs) (h1_mach.symm ▸ hpb32) (h1_mach.symm ▸ hpb52) (h1_mach.symm ▸ hr_pb)
      hr_lt hpk1_lt hpk2_lt hpk3_lt hpk1_ne hpk2_ne hpk3_ne
      (h1_zf.symm ▸ hpk1_z) (h1_sh.symm ▸ hpk1_s) (h1_kf.symm ▸ hpk1_k)
      (h1_zf.symm ▸ hrz) hr0 (h1_sh.symm ▸ hrs) (h1_kf.symm ▸ hrk)
      (h1_kf.symm ▸ hpdpt_disj)
      (by rw [hroot_read 1 (by omega), hr1]; rfl)
      (by rw [hroot_read 2 (by omega), hr2]; rfl)
      (by rw [hroot_read 3 (by omega), hr3])
      (by rw [hroot_read 5 (by omega), hr5])
      (by rw [hroot_read 6 (by omega), hr6])
      (by rw [hroot_read 7 (by omega), hr7])
      hts hte_lo hte_hi hre_hi hds hde_hi htss_sz haddr_ok with
    ⟨ctx2, ctx3, hfin, hdesc, hpg3, hinv3, hgdt3⟩
  exact ⟨hw1, paging1, root', scratch', pt_pml4', pt_k1', pt_k2', pt_k3', tramp_pd', tramp_pt',
         ctx2, ctx3, hen, hfin, hdesc, hpg3, hinv3, hgdt3⟩

end BootRefinement
