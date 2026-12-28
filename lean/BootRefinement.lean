/-
  BootRefinement.lean
  ===================
  Discharges `TopLevel.todo_boot_establishes_inv` (the final remaining `todo_*` axiom!):
  Proves the complete boot sequence from `BootEntryPrecondition` (`CR0.PE = 1, CR0.PG = 0`):
    - **Legacy (`Entry32`)**:
      `build_legacy_tables` → `enable_legacy_hw` → `finish_setup_legacy` → `setup_descriptor_tables`
      establishes `CR0.PG = 1 ∧ GenericInv ∧ GdtSafe`.
    - **PAE (`Entry64`)**:
      `enable_pae_hw` → `finish_setup_pae` → `setup_descriptor_tables`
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
-- 1. `boot_paging.build_legacy_tables` Termination & Success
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

private lemma build_legacy_loop0_ok :
    ∀ (k : Nat) (s e : Std.Usize) (scratch : Array arch_x86_core.paging.Entry32 1024#usize),
      e.val - s.val = k → e.val ≤ 1024 →
      ∃ scratch',
        arch_x86_core.boot_paging.build_legacy_tables_loop0 { start := s, «end» := e } scratch =
          ok scratch'
  | 0, s, e, scratch, hk, _ => by
    rw [arch_x86_core.boot_paging.build_legacy_tables_loop0]
    rw [range_next_done s e (by omega), result_bind_ok2]
    exact ⟨scratch, rfl⟩
  | k + 1, s, e, scratch, hk, he => by
    rw [arch_x86_core.boot_paging.build_legacy_tables_loop0]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]
    simp only [lift, Std.bind_ok]
    rcases entry32_new_ok (UScalar.cast .U64 s) true false with ⟨ent, hent⟩
    rw [hent, result_bind_ok]
    rcases array_update_ok scratch s ent (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact build_legacy_loop0_ok k s1 e a (by omega) he

private lemma build_legacy_loop1_ok :
    ∀ (k : Nat) (s e : Std.Usize) (pt : Array arch_x86_core.paging.Entry32 1024#usize),
      e.val - s.val = k → e.val ≤ 256 →
      ∃ pt',
        arch_x86_core.boot_paging.build_legacy_tables_loop1 { start := s, «end» := e } pt =
          ok pt'
  | 0, s, e, pt, hk, _ => by
    rw [arch_x86_core.boot_paging.build_legacy_tables_loop1]
    rw [range_next_done s e (by omega), result_bind_ok2]
    exact ⟨pt, rfl⟩
  | k + 1, s, e, pt, hk, he => by
    rw [arch_x86_core.boot_paging.build_legacy_tables_loop1]
    rcases range_next_step s e (by omega) with ⟨s1, hnext, hs1⟩
    rw [hnext, result_bind_ok2]
    dsimp only
    rcases low_entry32_ok s with ⟨ent, hent⟩
    rw [hent, result_bind_ok]
    rcases usize_add_ok 512#usize s (by scalar_tac) with ⟨idx, hidx, hidx_v⟩
    rw [hidx, result_bind_ok]
    rcases array_update_ok pt idx ent (by scalar_tac) with ⟨a, ha⟩
    rw [ha, result_bind_ok]
    exact build_legacy_loop1_ok k s1 e a (by omega) he

private lemma build_legacy_loop2_ok :
    ∀ (m : Nat) (s e : Std.Usize) (kpage : Std.U64)
      (pt1 pt2 : Array arch_x86_core.paging.Entry32 1024#usize),
      e.val - s.val = m → e.val ≤ 1280 → kpage.val + 1280 ≤ UScalar.max .U64 →
      ∃ pt1' pt2',
        arch_x86_core.boot_paging.build_legacy_tables_loop2 { start := s, «end» := e } kpage pt1 pt2 =
          ok (pt1', pt2')
  | 0, s, e, kpage, pt1, pt2, hm, _, _ => by
    rw [arch_x86_core.boot_paging.build_legacy_tables_loop2]
    rw [range_next_done s e (by omega), result_bind_ok2]
    exact ⟨pt1, pt2, rfl⟩
  | m + 1, s, e, kpage, pt1, pt2, hm, he, hkp => by
    rw [arch_x86_core.boot_paging.build_legacy_tables_loop2]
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
      exact build_legacy_loop2_ok m s1 e kpage a pt2 (by omega) he hkp
    · simp only [hlt, ↓reduceIte]
      rcases usize_sub_ok s 256#usize (by scalar_tac) with ⟨idx, hidx, hidx_v⟩
      rw [hidx, result_bind_ok]
      rcases array_update_ok pt2 idx ent (by scalar_tac) with ⟨a, ha⟩
      rw [ha, result_bind_ok]
      exact build_legacy_loop2_ok m s1 e kpage pt1 a (by omega) he hkp

theorem build_legacy_tables_ok
    (pages : arch_x86_core.boot_paging.LegacyBootPages) (kpage : Std.U64) (kpages : Std.Usize)
    (root scratch pt1 pt2 : Array arch_x86_core.paging.Entry32 1024#usize)
    (hkp : kpage.val + 1280 < 2 ^ 64) :
    ∃ tables,
      arch_x86_core.boot_paging.build_legacy_tables pages kpage kpages root scratch pt1 pt2 = ok tables := by
  unfold arch_x86_core.boot_paging.build_legacy_tables
  rcases build_legacy_loop0_ok 1024 0#usize 1024#usize scratch (by scalar_tac) (by scalar_tac) with ⟨sc1, hsc1⟩
  rw [hsc1, result_bind_ok]
  rcases build_legacy_loop1_ok 256 0#usize 256#usize pt1 (by scalar_tac) (by scalar_tac) with ⟨p1, hp1⟩
  rw [hp1, result_bind_ok]
  have hbkp : arch_x86_core.boot_paging.BOOT_KERNEL_PAGES = ok 1280#usize := by
    unfold arch_x86_core.boot_paging.BOOT_KERNEL_PAGES
    rcases usize_add_ok 256#usize 1024#usize (by scalar_tac) with ⟨c, hc, hcv⟩
    rw [hc]; congr 1; apply UScalar.eq_of_val_eq; scalar_tac
  rw [hbkp, result_bind_ok]
  simp only [lift, Std.bind_ok]
  let n := core.cmp.impls.OrdUsize.min kpages 1280#usize
  have hn_le : n.val ≤ 1280 := by
    dsimp only [n, core.cmp.impls.OrdUsize.min]
    split_ifs <;> scalar_tac
  have hkp' : kpage.val + 1280 ≤ UScalar.max .U64 := by scalar_tac
  rcases build_legacy_loop2_ok n.val 0#usize n kpage p1 pt2 (by scalar_tac) hn_le hkp' with ⟨p1', p2', hp2⟩
  rw [hp2, result_bind_ok2]
  rcases entry32_new_ok pages.scratch true false with ⟨e0, he0⟩
  rcases entry32_new_ok pages.root true false with ⟨e1, he1⟩
  rcases entry32_new_ok pages.pt_kernel true false with ⟨e2, he2⟩
  rcases entry32_new_ok pages.pt_kernel2 true false with ⟨e3, he3⟩
  rcases entry32_new_ok pages.pt_top true false with ⟨e4, he4⟩
  rw [he0, result_bind_ok]
  rcases array_update_ok root 0#usize e0 (by scalar_tac) with ⟨r1, hr1⟩
  rw [hr1, result_bind_ok, he1, result_bind_ok]
  rcases array_update_ok r1 768#usize e1 (by scalar_tac) with ⟨r2, hr2⟩
  rw [hr2, result_bind_ok, he2, result_bind_ok]
  rcases array_update_ok r2 770#usize e2 (by scalar_tac) with ⟨r3, hr3⟩
  rw [hr3, result_bind_ok, he3, result_bind_ok]
  rcases array_update_ok r3 771#usize e3 (by scalar_tac) with ⟨r4, hr4⟩
  rw [hr4, result_bind_ok, he4, result_bind_ok]
  rcases array_update_ok r4 1023#usize e4 (by scalar_tac) with ⟨r5, hr5⟩
  rw [hr5, result_bind_ok]
  exact ⟨_, rfl⟩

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
}

private lemma genericInv_update_cr0_cr4 {E : Type} [EntryModel E] (hw : GenericHw E)
    (c0 c4 : Std.U32) (hinv : GenericInv hw)
    (hpg : (c0.bv &&& 0x8000_0000#32) = 0x8000_0000#32)
    (hpae : ((c4.bv &&& 0x20#32) != 0#32) = hw.paeEnabled) :
    GenericInv (E := E) { hw with cr0 := c0, cr4 := c4 } := by
  have hcr4_eq : ({ hw with cr0 := c0, cr4 := c4 } : GenericHw E).paeEnabled = hw.paeEnabled := hpae
  exact {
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
    cr4_pae_matches := hcr4_eq.trans hinv.cr4_pae_matches
    cr0_pg_on := hpg
    tlb_coherent := fun va acc f perms htlb => by
      have hhw : ({ hw with cr0 := c0, cr4 := c4 } : GenericHw E).hwWalk va acc = hw.hwWalk va acc := by
        unfold GenericHw.hwWalk; rw [hcr4_eq]; rfl
      rw [hhw]; exact hinv.tlb_coherent va acc f perms htlb
    kernel_not_root := hinv.kernel_not_root
    kernel_not_pt := hinv.kernel_not_pt
    kernel_not_data := hinv.kernel_not_data
    pae_pml4_mapped := hinv.pae_pml4_mapped
    pae_pml4_disjoint := hinv.pae_pml4_disjoint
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
  have hupde : ∀ idx, idx < 786432 →
      EntryModel.isPresent (userPde hw' idx) = true →
      userPde hw' idx = userPde hw idx ∧
      (EntryModel.isPae (E := E) = true → idx / 262144 ≠ 0) ∧
      (EntryModel.isPae (E := E) = false → idx / 1024 ≠ 0) := by
    intro idx hidx hpr
    unfold userPde at hpr ⊢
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
        intro hp; have := hpdpt hp; rw [← hram_ne0 _ (hne_p hp)]; exact this
      have hold := hinv.walk_leaf_slot idx acc hidx hpr0 hw_w0 hpdpt0 hacc
      rw [hlpt idx hidx hpr, ← hold]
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
      rw [hlpt idx hidx hpr]; exact hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
    pt_not_pd := fun idx k hidx hpr hp hk => by
      rw [hlpt idx hidx hpr]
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
    root_not_zero := hinv.root_not_zero
    root_ne_null := hinv.root_ne_null
    pt_ne_null := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]; exact hinv.pt_ne_null idx hidx (hpr_old idx hidx hpr)
    root_not_shared := hinv.root_not_shared
    root_not_data := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]
      have hnr := hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
      change EntryModel.frameOf E (ram' (leafPtFrame hw idx) (leafPtIdx E idx)) ≠ hw.rootFrame
      rw [hram_nef _ _ hnr]
      exact hinv.root_not_data idx hidx (hpr_old idx hidx hpr)
    legacy_root_self := fun hp => by
      simpa [show (768 : Nat) ≠ 0 by omega] using hinv.legacy_root_self hp
    pae_root_self := fun hp => by
      simpa [show (3 : Nat) ≠ 0 by omega] using hinv.pae_root_self hp
    pae_pd_not_root := fun hp k hk => by
      by_cases hk0 : k = 0
      · subst hk0; simp [frame64]; exact hinv.root_ne_null.symm
      · simpa [hk0] using hinv.pae_pd_not_root hp k hk
    pae_phys_bits := fun hp => by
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
    kernel_not_root := hinv.kernel_not_root
    kernel_not_pt := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]; exact hinv.kernel_not_pt idx hidx (hpr_old idx hidx hpr)
    kernel_not_data := fun idx hidx hpr => by
      rw [hlpt idx hidx hpr]
      have hnr := hinv.pt_not_root idx hidx (hpr_old idx hidx hpr)
      simp only [hnr, false_and, ↓reduceIte]
      exact hinv.kernel_not_data idx hidx (hpr_old idx hidx hpr)
    pae_pml4_mapped := fun hp => by
      simpa [show (5 : Nat) ≠ 0 by omega] using hinv.pae_pml4_mapped hp
    pae_pml4_disjoint := fun hp => by
      have ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
      simp only [show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]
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
  have htlb1 : TlbCoherentOnRoot hw1_nt :=
    tlbCoherentOnRoot_of_root_self_eq ctx.hw hw1_nt (genericInv_flush_tlb ctx.hw hinv)
      (tlbCoherentOnRoot_of_inv ctx.hw hinv) rfl rfl rfl (fun k hk => by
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
          by_cases hk0 : s.val = 0
          · simp [hw1_nt, ram1, hk0, present64]
          · have : hw1_nt.ram hw1_nt.rootFrame s.val = ctx.hw.ram ctx.hw.rootFrame s.val := by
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

end BootRefinement
