import X86.ArchX86Core
import X86.SelfMap
import X86.Proofs

/-! # Boot page tables (extracted `arch_x86_core::boot_paging`)

The tables the boot code builds with paging still off, before CR3/CR0.PG are
loaded by the glue. -/

namespace X86.BootPaging

open Aeneas Aeneas.Std Result arch_x86_core
open X86.PageWalk X86.IntelCpu X86.UnifiedCpuIsolation X86.SelfMap

private theorem ok_of_spec {α : Type} {m : Result α} {P : α → Prop} (hm : m ⦃ P ⦄) :
    ∃ x, m = ok x ∧ P x := by
  cases run : m with
  | ret x => rw [run, WP.spec_ok] at hm; exact ⟨x, rfl, hm⟩
  | vis ev k => rw [run] at hm; exact False.elim ((WP.spec_vis ev k).mp hm)
  | div => rw [run] at hm; exact False.elim (WP.spec_div.mp hm)

/-- The value of `Entry32::new(p, true, false)`: present, writable, supervisor. -/
def e32 (p : U64) : paging.Entry32 := ⟨BitVec.setWidth 32 ((p.bv <<< 12) ||| 3#64)⟩

theorem new32 (p : U64) :
    paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry p true false = ok (e32 p) := by
  unfold paging.Entry.new.default paging.Entry32.Insts.Arch_x86_corePagingEntry
    paging.flags.PRESENT paging.flags.READ_WRITE
  dsimp only
  unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
  have hs : (p <<< 12#i32) = ok ⟨p.bv <<< 12⟩ := by
    have := (show (p <<< 12#i32) ⦃ x => x.bv = p.bv <<< 12 ⦄ by step*)
    obtain ⟨x, hx, hb⟩ := ok_of_spec this
    rw [hx]; cases x; simp_all
  simp only [hs, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
  have h0 : (1#u64 <<< 0#i32) = ok 1#u64 := by rfl
  have h1 : (1#u64 <<< 1#i32) = ok 2#u64 := by rfl
  simp only [h0, h1, Std.bind_ok, e32]
  congr 1
  apply UScalar.eq_of_val_eq
  change (UScalar.cast UScalarTy.U32 (((⟨p.bv <<< 12⟩ : U64) ||| 1#u64) ||| 2#u64)).bv.toNat = _
  simp only [UScalar.cast_bv_eq, UScalar.bv_or]
  congr 1
  change BitVec.setWidth 32 (((p.bv <<< 12) ||| 1#64) ||| 2#64) = _
  congr 1
  bv_decide

theorem new32' (p : U64) :
    paging.Entry32.Insts.Arch_x86_corePagingEntry.new p true false = ok (e32 p) := new32 p

private theorem legacy_loop0_ok (a : Array paging.Entry32 1024#usize) :
    ∃ a', boot_paging.build_legacy_tables_loop0 a 0#usize = ok a' := by
  have hspec : boot_paging.build_legacy_tables_loop0 a 0#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_legacy_tables_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : Array paging.Entry32 1024#usize × Usize) => 1024 - i.val)
      (inv := fun ((_, i) : Array paging.Entry32 1024#usize × Usize) => i.val ≤ 1024)
    · rintro ⟨b, i⟩ hile
      unfold boot_paging.build_legacy_tables_loop0.body
      dsimp only
      by_cases hlt : i < 1024#usize
      · simp only [hlt, ↓reduceIte, lift, new32]
        step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨a', h, _⟩ := ok_of_spec hspec
  exact ⟨a', h⟩

private theorem low32_ok (j : Usize) :
    ∃ e, boot_paging.low_entry paging.Entry32.Insts.Arch_x86_corePagingEntry j = ok e := by
  have hspec : boot_paging.low_entry paging.Entry32.Insts.Arch_x86_corePagingEntry j ⦃ _ => True ⦄ := by
    unfold boot_paging.low_entry
    simp only [lift, Std.bind_ok]
    unfold paging.flags.PRESENT paging.flags.READ_WRITE paging.flags.USER paging.flags.CACHE_DISABLE
    simp only [↓reduceIte, Bool.false_eq_true]
    unfold paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
      paging.Entry32.Insts.Arch_x86_corePagingEntry.raw
    simp only [lift, Std.bind_ok]
    step*
  obtain ⟨e, h, _⟩ := ok_of_spec hspec
  exact ⟨e, h⟩

private theorem legacy_loop1_ok (a : Array paging.Entry32 1024#usize) :
    ∃ a', boot_paging.build_legacy_tables_loop1 a 0#usize = ok a' := by
  have hspec : boot_paging.build_legacy_tables_loop1 a 0#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_legacy_tables_loop1
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : Array paging.Entry32 1024#usize × Usize) => 256 - i.val)
      (inv := fun ((_, i) : Array paging.Entry32 1024#usize × Usize) => i.val ≤ 256)
    · rintro ⟨b, i⟩ hile
      unfold boot_paging.build_legacy_tables_loop1.body
      dsimp only
      by_cases hlt : i < 256#usize
      · obtain ⟨e, he⟩ := low32_ok i
        simp only [hlt, ↓reduceIte, he, Std.bind_ok]
        step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨a', h, _⟩ := ok_of_spec hspec
  exact ⟨a', h⟩

private theorem legacy_loop2_ok (kp : U64) (n : Usize) (a b : Array paging.Entry32 1024#usize)
    (hn : n.val ≤ 1280) (hkp : kp.val + 1280 < U64.size) :
    ∃ r, boot_paging.build_legacy_tables_loop2 kp a b n 0#usize = ok r := by
  have hspec : boot_paging.build_legacy_tables_loop2 kp a b n 0#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_legacy_tables_loop2
    apply loop.spec_decr_nat
      (measure := fun ((_, _, i) : Array paging.Entry32 1024#usize × Array paging.Entry32 1024#usize × Usize) =>
        n.val - i.val)
      (inv := fun ((_, _, i) : Array paging.Entry32 1024#usize × Array paging.Entry32 1024#usize × Usize) =>
        i.val ≤ n.val)
    · rintro ⟨x, y, i⟩ hile
      unfold boot_paging.build_legacy_tables_loop2.body
      dsimp only
      by_cases hlt : i < n
      · simp only [hlt, ↓reduceIte, lift]
        step as ⟨k1, hk1⟩
        simp only [new32, Std.bind_ok]
        split
        · step*
        · step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨r, h, _⟩ := ok_of_spec hspec
  exact ⟨r, h⟩

private theorem kernel_page_count_ok (n : Usize) :
    ∃ m, boot_paging.kernel_page_count n = ok m ∧ m.val ≤ 1280 := by
  unfold boot_paging.kernel_page_count boot_paging.BOOT_KERNEL_PAGES
  have h : (256#usize + 1024#usize : Result Usize) = ok 1280#usize := by
    have := (show (256#usize + 1024#usize) ⦃ x => x.val = 1280 ⦄ by step*)
    obtain ⟨x, hx, hv⟩ := ok_of_spec this
    rw [hx]; congr 1; exact UScalar.eq_of_val_eq (by simp [hv])
  simp only [h, Std.bind_ok]
  split
  · exact ⟨n, rfl, by scalar_tac⟩
  · exact ⟨1280#usize, rfl, by simp⟩

private theorem update_ok {n : Usize} (a : Array paging.Entry32 n) (i : Usize) (x : paging.Entry32)
    (h : i.val < n.val) : a.update i x = ok (a.set i x) := by
  obtain ⟨b, hb, hbv⟩ := ok_of_spec (Array.update_spec a i x (by simpa using h))
  rw [hb, hbv]

/-- The legacy root the builder returns: the input root with the identity
    slot, the self-map, the two kernel tables and the top table filled in. -/
def legacyRoot (pages : boot_paging.LegacyBootPages) (root : Array paging.Entry32 1024#usize) :
    Array paging.Entry32 1024#usize :=
  ((((root.set 0#usize (e32 pages.scratch)).set 768#usize (e32 pages.root)).set 770#usize
    (e32 pages.pt_kernel)).set 771#usize (e32 pages.pt_kernel2)).set 1023#usize (e32 pages.pt_top)

/-- **`build_legacy_tables` always succeeds** (for a kernel that fits below
    the top of the 64-bit page-number space) and returns `legacyRoot` as the root. -/
theorem build_legacy_tables_root (pages : boot_paging.LegacyBootPages) (kp : U64) (kn : Usize)
    (root scratch pt pt2 : Array paging.Entry32 1024#usize) (hkp : kp.val + 1280 < U64.size) :
    ∃ scratch' pt' pt2',
      boot_paging.build_legacy_tables pages kp kn root scratch pt pt2 =
        ok (legacyRoot pages root, scratch', pt', pt2') := by
  obtain ⟨s1, hs1⟩ := legacy_loop0_ok scratch
  obtain ⟨p1, hp1⟩ := legacy_loop1_ok pt
  obtain ⟨n, hn, hnle⟩ := kernel_page_count_ok kn
  obtain ⟨⟨p3, p21⟩, hl2⟩ := legacy_loop2_ok kp n p1 pt2 hnle hkp
  refine ⟨s1, p3, p21, ?_⟩
  unfold boot_paging.build_legacy_tables
  simp only [hs1, hp1, hn, hl2, new32, Std.bind_ok, Std.uncurry_apply_pair,
    update_ok _ _ _ (by decide : (0#usize).val < (1024#usize).val),
    update_ok _ _ _ (by decide : (768#usize).val < (1024#usize).val),
    update_ok _ _ _ (by decide : (770#usize).val < (1024#usize).val),
    update_ok _ _ _ (by decide : (771#usize).val < (1024#usize).val),
    update_ok _ _ _ (by decide : (1023#usize).val < (1024#usize).val)]
  rfl

/-- The legacy root once boot has removed the identity slot (`root[0] := 0`,
    `remove_identity_mapping`). -/
def legacyRootFinal (pages : boot_paging.LegacyBootPages) (root : Array paging.Entry32 1024#usize) :
    Array paging.Entry32 1024#usize :=
  (legacyRoot pages root).set 0#usize 0#u32

private theorem final_768 (pages : boot_paging.LegacyBootPages) (root : Array paging.Entry32 1024#usize) :
    (legacyRootFinal pages root).val[768]! = e32 pages.root := by
  have := root.property
  simp [legacyRootFinal, legacyRoot, Array.set_val_eq]

private theorem final_low (pages : boot_paging.LegacyBootPages) (root : Array paging.Entry32 1024#usize)
    (hz : ∀ q, 0 < q → q < 768 → root.val[q]! = 0#u32) (q : Nat) (hq : q < 768) :
    (legacyRootFinal pages root).val[q]! = 0#u32 := by
  have := root.property
  by_cases h0 : q = 0
  · subst h0; simp [legacyRootFinal, legacyRoot, Array.set_val_eq]
  · have := hz q (by omega) hq
    simp only [legacyRootFinal, legacyRoot, Array.set_val_eq]
    rw [List.getElem!_eq_getElem?_getD] at this ⊢
    have e0 : ((0#usize : Usize).val) = 0 := rfl
    have e768 : ((768#usize : Usize).val) = 768 := rfl
    have e770 : ((770#usize : Usize).val) = 770 := rfl
    have e771 : ((771#usize : Usize).val) = 771 := rfl
    have e1023 : ((1023#usize : Usize).val) = 1023 := rfl
    rw [e0, e768, e770, e771, e1023]
    rw [List.getElem?_set_ne (by omega), List.getElem?_set_ne (by omega), List.getElem?_set_ne (by omega),
      List.getElem?_set_ne (by omega), List.getElem?_set_ne (by omega), List.getElem?_set_ne (by omega)]
    exact this

/-- **Legacy boot produces the self-map.** If the root frame holds what
    `build_legacy_tables` returned (from a root whose user half was empty),
    with the identity slot removed, the CPU is in legacy paging with CR3 at that
    root, and the root's page number fits in 32-bit paging, the machine is
    `SelfMapped`. -/
theorem legacy_boot_selfMapped (cpu : UnifiedCpuState) (pages : boot_paging.LegacyBootPages)
    (root : Array paging.Entry32 1024#usize)
    (hz : ∀ q, 0 < q → q < 768 → root.val[q]! = 0#u32)
    (hmode : cpu.pagingMode = .legacy32) (hcr3 : cpu.cr3 = pages.root.bv)
    (hfits : pages.root.val < 2 ^ 20)
    (hmem : ∀ q, q < 1024 → readUnified32 cpu.mem cpu.cr3 q = ((legacyRootFinal pages root).val[q]!).bv) :
    SelfMapped false cpu := by
  unfold SelfMapped
  simp only [Bool.false_eq_true, ↓reduceIte]
  refine ⟨hmode, ?_, ?_⟩
  · unfold SelfMapLegacy pdeLegacy
    rw [hmem 768 (by decide), final_768, hcr3]
    have hb : pages.root.bv < 1048576#64 := by
      have : pages.root.bv.toNat < 2 ^ 20 := by simpa using hfits
      exact BitVec.lt_def.mpr (by simpa using this)
    unfold e32 checkPerm32 kernelRead frame32
    simp only
    constructor
    · bv_decide
    · bv_decide
  · intro q hq hp
    unfold pdeLegacy at hp
    rw [hmem q (by omega), final_low pages root hz q hq] at hp
    simp [present32] at hp

-- ============================================================================
-- PAE
-- ============================================================================

/-- The value of `Entry64::new(p, true, false)`: present, writable, supervisor. -/
def e64 (p : U64) : paging.Entry64 := ⟨(p.bv <<< 12) ||| 3#64⟩

theorem new64 (p : U64) :
    paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry p true false = ok (e64 p) := by
  unfold paging.Entry.new.default paging.Entry64.Insts.Arch_x86_corePagingEntry
    paging.flags.PRESENT paging.flags.READ_WRITE
  dsimp only
  unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
  have hs : (p <<< 12#i32) = ok ⟨p.bv <<< 12⟩ := by
    have := (show (p <<< 12#i32) ⦃ x => x.bv = p.bv <<< 12 ⦄ by step*)
    obtain ⟨x, hx, hb⟩ := ok_of_spec this
    rw [hx]; cases x; simp_all
  simp only [hs, ↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
  have h0 : (1#u64 <<< 0#i32) = ok 1#u64 := by rfl
  have h1 : (1#u64 <<< 1#i32) = ok 2#u64 := by rfl
  simp only [h0, h1, Std.bind_ok, e64]
  congr 1
  apply UScalar.eq_of_val_eq
  change ((((⟨p.bv <<< 12⟩ : U64) ||| 1#u64) ||| 2#u64)).bv.toNat = _
  simp only [UScalar.bv_or]
  congr 1
  change (((p.bv <<< 12) ||| 1#64) ||| 2#64) = _
  bv_decide

private theorem low64_ok (j : Usize) :
    ∃ e, boot_paging.low_entry paging.Entry64.Insts.Arch_x86_corePagingEntry j = ok e := by
  have hspec : boot_paging.low_entry paging.Entry64.Insts.Arch_x86_corePagingEntry j ⦃ _ => True ⦄ := by
    unfold boot_paging.low_entry
    simp only [lift, Std.bind_ok]
    unfold paging.flags.PRESENT paging.flags.READ_WRITE paging.flags.USER paging.flags.CACHE_DISABLE
    simp only [↓reduceIte, Bool.false_eq_true]
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    simp only [Std.bind_ok]
    step*
  obtain ⟨e, h, _⟩ := ok_of_spec hspec
  exact ⟨e, h⟩

abbrev A64 := Array paging.Entry64 512#usize

private theorem pae_loop0_ok (a : A64) : ∃ a', boot_paging.build_pae_tables_loop0 a 0#usize = ok a' := by
  have hspec : boot_paging.build_pae_tables_loop0 a 0#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_pae_tables_loop0
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : A64 × Usize) => 512 - i.val)
      (inv := fun ((_, i) : A64 × Usize) => i.val ≤ 512)
    · rintro ⟨b, i⟩ hile
      unfold boot_paging.build_pae_tables_loop0.body
      dsimp only
      by_cases hlt : i < 512#usize
      · simp only [hlt, ↓reduceIte, lift]
        step as ⟨i1, hi1⟩
        simp only [new64, Std.bind_ok]
        step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨a', h, _⟩ := ok_of_spec hspec
  exact ⟨a', h⟩

private theorem pae_loop1_ok (a : A64) : ∃ a', boot_paging.build_pae_tables_loop1 a 0#usize = ok a' := by
  have hspec : boot_paging.build_pae_tables_loop1 a 0#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_pae_tables_loop1
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : A64 × Usize) => 256 - i.val)
      (inv := fun ((_, i) : A64 × Usize) => i.val ≤ 256)
    · rintro ⟨b, i⟩ hile
      unfold boot_paging.build_pae_tables_loop1.body
      dsimp only
      by_cases hlt : i < 256#usize
      · obtain ⟨e, he⟩ := low64_ok i
        simp only [hlt, ↓reduceIte, he, Std.bind_ok]
        step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨a', h, _⟩ := ok_of_spec hspec
  exact ⟨a', h⟩

private theorem pae_loop2_ok (kp : U64) (n : Usize) (a b c : A64)
    (hn : n.val ≤ 1280) (hkp : kp.val + 1280 < U64.size) :
    ∃ r, boot_paging.build_pae_tables_loop2 kp a b c n 0#usize = ok r := by
  have hspec : boot_paging.build_pae_tables_loop2 kp a b c n 0#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_pae_tables_loop2
    apply loop.spec_decr_nat
      (measure := fun ((_, _, _, i) : A64 × A64 × A64 × Usize) => n.val - i.val)
      (inv := fun ((_, _, _, i) : A64 × A64 × A64 × Usize) => i.val ≤ n.val)
    · rintro ⟨x, y, z, i⟩ hile
      unfold boot_paging.build_pae_tables_loop2.body
      dsimp only
      by_cases hlt : i < n
      · simp only [hlt, ↓reduceIte, lift]
        step as ⟨k1, hk1⟩
        simp only [new64, Std.bind_ok]
        split
        · step*
        · step as ⟨m, hm⟩
          split
          · step*
          · step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨r, h, _⟩ := ok_of_spec hspec
  exact ⟨r, h⟩

private theorem pae_loop3_ok (a : A64) : ∃ a', boot_paging.build_pae_tables_loop3 a 2#usize = ok a' := by
  have hspec : boot_paging.build_pae_tables_loop3 a 2#usize ⦃ _ => True ⦄ := by
    unfold boot_paging.build_pae_tables_loop3
    apply loop.spec_decr_nat
      (measure := fun ((_, i) : A64 × Usize) => 512 - i.val)
      (inv := fun ((_, i) : A64 × Usize) => i.val ≤ 512)
    · rintro ⟨b, i⟩ hile
      unfold boot_paging.build_pae_tables_loop3.body
      dsimp only
      by_cases hlt : i < 512#usize
      · simp only [hlt, ↓reduceIte, lift, new64]
        step*
      · simp only [hlt, ↓reduceIte, WP.spec_ok]
    · scalar_tac
  obtain ⟨a', h, _⟩ := ok_of_spec hspec
  exact ⟨a', h⟩

private theorem update64_ok (a : A64) (i : Usize) (x : paging.Entry64)
    (h : i.val < 512) : a.update i x = ok (a.set i x) := by
  obtain ⟨b, hb, hbv⟩ := ok_of_spec (Array.update_spec a i x (by simpa using h))
  rw [hb, hbv]

/-- The PAE virtual root the builder returns: identity, self-map (slot 3),
    PML4 window, three kernel tables and the top table filled in. -/
def paeRoot (pages : boot_paging.PaeBootPages) (root : A64) : A64 :=
  ((((((root.set 0#usize (e64 pages.scratch)).set 3#usize (e64 pages.root)).set 4#usize
    (e64 pages.pt_pml4)).set 5#usize (e64 pages.pt_kernel)).set 6#usize (e64 pages.pt_kernel2)).set 7#usize
    (e64 pages.pt_kernel3)).set 511#usize (e64 pages.pt_top)

/-- **`build_pae_tables` always succeeds** when the trampoline sits in the
    first 2 MiB and the kernel fits, and returns `paeRoot` as the root. -/
theorem build_pae_tables_root (pages : boot_paging.PaeBootPages) (kp : U64) (kn tp : Usize)
    (root scratch pml4 pt pt2 pt3 tpd tpt : A64)
    (hkp : kp.val + 1280 < U64.size) (htp : tp.val + 1 < 512) :
    ∃ scratch' pml4' pt' pt2' pt3' tpd' tpt',
      boot_paging.build_pae_tables pages kp kn tp root scratch pml4 pt pt2 pt3 tpd tpt =
        ok (paeRoot pages root, scratch', pml4', pt', pt2', pt3', tpd', tpt') := by
  obtain ⟨m0, hm0⟩ := pae_loop0_ok pml4
  obtain ⟨p1, hp1⟩ := pae_loop1_ok pt
  obtain ⟨n, hn, hnle⟩ := kernel_page_count_ok kn
  obtain ⟨⟨q1, q2, q3⟩, hl2⟩ := pae_loop2_ok kp n p1 pt2 pt3 hnle hkp
  obtain ⟨tp1, htp1, htp1v⟩ := ok_of_spec (show (tp + 1#usize) ⦃ x => x.val = tp.val + 1 ⦄ by step*)
  obtain ⟨tq, htq, htqv⟩ := ok_of_spec
    (show ((UScalar.cast .U64 tp) + 1#u64) ⦃ x => x.val = tp.val + 1 ⦄ by step*)
  have hlt : tp1 < 512#usize := by scalar_tac
  obtain ⟨sc, hsc⟩ := pae_loop3_ok ((scratch.set 0#usize (e64 pages.scratch)).set 1#usize (e64 pages.pt_pml4))
  refine ⟨sc, m0, q1, q2, q3, tpd.set 0#usize (e64 pages.trampoline_pt),
    (tpt.set tp (e64 (UScalar.cast .U64 tp))).set tp1 (e64 tq), ?_⟩
  unfold boot_paging.build_pae_tables
  simp only [htp1, hlt, massert, ↓reduceIte, lift, htq, new64, hm0, hp1, hn, hl2, hsc, Std.bind_ok,
    Std.uncurry_apply_pair,
    update64_ok _ tp _ (by omega), update64_ok _ tp1 _ (by omega),
    update64_ok _ 0#usize _ (by decide), update64_ok _ 1#usize _ (by decide),
    update64_ok _ 3#usize _ (by decide), update64_ok _ 4#usize _ (by decide),
    update64_ok _ 5#usize _ (by decide), update64_ok _ 6#usize _ (by decide),
    update64_ok _ 7#usize _ (by decide), update64_ok _ 511#usize _ (by decide)]
  rfl

/-- The PAE virtual root once boot has removed the identity slot. Only slots
    0..3 matter below; long mode later repoints slot 4 at its PML4. -/
def paeRootFinal (pages : boot_paging.PaeBootPages) (root : A64) : A64 :=
  (paeRoot pages root).set 0#usize 0#u64

private theorem pae_final_low (pages : boot_paging.PaeBootPages) (root : A64)
    (hz : ∀ k, 0 < k → k < 3 → root.val[k]! = 0#u64) (k : Nat) (hk : k < 3) :
    (paeRootFinal pages root).val[k]! = 0#u64 := by
  have := root.property
  by_cases h0 : k = 0
  · subst h0; simp [paeRootFinal, paeRoot, Array.set_val_eq]
  · have := hz k (by omega) hk
    simp only [paeRootFinal, paeRoot, Array.set_val_eq]
    rw [List.getElem!_eq_getElem?_getD] at this ⊢
    have e0 : ((0#usize : Usize).val) = 0 := rfl
    have e3 : ((3#usize : Usize).val) = 3 := rfl
    have e4 : ((4#usize : Usize).val) = 4 := rfl
    have e5 : ((5#usize : Usize).val) = 5 := rfl
    have e6 : ((6#usize : Usize).val) = 6 := rfl
    have e7 : ((7#usize : Usize).val) = 7 := rfl
    have e511 : ((511#usize : Usize).val) = 511 := rfl
    rw [e0, e3, e4, e5, e6, e7, e511]
    repeat rw [List.getElem?_set_ne (by omega)]
    exact this

private theorem pae_final_3 (pages : boot_paging.PaeBootPages) (root : A64) :
    (paeRootFinal pages root).val[3]! = e64 pages.root := by
  have := root.property
  simp [paeRootFinal, paeRoot, Array.set_val_eq]

private theorem bv40 {p : U64} (h : p.val < 2 ^ 40) : p.bv < 0x10000000000#64 := by
  have : p.bv.toNat < 2 ^ 40 := by simpa using h
  exact BitVec.lt_def.mpr (by simpa using this)

private theorem self_entry64 {r : BitVec 64} (hb : r < 0x10000000000#64) :
    checkPerm64 ((r <<< 12) ||| 3#64) kernelRead = true ∧ frame64 ((r <<< 12) ||| 3#64) = r := by
  unfold checkPerm64 kernelRead frame64
  simp only
  constructor <;> bv_decide

private theorem userDirs_of_empty (mem : UnifiedMem) (r : BitVec 64)
    (h : ∀ k, k < 3 → mem r k = 0#64) : UserDirs64 mem r := by
  intro k j hk _ hp
  simp only [ent, h k hk, present64] at hp
  simp at hp

/-- **PAE boot produces the self-map.** The root frame holds what
    `build_pae_tables` returned (from a root whose user slots 1, 2 were
    empty) with the identity slot removed, the CPU is in PAE paging, and its
    four PDPT registers hold `encode_pae_pdpte` of the root's slots 0..3 (as
    the glue's `hardware_pdpte` loads them). -/
theorem pae_boot_selfMapped (cpu : UnifiedCpuState) (pages : boot_paging.PaeBootPages) (root : A64)
    (hz : ∀ k, 0 < k → k < 3 → root.val[k]! = 0#u64)
    (hmode : cpu.pagingMode = .pae32) (hfits : pages.root.val < 2 ^ 40) (bits : U32)
    (hmem : ∀ k, k < 4 → cpu.mem pages.root.bv k = ((paeRootFinal pages root).val[k]!).bv)
    (hpdpt : ∀ k : Fin 4, ∃ out,
      paging.encode_pae_pdpte ((paeRootFinal pages root).val[k.val]!) bits = ok (some out) ∧
      cpu.paePdpt k = out.bv) :
    SelfMapped true cpu := by
  unfold SelfMapped
  simp only [↓reduceIte]
  have hb := bv40 hfits
  have h3 : cpu.mem pages.root.bv 3 = (pages.root.bv <<< 12) ||| 3#64 := by
    rw [hmem 3 (by decide), pae_final_3]; rfl
  have hlow : ∀ k, k < 3 → cpu.mem pages.root.bv k = 0#64 := by
    intro k hk; rw [hmem k (by omega), pae_final_low pages root hz k hk]; rfl
  -- What the CPU's PDPT register `k` holds, from the extracted encoder's spec.
  have henc : ∀ k : Fin 4,
      ((cpu.paePdpt k &&& 0x1#64) = 0#64 ↔ (cpu.mem pages.root.bv k.val &&& 0x1#64) = 0#64) ∧
      ((cpu.mem pages.root.bv k.val &&& 0x1#64) ≠ 0#64 →
        (cpu.paePdpt k &&& 0x000F_FFFF_FFFF_F000#64) =
          (cpu.mem pages.root.bv k.val &&& 0x000F_FFFF_FFFF_F000#64)) := by
    intro k
    obtain ⟨out, hout, hp⟩ := hpdpt k
    have spec := X86.Proofs.encode_pae_pdpte_spec ((paeRootFinal pages root).val[k.val]!) bits
    rw [hout, WP.spec_ok] at spec
    obtain ⟨_, hpres, hfr⟩ := spec.2 out rfl
    rw [hp, hmem k.val k.isLt]
    exact ⟨hpres, fun h => (hfr h).1⟩
  refine ⟨pages.root.bv, ?_, userDirs_of_empty _ _ hlow, Or.inl ⟨hmode, ?_, ?_⟩⟩
  · unfold RootSelf; simp only [ent, h3]; exact self_entry64 hb
  · obtain ⟨hp3, hf3⟩ := henc 3
    rw [show ((3 : Fin 4).val) = 3 from rfl, h3] at hp3 hf3
    unfold SelfMapPae checkPaePdpte
    have hpres : (cpu.paePdpt 3 &&& 0x1#64) ≠ 0#64 := by
      intro h; exact absurd (hp3.mp h) (by bv_decide)
    have hfr := hf3 (by bv_decide)
    refine ⟨by simpa using hpres, ?_⟩
    unfold frame64; rw [hfr]
    clear * - hb; bv_decide
  · intro k
    obtain ⟨hp, hf⟩ := henc k
    unfold checkPaePdpte present64
    refine ⟨?_, fun h => ?_⟩
    · by_cases hz0 : (cpu.mem pages.root.bv k.val &&& 0x1#64) = 0#64
      · simp only [ent, hz0, hp.mpr hz0]
      · have : (cpu.paePdpt k &&& 0x1#64) ≠ 0#64 := fun h' => hz0 (hp.mp h')
        simp only [ent]
        rw [bne_iff_ne.mpr this, bne_iff_ne.mpr hz0]
    · have hne : (cpu.mem pages.root.bv k.val &&& 0x1#64) ≠ 0#64 := by simpa using h
      unfold frame64; rw [hf hne]

/-- `Entry64::new(p, true, true)`: what `setup_long_mode_tables_for` stores in
    `PML4[0]` (via `PageHardware::set_root`). -/
def e64user (p : U64) : BitVec 64 := (p.bv <<< 12) ||| 7#64

/-- **Long-mode (compat) boot produces the self-map.** As for PAE, and
    `PML4[0]` (CR3's slot 0) is the user-writable pointer at the root. -/
theorem compat_boot_selfMapped (cpu : UnifiedCpuState) (pages : boot_paging.PaeBootPages) (root : A64)
    (hz : ∀ k, 0 < k → k < 3 → root.val[k]! = 0#u64)
    (hmode : cpu.pagingMode = .long64) (hfits : pages.root.val < 2 ^ 40)
    (hmem : ∀ k, k < 4 → cpu.mem pages.root.bv k = ((paeRootFinal pages root).val[k]!).bv)
    (hpml4 : cpu.mem cpu.cr3 0 = e64user pages.root) :
    SelfMapped true cpu := by
  unfold SelfMapped
  simp only [↓reduceIte]
  have hb := bv40 hfits
  have h3 : cpu.mem pages.root.bv 3 = (pages.root.bv <<< 12) ||| 3#64 := by
    rw [hmem 3 (by decide), pae_final_3]; rfl
  have hlow : ∀ k, k < 3 → cpu.mem pages.root.bv k = 0#64 := by
    intro k hk; rw [hmem k (by omega), pae_final_low pages root hz k hk]; rfl
  have hroot : RootSelf cpu.mem pages.root.bv := by
    unfold RootSelf; simp only [ent, h3]; exact self_entry64 hb
  refine ⟨pages.root.bv, hroot, userDirs_of_empty _ _ hlow, Or.inr ⟨hmode, ?_, ?_, ?_, ?_⟩⟩
  · unfold SelfMapCompat
    refine ⟨?_, ?_, hroot.1, hroot.2⟩
    · simp only [ent, hpml4, e64user]; unfold checkPerm64 kernelRead; simp only; bv_decide
    · simp only [ent, hpml4, e64user]; unfold frame64; clear * - hb; bv_decide
  · simp only [ent, hpml4, e64user]; bv_decide
  · simp only [ent, hpml4, e64user]; bv_decide
  · intro k hk hp
    simp only [ent, hlow k hk, present64] at hp
    simp at hp

-- ============================================================================
-- What the boot glue leaves behind
-- ============================================================================

/-- **The boot paging state**, as the boot glue produces it, stated in terms
    of the extracted builders:
    - the builder ran (`build_legacy_tables` / `build_pae_tables`) on a root
      whose user slots were still empty, and returned root `r`;
    - the root frame holds `r` with the identity slot cleared
      (`remove_identity_mapping`);
    - the glue loaded the mode and CR3, and for PAE the four PDPT registers
      from `encode_pae_pdpte` of the root, for long mode `PML4[0]` as the
      user-writable pointer at the root (`setup_long_mode_tables_for`).
    The self-map is a consequence (`bootTables_selfMapped`), not an assumption. -/
def BootTables (pae : Bool) (cpu : UnifiedCpuState) : Prop :=
  if pae then
    ∃ (pages : boot_paging.PaeBootPages) (kp : U64) (kn tp : Usize)
      (root scratch pml4 pt pt2 pt3 tpd tpt r : A64) (rest : A64 × A64 × A64 × A64 × A64 × A64 × A64),
      boot_paging.build_pae_tables pages kp kn tp root scratch pml4 pt pt2 pt3 tpd tpt = ok (r, rest) ∧
      kp.val + 1280 < U64.size ∧ tp.val + 1 < 512 ∧
      (∀ k, 0 < k → k < 3 → root.val[k]! = 0#u64) ∧ pages.root.val < 2 ^ 40 ∧
      (∀ k, k < 4 → cpu.mem pages.root.bv k = ((r.set 0#usize 0#u64).val[k]!).bv) ∧
      ((cpu.pagingMode = .pae32 ∧ ∃ bits : U32, ∀ k : Fin 4, ∃ out,
          paging.encode_pae_pdpte ((r.set 0#usize 0#u64).val[k.val]!) bits = ok (some out) ∧
          cpu.paePdpt k = out.bv) ∨
       (cpu.pagingMode = .long64 ∧ cpu.mem cpu.cr3 0 = e64user pages.root))
  else
    ∃ (pages : boot_paging.LegacyBootPages) (kp : U64) (kn : Usize)
      (root scratch pt pt2 r : Array paging.Entry32 1024#usize)
      (rest : Array paging.Entry32 1024#usize × Array paging.Entry32 1024#usize ×
        Array paging.Entry32 1024#usize),
      boot_paging.build_legacy_tables pages kp kn root scratch pt pt2 = ok (r, rest) ∧
      kp.val + 1280 < U64.size ∧
      (∀ q, 0 < q → q < 768 → root.val[q]! = 0#u32) ∧
      cpu.pagingMode = .legacy32 ∧ cpu.cr3 = pages.root.bv ∧ pages.root.val < 2 ^ 20 ∧
      (∀ q, q < 1024 → readUnified32 cpu.mem cpu.cr3 q = ((r.set 0#usize 0#u32).val[q]!).bv)

/-- **Boot produces the self-map**, in every paging mode. -/
theorem bootTables_selfMapped {pae : Bool} {cpu : UnifiedCpuState} (h : BootTables pae cpu) :
    SelfMapped pae cpu := by
  unfold BootTables at h
  cases pae with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at h
    obtain ⟨pages, kp, kn, root, scratch, pt, pt2, r, rest, hb, hkp, hz, hmode, hcr3, hfits, hmem⟩ := h
    obtain ⟨s', p', p2', hb'⟩ := build_legacy_tables_root pages kp kn root scratch pt pt2 hkp
    rw [hb'] at hb
    have hr : r = legacyRoot pages root := by
      exact (Prod.mk.inj (Result.ok_injective hb)).1.symm
    subst hr
    exact legacy_boot_selfMapped cpu pages root hz hmode hcr3 hfits hmem
  | true =>
    simp only [↓reduceIte] at h
    obtain ⟨pages, kp, kn, tp, root, scratch, pml4, pt, pt2, pt3, tpd, tpt, r, rest,
      hb, hkp, htp, hz, hfits, hmem, hmode⟩ := h
    obtain ⟨_, _, _, _, _, _, _, hb'⟩ :=
      build_pae_tables_root pages kp kn tp root scratch pml4 pt pt2 pt3 tpd tpt hkp htp
    rw [hb'] at hb
    have hr : r = paeRoot pages root := by
      exact (Prod.mk.inj (Result.ok_injective hb)).1.symm
    subst hr
    rcases hmode with ⟨hm, bits, hp⟩ | ⟨hm, hpml4⟩
    · exact pae_boot_selfMapped cpu pages root hz hm hfits bits hmem hp
    · exact compat_boot_selfMapped cpu pages root hz hm hfits hmem hpml4

/-- Slot `q` of the final legacy root: the builder's slots, the identity slot
    cleared, everything else as the input root had it. -/
theorem legacyRootFinal_get (pages : boot_paging.LegacyBootPages) (root : Array paging.Entry32 1024#usize)
    (q : Nat) (hq : q < 1024) :
    (legacyRootFinal pages root).val[q]! =
      if q = 0 then 0#u32 else if q = 768 then e32 pages.root
      else if q = 770 then e32 pages.pt_kernel else if q = 771 then e32 pages.pt_kernel2
      else if q = 1023 then e32 pages.pt_top else root.val[q]! := by
  have hl := root.property
  simp only [legacyRootFinal, legacyRoot, Array.set_val_eq]
  rw [List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD]
  have e0 : ((0#usize : Usize).val) = 0 := rfl
  have e768 : ((768#usize : Usize).val) = 768 := rfl
  have e770 : ((770#usize : Usize).val) = 770 := rfl
  have e771 : ((771#usize : Usize).val) = 771 := rfl
  have e1023 : ((1023#usize : Usize).val) = 1023 := rfl
  rw [e0, e768, e770, e771, e1023]
  simp only [List.getElem?_set]
  have hlen : q < root.val.length := by
    have : root.val.length = 1024 := root.property
    omega
  by_cases h0 : q = 0 <;> by_cases h768 : q = 768 <;> by_cases h770 : q = 770 <;>
    by_cases h771 : q = 771 <;> by_cases h1023 : q = 1023 <;>
    simp_all

end X86.BootPaging
