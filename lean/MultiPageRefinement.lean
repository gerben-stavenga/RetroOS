/-
  MultiPageRefinement.lean — Multi-page loop refinement for `replace_mappings` and `edit_mappings`
  (ALL 3 x86 paging modes: Legacy 32-bit, PAE 32-bit, 4-level Long Mode, arbitrary `n` pages).

  Closes Gap #3: removes the single-page `incoming.len = 1` and `args.count = 1` restrictions by
  proving full inductions over:
    1. `mapping.replace_mappings_loop` / `mapping.replace_mappings` for arbitrary `Slice.len incoming`,
    2. `Core.EditMappings.fill_loop` / `Core.EditMappings.fill` for arbitrary `count`,
    3. `arch_ring0.mapping.edit_loop_loop` / `mapping.edit_mappings` for arbitrary `args.count`
       across `ReserveZero`, `Protect`, `Discard`, `Intercept`, `Unmap`.
-/
import DispatchRefinement

namespace MultiPageRefinement

open Aeneas Aeneas.Std Aeneas.Std.WP
open Aeneas.Std.Result
open GenericPaging DispatchRefinement X86.PageWalk

-- ============================================================================
-- 1. General Multi-Page `UserPage.offset` & `assert_user_range`
-- ============================================================================

private lemma spec_to_ok {α : Type} {r : Result α} {P : α → Prop} (h : r ⦃ P ⦄) :
    ∃ x, r = ok x ∧ P x := by
  cases r with
  | ret x => exact ⟨x, rfl, by simpa [spec_ok] using h⟩
  | vis e f => exact absurd h (by simp [spec_vis])
  | div => exact absurd h (by simp [spec_div])

private lemma u64_add_ok (a b : Std.U64) (h : a.val + b.val < 2 ^ 64) :
    a + b = ok ⟨BitVec.ofNat 64 (a.val + b.val)⟩ := by
  rcases spec_to_ok (UScalar.add_spec (x := a) (y := b) (by scalar_tac)) with ⟨y, hy, hyv⟩
  rw [hy]; congr 1; apply UScalar.eq_of_val_eq
  change y.val = (a.val + b.val) % 2 ^ 64
  rw [Nat.mod_eq_of_lt h]; omega

private lemma u64_mul_ok (a b : Std.U64) (h : a.val * b.val < 2 ^ 64) :
    a * b = ok ⟨BitVec.ofNat 64 (a.val * b.val)⟩ := by
  rcases spec_to_ok (UScalar.mul_spec (x := a) (y := b) (by scalar_tac)) with ⟨y, hy, hyv⟩
  rw [hy]; congr 1; apply UScalar.eq_of_val_eq
  change y.val = (a.val * b.val) % 2 ^ 64
  rw [Nat.mod_eq_of_lt h]; omega

private lemma usize_add_ok (a b : Std.Usize) (h : a.val + b.val ≤ Std.Usize.max) :
    a + b = ok ⟨BitVec.ofNat _ (a.val + b.val)⟩ := by
  rcases spec_to_ok (UScalar.add_spec (x := a) (y := b) (by scalar_tac)) with ⟨y, hy, hyv⟩
  rw [hy]; congr 1; apply UScalar.eq_of_val_eq
  have hlt : a.val + b.val < 2 ^ System.Platform.numBits := by scalar_tac
  change y.val = (a.val + b.val) % 2 ^ System.Platform.numBits
  rw [Nat.mod_eq_of_lt hlt]; omega

private lemma usize_sub_ok (a b : Std.Usize) (h : b.val ≤ a.val) :
    a - b = ok ⟨BitVec.ofNat _ (a.val - b.val)⟩ := by
  rcases spec_to_ok (UScalar.sub_spec (x := a) (y := b) (by scalar_tac)) with ⟨y, hy, hyv⟩
  rw [hy]; congr 1; apply UScalar.eq_of_val_eq
  have hlt : a.val - b.val < 2 ^ System.Platform.numBits := by scalar_tac
  change y.val = (a.val - b.val) % 2 ^ System.Platform.numBits
  rw [Nat.mod_eq_of_lt hlt]; omega

/-- `UserPage.offset base k = ok (Ok (base + k * 4096))` for any in-bounds low user page. -/
theorem userPage_offset_k (base : arch_x86_core.arch_abi.mapping.UserPage) (k : Std.Usize)
    (halign : base.val % 4096 = 0)
    (hlo : base.val + k.val * 4096 < 3221225472) :
    arch_x86_core.arch_abi.mapping.UserPage.offset base k =
      ok (core.result.Result.Ok ⟨BitVec.ofNat 64 (base.val + k.val * 4096)⟩) := by
  unfold arch_x86_core.arch_abi.mapping.UserPage.offset
         arch_x86_core.arch_abi.mapping.UserPage.new
  have hk_lt64 : k.val < 2 ^ 64 := by omega
  have hcast : (UScalar.cast .U64 k : Std.U64).val = k.val := by scalar_tac
  have hmul : U64.checked_mul (UScalar.cast .U64 k) 4096#u64 =
      some ⟨BitVec.ofNat 64 (k.val * 4096)⟩ := by
    unfold U64.checked_mul core.num.checked_mul_UScalar
    have hm := u64_mul_ok (UScalar.cast .U64 k) 4096#u64 (by rw [hcast]; change k.val * 4096 < 2 ^ 64; omega)
    rw [hcast] at hm
    change Option.ofResult (UScalar.cast .U64 k * 4096#u64) = _
    rw [hm]; rfl
  let off : Std.U64 := ⟨BitVec.ofNat 64 (k.val * 4096)⟩
  have hoff_val : off.val = k.val * 4096 := by
    change (k.val * 4096) % 2 ^ 64 = k.val * 4096; exact Nat.mod_eq_of_lt (by omega)
  have hadd : U64.checked_add base off =
      some ⟨BitVec.ofNat 64 (base.val + k.val * 4096)⟩ := by
    unfold U64.checked_add core.num.checked_add_UScalar
    have ha := u64_add_ok base off (by rw [hoff_val]; omega)
    rw [hoff_val] at ha
    rw [ha]; rfl
  let p : Std.U64 := ⟨BitVec.ofNat 64 (base.val + k.val * 4096)⟩
  have hp_val : p.val = base.val + k.val * 4096 := by
    change (base.val + k.val * 4096) % 2 ^ 64 = base.val + k.val * 4096
    exact Nat.mod_eq_of_lt (by omega)
  have hlt1 : p < 3221225472#u64 := by change p.val < 3221225472; omega
  have hnge : ¬ (p >= 3221225472#u64) := by change ¬ (p.val ≥ 3221225472); omega
  have hmask : (p &&& 4095#u64) = 0#u64 := by
    apply UScalar.eq_of_val_eq
    change p.val &&& 4095 = 0
    have h4095 : (4095 : Nat) = 2 ^ 12 - 1 := rfl
    rw [h4095, Nat.and_two_pow_sub_one_eq_mod, hp_val]
    omega
  simp only [lift, Std.bind_ok, hmul, hadd, core.option.Option.ok_or,
             core.result.Result.Insts.CoreOpsTry.branch, off, p, hlt1, hnge, hmask,
             ↓reduceIte, bne_self_eq_false, Bool.false_eq_true]
  split_ifs <;> rfl

/-- `assert_user_range base count = ok ()` for any valid low user range `[base, base + count * 4096)`. -/
theorem assert_user_range_n (base : arch_x86_core.arch_abi.mapping.UserPage) (count : Std.Usize)
    (halign : base.val % 4096 = 0)
    (hlo : base.val + count.val * 4096 ≤ 3221225472) :
    arch_x86_core.arch_ring0.mapping.assert_user_range base count = ok () := by
  unfold arch_x86_core.arch_ring0.mapping.assert_user_range
  by_cases h0 : count = 0#usize
  · simp [h0]
  · have hpos : 1 ≤ count.val := by
      by_contra hc; push Not at hc
      have h0val : (0#usize : Std.Usize).val = 0 := rfl
      have : count = 0#usize := by apply UScalar.eq_of_val_eq; omega
      exact h0 this
    have hsub : count - 1#usize = ok ⟨BitVec.ofNat _ (count.val - 1)⟩ := by
      have h := usize_sub_ok count 1#usize hpos
      have h1 : (1#usize : Std.Usize).val = 1 := rfl
      rw [h1] at h; exact h
    have hval1 : (⟨BitVec.ofNat _ (count.val - 1)⟩ : Std.Usize).val = count.val - 1 := by
      have hlt : count.val - 1 < 2 ^ System.Platform.numBits := by scalar_tac
      change (count.val - 1) % 2 ^ System.Platform.numBits = count.val - 1
      exact Nat.mod_eq_of_lt hlt
    have hoff := userPage_offset_k base ⟨BitVec.ofNat _ (count.val - 1)⟩ halign (by
      rw [hval1]
      have hmul_eq : (count.val - 1) * 4096 + 4096 = count.val * 4096 := by
        obtain ⟨n, hn⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : count.val ≠ 0)
        rw [hn]; simp [Nat.succ_mul]
      omega)
    simp only [h0, ↓reduceIte, hsub, Std.bind_ok, hoff, core.result.Result.is_ok, massert]

private lemma iterator_range_next_lt (s e : Std.Usize) (hlt : s.val < e.val) :
    core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := s, «end» := e } =
      ok (some s, { start := ⟨BitVec.ofNat _ (s.val + 1)⟩, «end» := e }) := by
  unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
         core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
         core.clone.CloneUsize core.clone.impls.CloneUsize.clone
         core.iter.range.UScalarStep.forward_checked
  have hle : s.val + (1#usize).val ≤ UScalar.max UScalarTy.Usize := by scalar_tac
  have hdec : decide (s.val < e.val) = true := decide_eq_true hlt
  simp only [hdec, ↓reduceIte, Std.bind_ok, hle, ↓reduceDIte]
  congr 2; congr 1; apply UScalar.eq_of_val_eq
  have hlt_b : s.val + 1 < 2 ^ System.Platform.numBits := by scalar_tac
  change s.val + 1 = (s.val + 1) % 2 ^ System.Platform.numBits
  exact (Nat.mod_eq_of_lt hlt_b).symm

private lemma iterator_range_next_eq (e : Std.Usize) :
    core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := e, «end» := e } =
      ok (none, { start := e, «end» := e }) := by
  unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
         core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
  simp

private lemma genericInv_preserves_sync {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (hinv : GenericInv ctx.hw) :
    ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, c1) ∧
      absGenericHw c1.hw = absGenericHw ctx.hw ∧
      c1.state.paging.mode = ctx.state.paging.mode :=
  sync_pae_hw_pdpt_core_generic ctx hinv.pae_root_self hinv.pae_pd_not_root hinv.pae_phys_bits
    hinv.root_not_zero hinv.root_not_shared hinv.pt_not_root hinv.root_not_data
    (fun hpe => hinv.cr4_pae_matches.trans hpe)
    (fun _ k acc fr pr _ _ htc => by
      have h1 := hinv.tlb_coherent _ acc fr pr htc
      rwa [ctx.hw.hwWalk_eq_walkMode hinv] at h1)

-- ============================================================================
-- 2. Multi-Page `replace_mappings_loop` & `replace_mappings` (Arbitrary `n`)
-- ============================================================================

/-- Induction on `k = iter.end - iter.start` for `mapping.replace_mappings_loop`:
    given a step contract for each index `i ∈ [start, end)` preserving `GenericInv` and
    `state.paging.mode` and applying `setPage` at `base + i * 4096` with `f i`,
    the full loop preserves `GenericInv` and `state.paging.mode` and computes
    `ArchAbiSpec.mapRange (absGenericHw ctx.hw) (base.bv + start * 4096) (end - start) (fun j => f (start + j))`. -/
theorem replace_mappings_loop_refines {E : Type} [EntryModel E]
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (f : Nat → ArchAbiSpec.PageState (Nat → BitVec 64))
    (halign : base.val % 4096 = 0)
    (hlo : base.val + (Slice.len incoming).val * 4096 ≤ 3221225472)
    (hstep : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (i : Std.Usize)
      (pe : arch_x86_core.arch_ring0.page_entry.PageEntry),
      i.val < (Slice.len incoming).val →
      Slice.index_usize incoming i = ok pe →
      GenericInv c.hw →
      ∃ c',
        arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ pe = ok (core.result.Result.Ok (), c') ∧
        GenericInv c'.hw ∧
        c'.state.paging.mode = c.state.paging.mode ∧
        absGenericHw c'.hw =
          ArchAbiSpec.setPage (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + i.val * 4096)) (f i.val)) :
    ∀ (k : Nat) (s : Std.Usize) (ctx : arch_x86_core.core_state.Core (GenericHw E)),
      s.val + k = (Slice.len incoming).val →
      GenericInv ctx.hw →
      ∃ ctx_final,
        arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E) EntryModel.inst
          { start := s, «end» := Slice.len incoming } ctx base incoming =
          ok (ctx_final, core.result.Result.Ok ()) ∧
        GenericInv ctx_final.hw ∧
        ctx_final.state.paging.mode = ctx.state.paging.mode ∧
        absGenericHw ctx_final.hw =
          ArchAbiSpec.mapRange (absGenericHw ctx.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) k
            (fun j => f (s.val + j)) := by
  intro k
  induction k with
  | zero =>
    intro s ctx hsk hinv
    have hse : s = Slice.len incoming := by apply UScalar.eq_of_val_eq; omega
    subst hse
    refine ⟨ctx, ?_, hinv, rfl, rfl⟩
    rw [arch_x86_core.mapping.replace_mappings_loop]
    rw [iterator_range_next_eq, Std.bind_ok]
    rfl
  | succ k ih =>
    intro s ctx hsk hinv
    have hslt : s.val < (Slice.len incoming).val := by omega
    have hnext := iterator_range_next_lt s (Slice.len incoming) hslt
    have hoff := userPage_offset_k base s halign (by
      have : s.val * 4096 + 4096 ≤ (Slice.len incoming).val * 4096 := by
        have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hslt)
        simpa [Nat.succ_mul] using this
      omega)
    have hpe_ex : ∃ pe, Slice.index_usize incoming s = ok pe := by
      have hlt_len : s.val < incoming.length := by
        simpa [Slice.len] using hslt
      rcases spec_to_ok (Slice.index_usize_spec incoming s hlt_len) with ⟨pe, hpe, _⟩
      exact ⟨pe, hpe⟩
    rcases hpe_ex with ⟨pe, hpe⟩
    rcases hstep ctx s pe hslt hpe hinv with ⟨ctx1, hrep1, hinv1, hmode1, habs1⟩
    let s1 : Std.Usize := ⟨BitVec.ofNat _ (s.val + 1)⟩
    have hs1_val : s1.val = s.val + 1 := by
      have hlt : s.val + 1 < 2 ^ System.Platform.numBits := by scalar_tac
      change (s.val + 1) % 2 ^ System.Platform.numBits = s.val + 1
      exact Nat.mod_eq_of_lt hlt
    rcases ih s1 ctx1 (by omega) hinv1 with ⟨ctx_final, hloop, hinv_f, hmode_f, habs_f⟩
    refine ⟨ctx_final, ?_, hinv_f, hmode_f.trans hmode1, ?_⟩
    · rw [arch_x86_core.mapping.replace_mappings_loop]
      rw [hnext, Std.bind_ok]
      change (do
        let r ← arch_x86_core.arch_abi.mapping.UserPage.offset base s
        let p ← core.result.Result.unwrap arch_x86_core.arch_abi.mapping.MappingError.Insts.CoreFmtDebug r
        let pe1 ← Slice.index_usize incoming s
        let (r1, ctx1') ← arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst ctx p pe1
        match r1 with
        | core.result.Result.Ok _ =>
          arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E) EntryModel.inst
            { start := s1, «end» := Slice.len incoming } ctx1' base incoming
        | core.result.Result.Err error =>
          ok (ctx1', core.result.Result.Err { completed := s, error })) = _
      simp only [Bind.bind, hoff, Std.bind_ok, core.result.Result.unwrap, hpe, hrep1]
      exact hloop
    · rw [habs_f, habs1]
      have hsplit := ArchAbiSpec.mapRange_add (absGenericHw ctx.hw)
        (BitVec.ofNat 64 (base.val + s.val * 4096)) 1 k (fun j => f (s.val + j))
      rw [Nat.add_comm 1 k] at hsplit
      rw [hsplit]
      have h1 : ArchAbiSpec.mapRange (absGenericHw ctx.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) 1
          (fun j => f (s.val + j)) =
          ArchAbiSpec.setPage (absGenericHw ctx.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) (f s.val) := by
        simp [ArchAbiSpec.mapRange]
      rw [h1]
      have haddr : BitVec.ofNat 64 (base.val + s1.val * 4096) =
          BitVec.ofNat 64 (base.val + s.val * 4096) + BitVec.ofNat 64 (1 * 4096) := by
        rw [hs1_val, Nat.add_mul, Nat.one_mul, ← Nat.add_assoc, BitVec.ofNat_add]
      rw [haddr]
      congr 1; funext j; rw [hs1_val, Nat.add_assoc, Nat.add_comm 1 j]

/-- **Multi-Page `replace_mappings` Refinement (Arbitrary `Slice.len incoming`, ALL 3 Paging Modes)**:
    Proves that `mapping.replace_mappings` for ANY number of pages `n = Slice.len incoming`
    flushes the entire TLB, preserves `state.paging.mode`, and computes
    `ArchAbiSpec.mapRange (absGenericHw ctx.hw) base.bv n f`. -/
theorem replace_mappings_multi_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (f : Nat → ArchAbiSpec.PageState (Nat → BitVec 64))
    (hinv : GenericInv ctx.hw)
    (halign : base.val % 4096 = 0)
    (hlo : base.val + (Slice.len incoming).val * 4096 ≤ 3221225472)
    (hstep : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (i : Std.Usize)
      (pe : arch_x86_core.arch_ring0.page_entry.PageEntry),
      i.val < (Slice.len incoming).val →
      Slice.index_usize incoming i = ok pe →
      GenericInv c.hw →
      ∃ c',
        arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ pe = ok (core.result.Result.Ok (), c') ∧
        GenericInv c'.hw ∧
        c'.state.paging.mode = c.state.paging.mode ∧
        absGenericHw c'.hw =
          ArchAbiSpec.setPage (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + i.val * 4096)) (f i.val)) :
    ∃ ctx_final,
      arch_x86_core.mapping.replace_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx base incoming =
        ok (core.result.Result.Ok (), ctx_final) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      ctx_final.state.paging.mode = ctx.state.paging.mode ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.mapRange (absGenericHw ctx.hw) base.bv (Slice.len incoming).val f := by
  have hrange := assert_user_range_n base (Slice.len incoming) halign hlo
  rcases replace_mappings_loop_refines base incoming f halign hlo hstep
      (Slice.len incoming).val 0#usize ctx (by simp) hinv
    with ⟨ctx1, hloop, hinv1, hmode1, habs1⟩
  rcases flush_tlb_for_generic ctx1 (genericInv_preserves_sync ctx1 hinv1)
    with ⟨ctx_final, hflush, htlb_f, habs_f, hmode_f⟩
  refine ⟨ctx_final, ?_, htlb_f, hmode_f.trans hmode1, ?_⟩
  · unfold arch_x86_core.mapping.replace_mappings
    have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
    rw [hlock, Std.bind_ok]
    change (do
      arch_x86_core.arch_ring0.mapping.assert_user_range base (Slice.len incoming)
      let (ctx1', result) ← arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E)
        EntryModel.inst { start := 0#usize, «end» := Slice.len incoming } ctx base incoming
      let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx1'
      ok (result, ctx2)) = _
    simp only [Bind.bind, hrange, Std.bind_ok, hloop, hflush]
  · rw [habs_f, habs1]
    have h0 : BitVec.ofNat 64 (base.val + (0#usize).val * 4096) = base.bv := by simp
    simp [h0]

-- ============================================================================
-- 3. Multi-Page `Core.EditMappings.fill` & `edit_mappings` (Arbitrary `count`)
-- ============================================================================

/-- Induction on `k = iter.end - iter.start` for `Core.EditMappings.fill_loop`:
    fills `k` consecutive low user pages with `entry`, preserving `GenericInv` and `mode`
    and applying `ArchAbiSpec.mapRange ... (fun _ => target)`. -/
theorem fill_loop_refines {E : Type} [EntryModel E]
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (count : Std.Usize)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (target : ArchAbiSpec.PageState (Nat → BitVec 64))
    (halign : base.val % 4096 = 0)
    (hlo : base.val + count.val * 4096 ≤ 3221225472)
    (hstep : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (i : Std.Usize),
      i.val < count.val →
      GenericInv c.hw →
      ∃ c',
        arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ entry = ok (core.result.Result.Ok (), c') ∧
        GenericInv c'.hw ∧
        c'.state.paging.mode = c.state.paging.mode ∧
        absGenericHw c'.hw =
          ArchAbiSpec.setPage (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + i.val * 4096)) target) :
    ∀ (k : Nat) (s : Std.Usize) (ctx : arch_x86_core.core_state.Core (GenericHw E)),
      s.val + k = count.val →
      GenericInv ctx.hw →
      ∃ ctx_final,
        arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop
          (GenericHw.hardwareInst E) { start := s, «end» := count } ctx base entry =
          ok (core.result.Result.Ok (), ctx_final) ∧
        GenericInv ctx_final.hw ∧
        ctx_final.state.paging.mode = ctx.state.paging.mode ∧
        absGenericHw ctx_final.hw =
          ArchAbiSpec.mapRange (absGenericHw ctx.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) k
            (fun _ => target) := by
  intro k
  induction k with
  | zero =>
    intro s ctx hsk hinv
    have hse : s = count := by apply UScalar.eq_of_val_eq; omega
    subst hse
    refine ⟨ctx, ?_, hinv, rfl, rfl⟩
    rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop]
    rw [iterator_range_next_eq, Std.bind_ok]
    rfl
  | succ k ih =>
    intro s ctx hsk hinv
    have hslt : s.val < count.val := by omega
    have hnext := iterator_range_next_lt s count hslt
    have hoff := userPage_offset_k base s halign (by
      have : s.val * 4096 + 4096 ≤ count.val * 4096 := by
        have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hslt)
        simpa [Nat.succ_mul] using this
      omega)
    rcases hstep ctx s hslt hinv with ⟨ctx1, hrep1, hinv1, hmode1, habs1⟩
    let s1 : Std.Usize := ⟨BitVec.ofNat _ (s.val + 1)⟩
    have hs1_val : s1.val = s.val + 1 := by
      have hlt : s.val + 1 < 2 ^ System.Platform.numBits := by scalar_tac
      change (s.val + 1) % 2 ^ System.Platform.numBits = s.val + 1
      exact Nat.mod_eq_of_lt hlt
    rcases ih s1 ctx1 (by omega) hinv1 with ⟨ctx_final, hloop, hinv_f, hmode_f, habs_f⟩
    refine ⟨ctx_final, ?_, hinv_f, hmode_f.trans hmode1, ?_⟩
    · rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop]
      have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
        unfold arch_x86_core.high_paging.START
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      have hlt_hi : ¬ (({ bv := BitVec.ofNat 64 (base.val + s.val * 4096) } : Std.U64) >= 549755813888#u64) := by
        change ¬ (549755813888 ≤ (BitVec.ofNat 64 (base.val + s.val * 4096)).toNat)
        have hlt_s : base.val + s.val * 4096 < 3221225472 := by
          have : s.val * 4096 + 4096 ≤ count.val * 4096 := by
            have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hslt)
            simpa [Nat.succ_mul] using this
          omega
        have hmod : (BitVec.ofNat 64 (base.val + s.val * 4096)).toNat = base.val + s.val * 4096 :=
          Nat.mod_eq_of_lt (by omega)
        omega
      have hrep_low :
          arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx
            ⟨BitVec.ofNat 64 (base.val + s.val * 4096)⟩ entry =
          ok (core.result.Result.Ok (), ctx1) := by
        have h := hrep1
        unfold arch_x86_core.mapping.replace_user_page arch_x86_core.arch_abi.mapping.UserPage.address at h
        simp only [hstart, Std.bind_ok, hlt_hi, ↓reduceIte] at h
        exact h
      rw [hnext, Std.bind_ok]
      change (do
        let r ← arch_x86_core.arch_abi.mapping.UserPage.offset base s
        let r1 ← core.result.Result.map_err
          (arch_x86_core.mapping.EditMappingsCore.fill.closure.Insts.CoreOpsFunctionFnOnceTupleMappingErrorMappingFailure
            (GenericHw.hardwareInst E)) r s
        let cf ← core.result.Result.Insts.CoreOpsTry.branch r1
        match cf with
        | core.ops.control_flow.ControlFlow.Continue val =>
          let (r2, self1) ← arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx val entry
          let r3 ← core.result.Result.map_err
            (arch_x86_core.mapping.EditMappingsCore.fill.closure_1.Insts.CoreOpsFunctionFnOnceTupleMappingErrorMappingFailure
              (GenericHw.hardwareInst E)) r2 s
          let cf1 ← core.result.Result.Insts.CoreOpsTry.branch r3
          match cf1 with
          | core.ops.control_flow.ControlFlow.Continue _ =>
            arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop (GenericHw.hardwareInst E)
              { start := s1, «end» := count } self1 base entry
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
              Unit (core.convert.FromSame arch_x86_core.arch_ring0.mapping.MappingFailure) residual
            ok (r4, self1)
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r2 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
            Unit (core.convert.FromSame arch_x86_core.arch_ring0.mapping.MappingFailure) residual
          ok (r2, ctx)) = _
      simp only [Bind.bind, hoff, Std.bind_ok, core.result.Result.map_err,
        core.result.Result.Insts.CoreOpsTry.branch, hrep_low]
      exact hloop
    · rw [habs_f, habs1]
      have hsplit := ArchAbiSpec.mapRange_add (absGenericHw ctx.hw)
        (BitVec.ofNat 64 (base.val + s.val * 4096)) 1 k (fun _ => target)
      rw [Nat.add_comm 1 k] at hsplit
      rw [hsplit]
      have h1 : ArchAbiSpec.mapRange (absGenericHw ctx.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) 1
          (fun _ => target) =
          ArchAbiSpec.setPage (absGenericHw ctx.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) target := by
        simp [ArchAbiSpec.mapRange]
      rw [h1]
      have haddr : BitVec.ofNat 64 (base.val + s1.val * 4096) =
          BitVec.ofNat 64 (base.val + s.val * 4096) + BitVec.ofNat 64 (1 * 4096) := by
        rw [hs1_val, Nat.add_mul, Nat.one_mul, ← Nat.add_assoc, BitVec.ofNat_add]
      rw [haddr]

/-- **Multi-Page `Core.EditMappings.fill` Refinement (Arbitrary `count`, ALL 3 Paging Modes)**: -/
theorem fill_multi_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (count : Std.Usize)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (target : ArchAbiSpec.PageState (Nat → BitVec 64))
    (hinv : GenericInv ctx.hw)
    (halign : base.val % 4096 = 0)
    (hlo : base.val + count.val * 4096 ≤ 3221225472)
    (hstep : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (i : Std.Usize),
      i.val < count.val →
      GenericInv c.hw →
      ∃ c',
        arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ entry = ok (core.result.Result.Ok (), c') ∧
        GenericInv c'.hw ∧
        c'.state.paging.mode = c.state.paging.mode ∧
        absGenericHw c'.hw =
          ArchAbiSpec.setPage (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + i.val * 4096)) target) :
    ∃ ctx_final,
      (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
        (GenericHw.hardwareInst E)).fill ctx base count entry =
        ok (core.result.Result.Ok (), ctx_final) ∧
      GenericInv ctx_final.hw ∧
      ctx_final.state.paging.mode = ctx.state.paging.mode ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.mapRange (absGenericHw ctx.hw) base.bv count.val (fun _ => target) := by
  unfold arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
         arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill
  dsimp only
  have hrange := assert_user_range_n base count halign hlo
  rw [hrange, Std.bind_ok]
  by_cases h0 : count = 0#usize
  · subst h0; simp [ArchAbiSpec.mapRange]; exact hinv
  · have hpos : 1 ≤ count.val := by
      by_contra hc; push_neg at hc
      have h0val : (0#usize : Std.Usize).val = 0 := rfl
      have : count = 0#usize := by apply UScalar.eq_of_val_eq; omega
      exact h0 this
    have hbase_lt : base.val < 3221225472 := by
      have : 4096 ≤ count.val * 4096 := by simpa using Nat.mul_le_mul_right 4096 hpos
      omega
    have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
      unfold arch_x86_core.high_paging.START
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have haddr : arch_x86_core.arch_abi.mapping.UserPage.address base = ok base := rfl
    have hlt_hi : ¬ (base >= 549755813888#u64) := by
      change ¬ (549755813888 ≤ base.val); omega
    simp only [h0, ↓reduceIte, haddr, hstart, Std.bind_ok, hlt_hi]
    rcases fill_loop_refines base count entry target halign hlo hstep count.val 0#usize ctx (by simp) hinv
      with ⟨ctx_final, hloop, hinv_f, hmode_f, habs_f⟩
    refine ⟨ctx_final, hloop, hinv_f, hmode_f, ?_⟩
    rw [habs_f]
    have hb0 : BitVec.ofNat 64 (base.val + (0#usize).val * 4096) = base.bv := by simp
    rw [hb0]

/-- **Multi-Page `mapping.edit_mappings` Refinement for Fill Operations (`Intercept`, `Unmap`,
    Arbitrary `args.count`, ALL 3 Paging Modes)**:
    Proves that `mapping.edit_mappings` on ANY `args.count` pages for `Intercept` or `Unmap`
    flushes the TLB and computes `ArchAbiSpec.editRange`! -/
theorem edit_mappings_multi_fill_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (args : arch_x86_core.mapping.Edit)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (hinv : GenericInv ctx.hw)
    (halign : args.page.val % 4096 = 0)
    (hlo : args.page.val + args.count.val * 4096 ≤ 3221225472)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hfill_op : args.operation = .Intercept ∨ args.operation = .Unmap)
    (hstep : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (i : Std.Usize)
      (pe : arch_x86_core.arch_ring0.page_entry.PageEntry),
      (args.operation = .Intercept → pe = .Intercepted) →
      (args.operation = .Unmap → pe = .Absent) →
      i.val < args.count.val →
      GenericInv c.hw →
      ∃ c',
        arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (args.page.val + i.val * 4096)⟩ pe = ok (core.result.Result.Ok (), c') ∧
        GenericInv c'.hw ∧
        c'.state.paging.mode = c.state.paging.mode ∧
        absGenericHw c'.hw =
          ArchAbiSpec.editPage (absGenericHw c.hw) (BitVec.ofNat 64 (args.page.val + i.val * 4096))
            (Ring0Refinement.abstractEdit args.operation)) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
          (Ring0Refinement.abstractEdit args.operation) := by
  have hrange := assert_user_range_n args.page args.count halign hlo
  by_cases h0 : args.count = 0#usize
  · rcases flush_tlb_for_generic ctx (genericInv_preserves_sync ctx hinv)
      with ⟨ctx_final, hflush, htlb_f, habs_f, _⟩
    refine ⟨ctx_final, ?_, htlb_f, ?_⟩
    · unfold arch_x86_core.mapping.edit_mappings arch_x86_core.arch_ring0.mapping.edit_range
      have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
      rw [hlock, Std.bind_ok, hzf, Std.bind_ok, hrange, Std.bind_ok]
      simp only [h0, ↓reduceIte, Std.bind_ok]
      change (do
        let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx
        ok (ctx2, { args with count := 0#usize, result := core.result.Result.Ok () })) = _
      rw [hflush]; exact Std.bind_ok _ _
    · rw [habs_f, h0]; rfl
  · have hset_eq_edit : ∀ (s : ArchAbiSpec.State Unit (Nat → BitVec 64)) (va : BitVec 64)
        (op : arch_x86_core.arch_abi.mapping.Edit),
        (op = .Intercept → ArchAbiSpec.setPage s va .intercepted = ArchAbiSpec.editPage s va (Ring0Refinement.abstractEdit op)) ∧
        (op = .Unmap → ArchAbiSpec.setPage s va .absent = ArchAbiSpec.editPage s va (Ring0Refinement.abstractEdit op)) := by
      intro s va op; constructor <;> intro hop <;> subst hop <;>
        simp [ArchAbiSpec.setPage, ArchAbiSpec.editPage, ArchAbiSpec.applyEdit, Ring0Refinement.abstractEdit]
    have hmapRange_eq_editRange : ∀ (s : ArchAbiSpec.State Unit (Nat → BitVec 64)) (va : BitVec 64) (n : Nat)
        (op : arch_x86_core.arch_abi.mapping.Edit) (m : ArchAbiSpec.PageState (Nat → BitVec 64)),
        (∀ (s' : ArchAbiSpec.State Unit (Nat → BitVec 64)) (a : BitVec 64),
          ArchAbiSpec.setPage s' a m = ArchAbiSpec.editPage s' a (Ring0Refinement.abstractEdit op)) →
        ArchAbiSpec.mapRange s va n (fun _ => m) = ArchAbiSpec.editRange s va n (Ring0Refinement.abstractEdit op) := by
      intro s va n op m hme
      induction n with
      | zero => rfl
      | succ n ih => simp [ArchAbiSpec.mapRange, ArchAbiSpec.editRange, ih, hme]
    rcases hfill_op with hop | hop
    · rcases fill_multi_refines ctx args.page args.count .Intercepted .intercepted hinv halign hlo
        (fun c i hi hci => by
          rcases hstep c i .Intercepted (fun _ => rfl) (fun h => by rw [hop] at h; cases h) hi hci
            with ⟨c', hr, hi', hm', ha'⟩
          exact ⟨c', hr, hi', hm', by rw [ha', (hset_eq_edit _ _ _).1 hop]⟩)
        with ⟨ctx1, hfill, hinv1, _, habs1⟩
      rcases flush_tlb_for_generic ctx1 (genericInv_preserves_sync ctx1 hinv1)
        with ⟨ctx_final, hflush, htlb_f, habs_f, _⟩
      refine ⟨ctx_final, ?_, htlb_f, ?_⟩
      · unfold arch_x86_core.mapping.edit_mappings arch_x86_core.arch_ring0.mapping.edit_range
        have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
        rw [hlock, Std.bind_ok, hzf, Std.bind_ok, hrange, Std.bind_ok]
        simp only [h0, ↓reduceIte, hop]
        dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill
        rw [hfill, Std.bind_ok]
        change (do
          let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx1
          ok (ctx2, { args with operation := .Intercept, result := core.result.Result.Ok () })) = _
        rw [hflush]; exact Std.bind_ok _ _
      · rw [habs_f, habs1]
        exact hmapRange_eq_editRange _ _ _ _ _ (fun s' a => (hset_eq_edit s' a args.operation).1 hop)
    · rcases fill_multi_refines ctx args.page args.count .Absent .absent hinv halign hlo
        (fun c i hi hci => by
          rcases hstep c i .Absent (fun h => by rw [hop] at h; cases h) (fun _ => rfl) hi hci
            with ⟨c', hr, hi', hm', ha'⟩
          exact ⟨c', hr, hi', hm', by rw [ha', (hset_eq_edit _ _ _).2 hop]⟩)
        with ⟨ctx1, hfill, hinv1, _, habs1⟩
      rcases flush_tlb_for_generic ctx1 (genericInv_preserves_sync ctx1 hinv1)
        with ⟨ctx_final, hflush, htlb_f, habs_f, _⟩
      refine ⟨ctx_final, ?_, htlb_f, ?_⟩
      · unfold arch_x86_core.mapping.edit_mappings arch_x86_core.arch_ring0.mapping.edit_range
        have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
        rw [hlock, Std.bind_ok, hzf, Std.bind_ok, hrange, Std.bind_ok]
        simp only [h0, ↓reduceIte, hop]
        dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill
        rw [hfill, Std.bind_ok]
        change (do
          let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx1
          ok (ctx2, { args with operation := .Unmap, result := core.result.Result.Ok () })) = _
        rw [hflush]; exact Std.bind_ok _ _
      · rw [habs_f, habs1]
        exact hmapRange_eq_editRange _ _ _ _ _ (fun s' a => (hset_eq_edit s' a args.operation).2 hop)

-- ============================================================================
-- 4. Multi-Page `arch_ring0.mapping.edit_loop` Refinement (`Protect` & `Discard`)
-- ============================================================================

/-- Strong induction on `rem = count.val - completed.val` for `arch_ring0.mapping.edit_loop_loop`
    over ANY `EditMappings` backend `inst` (including `Core (GenericHw E)`):
    handles arbitrary `count` and arbitrary run lengths `1 ≤ run ≤ count - completed`,
    covering both `Protect` and `Discard`! -/
theorem edit_loop_loop_refines
    {T : Type} (inst : arch_x86_core.arch_ring0.mapping.EditMappings T)
    (inv : T → Prop)
    (abs : T → ArchAbiSpec.State Unit (Nat → BitVec 64))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (count : Std.Usize)
    (op : arch_x86_core.arch_abi.mapping.Edit)
    (zero : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (hstep : ∀ (ops : T) (completed : Std.Usize),
      completed.val < count.val →
      inv ops →
      ∃ (step : Std.Usize) (ops1 : T),
        1 ≤ step.val ∧ completed.val + step.val ≤ count.val ∧
        inv ops1 ∧
        abs ops1 = ArchAbiSpec.editRange (abs ops)
          (BitVec.ofNat 64 (base.val + completed.val * 4096)) step.val
          (Ring0Refinement.abstractEdit op) ∧
        arch_x86_core.arch_ring0.mapping.edit_loop_loop inst ops base count op zero completed =
          arch_x86_core.arch_ring0.mapping.edit_loop_loop inst ops1 base count op zero
            ⟨BitVec.ofNat _ (completed.val + step.val)⟩) :
    ∀ (rem : Nat) (completed : Std.Usize) (ops : T),
      completed.val + rem = count.val →
      inv ops →
      ∃ ops_final,
        arch_x86_core.arch_ring0.mapping.edit_loop_loop inst ops base count op zero completed =
          ok (core.result.Result.Ok (), ops_final) ∧
        inv ops_final ∧
        abs ops_final = ArchAbiSpec.editRange (abs ops)
          (BitVec.ofNat 64 (base.val + completed.val * 4096)) rem
          (Ring0Refinement.abstractEdit op) := by
  intro rem
  induction rem using Nat.strongRecOn with
  | ind rem ih =>
    intro completed ops hrem hinv
    cases rem with
    | zero =>
      have hge : ¬ (completed < count) := by
        change ¬ (completed.val < count.val); omega
      refine ⟨ops, ?_, hinv, rfl⟩
      rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
      simp [hge]
    | succ rem' =>
      have hlt : completed.val < count.val := by omega
      rcases hstep ops completed hlt hinv with ⟨step, ops1, hstep_pos, hstep_le, hinv1, habs1, heq_loop⟩
      let c1 : Std.Usize := ⟨BitVec.ofNat _ (completed.val + step.val)⟩
      have hc1_val : c1.val = completed.val + step.val := by
        have hlt_b : completed.val + step.val < 2 ^ System.Platform.numBits := by scalar_tac
        change (completed.val + step.val) % 2 ^ System.Platform.numBits = completed.val + step.val
        exact Nat.mod_eq_of_lt hlt_b
      have hrem1_lt : (rem' + 1) - step.val < rem' + 1 := by omega
      rcases ih ((rem' + 1) - step.val) hrem1_lt c1 ops1 (by omega) hinv1
        with ⟨ops_final, hloop_f, hinv_f, habs_f⟩
      refine ⟨ops_final, heq_loop.trans hloop_f, hinv_f, ?_⟩
      rw [habs_f, habs1]
      have hsplit := ArchAbiSpec.editRange_add (abs ops)
        (BitVec.ofNat 64 (base.val + completed.val * 4096)) step.val ((rem' + 1) - step.val)
        (Ring0Refinement.abstractEdit op)
      have hsum : step.val + ((rem' + 1) - step.val) = rem' + 1 := by omega
      rw [hsum] at hsplit
      rw [hsplit]
      have haddr : BitVec.ofNat 64 (base.val + c1.val * 4096) =
          BitVec.ofNat 64 (base.val + completed.val * 4096) + BitVec.ofNat 64 (step.val * 4096) := by
        rw [hc1_val, Nat.add_mul, ← Nat.add_assoc, BitVec.ofNat_add]
      rw [haddr]

/-- **Multi-Page `mapping.edit_mappings` Refinement for Loop Operations (`Protect` & `Discard`,
    Arbitrary `args.count`, ALL 3 Paging Modes)**:
    Composes `edit_loop_loop_refines` with `live_paging.flush_tlb_for`! -/
theorem edit_mappings_multi_loop_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (args : arch_x86_core.mapping.Edit)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (hinv : GenericInv ctx.hw)
    (halign : args.page.val % 4096 = 0)
    (hlo : args.page.val + args.count.val * 4096 ≤ 3221225472)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hloop_op : (∃ p e, args.operation = .Protect p e) ∨ args.operation = .Discard)
    (hstep : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (completed : Std.Usize),
      completed.val < args.count.val →
      GenericInv c.hw →
      ∃ (step : Std.Usize) (c1 : arch_x86_core.core_state.Core (GenericHw E)),
        1 ≤ step.val ∧ completed.val + step.val ≤ args.count.val ∧
        GenericInv c1.hw ∧
        absGenericHw c1.hw = ArchAbiSpec.editRange (absGenericHw c.hw)
          (BitVec.ofNat 64 (args.page.val + completed.val * 4096)) step.val
          (Ring0Refinement.abstractEdit args.operation) ∧
        arch_x86_core.arch_ring0.mapping.edit_loop_loop
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
          c args.page args.count args.operation zf completed =
        arch_x86_core.arch_ring0.mapping.edit_loop_loop
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
          c1 args.page args.count args.operation zf
          ⟨BitVec.ofNat _ (completed.val + step.val)⟩) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
          (Ring0Refinement.abstractEdit args.operation) := by
  have hrange := assert_user_range_n args.page args.count halign hlo
  by_cases h0 : args.count = 0#usize
  · rcases flush_tlb_for_generic ctx (genericInv_preserves_sync ctx hinv)
      with ⟨ctx_final, hflush, htlb_f, habs_f, _⟩
    refine ⟨ctx_final, ?_, htlb_f, ?_⟩
    · unfold arch_x86_core.mapping.edit_mappings arch_x86_core.arch_ring0.mapping.edit_range
      have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
      rw [hlock, Std.bind_ok, hzf, Std.bind_ok, hrange, Std.bind_ok]
      simp only [h0, ↓reduceIte, Std.bind_ok]
      change (do
        let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx
        ok (ctx2, { args with count := 0#usize, result := core.result.Result.Ok () })) = _
      rw [hflush]; exact Std.bind_ok _ _
    · rw [habs_f, h0]; rfl
  · rcases edit_loop_loop_refines
        (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
        (fun c => GenericInv c.hw) (fun c => absGenericHw c.hw)
        args.page args.count args.operation zf hstep args.count.val 0#usize ctx (by simp) hinv
      with ⟨ctx1, hloop, hinv1, habs1⟩
    rcases flush_tlb_for_generic ctx1 (genericInv_preserves_sync ctx1 hinv1)
      with ⟨ctx_final, hflush, htlb_f, habs_f, _⟩
    refine ⟨ctx_final, ?_, htlb_f, ?_⟩
    · unfold arch_x86_core.mapping.edit_mappings arch_x86_core.arch_ring0.mapping.edit_range
             arch_x86_core.arch_ring0.mapping.edit_loop
      have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
      rw [hlock, Std.bind_ok, hzf, Std.bind_ok, hrange, Std.bind_ok]
      rcases hloop_op with ⟨p, e, hop⟩ | hop
      · simp only [h0, ↓reduceIte, hop]
        rw [hop] at hloop
        rw [hloop, Std.bind_ok]
        change (do
          let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx1
          ok (ctx2, { args with operation := .Protect p e, result := core.result.Result.Ok () })) = _
        rw [hflush]; exact Std.bind_ok _ _
      · simp only [h0, ↓reduceIte, hop]
        rw [hop] at hloop
        rw [hloop, Std.bind_ok]
        change (do
          let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx1
          ok (ctx2, { args with operation := .Discard, result := core.result.Result.Ok () })) = _
        rw [hflush]; exact Std.bind_ok _ _
    · rw [habs_f, habs1]
      have hb0 : BitVec.ofNat 64 (args.page.val + (0#usize).val * 4096) = args.page.bv := by simp
      rw [hb0]

-- ============================================================================
-- 6. Concrete Callback-Free Multi-Page Theorems (Initial-State Preconditions Only)
-- ============================================================================

/-- Loop invariant for multi-page low user-mapping updates before the final TLB flush:
    preserves `GenericInv c.hw.maskUserTlb`, `state`, all hardware registers/tables
    outside user leaf slots `[baseIdx, baseIdx + k)`, and tracks `refs` within `±k`. -/
private structure LeafUpdated {E : Type} [EntryModel E]
    (ctx0 : arch_x86_core.core_state.Core (GenericHw E))
    (baseIdx : Nat) (k : Nat)
    (c : arch_x86_core.core_state.Core (GenericHw E)) : Prop where
  inv_hi       : GenericInv c.hw.maskUserTlb
  state_eq     : c.state = ctx0.state
  rootFrame    : c.hw.rootFrame = ctx0.hw.rootFrame
  zeroFrame    : c.hw.zeroFrame = ctx0.hw.zeroFrame
  isShared     : c.hw.isShared = ctx0.hw.isShared
  sharedRes    : c.hw.sharedResources = ctx0.hw.sharedResources
  machine      : c.hw.machine = ctx0.hw.machine
  cr0          : c.hw.cr0 = ctx0.hw.cr0
  cr4          : c.hw.cr4 = ctx0.hw.cr4
  tlb          : c.hw.tlb = ctx0.hw.tlb
  kernelFrames : c.hw.kernelFrames = ctx0.hw.kernelFrames
  ram_other    : ∀ f i,
    (∀ j < k, ¬ (f = leafPtFrame ctx0.hw (baseIdx + j) ∧ i = leafPtIdx E (baseIdx + j))) →
    c.hw.ram f i = ctx0.hw.ram f i
  refs_lo      : ∀ f, ctx0.hw.refs f - k ≤ c.hw.refs f
  refs_hi      : ∀ f, c.hw.refs f ≤ ctx0.hw.refs f + k

private lemma LeafUpdated.refl {E : Type} [EntryModel E]
    (ctx0 : arch_x86_core.core_state.Core (GenericHw E)) (baseIdx : Nat)
    (hinv : GenericInv ctx0.hw) : LeafUpdated ctx0 baseIdx 0 ctx0 :=
  { inv_hi := hinv.toMaskUserTlb
    state_eq := rfl, rootFrame := rfl, zeroFrame := rfl, isShared := rfl,
    sharedRes := rfl, machine := rfl, cr0 := rfl, cr4 := rfl, tlb := rfl,
    kernelFrames := rfl,
    ram_other := fun _ _ _ => rfl
    refs_lo := fun _ => by omega
    refs_hi := fun _ => by omega }

private lemma LeafUpdated.ram_root_eq {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)} {baseIdx k : Nat}
    (hinv0 : GenericInv ctx0.hw) (hlu : LeafUpdated ctx0 baseIdx k c)
    (hbound : baseIdx + k ≤ 786432)
    (hpde_p : ∀ j < k, EntryModel.isPresent (userPde ctx0.hw (baseIdx + j)) = true)
    (i : Nat) :
    c.hw.ram ctx0.hw.rootFrame i = ctx0.hw.ram ctx0.hw.rootFrame i :=
  hlu.ram_other _ _ (fun j hj h =>
    hinv0.pt_not_root (baseIdx + j) (by omega) (hpde_p j hj) h.1.symm)

private lemma LeafUpdated.userPde_eq {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)} {baseIdx k : Nat}
    (hinv0 : GenericInv ctx0.hw) (hlu : LeafUpdated ctx0 baseIdx k c)
    (hbound : baseIdx + k ≤ 786432)
    (hpde_p : ∀ j < k, EntryModel.isPresent (userPde ctx0.hw (baseIdx + j)) = true)
    (idx : Nat) (hidx : idx < 786432) :
    userPde c.hw idx = userPde ctx0.hw idx := by
  unfold userPde; rw [hlu.rootFrame]
  cases hp : EntryModel.isPae (E := E)
  · simp only [Bool.false_eq_true, ↓reduceIte]
    exact hlu.ram_root_eq hinv0 hbound hpde_p (idx / 1024)
  · simp only [↓reduceIte, hlu.ram_root_eq hinv0 hbound hpde_p (idx / 262144)]
    split_ifs
    · exact hlu.ram_other _ _ (fun j hj h =>
        hinv0.pt_not_pd (baseIdx + j) (idx / 262144) (by omega) (hpde_p j hj) hp (by omega) h.1.symm)
    · rfl

private lemma LeafUpdated.leafPtFrame_eq {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)} {baseIdx k : Nat}
    (hinv0 : GenericInv ctx0.hw) (hlu : LeafUpdated ctx0 baseIdx k c)
    (hbound : baseIdx + k ≤ 786432)
    (hpde_p : ∀ j < k, EntryModel.isPresent (userPde ctx0.hw (baseIdx + j)) = true)
    (idx : Nat) (hidx : idx < 786432) :
    leafPtFrame c.hw idx = leafPtFrame ctx0.hw idx := by
  unfold leafPtFrame; rw [hlu.userPde_eq hinv0 hbound hpde_p idx hidx]

private lemma LeafUpdated.leaf_untouched {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)} {baseIdx k : Nat}
    (hinv0 : GenericInv ctx0.hw) (hlu : LeafUpdated ctx0 baseIdx k c)
    (hbound : baseIdx + k < 786432)
    (hpde_p : ∀ j ≤ k, EntryModel.isPresent (userPde ctx0.hw (baseIdx + j)) = true) :
    c.hw.ram (leafPtFrame ctx0.hw (baseIdx + k)) (leafPtIdx E (baseIdx + k)) =
      ctx0.hw.ram (leafPtFrame ctx0.hw (baseIdx + k)) (leafPtIdx E (baseIdx + k)) :=
  hlu.ram_other _ _ (fun j hj =>
    hinv0.pt_unique (baseIdx + j) (baseIdx + k) (by omega) (by omega) (by omega)
      (hpde_p j (by omega)) (hpde_p k (by omega)))

/-- Updating a single user leaf PTE slot `(leafPtFrame hw idx, leafPtIdx E idx)` to `newE`
    preserves `GenericInv hw'.maskUserTlb`, because the recursive TLB window only walks
    `rootFrame` and PAE PDs (`k < 4`), never user leaf PT frames! -/
private lemma leaf_write_preserves_inv_hi {E : Type} [EntryModel E]
    (hw hw' : GenericHw E) (idx : Nat) (newE : E)
    (hinv : GenericInv hw.maskUserTlb)
    (hidx : idx < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw idx) = true)
    (hram : hw'.ram = fun f i =>
      if f = leafPtFrame hw idx ∧ i = leafPtIdx E idx then EntryModel.toRaw newE else hw.ram f i)
    (hroot : hw'.rootFrame = hw.rootFrame)
    (hzero : hw'.zeroFrame = hw.zeroFrame)
    (his : hw'.isShared = hw.isShared)
    (hmach : hw'.machine = hw.machine)
    (hcr0 : hw'.cr0 = hw.cr0)
    (hcr4 : hw'.cr4 = hw.cr4)
    (htlb : hw'.tlb = hw.tlb)
    (hkf : hw'.kernelFrames = hw.kernelFrames)
    (hrefs : ∀ f, hw'.refs f < 2 ^ 32)
    (hnew_not_pt : ∀ j < 786432, EntryModel.isPresent (userPde hw j) = true →
      EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame hw j)
    (hnew_not_root : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ hw.rootFrame)
    (hnew_not_kern : hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw newE)) = false)
    (hnew_not_pml4 : EntryModel.isPae (E := E) = true →
      X86.PageWalk.frame64 (hw.ram hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE)) :
    GenericInv hw'.maskUserTlb := by
  let ptF := leafPtFrame hw idx
  let ptI := leafPtIdx E idx
  have hpt_nr : ptF ≠ hw.rootFrame := hinv.pt_not_root idx hidx hpde_p
  have hram_other : ∀ f, f ≠ ptF → hw'.ram f = hw.ram f := by
    intro f hf; funext i; rw [hram]; simp [ptF, hf]
  have hroot_ram : hw'.ram hw.rootFrame = hw.ram hw.rootFrame := hram_other _ hpt_nr.symm
  have hupde : ∀ j < 786432, userPde hw' j = userPde hw j := by
    intro j hj; unfold userPde; rw [hroot]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact congrFun hroot_ram (j / 1024)
    · simp only [↓reduceIte, congrFun hroot_ram (j / 262144)]
      split_ifs
      · have hne : frame64 (hw.ram hw.rootFrame (j / 262144)) ≠ ptF :=
          Ne.symm (hinv.pt_not_pd idx (j / 262144) hidx hpde_p hp (by omega))
        exact congrFun (hram_other _ hne) ((j / 512) % 512)
      · rfl
  have hlpf : ∀ j < 786432, leafPtFrame hw' j = leafPtFrame hw j := by
    intro j hj; unfold leafPtFrame; rw [hupde j hj]
  -- Core walk invariance on the recursive window `[0xC000_0000, upper)`
  have hwalk_win : ∀ (va : BitVec 32) (acc : Access),
      3221225472 ≤ va.toNat →
      va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) →
      walkMode E hw'.physMem hw'.rootFrame va acc = walkMode E hw.physMem hw.rootFrame va acc := by
    intro va acc hlo_va hhi_va
    unfold walkMode; rw [hroot]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte] at hhi_va ⊢
      unfold walkLegacy translateLegacy GenericHw.physMem
      have hidx0 : (va >>> 22).toNat = 768 := by
        have hbv : ∀ x : BitVec 32, 3221225472#32 ≤ x → x < 3225419776#32 → x >>> 22 = 768#32 := by
          clear * -; bv_decide
        exact congrArg BitVec.toNat (hbv va hlo_va (BitVec.lt_def.mpr (by simpa [hp] using hhi_va)))
      have hleg : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
          (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
          frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame :=
        hinv.legacy_root_self hp
      dsimp only
      rw [hidx0, congrFun hroot_ram 768, hleg.1]
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hleg.2.2, congrFun hroot_ram _]
    · simp only [↓reduceIte] at hhi_va ⊢
      unfold walkNormalRootMem GenericHw.physMem
      have hidx0 : (va >>> 30).toNat = 3 := by
        have hbv : ∀ x : BitVec 32, 3221225472#32 ≤ x → x >>> 30 = 3#32 := by
          clear * -; bv_decide
        exact congrArg BitVec.toNat (hbv va hlo_va)
      have hidx1_lt : (va >>> 21 &&& 511#32).toNat < 4 := by
        have hbv : ∀ x : BitVec 32, 3221225472#32 ≤ x → x < 3227533312#32 → (x >>> 21 &&& 511#32) < 4#32 := by
          clear * -; bv_decide
        exact hbv va hlo_va (BitVec.lt_def.mpr (by simpa [hp] using hhi_va))
      have hpae_s : present64 (hw.ram hw.rootFrame 3) = true ∧
          (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
          frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame :=
        hinv.pae_root_self hp
      dsimp only
      rw [hidx0, congrFun hroot_ram 3]
      by_cases h1 : (!checkPerm64 (hw.ram hw.rootFrame 3) acc) = true
      · simp only [h1, ↓reduceIte]
      · simp only [h1, ↓reduceIte, hpae_s.2.2, congrFun hroot_ram _]
        by_cases h2 : (!checkPerm64 (hw.ram hw.rootFrame (va >>> 21 &&& 511#32).toNat) acc) = true
        · simp only [h2, ↓reduceIte]
        · simp only [h2, ↓reduceIte]
          have hne_pd : frame64 (hw.ram hw.rootFrame (va >>> 21 &&& 511#32).toNat) ≠ ptF :=
            Ne.symm (hinv.pt_not_pd idx _ hidx hpde_p hp hidx1_lt)
          rw [congrFun (hram_other _ hne_pd) _]
  constructor
  · -- walk_leaf_slot
    intro j acc hj hpj hwj hpdpt_j hacc
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    have hwj0 : (userPde hw j &&& 0x2#64) ≠ 0#64 := by rw [← hupde j hj]; exact hwj
    have hpdpt0 : EntryModel.isPae (E := E) = true →
        present64 (hw.ram hw.rootFrame (j / 262144)) = true ∧
        (hw.ram hw.rootFrame (j / 262144) &&& 0x2#64) ≠ 0#64 := fun hp => by
      have h : present64 (hw'.ram hw'.rootFrame (j / 262144)) = true ∧
          (hw'.ram hw'.rootFrame (j / 262144) &&& 0x2#64) ≠ 0#64 := hpdpt_j hp
      rwa [hroot, congrFun hroot_ram _] at h
    have hlo_v : 3221225472 ≤ (BitVec.ofNat 32 (3221225472 + j * EntryModel.entryBytes E)).toNat := by
      rw [BitVec.toNat_ofNat]
      have heb : EntryModel.entryBytes E ≤ 8 := by unfold EntryModel.entryBytes; split_ifs <;> omega
      have hlt : 3221225472 + j * EntryModel.entryBytes E < 2 ^ 32 := by
        have := Nat.mul_le_mul (by omega : j ≤ 786432) heb; omega
      rw [Nat.mod_eq_of_lt hlt]; omega
    have hhi_v : (BitVec.ofNat 32 (3221225472 + j * EntryModel.entryBytes E)).toNat <
        (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
      rw [BitVec.toNat_ofNat]
      cases hp : EntryModel.isPae (E := E)
      · have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
        rw [heb, Nat.mod_eq_of_lt (by omega)]; simp; omega
      · have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
        rw [heb, Nat.mod_eq_of_lt (by omega)]; simp; omega
    change walkMode E hw'.physMem hw'.rootFrame _ acc = some (leafPtFrame hw' j, _)
    rw [hwalk_win _ acc hlo_v hhi_v, hlpf j hj]
    exact hinv.walk_leaf_slot j acc hj hpj0 hwj0 hpdpt0 hacc
  · -- ram_hi_zero
    intro hp f i; change (hw'.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64
    rw [hram]; dsimp only; split_ifs
    · exact EntryModel.toRaw_hi newE hp
    · exact hinv.ram_hi_zero hp f i
  · -- pt_not_root
    intro j hj hpj; change leafPtFrame hw' j ≠ hw'.rootFrame
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hlpf j hj, hroot]; exact hinv.pt_not_root j hj hpj0
  · -- pt_not_pd
    intro j k hj hpj hp hk; change leafPtFrame hw' j ≠ frame64 (hw'.ram hw'.rootFrame k)
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hlpf j hj, hroot, congrFun hroot_ram k]; exact hinv.pt_not_pd j k hj hpj0 hp hk
  · -- pt_not_zero
    intro j hj hpj; change leafPtFrame hw' j ≠ hw'.zeroFrame
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hlpf j hj, hzero]; exact hinv.pt_not_zero j hj hpj0
  · -- pt_not_shared
    intro j hj hpj; change hw'.isShared (leafPtFrame hw' j) = false
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hlpf j hj, his]; exact hinv.pt_not_shared j hj hpj0
  · -- pt_not_data
    intro j1 j2 hj1 hj2 hp1 hp2
    change EntryModel.frameOf E (hw'.ram (leafPtFrame hw' j2) (leafPtIdx E j2)) ≠ leafPtFrame hw' j1
    have hp10 : EntryModel.isPresent (userPde hw j1) = true := by rw [← hupde j1 hj1]; exact hp1
    have hp20 : EntryModel.isPresent (userPde hw j2) = true := by rw [← hupde j2 hj2]; exact hp2
    rw [hlpf j1 hj1, hlpf j2 hj2, hram]; dsimp only
    split_ifs
    · exact hnew_not_pt j1 hj1 hp10
    · exact hinv.pt_not_data j1 j2 hj1 hj2 hp10 hp20
  · -- pt_unique
    intro j1 j2 hj1 hj2 hne hp1 hp2
    change ¬ (leafPtFrame hw' j2 = leafPtFrame hw' j1 ∧ leafPtIdx E j2 = leafPtIdx E j1)
    have hp10 : EntryModel.isPresent (userPde hw j1) = true := by rw [← hupde j1 hj1]; exact hp1
    have hp20 : EntryModel.isPresent (userPde hw j2) = true := by rw [← hupde j2 hj2]; exact hp2
    rw [hlpf j1 hj1, hlpf j2 hj2]; exact hinv.pt_unique j1 j2 hj1 hj2 hne hp10 hp20
  · -- refs_lt_max
    exact hrefs
  · -- root_not_zero
    change hw'.rootFrame ≠ hw'.zeroFrame; rw [hroot, hzero]; exact hinv.root_not_zero
  · -- root_ne_null
    change hw'.rootFrame ≠ 0#64; rw [hroot]; exact hinv.root_ne_null
  · -- pt_ne_null
    intro j hj hpj; change leafPtFrame hw' j ≠ 0#64
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hlpf j hj]; exact hinv.pt_ne_null j hj hpj0
  · -- root_not_shared
    change hw'.isShared hw'.rootFrame = false; rw [his, hroot]; exact hinv.root_not_shared
  · -- root_not_data
    intro j hj hpj; change EntryModel.frameOf E (hw'.ram (leafPtFrame hw' j) (leafPtIdx E j)) ≠ hw'.rootFrame
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hlpf j hj, hroot, hram]; dsimp only
    split_ifs
    · exact hnew_not_root
    · exact hinv.root_not_data j hj hpj0
  · -- legacy_root_self
    intro hp; change present32 (BitVec.setWidth 32 (hw'.ram hw'.rootFrame 768)) = true ∧
      (hw'.ram hw'.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
      BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw'.ram hw'.rootFrame 768))) = hw'.rootFrame
    rw [hroot, congrFun hroot_ram 768]; exact hinv.legacy_root_self hp
  · -- pae_root_self
    intro hp; change present64 (hw'.ram hw'.rootFrame 3) = true ∧
      (hw'.ram hw'.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (hw'.ram hw'.rootFrame 3) = hw'.rootFrame
    rw [hroot, congrFun hroot_ram 3]; exact hinv.pae_root_self hp
  · -- pae_pd_not_root
    intro hp k hk; change frame64 (hw'.ram hw'.rootFrame k) ≠ hw'.rootFrame
    rw [hroot, congrFun hroot_ram k]; exact hinv.pae_pd_not_root hp k hk
  · -- pae_phys_bits
    intro hp; change 32 ≤ hw'.machine.caps.physical_bits.val ∧ hw'.machine.caps.physical_bits.val ≤ 52 ∧
      ∀ k < 4, (hw'.ram hw'.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< hw'.machine.caps.physical_bits.val)
    rw [hmach, hroot]; obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
    exact ⟨h1, h2, fun k hk => by rw [congrFun hroot_ram k]; exact h3 k hk⟩
  · -- cr4_pae_matches
    change hw'.paeEnabled = EntryModel.isPae E
    unfold GenericHw.paeEnabled; rw [hcr4]; exact hinv.cr4_pae_matches
  · -- cr0_pg_on
    change (hw'.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32; rw [hcr0]; exact hinv.cr0_pg_on
  · -- tlb_coherent (on `hw'.maskUserTlb`!)
    intro va acc frame perms htlb'
    dsimp only [GenericHw.maskUserTlb] at htlb'
    by_cases hwin : 3221225472 ≤ (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ∧
        (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat <
          (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)
    · simp only [hwin, and_self, ↓reduceIte, htlb] at htlb'
      have htlb0 : hw.maskUserTlb.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = some (frame, perms) := by
        dsimp only [GenericHw.maskUserTlb]; simp only [hwin, and_self, ↓reduceIte, htlb']
      have hcoh0 := hinv.tlb_coherent va acc frame perms htlb0
      rw [hcoh0, hw.maskUserTlb.hwWalk_eq_walkMode hinv]
      have hpae' : hw'.paeEnabled = EntryModel.isPae E := by
        unfold GenericHw.paeEnabled; rw [hcr4]; exact hinv.cr4_pae_matches
      have hwalk' : hw'.maskUserTlb.hwWalk va acc = walkMode E hw'.physMem hw'.rootFrame va acc := by
        unfold GenericHw.hwWalk walkMode; change (if hw'.paeEnabled = true then _ else _) = _; rw [hpae']; rfl
      rw [hwalk']
      -- Show `3221225472 ≤ va.toNat < upper` from `hwin` (since upper is 4096-aligned!)
      have hlo_va : 3221225472 ≤ va.toNat := by
        have hbv : ∀ x : BitVec 32, (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) ≤ BitVec.setWidth 64 x := by
          clear * -; bv_decide
        have h2 := hbv va
        change (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ≤ (BitVec.setWidth 64 va).toNat at h2
        rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := va.isLt; omega)] at h2; omega
      have hhi_va : va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        cases hp : EntryModel.isPae (E := E)
        · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hwin ⊢
          have hbv : ∀ x : BitVec 32, (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) < 3225419776#64 →
              x < 3225419776#32 := by clear * -; bv_decide
          exact hbv va hwin.2
        · simp only [hp, ↓reduceIte] at hwin ⊢
          have hbv : ∀ x : BitVec 32, (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) < 3227533312#64 →
              x < 3227533312#32 := by clear * -; bv_decide
          exact hbv va hwin.2
      exact (hwalk_win va acc hlo_va hhi_va).symm
    · simp only [hwin, ↓reduceIte] at htlb'; exact absurd htlb' (by simp)
  · -- kernel_not_root
    change hw'.kernelFrames hw'.rootFrame = false; rw [hkf, hroot]; exact hinv.kernel_not_root
  · -- kernel_not_pt
    intro j hj hpj; change hw'.kernelFrames (leafPtFrame hw' j) = false
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hkf, hlpf j hj]; exact hinv.kernel_not_pt j hj hpj0
  · -- kernel_not_data
    intro j hj hpj; change hw'.kernelFrames (EntryModel.frameOf E (hw'.ram (leafPtFrame hw' j) (leafPtIdx E j))) = false
    have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
    rw [hkf, hlpf j hj, hram]; dsimp only
    split_ifs
    · exact hnew_not_kern
    · exact hinv.kernel_not_data j hj hpj0
  · -- pae_pml4_mapped
    intro hp; change present64 (hw'.ram hw'.rootFrame 5) = true ∧ (hw'.ram hw'.rootFrame 5 &&& 0x2#64) ≠ 0#64
    rw [hroot, congrFun hroot_ram 5]; exact hinv.pae_pml4_mapped hp
  · -- pae_pml4_disjoint
    intro hp
    have hdisj := hinv.pae_pml4_disjoint hp
    change let pml4 := frame64 (hw'.ram hw'.rootFrame 5)
      pml4 ≠ hw'.rootFrame ∧ pml4 ≠ hw'.zeroFrame ∧ hw'.isShared pml4 = false ∧
      hw'.kernelFrames pml4 = false ∧
      (∀ k < 3, present64 (hw'.ram hw'.rootFrame k) = true → pml4 ≠ frame64 (hw'.ram hw'.rootFrame k)) ∧
      (∀ j < 786432, EntryModel.isPresent (userPde hw' j) = true →
        pml4 ≠ leafPtFrame hw' j ∧
        pml4 ≠ EntryModel.frameOf E (hw'.ram (leafPtFrame hw' j) (leafPtIdx E j)))
    dsimp only
    rw [hroot, congrFun hroot_ram 5, hzero, his, hkf]
    refine ⟨hdisj.1, hdisj.2.1, hdisj.2.2.1, hdisj.2.2.2.1, fun k hk hpk => ?_, fun j hj hpj => ?_⟩
    · rw [congrFun hroot_ram k] at hpk ⊢; exact hdisj.2.2.2.2.1 k hk hpk
    · have hpj0 : EntryModel.isPresent (userPde hw j) = true := by rw [← hupde j hj]; exact hpj
      rw [hlpf j hj, hram]; dsimp only
      refine ⟨(hdisj.2.2.2.2.2 j hj hpj0).1, ?_⟩
      split_ifs
      · exact hnew_not_pml4 hp
      · exact (hdisj.2.2.2.2.2 j hj hpj0).2

/-- `mapping.zero_frame` reads recursive slot 0 (`0xC000_0000`), which is untouched by
    `LeafUpdated` whenever `4096 ≤ base.val` (i.e. `baseIdx ≥ 1`). -/
private lemma zero_frame_leaf_eq {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)} {baseIdx k : Nat}
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (hinv0 : GenericInv ctx0.hw)
    (hbase_pos : 1 ≤ baseIdx)
    (hbound : baseIdx + k ≤ 786432)
    (hpde_k : ∀ j < k, EntryModel.isPresent (userPde ctx0.hw (baseIdx + j)) = true)
    (hlu : LeafUpdated ctx0 baseIdx k c)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx0.hw = ok zf) :
    arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) c.hw = ok zf := by
  have hload0 : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) c.hw 0#usize =
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx0.hw 0#usize := by
    rcases EntryModel.slot_address_eq (E := E) 0#usize (by change 0 < 788484; omega) with ⟨addr0, hslot0, haddr0_val⟩
    have haddr0_bv : BitVec.setWidth 32 addr0.bv = 3221225472#32 := by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth]
      have h0 : addr0.val = 3221225472 := by rw [haddr0_val]; simp
      exact congrArg (· % 2 ^ 32) h0
    have hlo0 : 3221225472 ≤ (BitVec.setWidth 32 addr0.bv).toNat := by rw [haddr0_bv]; decide
    have hhi0 : (BitVec.setWidth 32 addr0.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
      rw [haddr0_bv]; cases EntryModel.isPae (E := E) <;> decide
    have hpae_c : c.hw.paeEnabled = EntryModel.isPae E := hlu.inv_hi.cr4_pae_matches
    have hpae_0 : ctx0.hw.paeEnabled = EntryModel.isPae E := hinv0.cr4_pae_matches
    have hroot_r := hlu.ram_root_eq hinv0 hbound hpde_k
    unfold arch_x86_core.live_paging.load_entry; simp only [GenericHw.hardwareInst]
    rw [hslot0, Std.bind_ok]; unfold arch_x86_core.live_paging.read_entry_at
    rw [EntryModel.is_pae_eq]
    cases hp : EntryModel.isPae (E := E)
    · have hld_c : (GenericHw.x86Inst E).load core.marker.CopyU32 c.hw addr0 = c.hw.readU32 addr0 := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_c, hp]
      have hld_0 : (GenericHw.x86Inst E).load core.marker.CopyU32 ctx0.hw addr0 = ctx0.hw.readU32 addr0 := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_0, hp]
      simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, hld_c, hld_0, GenericHw.readU32]
      rw [c.hw.mmuTranslate_eq_walkMode_hi hlu.inv_hi _ _ hlo0 hhi0,
          ctx0.hw.mmuTranslate_eq_walkMode hinv0, haddr0_bv]
      unfold walkMode; simp only [hp, Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem
      have h768 : (3221225472#32 >>> 22).toNat = 768 := by decide
      have h0_idx : (3221225472#32 >>> 12 &&& 1023#32).toNat = 0 := by decide
      obtain ⟨hrp, _, hrf⟩ := hinv0.legacy_root_self hp
      dsimp only
      rw [h768, h0_idx, hlu.rootFrame, hroot_r 768, hrp]
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      have hrf64 : frame32 (BitVec.setWidth 32 (ctx0.hw.ram ctx0.hw.rootFrame 768)) =
          ctx0.hw.rootFrame := hrf
      rw [hrf64, hroot_r 0]
      by_cases hp0 : present32 (BitVec.setWidth 32 (ctx0.hw.ram ctx0.hw.rootFrame 0)) = true
      · simp [hp0, Perms.allows, Perms.and, ring0Read]
        have hpde0 : EntryModel.isPresent (userPde ctx0.hw 0) = true := by
          unfold userPde EntryModel.isPresent; simp only [hp, Bool.false_eq_true, ↓reduceIte]
          unfold present32 at hp0; simp only [Nat.zero_div]
          have hhi_r := hinv0.ram_hi_zero hp ctx0.hw.rootFrame 0
          have hbv : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
              ((BitVec.setWidth 32 x &&& 1#32) != 0#32) = ((x &&& 1#64) != 0#64) := by clear * -; bv_decide
          rw [← hbv _ hhi_r]; exact hp0
        have hfr0 : frame32 (BitVec.setWidth 32 (ctx0.hw.ram ctx0.hw.rootFrame 0)) =
            leafPtFrame ctx0.hw 0 := by
          unfold leafPtFrame userPde EntryModel.frameOf EntryModel.addrMask
          simp only [hp, Bool.false_eq_true, ↓reduceIte, Nat.zero_div]
          unfold frame32; clear * -; bv_decide
        have hram0 : c.hw.ram (leafPtFrame ctx0.hw 0) 0 = ctx0.hw.ram (leafPtFrame ctx0.hw 0) 0 :=
          hlu.ram_other _ _ (fun j hj => by
            have hlt0 : leafPtIdx E 0 = 0 := by unfold leafPtIdx; simp
            rw [← hlt0]
            exact hinv0.pt_unique (baseIdx + j) 0 (by omega) (by omega) (by omega) (hpde_k j hj) hpde0)
        rw [hfr0, hram0]
      · simp only [hp0, Bool.not_false, ↓reduceIte, Option.bind]
    · have hld_c : (GenericHw.x86Inst E).load core.marker.CopyU64 c.hw addr0 = c.hw.readU64 addr0 := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_c, hp]
      have hld_0 : (GenericHw.x86Inst E).load core.marker.CopyU64 ctx0.hw addr0 = ctx0.hw.readU64 addr0 := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_0, hp]
      simp only [↓reduceIte, Std.bind_ok, hld_c, hld_0, GenericHw.readU64]
      rw [c.hw.mmuTranslate_eq_walkMode_hi hlu.inv_hi _ _ hlo0 hhi0,
          ctx0.hw.mmuTranslate_eq_walkMode hinv0, haddr0_bv]
      unfold walkMode; simp only [hp, ↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem
      have h3_idx : (3221225472#32 >>> 30).toNat = 3 := by decide
      have h0_1 : (3221225472#32 >>> 21 &&& 511#32).toNat = 0 := by decide
      have h0_2 : (3221225472#32 >>> 12 &&& 511#32).toNat = 0 := by decide
      have hoff0 : (BitVec.setWidth 12 3221225472#32).toNat / 8 = 0 := by decide
      obtain ⟨hp3, _, hf3⟩ := hinv0.pae_root_self hp
      have hperm3 : checkPerm64 (ctx0.hw.ram ctx0.hw.rootFrame 3) ring0Read = true := by
        unfold checkPerm64; unfold present64 at hp3; simp [ring0Read, hp3]
      dsimp only
      rw [h3_idx, h0_1, h0_2, hlu.rootFrame, hroot_r 3, hperm3]
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hroot_r 0]
      by_cases hc1 : checkPerm64 (ctx0.hw.ram ctx0.hw.rootFrame 0) ring0Read = true
      · simp only [hc1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hpd0_eq : c.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame 0)) 0 =
            ctx0.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame 0)) 0 :=
          hlu.ram_other _ _ (fun j hj h =>
            hinv0.pt_not_pd (baseIdx + j) 0 (by omega) (hpde_k j hj) hp (by omega) h.1.symm)
        rw [hpd0_eq]
        by_cases hc2 : checkPerm64 (ctx0.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame 0)) 0) ring0Read = true
        · simp only [hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hoff0]
          have hp_r0 : present64 (ctx0.hw.ram ctx0.hw.rootFrame 0) = true := by
            unfold checkPerm64 at hc1; unfold present64
            simp [ring0Read] at hc1; exact bne_iff_ne.mpr hc1
          have hp_d0 : present64 (ctx0.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame 0)) 0) = true := by
            unfold checkPerm64 at hc2; unfold present64
            simp [ring0Read] at hc2; exact bne_iff_ne.mpr hc2
          have hpde0 : EntryModel.isPresent (userPde ctx0.hw 0) = true := by
            unfold userPde EntryModel.isPresent; simp only [hp, ↓reduceIte, Nat.zero_div, hp_r0, Nat.zero_mod]
            exact hp_d0
          have hfr0 : frame64 (ctx0.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame 0)) 0) =
              leafPtFrame ctx0.hw 0 := by
            unfold leafPtFrame userPde EntryModel.frameOf EntryModel.addrMask
            simp only [hp, ↓reduceIte, Nat.zero_div, hp_r0, Nat.zero_mod]; rfl
          have hram0 : c.hw.ram (leafPtFrame ctx0.hw 0) 0 = ctx0.hw.ram (leafPtFrame ctx0.hw 0) 0 :=
            hlu.ram_other _ _ (fun j hj => by
              have hlt0 : leafPtIdx E 0 = 0 := by unfold leafPtIdx; simp
              rw [← hlt0]
              exact hinv0.pt_unique (baseIdx + j) 0 (by omega) (by omega) (by omega) (hpde_k j hj) hpde0)
          rw [hfr0, hram0]
        · simp only [hc2, Bool.not_false, ↓reduceIte]
      · simp only [hc1, Bool.not_false, ↓reduceIte]
  unfold arch_x86_core.mapping.zero_frame arch_x86_core.live_paging.physical_page_in at hzf ⊢
  have hzp : (GenericHw.hardwareInst E).zero_page = ok 0#usize := rfl
  have hdiv0 : (0#usize / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok 0#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((4096#usize).bv != 0) = true := by
      simp only [bne_iff_ne, ne_eq]; intro h0
      have := congrArg BitVec.toNat h0; change 4096 = 0 at this; omega
    simp only [hne, ↓reduceIte]; congr 1
  rw [hzp, Std.bind_ok, hdiv0, Std.bind_ok] at hzf ⊢
  rw [hload0]; exact hzf

/-- Single-page concrete step for `mapping.replace_user_page` inside a multi-page loop:
    advances `LeafUpdated ctx0 baseIdx k c` to `LeafUpdated ctx0 baseIdx (k + 1) c'` and
    applies `ArchAbiSpec.setPage` at `base + k * 4096`. -/
private lemma replace_user_page_leaf_step {E : Type} [EntryModel E]
    (ctx0 c : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (n k : Nat) (pe : arch_x86_core.arch_ring0.page_entry.PageEntry) (newE : E)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (hinv0 : GenericInv ctx0.hw)
    (halign : base.val % 4096 = 0)
    (hbase_nz : 4096 ≤ base.val)
    (hlo : base.val + n * 4096 ≤ 3221225472)
    (hk : k < n)
    (hlu : LeafUpdated ctx0 (base.val / 4096) k c)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx0.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hpde_p : ∀ i < n, EntryModel.isPresent (userPde ctx0.hw (base.val / 4096 + i)) = true)
    (hpde_w : ∀ i < n, (userPde ctx0.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true → ∀ i < n,
      X86.PageWalk.present64 (ctx0.hw.ram ctx0.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
      (ctx0.hw.ram ctx0.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
    (henc : arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
      ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ pe = ok (core.result.Result.Ok newE))
    (hout_refs :
      let raw := ctx0.hw.ram (leafPtFrame ctx0.hw (base.val / 4096 + k)) (leafPtIdx E (base.val / 4096 + k))
      (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
        !((raw &&& 0x800#64) != 0#64)) = true →
       1 + n < ctx0.hw.refs (EntryModel.frameOf E raw)))
    (hnew_not_pt : ∀ j < 786432, EntryModel.isPresent (userPde ctx0.hw j) = true →
      EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx0.hw j)
    (hnew_not_root : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx0.hw.rootFrame)
    (hnew_not_kern : ctx0.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw newE)) = false)
    (hnew_not_pml4 : EntryModel.isPae (E := E) = true →
      X86.PageWalk.frame64 (ctx0.hw.ram ctx0.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE))
    (hrefs_room : ∀ f, ctx0.hw.refs f + n < 2 ^ 32) :
    ∃ c',
      arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
        ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ pe = ok (core.result.Result.Ok (), c') ∧
      LeafUpdated ctx0 (base.val / 4096) (k + 1) c' ∧
      absGenericHw c'.hw =
        ArchAbiSpec.setPage (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + k * 4096))
          (decodeLeafPte ctx0.hw (EntryModel.toRaw newE)) := by
  have hbound : base.val / 4096 + k < 786432 := by omega
  have hpde_k : ∀ j < k, EntryModel.isPresent (userPde ctx0.hw (base.val / 4096 + j)) = true :=
    fun j hj => hpde_p j (by omega)
  have hidx_val : (⟨BitVec.ofNat _ (base.val / 4096 + k)⟩ : Std.Usize).val = base.val / 4096 + k := by
    have hlt : base.val / 4096 + k < 2 ^ System.Platform.numBits := by
      rcases System.Platform.numBits_eq with hnb | hnb <;> (rw [hnb]; omega)
    change (base.val / 4096 + k) % 2 ^ UScalarTy.Usize.numBits = base.val / 4096 + k
    have hlt' : base.val / 4096 + k < 2 ^ UScalarTy.Usize.numBits := by
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
    exact Nat.mod_eq_of_lt hlt'
  let idxU : Std.Usize := ⟨BitVec.ofNat _ (base.val / 4096 + k)⟩
  have hidx_lt : idxU.val < 786432 := by rw [hidx_val]; omega
  have hva_eq : idxU.val * 4096 = base.val + k * 4096 := by rw [hidx_val]; omega
  have haddr : arch_x86_core.arch_abi.mapping.UserPage.address
      ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ = ok ⟨BitVec.ofNat 64 (idxU.val * 4096)⟩ := by
    rw [hva_eq]; rfl
  have hupde_c : ∀ j < 786432, userPde c.hw j = userPde ctx0.hw j :=
    fun j hj => hlu.userPde_eq hinv0 (by omega) hpde_k j hj
  have hlpf_c : ∀ j < 786432, leafPtFrame c.hw j = leafPtFrame ctx0.hw j :=
    fun j hj => hlu.leafPtFrame_eq hinv0 (by omega) hpde_k j hj
  have hpde_p_c : EntryModel.isPresent (userPde c.hw idxU.val) = true := by
    rw [hupde_c idxU.val hidx_lt, hidx_val]; exact hpde_p k hk
  have hpde_w_c : (userPde c.hw idxU.val &&& 0x2#64) ≠ 0#64 := by
    rw [hupde_c idxU.val hidx_lt, hidx_val]; exact hpde_w k hk
  have hpdpt_c : EntryModel.isPae (E := E) = true →
      X86.PageWalk.present64 (c.hw.ram c.hw.rootFrame (idxU.val / 262144)) = true ∧
      (c.hw.ram c.hw.rootFrame (idxU.val / 262144) &&& 0x2#64) ≠ 0#64 := fun hp => by
    rw [hlu.rootFrame, hlu.ram_root_eq hinv0 (by omega) hpde_k _, hidx_val]
    exact hpdpt_pw hp k hk
  have hzf_c : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) c.hw = ok zf :=
    zero_frame_leaf_eq zf hinv0 (by omega) (by omega) hpde_k hlu hzf
  have hprep_c := prepare_tables_present_writable_hi c idxU znum hlu.inv_hi hidx_lt hpde_p_c hpde_w_c hpdpt_c
  have hleaf_eq : c.hw.ram (leafPtFrame c.hw idxU.val) (leafPtIdx E idxU.val) =
      ctx0.hw.ram (leafPtFrame ctx0.hw (base.val / 4096 + k)) (leafPtIdx E (base.val / 4096 + k)) := by
    rw [hlpf_c idxU.val hidx_lt, hidx_val]
    exact hlu.leaf_untouched hinv0 hbound (fun j hj => hpde_p j (by omega))
  have hout_c : ((EntryModel.isPresent (c.hw.ram (leafPtFrame c.hw idxU.val) (leafPtIdx E idxU.val)) ||
                  ((c.hw.ram (leafPtFrame c.hw idxU.val) (leafPtIdx E idxU.val) &&& 0x400#64) != 0#64)) &&
                 !((c.hw.ram (leafPtFrame c.hw idxU.val) (leafPtIdx E idxU.val) &&& 0x800#64) != 0#64)) = true →
      1 < c.hw.refs (EntryModel.frameOf E (c.hw.ram (leafPtFrame c.hw idxU.val) (leafPtIdx E idxU.val))) := by
    rw [hleaf_eq]; intro h
    have h0 := hout_refs h
    have hlo_r := hlu.refs_lo (EntryModel.frameOf E (ctx0.hw.ram (leafPtFrame ctx0.hw (base.val / 4096 + k)) (leafPtIdx E (base.val / 4096 + k))))
    omega
  have hnew_pt_c : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame c.hw idxU.val := by
    rw [hlpf_c idxU.val hidx_lt, hidx_val]; exact hnew_not_pt (base.val / 4096 + k) hbound (hpde_p k hk)
  have hrefs_c : ∀ f, c.hw.refs f + 1 < 2 ^ 32 := fun f => by
    have h1 := hlu.refs_hi f; have h2 := hrefs_room f; omega
  rcases replace_low_page_refines_generic_hi c c ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ pe newE idxU zf znum
      hlu.inv_hi hidx_lt hpde_p_c hpde_w_c hpdpt_c henc haddr hzf_c hznum hprep_c hout_c hnew_pt_c hrefs_c
    with ⟨c', hrep_low, ⟨hram', hroot', hzero', his', hsr', hmach', hcr4', htlb', hcr0', hkf', hst', hrefs'⟩,
          hself', hother'⟩
  have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hlt_hi : ¬ ((⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ : Std.U64) >= 549755813888#u64) := by
    change ¬ (549755813888 ≤ (base.val + k * 4096) % 2 ^ 64)
    rw [Nat.mod_eq_of_lt (by omega)]; omega
  have hrep_user : arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c
      ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ pe = ok (core.result.Result.Ok (), c') := by
    unfold arch_x86_core.mapping.replace_user_page
    have ha : arch_x86_core.arch_abi.mapping.UserPage.address ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ =
        ok ⟨BitVec.ofNat 64 (base.val + k * 4096)⟩ := rfl
    rw [ha, Std.bind_ok, hstart, Std.bind_ok]; simp only [hlt_hi, ↓reduceIte]; exact hrep_low
  have hinv_c' : GenericInv c'.hw.maskUserTlb :=
    leaf_write_preserves_inv_hi c.hw c'.hw idxU.val newE hlu.inv_hi hidx_lt hpde_p_c
      hram' hroot' hzero' his' hmach' hcr0' hcr4' htlb' hkf'
      (fun f => by have := (hrefs' f).2; have := hrefs_c f; omega)
      (fun j hj hpj => by
        rw [hlpf_c j hj]; exact hnew_not_pt j hj (by rwa [hupde_c j hj] at hpj))
      (by rw [hlu.rootFrame]; exact hnew_not_root)
      (by rw [hlu.kernelFrames]; exact hnew_not_kern)
      (fun hp => by rw [hlu.rootFrame, hlu.ram_root_eq hinv0 (by omega) hpde_k 5]; exact hnew_not_pml4 hp)
  have hlu' : LeafUpdated ctx0 (base.val / 4096) (k + 1) c' :=
    { inv_hi       := hinv_c'
      state_eq     := hst'.trans hlu.state_eq
      rootFrame    := hroot'.trans hlu.rootFrame
      zeroFrame    := hzero'.trans hlu.zeroFrame
      isShared     := his'.trans hlu.isShared
      sharedRes    := hsr'.trans hlu.sharedRes
      machine      := hmach'.trans hlu.machine
      cr0          := hcr0'.trans hlu.cr0
      cr4          := hcr4'.trans hlu.cr4
      tlb          := htlb'.trans hlu.tlb
      kernelFrames := hkf'.trans hlu.kernelFrames
      ram_other    := fun f i hnot => by
        rw [hram', hlpf_c idxU.val hidx_lt, hidx_val]; dsimp only
        have hnot_k := hnot k (by omega)
        simp only [hnot_k, ↓reduceIte]
        exact hlu.ram_other f i (fun j hj => hnot j (by omega))
      refs_lo      := fun f => by have := (hrefs' f).1; have := hlu.refs_lo f; omega
      refs_hi      := fun f => by have := (hrefs' f).2; have := hlu.refs_hi f; omega }
  have hdec_eq : decodeLeafPte c.hw (EntryModel.toRaw newE) = decodeLeafPte ctx0.hw (EntryModel.toRaw newE) := by
    unfold decodeLeafPte; rw [hlu.zeroFrame]
    have hzf_ram : c.hw.ram ctx0.hw.zeroFrame = ctx0.hw.ram ctx0.hw.zeroFrame := by
      funext w; exact hlu.ram_other _ _ (fun j hj h =>
        hinv0.pt_not_zero (base.val / 4096 + j) (by omega) (hpde_k j hj) h.1.symm)
    have hfr_ram : c.hw.ram (EntryModel.frameOf E (EntryModel.toRaw newE)) =
        ctx0.hw.ram (EntryModel.frameOf E (EntryModel.toRaw newE)) := by
      funext w; exact hlu.ram_other _ _ (fun j hj h =>
        hnew_not_pt (base.val / 4096 + j) (by omega) (hpde_k j hj) h.1)
    dsimp only; rw [hzf_ram, hfr_ram]
  refine ⟨c', hrep_user, hlu', ?_⟩
  unfold ArchAbiSpec.setPage absGenericHw; dsimp only
  have hzero_c' : c'.hw.ram c'.hw.zeroFrame = c.hw.ram c.hw.zeroFrame := by
    funext w; rw [hzero', hram']; dsimp only
    have hne : c.hw.zeroFrame ≠ leafPtFrame c.hw idxU.val :=
      Ne.symm (hlu.inv_hi.pt_not_zero idxU.val hidx_lt hpde_p_c)
    simp [hne]
  have hsh_c' : (fun f => if c'.hw.isShared f then c'.hw.ram f else c'.hw.ram c'.hw.zeroFrame) =
      (fun f => if c.hw.isShared f then c.hw.ram f else c.hw.ram c.hw.zeroFrame) := by
    funext f; rw [his', hzero_c']
    split_ifs with hf
    · funext w; rw [hram']; dsimp only
      have hne : f ≠ leafPtFrame c.hw idxU.val := by
        intro heq; subst heq
        have := hlu.inv_hi.pt_not_shared idxU.val hidx_lt hpde_p_c
        change c.hw.isShared (leafPtFrame c.hw idxU.val) = false at this
        rw [this] at hf; exact Bool.false_ne_true hf
      simp [hne]
    · rfl
  simp only [hsr', hzero_c']; congr 1
  · funext u va; cases u
    by_cases heq : va = BitVec.ofNat 64 (base.val + k * 4096)
    · subst heq; simp only [↓reduceIte]
      rw [← hva_eq]; exact hself'.trans hdec_eq
    · simp only [heq, ↓reduceIte]
      exact hother' va (by rwa [hva_eq])
  · funext f; rw [his']
    split_ifs with hf
    · funext w; rw [hram']; dsimp only
      have hne : f ≠ leafPtFrame c.hw idxU.val := by
        intro heq; subst heq
        have := hlu.inv_hi.pt_not_shared idxU.val hidx_lt hpde_p_c
        change c.hw.isShared (leafPtFrame c.hw idxU.val) = false at this
        rw [this] at hf; exact Bool.false_ne_true hf
      simp [hne]
    · rfl

/-- **Concrete Multi-Page `mapping.replace_mappings` Refinement (Arbitrary `n` Pages,
    ALL 3 Paging Modes, ZERO `hstep` Callback, ZERO `sorry`)**:
    Takes ONLY initial-state hardware/table preconditions on `ctx.hw` (PDEs/PDPTs present
    & writable across `[startIdx, startIdx + n)`, ref-count room `refs + n < 2^32`,
    owned outgoing frames `> 1 + n`, new frames disjoint from `rootFrame`, user PTs,
    `kernelFrames`, and PAE `pml4`) and proves `replace_mappings` preserves `GenericInv`,
    flushes the TLB, and refines `ArchAbiSpec.mapRange`. -/
theorem replace_mappings_multi_concrete {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (enc : Nat → E)
    (hinv : GenericInv ctx.hw)
    (halign : base.val % 4096 = 0)
    (hbase_nz : 4096 ≤ base.val)
    (hlo : base.val + (Slice.len incoming).val * 4096 ≤ 3221225472)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hpde_p : ∀ i < (Slice.len incoming).val,
      EntryModel.isPresent (userPde ctx.hw (base.val / 4096 + i)) = true)
    (hpde_w : ∀ i < (Slice.len incoming).val,
      (userPde ctx.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true → ∀ i < (Slice.len incoming).val,
      X86.PageWalk.present64 (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
    (henc : ∀ (i : Std.Usize) (pe : arch_x86_core.arch_ring0.page_entry.PageEntry)
      (c : arch_x86_core.core_state.Core (GenericHw E)),
      i.val < (Slice.len incoming).val → Slice.index_usize incoming i = ok pe →
      c.state = ctx.state → c.hw.zeroFrame = ctx.hw.zeroFrame →
      arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
        ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ pe = ok (core.result.Result.Ok (enc i.val)))
    (hout_refs : ∀ i < (Slice.len incoming).val,
      let raw := ctx.hw.ram (leafPtFrame ctx.hw (base.val / 4096 + i)) (leafPtIdx E (base.val / 4096 + i))
      (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
        !((raw &&& 0x800#64) != 0#64)) = true →
       1 + (Slice.len incoming).val < ctx.hw.refs (EntryModel.frameOf E raw)))
    (hnew_not_pt : ∀ i < (Slice.len incoming).val, ∀ j < 786432,
      EntryModel.isPresent (userPde ctx.hw j) = true →
      EntryModel.frameOf E (EntryModel.toRaw (enc i)) ≠ leafPtFrame ctx.hw j)
    (hnew_not_root : ∀ i < (Slice.len incoming).val,
      EntryModel.frameOf E (EntryModel.toRaw (enc i)) ≠ ctx.hw.rootFrame)
    (hnew_not_kern : ∀ i < (Slice.len incoming).val,
      ctx.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw (enc i))) = false)
    (hnew_not_pml4 : EntryModel.isPae (E := E) = true → ∀ i < (Slice.len incoming).val,
      X86.PageWalk.frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw (enc i)))
    (hrefs_room : ∀ f, ctx.hw.refs f + (Slice.len incoming).val < 2 ^ 32) :
    ∃ ctx_final,
      arch_x86_core.mapping.replace_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx base incoming =
        ok (core.result.Result.Ok (), ctx_final) ∧
      GenericInv ctx_final.hw ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      ctx_final.state.paging.mode = ctx.state.paging.mode ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.mapRange (absGenericHw ctx.hw) base.bv (Slice.len incoming).val
          (fun i => decodeLeafPte ctx.hw (EntryModel.toRaw (enc i))) := by
  have hrange := assert_user_range_n base (Slice.len incoming) halign hlo
  have hloop_ind : ∀ (rem : Nat) (s : Std.Usize) (c : arch_x86_core.core_state.Core (GenericHw E)),
      s.val + rem = (Slice.len incoming).val →
      LeafUpdated ctx (base.val / 4096) s.val c →
      ∃ c_end,
        arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E) EntryModel.inst
          { start := s, «end» := Slice.len incoming } c base incoming =
          ok (c_end, core.result.Result.Ok ()) ∧
        LeafUpdated ctx (base.val / 4096) (Slice.len incoming).val c_end ∧
        absGenericHw c_end.hw =
          ArchAbiSpec.mapRange (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) rem
            (fun j => decodeLeafPte ctx.hw (EntryModel.toRaw (enc (s.val + j)))) := by
    intro rem
    induction rem with
    | zero =>
      intro s c hsr hlu
      have hse : s = Slice.len incoming := by apply UScalar.eq_of_val_eq; omega
      subst hse
      refine ⟨c, ?_, hlu, rfl⟩
      rw [arch_x86_core.mapping.replace_mappings_loop, iterator_range_next_eq, Std.bind_ok]; rfl
    | succ rem ih =>
      intro s c hsr hlu
      have hslt : s.val < (Slice.len incoming).val := by omega
      have hnext := iterator_range_next_lt s (Slice.len incoming) hslt
      have hoff := userPage_offset_k base s halign (by
        have : s.val * 4096 + 4096 ≤ (Slice.len incoming).val * 4096 := by
          have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hslt)
          simpa [Nat.succ_mul] using this
        omega)
      have hpe_ex : ∃ pe, Slice.index_usize incoming s = ok pe := by
        have hlt_len : s.val < incoming.length := by simpa [Slice.len] using hslt
        rcases spec_to_ok (Slice.index_usize_spec incoming s hlt_len) with ⟨pe, hpe, _⟩
        exact ⟨pe, hpe⟩
      rcases hpe_ex with ⟨pe, hpe⟩
      rcases replace_user_page_leaf_step ctx c base (Slice.len incoming).val s.val pe (enc s.val) zf znum
          hinv halign hbase_nz hlo hslt hlu hzf hznum hpde_p hpde_w hpdpt_pw
          (henc s pe c hslt hpe hlu.state_eq hlu.zeroFrame)
          (hout_refs s.val hslt) (hnew_not_pt s.val hslt) (hnew_not_root s.val hslt)
          (hnew_not_kern s.val hslt) (fun hp => hnew_not_pml4 hp s.val hslt) hrefs_room
        with ⟨c1, hrep1, hlu1, habs1⟩
      let s1 : Std.Usize := ⟨BitVec.ofNat _ (s.val + 1)⟩
      have hs1_val : s1.val = s.val + 1 := by
        have hlt : s.val + 1 < 2 ^ System.Platform.numBits := by scalar_tac
        change (s.val + 1) % 2 ^ System.Platform.numBits = s.val + 1
        exact Nat.mod_eq_of_lt hlt
      rcases ih s1 c1 (by omega) (by rwa [hs1_val]) with ⟨c_end, hloop_end, hlu_end, habs_end⟩
      refine ⟨c_end, ?_, hlu_end, ?_⟩
      · rw [arch_x86_core.mapping.replace_mappings_loop, hnext, Std.bind_ok]
        change (do
          let r ← arch_x86_core.arch_abi.mapping.UserPage.offset base s
          let p ← core.result.Result.unwrap arch_x86_core.arch_abi.mapping.MappingError.Insts.CoreFmtDebug r
          let pe1 ← Slice.index_usize incoming s
          let (r1, ctx1') ← arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst c p pe1
          match r1 with
          | core.result.Result.Ok _ =>
            arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E) EntryModel.inst
              { start := s1, «end» := Slice.len incoming } ctx1' base incoming
          | core.result.Result.Err error =>
            ok (ctx1', core.result.Result.Err { completed := s, error })) = _
        simp only [Bind.bind, hoff, Std.bind_ok, core.result.Result.unwrap, hpe, hrep1]
        exact hloop_end
      · rw [habs_end, habs1]
        have hsplit := ArchAbiSpec.mapRange_add (absGenericHw c.hw)
          (BitVec.ofNat 64 (base.val + s.val * 4096)) 1 rem
          (fun j => decodeLeafPte ctx.hw (EntryModel.toRaw (enc (s.val + j))))
        rw [Nat.add_comm 1 rem] at hsplit; rw [hsplit]
        have h1 : ArchAbiSpec.mapRange (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + s.val * 4096)) 1
            (fun j => decodeLeafPte ctx.hw (EntryModel.toRaw (enc (s.val + j)))) =
            ArchAbiSpec.setPage (absGenericHw c.hw) (BitVec.ofNat 64 (base.val + s.val * 4096))
              (decodeLeafPte ctx.hw (EntryModel.toRaw (enc s.val))) := by
          simp [ArchAbiSpec.mapRange]
        rw [h1]
        have haddr : BitVec.ofNat 64 (base.val + s1.val * 4096) =
            BitVec.ofNat 64 (base.val + s.val * 4096) + BitVec.ofNat 64 (1 * 4096) := by
          rw [hs1_val, Nat.add_mul, Nat.one_mul, ← Nat.add_assoc, BitVec.ofNat_add]
        rw [haddr]; congr 1; funext j; rw [hs1_val, Nat.add_assoc, Nat.add_comm 1 j]
  rcases hloop_ind (Slice.len incoming).val 0#usize ctx (by simp) (LeafUpdated.refl ctx (base.val / 4096) hinv)
    with ⟨c1, hloop, hlu1, habs1⟩
  rcases flush_tlb_for_preserves_inv_hi c1 hlu1.inv_hi
    with ⟨ctx_final, hflush, hinv_f, htlb_f, habs_f, hmode_f, _, _, _, _, _⟩
  refine ⟨ctx_final, ?_, hinv_f, htlb_f, by rw [hmode_f, hlu1.state_eq], ?_⟩
  · unfold arch_x86_core.mapping.replace_mappings
    have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
    rw [hlock, Std.bind_ok]
    change (do
      arch_x86_core.arch_ring0.mapping.assert_user_range base (Slice.len incoming)
      let (ctx1', result) ← arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E)
        EntryModel.inst { start := 0#usize, «end» := Slice.len incoming } ctx base incoming
      let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx1'
      ok (result, ctx2)) = _
    simp only [Bind.bind, hrange, Std.bind_ok, hloop, hflush]
  · rw [habs_f, habs1]; simp

/-- `Core.EditMappings.fill` on a sub-range `[base + completed * 4096, base + (completed + run) * 4096)`
    advances `LeafUpdated` from `completed` to `completed + run` and applies `ArchAbiSpec.mapRange`. -/
private lemma fill_leaf_range {E : Type} [EntryModel E]
    (ctx0 c : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (n completed : Nat) (run : Std.Usize)
    (pe : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
    (hinv0 : GenericInv ctx0.hw)
    (halign : base.val % 4096 = 0)
    (hbase_nz : 4096 ≤ base.val)
    (hlo : base.val + n * 4096 ≤ 3221225472)
    (hcr : completed + run.val ≤ n)
    (hlu : LeafUpdated ctx0 (base.val / 4096) completed c)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx0.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hpde_p : ∀ i < n, EntryModel.isPresent (userPde ctx0.hw (base.val / 4096 + i)) = true)
    (hpde_w : ∀ i < n, (userPde ctx0.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true → ∀ i < n,
      X86.PageWalk.present64 (ctx0.hw.ram ctx0.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
      (ctx0.hw.ram ctx0.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
    (hout_refs : ∀ i < n,
      let raw := ctx0.hw.ram (leafPtFrame ctx0.hw (base.val / 4096 + i)) (leafPtIdx E (base.val / 4096 + i))
      (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
        !((raw &&& 0x800#64) != 0#64)) = true →
       1 + n < ctx0.hw.refs (EntryModel.frameOf E raw)))
    (hrefs_room : ∀ f, ctx0.hw.refs f + n < 2 ^ 32)
    (henc_all : ∀ i < n, ∀ (pe' : arch_x86_core.arch_ring0.page_entry.PageEntry),
      ∃ newE : E,
        (∀ c' : arch_x86_core.core_state.Core (GenericHw E),
          c'.state = ctx0.state → c'.hw.zeroFrame = ctx0.hw.zeroFrame →
          arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c'
            ⟨BitVec.ofNat 64 (base.val + i * 4096)⟩ pe' = ok (core.result.Result.Ok newE)) ∧
        decodeLeafPte ctx0.hw (EntryModel.toRaw newE) =
          Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx0.hw.ram ctx0.hw.zeroFrame (absGenericHw ctx0.hw).zeroData pe' ∧
        (∀ j < 786432, EntryModel.isPresent (userPde ctx0.hw j) = true →
          EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx0.hw j) ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx0.hw.rootFrame ∧
        ctx0.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw newE)) = false ∧
        (EntryModel.isPae (E := E) = true →
          X86.PageWalk.frame64 (ctx0.hw.ram ctx0.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE))) :
    let startP : arch_x86_core.arch_abi.mapping.UserPage := ⟨BitVec.ofNat 64 (base.val + completed * 4096)⟩
    ∃ c',
      (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
        (GenericHw.hardwareInst E)).fill c startP run pe =
        ok (core.result.Result.Ok (), c') ∧
      LeafUpdated ctx0 (base.val / 4096) (completed + run.val) c' ∧
      absGenericHw c'.hw =
        ArchAbiSpec.mapRange (absGenericHw c.hw) startP.bv run.val
          (fun _ => Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx0.hw.ram ctx0.hw.zeroFrame (absGenericHw ctx0.hw).zeroData pe) := by
  intro startP
  have hstartP_val : startP.val = base.val + completed * 4096 := by
    change (base.val + completed * 4096) % 2 ^ 64 = base.val + completed * 4096
    exact Nat.mod_eq_of_lt (by omega)
  have hstartP_align : startP.val % 4096 = 0 := by rw [hstartP_val]; omega
  have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hloop_ind : ∀ (rem : Nat) (s : Std.Usize) (c_cur : arch_x86_core.core_state.Core (GenericHw E)),
      s.val + rem = run.val →
      LeafUpdated ctx0 (base.val / 4096) (completed + s.val) c_cur →
      ∃ c_end,
        arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop
          (GenericHw.hardwareInst E) { start := s, «end» := run } c_cur startP pe =
          ok (core.result.Result.Ok (), c_end) ∧
        LeafUpdated ctx0 (base.val / 4096) (completed + run.val) c_end ∧
        absGenericHw c_end.hw =
          ArchAbiSpec.mapRange (absGenericHw c_cur.hw)
            (BitVec.ofNat 64 (base.val + (completed + s.val) * 4096)) rem
            (fun _ => Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx0.hw.ram ctx0.hw.zeroFrame (absGenericHw ctx0.hw).zeroData pe) := by
    intro rem
    induction rem with
    | zero =>
      intro s c_cur hsr hlu_cur
      have hse : s = run := by apply UScalar.eq_of_val_eq; omega
      subst hse
      refine ⟨c_cur, ?_, hlu_cur, rfl⟩
      rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop,
          iterator_range_next_eq, Std.bind_ok]; rfl
    | succ rem ih =>
      intro s c_cur hsr hlu_cur
      have hslt : s.val < run.val := by omega
      have hcs_lt : completed + s.val < n := by omega
      have hnext := iterator_range_next_lt s run hslt
      have hoff := userPage_offset_k startP s hstartP_align (by
        rw [hstartP_val]
        have : (completed + s.val) * 4096 + 4096 ≤ n * 4096 := by
          have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hcs_lt)
          simpa [Nat.succ_mul] using this
        rw [Nat.add_mul] at this; omega)
      have haddr_eq : startP.val + s.val * 4096 = base.val + (completed + s.val) * 4096 := by
        rw [hstartP_val, Nat.add_mul]; omega
      rw [haddr_eq] at hoff
      rcases henc_all (completed + s.val) hcs_lt pe
        with ⟨newE, henc_e, hdec_e, hpt_e, hrt_e, hkf_e, hpml_e⟩
      rcases replace_user_page_leaf_step ctx0 c_cur base n (completed + s.val) pe newE zf znum
          hinv0 halign hbase_nz hlo hcs_lt hlu_cur hzf hznum hpde_p hpde_w hpdpt_pw
          (henc_e c_cur hlu_cur.state_eq hlu_cur.zeroFrame)
          (hout_refs (completed + s.val) hcs_lt) hpt_e hrt_e hkf_e hpml_e hrefs_room
        with ⟨c1, hrep1, hlu1, habs1⟩
      have hlt_hi : ¬ (({ bv := BitVec.ofNat 64 (base.val + (completed + s.val) * 4096) } : Std.U64) >= 549755813888#u64) := by
        change ¬ (549755813888 ≤ (base.val + (completed + s.val) * 4096) % 2 ^ 64)
        rw [Nat.mod_eq_of_lt (by omega)]; omega
      have hrep_low : arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E)
          c_cur ⟨BitVec.ofNat 64 (base.val + (completed + s.val) * 4096)⟩ pe =
          ok (core.result.Result.Ok (), c1) := by
        have h := hrep1
        unfold arch_x86_core.mapping.replace_user_page arch_x86_core.arch_abi.mapping.UserPage.address at h
        simp only [hstart, Std.bind_ok, hlt_hi, ↓reduceIte] at h; exact h
      let s1 : Std.Usize := ⟨BitVec.ofNat _ (s.val + 1)⟩
      have hs1_val : s1.val = s.val + 1 := by
        have hlt : s.val + 1 < 2 ^ System.Platform.numBits := by scalar_tac
        change (s.val + 1) % 2 ^ System.Platform.numBits = s.val + 1
        exact Nat.mod_eq_of_lt hlt
      rcases ih s1 c1 (by omega) (by rw [hs1_val, ← Nat.add_assoc]; exact hlu1)
        with ⟨c_end, hloop_end, hlu_end, habs_end⟩
      refine ⟨c_end, ?_, hlu_end, ?_⟩
      · rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop, hnext, Std.bind_ok]
        change (do
          let r ← arch_x86_core.arch_abi.mapping.UserPage.offset startP s
          let r1 ← core.result.Result.map_err
            (arch_x86_core.mapping.EditMappingsCore.fill.closure.Insts.CoreOpsFunctionFnOnceTupleMappingErrorMappingFailure
              (GenericHw.hardwareInst E)) r s
          let cf ← core.result.Result.Insts.CoreOpsTry.branch r1
          match cf with
          | core.ops.control_flow.ControlFlow.Continue val =>
            let (r2, self1) ← arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E) c_cur val pe
            let r3 ← core.result.Result.map_err
              (arch_x86_core.mapping.EditMappingsCore.fill.closure_1.Insts.CoreOpsFunctionFnOnceTupleMappingErrorMappingFailure
                (GenericHw.hardwareInst E)) r2 s
            let cf1 ← core.result.Result.Insts.CoreOpsTry.branch r3
            match cf1 with
            | core.ops.control_flow.ControlFlow.Continue _ =>
              arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop (GenericHw.hardwareInst E)
                { start := s1, «end» := run } self1 startP pe
            | core.ops.control_flow.ControlFlow.Break residual =>
              let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
                Unit (core.convert.FromSame arch_x86_core.arch_ring0.mapping.MappingFailure) residual
              ok (r4, self1)
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r2 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
              Unit (core.convert.FromSame arch_x86_core.arch_ring0.mapping.MappingFailure) residual
            ok (r2, c_cur)) = _
        simp only [Bind.bind, hoff, Std.bind_ok, core.result.Result.map_err,
          core.result.Result.Insts.CoreOpsTry.branch, hrep_low]
        exact hloop_end
      · rw [habs_end, habs1, hdec_e]
        have hsplit := ArchAbiSpec.mapRange_add (absGenericHw c_cur.hw)
          (BitVec.ofNat 64 (base.val + (completed + s.val) * 4096)) 1 rem
          (fun _ => Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx0.hw.ram ctx0.hw.zeroFrame (absGenericHw ctx0.hw).zeroData pe)
        rw [Nat.add_comm 1 rem] at hsplit; rw [hsplit]
        have h1 : ArchAbiSpec.mapRange (absGenericHw c_cur.hw)
            (BitVec.ofNat 64 (base.val + (completed + s.val) * 4096)) 1
            (fun _ => Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx0.hw.ram ctx0.hw.zeroFrame (absGenericHw ctx0.hw).zeroData pe) =
            ArchAbiSpec.setPage (absGenericHw c_cur.hw)
              (BitVec.ofNat 64 (base.val + (completed + s.val) * 4096))
              (Ring0Refinement.abstractPageEntry frameVal attrExec
                ctx0.hw.ram ctx0.hw.zeroFrame (absGenericHw ctx0.hw).zeroData pe) := by
          simp [ArchAbiSpec.mapRange]
        rw [h1]
        have haddr : BitVec.ofNat 64 (base.val + (completed + s1.val) * 4096) =
            BitVec.ofNat 64 (base.val + (completed + s.val) * 4096) + BitVec.ofNat 64 (1 * 4096) := by
          rw [hs1_val, ← Nat.add_assoc, Nat.add_mul, Nat.one_mul, ← Nat.add_assoc, BitVec.ofNat_add]
        rw [haddr]
  rcases hloop_ind run.val 0#usize c (by simp) (by simpa using hlu) with ⟨c_end, hloop, hlu_end, habs_end⟩
  refine ⟨c_end, ?_, hlu_end, ?_⟩
  · unfold arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
           arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill
    dsimp only
    have hlt_hi : ¬ (startP >= 549755813888#u64) := by
      change ¬ (549755813888 ≤ startP.val); rw [hstartP_val]; omega
    have ha : arch_x86_core.arch_abi.mapping.UserPage.address startP = ok startP := rfl
    have hrange_s := assert_user_range_n startP run hstartP_align (by
      rw [hstartP_val]; have : (completed + run.val) * 4096 ≤ n * 4096 := Nat.mul_le_mul_right 4096 hcr
      rw [Nat.add_mul] at this; omega)
    rw [ha, Std.bind_ok, hstart, Std.bind_ok]; simp only [hlt_hi, ↓reduceIte, hrange_s, Std.bind_ok]
    by_cases hrun0 : run = 0#usize
    · subst hrun0
      rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop,
          iterator_range_next_eq, Std.bind_ok] at hloop
      simp only [↓reduceIte]; exact hloop
    · simp only [hrun0, ↓reduceIte]; exact hloop
  · have h0z : completed + (0#usize).val = completed := by change completed + 0 = completed; omega
    rw [h0z] at habs_end; exact habs_end

/-- `live_paging.load_entry` on any recursive directory/PDPT/root slot `s ≥ 786432`
    is unchanged under `LeafUpdated`! -/
private lemma load_entry_rec_eq {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)} {baseIdx k : Nat}
    (hinv0 : GenericInv ctx0.hw) (hlu : LeafUpdated ctx0 baseIdx k c)
    (hbound : baseIdx + k ≤ 786432)
    (hpde_p : ∀ j < k, EntryModel.isPresent (userPde ctx0.hw (baseIdx + j)) = true)
    (s : Std.Usize) (hlo_s : 786432 ≤ s.val)
    (hhi_s : s.val < (if EntryModel.isPae (E := E) then 787972 else 787456)) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) c.hw s =
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx0.hw s := by
  have hs_lt : s.val < 788484 := by cases hp : EntryModel.isPae (E := E) <;> (simp [hp] at hhi_s; omega)
  rcases EntryModel.slot_address_eq (E := E) s hs_lt with ⟨addr, hslot, haddr_val⟩
  have haddr_bv : BitVec.setWidth 32 addr.bv =
      BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) := by
    apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  have hlo_v : 3221225472 ≤ (BitVec.setWidth 32 addr.bv).toNat := by
    rw [haddr_bv, BitVec.toNat_ofNat]
    have heb : EntryModel.entryBytes E ≤ 8 := by unfold EntryModel.entryBytes; split_ifs <;> omega
    have hlt : 3221225472 + s.val * EntryModel.entryBytes E < 2 ^ 32 := by
      have := Nat.mul_le_mul (by omega : s.val ≤ 788484) heb; omega
    rw [Nat.mod_eq_of_lt hlt]; omega
  have hhi_v : (BitVec.setWidth 32 addr.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
    rw [haddr_bv, BitVec.toNat_ofNat]
    cases hp : EntryModel.isPae (E := E)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hhi_s ⊢
      have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
      rw [heb, Nat.mod_eq_of_lt (by omega)]; omega
    · simp only [hp, ↓reduceIte] at hhi_s ⊢
      have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
      rw [heb, Nat.mod_eq_of_lt (by omega)]; omega
  have hpae_c : c.hw.paeEnabled = EntryModel.isPae E := hlu.inv_hi.cr4_pae_matches
  have hpae_0 : ctx0.hw.paeEnabled = EntryModel.isPae E := hinv0.cr4_pae_matches
  have hroot_r := hlu.ram_root_eq hinv0 hbound hpde_p
  unfold arch_x86_core.live_paging.load_entry; simp only [GenericHw.hardwareInst]
  rw [hslot, Std.bind_ok]; unfold arch_x86_core.live_paging.read_entry_at
  rw [EntryModel.is_pae_eq]
  cases hp : EntryModel.isPae (E := E)
  · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hhi_s ⊢
    have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hld_c : (GenericHw.x86Inst E).load core.marker.CopyU32 c.hw addr = c.hw.readU32 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hpae_c, hp]
    have hld_0 : (GenericHw.x86Inst E).load core.marker.CopyU32 ctx0.hw addr = ctx0.hw.readU32 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hpae_0, hp]
    simp only [Std.bind_ok, hld_c, hld_0, GenericHw.readU32]
    rw [c.hw.mmuTranslate_eq_walkMode_hi hlu.inv_hi _ _ hlo_v hhi_v,
        ctx0.hw.mmuTranslate_eq_walkMode hinv0, haddr_bv]
    unfold walkMode; simp only [hp, Bool.false_eq_true, ↓reduceIte]
    unfold walkLegacy translateLegacy GenericHw.physMem
    have hidx0 : (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 22).toNat = 768 := by
      rw [heb, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
    have hidx1 : (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 12 &&& 1023#32).toNat = 768 := by
      rw [heb, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
      have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
        have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
      change ((3221225472 + s.val * 4) >>> 12) &&& 1023 = 768
      rw [h1023]; omega
    obtain ⟨hrp, _, hrf⟩ := hinv0.legacy_root_self hp
    have hrf' : frame32 (BitVec.setWidth 32 (ctx0.hw.ram ctx0.hw.rootFrame 768)) = ctx0.hw.rootFrame := hrf
    dsimp only
    rw [hidx0, hidx1, hlu.rootFrame, hroot_r 768, hrp]
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [hrf', hroot_r 768, hrp]
    simp [hrf', hroot_r _, Perms.allows, Perms.and, ring0Read]
  · simp only [hp, ↓reduceIte] at hhi_s ⊢
    have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hld_c : (GenericHw.x86Inst E).load core.marker.CopyU64 c.hw addr = c.hw.readU64 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hpae_c, hp]
    have hld_0 : (GenericHw.x86Inst E).load core.marker.CopyU64 ctx0.hw addr = ctx0.hw.readU64 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hpae_0, hp]
    simp only [Std.bind_ok, hld_c, hld_0, GenericHw.readU64]
    rw [c.hw.mmuTranslate_eq_walkMode_hi hlu.inv_hi _ _ hlo_v hhi_v,
        ctx0.hw.mmuTranslate_eq_walkMode hinv0, haddr_bv]
    unfold walkMode; simp only [hp, ↓reduceIte]
    unfold walkNormalRootMem GenericHw.physMem
    have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
      have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
    have hidx0 : (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 30).toNat = 3 := by
      rw [heb, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
    have hidx1 : (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 21 &&& 511#32).toNat = 3 := by
      rw [heb, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
      change ((3221225472 + s.val * 8) >>> 21) &&& 511 = 3; rw [h511]; omega
    have hidx2_lt : (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 12 &&& 511#32).toNat < 4 := by
      rw [heb, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
      change ((3221225472 + s.val * 8) >>> 12) &&& 511 < 4; rw [h511]; omega
    obtain ⟨hp3, _, hf3⟩ := hinv0.pae_root_self hp
    have hperm3 : checkPerm64 (ctx0.hw.ram ctx0.hw.rootFrame 3) ring0Read = true := by
      unfold checkPerm64; unfold present64 at hp3; simp [ring0Read, hp3]
    dsimp only
    rw [hidx0, hidx1, hlu.rootFrame, hroot_r 3]
    simp only [hperm3, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hroot_r _]
    by_cases hc2 : checkPerm64 (ctx0.hw.ram ctx0.hw.rootFrame
        (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 12 &&& 511#32).toNat) ring0Read = true
    · have hpd_eq : ∀ w, c.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame
          (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 12 &&& 511#32).toNat)) w =
          ctx0.hw.ram (frame64 (ctx0.hw.ram ctx0.hw.rootFrame
          (BitVec.ofNat 32 (3221225472 + s.val * EntryModel.entryBytes E) >>> 12 &&& 511#32).toNat)) w := fun w =>
        hlu.ram_other _ _ (fun j hj h =>
          hinv0.pt_not_pd (baseIdx + j) _ (by omega) (hpde_p j hj) hp hidx2_lt h.1.symm)
      simp only [hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hpd_eq]
    · simp only [hc2, Bool.not_false, ↓reduceIte]

set_option maxHeartbeats 800000 in
/-- `mapping.read_low_page` at any untouched page `j ∈ [k, n)` returns the exact same result on `c.hw` as on `ctx0.hw`. -/
private lemma read_low_page_leaf_eq {E : Type} [EntryModel E]
    {ctx0 c : arch_x86_core.core_state.Core (GenericHw E)}
    (base : arch_x86_core.arch_abi.mapping.UserPage) (n k j : Nat)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (hinv0 : GenericInv ctx0.hw)
    (halign : base.val % 4096 = 0)
    (hlo : base.val + n * 4096 ≤ 3221225472)
    (hkj : k ≤ j) (hjn : j < n)
    (hlu : LeafUpdated ctx0 (base.val / 4096) k c)
    (hpde_p : ∀ i < n, EntryModel.isPresent (userPde ctx0.hw (base.val / 4096 + i)) = true)
    (hpde_w : ∀ i < n, (userPde ctx0.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true → ∀ i < n,
      X86.PageWalk.present64 (ctx0.hw.ram ctx0.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
      (ctx0.hw.ram ctx0.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
    (res : core.result.Result arch_x86_core.arch_ring0.page_entry.PageEntry arch_x86_core.arch_abi.mapping.MappingError)
    (hres0 : arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
      ctx0.hw zf ⟨BitVec.ofNat 64 (base.val + j * 4096)⟩ = ok res) :
    arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
      c.hw zf ⟨BitVec.ofNat 64 (base.val + j * 4096)⟩ = ok res := by
  have hj_bound : base.val + j * 4096 < 3221225472 := by
    have : j * 4096 + 4096 ≤ n * 4096 := by
      have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hjn)
      simpa [Nat.succ_mul] using this
    omega
  have hbound : base.val / 4096 + k ≤ 786432 := by omega
  have hpde_k : ∀ i < k, EntryModel.isPresent (userPde ctx0.hw (base.val / 4096 + i)) = true :=
    fun i hi => hpde_p i (by omega)
  let idxU : Std.Usize := ⟨BitVec.ofNat _ (base.val / 4096 + j)⟩
  have hidx_val : idxU.val = base.val / 4096 + j := by
    have hlt : base.val / 4096 + j < 2 ^ UScalarTy.Usize.numBits := by
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
    change (base.val / 4096 + j) % 2 ^ UScalarTy.Usize.numBits = base.val / 4096 + j
    exact Nat.mod_eq_of_lt hlt
  have hidx_lt : idxU.val < 786432 := by rw [hidx_val]; omega
  -- `load_entry` at `idxU` agrees between `c.hw` and `ctx0.hw`
  have hload_leaf : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) c.hw idxU =
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx0.hw idxU := by
    have hupde_j := hlu.userPde_eq hinv0 hbound hpde_k idxU.val hidx_lt
    have hlpf_j := hlu.leafPtFrame_eq hinv0 hbound hpde_k idxU.val hidx_lt
    have hp_c : EntryModel.isPresent (userPde c.hw idxU.val) = true := by rw [hupde_j, hidx_val]; exact hpde_p j hjn
    have hw_c : (userPde c.hw idxU.val &&& 0x2#64) ≠ 0#64 := by rw [hupde_j, hidx_val]; exact hpde_w j hjn
    have hpdpt_c : EntryModel.isPae (E := E) = true →
        present64 (c.hw.ram c.hw.rootFrame (idxU.val / 262144)) = true ∧
        (c.hw.ram c.hw.rootFrame (idxU.val / 262144) &&& 0x2#64) ≠ 0#64 := fun hp => by
      rw [hlu.rootFrame, hlu.ram_root_eq hinv0 hbound hpde_k _, hidx_val]; exact hpdpt_pw hp j hjn
    rw [load_leaf_entry_generic_hi c.hw idxU hlu.inv_hi hidx_lt hp_c hw_c hpdpt_c,
        load_leaf_entry_generic ctx0.hw idxU hinv0 hidx_lt (by rw [hidx_val]; exact hpde_p j hjn)
          (by rw [hidx_val]; exact hpde_w j hjn) (fun hp => by rw [hidx_val]; exact hpdpt_pw hp j hjn)]
    rw [hlpf_j, hidx_val]
    have hram_j : c.hw.ram (leafPtFrame ctx0.hw (base.val / 4096 + j)) (leafPtIdx E (base.val / 4096 + j)) =
        ctx0.hw.ram (leafPtFrame ctx0.hw (base.val / 4096 + j)) (leafPtIdx E (base.val / 4096 + j)) :=
      hlu.ram_other _ _ (fun i hi =>
        hinv0.pt_unique (base.val / 4096 + i) (base.val / 4096 + j) (by omega) (by omega) (by omega)
          (hpde_p i (by omega)) (hpde_p j hjn))
    rw [hram_j]
  -- Helper: every element of `chain` produced by `read_low_page_loop0` is in `[786432, upper_slot)`
  have hloop1_eq : ∀ (n_steps : Nat) (i : Std.Usize) (chain : Std.Array Std.Usize 4#usize) (cow : Bool),
      i.val = n_steps →
      (∀ t : Std.Usize, t.val < i.val →
        ∀ s, Array.index_usize chain t = ok s →
          786432 ≤ s.val ∧ s.val < (if EntryModel.isPae (E := E) then 787972 else 787456)) →
      arch_x86_core.mapping.read_low_page_loop1 EntryModel.inst (GenericHw.hardwareInst E) ctx0.hw zf idxU chain cow i = ok res →
      arch_x86_core.mapping.read_low_page_loop1 EntryModel.inst (GenericHw.hardwareInst E) c.hw zf idxU chain cow i = ok res := by
    intro n_steps
    induction n_steps with
    | zero =>
      intro i chain cow hi _ h0
      have hnot : ¬ (i > 0#usize) := by change ¬ ((0#usize).val < i.val); omega
      rw [arch_x86_core.mapping.read_low_page_loop1] at h0 ⊢
      simp only [hnot, ↓reduceIte, hload_leaf] at h0 ⊢; exact h0
    | succ m ih =>
      intro i chain cow hi hch h0
      have hgt : i > 0#usize := by change (0#usize).val < i.val; have : (0#usize).val = 0 := rfl; omega
      have hsub := usize_sub_ok i 1#usize (by have : (1#usize).val = 1 := rfl; omega)
      let i1 : Std.Usize := ⟨BitVec.ofNat _ (i.val - (1#usize).val)⟩
      have hi1_val : i1.val = m := by
        have hlt : i.val - (1#usize).val < 2 ^ System.Platform.numBits := by scalar_tac
        change (i.val - (1#usize).val) % 2 ^ System.Platform.numBits = m
        rw [Nat.mod_eq_of_lt hlt]; have : (1#usize).val = 1 := rfl; omega
      rw [arch_x86_core.mapping.read_low_page_loop1] at h0 ⊢
      simp only [hgt, ↓reduceIte, hsub, Std.bind_ok] at h0 ⊢
      rcases result_bind_eq_ok h0 with ⟨s, hget, h0⟩
      have hs_b := hch i1 (by omega) s hget
      rw [hget, Std.bind_ok, load_entry_rec_eq hinv0 hlu hbound hpde_k s hs_b.1 hs_b.2]
      rcases result_bind_eq_ok h0 with ⟨e, hld, h0⟩
      rw [hld, Std.bind_ok]
      rcases result_bind_eq_ok h0 with ⟨b, hpr, h0⟩
      rw [hpr, Std.bind_ok]
      cases b
      · exact h0
      · simp only [↓reduceIte] at h0 ⊢
        rcases result_bind_eq_ok h0 with ⟨b1, hwr, h0⟩
        rw [hwr, Std.bind_ok]
        cases b1
        · exact ih i1 chain true hi1_val (fun t ht => hch t (by omega)) h0
        · exact ih i1 chain cow hi1_val (fun t ht => hch t (by omega)) h0
  -- Prove `read_low_page_loop0` only stores valid recursive indices in `[786432, upper_slot)`
  have hdiv_page : (⟨BitVec.ofNat 64 (base.val + j * 4096)⟩ : Std.U64) / 4096#u64 =
      ok ⟨BitVec.ofNat 64 (base.val / 4096 + j)⟩ := by
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((4096#u64).bv != 0) = true := by decide
    simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
    change ((base.val + j * 4096) % 2 ^ 64) / 4096 = (base.val / 4096 + j) % 2 ^ 64
    rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]; omega
  have hcast_idx : UScalar.cast UScalarTy.Usize (⟨BitVec.ofNat 64 (base.val / 4096 + j)⟩ : Std.U64) = idxU := by
    apply UScalar.eq_of_val_eq; simp only [UScalar.cast_val_eq, hidx_val]
    change ((base.val / 4096 + j) % 2 ^ 64) % 2 ^ UScalarTy.Usize.numBits = base.val / 4096 + j
    have hlt64 : base.val / 4096 + j < 2 ^ 64 := by omega
    have hlt_u : base.val / 4096 + j < 2 ^ UScalarTy.Usize.numBits := by
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
    rw [Nat.mod_eq_of_lt hlt64, Nat.mod_eq_of_lt hlt_u]
  have hparent_bounds : ∀ (epp p p' : Std.Usize),
      epp.val = EntryModel.epp E →
      p.val < (if EntryModel.isPae (E := E) then 787972 else 787456) →
      arch_x86_core.paging.parent_index_for_epp p epp = ok p' →
      786432 ≤ p'.val ∧ p'.val < (if EntryModel.isPae (E := E) then 787972 else 787456) := by
    intro epp p p' hepp hp_lt hpar
    unfold arch_x86_core.paging.parent_index_for_epp arch_x86_core.paging.PAGE_TABLE_BASE_IDX at hpar
    have hepp_ne : epp.val ≠ 0 := by rw [hepp]; unfold EntryModel.epp; split_ifs <;> omega
    have hdiv : (p / epp : Result Std.Usize) = ok ⟨BitVec.ofNat _ (p.val / epp.val)⟩ := by
      simp only [HDiv.hDiv, UScalar.div]
      have hneb : (epp.bv != 0) = true := by
        simp only [bne_iff_ne, ne_eq]; intro h0; exact hepp_ne (congrArg BitVec.toNat h0)
      simp only [hneb, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
      change p.val / epp.val = (p.val / epp.val) % 2 ^ UScalarTy.Usize.numBits
      have hlt : p.val / epp.val < 2 ^ UScalarTy.Usize.numBits := by
        have := p.hBounds; exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) this
      exact (Nat.mod_eq_of_lt hlt).symm
    rw [hdiv, Std.bind_ok] at hpar
    let qU : Std.Usize := ⟨BitVec.ofNat _ (p.val / epp.val)⟩
    have hq_val : qU.val = p.val / epp.val := by
      have hlt : p.val / epp.val < 2 ^ UScalarTy.Usize.numBits :=
        Nat.lt_of_le_of_lt (Nat.div_le_self _ _) p.hBounds
      change (p.val / epp.val) % 2 ^ UScalarTy.Usize.numBits = p.val / epp.val
      exact Nat.mod_eq_of_lt hlt
    have hadd : (786432#usize + qU : Result Std.Usize) =
        ok ⟨BitVec.ofNat _ (786432 + p.val / epp.val)⟩ := by
      have hle : (786432#usize).val + qU.val ≤ Std.Usize.max := by
        rw [hq_val]; have h1 : (786432#usize).val = 786432 := rfl
        cases hp : EntryModel.isPae (E := E) <;>
          (simp [hp, EntryModel.epp] at hepp hp_lt; scalar_tac)
      have h := usize_add_ok 786432#usize qU hle
      rw [hq_val] at h; exact h
    change (786432#usize + qU : Result Std.Usize) = ok p' at hpar
    rw [hadd] at hpar
    have hp'_eq : p' = ⟨BitVec.ofNat _ (786432 + p.val / epp.val)⟩ := Result.ok_injective hpar.symm
    rw [hp'_eq]
    have hval : (⟨BitVec.ofNat _ (786432 + p.val / epp.val)⟩ : Std.Usize).val = 786432 + p.val / epp.val := by
      have hdiv_le : p.val / epp.val ≤ p.val := Nat.div_le_self _ _
      have hlt : 786432 + p.val / epp.val < 2 ^ UScalarTy.Usize.numBits := by
        cases hp : EntryModel.isPae (E := E) <;>
          (simp [hp, EntryModel.epp] at hepp hp_lt; rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega))
      change (786432 + p.val / epp.val) % 2 ^ UScalarTy.Usize.numBits = 786432 + p.val / epp.val
      exact Nat.mod_eq_of_lt hlt
    rw [hval]
    cases hp : EntryModel.isPae (E := E) <;> (simp [hp, EntryModel.epp] at hepp hp_lt ⊢; rw [hepp]; omega)
  have hloop0_ok : ∀ (rem : Nat) (epp : Std.Usize) (chain : Std.Array Std.Usize 4#usize) (cnt p : Std.Usize),
      cnt.val + rem = 4 →
      epp.val = EntryModel.epp E →
      786432 ≤ p.val ∧ p.val < (if EntryModel.isPae (E := E) then 787972 else 787456) →
      (∀ t : Std.Usize, t.val < cnt.val → ∀ s, Array.index_usize chain t = ok s →
        786432 ≤ s.val ∧ s.val < (if EntryModel.isPae (E := E) then 787972 else 787456)) →
      ∀ chain1 count,
        arch_x86_core.mapping.read_low_page_loop0 epp chain cnt p = ok (chain1, count) →
        ∀ t : Std.Usize, t.val < count.val → ∀ s, Array.index_usize chain1 t = ok s →
          786432 ≤ s.val ∧ s.val < (if EntryModel.isPae (E := E) then 787972 else 787456) := by
    intro rem
    induction rem with
    | zero =>
      intro epp chain cnt p hcr _ _ hch chain1 count hres
      have hnot : ¬ (cnt < 4#usize) := by change ¬ (cnt.val < (4#usize).val); have : (4#usize).val = 4 := rfl; omega
      rw [arch_x86_core.mapping.read_low_page_loop0] at hres
      simp only [hnot, ↓reduceIte, Result.ok.injEq, Prod.mk.injEq] at hres
      rcases hres with ⟨rfl, rfl⟩; exact hch
    | succ rem ih =>
      intro epp chain cnt p hcr hepp hp_b hch chain1 count hres
      have hlt4 : cnt < 4#usize := by change cnt.val < (4#usize).val; have : (4#usize).val = 4 := rfl; omega
      rw [arch_x86_core.mapping.read_low_page_loop0] at hres
      simp only [hlt4, ↓reduceIte] at hres
      rcases spec_to_ok (Array.index_mut_usize_spec chain cnt (by scalar_tac)) with ⟨⟨_, back⟩, hmut, _, hback⟩
      have hadd1 := usize_add_ok cnt 1#usize (by scalar_tac)
      simp only [hmut, hadd1, Std.bind_ok] at hres
      let cnt1 : Std.Usize := ⟨BitVec.ofNat _ (cnt.val + (1#usize).val)⟩
      have hcnt1_val : cnt1.val = cnt.val + 1 := by
        have hlt : cnt.val + (1#usize).val < 2 ^ System.Platform.numBits := by scalar_tac
        change (cnt.val + (1#usize).val) % 2 ^ System.Platform.numBits = cnt.val + 1
        rw [Nat.mod_eq_of_lt hlt]; rfl
      have hch' : ∀ t : Std.Usize, t.val < cnt1.val → ∀ s, Array.index_usize (back p) t = ok s →
          786432 ≤ s.val ∧ s.val < (if EntryModel.isPae (E := E) then 787972 else 787456) := by
        intro t ht s hget
        subst hback
        have hlen4 : chain.length = 4 := by
          have := chain.property; have : (4#usize).val = 4 := rfl; simpa [Std.Array.length] using this
        have hlen4_set : (chain.set cnt p).length = 4 := by
          have := (chain.set cnt p).property; have : (4#usize).val = 4 := rfl; simpa [Std.Array.length] using this
        have ht_lt4 : t.val < 4 := by omega
        rcases spec_to_ok (Array.index_usize_spec (chain.set cnt p) t (by omega)) with ⟨s', hs', hval'⟩
        have hss : s = s' := Result.ok_injective (hget.symm.trans hs')
        subst hss
        have hval_bang : s = (chain.set cnt p).val[t.val]! := by
          have htl : t.val < (chain.set cnt p).val.length := by
            have := (chain.set cnt p).property; have : (4#usize).val = 4 := rfl; omega
          rw [hval', List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem htl]; rfl
        by_cases hteq : t.val = cnt.val
        · rw [hteq] at hval_bang
          have hset : (chain.set cnt p).val[cnt.val]! = p := by
            have hcl : cnt.val < chain.val.length := by
              have := chain.property; have : (4#usize).val = 4 := rfl; omega
            simp [Std.Array.set, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hcl]
          rw [hset] at hval_bang; subst hval_bang; exact hp_b
        · have ht_lt : t.val < cnt.val := by omega
          have hset : (chain.set cnt p).val[t.val]! = chain.val[t.val]! := by
            simp [Std.Array.set, List.getElem!_eq_getElem?_getD,
                  List.getElem?_set_ne (by omega : cnt.val ≠ t.val)]
          rw [hset] at hval_bang
          rcases spec_to_ok (Array.index_usize_spec chain t (by omega)) with ⟨s0, hs0, hval0⟩
          have hval0_bang : s0 = chain.val[t.val]! := by
            have htl0 : t.val < chain.val.length := by
              have := chain.property; have : (4#usize).val = 4 := rfl; omega
            rw [hval0, List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem htl0]; rfl
          have : s = s0 := by rw [hval_bang, ← hval0_bang]
          subst this; exact hch t ht_lt s hs0
      rcases result_bind_eq_ok hres with ⟨nxt, hpar, hres⟩
      have hnxt_b := hparent_bounds epp p nxt hepp hp_b.2 hpar
      by_cases hfix : nxt = p
      · simp only [hfix, ↓reduceIte, Result.ok.injEq, Prod.mk.injEq] at hres
        rcases hres with ⟨rfl, rfl⟩; exact hch'
      · simp only [hfix, ↓reduceIte] at hres
        exact ih epp (back p) cnt1 nxt (by omega) hepp hnxt_b hch' chain1 count hres
  unfold arch_x86_core.mapping.read_low_page at hres0 ⊢
  have hepp_ex : ∃ eppU : Std.Usize, (EntryModel.inst (E := E)).epp = ok eppU ∧ eppU.val = EntryModel.epp E := by
    refine ⟨_, EntryModel.epp_eq, ?_⟩
    simp [UScalar.ofNat]
  rcases hepp_ex with ⟨eppU, hepp_eq, hepp_val⟩
  have ha : arch_x86_core.arch_abi.mapping.UserPage.address ⟨BitVec.ofNat 64 (base.val + j * 4096)⟩ =
      ok ⟨BitVec.ofNat 64 (base.val + j * 4096)⟩ := rfl
  rw [hepp_eq, Std.bind_ok, ha, Std.bind_ok, hdiv_page, Std.bind_ok] at hres0 ⊢
  simp only [lift, Std.bind_ok, hcast_idx] at hres0 ⊢
  rcases result_bind_eq_ok hres0 with ⟨p, hpar, hres0⟩
  rw [hpar, Std.bind_ok]
  have hp_b := hparent_bounds eppU idxU p hepp_val (by
    cases hp : EntryModel.isPae (E := E) <;> (simp [hp]; omega)) hpar
  rcases result_bind_eq_ok hres0 with ⟨⟨chain1, count⟩, hlp0, hres0⟩
  rw [hlp0, Std.bind_ok]
  exact hloop1_eq count.val count chain1 false rfl
    (hloop0_ok 4 eppU (Array.repeat 4#usize 0#usize) 0#usize p (by simp) hepp_val hp_b
      (fun t ht => by have : (0#usize).val = 0 := rfl; omega) chain1 count hlp0) hres0

/-- `PageEntry.eq` always terminates and implies equality of `abstractPageEntry`. -/
private lemma pageEntry_eq_spec
    (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
    (ram : BitVec 64 → Nat → BitVec 64) (zeroFrame : BitVec 64) (zeroData : Nat → BitVec 64)
    (hframeEq : ∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
      arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2)))
    (e1 e2 : arch_x86_core.arch_ring0.page_entry.PageEntry) :
    ∃ b : Bool,
      arch_x86_core.arch_ring0.page_entry.PageEntry.Insts.CoreCmpPartialEqPageEntry.eq e1 e2 = ok b ∧
      (b = true →
        Ring0Refinement.abstractPageEntry frameVal attrExec ram zeroFrame zeroData e1 =
        Ring0Refinement.abstractPageEntry frameVal attrExec ram zeroFrame zeroData e2) := by
  have hmap_eq : ∀ m1 m2 : arch_x86_core.arch_ring0.page_entry.Mapping,
      ∃ b : Bool,
        arch_x86_core.arch_ring0.page_entry.Mapping.Insts.CoreCmpPartialEqMapping.eq m1 m2 = ok b ∧
        (b = true →
          m1.attributes = m2.attributes ∧
          ((∃ f1 f2, m1.backing = .Owned f1 ∧ m2.backing = .Owned f2 ∧ frameVal f1 = frameVal f2) ∨
           (∃ f1 f2, m1.backing = .Borrowed f1 ∧ m2.backing = .Borrowed f2 ∧ frameVal f1 = frameVal f2))) := by
    intro ⟨b1, a1⟩ ⟨b2, a2⟩
    unfold arch_x86_core.arch_ring0.page_entry.Mapping.Insts.CoreCmpPartialEqMapping.eq
           arch_x86_core.arch_ring0.page_entry.Backing.Insts.CoreCmpPartialEqBacking.eq
           arch_x86_core.arch_abi.mapping.Attributes.Insts.CoreCmpPartialEqAttributes.eq
    cases b1 with
    | Owned f1 =>
      cases b2 with
      | Owned f2 =>
        simp only [arch_x86_core.arch_ring0.page_entry.Backing.read_discriminant, ↓reduceIte, hframeEq, Std.bind_ok]
        by_cases hf : frameVal f1 = frameVal f2
        · simp only [hf, decide_true, ↓reduceIte]
          exact ⟨decide (a1 = a2), rfl, fun h => ⟨of_decide_eq_true h, Or.inl ⟨f1, f2, rfl, rfl, hf⟩⟩⟩
        · simp only [hf, decide_false, Bool.false_eq_true, ↓reduceIte]
          exact ⟨false, rfl, fun h => absurd h (by decide)⟩
      | Borrowed f2 =>
        simp only [arch_x86_core.arch_ring0.page_entry.Backing.read_discriminant]
        exact ⟨false, by simp, fun h => absurd h (by decide)⟩
    | Borrowed f1 =>
      cases b2 with
      | Owned f2 =>
        simp only [arch_x86_core.arch_ring0.page_entry.Backing.read_discriminant]
        exact ⟨false, by simp, fun h => absurd h (by decide)⟩
      | Borrowed f2 =>
        simp only [arch_x86_core.arch_ring0.page_entry.Backing.read_discriminant, ↓reduceIte, hframeEq, Std.bind_ok]
        by_cases hf : frameVal f1 = frameVal f2
        · simp only [hf, decide_true, ↓reduceIte]
          exact ⟨decide (a1 = a2), rfl, fun h => ⟨of_decide_eq_true h, Or.inr ⟨f1, f2, rfl, rfl, hf⟩⟩⟩
        · simp only [hf, decide_false, Bool.false_eq_true, ↓reduceIte]
          exact ⟨false, rfl, fun h => absurd h (by decide)⟩
  unfold arch_x86_core.arch_ring0.page_entry.PageEntry.Insts.CoreCmpPartialEqPageEntry.eq
  cases e1 with
  | Absent =>
    cases e2 <;> simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant]
  | Intercepted =>
    cases e2 <;> simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant]
  | NoAccess m1 =>
    cases e2 with
    | NoAccess m2 =>
      rcases hmap_eq m1 m2 with ⟨b, hb, himp⟩
      refine ⟨b, by simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant, hb], fun hbt => ?_⟩
      rcases himp hbt with ⟨ha, ⟨f1, f2, hb1, hb2, hf⟩ | ⟨f1, f2, hb1, hb2, hf⟩⟩ <;>
        simp [Ring0Refinement.abstractPageEntry, ha, hb1, hb2, hf]
    | _ => simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant]
  | ReadOnly m1 =>
    cases e2 with
    | ReadOnly m2 =>
      rcases hmap_eq m1 m2 with ⟨b, hb, himp⟩
      refine ⟨b, by simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant, hb], fun hbt => ?_⟩
      rcases himp hbt with ⟨ha, ⟨f1, f2, hb1, hb2, hf⟩ | ⟨f1, f2, hb1, hb2, hf⟩⟩ <;>
        simp [Ring0Refinement.abstractPageEntry, ha, hb1, hb2, hf]
    | _ => simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant]
  | Writable m1 =>
    cases e2 with
    | Writable m2 =>
      rcases hmap_eq m1 m2 with ⟨b, hb, himp⟩
      refine ⟨b, by simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant, hb], fun hbt => ?_⟩
      rcases himp hbt with ⟨ha, ⟨f1, f2, hb1, hb2, hf⟩ | ⟨f1, f2, hb1, hb2, hf⟩⟩ <;>
        simp [Ring0Refinement.abstractPageEntry, ha, hb1, hb2, hf]
    | _ => simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant]
  | CopyOnWrite m1 =>
    cases e2 with
    | CopyOnWrite m2 =>
      rcases hmap_eq m1 m2 with ⟨b, hb, himp⟩
      refine ⟨b, by simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant, hb], fun hbt => ?_⟩
      rcases himp hbt with ⟨ha, ⟨f1, f2, hb1, hb2, hf⟩ | ⟨f1, f2, hb1, hb2, hf⟩⟩ <;>
        simp [Ring0Refinement.abstractPageEntry, ha, hb1, hb2, hf]
    | _ => simp [arch_x86_core.arch_ring0.page_entry.PageEntry.read_discriminant]

private lemma editRange_zeroData (s : ArchAbiSpec.State Unit (Nat → BitVec 64))
    (va : BitVec 64) (m : Nat) (op : ArchAbiSpec.Edit) :
    (ArchAbiSpec.editRange s va m op).zeroData = s.zeroData := by
  induction m with
  | zero => rfl
  | succ m ih => simpa [ArchAbiSpec.editRange, ArchAbiSpec.editPage] using ih

private lemma editRange_spaces_outside (s : ArchAbiSpec.State Unit (Nat → BitVec 64))
    (va : BitVec 64) (m : Nat) (op : ArchAbiSpec.Edit) (a : BitVec 64)
    (hne : ∀ t < m, a ≠ va + BitVec.ofNat 64 (t * 4096)) :
    (ArchAbiSpec.editRange s va m op).spaces () a = s.spaces () a := by
  induction m with
  | zero => rfl
  | succ m ih =>
    simp only [ArchAbiSpec.editRange, ArchAbiSpec.editPage]
    have hm : a ≠ va + BitVec.ofNat 64 (m * 4096) := hne m (by omega)
    simp only [hm, and_false, ↓reduceIte]
    exact ih (fun t ht => hne t (by omega))

private lemma editRange_const_eq_mapRange (s : ArchAbiSpec.State Unit (Nat → BitVec 64))
    (va : BitVec 64) (m : Nat) (op : ArchAbiSpec.Edit)
    (src tgt : ArchAbiSpec.PageState (Nat → BitVec 64))
    (hbound : va.toNat + m * 4096 < 2 ^ 64)
    (hall : ∀ t < m, s.spaces () (va + BitVec.ofNat 64 (t * 4096)) = src)
    (htgt : tgt = ArchAbiSpec.applyEdit s.zeroData op src) :
    ArchAbiSpec.mapRange s va m (fun _ => tgt) = ArchAbiSpec.editRange s va m op := by
  induction m with
  | zero => rfl
  | succ m ih =>
    simp only [ArchAbiSpec.mapRange, ArchAbiSpec.editRange]
    have hlt3 : va.toNat + m * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt (by omega) hbound
    rw [ih hlt3 (fun t ht => hall t (by omega))]
    unfold ArchAbiSpec.setPage ArchAbiSpec.editPage
    congr 1; funext u a; cases u
    have hact : (ArchAbiSpec.editRange s va m op).active = () := rfl
    rw [hact]
    by_cases ha : a = va + BitVec.ofNat 64 (m * 4096)
    · subst ha; simp only [true_and, ↓reduceIte, editRange_zeroData]
      rw [editRange_spaces_outside s va m op _ (fun t ht heq => by
        have htn := congrArg BitVec.toNat heq
        have hlt1 : m * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.le_add_left _ _) hlt3
        have hlt4 : va.toNat + t * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt (by omega) hlt3
        have hlt2 : t * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.le_add_left _ _) hlt4
        rw [BitVec.toNat_add, BitVec.toNat_add, BitVec.toNat_ofNat, BitVec.toNat_ofNat,
            Nat.mod_eq_of_lt hlt1, Nat.mod_eq_of_lt hlt2,
            Nat.mod_eq_of_lt hlt3, Nat.mod_eq_of_lt hlt4] at htn
        omega), hall m (by omega), htgt]
    · simp only [ha, and_false, ↓reduceIte]

private lemma editRange_noop_eq (s : ArchAbiSpec.State Unit (Nat → BitVec 64))
    (va : BitVec 64) (m : Nat) (op : ArchAbiSpec.Edit)
    (hbound : va.toNat + m * 4096 < 2 ^ 64)
    (hall : ∀ t < m, ArchAbiSpec.applyEdit s.zeroData op (s.spaces () (va + BitVec.ofNat 64 (t * 4096))) =
      s.spaces () (va + BitVec.ofNat 64 (t * 4096))) :
    s = ArchAbiSpec.editRange s va m op := by
  induction m with
  | zero => rfl
  | succ m ih =>
    simp only [ArchAbiSpec.editRange]
    have hlt3 : va.toNat + m * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt (by omega) hbound
    rw [← ih hlt3 (fun t ht => hall t (by omega))]
    rcases s with ⟨act, sp, sr, sh, zd⟩; cases act
    unfold ArchAbiSpec.editPage; dsimp only at hall ⊢
    congr 1; funext u a; cases u
    by_cases ha : a = va + BitVec.ofNat 64 (m * 4096)
    · subst ha; simp only [true_and, ↓reduceIte]; exact (hall m (by omega)).symm
    · simp only [ha, and_false, ↓reduceIte]

/-- Helper: for any mapped `PageEntry` (`NoAccess` / `ReadOnly` / `Writable` / `CopyOnWrite`)
    and `op ∈ {Protect p e, Discard}`, computes `nextPe` with `copy = false` and proves
    both abstract equivalence and one `edit_loop_loop` step. -/
private lemma edit_loop_mapped_step {E : Type} [EntryModel E]
    (c : arch_x86_core.core_state.Core (GenericHw E))
    (base pPage : arch_x86_core.arch_abi.mapping.UserPage)
    (count completed remU run comp1 : Std.Usize)
    (op : arch_x86_core.arch_abi.mapping.Edit)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (curPe : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (m : arch_x86_core.arch_ring0.page_entry.Mapping)
    (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
    (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes)
    (ram : BitVec 64 → Nat → BitVec 64) (zeroFrame : BitVec 64) (zeroData : Nat → BitVec 64)
    (hop_pd : (∃ p e, op = .Protect p e) ∨ op = .Discard)
    (hlt_u : completed < count)
    (hoff : arch_x86_core.arch_abi.mapping.UserPage.offset base completed = ok (core.result.Result.Ok pPage))
    (hsub_rem : count - completed = ok remU)
    (hrr : (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
      (GenericHw.hardwareInst E)).read_run c pPage remU = ok (core.result.Result.Ok (curPe, run), c))
    (hadd_comp : completed + run = ok comp1)
    (hmapped : arch_x86_core.arch_ring0.mapping.mapped curPe = ok (some m))
    (hcur_m : curPe = .NoAccess m ∨ curPe = .ReadOnly m ∨ curPe = .Writable m ∨ curPe = .CopyOnWrite m)
    (hzf_val : frameVal zf = zeroFrame)
    (hframeEq : ∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
      arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2)))
    (hwithExec : ∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
    (hsetExec_exec : ∀ a e, attrExec (setExec a e) = e)
    (hnoCow : ∀ m', curPe = .CopyOnWrite m' → ∀ f, m'.backing = .Borrowed f → frameVal f = zeroFrame) :
    ∃ nextPe : arch_x86_core.arch_ring0.page_entry.PageEntry,
      Ring0Refinement.abstractPageEntry frameVal attrExec ram zeroFrame zeroData nextPe =
      ArchAbiSpec.applyEdit zeroData (Ring0Refinement.abstractEdit op)
        (Ring0Refinement.abstractPageEntry frameVal attrExec ram zeroFrame zeroData curPe) ∧
      ∀ c_fill,
        (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
          (GenericHw.hardwareInst E)).fill c pPage run nextPe =
          ok (core.result.Result.Ok (), c_fill) →
        arch_x86_core.arch_ring0.mapping.edit_loop_loop
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
          c base count op zf completed =
        arch_x86_core.arch_ring0.mapping.edit_loop_loop
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
          c_fill base count op zf comp1 := by
  have hprot_ne : ∀ p1 p2 : arch_x86_core.arch_abi.mapping.Protection,
      core.cmp.PartialEq.ne.trait_default
        arch_x86_core.arch_abi.mapping.Protection.Insts.CoreCmpPartialEqProtection p1 p2 =
      ok (match p1, p2 with
          | .None, .None | .ReadOnly, .ReadOnly | .ReadWrite, .ReadWrite => false
          | _, _ => true) := by
    intro p1 p2; cases p1 <;> cases p2 <;>
      simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
            arch_x86_core.arch_abi.mapping.Protection.Insts.CoreCmpPartialEqProtection.eq,
            arch_x86_core.arch_abi.mapping.Protection.read_discriminant]
  dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hrr
  have hne_f_eq : ∀ f, frameVal f = zeroFrame →
      core.cmp.PartialEq.ne.trait_default
        arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame f zf = ok false := by
    intro f hf
    simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hframeEq, hf, hzf_val]
  rcases hop_pd with ⟨p, e, rfl⟩ | rfl
  · let a1 := setExec m.attributes e
    cases p with
    | None =>
      refine ⟨.NoAccess { backing := m.backing, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
      · rcases hcur_m with rfl | rfl | rfl | rfl <;> (cases hb : m.backing <;>
          (simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                 Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]; try (split_ifs <;> rfl)))
      · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
        rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
        rcases hcur_m with rfl | rfl | rfl | rfl
        · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hfill_eq, hadd_comp]
        · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hfill_eq, hadd_comp]
        · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hfill_eq, hadd_comp]
        · cases hb : m.backing with
          | Owned f =>
            rw [hb] at hfill_eq
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hfill_eq, hadd_comp]
          | Borrowed f =>
            rw [hb] at hfill_eq
            have hne0 := hne_f_eq f (hnoCow m rfl f hb)
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hne0, hfill_eq, hadd_comp]
    | ReadOnly =>
      refine ⟨.ReadOnly { backing := m.backing, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
      · rcases hcur_m with rfl | rfl | rfl | rfl <;> (cases hb : m.backing <;>
          (simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                 Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]; try (split_ifs <;> rfl)))
      · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
        rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
        rcases hcur_m with rfl | rfl | rfl | rfl
        · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hfill_eq, hadd_comp]
        · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hfill_eq, hadd_comp]
        · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hfill_eq, hadd_comp]
        · cases hb : m.backing with
          | Owned f =>
            rw [hb] at hfill_eq
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hfill_eq, hadd_comp]
          | Borrowed f =>
            rw [hb] at hfill_eq
            have hne0 := hne_f_eq f (hnoCow m rfl f hb)
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hne0, hfill_eq, hadd_comp]
    | ReadWrite =>
      cases hb : m.backing with
      | Owned f =>
        rcases hcur_m with rfl | rfl | rfl | rfl
        · refine ⟨.CopyOnWrite { backing := .Owned f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
          · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                  Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]
          · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
            rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hfill_eq, hadd_comp]
        · refine ⟨.CopyOnWrite { backing := .Owned f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
          · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                  Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]
          · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
            rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hfill_eq, hadd_comp]
        · by_cases hfz : frameVal f = zeroFrame
          · refine ⟨.CopyOnWrite { backing := .Owned f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
            · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                    Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]
            · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
              rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
              simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb,
                    arch_x86_core.arch_ring0.page_entry.Backing.frame, hframeEq, hzf_val, hfz,
                    hfill_eq, hadd_comp]
          · refine ⟨.Writable { backing := .Owned f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
            · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                    Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]
            · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
              rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
              simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb,
                    arch_x86_core.arch_ring0.page_entry.Backing.frame, hframeEq, hzf_val, hfz,
                    hfill_eq, hadd_comp]
        · refine ⟨.CopyOnWrite { backing := .Owned f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
          · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                  Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, a1, hsetExec_exec]
          · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
            rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
            simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb, hfill_eq, hadd_comp]
      | Borrowed f =>
        by_cases hfz : frameVal f = zeroFrame
        · refine ⟨.CopyOnWrite { backing := .Borrowed f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
          · rcases hcur_m with rfl | rfl | rfl | rfl <;>
              simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                    Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, hfz, a1, hsetExec_exec]
          · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
            rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
            rcases hcur_m with rfl | rfl | rfl | rfl <;>
              simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb,
                    arch_x86_core.arch_ring0.page_entry.Backing.frame, hframeEq, hzf_val, hfz,
                    hfill_eq, hadd_comp]
        · refine ⟨.Writable { backing := .Borrowed f, attributes := a1 }, ?_, fun c_fill hfill_eq => ?_⟩
          · rcases hcur_m with rfl | rfl | rfl | rfl
            · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                    Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, hfz, a1, hsetExec_exec]
            · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                    Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, hfz, a1, hsetExec_exec]
            · simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
                    Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit, hb, hfz, a1, hsetExec_exec]
            · exact absurd (hnoCow m rfl f hb) hfz
          · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
            rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
            rcases hcur_m with rfl | rfl | rfl | rfl
            · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb,
                    arch_x86_core.arch_ring0.page_entry.Backing.frame, hframeEq, hzf_val, hfz,
                    hfill_eq, hadd_comp]
            · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb,
                    arch_x86_core.arch_ring0.page_entry.Backing.frame, hframeEq, hzf_val, hfz,
                    hfill_eq, hadd_comp]
            · simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hwithExec, hprot_ne, a1, hb,
                    arch_x86_core.arch_ring0.page_entry.Backing.frame, hframeEq, hzf_val, hfz,
                    hfill_eq, hadd_comp]
            · exact absurd (hnoCow m rfl f hb) hfz
  · -- `Discard`
    rcases hcur_m with rfl | rfl | rfl | rfl
    · refine ⟨.NoAccess { backing := .Borrowed zf, attributes := m.attributes }, ?_, fun c_fill hfill_eq => ?_⟩
      · cases hb : m.backing <;> (simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
          ArchAbiSpec.applyEdit, hb, hzf_val]; try (split_ifs <;> rfl))
      · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
        rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
        simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hfill_eq, hadd_comp]
    · refine ⟨.ReadOnly { backing := .Borrowed zf, attributes := m.attributes }, ?_, fun c_fill hfill_eq => ?_⟩
      · cases hb : m.backing <;> (simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
          ArchAbiSpec.applyEdit, hb, hzf_val]; try (split_ifs <;> rfl))
      · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
        rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
        simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hfill_eq, hadd_comp]
    · refine ⟨.CopyOnWrite { backing := .Borrowed zf, attributes := m.attributes }, ?_, fun c_fill hfill_eq => ?_⟩
      · cases hb : m.backing <;> (simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
          ArchAbiSpec.applyEdit, hb, hzf_val]; try (split_ifs <;> rfl))
      · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
        rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
        simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hfill_eq, hadd_comp]
    · refine ⟨.CopyOnWrite { backing := .Borrowed zf, attributes := m.attributes }, ?_, fun c_fill hfill_eq => ?_⟩
      · cases hb : m.backing <;> (simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit,
          ArchAbiSpec.applyEdit, hb, hzf_val]; try (split_ifs <;> rfl))
      · dsimp only [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings] at hfill_eq
        rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
        simp [hlt_u, hoff, hsub_rem, hrr, hmapped, hfill_eq, hadd_comp]

private lemma addr_ne_of_range (base count completed run j t : Nat)
    (hlo : base + count * 4096 ≤ 3221225472)
    (hrun : completed + run ≤ count) (hj1 : completed + run ≤ j) (hj2 : j < count) (ht : t < run) :
    BitVec.ofNat 64 (base + j * 4096) ≠
      BitVec.ofNat 64 (base + completed * 4096) + BitVec.ofNat 64 (t * 4096) := by
  have hle1 : base + j * 4096 ≤ 3221225472 :=
    Nat.le_trans (Nat.add_le_add_left (Nat.mul_le_mul_right 4096 (Nat.le_of_lt hj2)) base) hlo
  have hle2 : base + completed * 4096 ≤ 3221225472 :=
    Nat.le_trans (Nat.add_le_add_left (Nat.mul_le_mul_right 4096 (Nat.le_trans (Nat.le_add_right _ _) hrun)) base) hlo
  have hle3 : t * 4096 ≤ 3221225472 :=
    Nat.le_trans (Nat.le_add_left _ base)
      (Nat.le_trans (Nat.add_le_add_left (Nat.mul_le_mul_right 4096 (Nat.le_trans (Nat.le_of_lt ht) (Nat.le_trans (Nat.le_add_left _ _) hrun))) base) hlo)
  have hle4 : base + completed * 4096 + t * 4096 ≤ 3221225472 := by
    rw [Nat.add_assoc, ← Nat.add_mul]
    exact Nat.le_trans (Nat.add_le_add_left (Nat.mul_le_mul_right 4096 (Nat.le_trans (Nat.add_le_add_left (Nat.le_of_lt ht) _) hrun)) base) hlo
  have h264 : 3221225472 < 2 ^ 64 := by
    have h10 : (2 : Nat) ^ 10 = 1024 := rfl
    have h20 : (2 : Nat) ^ 20 = 1048576 := by rw [show 20 = 10 + 10 by rfl, Nat.pow_add, h10]
    have h32 : (2 : Nat) ^ 32 = 4294967296 := by
      rw [show 32 = 20 + 10 + 2 by rfl, Nat.pow_add, Nat.pow_add, h20, h10]
    exact Nat.lt_of_lt_of_le (by omega : 3221225472 < 4294967296)
      (by rw [← h32]; exact Nat.pow_le_pow_right (by omega) (by omega))
  have hlt1 : base + j * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt hle1 h264
  have hlt2 : base + completed * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt hle2 h264
  have hlt3 : t * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt hle3 h264
  have hlt4 : base + completed * 4096 + t * 4096 < 2 ^ 64 := Nat.lt_of_le_of_lt hle4 h264
  intro heq
  have htn := congrArg BitVec.toNat heq
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, BitVec.toNat_ofNat, BitVec.toNat_ofNat,
      Nat.mod_eq_of_lt hlt1, Nat.mod_eq_of_lt hlt2, Nat.mod_eq_of_lt hlt3, Nat.mod_eq_of_lt hlt4] at htn
  clear heq h264 hlt1 hlt2 hlt3 hlt4
  omega

/-- Standalone concrete strong induction for `arch_ring0.mapping.edit_loop_loop` on
    `Protect` and `Discard` over `Core (GenericHw E)` (shared by both branches!). -/
private lemma edit_loop_multi_leaf {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (count : Std.Usize)
    (op : arch_x86_core.arch_abi.mapping.Edit)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
    (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes)
    (hop_pd : (∃ p e, op = .Protect p e) ∨ op = .Discard)
    (hinv : GenericInv ctx.hw)
    (halign : base.val % 4096 = 0)
    (hbase_nz : 4096 ≤ base.val)
    (hlo : base.val + count.val * 4096 ≤ 3221225472)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hzf_val : frameVal zf = ctx.hw.zeroFrame)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hframeEq : ∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
      arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2)))
    (hwithExec : ∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
    (hsetExec_exec : ∀ a e, attrExec (setExec a e) = e)
    (hpde_p : ∀ i < count.val,
      EntryModel.isPresent (userPde ctx.hw (base.val / 4096 + i)) = true)
    (hpde_w : ∀ i < count.val,
      (userPde ctx.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true → ∀ i < count.val,
      X86.PageWalk.present64 (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
    (hread_low : ∀ i < count.val,
      ∃ curPe,
        arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
          ctx.hw zf ⟨BitVec.ofNat 64 (base.val + i * 4096)⟩ = ok (core.result.Result.Ok curPe) ∧
        (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (base.val + i * 4096)) =
          Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe ∧
        (∀ m, curPe = .CopyOnWrite m → ∀ f, m.backing = .Borrowed f → frameVal f = ctx.hw.zeroFrame))
    (hout_refs : ∀ i < count.val,
      let raw := ctx.hw.ram (leafPtFrame ctx.hw (base.val / 4096 + i)) (leafPtIdx E (base.val / 4096 + i))
      (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
        !((raw &&& 0x800#64) != 0#64)) = true →
       1 + count.val < ctx.hw.refs (EntryModel.frameOf E raw)))
    (hrefs_room : ∀ f, ctx.hw.refs f + count.val < 2 ^ 32)
    (henc_all : ∀ i < count.val, ∀ (pe : arch_x86_core.arch_ring0.page_entry.PageEntry),
      ∃ newE : E,
        (∀ c : arch_x86_core.core_state.Core (GenericHw E),
          c.state = ctx.state → c.hw.zeroFrame = ctx.hw.zeroFrame →
          arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
            ⟨BitVec.ofNat 64 (base.val + i * 4096)⟩ pe = ok (core.result.Result.Ok newE)) ∧
        decodeLeafPte ctx.hw (EntryModel.toRaw newE) =
          Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe ∧
        (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
          EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx.hw j) ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx.hw.rootFrame ∧
        ctx.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw newE)) = false ∧
        (EntryModel.isPae (E := E) = true →
          X86.PageWalk.frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE))) :
    ∀ (rem : Nat) (completed : Std.Usize) (c : arch_x86_core.core_state.Core (GenericHw E)),
      completed.val + rem = count.val →
      LeafUpdated ctx (base.val / 4096) completed.val c →
      (∀ j, completed.val ≤ j → j < count.val →
        (absGenericHw c.hw).spaces () (BitVec.ofNat 64 (base.val + j * 4096)) =
        (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (base.val + j * 4096))) →
      (absGenericHw c.hw).zeroData = (absGenericHw ctx.hw).zeroData →
      ∃ c_end,
        arch_x86_core.arch_ring0.mapping.edit_loop_loop
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
          c base count op zf completed =
          ok (core.result.Result.Ok (), c_end) ∧
        GenericInv c_end.hw.maskUserTlb ∧
        absGenericHw c_end.hw =
          ArchAbiSpec.editRange (absGenericHw c.hw)
            (BitVec.ofNat 64 (base.val + completed.val * 4096)) rem
            (Ring0Refinement.abstractEdit op) := by
  have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hlu_mono : ∀ {k1 k2 : Nat} {c : arch_x86_core.core_state.Core (GenericHw E)},
      k1 ≤ k2 → LeafUpdated ctx (base.val / 4096) k1 c →
      LeafUpdated ctx (base.val / 4096) k2 c := fun hle hlu =>
    { hlu with
      ram_other := fun f i h => hlu.ram_other f i (fun j hj => h j (by omega))
      refs_lo := fun f => by have := hlu.refs_lo f; omega
      refs_hi := fun f => by have := hlu.refs_hi f; omega }
  intro rem
  induction rem using Nat.strongRecOn with
  | ind rem ih =>
    intro completed c hcr hlu hsp_untouched hzd_c
    cases rem with
    | zero =>
      have hge : ¬ (completed < count) := by change ¬ (completed.val < count.val); omega
      refine ⟨c, ?_, hlu.inv_hi, rfl⟩
      rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]; simp [hge]
    | succ rem' =>
      have hlt : completed.val < count.val := by omega
      have hlt_u : completed < count := hlt
      have hcomp_bound : base.val + completed.val * 4096 < 3221225472 := by
        have : completed.val * 4096 + 4096 ≤ count.val * 4096 := by
          have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hlt)
          simpa [Nat.succ_mul] using this
        omega
      have hoff := userPage_offset_k base completed halign hcomp_bound
      let pPage : arch_x86_core.arch_abi.mapping.UserPage := ⟨BitVec.ofNat 64 (base.val + completed.val * 4096)⟩
      have hpPage_val : pPage.val = base.val + completed.val * 4096 := by
        change (base.val + completed.val * 4096) % 2 ^ 64 = base.val + completed.val * 4096
        exact Nat.mod_eq_of_lt (by omega)
      have hpPage_align : pPage.val % 4096 = 0 := by rw [hpPage_val]; omega
      have hsub_rem := usize_sub_ok count completed (by omega)
      let remU : Std.Usize := ⟨BitVec.ofNat _ (count.val - completed.val)⟩
      have hremU_val : remU.val = count.val - completed.val := by
        have hlt_b : count.val - completed.val < 2 ^ System.Platform.numBits := by scalar_tac
        change (count.val - completed.val) % 2 ^ System.Platform.numBits = count.val - completed.val
        exact Nat.mod_eq_of_lt hlt_b
      rcases hread_low completed.val hlt with ⟨curPe, hrl0, hcur_abs0, hnoCow⟩
      have hrl_c : arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
          c.hw zf pPage = ok (core.result.Result.Ok curPe) :=
        read_low_page_leaf_eq base count.val completed.val completed.val zf
          hinv halign hlo (le_refl _) hlt hlu hpde_p hpde_w hpdpt_pw _ hrl0
      have hrr_loop : ∀ (k_rem : Nat) (cnt lim : Std.Usize),
          cnt.val + k_rem = lim.val → 1 ≤ cnt.val → completed.val + lim.val ≤ count.val →
          (∀ t < cnt.val,
            (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (base.val + (completed.val + t) * 4096)) =
            Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe) →
          ∃ run : Std.Usize,
            arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop
              (GenericHw.hardwareInst E) c.hw pPage zf curPe lim cnt =
              ok (core.result.Result.Ok (curPe, run)) ∧
            cnt.val ≤ run.val ∧ run.val ≤ lim.val ∧
            ∀ t < run.val,
              (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (base.val + (completed.val + t) * 4096)) =
              Ring0Refinement.abstractPageEntry frameVal attrExec
                ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe := by
        intro k_rem
        induction k_rem with
        | zero =>
          intro cnt lim hcl _ _ hall
          have hnot : ¬ (cnt < lim) := by change ¬ (cnt.val < lim.val); omega
          refine ⟨cnt, ?_, le_refl _, by omega, hall⟩
          rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop]
          simp [hnot]
        | succ k_rem ih_rr =>
          intro cnt lim hcl hcnt1 hlim_le hall
          have hlt_cl : cnt < lim := by change cnt.val < lim.val; omega
          have hcc_lt : completed.val + cnt.val < count.val := by omega
          have hoff_t := userPage_offset_k pPage cnt hpPage_align (by
            rw [hpPage_val]
            have : (completed.val + cnt.val) * 4096 + 4096 ≤ count.val * 4096 := by
              have := Nat.mul_le_mul_right 4096 (Nat.succ_le_of_lt hcc_lt)
              simpa [Nat.succ_mul] using this
            rw [Nat.add_mul] at this; omega)
          have haddr_t : pPage.val + cnt.val * 4096 = base.val + (completed.val + cnt.val) * 4096 := by
            rw [hpPage_val, Nat.add_mul]; omega
          rw [haddr_t] at hoff_t
          rcases hread_low (completed.val + cnt.val) hcc_lt with ⟨pe_t, hrl_t0, habs_t0, _⟩
          have hrl_tc : arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
              c.hw zf ⟨BitVec.ofNat 64 (base.val + (completed.val + cnt.val) * 4096)⟩ =
              ok (core.result.Result.Ok pe_t) :=
            read_low_page_leaf_eq base count.val completed.val (completed.val + cnt.val) zf
              hinv halign hlo (by omega) hcc_lt hlu hpde_p hpde_w hpdpt_pw _ hrl_t0
          rcases pageEntry_eq_spec frameVal attrExec ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData
              hframeEq pe_t curPe with ⟨beq, hbeq, hbeq_imp⟩
          cases beq
          · refine ⟨cnt, ?_, le_refl _, by omega, hall⟩
            rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop]
            simp only [hlt_cl, ↓reduceIte, hoff_t, Std.bind_ok, core.result.Result.Insts.CoreOpsTry.branch]
            have hrl_tc' : arch_x86_core.mapping.read_low_page (GenericHw.hardwareInst E).pagingEntryInst
                (GenericHw.hardwareInst E) c.hw zf ⟨BitVec.ofNat 64 (base.val + (completed.val + cnt.val) * 4096)⟩ =
                ok (core.result.Result.Ok pe_t) := hrl_tc
            rw [hrl_tc', Std.bind_ok]
            simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok, hbeq, Bool.false_eq_true, ↓reduceIte]
          · have hadd_c := usize_add_ok cnt 1#usize (by scalar_tac)
            let cnt1 : Std.Usize := ⟨BitVec.ofNat _ (cnt.val + (1#usize).val)⟩
            have hcnt1_val : cnt1.val = cnt.val + 1 := by
              have hlt_b : cnt.val + (1#usize).val < 2 ^ System.Platform.numBits := by scalar_tac
              change (cnt.val + (1#usize).val) % 2 ^ System.Platform.numBits = cnt.val + 1
              rw [Nat.mod_eq_of_lt hlt_b]; rfl
            have hall' : ∀ t < cnt1.val,
                (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (base.val + (completed.val + t) * 4096)) =
                Ring0Refinement.abstractPageEntry frameVal attrExec
                  ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe := by
              intro t ht
              by_cases htc : t = cnt.val
              · subst htc; exact habs_t0.trans (hbeq_imp rfl)
              · exact hall t (by omega)
            rcases ih_rr cnt1 lim (by omega) (by omega) hlim_le hall' with ⟨run, hrun_eq, hrun_lo, hrun_hi, hrun_all⟩
            refine ⟨run, ?_, by omega, hrun_hi, hrun_all⟩
            rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop]
            simp only [hlt_cl, ↓reduceIte, hoff_t, Std.bind_ok, core.result.Result.Insts.CoreOpsTry.branch]
            have hrl_tc' : arch_x86_core.mapping.read_low_page (GenericHw.hardwareInst E).pagingEntryInst
                (GenericHw.hardwareInst E) c.hw zf ⟨BitVec.ofNat 64 (base.val + (completed.val + cnt.val) * 4096)⟩ =
                ok (core.result.Result.Ok pe_t) := hrl_tc
            rw [hrl_tc', Std.bind_ok]
            simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok, hbeq, ↓reduceIte, hadd_c]
            exact hrun_eq
      have hread_run : ∃ run : Std.Usize,
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
            (GenericHw.hardwareInst E)).read_run c pPage remU =
            ok (core.result.Result.Ok (curPe, run), c) ∧
          1 ≤ run.val ∧ completed.val + run.val ≤ count.val ∧
          ∀ t < run.val,
            (absGenericHw c.hw).spaces () (BitVec.ofNat 64 (base.val + (completed.val + t) * 4096)) =
            Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe := by
        have hzf_c := zero_frame_leaf_eq zf hinv (by omega) (by omega)
          (fun j hj => hpde_p j (by omega)) hlu hzf
        have hlt_hi : ¬ (pPage >= 549755813888#u64) := by
          change ¬ (549755813888 ≤ pPage.val); rw [hpPage_val]; omega
        have hdiv4096 : (pPage / 4096#u64 : Result Std.U64) =
            ok ⟨BitVec.ofNat 64 (base.val / 4096 + completed.val)⟩ := by
          simp only [HDiv.hDiv, UScalar.div]
          have hne : ((4096#u64).bv != 0) = true := by decide
          simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
          change pPage.val / 4096 = (base.val / 4096 + completed.val) % 2 ^ 64
          rw [hpPage_val, Nat.mod_eq_of_lt (by omega)]; omega
        let idxU : Std.Usize := ⟨BitVec.ofNat _ (base.val / 4096 + completed.val)⟩
        have hidx_val : idxU.val = base.val / 4096 + completed.val := by
          have hlt_b : base.val / 4096 + completed.val < 2 ^ UScalarTy.Usize.numBits := by
            rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
          change (base.val / 4096 + completed.val) % 2 ^ UScalarTy.Usize.numBits = _
          exact Nat.mod_eq_of_lt hlt_b
        have hcast : UScalar.cast .Usize (⟨BitVec.ofNat 64 (base.val / 4096 + completed.val)⟩ : Std.U64) = idxU := by
          apply UScalar.eq_of_val_eq; simp only [UScalar.cast_val_eq, hidx_val]
          change ((base.val / 4096 + completed.val) % 2 ^ 64) % 2 ^ UScalarTy.Usize.numBits = _
          have hlt64 : base.val / 4096 + completed.val < 2 ^ 64 := by omega
          have hlt_u : base.val / 4096 + completed.val < 2 ^ UScalarTy.Usize.numBits := by
            rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
          rw [Nat.mod_eq_of_lt hlt64, Nat.mod_eq_of_lt hlt_u]
        have hrem_ok : ∀ (a b : Std.Usize), b.val ≠ 0 →
            ∃ r : Std.Usize, (a % b : Result Std.Usize) = ok r ∧ r.val = a.val % b.val := by
          intro a b hne; simp only [HMod.hMod, UScalar.rem]
          split_ifs with h0
          · exact ⟨_, rfl, rfl⟩
          · exfalso; apply h0; simp only [bne_iff_ne, ne_eq]; exact hne
        have hepp_gt : ∃ epp_u r diff : Std.Usize,
            (EntryModel.inst (E := E)).epp = ok epp_u ∧
            (idxU % epp_u : Result Std.Usize) = ok r ∧
            (epp_u - r : Result Std.Usize) = ok diff ∧
            1 ≤ diff.val := by
          cases hp : EntryModel.isPae (E := E)
          · have hepp_u : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
              rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
              simp [EntryModel.epp, hp]
            rcases hrem_ok idxU 1024#usize (by decide) with ⟨r, hr_eq, hr_v⟩
            have h1024 : (1024#usize).val = 1024 := rfl
            rw [h1024] at hr_v
            have hd := usize_sub_ok 1024#usize r (by omega)
            let diff : Std.Usize := ⟨BitVec.ofNat _ ((1024#usize).val - r.val)⟩
            have hdv : diff.val = 1024 - r.val := by
              have hlt_b : (1024#usize).val - r.val < 2 ^ System.Platform.numBits := by scalar_tac
              change ((1024#usize).val - r.val) % 2 ^ System.Platform.numBits = 1024 - r.val
              rw [Nat.mod_eq_of_lt hlt_b, h1024]
            exact ⟨1024#usize, r, diff, hepp_u, hr_eq, hd, by omega⟩
          · have hepp_u : (EntryModel.inst (E := E)).epp = ok 512#usize := by
              rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
              simp [EntryModel.epp, hp]
            rcases hrem_ok idxU 512#usize (by decide) with ⟨r, hr_eq, hr_v⟩
            have h512 : (512#usize).val = 512 := rfl
            rw [h512] at hr_v
            have hd := usize_sub_ok 512#usize r (by omega)
            let diff : Std.Usize := ⟨BitVec.ofNat _ ((512#usize).val - r.val)⟩
            have hdv : diff.val = 512 - r.val := by
              have hlt_b : (512#usize).val - r.val < 2 ^ System.Platform.numBits := by scalar_tac
              change ((512#usize).val - r.val) % 2 ^ System.Platform.numBits = 512 - r.val
              rw [Nat.mod_eq_of_lt hlt_b, h512]
            exact ⟨512#usize, r, diff, hepp_u, hr_eq, hd, by omega⟩
        rcases hepp_gt with ⟨epp_u, r, diff, hepp_u, hr_eq, hd_eq, hd_ge1⟩
        let lim := core.cmp.impls.OrdUsize.min remU diff
        have hlim_bounds : 1 ≤ lim.val ∧ lim.val ≤ remU.val := by
          dsimp only [lim, core.cmp.impls.OrdUsize.min]
          split_ifs with hlt_m
          · have : diff.val < remU.val := hlt_m; omega
          · omega
        rcases hrr_loop (lim.val - 1) 1#usize lim (by have : (1#usize).val = 1 := rfl; omega)
            (by decide) (by omega) (fun t ht => by
              have : t = 0 := by have : (1#usize).val = 1 := rfl; omega
              subst this; simpa using hcur_abs0)
          with ⟨run, hrun_eq, hrun_lo, hrun_hi, hrun_all⟩
        refine ⟨run, ?_, by have : (1#usize).val = 1 := rfl; omega, by omega, fun t ht => ?_⟩
        · unfold arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
                 arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run
          dsimp only
          have ha : arch_x86_core.arch_abi.mapping.UserPage.address pPage = ok pPage := rfl
          have hrl_c' : arch_x86_core.mapping.read_low_page (GenericHw.hardwareInst E).pagingEntryInst
              (GenericHw.hardwareInst E) c.hw zf pPage = ok (core.result.Result.Ok curPe) := hrl_c
          have hepp_u' : (GenericHw.hardwareInst E).pagingEntryInst.epp = ok epp_u := hepp_u
          rw [hzf_c, Std.bind_ok, ha, Std.bind_ok, hstart, Std.bind_ok]
          simp only [hlt_hi, ↓reduceIte, hrl_c', Std.bind_ok,
                     core.result.Result.Insts.CoreOpsTry.branch,
                     hepp_u', hdiv4096, lift, hcast, hr_eq, hd_eq]
          simp only [show core.cmp.impls.OrdUsize.min remU diff = lim from rfl, hrun_eq, Std.bind_ok]
        · rw [hsp_untouched (completed.val + t) (by omega) (by omega)]
          exact hrun_all t ht
      rcases hread_run with ⟨run, hrr, hrun_pos, hrun_le, hrun_abs⟩
      have hrr' : (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
            (GenericHw.hardwareInst E)).read_run c
            ⟨BitVec.ofNat 64 (base.val + completed.val * 4096)⟩
            ⟨BitVec.ofNat _ (count.val - completed.val)⟩ =
            ok (core.result.Result.Ok (curPe, run), c) := hrr
      have hadd_comp := usize_add_ok completed run (by scalar_tac)
      let comp1 : Std.Usize := ⟨BitVec.ofNat _ (completed.val + run.val)⟩
      have hcomp1_val : comp1.val = completed.val + run.val := by
        have hlt_b : completed.val + run.val < 2 ^ System.Platform.numBits := by scalar_tac
        change (completed.val + run.val) % 2 ^ System.Platform.numBits = completed.val + run.val
        exact Nat.mod_eq_of_lt hlt_b
      have hrem1_lt : (rem' + 1) - run.val < rem' + 1 := by omega
      have hsum_addr : BitVec.ofNat 64 (base.val + comp1.val * 4096) =
          BitVec.ofNat 64 (base.val + completed.val * 4096) + BitVec.ofNat 64 (run.val * 4096) := by
        rw [hcomp1_val, Nat.add_mul, ← Nat.add_assoc, BitVec.ofNat_add]
      have hrun_bound : (BitVec.ofNat 64 (base.val + completed.val * 4096)).toNat + run.val * 4096 < 2 ^ 64 := by
        rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
        have : (completed.val + run.val) * 4096 ≤ count.val * 4096 := Nat.mul_le_mul_right 4096 hrun_le
        rw [Nat.add_mul] at this; omega
      have hmapped_cases :
          ((curPe = .Absent ∨ curPe = .Intercepted) ∧ arch_x86_core.arch_ring0.mapping.mapped curPe = ok none) ∨
          (∃ m, (curPe = .NoAccess m ∨ curPe = .ReadOnly m ∨ curPe = .Writable m ∨ curPe = .CopyOnWrite m) ∧
                arch_x86_core.arch_ring0.mapping.mapped curPe = ok (some m)) := by
        cases curPe with
        | Absent => exact Or.inl ⟨Or.inl rfl, rfl⟩
        | Intercepted => exact Or.inl ⟨Or.inr rfl, rfl⟩
        | NoAccess m => exact Or.inr ⟨m, Or.inl rfl, rfl⟩
        | ReadOnly m => exact Or.inr ⟨m, Or.inr (Or.inl rfl), rfl⟩
        | Writable m => exact Or.inr ⟨m, Or.inr (Or.inr (Or.inl rfl)), rfl⟩
        | CopyOnWrite m => exact Or.inr ⟨m, Or.inr (Or.inr (Or.inr rfl)), rfl⟩
      rcases hmapped_cases with ⟨hcur_unmap, hmp_none⟩ | ⟨m, hcur_m, hmp_some⟩
      · have hlu1 : LeafUpdated ctx (base.val / 4096) comp1.val c := hlu_mono (by omega) hlu
        rcases ih ((rem' + 1) - run.val) hrem1_lt comp1 c (by omega) hlu1
            (fun j hj1 hj2 => hsp_untouched j (by omega) hj2) hzd_c
          with ⟨c_end, hloop_end, hinv_end, habs_end⟩
        refine ⟨c_end, ?_, hinv_end, ?_⟩
        · rw [arch_x86_core.arch_ring0.mapping.edit_loop_loop]
          have hrr_d : arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run
              (GenericHw.hardwareInst E) c
              ⟨BitVec.ofNat 64 (base.val + completed.val * 4096)⟩
              ⟨BitVec.ofNat System.Platform.numBits (count.val - completed.val)⟩ =
              ok (core.result.Result.Ok (curPe, run), c) := hrr'
          simp [hlt_u, hoff, hsub_rem, hrr_d, hmp_none, hadd_comp]
          exact hloop_end
        · rw [habs_end]
          have hsplit := ArchAbiSpec.editRange_add (absGenericHw c.hw)
            (BitVec.ofNat 64 (base.val + completed.val * 4096)) run.val ((rem' + 1) - run.val)
            (Ring0Refinement.abstractEdit op)
          have hsum : run.val + ((rem' + 1) - run.val) = rem' + 1 := by omega
          rw [hsum] at hsplit; rw [hsplit, hsum_addr]
          have hnoop : absGenericHw c.hw =
              ArchAbiSpec.editRange (absGenericHw c.hw)
                (BitVec.ofNat 64 (base.val + completed.val * 4096)) run.val
                (Ring0Refinement.abstractEdit op) := by
            refine editRange_noop_eq _ _ _ _ hrun_bound (fun t ht => ?_)
            have haddr_t : BitVec.ofNat 64 (base.val + completed.val * 4096) + BitVec.ofNat 64 (t * 4096) =
                BitVec.ofNat 64 (base.val + (completed.val + t) * 4096) := by
              rw [← BitVec.ofNat_add, Nat.add_assoc, ← Nat.add_mul]
            rw [haddr_t, hrun_abs t ht]
            rcases hcur_unmap with rfl | rfl <;>
              (rcases hop_pd with ⟨p, e, rfl⟩ | rfl <;>
                simp [Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit, ArchAbiSpec.applyEdit])
          rw [← hnoop]
      · rcases edit_loop_mapped_step c base pPage count completed remU run comp1 op zf curPe m
            frameVal attrExec setExec ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData
            hop_pd hlt_u hoff hsub_rem hrr' hadd_comp hmp_some hcur_m hzf_val hframeEq hwithExec
            hsetExec_exec hnoCow
          with ⟨nextPe, hnext_abs, hloop_step⟩
        rcases fill_leaf_range ctx c base count.val completed.val run nextPe zf znum
            frameVal attrExec hinv halign hbase_nz hlo (by omega) hlu hzf hznum hpde_p hpde_w hpdpt_pw
            hout_refs hrefs_room henc_all
          with ⟨c_fill, hfill_eq, hlu_fill, habs_fill⟩
        have hsp_fill : ∀ j, comp1.val ≤ j → j < count.val →
            (absGenericHw c_fill.hw).spaces () (BitVec.ofNat 64 (base.val + j * 4096)) =
            (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (base.val + j * 4096)) := by
          intro j hj1 hj2
          rw [habs_fill]
          have hnot_in : ∀ (s : ArchAbiSpec.State Unit (Nat → BitVec 64)) (va : BitVec 64) (cnt : Nat)
              (f : Nat → ArchAbiSpec.PageState (Nat → BitVec 64)) (a : BitVec 64),
              (∀ t < cnt, a ≠ va + BitVec.ofNat 64 (t * 4096)) →
              (ArchAbiSpec.mapRange s va cnt f).spaces () a = s.spaces () a := by
            intro s va cnt f a hne_all
            induction cnt with
            | zero => rfl
            | succ cnt ih_m =>
              simp only [ArchAbiSpec.mapRange, ArchAbiSpec.setPage]
              have hm : a ≠ va + BitVec.ofNat 64 (cnt * 4096) := hne_all cnt (by omega)
              simp only [hm, and_false, ↓reduceIte]
              exact ih_m (fun t ht => hne_all t (by omega))
          rw [hnot_in _ _ _ _ _ (fun t ht =>
            addr_ne_of_range base.val count.val completed.val run.val j t hlo hrun_le (by omega) hj2 ht)]
          exact hsp_untouched j (by omega) hj2
        have hzd_fill : (absGenericHw c_fill.hw).zeroData = (absGenericHw ctx.hw).zeroData := by
          rw [habs_fill]
          have hzd_mr : ∀ (s : ArchAbiSpec.State Unit (Nat → BitVec 64)) (va : BitVec 64) (cnt : Nat)
              (f : Nat → ArchAbiSpec.PageState (Nat → BitVec 64)),
              (ArchAbiSpec.mapRange s va cnt f).zeroData = s.zeroData := by
            intro s va cnt f; induction cnt with
            | zero => rfl
            | succ cnt ih_z => simpa [ArchAbiSpec.mapRange, ArchAbiSpec.setPage] using ih_z
          exact (hzd_mr _ _ _ _).trans hzd_c
        rcases ih ((rem' + 1) - run.val) hrem1_lt comp1 c_fill (by omega) (by rwa [hcomp1_val])
            hsp_fill hzd_fill
          with ⟨c_end, hloop_end, hinv_end, habs_end⟩
        refine ⟨c_end, (hloop_step c_fill hfill_eq).trans hloop_end, hinv_end, ?_⟩
        rw [habs_end, habs_fill]
        have hmr_er := editRange_const_eq_mapRange (absGenericHw c.hw) pPage.bv run.val
          (Ring0Refinement.abstractEdit op)
          (Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe)
          (Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData nextPe)
          hrun_bound
          (fun t ht => by
            have haddr_t : pPage.bv + BitVec.ofNat 64 (t * 4096) =
                BitVec.ofNat 64 (base.val + (completed.val + t) * 4096) := by
              change BitVec.ofNat 64 (base.val + completed.val * 4096) + BitVec.ofNat 64 (t * 4096) = _
              rw [← BitVec.ofNat_add, Nat.add_assoc, ← Nat.add_mul]
            rw [haddr_t]; exact hrun_abs t ht)
          (by rw [hzd_c]; exact hnext_abs)
        rw [hmr_er]
        have hsplit := ArchAbiSpec.editRange_add (absGenericHw c.hw)
          (BitVec.ofNat 64 (base.val + completed.val * 4096)) run.val ((rem' + 1) - run.val)
          (Ring0Refinement.abstractEdit op)
        have hsum : run.val + ((rem' + 1) - run.val) = rem' + 1 := by omega
        rw [hsum] at hsplit; rw [hsplit, hsum_addr]

/-- **Concrete Multi-Page `mapping.edit_mappings` Refinement (ALL 5 `EditOp`s:
    `ReserveZero`, `Protect`, `Discard`, `Intercept`, `Unmap`; Arbitrary `args.count`;
    ALL 3 Paging Modes; ZERO `hstep` Callback; ZERO `sorry`)**:
    Takes ONLY initial-state preconditions on `ctx.hw` and proves `edit_mappings` preserves
    `GenericInv`, flushes the TLB, and refines `ArchAbiSpec.editRange` for EVERY `EditOp`. -/
theorem edit_mappings_multi_concrete {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (args : arch_x86_core.mapping.Edit)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
    (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes)
    (hinv : GenericInv ctx.hw)
    (halign : args.page.val % 4096 = 0)
    (hbase_nz : 4096 ≤ args.page.val)
    (hlo : args.page.val + args.count.val * 4096 ≤ 3221225472)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hzf_val : frameVal zf = ctx.hw.zeroFrame)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hframeEq : ∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
      arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2)))
    (hwithExec : ∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
    (hsetExec_exec : ∀ a e, attrExec (setExec a e) = e)
    (hpde_p : ∀ i < args.count.val,
      EntryModel.isPresent (userPde ctx.hw (args.page.val / 4096 + i)) = true)
    (hpde_w : ∀ i < args.count.val,
      (userPde ctx.hw (args.page.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true → ∀ i < args.count.val,
      X86.PageWalk.present64 (ctx.hw.ram ctx.hw.rootFrame ((args.page.val / 4096 + i) / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame ((args.page.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
    (hread_low : ∀ i < args.count.val,
      ∃ curPe,
        arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
          ctx.hw zf ⟨BitVec.ofNat 64 (args.page.val + i * 4096)⟩ = ok (core.result.Result.Ok curPe) ∧
        (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (args.page.val + i * 4096)) =
          Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe ∧
        (∀ m, curPe = .CopyOnWrite m → ∀ f, m.backing = .Borrowed f → frameVal f = ctx.hw.zeroFrame))
    (hout_refs : ∀ i < args.count.val,
      let raw := ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096 + i)) (leafPtIdx E (args.page.val / 4096 + i))
      (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
        !((raw &&& 0x800#64) != 0#64)) = true →
       1 + args.count.val < ctx.hw.refs (EntryModel.frameOf E raw)))
    (hrefs_room : ∀ f, ctx.hw.refs f + args.count.val < 2 ^ 32)
    (henc_all : ∀ i < args.count.val, ∀ (pe : arch_x86_core.arch_ring0.page_entry.PageEntry),
      ∃ newE : E,
        (∀ c : arch_x86_core.core_state.Core (GenericHw E),
          c.state = ctx.state → c.hw.zeroFrame = ctx.hw.zeroFrame →
          arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
            ⟨BitVec.ofNat 64 (args.page.val + i * 4096)⟩ pe = ok (core.result.Result.Ok newE)) ∧
        decodeLeafPte ctx.hw (EntryModel.toRaw newE) =
          Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe ∧
        (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
          EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx.hw j) ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx.hw.rootFrame ∧
        ctx.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw newE)) = false ∧
        (EntryModel.isPae (E := E) = true →
          X86.PageWalk.frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE))) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
      GenericInv ctx_final.hw ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
          (Ring0Refinement.abstractEdit args.operation) := by
  have hrange := assert_user_range_n args.page args.count halign hlo
  by_cases h0 : args.count = 0#usize
  · rcases flush_tlb_for_preserves_inv ctx hinv
      with ⟨ctx_final, hflush, hinv_f, htlb_f, habs_f, _, _, _, _, _, _⟩
    refine ⟨ctx_final, ?_, hinv_f, htlb_f, ?_⟩
    · unfold arch_x86_core.mapping.edit_mappings arch_x86_core.arch_ring0.mapping.edit_range
      have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
      rw [hlock, Std.bind_ok, hzf, Std.bind_ok, hrange, Std.bind_ok]
      simp only [h0, ↓reduceIte, Std.bind_ok]
      change (do
        let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx
        ok (ctx2, { args with count := 0#usize, result := core.result.Result.Ok () })) = _
      rw [hflush]; exact Std.bind_ok _ _
    · rw [habs_f, h0]; rfl
  · have hfinish : ∀ (c1 : arch_x86_core.core_state.Core (GenericHw E)),
        GenericInv c1.hw.maskUserTlb →
        absGenericHw c1.hw = ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
          (Ring0Refinement.abstractEdit args.operation) →
        arch_x86_core.arch_ring0.mapping.edit_range
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
          ctx args.page args.count args.operation zf = ok (core.result.Result.Ok (), c1) →
        ∃ ctx_final,
          arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
            ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
          GenericInv ctx_final.hw ∧
          (∀ a, ctx_final.hw.tlb a = none) ∧
          absGenericHw ctx_final.hw =
            ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
              (Ring0Refinement.abstractEdit args.operation) := by
      intro c1 hinv1 habs1 her
      rcases flush_tlb_for_preserves_inv_hi c1 hinv1
        with ⟨ctx_final, hflush, hinv_f, htlb_f, habs_f, _, _, _, _, _, _⟩
      refine ⟨ctx_final, ?_, hinv_f, htlb_f, habs_f.trans habs1⟩
      unfold arch_x86_core.mapping.edit_mappings
      have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
      rw [hlock, Std.bind_ok, hzf, Std.bind_ok, her, Std.bind_ok]
      change (do
        let ctx2 ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst c1
        ok (ctx2, { args with result := core.result.Result.Ok () })) = _
      rw [hflush]; exact Std.bind_ok _ _
    have hmapRange_fill : ∀ (pe : arch_x86_core.arch_ring0.page_entry.PageEntry),
        (∀ p_old, Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe =
          ArchAbiSpec.applyEdit (absGenericHw ctx.hw).zeroData
            (Ring0Refinement.abstractEdit args.operation) p_old) →
        ∃ c1,
          (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
            (GenericHw.hardwareInst E)).fill ctx args.page args.count pe =
            ok (core.result.Result.Ok (), c1) ∧
          GenericInv c1.hw.maskUserTlb ∧
          absGenericHw c1.hw =
            ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
              (Ring0Refinement.abstractEdit args.operation) := by
      intro pe hpe_eq
      rcases fill_leaf_range ctx ctx args.page args.count.val 0 args.count pe zf znum
          frameVal attrExec hinv halign hbase_nz hlo (by omega)
          (LeafUpdated.refl ctx (args.page.val / 4096) hinv) hzf hznum hpde_p hpde_w hpdpt_pw
          hout_refs hrefs_room henc_all
        with ⟨c1, hfill1, hlu1, habs1⟩
      have hp0 : (⟨BitVec.ofNat 64 (args.page.val + 0 * 4096)⟩ : arch_x86_core.arch_abi.mapping.UserPage) = args.page := by
        apply UScalar.eq_of_val_eq; simp
      rw [hp0] at hfill1 habs1
      have hmr_er : ∀ (m : Nat),
          ArchAbiSpec.mapRange (absGenericHw ctx.hw) args.page.bv m
            (fun _ => Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe) =
          ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv m
            (Ring0Refinement.abstractEdit args.operation) := by
        intro m
        induction m with
        | zero => rfl
        | succ m ih =>
          simp only [ArchAbiSpec.mapRange, ArchAbiSpec.editRange, ih]
          unfold ArchAbiSpec.setPage ArchAbiSpec.editPage; congr 1
          funext u a; cases u
          have hact : (ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv m
              (Ring0Refinement.abstractEdit args.operation)).active = () := rfl
          rw [hact]
          by_cases ha : a = args.page.bv + BitVec.ofNat 64 (m * 4096)
          · subst ha; simp only [true_and, ↓reduceIte, editRange_zeroData]; exact hpe_eq _
          · simp only [ha, and_false, ↓reduceIte]
      exact ⟨c1, hfill1, hlu1.inv_hi, habs1.trans (hmr_er args.count.val)⟩
    cases hop : args.operation with
    | Intercept =>
      rcases hmapRange_fill .Intercepted (fun _ => by
        simp [hop, Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit, ArchAbiSpec.applyEdit])
        with ⟨c1, hfill1, hinv1, habs1⟩
      rw [← hop]; refine hfinish c1 hinv1 habs1 ?_
      unfold arch_x86_core.arch_ring0.mapping.edit_range
      rw [hrange, Std.bind_ok]; simp only [h0, ↓reduceIte, hop]; exact hfill1
    | Unmap =>
      rcases hmapRange_fill .Absent (fun _ => by
        simp [hop, Ring0Refinement.abstractPageEntry, Ring0Refinement.abstractEdit, ArchAbiSpec.applyEdit])
        with ⟨c1, hfill1, hinv1, habs1⟩
      rw [← hop]; refine hfinish c1 hinv1 habs1 ?_
      unfold arch_x86_core.arch_ring0.mapping.edit_range
      rw [hrange, Std.bind_ok]; simp only [h0, ↓reduceIte, hop]; exact hfill1
    | ReserveZero p e =>
      have hdefAttr : arch_x86_core.arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default = ok 0#u8 := rfl
      let a1 := setExec 0#u8 e
      let targetPe : arch_x86_core.arch_ring0.page_entry.PageEntry := match p with
        | .None => .NoAccess { backing := .Borrowed zf, attributes := a1 }
        | .ReadOnly => .ReadOnly { backing := .Borrowed zf, attributes := a1 }
        | .ReadWrite => .CopyOnWrite { backing := .Borrowed zf, attributes := a1 }
      rcases hmapRange_fill targetPe (fun _ => by
        cases p <;> simp [hop, targetPe, a1, Ring0Refinement.abstractPageEntry,
          Ring0Refinement.abstractEdit, Ring0Refinement.abstractProt, ArchAbiSpec.applyEdit,
          hzf_val, hsetExec_exec])
        with ⟨c1, hfill1, hinv1, habs1⟩
      rw [← hop]; refine hfinish c1 hinv1 habs1 ?_
      unfold arch_x86_core.arch_ring0.mapping.edit_range
      rw [hrange, Std.bind_ok]; simp only [h0, ↓reduceIte, hop, hdefAttr, hwithExec, Std.bind_ok]
      cases p <;> (simp only [Std.bind_ok]; exact hfill1)
    | Protect p e =>
      rcases edit_loop_multi_leaf ctx args.page args.count (.Protect p e) zf znum
          frameVal attrExec setExec (Or.inl ⟨p, e, rfl⟩)
          hinv halign hbase_nz hlo hzf hzf_val hznum hframeEq hwithExec hsetExec_exec
          hpde_p hpde_w hpdpt_pw hread_low hout_refs hrefs_room henc_all
          args.count.val 0#usize ctx (by simp)
          (LeafUpdated.refl ctx (args.page.val / 4096) hinv) (fun _ _ _ => rfl) rfl
        with ⟨c1, hloop1, hinv1, habs1⟩
      have hb0 : BitVec.ofNat 64 (args.page.val + (0#usize).val * 4096) = args.page.bv := by simp
      rw [hb0, ← hop] at habs1
      rw [← hop]; refine hfinish c1 hinv1 habs1 ?_
      unfold arch_x86_core.arch_ring0.mapping.edit_range arch_x86_core.arch_ring0.mapping.edit_loop
      rw [hrange, Std.bind_ok]; simp only [h0, ↓reduceIte, hop]; exact hloop1
    | Discard =>
      rcases edit_loop_multi_leaf ctx args.page args.count .Discard zf znum
          frameVal attrExec setExec (Or.inr rfl)
          hinv halign hbase_nz hlo hzf hzf_val hznum hframeEq hwithExec hsetExec_exec
          hpde_p hpde_w hpdpt_pw hread_low hout_refs hrefs_room henc_all
          args.count.val 0#usize ctx (by simp)
          (LeafUpdated.refl ctx (args.page.val / 4096) hinv) (fun _ _ _ => rfl) rfl
        with ⟨c1, hloop1, hinv1, habs1⟩
      have hb0 : BitVec.ofNat 64 (args.page.val + (0#usize).val * 4096) = args.page.bv := by simp
      rw [hb0, ← hop] at habs1
      rw [← hop]; refine hfinish c1 hinv1 habs1 ?_
      unfold arch_x86_core.arch_ring0.mapping.edit_range arch_x86_core.arch_ring0.mapping.edit_loop
      rw [hrange, Std.bind_ok]; simp only [h0, ↓reduceIte, hop]; exact hloop1

end MultiPageRefinement
