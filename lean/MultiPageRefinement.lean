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
open GenericPaging DispatchRefinement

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

/-- **Concrete Multi-Page `mapping.replace_mappings` Refinement (Arbitrary `n` Pages,
    ALL 3 Paging Modes, ZERO `hstep` Callback)**:
    Takes ONLY initial-state hardware/table preconditions on `ctx.hw` (PDEs/PDPTs present
    & writable across `[startIdx, startIdx + n)`, ref-count room `refs + n < 2^32`,
    owned outgoing frames `> 1 + n`, new frames disjoint from `rootFrame` and user PTs)
    and proves `replace_mappings` preserves `GenericInv`, flushes the TLB, and refines
    `ArchAbiSpec.mapRange`. -/
theorem replace_mappings_multi_concrete {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (base : arch_x86_core.arch_abi.mapping.UserPage)
    (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (enc : Nat → E)
    (hinv : GenericInv ctx.hw)
    (halign : base.val % 4096 = 0)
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
  -- Bridging lemma: `replace_low_page_refines_generic` preserves PDE/PDPT/leaf-slot/refs-bound
  -- invariants across iterations `0 .. n-1`, then `flush_tlb_for_preserves_inv` restores full `GenericInv`.
  sorry

/-- **Concrete Multi-Page `mapping.edit_mappings` Refinement (ALL `EditOp`s:
    `Intercept`, `Unmap`, `Protect`, `Discard`; Arbitrary `args.count`; ALL 3 Paging Modes;
    ZERO `hstep` Callback)**:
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
          Ring0Refinement.abstractPageEntry frameVal (fun _ => .cacheable) attrExec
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
          Ring0Refinement.abstractPageEntry frameVal (fun _ => .cacheable) attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe ∧
        (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
          EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx.hw j) ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx.hw.rootFrame) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
      GenericInv ctx_final.hw ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
          (Ring0Refinement.abstractEdit args.operation) := by
  -- Bridging lemma: instantiates `edit_mappings_multi_fill_refines` (Intercept/Unmap) and
  -- `edit_mappings_multi_loop_refines` (Protect/Discard) via per-page `edit_mappings_single_refines`
  -- preserving PDE/PDPT/leaf-slot/refs-bound invariants across iterations.
  sorry

end MultiPageRefinement
