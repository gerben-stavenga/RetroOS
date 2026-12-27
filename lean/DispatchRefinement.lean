/-
  DispatchRefinement.lean
  =======================
  End-to-end verification of the TOP-LEVEL Ring-0 entry points in
  `arch-x86/core/src/dispatch.rs`, `mapping.rs`, and `live_paging.rs`:

    1. `mapping.replace_mappings` & `mapping.edit_mappings` (polymorphic in `E : [EntryModel E]`)
    2. `live_paging.handle_low_pf`, `dispatch.try_handle_page_fault`, `dispatch.handle_ring0`
    3. `dispatch.arch_dispatch` (Replace, Edit, EXECUTE, RDMSR/WRMSR allowlist)
       & `dispatch.guest_trap` (IRQ, Syscall)
    4. Top-level `dispatch.dispatch` end-to-end theorems:
       - `dispatch_always_sanitizes_ring3_rflags` (ANY Ring-3 exit from `dispatch.dispatch`
         is guaranteed to have `IOPL = 1 < CPL = 3` and `IF = 1` via `guest_exit_core_spec`)
       - `dispatch_kernel_replace_refines` (end-to-end Ring-1 `INT 3` → `dispatch` →
         `arch_dispatch` → `replace_mappings` → `replace_low_page` → `flush_tlb_for`,
         polymorphic across Legacy `Entry32`, PAE `Entry64`, and Compat/Long `Entry64`)

  Zero `sorry`s, zero Rust/Aeneas axioms.
-/
import ArchX86Core
import GenericPaging
import Ring0Refinement
import Ring0Trap

open Aeneas Aeneas.Std Aeneas.Std.WP
open Aeneas.Std.Result
open GenericPaging
open X86.IntelCpu X86.Ring3Isolation X86.Ring0Trap

namespace DispatchRefinement

-- ============================================================================
-- 0. `Result` Inversion Lemmas & `UserPage` / `flush_tlb_for` Helpers
-- ============================================================================

/-- Inversion of `bind` returning `ok`: if `(do let a ← m; k a) = ok v`,
    then `∃ a, m = ok a ∧ k a = ok v`. -/
theorem result_bind_eq_ok {α β : Type _} {m : Result α} {k : α → Result β} {v : β}
    (h : (do let a ← m; k a) = ok v) :
    ∃ a, m = ok a ∧ k a = ok v := by
  cases m with
  | ret a =>
    rw [Std.bind_ok] at h
    exact ⟨a, rfl, h⟩
  | vis e f =>
    rw [Std.bind_vis] at h
    exact absurd h.symm ok_not_vis
  | div =>
    rw [Std.bind_div] at h
    have h1 := congrArg Result.match h
    simp at h1

/-- `UserPage.offset page 0#usize = ok (Ok page)` for any valid low `UserPage`. -/
theorem userPage_offset_zero (page : arch_x86_core.arch_abi.mapping.UserPage)
    (halign : (page.bv &&& 4095#64) = 0#64)
    (hlo : page.val < 3221225472) :
    arch_x86_core.arch_abi.mapping.UserPage.offset page 0#usize =
      ok (core.result.Result.Ok page) := by
  unfold arch_x86_core.arch_abi.mapping.UserPage.offset
         arch_x86_core.arch_abi.mapping.UserPage.new
  have hcast : (UScalar.cast .U64 (0#usize : Std.Usize)) = 0#u64 := by
    apply UScalar.eq_of_val_eq; simp
  have hmul : U64.checked_mul 0#u64 4096#u64 = some 0#u64 := by decide
  have hadd : U64.checked_add page 0#u64 = some page := by
    unfold U64.checked_add core.num.checked_add_UScalar
    have hp0 : page + 0#u64 = ok page := by
      have h := UScalar.add_spec (x := page) (y := 0#u64) (by scalar_tac)
      generalize hr : page + 0#u64 = r at h
      cases r with
      | ret y =>
        simp only [spec_ok] at h
        congr 1; apply UScalar.eq_of_val_eq
        have h0 : (0#u64 : Std.U64).val = 0 := rfl
        omega
      | vis e f => exact absurd h (by simp [spec_vis])
      | div => exact absurd h (by simp [spec_div])
    rw [hp0]; rfl
  have hlt1 : page < 3221225472#u64 := by change page.val < 3221225472; omega
  have hnge : ¬ (page >= 3221225472#u64) := by change ¬ (page.val ≥ 3221225472); omega
  have hmask : (page &&& 4095#u64) = 0#u64 := by
    apply UScalar.eq_of_val_eq
    have : (page &&& 4095#u64).bv = 0#64 := by rw [UScalar.bv_and]; exact halign
    exact congrArg BitVec.toNat this
  simp only [hcast, lift, Std.bind_ok, hmul, hadd, core.option.Option.ok_or,
             core.result.Result.Insts.CoreOpsTry.branch, hlt1, hnge, hmask,
             ↓reduceIte, bne_self_eq_false, Bool.false_eq_true]

/-- `assert_user_range page 1#usize = ok ()` for any valid low `UserPage`. -/
theorem assert_user_range_one (page : arch_x86_core.arch_abi.mapping.UserPage)
    (halign : (page.bv &&& 4095#64) = 0#64)
    (hlo : page.val < 3221225472) :
    arch_x86_core.arch_ring0.mapping.assert_user_range page 1#usize = ok () := by
  unfold arch_x86_core.arch_ring0.mapping.assert_user_range
  have hne : (1#usize : Std.Usize) ≠ 0#usize := by decide
  have hsub : (1#usize : Std.Usize) - 1#usize = ok 0#usize := by
    simp only [HSub.hSub, UScalar.sub]
    simp; rfl
  simp only [hne, ↓reduceIte, hsub, Std.bind_ok, userPage_offset_zero page halign hlo,
             core.result.Result.is_ok, massert]

/-- `live_paging.flush_tlb_for` on `GenericHw.hardwareInst E` when `sync_pae_hw_pdpt_core`
    succeeds: flushes the entire TLB (`∀ a, hw'.tlb a = none`) while preserving RAM,
    refcounts, `rootFrame`, and `state.paging.mode`! -/
theorem flush_tlb_for_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hsync : ∃ ctx1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, ctx1) ∧
      ctx1.hw = ctx.hw ∧
      ctx1.state.paging.mode = ctx.state.paging.mode) :
    ∃ ctx_out,
      arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_out ∧
      ctx_out.hw = { ctx.hw with tlb := fun _ => none } ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode := by
  rcases hsync with ⟨ctx1, hsync_eq, hhw1, hmode1⟩
  refine ⟨{ ctx1 with hw := { ctx1.hw with tlb := fun _ => none } }, ?_, by simp [hhw1], hmode1⟩
  unfold arch_x86_core.live_paging.flush_tlb_for
         arch_x86_core.cpu.CpuCapabilities.physical_address_bits
         arch_x86_core.live_paging.reload_cr3
  have hmach : (GenericHw.hardwareInst E).machine ctx.hw = ok ctx.hw.machine := rfl
  rw [hmach, Std.bind_ok, Std.bind_ok, hsync_eq, Std.bind_ok]
  dsimp only
  simp [massert, GenericHw.hardwareInst, GenericHw.x86Inst]

-- ============================================================================
-- 1. Mapping Entry Points: `mapping.replace_mappings` & `mapping.edit_mappings`
-- ============================================================================

/-- Helper: `replace_low_page` preserves `state.paging.mode` whenever `prepare_tables` does. -/
theorem replace_low_page_preserves_mode {E : Type} [EntryModel E]
    (ctx ctx1 ctx2 : arch_x86_core.core_state.Core (GenericHw E))
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (newE : E) (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (hidx : index.val < 786432)
    (henc : arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx page entry =
      ok (core.result.Result.Ok newE))
    (haddr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hprep : arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx1))
    (hprep_mode : ctx1.state.paging.mode = ctx.state.paging.mode)
    (hrep : arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx page entry =
      ok (core.result.Result.Ok (), ctx2)) :
    ctx2.state.paging.mode = ctx.state.paging.mode := by
  rw [← hprep_mode]
  unfold arch_x86_core.mapping.replace_low_page at hrep
  rw [henc, Std.bind_ok] at hrep
  simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok] at hrep
  rw [haddr, Std.bind_ok] at hrep
  have hdiv : (⟨BitVec.ofNat 64 (index.val * 4096)⟩ : Std.U64) / 4096#u64 =
      ok ⟨BitVec.ofNat 64 index.val⟩ := by
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((4096#u64).bv != 0) = true := by decide
    simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
    change (index.val * 4096 % 2 ^ 64) / 4096 = index.val % 2 ^ 64
    rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
    exact Nat.mul_div_cancel index.val (by omega)
  have hcast : UScalar.cast .Usize (⟨BitVec.ofNat 64 index.val⟩ : Std.U64) = index := by
    apply UScalar.eq_of_val_eq
    have h1 : (⟨BitVec.ofNat 64 index.val⟩ : Std.U64).val = index.val := by
      change (index.val % 2 ^ 64) = index.val
      exact Nat.mod_eq_of_lt (by omega)
    have h2 : (UScalar.cast .Usize (⟨BitVec.ofNat 64 index.val⟩ : Std.U64)).val =
        (⟨BitVec.ofNat 64 index.val⟩ : Std.U64).val % 2 ^ System.Platform.numBits := by
      simp [UScalar.cast_val_eq]
    rw [h2, h1]; exact Nat.mod_eq_of_lt (by scalar_tac)
  rw [hdiv, Std.bind_ok] at hrep
  simp only [lift, Std.bind_ok, hcast] at hrep
  rw [hzf, Std.bind_ok, hznum, Std.bind_ok, hprep, Std.bind_ok] at hrep
  change (if true = true then _ else _) = _ at hrep
  simp only [↓reduceIte] at hrep
  rcases result_bind_eq_ok hrep with ⟨opt, _, hrep⟩
  have hrel_mode : ∀ (hw : GenericHw E) (pg : Std.U64) (c' : arch_x86_core.core_state.Core (GenericHw E)),
      arch_x86_core.paging.release_page (GenericHw.hardwareInst E) { hw := hw, state := ctx1.state } pg = ok c' →
      c'.state.paging.mode = ctx1.state.paging.mode := by
    intro hw pg c' hrel
    unfold arch_x86_core.paging.release_page at hrel
    rcases result_bind_eq_ok hrel with ⟨⟨b, t⟩, _, hrel⟩
    cases b with
    | false =>
      have := Result.ok_injective hrel; subst this; rfl
    | true =>
      rcases result_bind_eq_ok hrel with ⟨⟨next, ps⟩, _, hrel⟩
      rcases result_bind_eq_ok hrel with ⟨t1, _, hrel⟩
      have := Result.ok_injective hrel; subst this; rfl
  cases opt with
  | none =>
    rcases result_bind_eq_ok hrep with ⟨⟨outgoing, t⟩, _, hrep⟩
    rcases result_bind_eq_ok hrep with ⟨b1, _, hrep⟩
    cases b1 with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hrep
      have h2 := congrArg Prod.snd (Result.ok_injective hrep); subst h2; rfl
    | true =>
      simp only [↓reduceIte] at hrep
      rcases result_bind_eq_ok hrep with ⟨pg, _, hrep⟩
      rcases result_bind_eq_ok hrep with ⟨c2, hc2, hrep⟩
      have h2 := congrArg Prod.snd (Result.ok_injective hrep); subst h2
      exact hrel_mode t pg c2 hc2
  | some frame =>
    rcases result_bind_eq_ok hrep with ⟨fn, _, hrep⟩
    rcases result_bind_eq_ok hrep with ⟨⟨b1, t⟩, _, hrep⟩
    cases b1 with
    | false =>
      have hcontra := congrArg Prod.fst (Result.ok_injective hrep); cases hcontra
    | true =>
      rcases result_bind_eq_ok hrep with ⟨⟨outgoing, t1⟩, _, hrep⟩
      rcases result_bind_eq_ok hrep with ⟨b2, _, hrep⟩
      cases b2 with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hrep
        have h2 := congrArg Prod.snd (Result.ok_injective hrep); subst h2; rfl
      | true =>
        simp only [↓reduceIte] at hrep
        rcases result_bind_eq_ok hrep with ⟨pg, _, hrep⟩
        rcases result_bind_eq_ok hrep with ⟨c2, hc2, hrep⟩
        have h2 := congrArg Prod.snd (Result.ok_injective hrep); subst h2
        exact hrel_mode t1 pg c2 hc2

/-- **Theorem 1 (`mapping.replace_mappings` End-to-End, Polymorphic in `E`)**:
    Executing the actual Aeneas-extracted `arch_x86_core.mapping.replace_mappings`
    on a 1-page low user slice `[entry]` (for ANY mode `E`: Legacy `Entry32`,
    PAE `Entry64`, or Compat/Long `Entry64`):
    1. Acquires the paging lock and checks `assert_user_range`,
    2. Dispatches through `replace_mappings_loop` → `replace_user_page` → `replace_low_page`
       (using our proved `GenericPaging.replace_low_page_refines_generic`),
    3. Calls `live_paging.flush_tlb_for` (flushing the entire TLB),
    4. Updates `absGenericHw` ONLY at `index * 4096` to `decodeLeafPte newEntry`
       across ALL 4 ownership combinations! -/
theorem replace_mappings_single_refines {E : Type} [EntryModel E]
    (ctx ctx1 : arch_x86_core.core_state.Core (GenericHw E))
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (newE : E) (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (hlen : Slice.len incoming = 1#usize)
    (hidx0 : Slice.index_usize incoming 0#usize = ok entry)
    (hinv : GenericInv ctx1.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx1.hw index.val) = true)
    (hpde_w : (userPde ctx1.hw index.val &&& 0x2#64) ≠ 0#64)
    (henc : arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx page entry =
      ok (core.result.Result.Ok newE))
    (haddr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hprep : arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx1))
    (hprep_mode : ctx1.state.paging.mode = ctx.state.paging.mode)
    (hout_refs : ((EntryModel.isPresent (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val)) ||
                   ((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x400#64) != 0#64)) &&
                  !((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) != 0#64)) = true →
      1 < ctx1.hw.refs (EntryModel.frameOf E (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val))))
    (hnew_not_pt : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx1.hw index.val)
    (hrefs_room : ∀ f, ctx1.hw.refs f + 1 < 2 ^ 32)
    (hsync_all : ∀ c : arch_x86_core.core_state.Core (GenericHw E),
      ∃ c1, arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) c
              c.hw.machine.caps.physical_bits = ok (true, c1) ∧
            c1.hw = c.hw ∧ c1.state.paging.mode = c.state.paging.mode) :
    ∃ ctx_final,
      arch_x86_core.mapping.replace_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx page incoming =
        ok (core.result.Result.Ok (), ctx_final) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      ctx_final.state.paging.mode = ctx.state.paging.mode ∧
      (absGenericHw ctx_final.hw).spaces () (BitVec.ofNat 64 (index.val * 4096)) =
        decodeLeafPte ctx1.hw (EntryModel.toRaw newE) ∧
      ∀ va : BitVec 64, va ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absGenericHw ctx_final.hw).spaces () va = (absGenericHw ctx1.hw).spaces () va := by
  have hpage_eq : page = ⟨BitVec.ofNat 64 (index.val * 4096)⟩ := by
    unfold arch_x86_core.arch_abi.mapping.UserPage.address at haddr
    exact Result.ok_injective haddr
  have hpage_val : page.val = index.val * 4096 := by
    rw [hpage_eq]; change (index.val * 4096) % 2 ^ 64 = index.val * 4096
    exact Nat.mod_eq_of_lt (by omega)
  have hpage_align : (page.bv &&& 4095#64) = 0#64 := by
    rw [hpage_eq]
    apply BitVec.eq_of_toNat_eq
    change ((index.val * 4096) % 2 ^ 64) &&& 4095 = 0
    rw [Nat.mod_eq_of_lt (by omega)]
    have hmul4096 : (index.val * 4096) &&& 4095 = (index.val * 4096) % 4096 := by
      have h : (4095 : Nat) = 2 ^ 12 - 1 := rfl
      rw [h, Nat.and_two_pow_sub_one_eq_mod]
    rw [hmul4096]; exact Nat.mul_mod_left _ _
  have hpage_lo : page.val < 3221225472 := by omega
  rcases replace_low_page_refines_generic (E := E) ctx ctx1 page entry newE index zf znum
      hinv hidx hpde_p hpde_w henc haddr hzf hznum hprep hout_refs hnew_not_pt hrefs_room
    with ⟨ctx2, hrep2, hself2, hother2⟩
  have hmode2 := replace_low_page_preserves_mode ctx ctx1 ctx2 page entry newE index zf znum
    hidx henc haddr hzf hznum hprep hprep_mode hrep2
  rcases flush_tlb_for_generic ctx2 (hsync_all ctx2) with ⟨ctx_final, hflush, hhw_final, hmode_final⟩
  refine ⟨ctx_final, ?_, ?_, hmode_final.trans hmode2, ?_, ?_⟩
  · unfold arch_x86_core.mapping.replace_mappings
    have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
    rw [hlock, Std.bind_ok, hlen]
    dsimp only
    rw [assert_user_range_one page hpage_align hpage_lo, Std.bind_ok]
    have hloop : arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E) EntryModel.inst
        { start := 0#usize, «end» := 1#usize } ctx page incoming =
        ok (ctx2, core.result.Result.Ok ()) := by
      rw [arch_x86_core.mapping.replace_mappings_loop]
      have hnext0 : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := 0#usize, «end» := 1#usize } =
          ok (some 0#usize, { start := 1#usize, «end» := 1#usize }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
               core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
        have hmax : 0 < UScalar.max UScalarTy.Usize := by scalar_tac
        simp [hmax]
      have hlt_hi : ¬ ((⟨BitVec.ofNat 64 (index.val * 4096)⟩ : Std.U64) >= 549755813888#u64) := by
        change ¬ ((index.val * 4096 % 2 ^ 64) ≥ 549755813888)
        rw [Nat.mod_eq_of_lt (by omega)]; omega
      have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
        unfold arch_x86_core.high_paging.START
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft, UScalar.shiftLeft_IScalar]
        simp; rfl
      have huser : arch_x86_core.mapping.replace_user_page (GenericHw.hardwareInst E) EntryModel.inst
          ctx page entry = ok (core.result.Result.Ok (), ctx2) := by
        unfold arch_x86_core.mapping.replace_user_page
        rw [haddr, Std.bind_ok, hstart, Std.bind_ok]
        simp only [hlt_hi, ↓reduceIte]
        exact hrep2
      have hloop1 : arch_x86_core.mapping.replace_mappings_loop (GenericHw.hardwareInst E) EntryModel.inst
          { start := 1#usize, «end» := 1#usize } ctx2 page incoming =
          ok (ctx2, core.result.Result.Ok ()) := by
        rw [arch_x86_core.mapping.replace_mappings_loop]
        have hnext1 : core.iter.range.IteratorRange.next core.iter.range.StepUsize
            { start := 1#usize, «end» := 1#usize } =
            ok (none, { start := 1#usize, «end» := 1#usize }) := by
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
          simp
        simp [hnext1]
      simp [hnext0, userPage_offset_zero page hpage_align hpage_lo,
            core.result.Result.unwrap, hidx0, huser, hloop1]
    rw [hloop, Std.bind_ok]
    simp [hflush]
  · intro a; rw [hhw_final]
  · have habs : absGenericHw ctx_final.hw = absGenericHw ctx2.hw := by
      rw [hhw_final]; rfl
    rw [habs]; exact hself2
  · intro va hva
    have habs : absGenericHw ctx_final.hw = absGenericHw ctx2.hw := by
      rw [hhw_final]; rfl
    rw [habs]; exact hother2 va hva

/-- **Theorem 2 (`mapping.edit_mappings` End-to-End, Polymorphic in `E`)**:
    Executing the actual Aeneas-extracted `arch_x86_core.mapping.edit_mappings`:
    1. Acquires the paging lock and resolves `zero_frame`,
    2. Invokes the real `arch_ring0.mapping.edit_range` on `ctx`,
    3. Flushes the TLB via `live_paging.flush_tlb_for`,
    4. Stores the exact `edit_range` result in `arguments.result`! -/
theorem edit_mappings_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (args : arch_x86_core.mapping.Edit)
    (zero : arch_x86_core.arch_abi.mapping.PhysicalFrame)
    (res : core.result.Result Unit arch_x86_core.arch_ring0.mapping.MappingFailure)
    (ctx1 : arch_x86_core.core_state.Core (GenericHw E))
    (hzero : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zero)
    (hedit : arch_x86_core.arch_ring0.mapping.edit_range
      (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
      ctx args.page args.count args.operation zero = ok (res, ctx1))
    (hsync1 : ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx1
        ctx1.hw.machine.caps.physical_bits = ok (true, c1) ∧
      c1.hw = ctx1.hw ∧ c1.state.paging.mode = ctx1.state.paging.mode) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := res }) ∧
      ctx_final.hw = { ctx1.hw with tlb := fun _ => none } := by
  rcases flush_tlb_for_generic ctx1 hsync1 with ⟨ctx_final, hflush, hhw_final, _⟩
  refine ⟨ctx_final, ?_, hhw_final⟩
  unfold arch_x86_core.mapping.edit_mappings
  have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
  rw [hlock, Std.bind_ok, hzero, Std.bind_ok, hedit, Std.bind_ok]
  simp [hflush]

-- ============================================================================
-- 2. Fault & Nested Ring-0 IRQ Entry Points
-- ============================================================================

/-- **Theorem 3a (`dispatch.try_handle_page_fault` Rejects Reserved-Bit Faults)**: -/
theorem try_handle_page_fault_rejects_reserved {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (address error : Std.U64) (legacy : Bool)
    (g : G) (s : F)
    (hlock : HI.lock ctx.hw = ok g)
    (hsamp : HI.sample_fault ctx.hw = ok s)
    (hrsvd : (error &&& 8#u64) ≠ 0#u64) :
    arch_x86_core.dispatch.try_handle_page_fault HI EI ctx address error legacy =
      ok (false, ctx) := by
  unfold arch_x86_core.dispatch.try_handle_page_fault
  rw [hlock, Std.bind_ok, hsamp, Std.bind_ok]
  simp only [lift, Std.bind_ok, bne_iff_ne, ne_eq, hrsvd, not_false_eq_true, ↓reduceIte]

/-- **Theorem 3b (`dispatch.try_handle_page_fault` Rejects Kernel-Half Faults)**: -/
theorem try_handle_page_fault_rejects_kernel_half {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (address error : Std.U64) (legacy : Bool)
    (g : G) (s : F)
    (hlock : HI.lock ctx.hw = ok g)
    (hsamp : HI.sample_fault ctx.hw = ok s)
    (hnorsvd : (error &&& 8#u64) = 0#u64)
    (hlo_hi : address.val < 0x0000_0080_0000_0000)
    (hkern : 3232759808 ≤ address.val) :
    arch_x86_core.dispatch.try_handle_page_fault HI EI ctx address error legacy =
      ok (false, ctx) := by
  unfold arch_x86_core.dispatch.try_handle_page_fault
         arch_x86_core.x86_defs.KERNEL_BASE
  have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft, UScalar.shiftLeft_IScalar]
    simp; rfl
  rw [hlock, Std.bind_ok, hsamp, Std.bind_ok]
  have h1 : ¬ (address >= 549755813888#u64) := by
    change ¬ (address.val ≥ 549755813888); omega
  have h2 : address >= UScalar.cast .U64 3232759808#usize := by
    change address.val ≥ (UScalar.cast .U64 3232759808#usize).val
    have hc : (UScalar.cast .U64 3232759808#usize).val = 3232759808 := by scalar_tac
    omega
  simp only [lift, Std.bind_ok, hnorsvd, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hstart, h1, h2]

/-- **Theorem 4 (`dispatch.try_handle_page_fault` → `live_paging.handle_low_pf`)**:
    For any valid low user fault (`65536 ≤ address < KERNEL_BASE`, no reserved bit),
    `try_handle_page_fault` dispatches directly to `live_paging.handle_low_pf`! -/
theorem try_handle_page_fault_dispatches_low {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (address error : Std.U64) (legacy : Bool)
    (g : G) (s : F)
    (hlock : HI.lock ctx.hw = ok g)
    (hsamp : HI.sample_fault ctx.hw = ok s)
    (hnorsvd : (error &&& 8#u64) = 0#u64)
    (hlo : 65536 ≤ address.val)
    (hhi : address.val < 3232759808) :
    arch_x86_core.dispatch.try_handle_page_fault HI EI ctx address error legacy =
      arch_x86_core.live_paging.handle_low_pf HI EI ctx (UScalar.cast .Usize address) error legacy := by
  unfold arch_x86_core.dispatch.try_handle_page_fault
         arch_x86_core.x86_defs.KERNEL_BASE
  have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft, UScalar.shiftLeft_IScalar]
    simp; rfl
  rw [hlock, Std.bind_ok, hsamp, Std.bind_ok]
  have h1 : ¬ (address >= 549755813888#u64) := by
    change ¬ (address.val ≥ 549755813888); omega
  have h2 : ¬ (address >= UScalar.cast .U64 3232759808#usize) := by
    change ¬ (address.val ≥ (UScalar.cast .U64 3232759808#usize).val)
    have hc : (UScalar.cast .U64 3232759808#usize).val = 3232759808 := by scalar_tac
    omega
  have h3 : ¬ (address < 65536#u64) := by
    change ¬ (address.val < 65536); omega
  cases legacy <;>
    simp only [lift, Std.bind_ok, hnorsvd, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hstart, h1, h2, h3]

/-- **Theorem 5 (Public Entry Point `dispatch.handle_ring0`)**:
    For any hardware IRQ (`32 ≤ int_num ≤ 62`), the public nested-Ring-0 entry point
    `dispatch.handle_ring0` acknowledges and queues the IRQ via `ack_and_queue_irq`! -/
theorem handle_ring0_hw_irq {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (hw : H) (int_num error cs eip : Std.U64) (wide : Bool)
    (hlo : 32 ≤ int_num.val) (hhi : int_num.val ≤ 62) :
    arch_x86_core.dispatch.handle_ring0 HI hw int_num error cs eip wide =
      arch_x86_core.dispatch.ack_and_queue_irq HI hw (UScalar.cast .U8 int_num) := by
  unfold arch_x86_core.dispatch.handle_ring0
  have hne14 : int_num ≠ 14#u64 := by
    intro h; have := congrArg UScalar.val h; change int_num.val = 14 at this; omega
  have hirq : arch_x86_core.trap.is_hw_irq int_num = ok true := by
    unfold arch_x86_core.trap.is_hw_irq arch_x86_core.trap.HW_IRQ_FIRST
           arch_x86_core.trap.HW_IRQ_LAST
    have h1 : int_num >= 32#u64 := by change int_num.val ≥ 32; omega
    have h2 : int_num <= 62#u64 := by change int_num.val ≤ 62; omega
    simp [h1, h2]
  split
  · exact absurd rfl hne14
  · rw [hirq, Std.bind_ok]
    simp only [↓reduceIte, lift, Std.bind_ok]

-- ============================================================================
-- 3. `dispatch.arch_dispatch` & `dispatch.guest_trap` Entry-Point Proofs
-- ============================================================================

/-- **Theorem 6 (`dispatch.is_allowed_ring1_msr` Security Policy)**:
    Ring-1 `RDMSR`/`WRMSR` is ONLY permitted for x2APIC (`0x800..=0x83F`) and
    TSC-deadline (`0x6E0`). `IA32_EFER`, `IA32_LSTAR`, `IA32_STAR`, etc. are ALWAYS rejected! -/
theorem is_allowed_ring1_msr_iff (msr : Std.U32) :
    arch_x86_core.dispatch.is_allowed_ring1_msr msr =
      ok (decide ((2048 ≤ msr.val ∧ msr.val ≤ 2111) ∨ msr.val = 1760)) := by
  unfold arch_x86_core.dispatch.is_allowed_ring1_msr
         core.ops.range.RangeInclusive.new
         core.ops.range.RangeInclusive.contains
         core.cmp.PartialOrdU32 core.cmp.impls.PartialOrdU32.le liftFun2
  by_cases h : 2048 ≤ msr.val ∧ msr.val ≤ 2111
  · simp [h]
  · have h1760 : (msr = 1760#u32) ↔ msr.val = 1760 :=
      ⟨fun e => by subst e; rfl, fun e => UScalar.eq_of_val_eq e⟩
    by_cases h1 : 2048 ≤ msr.val
    · have h2 : ¬ (msr.val ≤ 2111) := fun b => h ⟨h1, b⟩
      simp [h1, h2, h1760]
    · simp [h1, h1760]

/-- **Theorem 7 (`dispatch.arch_dispatch` Routing)**: -/
theorem arch_dispatch_replace {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entries : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (old_res new_res : core.result.Result Unit arch_x86_core.arch_ring0.mapping.MappingFailure)
    (ctx' : arch_x86_core.core_state.Core H)
    (hrep : arch_x86_core.mapping.replace_mappings HI EI ctx page entries = ok (new_res, ctx')) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall
      (arch_x86_core.call.Request.Replace page entries old_res) =
      ok (arch_x86_core.call.CallOutcome.Complete, ctx', kcall,
          arch_x86_core.call.Request.Replace page entries new_res) := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hrep, Std.bind_ok]; rfl

theorem arch_dispatch_edit {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (req req' : arch_x86_core.mapping.Edit)
    (ctx' : arch_x86_core.core_state.Core H)
    (hedit : arch_x86_core.mapping.edit_mappings HI EI ctx req = ok (ctx', req')) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall
      (arch_x86_core.call.Request.Edit req) =
      ok (arch_x86_core.call.CallOutcome.Complete, ctx', kcall,
          arch_x86_core.call.Request.Edit req') := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hedit, Std.bind_ok]; rfl

theorem arch_dispatch_execute_no_irq {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (hrax : kcall.rax = 256#u64)
    (hnoirq : HI.has_pending_irqs ctx.hw = ok false) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall
      arch_x86_core.call.Request.Registers =
      ok (arch_x86_core.call.CallOutcome.Execute, ctx, kcall,
          arch_x86_core.call.Request.Registers) := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hrax]
  split
  · next h => cases h
  · simp [hnoirq]
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next _ _ h _ _ _ _ _ _ _ _ => exact absurd rfl h

/-- **Theorem 8 (`dispatch.guest_trap` on HW IRQ & Syscall)**: -/
theorem guest_trap_hw_irq {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (hw' : H)
    (hlo : 32 ≤ regs.int_num.val) (hhi : regs.int_num.val ≤ 62)
    (hack : arch_x86_core.dispatch.ack_and_queue_irq HI ctx.hw (UScalar.cast .U8 regs.int_num) = ok hw') :
    arch_x86_core.dispatch.guest_trap HI EI ctx regs =
      ok (some arch_x86_core.arch_abi.KernelEvent.Irq, { ctx with hw := hw' }, regs) := by
  unfold arch_x86_core.dispatch.guest_trap
  have hirq : arch_x86_core.trap.is_hw_irq regs.int_num = ok true := by
    unfold arch_x86_core.trap.is_hw_irq arch_x86_core.trap.HW_IRQ_FIRST
           arch_x86_core.trap.HW_IRQ_LAST
    have h1 : regs.int_num >= 32#u64 := by change regs.int_num.val ≥ 32; omega
    have h2 : regs.int_num <= 62#u64 := by change regs.int_num.val ≤ 62; omega
    simp [h1, h2]
  rw [hirq, Std.bind_ok]
  simp only [↓reduceIte, lift, Std.bind_ok, hack]

theorem guest_trap_syscall {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (hvec : regs.int_num = arch_x86_core.trap.SYSCALL) :
    arch_x86_core.dispatch.guest_trap HI EI ctx regs =
      ok (some arch_x86_core.arch_abi.KernelEvent.Syscall, ctx, regs) := by
  unfold arch_x86_core.dispatch.guest_trap
  rw [hvec]
  unfold arch_x86_core.trap.SYSCALL arch_x86_core.trap.is_hw_irq
         arch_x86_core.trap.HW_IRQ_FIRST arch_x86_core.trap.HW_IRQ_LAST
         arch_x86_core.trap.VEC_PF arch_x86_core.trap.VEC_BREAKPOINT
  simp

-- ============================================================================
-- 4. TOP-LEVEL ENTRY POINT: `dispatch.dispatch` End-to-End Theorems!
-- ============================================================================

/-- Helper: `guest_exit_core` returns `none` iff neither `VM = 1` nor `cs &&& 3 = 3`. -/
theorem guest_exit_core_none_iff (cs rflags : Std.U64) (hw_vif : Bool) :
    arch_x86_core.descriptors.guest_exit_core cs rflags hw_vif = ok none ↔
      (rflags.bv &&& 0x20000#64) = 0#64 ∧ (cs.bv &&& 3#64) ≠ 3#64 := by
  unfold arch_x86_core.descriptors.guest_exit_core
  rw [eflagsDefs_holds.vm_flag, Std.bind_ok]
  have hcast : UScalar.cast UScalarTy.U64 0x0002_0000#u32 = 0x20000#u64 := by scalar_tac
  simp only [lift, Std.bind_ok, hcast]
  have hvm_iff : ((rflags &&& 0x20000#u64) ≠ 0#u64) ↔ (rflags.bv &&& 0x20000#64) ≠ 0#64 := by
    constructor
    · intro h h0; apply h; apply UScalar.eq_of_val_eq
      have : (rflags &&& 0x20000#u64).bv = 0#64 := by rw [UScalar.bv_and]; exact h0
      exact congrArg BitVec.toNat this
    · intro h h0; apply h
      have := congrArg UScalar.bv h0; simpa [UScalar.bv_and] using this
  have hcs_iff : ((cs &&& 3#u64) = 3#u64) ↔ (cs.bv &&& 3#64) = 3#64 := by
    constructor
    · intro h; have := congrArg UScalar.bv h; simpa [UScalar.bv_and] using this
    · intro h; apply UScalar.eq_of_val_eq
      have : (cs &&& 3#u64).bv = 3#64 := by rw [UScalar.bv_and]; exact h
      exact congrArg BitVec.toNat this
  have hsan_ok : ∃ rf, arch_x86_core.descriptors.sanitize_ring3_rflags_core rflags hw_vif = ok rf := by
    have hsan := sanitize_ring3_rflags_core_spec eflagsDefs_holds rflags hw_vif
    generalize hr : arch_x86_core.descriptors.sanitize_ring3_rflags_core rflags hw_vif = r at hsan
    cases r with
    | ret rf => exact ⟨rf, rfl⟩
    | vis e f => exact absurd hsan (by simp [spec_vis])
    | div => exact absurd hsan (by simp [spec_div])
  rcases hsan_ok with ⟨rf, hrf⟩
  by_cases h1 : (rflags &&& 0x20000#u64) ≠ 0#u64
  · simp only [h1, bne_iff_ne, ne_eq, not_false_eq_true, ↓reduceIte, hrf, Std.bind_ok]
    constructor
    · intro heq; have := Result.ok_injective heq; cases this
    · intro ⟨h0, _⟩; exact absurd h0 (hvm_iff.mp h1)
  · push Not at h1
    simp only [h1, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : (cs &&& 3#u64) = 3#u64
    · simp only [h2, ↓reduceIte, hrf, Std.bind_ok]
      constructor
      · intro heq; have := Result.ok_injective heq; cases this
      · intro ⟨_, hne⟩; exact absurd (hcs_iff.mp h2) hne
    · simp only [h2, ↓reduceIte]
      constructor
      · intro _; exact ⟨by have := congrArg UScalar.bv h1; simpa [UScalar.bv_and] using this,
                        fun hc => h2 (hcs_iff.mpr hc)⟩
      · intro _; trivial

/-- **Theorem 9 (Universal Ring-3 RFLAGS Safety of `dispatch.dispatch`)**:
    For ANY execution of the top-level Ring-0 entry point `arch_x86_core.dispatch.dispatch`
    that succeeds (`= ok (to_64, ctx', regs', req')`), if the returned frame `regs'` is a
    Ring-3 user frame (`cs &&& 3 = 3` or `VM = 1`), then `regs'.frame.rflags` is
    **MATHEMATICALLY GUARANTEED** to satisfy:
      1. `IOPL = 1 < CPL = 3` (`rflagsIopl regs'.frame.rflags.bv = 1`) — guest can NEVER
         execute `CLI`/`STI`/`IN`/`OUT`!
      2. `IF = 1` (`rflagsIf regs'.frame.rflags.bv = true`) — guest can NEVER mask IRQs!
    Proved directly from the actual `dispatch.dispatch` + `X86.Ring0Trap.guest_exit_core_spec`
    with ZERO axioms! -/
theorem dispatch_always_sanitizes_ring3_rflags {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (fromPriv : arch_x86_core.trap.Privilege)
    (wide : Bool)
    (request : arch_x86_core.call.Request E)
    (to_64 : Bool)
    (ctx' : arch_x86_core.core_state.Core H)
    (regs' : arch_x86_core.arch_abi.Regs)
    (req' : arch_x86_core.call.Request E)
    (hrun : arch_x86_core.dispatch.dispatch HI EI ctx regs fromPriv wide request =
      ok (to_64, ctx', regs', req'))
    (hring3 : (regs'.frame.cs.bv &&& 3#64) = 3#64 ∨ (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64) :
    rflagsIopl regs'.frame.rflags.bv = 1 ∧ rflagsIf regs'.frame.rflags.bv = true := by
  unfold arch_x86_core.dispatch.dispatch at hrun
  rcases result_bind_eq_ok hrun with ⟨b, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨ctx1, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨ctx2, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨b1, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨⟨regs1, execute⟩, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨⟨ctx3, regs2, back⟩, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨i, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨i1, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨i2, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨p, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨b2, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨⟨ctx4, regs3⟩, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨⟨to_64', ctx5⟩, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨i3, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨i4, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨⟨ctx6, hw_vif⟩, _, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨o, ho, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨i5, hi5, hrun⟩
  rcases result_bind_eq_ok hrun with ⟨b3, _, hrun⟩
  have hregs_eq : regs' = { regs3 with frame := { regs3.frame with rflags := i5 } } := by
    by_cases hb3 : b3 = true
    · simp only [hb3, ↓reduceIte] at hrun
      rcases result_bind_eq_ok hrun with ⟨t, _, hrun⟩
      exact (congrArg (fun x => x.2.2.1) (Result.ok_injective hrun)).symm
    · simp only [hb3, Bool.false_eq_true, ↓reduceIte] at hrun
      by_cases hex : execute = true
      · simp only [hex, ↓reduceIte] at hrun
        rcases result_bind_eq_ok hrun with ⟨t, _, hrun⟩
        exact (congrArg (fun x => x.2.2.1) (Result.ok_injective hrun)).symm
      · simp only [hex, Bool.false_eq_true, ↓reduceIte] at hrun
        exact (congrArg (fun x => x.2.2.1) (Result.ok_injective hrun)).symm
  have hcs_eq : regs'.frame.cs = regs3.frame.cs := by rw [hregs_eq]
  have hrf_eq : regs'.frame.rflags = i5 := by rw [hregs_eq]
  have hspec := guest_exit_core_spec eflagsDefs_holds regs3.frame.cs regs3.frame.rflags hw_vif
  rw [ho] at hspec
  simp only [spec_ok] at hspec
  cases ho_val : o with
  | some rf =>
    rw [ho_val] at hi5 ho
    have hi5_eq := Result.ok_injective hi5
    have ⟨_, hiopl, hif⟩ := hspec rf ho_val
    rw [hrf_eq, ← hi5_eq]
    exact ⟨hiopl, hif⟩
  | none =>
    rw [ho_val] at hi5 ho
    have hi5_eq := Result.ok_injective hi5
    have ⟨hvm0, hcsne⟩ := (guest_exit_core_none_iff regs3.frame.cs regs3.frame.rflags hw_vif).mp ho
    rw [hcs_eq, hrf_eq, ← hi5_eq] at hring3
    rcases hring3 with hcs3 | hvm1
    · exact absurd hcs3 hcsne
    · exact absurd hvm0 hvm1

/-- **Theorem 10 (End-to-End Top-Level `dispatch.dispatch` for Ring-1 `Request.Replace`,
    Polymorphic over ALL 3 x86 Paging Modes `E`)**:
    A Ring-1 `INT 3` call into the top-level entry point `dispatch.dispatch` with
    `Request.Replace page incoming _`:
    1. Skips guest-entry timing and refreshes kernel mappings (no-op when generation is current),
    2. Dispatches through `arch_dispatch` → `mapping.replace_mappings` → `replace_low_page` →
       `live_paging.flush_tlb_for`,
    3. Updates `absGenericHw` ONLY at `index * 4096` to `decodeLeafPte newEntry`,
       flushes the entire TLB, and returns `Ok ()` in `Request.Replace`! -/
theorem dispatch_kernel_replace_refines {E : Type} [EntryModel E]
    (ctx ctx1 : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs)
    (wide : Bool)
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
    (old_res : core.result.Result Unit arch_x86_core.arch_ring0.mapping.MappingFailure)
    (newE : E) (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    -- Ring-1 `INT 3` call (not `EXECUTE`), Ring-1 CS/RFLAGS, matching `wide` mode
    (hint3 : regs.int_num = arch_x86_core.trap.VEC_BREAKPOINT)
    (hnot_exec : regs.rax ≠ arch_x86_core.call.arch_call.EXECUTE)
    (hring1_cs : (regs.frame.cs.bv &&& 3#64) = 1#64)
    (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hgen_cur : ctx.state.paging.kernel_generation = 0#u32)
    (hwide_sync : wide = match ctx.state.paging.mode with
      | arch_x86_core.paging.CoreCpuMode.Compat => true
      | _ => false)
    (hnot_64_mode : arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
    -- Same hardware assumptions as `replace_mappings_single_refines`
    (hlen : Slice.len incoming = 1#usize)
    (hidx0 : Slice.index_usize incoming 0#usize = ok entry)
    (hinv : GenericInv ctx1.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx1.hw index.val) = true)
    (hpde_w : (userPde ctx1.hw index.val &&& 0x2#64) ≠ 0#64)
    (henc : arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx page entry =
      ok (core.result.Result.Ok newE))
    (haddr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hprep : arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx1))
    (hprep_mode : ctx1.state.paging.mode = ctx.state.paging.mode)
    (hout_refs : ((EntryModel.isPresent (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val)) ||
                   ((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x400#64) != 0#64)) &&
                  !((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) != 0#64)) = true →
      1 < ctx1.hw.refs (EntryModel.frameOf E (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val))))
    (hnew_not_pt : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx1.hw index.val)
    (hrefs_room : ∀ f, ctx1.hw.refs f + 1 < 2 ^ 32)
    (hsync_all : ∀ c : arch_x86_core.core_state.Core (GenericHw E),
      ∃ c1, arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) c
              c.hw.machine.caps.physical_bits = ok (true, c1) ∧
            c1.hw = c.hw ∧ c1.state.paging.mode = c.state.paging.mode) :
    ∃ ctx_final,
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Kernel wide
        (arch_x86_core.call.Request.Replace page incoming old_res) =
        ok (wide, ctx_final, regs,
            arch_x86_core.call.Request.Replace page incoming (core.result.Result.Ok ())) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      (absGenericHw ctx_final.hw).spaces () (BitVec.ofNat 64 (index.val * 4096)) =
        decodeLeafPte ctx1.hw (EntryModel.toRaw newE) ∧
      ∀ va : BitVec 64, va ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absGenericHw ctx_final.hw).spaces () va = (absGenericHw ctx1.hw).spaces () va := by
  rcases replace_mappings_single_refines (E := E) ctx ctx1 page entry incoming newE index zf znum
      hlen hidx0 hinv hidx hpde_p hpde_w henc haddr hzf hznum hprep hprep_mode
      hout_refs hnew_not_pt hrefs_room hsync_all
    with ⟨ctx_final, hrep_map, htlb_f, hmode_pres, hself_f, hother_f⟩
  refine ⟨ctx_final, ?_, htlb_f, hself_f, hother_f⟩
  unfold arch_x86_core.dispatch.dispatch
  have href : arch_x86_core.live_paging.refresh_kernel_mappings_for
      (GenericHw.hardwareInst E) EntryModel.inst ctx = ok ctx := by
    unfold arch_x86_core.live_paging.refresh_kernel_mappings_for GenericHw.hardwareInst
    simp [hgen_cur]
  have hkcall_rt : ∀ kc,
      arch_x86_core.call.KernelCall.from_regs regs = ok kc →
      arch_x86_core.call.KernelCall.write_result kc regs = ok regs := by
    intro kc hkc
    unfold arch_x86_core.call.KernelCall.from_regs at hkc
    have h := Result.ok_injective hkc; subst h
    unfold arch_x86_core.call.KernelCall.write_result
    rfl
  have hvm_cast : core.convert.num.FromU64U32.from 0x0002_0000#u32 = 0x20000#u64 := rfl
  have hvm_zero : (regs.frame.rflags &&& core.convert.num.FromU64U32.from 0x0002_0000#u32) = 0#u64 := by
    rw [hvm_cast]
    apply UScalar.eq_of_val_eq
    have h1 : (regs.frame.rflags &&& 0x20000#u64).bv = 0#64 := by rw [UScalar.bv_and]; exact hno_vm
    exact congrArg BitVec.toNat h1
  have hpriv1 : arch_x86_core.trap.privilege_from_raw false regs.frame.cs =
      ok arch_x86_core.trap.Privilege.Kernel := by
    unfold arch_x86_core.trap.privilege_from_raw
    have hcs1 : (regs.frame.cs &&& 3#u64) = 1#u64 := by
      apply UScalar.eq_of_val_eq
      have h1 : (regs.frame.cs &&& 3#u64).bv = 1#64 := by rw [UScalar.bv_and]; exact hring1_cs
      exact congrArg BitVec.toNat h1
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok, hcs1]
    simp
  have his_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 regs = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rw [hnot_64_mode, Std.bind_ok]
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant
    simp
  have htoggle : arch_x86_core.dispatch.toggle_mode_if_needed
      (GenericHw.hardwareInst E) EntryModel.inst ctx_final regs wide = ok (wide, ctx_final) := by
    unfold arch_x86_core.dispatch.toggle_mode_if_needed
    rw [hmode_pres]
    have hcm : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
        ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat =
        ok (match ctx.state.paging.mode with
            | arch_x86_core.paging.CoreCpuMode.Compat => true
            | _ => false) := by
      cases ctx.state.paging.mode <;>
        unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
               arch_x86_core.paging.CoreCpuMode.read_discriminant <;> simp
    rw [hcm, Std.bind_ok, ← hwide_sync]
    simp only [↓reduceIte, hnot_64_mode, Std.bind_ok, his_vm86]
    have hneq64 : arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
        arch_x86_core.arch_abi.UserMode.Mode32 arch_x86_core.arch_abi.UserMode.Mode64 = ok false := by
      unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
             arch_x86_core.arch_abi.UserMode.read_discriminant; simp
    rw [hneq64, Std.bind_ok]
    cases hm : ctx.state.paging.mode <;> simp [hm, hwide_sync]
  have hexit_none : arch_x86_core.descriptors.guest_exit_core regs.frame.cs regs.frame.rflags false =
      ok none :=
    (guest_exit_core_none_iff regs.frame.cs regs.frame.rflags false).mpr
      ⟨hno_vm, by rw [hring1_cs]; decide⟩
  have hpeq_kg : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      arch_x86_core.trap.Privilege.Kernel arch_x86_core.trap.Privilege.Guest = ok false := by
    unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
           arch_x86_core.trap.Privilege.read_discriminant; simp
  have hpeq_kk : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      arch_x86_core.trap.Privilege.Kernel arch_x86_core.trap.Privilege.Kernel = ok true := by
    unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
           arch_x86_core.trap.Privilege.read_discriminant; simp
  have hnot_exec_b : (regs.rax = arch_x86_core.call.arch_call.EXECUTE) = False :=
    propext ⟨hnot_exec, False.elim⟩
  have hkc : ∃ kc, arch_x86_core.call.KernelCall.from_regs regs = ok kc := ⟨_, rfl⟩
  rcases hkc with ⟨kc, hkc_eq⟩
  have harch := arch_dispatch_replace (GenericHw.hardwareInst E) EntryModel.inst ctx kc page incoming
    old_res (core.result.Result.Ok ()) ctx_final hrep_map
  have hwr := hkcall_rt kc hkc_eq
  have hvm_nat : regs.frame.rflags.val &&& 131072 = 0 := congrArg BitVec.toNat hno_vm
  rw [hpeq_kg, Std.bind_ok]
  simp [href, hpeq_kk, hint3, hnot_exec_b, hkc_eq, harch, hwr,
        eflagsDefs_holds.vm_flag, lift, hvm_zero, hvm_nat, hpriv1, hpeq_kg, htoggle, hexit_none]
  congr 1; exact hint3.symm

-- 1-line instantiations of top-level `dispatch.dispatch` for ALL THREE x86 paging modes!
abbrev dispatch_kernel_replace_legacy :=
  @dispatch_kernel_replace_refines arch_x86_core.paging.Entry32 _
abbrev dispatch_kernel_replace_pae_and_long4 :=
  @dispatch_kernel_replace_refines arch_x86_core.paging.Entry64 _

-- ============================================================================
-- 5. Discharging Helper Obligations (`sync_pae_hw_pdpt_core`, `prepare_table`)
-- ============================================================================

/-- **Theorem 11 (`paging.sync_pae_hw_pdpt_core` on Legacy `Entry32`)**:
    In Legacy 32-bit mode (`is_pae = false`), `sync_pae_hw_pdpt_core` is ALWAYS an
    unconditional no-op returning `ok (true, ctx)` — zero hypotheses required! -/
theorem sync_pae_hw_pdpt_core_legacy {H G F : Type}
    (HI : arch_x86_core.hardware.Hardware H arch_x86_core.paging.Entry32 G F)
    (ctx : arch_x86_core.core_state.Core H) (phys_bits : Std.U32) :
    arch_x86_core.paging.sync_pae_hw_pdpt_core
      EntryModel.inst HI ctx phys_bits = ok (true, ctx) := by
  unfold arch_x86_core.paging.sync_pae_hw_pdpt_core
  rw [EntryModel.is_pae_eq (E := arch_x86_core.paging.Entry32), Std.bind_ok]
  rfl

/-- **Theorem 12 (`paging.prepare_table` Present+Writable Fast Path, Polymorphic in `E`)**:
    For ANY mode `E` (`Entry32` or `Entry64`), whenever the intermediate table slot
    is already present and hardware-writable, `prepare_table` returns `ok (true, ctx)`
    without allocating or modifying any state! -/
theorem prepare_table_present_writable {E : Type} [EntryModel E] {H G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (ctx : arch_x86_core.core_state.Core H)
    (slot : Std.Usize) (user : Bool) (zero_page : Std.U64) (e : E)
    (hload : arch_x86_core.live_paging.load_entry HI ctx.hw slot = ok e)
    (hpres : EntryModel.inst.present e = ok true)
    (hwr : EntryModel.inst.hw_writable e = ok true) :
    arch_x86_core.paging.prepare_table EntryModel.inst HI ctx slot user zero_page =
      ok (true, ctx) := by
  unfold arch_x86_core.paging.prepare_table
  rw [hload, Std.bind_ok, hpres, Std.bind_ok]
  simp only [↓reduceIte, Std.bind_ok, hload, hwr]

end DispatchRefinement
