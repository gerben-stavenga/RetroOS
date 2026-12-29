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
open X86.IntelCpu X86.PageWalk X86.Ring3Isolation X86.Ring0Trap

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
    succeeds: flushes the entire TLB (`∀ a, hw'.tlb a = none`) while preserving `absGenericHw`
    and `state.paging.mode`! -/
theorem flush_tlb_for_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hsync : ∃ ctx1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, ctx1) ∧
      absGenericHw ctx1.hw = absGenericHw ctx.hw ∧
      ctx1.state.paging.mode = ctx.state.paging.mode) :
    ∃ ctx_out,
      arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_out ∧
      (∀ a, ctx_out.hw.tlb a = none) ∧
      absGenericHw ctx_out.hw = absGenericHw ctx.hw ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode := by
  rcases hsync with ⟨ctx1, hsync_eq, habs1, hmode1⟩
  refine ⟨{ ctx1 with hw := { ctx1.hw with tlb := fun _ => none } }, ?_, fun _ => rfl, ?_, hmode1⟩
  · unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.live_paging.reload_cr3
    have hmach : (GenericHw.hardwareInst E).machine ctx.hw = ok ctx.hw.machine := rfl
    rw [hmach, Std.bind_ok, Std.bind_ok, hsync_eq, Std.bind_ok]
    dsimp only
    simp [massert, GenericHw.hardwareInst, GenericHw.x86Inst]
  · exact habs1

/-- Hardware-state relation preserved by `sync_pae_hw_pdpt_core`:
    only the `USER` bit (bit 2) of PAE `rootFrame[0..3)` may change. -/
structure SyncHwRel {E : Type} [EntryModel E] (hw hw' : GenericHw E) : Prop where
  rootFrame       : hw'.rootFrame = hw.rootFrame
  cr0             : hw'.cr0 = hw.cr0
  cr2             : hw'.cr2 = hw.cr2
  cr3             : hw'.cr3 = hw.cr3
  cr4             : hw'.cr4 = hw.cr4
  refs            : hw'.refs = hw.refs
  zeroFrame       : hw'.zeroFrame = hw.zeroFrame
  isShared        : hw'.isShared = hw.isShared
  sharedResources : hw'.sharedResources = hw.sharedResources
  kernelFrames    : hw'.kernelFrames = hw.kernelFrames
  savedFx         : hw'.savedFx = hw.savedFx
  savedRegs       : hw'.savedRegs = hw.savedRegs
  gen             : hw'.gen = hw.gen
  eferLma         : hw'.eferLma = hw.eferLma
  machine         : hw'.machine = hw.machine
  ram_ne          : ∀ f, f ≠ hw.rootFrame → hw'.ram f = hw.ram f
  ram_root_ge     : ∀ k, 3 ≤ k → hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k
  ram_root_lt     : ∀ k, k < 3 →
    (hw'.ram hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) = (hw.ram hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) ∧
    frame64 (hw'.ram hw.rootFrame k) = frame64 (hw.ram hw.rootFrame k) ∧
    present64 (hw'.ram hw.rootFrame k) = present64 (hw.ram hw.rootFrame k) ∧
    (hw'.ram hw.rootFrame k &&& 0x2#64) = (hw.ram hw.rootFrame k &&& 0x2#64) ∧
    (EntryModel.isPae (E := E) = false → hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k)

private lemma SyncHwRel.refl {E : Type} [EntryModel E] (hw : GenericHw E) : SyncHwRel hw hw where
  rootFrame := rfl; cr0 := rfl; cr2 := rfl; cr3 := rfl; cr4 := rfl; refs := rfl
  zeroFrame := rfl; isShared := rfl; sharedResources := rfl; kernelFrames := rfl
  savedFx := rfl; savedRegs := rfl; gen := rfl; eferLma := rfl; machine := rfl
  ram_ne := fun _ _ => rfl; ram_root_ge := fun _ _ => rfl
  ram_root_lt := fun _ _ => ⟨rfl, rfl, rfl, rfl, fun _ => rfl⟩

/-- `SyncHwRel` + TLB flush preserves `GenericInv` across ALL 3 paging modes! -/
theorem SyncHwRel.preserves_inv_flushed {E : Type} [EntryModel E] {hw hw' : GenericHw E}
    (hrel : SyncHwRel hw hw') (hinv : GenericInv hw) :
    GenericInv (E := E) { hw' with tlb := fun _ => none } := by
  have hrf' : ({ hw' with tlb := fun _ => none } : GenericHw E).rootFrame = hw.rootFrame := hrel.rootFrame
  have hupde : ∀ idx, idx < 786432 → userPde (E := E) { hw' with tlb := fun _ => none } idx = userPde hw idx := by
    intro idx hidx; unfold userPde; rw [hrf']; dsimp only
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      by_cases hlt : idx / 1024 < 3
      · exact (hrel.ram_root_lt _ hlt).2.2.2.2 hp
      · exact hrel.ram_root_ge _ (by omega)
    · simp only [↓reduceIte]
      have hlt : idx / 262144 < 3 := by omega
      obtain ⟨_, hfr, hpr, _, _⟩ := hrel.ram_root_lt (idx / 262144) hlt
      rw [hpr, hfr]
      split_ifs
      · exact congrFun (hrel.ram_ne _ (hinv.pae_pd_not_root hp _ hlt)) _
      · rfl
  have hlpf : ∀ idx, idx < 786432 → leafPtFrame (E := E) { hw' with tlb := fun _ => none } idx = leafPtFrame hw idx := by
    intro idx hidx; unfold leafPtFrame; rw [hupde idx hidx]
  have hpte_eq : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
      hw'.ram (leafPtFrame hw idx) (leafPtIdx E idx) = hw.ram (leafPtFrame hw idx) (leafPtIdx E idx) := by
    intro idx hidx hpde
    exact congrFun (hrel.ram_ne _ (hinv.pt_not_root idx hidx hpde)) _
  constructor
  · intro idx acc hidx hpde hw_pde hpdpt hacc
    rw [hupde idx hidx] at hpde hw_pde
    rw [hlpf idx hidx]
    cases hp : EntryModel.isPae (E := E)
    · have hram_all : hw'.ram = hw.ram := by
        funext f i
        by_cases hf : f = hw.rootFrame
        · subst hf
          by_cases hlt : i < 3
          · exact (hrel.ram_root_lt i hlt).2.2.2.2 hp
          · exact hrel.ram_root_ge i (by omega)
        · exact congrFun (hrel.ram_ne f hf) i
      have hw0 := hinv.walk_leaf_slot idx acc hidx hpde hw_pde (by rw [hp]; intro h; cases h) hacc
      unfold walkMode at hw0 ⊢; simp only [hp, ↓reduceIte] at hw0 ⊢
      unfold GenericHw.physMem at hw0 ⊢; rw [hrf']; dsimp only at hw0 ⊢
      rw [hram_all]; exact hw0
    · have hlt : idx / 262144 < 3 := by omega
      obtain ⟨_, hfr, hpr, hw2, _⟩ := hrel.ram_root_lt (idx / 262144) hlt
      have hpdpt0 : present64 (hw.ram hw.rootFrame (idx / 262144)) = true ∧
                    (hw.ram hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
        have h := hpdpt hp; rw [hrf'] at h; dsimp only at h; rw [hpr, hw2] at h; exact h
      have hw0 := hinv.walk_leaf_slot idx acc hidx hpde hw_pde (fun _ => hpdpt0) hacc
      unfold walkMode at hw0 ⊢; simp only [hp, ↓reduceIte] at hw0 ⊢
      unfold walkNormalRootMem GenericHw.physMem at hw0 ⊢; rw [hrf']; dsimp only at hw0 ⊢
      -- In PAE mode, `slot_address idx` has top 2 bits = 3 (`rootFrame[3]`, unchanged!)
      have hidx0 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 30).toNat = 3 := by
        unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
      have hidx1 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 21 &&& 511#32).toNat = idx / 262144 := by
        unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        rw [h511]; omega
      have hidx2 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 12 &&& 511#32).toNat = (idx / 512) % 512 := by
        unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        rw [h511]; omega
      rw [hidx0, hidx1, hidx2] at hw0 ⊢
      rw [hrel.ram_root_ge 3 (by omega)]
      obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
      have hcp_eq : checkPerm64 (hw'.ram hw.rootFrame (idx / 262144)) acc =
                    checkPerm64 (hw.ram hw.rootFrame (idx / 262144)) acc := by
        unfold checkPerm64; unfold present64 at hpr
        rcases hacc with rfl | rfl
        · simp [ring0Read, hpr]
        · simp [ring0Write, hpr, hw2]
      by_cases hcp3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true
      · simp only [hcp3, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3] at hw0 ⊢
        rw [hcp_eq, hfr]
        by_cases hcp1 : checkPerm64 (hw.ram hw.rootFrame (idx / 262144)) acc = true
        · simp only [hcp1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hw0 ⊢
          rw [congrFun (hrel.ram_ne _ (hinv.pae_pd_not_root hp _ hlt)) _]
          exact hw0
        · simp only [hcp1, Bool.not_false, ↓reduceIte] at hw0 ⊢
          exact hw0
      · simp only [hcp3, Bool.not_false, ↓reduceIte] at hw0 ⊢
        exact hw0
  · intro hp f i
    by_cases hf : f = hw.rootFrame
    · subst hf
      by_cases hlt : i < 3
      · rw [(hrel.ram_root_lt i hlt).2.2.2.2 hp]; exact hinv.ram_hi_zero hp _ _
      · rw [hrel.ram_root_ge i (by omega)]; exact hinv.ram_hi_zero hp _ _
    · rw [congrFun (hrel.ram_ne f hf) i]; exact hinv.ram_hi_zero hp f i
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx, hrf']
    exact hinv.pt_not_root idx hidx hpde
  · intro idx k hidx hpde hp hk; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx, hrf']; dsimp only
    by_cases hk3 : k < 3
    · rw [(hrel.ram_root_lt k hk3).2.1]; exact hinv.pt_not_pd idx k hidx hpde hp hk
    · rw [hrel.ram_root_ge k (by omega)]; exact hinv.pt_not_pd idx k hidx hpde hp hk
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx]; dsimp only; rw [hrel.zeroFrame]
    exact hinv.pt_not_zero idx hidx hpde
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx]; dsimp only; rw [hrel.isShared]
    exact hinv.pt_not_shared idx hidx hpde
  · intro idx j hidx hj hpde_i hpde_j
    rw [hupde idx hidx] at hpde_i; rw [hupde j hj] at hpde_j
    rw [hlpf idx hidx, hlpf j hj]; dsimp only
    rw [hpte_eq j hj hpde_j]; exact hinv.pt_not_data idx j hidx hj hpde_i hpde_j
  · intro idx j hidx hj hne hpde_i hpde_j
    rw [hupde idx hidx] at hpde_i; rw [hupde j hj] at hpde_j
    rw [hlpf idx hidx, hlpf j hj]; exact hinv.pt_unique idx j hidx hj hne hpde_i hpde_j
  · intro f; dsimp only; rw [hrel.refs]; exact hinv.refs_lt_max f
  · rw [hrf']; dsimp only; rw [hrel.zeroFrame]; exact hinv.root_not_zero
  · rw [hrf']; exact hinv.root_ne_null
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx]
    exact hinv.pt_ne_null idx hidx hpde
  · rw [hrf']; dsimp only; rw [hrel.isShared]; exact hinv.root_not_shared
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx, hrf']; dsimp only
    rw [hpte_eq idx hidx hpde]; exact hinv.root_not_data idx hidx hpde
  · intro hp; rw [hrf']; dsimp only; rw [hrel.ram_root_ge 768 (by omega)]
    exact hinv.legacy_root_self hp
  · intro hp; rw [hrf']; dsimp only; rw [hrel.ram_root_ge 3 (by omega)]
    exact hinv.pae_root_self hp
  · intro hp k hk; rw [hrf']; dsimp only; rw [(hrel.ram_root_lt k hk).2.1]
    exact hinv.pae_pd_not_root hp k hk
  · intro hp; rw [hrf']; dsimp only; rw [hrel.machine]
    obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
    refine ⟨h1, h2, fun k hk => ?_⟩
    by_cases hk3 : k < 3
    · rw [(hrel.ram_root_lt k hk3).1]; exact h3 k hk
    · rw [hrel.ram_root_ge k (by omega)]; exact h3 k hk
  · dsimp only [GenericHw.paeEnabled]; rw [hrel.cr4]; exact hinv.cr4_pae_matches
  · dsimp only; rw [hrel.cr0]; exact hinv.cr0_pg_on
  · intro _ _ _ _ h; cases h
  · rw [hrf']; dsimp only; rw [hrel.kernelFrames]; exact hinv.kernel_not_root
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx]; dsimp only
    rw [hrel.kernelFrames]; exact hinv.kernel_not_pt idx hidx hpde
  · intro idx hidx hpde; rw [hupde idx hidx] at hpde; rw [hlpf idx hidx]; dsimp only
    rw [hrel.kernelFrames, hpte_eq idx hidx hpde]; exact hinv.kernel_not_data idx hidx hpde
  · intro hp; rw [hrf']; dsimp only; rw [hrel.ram_root_ge 5 (by omega)]
    exact hinv.pae_pml4_mapped hp
  · intro hp
    obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
    have hpml4 : frame64 (hw'.ram hw'.rootFrame 5) = frame64 (hw.ram hw.rootFrame 5) := by
      rw [hrel.rootFrame, hrel.ram_root_ge 5 (by omega)]
    have hpml4' : frame64 (hw'.ram ({ hw' with tlb := fun _ => none } : GenericHw E).rootFrame 5) =
        frame64 (hw.ram hw.rootFrame 5) := by
      rw [hrf', hrel.ram_root_ge 5 (by omega)]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · dsimp only; rw [hpml4', hrf']; exact h1
    · dsimp only; rw [hpml4', hrel.zeroFrame]; exact h2
    · dsimp only; rw [hpml4', hrel.isShared]; exact h3
    · dsimp only; rw [hpml4', hrel.kernelFrames]; exact h4
    · intro k hk hp_k; dsimp only at hp_k ⊢
      obtain ⟨_, hfr, hpr, _, _⟩ := hrel.ram_root_lt k hk
      rw [hrf', hpr] at hp_k
      rw [hpml4', hrf', hfr]; exact h5 k hk hp_k
    · intro idx hidx hpde
      rw [hupde idx hidx] at hpde
      have hlpf0 := hlpf idx hidx
      have hpte0 := hpte_eq idx hidx hpde
      dsimp only
      rw [hpml4', hlpf0, hpte0]
      exact h6 idx hidx hpde
  · intro hp
    have hcr3_f : ({ hw' with tlb := fun _ => none } : GenericHw E).cr3Frame = hw.cr3Frame := by
      unfold GenericHw.cr3Frame; simp [hrel.cr3]
    have hcr3_ne_root : hw.cr3Frame ≠ hw.rootFrame := hinv.cr3Frame_ne_root hp
    have hcr3_v := hinv.pae_cr3_valid hp
    refine ⟨?_, ?_⟩
    · rw [hcr3_f, hrf']; dsimp only; rw [hrel.ram_root_ge 6 (by omega)]; exact hcr3_v.1
    · rw [hcr3_f, hrf']; dsimp only; rw [hrel.eferLma]
      cases hl : hw.eferLma
      · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hcr3_v ⊢
        rw [hrel.kernelFrames]; exact hcr3_v.2
      · simp only [hl, ↓reduceIte] at hcr3_v ⊢
        have hram_c : hw'.ram hw.cr3Frame 0 = hw.ram hw.cr3Frame 0 :=
          congrFun (hrel.ram_ne _ hcr3_ne_root) 0
        rw [hrel.ram_root_ge 5 (by omega), hram_c]
        exact hcr3_v.2

/-- **Theorem 0a (`paging.sync_pae_hw_pdpt_core` Sync-Only Soundness, Polymorphic across ALL `E` and ALL 3 Modes!)**:
    Only requires `pae_root_self`, `pae_phys_bits`, `paeEnabled`, and `htlb_root` (no user-table disjointness),
    so it also applies to temporary trampoline states during `PAE ↔ Compat` mode switches! -/
theorem sync_pae_hw_pdpt_core_sync_only {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hpae_self : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame 3) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame 3) = ctx.hw.rootFrame)
    (hpae_pb : EntryModel.isPae (E := E) = true →
      32 ≤ ctx.hw.machine.caps.physical_bits.val ∧ ctx.hw.machine.caps.physical_bits.val ≤ 52 ∧
      ∀ k : Nat, k < 4 →
        (ctx.hw.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) <
          (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hpae_cr4 : EntryModel.isPae (E := E) = true → ctx.hw.paeEnabled = true)
    (hcr3_ne_root : EntryModel.isPae (E := E) = true → ctx.hw.cr3Frame ≠ ctx.hw.rootFrame)
    (htlb_root : EntryModel.isPae (E := E) = true →
      ∀ (k : Nat) (acc : Access) (frame : BitVec 64) (perms : Perms), k < 4 →
        (acc = ring0Read ∨ acc = ring0Write) →
        ctx.hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) =
          some (frame, perms) →
        (if perms.allows acc then some (frame, BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8))) else none) =
          walkMode E ctx.hw.physMem ctx.hw.rootFrame (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc) :
    ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, c1) ∧
      c1.state.paging.mode = ctx.state.paging.mode ∧
      c1.state.paging.kernel_generation = ctx.state.paging.kernel_generation ∧
      c1.state.ring1_regs = ctx.state.ring1_regs ∧
      c1.state.supply = ctx.state.supply ∧
      c1.state.gdt = ctx.state.gdt ∧
      SyncHwRel ctx.hw c1.hw := by
  unfold arch_x86_core.paging.sync_pae_hw_pdpt_core
  rw [EntryModel.is_pae_eq (E := E), Std.bind_ok]
  cases hp : EntryModel.isPae (E := E)
  · exact ⟨ctx, rfl, rfl, rfl, rfl, rfl, rfl, SyncHwRel.refl _⟩
  · -- `EntryModel.isPae E = true` (`Entry64`: Legacy / PAE / Compat)
    by_cases hleg : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy
    · have heq : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
          ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Legacy = ok true := by
        rw [hleg]; unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
                          arch_x86_core.paging.CoreCpuMode.read_discriminant; simp
      rw [heq, Std.bind_ok]; exact ⟨ctx, rfl, rfl, rfl, rfl, rfl, rfl, SyncHwRel.refl _⟩
    · have hpc : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae ∨
                 ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat := by
        cases h : ctx.state.paging.mode <;> simp_all
      -- Helper for `Usize` arithmetic
      have hu_add : ∀ a b c : Std.Usize, a.val + b.val = c.val → (a + b : Result Std.Usize) = ok c := by
        intro a b c h
        simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
                   Result.ofOption]
        split_ifs with hb
        · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
        · exfalso; apply hb; rw [decide_eq_true_eq]
          change a.val + b.val < 2 ^ UScalarTy.Usize.numBits
          have := c.hBounds; omega
      have hu_sub : ∀ a b c : Std.Usize, b.val ≤ a.val → a.val - b.val = c.val → (a - b : Result Std.Usize) = ok c := by
        intro a b c hle h
        simp only [HSub.hSub, Sub.sub, UScalar.sub]
        have hlt : ¬ (a.val < b.val) := by omega
        simp only [hlt, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
        change (a.val - b.val) % 2 ^ UScalarTy.Usize.numBits = c.val
        rw [h, Nat.mod_eq_of_lt c.hBounds]
      have hu_mul : ∀ a b c : Std.Usize, a.val * b.val = c.val → (a * b : Result Std.Usize) = ok c := by
        intro a b c h
        simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
                   Result.ofOption]
        split_ifs with hb
        · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
        · exfalso; apply hb; rw [decide_eq_true_eq]
          change a.val * b.val < 2 ^ UScalarTy.Usize.numBits
          have := c.hBounds; omega
      have hu_div : ∀ a b c : Std.Usize, b.val ≠ 0 → a.val / b.val = c.val → (a / b : Result Std.Usize) = ok c := by
        intro a b c hne h
        simp only [HDiv.hDiv, UScalar.div]
        have hneb : (b.bv != 0) = true := by
          simp only [bne_iff_ne, ne_eq]; intro h0; apply hne
          exact congrArg BitVec.toNat h0
        simp only [hneb, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
        change a.val / b.val = c.val; exact h
      have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
      have hpres_eq : ∀ e : E, EntryModel.inst.present e = ok (EntryModel.isPresent (EntryModel.toRaw e)) := by
        intro e; rw [EntryModel.present_def]
        unfold arch_x86_core.paging.Entry.present.default arch_x86_core.paging.flags.PRESENT EntryModel.isPresent
        rw [EntryModel.raw_eq, Std.bind_ok, hsh0, Std.bind_ok]; simp only [lift, Std.bind_ok]; rfl
      have hrec_compat : arch_x86_core.paging.recursive_idx_for_mode 4#usize 512#usize = ok 787971#usize := by
        unfold arch_x86_core.paging.recursive_idx_for_mode
        have hd1 := hu_div 786432#usize 512#usize 1536#usize (by scalar_tac) (by scalar_tac)
        have ha1 := hu_add 786432#usize 1536#usize 787968#usize (by scalar_tac)
        have hi1 := hu_add 1#usize 1#usize 2#usize (by scalar_tac)
        have hd2 := hu_div 787968#usize 512#usize 1539#usize (by scalar_tac) (by scalar_tac)
        have ha2 := hu_add 786432#usize 1539#usize 787971#usize (by scalar_tac)
        have hi2 := hu_add 2#usize 1#usize 3#usize (by scalar_tac)
        have hd3 := hu_div 787971#usize 512#usize 1539#usize (by scalar_tac) (by scalar_tac)
        have hi3 := hu_add 3#usize 1#usize 4#usize (by scalar_tac)
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
        simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd1, ha1, hi1]
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
        simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd2, ha2, hi2]
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
        simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd3, ha2, hi3]
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]; simp
      have hroot_base : arch_x86_core.paging.CpuPaging.root_base ctx.state.paging = ok 787968#usize := by
        unfold arch_x86_core.paging.CpuPaging.root_base arch_x86_core.paging.root_base_for_mode
        have hsub := hu_sub 787971#usize 786432#usize 1539#usize (by scalar_tac) (by scalar_tac)
        have hmul := hu_mul 1539#usize 512#usize 787968#usize (by scalar_tac)
        rcases hpc with hm | hm
        · rw [hm]; rw [Std.bind_ok]
          trans (do let i ← arch_x86_core.paging.recursive_idx_for_mode 3#usize 512#usize
                    let i1 ← i - arch_x86_core.paging.PAGE_TABLE_BASE_IDX
                    i1 * 512#usize)
          · rfl
          · rw [HardwareModel.recursive_idx_pae, Std.bind_ok]
            unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
            rw [hsub, Std.bind_ok, hmul]
        · rw [hm]; rw [Std.bind_ok]
          trans (do let i ← arch_x86_core.paging.recursive_idx_for_mode 4#usize 512#usize
                    let i1 ← i - arch_x86_core.paging.PAGE_TABLE_BASE_IDX
                    i1 * 512#usize)
          · rfl
          · rw [hrec_compat, Std.bind_ok]
            unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
            rw [hsub, Std.bind_ok, hmul]
      have hnot_leg : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
          ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Legacy = ok false := by
        rcases hpc with hm | hm <;> rw [hm] <;>
          unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
                 arch_x86_core.paging.CoreCpuMode.read_discriminant <;> simp
      have hset_u : ∃ su : Bool,
          arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
            ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat = ok su := by
        rcases hpc with hm | hm <;> rw [hm]
        · exact ⟨false, by unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq arch_x86_core.paging.CoreCpuMode.read_discriminant; simp⟩
        · exact ⟨true, by unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq arch_x86_core.paging.CoreCpuMode.read_discriminant; simp⟩
      rcases hset_u with ⟨su, hsu⟩
      -- Walk lemma for root slots `787968 + k` (`k < 4`) using `pae_root_self`
      have hwalk_root : ∀ (h : GenericHw E) (k : Nat) (acc : Access),
          k < 4 → (acc = ring0Read ∨ acc = ring0Write) →
          present64 (h.ram h.rootFrame 3) = true →
          (h.ram h.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
          frame64 (h.ram h.rootFrame 3) = h.rootFrame →
          walkMode E h.physMem h.rootFrame
            (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc =
          some (h.rootFrame, BitVec.ofNat 12 (k * 8)) := by
        intro h k acc hk hacc hp3 hw3 hf3
        have hperm3 : checkPerm64 (h.ram h.rootFrame 3) acc = true := by
          unfold checkPerm64; unfold present64 at hp3
          rcases hacc with rfl | rfl
          · simp [ring0Read, hp3]
          · have hwb : ((h.ram h.rootFrame 3 &&& 0x2#64) != 0#64) = true := by simpa using hw3
            simp [ring0Write, hp3, hwb]
        unfold walkMode; simp only [hp, ↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem
        have hidx0 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 30).toNat = 3 := by
          simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
        have hidx1 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 21 &&& 511#32).toNat = 3 := by
          simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          rw [h511]; omega
        have hidx2 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 12 &&& 511#32).toNat = 3 := by
          simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          rw [h511]; omega
        have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) =
            BitVec.ofNat 12 (k * 8) := by
          apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]; omega
        dsimp only
        rw [hidx0, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
        rw [hidx1, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
        rw [hidx2, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hoff]
      have hload_root : ∀ (h : GenericHw E) (slot : Std.Usize) (k : Nat),
          k < 4 → slot.val = 787968 + k →
          h.rootFrame = ctx.hw.rootFrame → h.paeEnabled = true → h.tlb = ctx.hw.tlb →
          present64 (h.ram h.rootFrame 3) = true →
          (h.ram h.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
          frame64 (h.ram h.rootFrame 3) = h.rootFrame →
          arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) h slot =
            ok (EntryModel.ofRaw (h.ram h.rootFrame k)) := by
        intro h slot k hk hsv hrf_h hpae_h htlb_h hp3 hw3 hf3
        rcases EntryModel.slot_address_eq (E := E) slot (by omega) with ⟨addr, hslot, haddr_val⟩
        have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
        have haddr_bv : BitVec.setWidth 32 addr.bv =
            BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) := by
          apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
          have h0 : addr.val = 3221225472 + (787968 + k) * 8 := by rw [haddr_val, hsv, heb]
          exact congrArg (· % 2 ^ 32) h0
        unfold arch_x86_core.live_paging.load_entry; simp only [GenericHw.hardwareInst]
        rw [hslot, Std.bind_ok]; unfold arch_x86_core.live_paging.read_entry_at
        rw [EntryModel.is_pae_eq, hp]; simp only [↓reduceIte, Std.bind_ok]
        have hld : (GenericHw.x86Inst E).load core.marker.CopyU64 h addr = h.readU64 addr := by
          unfold GenericHw.x86Inst GenericHw.load; simp [hpae_h]
        have hmmu : h.mmuTranslate (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) ring0Read =
            some (h.rootFrame, BitVec.ofNat 12 (k * 8)) := by
          unfold GenericHw.mmuTranslate; dsimp only; rw [htlb_h]
          cases htc : ctx.hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) with
          | none =>
            unfold GenericHw.hwWalk; simp only [hpae_h, ↓reduceIte]
            have hw0 := hwalk_root h k ring0Read hk (Or.inl rfl) hp3 hw3 hf3
            unfold walkMode at hw0; simp only [hp, ↓reduceIte] at hw0; exact hw0
          | some fp =>
            rcases fp with ⟨fr, pr⟩; dsimp only
            rw [htlb_root hp k ring0Read fr pr hk (Or.inl rfl) htc]
            rcases hpae_self hp with ⟨hp3_0, hw3_0, hf3_0⟩
            have hw_c := hwalk_root ctx.hw k ring0Read hk (Or.inl rfl) hp3_0 hw3_0 hf3_0
            rw [hw_c, hrf_h]
        rw [hld]; unfold GenericHw.readU64; rw [haddr_bv, hmmu]
        have hoff : (BitVec.ofNat 12 (k * 8)).toNat / 8 = k := by
          rw [BitVec.toNat_ofNat]; omega
        simp only [hoff, Std.bind_ok, EntryModel.from_raw_eq]
      have hswap_root : ∀ (h : GenericHw E) (slot : Std.Usize) (k : Nat) (val : E),
          k < 4 → slot.val = 787968 + k →
          h.rootFrame = ctx.hw.rootFrame → h.paeEnabled = true → h.tlb = ctx.hw.tlb →
          present64 (h.ram h.rootFrame 3) = true →
          (h.ram h.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
          frame64 (h.ram h.rootFrame 3) = h.rootFrame →
          arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) h slot val =
            ok (EntryModel.ofRaw (h.ram h.rootFrame k),
                { h with ram := fun f i => if f = h.rootFrame ∧ i = k then EntryModel.toRaw val else h.ram f i }) := by
        intro h slot k val hk hsv hrf_h hpae_h htlb_h hp3 hw3 hf3
        rcases EntryModel.slot_address_eq (E := E) slot (by omega) with ⟨addr, hslot, haddr_val⟩
        have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
        have haddr_bv : BitVec.setWidth 32 addr.bv =
            BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) := by
          apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
          have h0 : addr.val = 3221225472 + (787968 + k) * 8 := by rw [haddr_val, hsv, heb]
          exact congrArg (· % 2 ^ 32) h0
        unfold arch_x86_core.live_paging.swap_entry; simp only [GenericHw.hardwareInst]
        rw [hslot, Std.bind_ok, EntryModel.is_pae_eq, hp]
        simp only [↓reduceIte, Std.bind_ok, EntryModel.raw_eq, GenericHw.x86Inst, GenericHw.swapU64]
        have hmmu : h.mmuTranslate (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) ring0Write =
            some (h.rootFrame, BitVec.ofNat 12 (k * 8)) := by
          unfold GenericHw.mmuTranslate; dsimp only; rw [htlb_h]
          cases htc : ctx.hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) with
          | none =>
            unfold GenericHw.hwWalk; simp only [hpae_h, ↓reduceIte]
            have hw0 := hwalk_root h k ring0Write hk (Or.inr rfl) hp3 hw3 hf3
            unfold walkMode at hw0; simp only [hp, ↓reduceIte] at hw0; exact hw0
          | some fp =>
            rcases fp with ⟨fr, pr⟩; dsimp only
            rw [htlb_root hp k ring0Write fr pr hk (Or.inr rfl) htc]
            rcases hpae_self hp with ⟨hp3_0, hw3_0, hf3_0⟩
            have hw_c := hwalk_root ctx.hw k ring0Write hk (Or.inr rfl) hp3_0 hw3_0 hf3_0
            rw [hw_c, hrf_h]
        rw [haddr_bv, hmmu]
        have hoff : (BitVec.ofNat 12 (k * 8)).toNat / 8 = k := by
          rw [BitVec.toNat_ofNat]; omega
        dsimp only; rw [hoff]; simp only [Std.bind_ok, EntryModel.from_raw_eq]
        exact (Std.bind_ok _ _).trans rfl
      -- Range-step helper
      have hrange_lt : ∀ (a b a1 : Std.Usize), a.val < b.val → a1.val = a.val + 1 →
          core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := a, «end» := b } =
          ok (some a, { start := a1, «end» := b }) := by
        intro a b a1 hlt ha1
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
               core.clone.CloneUsize core.clone.impls.CloneUsize.clone
               core.iter.range.UScalarStep.forward_checked
        have hle : a.val + (1#usize).val ≤ UScalar.max UScalarTy.Usize := by scalar_tac
        have hdec : decide (a.val < b.val) = true := decide_eq_true hlt
        simp only [hdec, ↓reduceIte, Std.bind_ok, hle, ↓reduceDIte]
        congr 2; congr 1; apply UScalar.eq_of_val_eq; simp [ha1]
      -- Single step of `loop0` (parametric in `root` and `end_` to avoid `cMax` in `dsimp`)
      have hloop0_step : ∀ (root end_ : Std.Usize) (h : GenericHw E) (i i1 slot : Std.Usize) (k : Nat),
          k < end_.val → k < 3 → i.val = k → i1.val = k + 1 →
          (root + i : Result Std.Usize) = ok slot → slot.val = 787968 + k →
          h.rootFrame = ctx.hw.rootFrame → h.cr3 = ctx.hw.cr3 → h.paeEnabled = true → h.tlb = ctx.hw.tlb →
          present64 (h.ram h.rootFrame 3) = true →
          (h.ram h.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
          frame64 (h.ram h.rootFrame 3) = h.rootFrame →
          ∃ h' : GenericHw E,
            arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
              { start := i, «end» := end_ } h root su =
            arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
              { start := i1, «end» := end_ } h' root su ∧
            h'.rootFrame = h.rootFrame ∧ h'.zeroFrame = h.zeroFrame ∧
            h'.isShared = h.isShared ∧ h'.sharedResources = h.sharedResources ∧
            h'.machine = h.machine ∧ h'.paeEnabled = h.paeEnabled ∧ h'.tlb = h.tlb ∧
            h'.cr0 = h.cr0 ∧ h'.cr2 = h.cr2 ∧ h'.cr3 = h.cr3 ∧ h'.cr4 = h.cr4 ∧ h'.refs = h.refs ∧
            h'.kernelFrames = h.kernelFrames ∧ h'.savedFx = h.savedFx ∧
            h'.savedRegs = h.savedRegs ∧ h'.gen = h.gen ∧ h'.eferLma = h.eferLma ∧
            (∀ f, f ≠ h.rootFrame → h'.ram f = h.ram f) ∧
            (∀ j, j ≠ k → h'.ram h.rootFrame j = h.ram h.rootFrame j) ∧
            (h'.ram h.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) = (h.ram h.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) ∧
            frame64 (h'.ram h.rootFrame k) = frame64 (h.ram h.rootFrame k) ∧
            present64 (h'.ram h.rootFrame k) = present64 (h.ram h.rootFrame k) ∧
            (h'.ram h.rootFrame k &&& 0x2#64) = (h.ram h.rootFrame k &&& 0x2#64) := by
        intro root end_ h i i1 slot k hke hk hik hi1k hadd hsv hrf_h hcr3_h hpae_h htlb_h hp3 hw3 hf3
        have hnx := hrange_lt i end_ i1 (by omega) (by omega)
        have hlt_b : ¬ (slot >= arch_x86_core.paging.NUM_ENTRIES) := by
          unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
        have hld := hload_root h slot k (by omega) hsv hrf_h hpae_h htlb_h hp3 hw3 hf3
        have hraw : EntryModel.toRaw (EntryModel.ofRaw (E := E) (h.ram h.rootFrame k)) = h.ram h.rootFrame k := by
          rw [EntryModel.toRaw_ofRaw, hp]; rfl
        have hflU : arch_x86_core.paging.flags.USER = ok 0x4#u64 := by
          unfold arch_x86_core.paging.flags.USER; rfl
        by_cases hpk : EntryModel.isPresent (h.ram h.rootFrame k) = true
        · let newRaw : BitVec 64 := if su then h.ram h.rootFrame k ||| 0x4#64 else h.ram h.rootFrame k &&& ~~~0x4#64
          have hsw := hswap_root h slot k (EntryModel.ofRaw newRaw) (by omega) hsv hrf_h hpae_h htlb_h hp3 hw3 hf3
          have hnew_raw : EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw) = newRaw := by
            rw [EntryModel.toRaw_ofRaw, hp]; rfl
          let h' : GenericHw E :=
            { h with ram := fun f j => if f = h.rootFrame ∧ j = k then newRaw else h.ram f j }
          have hrf_h' : h'.rootFrame = h.rootFrame := by
            have hne_c : h.cr3Frame ≠ h.rootFrame := by
              have hc : h.cr3Frame = ctx.hw.cr3Frame := by unfold GenericHw.cr3Frame; rw [hcr3_h]
              rw [hc, hrf_h]; exact hcr3_ne_root hp
            exact GenericHw.rootFrame_update_ram h _ (fun _ => by cases h.eferLma <;> simp [hne_c])
          refine ⟨h', ?_, hrf_h', rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                  rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                  fun f hf => by funext j; simp [h', hf],
                  fun j hj => by simp [h', hj], ?_, ?_, ?_, ?_⟩
          · rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
            rw [hnx, Std.bind_ok]
            trans (do
              let i1' ← root + i
              if i1' >= arch_x86_core.paging.NUM_ENTRIES then ok h
              else
                let e ← arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) h i1'
                let b ← EntryModel.inst.present e
                if b then
                  let raw ←
                    if su then do let i2 ← EntryModel.inst.raw e; let i3 ← arch_x86_core.paging.flags.USER; ok (i2 ||| i3)
                    else do let i2 ← EntryModel.inst.raw e; let i3 ← arch_x86_core.paging.flags.USER; let i4 ← lift (~~~ i3); ok (i2 &&& i4)
                  let t1 ← EntryModel.inst.from_raw raw
                  let (_, t2) ← arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) h i1' t1
                  arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := i1, «end» := end_ } t2 root su
                else
                  arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := i1, «end» := end_ } h root su)
            · rfl
            · rw [hadd, Std.bind_ok]
              simp only [hlt_b, ↓reduceIte, hld, Std.bind_ok, hpres_eq, hraw, hpk,
                         EntryModel.raw_eq, hflU, lift, EntryModel.from_raw_eq]
              cases su
              · simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
                have hbv : (⟨h.ram h.rootFrame k⟩ : Std.U64) &&& ~~~0x4#u64 = ⟨newRaw⟩ := rfl
                rw [hbv, hsw, Std.bind_ok]; simp [h', hnew_raw]
              · simp only [↓reduceIte, Std.bind_ok]
                have hbv : (⟨h.ram h.rootFrame k⟩ : Std.U64) ||| 0x4#u64 = ⟨newRaw⟩ := rfl
                rw [hbv, hsw, Std.bind_ok]; simp [h', hnew_raw]
          · simp only [h', newRaw]
            cases su <;> simp only [Bool.false_eq_true, ↓reduceIte] <;>
              generalize h.ram h.rootFrame k = x <;> clear * - <;> bv_decide
          · simp only [h', newRaw, frame64]
            cases su <;> simp only [Bool.false_eq_true, ↓reduceIte] <;>
              generalize h.ram h.rootFrame k = x <;> clear * - <;> bv_decide
          · simp only [h', newRaw, present64]
            cases su <;> simp only [Bool.false_eq_true, ↓reduceIte] <;>
              generalize h.ram h.rootFrame k = x <;> clear * - <;> bv_decide
          · simp only [h', newRaw]
            cases su <;> simp only [Bool.false_eq_true, ↓reduceIte] <;>
              generalize h.ram h.rootFrame k = x <;> clear * - <;> bv_decide
        · have hpkf : EntryModel.isPresent (h.ram h.rootFrame k) = false := by
            cases h0 : EntryModel.isPresent (h.ram h.rootFrame k) <;> simp_all
          refine ⟨h, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                  rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                  fun _ _ => rfl, fun _ _ => rfl, rfl, rfl, rfl, rfl⟩
          rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
          rw [hnx, Std.bind_ok]
          trans (do
            let i1' ← root + i
            if i1' >= arch_x86_core.paging.NUM_ENTRIES then ok h
            else
              let e ← arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) h i1'
              let b ← EntryModel.inst.present e
              if b then
                let raw ←
                  if su then do let i2 ← EntryModel.inst.raw e; let i3 ← arch_x86_core.paging.flags.USER; ok (i2 ||| i3)
                  else do let i2 ← EntryModel.inst.raw e; let i3 ← arch_x86_core.paging.flags.USER; let i4 ← lift (~~~ i3); ok (i2 &&& i4)
                let t1 ← EntryModel.inst.from_raw raw
                let (_, t2) ← arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) h i1' t1
                arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := i1, «end» := end_ } t2 root su
              else
                arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := i1, «end» := end_ } h root su)
          · rfl
          · rw [hadd, Std.bind_ok]
            simp only [hlt_b, ↓reduceIte, hld, Std.bind_ok, hpres_eq, hraw, hpkf,
                       Bool.false_eq_true]
      -- Run `loop0` for k = 0, 1, 2
      have ha0 : (787968#usize + 0#usize : Result Std.Usize) = ok 787968#usize := hu_add _ _ _ (by scalar_tac)
      have ha1 : (787968#usize + 1#usize : Result Std.Usize) = ok 787969#usize := hu_add _ _ _ (by scalar_tac)
      have ha2 : (787968#usize + 2#usize : Result Std.Usize) = ok 787970#usize := hu_add _ _ _ (by scalar_tac)
      have ha3 : (787968#usize + 3#usize : Result Std.Usize) = ok 787971#usize := hu_add _ _ _ (by scalar_tac)
      rcases hpae_self hp with ⟨hp3_0, hw3_0, hf3_0⟩
      rcases hloop0_step 787968#usize 3#usize ctx.hw 0#usize 1#usize 787968#usize 0 (by decide) (by omega) rfl rfl ha0 rfl rfl rfl (hpae_cr4 hp) rfl hp3_0 hw3_0 hf3_0
        with ⟨h1, hs0, hr1, hz1, his1, hsr1, hm1, hpae1, htlb1, hcr01, hcr21, hcr31, hcr41, href1, hkf1, hsfx1, hsr1', hgen1, hef1, hfn1, hjn1, had1, hfr1, hpr1, hw21⟩
      have hp3_1 : present64 (h1.ram h1.rootFrame 3) = true := by rw [hr1, hjn1 3 (by omega)]; exact hp3_0
      have hw3_1 : (h1.ram h1.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by rw [hr1, hjn1 3 (by omega)]; exact hw3_0
      have hf3_1 : frame64 (h1.ram h1.rootFrame 3) = h1.rootFrame := by rw [hr1, hjn1 3 (by omega)]; exact hf3_0
      rcases hloop0_step 787968#usize 3#usize h1 1#usize 2#usize 787969#usize 1 (by decide) (by omega) rfl rfl ha1 rfl hr1 hcr31 (hpae1.trans (hpae_cr4 hp)) htlb1 hp3_1 hw3_1 hf3_1
        with ⟨h2, hs1, hr2, hz2, his2, hsr2, hm2, hpae2, htlb2, hcr02, hcr22, hcr32, hcr42, href2, hkf2, hsfx2, hsr2', hgen2, hef2, hfn2, hjn2, had2, hfr2, hpr2, hw22⟩
      have hp3_2 : present64 (h2.ram h2.rootFrame 3) = true := by rw [hr2, hjn2 3 (by omega)]; exact hp3_1
      have hw3_2 : (h2.ram h2.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by rw [hr2, hjn2 3 (by omega)]; exact hw3_1
      have hf3_2 : frame64 (h2.ram h2.rootFrame 3) = h2.rootFrame := by rw [hr2, hjn2 3 (by omega)]; exact hf3_1
      rcases hloop0_step 787968#usize 3#usize h2 2#usize 3#usize 787970#usize 2 (by decide) (by omega) rfl rfl ha2 rfl (hr2.trans hr1) (hcr32.trans hcr31) (hpae2.trans (hpae1.trans (hpae_cr4 hp))) (htlb2.trans htlb1) hp3_2 hw3_2 hf3_2
        with ⟨h3, hs2, hr3, hz3, his3, hsr3, hm3, hpae3, htlb3, hcr03, hcr23, hcr33, hcr43, href3, hkf3, hsfx3, hsr3', hgen3, hef3, hfn3, hjn3, had3, hfr3, hpr3, hw23⟩
      have hp3_3 : present64 (h3.ram h3.rootFrame 3) = true := by rw [hr3, hjn3 3 (by omega)]; exact hp3_2
      have hw3_3 : (h3.ram h3.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by rw [hr3, hjn3 3 (by omega)]; exact hw3_2
      have hf3_3 : frame64 (h3.ram h3.rootFrame 3) = h3.rootFrame := by rw [hr3, hjn3 3 (by omega)]; exact hf3_2
      have hloop0_done : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
          { start := 3#usize, «end» := 3#usize } h3 787968#usize su = ok h3 := by
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
        have hnx : core.iter.range.IteratorRange.next core.iter.range.StepUsize
            { start := 3#usize, «end» := 3#usize } = ok (none, { start := 3#usize, «end» := 3#usize }) := by
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
          simp
        rw [hnx, Std.bind_ok]; rfl
      have hloop0_all : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
          { start := 0#usize, «end» := 3#usize } ctx.hw 787968#usize su = ok h3 := by
        rw [hs0, hs1, hs2, hloop0_done]
      -- Now run `loop1` for j = 0, 1, 2, 3 using `HardwareModel.encode_pae_pdpte_spec`
      rcases hpae_pb hp with ⟨hpb_lo, hpb_hi, haddr_lt⟩
      have haddr_lt3 : ∀ k < 4,
          (h3.ram h3.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< ctx.hw.machine.caps.physical_bits.val) := by
        intro k hk
        rw [hr3, hr2, hr1]
        have hsame : (h3.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) =
            (ctx.hw.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) := by
          match k, hk with
          | 0, _ => rw [← hr1, ← hr2, hjn3 0 (by omega), hr2, hjn2 0 (by omega), hr1]; exact had1
          | 1, _ => rw [← hr1, ← hr2, hjn3 1 (by omega), hr2, had2, hr1, hjn1 1 (by omega)]
          | 2, _ => rw [← hr1, ← hr2, had3, hr2, hjn2 2 (by omega), hr1, hjn1 2 (by omega)]
          | 3, _ => rw [← hr1, ← hr2, hjn3 3 (by omega), hr2, hjn2 3 (by omega), hr1, hjn1 3 (by omega)]
          | n + 4, hk => omega
        rw [hsame]; exact haddr_lt k hk
      have hloop1_step : ∀ (root end_ : Std.Usize) (j j1 slot : Std.Usize) (k : Nat) (hp_arr : arch_x86_core.paging.HwPdpt),
          k < end_.val → k < 4 → j.val = k → j1.val = k + 1 →
          (root + j : Result Std.Usize) = ok slot → slot.val = 787968 + k →
          ∃ hp_next : arch_x86_core.paging.HwPdpt,
            arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
              { start := j, «end» := end_ } h3 hp_arr ctx.hw.machine.caps.physical_bits root =
            arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
              { start := j1, «end» := end_ } h3 hp_next ctx.hw.machine.caps.physical_bits root := by
        intro root end_ j j1 slot k hp_arr hke hk hjk hj1k hadd hsv
        have hnx := hrange_lt j end_ j1 (by omega) (by omega)
        have hlt_b : ¬ (slot >= arch_x86_core.paging.NUM_ENTRIES) := by
          unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
        have hld := hload_root h3 slot k hk hsv (hr3.trans (hr2.trans hr1)) (hpae3.trans (hpae2.trans (hpae1.trans (hpae_cr4 hp)))) (htlb3.trans (htlb2.trans htlb1)) hp3_3 hw3_3 hf3_3
        have hraw : EntryModel.toRaw (EntryModel.ofRaw (E := E) (h3.ram h3.rootFrame k)) = h3.ram h3.rootFrame k := by
          rw [EntryModel.toRaw_ofRaw, hp]; rfl
        rcases HardwareModel.encode_pae_pdpte_spec ⟨h3.ram h3.rootFrame k⟩ ctx.hw.machine.caps.physical_bits
            hpb_lo hpb_hi (haddr_lt3 k hk) with ⟨pdpte, henc, _, _⟩
        have hupd : ∃ a, Array.update hp_arr j pdpte = ok a := by
          unfold Array.update
          have hlt4 : j.val < hp_arr.val.length := by
            have := hp_arr.property; have : (4#usize).val = 4 := rfl; omega
          have hget : hp_arr[j]? = some (hp_arr.val[j.val]'hlt4) := List.getElem?_eq_getElem hlt4
          rw [hget]; exact ⟨_, rfl⟩
        rcases hupd with ⟨hp_next, hupd_eq⟩
        refine ⟨hp_next, ?_⟩
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
        rw [hnx, Std.bind_ok]
        trans (do
          let i ← root + j
          if i >= arch_x86_core.paging.NUM_ENTRIES then ok (true, hp_arr)
          else
            let t1 ← arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) h3 i
            let i1 ← EntryModel.inst.raw t1
            let o1 ← arch_x86_core.paging.encode_pae_pdpte i1 ctx.hw.machine.caps.physical_bits
            match o1 with
            | none => ok (false, hp_arr)
            | some v =>
              let a ← Array.update hp_arr j v
              arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
                { start := j1, «end» := end_ } h3 a ctx.hw.machine.caps.physical_bits root)
        · rfl
        · rw [hadd, Std.bind_ok]
          simp only [hlt_b, ↓reduceIte, hld, Std.bind_ok, EntryModel.raw_eq, hraw, henc, hupd_eq]
      rcases hloop1_step 787968#usize 4#usize 0#usize 1#usize 787968#usize 0 ctx.state.paging.hw_pdpt (by decide) (by omega) rfl rfl ha0 rfl with ⟨hp1, hl1_0⟩
      rcases hloop1_step 787968#usize 4#usize 1#usize 2#usize 787969#usize 1 hp1 (by decide) (by omega) rfl rfl ha1 rfl with ⟨hp2, hl1_1⟩
      rcases hloop1_step 787968#usize 4#usize 2#usize 3#usize 787970#usize 2 hp2 (by decide) (by omega) rfl rfl ha2 rfl with ⟨hp3, hl1_2⟩
      rcases hloop1_step 787968#usize 4#usize 3#usize 4#usize 787971#usize 3 hp3 (by decide) (by omega) rfl rfl ha3 rfl with ⟨hp4, hl1_3⟩
      have hloop1_done : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
          { start := 4#usize, «end» := 4#usize } h3 hp4 ctx.hw.machine.caps.physical_bits 787968#usize = ok (true, hp4) := by
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
        have hnx : core.iter.range.IteratorRange.next core.iter.range.StepUsize
            { start := 4#usize, «end» := 4#usize } = ok (none, { start := 4#usize, «end» := 4#usize }) := by
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
          simp
        rw [hnx, Std.bind_ok]; rfl
      have hloop1_all : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
          { start := 0#usize, «end» := 4#usize } h3 ctx.state.paging.hw_pdpt ctx.hw.machine.caps.physical_bits 787968#usize =
          ok (true, hp4) := by
        rw [hl1_0, hl1_1, hl1_2, hl1_3, hloop1_done]
      -- Prove `absGenericHw h3 = absGenericHw ctx.hw`
      have hram_ne : ∀ f, f ≠ ctx.hw.rootFrame → h3.ram f = ctx.hw.ram f := by
        intro f hf
        rw [hfn3 f (by rw [hr2, hr1]; exact hf), hfn2 f (by rw [hr1]; exact hf), hfn1 f hf]
      have hfr_all : ∀ k, frame64 (h3.ram ctx.hw.rootFrame k) = frame64 (ctx.hw.ram ctx.hw.rootFrame k) := by
        intro k
        by_cases h0 : k = 0
        · subst h0; rw [← hr1, ← hr2, hjn3 0 (by omega), hr2, hjn2 0 (by omega), hr1]; exact hfr1
        · by_cases h1k : k = 1
          · subst h1k; rw [← hr1, ← hr2, hjn3 1 (by omega), hr2, hfr2, hr1, hjn1 1 (by omega)]
          · by_cases h2k : k = 2
            · subst h2k; rw [← hr1, ← hr2, hfr3, hr2, hjn2 2 (by omega), hr1, hjn1 2 (by omega)]
            · rw [← hr1, ← hr2, hjn3 k h2k, hr2, hjn2 k h1k, hr1, hjn1 k h0]
      have hroot_eq : h3.rootFrame = ctx.hw.rootFrame := by rw [hr3, hr2, hr1]
      have hzero_eq : h3.zeroFrame = ctx.hw.zeroFrame := by rw [hz3, hz2, hz1]
      have his_eq : h3.isShared = ctx.hw.isShared := by rw [his3, his2, his1]
      have hsr_eq : h3.sharedResources = ctx.hw.sharedResources := by rw [hsr3, hsr2, hsr1]
      refine ⟨{ hw := h3, state := { ctx.state with paging := { ctx.state.paging with hw_pdpt := hp4 } } }, ?_, rfl, rfl, rfl, rfl, rfl, ?_⟩
      · rw [hnot_leg, Std.bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
        rw [hroot_base, Std.bind_ok, hsu, Std.bind_ok, hloop0_all, Std.bind_ok, hloop1_all, Std.bind_ok]
        rfl
      · constructor
        · exact hroot_eq
        · exact hcr03.trans (hcr02.trans hcr01)
        · exact hcr23.trans (hcr22.trans hcr21)
        · exact hcr33.trans (hcr32.trans hcr31)
        · exact hcr43.trans (hcr42.trans hcr41)
        · exact href3.trans (href2.trans href1)
        · exact hzero_eq
        · exact his_eq
        · exact hsr_eq
        · exact hkf3.trans (hkf2.trans hkf1)
        · exact hsfx3.trans (hsfx2.trans hsfx1)
        · exact hsr3'.trans (hsr2'.trans hsr1')
        · exact hgen3.trans (hgen2.trans hgen1)
        · exact hef3.trans (hef2.trans hef1)
        · exact hm3.trans (hm2.trans hm1)
        · exact hram_ne
        · intro k hk
          rw [← hr1, ← hr2, hjn3 k (by omega), hr2, hjn2 k (by omega), hr1, hjn1 k (by omega)]
        · intro k hk
          refine ⟨?_, hfr_all k, ?_, ?_, fun hfalse => by rw [hp] at hfalse; cases hfalse⟩
          · match k, hk with
            | 0, _ => rw [← hr1, ← hr2, hjn3 0 (by omega), hr2, hjn2 0 (by omega), hr1]; exact had1
            | 1, _ => rw [← hr1, ← hr2, hjn3 1 (by omega), hr2, had2, hr1, hjn1 1 (by omega)]
            | 2, _ => rw [← hr1, ← hr2, had3, hr2, hjn2 2 (by omega), hr1, hjn1 2 (by omega)]
          · match k, hk with
            | 0, _ => rw [← hr1, ← hr2, hjn3 0 (by omega), hr2, hjn2 0 (by omega), hr1]; exact hpr1
            | 1, _ => rw [← hr1, ← hr2, hjn3 1 (by omega), hr2, hpr2, hr1, hjn1 1 (by omega)]
            | 2, _ => rw [← hr1, ← hr2, hpr3, hr2, hjn2 2 (by omega), hr1, hjn1 2 (by omega)]
          · match k, hk with
            | 0, _ => rw [← hr1, ← hr2, hjn3 0 (by omega), hr2, hjn2 0 (by omega), hr1]; exact hw21
            | 1, _ => rw [← hr1, ← hr2, hjn3 1 (by omega), hr2, hw22, hr1, hjn1 1 (by omega)]
            | 2, _ => rw [← hr1, ← hr2, hw23, hr2, hjn2 2 (by omega), hr1, hjn1 2 (by omega)]

/-- **Theorem 0 (`paging.sync_pae_hw_pdpt_core` Full Soundness, Polymorphic across ALL `E` and ALL 3 Modes!)** -/
theorem sync_pae_hw_pdpt_core_full {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hpae_self : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame 3) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame 3) = ctx.hw.rootFrame)
    (hpae_pd_nr : EntryModel.isPae (E := E) = true → ∀ k : Nat, k < 3 →
      frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ ctx.hw.rootFrame)
    (hpae_pb : EntryModel.isPae (E := E) = true →
      32 ≤ ctx.hw.machine.caps.physical_bits.val ∧ ctx.hw.machine.caps.physical_bits.val ≤ 52 ∧
      ∀ k : Nat, k < 4 →
        (ctx.hw.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) <
          (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hroot_nz : ctx.hw.rootFrame ≠ ctx.hw.zeroFrame)
    (hroot_ns : ctx.hw.isShared ctx.hw.rootFrame = false)
    (hpt_nr : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
      leafPtFrame ctx.hw idx ≠ ctx.hw.rootFrame)
    (hroot_nd : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw idx) (leafPtIdx E idx)) ≠ ctx.hw.rootFrame)
    (hpae_cr4 : EntryModel.isPae (E := E) = true → ctx.hw.paeEnabled = true)
    (hcr3_ne_root : EntryModel.isPae (E := E) = true → ctx.hw.cr3Frame ≠ ctx.hw.rootFrame)
    (htlb_root : EntryModel.isPae (E := E) = true →
      ∀ (k : Nat) (acc : Access) (frame : BitVec 64) (perms : Perms), k < 4 →
        (acc = ring0Read ∨ acc = ring0Write) →
        ctx.hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) =
          some (frame, perms) →
        (if perms.allows acc then some (frame, BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8))) else none) =
          walkMode E ctx.hw.physMem ctx.hw.rootFrame (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc) :
    ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, c1) ∧
      absGenericHw c1.hw = absGenericHw ctx.hw ∧
      c1.state.paging.mode = ctx.state.paging.mode ∧
      c1.state.paging.kernel_generation = ctx.state.paging.kernel_generation ∧
      c1.state.ring1_regs = ctx.state.ring1_regs ∧
      c1.state.supply = ctx.state.supply ∧
      c1.state.gdt = ctx.state.gdt ∧
      SyncHwRel ctx.hw c1.hw := by
  rcases sync_pae_hw_pdpt_core_sync_only ctx hpae_self hpae_pb hpae_cr4 hcr3_ne_root htlb_root
    with ⟨c1, hsync, hmode, hgen, hr1, hsup, hgdt, hrel⟩
  refine ⟨c1, hsync, ?_, hmode, hgen, hr1, hsup, hgdt, hrel⟩
  have hupde : ∀ idx, idx < 786432 → userPde c1.hw idx = userPde ctx.hw idx := by
    intro idx hidx; unfold userPde; rw [hrel.rootFrame]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      by_cases hlt : idx / 1024 < 3
      · exact (hrel.ram_root_lt _ hlt).2.2.2.2 hp
      · exact hrel.ram_root_ge _ (by omega)
    · simp only [↓reduceIte]
      obtain ⟨_, hfr, hpr, _, _⟩ := hrel.ram_root_lt (idx / 262144) (by omega)
      rw [hpr, hfr]
      split_ifs
      · exact congrFun (hrel.ram_ne _ (hpae_pd_nr hp (idx / 262144) (by omega))) ((idx / 512) % 512)
      · rfl
  unfold absGenericHw; simp only [hrel.sharedResources]; congr 1
  · funext _ va; unfold absUserPage; dsimp only
    by_cases h1 : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
    · simp only [h1, and_self, ↓reduceIte, hupde _ h1.2]
      by_cases hpde : EntryModel.isPresent (userPde ctx.hw (va.toNat / 4096)) = true
      · simp only [hpde, ↓reduceIte]
        have hpt_eq : leafPtFrame c1.hw (va.toNat / 4096) = leafPtFrame ctx.hw (va.toNat / 4096) := by
          unfold leafPtFrame; rw [hupde _ h1.2]
        rw [hpt_eq, congrFun (hrel.ram_ne _ (hpt_nr _ h1.2 hpde)) _]
        unfold decodeLeafPte
        simp only [hrel.zeroFrame, hrel.ram_ne _ (hroot_nd _ h1.2 hpde), hrel.ram_ne _ hroot_nz.symm]
      · simp only [hpde, Bool.false_eq_true, ↓reduceIte]
    · simp only [h1, ↓reduceIte]
  · funext f; simp only [hrel.isShared]
    by_cases hf : f = ctx.hw.rootFrame
    · subst hf; simp only [hroot_ns, Bool.false_eq_true, ↓reduceIte, hrel.zeroFrame]
      exact hrel.ram_ne _ hroot_nz.symm
    · split_ifs
      · exact hrel.ram_ne _ hf
      · rw [hrel.zeroFrame]; exact hrel.ram_ne _ hroot_nz.symm
  · rw [hrel.zeroFrame]; exact hrel.ram_ne _ hroot_nz.symm

/-- **Theorem 0 (`paging.sync_pae_hw_pdpt_core` Soundness, Polymorphic across ALL `E` and ALL 3 Modes!)**: -/
theorem sync_pae_hw_pdpt_core_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hpae_self : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame 3) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      frame64 (ctx.hw.ram ctx.hw.rootFrame 3) = ctx.hw.rootFrame)
    (hpae_pd_nr : EntryModel.isPae (E := E) = true → ∀ k : Nat, k < 3 →
      frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠ ctx.hw.rootFrame)
    (hpae_pb : EntryModel.isPae (E := E) = true →
      32 ≤ ctx.hw.machine.caps.physical_bits.val ∧ ctx.hw.machine.caps.physical_bits.val ≤ 52 ∧
      ∀ k : Nat, k < 4 →
        (ctx.hw.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) <
          (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hroot_nz : ctx.hw.rootFrame ≠ ctx.hw.zeroFrame)
    (hroot_ns : ctx.hw.isShared ctx.hw.rootFrame = false)
    (hpt_nr : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
      leafPtFrame ctx.hw idx ≠ ctx.hw.rootFrame)
    (hroot_nd : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw idx) (leafPtIdx E idx)) ≠ ctx.hw.rootFrame)
    (hpae_cr4 : EntryModel.isPae (E := E) = true → ctx.hw.paeEnabled = true)
    (hcr3_ne_root : EntryModel.isPae (E := E) = true → ctx.hw.cr3Frame ≠ ctx.hw.rootFrame)
    (htlb_root : EntryModel.isPae (E := E) = true →
      ∀ (k : Nat) (acc : Access) (frame : BitVec 64) (perms : Perms), k < 4 →
        (acc = ring0Read ∨ acc = ring0Write) →
        ctx.hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) =
          some (frame, perms) →
        (if perms.allows acc then some (frame, BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8))) else none) =
          walkMode E ctx.hw.physMem ctx.hw.rootFrame (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc) :
    ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, c1) ∧
      absGenericHw c1.hw = absGenericHw ctx.hw ∧
      c1.state.paging.mode = ctx.state.paging.mode := by
  rcases sync_pae_hw_pdpt_core_full ctx hpae_self hpae_pd_nr hpae_pb hroot_nz hroot_ns hpt_nr hroot_nd hpae_cr4 hcr3_ne_root htlb_root
    with ⟨c1, hsync, habs, hmode, _, _, _, _, _⟩
  exact ⟨c1, hsync, habs, hmode⟩

/-- `live_paging.flush_tlb_for` restores FULL `GenericInv` (including user TLB coherence!)
    from `GenericInv ctx.hw.maskUserTlb`, because it clears the entire TLB. -/
theorem flush_tlb_for_preserves_inv_hi {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hinv : GenericInv ctx.hw.maskUserTlb) :
    ∃ ctx_out,
      arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_out ∧
      GenericInv ctx_out.hw ∧
      (∀ a, ctx_out.hw.tlb a = none) ∧
      absGenericHw ctx_out.hw = absGenericHw ctx.hw ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode ∧
      ctx_out.state.paging.kernel_generation = ctx.state.paging.kernel_generation ∧
      ctx_out.state.ring1_regs = ctx.state.ring1_regs ∧
      ctx_out.state.supply = ctx.state.supply ∧
      ctx_out.state.gdt = ctx.state.gdt ∧
      SyncHwRel ctx.hw ctx_out.hw := by
  rcases sync_pae_hw_pdpt_core_full ctx hinv.pae_root_self hinv.pae_pd_not_root hinv.pae_phys_bits
      hinv.root_not_zero hinv.root_not_shared hinv.pt_not_root hinv.root_not_data
      (fun hp => by have h : ctx.hw.paeEnabled = EntryModel.isPae E := hinv.cr4_pae_matches; exact h.trans hp)
      (fun hp => by
        have h0 := (hinv.pae_cr3_valid hp).2
        cases hl : ctx.hw.eferLma
        · have hkf : ctx.hw.kernelFrames ctx.hw.cr3Frame = true := by
            have hm : ctx.hw.maskUserTlb.eferLma = false := hl
            simp only [hm, Bool.false_eq_true, ↓reduceIte] at h0; exact h0
          have hkr : ctx.hw.kernelFrames ctx.hw.rootFrame = false := hinv.kernel_not_root
          intro heq; rw [heq, hkr] at hkf; cases hkf
        · have hcf : ctx.hw.cr3Frame = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) := by
            have hm : ctx.hw.maskUserTlb.eferLma = true := hl
            simp only [hm, ↓reduceIte] at h0; exact h0.1
          rw [hcf]; exact (hinv.pae_pml4_disjoint hp).1)
      (fun hp k acc frame perms hk _ htlb => by
        have hwin : 3221225472 ≤ (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ∧
            (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64).toNat <
              (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
          have hbv1 : ∀ x : BitVec 32, 3221225472#32 ≤ x →
              3221225472#64 ≤ (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) := by
            clear * -; bv_decide
          have hbv2 : ∀ x : BitVec 32, (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) ≤ BitVec.setWidth 64 x := by
            clear * -; bv_decide
          have hle : (3221225472#32 : BitVec 32) ≤ BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) := by
            change 3221225472 ≤ (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)).toNat
            rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
          have h1 := hbv1 _ hle
          have h2 := hbv2 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8))
          change 3221225472 ≤ (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64).toNat at h1
          change (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ≤
            (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8))).toNat at h2
          rw [BitVec.toNat_setWidth, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)] at h2
          simp only [hp, ↓reduceIte]; omega
        have htlb' : ctx.hw.maskUserTlb.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) = some (frame, perms) := by
          dsimp only [GenericHw.maskUserTlb]; simp only [hwin, and_self, ↓reduceIte, htlb]
        exact (hinv.tlb_coherent _ acc frame perms htlb').trans (ctx.hw.maskUserTlb.hwWalk_eq_walkMode hinv _ _))
    with ⟨c1, hsync, habs1, hmode1, hgen1, hr1, hsup1, hgdt1, hrel⟩
  have hrel_mask : SyncHwRel ctx.hw.maskUserTlb c1.hw := { hrel with }
  refine ⟨{ c1 with hw := { c1.hw with tlb := fun _ => none } }, ?_, hrel_mask.preserves_inv_flushed hinv,
          fun _ => rfl, habs1, hmode1, hgen1, hr1, hsup1, hgdt1, { hrel with }⟩
  unfold arch_x86_core.live_paging.flush_tlb_for
         arch_x86_core.cpu.CpuCapabilities.physical_address_bits
         arch_x86_core.live_paging.reload_cr3
  have hmach : (GenericHw.hardwareInst E).machine ctx.hw = ok ctx.hw.machine := rfl
  rw [hmach, Std.bind_ok, Std.bind_ok, hsync, Std.bind_ok]
  dsimp only
  simp [massert, GenericHw.hardwareInst, GenericHw.x86Inst]

/-- `live_paging.flush_tlb_for` preserves `GenericInv`, `absGenericHw`, `mode`, `kernel_generation`,
    `ring1_regs`, `supply`, `gdt`, `SyncHwRel`, and clears the entire TLB! -/
theorem flush_tlb_for_preserves_inv {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hinv : GenericInv ctx.hw) :
    ∃ ctx_out,
      arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_out ∧
      GenericInv ctx_out.hw ∧
      (∀ a, ctx_out.hw.tlb a = none) ∧
      absGenericHw ctx_out.hw = absGenericHw ctx.hw ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode ∧
      ctx_out.state.paging.kernel_generation = ctx.state.paging.kernel_generation ∧
      ctx_out.state.ring1_regs = ctx.state.ring1_regs ∧
      ctx_out.state.supply = ctx.state.supply ∧
      ctx_out.state.gdt = ctx.state.gdt ∧
      SyncHwRel ctx.hw ctx_out.hw :=
  flush_tlb_for_preserves_inv_hi ctx hinv.toMaskUserTlb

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
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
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
    (hnew_not_root : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx1.hw.rootFrame)
    (hrefs_room : ∀ f, ctx1.hw.refs f + 1 < 2 ^ 32) :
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
      hinv hidx hpde_p hpde_w hpdpt_pw henc haddr hzf hznum hprep hout_refs hnew_not_pt hrefs_room
    with ⟨ctx2, hrep2, ⟨hram2, hroot2, hzero2, his2, hsr2, hmach2, hcr4_2, htlb2, hcr3_2, _⟩, hself2, hother2⟩
  have hmode2 := replace_low_page_preserves_mode ctx ctx1 ctx2 page entry newE index zf znum
    hidx henc haddr hzf hznum hprep hprep_mode hrep2
  have hpt_nr_idx := hinv.pt_not_root index.val hidx hpde_p
  have hram2_root : ∀ k, ctx2.hw.ram ctx2.hw.rootFrame k = ctx1.hw.ram ctx1.hw.rootFrame k := by
    intro k; rw [hram2, hroot2]; simp [hpt_nr_idx.symm]
  have hupde2 : ∀ idx, idx < 786432 → userPde ctx2.hw idx = userPde ctx1.hw idx := by
    intro idx hi; unfold userPde
    cases hpe : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]; exact hram2_root (idx / 1024)
    · simp only [↓reduceIte, hram2_root]
      split_ifs
      · rw [hram2]; dsimp only
        have hne := hinv.pt_not_pd index.val (idx / 262144) hidx hpde_p hpe (by omega)
        simp [hne.symm]
      · rfl
  have hsync2 := sync_pae_hw_pdpt_core_generic ctx2
    (fun hpe => by rw [hram2_root 3, hroot2]; exact hinv.pae_root_self hpe)
    (fun hpe k hk => by rw [hram2_root k, hroot2]; exact hinv.pae_pd_not_root hpe k hk)
    (fun hpe => by simp only [hmach2, hram2_root]; exact hinv.pae_phys_bits hpe)
    (by rw [hroot2, hzero2]; exact hinv.root_not_zero)
    (by rw [his2, hroot2]; exact hinv.root_not_shared)
    (fun idx hi hp => by
      have hp1 : EntryModel.isPresent (userPde ctx1.hw idx) = true := by rwa [hupde2 idx hi] at hp
      unfold leafPtFrame; rw [hupde2 idx hi, hroot2]; exact hinv.pt_not_root idx hi hp1)
    (fun idx hi hp => by
      have hp1 : EntryModel.isPresent (userPde ctx1.hw idx) = true := by rwa [hupde2 idx hi] at hp
      have hpt_eq : leafPtFrame ctx2.hw idx = leafPtFrame ctx1.hw idx := by unfold leafPtFrame; rw [hupde2 idx hi]
      rw [hpt_eq, hram2, hroot2]; dsimp only
      split_ifs
      · exact hnew_not_root
      · exact hinv.root_not_data idx hi hp1)
    (fun hpe => by unfold GenericHw.paeEnabled; rw [hcr4_2]; exact hinv.cr4_pae_matches.trans hpe)
    (fun hpe => by unfold GenericHw.cr3Frame; rw [hcr3_2, hroot2]; exact hinv.cr3Frame_ne_root hpe)
    (fun hpe k acc fr pr hk hacc htc => by
      rw [htlb2] at htc
      have h1 := hinv.tlb_coherent _ acc fr pr htc
      rw [ctx1.hw.hwWalk_eq_walkMode hinv] at h1
      rw [h1]; unfold walkMode; simp only [hpe, ↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem
      have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
        have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
      have hidx0 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 30).toNat = 3 := by
        simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
      have hidx1 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 21 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
      have hidx2 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 12 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
      obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hpe
      have hram2_r3 : ctx2.hw.ram ctx1.hw.rootFrame 3 = ctx1.hw.ram ctx1.hw.rootFrame 3 := by
        simpa [hroot2] using hram2_root 3
      dsimp only; rw [hidx0, hidx1, hidx2, hroot2, hram2_r3, hf3, hram2_r3, hf3, hram2_r3])
  rcases flush_tlb_for_generic ctx2 hsync2 with ⟨ctx_final, hflush, htlb_f, habs_f, hmode_final⟩
  refine ⟨ctx_final, ?_, htlb_f, hmode_final.trans hmode2, ?_, ?_⟩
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
  · rw [habs_f]; exact hself2
  · intro va hva; rw [habs_f]; exact hother2 va hva

/-- **Theorem 2 (`mapping.edit_mappings` End-to-End, Polymorphic in `E`)**:
    Executing the actual Aeneas-extracted `arch_x86_core.mapping.edit_mappings`:
    1. Acquires the paging lock and resolves `zero_frame`,
    2. Invokes the real `arch_ring0.mapping.edit_range` on `ctx`,
    3. Flushes the TLB via `live_paging.flush_tlb_for` (using proved `sync_pae_hw_pdpt_core_generic`),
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
      absGenericHw c1.hw = absGenericHw ctx1.hw ∧
      c1.state.paging.mode = ctx1.state.paging.mode) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := res }) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      absGenericHw ctx_final.hw = absGenericHw ctx1.hw := by
  rcases flush_tlb_for_generic ctx1 hsync1 with ⟨ctx_final, hflush, htlb_final, habs_final, _⟩
  refine ⟨ctx_final, ?_, htlb_final, habs_final⟩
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
    (request : arch_x86_core.call.Request E)
    (hw' : H)
    (hlo : 32 ≤ regs.int_num.val) (hhi : regs.int_num.val ≤ 62)
    (hack : arch_x86_core.dispatch.ack_and_queue_irq HI ctx.hw (UScalar.cast .U8 regs.int_num) = ok hw') :
    arch_x86_core.dispatch.guest_trap HI EI ctx regs request =
      ok (some arch_x86_core.arch_abi.KernelEvent.Irq, { ctx with hw := hw' }, regs, request) := by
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
    (request : arch_x86_core.call.Request E)
    (hvec : regs.int_num = arch_x86_core.trap.SYSCALL) :
    arch_x86_core.dispatch.guest_trap HI EI ctx regs request =
      ok (some arch_x86_core.arch_abi.KernelEvent.Syscall, ctx, regs, request) := by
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
private theorem finish_dispatch_sanitizes_ring3_rflags {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (fromPriv : arch_x86_core.trap.Privilege)
    (wide execute force_compat : Bool)
    (to_64 : Bool) (ctx' : arch_x86_core.core_state.Core H) (regs' : arch_x86_core.arch_abi.Regs)
    (hrun : arch_x86_core.dispatch.finish_dispatch HI EI ctx regs fromPriv wide execute force_compat =
      ok (to_64, ctx', regs'))
    (hring3 : (regs'.frame.cs.bv &&& 3#64) = 3#64 ∨ (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64) :
    rflagsIopl regs'.frame.rflags.bv = 1 ∧ rflagsIf regs'.frame.rflags.bv = true := by
  unfold arch_x86_core.dispatch.finish_dispatch at hrun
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
      exact (congrArg (fun x => x.2.2) (Result.ok_injective hrun)).symm
    · simp only [hb3, Bool.false_eq_true, ↓reduceIte] at hrun
      by_cases hex : execute = true
      · simp only [hex, ↓reduceIte] at hrun
        rcases result_bind_eq_ok hrun with ⟨t, _, hrun⟩
        exact (congrArg (fun x => x.2.2) (Result.ok_injective hrun)).symm
      · simp only [hex, Bool.false_eq_true, ↓reduceIte] at hrun
        exact (congrArg (fun x => x.2.2) (Result.ok_injective hrun)).symm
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
  cases fromPriv with
  | Guest =>
    rcases result_bind_eq_ok hrun with ⟨t, _, hrun⟩
    rcases result_bind_eq_ok hrun with ⟨⟨ctx2, promote⟩, _, hrun⟩
    rcases result_bind_eq_ok hrun with ⟨⟨ctx4, regs3, req2⟩, _, hrun⟩
    rcases result_bind_eq_ok hrun with ⟨t2, _, hrun⟩
    rcases result_bind_eq_ok hrun with ⟨⟨to_64', ctx5, regs4⟩, hfin, hrun⟩
    have hok := Result.ok_injective hrun
    have hreq : regs4 = regs' := by cases hok; rfl
    exact finish_dispatch_sanitizes_ring3_rflags HI EI _ regs3 _ wide execute promote to_64' ctx5 regs' (hreq ▸ hfin) hring3
  | Kernel =>
    by_cases hbp : regs1.int_num = arch_x86_core.trap.VEC_BREAKPOINT
    · simp [hbp] at hrun
      rcases result_bind_eq_ok hrun with ⟨ctx3, _, hrun⟩
      rcases result_bind_eq_ok hrun with ⟨kcall, _, hrun⟩
      rcases result_bind_eq_ok hrun with ⟨⟨out, ctx4, kcall1, req2⟩, _, hrun⟩
      rcases result_bind_eq_ok hrun with ⟨⟨ctx5, regs2⟩, _, hrun⟩
      rcases result_bind_eq_ok hrun with ⟨ctx6, _, hrun⟩
      rcases result_bind_eq_ok hrun with ⟨⟨to_64', ctx7, regs4⟩, hfin, hrun⟩
      have hok := Result.ok_injective hrun
      have hreq : regs4 = regs' := by cases hok; rfl
      exact finish_dispatch_sanitizes_ring3_rflags HI EI ctx6 regs2 _ wide execute false to_64' ctx7 regs' (hreq ▸ hfin) hring3
    · simp [hbp] at hrun
      rcases result_bind_eq_ok hrun with ⟨⟨ctx3, regs2, req2⟩, _, hrun⟩
      rcases result_bind_eq_ok hrun with ⟨⟨to_64', ctx4, regs4⟩, hfin, hrun⟩
      have hok := Result.ok_injective hrun
      have hreq : regs4 = regs' := by cases hok; rfl
      exact finish_dispatch_sanitizes_ring3_rflags HI EI ctx3 regs2 _ wide execute false to_64' ctx4 regs' (hreq ▸ hfin) hring3
  | Arch =>
    simp at hrun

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
    (hgen_cur : ctx.state.paging.kernel_generation = ctx.hw.gen)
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
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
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
    (hnew_not_root : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx1.hw.rootFrame)
    (hrefs_room : ∀ f, ctx1.hw.refs f + 1 < 2 ^ 32) :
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
      hlen hidx0 hinv hidx hpde_p hpde_w hpdpt_pw henc haddr hzf hznum hprep hprep_mode
      hout_refs hnew_not_pt hnew_not_root hrefs_room
    with ⟨ctx_final, hrep_map, htlb_f, hmode_pres, hself_f, hother_f⟩
  refine ⟨ctx_final, ?_, htlb_f, hself_f, hother_f⟩
  unfold arch_x86_core.dispatch.dispatch arch_x86_core.dispatch.finish_dispatch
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
      (GenericHw.hardwareInst E) EntryModel.inst ctx_final regs wide false = ok (wide, ctx_final) := by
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

/-- **Theorem 13 (`paging.prepare_tables` Polymorphic across ALL `E`: Legacy `Entry32`, PAE `Entry64`, Compat/Long `Entry64`)**:
    When `GenericInv ctx.hw` holds and the intermediate table entries for `index < 786432`
    are present and writable (`userPde` in all modes, plus `rootFrame[index / 262144]` in PAE/Compat),
    executing the actual Aeneas-extracted `arch_x86_core.paging.prepare_tables` walks the
    recursive page-table slots through `walkMode E` and returns `ok (true, ctx)`! -/
theorem prepare_tables_present_writable_hi {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (index : Std.Usize) (znum : Std.U64)
    (hinv : GenericInv ctx.hw.maskUserTlb) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw index.val) = true)
    (hpde_w : (userPde ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx) := by
  have hsh0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hsh1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hpres_raw : ∀ raw : BitVec 64,
      (EntryModel.isPae (E := E) = false → (raw &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
      EntryModel.isPresent raw = true →
      EntryModel.inst.present (EntryModel.ofRaw (E := E) raw) = ok true := by
    intro raw hhi hp
    rw [EntryModel.present_def]
    unfold arch_x86_core.paging.Entry.present.default arch_x86_core.paging.flags.PRESENT
    rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh0, Std.bind_ok]
    simp only [lift, Std.bind_ok]
    cases hpae : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hm : (raw &&& 0xFFFF_FFFF#64) = raw := by
        have h0 := hhi hpae; generalize raw = x at h0 ⊢; clear * - h0; bv_decide
      rw [hm]; exact congrArg ok hp
    · simp only [↓reduceIte]; exact congrArg ok hp
  have hwr_raw : ∀ raw : BitVec 64,
      (EntryModel.isPae (E := E) = false → (raw &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
      (raw &&& 0x2#64) ≠ 0#64 →
      EntryModel.inst.hw_writable (EntryModel.ofRaw (E := E) raw) = ok true := by
    intro raw hhi hw
    rw [EntryModel.hw_writable_def]
    unfold arch_x86_core.paging.Entry.hw_writable.default arch_x86_core.paging.flags.READ_WRITE
    rw [EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok, hsh1, Std.bind_ok]
    simp only [lift, Std.bind_ok]
    have hwb : ((raw &&& 0x2#64) != 0#64) = true := by simpa using hw
    cases hpae : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hm : (raw &&& 0xFFFF_FFFF#64) = raw := by
        have h0 := hhi hpae; generalize raw = x at h0 ⊢; clear * - h0; bv_decide
      rw [hm]; exact congrArg ok hwb
    · simp only [↓reduceIte]; exact congrArg ok hwb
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
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have hbv : (786432#usize).val = 786432 := rfl
    split_ifs with hb
    · dsimp only; exact ⟨_, rfl, by change (786432#usize).val + q.val = 786432 + q.val; rw [hbv]⟩
    · exfalso; apply hb; rw [decide_eq_true_eq]
      change (786432#usize).val + q.val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  have hpae_m : ctx.hw.paeEnabled = EntryModel.isPae E := hinv.cr4_pae_matches
  cases hp : EntryModel.isPae (E := E)
  · -- Legacy 32-bit (`Entry32`, `epp = 1024`)
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp_u : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
      rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
      change EntryModel.epp E = 1024; exact hepp
    rcases hdiv_ok index 1024#usize (by decide) with ⟨q1, hdiv1, hq1⟩
    have hq1_val : q1.val = index.val / 1024 := hq1
    rcases hadd_base q1 (by omega) with ⟨pd, hpd_eq, hpd_val⟩
    unfold arch_x86_core.paging.prepare_tables
    rw [hepp_u, Std.bind_ok, hdiv1, Std.bind_ok, hpd_eq, Std.bind_ok, EntryModel.is_pae_eq, hp, Std.bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte]
    -- Load `pd = 786432 + index / 1024` via `walkLegacy` using `legacy_root_self`
    have hleg_self : present32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
        BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768))) = ctx.hw.rootFrame :=
      hinv.legacy_root_self hp
    rcases hleg_self with ⟨hrp, hrw, hrf⟩
    rcases EntryModel.slot_address_eq (E := E) pd (by omega) with ⟨addr, hslot, haddr_val⟩
    have haddr_bv : BitVec.setWidth 32 addr.bv =
        BitVec.ofNat 32 (3221225472 + (786432 + index.val / 1024) * 4) := by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
      have h0 : addr.val = 3221225472 + (786432 + index.val / 1024) * 4 := by
        rw [haddr_val, hpd_val, hq1_val, heb]
      exact congrArg (· % 2 ^ 32) h0
    have hwalk_pd : walkMode E ctx.hw.physMem ctx.hw.rootFrame
        (BitVec.ofNat 32 (3221225472 + (786432 + index.val / 1024) * 4)) ring0Read =
        some (ctx.hw.rootFrame, BitVec.ofNat 12 ((index.val / 1024) * 4)) := by
      unfold walkMode; simp only [hp, Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem
      have hidx0 : ((BitVec.ofNat 32 (3221225472 + (786432 + index.val / 1024) * 4)) >>> 22).toNat = 768 := by
        simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
      have hidx1 : ((BitVec.ofNat 32 (3221225472 + (786432 + index.val / 1024) * 4)) >>> 12 &&& 1023#32).toNat = 768 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
        have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
          have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        rw [h1023]; omega
      have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (786432 + index.val / 1024) * 4)) =
          BitVec.ofNat 12 ((index.val / 1024) * 4) := by
        apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]; omega
      have hrf' : frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768)) = ctx.hw.rootFrame := hrf
      dsimp only
      rw [hidx0, hrp]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hrf']
      rw [hidx1, hrp]; simp [hrf', hoff, Perms.allows, Perms.and, ring0Read]
    have hupde_eq : userPde ctx.hw index.val = ctx.hw.ram ctx.hw.rootFrame (index.val / 1024) := by
      unfold userPde; simp [hp]
    have hload_pd : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx.hw pd =
        ok (EntryModel.ofRaw (userPde ctx.hw index.val)) := by
      unfold arch_x86_core.live_paging.load_entry; simp only [GenericHw.hardwareInst]
      rw [hslot, Std.bind_ok]; unfold arch_x86_core.live_paging.read_entry_at
      rw [EntryModel.is_pae_eq, hp]; simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
      have hld : (GenericHw.x86Inst E).load core.marker.CopyU32 ctx.hw addr = ctx.hw.readU32 addr := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_m, hp]
      rw [hld]; unfold GenericHw.readU32
      have hhi : 3221225472 ≤ (BitVec.setWidth 32 addr.bv).toNat := by
        rw [haddr_bv, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
      have hlt : (BitVec.setWidth 32 addr.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        rw [haddr_bv, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; simp [hp]; omega
      rw [ctx.hw.mmuTranslate_eq_walkMode_hi hinv _ _ hhi hlt, haddr_bv, hwalk_pd]
      have hoff : (BitVec.ofNat 12 ((index.val / 1024) * 4)).toNat / 4 = index.val / 1024 := by
        rw [BitVec.toNat_ofNat]; omega
      dsimp only; rw [hoff, ← hupde_eq]
      simp only [Std.bind_ok, EntryModel.from_raw_eq]
      have hhi : (ctx.hw.ram ctx.hw.rootFrame (index.val / 1024) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 :=
        hinv.ram_hi_zero hp ctx.hw.rootFrame (index.val / 1024)
      rw [← hupde_eq] at hhi
      have hm : BitVec.setWidth 64 (BitVec.setWidth 32 (userPde ctx.hw index.val)) = userPde ctx.hw index.val := by
        generalize userPde ctx.hw index.val = x at hhi ⊢; clear * - hhi; bv_decide
      change ok (EntryModel.ofRaw (BitVec.setWidth 64 (BitVec.setWidth 32 (userPde ctx.hw index.val)))) = _
      rw [hm]
    exact prepare_table_present_writable (GenericHw.hardwareInst E) ctx pd true znum
      (EntryModel.ofRaw (userPde ctx.hw index.val)) hload_pd
      (hpres_raw _ (fun h => by rw [hupde_eq]; exact hinv.ram_hi_zero h _ _) hpde_p)
      (hwr_raw _ (fun h => by rw [hupde_eq]; exact hinv.ram_hi_zero h _ _) hpde_w)
  · -- PAE / Compat (`Entry64`, `epp = 512`)
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp_u : (EntryModel.inst (E := E)).epp = ok 512#usize := by
      rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
      change EntryModel.epp E = 512; exact hepp
    rcases hdiv_ok index 512#usize (by decide) with ⟨q1, hdiv1, hq1⟩
    have hq1_val : q1.val = index.val / 512 := hq1
    rcases hadd_base q1 (by omega) with ⟨pd, hpd_eq, hpd_val⟩
    rcases hdiv_ok pd 512#usize (by decide) with ⟨q2, hdiv2, hq2⟩
    have hq2_val : q2.val = 1536 + index.val / 262144 := by
      have h512 : (512#usize).val = 512 := rfl
      rw [hq2, hpd_val, hq1_val, h512]; omega
    rcases hadd_base q2 (by omega) with ⟨pdpt, hpdpt_eq, hpdpt_val⟩
    have hne_u : ∃ u : Bool,
        core.cmp.PartialEq.ne.trait_default
          arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
          ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok u :=
      ⟨!(decide (ctx.state.paging.mode.read_discriminant =
          arch_x86_core.paging.CoreCpuMode.Pae.read_discriminant)), by
        simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
          arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq]⟩
    rcases hne_u with ⟨u, hu⟩
    have hpae_self : present64 (ctx.hw.ram ctx.hw.rootFrame 3) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
        frame64 (ctx.hw.ram ctx.hw.rootFrame 3) = ctx.hw.rootFrame :=
      hinv.pae_root_self hp
    rcases hpae_self with ⟨hp3, hw3, hf3⟩
    rcases hpdpt_pw hp with ⟨hkp, hkw⟩
    have hperm3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) ring0Read = true := by
      unfold checkPerm64; unfold present64 at hp3; simp [ring0Read, hp3]
    have hpermk : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) ring0Read = true := by
      unfold checkPerm64; unfold present64 at hkp; simp [ring0Read, hkp]
    -- 1. Load `pdpt = 787968 + index / 262144`
    have hload_pdpt : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx.hw pdpt =
        ok (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) := by
      rcases EntryModel.slot_address_eq (E := E) pdpt (by omega) with ⟨addr, hslot, haddr_val⟩
      have haddr_bv : BitVec.setWidth 32 addr.bv =
          BitVec.ofNat 32 (3221225472 + (787968 + index.val / 262144) * 8) := by
        apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
        have h0 : addr.val = 3221225472 + (787968 + index.val / 262144) * 8 := by
          rw [haddr_val, hpdpt_val, hq2_val, heb]; omega
        exact congrArg (· % 2 ^ 32) h0
      unfold arch_x86_core.live_paging.load_entry; simp only [GenericHw.hardwareInst]
      rw [hslot, Std.bind_ok]; unfold arch_x86_core.live_paging.read_entry_at
      rw [EntryModel.is_pae_eq, hp]; simp only [↓reduceIte, Std.bind_ok]
      have hld : (GenericHw.x86Inst E).load core.marker.CopyU64 ctx.hw addr = ctx.hw.readU64 addr := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_m, hp]
      rw [hld]; unfold GenericHw.readU64
      have hhi : 3221225472 ≤ (BitVec.setWidth 32 addr.bv).toNat := by
        rw [haddr_bv, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
      have hlt : (BitVec.setWidth 32 addr.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        rw [haddr_bv, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; simp [hp]; omega
      rw [ctx.hw.mmuTranslate_eq_walkMode_hi hinv _ _ hhi hlt, haddr_bv]
      unfold walkMode; simp only [hp, ↓reduceIte]; unfold walkNormalRootMem GenericHw.physMem
      have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
        have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
      have hidx0 : ((BitVec.ofNat 32 (3221225472 + (787968 + index.val / 262144) * 8)) >>> 30).toNat = 3 := by
        simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
      have hidx1 : ((BitVec.ofNat 32 (3221225472 + (787968 + index.val / 262144) * 8)) >>> 21 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
      have hidx2 : ((BitVec.ofNat 32 (3221225472 + (787968 + index.val / 262144) * 8)) >>> 12 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
      have hoff : (BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + index.val / 262144) * 8))).toNat / 8 =
          index.val / 262144 := by
        simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]; omega
      dsimp only
      rw [hidx0, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hidx1, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hidx2, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hoff,
                                     Std.bind_ok, EntryModel.from_raw_eq]
    -- 2. Load `pd = 786432 + index / 512`
    have hload_pd : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx.hw pd =
        ok (EntryModel.ofRaw (userPde ctx.hw index.val)) := by
      rcases EntryModel.slot_address_eq (E := E) pd (by omega) with ⟨addr, hslot, haddr_val⟩
      have haddr_bv : BitVec.setWidth 32 addr.bv =
          BitVec.ofNat 32 (3221225472 + (786432 + index.val / 512) * 8) := by
        apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
        have h0 : addr.val = 3221225472 + (786432 + index.val / 512) * 8 := by
          rw [haddr_val, hpd_val, hq1_val, heb]
        exact congrArg (· % 2 ^ 32) h0
      unfold arch_x86_core.live_paging.load_entry; simp only [GenericHw.hardwareInst]
      rw [hslot, Std.bind_ok]; unfold arch_x86_core.live_paging.read_entry_at
      rw [EntryModel.is_pae_eq, hp]; simp only [↓reduceIte, Std.bind_ok]
      have hld : (GenericHw.x86Inst E).load core.marker.CopyU64 ctx.hw addr = ctx.hw.readU64 addr := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae_m, hp]
      rw [hld]; unfold GenericHw.readU64
      have hhi : 3221225472 ≤ (BitVec.setWidth 32 addr.bv).toNat := by
        rw [haddr_bv, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
      have hlt : (BitVec.setWidth 32 addr.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        rw [haddr_bv, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; simp [hp]; omega
      rw [ctx.hw.mmuTranslate_eq_walkMode_hi hinv _ _ hhi hlt, haddr_bv]
      unfold walkMode; simp only [hp, ↓reduceIte]; unfold walkNormalRootMem GenericHw.physMem
      have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
        have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
      have hidx0 : ((BitVec.ofNat 32 (3221225472 + (786432 + index.val / 512) * 8)) >>> 30).toNat = 3 := by
        simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
      have hidx1 : ((BitVec.ofNat 32 (3221225472 + (786432 + index.val / 512) * 8)) >>> 21 &&& 511#32).toNat = 3 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
      have hidx2 : ((BitVec.ofNat 32 (3221225472 + (786432 + index.val / 512) * 8)) >>> 12 &&& 511#32).toNat =
          index.val / 262144 := by
        simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
      have hoff : (BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (786432 + index.val / 512) * 8))).toNat / 8 =
          (index.val / 512) % 512 := by
        simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]; omega
      dsimp only
      rw [hidx0, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hidx1, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hidx2, hpermk]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hoff,
                                     Std.bind_ok, EntryModel.from_raw_eq]
      unfold userPde; simp only [hp, ↓reduceIte, hkp]
    have hprep1 := prepare_table_present_writable (GenericHw.hardwareInst E) ctx pdpt u znum
      (EntryModel.ofRaw (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) hload_pdpt
      (hpres_raw _ (fun h => by rw [hp] at h; cases h) (by unfold EntryModel.isPresent; exact hkp))
      (hwr_raw _ (fun h => by rw [hp] at h; cases h) hkw)
    have hprep2 := prepare_table_present_writable (GenericHw.hardwareInst E) ctx pd true znum
      (EntryModel.ofRaw (userPde ctx.hw index.val)) hload_pd
      (hpres_raw _ (fun h => by rw [hp] at h; cases h) hpde_p)
      (hwr_raw _ (fun h => by rw [hp] at h; cases h) hpde_w)
    unfold arch_x86_core.paging.prepare_tables
    rw [hepp_u, Std.bind_ok, hdiv1, Std.bind_ok, hpd_eq, Std.bind_ok, EntryModel.is_pae_eq, hp, Std.bind_ok]
    simp only [↓reduceIte, hdiv2, Std.bind_ok, hpdpt_eq, hu, hprep1]
    exact hprep2

theorem prepare_tables_present_writable_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (index : Std.Usize) (znum : Std.U64)
    (hinv : GenericInv ctx.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw index.val) = true)
    (hpde_w : (userPde ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx) :=
  prepare_tables_present_writable_hi ctx index znum hinv.toMaskUserTlb hidx hpde_p hpde_w hpdpt_pw

/-- **Theorem 14 (`mapping.edit_mappings` Single-Page Refinement against `ArchAbiSpec.editPage`,
    Polymorphic in `E`)**:
    Stitches `Core.EditMappings.{fill, read_run}` + `prepare_tables_present_writable_generic` +
    `replace_low_page_refines_generic` + `Ring0Refinement.edit_range_single_generic` +
    `sync_pae_hw_pdpt_core_generic` + `flush_tlb_for_generic` to prove that executing
    `arch_x86_core.mapping.edit_mappings` on a single low user page (`args.count = 1#usize`)
    across ALL 5 `Edit` operations (`ReserveZero`, `Protect`, `Discard`, `Intercept`, `Unmap`)
    flushes the TLB and produces the **exact** `ArchAbiSpec.editPage (absGenericHw ctx.hw) args.page.bv (abstractEdit args.operation)`! -/
theorem edit_mappings_single_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (args : arch_x86_core.mapping.Edit)
    (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (curPe : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
    (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes)
    (hcnt : args.count = 1#usize)
    (hinv : GenericInv ctx.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw index.val) = true)
    (hpde_w : (userPde ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
    (haddr : arch_x86_core.arch_abi.mapping.UserPage.address args.page =
      ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hzf_val : frameVal zf = ctx.hw.zeroFrame)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hframeEq : ∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
      arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
      ok (decide (frameVal f1 = frameVal f2)))
    (hwithExec : ∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
    (hsetExec_exec : ∀ a e, attrExec (setExec a e) = e)
    (hread_low : arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
      ctx.hw zf args.page = ok (core.result.Result.Ok curPe))
    (hcur_abs : (absGenericHw ctx.hw).spaces () args.page.bv =
      Ring0Refinement.abstractPageEntry frameVal attrExec
        ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe)
    (hnoCowShared : ∀ m, curPe = .CopyOnWrite m →
      ∀ f, m.backing = .Borrowed f → frameVal f = ctx.hw.zeroFrame)
    (hout_refs : ((EntryModel.isPresent (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val)) ||
                   ((ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val) &&& 0x400#64) != 0#64)) &&
                  !((ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) != 0#64)) = true →
      1 < ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val))))
    (hrefs_room : ∀ f, ctx.hw.refs f + 1 < 2 ^ 32)
    (henc_all : ∀ pe : arch_x86_core.arch_ring0.page_entry.PageEntry,
      ∃ newE : E,
        arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx args.page pe =
          ok (core.result.Result.Ok newE) ∧
        decodeLeafPte ctx.hw (EntryModel.toRaw newE) =
          Ring0Refinement.abstractPageEntry frameVal attrExec
            ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx.hw index.val ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx.hw.rootFrame) :
    ∃ ctx_final,
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
      (∀ a, ctx_final.hw.tlb a = none) ∧
      absGenericHw ctx_final.hw =
        ArchAbiSpec.editPage (absGenericHw ctx.hw) args.page.bv
          (Ring0Refinement.abstractEdit args.operation) := by
  have hpage_eq : args.page = ⟨BitVec.ofNat 64 (index.val * 4096)⟩ := by
    unfold arch_x86_core.arch_abi.mapping.UserPage.address at haddr
    exact Result.ok_injective haddr
  have hpage_bv : args.page.bv = BitVec.ofNat 64 (index.val * 4096) := congrArg UScalar.bv hpage_eq
  have hpage_align : (args.page.bv &&& 4095#64) = 0#64 := by
    rw [hpage_bv]; apply BitVec.eq_of_toNat_eq
    change ((index.val * 4096) % 2 ^ 64) &&& 4095 = 0
    rw [Nat.mod_eq_of_lt (by omega)]
    have h4095 : (4095 : Nat) = 2 ^ 12 - 1 := rfl
    rw [h4095, Nat.and_two_pow_sub_one_eq_mod]; exact Nat.mul_mod_left _ _
  have hpage_lo : args.page.val < 3221225472 := by
    rw [hpage_eq]; change (index.val * 4096) % 2 ^ 64 < 3221225472
    rw [Nat.mod_eq_of_lt (by omega)]; omega
  have hoff0 := userPage_offset_zero args.page hpage_align hpage_lo
  have hlt_hi : ¬ (args.page >= 549755813888#u64) := by
    change ¬ ((549755813888#u64).val ≤ args.page.val)
    have : (549755813888#u64).val = 549755813888 := rfl; omega
  have hstart : arch_x86_core.high_paging.START = ok 549755813888#u64 := by
    unfold arch_x86_core.high_paging.START
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  let P_sync : arch_x86_core.core_state.Core (GenericHw E) → Prop := fun c =>
    ∃ c1, arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) c
            c.hw.machine.caps.physical_bits = ok (true, c1) ∧
          absGenericHw c1.hw = absGenericHw c.hw ∧
          c1.state.paging.mode = c.state.paging.mode
  have hP_ctx : P_sync ctx :=
    sync_pae_hw_pdpt_core_generic ctx hinv.pae_root_self hinv.pae_pd_not_root hinv.pae_phys_bits
      hinv.root_not_zero hinv.root_not_shared hinv.pt_not_root hinv.root_not_data
      (fun hpe => hinv.cr4_pae_matches.trans hpe)
      hinv.cr3Frame_ne_root
      (fun _ k acc fr pr _ _ htc => by
        have h1 := hinv.tlb_coherent _ acc fr pr htc
        rwa [ctx.hw.hwWalk_eq_walkMode hinv] at h1)
  -- 1. Prove `Core.EditMappings.read_run ctx args.page 1#usize = ok (Ok (curPe, 1#usize), ctx)`
  have hread_run : (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
      (GenericHw.hardwareInst E)).read_run ctx args.page 1#usize =
      ok (core.result.Result.Ok (curPe, 1#usize), ctx) := by
    unfold arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
           arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run
    have hdiv4096 : (args.page / 4096#u64 : Result Std.U64) = ok ⟨BitVec.ofNat 64 index.val⟩ := by
      rw [hpage_eq]; simp only [HDiv.hDiv, UScalar.div]
      have hne : ((4096#u64).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
      change (index.val * 4096 % 2 ^ 64) / 4096 = index.val % 2 ^ 64
      rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]; omega
    have hcast : UScalar.cast .Usize (⟨BitVec.ofNat 64 index.val⟩ : Std.U64) = index := by
      apply UScalar.eq_of_val_eq; simp only [UScalar.cast_val_eq]
      change (index.val % 2 ^ 64) % 2 ^ UScalarTy.Usize.numBits = index.val
      have h1 : index.val < 2 ^ 64 := by omega
      have h2 : index.val < 2 ^ UScalarTy.Usize.numBits := index.hBounds
      rw [Nat.mod_eq_of_lt h1, Nat.mod_eq_of_lt h2]
    have hrem_ok : ∀ (a b : Std.Usize), b.val ≠ 0 →
        ∃ r : Std.Usize, (a % b : Result Std.Usize) = ok r ∧ r.val = a.val % b.val := by
      intro a b hne; simp only [HMod.hMod, UScalar.rem]
      split_ifs with h0
      · exact ⟨_, rfl, rfl⟩
      · exfalso; apply h0; simp only [bne_iff_ne, ne_eq]; exact hne
    have hepp_gt : ∃ epp_u rem diff : Std.Usize,
        (EntryModel.inst (E := E)).epp = ok epp_u ∧
        (index % epp_u : Result Std.Usize) = ok rem ∧
        (epp_u - rem : Result Std.Usize) = ok diff ∧
        1 ≤ diff.val := by
      cases hp : EntryModel.isPae (E := E)
      · have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
        have hepp_u : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
          rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
          change EntryModel.epp E = 1024; exact hepp
        have h1024 : (1024#usize).val = 1024 := rfl
        rcases hrem_ok index 1024#usize (by omega) with ⟨r, hrem_eq, hr_val⟩
        rw [h1024] at hr_val
        have hdiff : ∃ d : Std.Usize, (1024#usize - r : Result Std.Usize) = ok d ∧ d.val = 1024 - r.val := by
          simp only [HSub.hSub, Sub.sub, UScalar.sub]
          have hlt : ¬ ((1024#usize).val < r.val) := by omega
          simp only [hlt, ↓reduceIte]; exact ⟨_, rfl, by
            change ((1024#usize).val - r.val) % 2 ^ UScalarTy.Usize.numBits = 1024 - r.val
            rw [h1024]; apply Nat.mod_eq_of_lt
            rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)⟩
        rcases hdiff with ⟨d, hdiff_eq, hd_val⟩
        exact ⟨1024#usize, r, d, hepp_u, hrem_eq, hdiff_eq, by omega⟩
      · have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
        have hepp_u : (EntryModel.inst (E := E)).epp = ok 512#usize := by
          rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq
          change EntryModel.epp E = 512; exact hepp
        have h512 : (512#usize).val = 512 := rfl
        rcases hrem_ok index 512#usize (by omega) with ⟨r, hrem_eq, hr_val⟩
        rw [h512] at hr_val
        have hdiff : ∃ d : Std.Usize, (512#usize - r : Result Std.Usize) = ok d ∧ d.val = 512 - r.val := by
          simp only [HSub.hSub, Sub.sub, UScalar.sub]
          have hlt : ¬ ((512#usize).val < r.val) := by omega
          simp only [hlt, ↓reduceIte]; exact ⟨_, rfl, by
            change ((512#usize).val - r.val) % 2 ^ UScalarTy.Usize.numBits = 512 - r.val
            rw [h512]; apply Nat.mod_eq_of_lt
            rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)⟩
        rcases hdiff with ⟨d, hdiff_eq, hd_val⟩
        exact ⟨512#usize, r, d, hepp_u, hrem_eq, hdiff_eq, by omega⟩
    rcases hepp_gt with ⟨epp_u, rem, diff, hepp_u, hrem_eq, hdiff_eq, hdiff_ge1⟩
    have hmin1 : core.cmp.impls.OrdUsize.min 1#usize diff = 1#usize := by
      unfold core.cmp.impls.OrdUsize.min
      apply UScalar.eq_of_val_eq
      change (if diff < 1#usize then diff else 1#usize).val = (1#usize).val
      have hnot : ¬ (diff < 1#usize) := by
        change ¬ (diff.val < (1#usize).val); have : (1#usize).val = 1 := rfl; omega
      simp [hnot]
    have hloop_end : arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop
        (GenericHw.hardwareInst E) ctx.hw args.page zf curPe 1#usize 1#usize =
        ok (core.result.Result.Ok (curPe, 1#usize)) := by
      rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop]
      simp
    dsimp only
    rw [hzf, Std.bind_ok, haddr, Std.bind_ok, hstart, Std.bind_ok]
    rw [← hpage_eq]; simp only [hlt_hi, ↓reduceIte]
    change (do
      let r ← arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx.hw zf args.page
      let cf ← core.result.Result.Insts.CoreOpsTry.branch r
      match cf with
      | core.ops.control_flow.ControlFlow.Continue val =>
        let epp ← (EntryModel.inst (E := E)).epp
        let i2 ← args.page / 4096#u64
        let i3 ← lift (UScalar.cast .Usize i2)
        let i4 ← i3 % epp
        let i5 ← epp - i4
        let limit ← lift (core.cmp.impls.OrdUsize.min 1#usize i5)
        let r1 ← arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.read_run_loop
          (GenericHw.hardwareInst E) ctx.hw args.page zf val limit 1#usize
        ok (r1, ctx)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r1 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
          (arch_x86_core.arch_ring0.page_entry.PageEntry × Std.Usize)
          (core.convert.FromSame arch_x86_core.arch_abi.mapping.MappingError) residual
        ok (r1, ctx)) = ok (core.result.Result.Ok (curPe, 1#usize), ctx)
    rw [hread_low, Std.bind_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, Std.bind_ok,
               hepp_u, hdiv4096, lift, hcast, hrem_eq, hdiff_eq, hmin1, hloop_end]
  -- 2. Prove `Core.EditMappings.fill ctx args.page 1#usize pe` refines `absGenericHw` and preserves `P_sync`
  have hprep := prepare_tables_present_writable_generic ctx index znum hinv hidx hpde_p hpde_w hpdpt_pw
  have hfill : ∀ pe : arch_x86_core.arch_ring0.page_entry.PageEntry,
      ∃ ctx1,
        (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
          (GenericHw.hardwareInst E)).fill ctx args.page 1#usize pe =
          ok (core.result.Result.Ok (), ctx1) ∧
        P_sync ctx1 ∧
        absGenericHw ctx1.hw = { absGenericHw ctx.hw with
          spaces := fun sid a =>
            if sid = () ∧ a = args.page.bv then
              Ring0Refinement.abstractPageEntry frameVal attrExec
                ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe
            else (absGenericHw ctx.hw).spaces sid a } := by
    intro pe
    rcases henc_all pe with ⟨newE, henc, hdec_eq, hnew_not_pt, hnew_not_root⟩
    rcases replace_low_page_refines_generic (E := E) ctx ctx args.page pe newE index zf znum
        hinv hidx hpde_p hpde_w hpdpt_pw henc haddr hzf hznum hprep hout_refs hnew_not_pt hrefs_room
      with ⟨ctx1, hrep1, ⟨hram1, hroot1, hzero1, his1, hsr1, hmach1, hcr4_1, htlb1, hcr3_1, _⟩, hself1, hother1⟩
    have hpt_nr_idx := hinv.pt_not_root index.val hidx hpde_p
    have hram1_root : ∀ k, ctx1.hw.ram ctx1.hw.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k := by
      intro k; rw [hram1, hroot1]; simp [hpt_nr_idx.symm]
    have hupde1 : ∀ idx, idx < 786432 → userPde ctx1.hw idx = userPde ctx.hw idx := by
      intro idx hi; unfold userPde
      cases hpe : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]; exact hram1_root (idx / 1024)
      · simp only [↓reduceIte, hram1_root]
        split_ifs
        · rw [hram1]; dsimp only
          have hne := hinv.pt_not_pd index.val (idx / 262144) hidx hpde_p hpe (by omega)
          simp [hne.symm]
        · rfl
    have hP1 : P_sync ctx1 := sync_pae_hw_pdpt_core_generic ctx1
      (fun hpe => by rw [hram1_root 3, hroot1]; exact hinv.pae_root_self hpe)
      (fun hpe k hk => by rw [hram1_root k, hroot1]; exact hinv.pae_pd_not_root hpe k hk)
      (fun hpe => by simp only [hmach1, hram1_root]; exact hinv.pae_phys_bits hpe)
      (by rw [hroot1, hzero1]; exact hinv.root_not_zero)
      (by rw [his1, hroot1]; exact hinv.root_not_shared)
      (fun idx hi hp => by
        have hp1 : EntryModel.isPresent (userPde ctx.hw idx) = true := by rwa [hupde1 idx hi] at hp
        unfold leafPtFrame; rw [hupde1 idx hi, hroot1]; exact hinv.pt_not_root idx hi hp1)
      (fun idx hi hp => by
        have hp1 : EntryModel.isPresent (userPde ctx.hw idx) = true := by rwa [hupde1 idx hi] at hp
        have hpt_eq : leafPtFrame ctx1.hw idx = leafPtFrame ctx.hw idx := by unfold leafPtFrame; rw [hupde1 idx hi]
        rw [hpt_eq, hram1, hroot1]; dsimp only
        split_ifs
        · exact hnew_not_root
        · exact hinv.root_not_data idx hi hp1)
      (fun hpe => by unfold GenericHw.paeEnabled; rw [hcr4_1]; exact hinv.cr4_pae_matches.trans hpe)
      (fun hpe => by unfold GenericHw.cr3Frame; rw [hcr3_1, hroot1]; exact hinv.cr3Frame_ne_root hpe)
      (fun hpe k acc fr pr hk hacc htc => by
        rw [htlb1] at htc
        have h1 := hinv.tlb_coherent _ acc fr pr htc
        rw [ctx.hw.hwWalk_eq_walkMode hinv] at h1
        rw [h1]; unfold walkMode; simp only [hpe, ↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem
        have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
          have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
        have hidx0 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 30).toNat = 3 := by
          simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
        have hidx1 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 21 &&& 511#32).toNat = 3 := by
          simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
        have hidx2 : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 12 &&& 511#32).toNat = 3 := by
          simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; rw [h511]; omega
        obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hpe
        have hram1_r3 : ctx1.hw.ram ctx.hw.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 := by
          simpa [hroot1] using hram1_root 3
        dsimp only; rw [hidx0, hidx1, hidx2, hroot1, hram1_r3, hf3, hram1_r3, hf3, hram1_r3])
    have hne10 : (1#usize : Std.Usize) ≠ 0#usize := by
      intro h; have := congrArg UScalar.val h; scalar_tac
    have hfill_eq : (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
        (GenericHw.hardwareInst E)).fill ctx args.page 1#usize pe =
        ok (core.result.Result.Ok (), ctx1) := by
      unfold arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings
             arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill
      have hloop : arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop
          (GenericHw.hardwareInst E) { start := 0#usize, «end» := 1#usize } ctx args.page pe =
          ok (core.result.Result.Ok (), ctx1) := by
        rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop]
        have hnext0 : core.iter.range.IteratorRange.next core.iter.range.StepUsize
            { start := 0#usize, «end» := 1#usize } =
            ok (some 0#usize, { start := 1#usize, «end» := 1#usize }) := by
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
                 core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
          have hmax : 0 < UScalar.max UScalarTy.Usize := by scalar_tac
          simp [hmax]
        have hloop1 : arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop
            (GenericHw.hardwareInst E) { start := 1#usize, «end» := 1#usize } ctx1 args.page pe =
            ok (core.result.Result.Ok (), ctx1) := by
          rw [arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop]
          have hnext1 : core.iter.range.IteratorRange.next core.iter.range.StepUsize
              { start := 1#usize, «end» := 1#usize } =
              ok (none, { start := 1#usize, «end» := 1#usize }) := by
            unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                   core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
            simp
          simp [hnext1]
        rw [hnext0, Std.bind_ok]
        trans (do
          let r ← arch_x86_core.arch_abi.mapping.UserPage.offset args.page 0#usize
          let r1 ← core.result.Result.map_err
            (arch_x86_core.mapping.EditMappingsCore.fill.closure.Insts.CoreOpsFunctionFnOnceTupleMappingErrorMappingFailure
              (GenericHw.hardwareInst E)) r 0#usize
          let cf ← core.result.Result.Insts.CoreOpsTry.branch r1
          match cf with
          | core.ops.control_flow.ControlFlow.Continue val =>
            let (r2, self1) ← arch_x86_core.mapping.replace_low_page EntryModel.inst
              (GenericHw.hardwareInst E) ctx val pe
            let r3 ← core.result.Result.map_err
              (arch_x86_core.mapping.EditMappingsCore.fill.closure_1.Insts.CoreOpsFunctionFnOnceTupleMappingErrorMappingFailure
                (GenericHw.hardwareInst E)) r2 0#usize
            let cf1 ← core.result.Result.Insts.CoreOpsTry.branch r3
            match cf1 with
            | core.ops.control_flow.ControlFlow.Continue _ =>
              arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings.fill_loop
                (GenericHw.hardwareInst E) { start := 1#usize, «end» := 1#usize } self1 args.page pe
            | core.ops.control_flow.ControlFlow.Break residual =>
              let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
                Unit (core.convert.FromSame arch_x86_core.arch_ring0.mapping.MappingFailure) residual
              ok (r4, self1)
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r2 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
              Unit (core.convert.FromSame arch_x86_core.arch_ring0.mapping.MappingFailure) residual
            ok (r2, ctx))
        · rfl
        · rw [hoff0, Std.bind_ok]
          unfold core.result.Result.map_err
          simp only [Std.bind_ok, core.result.Result.Insts.CoreOpsTry.branch, hrep1]
          exact (Std.bind_ok _ _).trans ((Std.bind_ok _ _).trans hloop1)
      simp only [assert_user_range_one args.page hpage_align hpage_lo, Std.bind_ok,
                 hne10, ↓reduceIte, haddr, hstart, ← hpage_eq, hlt_hi, hloop]
    refine ⟨ctx1, hfill_eq, hP1, ?_⟩
    unfold absGenericHw
    have hzero_ram : ctx1.hw.ram ctx1.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame := by
      rw [hram1, hzero1]; funext i; simp [Ne.symm (hinv.pt_not_zero index.val hidx hpde_p)]
    have hsh_ram : (fun f => if ctx1.hw.isShared f then ctx1.hw.ram f else ctx1.hw.ram ctx1.hw.zeroFrame) =
        (fun f => if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame) := by
      funext f; rw [his1, hzero_ram]
      by_cases hf : f = leafPtFrame ctx.hw index.val
      · subst hf; simp [hinv.pt_not_shared index.val hidx hpde_p]
      · split_ifs
        · rw [hram1]; funext i; simp [hf]
        · rfl
    simp only [hsr1, hzero_ram]
    congr 1
    · funext sid a; cases sid
      by_cases h : a = args.page.bv
      · subst h
        simp only [and_self, ↓reduceIte, hpage_bv]
        exact hself1.trans hdec_eq
      · have hne_a : a ≠ BitVec.ofNat 64 (index.val * 4096) := by
          intro ha; apply h; exact ha.trans hpage_bv.symm
        simp only [h, and_false, ↓reduceIte]; exact hother1 a hne_a
    · rw [hzero_ram] at hsh_ram; exact hsh_ram
  -- 3. Apply `Ring0Refinement.edit_range_single_generic` + `edit_mappings_refines`!
  have hprotEq : ∀ p1 p2 : arch_x86_core.arch_abi.mapping.Protection,
      arch_x86_core.arch_abi.mapping.Protection.Insts.CoreCmpPartialEqProtection.eq p1 p2 =
      ok (decide (Ring0Refinement.abstractProt p1 = Ring0Refinement.abstractProt p2)) := by
    intro p1 p2; cases p1 <;> cases p2 <;>
      unfold arch_x86_core.arch_abi.mapping.Protection.Insts.CoreCmpPartialEqProtection.eq
             arch_x86_core.arch_abi.mapping.Protection.read_discriminant Ring0Refinement.abstractProt <;> simp
  have hdefAttr : arch_x86_core.arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default = ok 0#u8 := rfl
  rcases Ring0Refinement.edit_range_single_generic P_sync (fun c => absGenericHw c.hw)
      frameVal attrExec ctx.hw.ram ctx.hw.zeroFrame
      ctx args.page.bv args.page zf args.operation 0#u8 setExec curPe
      hP_ctx hzf_val hcur_abs hframeEq hprotEq hdefAttr hwithExec hsetExec_exec
      hoff0 hnoCowShared
      (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
      hread_run hfill
    with ⟨ctx1, hedit1, hP1, habs1⟩
  have hedit1' : arch_x86_core.arch_ring0.mapping.edit_range
      (arch_x86_core.core_state.Core.Insts.Arch_ring0MappingEditMappings (GenericHw.hardwareInst E))
      ctx args.page args.count args.operation zf = ok (core.result.Result.Ok (), ctx1) := by
    rw [hcnt]; exact hedit1
  rcases edit_mappings_refines ctx args zf (core.result.Result.Ok ()) ctx1 hzf hedit1' hP1
    with ⟨ctx_final, hmap_f, htlb_f, habs_f⟩
  exact ⟨ctx_final, hmap_f, htlb_f, habs_f.trans habs1⟩

end DispatchRefinement
