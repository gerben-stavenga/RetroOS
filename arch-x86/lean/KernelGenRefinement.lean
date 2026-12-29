/-
  KernelGenRefinement.lean — Arbitrary `kernel_generation` refresh refinement
  (ALL 3 x86 paging modes: Legacy 32-bit, PAE 32-bit, 4-level Long/Compat Mode).

  Closes Gap #4 (the `kernel_generation = 0` restriction): proves that
  `live_paging.refresh_kernel_mappings_for` succeeds for ANY `ctx.state.paging.kernel_generation`
  and ANY `ctx.hw.gen` (both the fast path `=` and the full `reload_kernel_root` + `flush_tlb_for`
  path `≠`), preserving `GenericInv`, `absGenericHw`, `state.paging.mode`, `ring1_regs`,
  `cr2`, `savedFx`, `savedRegs`, and updating `kernel_generation := ctx.hw.gen`!
-/
import DispatchRefinement

namespace KernelGenRefinement

open Aeneas Aeneas.Std Aeneas.Std.Result
open X86.PageWalk GenericPaging DispatchRefinement

/-- Well-formedness of `hw.machine.kernel_root` for `reload_kernel_root`:
    `kernel_root + first * entryBytes` translates via `hw.mmuTranslate` to the kernel root frame
    `(krootFrame, first * entryBytes)`, and in PAE/Compat mode `krootFrame[5]` matches the shared
    PML4 window entry `rootFrame[5]`. -/
def KernelRootValid {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  let first : Nat := if EntryModel.isPae (E := E) then 5 else 769
  let wb : Nat := EntryModel.entryBytes E
  hw.machine.kernel_root.val + first * wb < 2 ^ 32 ∧
  ∃ krootFrame : BitVec 64,
    hw.mmuTranslate (BitVec.ofNat 32 (hw.machine.kernel_root.val + first * wb)) ring0Read =
      some (krootFrame, BitVec.ofNat 12 (first * wb)) ∧
    (EntryModel.isPae (E := E) = true → hw.ram krootFrame 5 = hw.ram hw.rootFrame 5) ∧
    hw.ram krootFrame (if EntryModel.isPae (E := E) then 6 else 771) =
      hw.ram hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771)

/-- `live_paging.reload_kernel_root` updates ONLY kernel-half root slots (`[5..512)` in PAE/Compat,
    `[769..1024)` in Legacy), leaving ALL user entries, self-recursive entries, `absGenericHw`,
    and all non-`ram` hardware fields untouched! -/
theorem reload_kernel_root_refines {E : Type} [EntryModel E]
    (hw : GenericHw E)
    (hinv : GenericInv hw)
    (hkroot : KernelRootValid hw) :
    ∃ hw1,
      arch_x86_core.live_paging.reload_kernel_root (GenericHw.hardwareInst E) EntryModel.inst hw =
        ok hw1 ∧
      hw1.rootFrame = hw.rootFrame ∧ hw1.cr0 = hw.cr0 ∧ hw1.cr2 = hw.cr2 ∧ hw1.cr3 = hw.cr3 ∧ hw1.cr4 = hw.cr4 ∧
      hw1.tlb = hw.tlb ∧ hw1.refs = hw.refs ∧ hw1.zeroFrame = hw.zeroFrame ∧
      hw1.isShared = hw.isShared ∧ hw1.sharedResources = hw.sharedResources ∧
      hw1.kernelFrames = hw.kernelFrames ∧ hw1.savedFx = hw.savedFx ∧
      hw1.savedRegs = hw.savedRegs ∧ hw1.gen = hw.gen ∧ hw1.eferLma = hw.eferLma ∧ hw1.machine = hw.machine ∧
      (∀ f, f ≠ hw.rootFrame → hw1.ram f = hw.ram f) ∧
      (EntryModel.isPae (E := E) = true → ∀ k, k < 6 → hw1.ram hw.rootFrame k = hw.ram hw.rootFrame k) ∧
      (EntryModel.isPae (E := E) = false → ∀ k, k < 769 → hw1.ram hw.rootFrame k = hw.ram hw.rootFrame k) ∧
      (EntryModel.isPae (E := E) = false → ∀ f i, (hw1.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) ∧
      hw1.ram hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) =
        hw.ram hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) := by
  have hu_add : ∀ a b c : Std.Usize, a.val + b.val = c.val → (a + b : Result Std.Usize) = ok c := by
    intro a b c h
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    split_ifs with hb
    · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
    · exfalso; apply hb; rw [decide_eq_true_eq]
      change a.val + b.val < 2 ^ UScalarTy.Usize.numBits; rw [h]; exact c.bv.isLt
  have hu_mul : ∀ a b c : Std.Usize, a.val * b.val = c.val → (a * b : Result Std.Usize) = ok c := by
    intro a b c h
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    split_ifs with hb
    · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
    · exfalso; apply hb; rw [decide_eq_true_eq]
      change a.val * b.val < 2 ^ UScalarTy.Usize.numBits; rw [h]; exact c.bv.isLt
  have hu_sub : ∀ a b c : Std.Usize, b.val ≤ a.val → a.val - b.val = c.val → (a - b : Result Std.Usize) = ok c := by
    intro a b c hle h
    simp only [HSub.hSub, Sub.sub, UScalar.sub, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    split_ifs with hb
    · exfalso; omega
    · congr 1; apply UScalar.eq_of_val_eq; simp [BitVec.toNat_sub_of_le (show b.bv ≤ a.bv from hle), h]
  unfold KernelRootValid EntryModel.entryBytes at hkroot
  unfold arch_x86_core.live_paging.reload_kernel_root
  rw [EntryModel.is_pae_eq (E := E), Std.bind_ok]
  cases hp : EntryModel.isPae (E := E)
  · -- Legacy mode (`isPae = false`, `first = 769`, `epp = 1024`, `size = 4`)
    simp only [hp, Bool.false_eq_true, ↓reduceIte] at hkroot ⊢
    rcases hkroot with ⟨hkr_lt, krootFrame, hkr_tr, _, hkr_temp⟩
    have hepp : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
      rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
    have hdiv : arch_x86_core.arch_abi.PAGE_SIZE / 1024#usize = ok 4#usize := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE; simp only [HDiv.hDiv, UScalar.div]
      have hne : ((1024#usize).bv != 0) = true := by
        simp only [bne_iff_ne, ne_eq]; intro h0
        have := congrArg BitVec.toNat h0; change (1024#usize : Std.Usize).val = 0 at this; scalar_tac
      simp only [hne, ↓reduceIte]; congr 1
    have hm1 : (769#usize * 4#usize : Result Std.Usize) = ok 3076#usize := hu_mul _ _ _ (by scalar_tac)
    have ha_dst : (0xC030_0000#usize + 3076#usize : Result Std.Usize) = ok 0xC030_0C04#usize := hu_add _ _ _ (by scalar_tac)
    let srcVa : Std.Usize := ⟨BitVec.ofNat _ (hw.machine.kernel_root.val + 3076)⟩
    have hsrc_val : srcVa.val = hw.machine.kernel_root.val + 3076 := by
      have hlt : hw.machine.kernel_root.val + 3076 < 2 ^ System.Platform.numBits := by
        rcases System.Platform.numBits_eq with hnb | hnb <;> rw [hnb] <;> omega
      change (hw.machine.kernel_root.val + 3076) % 2 ^ System.Platform.numBits = hw.machine.kernel_root.val + 3076
      exact Nat.mod_eq_of_lt hlt
    have ha_src : (hw.machine.kernel_root + 3076#usize : Result Std.Usize) = ok srcVa :=
      hu_add _ _ _ (by rw [hsrc_val]; rfl)
    have hsub : (1024#usize - 769#usize : Result Std.Usize) = ok 255#usize := hu_sub _ _ _ (by scalar_tac) (by scalar_tac)
    have hm2 : (255#usize * 4#usize : Result Std.Usize) = ok 1020#usize := hu_mul _ _ _ (by scalar_tac)
    have hdst_tr : hw.mmuTranslate (BitVec.setWidth 32 (0xC030_0C04#usize : Std.Usize).bv) ring0Write =
        some (hw.rootFrame, BitVec.ofNat 12 3076) := by
      rw [hw.mmuTranslate_eq_walkMode hinv]
      unfold walkMode; simp only [hp, Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem
      have hbv : BitVec.setWidth 32 (0xC030_0C04#usize : Std.Usize).bv = BitVec.ofNat 32 3224374276 := by
        apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
        change (0xC030_0C04#usize : Std.Usize).val % 2 ^ 32 = 3224374276 % 2 ^ 32
        have : (0xC030_0C04#usize : Std.Usize).val = 3224374276 := by scalar_tac
        rw [this]
      rw [hbv]
      obtain ⟨hp768, hw768, hf768⟩ := hinv.legacy_root_self hp
      have hf768' : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by simpa using hf768
      have hidx0 : ((BitVec.ofNat 32 3224374276) >>> 22).toNat = 768 := by decide
      have hidx1 : ((BitVec.ofNat 32 3224374276) >>> 12 &&& 0x3FF#32).toNat = 768 := by decide
      have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 3224374276) = BitVec.ofNat 12 3076 := by decide
      have hallows : ((perms32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))).and
          (perms32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)))).allows ring0Write = true := by
        unfold Perms.and Perms.allows perms32 ring0Write
        generalize hw.ram hw.rootFrame 768 = x at hw768 ⊢
        clear * - hw768; bv_decide
      simp only [hidx0, hp768, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf768',
                 hidx1, hoff, Option.bind_some, hallows]
    have hsrc_bv : BitVec.setWidth 32 srcVa.bv = BitVec.ofNat 32 (hw.machine.kernel_root.val + 3076) := by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
      change srcVa.val % 2 ^ 32 = (hw.machine.kernel_root.val + 3076) % 2 ^ 32; rw [hsrc_val]
    have hpae_f : hw.paeEnabled = false := by rw [hinv.cr4_pae_matches, hp]
    have hne0 : (1020#usize : Std.Usize) ≠ 0#usize := by
      intro h; have := congrArg UScalar.val h; change 1020 = 0 at this; omega
    let hw1 : GenericHw E :=
      { hw with ram := fun f i =>
          if f = hw.rootFrame ∧ 769 ≤ i ∧ i < 769 + 255 then
            hw.ram krootFrame (769 + (i - 769))
          else hw.ram f i }
    have hrf1 : hw1.rootFrame = hw.rootFrame :=
      GenericHw.rootFrame_update_ram hw _ (fun hpe => by
        have hne := hinv.cr3Frame_ne_root (hinv.cr4_pae_matches.symm.trans hpe)
        cases hw.eferLma <;> simp [hne])
    refine ⟨hw1, ?_, hrf1, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩
    · rw [Std.bind_ok, hepp, Std.bind_ok, hdiv, Std.bind_ok]
      have hrw : (GenericHw.hardwareInst E).root_window = ok 0xC030_0000#usize := by
        simp [GenericHw.hardwareInst, hp]
      have hmach : (GenericHw.hardwareInst E).machine hw = ok hw.machine := rfl
      rw [hrw, Std.bind_ok, hmach, Std.bind_ok, hm1, Std.bind_ok, ha_dst, Std.bind_ok,
          ha_src, Std.bind_ok, hsub, Std.bind_ok, hm2, Std.bind_ok]
      simp only [GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.copyMem, hne0, ↓reduceIte,
                 hsrc_bv, hkr_tr, hdst_tr, hpae_f, Bool.false_eq_true]
      congr 1
    · intro f hf; funext i; simp [hw1, hf]
    · intro htrue; exact absurd htrue (by simp)
    · intro _ k hk; simp only [hw1]; split_ifs with hc
      · omega
      · rfl
    · intro _ f i; simp only [hw1]; split_ifs <;> exact hinv.ram_hi_zero hp _ _
    · simp only [hw1, true_and, show 769 ≤ 771 by omega, show 771 < 769 + 255 by omega, ↓reduceIte]
      simpa using hkr_temp
  · -- PAE / Compat mode (`isPae = true`, `first = 5`, `epp = 512`, `size = 8`)
    simp only [hp, ↓reduceIte] at hkroot ⊢
    rcases hkroot with ⟨hkr_lt, krootFrame, hkr_tr, hkr_pml4, hkr_temp⟩
    have hepp : (EntryModel.inst (E := E)).epp = ok 512#usize := by
      rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
    have hdiv : arch_x86_core.arch_abi.PAGE_SIZE / 512#usize = ok 8#usize := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE; simp only [HDiv.hDiv, UScalar.div]
      have hne : ((512#usize).bv != 0) = true := by
        simp only [bne_iff_ne, ne_eq]; intro h0
        have := congrArg BitVec.toNat h0; change (512#usize : Std.Usize).val = 0 at this; scalar_tac
      simp only [hne, ↓reduceIte]; congr 1
    have hm1 : (5#usize * 8#usize : Result Std.Usize) = ok 40#usize := hu_mul _ _ _ (by scalar_tac)
    have ha_dst : (0xC060_3000#usize + 40#usize : Result Std.Usize) = ok 0xC060_3028#usize := hu_add _ _ _ (by scalar_tac)
    let srcVa : Std.Usize := ⟨BitVec.ofNat _ (hw.machine.kernel_root.val + 40)⟩
    have hsrc_val : srcVa.val = hw.machine.kernel_root.val + 40 := by
      have hlt : hw.machine.kernel_root.val + 40 < 2 ^ System.Platform.numBits := by
        rcases System.Platform.numBits_eq with hnb | hnb <;> rw [hnb] <;> omega
      change (hw.machine.kernel_root.val + 40) % 2 ^ System.Platform.numBits = hw.machine.kernel_root.val + 40
      exact Nat.mod_eq_of_lt hlt
    have ha_src : (hw.machine.kernel_root + 40#usize : Result Std.Usize) = ok srcVa :=
      hu_add _ _ _ (by rw [hsrc_val]; rfl)
    have hsub : (512#usize - 5#usize : Result Std.Usize) = ok 507#usize := hu_sub _ _ _ (by scalar_tac) (by scalar_tac)
    have hm2 : (507#usize * 8#usize : Result Std.Usize) = ok 4056#usize := hu_mul _ _ _ (by scalar_tac)
    have hdst_tr : hw.mmuTranslate (BitVec.setWidth 32 (0xC060_3028#usize : Std.Usize).bv) ring0Write =
        some (hw.rootFrame, BitVec.ofNat 12 40) := by
      rw [hw.mmuTranslate_eq_walkMode hinv]
      unfold walkMode; simp only [hp, ↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem
      have hbv : BitVec.setWidth 32 (0xC060_3028#usize : Std.Usize).bv = BitVec.ofNat 32 3227529256 := by
        apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
        change (0xC060_3028#usize : Std.Usize).val % 2 ^ 32 = 3227529256 % 2 ^ 32
        have : (0xC060_3028#usize : Std.Usize).val = 3227529256 := by scalar_tac
        rw [this]
      rw [hbv]
      obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
      have hcp : checkPerm64 (hw.ram hw.rootFrame 3) ring0Write = true := by
        unfold checkPerm64; unfold present64 at hp3
        have hwb : ((hw.ram hw.rootFrame 3 &&& 0x2#64) != 0#64) = true := by simpa using hw3
        simp [ring0Write, hp3, hwb]
      have hidx0 : ((BitVec.ofNat 32 3227529256) >>> 30).toNat = 3 := by decide
      have hidx1 : ((BitVec.ofNat 32 3227529256) >>> 21 &&& 511#32).toNat = 3 := by decide
      have hidx2 : ((BitVec.ofNat 32 3227529256) >>> 12 &&& 511#32).toNat = 3 := by decide
      have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 3227529256) = BitVec.ofNat 12 40 := by decide
      dsimp only; rw [hidx0, hcp]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hidx1, hcp]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
      rw [hidx2, hcp]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hoff]
    have hsrc_bv : BitVec.setWidth 32 srcVa.bv = BitVec.ofNat 32 (hw.machine.kernel_root.val + 40) := by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
      change srcVa.val % 2 ^ 32 = (hw.machine.kernel_root.val + 40) % 2 ^ 32; rw [hsrc_val]
    have hpae_t : hw.paeEnabled = true := by rw [hinv.cr4_pae_matches, hp]
    have hne0 : (4056#usize : Std.Usize) ≠ 0#usize := by
      intro h; have := congrArg UScalar.val h; change 4056 = 0 at this; omega
    let hw1 : GenericHw E :=
      { hw with ram := fun f i =>
          if f = hw.rootFrame ∧ 5 ≤ i ∧ i < 5 + 507 then
            hw.ram krootFrame (5 + (i - 5))
          else hw.ram f i }
    have hrf1 : hw1.rootFrame = hw.rootFrame :=
      GenericHw.rootFrame_update_ram hw _ (fun hpe => by
        have hne := hinv.cr3Frame_ne_root (hinv.cr4_pae_matches.symm.trans hpe)
        cases hw.eferLma <;> simp [hne])
    refine ⟨hw1, ?_, hrf1, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩
    · rw [Std.bind_ok, hepp, Std.bind_ok, hdiv, Std.bind_ok]
      have hrw : (GenericHw.hardwareInst E).root_window = ok 0xC060_3000#usize := by
        simp [GenericHw.hardwareInst, hp]
      have hmach : (GenericHw.hardwareInst E).machine hw = ok hw.machine := rfl
      rw [hrw, Std.bind_ok, hmach, Std.bind_ok, hm1, Std.bind_ok, ha_dst, Std.bind_ok,
          ha_src, Std.bind_ok, hsub, Std.bind_ok, hm2, Std.bind_ok]
      simp only [GenericHw.hardwareInst, GenericHw.x86Inst, GenericHw.copyMem, hne0, ↓reduceIte,
                 hsrc_bv, hkr_tr, hdst_tr, hpae_t]
      congr 1
    · intro f hf; funext i; simp [hw1, hf]
    · intro _ k hk; simp only [hw1]
      by_cases h5 : k = 5
      · subst h5; simp only [true_and, Nat.le_refl, show 5 < 5 + 507 by omega, ↓reduceIte, Nat.sub_self, Nat.add_zero]
        simpa using hkr_pml4
      · split_ifs with hc
        · omega
        · rfl
    · intro hfalse; exact absurd hfalse (by simp)
    · intro hfalse; exact absurd hfalse (by simp)
    · simp only [hw1, true_and, show 5 ≤ 6 by omega, show 6 < 5 + 507 by omega, ↓reduceIte]
      simpa using hkr_temp

/-- Extended version of `refresh_kernel_mappings_for_refines` that also exposes user-half
    PDE/leaf-PT/PDPT/refs/TLB preservation across a kernel-generation refresh. -/
theorem refresh_kernel_mappings_for_refines_full {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) :
    ∃ ctx_out,
      arch_x86_core.live_paging.refresh_kernel_mappings_for (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_out ∧
      GenericInv ctx_out.hw ∧
      absGenericHw ctx_out.hw = absGenericHw ctx.hw ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode ∧
      ctx_out.state.paging.kernel_generation = ctx.hw.gen ∧
      ctx_out.state.ring1_regs = ctx.state.ring1_regs ∧
      ctx_out.state.supply = ctx.state.supply ∧
      ctx_out.state.gdt = ctx.state.gdt ∧
      ctx_out.hw.rootFrame = ctx.hw.rootFrame ∧
      ctx_out.hw.cr2 = ctx.hw.cr2 ∧
      ctx_out.hw.savedFx = ctx.hw.savedFx ∧
      ctx_out.hw.savedRegs = ctx.hw.savedRegs ∧
      ctx_out.hw.gen = ctx.hw.gen ∧
      ctx_out.hw.eferLma = ctx.hw.eferLma ∧
      ctx_out.hw.machine = ctx.hw.machine ∧
      (EntryModel.isPae (E := E) = true → ctx_out.hw.ram ctx_out.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5) ∧
      ctx_out.hw.refs = ctx.hw.refs ∧
      (∀ idx, idx < 786432 → userPde ctx_out.hw idx = userPde ctx.hw idx) ∧
      (∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
        ctx_out.hw.ram (leafPtFrame ctx_out.hw idx) (leafPtIdx E idx) =
        ctx.hw.ram (leafPtFrame ctx.hw idx) (leafPtIdx E idx)) ∧
      (EntryModel.isPae (E := E) = true → ∀ k < 3,
        present64 (ctx_out.hw.ram ctx_out.hw.rootFrame k) = present64 (ctx.hw.ram ctx.hw.rootFrame k) ∧
        (ctx_out.hw.ram ctx_out.hw.rootFrame k &&& 0x2#64) = (ctx.hw.ram ctx.hw.rootFrame k &&& 0x2#64) ∧
        frame64 (ctx_out.hw.ram ctx_out.hw.rootFrame k) = frame64 (ctx.hw.ram ctx.hw.rootFrame k)) ∧
      (∀ a, ctx_out.hw.tlb a = none ∨ ctx_out.hw.tlb a = ctx.hw.tlb a) ∧
      (ctx_out.hw.ram ctx_out.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) =
          ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) ∧
       ctx_out.hw.zeroFrame = ctx.hw.zeroFrame ∧
       ctx_out.hw.isShared = ctx.hw.isShared ∧
       ctx_out.hw.kernelFrames = ctx.hw.kernelFrames ∧
       (∀ f, f ≠ ctx.hw.rootFrame → ctx_out.hw.ram f = ctx.hw.ram f)) := by
  unfold arch_x86_core.live_paging.refresh_kernel_mappings_for
  have hgen_r : (GenericHw.hardwareInst E).generation ctx.hw = ok ctx.hw.gen := rfl
  rw [hgen_r, Std.bind_ok]
  by_cases heq : ctx.state.paging.kernel_generation = ctx.hw.gen
  · simp only [heq, ↓reduceIte]
    exact ⟨ctx, rfl, hinv, rfl, rfl, heq, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
           fun _ => rfl, rfl, fun _ _ => rfl, fun _ _ _ => rfl, fun _ _ _ => ⟨rfl, rfl, rfl⟩, fun _ => Or.inr rfl,
           ⟨rfl, rfl, rfl, rfl, fun _ _ => rfl⟩⟩
  · simp only [heq, ↓reduceIte]
    have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
    rw [hlock, Std.bind_ok]
    rcases reload_kernel_root_refines ctx.hw hinv (hkroot heq)
      with ⟨hw1, hreload, hrf, hcr0, hcr2, hcr3, hcr4, htlb, hrefs, hzf, his, hsr, hkf, hsfx, hsregs, hgen, hefer, hmach,
            hram_ne, hram_pae, hram_leg, hram_hi, hram_temp⟩
    rw [hreload, Std.bind_ok]
    have hgen1 : (GenericHw.hardwareInst E).generation hw1 = ok ctx.hw.gen := by
      change ok hw1.gen = ok ctx.hw.gen; rw [hgen]
    rw [hgen1, Std.bind_ok]
    let ctx1 : arch_x86_core.core_state.Core (GenericHw E) :=
      { hw := hw1, state := { ctx.state with paging := { ctx.state.paging with kernel_generation := ctx.hw.gen } } }
    have hupde1 : ∀ idx, idx < 786432 → userPde hw1 idx = userPde ctx.hw idx := by
      intro idx hidx; unfold userPde; rw [hrf]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]; exact hram_leg hp _ (by omega)
      · simp only [↓reduceIte]; rw [hram_pae hp _ (by omega)]
        split_ifs
        · exact congrFun (hram_ne _ (hinv.pae_pd_not_root hp _ (by omega))) _
        · rfl
    have hlpf1 : ∀ idx, idx < 786432 → leafPtFrame hw1 idx = leafPtFrame ctx.hw idx := by
      intro idx hidx; unfold leafPtFrame; rw [hupde1 idx hidx]
    have hpte1 : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
        hw1.ram (leafPtFrame ctx.hw idx) (leafPtIdx E idx) = ctx.hw.ram (leafPtFrame ctx.hw idx) (leafPtIdx E idx) := by
      intro idx hidx hpde; exact congrFun (hram_ne _ (hinv.pt_not_root idx hidx hpde)) _
    have habs1 : absGenericHw hw1 = absGenericHw ctx.hw := by
      unfold absGenericHw; simp only [hsr]; congr 1
      · funext _ va; unfold absUserPage; dsimp only
        by_cases h1 : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
        · simp only [h1, and_self, ↓reduceIte, hupde1 _ h1.2]
          by_cases hpde : EntryModel.isPresent (userPde ctx.hw (va.toNat / 4096)) = true
          · simp only [hpde, ↓reduceIte, hlpf1 _ h1.2, hpte1 _ h1.2 hpde]
            unfold decodeLeafPte
            have hdata_nr := hinv.root_not_data (va.toNat / 4096) h1.2 hpde
            simp only [hzf, hram_ne _ hdata_nr, hram_ne _ hinv.root_not_zero.symm]
          · simp only [hpde, Bool.false_eq_true, ↓reduceIte]
        · simp only [h1, ↓reduceIte]
      · funext f; simp only [his]
        by_cases hf : f = ctx.hw.rootFrame
        · subst hf; simp only [hinv.root_not_shared, Bool.false_eq_true, ↓reduceIte, hzf]
          exact hram_ne _ hinv.root_not_zero.symm
        · split_ifs
          · exact hram_ne _ hf
          · rw [hzf]; exact hram_ne _ hinv.root_not_zero.symm
      · rw [hzf]; exact hram_ne _ hinv.root_not_zero.symm
    have hupde1_f : ∀ idx, idx < 786432 → userPde (E := E) { hw1 with tlb := fun _ => none } idx = userPde ctx.hw idx :=
      hupde1
    have hlpf1_f : ∀ idx, idx < 786432 → leafPtFrame (E := E) { hw1 with tlb := fun _ => none } idx = leafPtFrame ctx.hw idx :=
      hlpf1
    have hrf_f : ({ hw1 with tlb := fun _ => none } : GenericHw E).rootFrame = ctx.hw.rootFrame := hrf
    have hinv_flushed : GenericInv (E := E) { hw1 with tlb := fun _ => none } := by
      constructor
      · intro idx acc hidx hpde hw_pde hpdpt hacc
        rw [hupde1_f idx hidx] at hpde hw_pde; rw [hlpf1_f idx hidx]
        cases hp : EntryModel.isPae (E := E)
        · have hw0 := hinv.walk_leaf_slot idx acc hidx hpde hw_pde (by rw [hp]; intro h; cases h) hacc
          unfold walkMode at hw0 ⊢; simp only [hp, Bool.false_eq_true, ↓reduceIte] at hw0 ⊢
          unfold walkLegacy translateLegacy GenericHw.physMem at hw0 ⊢; rw [hrf_f]; dsimp only at hw0 ⊢
          have hidx0 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 22).toNat = 768 := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]; omega
          have hidx1 : ((BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) >>> 12 &&& 0x3FF#32).toNat = idx / 1024 := by
            unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
            have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
              have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
            rw [h1023]; omega
          obtain ⟨hp768, _, hf768⟩ := hinv.legacy_root_self hp
          have hf768' : frame32 (BitVec.setWidth 32 (ctx.hw.ram ctx.hw.rootFrame 768)) = ctx.hw.rootFrame := by simpa using hf768
          simp only [hidx0, hidx1, hram_leg hp 768 (by omega), hp768, Bool.not_true,
                     Bool.false_eq_true, ↓reduceIte, hf768', hram_leg hp (idx / 1024) (by omega)] at hw0 ⊢
          exact hw0
        · have hpdpt0 : present64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) = true ∧
                        (ctx.hw.ram ctx.hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
            have h := hpdpt hp; rw [hrf_f] at h; dsimp only at h; rw [hram_pae hp _ (by omega)] at h; exact h
          have hw0 := hinv.walk_leaf_slot idx acc hidx hpde hw_pde (fun _ => hpdpt0) hacc
          unfold walkMode at hw0 ⊢; simp only [hp, ↓reduceIte] at hw0 ⊢
          unfold walkNormalRootMem GenericHw.physMem at hw0 ⊢; rw [hrf_f]; dsimp only at hw0 ⊢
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
          rw [hram_pae hp 3 (by omega)]
          obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
          by_cases hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) acc = true
          · simp only [hcp3, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3] at hw0 ⊢
            rw [hram_pae hp (idx / 262144) (by omega)]
            by_cases hcp1 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame (idx / 262144)) acc = true
            · simp only [hcp1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hw0 ⊢
              rw [congrFun (hram_ne _ (hinv.pae_pd_not_root hp _ (by omega))) _]
              exact hw0
            · simp only [hcp1, Bool.not_false, ↓reduceIte] at hw0 ⊢; exact hw0
          · simp only [hcp3, Bool.not_false, ↓reduceIte] at hw0 ⊢; exact hw0
      · exact hram_hi
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx, hrf_f]; exact hinv.pt_not_root idx hidx hpde
      · intro idx k hidx hpde hp hk; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx, hrf_f]; dsimp only
        rw [hram_pae hp k (by omega)]; exact hinv.pt_not_pd idx k hidx hpde hp hk
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx]; dsimp only; rw [hzf]; exact hinv.pt_not_zero idx hidx hpde
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx]; dsimp only; rw [his]; exact hinv.pt_not_shared idx hidx hpde
      · intro idx j hidx hj hpde_i hpde_j; rw [hupde1_f idx hidx] at hpde_i; rw [hupde1_f j hj] at hpde_j
        rw [hlpf1_f idx hidx, hlpf1_f j hj]; dsimp only; rw [hpte1 j hj hpde_j]; exact hinv.pt_not_data idx j hidx hj hpde_i hpde_j
      · intro idx j hidx hj hne hpde_i hpde_j; rw [hupde1_f idx hidx] at hpde_i; rw [hupde1_f j hj] at hpde_j
        rw [hlpf1_f idx hidx, hlpf1_f j hj]; exact hinv.pt_unique idx j hidx hj hne hpde_i hpde_j
      · intro f; dsimp only; rw [hrefs]; exact hinv.refs_lt_max f
      · rw [hrf_f]; dsimp only; rw [hzf]; exact hinv.root_not_zero
      · rw [hrf_f]; exact hinv.root_ne_null
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx]; exact hinv.pt_ne_null idx hidx hpde
      · rw [hrf_f]; dsimp only; rw [his]; exact hinv.root_not_shared
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx, hrf_f]; dsimp only
        rw [hpte1 idx hidx hpde]; exact hinv.root_not_data idx hidx hpde
      · intro hp; rw [hrf_f]; dsimp only; rw [hram_leg hp 768 (by omega)]; exact hinv.legacy_root_self hp
      · intro hp; rw [hrf_f]; dsimp only; rw [hram_pae hp 3 (by omega)]; exact hinv.pae_root_self hp
      · intro hp k hk; rw [hrf_f]; dsimp only; rw [hram_pae hp k (by omega)]; exact hinv.pae_pd_not_root hp k hk
      · intro hp; rw [hrf_f]; dsimp only; rw [hmach]
        obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
        exact ⟨h1, h2, fun k hk => by rw [hram_pae hp k (by omega)]; exact h3 k hk⟩
      · dsimp only [GenericHw.paeEnabled]; rw [hcr4]; exact hinv.cr4_pae_matches
      · dsimp only; rw [hcr0]; exact hinv.cr0_pg_on
      · intro _ _ _ _ h; cases h
      · rw [hrf_f]; dsimp only; rw [hkf]; exact hinv.kernel_not_root
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx]; dsimp only
        rw [hkf]; exact hinv.kernel_not_pt idx hidx hpde
      · intro idx hidx hpde; rw [hupde1_f idx hidx] at hpde; rw [hlpf1_f idx hidx]; dsimp only
        rw [hkf, hpte1 idx hidx hpde]; exact hinv.kernel_not_data idx hidx hpde
      · intro hp; rw [hrf_f]; dsimp only; rw [hram_pae hp 5 (by omega)]; exact hinv.pae_pml4_mapped hp
      · intro hp
        obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
        have hpml4 : frame64 (hw1.ram ({ hw1 with tlb := fun _ => none } : GenericHw E).rootFrame 5) =
            frame64 (ctx.hw.ram ctx.hw.rootFrame 5) := by
          rw [hrf_f, hram_pae hp 5 (by omega)]
        refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
        · dsimp only; rw [hpml4, hrf_f]; exact h1
        · dsimp only; rw [hpml4, hzf]; exact h2
        · dsimp only; rw [hpml4, his]; exact h3
        · dsimp only; rw [hpml4, hkf]; exact h4
        · intro k hk hp_k; rw [hrf_f] at hp_k ⊢; dsimp only at hp_k ⊢
          rw [hram_pae hp k (by omega)] at hp_k
          rw [hram_pae hp 5 (by omega), hram_pae hp k (by omega)]; exact h5 k hk hp_k
        · intro idx hidx hpde
          rw [hupde1_f idx hidx] at hpde
          rw [hrf_f, hram_pae hp 5 (by omega), hlpf1_f idx hidx]; dsimp only; rw [hpte1 idx hidx hpde]
          exact h6 idx hidx hpde
      · intro hp
        have hcr3_f : ({ hw1 with tlb := fun _ => none } : GenericHw E).cr3Frame = ctx.hw.cr3Frame := by
          unfold GenericHw.cr3Frame; simp [hcr3]
        have hcr3_v := hinv.pae_cr3_valid hp
        have htemp6 : hw1.ram ctx.hw.rootFrame 6 = ctx.hw.ram ctx.hw.rootFrame 6 := by
          simpa [hp] using hram_temp
        refine ⟨?_, ?_⟩
        · rw [hcr3_f, hrf_f]; dsimp only; rw [htemp6]; exact hcr3_v.1
        · rw [hcr3_f, hrf_f]; dsimp only; rw [hefer]
          cases hl : ctx.hw.eferLma
          · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hcr3_v ⊢
            rw [hkf]; exact hcr3_v.2
          · simp only [hl, ↓reduceIte] at hcr3_v ⊢
            have hram_c : hw1.ram ctx.hw.cr3Frame 0 = ctx.hw.ram ctx.hw.cr3Frame 0 :=
              congrFun (hram_ne _ (hinv.cr3Frame_ne_root hp)) 0
            rw [hram_pae hp 5 (by omega), hram_c]
            exact hcr3_v.2
    -- Now run `sync_pae_hw_pdpt_core_full` on `ctx1` (using `htlb_root` from `hinv.tlb_coherent`!)
    rcases sync_pae_hw_pdpt_core_full ctx1
        (fun hp => by rw [hrf, hram_pae hp 3 (by omega)]; exact hinv.pae_root_self hp)
        (fun hp k hk => by rw [hrf, hram_pae hp k (by omega)]; exact hinv.pae_pd_not_root hp k hk)
        (fun hp => by
          rw [hmach, hrf]; obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
          exact ⟨h1, h2, fun k hk => by rw [hram_pae hp k (by omega)]; exact h3 k hk⟩)
        (by rw [hrf, hzf]; exact hinv.root_not_zero)
        (by rw [his, hrf]; exact hinv.root_not_shared)
        (fun idx hidx hpde => by rw [hupde1 idx hidx] at hpde; rw [hlpf1 idx hidx, hrf]; exact hinv.pt_not_root idx hidx hpde)
        (fun idx hidx hpde => by
          rw [hupde1 idx hidx] at hpde; rw [hlpf1 idx hidx, hpte1 idx hidx hpde, hrf]
          exact hinv.root_not_data idx hidx hpde)
        (fun hp => by
          have h := hinv.cr4_pae_matches; rw [hp] at h
          unfold GenericHw.paeEnabled at h ⊢; rw [hcr4]; exact h)
        (fun hp => by unfold GenericHw.cr3Frame; dsimp only [ctx1]; rw [hcr3, hrf]; exact hinv.cr3Frame_ne_root hp)
        (fun hp k acc frame perms hk _ htlb_k => by
          rw [htlb] at htlb_k
          rw [hinv.tlb_coherent _ acc frame perms htlb_k, ctx.hw.hwWalk_eq_walkMode hinv]
          unfold walkMode; simp only [hp, ↓reduceIte]
          unfold walkNormalRootMem GenericHw.physMem; dsimp only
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
          obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
          dsimp only [ctx1]
          rw [hidx0, hidx1, hidx2, hrf]
          have h3 : hw1.ram ctx.hw.rootFrame 3 = ctx.hw.ram ctx.hw.rootFrame 3 := hram_pae hp 3 (by omega)
          by_cases hcp3 : checkPerm64 (ctx.hw.ram ctx.hw.rootFrame 3) acc = true
          · simp only [h3, hcp3, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
          · simp only [h3, hcp3, Bool.not_false, ↓reduceIte])
      with ⟨c2, hsync2, habs2, hmode2, hgen2, hr1_2, hsup2, hgdt2, hrel2⟩
    have hrel_fl : SyncHwRel { hw1 with tlb := fun _ => none } c2.hw :=
      { hrel2 with }
    have hrf2 : ({ c2.hw with tlb := fun _ => none } : GenericHw E).rootFrame = hw1.rootFrame := hrel2.rootFrame
    have hupde2 : ∀ idx, idx < 786432 → userPde (E := E) { c2.hw with tlb := fun _ => none } idx = userPde ctx.hw idx := by
      intro idx hidx
      have h21 : userPde (E := E) { c2.hw with tlb := fun _ => none } idx = userPde hw1 idx := by
        unfold userPde; rw [hrf2]; dsimp only
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          by_cases hlt3 : idx / 1024 < 3
          · exact (hrel2.ram_root_lt _ hlt3).2.2.2.2 hp
          · exact hrel2.ram_root_ge _ (by omega)
        · simp only [↓reduceIte]
          have hlt3 : idx / 262144 < 3 := by omega
          obtain ⟨_, hf_eq, hp_eq, _, _⟩ := hrel2.ram_root_lt _ hlt3
          rw [hp_eq, hf_eq]
          split_ifs
          · exact congrFun (hrel2.ram_ne _ (by
              rw [hrf, hram_pae hp _ (by omega)]
              exact hinv.pae_pd_not_root hp _ (by omega))) _
          · rfl
      exact h21.trans (hupde1 idx hidx)
    refine ⟨{ c2 with hw := { c2.hw with tlb := fun _ => none } }, ?_,
            hrel_fl.preserves_inv_flushed hinv_flushed, habs2.trans habs1, hmode2, hgen2, hr1_2,
            hsup2, hgdt2, hrel2.rootFrame.trans hrf,
            hrel2.cr2.trans hcr2, hrel2.savedFx.trans hsfx, hrel2.savedRegs.trans hsregs,
            hrel2.gen.trans hgen, hrel2.eferLma.trans hefer, hrel2.machine.trans hmach,
            fun hp => by
              rw [hrf2]; dsimp only; rw [hrel2.ram_root_ge 5 (by omega), hrf, hram_pae hp 5 (by omega)],
            hrel2.refs.trans hrefs, hupde2,
            fun idx hidx hpde => by
              dsimp only
              have hlpf2 : leafPtFrame (E := E) { c2.hw with tlb := fun _ => none } idx = leafPtFrame ctx.hw idx := by
                unfold leafPtFrame; rw [hupde2 idx hidx]
              rw [hlpf2]
              have hnr : leafPtFrame ctx.hw idx ≠ hw1.rootFrame := by rw [hrf]; exact hinv.pt_not_root idx hidx hpde
              exact (congrFun (hrel2.ram_ne _ hnr) _).trans (hpte1 idx hidx hpde),
            fun hp k hk => by
              rw [hrf2]; dsimp only
              obtain ⟨_, hf_eq, hp_eq, hw_eq, _⟩ := hrel2.ram_root_lt k hk
              rw [hp_eq, hw_eq, hf_eq, hrf, hram_pae hp k (by omega)]; exact ⟨rfl, rfl, rfl⟩,
            fun _ => Or.inl rfl,
            ⟨by rw [hrf2]; dsimp only
                have hge : 3 ≤ (if EntryModel.isPae (E := E) then 6 else 771) := by
                  cases EntryModel.isPae (E := E) <;> simp
                rw [hrel2.ram_root_ge _ hge, hrf]; exact hram_temp,
             hrel2.zeroFrame.trans hzf, hrel2.isShared.trans his, hrel2.kernelFrames.trans hkf,
             fun f hf => by dsimp only; rw [hrel2.ram_ne f (by rw [hrf]; exact hf)]; exact hram_ne f hf⟩⟩
    unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.live_paging.reload_cr3
    have hmach1 : (GenericHw.hardwareInst E).machine hw1 = ok hw1.machine := rfl
    rw [hmach1, Std.bind_ok, Std.bind_ok, hsync2, Std.bind_ok]
    dsimp only
    simp [massert, GenericHw.hardwareInst, GenericHw.x86Inst]

/-- **Main Arbitrary-`kernel_generation` Theorem (`live_paging.refresh_kernel_mappings_for`)**:
    Works for ANY `ctx.state.paging.kernel_generation` and ANY `ctx.hw.gen` (ALL 3 paging modes)! -/
theorem refresh_kernel_mappings_for_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) :
    ∃ ctx_out,
      arch_x86_core.live_paging.refresh_kernel_mappings_for (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_out ∧
      GenericInv ctx_out.hw ∧
      absGenericHw ctx_out.hw = absGenericHw ctx.hw ∧
      ctx_out.state.paging.mode = ctx.state.paging.mode ∧
      ctx_out.state.paging.kernel_generation = ctx.hw.gen ∧
      ctx_out.state.ring1_regs = ctx.state.ring1_regs ∧
      ctx_out.state.supply = ctx.state.supply ∧
      ctx_out.state.gdt = ctx.state.gdt ∧
      ctx_out.hw.rootFrame = ctx.hw.rootFrame ∧
      ctx_out.hw.cr2 = ctx.hw.cr2 ∧
      ctx_out.hw.savedFx = ctx.hw.savedFx ∧
      ctx_out.hw.savedRegs = ctx.hw.savedRegs ∧
      ctx_out.hw.gen = ctx.hw.gen ∧
      ctx_out.hw.eferLma = ctx.hw.eferLma ∧
      ctx_out.hw.machine = ctx.hw.machine ∧
      (EntryModel.isPae (E := E) = true → ctx_out.hw.ram ctx_out.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5) := by
  rcases refresh_kernel_mappings_for_refines_full ctx hinv hkroot
    with ⟨c, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16, _, _, _, _, _, _⟩
  exact ⟨c, h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11, h12, h13, h14, h15, h16⟩

end KernelGenRefinement
