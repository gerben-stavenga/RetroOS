/-
  ExecuteExtensions.lean
  ======================
  Closes Gaps #1 & #2 end-to-end inside `dispatch.dispatch (Privilege.Guest)` across ALL 3
  x86 paging modes and ARBITRARY `kernel_generation`:

  1. `dispatch_guest_pf_resolved_refines`: Guest `#PF` (`VEC_PF`) resolved by
     `try_handle_page_fault` → resumes Ring 3 at the same `RIP`, preserving `GenericInv`
     and `absGenericHw`.
  2. `dispatch_guest_pf_escalates_refines`: Guest `#PF` (`VEC_PF`) unresolved by
     `try_handle_page_fault` → escalates `Exception(14, err, cr2)` to Ring 1, preserving
     `GenericInv` and refining `ArchAbiSpec.Execute 1 ... (.exception 14)`.
  3. `dispatch_guest_np_promote_compat_refines`: Guest `#NP(0x30)` (`VEC_NP`, `err_code = 0x30`)
     in `Pae` mode with `long_mode = true` → transparently runs
     `toggle_mode_if_needed(..., force_compat := true)` (`flush_tlb_for` →
     `ensure_trampoline_mapped` → `toggle_cr3(true)` → `segments.toggle_mode` →
     `clear_trampoline`), switches `mode` from `Pae` to `Compat`, sets `GDT_USER_CS64`
     Present bit = 1, restores `rootFrame[0]`, flushes TLB, preserves `GenericInv` and
     `absGenericHw`, and resumes Ring 3 at the exact same `RIP`!
-/
import ExecuteRefinement
import CoreRefinement

namespace ExecuteExtensions

open Aeneas Aeneas.Std Aeneas.Std.Result
open X86.PageWalk GenericPaging DispatchRefinement KernelGenRefinement ExecuteRefinement

private lemma result_bind_ok {α β : Type} (a : α) (f : α → Result β) :
    (do let x ← ok a; f x) = f a := by rw [Std.bind_ok]

private lemma result_bind_ok2 {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ) :
    (do let (x, y) ← ok (a, b); f x y) = f a b := by rw [Std.bind_ok]; rfl

private lemma result_bind_ok3 {α β γ δ : Type} (a : α) (b : β) (c : γ)
    (f : α → β → γ → Result δ) :
    (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := by
  rw [Std.bind_ok]; rfl

private lemma isize_0_ne_1 : (0#isize = 1#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_0_ne_2 : (0#isize = 2#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_1_ne_2 : (1#isize = 2#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private def isCompat : arch_x86_core.paging.CoreCpuMode → Bool
  | .Compat => true
  | _ => false

private lemma sanitize_ring3_rflags_core_ok (rflags : Std.U64) :
    ∃ out, arch_x86_core.descriptors.sanitize_ring3_rflags_core rflags false = ok out := by
  have hsh : (1#u64 <<< arch_x86_core.arch_abi.eflags.IOPL_SHIFT : Result Std.U64) = ok 4096#u64 := by
    unfold arch_x86_core.arch_abi.eflags.IOPL_SHIFT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_UScalar, UScalar.shiftLeft]; simp; rfl
  have hvif : arch_x86_core.arch_abi.eflags.VIF_FLAG = ok 0x80000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VIF_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hvip : arch_x86_core.arch_abi.eflags.VIP_FLAG = ok 0x100000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VIP_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hif : arch_x86_core.arch_abi.eflags.IF_FLAG = ok 0x200#u32 := by
    unfold arch_x86_core.arch_abi.eflags.IF_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hiopl : arch_x86_core.arch_abi.eflags.IOPL_MASK = ok 0x3000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.IOPL_MASK arch_x86_core.arch_abi.eflags.IOPL_SHIFT
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_UScalar, UScalar.shiftLeft]; simp; rfl
  have hshad : ∃ s, arch_x86_core.descriptors.SHADOW_FLAGS_U64 = ok s := by
    unfold arch_x86_core.descriptors.SHADOW_FLAGS_U64
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft, Std.bind_ok, lift]
    simp
  rcases hshad with ⟨s, hs⟩
  unfold arch_x86_core.descriptors.sanitize_ring3_rflags_core
  simp only [Bool.false_eq_true, ↓reduceIte, hvif, hvip, hif, hiopl, hs, hsh, Std.bind_ok, lift]
  exact ⟨_, rfl⟩

private lemma idt_mul_ok : (arch_x86_core.trap.IDT_ENTRIES * 16#usize : Result Std.Usize) = ok 1024#usize := by
  unfold arch_x86_core.trap.IDT_ENTRIES
  simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
  split_ifs with hb
  · rfl
  · exfalso; apply hb; rw [decide_eq_true_eq]
    change (64#usize).val * (16#usize).val < 2 ^ UScalarTy.Usize.numBits
    exact (1024#usize).bv.isLt

private lemma idt_sub_ok : (1024#usize - 1#usize : Result Std.Usize) = ok 1023#usize := by
  simp only [HSub.hSub, Sub.sub, UScalar.sub, UScalar.tryMk, UScalar.tryMkOpt, Result.ofOption]
  split_ifs with hb
  · exfalso
    have hlt : (1024#usize).val < (1#usize).val := hb
    have h1 : (1#usize).val = 1 := rfl
    have h2 : (1024#usize).val = 1024 := rfl
    omega
  · congr 1; apply UScalar.eq_of_val_eq
    change (BitVec.ofNat UScalarTy.Usize.numBits ((1024#usize).val - (1#usize).val)).toNat = (1023#usize).val
    rw [BitVec.toNat_ofNat]
    have hlt : (1023#usize).val < 2 ^ UScalarTy.Usize.numBits := (1023#usize).bv.isLt
    have h1 : (1#usize).val = 1 := rfl
    have h2 : (1024#usize).val = 1024 := rfl
    have h3 : (1023#usize).val = 1023 := rfl
    rw [h3] at hlt
    rw [h1, h2, h3]
    exact Nat.mod_eq_of_lt hlt

private lemma entry64_page_ofRaw (raw : BitVec 64) :
    (EntryModel.inst (E := arch_x86_core.paging.Entry64)).page (EntryModel.ofRaw raw) =
      ok ⟨frame64 raw⟩ := by
  simp only [EntryModel.inst, arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry,
             arch_x86_core.paging.Entry.page.default,
             arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
             arch_x86_core.paging.Entry.addr_mask.default,
             arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
             arch_x86_core.paging.ADDR_MASK_64,
             EntryModel.ofRaw, Std.bind_ok, lift, ↓reduceIte, HShiftRight.hShiftRight,
             UScalar.shiftRight_IScalar, UScalar.shiftRight]; simp
  rfl

private lemma u64_mul_page_size (n : Nat) (hlt : n * 4096 < 2 ^ 64) :
    (⟨BitVec.ofNat 64 n⟩ : Std.U64) * UScalar.cast .U64 arch_x86_core.arch_abi.PAGE_SIZE =
      ok ⟨BitVec.ofNat 64 (n * 4096)⟩ := by
  have hc : (UScalar.cast .U64 arch_x86_core.arch_abi.PAGE_SIZE : Std.U64).val = 4096 := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE; scalar_tac
  have h1 : (⟨BitVec.ofNat 64 n⟩ : Std.U64).val = n := by
    change n % 2 ^ 64 = n; exact Nat.mod_eq_of_lt (by omega)
  simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
  split_ifs with hb
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq
    change (⟨BitVec.ofNat 64 n⟩ : Std.U64).val *
      (UScalar.cast .U64 arch_x86_core.arch_abi.PAGE_SIZE : Std.U64).val =
      (⟨BitVec.ofNat 64 (n * 4096)⟩ : Std.U64).val
    rw [h1, hc]; change n * 4096 = (n * 4096) % 2 ^ 64; exact (Nat.mod_eq_of_lt hlt).symm
  · exfalso; apply hb; rw [decide_eq_true_eq, h1, hc]; exact hlt

private lemma is_hw_irq_pf : arch_x86_core.trap.is_hw_irq arch_x86_core.trap.VEC_PF = ok false := by
  unfold arch_x86_core.trap.is_hw_irq arch_x86_core.trap.VEC_PF
         arch_x86_core.trap.HW_IRQ_FIRST arch_x86_core.trap.HW_IRQ_LAST
  simp

private lemma fault_address_ok {E : Type} [EntryModel E] (hw : GenericHw E) (wide : Bool) :
    ∃ addr, arch_x86_core.cpu.fault_address (GenericHw.x86Inst E) hw wide = ok addr := by
  unfold arch_x86_core.cpu.fault_address
  cases wide
  · exact ⟨core.convert.num.FromU64U32.from (UScalar.cast .U32 hw.cr2), by simp [GenericHw.x86Inst, Std.bind_ok, lift]⟩
  · exact ⟨hw.cr2, by simp [GenericHw.x86Inst]⟩

private lemma guest_exit_core_ring3_ok (cs rflags : Std.U64)
    (hcs3 : (cs.bv &&& 3#64) = 3#64) (hno_vm : (rflags.bv &&& 0x20000#64) = 0#64) :
    ∃ fl, arch_x86_core.descriptors.guest_exit_core cs rflags false = ok fl := by
  have hvm_sh : arch_x86_core.arch_abi.eflags.VM_FLAG = ok 0x20000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VM_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hvm_zero : (rflags &&& UScalar.cast .U64 0x20000#u32) = 0#u64 := by
    apply UScalar.eq_of_val_eq; change (rflags.bv &&& 0x20000#64).toNat = 0; rw [hno_vm]; rfl
  have hcs3' : (cs &&& 3#u64) = 3#u64 := by
    apply UScalar.eq_of_val_eq; change (cs.bv &&& 3#64).toNat = 3; rw [hcs3]; rfl
  rcases sanitize_ring3_rflags_core_ok rflags with ⟨sf, hsf⟩
  refine ⟨some sf, ?_⟩
  unfold arch_x86_core.descriptors.guest_exit_core
  rw [hvm_sh, Std.bind_ok]; simp only [lift, Std.bind_ok, hvm_zero, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hcs3', hsf]

-- ============================================================================
-- 1. Gap #1a: Guest `#PF` Resolved End-to-End inside `dispatch.dispatch`
-- ============================================================================

/-- **Guest `#PF` Resolved End-to-End inside `dispatch.dispatch` (ALL 3 Paging Modes,
    ARBITRARY `kernel_generation`)**:
    When a Ring-3 guest page fault (`VEC_PF`) is resolved by `try_handle_page_fault`
    (returning `(true, ctx1)` preserving `GenericInv`, `absGenericHw`, `mode`, `can_fault`),
    `dispatch.dispatch` resumes Ring 3 (`Privilege.Guest`) at the same `RIP`, preserving
    `GenericInv` and `absGenericHw`! -/
theorem dispatch_guest_pf_resolved_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool)
    (req : arch_x86_core.call.Request E)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
    (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
    (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
    (hguest_cs : (regs.frame.cs.bv &&& 3#64) = 3#64)
    (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hmode_regs :
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32) ∨
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
    (hvalid : ∀ c : arch_x86_core.core_state.Core (GenericHw E),
      arch_x86_core.segments.validate_guest_exit (GenericHw.hardwareInst E) c regs =
        ok (core.result.Result.Ok (), c, regs))
    (hresolve : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (addr : Std.U64) (leg : Bool),
      GenericInv c.hw → absGenericHw c.hw = absGenericHw ctx.hw →
      c.state.paging.mode = ctx.state.paging.mode →
      c.state.supply = ctx.state.supply →
      c.hw.cr2 = ctx.hw.cr2 →
      arch_x86_core.cpu.fault_address (GenericHw.x86Inst E) c.hw (isCompat c.state.paging.mode) = ok addr →
      c.hw.refs = ctx.hw.refs →
      (∀ idx, idx < 786432 → userPde c.hw idx = userPde ctx.hw idx) →
      (∀ idx, idx < 786432 → EntryModel.isPresent (userPde ctx.hw idx) = true →
        c.hw.ram (leafPtFrame c.hw idx) (leafPtIdx E idx) = ctx.hw.ram (leafPtFrame ctx.hw idx) (leafPtIdx E idx)) →
      (EntryModel.isPae (E := E) = true → ∀ k < 3,
        present64 (c.hw.ram c.hw.rootFrame k) = present64 (ctx.hw.ram ctx.hw.rootFrame k) ∧
        (c.hw.ram c.hw.rootFrame k &&& 0x2#64) = (ctx.hw.ram ctx.hw.rootFrame k &&& 0x2#64) ∧
        frame64 (c.hw.ram c.hw.rootFrame k) = frame64 (ctx.hw.ram ctx.hw.rootFrame k)) →
      (∀ a, c.hw.tlb a = none ∨ c.hw.tlb a = ctx.hw.tlb a) →
      (c.hw.rootFrame = ctx.hw.rootFrame ∧
       c.hw.ram c.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) =
         ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) ∧
       c.hw.zeroFrame = ctx.hw.zeroFrame ∧
       c.hw.isShared = ctx.hw.isShared ∧
       c.hw.kernelFrames = ctx.hw.kernelFrames ∧
       (EntryModel.isPae (E := E) = true → c.hw.ram c.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5) ∧
       (∀ f, f ≠ ctx.hw.rootFrame → c.hw.ram f = ctx.hw.ram f)) →
      ∃ c1,
        arch_x86_core.dispatch.try_handle_page_fault (GenericHw.hardwareInst E) EntryModel.inst c
          addr regs.err_code leg = ok (true, c1) ∧
        GenericInv c1.hw ∧
        absGenericHw c1.hw = absGenericHw c.hw ∧
        c1.state.paging.mode = c.state.paging.mode ∧
        arch_x86_core.arch_ring0.SupplyCore.can_fault c1.state.supply.core = ok true) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide req =
        ok (wide, ctx', regs', req) ∧
      regs'.frame.rip = regs.frame.rip ∧
      GenericInv ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw := by
  rcases refresh_kernel_mappings_for_refines_full ctx hinv hkroot
    with ⟨ctx_r, hrefresh, hinv_r, habs_r, hmode_r, _, _, hsup_r, _, hrf_r, hcr2_r, _, _, _, _, _, hpml4_r,
          hrefs_r, hupde_r, hpte_r, hpdpt_r, htlb_r, ⟨htemp_r, hzf_r, his_r, hkf_r, hram_ne_r⟩⟩
  have hvm_sh : arch_x86_core.arch_abi.eflags.VM_FLAG = ok 0x20000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VM_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hvm_zero : (regs.frame.rflags &&& core.convert.num.FromU64U32.from 0x20000#u32) = 0#u64 := by
    apply UScalar.eq_of_val_eq; change (regs.frame.rflags.bv &&& 0x20000#64).toNat = 0; rw [hno_vm]; rfl
  have hnot_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 regs = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rcases hmode_regs with hm | ⟨hm, _⟩ <;>
      (rw [hm, result_bind_ok];
       unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
              arch_x86_core.arch_abi.UserMode.read_discriminant; simp)
  have hmode_eq_compat : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
      ctx_r.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat =
      ok (isCompat ctx_r.state.paging.mode) := by
    unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant isCompat
    cases ctx_r.state.paging.mode <;> simp [isize_0_ne_2, isize_1_ne_2]
  rcases fault_address_ok ctx_r.hw (isCompat ctx_r.state.paging.mode) with ⟨addr, haddr⟩
  let leg : Bool := (regs.frame.cs &&& 4#u64) != 0#u64
  rcases hresolve ctx_r addr leg hinv_r habs_r hmode_r hsup_r hcr2_r haddr hrefs_r hupde_r hpte_r hpdpt_r htlb_r
    ⟨hrf_r, htemp_r, hzf_r, his_r, hkf_r, hpml4_r, hram_ne_r⟩
    with ⟨ctx1, htry, hinv1, habs1, hmode1, hcan1⟩
  have hwide1 : wide = (match ctx1.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) := by
    rw [hmode1, hmode_r]; exact hwide
  have htoggle1 : arch_x86_core.dispatch.toggle_mode_if_needed (GenericHw.hardwareInst E) EntryModel.inst
      ctx1 regs wide false = ok (wide, ctx1) := by
    unfold arch_x86_core.dispatch.toggle_mode_if_needed
           arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    rcases hmode_regs with hm32 | ⟨hm64, hw_true⟩
    · cases hm : ctx1.state.paging.mode <;>
        simp only [hm, hwide1, Std.bind_ok, isize_0_ne_2, isize_1_ne_2] <;>
        (rw [hm32, result_bind_ok];
         unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
                arch_x86_core.arch_abi.UserMode.read_discriminant;
         simp only [isize_1_ne_2, Std.bind_ok];
         rw [hnot_vm86, result_bind_ok];
         simp [massert])
    · subst hw_true
      cases hm : ctx1.state.paging.mode
      · rw [hm] at hwide1; cases hwide1
      · rw [hm] at hwide1; cases hwide1
      · simp only [hm, Std.bind_ok, ↓reduceIte]
        rw [hm64, result_bind_ok]
        unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
               arch_x86_core.arch_abi.UserMode.read_discriminant
        simp only [Std.bind_ok]
        rw [hnot_vm86, result_bind_ok]
        simp [massert]
  have hpriv_g : arch_x86_core.trap.privilege_from_raw false regs.frame.cs =
      ok arch_x86_core.trap.Privilege.Guest := by
    unfold arch_x86_core.trap.privilege_from_raw
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    have hcs3 : (regs.frame.cs &&& 3#u64) = 3#u64 := by
      apply UScalar.eq_of_val_eq; change (regs.frame.cs.bv &&& 3#64).toNat = 3; rw [hguest_cs]; rfl
    rw [hcs3]; simp
  rcases guest_exit_core_ring3_ok regs.frame.cs regs.frame.rflags hguest_cs hno_vm with ⟨fl, hfl⟩
  let rflags_out := match fl with | none => regs.frame.rflags | some flags => flags
  refine ⟨ctx1, { regs with frame := { regs.frame with rflags := rflags_out } }, ?_, rfl, hinv1, habs1.trans habs_r⟩
  have hpeq_g : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Guest = ok true := by
    unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
           arch_x86_core.trap.Privilege.read_discriminant; simp
  have hpeq_gk : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Kernel = ok false := by
    unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
           arch_x86_core.trap.Privilege.read_discriminant; simp
  have htime : ∀ (h : GenericHw E) (st : arch_x86_core.arch_abi.ExecutionProfileStage),
      (GenericHw.hardwareInst E).time h st = ok h := fun _ _ => rfl
  have hpf_ne_np : regs.int_num ≠ arch_x86_core.trap.VEC_NP := by
    rw [hpf]; unfold arch_x86_core.trap.VEC_PF arch_x86_core.trap.VEC_NP; decide
  have hnot_irq : arch_x86_core.trap.is_hw_irq regs.int_num = ok false := by rw [hpf]; exact is_hw_irq_pf
  have hgt : arch_x86_core.dispatch.guest_trap (GenericHw.hardwareInst E) EntryModel.inst
      ctx_r regs req = ok (none, ctx1, regs, req) := by
    unfold arch_x86_core.dispatch.guest_trap
    rw [hnot_irq, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte, hpf]
    rw [hsup_r, hcan, result_bind_ok]; simp only [massert, ↓reduceIte, Std.bind_ok]
    rw [hmode_eq_compat, result_bind_ok]
    have hfa' : arch_x86_core.cpu.fault_address (GenericHw.hardwareInst E).X86Inst ctx_r.hw
        (isCompat ctx_r.state.paging.mode) = ok addr := haddr
    rw [hfa', result_bind_ok, hnot_vm86, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte, lift]
    rw [result_bind_ok, result_bind_ok2]
    have htr' : arch_x86_core.dispatch.try_handle_page_fault (GenericHw.hardwareInst E) EntryModel.inst
        ctx_r addr regs.err_code ((regs.frame.cs &&& 4#u64) != 0#u64) = ok (true, ctx1) := htry
    rw [htr', result_bind_ok2]; simp only [↓reduceIte, ← hpf]
  have hfin : arch_x86_core.dispatch.finish_dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx1 regs
      arch_x86_core.trap.Privilege.Guest wide false false =
      ok (wide, ctx1, { regs with frame := { regs.frame with rflags := rflags_out } }) := by
    unfold arch_x86_core.dispatch.finish_dispatch
    rw [hvm_sh]; simp only [bind_ok, lift, hvm_zero, bne_self_eq_false]
    rw [hpriv_g, result_bind_ok, hpeq_g, result_bind_ok]; simp only [↓reduceIte]
    rw [hcan1, result_bind_ok]; simp only [↓reduceIte]
    rw [hvalid ctx1, result_bind_ok3]
    simp only [result_bind_ok2]
    rw [htoggle1, result_bind_ok2]
    simp only [hvm_zero, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2, hfl, result_bind_ok]
    cases fl <;> simp only [rflags_out, bind_ok, hpeq_g, ↓reduceIte, htime] <;> rfl
  unfold arch_x86_core.dispatch.dispatch
  rw [hpeq_g, result_bind_ok]; simp only [↓reduceIte, htime, Std.bind_ok]
  rw [hrefresh, result_bind_ok, hpeq_gk, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
  rw [result_bind_ok2]; simp only [hpf_ne_np, ↓reduceIte]
  rw [result_bind_ok2]; simp only [Bool.false_eq_true, ↓reduceIte]
  have hbind4 : ∀ {α β γ δ ε : Type} (a : α) (b : β) (c : γ) (d : δ)
      (f : α → β → γ → δ → Result ε),
      (do let (x, y, z, w) ← ok (a, b, c, d); f x y z w) = f a b c d := fun _ _ _ _ _ => by simp [Std.bind_ok]
  have hbind3 : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ)
      (f : α → β → γ → Result δ),
      (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := fun _ _ _ _ => by simp [Std.bind_ok]
  rw [hgt, hbind4]; dsimp only
  rw [result_bind_ok2, hbind3]
  rw [hfin, Std.bind_ok]; rfl

-- ============================================================================
-- 2. Gap #1b: Guest `#PF` Unresolved → Escalates `Exception(14)` End-to-End
-- ============================================================================

/-- **Guest `#PF` Unresolved → Escalates `Exception(14)` End-to-End inside `dispatch.dispatch`
    (ALL 3 Paging Modes, ARBITRARY `kernel_generation`)**:
    When a Ring-3 guest page fault (`VEC_PF`) is NOT resolved by `try_handle_page_fault`
    (e.g., reserved-bit fault, kernel-half fault, or unmapped/intercepted page) and `req = Request.Registers`,
    `dispatch.dispatch` escalates `Exception(14)` to Ring 1, preserving `GenericInv`
    and refining `ArchAbiSpec.Execute 1 (absGenericHw ctx.hw) (absGenericHw ctx'.hw) (.exception 14)`! -/
theorem dispatch_guest_pf_escalates_refines {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
    (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
    (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
    (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
    (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
    (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
    (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hr1_mode : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
                (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
    (hmode_regs :
      arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
      arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64)
    (hunresolved : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (addr : Std.U64) (leg : Bool),
      GenericInv c.hw → absGenericHw c.hw = absGenericHw ctx.hw →
      c.state.paging.mode = ctx.state.paging.mode →
      c.state.ring1_regs = ctx.state.ring1_regs →
      c.hw.cr2 = ctx.hw.cr2 →
      arch_x86_core.cpu.fault_address (GenericHw.x86Inst E) c.hw (isCompat c.state.paging.mode) = ok addr →
      ∃ c1,
        arch_x86_core.dispatch.try_handle_page_fault (GenericHw.hardwareInst E) EntryModel.inst c
          addr regs.err_code leg = ok (false, c1) ∧
        GenericInv c1.hw ∧
        absGenericHw c1.hw = absGenericHw c.hw ∧
        c1.state.paging.mode = c.state.paging.mode ∧
        c1.state.ring1_regs = c.state.ring1_regs) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (wide, ctx', regs', arch_x86_core.call.Request.Registers) ∧
      GenericInv ctx'.hw ∧
      ArchAbiSpec.Execute 1 (absGenericHw ctx.hw) (absGenericHw ctx'.hw) (.exception 14) := by
  rcases refresh_kernel_mappings_for_refines ctx hinv hkroot
    with ⟨ctx_r, hrefresh, hinv_r, habs_r, hmode_r', _, hr1_r, hsup_r, _, _, hcr2_r, _, _, _, _, _, _⟩
  have hnot_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 regs = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rcases hmode_regs with hm | hm <;>
      (rw [hm, result_bind_ok];
       unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
              arch_x86_core.arch_abi.UserMode.read_discriminant; simp)
  have hmode_eq_compat : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
      ctx_r.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat =
      ok (isCompat ctx_r.state.paging.mode) := by
    unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant isCompat
    cases ctx_r.state.paging.mode <;> simp [isize_0_ne_2, isize_1_ne_2]
  rcases fault_address_ok ctx_r.hw (isCompat ctx_r.state.paging.mode) with ⟨addr, haddr⟩
  let leg : Bool := (regs.frame.cs &&& 4#u64) != 0#u64
  rcases hunresolved ctx_r addr leg hinv_r habs_r hmode_r' hr1_r hcr2_r haddr
    with ⟨ctx1, htry, hinv1, habs1, hmode1, hr1_1⟩
  let ev : arch_x86_core.arch_abi.KernelEvent := arch_x86_core.arch_abi.KernelEvent.Exception 14#u8
  let regs_t : arch_x86_core.arch_abi.Regs :=
    { regs with int_num := core.convert.num.FromU64U8.from 14#u8,
                err_code := core.convert.num.FromU64U32.from (UScalar.cast .U32 regs.err_code),
                cr2 := addr }
  have hrcx1 : (UScalar.cast .Usize (UScalar.cast .U32 ctx1.state.ring1_regs.rcx)).val ≥ 3232759808 := by
    rw [hr1_1, hr1_r]; exact hrcx
  have hrdx1 : (UScalar.cast .Usize (UScalar.cast .U32 ctx1.state.ring1_regs.rdx)).val ≥ 3232759808 := by
    rw [hr1_1, hr1_r]; exact hrdx
  rcases return_to_kernel_generic ctx1 regs_t ev hrcx1 hrdx1 with ⟨fx1, r_out, hret, hrout_frame⟩
  let hw' : GenericHw E := { ctx1.hw with savedFx := some fx1, savedRegs := some regs_t }
  let ctx' : arch_x86_core.core_state.Core (GenericHw E) := { ctx1 with hw := hw' }
  have hvm_sh : arch_x86_core.arch_abi.eflags.VM_FLAG = ok 0x20000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VM_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hvm_zero : (r_out.frame.rflags &&& core.convert.num.FromU64U32.from 0x20000#u32) = 0#u64 := by
    rw [hrout_frame]; apply UScalar.eq_of_val_eq
    change (ctx1.state.ring1_regs.frame.rflags.bv &&& 0x20000#64).toNat = 0
    rw [hr1_1, hr1_r, hr1_vm]; rfl
  have hpriv : arch_x86_core.trap.privilege_from_raw false r_out.frame.cs =
      ok arch_x86_core.trap.Privilege.Kernel := by
    unfold arch_x86_core.trap.privilege_from_raw
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    have hcs1 : (r_out.frame.cs &&& 3#u64) = 1#u64 := by
      rw [hrout_frame]; apply UScalar.eq_of_val_eq
      change (ctx1.state.ring1_regs.frame.cs.bv &&& 3#64).toNat = 1
      rw [hr1_1, hr1_r, hr1_cs]; rfl
    rw [hcs1]; rfl
  have hr_out_mode : arch_x86_core.arch_abi.Regs.mode r_out = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
      (arch_x86_core.arch_abi.Regs.mode r_out = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true) := by
    have h1 : r_out.frame = ctx1.state.ring1_regs.frame := hrout_frame
    unfold arch_x86_core.arch_abi.Regs.mode at hr1_mode ⊢
    rw [h1, hr1_1, hr1_r]; exact hr1_mode
  have hr_out_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 r_out = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rcases hr_out_mode with hm32 | ⟨hm64, _⟩
    · rw [hm32, result_bind_ok]
      unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
             arch_x86_core.arch_abi.UserMode.read_discriminant; simp
    · rw [hm64, result_bind_ok]
      unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
             arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  have hwide1 : wide = (match ctx1.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) := by
    rw [hmode1, hmode_r']; exact hwide
  have htoggle : arch_x86_core.dispatch.toggle_mode_if_needed (GenericHw.hardwareInst E) EntryModel.inst
      ctx' r_out wide false = ok (wide, ctx') := by
    unfold arch_x86_core.dispatch.toggle_mode_if_needed
           arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    rcases hr_out_mode with hm32 | ⟨hm64, hwt⟩
    · cases hm : ctx1.state.paging.mode <;>
        simp only [ctx', hm, hwide1, Std.bind_ok, isize_0_ne_2, isize_1_ne_2] <;>
        (rw [hm32, result_bind_ok];
         unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
                arch_x86_core.arch_abi.UserMode.read_discriminant;
         simp only [isize_1_ne_2, Std.bind_ok];
         rw [hr_out_vm86, result_bind_ok];
         simp [massert])
    · cases hm : ctx1.state.paging.mode
      · rw [hm] at hwide1; simp [hwt] at hwide1
      · rw [hm] at hwide1; simp [hwt] at hwide1
      · simp only [ctx', hm, hwide1, Std.bind_ok]
        rw [hm64, result_bind_ok]
        unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
               arch_x86_core.arch_abi.UserMode.read_discriminant
        simp only [Std.bind_ok]
        rw [hr_out_vm86, result_bind_ok]
        simp [massert]
  have hgec : arch_x86_core.descriptors.guest_exit_core r_out.frame.cs r_out.frame.rflags false = ok none := by
    unfold arch_x86_core.descriptors.guest_exit_core
    have hcs1 : (r_out.frame.cs &&& 3#u64) = 1#u64 := by
      rw [hrout_frame]; apply UScalar.eq_of_val_eq
      change (ctx1.state.ring1_regs.frame.cs.bv &&& 3#64).toNat = 1
      rw [hr1_1, hr1_r, hr1_cs]; rfl
    rw [hvm_sh, result_bind_ok]; simp only [lift, Std.bind_ok, hcs1]
    have hne : (1#u64 = 3#u64) = False := by decide
    have hvm_nat : (r_out.frame.rflags.val &&& 131072) = 0 := by
      simpa using congrArg UScalar.val hvm_zero
    simp [hne, hvm_zero, hvm_nat]
  have hinv' : GenericInv ctx'.hw := by cases hinv1; constructor <;> assumption
  refine ⟨ctx', r_out, ?_, hinv', ?_⟩
  · unfold arch_x86_core.dispatch.dispatch
    have hpeq_g : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
        arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Guest = ok true := by
      unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
             arch_x86_core.trap.Privilege.read_discriminant; simp
    have hpeq_gk : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
        arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Kernel = ok false := by
      unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
             arch_x86_core.trap.Privilege.read_discriminant; simp
    have hpeq_kg : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
        arch_x86_core.trap.Privilege.Kernel arch_x86_core.trap.Privilege.Guest = ok false := by
      unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
             arch_x86_core.trap.Privilege.read_discriminant; simp
    have htime : ∀ (h : GenericHw E) (st : arch_x86_core.arch_abi.ExecutionProfileStage),
        (GenericHw.hardwareInst E).time h st = ok h := fun _ _ => rfl
    have hpf_ne_np : regs.int_num ≠ arch_x86_core.trap.VEC_NP := by
      rw [hpf]; unfold arch_x86_core.trap.VEC_PF arch_x86_core.trap.VEC_NP; decide
    have hnot_irq : arch_x86_core.trap.is_hw_irq regs.int_num = ok false := by rw [hpf]; exact is_hw_irq_pf
    have hgt : arch_x86_core.dispatch.guest_trap (GenericHw.hardwareInst E) EntryModel.inst
        ctx_r regs arch_x86_core.call.Request.Registers =
        ok (some ev, ctx1, regs_t, arch_x86_core.call.Request.Registers) := by
      unfold arch_x86_core.dispatch.guest_trap
      rw [hnot_irq, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte, hpf]
      rw [hsup_r, hcan, result_bind_ok]; simp only [massert, ↓reduceIte, Std.bind_ok]
      rw [hmode_eq_compat, result_bind_ok]
      have hfa' : arch_x86_core.cpu.fault_address (GenericHw.hardwareInst E).X86Inst ctx_r.hw
          (isCompat ctx_r.state.paging.mode) = ok addr := haddr
      rw [hfa', result_bind_ok, hnot_vm86, result_bind_ok]
      simp only [Bool.false_eq_true, ↓reduceIte, lift]
      rw [result_bind_ok, result_bind_ok2]
      have htr' : arch_x86_core.dispatch.try_handle_page_fault (GenericHw.hardwareInst E) EntryModel.inst
          ctx_r addr regs.err_code ((regs.frame.cs &&& 4#u64) != 0#u64) = ok (false, ctx1) := htry
      rw [htr', result_bind_ok2]
      simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
      unfold arch_x86_core.dispatch.reflect_or_escalate
      simp only [lift, Std.bind_ok]; rfl
    have hbind4 : ∀ {α β γ δ ε : Type} (a : α) (b : β) (c : γ) (d : δ)
        (f : α → β → γ → δ → Result ε),
        (do let (x, y, z, w) ← ok (a, b, c, d); f x y z w) = f a b c d := fun _ _ _ _ _ => by simp [Std.bind_ok]
    have hbind3 : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ)
        (f : α → β → γ → Result δ),
        (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := fun _ _ _ _ => by simp [Std.bind_ok]
    rw [hpeq_g, result_bind_ok]; simp only [↓reduceIte, htime, Std.bind_ok]
    rw [hrefresh, result_bind_ok, hpeq_gk, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2]; simp only [hpf_ne_np, ↓reduceIte]
    rw [result_bind_ok2]; simp only [Bool.false_eq_true, ↓reduceIte]
    rw [hgt, hbind4]; dsimp only
    rw [hret, result_bind_ok2, hbind3]; dsimp only
    unfold arch_x86_core.dispatch.finish_dispatch
    rw [hvm_sh]; simp only [bind_ok, lift, hvm_zero, bne_self_eq_false]
    rw [hpriv, result_bind_ok, hpeq_kg, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2]
    have htoggle' : arch_x86_core.dispatch.toggle_mode_if_needed (GenericHw.hardwareInst E) EntryModel.inst
        { hw := { ctx1.hw with savedFx := some fx1, savedRegs := some regs_t }, state := ctx1.state } r_out wide false =
        ok (wide, ctx') := htoggle
    rw [htoggle', result_bind_ok2]
    simp only [hvm_zero, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2, hgec, result_bind_ok]
    simp only [bind_ok, hpeq_g, ↓reduceIte, htime, ctx', hw']; rfl
  · have habs' : absGenericHw ctx'.hw = absGenericHw ctx.hw := habs1.trans habs_r
    rw [habs']
    exact ArchAbiSpec.Execute.exitEarly 0 (absGenericHw ctx.hw) (.exception 14)

-- ============================================================================
-- 3. Gap #2: Guest `#NP(0x30)` PAE → Compat Promotion End-to-End
-- ============================================================================

/-- **Guest `#NP(0x30)` PAE → Compat Promotion End-to-End inside `dispatch.dispatch`
    (ARBITRARY `kernel_generation`)**:
    When a non-VM86 guest in `Pae` mode executes `jmp far 0x33:target64` (hitting `#NP(0x30)`
    because `GDT_USER_CS64` has Present = 0 in protected mode) on a 64-bit-capable CPU
    (`long_mode = true`), `dispatch.dispatch`:
    1. Sets `force_compat = true` and skips `guest_trap`,
    2. Runs `toggle_mode_if_needed(..., force_compat := true)`:
       `flush_tlb_for` → `ensure_trampoline_mapped` → `toggle_cr3(true)` →
       `segments.toggle_mode` (`toggle_prot_compat` + `load_long_mode_descriptors`, setting
       `GDT_USER_CS64` Present bit = 1 and `mode := Compat`) → `clear_trampoline`
       (restoring `rootFrame[0]` to its exact original entry and flushing TLB!),
    3. Returns `(true, ctx', regs', req)` with `ctx'.state.paging.mode = Compat`,
       `GenericInv ctx'.hw`, `absGenericHw ctx'.hw = absGenericHw ctx.hw`, and
       `regs'.frame.rip = regs.frame.rip` (so Ring 3 transparently retries `jmp far 0x33:target64`)! -/
theorem dispatch_guest_np_promote_compat_refines
    (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (regs : arch_x86_core.arch_abi.Regs)
    (req : arch_x86_core.call.Request arch_x86_core.paging.Entry64)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hpae : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae)
    (hlong : arch_x86_core.cpu.CpuCapabilities.long_mode ctx.hw.machine.caps = ok true)
    (hefer0 : ctx.hw.eferLma = false)
    (hnp : regs.int_num = arch_x86_core.trap.VEC_NP)
    (herr30 : regs.err_code = 0x30#u64)
    (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
    (hguest_cs : (regs.frame.cs.bv &&& 3#64) = 3#64)
    (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hmode_regs : arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
    (hvalid : ∀ c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64),
      arch_x86_core.segments.validate_guest_exit (GenericHw.hardwareInst arch_x86_core.paging.Entry64) c regs =
        ok (core.result.Result.Ok (), c, regs))
    (htramp_phys :
      ((UScalar.cast .U64 ctx.hw.machine.trampoline_page : Std.U64).bv <<< 12) <
        (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hpml4_lt : (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat < 2 ^ 20)
    (hpml4_0 :
      let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
      present64 (ctx.hw.ram pml4 0) = true ∧
      (ctx.hw.ram pml4 0 &&& 0x2#64) ≠ 0#64 ∧
      (ctx.hw.ram pml4 0 &&& 0x4#64) ≠ 0#64 ∧
      (ctx.hw.ram pml4 0 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      frame64 (ctx.hw.ram pml4 0) = ctx.hw.rootFrame ∧
      pml4 ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6))
    (hidt64 : ∃ bidt, hardware.address_of ctx.hw.machine.idt64 = ok bidt) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        EntryModel.inst ctx regs arch_x86_core.trap.Privilege.Guest false req =
        ok (true, ctx', regs', req) ∧
      ctx'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat ∧
      regs'.frame.rip = regs.frame.rip ∧
      GenericInv ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw := by
  -- Step 1: `refresh_kernel_mappings_for`
  rcases refresh_kernel_mappings_for_refines_full ctx hinv hkroot
    with ⟨ctx_r, hrefresh, hinv_r, habs_r, hmode_r, _, _, hsup_r, _, hrf_r, _, _, _, _, hefer_r, hmach_r, hpml4_r, _, _, _, _, _, ⟨htemp_r, _, _, _, hram_ne_r⟩⟩
  have hpae_r : ctx_r.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode_r.trans hpae
  -- Step 2: `flush_tlb_for` (first flush inside `toggle_mode_if_needed`)
  rcases flush_tlb_for_preserves_inv ctx_r hinv_r
    with ⟨ctx1, hflush1, hinv1, htlb1, habs1, hmode1, _, _, _, _, hrel1⟩
  have hpae1 : ctx1.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode1.trans hpae_r
  have hmach1 : ctx1.hw.machine = ctx.hw.machine := hrel1.machine.trans hmach_r
  have hefer1 : ctx1.hw.eferLma = false := (hrel1.eferLma.trans hefer_r).trans hefer0
  have hpml4_1 : ctx1.hw.ram ctx1.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5 := by
    rw [hrel1.rootFrame, hrel1.ram_root_ge 5 (by omega)]; exact hpml4_r rfl
  have hpml4_ne_root : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ ctx.hw.rootFrame :=
    (hinv.pae_pml4_disjoint rfl).1
  have hpml4_ram1 : ctx1.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0 =
      ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0 := by
    have h1 := congrFun (hrel1.ram_ne (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (by rw [hrf_r]; exact hpml4_ne_root)) 0
    exact h1.trans (congrFun (hram_ne_r _ hpml4_ne_root) 0)
  -- Helper: walk PAE root slots `787968 + k` (`k < 6`) when `tlb = none`
  have hwalk_root_pae : ∀ (h : GenericHw arch_x86_core.paging.Entry64) (k : Nat) (acc : Access),
      k < 6 → (acc = ring0Read ∨ acc = ring0Write) →
      h.paeEnabled = true → (∀ a, h.tlb a = none) →
      present64 (h.ram h.rootFrame 3) = true → (h.ram h.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
      frame64 (h.ram h.rootFrame 3) = h.rootFrame →
      h.mmuTranslate (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc =
        some (h.rootFrame, BitVec.ofNat 12 (k * 8)) := by
    intro h k acc hk hacc hpae_h htlb_h hp3 hw3 hf3
    unfold GenericHw.mmuTranslate GenericHw.hwWalk; simp only [htlb_h, hpae_h, ↓reduceIte]
    unfold walkNormalRootMem GenericHw.physMem
    have hperm3 : checkPerm64 (h.ram h.rootFrame 3) acc = true := by
      unfold checkPerm64; unfold present64 at hp3
      rcases hacc with rfl | rfl
      · simp [ring0Read, hp3]
      · have hwb : ((h.ram h.rootFrame 3 &&& 0x2#64) != 0#64) = true := by simpa using hw3
        simp [ring0Write, hp3, hwb]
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
    dsimp only; rw [hidx0, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
    rw [hidx1, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
    rw [hidx2, hperm3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hoff]
  have hu_add : ∀ a b c : Std.Usize, a.val + b.val = c.val → (a + b : Result Std.Usize) = ok c := by
    intro a b c h; simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with hb; · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
    · exfalso; apply hb; rw [decide_eq_true_eq]; change a.val + b.val < 2 ^ UScalarTy.Usize.numBits; rw [h]; exact c.bv.isLt
  have hu_sub : ∀ a b c : Std.Usize, b.val ≤ a.val → a.val - b.val = c.val → (a - b : Result Std.Usize) = ok c := by
    intro a b c hle h; simp only [HSub.hSub, Sub.sub, UScalar.sub, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with hb; · exfalso; omega
    · congr 1; apply UScalar.eq_of_val_eq; simp [BitVec.toNat_sub_of_le (show b.bv ≤ a.bv from hle), h]
  have hu_mul : ∀ a b c : Std.Usize, a.val * b.val = c.val → (a * b : Result Std.Usize) = ok c := by
    intro a b c h; simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with hb; · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h
    · exfalso; apply hb; rw [decide_eq_true_eq]; change a.val * b.val < 2 ^ UScalarTy.Usize.numBits; rw [h]; exact c.bv.isLt
  have hrb_eq : ∀ (p : arch_x86_core.paging.CpuPaging),
      (p.mode = arch_x86_core.paging.CoreCpuMode.Pae ∨ p.mode = arch_x86_core.paging.CoreCpuMode.Compat) →
      arch_x86_core.paging.CpuPaging.root_base p = ok 787968#usize := by
    intro p hm
    unfold arch_x86_core.paging.CpuPaging.root_base
    rcases hm with hm | hm <;> rw [hm]
    · simp only [Std.bind_ok]; exact HardwareModel.root_base_pae
    · simp only [Std.bind_ok]; unfold arch_x86_core.paging.root_base_for_mode
      have hu_div : ∀ a b c : Std.Usize, b.val ≠ 0 → a.val / b.val = c.val → (a / b : Result Std.Usize) = ok c := by
        intro a b c hnz h; simp only [HDiv.hDiv, UScalar.div]
        have hne : (b.bv != 0) = true := by simp only [bne_iff_ne, ne_eq]; intro h0; exact hnz (by simpa using congrArg BitVec.toNat h0)
        simp only [hne, ↓reduceIte]; congr 1; exact UScalar.eq_of_val_eq h
      have hrec4 : arch_x86_core.paging.recursive_idx_for_mode 4#usize 512#usize = ok 787971#usize := by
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
        rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
        simp
      trans (do let i ← arch_x86_core.paging.recursive_idx_for_mode 4#usize 512#usize
                let i1 ← i - arch_x86_core.paging.PAGE_TABLE_BASE_IDX
                i1 * 512#usize)
      · rfl
      · rw [hrec4, Std.bind_ok]; unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
        rw [hu_sub 787971#usize 786432#usize 1539#usize (by scalar_tac) (by scalar_tac), Std.bind_ok,
            hu_mul 1539#usize 512#usize 787968#usize (by scalar_tac)]
  have hkrs0 : arch_x86_core.paging.kernel_root_slot (EntryModel.inst (E := arch_x86_core.paging.Entry64))
      787968#usize = ok none := by
    unfold arch_x86_core.paging.kernel_root_slot
    rw [EntryModel.is_pae_eq, Std.bind_ok]; simp only [EntryModel.isPae, ↓reduceIte, Std.bind_ok]
    have hepp : (EntryModel.inst (E := arch_x86_core.paging.Entry64)).epp = ok 512#usize := by rw [EntryModel.epp_eq]; rfl
    have ha := hu_add 787968#usize 5#usize 787973#usize (by scalar_tac)
    have hnge : ¬ (787968#usize >= 787973#usize) := by scalar_tac
    trans (do
      let epp ← (EntryModel.inst (E := arch_x86_core.paging.Entry64)).epp
      let root_base ← arch_x86_core.paging.root_base_for_mode 3#usize epp
      let i ← root_base + 5#usize
      if 787968#usize >= i then
        let i1 ← root_base + epp
        if 787968#usize < i1 then let i2 ← 787968#usize - root_base; ok (some i2) else ok none
      else ok none)
    · rfl
    · rw [hepp, Std.bind_ok, HardwareModel.root_base_pae, Std.bind_ok, ha, Std.bind_ok]
      simp [hnge]
  have hsa0 : arch_x86_core.live_paging.slot_address (EntryModel.inst (E := arch_x86_core.paging.Entry64))
      787968#usize = ok 0xC060_3000#usize := by
    rcases EntryModel.slot_address_eq (E := arch_x86_core.paging.Entry64) 787968#usize (by scalar_tac) with ⟨a, ha, hav⟩
    rw [ha]; congr 1; apply UScalar.eq_of_val_eq; rw [hav]; simp [EntryModel.entryBytes, EntryModel.isPae]
  have hsa5 : arch_x86_core.live_paging.slot_address (EntryModel.inst (E := arch_x86_core.paging.Entry64))
      787973#usize = ok 0xC060_3028#usize := by
    rcases EntryModel.slot_address_eq (E := arch_x86_core.paging.Entry64) 787973#usize (by scalar_tac) with ⟨a, ha, hav⟩
    rw [ha]; congr 1; apply UScalar.eq_of_val_eq; rw [hav]; simp [EntryModel.entryBytes, EntryModel.isPae]
  have hbv0 : BitVec.setWidth 32 (0xC060_3000#usize : Std.Usize).bv = BitVec.ofNat 32 (3221225472 + (787968 + 0) * 8) := by
    apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have : (0xC060_3000#usize : Std.Usize).val = 3227529216 := by scalar_tac
    change (0xC060_3000#usize : Std.Usize).val % 2 ^ 32 = _; rw [this]
  have hbv5 : BitVec.setWidth 32 (0xC060_3028#usize : Std.Usize).bv = BitVec.ofNat 32 (3221225472 + (787968 + 5) * 8) := by
    apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have : (0xC060_3028#usize : Std.Usize).val = 3227529256 := by scalar_tac
    change (0xC060_3028#usize : Std.Usize).val % 2 ^ 32 = _; rw [this]
  have hload_pae_root : ∀ (h : GenericHw arch_x86_core.paging.Entry64) (slot va : Std.Usize) (k : Nat),
      k < 6 →
      arch_x86_core.live_paging.slot_address (EntryModel.inst (E := arch_x86_core.paging.Entry64)) slot = ok va →
      BitVec.setWidth 32 va.bv = BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) →
      h.paeEnabled = true → (∀ a, h.tlb a = none) →
      present64 (h.ram h.rootFrame 3) = true → (h.ram h.rootFrame 3 &&& 0x2#64) ≠ 0#64 →
      frame64 (h.ram h.rootFrame 3) = h.rootFrame →
      arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64) h slot =
        ok (EntryModel.ofRaw (h.ram h.rootFrame k)) := by
    intro h slot va k hk hsa hbv hpae_h htlb_h hp3 hw3 hf3
    unfold arch_x86_core.live_paging.load_entry arch_x86_core.live_paging.read_entry_at
    simp only [GenericHw.hardwareInst]
    rw [hsa, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
    simp only [EntryModel.isPae, ↓reduceIte, GenericHw.x86Inst, GenericHw.load, hpae_h, ↓reduceDIte, GenericHw.readU64]
    rw [hbv, hwalk_root_pae h k ring0Read hk (Or.inl rfl) hpae_h htlb_h hp3 hw3 hf3]
    have hoff : (BitVec.ofNat 12 (k * 8)).toNat / 8 = k := by rw [BitVec.toNat_ofNat]; omega
    simp only [hoff, Std.bind_ok, EntryModel.from_raw_eq]
  -- Step 3: `ensure_trampoline_mapped ctx1`
  let savedRaw : BitVec 64 := ctx1.hw.ram ctx1.hw.rootFrame 0
  let tp64 : BitVec 64 := ctx.hw.machine.trampoline_page.bv
  let trampRaw : BitVec 64 := (tp64 <<< 12) ||| 3#64
  have hnew_tramp : (EntryModel.inst (E := arch_x86_core.paging.Entry64)).new
      ctx1.hw.machine.trampoline_page true false = ok (EntryModel.ofRaw trampRaw) := by
    rw [hmach1]
    change arch_x86_core.paging.Entry.new.default
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx.hw.machine.trampoline_page true false = _
    unfold arch_x86_core.paging.Entry.new.default
           arch_x86_core.paging.flags.PRESENT arch_x86_core.paging.flags.READ_WRITE
           arch_x86_core.paging.flags.USER
    have hfl0 : (1#u64 <<< 0#i32 : Result Std.U64) = ok 1#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hfl1 : (1#u64 <<< 1#i32 : Result Std.U64) = ok 2#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hshl : (ctx.hw.machine.trampoline_page <<< 12#i32 : Result Std.U64) = ok ⟨tp64 <<< 12⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    simp only [Bool.false_eq_true, ↓reduceIte, hfl0, hfl1, hshl, Std.bind_ok, lift,
               arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry,
               arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, EntryModel.ofRaw]
    congr 1; apply UScalar.eq_of_val_eq; dsimp only [trampRaw]
    change (((tp64 <<< 12) ||| 1#64) ||| 2#64).toNat = ((tp64 <<< 12) ||| 3#64).toNat
    congr 1; generalize tp64 = x; clear * -; bv_decide
  let hw_tr : GenericHw arch_x86_core.paging.Entry64 :=
    { ctx1.hw with ram := fun f i => if f = ctx1.hw.rootFrame ∧ i = 0 then trampRaw else ctx1.hw.ram f i }
  obtain ⟨hp3_1, hw3_1, hf3_1⟩ := hinv1.pae_root_self rfl
  have hpae_en1 : ctx1.hw.paeEnabled = true := by rw [hinv1.cr4_pae_matches]; rfl
  have hload0 : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      ctx1.hw 787968#usize = ok (EntryModel.ofRaw savedRaw) :=
    hload_pae_root ctx1.hw 787968#usize 0xC060_3000#usize 0 (by omega) hsa0 hbv0 hpae_en1 htlb1 hp3_1 hw3_1 hf3_1
  have hwrite_tr : ∃ out,
      arch_x86_core.live_paging.write_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        EntryModel.inst ctx1.hw 787968#usize (EntryModel.ofRaw trampRaw) = ok (out, hw_tr) := by
    unfold arch_x86_core.live_paging.write_entry arch_x86_core.paging.write_live_entry
           arch_x86_core.live_paging.swap_entry
    simp only [GenericHw.hardwareInst]; rw [hsa0, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
    simp only [EntryModel.isPae, ↓reduceIte, EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok,
               GenericHw.x86Inst, GenericHw.swapU64]
    rw [hbv0, hwalk_root_pae ctx1.hw 0 ring0Write (by omega) (Or.inr rfl) hpae_en1 htlb1 hp3_1 hw3_1 hf3_1]
    simp only [Std.bind_ok, EntryModel.from_raw_eq, hkrs0]
    exact ⟨EntryModel.ofRaw (ctx1.hw.ram ctx1.hw.rootFrame 0), by simp [hw_tr]⟩
  -- `flush_tlb_for` on `{ ctx1 with hw := hw_tr }` in 10 lines via `sync_pae_hw_pdpt_core_sync_only`!
  have htr_pb : (trampRaw &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< ctx1.hw.machine.caps.physical_bits.val) := by
    rw [hmach1]
    have hmask : (trampRaw &&& 0x000F_FFFF_FFFF_F000#64).toNat ≤ (tp64 <<< 12).toNat := by
      have hle : (trampRaw &&& 0x000F_FFFF_FFFF_F000#64) ≤ (tp64 <<< 12) := by
        dsimp only [trampRaw]; generalize tp64 = x; clear * -; bv_decide
      exact hle
    have hlt : (tp64 <<< 12).toNat < (1#64 <<< ctx.hw.machine.caps.physical_bits.val).toNat := htramp_phys
    change (trampRaw &&& 0x000F_FFFF_FFFF_F000#64).toNat < (1#64 <<< ctx.hw.machine.caps.physical_bits.val).toNat
    omega
  let ctx_tr : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64) := { ctx1 with hw := hw_tr }
  have hrf_tr : hw_tr.rootFrame = ctx1.hw.rootFrame :=
    GenericHw.rootFrame_update_ram ctx1.hw _ (fun _ => by
      have hne := hinv1.cr3Frame_ne_root rfl
      cases ctx1.hw.eferLma <;> simp [hne])
  rcases sync_pae_hw_pdpt_core_sync_only ctx_tr
      (fun _ => by dsimp only [ctx_tr]; rw [hrf_tr]; dsimp only [hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact ⟨hp3_1, hw3_1, hf3_1⟩)
      (fun _ => by
        obtain ⟨h1, h2, h3⟩ := hinv1.pae_phys_bits rfl
        refine ⟨h1, h2, fun k hk => ?_⟩
        dsimp only [ctx_tr]; rw [hrf_tr]; dsimp only [hw_tr]
        by_cases hk0 : k = 0
        · subst hk0; simp only [and_self, ↓reduceIte]; exact htr_pb
        · simp only [hk0, and_false, ↓reduceIte]; exact h3 k hk)
      (fun _ => hpae_en1)
      (fun _ => by dsimp only [ctx_tr]; rw [hrf_tr]; exact hinv1.cr3Frame_ne_root rfl)
      (fun _ _ _ _ _ _ _ h => by dsimp only [ctx_tr, hw_tr] at h; rw [htlb1] at h; cases h)
    with ⟨c_tr, hsync_tr, hpae2, _, _, hsup2, hgdt2, hrel2⟩
  let ctx2 : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64) :=
    { c_tr with hw := { c_tr.hw with tlb := fun _ => none } }
  have hfl2 : arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
      EntryModel.inst ctx_tr = ok ctx2 := by
    unfold arch_x86_core.live_paging.flush_tlb_for
           arch_x86_core.cpu.CpuCapabilities.physical_address_bits
           arch_x86_core.live_paging.reload_cr3
    have hm : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine hw_tr = ok hw_tr.machine := rfl
    rw [hm, Std.bind_ok, Std.bind_ok, hsync_tr, Std.bind_ok]
    simp [massert, GenericHw.hardwareInst, GenericHw.x86Inst, ctx2]
  have htlb2 : ∀ a, ctx2.hw.tlb a = none := fun _ => rfl
  have hensure : arch_x86_core.live_paging.ensure_trampoline_mapped
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) EntryModel.inst ctx1 =
      ok (⟨savedRaw⟩, ctx2) := by
    unfold arch_x86_core.live_paging.ensure_trampoline_mapped
    rw [EntryModel.is_pae_eq, Std.bind_ok]; simp only [EntryModel.isPae, ↓reduceIte]
    rw [hrb_eq ctx1.state.paging (Or.inl hpae1), Std.bind_ok, hload0, Std.bind_ok, EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok]
    have hm : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine ctx1.hw = ok ctx1.hw.machine := rfl
    rw [hm, Std.bind_ok, hnew_tramp, Std.bind_ok]
    rcases hwrite_tr with ⟨_, hwt⟩; rw [hwt, Std.bind_ok]
    change (do let ctx1' ← arch_x86_core.live_paging.flush_tlb_for _ _ ctx_tr; ok (({ bv := savedRaw } : Std.U64), ctx1')) = _
    simp only [Bind.bind, hfl2, Std.bind_ok]
  -- Step 4: `toggle_cr3 ctx2 true` reads `pml4_window` (`0xC060_5000`, slot 787973 = `rootFrame[5]`)
  have htoggle_cr3 : ∃ new_cr3 : Std.U32,
      arch_x86_core.live_paging.toggle_cr3 (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        EntryModel.inst ctx2 true = ok new_cr3 := by
    unfold arch_x86_core.live_paging.toggle_cr3 arch_x86_core.live_paging.pml4_phys
           arch_x86_core.live_paging.physical_page_in
    have hpw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pml4_window = ok 0xC060_5000#usize := rfl
    simp only [↓reduceIte, hpw, Std.bind_ok]
    have hdiv5 : (0xC060_5000#usize / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok 787973#usize := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE; simp only [HDiv.hDiv, UScalar.div]
      have hne : ((4096#usize).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; congr 1
    rw [hdiv5, Std.bind_ok]
    have hpae_en2 : ctx2.hw.paeEnabled = true := by unfold GenericHw.paeEnabled; rw [hrel2.cr4]; exact hpae_en1
    have hp3_2 : present64 (ctx2.hw.ram ctx2.hw.rootFrame 3) = true := by
      have hrf2 : ctx2.hw.rootFrame = ctx1.hw.rootFrame := hrel2.rootFrame.trans hrf_tr
      rw [hrf2]; dsimp only [ctx2]
      rw [← hrf_tr]; rw [hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hp3_1
    have hw3_2 : (ctx2.hw.ram ctx2.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by
      have hrf2 : ctx2.hw.rootFrame = ctx1.hw.rootFrame := hrel2.rootFrame.trans hrf_tr
      rw [hrf2]; dsimp only [ctx2]
      rw [← hrf_tr]; rw [hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hw3_1
    have hf3_2 : frame64 (ctx2.hw.ram ctx2.hw.rootFrame 3) = ctx2.hw.rootFrame := by
      have hrf2 : ctx2.hw.rootFrame = ctx1.hw.rootFrame := hrel2.rootFrame.trans hrf_tr
      rw [hrf2]; dsimp only [ctx2]
      rw [← hrf_tr]; rw [hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hf3_1
    have hld5 : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        ctx2.hw 787973#usize = ok (EntryModel.ofRaw (ctx2.hw.ram ctx2.hw.rootFrame 5)) :=
      hload_pae_root ctx2.hw 787973#usize 0xC060_3028#usize 5 (by omega) hsa5 hbv5 hpae_en2 htlb2 hp3_2 hw3_2 hf3_2
    rw [hld5, Std.bind_ok]
    have hr5 : ctx2.hw.ram ctx2.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5 := by
      have hrf2 : ctx2.hw.rootFrame = ctx1.hw.rootFrame := hrel2.rootFrame.trans hrf_tr
      rw [hrf2]; dsimp only [ctx2]
      rw [← hrf_tr]; rw [hrel2.ram_root_ge 5 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hpml4_1
    have hpage5 := (entry64_page_ofRaw (ctx2.hw.ram ctx2.hw.rootFrame 5)).trans (by rw [hr5])
    have hmul : (⟨frame64 (ctx.hw.ram ctx.hw.rootFrame 5)⟩ : Std.U64) *
        UScalar.cast .U64 arch_x86_core.arch_abi.PAGE_SIZE =
        ok ⟨BitVec.ofNat 64 ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096)⟩ := by
      have hbv_eq : (⟨frame64 (ctx.hw.ram ctx.hw.rootFrame 5)⟩ : Std.U64) =
          ⟨BitVec.ofNat 64 (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat⟩ := by
        apply UScalar.eq_of_val_eq; simp
      rw [hbv_eq]
      exact u64_mul_page_size (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat (by omega)
    rw [hpage5, Std.bind_ok, lift, Std.bind_ok, hmul, Std.bind_ok]; exact ⟨_, rfl⟩
  rcases htoggle_cr3 with ⟨new_cr3, hcr3_eq⟩
  have hnew_cr3_val : new_cr3 = UScalar.cast .U32 (⟨BitVec.ofNat 64 ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096)⟩ : Std.U64) := by
    -- Extract from `hcr3_eq`: `toggle_cr3` returns `UScalar.cast .U32 (pml4 * 4096)`
    unfold arch_x86_core.live_paging.toggle_cr3 arch_x86_core.live_paging.pml4_phys
           arch_x86_core.live_paging.physical_page_in at hcr3_eq
    have hpw : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).pml4_window = ok 0xC060_5000#usize := rfl
    simp only [↓reduceIte, hpw, Std.bind_ok] at hcr3_eq
    have hdiv5 : (0xC060_5000#usize / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok 787973#usize := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE; simp only [HDiv.hDiv, UScalar.div]
      have hne : ((4096#usize).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; congr 1
    rw [hdiv5, Std.bind_ok] at hcr3_eq
    have hpae_en2 : ctx2.hw.paeEnabled = true := by unfold GenericHw.paeEnabled; rw [hrel2.cr4]; exact hpae_en1
    have hrf2 : ctx2.hw.rootFrame = ctx1.hw.rootFrame := hrel2.rootFrame.trans hrf_tr
    have hp3_2 : present64 (ctx2.hw.ram ctx2.hw.rootFrame 3) = true := by
      rw [hrf2]; dsimp only [ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hp3_1
    have hw3_2 : (ctx2.hw.ram ctx2.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by
      rw [hrf2]; dsimp only [ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hw3_1
    have hf3_2 : frame64 (ctx2.hw.ram ctx2.hw.rootFrame 3) = ctx2.hw.rootFrame := by
      rw [hrf2]; dsimp only [ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hf3_1
    have hld5 : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        ctx2.hw 787973#usize = ok (EntryModel.ofRaw (ctx2.hw.ram ctx2.hw.rootFrame 5)) :=
      hload_pae_root ctx2.hw 787973#usize 0xC060_3028#usize 5 (by omega) hsa5 hbv5 hpae_en2 htlb2 hp3_2 hw3_2 hf3_2
    have hr5 : ctx2.hw.ram ctx2.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5 := by
      rw [hrf2]; dsimp only [ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 5 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hpml4_1
    have hpage5 := (entry64_page_ofRaw (ctx2.hw.ram ctx2.hw.rootFrame 5)).trans (by rw [hr5])
    have hmul : (⟨frame64 (ctx.hw.ram ctx.hw.rootFrame 5)⟩ : Std.U64) *
        UScalar.cast .U64 arch_x86_core.arch_abi.PAGE_SIZE =
        ok ⟨BitVec.ofNat 64 ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096)⟩ := by
      have hbv_eq : (⟨frame64 (ctx.hw.ram ctx.hw.rootFrame 5)⟩ : Std.U64) =
          ⟨BitVec.ofNat 64 (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat⟩ := by
        apply UScalar.eq_of_val_eq; simp
      rw [hbv_eq]
      exact u64_mul_page_size (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat (by omega)
    rw [hld5, Std.bind_ok, hpage5, Std.bind_ok, lift, Std.bind_ok, hmul, Std.bind_ok] at hcr3_eq
    exact (Result.ok_injective hcr3_eq).symm
  -- Step 5: `segments.toggle_mode ctx2 new_cr3` flips `eferLma` false→true, sets `cr3 := new_cr3`, `mode := Compat`
  have hseg_toggle : ∃ gdt3,
      arch_x86_core.segments.toggle_mode (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx2 new_cr3 =
        ok { hw := { ctx2.hw with cr3 := new_cr3, eferLma := true },
             state := { ctx2.state with paging := { ctx2.state.paging with mode := arch_x86_core.paging.CoreCpuMode.Compat },
                                        gdt := gdt3 } } := by
    unfold arch_x86_core.segments.toggle_mode arch_x86_core.paging.CpuPaging.is_pae
           arch_x86_core.paging.CpuPaging.set_long_mode_active
           arch_x86_core.segments.load_long_mode_descriptors arch_x86_core.segments.load_task
           core.cmp.PartialEq.ne.trait_default
    have hef2 : ctx2.hw.eferLma = false := hrel2.eferLma.trans hefer1
    have hnot_leg : core.cmp.PartialEq.ne.default
        arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
        ctx2.state.paging.mode arch_x86_core.paging.CoreCpuMode.Legacy = ok true := by
      rw [hpae2, hpae1]
      unfold core.cmp.PartialEq.ne.default
             arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
             arch_x86_core.paging.CoreCpuMode.read_discriminant
      simp [Std.bind_ok]
    have hlma : arch_x86_core.x86_defs.efer.LMA = ok 0x400#u64 := by
      unfold arch_x86_core.x86_defs.efer.LMA
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hefer_msr : arch_x86_core.x86_defs.EFER_MSR = 0xC0000080#u32 := by
      unfold arch_x86_core.x86_defs.EFER_MSR; rfl
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, hef2, Bool.not_false,
               hefer_msr, and_self, ↓reduceIte, hnot_leg, massert, hlma, lift]
    have hne0 : ((0x400#u64 &&& 0x400#u64) != 0#u64) = true := by decide
    simp only [hne0, ↓reduceIte, Std.bind_ok]
    have hsh47 : (1#u64 <<< 47#i32 : Result Std.U64) = ok 140737488355328#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hsh41 : (1#u64 <<< 41#i32 : Result Std.U64) = ok 2199023255552#u64 := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
    have hidx6 : ∃ v, Array.index_usize ctx2.state.gdt arch_x86_core.descriptors.GDT_USER_CS64 = ok v := by
      have hl : (6#usize : Std.Usize).val < ctx2.state.gdt.val.length := by
        have := ctx2.state.gdt.property; unfold arch_x86_core.descriptors.GDT_ENTRIES at this
        have : (20#usize).val = 20 := rfl; have : (6#usize).val = 6 := rfl; omega
      exact ⟨ctx2.state.gdt.val[6]'hl, by unfold Array.index_usize arch_x86_core.descriptors.GDT_USER_CS64; simp [hl]⟩
    rcases hidx6 with ⟨v6, hv6⟩
    have hupd6 : ∃ a1, Array.update ctx2.state.gdt arch_x86_core.descriptors.GDT_USER_CS64 (v6 ||| 140737488355328#u64) = ok a1 := by
      have hl : (6#usize : Std.Usize).val < ctx2.state.gdt.val.length := by
        have := ctx2.state.gdt.property; unfold arch_x86_core.descriptors.GDT_ENTRIES at this
        have : (20#usize).val = 20 := rfl; have : (6#usize).val = 6 := rfl; omega
      unfold Array.update arch_x86_core.descriptors.GDT_USER_CS64
      rw [show ctx2.state.gdt[6#usize]? = some (ctx2.state.gdt.val[6]'hl) from List.getElem?_eq_getElem hl]
      exact ⟨_, rfl⟩
    rcases hupd6 with ⟨a1, ha1⟩
    have hidx_tss : ∃ v, Array.index_usize a1 arch_x86_core.descriptors.GDT_TSS64_LO = ok v := by
      have hl : (16#usize : Std.Usize).val < a1.val.length := by
        have := a1.property; unfold arch_x86_core.descriptors.GDT_ENTRIES at this
        have : (20#usize).val = 20 := rfl; have : (16#usize).val = 16 := rfl; omega
      exact ⟨a1.val[16]'hl, by unfold Array.index_usize arch_x86_core.descriptors.GDT_TSS64_LO; simp [hl]⟩
    rcases hidx_tss with ⟨vt, hvt⟩
    have hupd_tss : ∃ a2, Array.update a1 arch_x86_core.descriptors.GDT_TSS64_LO (vt &&& ~~~2199023255552#u64) = ok a2 := by
      have hl : (16#usize : Std.Usize).val < a1.val.length := by
        have := a1.property; unfold arch_x86_core.descriptors.GDT_ENTRIES at this
        have : (20#usize).val = 20 := rfl; have : (16#usize).val = 16 := rfl; omega
      unfold Array.update arch_x86_core.descriptors.GDT_TSS64_LO
      rw [show a1[16#usize]? = some (a1.val[16]'hl) from List.getElem?_eq_getElem hl]
      exact ⟨_, rfl⟩
    rcases hupd_tss with ⟨a2, ha2⟩
    have haddr_idt : ∃ b, hardware.address_of ctx2.hw.machine.idt64 = ok b := by
      dsimp only [ctx2]; rw [hrel2.machine, hmach1]; exact hidt64
    rcases haddr_idt with ⟨bidt, hbidt⟩
    rw [hsh47, Std.bind_ok, hv6, Std.bind_ok, ha1, Std.bind_ok, hbidt, Std.bind_ok,
        idt_mul_ok, Std.bind_ok, idt_sub_ok, Std.bind_ok, hsh41, Std.bind_ok, hvt, Std.bind_ok, ha2, Std.bind_ok]
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, Bool.false_eq_true, ↓reduceIte]
    have hst : ∀ (s : arch_x86_core.core_state.CoreState) p g,
        ({ { s with paging := p } with gdt := g } : arch_x86_core.core_state.CoreState) =
        { s with paging := p, gdt := g } := fun s p g => by cases s; rfl
    refine ⟨a2, ?_⟩; rw [hst]
  rcases hseg_toggle with ⟨gdt3, hseg_eq⟩
  -- Step 6: `clear_trampoline` restores `rootFrame[0]` to `savedRaw` and flushes TLB!
  let ctx3 : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64) :=
    { hw := { ctx2.hw with cr3 := new_cr3, eferLma := true },
      state := { ctx2.state with paging := { ctx2.state.paging with mode := arch_x86_core.paging.CoreCpuMode.Compat },
                                 gdt := gdt3 } }
  have hcr3f_3 : ctx3.hw.cr3Frame = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) := by
    unfold GenericHw.cr3Frame; dsimp only [ctx3]; rw [hnew_cr3_val]
    apply BitVec.eq_of_toNat_eq
    have hcv : (UScalar.cast .U32 (⟨BitVec.ofNat 64 ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096)⟩ : Std.U64)).bv.toNat =
        (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096 := by
      have h1 := UScalar.cast_val_eq .U32 (⟨BitVec.ofNat 64 ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096)⟩ : Std.U64)
      change (UScalar.cast .U32 _).val = _
      rw [h1]; change ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096 % 2 ^ 64) % 2 ^ 32 = _
      rw [Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
    rw [BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, hcv, Nat.shiftRight_eq_div_pow]
    omega
  have hpml4_ram2 : ctx2.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0 =
      ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0 := by
    have hne1 : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ ctx1.hw.rootFrame := by
      rw [hrel1.rootFrame, hrf_r]; exact hpml4_ne_root
    have h2 := congrFun (hrel2.ram_ne _ (by rw [hrf_tr]; exact hne1)) 0
    dsimp only [ctx2]
    rw [h2]; dsimp only [ctx_tr, hw_tr]; simp only [hne1, false_and, ↓reduceIte]; exact hpml4_ram1
  have hrf3 : ctx3.hw.rootFrame = ctx1.hw.rootFrame := by
    unfold GenericHw.rootFrame
    have hpae3 : ctx3.hw.paeEnabled = true := by unfold GenericHw.paeEnabled; dsimp only [ctx3, ctx2]; rw [hrel2.cr4]; exact hpae_en1
    simp only [hpae3, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have he3 : ctx3.hw.eferLma = true := rfl
    simp only [he3, ↓reduceIte, hcr3f_3]
    change frame64 (ctx2.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0) = ctx1.hw.rootFrame
    rw [hpml4_ram2, hpml4_0.2.2.2.2.1, hrel1.rootFrame, hrf_r]
  let hw_rest : GenericHw arch_x86_core.paging.Entry64 :=
    { ctx3.hw with ram := fun f i => if f = ctx3.hw.rootFrame ∧ i = 0 then savedRaw else ctx3.hw.ram f i }
  have hrf_rest : hw_rest.rootFrame = ctx1.hw.rootFrame := by
    have hne : ctx3.hw.cr3Frame ≠ ctx3.hw.rootFrame := by
      rw [hcr3f_3, hrf3, hrel1.rootFrame, hrf_r]; exact hpml4_ne_root
    have h0 : hw_rest.rootFrame = ctx3.hw.rootFrame :=
      GenericHw.rootFrame_update_ram ctx3.hw _ (fun _ => by cases ctx3.hw.eferLma <;> simp [hne])
    exact h0.trans hrf3
  let hw_aux : GenericHw arch_x86_core.paging.Entry64 :=
    { hw_rest with cr3 := ctx1.hw.cr3, eferLma := ctx1.hw.eferLma }
  have hrel_rest : SyncHwRel ctx1.hw hw_aux := by
    have hrf_aux : hw_aux.rootFrame = ctx1.hw.rootFrame := by
      apply GenericHw.rootFrame_eq_of_cr3_ram ctx1.hw hw_aux rfl hrel2.cr4 rfl
      intro _
      have hne1 := hinv1.cr3Frame_ne_root rfl
      have h2 := congrFun (hrel2.ram_ne _ (by rw [hrf_tr]; exact hne1))
      cases ctx1.hw.eferLma <;> (dsimp only [hw_aux, hw_rest, ctx3, ctx2]; rw [hrf3]; simp [hne1, h2, ctx_tr, hw_tr])
    constructor
    · exact hrf_aux
    · exact hrel2.cr0
    · exact hrel2.cr2
    · rfl
    · exact hrel2.cr4
    · exact hrel2.refs
    · exact hrel2.zeroFrame
    · exact hrel2.isShared
    · exact hrel2.sharedResources
    · exact hrel2.kernelFrames
    · exact hrel2.savedFx
    · exact hrel2.savedRegs
    · exact hrel2.gen
    · rfl
    · exact hrel2.machine
    · intro f hf
      funext i; dsimp only [hw_aux, hw_rest, ctx3, ctx2]
      rw [hrf3]
      simp only [hf, false_and, ↓reduceIte]
      exact (congrFun (hrel2.ram_ne f (by rw [hrf_tr]; exact hf)) i).trans (by dsimp only [ctx_tr, hw_tr]; simp [hf])
    · intro k hk
      dsimp only [hw_aux, hw_rest, ctx3, ctx2]; rw [hrf3]
      have hk0 : k ≠ 0 := by omega
      simp only [hk0, and_false, ↓reduceIte]
      have hge := hrel2.ram_root_ge k hk; rw [hrf_tr] at hge
      exact hge.trans (by dsimp only [ctx_tr, hw_tr]; simp [hk0])
    · intro k hk
      dsimp only [hw_aux, hw_rest, ctx3, ctx2]; rw [hrf3]
      by_cases hk0 : k = 0
      · subst hk0; dsimp only [ctx_tr, hw_tr, savedRaw]; simp only [↓reduceIte]
        exact ⟨rfl, rfl, rfl, rfl, fun h => by cases h⟩
      · simp only [hk0, and_false, ↓reduceIte]
        have h1 := hrel2.ram_root_lt k hk
        rw [hrf_tr] at h1
        have htr_k : ctx_tr.hw.ram ctx1.hw.rootFrame k = ctx1.hw.ram ctx1.hw.rootFrame k := by
          dsimp only [ctx_tr, hw_tr]; simp [hk0]
        rw [htr_k] at h1; exact h1
  have hinv_rest : GenericInv hw_rest := by
    have h0 := hrel_rest.preserves_inv_flushed hinv1
    have hrf_0 : ({ hw_aux with tlb := fun _ => none } : GenericHw arch_x86_core.paging.Entry64).rootFrame =
        hw_rest.rootFrame := by
      rw [hrf_rest]; exact hrel_rest.rootFrame
    have htlb_rest : hw_rest.tlb = fun _ => none := funext htlb2
    have hup_eq : ∀ j, userPde hw_rest j = userPde ({ hw_aux with tlb := fun _ => none } : GenericHw arch_x86_core.paging.Entry64) j := by
      intro j; unfold userPde; rw [hrf_0]
    have hlf_eq : ∀ j, leafPtFrame hw_rest j = leafPtFrame ({ hw_aux with tlb := fun _ => none } : GenericHw arch_x86_core.paging.Entry64) j := by
      intro j; unfold leafPtFrame; rw [hup_eq]
    exact
      { walk_leaf_slot := fun j acc hj hp hw_ hpd hacc => by
          rw [hup_eq] at hp hw_; rw [← hrf_0] at hpd ⊢; rw [hlf_eq]
          exact h0.walk_leaf_slot j acc hj hp hw_ hpd hacc
        ram_hi_zero := h0.ram_hi_zero
        pt_not_root := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq, ← hrf_0]; exact h0.pt_not_root j hj hp
        pt_not_pd := fun j k hj hp hpe hk => by rw [hup_eq] at hp; rw [hlf_eq, ← hrf_0]; exact h0.pt_not_pd j k hj hp hpe hk
        pt_not_zero := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq]; exact h0.pt_not_zero j hj hp
        pt_not_shared := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq]; exact h0.pt_not_shared j hj hp
        pt_not_data := fun i j hi hj hpi hpj => by rw [hup_eq] at hpi hpj; rw [hlf_eq, hlf_eq]; exact h0.pt_not_data i j hi hj hpi hpj
        pt_unique := fun i j hi hj hne hpi hpj => by rw [hup_eq] at hpi hpj; rw [hlf_eq, hlf_eq]; exact h0.pt_unique i j hi hj hne hpi hpj
        refs_lt_max := h0.refs_lt_max
        root_not_zero := by rw [← hrf_0]; exact h0.root_not_zero
        root_ne_null := by rw [← hrf_0]; exact h0.root_ne_null
        pt_ne_null := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq]; exact h0.pt_ne_null j hj hp
        root_not_shared := by rw [← hrf_0]; exact h0.root_not_shared
        root_not_data := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq, ← hrf_0]; exact h0.root_not_data j hj hp
        legacy_root_self := fun hp => by cases hp
        pae_root_self := fun hp => by rw [← hrf_0]; exact h0.pae_root_self hp
        pae_pd_not_root := fun hp k hk => by rw [← hrf_0]; exact h0.pae_pd_not_root hp k hk
        pae_phys_bits := fun hp => by rw [← hrf_0]; exact h0.pae_phys_bits hp
        cr4_pae_matches := h0.cr4_pae_matches
        cr0_pg_on := h0.cr0_pg_on
        tlb_coherent := (by intro _ _ _ _ h; rw [htlb_rest] at h; cases h)
        kernel_not_root := by rw [← hrf_0]; exact h0.kernel_not_root
        kernel_not_pt := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq]; exact h0.kernel_not_pt j hj hp
        kernel_not_data := fun j hj hp => by rw [hup_eq] at hp; rw [hlf_eq]; exact h0.kernel_not_data j hj hp
        pae_pml4_mapped := fun hp => by rw [← hrf_0]; exact h0.pae_pml4_mapped hp
        pae_pml4_disjoint := fun hp => by
          have hd := h0.pae_pml4_disjoint hp
          rw [← hrf_0]
          refine ⟨hd.1, hd.2.1, hd.2.2.1, hd.2.2.2.1, hd.2.2.2.2.1, fun j hj hpj => ?_⟩
          rw [hup_eq] at hpj; rw [hlf_eq]; exact hd.2.2.2.2.2 j hj hpj
        pae_cr3_valid := fun _ => by
          have hcr3_r : hw_rest.cr3Frame = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) := hcr3f_3
          have hr5_r : hw_rest.ram hw_rest.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5 := by
            rw [hrf_rest, hrel_rest.ram_root_ge 5 (by omega)]; exact hpml4_1
          have hr6_r : hw_rest.ram hw_rest.rootFrame 6 = ctx1.hw.ram ctx1.hw.rootFrame 6 := by
            rw [hrf_rest]; exact hrel_rest.ram_root_ge 6 (by omega)
          have hram0_r : hw_rest.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0 =
              ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) 0 := by
            dsimp only [hw_rest]; rw [hrf3]
            have hne1 : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ ctx1.hw.rootFrame := by
              rw [hrel1.rootFrame, hrf_r]; exact hpml4_ne_root
            simp only [hne1, false_and, ↓reduceIte]; exact hpml4_ram2
          have hne6 : frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ frame64 (ctx1.hw.ram ctx1.hw.rootFrame 6) := by
            have h6_1 : ctx1.hw.ram ctx1.hw.rootFrame 6 = ctx.hw.ram ctx.hw.rootFrame 6 := by
              rw [hrel1.rootFrame, hrel1.ram_root_ge 6 (by omega)]; exact htemp_r
            rw [h6_1]; exact hpml4_0.2.2.2.2.2
          rw [hcr3_r, hr6_r]
          refine ⟨hne6, ?_⟩
          have he : hw_rest.eferLma = true := rfl
          simp only [he, ↓reduceIte, hr5_r, hram0_r]
          exact ⟨trivial, hpml4_0.1, hpml4_0.2.1, hpml4_0.2.2.1, hpml4_0.2.2.2.1⟩ }
  have habs_rest : absGenericHw hw_rest = absGenericHw ctx1.hw := by
    have hupde : ∀ idx, idx < 786432 → userPde hw_rest idx = userPde ctx1.hw idx := by
      intro idx hidx; unfold userPde; simp only [EntryModel.isPae, ↓reduceIte]
      have hrf_r' : hw_rest.rootFrame = ctx1.hw.rootFrame := hrf_rest
      rw [hrf_r']
      have hlt : idx / 262144 < 3 := by omega
      obtain ⟨_, hfr, hpr, _, _⟩ := hrel_rest.ram_root_lt (idx / 262144) hlt
      dsimp only [hw_aux] at hfr hpr; rw [hpr, hfr]
      split_ifs
      · exact congrFun (hrel_rest.ram_ne _ (hinv1.pae_pd_not_root rfl _ hlt)) _
      · rfl
    unfold absGenericHw; simp only [show hw_rest.sharedResources = ctx1.hw.sharedResources from hrel_rest.sharedResources]; congr 1
    · funext _ va; unfold absUserPage; dsimp only
      by_cases h1 : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [h1, and_self, ↓reduceIte, hupde _ h1.2]
        by_cases hpde : EntryModel.isPresent (userPde ctx1.hw (va.toNat / 4096)) = true
        · simp only [hpde, ↓reduceIte]
          have hlpf : leafPtFrame hw_rest (va.toNat / 4096) = leafPtFrame ctx1.hw (va.toNat / 4096) := by
            unfold leafPtFrame; rw [hupde _ h1.2]
          rw [hlpf, congrFun (hrel_rest.ram_ne _ (hinv1.pt_not_root _ h1.2 hpde)) _]
          unfold decodeLeafPte; dsimp only
          have hzf_r' : hw_rest.zeroFrame = ctx1.hw.zeroFrame := hrel_rest.zeroFrame
          have hram_ne' : ∀ f, f ≠ ctx1.hw.rootFrame → hw_rest.ram f = ctx1.hw.ram f := hrel_rest.ram_ne
          rw [hzf_r', hram_ne' _ hinv1.root_not_zero.symm,
              hram_ne' _ (hinv1.root_not_data _ h1.2 hpde)]
        · simp only [hpde, Bool.false_eq_true, ↓reduceIte]
      · simp only [h1, ↓reduceIte]
    · funext f; simp only [show hw_rest.isShared = ctx1.hw.isShared from hrel_rest.isShared]
      by_cases hf : f = ctx1.hw.rootFrame
      · subst hf; simp only [hinv1.root_not_shared, Bool.false_eq_true, ↓reduceIte, show hw_rest.zeroFrame = ctx1.hw.zeroFrame from hrel_rest.zeroFrame]
        exact hrel_rest.ram_ne _ hinv1.root_not_zero.symm
      · split_ifs
        · exact hrel_rest.ram_ne _ hf
        · rw [show hw_rest.zeroFrame = ctx1.hw.zeroFrame from hrel_rest.zeroFrame]; exact hrel_rest.ram_ne _ hinv1.root_not_zero.symm
    · rw [show hw_rest.zeroFrame = ctx1.hw.zeroFrame from hrel_rest.zeroFrame]; exact hrel_rest.ram_ne _ hinv1.root_not_zero.symm
  have hwrite_rest : ∃ out,
      arch_x86_core.live_paging.write_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        EntryModel.inst ctx3.hw 787968#usize (EntryModel.ofRaw savedRaw) = ok (out, hw_rest) := by
    unfold arch_x86_core.live_paging.write_entry arch_x86_core.paging.write_live_entry
           arch_x86_core.live_paging.swap_entry
    simp only [GenericHw.hardwareInst]; rw [hsa0, Std.bind_ok, EntryModel.is_pae_eq, Std.bind_ok]
    simp only [EntryModel.isPae, ↓reduceIte, EntryModel.raw_eq, EntryModel.toRaw_ofRaw, Std.bind_ok,
               GenericHw.x86Inst, GenericHw.swapU64]
    have hpae_en3 : ctx3.hw.paeEnabled = true := by unfold GenericHw.paeEnabled; rw [hrel2.cr4]; exact hpae_en1
    have hp3_3 : present64 (ctx3.hw.ram ctx3.hw.rootFrame 3) = true := by
      rw [hrf3]; dsimp only [ctx3, ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hp3_1
    have hw3_3 : (ctx3.hw.ram ctx3.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by
      rw [hrf3]; dsimp only [ctx3, ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hw3_1
    have hf3_3 : frame64 (ctx3.hw.ram ctx3.hw.rootFrame 3) = ctx3.hw.rootFrame := by
      rw [hrf3]; dsimp only [ctx3, ctx2]; rw [← hrf_tr, hrel2.ram_root_ge 3 (by omega), hrf_tr]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hf3_1
    rw [hbv0, hwalk_root_pae ctx3.hw 0 ring0Write (by omega) (Or.inr rfl) hpae_en3 htlb2 hp3_3 hw3_3 hf3_3]
    simp only [Std.bind_ok, EntryModel.from_raw_eq, hkrs0]
    exact ⟨EntryModel.ofRaw (ctx3.hw.ram ctx3.hw.rootFrame 0), by simp [hw_rest]⟩
  rcases flush_tlb_for_preserves_inv { ctx3 with hw := hw_rest } hinv_rest
    with ⟨ctx4, hfl4, hinv4, _, habs4, hmode4, _, _, _, _, _⟩
  have hclear : arch_x86_core.live_paging.clear_trampoline
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) EntryModel.inst ctx3 ⟨savedRaw⟩ = ok ctx4 := by
    unfold arch_x86_core.live_paging.clear_trampoline
    rw [EntryModel.is_pae_eq, Std.bind_ok]; simp only [EntryModel.isPae, ↓reduceIte]
    rw [hrb_eq ctx3.state.paging (Or.inr rfl), Std.bind_ok, EntryModel.from_raw_eq, Std.bind_ok]
    rcases hwrite_rest with ⟨_, hwr⟩; rw [hwr, Std.bind_ok]
    exact (Std.bind_ok _ _).trans hfl4
  -- Step 7: Assemble `dispatch.dispatch`!
  have hvm_sh : arch_x86_core.arch_abi.eflags.VM_FLAG = ok 0x20000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VM_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hvm_zero : (regs.frame.rflags &&& core.convert.num.FromU64U32.from 0x20000#u32) = 0#u64 := by
    apply UScalar.eq_of_val_eq; change (regs.frame.rflags.bv &&& 0x20000#64).toNat = 0; rw [hno_vm]; rfl
  have hnot_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 regs = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rw [hmode_regs, result_bind_ok]
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  have hpriv_g : arch_x86_core.trap.privilege_from_raw false regs.frame.cs =
      ok arch_x86_core.trap.Privilege.Guest := by
    unfold arch_x86_core.trap.privilege_from_raw
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    have hcs3 : (regs.frame.cs &&& 3#u64) = 3#u64 := by
      apply UScalar.eq_of_val_eq; change (regs.frame.cs.bv &&& 3#64).toNat = 3; rw [hguest_cs]; rfl
    rw [hcs3]; simp
  rcases guest_exit_core_ring3_ok regs.frame.cs regs.frame.rflags hguest_cs hno_vm with ⟨fl, hfl⟩
  let rflags_out := match fl with | none => regs.frame.rflags | some flags => flags
  refine ⟨ctx4, { regs with frame := { regs.frame with rflags := rflags_out } }, ?_, hmode4, rfl, hinv4,
          habs4.trans (habs_rest.trans (habs1.trans habs_r))⟩
  have hpeq_g : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Guest = ok true := by
    unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
           arch_x86_core.trap.Privilege.read_discriminant; simp
  have hpeq_gk : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
      arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Kernel = ok false := by
    unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
           arch_x86_core.trap.Privilege.read_discriminant; simp
  have htime : ∀ (h : GenericHw arch_x86_core.paging.Entry64) (st : arch_x86_core.arch_abi.ExecutionProfileStage),
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64).time h st = ok h := fun _ _ => rfl
  have hsel30 : (core.convert.num.FromU64U16.from (arch_x86_core.arch_abi.USER_CS64 &&& ~~~3#u16) : Std.U64) = 0x30#u64 := by
    unfold arch_x86_core.arch_abi.USER_CS64; decide
  have hpae_eq : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
      ctx_r.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok true := by
    rw [hpae_r]; unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
                        arch_x86_core.paging.CoreCpuMode.read_discriminant; simp
  have htoggle_all : arch_x86_core.dispatch.toggle_mode_if_needed
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) EntryModel.inst ctx_r regs false true =
      ok (true, ctx4) := by
    unfold arch_x86_core.dispatch.toggle_mode_if_needed
           arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    simp only [hpae_r, isize_1_ne_2, Std.bind_ok, ↓reduceIte]
    rw [hmode_regs, result_bind_ok]
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant
    simp only [isize_0_ne_1, isize_0_ne_2, isize_1_ne_2, Std.bind_ok, Bool.false_eq_true, ↓reduceIte]
    rw [hnot_vm86, result_bind_ok]
    rw [hflush1, result_bind_ok, hensure, result_bind_ok2, hcr3_eq, result_bind_ok,
        hseg_eq, result_bind_ok, hclear, result_bind_ok]
    rfl
  have hfin : arch_x86_core.dispatch.finish_dispatch
      (GenericHw.hardwareInst arch_x86_core.paging.Entry64) EntryModel.inst ctx_r regs
      arch_x86_core.trap.Privilege.Guest false false true =
      ok (true, ctx4, { regs with frame := { regs.frame with rflags := rflags_out } }) := by
    unfold arch_x86_core.dispatch.finish_dispatch
    rw [hvm_sh]; simp only [bind_ok, lift, hvm_zero, bne_self_eq_false]
    rw [hpriv_g, result_bind_ok, hpeq_g, result_bind_ok]; simp only [↓reduceIte]
    rw [hsup_r, hcan, result_bind_ok]; simp only [↓reduceIte]
    rw [hvalid ctx_r, result_bind_ok3]
    simp only [result_bind_ok2]
    rw [htoggle_all, result_bind_ok2]
    simp only [hvm_zero, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2, hfl, result_bind_ok]
    cases fl <;> simp only [rflags_out, bind_ok, hpeq_g, ↓reduceIte, htime] <;> rfl
  unfold arch_x86_core.dispatch.dispatch
  rw [hpeq_g, result_bind_ok]; simp only [↓reduceIte, htime, Std.bind_ok]
  rw [hrefresh, result_bind_ok, hpeq_gk, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
  rw [result_bind_ok2]
  simp only [hnp, ↓reduceIte, lift, Std.bind_ok, hsel30, herr30]
  rw [hnot_vm86, result_bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
  rw [hpae_eq, result_bind_ok]; simp only [↓reduceIte]
  have hm_r : (GenericHw.hardwareInst arch_x86_core.paging.Entry64).machine ctx_r.hw = ok ctx_r.hw.machine := rfl
  rw [hm_r, result_bind_ok, hmach_r, hlong, result_bind_ok]
  have hbind3 : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ)
      (f : α → β → γ → Result δ),
      (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := fun _ _ _ _ => by simp [Std.bind_ok]
  rw [result_bind_ok2]; simp only [↓reduceIte]
  rw [hbind3, hfin, Std.bind_ok]; dsimp only
  simp only [Result.ok.injEq, Prod.mk.injEq, true_and, and_true, ← hnp, ← herr30]
  cases regs; rfl

-- ============================================================================
-- 4. Concrete Callback-Free Guest `#PF` Theorems (Mode32 & Mode64 Guests)
-- ============================================================================

/-- **Concrete Guest `#PF` Escalation (`dispatch.dispatch`, ZERO Callbacks, ZERO `sorry`,
    BOTH `Mode32` & `Mode64` Guests, ALL 3 Paging Modes, ARBITRARY `kernel_generation`)**:
    When a guest `#PF` has either:
    - a reserved-bit error (`(regs.err_code &&& 8#u64) ≠ 0#u64`), OR
    - a kernel-half faulting address (`3232759808 ≤ faultAddr < 549755813888`),
    `try_handle_page_fault` concretely rejects it (via `try_handle_page_fault_rejects_reserved`
    / `try_handle_page_fault_rejects_kernel_half`) and `dispatch.dispatch` escalates
    `Exception(14)` to Ring 1! -/
theorem dispatch_guest_pf_escalates_concrete {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
    (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
    (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
    (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
    (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
    (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
    (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hr1_mode : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
                (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
    (hmode_regs :
      arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
      arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64)
    (hunresolvable :
      ((regs.err_code &&& 8#u64) ≠ 0#u64) ∨
      (3232759808 ≤ ctx.hw.cr2.val ∧ ctx.hw.cr2.val < 549755813888 ∧
       (wide = false → (UScalar.cast .U64 (UScalar.cast .U32 ctx.hw.cr2) : Std.U64).val ≥ 3232759808 ∧
                       (UScalar.cast .U64 (UScalar.cast .U32 ctx.hw.cr2) : Std.U64).val < 549755813888))) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (wide, ctx', regs', arch_x86_core.call.Request.Registers) ∧
      GenericInv ctx'.hw ∧
      ArchAbiSpec.Execute 1 (absGenericHw ctx.hw) (absGenericHw ctx'.hw) (.exception 14) := by
  exact dispatch_guest_pf_escalates_refines ctx regs wide hinv hkroot hwide hpf hcan
    hrcx hrdx hr1_cs hr1_vm hr1_mode hmode_regs
    (fun c addr leg hinv_c _ hmode_c _ hcr2_c hfa_c => by
      by_cases hrsvd : (regs.err_code &&& 8#u64) ≠ 0#u64
      · exact ⟨c, try_handle_page_fault_rejects_reserved (GenericHw.hardwareInst E) EntryModel.inst
            c addr regs.err_code leg () () rfl rfl hrsvd, hinv_c, rfl, rfl, rfl⟩
      · have hkern := hunresolvable.resolve_left hrsvd
        have hrsvd0 : (regs.err_code &&& 8#u64) = 0#u64 := by by_contra h; exact hrsvd h
        have hisc : isCompat c.state.paging.mode = wide := by
          rw [hwide, hmode_c]; cases ctx.state.paging.mode <;> rfl
        rw [hisc] at hfa_c; unfold arch_x86_core.cpu.fault_address at hfa_c
        have hbounds : 3232759808 ≤ addr.val ∧ addr.val < 549755813888 := by
          cases hw : wide
          · simp only [hw, Bool.false_eq_true, ↓reduceIte, GenericHw.x86Inst, Std.bind_ok, lift, hcr2_c,
                       Result.ok.injEq] at hfa_c
            rw [← hfa_c]; exact hkern.2.2 hw
          · simp only [hw, ↓reduceIte, GenericHw.x86Inst, Std.bind_ok, hcr2_c, Result.ok.injEq] at hfa_c
            rw [← hfa_c]; exact ⟨hkern.1, hkern.2.1⟩
        exact ⟨c, try_handle_page_fault_rejects_kernel_half (GenericHw.hardwareInst E) EntryModel.inst
            c addr regs.err_code leg () () rfl rfl hrsvd0 hbounds.2 hbounds.1, hinv_c, rfl, rfl, rfl⟩)

/-- Helper: `GenericInv` is preserved when a unique-owner COW leaf PTE at `index` is promoted
    to writable (`oldRaw ||| 0x2#64`) and `invlpg` invalidates `index * 4096` in the TLB. -/
private lemma cow_unique_invlpg_preserves_inv {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize)
    (hinv : GenericInv hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw index.val) = true)
    (htlb_kern : ∀ a : BitVec 64,
      (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → hw.tlb a = none) :
    let ptF := leafPtFrame hw index.val
    let ptI := leafPtIdx E index.val
    let oldRaw := hw.ram ptF ptI
    let pageVa := BitVec.ofNat 64 (index.val * 4096)
    let hw2 : GenericHw E :=
      { hw with
        ram := fun f i => if f = ptF ∧ i = ptI then oldRaw ||| 0x2#64 else hw.ram f i
        tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa then none else hw.tlb a }
    GenericInv hw2 := by
  intro ptF ptI oldRaw pageVa hw2
  have hpt_nr : ptF ≠ hw.rootFrame := hinv.pt_not_root index.val hidx hpde_p
  have hpt_ne_cr3 : EntryModel.isPae (E := E) = true → hw.cr3Frame ≠ ptF := by
    intro hp; have hv := (hinv.pae_cr3_valid hp).2
    by_cases hl : hw.eferLma = true
    · simp only [hl, ↓reduceIte] at hv; rw [hv.1]; exact ((hinv.pae_pml4_disjoint hp).2.2.2.2.2 index.val hidx hpde_p).1
    · simp only [hl, ↓reduceIte] at hv
      intro heq; rw [heq] at hv; have hk := hinv.kernel_not_pt index.val hidx hpde_p; rw [hv] at hk; cases hk
  have hrf2 : hw2.rootFrame = hw.rootFrame :=
    GenericHw.rootFrame_eq_of_cr3_ram hw hw2 rfl rfl rfl (fun hpe => by
      have hp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpe
      cases hw.eferLma <;> simp [hw2, hpt_ne_cr3 hp])
  have hram_root : ∀ i, hw2.ram hw.rootFrame i = hw.ram hw.rootFrame i := by
    intro i; simp [hw2, hpt_nr.symm]
  have hram_pd : ∀ (hp : EntryModel.isPae (E := E) = true) (k : Nat), k < 4 →
      ∀ i, hw2.ram (frame64 (hw.ram hw.rootFrame k)) i = hw.ram (frame64 (hw.ram hw.rootFrame k)) i := by
    intro hp k hk i
    have hne : ptF ≠ frame64 (hw.ram hw.rootFrame k) := hinv.pt_not_pd index.val k hidx hpde_p hp hk
    simp [hw2, hne.symm]
  have hupde : ∀ j, j < 786432 → userPde hw2 j = userPde hw j := by
    intro j hj; unfold userPde
    rw [hrf2]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte, hram_root]
    · simp only [↓reduceIte, hram_root]
      split_ifs
      · exact hram_pd hp (j / 262144) (by omega) _
      · rfl
  have hlpf : ∀ j, j < 786432 → leafPtFrame hw2 j = leafPtFrame hw j := by
    intro j hj; unfold leafPtFrame; rw [hupde j hj]
  have hor_frame : EntryModel.frameOf E (oldRaw ||| 0x2#64) = EntryModel.frameOf E oldRaw := by
    unfold EntryModel.frameOf EntryModel.addrMask
    cases EntryModel.isPae (E := E) <;> simp <;> bv_decide
  have hframe_eq : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw j) = true →
      EntryModel.frameOf E (hw2.ram (leafPtFrame hw2 j) (leafPtIdx E j)) =
      EntryModel.frameOf E (hw.ram (leafPtFrame hw j) (leafPtIdx E j)) := by
    intro j hj hpj; rw [hlpf j hj]; dsimp only [hw2]
    split_ifs with h
    · rcases h with ⟨h1, h2⟩; rw [h1, h2]; exact hor_frame
    · rfl
  have hwalk_eq : ∀ (va : BitVec 32) (acc : Access),
      (va.toNat < 3221225472 ∧ va.toNat / 4096 ≠ index.val) ∨
      (3221225472 ≤ va.toNat ∧ va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)) →
      hw2.hwWalk va acc = hw.hwWalk va acc := by
    intro va acc hcases
    have hpae2 : hw2.paeEnabled = hw.paeEnabled := rfl
    unfold GenericHw.hwWalk; rw [hpae2, hrf2]
    cases hp : EntryModel.isPae (E := E)
    · have hpae_f : hw.paeEnabled = false := by rw [← hp]; exact hinv.cr4_pae_matches
      simp only [hpae_f, Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
      rw [hram_root]
      set pde := BitVec.setWidth 32 (hw.ram hw.rootFrame (va >>> 22).toNat)
      by_cases hpr : present32 pde = true
      · simp only [hpr, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hne_pt : frame32 pde ≠ ptF ∨ (va >>> 12 &&& 0x3FF#32).toNat ≠ ptI := by
          rcases hcases with ⟨hlo, hne_idx⟩ | ⟨hge, hlt⟩
          · have hj : va.toNat / 4096 < 786432 := by omega
            have hidx0 : (va >>> 22).toNat = (va.toNat / 4096) / 1024 := by
              simp only [BitVec.toNat_ushiftRight]; omega
            have hidx1 : (va >>> 12 &&& 0x3FF#32).toNat = (va.toNat / 4096) % 1024 := by
              simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
              have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
                have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
              have hbv : (0x3FF#32).toNat = 1023 := rfl
              rw [hbv, h1023]; omega
            have hpde_j : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true := by
              unfold EntryModel.isPresent userPde; simp only [hp, Bool.false_eq_true, ↓reduceIte]
              rw [← hidx0]
              unfold present32 at hpr
              have hmask : ∀ x : BitVec 64, (BitVec.setWidth 32 x &&& 1#32 != 0#32) = true →
                  (x &&& 1#64 != 0#64) = true := by bv_decide
              exact hmask _ hpr
            have hfeq : frame32 pde = leafPtFrame hw (va.toNat / 4096) := by
              unfold leafPtFrame EntryModel.frameOf EntryModel.addrMask userPde
              simp only [hp, Bool.false_eq_true, ↓reduceIte, ← hidx0, pde, frame32]
              bv_decide
            have hieq : (va >>> 12 &&& 0x3FF#32).toNat = leafPtIdx E (va.toNat / 4096) := by
              unfold leafPtIdx EntryModel.epp; simp only [hp, Bool.false_eq_true, ↓reduceIte, hidx1]
            rw [hfeq, hieq]
            by_cases hfe : leafPtFrame hw (va.toNat / 4096) = ptF
            · right; intro hie
              exact hinv.pt_unique index.val (va.toNat / 4096) hidx hj hne_idx hpde_p hpde_j ⟨hfe, hie⟩
            · exact Or.inl hfe
          · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hlt
            have hidx0 : (va >>> 22).toNat = 768 := by simp only [BitVec.toNat_ushiftRight]; omega
            obtain ⟨_, _, hf768⟩ := hinv.legacy_root_self hp
            have : frame32 pde = hw.rootFrame := by simpa [pde, hidx0] using hf768
            rw [this]; exact Or.inl hpt_nr.symm
        have hram_pt : hw2.ram (frame32 pde) (va >>> 12 &&& 0x3FF#32).toNat =
            hw.ram (frame32 pde) (va >>> 12 &&& 0x3FF#32).toNat := by
          dsimp only [hw2]
          split_ifs with h
          · rcases hne_pt with h1 | h2
            · exact absurd h.1 h1
            · exact absurd h.2 h2
          · rfl
        rw [hram_pt]
      · simp only [hpr, Bool.not_false, ↓reduceIte]
    · have hpae_t : hw.paeEnabled = true := by rw [← hp]; exact hinv.cr4_pae_matches
      simp only [hpae_t, ↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem; dsimp only
      rw [hram_root]
      set pdpte := hw.ram hw.rootFrame (va >>> 30).toNat
      by_cases hcp0 : checkPerm64 pdpte acc = true
      · simp only [hcp0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hpd_ne : frame64 pdpte ≠ ptF := by
          rcases hcases with ⟨hlo, _⟩ | ⟨hge, hlt⟩
          · have h0lt3 : (va >>> 30).toNat < 3 := by simp only [BitVec.toNat_ushiftRight]; omega
            exact (hinv.pt_not_pd index.val _ hidx hpde_p hp (by omega)).symm
          · simp only [hp, ↓reduceIte] at hlt
            have h0eq3 : (va >>> 30).toNat = 3 := by simp only [BitVec.toNat_ushiftRight]; omega
            obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
            rw [show frame64 pdpte = hw.rootFrame by simpa [pdpte, h0eq3] using hf3]
            exact hpt_nr.symm
        have hram_pd_cur : hw2.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat =
            hw.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat := by
          simp [hw2, hpd_ne]
        rw [hram_pd_cur]
        set pde := hw.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat
        by_cases hcp1 : checkPerm64 pde acc = true
        · simp only [hcp1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hne_pt : frame64 pde ≠ ptF ∨ (va >>> 12 &&& 511#32).toNat ≠ ptI := by
            rcases hcases with ⟨hlo, hne_idx⟩ | ⟨hge, hlt⟩
            · have hj : va.toNat / 4096 < 786432 := by omega
              have hidx0 : (va >>> 30).toNat = (va.toNat / 4096) / 262144 := by
                simp only [BitVec.toNat_ushiftRight]; omega
              have hidx1 : (va >>> 21 &&& 511#32).toNat = ((va.toNat / 4096) / 512) % 512 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              have hidx2 : (va >>> 12 &&& 511#32).toNat = (va.toNat / 4096) % 512 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              have hp0 : present64 (hw.ram hw.rootFrame ((va.toNat / 4096) / 262144)) = true := by
                rw [← hidx0]
                unfold checkPerm64 at hcp0; unfold present64
                simp at hcp0 ⊢; exact hcp0.1
              have hpde_eq : pde = userPde hw (va.toNat / 4096) := by
                unfold userPde; simp only [hp, ↓reduceIte, hp0]
                dsimp only [pde, pdpte]; rw [hidx0, hidx1]
              have hpde_j : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true := by
                rw [← hpde_eq]; unfold EntryModel.isPresent
                unfold checkPerm64 at hcp1
                simp at hcp1 ⊢; exact hcp1.1
              have hfeq : frame64 pde = leafPtFrame hw (va.toNat / 4096) := by
                unfold leafPtFrame EntryModel.frameOf EntryModel.addrMask
                simp only [hp, ↓reduceIte, ← hpde_eq]; rfl
              have hieq : (va >>> 12 &&& 511#32).toNat = leafPtIdx E (va.toNat / 4096) := by
                unfold leafPtIdx EntryModel.epp; simp only [hp, ↓reduceIte, hidx2]
              rw [hfeq, hieq]
              by_cases hfe : leafPtFrame hw (va.toNat / 4096) = ptF
              · right; intro hie
                exact hinv.pt_unique index.val (va.toNat / 4096) hidx hj hne_idx hpde_p hpde_j ⟨hfe, hie⟩
              · exact Or.inl hfe
            · simp only [hp, ↓reduceIte] at hlt
              have h0eq3 : (va >>> 30).toNat = 3 := by simp only [BitVec.toNat_ushiftRight]; omega
              obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
              have hfp0 : frame64 pdpte = hw.rootFrame := by simpa [pdpte, h0eq3] using hf3
              have h1lt4 : (va >>> 21 &&& 511#32).toNat < 4 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              by_cases h1lt3 : (va >>> 21 &&& 511#32).toNat < 3
              · rw [show frame64 pde = frame64 (hw.ram hw.rootFrame (va >>> 21 &&& 511#32).toNat) by
                  dsimp only [pde]; rw [hfp0]]
                exact Or.inl (hinv.pt_not_pd index.val _ hidx hpde_p hp (by omega)).symm
              · have h1eq3 : (va >>> 21 &&& 511#32).toNat = 3 := by omega
                rw [show frame64 pde = hw.rootFrame by dsimp only [pde]; rw [hfp0, h1eq3]; exact hf3]
                exact Or.inl hpt_nr.symm
          have hram_pt : hw2.ram (frame64 pde) (va >>> 12 &&& 511#32).toNat =
              hw.ram (frame64 pde) (va >>> 12 &&& 511#32).toNat := by
            dsimp only [hw2]
            split_ifs with h
            · rcases hne_pt with h1 | h2
              · exact absurd h.1 h1
              · exact absurd h.2 h2
            · rfl
          rw [hram_pt]
        · simp only [hcp1, Bool.not_false, ↓reduceIte]
      · simp only [hcp0, Bool.not_false, ↓reduceIte]
  exact {
    walk_leaf_slot := fun idx acc hidx' hpde' hw_pde' hpdpt' hacc => by
      rw [hupde idx hidx'] at hpde' hw_pde'; rw [hlpf idx hidx']
      have hpdpt0 : EntryModel.isPae (E := E) = true →
          present64 (hw.ram hw.rootFrame (idx / 262144)) = true ∧
          (hw.ram hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
        intro hp; have := hpdpt' hp; rwa [hrf2, hram_root] at this
      have hwl := hinv.walk_leaf_slot idx acc hidx' hpde' hw_pde' hpdpt0 hacc
      have hwin : 3221225472 ≤ (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat ∧
          (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat <
            (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;>
          (simp only [BitVec.toNat_ofNat, ↓reduceIte, Bool.false_eq_true]; omega)
      have hwe := hwalk_eq _ acc (Or.inr hwin)
      have hpae_m : hw2.hwWalk (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
          walkMode E hw2.physMem hw2.rootFrame (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc := by
        unfold GenericHw.hwWalk walkMode
        have : hw2.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
        rw [this]
      have hpae_m0 : hw.hwWalk (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
          walkMode E hw.physMem hw.rootFrame (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc := by
        unfold GenericHw.hwWalk walkMode; rw [hinv.cr4_pae_matches]
      rw [← hpae_m, hwe, hpae_m0]; exact hwl
    ram_hi_zero := fun hp f i => by
      dsimp only [hw2]
      split_ifs
      · have h0 := hinv.ram_hi_zero hp ptF ptI
        have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
            ((x ||| 0x2#64) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by bv_decide
        exact hmask _ h0
      · exact hinv.ram_hi_zero hp f i
    pt_not_root := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj, hrf2]; exact hinv.pt_not_root j hj hpj
    pt_not_pd := fun j k hj hpj hp hk => by rw [hupde j hj] at hpj; rw [hlpf j hj, hrf2, hram_root]; exact hinv.pt_not_pd j k hj hpj hp hk
    pt_not_zero := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_not_zero j hj hpj
    pt_not_shared := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_not_shared j hj hpj
    pt_not_data := fun i j hi hj hpi hpj => by
      rw [hupde i hi] at hpi; rw [hupde j hj] at hpj
      rw [hlpf i hi, hframe_eq j hj hpj]; exact hinv.pt_not_data i j hi hj hpi hpj
    pt_unique := fun i j hi hj hne hpi hpj => by
      rw [hupde i hi] at hpi; rw [hupde j hj] at hpj
      rw [hlpf i hi, hlpf j hj]; exact hinv.pt_unique i j hi hj hne hpi hpj
    refs_lt_max := hinv.refs_lt_max
    root_not_zero := by rw [hrf2]; exact hinv.root_not_zero
    root_ne_null := by rw [hrf2]; exact hinv.root_ne_null
    pt_ne_null := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_ne_null j hj hpj
    root_not_shared := by rw [hrf2]; exact hinv.root_not_shared
    root_not_data := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hframe_eq j hj hpj, hrf2]; exact hinv.root_not_data j hj hpj
    legacy_root_self := fun hp => by rw [hrf2, hram_root]; exact hinv.legacy_root_self hp
    pae_root_self := fun hp => by rw [hrf2, hram_root]; exact hinv.pae_root_self hp
    pae_pd_not_root := fun hp k hk => by rw [hrf2, hram_root]; exact hinv.pae_pd_not_root hp k hk
    pae_phys_bits := fun hp => by
      obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
      exact ⟨h1, h2, fun k hk => by rw [hrf2, hram_root]; exact h3 k hk⟩
    cr4_pae_matches := hinv.cr4_pae_matches
    cr0_pg_on := hinv.cr0_pg_on
    tlb_coherent := fun va acc frame perms htlb => by
      dsimp only [hw2] at htlb
      have hmask_idem : ((BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) &&& 0xFFFF_FFFF_FFFF_F000#64) =
          (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) := by bv_decide
      rw [hmask_idem] at htlb
      by_cases heq : (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa
      · simp only [heq, ↓reduceIte] at htlb; exact absurd htlb (by simp)
      · simp only [heq, ↓reduceIte] at htlb
        rw [hinv.tlb_coherent va acc frame perms htlb]
        have hmask_nat : (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat = (va.toNat / 4096) * 4096 := by
          have h : ∀ x : BitVec 32,
              (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64).toNat = (x.toNat / 4096) * 4096 := by
            intro x
            have h1 : (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) =
                BitVec.setWidth 64 ((x >>> 12) <<< 12) := by bv_decide
            rw [h1, BitVec.toNat_setWidth, BitVec.toNat_shiftLeft, BitVec.toNat_ushiftRight]
            have hlt : (x.toNat / 4096) * 4096 < 2 ^ 32 := by have := x.isLt; omega
            have hlt64 : (x.toNat / 4096) * 4096 < 2 ^ 64 :=
              Nat.lt_of_lt_of_le hlt (Nat.pow_le_pow_right (by omega) (by omega))
            have hsh : x.toNat >>> 12 = x.toNat / 4096 := Nat.shiftRight_eq_div_pow _ 12
            have hshl : (x.toNat / 4096) <<< 12 = (x.toNat / 4096) * 4096 := Nat.shiftLeft_eq _ 12
            rw [hsh, hshl, Nat.mod_eq_of_lt hlt, Nat.mod_eq_of_lt hlt64]
          exact h va
        by_cases hlo : va.toNat < 3221225472
        · have hne_idx : va.toNat / 4096 ≠ index.val := by
            intro hq; apply heq; apply BitVec.eq_of_toNat_eq
            rw [hmask_nat, hq]; dsimp only [pageVa]; rw [BitVec.toNat_ofNat]
            have hlt : index.val * 4096 < 2 ^ 64 :=
              Nat.lt_of_lt_of_le (by omega : index.val * 4096 < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
            exact (Nat.mod_eq_of_lt hlt).symm
          exact (hwalk_eq va acc (Or.inl ⟨hlo, hne_idx⟩)).symm
        · by_cases hlt_hi : va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)
          · exact (hwalk_eq va acc (Or.inr ⟨by omega, hlt_hi⟩)).symm
          · have hge_mask : (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤
                (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat := by
              rw [hmask_nat]; cases hp : EntryModel.isPae (E := E) <;> simp only [hp, ↓reduceIte, Bool.false_eq_true] at hlt_hi ⊢ <;> omega
            rw [htlb_kern _ hge_mask] at htlb; exact absurd htlb (by simp)
    kernel_not_root := by rw [hrf2]; exact hinv.kernel_not_root
    kernel_not_pt := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.kernel_not_pt j hj hpj
    kernel_not_data := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hframe_eq j hj hpj]; exact hinv.kernel_not_data j hj hpj
    pae_pml4_mapped := fun hp => by rw [hrf2, hram_root]; exact hinv.pae_pml4_mapped hp
    pae_pml4_disjoint := fun hp => by
      dsimp only; rw [hrf2, hram_root]
      obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
      exact ⟨h1, h2, h3, h4,
             fun k hk hpk => by rw [hram_root] at hpk ⊢; exact h5 k hk hpk,
             fun j hj hpj => by
               rw [hupde j hj] at hpj
               have hfj := hframe_eq j hj hpj
               rw [hlpf j hj] at hfj ⊢
               rw [hfj]; exact h6 j hj hpj⟩
    pae_cr3_valid := fun hp => by
      have hv := hinv.pae_cr3_valid hp
      have hcr3f : hw2.cr3Frame = hw.cr3Frame := rfl
      rw [hcr3f, hrf2, hram_root 6]
      refine ⟨hv.1, ?_⟩
      rw [show hw2.eferLma = hw.eferLma from rfl]
      by_cases hl : hw.eferLma = true
      · simp only [hl, ↓reduceIte] at hv ⊢
        have hram0 : hw2.ram hw.cr3Frame 0 = hw.ram hw.cr3Frame 0 := by dsimp only [hw2]; simp [hpt_ne_cr3 hp]
        rw [hram_root 5, hram0]; exact hv.2
      · simp only [hl, ↓reduceIte] at hv ⊢; exact hv.2 }

/-- **Concrete Guest `#PF` Resolution (`dispatch.dispatch`, ZERO Callbacks, ZERO `sorry`,
    BOTH `Mode32` & `Mode64` Guests, ALL 3 Paging Modes, ARBITRARY `kernel_generation`)**:
    When a guest `#PF` hits a low user page (`65536 ≤ faultAddr < 3221225472`, no reserved bit,
    write fault on a unique-owner COW-owned present user page), `try_handle_page_fault` dispatches
    to `live_paging.handle_low_pf` → `page_fault.handle_low_pf_guarded` → `resolve_low_pf_core` →
    `cow_leaf` + `invlpg`, promotes the leaf PTE to writable while preserving `GenericInv` &
    `absGenericHw`, and `dispatch.dispatch` resumes Ring 3 at the exact same `RIP`! -/
theorem dispatch_guest_pf_resolved_concrete {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool)
    (req : arch_x86_core.call.Request E)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
    (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
    (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
    (hfault_depth0 : ctx.state.supply.core.fault_depth = 0#usize)
    (hguest_cs : (regs.frame.cs.bv &&& 3#64) = 3#64)
    (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hmode_regs :
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32) ∨
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
    (hvalid : ∀ c : arch_x86_core.core_state.Core (GenericHw E),
      arch_x86_core.segments.validate_guest_exit (GenericHw.hardwareInst E) c regs =
        ok (core.result.Result.Ok (), c, regs))
    (hnorsvd : (regs.err_code &&& 8#u64) = 0#u64)
    (hwrite : (regs.err_code &&& 2#u64) ≠ 0#u64)
    (hnoif : EntryModel.isPae (E := E) = true → (regs.err_code &&& 16#u64) = 0#u64)
    (hlo : 65536 ≤ ctx.hw.cr2.val)
    (hhi : ctx.hw.cr2.val < 3221225472)
    (hpde0_p : EntryModel.isPresent (userPde ctx.hw 0) = true)
    (hpde0_w : (userPde ctx.hw 0 &&& 0x2#64) ≠ 0#64)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw (ctx.hw.cr2.val / 4096)) = true)
    (hpde_w : (userPde ctx.hw (ctx.hw.cr2.val / 4096) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      (present64 (ctx.hw.ram ctx.hw.rootFrame 0) = true ∧ (ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x2#64) ≠ 0#64) ∧
      (present64 (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144)) = true ∧
       (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144) &&& 0x2#64) ≠ 0#64))
    (hleaf_cow :
      let raw := ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))
      EntryModel.isPresent raw = true ∧ (raw &&& 0x2#64) = 0#64 ∧ (raw &&& 0x4#64) ≠ 0#64 ∧
      (raw &&& 0x200#64) = 0#64 ∧ (raw &&& 0x800#64) = 0#64 ∧
      ctx.hw.refs (EntryModel.frameOf E raw) = 1)
    (htlb_kern : ∀ a : BitVec 64,
      (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → ctx.hw.tlb a = none) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide req =
        ok (wide, ctx', regs', req) ∧
      regs'.frame.rip = regs.frame.rip ∧
      GenericInv ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw := by
  exact dispatch_guest_pf_resolved_refines ctx regs wide req hinv hkroot hwide hpf hcan
    hguest_cs hno_vm hmode_regs hvalid
    (fun c addr leg hinv_c habs_c hmode_c hsup_c hcr2_c hfa_c hrefs_c hupde_c hpte_c hpdpt_c htlb_c _ => by
      -- Step 1: `addr = ctx.hw.cr2` (since `ctx.hw.cr2 < 3221225472 < 2^32`)
      have haddr_eq : addr = ctx.hw.cr2 := by
        unfold arch_x86_core.cpu.fault_address at hfa_c
        cases hcm : isCompat c.state.paging.mode
        · simp only [hcm, Bool.false_eq_true, ↓reduceIte, GenericHw.x86Inst, Std.bind_ok,
                     hcr2_c, Result.ok.injEq] at hfa_c
          rw [← hfa_c]; apply UScalar.eq_of_val_eq
          unfold core.convert.num.FromU64U32.from
          change (BitVec.setWidth 64 (UScalar.cast .U32 ctx.hw.cr2).bv).toNat = ctx.hw.cr2.val
          rw [BitVec.toNat_setWidth]
          change (UScalar.cast .U32 ctx.hw.cr2).val % 2 ^ 64 = ctx.hw.cr2.val
          rw [UScalar.cast_val_eq]; simp only [UScalarTy.numBits]
          have hlt32 : ctx.hw.cr2.val < 2 ^ 32 := by omega
          have hlt64 : ctx.hw.cr2.val < 2 ^ 64 := Nat.lt_of_lt_of_le hlt32 (Nat.pow_le_pow_right (by omega) (by omega))
          rw [Nat.mod_eq_of_lt hlt32, Nat.mod_eq_of_lt hlt64]
        · simp only [hcm, ↓reduceIte, GenericHw.x86Inst, hcr2_c, Result.ok.injEq] at hfa_c
          exact hfa_c.symm
      subst haddr_eq
      -- Step 2: `try_handle_page_fault` → `live_paging.handle_low_pf`
      have hdisp := try_handle_page_fault_dispatches_low (GenericHw.hardwareInst E) EntryModel.inst
        c ctx.hw.cr2 regs.err_code leg () () rfl rfl hnorsvd hlo (by omega)
      -- Step 3: Compute `index = (UScalar.cast .Usize ctx.hw.cr2) / 4096`
      let addr_u : Std.Usize := UScalar.cast .Usize ctx.hw.cr2
      have haddr_u_val : addr_u.val = ctx.hw.cr2.val := by
        simp only [addr_u, UScalar.cast_val_eq]
        have hlt_u : ctx.hw.cr2.val < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        exact Nat.mod_eq_of_lt hlt_u
      let index : Std.Usize := ⟨BitVec.ofNat _ (ctx.hw.cr2.val / 4096)⟩
      have hidx_val : index.val = ctx.hw.cr2.val / 4096 := by
        have hlt_u : ctx.hw.cr2.val / 4096 < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        change (ctx.hw.cr2.val / 4096) % 2 ^ UScalarTy.Usize.numBits = ctx.hw.cr2.val / 4096
        exact Nat.mod_eq_of_lt hlt_u
      have hidx_lt : index.val < 786432 := by rw [hidx_val]; omega
      have hdiv_idx : (addr_u / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok index := by
        unfold arch_x86_core.arch_abi.PAGE_SIZE; simp only [HDiv.hDiv, UScalar.div]
        have hne : ((4096#usize).bv != 0) = true := by decide
        simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
        change addr_u.val / (4096#usize).val = index.val
        have h4096 : (4096#usize).val = 4096 := rfl
        rw [haddr_u_val, h4096, hidx_val]
      -- Step 4: `physical_page_in c.hw 0#usize`
      have hpde0_p_c : EntryModel.isPresent (userPde c.hw 0) = true := by rw [hupde_c 0 (by omega)]; exact hpde0_p
      have hpde0_w_c : (userPde c.hw 0 &&& 0x2#64) ≠ 0#64 := by rw [hupde_c 0 (by omega)]; exact hpde0_w
      have hpdpt0_c : EntryModel.isPae (E := E) = true →
          present64 (c.hw.ram c.hw.rootFrame 0) = true ∧ (c.hw.ram c.hw.rootFrame 0 &&& 0x2#64) ≠ 0#64 := by
        intro hp; obtain ⟨h1, h2, _⟩ := hpdpt_c hp 0 (by omega); rw [h1, h2]; exact (hpdpt_pw hp).1
      have hload0 := load_leaf_entry_generic c.hw 0#usize hinv_c (by change 0 < 786432; omega)
        (by simpa using hpde0_p_c) (by simpa using hpde0_w_c) (by simpa using hpdpt0_c)
      have hzpage : ∃ znum : Std.U64,
          arch_x86_core.live_paging.physical_page_in EntryModel.inst (GenericHw.hardwareInst E) c.hw 0#usize = ok znum := by
        unfold arch_x86_core.live_paging.physical_page_in arch_x86_core.arch_abi.PAGE_SIZE
        have hdiv0 : (0#usize / 4096#usize : Result Std.Usize) = ok 0#usize := by
          simp only [HDiv.hDiv, UScalar.div]
          have hne : ((4096#usize).bv != 0) = true := by decide
          simp only [hne, ↓reduceIte]; rfl
        rw [hdiv0, Std.bind_ok, hload0, Std.bind_ok, EntryModel.page_eq]; exact ⟨_, rfl⟩
      rcases hzpage with ⟨znum, hznum⟩
      -- Step 5: `fault_enter` and `fault_exit`
      have hfd0_c : c.state.supply.core.fault_depth = 0#usize := by rw [hsup_c]; exact hfault_depth0
      have hcan_c : arch_x86_core.arch_ring0.SupplyCore.can_fault c.state.supply.core = ok true := by
        rw [hsup_c]; exact hcan
      let sc_in : arch_x86_core.arch_ring0.SupplyCore :=
        { c.state.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize }
      have hfenter : arch_x86_core.arch_ring0.SupplyCore.fault_enter c.state.supply.core = ok sc_in := by
        unfold arch_x86_core.arch_ring0.SupplyCore.fault_enter
        have hadd01 : (0#usize + 1#usize : Result Std.Usize) = ok 1#usize := by
          simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
          split_ifs with h
          · rfl
          · exfalso; apply h; rw [decide_eq_true_eq]
            change (0#usize).val + (1#usize).val < 2 ^ UScalarTy.Usize.numBits
            have h0 : (0#usize).val = 0 := rfl; have h1 : (1#usize).val = 1 := rfl
            rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb, h0, h1]; decide)
        simp only [hfd0_c, ↓reduceIte, Std.bind_ok, hadd01]; rfl
      let c_in : arch_x86_core.core_state.Core (GenericHw E) :=
        { c with state := { c.state with supply := { core := sc_in } } }
      have hav : arch_x86_core.arch_ring0.PageSupply.page_available c_in.state.supply c_in.state.input = ok true := by
        unfold arch_x86_core.arch_ring0.PageSupply.page_available arch_x86_core.arch_ring0.ReserveCore.is_empty
        have hne10 : ((1#usize) != 0#usize) = true := by decide
        dsimp only [c_in, sc_in]; simp only [hne10, ↓reduceIte, Std.bind_ok]
        unfold arch_x86_core.arch_ring0.SupplyCore.can_fault arch_x86_core.arch_ring0.ReserveCore.len
               arch_x86_core.arch_abi.page_supply.FAULT_PAGES at hcan_c
        have hne00 : ((0#usize) != 0#usize) = false := by decide
        simp only [hfd0_c, hne00, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, Result.ok.injEq, decide_eq_true_eq] at hcan_c
        have hge6 : (UScalar.cast .Usize c.state.supply.core.reserve.count : Std.Usize).val ≥ 6 := hcan_c
        have hcnt_ne0 : c.state.supply.core.reserve.count ≠ 0#u64 := by
          intro h0; rw [h0] at hge6; simp [UScalar.cast_val_eq] at hge6
        simp [hcnt_ne0]
      -- Step 6: `prepare_tables` + `cow_leaf_unique_refines_generic` + `resolve_low_pf_cow_resolves`
      have hpde_p_c : EntryModel.isPresent (userPde c.hw index.val) = true := by
        rw [hidx_val, hupde_c _ (by omega)]; exact hpde_p
      have hpde_w_c : (userPde c.hw index.val &&& 0x2#64) ≠ 0#64 := by
        rw [hidx_val, hupde_c _ (by omega)]; exact hpde_w
      have hpdpt_idx_c : EntryModel.isPae (E := E) = true →
          present64 (c.hw.ram c.hw.rootFrame (index.val / 262144)) = true ∧
          (c.hw.ram c.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 := by
        intro hp; rw [hidx_val]
        obtain ⟨h1, h2, _⟩ := hpdpt_c hp ((ctx.hw.cr2.val / 4096) / 262144) (by omega)
        rw [h1, h2]; exact (hpdpt_pw hp).2
      have hprep := prepare_tables_present_writable_generic c_in index znum hinv_c hidx_lt hpde_p_c hpde_w_c hpdpt_idx_c
      have hload_idx := load_leaf_entry_generic c_in.hw index hinv_c hidx_lt hpde_p_c hpde_w_c hpdpt_idx_c
      have hraw_eq : c.hw.ram (leafPtFrame c.hw index.val) (leafPtIdx E index.val) =
          ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096)) := by
        rw [hidx_val]; exact hpte_c _ (by omega) hpde_p
      rcases hleaf_cow with ⟨hraw_p, hraw_nw, hraw_u, hraw_ro, hraw_for, hraw_refs⟩
      set oldRaw := c.hw.ram (leafPtFrame c.hw index.val) (leafPtIdx E index.val)
      have htoRaw_old : EntryModel.toRaw (EntryModel.ofRaw (E := E) oldRaw) = oldRaw := by
        rw [EntryModel.toRaw_ofRaw]
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          have hhi0 := hinv_c.ram_hi_zero hp (leafPtFrame c.hw index.val) (leafPtIdx E index.val)
          have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
              (x &&& 0xFFFF_FFFF#64) = x := by bv_decide
          exact hmask _ hhi0
        · rfl
      have hcow_pair := cow_leaf_unique_refines_generic c_in index hinv_c hidx_lt hpde_p_c hpde_w_c hpdpt_idx_c
        (by change EntryModel.isPresent oldRaw = true; rw [hraw_eq]; exact hraw_p)
        (by change (oldRaw &&& 0x200#64) = 0#64; rw [hraw_eq]; exact hraw_ro)
        (by change (oldRaw &&& 0x800#64) = 0#64; rw [hraw_eq]; exact hraw_for)
        (by change c.hw.refs (EntryModel.frameOf E oldRaw) = 1; rw [hrefs_c, hraw_eq]; exact hraw_refs)
      let va_u : Std.Usize := ⟨BitVec.ofNat _ (index.val * 4096)⟩
      have hva_u_val : va_u.val = index.val * 4096 := by
        have hlt_u : index.val * 4096 < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        change (index.val * 4096) % 2 ^ UScalarTy.Usize.numBits = index.val * 4096
        exact Nat.mod_eq_of_lt hlt_u
      have hmul_va : (index * arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok va_u := by
        unfold arch_x86_core.arch_abi.PAGE_SIZE
        simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
        have h4096 : (4096#usize).val = 4096 := rfl
        split_ifs with h
        · dsimp only; congr 1; apply UScalar.eq_of_val_eq
          change index.val * (4096#usize).val = va_u.val; rw [h4096, hva_u_val]
        · exfalso; apply h; rw [decide_eq_true_eq]
          change index.val * (4096#usize).val < 2 ^ UScalarTy.Usize.numBits
          rw [h4096]; rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
      let pageVa : BitVec 64 := BitVec.ofNat 64 (index.val * 4096)
      have hpageVa_eq : (BitVec.setWidth 64 va_u.bv &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa := by
        apply BitVec.eq_of_toNat_eq
        have h1 : (BitVec.setWidth 64 va_u.bv).toNat = index.val * 4096 := by
          rw [BitVec.toNat_setWidth]
          have hlt64 : index.val * 4096 < 2 ^ 64 :=
            Nat.lt_of_lt_of_le (by omega : index.val * 4096 < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
          change va_u.val % 2 ^ 64 = index.val * 4096
          rw [hva_u_val, Nat.mod_eq_of_lt hlt64]
        have h2 : BitVec.setWidth 64 va_u.bv = pageVa := by
          apply BitVec.eq_of_toNat_eq; rw [h1]; dsimp only [pageVa]; rw [BitVec.toNat_ofNat]
          have hlt64 : index.val * 4096 < 2 ^ 64 :=
            Nat.lt_of_lt_of_le (by omega : index.val * 4096 < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
          exact (Nat.mod_eq_of_lt hlt64).symm
        rw [h2]; dsimp only [pageVa]
        have hbv_mul : BitVec.ofNat 64 (index.val * 4096) &&& 0xFFFF_FFFF_FFFF_F000#64 =
            BitVec.ofNat 64 (index.val * 4096) := by
          have : BitVec.ofNat 64 (index.val * 4096) = BitVec.ofNat 64 index.val <<< 12 := by
            apply BitVec.eq_of_toNat_eq
            rw [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, BitVec.toNat_ofNat, Nat.shiftLeft_eq]
            have hlt1 : index.val < 2 ^ 64 :=
              Nat.lt_of_lt_of_le (by omega : index.val < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
            rw [Nat.mod_eq_of_lt hlt1]
          rw [this]; bv_decide
        rw [hbv_mul]
      let hw1 : GenericHw E :=
        { c.hw with ram := fun f i => if f = leafPtFrame c.hw index.val ∧ i = leafPtIdx E index.val
                                      then oldRaw ||| 0x2#64 else c.hw.ram f i }
      let hw2 : GenericHw E :=
        { hw1 with tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa then none else hw1.tlb a }
      have hinv1 : (GenericHw.hardwareInst E).X86Inst.invlpg hw1 va_u = ok hw2 := by
        simp only [GenericHw.hardwareInst, GenericHw.x86Inst, hpageVa_eq]; rfl
      have hinv2 : (GenericHw.hardwareInst E).X86Inst.invlpg hw2 va_u = ok hw2 := by
        simp only [GenericHw.hardwareInst, GenericHw.x86Inst, hpageVa_eq]; congr 1
        dsimp only [hw2]; congr 1; funext a; split_ifs <;> rfl
      have hpres_e : (EntryModel.inst (E := E)).present (EntryModel.ofRaw oldRaw) = ok true := by
        rw [EntryModel.present_def]
        unfold arch_x86_core.paging.Entry.present.default
        have hfp : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
          unfold arch_x86_core.paging.flags.PRESENT; rfl
        rw [EntryModel.raw_eq, htoRaw_old, Std.bind_ok, hfp, Std.bind_ok]
        have hne : ((⟨oldRaw⟩ : Std.U64) &&& 1#u64) ≠ 0#u64 := by
          intro h0; unfold EntryModel.isPresent at hraw_p
          have hb0 : (oldRaw &&& 1#64) = 0#64 := congrArg UScalar.bv h0
          rw [hraw_eq] at hb0; simp [hb0] at hraw_p
        have hne_b : ((⟨oldRaw⟩ : Std.U64) &&& 1#u64 != 0#u64) = true := by simp [hne]
        simp [lift, hne_b]
      have hraw_e : (EntryModel.inst (E := E)).raw (EntryModel.ofRaw oldRaw) = ok ⟨oldRaw⟩ := by
        rw [EntryModel.raw_eq, htoRaw_old]
      have hnw_e : (EntryModel.inst (E := E)).hw_writable (EntryModel.ofRaw oldRaw) = ok false := by
        rw [EntryModel.hw_writable_def]
        unfold arch_x86_core.paging.Entry.hw_writable.default
        have hfrw : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
          unfold arch_x86_core.paging.flags.READ_WRITE; rfl
        rw [EntryModel.raw_eq, htoRaw_old, Std.bind_ok, hfrw, Std.bind_ok]
        have hz : ((⟨oldRaw⟩ : Std.U64) &&& 2#u64) = 0#u64 := by
          apply UScalar.eq_of_val_eq; change (oldRaw &&& 2#64).toNat = 0; rw [hraw_eq, hraw_nw]; rfl
        have hz_b : ((⟨oldRaw⟩ : Std.U64) &&& 2#u64 != 0#u64) = false := by simp [hz]
        simp [lift, hz_b]
      have huser_u : ((⟨oldRaw⟩ : Std.U64) &&& 4#u64) ≠ 0#u64 := by
        intro h0; apply hraw_u
        have := congrArg UScalar.bv h0; simpa [hraw_eq] using this
      have hro_u : ((⟨oldRaw⟩ : Std.U64) &&& 512#u64) = 0#u64 := by
        apply UScalar.eq_of_val_eq; change (oldRaw &&& 0x200#64).toNat = 0; rw [hraw_eq, hraw_ro]; rfl
      have hleaf_lt : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX := by
        unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
        change index.val < (786432#usize).val; have : (786432#usize).val = 786432 := rfl; omega
      have hres_core := CoreRefinement.resolve_low_pf_cow_resolves EntryModel.inst (GenericHw.hardwareInst E)
        c_in c_in { c_in with hw := hw1 } index arch_x86_core.arch_abi.PAGE_SIZE va_u
        regs.err_code leg znum (EntryModel.ofRaw oldRaw) ⟨oldRaw⟩ (EntryModel.isPae (E := E)) hw2 hw2
        hprep hload_idx hpres_e hraw_e huser_u EntryModel.is_pae_eq hnoif hwrite hro_u hnw_e
        hav hleaf_lt hcow_pair.1 rfl hmul_va hinv1 hinv2
      -- Step 7: `fault_exit`
      let sc_out : arch_x86_core.arch_ring0.SupplyCore :=
        { sc_in with fault_depth := 0#usize, fault_pages_peak := sc_in.fault_pages_peak }
      have hfexit : arch_x86_core.arch_ring0.SupplyCore.fault_exit sc_in = ok sc_out := by
        unfold arch_x86_core.arch_ring0.SupplyCore.fault_exit arch_x86_core.arch_abi.page_supply.FAULT_PAGES
        have hsub11 : (1#usize - 1#usize : Result Std.Usize) = ok 0#usize := by
          simp only [HSub.hSub, Sub.sub, UScalar.sub]
          split_ifs with h
          · exfalso; omega
          · rfl
        have h0_le6 : (0#usize <= 6#usize) = true := by decide
        dsimp only [sc_in, sc_out]
        simp only [hsub11, Std.bind_ok, ↓reduceIte, massert, h0_le6]
        split_ifs with hgt
        · exfalso; change (0#usize).val > c.state.supply.core.fault_pages_peak.val at hgt
          have : (0#usize).val = 0 := rfl; omega
        · simp only [Std.bind_ok]
      have hcan_out : arch_x86_core.arch_ring0.SupplyCore.can_fault sc_out = ok true := by
        unfold arch_x86_core.arch_ring0.SupplyCore.can_fault at hcan_c ⊢
        rw [hfd0_c] at hcan_c
        exact hcan_c
      -- Step 8: `GenericInv hw2` and `absGenericHw hw2 = absGenericHw c.hw`
      have htlb_kern_c : ∀ a : BitVec 64,
          (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → c.hw.tlb a = none := by
        intro a ha; rcases htlb_c a with h | h
        · exact h
        · rw [h]; exact htlb_kern a ha
      have hinv_hw2 : GenericInv hw2 :=
        cow_unique_invlpg_preserves_inv c.hw index hinv_c hidx_lt hpde_p_c htlb_kern_c
      have habs_hw2 : absGenericHw hw2 = absGenericHw c.hw := hcow_pair.2
      refine ⟨{ hw := hw2, state := { c.state with supply := { core := sc_out } } }, ?_, hinv_hw2, habs_hw2, rfl, hcan_out⟩
      rw [hdisp]
      unfold arch_x86_core.live_paging.handle_low_pf arch_x86_core.page_fault.handle_low_pf_guarded
      have hzp : (GenericHw.hardwareInst E).zero_page = ok 0#usize := rfl
      rw [hdiv_idx, Std.bind_ok, hzp, Std.bind_ok, hznum, Std.bind_ok, hfenter, Std.bind_ok]
      have hres_core' : arch_x86_core.page_fault.resolve_low_pf_core EntryModel.inst (GenericHw.hardwareInst E)
          c_in index regs.err_code leg znum = ok (true, { c_in with hw := hw2 }) := hres_core
      rw [hres_core', Std.bind_ok]
      simp [c_in, hfexit])

-- ============================================================================
-- 5. Shared-COW Guest `#PF` (`refs > 1`): Allocate + Copy + Remap + `invlpg`
-- ============================================================================

private lemma bv_shared_cow_helpers :
    (∀ (x np : BitVec 64), (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 → np < 0x10_0000#64 →
      ((((x &&& ~~~0x0000_0000_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&&
        0xFFFF_FFFF_0000_0000#64) = 0#64) ∧
    (∀ (x np : BitVec 64), np < 0x10_0000#64 →
      ((((((x &&& ~~~0x0000_0000_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&&
        0x0000_0000_FFFF_F000#64) >>> 12)) = np) ∧
    (∀ (x np : BitVec 64), np < 0x100_0000_0000#64 →
      ((((((x &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&&
        0x000F_FFFF_FFFF_F000#64) >>> 12)) = np) ∧
    (∀ (x : BitVec 64), (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 → (x &&& 0xFFFF_FFFF#64) = x) ∧
    (∀ (va : BitVec 32),
      ((BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) &&& 0xFFFF_FFFF_FFFF_F000#64) =
      (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64)) ∧
    (∀ (va : BitVec 32),
      (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = BitVec.setWidth 64 ((va >>> 12) <<< 12)) ∧
    (∀ (x : BitVec 64), ((BitVec.setWidth 32 x &&& 1#32) != 0#32) = true → ((x &&& 1#64) != 0#64) = true) ∧
    (∀ (x : BitVec 64), frame32 (BitVec.setWidth 32 x) = ((x &&& 0x0000_0000_FFFF_F000#64) >>> 12)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> (try unfold frame32) <;> bv_decide

/-- Copying frame `oldF` into a fresh frame `newF` (disjoint from all page tables, `zeroFrame`,
    shared frames, data frames, `kernelFrames`, and `pml4`) preserves `GenericInv`. -/
theorem copy_frame_preserves_inv {E : Type} [EntryModel E]
    (hw : GenericHw E) (oldF newF : BitVec 64)
    (hinv : GenericInv hw)
    (hnew_ne_root : newF ≠ hw.rootFrame)
    (hnew_ne_pd : ∀ k, EntryModel.isPae (E := E) = true → k < 4 → newF ≠ frame64 (hw.ram hw.rootFrame k))
    (hnew_ne_pt : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw j) = true → newF ≠ leafPtFrame hw j)
    (hnew_not_data : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw j) = true →
      EntryModel.frameOf E (hw.ram (leafPtFrame hw j) (leafPtIdx E j)) ≠ newF)
    (hnew_ne_cr3 : EntryModel.isPae (E := E) = true → newF ≠ hw.cr3Frame)
    (htlb_kern : ∀ a : BitVec 64,
      (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → hw.tlb a = none) :
    GenericInv ({ hw with ram := fun f i => if f = newF then hw.ram oldF i else hw.ram f i } : GenericHw E) := by
  let hw1 : GenericHw E := { hw with ram := fun f i => if f = newF then hw.ram oldF i else hw.ram f i }
  have hrf1 : hw1.rootFrame = hw.rootFrame :=
    GenericHw.rootFrame_update_ram hw _ (fun hpe => by
      have hp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpe
      cases hw.eferLma <;> simp [(hnew_ne_cr3 hp).symm])
  have hram_root : hw1.ram hw.rootFrame = hw.ram hw.rootFrame := by
    funext i; dsimp only [hw1]; simp [hnew_ne_root.symm]
  have hram_pd : ∀ k, EntryModel.isPae (E := E) = true → k < 4 →
      hw1.ram (frame64 (hw.ram hw.rootFrame k)) = hw.ram (frame64 (hw.ram hw.rootFrame k)) := by
    intro k hp hk; funext i; dsimp only [hw1]; simp [(hnew_ne_pd k hp hk).symm]
  have hupde : ∀ j, j < 786432 → userPde hw1 j = userPde hw j := by
    intro j hj; unfold userPde; rw [hrf1]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact congrFun hram_root _
    · simp only [↓reduceIte]
      have hr : hw1.ram hw.rootFrame (j / 262144) = hw.ram hw.rootFrame (j / 262144) := congrFun hram_root _
      rw [hr]
      split_ifs
      · exact congrFun (hram_pd (j / 262144) hp (by omega)) _
      · rfl
  have hlpf : ∀ j, j < 786432 → leafPtFrame hw1 j = leafPtFrame hw j := by
    intro j hj; unfold leafPtFrame; rw [hupde j hj]
  have hram_pt : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw j) = true →
      hw1.ram (leafPtFrame hw j) = hw.ram (leafPtFrame hw j) := by
    intro j hj hpj; funext i; dsimp only [hw1]; simp [(hnew_ne_pt j hj hpj).symm]
  have hwalk_eq : ∀ (va : BitVec 32) (acc : Access),
      (va.toNat < 3221225472 ∨
       (3221225472 ≤ va.toNat ∧ va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776))) →
      hw1.hwWalk va acc = hw.hwWalk va acc := by
    intro va acc hcases
    unfold GenericHw.hwWalk
    have hpae_eq : hw1.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
    have hpae_eq0 : hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
    rw [hpae_eq, hpae_eq0]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
      rw [hrf1, congrFun hram_root _]
      set pde32 := BitVec.setWidth 32 (hw.ram hw.rootFrame (va >>> 22).toNat)
      by_cases hp0 : present32 pde32 = true
      · simp only [hp0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hne_pt : frame32 pde32 ≠ newF := by
          rcases hcases with hlo | ⟨hge, hlt⟩
          · have hj : va.toNat / 4096 < 786432 := by omega
            have hidx0 : (va >>> 22).toNat = (va.toNat / 4096) / 1024 := by
              simp only [BitVec.toNat_ushiftRight]; omega
            have hpde_j : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true := by
              unfold userPde EntryModel.isPresent; simp only [hp, Bool.false_eq_true, ↓reduceIte, ← hidx0]
              unfold present32 at hp0; simp only [pde32] at hp0
              exact bv_shared_cow_helpers.2.2.2.2.2.2.1 _ hp0
            have hfeq : frame32 pde32 = leafPtFrame hw (va.toNat / 4096) := by
              unfold leafPtFrame userPde EntryModel.frameOf EntryModel.addrMask
              simp only [hp, Bool.false_eq_true, ↓reduceIte, ← hidx0, pde32]
              exact bv_shared_cow_helpers.2.2.2.2.2.2.2 _
            rw [hfeq]; exact (hnew_ne_pt _ hj hpde_j).symm
          · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hlt
            have hidx0 : (va >>> 22).toNat = 768 := by simp only [BitVec.toNat_ushiftRight]; omega
            obtain ⟨_, _, hf768⟩ := hinv.legacy_root_self hp
            have hfeq : frame32 pde32 = hw.rootFrame := by
              dsimp only [pde32]; rw [hidx0]; exact hf768
            rw [hfeq]; exact hnew_ne_root.symm
        have hram_pt_va : hw1.ram (frame32 pde32) (va >>> 12 &&& 0x3FF#32).toNat =
            hw.ram (frame32 pde32) (va >>> 12 &&& 0x3FF#32).toNat := by
          dsimp only [hw1]; exact ite_eq_right (fun h => absurd h hne_pt)
        rw [hram_pt_va]
      · simp only [hp0, Bool.not_false, ↓reduceIte]
    · simp only [↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem; dsimp only
      rw [hrf1, congrFun hram_root _]
      set pdpte := hw.ram hw.rootFrame (va >>> 30).toNat
      by_cases hcp0 : checkPerm64 pdpte acc = true
      · simp only [hcp0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have h0lt4 : (va >>> 30).toNat < 4 := by
          simp only [BitVec.toNat_ushiftRight]; have := va.isLt; omega
        have hram_pd_va : hw1.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat =
            hw.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat := by
          dsimp only [hw1]; exact ite_eq_right (fun h => absurd h (hnew_ne_pd _ hp h0lt4).symm)
        rw [hram_pd_va]
        set pde := hw.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat
        by_cases hcp1 : checkPerm64 pde acc = true
        · simp only [hcp1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hne_pt : frame64 pde ≠ newF := by
            rcases hcases with hlo | ⟨hge, hlt⟩
            · have hj : va.toNat / 4096 < 786432 := by omega
              have hidx0 : (va >>> 30).toNat = (va.toNat / 4096) / 262144 := by
                simp only [BitVec.toNat_ushiftRight]; omega
              have hidx1 : (va >>> 21 &&& 511#32).toNat = ((va.toNat / 4096) / 512) % 512 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              have hp0 : present64 (hw.ram hw.rootFrame ((va.toNat / 4096) / 262144)) = true := by
                rw [← hidx0]; unfold checkPerm64 at hcp0; unfold present64; simp at hcp0 ⊢; exact hcp0.1
              have hpde_eq : pde = userPde hw (va.toNat / 4096) := by
                unfold userPde; simp only [hp, ↓reduceIte, hp0]; dsimp only [pde, pdpte]; rw [hidx0, hidx1]
              have hpde_j : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true := by
                rw [← hpde_eq]; unfold EntryModel.isPresent; unfold checkPerm64 at hcp1; simp at hcp1 ⊢; exact hcp1.1
              have hfeq : frame64 pde = leafPtFrame hw (va.toNat / 4096) := by
                unfold leafPtFrame EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte, ← hpde_eq]; rfl
              rw [hfeq]; exact (hnew_ne_pt _ hj hpde_j).symm
            · simp only [hp, ↓reduceIte] at hlt
              have h0eq3 : (va >>> 30).toNat = 3 := by simp only [BitVec.toNat_ushiftRight]; omega
              obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
              have hfp0 : frame64 pdpte = hw.rootFrame := by simpa [pdpte, h0eq3] using hf3
              have h1lt4 : (va >>> 21 &&& 511#32).toNat < 4 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              rw [show frame64 pde = frame64 (hw.ram hw.rootFrame (va >>> 21 &&& 511#32).toNat) by
                dsimp only [pde]; rw [hfp0]]
              exact (hnew_ne_pd _ hp h1lt4).symm
          have hram_pt_va : hw1.ram (frame64 pde) (va >>> 12 &&& 511#32).toNat =
              hw.ram (frame64 pde) (va >>> 12 &&& 511#32).toNat := by
            dsimp only [hw1]; simp [hne_pt]
          rw [hram_pt_va]
        · simp only [hcp1, Bool.not_false, ↓reduceIte]
      · simp only [hcp0, Bool.not_false, ↓reduceIte]
  exact (show GenericInv hw1 from {
    walk_leaf_slot := fun idx acc hidx' hpde' hw_pde' hpdpt' hacc => by
      rw [hupde idx hidx'] at hpde' hw_pde'; rw [hlpf idx hidx']
      have hpdpt0 : EntryModel.isPae (E := E) = true →
          present64 (hw.ram hw.rootFrame (idx / 262144)) = true ∧
          (hw.ram hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
        intro hp; have := hpdpt' hp; rwa [hrf1, hram_root] at this
      have hwl := hinv.walk_leaf_slot idx acc hidx' hpde' hw_pde' hpdpt0 hacc
      have hwin : 3221225472 ≤ (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat ∧
          (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat <
            (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;>
          (simp only [BitVec.toNat_ofNat, ↓reduceIte, Bool.false_eq_true]; omega)
      have hpae_m : hw1.hwWalk (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
          walkMode E hw1.physMem hw1.rootFrame (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc := by
        unfold GenericHw.hwWalk walkMode
        have hpm : hw1.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
        rw [hpm]
      have hpae_m0 : hw.hwWalk (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
          walkMode E hw.physMem hw.rootFrame (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc := by
        unfold GenericHw.hwWalk walkMode; rw [hinv.cr4_pae_matches]
      rw [← hpae_m, hwalk_eq _ acc (Or.inr hwin), hpae_m0]; exact hwl
    ram_hi_zero := fun hp f i => by
      dsimp only [hw1]; split_ifs <;> exact hinv.ram_hi_zero hp _ _
    pt_not_root := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj, hrf1]; exact hinv.pt_not_root j hj hpj
    pt_not_pd := fun j k hj hpj hp hk => by rw [hupde j hj] at hpj; rw [hlpf j hj, hrf1, hram_root]; exact hinv.pt_not_pd j k hj hpj hp hk
    pt_not_zero := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_not_zero j hj hpj
    pt_not_shared := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_not_shared j hj hpj
    pt_not_data := fun i j hi hj hpi hpj => by
      rw [hupde i hi] at hpi; rw [hupde j hj] at hpj
      rw [hlpf i hi, hlpf j hj, hram_pt j hj hpj]; exact hinv.pt_not_data i j hi hj hpi hpj
    pt_unique := fun i j hi hj hne hpi hpj => by
      rw [hupde i hi] at hpi; rw [hupde j hj] at hpj
      rw [hlpf i hi, hlpf j hj]; exact hinv.pt_unique i j hi hj hne hpi hpj
    refs_lt_max := hinv.refs_lt_max
    root_not_zero := by rw [hrf1]; exact hinv.root_not_zero
    root_ne_null := by rw [hrf1]; exact hinv.root_ne_null
    pt_ne_null := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_ne_null j hj hpj
    root_not_shared := by rw [hrf1]; exact hinv.root_not_shared
    root_not_data := fun j hj hpj => by
      rw [hupde j hj] at hpj; rw [hlpf j hj, hram_pt j hj hpj, hrf1]; exact hinv.root_not_data j hj hpj
    legacy_root_self := fun hp => by rw [hrf1, hram_root]; exact hinv.legacy_root_self hp
    pae_root_self := fun hp => by rw [hrf1, hram_root]; exact hinv.pae_root_self hp
    pae_pd_not_root := fun hp k hk => by rw [hrf1, hram_root]; exact hinv.pae_pd_not_root hp k hk
    pae_phys_bits := fun hp => by
      obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
      exact ⟨h1, h2, fun k hk => by rw [hrf1, hram_root]; exact h3 k hk⟩
    cr4_pae_matches := hinv.cr4_pae_matches
    cr0_pg_on := hinv.cr0_pg_on
    tlb_coherent := fun va acc frame perms htlb => by
      dsimp only [hw1] at htlb
      rw [hinv.tlb_coherent va acc frame perms htlb]
      by_cases hlo : va.toNat < 3221225472
      · exact (hwalk_eq va acc (Or.inl hlo)).symm
      · by_cases hlt_hi : va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)
        · exact (hwalk_eq va acc (Or.inr ⟨by omega, hlt_hi⟩)).symm
        · have hmask_nat : (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat = (va.toNat / 4096) * 4096 := by
            rw [bv_shared_cow_helpers.2.2.2.2.2.1 va, BitVec.toNat_setWidth, BitVec.toNat_shiftLeft, BitVec.toNat_ushiftRight]
            have hlt : (va.toNat / 4096) * 4096 < 2 ^ 32 := by have := va.isLt; omega
            have hlt64 : (va.toNat / 4096) * 4096 < 2 ^ 64 :=
              Nat.lt_of_lt_of_le hlt (Nat.pow_le_pow_right (by omega) (by omega))
            rw [Nat.shiftRight_eq_div_pow, Nat.shiftLeft_eq, Nat.mod_eq_of_lt hlt, Nat.mod_eq_of_lt hlt64]
          have hge_mask : (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤
              (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat := by
            rw [hmask_nat]; cases hp : EntryModel.isPae (E := E) <;> simp only [hp, ↓reduceIte, Bool.false_eq_true] at hlt_hi ⊢ <;> omega
          rw [htlb_kern _ hge_mask] at htlb; exact absurd htlb (by simp)
    kernel_not_root := by rw [hrf1]; exact hinv.kernel_not_root
    kernel_not_pt := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.kernel_not_pt j hj hpj
    kernel_not_data := fun j hj hpj => by
      rw [hupde j hj] at hpj; rw [hlpf j hj, hram_pt j hj hpj]; exact hinv.kernel_not_data j hj hpj
    pae_pml4_mapped := fun hp => by rw [hrf1, hram_root]; exact hinv.pae_pml4_mapped hp
    pae_pml4_disjoint := fun hp => by
      dsimp only; rw [hrf1, hram_root]
      obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
      exact ⟨h1, h2, h3, h4,
             fun k hk hpk => h5 k hk hpk,
             fun j hj hpj => by
               rw [hupde j hj] at hpj; rw [hlpf j hj, hram_pt j hj hpj]; exact h6 j hj hpj⟩
    pae_cr3_valid := fun hp => by
      have hv := hinv.pae_cr3_valid hp
      have hcr3f : hw1.cr3Frame = hw.cr3Frame := rfl
      rw [hcr3f, hrf1, hram_root]
      refine ⟨hv.1, ?_⟩
      rw [show hw1.eferLma = hw.eferLma from rfl]
      by_cases hl : hw.eferLma = true
      · simp only [hl, ↓reduceIte] at hv ⊢
        have hram0 : hw1.ram hw.cr3Frame 0 = hw.ram hw.cr3Frame 0 := by dsimp only [hw1]; simp [(hnew_ne_cr3 hp).symm]
        rw [hram0]; exact hv.2
      · simp only [hl, ↓reduceIte] at hv ⊢; exact hv.2 })

/-- Remapping leaf PTE `index` from `oldRaw` to `newRaw` (pointing to fresh frame `newF`),
    decrementing `refs[oldF]`, and calling `invlpg (index * 4096)` preserves `GenericInv`. -/
private lemma cow_shared_invlpg_preserves_inv {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize) (newF : BitVec 64)
    (hinv : GenericInv hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw index.val) = true)
    (hnew_lt : newF < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hnew_ne_root : newF ≠ hw.rootFrame)
    (hnew_ne_pt : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw j) = true → newF ≠ leafPtFrame hw j)
    (hnew_not_kern : hw.kernelFrames newF = false)
    (hnew_ne_pml4 : EntryModel.isPae (E := E) = true → newF ≠ frame64 (hw.ram hw.rootFrame 5))
    (htlb_kern : ∀ a : BitVec 64,
      (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → hw.tlb a = none) :
    let ptF := leafPtFrame hw index.val
    let ptI := leafPtIdx E index.val
    let oldRaw := hw.ram ptF ptI
    let oldF := EntryModel.frameOf E oldRaw
    let newRaw := ((oldRaw &&& ~~~(EntryModel.addrMask E)) &&& ~~~0x800#64) ||| (newF <<< 12) ||| 0x2#64
    let pageVa : BitVec 64 := BitVec.ofNat 64 (index.val * 4096)
    let hw2 : GenericHw E :=
      { hw with
        ram := fun f i => if f = ptF ∧ i = ptI then newRaw else hw.ram f i
        refs := fun f => if f = oldF then hw.refs f - 1 else hw.refs f
        tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa then none else hw.tlb a }
    GenericInv hw2 := by
  intro ptF ptI oldRaw oldF newRaw pageVa hw2
  have hpt_nr : ptF ≠ hw.rootFrame := hinv.pt_not_root index.val hidx hpde_p
  have hpt_ne_cr3 : EntryModel.isPae (E := E) = true → hw.cr3Frame ≠ ptF := by
    intro hp; have hv := (hinv.pae_cr3_valid hp).2
    by_cases hl : hw.eferLma = true
    · simp only [hl, ↓reduceIte] at hv; rw [hv.1]; exact ((hinv.pae_pml4_disjoint hp).2.2.2.2.2 index.val hidx hpde_p).1
    · simp only [hl, ↓reduceIte] at hv
      intro heq; rw [heq] at hv; have hk := hinv.kernel_not_pt index.val hidx hpde_p; rw [hv] at hk; cases hk
  have hrf2 : hw2.rootFrame = hw.rootFrame :=
    GenericHw.rootFrame_eq_of_cr3_ram hw hw2 rfl rfl rfl (fun hpe => by
      have hp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpe
      cases hw.eferLma <;> simp [hw2, hpt_ne_cr3 hp])
  have hram_root : hw2.ram hw.rootFrame = hw.ram hw.rootFrame := by
    funext i; dsimp only [hw2]; simp [hpt_nr.symm]
  have hram_pd : ∀ k, EntryModel.isPae (E := E) = true → k < 3 →
      hw2.ram (frame64 (hw.ram hw.rootFrame k)) = hw.ram (frame64 (hw.ram hw.rootFrame k)) := by
    intro k hp hk; funext i; dsimp only [hw2]
    exact ite_eq_right (fun h => absurd h.1 (hinv.pt_not_pd index.val k hidx hpde_p hp (by omega)).symm)
  have hupde : ∀ j, j < 786432 → userPde hw2 j = userPde hw j := by
    intro j hj; unfold userPde; rw [hrf2]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact congrFun hram_root _
    · simp only [↓reduceIte]
      have hr : hw2.ram hw.rootFrame (j / 262144) = hw.ram hw.rootFrame (j / 262144) := congrFun hram_root _
      rw [hr]
      split_ifs
      · exact congrFun (hram_pd (j / 262144) hp (by omega)) _
      · rfl
  have hlpf : ∀ j, j < 786432 → leafPtFrame hw2 j = leafPtFrame hw j := by
    intro j hj; unfold leafPtFrame; rw [hupde j hj]
  have hnew_frame : EntryModel.frameOf E newRaw = newF := by
    dsimp only [newRaw]; unfold EntryModel.frameOf EntryModel.addrMask
    cases hp : EntryModel.isPae (E := E)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hnew_lt ⊢
      exact bv_shared_cow_helpers.2.1 oldRaw newF hnew_lt
    · simp only [hp, ↓reduceIte] at hnew_lt ⊢
      exact bv_shared_cow_helpers.2.2.1 oldRaw newF hnew_lt
  have hframe_eq : ∀ j, j < 786432 → EntryModel.isPresent (userPde hw j) = true →
      EntryModel.frameOf E (hw2.ram (leafPtFrame hw j) (leafPtIdx E j)) =
        if j = index.val then newF else EntryModel.frameOf E (hw.ram (leafPtFrame hw j) (leafPtIdx E j)) := by
    intro j hj hpj
    by_cases hji : j = index.val
    · subst hji; simp only [↓reduceIte]; dsimp only [hw2, ptF, ptI]; simp only [and_self, ↓reduceIte]; exact hnew_frame
    · simp only [hji, ↓reduceIte]
      have hne := hinv.pt_unique index.val j hidx hj hji hpde_p hpj
      dsimp only [hw2, ptF, ptI]; simp only [hne, ↓reduceIte]
  have hwalk_eq : ∀ (va : BitVec 32) (acc : Access),
      ((va.toNat < 3221225472 ∧ va.toNat / 4096 ≠ index.val) ∨
       (3221225472 ≤ va.toNat ∧ va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776))) →
      hw2.hwWalk va acc = hw.hwWalk va acc := by
    intro va acc hcases
    unfold GenericHw.hwWalk
    have hpae_eq : hw2.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
    have hpae_eq0 : hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
    rw [hpae_eq, hpae_eq0]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
      rw [hrf2, congrFun hram_root _]
      set pde32 := BitVec.setWidth 32 (hw.ram hw.rootFrame (va >>> 22).toNat)
      by_cases hp0 : present32 pde32 = true
      · simp only [hp0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have hne_pt : frame32 pde32 ≠ ptF ∨ (va >>> 12 &&& 0x3FF#32).toNat ≠ ptI := by
          rcases hcases with ⟨hlo, hne_idx⟩ | ⟨hge, hlt⟩
          · have hj : va.toNat / 4096 < 786432 := by omega
            have hidx0 : (va >>> 22).toNat = (va.toNat / 4096) / 1024 := by
              simp only [BitVec.toNat_ushiftRight]; omega
            have hidx1 : (va >>> 12 &&& 0x3FF#32).toNat = (va.toNat / 4096) % 1024 := by
              simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
              have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
                have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
              have hbv : (0x3FF#32).toNat = 1023 := rfl
              rw [hbv, h1023]; omega
            have hpde_j : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true := by
              unfold userPde EntryModel.isPresent; simp only [hp, Bool.false_eq_true, ↓reduceIte, ← hidx0]
              unfold present32 at hp0; simp only [pde32] at hp0
              exact bv_shared_cow_helpers.2.2.2.2.2.2.1 _ hp0
            have hfeq : frame32 pde32 = leafPtFrame hw (va.toNat / 4096) := by
              unfold leafPtFrame userPde EntryModel.frameOf EntryModel.addrMask
              simp only [hp, Bool.false_eq_true, ↓reduceIte, ← hidx0, pde32]
              exact bv_shared_cow_helpers.2.2.2.2.2.2.2 _
            have hieq : (va >>> 12 &&& 0x3FF#32).toNat = leafPtIdx E (va.toNat / 4096) := by
              unfold leafPtIdx EntryModel.epp; simp only [hp, Bool.false_eq_true, ↓reduceIte, hidx1]
            rw [hfeq, hieq]
            by_cases hfe : leafPtFrame hw (va.toNat / 4096) = ptF
            · right; intro hie
              exact hinv.pt_unique index.val (va.toNat / 4096) hidx hj hne_idx hpde_p hpde_j ⟨hfe, hie⟩
            · exact Or.inl hfe
          · simp only [hp, Bool.false_eq_true, ↓reduceIte] at hlt
            have hidx0 : (va >>> 22).toNat = 768 := by simp only [BitVec.toNat_ushiftRight]; omega
            obtain ⟨_, _, hf768⟩ := hinv.legacy_root_self hp
            have hfeq : frame32 pde32 = hw.rootFrame := by
              dsimp only [pde32]; rw [hidx0]; exact hf768
            exact Or.inl (by rw [hfeq]; exact hpt_nr.symm)
        have hram_pt : hw2.ram (frame32 pde32) (va >>> 12 &&& 0x3FF#32).toNat =
            hw.ram (frame32 pde32) (va >>> 12 &&& 0x3FF#32).toNat := by
          dsimp only [hw2]; exact ite_eq_right (fun h => by rcases hne_pt with h1 | h2; exact h1 h.1; exact h2 h.2)
        rw [hram_pt]
      · simp only [hp0, Bool.not_false, ↓reduceIte]
    · simp only [↓reduceIte]
      unfold walkNormalRootMem GenericHw.physMem; dsimp only
      rw [hrf2, congrFun hram_root _]
      set pdpte := hw.ram hw.rootFrame (va >>> 30).toNat
      by_cases hcp0 : checkPerm64 pdpte acc = true
      · simp only [hcp0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        have h0lt4 : (va >>> 30).toNat < 4 := by
          simp only [BitVec.toNat_ushiftRight]; have := va.isLt; omega
        have hpd_ne : frame64 pdpte ≠ ptF := by
          by_cases h0lt3 : (va >>> 30).toNat < 3
          · exact (hinv.pt_not_pd index.val _ hidx hpde_p hp (by omega)).symm
          · have h0eq3 : (va >>> 30).toNat = 3 := by omega
            obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
            rw [show frame64 pdpte = hw.rootFrame by simpa [pdpte, h0eq3] using hf3]
            exact hpt_nr.symm
        have hram_pd_cur : hw2.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat =
            hw.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat := by simp [hw2, hpd_ne]
        rw [hram_pd_cur]
        set pde := hw.ram (frame64 pdpte) (va >>> 21 &&& 511#32).toNat
        by_cases hcp1 : checkPerm64 pde acc = true
        · simp only [hcp1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hne_pt : frame64 pde ≠ ptF ∨ (va >>> 12 &&& 511#32).toNat ≠ ptI := by
            rcases hcases with ⟨hlo, hne_idx⟩ | ⟨hge, hlt⟩
            · have hj : va.toNat / 4096 < 786432 := by omega
              have hidx0 : (va >>> 30).toNat = (va.toNat / 4096) / 262144 := by
                simp only [BitVec.toNat_ushiftRight]; omega
              have hidx1 : (va >>> 21 &&& 511#32).toNat = ((va.toNat / 4096) / 512) % 512 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              have hidx2 : (va >>> 12 &&& 511#32).toNat = (va.toNat / 4096) % 512 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              have hp0 : present64 (hw.ram hw.rootFrame ((va.toNat / 4096) / 262144)) = true := by
                rw [← hidx0]; unfold checkPerm64 at hcp0; unfold present64; simp at hcp0 ⊢; exact hcp0.1
              have hpde_eq : pde = userPde hw (va.toNat / 4096) := by
                unfold userPde; simp only [hp, ↓reduceIte, hp0]; dsimp only [pde, pdpte]; rw [hidx0, hidx1]
              have hpde_j : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true := by
                rw [← hpde_eq]; unfold EntryModel.isPresent; unfold checkPerm64 at hcp1; simp at hcp1 ⊢; exact hcp1.1
              have hfeq : frame64 pde = leafPtFrame hw (va.toNat / 4096) := by
                unfold leafPtFrame EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte, ← hpde_eq]; rfl
              have hieq : (va >>> 12 &&& 511#32).toNat = leafPtIdx E (va.toNat / 4096) := by
                unfold leafPtIdx EntryModel.epp; simp only [hp, ↓reduceIte, hidx2]
              rw [hfeq, hieq]
              by_cases hfe : leafPtFrame hw (va.toNat / 4096) = ptF
              · right; intro hie
                exact hinv.pt_unique index.val (va.toNat / 4096) hidx hj hne_idx hpde_p hpde_j ⟨hfe, hie⟩
              · exact Or.inl hfe
            · simp only [hp, ↓reduceIte] at hlt
              have h0eq3 : (va >>> 30).toNat = 3 := by simp only [BitVec.toNat_ushiftRight]; omega
              obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
              have hfp0 : frame64 pdpte = hw.rootFrame := by simpa [pdpte, h0eq3] using hf3
              have h1lt4 : (va >>> 21 &&& 511#32).toNat < 4 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight]
                have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                  have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
                have hbv : (511#32).toNat = 511 := rfl
                rw [hbv, h511]; omega
              by_cases h1lt3 : (va >>> 21 &&& 511#32).toNat < 3
              · rw [show frame64 pde = frame64 (hw.ram hw.rootFrame (va >>> 21 &&& 511#32).toNat) by
                  dsimp only [pde]; rw [hfp0]]
                exact Or.inl (hinv.pt_not_pd index.val _ hidx hpde_p hp (by omega)).symm
              · have h1eq3 : (va >>> 21 &&& 511#32).toNat = 3 := by omega
                rw [show frame64 pde = hw.rootFrame by dsimp only [pde]; rw [hfp0, h1eq3]; exact hf3]
                exact Or.inl hpt_nr.symm
          have hram_pt : hw2.ram (frame64 pde) (va >>> 12 &&& 511#32).toNat =
              hw.ram (frame64 pde) (va >>> 12 &&& 511#32).toNat := by
            dsimp only [hw2]; split_ifs with h
            · rcases hne_pt with h1 | h2; exact absurd h.1 h1; exact absurd h.2 h2
            · rfl
          rw [hram_pt]
        · simp only [hcp1, Bool.not_false, ↓reduceIte]
      · simp only [hcp0, Bool.not_false, ↓reduceIte]
  exact {
    walk_leaf_slot := fun idx acc hidx' hpde' hw_pde' hpdpt' hacc => by
      rw [hupde idx hidx'] at hpde' hw_pde'; rw [hlpf idx hidx']
      have hpdpt0 : EntryModel.isPae (E := E) = true →
          present64 (hw.ram hw.rootFrame (idx / 262144)) = true ∧
          (hw.ram hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
        intro hp; have := hpdpt' hp; rwa [hrf2, hram_root] at this
      have hwl := hinv.walk_leaf_slot idx acc hidx' hpde' hw_pde' hpdpt0 hacc
      have hwin : 3221225472 ≤ (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat ∧
          (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)).toNat <
            (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
        unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;>
          (simp only [BitVec.toNat_ofNat, ↓reduceIte, Bool.false_eq_true]; omega)
      have hpae_m : hw2.hwWalk (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
          walkMode E hw2.physMem hw2.rootFrame (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc := by
        unfold GenericHw.hwWalk walkMode
        have hpm : hw2.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
        rw [hpm]
      have hpae_m0 : hw.hwWalk (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
          walkMode E hw.physMem hw.rootFrame (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc := by
        unfold GenericHw.hwWalk walkMode; rw [hinv.cr4_pae_matches]
      rw [← hpae_m, hwalk_eq _ acc (Or.inr hwin), hpae_m0]; exact hwl
    ram_hi_zero := fun hp f i => by
      dsimp only [hw2]; split_ifs
      · have h0 := hinv.ram_hi_zero hp ptF ptI
        have hlt32 : newF < 0x10_0000#64 := by simpa [hp] using hnew_lt
        dsimp only [newRaw]; unfold EntryModel.addrMask; simp only [hp, Bool.false_eq_true, ↓reduceIte]
        exact bv_shared_cow_helpers.1 oldRaw newF h0 hlt32
      · exact hinv.ram_hi_zero hp f i
    pt_not_root := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj, hrf2]; exact hinv.pt_not_root j hj hpj
    pt_not_pd := fun j k hj hpj hp hk => by rw [hupde j hj] at hpj; rw [hlpf j hj, hrf2, hram_root]; exact hinv.pt_not_pd j k hj hpj hp hk
    pt_not_zero := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_not_zero j hj hpj
    pt_not_shared := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_not_shared j hj hpj
    pt_not_data := fun i j hi hj hpi hpj => by
      rw [hupde i hi] at hpi; rw [hupde j hj] at hpj
      rw [hlpf i hi, hlpf j hj, hframe_eq j hj hpj]
      split_ifs
      · exact hnew_ne_pt i hi hpi
      · exact hinv.pt_not_data i j hi hj hpi hpj
    pt_unique := fun i j hi hj hne hpi hpj => by
      rw [hupde i hi] at hpi; rw [hupde j hj] at hpj
      rw [hlpf i hi, hlpf j hj]; exact hinv.pt_unique i j hi hj hne hpi hpj
    refs_lt_max := fun f => by
      dsimp only [hw2]; split_ifs
      · have := hinv.refs_lt_max f; omega
      · exact hinv.refs_lt_max f
    root_not_zero := by rw [hrf2]; exact hinv.root_not_zero
    root_ne_null := by rw [hrf2]; exact hinv.root_ne_null
    pt_ne_null := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.pt_ne_null j hj hpj
    root_not_shared := by rw [hrf2]; exact hinv.root_not_shared
    root_not_data := fun j hj hpj => by
      rw [hupde j hj] at hpj; rw [hlpf j hj, hframe_eq j hj hpj, hrf2]
      split_ifs
      · exact hnew_ne_root
      · exact hinv.root_not_data j hj hpj
    legacy_root_self := fun hp => by rw [hrf2, hram_root]; exact hinv.legacy_root_self hp
    pae_root_self := fun hp => by rw [hrf2, hram_root]; exact hinv.pae_root_self hp
    pae_pd_not_root := fun hp k hk => by rw [hrf2, hram_root]; exact hinv.pae_pd_not_root hp k hk
    pae_phys_bits := fun hp => by
      obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hp
      exact ⟨h1, h2, fun k hk => by rw [hrf2, hram_root]; exact h3 k hk⟩
    cr4_pae_matches := hinv.cr4_pae_matches
    cr0_pg_on := hinv.cr0_pg_on
    tlb_coherent := fun va acc frame perms htlb => by
      dsimp only [hw2] at htlb
      rw [bv_shared_cow_helpers.2.2.2.2.1 va] at htlb
      by_cases heq : (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa
      · simp only [heq, ↓reduceIte] at htlb; exact absurd htlb (by simp)
      · simp only [heq, ↓reduceIte] at htlb
        rw [hinv.tlb_coherent va acc frame perms htlb]
        have hmask_nat : (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat = (va.toNat / 4096) * 4096 := by
          rw [bv_shared_cow_helpers.2.2.2.2.2.1 va, BitVec.toNat_setWidth, BitVec.toNat_shiftLeft, BitVec.toNat_ushiftRight]
          have hlt : (va.toNat / 4096) * 4096 < 2 ^ 32 := by have := va.isLt; omega
          have hlt64 : (va.toNat / 4096) * 4096 < 2 ^ 64 :=
            Nat.lt_of_lt_of_le hlt (Nat.pow_le_pow_right (by omega) (by omega))
          rw [Nat.shiftRight_eq_div_pow, Nat.shiftLeft_eq, Nat.mod_eq_of_lt hlt, Nat.mod_eq_of_lt hlt64]
        by_cases hlo : va.toNat < 3221225472
        · have hne_idx : va.toNat / 4096 ≠ index.val := by
            intro hq; apply heq; apply BitVec.eq_of_toNat_eq
            rw [hmask_nat, hq]; dsimp only [pageVa]; rw [BitVec.toNat_ofNat]
            have hlt : index.val * 4096 < 2 ^ 64 :=
              Nat.lt_of_lt_of_le (by omega : index.val * 4096 < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
            exact (Nat.mod_eq_of_lt hlt).symm
          exact (hwalk_eq va acc (Or.inl ⟨hlo, hne_idx⟩)).symm
        · by_cases hlt_hi : va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)
          · exact (hwalk_eq va acc (Or.inr ⟨by omega, hlt_hi⟩)).symm
          · have hge_mask : (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤
                (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat := by
              rw [hmask_nat]; cases hp : EntryModel.isPae (E := E) <;> simp only [hp, ↓reduceIte, Bool.false_eq_true] at hlt_hi ⊢ <;> omega
            rw [htlb_kern _ hge_mask] at htlb; exact absurd htlb (by simp)
    kernel_not_root := by rw [hrf2]; exact hinv.kernel_not_root
    kernel_not_pt := fun j hj hpj => by rw [hupde j hj] at hpj; rw [hlpf j hj]; exact hinv.kernel_not_pt j hj hpj
    kernel_not_data := fun j hj hpj => by
      rw [hupde j hj] at hpj; rw [hlpf j hj, hframe_eq j hj hpj]
      split_ifs
      · exact hnew_not_kern
      · exact hinv.kernel_not_data j hj hpj
    pae_pml4_mapped := fun hp => by rw [hrf2, hram_root]; exact hinv.pae_pml4_mapped hp
    pae_pml4_disjoint := fun hp => by
      dsimp only; rw [hrf2, hram_root]
      obtain ⟨h1, h2, h3, h4, h5, h6⟩ := hinv.pae_pml4_disjoint hp
      exact ⟨h1, h2, h3, h4,
             fun k hk hpk => h5 k hk hpk,
             fun j hj hpj => by
               rw [hupde j hj] at hpj; rw [hlpf j hj, hframe_eq j hj hpj]
               split_ifs
               · exact ⟨(h6 j hj hpj).1, (hnew_ne_pml4 hp).symm⟩
               · exact h6 j hj hpj⟩
    pae_cr3_valid := fun hp => by
      have hv := hinv.pae_cr3_valid hp
      have hcr3f : hw2.cr3Frame = hw.cr3Frame := rfl
      rw [hcr3f, hrf2, hram_root]
      refine ⟨hv.1, ?_⟩
      rw [show hw2.eferLma = hw.eferLma from rfl]
      by_cases hl : hw.eferLma = true
      · simp only [hl, ↓reduceIte] at hv ⊢
        have hram0 : hw2.ram hw.cr3Frame 0 = hw.ram hw.cr3Frame 0 := by dsimp only [hw2]; simp [hpt_ne_cr3 hp]
        rw [hram0]; exact hv.2
      · simp only [hl, ↓reduceIte] at hv ⊢; exact hv.2 }

/-- **Concrete Shared-COW Guest `#PF` Resolution (`dispatch.dispatch`, `refs > 1`, ZERO Callbacks,
    ZERO `sorry`, BOTH `Mode32` & `Mode64` Guests, ALL 3 Paging Modes, ARBITRARY `kernel_generation`)**:
    When a guest `#PF` writes to a shared COW user page (`refs > 1`), `try_handle_page_fault`
    dispatches to `resolve_low_pf_core` → `cow_leaf` (`take_page` from the fault reserve +
    `live_paging.copy_frame` via `temp_window` + remap leaf PTE writable to `new_phys` +
    `release_page` decrementing `refs[oldF]`) + `invlpg`, preserves `GenericInv` & `absGenericHw`,
    and resumes Ring 3 at the exact same `RIP`! -/
theorem dispatch_guest_pf_resolved_shared_concrete {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool)
    (req : arch_x86_core.call.Request E)
    (new_phys : Std.U64)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
    (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
    (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
    (hfault_depth0 : ctx.state.supply.core.fault_depth = 0#usize)
    (hres_ge7 : 7 ≤ ctx.state.supply.core.reserve.count.val)
    (hres_le64 : ctx.state.supply.core.reserve.count.val ≤ 64)
    (hfpu_lt : ctx.state.supply.core.fault_pages_used.val + 1 < 2 ^ UScalarTy.Usize.numBits)
    (hpop_elem :
      Array.index_usize ctx.state.supply.core.reserve.pages
        (UScalar.cast .Usize (⟨BitVec.ofNat 64 (ctx.state.supply.core.reserve.count.val - 1)⟩ : Std.U64)) =
      ok new_phys)
    (hguest_cs : (regs.frame.cs.bv &&& 3#64) = 3#64)
    (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hmode_regs :
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32) ∨
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
    (hvalid : ∀ c : arch_x86_core.core_state.Core (GenericHw E),
      arch_x86_core.segments.validate_guest_exit (GenericHw.hardwareInst E) c regs =
        ok (core.result.Result.Ok (), c, regs))
    (hnorsvd : (regs.err_code &&& 8#u64) = 0#u64)
    (hwrite : (regs.err_code &&& 2#u64) ≠ 0#u64)
    (hnoif : EntryModel.isPae (E := E) = true → (regs.err_code &&& 16#u64) = 0#u64)
    (hlo : 65536 ≤ ctx.hw.cr2.val)
    (hhi : ctx.hw.cr2.val < 3221225472)
    (hpde0_p : EntryModel.isPresent (userPde ctx.hw 0) = true)
    (hpde0_w : (userPde ctx.hw 0 &&& 0x2#64) ≠ 0#64)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw (ctx.hw.cr2.val / 4096)) = true)
    (hpde_w : (userPde ctx.hw (ctx.hw.cr2.val / 4096) &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      (present64 (ctx.hw.ram ctx.hw.rootFrame 0) = true ∧ (ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x2#64) ≠ 0#64) ∧
      (present64 (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144)) = true ∧
       (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144) &&& 0x2#64) ≠ 0#64))
    (hleaf_cow :
      let raw := ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))
      EntryModel.isPresent raw = true ∧ (raw &&& 0x2#64) = 0#64 ∧ (raw &&& 0x4#64) ≠ 0#64 ∧
      (raw &&& 0x200#64) = 0#64 ∧ (raw &&& 0x800#64) = 0#64 ∧
      1 < ctx.hw.refs (EntryModel.frameOf E raw))
    (htemp_pw :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame rIdx) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64)
    (htemp_disj :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      let tempPt := EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx)
      let oldF := EntryModel.frameOf E
        (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096)))
      tempPt ≠ ctx.hw.rootFrame ∧ tempPt ≠ oldF ∧ tempPt ≠ new_phys.bv)
    (hsrc_lt :
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))) <
        if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hnew_lt : new_phys.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hnew_ne_root : new_phys.bv ≠ ctx.hw.rootFrame)
    (hnew_ne_pd : ∀ k, EntryModel.isPae (E := E) = true → k < 4 → new_phys.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k))
    (hnew_ne_pt : ∀ j, j < 786432 → EntryModel.isPresent (userPde ctx.hw j) = true → new_phys.bv ≠ leafPtFrame ctx.hw j)
    (hnew_ne_zero : new_phys.bv ≠ ctx.hw.zeroFrame)
    (hnew_not_shared : ctx.hw.isShared new_phys.bv = false)
    (hnew_not_kern : ctx.hw.kernelFrames new_phys.bv = false)
    (hnew_ne_pml4 : EntryModel.isPae (E := E) = true → new_phys.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5))
    (hnew_not_data : ∀ j, j < 786432 → EntryModel.isPresent (userPde ctx.hw j) = true →
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)) ≠ new_phys.bv)
    (hout_words : ∀ i, (if EntryModel.isPae (E := E) then 512 else 1024) ≤ i →
      ctx.hw.ram new_phys.bv i =
        ctx.hw.ram (EntryModel.frameOf E
          (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096)))) i)
    (htlb_kern : ∀ a : BitVec 64,
      (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → ctx.hw.tlb a = none) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide req =
        ok (wide, ctx', regs', req) ∧
      regs'.frame.rip = regs.frame.rip ∧
      GenericInv ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw := by
  exact dispatch_guest_pf_resolved_refines ctx regs wide req hinv hkroot hwide hpf hcan
    hguest_cs hno_vm hmode_regs hvalid
    (fun c addr leg hinv_c habs_c hmode_c hsup_c hcr2_c hfa_c hrefs_c hupde_c hpte_c hpdpt_c htlb_c
         ⟨hrf_c, htemp_c, hzf_c, his_c, hkf_c, hpml4_c, hram_ne_c⟩ => by
      -- Step 1: `addr = ctx.hw.cr2`
      have haddr_eq : addr = ctx.hw.cr2 := by
        unfold arch_x86_core.cpu.fault_address at hfa_c
        cases hcm : isCompat c.state.paging.mode
        · simp only [hcm, Bool.false_eq_true, ↓reduceIte, GenericHw.x86Inst, Std.bind_ok,
                     hcr2_c, Result.ok.injEq] at hfa_c
          rw [← hfa_c]; apply UScalar.eq_of_val_eq
          unfold core.convert.num.FromU64U32.from
          change (BitVec.setWidth 64 (UScalar.cast .U32 ctx.hw.cr2).bv).toNat = ctx.hw.cr2.val
          rw [BitVec.toNat_setWidth]
          change (UScalar.cast .U32 ctx.hw.cr2).val % 2 ^ 64 = ctx.hw.cr2.val
          rw [UScalar.cast_val_eq]; simp only [UScalarTy.numBits]
          have hlt32 : ctx.hw.cr2.val < 2 ^ 32 := by omega
          have hlt64 : ctx.hw.cr2.val < 2 ^ 64 := Nat.lt_of_lt_of_le hlt32 (Nat.pow_le_pow_right (by omega) (by omega))
          rw [Nat.mod_eq_of_lt hlt32, Nat.mod_eq_of_lt hlt64]
        · simp only [hcm, ↓reduceIte, GenericHw.x86Inst, hcr2_c, Result.ok.injEq] at hfa_c
          exact hfa_c.symm
      subst haddr_eq
      -- Step 2: `try_handle_page_fault` → `live_paging.handle_low_pf`
      have hdisp := try_handle_page_fault_dispatches_low (GenericHw.hardwareInst E) EntryModel.inst
        c ctx.hw.cr2 regs.err_code leg () () rfl rfl hnorsvd hlo (by omega)
      -- Step 3: `index = (UScalar.cast .Usize ctx.hw.cr2) / 4096`
      let addr_u : Std.Usize := UScalar.cast .Usize ctx.hw.cr2
      have haddr_u_val : addr_u.val = ctx.hw.cr2.val := by
        simp only [addr_u, UScalar.cast_val_eq]
        have hlt_u : ctx.hw.cr2.val < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        exact Nat.mod_eq_of_lt hlt_u
      let index : Std.Usize := ⟨BitVec.ofNat _ (ctx.hw.cr2.val / 4096)⟩
      have hidx_val : index.val = ctx.hw.cr2.val / 4096 := by
        have hlt_u : ctx.hw.cr2.val / 4096 < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        change (ctx.hw.cr2.val / 4096) % 2 ^ UScalarTy.Usize.numBits = ctx.hw.cr2.val / 4096
        exact Nat.mod_eq_of_lt hlt_u
      have hidx_lt : index.val < 786432 := by rw [hidx_val]; omega
      have hdiv_idx : (addr_u / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok index := by
        unfold arch_x86_core.arch_abi.PAGE_SIZE; simp only [HDiv.hDiv, UScalar.div]
        have hne : ((4096#usize).bv != 0) = true := by decide
        simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
        change addr_u.val / (4096#usize).val = index.val
        have h4096 : (4096#usize).val = 4096 := rfl
        rw [haddr_u_val, h4096, hidx_val]
      -- Step 4: `physical_page_in c.hw 0#usize`
      have hpde0_p_c : EntryModel.isPresent (userPde c.hw 0) = true := by rw [hupde_c 0 (by omega)]; exact hpde0_p
      have hpde0_w_c : (userPde c.hw 0 &&& 0x2#64) ≠ 0#64 := by rw [hupde_c 0 (by omega)]; exact hpde0_w
      have hpdpt0_c : EntryModel.isPae (E := E) = true →
          present64 (c.hw.ram c.hw.rootFrame 0) = true ∧ (c.hw.ram c.hw.rootFrame 0 &&& 0x2#64) ≠ 0#64 := by
        intro hp; obtain ⟨h1, h2, _⟩ := hpdpt_c hp 0 (by omega); rw [h1, h2]; exact (hpdpt_pw hp).1
      have hload0 := load_leaf_entry_generic c.hw 0#usize hinv_c (by change 0 < 786432; omega)
        (by simpa using hpde0_p_c) (by simpa using hpde0_w_c) (by simpa using hpdpt0_c)
      have hzpage : ∃ znum : Std.U64,
          arch_x86_core.live_paging.physical_page_in EntryModel.inst (GenericHw.hardwareInst E) c.hw 0#usize = ok znum := by
        unfold arch_x86_core.live_paging.physical_page_in arch_x86_core.arch_abi.PAGE_SIZE
        have hdiv0 : (0#usize / 4096#usize : Result Std.Usize) = ok 0#usize := by
          simp only [HDiv.hDiv, UScalar.div]
          have hne : ((4096#usize).bv != 0) = true := by decide
          simp only [hne, ↓reduceIte]; rfl
        rw [hdiv0, Std.bind_ok, hload0, Std.bind_ok, EntryModel.page_eq]; exact ⟨_, rfl⟩
      rcases hzpage with ⟨znum, hznum⟩
      -- Step 5: `fault_enter`, `page_available`, `take_page` (popping `new_phys` from reserve)
      have hfd0_c : c.state.supply.core.fault_depth = 0#usize := by rw [hsup_c]; exact hfault_depth0
      have hcan_c : arch_x86_core.arch_ring0.SupplyCore.can_fault c.state.supply.core = ok true := by
        rw [hsup_c]; exact hcan
      let sc_in : arch_x86_core.arch_ring0.SupplyCore :=
        { c.state.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize }
      have hadd01 : (0#usize + 1#usize : Result Std.Usize) = ok 1#usize := by
        simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
        split_ifs with h
        · rfl
        · exfalso; apply h; rw [decide_eq_true_eq]
          change (0#usize).val + (1#usize).val < 2 ^ UScalarTy.Usize.numBits
          have h0 : (0#usize).val = 0 := rfl; have h1 : (1#usize).val = 1 := rfl
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb, h0, h1]; decide)
      have hfenter : arch_x86_core.arch_ring0.SupplyCore.fault_enter c.state.supply.core = ok sc_in := by
        unfold arch_x86_core.arch_ring0.SupplyCore.fault_enter
        simp only [hfd0_c, ↓reduceIte, Std.bind_ok, hadd01]; rfl
      let c_in : arch_x86_core.core_state.Core (GenericHw E) :=
        { c with state := { c.state with supply := { core := sc_in } } }
      have hcnt_eq : c.state.supply.core.reserve.count = ctx.state.supply.core.reserve.count := by rw [hsup_c]
      have hcnt_ne0 : c.state.supply.core.reserve.count ≠ 0#u64 := by
        intro h0; rw [hcnt_eq] at h0; have : ctx.state.supply.core.reserve.count.val = 0 := by rw [h0]; rfl
        omega
      have hav : arch_x86_core.arch_ring0.PageSupply.page_available c_in.state.supply c_in.state.input = ok true := by
        unfold arch_x86_core.arch_ring0.PageSupply.page_available arch_x86_core.arch_ring0.ReserveCore.is_empty
        have hne10 : ((1#usize) != 0#usize) = true := by decide
        dsimp only [c_in, sc_in]; simp [hne10, hcnt_ne0]
      let newCnt : Std.U64 := ⟨BitVec.ofNat 64 (ctx.state.supply.core.reserve.count.val - 1)⟩
      have hsub_cnt : (c.state.supply.core.reserve.count - 1#u64 : Result Std.U64) = ok newCnt := by
        rw [hcnt_eq]
        simp only [HSub.hSub, Sub.sub, UScalar.sub]
        split_ifs with h
        · exfalso; have h1 : (1#u64).val = 1 := rfl; omega
        · apply congrArg ok; apply UScalar.eq_of_val_eq; rfl
      let newFpu : Std.Usize := ⟨BitVec.ofNat _ (ctx.state.supply.core.fault_pages_used.val + 1)⟩
      have hadd_fpu : (c.state.supply.core.fault_pages_used + 1#usize : Result Std.Usize) = ok newFpu := by
        rw [hsup_c]
        simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
        split_ifs with h
        · dsimp only; congr 1; apply UScalar.eq_of_val_eq
          have h1 : (1#usize).val = 1 := rfl
          change ctx.state.supply.core.fault_pages_used.val + (1#usize).val =
            (ctx.state.supply.core.fault_pages_used.val + 1) % 2 ^ UScalarTy.Usize.numBits
          rw [h1, Nat.mod_eq_of_lt hfpu_lt]
        · exfalso; apply h; rw [decide_eq_true_eq]
          have h1 : (1#usize).val = 1 := rfl
          change ctx.state.supply.core.fault_pages_used.val + (1#usize).val < 2 ^ UScalarTy.Usize.numBits
          rw [h1]; exact hfpu_lt
      let sc_pop : arch_x86_core.arch_ring0.SupplyCore :=
        { sc_in with
          reserve := { sc_in.reserve with count := newCnt }
          fault_pages_used := newFpu
          fault_pages_current := 1#usize }
      have htake : arch_x86_core.arch_ring0.PageSupply.take_page c_in.state.supply c_in.state.input =
          ok (some new_phys, { core := sc_pop }, c_in.state.input) := by
        unfold arch_x86_core.arch_ring0.PageSupply.take_page arch_x86_core.arch_ring0.ReserveCore.pop
        have hne10 : ((1#usize) != 0#usize) = true := by decide
        dsimp only [c_in, sc_in, sc_pop]
        simp only [hne10, ↓reduceIte, hcnt_ne0, hsub_cnt, Std.bind_ok, lift]
        have hpop_c : Array.index_usize c.state.supply.core.reserve.pages (UScalar.cast .Usize newCnt) = ok new_phys := by
          rw [hsup_c]; exact hpop_elem
        rw [hpop_c, Std.bind_ok]
        simp [core.option.Option.Insts.CoreOpsTry_traitTry.branch, hadd01, hadd_fpu]
      -- Step 6: `prepare_tables`, `copy_frame_sound_generic`, `copy_frame_preserves_inv`, `cow_leaf_shared_refines_generic`
      have hpde_p_c : EntryModel.isPresent (userPde c.hw index.val) = true := by
        rw [hidx_val, hupde_c _ (by omega)]; exact hpde_p
      have hpde_w_c : (userPde c.hw index.val &&& 0x2#64) ≠ 0#64 := by
        rw [hidx_val, hupde_c _ (by omega)]; exact hpde_w
      have hpdpt_idx_c : EntryModel.isPae (E := E) = true →
          present64 (c.hw.ram c.hw.rootFrame (index.val / 262144)) = true ∧
          (c.hw.ram c.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64 := by
        intro hp; rw [hidx_val]
        obtain ⟨h1, h2, _⟩ := hpdpt_c hp ((ctx.hw.cr2.val / 4096) / 262144) (by omega)
        rw [h1, h2]; exact (hpdpt_pw hp).2
      have hprep := prepare_tables_present_writable_generic c_in index znum hinv_c hidx_lt hpde_p_c hpde_w_c hpdpt_idx_c
      have hload_idx := load_leaf_entry_generic c_in.hw index hinv_c hidx_lt hpde_p_c hpde_w_c hpdpt_idx_c
      have hraw_eq : c.hw.ram (leafPtFrame c.hw index.val) (leafPtIdx E index.val) =
          ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096)) := by
        rw [hidx_val]; exact hpte_c _ (by omega) hpde_p
      rcases hleaf_cow with ⟨hraw_p, hraw_nw, hraw_u, hraw_ro, hraw_for, hraw_refs⟩
      set oldRaw := c.hw.ram (leafPtFrame c.hw index.val) (leafPtIdx E index.val)
      set oldF := EntryModel.frameOf E oldRaw
      have holdF_eq : oldF = EntryModel.frameOf E
          (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))) := by
        dsimp only [oldF]; rw [hraw_eq]
      have htoRaw_old : EntryModel.toRaw (EntryModel.ofRaw (E := E) oldRaw) = oldRaw := by
        rw [EntryModel.toRaw_ofRaw]
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          exact bv_shared_cow_helpers.2.2.2.1 _ (hinv_c.ram_hi_zero hp (leafPtFrame c.hw index.val) (leafPtIdx E index.val))
        · rfl
      have htlb_kern_c : ∀ a : BitVec 64,
          (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → c.hw.tlb a = none := by
        intro a ha; rcases htlb_c a with h | h
        · exact h
        · rw [h]; exact htlb_kern a ha
      have hnew_ne_root_c : new_phys.bv ≠ c.hw.rootFrame := by rw [hrf_c]; exact hnew_ne_root
      have hnew_ne_pd_c : ∀ k, EntryModel.isPae (E := E) = true → k < 4 →
          new_phys.bv ≠ frame64 (c.hw.ram c.hw.rootFrame k) := by
        intro k hp hk
        by_cases hlt3 : k < 3
        · obtain ⟨_, _, hf_eq⟩ := hpdpt_c hp k hlt3
          rw [hf_eq]; exact hnew_ne_pd k hp hk
        · have hk3 : k = 3 := by omega
          subst hk3
          obtain ⟨_, _, hf3⟩ := hinv_c.pae_root_self hp
          rw [hf3]; exact hnew_ne_root_c
      have hnew_ne_pt_c : ∀ j, j < 786432 → EntryModel.isPresent (userPde c.hw j) = true →
          new_phys.bv ≠ leafPtFrame c.hw j := by
        intro j hj hpj; unfold leafPtFrame; rw [hupde_c j hj] at hpj ⊢; exact hnew_ne_pt j hj hpj
      have hnew_not_data_c : ∀ j, j < 786432 → EntryModel.isPresent (userPde c.hw j) = true →
          EntryModel.frameOf E (c.hw.ram (leafPtFrame c.hw j) (leafPtIdx E j)) ≠ new_phys.bv := by
        intro j hj hpj
        have hpj0 : EntryModel.isPresent (userPde ctx.hw j) = true := by rwa [← hupde_c j hj]
        rw [hpte_c j hj hpj0]; exact hnew_not_data j hj hpj0
      have hout_words_c : ∀ i, (if EntryModel.isPae (E := E) then 512 else 1024) ≤ i →
          c.hw.ram new_phys.bv i = c.hw.ram oldF i := by
        intro i hi
        have h1 : c.hw.ram new_phys.bv i = ctx.hw.ram new_phys.bv i :=
          congrFun (hram_ne_c new_phys.bv hnew_ne_root) i
        have hold_ne_root : oldF ≠ ctx.hw.rootFrame := by
          rw [holdF_eq]; exact hinv.root_not_data _ (by omega) hpde_p
        have h2 : c.hw.ram oldF i = ctx.hw.ram oldF i := congrFun (hram_ne_c oldF hold_ne_root) i
        rw [h1, h2, holdF_eq]; exact hout_words i hi
      have hnew_ne_cr3_c : EntryModel.isPae (E := E) = true → new_phys.bv ≠ c.hw.cr3Frame := by
        intro hp; have hv := (hinv_c.pae_cr3_valid hp).2
        cases hl : c.hw.eferLma
        · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hv
          intro heq; rw [← heq, hkf_c] at hv; rw [hv] at hnew_not_kern; cases hnew_not_kern
        · simp only [hl, ↓reduceIte] at hv; rw [hv.1, hpml4_c hp]; exact hnew_ne_pml4 hp
      have hcopy := copy_frame_sound_generic c_in.hw ⟨oldF⟩ new_phys hinv_c
        (by dsimp only [c_in]; rw [htemp_c]; exact htemp_pw)
        (by dsimp only [c_in]; rw [htemp_c, hrf_c]; exact htemp_disj.1)
        (by dsimp only [c_in]; rw [htemp_c]; change EntryModel.frameOf E _ ≠ oldF; rw [holdF_eq]; exact htemp_disj.2.1)
        (by dsimp only [c_in]; rw [htemp_c]; exact htemp_disj.2.2)
        hnew_ne_root_c hnew_ne_cr3_c (by change oldF < _; rw [holdF_eq]; exact hsrc_lt) hnew_lt
        htlb_kern_c hout_words_c
      have hinv_copy := copy_frame_preserves_inv c_in.hw oldF new_phys.bv hinv_c
        hnew_ne_root_c hnew_ne_pd_c hnew_ne_pt_c hnew_not_data_c hnew_ne_cr3_c htlb_kern_c
      have hcow_pair := cow_leaf_shared_refines_generic c_in index new_phys { core := sc_pop } c_in.state.input
        hinv_c hidx_lt hpde_p_c hpde_w_c hpdpt_idx_c
        (by change EntryModel.isPresent oldRaw = true; rw [hraw_eq]; exact hraw_p)
        (by change (oldRaw &&& 0x200#64) = 0#64; rw [hraw_eq]; exact hraw_ro)
        (by change (oldRaw &&& 0x800#64) = 0#64; rw [hraw_eq]; exact hraw_for)
        (by change 1 < c.hw.refs oldF; rw [hrefs_c, holdF_eq]; exact hraw_refs)
        htake hcopy hnew_lt hnew_ne_root_c hnew_ne_cr3_c hnew_ne_pd_c hnew_ne_pt_c
        (by rw [hzf_c]; exact hnew_ne_zero)
        (by rw [his_c]; exact hnew_not_shared)
        hnew_not_data_c hinv_copy
      let va_u : Std.Usize := ⟨BitVec.ofNat _ (index.val * 4096)⟩
      have hva_u_val : va_u.val = index.val * 4096 := by
        have hlt_u : index.val * 4096 < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        change (index.val * 4096) % 2 ^ UScalarTy.Usize.numBits = index.val * 4096
        exact Nat.mod_eq_of_lt hlt_u
      have hmul_va : (index * arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok va_u := by
        unfold arch_x86_core.arch_abi.PAGE_SIZE
        simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
        have h4096 : (4096#usize).val = 4096 := rfl
        split_ifs with h
        · dsimp only; congr 1; apply UScalar.eq_of_val_eq
          change index.val * (4096#usize).val = va_u.val; rw [h4096, hva_u_val]
        · exfalso; apply h; rw [decide_eq_true_eq]
          change index.val * (4096#usize).val < 2 ^ UScalarTy.Usize.numBits
          rw [h4096]; rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
      let pageVa : BitVec 64 := BitVec.ofNat 64 (index.val * 4096)
      have hpageVa_eq : (BitVec.setWidth 64 va_u.bv &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa := by
        apply BitVec.eq_of_toNat_eq
        have h1 : (BitVec.setWidth 64 va_u.bv).toNat = index.val * 4096 := by
          rw [BitVec.toNat_setWidth]
          have hlt64 : index.val * 4096 < 2 ^ 64 :=
            Nat.lt_of_lt_of_le (by omega : index.val * 4096 < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
          change va_u.val % 2 ^ 64 = index.val * 4096
          rw [hva_u_val, Nat.mod_eq_of_lt hlt64]
        have h2 : BitVec.setWidth 64 va_u.bv = pageVa := by
          apply BitVec.eq_of_toNat_eq; rw [h1]; dsimp only [pageVa]; rw [BitVec.toNat_ofNat]
          have hlt64 : index.val * 4096 < 2 ^ 64 :=
            Nat.lt_of_lt_of_le (by omega : index.val * 4096 < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
          exact (Nat.mod_eq_of_lt hlt64).symm
        rw [h2]; dsimp only [pageVa]
        have hbv_mul : BitVec.ofNat 64 (index.val * 4096) &&& 0xFFFF_FFFF_FFFF_F000#64 =
            BitVec.ofNat 64 (index.val * 4096) := by
          have : BitVec.ofNat 64 (index.val * 4096) = BitVec.ofNat 64 index.val <<< 12 := by
            apply BitVec.eq_of_toNat_eq
            rw [BitVec.toNat_shiftLeft, BitVec.toNat_ofNat, BitVec.toNat_ofNat, Nat.shiftLeft_eq]
            have hlt1 : index.val < 2 ^ 64 :=
              Nat.lt_of_lt_of_le (by omega : index.val < 2 ^ 32) (Nat.pow_le_pow_right (by omega) (by omega))
            rw [Nat.mod_eq_of_lt hlt1]
          rw [this]; bv_decide
        rw [hbv_mul]
      let ptF := leafPtFrame c.hw index.val
      let ptI := leafPtIdx E index.val
      let newRaw := ((oldRaw &&& ~~~(EntryModel.addrMask E)) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12) ||| 0x2#64
      let hw_copy : GenericHw E :=
        { c.hw with ram := fun f i => if f = new_phys.bv then c.hw.ram oldF i else c.hw.ram f i }
      let hw_final : GenericHw E :=
        { c.hw with
          ram := fun f i =>
            if f = ptF ∧ i = ptI then newRaw
            else if f = new_phys.bv then c.hw.ram oldF i
            else c.hw.ram f i
          refs := fun f => if f = oldF then c.hw.refs f - 1 else c.hw.refs f }
      let hw2 : GenericHw E :=
        { hw_final with tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa then none else hw_final.tlb a }
      have hinv1 : (GenericHw.hardwareInst E).X86Inst.invlpg hw_final va_u = ok hw2 := by
        simp only [GenericHw.hardwareInst, GenericHw.x86Inst, hpageVa_eq]; rfl
      have hinv2 : (GenericHw.hardwareInst E).X86Inst.invlpg hw2 va_u = ok hw2 := by
        simp only [GenericHw.hardwareInst, GenericHw.x86Inst, hpageVa_eq]; congr 1
        dsimp only [hw2]; congr 1; funext a; split_ifs <;> rfl
      have hpres_e : (EntryModel.inst (E := E)).present (EntryModel.ofRaw oldRaw) = ok true := by
        rw [EntryModel.present_def]; unfold arch_x86_core.paging.Entry.present.default
        have hfp : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
          unfold arch_x86_core.paging.flags.PRESENT; rfl
        rw [EntryModel.raw_eq, htoRaw_old, Std.bind_ok, hfp, Std.bind_ok]
        have hne : ((⟨oldRaw⟩ : Std.U64) &&& 1#u64) ≠ 0#u64 := by
          intro h0; unfold EntryModel.isPresent at hraw_p
          have hb0 : (oldRaw &&& 1#64) = 0#64 := congrArg UScalar.bv h0
          rw [hraw_eq] at hb0; simp [hb0] at hraw_p
        have hne_b : ((⟨oldRaw⟩ : Std.U64) &&& 1#u64 != 0#u64) = true := by simp [hne]
        simp [lift, hne_b]
      have hraw_e : (EntryModel.inst (E := E)).raw (EntryModel.ofRaw oldRaw) = ok ⟨oldRaw⟩ := by
        rw [EntryModel.raw_eq, htoRaw_old]
      have hnw_e : (EntryModel.inst (E := E)).hw_writable (EntryModel.ofRaw oldRaw) = ok false := by
        rw [EntryModel.hw_writable_def]; unfold arch_x86_core.paging.Entry.hw_writable.default
        have hfrw : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
          unfold arch_x86_core.paging.flags.READ_WRITE; rfl
        rw [EntryModel.raw_eq, htoRaw_old, Std.bind_ok, hfrw, Std.bind_ok]
        have hz : ((⟨oldRaw⟩ : Std.U64) &&& 2#u64) = 0#u64 := by
          apply UScalar.eq_of_val_eq; change (oldRaw &&& 2#64).toNat = 0; rw [hraw_eq, hraw_nw]; rfl
        have hz_b : ((⟨oldRaw⟩ : Std.U64) &&& 2#u64 != 0#u64) = false := by simp [hz]
        simp [lift, hz_b]
      have huser_u : ((⟨oldRaw⟩ : Std.U64) &&& 4#u64) ≠ 0#u64 := by
        intro h0; apply hraw_u; have := congrArg UScalar.bv h0; simpa [hraw_eq] using this
      have hro_u : ((⟨oldRaw⟩ : Std.U64) &&& 512#u64) = 0#u64 := by
        apply UScalar.eq_of_val_eq; change (oldRaw &&& 0x200#64).toNat = 0; rw [hraw_eq, hraw_ro]; rfl
      have hleaf_lt : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX := by
        unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
        change index.val < (786432#usize).val; have : (786432#usize).val = 786432 := rfl; omega
      let c_cow : arch_x86_core.core_state.Core (GenericHw E) :=
        { hw := hw_final, state := { c_in.state with supply := { core := sc_pop }, input := c_in.state.input } }
      have hres_core := CoreRefinement.resolve_low_pf_cow_resolves EntryModel.inst (GenericHw.hardwareInst E)
        c_in c_in c_cow index arch_x86_core.arch_abi.PAGE_SIZE va_u
        regs.err_code leg znum (EntryModel.ofRaw oldRaw) ⟨oldRaw⟩ (EntryModel.isPae (E := E)) hw2 hw2
        hprep hload_idx hpres_e hraw_e huser_u EntryModel.is_pae_eq hnoif hwrite hro_u hnw_e
        hav hleaf_lt hcow_pair.1 rfl hmul_va hinv1 hinv2
      -- Step 7: `fault_exit` (`fault_pages_current = 1 ≤ 6`, `newCnt ≥ 6` → `can_fault = true`)
      let newPeak : Std.Usize :=
        if 1#usize > c.state.supply.core.fault_pages_peak then 1#usize else c.state.supply.core.fault_pages_peak
      let sc_out : arch_x86_core.arch_ring0.SupplyCore :=
        { sc_pop with fault_depth := 0#usize, fault_pages_peak := newPeak }
      have hfexit : arch_x86_core.arch_ring0.SupplyCore.fault_exit sc_pop = ok sc_out := by
        unfold arch_x86_core.arch_ring0.SupplyCore.fault_exit arch_x86_core.arch_abi.page_supply.FAULT_PAGES
        have hsub11 : (1#usize - 1#usize : Result Std.Usize) = ok 0#usize := by
          simp only [HSub.hSub, Sub.sub, UScalar.sub]; split_ifs with h; · exfalso; omega
          · rfl
        have h1_le6 : (1#usize <= 6#usize) = true := by decide
        dsimp only [sc_pop, sc_out, sc_in, newPeak]
        simp only [hsub11, Std.bind_ok, ↓reduceIte, massert, h1_le6]
        split_ifs <;> simp only [Std.bind_ok]
      have hcan_out : arch_x86_core.arch_ring0.SupplyCore.can_fault sc_out = ok true := by
        unfold arch_x86_core.arch_ring0.SupplyCore.can_fault arch_x86_core.arch_ring0.ReserveCore.len
               arch_x86_core.arch_abi.page_supply.FAULT_PAGES
        have hne00 : ((0#usize) != 0#usize) = false := by decide
        dsimp only [sc_out, sc_pop, sc_in]
        simp only [hne00, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, Result.ok.injEq, decide_eq_true_eq]
        change (UScalar.cast .Usize newCnt : Std.Usize).val ≥ (6#usize).val
        rw [UScalar.cast_val_eq]
        have hnc_v : newCnt.val = ctx.state.supply.core.reserve.count.val - 1 := by
          change (ctx.state.supply.core.reserve.count.val - 1) % 2 ^ 64 = _
          exact Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le (by omega : ctx.state.supply.core.reserve.count.val - 1 < 64) (by decide))
        rw [hnc_v]
        have h6 : (6#usize).val = 6 := rfl
        have hlt_u : ctx.state.supply.core.reserve.count.val - 1 < 2 ^ UScalarTy.Usize.numBits := by
          rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
        rw [Nat.mod_eq_of_lt hlt_u, h6]; omega
      -- Step 8: `GenericInv hw2` via `cow_shared_invlpg_preserves_inv` applied to `hw_copy`!
      have hrf_copy : hw_copy.rootFrame = c.hw.rootFrame :=
        GenericHw.rootFrame_update_ram c.hw _ (fun hpe => by
          have hp : EntryModel.isPae (E := E) = true := hinv_c.cr4_pae_matches.symm.trans hpe
          cases c.hw.eferLma <;> simp [(hnew_ne_cr3_c hp).symm])
      have hram_root_copy : hw_copy.ram hw_copy.rootFrame = c.hw.ram c.hw.rootFrame := by
        rw [hrf_copy]; funext i; dsimp only [hw_copy]; simp [hnew_ne_root_c.symm]
      have hupde_copy : ∀ j, j < 786432 → userPde hw_copy j = userPde c.hw j := by
        intro j hj; unfold userPde; dsimp only
        cases hp : EntryModel.isPae (E := E)
        · simp only [Bool.false_eq_true, ↓reduceIte, hram_root_copy]
        · simp only [↓reduceIte, hram_root_copy]
          split_ifs
          · dsimp only [hw_copy]; simp [(hnew_ne_pd_c (j / 262144) hp (by omega)).symm]
          · rfl
      have hlpf_copy : ∀ j, j < 786432 → leafPtFrame hw_copy j = leafPtFrame c.hw j := by
        intro j hj; unfold leafPtFrame; rw [hupde_copy j hj]
      have holdRaw_copy : hw_copy.ram (leafPtFrame hw_copy index.val) (leafPtIdx E index.val) = oldRaw := by
        rw [hlpf_copy index.val hidx_lt]; dsimp only [hw_copy, oldRaw]
        simp [(hnew_ne_pt_c index.val hidx_lt hpde_p_c).symm]
      have hhw2_eq :
          ({ hw_copy with
            ram := fun f i =>
              if f = leafPtFrame hw_copy index.val ∧ i = leafPtIdx E index.val then
                ((hw_copy.ram (leafPtFrame hw_copy index.val) (leafPtIdx E index.val) &&&
                  ~~~(EntryModel.addrMask E)) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12) ||| 0x2#64
              else hw_copy.ram f i
            refs := fun f =>
              if f = EntryModel.frameOf E (hw_copy.ram (leafPtFrame hw_copy index.val) (leafPtIdx E index.val))
              then hw_copy.refs f - 1 else hw_copy.refs f
            tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa then none else hw_copy.tlb a } : GenericHw E) =
          hw2 := by
        rw [holdRaw_copy, hlpf_copy index.val hidx_lt]
      have hinv_hw2 : GenericInv hw2 := by
        rw [← hhw2_eq]
        exact cow_shared_invlpg_preserves_inv hw_copy index new_phys.bv hinv_copy hidx_lt
          (by rw [hupde_copy index.val hidx_lt]; exact hpde_p_c)
          hnew_lt (by rw [hrf_copy]; exact hnew_ne_root_c)
          (fun j hj hpj => by
            rw [hupde_copy j hj] at hpj; rw [hlpf_copy j hj]; exact hnew_ne_pt_c j hj hpj)
          (by dsimp only [hw_copy]; rw [hkf_c]; exact hnew_not_kern)
          (fun hp => by rw [hram_root_copy, hpml4_c hp]; exact hnew_ne_pml4 hp)
          htlb_kern_c
      have habs_hw2 : absGenericHw hw2 = absGenericHw c.hw := hcow_pair.2
      refine ⟨{ hw := hw2, state := { c.state with supply := { core := sc_out } } }, ?_, hinv_hw2, habs_hw2, rfl, hcan_out⟩
      rw [hdisp]
      unfold arch_x86_core.live_paging.handle_low_pf arch_x86_core.page_fault.handle_low_pf_guarded
      have hzp : (GenericHw.hardwareInst E).zero_page = ok 0#usize := rfl
      rw [hdiv_idx, Std.bind_ok, hzp, Std.bind_ok, hznum, Std.bind_ok, hfenter, Std.bind_ok]
      have hres_core' : arch_x86_core.page_fault.resolve_low_pf_core EntryModel.inst (GenericHw.hardwareInst E)
          c_in index regs.err_code leg znum = ok (true, { c_cow with hw := hw2 }) := hres_core
      rw [hres_core', Std.bind_ok]
      simp [c_cow, c_in, hfexit])

end ExecuteExtensions
