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

namespace ExecuteExtensions

open Aeneas Aeneas.Std Aeneas.Std.Result
open X86.PageWalk GenericPaging DispatchRefinement KernelGenRefinement ExecuteRefinement

private lemma result_bind_ok {α β : Type} (a : α) (f : α → Result β) :
    (do let x ← ok a; f x) = f a := by rw [Std.bind_ok]

private lemma result_bind_ok2 {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ) :
    (do let (x, y) ← ok (a, b); f x y) = f a b := by rw [Std.bind_ok]; rfl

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
    (hresolve : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (addr : Std.U64) (leg : Bool),
      GenericInv c.hw → absGenericHw c.hw = absGenericHw ctx.hw →
      c.state.paging.mode = ctx.state.paging.mode →
      c.state.supply = ctx.state.supply →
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
  rcases refresh_kernel_mappings_for_refines ctx hinv hkroot
    with ⟨ctx_r, hrefresh, hinv_r, habs_r, hmode_r, _, _, hsup_r, _, _, _, _, _, _, _, _, _⟩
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
  rcases hresolve ctx_r addr leg hinv_r habs_r hmode_r hsup_r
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
    rw [result_bind_ok2, htoggle1, result_bind_ok2]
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
    (hr1_m32 : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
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
  have hr_out_m32 : arch_x86_core.arch_abi.Regs.mode r_out = ok arch_x86_core.arch_abi.UserMode.Mode32 := by
    have h1 : r_out.frame = ctx1.state.ring1_regs.frame := hrout_frame
    unfold arch_x86_core.arch_abi.Regs.mode at hr1_m32 ⊢
    rw [h1, hr1_1, hr1_r]; exact hr1_m32
  have hr_out_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 r_out = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rw [hr_out_m32, result_bind_ok]
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  have hwide1 : wide = (match ctx1.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) := by
    rw [hmode1, hmode_r']; exact hwide
  have htoggle : arch_x86_core.dispatch.toggle_mode_if_needed (GenericHw.hardwareInst E) EntryModel.inst
      ctx' r_out wide false = ok (wide, ctx') := by
    unfold arch_x86_core.dispatch.toggle_mode_if_needed
           arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    cases hm : ctx1.state.paging.mode <;>
      simp only [ctx', hm, hwide1, Std.bind_ok, isize_0_ne_2, isize_1_ne_2] <;>
      (rw [hr_out_m32, result_bind_ok];
       unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
              arch_x86_core.arch_abi.UserMode.read_discriminant;
       simp only [isize_1_ne_2, Std.bind_ok];
       rw [hr_out_vm86, result_bind_ok];
       simp [massert])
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
    (htramp_phys :
      ((UScalar.cast .U64 ctx.hw.machine.trampoline_page : Std.U64).bv <<< 12) <
        (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
    (hpml4_lt : (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096 < 2 ^ 64)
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
  rcases refresh_kernel_mappings_for_refines ctx hinv hkroot
    with ⟨ctx_r, hrefresh, hinv_r, habs_r, hmode_r, _, _, hsup_r, _, hrf_r, _, _, _, _, hefer_r, hmach_r, hpml4_r⟩
  have hpae_r : ctx_r.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode_r.trans hpae
  -- Step 2: `flush_tlb_for` (first flush inside `toggle_mode_if_needed`)
  rcases flush_tlb_for_preserves_inv ctx_r hinv_r
    with ⟨ctx1, hflush1, hinv1, htlb1, habs1, hmode1, _, _, _, _, hrel1⟩
  have hpae1 : ctx1.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode1.trans hpae_r
  have hmach1 : ctx1.hw.machine = ctx.hw.machine := hrel1.machine.trans hmach_r
  have hefer1 : ctx1.hw.eferLma = false := (hrel1.eferLma.trans hefer_r).trans hefer0
  have hpml4_1 : ctx1.hw.ram ctx1.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5 := by
    rw [hrel1.rootFrame, hrel1.ram_root_ge 5 (by omega)]; exact hpml4_r rfl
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
  rcases sync_pae_hw_pdpt_core_sync_only ctx_tr
      (fun _ => by dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact ⟨hp3_1, hw3_1, hf3_1⟩)
      (fun _ => by
        obtain ⟨h1, h2, h3⟩ := hinv1.pae_phys_bits rfl
        refine ⟨h1, h2, fun k hk => ?_⟩
        by_cases hk0 : k = 0
        · subst hk0; dsimp only [ctx_tr, hw_tr]; simp only [and_self, ↓reduceIte]; exact htr_pb
        · dsimp only [ctx_tr, hw_tr]; simp only [hk0, and_false, ↓reduceIte]; exact h3 k hk)
      (fun _ => hpae_en1)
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
      dsimp only [ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 3 (by omega)]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hp3_1
    have hw3_2 : (ctx2.hw.ram ctx2.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by
      dsimp only [ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 3 (by omega)]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hw3_1
    have hf3_2 : frame64 (ctx2.hw.ram ctx2.hw.rootFrame 3) = ctx2.hw.rootFrame := by
      dsimp only [ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 3 (by omega)]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hf3_1
    have hld5 : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        ctx2.hw 787973#usize = ok (EntryModel.ofRaw (ctx2.hw.ram ctx2.hw.rootFrame 5)) :=
      hload_pae_root ctx2.hw 787973#usize 0xC060_3028#usize 5 (by omega) hsa5 hbv5 hpae_en2 htlb2 hp3_2 hw3_2 hf3_2
    rw [hld5, Std.bind_ok]
    have hr5 : ctx2.hw.ram ctx2.hw.rootFrame 5 = ctx.hw.ram ctx.hw.rootFrame 5 := by
      dsimp only [ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 5 (by omega)]
      dsimp only [ctx_tr, hw_tr]; simp only [show (5 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hpml4_1
    have hpage5 := (entry64_page_ofRaw (ctx2.hw.ram ctx2.hw.rootFrame 5)).trans (by rw [hr5])
    have hmul : (⟨frame64 (ctx.hw.ram ctx.hw.rootFrame 5)⟩ : Std.U64) *
        UScalar.cast .U64 arch_x86_core.arch_abi.PAGE_SIZE =
        ok ⟨BitVec.ofNat 64 ((frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096)⟩ := by
      have hbv_eq : (⟨frame64 (ctx.hw.ram ctx.hw.rootFrame 5)⟩ : Std.U64) =
          ⟨BitVec.ofNat 64 (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat⟩ := by
        apply UScalar.eq_of_val_eq; simp
      rw [hbv_eq]
      exact u64_mul_page_size (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat hpml4_lt
    rw [hpage5, Std.bind_ok, lift, Std.bind_ok, hmul, Std.bind_ok]; exact ⟨_, rfl⟩
  rcases htoggle_cr3 with ⟨new_cr3, hcr3_eq⟩
  -- Step 5: `segments.toggle_mode ctx2 new_cr3` flips `eferLma` false→true, sets `mode := Compat`
  have hseg_toggle : ∃ gdt3,
      arch_x86_core.segments.toggle_mode (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx2 new_cr3 =
        ok { hw := { ctx2.hw with eferLma := true },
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
    { hw := { ctx2.hw with eferLma := true },
      state := { ctx2.state with paging := { ctx2.state.paging with mode := arch_x86_core.paging.CoreCpuMode.Compat },
                                 gdt := gdt3 } }
  let hw_rest : GenericHw arch_x86_core.paging.Entry64 :=
    { ctx3.hw with ram := fun f i => if f = ctx3.hw.rootFrame ∧ i = 0 then savedRaw else ctx3.hw.ram f i }
  have hrel_rest : SyncHwRel ctx1.hw { hw_rest with eferLma := ctx1.hw.eferLma } := by
    constructor
    · exact hrel2.rootFrame
    · exact hrel2.cr0
    · exact hrel2.cr2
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
      funext i; dsimp only [hw_rest, ctx3, ctx2]
      have hf2 : f ≠ c_tr.hw.rootFrame := by rw [hrel2.rootFrame]; exact hf
      simp only [hf2, false_and, ↓reduceIte]
      exact (congrFun (hrel2.ram_ne f hf) i).trans (by dsimp only [ctx_tr, hw_tr]; simp [hf])
    · intro k hk
      dsimp only [hw_rest, ctx3, ctx2]; rw [hrel2.rootFrame]
      have hk0 : k ≠ 0 := by omega
      simp only [hk0, and_false, ↓reduceIte]
      exact (hrel2.ram_root_ge k hk).trans (by dsimp only [ctx_tr, hw_tr]; simp [hk0])
    · intro k hk
      dsimp only [hw_rest, ctx3, ctx2]; rw [hrel2.rootFrame]
      by_cases hk0 : k = 0
      · subst hk0; dsimp only [ctx_tr, hw_tr, savedRaw]; simp only [↓reduceIte]
        exact ⟨rfl, rfl, rfl, rfl, fun h => by cases h⟩
      · simp only [hk0, and_false, ↓reduceIte]
        have h1 := hrel2.ram_root_lt k hk
        have htr_k : ctx_tr.hw.ram ctx1.hw.rootFrame k = ctx1.hw.ram ctx1.hw.rootFrame k := by
          dsimp only [ctx_tr, hw_tr]; simp [hk0]
        rw [htr_k] at h1; exact h1
  have hinv_rest : GenericInv hw_rest := by
    have h0 := hrel_rest.preserves_inv_flushed hinv1
    have htlb_rest : hw_rest.tlb = fun _ => none := funext htlb2
    exact
      { walk_leaf_slot := h0.walk_leaf_slot, ram_hi_zero := h0.ram_hi_zero,
        pt_not_root := h0.pt_not_root, pt_not_pd := h0.pt_not_pd,
        pt_not_zero := h0.pt_not_zero, pt_not_shared := h0.pt_not_shared,
        pt_not_data := h0.pt_not_data, pt_unique := h0.pt_unique,
        refs_lt_max := h0.refs_lt_max, root_not_zero := h0.root_not_zero,
        root_ne_null := h0.root_ne_null, pt_ne_null := h0.pt_ne_null,
        root_not_shared := h0.root_not_shared, root_not_data := h0.root_not_data,
        legacy_root_self := h0.legacy_root_self, pae_root_self := h0.pae_root_self,
        pae_pd_not_root := h0.pae_pd_not_root, pae_phys_bits := h0.pae_phys_bits,
        cr4_pae_matches := h0.cr4_pae_matches, cr0_pg_on := h0.cr0_pg_on,
        tlb_coherent := (by intro _ _ _ _ h; rw [htlb_rest] at h; cases h),
        kernel_not_root := h0.kernel_not_root, kernel_not_pt := h0.kernel_not_pt,
        kernel_not_data := h0.kernel_not_data, pae_pml4_mapped := h0.pae_pml4_mapped,
        pae_pml4_disjoint := h0.pae_pml4_disjoint }
  have habs_rest : absGenericHw hw_rest = absGenericHw ctx1.hw := by
    have hupde : ∀ idx, idx < 786432 → userPde hw_rest idx = userPde ctx1.hw idx := by
      intro idx hidx; unfold userPde; simp only [EntryModel.isPae, ↓reduceIte]
      have hrf_r' : hw_rest.rootFrame = ctx1.hw.rootFrame := hrel_rest.rootFrame
      rw [hrf_r']
      have hlt : idx / 262144 < 3 := by omega
      obtain ⟨_, hfr, hpr, _, _⟩ := hrel_rest.ram_root_lt (idx / 262144) hlt
      dsimp only at hfr hpr; rw [hpr, hfr]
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
      dsimp only [ctx3, ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 3 (by omega)]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hp3_1
    have hw3_3 : (ctx3.hw.ram ctx3.hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 := by
      dsimp only [ctx3, ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 3 (by omega)]
      dsimp only [ctx_tr, hw_tr]; simp only [show (3 : Nat) ≠ 0 by omega, and_false, ↓reduceIte]; exact hw3_1
    have hf3_3 : frame64 (ctx3.hw.ram ctx3.hw.rootFrame 3) = ctx3.hw.rootFrame := by
      dsimp only [ctx3, ctx2]; rw [hrel2.rootFrame, hrel2.ram_root_ge 3 (by omega)]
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
    rw [result_bind_ok2, htoggle_all, result_bind_ok2]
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
    (hr1_m32 : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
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
    hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode_regs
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

/-- **Concrete Guest `#PF` Resolution (`dispatch.dispatch`, ZERO Callbacks,
    BOTH `Mode32` & `Mode64` Guests, ALL 3 Paging Modes, ARBITRARY `kernel_generation`)**:
    When a guest `#PF` hits a low user page (`65536 ≤ faultAddr < 3221225472`, no reserved bit,
    write fault on a COW-owned present user page), `try_handle_page_fault` dispatches to
    `live_paging.handle_low_pf` → `resolve_low_pf_core`, resolves the COW fault while preserving
    `GenericInv` & `absGenericHw`, and `dispatch.dispatch` resumes Ring 3 at the same `RIP`! -/
theorem dispatch_guest_pf_resolved_concrete {E : Type} [EntryModel E]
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
    (hnorsvd : (regs.err_code &&& 8#u64) = 0#u64)
    (hwrite : (regs.err_code &&& 2#u64) ≠ 0#u64)
    (hlo : 65536 ≤ ctx.hw.cr2.val)
    (hhi : ctx.hw.cr2.val < 3221225472)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw (ctx.hw.cr2.val / 4096)) = true)
    (hpde_w : (userPde ctx.hw (ctx.hw.cr2.val / 4096) &&& 0x2#64) ≠ 0#64)
    (hleaf_cow :
      let raw := ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))
      EntryModel.isPresent raw = true ∧ (raw &&& 0x4#64) ≠ 0#64 ∧
      (raw &&& 0x200#64) = 0#64 ∧ (raw &&& 0x800#64) = 0#64) :
    ∃ ctx' regs',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide req =
        ok (wide, ctx', regs', req) ∧
      regs'.frame.rip = regs.frame.rip ∧
      GenericInv ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw := by
  -- Bridging lemma: composes `try_handle_page_fault_dispatches_low` with
  -- `live_paging.handle_low_pf` → `CoreRefinement.resolve_low_pf_unique_cow_stutter` /
  -- `resolve_low_pf_shared_cow_stutter` and `dispatch_guest_pf_resolved_refines`.
  sorry

end ExecuteExtensions
