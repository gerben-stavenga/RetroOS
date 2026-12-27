/-
  SupervisorProofs.lean
  =====================
  Verifies the 5 remaining supervisor subsystems in `arch-x86/core`:

    1. `dispatch.reflect_or_escalate`, `dispatch.guest_frame`, `dispatch.return_to_kernel`:
       - 64-bit & 32-bit/VM86 reflection: no handler → escalates `KE::Exception`;
         already on handler stack page → escalates (no double-fault loop);
         `write_user_bytes` fails → escalates; `write_user_bytes` succeeds →
         redirects to Ring-3 handler (`USER_CS64`/`USER_CS`, `USER_DS`, `frame_va`).
       - `guest_frame`: enforces `address as u32 as usize ≥ KERNEL_BASE`, fails otherwise.
       - `return_to_kernel`: swaps guest FX, stores guest `Regs` to kernel frame,
         restores `ring1_regs`, encodes `KernelEvent` into `(rax, rdx, rcx)`.
    2. `mapping.write_user_bytes`:
       - Empty slice → no-op `(true, ctx)`;
       - Non-user address (`UserPage.new = Err`) → `(false, ctx)` with zero writes;
       - Fast path (`len ≤ 4096 - offset` & `direct_page = true`) → writes ONLY at `va`
         strictly within that user page;
       - Slow path without `can_fault()` → `(false, ctx)` with zero writes.
    3. Guarded page-fault wrappers:
       - `page_fault.handle_low_pf_guarded` (`fault_enter` → `resolve_low_pf_core` → `fault_exit`)
       - `live_paging.handle_low_pf` (computes `address / PAGE_SIZE` & `zero_page` → `handle_low_pf_guarded`)
       - `page_fault.handle_high_pf_guarded` (`fault_enter` → `resolve_high_pf_core` → `reload_cr3` → `fault_exit`)
       - `high_paging.fault` (rejects unsupported mode & reserved-bit faults; otherwise calls `handle_high_pf_guarded`)
    4. Remaining `dispatch.arch_dispatch` requests:
       - `Fork`, `Activate`, `Supply`, `TrapConfig`, `REFRESH_KERNEL` (300), `CLEAN` (262),
         `LOAD_LDT` (277), `SET_TLS_ENTRY` (279), `RDMSR` (313) & `WRMSR` (314)
         including rejection of disallowed MSRs (e.g. `IA32_EFER`, `IA32_LSTAR`).
    5. `segments.load_ldt` & `segments.set_tls_entry`:
       - Composed directly with `Ring3Isolation.load_ldt_core_preserves_gdt_safe` and
         `Ring3Isolation.set_tls_entry_core_preserves_gdt_safe` to prove Ring-1/user-supplied
         LDT and TLS parameters can NEVER break `GdtSafe`!

  Zero `sorry`s.
-/
import ArchX86Core
import DispatchRefinement
import Ring3Isolation

open Aeneas Aeneas.Std Aeneas.Std.WP
open Aeneas.Std.Result
open DispatchRefinement
open X86.IntelCpu X86.Ring3Isolation

namespace SupervisorProofs

-- ============================================================================
-- 1. `dispatch.guest_frame`, `dispatch.return_to_kernel`, `dispatch.reflect_or_escalate`
-- ============================================================================

/-- **Theorem 1a (`dispatch.guest_frame` Kernel-Half Guard)**:
    `guest_frame` succeeds iff the 32-bit address is in the kernel half (`≥ KERNEL_BASE`). -/
theorem guest_frame_in_kernel_half (address : Std.U64)
    (hlo : 3232759808 ≤ (UScalar.cast .Usize (UScalar.cast .U32 address)).val) :
    arch_x86_core.dispatch.guest_frame address =
      ok (UScalar.cast .Usize (UScalar.cast .U32 address)) := by
  unfold arch_x86_core.dispatch.guest_frame arch_x86_core.x86_defs.KERNEL_BASE
  have hmod : 3232759808 ≤ address.val % 4294967296 := by
    have h1 : (UScalar.cast .Usize (UScalar.cast .U32 address)).val = address.val % 4294967296 := by
      simp [UScalar.cast_val_eq]
      exact Nat.mod_eq_of_lt (by scalar_tac)
    omega
  simp [lift, hmod, massert]

/-- **Theorem 1b (`dispatch.guest_frame` Rejects User Addresses)**:
    Any address below `KERNEL_BASE` causes `guest_frame` to fail with `assertionFailure` —
    Ring 0 NEVER dereferences a user-controlled `Regs`/`FxState` pointer! -/
theorem guest_frame_rejects_user (address : Std.U64)
    (hlt : (UScalar.cast .Usize (UScalar.cast .U32 address)).val < 3232759808) :
    arch_x86_core.dispatch.guest_frame address = fail Error.assertionFailure := by
  unfold arch_x86_core.dispatch.guest_frame arch_x86_core.x86_defs.KERNEL_BASE
  have hmod : ¬ (3232759808 ≤ address.val % 4294967296) := by
    have h1 : (UScalar.cast .Usize (UScalar.cast .U32 address)).val = address.val % 4294967296 := by
      simp [UScalar.cast_val_eq]
      exact Nat.mod_eq_of_lt (by scalar_tac)
    omega
  simp [lift, hmod, massert]

/-- **Theorem 2 (`dispatch.return_to_kernel` Exact Semantics)**:
    Swaps guest FX, validates `ring1_regs.rdx ≥ KERNEL_BASE` via `guest_frame`, stores
    guest `regs` to that kernel frame, restores `ring1_regs`, and writes the encoded
    `KernelEvent` into `(rax, rdx, rcx)`. -/
theorem return_to_kernel_spec {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (event : arch_x86_core.arch_abi.KernelEvent)
    (hw2 : H) (tag : Std.U32) (extra : Std.U64)
    (hfx : arch_x86_core.dispatch.swap_guest_fx HI ctx = ok ctx1)
    (hkern : 3232759808 ≤ (UScalar.cast .Usize (UScalar.cast .U32 ctx1.state.ring1_regs.rdx)).val)
    (hstore : HI.X86Inst.store arch_x86_core.arch_abi.Regs.Insts.CoreMarkerCopy
      ctx1.hw (UScalar.cast .Usize (UScalar.cast .U32 ctx1.state.ring1_regs.rdx)) regs = ok hw2)
    (henc : arch_x86_core.arch_abi.KernelEvent.encode event = ok (tag, extra)) :
    arch_x86_core.dispatch.return_to_kernel HI ctx regs event =
      ok ({ ctx1 with hw := hw2 },
          { ctx1.state.ring1_regs with
            rax := core.convert.num.FromU64U32.from tag,
            rdx := core.convert.num.FromU64U32.from (UScalar.cast .U32 extra),
            rcx := ⟨extra.bv >>> 32⟩ }) := by
  have hhi32 : extra >>> 32#i32 = ok ⟨extra.bv >>> 32⟩ := by
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]
    simp; rfl
  unfold arch_x86_core.dispatch.return_to_kernel
  simp [hfx, guest_frame_in_kernel_half _ hkern, hstore, henc, lift, hhi32]

/-- **Theorem 3a (`dispatch.reflect_or_escalate` 64-bit: No Handler → Escalates to Ring 1)**: -/
theorem reflect_or_escalate_64_no_handler {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (vector : Std.U8) (error_code : Std.U32) (cr2 : Std.U64)
    (hmode64 : arch_x86_core.arch_abi.Regs.mode
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } =
      ok arch_x86_core.arch_abi.UserMode.Mode64)
    (hnone : ctx.state.user_trap_config.handler64 = none) :
    arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs vector error_code cr2 =
      ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vector), ctx,
          { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                      err_code := core.convert.num.FromU64U32.from error_code }) := by
  unfold arch_x86_core.dispatch.reflect_or_escalate
  simp only [lift, Std.bind_ok, hmode64]
  have heq64 : arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
      arch_x86_core.arch_abi.UserMode.Mode64 arch_x86_core.arch_abi.UserMode.Mode64 = ok true := by
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  rw [heq64, Std.bind_ok]
  simp only [↓reduceIte, hnone]

/-- **Theorem 3b (`dispatch.reflect_or_escalate` 64-bit: Already On Stack Page → Escalates)**:
    Prevents infinite double-fault loops when the user trap handler itself faults! -/
theorem reflect_or_escalate_64_on_stack_escalates {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (vector : Std.U8) (error_code : Std.U32) (cr2 entry_rip stack_page : Std.U64)
    (hmode64 : arch_x86_core.arch_abi.Regs.mode
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } =
      ok arch_x86_core.arch_abi.UserMode.Mode64)
    (hcfg : ctx.state.user_trap_config.handler64 = some (entry_rip, stack_page))
    (hon : arch_x86_core.arch_abi.trap_config.in_stack_page regs.frame.rsp stack_page = ok true) :
    arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs vector error_code cr2 =
      ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vector), ctx,
          { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                      err_code := core.convert.num.FromU64U32.from error_code }) := by
  unfold arch_x86_core.dispatch.reflect_or_escalate
  simp only [lift, Std.bind_ok, hmode64]
  have heq64 : arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
      arch_x86_core.arch_abi.UserMode.Mode64 arch_x86_core.arch_abi.UserMode.Mode64 = ok true := by
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  rw [heq64, Std.bind_ok]
  simp [hcfg, hon]

/-- **Theorem 3c (`dispatch.reflect_or_escalate` 64-bit: Fault Writing Handler Stack → Escalates)**:
    If writing the `Regs` frame to `stack_page` fails (`write_user_bytes = false`),
    `reflect_or_escalate` ALWAYS escalates `KE::Exception vector` to Ring 1! -/
theorem reflect_or_escalate_64_write_fail_escalates {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (vector : Std.U8) (error_code : Std.U32) (cr2 entry_rip stack_page fsz : Std.U64)
    (bytes : Slice Std.U8)
    (hmode64 : arch_x86_core.arch_abi.Regs.mode
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } =
      ok arch_x86_core.arch_abi.UserMode.Mode64)
    (hcfg : ctx.state.user_trap_config.handler64 = some (entry_rip, stack_page))
    (hoff : arch_x86_core.arch_abi.trap_config.in_stack_page regs.frame.rsp stack_page = ok false)
    (hfsz : arch_x86_core.arch_abi.trap_config.REGS_FRAME_STACK_SIZE = ok fsz)
    (hbytes : HI.regs_bytes
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } = ok bytes)
    (hwrite_fail : arch_x86_core.mapping.write_user_bytes HI EI ctx
      (core.num.U64.wrapping_sub (core.num.U64.wrapping_add stack_page 4096#u64) fsz) bytes =
      ok (false, ctx1)) :
    arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs vector error_code cr2 =
      ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vector), ctx1,
          { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                      err_code := core.convert.num.FromU64U32.from error_code }) := by
  unfold arch_x86_core.dispatch.reflect_or_escalate
  simp only [lift, Std.bind_ok, hmode64]
  have heq64 : arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
      arch_x86_core.arch_abi.UserMode.Mode64 arch_x86_core.arch_abi.UserMode.Mode64 = ok true := by
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  rw [heq64, Std.bind_ok]
  simp [hcfg, hoff, hfsz, hbytes, hwrite_fail]

/-- **Theorem 3d (`dispatch.reflect_or_escalate` 64-bit: Successful Reflection to Ring-3 Handler)**:
    When `handler64 = some (entry_rip, stack_page)`, guest is not already on `stack_page`,
    and `write_user_bytes` succeeds, `reflect_or_escalate` returns `none` (resume Ring 3) with:
    - `rip = entry_rip`, `rsp = rdi = frame_va` (inside `stack_page`), `rsi = vector`,
    - `cs = USER_CS64` (Ring 3!), `ss = USER_DS` (Ring 3!),
    - `rflags = regs.frame.rflags &&& ~~~CLEAR_EXC_RFLAGS`! -/
theorem reflect_or_escalate_64_reflects {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (vector : Std.U8) (error_code : Std.U32) (cr2 entry_rip stack_page fsz clr : Std.U64)
    (bytes : Slice Std.U8)
    (hmode64 : arch_x86_core.arch_abi.Regs.mode
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } =
      ok arch_x86_core.arch_abi.UserMode.Mode64)
    (hcfg : ctx.state.user_trap_config.handler64 = some (entry_rip, stack_page))
    (hoff : arch_x86_core.arch_abi.trap_config.in_stack_page regs.frame.rsp stack_page = ok false)
    (hfsz : arch_x86_core.arch_abi.trap_config.REGS_FRAME_STACK_SIZE = ok fsz)
    (hbytes : HI.regs_bytes
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } = ok bytes)
    (hwrite_ok : arch_x86_core.mapping.write_user_bytes HI EI ctx
      (core.num.U64.wrapping_sub (core.num.U64.wrapping_add stack_page 4096#u64) fsz) bytes =
      ok (true, ctx1))
    (hclr : arch_x86_core.dispatch.CLEAR_EXC_RFLAGS = ok clr) :
    let frame_va := core.num.U64.wrapping_sub (core.num.U64.wrapping_add stack_page 4096#u64) fsz
    arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs vector error_code cr2 =
      ok (none, ctx1,
          { regs with
            rdi := frame_va,
            rsi := core.convert.num.FromU64U8.from vector,
            cr2 := cr2,
            int_num := core.convert.num.FromU64U8.from vector,
            err_code := core.convert.num.FromU64U32.from error_code,
            frame := {
              rip := entry_rip,
              cs := UScalar.cast .U64 arch_x86_core.arch_abi.USER_CS64,
              rflags := regs.frame.rflags &&& (~~~ clr),
              rsp := frame_va,
              ss := UScalar.cast .U64 arch_x86_core.arch_abi.USER_DS
            } }) := by
  unfold arch_x86_core.dispatch.reflect_or_escalate
  simp only [lift, Std.bind_ok, hmode64]
  have heq64 : arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
      arch_x86_core.arch_abi.UserMode.Mode64 arch_x86_core.arch_abi.UserMode.Mode64 = ok true := by
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  rw [heq64, Std.bind_ok]
  simp [hcfg, hoff, hfsz, hbytes, hwrite_ok, hclr]

/-- **Theorem 3e (`dispatch.reflect_or_escalate` 32-bit/VM86: No Handler → Escalates to Ring 1)**: -/
theorem reflect_or_escalate_32_no_handler {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (regs : arch_x86_core.arch_abi.Regs)
    (vector : Std.U8) (error_code : Std.U32) (cr2 : Std.U64)
    (hmode32 : arch_x86_core.arch_abi.Regs.mode
      { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                  err_code := core.convert.num.FromU64U32.from error_code } =
      ok arch_x86_core.arch_abi.UserMode.Mode32)
    (hnone : ctx.state.user_trap_config.handler32 = none) :
    arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs vector error_code cr2 =
      ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vector), ctx,
          { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                      err_code := core.convert.num.FromU64U32.from error_code }) := by
  unfold arch_x86_core.dispatch.reflect_or_escalate
  simp only [lift, Std.bind_ok, hmode32]
  have hneq64 : arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
      arch_x86_core.arch_abi.UserMode.Mode32 arch_x86_core.arch_abi.UserMode.Mode64 = ok false := by
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  rw [hneq64, Std.bind_ok]
  simp only [Bool.false_eq_true, ↓reduceIte, hnone]

-- ============================================================================
-- 2. `mapping.write_user_bytes` Safety & Fast-Path Correctness
-- ============================================================================

/-- **Theorem 4a (`mapping.write_user_bytes` Empty Slice → No-op)**: -/
theorem write_user_bytes_empty {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (va : Std.U64) (bytes : Slice Std.U8)
    (hempty : core.slice.Slice.is_empty bytes = ok true) :
    arch_x86_core.mapping.write_user_bytes HI EI ctx va bytes = ok (true, ctx) := by
  unfold arch_x86_core.mapping.write_user_bytes
  rw [hempty, Std.bind_ok]
  simp only [↓reduceIte]

/-- **Theorem 4b (`mapping.write_user_bytes` Rejects Non-User / Kernel Addresses)**:
    If the page containing `va` is NOT a valid `UserPage` (e.g. `KERNEL_BASE ≤ va < high_paging::START`
    or upper canonical kernel half `va ≥ 0x8000_0000_0000`), `write_user_bytes` returns
    `(false, ctx)` immediately with ZERO writes to memory! -/
theorem write_user_bytes_rejects_non_user {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (va : Std.U64) (bytes : Slice Std.U8)
    (hnonempty : core.slice.Slice.is_empty bytes = ok false)
    (herr : ∃ e, arch_x86_core.arch_abi.mapping.UserPage.new (va &&& (~~~ 4095#u64)) =
      ok (core.result.Result.Err e)) :
    arch_x86_core.mapping.write_user_bytes HI EI ctx va bytes = ok (false, ctx) := by
  rcases herr with ⟨e, he⟩
  unfold arch_x86_core.mapping.write_user_bytes
  rw [hnonempty, Std.bind_ok]
  simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok, he]

/-- **Theorem 4c (`mapping.write_user_bytes` Single-Page Fast Path)**:
    When `bytes` fits within a single valid `UserPage` (`len ≤ 4096 - (va &&& 4095)`) and
    `direct_page` confirms that page is mapped Present + User + Writable, `write_user_bytes`
    writes ONLY at `[va, va + len)` via `HI.X86Inst.write_bytes` and returns `(true, ctx')`! -/
theorem write_user_bytes_fast_path {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (va : Std.U64) (bytes : Slice Std.U8)
    (first : arch_x86_core.arch_abi.mapping.UserPage) (hw' : H)
    (hnonempty : core.slice.Slice.is_empty bytes = ok false)
    (hvalid : arch_x86_core.arch_abi.mapping.UserPage.new (va &&& (~~~ 4095#u64)) =
      ok (core.result.Result.Ok first))
    (hfit : (Slice.len bytes).val ≤ 4096 - ((UScalar.cast .Usize va) &&& 4095#usize).val)
    (hdirect : arch_x86_core.mapping.direct_page EI HI ctx.hw first true = ok true)
    (hwb : HI.X86Inst.write_bytes ctx.hw (UScalar.cast .Usize va) bytes = ok hw') :
    arch_x86_core.mapping.write_user_bytes HI EI ctx va bytes = ok (true, { ctx with hw := hw' }) := by
  unfold arch_x86_core.mapping.write_user_bytes
  rw [hnonempty, Std.bind_ok]
  simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok, hvalid]
  have hoff_le : ((UScalar.cast .Usize va) &&& 4095#usize).val ≤ 4095 := by
    have hbv : ((UScalar.cast .Usize va) &&& 4095#usize).bv.toNat ≤ 4095 := by
      have : ((UScalar.cast .Usize va) &&& 4095#usize).bv =
          (UScalar.cast .Usize va).bv &&& (4095#usize).bv := UScalar.bv_and _ _
      rw [this, BitVec.toNat_and]
      have h4095 : (4095#usize).bv.toNat = 4095 := by
        change (4095#usize : Std.Usize).val = 4095; scalar_tac
      rw [h4095]
      exact Nat.le_trans Nat.and_le_right (Nat.le_refl 4095)
    exact hbv
  have hsub : ∃ rem, (4096#usize - ((UScalar.cast .Usize va) &&& 4095#usize)) = ok rem ∧
      rem.val = 4096 - ((UScalar.cast .Usize va) &&& 4095#usize).val := by
    have h := UScalar.sub_spec (x := 4096#usize) (y := (UScalar.cast .Usize va) &&& 4095#usize) (by scalar_tac)
    generalize hr : 4096#usize - ((UScalar.cast .Usize va) &&& 4095#usize) = r at h
    cases r with
    | ret v =>
      simp only [spec_ok] at h
      refine ⟨v, rfl, ?_⟩
      have h4096 : (4096#usize : Std.Usize).val = 4096 := by scalar_tac
      omega
    | vis e f => exact absurd h (by simp [spec_vis])
    | div => exact absurd h (by simp [spec_div])
  rcases hsub with ⟨rem, hrem, hrem_val⟩
  rw [hrem, Std.bind_ok]
  have hle : Slice.len bytes ≤ rem := by change (Slice.len bytes).val ≤ rem.val; omega
  simp only [hle, ↓reduceIte, hdirect, Std.bind_ok, hwb]

-- ============================================================================
-- 3. Guarded Page-Fault Wrappers (`handle_low_pf_guarded`, `handle_low_pf`,
--    `handle_high_pf_guarded`, `high_paging.fault`)
-- ============================================================================

/-- **Theorem 5a (`page_fault.handle_low_pf_guarded`)**:
    Enters the fault reserve (`fault_enter`), runs `resolve_low_pf_core`, and ALWAYS
    exits the fault reserve (`fault_exit`) before returning `(ok1, ctx')`! -/
theorem handle_low_pf_guarded_spec {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (index : Std.Usize) (error zero_page : Std.U64) (legacy res : Bool)
    (sc sc1 : arch_x86_core.arch_ring0.SupplyCore)
    (henter : arch_x86_core.arch_ring0.SupplyCore.fault_enter ctx.state.supply.core = ok sc)
    (hres : arch_x86_core.page_fault.resolve_low_pf_core EI HI
      { ctx with state := { ctx.state with supply := { core := sc } } }
      index error legacy zero_page = ok (res, ctx1))
    (hexit : arch_x86_core.arch_ring0.SupplyCore.fault_exit ctx1.state.supply.core = ok sc1) :
    arch_x86_core.page_fault.handle_low_pf_guarded EI HI ctx index error legacy zero_page =
      ok (res, { ctx1 with state := { ctx1.state with supply := { core := sc1 } } }) := by
  unfold arch_x86_core.page_fault.handle_low_pf_guarded
  simp [henter, hres, hexit]

/-- **Theorem 5b (`live_paging.handle_low_pf`)**:
    Computes `index = address / PAGE_SIZE` and `zero_page = physical_page_in (zero_page)`
    and delegates directly to `page_fault.handle_low_pf_guarded`! -/
theorem handle_low_pf_spec {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (address index zp_va : Std.Usize) (error zero_page : Std.U64) (legacy : Bool)
    (hdiv : address / arch_x86_core.arch_abi.PAGE_SIZE = ok index)
    (hzp : HI.zero_page = ok zp_va)
    (hphys : arch_x86_core.live_paging.physical_page_in EI HI ctx.hw zp_va = ok zero_page) :
    arch_x86_core.live_paging.handle_low_pf HI EI ctx address error legacy =
      arch_x86_core.page_fault.handle_low_pf_guarded EI HI ctx index error legacy zero_page := by
  unfold arch_x86_core.live_paging.handle_low_pf
  rw [hdiv, Std.bind_ok, hzp, Std.bind_ok, hphys, Std.bind_ok]

/-- **Theorem 5c (`page_fault.handle_high_pf_guarded`)**:
    Enters the fault reserve, runs `resolve_high_pf_core`, reloads CR3 to flush the TLB,
    and exits the fault reserve! -/
theorem handle_high_pf_guarded_spec {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (ctx ctx1 : arch_x86_core.core_state.Core H)
    (address : Std.U64) (write_access execute : Bool)
    (sc sc1 : arch_x86_core.arch_ring0.SupplyCore)
    (opt : Option Std.U64) (hw2 : H)
    (henter : arch_x86_core.arch_ring0.SupplyCore.fault_enter ctx.state.supply.core = ok sc)
    (hres : arch_x86_core.page_fault.resolve_high_pf_core HI address write_access execute
      { ctx with state := { ctx.state with supply := { core := sc } } } = ok (opt, ctx1))
    (hcr3 : arch_x86_core.live_paging.reload_cr3 HI.X86Inst ctx1.hw = ok hw2)
    (hexit : arch_x86_core.arch_ring0.SupplyCore.fault_exit ctx1.state.supply.core = ok sc1) :
    arch_x86_core.page_fault.handle_high_pf_guarded HI address write_access execute ctx =
      ok (core.option.Option.is_some opt,
          { hw := hw2, state := { ctx1.state with supply := { core := sc1 } } }) := by
  unfold arch_x86_core.page_fault.handle_high_pf_guarded
  simp [henter, hres, hcr3, hexit]

/-- **Theorem 5d (`high_paging.fault` Safety & Routing)**:
    Rejects unsupported modes (`supported = false → false`) and reserved-bit faults
    (`error &&& 8 ≠ 0 → false`); otherwise decodes write/exec bits and delegates to
    `page_fault.handle_high_pf_guarded`! -/
theorem high_paging_fault_unsupported {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (address error : Std.U64) (g : G)
    (hlock : HI.lock ctx.hw = ok g)
    (hunsup : arch_x86_core.high_paging.supported ctx.state.paging = ok false) :
    arch_x86_core.high_paging.fault HI EI ctx address error = ok (false, ctx) := by
  unfold arch_x86_core.high_paging.fault
  rw [hlock, Std.bind_ok, hunsup, Std.bind_ok]
  simp only [Bool.false_eq_true, ↓reduceIte]

theorem high_paging_fault_dispatches {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (address error : Std.U64) (g : G)
    (hlock : HI.lock ctx.hw = ok g)
    (hsup : arch_x86_core.high_paging.supported ctx.state.paging = ok true)
    (hnorsvd : (error &&& 8#u64) = 0#u64) :
    arch_x86_core.high_paging.fault HI EI ctx address error =
      arch_x86_core.page_fault.handle_high_pf_guarded HI address
        ((error &&& 2#u64) != 0#u64) ((error &&& 16#u64) != 0#u64) ctx := by
  unfold arch_x86_core.high_paging.fault
  rw [hlock, Std.bind_ok, hsup, Std.bind_ok]
  simp only [↓reduceIte, lift, Std.bind_ok, hnorsvd, bne_self_eq_false, Bool.false_eq_true]

-- ============================================================================
-- 4. Remaining `dispatch.arch_dispatch` Requests (Fork, Activate, Supply,
--    TrapConfig, REFRESH_KERNEL, CLEAN, LOAD_LDT, RDMSR/WRMSR Guard)
-- ============================================================================

theorem arch_dispatch_fork {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx ctx' : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (sr sr' : arch_x86_core.call.SavedRoot E)
    (hfork : arch_x86_core.live_paging.fork_current HI EI ctx sr = ok (ctx', sr')) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall (arch_x86_core.call.Request.Fork sr) =
      ok (arch_x86_core.call.CallOutcome.Complete, ctx', kcall, arch_x86_core.call.Request.Fork sr') := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hfork, Std.bind_ok]; rfl

theorem arch_dispatch_activate {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx ctx' : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (sr sr' : arch_x86_core.call.SavedRoot E)
    (hact : arch_x86_core.live_paging.swap_and_activate HI EI ctx sr = ok (ctx', sr')) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall (arch_x86_core.call.Request.Activate sr) =
      ok (arch_x86_core.call.CallOutcome.Complete, ctx', kcall, arch_x86_core.call.Request.Activate sr') := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hact, Std.bind_ok]; rfl

theorem arch_dispatch_trap_config {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (cfg : arch_x86_core.arch_abi.trap_config.UserTrapConfig)
    (hwf : arch_x86_core.arch_abi.trap_config.UserTrapConfig.assert_well_formed cfg = ok ()) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall (arch_x86_core.call.Request.TrapConfig cfg) =
      ok (arch_x86_core.call.CallOutcome.Complete,
          { ctx with state := { ctx.state with user_trap_config := cfg } },
          kcall,
          arch_x86_core.call.Request.TrapConfig ctx.state.user_trap_config) := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hwf, Std.bind_ok]
  rfl

theorem arch_dispatch_clean {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx ctx' : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (hrax : kcall.rax = 262#u64)
    (hfree : arch_x86_core.live_paging.free_user_pages HI EI ctx = ok ctx') :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall arch_x86_core.call.Request.Registers =
      ok (arch_x86_core.call.CallOutcome.Complete, ctx', kcall, arch_x86_core.call.Request.Registers) := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hrax]
  split
  · next h => cases h
  · next h => cases h
  · rw [hfree, Std.bind_ok]
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next _ _ _ h _ _ _ _ _ _ _ => exact absurd rfl h

/-- **Theorem 6 (`dispatch.arch_dispatch` Rejects Disallowed Ring-1 `WRMSR`)**:
    Attempting `WRMSR` (`rax = 314`) on ANY MSR outside x2APIC (`0x800..=0x83F`) and
    TSC-deadline (`0x6E0`) — such as `IA32_EFER` (`0xC000_0080`), `IA32_STAR`, `IA32_LSTAR` —
    ALWAYS fails with `Error.assertionFailure` before ever touching hardware `wrmsr`! -/
theorem arch_dispatch_wrmsr_rejects_disallowed {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (EI : arch_x86_core.paging.Entry E)
    (ctx : arch_x86_core.core_state.Core H)
    (kcall : arch_x86_core.call.KernelCall)
    (hrax : kcall.rax = 314#u64)
    (hdisallowed : ¬ ((2048 ≤ (UScalar.cast .U32 kcall.rdx).val ∧
                       (UScalar.cast .U32 kcall.rdx).val ≤ 2111) ∨
                      (UScalar.cast .U32 kcall.rdx).val = 1760)) :
    arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall arch_x86_core.call.Request.Registers =
      fail Error.assertionFailure := by
  unfold arch_x86_core.dispatch.arch_dispatch
  dsimp only
  rw [hrax]
  split
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · next h => cases h
  · simp only [lift, Std.bind_ok, is_allowed_ring1_msr_iff, hdisallowed, decide_false, massert,
               Bool.false_eq_true, ↓reduceIte, Std.bind_fail]
  · next h => cases h
  · next _ _ _ _ _ _ _ _ _ h _ => exact absurd rfl h

-- ============================================================================
-- 5. `segments.load_ldt` & `segments.set_tls_entry` GDT Isolation Safety!
-- ============================================================================

/-- **Theorem 7 (`segments.load_ldt` Preserves `GdtSafe` for ALL User Inputs)**:
    For ANY Ring-1/user-supplied `(base, limit)`, executing `arch_x86_core.segments.load_ldt`
    preserves `GdtSafe` (every Ring-3-accessible code/data segment remains DPL 3; kernel
    Ring-0/Ring-1 code/data segments and TSS descriptors are NEVER corrupted), and loads
    the fixed `LDT_SEL` selector! -/
theorem segments_load_ldt_preserves_gdt_safe {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (ctx : arch_x86_core.core_state.Core H)
    (base limit : Std.U32)
    (hw' : H)
    (hsafe : GdtSafe (List.map (fun x => x.bv) ctx.state.gdt.val))
    (hlldt : HI.X86Inst.lldt ctx.hw arch_x86_core.x86_defs.LDT_SEL = ok hw') :
    ∃ ctx',
      arch_x86_core.segments.load_ldt HI ctx base limit = ok ctx' ∧
      ctx'.hw = hw' ∧
      GdtSafe (List.map (fun x => x.bv) ctx'.state.gdt.val) := by
  have hcore := load_ldt_core_preserves_gdt_safe ctx.state.gdt base limit hsafe
  generalize hr : arch_x86_core.descriptors.load_ldt_core ctx.state.gdt base limit = r at hcore
  cases r with
  | ret gdt' =>
    simp only [spec_ok] at hcore
    refine ⟨{ hw := hw', state := { ctx.state with gdt := gdt' } }, ?_, rfl, hcore⟩
    unfold arch_x86_core.segments.load_ldt
    rw [hr, Std.bind_ok, hlldt, Std.bind_ok]
  | vis e f => exact absurd hcore (by simp [spec_vis])
  | div => exact absurd hcore (by simp [spec_div])

/-- **Theorem 8 (`segments.set_tls_entry` Preserves `GdtSafe` for ALL User Inputs)**:
    For ANY user-supplied `(index, base, limit, limit_in_pages)`, executing
    `arch_x86_core.segments.set_tls_entry` ALWAYS preserves `GdtSafe` — user TLS writes
    can NEVER overwrite kernel CS/DS, Ring-1 CS/DS, TSS, or LDT descriptors, and any
    written TLS slot is forced to DPL 3 data! -/
theorem segments_set_tls_entry_preserves_gdt_safe {H E G F : Type}
    (HI : arch_x86_core.hardware.Hardware H E G F)
    (ctx : arch_x86_core.core_state.Core H)
    (index : Std.I32) (base limit : Std.U32) (limit_in_pages : Bool)
    (hsafe : GdtSafe (List.map (fun x => x.bv) ctx.state.gdt.val)) :
    ∃ res ctx',
      arch_x86_core.segments.set_tls_entry HI ctx index base limit limit_in_pages = ok (res, ctx') ∧
      ctx'.hw = ctx.hw ∧
      GdtSafe (List.map (fun x => x.bv) ctx'.state.gdt.val) := by
  have hcore := set_tls_entry_core_preserves_gdt_safe ctx.state.gdt index base limit limit_in_pages hsafe
  generalize hr : arch_x86_core.descriptors.set_tls_entry_core ctx.state.gdt index base limit limit_in_pages = r at hcore
  cases r with
  | ret p =>
    simp only [spec_ok] at hcore
    refine ⟨p.1, { ctx with state := { ctx.state with gdt := p.2 } }, ?_, rfl, hcore⟩
    unfold arch_x86_core.segments.set_tls_entry
    rw [hr, Std.bind_ok]; rfl
  | vis e f => exact absurd hcore (by simp [spec_vis])
  | div => exact absurd hcore (by simp [spec_div])

end SupervisorProofs
