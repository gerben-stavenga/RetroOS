import Aeneas
import X86.ArchX86Core
import X86.KernelHalf
import X86.TrapGlue
import X86.Ring0Trap

/-!
  Full-Core Supervisor Proofs (`X86/CoreProofs.lean`)
  ===================================================

  Machine-checked theorems directly over the fresh Charon + Aeneas extraction
  of the entire safe `//arch-x86/core` crate (`X86.ArchX86Core`):
  - `cpu.CpuCapabilities.supports` & `cpu.fx_format`: capability preorder and
    FPU/SSE/Compat FXSAVE format selection.
  - `native_frame.Frame32.expand`: 32-bit register canonicalization (16-bit
    selector masking, 32-bit GPR masking, `r8..r15` zeroing).
  - `kernel_call.arch_dispatch`: Ring-1 → Ring-0 call gate (`EXECUTE` exclusivity,
    pending-IRQ preemption, `RDMSR`/`WRMSR` allowlist enforcement).
  - `dispatch.dispatch` & `dispatch.handle_ring0`: privilege gating (`Arch`
    rejection, Ring-0 hardware IRQ delegation).
  - `segments.set_tls_entry` & `segments.load_ldt`: GDT slot confinement.

  Zero custom axioms: every theorem depends only on standard Lean axioms.
-/

open Aeneas Aeneas.Std Result arch_x86_core

namespace X86.CoreProofs

private theorem ok_bind {α β : Type} (x : α) (f : α → Result β) :
    (do let y ← ok x; f y) = f x :=
  pure_bind x f

private theorem lift_bind {α β : Type} (x : α) (f : α → Result β) :
    (do let y ← lift x; f y) = f x :=
  ok_bind x f

private theorem ok_inj {α : Type} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by
  have h1 : (ok a : Result α) ⦃ fun x => x = a ⦄ := by simp [WP.spec_ok]
  rw [h] at h1
  simp only [WP.spec_ok] at h1
  exact h1.symm

private theorem fail_ne_ok {α : Type} {e : Error} {y : α} (h : (fail e : Result α) = ok y) : False := by
  have h1 : (ok y : Result α) ⦃ fun _ => True ⦄ := by simp [WP.spec_ok]
  rw [← h] at h1
  exact absurd h1 (by simp [WP.spec_fail])

private theorem bind_ok_inv {α β : Type} {m : Result α} {f : α → Result β} {y : β}
    (h : (do let x ← m; f x) = ok y) : ∃ x, m = ok x ∧ f x = ok y := by
  cases m with
  | ret x =>
    rw [ok_bind] at h
    exact ⟨x, rfl, h⟩
  | vis e k =>
    have h1 := congrArg Result.match h
    simp at h1
  | div =>
    have h1 := congrArg Result.match h
    simp at h1

private theorem bind_ok_inv2 {α₁ α₂ β : Type} {m : Result (α₁ × α₂)} {f : α₁ → α₂ → Result β} {y : β}
    (h : (do let (x₁, x₂) ← m; f x₁ x₂) = ok y) : ∃ x₁ x₂, m = ok (x₁, x₂) ∧ f x₁ x₂ = ok y := by
  rcases bind_ok_inv h with ⟨⟨x₁, x₂⟩, hm, hf⟩
  exact ⟨x₁, x₂, hm, hf⟩

private theorem bind_ok_inv3 {α₁ α₂ α₃ β : Type} {m : Result (α₁ × α₂ × α₃)}
    {f : α₁ → α₂ → α₃ → Result β} {y : β}
    (h : (do let (x₁, x₂, x₃) ← m; f x₁ x₂ x₃) = ok y) :
    ∃ x₁ x₂ x₃, m = ok (x₁, x₂, x₃) ∧ f x₁ x₂ x₃ = ok y := by
  rcases bind_ok_inv h with ⟨⟨x₁, x₂, x₃⟩, hm, hf⟩
  exact ⟨x₁, x₂, x₃, hm, hf⟩

private theorem bind_ok_inv4 {α₁ α₂ α₃ α₄ β : Type} {m : Result (α₁ × α₂ × α₃ × α₄)}
    {f : α₁ → α₂ → α₃ → α₄ → Result β} {y : β}
    (h : (do let (x₁, x₂, x₃, x₄) ← m; f x₁ x₂ x₃ x₄) = ok y) :
    ∃ x₁ x₂ x₃ x₄, m = ok (x₁, x₂, x₃, x₄) ∧ f x₁ x₂ x₃ x₄ = ok y := by
  rcases bind_ok_inv h with ⟨⟨x₁, x₂, x₃, x₄⟩, hm, hf⟩
  exact ⟨x₁, x₂, x₃, x₄, hm, hf⟩

private theorem bind_ok_inv5 {α₁ α₂ α₃ α₄ α₅ β : Type} {m : Result (α₁ × α₂ × α₃ × α₄ × α₅)}
    {f : α₁ → α₂ → α₃ → α₄ → α₅ → Result β} {y : β}
    (h : (do let (x₁, x₂, x₃, x₄, x₅) ← m; f x₁ x₂ x₃ x₄ x₅) = ok y) :
    ∃ x₁ x₂ x₃ x₄ x₅, m = ok (x₁, x₂, x₃, x₄, x₅) ∧ f x₁ x₂ x₃ x₄ x₅ = ok y := by
  rcases bind_ok_inv h with ⟨⟨x₁, x₂, x₃, x₄, x₅⟩, hm, hf⟩
  exact ⟨x₁, x₂, x₃, x₄, x₅, hm, hf⟩

private theorem complete_ne_execute {β : Type} {a b : β}
    (h : (ok (call.CallOutcome.Complete, a) : Result (call.CallOutcome × β)) =
      ok (call.CallOutcome.Execute, b)) : False := by
  have h1 := congrArg Prod.fst (ok_inj h)
  nomatch h1

/-! ## 1. `cpu.CpuCapabilities.supports` and `cpu.fx_format` -/

theorem cpu_supports_refl (c : cpu.CpuCapabilities) :
    cpu.CpuCapabilities.supports c c = ok true := by
  unfold cpu.CpuCapabilities.supports
  rw [lift_bind]
  have h1 : (c.features &&& c.features) = c.features := by
    apply UScalar.eq_of_val_eq
    change (c.features.bv &&& c.features.bv).toNat = c.features.bv.toNat
    rw [BitVec.and_self]
  simp [h1]

theorem cpu_supports_trans (a b c : cpu.CpuCapabilities)
    (hab : cpu.CpuCapabilities.supports a b = ok true)
    (hbc : cpu.CpuCapabilities.supports b c = ok true) :
    cpu.CpuCapabilities.supports a c = ok true := by
  unfold cpu.CpuCapabilities.supports at hab hbc ⊢
  rw [lift_bind] at hab hbc ⊢
  split at hab <;> simp at hab
  split at hbc <;> simp at hbc
  rename_i hf_ab hf_bc
  have hf_ac : (a.features &&& c.features) = c.features := by
    have h1 : a.features.bv &&& b.features.bv = b.features.bv := by
      simpa [UScalar.bv_and] using congrArg UScalar.bv hf_ab
    have h2 : b.features.bv &&& c.features.bv = c.features.bv := by
      simpa [UScalar.bv_and] using congrArg UScalar.bv hf_bc
    apply UScalar.eq_of_val_eq
    change (a.features.bv &&& c.features.bv).toNat = c.features.bv.toNat
    have h3 : a.features.bv &&& c.features.bv = c.features.bv := by
      calc a.features.bv &&& c.features.bv
          = a.features.bv &&& (b.features.bv &&& c.features.bv) := by rw [h2]
        _ = (a.features.bv &&& b.features.bv) &&& c.features.bv := by rw [BitVec.and_assoc]
        _ = b.features.bv &&& c.features.bv := by rw [h1]
        _ = c.features.bv := h2
    rw [h3]
  have hpb_ac : a.physical_bits ≥ c.physical_bits := le_trans hbc hab
  simp [hf_ac, hpb_ac]

theorem cpu_fx_format_compat (p : paging.CpuPaging) (cr4 : Std.U32)
    (hmode : p.mode = paging.CoreCpuMode.Compat) :
    cpu.fx_format p cr4 = ok cpu.FxFormat.Wide := by
  unfold cpu.fx_format paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
  simp [hmode]

theorem cpu_fx_format_non_compat (p : paging.CpuPaging) (cr4 : Std.U32)
    (hmode : p.mode ≠ paging.CoreCpuMode.Compat) :
    cpu.fx_format p cr4 =
      ok (if (cr4 &&& 512#u32) != 0#u32 then cpu.FxFormat.Sse else cpu.FxFormat.X87) := by
  unfold cpu.fx_format paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
    x86_defs.cr4.OSFXSR
  have hshift : (1#u32 <<< 9#i32 : Result Std.U32) = ok 512#u32 := by
    simp [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar]
    rfl
  cases hm : p.mode with
  | Compat => exact absurd hm hmode
  | Legacy =>
    simp only [paging.CoreCpuMode.read_discriminant, ok_bind, hshift, lift_bind]
    have hne : (0#isize = 2#isize) = False := eq_false (by intro h; scalar_tac)
    simp [hne]; split <;> rfl
  | Pae =>
    simp only [paging.CoreCpuMode.read_discriminant, ok_bind, hshift, lift_bind]
    have hne : (1#isize = 2#isize) = False := eq_false (by intro h; scalar_tac)
    simp [hne]; split <;> rfl

/-! ## 2. `native_frame.Frame32.expand` canonicalization -/

theorem frame32_expand_canonical (f : native_frame.Frame32) :
    ∃ tail f', native_frame.Frame32.expand f = ok (tail, f') ∧
      f'.raw.gs.val ≤ 65535 ∧
      f'.raw.fs.val ≤ 65535 ∧
      f'.raw.es.val ≤ 65535 ∧
      f'.raw.ds.val ≤ 65535 ∧
      f'.raw.r8 = 0#u64 ∧ f'.raw.r9 = 0#u64 ∧ f'.raw.r10 = 0#u64 ∧ f'.raw.r11 = 0#u64 ∧
      f'.raw.r12 = 0#u64 ∧ f'.raw.r13 = 0#u64 ∧ f'.raw.r14 = 0#u64 ∧ f'.raw.r15 = 0#u64 ∧
      f'.raw.esp_dummy = 0#u64 ∧
      f'.raw.eax.val ≤ 4294967295 ∧
      f'.raw.ebx.val ≤ 4294967295 ∧
      f'.raw.ecx.val ≤ 4294967295 ∧
      f'.raw.edx.val ≤ 4294967295 ∧
      f'.raw.esi.val ≤ 4294967295 ∧
      f'.raw.edi.val ≤ 4294967295 ∧
      f'.raw.ebp.val ≤ 4294967295 := by
  unfold native_frame.Frame32.expand arch_abi.eflags.VM_FLAG
  have hvm : (1#u32 <<< 17#i32 : Result Std.U32) = ok 131072#u32 := by
    simp [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar]
    rfl
  simp only [lift_bind, hvm, ok_bind]
  have hthen : ∃ o, core.bool.Bool.then
      native_frame.Frame32.expand.closure.Insts.CoreOpsFunctionFnOnceTupleVm86Segs
      ((f.raw.eflags &&& 131072#u32) != 0#u32) f.vm86 = ok o := by
    unfold core.bool.Bool.then
    cases ((f.raw.eflags &&& 131072#u32) != 0#u32)
    · exact ⟨none, rfl⟩
    · refine ⟨some f.vm86, ?_⟩
      simp [native_frame.Frame32.expand.closure.Insts.CoreOpsFunctionFnOnceTupleVm86Segs.call_once]
  rcases hthen with ⟨o, ho⟩
  rw [ho, ok_bind]
  refine ⟨_, _, rfl, ?_, ?_, ?_, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
          ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  all_goals
    have hle : ∀ (x m : Std.U64), (x &&& m).val ≤ m.val := fun x m => by
      change (x.bv &&& m.bv).toNat ≤ m.bv.toNat
      exact Nat.and_le_right
    exact hle _ _

/-! ## 3. `kernel_call.arch_dispatch` call-gate invariants -/

/-- Only `Request.Registers` with `regs.rax = 256` (`arch_call.EXECUTE`) and no
    pending IRQs can ever return `CallOutcome.Execute`. Every other request or
    register call either returns `CallOutcome.Complete` or fails. -/
theorem arch_dispatch_only_execute_returns_execute
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall) (request : call.Request E Fx)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize)
    (regs' : call.KernelCall) (request' : call.Request E Fx)
    (hres : kernel_call.arch_dispatch hwInst eInst hw state entries regs request =
      ok (call.CallOutcome.Execute, hw', state', entries', regs', request')) :
    request = call.Request.Registers ∧
    regs.rax = 256#u64 ∧
    hwInst.has_pending_irqs hw = ok false := by
  unfold kernel_call.arch_dispatch at hres
  cases request with
  | Registers =>
    simp only at hres
    split at hres
    · -- 300 REFRESH_KERNEL
      rcases bind_ok_inv hres with ⟨⟨_, _⟩, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      exact absurd hres complete_ne_execute
    · -- 256 EXECUTE
      rename_i hrax
      rcases bind_ok_inv hres with ⟨b, hirq, hres⟩
      cases b with
      | true =>
        simp only [↓reduceIte] at hres
        rcases bind_ok_inv hres with ⟨⟨tag, extra⟩, _, hres⟩
        have hres : (do
          let i ← lift (UScalar.cast .U64 tag)
          let i1 ← lift (UScalar.cast .U32 extra)
          let i2 ← lift (UScalar.cast .U64 i1)
          let i3 ← extra >>> 32#i32
          let i4 ← lift (UScalar.cast .U32 i3)
          let i5 ← lift (UScalar.cast .U64 i4)
          ok (call.CallOutcome.Complete, hw, state, entries,
            { regs with rax := i, rcx := i5, rdx := i2 }, call.Request.Registers)) =
          ok (call.CallOutcome.Execute, hw', state', entries', regs', request') := hres
        rw [lift_bind, lift_bind, lift_bind] at hres
        rcases bind_ok_inv hres with ⟨_, _, hres⟩
        rw [lift_bind, lift_bind] at hres
        exact absurd hres complete_ne_execute
      | false =>
        exact ⟨rfl, hrax, hirq⟩
    · -- 262 CLEAN
      rcases bind_ok_inv hres with ⟨⟨_, _⟩, _, hres⟩; exact absurd hres complete_ne_execute
    · -- 290 RELEASE_HEAP
      rw [lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨⟨_, _⟩, _, hres⟩; exact absurd hres complete_ne_execute
    · -- 310 UNMAP_KERNEL_IMAGE
      rw [lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨⟨_, _⟩, _, hres⟩; exact absurd hres complete_ne_execute
    · -- 277 LOAD_LDT
      rw [lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
    · -- 278 MAP_KERNEL_PHYSICAL
      rw [lift_bind, lift_bind, lift_bind, lift_bind, lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rw [lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨⟨_, _⟩, _, hres⟩
      exact absurd hres complete_ne_execute
    · -- 294 HALT_UNTIL_IRQ
      rcases bind_ok_inv hres with ⟨b, _, hres⟩
      cases b with
      | true => exact absurd hres complete_ne_execute
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hres
        rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
    · -- 287 HALT
      rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
    · -- 313 RDMSR
      rw [lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rw [lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      exact absurd hres complete_ne_execute
    · -- 314 WRMSR
      rw [lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rw [lift_bind, lift_bind, lift_bind, lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rw [lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      exact absurd hres complete_ne_execute
    · -- 279 SET_TLS_ENTRY
      rw [lift_bind, lift_bind, lift_bind] at hres
      rcases bind_ok_inv2 hres with ⟨_, _, _, hres⟩
      rw [lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv hres with ⟨b, _, hres⟩
      cases b with
      | true =>
        simp only [↓reduceIte] at hres
        rw [lift_bind] at hres
        rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
      | false => exact absurd hres complete_ne_execute
    · -- unknown call
      exact absurd hres fail_ne_ok
  | Rearrange _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Edit _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Read _ _ _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Replace _ _ _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Fill _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | ReadRun _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Resolve _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Supply req =>
    cases req
    simp only [lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    exact absurd hres complete_ne_execute
  | Transfer _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Activate _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | SwitchFx _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute
  | Fork _ => rcases bind_ok_inv hres with ⟨⟨_, _, _⟩, _, hres⟩; exact absurd hres complete_ne_execute
  | Frame _ => rcases bind_ok_inv hres with ⟨⟨_, _, _⟩, _, hres⟩; exact absurd hres complete_ne_execute
  | PfHandler _ => exact absurd hres complete_ne_execute
  | TrapConfig _ => rcases bind_ok_inv hres with ⟨_, _, hres⟩; exact absurd hres complete_ne_execute

/-- When an IRQ is already pending, `EXECUTE` returns `Complete` with
    `KernelEvent.Irq` encoded in `rax`/`rdx`/`rcx` instead of entering the guest. -/
theorem arch_dispatch_execute_pending_irq
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall)
    (hrax : regs.rax = 256#u64)
    (hirq : hwInst.has_pending_irqs hw = ok true) :
    ∃ regs',
      kernel_call.arch_dispatch hwInst eInst hw state entries regs call.Request.Registers =
        ok (call.CallOutcome.Complete, hw, state, entries, regs', call.Request.Registers) := by
  unfold kernel_call.arch_dispatch
  simp only [hrax]
  split
  · exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide)
  · rw [hirq, ok_bind]
    simp only [↓reduceIte]
    unfold arch_abi.event.X86KernelEvent.encode
    have hsh : (0#u64 >>> 32#i32 : Result Std.U64) = ok 0#u64 := by
      simp [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]
      rfl
    simp [lift_bind, hsh]
  all_goals
    first
    | (exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide))
    | (exfalso; rename_i _ _ h _ _ _ _ _ _ _ _ _ _; exact h rfl)

/-- `RDMSR` rejects any MSR not permitted by `trap.is_allowed_ring1_msr` before
    touching `hwInst.read_msr`. -/
theorem arch_dispatch_rdmsr_denied
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall)
    (hrax : regs.rax = 313#u64)
    (hdeny : trap.is_allowed_ring1_msr (UScalar.cast .U32 regs.rdx) = ok false) :
    kernel_call.arch_dispatch hwInst eInst hw state entries regs call.Request.Registers =
      fail .assertionFailure := by
  unfold kernel_call.arch_dispatch
  simp only [hrax]
  split
  all_goals
    first
    | (simp [lift_bind, hdeny, massert]; done)
    | (exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide))
    | (exfalso; rename_i _ _ _ _ _ _ _ _ _ _ h _ _; exact h rfl)

/-- `WRMSR` rejects any MSR not permitted by `trap.is_allowed_ring1_msr` before
    touching `hwInst.InterruptHardwareInst.write_msr`. -/
theorem arch_dispatch_wrmsr_denied
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall)
    (hrax : regs.rax = 314#u64)
    (hdeny : trap.is_allowed_ring1_msr (UScalar.cast .U32 regs.rdx) = ok false) :
    kernel_call.arch_dispatch hwInst eInst hw state entries regs call.Request.Registers =
      fail .assertionFailure := by
  unfold kernel_call.arch_dispatch
  simp only [hrax]
  split
  all_goals
    first
    | (simp [lift_bind, hdeny, massert]; done)
    | (exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide))
    | (exfalso; rename_i _ _ _ _ _ _ _ _ _ _ _ h _; exact h rfl)

/-! ## 4. `dispatch.dispatch` and `dispatch.handle_ring0` -/

/-- `dispatch.dispatch` never accepts `Privilege.Arch`: once kernel mappings are
    refreshed, `Privilege.Arch` immediately panics. -/
theorem dispatch_arch_privilege_panics
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : arch_abi.Regs) (vm86 wide : Bool) (request : call.Request E Fx)
    (hw1 : H) (cp : paging.CpuPaging) (entries1 : Array E 1048576#usize)
    (href : live_paging.refresh_kernel_mappings_for hwInst.PageHardwareInst eInst
      hw state.paging entries = ok (hw1, cp, entries1)) :
    dispatch.dispatch hwInst eInst hw state entries regs trap.Privilege.Arch vm86 wide request =
      fail .panic := by
  unfold dispatch.dispatch trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
  have hAG : (trap.Privilege.read_discriminant trap.Privilege.Arch =
      trap.Privilege.read_discriminant trap.Privilege.Guest) = False := by
    simp [trap.Privilege.read_discriminant]
  have hAK : (trap.Privilege.read_discriminant trap.Privilege.Arch =
      trap.Privilege.read_discriminant trap.Privilege.Kernel) = False := by
    simp [trap.Privilege.read_discriminant]
  simp [hAG, hAK, href]

/-- For any hardware IRQ vector (`int_num ≠ 14` and `trap.is_hw_irq int_num = ok true`),
    `dispatch.handle_ring0` delegates directly to `dispatch.ack_and_queue_irq` without
    touching any page-table or guest state. -/
theorem handle_ring0_hw_irq_delegates
    {T : Type}
    (ihw : hardware.InterruptHardware T)
    (hw : T) (int_num error cs eip : Std.U64) (wide : Bool)
    (hne14 : int_num ≠ 14#u64)
    (hirq : trap.is_hw_irq int_num = ok true) :
    dispatch.handle_ring0 ihw hw int_num error cs eip wide =
      dispatch.ack_and_queue_irq ihw hw (UScalar.cast .U8 int_num) := by
  unfold dispatch.handle_ring0
  split
  · exfalso; exact hne14 rfl
  · rw [hirq, ok_bind]
    simp [lift_bind]

/-! ## 5. `segments.set_tls_entry` and `segments.load_ldt` -/

/-- When `descriptors.set_tls_entry_core` rejects the TLS request (returns a negative
    slot), `segments.set_tls_entry` returns that error code without calling `write_gdt`. -/
theorem set_tls_entry_invalid_no_gdt_write
    {H : Type}
    (sInst : segments.SegmentHardware H)
    (hw : H)
    (index : Std.I32) (base limit : Std.U32) (limit_in_pages : Bool)
    (slot : Std.I32) (raw1 : Array Std.U64 20#usize)
    (hcore : descriptors.set_tls_entry_core (Array.repeat 20#usize 0#u64)
      index base limit limit_in_pages = ok (slot, raw1))
    (hneg : slot < 0#i32) :
    segments.set_tls_entry sInst hw index base limit limit_in_pages = ok (slot, hw) := by
  unfold segments.set_tls_entry
  simp [hcore]
  intro hge
  scalar_tac

/-- `segments.load_ldt` writes only `descriptors.GDT_LDT` and then loads LDTR. -/
theorem load_ldt_writes_gdt_ldt
    {H : Type}
    (sInst : segments.SegmentHardware H)
    (hw : H)
    (base limit : Std.U32)
    (raw1 : Array Std.U64 20#usize) (desc : Std.U64)
    (hcore : descriptors.load_ldt_core (Array.repeat 20#usize 0#u64) base limit = ok raw1)
    (hidx : Array.index_usize raw1 descriptors.GDT_LDT = ok desc) :
    segments.load_ldt sInst hw base limit =
      (do let hw1 ← sInst.write_gdt hw descriptors.GDT_LDT desc; sInst.load_ldtr hw1) := by
  unfold segments.load_ldt
  simp only [hcore, ok_bind, hidx]

/-! ## 6. Composition: `kernel_call` / `mapping` → Core Isolation Theorems -/

/-- Composition (`kernel_call.arch_dispatch` → `paging.ring1_window` →
    `X86.KernelHalf.ring1_window_spec`): if `MAP_KERNEL_PHYSICAL` (`rax = 278`)
    succeeds, every targeted virtual page lies in `InRing1Window` (disjoint from
    kernel image, heap, APIC pages, and recursive page tables). -/
theorem arch_dispatch_map_kernel_physical_in_ring1_window
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall)
    (res : call.CallOutcome × H × core_state.CoreState × Array E 1048576#usize ×
      call.KernelCall × call.Request E Fx)
    (hrax : regs.rax = 278#u64)
    (hres : kernel_call.arch_dispatch hwInst eInst hw state entries regs call.Request.Registers = ok res) :
    let vpage := UScalar.cast .Usize regs.rdx
    let count := UScalar.cast .Usize regs.rcx
    ∀ p, vpage.val ≤ p → p < vpage.val + count.val → X86.KernelHalf.InRing1Window p := by
  unfold kernel_call.arch_dispatch at hres
  simp only [hrax] at hres
  split at hres
  all_goals
    try first
    | (exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide))
    | (exfalso; rename_i _ _ _ _ _ _ _ h _ _ _ _ _; exact h rfl)
  rw [lift_bind, lift_bind, lift_bind, lift_bind, lift_bind, lift_bind] at hres
  rcases bind_ok_inv hres with ⟨_, _, hres⟩
  rw [lift_bind, lift_bind] at hres
  rcases bind_ok_inv hres with ⟨_, _, hres⟩
  rcases bind_ok_inv hres with ⟨_, _, hres⟩
  rcases bind_ok_inv hres with ⟨b, hwin, hres⟩
  cases b with
  | false =>
    simp [massert] at hres
  | true =>
    have hspec := X86.KernelHalf.ring1_window_spec (UScalar.cast .Usize regs.rdx) (UScalar.cast .Usize regs.rcx)
    rw [hwin, WP.spec_ok] at hspec
    exact hspec rfl

/-- Composition (`kernel_call.arch_dispatch` → `trap.is_allowed_ring1_msr` →
    `X86.TrapGlue.is_allowed_ring1_msr_spec`): if `RDMSR` (`rax = 313`) succeeds,
    the requested MSR is strictly within x2APIC (`0x800..=0x83F`) or
    `IA32_TSC_DEADLINE` (`0x6E0`). -/
theorem arch_dispatch_rdmsr_in_whitelist
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall)
    (res : call.CallOutcome × H × core_state.CoreState × Array E 1048576#usize ×
      call.KernelCall × call.Request E Fx)
    (hrax : regs.rax = 313#u64)
    (hres : kernel_call.arch_dispatch hwInst eInst hw state entries regs call.Request.Registers = ok res) :
    let msr := UScalar.cast .U32 regs.rdx
    (0x800 ≤ msr.val ∧ msr.val ≤ 0x83F) ∨ msr.val = 0x6E0 := by
  unfold kernel_call.arch_dispatch at hres
  simp only [hrax] at hres
  split at hres
  all_goals
    try first
    | (exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide))
    | (exfalso; rename_i _ _ _ _ _ _ _ _ _ _ h _ _; exact h rfl)
  rw [lift_bind] at hres
  rcases bind_ok_inv hres with ⟨b, hall, hres⟩
  cases b with
  | false =>
    simp [massert] at hres
  | true =>
    have hspec := X86.TrapGlue.is_allowed_ring1_msr_spec (UScalar.cast .U32 regs.rdx)
    rw [hall, WP.spec_ok] at hspec
    exact hspec.1.mp rfl

/-- Composition (`kernel_call.arch_dispatch` → `trap.is_allowed_ring1_msr` →
    `X86.TrapGlue.is_allowed_ring1_msr_spec`): if `WRMSR` (`rax = 314`) succeeds,
    the target MSR is strictly within x2APIC (`0x800..=0x83F`) or
    `IA32_TSC_DEADLINE` (`0x6E0`). -/
theorem arch_dispatch_wrmsr_in_whitelist
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : call.KernelCall)
    (res : call.CallOutcome × H × core_state.CoreState × Array E 1048576#usize ×
      call.KernelCall × call.Request E Fx)
    (hrax : regs.rax = 314#u64)
    (hres : kernel_call.arch_dispatch hwInst eInst hw state entries regs call.Request.Registers = ok res) :
    let msr := UScalar.cast .U32 regs.rdx
    (0x800 ≤ msr.val ∧ msr.val ≤ 0x83F) ∨ msr.val = 0x6E0 := by
  unfold kernel_call.arch_dispatch at hres
  simp only [hrax] at hres
  split at hres
  all_goals
    try first
    | (exfalso; rename_i h; exact absurd (congrArg UScalar.bv h) (by decide))
    | (exfalso; rename_i _ _ _ _ _ _ _ _ _ _ _ h _; exact h rfl)
  rw [lift_bind] at hres
  rcases bind_ok_inv hres with ⟨b, hall, hres⟩
  cases b with
  | false =>
    simp [massert] at hres
  | true =>
    have hspec := X86.TrapGlue.is_allowed_ring1_msr_spec (UScalar.cast .U32 regs.rdx)
    rw [hall, WP.spec_ok] at hspec
    exact hspec.1.mp rfl

/-- The lock-free `mapping.direct_page` fast path (used by `write_user_bytes`
    and `load_user_u32`) ALWAYS returns `false` for any virtual address at or
    above `KERNEL_BASE` (`0xC0B0_0000`). -/
theorem mapping_direct_page_rejects_kernel_half
    {E : Type}
    (eInst : paging.Entry E)
    (entries : Array E 1048576#usize) (page : arch_abi.mapping.UserPage) (write : Bool)
    (hkern : page.val ≥ x86_defs.KERNEL_BASE.val) :
    mapping.direct_page eInst entries page write = ok false := by
  unfold mapping.direct_page arch_abi.mapping.UserPage.address
  rw [ok_bind, lift_bind]
  have hge : page ≥ UScalar.cast .U64 x86_defs.KERNEL_BASE := by
    scalar_tac
  simp [hge]

/-- If `mapping.direct_page` returns `ok true`, the target page lies strictly
    below `KERNEL_BASE` (`0xC0B0_0000`), `leaf_entry_fast` returned `some e`,
    and `e` is present, user-accessible, and (if `write = true`) writable. -/
theorem mapping_direct_page_sound
    {E : Type}
    (eInst : paging.Entry E)
    (entries : Array E 1048576#usize) (page : arch_abi.mapping.UserPage) (write : Bool)
    (htrue : mapping.direct_page eInst entries page write = ok true) :
    page.val < x86_defs.KERNEL_BASE.val ∧
    ∃ idx e raw uflag,
      (UScalar.cast .Usize page) / arch_abi.PAGE_SIZE = ok idx ∧
      live_paging.leaf_entry_fast eInst entries idx write = ok (some e) ∧
      eInst.present e = ok true ∧
      eInst.raw e = ok raw ∧
      paging.flags.USER = ok uflag ∧
      ((raw &&& uflag) != 0#u64) = true ∧
      (write = true → eInst.hw_writable e = ok true) := by
  unfold mapping.direct_page arch_abi.mapping.UserPage.address at htrue
  rw [ok_bind, lift_bind] at htrue
  by_cases hge : page ≥ UScalar.cast .U64 x86_defs.KERNEL_BASE
  · simp only [hge, ↓reduceIte] at htrue
    exact absurd (ok_inj htrue) (by decide)
  · simp only [hge, ↓reduceIte] at htrue
    rw [lift_bind] at htrue
    rcases bind_ok_inv htrue with ⟨idx, hidx, htrue⟩
    rcases bind_ok_inv htrue with ⟨o, hleaf, htrue⟩
    cases o with
    | none =>
      exact absurd (ok_inj htrue) (by decide)
    | some e =>
      dsimp only at htrue
      rcases bind_ok_inv htrue with ⟨bp, hpres, htrue⟩
      cases bp with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at htrue
        exact absurd (ok_inj htrue) (by decide)
      | true =>
        simp only [↓reduceIte] at htrue
        rcases bind_ok_inv htrue with ⟨raw, hraw, htrue⟩
        rcases bind_ok_inv htrue with ⟨uflag, huflag, htrue⟩
        rw [lift_bind] at htrue
        by_cases hu : (raw &&& uflag) != 0#u64
        · simp only [hu, ↓reduceIte] at htrue
          refine ⟨by scalar_tac, idx, e, raw, uflag, hidx, hleaf, hpres, hraw, huflag, hu, ?_⟩
          intro hw
          rw [hw] at htrue
          simpa using htrue
        · simp only [hu, Bool.false_eq_true, ↓reduceIte] at htrue
          exact absurd (ok_inj htrue) (by decide)

/-! ## 7. Full-Core `dispatch.guest_trap` & `dispatch.dispatch` Guest-Exit Safety -/

private theorem returnToKernel_ne_resume {β : Type} {ev : arch_abi.event.X86KernelEvent} {a b : β}
    (h : (ok (dispatch.Outcome.ReturnToKernel ev, a) : Result (dispatch.Outcome × β)) =
      ok (dispatch.Outcome.Resume, b)) : False := by
  have h1 := congrArg Prod.fst (ok_inj h)
  nomatch h1

private theorem apply_reflect_exception64_ok_guest_exit_safe
    {regs regs1 : arch_abi.Regs} {entry_rip frame_va : Std.U64} {vector : Std.U8}
    (hardware_vif : Bool)
    (h : trap.apply_reflect_exception64 regs entry_rip frame_va vector = ok regs1) :
    descriptors.guest_exit_core regs1.frame.cs regs1.frame.rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ X86.IntelCpu.rflagsIopl rf'.bv = 1 ∧ X86.IntelCpu.rflagsIf rf'.bv = true ⦄ := by
  have hspec := X86.TrapGlue.apply_reflect_exception64_guest_exit_safe regs entry_rip frame_va vector hardware_vif
  rw [h, WP.spec_ok] at hspec
  exact hspec.2.2.2.2.2.2.2

/-- Every `Outcome.Resume` returned by `dispatch.reflect_or_escalate_exception`
    produces a register frame admitted by `descriptors.guest_exit_core` with
    `IOPL = 1` and `IF = 1`. -/
theorem reflect_or_escalate_exception_resume_guest_exit_safe
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : arch_abi.Regs) (vector : Std.U8) (error_code : Std.U32) (cr2 : Std.U64)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize) (regs' : arch_abi.Regs)
    (hardware_vif : Bool)
    (hres : dispatch.reflect_or_escalate_exception hwInst eInst hw state entries regs vector error_code cr2 =
      ok (dispatch.Outcome.Resume, hw', state', entries', regs')) :
    descriptors.guest_exit_core regs'.frame.cs regs'.frame.rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ X86.IntelCpu.rflagsIopl rf'.bv = 1 ∧ X86.IntelCpu.rflagsIf rf'.bv = true ⦄ := by
  unfold dispatch.reflect_or_escalate_exception at hres
  rcases bind_ok_inv hres with ⟨erp, _, hres⟩
  cases erp with
  | Escalate =>
    dsimp only at hres
    unfold dispatch.reflect_or_escalate_exception.closure.Insts.CoreOpsFunctionFnTupleMut7RegsOutcome.call at hres
    rcases bind_ok_inv2 hres with ⟨o, regs1, hcl, hres⟩
    rcases bind_ok_inv hcl with ⟨_, _, hcl⟩
    rcases bind_ok_inv hcl with ⟨_, _, hcl⟩
    have ho : o = dispatch.Outcome.ReturnToKernel
      (arch_abi.event.X86KernelEvent.Exception vector) := (congrArg Prod.fst (ok_inj hcl)).symm
    subst ho
    exact absurd hres returnToKernel_ne_resume
  | Reflect32 entry_eip frame_va =>
    dsimp only at hres
    rw [lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rw [lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rw [lift_bind] at hres
    rcases bind_ok_inv4 hres with ⟨b, hw1, state1, entries1, _, hres⟩
    cases b with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hres
      unfold dispatch.reflect_or_escalate_exception.closure.Insts.CoreOpsFunctionFnTupleMut7RegsOutcome.call at hres
      rcases bind_ok_inv2 hres with ⟨o, regs1, hcl, hres⟩
      rcases bind_ok_inv hcl with ⟨_, _, hcl⟩
      rcases bind_ok_inv hcl with ⟨_, _, hcl⟩
      have ho : o = dispatch.Outcome.ReturnToKernel
        (arch_abi.event.X86KernelEvent.Exception vector) := (congrArg Prod.fst (ok_inj hcl)).symm
      subst ho
      exact absurd hres returnToKernel_ne_resume
    | true =>
      simp only [↓reduceIte] at hres
      rcases bind_ok_inv hres with ⟨regs1, happly, hres⟩
      have heq := ok_inj hres
      have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) heq
      rw [← hregs]
      have hspec := X86.TrapGlue.apply_reflect_exception32_guest_exit_safe regs entry_eip frame_va vector hardware_vif
      rw [happly, WP.spec_ok] at hspec
      exact hspec.2.2.2.2.2.2.2.2
  | Reflect64 entry_rip frame_va =>
    dsimp only at hres
    rw [lift_bind, lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rcases bind_ok_inv4 hres with ⟨b, hw1, state1, entries1, _, hres⟩
    cases b with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hres
      exact absurd hres returnToKernel_ne_resume
    | true =>
      simp only [↓reduceIte] at hres
      rcases bind_ok_inv hres with ⟨regs1, happly, hres⟩
      have heq := ok_inj hres
      have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) heq
      rw [← hregs]
      exact apply_reflect_exception64_ok_guest_exit_safe hardware_vif happly

/-- Whenever `dispatch.try_reflect_user_pf` returns `true`, the updated register
    frame is admitted by `descriptors.guest_exit_core` with `IOPL = 1, IF = 1`. -/
theorem try_reflect_user_pf_true_guest_exit_safe
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : arch_abi.Regs) (addr : Std.U64)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize) (regs' : arch_abi.Regs)
    (hardware_vif : Bool)
    (hres : dispatch.try_reflect_user_pf hwInst eInst hw state entries regs addr =
      ok (true, hw', state', entries', regs')) :
    descriptors.guest_exit_core regs'.frame.cs regs'.frame.rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ X86.IntelCpu.rflagsIopl rf'.bv = 1 ∧ X86.IntelCpu.rflagsIf rf'.bv = true ⦄ := by
  unfold dispatch.try_reflect_user_pf at hres
  cases hpf : state.user_pf_handler with
  | none =>
    simp only [hpf] at hres
    have h1 := congrArg Prod.fst (ok_inj hres)
    nomatch h1
  | some t =>
    simp only [hpf] at hres
    rcases t with ⟨entry_eip, ctx_va, stack_top, range_start, range_end, _⟩
    rcases bind_ok_inv hres with ⟨b, _, hres⟩
    rcases bind_ok_inv hres with ⟨is_flat, _, hres⟩
    rcases bind_ok_inv hres with ⟨um, _, hres⟩
    rcases bind_ok_inv hres with ⟨b1, _, hres⟩
    cases b1 with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hres
      have h1 := congrArg Prod.fst (ok_inj hres)
      nomatch h1
    | true =>
      simp only [↓reduceIte] at hres
      rw [lift_bind] at hres
      rcases bind_ok_inv hres with ⟨_, _, hres⟩
      rcases bind_ok_inv4 hres with ⟨b2, hw1, state1, entries1, _, hres⟩
      cases b2 with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hres
        have h1 := congrArg Prod.fst (ok_inj hres)
        nomatch h1
      | true =>
        simp only [↓reduceIte] at hres
        rcases bind_ok_inv hres with ⟨regs1, happly, hres⟩
        have heq := ok_inj hres
        have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) heq
        rw [← hregs]
        have hspec := X86.TrapGlue.reflect_user_pf_frame_guest_exit_safe regs entry_eip stack_top hardware_vif
        rw [happly, WP.spec_ok] at hspec
        exact hspec.2.2.2.2

/-- Every `Outcome.Resume` returned by `dispatch.reflect_softint_via_landing_cs`
    produces a register frame admitted by `descriptors.guest_exit_core` with
    `IOPL = 1` and `IF = 1`. -/
theorem reflect_softint_via_landing_cs_resume_guest_exit_safe
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : arch_abi.Regs) (vector : Std.U8) (advance_ip : Bool)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize) (regs' : arch_abi.Regs)
    (hardware_vif : Bool)
    (hres : dispatch.reflect_softint_via_landing_cs hwInst eInst hw state entries regs vector advance_ip =
      ok (dispatch.Outcome.Resume, hw', state', entries', regs')) :
    descriptors.guest_exit_core regs'.frame.cs regs'.frame.rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ X86.IntelCpu.rflagsIopl rf'.bv = 1 ∧ X86.IntelCpu.rflagsIf rf'.bv = true ⦄ := by
  unfold dispatch.reflect_softint_via_landing_cs at hres
  rcases bind_ok_inv hres with ⟨vm, _, hres⟩
  split at hres
  · rw [lift_bind] at hres
    exact reflect_or_escalate_exception_resume_guest_exit_safe hwInst eInst hw state entries regs
      13#u8 (UScalar.cast .U32 regs.err_code) 0#u64 hw' state' entries' regs' hardware_vif hres
  cases hnone : core.option.Option.is_none state.user_trap_config.softint_base with
  | true =>
    simp only [hnone, ↓reduceIte] at hres
    rw [lift_bind] at hres
    exact reflect_or_escalate_exception_resume_guest_exit_safe hwInst eInst hw state entries regs
      13#u8 (UScalar.cast .U32 regs.err_code) 0#u64 hw' state' entries' regs' hardware_vif hres
  | false =>
    simp only [hnone, Bool.false_eq_true, ↓reduceIte] at hres
    rw [lift_bind] at hres
    rcases bind_ok_inv hres with ⟨ss_base, _, hres⟩
    rcases bind_ok_inv hres with ⟨is_32, _, hres⟩
    rcases bind_ok_inv3 hres with ⟨new_sp, lin, ret_eip, _, hres⟩
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rw [lift_bind] at hres
    rcases bind_ok_inv2 hres with ⟨_, _, _, hres⟩
    rw [lift_bind, lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rcases bind_ok_inv2 hres with ⟨_, _, _, hres⟩
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rw [lift_bind, lift_bind, lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rcases bind_ok_inv2 hres with ⟨_, _, _, hres⟩
    rw [lift_bind, lift_bind] at hres
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rw [lift_bind] at hres
    rcases bind_ok_inv4 hres with ⟨b1, hw1, state1, entries1, _, hres⟩
    cases b1 with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hres
      exact reflect_or_escalate_exception_resume_guest_exit_safe hwInst eInst hw1 state1 entries1 regs
        14#u8 0#u32 lin hw' state' entries' regs' hardware_vif hres
    | true =>
      simp only [↓reduceIte] at hres
      rcases bind_ok_inv hres with ⟨regs1, happly, hres⟩
      have heq := ok_inj hres
      have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) heq
      rw [← hregs]
      have hspec := X86.TrapGlue.apply_reflect_softint_guest_exit_safe regs vector new_sp is_32 hardware_vif
      rw [happly, WP.spec_ok] at hspec
      exact hspec.2.2

/-- **Full-Core `dispatch.guest_trap` Resume Safety**:
    Starting from any guest register frame `regs` admitted by `guest_exit_core`,
    EVERY `Outcome.Resume` path out of the real extracted `arch_x86_core.dispatch.guest_trap`
    (page-fault demand/COW resume, user PF reflection, 32-bit/64-bit exception
    reflection, VM86 toggle, or landing-CS soft-int reflection) produces a frame
    admitted by `descriptors.guest_exit_core` with `IOPL = 1` and `IF = 1`. -/
theorem guest_trap_resume_guest_exit_safe
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : arch_abi.Regs)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize)
    (regs' : arch_abi.Regs) (hardware_vif : Bool)
    (hin : descriptors.guest_exit_core regs.frame.cs regs.frame.rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ X86.IntelCpu.rflagsIopl rf'.bv = 1 ∧ X86.IntelCpu.rflagsIf rf'.bv = true ⦄)
    (hres : dispatch.guest_trap hwInst eInst hw state entries regs =
      ok (dispatch.Outcome.Resume, hw', state', entries', regs')) :
    descriptors.guest_exit_core regs'.frame.cs regs'.frame.rflags hardware_vif ⦃ r =>
      ∃ rf', r = some rf' ∧ X86.IntelCpu.rflagsIopl rf'.bv = 1 ∧ X86.IntelCpu.rflagsIf rf'.bv = true ⦄ := by
  unfold dispatch.guest_trap at hres
  rcases bind_ok_inv hres with ⟨um, _, hres⟩
  rcases bind_ok_inv hres with ⟨gta, _, hres⟩
  cases gta with
  | HardwareIrq v =>
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    exact absurd hres returnToKernel_ne_resume
  | ReturnIrq => exact absurd hres returnToKernel_ne_resume
  | Syscall => exact absurd hres returnToKernel_ne_resume
  | Impossible =>
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    exact absurd hres fail_ne_ok
  | PageFault =>
    rcases bind_ok_inv hres with ⟨b, _, hres⟩
    rcases bind_ok_inv hres with ⟨_, _, hres⟩
    rcases bind_ok_inv hres with ⟨b1, _, hres⟩
    rcases bind_ok_inv hres with ⟨addr, _, hres⟩
    rcases bind_ok_inv hres with ⟨b2, _, hres⟩
    cases b2 with
    | true =>
      simp only [↓reduceIte] at hres
      rcases bind_ok_inv4 hres with ⟨o, hw1, state1, entries1, _, hres⟩
      cases hb3 : core.option.Option.is_some o with
      | true =>
        simp only [hb3, ↓reduceIte] at hres
        have hregs : regs = regs' := congrArg (fun t => t.2.2.2.2) (ok_inj hres)
        rw [← hregs]; exact hin
      | false =>
        simp only [hb3, Bool.false_eq_true, ↓reduceIte] at hres
        rcases bind_ok_inv5 hres with ⟨b4, hw2, state2, entries2, regs1, htr, hres⟩
        cases b4 with
        | true =>
          simp only [↓reduceIte] at hres
          have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) (ok_inj hres)
          rw [← hregs]
          exact try_reflect_user_pf_true_guest_exit_safe hwInst eInst hw1 state1 entries1 regs addr
            hw2 state2 entries2 regs1 hardware_vif htr
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte] at hres
          rw [lift_bind] at hres
          exact reflect_or_escalate_exception_resume_guest_exit_safe hwInst eInst hw2 state2 entries2 regs1
            14#u8 (UScalar.cast .U32 regs1.err_code) addr hw' state' entries' regs' hardware_vif hres
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hres
      rw [lift_bind] at hres
      rcases bind_ok_inv4 hres with ⟨o, hw1, state1, entries1, _, hres⟩
      cases hb3 : core.option.Option.is_some o with
      | true =>
        simp only [hb3, ↓reduceIte] at hres
        have hregs : regs = regs' := congrArg (fun t => t.2.2.2.2) (ok_inj hres)
        rw [← hregs]; exact hin
      | false =>
        simp only [hb3, Bool.false_eq_true, ↓reduceIte] at hres
        rcases bind_ok_inv5 hres with ⟨b4, hw2, state2, entries2, regs1, htr, hres⟩
        cases b4 with
        | true =>
          simp only [↓reduceIte] at hres
          have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) (ok_inj hres)
          rw [← hregs]
          exact try_reflect_user_pf_true_guest_exit_safe hwInst eInst hw1 state1 entries1 regs addr
            hw2 state2 entries2 regs1 hardware_vif htr
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte] at hres
          rw [lift_bind] at hres
          exact reflect_or_escalate_exception_resume_guest_exit_safe hwInst eInst hw2 state2 entries2 regs1
            14#u8 (UScalar.cast .U32 regs1.err_code) addr hw' state' entries' regs' hardware_vif hres
  | ToggleVm86 =>
    rcases bind_ok_inv hres with ⟨b, _, hres⟩
    rcases bind_ok_inv hres with ⟨base, _, hres⟩
    rcases bind_ok_inv2 hres with ⟨b1, regs1, htog, hres⟩
    cases b1 with
    | true =>
      simp only [↓reduceIte] at hres
      have hregs : regs1 = regs' := congrArg (fun t => t.2.2.2.2) (ok_inj hres)
      rw [← hregs]
      have hspec := X86.TrapGlue.try_toggle_vm86_guest_exit_safe regs base hardware_vif
      rw [htog, WP.spec_ok] at hspec
      exact (hspec.2 rfl).2.2.2.2.2.2.2.2.2
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at hres
      exact reflect_softint_via_landing_cs_resume_guest_exit_safe hwInst eInst hw state entries regs1
        arch_abi.TOGGLE_VM86_VECTOR false hw' state' entries' regs' hardware_vif hres
  | ReflectSoftInt v advance_ip =>
    exact reflect_softint_via_landing_cs_resume_guest_exit_safe hwInst eInst hw state entries regs
      v advance_ip hw' state' entries' regs' hardware_vif hres
  | ReflectException v =>
    rcases bind_ok_inv2 hres with ⟨hw1, detail, _, hres⟩
    exact reflect_or_escalate_exception_resume_guest_exit_safe hwInst eInst hw1 state entries regs
      v detail 0#u64 hw' state' entries' regs' hardware_vif hres

private theorem dispatch_tail_regs_eq
    {H E Fx FS G : Type}
    {hwInst : hardware.Hardware H Fx FS G}
    {from_priv : trap.Privilege} {execute to_64 to_64' : Bool}
    {hw3 hw' : H} {state3 state' : core_state.CoreState}
    {entries4 entries' : Array E 1048576#usize}
    {regs3 regs' : arch_abi.Regs} {i5 : Std.U64} {back back' : call.Request E Fx}
    (h : (do
      let b3 ← trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq from_priv trap.Privilege.Guest
      if b3 then
        let hw4 ← hwInst.time hw3 arch_abi.profile.ExecutionProfileStage.Ring0ExitFrameOut
        ok (to_64, hw4, state3, entries4, { regs3 with frame := { regs3.frame with rflags := i5 } }, back)
      else if execute then
        let hw4 ← hwInst.time hw3 arch_abi.profile.ExecutionProfileStage.Ring0EnterFrameOut
        ok (to_64, hw4, state3, entries4, { regs3 with frame := { regs3.frame with rflags := i5 } }, back)
      else
        ok (to_64, hw3, state3, entries4, { regs3 with frame := { regs3.frame with rflags := i5 } }, back))
      = ok (to_64', hw', state', entries', regs', back')) :
    regs'.frame.cs = regs3.frame.cs ∧ regs'.frame.rflags = i5 := by
  rcases bind_ok_inv h with ⟨b3, _, h⟩
  cases b3 with
  | true =>
    simp only [↓reduceIte] at h
    rcases bind_ok_inv h with ⟨_, _, h⟩
    have hregs : { regs3 with frame := { regs3.frame with rflags := i5 } } = regs' :=
      congrArg (fun t => t.2.2.2.2.1) (ok_inj h)
    rw [← hregs]; exact ⟨rfl, rfl⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at h
    cases execute with
    | true =>
      simp only [↓reduceIte] at h
      rcases bind_ok_inv h with ⟨_, _, h⟩
      have hregs : { regs3 with frame := { regs3.frame with rflags := i5 } } = regs' :=
        congrArg (fun t => t.2.2.2.2.1) (ok_inj h)
      rw [← hregs]; exact ⟨rfl, rfl⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte] at h
      have hregs : { regs3 with frame := { regs3.frame with rflags := i5 } } = regs' :=
        congrArg (fun t => t.2.2.2.2.1) (ok_inj h)
      rw [← hregs]; exact ⟨rfl, rfl⟩

/-- **Full-Core `dispatch.dispatch` Top-Level Guest-Exit Safety**:
    For ANY entry into the real extracted `arch_x86_core.dispatch.dispatch`
    (from `Guest`, `Kernel` syscall, `EXECUTE`, or Ring-1 ISR), whenever
    `dispatch.dispatch` returns a Ring-3 or VM86 guest frame `regs'`,
    `regs'` has been sanitized by `descriptors.guest_exit_core` with
    `IOPL = 1` and `IF = 1`.
    This directly discharges the `guest_exit_core` obligation of
    `X86.SystemIsolation.Ax3aBody` for the real Rust dispatcher. -/
theorem dispatch_guest_exit_safe
    {H E Fx FS G : Type}
    (hwInst : hardware.Hardware H Fx FS G)
    (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (regs : arch_abi.Regs) (from_priv : trap.Privilege) (vm86 wide : Bool)
    (request : call.Request E Fx)
    (to_64 : Bool) (hw' : H) (state' : core_state.CoreState)
    (entries' : Array E 1048576#usize) (regs' : arch_abi.Regs) (back : call.Request E Fx)
    (hres : dispatch.dispatch hwInst eInst hw state entries regs from_priv vm86 wide request =
      ok (to_64, hw', state', entries', regs', back))
    (hguest : (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (regs'.frame.cs.bv &&& 3#64) = 3#64) :
    (∃ raw_rflags hv,
      descriptors.guest_exit_core regs'.frame.cs raw_rflags hv = ok (some regs'.frame.rflags)) ∧
    X86.IntelCpu.rflagsIopl regs'.frame.rflags.bv = 1 ∧
    X86.IntelCpu.rflagsIf regs'.frame.rflags.bv = true := by
  unfold dispatch.dispatch at hres
  rcases bind_ok_inv hres with ⟨b, _, hres⟩
  rcases bind_ok_inv hres with ⟨hw1, _, hres⟩
  rcases bind_ok_inv3 hres with ⟨hw2, cp, entries1, _, hres⟩
  rcases bind_ok_inv hres with ⟨b1, _, hres⟩
  rcases bind_ok_inv2 hres with ⟨regs1, execute, _, hres⟩
  rcases bind_ok_inv5 hres with ⟨hw3, state1, entries2, regs2, back1, _, hres⟩
  rcases bind_ok_inv hres with ⟨i, _, hres⟩
  rw [lift_bind, lift_bind] at hres
  rcases bind_ok_inv hres with ⟨p, _, hres⟩
  rcases bind_ok_inv hres with ⟨b2, _, hres⟩
  rcases bind_ok_inv3 hres with ⟨hw4, state2, regs3, _, hres⟩
  rcases bind_ok_inv4 hres with ⟨to_64_1, hw5, cp1, entries3, _, hres⟩
  rw [lift_bind, lift_bind] at hres
  rcases bind_ok_inv hres with ⟨hardware_vif, _, hres⟩
  rcases bind_ok_inv hres with ⟨o, ho, hres⟩
  cases o with
  | none =>
    dsimp only at hres
    rw [ok_bind] at hres
    obtain ⟨hcs, hrfl⟩ := dispatch_tail_regs_eq hres
    rw [hcs, hrfl] at hguest
    have hsome := X86.TrapGlue.guest_exit_core_some_of_ring3_or_vm86
      regs3.frame.cs regs3.frame.rflags hardware_vif hguest
    rw [ho, WP.spec_ok] at hsome
    obtain ⟨rf', hcontra, _⟩ := hsome
    nomatch hcontra
  | some flags =>
    dsimp only at hres
    rcases bind_ok_inv4 hres with ⟨hw6, state3, entries4, i5, hflags, hres1⟩
    have hi5 : i5 = flags := by
      cases hardware_vif with
      | true =>
        simp only [↓reduceIte] at hflags
        exact (congrArg (fun t => t.2.2.2) (ok_inj hflags)).symm
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hflags
        rcases bind_ok_inv3 hflags with ⟨_, _, _, _, hflags⟩
        exact (congrArg (fun t => t.2.2.2) (ok_inj hflags)).symm
    rw [hi5] at hres1
    obtain ⟨hcs, hrfl⟩ := dispatch_tail_regs_eq hres1
    have hspec := X86.Ring0Trap.guest_exit_core_spec regs3.frame.cs regs3.frame.rflags hardware_vif
    rw [ho, WP.spec_ok] at hspec
    obtain ⟨_, hiopl, hif⟩ := hspec flags rfl
    rw [hcs, hrfl]
    exact ⟨⟨regs3.frame.rflags, hardware_vif, ho⟩, hiopl, hif⟩

/-! ## 8. CPL-0 User-Write Safety (`mapping.write_user_bytes` & `mapping.store_user_vcpu_in`) -/

/-- **Litmus-Test Theorem 1 (`write_user_bytes` fast path)**:
    On the lock-free single-page fast path of `mapping.write_user_bytes`, `hw'`
    is produced strictly by `phw.copy_from hw (UScalar.cast .Usize va) bytes`,
    AND the Rust core proved `first < KERNEL_BASE`, `present = true`,
    `USER = 1` (checked in software, since CPL-0 lacks hardware SMAP/U-S),
    and `hw_writable = true`.
    Deleting the `USER`-bit check in `mapping.direct_page` breaks this proof. -/
theorem write_user_bytes_fast_path_sound
    {H E G : Type}
    (phw : hardware.PageHardware H G) (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (va : Std.U64) (bytes : Slice Std.U8)
    (first : arch_abi.mapping.UserPage) (rem : Std.Usize)
    (okFlag : Bool) (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize)
    (hne : core.slice.Slice.is_empty bytes = ok false)
    (hpage : arch_abi.mapping.UserPage.new (va &&& ~~~4095#u64) = ok (core.result.Result.Ok first))
    (hrem : 4096#usize - ((UScalar.cast .Usize va) &&& 4095#usize) = ok rem)
    (hlen : Slice.len bytes ≤ rem)
    (hdir : mapping.direct_page eInst entries first true = ok true)
    (hres : mapping.write_user_bytes phw eInst hw state entries va bytes =
      ok (okFlag, hw', state', entries')) :
    okFlag = true ∧ state' = state ∧ entries' = entries ∧
    phw.copy_from hw (UScalar.cast .Usize va) bytes = ok hw' ∧
    first.val < x86_defs.KERNEL_BASE.val ∧
    ∃ idx e raw uflag,
      (UScalar.cast .Usize first) / arch_abi.PAGE_SIZE = ok idx ∧
      live_paging.leaf_entry_fast eInst entries idx true = ok (some e) ∧
      eInst.present e = ok true ∧
      eInst.raw e = ok raw ∧
      paging.flags.USER = ok uflag ∧
      ((raw &&& uflag) != 0#u64) = true ∧
      eInst.hw_writable e = ok true := by
  unfold mapping.write_user_bytes at hres
  rw [hne, ok_bind] at hres
  simp only [Bool.false_eq_true, ↓reduceIte] at hres
  rw [lift_bind, lift_bind, hpage, ok_bind] at hres
  dsimp only at hres
  rw [lift_bind, lift_bind, hrem, ok_bind] at hres
  simp only [hlen, ↓reduceIte] at hres
  rw [hdir, ok_bind] at hres
  simp only [↓reduceIte] at hres
  rw [lift_bind] at hres
  rcases bind_ok_inv hres with ⟨hw1, hcopy, hres⟩
  have heq := ok_inj hres
  have hok : true = okFlag := congrArg Prod.fst heq
  have hhw : hw1 = hw' := congrArg (fun t => t.2.1) heq
  have hst : state = state' := congrArg (fun t => t.2.2.1) heq
  have hent : entries = entries' := congrArg (fun t => t.2.2.2) heq
  rw [← hhw] at *
  obtain ⟨hlt, idx, e, raw, uflag, hidx, hleaf, hpres, hraw, huflag, hu, hwr⟩ :=
    mapping_direct_page_sound eInst entries first true hdir
  exact ⟨hok.symm, hst.symm, hent.symm, hcopy, hlt,
    idx, e, raw, uflag, hidx, hleaf, hpres, hraw, huflag, hu, hwr rfl⟩

/-- **Litmus-Test Theorem 2 (`write_user_bytes` slow-path loop step)**:
    Every continuing iteration of `mapping.write_user_bytes_loop0.body` MUST
    first resolve the target page via `mapping.resolve_user_page_in ... true`
    to `Ok base` before calling `phw.copy_from hw1 (base + offset) slice`.
    Skipping `resolve_user_page_in` in `write_user_bytes` breaks this proof. -/
theorem write_user_bytes_slow_step_requires_resolve
    {H E G : Type}
    (phw : hardware.PageHardware H G) (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (va : Std.U64) (bytes : Slice Std.U8)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize)
    (va' : Std.U64) (bytes' : Slice Std.U8)
    (hres : mapping.write_user_bytes_loop0.body phw eInst hw state entries va bytes =
      ok (ControlFlow.cont (hw', state', entries', va', bytes'))) :
    ∃ page base hw1 entries1 offset count s hw2,
      arch_abi.mapping.UserPage.new (va &&& ~~~4095#u64) = ok (core.result.Result.Ok page) ∧
      mapping.resolve_user_page_in phw eInst hw state entries page true =
        ok (core.result.Result.Ok base, hw1, state', entries1) ∧
      offset = (UScalar.cast .Usize va) &&& 4095#usize ∧
      base + offset ⦃ addr =>
        phw.copy_from hw1 addr s = ok hw2 ⦄ ∧
      core.slice.index.Slice.index
        (core.slice.index.SliceIndexRangeToUsizeSlice Std.U8) bytes { «end» := count } = ok s := by
  unfold mapping.write_user_bytes_loop0.body at hres
  rcases bind_ok_inv hres with ⟨b, _, hres⟩
  cases b with
  | true =>
    simp only [↓reduceIte] at hres
    have h1 := ok_inj hres
    nomatch h1
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte] at hres
    rw [lift_bind, lift_bind] at hres
    rcases bind_ok_inv hres with ⟨r, hr, hres⟩
    cases r with
    | Err _ =>
      dsimp only at hres
      have h1 := ok_inj hres
      nomatch h1
    | Ok page =>
      dsimp only at hres
      rcases bind_ok_inv4 hres with ⟨r1, hw1, state1, entries1, hresolve, hres⟩
      cases r1 with
      | Err _ =>
        dsimp only at hres
        have h1 := ok_inj hres
        nomatch h1
      | Ok base =>
        dsimp only at hres
        rw [lift_bind, lift_bind] at hres
        rcases bind_ok_inv hres with ⟨i3, _, hres⟩
        rw [lift_bind] at hres
        rcases bind_ok_inv hres with ⟨addr, haddr, hres⟩
        rcases bind_ok_inv hres with ⟨s, hs, hres⟩
        rcases bind_ok_inv hres with ⟨hw2, hcopy, hres⟩
        rcases bind_ok_inv hres with ⟨i6, _, hres⟩
        rcases bind_ok_inv2 hres with ⟨hw3, entries2, _, hres⟩
        rcases bind_ok_inv hres with ⟨bytes1, _, hres⟩
        rw [lift_bind] at hres
        rcases bind_ok_inv hres with ⟨va1, _, hres⟩
        have heq := ok_inj hres
        have hst : state1 = state' := by
          cases heq; rfl
        subst hst
        refine ⟨page, base, hw1, entries1, (UScalar.cast .Usize va) &&& 4095#usize,
          core.cmp.impls.OrdUsize.min i3 (Slice.len bytes), s, hw2, hr, hresolve, rfl, ?_, hs⟩
        rw [haddr, WP.spec_ok]
        exact hcopy

/-- **CPL-0 VCPU-Word Store Safety (`mapping.store_user_vcpu_in`)**:
    Whenever `mapping.store_user_vcpu_in` returns `ok (hw', state', entries')`,
    either no `phw.store` occurred (`hw' = hw` or `resolve_user_page_in` returned
    `Err`), OR `phw.store` was called strictly after either:
    - `direct_page entries page true = ok true` (`page < KERNEL_BASE ∧ present ∧ USER ∧ hw_writable`), OR
    - `resolve_user_page_in ... page true = ok (Ok base, hw1, state', entries')`. -/
theorem store_user_vcpu_in_sound
    {H E G : Type}
    (phw : hardware.PageHardware H G) (eInst : paging.Entry E)
    (hw : H) (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (va value : Std.U32)
    (hw' : H) (state' : core_state.CoreState) (entries' : Array E 1048576#usize)
    (hres : mapping.store_user_vcpu_in phw eInst hw state entries va value =
      ok (hw', state', entries')) :
    hw' = hw ∨
    (∃ (page : arch_abi.mapping.UserPage), ∃ idx e raw uflag,
      page.val < x86_defs.KERNEL_BASE.val ∧
      (UScalar.cast .Usize page) / arch_abi.PAGE_SIZE = ok idx ∧
      live_paging.leaf_entry_fast eInst entries idx true = ok (some e) ∧
      eInst.present e = ok true ∧
      eInst.raw e = ok raw ∧
      paging.flags.USER = ok uflag ∧
      ((raw &&& uflag) != 0#u64) = true ∧
      eInst.hw_writable e = ok true ∧
      phw.store hw (UScalar.cast .Usize va) value = ok hw') ∨
    (∃ page r1 hw1,
      mapping.resolve_user_page_in phw eInst hw state entries page true =
        ok (r1, hw1, state', entries') ∧
      match r1 with
      | core.result.Result.Err _ => hw' = hw1
      | core.result.Result.Ok base =>
        base + ((UScalar.cast .Usize va) &&& 4095#usize) ⦃ addr =>
          phw.store hw1 addr value = ok hw' ⦄) := by
  unfold mapping.store_user_vcpu_in at hres
  rw [lift_bind] at hres
  by_cases halign : (va &&& 3#u32) != 0#u32
  · simp only [halign, ↓reduceIte] at hres
    exact Or.inl (congrArg Prod.fst (ok_inj hres)).symm
  · simp only [halign, Bool.false_eq_true, ↓reduceIte] at hres
    rw [lift_bind, lift_bind, lift_bind] at hres
    rcases bind_ok_inv hres with ⟨r, _, hres⟩
    cases r with
    | Err _ =>
      dsimp only at hres
      exact Or.inl (congrArg Prod.fst (ok_inj hres)).symm
    | Ok page =>
      dsimp only at hres
      rcases bind_ok_inv hres with ⟨b, hdir, hres⟩
      cases b with
      | true =>
        simp only [↓reduceIte] at hres
        rw [lift_bind] at hres
        rcases bind_ok_inv hres with ⟨hw1, hstore, hres⟩
        have hhw : hw1 = hw' := congrArg Prod.fst (ok_inj hres)
        subst hhw
        obtain ⟨hlt, idx, e, raw, uflag, hidx, hleaf, hpres, hraw, huflag, hu, hwr⟩ :=
          mapping_direct_page_sound eInst entries page true hdir
        exact Or.inr (Or.inl ⟨page, idx, e, raw, uflag, hlt, hidx, hleaf, hpres, hraw, huflag, hu, hwr rfl, hstore⟩)
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte] at hres
        rcases bind_ok_inv hres with ⟨_, _, hres⟩
        rcases bind_ok_inv4 hres with ⟨r1, hw1, state1, entries1, hresolve, hres⟩
        cases r1 with
        | Err err =>
          dsimp only at hres
          have heq := ok_inj hres
          have hhw : hw1 = hw' := congrArg Prod.fst heq
          have hst : state1 = state' := congrArg (fun t => t.2.1) heq
          have hent : entries1 = entries' := congrArg (fun t => t.2.2) heq
          subst hst; subst hent
          exact Or.inr (Or.inr ⟨page, core.result.Result.Err err, hw1, hresolve, hhw.symm⟩)
        | Ok base =>
          dsimp only at hres
          rw [lift_bind, lift_bind] at hres
          rcases bind_ok_inv hres with ⟨addr, haddr, hres⟩
          rcases bind_ok_inv hres with ⟨hw2, hstore, hres⟩
          have heq := ok_inj hres
          have hhw : hw2 = hw' := congrArg Prod.fst heq
          have hst : state1 = state' := congrArg (fun t => t.2.1) heq
          have hent : entries1 = entries' := congrArg (fun t => t.2.2) heq
          subst hst; subst hent; subst hhw
          refine Or.inr (Or.inr ⟨page, core.result.Result.Ok base, hw1, hresolve, ?_⟩)
          dsimp only
          rw [haddr, WP.spec_ok]
          exact hstore

end X86.CoreProofs
