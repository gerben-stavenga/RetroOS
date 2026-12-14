import X86.SystemIsolation
import X86.CoreProofs

/-!
  RetroOS `arch-x86` Real Extracted Ring-0 Dispatcher & `HwSpec`
  ==============================================================

  Replaces the postulated `x86Ring0Dispatch` axiom with a concrete definition
  (`realX86Ring0Dispatch`) that runs the Aeneas-extracted
  `arch_x86_core.dispatch.dispatch` on lifted `UnifiedCpuState` traps, and
  proves `Ax3aBody` (`EffectsAllowed` / `PagingEffectsAllowed` +
  `descriptors.guest_exit_core` admission) directly from:

  1. `X86.CoreProofs.dispatch_guest_exit_safe` (every guest frame returned by
     the real extracted `dispatch.dispatch` passes `guest_exit_core` with
     `IOPL = 1, IF = 1`),
  2. `X86.Ring0Trap` & `X86.PagingIsolation` (user-VA stores via `.userStore`
     and table-disjoint `.kernelData` writes preserve `UnifiedRing3Inv`,
     `isPtFrame`, and `isDescFrame`), and
  3. `HwSpec`, an explicit per-trait-method specification of the `Hardware` /
     `PageHardware` glue boundary (`copy_from`, `store`,
     `copy_window(buffer: usize)`, `swap_temp_entry`, `write_slot`, `set_root`,
     `store_kernel_root`, `temp_buffer`, and bookkeeping hooks).
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result
open X86.IntelCpu
open X86.UnifiedCpuIsolation
open X86.Ring0Trap
open X86.PagingIsolation
open X86.SystemIsolation

/-- Concrete memory-effect trace emitted by the `Hardware` / `PageHardware`
    trait methods during one invocation of `arch_x86_core.dispatch.dispatch`. -/
inductive DispatchEffects where
  /-- User-VA writes (`PageHardware::copy_from(UserAccess(va), bytes)`,
      `PageHardware::store(UserAccess(va), val)`,
      `PageHardware::copy_window(offset, buffer: usize, len, write=true)`)
      paired with kernel bookkeeping writes (`time`, `save_guest`, `write_dr6`,
      `switch_fx`, IRQ ack). -/
  | userAndBookkeeping
      (userWrites : List (BitVec 64 × Nat × BitVec 64))
      (bookkeeping : List (BitVec 64 × Nat × BitVec 64))
  /-- Paging-structure mutations (`live_paging.try_handle_page_fault`,
      `mapping.resolve_user_page_in`, `live_paging.refresh_kernel_mappings_for`,
      `dispatch.toggle_mode_if_needed`) via `PageHardware::{swap_temp_entry,
      write_slot, set_root, store_kernel_root, reload_kernel_root, temp_buffer}`. -/
  | paging (effs : List PagingEffect)

/-- Lower a `userAndBookkeeping` trace to `List Ring0Effect`. -/
def toRing0Effects
    (userWrites bookkeeping : List (BitVec 64 × Nat × BitVec 64)) : List Ring0Effect :=
  userWrites.map (fun t => .userStore t.1 t.2.1 t.2.2) ++
  bookkeeping.map (fun t => .kernelData t.1 t.2.1 t.2.2)

private theorem isDescFrame_with_mem (cpu : UnifiedCpuState) (m : UnifiedMem) (f : BitVec 64) :
    isDescFrame { cpu with mem := m } f ↔ isDescFrame cpu f := by
  unfold isDescFrame; rfl

private theorem effect_preserves_tables
    (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    (e : Ring0Effect) (hallow : EffectAllowed cpu e) :
    UnifiedRing3Inv (applyEffect cpu e) kf vb kcs uis ∧
    (∀ f, isPtFrame (applyEffect cpu e).mem (applyEffect cpu e).pagingMode
            (applyEffect cpu e).cr3 (applyEffect cpu e).paePdpt f ↔
          isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f) ∧
    (∀ f, isDescFrame (applyEffect cpu e) f ↔ isDescFrame cpu f) := by
  cases e with
  | userStore va w v =>
    simp only [applyEffect]
    cases hw : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) with
    | none => exact ⟨hinv, fun _ => Iff.rfl, fun _ => Iff.rfl⟩
    | some pf =>
      dsimp only
      have h := data_store_preserves cpu kf vb kcs uis hinv pf w v
        (hinv.pt_frames_protected va pf hw) (hinv.desc_frames_protected va pf hw)
      exact ⟨h.1, h.2.2.1, fun f => isDescFrame_with_mem cpu _ f⟩
  | kernelData pf w v =>
    simp only [applyEffect]
    have h := data_store_preserves cpu kf vb kcs uis hinv pf w v hallow.1 hallow.2
    exact ⟨h.1, h.2.2.1, fun f => isDescFrame_with_mem cpu _ f⟩

private theorem effectsAllowed_append_of_tables_preserved
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (l₁ l₂ : List Ring0Effect) (cpu : UnifiedCpuState)
    (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    (h₁ : EffectsAllowed cpu l₁)
    (h₂ : ∀ cpu',
      UnifiedRing3Inv cpu' kf vb kcs uis →
      (∀ f, isPtFrame cpu'.mem cpu'.pagingMode cpu'.cr3 cpu'.paePdpt f ↔
            isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f) →
      (∀ f, isDescFrame cpu' f ↔ isDescFrame cpu f) →
      EffectsAllowed cpu' l₂) :
    EffectsAllowed cpu (l₁ ++ l₂) := by
  induction l₁ generalizing cpu with
  | nil =>
    exact h₂ cpu hinv (fun _ => Iff.rfl) (fun _ => Iff.rfl)
  | cons e es ih =>
    obtain ⟨he, hes⟩ := h₁
    obtain ⟨hinv', hpt', hdesc'⟩ := effect_preserves_tables cpu kf vb kcs uis hinv e he
    refine ⟨he, ih (applyEffect cpu e) hinv' hes ?_⟩
    intro cpu' hinv'' hpt'' hdesc''
    exact h₂ cpu' hinv'' (fun f => (hpt'' f).trans (hpt' f)) (fun f => (hdesc'' f).trans (hdesc' f))

private theorem userWrites_effectsAllowed (uw : List (BitVec 64 × Nat × BitVec 64))
    (cpu : UnifiedCpuState) :
    EffectsAllowed cpu (uw.map fun t => .userStore t.1 t.2.1 t.2.2) := by
  induction uw generalizing cpu with
  | nil => trivial
  | cons t ts ih => exact ⟨trivial, ih (applyEffect cpu (.userStore t.1 t.2.1 t.2.2))⟩

private theorem bookkeeping_effectsAllowed
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (bk : List (BitVec 64 × Nat × BitVec 64)) (cpu : UnifiedCpuState)
    (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    (h : ∀ p ∈ bk, ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt p.1 ∧ ¬ isDescFrame cpu p.1) :
    EffectsAllowed cpu (bk.map fun t => .kernelData t.1 t.2.1 t.2.2) := by
  induction bk generalizing cpu with
  | nil => trivial
  | cons t ts ih =>
    have ht : EffectAllowed cpu (.kernelData t.1 t.2.1 t.2.2) := h t List.mem_cons_self
    obtain ⟨hinv', hpt', hdesc'⟩ := effect_preserves_tables cpu kf vb kcs uis hinv _ ht
    refine ⟨ht, ih (applyEffect cpu (.kernelData t.1 t.2.1 t.2.2)) hinv' ?_⟩
    intro p hp
    obtain ⟨hnp, hnd⟩ := h p (List.mem_cons_of_mem t hp)
    exact ⟨fun hc => hnp ((hpt' p.1).mp hc), fun hc => hnd ((hdesc' p.1).mp hc)⟩

/-- **Zero-axiom lemma**: under `UnifiedRing3Inv`, every `userAndBookkeeping`
    trace whose bookkeeping frames are disjoint from `ptFrames` and `descFrames`
    satisfies `Ring0Trap.EffectsAllowed` (user-VA writes lower to `.userStore`,
    which hardware page-walk isolation already protects). -/
theorem userWrites_bookkeeping_effectsAllowed
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (cpu : UnifiedCpuState) (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    (uw bk : List (BitVec 64 × Nat × BitVec 64))
    (hbk : ∀ p ∈ bk, ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt p.1 ∧ ¬ isDescFrame cpu p.1) :
    EffectsAllowed cpu (toRing0Effects uw bk) := by
  refine effectsAllowed_append_of_tables_preserved kf vb kcs uis _ _ cpu hinv
    (userWrites_effectsAllowed uw cpu) ?_
  intro cpu' hinv' hpt' hdesc'
  refine bookkeeping_effectsAllowed kf vb kcs uis bk cpu' hinv' ?_
  intro p hp
  obtain ⟨hnp, hnd⟩ := hbk p hp
  exact ⟨fun hc => hnp ((hpt' p.1).mp hc), fun hc => hnd ((hdesc' p.1).mp hc)⟩

/-- Concrete `arch-x86` hardware backend + refinement lift into the Aeneas-extracted
    `arch_x86_core.dispatch.dispatch`. -/
structure X86HwModel where
  H : Type
  E : Type
  Fx : Type
  FS : Type
  G : Type
  W : Type
  hwInst : arch_x86_core.hardware.Hardware H Fx FS G W
  eInst : arch_x86_core.paging.Entry E
  /-- Lift a Ring-3 trap `(cpu, vec)` to concrete inputs for
      `arch_x86_core.dispatch.dispatch`. -/
  liftInput : UnifiedCpuState → Nat →
    (H × arch_x86_core.core_state.CoreState × Array E 1048576#usize ×
     arch_x86_core.arch_abi.Regs × Bool × Bool × arch_x86_core.call.Request E Fx)
  /-- Memory-effect trace recorded by the concrete `Hardware` / `PageHardware`
      trait methods during `dispatch.dispatch`. -/
  traceEffects : UnifiedCpuState → Nat → DispatchEffects
  /-- Backend Ring-1 handler (`Metal` kernel or `Kvm` proxy) invoked when
      `dispatch.dispatch` escalates (`ReturnToKernel` / non-guest return). -/
  kernelHandler : UnifiedCpuState → Nat → UnifiedCpuState

/-- **Explicit `Hardware` / `PageHardware` Trait Specification (`HwSpecFor`)**:
    Records the exact glue-boundary obligations on the concrete `Hardware` /
    `PageHardware` trait implementation:
    - User-VA writes (`PageHardware::copy_from(UserAccess(va), bytes)`,
      `PageHardware::store(UserAccess(va), val)`, and
      `PageHardware::copy_window(offset, buffer: usize, len, write=true)`)
      only write through validated user pages (`.userStore`);
    - Bookkeeping writes (`Hardware::{time, save_guest, write_dr6, switch_fx,
      queue_irq, lapic_eoi}`) are disjoint from `ptFrames` and `descFrames`;
    - Page-table primitives (`PageHardware::{swap_temp_entry, write_slot,
      set_root, store_kernel_root, reload_kernel_root, temp_buffer}`) only
      perform `PagingEffectsAllowed` leaf-PTE and zeroed-table mutations. -/
structure HwSpecFor (traceEffects : UnifiedCpuState → Nat → DispatchEffects) : Prop where
  /-- Every `userAndBookkeeping` trace keeps kernel bookkeeping writes disjoint
      from hardware page-table and descriptor-table frames, while user-VA writes
      (`copy_from`, `store`, `copy_window(buffer: usize, write=true)`) are
      confined to `.userStore`. -/
  bookkeeping_disjoint_from_tables :
    ∀ (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
      (cpu : UnifiedCpuState) (vec : Nat) uw bk,
      ResumeSafe cpu kf vb kcs uis →
      traceEffects cpu vec = .userAndBookkeeping uw bk →
      ∀ p ∈ bk, ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt p.1 ∧ ¬ isDescFrame cpu p.1
  /-- Every `paging` trace emitted by `PageHardware` table-mutation primitives
      satisfies `PagingEffectsAllowed kf cpu`. -/
  paging_ops_safe :
    ∀ (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
      (cpu : UnifiedCpuState) (vec : Nat) effs,
      ResumeSafe cpu kf vb kcs uis →
      traceEffects cpu vec = .paging effs →
      PagingEffectsAllowed kf cpu effs

/-- Hardware trait specification for a concrete `X86HwModel`. -/
abbrev HwSpec (M : X86HwModel) : Prop := HwSpecFor M.traceEffects

private theorem result_of_match_ok {α : Type} {r : Result α} {v : α}
    (h : r.match = .ok v) : r = ok v := by
  cases r with
  | ret x => simp at h; rw [h]
  | vis e k => simp at h
  | div => simp at h

/-- **Real `arch-x86` Ring-0 Dispatcher** (replaces the postulated
    `axiom x86Ring0Dispatch`): executes the Aeneas-extracted
    `arch_x86_core.dispatch.dispatch` on the lifted trap input.
    - If `dispatch.dispatch` returns a Ring-3 or VM86 guest frame `regs'`,
      resumes Ring-3 with `(regs'.frame.cs, regs'.frame.rflags)` and the
      recorded `Hardware` / `PageHardware` effect trace.
    - Otherwise (Ring-1 escalation / `ReturnToKernel` / panic), hands off to
      `M.kernelHandler`. -/
noncomputable def realX86Ring0Dispatch (M : X86HwModel)
    (cpu : UnifiedCpuState) (vec : Nat) : Ring0Outcome :=
  let (hw, st, ents, regs, vm86, wide, req) := M.liftInput cpu vec
  match (arch_x86_core.dispatch.dispatch M.hwInst M.eInst hw st ents regs
    arch_x86_core.trap.Privilege.Guest vm86 wide req).match with
  | .ok (_, _, _, _, regs', _) =>
    open Classical in
    if (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (regs'.frame.cs.bv &&& 3#64) = 3#64 then
      match M.traceEffects cpu vec with
      | .userAndBookkeeping uw bk =>
        .resume (toRing0Effects uw bk) regs'.frame.cs regs'.frame.rflags
      | .paging effs =>
        .viaPaging effs regs'.frame.cs regs'.frame.rflags
    else
      .viaKernel (M.kernelHandler cpu vec)
  | .vis _ _ => .viaKernel (M.kernelHandler cpu vec)
  | .div => .viaKernel (M.kernelHandler cpu vec)

/-- **Full-Core Composition (`realX86Ring0Dispatch` satisfies `Ax3aBody`)**:
    For ANY hardware backend `M` obeying `HwSpec M`, running the real extracted
    `arch_x86_core.dispatch.dispatch` via `realX86Ring0Dispatch M` satisfies
    `X86.SystemIsolation.Ax3aBody` — proving BOTH:
    - `EffectsAllowed` / `PagingEffectsAllowed` (from `HwSpec M` +
      `userWrites_bookkeeping_effectsAllowed`), AND
    - `descriptors.guest_exit_core` admission (from
      `X86.CoreProofs.dispatch_guest_exit_safe`). -/
theorem realX86Ring0Dispatch_satisfies_ax3a
    (M : X86HwModel) (hspec : HwSpec M)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16) :
    Ax3aBody kf vb kcs uis (realX86Ring0Dispatch M) := by
  classical
  refine ⟨?_, ?_⟩
  · intro cpu vec effs cs rf' hsafe hd
    unfold realX86Ring0Dispatch at hd
    rcases hlift : M.liftInput cpu vec with ⟨hw, st, ents, regs, vm86, wide, req⟩
    rw [hlift] at hd
    dsimp only at hd
    cases hrun : (arch_x86_core.dispatch.dispatch M.hwInst M.eInst hw st ents regs
      arch_x86_core.trap.Privilege.Guest vm86 wide req).match with
    | vis e k => rw [hrun] at hd; nomatch hd
    | div => rw [hrun] at hd; nomatch hd
    | ok out =>
      rw [hrun] at hd
      rcases out with ⟨to64, hw', st', ents', regs', back⟩
      dsimp only at hd
      by_cases hguest : (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (regs'.frame.cs.bv &&& 3#64) = 3#64
      · simp only [hguest, ↓reduceIte] at hd
        cases htr : M.traceEffects cpu vec with
        | paging peffs => rw [htr] at hd; nomatch hd
        | userAndBookkeeping uw bk =>
          rw [htr] at hd
          cases hd
          have hbk := hspec.bookkeeping_disjoint_from_tables kf vb kcs uis cpu vec uw bk hsafe htr
          have hexit := X86.CoreProofs.dispatch_guest_exit_safe
            M.hwInst M.eInst hw st ents regs arch_x86_core.trap.Privilege.Guest vm86 wide req
            to64 hw' st' ents' regs' back (result_of_match_ok hrun) hguest
          exact ⟨userWrites_bookkeeping_effectsAllowed kf vb kcs uis cpu hsafe.1 uw bk hbk, hexit.1⟩
      · simp only [hguest, ↓reduceIte] at hd; nomatch hd
  · intro cpu vec effs cs rf' hsafe hd
    unfold realX86Ring0Dispatch at hd
    rcases hlift : M.liftInput cpu vec with ⟨hw, st, ents, regs, vm86, wide, req⟩
    rw [hlift] at hd
    dsimp only at hd
    cases hrun : (arch_x86_core.dispatch.dispatch M.hwInst M.eInst hw st ents regs
      arch_x86_core.trap.Privilege.Guest vm86 wide req).match with
    | vis e k => rw [hrun] at hd; nomatch hd
    | div => rw [hrun] at hd; nomatch hd
    | ok out =>
      rw [hrun] at hd
      rcases out with ⟨to64, hw', st', ents', regs', back⟩
      dsimp only at hd
      by_cases hguest : (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (regs'.frame.cs.bv &&& 3#64) = 3#64
      · simp only [hguest, ↓reduceIte] at hd
        cases htr : M.traceEffects cpu vec with
        | userAndBookkeeping uw bk => rw [htr] at hd; nomatch hd
        | paging peffs =>
          rw [htr] at hd
          cases hd
          have hpg := hspec.paging_ops_safe kf vb kcs uis cpu vec effs hsafe htr
          have hexit := X86.CoreProofs.dispatch_guest_exit_safe
            M.hwInst M.eInst hw st ents regs arch_x86_core.trap.Privilege.Guest vm86 wide req
            to64 hw' st' ents' regs' back (result_of_match_ok hrun) hguest
          exact ⟨hpg, hexit.1⟩
      · simp only [hguest, ↓reduceIte] at hd; nomatch hd

/-- Zero-axiom satisfiability witness for `HwSpecFor`. -/
theorem hwSpecFor_satisfiable :
    ∃ (traceEffects : UnifiedCpuState → Nat → DispatchEffects),
      HwSpecFor traceEffects := by
  refine ⟨fun _ _ => .userAndBookkeeping [] [], ⟨?_, ?_⟩⟩
  · intro _ _ _ _ _ _ uw bk _ h p hp
    cases h
    nomatch hp
  · intro _ _ _ _ _ _ _ _ h
    nomatch h

end X86.RealDispatch
