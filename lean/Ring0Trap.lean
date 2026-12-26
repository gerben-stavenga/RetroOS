import Aeneas
import ArchX86Core
import Ring3Isolation
import UnifiedCpuIsolation

/-!
  # The ring-0 trap path back to ring 3 (`traps.rs`, `entry.rs`, `fixed_pages.rs`)

  On a ring-3 trap, metal either hands the event to the ring-1 kernel or
  resumes ring 3 itself: it reflects the trap to the process's ring-3 handler,
  enters the resume gate's target, toggles into VM86, or services a hardware
  interrupt. Every such resume consists of

  * stores the trap record needs, made exactly as a ring-3 store would land:
    `fixed_pages::user_store` (the scratch record, the virtual-IF word) and
    the user-PF context copy (`high_paging::copy_writable_low` on a
    `Writable` mapping) write through the user address only once the whole
    user walk is present, user and writable;
  * ring-0 bookkeeping in kernel data (interrupt state), which never lands in
    a page-table or descriptor-table frame;
  * one IRET through the extracted exit funnel
    `descriptors_core::guest_exit_core`: the frame returns to ring 3 only if
    it is VM86 or its CS has RPL 3, and then always with sanitized flags.

  This file proves, with no axioms, that any such resume preserves the
  ring-3 isolation invariant `UnifiedRing3Inv` and the IDT, in every paging
  mode (legacy, PAE, long: the proof is generic in `pagingMode`) and for
  every guest mode (VM86, 32-bit, 64-bit: `guest_exit_core` decides on the
  frame alone). What it does not cover stays an explicit axiom in
  `TrustBase`: paging (`#PF`, copy-on-write privatization, high-memory
  transfers) and the ring-1 kernel's arch calls before the next resume.
-/

open Aeneas Aeneas.Std Result
open X86.PageWalk X86.IntelCpu X86.Ring3Isolation
open X86.UnifiedCpuIsolation

namespace X86.Ring0Trap

-- ============================================================================
-- 1. The exit funnel
-- ============================================================================

/-- **Real Rust `guest_exit_core`**: a frame it lets back into ring 3 is
    VM86 or has CS RPL 3, and runs with `IOPL = 1` and `IF = 1`. -/
theorem guest_exit_core_spec (hef : EflagsDefs) (cs rflags : Std.U64) (hardware_vif : Bool) :
    arch_x86_core.descriptors.guest_exit_core cs rflags hardware_vif ⦃ r =>
      ∀ rf', r = some rf' →
        ((rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (cs.bv &&& 3#64) = 3#64) ∧
        rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ := by
  have hsan := sanitize_ring3_rflags_core_spec hef
  unfold arch_x86_core.descriptors.guest_exit_core
  simp only [hef.vm_flag, lift, Std.bind_ok]
  split_ifs with hne hcs
  · step with hsan
    intro rf' h
    cases h
    refine ⟨Or.inl ?_, ‹_›, ‹_›⟩
    intro h0
    have hi : UScalar.cast UScalarTy.U64 0x0002_0000#u32 = 0x20000#u64 := by scalar_tac
    rw [hi] at hne
    have hz : (rflags &&& 0x20000#u64).bv = 0#64 := by
      rw [UScalar.bv_and]; simpa using h0
    have : rflags &&& 0x20000#u64 = 0#u64 := UScalar.eq_of_val_eq (by
      have := congrArg BitVec.toNat hz; simpa using this)
    simp [this] at hne
  · step with hsan
    intro rf' h
    cases h
    refine ⟨Or.inr ?_, ‹_›, ‹_›⟩
    have := congrArg UScalar.bv hcs
    simpa [UScalar.bv_and] using this
  · simp [WP.spec_ok]

open arch_x86_core in
private theorem sanitization_keeps_vm (hef : EflagsDefs) (rf : Std.U64) (hv : Bool) :
    descriptors.sanitize_ring3_rflags_core rf hv ⦃ out =>
      out.bv &&& 0x20000#64 = rf.bv &&& 0x20000#64 ⦄ := by
  unfold descriptors.sanitize_ring3_rflags_core descriptors.SHADOW_FLAGS_U64
  simp only [hef.vif_flag, hef.vip_flag, hef.if_flag, hef.iopl_mask, hef.iopl_shift,
    lift, Std.bind_ok]
  cases hv <;> simp only [Bool.false_eq_true, ↓reduceIte] <;> step* <;>
    simp_all [UScalar.bv_and, UScalar.bv_or, UScalar.bv_not] <;> bv_decide

/-- Sanitizing the return flags preserves VM86 classification. -/
theorem admitted_frame (hef : EflagsDefs) (cs flags : Std.U64) (hv : Bool) (rf : Std.U64)
    (run : arch_x86_core.descriptors.guest_exit_core cs flags hv = ok (some rf)) :
    rf.bv &&& 0x20000#64 ≠ 0#64 ∨ cs.bv.setWidth 16 &&& 3#16 = 3#16 := by
  have spec := guest_exit_core_spec hef cs flags hv
  rw [run, WP.spec_ok] at spec
  have vm := sanitization_keeps_vm hef flags hv
  unfold arch_x86_core.descriptors.guest_exit_core at run
  have flag : arch_x86_core.arch_abi.eflags.VM_FLAG = ok 131072#u32 := hef.vm_flag
  have result : arch_x86_core.descriptors.sanitize_ring3_rflags_core flags hv = ok rf := by
    simp only [flag, Std.bind_ok, lift] at run
    cases h : arch_x86_core.descriptors.sanitize_ring3_rflags_core flags hv with
    | ret x =>
      rw [h] at run
      split_ifs at run <;> simp_all [Std.bind_ok]
    | vis ev k => rw [h] at vm; exact False.elim ((WP.spec_vis ev k).mp vm)
    | div => rw [h] at vm; exact False.elim (WP.spec_div.mp vm)
  rw [result, WP.spec_ok] at vm
  rw [vm]
  exact (spec rf rfl).1.imp_right (by intro h; bv_decide)

-- ============================================================================
-- 2. What ring 0 writes before it resumes
-- ============================================================================

/-- The user-write access a ring-3 store checks. -/
def userWrite (cpu : UnifiedCpuState) : PageWalk.Access :=
  { user := true, write := true, exec := false, nx := cpu.nxe }

/-- One memory effect of a ring-0 resume path. -/
inductive Ring0Effect where
  /-- A store through user address `va`, made only once the user-write walk
      succeeds (the glue checks it, or takes the paging path first). -/
  | userStore (va pframe : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
  /-- A ring-0 bookkeeping store into physical frame `pframe`. -/
  | kernelData (pframe : BitVec 64) (wordIdx : Nat) (val : BitVec 64)

/-- Replay the physical write even if it was unauthorized. Authorization
    is a separate proof obligation at the instant of the store. -/
def applyEffect (cpu : UnifiedCpuState) : Ring0Effect → UnifiedCpuState
  | .userStore _ pf w v | .kernelData pf w v =>
    { cpu with mem := writeUnifiedMem cpu.mem pf w v }

def EffectAllowed (cpu : UnifiedCpuState) : Ring0Effect → Prop
  | .userStore va pf w _ =>
    hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf ∧
    w = va.toNat % 4096 / 8
  | .kernelData pframe _ _ =>
    ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe ∧ ¬ isDescFrame cpu pframe

/-- Apply effects in order. -/
def applyEffects : UnifiedCpuState → List Ring0Effect → UnifiedCpuState
  | cpu, [] => cpu
  | cpu, e :: rest => applyEffects (applyEffect cpu e) rest

/-- Every effect is allowed in the state it runs in. -/
def EffectsAllowed : UnifiedCpuState → List Ring0Effect → Prop
  | _, [] => True
  | cpu, e :: rest => EffectAllowed cpu e ∧ EffectsAllowed (applyEffect cpu e) rest

/-- Ring 0's IRET to a guest: CS and RFLAGS from the frame, CPL 3 (a CS with
    RPL 3, or VM86). -/
def guestExit (cpu : UnifiedCpuState) (cs : BitVec 16) (rflags : BitVec 64) : UnifiedCpuState :=
  { cpu with cpl := 3, cs := cs, rflags := rflags }

-- ============================================================================
-- 3. A store outside page-table and descriptor frames keeps the invariant
-- ============================================================================

private theorem write_ne_frame (mem : UnifiedMem) (pframe f : BitVec 64) (wordIdx idx : Nat)
    (val : BitVec 64) (hne : f ≠ pframe) :
    writeUnifiedMem mem pframe wordIdx val f idx = mem f idx := by
  unfold writeUnifiedMem; simp [hne]

/-- **Data-frame store**: writing any frame that is neither a live page-table
    frame nor a descriptor-table frame preserves `UnifiedRing3Inv`, every page
    walk, and the GDT, LDT and IDT, in all three paging modes. -/
theorem data_store_preserves
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (pframe : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
    (hnotPt : ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe)
    (hnotDesc : ¬ isDescFrame cpu pframe) :
    let cpu' := { cpu with mem := writeUnifiedMem cpu.mem pframe wordIdx val }
    UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
    (∀ va acc, hwWalk cpu'.pagingMode (toPhysMem cpu'.mem) cpu'.cr3 cpu'.paePdpt va acc =
               hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va acc) ∧
    (∀ f, isPtFrame cpu'.mem cpu'.pagingMode cpu'.cr3 cpu'.paePdpt f ↔
          isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f) ∧
    cpu'.gdt = cpu.gdt ∧ cpu'.ldt = cpu.ldt ∧ cpu'.idt = cpu.idt := by
  intro cpu'
  have hneGdt : pframe ≠ cpu.gdtrFrame := fun h => hnotDesc (Or.inl h)
  have hneLdt : pframe ≠ cpu.ldtrFrame := fun h => hnotDesc (Or.inr (Or.inl h))
  have hneIdt : pframe ≠ cpu.idtrFrame := fun h => hnotDesc (Or.inr (Or.inr h))
  have hwalk := hwWalk_and_ptFrames_preserved_by_non_pt_write
    cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe wordIdx val hnotPt
  have hgdt : cpu'.gdt = cpu.gdt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.gdtrFrame pframe cpu.gdtrLen wordIdx val hneGdt
  have hldt : cpu'.ldt = cpu.ldt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.ldtrFrame pframe cpu.ldtrLen wordIdx val hneLdt
  have hidt : cpu'.idt = cpu.idt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.idtrFrame pframe cpu.idtrLen wordIdx val hneIdt
  refine ⟨{
    cpl_eq_3 := hinv.cpl_eq_3
    guest_cs := hinv.guest_cs
    iopl_lt_3 := hinv.iopl_lt_3
    if_enabled := hinv.if_enabled
    gdt_safe := by rw [hgdt]; exact hinv.gdt_safe
    ldt_safe := by rw [hldt]; exact hinv.ldt_safe
    kernel_cs_sel := hinv.kernel_cs_sel
    user_int_sel_ring3 := by rw [hgdt, hldt]; exact hinv.user_int_sel_ring3
    idt_len := by rw [hidt]; exact hinv.idt_len
    idt_safe := by rw [hidt]; exact hinv.idt_safe
    kernel_mem_protected := by
      intro va' pf' hw'
      rw [hwalk.1 va' _] at hw'
      exact hinv.kernel_mem_protected va' pf' hw'
    pt_frames_protected := by
      intro va' pf' hw'
      rw [hwalk.1 va' _] at hw'
      rw [hwalk.2 pf']
      exact hinv.pt_frames_protected va' pf' hw'
    desc_frames_protected := by
      intro va' pf' hw'
      rw [hwalk.1 va' _] at hw'
      exact hinv.desc_frames_protected va' pf' hw'
  }, hwalk.1, hwalk.2, hgdt, hldt, hidt⟩

-- ============================================================================
-- 4. Every allowed effect sequence keeps the invariant
-- ============================================================================

/-- One allowed effect keeps the invariant and the IDT. -/
theorem effect_preserves
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (e : Ring0Effect) (hallowed : EffectAllowed cpu e) :
    UnifiedRing3Inv (applyEffect cpu e) kernelFrames vectorBase kernelCs userIntSel ∧
    (applyEffect cpu e).idt = cpu.idt := by
  cases e with
  | userStore va pf w v =>
    have h := data_store_preserves cpu kernelFrames vectorBase kernelCs userIntSel hinv
      pf w v (hinv.pt_frames_protected va pf hallowed.1)
      (hinv.desc_frames_protected va pf hallowed.1)
    exact ⟨h.1, h.2.2.2.2.2⟩
  | kernelData pframe wordIdx val =>
    simp only [applyEffect]
    have h := data_store_preserves cpu kernelFrames vectorBase kernelCs userIntSel hinv
      pframe wordIdx val hallowed.1 hallowed.2
    exact ⟨h.1, h.2.2.2.2.2⟩

/-- Any allowed effect sequence keeps the invariant and the IDT. -/
theorem effects_preserve
    (kernelFrames : BitVec 64 → Prop) (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16) :
    ∀ (effs : List Ring0Effect) (cpu : UnifiedCpuState),
      UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel →
      EffectsAllowed cpu effs →
      UnifiedRing3Inv (applyEffects cpu effs) kernelFrames vectorBase kernelCs userIntSel ∧
      (applyEffects cpu effs).idt = cpu.idt
  | [], cpu, hinv, _ => ⟨hinv, rfl⟩
  | e :: rest, cpu, hinv, ⟨he, hrest⟩ => by
    have h1 := effect_preserves cpu kernelFrames vectorBase kernelCs userIntSel hinv e he
    have h2 := effects_preserve kernelFrames vectorBase kernelCs userIntSel rest (applyEffect cpu e) h1.1 hrest
    exact ⟨h2.1, h2.2.trans h1.2⟩

-- ============================================================================
-- 5. The headline: a ring-0 resume keeps ring 3 isolated
-- ============================================================================

/-- **Ring-0 resume isolation (all paging modes, all guest modes)**: from a
    trap taken in a state satisfying `UnifiedRing3Inv`, any ring-0 path that
    makes only allowed stores and leaves through `guest_exit_core` resumes
    ring 3 in a state satisfying `UnifiedRing3Inv`, with the IDT unchanged
    (so the `#GP`/`#PF` gates stay the kernel's). Used by `TrustBase`'s
    full-run headline; not itself a headline (it assumes the invariant). -/
theorem ring0_resume_preserves_inv
    (hef : EflagsDefs)
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (effs : List Ring0Effect) (hallowed : EffectsAllowed cpu effs)
    (cs rflags : Std.U64) (hardware_vif : Bool) (rf' : Std.U64)
    (hexit : arch_x86_core.descriptors.guest_exit_core cs rflags hardware_vif = ok (some rf')) :
    let cpu' := guestExit (applyEffects cpu effs) (cs.bv.setWidth 16) rf'.bv
    UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧ cpu'.idt = cpu.idt := by
  intro cpu'
  have hmid := effects_preserve kernelFrames vectorBase kernelCs userIntSel effs cpu hinv hallowed
  have hspec := guest_exit_core_spec hef cs rflags hardware_vif
  rw [hexit, WP.spec_ok] at hspec
  obtain ⟨_, hiopl, hif⟩ := hspec rf' rfl
  have hm := hmid.1
  refine ⟨{
    cpl_eq_3 := rfl
    guest_cs := admitted_frame hef cs rflags hardware_vif rf' hexit
    iopl_lt_3 := by show rflagsIopl rf'.bv < 3; omega
    if_enabled := hif
    gdt_safe := hm.gdt_safe
    ldt_safe := hm.ldt_safe
    kernel_cs_sel := hm.kernel_cs_sel
    user_int_sel_ring3 := hm.user_int_sel_ring3
    idt_len := hm.idt_len
    idt_safe := hm.idt_safe
    kernel_mem_protected := hm.kernel_mem_protected
    pt_frames_protected := hm.pt_frames_protected
    desc_frames_protected := hm.desc_frames_protected
  }, hmid.2⟩

end X86.Ring0Trap
