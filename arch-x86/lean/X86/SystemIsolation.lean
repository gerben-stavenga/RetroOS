import X86.UnifiedCpuIsolation
import X86.Ring0Trap
import X86.PagingIsolation
import X86.SupplyRefinement
import X86.HardwareBridge
import X86.SelfMap

/-!
  RetroOS `arch-x86` Shared System-Isolation Framework (Zero Custom Axioms)
  =========================================================================

  Defines the shared Ring-3 → Trap → Ring-0 → Resume transition model
  (`Ring0Outcome`, `ResumeSafe`, `fullSystemTrace`) and proves
  `fullSystemTrace_preserves_inv` parametrically over any boot configuration
  `(kf, vb, kcs, uis)` and Ring-0 dispatcher `dispatch`.

  Both `Metal` (bare-metal Ring-1 kernel) and `Kvm` (hosted KVM mailbox proxy)
  import this module from `X86` without depending on each other.
-/

namespace X86.SystemIsolation

open X86
open IntelCpu
open UnifiedCpuIsolation
open MetalMachine
open HardwareBridge
open SupplyRefinement
open ArchAbi.Machine
open Ring0Trap
open PagingIsolation
open X86.SelfMap (SelfMapped selfMapped_ring3 selfMapped_effects selfMapped_guestExit)

/-- Body of Axiom 1: the ring-3 isolation invariant holds. -/
abbrev Ax1Body (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop)
    (vb : BitVec 32) (kcs uis : BitVec 16) : Prop :=
  UnifiedRing3Inv cpu kf vb kcs uis

/-- Body of Axiom 2: the `#GP` and `#PF` gates never target the user selector. -/
abbrev Ax2Body (cpu : UnifiedCpuState) (uis : BitVec 16) : Prop :=
  (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ uis) ∧
  (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ uis)

/-- How ring 0 leaves a ring-3 trap: resume ring 3 itself, run the proved
    paging path (leaf PTE writes + non-leaf zeroed-table installs/clears), or
    hand off to the backend's ring-1 handler (bare-metal kernel or KVM proxy). -/
inductive DispatchFailure where
  | visible | diverged | invalidReturn

inductive Ring0Outcome where
  | failed (why : DispatchFailure)
  | resume (effs : List Ring0Effect) (cs exitFlags : Aeneas.Std.U64)
  /-- Ring 0 changed memory (paging, COW, user stores) to the state `cpu'`
      and resumes ring 3 from it. -/
  | viaPaging (cpu' : UnifiedCpuState) (cs exitFlags : Aeneas.Std.U64)
  | viaKernel (cpu' : UnifiedCpuState)

/-- The safety the full run needs at every resume: the invariant, the
    kernel's `#GP`/`#PF` gates, and the arch's own page-table self-map for
    the entry format the kernel was built with (`pae`). -/
abbrev ResumeSafe (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32)
    (kcs uis : BitVec 16) (pae : Bool) : Prop :=
  UnifiedRing3Inv cpu kf vb kcs uis ∧
  (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ uis) ∧
  (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ uis) ∧
  SelfMapped pae cpu

/-- Body of Axiom 3a: ring 0's own resumes (`.resume`) obey each effect's side
    condition; its paging paths (`.viaPaging`) end in a state that still
    satisfies the ring-3 invariant with the same IDT; and `guest_exit_core`
    admits the frame. -/
abbrev Ax3aBody (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16) (pae : Bool)
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome) : Prop :=
  (∀ cpu vec why, ResumeSafe cpu kf vb kcs uis pae → dispatch cpu vec ≠ .failed why) ∧
  (∀ (cpu : UnifiedCpuState) (vec : Nat) effs cs rf',
    ResumeSafe cpu kf vb kcs uis pae →
    dispatch cpu vec = .resume effs cs rf' →
    EffectsAllowed cpu effs ∧
    ∃ rflags hv, arch_x86_core.descriptors.guest_exit_core cs rflags hv = Aeneas.Std.Result.ok (some rf')) ∧
  (∀ (cpu : UnifiedCpuState) (vec : Nat) cpu' cs rf',
    ResumeSafe cpu kf vb kcs uis pae →
    dispatch cpu vec = .viaPaging cpu' cs rf' →
    UnifiedRing3Inv cpu' kf vb kcs uis ∧ cpu'.idt = cpu.idt ∧ SelfMapped pae cpu' ∧
    ∃ rflags hv, arch_x86_core.descriptors.guest_exit_core cs rflags hv = Aeneas.Std.Result.ok (some rf'))

/-- Body of Axiom 3b: backend ring-1 handler paths preserve the invariant and
    the `#GP`/`#PF` gates. -/
abbrev Ax3bBody (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16) (pae : Bool)
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome) : Prop :=
  ∀ (cpu : UnifiedCpuState) (vec : Nat) cpu',
    ResumeSafe cpu kf vb kcs uis pae →
    dispatch cpu vec = .viaKernel cpu' →
    ResumeSafe cpu' kf vb kcs uis pae

/-- Body of Axiom 4: frame-supply coupling. -/
abbrev Ax4Body (st : CoupledSystemState Bool Unit Unit Nat) : Prop :=
  SupplyMetalCoupling st.metal st.supply st.hw st.managed st.ptFrames st.entrusted

/-- Body of Axiom 5: long-mode COW `#PF` coupling. -/
abbrev Ax5Body (vb : BitVec 32) (kcs uis : BitVec 16)
    (cpu : IntelCpu.CpuState) (m : MetalMachineState Bool Unit Unit Nat) : Prop :=
  CpuMetalCowCoupling vb kcs uis cpu m ∧
  cpu.pagingMode = .long64 ∧
  1 ≤ m.privPool.length ∧
  (∀ f ∈ m.privPool, f < 0x100_0000_0000#64) ∧
  (∀ s va acc nx f, m.pt s va = .cowShared acc nx f → f < 0x100_0000_0000#64) ∧
  (∀ va nx f, m.pt m.active (pageBase va) = .cowShared .writable nx f →
    Long4LeafPathWF cpu.phys cpu.cr3 va cpu.nxe)

/-- Ring 0's trap handling and `iret` resume for a given dispatcher. -/
noncomputable def ring0HandleAndResume
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome)
    (cpu : UnifiedCpuState) (vec : Nat) : Option UnifiedCpuState :=
  match dispatch cpu vec with
  | .resume effs cs rf' => some <| guestExit (applyEffects cpu effs) (cs.bv.setWidth 16) rf'.bv
  | .viaPaging cpu' cs rf' => some <| guestExit cpu' (cs.bv.setWidth 16) rf'.bv
  | .viaKernel cpu' => some cpu'
  | .failed _ => none

/-- The ring-0 handler keeps the run safe: `.resume` by `Ring0Trap`,
    `.viaPaging` by `PagingIsolation`, and `.viaKernel` by `h3b`. -/
theorem ring0_handler_preserves_ring3_inv
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16) (pae : Bool)
    (h3a : Ax3aBody kf vb kcs uis pae dispatch)
    (h3b : Ax3bBody kf vb kcs uis pae dispatch)
    (cpu : UnifiedCpuState) (vec : Nat)
    (hsafe : ResumeSafe cpu kf vb kcs uis pae) :
    ∃ out, ring0HandleAndResume dispatch cpu vec = some out ∧ ResumeSafe out kf vb kcs uis pae := by
  unfold ring0HandleAndResume
  cases hd : dispatch cpu vec with
  | resume effs cs rf' =>
    obtain ⟨hallowed, rflags, hv, hexit⟩ := h3a.2.1 cpu vec effs cs rf' hsafe hd
    have h := ring0_resume_preserves_inv cpu kf vb kcs uis hsafe.1 effs hallowed cs rflags hv rf' hexit
    refine ⟨_, rfl, h.1, ?_, ?_, ?_⟩
    · rw [h.2]; exact hsafe.2.1
    · rw [h.2]; exact hsafe.2.2.1
    · exact selfMapped_guestExit _ _
        (selfMapped_effects kf vb kcs uis effs cpu hsafe.1 hallowed hsafe.2.2.2)
  | viaPaging mid cs rf' =>
    obtain ⟨hm, hidt, hsm, rflags, hv, hexit⟩ := h3a.2.2 cpu vec mid cs rf' hsafe hd
    have h := ring0_exit_preserves_inv cpu mid kf vb kcs uis hm hidt cs rflags hv rf' hexit
    refine ⟨_, rfl, h.1, ?_, ?_, selfMapped_guestExit _ _ hsm⟩
    · rw [h.2]; exact hsafe.2.1
    · rw [h.2]; exact hsafe.2.2.1
  | viaKernel cpu' =>
    exact ⟨_, rfl, h3b cpu vec cpu' hsafe hd⟩
  | failed why => exact (h3a.1 cpu vec why hsafe hd).elim

/-- Single step of the full Ring-3 + Ring-0 trap-resume loop. -/
noncomputable def fullSystemStep
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome)
    (cpu : UnifiedCpuState) (instr : UnifiedCpuInstr) : Option UnifiedCpuState :=
  match unifiedStep cpu instr with
  | .escaped _         => none
  | .ring3 cpu'        => some cpu'
  | .trapRing0 vec _ _ => ring0HandleAndResume dispatch cpu vec

/-- Full multi-trap execution trace: runs arbitrarily many Ring-3 instructions
    interleaved with Ring-0 trap handling and `iret` resumes. -/
noncomputable def fullSystemTrace
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome) :
    UnifiedCpuState → List UnifiedCpuInstr → Option UnifiedCpuState
  | cpu, []            => some cpu
  | cpu, instr :: rest =>
    match fullSystemStep dispatch cpu instr with
    | none      => none
    | some cpu1 => fullSystemTrace dispatch cpu1 rest

/-- Parametric multi-trap isolation theorem: for ANY dispatcher obeying `Ax3aBody`
    and `Ax3bBody`, starting from any `ResumeSafe` CPU state, Ring 3 never escapes. -/
theorem fullSystemTrace_preserves_inv
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16) (pae : Bool)
    (h3a : Ax3aBody kf vb kcs uis pae dispatch)
    (h3b : Ax3bBody kf vb kcs uis pae dispatch)
    (cpu : UnifiedCpuState)
    (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ uis)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ uis)
    (hsm : SelfMapped pae cpu)
    (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace dispatch cpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' kf vb kcs uis ∧
      (∀ g, cpu'.idt[13]? = some g → gateSelector g ≠ uis) ∧
      (∀ g, cpu'.idt[14]? = some g → gateSelector g ≠ uis) ∧
      SelfMapped pae cpu' := by
  induction instrs generalizing cpu with
  | nil => exact ⟨cpu, rfl, hinv, hgp, hpf, hsm⟩
  | cons instr rest ih =>
    have h1 := unified_ring3_step_safe cpu kf vb kcs uis hinv hgp hpf instr
    simp only [fullSystemTrace, fullSystemStep]
    cases hs : unifiedStep cpu instr with
    | escaped r => rw [hs] at h1; exact False.elim h1
    | ring3 cpu1 =>
      rw [hs] at h1
      rcases h1 with ⟨hinv1, _, _, _, _, _, _, hidt1⟩
      have hgp1 : ∀ g, cpu1.idt[13]? = some g → gateSelector g ≠ uis := by
        rw [hidt1]; exact hgp
      have hpf1 : ∀ g, cpu1.idt[14]? = some g → gateSelector g ≠ uis := by
        rw [hidt1]; exact hpf
      exact ih cpu1 hinv1 hgp1 hpf1 (selfMapped_ring3 cpu kf vb kcs uis hinv hgp hpf instr hs hsm)
    | trapRing0 vec sel off =>
      have ⟨out, hout, hinv1, hgp1, hpf1, hsm1⟩ :=
        ring0_handler_preserves_ring3_inv dispatch kf vb kcs uis pae h3a h3b cpu vec ⟨hinv, hgp, hpf, hsm⟩
      dsimp only
      rw [hout]
      exact ih out hinv1 hgp1 hpf1 hsm1

end X86.SystemIsolation
