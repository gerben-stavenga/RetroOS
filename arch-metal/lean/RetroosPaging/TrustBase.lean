import RetroosPaging.UnifiedCpuIsolation
import RetroosPaging.Ring0Trap
import RetroosPaging.PagingIsolation
import RetroosPaging.SupplyRefinement
import RetroosPaging.HardwareBridge
import ArchAbi.Headline
import ArchAbi.MappingProofs

/-!
  RetroOS `arch-metal` Explicit Trusted Computing Base (Axioms)
  =============================================================

  This file obeys two strict rules for headline correctness theorems (enforced
  at compile time by `RetroosPaging/Audit.lean`):
    1. **No system-state hypotheses**: headline theorems take only hypotheses
       about their inputs (e.g., "for any COW page `va`"), NEVER about RetroOS's
       internal state or behaviour — every unproved system assumption is an
       explicit `axiom` exposed by `#print axioms`.
    2. **No quietly narrowed conclusions**:
       - `retroos_ring3_isolation_full_run` covers arbitrarily many
         Ring-3 → trap → Ring-0 → resume cycles. Both Ring 0's own resume paths
         (reflection, resume gate, VM86 toggle, IRQ return: `Ring0Trap`) AND
         Ring 0's paging paths (leaf PTE writes, COW downgrades, kernel-half
         mappings, and non-leaf zeroed-table installs/clears: `PagingIsolation`)
         are PROVED in every paging mode; what stays axiomatic is the glue's
         conformance to those shapes (Axiom 3a) and everything the ring-1
         kernel does (Axiom 3b; see `Ring1Boundary`).
       - `retroos_ring3_isolation_until_first_trap` is explicitly named for
         single-burst execution until the first trap.
       - `retroos_cow_pf_resume_long64_from_boot` is explicitly named for
         x86-64 long-mode COW `#PF` handling from the booted state (386 legacy
         and 686 PAE paging modes, and arbitrary reachable states, are not yet
         proved).

  **Known Model-Separation Gap (Not Yet Unified)**:
  `bootedCpu` (unified physical memory model), `bootedSupplyState` (page-supply
  + `MetalMachine`), and `bootedCowCpu`/`bootedCowMetal` (split-memory `IntelCpu`
  + `MetalMachine`) are currently separate axiomatically-postulated boot states;
  no theorem yet states that they are views of one single machine.

  **Axiom Consistency**:
  Each axiom's statement is a named `AxNBody` definition (section 0) used by BOTH
  the axiom and the single joint witness `all_axioms_satisfiable` (section 4), so
  the two cannot drift apart. The witness instantiates every axiom at once with
  the SAME shared constants (`bootedVectorBase`, `bootedKernelCs`,
  `bootedUserIntSel` appear in axioms 1–3 and 5) and uses only standard Lean
  axioms (checked by `Audit.lean`), so the TCB axioms cannot derive `False`.

  Headline theorems carry `@[retroos_headline]`; `Audit.lean` fails the build if
  one is unregistered, uses an unreviewed axiom or `sorryAx`, or assumes an
  internal invariant as a hypothesis.
-/

namespace RetroosPaging.TrustBase

open IntelCpu
open UnifiedCpuIsolation
open MetalMachine
open HardwareBridge
open SupplyRefinement
open ArchAbi.Machine
open Ring0Trap
open PagingIsolation
open Aeneas

-- ============================================================================
-- 0. Axiom Bodies (shared by the axioms and the joint satisfiability witness)
-- ============================================================================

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
    hand off to the ring-1 kernel for non-paging arch calls. -/
inductive Ring0Outcome where
  /-- Ring 0's own non-paging resume: these stores, then IRET through
      `guest_exit_core` with this frame's CS and RFLAGS; `exitFlags` is what
      the funnel returned. -/
  | resume (effs : List Ring0Effect) (cs rflags : Aeneas.Std.U64) (hardwareVif : Bool)
      (exitFlags : Aeneas.Std.U64)
  /-- Ring 0's paging path (`#PF` demand paging, COW privatization, kernel/heap
      mappings, fork/teardown): allowed data stores, leaf PTE writes, and
      non-leaf table clears / zeroed-table installs, then `guest_exit_core`. -/
  | viaPaging (effs : List PagingEffect) (cs rflags : Aeneas.Std.U64) (hardwareVif : Bool)
      (exitFlags : Aeneas.Std.U64)
  /-- Hand-off to the ring-1 kernel: all of its (unmodeled) execution and the
      kernel calls it makes, ending in the state ring 3 resumes in. -/
  | viaKernel (cpu' : UnifiedCpuState)

/-- The safety the full run needs at every resume: the invariant and the
    kernel's `#GP`/`#PF` gates. -/
abbrev ResumeSafe (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32)
    (kcs uis : BitVec 16) : Prop :=
  UnifiedRing3Inv cpu kf vb kcs uis ∧
  (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ uis) ∧
  (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ uis)

/-- Body of Axiom 3a: ring 0's own resumes (`.resume`) and paging paths
    (`.viaPaging`) have the proved shapes — every store / PTE write / zeroed-table
    install obeys its side condition, and `guest_exit_core` admits the frame. -/
abbrev Ax3aBody (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome) : Prop :=
  (∀ (cpu : UnifiedCpuState) (vec : Nat) effs cs rflags hv rf',
    ResumeSafe cpu kf vb kcs uis →
    dispatch cpu vec = .resume effs cs rflags hv rf' →
    EffectsAllowed cpu effs ∧
    descriptors_core.guest_exit_core cs rflags hv = Aeneas.Std.Result.ok (some rf')) ∧
  (∀ (cpu : UnifiedCpuState) (vec : Nat) effs cs rflags hv rf',
    ResumeSafe cpu kf vb kcs uis →
    dispatch cpu vec = .viaPaging effs cs rflags hv rf' →
    PagingEffectsAllowed kf cpu effs ∧
    descriptors_core.guest_exit_core cs rflags hv = Aeneas.Std.Result.ok (some rf'))

/-- Body of Axiom 3b: ring-1 kernel paths (all ring-1 execution and its
    kernel calls) preserve the invariant and the `#GP`/`#PF` gates. -/
abbrev Ax3bBody (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (dispatch : UnifiedCpuState → Nat → Ring0Outcome) : Prop :=
  ∀ (cpu : UnifiedCpuState) (vec : Nat) cpu',
    ResumeSafe cpu kf vb kcs uis →
    dispatch cpu vec = .viaKernel cpu' →
    ResumeSafe cpu' kf vb kcs uis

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

-- ============================================================================
-- 1. Booted System Constants & Explicit TCB Axioms
-- ============================================================================

/-- The concrete booted CPU state produced by `arch-metal` boot & ring-3 entry code
    (unified physical memory model). -/
axiom bootedCpu : UnifiedCpuState

/-- Kernel-owned physical frames configured by `arch-metal` boot. -/
axiom bootedKernelFrames : BitVec 64 → Prop

/-- Interrupt stub table base, kernel CS, and user-mode interrupt selector. -/
axiom bootedVectorBase : BitVec 32
axiom bootedKernelCs : BitVec 16
axiom bootedUserIntSel : BitVec 16

/-- **AXIOM 1 (Unproved Boot Invariant — Ring 3)**:
    The real Rust boot and ring-3 entry code in `arch-metal/src/` establishes
    `UnifiedRing3Inv` (unified physical memory isolation of page tables, GDT,
    LDT, IDT, and kernel frames) before entering Ring 3.
    *To eliminate*: extract and verify `arch-metal` boot / GDT / IDT / paging init. -/
axiom boot_establishes_unified_ring3_inv :
  Ax1Body bootedCpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel

/-- **AXIOM 2 (Unproved Boot Invariant — IDT `#GP`/`#PF` Gates)**:
    The real Rust IDT setup in `arch-metal/src/` installs ring-0 kernel gates for
    vector 13 (`#GP`) and vector 14 (`#PF`), never targeting `bootedUserIntSel`.
    *To eliminate*: extract and verify `arch-metal` IDT initialization. -/
axiom boot_idt_gp_pf_safe : Ax2Body bootedCpu bootedUserIntSel

/-- What `arch-metal`'s ring 0 does with a ring-3 trap (`traps.rs`). -/
axiom ring0Dispatch : UnifiedCpuState → Nat → Ring0Outcome

/-- **AXIOM 3a (Ring-0 Resume & Paging Glue Conformance)**:
    When ring 0 resumes ring 3 itself (`.resume`: exception reflection, resume
    gate, VM86 toggle, hardware interrupt) or executes a paging transition
    (`.viaPaging`: `#PF` demand paging, COW privatization, kernel/heap
    mappings, fork/teardown), its unproved glue obeys the effect side
    conditions (`EffectsAllowed` / `PagingEffectsAllowed`) and leaves through
    the extracted `guest_exit_core`, which admits the frame.
    What both paths then guarantee is PROVED: `Ring0Trap.ring0_resume_preserves_inv`
    and `PagingIsolation.ring0_paging_preserves_inv` across all 3 paging modes. -/
axiom ring0_resume_conforms :
  Ax3aBody bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ring0Dispatch

/-- **AXIOM 3b (Ring-1 Kernel Path)**:
    A trap ring 0 hands to the ring-1 kernel comes back in a state that
    preserves `UnifiedRing3Inv` and safe `#GP`/`#PF` gates.
    Ring-1 execution is not modeled, so this assumes ALL ring-1 code and every
    kernel call it makes behave: ring 1 is a supervisor level whose flat data
    segments can reach the page-table window and descriptor tables.
    (Ring 0's own paging modifications are discharged by `PagingIsolation`
    via `.viaPaging`.) `Ring1Boundary` records how this axiom is to shrink:
    the Rust memory-safety axiom plus per-call checks, optionally reinforced
    by an expand-down segment fence. -/
axiom ring0_kernel_path_preserves_ring3_inv :
  Ax3bBody bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ring0Dispatch

/-- Ring 0's trap handling and `iret` resume. -/
noncomputable def ring0HandleAndResume (cpu : UnifiedCpuState) (vec : Nat) : UnifiedCpuState :=
  match ring0Dispatch cpu vec with
  | .resume effs cs _ _ rf' => guestExit (applyEffects cpu effs) (cs.bv.setWidth 16) rf'.bv
  | .viaPaging effs cs _ _ rf' => guestExit (applyPagingEffects cpu effs) (cs.bv.setWidth 16) rf'.bv
  | .viaKernel cpu' => cpu'

/-- The ring-0 handler keeps the run safe: `.resume` by `Ring0Trap`,
    `.viaPaging` by `PagingIsolation`, and `.viaKernel` by Axiom 3b. -/
private theorem ring0_handler_preserves_ring3_inv (cpu : UnifiedCpuState) (vec : Nat)
    (hsafe : ResumeSafe cpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel) :
    ResumeSafe (ring0HandleAndResume cpu vec)
      bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel := by
  unfold ring0HandleAndResume
  cases hd : ring0Dispatch cpu vec with
  | resume effs cs rflags hv rf' =>
    obtain ⟨hallowed, hexit⟩ := ring0_resume_conforms.1 cpu vec effs cs rflags hv rf' hsafe hd
    have h := ring0_resume_preserves_inv cpu bootedKernelFrames bootedVectorBase bootedKernelCs
      bootedUserIntSel hsafe.1 effs hallowed cs rflags hv rf' hexit
    refine ⟨h.1, ?_, ?_⟩
    · rw [h.2]; exact hsafe.2.1
    · rw [h.2]; exact hsafe.2.2
  | viaPaging effs cs rflags hv rf' =>
    obtain ⟨hallowed, hexit⟩ := ring0_resume_conforms.2 cpu vec effs cs rflags hv rf' hsafe hd
    have h := ring0_paging_preserves_inv cpu bootedKernelFrames bootedVectorBase bootedKernelCs
      bootedUserIntSel hsafe.1 effs hallowed cs rflags hv rf' hexit
    refine ⟨h.1, ?_, ?_⟩
    · rw [h.2]; exact hsafe.2.1
    · rw [h.2]; exact hsafe.2.2
  | viaKernel cpu' =>
    exact ring0_kernel_path_preserves_ring3_inv cpu vec cpu' hsafe hd

/-- Concrete booted coupled supply + `MetalMachine` state (currently separate from
    `bootedCpu` and `bootedCowCpu`). -/
axiom bootedSupplyState : CoupledSystemState Bool Unit Unit Nat

/-- **AXIOM 4 (Unproved Boot Invariant — Frame Supply Coupling)**:
    The real Rust boot + `PageSupply` initialization in `arch-metal/src/` establishes
    `SupplyMetalCoupling` (all entrusted frames accounted for across `reserve + returned +
    liveData + ptFrames`).
    *To eliminate*: extract and verify `arch-metal` allocator/boot initialization. -/
axiom boot_establishes_supply_metal_coupling : Ax4Body bootedSupplyState

/-- Concrete booted x86-64 `CpuState` + `MetalMachineState` pair for COW `#PF`
    execution (currently separate from `bootedCpu` and `bootedSupplyState`). -/
axiom bootedCowCpu : IntelCpu.CpuState
axiom bootedCowMetal : MetalMachineState Bool Unit Unit Nat

/-- **AXIOM 5 (Unproved Boot Coupling — x86-64 Long-Mode COW `#PF` Path)**:
    For the x86-64 long-mode build at boot, `arch-metal` establishes:
    - `CpuMetalCowCoupling` in `.long64` mode (386 legacy and 686 PAE builds are
      not covered by this axiom),
    - at least 1 reserved private frame (`FaultGuard` enforces `FAULT_PAGES = 6`
      before Ring-3 entry),
    - 40-bit PFN bounds on `privPool` frames and mapped COW frames, and
    - well-formed 4-level page-table paths (`Long4LeafPathWF`) ONLY for addresses
      actually mapped as COW in the active space (NOT for empty PML4[256..511] or
      kernel-only PDPT entries).
    *To eliminate*: extract and verify `arch-metal`'s `paging2.rs` / `traps.rs`
    COW `#PF` path and `FaultGuard`, and extend to legacy/PAE modes. -/
axiom boot_establishes_cow_coupling :
  Ax5Body bootedVectorBase bootedKernelCs bootedUserIntSel bootedCowCpu bootedCowMetal

/-- Opaque type representing `arch-metal`'s real Rust `EditMappings` backend
    (`LowMmu` / `IntelMmu`), not yet extracted via Aeneas. -/
axiom MetalEditBackend : Type

/-- `arch-metal`'s real Rust `EditMappings` implementation. -/
axiom MetalEditBackend.inst : mapping_core.mapping.EditMappings MetalEditBackend

/-- Abstraction map from `arch-metal`'s edit backend state to `EditModel`. -/
axiom MetalEditBackend.toModel : MetalEditBackend → ArchAbi.MappingProofs.EditModel

/-- Fresh-frame generator of `arch-metal`'s `copy` method. -/
axiom MetalEditBackend.freshFrame : Nat → mapping_core.page_entry.PhysicalFrame

/-- **AXIOM 6 (Unproved Backend Conformance — `EditMappings`)**:
    Running the Aeneas-extracted `mapping.edit_range` on `MetalEditBackend.inst`
    refines running it on `EditModel.ops MetalEditBackend.freshFrame`.
    *To eliminate*: extract `arch-metal`'s `impl EditMappings` via Charon + Aeneas
    and prove it refines `EditModel.ops`. -/
axiom metal_edit_range_conforms :
  ArchAbi.MappingProofs.EditConformsBody MetalEditBackend MetalEditBackend.inst
    MetalEditBackend.toModel MetalEditBackend.freshFrame

/-- Opaque type representing `arch-metal`'s real Rust `Rearrange` backend,
    not yet extracted via Aeneas. -/
axiom MetalRearrangeBackend : Type

/-- `arch-metal`'s real Rust `Rearrange` implementation. -/
axiom MetalRearrangeBackend.inst : mapping_core.mapping.Rearrange MetalRearrangeBackend

/-- Abstraction map from `arch-metal`'s rearrange backend state to `RearrangeModel`. -/
axiom MetalRearrangeBackend.toModel : MetalRearrangeBackend → ArchAbi.MappingProofs.RearrangeModel

/-- **AXIOM 7 (Unproved Backend Conformance — `Rearrange`)**:
    Running the Aeneas-extracted `mapping.rearrange` on `MetalRearrangeBackend.inst`
    refines running it on `RearrangeModel.ops`.
    *To eliminate*: extract `arch-metal`'s `impl Rearrange` via Charon + Aeneas
    and prove it refines `RearrangeModel.ops`. -/
axiom metal_rearrange_conforms :
  ArchAbi.MappingProofs.RearrangeConformsBody MetalRearrangeBackend MetalRearrangeBackend.inst
    MetalRearrangeBackend.toModel

-- ============================================================================
-- 2. Full-Run Ring-3 → Trap → Ring-0 → Resume Execution Model
-- ============================================================================

/-- Single step of the full Ring-3 + Ring-0 trap-resume loop:
    - `.ring3 cpu'` advances Ring-3 state to `cpu'`
    - `.trapRing0 vec _ _` runs `ring0HandleAndResume cpu vec` and resumes Ring 3
    - `.escaped _` returns `none` (security violation). -/
noncomputable def fullSystemStep (cpu : UnifiedCpuState) (instr : UnifiedCpuInstr) : Option UnifiedCpuState :=
  match unifiedStep cpu instr with
  | .escaped _         => none
  | .ring3 cpu'        => some cpu'
  | .trapRing0 vec _ _ => some (ring0HandleAndResume cpu vec)

/-- Full multi-trap execution trace: runs arbitrarily many Ring-3 instructions
    interleaved with Ring-0 trap handling and `iret` resumes. Returns `none` iff
    Ring 3 ever escapes. -/
noncomputable def fullSystemTrace : UnifiedCpuState → List UnifiedCpuInstr → Option UnifiedCpuState
  | cpu, []            => some cpu
  | cpu, instr :: rest =>
    match fullSystemStep cpu instr with
    | none      => none
    | some cpu1 => fullSystemTrace cpu1 rest

private theorem fullSystemTrace_preserves_inv
    (cpu : UnifiedCpuState)
    (hinv : UnifiedRing3Inv cpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel)
    (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace cpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ∧
      (∀ g, cpu'.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel) ∧
      (∀ g, cpu'.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel) := by
  induction instrs generalizing cpu with
  | nil => exact ⟨cpu, rfl, hinv, hgp, hpf⟩
  | cons instr rest ih =>
    have h1 := unified_ring3_step_safe cpu bootedKernelFrames bootedVectorBase
      bootedKernelCs bootedUserIntSel hinv hgp hpf instr
    simp only [fullSystemTrace, fullSystemStep]
    cases hs : unifiedStep cpu instr with
    | escaped r => rw [hs] at h1; exact False.elim h1
    | ring3 cpu1 =>
      rw [hs] at h1
      rcases h1 with ⟨hinv1, _, _, _, _, _, _, hidt1⟩
      have hgp1 : ∀ g, cpu1.idt[13]? = some g → gateSelector g ≠ bootedUserIntSel := by
        rw [hidt1]; exact hgp
      have hpf1 : ∀ g, cpu1.idt[14]? = some g → gateSelector g ≠ bootedUserIntSel := by
        rw [hidt1]; exact hpf
      exact ih cpu1 hinv1 hgp1 hpf1
    | trapRing0 vec sel off =>
      have ⟨hinv1, hgp1, hpf1⟩ := ring0_handler_preserves_ring3_inv cpu vec ⟨hinv, hgp, hpf⟩
      exact ih (ring0HandleAndResume cpu vec) hinv1 hgp1 hpf1

-- ============================================================================
-- 3. Unconditional Headline Correctness Theorems
-- ============================================================================

/-- **UNCONDITIONAL Full-Run Ring-3 Isolation Theorem (across arbitrarily many
    Ring-3 → trap → Ring-0 → resume cycles)**:
    Starting from `bootedCpu`, for ANY finite instruction trace `instrs`,
    Ring 3 NEVER escapes (`fullSystemTrace` never returns `none`), and
    `UnifiedRing3Inv` holds at every resume point and at the end of the run. -/
@[retroos_headline]
theorem retroos_ring3_isolation_full_run (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace bootedCpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel := by
  have ⟨cpu', htr, hinv', _, _⟩ := fullSystemTrace_preserves_inv bootedCpu
    boot_establishes_unified_ring3_inv boot_idt_gp_pf_safe.1 boot_idt_gp_pf_safe.2 instrs
  exact ⟨cpu', htr, hinv'⟩

/-- **Single-Burst Ring-3 Isolation Until First Trap**:
    Starting from `bootedCpu`, during Ring-3 execution **until the first trap to Ring 0**,
    execution never escapes, any trap enters Ring 0 at `bootedKernelCs` with the
    exact stub offset, and while still in Ring 3 every kernel frame, page-table frame,
    descriptor-table frame, hardware page walk, and GDT/LDT/IDT is unchanged. -/
@[retroos_headline]
theorem retroos_ring3_isolation_until_first_trap (instrs : List UnifiedCpuInstr) :
    match unifiedRunTrace bootedCpu instrs with
    | .escaped _ => False
    | .trapRing0 vec sel off =>
      sel = bootedKernelCs ∧ off = bootedVectorBase + BitVec.ofNat 32 ((vec % 256) * 8)
    | .ring3 cpu' =>
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel ∧
      (∀ f idx, bootedKernelFrames f → cpu'.mem f idx = bootedCpu.mem f idx) ∧
      (∀ f idx, isPtFrame bootedCpu.mem bootedCpu.pagingMode bootedCpu.cr3 bootedCpu.paePdpt f →
        cpu'.mem f idx = bootedCpu.mem f idx) ∧
      (∀ f idx, isDescFrame bootedCpu f → cpu'.mem f idx = bootedCpu.mem f idx) ∧
      (∀ va acc,
        hwWalk cpu'.pagingMode (toPhysMem cpu'.mem) cpu'.cr3 cpu'.paePdpt va acc =
        hwWalk bootedCpu.pagingMode (toPhysMem bootedCpu.mem) bootedCpu.cr3 bootedCpu.paePdpt va acc) ∧
      cpu'.gdt = bootedCpu.gdt ∧ cpu'.ldt = bootedCpu.ldt ∧ cpu'.idt = bootedCpu.idt :=
  unified_ring3_trace_safe bootedCpu bootedKernelFrames bootedVectorBase bootedKernelCs
    bootedUserIntSel boot_establishes_unified_ring3_inv
    boot_idt_gp_pf_safe.1 boot_idt_gp_pf_safe.2 instrs

/-- **UNCONDITIONAL End-to-End Frame Conservation Theorem**:
    After ANY finite interleaved trace of ABI ops, real Rust `supply_pages_core`,
    `take_page_core`, and `release_page_core` starting from `bootedSupplyState`,
    the frames retained internally (`reserve + returned + liveData + ptFrames`)
    equal the exact number of frames entrusted through the ABI. -/
@[retroos_headline]
theorem retroos_frame_conservation_unconditional
    {st' : CoupledSystemState Bool Unit Unit Nat}
    (htrace : CoupledTrace bootedSupplyState st') :
    st'.supply.reserve.count.val + st'.supply.returned_count.val +
      (liveFrames st'.metal st'.managed).length + st'.ptFrames = st'.entrusted.length :=
  (supplyMetalTrace_end_to_end_conservation boot_establishes_supply_metal_coupling htrace).2

/-- **UNCONDITIONAL Zero-Leak Teardown Theorem**:
    After ANY trace from `bootedSupplyState`, once all user mappings and internal
    page tables are torn down, 100% of entrusted frames are back in `reserve + returned`. -/
@[retroos_headline]
theorem retroos_teardown_zero_leak_unconditional
    {st' : CoupledSystemState Bool Unit Unit Nat}
    (htrace : CoupledTrace bootedSupplyState st')
    (hemptyData : ∀ s a f, st'.metal.ledger f = .unallocated → ¬ pteUsesFrame f (st'.metal.pt s a))
    (hemptyPt : st'.ptFrames = 0) :
    st'.supply.reserve.count.val + st'.supply.returned_count.val = st'.entrusted.length ∧
    (∀ f, st'.metal.ledger f = .unallocated → st'.metal.refCount f = 0) :=
  supplyMetalTrace_teardown_returns_all_entrusted
    boot_establishes_supply_metal_coupling htrace hemptyData hemptyPt

/-- **x86-64 Long-Mode COW `#PF` → Split → Leaf PTE Write → Resume (From Boot State)**:
    For ANY active COW user page `va` and write value `val` in the booted x86-64
    long-mode state (`bootedCowCpu` / `bootedCowMetal`), a Ring-3 write traps with
    `#PF` (vector 14), splits the COW frame, writes the leaf PTE via `writeLeafPte4`,
    and resumes to refine `ArchAbi.Spec` without modifying any `callerOwned` RAM.

    *Scope*: covers x86-64 long mode from `bootedCowCpu`/`bootedCowMetal`; 386 legacy
    and 686 PAE paging modes, and COW faults after arbitrary reachable kernel states,
    are not yet proved. -/
@[retroos_headline]
theorem retroos_cow_pf_resume_long64_from_boot
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hcow : bootedCowMetal.pt bootedCowMetal.active (pageBase va) =
      .cowShared .writable nx oldFrame) :
    (∃ targetSel targetOff,
      IntelCpu.step bootedCowCpu (.memWrite va val) = .trapRing0 14 targetSel targetOff) ∧
    (∃ m_res nf cpu',
      metalTryCowSplit bootedCowMetal.active (pageBase va) bootedCowMetal = some m_res ∧
      MetalInv m_res ∧
      metalAlpha m_res = metalAlpha bootedCowMetal ∧
      m_res.pt m_res.active (pageBase va) = .ownedExclusive .writable nx nf ∧
      let phys_res := writeLeafPte4 bootedCowCpu.phys bootedCowCpu.cr3 va ((nf <<< 12) ||| 0x7#64)
      let cpu_res : IntelCpu.CpuState := { bootedCowCpu with phys := phys_res, ram := m_res.ram }
      let m' := metalApplyGuestOp m_res (.write (pageBase va) val)
      CpuMetalCowCoupling bootedVectorBase bootedKernelCs bootedUserIntSel cpu_res m_res ∧
      IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' ∧
      CpuMetalCowCoupling bootedVectorBase bootedKernelCs bootedUserIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha bootedCowMetal) (.write (pageBase va) val) ∧
      (∀ f, bootedCowMetal.ledger f = .callerOwned → cpu'.ram f = bootedCowCpu.ram f)) := by
  have ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩ := boot_establishes_cow_coupling
  exact intelCpu_cow_pf_resume_refines hc val hmode (hpath va nx oldFrame hcow) hcow havail hpool
    (hcow_pfn bootedCowMetal.active (pageBase va) .writable nx oldFrame hcow)

/-- **Unconditional** `ReserveZero` correctness on `MetalEditBackend`.
    `#print axioms` on this theorem explicitly reports `metal_edit_range_conforms`. -/
@[retroos_headline]
theorem metal_edit_range_reserve_zero
    (b : MetalEditBackend) (start : mapping_core.mapping.UserPage) (count : Aeneas.Std.Usize)
    (access : mapping_core.mapping.Protection) (executable : Bool) (only_if_vacant : Bool)
    (zero : mapping_core.page_entry.PhysicalFrame)
    (hstart : ArchAbi.Spec.validUserPage start.bv)
    (hcount : count.val > 0 → ArchAbi.MappingProofs.validUserOffset start (count.val - 1))
    (hvac : only_if_vacant = true →
      ∀ k, k < count.val →
        (MetalEditBackend.toModel b).entries (start.val + k * 4096) =
          mapping_core.page_entry.PageEntry.Absent) :
    mapping_core.mapping.edit_range MetalEditBackend.inst b start count
      (mapping_core.mapping.Edit.ReserveZero access executable only_if_vacant) zero ⦃ res =>
      res.1 = Aeneas.Std.core.result.Result.Ok () ∧
      (MetalEditBackend.toModel res.2).nextFrame = (MetalEditBackend.toModel b).nextFrame ∧
      (MetalEditBackend.toModel res.2).refBalance = (MetalEditBackend.toModel b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (MetalEditBackend.toModel res.2).entries va =
          ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        (MetalEditBackend.toModel res.2).entries va = (MetalEditBackend.toModel b).entries va) ⦄ :=
  metal_edit_range_conforms b start count
    (mapping_core.mapping.Edit.ReserveZero access executable only_if_vacant) zero
    (fun r m =>
      r = Aeneas.Std.core.result.Result.Ok () ∧
      m.nextFrame = (MetalEditBackend.toModel b).nextFrame ∧
      m.refBalance = (MetalEditBackend.toModel b).refBalance ∧
      (∀ va, ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = ArchAbi.MappingProofs.reserveZeroEntry access executable zero) ∧
      (∀ va, ¬ ArchAbi.MappingProofs.inPageRange start.val count.val va →
        m.entries va = (MetalEditBackend.toModel b).entries va))
    (ArchAbi.MappingProofs.edit_range_reserve_zero_spec MetalEditBackend.freshFrame
      (MetalEditBackend.toModel b) start count access executable only_if_vacant zero
      hstart hcount hvac)

/-- **Unconditional** `memmove`-safe aliasing on `MetalRearrangeBackend`
    (either `NeedPages` with zero mutations, or `Ok ()` with the exact
    overlapping-safe alias result).
    `#print axioms` on this theorem explicitly reports `metal_rearrange_conforms`. -/
@[retroos_headline]
theorem metal_rearrange_alias_memmove_safe
    (b : MetalRearrangeBackend) (src dst : mapping_core.mapping.UserPage) (count : Aeneas.Std.Usize)
    (hsrc : ArchAbi.Spec.validUserPage src.bv)
    (hdst : ArchAbi.Spec.validUserPage dst.bv)
    (hcsrc : count.val > 0 → ArchAbi.MappingProofs.validUserOffset src (count.val - 1))
    (hcdst : count.val > 0 → ArchAbi.MappingProofs.validUserOffset dst (count.val - 1)) :
    mapping_core.mapping.rearrange MetalRearrangeBackend.inst b src dst count false ⦃ res =>
      (res.1 = Aeneas.Std.core.result.Result.Err mapping_core.mapping.MappingError.NeedPages ∧
       MetalRearrangeBackend.toModel res.2 = MetalRearrangeBackend.toModel b) ∨
      (res.1 = Aeneas.Std.core.result.Result.Ok () ∧
       (MetalRearrangeBackend.toModel res.2).netRetain = (MetalRearrangeBackend.toModel b).netRetain ∧
       (∀ k, k < count.val →
         (MetalRearrangeBackend.toModel res.2).entries (dst.val + k * 4096) =
           (MetalRearrangeBackend.toModel b).entries (src.val + k * 4096)) ∧
       (∀ va, ¬ ArchAbi.MappingProofs.inPageRange dst.val count.val va →
         (MetalRearrangeBackend.toModel res.2).entries va =
           (MetalRearrangeBackend.toModel b).entries va)) ⦄ :=
  metal_rearrange_conforms b src dst count false
    (fun r m =>
      (r = Aeneas.Std.core.result.Result.Err mapping_core.mapping.MappingError.NeedPages ∧
       m = MetalRearrangeBackend.toModel b) ∨
      (r = Aeneas.Std.core.result.Result.Ok () ∧
       m.netRetain = (MetalRearrangeBackend.toModel b).netRetain ∧
       (∀ k, k < count.val →
         m.entries (dst.val + k * 4096) =
           (MetalRearrangeBackend.toModel b).entries (src.val + k * 4096)) ∧
       (∀ va, ¬ ArchAbi.MappingProofs.inPageRange dst.val count.val va →
         m.entries va = (MetalRearrangeBackend.toModel b).entries va)))
    (ArchAbi.MappingProofs.rearrange_alias_total_spec
      (MetalRearrangeBackend.toModel b) src dst count hsrc hdst hcsrc hcdst)

-- ============================================================================
-- 4. Axiom Satisfiability Proofs (Consistency Witnesses — Zero Custom Axioms)
-- ============================================================================

/-- **Joint Consistency Witness for ALL TrustBase axioms**:
    One assignment of every axiom-declared constant under which Axioms 1–5 hold
    SIMULTANEOUSLY. The shared constants (vector base `0x100000`, kernel CS
    `0x08`, user interrupt selector `0x1B`) take the same value in every body,
    so the axioms are jointly consistent, not merely group by group. Statements
    are the `AxNBody` definitions the axioms themselves use. Uses ZERO custom
    axioms (checked by `Audit.lean`). -/
theorem all_axioms_satisfiable :
    ∃ (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
      (dispatch : UnifiedCpuState → Nat → Ring0Outcome)
      (st : CoupledSystemState Bool Unit Unit Nat)
      (cowCpu : IntelCpu.CpuState) (cowM : MetalMachineState Bool Unit Unit Nat),
      Ax1Body cpu kf vb kcs uis ∧ Ax2Body cpu uis ∧ Ax3aBody kf vb kcs uis dispatch ∧
      Ax3bBody kf vb kcs uis dispatch ∧
      Ax4Body st ∧ Ax5Body vb kcs uis cowCpu cowM ∧
      (∃ (B : Type) (inst : mapping_core.mapping.EditMappings B)
         (toModel : B → ArchAbi.MappingProofs.EditModel)
         (freshFrame : Nat → mapping_core.page_entry.PhysicalFrame),
        ArchAbi.MappingProofs.EditConformsBody B inst toModel freshFrame) ∧
      (∃ (B : Type) (inst : mapping_core.mapping.Rearrange B)
         (toModel : B → ArchAbi.MappingProofs.RearrangeModel),
        ArchAbi.MappingProofs.RearrangeConformsBody B inst toModel) := by
  rcases unifiedRing3Inv_inhabited with ⟨cpu, _, hinv, hgp, hpf, _⟩
  rcases supplyMetalCoupling_inhabited with ⟨m, s, hw, managed, pt, ent, hsupply, _⟩
  rcases cpuMetalCowCoupling_cow_inhabited with
    ⟨cowCpu, cowM, hc, hmode, havail, hpool, hcow_pfn, hpath, _⟩
  have ⟨hedit, hrearrange⟩ := ArchAbi.MappingProofs.mapping_contracts_satisfiable
  exact ⟨cpu, (fun f => f = 0x3#64), 0x100000#32, 0x08#16, 0x1B#16, (fun c _ => .viaKernel c),
    ⟨m, s, hw, managed, pt, ent⟩, cowCpu, cowM,
    hinv, ⟨hgp, hpf⟩, ⟨(fun _ _ _ _ _ _ _ _ hd => nomatch hd), (fun _ _ _ _ _ _ _ _ hd => nomatch hd)⟩,
    (fun _ _ _ hs hd => by cases hd; exact hs), hsupply,
    ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩, hedit, hrearrange⟩

end RetroosPaging.TrustBase
