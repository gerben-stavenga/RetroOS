import RetroosPaging.UnifiedCpuIsolation
import RetroosPaging.SupplyRefinement
import RetroosPaging.HardwareBridge
import ArchAbi.Headline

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
         Ring-3 → trap → Ring-0 → resume cycles (explicitly exposing the
         unproved Ring-0 handler axiom `ring0_handler_preserves_ring3_inv`).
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

/-- Body of Axiom 3: `handler` preserves Axioms 1 and 2 across every trap. -/
abbrev Ax3Body (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (handler : UnifiedCpuState → Nat → UnifiedCpuState) : Prop :=
  ∀ (cpu : UnifiedCpuState) (vec : Nat),
    UnifiedRing3Inv cpu kf vb kcs uis →
    (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ uis) →
    (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ uis) →
    let cpu' := handler cpu vec
    UnifiedRing3Inv cpu' kf vb kcs uis ∧
    (∀ g, cpu'.idt[13]? = some g → gateSelector g ≠ uis) ∧
    (∀ g, cpu'.idt[14]? = some g → gateSelector g ≠ uis)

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

/-- Opaque Ring-0 trap handler + `iret` resume transition in `arch-metal`. -/
axiom ring0HandleAndResume : UnifiedCpuState → Nat → UnifiedCpuState

/-- **AXIOM 3 (Unproved Ring-0 Trap Handler & `iret` Soundness)**:
    When Ring 3 traps into Ring 0 at `bootedKernelCs` with vector `vec`, the real
    Rust Ring-0 trap dispatcher (`arch-metal`) preserves `UnifiedRing3Inv` and
    safe `#GP`/`#PF` IDT gates before resuming Ring 3 via `iret`.
    *What this assumes*: most of the kernel-side Ring-3 isolation claim (that
    Ring-0 handlers do not weaken page tables, GDT/LDT/IDT, or CPL/IOPL before
    returning to Ring 3).
    *To eliminate*: extract and verify `arch-metal`'s `traps.rs` and `paging2.rs`
    (trap dispatch, syscall/`#PF`/`#GP` handlers, and `iret` return path). -/
axiom ring0_handler_preserves_ring3_inv :
  Ax3Body bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel
    ring0HandleAndResume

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

-- ============================================================================
-- 2. Full-Run Ring-3 → Trap → Ring-0 → Resume Execution Model
-- ============================================================================

/-- Single step of the full Ring-3 + Ring-0 trap-resume loop:
    - `.ring3 cpu'` advances Ring-3 state to `cpu'`
    - `.trapRing0 vec _ _` invokes `ring0HandleAndResume cpu vec` and resumes Ring 3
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
      have ⟨hinv1, hgp1, hpf1⟩ := ring0_handler_preserves_ring3_inv cpu vec hinv hgp hpf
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
      (handler : UnifiedCpuState → Nat → UnifiedCpuState)
      (st : CoupledSystemState Bool Unit Unit Nat)
      (cowCpu : IntelCpu.CpuState) (cowM : MetalMachineState Bool Unit Unit Nat),
      Ax1Body cpu kf vb kcs uis ∧ Ax2Body cpu uis ∧ Ax3Body kf vb kcs uis handler ∧
      Ax4Body st ∧ Ax5Body vb kcs uis cowCpu cowM := by
  rcases unifiedRing3Inv_inhabited with ⟨cpu, _, hinv, hgp, hpf, _⟩
  rcases supplyMetalCoupling_inhabited with ⟨m, s, hw, managed, pt, ent, hsupply, _⟩
  rcases cpuMetalCowCoupling_cow_inhabited with
    ⟨cowCpu, cowM, hc, hmode, havail, hpool, hcow_pfn, hpath, _⟩
  exact ⟨cpu, (fun f => f = 0x3#64), 0x100000#32, 0x08#16, 0x1B#16, (fun c _ => c),
    ⟨m, s, hw, managed, pt, ent⟩, cowCpu, cowM,
    hinv, ⟨hgp, hpf⟩, (fun _ _ h1 h2 h3 => ⟨h1, h2, h3⟩), hsupply,
    ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩⟩

end RetroosPaging.TrustBase
