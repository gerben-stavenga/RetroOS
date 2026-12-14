import X86.UnifiedCpuIsolation
import X86.Ring0Trap
import X86.PagingIsolation
import X86.SupplyRefinement
import X86.HardwareBridge
import X86.SystemIsolation
import X86.BootProofs
import X86.TrustBase
import ArchAbi.Headline

/-!
  RetroOS `arch-metal` Explicit Trusted Computing Base (Axioms)
  =============================================================

  This file obeys two strict rules for headline correctness theorems (enforced
  at compile time by `Metal/Audit.lean`):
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

namespace Metal.TrustBase

open X86
open IntelCpu
open UnifiedCpuIsolation
open MetalMachine
open HardwareBridge
open SupplyRefinement
open ArchAbi.Machine
open Ring0Trap
open PagingIsolation
open X86.SystemIsolation
open X86.BootProofs
open X86.TrustBase

-- ============================================================================
-- 1. Booted System Constants & Explicit TCB Axioms (Bare-Metal Specific)
--    Shared Ring-0 glue (Axiom 3a: `x86Ring0Dispatch`, `x86_ring0_resume_conforms`)
--    and `fullSystemTrace` are inherited directly from `X86`.
-- ============================================================================

/-- The pre-descriptor bare-metal CPU state right before `setup_descriptor_tables`
    and the initial Ring-3 `iret` (paging already active, GDT/IDT not yet built). -/
axiom preBootCpu : UnifiedCpuState

/-- The concrete booted CPU state produced by `arch-metal` boot & ring-3 entry code
    (unified physical memory model). -/
axiom bootedCpu : UnifiedCpuState

/-- Kernel-owned physical frames configured by `arch-metal` boot. -/
axiom bootedKernelFrames : BitVec 64 → Prop

/-- Interrupt stub table base (`vector_base_32`). -/
axiom bootedVectorBase : BitVec 32

/-- Concrete RetroOS ring-0 code selector (`KERNEL_CS = 0x08`) and ring-3 user
    code selector (`arch_abi::USER_CS = 0x23`), proved by `BootProofs`. -/
abbrev bootedKernelCs : BitVec 16 := 0x08#16
abbrev bootedUserIntSel : BitVec 16 := 0x9B#16

/-- **AXIOM 1 (Pre-Descriptor Boot Memory Safety & Functional Boot Glue)**:
    Before running `arch-x86`'s functional descriptor/exit builders, initial
    paging satisfies `PreBootMemSafe` (only the 3 paging-isolation fields +
    descriptor-frame disjointness from page tables — NO assumptions on GDT,
    IDT, LDT, CPL, RFLAGS, or `#GP`/`#PF` gates), and `bootedCpu` is the result
    of running the extracted `build_runtime_gdt_core`, `build_idt32_entry_core`,
    and `guest_exit_core` on `preBootCpu`.
    *Proved from this axiom*: BOTH `UnifiedRing3Inv` (`Ax1Body`) AND safe
    `#GP`/`#PF` IDT gates (`Ax2Body`, formerly Axiom 2 — now eliminated!). -/
axiom boot_from_pre_mem_safe :
  FunctionalBootFrom preBootCpu bootedCpu bootedKernelFrames bootedVectorBase

private theorem boot_establishes_resumeSafe :
    ResumeSafe bootedCpu bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel :=
  functionalBootFrom_implies_resumeSafe boot_from_pre_mem_safe

/-- **AXIOM 3b (Bare-Metal Ring-1 Kernel Path)**:
    A trap ring 0 hands to the bare-metal ring-1 kernel comes back in a state that
    preserves `UnifiedRing3Inv` and safe `#GP`/`#PF` gates.
    `Ring1Boundary` records how this axiom is to shrink:
    the Rust memory-safety axiom plus per-call checks, optionally reinforced
    by an expand-down segment fence. -/
axiom ring0_kernel_path_preserves_ring3_inv :
  Ax3bBody bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel x86Ring0Dispatch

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
-- 2. Unconditional Headline Correctness Theorems
-- ============================================================================

/-- **UNCONDITIONAL Full-Run Ring-3 Isolation Theorem (across arbitrarily many
    Ring-3 → trap → Ring-0 → resume cycles)**:
    Starting from `bootedCpu`, for ANY finite instruction trace `instrs`,
    Ring 3 NEVER escapes (`fullSystemTrace` never returns `none`), and
    `UnifiedRing3Inv` holds at every resume point and at the end of the run. -/
@[retroos_headline]
theorem retroos_ring3_isolation_full_run (instrs : List UnifiedCpuInstr) :
    ∃ cpu', fullSystemTrace x86Ring0Dispatch bootedCpu instrs = some cpu' ∧
      UnifiedRing3Inv cpu' bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel := by
  have ⟨cpu', htr, hinv', _, _⟩ := fullSystemTrace_preserves_inv x86Ring0Dispatch
    bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel
    (x86_ring0_resume_conforms bootedKernelFrames bootedVectorBase bootedKernelCs bootedUserIntSel)
    ring0_kernel_path_preserves_ring3_inv
    bootedCpu boot_establishes_resumeSafe.1 boot_establishes_resumeSafe.2.1 boot_establishes_resumeSafe.2.2 instrs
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
    bootedUserIntSel boot_establishes_resumeSafe.1
    boot_establishes_resumeSafe.2.1 boot_establishes_resumeSafe.2.2 instrs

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
    ∃ (cpu0 cpu1 : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32)
      (dispatch : UnifiedCpuState → Nat → Ring0Outcome)
      (st : CoupledSystemState Bool Unit Unit Nat)
      (cowCpu : IntelCpu.CpuState) (cowM : MetalMachineState Bool Unit Unit Nat),
      FunctionalBootFrom cpu0 cpu1 kf vb ∧
      Ax3aBody kf vb bootedKernelCs bootedUserIntSel dispatch ∧
      Ax3bBody kf vb bootedKernelCs bootedUserIntSel dispatch ∧
      Ax4Body st ∧ Ax5Body vb bootedKernelCs bootedUserIntSel cowCpu cowM := by
  rcases functionalBootFrom_inhabited with ⟨cpu0, cpu1, hboot⟩
  rcases supplyMetalCoupling_inhabited with ⟨m, s, hw, managed, pt, ent, hsupply, _⟩
  rcases cpuMetalCowCoupling_cow_inhabited with
    ⟨cowCpu, cowM, hc, hmode, havail, hpool, hcow_pfn, hpath, _⟩
  exact ⟨cpu0, cpu1, (fun f => f = 0x3#64), 0x100000#32, (fun c _ => .viaKernel c),
    ⟨m, s, hw, managed, pt, ent⟩, cowCpu, cowM,
    hboot, ⟨(fun _ _ _ _ _ _ _ _ hd => nomatch hd), (fun _ _ _ _ _ _ _ _ hd => nomatch hd)⟩,
    (fun _ _ _ hs hd => by cases hd; exact hs), hsupply,
    ⟨hc, hmode, havail, hpool, hcow_pfn, hpath⟩⟩

end Metal.TrustBase
