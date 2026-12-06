import ArchAbi.Spec
import ArchAbi.Invariant
import ArchAbi.Theorems
import ArchAbi.Refinement
import RetroosPaging.IntelCpu
import RetroosPaging.Ring3Isolation
import RetroosPaging.TreeRefinement
import RetroosPaging.HighTreeRefinement
import RetroosPaging.PageFaultBound
import RetroosPaging.MetalMachine
import RetroosPaging.KvmRefinement

/-!
# End-to-End Hardware & Aeneas-Rust Bridge to `MetalMachine` and `ArchAbi`

Closes the seam between `arch-metal`'s low-level hardware + Aeneas-extracted Rust
proofs and the unified `MetalMachineState → ArchAbi.Machine` refinement:

  1. **Intel SDM CPU + `descriptors_core` → `MetalMachine.execute` → `ArchAbi.Machine`**:
     `intelCpu_step_refines_metal` & `intelCpu_run_refines_archAbi` prove that
     executing arbitrary x86-64 `CpuInstr` traces on `IntelCpu.step` under
     `CpuMetalCoupling` (shared physical `ram`, `RetroosRing3Inv`, and `hwWalk`
     coherence with `MetalMachineState.pt`) never escapes Ring 3, preserves
     `MetalInv` and `RetroosRing3Inv`, preserves every `kernelOwned` frame and
     every non-active space, and commutes with `ArchAbi.Machine.applyGuestOps`.

  2. **Aeneas `paging_core` 2/3/4-Level Trees → `MetalMachine.pt` → `ArchAbi.Machine`**:
     - `rust_tree_fork_refines_archAbi` (all 3 low modes: Legacy 2-level, PAE
       3-level, Compat 4-level): real Rust `share_and_copy` on root tables
       preserves `LowTreeCoupling` with `metalUserFork` → `ArchAbi.Machine.step (.userFork)`.
     - `rust_tree_cow_split_stutters_archAbi`: real Rust `share_and_copy` splitting
       a shared PDPT/PD/PT stutters with `metalAlpha` unchanged.
     - `rust_high_fork_refines_archAbi` & `rust_high_expand_reserved_stutters_archAbi`:
       real Rust `share_and_copy_e64` and sparse `RESERVED` subtree expansion over
       the 64-bit 256 TiB high space (`HighTreeRefinement`) refine `ArchAbi.Machine`.

  3. **Unified End-to-End Package (`hardware_end_to_end_summary`)**:
     Connects Intel SDM Ring-3 isolation, Aeneas `paging_core` multi-level trees,
     Aeneas `pf_core` (`≤ 4 ≤ 6` reserve bound), `metalMachineRefinement`,
     `kvmMachineRefinement`, and `metal_kvm_equivalence` in one module with 0 `sorry`.
-/

namespace RetroosPaging.HardwareBridge

open Aeneas Aeneas.Std
open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant ArchAbi.Refinement
open RetroosPaging.PageWalk RetroosPaging.IntelCpu RetroosPaging.Ring3Isolation
open RetroosPaging.TreeRefinement RetroosPaging.HighTreeRefinement
open RetroosPaging.PageFaultBound RetroosPaging.MetalMachine RetroosPaging.KvmRefinement

-- ============================================================================
-- 1. Intel SDM `IntelCpu` + `Ring3Isolation` → `MetalMachine` → `ArchAbi.Machine`
-- ============================================================================

/-- Canonical 48-bit page base of a byte virtual address (clears the 12-bit byte
    offset and upper non-canonical bits above bit 47, matching `walkLong4`). -/
def pageBase (va : BitVec 64) : BitVec 64 :=
  va &&& 0x0000_FFFF_FFFF_F000#64

/-- Map an x86-64 `CpuInstr` to its observable abstract `GuestOp Nat`
    (byte-addressed hardware writes map to their containing page `pageBase va`). -/
def cpuInstrToGuestOp : CpuInstr → GuestOp Nat
  | .memWrite va val => .write (pageBase va) val
  | _                => .nop

/-- Coupling between an Intel SDM `CpuState` and a `MetalMachineState`:
    1. Same flat physical RAM (`cpu.ram = m.ram`),
    2. `MetalInv m` holds,
    3. `RetroosRing3Inv` holds for `kernelOwned` frames, and `#GP`/`#PF` IDT
       gates never point to `userIntSel`,
    4. **Hardware page-table coherence**: a Ring-3 hardware write walk (`hwWalk`)
       succeeds at `(va, pframe)` iff `m.pt m.active va` is hardware-writable
       (`ownedExclusive .writable` or `borrowed .writable`) at `pframe`.
       (Non-present `absent`/`intercepted`/`reserved`, read-only, no-access, and
       hardware-RO `cowShared` PTEs all walk to `none` and trap `#PF` to Ring 0!) -/
structure CpuMetalCoupling {SpaceId Regs Fx : Type}
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (cpu : CpuState) (m : MetalMachineState SpaceId Regs Fx Nat) : Prop where
  ram_eq : cpu.ram = m.ram
  metal_inv : MetalInv m
  ring3_inv : RetroosRing3Inv cpu (fun f => m.ledger f = .kernelOwned)
                vectorBase kernelCs userIntSel
  idt_gp_safe : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel
  idt_pf_safe : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel
  hwWalk_coherent :
    ∀ va,
      match hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
              { user := true, write := true, exec := false, nx := cpu.nxe } with
      | some pframe =>
        (∃ nx, m.pt m.active (pageBase va) = .ownedExclusive .writable nx pframe) ∨
        (∃ nx, m.pt m.active (pageBase va) = .borrowed .writable nx pframe)
      | none =>
        (∀ nx f, m.pt m.active (pageBase va) ≠ .ownedExclusive .writable nx f) ∧
        (∀ nx f, m.pt m.active (pageBase va) ≠ .borrowed .writable nx f) ∧
        (∀ nx, m.pt m.active (pageBase va) ≠ .reserved .writable nx) ∧
        (∀ nx f, m.pt m.active (pageBase va) ≠ .cowShared .writable nx f)

/-- Helper: construct a present Ring-0 32-bit interrupt gate targeting `sel` at `off`. -/
private def mkKernelIdtGate (sel : BitVec 16) (off : BitVec 32) : BitVec 64 :=
  let lo16 : BitVec 64 := BitVec.zeroExtend 64 (off &&& 0xFFFF#32)
  let hi16 : BitVec 64 := BitVec.zeroExtend 64 ((off >>> 16) &&& 0xFFFF#32)
  let sel64 : BitVec 64 := BitVec.zeroExtend 64 sel
  -- P=1 (bit 47), DPL=0 (bits 46..45), Type=0xE (32-bit interrupt gate, bits 43..40)
  lo16 ||| (sel64 <<< 16) ||| (0x8E00#64 <<< 32) ||| (hi16 <<< 48)

private theorem mkKernelIdtGate_fields (sel : BitVec 16) (off : BitVec 32) :
    gatePresent (mkKernelIdtGate sel off) = true ∧
    gateSelector (mkKernelIdtGate sel off) = sel ∧
    gateOffset32 (mkKernelIdtGate sel off) = off := by
  refine ⟨?_, ?_, ?_⟩
  · unfold gatePresent mkKernelIdtGate; bv_decide
  · unfold gateSelector mkKernelIdtGate
    have hlt : sel.toNat < 2 ^ 64 := Nat.lt_trans sel.isLt (by decide)
    have h : ((mkKernelIdtGate sel off >>> 16) &&& 0xFFFF#64).toNat = sel.toNat := by
      have hbv : ((mkKernelIdtGate sel off >>> 16) &&& 0xFFFF#64) = BitVec.zeroExtend 64 sel := by
        unfold mkKernelIdtGate; bv_decide
      rw [hbv]; simp [BitVec.toNat_setWidth]; omega
    unfold mkKernelIdtGate at h
    rw [h]; simp
  · unfold gateOffset32 mkKernelIdtGate; bv_decide

private theorem walkLong4_idx_iff_pageBase (va : BitVec 64) :
    (((va >>> 39) &&& 0x1FF#64).toNat = 0 ∧
     ((va >>> 30) &&& 0x1FF#64).toNat = 0 ∧
     ((va >>> 21) &&& 0x1FF#64).toNat = 0 ∧
     ((va >>> 12) &&& 0x1FF#64).toNat = 1) ↔
    pageBase va = 0x1000#64 := by
  have h1 : ((va >>> 39) &&& 0x1FF#64).toNat = 0 ↔ ((va >>> 39) &&& 0x1FF#64) = 0#64 := by
    constructor
    · intro h; apply BitVec.eq_of_toNat_eq; simpa using h
    · intro h; simp [h]
  have h2 : ((va >>> 30) &&& 0x1FF#64).toNat = 0 ↔ ((va >>> 30) &&& 0x1FF#64) = 0#64 := by
    constructor
    · intro h; apply BitVec.eq_of_toNat_eq; simpa using h
    · intro h; simp [h]
  have h3 : ((va >>> 21) &&& 0x1FF#64).toNat = 0 ↔ ((va >>> 21) &&& 0x1FF#64) = 0#64 := by
    constructor
    · intro h; apply BitVec.eq_of_toNat_eq; simpa using h
    · intro h; simp [h]
  have h4 : ((va >>> 12) &&& 0x1FF#64).toNat = 1 ↔ ((va >>> 12) &&& 0x1FF#64) = 1#64 := by
    constructor
    · intro h; apply BitVec.eq_of_toNat_eq; simpa using h
    · intro h; simp [h]
  rw [h1, h2, h3, h4]
  unfold pageBase
  bv_decide

/-- **Unconditional Non-Vacuity Witness for `CpuMetalCoupling` with Real Mapped Memory**:
    Constructs a concrete Intel SDM `CpuState` (4-level x86-64 paging, real 19-entry GDT,
    real 256-entry IDT) coupled to a `MetalMachineState Bool Unit Unit Nat` with:
      1. A genuinely **mapped, writable Ring-3 user page** at `va = 0x1000#64` backed by
         physical frame `0x2000#64` (verified for both page-aligned `0x1000#64` and
         mid-page byte address `0x1234#64`!),
      2. A genuine **kernel-owned frame** `0x3000#64` (`m.ledger 0x3000#64 = .kernelOwned`)
         inaccessible from Ring 3,
      3. A non-empty private frame pool `[0x4000#64, 0x5000#64]`.
    Zero hypotheses, zero `sorry`. -/
theorem cpuMetalCoupling_inhabited :
    ∃ (cpu : CpuState) (m : MetalMachineState Bool Unit Unit Nat),
      CpuMetalCoupling 0x100000#32 0x08#16 0x1B#16 cpu m ∧
      IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt 0x1000#64
        { user := true, write := true, exec := false, nx := cpu.nxe } = some 0x2#64 ∧
      IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt 0x1234#64
        { user := true, write := true, exec := false, nx := cpu.nxe } = some 0x2#64 ∧
      m.pt m.active 0x1000#64 = .ownedExclusive .writable false 0x2#64 ∧
      m.ledger 0x3#64 = .kernelOwned ∧
      m.privPool.length = 2 := by
  let gdt0 : List (BitVec 64) :=
    [0#64, 0x00CF9A000000FFFF#64, 0x00AF9A000000FFFF#64] ++ List.replicate 16 0#64
  let idt0 : List (BitVec 64) :=
    List.ofFn (fun v : Fin 256 => mkKernelIdtGate 0x08#16 (0x100000#32 + BitVec.ofNat 32 (v.val * 8)))
  let phys0 : PhysMem := {
    read32 := fun _ _ => 0#32
    read64 := fun frame idx =>
      if frame = 0x10#64 ∧ idx = 0 then 0x11007#64
      else if frame = 0x11#64 ∧ idx = 0 then 0x12007#64
      else if frame = 0x12#64 ∧ idx = 0 then 0x13007#64
      else if frame = 0x13#64 ∧ idx = 1 then 0x02007#64
      else 0#64
  }
  let cpu0 : CpuState := {
    cpl        := 3
    rflags     := 0x202#64
    cs         := 0x1B#16
    ds         := 0x23#16
    gdt        := gdt0
    ldt        := []
    idt        := idt0
    iopb       := []
    pagingMode := .long64
    cr3        := 0x10#64
    paePdpt    := fun _ => 0#64
    nxe        := false
    phys       := phys0
    ram        := fun _ => 0
  }
  let m0 : MetalMachineState Bool Unit Unit Nat := {
    active    := true
    lifecycle := fun s => if s then .active else .uncreated
    pt        := fun s a => if s = true ∧ a = 0x1000#64 then .ownedExclusive .writable false 0x2#64 else .absent
    ram       := fun _ => 0
    refCount  := fun f => if f = 0x2#64 then 1 else 0
    ledger    := fun f => if f = 0x3#64 then .kernelOwned else .unallocated
    privPool  := [0x4#64, 0x5#64]
    zeroData  := 0
    regs      := ()
    fx        := ()
    mappedVas := fun _ => [0x1000#64]
  }
  have hwalk_char : ∀ va : BitVec 64,
      IntelCpu.hwWalk cpu0.pagingMode cpu0.phys cpu0.cr3 cpu0.paePdpt va
        { user := true, write := true, exec := false, nx := cpu0.nxe } =
      if pageBase va = 0x1000#64 then some 0x2#64 else none := by
    have hf1 : frame64 0x11007#64 = 0x11#64 := by decide
    have hf2 : frame64 0x12007#64 = 0x12#64 := by decide
    have hf3 : frame64 0x13007#64 = 0x13#64 := by decide
    have hf4 : frame64 0x02007#64 = 0x2#64 := by decide
    have hp0 : checkPerm64 0#64 { user := true, write := true, exec := false, nx := false } = false := by decide
    have hp1 : checkPerm64 0x11007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
    have hp2 : checkPerm64 0x12007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
    have hp3 : checkPerm64 0x13007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
    have hp4 : checkPerm64 0x02007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
    intro va
    simp only [IntelCpu.hwWalk, walkLong4, cpu0, phys0]
    by_cases hpb : pageBase va = 0x1000#64
    · have hidx := (walkLong4_idx_iff_pageBase va).mpr hpb
      rcases hidx with ⟨h0, h1, h2, h3⟩
      simp only [hpb, h0, h1, h2, h3, ↓reduceIte, and_self, hf1, hf2, hf3, hf4,
        hp1, hp2, hp3, hp4, Bool.not_true, Bool.false_eq_true, Option.map_some,
        (by decide : (0x11#64 : BitVec 64) ≠ 0x10#64),
        (by decide : (0x12#64 : BitVec 64) ≠ 0x10#64),
        (by decide : (0x12#64 : BitVec 64) ≠ 0x11#64),
        (by decide : (0x13#64 : BitVec 64) ≠ 0x10#64),
        (by decide : (0x13#64 : BitVec 64) ≠ 0x11#64),
        (by decide : (0x13#64 : BitVec 64) ≠ 0x12#64), false_and]
    · simp only [hpb, ↓reduceIte]
      have hnot : ¬ (((va >>> 39) &&& 0x1FF#64).toNat = 0 ∧
                     ((va >>> 30) &&& 0x1FF#64).toNat = 0 ∧
                     ((va >>> 21) &&& 0x1FF#64).toNat = 0 ∧
                     ((va >>> 12) &&& 0x1FF#64).toNat = 1) :=
        fun h => hpb ((walkLong4_idx_iff_pageBase va).mp h)
      have hne11_10 : (0x11#64 : BitVec 64) ≠ 0x10#64 := by decide
      have hne12_10 : (0x12#64 : BitVec 64) ≠ 0x10#64 := by decide
      have hne12_11 : (0x12#64 : BitVec 64) ≠ 0x11#64 := by decide
      have hne13_10 : (0x13#64 : BitVec 64) ≠ 0x10#64 := by decide
      have hne13_11 : (0x13#64 : BitVec 64) ≠ 0x11#64 := by decide
      have hne13_12 : (0x13#64 : BitVec 64) ≠ 0x12#64 := by decide
      have hne10_11 : (0x10#64 : BitVec 64) ≠ 0x11#64 := by decide
      have hne10_12 : (0x10#64 : BitVec 64) ≠ 0x12#64 := by decide
      have hne10_13 : (0x10#64 : BitVec 64) ≠ 0x13#64 := by decide
      have hne11_12 : (0x11#64 : BitVec 64) ≠ 0x12#64 := by decide
      have hne11_13 : (0x11#64 : BitVec 64) ≠ 0x13#64 := by decide
      have hne12_13 : (0x12#64 : BitVec 64) ≠ 0x13#64 := by decide
      by_cases h0 : ((va >>> 39) &&& 0x1FF#64).toNat = 0
      · by_cases h1 : ((va >>> 30) &&& 0x1FF#64).toNat = 0
        · by_cases h2 : ((va >>> 21) &&& 0x1FF#64).toNat = 0
          · have h3 : ((va >>> 12) &&& 0x1FF#64).toNat ≠ 1 := fun h => hnot ⟨h0, h1, h2, h⟩
            simp only [h0, h1, h2, h3, and_self, and_false, false_and, ↓reduceIte,
              hf1, hf2, hf3, hp0, hp1, hp2, hp3, Bool.not_true, Bool.not_false,
              Bool.false_eq_true, Option.map_none,
              hne11_10, hne12_10, hne12_11, hne13_10, hne13_11, hne13_12]
          · simp only [h0, h1, h2, and_self, and_false, false_and, ↓reduceIte,
              hf1, hf2, hp0, hp1, hp2, Bool.not_true, Bool.not_false,
              Bool.false_eq_true, Option.map_none,
              hne11_10, hne12_10, hne12_11, hne12_13]
        · simp only [h0, h1, and_self, and_false, false_and, ↓reduceIte,
            hf1, hp0, hp1, Bool.not_true, Bool.not_false,
            Bool.false_eq_true, Option.map_none,
            hne11_10, hne11_12, hne11_13]
      · simp only [h0, and_false, false_and, ↓reduceIte, hp0, Bool.not_false,
          Option.map_none, hne10_11, hne10_12, hne10_13]
  have hm0 : MetalInv m0 := {
    active_live := rfl
    active_unique := by intro s hs; cases s <;> simp [m0] at hs ⊢
    dead_spaces_empty := by
      intro s a hd; cases s
      · simp [m0]
      · simp [m0] at hd
    mapped_addrs_valid := by
      intro s a hne
      simp only [m0] at hne
      by_cases h : s = true ∧ a = 0x1000#64
      · rcases h with ⟨_, rfl⟩; simp [validUserPage]
      · simp [h] at hne
    exclusive_unique := by
      intro s a acc nx f hm
      simp only [m0] at hm
      by_cases h : s = true ∧ a = 0x1000#64
      · rcases h with ⟨rfl, rfl⟩
        simp only [and_self, ↓reduceIte] at hm
        injection hm with _ _ hf; subst hf
        refine ⟨by decide, by simp [m0], ?_⟩
        intro s' a' hu
        simp only [m0] at hu
        by_cases h' : s' = true ∧ a' = 0x1000#64
        · exact h'
        · simp [h', pteUsesFrame] at hu
      · simp [h] at hm
    cow_valid := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h] at hm
    borrowed_valid := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h] at hm
    pool_nodup := by decide
    pool_fresh := by
      intro f hf
      simp only [m0, List.mem_cons, List.not_mem_nil, or_false] at hf
      rcases hf with rfl | rfl
      · refine ⟨by decide, ?_⟩
        intro s a hu; simp only [m0] at hu
        by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h, pteUsesFrame] at hu
      · refine ⟨by decide, ?_⟩
        intro s a hu; simp only [m0] at hu
        by_cases h : s = true ∧ a = 0x1000#64 <;> simp [h, pteUsesFrame] at hu
    mappedVas_complete := by
      intro s a hne; simp only [m0] at hne ⊢
      by_cases h : s = true ∧ a = 0x1000#64
      · rcases h with ⟨_, rfl⟩; simp
      · simp [h] at hne
    refCount_exact := by
      intro f _
      by_cases hf : f = 0x2#64
      · subst hf
        refine ⟨[(true, 0x1000#64)], by decide, by simp [m0], ?_⟩
        intro s a
        simp only [List.mem_singleton, Prod.mk.injEq, m0]
        by_cases h : s = true ∧ a = 0x1000#64
        · simp [h, pteUsesFrame]
        · simp [h, pteUsesFrame]
      · refine ⟨[], List.nodup_nil, by simp [m0, hf], ?_⟩
        intro s a
        simp only [List.not_mem_nil, false_iff, m0]
        by_cases h : s = true ∧ a = 0x1000#64
        · simp [h, pteUsesFrame, Ne.symm hf]
        · simp [h, pteUsesFrame]
    space_frame_unique := by
      intro s a₁ a₂ f _ hu₁ hu₂
      simp only [m0] at hu₁ hu₂
      by_cases h1 : s = true ∧ a₁ = 0x1000#64
      · by_cases h2 : s = true ∧ a₂ = 0x1000#64
        · exact h1.2.trans h2.2.symm
        · simp [h2, pteUsesFrame] at hu₂
      · simp [h1, pteUsesFrame] at hu₁
  }
  have hr3 : RetroosRing3Inv cpu0 (fun f => m0.ledger f = .kernelOwned)
      0x100000#32 0x08#16 0x1B#16 := {
    cpl_eq_3 := rfl
    iopl_lt_3 := by decide
    if_enabled := by decide
    gdt_safe := {
      len_eq := by decide
      no_call_gate := by
        intro d hd
        simp only [cpu0, gdt0, List.mem_append, List.mem_cons, List.not_mem_nil, or_false,
          List.mem_replicate] at hd
        rcases hd with (rfl | rfl | rfl) | ⟨_, rfl⟩ <;> (unfold NoRing3CallGate; decide)
      kernel_cs_code := by
        intro d hd; simp only [cpu0, gdt0] at hd
        injection hd with h; subst h; decide
      kernel_cs64_code := by
        intro d hd; simp only [cpu0, gdt0] at hd
        injection hd with h; subst h; decide
    }
    ldt_safe := by intro d hd; simp [cpu0] at hd
    kernel_cs_sel := Or.inl rfl
    user_int_sel_ring3 := by
      intro d hd hp
      have : lookupDesc cpu0.gdt cpu0.ldt 0x1B#16 = some 0#64 := by decide
      rw [this] at hd; injection hd with h; subst h; simp [descPresent] at hp
    idt_len := by dsimp only [cpu0, idt0]; exact List.length_ofFn
    idt_safe := by
      intro v hv g hg
      simp only [cpu0, idt0, List.getElem?_ofFn, hv, ↓reduceDIte] at hg
      injection hg with h; subst h
      have hf := mkKernelIdtGate_fields 0x08#16 (0x100000#32 + BitVec.ofNat 32 (v * 8))
      refine ⟨hf.1, Or.inr ⟨hf.2.1, ?_⟩⟩
      rw [hf.2.2, Nat.mod_eq_of_lt hv]
    kernel_mem_protected := by
      intro va pframe hw
      rw [hwalk_char va] at hw
      by_cases hpb : pageBase va = 0x1000#64
      · simp only [hpb, ↓reduceIte] at hw
        injection hw with hf; subst hf; decide
      · simp [hpb] at hw
  }
  refine ⟨cpu0, m0, {
    ram_eq := rfl
    metal_inv := hm0
    ring3_inv := hr3
    idt_gp_safe := by
      intro g hg
      simp only [cpu0, idt0, List.getElem?_ofFn, show 13 < 256 by omega, ↓reduceDIte] at hg
      injection hg with h; subst h
      rw [(mkKernelIdtGate_fields _ _).2.1]; decide
    idt_pf_safe := by
      intro g hg
      simp only [cpu0, idt0, List.getElem?_ofFn, show 14 < 256 by omega, ↓reduceDIte] at hg
      injection hg with h; subst h
      rw [(mkKernelIdtGate_fields _ _).2.1]; decide
    hwWalk_coherent := by
      intro va
      rw [hwalk_char va]
      by_cases hpb : pageBase va = 0x1000#64
      · simp only [hpb, ↓reduceIte, m0]
        exact Or.inl ⟨false, rfl⟩
      · simp only [hpb, ↓reduceIte]
        have hpt_abs : m0.pt m0.active (pageBase va) = .absent := by
          simp [m0, hpb]
        refine ⟨fun _ _ h => ?_, fun _ _ h => ?_, fun _ h => ?_, fun _ _ h => ?_⟩ <;>
          (rw [hpt_abs] at h; cases h)
  }, ?_, ?_, rfl, rfl, rfl⟩
  · rw [hwalk_char 0x1000#64]; decide
  · rw [hwalk_char 0x1234#64]; decide

/-- Helper: any `.ring3` step on a non-`memWrite` instruction leaves `cpu.ram`,
    `cpu.pagingMode`, `cpu.phys`, `cpu.cr3`, `cpu.paePdpt`, and `cpu.nxe` unchanged. -/
private theorem step_non_memWrite_preserves_mmu
    (cpu cpu1 : CpuState) (i : CpuInstr)
    (hnon : ∀ va val, i ≠ .memWrite va val)
    (hs : IntelCpu.step cpu i = .ring3 cpu1) :
    cpu1.ram = cpu.ram ∧
    cpu1.pagingMode = cpu.pagingMode ∧
    cpu1.phys = cpu.phys ∧
    cpu1.cr3 = cpu.cr3 ∧
    cpu1.paePdpt = cpu.paePdpt ∧
    cpu1.nxe = cpu.nxe := by
  cases i with
  | memWrite va val => exact absurd rfl (hnon va val)
  | aluOp _ =>
    simp only [IntelCpu.step] at hs
    injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
  | loadDataSeg sel =>
    simp only [IntelCpu.step] at hs
    split at hs
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | farTransfer sel off =>
    simp only [IntelCpu.step] at hs
    split at hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · cases hs
      · split at hs
        · split at hs
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
            · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
            · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
        · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | softInt vec =>
    simp only [IntelCpu.step] at hs
    split at hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
    · split at hs
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
      · split at hs
        · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
        · split at hs
          · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
            · split at hs <;> cases hs
  | ioPortOp port =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
      · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | cliStiOp =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all
  | cpl0Op =>
    simp only [IntelCpu.step] at hs
    split at hs
    · cases hs
    · simp only [deliverException] at hs; split at hs <;> simp_all; split at hs <;> simp_all

/-- **Single-Step Intel SDM CPU → `MetalMachine` → `ArchAbi.Machine` Refinement**:
    Every x86-64 instruction `i` executed by `IntelCpu.step`:
      1. Never returns `.escaped _` (via `ring3_cannot_escalate`),
      2. Preserves `CpuMetalCoupling` against `m' := metalApplyGuestOp m (cpuInstrToGuestOp i)`,
      3. Commutes with `ArchAbi.Machine.applyGuestOp` under `metalAlpha`. -/
theorem intelCpu_step_refines_metal {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    {cpu : CpuState} {m : MetalMachineState SpaceId Regs Fx Nat}
    (hc : CpuMetalCoupling vectorBase kernelCs userIntSel cpu m)
    (i : CpuInstr) :
    let m' := metalApplyGuestOp m (cpuInstrToGuestOp i)
    match IntelCpu.step cpu i with
    | .escaped _       => False
    | .trapRing0 _ _ _ =>
      CpuMetalCoupling vectorBase kernelCs userIntSel cpu m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (cpuInstrToGuestOp i)
    | .ring3 cpu'      =>
      CpuMetalCoupling vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (cpuInstrToGuestOp i) := by
  have hstep := ring3_cannot_escalate cpu (fun f => m.ledger f = .kernelOwned)
    vectorBase kernelCs userIntSel hc.ring3_inv hc.idt_gp_safe hc.idt_pf_safe i
  have hmref := metalApplyGuestOp_refines hc.metal_inv (cpuInstrToGuestOp i) (by
    intro va val heq hrc
    cases i with
    | memWrite rva rval =>
      simp only [cpuInstrToGuestOp] at heq
      injection heq with hva _
      subst hva
      have hcoh := hc.hwWalk_coherent rva
      cases hw : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt rva
          { user := true, write := true, exec := false, nx := cpu.nxe } with
      | none =>
        rw [hw] at hcoh
        rcases hrc with ⟨nx, hp⟩ | ⟨nx, f, hp⟩
        · exact absurd hp (hcoh.2.2.1 nx)
        · exact absurd hp (hcoh.2.2.2 nx f)
      | some pframe =>
        rw [hw] at hcoh
        rcases hcoh with ⟨nx', hp'⟩ | ⟨nx', hp'⟩ <;>
        · rcases hrc with ⟨nx, hp⟩ | ⟨nx, f, hp⟩ <;> (rw [hp] at hp'; cases hp')
    | _ => simp [cpuInstrToGuestOp] at heq)
  cases i with
  | memWrite va val =>
    have hcpl : (cpu.cpl == 3) = true := by simp [hc.ring3_inv.cpl_eq_3]
    have hcoh := hc.hwWalk_coherent va
    simp only [IntelCpu.step, hcpl] at hstep ⊢
    cases hwalk : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } with
    | none =>
      rw [hwalk] at hstep hcoh
      have hm_eq : metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val)) = m := by
        simp only [metalApplyGuestOp, cpuInstrToGuestOp]
        cases hp : m.pt m.active (pageBase va) with
        | absent | intercepted => rfl
        | reserved acc nx =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.2.2.1 nx)
        | ownedExclusive acc nx f =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.1 nx f)
        | cowShared acc nx f =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.2.2.2 nx f)
        | borrowed acc nx f =>
          cases acc with
          | noAccess | readOnly => rfl
          | writable => exact absurd hp (hcoh.2.1 nx f)
      cases hd : deliverException cpu 14 with
      | escaped _ => rw [hd] at hstep; exact False.elim hstep
      | trapRing0 _ _ _ =>
        exact ⟨hm_eq.symm ▸ hc, hmref.2⟩
      | ring3 _ =>
        simp only [deliverException] at hd
        split at hd
        · cases hd
        · split at hd <;> cases hd
    | some pframe =>
      rw [hwalk] at hstep hcoh
      rcases hstep with ⟨hring1, _⟩
      have hram_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).ram =
          fun f => if f == pframe then val else cpu.ram f := by
        funext f
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;>
        · simp only [metalApplyGuestOp, cpuInstrToGuestOp, hp, hc.ram_eq]
          by_cases hfeq : f = pframe <;> simp [hfeq]
      have hpt_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).pt = m.pt := by
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;> simp [metalApplyGuestOp, cpuInstrToGuestOp, hp]
      have hact_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).active = m.active := by
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;> simp [metalApplyGuestOp, cpuInstrToGuestOp, hp]
      have hled_m : (metalApplyGuestOp m (cpuInstrToGuestOp (.memWrite va val))).ledger = m.ledger := by
        rcases hcoh with ⟨nx, hp⟩ | ⟨nx, hp⟩ <;> simp [metalApplyGuestOp, cpuInstrToGuestOp, hp]
      refine ⟨{
        ram_eq := hram_m.symm
        metal_inv := hmref.1
        ring3_inv := by rw [hled_m]; exact hring1
        idt_gp_safe := hc.idt_gp_safe
        idt_pf_safe := hc.idt_pf_safe
        hwWalk_coherent := by
          intro va'
          simp only [hpt_m, hact_m]
          exact hc.hwWalk_coherent va'
      }, hmref.2⟩
  | aluOp _ | loadDataSeg _ | farTransfer _ _ | softInt _ | ioPortOp _ | cliStiOp | cpl0Op =>
    cases hs : IntelCpu.step cpu _ with
    | escaped _ => rw [hs] at hstep; exact False.elim hstep
    | trapRing0 _ _ _ => exact ⟨hc, rfl⟩
    | ring3 cpu1 =>
      rw [hs] at hstep
      rcases hstep with ⟨hring1, _⟩
      have hidt1 := step_ring3_preserves_idt cpu cpu1 _ hs
      have hmmu := step_non_memWrite_preserves_mmu cpu cpu1 _ (fun _ _ h => by cases h) hs
      refine ⟨{
        ram_eq := hmmu.1.trans hc.ram_eq
        metal_inv := hc.metal_inv
        ring3_inv := hring1
        idt_gp_safe := hidt1 ▸ hc.idt_gp_safe
        idt_pf_safe := hidt1 ▸ hc.idt_pf_safe
        hwWalk_coherent := by
          intro va'
          rw [hmmu.2.1, hmmu.2.2.1, hmmu.2.2.2.1, hmmu.2.2.2.2.1, hmmu.2.2.2.2.2]
          exact hc.hwWalk_coherent va'
      }, rfl⟩

/-- Run a finite sequence of x86-64 instructions on `IntelCpu`, stopping on the
    first trap to Ring 0 (returning `some (cpu', executedOps)`) and returning
    `none` on isolation breach. -/
def runCpuTrace : CpuState → List CpuInstr → Option (CpuState × List (GuestOp Nat))
  | cpu, [] => some (cpu, [])
  | cpu, i :: rest =>
    match IntelCpu.step cpu i with
    | .escaped _       => none
    | .trapRing0 _ _ _ => some (cpu, [cpuInstrToGuestOp i])
    | .ring3 cpu1      =>
      match runCpuTrace cpu1 rest with
      | none => none
      | some (cpu', ops) => some (cpu', cpuInstrToGuestOp i :: ops)

/-- **Multi-Step Hardware CPU Trace → `ArchAbi.Machine` Refinement**:
    Any finite sequence of x86-64 instructions executed on `IntelCpu` starting
    from `CpuMetalCoupling cpu m`:
      1. Never escapes Ring 3 (`runCpuTrace = some (cpu', guestOps)`),
      2. Preserves `CpuMetalCoupling` and `MetalInv`,
      3. Commutes with `ArchAbi.Machine.applyGuestOps` under `metalAlpha`,
      4. Preserves every `kernelOwned` frame in `cpu.ram` and every non-active
         address space's mappings and private data! -/
theorem intelCpu_run_refines_archAbi {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    (cpu : CpuState) (m : MetalMachineState SpaceId Regs Fx Nat)
    (hc : CpuMetalCoupling vectorBase kernelCs userIntSel cpu m)
    (instrs : List CpuInstr) :
    ∃ cpu' guestOps,
      runCpuTrace cpu instrs = some (cpu', guestOps) ∧
      let m' := metalApplyGuestOps m guestOps
      CpuMetalCoupling vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOps (metalAlpha m) guestOps ∧
      (∀ f, m.ledger f = .kernelOwned → cpu'.ram f = cpu.ram f) ∧
      (∀ sid va, sid ≠ m.active → (metalAlpha m').spaces sid va = (metalAlpha m).spaces sid va) := by
  induction instrs generalizing cpu m with
  | nil =>
    exact ⟨cpu, [], rfl, hc, rfl, fun _ _ => rfl, fun _ _ _ => rfl⟩
  | cons i rest ih =>
    have h1 := intelCpu_step_refines_metal hc i
    simp only [runCpuTrace]
    cases hs : IntelCpu.step cpu i with
    | escaped _ =>
      rw [hs] at h1; exact False.elim h1
    | trapRing0 _ _ _ =>
      rw [hs] at h1
      rcases h1 with ⟨hc1, hα1⟩
      refine ⟨cpu, [cpuInstrToGuestOp i], rfl, hc1, ?_, fun _ _ => rfl, ?_⟩
      · simpa [metalApplyGuestOps, applyGuestOps] using hα1
      · intro sid va hne
        have hother := ArchAbi.Theorems.applyGuestOp_preserves_other_space
          (metalAlpha m) (cpuInstrToGuestOp i) sid hne va
        simpa [metalApplyGuestOps, hα1] using hother.1
    | ring3 cpu1 =>
      rw [hs] at h1
      rcases h1 with ⟨hc1, hα1⟩
      set m1 := metalApplyGuestOp m (cpuInstrToGuestOp i)
      rcases ih cpu1 m1 hc1 with ⟨cpu', ops', hrun, hc', hα', hkern', hother'⟩
      have hact1 : m1.active = m.active := by
        have := (ArchAbi.Theorems.applyGuestOp_preserves_other_space (metalAlpha m) (cpuInstrToGuestOp i))
        have hact := congrArg (fun s => s.active) hα1
        cases hp : cpuInstrToGuestOp i with
        | nop => simp [m1, metalApplyGuestOp, hp]
        | trap => simp [m1, metalApplyGuestOp, hp]
        | write va val =>
          simp only [m1, metalApplyGuestOp, hp]
          cases m.pt m.active va with
          | absent | intercepted => rfl
          | reserved acc _ => cases acc with | writable => exact allocPrivateAt_active m m.active va .writable _ val | _ => rfl
          | ownedExclusive acc _ _ => cases acc <;> rfl
          | cowShared acc _ _ => cases acc with | writable => exact allocPrivateAt_active m m.active va .writable _ val | _ => rfl
          | borrowed acc _ _ => cases acc <;> rfl
      have hled1 : m1.ledger = m.ledger := by
        cases hp : cpuInstrToGuestOp i with
        | nop => simp [m1, metalApplyGuestOp, hp]
        | trap => simp [m1, metalApplyGuestOp, hp]
        | write va val =>
          simp only [m1, metalApplyGuestOp, hp]
          cases m.pt m.active va with
          | absent | intercepted => rfl
          | reserved acc _ => cases acc with | writable => exact allocPrivateAt_ledger m m.active va .writable _ val | _ => rfl
          | ownedExclusive acc _ _ => cases acc <;> rfl
          | cowShared acc _ _ => cases acc with | writable => exact allocPrivateAt_ledger m m.active va .writable _ val | _ => rfl
          | borrowed acc _ _ => cases acc <;> rfl
      refine ⟨cpu', cpuInstrToGuestOp i :: ops', by simp [hrun], hc', ?_, ?_, ?_⟩
      · simp only [metalApplyGuestOps, applyGuestOps]
        rw [← hα1]; exact hα'
      · intro f hf
        have hf1 : m1.ledger f = .kernelOwned := hled1.symm ▸ hf
        have hk1 : cpu1.ram f = cpu.ram f := by
          have hk_abs := (ArchAbi.Theorems.applyGuestOp_preserves_kernel_ram
            (metalInv_implies_valid hc.metal_inv) (cpuInstrToGuestOp i) f hf).1
          have hram1 := congrFun (congrArg (fun s => s.sharedRam) hα1) f
          have hnotun : m.ledger f ≠ .unallocated := by rw [hf]; intro h; cases h
          have hnotun1 : m1.ledger f ≠ .unallocated := by rw [hf1]; intro h; cases h
          simp only [metalAlpha, hnotun, hnotun1, ↓reduceIte] at hram1 hk_abs
          rw [hc1.ram_eq, hc.ram_eq]
          exact hram1.trans hk_abs
        exact (hkern' f hf1).trans hk1
      · intro sid va hne
        have hne1 : sid ≠ m1.active := hact1.symm ▸ hne
        have ho1 : (metalAlpha m1).spaces sid va = (metalAlpha m).spaces sid va := by
          rw [hα1]
          exact (ArchAbi.Theorems.applyGuestOp_preserves_other_space
            (metalAlpha m) (cpuInstrToGuestOp i) sid hne va).1
        exact (hother' sid va hne1).trans ho1

-- ============================================================================
-- 2. Aeneas `paging_core` 2/3/4-Level Trees → `MetalMachine` → `ArchAbi.Machine`
-- ============================================================================

/-- Coupling between a multi-level x86 paging tree (`TreeRefinement.MachineState fmt Data`,
    covering Legacy 2-level, PAE 3-level, and Compat 4-level) and `MetalMachineState`
    over the entire 3 GiB low user address space (`va < 0xC000_0000`). -/
def LowTreeCoupling {fmt : PagingFormat} {Regs Fx Data : Type} [DecidableEq Nat]
    (st : TreeRefinement.MachineState fmt Data)
    (m : MetalMachineState Nat Regs Fx Data) : Prop :=
  ∀ sid (va : BitVec 32),
    va < 0xC000_0000#32 →
    va &&& 0xFFF#32 = 0#32 →
    TreeRefinement.interp st sid va =
      ArchAbi.Machine.readPage (metalAlpha m) sid (BitVec.zeroExtend 64 va)

/-- **Real Rust `paging_core::share_and_copy` Fork Refines `ArchAbi.Machine.step (.userFork)`**:
    For ALL three x86 low paging formats (Legacy 2-level, PAE 3-level, Compat 4-level),
    running the real Aeneas-extracted Rust root-table `shareAndCopy` preserves
    `LowTreeCoupling` with `metalUserFork` — which itself commutes with
    `ArchAbi.Machine.step (.userFork child)`! -/
theorem rust_tree_fork_refines_archAbi {fmt : PagingFormat} {Regs Fx Data : Type}
    (st : TreeRefinement.MachineState fmt Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (child : Nat)
    (hWf : TreeWF st) (hNe : m.active ≠ child)
    (hparked : m.lifecycle child = .parked)
    (hcoup : LowTreeCoupling st m) :
    fmt.shareAndCopy refShareOps (st.roots m.active) (st.roots child) st.refCount
      ⦃ (parentRoot', childRoot', rc') =>
        let st' : TreeRefinement.MachineState fmt Data := {
          st with
          roots := fun q =>
            if q = m.active then parentRoot'
            else if q = child then childRoot'
            else st.roots q
          refCount := rc'
        }
        let m' := metalUserFork m child
        LowTreeCoupling st' m' ∧
        metalAlpha m' = (ArchAbi.Machine.step (metalAlpha m) (.userFork child)).1 ⦄ := by
  have hfork := tree_fork_refines st m.active child hWf hNe
  step as ⟨parentRoot', childRoot', rc', hinterp⟩
  refine ⟨?_, metalUserFork_refines m child hparked hNe⟩
  intro sid va hlt halign
  have hi := congrFun (congrFun hinterp sid) va
  rw [hi]
  rw [metalUserFork_refines m child hparked hNe]
  simp only [absFork32, ArchAbi.Machine.readPage, ArchAbi.Machine.step, metalAlpha, hparked]
  by_cases hsc : sid = child
  · subst hsc
    simp only [↓reduceIte]
    exact hcoup m.active va hlt halign
  · simp only [hsc, ↓reduceIte]
    exact hcoup sid va hlt halign

/-- **Real Rust `paging_core` COW Table Split Stutters Under `metalAlpha`**:
    Splitting a shared non-leaf table (PDPT, PD, or PT) via the real Aeneas-extracted
    Rust `shareAndCopy` preserves `LowTreeCoupling st' m` with `metalAlpha m`
    completely unchanged! -/
theorem rust_tree_cow_split_stutters_archAbi {fmt : PagingFormat} {Regs Fx Data : Type}
    (st : TreeRefinement.MachineState fmt Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (p i0 : Nat) (newSlot : fmt.Entry)
    (hWf : TreeWF st) (hdepth : 0 < fmt.depth)
    (hi0 : i0 < fmt.userLimit ⟨0, Nat.zero_lt_succ _⟩)
    (hOwned : fmt.owns (st.roots p).val[i0]! = true)
    (hNewOwns : fmt.owns newSlot = true)
    (hNewFrame : fmt.frame newSlot = st.nextFree)
    (hcoup : LowTreeCoupling st m) :
    let oldTbl := fmt.frame (st.roots p).val[i0]!
    let newTbl := st.nextFree
    fmt.shareAndCopy refShareOps (st.tables oldTbl) (st.tables newTbl) st.refCount
      ⦃ (oldTbl', newTbl', rc') =>
        let st' : TreeRefinement.MachineState fmt Data := {
          st with
          roots := fun q => if q = p then (st.roots p).setAtNat i0 newSlot else st.roots q
          tables := fun f => if f = oldTbl then oldTbl' else if f = newTbl then newTbl' else st.tables f
          refCount := rc'
          nextFree := st.nextFree + 1#64
        }
        LowTreeCoupling st' m ⦄ := by
  have hsplit := tree_split_root_child_preserves_interp st p i0 newSlot hWf hdepth hi0 hOwned hNewOwns hNewFrame
  step as ⟨oldTbl', newTbl', rc', hinterp⟩
  intro sid va hlt halign
  rw [congrFun (congrFun hinterp sid) va]
  exact hcoup sid va hlt halign

-- ============================================================================
-- 3. Aeneas 64-Bit Sparse `high_paging` Trees → `MetalMachine` → `ArchAbi.Machine`
-- ============================================================================

/-- Coupling between the 64-bit 4-level sparse `RESERVED` paging tree (`HighState Data`)
    and `MetalMachineState` over the 256 TiB high user space (`512 GiB .. 128 TiB`). -/
def HighTreeCoupling {Regs Fx Data : Type}
    (st : HighState Data)
    (m : MetalMachineState Nat Regs Fx Data) : Prop :=
  ∀ sid (va : BitVec 48),
    HIGH_START ≤ va → va < HIGH_END →
    va &&& 0xFFF#48 = 0#48 →
    interpHigh st sid va =
      ArchAbi.Machine.readPage (metalAlpha m) sid (BitVec.zeroExtend 64 va)

/-- **Real Rust `share_and_copy_e64` 64-Bit Fork Refines `ArchAbi.Machine.step (.userFork)`**:
    Sharing `PML4[1..255]` via real Aeneas-extracted Rust `share_and_copy_e64`
    preserves `HighTreeCoupling` with `metalUserFork` → `ArchAbi.Machine.step (.userFork)`! -/
theorem rust_high_fork_refines_archAbi {Regs Fx Data : Type}
    (st : HighState Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (child : Nat)
    (hWf : HighWF st) (hNe : m.active ≠ child)
    (hparked : m.lifecycle child = .parked)
    (hcoup : HighTreeCoupling st m) :
    paging_core.share_and_copy_e64 refShareOps (st.roots m.active) (st.roots child) st.refCount
      ⦃ (parentRoot', childRoot', rc') =>
        let st' : HighState Data := {
          st with
          roots := fun q =>
            if q = m.active then parentRoot'.setAtNat 0 (st.roots m.active).val[0]!
            else if q = child then childRoot'.setAtNat 0 (st.roots child).val[0]!
            else st.roots q
          refCount := rc'
        }
        let m' := metalUserFork m child
        HighTreeCoupling st' m' ∧
        metalAlpha m' = (ArchAbi.Machine.step (metalAlpha m) (.userFork child)).1 ⦄ := by
  have hfork := high_fork_refines st m.active child hWf hNe
  step as ⟨parentRoot', childRoot', rc', hinterp, _, _⟩
  refine ⟨?_, metalUserFork_refines m child hparked hNe⟩
  intro sid va hlo hhi halign
  rw [congrFun (congrFun hinterp sid) va]
  rw [metalUserFork_refines m child hparked hNe]
  simp only [absFork48, ArchAbi.Machine.readPage, ArchAbi.Machine.step, metalAlpha, hparked]
  by_cases hsc : sid = child
  · subst hsc
    simp only [↓reduceIte]
    exact hcoup m.active va hlo hhi halign
  · simp only [hsc, ↓reduceIte]
    exact hcoup sid va hlo hhi halign

/-- **Real Rust 64-Bit Sparse `RESERVED` Expansion Stutters Under `metalAlpha`**:
    Expanding a non-present `RESERVED` uniform-subtree marker into a fresh 512-entry
    table preserves `HighTreeCoupling st' m` with `metalAlpha m` unchanged! -/
theorem rust_high_expand_reserved_stutters_archAbi {Regs Fx Data : Type}
    (st : HighState Data)
    (m : MetalMachineState Nat Regs Fx Data)
    (p i : Nat) (filled : Slice paging_core.Entry64)
    (hWf : HighWF st) (hi1 : 1 ≤ i) (hi256 : i < 256)
    (hNotPres : HighTreeRefinement.isPresent (st.roots p).val[i]! = false)
    (hFilledLen : filled.length = 512)
    (hFilled : ∀ k, k < 512 → filled.val[k]! = (st.roots p).val[i]!)
    (hcoup : HighTreeCoupling st m) :
    let newTbl := st.nextFree
    let st' : HighState Data := {
      st with
      roots := fun q => if q = p then (st.roots p).setAtNat i (mkTableEntry newTbl) else st.roots q
      tables := fun f => if f = newTbl then filled else st.tables f
      refCount := fun f => if f = newTbl then 1 else st.refCount f
      nextFree := newTbl + 1#64
    }
    HighTreeCoupling st' m := by
  have hexp := high_expand_reserved_root_preserves_interp st p i filled hWf hi1 hi256 hNotPres hFilledLen hFilled
  intro newTbl st' sid va hlo hhi halign
  rw [congrFun (congrFun hexp.1 sid) va]
  exact hcoup sid va hlo hhi halign

-- ============================================================================
-- 4. Hardware `#PF` → Internal COW Split → Resumed Guest Write Refinement
-- ============================================================================

/-- **Generalized Hardware-to-Metal Coupling Allowing Writable COW & Reserved Pages**:
    Unlike `CpuMetalCoupling`, `CpuMetalCowCoupling` **allows** writable `.cowShared`
    and `.reserved` entries in `m.pt` (mapped read-only or non-present in hardware so
    that Ring-3 writes trap `#PF` to Ring 0 for kernel COW-split / demand-zero handling). -/
structure CpuMetalCowCoupling {SpaceId Regs Fx : Type}
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (cpu : CpuState) (m : MetalMachineState SpaceId Regs Fx Nat) : Prop where
  ram_eq : cpu.ram = m.ram
  metal_inv : MetalInv m
  ring3_inv : RetroosRing3Inv cpu (fun f => m.ledger f = .kernelOwned)
                vectorBase kernelCs userIntSel
  idt_gp_safe : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel
  idt_pf_safe : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel
  hwWalk_coherent :
    ∀ va,
      match IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
              { user := true, write := true, exec := false, nx := cpu.nxe } with
      | some pframe =>
        (∃ nx, m.pt m.active (pageBase va) = .ownedExclusive .writable nx pframe) ∨
        (∃ nx, m.pt m.active (pageBase va) = .borrowed .writable nx pframe)
      | none =>
        (∀ nx f, m.pt m.active (pageBase va) ≠ .ownedExclusive .writable nx f) ∧
        (∀ nx f, m.pt m.active (pageBase va) ≠ .borrowed .writable nx f)

/-- Write a 64-bit leaf PTE `newPte` directly into the leaf PT slot for `va`
    in a 4-level x86-64 page table rooted at `cr3`. Walks PML4 → PDPT → PD in
    `phys` to locate the leaf PT frame `ptFrame` and updates ONLY `(ptFrame, i3)`. -/
def writeLeafPte4 (phys : PhysMem) (cr3 va newPte : BitVec 64) : PhysMem :=
  let i0 := ((va >>> 39) &&& 0x1FF#64).toNat
  let i1 := ((va >>> 30) &&& 0x1FF#64).toNat
  let i2 := ((va >>> 21) &&& 0x1FF#64).toNat
  let i3 := ((va >>> 12) &&& 0x1FF#64).toNat
  let pdptFrame := frame64 (phys.read64 cr3 i0)
  let pdFrame   := frame64 (phys.read64 pdptFrame i1)
  let ptFrame   := frame64 (phys.read64 pdFrame i2)
  { phys with
    read64 := fun frame idx =>
      if frame = ptFrame ∧ idx = i3 then newPte else phys.read64 frame idx }

/-- Concrete x86-64 4-level leaf-path well-formedness for `(phys, cr3, va, nxe)`:
    1. Upper-level entries along `va`'s path (PML4E, PDPTE, PDE) permit Ring-3 writes.
    2. The leaf PT frame `ptFrame` is disjoint from `cr3`, every PML4-referenced PDPT
       frame, and every PDPT-referenced PD frame (no cross-level aliasing).
    3. No other `(j0, j1, j2)` path points to `ptFrame` (the leaf PT is exclusively
       owned, not COW-shared with another virtual subtree). -/
structure Long4LeafPathWF (phys : PhysMem) (cr3 va : BitVec 64) (nxe : Bool) : Prop where
  pml4_perm :
    checkPerm64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
      { user := true, write := true, exec := false, nx := nxe } = true
  pdpt_perm :
    let f1 := frame64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    checkPerm64 (phys.read64 f1 ((va >>> 30) &&& 0x1FF#64).toNat)
      { user := true, write := true, exec := false, nx := nxe } = true
  pd_perm :
    let f1 := frame64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    let f2 := frame64 (phys.read64 f1 ((va >>> 30) &&& 0x1FF#64).toNat)
    checkPerm64 (phys.read64 f2 ((va >>> 21) &&& 0x1FF#64).toNat)
      { user := true, write := true, exec := false, nx := nxe } = true
  pt_ne_cr3 :
    let f1 := frame64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    let f2 := frame64 (phys.read64 f1 ((va >>> 30) &&& 0x1FF#64).toNat)
    let ptFrame := frame64 (phys.read64 f2 ((va >>> 21) &&& 0x1FF#64).toNat)
    ptFrame ≠ cr3
  pt_ne_pdpt :
    let f1 := frame64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    let f2 := frame64 (phys.read64 f1 ((va >>> 30) &&& 0x1FF#64).toNat)
    let ptFrame := frame64 (phys.read64 f2 ((va >>> 21) &&& 0x1FF#64).toNat)
    ∀ j0, frame64 (phys.read64 cr3 j0) ≠ ptFrame
  pt_ne_pd :
    let f1 := frame64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    let f2 := frame64 (phys.read64 f1 ((va >>> 30) &&& 0x1FF#64).toNat)
    let ptFrame := frame64 (phys.read64 f2 ((va >>> 21) &&& 0x1FF#64).toNat)
    ∀ j0 j1, frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1) ≠ ptFrame
  pt_unique_path :
    let f1 := frame64 (phys.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    let f2 := frame64 (phys.read64 f1 ((va >>> 30) &&& 0x1FF#64).toNat)
    let ptFrame := frame64 (phys.read64 f2 ((va >>> 21) &&& 0x1FF#64).toNat)
    ∀ j0 j1 j2,
      frame64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2) = ptFrame →
      j0 = ((va >>> 39) &&& 0x1FF#64).toNat ∧
      j1 = ((va >>> 30) &&& 0x1FF#64).toNat ∧
      j2 = ((va >>> 21) &&& 0x1FF#64).toNat

private theorem long4_indices_eq_iff_pageBase (va' va : BitVec 64) :
    (((va' >>> 39) &&& 0x1FF#64).toNat = ((va >>> 39) &&& 0x1FF#64).toNat ∧
     ((va' >>> 30) &&& 0x1FF#64).toNat = ((va >>> 30) &&& 0x1FF#64).toNat ∧
     ((va' >>> 21) &&& 0x1FF#64).toNat = ((va >>> 21) &&& 0x1FF#64).toNat ∧
     ((va' >>> 12) &&& 0x1FF#64).toNat = ((va >>> 12) &&& 0x1FF#64).toNat) ↔
    pageBase va' = pageBase va := by
  have heq : ∀ a b : BitVec 64, a.toNat = b.toNat ↔ a = b :=
    fun a b => ⟨BitVec.eq_of_toNat_eq, congrArg BitVec.toNat⟩
  rw [heq, heq, heq, heq]
  unfold pageBase
  bv_decide

theorem long4LeafPathWF_of_pageBase_eq {phys : PhysMem} {cr3 va va' : BitVec 64} {nxe : Bool}
    (hpath : Long4LeafPathWF phys cr3 va nxe) (heq : pageBase va' = pageBase va) :
    Long4LeafPathWF phys cr3 va' nxe := by
  have ⟨h0, h1, h2, _⟩ := (long4_indices_eq_iff_pageBase va' va).mpr heq
  exact {
    pml4_perm := by rw [h0]; exact hpath.pml4_perm
    pdpt_perm := by rw [h0, h1]; exact hpath.pdpt_perm
    pd_perm := by rw [h0, h1, h2]; exact hpath.pd_perm
    pt_ne_cr3 := by rw [h0, h1, h2]; exact hpath.pt_ne_cr3
    pt_ne_pdpt := by rw [h0, h1, h2]; exact hpath.pt_ne_pdpt
    pt_ne_pd := by rw [h0, h1, h2]; exact hpath.pt_ne_pd
    pt_unique_path := by rw [h0, h1, h2]; exact hpath.pt_unique_path
  }

private theorem frame64_mkWritablePte (nf : BitVec 64) (hbound : nf < 0x100_0000_0000#64) :
    frame64 ((nf <<< 12) ||| 0x7#64) = nf := by
  unfold frame64; bv_decide

private theorem checkPerm64_mkWritablePte (nf : BitVec 64) (hbound : nf < 0x100_0000_0000#64)
    (nxe : Bool) :
    checkPerm64 ((nf <<< 12) ||| 0x7#64) { user := true, write := true, exec := false, nx := nxe } = true := by
  unfold checkPerm64; cases nxe <;> bv_decide

/-- **Constructive 4-Level Hardware PTE Write Coherence Theorem**:
    Under `Long4LeafPathWF phys cr3 va nxe`, writing `(nf <<< 12) ||| 0x7#64` directly
    into the leaf PT slot for `va` via `writeLeafPte4` makes `hwWalk .long64` return
    `some nf` for every `va'` with `pageBase va' = pageBase va`, and leaves `hwWalk`
    unchanged for every `va'` with `pageBase va' ≠ pageBase va`. -/
theorem walkLong4_writeLeafPte4 (phys : PhysMem) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (va nf : BitVec 64) (nxe : Bool)
    (hpath : Long4LeafPathWF phys cr3 va nxe)
    (hbound : nf < 0x100_0000_0000#64) :
    ∀ va',
      IntelCpu.hwWalk .long64 (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)) cr3 paePdpt va'
        { user := true, write := true, exec := false, nx := nxe } =
      if pageBase va' = pageBase va then some nf
      else IntelCpu.hwWalk .long64 phys cr3 paePdpt va'
        { user := true, write := true, exec := false, nx := nxe } := by
  intro va'
  set i0 := ((va >>> 39) &&& 0x1FF#64).toNat
  set i1 := ((va >>> 30) &&& 0x1FF#64).toNat
  set i2 := ((va >>> 21) &&& 0x1FF#64).toNat
  set i3 := ((va >>> 12) &&& 0x1FF#64).toNat
  set f1 := frame64 (phys.read64 cr3 i0)
  set f2 := frame64 (phys.read64 f1 i1)
  set ptFrame := frame64 (phys.read64 f2 i2)
  set j0 := ((va' >>> 39) &&& 0x1FF#64).toNat
  set j1 := ((va' >>> 30) &&& 0x1FF#64).toNat
  set j2 := ((va' >>> 21) &&& 0x1FF#64).toNat
  set j3 := ((va' >>> 12) &&& 0x1FF#64).toNat
  have hcr3_ne : cr3 ≠ ptFrame := Ne.symm hpath.pt_ne_cr3
  have hpdpt_ne : frame64 (phys.read64 cr3 j0) ≠ ptFrame := hpath.pt_ne_pdpt j0
  have hpd_ne : frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1) ≠ ptFrame := hpath.pt_ne_pd j0 j1
  have hr0 : (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 cr3 j0 = phys.read64 cr3 j0 := by
    change (if cr3 = ptFrame ∧ j0 = i3 then _ else phys.read64 cr3 j0) = phys.read64 cr3 j0
    simp [hcr3_ne]
  have hr1 : (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 (frame64 (phys.read64 cr3 j0)) j1 =
      phys.read64 (frame64 (phys.read64 cr3 j0)) j1 := by
    change (if frame64 (phys.read64 cr3 j0) = ptFrame ∧ j1 = i3 then _ else _) = _
    simp [hpdpt_ne]
  have hr2 : (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64
      (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2 =
      phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2 := by
    change (if frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1) = ptFrame ∧ j2 = i3 then _ else _) = _
    simp [hpd_ne]
  simp only [IntelCpu.hwWalk, walkLong4]
  change Option.map Prod.fst (
    let pml4e := (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 cr3 j0
    if !checkPerm64 pml4e { user := true, write := true, exec := false, nx := nxe } then none
    else
      let pdpte := (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 (frame64 pml4e) j1
      if !checkPerm64 pdpte { user := true, write := true, exec := false, nx := nxe } then none
      else
        let pde := (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 (frame64 pdpte) j2
        if !checkPerm64 pde { user := true, write := true, exec := false, nx := nxe } then none
        else
          let pte := (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 (frame64 pde) j3
          if !checkPerm64 pte { user := true, write := true, exec := false, nx := nxe } then none
          else some (frame64 pte, BitVec.setWidth 12 va')) = _
  dsimp only
  rw [hr0, hr1, hr2]
  by_cases hpb : pageBase va' = pageBase va
  · simp only [hpb, ↓reduceIte]
    rcases (long4_indices_eq_iff_pageBase va' va).mpr hpb with ⟨hj0, hj1, hj2, hj3⟩
    have h0 : j0 = i0 := hj0
    have h1 : j1 = i1 := hj1
    have h2 : j2 = i2 := hj2
    have h3 : j3 = i3 := hj3
    rw [h0, h1, h2, h3]
    have hp0 : checkPerm64 (phys.read64 cr3 i0) { user := true, write := true, exec := false, nx := nxe } = true := hpath.pml4_perm
    have hp1 : checkPerm64 (phys.read64 (frame64 (phys.read64 cr3 i0)) i1) { user := true, write := true, exec := false, nx := nxe } = true := hpath.pdpt_perm
    have hp2 : checkPerm64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 i0)) i1)) i2) { user := true, write := true, exec := false, nx := nxe } = true := hpath.pd_perm
    simp only [hp0, hp1, hp2, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hr3 : (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64 ptFrame i3 =
        ((nf <<< 12) ||| 0x7#64) := by
      change (if ptFrame = ptFrame ∧ i3 = i3 then ((nf <<< 12) ||| 0x7#64) else _) = _
      simp
    rw [show frame64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 i0)) i1)) i2) = ptFrame from rfl]
    rw [hr3, checkPerm64_mkWritablePte nf hbound nxe, frame64_mkWritablePte nf hbound]
    rfl
  · simp only [hpb, ↓reduceIte]
    have hne_leaf : ¬ (frame64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2) = ptFrame ∧ j3 = i3) := by
      rintro ⟨hpt_eq, hj3⟩
      rcases hpath.pt_unique_path j0 j1 j2 hpt_eq with ⟨hj0, hj1, hj2⟩
      exact hpb ((long4_indices_eq_iff_pageBase va' va).mp ⟨hj0, hj1, hj2, hj3⟩)
    have hr3 : (writeLeafPte4 phys cr3 va ((nf <<< 12) ||| 0x7#64)).read64
        (frame64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2)) j3 =
        phys.read64
        (frame64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2)) j3 := by
      change (if frame64 (phys.read64 (frame64 (phys.read64 (frame64 (phys.read64 cr3 j0)) j1)) j2) = ptFrame ∧ j3 = i3 then _ else _) = _
      simp [hne_leaf]
    rw [hr3]

/-- **4-Stage Hardware `#PF` → Kernel COW Split → Concrete 4-Level PTE Write → Resumed Ring-3 Write**:
    Given ANY coupled 4-level x86-64 state `(cpu, m)` where `(m.active, pageBase va)` is a
    writable `.cowShared` page, `Long4LeafPathWF cpu.phys cpu.cr3 va cpu.nxe` holds, and at
    least 1 valid PFN frame is available in `m.privPool`:
      1. **Hardware `#PF`**: `IntelCpu.step cpu (.memWrite va val)` traps to Ring 0
         with vector 14 (`#PF`) — never `.escaped`, never `.ring3`.
      2. **Internal COW Split**: `metalTryCowSplit m.active (pageBase va) m = some m_res`
         promotes `(m.active, pageBase va)` to `.ownedExclusive .writable nx nf` while
         leaving `metalAlpha m_res = metalAlpha m` (abstractly invisible!).
      3. **Concrete Hardware PTE Install (`writeLeafPte4`)**: Writing `(nf <<< 12) ||| 0x7#64`
         directly into the leaf PT slot via `writeLeafPte4` **provably** restores
         `CpuMetalCowCoupling` (via `walkLong4_writeLeafPte4`, no `mkPhysRes`/`hphysRes` oracle!).
      4. **Resumed Guest Write**: `IntelCpu.step cpu_res (.memWrite va val)` succeeds in
         Ring 3 (`.ring3 cpu'`), preserves `CpuMetalCowCoupling` against `m'`, preserves
         all `kernelOwned` RAM, and commutes with `ArchAbi.Machine.applyGuestOp`:
           `metalAlpha m' = applyGuestOp (metalAlpha m) (.write (pageBase va) val)`. -/
theorem intelCpu_cow_pf_resume_refines {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    {cpu : CpuState} {m : MetalMachineState SpaceId Regs Fx Nat}
    (hc : CpuMetalCowCoupling vectorBase kernelCs userIntSel cpu m)
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hmode : cpu.pagingMode = .long64)
    (hpath : Long4LeafPathWF cpu.phys cpu.cr3 va cpu.nxe)
    (hcow : m.pt m.active (pageBase va) = .cowShared .writable nx oldFrame)
    (havail : 1 ≤ m.privPool.length)
    (hpool_pfn : ∀ f ∈ m.privPool, f < 0x100_0000_0000#64)
    (hold_pfn : oldFrame < 0x100_0000_0000#64) :
    -- Stage 1: Hardware `#PF` trap to Ring 0 (vector 14)
    (∃ targetSel targetOff, IntelCpu.step cpu (.memWrite va val) = .trapRing0 14 targetSel targetOff) ∧
    -- Stages 2–4: COW split → concrete `writeLeafPte4` → resumed Ring-3 write refines `applyGuestOp`
    (∃ m_res nf cpu',
      metalTryCowSplit m.active (pageBase va) m = some m_res ∧
      MetalInv m_res ∧
      metalAlpha m_res = metalAlpha m ∧
      m_res.pt m_res.active (pageBase va) = .ownedExclusive .writable nx nf ∧
      let phys_res := writeLeafPte4 cpu.phys cpu.cr3 va ((nf <<< 12) ||| 0x7#64)
      let cpu_res : CpuState := { cpu with phys := phys_res, ram := m_res.ram }
      let m' := metalApplyGuestOp m_res (.write (pageBase va) val)
      CpuMetalCowCoupling vectorBase kernelCs userIntSel cpu_res m_res ∧
      IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' ∧
      CpuMetalCowCoupling vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (.write (pageBase va) val) ∧
      (∀ f, m.ledger f = .kernelOwned → cpu'.ram f = cpu.ram f)) := by
  have hcpl : (cpu.cpl == 3) = true := by simp [hc.ring3_inv.cpl_eq_3]
  -- Stage 1: hardware write walk returns `none` → `#PF` trap to Ring 0
  have hwalk_none : IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
      { user := true, write := true, exec := false, nx := cpu.nxe } = none := by
    have hcoh := hc.hwWalk_coherent va
    cases hw : IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } with
    | none => rfl
    | some pframe =>
      rw [hw] at hcoh
      rcases hcoh with ⟨_, hp⟩ | ⟨_, hp⟩ <;> (rw [hcow] at hp; cases hp)
  have hstage1 : ∃ targetSel targetOff,
      IntelCpu.step cpu (.memWrite va val) = .trapRing0 14 targetSel targetOff := by
    have hstep := ring3_cannot_escalate cpu (fun f => m.ledger f = .kernelOwned)
      vectorBase kernelCs userIntSel hc.ring3_inv hc.idt_gp_safe hc.idt_pf_safe (.memWrite va val)
    simp only [IntelCpu.step, hcpl, hwalk_none] at hstep ⊢
    cases hd : deliverException cpu 14 with
    | escaped _ => rw [hd] at hstep; exact False.elim hstep
    | trapRing0 vec sel off =>
      have hvec : vec = 14 := by
        simp only [deliverException] at hd
        split at hd
        · cases hd
        · split at hd
          · injection hd with hv _ _; exact hv.symm
          · cases hd
      subst hvec
      exact ⟨sel, off, rfl⟩
    | ring3 _ =>
      simp only [deliverException] at hd
      split at hd
      · cases hd
      · split at hd <;> cases hd
  -- Stage 2: COW split succeeds with progress and stutters under `metalAlpha`
  rcases metalTryCowSplit_progress hc.metal_inv hcow havail with
    ⟨m_res, nf, htry, hinv_res, hα_res, hpt_res, _, _, _⟩
  have hm_res_eq : m_res = allocPrivateAt m m.active (pageBase va) .writable nx (m.ram oldFrame) := by
    cases hpool : m.privPool with
    | nil => rw [hpool] at havail; simp at havail
    | cons _ _ =>
      simp only [metalTryCowSplit, hcow, hpool] at htry
      injection htry with h; exact h.symm
  have hact_res : m_res.active = m.active := by
    rw [hm_res_eq]; exact allocPrivateAt_active m m.active (pageBase va) .writable nx (m.ram oldFrame)
  have hled_res : m_res.ledger = m.ledger := by
    rw [hm_res_eq]; exact allocPrivateAt_ledger m m.active (pageBase va) .writable nx (m.ram oldFrame)
  have hpt_res_other : ∀ va', pageBase va' ≠ pageBase va →
      m_res.pt m_res.active (pageBase va') = m.pt m.active (pageBase va') := by
    intro va' hne
    rw [hact_res, hm_res_eq]
    unfold allocPrivateAt; dsimp only
    cases (releasePrivateAt m m.active (pageBase va)).privPool with
    | nil =>
      unfold releasePrivateAt; rw [hcow]; dsimp only
      split <;> simp [hne]
    | cons _ _ =>
      dsimp only
      simp only [hne, and_false, ↓reduceIte]
      unfold releasePrivateAt; rw [hcow]; dsimp only
      split <;> simp [hne]
  have hpt_res_act : m_res.pt m_res.active (pageBase va) = .ownedExclusive .writable nx nf := by
    rw [hact_res]; exact hpt_res
  have hnf_unalloc : m.ledger nf = .unallocated := by
    have := (hinv_res.exclusive_unique m_res.active (pageBase va) .writable nx nf hpt_res_act).1
    rwa [hled_res] at this
  have hnf_src : nf ∈ m.privPool ∨ nf = oldFrame := by
    rw [hm_res_eq] at hpt_res
    unfold allocPrivateAt at hpt_res; dsimp only at hpt_res
    unfold releasePrivateAt at hpt_res; rw [hcow] at hpt_res; dsimp only at hpt_res
    by_cases hrc1 : m.refCount oldFrame ≤ 1
    · simp [hrc1] at hpt_res
      exact Or.inr hpt_res.symm
    · cases hpool : m.privPool with
      | nil => rw [hpool] at havail; simp at havail
      | cons nf0 rest =>
        simp [hrc1, hpool] at hpt_res
        exact Or.inl (by rw [← hpt_res]; simp)
  have hnf_bound : nf < 0x100_0000_0000#64 := by
    rcases hnf_src with hmem | rfl
    · exact hpool_pfn nf hmem
    · exact hold_pfn
  have hphys_nf : ∀ va',
      IntelCpu.hwWalk cpu.pagingMode (writeLeafPte4 cpu.phys cpu.cr3 va ((nf <<< 12) ||| 0x7#64)) cpu.cr3 cpu.paePdpt va'
        { user := true, write := true, exec := false, nx := cpu.nxe } =
      if pageBase va' = pageBase va then some nf
      else IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va'
        { user := true, write := true, exec := false, nx := cpu.nxe } := by
    rw [hmode]
    exact walkLong4_writeLeafPte4 cpu.phys cpu.cr3 cpu.paePdpt va nf cpu.nxe hpath hnf_bound
  -- Stage 3: Coupling holds for `(cpu_res, m_res)`
  let phys_res := writeLeafPte4 cpu.phys cpu.cr3 va ((nf <<< 12) ||| 0x7#64)
  let cpu_res : CpuState := { cpu with phys := phys_res, ram := m_res.ram }
  have hring_res : RetroosRing3Inv cpu_res (fun f => m_res.ledger f = .kernelOwned)
      vectorBase kernelCs userIntSel := {
    cpl_eq_3 := hc.ring3_inv.cpl_eq_3
    iopl_lt_3 := hc.ring3_inv.iopl_lt_3
    if_enabled := hc.ring3_inv.if_enabled
    gdt_safe := hc.ring3_inv.gdt_safe
    ldt_safe := hc.ring3_inv.ldt_safe
    kernel_cs_sel := hc.ring3_inv.kernel_cs_sel
    user_int_sel_ring3 := hc.ring3_inv.user_int_sel_ring3
    idt_len := hc.ring3_inv.idt_len
    idt_safe := hc.ring3_inv.idt_safe
    kernel_mem_protected := by
      intro va' pframe hw
      rw [hphys_nf va'] at hw
      by_cases hpb : pageBase va' = pageBase va
      · simp only [hpb, ↓reduceIte] at hw
        injection hw with hf; subst hf
        rw [hled_res, hnf_unalloc]; intro h; cases h
      · simp only [hpb, ↓reduceIte] at hw
        rw [hled_res]
        exact hc.ring3_inv.kernel_mem_protected va' pframe hw
  }
  have hc_res : CpuMetalCowCoupling vectorBase kernelCs userIntSel cpu_res m_res := {
    ram_eq := rfl
    metal_inv := hinv_res
    ring3_inv := hring_res
    idt_gp_safe := hc.idt_gp_safe
    idt_pf_safe := hc.idt_pf_safe
    hwWalk_coherent := by
      intro va'
      simp only [cpu_res]
      rw [hphys_nf va']
      by_cases hpb : pageBase va' = pageBase va
      · simp only [hpb, ↓reduceIte]
        exact Or.inl ⟨nx, hpt_res_act⟩
      · simp only [hpb, ↓reduceIte]
        rw [hpt_res_other va' hpb]
        exact hc.hwWalk_coherent va'
  }
  -- Stage 4: Resumed Ring-3 write succeeds and refines `applyGuestOp`
  have hwalk_res : IntelCpu.hwWalk cpu_res.pagingMode cpu_res.phys cpu_res.cr3 cpu_res.paePdpt va
      { user := true, write := true, exec := false, nx := cpu_res.nxe } = some nf := by
    simp only [cpu_res]; rw [hphys_nf va]; simp
  let cpu' : CpuState := { cpu_res with ram := fun f => if f == nf then val else cpu_res.ram f }
  have hstep_res : IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' := by
    have hcpl_res : (cpu_res.cpl == 3) = true := hcpl
    simp only [IntelCpu.step, hcpl_res, hwalk_res]; rfl
  let m' := metalApplyGuestOp m_res (.write (pageBase va) val)
  have hmref := metalApplyGuestOp_refines hinv_res (.write (pageBase va) val) (by
    intro _ _ heq hrc
    injection heq with hva _
    subst hva
    rcases hrc with ⟨_, hp⟩ | ⟨_, _, hp⟩ <;> (rw [hpt_res_act] at hp; cases hp))
  have hram_m' : m'.ram = cpu'.ram := by
    funext f
    simp only [m', metalApplyGuestOp, hpt_res_act, cpu', cpu_res]
    by_cases hfeq : f = nf <;> simp [hfeq]
  have hpt_m' : m'.pt = m_res.pt := by simp [m', metalApplyGuestOp, hpt_res_act]
  have hact_m' : m'.active = m_res.active := by simp [m', metalApplyGuestOp, hpt_res_act]
  have hled_m' : m'.ledger = m_res.ledger := by simp [m', metalApplyGuestOp, hpt_res_act]
  have hc' : CpuMetalCowCoupling vectorBase kernelCs userIntSel cpu' m' := {
    ram_eq := hram_m'.symm
    metal_inv := hmref.1
    ring3_inv := {
      cpl_eq_3 := hc_res.ring3_inv.cpl_eq_3
      iopl_lt_3 := hc_res.ring3_inv.iopl_lt_3
      if_enabled := hc_res.ring3_inv.if_enabled
      gdt_safe := hc_res.ring3_inv.gdt_safe
      ldt_safe := hc_res.ring3_inv.ldt_safe
      kernel_cs_sel := hc_res.ring3_inv.kernel_cs_sel
      user_int_sel_ring3 := hc_res.ring3_inv.user_int_sel_ring3
      idt_len := hc_res.ring3_inv.idt_len
      idt_safe := hc_res.ring3_inv.idt_safe
      kernel_mem_protected := by rw [hled_m']; exact hc_res.ring3_inv.kernel_mem_protected
    }
    idt_gp_safe := hc.idt_gp_safe
    idt_pf_safe := hc.idt_pf_safe
    hwWalk_coherent := by
      intro va'
      simp only [cpu', hpt_m', hact_m']
      exact hc_res.hwWalk_coherent va'
  }
  have hkern : ∀ f, m.ledger f = .kernelOwned → cpu'.ram f = cpu.ram f := by
    intro f hf
    have hne : f ≠ nf := by intro h; subst h; rw [hnf_unalloc] at hf; cases hf
    simp only [cpu', cpu_res, hne, beq_iff_eq, ↓reduceIte]
    rw [hc.ram_eq, hm_res_eq]
    exact allocPrivateAt_preserves_kernel_ram hc.metal_inv m.active (pageBase va) .writable nx (m.ram oldFrame) hf
  refine ⟨hstage1, m_res, nf, cpu', htry, hinv_res, hα_res, hpt_res_act, hc_res, hstep_res, hc', ?_, hkern⟩
  rw [hmref.2, hα_res]

/-- **Unconditional Non-Vacuity Witness for `CpuMetalCowCoupling` + End-to-End COW `#PF` Resume**:
    Constructs a concrete 4-level x86-64 `CpuState` where `va = 0x1000#64` is mapped
    **read-only** in hardware (`0x02005#64`: `P=1, RW=0, US=1`, PFN `0x2#64`) and
    `.cowShared .writable false 0x2#64` in `m.pt` (with `refCount = 2`, kernel frame
    `0x3#64`, and `privPool = [0x4#64, 0x5#64]`). Proves unconditionally (0 hypotheses,
    0 `sorry`) that:
      1. `CpuMetalCowCoupling` holds,
      2. Hardware Ring-3 read at `0x1000#64` succeeds (`= some 0x2#64`),
      3. Hardware Ring-3 write at `0x1234#64` traps `#PF` to Ring 0,
      4. After COW split (`0x4#64`) + PTE upgrade (`0x04007#64`), the resumed hardware
         write succeeds in Ring 3, writes `42` to `0x4#64`, leaves the shared COW frame
         `0x2#64` and kernel frame `0x3#64` untouched, and refines `applyGuestOp`! -/
theorem cpuMetalCowCoupling_cow_inhabited :
    ∃ (cpu : CpuState) (m : MetalMachineState Bool Unit Unit Nat),
      CpuMetalCowCoupling 0x100000#32 0x08#16 0x1B#16 cpu m ∧
      cpu.pagingMode = .long64 ∧
      1 ≤ m.privPool.length ∧
      (∀ f ∈ m.privPool, f < 0x100_0000_0000#64) ∧
      (∀ s va acc nx f, m.pt s va = .cowShared acc nx f → f < 0x100_0000_0000#64) ∧
      (∀ va nx f, m.pt m.active (pageBase va) = .cowShared .writable nx f →
        Long4LeafPathWF cpu.phys cpu.cr3 va cpu.nxe) ∧
      IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt 0x1000#64
        { user := true, write := false, exec := false, nx := cpu.nxe } = some 0x2#64 ∧
      (∃ sel off, IntelCpu.step cpu (.memWrite 0x1234#64 42) = .trapRing0 14 sel off) ∧
      (∃ (m_res : MetalMachineState Bool Unit Unit Nat) (nf : BitVec 64) (cpu' : CpuState),
        metalTryCowSplit m.active (pageBase 0x1234#64) m = some m_res ∧
        metalAlpha m_res = metalAlpha m ∧
        m_res.pt m_res.active 0x1000#64 = .ownedExclusive .writable false nf ∧
        cpu'.ram nf = 42 ∧
        cpu'.ram 0x2#64 = cpu.ram 0x2#64 ∧
        cpu'.ram 0x3#64 = cpu.ram 0x3#64 ∧
        metalAlpha (metalApplyGuestOp m_res (.write 0x1000#64 42)) =
          applyGuestOp (metalAlpha m) (.write 0x1000#64 42)) := by
  let gdt0 : List (BitVec 64) :=
    [0#64, 0x00CF9A000000FFFF#64, 0x00AF9A000000FFFF#64] ++ List.replicate 16 0#64
  let idt0 : List (BitVec 64) :=
    List.ofFn (fun v : Fin 256 => mkKernelIdtGate 0x08#16 (0x100000#32 + BitVec.ofNat 32 (v.val * 8)))
  -- 4-level x86-64 page table: `va = 0x1000#64` mapped READ-ONLY (`0x02005#64`: P=1, RW=0, US=1)
  let phys0 : PhysMem := {
    read32 := fun _ _ => 0#32
    read64 := fun frame idx =>
      if frame = 0x10#64 ∧ idx = 0 then 0x11007#64
      else if frame = 0x11#64 ∧ idx = 0 then 0x12007#64
      else if frame = 0x12#64 ∧ idx = 0 then 0x13007#64
      else if frame = 0x13#64 ∧ idx = 1 then 0x02005#64
      else 0#64
  }
  let cpu0 : CpuState := {
    cpl := 3, rflags := 0x202#64, cs := 0x1B#16, ds := 0x23#16,
    gdt := gdt0, ldt := [], idt := idt0, iopb := [],
    pagingMode := .long64, cr3 := 0x10#64, paePdpt := fun _ => 0#64, nxe := false,
    phys := phys0, ram := fun f => if f = 0x2#64 then 7 else 0
  }
  let m0 : MetalMachineState Bool Unit Unit Nat := {
    active    := true
    lifecycle := fun s => if s then .active else .parked
    pt        := fun _ a => if a = 0x1000#64 then .cowShared .writable false 0x2#64 else .absent
    ram       := fun f => if f = 0x2#64 then 7 else 0
    refCount  := fun f => if f = 0x2#64 then 2 else 0
    ledger    := fun f => if f = 0x3#64 then .kernelOwned else .unallocated
    privPool  := [0x4#64, 0x5#64]
    zeroData  := 0
    regs      := ()
    fx        := ()
    mappedVas := fun _ => [0x1000#64]
  }
  have hf1 : frame64 0x11007#64 = 0x11#64 := by decide
  have hf2 : frame64 0x12007#64 = 0x12#64 := by decide
  have hf3 : frame64 0x13007#64 = 0x13#64 := by decide
  have hp0w : checkPerm64 0#64 { user := true, write := true, exec := false, nx := false } = false := by decide
  have hprow : checkPerm64 0x02005#64 { user := true, write := true, exec := false, nx := false } = false := by decide
  have hp1w : checkPerm64 0x11007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hp2w : checkPerm64 0x12007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hp3w : checkPerm64 0x13007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hwalk_w_none : ∀ va : BitVec 64,
      IntelCpu.hwWalk cpu0.pagingMode cpu0.phys cpu0.cr3 cpu0.paePdpt va
        { user := true, write := true, exec := false, nx := cpu0.nxe } = none := by
    intro va
    simp only [IntelCpu.hwWalk, walkLong4, cpu0, phys0]
    have hne11_10 : (0x11#64 : BitVec 64) ≠ 0x10#64 := by decide
    have hne12_10 : (0x12#64 : BitVec 64) ≠ 0x10#64 := by decide
    have hne12_11 : (0x12#64 : BitVec 64) ≠ 0x11#64 := by decide
    have hne13_10 : (0x13#64 : BitVec 64) ≠ 0x10#64 := by decide
    have hne13_11 : (0x13#64 : BitVec 64) ≠ 0x11#64 := by decide
    have hne13_12 : (0x13#64 : BitVec 64) ≠ 0x12#64 := by decide
    have hne10_11 : (0x10#64 : BitVec 64) ≠ 0x11#64 := by decide
    have hne10_12 : (0x10#64 : BitVec 64) ≠ 0x12#64 := by decide
    have hne10_13 : (0x10#64 : BitVec 64) ≠ 0x13#64 := by decide
    have hne11_12 : (0x11#64 : BitVec 64) ≠ 0x12#64 := by decide
    have hne11_13 : (0x11#64 : BitVec 64) ≠ 0x13#64 := by decide
    have hne12_13 : (0x12#64 : BitVec 64) ≠ 0x13#64 := by decide
    by_cases h0 : ((va >>> 39) &&& 0x1FF#64).toNat = 0
    · by_cases h1 : ((va >>> 30) &&& 0x1FF#64).toNat = 0
      · by_cases h2 : ((va >>> 21) &&& 0x1FF#64).toNat = 0
        · by_cases h3 : ((va >>> 12) &&& 0x1FF#64).toNat = 1
          · simp only [h0, h1, h2, h3, and_self, false_and, ↓reduceIte,
              hf1, hf2, hf3, hprow, hp1w, hp2w, hp3w, Bool.not_true, Bool.not_false,
              Bool.false_eq_true, Option.map_none,
              hne11_10, hne12_10, hne12_11, hne13_10, hne13_11, hne13_12]
          · simp only [h0, h1, h2, h3, and_self, and_false, false_and, ↓reduceIte,
              hf1, hf2, hf3, hp0w, hp1w, hp2w, hp3w, Bool.not_true, Bool.not_false,
              Bool.false_eq_true, Option.map_none,
              hne11_10, hne12_10, hne12_11, hne13_10, hne13_11, hne13_12]
        · simp only [h0, h1, h2, and_self, and_false, false_and, ↓reduceIte,
            hf1, hf2, hp0w, hp1w, hp2w, Bool.not_true, Bool.not_false,
            Bool.false_eq_true, Option.map_none,
            hne11_10, hne12_10, hne12_11, hne12_13]
      · simp only [h0, h1, and_self, and_false, false_and, ↓reduceIte,
          hf1, hp0w, hp1w, Bool.not_true, Bool.not_false,
          Bool.false_eq_true, Option.map_none,
          hne11_10, hne11_12, hne11_13]
    · simp only [h0, and_false, false_and, ↓reduceIte, hp0w, Bool.not_false,
        Option.map_none, hne10_11, hne10_12, hne10_13]
  have hm0 : MetalInv m0 := {
    active_live := rfl
    active_unique := by intro s hs; cases s <;> simp [m0] at hs ⊢
    dead_spaces_empty := by intro s a hd; cases s <;> simp [m0] at hd
    mapped_addrs_valid := by
      intro s a hne; simp only [m0] at hne
      by_cases h : a = 0x1000#64
      · subst h; simp [validUserPage]
      · simp [h] at hne
    exclusive_unique := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : a = 0x1000#64 <;> simp [h] at hm
    cow_valid := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : a = 0x1000#64
      · simp only [h, ↓reduceIte] at hm; injection hm with _ _ hf; subst hf
        exact ⟨by decide, by simp [m0]⟩
      · simp [h] at hm
    borrowed_valid := by
      intro s a acc nx f hm; simp only [m0] at hm
      by_cases h : a = 0x1000#64 <;> simp [h] at hm
    pool_nodup := by decide
    pool_fresh := by
      intro f hf
      simp only [m0, List.mem_cons, List.not_mem_nil, or_false] at hf
      rcases hf with rfl | rfl
      · refine ⟨by decide, fun s a hu => ?_⟩
        simp only [m0] at hu
        by_cases h : a = 0x1000#64 <;> simp [h, pteUsesFrame] at hu
      · refine ⟨by decide, fun s a hu => ?_⟩
        simp only [m0] at hu
        by_cases h : a = 0x1000#64 <;> simp [h, pteUsesFrame] at hu
    mappedVas_complete := by
      intro s a hne; simp only [m0] at hne ⊢
      by_cases h : a = 0x1000#64
      · subst h; simp
      · simp [h] at hne
    refCount_exact := by
      intro f _
      by_cases hf : f = 0x2#64
      · subst hf
        refine ⟨[(true, 0x1000#64), (false, 0x1000#64)], by decide, by simp [m0], ?_⟩
        intro s a
        simp only [List.mem_cons, List.not_mem_nil, or_false, Prod.mk.injEq, m0]
        cases s <;> by_cases h : a = 0x1000#64 <;> simp [h, pteUsesFrame]
      · refine ⟨[], List.nodup_nil, by simp [m0, hf], ?_⟩
        intro s a
        simp only [List.not_mem_nil, false_iff, m0]
        by_cases h : a = 0x1000#64
        · simp [h, pteUsesFrame, Ne.symm hf]
        · simp [h, pteUsesFrame]
    space_frame_unique := by
      intro s a₁ a₂ f _ hu₁ hu₂
      simp only [m0] at hu₁ hu₂
      by_cases h1 : a₁ = 0x1000#64
      · by_cases h2 : a₂ = 0x1000#64
        · exact h1.trans h2.symm
        · simp [h2, pteUsesFrame] at hu₂
      · simp [h1, pteUsesFrame] at hu₁
  }
  have hr3 : RetroosRing3Inv cpu0 (fun f => m0.ledger f = .kernelOwned)
      0x100000#32 0x08#16 0x1B#16 := {
    cpl_eq_3 := rfl
    iopl_lt_3 := by decide
    if_enabled := by decide
    gdt_safe := {
      len_eq := by decide
      no_call_gate := by
        intro d hd
        simp only [cpu0, gdt0, List.mem_append, List.mem_cons, List.not_mem_nil, or_false,
          List.mem_replicate] at hd
        rcases hd with (rfl | rfl | rfl) | ⟨_, rfl⟩ <;> (unfold NoRing3CallGate; decide)
      kernel_cs_code := by
        intro d hd; simp only [cpu0, gdt0] at hd; injection hd with h; subst h; decide
      kernel_cs64_code := by
        intro d hd; simp only [cpu0, gdt0] at hd; injection hd with h; subst h; decide
    }
    ldt_safe := by intro d hd; simp [cpu0] at hd
    kernel_cs_sel := Or.inl rfl
    user_int_sel_ring3 := by
      intro d hd hp
      have : lookupDesc cpu0.gdt cpu0.ldt 0x1B#16 = some 0#64 := by decide
      rw [this] at hd; injection hd with h; subst h; simp [descPresent] at hp
    idt_len := by dsimp only [cpu0, idt0]; exact List.length_ofFn
    idt_safe := by
      intro v hv g hg
      simp only [cpu0, idt0, List.getElem?_ofFn, hv, ↓reduceDIte] at hg
      injection hg with h; subst h
      have hf := mkKernelIdtGate_fields 0x08#16 (0x100000#32 + BitVec.ofNat 32 (v * 8))
      refine ⟨hf.1, Or.inr ⟨hf.2.1, ?_⟩⟩
      rw [hf.2.2, Nat.mod_eq_of_lt hv]
    kernel_mem_protected := by
      intro va pframe hw; rw [hwalk_w_none va] at hw; cases hw
  }
  have hc0 : CpuMetalCowCoupling 0x100000#32 0x08#16 0x1B#16 cpu0 m0 := {
    ram_eq := rfl
    metal_inv := hm0
    ring3_inv := hr3
    idt_gp_safe := by
      intro g hg
      simp only [cpu0, idt0, List.getElem?_ofFn, show 13 < 256 by omega, ↓reduceDIte] at hg
      injection hg with h; subst h
      rw [(mkKernelIdtGate_fields _ _).2.1]; decide
    idt_pf_safe := by
      intro g hg
      simp only [cpu0, idt0, List.getElem?_ofFn, show 14 < 256 by omega, ↓reduceDIte] at hg
      injection hg with h; subst h
      rw [(mkKernelIdtGate_fields _ _).2.1]; decide
    hwWalk_coherent := by
      intro va
      rw [hwalk_w_none va]
      by_cases hpb : pageBase va = 0x1000#64
      · have hpt : m0.pt m0.active (pageBase va) = .cowShared .writable false 0x2#64 := by
          simp [m0, hpb]
        refine ⟨fun _ _ h => ?_, fun _ _ h => ?_⟩ <;> (rw [hpt] at h; cases h)
      · have hpt : m0.pt m0.active (pageBase va) = .absent := by
          simp [m0, hpb]
        refine ⟨fun _ _ h => ?_, fun _ _ h => ?_⟩ <;> (rw [hpt] at h; cases h)
  }
  have hpb1234 : pageBase 0x1234#64 = 0x1000#64 := by decide
  have hcow0 : m0.pt m0.active (pageBase 0x1234#64) = .cowShared .writable false 0x2#64 := by
    simp [m0, hpb1234]
  have hpath0 : Long4LeafPathWF cpu0.phys cpu0.cr3 0x1234#64 cpu0.nxe := {
    pml4_perm := by decide
    pdpt_perm := by decide
    pd_perm   := by decide
    pt_ne_cr3 := by decide
    pt_ne_pdpt := by
      dsimp only; intro j0
      have hpt13 : frame64 (cpu0.phys.read64 (frame64 (cpu0.phys.read64 (frame64 (cpu0.phys.read64 cpu0.cr3 ((0x1234#64 >>> 39) &&& 0x1FF#64).toNat)) ((0x1234#64 >>> 30) &&& 0x1FF#64).toNat)) ((0x1234#64 >>> 21) &&& 0x1FF#64).toNat) = 0x13#64 := by decide
      rw [hpt13]
      simp only [cpu0, phys0]
      by_cases h0 : j0 = 0
      · subst h0; decide
      · simp [h0]; decide
    pt_ne_pd := by
      dsimp only; intro j0 j1
      have hpt13 : frame64 (cpu0.phys.read64 (frame64 (cpu0.phys.read64 (frame64 (cpu0.phys.read64 cpu0.cr3 ((0x1234#64 >>> 39) &&& 0x1FF#64).toNat)) ((0x1234#64 >>> 30) &&& 0x1FF#64).toNat)) ((0x1234#64 >>> 21) &&& 0x1FF#64).toNat) = 0x13#64 := by decide
      rw [hpt13]
      simp only [cpu0, phys0]
      by_cases h0 : j0 = 0
      · subst h0
        simp only [and_self, ↓reduceIte, hf1]
        by_cases h1 : j1 = 0
        · subst h1; decide
        · simp [h1, show (0x11#64 : BitVec 64) ≠ 0x10#64 by decide,
            show (0x11#64 : BitVec 64) ≠ 0x12#64 by decide,
            show (0x11#64 : BitVec 64) ≠ 0x13#64 by decide]; decide
      · simp [h0, show frame64 0#64 = 0#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x10#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x11#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x12#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x13#64 by decide]
    pt_unique_path := by
      dsimp only; intro j0 j1 j2 hpt
      have hpt13 : frame64 (cpu0.phys.read64 (frame64 (cpu0.phys.read64 (frame64 (cpu0.phys.read64 cpu0.cr3 ((0x1234#64 >>> 39) &&& 0x1FF#64).toNat)) ((0x1234#64 >>> 30) &&& 0x1FF#64).toNat)) ((0x1234#64 >>> 21) &&& 0x1FF#64).toNat) = 0x13#64 := by decide
      rw [hpt13] at hpt
      simp only [cpu0, phys0] at hpt
      by_cases h0 : j0 = 0
      · subst h0
        simp only [and_self, ↓reduceIte, hf1] at hpt
        by_cases h1 : j1 = 0
        · subst h1
          simp only [show (0x11#64 : BitVec 64) ≠ 0x10#64 by decide, false_and, and_self, ↓reduceIte, hf2] at hpt
          by_cases h2 : j2 = 0
          · subst h2; exact ⟨by decide, by decide, by decide⟩
          · simp [h2, show (0x12#64 : BitVec 64) ≠ 0x10#64 by decide,
              show (0x12#64 : BitVec 64) ≠ 0x11#64 by decide,
              show (0x12#64 : BitVec 64) ≠ 0x13#64 by decide,
              show frame64 0#64 = 0#64 by decide] at hpt
        · simp [h1, show (0x11#64 : BitVec 64) ≠ 0x10#64 by decide,
            show (0x11#64 : BitVec 64) ≠ 0x12#64 by decide,
            show (0x11#64 : BitVec 64) ≠ 0x13#64 by decide,
            show frame64 0#64 = 0#64 by decide,
            show (0#64 : BitVec 64) ≠ 0x10#64 by decide,
            show (0#64 : BitVec 64) ≠ 0x11#64 by decide,
            show (0#64 : BitVec 64) ≠ 0x12#64 by decide,
            show (0#64 : BitVec 64) ≠ 0x13#64 by decide] at hpt
      · simp [h0, show frame64 0#64 = 0#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x10#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x11#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x12#64 by decide,
          show (0#64 : BitVec 64) ≠ 0x13#64 by decide] at hpt
  }
  have hpool_pfn0 : ∀ f ∈ m0.privPool, f < 0x100_0000_0000#64 := by
    intro f hf; simp only [m0, List.mem_cons, List.not_mem_nil, or_false] at hf
    rcases hf with rfl | rfl <;> decide
  have hcow_pfn0 : ∀ s va acc nx f, m0.pt s va = .cowShared acc nx f → f < 0x100_0000_0000#64 := by
    intro s va acc nx f hpt
    simp only [m0] at hpt
    split at hpt
    · injection hpt with _ _ hf; subst hf; decide
    · cases hpt
  have hcow_path0 : ∀ va nx f, m0.pt m0.active (pageBase va) = .cowShared .writable nx f →
      Long4LeafPathWF cpu0.phys cpu0.cr3 va cpu0.nxe := by
    intro va nx f hpt
    simp only [m0] at hpt
    split at hpt
    · rename_i hpb
      exact long4LeafPathWF_of_pageBase_eq hpath0 (by rw [hpb, hpb1234])
    · cases hpt
  have hres := intelCpu_cow_pf_resume_refines hc0 42 rfl hpath0 hcow0 (by simp [m0])
    hpool_pfn0 (by decide)
  exact ⟨cpu0, m0, hc0, rfl, by simp [m0], hpool_pfn0, hcow_pfn0, hcow_path0, by decide, hres.1, by
    rcases hres.2 with ⟨m_res, nf, cpu', htry, _, hα_res, hpt_res, _, hstep_res, _, hα', hkern⟩
    have hnf4 : nf = 0x4#64 := by
      simp only [metalTryCowSplit, m0] at htry
      injection htry with hm; subst hm
      simp only [allocPrivateAt, releasePrivateAt, hpb1234,
        show ¬ (2 ≤ 1) by omega, ↓reduceIte] at hpt_res
      injection hpt_res with _ _ h; exact h.symm
    subst hnf4
    have hphys4 : IntelCpu.hwWalk cpu0.pagingMode
        (writeLeafPte4 cpu0.phys cpu0.cr3 0x1234#64 ((0x4#64 <<< 12) ||| 0x7#64)) cpu0.cr3 cpu0.paePdpt 0x1234#64
        { user := true, write := true, exec := false, nx := cpu0.nxe } = some 0x4#64 := by
      simpa using walkLong4_writeLeafPte4 cpu0.phys cpu0.cr3 cpu0.paePdpt 0x1234#64 0x4#64 cpu0.nxe hpath0 (by decide) 0x1234#64
    have hcpu_eq : cpu' = { cpu0 with
        phys := writeLeafPte4 cpu0.phys cpu0.cr3 0x1234#64 ((0x4#64 <<< 12) ||| 0x7#64),
        ram := fun f => if f == 0x4#64 then 42 else m_res.ram f } := by
      have hcpl0 : (cpu0.cpl == 3) = true := rfl
      simp only [IntelCpu.step, hcpl0, hphys4] at hstep_res
      injection hstep_res with h; exact h.symm
    refine ⟨m_res, 0x4#64, cpu', htry, hα_res, by simpa [hpb1234] using hpt_res, ?_, ?_, hkern 0x3#64 (by simp [m0]), by simpa [hpb1234] using hα'⟩
    · rw [hcpu_eq]; simp
    · rw [hcpu_eq]; dsimp only
      simp only [show (0x2#64 == 0x4#64) = false by decide, Bool.false_eq_true, ↓reduceIte]
      rw [hpb1234] at htry
      simp only [metalTryCowSplit, m0] at htry
      injection htry with hm; rw [← hm]
      unfold allocPrivateAt; dsimp only
      have hrel_m0 : releasePrivateAt m0 true 0x1000#64 = { m0 with
          pt := fun s a => if s = true ∧ a = 0x1000#64 then .absent else m0.pt s a
          refCount := fun f => if f = 0x2#64 then m0.refCount 0x2#64 - 1 else m0.refCount f } := by
        unfold releasePrivateAt
        have hpt0 : m0.pt true 0x1000#64 = .cowShared .writable false 0x2#64 := rfl
        have hrc0 : ¬ (m0.refCount 0x2#64 ≤ 1) := by simp [m0]
        rw [hpt0]; dsimp only; simp only [hrc0, ↓reduceIte]
      rw [hrel_m0]; simp [m0, cpu0]⟩

end RetroosPaging.HardwareBridge
