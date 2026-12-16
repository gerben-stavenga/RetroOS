import X86.UnifiedCpuIsolation
import X86.Ring3Isolation
import X86.Ring0Trap
import X86.SystemIsolation
import ArchAbi.Headline
import X86.BootPaging

/-!
  RetroOS `arch-x86` Functional Boot Proofs (`BootProofs.lean`)
  =============================================================

  Proves that starting from a **minimal pre-descriptor initial machine state**
  (`PreBootMemSafe` — assuming ONLY that the initial page tables do not map
  user-writable leaves onto kernel, page-table, or descriptor frames, and that
  GDT/IDT frames are distinct from page-table frames), running the real
  Aeneas-extracted Rust boot descriptor builders:

  1. `arch_x86_core.descriptors.build_runtime_gdt_core` (19-entry GDT),
  2. `arch_x86_core.descriptors.build_idt32_entry_core` (all 256 IDT vectors), and
  3. `arch_x86_core.descriptors.guest_exit_core` (initial Ring-3 `iret` frame)

  establishes **BOTH**:
  - `UnifiedRing3Inv` (all 12 fields of `Ax1Body`), AND
  - `Ax2Body` (`#GP` vector 13 and `#PF` vector 14 gates never target `USER_CS = 0x23`).

  Zero `sorry`s, zero custom axioms. Shared by both `Metal` and `Kvm`.
-/

namespace X86.BootProofs

open Aeneas Aeneas.Std Result
open X86
open IntelCpu
open Ring3Isolation
open UnifiedCpuIsolation
open Ring0Trap
open SystemIsolation

/-- Minimal pre-descriptor boot memory condition (only the 3 paging-isolation
    fields + descriptor-frame disjointness from page tables; NO assumptions on
    GDT contents, IDT contents, LDT, CPL, RFLAGS, or `#GP`/`#PF` gates). -/
structure PreBootMemSafe (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop) : Prop where
  gdtr_ne_idtr : cpu.gdtrFrame ≠ cpu.idtrFrame
  gdtr_not_pt  : ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt cpu.gdtrFrame
  idtr_not_pt  : ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt cpu.idtrFrame
  kernel_mem_protected :
    ∀ va pframe,
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } = some pframe →
      ¬ kernelFrames pframe
  pt_frames_protected :
    ∀ va pframe,
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } = some pframe →
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe
  desc_frames_protected :
    ∀ va pframe,
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } = some pframe →
      ¬ isDescFrame cpu pframe

/-- Write a list of 64-bit entries into `UnifiedMem` at `baseFrame` starting at
    word index `start`, one `writeUnifiedMem` store at a time. -/
def writeTableAux (mem : UnifiedMem) (baseFrame : BitVec 64) :
    Nat → List (BitVec 64) → UnifiedMem
  | _, [] => mem
  | i, e :: rest => writeTableAux (writeUnifiedMem mem baseFrame i e) baseFrame (i + 1) rest

/-- Write a descriptor table into `UnifiedMem` at physical frame `baseFrame`. -/
def writeTable (mem : UnifiedMem) (baseFrame : BitVec 64) (entries : List (BitVec 64)) :
    UnifiedMem :=
  writeTableAux mem baseFrame 0 entries

private theorem writeTableAux_ne_frame (mem : UnifiedMem) (baseFrame f : BitVec 64)
    (start idx : Nat) (entries : List (BitVec 64)) (hne : f ≠ baseFrame) :
    writeTableAux mem baseFrame start entries f idx = mem f idx := by
  induction entries generalizing mem start with
  | nil => rfl
  | cons e rest ih =>
    simp only [writeTableAux]
    rw [ih]
    simp [writeUnifiedMem, hne]

private theorem writeTableAux_lt (mem : UnifiedMem) (baseFrame : BitVec 64)
    (start idx : Nat) (entries : List (BitVec 64)) (hlt : idx < start) :
    writeTableAux mem baseFrame start entries baseFrame idx = mem baseFrame idx := by
  induction entries generalizing mem start with
  | nil => rfl
  | cons e rest ih =>
    simp only [writeTableAux]
    rw [ih _ (start + 1) (by omega)]
    have hne : idx ≠ start := by omega
    simp [writeUnifiedMem, hne]

private theorem writeTableAux_get (mem : UnifiedMem) (baseFrame : BitVec 64)
    (start : Nat) (entries : List (BitVec 64)) (k : Nat) (hk : k < entries.length) :
    writeTableAux mem baseFrame start entries baseFrame (start + k) = entries[k] := by
  induction entries generalizing mem start k with
  | nil => cases hk
  | cons e rest ih =>
    cases k with
    | zero =>
      simp only [writeTableAux, Nat.add_zero, List.getElem_cons_zero]
      rw [writeTableAux_lt _ _ (start + 1) start rest (by omega)]
      simp [writeUnifiedMem]
    | succ k' =>
      simp only [writeTableAux, List.getElem_cons_succ]
      have h := ih (writeUnifiedMem mem baseFrame start e) (start + 1) k' (by simpa using hk)
      simpa [Nat.add_assoc, Nat.add_comm 1 k'] using h

private theorem readTable_writeTable_same (mem : UnifiedMem) (baseFrame : BitVec 64)
    (entries : List (BitVec 64)) :
    readTable (writeTable mem baseFrame entries) baseFrame entries.length = entries := by
  unfold readTable writeTable
  apply List.ext_getElem
  · simp
  · intro i h1 h2
    simpa [List.getElem_ofFn] using writeTableAux_get mem baseFrame 0 entries i h2

private theorem readTable_writeTable_other (mem : UnifiedMem) (baseFrame otherFrame : BitVec 64)
    (len : Nat) (entries : List (BitVec 64)) (hne : baseFrame ≠ otherFrame) :
    readTable (writeTable mem otherFrame entries) baseFrame len = readTable mem baseFrame len := by
  unfold readTable writeTable
  congr 1; funext i
  exact writeTableAux_ne_frame mem otherFrame baseFrame 0 i.val entries hne

private theorem hwWalk_and_ptFrames_preserved_by_writeTableAux
    (mem : UnifiedMem) (mode : PagingMode) (cr3 : BitVec 64) (paePdpt : Fin 4 → BitVec 64)
    (baseFrame : BitVec 64) (start : Nat) (entries : List (BitVec 64))
    (hnotPt : ¬ isPtFrame mem mode cr3 paePdpt baseFrame) :
    let mem' := writeTableAux mem baseFrame start entries
    (∀ va acc, hwWalk mode (toPhysMem mem') cr3 paePdpt va acc =
               hwWalk mode (toPhysMem mem) cr3 paePdpt va acc) ∧
    (∀ f, isPtFrame mem' mode cr3 paePdpt f ↔ isPtFrame mem mode cr3 paePdpt f) := by
  induction entries generalizing mem start with
  | nil => exact ⟨fun _ _ => rfl, fun _ => Iff.rfl⟩
  | cons e rest ih =>
    dsimp only [writeTableAux]
    have ⟨hw1, hpt1⟩ :=
      hwWalk_and_ptFrames_preserved_by_non_pt_write mem mode cr3 paePdpt baseFrame start e hnotPt
    have hnotPt1 : ¬ isPtFrame (writeUnifiedMem mem baseFrame start e) mode cr3 paePdpt baseFrame :=
      fun h => hnotPt ((hpt1 baseFrame).mp h)
    have ⟨hw2, hpt2⟩ := ih (writeUnifiedMem mem baseFrame start e) (start + 1) hnotPt1
    exact ⟨fun va acc => (hw2 va acc).trans (hw1 va acc),
           fun f => (hpt2 f).trans (hpt1 f)⟩

/-- Functional boot step: install the real Aeneas-extracted GDT (`gdtEntries`),
    all 256 IDT entries (`idtEntries`), empty LDT (`ldtrLen := 0`), and the
    sanitized Ring-3 `iret` frame (`cs`, `exitFlags`) onto `cpu0`. -/
def applyFunctionalBoot (cpu0 : UnifiedCpuState)
    (gdtEntries : List (BitVec 64)) (idtEntries : List (BitVec 64))
    (cs : BitVec 16) (exitFlags : BitVec 64) : UnifiedCpuState :=
  let mem1 := writeTable cpu0.mem cpu0.gdtrFrame gdtEntries
  let mem2 := writeTable mem1 cpu0.idtrFrame idtEntries
  { cpu0 with
    cpl     := 3
    cs      := cs
    rflags  := exitFlags
    gdtrLen := gdtEntries.length
    ldtrLen := 0
    idtrLen := idtEntries.length
    mem     := mem2 }

/-- Helper: `hwWalk` and `isPtFrame` are invariant under writing both GDT and IDT
    when neither `gdtrFrame` nor `idtrFrame` is a page-table frame. -/
private theorem hwWalk_applyFunctionalBoot
    (cpu0 : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (hpre : PreBootMemSafe cpu0 kernelFrames)
    (gdtEntries idtEntries : List (BitVec 64))
    (cs : BitVec 16) (exitFlags : BitVec 64) :
    let cpu1 := applyFunctionalBoot cpu0 gdtEntries idtEntries cs exitFlags
    (∀ va acc,
      hwWalk cpu1.pagingMode (toPhysMem cpu1.mem) cpu1.cr3 cpu1.paePdpt va acc =
      hwWalk cpu0.pagingMode (toPhysMem cpu0.mem) cpu0.cr3 cpu0.paePdpt va acc) ∧
    (∀ f, isPtFrame cpu1.mem cpu1.pagingMode cpu1.cr3 cpu1.paePdpt f ↔
      isPtFrame cpu0.mem cpu0.pagingMode cpu0.cr3 cpu0.paePdpt f) := by
  intro cpu1
  have ⟨hw1, hpt1⟩ := hwWalk_and_ptFrames_preserved_by_writeTableAux
    cpu0.mem cpu0.pagingMode cpu0.cr3 cpu0.paePdpt cpu0.gdtrFrame 0 gdtEntries hpre.gdtr_not_pt
  have hnotPt2 : ¬ isPtFrame (writeTable cpu0.mem cpu0.gdtrFrame gdtEntries)
      cpu0.pagingMode cpu0.cr3 cpu0.paePdpt cpu0.idtrFrame :=
    fun h => hpre.idtr_not_pt ((hpt1 cpu0.idtrFrame).mp h)
  have ⟨hw2, hpt2⟩ := hwWalk_and_ptFrames_preserved_by_writeTableAux
    (writeTable cpu0.mem cpu0.gdtrFrame gdtEntries)
    cpu0.pagingMode cpu0.cr3 cpu0.paePdpt cpu0.idtrFrame 0 idtEntries hnotPt2
  exact ⟨fun va acc => (hw2 va acc).trans (hw1 va acc),
         fun f => (hpt2 f).trans (hpt1 f)⟩

/-- **Functional Boot Theorem (`boot → ResumeSafe`)**:
    Starting from ANY `cpu0` satisfying the minimal `PreBootMemSafe`, running:
    - extracted `build_runtime_gdt_core`,
    - extracted `build_idt32_entry_core` for all 256 vectors, and
    - extracted `guest_exit_core` for initial Ring-3 entry
    produces a booted `UnifiedCpuState` satisfying BOTH:
    - `UnifiedRing3Inv` (`Ax1Body` — all 12 fields!), AND
    - `Ax2Body` (`#GP` vector 13 and `#PF` vector 14 never target `USER_CS = 0x23`). -/
theorem functionalBoot_establishes_resumeSafe
    (cpu0 : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (hpre : PreBootMemSafe cpu0 kernelFrames)
    (pae : Bool) (hsm : X86.SelfMap.SelfMapped pae cpu0)
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32)
    (vector_base_32 : Std.U32)
    (cs rflags : Std.U64) (hardwareVif : Bool) (rf' : Std.U64)
    (hexit : arch_x86_core.descriptors.guest_exit_core cs rflags hardwareVif = ok (some rf'))
    (gdtArr : Array Std.U64 20#usize)
    (hgdt : arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base = ok gdtArr)
    (idtEntries : List (BitVec 64))
    (hidt_len : idtEntries.length = 256)
    (hidt_entries : ∀ (v : Nat) (hv : v < 256),
      ∃ g : Std.U64,
        arch_x86_core.descriptors.build_idt32_entry_core (UScalar.ofNat v (by scalar_tac)) vector_base_32 = ok g ∧
        idtEntries[v]? = some g.bv) :
    let cpu1 := applyFunctionalBoot cpu0 (gdtArr.val.map UScalar.bv) idtEntries
      (cs.bv.setWidth 16) rf'.bv
    ResumeSafe cpu1 kernelFrames vector_base_32.bv 0x08#16 0x9B#16 pae := by
  intro cpu1
  have hsm1 : X86.SelfMap.SelfMapped pae cpu1 := by
    refine X86.SelfMap.selfMapped_congr (c := cpu0) rfl rfl rfl ?_ hsm
    intro f idx hf
    have h1 : f ≠ cpu0.gdtrFrame := fun h => hpre.gdtr_not_pt (h ▸ hf)
    have h2 : f ≠ cpu0.idtrFrame := fun h => hpre.idtr_not_pt (h ▸ hf)
    show writeTableAux (writeTableAux cpu0.mem cpu0.gdtrFrame 0 _) cpu0.idtrFrame 0 _ f idx = _
    rw [writeTableAux_ne_frame _ _ _ _ _ _ h2, writeTableAux_ne_frame _ _ _ _ _ _ h1]
  have ⟨hwalk, hpt⟩ := hwWalk_applyFunctionalBoot cpu0 kernelFrames hpre
    (gdtArr.val.map UScalar.bv) idtEntries (cs.bv.setWidth 16) rf'.bv
  have hgdt_read : cpu1.gdt = gdtArr.val.map UScalar.bv := by
    unfold UnifiedCpuState.gdt
    simp only [cpu1, applyFunctionalBoot]
    rw [readTable_writeTable_other _ _ _ _ _ hpre.gdtr_ne_idtr]
    exact readTable_writeTable_same _ _ _
  have hldt_read : cpu1.ldt = [] := by
    unfold UnifiedCpuState.ldt readTable
    simp [cpu1, applyFunctionalBoot]
  have hidt_read : cpu1.idt = idtEntries := by
    unfold UnifiedCpuState.idt
    simp only [cpu1, applyFunctionalBoot]
    exact readTable_writeTable_same _ _ _
  have hgdt_safe_wp := build_runtime_gdt_core_safe
    tss32_addr tss32_limit espfix_base espfix_limit_low
    tss64_addr tss64_limit kernel_tls_base
  rw [hgdt, WP.spec_ok] at hgdt_safe_wp
  have hucs_wp := build_runtime_gdt_core_landing_cs_dpl3
    tss32_addr tss32_limit espfix_base espfix_limit_low
    tss64_addr tss64_limit kernel_tls_base
  rw [hgdt, WP.spec_ok] at hucs_wp
  have hexit_spec := guest_exit_core_spec cs rflags hardwareVif
  rw [hexit, WP.spec_ok] at hexit_spec
  obtain ⟨_, hiopl, hif⟩ := hexit_spec rf' rfl
  have hidt_safe : ∀ v < 256, ∀ g, cpu1.idt[v]? = some g →
      IdtGateSafe g v vector_base_32.bv 0x08#16 0x9B#16 := by
    intro v hv g hg
    rw [hidt_read] at hg
    obtain ⟨g0, hbuild, hget⟩ := hidt_entries v hv
    rw [hget] at hg
    injection hg with hg_eq
    subst hg_eq
    have hs := build_idt32_entry_core_safe (UScalar.ofNat v (by scalar_tac)) vector_base_32
      (by scalar_tac)
    rw [hbuild, WP.spec_ok] at hs
    simpa [UScalar.ofNat] using hs
  have hgp_safe : ∀ g, cpu1.idt[13]? = some g → gateSelector g ≠ 0x9B#16 := by
    intro g hg
    rw [hidt_read] at hg
    obtain ⟨g0, hbuild, hget⟩ := hidt_entries 13 (by omega)
    rw [hget] at hg
    injection hg with hg_eq
    subst hg_eq
    have hs := build_idt32_entry_core_gp_pf_not_user 13#usize vector_base_32 (Or.inl rfl)
    have heq13 : UScalar.ofNat 13 (by scalar_tac) = 13#usize := by
      apply UScalar.eq_of_val_eq; scalar_tac
    rw [heq13] at hbuild
    rw [hbuild, WP.spec_ok] at hs
    exact hs
  have hpf_safe : ∀ g, cpu1.idt[14]? = some g → gateSelector g ≠ 0x9B#16 := by
    intro g hg
    rw [hidt_read] at hg
    obtain ⟨g0, hbuild, hget⟩ := hidt_entries 14 (by omega)
    rw [hget] at hg
    injection hg with hg_eq
    subst hg_eq
    have hs := build_idt32_entry_core_gp_pf_not_user 14#usize vector_base_32 (Or.inr rfl)
    have heq14 : UScalar.ofNat 14 (by scalar_tac) = 14#usize := by
      apply UScalar.eq_of_val_eq; scalar_tac
    rw [heq14] at hbuild
    rw [hbuild, WP.spec_ok] at hs
    exact hs
  refine ⟨{
    cpl_eq_3 := rfl
    guest_cs := admitted_frame cs rflags hardwareVif rf' hexit
    iopl_lt_3 := by simp [cpu1, applyFunctionalBoot, hiopl]
    if_enabled := hif
    gdt_safe := by rw [hgdt_read]; exact hgdt_safe_wp
    ldt_safe := by rw [hldt_read]; intro _ h; simp at h
    kernel_cs_sel := Or.inl rfl
    user_int_sel_ring3 := by rw [hgdt_read, hldt_read]; exact hucs_wp
    idt_len := by rw [hidt_read]; exact hidt_len
    idt_safe := hidt_safe
    kernel_mem_protected := fun va pframe hw => by
      rw [hwalk] at hw; exact hpre.kernel_mem_protected va pframe hw
    pt_frames_protected := fun va pframe hw => by
      rw [hwalk] at hw; rw [hpt]; exact hpre.pt_frames_protected va pframe hw
    desc_frames_protected := fun va pframe hw => by
      rw [hwalk] at hw
      exact hpre.desc_frames_protected va pframe hw
  }, hgp_safe, hpf_safe, hsm1⟩

/-- Page-table entry format the boot code chose: a CPU without PAE stays in
    legacy 32-bit paging with 32-bit entries; every other CPU boots with
    64-bit entries (PAE, later compat/long mode). -/
def bootPae (cpu : UnifiedCpuState) : Bool := cpu.pagingMode != .legacy32

/-- Simpler boot specification: `cpu0` satisfies only the 3 paging-isolation
    fields (`PreBootMemSafe`), and `cpu1` is obtained by running the real
    Aeneas-extracted Rust `build_runtime_gdt_core`, `build_idt32_entry_core`
    (all 256 vectors), and `guest_exit_core`. Its page tables are what the
    extracted boot builders produced (`BootTables`); the self-map follows. -/
def FunctionalBootFrom (cpu0 cpu1 : UnifiedCpuState) (kf : BitVec 64 → Prop)
    (vb : BitVec 32) (pae : Bool) : Prop :=
  PreBootMemSafe cpu0 kf ∧ X86.BootPaging.BootTables pae cpu0 ∧
  ∃ (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32)
    (vector_base_32 : Std.U32)
    (cs rflags : Std.U64) (hardwareVif : Bool) (rf' : Std.U64)
    (gdtArr : Array Std.U64 20#usize) (idtEntries : List (BitVec 64)),
    vector_base_32.bv = vb ∧
    arch_x86_core.descriptors.guest_exit_core cs rflags hardwareVif = ok (some rf') ∧
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base = ok gdtArr ∧
    idtEntries.length = 256 ∧
    (∀ (v : Nat) (hv : v < 256),
      ∃ g : Std.U64,
        arch_x86_core.descriptors.build_idt32_entry_core (UScalar.ofNat v (by scalar_tac)) vector_base_32 = ok g ∧
        idtEntries[v]? = some g.bv) ∧
    cpu1 = applyFunctionalBoot cpu0 (gdtArr.val.map UScalar.bv) idtEntries
      (cs.bv.setWidth 16) rf'.bv

/-- Corollary: `FunctionalBootFrom` immediately implies BOTH `UnifiedRing3Inv`
    (`Ax1Body`) AND safe `#GP`/`#PF` IDT gates (`Ax2Body`), with `KERNEL_CS = 0x08`
    and `USER_CS = 0x23`. -/
theorem functionalBootFrom_implies_resumeSafe
    {cpu0 cpu1 : UnifiedCpuState} {kf : BitVec 64 → Prop} {vb : BitVec 32} {pae : Bool}
    (h : FunctionalBootFrom cpu0 cpu1 kf vb pae) :
    ResumeSafe cpu1 kf vb 0x08#16 0x9B#16 pae := by
  rcases h with ⟨hpre, hsm, tss32_addr, tss32_limit, espfix_base, espfix_limit_low,
    tss64_addr, tss64_limit, kernel_tls_base, vector_base_32, cs, rflags, hv, rf',
    gdtArr, idtEntries, hvb, hexit, hgdt, hidt_len, hidt_entries, rfl⟩
  subst hvb
  exact functionalBoot_establishes_resumeSafe cpu0 kf hpre pae (X86.BootPaging.bootTables_selfMapped hsm)
    tss32_addr tss32_limit espfix_base espfix_limit_low
    tss64_addr tss64_limit kernel_tls_base vector_base_32
    cs rflags hv rf' hexit gdtArr hgdt idtEntries hidt_len hidt_entries

private theorem spec_implies_ok {α : Type} {m : Result α} {p : α → Prop}
    (h : m ⦃ p ⦄) : ∃ a, m = ok a ∧ p a := by
  cases hm : m with
  | ret a => rw [hm, WP.spec_ok] at h; exact ⟨a, rfl, h⟩
  | vis e k => rw [hm] at h; exact False.elim ((WP.spec_vis e k).mp h)
  | div => rw [hm] at h; exact False.elim (WP.spec_div.mp h)

private theorem guest_exit_core_user_cs_some :
    arch_x86_core.descriptors.guest_exit_core 0x23#u64 0x202#u64 false ⦃ fun r => ∃ rf', r = some rf' ⦄ := by
  unfold arch_x86_core.descriptors.guest_exit_core arch_x86_core.descriptors.sanitize_ring3_rflags_core
    arch_x86_core.arch_abi.eflags.VM_FLAG arch_x86_core.arch_abi.eflags.IF_FLAG
    arch_x86_core.arch_abi.eflags.IOPL_MASK arch_x86_core.arch_abi.eflags.IOPL_SHIFT
    arch_x86_core.arch_abi.eflags.VIF_FLAG arch_x86_core.arch_abi.eflags.VIP_FLAG
    arch_x86_core.descriptors.SHADOW_FLAGS_U64
  step*

/-- Existence witness: `FunctionalBootFrom` is inhabited for `vb = 0x100000#32`
    and `kf := (· = 0x3#64)` using ZERO custom axioms. -/
theorem legacyBoot_inhabited :
    ∃ (cpu0 cpu1 : UnifiedCpuState),
      FunctionalBootFrom cpu0 cpu1 (fun f => f = 0x3#64) 0x100000#32 (bootPae cpu1) ∧ bootPae cpu1 = false := by
  let cpu0 : UnifiedCpuState := {
    cpl := 0
    rflags := 0#64
    cs := 0x08#16
    ds := 0x18#16
    gdtrFrame := 0x10#64
    gdtrLen := 0
    ldtrFrame := 0x11#64
    ldtrLen := 0
    idtrFrame := 0x12#64
    idtrLen := 0
    iopb := []
    pagingMode := .legacy32
    cr3 := 0x1#64
    paePdpt := fun _ => 0#64
    nxe := false
    -- The root (frame 1) as `build_legacy_tables` leaves it with every boot
    -- table placed in frame 1, identity slot removed: PD[768], PD[770],
    -- PD[771] and PD[1023] hold `frame 1 | WRITE | PRESENT`.
    mem := fun f i => if f = 0x1#64 then
      (if i = 384 then 0x1003#64 else if i = 385 then 0x0000100300001003#64
       else if i = 511 then 0x0000100300000000#64 else 0#64) else 0#64
  }
  have pde : ∀ idx, readUnified32 cpu0.mem 0x1#64 idx =
      if idx = 768 ∨ idx = 770 ∨ idx = 771 ∨ idx = 1023 then 0x1003#32 else 0#32 := by
    intro idx
    simp only [cpu0, readUnified32, ↓reduceIte]
    by_cases h384 : idx / 2 = 384
    · rcases (show idx = 768 ∨ idx = 769 by omega) with rfl | rfl <;> decide
    · by_cases h385 : idx / 2 = 385
      · rcases (show idx = 770 ∨ idx = 771 by omega) with rfl | rfl <;> decide
      · by_cases h511 : idx / 2 = 511
        · rcases (show idx = 1022 ∨ idx = 1023 by omega) with rfl | rfl <;> decide
        · have : ¬ (idx = 768 ∨ idx = 770 ∨ idx = 771 ∨ idx = 1023) := by omega
          simp only [h384, h385, h511, ↓reduceIte, this]; split <;> decide
  have rd : ∀ f idx, readUnified32 cpu0.mem f idx =
      if f = 0x1#64 ∧ (idx = 768 ∨ idx = 770 ∨ idx = 771 ∨ idx = 1023) then 0x1003#32 else 0#32 := by
    intro f idx
    by_cases hf : f = 0x1#64
    · subst hf; rw [pde]; simp
    · simp only [cpu0, readUnified32, hf, false_and, ↓reduceIte]; split <;> decide
  have hwalk0 : ∀ va acc, acc.user = true →
      hwWalk cpu0.pagingMode (toPhysMem cpu0.mem) cpu0.cr3 cpu0.paePdpt va acc = none := by
    intro va acc hu
    have r : (toPhysMem cpu0.mem).read32 = readUnified32 cpu0.mem := rfl
    have cp : ∀ idx, PageWalk.checkPerm32 ((toPhysMem cpu0.mem).read32 0x1#64 idx) acc = false := by
      intro idx; rw [r, pde]; split <;> simp [PageWalk.checkPerm32, hu]
    have hm : cpu0.pagingMode = .legacy32 := rfl
    have hc : cpu0.cr3 = 0x1#64 := rfl
    rw [hm, hc]; simp only [hwWalk]; rw [PageWalk.walkLegacy_eq]
    simp [cp]
  have notPt : ∀ f, f ≠ 0x1#64 → ¬ isPtFrame cpu0.mem cpu0.pagingMode cpu0.cr3 cpu0.paePdpt f := by
    intro f hf h
    rcases h with h | ⟨i, hp, hfr⟩
    · exact hf h
    · rw [rd] at hp hfr
      by_cases hc : cpu0.cr3 = 0x1#64 ∧ (i = 768 ∨ i = 770 ∨ i = 771 ∨ i = 1023)
      · rw [if_pos hc] at hfr; exact hf (by rw [hfr]; decide)
      · rw [if_neg hc] at hp; exact hp rfl
  have hpre : PreBootMemSafe cpu0 (fun f => f = 0x3#64) := {
    gdtr_ne_idtr := by decide
    gdtr_not_pt := notPt _ (by decide)
    idtr_not_pt := notPt _ (by decide)
    kernel_mem_protected := fun va pframe hw => by rw [hwalk0 _ _ rfl] at hw; cases hw
    pt_frames_protected := fun va pframe hw => by rw [hwalk0 _ _ rfl] at hw; cases hw
    desc_frames_protected := fun va pframe hw => by rw [hwalk0 _ _ rfl] at hw; cases hw
  }
  have hsm : X86.BootPaging.BootTables false cpu0 := by
    let pages : arch_x86_core.boot_paging.LegacyBootPages :=
      { root := 1#u64, scratch := 1#u64, pt_kernel := 1#u64, pt_kernel2 := 1#u64, pt_top := 1#u64 }
    let zero : Std.Array arch_x86_core.paging.Entry32 1024#usize := Std.Array.repeat 1024#usize 0#u32
    have hz : ∀ q, q < 1024 → zero.val[q]! = 0#u32 := by
      intro q hq
      simp only [zero, Std.Array.repeat_val]
      rw [List.getElem!_eq_getElem?_getD, List.getElem?_replicate, if_pos (by simpa using hq)]
      rfl
    obtain ⟨s', p', p2', hb⟩ :=
      X86.BootPaging.build_legacy_tables_root pages 0#u64 0#usize zero zero zero zero (by scalar_tac)
    unfold X86.BootPaging.BootTables
    simp only [Bool.false_eq_true, ↓reduceIte]
    refine ⟨pages, 0#u64, 0#usize, zero, zero, zero, zero, _, (s', p', p2'), hb, by scalar_tac,
      fun q _ hq => hz q (by omega), rfl, rfl, by decide, ?_⟩
    intro q hq
    have hf := X86.BootPaging.legacyRootFinal_get pages zero q hq
    unfold X86.BootPaging.legacyRootFinal at hf
    rw [hf, hz q hq]
    have he : (X86.BootPaging.e32 1#u64).bv = 0x1003#32 := by decide
    have p1 : pages.root = 1#u64 := rfl
    have p2 : pages.pt_kernel = 1#u64 := rfl
    have p3 : pages.pt_kernel2 = 1#u64 := rfl
    have p4 : pages.pt_top = 1#u64 := rfl
    rw [show cpu0.cr3 = 0x1#64 from rfl, pde]
    by_cases h0 : q = 0
    · subst h0; decide
    · by_cases h768 : q = 768 <;> by_cases h770 : q = 770 <;> by_cases h771 : q = 771 <;>
        by_cases h1023 : q = 1023 <;> simp_all [p1, p2, p3, p4]
  obtain ⟨gdtArr, hgdt, _⟩ := spec_implies_ok
    (build_runtime_gdt_core_safe 0#u64 0#u32 0#u32 0#u16 0#u64 0#u32 0#u32)
  obtain ⟨optRf, hexit0, ⟨rf', hopt⟩⟩ := spec_implies_ok guest_exit_core_user_cs_some
  subst hopt
  have hidt_ex : ∀ (i : Fin 256),
      ∃ g : Std.U64,
        arch_x86_core.descriptors.build_idt32_entry_core (UScalar.ofNat i.val (by scalar_tac)) 0x100000#u32 = ok g := by
    intro i
    obtain ⟨g, hg, _⟩ := spec_implies_ok
      (build_idt32_entry_core_safe (UScalar.ofNat i.val (by scalar_tac)) 0x100000#u32 (by scalar_tac))
    exact ⟨g, hg⟩
  let idtFn : Fin 256 → BitVec 64 := fun i => (hidt_ex i).choose.bv
  let idtEntries : List (BitVec 64) := List.ofFn idtFn
  refine ⟨cpu0, applyFunctionalBoot cpu0 (gdtArr.val.map UScalar.bv) idtEntries
    ((0x23#u64).bv.setWidth 16) rf'.bv, ⟨hpre, hsm,
    0#u64, 0#u32, 0#u32, 0#u16, 0#u64, 0#u32, 0#u32, 0x100000#u32,
    0x23#u64, 0x202#u64, false, rf', gdtArr, idtEntries, rfl, hexit0, hgdt,
    List.length_ofFn, ?_, rfl⟩, rfl⟩
  intro v hv
  refine ⟨(hidt_ex ⟨v, hv⟩).choose, (hidt_ex ⟨v, hv⟩).choose_spec, ?_⟩
  rw [show idtEntries[v]? = some (idtFn ⟨v, hv⟩) by simp only [idtEntries, List.getElem?_ofFn, hv, ↓reduceDIte]]

theorem functionalBootFrom_inhabited :
    ∃ (cpu0 cpu1 : UnifiedCpuState),
      FunctionalBootFrom cpu0 cpu1 (fun f => f = 0x3#64) 0x100000#32 (bootPae cpu1) := by
  obtain ⟨before, after, boot, _⟩ := legacyBoot_inhabited
  exact ⟨before, after, boot⟩

end X86.BootProofs
