import UnifiedCpuIsolation
import KernelHalf
import Ring0Trap

/-!
# Formalizing Ring-0 Paging Operations over `UnifiedCpuState` (`PagingIsolation`)

Extends the `UnifiedCpuState` isolation proofs (`UnifiedCpuIsolation.lean` &
`Ring0Trap.lean`) from data-only stores to **live page-table modifications** across
all three x86 paging modes (`legacy32`, `pae32`, `long64`):

1. **Leaf PTE writes** (`leafPteWrite64`, `leafPteWrite32`):
   - Writing a 64-bit or 32-bit leaf PTE into a non-descriptor, non-intermediate
     page-table frame preserves `isPtFrame` identically and preserves
     `UnifiedRing3Inv` + IDT whenever any newly user-writable target frame is
     outside `kernelFrames`, `isPtFrame`, and `isDescFrame`.
   - In particular, **every** kernel-half leaf write (`arch_x86_core.paging.kernel_leaf_e32/64`),
     **every** COW read-only downgrade (`Entry32/64.clear_hw_writable`), and
     **every** leaf unmap (`0`) has `checkPerm ... (userWrite cpu) = false` and
     preserves `UnifiedRing3Inv` unconditionally.

2. **Non-leaf table clear / zeroed-table install** (`clearNonLeaf64`, `installZeroedTable64`,
   `clearNonLeaf32`, `installZeroedTable32`):
   - Clearing an intermediate entry (`0`) or installing a fresh zeroed table frame
     `childFrame` (not currently user-writable and distinct from descriptor frames)
     in a non-descriptor frame can never grant any new Ring-3 writable mapping,
     adds at most `childFrame` to `isPtFrame`, and preserves `UnifiedRing3Inv` + IDT.
   - Covers `arch_x86_core.paging.kernel_table_e32/64`, `prepare_kernel_mapping`,
     `map_heap_page`, `pf_core` intermediate table allocation, `high_table_core`,
     and `free_user_pages` / `high_clean_core`.

3. **Composed `PagingEffect` sequences + `guest_exit_core`** (`ring0_paging_preserves_inv`):
   - Any sequence of allowed data stores, user stores, leaf PTE writes, and
     zeroed-table installs / clears, followed by `arch_x86_core.descriptors.guest_exit_core`,
     preserves `UnifiedRing3Inv` and the IDT — discharging the paging half of
     `TrustBase` Axiom 3b.
-/

namespace X86.PagingIsolation

open Aeneas Aeneas.Std Result
open X86.PageWalk X86.IntelCpu X86.Ring3Isolation
open X86.UnifiedCpuIsolation X86.Ring0Trap X86.KernelHalf

-- ============================================================================
-- 1. Non-leaf page-table frames (the frames that determine `isPtFrame`)
-- ============================================================================

/-- Physical frames whose entries are read as **non-leaf** pointers when computing
    `isPtFrame` (everything except leaf PT frames). Writing a frame outside
    `isNonLeafPtFrame` leaves `isPtFrame` pointwise unchanged. -/
def isNonLeafPtFrame (mem : UnifiedMem) (mode : PagingMode) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (f : BitVec 64) : Prop :=
  match mode with
  | .legacy32 => f = cr3
  | .pae32 =>
    ∃ i : Fin 4, checkPaePdpte (paePdpt i) = true ∧ f = frame64 (paePdpt i)
  | .long64 =>
    f = cr3 ∨
    (∃ i0, (mem cr3 i0 &&& 1#64) ≠ 0#64 ∧ f = frame64 (mem cr3 i0)) ∨
    (∃ i0 i1,
      (mem cr3 i0 &&& 1#64) ≠ 0#64 ∧
      let f1 := frame64 (mem cr3 i0)
      (mem f1 i1 &&& 1#64) ≠ 0#64 ∧
      f = frame64 (mem f1 i1))

private theorem writeUnifiedMem_ne (mem : UnifiedMem) (pframe f : BitVec 64)
    (wordIdx idx : Nat) (val : BitVec 64) (hne : f ≠ pframe) :
    writeUnifiedMem mem pframe wordIdx val f idx = mem f idx := by
  simp [writeUnifiedMem, hne]

private theorem readUnified32_ne (mem : UnifiedMem) (pframe f : BitVec 64)
    (wordIdx idx : Nat) (val : BitVec 64) (hne : f ≠ pframe) :
    readUnified32 (writeUnifiedMem mem pframe wordIdx val) f idx = readUnified32 mem f idx := by
  simp [readUnified32, writeUnifiedMem, hne]

/-- Writing to any frame outside `isNonLeafPtFrame` leaves `isPtFrame` identical
    across all three paging modes. -/
theorem isPtFrame_preserved_by_leaf_write
    (mem : UnifiedMem) (mode : PagingMode) (cr3 : BitVec 64) (paePdpt : Fin 4 → BitVec 64)
    (pframe : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
    (hNotNonLeaf : ¬ isNonLeafPtFrame mem mode cr3 paePdpt pframe) :
    ∀ f, isPtFrame (writeUnifiedMem mem pframe wordIdx val) mode cr3 paePdpt f ↔
         isPtFrame mem mode cr3 paePdpt f := by
  intro f
  cases mode with
  | legacy32 =>
    have hcr3 : cr3 ≠ pframe := fun h => hNotNonLeaf h.symm
    simp only [isPtFrame]
    have hr : ∀ i, readUnified32 (writeUnifiedMem mem pframe wordIdx val) cr3 i =
                   readUnified32 mem cr3 i := fun i => readUnified32_ne mem pframe cr3 wordIdx i val hcr3
    simp only [hr]
  | pae32 =>
    have hpd : ∀ i : Fin 4, checkPaePdpte (paePdpt i) = true → frame64 (paePdpt i) ≠ pframe :=
      fun i hi heq => hNotNonLeaf ⟨i, hi, heq.symm⟩
    simp only [isPtFrame]
    constructor
    · rintro (h | ⟨i, pdIdx, hi, hp, hf⟩)
      · exact Or.inl h
      · rw [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hpd i hi)] at hp hf
        exact Or.inr ⟨i, pdIdx, hi, hp, hf⟩
    · rintro (h | ⟨i, pdIdx, hi, hp, hf⟩)
      · exact Or.inl h
      · refine Or.inr ⟨i, pdIdx, hi, ?_, ?_⟩ <;>
          rwa [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hpd i hi)]
  | long64 =>
    have hcr3 : cr3 ≠ pframe := fun h => hNotNonLeaf (Or.inl h.symm)
    have hf1 : ∀ i0, (mem cr3 i0 &&& 1#64) ≠ 0#64 → frame64 (mem cr3 i0) ≠ pframe :=
      fun i0 hp0 heq => hNotNonLeaf (Or.inr (Or.inl ⟨i0, hp0, heq.symm⟩))
    have hf2 : ∀ i0 i1, (mem cr3 i0 &&& 1#64) ≠ 0#64 →
        (mem (frame64 (mem cr3 i0)) i1 &&& 1#64) ≠ 0#64 →
        frame64 (mem (frame64 (mem cr3 i0)) i1) ≠ pframe :=
      fun i0 i1 hp0 hp1 heq => hNotNonLeaf (Or.inr (Or.inr ⟨i0, i1, hp0, hp1, heq.symm⟩))
    have hmem_cr3 : ∀ i0, writeUnifiedMem mem pframe wordIdx val cr3 i0 = mem cr3 i0 :=
      fun i0 => writeUnifiedMem_ne mem pframe cr3 wordIdx i0 val hcr3
    simp only [isPtFrame, hmem_cr3]
    constructor
    · rintro (h | h | ⟨i0, i1, hp0, hp1, hf⟩ | ⟨i0, i1, i2, hp0, hp1, hp2, hf⟩)
      · exact Or.inl h
      · exact Or.inr (Or.inl h)
      · rw [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf1 i0 hp0)] at hp1 hf
        exact Or.inr (Or.inr (Or.inl ⟨i0, i1, hp0, hp1, hf⟩))
      · rw [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf1 i0 hp0)] at hp1 hp2 hf
        rw [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf2 i0 i1 hp0 hp1)] at hp2 hf
        exact Or.inr (Or.inr (Or.inr ⟨i0, i1, i2, hp0, hp1, hp2, hf⟩))
    · rintro (h | h | ⟨i0, i1, hp0, hp1, hf⟩ | ⟨i0, i1, i2, hp0, hp1, hp2, hf⟩)
      · exact Or.inl h
      · exact Or.inr (Or.inl h)
      · refine Or.inr (Or.inr (Or.inl ⟨i0, i1, hp0, ?_, ?_⟩)) <;>
          rwa [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf1 i0 hp0)]
      · refine Or.inr (Or.inr (Or.inr ⟨i0, i1, i2, hp0, ?_, ?_, ?_⟩))
        · rwa [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf1 i0 hp0)]
        · rw [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf1 i0 hp0)]
          rwa [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf2 i0 i1 hp0 hp1)]
        · rw [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf1 i0 hp0)]
          rwa [writeUnifiedMem_ne mem pframe _ wordIdx _ val (hf2 i0 i1 hp0 hp1)]

-- ============================================================================
-- 2. Leaf PTE Write Safety (All 3 Paging Modes)
-- ============================================================================

/-- Safety condition on a 64-bit word `val` written to a leaf PT frame:
    any newly user-writable target frame is outside `kernelFrames`, `isPtFrame`,
    and `isDescFrame`. (For `.legacy32`, both 32-bit PTE halves in `val` are checked.) -/
def LeafWordSafe (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (val : BitVec 64) : Prop :=
  match cpu.pagingMode with
  | .legacy32 =>
    let acc := userWrite cpu
    let lo := BitVec.setWidth 32 val
    let hi := BitVec.setWidth 32 (val >>> 32)
    (checkPerm32 lo acc = true →
      ¬ kernelFrames (frame32 lo) ∧
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt (frame32 lo) ∧
      ¬ isDescFrame cpu (frame32 lo)) ∧
    (checkPerm32 hi acc = true →
      ¬ kernelFrames (frame32 hi) ∧
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt (frame32 hi) ∧
      ¬ isDescFrame cpu (frame32 hi))
  | .pae32 | .long64 =>
    checkPerm64 val (userWrite cpu) = true →
      ¬ kernelFrames (frame64 val) ∧
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt (frame64 val) ∧
      ¬ isDescFrame cpu (frame64 val)

private theorem checkPerm32_present (raw : BitVec 32) (acc : PageWalk.Access)
    (h : checkPerm32 raw acc = true) : (raw &&& 1#32) ≠ 0#32 := by
  unfold checkPerm32 at h; intro h0; simp [h0] at h

private theorem checkPerm64_present (raw : BitVec 64) (acc : PageWalk.Access)
    (h : checkPerm64 raw acc = true) : (raw &&& 1#64) ≠ 0#64 := by
  unfold checkPerm64 at h; intro h0; simp [h0] at h

/-- **Leaf PTE write preservation (all 3 paging modes)**:
    Writing a safe leaf word `val` into any non-descriptor, non-intermediate frame
    preserves `UnifiedRing3Inv`, `isPtFrame`, and the GDT/LDT/IDT. -/
theorem leaf_pte_write_preserves_inv
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (ptFrame : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
    (hNotNonLeaf : ¬ isNonLeafPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt ptFrame)
    (hNotDesc : ¬ isDescFrame cpu ptFrame)
    (hSafe : LeafWordSafe cpu kernelFrames val) :
    let cpu' := { cpu with mem := writeUnifiedMem cpu.mem ptFrame wordIdx val }
    UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
    cpu'.idt = cpu.idt := by
  intro cpu'
  have hneGdt : ptFrame ≠ cpu.gdtrFrame := fun h => hNotDesc (Or.inl h)
  have hneLdt : ptFrame ≠ cpu.ldtrFrame := fun h => hNotDesc (Or.inr (Or.inl h))
  have hneIdt : ptFrame ≠ cpu.idtrFrame := fun h => hNotDesc (Or.inr (Or.inr h))
  have hgdt : cpu'.gdt = cpu.gdt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.gdtrFrame ptFrame cpu.gdtrLen wordIdx val hneGdt
  have hldt : cpu'.ldt = cpu.ldt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.ldtrFrame ptFrame cpu.ldtrLen wordIdx val hneLdt
  have hidt : cpu'.idt = cpu.idt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.idtrFrame ptFrame cpu.idtrLen wordIdx val hneIdt
  have hpt : ∀ f, isPtFrame cpu'.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f ↔
                  isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f :=
    isPtFrame_preserved_by_leaf_write cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt
      ptFrame wordIdx val hNotNonLeaf
  -- Key property: any user-writable walk in `cpu'.mem` either already succeeded in
  -- `cpu.mem` with the same target frame, or hit the newly written leaf word `val`.
  have hwalk_safe : ∀ va pf,
      hwWalk cpu.pagingMode (toPhysMem cpu'.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf →
      ¬ kernelFrames pf ∧
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pf ∧
      ¬ isDescFrame cpu pf := by
    intro va pf hwalk'
    cases hm : cpu.pagingMode with
    | legacy32 =>
      rw [hm] at hwalk' hNotNonLeaf
      simp only [LeafWordSafe, hm] at hSafe
      have hcr3 : cpu.cr3 ≠ ptFrame := fun h => hNotNonLeaf h.symm
      set va32 := BitVec.ofNat 32 va.toNat
      have hpde_eq : readUnified32 cpu'.mem cpu.cr3 (va32 >>> 22).toNat =
                     readUnified32 cpu.mem cpu.cr3 (va32 >>> 22).toNat :=
        readUnified32_ne cpu.mem ptFrame cpu.cr3 wordIdx _ val hcr3
      simp only [hwWalk] at hwalk'
      rw [walkLegacy_eq] at hwalk'; dsimp only [toPhysMem] at hwalk'
      rw [hpde_eq] at hwalk'
      set pde := readUnified32 cpu.mem cpu.cr3 (va32 >>> 22).toNat
      set ptIdx := ((va32 >>> 12) &&& 0x3FF#32).toNat
      by_cases hpde : checkPerm32 pde (userWrite cpu) = true
      · simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
        by_cases hpte : checkPerm32 (readUnified32 cpu'.mem (frame32 pde) ptIdx) (userWrite cpu) = true
        · simp only [hpte, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            Option.map_some, Option.some.injEq] at hwalk'
          by_cases hhit : frame32 pde = ptFrame ∧ ptIdx / 2 = wordIdx
          · rcases hhit with ⟨hf_eq, hw_eq⟩
            simp only [readUnified32, cpu', writeUnifiedMem, hf_eq, hw_eq, and_self, ↓reduceIte] at hpte hwalk'
            rw [← hwalk']
            by_cases hmod : (ptIdx % 2 == 0) = true
            · simp only [hmod, ↓reduceIte] at hpte ⊢
              simpa [hm] using hSafe.1 hpte
            · simp only [hmod, Bool.false_eq_true, ↓reduceIte] at hpte ⊢
              simpa [hm] using hSafe.2 hpte
          · have hread_eq : readUnified32 cpu'.mem (frame32 pde) ptIdx =
                readUnified32 cpu.mem (frame32 pde) ptIdx := by
              simp only [readUnified32, cpu', writeUnifiedMem, hhit, ↓reduceIte]
            rw [hread_eq] at hpte hwalk'
            have hw_old : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf := by
              rw [hm]; simp only [hwWalk]; repeat rw [walkLegacy_eq]; dsimp only [toPhysMem]
              change Option.map Prod.fst (if (!checkPerm32 pde (userWrite cpu)) = true then none
                else if (!checkPerm32 (readUnified32 cpu.mem (frame32 pde) ptIdx) (userWrite cpu)) = true then none
                else some (frame32 (readUnified32 cpu.mem (frame32 pde) ptIdx), BitVec.setWidth 12 va32)) = some pf
              simp only [hpde, hpte, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
                Option.map_some, Option.some.injEq]
              exact hwalk'
            exact ⟨hinv.kernel_mem_protected va pf hw_old,
                   by simpa [hm] using hinv.pt_frames_protected va pf hw_old,
                   hinv.desc_frames_protected va pf hw_old⟩
        · simp only [hpte, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
      · simp only [hpde, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
    | pae32 =>
      rw [hm] at hwalk' hNotNonLeaf
      simp only [LeafWordSafe, hm] at hSafe
      set va32 := BitVec.ofNat 32 va.toNat
      have hlt : (va32 >>> 30).toNat < 4 := by
        have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
        simpa [BitVec.lt_def] using this
      set pdpte := cpu.paePdpt ⟨(va32 >>> 30).toNat, hlt⟩
      set pdIdx := ((va32 >>> 21) &&& 0x1FF#32).toNat
      set ptIdx := ((va32 >>> 12) &&& 0x1FF#32).toNat
      simp only [hwWalk] at hwalk'
      rw [walkPae_eq] at hwalk'; dsimp only [toPhysMem] at hwalk'
      change Option.map Prod.fst (if (!checkPaePdpte pdpte) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 pdpte) pdIdx) (userWrite cpu)) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 (cpu'.mem (frame64 pdpte) pdIdx)) ptIdx) (userWrite cpu)) = true then none
        else some (frame64 (cpu'.mem (frame64 (cpu'.mem (frame64 pdpte) pdIdx)) ptIdx), BitVec.setWidth 12 va32)) = some pf at hwalk'
      by_cases hpdpt : checkPaePdpte pdpte = true
      · simp only [hpdpt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
        have hpd_ne : frame64 pdpte ≠ ptFrame :=
          fun heq => hNotNonLeaf ⟨⟨(va32 >>> 30).toNat, hlt⟩, hpdpt, heq.symm⟩
        have hpde_eq : cpu'.mem (frame64 pdpte) pdIdx = cpu.mem (frame64 pdpte) pdIdx :=
          writeUnifiedMem_ne cpu.mem ptFrame (frame64 pdpte) wordIdx pdIdx val hpd_ne
        rw [hpde_eq] at hwalk'
        set pde := cpu.mem (frame64 pdpte) pdIdx
        by_cases hpde : checkPerm64 pde (userWrite cpu) = true
        · simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
          by_cases hpte : checkPerm64 (cpu'.mem (frame64 pde) ptIdx) (userWrite cpu) = true
          · simp only [hpte, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
              Option.map_some, Option.some.injEq] at hwalk'
            by_cases hhit : frame64 pde = ptFrame ∧ ptIdx = wordIdx
            · rcases hhit with ⟨hf_eq, hw_eq⟩
              simp only [cpu', writeUnifiedMem, hf_eq, hw_eq, and_self, ↓reduceIte] at hpte hwalk'
              rw [← hwalk']
              simpa [hm] using hSafe hpte
            · have hread_eq : cpu'.mem (frame64 pde) ptIdx = cpu.mem (frame64 pde) ptIdx := by
                simp only [cpu', writeUnifiedMem, hhit, ↓reduceIte]
              rw [hread_eq] at hpte hwalk'
              have hw_old : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf := by
                rw [hm]; simp only [hwWalk]; repeat rw [walkPae_eq]; dsimp only [toPhysMem]
                change Option.map Prod.fst (if (!checkPaePdpte pdpte) = true then none
                  else if (!checkPerm64 pde (userWrite cpu)) = true then none
                  else if (!checkPerm64 (cpu.mem (frame64 pde) ptIdx) (userWrite cpu)) = true then none
                  else some (frame64 (cpu.mem (frame64 pde) ptIdx), BitVec.setWidth 12 va32)) = some pf
                simp only [hpdpt, hpde, hpte,
                  Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq]
                exact hwalk'
              exact ⟨hinv.kernel_mem_protected va pf hw_old,
                     by simpa [hm] using hinv.pt_frames_protected va pf hw_old,
                     hinv.desc_frames_protected va pf hw_old⟩
          · simp only [hpte, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
        · simp only [hpde, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
      · simp only [hpdpt, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
    | long64 =>
      rw [hm] at hwalk' hNotNonLeaf
      simp only [LeafWordSafe, hm] at hSafe
      set i0 := ((va >>> 39) &&& 0x1FF#64).toNat
      set i1 := ((va >>> 30) &&& 0x1FF#64).toNat
      set i2 := ((va >>> 21) &&& 0x1FF#64).toNat
      set i3 := ((va >>> 12) &&& 0x1FF#64).toNat
      have hcr3_ne : cpu.cr3 ≠ ptFrame := fun h => hNotNonLeaf (Or.inl h.symm)
      have he0_eq : cpu'.mem cpu.cr3 i0 = cpu.mem cpu.cr3 i0 :=
        writeUnifiedMem_ne cpu.mem ptFrame cpu.cr3 wordIdx i0 val hcr3_ne
      simp only [hwWalk] at hwalk'
      rw [walkLong4_eq] at hwalk'; dsimp only [toPhysMem] at hwalk'
      rw [he0_eq] at hwalk'
      set e0 := cpu.mem cpu.cr3 i0
      by_cases hc0 : checkPerm64 e0 (userWrite cpu) = true
      · simp only [hc0, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
        have hp0 : (e0 &&& 1#64) ≠ 0#64 := checkPerm64_present _ _ hc0
        have hf1_ne : frame64 e0 ≠ ptFrame :=
          fun heq => hNotNonLeaf (Or.inr (Or.inl ⟨i0, hp0, heq.symm⟩))
        have he1_eq : cpu'.mem (frame64 e0) i1 = cpu.mem (frame64 e0) i1 :=
          writeUnifiedMem_ne cpu.mem ptFrame (frame64 e0) wordIdx i1 val hf1_ne
        rw [he1_eq] at hwalk'
        set e1 := cpu.mem (frame64 e0) i1
        by_cases hc1 : checkPerm64 e1 (userWrite cpu) = true
        · simp only [hc1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
          have hp1 : (e1 &&& 1#64) ≠ 0#64 := checkPerm64_present _ _ hc1
          have hf2_ne : frame64 e1 ≠ ptFrame :=
            fun heq => hNotNonLeaf (Or.inr (Or.inr ⟨i0, i1, hp0, hp1, heq.symm⟩))
          have he2_eq : cpu'.mem (frame64 e1) i2 = cpu.mem (frame64 e1) i2 :=
            writeUnifiedMem_ne cpu.mem ptFrame (frame64 e1) wordIdx i2 val hf2_ne
          rw [he2_eq] at hwalk'
          set e2 := cpu.mem (frame64 e1) i2
          by_cases hc2 : checkPerm64 e2 (userWrite cpu) = true
          · simp only [hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
            change Option.map Prod.fst (if (!checkPerm64 (cpu'.mem (frame64 e2) i3) (userWrite cpu)) = true then none
              else some (frame64 (cpu'.mem (frame64 e2) i3), BitVec.setWidth 12 va)) = some pf at hwalk'
            by_cases hc3 : checkPerm64 (cpu'.mem (frame64 e2) i3) (userWrite cpu) = true
            · simp only [hc3, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
                Option.map_some, Option.some.injEq] at hwalk'
              by_cases hhit : frame64 e2 = ptFrame ∧ i3 = wordIdx
              · rcases hhit with ⟨hf_eq, hw_eq⟩
                have hread_hit : cpu'.mem (frame64 e2) i3 = val := by
                  simp [cpu', writeUnifiedMem, hf_eq, hw_eq]
                rw [hread_hit] at hc3 hwalk'
                rw [← hwalk']
                simpa [hm] using hSafe hc3
              · have hread_eq : cpu'.mem (frame64 e2) i3 = cpu.mem (frame64 e2) i3 := by
                  simp only [cpu', writeUnifiedMem, hhit, ↓reduceIte]
                rw [hread_eq] at hc3 hwalk'
                have hw_old : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf := by
                  rw [hm]; simp only [hwWalk]; repeat rw [walkLong4_eq]; dsimp only [toPhysMem]
                  change Option.map Prod.fst (if (!checkPerm64 e0 (userWrite cpu)) = true then none
                    else if (!checkPerm64 e1 (userWrite cpu)) = true then none
                    else if (!checkPerm64 e2 (userWrite cpu)) = true then none
                    else if (!checkPerm64 (cpu.mem (frame64 e2) i3) (userWrite cpu)) = true then none
                    else some (frame64 (cpu.mem (frame64 e2) i3), BitVec.setWidth 12 va)) = some pf
                  simp only [hc0, hc1, hc2, hc3,
                    Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq]
                  exact hwalk'
                exact ⟨hinv.kernel_mem_protected va pf hw_old,
                       by simpa [hm] using hinv.pt_frames_protected va pf hw_old,
                       hinv.desc_frames_protected va pf hw_old⟩
            · simp only [hc3, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
          · simp only [hc2, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
        · simp only [hc1, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
      · simp only [hc0, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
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
    kernel_mem_protected := fun va pf hw => (hwalk_safe va pf hw).1
    pt_frames_protected := fun va pf hw => by rw [hpt pf]; exact (hwalk_safe va pf hw).2.1
    desc_frames_protected := fun va pf hw => (hwalk_safe va pf hw).2.2
  }, hidt⟩

-- ============================================================================
-- 3. Bridge from Extracted Rust `paging_core` to `LeafWordSafe`
-- ============================================================================

/-- Any 64-bit kernel-half leaf write from `arch_x86_core.paging.kernel_leaf` has
    `USER = 0`, so `checkPerm64 ... (userWrite cpu) = false` and it is ALWAYS
    `LeafWordSafe` (in `.pae32` or `.long64` mode). -/
theorem kernel_leaf_e64_is_leaf_word_safe
    (hl : ArchAbiLayout)
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vpage : Std.Usize) (raw : Std.U64) (w : arch_x86_core.paging.KernelWrite arch_x86_core.paging.Entry64)
    (hmode : cpu.pagingMode = .pae32 ∨ cpu.pagingMode = .long64)
    (hw : arch_x86_core.paging.kernel_leaf arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry vpage raw = ok (some w)) :
    LeafWordSafe cpu kernelFrames w.entry.bv := by
  have hspec := kernel_leaf_e64_spec hl vpage raw
  rw [hw, WP.spec_ok] at hspec
  have huser0 : (w.entry.bv &&& 0x4#64) = 0#64 := (hspec.2 w rfl).2.2.1
  rcases hmode with hm | hm <;>
    simp only [LeafWordSafe, hm, checkPerm64, userWrite, huser0] <;>
    intro h <;> simp at h

@[step] private theorem flags_PRESENT_spec : arch_x86_core.paging.flags.PRESENT ⦃ v => v.bv = 0x1#64 ⦄ := by
  unfold arch_x86_core.paging.flags.PRESENT; step*

@[step] private theorem flags_READ_WRITE_spec : arch_x86_core.paging.flags.READ_WRITE ⦃ v => v.bv = 0x2#64 ⦄ := by
  unfold arch_x86_core.paging.flags.READ_WRITE; step*

@[step] private theorem flags_FOREIGN_spec : arch_x86_core.paging.flags.FOREIGN ⦃ v => v.bv = 0x800#64 ⦄ := by
  unfold arch_x86_core.paging.flags.FOREIGN; step*

@[step] private theorem flags_CACHE_DISABLE_spec : arch_x86_core.paging.flags.CACHE_DISABLE ⦃ v => v.bv = 0x10#64 ⦄ := by
  unfold arch_x86_core.paging.flags.CACHE_DISABLE; step*

@[step] private theorem flags_WRITE_COMBINE_spec : arch_x86_core.paging.flags.WRITE_COMBINE ⦃ v => v.bv = 0x80#64 ⦄ := by
  unfold arch_x86_core.paging.flags.WRITE_COMBINE; step*

set_option allowUnsafeReducibility true in
attribute [local semireducible]
  arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry

/-- Any 32-bit COW read-only downgrade (`Entry32.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry`)
    clears `R/W`, so `checkPerm32 ... (userWrite cpu) = false`. -/
theorem clear_hw_writable_e32_not_user_writable
    (cpu : UnifiedCpuState) (e : arch_x86_core.paging.Entry32) :
    arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e
      ⦃ e' => checkPerm32 e'.bv (userWrite cpu) = false ⦄ := by
  dsimp only [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry]
  unfold arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw
    arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
  step*
  have hrw0 : i.bv &&& 2#32 = 0#32 := by
    rw [i_post]; bvify 32; dsimp only [U64.bv] at i1_post ⊢; rw [i3_post1, i2_post, UScalar.bv_not, i1_post]; bv_decide
  simp [checkPerm32, userWrite, hrw0]

/-- Any 64-bit COW read-only downgrade (`Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry`)
    clears `R/W`, so `checkPerm64 ... (userWrite cpu) = false` (always `LeafWordSafe`). -/
theorem clear_hw_writable_e64_leaf_word_safe
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (e : arch_x86_core.paging.Entry64)
    (hmode : cpu.pagingMode = .pae32 ∨ cpu.pagingMode = .long64) :
    arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e
      ⦃ e' => LeafWordSafe cpu kernelFrames e'.bv ⦄ := by
  dsimp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry]
  unfold arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
    arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
  step*
  have hrw0 : i3.bv &&& 2#64 = 0#64 := by
    simp only [UScalar.bv_not, *]; bv_decide
  rcases hmode with hm | hm <;>
    simp only [LeafWordSafe, hm, checkPerm64, userWrite, hrw0] <;>
    intro h <;> simp at h

/-- Any `arch_x86_core.paging.build_kernel_entry` (used by `map_kernel_physical`)
    has `USER = 0`, so it is ALWAYS `LeafWordSafe`. -/
theorem build_kernel_entry_e64_leaf_word_safe
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (ppage : Std.U64) (mode : arch_x86_core.arch_abi.KernelMapMode)
    (hmode : cpu.pagingMode = .pae32 ∨ cpu.pagingMode = .long64) :
    arch_x86_core.paging.build_kernel_entry arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ppage mode ⦃ e =>
      LeafWordSafe cpu kernelFrames e.bv ⦄ := by
  unfold arch_x86_core.paging.build_kernel_entry
  dsimp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry]
  unfold arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
  cases mode <;> (
    step*
    rcases hmode with hm | hm <;> (
      simp only [LeafWordSafe, hm, checkPerm64, userWrite]
      intro h
      simp only [Bool.and_eq_true, bne_iff_ne, ne_eq, Bool.not_eq_true', Bool.or_eq_true] at h
      rcases h.1.1.2 with hf | hne
      · cases hf
      · exfalso; apply hne; first | rfl | (simp only [*]; bv_decide)))

-- ============================================================================
-- 3b. Non-Leaf Zeroed-Table Install & Clear (`zeroed_table_write_preserves_inv`)
-- ============================================================================

/-- A physical frame `f` is an active **leaf page-table frame** in `mem` if a
    present walk reaches `f` as the final level (the PT containing leaf PTEs). -/
def isLeafPtFrame (mem : UnifiedMem) (mode : PagingMode) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (f : BitVec 64) : Prop :=
  match mode with
  | .legacy32 =>
    ∃ pdIdx, (readUnified32 mem cr3 pdIdx &&& 1#32) ≠ 0#32 ∧
      f = frame32 (readUnified32 mem cr3 pdIdx)
  | .pae32 =>
    ∃ (i : Fin 4) (pdIdx : Nat),
      checkPaePdpte (paePdpt i) = true ∧
      (mem (frame64 (paePdpt i)) pdIdx &&& 1#64) ≠ 0#64 ∧
      f = frame64 (mem (frame64 (paePdpt i)) pdIdx)
  | .long64 =>
    ∃ i0 i1 i2,
      (mem cr3 i0 &&& 1#64) ≠ 0#64 ∧
      let f1 := frame64 (mem cr3 i0)
      (mem f1 i1 &&& 1#64) ≠ 0#64 ∧
      let f2 := frame64 (mem f1 i1)
      (mem f2 i2 &&& 1#64) ≠ 0#64 ∧
      f = frame64 (mem f2 i2)

/-- Side condition on a 64-bit word `val` written into a non-leaf page-table
    frame `tblFrame`: every present entry in `val` points to a freshly zeroed
    frame distinct from `tblFrame` that is not currently Ring-3 writable.
    (Writing `0#64` to clear an intermediate entry satisfies this trivially.) -/
def ZeroedTableWordSafe (cpu : UnifiedCpuState) (tblFrame val : BitVec 64) : Prop :=
  match cpu.pagingMode with
  | .legacy32 =>
    (∀ e ∈ [BitVec.setWidth 32 val, BitVec.setWidth 32 (val >>> 32)],
      (e &&& 1#32) ≠ 0#32 →
      frame32 e ≠ tblFrame ∧
      (∀ i, cpu.mem (frame32 e) i = 0#64) ∧
      (∀ va, hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) ≠ some (frame32 e)))
  | .pae32 | .long64 =>
    (val &&& 1#64) ≠ 0#64 →
    frame64 val ≠ tblFrame ∧
    (∀ i, cpu.mem (frame64 val) i = 0#64) ∧
    (∀ va, hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) ≠ some (frame64 val))

/-- Clearing a non-leaf entry with `0#64` (e.g. `free_user_pages` / `high_clean_core`)
    is ALWAYS `ZeroedTableWordSafe`. -/
theorem zero_is_zeroed_table_word_safe (cpu : UnifiedCpuState) (tblFrame : BitVec 64) :
    ZeroedTableWordSafe cpu tblFrame 0#64 := by
  cases hm : cpu.pagingMode <;> simp [ZeroedTableWordSafe, hm]

private theorem readUnified32_of_zero_frame (mem : UnifiedMem) (f : BitVec 64) (idx : Nat)
    (hzero : ∀ i, mem f i = 0#64) : readUnified32 mem f idx = 0#32 := by
  unfold readUnified32
  rw [hzero]
  split <;> rfl

/-- **Non-Leaf Table Clear / Zeroed-Table Install Isolation (All 3 Paging Modes)**:
    Writing a `ZeroedTableWordSafe` word into a non-descriptor, non-leaf frame
    `tblFrame` (clearing an entry to `0` or installing a fresh zeroed child table,
    as in `kernel_table_e32/64`, `prepare_kernel_mapping`, `map_heap_page`,
    `pf_core`, `high_table_core`, `free_user_pages`) preserves `UnifiedRing3Inv`
    and the IDT. -/
theorem zeroed_table_write_preserves_inv
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (tblFrame : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
    (hNotLeaf : ¬ isLeafPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt tblFrame)
    (hNotDesc : ¬ isDescFrame cpu tblFrame)
    (hSafe : ZeroedTableWordSafe cpu tblFrame val) :
    let cpu' := { cpu with mem := writeUnifiedMem cpu.mem tblFrame wordIdx val }
    UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
    cpu'.idt = cpu.idt := by
  intro cpu'
  have hneGdt : tblFrame ≠ cpu.gdtrFrame := fun h => hNotDesc (Or.inl h)
  have hneLdt : tblFrame ≠ cpu.ldtrFrame := fun h => hNotDesc (Or.inr (Or.inl h))
  have hneIdt : tblFrame ≠ cpu.idtrFrame := fun h => hNotDesc (Or.inr (Or.inr h))
  have hgdt : cpu'.gdt = cpu.gdt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.gdtrFrame tblFrame cpu.gdtrLen wordIdx val hneGdt
  have hldt : cpu'.ldt = cpu.ldt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.ldtrFrame tblFrame cpu.ldtrLen wordIdx val hneLdt
  have hidt : cpu'.idt = cpu.idt :=
    readTable_preserved_by_non_frame_write cpu.mem cpu.idtrFrame tblFrame cpu.idtrLen wordIdx val hneIdt
  -- Step 1: Every user-writable walk in `cpu'.mem` already succeeded in `cpu.mem`.
  have hwalk_old : ∀ va pf,
      hwWalk cpu.pagingMode (toPhysMem cpu'.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf →
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf := by
    intro va pf hwalk'
    cases hm : cpu.pagingMode with
    | legacy32 =>
      rw [hm] at hwalk' hNotLeaf
      simp only [ZeroedTableWordSafe, hm] at hSafe
      set va32 := BitVec.ofNat 32 va.toNat
      set pdIdx := (va32 >>> 22).toNat
      set ptIdx := ((va32 >>> 12) &&& 0x3FF#32).toNat
      simp only [hwWalk] at hwalk'
      rw [walkLegacy_eq] at hwalk'; dsimp only [toPhysMem] at hwalk'
      change Option.map Prod.fst (if (!checkPerm32 (readUnified32 cpu'.mem cpu.cr3 pdIdx) (userWrite cpu)) = true then none
        else if (!checkPerm32 (readUnified32 cpu'.mem (frame32 (readUnified32 cpu'.mem cpu.cr3 pdIdx)) ptIdx) (userWrite cpu)) = true then none
        else some (frame32 (readUnified32 cpu'.mem (frame32 (readUnified32 cpu'.mem cpu.cr3 pdIdx)) ptIdx), BitVec.setWidth 12 va32)) = some pf at hwalk'
      by_cases hpde : checkPerm32 (readUnified32 cpu'.mem cpu.cr3 pdIdx) (userWrite cpu) = true
      · simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
        by_cases hhit : cpu.cr3 = tblFrame ∧ pdIdx / 2 = wordIdx
        · rcases hhit with ⟨hcr3_eq, hw_eq⟩
          have hpde_val : readUnified32 cpu'.mem cpu.cr3 pdIdx =
              (if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32)) := by
            simp [readUnified32, cpu', writeUnifiedMem, hcr3_eq, hw_eq]
          rw [hpde_val] at hpde hwalk'
          have hpres : ((if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32)) &&& 1#32) ≠ 0#32 :=
            checkPerm32_present _ _ hpde
          have hmem : (if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32)) ∈
              [BitVec.setWidth 32 val, BitVec.setWidth 32 (val >>> 32)] := by
            split <;> simp
          obtain ⟨hne_tbl, hzero, _⟩ := hSafe _ hmem hpres
          have hzero' : ∀ i, cpu'.mem (frame32 (if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32))) i = 0#64 := by
            intro i
            rw [show cpu'.mem _ i = cpu.mem _ i from writeUnifiedMem_ne cpu.mem tblFrame _ wordIdx i val hne_tbl]
            exact hzero i
          have hpte0 : readUnified32 cpu'.mem (frame32 (if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32))) ptIdx = 0#32 :=
            readUnified32_of_zero_frame cpu'.mem _ ptIdx hzero'
          rw [hpte0] at hwalk'
          simp [checkPerm32, userWrite] at hwalk'
        · have hpde_eq : readUnified32 cpu'.mem cpu.cr3 pdIdx = readUnified32 cpu.mem cpu.cr3 pdIdx := by
            simp only [readUnified32, cpu', writeUnifiedMem, hhit, ↓reduceIte]
          rw [hpde_eq] at hpde hwalk'
          have hpres : (readUnified32 cpu.mem cpu.cr3 pdIdx &&& 1#32) ≠ 0#32 :=
            checkPerm32_present _ _ hpde
          have hpt_ne : frame32 (readUnified32 cpu.mem cpu.cr3 pdIdx) ≠ tblFrame :=
            fun heq => hNotLeaf ⟨pdIdx, hpres, heq.symm⟩
          have hpte_eq : readUnified32 cpu'.mem (frame32 (readUnified32 cpu.mem cpu.cr3 pdIdx)) ptIdx =
              readUnified32 cpu.mem (frame32 (readUnified32 cpu.mem cpu.cr3 pdIdx)) ptIdx :=
            readUnified32_ne cpu.mem tblFrame _ wordIdx ptIdx val hpt_ne
          rw [hpte_eq] at hwalk'
          simp only [hwWalk]; repeat rw [walkLegacy_eq]; dsimp only [toPhysMem]
          change Option.map Prod.fst (if (!checkPerm32 (readUnified32 cpu.mem cpu.cr3 pdIdx) (userWrite cpu)) = true then none
            else if (!checkPerm32 (readUnified32 cpu.mem (frame32 (readUnified32 cpu.mem cpu.cr3 pdIdx)) ptIdx) (userWrite cpu)) = true then none
            else some (frame32 (readUnified32 cpu.mem (frame32 (readUnified32 cpu.mem cpu.cr3 pdIdx)) ptIdx), BitVec.setWidth 12 va32)) = some pf
          simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          exact hwalk'
      · simp only [hpde, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
    | pae32 =>
      rw [hm] at hwalk' hNotLeaf
      simp only [ZeroedTableWordSafe, hm] at hSafe
      set va32 := BitVec.ofNat 32 va.toNat
      have hlt : (va32 >>> 30).toNat < 4 := by
        have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
        simpa [BitVec.lt_def] using this
      set pdpte := cpu.paePdpt ⟨(va32 >>> 30).toNat, hlt⟩
      set pdIdx := ((va32 >>> 21) &&& 0x1FF#32).toNat
      set ptIdx := ((va32 >>> 12) &&& 0x1FF#32).toNat
      simp only [hwWalk] at hwalk'
      rw [walkPae_eq] at hwalk'; dsimp only [toPhysMem] at hwalk'
      change Option.map Prod.fst (if (!checkPaePdpte pdpte) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 pdpte) pdIdx) (userWrite cpu)) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 (cpu'.mem (frame64 pdpte) pdIdx)) ptIdx) (userWrite cpu)) = true then none
        else some (frame64 (cpu'.mem (frame64 (cpu'.mem (frame64 pdpte) pdIdx)) ptIdx), BitVec.setWidth 12 va32)) = some pf at hwalk'
      by_cases hpdpt : checkPaePdpte pdpte = true
      · simp only [hpdpt, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
        by_cases hpde : checkPerm64 (cpu'.mem (frame64 pdpte) pdIdx) (userWrite cpu) = true
        · simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
          by_cases hhit : frame64 pdpte = tblFrame ∧ pdIdx = wordIdx
          · rcases hhit with ⟨hpd_eq, hw_eq⟩
            have hpde_val : cpu'.mem (frame64 pdpte) pdIdx = val := by
              simp [cpu', writeUnifiedMem, hpd_eq, hw_eq]
            rw [hpde_val] at hpde hwalk'
            obtain ⟨hne_tbl, hzero, _⟩ := hSafe (checkPerm64_present _ _ hpde)
            have hpte0 : cpu'.mem (frame64 val) ptIdx = 0#64 := by
              rw [show cpu'.mem (frame64 val) ptIdx = cpu.mem (frame64 val) ptIdx from
                writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx ptIdx val hne_tbl]
              exact hzero ptIdx
            rw [hpte0] at hwalk'
            simp [checkPerm64, userWrite] at hwalk'
          · have hpde_eq : cpu'.mem (frame64 pdpte) pdIdx = cpu.mem (frame64 pdpte) pdIdx := by
              simp only [cpu', writeUnifiedMem, hhit, ↓reduceIte]
            rw [hpde_eq] at hpde hwalk'
            have hpres : (cpu.mem (frame64 pdpte) pdIdx &&& 1#64) ≠ 0#64 :=
              checkPerm64_present _ _ hpde
            have hpt_ne : frame64 (cpu.mem (frame64 pdpte) pdIdx) ≠ tblFrame :=
              fun heq => hNotLeaf ⟨⟨(va32 >>> 30).toNat, hlt⟩, pdIdx, hpdpt, hpres, heq.symm⟩
            have hpte_eq : cpu'.mem (frame64 (cpu.mem (frame64 pdpte) pdIdx)) ptIdx =
                cpu.mem (frame64 (cpu.mem (frame64 pdpte) pdIdx)) ptIdx :=
              writeUnifiedMem_ne cpu.mem tblFrame _ wordIdx ptIdx val hpt_ne
            rw [hpte_eq] at hwalk'
            simp only [hwWalk]; repeat rw [walkPae_eq]; dsimp only [toPhysMem]
            change Option.map Prod.fst (if (!checkPaePdpte pdpte) = true then none
              else if (!checkPerm64 (cpu.mem (frame64 pdpte) pdIdx) (userWrite cpu)) = true then none
              else if (!checkPerm64 (cpu.mem (frame64 (cpu.mem (frame64 pdpte) pdIdx)) ptIdx) (userWrite cpu)) = true then none
              else some (frame64 (cpu.mem (frame64 (cpu.mem (frame64 pdpte) pdIdx)) ptIdx), BitVec.setWidth 12 va32)) = some pf
            simp only [hpdpt, hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            exact hwalk'
        · simp only [hpde, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
      · simp only [hpdpt, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
    | long64 =>
      rw [hm] at hwalk' hNotLeaf
      simp only [ZeroedTableWordSafe, hm] at hSafe
      set i0 := ((va >>> 39) &&& 0x1FF#64).toNat
      set i1 := ((va >>> 30) &&& 0x1FF#64).toNat
      set i2 := ((va >>> 21) &&& 0x1FF#64).toNat
      set i3 := ((va >>> 12) &&& 0x1FF#64).toNat
      simp only [hwWalk] at hwalk'
      rw [walkLong4_eq] at hwalk'; dsimp only [toPhysMem] at hwalk'
      change Option.map Prod.fst (if (!checkPerm64 (cpu'.mem cpu.cr3 i0) (userWrite cpu)) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 (cpu'.mem cpu.cr3 i0)) i1) (userWrite cpu)) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 (cpu'.mem (frame64 (cpu'.mem cpu.cr3 i0)) i1)) i2) (userWrite cpu)) = true then none
        else if (!checkPerm64 (cpu'.mem (frame64 (cpu'.mem (frame64 (cpu'.mem (frame64 (cpu'.mem cpu.cr3 i0)) i1)) i2)) i3) (userWrite cpu)) = true then none
        else some (frame64 (cpu'.mem (frame64 (cpu'.mem (frame64 (cpu'.mem (frame64 (cpu'.mem cpu.cr3 i0)) i1)) i2)) i3), BitVec.setWidth 12 va)) = some pf at hwalk'
      by_cases hc0 : checkPerm64 (cpu'.mem cpu.cr3 i0) (userWrite cpu) = true
      · simp only [hc0, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
        by_cases hhit0 : cpu.cr3 = tblFrame ∧ i0 = wordIdx
        · have he0_val : cpu'.mem cpu.cr3 i0 = val := by simp [cpu', writeUnifiedMem, hhit0]
          rw [he0_val] at hc0 hwalk'
          obtain ⟨hne_tbl, hzero, _⟩ := hSafe (checkPerm64_present _ _ hc0)
          have he1_0 : cpu'.mem (frame64 val) i1 = 0#64 := by
            rw [show cpu'.mem (frame64 val) i1 = cpu.mem (frame64 val) i1 from
              writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx i1 val hne_tbl]
            exact hzero i1
          rw [he1_0] at hwalk'; simp [checkPerm64, userWrite] at hwalk'
        · have he0_eq : cpu'.mem cpu.cr3 i0 = cpu.mem cpu.cr3 i0 := by
            simp only [cpu', writeUnifiedMem, hhit0, ↓reduceIte]
          rw [he0_eq] at hc0 hwalk'
          set e0 := cpu.mem cpu.cr3 i0
          have hp0 : (e0 &&& 1#64) ≠ 0#64 := checkPerm64_present _ _ hc0
          by_cases hc1 : checkPerm64 (cpu'.mem (frame64 e0) i1) (userWrite cpu) = true
          · simp only [hc1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
            by_cases hhit1 : frame64 e0 = tblFrame ∧ i1 = wordIdx
            · have he1_val : cpu'.mem (frame64 e0) i1 = val := by simp [cpu', writeUnifiedMem, hhit1]
              rw [he1_val] at hc1 hwalk'
              obtain ⟨hne_tbl, hzero, _⟩ := hSafe (checkPerm64_present _ _ hc1)
              have he2_0 : cpu'.mem (frame64 val) i2 = 0#64 := by
                rw [show cpu'.mem (frame64 val) i2 = cpu.mem (frame64 val) i2 from
                  writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx i2 val hne_tbl]
                exact hzero i2
              rw [he2_0] at hwalk'; simp [checkPerm64, userWrite] at hwalk'
            · have he1_eq : cpu'.mem (frame64 e0) i1 = cpu.mem (frame64 e0) i1 := by
                simp only [cpu', writeUnifiedMem, hhit1, ↓reduceIte]
              rw [he1_eq] at hc1 hwalk'
              set e1 := cpu.mem (frame64 e0) i1
              have hp1 : (e1 &&& 1#64) ≠ 0#64 := checkPerm64_present _ _ hc1
              by_cases hc2 : checkPerm64 (cpu'.mem (frame64 e1) i2) (userWrite cpu) = true
              · simp only [hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hwalk'
                by_cases hhit2 : frame64 e1 = tblFrame ∧ i2 = wordIdx
                · have he2_val : cpu'.mem (frame64 e1) i2 = val := by simp [cpu', writeUnifiedMem, hhit2]
                  rw [he2_val] at hc2 hwalk'
                  obtain ⟨hne_tbl, hzero, _⟩ := hSafe (checkPerm64_present _ _ hc2)
                  have he3_0 : cpu'.mem (frame64 val) i3 = 0#64 := by
                    rw [show cpu'.mem (frame64 val) i3 = cpu.mem (frame64 val) i3 from
                      writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx i3 val hne_tbl]
                    exact hzero i3
                  rw [he3_0] at hwalk'; simp [checkPerm64, userWrite] at hwalk'
                · have he2_eq : cpu'.mem (frame64 e1) i2 = cpu.mem (frame64 e1) i2 := by
                    simp only [cpu', writeUnifiedMem, hhit2, ↓reduceIte]
                  rw [he2_eq] at hc2 hwalk'
                  set e2 := cpu.mem (frame64 e1) i2
                  have hp2 : (e2 &&& 1#64) ≠ 0#64 := checkPerm64_present _ _ hc2
                  have hf3_ne : frame64 e2 ≠ tblFrame :=
                    fun heq => hNotLeaf ⟨i0, i1, i2, hp0, hp1, hp2, heq.symm⟩
                  have he3_eq : cpu'.mem (frame64 e2) i3 = cpu.mem (frame64 e2) i3 :=
                    writeUnifiedMem_ne cpu.mem tblFrame (frame64 e2) wordIdx i3 val hf3_ne
                  rw [he3_eq] at hwalk'
                  simp only [hwWalk]; repeat rw [walkLong4_eq]; dsimp only [toPhysMem]
                  change Option.map Prod.fst (if (!checkPerm64 e0 (userWrite cpu)) = true then none
                    else if (!checkPerm64 e1 (userWrite cpu)) = true then none
                    else if (!checkPerm64 e2 (userWrite cpu)) = true then none
                    else if (!checkPerm64 (cpu.mem (frame64 e2) i3) (userWrite cpu)) = true then none
                    else some (frame64 (cpu.mem (frame64 e2) i3), BitVec.setWidth 12 va)) = some pf
                  simp only [hc0, hc1, hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                  exact hwalk'
              · simp only [hc2, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
          · simp only [hc1, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
      · simp only [hc0, Bool.not_false, ↓reduceIte, Option.map_none, reduceCtorEq] at hwalk'
  -- Step 2: Every PT frame in `cpu'.mem` is either already in `isPtFrame cpu.mem`
  -- or is a freshly installed zeroed child frame (not user-writable in `cpu.mem`).
  have hpt_not_uw : ∀ va pf,
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = some pf →
      ¬ isPtFrame cpu'.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pf := by
    intro va pf hw_old hpt'
    cases hm : cpu.pagingMode with
    | legacy32 =>
      rw [hm] at hpt'
      simp only [ZeroedTableWordSafe, hm] at hSafe
      rcases hpt' with rfl | ⟨pdIdx, hpres, rfl⟩
      · exact hinv.pt_frames_protected va cpu.cr3 hw_old (by rw [hm]; exact Or.inl rfl)
      · by_cases hhit : cpu.cr3 = tblFrame ∧ pdIdx / 2 = wordIdx
        · have he_val : readUnified32 cpu'.mem cpu.cr3 pdIdx =
              (if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32)) := by
            simp [readUnified32, cpu', writeUnifiedMem, hhit]
          rw [he_val] at hpres
          have hmem : (if pdIdx % 2 == 0 then BitVec.setWidth 32 val else BitVec.setWidth 32 (val >>> 32)) ∈
              [BitVec.setWidth 32 val, BitVec.setWidth 32 (val >>> 32)] := by
            split <;> simp
          have hnuw := (hSafe _ hmem hpres).2.2 va
          rw [he_val] at hw_old
          exact hnuw (by rwa [← hm])
        · have he_eq : readUnified32 cpu'.mem cpu.cr3 pdIdx = readUnified32 cpu.mem cpu.cr3 pdIdx := by
            simp only [readUnified32, cpu', writeUnifiedMem, hhit, ↓reduceIte]
          rw [he_eq] at hpres hw_old
          exact hinv.pt_frames_protected va _ hw_old (by rw [hm]; exact Or.inr ⟨pdIdx, hpres, rfl⟩)
    | pae32 =>
      rw [hm] at hpt'
      simp only [ZeroedTableWordSafe, hm] at hSafe
      rcases hpt' with ⟨i, hi, rfl⟩ | ⟨i, pdIdx, hi, hpres, rfl⟩
      · exact hinv.pt_frames_protected va _ hw_old (by rw [hm]; exact Or.inl ⟨i, hi, rfl⟩)
      · by_cases hhit : frame64 (cpu.paePdpt i) = tblFrame ∧ pdIdx = wordIdx
        · have he_val : cpu'.mem (frame64 (cpu.paePdpt i)) pdIdx = val := by
            simp [cpu', writeUnifiedMem, hhit]
          rw [he_val] at hpres hw_old
          exact (hSafe hpres).2.2 va (by rwa [← hm])
        · have he_eq : cpu'.mem (frame64 (cpu.paePdpt i)) pdIdx = cpu.mem (frame64 (cpu.paePdpt i)) pdIdx := by
            simp only [cpu', writeUnifiedMem, hhit, ↓reduceIte]
          rw [he_eq] at hpres hw_old
          exact hinv.pt_frames_protected va _ hw_old (by rw [hm]; exact Or.inr ⟨i, pdIdx, hi, hpres, rfl⟩)
    | long64 =>
      rw [hm] at hpt'
      simp only [ZeroedTableWordSafe, hm] at hSafe
      rcases hpt' with rfl | ⟨i0, hp0, rfl⟩ | ⟨i0, i1, hp0, hp1, rfl⟩ | ⟨i0, i1, i2, hp0, hp1, hp2, rfl⟩
      · exact hinv.pt_frames_protected va cpu.cr3 hw_old (by rw [hm]; exact Or.inl rfl)
      · by_cases hhit0 : cpu.cr3 = tblFrame ∧ i0 = wordIdx
        · have hv : cpu'.mem cpu.cr3 i0 = val := by simp [cpu', writeUnifiedMem, hhit0]
          rw [hv] at hp0 hw_old
          exact (hSafe hp0).2.2 va (by rwa [← hm])
        · have he : cpu'.mem cpu.cr3 i0 = cpu.mem cpu.cr3 i0 := by simp only [cpu', writeUnifiedMem, hhit0, ↓reduceIte]
          rw [he] at hp0 hw_old
          exact hinv.pt_frames_protected va _ hw_old (by rw [hm]; exact Or.inr (Or.inl ⟨i0, hp0, rfl⟩))
      · by_cases hhit0 : cpu.cr3 = tblFrame ∧ i0 = wordIdx
        · have hv : cpu'.mem cpu.cr3 i0 = val := by simp [cpu', writeUnifiedMem, hhit0]
          rw [hv] at hp0 hp1
          obtain ⟨hne_tbl, hzero, _⟩ := hSafe hp0
          have h0 : cpu'.mem (frame64 val) i1 = 0#64 := by
            rw [show cpu'.mem (frame64 val) i1 = cpu.mem (frame64 val) i1 from
              writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx i1 val hne_tbl]
            exact hzero i1
          simp [h0] at hp1
        · have he0 : cpu'.mem cpu.cr3 i0 = cpu.mem cpu.cr3 i0 := by simp only [cpu', writeUnifiedMem, hhit0, ↓reduceIte]
          rw [he0] at hp0 hp1 hw_old
          by_cases hhit1 : frame64 (cpu.mem cpu.cr3 i0) = tblFrame ∧ i1 = wordIdx
          · have hv : cpu'.mem (frame64 (cpu.mem cpu.cr3 i0)) i1 = val := by simp [cpu', writeUnifiedMem, hhit1]
            rw [hv] at hp1 hw_old
            exact (hSafe hp1).2.2 va (by rwa [← hm])
          · have he1 : cpu'.mem (frame64 (cpu.mem cpu.cr3 i0)) i1 = cpu.mem (frame64 (cpu.mem cpu.cr3 i0)) i1 := by
              simp only [cpu', writeUnifiedMem, hhit1, ↓reduceIte]
            rw [he1] at hp1 hw_old
            exact hinv.pt_frames_protected va _ hw_old (by rw [hm]; exact Or.inr (Or.inr (Or.inl ⟨i0, i1, hp0, hp1, rfl⟩)))
      · by_cases hhit0 : cpu.cr3 = tblFrame ∧ i0 = wordIdx
        · have hv : cpu'.mem cpu.cr3 i0 = val := by simp [cpu', writeUnifiedMem, hhit0]
          rw [hv] at hp0 hp1
          obtain ⟨hne_tbl, hzero, _⟩ := hSafe hp0
          have h0 : cpu'.mem (frame64 val) i1 = 0#64 := by
            rw [show cpu'.mem (frame64 val) i1 = cpu.mem (frame64 val) i1 from
              writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx i1 val hne_tbl]
            exact hzero i1
          simp [h0] at hp1
        · have he0 : cpu'.mem cpu.cr3 i0 = cpu.mem cpu.cr3 i0 := by simp only [cpu', writeUnifiedMem, hhit0, ↓reduceIte]
          rw [he0] at hp0 hp1 hp2 hw_old
          by_cases hhit1 : frame64 (cpu.mem cpu.cr3 i0) = tblFrame ∧ i1 = wordIdx
          · have hv : cpu'.mem (frame64 (cpu.mem cpu.cr3 i0)) i1 = val := by simp [cpu', writeUnifiedMem, hhit1]
            rw [hv] at hp1 hp2
            obtain ⟨hne_tbl, hzero, _⟩ := hSafe hp1
            have h0 : cpu'.mem (frame64 val) i2 = 0#64 := by
              rw [show cpu'.mem (frame64 val) i2 = cpu.mem (frame64 val) i2 from
                writeUnifiedMem_ne cpu.mem tblFrame (frame64 val) wordIdx i2 val hne_tbl]
              exact hzero i2
            simp [h0] at hp2
          · have he1 : cpu'.mem (frame64 (cpu.mem cpu.cr3 i0)) i1 = cpu.mem (frame64 (cpu.mem cpu.cr3 i0)) i1 := by
              simp only [cpu', writeUnifiedMem, hhit1, ↓reduceIte]
            rw [he1] at hp1 hp2 hw_old
            by_cases hhit2 : frame64 (cpu.mem (frame64 (cpu.mem cpu.cr3 i0)) i1) = tblFrame ∧ i2 = wordIdx
            · have hv : cpu'.mem (frame64 (cpu.mem (frame64 (cpu.mem cpu.cr3 i0)) i1)) i2 = val := by
                simp [cpu', writeUnifiedMem, hhit2]
              rw [hv] at hp2 hw_old
              exact (hSafe hp2).2.2 va (by rwa [← hm])
            · have he2 : cpu'.mem (frame64 (cpu.mem (frame64 (cpu.mem cpu.cr3 i0)) i1)) i2 =
                  cpu.mem (frame64 (cpu.mem (frame64 (cpu.mem cpu.cr3 i0)) i1)) i2 := by
                simp only [cpu', writeUnifiedMem, hhit2, ↓reduceIte]
              rw [he2] at hp2 hw_old
              exact hinv.pt_frames_protected va _ hw_old
                (by rw [hm]; exact Or.inr (Or.inr (Or.inr ⟨i0, i1, i2, hp0, hp1, hp2, rfl⟩)))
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
    kernel_mem_protected := fun va pf hw => hinv.kernel_mem_protected va pf (hwalk_old va pf hw)
    pt_frames_protected := fun va pf hw => hpt_not_uw va pf (hwalk_old va pf hw)
    desc_frames_protected := fun va pf hw => hinv.desc_frames_protected va pf (hwalk_old va pf hw)
  }, hidt⟩

-- ============================================================================
-- 4. Composed Ring-0 Paging Effects + `guest_exit_core`
-- ============================================================================

/-- One memory or page-table effect performed by Ring 0's paging path
    (`#PF` demand paging, COW privatization, kernel/heap mappings, fork/teardown). -/
inductive PagingEffect where
  /-- Standard Ring-0 data or checked user store (from `Ring0Trap`). -/
  | data (eff : Ring0Effect)
  /-- Write a 64-bit word (1 64-bit PTE or 2 32-bit PTEs) into a leaf PT frame. -/
  | leafPteWrite (ptFrame : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
  /-- Clear a non-leaf entry (`0`) or install a fresh zeroed child page table. -/
  | zeroedTableWrite (tblFrame : BitVec 64) (wordIdx : Nat) (val : BitVec 64)

/-- State after one `PagingEffect`. -/
def applyPagingEffect (cpu : UnifiedCpuState) : PagingEffect → UnifiedCpuState
  | .data eff => applyEffect cpu eff
  | .leafPteWrite ptFrame wordIdx val =>
    { cpu with mem := writeUnifiedMem cpu.mem ptFrame wordIdx val }
  | .zeroedTableWrite tblFrame wordIdx val =>
    { cpu with mem := writeUnifiedMem cpu.mem tblFrame wordIdx val }

/-- Side condition ensuring one `PagingEffect` preserves `UnifiedRing3Inv`. -/
def PagingEffectAllowed (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop) :
    PagingEffect → Prop
  | .data eff => EffectAllowed cpu eff
  | .leafPteWrite ptFrame _ val =>
    ¬ isNonLeafPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt ptFrame ∧
    ¬ isDescFrame cpu ptFrame ∧
    LeafWordSafe cpu kernelFrames val
  | .zeroedTableWrite tblFrame _ val =>
    ¬ isLeafPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt tblFrame ∧
    ¬ isDescFrame cpu tblFrame ∧
    ZeroedTableWordSafe cpu tblFrame val

/-- Apply a sequence of `PagingEffect`s in order. -/
def applyPagingEffects : UnifiedCpuState → List PagingEffect → UnifiedCpuState
  | cpu, [] => cpu
  | cpu, e :: rest => applyPagingEffects (applyPagingEffect cpu e) rest

/-- Every effect in the sequence is allowed in the state it executes in. -/
def PagingEffectsAllowed (kernelFrames : BitVec 64 → Prop) :
    UnifiedCpuState → List PagingEffect → Prop
  | _, [] => True
  | cpu, e :: rest =>
    PagingEffectAllowed cpu kernelFrames e ∧
    PagingEffectsAllowed kernelFrames (applyPagingEffect cpu e) rest

theorem paging_effect_preserves
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (e : PagingEffect) (hallowed : PagingEffectAllowed cpu kernelFrames e) :
    UnifiedRing3Inv (applyPagingEffect cpu e) kernelFrames vectorBase kernelCs userIntSel ∧
    (applyPagingEffect cpu e).idt = cpu.idt := by
  cases e with
  | data eff =>
    exact effect_preserves cpu kernelFrames vectorBase kernelCs userIntSel hinv eff hallowed
  | leafPteWrite ptFrame wordIdx val =>
    exact leaf_pte_write_preserves_inv cpu kernelFrames vectorBase kernelCs userIntSel hinv
      ptFrame wordIdx val hallowed.1 hallowed.2.1 hallowed.2.2
  | zeroedTableWrite tblFrame wordIdx val =>
    exact zeroed_table_write_preserves_inv cpu kernelFrames vectorBase kernelCs userIntSel hinv
      tblFrame wordIdx val hallowed.1 hallowed.2.1 hallowed.2.2

theorem paging_effects_preserve
    (kernelFrames : BitVec 64 → Prop) (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16) :
    ∀ (effs : List PagingEffect) (cpu : UnifiedCpuState),
      UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel →
      PagingEffectsAllowed kernelFrames cpu effs →
      UnifiedRing3Inv (applyPagingEffects cpu effs) kernelFrames vectorBase kernelCs userIntSel ∧
      (applyPagingEffects cpu effs).idt = cpu.idt
  | [], cpu, hinv, _ => ⟨hinv, rfl⟩
  | e :: rest, cpu, hinv, ⟨he, hrest⟩ => by
    have h1 := paging_effect_preserves cpu kernelFrames vectorBase kernelCs userIntSel hinv e he
    have h2 := paging_effects_preserve kernelFrames vectorBase kernelCs userIntSel rest
      (applyPagingEffect cpu e) h1.1 hrest
    exact ⟨h2.1, h2.2.trans h1.2⟩

/-- Ring 0's `iret` back to ring 3 from any state that already satisfies the
    invariant (whatever ring 0 changed to get there): `guest_exit_core`
    admits the frame, so the resumed state satisfies it too. -/
theorem ring0_exit_preserves_inv
    (hef : EflagsDefs)
    (cpu mid : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hm : UnifiedRing3Inv mid kernelFrames vectorBase kernelCs userIntSel)
    (hidt : mid.idt = cpu.idt)
    (cs rflags : Std.U64) (hardware_vif : Bool) (rf' : Std.U64)
    (hexit : arch_x86_core.descriptors.guest_exit_core cs rflags hardware_vif = ok (some rf')) :
    let cpu' := guestExit mid (cs.bv.setWidth 16) rf'.bv
    UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧ cpu'.idt = cpu.idt := by
  intro cpu'
  have hspec := guest_exit_core_spec hef cs rflags hardware_vif
  rw [hexit, WP.spec_ok] at hspec
  obtain ⟨_, hiopl, hif⟩ := hspec rf' rfl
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
  }, hidt⟩

/-- **Ring-0 paging isolation (all 3 paging modes)**:
    Any sequence of allowed data stores, user stores, and leaf PTE writes
    followed by `arch_x86_core.descriptors.guest_exit_core` preserves `UnifiedRing3Inv`
    and the IDT. -/
theorem ring0_paging_preserves_inv
    (hef : EflagsDefs)
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (effs : List PagingEffect) (hallowed : PagingEffectsAllowed kernelFrames cpu effs)
    (cs rflags : Std.U64) (hardware_vif : Bool) (rf' : Std.U64)
    (hexit : arch_x86_core.descriptors.guest_exit_core cs rflags hardware_vif = ok (some rf')) :
    let cpu' := guestExit (applyPagingEffects cpu effs) (cs.bv.setWidth 16) rf'.bv
    UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧ cpu'.idt = cpu.idt := by
  intro cpu'
  have hmid := paging_effects_preserve kernelFrames vectorBase kernelCs userIntSel effs cpu hinv hallowed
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

end X86.PagingIsolation
