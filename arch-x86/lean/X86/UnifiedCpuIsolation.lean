import X86.PageWalk
import X86.IntelCpu
import X86.Ring3Isolation

/-!
# Unified Single-Memory x86-64 Ring-3 Isolation (`UnifiedCpuIsolation`)

Eliminates the split-memory assumption (`phys` vs. `ram` and out-of-band `List` descriptor
tables) from `IntelCpu.lean`.

In `UnifiedCpuState`:
  1. There is **ONE** physical memory `mem : BitVec 64 → Nat → BitVec 64` (physical frame →
     64-bit word index → 64-bit word).
  2. **Page tables** (`cr3`, PML4, PDPT, PD, PT) are read directly from `mem` via `toPhysMem mem`.
  3. **Descriptor tables** (GDT, LDT, IDT) are read directly from `mem` at `gdtrFrame`,
     `ldtrFrame`, and `idtrFrame` via `readTable`.
  4. **Ring-3 `memWrite va wordIdx val`** walks the page tables in `mem` and writes `val`
     directly into `mem pframe wordIdx` — the **exact same physical memory**.

Self-modification of page tables or descriptor tables is **NOT ruled out by types**;
instead, we **prove** inductively from `UnifiedRing3Inv` that:
  - `hwWalk_preserved_by_non_pt_write` & `isPtFrame_preserved_by_non_pt_write`:
    writing any frame not in `isPtFrame` leaves all page walks and the set of active
    page-table frames unchanged across all 3 paging modes (`legacy32`, `pae32`, `long64`).
  - `readTable_preserved_by_non_frame_write`:
    writing any frame distinct from `gdtrFrame`/`ldtrFrame`/`idtrFrame` leaves the GDT,
    LDT, and IDT bitwise unchanged.
  - `unified_ring3_step_safe` & `unified_ring3_trace_safe`:
    over ANY finite sequence of Ring-3 instructions, Ring 3 never escapes, preserves
    `UnifiedRing3Inv`, never modifies ANY page-table frame or `hwWalk` translation,
    never modifies ANY GDT/LDT/IDT frame, and never modifies ANY kernel frame.
  - `unifiedRing3Inv_inhabited`:
    unconditional non-vacuity witness (0 hypotheses, 0 `sorry`) where page tables, GDT,
    LDT, IDT, kernel memory, and writable user memory ALL reside in the same `mem`,
    demonstrating both a real Ring-3 write mutating user memory and a `#PF` trap on
    protected addresses.
-/

namespace X86.UnifiedCpuIsolation

open X86.PageWalk X86.IntelCpu X86.Ring3Isolation

-- ============================================================================
-- 1. Single Unified Physical Memory & In-Memory Table Views
-- ============================================================================

/-- Unified 64-bit-word-addressed physical memory: `frame → wordIdx → BitVec 64`. -/
abbrev UnifiedMem := BitVec 64 → Nat → BitVec 64

/-- Write a single 64-bit word into unified physical memory at `(pframe, wordIdx)`. -/
def writeUnifiedMem (mem : UnifiedMem) (pframe : BitVec 64) (wordIdx : Nat) (val : BitVec 64) :
    UnifiedMem :=
  fun f idx => if f = pframe ∧ idx = wordIdx then val else mem f idx

/-- Read a 32-bit PTE at `(frame, idx)` from `UnifiedMem` (low/high 32 bits of `idx / 2`). -/
def readUnified32 (mem : UnifiedMem) (frame : BitVec 64) (idx : Nat) : BitVec 32 :=
  let w := mem frame (idx / 2)
  if idx % 2 == 0 then BitVec.setWidth 32 w else BitVec.setWidth 32 (w >>> 32)

/-- Hardware page-walker view of the **same** unified physical memory `mem`. -/
def toPhysMem (mem : UnifiedMem) : PhysMem where
  read32 := readUnified32 mem
  read64 := mem

/-- Read an in-memory descriptor table (GDT, LDT, or IDT) of `len` 64-bit entries
    directly out of `UnifiedMem` starting at physical frame `baseFrame`. -/
def readTable (mem : UnifiedMem) (baseFrame : BitVec 64) (len : Nat) : List (BitVec 64) :=
  List.ofFn (fun i : Fin len => mem baseFrame i.val)

theorem readTable_preserved_by_non_frame_write
    (mem : UnifiedMem) (baseFrame pframe : BitVec 64) (len wordIdx : Nat) (val : BitVec 64)
    (hne : pframe ≠ baseFrame) :
    readTable (writeUnifiedMem mem pframe wordIdx val) baseFrame len =
    readTable mem baseFrame len := by
  unfold readTable writeUnifiedMem
  congr 1; funext i
  simp [Ne.symm hne]

-- ============================================================================
-- 2. Exact Set of Active Page-Table Frames & Frame-Locality Theorems
-- ============================================================================

/-- A physical frame `f` is an **active page-table frame** in `mem` for `(mode, cr3, paePdpt)`
    iff it is a root or reachable intermediate page-table frame read by `hwWalk`. -/
def isPtFrame (mem : UnifiedMem) (mode : PagingMode) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (f : BitVec 64) : Prop :=
  match mode with
  | .legacy32 =>
    f = cr3 ∨
    ∃ pdIdx, (readUnified32 mem cr3 pdIdx &&& 1#32) ≠ 0#32 ∧
      f = frame32 (readUnified32 mem cr3 pdIdx)
  | .pae32 =>
    (∃ i : Fin 4, checkPaePdpte (paePdpt i) = true ∧ f = frame64 (paePdpt i)) ∨
    (∃ (i : Fin 4) (pdIdx : Nat),
      checkPaePdpte (paePdpt i) = true ∧
      let pdFrame := frame64 (paePdpt i)
      (mem pdFrame pdIdx &&& 1#64) ≠ 0#64 ∧
      f = frame64 (mem pdFrame pdIdx))
  | .long64 =>
    f = cr3 ∨
    (∃ i0, (mem cr3 i0 &&& 1#64) ≠ 0#64 ∧ f = frame64 (mem cr3 i0)) ∨
    (∃ i0 i1,
      (mem cr3 i0 &&& 1#64) ≠ 0#64 ∧
      let f1 := frame64 (mem cr3 i0)
      (mem f1 i1 &&& 1#64) ≠ 0#64 ∧
      f = frame64 (mem f1 i1)) ∨
    (∃ i0 i1 i2,
      (mem cr3 i0 &&& 1#64) ≠ 0#64 ∧
      let f1 := frame64 (mem cr3 i0)
      (mem f1 i1 &&& 1#64) ≠ 0#64 ∧
      let f2 := frame64 (mem f1 i1)
      (mem f2 i2 &&& 1#64) ≠ 0#64 ∧
      f = frame64 (mem f2 i2))

private theorem checkPerm32_implies_present (raw : BitVec 32) (acc : PageWalk.Access)
    (h : checkPerm32 raw acc = true) : (raw &&& 1#32) ≠ 0#32 := by
  unfold checkPerm32 at h
  intro h0
  simp [h0] at h

private theorem checkPerm64_implies_present (raw : BitVec 64) (acc : PageWalk.Access)
    (h : checkPerm64 raw acc = true) : (raw &&& 1#64) ≠ 0#64 := by
  unfold checkPerm64 at h
  intro h0
  simp [h0] at h

private theorem writeUnifiedMem_ne_frame (mem : UnifiedMem) (pframe f : BitVec 64)
    (wordIdx idx : Nat) (val : BitVec 64) (hne : f ≠ pframe) :
    writeUnifiedMem mem pframe wordIdx val f idx = mem f idx := by
  simp [writeUnifiedMem, hne]

private theorem readUnified32_ne_frame (mem : UnifiedMem) (pframe f : BitVec 64)
    (wordIdx idx : Nat) (val : BitVec 64) (hne : f ≠ pframe) :
    readUnified32 (writeUnifiedMem mem pframe wordIdx val) f idx = readUnified32 mem f idx := by
  simp [readUnified32, writeUnifiedMem, hne]

private theorem walkLegacy_eq_of_mem_eq (m1 m2 : PhysMem) (cr3 : BitVec 64)
    (va32 : BitVec 32) (acc : PageWalk.Access)
    (h1 : m1.read32 cr3 (va32 >>> 22).toNat = m2.read32 cr3 (va32 >>> 22).toNat)
    (h2 : ∀ pde, m2.read32 cr3 (va32 >>> 22).toNat = pde → checkPerm32 pde acc = true →
      m1.read32 (frame32 pde) ((va32 >>> 12) &&& 0x3FF#32).toNat =
      m2.read32 (frame32 pde) ((va32 >>> 12) &&& 0x3FF#32).toNat) :
    walkLegacy m1 cr3 va32 acc = walkLegacy m2 cr3 va32 acc := by
  repeat rw [walkLegacy_eq]; dsimp only
  rw [h1]
  by_cases hpde : checkPerm32 (m2.read32 cr3 (va32 >>> 22).toNat) acc = true
  · simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [h2 _ rfl hpde]
  · simp only [hpde, Bool.not_false, ↓reduceIte]

private theorem walkLong4_eq_of_mem_eq (m1 m2 : PhysMem) (cr3 : BitVec 64)
    (va : BitVec 64) (acc : PageWalk.Access)
    (h0 : m1.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat =
          m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat)
    (h1 : ∀ e0, m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat = e0 → checkPerm64 e0 acc = true →
      m1.read64 (frame64 e0) ((va >>> 30) &&& 0x1FF#64).toNat =
      m2.read64 (frame64 e0) ((va >>> 30) &&& 0x1FF#64).toNat)
    (h2 : ∀ e0 e1, m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat = e0 → checkPerm64 e0 acc = true →
      m2.read64 (frame64 e0) ((va >>> 30) &&& 0x1FF#64).toNat = e1 → checkPerm64 e1 acc = true →
      m1.read64 (frame64 e1) ((va >>> 21) &&& 0x1FF#64).toNat =
      m2.read64 (frame64 e1) ((va >>> 21) &&& 0x1FF#64).toNat)
    (h3 : ∀ e0 e1 e2, m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat = e0 → checkPerm64 e0 acc = true →
      m2.read64 (frame64 e0) ((va >>> 30) &&& 0x1FF#64).toNat = e1 → checkPerm64 e1 acc = true →
      m2.read64 (frame64 e1) ((va >>> 21) &&& 0x1FF#64).toNat = e2 → checkPerm64 e2 acc = true →
      m1.read64 (frame64 e2) ((va >>> 12) &&& 0x1FF#64).toNat =
      m2.read64 (frame64 e2) ((va >>> 12) &&& 0x1FF#64).toNat) :
    walkLong4 m1 cr3 va acc = walkLong4 m2 cr3 va acc := by
  repeat rw [walkLong4_eq]; dsimp only
  rw [h0]
  by_cases hc0 : checkPerm64 (m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat) acc = true
  · simp only [hc0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [h1 _ rfl hc0]
    by_cases hc1 : checkPerm64 (m2.read64 (frame64 (m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat))
        ((va >>> 30) &&& 0x1FF#64).toNat) acc = true
    · simp only [hc1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [h2 _ _ rfl hc0 rfl hc1]
      by_cases hc2 : checkPerm64 (m2.read64 (frame64 (m2.read64 (frame64 (m2.read64 cr3 ((va >>> 39) &&& 0x1FF#64).toNat))
          ((va >>> 30) &&& 0x1FF#64).toNat)) ((va >>> 21) &&& 0x1FF#64).toNat) acc = true
      · simp only [hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [h3 _ _ _ rfl hc0 rfl hc1 rfl hc2]
      · simp only [hc2, Bool.not_false, ↓reduceIte]
    · simp only [hc1, Bool.not_false, ↓reduceIte]
  · simp only [hc0, Bool.not_false, ↓reduceIte]

private theorem walkPae_eq_of_mem_eq (m1 m2 : PhysMem) (paePdpt : Fin 4 → BitVec 64)
    (va32 : BitVec 32) (acc : PageWalk.Access)
    (h1 : ∀ i : Fin 4, checkPaePdpte (paePdpt i) = true →
      m1.read64 (frame64 (paePdpt i)) ((va32 >>> 21) &&& 0x1FF#32).toNat =
      m2.read64 (frame64 (paePdpt i)) ((va32 >>> 21) &&& 0x1FF#32).toNat)
    (h2 : ∀ (i : Fin 4) (pde : BitVec 64), checkPaePdpte (paePdpt i) = true →
      m2.read64 (frame64 (paePdpt i)) ((va32 >>> 21) &&& 0x1FF#32).toNat = pde →
      checkPerm64 pde acc = true →
      m1.read64 (frame64 pde) ((va32 >>> 12) &&& 0x1FF#32).toNat =
      m2.read64 (frame64 pde) ((va32 >>> 12) &&& 0x1FF#32).toNat) :
    walkPae m1 paePdpt va32 acc = walkPae m2 paePdpt va32 acc := by
  repeat rw [walkPae_eq]
  have hlt : (va32 >>> 30).toNat < 4 := by
    have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
    simpa [BitVec.lt_def] using this
  by_cases hi : checkPaePdpte (paePdpt ⟨(va32 >>> 30).toNat, hlt⟩) = true
  · simp only [hi, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [h1 ⟨(va32 >>> 30).toNat, hlt⟩ hi]
    by_cases hpde : checkPerm64 (m2.read64 (frame64 (paePdpt ⟨(va32 >>> 30).toNat, hlt⟩)) ((va32 >>> 21) &&& 0x1FF#32).toNat) acc = true
    · simp only [hpde, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      rw [h2 ⟨(va32 >>> 30).toNat, hlt⟩ _ hi rfl hpde]
    · simp only [hpde, Bool.not_false, ↓reduceIte]
  · simp only [hi, Bool.not_false, ↓reduceIte]

/-- **Page-Walk Frame-Locality Theorem (All 3 x86 Paging Modes)**:
    Writing to any frame `pframe` that is NOT an active page-table frame (`¬ isPtFrame`)
    preserves `hwWalk` for **every** virtual address `va` and **every** access `acc`,
    AND preserves the exact set of active page-table frames `isPtFrame` itself! -/
theorem hwWalk_and_ptFrames_preserved_by_non_pt_write
    (mem : UnifiedMem) (mode : PagingMode) (cr3 : BitVec 64) (paePdpt : Fin 4 → BitVec 64)
    (pframe : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
    (hnotPt : ¬ isPtFrame mem mode cr3 paePdpt pframe) :
    let mem' := writeUnifiedMem mem pframe wordIdx val
    (∀ va acc, hwWalk mode (toPhysMem mem') cr3 paePdpt va acc =
               hwWalk mode (toPhysMem mem) cr3 paePdpt va acc) ∧
    (∀ f, isPtFrame mem' mode cr3 paePdpt f ↔ isPtFrame mem mode cr3 paePdpt f) := by
  dsimp only
  cases mode with
  | legacy32 =>
    have hcr3 : cr3 ≠ pframe := fun h => hnotPt (Or.inl h.symm)
    have hr32_cr3 : ∀ i, readUnified32 (writeUnifiedMem mem pframe wordIdx val) cr3 i =
        readUnified32 mem cr3 i := fun i => readUnified32_ne_frame mem pframe cr3 wordIdx i val hcr3
    constructor
    · intro va acc
      simp only [hwWalk]
      congr 1
      apply walkLegacy_eq_of_mem_eq
      · exact hr32_cr3 _
      · intro pde hpde hperm
        dsimp only [toPhysMem] at hpde
        have hpres := checkPerm32_implies_present pde acc hperm
        have hptNe : frame32 pde ≠ pframe := by
          rw [← hpde]; exact fun h => hnotPt (Or.inr ⟨_, by rwa [hpde], h.symm⟩)
        exact readUnified32_ne_frame mem pframe _ wordIdx _ val hptNe
    · intro f
      simp only [isPtFrame, hr32_cr3]
  | pae32 =>
    have hpdNe : ∀ i : Fin 4, checkPaePdpte (paePdpt i) = true → frame64 (paePdpt i) ≠ pframe :=
      fun i hi h => hnotPt (Or.inl ⟨i, hi, h.symm⟩)
    constructor
    · intro va acc
      simp only [hwWalk]
      congr 1
      apply walkPae_eq_of_mem_eq
      · intro i hi
        exact writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hpdNe i hi)
      · intro i pde hi hpde hperm
        dsimp only [toPhysMem] at hpde
        have hpres := checkPerm64_implies_present pde acc hperm
        have hptNe : frame64 pde ≠ pframe := by
          rw [← hpde]; exact fun h => hnotPt (Or.inr ⟨i, _, hi, by rwa [hpde], h.symm⟩)
        exact writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val hptNe
    · intro f
      simp only [isPtFrame]
      constructor
      · rintro (h | ⟨i, pdIdx, hi, hpres, hf⟩)
        · exact Or.inl h
        · have hpd := hpdNe i hi
          rw [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val hpd] at hpres hf
          exact Or.inr ⟨i, pdIdx, hi, hpres, hf⟩
      · rintro (h | ⟨i, pdIdx, hi, hpres, hf⟩)
        · exact Or.inl h
        · have hpd := hpdNe i hi
          refine Or.inr ⟨i, pdIdx, hi, ?_, ?_⟩ <;>
            rwa [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val hpd]
  | long64 =>
    have hcr3 : cr3 ≠ pframe := fun h => hnotPt (Or.inl h.symm)
    have hmem_cr3 : ∀ i0, writeUnifiedMem mem pframe wordIdx val cr3 i0 = mem cr3 i0 :=
      fun i0 => writeUnifiedMem_ne_frame mem pframe cr3 wordIdx i0 val hcr3
    have hf1Ne : ∀ i0, (mem cr3 i0 &&& 1#64) ≠ 0#64 → frame64 (mem cr3 i0) ≠ pframe :=
      fun i0 hp h => hnotPt (Or.inr (Or.inl ⟨i0, hp, h.symm⟩))
    have hf2Ne : ∀ i0 i1, (mem cr3 i0 &&& 1#64) ≠ 0#64 →
        (mem (frame64 (mem cr3 i0)) i1 &&& 1#64) ≠ 0#64 →
        frame64 (mem (frame64 (mem cr3 i0)) i1) ≠ pframe :=
      fun i0 i1 hp0 hp1 h => hnotPt (Or.inr (Or.inr (Or.inl ⟨i0, i1, hp0, hp1, h.symm⟩)))
    have hf3Ne : ∀ i0 i1 i2, (mem cr3 i0 &&& 1#64) ≠ 0#64 →
        (mem (frame64 (mem cr3 i0)) i1 &&& 1#64) ≠ 0#64 →
        (mem (frame64 (mem (frame64 (mem cr3 i0)) i1)) i2 &&& 1#64) ≠ 0#64 →
        frame64 (mem (frame64 (mem (frame64 (mem cr3 i0)) i1)) i2) ≠ pframe :=
      fun i0 i1 i2 hp0 hp1 hp2 h => hnotPt (Or.inr (Or.inr (Or.inr ⟨i0, i1, i2, hp0, hp1, hp2, h.symm⟩)))
    constructor
    · intro va acc
      simp only [hwWalk]
      congr 1
      apply walkLong4_eq_of_mem_eq
      · exact hmem_cr3 _
      · intro e0 he0 hc0
        dsimp only [toPhysMem] at he0
        have hp0 := checkPerm64_implies_present e0 acc hc0
        rw [← he0]
        exact writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne _ (by rwa [he0]))
      · intro e0 e1 he0 hc0 he1 hc1
        dsimp only [toPhysMem] at he0 he1
        have hp0 := checkPerm64_implies_present e0 acc hc0
        have hp1 := checkPerm64_implies_present e1 acc hc1
        rw [← he1, ← he0]
        exact writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf2Ne _ _ (by rwa [he0]) (by rwa [he0, he1]))
      · intro e0 e1 e2 he0 hc0 he1 hc1 he2 hc2
        dsimp only [toPhysMem] at he0 he1 he2
        have hp0 := checkPerm64_implies_present e0 acc hc0
        have hp1 := checkPerm64_implies_present e1 acc hc1
        have hp2 := checkPerm64_implies_present e2 acc hc2
        rw [← he2, ← he1, ← he0]
        exact writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val
          (hf3Ne _ _ _ (by rwa [he0]) (by rwa [he0, he1]) (by rwa [he0, he1, he2]))
    · intro f
      simp only [isPtFrame, hmem_cr3]
      constructor
      · rintro (h | h | ⟨i0, i1, hp0, hp1, hf⟩ | ⟨i0, i1, i2, hp0, hp1, hp2, hf⟩)
        · exact Or.inl h
        · exact Or.inr (Or.inl h)
        · rw [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne i0 hp0)] at hp1 hf
          exact Or.inr (Or.inr (Or.inl ⟨i0, i1, hp0, hp1, hf⟩))
        · rw [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne i0 hp0)] at hp1 hp2 hf
          rw [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf2Ne i0 i1 hp0 hp1)] at hp2 hf
          exact Or.inr (Or.inr (Or.inr ⟨i0, i1, i2, hp0, hp1, hp2, hf⟩))
      · rintro (h | h | ⟨i0, i1, hp0, hp1, hf⟩ | ⟨i0, i1, i2, hp0, hp1, hp2, hf⟩)
        · exact Or.inl h
        · exact Or.inr (Or.inl h)
        · refine Or.inr (Or.inr (Or.inl ⟨i0, i1, hp0, ?_, ?_⟩)) <;>
            rwa [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne i0 hp0)]
        · refine Or.inr (Or.inr (Or.inr ⟨i0, i1, i2, hp0, ?_, ?_, ?_⟩))
          · rwa [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne i0 hp0)]
          · rw [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne i0 hp0)]
            rwa [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf2Ne i0 i1 hp0 hp1)]
          · rw [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf1Ne i0 hp0)]
            rwa [writeUnifiedMem_ne_frame mem pframe _ wordIdx _ val (hf2Ne i0 i1 hp0 hp1)]

-- ============================================================================
-- 3. Unified Single-Memory CPU State & Transition Function
-- ============================================================================

/-- Unified x86-64 CPU state with ONE physical memory `mem`.
    Page tables (`cr3`), GDT (`gdtrFrame`), LDT (`ldtrFrame`), and IDT (`idtrFrame`)
    all live inside `mem` alongside user and kernel data. -/
structure UnifiedCpuState where
  cpl        : Nat
  rflags     : BitVec 64
  cs         : BitVec 16
  ds         : BitVec 16
  gdtrFrame  : BitVec 64
  gdtrLen    : Nat
  ldtrFrame  : BitVec 64
  ldtrLen    : Nat
  idtrFrame  : BitVec 64
  idtrLen    : Nat
  iopb       : List UInt8
  pagingMode : PagingMode
  cr3        : BitVec 64
  paePdpt    : Fin 4 → BitVec 64
  nxe        : Bool
  mem        : UnifiedMem

def UnifiedCpuState.gdt (cpu : UnifiedCpuState) : List (BitVec 64) :=
  readTable cpu.mem cpu.gdtrFrame cpu.gdtrLen

def UnifiedCpuState.ldt (cpu : UnifiedCpuState) : List (BitVec 64) :=
  readTable cpu.mem cpu.ldtrFrame cpu.ldtrLen

def UnifiedCpuState.idt (cpu : UnifiedCpuState) : List (BitVec 64) :=
  readTable cpu.mem cpu.idtrFrame cpu.idtrLen

/-- Instructions on the unified single-memory CPU (with 64-bit word write). -/
inductive UnifiedCpuInstr where
  | aluOp       (userFlags : BitVec 64)
  | memWrite    (va : BitVec 64) (wordIdx : Nat) (val : BitVec 64)
  | loadDataSeg (sel : BitVec 16)
  | farTransfer (sel : BitVec 16) (off : BitVec 64)
  | softInt     (vec : Nat)
  | ioPortOp    (port : Nat)
  | cliStiOp
  | cpl0Op

inductive UnifiedStepOutcome where
  | ring3     (cpu' : UnifiedCpuState)
  | trapRing0 (vec : Nat) (targetSel : BitVec 16) (handler : BitVec 32)
  | escaped   (reason : String)

def unifiedDeliverException (cpu : UnifiedCpuState) (vec : Nat) : UnifiedStepOutcome :=
  match cpu.idt[vec]? with
  | none => .escaped "missing IDT exception vector"
  | some g =>
    if gatePresent g then
      .trapRing0 vec (gateSelector g) (gateOffset32 g)
    else
      .escaped "non-present IDT exception gate"

/-- Execute one x86-64 hardware step on the unified single-memory CPU.
    Note: `memWrite` writes directly into `cpu.mem` — the exact same memory read by
    `hwWalk`, `cpu.gdt`, `cpu.ldt`, and `cpu.idt`! -/
def unifiedStep (cpu : UnifiedCpuState) (instr : UnifiedCpuInstr) : UnifiedStepOutcome :=
  match instr with
  | .aluOp userFlags =>
    -- Guest arithmetic cannot change VM, IOPL or IF.
    let privMask : BitVec 64 := 0x23200#64
    let rf' := (cpu.rflags &&& privMask) ||| (userFlags &&& ~~~privMask)
    .ring3 { cpu with rflags := rf' }

  | .memWrite va wordIdx val =>
    let acc : PageWalk.Access := { user := cpu.cpl == 3, write := true, exec := false, nx := cpu.nxe }
    match hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va acc with
    | none => unifiedDeliverException cpu 14
    | some pframe =>
      .ring3 { cpu with mem := writeUnifiedMem cpu.mem pframe wordIdx val }

  | .loadDataSeg sel =>
    match lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      if !selTi sel && selIdx sel == 0 then
        .ring3 { cpu with ds := sel }
      else
        unifiedDeliverException cpu 13
    | some d =>
      if descPresent d && descIsUserSeg d && (descIsData d || descIsReadableCode d) &&
         (descIsConforming d || max cpu.cpl (selRpl sel) ≤ descDpl d) then
        .ring3 { cpu with ds := sel }
      else
        unifiedDeliverException cpu 13

  | .farTransfer sel _off =>
    match lookupDesc cpu.gdt cpu.ldt sel with
    | none => unifiedDeliverException cpu 13
    | some d =>
      if descPresent d && descIsCallGate d && max cpu.cpl (selRpl sel) ≤ descDpl d then
        .escaped "Ring-3 reachable call gate"
      else if descPresent d && descIsCode d then
        if descIsConforming d then
          if descDpl d ≤ cpu.cpl then .ring3 { cpu with cs := sel ||| 3#16 }
          else unifiedDeliverException cpu 13
        else
          if descDpl d == cpu.cpl && selRpl sel ≤ cpu.cpl then .ring3 { cpu with cs := sel ||| 3#16 }
          else unifiedDeliverException cpu 13
      else
        unifiedDeliverException cpu 13

  | .softInt vec =>
    match cpu.idt[vec]? with
    | none => unifiedDeliverException cpu 13
    | some g =>
      if !gatePresent g || !(cpu.cpl ≤ gateDpl g) then
        unifiedDeliverException cpu 13
      else
        let targetSel := gateSelector g
        match lookupDesc cpu.gdt cpu.ldt targetSel with
        | none => unifiedDeliverException cpu 13
        | some d =>
          if !descPresent d || !descIsCode d then
            unifiedDeliverException cpu 13
          else if descDpl d == 3 then
            .ring3 { cpu with cs := targetSel ||| 3#16 }
          else if descDpl d == 0 then
            .trapRing0 vec targetSel (gateOffset32 g)
          else
            .escaped "IDT gate targets unexpected privilege ring"

  | .ioPortOp port =>
    if cpu.cpl ≤ rflagsIopl cpu.rflags || iopbAllows cpu.iopb port then
      .ring3 cpu
    else
      unifiedDeliverException cpu 13

  | .cliStiOp =>
    if cpu.cpl ≤ rflagsIopl cpu.rflags then
      .escaped "Ring 3 altered RFLAGS.IF"
    else
      unifiedDeliverException cpu 13

  | .cpl0Op =>
    if cpu.cpl == 0 then .ring3 cpu
    else unifiedDeliverException cpu 13

-- ============================================================================
-- 4. Unified Ring-3 Isolation Invariant & Proofs (PT + GDT/LDT/IDT + Kernel)
-- ============================================================================

/-- Descriptor-table physical frames in `cpu.mem`. -/
def isDescFrame (cpu : UnifiedCpuState) (f : BitVec 64) : Prop :=
  f = cpu.gdtrFrame ∨ f = cpu.ldtrFrame ∨ f = cpu.idtrFrame

/-- **Unified Ring-3 Isolation Invariant**:
    In addition to CPL=3, IOPL<3, IF=1, and GDT/LDT/IDT safety (read from `cpu.mem`),
    requires that NO Ring-3 writable `hwWalk` ever targets:
      1. any kernel frame (`kernelFrames`),
      2. any active page-table frame (`isPtFrame`), OR
      3. any descriptor-table frame (`gdtrFrame`, `ldtrFrame`, `idtrFrame`). -/
structure UnifiedRing3Inv (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16) : Prop where
  cpl_eq_3            : cpu.cpl = 3
  guest_cs           : cpu.rflags &&& 0x20000#64 ≠ 0#64 ∨ cpu.cs &&& 3#16 = 3#16
  iopl_lt_3           : rflagsIopl cpu.rflags < 3
  if_enabled          : rflagsIf cpu.rflags = true
  gdt_safe            : GdtSafe cpu.gdt
  ldt_safe            : LdtSafe cpu.ldt
  kernel_cs_sel       : kernelCs = 0x08#16 ∨ kernelCs = 0x10#16
  user_int_sel_ring3  : ∀ d, lookupDesc cpu.gdt cpu.ldt userIntSel = some d →
                          descPresent d = true → descIsCode d = true → descDpl d = 3
  idt_len             : cpu.idt.length = 256
  idt_safe            : ∀ v < 256, ∀ g, cpu.idt[v]? = some g →
                          IdtGateSafe g v vectorBase kernelCs userIntSel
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

private theorem unifiedDeliverException_valid (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (vec : Nat) (hvec : vec < 256)
    (hnotUser : ∀ g, cpu.idt[vec]? = some g → gateSelector g ≠ userIntSel) :
    ∃ sel off, unifiedDeliverException cpu vec = .trapRing0 vec sel off ∧
      sel = kernelCs ∧ off = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8) := by
  have hlt : vec < cpu.idt.length := by rw [hinv.idt_len]; exact hvec
  have hsome : ∃ g, cpu.idt[vec]? = some g := ⟨cpu.idt[vec], by simp [hlt]⟩
  rcases hsome with ⟨g, hg⟩
  have hsafe := hinv.idt_safe vec hvec g hg
  have hselNe := hnotUser g hg
  rcases hsafe.2 with hsel | ⟨hsel, hoff⟩
  · exact absurd hsel hselNe
  · exact ⟨gateSelector g, gateOffset32 g, by simp [unifiedDeliverException, hg, hsafe.1], hsel, hoff⟩

/-- **Single-Step Unified Ring-3 Isolation Theorem**:
    From any `UnifiedRing3Inv`, executing ANY instruction in the single-memory CPU model:
      - NEVER escapes Ring 3,
      - Preserves `UnifiedRing3Inv` (PROVED for `memWrite` via `hwWalk_and_ptFrames_preserved_by_non_pt_write`
        and `readTable_preserved_by_non_frame_write`),
      - NEVER modifies ANY kernel frame, ANY active page-table frame, or ANY GDT/LDT/IDT frame,
      - NEVER alters ANY `hwWalk` translation, `gdt`, `ldt`, or `idt`! -/
theorem unified_ring3_step_safe
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
    (instr : UnifiedCpuInstr) :
    match unifiedStep cpu instr with
    | .escaped _ => False
    | .trapRing0 vec sel off =>
      sel = kernelCs ∧ off = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8)
    | .ring3 cpu' =>
      UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
      (∀ f idx, kernelFrames f → cpu'.mem f idx = cpu.mem f idx) ∧
      (∀ f idx, isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f → cpu'.mem f idx = cpu.mem f idx) ∧
      (∀ f idx, isDescFrame cpu f → cpu'.mem f idx = cpu.mem f idx) ∧
      (∀ va acc, hwWalk cpu'.pagingMode (toPhysMem cpu'.mem) cpu'.cr3 cpu'.paePdpt va acc =
                 hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va acc) ∧
      cpu'.gdt = cpu.gdt ∧ cpu'.ldt = cpu.ldt ∧ cpu'.idt = cpu.idt := by
  have hgp_ok := unifiedDeliverException_valid cpu kernelFrames vectorBase kernelCs userIntSel hinv 13 (by omega) hgp
  have hpf_ok := unifiedDeliverException_valid cpu kernelFrames vectorBase kernelCs userIntSel hinv 14 (by omega) hpf
  cases instr with
  | aluOp userFlags =>
    simp only [unifiedStep]
    refine ⟨{
      cpl_eq_3 := hinv.cpl_eq_3
      guest_cs := by
        have h : ((cpu.rflags &&& 0x23200#64) ||| (userFlags &&& ~~~0x23200#64)) &&& 0x20000#64 =
            cpu.rflags &&& 0x20000#64 := by bv_decide
        dsimp only; rw [h]; exact hinv.guest_cs
      iopl_lt_3 := by
        unfold rflagsIopl at *
        have h : ((((cpu.rflags &&& 0x23200#64) ||| (userFlags &&& ~~~0x23200#64)) >>> 12) &&& 3#64) =
                 ((cpu.rflags >>> 12) &&& 3#64) := by bv_decide
        dsimp only; rw [h]; exact hinv.iopl_lt_3
      if_enabled := by
        unfold rflagsIf at *
        have h : ((((cpu.rflags &&& 0x23200#64) ||| (userFlags &&& ~~~0x23200#64)) >>> 9) &&& 1#64) =
                 ((cpu.rflags >>> 9) &&& 1#64) := by bv_decide
        dsimp only; rw [h]; exact hinv.if_enabled
      gdt_safe := hinv.gdt_safe
      ldt_safe := hinv.ldt_safe
      kernel_cs_sel := hinv.kernel_cs_sel
      user_int_sel_ring3 := hinv.user_int_sel_ring3
      idt_len := hinv.idt_len
      idt_safe := hinv.idt_safe
      kernel_mem_protected := hinv.kernel_mem_protected
      pt_frames_protected := hinv.pt_frames_protected
      desc_frames_protected := hinv.desc_frames_protected
    }, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ => trivial, rfl, rfl, rfl⟩

  | memWrite va wordIdx val =>
    have hcpl3 : (cpu.cpl == 3) = true := by rw [hinv.cpl_eq_3]; rfl
    simp only [unifiedStep, hcpl3]
    cases hw : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } with
    | none =>
      rcases hpf_ok with ⟨sel, off, heq, hsel, hoff⟩
      dsimp only; rw [heq]; exact ⟨hsel, hoff⟩
    | some pframe =>
      dsimp only
      have hnotK : ¬ kernelFrames pframe := hinv.kernel_mem_protected va pframe hw
      have hnotPt : ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe :=
        hinv.pt_frames_protected va pframe hw
      have hnotDesc : ¬ isDescFrame cpu pframe := hinv.desc_frames_protected va pframe hw
      have hneGdt : pframe ≠ cpu.gdtrFrame := fun h => hnotDesc (Or.inl h)
      have hneLdt : pframe ≠ cpu.ldtrFrame := fun h => hnotDesc (Or.inr (Or.inl h))
      have hneIdt : pframe ≠ cpu.idtrFrame := fun h => hnotDesc (Or.inr (Or.inr h))
      have hwalk := hwWalk_and_ptFrames_preserved_by_non_pt_write
        cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe wordIdx val hnotPt
      have hgdt : UnifiedCpuState.gdt { cpu with mem := writeUnifiedMem cpu.mem pframe wordIdx val } = cpu.gdt :=
        readTable_preserved_by_non_frame_write cpu.mem cpu.gdtrFrame pframe cpu.gdtrLen wordIdx val hneGdt
      have hldt : UnifiedCpuState.ldt { cpu with mem := writeUnifiedMem cpu.mem pframe wordIdx val } = cpu.ldt :=
        readTable_preserved_by_non_frame_write cpu.mem cpu.ldtrFrame pframe cpu.ldtrLen wordIdx val hneLdt
      have hidt : UnifiedCpuState.idt { cpu with mem := writeUnifiedMem cpu.mem pframe wordIdx val } = cpu.idt :=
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
      }, ?_, ?_, ?_, hwalk.1, hgdt, hldt, hidt⟩
      · intro f idx hf
        have hne : f ≠ pframe := fun h => hnotK (h ▸ hf)
        exact writeUnifiedMem_ne_frame cpu.mem pframe f wordIdx idx val hne
      · intro f idx hf
        have hne : f ≠ pframe := fun h => hnotPt (h ▸ hf)
        exact writeUnifiedMem_ne_frame cpu.mem pframe f wordIdx idx val hne
      · intro f idx hf
        have hne : f ≠ pframe := fun h => hnotDesc (h ▸ hf)
        exact writeUnifiedMem_ne_frame cpu.mem pframe f wordIdx idx val hne

  | loadDataSeg sel =>
    simp only [unifiedStep]
    cases hl : lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      dsimp only
      by_cases hc : (!selTi sel && (selIdx sel == 0)) = true
      · simp only [hc, ↓reduceIte]
        exact ⟨{ hinv with }, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial,
          fun _ _ => trivial, rfl, rfl, rfl⟩
      · simp only [hc, Bool.false_eq_true, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩
    | some d =>
      dsimp only
      by_cases hc : (descPresent d && descIsUserSeg d && (descIsData d || descIsReadableCode d) &&
          (descIsConforming d || decide (max cpu.cpl (selRpl sel) ≤ descDpl d))) = true
      · simp only [hc, ↓reduceIte]
        exact ⟨{ hinv with }, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial,
          fun _ _ => trivial, rfl, rfl, rfl⟩
      · simp only [hc, Bool.false_eq_true, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩

  | farTransfer sel off =>
    simp only [unifiedStep]
    cases hl : lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      dsimp only; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩
    | some d =>
      dsimp only
      have hno_cg : !(descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d)) = true := by
        rw [hinv.cpl_eq_3]
        unfold lookupDesc at hl
        by_cases hti : selTi sel = true
        · simp only [hti, ↓reduceIte] at hl
          have hmem : d ∈ cpu.ldt := List.mem_of_getElem? hl
          rcases hinv.ldt_safe d hmem with hnp | ⟨husr, _⟩
          · simp [hnp]
          · have hnotcg : descIsCallGate d = false := by
              simp [descIsCallGate, husr]
            simp [hnotcg]
        · have htiF : selTi sel = false := by cases h : selTi sel <;> simp_all
          simp only [htiF, Bool.false_eq_true, ↓reduceIte] at hl
          by_cases h0 : (selIdx sel == 0) = true
          · simp [h0] at hl
          · simp only [h0, Bool.false_eq_true, ↓reduceIte] at hl
            have hmem : d ∈ cpu.gdt := List.mem_of_getElem? hl
            have hncg := hinv.gdt_safe.no_call_gate d hmem
            unfold NoRing3CallGate at hncg
            cases hp : descPresent d <;> cases hcg : descIsCallGate d <;> simp_all
      have hcg_false : (descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d)) = false := by
        cases h : (descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d))
        · rfl
        · rw [h] at hno_cg; cases hno_cg
      simp only [hcg_false, Bool.false_eq_true, ↓reduceIte]
      by_cases hcode : (descPresent d && descIsCode d) = true
      · simp only [hcode, ↓reduceIte]
        by_cases hconf : descIsConforming d = true
        · simp only [hconf, ↓reduceIte]
          by_cases hdpl : descDpl d ≤ cpu.cpl
          · simp only [hdpl, ↓reduceIte]
            exact ⟨{ hinv with guest_cs := .inr (by dsimp only; bv_decide) }, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial,
              fun _ _ => trivial, rfl, rfl, rfl⟩
          · simp only [hdpl, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩
        · simp only [hconf, Bool.false_eq_true, ↓reduceIte]
          by_cases hmatch : (descDpl d == cpu.cpl && decide (selRpl sel ≤ cpu.cpl)) = true
          · simp only [hmatch, ↓reduceIte]
            exact ⟨{ hinv with guest_cs := .inr (by dsimp only; bv_decide) }, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial,
              fun _ _ => trivial, rfl, rfl, rfl⟩
          · simp only [hmatch, Bool.false_eq_true, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩
      · simp only [hcode, Bool.false_eq_true, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩

  | softInt vec =>
    simp only [unifiedStep]
    cases hg : cpu.idt[vec]? with
    | none =>
      dsimp only; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩
    | some g =>
      dsimp only
      have hvec_lt : vec < 256 := by
        rw [← hinv.idt_len]
        exact (List.getElem?_eq_some_iff.mp hg).1
      have hsafe := hinv.idt_safe vec hvec_lt g hg
      by_cases hallow : (!gatePresent g || !decide (cpu.cpl ≤ gateDpl g)) = true
      · simp only [hallow, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩
      · simp only [hallow, Bool.false_eq_true, ↓reduceIte]
        rcases hsafe.2 with hsel | ⟨hsel, hoff⟩
        · -- User-callable Ring-3 trap gate (sel = userIntSel)
          rw [hsel]
          cases hd : lookupDesc cpu.gdt cpu.ldt userIntSel with
          | none =>
            dsimp only; rcases hgp_ok with ⟨_, _, heq, hs, ho⟩; rw [heq]; exact ⟨hs, ho⟩
          | some d =>
            dsimp only
            by_cases hpc : (!descPresent d || !descIsCode d) = true
            · simp only [hpc, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hs, ho⟩; rw [heq]; exact ⟨hs, ho⟩
            · simp only [hpc, Bool.false_eq_true, ↓reduceIte]
              have hpres : descPresent d = true := by cases hp : descPresent d <;> simp_all
              have hcode : descIsCode d = true := by cases hc : descIsCode d <;> simp_all
              have hd3 := hinv.user_int_sel_ring3 d hd hpres hcode
              simp only [hd3, beq_self_eq_true, ↓reduceIte]
              exact ⟨{ hinv with guest_cs := .inr (by dsimp only; bv_decide) }, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial,
                fun _ _ => trivial, rfl, rfl, rfl⟩
        · -- Kernel gate (sel = kernelCs, descDpl = 0)
          rw [hsel]
          rcases hinv.kernel_cs_sel with hk08 | hk10
          · subst hk08
            have hlt1 : 1 < cpu.gdt.length := by rw [hinv.gdt_safe.len_eq]; omega
            have hl1 : lookupDesc cpu.gdt cpu.ldt 0x08#16 = some cpu.gdt[1] := by
              simp [lookupDesc, selTi, selIdx, hlt1]
            have hcode := hinv.gdt_safe.kernel_cs_code cpu.gdt[1] (by simp [hlt1])
            rw [hl1]; dsimp only
            simp only [hcode.1, hcode.2.1, hcode.2.2, Bool.not_true, Bool.or_self,
              Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, show (0 == 3) = false by decide]
            exact ⟨trivial, hoff⟩
          · subst hk10
            have hlt2 : 2 < cpu.gdt.length := by rw [hinv.gdt_safe.len_eq]; omega
            have hl2 : lookupDesc cpu.gdt cpu.ldt 0x10#16 = some cpu.gdt[2] := by
              simp [lookupDesc, selTi, selIdx, hlt2]
            have hcode := hinv.gdt_safe.kernel_cs64_code cpu.gdt[2] (by simp [hlt2])
            rw [hl2]; dsimp only
            simp only [hcode.1, hcode.2.1, hcode.2.2, Bool.not_true, Bool.or_self,
              Bool.false_eq_true, ↓reduceIte, beq_self_eq_true, show (0 == 3) = false by decide]
            exact ⟨trivial, hoff⟩
  | ioPortOp port =>
    simp only [unifiedStep]
    by_cases hio : (decide (cpu.cpl ≤ rflagsIopl cpu.rflags) || iopbAllows cpu.iopb port) = true
    · simp only [hio, ↓reduceIte]
      exact ⟨hinv, fun _ _ _ => trivial, fun _ _ _ => trivial, fun _ _ _ => trivial,
        fun _ _ => trivial, trivial, trivial, trivial⟩
    · simp only [hio, Bool.false_eq_true, ↓reduceIte]; rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩

  | cliStiOp =>
    simp only [unifiedStep]
    have hnot : ¬ (cpu.cpl ≤ rflagsIopl cpu.rflags) := by
      have := hinv.cpl_eq_3; have := hinv.iopl_lt_3; omega
    simp only [hnot, ↓reduceIte]
    rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩

  | cpl0Op =>
    simp only [unifiedStep, hinv.cpl_eq_3]
    rcases hgp_ok with ⟨_, _, heq, hsel, hoff⟩; rw [heq]; exact ⟨hsel, hoff⟩

-- ============================================================================
-- 5. Multi-Step Inductive Trace Safety (Arbitrary Ring-3 Traces)
-- ============================================================================

/-- Execute a finite sequence of Ring-3 instructions on the unified single-memory CPU,
    stopping on the first trap to Ring 0. -/
def unifiedRunTrace : UnifiedCpuState → List UnifiedCpuInstr → UnifiedStepOutcome
  | cpu, [] => .ring3 cpu
  | cpu, i :: rest =>
    match unifiedStep cpu i with
    | .escaped r => .escaped r
    | .trapRing0 v s o => .trapRing0 v s o
    | .ring3 cpu1 => unifiedRunTrace cpu1 rest

private theorem unifiedStep_ring3_preserves_regs (cpu cpu1 : UnifiedCpuState) (i : UnifiedCpuInstr)
    (hs : unifiedStep cpu i = .ring3 cpu1) :
    cpu1.pagingMode = cpu.pagingMode ∧ cpu1.cr3 = cpu.cr3 ∧
    cpu1.paePdpt = cpu.paePdpt ∧ cpu1.gdtrFrame = cpu.gdtrFrame ∧
    cpu1.ldtrFrame = cpu.ldtrFrame ∧ cpu1.idtrFrame = cpu.idtrFrame ∧
    ((∀ va w v, i ≠ .memWrite va w v) → cpu1.mem = cpu.mem) := by
  have hdel : ∀ vec, unifiedDeliverException cpu vec ≠ .ring3 cpu1 := by
    intro vec h; unfold unifiedDeliverException at h
    split at h
    · cases h
    · split at h <;> cases h
  cases i with
  | aluOp _ => simp only [unifiedStep] at hs; injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
  | memWrite va w v =>
    simp only [unifiedStep] at hs
    split at hs
    · exact absurd hs (hdel 14)
    · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun hne => absurd rfl (hne va w v)⟩
  | loadDataSeg _ =>
    simp only [unifiedStep] at hs
    split at hs
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
      · exact absurd hs (hdel 13)
    · split at hs
      · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
      · exact absurd hs (hdel 13)
  | farTransfer _ _ =>
    simp only [unifiedStep] at hs
    split at hs
    · exact absurd hs (hdel 13)
    · split at hs
      · cases hs
      · split at hs
        · split at hs
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
            · exact absurd hs (hdel 13)
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
            · exact absurd hs (hdel 13)
        · exact absurd hs (hdel 13)
  | softInt _ =>
    simp only [unifiedStep] at hs
    split at hs
    · exact absurd hs (hdel 13)
    · split at hs
      · exact absurd hs (hdel 13)
      · split at hs
        · exact absurd hs (hdel 13)
        · split at hs
          · exact absurd hs (hdel 13)
          · split at hs
            · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
            · split at hs <;> cases hs
  | ioPortOp _ =>
    simp only [unifiedStep] at hs
    split at hs
    · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
    · exact absurd hs (hdel 13)
  | cliStiOp =>
    simp only [unifiedStep] at hs
    split at hs
    · cases hs
    · exact absurd hs (hdel 13)
  | cpl0Op =>
    simp only [unifiedStep] at hs
    split at hs
    · injection hs with h; subst h; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩
    · exact absurd hs (hdel 13)

theorem unified_ring3_trace_safe
    (cpu : UnifiedCpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (hgp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel)
    (hpf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
    (instrs : List UnifiedCpuInstr) :
    match unifiedRunTrace cpu instrs with
    | .escaped _ => False
    | .trapRing0 vec sel off =>
      sel = kernelCs ∧ off = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8)
    | .ring3 cpu' =>
      UnifiedRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
      (∀ f idx, kernelFrames f → cpu'.mem f idx = cpu.mem f idx) ∧
      (∀ f idx, isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f → cpu'.mem f idx = cpu.mem f idx) ∧
      (∀ f idx, isDescFrame cpu f → cpu'.mem f idx = cpu.mem f idx) ∧
      (∀ va acc, hwWalk cpu'.pagingMode (toPhysMem cpu'.mem) cpu'.cr3 cpu'.paePdpt va acc =
                 hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va acc) ∧
      cpu'.gdt = cpu.gdt ∧ cpu'.ldt = cpu.ldt ∧ cpu'.idt = cpu.idt := by
  induction instrs generalizing cpu with
  | nil =>
    exact ⟨hinv, fun _ _ _ => rfl, fun _ _ _ => rfl, fun _ _ _ => rfl,
      fun _ _ => rfl, rfl, rfl, rfl⟩
  | cons i rest ih =>
    have h1 := unified_ring3_step_safe cpu kernelFrames vectorBase kernelCs userIntSel hinv hgp hpf i
    simp only [unifiedRunTrace]
    cases hs : unifiedStep cpu i with
    | escaped r => rw [hs] at h1; exact h1
    | trapRing0 v s o => rw [hs] at h1; exact h1
    | ring3 cpu1 =>
      rw [hs] at h1; dsimp only at h1 ⊢
      rcases h1 with ⟨hinv1, hk1, hpt1, hdesc1, hwalk1, hgdt1, hldt1, hidt1⟩
      have hgp1 : ∀ g, cpu1.idt[13]? = some g → gateSelector g ≠ userIntSel := by rw [hidt1]; exact hgp
      have hpf1 : ∀ g, cpu1.idt[14]? = some g → gateSelector g ≠ userIntSel := by rw [hidt1]; exact hpf
      have hrest := ih cpu1 hinv1 hgp1 hpf1
      cases hr : unifiedRunTrace cpu1 rest with
      | escaped r => rw [hr] at hrest; exact hrest
      | trapRing0 v s o => rw [hr] at hrest; exact hrest
      | ring3 cpu' =>
        rw [hr] at hrest; dsimp only at hrest ⊢
        rcases hrest with ⟨hinv', hk', hpt', hdesc', hwalk', hgdt', hldt', hidt'⟩
        have hstruct := unifiedStep_ring3_preserves_regs cpu cpu1 i hs
        have hpt_eq : ∀ f, isPtFrame cpu1.mem cpu1.pagingMode cpu1.cr3 cpu1.paePdpt f ↔
            isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt f := by
          cases i with
          | memWrite va wordIdx val =>
            have hcpl3 : (cpu.cpl == 3) = true := by rw [hinv.cpl_eq_3]; rfl
            simp only [unifiedStep, hcpl3] at hs
            cases hw : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va
                { user := true, write := true, exec := false, nx := cpu.nxe } with
            | none =>
              rw [hw] at hs
              rcases unifiedDeliverException_valid cpu kernelFrames vectorBase kernelCs userIntSel hinv 14 (by omega) hpf with ⟨_, _, heq, _, _⟩
              rw [heq] at hs; cases hs
            | some pframe =>
              rw [hw] at hs; injection hs with h; subst h
              exact (hwWalk_and_ptFrames_preserved_by_non_pt_write
                cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pframe wordIdx val
                (hinv.pt_frames_protected va pframe hw)).2
          | _ =>
            have hmem1 : cpu1.mem = cpu.mem := hstruct.2.2.2.2.2.2 (fun _ _ _ h => by cases h)
            rw [hmem1, hstruct.1, hstruct.2.1, hstruct.2.2.1]; intro _; rfl
        have hdesc_eq : ∀ f, isDescFrame cpu1 f ↔ isDescFrame cpu f := by
          intro f; simp [isDescFrame, hstruct.2.2.2.1, hstruct.2.2.2.2.1, hstruct.2.2.2.2.2.1]
        refine ⟨hinv',
          fun f idx hf => (hk' f idx hf).trans (hk1 f idx hf),
          fun f idx hf => (hpt' f idx ((hpt_eq f).mpr hf)).trans (hpt1 f idx hf),
          fun f idx hf => (hdesc' f idx ((hdesc_eq f).mpr hf)).trans (hdesc1 f idx hf),
          fun va acc => (hwalk' va acc).trans (hwalk1 va acc),
          hgdt'.trans hgdt1, hldt'.trans hldt1, hidt'.trans hidt1⟩

-- ============================================================================
-- 6. Unconditional Non-Vacuity Witness (Single Physical Memory with Live Write)
-- ============================================================================

private def mkKernelIdtGate (sel : BitVec 16) (off : BitVec 32) : BitVec 64 :=
  let lo16 : BitVec 64 := BitVec.zeroExtend 64 (off &&& 0xFFFF#32)
  let hi16 : BitVec 64 := BitVec.zeroExtend 64 (off >>> 16) <<< 48
  let s64  : BitVec 64 := BitVec.zeroExtend 64 sel <<< 16
  lo16 ||| s64 ||| (0x8E00#64 <<< 32) ||| hi16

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

/-- GDT of the non-vacuity witness below. -/
def ring3WitnessGdt : List (BitVec 64) :=
  [0#64, 0x00CF9A000000FFFF#64, 0x00AF9A000000FFFF#64] ++ List.replicate 17 0#64

/-- Memory of the non-vacuity witness below: a 4-level tree `0x10 → 0x11 →
    0x12 → 0x13` mapping user page `0x1000` to frame `0x2`, the self-map in
    root slot 3, and the GDT (`0x20`) and IDT (`0x21`). -/
def ring3WitnessMem : UnifiedMem := fun frame idx =>
    if frame = 0x10#64 ∧ idx = 0 then 0x11007#64
    else if frame = 0x11#64 ∧ idx = 0 then 0x12007#64
    -- the self-map: root slot 3 points back at the root, kernel-only
    else if frame = 0x11#64 ∧ idx = 3 then 0x11001#64
    else if frame = 0x12#64 ∧ idx = 0 then 0x13007#64
    else if frame = 0x13#64 ∧ idx = 1 then 0x02007#64
    else if frame = 0x20#64 then ring3WitnessGdt.getD idx 0#64
    else if frame = 0x21#64 then mkKernelIdtGate 0x08#16 (0x100000#32 + BitVec.ofNat 32 (idx * 8))
    else 0#64

/-- **Unconditional Non-Vacuity Witness for `UnifiedRing3Inv` + Live Single-Memory Write**:
    Constructs a concrete 4-level x86-64 `UnifiedCpuState` where:
      - Page tables (`0x10`, `0x11`, `0x12`, `0x13`),
      - GDT (`0x20`), IDT (`0x21`), LDT (`0x22`),
      - Kernel frame (`0x3`), AND
      - Writable user frame (`0x2` mapped at `va = 0x1000`)
    ALL reside in ONE single `UnifiedMem`.
    Proves unconditionally (0 hypotheses, 0 `sorry`) that:
      1. `UnifiedRing3Inv` holds,
      2. Ring-3 `memWrite 0x1000#64 0 0xDEADBEEF#64` succeeds in Ring 3, mutates
         `cpu'.mem 0x2#64 0 = 0xDEADBEEF#64`, and preserves `UnifiedRing3Inv`, all
         page-table frames, GDT, LDT, IDT, and kernel frame `0x3#64`,
      3. Ring-3 `memWrite 0x2000#64 0 0xBAD#64` (unmapped/protected) traps `#PF` (14) to Ring 0. -/
theorem unifiedRing3Inv_inhabited :
    ∃ (cpu : UnifiedCpuState) (cpu' : UnifiedCpuState),
      UnifiedRing3Inv cpu (fun f => f = 0x3#64) 0x100000#32 0x08#16 0x1B#16 ∧
      (∀ g, cpu.idt[13]? = some g → gateSelector g ≠ 0x1B#16) ∧
      (∀ g, cpu.idt[14]? = some g → gateSelector g ≠ 0x1B#16) ∧
      unifiedStep cpu (.memWrite 0x1000#64 0 0xDEADBEEF#64) = .ring3 cpu' ∧
      cpu'.mem 0x2#64 0 = 0xDEADBEEF#64 ∧
      UnifiedRing3Inv cpu' (fun f => f = 0x3#64) 0x100000#32 0x08#16 0x1B#16 ∧
      cpu'.mem 0x10#64 0 = cpu.mem 0x10#64 0 ∧
      cpu'.mem 0x20#64 1 = cpu.mem 0x20#64 1 ∧
      cpu'.mem 0x21#64 14 = cpu.mem 0x21#64 14 ∧
      cpu'.mem 0x3#64 0 = cpu.mem 0x3#64 0 ∧
      (∃ sel off, unifiedStep cpu (.memWrite 0x2000#64 0 0xBAD#64) = .trapRing0 14 sel off) ∧
      cpu.mem = ring3WitnessMem ∧ cpu.cr3 = 0x10#64 ∧ cpu.pagingMode = .long64 := by
  let gdt0 : List (BitVec 64) := ring3WitnessGdt
  let mem0 : UnifiedMem := ring3WitnessMem
  let cpu0 : UnifiedCpuState := {
    cpl := 3, rflags := 0x202#64, cs := 0x1B#16, ds := 0x23#16,
    gdtrFrame := 0x20#64, gdtrLen := 20,
    ldtrFrame := 0x22#64, ldtrLen := 0,
    idtrFrame := 0x21#64, idtrLen := 256,
    iopb := [],
    pagingMode := .long64, cr3 := 0x10#64, paePdpt := fun _ => 0#64, nxe := false,
    mem := mem0
  }
  have hgdt_eq : cpu0.gdt = gdt0 := by decide
  have hldt_eq : cpu0.ldt = [] := rfl
  have hidt_get : ∀ v, v < 256 →
      cpu0.idt[v]? = some (mkKernelIdtGate 0x08#16 (0x100000#32 + BitVec.ofNat 32 (v * 8))) := by
    intro v hv
    simp only [UnifiedCpuState.idt, readTable, cpu0, List.getElem?_ofFn, hv, ↓reduceDIte, mem0, ring3WitnessMem]
    simp [show (0x21#64 : BitVec 64) ≠ 0x10#64 by decide,
          show (0x21#64 : BitVec 64) ≠ 0x11#64 by decide,
          show (0x21#64 : BitVec 64) ≠ 0x12#64 by decide,
          show (0x21#64 : BitVec 64) ≠ 0x13#64 by decide,
          show (0x21#64 : BitVec 64) ≠ 0x20#64 by decide]
  have hf1 : frame64 0x11007#64 = 0x11#64 := by decide
  have hf2 : frame64 0x12007#64 = 0x12#64 := by decide
  have hf3 : frame64 0x13007#64 = 0x13#64 := by decide
  have hf4 : frame64 0x02007#64 = 0x2#64 := by decide
  have hp0 : checkPerm64 0#64 { user := true, write := true, exec := false, nx := false } = false := by decide
  have hp1 : checkPerm64 0x11007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hp2 : checkPerm64 0x12007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hp3 : checkPerm64 0x13007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hp4 : checkPerm64 0x02007#64 { user := true, write := true, exec := false, nx := false } = true := by decide
  have hwalk_char : ∀ va : BitVec 64,
      hwWalk cpu0.pagingMode (toPhysMem cpu0.mem) cpu0.cr3 cpu0.paePdpt va
        { user := true, write := true, exec := false, nx := cpu0.nxe } =
      if ((va >>> 39) &&& 0x1FF#64).toNat = 0 ∧
         ((va >>> 30) &&& 0x1FF#64).toNat = 0 ∧
         ((va >>> 21) &&& 0x1FF#64).toNat = 0 ∧
         ((va >>> 12) &&& 0x1FF#64).toNat = 1
      then some 0x2#64 else none := by
    intro va
    have hne11_10 : (0x11#64 : BitVec 64) ≠ 0x10#64 := by decide
    have hne12_10 : (0x12#64 : BitVec 64) ≠ 0x10#64 := by decide
    have hne12_11 : (0x12#64 : BitVec 64) ≠ 0x11#64 := by decide
    have hne13_10 : (0x13#64 : BitVec 64) ≠ 0x10#64 := by decide
    have hne13_11 : (0x13#64 : BitVec 64) ≠ 0x11#64 := by decide
    have hne13_12 : (0x13#64 : BitVec 64) ≠ 0x12#64 := by decide
    have hne10_11 : (0x10#64 : BitVec 64) ≠ 0x11#64 := by decide
    have hne10_12 : (0x10#64 : BitVec 64) ≠ 0x12#64 := by decide
    have hne10_13 : (0x10#64 : BitVec 64) ≠ 0x13#64 := by decide
    have hne10_20 : (0x10#64 : BitVec 64) ≠ 0x20#64 := by decide
    have hne10_21 : (0x10#64 : BitVec 64) ≠ 0x21#64 := by decide
    have hne11_12 : (0x11#64 : BitVec 64) ≠ 0x12#64 := by decide
    have hne11_13 : (0x11#64 : BitVec 64) ≠ 0x13#64 := by decide
    have hne11_20 : (0x11#64 : BitVec 64) ≠ 0x20#64 := by decide
    have hne11_21 : (0x11#64 : BitVec 64) ≠ 0x21#64 := by decide
    have hne12_13 : (0x12#64 : BitVec 64) ≠ 0x13#64 := by decide
    have hne12_20 : (0x12#64 : BitVec 64) ≠ 0x20#64 := by decide
    have hne12_21 : (0x12#64 : BitVec 64) ≠ 0x21#64 := by decide
    have hne13_20 : (0x13#64 : BitVec 64) ≠ 0x20#64 := by decide
    have hne13_21 : (0x13#64 : BitVec 64) ≠ 0x21#64 := by decide
    simp only [hwWalk, walkLong4_eq, toPhysMem, cpu0, mem0, ring3WitnessMem]
    by_cases h0 : ((va >>> 39) &&& 0x1FF#64).toNat = 0
    · by_cases h1 : ((va >>> 30) &&& 0x1FF#64).toNat = 0
      · by_cases h2 : ((va >>> 21) &&& 0x1FF#64).toNat = 0
        · by_cases h3 : ((va >>> 12) &&& 0x1FF#64).toNat = 1
          · simp only [h0, h1, h2, h3, and_self, false_and, ↓reduceIte,
              hf1, hf2, hf3, hf4, hp1, hp2, hp3, hp4, Bool.not_true, Bool.false_eq_true,
              Option.map_some, hne11_10, hne12_10, hne12_11, hne13_10, hne13_11, hne13_12]
          · simp only [h0, h1, h2, h3, and_self, and_false, false_and, ↓reduceIte,
              hf1, hf2, hf3, hp0, hp1, hp2, hp3, Bool.not_true, Bool.not_false,
              Bool.false_eq_true, Option.map_none,
              hne11_10, hne12_10, hne12_11, hne13_10, hne13_11, hne13_12, hne13_20, hne13_21]
        · simp only [h0, h1, h2, and_self, and_false, false_and, ↓reduceIte,
            hf1, hf2, hp0, hp1, hp2, Bool.not_true, Bool.not_false,
            Bool.false_eq_true, Option.map_none,
            hne11_10, hne12_10, hne12_11, hne12_13, hne12_20, hne12_21]
      · have hp5 : checkPerm64 0x11001#64 { user := true, write := true, exec := false, nx := false } = false := by decide
        by_cases h1' : ((va >>> 30) &&& 0x1FF#64).toNat = 3
        · have h30 : ((3 : Nat) = 0) = False := by decide
          simp only [h0, h1, h1', h30, true_and, and_self, and_false, false_and, ↓reduceIte,
            hf1, hp1, hp5, Bool.not_true, Bool.not_false,
            Bool.false_eq_true, Option.map_none,
            hne11_10, hne11_12, hne11_13, hne11_20, hne11_21]
        · simp only [h0, h1, h1', and_self, and_false, false_and, ↓reduceIte,
            hf1, hp0, hp1, Bool.not_true, Bool.not_false,
            Bool.false_eq_true, Option.map_none,
            hne11_10, hne11_12, hne11_13, hne11_20, hne11_21]
    · simp only [h0, and_false, false_and, ↓reduceIte, hp0, Bool.not_false,
        Option.map_none, hne10_11, hne10_12, hne10_13, hne10_20, hne10_21]
  have n10 : ∀ x : BitVec 64, x ∈ [0x11#64, 0x12#64, 0x13#64, 0x20#64, 0x21#64] → (0x10#64 : BitVec 64) ≠ x := by
    intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl | rfl | rfl <;> decide
  have n11 : ∀ x : BitVec 64, x ∈ [0x10#64, 0x12#64, 0x13#64, 0x20#64, 0x21#64] → (0x11#64 : BitVec 64) ≠ x := by
    intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl | rfl | rfl <;> decide
  have n12 : ∀ x : BitVec 64, x ∈ [0x10#64, 0x11#64, 0x13#64, 0x20#64, 0x21#64] → (0x12#64 : BitVec 64) ≠ x := by
    intro x hx; simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl | rfl | rfl <;> decide
  -- Where the present entries of each table point.
  have e10 : ∀ i, (mem0 0x10#64 i &&& 1#64) ≠ 0#64 → frame64 (mem0 0x10#64 i) = 0x11#64 := by
    intro i h
    by_cases hi : i = 0
    · subst hi; decide
    · simp [mem0, ring3WitnessMem, hi, n10] at h
  have e11 : ∀ i, (mem0 0x11#64 i &&& 1#64) ≠ 0#64 →
      frame64 (mem0 0x11#64 i) = 0x12#64 ∨ frame64 (mem0 0x11#64 i) = 0x11#64 := by
    intro i h
    by_cases hi : i = 0
    · subst hi; left; decide
    · by_cases hi3 : i = 3
      · subst hi3; right; decide
      · simp [mem0, ring3WitnessMem, hi, hi3, n11] at h
  have e12 : ∀ i, (mem0 0x12#64 i &&& 1#64) ≠ 0#64 → frame64 (mem0 0x12#64 i) = 0x13#64 := by
    intro i h
    by_cases hi : i = 0
    · subst hi; decide
    · simp [mem0, ring3WitnessMem, hi, n12] at h
  have hpt_not_2 : ¬ isPtFrame cpu0.mem cpu0.pagingMode cpu0.cr3 cpu0.paePdpt 0x2#64 := by
    show ¬ isPtFrame mem0 .long64 0x10#64 _ 0x2#64
    simp only [isPtFrame]
    rintro (h | ⟨i0, p0, hf⟩ | ⟨i0, i1, p0, p1, hf⟩ | ⟨i0, i1, i2, p0, p1, p2, hf⟩)
    · revert h; decide
    · rw [e10 i0 p0] at hf; revert hf; decide
    · rw [e10 i0 p0] at p1 hf
      rcases e11 i1 p1 with h | h <;> rw [h] at hf <;> revert hf <;> decide
    · rw [e10 i0 p0] at p1 p2 hf
      rcases e11 i1 p1 with h | h <;> rw [h] at p2 hf
      · rw [e12 i2 p2] at hf; revert hf; decide
      · rcases e11 i2 p2 with h' | h' <;> rw [h'] at hf <;> revert hf <;> decide
  have hinv0 : UnifiedRing3Inv cpu0 (fun f => f = 0x3#64) 0x100000#32 0x08#16 0x1B#16 := {
    cpl_eq_3 := rfl
    guest_cs := .inr (by simp [cpu0])
    iopl_lt_3 := by decide
    if_enabled := by decide
    gdt_safe := by
      rw [hgdt_eq]
      exact {
        len_eq := by decide
        no_call_gate := by
          intro d hd
          simp only [gdt0, ring3WitnessGdt, List.mem_append, List.mem_cons, List.not_mem_nil, or_false,
            List.mem_replicate] at hd
          rcases hd with (rfl | rfl | rfl) | ⟨_, rfl⟩ <;> (unfold NoRing3CallGate; decide)
        kernel_cs_code := by intro d hd; simp only [gdt0, ring3WitnessGdt] at hd; injection hd with h; subst h; decide
        kernel_cs64_code := by intro d hd; simp only [gdt0, ring3WitnessGdt] at hd; injection hd with h; subst h; decide
      }
    ldt_safe := by rw [hldt_eq]; intro d hd; simp at hd
    kernel_cs_sel := Or.inl rfl
    user_int_sel_ring3 := by
      rw [hgdt_eq, hldt_eq]
      intro d hd hp _
      have : lookupDesc gdt0 [] 0x1B#16 = some 0#64 := by decide
      rw [this] at hd; injection hd with h; subst h; simp [descPresent] at hp
    idt_len := by dsimp only [UnifiedCpuState.idt, readTable, cpu0]; exact List.length_ofFn
    idt_safe := by
      intro v hv g hg
      rw [hidt_get v hv] at hg; injection hg with h; subst h
      have hf := mkKernelIdtGate_fields 0x08#16 (0x100000#32 + BitVec.ofNat 32 (v * 8))
      refine ⟨hf.1, Or.inr ⟨hf.2.1, ?_⟩⟩
      rw [hf.2.2, Nat.mod_eq_of_lt hv]
    kernel_mem_protected := by
      intro va pf hw; rw [hwalk_char va] at hw; split at hw
      · injection hw with h; subst h; decide
      · cases hw
    pt_frames_protected := by
      intro va pf hw; rw [hwalk_char va] at hw; split at hw
      · injection hw with h; subst h; exact hpt_not_2
      · cases hw
    desc_frames_protected := by
      intro va pf hw; rw [hwalk_char va] at hw; split at hw
      · injection hw with h; subst h; simp only [isDescFrame, cpu0]; decide
      · cases hw
  }
  have hgp0 : ∀ g, cpu0.idt[13]? = some g → gateSelector g ≠ 0x1B#16 := by
    intro g hg; rw [hidt_get 13 (by omega)] at hg; injection hg with h; subst h
    rw [(mkKernelIdtGate_fields _ _).2.1]; decide
  have hpf0 : ∀ g, cpu0.idt[14]? = some g → gateSelector g ≠ 0x1B#16 := by
    intro g hg; rw [hidt_get 14 (by omega)] at hg; injection hg with h; subst h
    rw [(mkKernelIdtGate_fields _ _).2.1]; decide
  have hwalk1000 : hwWalk cpu0.pagingMode (toPhysMem cpu0.mem) cpu0.cr3 cpu0.paePdpt 0x1000#64
      { user := true, write := true, exec := false, nx := cpu0.nxe } = some 0x2#64 := by
    rw [hwalk_char 0x1000#64]; decide
  have hwalk2000 : hwWalk cpu0.pagingMode (toPhysMem cpu0.mem) cpu0.cr3 cpu0.paePdpt 0x2000#64
      { user := true, write := true, exec := false, nx := cpu0.nxe } = none := by
    rw [hwalk_char 0x2000#64]; decide
  let cpu1 : UnifiedCpuState := { cpu0 with mem := writeUnifiedMem cpu0.mem 0x2#64 0 0xDEADBEEF#64 }
  have hstep1 : unifiedStep cpu0 (.memWrite 0x1000#64 0 0xDEADBEEF#64) = .ring3 cpu1 := by
    simp [unifiedStep, cpu0, hwalk1000, cpu1]
  have hsafe1 := unified_ring3_step_safe cpu0 (fun f => f = 0x3#64) 0x100000#32 0x08#16 0x1B#16
    hinv0 hgp0 hpf0 (.memWrite 0x1000#64 0 0xDEADBEEF#64)
  rw [hstep1] at hsafe1
  have hstep2 : ∃ sel off, unifiedStep cpu0 (.memWrite 0x2000#64 0 0xBAD#64) = .trapRing0 14 sel off := by
    simp only [unifiedStep, show (cpu0.cpl == 3) = true by rfl, hwalk2000]
    rcases unifiedDeliverException_valid cpu0 (fun f => f = 0x3#64) 0x100000#32 0x08#16 0x1B#16
      hinv0 14 (by omega) hpf0 with ⟨sel, off, heq, _, _⟩
    exact ⟨sel, off, heq⟩
  exact ⟨cpu0, cpu1, hinv0, hgp0, hpf0, hstep1, by simp [cpu1, writeUnifiedMem],
    hsafe1.1,
    hsafe1.2.2.1 0x10#64 0 (Or.inl rfl),
    hsafe1.2.2.2.1 0x20#64 1 (Or.inl rfl),
    hsafe1.2.2.2.1 0x21#64 14 (Or.inr (Or.inr rfl)),
    hsafe1.2.1 0x3#64 0 rfl,
    hstep2, rfl, rfl, rfl⟩

end X86.UnifiedCpuIsolation
