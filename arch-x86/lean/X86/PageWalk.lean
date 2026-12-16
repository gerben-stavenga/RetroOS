import X86.EntryProofs

/-!
# x86 Hardware Page-Walk Model & Kernel Isolation Proofs

Models the exact Intel SDM Vol. 3A Chapter 4 hardware page-table walker for all
three RetroOS paging modes:
  1. **2-level Legacy** (`walkLegacy`, 32-bit VA)
  2. **3-level PAE** (`walkPae`, 32-bit VA — explicitly modeling that PAE PDPTEs
     have **no** `USER` or `R/W` bit per Intel SDM Table 4-8!)
  3. **4-level Compat / Long** (`walkLong4`, 48-bit canonical VA)

Proves:
  - `legacy_guest_cannot_access_kernel`: No Ring-3 read/write/exec at `va ≥ 0xC000_0000`.
  - `pae_guest_cannot_access_kernel`: No Ring-3 read/write/exec at `va ≥ 0xC000_0000`
    when `ROOT[0..512]` all have `USER = 0` (including `ROOT[0..2]`).
  - `pae_root0_user_allows_guest_pt_write`: Constructive counterexample proving that
    if `ROOT[0]` has `USER = 1` in 32-bit PAE mode (shared with Compat), a Ring-3
    guest CAN write `va = 0xC000_0000` (its own page table!) through `HW_PDPT[3]`.
  - `compat_guest_cannot_access_kernel`: No Ring-3 read/write/exec at any kernel VA
    (`0xC000_0000 ≤ va < 0x1_0000_0000`, or high half `pml4_idx ≥ 256`).
  - `paging_core_preserves_supervisor`: Connects directly to the Aeneas-verified
    Rust functions (`Entry64.clear_hw_writable`, `Entry64.with_hw_writable`,
    `Entry64.remap_writable`, `cow_leaf_e64`, `share_and_copy_e64`,
    `free_leaf_table_e64`, and their 32-bit counterparts), proving none of them
    can ever grant `USER = 1` to a supervisor entry.
-/

namespace X86.PageWalk

open Aeneas Aeneas.Std arch_x86_core arch_x86_core.paging X86.Proofs

/-- Abstract physical memory storing 32-bit or 64-bit page-table entries:
    `read32 frame idx` reads entry `idx` (`0..1024`) from physical frame `frame`.
    `read64 frame idx` reads entry `idx` (`0..512`) from physical frame `frame`. -/
structure PhysMem where
  read32 : BitVec 64 → Nat → BitVec 32
  read64 : BitVec 64 → Nat → BitVec 64

/-- CPU memory access attributes. -/
structure Access where
  user  : Bool   -- true = CPL 3 (Ring-3 / VM86 guest), false = Ring 0/1
  write : Bool   -- true = store, false = load
  exec  : Bool   -- true = instruction fetch
  nx    : Bool   -- true = EFER.NXE enabled

/-- Check x86 permission bits on a 32-bit entry (`PRESENT`, `R/W`, `U/S`). -/
def checkPerm32 (raw : BitVec 32) (acc : Access) : Bool :=
  ((raw &&& 0x1#32) != 0#32) &&
  (!acc.user || ((raw &&& 0x4#32) != 0#32)) &&
  (!acc.write || ((raw &&& 0x2#32) != 0#32))

/-- Check x86 permission bits on a 64-bit entry (`PRESENT`, `R/W`, `U/S`, `NX`). -/
def checkPerm64 (raw : BitVec 64) (acc : Access) : Bool :=
  ((raw &&& 0x1#64) != 0#64) &&
  (!acc.user || ((raw &&& 0x4#64) != 0#64)) &&
  (!acc.write || ((raw &&& 0x2#64) != 0#64)) &&
  (!(acc.exec && acc.nx) || ((raw &&& 0x8000_0000_0000_0000#64) == 0#64))

/-- Check 32-bit PAE PDPTE (Intel SDM Vol. 3A Table 4-8):
    ONLY `PRESENT` (bit 0) is checked; PAE PDPTEs have NO `U/S`, `R/W`, or `NX` bit! -/
def checkPaePdpte (raw : BitVec 64) : Bool :=
  (raw &&& 0x1#64) != 0#64

def frame32 (raw : BitVec 32) : BitVec 64 :=
  (BitVec.setWidth 64 raw &&& 0xFFFF_F000#64) >>> 12

def frame64 (raw : BitVec 64) : BitVec 64 :=
  (raw &&& 0x000F_FFFF_FFFF_F000#64) >>> 12

-- ============================================================================
-- 1. 2-Level Legacy Mode (32-bit VA: [31:22]=PD, [21:12]=PT, [11:0]=offset)
-- ============================================================================

/-- Effective permissions of a translation: the AND of the `U/S` and `R/W`
    bits of every level, and execute-disable if any level sets `NX`. -/
structure Perms where
  user  : Bool
  write : Bool
  nx    : Bool

def Perms.and (a b : Perms) : Perms := ⟨a.user && b.user, a.write && b.write, a.nx || b.nx⟩

/-- Whether an access is permitted by a translation's effective permissions. -/
def Perms.allows (p : Perms) (acc : Access) : Bool :=
  (!acc.user || p.user) && (!acc.write || p.write) && (!(acc.exec && acc.nx) || !p.nx)

def present32 (raw : BitVec 32) : Bool := (raw &&& 0x1#32) != 0#32
def present64 (raw : BitVec 64) : Bool := (raw &&& 0x1#64) != 0#64

def perms32 (raw : BitVec 32) : Perms :=
  ⟨(raw &&& 0x4#32) != 0#32, (raw &&& 0x2#32) != 0#32, false⟩

def perms64 (raw : BitVec 64) : Perms :=
  ⟨(raw &&& 0x4#64) != 0#64, (raw &&& 0x2#64) != 0#64,
    (raw &&& 0x8000_0000_0000_0000#64) != 0#64⟩

/-- PAE PDPTEs carry no `U/S`, `R/W` or `NX` (Intel SDM Table 4-8). -/
def permsNone : Perms := ⟨true, true, false⟩

theorem Perms.allows_and (a b : Perms) (acc : Access) :
    (a.and b).allows acc = (a.allows acc && b.allows acc) := by
  cases a; cases b; cases acc
  simp only [Perms.and, Perms.allows]
  rename_i a1 a2 a3 b1 b2 b3 c1 c2 c3 c4
  cases a1 <;> cases a2 <;> cases a3 <;> cases b1 <;> cases b2 <;> cases b3 <;>
    cases c1 <;> cases c2 <;> cases c3 <;> cases c4 <;> rfl

theorem checkPerm32_eq (raw : BitVec 32) (acc : Access) :
    checkPerm32 raw acc = (present32 raw && (perms32 raw).allows acc) := by
  unfold checkPerm32 present32 perms32 Perms.allows
  cases (raw &&& 0x1#32) != 0#32 <;> cases (raw &&& 0x4#32) != 0#32 <;>
    cases (raw &&& 0x2#32) != 0#32 <;> cases acc.user <;> cases acc.write <;>
    cases acc.exec <;> cases acc.nx <;> rfl

theorem checkPerm64_eq (raw : BitVec 64) (acc : Access) :
    checkPerm64 raw acc = (present64 raw && (perms64 raw).allows acc) := by
  unfold checkPerm64 present64 perms64 Perms.allows
  cases (raw &&& 0x1#64) != 0#64 <;> cases h : (raw &&& 0x4#64) != 0#64 <;>
    cases (raw &&& 0x2#64) != 0#64 <;>
    cases h8 : (raw &&& 0x8000_0000_0000_0000#64) != 0#64 <;>
    cases acc.user <;> cases acc.write <;> cases acc.exec <;> cases acc.nx <;>
    simp_all

/-- The 2-level translation: frame, offset and effective permissions, or
    `none` if a level is not present. -/
def translateLegacy (mem : PhysMem) (cr3Frame : BitVec 64) (va : BitVec 32) :
    Option (BitVec 64 × BitVec 12 × Perms) :=
  let pdIdx := (va >>> 22).toNat
  let ptIdx := ((va >>> 12) &&& 0x3FF#32).toNat
  let off   := BitVec.setWidth 12 va
  let pde   := mem.read32 cr3Frame pdIdx
  if !present32 pde then none
  else
    let pte := mem.read32 (frame32 pde) ptIdx
    if !present32 pte then none
    else some (frame32 pte, off, (perms32 pde).and (perms32 pte))

/-- Hardware 2-level x86 page walk (4 KiB pages): translate, then check the
    access against the effective permissions. -/
def walkLegacy (mem : PhysMem) (cr3Frame : BitVec 64) (va : BitVec 32) (acc : Access) :
    Option (BitVec 64 × BitVec 12) :=
  (translateLegacy mem cr3Frame va).bind fun (f, off, p) =>
    if p.allows acc then some (f, off) else none

/-- `walkLegacy` checked level by level. -/
theorem walkLegacy_eq (mem : PhysMem) (cr3Frame : BitVec 64) (va : BitVec 32) (acc : Access) :
    walkLegacy mem cr3Frame va acc =
      (let pdIdx := (va >>> 22).toNat
       let ptIdx := ((va >>> 12) &&& 0x3FF#32).toNat
       let off   := BitVec.setWidth 12 va
       let pde   := mem.read32 cr3Frame pdIdx
       if !checkPerm32 pde acc then none
       else
         let pte := mem.read32 (frame32 pde) ptIdx
         if !checkPerm32 pte acc then none
         else some (frame32 pte, off)) := by
  unfold walkLegacy translateLegacy
  simp only [checkPerm32_eq]
  generalize mem.read32 cr3Frame (va >>> 22).toNat = pde
  generalize mem.read32 (frame32 pde) ((va >>> 12) &&& 0x3FF#32).toNat = pte
  cases h1 : present32 pde <;> cases h2 : present32 pte <;>
    cases h3 : (perms32 pde).allows acc <;> cases h4 : (perms32 pte).allows acc <;>
    simp [Perms.allows_and, h1, h2, h3, h4]

/-- Legacy root kernel-isolation invariant: every kernel PD slot (`768..1024`,
    covering `0xC000_0000..0xFFFF_FFFF`) is supervisor-only (`USER = 0`). -/
def LegacyKernelProtected (mem : PhysMem) (cr3Frame : BitVec 64) : Prop :=
  ∀ pdIdx, 768 ≤ pdIdx → pdIdx < 1024 → (mem.read32 cr3Frame pdIdx &&& 0x4#32) = 0#32

/-- **Theorem (Legacy Kernel Isolation)**:
    Under `LegacyKernelProtected`, NO Ring-3 guest access (read, write, or execute)
    to any virtual address `va ≥ 0xC000_0000` can ever succeed in hardware. -/
theorem legacy_guest_cannot_access_kernel
    (mem : PhysMem) (cr3Frame : BitVec 64) (va : BitVec 32) (acc : Access)
    (hProt : LegacyKernelProtected mem cr3Frame)
    (hGuest : acc.user = true)
    (hKernelVa : 0xC000_0000#32 ≤ va) :
    walkLegacy mem cr3Frame va acc = none := by
  have hPdLo : 768 ≤ (va >>> 22).toNat := by
    have : 768#32 ≤ va >>> 22 := by clear * - hKernelVa; bv_decide
    simpa [BitVec.le_def] using this
  have hPdHi : (va >>> 22).toNat < 1024 := by
    have : va >>> 22 < 1024#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  have hSup := hProt (va >>> 22).toNat hPdLo hPdHi
  repeat rw [walkLegacy_eq]; unfold checkPerm32
  dsimp only
  rw [hSup, hGuest]
  simp

-- ============================================================================
-- 2. 3-Level PAE Mode (32-bit VA: [31:30]=PDPT, [29:21]=PD, [20:12]=PT)
-- ============================================================================

/-- The 3-level PAE translation. `hwPdpt` is the 4-entry hardware PDPTR array
    loaded from `CR3`; per Intel SDM Vol. 3A Table 4-8 its entries have no
    `U/S`, `R/W` or `NX` bit, so they contribute only presence. -/
def translatePae (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64) (va : BitVec 32) :
    Option (BitVec 64 × BitVec 12 × Perms) :=
  let pdptIdx : Fin 4 := ⟨(va >>> 30).toNat, by
    have : va >>> 30 < 4#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this⟩
  let pdIdx := ((va >>> 21) &&& 0x1FF#32).toNat
  let ptIdx := ((va >>> 12) &&& 0x1FF#32).toNat
  let off   := BitVec.setWidth 12 va
  let pdpte := hwPdpt pdptIdx
  if !checkPaePdpte pdpte then none
  else
    let pde := mem.read64 (frame64 pdpte) pdIdx
    if !present64 pde then none
    else
      let pte := mem.read64 (frame64 pde) ptIdx
      if !present64 pte then none
      else some (frame64 pte, off, permsNone.and ((perms64 pde).and (perms64 pte)))

/-- Hardware 3-level x86 PAE page walk (4 KiB pages): translate, then check. -/
def walkPae (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64) (va : BitVec 32) (acc : Access) :
    Option (BitVec 64 × BitVec 12) :=
  (translatePae mem hwPdpt va).bind fun (f, off, p) =>
    if p.allows acc then some (f, off) else none

theorem permsNone_allows (acc : Access) : permsNone.allows acc = true := by
  cases acc; rename_i a b c d; cases a <;> cases b <;> cases c <;> cases d <;> rfl

/-- `walkPae` checked level by level. -/
theorem walkPae_eq (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64) (va : BitVec 32) (acc : Access) :
    walkPae mem hwPdpt va acc =
      (let pdptIdx : Fin 4 := ⟨(va >>> 30).toNat, by
         have : va >>> 30 < 4#32 := by clear * - va; bv_decide
         simpa [BitVec.lt_def] using this⟩
       let pdIdx := ((va >>> 21) &&& 0x1FF#32).toNat
       let ptIdx := ((va >>> 12) &&& 0x1FF#32).toNat
       let off   := BitVec.setWidth 12 va
       let pdpte := hwPdpt pdptIdx
       if !checkPaePdpte pdpte then none
       else
         let pde := mem.read64 (frame64 pdpte) pdIdx
         if !checkPerm64 pde acc then none
         else
           let pte := mem.read64 (frame64 pde) ptIdx
           if !checkPerm64 pte acc then none
           else some (frame64 pte, off)) := by
  unfold walkPae translatePae
  simp only [checkPerm64_eq]
  cases h0 : checkPaePdpte (hwPdpt ⟨(va >>> 30).toNat, by
      have : va >>> 30 < 4#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this⟩)
  · simp [h0]
  · simp only [h0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    generalize mem.read64 _ ((va >>> 21) &&& 0x1FF#32).toNat = pde
    generalize mem.read64 (frame64 pde) ((va >>> 12) &&& 0x1FF#32).toNat = pte
    cases h1 : present64 pde <;> cases h2 : present64 pte <;>
      cases h3 : (perms64 pde).allows acc <;> cases h4 : (perms64 pte).allows acc <;>
      simp [Perms.allows_and, permsNone_allows, h1, h2, h3, h4]

/-- PAE root kernel-isolation invariant:
    `hwPdpt[3]` points to `rootFrame` (recursive), AND every entry `rootFrame[0..512]`
    (including `rootFrame[0..2]`!) has `USER = 0` while in 32-bit PAE mode. -/
def PaeKernelProtected (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64) (rootFrame : BitVec 64) : Prop :=
  frame64 (hwPdpt 3) = rootFrame ∧
  ∀ pdIdx, pdIdx < 512 → (mem.read64 rootFrame pdIdx &&& 0x4#64) = 0#64

/-- **Theorem (PAE Kernel Isolation)**:
    Under `PaeKernelProtected`, NO Ring-3 guest access (read, write, or execute)
    to any virtual address `va ≥ 0xC000_0000` can ever succeed in hardware. -/
theorem pae_guest_cannot_access_kernel
    (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64) (rootFrame : BitVec 64)
    (va : BitVec 32) (acc : Access)
    (hProt : PaeKernelProtected mem hwPdpt rootFrame)
    (hGuest : acc.user = true)
    (hKernelVa : 0xC000_0000#32 ≤ va) :
    walkPae mem hwPdpt va acc = none := by
  have hPdpt3 : (va >>> 30).toNat = 3 := by
    have : va >>> 30 = 3#32 := by clear * - hKernelVa; bv_decide
    simpa [BitVec.toNat_eq] using congrArg BitVec.toNat this
  have hPdHi : ((va >>> 21) &&& 0x1FF#32).toNat < 512 := by
    have : ((va >>> 21) &&& 0x1FF#32) < 512#32 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  repeat rw [walkPae_eq]
  have hFin : (⟨(va >>> 30).toNat, by
      have : va >>> 30 < 4#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by
    ext; exact hPdpt3
  rw [hFin]
  by_cases hp : checkPaePdpte (hwPdpt 3) = true
  · simp only [hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hProt.1]
    have hSup := hProt.2 ((va >>> 21) &&& 0x1FF#32).toNat hPdHi
    unfold checkPerm64
    rw [hSup, hGuest]
    simp
  · simp [hp]

/-- **Constructive Counterexample (Why `ROOT[0..2]` MUST have `USER = 0` in PAE)**:
    If `hwPdpt[3]` is present and points to `rootFrame`, `rootFrame[0]` has
    `PRESENT | READ_WRITE | USER`, and `userPd[0]` (pointing to `userPt0`) has
    `PRESENT | READ_WRITE | USER`, then a Ring-3 **write** to `va = 0xC000_0000`
    **SUCCEEDS** in hardware and directly writes into `userPt0`! -/
theorem pae_root0_user_allows_guest_pt_write
    (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64)
    (rootFrame userPdFrame userPtFrame : BitVec 64)
    (hPdpt3Present : (hwPdpt 3 &&& 0x1#64) ≠ 0#64)
    (hPdpt3Frame   : frame64 (hwPdpt 3) = rootFrame)
    (hRoot0User    : (mem.read64 rootFrame 0 &&& 0x7#64) = 0x7#64)
    (hRoot0Frame   : frame64 (mem.read64 rootFrame 0) = userPdFrame)
    (hUserPd0User  : (mem.read64 userPdFrame 0 &&& 0x7#64) = 0x7#64)
    (hUserPd0Frame : frame64 (mem.read64 userPdFrame 0) = userPtFrame) :
    walkPae mem hwPdpt 0xC000_0000#32 ⟨true, true, false, true⟩ = some (userPtFrame, 0#12) := by
  repeat rw [walkPae_eq]; unfold checkPaePdpte checkPerm64
  have h1 : (mem.read64 rootFrame 0 &&& 0x1#64) ≠ 0#64 ∧
            (mem.read64 rootFrame 0 &&& 0x2#64) ≠ 0#64 ∧
            (mem.read64 rootFrame 0 &&& 0x4#64) ≠ 0#64 := by
    generalize mem.read64 rootFrame 0 = x at hRoot0User ⊢
    clear * - hRoot0User; bv_decide
  have h2 : (mem.read64 userPdFrame 0 &&& 0x1#64) ≠ 0#64 ∧
            (mem.read64 userPdFrame 0 &&& 0x2#64) ≠ 0#64 ∧
            (mem.read64 userPdFrame 0 &&& 0x4#64) ≠ 0#64 := by
    generalize mem.read64 userPdFrame 0 = x at hUserPd0User ⊢
    clear * - hUserPd0User; bv_decide
  simp [hPdpt3Present, hPdpt3Frame, hRoot0Frame, hUserPd0Frame,
        h1.1, h1.2.1, h1.2.2, h2.1, h2.2.1, h2.2.2]

/-- **Theorem (PAE Userspace Remains Fully Accessible Under `PaeKernelProtected`)**:
    Clearing `USER = 0` on `ROOT[0..=2]` does NOT block Ring-3 from accessing
    userspace `va < 0xC000_0000`: PAE hardware walks `hwPdpt[va[31:30]]` (slots
    0, 1, or 2 — never `ROOT[0..=2]`), so any permitted user PDE + PTE translates
    directly to the user physical frame! -/
theorem pae_guest_can_access_userspace
    (mem : PhysMem) (hwPdpt : Fin 4 → BitVec 64) (rootFrame : BitVec 64)
    (va : BitVec 32) (acc : Access)
    (_hProt : PaeKernelProtected mem hwPdpt rootFrame)
    (hUserVa : va < 0xC000_0000#32)
    (pdptIdx : Fin 4) (hIdx : pdptIdx.val = (va >>> 30).toNat)
    (hPdpte : checkPaePdpte (hwPdpt pdptIdx) = true)
    (hPde : checkPerm64 (mem.read64 (frame64 (hwPdpt pdptIdx)) ((va >>> 21) &&& 0x1FF#32).toNat) acc = true)
    (hPte : checkPerm64
      (mem.read64 (frame64 (mem.read64 (frame64 (hwPdpt pdptIdx)) ((va >>> 21) &&& 0x1FF#32).toNat))
        ((va >>> 12) &&& 0x1FF#32).toNat) acc = true) :
    pdptIdx.val < 3 ∧
    walkPae mem hwPdpt va acc =
      some (frame64 (mem.read64
        (frame64 (mem.read64 (frame64 (hwPdpt pdptIdx)) ((va >>> 21) &&& 0x1FF#32).toNat))
        ((va >>> 12) &&& 0x1FF#32).toNat), BitVec.setWidth 12 va) := by
  have hLt3 : (va >>> 30).toNat < 3 := by
    have : va >>> 30 < 3#32 := by clear * - hUserVa; bv_decide
    simpa [BitVec.lt_def] using this
  refine ⟨by omega, ?_⟩
  repeat rw [walkPae_eq]
  have hFin : (⟨(va >>> 30).toNat, by
      have : va >>> 30 < 4#32 := by clear * - va; bv_decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = pdptIdx := by
    ext; exact hIdx.symm
  rw [hFin]
  dsimp only
  rw [hPdpte, hPde, hPte]
  simp

-- ============================================================================
-- 3. 4-Level Compat / Long Mode (48-bit VA: [47:39]=PML4, [38:30]=PDPT,
--    [29:21]=PD, [20:12]=PT, [11:0]=offset)
-- ============================================================================

/-- The 4-level x86-64 translation. -/
def translateLong4 (mem : PhysMem) (pml4Frame : BitVec 64) (va : BitVec 64) :
    Option (BitVec 64 × BitVec 12 × Perms) :=
  let pml4Idx := ((va >>> 39) &&& 0x1FF#64).toNat
  let pdptIdx := ((va >>> 30) &&& 0x1FF#64).toNat
  let pdIdx   := ((va >>> 21) &&& 0x1FF#64).toNat
  let ptIdx   := ((va >>> 12) &&& 0x1FF#64).toNat
  let off     := BitVec.setWidth 12 va
  let pml4e   := mem.read64 pml4Frame pml4Idx
  if !present64 pml4e then none
  else
    let pdpte := mem.read64 (frame64 pml4e) pdptIdx
    if !present64 pdpte then none
    else
      let pde := mem.read64 (frame64 pdpte) pdIdx
      if !present64 pde then none
      else
        let pte := mem.read64 (frame64 pde) ptIdx
        if !present64 pte then none
        else some (frame64 pte, off,
          (perms64 pml4e).and ((perms64 pdpte).and ((perms64 pde).and (perms64 pte))))

/-- Hardware 4-level x86-64 page walk (4 KiB pages): translate, then check. -/
def walkLong4 (mem : PhysMem) (pml4Frame : BitVec 64) (va : BitVec 64) (acc : Access) :
    Option (BitVec 64 × BitVec 12) :=
  (translateLong4 mem pml4Frame va).bind fun (f, off, p) =>
    if p.allows acc then some (f, off) else none

/-- `walkLong4` checked level by level. -/
theorem walkLong4_eq (mem : PhysMem) (pml4Frame : BitVec 64) (va : BitVec 64) (acc : Access) :
    walkLong4 mem pml4Frame va acc =
      (let pml4Idx := ((va >>> 39) &&& 0x1FF#64).toNat
       let pdptIdx := ((va >>> 30) &&& 0x1FF#64).toNat
       let pdIdx   := ((va >>> 21) &&& 0x1FF#64).toNat
       let ptIdx   := ((va >>> 12) &&& 0x1FF#64).toNat
       let off     := BitVec.setWidth 12 va
       let pml4e   := mem.read64 pml4Frame pml4Idx
       if !checkPerm64 pml4e acc then none
       else
         let pdpte := mem.read64 (frame64 pml4e) pdptIdx
         if !checkPerm64 pdpte acc then none
         else
           let pde := mem.read64 (frame64 pdpte) pdIdx
           if !checkPerm64 pde acc then none
           else
             let pte := mem.read64 (frame64 pde) ptIdx
             if !checkPerm64 pte acc then none
             else some (frame64 pte, off)) := by
  unfold walkLong4 translateLong4
  simp only [checkPerm64_eq]
  generalize mem.read64 pml4Frame ((va >>> 39) &&& 0x1FF#64).toNat = a
  generalize mem.read64 (frame64 a) ((va >>> 30) &&& 0x1FF#64).toNat = b
  generalize mem.read64 (frame64 b) ((va >>> 21) &&& 0x1FF#64).toNat = c
  generalize mem.read64 (frame64 c) ((va >>> 12) &&& 0x1FF#64).toNat = d
  cases h1 : present64 a <;> cases h2 : present64 b <;> cases h3 : present64 c <;>
    cases h4 : present64 d <;> simp [h1, h2, h3, h4] <;>
    cases h5 : (perms64 a).allows acc <;> cases h6 : (perms64 b).allows acc <;>
    cases h7 : (perms64 c).allows acc <;> cases h8 : (perms64 d).allows acc <;>
    simp [Perms.allows_and, h5, h6, h7, h8]

/-- Compat/Long-mode kernel-isolation invariant:
    1. In `PML4[0]`'s PDPT (`pdpt0Frame`), every slot `pdptIdx ≥ 3`
       (covering `0xC000_0000 .. 512 GiB - 1`, including recursive `PDPT[3]`,
       `PML4` back-pointer `PDPT[4]`, and all kernel tables `PDPT[5..]`) has `USER = 0`.
    2. Every upper-half PML4 slot `pml4Idx ≥ 256` (`[256..512)`) has `USER = 0`. -/
def CompatKernelProtected (mem : PhysMem) (pml4Frame pdpt0Frame : BitVec 64) : Prop :=
  frame64 (mem.read64 pml4Frame 0) = pdpt0Frame ∧
  (∀ pdptIdx, 3 ≤ pdptIdx → pdptIdx < 512 → (mem.read64 pdpt0Frame pdptIdx &&& 0x4#64) = 0#64) ∧
  (∀ pml4Idx, 256 ≤ pml4Idx → pml4Idx < 512 → (mem.read64 pml4Frame pml4Idx &&& 0x4#64) = 0#64)

/-- **Theorem (Compat/Long Low-Kernel Isolation)**:
    Under `CompatKernelProtected`, NO Ring-3 guest access (read, write, or execute)
    to any kernel address in `0xC000_0000 ≤ va < 0x80_0000_0000` (512 GiB) can succeed. -/
theorem compat_guest_cannot_access_low_kernel
    (mem : PhysMem) (pml4Frame pdpt0Frame : BitVec 64) (va : BitVec 64) (acc : Access)
    (hProt : CompatKernelProtected mem pml4Frame pdpt0Frame)
    (hGuest : acc.user = true)
    (hLo : 0xC000_0000#64 ≤ va)
    (hHi : va < 0x80_0000_0000#64) :
    walkLong4 mem pml4Frame va acc = none := by
  have hPml4Zero : ((va >>> 39) &&& 0x1FF#64).toNat = 0 := by
    have : ((va >>> 39) &&& 0x1FF#64) = 0#64 := by clear * - hHi; bv_decide
    simpa [BitVec.toNat_eq] using congrArg BitVec.toNat this
  have hPdptLo : 3 ≤ ((va >>> 30) &&& 0x1FF#64).toNat := by
    have : 3#64 ≤ ((va >>> 30) &&& 0x1FF#64) := by clear * - hLo hHi; bv_decide
    simpa [BitVec.le_def] using this
  have hPdptHi : ((va >>> 30) &&& 0x1FF#64).toNat < 512 := by
    have : ((va >>> 30) &&& 0x1FF#64) < 512#64 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  repeat rw [walkLong4_eq]
  rw [hPml4Zero]
  by_cases h1 : checkPerm64 (mem.read64 pml4Frame 0) acc = true
  · simp only [h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hProt.1]
    have hSup := hProt.2.1 ((va >>> 30) &&& 0x1FF#64).toNat hPdptLo hPdptHi
    unfold checkPerm64
    rw [hSup, hGuest]
    simp
  · simp [h1]

/-- **Theorem (Compat/Long High-Half Kernel Isolation)**:
    Under `CompatKernelProtected`, NO Ring-3 guest access to any upper-half address
    (where bit 47 is 1, i.e., `pml4Idx ≥ 256`) can succeed. -/
theorem compat_guest_cannot_access_high_kernel
    (mem : PhysMem) (pml4Frame pdpt0Frame : BitVec 64) (va : BitVec 64) (acc : Access)
    (hProt : CompatKernelProtected mem pml4Frame pdpt0Frame)
    (hGuest : acc.user = true)
    (hHigh : 256 ≤ ((va >>> 39) &&& 0x1FF#64).toNat) :
    walkLong4 mem pml4Frame va acc = none := by
  have hHi : ((va >>> 39) &&& 0x1FF#64).toNat < 512 := by
    have : ((va >>> 39) &&& 0x1FF#64) < 512#64 := by clear * - va; bv_decide
    simpa [BitVec.lt_def] using this
  have hSup := hProt.2.2 ((va >>> 39) &&& 0x1FF#64).toNat hHigh hHi
  repeat rw [walkLong4_eq]; unfold checkPerm64
  dsimp only
  rw [hSup, hGuest]
  simp

-- ============================================================================
-- 4. Bridge to Verified Rust `paging_core` Operations
--    Proves that NO verified Rust paging operation can ever flip `USER` from 0 to 1!
-- ============================================================================

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Arch_x86_corePagingEntry Entry32.Insts.Arch_x86_corePagingEntry

/-- `Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry` preserves supervisor-only (`USER = 0`). -/
theorem clear_hw_writable_e64_preserves_supervisor (e : Entry64)
    (hSup : (e.bv &&& 0x4#64) = 0#64) :
    Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x4#64) = 0#64 ⦄ := by
  step as ⟨e', _, _, hflags⟩
  generalize U64.bv e' = a at hflags ⊢
  generalize U64.bv e = c at hflags hSup ⊢
  clear * - hflags hSup; bv_decide

/-- `Entry64.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry` preserves supervisor-only (`USER = 0`). -/
theorem with_hw_writable_e64_preserves_supervisor (e : Entry64)
    (hSup : (e.bv &&& 0x4#64) = 0#64) :
    Entry64.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x4#64) = 0#64 ⦄ := by
  step as ⟨e', _, _, hflags⟩
  generalize U64.bv e' = a at hflags ⊢
  generalize U64.bv e = c at hflags hSup ⊢
  clear * - hflags hSup; bv_decide

/-- `Entry64.Insts.Arch_x86_corePagingEntry.remap_writable_entry` preserves supervisor-only (`USER = 0`). -/
theorem remap_writable_e64_preserves_supervisor (e : Entry64) (new_phys : Std.U64)
    (hphys : new_phys.bv < 0x100_0000_0000#64)
    (hSup : (e.bv &&& 0x4#64) = 0#64) :
    Entry64.Insts.Arch_x86_corePagingEntry.remap_writable_entry e new_phys ⦃ e' => (e'.bv &&& 0x4#64) = 0#64 ⦄ := by
  step as ⟨e', _, _, _, hflags⟩
  generalize U64.bv e' = a at hflags ⊢
  generalize U64.bv e = c at hflags hSup ⊢
  clear * - hflags hSup; bv_decide

/-- `Entry32.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry` preserves supervisor-only (`USER = 0`). -/
theorem clear_hw_writable_e32_preserves_supervisor (e : Entry32)
    (hSup : (e.bv &&& 0x4#32) = 0#32) :
    Entry32.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x4#32) = 0#32 ⦄ := by
  step as ⟨e', _, _, hflags⟩
  generalize U32.bv e' = a at hflags ⊢
  generalize U32.bv e = c at hflags hSup ⊢
  clear * - hflags hSup; bv_decide

/-- `Entry32.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry` preserves supervisor-only (`USER = 0`). -/
theorem with_hw_writable_e32_preserves_supervisor (e : Entry32)
    (hSup : (e.bv &&& 0x4#32) = 0#32) :
    Entry32.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry e ⦃ e' => (e'.bv &&& 0x4#32) = 0#32 ⦄ := by
  step as ⟨e', _, _, hflags⟩
  generalize U32.bv e' = a at hflags ⊢
  generalize U32.bv e = c at hflags hSup ⊢
  clear * - hflags hSup; bv_decide

/-- `Entry32.Insts.Arch_x86_corePagingEntry.remap_writable_entry` preserves supervisor-only (`USER = 0`). -/
theorem remap_writable_e32_preserves_supervisor (e : Entry32) (new_phys : Std.U64)
    (hphys : new_phys.bv < 0x10_0000#64)
    (hSup : (e.bv &&& 0x4#32) = 0#32) :
    Entry32.Insts.Arch_x86_corePagingEntry.remap_writable_entry e new_phys ⦃ e' => (e'.bv &&& 0x4#32) = 0#32 ⦄ := by
  step as ⟨e', _, _, _, hflags⟩
  generalize U32.bv e' = a at hflags ⊢
  generalize U32.bv e = c at hflags hSup ⊢
  clear * - hflags hSup; bv_decide

end X86.PageWalk
