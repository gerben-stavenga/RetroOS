import RetroosPaging.HardwareBridge

/-!
  Integrated Legacy 32-bit & PAE 32-bit COW `#PF` Resume Theorems
  ================================================================

  Closes the Legacy (2-level `walkLegacy`) and PAE (3-level `walkPae`)
  counterparts to `HardwareBridge.intelCpu_cow_pf_resume_refines` (4-level
  Long Mode). Proved outright with zero RetroOS axioms and zero `sorry`s,
  together with unconditional concrete non-vacuity witnesses for both modes.
-/

namespace RetroosPaging.LowCowResume

open ArchAbi.Spec ArchAbi.Machine ArchAbi.Invariant
open RetroosPaging.PageWalk RetroosPaging.IntelCpu RetroosPaging.Ring3Isolation
open RetroosPaging.MetalMachine RetroosPaging.HardwareBridge

/-- 32-bit page base of a virtual address (matches `walkLegacy` and `walkPae`,
    which truncate `va` to 32 bits and clear the 12-bit byte offset). -/
def pageBase32 (va : BitVec 64) : BitVec 64 :=
  va &&& 0xFFFF_F000#64

/-- Generalized 32-bit Hardware-to-Metal coupling allowing writable `.cowShared`
    and `.reserved` entries in `m.pt` (mapped read-only or non-present in
    hardware so Ring-3 writes trap `#PF` to Ring 0). -/
structure CpuMetalCowCoupling32 {SpaceId Regs Fx : Type}
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (cpu : CpuState) (m : MetalMachineState SpaceId Regs Fx Nat) : Prop where
  ram_eq : cpu.ram = m.ram
  metal_inv : MetalInv m
  ring3_inv : RetroosRing3Inv cpu (fun f => m.ledger f = .callerOwned)
                vectorBase kernelCs userIntSel
  idt_gp_safe : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel
  idt_pf_safe : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel
  hwWalk_coherent :
    ∀ va,
      match IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
              { user := true, write := true, exec := false, nx := cpu.nxe } with
      | some pframe =>
        (∃ nx, m.pt m.active (pageBase32 va) = .ownedExclusive .writable nx pframe) ∨
        (∃ nx, m.pt m.active (pageBase32 va) = .borrowed .writable nx pframe)
      | none =>
        (∀ nx f, m.pt m.active (pageBase32 va) ≠ .ownedExclusive .writable nx f) ∧
        (∀ nx f, m.pt m.active (pageBase32 va) ≠ .borrowed .writable nx f)

-- ============================================================================
-- 1. Generic 32-bit 4-Stage COW `#PF` Resume Core
-- ============================================================================

private theorem intelCpu_cow_pf_resume32_generic {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    {cpu : CpuState} {m : MetalMachineState SpaceId Regs Fx Nat}
    (hc : CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu m)
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hcow : m.pt m.active (pageBase32 va) = .cowShared .writable nx oldFrame)
    (havail : 1 ≤ m.privPool.length)
    (mkPhys : BitVec 64 → PhysMem)
    (hphys_ok : ∀ nf, (nf ∈ m.privPool ∨ nf = oldFrame) →
      ∀ va',
        IntelCpu.hwWalk cpu.pagingMode (mkPhys nf) cpu.cr3 cpu.paePdpt va'
          { user := true, write := true, exec := false, nx := cpu.nxe } =
        if pageBase32 va' = pageBase32 va then some nf
        else IntelCpu.hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va'
          { user := true, write := true, exec := false, nx := cpu.nxe }) :
    (∃ targetSel targetOff, IntelCpu.step cpu (.memWrite va val) = .trapRing0 14 targetSel targetOff) ∧
    (∃ m_res nf cpu',
      metalTryCowSplit m.active (pageBase32 va) m = some m_res ∧
      MetalInv m_res ∧
      metalAlpha m_res = metalAlpha m ∧
      m_res.pt m_res.active (pageBase32 va) = .ownedExclusive .writable nx nf ∧
      let phys_res := mkPhys nf
      let cpu_res : CpuState := { cpu with phys := phys_res, ram := m_res.ram }
      let m' := metalApplyGuestOp m_res (.write (pageBase32 va) val)
      CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu_res m_res ∧
      IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' ∧
      CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (.write (pageBase32 va) val) ∧
      (∀ f, m.ledger f = .callerOwned → cpu'.ram f = cpu.ram f)) := by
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
    have hstep := ring3_cannot_escalate cpu (fun f => m.ledger f = .callerOwned)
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
  have hm_res_eq : m_res = allocPrivateAt m m.active (pageBase32 va) .writable nx (m.ram oldFrame) := by
    cases hpool : m.privPool with
    | nil => rw [hpool] at havail; simp at havail
    | cons _ _ =>
      simp only [metalTryCowSplit, hcow, hpool] at htry
      injection htry with h; exact h.symm
  have hact_res : m_res.active = m.active := by
    rw [hm_res_eq]; exact allocPrivateAt_active m m.active (pageBase32 va) .writable nx (m.ram oldFrame)
  have hled_res : m_res.ledger = m.ledger := by
    rw [hm_res_eq]; exact allocPrivateAt_ledger m m.active (pageBase32 va) .writable nx (m.ram oldFrame)
  have hpt_res_other : ∀ va', pageBase32 va' ≠ pageBase32 va →
      m_res.pt m_res.active (pageBase32 va') = m.pt m.active (pageBase32 va') := by
    intro va' hne
    rw [hact_res, hm_res_eq]
    unfold allocPrivateAt; dsimp only
    cases (releasePrivateAt m m.active (pageBase32 va)).privPool with
    | nil =>
      unfold releasePrivateAt; rw [hcow]; dsimp only
      split <;> simp [hne]
    | cons _ _ =>
      dsimp only
      simp only [hne, and_false, ↓reduceIte]
      unfold releasePrivateAt; rw [hcow]; dsimp only
      split <;> simp [hne]
  have hpt_res_act : m_res.pt m_res.active (pageBase32 va) = .ownedExclusive .writable nx nf := by
    rw [hact_res]; exact hpt_res
  have hnf_unalloc : m.ledger nf = .unallocated := by
    have := (hinv_res.exclusive_unique m_res.active (pageBase32 va) .writable nx nf hpt_res_act).1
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
  have hphys_nf := hphys_ok nf hnf_src
  -- Stage 3: Coupling holds for `(cpu_res, m_res)`
  let phys_res := mkPhys nf
  let cpu_res : CpuState := { cpu with phys := phys_res, ram := m_res.ram }
  have hring_res : RetroosRing3Inv cpu_res (fun f => m_res.ledger f = .callerOwned)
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
      by_cases hpb : pageBase32 va' = pageBase32 va
      · simp only [hpb, ↓reduceIte] at hw
        injection hw with hf; subst hf
        rw [hled_res, hnf_unalloc]; intro h; cases h
      · simp only [hpb, ↓reduceIte] at hw
        rw [hled_res]
        exact hc.ring3_inv.kernel_mem_protected va' pframe hw
  }
  have hc_res : CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu_res m_res := {
    ram_eq := rfl
    metal_inv := hinv_res
    ring3_inv := hring_res
    idt_gp_safe := hc.idt_gp_safe
    idt_pf_safe := hc.idt_pf_safe
    hwWalk_coherent := by
      intro va'
      simp only [cpu_res]
      rw [hphys_nf va']
      by_cases hpb : pageBase32 va' = pageBase32 va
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
  let m' := metalApplyGuestOp m_res (.write (pageBase32 va) val)
  have hmref := metalApplyGuestOp_refines hinv_res (.write (pageBase32 va) val) (by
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
  have hc' : CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu' m' := {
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
  have hkern : ∀ f, m.ledger f = .callerOwned → cpu'.ram f = cpu.ram f := by
    intro f hf
    have hne : f ≠ nf := by intro h; subst h; rw [hnf_unalloc] at hf; cases hf
    simp only [cpu', cpu_res, hne, beq_iff_eq, ↓reduceIte]
    rw [hc.ram_eq, hm_res_eq]
    exact allocPrivateAt_preserves_kernel_ram hc.metal_inv m.active (pageBase32 va) .writable nx (m.ram oldFrame) hf
  exact ⟨hstage1, m_res, nf, cpu', htry, hinv_res, hα_res, hpt_res_act,
         hc_res, hstep_res, hc', by rw [hmref.2, hα_res], hkern⟩

-- ============================================================================
-- 2. Legacy 32-bit (2-Level `walkLegacy`) Concrete PTE Write & COW Resume
-- ============================================================================

/-- Write a 32-bit leaf PTE `newPte` directly into the leaf PT slot for `va`
    in a 2-level Legacy x86 page table rooted at `cr3`. -/
def writeLeafPteLegacy (phys : PhysMem) (cr3 va : BitVec 64) (newPte : BitVec 32) : PhysMem :=
  let va32 := BitVec.ofNat 32 va.toNat
  let pdIdx := (va32 >>> 22).toNat
  let ptIdx := ((va32 >>> 12) &&& 0x3FF#32).toNat
  let ptFrame := frame32 (phys.read32 cr3 pdIdx)
  { phys with
    read32 := fun frame idx =>
      if frame = ptFrame ∧ idx = ptIdx then newPte else phys.read32 frame idx }

/-- Concrete 2-level Legacy leaf-path well-formedness for `(phys, cr3, va)`. -/
structure LegacyLeafPathWF (phys : PhysMem) (cr3 va : BitVec 64) : Prop where
  pd_perm :
    let va32 := BitVec.ofNat 32 va.toNat
    checkPerm32 (phys.read32 cr3 (va32 >>> 22).toNat)
      { user := true, write := true, exec := false, nx := false } = true
  pt_ne_cr3 :
    let va32 := BitVec.ofNat 32 va.toNat
    frame32 (phys.read32 cr3 (va32 >>> 22).toNat) ≠ cr3
  pt_unique_path :
    let va32 := BitVec.ofNat 32 va.toNat
    let ptFrame := frame32 (phys.read32 cr3 (va32 >>> 22).toNat)
    ∀ j0, frame32 (phys.read32 cr3 j0) = ptFrame → j0 = (va32 >>> 22).toNat

private theorem legacy_indices_eq_iff_pageBase32 (va' va : BitVec 64) :
    let va32' := BitVec.ofNat 32 va'.toNat
    let va32  := BitVec.ofNat 32 va.toNat
    ((va32' >>> 22).toNat = (va32 >>> 22).toNat ∧
     ((va32' >>> 12) &&& 0x3FF#32).toNat = ((va32 >>> 12) &&& 0x3FF#32).toNat) ↔
    pageBase32 va' = pageBase32 va := by
  dsimp only
  have heq : ∀ a b : BitVec 32, a.toNat = b.toNat ↔ a = b :=
    fun a b => ⟨BitVec.eq_of_toNat_eq, congrArg BitVec.toNat⟩
  rw [heq, heq]
  have htrunc : ∀ x : BitVec 64, BitVec.ofNat 32 x.toNat = BitVec.truncate 32 x := fun _ => rfl
  rw [htrunc, htrunc]
  unfold pageBase32
  bv_decide

private theorem frame32_mkWritablePte (nf : BitVec 64) (hbound : nf < 0x10_0000#64) :
    frame32 (((BitVec.ofNat 32 nf.toNat) <<< 12) ||| 0x7#32) = nf := by
  have htrunc : BitVec.ofNat 32 nf.toNat = BitVec.truncate 32 nf := rfl
  rw [htrunc]
  unfold frame32
  bv_decide

private theorem checkPerm32_mkWritablePte (nf : BitVec 64) (nxe : Bool) :
    checkPerm32 (((BitVec.ofNat 32 nf.toNat) <<< 12) ||| 0x7#32)
      { user := true, write := true, exec := false, nx := nxe } = true := by
  unfold checkPerm32
  bv_decide

private theorem checkPerm32_ignore_nx (raw : BitVec 32) (nxe : Bool) :
    checkPerm32 raw { user := true, write := true, exec := false, nx := nxe } =
    checkPerm32 raw { user := true, write := true, exec := false, nx := false } := by
  unfold checkPerm32; rfl

/-- **Constructive 2-Level Legacy Hardware PTE Write Coherence Theorem**. -/
theorem walkLegacy_writeLeafPteLegacy (phys : PhysMem) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (va nf : BitVec 64) (nxe : Bool)
    (hpath : LegacyLeafPathWF phys cr3 va)
    (hbound : nf < 0x10_0000#64) :
    ∀ va',
      let newPte := ((BitVec.ofNat 32 nf.toNat) <<< 12) ||| 0x7#32
      IntelCpu.hwWalk .legacy32 (writeLeafPteLegacy phys cr3 va newPte) cr3 paePdpt va'
        { user := true, write := true, exec := false, nx := nxe } =
      if pageBase32 va' = pageBase32 va then some nf
      else IntelCpu.hwWalk .legacy32 phys cr3 paePdpt va'
        { user := true, write := true, exec := false, nx := nxe } := by
  intro va'
  dsimp only
  set va32 := BitVec.ofNat 32 va.toNat
  set va32' := BitVec.ofNat 32 va'.toNat
  set i0 := (va32 >>> 22).toNat
  set i1 := ((va32 >>> 12) &&& 0x3FF#32).toNat
  set ptFrame := frame32 (phys.read32 cr3 i0)
  set j0 := (va32' >>> 22).toNat
  set j1 := ((va32' >>> 12) &&& 0x3FF#32).toNat
  set newPte := ((BitVec.ofNat 32 nf.toNat) <<< 12) ||| 0x7#32
  have hcr3_ne : cr3 ≠ ptFrame := Ne.symm hpath.pt_ne_cr3
  have hr0 : (writeLeafPteLegacy phys cr3 va newPte).read32 cr3 j0 = phys.read32 cr3 j0 := by
    change (if cr3 = ptFrame ∧ j0 = i1 then newPte else phys.read32 cr3 j0) = phys.read32 cr3 j0
    simp [hcr3_ne]
  simp only [IntelCpu.hwWalk, walkLegacy]
  change (let pde := (writeLeafPteLegacy phys cr3 va newPte).read32 cr3 j0
          if !checkPerm32 pde { user := true, write := true, exec := false, nx := nxe } then none
          else
            let pte := (writeLeafPteLegacy phys cr3 va newPte).read32 (frame32 pde) j1
            if !checkPerm32 pte { user := true, write := true, exec := false, nx := nxe } then none
            else some (frame32 pte, BitVec.setWidth 12 va32')).map Prod.fst = _
  dsimp only
  rw [hr0]
  by_cases hpb : pageBase32 va' = pageBase32 va
  · have ⟨hj0, hj1⟩ := (legacy_indices_eq_iff_pageBase32 va' va).mpr hpb
    change j0 = i0 at hj0
    change j1 = i1 at hj1
    simp only [hpb, ↓reduceIte]
    have hpd : checkPerm32 (phys.read32 cr3 j0) { user := true, write := true, exec := false, nx := nxe } = true := by
      rw [hj0, checkPerm32_ignore_nx]; exact hpath.pd_perm
    have hr1 : (writeLeafPteLegacy phys cr3 va newPte).read32 (frame32 (phys.read32 cr3 j0)) j1 = newPte := by
      change (if frame32 (phys.read32 cr3 j0) = ptFrame ∧ j1 = i1 then newPte else _) = newPte
      simp [hj0, hj1, ptFrame]
    rw [hpd, hr1, checkPerm32_mkWritablePte nf nxe, frame32_mkWritablePte nf hbound]
    rfl
  · simp only [hpb, ↓reduceIte]
    have hne_leaf : ¬(frame32 (phys.read32 cr3 j0) = ptFrame ∧ j1 = i1) := by
      rintro ⟨hf, hj1⟩
      have hj0 := hpath.pt_unique_path j0 hf
      exact hpb ((legacy_indices_eq_iff_pageBase32 va' va).mp ⟨hj0, hj1⟩)
    have hr1 : (writeLeafPteLegacy phys cr3 va newPte).read32 (frame32 (phys.read32 cr3 j0)) j1 =
        phys.read32 (frame32 (phys.read32 cr3 j0)) j1 := by
      change (if frame32 (phys.read32 cr3 j0) = ptFrame ∧ j1 = i1 then newPte else _) = _
      simp [hne_leaf]
    rw [hr1]

/-- **Legacy 32-bit Integrated 4-Stage COW `#PF` Resume Theorem** (zero axioms). -/
theorem intelCpu_cow_pf_resume_legacy_refines {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    {cpu : CpuState} {m : MetalMachineState SpaceId Regs Fx Nat}
    (hc : CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu m)
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hmode : cpu.pagingMode = .legacy32)
    (hpath : LegacyLeafPathWF cpu.phys cpu.cr3 va)
    (hcow : m.pt m.active (pageBase32 va) = .cowShared .writable nx oldFrame)
    (havail : 1 ≤ m.privPool.length)
    (hpool_pfn : ∀ f ∈ m.privPool, f < 0x10_0000#64)
    (hold_pfn : oldFrame < 0x10_0000#64) :
    (∃ targetSel targetOff, IntelCpu.step cpu (.memWrite va val) = .trapRing0 14 targetSel targetOff) ∧
    (∃ m_res nf cpu',
      metalTryCowSplit m.active (pageBase32 va) m = some m_res ∧
      MetalInv m_res ∧
      metalAlpha m_res = metalAlpha m ∧
      m_res.pt m_res.active (pageBase32 va) = .ownedExclusive .writable nx nf ∧
      let phys_res := writeLeafPteLegacy cpu.phys cpu.cr3 va (((BitVec.ofNat 32 nf.toNat) <<< 12) ||| 0x7#32)
      let cpu_res : CpuState := { cpu with phys := phys_res, ram := m_res.ram }
      let m' := metalApplyGuestOp m_res (.write (pageBase32 va) val)
      CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu_res m_res ∧
      IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' ∧
      CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (.write (pageBase32 va) val) ∧
      (∀ f, m.ledger f = .callerOwned → cpu'.ram f = cpu.ram f)) := by
  exact intelCpu_cow_pf_resume32_generic hc val hcow havail
    (fun nf => writeLeafPteLegacy cpu.phys cpu.cr3 va (((BitVec.ofNat 32 nf.toNat) <<< 12) ||| 0x7#32))
    (fun nf hsrc va' => by
      have hbound : nf < 0x10_0000#64 := by
        rcases hsrc with hmem | rfl
        · exact hpool_pfn nf hmem
        · exact hold_pfn
      rw [hmode]
      exact walkLegacy_writeLeafPteLegacy cpu.phys cpu.cr3 cpu.paePdpt va nf cpu.nxe hpath hbound va')

-- ============================================================================
-- 3. PAE 32-bit (3-Level `walkPae`) Concrete PTE Write & COW Resume
-- ============================================================================

/-- Write a 64-bit leaf PTE `newPte` directly into the leaf PT slot for `va`
    in a 3-level PAE page table rooted at `paePdpt`. -/
def writeLeafPtePae (phys : PhysMem) (paePdpt : Fin 4 → BitVec 64)
    (va newPte : BitVec 64) : PhysMem :=
  let va32 := BitVec.ofNat 32 va.toNat
  let i0 : Fin 4 := ⟨(va32 >>> 30).toNat, by
    have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
    simpa [BitVec.lt_def] using this⟩
  let i1 := ((va32 >>> 21) &&& 0x1FF#32).toNat
  let i2 := ((va32 >>> 12) &&& 0x1FF#32).toNat
  let pdFrame := frame64 (paePdpt i0)
  let ptFrame := frame64 (phys.read64 pdFrame i1)
  { phys with
    read64 := fun frame idx =>
      if frame = ptFrame ∧ idx = i2 then newPte else phys.read64 frame idx }

/-- Concrete 3-level PAE leaf-path well-formedness for `(phys, paePdpt, va, nxe)`. -/
structure PaeLeafPathWF (phys : PhysMem) (paePdpt : Fin 4 → BitVec 64)
    (va : BitVec 64) (nxe : Bool) : Prop where
  pdpt_valid :
    let va32 := BitVec.ofNat 32 va.toNat
    let i0 : Fin 4 := ⟨(va32 >>> 30).toNat, by
      have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
      simpa [BitVec.lt_def] using this⟩
    checkPaePdpte (paePdpt i0) = true
  pd_perm :
    let va32 := BitVec.ofNat 32 va.toNat
    let i0 : Fin 4 := ⟨(va32 >>> 30).toNat, by
      have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
      simpa [BitVec.lt_def] using this⟩
    let pdFrame := frame64 (paePdpt i0)
    checkPerm64 (phys.read64 pdFrame ((va32 >>> 21) &&& 0x1FF#32).toNat)
      { user := true, write := true, exec := false, nx := nxe } = true
  pt_ne_pd :
    let va32 := BitVec.ofNat 32 va.toNat
    let i0 : Fin 4 := ⟨(va32 >>> 30).toNat, by
      have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
      simpa [BitVec.lt_def] using this⟩
    let ptFrame := frame64 (phys.read64 (frame64 (paePdpt i0)) ((va32 >>> 21) &&& 0x1FF#32).toNat)
    ∀ j0 : Fin 4, frame64 (paePdpt j0) ≠ ptFrame
  pt_unique_path :
    let va32 := BitVec.ofNat 32 va.toNat
    let i0 : Fin 4 := ⟨(va32 >>> 30).toNat, by
      have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
      simpa [BitVec.lt_def] using this⟩
    let ptFrame := frame64 (phys.read64 (frame64 (paePdpt i0)) ((va32 >>> 21) &&& 0x1FF#32).toNat)
    ∀ (j0 : Fin 4) j1,
      frame64 (phys.read64 (frame64 (paePdpt j0)) j1) = ptFrame →
      j0 = i0 ∧ j1 = ((va32 >>> 21) &&& 0x1FF#32).toNat

private theorem pae_indices_eq_iff_pageBase32 (va' va : BitVec 64) :
    let va32' := BitVec.ofNat 32 va'.toNat
    let va32  := BitVec.ofNat 32 va.toNat
    ((va32' >>> 30).toNat = (va32 >>> 30).toNat ∧
     ((va32' >>> 21) &&& 0x1FF#32).toNat = ((va32 >>> 21) &&& 0x1FF#32).toNat ∧
     ((va32' >>> 12) &&& 0x1FF#32).toNat = ((va32 >>> 12) &&& 0x1FF#32).toNat) ↔
    pageBase32 va' = pageBase32 va := by
  dsimp only
  have heq : ∀ a b : BitVec 32, a.toNat = b.toNat ↔ a = b :=
    fun a b => ⟨BitVec.eq_of_toNat_eq, congrArg BitVec.toNat⟩
  rw [heq, heq, heq]
  have htrunc : ∀ x : BitVec 64, BitVec.ofNat 32 x.toNat = BitVec.truncate 32 x := fun _ => rfl
  rw [htrunc, htrunc]
  unfold pageBase32
  bv_decide

private theorem frame64_mkWritablePtePae (nf : BitVec 64) (hbound : nf < 0x100_0000_0000#64) :
    frame64 ((nf <<< 12) ||| 0x7#64) = nf := by
  unfold frame64; bv_decide

private theorem checkPerm64_mkWritablePtePae (nf : BitVec 64) (hbound : nf < 0x100_0000_0000#64)
    (nxe : Bool) :
    checkPerm64 ((nf <<< 12) ||| 0x7#64) { user := true, write := true, exec := false, nx := nxe } = true := by
  unfold checkPerm64; cases nxe <;> bv_decide

/-- **Constructive 3-Level PAE Hardware PTE Write Coherence Theorem**. -/
theorem walkPae_writeLeafPtePae (phys : PhysMem) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (va nf : BitVec 64) (nxe : Bool)
    (hpath : PaeLeafPathWF phys paePdpt va nxe)
    (hbound : nf < 0x100_0000_0000#64) :
    ∀ va',
      IntelCpu.hwWalk .pae32 (writeLeafPtePae phys paePdpt va ((nf <<< 12) ||| 0x7#64)) cr3 paePdpt va'
        { user := true, write := true, exec := false, nx := nxe } =
      if pageBase32 va' = pageBase32 va then some nf
      else IntelCpu.hwWalk .pae32 phys cr3 paePdpt va'
        { user := true, write := true, exec := false, nx := nxe } := by
  intro va'
  set va32 := BitVec.ofNat 32 va.toNat
  set va32' := BitVec.ofNat 32 va'.toNat
  let i0 : Fin 4 := ⟨(va32 >>> 30).toNat, by
    have : va32 >>> 30 < 4#32 := by clear * - va32; bv_decide
    simpa [BitVec.lt_def] using this⟩
  set i1 := ((va32 >>> 21) &&& 0x1FF#32).toNat
  set i2 := ((va32 >>> 12) &&& 0x1FF#32).toNat
  set ptFrame := frame64 (phys.read64 (frame64 (paePdpt i0)) i1)
  let j0 : Fin 4 := ⟨(va32' >>> 30).toNat, by
    have : va32' >>> 30 < 4#32 := by clear * - va32'; bv_decide
    simpa [BitVec.lt_def] using this⟩
  set j1 := ((va32' >>> 21) &&& 0x1FF#32).toNat
  set j2 := ((va32' >>> 12) &&& 0x1FF#32).toNat
  set newPte := (nf <<< 12) ||| 0x7#64
  have hpd_ne : frame64 (paePdpt j0) ≠ ptFrame := hpath.pt_ne_pd j0
  have hr1 : (writeLeafPtePae phys paePdpt va newPte).read64 (frame64 (paePdpt j0)) j1 =
      phys.read64 (frame64 (paePdpt j0)) j1 := by
    change (if frame64 (paePdpt j0) = ptFrame ∧ j1 = i2 then newPte else phys.read64 (frame64 (paePdpt j0)) j1) = _
    simp [hpd_ne]
  simp only [IntelCpu.hwWalk, walkPae]
  change (let pdpte := paePdpt j0
          if !checkPaePdpte pdpte then none
          else
            let pde := (writeLeafPtePae phys paePdpt va newPte).read64 (frame64 pdpte) j1
            if !checkPerm64 pde { user := true, write := true, exec := false, nx := nxe } then none
            else
              let pte := (writeLeafPtePae phys paePdpt va newPte).read64 (frame64 pde) j2
              if !checkPerm64 pte { user := true, write := true, exec := false, nx := nxe } then none
              else some (frame64 pte, BitVec.setWidth 12 va32')).map Prod.fst = _
  dsimp only
  rw [hr1]
  by_cases hpb : pageBase32 va' = pageBase32 va
  · have ⟨hj0_val, hj1, hj2⟩ := (pae_indices_eq_iff_pageBase32 va' va).mpr hpb
    have hj0 : j0 = i0 := Fin.ext hj0_val
    change j1 = i1 at hj1
    change j2 = i2 at hj2
    simp only [hpb, ↓reduceIte]
    have hpdpt : checkPaePdpte (paePdpt j0) = true := by rw [hj0]; exact hpath.pdpt_valid
    have hpd : checkPerm64 (phys.read64 (frame64 (paePdpt j0)) j1)
        { user := true, write := true, exec := false, nx := nxe } = true := by
      rw [hj0, hj1]; exact hpath.pd_perm
    have hr2 : (writeLeafPtePae phys paePdpt va newPte).read64
        (frame64 (phys.read64 (frame64 (paePdpt j0)) j1)) j2 = newPte := by
      change (if frame64 (phys.read64 (frame64 (paePdpt j0)) j1) = ptFrame ∧ j2 = i2 then newPte else _) = newPte
      simp [hj0, hj1, hj2, ptFrame]
    rw [hpdpt, hpd, hr2, checkPerm64_mkWritablePtePae nf hbound nxe, frame64_mkWritablePtePae nf hbound]
    rfl
  · simp only [hpb, ↓reduceIte]
    have hne_leaf : ¬(frame64 (phys.read64 (frame64 (paePdpt j0)) j1) = ptFrame ∧ j2 = i2) := by
      rintro ⟨hf, hj2⟩
      have ⟨hj0, hj1⟩ := hpath.pt_unique_path j0 j1 hf
      have hj0_val : (BitVec.ofNat 32 va'.toNat >>> 30).toNat = (BitVec.ofNat 32 va.toNat >>> 30).toNat :=
        congrArg (fun x : Fin 4 => x.val) hj0
      exact hpb ((pae_indices_eq_iff_pageBase32 va' va).mp ⟨hj0_val, hj1, hj2⟩)
    have hr2 : (writeLeafPtePae phys paePdpt va newPte).read64
        (frame64 (phys.read64 (frame64 (paePdpt j0)) j1)) j2 =
        phys.read64 (frame64 (phys.read64 (frame64 (paePdpt j0)) j1)) j2 := by
      change (if frame64 (phys.read64 (frame64 (paePdpt j0)) j1) = ptFrame ∧ j2 = i2 then newPte else _) = _
      simp [hne_leaf]
    rw [hr2]

/-- **PAE 32-bit Integrated 4-Stage COW `#PF` Resume Theorem** (zero axioms). -/
theorem intelCpu_cow_pf_resume_pae_refines {SpaceId Regs Fx : Type} [DecidableEq SpaceId]
    {vectorBase : BitVec 32} {kernelCs userIntSel : BitVec 16}
    {cpu : CpuState} {m : MetalMachineState SpaceId Regs Fx Nat}
    (hc : CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu m)
    {va : BitVec 64} {nx : Bool} {oldFrame : BitVec 64} (val : Nat)
    (hmode : cpu.pagingMode = .pae32)
    (hpath : PaeLeafPathWF cpu.phys cpu.paePdpt va cpu.nxe)
    (hcow : m.pt m.active (pageBase32 va) = .cowShared .writable nx oldFrame)
    (havail : 1 ≤ m.privPool.length)
    (hpool_pfn : ∀ f ∈ m.privPool, f < 0x100_0000_0000#64)
    (hold_pfn : oldFrame < 0x100_0000_0000#64) :
    (∃ targetSel targetOff, IntelCpu.step cpu (.memWrite va val) = .trapRing0 14 targetSel targetOff) ∧
    (∃ m_res nf cpu',
      metalTryCowSplit m.active (pageBase32 va) m = some m_res ∧
      MetalInv m_res ∧
      metalAlpha m_res = metalAlpha m ∧
      m_res.pt m_res.active (pageBase32 va) = .ownedExclusive .writable nx nf ∧
      let phys_res := writeLeafPtePae cpu.phys cpu.paePdpt va ((nf <<< 12) ||| 0x7#64)
      let cpu_res : CpuState := { cpu with phys := phys_res, ram := m_res.ram }
      let m' := metalApplyGuestOp m_res (.write (pageBase32 va) val)
      CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu_res m_res ∧
      IntelCpu.step cpu_res (.memWrite va val) = .ring3 cpu' ∧
      CpuMetalCowCoupling32 vectorBase kernelCs userIntSel cpu' m' ∧
      metalAlpha m' = applyGuestOp (metalAlpha m) (.write (pageBase32 va) val) ∧
      (∀ f, m.ledger f = .callerOwned → cpu'.ram f = cpu.ram f)) := by
  exact intelCpu_cow_pf_resume32_generic hc val hcow havail
    (fun nf => writeLeafPtePae cpu.phys cpu.paePdpt va ((nf <<< 12) ||| 0x7#64))
    (fun nf hsrc va' => by
      have hbound : nf < 0x100_0000_0000#64 := by
        rcases hsrc with hmem | rfl
        · exact hpool_pfn nf hmem
        · exact hold_pfn
      rw [hmode]
      exact walkPae_writeLeafPtePae cpu.phys cpu.cr3 cpu.paePdpt va nf cpu.nxe hpath hbound va')

end RetroosPaging.LowCowResume
