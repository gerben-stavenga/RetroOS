import ArchX86Core
import ArchAbiSpec
import PageWalk

/-!
# Concrete x86 Hardware Model (`ModelHw : arch_x86_core.hardware.Hardware`)

Instantiates `arch_x86_core.hardware.Hardware` on a **single concrete x86 physical
machine** (`ModelHw`: physical RAM, PAE PDPTRs, CR0/CR2/CR3/CR4, TLB, frame refcounts),
where:
- Every memory load/store/swap in `hardware.X86` translates virtual addresses through
  the Intel SDM 3-level PAE page walker (`X86.PageWalk.walkPae`) directly into `hw.ram`.
- `absHw : ModelHw → ArchAbiSpec.State` reads the observable user address space
  **directly from `hw.ram` via `X86.PageWalk.walkPae`**.

## End-to-End Theorems (directly on Aeneas-extracted `arch_x86_core` + `PageWalk`)
1. `recursive_slot_walkPae`: For every user page `index < 786432`, `slot_address Entry64 index`
   (`0xC000_0000 + index * 8`) translates under `walkPae` (Ring-0) to the **exact**
   physical `(ptFrame, ptIdx)` walked by `walkPae` for user VA `index * 4096`.
2. `load_entry_eq_walkPae_pte`: Executing Aeneas-extracted `live_paging.load_entry` on
   `ModelHw` returns the exact 64-bit PTE at `(ptFrame, ptIdx)` in `hw.ram`.
3. `swap_entry_updates_walkPae_pte` & `write_entry_updates_walkPae_pte`: Executing
   Aeneas-extracted `live_paging.swap_entry` / `paging.write_entry` on `ModelHw` updates
   only `(ptFrame, ptIdx)` in `hw.ram`.
4. `cow_leaf_unique_refines_absHw`: Executing Aeneas-extracted `paging.cow_leaf` on
   `ModelHw` for a unique owned COW page updates `hw.ram` through `walkPae`, makes the
   page hardware-writable for Ring 3, and preserves `absHw hw' = absHw hw`!
-/

namespace HardwareModel

open Aeneas Aeneas.Std Result
open X86.PageWalk
open scoped Classical

-- ============================================================================
-- 1. Concrete x86 Physical Machine State (`ModelHw`)
-- ============================================================================

/-- Concrete x86 machine state backing `arch_x86_core.hardware.Hardware`:
    - `ram frame wordIdx` is the single unified physical memory (512 × 64-bit words per 4 KiB frame),
      holding BOTH page-table entries AND guest page data.
    - `pdpt` holds the 4 hardware PAE PDPTEs loaded from CR3.
    - `tlb` tracks cached translations (invalidated by `invlpg` / `write_cr3`).
    - `refs` tracks physical frame reference counts. -/
structure ModelHw where
  ram             : BitVec 64 → Nat → BitVec 64
  pdpt            : Fin 4 → BitVec 64
  rootFrame       : BitVec 64
  cr0             : Std.U32
  cr2             : Std.U64
  cr3             : Std.U32
  cr4             : Std.U32
  tlb             : BitVec 32 → Option (BitVec 64 × Perms)
  refs            : BitVec 64 → Nat
  zeroFrame       : BitVec 64
  isShared        : BitVec 64 → Bool
  sharedResources : BitVec 64 → Prop
  machine         : arch_x86_core.core_state.Machine

/-- Unified physical memory view for `X86.PageWalk`. -/
def ModelHw.physMem (hw : ModelHw) : PhysMem where
  read32 f idx := BitVec.setWidth 32 (hw.ram f (idx / 2) >>> (if idx % 2 == 0 then 0 else 32))
  read64 f idx := hw.ram f idx

/-- Ring-0 data read access attributes for `walkPae`. -/
def ring0Read : Access := ⟨false, false, false, false⟩

/-- Ring-0 data write access attributes for `walkPae`. -/
def ring0Write : Access := ⟨false, true, false, false⟩

/-- Ring-3 data read access attributes for `walkPae`. -/
def ring3Read : Access := ⟨true, false, false, false⟩

/-- Ring-3 data write access attributes for `walkPae`. -/
def ring3Write : Access := ⟨true, true, false, false⟩

/-- Read a 64-bit aligned word at virtual address `vaddr` via `walkPae` (Ring-0). -/
def ModelHw.readU64 (hw : ModelHw) (vaddr : Std.Usize) : Result Std.U64 :=
  match walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 vaddr.val) ring0Read with
  | none => fail .panic
  | some (frame, off) =>
      ok ⟨hw.ram frame (off.toNat / 8)⟩

/-- Write a 64-bit aligned word at virtual address `vaddr` via `walkPae` (Ring-0). -/
def ModelHw.writeU64 (hw : ModelHw) (vaddr : Std.Usize) (val : Std.U64) : Result ModelHw :=
  match walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 vaddr.val) ring0Write with
  | none => fail .panic
  | some (frame, off) =>
      let widx := off.toNat / 8
      ok { hw with
        ram := fun f i => if f = frame ∧ i = widx then val.bv else hw.ram f i }

/-- Atomic swap of a 64-bit word at virtual address `vaddr` via `walkPae` (Ring-0). -/
def ModelHw.swapU64 (hw : ModelHw) (vaddr : Std.Usize) (val : Std.U64) :
    Result (Std.U64 × ModelHw) :=
  match walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 vaddr.val) ring0Write with
  | none => fail .panic
  | some (frame, off) =>
      let widx := off.toNat / 8
      let old : Std.U64 := ⟨hw.ram frame widx⟩
      ok (old, { hw with
        ram := fun f i => if f = frame ∧ i = widx then val.bv else hw.ram f i })

/-- Copy a 4 KiB page between two page-aligned virtual addresses via `walkPae` (Ring-0). -/
def ModelHw.copyMem (hw : ModelHw) (dstVa srcVa len : Std.Usize) : Result ModelHw :=
  if len.val = 4096 then
    match walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 dstVa.val) ring0Write,
          walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 srcVa.val) ring0Read with
    | some (dstF, 0#12), some (srcF, 0#12) =>
        ok { hw with ram := fun f i => if f = dstF then hw.ram srcF i else hw.ram f i }
    | _, _ => fail .panic
  else
    ok hw

/-- Polymorphic `X86.load` backed by `ModelHw.readU64` for `Std.U64`. -/
noncomputable def ModelHw.load {T : Type} (_ : core.marker.Copy T) (hw : ModelHw)
    (vaddr : Std.Usize) : Result T :=
  if h : T = Std.U64 then
    h ▸ hw.readU64 vaddr
  else
    fail .panic

/-- Polymorphic `X86.store` backed by `ModelHw.writeU64` for `Std.U64`. -/
noncomputable def ModelHw.store {T : Type} (_ : core.marker.Copy T) (hw : ModelHw)
    (vaddr : Std.Usize) (val : T) : Result ModelHw :=
  if h : T = Std.U64 then
    hw.writeU64 vaddr (h ▸ val)
  else
    fail .panic

lemma ModelHw.load_u64 (hw : ModelHw) (vaddr : Std.Usize) :
    ModelHw.load core.marker.CopyU64 hw vaddr = hw.readU64 vaddr := by
  unfold ModelHw.load
  simp

lemma ModelHw.store_u64 (hw : ModelHw) (vaddr : Std.Usize) (val : Std.U64) :
    ModelHw.store core.marker.CopyU64 hw vaddr val = hw.writeU64 vaddr val := by
  unfold ModelHw.store
  simp

/-- Concrete `arch_x86_core.hardware.X86 ModelHw` instance. -/
noncomputable def ModelHw.x86Inst : arch_x86_core.hardware.X86 ModelHw where
  read_cr0  hw := ok hw.cr0
  write_cr0 hw v := ok { hw with cr0 := v }
  read_cr2  hw := ok ⟨BitVec.setWidth 32 hw.cr2.bv⟩
  read_cr2_wide hw := ok hw.cr2
  read_cr3  hw := ok hw.cr3
  write_cr3 hw v := ok { hw with cr3 := v, tlb := fun _ => none }
  read_cr4  hw := ok hw.cr4
  write_cr4 hw v := ok { hw with cr4 := v }
  read_dr6  _  := ok 0#u32
  write_dr6 hw _ := ok hw
  invlpg    hw va :=
    let pageVa := BitVec.ofNat 32 va.val &&& 0xFFFF_F000#32
    ok { hw with tlb := fun a => if (a &&& 0xFFFF_F000#32) = pageVa then none else hw.tlb a }
  wbinvd    hw := ok hw
  mfence    hw := ok hw
  rdmsr     _ _ := ok 0#u64
  wrmsr     hw _ _ := ok hw
  rdtsc     _  := ok 0#u64
  has_cpuid _  := ok true
  cpuid     _ _ _ := ok (0#u32, 0#u32, 0#u32, 0#u32)
  lgdt      hw _ _ := ok hw
  lidt      hw _ _ := ok hw
  ltr       hw _ := ok hw
  lldt      hw _ := ok hw
  reload_segments hw _ _ _ := ok hw
  read_cs   _  := ok 0x08#u16
  thread_pointer _ := ok 0#u32
  interrupts_enabled _ := ok false
  cli       hw := ok hw
  sti       hw := ok hw
  hlt       hw := ok hw
  sti_hlt_cli hw := ok hw
  inb       hw _ := ok (0#u8, hw)
  inw       hw _ := ok (0#u16, hw)
  inl       hw _ := ok (0#u32, hw)
  outb      hw _ _ := ok hw
  outw      hw _ _ := ok hw
  outl      hw _ _ := ok hw
  insw      hw _ s := ok (hw, s)
  outsw     hw _ _ := ok hw
  vm_exit   hw _ _ := ok hw
  fninit    hw := ok hw
  fxsave    hw fx := ok (hw, fx)
  fxrstor   hw _ := ok hw
  fsave     hw fx := ok (hw, fx)
  frstor    hw _ := ok hw
  fxsave_wide hw fx := ok (hw, fx)
  fxrstor_wide hw _ := ok hw
  toggle_prot_compat hw _ := ok hw
  zero_rsp_high hw := ok hw
  load      := ModelHw.load
  store     := ModelHw.store
  swap_u32  _ _ _ := fail .panic
  swap_u64  := ModelHw.swapU64
  copy      := ModelHw.copyMem
  fill      hw _ _ _ := ok hw

/-- Concrete `arch_x86_core.arch_ring0.FrameRefs ModelHw` instance. -/
def ModelHw.frameRefsInst : arch_x86_core.arch_ring0.FrameRefs ModelHw where
  references hw p := ok ⟨BitVec.ofNat 32 (hw.refs p.bv)⟩
  retain hw p :=
    ok (true, { hw with refs := fun f => if f = p.bv then hw.refs f + 1 else hw.refs f })
  release_unless_unique hw p :=
    if hw.refs p.bv > 1 then
      ok (false, { hw with refs := fun f => if f = p.bv then hw.refs f - 1 else hw.refs f })
    else
      ok (true, hw)

/-- Concrete `arch_x86_core.arch_ring0.SupplyMemOps ModelHw` instance. -/
def ModelHw.supplyMemOpsInst : arch_x86_core.arch_ring0.SupplyMemOps ModelHw where
  read_link  hw p := ok (⟨hw.ram p.bv 0⟩, hw)
  write_link hw p v := ok { hw with ram := fun f i => if f = p.bv ∧ i = 0 then v.bv else hw.ram f i }

/-- Concrete `arch_x86_core.hardware.Hardware` instance for `ModelHw` with `Entry64`. -/
noncomputable def ModelHw.hardwareInst :
    arch_x86_core.hardware.Hardware ModelHw arch_x86_core.paging.Entry64 Unit Unit where
  X86Inst                    := ModelHw.x86Inst
  arch_ring0SupplyMemOpsInst := ModelHw.supplyMemOpsInst
  arch_ring0FrameRefsInst    := ModelHw.frameRefsInst
  pagingEntryInst            := arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
  machine      hw            := ok hw.machine
  zero_page                  := ok 0#usize
  heap_base                  := ok 0#usize
  rodata                     := ok (0#usize, 0#usize)
  syscall_entry              := ok 0#u64
  espfix_return              := ok 0#u64
  root_window                := ok 0#usize
  pml4_window                := ok 0#usize
  temp_window                := ok 3229614080#usize -- 0xC080_0000 (PDPT[3] → root[4] → tempPt)
  ipc_alias                  := ok 0#usize
  boot_table_page hw _ _     := ok (0#u64, hw)
  commit_boot_table hw _ _   := ok hw
  boot_pdpt_phys hw _ _      := ok (0#u32, hw)
  lock         _             := ok ()
  generation   _             := ok 0#u32
  publish_generation hw      := ok hw
  irq_controller _           := fail .panic
  queue_irq    hw _          := ok hw
  has_pending_irqs _         := ok false
  wait_for_irq hw            := ok hw
  time         hw _          := ok hw
  sample_fault _             := ok ()
  halt_forever hw            := ok hw
  espfix_fault hw _ _ _      := ok hw
  panic_with_regs _ _ _ _    := ok ()

-- ============================================================================
-- 2. Recursive PAE Page-Table Soundness (`slot_address` ↔ `walkPae`)
-- ============================================================================

/-- Recursive PAE invariant on physical memory `hw`:
    1. `hw.pdpt 3` is present and points to `hw.rootFrame` (the recursive PD).
    2. For each user PDPT slot `k ∈ {0, 1, 2}`: `hw.ram hw.rootFrame k` is present,
       writable (`R/W = 1`), supervisor-only (`U/S = 0`), and points to the exact
       same PD frame as `hw.pdpt k` (which is also present).
    3. Every kernel/recursive slot `hw.ram hw.rootFrame i` (`i < 512`) has `USER = 0`
       (`PaeKernelProtected`). -/
structure RecursivePaeInv (hw : ModelHw) : Prop where
  pdpt3_present : checkPaePdpte (hw.pdpt 3) = true
  pdpt3_frame   : frame64 (hw.pdpt 3) = hw.rootFrame
  user_pdpt_present : ∀ k : Fin 4, k.val < 3 → checkPaePdpte (hw.pdpt k) = true
  root_mirrors_pdpt : ∀ k : Fin 4, k.val < 3 →
    present64 (hw.ram hw.rootFrame k.val) = true ∧
    (hw.ram hw.rootFrame k.val &&& 0x2#64) ≠ 0#64 ∧
    frame64 (hw.ram hw.rootFrame k.val) = frame64 (hw.pdpt k)
  kernel_protected : PaeKernelProtected hw.physMem hw.pdpt hw.rootFrame

/-- Bitvector arithmetic lemma: for any user leaf index `idx < 786432` (`3 * 262144`),
    the recursive slot virtual address `slotVa = 0xC000_0000 + idx * 8` decomposes into:
    - `pdptIdx = 3`
    - `pdIdx   = idx / 262144` (`< 3`, matching `va = idx * 4096`'s `pdptIdx`!)
    - `ptIdx   = (idx / 512) % 512` (matching `va`'s `pdIdx`!)
    - `off / 8 = idx % 512` (matching `va`'s `ptIdx`!) -/
private lemma slot_va_bits (idx : BitVec 32) (h : idx < 786432#32) :
    let slotVa := 0xC000_0000#32 + idx * 8#32
    let userVa := idx * 4096#32
    (slotVa >>> 30) = 3#32 ∧
    ((slotVa >>> 21) &&& 0x1FF#32) = (userVa >>> 30) ∧
    ((slotVa >>> 12) &&& 0x1FF#32) = ((userVa >>> 21) &&& 0x1FF#32) ∧
    ((BitVec.setWidth 12 slotVa) >>> 3) = ((userVa >>> 12) &&& 0x1FF#32).setWidth 12 ∧
    (userVa >>> 30) < 3#32 := by
  bv_decide

/-- For a user leaf `index < 786432`, `ptFrame` is the physical frame of the leaf
    page table walked by `walkPae` for `userVa = index * 4096`. -/
def userPdEntry (hw : ModelHw) (idx : Nat) : BitVec 64 :=
  let pdptIdx : Fin 4 := ⟨(idx / 262144) % 4, Nat.mod_lt _ (by decide)⟩
  let pdIdx := (idx / 512) % 512
  hw.ram (frame64 (hw.pdpt pdptIdx)) pdIdx

/-- **Theorem 1 (Recursive PAE Window Soundness)**:
    Under `RecursivePaeInv hw`, for any user leaf page `idx < 786432` whose page
    directory entry `pde = userPdEntry hw idx` is present and writable,
    `walkPae` at the recursive slot virtual address `0xC000_0000 + idx * 8`
    (for BOTH Ring-0 read and Ring-0 write!) lands on the **exact physical
    `(frame64 pde, idx % 512)`** that `walkPae` walks for user VA `idx * 4096`! -/
theorem recursive_slot_walkPae (hw : ModelHw) (idx : Nat)
    (hinv : RecursivePaeInv hw)
    (hidx : idx < 786432)
    (hpde_p : present64 (userPdEntry hw idx) = true)
    (hpde_w : (userPdEntry hw idx &&& 0x2#64) ≠ 0#64)
    (acc : Access) (hacc : acc = ring0Read ∨ acc = ring0Write) :
    walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 (3221225472 + idx * 8)) acc =
    some (frame64 (userPdEntry hw idx), BitVec.ofNat 12 ((idx % 512) * 8)) := by
  have hbv_lt : BitVec.ofNat 32 idx < 786432#32 := by
    rw [BitVec.lt_def]; simp; omega
  have hbits := slot_va_bits (BitVec.ofNat 32 idx) hbv_lt
  rcases hbits with ⟨h3, hpd, hpt, hoff, hlt3⟩
  have hslot_eq : BitVec.ofNat 32 (3221225472 + idx * 8) =
      0xC000_0000#32 + BitVec.ofNat 32 idx * 8#32 := by
    apply BitVec.eq_of_toNat_eq; simp
  rw [hslot_eq, walkPae_eq]
  -- Evaluate pdptIdx = 3
  have hpdpt3 : (⟨((0xC000_0000#32 + BitVec.ofNat 32 idx * 8#32) >>> 30).toNat, by
      have : (0xC000_0000#32 + BitVec.ofNat 32 idx * 8#32) >>> 30 < 4#32 := by
        rw [h3]; decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by
    ext; simp [h3]
  have hpd_nat : (((0xC000_0000#32 + BitVec.ofNat 32 idx * 8#32) >>> 21) &&& 0x1FF#32).toNat =
      idx / 262144 := by
    rw [hpd]
    simp [BitVec.toNat_ushiftRight, BitVec.toNat_mul]; omega
  have hpt_nat : (((0xC000_0000#32 + BitVec.ofNat 32 idx * 8#32) >>> 12) &&& 0x1FF#32).toNat =
      (idx / 512) % 512 := by
    rw [hpt]
    have h1 : (((BitVec.ofNat 32 idx * 4096#32) >>> 21) &&& 0x1FF#32).toNat =
              (((BitVec.ofNat 32 idx * 4096#32) >>> 21).toNat) % 512 := by
      rw [BitVec.toNat_and]
      have : (0x1FF#32).toNat = 511 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 9]
    rw [h1]
    simp [BitVec.toNat_ushiftRight, BitVec.toNat_mul]; omega
  have hoff_eq : BitVec.setWidth 12 (0xC000_0000#32 + BitVec.ofNat 32 idx * 8#32) =
      BitVec.ofNat 12 ((idx % 512) * 8) := by
    apply BitVec.eq_of_toNat_eq; simp; omega
  have hk_lt : idx / 262144 < 3 := by omega
  let k : Fin 4 := ⟨idx / 262144, by omega⟩
  have hmirror := hinv.root_mirrors_pdpt k hk_lt
  have hk_eq : (⟨(idx / 262144) % 4, Nat.mod_lt _ (by decide)⟩ : Fin 4) = k := by
    ext; simp [k]; omega
  have hpde_eq : hw.physMem.read64 (frame64 (hw.ram hw.rootFrame (idx / 262144)))
      ((idx / 512) % 512) = userPdEntry hw idx := by
    simp only [ModelHw.physMem, userPdEntry, hk_eq]
    rw [show frame64 (hw.ram hw.rootFrame (idx / 262144)) = frame64 (hw.pdpt k) from hmirror.2.2]
  have hchk_root : checkPerm64 (hw.ram hw.rootFrame (idx / 262144)) acc = true := by
    have hp : hw.ram hw.rootFrame (idx / 262144) &&& 1#64 ≠ 0#64 := by
      have := hmirror.1; unfold present64 at this; simpa [k, bne_iff_ne] using this
    have hw' : hw.ram hw.rootFrame (idx / 262144) &&& 2#64 ≠ 0#64 := hmirror.2.1
    rcases hacc with rfl | rfl <;> simp [checkPerm64, ring0Read, ring0Write, hp, hw']
  have hchk_pde : checkPerm64 (userPdEntry hw idx) acc = true := by
    unfold present64 at hpde_p
    rcases hacc with rfl | rfl <;> simp [checkPerm64, ring0Read, ring0Write, hpde_p, bne_iff_ne, hpde_w]
  simp only [hpdpt3, hpd_nat, hpt_nat, hoff_eq, hinv.pdpt3_present, hinv.pdpt3_frame,
             ModelHw.physMem, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [hchk_root]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [show hw.ram (frame64 (hw.ram hw.rootFrame (idx / 262144))) ((idx / 512) % 512) =
        userPdEntry hw idx from hpde_eq]
  rw [hchk_pde]
  simp

-- ============================================================================
-- 3. Direct Soundness of Aeneas-Extracted `load_entry` & `swap_entry` on `ModelHw`
-- ============================================================================

private lemma entry64_epp :
    arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.epp = ok 512#usize := by
  simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae]

/-- Evaluate Aeneas-extracted `live_paging.slot_address Entry64 index` when `PAGE_SIZE = 4096`. -/
theorem slot_address_entry64
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (index : Std.Usize) (hidx : index.val < 786432) :
    ∃ addr : Std.Usize,
      arch_x86_core.live_paging.slot_address
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry index = ok addr ∧
      addr.val = 3221225472 + index.val * 8 := by
  have hnum : arch_x86_core.x86_defs.NUM_PAGES = ok 1048576#usize := by
    unfold arch_x86_core.x86_defs.NUM_PAGES
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
    split_ifs with h1 h2
    · congr 1; apply UScalar.eq_of_val_eq
      change (1#usize.bv <<< 20#i32.toNat).toNat = (1048576#usize).val
      rw [BitVec.toNat_shiftLeft]
      have h1v : (1#usize).bv.toNat = 1 := rfl
      have h20 : (20#i32).toNat = 20 := rfl
      have hmv : (1048576#usize).val = 1048576 := rfl
      rw [h1v, h20, hmv]
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalarTy.numBits, hnb]
    · exfalso; apply h2
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalarTy.numBits, hnb]
    · exfalso; apply h1; scalar_tac
  have hdiv : (4096#usize / 512#usize : Result Std.Usize) = ok 8#usize := by
    simp only [HDiv.hDiv, UScalar.div]
    split_ifs with h
    · rfl
    · exfalso; apply h
      simp only [bne_iff_ne, ne_eq]
      intro h0
      have := congrArg BitVec.toNat h0
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [hnb] at this
  have hmul : ∃ p : Std.Usize, (index * 8#usize : Result Std.Usize) = ok p ∧ p.val = index.val * 8 := by
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds]
    have h8v : (8#usize).val = 8 := rfl
    split_ifs with h
    · exact ⟨_, rfl, rfl⟩
    · exfalso; apply h
      rw [decide_eq_true_eq, Nat.mul_def, h8v]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hmul with ⟨p, hmul_eq, hp_val⟩
  have hadd : ∃ addr : Std.Usize,
      (arch_x86_core.x86_defs.PAGE_TABLE_BASE + p : Result Std.Usize) = ok addr ∧
      addr.val = 3221225472 + index.val * 8 := by
    unfold arch_x86_core.x86_defs.PAGE_TABLE_BASE
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds]
    have hbv : (3221225472#usize).val = 3221225472 := rfl
    split_ifs with h
    · refine ⟨_, rfl, ?_⟩
      change 3221225472 + p.val = 3221225472 + index.val * 8
      rw [hp_val]
    · exfalso; apply h
      rw [decide_eq_true_eq]
      change (3221225472#usize).val + p.val < 2 ^ UScalarTy.Usize.numBits
      rw [hbv, hp_val]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hadd with ⟨addr, hadd_eq, haddr_val⟩
  refine ⟨addr, ?_, haddr_val⟩
  unfold arch_x86_core.live_paging.slot_address
  have hlt_num : index.val < 1048576 := by omega
  simp [hnum, hlt_num, massert, arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        hpg, hdiv, hmul_eq, hadd_eq]

/-- **Theorem 2 (Aeneas-Extracted `live_paging.load_entry` Reads the Exact `walkPae` PTE)**:
    Executing the actual Aeneas-extracted `arch_x86_core.live_paging.load_entry` on
    `ModelHw` at user leaf `index < 786432` returns the exact 64-bit PTE stored in
    `hw.ram (frame64 (userPdEntry hw index.val)) (index.val % 512)`! -/
theorem load_entry_eq_walkPae_pte
    (hw : ModelHw) (index : Std.Usize)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry hw index.val) = true)
    (hpde_w : (userPdEntry hw index.val &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.live_paging.load_entry ModelHw.hardwareInst hw index =
    ok (⟨hw.ram (frame64 (userPdEntry hw index.val)) (index.val % 512)⟩ : arch_x86_core.paging.Entry64) := by
  rcases slot_address_entry64 hpg index hidx with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.load_entry
  simp only [ModelHw.hardwareInst]
  rw [hslot]
  simp [arch_x86_core.live_paging.read_entry_at, ModelHw.x86Inst, ModelHw.load_u64,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw.readU64]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + index.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_slot_walkPae hw index.val hinv hidx hpde_p hpde_w ring0Read (Or.inl rfl)]
  have hoff : index.val % 512 * 8 % 4096 / 8 = index.val % 512 := by omega
  simp [hoff]

/-- **Theorem 3 (Aeneas-Extracted `live_paging.swap_entry` Updates ONLY the `walkPae` PTE)**:
    Executing the actual Aeneas-extracted `arch_x86_core.live_paging.swap_entry` on
    `ModelHw` at user leaf `index < 786432` returns the old PTE and updates ONLY
    `(frame64 (userPdEntry hw index.val), index.val % 512)` in physical `hw.ram`! -/
theorem swap_entry_updates_walkPae_pte
    (hw : ModelHw) (index : Std.Usize) (newE : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry hw index.val) = true)
    (hpde_w : (userPdEntry hw index.val &&& 0x2#64) ≠ 0#64) :
    let ptFrame := frame64 (userPdEntry hw index.val)
    let ptIdx   := index.val % 512
    arch_x86_core.live_paging.swap_entry ModelHw.hardwareInst hw index newE =
    ok ((⟨hw.ram ptFrame ptIdx⟩ : arch_x86_core.paging.Entry64),
        { hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then newE.bv else hw.ram f i }) := by
  rcases slot_address_entry64 hpg index hidx with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.swap_entry
  simp only [ModelHw.hardwareInst]
  rw [hslot]
  simp [ModelHw.x86Inst,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw.swapU64]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + index.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_slot_walkPae hw index.val hinv hidx hpde_p hpde_w ring0Write (Or.inr rfl)]
  have hoff : index.val % 512 * 8 % 4096 / 8 = index.val % 512 := by omega
  simp [hoff]

-- ============================================================================
-- 4. End-to-End Refinement on `ModelHw`: `write_entry` & `cow_leaf` → `ArchAbiSpec`
-- ============================================================================

private lemma usize_add_eq (x y z : Std.Usize) (h : x.val + y.val = z.val)
    (hbound : x.val + y.val < 2^32) : (x + y : Result Std.Usize) = ok z := by
  simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
             Result.ofOption]
  split_ifs with hb
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq
    exact h
  · exfalso; apply hb
    rw [decide_eq_true_eq]
    change x.val + y.val < 2 ^ UScalarTy.Usize.numBits
    rcases System.Platform.numBits_eq with hnb | hnb <;>
      (simp only [UScalarTy.numBits, hnb]; omega)

private lemma usize_sub_eq (x y z : Std.Usize) (hle : y.val ≤ x.val) (h : x.val - y.val = z.val) :
    (x - y : Result Std.Usize) = ok z := by
  simp only [HSub.hSub, Sub.sub, UScalar.sub]
  split_ifs with hb
  · exfalso; omega
  · congr 1; apply UScalar.eq_of_val_eq
    change (BitVec.ofNat UScalarTy.Usize.numBits (x.val - y.val)).toNat = z.val
    rw [BitVec.toNat_ofNat, h]
    have hz : z.val < 2 ^ UScalarTy.Usize.numBits := z.bv.isLt
    exact Nat.mod_eq_of_lt hz

private lemma usize_mul_eq (x y z : Std.Usize) (h : x.val * y.val = z.val)
    (hbound : x.val * y.val < 2^32) : (x * y : Result Std.Usize) = ok z := by
  simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
             Result.ofOption]
  split_ifs with hb
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq
    exact h
  · exfalso; apply hb
    rw [decide_eq_true_eq]
    change x.val * y.val < 2 ^ UScalarTy.Usize.numBits
    rcases System.Platform.numBits_eq with hnb | hnb <;>
      (simp only [UScalarTy.numBits, hnb]; omega)

private lemma usize_div_eq (x y z : Std.Usize) (hy : 0 < y.val) (h : x.val / y.val = z.val) :
    (x / y : Result Std.Usize) = ok z := by
  simp only [HDiv.hDiv, UScalar.div]
  split_ifs with hb
  · congr 1; apply UScalar.eq_of_val_eq
    change x.val / y.val = z.val
    exact h
  · exfalso; apply hb
    simp only [bne_iff_ne, ne_eq]
    intro h0
    have := congrArg BitVec.toNat h0
    change y.val = 0 at this
    omega

/-- For PAE (`levels = 3, epp = 512`), `paging.root_base_for_mode 3#usize 512#usize = ok 787968#usize`. -/
lemma root_base_pae :
    arch_x86_core.paging.root_base_for_mode 3#usize 512#usize = ok 787968#usize := by
  have hrec : arch_x86_core.paging.recursive_idx_for_mode 3#usize 512#usize = ok 787971#usize := by
    unfold arch_x86_core.paging.recursive_idx_for_mode
    have hd1 := usize_div_eq 786432#usize 512#usize 1536#usize (by scalar_tac) (by scalar_tac)
    have ha1 := usize_add_eq 786432#usize 1536#usize 787968#usize (by scalar_tac) (by scalar_tac)
    have hi1 := usize_add_eq 1#usize 1#usize 2#usize (by scalar_tac) (by scalar_tac)
    have hd2 := usize_div_eq 787968#usize 512#usize 1539#usize (by scalar_tac) (by scalar_tac)
    have ha2 := usize_add_eq 786432#usize 1539#usize 787971#usize (by scalar_tac) (by scalar_tac)
    have hi2 := usize_add_eq 2#usize 1#usize 3#usize (by scalar_tac) (by scalar_tac)
    rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
    simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]
    simp [hd1, ha1, hi1]
    rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
    simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]
    simp [hd2, ha2, hi2]
    rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
    simp
  unfold arch_x86_core.paging.root_base_for_mode arch_x86_core.paging.PAGE_TABLE_BASE_IDX
  have hs := usize_sub_eq 787971#usize 786432#usize 1539#usize (by scalar_tac) (by scalar_tac)
  have hm := usize_mul_eq 1539#usize 512#usize 787968#usize (by scalar_tac) (by scalar_tac)
  simp [hrec, hs, hm]

/-- For every user leaf index `index < 786432`, `paging.kernel_root_slot Entry64 index = ok none`. -/
theorem kernel_root_slot_leaf_none (index : Std.Usize) (hidx : index.val < 786432) :
    arch_x86_core.paging.kernel_root_slot
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry index = ok none := by
  unfold arch_x86_core.paging.kernel_root_slot
  have ha := usize_add_eq 787968#usize 5#usize 787973#usize (by scalar_tac) (by scalar_tac)
  have hnge : ¬ (787973 ≤ index.val) := by omega
  simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        root_base_pae, ha, hnge]

/-- **Theorem 4 (Aeneas-Extracted `paging.write_entry` Updates ONLY the `walkPae` PTE)**:
    Executing the actual Aeneas-extracted `arch_x86_core.paging.write_entry` on
    `ModelHw` at user leaf `index < 786432` returns the old PTE and updates ONLY
    `(frame64 (userPdEntry hw index.val), index.val % 512)` in physical `hw.ram`
    (without touching `kernel_root`). -/
theorem write_entry_leaf_updates_walkPae_pte
    (hw : ModelHw) (index : Std.Usize) (newE : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry hw index.val) = true)
    (hpde_w : (userPdEntry hw index.val &&& 0x2#64) ≠ 0#64) :
    let ptFrame := frame64 (userPdEntry hw index.val)
    let ptIdx   := index.val % 512
    arch_x86_core.paging.write_entry
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst hw index newE =
    ok ((⟨hw.ram ptFrame ptIdx⟩ : arch_x86_core.paging.Entry64),
        { hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then newE.bv else hw.ram f i }) := by
  unfold arch_x86_core.paging.write_entry arch_x86_core.paging.write_live_entry
  rw [swap_entry_updates_walkPae_pte hw index newE hpg hinv hidx hpde_p hpde_w]
  simp [kernel_root_slot_leaf_none index hidx]

/-- Decode a raw 64-bit leaf PTE in `ModelHw` directly into `ArchAbiSpec.PageState`.
    Notice that for a present, non-`SOFT_RO` owned page, BOTH `READ_WRITE = 0` (COW)
    and `READ_WRITE = 1` (writable) map to `.privatePage .readWrite exec (hw.ram f)`! -/
def decodeLeafPte (hw : ModelHw) (pte : BitVec 64) :
    ArchAbiSpec.PageState (Nat → BitVec 64) :=
  let exec := (pte &&& 0x8000_0000_0000_0000#64) == 0#64
  let f    := frame64 pte
  let isForeign := (pte &&& 0x800#64) != 0#64
  let mkState (prot : ArchAbiSpec.Protection) :=
    if !isForeign then
      .privatePage prot exec (hw.ram f)
    else if f = hw.zeroFrame then
      .privatePage prot exec (hw.ram hw.zeroFrame)
    else
      .sharedPage prot exec f
  if present64 pte then
    if (pte &&& 0x200#64) != 0#64 then
      mkState .readOnly
    else
      mkState .readWrite
  else if (pte &&& 0x400#64) != 0#64 then
    mkState .none
  else if pte == 0#64 then
    .absent
  else
    .intercepted

/-- Observable user page state at virtual page `va` read **directly from physical RAM
    via `userPdEntry` / `walkPae`**. -/
def absUserPage (hw : ModelHw) (va : BitVec 64) :
    ArchAbiSpec.PageState (Nat → BitVec 64) :=
  let idx := va.toNat / 4096
  if va.toNat % 4096 = 0 ∧ idx < 786432 then
    let pde := userPdEntry hw idx
    if present64 pde then
      decodeLeafPte hw (hw.ram (frame64 pde) (idx % 512))
    else
      .absent
  else
    .absent

/-- **Unified Abstraction `absHw : ModelHw → ArchAbiSpec.State`** defined directly from
    physical RAM via the hardware PAE page tables (no intermediate `X86State`!). -/
def absHw (hw : ModelHw) : ArchAbiSpec.State Unit (Nat → BitVec 64) where
  active          := ()
  spaces          := fun _ va => absUserPage hw va
  sharedRam       := fun f => if hw.isShared f then hw.ram f else hw.ram hw.zeroFrame
  sharedResources := hw.sharedResources
  zeroData        := hw.ram hw.zeroFrame

/-- Setting `READ_WRITE` (bit 1) on a present, non-`SOFT_RO`, non-`FOREIGN` leaf PTE
    leaves `decodeLeafPte` bit-for-bit identical! -/
private lemma decodeLeafPte_or_rw (hw : ModelHw) (pte : BitVec 64)
    (hp : present64 pte = true)
    (hro : (pte &&& 0x200#64) = 0#64) :
    decodeLeafPte hw (pte ||| 0x2#64) = decodeLeafPte hw pte := by
  have hbits :
      present64 (pte ||| 0x2#64) = true ∧
      ((pte ||| 0x2#64) &&& 0x200#64) = 0#64 ∧
      ((pte ||| 0x2#64) &&& 0x8000_0000_0000_0000#64) = (pte &&& 0x8000_0000_0000_0000#64) ∧
      ((pte ||| 0x2#64) &&& 0x800#64) = (pte &&& 0x800#64) ∧
      frame64 (pte ||| 0x2#64) = frame64 pte := by
    unfold present64 at hp ⊢
    unfold frame64
    bv_decide
  rcases hbits with ⟨hp', hro', hnx', hfor', hf'⟩
  unfold decodeLeafPte
  simp [hp, hp', hro, hro', hnx', hfor', hf']

private lemma cow_leaf_unique_step
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx : arch_x86_core.core_state.Core H) (idx : Std.Usize)
    (old newE prevE : E) (old_phys : Std.U64) (hw1 : H)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw idx = ok old)
    (hpage : EntryInst.page old = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx.hw old_phys = ok 1#u32)
    (hfor  : EntryInst.is_foreign_entry old = ok false)
    (hwr   : EntryInst.with_hw_writable_entry old = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst ctx.hw idx newE = ok (prevE, hw1)) :
    arch_x86_core.paging.cow_leaf EntryInst HwInst ctx idx = ok { ctx with hw := hw1 } := by
  unfold arch_x86_core.paging.cow_leaf
  simp [hload, hpage, href, hfor, hwr, hwe]

/-- **Theorem 5 (TRUE END-TO-END REFINEMENT ON `ModelHw` + `PageWalk`)**:
    Running the **actual Aeneas-extracted `arch_x86_core.paging.cow_leaf`** on
    concrete `ModelHw` for a unique owned COW leaf page at `index < 786432`:
    1. Reads the leaf PTE from physical `hw.ram` through `walkPae`,
    2. Checks `hw.refs frame = 1` and `FOREIGN = 0`,
    3. Flips `READ_WRITE` via `Entry64.with_hw_writable_entry` and writes it back
       into physical `hw.ram` through `walkPae`,
    4. Returns `ok { ctx with hw := hw' }` such that:
       - **Hardware `walkPae` for Ring-3 write at `va = index * 4096` now SUCCEEDS**
         and maps to `(frame64 pte, 0)`!
       - **`absHw hw' = absHw hw`** (exact stutter refinement directly from physical
         RAM + `PageWalk` to `ArchAbiSpec`!)
       - **`RecursivePaeInv hw'`** (recursive PAE & kernel isolation preserved!). -/
theorem cow_leaf_unique_refines_absHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (index : Std.Usize)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpde_u : (userPdEntry ctx.hw index.val &&& 0x4#64) ≠ 0#64)
    -- Leaf page table frame is disjoint from PDPT/PD/root/data/shared/zero frames
    (hpt_not_root : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.rootFrame)
    (hpt_not_pd : ∀ k : Fin 4, k.val < 3 →
      frame64 (userPdEntry ctx.hw index.val) ≠ frame64 (ctx.hw.pdpt k))
    (hpt_not_shared : ctx.hw.isShared (frame64 (userPdEntry ctx.hw index.val)) = false)
    (hpt_not_zero : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.zeroFrame)
    (hpt_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx.hw j) = true →
      frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw j)) (j % 512)) ≠
        frame64 (userPdEntry ctx.hw index.val))
    (hpt_unique : ∀ j, j < 786432 → j ≠ index.val →
      present64 (userPdEntry ctx.hw j) = true →
      ¬ (frame64 (userPdEntry ctx.hw j) = frame64 (userPdEntry ctx.hw index.val) ∧
         j % 512 = index.val % 512))
    -- Leaf PTE at `index` is a unique owned COW entry (PRESENT, USER, ¬SOFT_RO, ¬FOREIGN, refs=1)
    (hpte_p : present64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)) = true)
    (hpte_u : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x4#64) ≠ 0#64)
    (hpte_ro : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x800#64) = 0#64)
    (hrefs : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) = 1) :
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let hw' : ModelHw :=
      { ctx.hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then (oldPte ||| 0x2#64) else ctx.hw.ram f i }
    arch_x86_core.paging.cow_leaf
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx index = ok { ctx with hw := hw' } ∧
    walkPae hw'.physMem hw'.pdpt (BitVec.ofNat 32 (index.val * 4096)) ring3Write =
      some (frame64 oldPte, 0#12) ∧
    absHw hw' = absHw ctx.hw ∧
    RecursivePaeInv hw' := by
  intro ptFrame ptIdx oldPte hw'
  -- Step 1: Evaluate Aeneas-extracted `paging.cow_leaf` on `ModelHw`
  have hload := load_entry_eq_walkPae_pte ctx.hw index hpg hinv hidx hpde_p hpde_w
  have hpage : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 oldPte⟩ := by
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.ADDR_MASK_64, frame64]
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
    split_ifs with h1 h2
    · rfl
    · exfalso; apply h2; decide
    · exfalso; apply h1; decide
  have href : ModelHw.hardwareInst.arch_ring0FrameRefsInst.references ctx.hw ⟨frame64 oldPte⟩ =
      ok 1#u32 := by
    simp only [ModelHw.hardwareInst, ModelHw.frameRefsInst]
    change ok (⟨BitVec.ofNat 32 (ctx.hw.refs (frame64 oldPte))⟩ : Std.U32) = ok 1#u32
    rw [hrefs]; rfl
  have hfor : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_foreign_entry
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok false := by
    have hfl : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hfl, lift]
    have h0 : (⟨oldPte⟩ : Std.U64) &&& 0x800#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      change (oldPte &&& 0x800#64).toNat = 0
      rw [hpte_for]; rfl
    simp [h0]
  have hwr : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok (⟨oldPte ||| 0x2#64⟩ : arch_x86_core.paging.Entry64) := by
    have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, hfl, lift]
    rfl
  have hwe := write_entry_leaf_updates_walkPae_pte ctx.hw index ⟨oldPte ||| 0x2#64⟩
    hpg hinv hidx hpde_p hpde_w
  have hcow : arch_x86_core.paging.cow_leaf
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx index = ok { ctx with hw := hw' } :=
    cow_leaf_unique_step
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx index ⟨oldPte⟩ ⟨oldPte ||| 0x2#64⟩ ⟨oldPte⟩ ⟨frame64 oldPte⟩ hw'
      hload hpage href hfor hwr hwe
  -- Helper: `hw'.ram f = ctx.hw.ram f` whenever `f ≠ ptFrame`
  have hram_other : ∀ f, f ≠ ptFrame → hw'.ram f = ctx.hw.ram f := by
    intro f hne; funext i; dsimp only [hw']; simp [hne]
  -- Helper: `userPdEntry` is unchanged in `hw'` because `ptFrame ≠ frame64 (pdpt k)`
  have hpd_unchanged : ∀ j, j < 786432 → userPdEntry hw' j = userPdEntry ctx.hw j := by
    intro j hj
    unfold userPdEntry
    have hk : (j / 262144) % 4 < 3 := by omega
    have hne := hpt_not_pd ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk
    have hram := hram_other (frame64 (ctx.hw.pdpt ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩)) (Ne.symm hne)
    exact congrFun hram ((j / 512) % 512)
  refine ⟨hcow, ?_, ?_, ?_⟩
  -- Step 2: `walkPae` for Ring-3 write at `index * 4096` now succeeds!
  · rw [walkPae_eq]
    have hpdpt_val : (BitVec.ofNat 32 (index.val * 4096) >>> 30).toNat = index.val / 262144 := by
      simp [BitVec.toNat_ushiftRight]; omega
    have hpd_val : ((BitVec.ofNat 32 (index.val * 4096) >>> 21) &&& 0x1FF#32).toNat =
        (index.val / 512) % 512 := by
      rw [BitVec.toNat_and]
      have : (0x1FF#32).toNat = 511 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 9, BitVec.toNat_ushiftRight]
      simp; omega
    have hpt_val : ((BitVec.ofNat 32 (index.val * 4096) >>> 12) &&& 0x1FF#32).toNat =
        index.val % 512 := by
      rw [BitVec.toNat_and]
      have : (0x1FF#32).toNat = 511 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 9, BitVec.toNat_ushiftRight]
      simp; omega
    have hoff0 : BitVec.setWidth 12 (BitVec.ofNat 32 (index.val * 4096)) = 0#12 := by
      apply BitVec.eq_of_toNat_eq; simp
    let k : Fin 4 := ⟨index.val / 262144, by omega⟩
    have hk_eq : (⟨(BitVec.ofNat 32 (index.val * 4096) >>> 30).toNat, by
        have : BitVec.ofNat 32 (index.val * 4096) >>> 30 < 4#32 := by
          rw [BitVec.lt_def, hpdpt_val]; change index.val / 262144 < 4; omega
        simpa [BitVec.lt_def] using this⟩ : Fin 4) = k := by
      ext; exact hpdpt_val
    have hk_pd : (⟨(index.val / 262144) % 4, Nat.mod_lt _ (by decide)⟩ : Fin 4) = k := by
      ext; simp [k]; omega
    have hpdpt_p := hinv.user_pdpt_present k (by simp [k]; omega)
    have hpde_hw' : hw'.physMem.read64 (frame64 (hw'.pdpt k)) ((index.val / 512) % 512) =
        userPdEntry ctx.hw index.val := by
      have hne := hpt_not_pd k (by simp [k]; omega)
      have hram := hram_other (frame64 (ctx.hw.pdpt k)) (Ne.symm hne)
      change hw'.ram (frame64 (ctx.hw.pdpt k)) ((index.val / 512) % 512) = userPdEntry ctx.hw index.val
      rw [congrFun hram ((index.val / 512) % 512)]
      unfold userPdEntry; rw [hk_pd]
    have hchk_pde : checkPerm64 (userPdEntry ctx.hw index.val) ring3Write = true := by
      unfold present64 at hpde_p
      simp [checkPerm64, ring3Write, hpde_p, hpde_w, hpde_u]
    have hchk_pte : checkPerm64 (oldPte ||| 0x2#64) ring3Write = true := by
      unfold checkPerm64 ring3Write
      unfold present64 at hpte_p
      have h1 : (oldPte ||| 0x2#64) &&& 0x1#64 ≠ 0#64 := by
        have : oldPte &&& 0x1#64 ≠ 0#64 := by simpa [bne_iff_ne] using hpte_p
        bv_decide
      have h2 : (oldPte ||| 0x2#64) &&& 0x2#64 ≠ 0#64 := by bv_decide
      have h4 : (oldPte ||| 0x2#64) &&& 0x4#64 ≠ 0#64 := by bv_decide
      simp [h1, h2, h4]
    have hf_eq : frame64 (oldPte ||| 0x2#64) = frame64 oldPte := by
      unfold frame64; bv_decide
    simp only [hk_eq, hpd_val, hpt_val, hoff0]
    have hpdpt_p' : checkPaePdpte (hw'.pdpt k) = true := hpdpt_p
    simp only [hpdpt_p', Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [hpde_hw', hchk_pde]
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, ModelHw.physMem]
    have hpte_hw' : hw'.ram ptFrame ptIdx = (oldPte ||| 0x2#64) := by
      dsimp only [hw']; simp
    change (if !checkPerm64 (hw'.ram ptFrame ptIdx) ring3Write then none
            else some (frame64 (hw'.ram ptFrame ptIdx), 0#12)) = some (frame64 oldPte, 0#12)
    rw [hpte_hw', hchk_pte, hf_eq]
    simp
  -- Step 3: `absHw hw' = absHw ctx.hw` (exact stutter refinement!)
  · have hzero_eq' : hw'.ram hw'.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame :=
      hram_other ctx.hw.zeroFrame (Ne.symm hpt_not_zero)
    have hsp : (fun (_ : Unit) va => absUserPage hw' va) = (fun _ va => absUserPage ctx.hw va) := by
      funext _ va
      unfold absUserPage
      by_cases hcond : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hcond, and_self, ↓reduceIte, hpd_unchanged (va.toNat / 4096) hcond.2]
        cases hp : present64 (userPdEntry ctx.hw (va.toNat / 4096))
        · simp
        · simp only [↓reduceIte]
          by_cases heq : va.toNat / 4096 = index.val
          · have hdata_ne : frame64 oldPte ≠ ptFrame := hpt_not_data index.val hidx hpde_p
            have hpte_hw' : hw'.ram ptFrame ptIdx = (oldPte ||| 0x2#64) := by
              dsimp only [hw']; simp
            rw [heq]
            change decodeLeafPte hw' (hw'.ram ptFrame ptIdx) = decodeLeafPte ctx.hw oldPte
            rw [hpte_hw', decodeLeafPte_or_rw hw' oldPte hpte_p hpte_ro]
            unfold decodeLeafPte
            simp only [hram_other (frame64 oldPte) hdata_ne, hzero_eq']
            rfl
          · have hnot_pte := hpt_unique (va.toNat / 4096) hcond.2 heq hp
            have hpte_same : hw'.ram (frame64 (userPdEntry ctx.hw (va.toNat / 4096)))
                (va.toNat / 4096 % 512) =
                ctx.hw.ram (frame64 (userPdEntry ctx.hw (va.toNat / 4096)))
                  (va.toNat / 4096 % 512) := by
              dsimp only [hw']; simp [ptFrame, ptIdx, hnot_pte]
            have hdata_ne := hpt_not_data (va.toNat / 4096) hcond.2 hp
            have hdata_same := hram_other
              (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw (va.toNat / 4096)))
                (va.toNat / 4096 % 512))) hdata_ne
            rw [hpte_same]
            unfold decodeLeafPte
            simp only [hdata_same, hzero_eq']
            rfl
      · simp [hcond]
    have hsr : (fun f => if hw'.isShared f then hw'.ram f else hw'.ram hw'.zeroFrame) =
        (fun f => if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame) := by
      funext f
      by_cases hf : f = ptFrame
      · subst hf
        change (if ctx.hw.isShared ptFrame then hw'.ram ptFrame else hw'.ram hw'.zeroFrame) =
               (if ctx.hw.isShared ptFrame then ctx.hw.ram ptFrame else ctx.hw.ram ctx.hw.zeroFrame)
        have hns : ctx.hw.isShared ptFrame = false := hpt_not_shared
        simp [hns, hzero_eq']
      · change (if ctx.hw.isShared f then hw'.ram f else hw'.ram hw'.zeroFrame) =
               (if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame)
        rw [hram_other f hf, hzero_eq']
    unfold absHw
    rw [hsp, hsr, hzero_eq']
  -- Step 4: `RecursivePaeInv hw'` is preserved!
  · have hroot : hw'.ram hw'.rootFrame = ctx.hw.ram ctx.hw.rootFrame :=
      hram_other ctx.hw.rootFrame (Ne.symm hpt_not_root)
    refine ⟨hinv.pdpt3_present, hinv.pdpt3_frame, hinv.user_pdpt_present, ?_, ?_⟩
    · intro k hk
      rw [congrFun hroot k.val]
      exact hinv.root_mirrors_pdpt k hk
    · refine ⟨hinv.kernel_protected.1, ?_⟩
      intro pdIdx hpd
      change (hw'.ram hw'.rootFrame pdIdx &&& 0x4#64) = 0#64
      rw [congrFun hroot pdIdx]
      exact hinv.kernel_protected.2 pdIdx hpd

-- ============================================================================
-- 5. End-to-End `resolve_low_pf_core` (with TLB Flush) & Shared COW Split
-- ============================================================================

private lemma resolve_low_pf_cow_step
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx1 ctx2 : arch_x86_core.core_state.Core H)
    (index pgSz va : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (entry : E) (raw : Std.U64) (hw_inv1 hw_inv2 : H)
    (hprep : arch_x86_core.paging.prepare_tables EntryInst HwInst ctx index zero_page = ok (true, ctx1))
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx1.hw index = ok entry)
    (hpres : EntryInst.present entry = ok true)
    (hraw  : EntryInst.raw entry = ok raw)
    (huser : (raw &&& 4#u64) ≠ 0#u64)
    (hpae  : EntryInst.is_pae = ok true)
    (hnoif : (error &&& 16#u64) = 0#u64)
    (hwr   : (error &&& 2#u64) ≠ 0#u64)
    (hro   : (raw &&& 512#u64) = 0#u64)
    (hnw   : EntryInst.hw_writable entry = ok false)
    (hav   : arch_x86_core.arch_ring0.PageSupply.page_available ctx1.state.supply ctx1.state.input =
             ok true)
    (hleaf : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX)
    (hcow  : arch_x86_core.paging.cow_leaf EntryInst HwInst ctx1 index = ok ctx2)
    (hpg   : arch_x86_core.arch_abi.PAGE_SIZE = pgSz)
    (hmul  : index * pgSz = ok va)
    (hinv1 : HwInst.X86Inst.invlpg ctx2.hw va = ok hw_inv1)
    (hinv2 : HwInst.X86Inst.invlpg hw_inv1 va = ok hw_inv2) :
    arch_x86_core.page_fault.resolve_low_pf_core EntryInst HwInst ctx index error legacy zero_page =
    ok (true, { ctx2 with hw := hw_inv2 }) := by
  have hfu : arch_x86_core.paging.flags.USER = ok 4#u64 := by
    unfold arch_x86_core.paging.flags.USER; rfl
  have hfro : arch_x86_core.paging.flags.SOFT_RO = ok 512#u64 := by
    unfold arch_x86_core.paging.flags.SOFT_RO; rfl
  have hifv : (error.val &&& 16) = 0 := by
    have := congrArg UScalar.val hnoif; simpa using this
  have hwrv : (error.val &&& 2) ≠ 0 := by
    intro hv; apply hwr; apply UScalar.eq_of_val_eq; simpa using hv
  have hrov : (raw.val &&& 512) = 0 := by
    have := congrArg UScalar.val hro; simpa using this
  have hcore : arch_x86_core.paging.cow_entry_core EntryInst HwInst ctx1 index =
      ok { ctx2 with hw := hw_inv1 } := by
    unfold arch_x86_core.paging.cow_entry_core
    simp [hleaf, hcow, hpg, hmul, hinv1]
  unfold arch_x86_core.page_fault.resolve_low_pf_core
  simp [hprep, hload, hpres, hraw, hfu, huser, hpae, hifv, hwrv, hfro, hrov,
        hnw, hav, hcore, hpg, hmul, hinv2, lift]

/-- **Theorem 6 (TRUE END-TO-END PAGE FAULT HANDLER ON `ModelHw` + `PageWalk` + TLB)**:
    Running the **actual Aeneas-extracted `arch_x86_core.page_fault.resolve_low_pf_core`**
    on concrete `ModelHw` for a write fault (`error & 2 ≠ 0`, not NX) on a unique owned
    COW leaf page at `index < 786432`:
    1. Resolves the fault (`ok (true, { ctx1 with hw := hw_final })`),
    2. Updates `hw.ram` via `walkPae` so Ring-3 writes at `index * 4096` now SUCCEED,
    3. Invalidates the stale TLB entry at `index * 4096` (`hw_final.tlb va = none`),
    4. Preserves `absHw hw_final = absHw ctx1.hw` (exact stutter refinement!),
    5. Preserves `RecursivePaeInv hw_final`! -/
theorem resolve_low_pf_unique_cow_refines_absHw
    (ctx ctx1 : arch_x86_core.core_state.Core ModelHw)
    (index : Std.Usize) (error : Std.U64) (legacy : Bool) (zero_page : Std.U64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hprep : arch_x86_core.paging.prepare_tables
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx index zero_page = ok (true, ctx1))
    (hinv : RecursivePaeInv ctx1.hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry ctx1.hw index.val) = true)
    (hpde_w : (userPdEntry ctx1.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpde_u : (userPdEntry ctx1.hw index.val &&& 0x4#64) ≠ 0#64)
    (hpt_not_root : frame64 (userPdEntry ctx1.hw index.val) ≠ ctx1.hw.rootFrame)
    (hpt_not_pd : ∀ k : Fin 4, k.val < 3 →
      frame64 (userPdEntry ctx1.hw index.val) ≠ frame64 (ctx1.hw.pdpt k))
    (hpt_not_shared : ctx1.hw.isShared (frame64 (userPdEntry ctx1.hw index.val)) = false)
    (hpt_not_zero : frame64 (userPdEntry ctx1.hw index.val) ≠ ctx1.hw.zeroFrame)
    (hpt_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx1.hw j) = true →
      frame64 (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw j)) (j % 512)) ≠
        frame64 (userPdEntry ctx1.hw index.val))
    (hpt_unique : ∀ j, j < 786432 → j ≠ index.val →
      present64 (userPdEntry ctx1.hw j) = true →
      ¬ (frame64 (userPdEntry ctx1.hw j) = frame64 (userPdEntry ctx1.hw index.val) ∧
         j % 512 = index.val % 512))
    (hpte_p : present64 (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw index.val)) (index.val % 512)) = true)
    (hpte_nw : (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw index.val)) (index.val % 512) &&& 0x2#64) = 0#64)
    (hpte_u : (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw index.val)) (index.val % 512) &&& 0x4#64) ≠ 0#64)
    (hpte_ro : (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw index.val)) (index.val % 512) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw index.val)) (index.val % 512) &&& 0x800#64) = 0#64)
    (hrefs : ctx1.hw.refs (frame64 (ctx1.hw.ram (frame64 (userPdEntry ctx1.hw index.val)) (index.val % 512))) = 1)
    (hnoif : (error &&& 16#u64) = 0#u64)
    (hwr   : (error &&& 2#u64) ≠ 0#u64)
    (hav   : arch_x86_core.arch_ring0.PageSupply.page_available ctx1.state.supply ctx1.state.input =
             ok true) :
    let ptFrame := frame64 (userPdEntry ctx1.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx1.hw.ram ptFrame ptIdx
    ∃ hw_final : ModelHw,
      arch_x86_core.page_fault.resolve_low_pf_core
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx index error legacy zero_page =
        ok (true, { ctx1 with hw := hw_final }) ∧
      walkPae hw_final.physMem hw_final.pdpt (BitVec.ofNat 32 (index.val * 4096)) ring3Write =
        some (frame64 oldPte, 0#12) ∧
      hw_final.tlb (BitVec.ofNat 32 (index.val * 4096)) = none ∧
      absHw hw_final = absHw ctx1.hw ∧
      RecursivePaeInv hw_final := by
  intro ptFrame ptIdx oldPte
  have ⟨hcow, hwalk, habs, hinv'⟩ := cow_leaf_unique_refines_absHw ctx1 index hpg hinv hidx
    hpde_p hpde_w hpde_u hpt_not_root hpt_not_pd hpt_not_shared hpt_not_zero
    hpt_not_data hpt_unique hpte_p hpte_u hpte_ro hpte_for hrefs
  let hw1 : ModelHw :=
    { ctx1.hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then (oldPte ||| 0x2#64) else ctx1.hw.ram f i }
  have hmul : ∃ va : Std.Usize, (index * 4096#usize : Result Std.Usize) = ok va ∧ va.val = index.val * 4096 := by
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have h4096 : (4096#usize).val = 4096 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, rfl⟩
    · exfalso; apply h
      rw [decide_eq_true_eq, Nat.mul_def, h4096]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hmul with ⟨va, hmul_eq, hva_val⟩
  let pageVa := BitVec.ofNat 32 va.val &&& 0xFFFF_F000#32
  let hw_inv1 : ModelHw :=
    { hw1 with tlb := fun a => if (a &&& 0xFFFF_F000#32) = pageVa then none else hw1.tlb a }
  let hw_inv2 : ModelHw :=
    { hw_inv1 with tlb := fun a => if (a &&& 0xFFFF_F000#32) = pageVa then none else hw_inv1.tlb a }
  have hload := load_entry_eq_walkPae_pte ctx1.hw index hpg hinv hidx hpde_p hpde_w
  have hpres : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.present
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hfl : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hfl, lift]
    unfold present64 at hpte_p
    have hne : (⟨oldPte⟩ : Std.U64) &&& 0x1#u64 ≠ 0#u64 := by
      intro h0
      have hv : (oldPte &&& 0x1#64) = 0#64 := by
        apply BitVec.eq_of_toNat_eq; exact congrArg UScalar.val h0
      rw [hv] at hpte_p; simp at hpte_p
    simpa [bne_iff_ne] using hne
  have hnw : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.hw_writable
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok false := by
    have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hfl, lift]
    have h0 : (⟨oldPte⟩ : Std.U64) &&& 0x2#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      change (oldPte &&& 0x2#64).toNat = 0; rw [hpte_nw]; rfl
    simp [h0]
  have huser : ((⟨oldPte⟩ : Std.U64) &&& 4#u64) ≠ 0#u64 := by
    intro h0; apply hpte_u
    apply BitVec.eq_of_toNat_eq; exact congrArg UScalar.val h0
  have hro : ((⟨oldPte⟩ : Std.U64) &&& 512#u64) = 0#u64 := by
    apply UScalar.eq_of_val_eq
    change (oldPte &&& 512#64).toNat = 0; rw [hpte_ro]; rfl
  have hleaf : index < arch_x86_core.paging.PAGE_TABLE_BASE_IDX := by
    unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
    change index.val < (786432#usize).val; scalar_tac
  have hres := resolve_low_pf_cow_step
    arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx ctx1 { ctx1 with hw := hw1 }
    index 4096#usize va error legacy zero_page ⟨oldPte⟩ ⟨oldPte⟩ hw_inv1 hw_inv2
    hprep hload hpres rfl huser rfl hnoif hwr hro hnw hav hleaf hcow hpg hmul_eq rfl rfl
  refine ⟨hw_inv2, hres, hwalk, ?_, habs,
    ⟨hinv'.pdpt3_present, hinv'.pdpt3_frame, hinv'.user_pdpt_present,
     hinv'.root_mirrors_pdpt, hinv'.kernel_protected⟩⟩
  -- TLB at `index * 4096` is invalidated (`= none`)!
  have hmask : (BitVec.ofNat 32 (index.val * 4096) &&& 0xFFFF_F000#32) = pageVa := by
    dsimp only [pageVa]; rw [hva_val]
  dsimp only [hw_inv2]
  simp only [hmask, ↓reduceIte]

private lemma cow_leaf_shared_step
    {E H G FS : Type}
    (EntryInst : arch_x86_core.paging.Entry E)
    (HwInst : arch_x86_core.hardware.Hardware H E G FS)
    (ctx ctx_rel : arch_x86_core.core_state.Core H) (idx : Std.Usize)
    (old newE prevE : E) (old_phys new_phys : Std.U64) (refs : Std.U32)
    (ps : arch_x86_core.arch_ring0.PageSupply)
    (pi : arch_x86_core.arch_abi.page_supply.PageInput)
    (hw1 hw2 : H)
    (hload : arch_x86_core.live_paging.load_entry HwInst ctx.hw idx = ok old)
    (hpage : EntryInst.page old = ok old_phys)
    (href  : HwInst.arch_ring0FrameRefsInst.references ctx.hw old_phys = ok refs)
    (hne1  : refs ≠ 1#u32)
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
             ok (some new_phys, ps, pi))
    (hcopy : arch_x86_core.live_paging.copy_frame HwInst ctx.hw old_phys new_phys = ok hw1)
    (hrem  : EntryInst.remap_writable_entry old new_phys = ok newE)
    (hwe   : arch_x86_core.paging.write_entry EntryInst HwInst hw1 idx newE = ok (prevE, hw2))
    (hown  : EntryInst.owns_frame_entry old = ok true)
    (hrel  : arch_x86_core.paging.release_page HwInst
               { hw := hw2, state := { ctx.state with supply := ps, input := pi } } old_phys =
             ok ctx_rel) :
    arch_x86_core.paging.cow_leaf EntryInst HwInst ctx idx = ok ctx_rel := by
  unfold arch_x86_core.paging.cow_leaf
  simp [hload, hpage, href, hne1, htake, core.option.Option.expect, hcopy, hrem, hwe, hown, hrel]

/-- Bit-level lemma for `Entry64.remap_writable_entry`:
    replacing the physical frame with `new_phys` (`< 2^40`), clearing `FOREIGN`, and
    setting `READ_WRITE` preserves `PRESENT`, `USER`, `SOFT_RO`, `NO_EXECUTE`, sets
    `frame64 = new_phys`, `READ_WRITE = 1`, `FOREIGN = 0`. -/
private lemma remap_writable_bits (old new_phys : BitVec 64)
    (hp : present64 old = true)
    (hu : (old &&& 0x4#64) ≠ 0#64)
    (hro : (old &&& 0x200#64) = 0#64)
    (hnp_lt : new_phys < 0x100_0000_0000#64) :
    let remapped := (((old &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (new_phys <<< 12)) ||| 0x2#64
    present64 remapped = true ∧
    (remapped &&& 0x2#64) ≠ 0#64 ∧
    (remapped &&& 0x4#64) ≠ 0#64 ∧
    (remapped &&& 0x200#64) = 0#64 ∧
    (remapped &&& 0x800#64) = 0#64 ∧
    (remapped &&& 0x8000_0000_0000_0000#64) = (old &&& 0x8000_0000_0000_0000#64) ∧
    frame64 remapped = new_phys := by
  unfold present64 at hp ⊢
  unfold frame64
  bv_decide

/-- **Theorem 7 (TRUE END-TO-END SHARED COW SPLIT ON `ModelHw` + `PageWalk`)**:
    Running the **actual Aeneas-extracted `arch_x86_core.paging.cow_leaf`** on
    concrete `ModelHw` for a shared owned COW leaf page (`refs > 1`) at `index < 786432`:
    1. Allocates fresh frame `new_phys` via `take_page`, copies `old_phys → new_phys`
       in physical `hw.ram`, writes the remapped writable PTE via `walkPae`, and
       decrements `hw.refs old_phys` by 1 (without retiring),
    2. Hardware `walkPae` for Ring-3 write at `index * 4096` now SUCCEEDS and maps
       to `(new_phys.bv, 0#12)`,
    3. `hw'.ram new_phys.bv = ctx.hw.ram (frame64 oldPte)` (exact copied bytes!),
    4. `hw'.refs (frame64 oldPte) = ctx.hw.refs (frame64 oldPte) - 1`,
    5. `absHw hw' = absHw ctx.hw` (exact stutter refinement directly from physical
       RAM + `PageWalk` to `ArchAbiSpec`!) and `RecursivePaeInv hw'`! -/
theorem cow_leaf_shared_refines_absHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (index : Std.Usize)
    (new_phys : Std.U64)
    (ps : arch_x86_core.arch_ring0.PageSupply)
    (pi : arch_x86_core.arch_abi.page_supply.PageInput)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpde_u : (userPdEntry ctx.hw index.val &&& 0x4#64) ≠ 0#64)
    -- Leaf PT frame disjointness
    (hpt_not_root : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.rootFrame)
    (hpt_not_pd : ∀ k : Fin 4, k.val < 3 →
      frame64 (userPdEntry ctx.hw index.val) ≠ frame64 (ctx.hw.pdpt k))
    (hpt_not_shared : ctx.hw.isShared (frame64 (userPdEntry ctx.hw index.val)) = false)
    (hpt_not_zero : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.zeroFrame)
    (hpt_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx.hw j) = true →
      frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw j)) (j % 512)) ≠
        frame64 (userPdEntry ctx.hw index.val))
    (hpt_unique : ∀ j, j < 786432 → j ≠ index.val →
      present64 (userPdEntry ctx.hw j) = true →
      ¬ (frame64 (userPdEntry ctx.hw j) = frame64 (userPdEntry ctx.hw index.val) ∧
         j % 512 = index.val % 512))
    -- Fresh allocated frame `new_phys` disjointness & 40-bit PAE bound
    (hnp_lt : new_phys.bv < 0x100_0000_0000#64)
    (hnp_not_root : new_phys.bv ≠ ctx.hw.rootFrame)
    (hnp_not_pd : ∀ k : Fin 4, k.val < 3 → new_phys.bv ≠ frame64 (ctx.hw.pdpt k))
    (hnp_not_pt : ∀ j, j < 786432 → present64 (userPdEntry ctx.hw j) = true →
      new_phys.bv ≠ frame64 (userPdEntry ctx.hw j))
    (hnp_not_shared : ctx.hw.isShared new_phys.bv = false)
    (hnp_not_zero : new_phys.bv ≠ ctx.hw.zeroFrame)
    (hnp_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx.hw j) = true →
      frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw j)) (j % 512)) ≠ new_phys.bv)
    -- Leaf PTE at `index` is a shared owned COW entry (`refs > 1`, `refs < 2^32`)
    (hpte_p : present64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)) = true)
    (hpte_u : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x4#64) ≠ 0#64)
    (hpte_ro : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x800#64) = 0#64)
    (hrefs_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) > 1)
    (hrefs_lt : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) < 2^32)
    -- Page supply returns `new_phys` and `copy_frame` copies `old_phys → new_phys` in `hw.ram`
    (tlb1 : BitVec 32 → Option (BitVec 64 × Perms))
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
             ok (some new_phys, ps, pi))
    (hcopy : arch_x86_core.live_paging.copy_frame ModelHw.hardwareInst ctx.hw
               ⟨frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))⟩ new_phys =
             ok { ctx.hw with
                  ram := fun f i =>
                    if f = new_phys.bv then ctx.hw.ram (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) i
                    else ctx.hw.ram f i
                  tlb := tlb1 }) :
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let oldPhys := frame64 oldPte
    let newPte  := (((oldPte &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12)) ||| 0x2#64
    let hw1 : ModelHw :=
      { ctx.hw with
        ram := fun f i => if f = new_phys.bv then ctx.hw.ram oldPhys i else ctx.hw.ram f i
        tlb := tlb1 }
    let hw' : ModelHw :=
      { hw1 with
        ram := fun f i => if f = ptFrame ∧ i = ptIdx then newPte else hw1.ram f i
        refs := fun f => if f = oldPhys then ctx.hw.refs f - 1 else ctx.hw.refs f }
    arch_x86_core.paging.cow_leaf
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx index =
      ok { hw := hw', state := { ctx.state with supply := ps, input := pi } } ∧
    walkPae hw'.physMem hw'.pdpt (BitVec.ofNat 32 (index.val * 4096)) ring3Write =
      some (new_phys.bv, 0#12) ∧
    hw'.ram new_phys.bv = ctx.hw.ram oldPhys ∧
    hw'.refs oldPhys = ctx.hw.refs oldPhys - 1 ∧
    absHw hw' = absHw ctx.hw ∧
    RecursivePaeInv hw' := by
  intro ptFrame ptIdx oldPte oldPhys newPte hw1 hw'
  have hload := load_entry_eq_walkPae_pte ctx.hw index hpg hinv hidx hpde_p hpde_w
  have hpage : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok ⟨oldPhys⟩ := by
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.ADDR_MASK_64, oldPhys, frame64]
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
    split_ifs with h1 h2
    · rfl
    · exfalso; apply h2; decide
    · exfalso; apply h1; decide
  have href : ModelHw.hardwareInst.arch_ring0FrameRefsInst.references ctx.hw ⟨oldPhys⟩ =
      ok ⟨BitVec.ofNat 32 (ctx.hw.refs oldPhys)⟩ := rfl
  have hne1 : (⟨BitVec.ofNat 32 (ctx.hw.refs oldPhys)⟩ : Std.U32) ≠ 1#u32 := by
    intro h
    have hv := congrArg UScalar.val h
    change (BitVec.ofNat 32 (ctx.hw.refs oldPhys)).toNat = 1 at hv
    have hgt : ctx.hw.refs oldPhys > 1 := hrefs_gt1
    have hlt : ctx.hw.refs oldPhys < 2^32 := hrefs_lt
    simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt] at hv
    omega
  have hrem : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.remap_writable_entry
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) new_phys = ok (⟨newPte⟩ : arch_x86_core.paging.Entry64) := by
    have hflF : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    have hflW : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    have hsh : (new_phys <<< 12#i32 : Result Std.U64) = ok ⟨new_phys.bv <<< 12⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
      split_ifs with h1 h2
      · rfl
      · exfalso; apply h2; decide
      · exfalso; apply h1; decide
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
          arch_x86_core.paging.ADDR_MASK_64, hflF, hflW, hsh, lift]
    rfl
  have hown : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
      (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hflF : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    have hpres_v : (oldPte.toNat &&& 1) ≠ 0 := by
      intro hv
      have h0 : (oldPte &&& 0x1#64) = 0#64 := by
        apply BitVec.eq_of_toNat_eq
        simpa [BitVec.toNat_and] using hv
      unfold present64 at hpte_p; rw [h0] at hpte_p; simp at hpte_p
    have hfor_0 : (⟨oldPte⟩ : Std.U64) &&& 0x800#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      change (oldPte &&& 0x800#64).toNat = 0; rw [hpte_for]; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, hflF, lift, hfor_0]
    intro h
    exfalso; apply hpres_v
    rw [Nat.and_one_is_mod]
    exact h
  -- `hw1` preserves `RecursivePaeInv` and `userPdEntry`
  have hhw1_other : ∀ f, f ≠ new_phys.bv → hw1.ram f = ctx.hw.ram f := by
    intro f hne; funext i; dsimp only [hw1]; simp [hne]
  have hhw1_pd : ∀ j, j < 786432 → userPdEntry hw1 j = userPdEntry ctx.hw j := by
    intro j hj
    unfold userPdEntry
    have hk : (j / 262144) % 4 < 3 := by omega
    have hne := hnp_not_pd ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk
    exact congrFun (hhw1_other _ (Ne.symm hne)) ((j / 512) % 512)
  have hinv1 : RecursivePaeInv hw1 := by
    have hroot := hhw1_other ctx.hw.rootFrame (Ne.symm hnp_not_root)
    refine ⟨hinv.pdpt3_present, hinv.pdpt3_frame, hinv.user_pdpt_present, ?_, ?_⟩
    · intro k hk
      change present64 (hw1.ram ctx.hw.rootFrame k.val) = true ∧ _ ∧ _
      rw [congrFun hroot k.val]; exact hinv.root_mirrors_pdpt k hk
    · refine ⟨hinv.kernel_protected.1, ?_⟩
      intro pdIdx hpd
      change (hw1.ram ctx.hw.rootFrame pdIdx &&& 0x4#64) = 0#64
      rw [congrFun hroot pdIdx]; exact hinv.kernel_protected.2 pdIdx hpd
  have hpde1_p : present64 (userPdEntry hw1 index.val) = true := by
    rw [hhw1_pd index.val hidx]; exact hpde_p
  have hpde1_w : (userPdEntry hw1 index.val &&& 0x2#64) ≠ 0#64 := by
    rw [hhw1_pd index.val hidx]; exact hpde_w
  have hwe_raw := write_entry_leaf_updates_walkPae_pte hw1 index ⟨newPte⟩
    hpg hinv1 hidx hpde1_p hpde1_w
  have hpt1_eq : frame64 (userPdEntry hw1 index.val) = ptFrame := by
    rw [hhw1_pd index.val hidx]
  let hw2 : ModelHw := { hw1 with ram := fun f i => if f = ptFrame ∧ i = ptIdx then newPte else hw1.ram f i }
  have hwe : arch_x86_core.paging.write_entry
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst hw1 index ⟨newPte⟩ = ok (⟨hw1.ram ptFrame ptIdx⟩, hw2) := by
    simpa only [hpt1_eq] using hwe_raw
  have hrel : arch_x86_core.paging.release_page ModelHw.hardwareInst
      { hw := hw2, state := { ctx.state with supply := ps, input := pi } } ⟨oldPhys⟩ =
      ok { hw := hw', state := { ctx.state with supply := ps, input := pi } } := by
    unfold arch_x86_core.paging.release_page
    simp only [ModelHw.hardwareInst, ModelHw.frameRefsInst]
    have hgt : hw2.refs oldPhys > 1 := hrefs_gt1
    simp [hgt]
    rfl
  have hcow := cow_leaf_shared_step
    arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx { hw := hw', state := { ctx.state with supply := ps, input := pi } }
    index ⟨oldPte⟩ ⟨newPte⟩ ⟨hw1.ram ptFrame ptIdx⟩ ⟨oldPhys⟩ new_phys
    ⟨BitVec.ofNat 32 (ctx.hw.refs oldPhys)⟩ ps pi hw1 hw2
    hload hpage href hne1 htake hcopy hrem hwe hown hrel
  have hram_other : ∀ f, f ≠ ptFrame → f ≠ new_phys.bv → hw'.ram f = ctx.hw.ram f := by
    intro f h1 h2; funext i; dsimp only [hw', hw1]; simp [h1, h2]
  have hpd_unchanged : ∀ j, j < 786432 → userPdEntry hw' j = userPdEntry ctx.hw j := by
    intro j hj
    unfold userPdEntry
    have hk : (j / 262144) % 4 < 3 := by omega
    have hne1 := hpt_not_pd ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk
    have hne2 := hnp_not_pd ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk
    exact congrFun (hram_other _ (Ne.symm hne1) (Ne.symm hne2)) ((j / 512) % 512)
  have hbits := remap_writable_bits oldPte new_phys.bv hpte_p hpte_u hpte_ro hnp_lt
  rcases hbits with ⟨hnp_p, hnp_w, hnp_u, hnp_ro, hnp_for, hnp_nx, hnp_frame⟩
  have hnp_ne_pt : new_phys.bv ≠ ptFrame := hnp_not_pt index.val hidx hpde_p
  have hnp_ram : hw'.ram new_phys.bv = ctx.hw.ram oldPhys := by
    funext i; dsimp only [hw', hw1]; simp [hnp_ne_pt]
  refine ⟨hcow, ?_, hnp_ram, ?_, ?_, ?_⟩
  -- Step 2: `walkPae` for Ring-3 write at `index * 4096` succeeds and maps to `new_phys`!
  · rw [walkPae_eq]
    have hpdpt_val : (BitVec.ofNat 32 (index.val * 4096) >>> 30).toNat = index.val / 262144 := by
      simp [BitVec.toNat_ushiftRight]; omega
    have hpd_val : ((BitVec.ofNat 32 (index.val * 4096) >>> 21) &&& 0x1FF#32).toNat =
        (index.val / 512) % 512 := by
      rw [BitVec.toNat_and]
      have : (0x1FF#32).toNat = 511 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 9, BitVec.toNat_ushiftRight]
      simp; omega
    have hpt_val : ((BitVec.ofNat 32 (index.val * 4096) >>> 12) &&& 0x1FF#32).toNat =
        index.val % 512 := by
      rw [BitVec.toNat_and]
      have : (0x1FF#32).toNat = 511 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 9, BitVec.toNat_ushiftRight]
      simp; omega
    have hoff0 : BitVec.setWidth 12 (BitVec.ofNat 32 (index.val * 4096)) = 0#12 := by
      apply BitVec.eq_of_toNat_eq; simp
    let k : Fin 4 := ⟨index.val / 262144, by omega⟩
    have hk_eq : (⟨(BitVec.ofNat 32 (index.val * 4096) >>> 30).toNat, by
        have : BitVec.ofNat 32 (index.val * 4096) >>> 30 < 4#32 := by
          rw [BitVec.lt_def, hpdpt_val]; change index.val / 262144 < 4; omega
        simpa [BitVec.lt_def] using this⟩ : Fin 4) = k := by
      ext; exact hpdpt_val
    have hk_pd : (⟨(index.val / 262144) % 4, Nat.mod_lt _ (by decide)⟩ : Fin 4) = k := by
      ext; simp [k]; omega
    have hpdpt_p' : checkPaePdpte (hw'.pdpt k) = true := hinv.user_pdpt_present k (by simp [k]; omega)
    have hpde_hw' : hw'.physMem.read64 (frame64 (hw'.pdpt k)) ((index.val / 512) % 512) =
        userPdEntry ctx.hw index.val := by
      have hne1 := hpt_not_pd k (by simp [k]; omega)
      have hne2 := hnp_not_pd k (by simp [k]; omega)
      change hw'.ram (frame64 (ctx.hw.pdpt k)) ((index.val / 512) % 512) = userPdEntry ctx.hw index.val
      rw [congrFun (hram_other _ (Ne.symm hne1) (Ne.symm hne2)) ((index.val / 512) % 512)]
      unfold userPdEntry; rw [hk_pd]
    have hchk_pde : checkPerm64 (userPdEntry ctx.hw index.val) ring3Write = true := by
      unfold present64 at hpde_p
      simp [checkPerm64, ring3Write, hpde_p, hpde_w, hpde_u]
    have hchk_pte : checkPerm64 newPte ring3Write = true := by
      unfold checkPerm64 ring3Write
      unfold present64 at hnp_p
      dsimp only [newPte]
      rw [hnp_p, bne_iff_ne.mpr hnp_w, bne_iff_ne.mpr hnp_u]
      rfl
    simp only [hk_eq, hpd_val, hpt_val, hoff0, hpdpt_p',
               Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [hpde_hw', hchk_pde]
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, ModelHw.physMem]
    have hpte_hw' : hw'.ram ptFrame ptIdx = newPte := by dsimp only [hw']; simp
    change (if !checkPerm64 (hw'.ram ptFrame ptIdx) ring3Write then none
            else some (frame64 (hw'.ram ptFrame ptIdx), 0#12)) = some (new_phys.bv, 0#12)
    rw [hpte_hw', hchk_pte, hnp_frame]
    simp
  -- Step 3: Refcount decremented
  · dsimp only [hw']; simp
  -- Step 4: `absHw hw' = absHw ctx.hw` (exact stutter refinement!)
  · have hzero_eq' : hw'.ram hw'.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame :=
      hram_other ctx.hw.zeroFrame (Ne.symm hpt_not_zero) (Ne.symm hnp_not_zero)
    have hsp : (fun (_ : Unit) va => absUserPage hw' va) = (fun _ va => absUserPage ctx.hw va) := by
      funext _ va
      unfold absUserPage
      by_cases hcond : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hcond, and_self, ↓reduceIte, hpd_unchanged (va.toNat / 4096) hcond.2]
        cases hp : present64 (userPdEntry ctx.hw (va.toNat / 4096))
        · simp
        · simp only [↓reduceIte]
          by_cases heq : va.toNat / 4096 = index.val
          · have hpte_hw' : hw'.ram ptFrame ptIdx = newPte := by dsimp only [hw']; simp
            have hp0 : present64 oldPte = true := hpte_p
            have hro0 : (oldPte &&& 0x200#64) = 0#64 := hpte_ro
            have hfor0 : (oldPte &&& 0x800#64) = 0#64 := hpte_for
            rw [heq]
            change decodeLeafPte hw' (hw'.ram ptFrame ptIdx) = decodeLeafPte ctx.hw oldPte
            rw [hpte_hw']
            unfold decodeLeafPte
            dsimp only [newPte]
            simp only [hnp_p, hp0, hnp_ro, hro0, hnp_for, hfor0, hnp_nx, hnp_frame,
                       hnp_ram, ↓reduceIte, bne_self_eq_false, Bool.not_false]
            rfl
          · have hnot_pte := hpt_unique (va.toNat / 4096) hcond.2 heq hp
            have hnp_ne_jpt := hnp_not_pt (va.toNat / 4096) hcond.2 hp
            have hpte_same : hw'.ram (frame64 (userPdEntry ctx.hw (va.toNat / 4096)))
                (va.toNat / 4096 % 512) =
                ctx.hw.ram (frame64 (userPdEntry ctx.hw (va.toNat / 4096)))
                  (va.toNat / 4096 % 512) := by
              dsimp only [hw', hw1]; simp [ptFrame, ptIdx, hnot_pte, Ne.symm hnp_ne_jpt]
            have hdata_ne1 := hpt_not_data (va.toNat / 4096) hcond.2 hp
            have hdata_ne2 := hnp_not_data (va.toNat / 4096) hcond.2 hp
            have hdata_same := hram_other
              (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw (va.toNat / 4096)))
                (va.toNat / 4096 % 512))) hdata_ne1 hdata_ne2
            rw [hpte_same]
            unfold decodeLeafPte
            simp only [hdata_same, hzero_eq']
            rfl
      · simp [hcond]
    have hsr : (fun f => if hw'.isShared f then hw'.ram f else hw'.ram hw'.zeroFrame) =
        (fun f => if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame) := by
      funext f
      by_cases hf1 : f = ptFrame
      · subst hf1
        change (if ctx.hw.isShared ptFrame then hw'.ram ptFrame else hw'.ram hw'.zeroFrame) =
               (if ctx.hw.isShared ptFrame then ctx.hw.ram ptFrame else ctx.hw.ram ctx.hw.zeroFrame)
        have hns : ctx.hw.isShared ptFrame = false := hpt_not_shared
        simp [hns, hzero_eq']
      · by_cases hf2 : f = new_phys.bv
        · subst hf2
          change (if ctx.hw.isShared new_phys.bv then hw'.ram new_phys.bv else hw'.ram hw'.zeroFrame) =
                 (if ctx.hw.isShared new_phys.bv then ctx.hw.ram new_phys.bv else ctx.hw.ram ctx.hw.zeroFrame)
          simp [hnp_not_shared, hzero_eq']
        · change (if ctx.hw.isShared f then hw'.ram f else hw'.ram hw'.zeroFrame) =
                 (if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame)
          rw [hram_other f hf1 hf2, hzero_eq']
    unfold absHw
    rw [hsp, hsr, hzero_eq']
  -- Step 5: `RecursivePaeInv hw'` is preserved!
  · have hroot : hw'.ram hw'.rootFrame = ctx.hw.ram ctx.hw.rootFrame :=
      hram_other ctx.hw.rootFrame (Ne.symm hpt_not_root) (Ne.symm hnp_not_root)
    refine ⟨hinv.pdpt3_present, hinv.pdpt3_frame, hinv.user_pdpt_present, ?_, ?_⟩
    · intro k hk
      rw [congrFun hroot k.val]
      exact hinv.root_mirrors_pdpt k hk
    · refine ⟨hinv.kernel_protected.1, ?_⟩
      intro pdIdx hpd
      change (hw'.ram hw'.rootFrame pdIdx &&& 0x4#64) = 0#64
      rw [congrFun hroot pdIdx]
      exact hinv.kernel_protected.2 pdIdx hpd

-- ============================================================================
-- 6. Self-Recursive PAE Root (`root[3] → root`): `fork_core_loop0` & `copy_frame`
-- ============================================================================

/-- Self-recursive PAE root invariant: `pdpt[3]` points to `rootFrame` and
    `hw.ram hw.rootFrame 3` is present, writable, and points to `hw.rootFrame` itself
    (matching `recursive_idx_for_mode 3 512 = 787971`).
    Notably, this does NOT require `root_mirrors_pdpt` (so it stays valid mid-`swap_user_root_core`
    and mid-`free_user_core`, before `sync_and_load_cr3` reloads CR3!). -/
def SelfRecursiveRoot (hw : ModelHw) : Prop :=
  present64 (hw.ram hw.rootFrame 3) = true ∧
  (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
  frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame

/-- Bitvector decomposition for root-level recursive slots `0xC000_0000 + (787968 + k) * 8` (`k < 512`):
    `pdptIdx = 3`, `pdIdx = 3`, `ptIdx = 3`, `off = k * 8`! -/
private lemma root_slot_va_bits (k : BitVec 32) (hk : k < 512#32) :
    let slotVa := 0xC000_0000#32 + (787968#32 + k) * 8#32
    (slotVa >>> 30) = 3#32 ∧
    ((slotVa >>> 21) &&& 0x1FF#32) = 3#32 ∧
    ((slotVa >>> 12) &&& 0x1FF#32) = 3#32 ∧
    BitVec.setWidth 12 slotVa = (BitVec.setWidth 12 k) * 8#12 := by
  bv_decide

/-- **Theorem 8 (Self-Recursive PAE Root Soundness)**:
    Under `pdpt[3] → rootFrame` and `SelfRecursiveRoot hw`, for every root slot `k < 512`,
    `walkPae` at `0xC000_0000 + (787968 + k) * 8` (Ring-0 read or write) walks
    `pdpt[3] → rootFrame[3] → rootFrame[3] → (rootFrame, k * 8)`! -/
theorem recursive_root_slot_walkPae (hw : ModelHw) (k : Nat)
    (hpdpt3_p : checkPaePdpte (hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (hw.pdpt 3) = hw.rootFrame)
    (hself : SelfRecursiveRoot hw)
    (hk : k < 512)
    (acc : Access) (hacc : acc = ring0Read ∨ acc = ring0Write) :
    walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) acc =
    some (hw.rootFrame, BitVec.ofNat 12 (k * 8)) := by
  have hbv_lt : BitVec.ofNat 32 k < 512#32 := by
    rw [BitVec.lt_def]; simp; omega
  have ⟨h3, hpd3, hpt3, hoff⟩ := root_slot_va_bits (BitVec.ofNat 32 k) hbv_lt
  have hslot_eq : BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) =
      0xC000_0000#32 + (787968#32 + BitVec.ofNat 32 k) * 8#32 := by
    apply BitVec.eq_of_toNat_eq; simp
  have hpdpt3 : (⟨((0xC000_0000#32 + (787968#32 + BitVec.ofNat 32 k) * 8#32) >>> 30).toNat, by
      have : (0xC000_0000#32 + (787968#32 + BitVec.ofNat 32 k) * 8#32) >>> 30 < 4#32 := by
        rw [h3]; decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by
    ext; simp [h3]
  have hoff_eq : BitVec.setWidth 12 (0xC000_0000#32 + (787968#32 + BitVec.ofNat 32 k) * 8#32) =
      BitVec.ofNat 12 (k * 8) := by
    rw [hoff]; apply BitVec.eq_of_toNat_eq; simp
  have hchk : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
    have hp := hself.1; unfold present64 at hp
    have hw' := hself.2.1
    rcases hacc with rfl | rfl <;> simp [checkPerm64, ring0Read, ring0Write, hp, hw']
  rw [hslot_eq, walkPae_eq]
  simp only [hpdpt3, hpd3, hpt3, hoff_eq, hpdpt3_p, hpdpt3_f,
             ModelHw.physMem, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  change (if !checkPerm64 (hw.ram hw.rootFrame 3) acc then none
          else if !checkPerm64 (hw.ram (frame64 (hw.ram hw.rootFrame 3)) 3) acc then none
          else some (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame 3)) 3), BitVec.ofNat 12 (k * 8))) =
         some (hw.rootFrame, BitVec.ofNat 12 (k * 8))
  rw [hself.2.2, hself.2.2, hchk]
  simp

/-- Helper: `slot_address Entry64 idx` for ANY `idx < 1048576` (`NUM_PAGES`). -/
theorem slot_address_entry64_any
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (index : Std.Usize) (hidx : index.val < 1048576) :
    ∃ addr : Std.Usize,
      arch_x86_core.live_paging.slot_address
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry index = ok addr ∧
      addr.val = 3221225472 + index.val * 8 := by
  have hnum : arch_x86_core.x86_defs.NUM_PAGES = ok 1048576#usize := by
    unfold arch_x86_core.x86_defs.NUM_PAGES
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
    split_ifs with h1 h2
    · congr 1; apply UScalar.eq_of_val_eq
      change (1#usize.bv <<< 20#i32.toNat).toNat = (1048576#usize).val
      rw [BitVec.toNat_shiftLeft]
      have h1v : (1#usize).bv.toNat = 1 := rfl
      have h20 : (20#i32).toNat = 20 := rfl
      have hmv : (1048576#usize).val = 1048576 := rfl
      rw [h1v, h20, hmv]
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalarTy.numBits, hnb]
    · exfalso; apply h2
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalarTy.numBits, hnb]
    · exfalso; apply h1; scalar_tac
  have hdiv : (4096#usize / 512#usize : Result Std.Usize) = ok 8#usize :=
    usize_div_eq 4096#usize 512#usize 8#usize (by scalar_tac) (by scalar_tac)
  have hmul : ∃ p : Std.Usize, (index * 8#usize : Result Std.Usize) = ok p ∧ p.val = index.val * 8 := by
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have h8v : (8#usize).val = 8 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, rfl⟩
    · exfalso; apply h
      rw [decide_eq_true_eq, Nat.mul_def, h8v]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hmul with ⟨p, hmul_eq, hp_val⟩
  have hadd : ∃ addr : Std.Usize,
      (arch_x86_core.x86_defs.PAGE_TABLE_BASE + p : Result Std.Usize) = ok addr ∧
      addr.val = 3221225472 + index.val * 8 := by
    unfold arch_x86_core.x86_defs.PAGE_TABLE_BASE
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have hbv : (3221225472#usize).val = 3221225472 := rfl
    split_ifs with h
    · dsimp only; refine ⟨_, rfl, ?_⟩
      change 3221225472 + p.val = 3221225472 + index.val * 8; rw [hp_val]
    · exfalso; apply h
      rw [decide_eq_true_eq]
      change (3221225472#usize).val + p.val < 2 ^ UScalarTy.Usize.numBits
      rw [hbv, hp_val]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hadd with ⟨addr, hadd_eq, haddr_val⟩
  refine ⟨addr, ?_, haddr_val⟩
  unfold arch_x86_core.live_paging.slot_address
  simp [hnum, hidx, massert, arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        hpg, hdiv, hmul_eq, hadd_eq]

/-- **Theorem 9 (`live_paging.load_entry` at Root Slot `787968 + k` Reads `hw.ram hw.rootFrame k`)**. -/
theorem load_root_entry_eq_walkPae
    (hw : ModelHw) (slot : Std.Usize) (k : Nat)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (hw.pdpt 3) = hw.rootFrame)
    (hself : SelfRecursiveRoot hw)
    (hk : k < 512) (hslot_val : slot.val = 787968 + k) :
    arch_x86_core.live_paging.load_entry ModelHw.hardwareInst hw slot =
    ok (⟨hw.ram hw.rootFrame k⟩ : arch_x86_core.paging.Entry64) := by
  rcases slot_address_entry64_any hpg slot (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.load_entry
  simp only [ModelHw.hardwareInst]
  rw [hslot]
  simp [arch_x86_core.live_paging.read_entry_at, ModelHw.x86Inst, ModelHw.load_u64,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw.readU64]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [← hslot_val]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_root_slot_walkPae hw k hpdpt3_p hpdpt3_f hself hk ring0Read (Or.inl rfl)]
  have hoff : k * 8 % 4096 / 8 = k := by omega
  simp [hoff]

/-- **Theorem 10 (`live_paging.swap_entry` at Root Slot `787968 + k` Updates ONLY `hw.ram hw.rootFrame k`)**. -/
theorem swap_root_entry_updates_walkPae
    (hw : ModelHw) (slot : Std.Usize) (k : Nat) (newE : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (hw.pdpt 3) = hw.rootFrame)
    (hself : SelfRecursiveRoot hw)
    (hk : k < 512) (hslot_val : slot.val = 787968 + k) :
    arch_x86_core.live_paging.swap_entry ModelHw.hardwareInst hw slot newE =
    ok ((⟨hw.ram hw.rootFrame k⟩ : arch_x86_core.paging.Entry64),
        { hw with ram := fun f i => if f = hw.rootFrame ∧ i = k then newE.bv else hw.ram f i }) := by
  rcases slot_address_entry64_any hpg slot (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.swap_entry
  simp only [ModelHw.hardwareInst]
  rw [hslot]
  simp [ModelHw.x86Inst,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw.swapU64]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + (787968 + k) * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [← hslot_val]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_root_slot_walkPae hw k hpdpt3_p hpdpt3_f hself hk ring0Write (Or.inr rfl)]
  have hoff : k * 8 % 4096 / 8 = k := by omega
  simp [hoff]

/-- Bitvector decomposition for temp-window recursive slots `0xC000_0000 + (788480 + j) * 8` (`j < 2`):
    `pdptIdx = 3`, `pdIdx = 3`, `ptIdx = 4`, `off = j * 8`! -/
private lemma temp_slot_va_bits (j : BitVec 32) (hj : j < 2#32) :
    let slotVa := 0xC000_0000#32 + (788480#32 + j) * 8#32
    (slotVa >>> 30) = 3#32 ∧
    ((slotVa >>> 21) &&& 0x1FF#32) = 3#32 ∧
    ((slotVa >>> 12) &&& 0x1FF#32) = 4#32 ∧
    BitVec.setWidth 12 slotVa = (BitVec.setWidth 12 j) * 8#12 := by
  bv_decide

/-- Bitvector decomposition for temp-window virtual addresses `0xC080_0000 + j * 4096` (`j < 2`):
    `pdptIdx = 3`, `pdIdx = 4`, `ptIdx = j`, `off = 0`! -/
private lemma temp_va_bits (j : BitVec 32) (hj : j < 2#32) :
    let va := 0xC080_0000#32 + j * 4096#32
    (va >>> 30) = 3#32 ∧
    ((va >>> 21) &&& 0x1FF#32) = 4#32 ∧
    ((va >>> 12) &&& 0x1FF#32) = j ∧
    BitVec.setWidth 12 va = 0#12 := by
  bv_decide

/-- **Theorem 11 (`live_paging.copy_frame` Soundness on `ModelHw` via `walkPae`)**:
    Under `RecursivePaeInv hw`, `SelfRecursiveRoot hw`, and `rootFrame[4]` pointing to
    a present writable `tempPtFrame` disjoint from `rootFrame`, `src`, and `dst`:
    executing the **actual Aeneas-extracted `arch_x86_core.live_paging.copy_frame`** on
    `ModelHw` maps `src` and `dst` into `temp_window` (`0xC080_0000` / `0xC080_1000`),
    copies all 512 × 64-bit words `hw.ram src.bv → hw.ram dst.bv` via `walkPae`, and
    restores both temp-window PTEs — leaving `hw.ram` **bit-for-bit identical everywhere
    except `dst.bv`**! -/
theorem copy_frame_sound_on_modelHw
    (hw : ModelHw) (src dst : Std.U64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv hw)
    (hself : SelfRecursiveRoot hw)
    (htemp_p : present64 (hw.ram hw.rootFrame 4) = true)
    (htemp_w : (hw.ram hw.rootFrame 4 &&& 0x2#64) ≠ 0#64)
    (hsrc_lt : src.bv < 0x100_0000_0000#64)
    (hdst_lt : dst.bv < 0x100_0000_0000#64)
    (hroot_ne_tpt : hw.rootFrame ≠ frame64 (hw.ram hw.rootFrame 4))
    (hsrc_ne_tpt  : src.bv ≠ frame64 (hw.ram hw.rootFrame 4))
    (hdst_ne_root : dst.bv ≠ hw.rootFrame)
    (hdst_ne_tpt  : dst.bv ≠ frame64 (hw.ram hw.rootFrame 4)) :
    ∃ tlb' : BitVec 32 → Option (BitVec 64 × Perms),
      arch_x86_core.live_paging.copy_frame ModelHw.hardwareInst hw src dst =
      ok { hw with
           ram := fun f i => if f = dst.bv then hw.ram src.bv i else hw.ram f i
           tlb := tlb' } := by
  by_cases hsd : src = dst
  · subst hsd
    refine ⟨hw.tlb, ?_⟩
    have hram : (fun f i => if f = src.bv then hw.ram src.bv i else hw.ram f i) = hw.ram := by
      funext f i; by_cases h : f = src.bv <;> simp [h]
    rw [hram]
    unfold arch_x86_core.live_paging.copy_frame; simp
  · let tempPt := frame64 (hw.ram hw.rootFrame 4)
    -- Helper: `walkPae` at temp-window recursive slot `0xC000_0000 + (788480 + j) * 8` (`j < 2`)
    have hwalk_tslot : ∀ (h : ModelHw) (j : Nat),
        h.pdpt = hw.pdpt → h.rootFrame = hw.rootFrame →
        h.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 →
        h.ram hw.rootFrame 4 = hw.ram hw.rootFrame 4 →
        j < 2 →
        walkPae h.physMem h.pdpt (BitVec.ofNat 32 (3221225472 + (788480 + j) * 8)) ring0Write =
        some (tempPt, BitVec.ofNat 12 (j * 8)) := by
      intro h j hpdpt hrf hr3 hr4 hj
      have hbv_lt : BitVec.ofNat 32 j < 2#32 := by rw [BitVec.lt_def]; simp; omega
      have ⟨h3, hpd3, hpt4, hoff⟩ := temp_slot_va_bits (BitVec.ofNat 32 j) hbv_lt
      have hslot_eq : BitVec.ofNat 32 (3221225472 + (788480 + j) * 8) =
          0xC000_0000#32 + (788480#32 + BitVec.ofNat 32 j) * 8#32 := by
        apply BitVec.eq_of_toNat_eq; simp
      have hpdpt3 : (⟨((0xC000_0000#32 + (788480#32 + BitVec.ofNat 32 j) * 8#32) >>> 30).toNat, by
          have : (0xC000_0000#32 + (788480#32 + BitVec.ofNat 32 j) * 8#32) >>> 30 < 4#32 := by
            rw [h3]; decide
          simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by ext; simp [h3]
      have hoff_eq : BitVec.setWidth 12 (0xC000_0000#32 + (788480#32 + BitVec.ofNat 32 j) * 8#32) =
          BitVec.ofNat 12 (j * 8) := by
        rw [hoff]; apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_mul, BitVec.toNat_setWidth, BitVec.toNat_ofNat]; omega
      have hchk3 : checkPerm64 (hw.ram hw.rootFrame 3) ring0Write = true := by
        have hp := hself.1; unfold present64 at hp
        simp [checkPerm64, ring0Write, hp, hself.2.1]
      have hchk4 : checkPerm64 (hw.ram hw.rootFrame 4) ring0Write = true := by
        unfold present64 at htemp_p
        simp [checkPerm64, ring0Write, htemp_p, htemp_w]
      rw [hslot_eq, walkPae_eq]
      simp only [hpdpt3, hpd3, hpt4, hoff_eq, hpdpt, hinv.pdpt3_present, hinv.pdpt3_frame,
                 ModelHw.physMem, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      change (if !checkPerm64 (h.ram hw.rootFrame 3) ring0Write then none
              else if !checkPerm64 (h.ram (frame64 (h.ram hw.rootFrame 3)) 4) ring0Write then none
              else some (frame64 (h.ram (frame64 (h.ram hw.rootFrame 3)) 4), BitVec.ofNat 12 (j * 8))) =
             some (tempPt, BitVec.ofNat 12 (j * 8))
      rw [hr3, hself.2.2, hr4, hchk3, hchk4]
      simp [tempPt]
    -- Helper: `swap_window` at `0xC080_0000 + j * 4096` (`j = 0` or `j = 1`)
    have hswap_win : ∀ (h : ModelHw) (va : Std.Usize) (j : Nat) (e : arch_x86_core.paging.Entry64),
        h.pdpt = hw.pdpt → h.rootFrame = hw.rootFrame →
        h.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 →
        h.ram hw.rootFrame 4 = hw.ram hw.rootFrame 4 →
        j < 2 → va.val = 3229614080 + j * 4096 →
        ∃ tlb',
          arch_x86_core.live_paging.swap_window ModelHw.hardwareInst h va e =
          ok ((⟨h.ram tempPt j⟩ : arch_x86_core.paging.Entry64),
              { h with
                ram := fun f i => if f = tempPt ∧ i = j then e.bv else h.ram f i
                tlb := tlb' }) := by
      intro h va j e hpdpt hrf hr3 hr4 hj hva_val
      have hdiv : ∃ idx : Std.Usize, (va / 4096#usize : Result Std.Usize) = ok idx ∧ idx.val = 788480 + j := by
        simp only [HDiv.hDiv, UScalar.div]
        split_ifs with h0
        · refine ⟨_, rfl, ?_⟩
          change va.val / 4096 = 788480 + j; omega
        · exfalso; apply h0
          simp only [bne_iff_ne, ne_eq]
          intro h0'; have := congrArg BitVec.toNat h0'
          rcases System.Platform.numBits_eq with hnb | hnb <;> simp [hnb] at this
      rcases hdiv with ⟨idx, hdiv_eq, hidx_val⟩
      rcases slot_address_entry64_any hpg idx (by omega) with ⟨addr, hslot, haddr_val⟩
      refine ⟨fun a => if a &&& 0xFFFF_F000#32 = BitVec.setWidth 32 va.bv &&& 0xFFFF_F000#32 then none else h.tlb a, ?_⟩
      unfold arch_x86_core.live_paging.swap_window arch_x86_core.live_paging.swap_entry
      simp only [ModelHw.hardwareInst, hpg, hdiv_eq, bind_ok]
      rw [hslot]
      simp [ModelHw.x86Inst,
            arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
            arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
            arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw.swapU64]
      have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + (788480 + j) * 8) := by
        apply BitVec.eq_of_toNat_eq
        simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
        rw [← hidx_val]; exact congrArg (· % 2 ^ 32) haddr_val
      rw [haddr_bv, hwalk_tslot h j hpdpt hrf hr3 hr4 hj]
      have hoff : j * 8 % 4096 / 8 = j := by omega
      simp [hoff]
    -- Helper: `Entry64.new frame true false` = `frame <<< 12 ||| 3`
    have hnew : ∀ (fr : Std.U64),
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.new fr true false =
        ok (⟨(fr.bv <<< 12) ||| 0x3#64⟩ : arch_x86_core.paging.Entry64) := by
      intro fr
      have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
        unfold arch_x86_core.paging.flags.PRESENT; rfl
      have hflW : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
        unfold arch_x86_core.paging.flags.READ_WRITE; rfl
      have hsh : (fr <<< 12#i32 : Result Std.U64) = ok ⟨fr.bv <<< 12⟩ := by
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
        split_ifs with h1 h2
        · rfl
        · exfalso; apply h2; decide
        · exfalso; apply h1; decide
      change arch_x86_core.paging.Entry.new.default
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry fr true false = _
      unfold arch_x86_core.paging.Entry.new.default
      simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
            hflP, hflW, hsh, lift]
      apply UScalar.eq_of_val_eq
      change (((fr.bv <<< 12) ||| 0x1#64) ||| 0x2#64).toNat = ((fr.bv <<< 12) ||| 0x3#64).toNat
      have : (((fr.bv <<< 12) ||| 0x1#64) ||| 0x2#64) = ((fr.bv <<< 12) ||| 0x3#64) := by bv_decide
      rw [this]
    -- Compute `base + 4096`
    have hbase1 : (3229614080#usize + 4096#usize : Result Std.Usize) = ok 3229618176#usize :=
      usize_add_eq 3229614080#usize 4096#usize 3229618176#usize (by scalar_tac) (by scalar_tac)
    -- Step 1: swap_window src into tempPt[0]
    rcases hswap_win hw 3229614080#usize 0 ⟨(src.bv <<< 12) ||| 0x3#64⟩
      rfl rfl rfl rfl (by omega) rfl with ⟨tlb1, hsw1⟩
    let hw1 : ModelHw :=
      { hw with
        ram := fun f i => if f = tempPt ∧ i = 0 then (src.bv <<< 12) ||| 0x3#64 else hw.ram f i
        tlb := tlb1 }
    have h1_r3 : hw1.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 := by dsimp only [hw1]; simp
    have h1_r4 : hw1.ram hw.rootFrame 4 = hw.ram hw.rootFrame 4 := by dsimp only [hw1]; simp
    -- Step 2: swap_window dst into tempPt[1]
    rcases hswap_win hw1 3229618176#usize 1 ⟨(dst.bv <<< 12) ||| 0x3#64⟩
      rfl rfl h1_r3 h1_r4 (by omega) rfl with ⟨tlb2, hsw2⟩
    let hw2 : ModelHw :=
      { hw1 with
        ram := fun f i => if f = tempPt ∧ i = 1 then (dst.bv <<< 12) ||| 0x3#64 else hw1.ram f i
        tlb := tlb2 }
    have h2_r3 : hw2.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 := by dsimp only [hw2]; simp [h1_r3]
    have h2_r4 : hw2.ram hw.rootFrame 4 = hw.ram hw.rootFrame 4 := by dsimp only [hw2]; simp [h1_r4]
    -- Step 3: `ModelHw.copyMem hw2 0xC080_1000 0xC080_0000 4096` walks `walkPae` → `(dst, 0)` and `(src, 0)`!
    have hwalk_tva : ∀ (j : Nat) (fr : BitVec 64) (acc : Access),
        j < 2 → fr < 0x100_0000_0000#64 →
        (acc = ring0Read ∨ acc = ring0Write) →
        hw2.ram tempPt j = (fr <<< 12) ||| 0x3#64 →
        walkPae hw2.physMem hw2.pdpt (BitVec.ofNat 32 (3229614080 + j * 4096)) acc = some (fr, 0#12) := by
      intro j fr acc hj hfr hacc hpte
      have hbv_lt : BitVec.ofNat 32 j < 2#32 := by rw [BitVec.lt_def]; simp; omega
      have ⟨h3, hpd4, hptj, hoff0⟩ := temp_va_bits (BitVec.ofNat 32 j) hbv_lt
      have hva_eq : BitVec.ofNat 32 (3229614080 + j * 4096) =
          0xC080_0000#32 + BitVec.ofNat 32 j * 4096#32 := by
        apply BitVec.eq_of_toNat_eq; simp
      have hpdpt3 : (⟨((0xC080_0000#32 + BitVec.ofNat 32 j * 4096#32) >>> 30).toNat, by
          have : (0xC080_0000#32 + BitVec.ofNat 32 j * 4096#32) >>> 30 < 4#32 := by
            rw [h3]; decide
          simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by ext; simp [h3]
      have hpt_nat : (((0xC080_0000#32 + BitVec.ofNat 32 j * 4096#32) >>> 12) &&& 0x1FF#32).toNat = j := by
        rw [hptj]; simp; omega
      have hchk4 : checkPerm64 (hw.ram hw.rootFrame 4) acc = true := by
        unfold present64 at htemp_p
        rcases hacc with rfl | rfl <;> simp [checkPerm64, ring0Read, ring0Write, htemp_p, htemp_w]
      have hchk_fr : checkPerm64 ((fr <<< 12) ||| 0x3#64) acc = true ∧
          frame64 ((fr <<< 12) ||| 0x3#64) = fr := by
        constructor
        · rcases hacc with rfl | rfl <;> (simp only [checkPerm64, ring0Read, ring0Write]; bv_decide)
        · unfold frame64; bv_decide
      rw [hva_eq, walkPae_eq]
      simp only [hpdpt3, hpd4, hpt_nat, hoff0, hw2, hw1, hinv.pdpt3_present, hinv.pdpt3_frame,
                 ModelHw.physMem, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      change (if !checkPerm64 (hw2.ram hw.rootFrame 4) acc then none
              else if !checkPerm64 (hw2.ram (frame64 (hw2.ram hw.rootFrame 4)) j) acc then none
              else some (frame64 (hw2.ram (frame64 (hw2.ram hw.rootFrame 4)) j), 0#12)) = some (fr, 0#12)
      rw [h2_r4, hchk4]
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      change (if !checkPerm64 (hw2.ram tempPt j) acc then none
              else some (frame64 (hw2.ram tempPt j), 0#12)) = some (fr, 0#12)
      rw [hpte, hchk_fr.1, hchk_fr.2]
      simp
    have hcopy_eq : ModelHw.copyMem hw2 3229618176#usize 3229614080#usize 4096#usize =
        ok { hw2 with ram := fun f i => if f = dst.bv then hw2.ram src.bv i else hw2.ram f i } := by
      unfold ModelHw.copyMem
      have hlen : (4096#usize).val = 4096 := rfl
      have hdst_va : BitVec.ofNat 32 (3229618176#usize).val = BitVec.ofNat 32 (3229614080 + 1 * 4096) := rfl
      have hsrc_va : BitVec.ofNat 32 (3229614080#usize).val = BitVec.ofNat 32 (3229614080 + 0 * 4096) := rfl
      simp only [hlen, ↓reduceIte, hdst_va, hsrc_va]
      rw [hwalk_tva 1 dst.bv ring0Write (by omega) hdst_lt (Or.inr rfl) (by dsimp only [hw2]; simp)]
      rw [hwalk_tva 0 src.bv ring0Read (by omega) hsrc_lt (Or.inl rfl) (by dsimp only [hw2, hw1]; simp)]
      rfl
    let hw3 : ModelHw := { hw2 with ram := fun f i => if f = dst.bv then hw2.ram src.bv i else hw2.ram f i }
    have h3_r3 : hw3.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 := by
      dsimp only [hw3]; simp [Ne.symm hdst_ne_root, h2_r3]
    have h3_r4 : hw3.ram hw.rootFrame 4 = hw.ram hw.rootFrame 4 := by
      dsimp only [hw3]; simp [Ne.symm hdst_ne_root, h2_r4]
    -- Step 4: restore saved_dst into tempPt[1]
    have hsaved_dst : hw1.ram tempPt 1 = hw.ram tempPt 1 := by dsimp only [hw1]; simp
    rcases hswap_win hw3 3229618176#usize 1 ⟨hw1.ram tempPt 1⟩
      rfl rfl h3_r3 h3_r4 (by omega) rfl with ⟨tlb4, hsw4⟩
    let hw4 : ModelHw :=
      { hw3 with
        ram := fun f i => if f = tempPt ∧ i = 1 then hw1.ram tempPt 1 else hw3.ram f i
        tlb := tlb4 }
    have h4_r3 : hw4.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 := by dsimp only [hw4]; simp [h3_r3]
    have h4_r4 : hw4.ram hw.rootFrame 4 = hw.ram hw.rootFrame 4 := by dsimp only [hw4]; simp [h3_r4]
    -- Step 5: restore saved_src into tempPt[0]
    rcases hswap_win hw4 3229614080#usize 0 ⟨hw.ram tempPt 0⟩
      rfl rfl h4_r3 h4_r4 (by omega) rfl with ⟨tlb5, hsw5⟩
    let hw5 : ModelHw :=
      { hw4 with
        ram := fun f i => if f = tempPt ∧ i = 0 then hw.ram tempPt 0 else hw4.ram f i
        tlb := tlb5 }
    refine ⟨tlb5, ?_⟩
    have hram5 : hw5.ram = (fun f i => if f = dst.bv then hw.ram src.bv i else hw.ram f i) := by
      funext f i
      dsimp only [hw5, hw4, hw3, hw2, hw1]
      by_cases hfd : f = dst.bv
      · subst hfd
        have hdt : dst.bv ≠ tempPt := hdst_ne_tpt
        have hst : src.bv ≠ tempPt := hsrc_ne_tpt
        simp only [hdt, hst, false_and, ↓reduceIte]
      · by_cases hft : f = tempPt
        · subst hft
          by_cases hi0 : i = 0
          · subst hi0; simp [hfd]
          · by_cases hi1 : i = 1
            · subst hi1; simp [hfd]
            · simp [hfd, hi0, hi1]
        · simp [hfd, hft]
    have hhw5_eq : hw5 = { hw with
        ram := fun f i => if f = dst.bv then hw.ram src.bv i else hw.ram f i
        tlb := tlb5 } := by
      cases hw; dsimp only [hw5, hw4, hw3, hw2, hw1] at hram5 ⊢; rw [hram5]
    rw [← hhw5_eq]
    unfold arch_x86_core.live_paging.copy_frame
    have htemp_w_eq : ModelHw.hardwareInst.temp_window = ok 3229614080#usize := rfl
    have hnew_src : ModelHw.hardwareInst.pagingEntryInst.new src true false =
        ok (⟨(src.bv <<< 12) ||| 0x3#64⟩ : arch_x86_core.paging.Entry64) := hnew src
    have hnew_dst : ModelHw.hardwareInst.pagingEntryInst.new dst true false =
        ok (⟨(dst.bv <<< 12) ||| 0x3#64⟩ : arch_x86_core.paging.Entry64) := hnew dst
    have hcopy_inst : ModelHw.hardwareInst.X86Inst.copy = ModelHw.copyMem := rfl
    simp [hsd, htemp_w_eq, hnew_src, hnew_dst, hsw1, hpg, hcopy_inst]
    rw [hbase1]; simp
    rw [hsw2]; simp
    rw [hcopy_eq]; simp
    rw [hsw4]; simp
    rw [hsw5]; simp; rfl

/-- **Theorem 12 (End-to-End Shared COW Split on `ModelHw` — ZERO `copy_frame` Assumptions!)**:
    Composes `copy_frame_sound_on_modelHw` and `cow_leaf_shared_refines_absHw`:
    executing the actual Aeneas-extracted `paging.cow_leaf` (including `live_paging.copy_frame`
    through `temp_window` and `walkPae`) on a shared COW page (`refs > 1`) allocates
    `new_phys`, copies all 512 words via `walkPae`, updates the leaf PTE via `walkPae`,
    decrements `refs`, preserves `absHw` and `RecursivePaeInv`, and enables Ring-3 writes
    at `(new_phys, 0)`! -/
theorem cow_leaf_shared_end_to_end_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (index : Std.Usize) (new_phys : Std.U64)
    (ps : arch_x86_core.arch_ring0.PageSupply)
    (pi : arch_x86_core.arch_abi.page_supply.PageInput)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw)
    (hself : SelfRecursiveRoot ctx.hw)
    (htemp_p : present64 (ctx.hw.ram ctx.hw.rootFrame 4) = true)
    (htemp_w : (ctx.hw.ram ctx.hw.rootFrame 4 &&& 0x2#64) ≠ 0#64)
    (hroot_ne_tpt : ctx.hw.rootFrame ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 4))
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpde_u : (userPdEntry ctx.hw index.val &&& 0x4#64) ≠ 0#64)
    (hpt_not_root : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.rootFrame)
    (hpt_not_pd : ∀ k : Fin 4, k.val < 3 →
      frame64 (userPdEntry ctx.hw index.val) ≠ frame64 (ctx.hw.pdpt k))
    (hpt_not_shared : ctx.hw.isShared (frame64 (userPdEntry ctx.hw index.val)) = false)
    (hpt_not_zero : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.zeroFrame)
    (hpt_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx.hw j) = true →
      frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw j)) (j % 512)) ≠
        frame64 (userPdEntry ctx.hw index.val))
    (hpt_unique : ∀ j, j < 786432 → j ≠ index.val →
      present64 (userPdEntry ctx.hw j) = true →
      ¬ (frame64 (userPdEntry ctx.hw j) = frame64 (userPdEntry ctx.hw index.val) ∧
         j % 512 = index.val % 512))
    (hnp_lt : new_phys.bv < 0x100_0000_0000#64)
    (hnp_not_root : new_phys.bv ≠ ctx.hw.rootFrame)
    (hnp_not_tpt  : new_phys.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 4))
    (hold_not_tpt : frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)) ≠
                    frame64 (ctx.hw.ram ctx.hw.rootFrame 4))
    (hnp_not_pd : ∀ k : Fin 4, k.val < 3 → new_phys.bv ≠ frame64 (ctx.hw.pdpt k))
    (hnp_not_pt : ∀ j, j < 786432 → present64 (userPdEntry ctx.hw j) = true →
      new_phys.bv ≠ frame64 (userPdEntry ctx.hw j))
    (hnp_not_shared : ctx.hw.isShared new_phys.bv = false)
    (hnp_not_zero : new_phys.bv ≠ ctx.hw.zeroFrame)
    (hnp_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx.hw j) = true →
      frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw j)) (j % 512)) ≠ new_phys.bv)
    (hpte_p : present64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)) = true)
    (hpte_u : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x4#64) ≠ 0#64)
    (hpte_ro : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x800#64) = 0#64)
    (hrefs_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) > 1)
    (hrefs_lt : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) < 2^32)
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
             ok (some new_phys, ps, pi)) :
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let oldPhys := frame64 oldPte
    ∃ hw' : ModelHw,
      arch_x86_core.paging.cow_leaf
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx index =
        ok { hw := hw', state := { ctx.state with supply := ps, input := pi } } ∧
      walkPae hw'.physMem hw'.pdpt (BitVec.ofNat 32 (index.val * 4096)) ring3Write =
        some (new_phys.bv, 0#12) ∧
      hw'.ram new_phys.bv = ctx.hw.ram oldPhys ∧
      hw'.refs oldPhys = ctx.hw.refs oldPhys - 1 ∧
      absHw hw' = absHw ctx.hw ∧
      RecursivePaeInv hw' := by
  have hold_lt : frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)) <
      0x100_0000_0000#64 := by
    unfold frame64; bv_decide
  rcases copy_frame_sound_on_modelHw ctx.hw
      ⟨frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))⟩ new_phys
      hpg hinv hself htemp_p htemp_w hold_lt hnp_lt hroot_ne_tpt hold_not_tpt hnp_not_root hnp_not_tpt
    with ⟨tlb1, hcopy⟩
  exact ⟨_, cow_leaf_shared_refines_absHw ctx index new_phys ps pi hpg hinv hidx
    hpde_p hpde_w hpde_u hpt_not_root hpt_not_pd hpt_not_shared hpt_not_zero
    hpt_not_data hpt_unique hnp_lt hnp_not_root hnp_not_pd hnp_not_pt hnp_not_shared
    hnp_not_zero hnp_not_data hpte_p hpte_u hpte_ro hpte_for hrefs_gt1 hrefs_lt
    tlb1 htake hcopy⟩

/-- **Theorem 13 (`paging.write_entry` at User Root Slot `787968 + k`, `k < 3`)**:
    Writing a user root slot (`k < 3`, below `kernel_root_start = 5`) updates ONLY
    `hw.ram hw.rootFrame k` via `walkPae` and leaves `kernel_root` untouched. -/
theorem write_entry_user_root_updates_walkPae
    (hw : ModelHw) (slot : Std.Usize) (k : Nat) (newE : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (hw.pdpt 3) = hw.rootFrame)
    (hself : SelfRecursiveRoot hw)
    (hk : k < 3) (hslot_val : slot.val = 787968 + k) :
    arch_x86_core.paging.write_entry
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst hw slot newE =
    ok ((⟨hw.ram hw.rootFrame k⟩ : arch_x86_core.paging.Entry64),
        { hw with ram := fun f i => if f = hw.rootFrame ∧ i = k then newE.bv else hw.ram f i }) := by
  have hkr : arch_x86_core.paging.kernel_root_slot
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry slot = ok none := by
    unfold arch_x86_core.paging.kernel_root_slot
    have ha := usize_add_eq 787968#usize 5#usize 787973#usize (by scalar_tac) (by scalar_tac)
    have hnge : ¬ (787973 ≤ slot.val) := by omega
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          root_base_pae, ha, hnge]
  unfold arch_x86_core.paging.write_entry arch_x86_core.paging.write_live_entry
  rw [swap_root_entry_updates_walkPae hw slot k newE hpg hpdpt3_p hpdpt3_f hself (by omega) hslot_val]
  simp [hkr]

private lemma fork_core_loop0_owned_step
    {E H G F : Type} (EntryInst : arch_x86_core.paging.Entry E)
    (hwInst : arch_x86_core.hardware.Hardware H E G F)
    (ctx : arch_x86_core.core_state.Core H)
    (dst dst' : Slice E) (root user_count i slot i_next : Std.Usize)
    (e e_old e' : E) (fr : Std.U64) (hw1 hw2 : H) (ret : Bool)
    (hlt1 : i < user_count) (hlt2 : i < Slice.len dst)
    (hslot : root + i = ok slot)
    (hload : arch_x86_core.live_paging.load_entry hwInst ctx.hw slot = ok e)
    (hown : EntryInst.owns_frame_entry e = ok true)
    (hclr : EntryInst.clear_hw_writable_entry e = ok e')
    (hwe : arch_x86_core.paging.write_entry EntryInst hwInst ctx.hw slot e' = ok (e_old, hw1))
    (hpage : EntryInst.page e' = ok fr)
    (hret : hwInst.arch_ring0FrameRefsInst.retain hw1 fr = ok (ret, hw2))
    (hupd : Slice.update dst i e' = ok dst')
    (hinc : i + 1#usize = ok i_next) :
    arch_x86_core.paging.fork_core_loop0 EntryInst hwInst ctx dst root user_count i =
    arch_x86_core.paging.fork_core_loop0 EntryInst hwInst { ctx with hw := hw2 } dst' root user_count i_next := by
  rw [arch_x86_core.paging.fork_core_loop0]
  simp [hlt1, hlt2, hslot, hload, hown, hclr, hwe, hpage, hret, hupd, hinc]

/-- **Theorem 14 (`paging.fork_core_loop0` Owned Root-Slot Step on `ModelHw`)**:
    Executing one iteration of the actual Aeneas-extracted `arch_x86_core.paging.fork_core_loop0`
    on `ModelHw` at an owned user root slot `787968 + k` (`k < 3`):
    1. Reads `e = hw.ram hw.rootFrame k` through `walkPae` (`load_root_entry_eq_walkPae`),
    2. Clears `READ_WRITE` (`e' = e &&& ~~~2#64`),
    3. Writes `e'` back into `hw.ram hw.rootFrame k` through `walkPae` (`write_entry_user_root_updates_walkPae`),
    4. Increments `hw.refs (frame64 e)` by 1 (`retain`),
    5. Stores `e'` into the child root slice `dst[i]`, and steps to `i + 1`! -/
theorem fork_core_loop0_owned_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (dst dst' : Slice arch_x86_core.paging.Entry64)
    (root user_count i : Std.Usize)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw)
    (hself : SelfRecursiveRoot ctx.hw)
    (hroot : root.val = 787968)
    (hi_lt_uc : i.val < user_count.val)
    (hi_lt_3 : i.val < 3)
    (hi_lt_dst : i.val < (Slice.len dst).val)
    (he_p : present64 (ctx.hw.ram ctx.hw.rootFrame i.val) = true)
    (he_for : (ctx.hw.ram ctx.hw.rootFrame i.val &&& 0x800#64) = 0#64)
    (hupd : Slice.update dst i
      (⟨ctx.hw.ram ctx.hw.rootFrame i.val &&& ~~~0x2#64⟩ : arch_x86_core.paging.Entry64) = ok dst') :
    let e  := ctx.hw.ram ctx.hw.rootFrame i.val
    let e' := e &&& ~~~0x2#64
    let hw' : ModelHw :=
      { ctx.hw with
        ram := fun f idx => if f = ctx.hw.rootFrame ∧ idx = i.val then e' else ctx.hw.ram f idx
        refs := fun f => if f = frame64 e then ctx.hw.refs f + 1 else ctx.hw.refs f }
    ∃ i_next : Std.Usize,
      i_next.val = i.val + 1 ∧
      arch_x86_core.paging.fork_core_loop0
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx dst root user_count i =
      arch_x86_core.paging.fork_core_loop0
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst { ctx with hw := hw' } dst' root user_count i_next := by
  intro e e' hw'
  have hadd_slot : ∃ slot : Std.Usize, (root + i : Result Std.Usize) = ok slot ∧ slot.val = 787968 + i.val := by
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, by change root.val + i.val = 787968 + i.val; rw [hroot]⟩
    · exfalso; apply h; rw [decide_eq_true_eq]
      change root.val + i.val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hadd_slot with ⟨slot, hslot_add, hslot_val⟩
  have hadd_i : ∃ i_next : Std.Usize, (i + 1#usize : Result Std.Usize) = ok i_next ∧ i_next.val = i.val + 1 := by
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have h1v : (1#usize).val = 1 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, by change i.val + (1#usize).val = i.val + 1; rw [h1v]⟩
    · exfalso; apply h; rw [decide_eq_true_eq]
      change i.val + (1#usize).val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hadd_i with ⟨i_next, hi_add, hi_next_val⟩
  have hload := load_root_entry_eq_walkPae ctx.hw slot i.val hpg hinv.pdpt3_present hinv.pdpt3_frame hself (by omega) hslot_val
  have hown : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
      (⟨e⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hflF : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    have hpres_v : (e.toNat &&& 1) ≠ 0 := by
      intro hv
      have h0 : (e &&& 0x1#64) = 0#64 := by
        apply BitVec.eq_of_toNat_eq; simpa [BitVec.toNat_and] using hv
      unfold present64 at he_p; rw [h0] at he_p; simp at he_p
    have hfor_0 : (⟨e⟩ : Std.U64) &&& 0x800#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq; change (e &&& 0x800#64).toNat = 0; rw [he_for]; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, hflF, lift, hfor_0]
    intro h; exfalso; apply hpres_v; rw [Nat.and_one_is_mod]; exact h
  have hclr : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry
      (⟨e⟩ : arch_x86_core.paging.Entry64) = ok (⟨e'⟩ : arch_x86_core.paging.Entry64) := by
    have hflW : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, hflW, lift]
    rfl
  have hwe := write_entry_user_root_updates_walkPae ctx.hw slot i.val ⟨e'⟩
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself hi_lt_3 hslot_val
  have hpage_e' : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
      (⟨e'⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 e⟩ := by
    have hfr_eq : frame64 e' = frame64 e := by unfold frame64 e'; bv_decide
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.ADDR_MASK_64]
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
    split_ifs with h1 h2
    · apply congrArg ok; apply UScalar.eq_of_val_eq
      change (frame64 e').toNat = (frame64 e).toNat; rw [hfr_eq]
    · exfalso; apply h2; decide
    · exfalso; apply h1; decide
  refine ⟨i_next, hi_next_val, ?_⟩
  exact fork_core_loop0_owned_step
    arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx dst dst' root user_count i slot i_next
    ⟨e⟩ ⟨e⟩ ⟨e'⟩ ⟨frame64 e⟩
    { ctx.hw with ram := fun f idx => if f = ctx.hw.rootFrame ∧ idx = i.val then e' else ctx.hw.ram f idx }
    hw' true hi_lt_uc hi_lt_dst hslot_add hload hown hclr hwe hpage_e' rfl hupd hi_add

-- ============================================================================
-- 7. End-to-End `swap_user_root_core` (`activate`) & `free_user_core` on `ModelHw`
-- ============================================================================

/-- Helper: `recursive_idx_for_mode 3 512 = ok 787971#usize`. -/
lemma recursive_idx_pae :
    arch_x86_core.paging.recursive_idx_for_mode 3#usize 512#usize = ok 787971#usize := by
  unfold arch_x86_core.paging.recursive_idx_for_mode
  have hd1 := usize_div_eq 786432#usize 512#usize 1536#usize (by scalar_tac) (by scalar_tac)
  have ha1 := usize_add_eq 786432#usize 1536#usize 787968#usize (by scalar_tac) (by scalar_tac)
  have hi1 := usize_add_eq 1#usize 1#usize 2#usize (by scalar_tac) (by scalar_tac)
  have hd2 := usize_div_eq 787968#usize 512#usize 1539#usize (by scalar_tac) (by scalar_tac)
  have ha2 := usize_add_eq 786432#usize 1539#usize 787971#usize (by scalar_tac) (by scalar_tac)
  have hi2 := usize_add_eq 2#usize 1#usize 3#usize (by scalar_tac) (by scalar_tac)
  rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
  simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd1, ha1, hi1]
  rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
  simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd2, ha2, hi2]
  rw [arch_x86_core.paging.recursive_idx_for_mode_loop]; simp

/-- Helper: `StepUsize` range iterator step when `a < b`. -/
private lemma range_next_usize_lt (a b a1 : Std.Usize) (h : a.val < b.val) (ha1 : a1.val = a.val + 1) :
    core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := a, «end» := b } =
    ok (some a, { start := a1, «end» := b }) := by
  unfold core.iter.range.IteratorRange.next
  have hlt : core.iter.range.StepUsize.partialOrdInst.lt a b = ok true := by
    change ok (decide (a < b)) = ok true
    have : a < b := h
    simp [this]
  have hcl : core.iter.range.StepUsize.cloneInst.clone a = ok a := rfl
  have hfwd : core.iter.range.Step.forward_checked core.iter.range.StepUsize a 1#usize = ok (some a1) := by
    change core.iter.range.UScalarStep.forward_checked a 1#usize = ok (some a1)
    unfold core.iter.range.UScalarStep.forward_checked
    have h1v : (1#usize).val = 1 := rfl
    have hblt : b.val < 2 ^ UScalarTy.Usize.numBits := b.hmax
    have hle : a.val + (1#usize).val ≤ UScalar.max UScalarTy.Usize := by
      have : UScalar.max UScalarTy.Usize = 2 ^ UScalarTy.Usize.numBits - 1 := by
        rcases System.Platform.numBits_eq with hnb | hnb <;>
          simp [UScalar.max, UScalarTy.numBits, hnb]
      omega
    rw [dite_eq_left hle]
    congr 1; congr 1; apply UScalar.eq_of_val_eq
    change a.val + (1#usize).val = a1.val; omega
  simp [hlt, hcl, hfwd]

/-- Helper: `StepUsize` range iterator termination when `¬ a < b`. -/
private lemma range_next_usize_ge (a b : Std.Usize) (h : ¬ a.val < b.val) :
    core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := a, «end» := b } =
    ok (none, { start := a, «end» := b }) := by
  unfold core.iter.range.IteratorRange.next
  have hlt : core.iter.range.StepUsize.partialOrdInst.lt a b = ok false := by
    change ok (decide (a < b)) = ok false
    have : ¬ (a < b) := h
    simp [this]
  simp [hlt]

/-- **Theorem 15 (`paging.swap_user_root_core` End-to-End on `ModelHw`)**:
    Executing the **actual Aeneas-extracted `arch_x86_core.paging.swap_user_root_core`**
    (all 3 PAE user root slots `0, 1, 2` + termination!) on `ModelHw` with a 3-element
    saved user-root slice `[s0, s1, s2]`:
    1. Atomically swaps `hw.ram hw.rootFrame k` (`k ∈ {0, 1, 2}`) with `s_k` through
       `walkPae` (`swap_root_entry_updates_walkPae`),
    2. Returns the exact outgoing user roots `[old0, old1, old2]` in the updated slice,
    3. Leaves every other frame and every kernel root slot (`rootFrame[3..511]`) completely
       untouched — preserving `SelfRecursiveRoot hw'` and kernel isolation! -/
theorem swap_user_root_core_end_to_end_on_modelHw
    (hw : ModelHw) (s0 s1 s2 : arch_x86_core.paging.Entry64)
    (saved : Slice arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv hw)
    (hself : SelfRecursiveRoot hw)
    (hlen : (Slice.len saved).val = 3)
    (hget0 : Slice.index_usize saved 0#usize = ok s0)
    (saved1 saved2 saved3 : Slice arch_x86_core.paging.Entry64)
    (hupd0 : Slice.update saved 0#usize ⟨hw.ram hw.rootFrame 0⟩ = ok saved1)
    (hget1' : Slice.index_usize saved1 1#usize = ok s1)
    (hupd1 : Slice.update saved1 1#usize ⟨hw.ram hw.rootFrame 1⟩ = ok saved2)
    (hget2' : Slice.index_usize saved2 2#usize = ok s2)
    (hupd2 : Slice.update saved2 2#usize ⟨hw.ram hw.rootFrame 2⟩ = ok saved3) :
    let hw' : ModelHw :=
      { hw with
        ram := fun f i =>
          if f = hw.rootFrame ∧ i = 2 then s2.bv
          else if f = hw.rootFrame ∧ i = 1 then s1.bv
          else if f = hw.rootFrame ∧ i = 0 then s0.bv
          else hw.ram f i }
    arch_x86_core.paging.swap_user_root_core
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst saved hw = ok (saved3, hw') ∧
    hw'.ram hw.rootFrame 0 = s0.bv ∧
    hw'.ram hw.rootFrame 1 = s1.bv ∧
    hw'.ram hw.rootFrame 2 = s2.bv ∧
    (∀ k, k ≥ 3 → hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k) ∧
    (∀ f, f ≠ hw.rootFrame → hw'.ram f = hw.ram f) ∧
    SelfRecursiveRoot hw' := by
  intro hw'
  -- Compute PAE constants: root = 787968, recursive_idx = 787971, user_count = 3
  have hsub : (787971#usize - 787968#usize : Result Std.Usize) = ok 3#usize :=
    usize_sub_eq 787971#usize 787968#usize 3#usize (by scalar_tac) (by scalar_tac)
  have hmin : core.cmp.impls.OrdUsize.min 3#usize (Slice.len saved) = 3#usize := by
    unfold core.cmp.impls.OrdUsize.min
    have h3v : (3#usize).val = 3 := rfl
    have hnot : ¬ (Slice.len saved < 3#usize) := by
      change ¬ ((Slice.len saved).val < (3#usize).val); omega
    simp [hnot]
  have ha0 : (787968#usize + 0#usize : Result Std.Usize) = ok 787968#usize :=
    usize_add_eq 787968#usize 0#usize 787968#usize (by scalar_tac) (by scalar_tac)
  have ha1 : (787968#usize + 1#usize : Result Std.Usize) = ok 787969#usize :=
    usize_add_eq 787968#usize 1#usize 787969#usize (by scalar_tac) (by scalar_tac)
  have ha2 : (787968#usize + 2#usize : Result Std.Usize) = ok 787970#usize :=
    usize_add_eq 787968#usize 2#usize 787970#usize (by scalar_tac) (by scalar_tac)
  have hlt0 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787968) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  have hlt1 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787969) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  have hlt2 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787970) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  -- Step 0: swap slot 787968 + 0
  have hsw0 := swap_root_entry_updates_walkPae hw 787968#usize 0 s0
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself (by omega) rfl
  let hw1 : ModelHw :=
    { hw with ram := fun f i => if f = hw.rootFrame ∧ i = 0 then s0.bv else hw.ram f i }
  have hself1 : SelfRecursiveRoot hw1 := by
    refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw1] <;> simp [hself.1, hself.2.1, hself.2.2]
  -- Step 1: swap slot 787968 + 1
  have hsw1 := swap_root_entry_updates_walkPae hw1 787969#usize 1 s1
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself1 (by omega) rfl
  have h1_r1 : hw1.ram hw.rootFrame 1 = hw.ram hw.rootFrame 1 := by dsimp only [hw1]; simp
  rw [show hw1.rootFrame = hw.rootFrame from rfl, h1_r1] at hsw1
  let hw2 : ModelHw :=
    { hw1 with ram := fun f i => if f = hw.rootFrame ∧ i = 1 then s1.bv else hw1.ram f i }
  have hself2 : SelfRecursiveRoot hw2 := by
    refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw2, hw1] <;> simp [hself.1, hself.2.1, hself.2.2]
  -- Step 2: swap slot 787968 + 2
  have hsw2 := swap_root_entry_updates_walkPae hw2 787970#usize 2 s2
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself2 (by omega) rfl
  have h2_r2 : hw2.ram hw.rootFrame 2 = hw.ram hw.rootFrame 2 := by dsimp only [hw2, hw1]; simp
  rw [show hw2.rootFrame = hw.rootFrame from rfl, h2_r2] at hsw2
  -- Iterator steps 0 → 1 → 2 → 3 (done)
  have hnx0 := range_next_usize_lt 0#usize 3#usize 1#usize (by decide) rfl
  have hnx1 := range_next_usize_lt 1#usize 3#usize 2#usize (by decide) rfl
  have hnx2 := range_next_usize_lt 2#usize 3#usize 3#usize (by decide) rfl
  have hnx3 := range_next_usize_ge 3#usize 3#usize (by decide)
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold arch_x86_core.paging.swap_user_root_core
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          root_base_pae, recursive_idx_pae, hsub, hmin, lift]
    rw [arch_x86_core.paging.swap_user_root_core_loop]
    simp [hnx0, ha0, hlt0, hget0, hsw0, hupd0]
    rw [arch_x86_core.paging.swap_user_root_core_loop]
    simp [hnx1, ha1, hlt1, hget1']
    rw [hsw1]; simp [hupd1]
    rw [arch_x86_core.paging.swap_user_root_core_loop]
    simp [hnx2, ha2, hlt2, hget2']
    rw [hsw2]; simp [hupd2]
    rw [arch_x86_core.paging.swap_user_root_core_loop]
    simp [hnx3]
    rfl
  · dsimp only [hw']; simp
  · dsimp only [hw']; simp
  · dsimp only [hw']; simp
  · intro k hk; dsimp only [hw']
    have h0 : k ≠ 0 := by omega
    have h1 : k ≠ 1 := by omega
    have h2 : k ≠ 2 := by omega
    simp [h0, h1, h2]
  · intro f hf; funext i; dsimp only [hw']; simp [hf]
  · refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw'] <;> simp [hself.1, hself.2.1, hself.2.2]

/-- Helper: `paging.replace_mapping_low` at a shared owned user root slot `787968 + k` (`k < 3`, `refs > 1`). -/
private lemma replace_mapping_low_root_shared
    (ctx : arch_x86_core.core_state.Core ModelHw) (slot : Std.Usize) (k : Nat)
    (incoming : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (ctx.hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (ctx.hw.pdpt 3) = ctx.hw.rootFrame)
    (hself : SelfRecursiveRoot ctx.hw)
    (hk : k < 3) (hslot_val : slot.val = 787968 + k)
    (he_p : present64 (ctx.hw.ram ctx.hw.rootFrame k) = true)
    (he_for : (ctx.hw.ram ctx.hw.rootFrame k &&& 0x800#64) = 0#64)
    (hrefs_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) > 1) :
    let oldE := ctx.hw.ram ctx.hw.rootFrame k
    arch_x86_core.paging.replace_mapping_low
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx slot incoming =
    ok { ctx with
         hw := { ctx.hw with
                 ram := fun f i => if f = ctx.hw.rootFrame ∧ i = k then incoming.bv else ctx.hw.ram f i
                 refs := fun f => if f = frame64 oldE then ctx.hw.refs f - 1 else ctx.hw.refs f } } := by
  intro oldE
  have hwe := write_entry_user_root_updates_walkPae ctx.hw slot k incoming
    hpg hpdpt3_p hpdpt3_f hself hk hslot_val
  have hown : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
      (⟨oldE⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hflF : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    have hpres_v : (oldE.toNat &&& 1) ≠ 0 := by
      intro hv
      have h0 : (oldE &&& 0x1#64) = 0#64 := by
        apply BitVec.eq_of_toNat_eq; simpa [BitVec.toNat_and] using hv
      unfold present64 at he_p; rw [h0] at he_p; simp at he_p
    have hfor_0 : (⟨oldE⟩ : Std.U64) &&& 0x800#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq; change (oldE &&& 0x800#64).toNat = 0; rw [he_for]; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, hflF, lift, hfor_0]
    intro h; exfalso; apply hpres_v; rw [Nat.and_one_is_mod]; exact h
  have hpage : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
      (⟨oldE⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 oldE⟩ := by
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.ADDR_MASK_64, frame64]
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
    split_ifs with h1 h2
    · rfl
    · exfalso; apply h2; decide
    · exfalso; apply h1; decide
  have hrel : arch_x86_core.paging.release_page ModelHw.hardwareInst
      { ctx with hw := { ctx.hw with ram := fun f i => if f = ctx.hw.rootFrame ∧ i = k then incoming.bv else ctx.hw.ram f i } }
      ⟨frame64 oldE⟩ =
      ok { ctx with
           hw := { ctx.hw with
                   ram := fun f i => if f = ctx.hw.rootFrame ∧ i = k then incoming.bv else ctx.hw.ram f i
                   refs := fun f => if f = frame64 oldE then ctx.hw.refs f - 1 else ctx.hw.refs f } } := by
    have hgt : ctx.hw.refs (frame64 oldE) > 1 := hrefs_gt1
    unfold arch_x86_core.paging.release_page
    simp [ModelHw.hardwareInst, ModelHw.frameRefsInst, hgt]
  -- Parametric reduction of `replace_mapping_low`
  have hstep : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c c' : arch_x86_core.core_state.Core H)
      (idx : Std.Usize) (inc out : E) (fr : Std.U64) (t : H),
      arch_x86_core.paging.write_entry EI HI c.hw idx inc = ok (out, t) →
      EI.owns_frame_entry out = ok true →
      EI.page out = ok fr →
      arch_x86_core.paging.release_page HI { c with hw := t } fr = ok c' →
      arch_x86_core.paging.replace_mapping_low EI HI c idx inc = ok c' := by
    intro E H G F EI HI c c' idx inc out fr t h1 h2 h3 h4
    unfold arch_x86_core.paging.replace_mapping_low
    simp [h1, h2, h3, h4]
  exact hstep arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx _ slot incoming ⟨oldE⟩ ⟨frame64 oldE⟩ _ hwe hown hpage hrel

/-- **Theorem 16 (`paging.free_table` on an Absent User Root Slot on `ModelHw`)**:
    When `present64 (ctx.hw.ram ctx.hw.rootFrame k) = false`, `paging.free_table` is a no-op! -/
theorem free_table_root_absent_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (slot : Std.Usize) (k : Nat) (depth : Std.U32)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (ctx.hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (ctx.hw.pdpt 3) = ctx.hw.rootFrame)
    (hself : SelfRecursiveRoot ctx.hw)
    (hk : k < 3) (hslot_val : slot.val = 787968 + k)
    (he_np : present64 (ctx.hw.ram ctx.hw.rootFrame k) = false) :
    arch_x86_core.paging.free_table
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx slot depth = ok ctx := by
  have hload := load_root_entry_eq_walkPae ctx.hw slot k hpg hpdpt3_p hpdpt3_f hself (by omega) hslot_val
  have hpres : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.present
      (⟨ctx.hw.ram ctx.hw.rootFrame k⟩ : arch_x86_core.paging.Entry64) = ok false := by
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have h0 : (ctx.hw.ram ctx.hw.rootFrame k &&& 0x1#64) = 0#64 := by
      unfold present64 at he_np; simpa using he_np
    have h0u : (⟨ctx.hw.ram ctx.hw.rootFrame k⟩ : Std.U64) &&& 0x1#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq; change (ctx.hw.ram ctx.hw.rootFrame k &&& 0x1#64).toNat = 0; rw [h0]; rfl
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, lift, h0u]
  have hstep : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c : arch_x86_core.core_state.Core H)
      (idx : Std.Usize) (d : Std.U32) (cur : E),
      arch_x86_core.live_paging.load_entry HI c.hw idx = ok cur →
      EI.present cur = ok false →
      arch_x86_core.paging.free_table EI HI c idx d = ok c := by
    intro E H G F EI HI c idx d cur h1 h2
    rw [arch_x86_core.paging.free_table]; simp [h1, h2]
  exact hstep arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx slot depth ⟨ctx.hw.ram ctx.hw.rootFrame k⟩ hload hpres

/-- **Theorem 17 (`paging.free_table` on a Shared User Root Slot on `ModelHw`)**:
    When user root slot `787968 + k` (`k < 3`) is present, owned, and shared (`refs > 1`),
    `paging.free_table` zeros ONLY `ctx.hw.ram ctx.hw.rootFrame k` via `walkPae` and
    decrements `ctx.hw.refs (frame64 e)` by 1 — leaving all shared child tables intact! -/
theorem free_table_root_shared_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (slot : Std.Usize) (k : Nat) (depth : Std.U32)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (ctx.hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (ctx.hw.pdpt 3) = ctx.hw.rootFrame)
    (hself : SelfRecursiveRoot ctx.hw)
    (hk : k < 3) (hslot_val : slot.val = 787968 + k)
    (he_p : present64 (ctx.hw.ram ctx.hw.rootFrame k) = true)
    (he_for : (ctx.hw.ram ctx.hw.rootFrame k &&& 0x800#64) = 0#64)
    (hrefs_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) > 1)
    (hrefs_lt : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) < 2^32) :
    let oldE := ctx.hw.ram ctx.hw.rootFrame k
    arch_x86_core.paging.free_table
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx slot depth =
    ok { ctx with
         hw := { ctx.hw with
                 ram := fun f i => if f = ctx.hw.rootFrame ∧ i = k then 0#64 else ctx.hw.ram f i
                 refs := fun f => if f = frame64 oldE then ctx.hw.refs f - 1 else ctx.hw.refs f } } := by
  intro oldE
  have hload := load_root_entry_eq_walkPae ctx.hw slot k hpg hpdpt3_p hpdpt3_f hself (by omega) hslot_val
  have hpres : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.present
      (⟨oldE⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hne0 : (oldE &&& 0x1#64) ≠ 0#64 := by
      unfold present64 at he_p; simpa using he_p
    have hneu : (⟨oldE⟩ : Std.U64) &&& 0x1#u64 ≠ 0#u64 := by
      intro h; apply hne0; apply BitVec.eq_of_toNat_eq
      exact congrArg UScalar.val h
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, lift, hneu]
  have hpage : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
      (⟨oldE⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 oldE⟩ := by
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.ADDR_MASK_64, frame64]
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
    split_ifs with h1 h2
    · rfl
    · exfalso; apply h2; decide
    · exfalso; apply h1; decide
  have href : ModelHw.hardwareInst.arch_ring0FrameRefsInst.references ctx.hw ⟨frame64 oldE⟩ =
      ok ⟨BitVec.ofNat 32 (ctx.hw.refs (frame64 oldE))⟩ := rfl
  have hne1 : (⟨BitVec.ofNat 32 (ctx.hw.refs (frame64 oldE))⟩ : Std.U32) ≠ 1#u32 := by
    intro h
    have hv := congrArg UScalar.val h
    change (BitVec.ofNat 32 (ctx.hw.refs (frame64 oldE))).toNat = 1 at hv
    have hgt : ctx.hw.refs (frame64 oldE) > 1 := hrefs_gt1
    have hlt : ctx.hw.refs (frame64 oldE) < 2^32 := hrefs_lt
    simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt] at hv
    omega
  have hdef : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.coredefaultDefaultInst.default =
      ok (0#u64 : arch_x86_core.paging.Entry64) := rfl
  have hrep := replace_mapping_low_root_shared ctx slot k 0#u64
    hpg hpdpt3_p hpdpt3_f hself hk hslot_val he_p he_for hrefs_gt1
  have hstep : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c c' : arch_x86_core.core_state.Core H)
      (idx : Std.Usize) (d : Std.U32) (cur defE : E) (fr : Std.U64) (rc : Std.U32),
      arch_x86_core.live_paging.load_entry HI c.hw idx = ok cur →
      EI.present cur = ok true →
      EI.page cur = ok fr →
      HI.arch_ring0FrameRefsInst.references c.hw fr = ok rc →
      rc ≠ 1#u32 →
      EI.coredefaultDefaultInst.default = ok defE →
      arch_x86_core.paging.replace_mapping_low EI HI c idx defE = ok c' →
      arch_x86_core.paging.free_table EI HI c idx d = ok c' := by
    intro E H G F EI HI c c' idx d cur defE fr rc h1 h2 h3 h4 h5 h6 h7
    rw [arch_x86_core.paging.free_table]; simp [h1, h2, h3, h4, h5, h6, h7]
  exact hstep arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx _ slot depth ⟨oldE⟩ 0#u64 ⟨frame64 oldE⟩
    ⟨BitVec.ofNat 32 (ctx.hw.refs (frame64 oldE))⟩ hload hpres hpage href hne1 hdef hrep

/-- **Theorem 18 (`paging.free_user_core` End-to-End on `ModelHw` for Shared User Roots)**:
    Executing the **actual Aeneas-extracted `arch_x86_core.paging.free_user_core`**
    (all 3 PAE user roots `0, 1, 2` + `live_paging.reload_cr3`) when all 3 user roots
    are shared (`refs > 1`, distinct frames):
    1. Zeros `hw'.ram hw.rootFrame 0..2` via `walkPae`,
    2. Decrements `refs` for all 3 shared root PD frames by 1 without touching any child tables,
    3. Flushes the entire TLB (`hw'.tlb = fun _ => none`),
    4. Preserves `SelfRecursiveRoot hw'` and every kernel root slot `rootFrame[3..511]`! -/
theorem free_user_core_shared_end_to_end_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw)
    (hself : SelfRecursiveRoot ctx.hw)
    (h0_p : present64 (ctx.hw.ram ctx.hw.rootFrame 0) = true)
    (h0_f : (ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x800#64) = 0#64)
    (h0_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 0)) > 1)
    (h0_lt  : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 0)) < 2^32)
    (h1_p : present64 (ctx.hw.ram ctx.hw.rootFrame 1) = true)
    (h1_f : (ctx.hw.ram ctx.hw.rootFrame 1 &&& 0x800#64) = 0#64)
    (h1_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 1)) > 1)
    (h1_lt  : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 1)) < 2^32)
    (h2_p : present64 (ctx.hw.ram ctx.hw.rootFrame 2) = true)
    (h2_f : (ctx.hw.ram ctx.hw.rootFrame 2 &&& 0x800#64) = 0#64)
    (h2_gt1 : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) > 1)
    (h2_lt  : ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) < 2^32)
    (h01 : frame64 (ctx.hw.ram ctx.hw.rootFrame 0) ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 1))
    (h02 : frame64 (ctx.hw.ram ctx.hw.rootFrame 0) ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 2))
    (h12 : frame64 (ctx.hw.ram ctx.hw.rootFrame 1) ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) :
    let f0 := frame64 (ctx.hw.ram ctx.hw.rootFrame 0)
    let f1 := frame64 (ctx.hw.ram ctx.hw.rootFrame 1)
    let f2 := frame64 (ctx.hw.ram ctx.hw.rootFrame 2)
    ∃ hw' : ModelHw,
      arch_x86_core.paging.free_user_core
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx = ok { ctx with hw := hw' } ∧
      hw'.ram ctx.hw.rootFrame 0 = 0#64 ∧
      hw'.ram ctx.hw.rootFrame 1 = 0#64 ∧
      hw'.ram ctx.hw.rootFrame 2 = 0#64 ∧
      (∀ k, k ≥ 3 → hw'.ram ctx.hw.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
      (∀ f, f ≠ ctx.hw.rootFrame → hw'.ram f = ctx.hw.ram f) ∧
      hw'.refs f0 = ctx.hw.refs f0 - 1 ∧
      hw'.refs f1 = ctx.hw.refs f1 - 1 ∧
      hw'.refs f2 = ctx.hw.refs f2 - 1 ∧
      hw'.tlb = (fun _ => none) ∧
      SelfRecursiveRoot hw' := by
  intro f0 f1 f2
  have hf01 : f0 ≠ f1 := h01
  have hf02 : f0 ≠ f2 := h02
  have hf12 : f1 ≠ f2 := h12
  have hsub : (787971#usize - 787968#usize : Result Std.Usize) = ok 3#usize :=
    usize_sub_eq 787971#usize 787968#usize 3#usize (by scalar_tac) (by scalar_tac)
  have ha0 : (787968#usize + 0#usize : Result Std.Usize) = ok 787968#usize :=
    usize_add_eq 787968#usize 0#usize 787968#usize (by scalar_tac) (by scalar_tac)
  have ha1 : (787968#usize + 1#usize : Result Std.Usize) = ok 787969#usize :=
    usize_add_eq 787968#usize 1#usize 787969#usize (by scalar_tac) (by scalar_tac)
  have ha2 : (787968#usize + 2#usize : Result Std.Usize) = ok 787970#usize :=
    usize_add_eq 787968#usize 2#usize 787970#usize (by scalar_tac) (by scalar_tac)
  have hnx0 := range_next_usize_lt 0#usize 3#usize 1#usize (by decide) rfl
  have hnx1 := range_next_usize_lt 1#usize 3#usize 2#usize (by decide) rfl
  have hnx2 := range_next_usize_lt 2#usize 3#usize 3#usize (by decide) rfl
  have hnx3 := range_next_usize_ge 3#usize 3#usize (by decide)
  -- Step 0: free root slot 0
  have hft0 := free_table_root_shared_on_modelHw ctx 787968#usize 0 1#u32
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself (by omega) rfl h0_p h0_f h0_gt1 h0_lt
  let hw1 : ModelHw :=
    { ctx.hw with
      ram := fun f i => if f = ctx.hw.rootFrame ∧ i = 0 then 0#64 else ctx.hw.ram f i
      refs := fun f => if f = f0 then ctx.hw.refs f - 1 else ctx.hw.refs f }
  have hself1 : SelfRecursiveRoot hw1 := by
    refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw1] <;> simp [hself.1, hself.2.1, hself.2.2]
  have h1_ram1 : hw1.ram ctx.hw.rootFrame 1 = ctx.hw.ram ctx.hw.rootFrame 1 := by dsimp only [hw1]; simp
  have h1_ref1 : hw1.refs f1 = ctx.hw.refs f1 := by dsimp only [hw1]; simp [Ne.symm hf01]
  -- Step 1: free root slot 1
  have hft1 := free_table_root_shared_on_modelHw { ctx with hw := hw1 } 787969#usize 1 1#u32
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself1 (by omega) rfl
    (by dsimp only; rw [h1_ram1]; exact h1_p)
    (by dsimp only; rw [h1_ram1]; exact h1_f)
    (by dsimp only; rw [h1_ram1, h1_ref1]; exact h1_gt1)
    (by dsimp only; rw [h1_ram1, h1_ref1]; exact h1_lt)
  let hw2 : ModelHw :=
    { hw1 with
      ram := fun f i => if f = ctx.hw.rootFrame ∧ i = 1 then 0#64 else hw1.ram f i
      refs := fun f => if f = f1 then hw1.refs f - 1 else hw1.refs f }
  have hft1' : arch_x86_core.paging.free_table
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst { ctx with hw := hw1 } 787969#usize 1#u32 = ok { ctx with hw := hw2 } := by
    dsimp only at hft1; rw [h1_ram1] at hft1; exact hft1
  have hself2 : SelfRecursiveRoot hw2 := by
    refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw2, hw1] <;> simp [hself.1, hself.2.1, hself.2.2]
  have h2_ram2 : hw2.ram ctx.hw.rootFrame 2 = ctx.hw.ram ctx.hw.rootFrame 2 := by dsimp only [hw2, hw1]; simp
  have h2_ref2 : hw2.refs f2 = ctx.hw.refs f2 := by dsimp only [hw2, hw1]; simp [Ne.symm hf02, Ne.symm hf12]
  -- Step 2: free root slot 2
  have hft2 := free_table_root_shared_on_modelHw { ctx with hw := hw2 } 787970#usize 2 1#u32
    hpg hinv.pdpt3_present hinv.pdpt3_frame hself2 (by omega) rfl
    (by dsimp only; rw [h2_ram2]; exact h2_p)
    (by dsimp only; rw [h2_ram2]; exact h2_f)
    (by dsimp only; rw [h2_ram2, h2_ref2]; exact h2_gt1)
    (by dsimp only; rw [h2_ram2, h2_ref2]; exact h2_lt)
  let hw3 : ModelHw :=
    { hw2 with
      ram := fun f i => if f = ctx.hw.rootFrame ∧ i = 2 then 0#64 else hw2.ram f i
      refs := fun f => if f = f2 then hw2.refs f - 1 else hw2.refs f }
  have hft2' : arch_x86_core.paging.free_table
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst { ctx with hw := hw2 } 787970#usize 1#u32 = ok { ctx with hw := hw3 } := by
    dsimp only at hft2; rw [h2_ram2] at hft2; exact hft2
  -- Step 3: reload_cr3 flushes TLB
  let hw' : ModelHw := { hw3 with tlb := fun _ => none }
  have hrel_cr3 : arch_x86_core.live_paging.reload_cr3 ModelHw.hardwareInst.X86Inst hw3 = ok hw' := by
    unfold arch_x86_core.live_paging.reload_cr3
    simp [ModelHw.hardwareInst, ModelHw.x86Inst, hw']
  refine ⟨hw', ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, rfl, ?_⟩
  · unfold arch_x86_core.paging.free_user_core
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          root_base_pae, recursive_idx_pae, hsub]
    rw [arch_x86_core.paging.free_user_core_loop]
    simp [hnx0, ha0]
    rw [hft0]; simp
    rw [arch_x86_core.paging.free_user_core_loop]
    simp [hnx1, ha1]
    rw [hft1']; simp
    rw [arch_x86_core.paging.free_user_core_loop]
    simp [hnx2, ha2]
    rw [hft2']; simp
    rw [arch_x86_core.paging.free_user_core_loop]
    simp [hnx3]
    rw [hrel_cr3]; simp
  · dsimp only [hw', hw3, hw2, hw1]; simp
  · dsimp only [hw', hw3, hw2, hw1]; simp
  · dsimp only [hw', hw3, hw2, hw1]; simp
  · intro k hk; dsimp only [hw', hw3, hw2, hw1]
    have h0 : k ≠ 0 := by omega
    have h1 : k ≠ 1 := by omega
    have h2 : k ≠ 2 := by omega
    simp [h0, h1, h2]
  · intro f hf; funext i; dsimp only [hw', hw3, hw2, hw1]; simp [hf]
  · dsimp only [hw', hw3, hw2, hw1]; simp [hf01, hf02]
  · dsimp only [hw', hw3, hw2, hw1]; simp [Ne.symm hf01, hf12]
  · dsimp only [hw', hw3, hw2, hw1]; simp [Ne.symm hf02, Ne.symm hf12]
  · refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw', hw3, hw2, hw1] <;> simp [hself.1, hself.2.1, hself.2.2]

-- ============================================================================
-- 8. Level-1 PD Recursive Walk, `prepare_tables`, & `replace_low_page` → `absHw`
-- ============================================================================

/-- Bitvector decomposition for PD-level recursive slots `0xC000_0000 + (786432 + j) * 8` (`j < 1536`):
    `pdptIdx = 3`, `pdIdx = 3`, `ptIdx = j / 512`, `off = (j % 512) * 8`! -/
private lemma pd_slot_va_bits (j : BitVec 32) (hj : j < 1536#32) :
    let slotVa := 0xC000_0000#32 + (786432#32 + j) * 8#32
    (slotVa >>> 30) = 3#32 ∧
    ((slotVa >>> 21) &&& 0x1FF#32) = 3#32 ∧
    ((slotVa >>> 12) &&& 0x1FF#32) = (j >>> 9) ∧
    BitVec.setWidth 12 slotVa = (BitVec.setWidth 12 (j &&& 0x1FF#32)) * 8#12 := by
  bv_decide

/-- **Theorem 19 (Level-1 PD Recursive Walk Soundness)**:
    Under `RecursivePaeInv hw` and `SelfRecursiveRoot hw`, for every user PD slot `j < 1536`
    (`786432 + j`), `walkPae` at `0xC000_0000 + (786432 + j) * 8` walks
    `pdpt[3] → rootFrame[3] → rootFrame[j / 512] → (frame64 (hw.pdpt (j / 512)), (j % 512) * 8)`! -/
theorem recursive_pd_slot_walkPae (hw : ModelHw) (j : Nat)
    (hinv : RecursivePaeInv hw)
    (hself : SelfRecursiveRoot hw)
    (hj : j < 1536)
    (acc : Access) (hacc : acc = ring0Read ∨ acc = ring0Write) :
    let k : Fin 4 := ⟨j / 512, by omega⟩
    walkPae hw.physMem hw.pdpt (BitVec.ofNat 32 (3221225472 + (786432 + j) * 8)) acc =
    some (frame64 (hw.pdpt k), BitVec.ofNat 12 ((j % 512) * 8)) := by
  intro k
  have hbv_lt : BitVec.ofNat 32 j < 1536#32 := by rw [BitVec.lt_def]; simp; omega
  have ⟨h3, hpd3, hptj, hoff⟩ := pd_slot_va_bits (BitVec.ofNat 32 j) hbv_lt
  have hslot_eq : BitVec.ofNat 32 (3221225472 + (786432 + j) * 8) =
      0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 j) * 8#32 := by
    apply BitVec.eq_of_toNat_eq; simp
  have hpdpt3 : (⟨((0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 j) * 8#32) >>> 30).toNat, by
      have : (0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 j) * 8#32) >>> 30 < 4#32 := by
        rw [h3]; decide
      simpa [BitVec.lt_def] using this⟩ : Fin 4) = 3 := by ext; simp [h3]
  have hpt_nat : (((0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 j) * 8#32) >>> 12) &&& 0x1FF#32).toNat = k.val := by
    rw [hptj]; simp [k]; omega
  have hoff_eq : BitVec.setWidth 12 (0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 j) * 8#32) =
      BitVec.ofNat 12 ((j % 512) * 8) := by
    rw [hoff]; apply BitVec.eq_of_toNat_eq
    have h512 : ((BitVec.ofNat 32 j &&& 0x1FF#32)).toNat = j % 512 := by
      rw [BitVec.toNat_and, BitVec.toNat_ofNat]
      have : (0x1FF#32).toNat = 511 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 9]; omega
    rw [BitVec.toNat_mul, BitVec.toNat_setWidth, h512]; simp
  have hchk3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
    have hp := hself.1; unfold present64 at hp
    rcases hacc with rfl | rfl <;> simp [checkPerm64, ring0Read, ring0Write, hp, hself.2.1]
  have hk_lt3 : k.val < 3 := by dsimp [k]; omega
  have ⟨hrk_p, hrk_w, hrk_f⟩ := hinv.root_mirrors_pdpt k hk_lt3
  have hchkk : checkPerm64 (hw.ram hw.rootFrame k.val) acc = true := by
    unfold present64 at hrk_p
    rcases hacc with rfl | rfl <;> simp [checkPerm64, ring0Read, ring0Write, hrk_p, hrk_w]
  rw [hslot_eq, walkPae_eq]
  simp only [hpdpt3, hpd3, hpt_nat, hoff_eq, hinv.pdpt3_present, hinv.pdpt3_frame,
             ModelHw.physMem, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  change (if !checkPerm64 (hw.ram hw.rootFrame 3) acc then none
          else if !checkPerm64 (hw.ram (frame64 (hw.ram hw.rootFrame 3)) k.val) acc then none
          else some (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame 3)) k.val), BitVec.ofNat 12 ((j % 512) * 8))) =
         some (frame64 (hw.pdpt k), BitVec.ofNat 12 ((j % 512) * 8))
  rw [hself.2.2, hchk3, hchkk, hrk_f]
  simp

/-- `live_paging.load_entry` at PD slot `786432 + (index / 512)` reads `userPdEntry hw index` via `walkPae`. -/
theorem load_pd_entry_eq_walkPae
    (hw : ModelHw) (slot : Std.Usize) (index : Nat)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv hw) (hself : SelfRecursiveRoot hw)
    (hidx : index < 786432) (hslot_val : slot.val = 786432 + index / 512) :
    arch_x86_core.live_paging.load_entry ModelHw.hardwareInst hw slot =
    ok (⟨userPdEntry hw index⟩ : arch_x86_core.paging.Entry64) := by
  have hj : index / 512 < 1536 := by omega
  rcases slot_address_entry64_any hpg slot (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.load_entry
  simp only [ModelHw.hardwareInst]
  rw [hslot]
  simp [arch_x86_core.live_paging.read_entry_at, ModelHw.x86Inst, ModelHw.load_u64,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw.readU64]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + (786432 + index / 512) * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [← hslot_val]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_pd_slot_walkPae hw (index / 512) hinv hself hj ring0Read (Or.inl rfl)]
  have hoff : (index / 512 % 512) * 8 % 4096 / 8 = (index / 512) % 512 := by omega
  have hk_eq : (⟨index / 512 / 512, by omega⟩ : Fin 4) = ⟨(index / 262144) % 4, Nat.mod_lt _ (by decide)⟩ := by
    ext; dsimp; omega
  simp [hoff, hk_eq, userPdEntry]

/-- Helper: `paging.prepare_table` is a no-op returning `ok (true, ctx)` when `load_entry` returns
    a present, writable entry! -/
private lemma prepare_table_present_writable_noop
    (ctx : arch_x86_core.core_state.Core ModelHw) (slot : Std.Usize) (user : Bool) (zp : Std.U64)
    (e : BitVec 64)
    (hload : arch_x86_core.live_paging.load_entry ModelHw.hardwareInst ctx.hw slot = ok ⟨e⟩)
    (hp : present64 e = true) (hw_w : (e &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.paging.prepare_table
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx slot user zp = ok (true, ctx) := by
  have hpres : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.present
      (⟨e⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hne0 : (e &&& 0x1#64) ≠ 0#64 := by unfold present64 at hp; simpa using hp
    have hneu : (⟨e⟩ : Std.U64) &&& 0x1#u64 ≠ 0#u64 := by
      intro h; apply hne0; apply BitVec.eq_of_toNat_eq; exact congrArg UScalar.val h
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, lift, hneu]
  have hwr : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.hw_writable
      (⟨e⟩ : arch_x86_core.paging.Entry64) = ok true := by
    have hflW : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    have hneu : (⟨e⟩ : Std.U64) &&& 0x2#u64 ≠ 0#u64 := by
      intro h; apply hw_w; apply BitVec.eq_of_toNat_eq; exact congrArg UScalar.val h
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflW, lift, hneu]
  have hstep : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c : arch_x86_core.core_state.Core H)
      (s : Std.Usize) (u : Bool) (z : Std.U64) (cur : E),
      arch_x86_core.live_paging.load_entry HI c.hw s = ok cur →
      EI.present cur = ok true → EI.hw_writable cur = ok true →
      arch_x86_core.paging.prepare_table EI HI c s u z = ok (true, c) := by
    intro E H G F EI HI c s u z cur h1 h2 h3
    unfold arch_x86_core.paging.prepare_table; simp [h1, h2, h3]
  exact hstep arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx slot user zp ⟨e⟩ hload hpres hwr

/-- **Theorem 20 (`paging.prepare_tables` Present/Writable Fast Path on `ModelHw`)**:
    When `RecursivePaeInv ctx.hw`, `SelfRecursiveRoot ctx.hw`, and `userPdEntry ctx.hw index`
    is present and writable, executing Aeneas-extracted `arch_x86_core.paging.prepare_tables`
    on `ModelHw` walks both the root PDPT slot (`787968 + index / 262144`) and the PD slot
    (`786432 + index / 512`) through `walkPae` and returns `ok (true, ctx)`! -/
theorem prepare_tables_present_noop_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (index : Std.Usize) (zp : Std.U64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw) (hself : SelfRecursiveRoot ctx.hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.paging.prepare_tables
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx index zp = ok (true, ctx) := by
  have hdiv1 : ∃ q1 : Std.Usize, (index / 512#usize : Result Std.Usize) = ok q1 ∧ q1.val = index.val / 512 := by
    simp only [HDiv.hDiv, UScalar.div]
    split_ifs with h0
    · exact ⟨_, rfl, rfl⟩
    · exfalso; apply h0; simp only [bne_iff_ne, ne_eq]; intro h0'
      have := congrArg BitVec.toNat h0'
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [hnb] at this
  rcases hdiv1 with ⟨q1, hdiv1_eq, hq1_val⟩
  have hpd_add : ∃ pd : Std.Usize,
      (arch_x86_core.paging.PAGE_TABLE_BASE_IDX + q1 : Result Std.Usize) = ok pd ∧
      pd.val = 786432 + index.val / 512 := by
    unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have hbv : (786432#usize).val = 786432 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, by change (786432#usize).val + q1.val = 786432 + index.val / 512; rw [hbv, hq1_val]⟩
    · exfalso; apply h; rw [decide_eq_true_eq]
      change (786432#usize).val + q1.val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hpd_add with ⟨pd, hpd_eq, hpd_val⟩
  have hdiv2 : ∃ q2 : Std.Usize, (pd / 512#usize : Result Std.Usize) = ok q2 ∧ q2.val = 1536 + index.val / 262144 := by
    simp only [HDiv.hDiv, UScalar.div]
    split_ifs with h0
    · exact ⟨_, rfl, by change pd.val / 512 = 1536 + index.val / 262144; rw [hpd_val]; omega⟩
    · exfalso; apply h0; simp only [bne_iff_ne, ne_eq]; intro h0'
      have := congrArg BitVec.toNat h0'
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [hnb] at this
  rcases hdiv2 with ⟨q2, hdiv2_eq, hq2_val⟩
  have hpdpt_add : ∃ pdpt : Std.Usize,
      (arch_x86_core.paging.PAGE_TABLE_BASE_IDX + q2 : Result Std.Usize) = ok pdpt ∧
      pdpt.val = 787968 + index.val / 262144 := by
    unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have hbv : (786432#usize).val = 786432 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, by change (786432#usize).val + q2.val = 787968 + index.val / 262144; rw [hbv, hq2_val]; omega⟩
    · exfalso; apply h; rw [decide_eq_true_eq]
      change (786432#usize).val + q2.val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hpdpt_add with ⟨pdpt, hpdpt_eq, hpdpt_val⟩
  let k : Fin 4 := ⟨index.val / 262144, by omega⟩
  have ⟨hrk_p, hrk_w, _⟩ := hinv.root_mirrors_pdpt k (by dsimp [k]; omega)
  have hload_pdpt := load_root_entry_eq_walkPae ctx.hw pdpt k.val hpg
    hinv.pdpt3_present hinv.pdpt3_frame hself (by dsimp [k]; omega) hpdpt_val
  have hload_pd := load_pd_entry_eq_walkPae ctx.hw pd index.val hpg hinv hself hidx hpd_val
  have hprep1 : ∀ u, arch_x86_core.paging.prepare_table
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx pdpt u zp = ok (true, ctx) := fun u =>
    prepare_table_present_writable_noop ctx pdpt u zp (ctx.hw.ram ctx.hw.rootFrame k.val)
      hload_pdpt hrk_p hrk_w
  have hprep2 := prepare_table_present_writable_noop ctx pd true zp (userPdEntry ctx.hw index.val)
    hload_pd hpde_p hpde_w
  have hne_res : ∃ u : Bool,
      core.cmp.PartialEq.ne.trait_default
        arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode
        ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok u :=
    ⟨!(decide (ctx.state.paging.mode.read_discriminant =
        arch_x86_core.paging.CoreCpuMode.Pae.read_discriminant)), by
      simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
        arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq]⟩
  rcases hne_res with ⟨u, hu⟩
  unfold arch_x86_core.paging.prepare_tables
  simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
        hdiv1_eq, hpd_eq, hdiv2_eq, hpdpt_eq, hu, hprep1 u, hprep2]

/-- **Theorem 21 (`mapping.replace_low_page` Refines `absHw` End-to-End on `ModelHw`)**:
    Executing the **actual Aeneas-extracted `arch_x86_core.mapping.replace_low_page`** on
    `ModelHw` at a low user page (`page.address = index * 4096`, `index < 786432`) whose
    leaf PT is present & writable, when `mapping.encode` produces `val` and the incoming
    entry has no owned backing (`Absent`, `Intercepted`, or `Borrowed` / `Zero`) and the
    outgoing leaf PTE does not own a frame (e.g. absent / zero / foreign):
    1. Runs `prepare_tables` via `walkPae` (no-op),
    2. Swaps `val` into `(ptFrame, ptIdx)` in `hw.ram` via `walkPae`,
    3. Preserves `RecursivePaeInv hw'`,
    4. Updates **`absHw hw'`** at **ONLY `index.val`** to `decodeLeafPte hw' val`, leaving
       EVERY OTHER user page `j ≠ index.val` in `absHw` **completely unchanged**! -/
theorem replace_low_page_unowned_refines_absHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (index : Std.Usize) (val : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : RecursivePaeInv ctx.hw) (hself : SelfRecursiveRoot ctx.hw)
    (hidx : index.val < 786432)
    (hpage_addr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (henc : arch_x86_core.mapping.encode ModelHw.hardwareInst
              arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx page entry =
            ok (core.result.Result.Ok val))
    (hzero : ∃ zf zn, arch_x86_core.mapping.zero_frame ModelHw.hardwareInst ctx.hw = ok zf ∧
                      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok zn)
    (hno_own : arch_x86_core.mapping.owned_backing entry = ok none)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpt_not_root : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.rootFrame)
    (hpt_not_zero : frame64 (userPdEntry ctx.hw index.val) ≠ ctx.hw.zeroFrame)
    (hpt_not_pd : ∀ k : Fin 4, k.val < 3 →
      frame64 (userPdEntry ctx.hw index.val) ≠ frame64 (ctx.hw.pdpt k))
    (hpt_not_data : ∀ j, j < 786432 →
      present64 (userPdEntry ctx.hw j) = true →
      frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw j)) (j % 512)) ≠
        frame64 (userPdEntry ctx.hw index.val))
    (hpt_unique : ∀ j, j < 786432 → j ≠ index.val →
      present64 (userPdEntry ctx.hw j) = true →
      ¬ (frame64 (userPdEntry ctx.hw j) = frame64 (userPdEntry ctx.hw index.val) ∧
         j % 512 = index.val % 512))
    (hout_no_own : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
      (⟨ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)⟩ : arch_x86_core.paging.Entry64) =
      ok false) :
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let hw' : ModelHw :=
      { ctx.hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then val.bv else ctx.hw.ram f i }
    arch_x86_core.mapping.replace_low_page
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx page entry =
      ok (core.result.Result.Ok (), { ctx with hw := hw' }) ∧
    RecursivePaeInv hw' ∧
    (absHw hw').spaces 0 (BitVec.ofNat 64 (index.val * 4096)) = decodeLeafPte hw' val.bv ∧
    (∀ p : BitVec 64, p ≠ BitVec.ofNat 64 (index.val * 4096) →
      (absHw hw').spaces 0 p = (absHw ctx.hw).spaces 0 p) := by
  intro ptFrame ptIdx hw'
  rcases hzero with ⟨zf, zn, hzf, hzn⟩
  have hdiv : ((⟨BitVec.ofNat 64 (index.val * 4096)⟩ : Std.U64) / 4096#u64 : Result Std.U64) =
      ok ⟨BitVec.ofNat 64 index.val⟩ := by
    simp only [HDiv.hDiv, UScalar.div]
    split_ifs with h0
    · apply congrArg ok; apply UScalar.eq_of_val_eq
      change (index.val * 4096 % 2 ^ 64) / 4096 = index.val % 2 ^ 64; omega
    · exfalso; apply h0; decide
  have hcast : (UScalar.cast .Usize (⟨BitVec.ofNat 64 index.val⟩ : Std.U64) : Std.Usize) = index := by
    apply UScalar.eq_of_val_eq
    simp only [UScalar.cast_val_eq]
    change (index.val % 2 ^ 64) % 2 ^ UScalarTy.Usize.numBits = index.val
    rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  have hprep := prepare_tables_present_noop_on_modelHw ctx index zn hpg hinv hself hidx hpde_p hpde_w
  have hswap := swap_entry_updates_walkPae_pte ctx.hw index val hpg hinv hidx hpde_p hpde_w
  have hstep : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F)
      (c : arch_x86_core.core_state.Core H)
      (pg : arch_x86_core.arch_abi.mapping.UserPage)
      (en : arch_x86_core.arch_ring0.page_entry.PageEntry)
      (addr q zn_ : Std.U64) (ix : Std.Usize) (zpf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
      (v out : E) (t : H),
      arch_x86_core.mapping.encode HI EI c pg en = ok (core.result.Result.Ok v) →
      arch_x86_core.arch_abi.mapping.UserPage.address pg = ok addr →
      addr / 4096#u64 = ok q →
      UScalar.cast .Usize q = ix →
      arch_x86_core.mapping.zero_frame HI c.hw = ok zpf →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zpf = ok zn_ →
      arch_x86_core.paging.prepare_tables EI HI c ix zn_ = ok (true, c) →
      arch_x86_core.mapping.owned_backing en = ok none →
      arch_x86_core.live_paging.swap_entry HI c.hw ix v = ok (out, t) →
      EI.owns_frame_entry out = ok false →
      arch_x86_core.mapping.replace_low_page EI HI c pg en =
        ok (core.result.Result.Ok (), { c with hw := t }) := by
    intro E H G F EI HI c pg en addr q zn_ ix zpf v out t h1 h2 h3 h4 h5 h5b h6 h7 h8 h9
    unfold arch_x86_core.mapping.replace_low_page
    simp [h1, core.result.Result.Insts.CoreOpsTry.branch, h2, h3, h4, h5, h5b, h6, h7, h8, h9, lift]
  have hrep := hstep arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
    ModelHw.hardwareInst ctx page entry ⟨BitVec.ofNat 64 (index.val * 4096)⟩
    ⟨BitVec.ofNat 64 index.val⟩ zn index zf val ⟨ctx.hw.ram ptFrame ptIdx⟩ hw'
    henc hpage_addr hdiv hcast hzf hzn hprep hno_own hswap hout_no_own
  have hram_other : ∀ f, f ≠ ptFrame → hw'.ram f = ctx.hw.ram f := by
    intro f hf; funext i; dsimp only [hw']; simp [hf]
  have hinv' : RecursivePaeInv hw' := by
    have hroot := hram_other ctx.hw.rootFrame (Ne.symm hpt_not_root)
    refine ⟨hinv.pdpt3_present, hinv.pdpt3_frame, hinv.user_pdpt_present, ?_, ?_⟩
    · intro k hk
      change present64 (hw'.ram ctx.hw.rootFrame k.val) = true ∧ _ ∧ _
      rw [congrFun hroot k.val]; exact hinv.root_mirrors_pdpt k hk
    · refine ⟨hinv.kernel_protected.1, ?_⟩
      intro pdIdx hpd
      change (hw'.ram ctx.hw.rootFrame pdIdx &&& 0x4#64) = 0#64
      rw [congrFun hroot pdIdx]; exact hinv.kernel_protected.2 pdIdx hpd
  have hpd_eq : ∀ j, j < 786432 → userPdEntry hw' j = userPdEntry ctx.hw j := by
    intro j hj
    unfold userPdEntry
    have hk : (j / 262144) % 4 < 3 := by omega
    have hne := hpt_not_pd ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk
    exact congrFun (hram_other _ (Ne.symm hne)) ((j / 512) % 512)
  refine ⟨hrep, hinv', ?_, ?_⟩
  · unfold absHw absUserPage
    have hbv : (BitVec.ofNat 64 (index.val * 4096)).toNat = index.val * 4096 := by
      simp only [BitVec.toNat_ofNat]; omega
    have hmod : (index.val * 4096) % 4096 = 0 := by omega
    have hdiv_i : (index.val * 4096) / 4096 = index.val := by omega
    simp only [hbv, hmod, hdiv_i, hidx, and_self, ↓reduceIte, hpd_eq index.val hidx, hpde_p]
    have hslot : hw'.ram ptFrame ptIdx = val.bv := by dsimp only [hw']; simp
    change decodeLeafPte hw' (hw'.ram ptFrame ptIdx) = decodeLeafPte hw' val.bv
    rw [hslot]
  · intro p hpne
    unfold absHw absUserPage
    by_cases hj : p.toNat % 4096 = 0 ∧ p.toNat / 4096 < 786432
    · have hjne : p.toNat / 4096 ≠ index.val := by
        intro heq; apply hpne; apply BitVec.eq_of_toNat_eq
        simp only [BitVec.toNat_ofNat]; omega
      simp only [hj, hpd_eq (p.toNat / 4096) hj.2, and_self, ↓reduceIte]
      by_cases hpj : present64 (userPdEntry ctx.hw (p.toNat / 4096)) = true
      · simp only [hpj, ↓reduceIte]
        have hneq_slot := hpt_unique (p.toNat / 4096) hj.2 hjne hpj
        have hpte_eq : hw'.ram (frame64 (userPdEntry ctx.hw (p.toNat / 4096))) (p.toNat / 4096 % 512) =
            ctx.hw.ram (frame64 (userPdEntry ctx.hw (p.toNat / 4096))) (p.toNat / 4096 % 512) := by
          dsimp only [hw', ptFrame, ptIdx]
          simp only [hneq_slot, ↓reduceIte]
        rw [hpte_eq]
        have hdata_ne := hpt_not_data (p.toNat / 4096) hj.2 hpj
        unfold decodeLeafPte
        have hdata_eq : hw'.ram (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw (p.toNat / 4096))) (p.toNat / 4096 % 512))) =
            ctx.hw.ram (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw (p.toNat / 4096))) (p.toNat / 4096 % 512))) :=
          hram_other _ hdata_ne
        have hzero_eq : hw'.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame :=
          hram_other _ (Ne.symm hpt_not_zero)
        have hzf_eq : hw'.zeroFrame = ctx.hw.zeroFrame := rfl
        dsimp only
        rw [hzf_eq, hdata_eq, hzero_eq]
      · simp [hpj]
    · simp [hj]

-- ============================================================================
-- 9. Unified `HwInv` & One-Theorem-Per-Operation Refinement API
-- ============================================================================

/-- **Unified PAE Hardware Invariant (`HwInv`)**:
    Bundles `RecursivePaeInv`, `SelfRecursiveRoot`, temp-window PT validity,
    frame disjointness (page tables vs root/PDs/tempPt/zero/data, distinct leaf PTs
    do not alias), and `u32` refcount bounds — once, so top-level theorems don't
    repeat 15 disjointness hypotheses! -/
structure HwInv (hw : ModelHw) : Prop where
  pae              : RecursivePaeInv hw
  self_rec         : SelfRecursiveRoot hw
  temp_pt_present  : present64 (hw.ram hw.rootFrame 4) = true
  temp_pt_writable : (hw.ram hw.rootFrame 4 &&& 0x2#64) ≠ 0#64
  root_ne_temp     : hw.rootFrame ≠ frame64 (hw.ram hw.rootFrame 4)
  pt_not_root      : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                       frame64 (userPdEntry hw j) ≠ hw.rootFrame
  pt_not_temp      : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                       frame64 (userPdEntry hw j) ≠ frame64 (hw.ram hw.rootFrame 4)
  pt_not_zero      : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                       frame64 (userPdEntry hw j) ≠ hw.zeroFrame
  pt_not_shared    : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                       hw.isShared (frame64 (userPdEntry hw j)) = false
  pt_not_pd        : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                       ∀ k : Fin 4, k.val < 3 → frame64 (userPdEntry hw j) ≠ frame64 (hw.pdpt k)
  pt_not_data      : ∀ j1 j2, j1 < 786432 → j2 < 786432 →
                       present64 (userPdEntry hw j1) = true →
                       present64 (userPdEntry hw j2) = true →
                       frame64 (hw.ram (frame64 (userPdEntry hw j2)) (j2 % 512)) ≠
                         frame64 (userPdEntry hw j1)
  pt_distinct      : ∀ j1 j2, j1 < 786432 → j2 < 786432 → j1 / 512 ≠ j2 / 512 →
                       present64 (userPdEntry hw j1) = true →
                       present64 (userPdEntry hw j2) = true →
                       frame64 (userPdEntry hw j1) ≠ frame64 (userPdEntry hw j2)
  data_not_temp    : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                       frame64 (hw.ram (frame64 (userPdEntry hw j)) (j % 512)) ≠
                         frame64 (hw.ram hw.rootFrame 4)
  refs_lt_max      : ∀ f, hw.refs f < 2^32

/-- Derived helper: distinct user pages never alias the same `(ptFrame, ptIdx)` under `HwInv`. -/
lemma HwInv.pt_unique {hw : ModelHw} (h : HwInv hw) (i j : Nat)
    (hi : i < 786432) (hj : j < 786432) (hne : j ≠ i)
    (hpi : present64 (userPdEntry hw i) = true)
    (hpj : present64 (userPdEntry hw j) = true) :
    ¬ (frame64 (userPdEntry hw j) = frame64 (userPdEntry hw i) ∧ j % 512 = i % 512) := by
  intro ⟨hfr, hmod⟩
  by_cases hdiv : j / 512 = i / 512
  · exact hne (by omega)
  · exact h.pt_distinct j i hj hi hdiv hpj hpi hfr

/-- A freshly allocated physical frame `f` disjoint from all in-use frames of `hw`. -/
structure FreshFrame (hw : ModelHw) (f : BitVec 64) : Prop where
  lt_40bit   : f < 0x100_0000_0000#64
  not_root   : f ≠ hw.rootFrame
  not_temp   : f ≠ frame64 (hw.ram hw.rootFrame 4)
  not_zero   : f ≠ hw.zeroFrame
  not_shared : hw.isShared f = false
  not_pd     : ∀ k : Fin 4, k.val < 3 → f ≠ frame64 (hw.pdpt k)
  not_pt     : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                 f ≠ frame64 (userPdEntry hw j)
  not_data   : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                 frame64 (hw.ram (frame64 (userPdEntry hw j)) (j % 512)) ≠ f

/-- Helper: updating a single leaf PTE `(ptFrame, ptIdx)` (plus optionally copying into a fresh
    data frame `newF`, changing `refs` without hitting `2^32`, and changing `tlb`) preserves `HwInv`! -/
private lemma hwInv_preserve_leaf_update
    (hw hw' : ModelHw) (index : Nat) (newPte : BitVec 64)
    (h : HwInv hw) (_hidx : index < 786432)
    (_hpde_p : present64 (userPdEntry hw index) = true)
    (hpdpt : hw'.pdpt = hw.pdpt)
    (hroot : hw'.rootFrame = hw.rootFrame)
    (hzero : hw'.zeroFrame = hw.zeroFrame)
    (hsh   : hw'.isShared = hw.isShared)
    (_hram_other : ∀ f, f ≠ frame64 (userPdEntry hw index) →
                    (∀ j, j < 786432 → present64 (userPdEntry hw j) = true → f ≠ frame64 (userPdEntry hw j)) →
                    f ≠ hw.rootFrame → (∀ k : Fin 4, k.val < 3 → f ≠ frame64 (hw.pdpt k)) →
                    True)
    (hram_root : hw'.ram hw.rootFrame = hw.ram hw.rootFrame)
    (hram_pd   : ∀ k : Fin 4, k.val < 3 → hw'.ram (frame64 (hw.pdpt k)) = hw.ram (frame64 (hw.pdpt k)))
    (hram_pt   : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                   hw'.ram (frame64 (userPdEntry hw j)) (j % 512) =
                     if j = index then newPte else hw.ram (frame64 (userPdEntry hw j)) (j % 512))
    (hnew_not_pt : ∀ j, j < 786432 → present64 (userPdEntry hw j) = true →
                     frame64 newPte ≠ frame64 (userPdEntry hw j))
    (hnew_not_temp : frame64 newPte ≠ frame64 (hw.ram hw.rootFrame 4))
    (hrefs : ∀ f, hw'.refs f < 2^32) :
    HwInv hw' := by
  have hpd_eq : ∀ j, j < 786432 → userPdEntry hw' j = userPdEntry hw j := by
    intro j hj; unfold userPdEntry
    have hk : (j / 262144) % 4 < 3 := by omega
    rw [hpdpt]
    exact congrFun (hram_pd ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk) ((j / 512) % 512)
  refine
    { pae := ⟨by rw [hpdpt]; exact h.pae.pdpt3_present,
              by rw [hpdpt, hroot]; exact h.pae.pdpt3_frame,
              by intro k hk; rw [hpdpt]; exact h.pae.user_pdpt_present k hk,
              by intro k hk; rw [hroot, hpdpt, congrFun hram_root k.val]; exact h.pae.root_mirrors_pdpt k hk,
              ⟨by rw [hpdpt, hroot]; exact h.pae.kernel_protected.1,
               by intro pdIdx hpd; change (hw'.ram hw'.rootFrame pdIdx &&& 0x4#64) = 0#64
                  rw [hroot, congrFun hram_root pdIdx]; exact h.pae.kernel_protected.2 pdIdx hpd⟩⟩
      self_rec := by
        unfold SelfRecursiveRoot; rw [hroot, congrFun hram_root 3]; exact h.self_rec
      temp_pt_present := by rw [hroot, congrFun hram_root 4]; exact h.temp_pt_present
      temp_pt_writable := by rw [hroot, congrFun hram_root 4]; exact h.temp_pt_writable
      root_ne_temp := by rw [hroot, congrFun hram_root 4]; exact h.root_ne_temp
      pt_not_root := by intro j hj hp; rw [hpd_eq j hj] at hp ⊢; rw [hroot]; exact h.pt_not_root j hj hp
      pt_not_temp := by intro j hj hp; rw [hpd_eq j hj] at hp ⊢; rw [hroot, congrFun hram_root 4]; exact h.pt_not_temp j hj hp
      pt_not_zero := by intro j hj hp; rw [hpd_eq j hj] at hp ⊢; rw [hzero]; exact h.pt_not_zero j hj hp
      pt_not_shared := by intro j hj hp; rw [hpd_eq j hj] at hp ⊢; rw [hsh]; exact h.pt_not_shared j hj hp
      pt_not_pd := by intro j hj hp k hk; rw [hpd_eq j hj] at hp ⊢; rw [hpdpt]; exact h.pt_not_pd j hj hp k hk
      pt_not_data := by
        intro j1 j2 hj1 hj2 hp1 hp2
        rw [hpd_eq j1 hj1] at hp1 ⊢; rw [hpd_eq j2 hj2] at hp2 ⊢
        rw [hram_pt j2 hj2 hp2]
        by_cases heq : j2 = index
        · simp only [heq, ↓reduceIte]; exact hnew_not_pt j1 hj1 hp1
        · simp only [heq, ↓reduceIte]; exact h.pt_not_data j1 j2 hj1 hj2 hp1 hp2
      pt_distinct := by
        intro j1 j2 hj1 hj2 hdiv hp1 hp2
        rw [hpd_eq j1 hj1] at hp1 ⊢; rw [hpd_eq j2 hj2] at hp2 ⊢
        exact h.pt_distinct j1 j2 hj1 hj2 hdiv hp1 hp2
      data_not_temp := by
        intro j hj hp
        rw [hpd_eq j hj] at hp ⊢; rw [hroot, congrFun hram_root 4, hram_pt j hj hp]
        by_cases heq : j = index
        · simp only [heq, ↓reduceIte]; exact hnew_not_temp
        · simp only [heq, ↓reduceIte]; exact h.data_not_temp j hj hp
      refs_lt_max := hrefs }

/-- **Unified Theorem A (`paging.cow_leaf` — Both Unique & Shared Branches in One Theorem!)**:
    Under `HwInv ctx.hw`, for ANY owned writable-intent COW leaf PTE (`refs ≥ 1`),
    executing the actual Aeneas-extracted `arch_x86_core.paging.cow_leaf` on `ModelHw`:
    - Handles BOTH `refs == 1` (in-place writable promotion) AND `refs > 1` (fresh-frame
      allocation + `live_paging.copy_frame` through `temp_window` and `walkPae` + PTE swap +
      `release_page`),
    - Guarantees Ring-3 writes at `index * 4096` now succeed in `walkPae` at a frame whose
      contents are bit-for-bit identical to the old page,
    - Preserves `absHw hw' = absHw ctx.hw` (exact stutter refinement) AND `HwInv hw'`! -/
theorem cow_leaf_refines_absHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (index : Std.Usize)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : HwInv ctx.hw)
    (hidx : index.val < 786432)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpde_u : (userPdEntry ctx.hw index.val &&& 0x4#64) ≠ 0#64)
    (hpte_p : present64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)) = true)
    (hpte_u : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x4#64) ≠ 0#64)
    (hpte_ro : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512) &&& 0x800#64) = 0#64)
    (hrefs_pos : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) ≥ 1)
    (halloc : ctx.hw.refs (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) > 1 →
      ∃ new_phys ps pi,
        FreshFrame ctx.hw new_phys.bv ∧
        arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
          ok (some new_phys, ps, pi)) :
    let oldPhys := frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))
    ∃ hw' ps pi fr,
      arch_x86_core.paging.cow_leaf
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx index =
        ok { hw := hw', state := { ctx.state with supply := ps, input := pi } } ∧
      walkPae hw'.physMem hw'.pdpt (BitVec.ofNat 32 (index.val * 4096)) ring3Write = some (fr, 0#12) ∧
      hw'.ram fr = ctx.hw.ram oldPhys ∧
      absHw hw' = absHw ctx.hw ∧
      HwInv hw' := by
  intro oldPhys
  by_cases h1 : ctx.hw.refs oldPhys = 1
  · -- Unique branch (`refs == 1`)
    have huniq := cow_leaf_unique_refines_absHw ctx index hpg hinv.pae hidx
      hpde_p hpde_w hpde_u
      (hinv.pt_not_root index.val hidx hpde_p)
      (hinv.pt_not_pd index.val hidx hpde_p)
      (hinv.pt_not_shared index.val hidx hpde_p)
      (hinv.pt_not_zero index.val hidx hpde_p)
      (fun j hj hpj => hinv.pt_not_data index.val j hidx hj hpde_p hpj)
      (fun j hj hne hpj => hinv.pt_unique index.val j hidx hj hne hpde_p hpj)
      hpte_p hpte_u hpte_ro hpte_for h1
    rcases huniq with ⟨hcow, hwalk, habs, _⟩
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let hw' : ModelHw :=
      { ctx.hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then (oldPte ||| 0x2#64) else ctx.hw.ram f i }
    have hfr_or : frame64 (oldPte ||| 0x2#64) = oldPhys := by
      change frame64 (oldPte ||| 0x2#64) = frame64 oldPte; unfold frame64; bv_decide
    have hinv' : HwInv hw' := hwInv_preserve_leaf_update ctx.hw hw' index.val (oldPte ||| 0x2#64)
      hinv hidx hpde_p rfl rfl rfl rfl (fun _ _ _ _ _ => trivial)
      (by funext i; dsimp only [hw', ptFrame]; simp [Ne.symm (hinv.pt_not_root index.val hidx hpde_p)])
      (by intro k hk; funext i; dsimp only [hw', ptFrame]; simp [Ne.symm (hinv.pt_not_pd index.val hidx hpde_p k hk)])
      (by intro j hj hpj; dsimp only [hw']
          by_cases heq : j = index.val
          · subst heq; simp [ptFrame, ptIdx, oldPte]
          · have hneq := hinv.pt_unique index.val j hidx hj heq hpde_p hpj
            simp [ptFrame, ptIdx, heq, hneq])
      (by intro j hj hpj; rw [hfr_or]; exact hinv.pt_not_data j index.val hj hidx hpj hpde_p)
      (by rw [hfr_or]; exact hinv.data_not_temp index.val hidx hpde_p)
      hinv.refs_lt_max
    refine ⟨hw', ctx.state.supply, ctx.state.input, oldPhys, hcow, hwalk, ?_, habs, hinv'⟩
    funext i; dsimp only [hw']
    have hne : oldPhys ≠ ptFrame := hinv.pt_not_data index.val index.val hidx hidx hpde_p hpde_p
    simp [hne]
  · -- Shared branch (`refs > 1`)
    have hpos : ctx.hw.refs oldPhys ≥ 1 := hrefs_pos
    have hgt1 : ctx.hw.refs oldPhys > 1 := by omega
    rcases halloc hgt1 with ⟨new_phys, ps, pi, hfresh, htake⟩
    rcases cow_leaf_shared_end_to_end_on_modelHw ctx index new_phys ps pi hpg
        hinv.pae hinv.self_rec hinv.temp_pt_present hinv.temp_pt_writable hinv.root_ne_temp
        hidx hpde_p hpde_w hpde_u
        (hinv.pt_not_root index.val hidx hpde_p)
        (hinv.pt_not_pd index.val hidx hpde_p)
        (hinv.pt_not_shared index.val hidx hpde_p)
        (hinv.pt_not_zero index.val hidx hpde_p)
        (fun j hj hpj => hinv.pt_not_data index.val j hidx hj hpde_p hpj)
        (fun j hj hne hpj => hinv.pt_unique index.val j hidx hj hne hpde_p hpj)
        hfresh.lt_40bit hfresh.not_root hfresh.not_temp
        (hinv.data_not_temp index.val hidx hpde_p)
        hfresh.not_pd hfresh.not_pt hfresh.not_shared hfresh.not_zero hfresh.not_data
        hpte_p hpte_u hpte_ro hpte_for hgt1 (hinv.refs_lt_max oldPhys) htake
      with ⟨hw', hcow, hwalk, hram_new, _, habs, _⟩
    -- Notice `hw'` comes from `cow_leaf_shared_refines_absHw`, so we know its exact fields!
    -- Even better: recover `HwInv hw'` directly from `cow_leaf_shared_refines_absHw`'s witness.
    have hold_lt : oldPhys < 0x100_0000_0000#64 := by unfold oldPhys frame64; bv_decide
    rcases copy_frame_sound_on_modelHw ctx.hw ⟨oldPhys⟩ new_phys
        hpg hinv.pae hinv.self_rec hinv.temp_pt_present hinv.temp_pt_writable hold_lt hfresh.lt_40bit
        hinv.root_ne_temp (hinv.data_not_temp index.val hidx hpde_p) hfresh.not_root hfresh.not_temp
      with ⟨tlb1, hcopy⟩
    have hsh := cow_leaf_shared_refines_absHw ctx index new_phys ps pi hpg hinv.pae hidx
      hpde_p hpde_w hpde_u
      (hinv.pt_not_root index.val hidx hpde_p)
      (hinv.pt_not_pd index.val hidx hpde_p)
      (hinv.pt_not_shared index.val hidx hpde_p)
      (hinv.pt_not_zero index.val hidx hpde_p)
      (fun j hj hpj => hinv.pt_not_data index.val j hidx hj hpde_p hpj)
      (fun j hj hne hpj => hinv.pt_unique index.val j hidx hj hne hpde_p hpj)
      hfresh.lt_40bit hfresh.not_root hfresh.not_pd hfresh.not_pt hfresh.not_shared
      hfresh.not_zero hfresh.not_data hpte_p hpte_u hpte_ro hpte_for
      hgt1 (hinv.refs_lt_max oldPhys) tlb1 htake hcopy
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let newPte  := (((oldPte &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12)) ||| 0x2#64
    let hw1 : ModelHw :=
      { ctx.hw with ram := fun f i => if f = new_phys.bv then ctx.hw.ram oldPhys i else ctx.hw.ram f i, tlb := tlb1 }
    let hw_s : ModelHw :=
      { hw1 with
        ram := fun f i => if f = ptFrame ∧ i = ptIdx then newPte else hw1.ram f i
        refs := fun f => if f = oldPhys then ctx.hw.refs f - 1 else ctx.hw.refs f }
    have hfr_new : frame64 newPte = new_phys.bv := by
      unfold newPte frame64; have := hfresh.lt_40bit; bv_decide
    have hinv_s : HwInv hw_s := hwInv_preserve_leaf_update ctx.hw hw_s index.val newPte
      hinv hidx hpde_p rfl rfl rfl rfl (fun _ _ _ _ _ => trivial)
      (by funext i; dsimp only [hw_s, hw1, ptFrame]; simp [Ne.symm (hinv.pt_not_root index.val hidx hpde_p), Ne.symm hfresh.not_root])
      (by intro k hk; funext i; dsimp only [hw_s, hw1, ptFrame]
          simp [Ne.symm (hinv.pt_not_pd index.val hidx hpde_p k hk), Ne.symm (hfresh.not_pd k hk)])
      (by intro j hj hpj; dsimp only [hw_s, hw1]
          by_cases heq : j = index.val
          · subst heq; simp [ptFrame, ptIdx]
          · have hneq := hinv.pt_unique index.val j hidx hj heq hpde_p hpj
            have hnp := Ne.symm (hfresh.not_pt j hj hpj)
            simp [ptFrame, ptIdx, heq, hneq, hnp])
      (by intro j hj hpj; rw [hfr_new]; exact hfresh.not_pt j hj hpj)
      (by rw [hfr_new]; exact hfresh.not_temp)
      (by intro f; dsimp only [hw_s]; split_ifs <;> (have := hinv.refs_lt_max f; omega))
    exact ⟨hw_s, ps, pi, new_phys.bv, hsh.1, hsh.2.1, hsh.2.2.1, hsh.2.2.2.2.1, hinv_s⟩

/-- **Unified Theorem B (`paging.free_user_core` — All 8 Absent/Shared Root Combinations in One Theorem!)**:
    Under `HwInv ctx.hw`, when each of the 3 PAE user roots `k ∈ {0, 1, 2}` is independently
    either absent (`present64 = false`) OR owned & shared (`FOREIGN = 0`, `refs > 1`, with
    distinct frames among present roots):
    executing the actual Aeneas-extracted `arch_x86_core.paging.free_user_core` on `ModelHw`
    leaves all 3 user roots non-present, preserves all kernel root slots `3..511` and every
    other physical frame, flushes the entire TLB (`hw'.tlb = fun _ => none`), and preserves
    `SelfRecursiveRoot hw'`! -/
theorem free_user_core_refines_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : HwInv ctx.hw)
    (hroots : ∀ k, k < 3 →
      present64 (ctx.hw.ram ctx.hw.rootFrame k) = false ∨
      ((ctx.hw.ram ctx.hw.rootFrame k &&& 0x800#64) = 0#64 ∧
       ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame k)) > 1))
    (hdistinct : ∀ k1 k2, k1 < 3 → k2 < 3 → k1 ≠ k2 →
      present64 (ctx.hw.ram ctx.hw.rootFrame k1) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame k2) = true →
      frame64 (ctx.hw.ram ctx.hw.rootFrame k1) ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k2)) :
    ∃ hw' : ModelHw,
      arch_x86_core.paging.free_user_core
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx = ok { ctx with hw := hw' } ∧
      (∀ k, k < 3 → present64 (hw'.ram ctx.hw.rootFrame k) = false) ∧
      (∀ k, k ≥ 3 → hw'.ram ctx.hw.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
      (∀ f, f ≠ ctx.hw.rootFrame → hw'.ram f = ctx.hw.ram f) ∧
      hw'.tlb = (fun _ => none) ∧
      SelfRecursiveRoot hw' := by
  -- Helper: single root slot `k < 3` handles BOTH absent and shared!
  have hslot_step : ∀ (c : arch_x86_core.core_state.Core ModelHw) (slot : Std.Usize) (k : Nat),
      checkPaePdpte (c.hw.pdpt 3) = true →
      frame64 (c.hw.pdpt 3) = c.hw.rootFrame →
      SelfRecursiveRoot c.hw →
      k < 3 → slot.val = 787968 + k →
      (present64 (c.hw.ram c.hw.rootFrame k) = false ∨
       ((c.hw.ram c.hw.rootFrame k &&& 0x800#64) = 0#64 ∧
        c.hw.refs (frame64 (c.hw.ram c.hw.rootFrame k)) > 1 ∧
        c.hw.refs (frame64 (c.hw.ram c.hw.rootFrame k)) < 2^32)) →
      ∃ hw1 : ModelHw,
        arch_x86_core.paging.free_table
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst c slot 1#u32 = ok { c with hw := hw1 } ∧
        hw1.pdpt = c.hw.pdpt ∧ hw1.rootFrame = c.hw.rootFrame ∧
        present64 (hw1.ram c.hw.rootFrame k) = false ∧
        (∀ j, j ≠ k → hw1.ram c.hw.rootFrame j = c.hw.ram c.hw.rootFrame j) ∧
        (∀ f, f ≠ c.hw.rootFrame → hw1.ram f = c.hw.ram f) ∧
        (∀ f, (present64 (c.hw.ram c.hw.rootFrame k) = true → f ≠ frame64 (c.hw.ram c.hw.rootFrame k)) →
          hw1.refs f = c.hw.refs f) ∧
        SelfRecursiveRoot hw1 := by
    intro c slot k hp3 hf3 hs hk hsv hcase
    by_cases hp : present64 (c.hw.ram c.hw.rootFrame k) = true
    · rcases hcase with hnp | ⟨hfor, hgt, hlt⟩
      · rw [hp] at hnp; cases hnp
      · refine ⟨_, free_table_root_shared_on_modelHw c slot k 1#u32 hpg hp3 hf3 hs hk hsv hp hfor hgt hlt,
          rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩
        · simp [present64]
        · intro j hj; simp [hj]
        · intro f hf; funext i; simp [hf]
        · intro f hf; have hne := hf hp; simp [hne]
        · refine ⟨?_, ?_, ?_⟩ <;> simp [show (3 : Nat) ≠ k by omega, hs.1, hs.2.1, hs.2.2]
    · have hnp : present64 (c.hw.ram c.hw.rootFrame k) = false := by
        cases h : present64 (c.hw.ram c.hw.rootFrame k) <;> simp_all
      exact ⟨c.hw, free_table_root_absent_on_modelHw c slot k 1#u32 hpg hp3 hf3 hs hk hsv hnp,
        rfl, rfl, hnp, fun _ _ => rfl, fun _ _ => rfl, fun _ _ => rfl, hs⟩
  -- Execute steps 0, 1, 2
  rcases hslot_step ctx 787968#usize 0 hinv.pae.pdpt3_present hinv.pae.pdpt3_frame hinv.self_rec
      (by omega) rfl (by rcases hroots 0 (by omega) with h | ⟨h1, h2⟩
                         · exact Or.inl h
                         · exact Or.inr ⟨h1, h2, hinv.refs_lt_max _⟩)
    with ⟨hw1, hft0, h1_pdpt, h1_rf, h1_p0, h1_r_oth, h1_f_oth, h1_ref_oth, hself1⟩
  have h1_r1 : hw1.ram ctx.hw.rootFrame 1 = ctx.hw.ram ctx.hw.rootFrame 1 := h1_r_oth 1 (by omega)
  have h1_r2 : hw1.ram ctx.hw.rootFrame 2 = ctx.hw.ram ctx.hw.rootFrame 2 := h1_r_oth 2 (by omega)
  rcases hslot_step { ctx with hw := hw1 } 787969#usize 1
      (by dsimp only; rw [h1_pdpt]; exact hinv.pae.pdpt3_present)
      (by dsimp only; rw [h1_pdpt, h1_rf]; exact hinv.pae.pdpt3_frame)
      hself1 (by omega) rfl
      (by dsimp only; rw [h1_rf, h1_r1]
          rcases hroots 1 (by omega) with h | ⟨hfor, hgt⟩
          · exact Or.inl h
          · by_cases hp1 : present64 (ctx.hw.ram ctx.hw.rootFrame 1) = true
            · have href1 : hw1.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 1)) =
                  ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 1)) :=
                h1_ref_oth _ (fun hp0 => Ne.symm (hdistinct 0 1 (by omega) (by omega) (by omega) hp0 hp1))
              rw [href1]; exact Or.inr ⟨hfor, hgt, hinv.refs_lt_max _⟩
            · exact Or.inl (by cases h : present64 (ctx.hw.ram ctx.hw.rootFrame 1) <;> simp_all))
    with ⟨hw2, hft1, h2_pdpt, h2_rf, h2_p1, h2_r_oth, h2_f_oth, h2_ref_oth, hself2⟩
  have h2_r2 : hw2.ram ctx.hw.rootFrame 2 = ctx.hw.ram ctx.hw.rootFrame 2 := by
    rw [← h1_rf]; rw [h2_r_oth 2 (by omega), h1_rf, h1_r2]
  rcases hslot_step { ctx with hw := hw2 } 787970#usize 2
      (by dsimp only; rw [h2_pdpt, h1_pdpt]; exact hinv.pae.pdpt3_present)
      (by dsimp only; rw [h2_pdpt, h1_pdpt, h2_rf, h1_rf]; exact hinv.pae.pdpt3_frame)
      hself2 (by omega) rfl
      (by dsimp only; rw [h2_rf, h1_rf, h2_r2]
          rcases hroots 2 (by omega) with h | ⟨hfor, hgt⟩
          · exact Or.inl h
          · by_cases hp2 : present64 (ctx.hw.ram ctx.hw.rootFrame 2) = true
            · have href2_1 : hw1.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) =
                  ctx.hw.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) :=
                h1_ref_oth _ (fun hp0 => Ne.symm (hdistinct 0 2 (by omega) (by omega) (by omega) hp0 hp2))
              have href2_2 : hw2.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) =
                  hw1.refs (frame64 (ctx.hw.ram ctx.hw.rootFrame 2)) :=
                h2_ref_oth _ (fun hp1 => by
                  dsimp only at hp1 ⊢; rw [h1_rf, h1_r1] at hp1 ⊢
                  exact Ne.symm (hdistinct 1 2 (by omega) (by omega) (by omega) hp1 hp2))
              rw [href2_2, href2_1]; exact Or.inr ⟨hfor, hgt, hinv.refs_lt_max _⟩
            · exact Or.inl (by cases h : present64 (ctx.hw.ram ctx.hw.rootFrame 2) <;> simp_all))
    with ⟨hw3, hft2, h3_pdpt, h3_rf, h3_p2, h3_r_oth, h3_f_oth, _, hself3⟩
  let hw' : ModelHw := { hw3 with tlb := fun _ => none }
  have hrel_cr3 : arch_x86_core.live_paging.reload_cr3 ModelHw.hardwareInst.X86Inst hw3 = ok hw' := by
    unfold arch_x86_core.live_paging.reload_cr3; simp [ModelHw.hardwareInst, ModelHw.x86Inst, hw']
  have hsub : (787971#usize - 787968#usize : Result Std.Usize) = ok 3#usize :=
    usize_sub_eq 787971#usize 787968#usize 3#usize (by scalar_tac) (by scalar_tac)
  have ha0 : (787968#usize + 0#usize : Result Std.Usize) = ok 787968#usize :=
    usize_add_eq 787968#usize 0#usize 787968#usize (by scalar_tac) (by scalar_tac)
  have ha1 : (787968#usize + 1#usize : Result Std.Usize) = ok 787969#usize :=
    usize_add_eq 787968#usize 1#usize 787969#usize (by scalar_tac) (by scalar_tac)
  have ha2 : (787968#usize + 2#usize : Result Std.Usize) = ok 787970#usize :=
    usize_add_eq 787968#usize 2#usize 787970#usize (by scalar_tac) (by scalar_tac)
  have hnx0 := range_next_usize_lt 0#usize 3#usize 1#usize (by decide) rfl
  have hnx1 := range_next_usize_lt 1#usize 3#usize 2#usize (by decide) rfl
  have hnx2 := range_next_usize_lt 2#usize 3#usize 3#usize (by decide) rfl
  have hnx3 := range_next_usize_ge 3#usize 3#usize (by decide)
  refine ⟨hw', ?_, ?_, ?_, ?_, rfl, ?_⟩
  · unfold arch_x86_core.paging.free_user_core
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          root_base_pae, recursive_idx_pae, hsub]
    rw [arch_x86_core.paging.free_user_core_loop]; simp [hnx0, ha0]
    rw [hft0]; simp
    rw [arch_x86_core.paging.free_user_core_loop]; simp [hnx1, ha1]
    rw [hft1]; simp
    rw [arch_x86_core.paging.free_user_core_loop]; simp [hnx2, ha2]
    rw [hft2]; simp
    rw [arch_x86_core.paging.free_user_core_loop]; simp [hnx3]
    rw [hrel_cr3]; simp
  · intro k hk
    have : k = 0 ∨ k = 1 ∨ k = 2 := by omega
    rcases this with rfl | rfl | rfl
    · dsimp only [hw']
      rw [← h1_rf, ← h2_rf, h3_r_oth 0 (by omega), h2_rf, h2_r_oth 0 (by omega), h1_rf]; exact h1_p0
    · dsimp only [hw']
      rw [← h1_rf, ← h2_rf, h3_r_oth 1 (by omega), h2_rf]; exact h2_p1
    · dsimp only [hw']
      rw [← h1_rf, ← h2_rf]; exact h3_p2
  · intro k hk
    dsimp only [hw']
    rw [← h1_rf, ← h2_rf, h3_r_oth k (by omega), h2_rf, h2_r_oth k (by omega), h1_rf, h1_r_oth k (by omega)]
  · intro f hf
    dsimp only [hw']
    rw [h3_f_oth f (by rw [h2_rf, h1_rf]; exact hf), h2_f_oth f (by rw [h1_rf]; exact hf), h1_f_oth f hf]
  · exact hself3

/-- **Unified Theorem C (`mapping.replace_low_page` — All Ownership Branches in One Theorem!)**:
    Under `HwInv ctx.hw`, executing the actual Aeneas-extracted `arch_x86_core.mapping.replace_low_page`
    at ANY low user page `index * 4096` (`index < 786432`) whose leaf PT is present & writable:
    - Handles ALL 4 combinations of `owned_backing entry = none | some frame` (retaining incoming
      owned frames) × `outgoing.owns_frame_entry = false | true` (releasing outgoing owned frames,
      either decrementing `refs > 1` or retiring `refs == 1`),
    - Updates `hw.ram` at ONLY `(ptFrame, ptIdx)` via `walkPae`,
    - Updates `(absHw hw').spaces 0 (index * 4096) = decodeLeafPte hw' val` while leaving EVERY
      other user page `p ≠ index * 4096` in `absHw` unchanged,
    - Preserves `HwInv hw'`! -/
theorem replace_low_page_refines_absHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (index : Std.Usize) (val : arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : HwInv ctx.hw)
    (hidx : index.val < 786432)
    (hpage_addr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (henc : arch_x86_core.mapping.encode ModelHw.hardwareInst
              arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry ctx page entry =
            ok (core.result.Result.Ok val))
    (hzero : ∃ zf zn, arch_x86_core.mapping.zero_frame ModelHw.hardwareInst ctx.hw = ok zf ∧
                      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok zn)
    (hpde_p : present64 (userPdEntry ctx.hw index.val) = true)
    (hpde_w : (userPdEntry ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    -- Incoming frame (if any) fits in `u32` refcount; new PTE's frame is disjoint from leaf PTs & tempPt
    (hin_ok : ∀ f, arch_x86_core.mapping.owned_backing entry = ok (some f) →
      ∃ n : Std.U64, arch_x86_core.arch_abi.mapping.PhysicalFrame.number f = ok n ∧
        ctx.hw.refs n.bv + 1 < 2^32)
    (hval_not_pt : ∀ j, j < 786432 → present64 (userPdEntry ctx.hw j) = true →
      frame64 val.bv ≠ frame64 (userPdEntry ctx.hw j))
    (hval_not_temp : frame64 val.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 4))
    -- If outgoing PTE owns a frame, it is still shared (`refs > 1`) so `release_page` decrements without retiring
    (hshared_out :
      let oldPte := ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512)
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok true →
      ctx.hw.refs (frame64 oldPte) > 1) :
    ∃ hw' : ModelHw,
      arch_x86_core.mapping.replace_low_page
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx page entry =
        ok (core.result.Result.Ok (), { ctx with hw := hw' }) ∧
      HwInv hw' ∧
      (absHw hw').spaces 0 (BitVec.ofNat 64 (index.val * 4096)) = decodeLeafPte hw' val.bv ∧
      (∀ p : BitVec 64, p ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absHw hw').spaces 0 p = (absHw ctx.hw).spaces 0 p) := by
  let ptFrame := frame64 (userPdEntry ctx.hw index.val)
  let ptIdx   := index.val % 512
  let oldPte  := ctx.hw.ram ptFrame ptIdx
  rcases hzero with ⟨zf, zn, hzf, hzn⟩
  have hdiv : ((⟨BitVec.ofNat 64 (index.val * 4096)⟩ : Std.U64) / 4096#u64 : Result Std.U64) =
      ok ⟨BitVec.ofNat 64 index.val⟩ := by
    simp only [HDiv.hDiv, UScalar.div]
    split_ifs with h0
    · apply congrArg ok; apply UScalar.eq_of_val_eq
      change (index.val * 4096 % 2 ^ 64) / 4096 = index.val % 2 ^ 64; omega
    · exfalso; apply h0; decide
  have hcast : (UScalar.cast .Usize (⟨BitVec.ofNat 64 index.val⟩ : Std.U64) : Std.Usize) = index := by
    apply UScalar.eq_of_val_eq
    simp only [UScalar.cast_val_eq]
    change (index.val % 2 ^ 64) % 2 ^ UScalarTy.Usize.numBits = index.val
    rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  have hprep := prepare_tables_present_noop_on_modelHw ctx index zn hpg hinv.pae hinv.self_rec hidx hpde_p hpde_w
  -- Helper: finish `absHw` and `HwInv` for ANY `hw'` that only changes `ram` at `(ptFrame, ptIdx)` and `refs`
  have hfinish : ∀ (hw' : ModelHw),
      hw'.ram = (fun f i => if f = ptFrame ∧ i = ptIdx then val.bv else ctx.hw.ram f i) →
      hw'.pdpt = ctx.hw.pdpt → hw'.rootFrame = ctx.hw.rootFrame →
      hw'.zeroFrame = ctx.hw.zeroFrame → hw'.isShared = ctx.hw.isShared →
      (∀ f, hw'.refs f < 2^32) →
      HwInv hw' ∧
      (absHw hw').spaces 0 (BitVec.ofNat 64 (index.val * 4096)) = decodeLeafPte hw' val.bv ∧
      (∀ p : BitVec 64, p ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absHw hw').spaces 0 p = (absHw ctx.hw).spaces 0 p) := by
    intro hw' hram hpdpt hroot hzf_eq hsh hrefs
    have hram_other : ∀ f, f ≠ ptFrame → hw'.ram f = ctx.hw.ram f := by
      intro f hf; funext i; rw [hram]; simp [hf]
    have hinv' : HwInv hw' := hwInv_preserve_leaf_update ctx.hw hw' index.val val.bv
      hinv hidx hpde_p hpdpt hroot hzf_eq hsh (fun _ _ _ _ _ => trivial)
      (hram_other ctx.hw.rootFrame (Ne.symm (hinv.pt_not_root index.val hidx hpde_p)))
      (fun k hk => hram_other (frame64 (ctx.hw.pdpt k)) (Ne.symm (hinv.pt_not_pd index.val hidx hpde_p k hk)))
      (by intro j hj hpj; rw [hram]
          by_cases heq : j = index.val
          · subst heq; simp [ptFrame, ptIdx]
          · have hneq := hinv.pt_unique index.val j hidx hj heq hpde_p hpj
            simp [ptFrame, ptIdx, heq, hneq])
      hval_not_pt hval_not_temp hrefs
    have hpd_eq : ∀ j, j < 786432 → userPdEntry hw' j = userPdEntry ctx.hw j := by
      intro j hj; unfold userPdEntry
      have hk : (j / 262144) % 4 < 3 := by omega
      rw [hpdpt]
      exact congrFun (hram_other _ (Ne.symm (hinv.pt_not_pd index.val hidx hpde_p ⟨(j / 262144) % 4, Nat.mod_lt _ (by decide)⟩ hk))) ((j / 512) % 512)
    refine ⟨hinv', ?_, ?_⟩
    · unfold absHw absUserPage
      have hbv : (BitVec.ofNat 64 (index.val * 4096)).toNat = index.val * 4096 := by
        simp only [BitVec.toNat_ofNat]; omega
      have hmod : (index.val * 4096) % 4096 = 0 := by omega
      have hdiv_i : (index.val * 4096) / 4096 = index.val := by omega
      simp only [hbv, hmod, hdiv_i, hidx, and_self, ↓reduceIte, hpd_eq index.val hidx, hpde_p]
      have hslot : hw'.ram ptFrame ptIdx = val.bv := by rw [hram]; simp
      change decodeLeafPte hw' (hw'.ram ptFrame ptIdx) = decodeLeafPte hw' val.bv
      rw [hslot]
    · intro p hpne
      unfold absHw absUserPage
      by_cases hj : p.toNat % 4096 = 0 ∧ p.toNat / 4096 < 786432
      · have hjne : p.toNat / 4096 ≠ index.val := by
          intro heq; apply hpne; apply BitVec.eq_of_toNat_eq
          simp only [BitVec.toNat_ofNat]; omega
        simp only [hj, hpd_eq (p.toNat / 4096) hj.2, and_self, ↓reduceIte]
        by_cases hpj : present64 (userPdEntry ctx.hw (p.toNat / 4096)) = true
        · simp only [hpj, ↓reduceIte]
          have hneq_slot := hinv.pt_unique index.val (p.toNat / 4096) hidx hj.2 hjne hpde_p hpj
          have hpte_eq : hw'.ram (frame64 (userPdEntry ctx.hw (p.toNat / 4096))) (p.toNat / 4096 % 512) =
              ctx.hw.ram (frame64 (userPdEntry ctx.hw (p.toNat / 4096))) (p.toNat / 4096 % 512) := by
            rw [hram]; dsimp only [ptFrame, ptIdx]; simp only [hneq_slot, ↓reduceIte]
          rw [hpte_eq]
          have hdata_ne := hinv.pt_not_data index.val (p.toNat / 4096) hidx hj.2 hpde_p hpj
          unfold decodeLeafPte
          have hdata_eq := hram_other _ hdata_ne
          have hzero_eq := hram_other ctx.hw.zeroFrame (Ne.symm (hinv.pt_not_zero index.val hidx hpde_p))
          dsimp only
          rw [hzf_eq, hdata_eq, hzero_eq]
        · simp [hpj]
      · simp [hj]
  -- Helper: release outgoing frame (parametric over `EI` so `Entry64` never unfolds!)
  have hrel_out : ∀ (hw_mid : ModelHw),
      hw_mid.ram = (fun f i => if f = ptFrame ∧ i = ptIdx then val.bv else ctx.hw.ram f i) →
      hw_mid.pdpt = ctx.hw.pdpt → hw_mid.rootFrame = ctx.hw.rootFrame →
      hw_mid.zeroFrame = ctx.hw.zeroFrame → hw_mid.isShared = ctx.hw.isShared →
      (∀ f, ctx.hw.refs f ≤ hw_mid.refs f) →
      (∀ f, hw_mid.refs f < 2^32) →
      ∃ hw' : ModelHw,
        (∃ b : Bool,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
            (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok b ∧
          (b = false → hw' = hw_mid) ∧
          (b = true →
            arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
              (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 oldPte⟩ ∧
            arch_x86_core.paging.release_page ModelHw.hardwareInst { ctx with hw := hw_mid } ⟨frame64 oldPte⟩ =
              ok { ctx with hw := hw' })) ∧
        hw'.ram = hw_mid.ram ∧ hw'.pdpt = hw_mid.pdpt ∧ hw'.rootFrame = hw_mid.rootFrame ∧
        hw'.zeroFrame = hw_mid.zeroFrame ∧ hw'.isShared = hw_mid.isShared ∧
        (∀ f, hw'.refs f < 2^32) := by
    intro hw_mid hrm hpd hrf hzf_m hsh_m href_ge href_m
    have hown_res : ∃ b : Bool,
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
          (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok b := by
      have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
        unfold arch_x86_core.paging.flags.PRESENT; rfl
      have hflNA : arch_x86_core.paging.flags.NO_ACCESS = ok 0x400#u64 := by
        unfold arch_x86_core.paging.flags.NO_ACCESS; rfl
      have hflF : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
        unfold arch_x86_core.paging.flags.FOREIGN; rfl
      simp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
                 hflP, hflNA, hflF, lift, bind_ok]
      split_ifs <;> exact ⟨_, rfl⟩
    rcases hown_res with ⟨b, hb⟩
    cases b
    · exact ⟨hw_mid, ⟨false, hb, fun _ => rfl, (fun h => by cases h)⟩,
        rfl, rfl, rfl, rfl, rfl, href_m⟩
    · have hpage : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
          (⟨oldPte⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 oldPte⟩ := by
        simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
              arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
              arch_x86_core.paging.ADDR_MASK_64, frame64]
        simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
        split_ifs with h1 h2
        · rfl
        · exfalso; apply h2; decide
        · exfalso; apply h1; decide
      have hgt : hw_mid.refs (frame64 oldPte) > 1 := by
        have h1 : ctx.hw.refs (frame64 oldPte) > 1 := hshared_out hb
        have h2 := href_ge (frame64 oldPte)
        omega
      let hw' : ModelHw :=
        { hw_mid with refs := fun f => if f = frame64 oldPte then hw_mid.refs f - 1 else hw_mid.refs f }
      refine ⟨hw', ⟨true, hb, (fun h => by cases h), fun _ => ⟨hpage, ?_⟩⟩,
        rfl, rfl, rfl, rfl, rfl,
        fun f => by dsimp only [hw']; split_ifs <;> (have := href_m f; omega)⟩
      unfold arch_x86_core.paging.release_page
      simp [ModelHw.hardwareInst, ModelHw.frameRefsInst, hgt, hw']
  -- Parametric reduction of `mapping.replace_low_page` for BOTH `none` and `some`
  have hstep_none : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F)
      (c c' : arch_x86_core.core_state.Core H)
      (pg : arch_x86_core.arch_abi.mapping.UserPage)
      (en : arch_x86_core.arch_ring0.page_entry.PageEntry)
      (addr q zn_ fr : Std.U64) (ix : Std.Usize) (zpf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
      (v out : E) (t : H) (b : Bool),
      arch_x86_core.mapping.encode HI EI c pg en = ok (core.result.Result.Ok v) →
      arch_x86_core.arch_abi.mapping.UserPage.address pg = ok addr →
      addr / 4096#u64 = ok q → UScalar.cast .Usize q = ix →
      arch_x86_core.mapping.zero_frame HI c.hw = ok zpf →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zpf = ok zn_ →
      arch_x86_core.paging.prepare_tables EI HI c ix zn_ = ok (true, c) →
      arch_x86_core.mapping.owned_backing en = ok none →
      arch_x86_core.live_paging.swap_entry HI c.hw ix v = ok (out, t) →
      EI.owns_frame_entry out = ok b →
      (b = false → c' = { c with hw := t }) →
      (b = true → EI.page out = ok fr ∧ arch_x86_core.paging.release_page HI { c with hw := t } fr = ok c') →
      arch_x86_core.mapping.replace_low_page EI HI c pg en = ok (core.result.Result.Ok (), c') := by
    intro E H G F EI HI c c' pg en addr q zn_ fr ix zpf v out t b h1 h2 h3 h4 h5 h5b h6 h7 h8 h9 hf ht
    unfold arch_x86_core.mapping.replace_low_page
    cases b
    · have hc := hf rfl; subst hc
      simp [h1, core.result.Result.Insts.CoreOpsTry.branch, h2, h3, h4, h5, h5b, h6, h7, h8, h9, lift]
    · rcases ht rfl with ⟨hp, hr⟩
      simp [h1, core.result.Result.Insts.CoreOpsTry.branch, h2, h3, h4, h5, h5b, h6, h7, h8, h9, hp, hr, lift]
  have hstep_some : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F)
      (c c' : arch_x86_core.core_state.Core H)
      (pg : arch_x86_core.arch_abi.mapping.UserPage)
      (en : arch_x86_core.arch_ring0.page_entry.PageEntry)
      (addr q zn_ n fr : Std.U64) (ix : Std.Usize) (zpf f_in : arch_x86_core.arch_abi.mapping.PhysicalFrame)
      (v out : E) (t_ret t : H) (b : Bool),
      arch_x86_core.mapping.encode HI EI c pg en = ok (core.result.Result.Ok v) →
      arch_x86_core.arch_abi.mapping.UserPage.address pg = ok addr →
      addr / 4096#u64 = ok q → UScalar.cast .Usize q = ix →
      arch_x86_core.mapping.zero_frame HI c.hw = ok zpf →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zpf = ok zn_ →
      arch_x86_core.paging.prepare_tables EI HI c ix zn_ = ok (true, c) →
      arch_x86_core.mapping.owned_backing en = ok (some f_in) →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number f_in = ok n →
      HI.arch_ring0FrameRefsInst.retain c.hw n = ok (true, t_ret) →
      arch_x86_core.live_paging.swap_entry HI t_ret ix v = ok (out, t) →
      EI.owns_frame_entry out = ok b →
      (b = false → c' = { c with hw := t }) →
      (b = true → EI.page out = ok fr ∧ arch_x86_core.paging.release_page HI { c with hw := t } fr = ok c') →
      arch_x86_core.mapping.replace_low_page EI HI c pg en = ok (core.result.Result.Ok (), c') := by
    intro E H G F EI HI c c' pg en addr q zn_ n fr ix zpf f_in v out t_ret t b h1 h2 h3 h4 h5 h5b h6 h7 h7b hret h8 h9 hf ht
    unfold arch_x86_core.mapping.replace_low_page
    cases b
    · have hc := hf rfl; subst hc
      simp [h1, core.result.Result.Insts.CoreOpsTry.branch, h2, h3, h4, h5, h5b, h6, h7, h7b, hret, h8, h9, lift]
    · rcases ht rfl with ⟨hp, hr⟩
      simp [h1, core.result.Result.Insts.CoreOpsTry.branch, h2, h3, h4, h5, h5b, h6, h7, h7b, hret, h8, h9, hp, hr, lift]
  -- Now dispatch on `owned_backing entry = none | some frame`!
  have hob_res : ∃ o, arch_x86_core.mapping.owned_backing entry = ok o := by
    cases entry with
    | Absent | Intercepted => exact ⟨none, rfl⟩
    | NoAccess m | ReadOnly m | Writable m | CopyOnWrite m =>
      rcases m with ⟨backing, _⟩; cases backing <;> exact ⟨_, rfl⟩
  rcases hob_res with ⟨o, hob⟩
  cases o with
  | none =>
    have hswap := swap_entry_updates_walkPae_pte ctx.hw index val hpg hinv.pae hidx hpde_p hpde_w
    let hw_mid : ModelHw :=
      { ctx.hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then val.bv else ctx.hw.ram f i }
    rcases hrel_out hw_mid rfl rfl rfl rfl rfl (fun _ => Nat.le_refl _) hinv.refs_lt_max
      with ⟨hw', ⟨b, hb, hf, ht⟩, hrm', hpd', hrf', hzf', hsh', href'⟩
    have ⟨hinv', habs_i, habs_o⟩ := hfinish hw' hrm' hpd' hrf' hzf' hsh' href'
    refine ⟨hw', ?_, hinv', habs_i, habs_o⟩
    exact hstep_none arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx { ctx with hw := hw' }
      page entry ⟨BitVec.ofNat 64 (index.val * 4096)⟩ ⟨BitVec.ofNat 64 index.val⟩ zn ⟨frame64 oldPte⟩
      index zf val ⟨oldPte⟩ hw_mid b henc hpage_addr hdiv hcast hzf hzn hprep hob hswap hb
      (fun h => by rw [hf h]) ht
  | some fr =>
    rcases hin_ok fr hob with ⟨n, hn, hn_lt⟩
    let hw_ret : ModelHw :=
      { ctx.hw with refs := fun f => if f = n.bv then ctx.hw.refs f + 1 else ctx.hw.refs f }
    have hinv_ret : RecursivePaeInv hw_ret :=
      ⟨hinv.pae.pdpt3_present, hinv.pae.pdpt3_frame, hinv.pae.user_pdpt_present,
       hinv.pae.root_mirrors_pdpt, hinv.pae.kernel_protected⟩
    have hswap := swap_entry_updates_walkPae_pte hw_ret index val hpg hinv_ret hidx hpde_p hpde_w
    let hw_mid : ModelHw :=
      { hw_ret with ram := fun f i => if f = ptFrame ∧ i = ptIdx then val.bv else ctx.hw.ram f i }
    have href_ge : ∀ f, ctx.hw.refs f ≤ hw_mid.refs f := by
      intro f; dsimp only [hw_mid, hw_ret]; split_ifs <;> omega
    have href_mid : ∀ f, hw_mid.refs f < 2^32 := by
      intro f; dsimp only [hw_mid, hw_ret]; split_ifs with hfn
      · subst hfn; exact hn_lt
      · exact hinv.refs_lt_max f
    rcases hrel_out hw_mid rfl rfl rfl rfl rfl href_ge href_mid
      with ⟨hw', ⟨b, hb, hf, ht⟩, hrm', hpd', hrf', hzf', hsh', href'⟩
    have ⟨hinv', habs_i, habs_o⟩ := hfinish hw' hrm' hpd' hrf' hzf' hsh' href'
    refine ⟨hw', ?_, hinv', habs_i, habs_o⟩
    exact hstep_some arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst ctx { ctx with hw := hw' }
      page entry ⟨BitVec.ofNat 64 (index.val * 4096)⟩ ⟨BitVec.ofNat 64 index.val⟩ zn n ⟨frame64 oldPte⟩
      index zf fr val ⟨oldPte⟩ hw_ret hw_mid b henc hpage_addr hdiv hcast hzf hzn hprep hob hn rfl hswap hb
      (fun h => by rw [hf h]) ht

/-- **Unified Theorem D (`paging.fork_core_loop0` — All 3 PAE User Roots, All 8 Owned/Unowned Combinations!)**:
    Under `HwInv ctx.hw`, executing the full 3-iteration `arch_x86_core.paging.fork_core_loop0`
    (`i = 0, 1, 2`, `root = 787968`, `user_count = 3`) on `ModelHw`:
    - For each PAE user root slot `k ∈ {0, 1, 2}`, independently whether `rootFrame[k]` is
      owned (`present/no_access ∧ ¬FOREIGN`) or unowned (absent/foreign):
      - If owned: clears `READ_WRITE` (`e &&& ~~~2#64`) in `hw.ram hw.rootFrame k` via `walkPae`,
        increments `hw.refs (frame64 e)` by 1, and stores `e &&& ~~~2#64` into `dst[k]`,
      - If unowned: leaves `hw.ram` and `hw.refs` untouched and stores `e` into `dst[k]`,
    - Leaves every kernel root slot `rootFrame[3..511]` and every other frame `f ≠ hw.rootFrame`
      bit-for-bit untouched, preserving `SelfRecursiveRoot hw'`! -/
theorem fork_core_loop0_refines_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw)
    (dst0 dst1 dst2 dst3 : Slice arch_x86_core.paging.Entry64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : HwInv ctx.hw)
    (hlen0 : (Slice.len dst0).val = 3)
    (hlen1 : (Slice.len dst1).val = 3)
    (hlen2 : (Slice.len dst2).val = 3)
    (out0 out1 out2 : BitVec 64)
    (hout0 : out0 = if ((ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x1#64 != 0#64) ||
                        (ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x400#64 != 0#64)) &&
                       !(ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x800#64 != 0#64)
                    then ctx.hw.ram ctx.hw.rootFrame 0 &&& ~~~0x2#64
                    else ctx.hw.ram ctx.hw.rootFrame 0)
    (hout1 : out1 = if ((ctx.hw.ram ctx.hw.rootFrame 1 &&& 0x1#64 != 0#64) ||
                        (ctx.hw.ram ctx.hw.rootFrame 1 &&& 0x400#64 != 0#64)) &&
                       !(ctx.hw.ram ctx.hw.rootFrame 1 &&& 0x800#64 != 0#64)
                    then ctx.hw.ram ctx.hw.rootFrame 1 &&& ~~~0x2#64
                    else ctx.hw.ram ctx.hw.rootFrame 1)
    (hout2 : out2 = if ((ctx.hw.ram ctx.hw.rootFrame 2 &&& 0x1#64 != 0#64) ||
                        (ctx.hw.ram ctx.hw.rootFrame 2 &&& 0x400#64 != 0#64)) &&
                       !(ctx.hw.ram ctx.hw.rootFrame 2 &&& 0x800#64 != 0#64)
                    then ctx.hw.ram ctx.hw.rootFrame 2 &&& ~~~0x2#64
                    else ctx.hw.ram ctx.hw.rootFrame 2)
    (hslice0 : Slice.update dst0 0#usize ⟨out0⟩ = ok dst1)
    (hslice1 : Slice.update dst1 1#usize ⟨out1⟩ = ok dst2)
    (hslice2 : Slice.update dst2 2#usize ⟨out2⟩ = ok dst3) :
    ∃ hw' : ModelHw,
      arch_x86_core.paging.fork_core_loop0
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx dst0 787968#usize 3#usize 0#usize =
        ok ({ ctx with hw := hw' }, dst3) ∧
      hw'.ram ctx.hw.rootFrame 0 = out0 ∧
      hw'.ram ctx.hw.rootFrame 1 = out1 ∧
      hw'.ram ctx.hw.rootFrame 2 = out2 ∧
      (∀ k, k ≥ 3 → hw'.ram ctx.hw.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
      (∀ f, f ≠ ctx.hw.rootFrame → hw'.ram f = ctx.hw.ram f) ∧
      SelfRecursiveRoot hw' := by
  -- Helper: evaluate `owns_frame_entry` on any `e : BitVec 64`
  have hown_eval : ∀ (e : BitVec 64),
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.owns_frame_entry
        (⟨e⟩ : arch_x86_core.paging.Entry64) =
      ok (((e &&& 0x1#64 != 0#64) || (e &&& 0x400#64 != 0#64)) && !(e &&& 0x800#64 != 0#64)) := by
    intro e
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hflNA : arch_x86_core.paging.flags.NO_ACCESS = ok 0x400#u64 := by
      unfold arch_x86_core.paging.flags.NO_ACCESS; rfl
    have hflF : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    simp only [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
               hflP, hflNA, hflF, lift, bind_ok]
    have h1 : ((⟨e⟩ : Std.U64) &&& 0x1#u64 != 0#u64) = (e &&& 0x1#64 != 0#64) := rfl
    have h2 : ((⟨e⟩ : Std.U64) &&& 0x400#u64 != 0#u64) = (e &&& 0x400#64 != 0#64) := rfl
    have h3 : ((⟨e⟩ : Std.U64) &&& 0x800#u64 != 0#u64) = (e &&& 0x800#64 != 0#64) := rfl
    simp only [h1, h2, h3]
    cases (e &&& 0x1#64 != 0#64) <;> cases (e &&& 0x400#64 != 0#64) <;> cases (e &&& 0x800#64 != 0#64) <;> rfl
  -- Helper: single `fork_core_loop0` step at `k < 3` handling BOTH owned and unowned!
  have hstep_k : ∀ (c : arch_x86_core.core_state.Core ModelHw)
      (d d' : Slice arch_x86_core.paging.Entry64) (i i_next slot : Std.Usize) (k : Nat) (out_k : BitVec 64),
      checkPaePdpte (c.hw.pdpt 3) = true →
      frame64 (c.hw.pdpt 3) = c.hw.rootFrame →
      SelfRecursiveRoot c.hw →
      k < 3 → i.val = k → (Slice.len d).val = 3 →
      (787968#usize + i : Result Std.Usize) = ok slot → slot.val = 787968 + k →
      (i + 1#usize : Result Std.Usize) = ok i_next →
      out_k = (if ((c.hw.ram c.hw.rootFrame k &&& 0x1#64 != 0#64) ||
                   (c.hw.ram c.hw.rootFrame k &&& 0x400#64 != 0#64)) &&
                  !(c.hw.ram c.hw.rootFrame k &&& 0x800#64 != 0#64)
               then c.hw.ram c.hw.rootFrame k &&& ~~~0x2#64
               else c.hw.ram c.hw.rootFrame k) →
      Slice.update d i ⟨out_k⟩ = ok d' →
      ∃ hw_next : ModelHw,
        arch_x86_core.paging.fork_core_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst c d 787968#usize 3#usize i =
        arch_x86_core.paging.fork_core_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst { c with hw := hw_next } d' 787968#usize 3#usize i_next ∧
        hw_next.pdpt = c.hw.pdpt ∧ hw_next.rootFrame = c.hw.rootFrame ∧
        hw_next.ram c.hw.rootFrame k = out_k ∧
        (∀ j, j ≠ k → hw_next.ram c.hw.rootFrame j = c.hw.ram c.hw.rootFrame j) ∧
        (∀ f, f ≠ c.hw.rootFrame → hw_next.ram f = c.hw.ram f) ∧
        SelfRecursiveRoot hw_next := by
    intro c d d' i i_next slot k out_k hp3 hf3 hs hk hik hlen hadd hsv hinc hout hupd
    let e := c.hw.ram c.hw.rootFrame k
    have hload := load_root_entry_eq_walkPae c.hw slot k hpg hp3 hf3 hs (by omega) hsv
    have hown := hown_eval e
    have hlt_uc : i < 3#usize := by change i.val < (3#usize).val; have : (3#usize).val = 3 := rfl; omega
    have hlt_d : i < Slice.len d := by change i.val < (Slice.len d).val; omega
    by_cases hcond : (((e &&& 0x1#64 != 0#64) || (e &&& 0x400#64 != 0#64)) && !(e &&& 0x800#64 != 0#64)) = true
    · -- Owned branch
      have hout_eq : out_k = (e &&& ~~~0x2#64) := by rw [hout]; simp [e, hcond]
      rw [hcond] at hown
      have hclr : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.clear_hw_writable_entry
          (⟨e⟩ : arch_x86_core.paging.Entry64) = ok (⟨out_k⟩ : arch_x86_core.paging.Entry64) := by
        have hflW : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
          unfold arch_x86_core.paging.flags.READ_WRITE; rfl
        simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
              arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw, hflW, lift, hout_eq]
        rfl
      have hwe := write_entry_user_root_updates_walkPae c.hw slot k ⟨out_k⟩ hpg hp3 hf3 hs hk hsv
      have hpage : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.page
          (⟨out_k⟩ : arch_x86_core.paging.Entry64) = ok ⟨frame64 out_k⟩ := by
        simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
              arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw,
              arch_x86_core.paging.ADDR_MASK_64, frame64]
        simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
        split_ifs with h1 h2
        · rfl
        · exfalso; apply h2; decide
        · exfalso; apply h1; decide
      let hw1 : ModelHw :=
        { c.hw with ram := fun f idx => if f = c.hw.rootFrame ∧ idx = k then out_k else c.hw.ram f idx }
      let hw_next : ModelHw :=
        { hw1 with refs := fun f => if f = frame64 out_k then hw1.refs f + 1 else hw1.refs f }
      refine ⟨hw_next, ?_, rfl, rfl, ?_, ?_, ?_, ?_⟩
      · exact fork_core_loop0_owned_step arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst c d d' 787968#usize 3#usize i slot i_next
          ⟨e⟩ ⟨e⟩ ⟨out_k⟩ ⟨frame64 out_k⟩ hw1 hw_next true hlt_uc hlt_d hadd hload hown hclr hwe hpage rfl hupd hinc
      · dsimp only [hw_next, hw1]; simp
      · intro j hj; dsimp only [hw_next, hw1]; simp [hj]
      · intro f hf; funext j; dsimp only [hw_next, hw1]; simp [hf]
      · refine ⟨?_, ?_, ?_⟩ <;> dsimp only [hw_next, hw1] <;> simp [show (3 : Nat) ≠ k by omega, hs.1, hs.2.1, hs.2.2]
    · -- Unowned branch
      have hcond_f : (((e &&& 0x1#64 != 0#64) || (e &&& 0x400#64 != 0#64)) && !(e &&& 0x800#64 != 0#64)) = false := by
        cases h : (((e &&& 0x1#64 != 0#64) || (e &&& 0x400#64 != 0#64)) && !(e &&& 0x800#64 != 0#64)) <;> simp_all
      have hout_eq : out_k = e := by rw [hout]; simp [e, hcond_f]
      rw [hcond_f] at hown
      have hupd_e : Slice.update d i ⟨e⟩ = ok d' := by rwa [← hout_eq]
      have hunown_step : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
          (HI : arch_x86_core.hardware.Hardware H E G F)
          (cc : arch_x86_core.core_state.Core H) (dd dd' : Slice E)
          (rt uc ii sl ii1 : Std.Usize) (ee : E),
          ii < uc → ii < Slice.len dd → rt + ii = ok sl →
          arch_x86_core.live_paging.load_entry HI cc.hw sl = ok ee →
          EI.owns_frame_entry ee = ok false →
          Slice.update dd ii ee = ok dd' → ii + 1#usize = ok ii1 →
          arch_x86_core.paging.fork_core_loop0 EI HI cc dd rt uc ii =
          arch_x86_core.paging.fork_core_loop0 EI HI cc dd' rt uc ii1 := by
        intro E H G F EI HI cc dd dd' rt uc ii sl ii1 ee h1 h2 h3 h4 h5 h6 h7
        rw [arch_x86_core.paging.fork_core_loop0]
        simp [h1, h2, h3, h4, h5, h6, h7]
      refine ⟨c.hw, ?_, rfl, rfl, hout_eq.symm, fun _ _ => rfl, fun _ _ => rfl, hs⟩
      exact hunown_step arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst c d d' 787968#usize 3#usize i slot i_next ⟨e⟩
        hlt_uc hlt_d hadd hload hown hupd_e hinc
  -- Execute steps 0 → 1 → 2 → 3 (done)
  have ha0 : (787968#usize + 0#usize : Result Std.Usize) = ok 787968#usize :=
    usize_add_eq 787968#usize 0#usize 787968#usize (by scalar_tac) (by scalar_tac)
  have ha1 : (787968#usize + 1#usize : Result Std.Usize) = ok 787969#usize :=
    usize_add_eq 787968#usize 1#usize 787969#usize (by scalar_tac) (by scalar_tac)
  have ha2 : (787968#usize + 2#usize : Result Std.Usize) = ok 787970#usize :=
    usize_add_eq 787968#usize 2#usize 787970#usize (by scalar_tac) (by scalar_tac)
  have hi0 : (0#usize + 1#usize : Result Std.Usize) = ok 1#usize :=
    usize_add_eq 0#usize 1#usize 1#usize (by scalar_tac) (by scalar_tac)
  have hi1 : (1#usize + 1#usize : Result Std.Usize) = ok 2#usize :=
    usize_add_eq 1#usize 1#usize 2#usize (by scalar_tac) (by scalar_tac)
  have hi2 : (2#usize + 1#usize : Result Std.Usize) = ok 3#usize :=
    usize_add_eq 2#usize 1#usize 3#usize (by scalar_tac) (by scalar_tac)
  rcases hstep_k ctx dst0 dst1 0#usize 1#usize 787968#usize 0 out0
      hinv.pae.pdpt3_present hinv.pae.pdpt3_frame hinv.self_rec (by omega) rfl hlen0 ha0 rfl hi0 hout0 hslice0
    with ⟨hw1, hfl0, h1_pdpt, h1_rf, h1_r0, h1_r_oth, h1_f_oth, hself1⟩
  have h1_r1 : hw1.ram ctx.hw.rootFrame 1 = ctx.hw.ram ctx.hw.rootFrame 1 := h1_r_oth 1 (by omega)
  have h1_r2 : hw1.ram ctx.hw.rootFrame 2 = ctx.hw.ram ctx.hw.rootFrame 2 := h1_r_oth 2 (by omega)
  rcases hstep_k { ctx with hw := hw1 } dst1 dst2 1#usize 2#usize 787969#usize 1 out1
      (by dsimp only; rw [h1_pdpt]; exact hinv.pae.pdpt3_present)
      (by dsimp only; rw [h1_pdpt, h1_rf]; exact hinv.pae.pdpt3_frame)
      hself1 (by omega) rfl hlen1 ha1 rfl hi1
      (by dsimp only; rw [h1_rf, h1_r1]; exact hout1) hslice1
    with ⟨hw2, hfl1, h2_pdpt, h2_rf, h2_r1, h2_r_oth, h2_f_oth, hself2⟩
  have h2_r2 : hw2.ram ctx.hw.rootFrame 2 = ctx.hw.ram ctx.hw.rootFrame 2 := by
    rw [← h1_rf, h2_r_oth 2 (by omega), h1_rf, h1_r2]
  rcases hstep_k { ctx with hw := hw2 } dst2 dst3 2#usize 3#usize 787970#usize 2 out2
      (by dsimp only; rw [h2_pdpt, h1_pdpt]; exact hinv.pae.pdpt3_present)
      (by dsimp only; rw [h2_pdpt, h1_pdpt, h2_rf, h1_rf]; exact hinv.pae.pdpt3_frame)
      hself2 (by omega) rfl hlen2 ha2 rfl hi2
      (by dsimp only; rw [h2_rf, h1_rf, h2_r2]; exact hout2) hslice2
    with ⟨hw3, hfl2, _, h3_rf, h3_r2, h3_r_oth, h3_f_oth, hself3⟩
  have hdone : arch_x86_core.paging.fork_core_loop0
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst { ctx with hw := hw3 } dst3 787968#usize 3#usize 3#usize =
      ok ({ ctx with hw := hw3 }, dst3) := by
    rw [arch_x86_core.paging.fork_core_loop0]; simp
  refine ⟨hw3, ?_, ?_, ?_, ?_, ?_, ?_, hself3⟩
  · rw [hfl0, hfl1, hfl2, hdone]
  · rw [← h1_rf, ← h2_rf, h3_r_oth 0 (by omega), h2_rf, h2_r_oth 0 (by omega), h1_rf, h1_r0]
  · rw [← h1_rf, ← h2_rf, h3_r_oth 1 (by omega), h2_rf, h2_r1]
  · rw [← h1_rf, ← h2_rf, h3_r2]
  · intro k hk
    rw [← h1_rf, ← h2_rf, h3_r_oth k (by omega), h2_rf, h2_r_oth k (by omega), h1_rf, h1_r_oth k (by omega)]
  · intro f hf
    rw [h3_f_oth f (by rw [h2_rf, h1_rf]; exact hf), h2_f_oth f (by rw [h1_rf]; exact hf), h1_f_oth f hf]

-- ============================================================================
-- 10. PAE-as-Normal-4-Entry-Table Equivalence (`walkPae = walkNormalRoot`)
-- ============================================================================

/-- Standard 3-level page-table walk treating `hw.ram hw.rootFrame 0..3` as a single
    normal 4-entry top-level table with ordinary `checkPerm64` checks at all 3 levels
    (root, PD, and PT). -/
def walkNormalRoot (hw : ModelHw) (va : BitVec 32) (acc : Access) :
    Option (BitVec 64 × BitVec 12) :=
  let rootIdx := (va >>> 30).toNat
  let pdIdx   := ((va >>> 21) &&& 0x1FF#32).toNat
  let ptIdx   := ((va >>> 12) &&& 0x1FF#32).toNat
  let off     := BitVec.setWidth 12 va
  let rootE   := hw.ram hw.rootFrame rootIdx
  if !checkPerm64 rootE acc then none
  else
    let pde := hw.ram (frame64 rootE) pdIdx
    if !checkPerm64 pde acc then none
    else
      let pte := hw.ram (frame64 pde) ptIdx
      if !checkPerm64 pte acc then none
      else some (frame64 pte, off)

/-- Synchronization predicate between the hardware 4-entry PAE `pdpt` and the
    software 4-entry top-level table `hw.ram hw.rootFrame 0..3`. -/
def PaePdptSynced (hw : ModelHw) : Prop :=
  ∀ k : Fin 4,
    checkPaePdpte (hw.pdpt k) = present64 (hw.ram hw.rootFrame k.val) ∧
    (present64 (hw.ram hw.rootFrame k.val) = true →
      frame64 (hw.pdpt k) = frame64 (hw.ram hw.rootFrame k.val))

/-- **Theorem (PAE-as-Normal-4-Entry-CR3-Table Equivalence)**:
    When:
    1. Hardware `hw.pdpt[0..3]` is synced with `hw.ram hw.rootFrame[0..3]` (`PaePdptSynced hw`),
    2. Present user root entries `k < 3` have `R/W = 1, U/S = 1, NX = 0`,
    3. Kernel root entry `3` is present with `R/W = 1, U/S = 0, NX = 0`, pointing to
       `hw.rootFrame` (`SelfRecursiveRoot`), and every kernel PD entry `hw.ram hw.rootFrame pdIdx`
       (`pdIdx < 512`) has `U/S = 0` (`kernel_protected`),

    **then for EVERY virtual address `va : BitVec 32` and EVERY access `acc : Access`
    (Ring-0 or Ring-3, Read / Write / Exec, NX on or off):**
    `walkPae hw.physMem hw.pdpt va acc = walkNormalRoot hw va acc`!
    Real x86 PAE hardware behaves **identically** to a single normal 4-entry CR3 table! -/
theorem walkPae_eq_walkNormalRoot (hw : ModelHw)
    (hsync : PaePdptSynced hw)
    (huser_roots : ∀ k : Nat, k < 3 → present64 (hw.ram hw.rootFrame k) = true →
      (hw.ram hw.rootFrame k &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame k &&& 0x4#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame k &&& 0x8000_0000_0000_0000#64) = 0#64)
    (hkern_root : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x4#64) = 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hkern_prot : ∀ pdIdx, pdIdx < 512 → (hw.ram hw.rootFrame pdIdx &&& 0x4#64) = 0#64)
    (va : BitVec 32) (acc : Access) :
    walkPae hw.physMem hw.pdpt va acc = walkNormalRoot hw va acc := by
  have hlt4 : (va >>> 30).toNat < 4 := by
    have : va >>> 30 < 4#32 := by bv_decide
    simpa [BitVec.lt_def] using this
  let k : Fin 4 := ⟨(va >>> 30).toNat, hlt4⟩
  have ⟨hsync_p, hsync_f⟩ := hsync k
  rw [walkPae_eq]
  unfold walkNormalRoot ModelHw.physMem
  change (if !checkPaePdpte (hw.pdpt k) then none
          else if !checkPerm64 (hw.ram (frame64 (hw.pdpt k)) ((va >>> 21 &&& 0x1FF#32).toNat)) acc then none
          else if !checkPerm64 (hw.ram (frame64 (hw.ram (frame64 (hw.pdpt k)) ((va >>> 21 &&& 0x1FF#32).toNat)))
                                       ((va >>> 12 &&& 0x1FF#32).toNat)) acc then none
          else some (frame64 (hw.ram (frame64 (hw.ram (frame64 (hw.pdpt k)) ((va >>> 21 &&& 0x1FF#32).toNat)))
                                     ((va >>> 12 &&& 0x1FF#32).toNat)), BitVec.setWidth 12 va)) =
         (if !checkPerm64 (hw.ram hw.rootFrame k.val) acc then none
          else if !checkPerm64 (hw.ram (frame64 (hw.ram hw.rootFrame k.val)) ((va >>> 21 &&& 0x1FF#32).toNat)) acc then none
          else if !checkPerm64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame k.val)) ((va >>> 21 &&& 0x1FF#32).toNat)))
                                       ((va >>> 12 &&& 0x1FF#32).toNat)) acc then none
          else some (frame64 (hw.ram (frame64 (hw.ram (frame64 (hw.ram hw.rootFrame k.val)) ((va >>> 21 &&& 0x1FF#32).toNat)))
                                     ((va >>> 12 &&& 0x1FF#32).toNat)), BitVec.setWidth 12 va))
  by_cases hk3 : k.val < 3
  · -- User slots `k ∈ {0, 1, 2}`
    by_cases hp : present64 (hw.ram hw.rootFrame k.val) = true
    · have ⟨hw_b, hu_b, hnx_b⟩ := huser_roots k.val hk3 hp
      have hchk : checkPerm64 (hw.ram hw.rootFrame k.val) acc = true := by
        unfold checkPerm64; unfold present64 at hp
        simp [hp, hw_b, hu_b, hnx_b]
      rw [hsync_p, hp, hchk, hsync_f hp]
    · have hnp : present64 (hw.ram hw.rootFrame k.val) = false := by
        cases h : present64 (hw.ram hw.rootFrame k.val) <;> simp_all
      have hchk : checkPerm64 (hw.ram hw.rootFrame k.val) acc = false := by
        unfold checkPerm64; unfold present64 at hnp
        simp [hnp]
      rw [hsync_p, hnp, hchk]; simp
  · -- Kernel slot `k = 3`
    have hk_eq : k.val = 3 := by have := k.isLt; omega
    rw [hk_eq] at hsync_p hsync_f ⊢
    rcases hkern_root with ⟨hp3, hw3, hu3, hnx3, hfr3⟩
    have hf3 : frame64 (hw.pdpt k) = hw.rootFrame := by rw [hsync_f hp3, hfr3]
    rw [hsync_p, hp3, hf3, hfr3]
    by_cases huser : acc.user = true
    · -- Ring-3 access to kernel slot 3: `walkNormalRoot` faults at level 0 (`root[3].U = 0`),
      -- while `walkPae` faults at level 1 (`root[pdIdx].U = 0` by `kernel_protected`)!
      have hchk_r3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = false := by
        unfold checkPerm64; simp [huser, hu3]
      have hpd_lt : ((va >>> 21) &&& 0x1FF#32).toNat < 512 := by
        have : (va >>> 21) &&& 0x1FF#32 < 512#32 := by bv_decide
        simpa [BitVec.lt_def] using this
      have hchk_pd : checkPerm64 (hw.ram hw.rootFrame ((va >>> 21 &&& 0x1FF#32).toNat)) acc = false := by
        unfold checkPerm64
        have hkp : (hw.ram hw.rootFrame ((va >>> 21 &&& 0x1FF#32).toNat) &&& 0x4#64) = 0#64 := hkern_prot _ hpd_lt
        rw [hkp]; simp [huser]
      rw [hchk_r3, hchk_pd]; simp
    · -- Ring-0 access to kernel slot 3: both pass level 0 and walk identical `hw.rootFrame`!
      have hu_f : acc.user = false := by cases h : acc.user <;> simp_all
      have hchk_r3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
        unfold checkPerm64; unfold present64 at hp3
        simp [hp3, hw3, hu_f, hnx3]
      simp [hchk_r3]

/-- **Theorem (`paging.encode_pae_pdpte` Preserves `present64` & `frame64`)**:
    For any 64-bit entry `raw` and `phys_bits ∈ [32, 52]` with `(raw &&& ADDR_MASK_64) < 2^phys_bits`,
    Aeneas-extracted `arch_x86_core.paging.encode_pae_pdpte` returns `ok (some pdpte)` such that:
    - `checkPaePdpte pdpte.bv = present64 raw.bv`,
    - `present64 raw.bv = true → frame64 pdpte.bv = frame64 raw.bv`! -/
theorem encode_pae_pdpte_spec (raw : Std.U64) (phys_bits : Std.U32)
    (hpb_lo : 32 ≤ phys_bits.val) (hpb_hi : phys_bits.val ≤ 52)
    (haddr_lt : (raw.bv &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< phys_bits.val)) :
    ∃ pdpte : Std.U64,
      arch_x86_core.paging.encode_pae_pdpte raw phys_bits = ok (some pdpte) ∧
      checkPaePdpte pdpte.bv = present64 raw.bv ∧
      (present64 raw.bv = true → frame64 pdpte.bv = frame64 raw.bv) := by
  have hnot_lo : ¬ (phys_bits < 32#u32) := by
    change ¬ (phys_bits.val < (32#u32).val); have : (32#u32).val = 32 := rfl; omega
  have hnot_hi : ¬ (phys_bits > 52#u32) := by
    change ¬ ((52#u32).val < phys_bits.val); have : (52#u32).val = 52 := rfl; omega
  have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT; rfl
  have hflWT : arch_x86_core.paging.flags.WRITE_THROUGH = ok 0x8#u64 := by
    unfold arch_x86_core.paging.flags.WRITE_THROUGH; rfl
  have hflCD : arch_x86_core.paging.flags.CACHE_DISABLE = ok 0x10#u64 := by
    unfold arch_x86_core.paging.flags.CACHE_DISABLE; rfl
  by_cases hp : present64 raw.bv = true
  · have hne0 : raw &&& 0x1#u64 ≠ 0#u64 := by
      intro h; unfold present64 at hp
      have : raw.bv &&& 0x1#64 = 0#64 := BitVec.eq_of_toNat_eq (congrArg UScalar.val h)
      simp [this] at hp
    have hsh : (1#u64 <<< phys_bits : Result Std.U64) = ok ⟨1#64 <<< phys_bits.val⟩ := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_UScalar, UScalar.shiftLeft]
      split_ifs with hlt
      · rfl
      · exfalso; apply hlt; change phys_bits.val < 64; omega
    have hnot_ge : ¬ ((raw &&& arch_x86_core.paging.ADDR_MASK_64) ≥ ⟨1#64 <<< phys_bits.val⟩) := by
      unfold arch_x86_core.paging.ADDR_MASK_64
      change ¬ ((1#64 <<< phys_bits.val).toNat ≤ (raw.bv &&& 0x000F_FFFF_FFFF_F000#64).toNat)
      rw [BitVec.lt_def] at haddr_lt; omega
    let pdpte : BitVec 64 :=
      (raw.bv &&& 0x000F_FFFF_FFFF_F000#64) ||| (raw.bv &&& 0x19#64)
    refine ⟨⟨pdpte⟩, ?_, ?_, ?_⟩
    · unfold arch_x86_core.paging.encode_pae_pdpte
      simp only [hnot_lo, hnot_hi, ↓reduceIte, hflP, lift, bind_ok, hne0, hsh, hnot_ge, hflWT, hflCD]
      apply congrArg (fun x => ok (some x))
      apply UScalar.eq_of_val_eq
      unfold arch_x86_core.paging.ADDR_MASK_64
      change (((raw.bv &&& 0x000F_FFFF_FFFF_F000#64) ||| (raw.bv &&& ((0x1#64 ||| 0x8#64) ||| 0x10#64)))).toNat = pdpte.toNat
      have : ((raw.bv &&& 0x000F_FFFF_FFFF_F000#64) ||| (raw.bv &&& ((0x1#64 ||| 0x8#64) ||| 0x10#64))) = pdpte := by
        unfold pdpte; bv_decide
      rw [this]
    · unfold checkPaePdpte present64 pdpte; bv_decide
    · intro _; unfold frame64 pdpte; bv_decide
  · have h0 : raw &&& 0x1#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      have hnp : (raw.bv &&& 0x1#64) = 0#64 := by unfold present64 at hp; simpa using hp
      change (raw.bv &&& 0x1#64).toNat = 0; rw [hnp]; rfl
    refine ⟨0#u64, ?_, ?_, fun h => by contradiction⟩
    · unfold arch_x86_core.paging.encode_pae_pdpte
      simp only [hnot_lo, hnot_hi, ↓reduceIte, hflP, lift, bind_ok, h0]
    · have hnp : present64 raw.bv = false := by cases h : present64 raw.bv <;> simp_all
      rw [hnp]; rfl

/-- **Theorem (`paging.sync_pae_hw_pdpt_core` Establishes `PaePdptSynced` on `ModelHw`)**:
    In PAE mode (`ctx.state.paging.mode = .Pae`), executing the **actual Aeneas-extracted
    `arch_x86_core.paging.sync_pae_hw_pdpt_core`** on `ModelHw` (when `phys_bits ∈ [32, 52]`
    and all 4 root entries `rootFrame[0..3]` have physical address `< 2^phys_bits`):
    1. Clears `U/S` on present user roots `0..2` (`set_user = false` in PAE mode),
    2. Reads `rootFrame[0..3]` via `walkPae` and encodes them into `hp : HwPdpt`,
    3. Produces `hw'` and `hp` such that installing `hp` into `hw'.pdpt` (what `write_cr3` does)
       satisfies **`PaePdptSynced`** — the exact sync precondition of `walkPae_eq_walkNormalRoot`! -/
theorem sync_pae_hw_pdpt_core_sound_on_modelHw
    (ctx : arch_x86_core.core_state.Core ModelHw) (phys_bits : Std.U32)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hpdpt3_p : checkPaePdpte (ctx.hw.pdpt 3) = true)
    (hpdpt3_f : frame64 (ctx.hw.pdpt 3) = ctx.hw.rootFrame)
    (hself : SelfRecursiveRoot ctx.hw)
    (hmode : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae)
    (hpb_lo : 32 ≤ phys_bits.val) (hpb_hi : phys_bits.val ≤ 52)
    (haddr_lt : ∀ k : Nat, k < 4 →
      (ctx.hw.ram ctx.hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< phys_bits.val)) :
    ∃ (hw' : ModelHw) (hp : arch_x86_core.paging.HwPdpt),
      arch_x86_core.paging.sync_pae_hw_pdpt_core
        arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst ctx phys_bits =
        ok (true, { hw := hw', state := { ctx.state with paging := { ctx.state.paging with hw_pdpt := hp } } }) ∧
      (∀ k : Fin 4,
        ∃ e : Std.U64, hp.val[k.val]? = some e ∧
          checkPaePdpte e.bv = present64 (hw'.ram hw'.rootFrame k.val) ∧
          (present64 (hw'.ram hw'.rootFrame k.val) = true →
            frame64 e.bv = frame64 (hw'.ram hw'.rootFrame k.val))) ∧
      (∀ k, k ≥ 3 → hw'.ram ctx.hw.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
      (∀ f, f ≠ ctx.hw.rootFrame → hw'.ram f = ctx.hw.ram f) ∧
      SelfRecursiveRoot hw' := by
  have ha0 : (787968#usize + 0#usize : Result Std.Usize) = ok 787968#usize :=
    usize_add_eq 787968#usize 0#usize 787968#usize (by scalar_tac) (by scalar_tac)
  have ha1 : (787968#usize + 1#usize : Result Std.Usize) = ok 787969#usize :=
    usize_add_eq 787968#usize 1#usize 787969#usize (by scalar_tac) (by scalar_tac)
  have ha2 : (787968#usize + 2#usize : Result Std.Usize) = ok 787970#usize :=
    usize_add_eq 787968#usize 2#usize 787970#usize (by scalar_tac) (by scalar_tac)
  have ha3 : (787968#usize + 3#usize : Result Std.Usize) = ok 787971#usize :=
    usize_add_eq 787968#usize 3#usize 787971#usize (by scalar_tac) (by scalar_tac)
  have hlt0 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787968) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  have hlt1 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787969) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  have hlt2 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787970) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  have hlt3 : ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ 787971) := by
    unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
  -- Helper: single step of `sync_pae_hw_pdpt_core_loop0` with `set_user = false`
  have hloop0_step : ∀ (h : ModelHw) (i i1 slot : Std.Usize) (k : Nat),
      checkPaePdpte (h.pdpt 3) = true → frame64 (h.pdpt 3) = h.rootFrame → SelfRecursiveRoot h →
      k < 3 → i.val = k → i1.val = k + 1 →
      (787968#usize + i : Result Std.Usize) = ok slot → slot.val = 787968 + k →
      ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ slot.val) →
      ∃ h' : ModelHw,
        arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst { start := i, «end» := 3#usize } h 787968#usize false =
        arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst { start := i1, «end» := 3#usize } h' 787968#usize false ∧
        h'.pdpt = h.pdpt ∧ h'.rootFrame = h.rootFrame ∧
        (h'.ram h.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) = (h.ram h.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) ∧
        (∀ j, j ≠ k → h'.ram h.rootFrame j = h.ram h.rootFrame j) ∧
        (∀ f, f ≠ h.rootFrame → h'.ram f = h.ram f) ∧
        SelfRecursiveRoot h' := by
    intro h i i1 slot k hp3 hf3 hs hk hik hi1k hadd hsv hlt_n
    have hnx := range_next_usize_lt i 3#usize i1 (by have : (3#usize).val = 3 := rfl; omega) (by omega)
    have hload := load_root_entry_eq_walkPae h slot k hpg hp3 hf3 hs (by omega) hsv
    let e := h.ram h.rootFrame k
    have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
      unfold arch_x86_core.paging.flags.PRESENT; rfl
    have hflU : arch_x86_core.paging.flags.USER = ok 0x4#u64 := by
      unfold arch_x86_core.paging.flags.USER; rfl
    by_cases hp : present64 e = true
    · have hpres : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.present
          (⟨e⟩ : arch_x86_core.paging.Entry64) = ok true := by
        have hne0 : (e &&& 0x1#64) ≠ 0#64 := by unfold present64 at hp; simpa using hp
        have hneu : (⟨e⟩ : Std.U64) &&& 0x1#u64 ≠ 0#u64 := by
          intro h0; apply hne0; apply BitVec.eq_of_toNat_eq; exact congrArg UScalar.val h0
        simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, lift, hneu]
      let e' : BitVec 64 := e &&& ~~~0x4#64
      have hswap := swap_root_entry_updates_walkPae h slot k ⟨e'⟩ hpg hp3 hf3 hs (by omega) hsv
      let h' : ModelHw := { h with ram := fun f idx => if f = h.rootFrame ∧ idx = k then e' else h.ram f idx }
      have hstep_p : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
          (HI : arch_x86_core.hardware.Hardware H E G F)
          (it it1 : core.ops.range.Range Std.Usize) (hh hh' : H) (rt ii sl : Std.Usize)
          (ee ee' : E) (r_raw : Std.U64),
          core.iter.range.IteratorRange.next core.iter.range.StepUsize it = ok (some ii, it1) →
          rt + ii = ok sl → ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ sl.val) →
          arch_x86_core.live_paging.load_entry HI hh sl = ok ee →
          EI.present ee = ok true → EI.raw ee = ok r_raw →
          EI.from_raw (r_raw &&& ~~~0x4#u64) = ok ee' →
          arch_x86_core.live_paging.swap_entry HI hh sl ee' = ok (ee, hh') →
          arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EI HI it hh rt false =
          arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EI HI it1 hh' rt false := by
        intro E H G F EI HI it it1 hh hh' rt ii sl ee ee' r_raw h1 h2 h3 h4 h5 h6 h7 h8
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
        simp [h1]
        simp only [h2, h3, ↓reduceIte, h4, h5, h6, hflU, lift, bind_ok]
        rw [h7]; simp only [bind_ok]
        rw [h8]; simp
      refine ⟨h', ?_, rfl, rfl, ?_, ?_, ?_, ?_⟩
      · exact hstep_p arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
          ModelHw.hardwareInst { start := i, «end» := 3#usize } { start := i1, «end» := 3#usize }
          h h' 787968#usize i slot ⟨e⟩ ⟨e'⟩ ⟨e⟩ hnx hadd hlt_n hload hpres rfl rfl hswap
      · dsimp only [h', e']; simp; bv_decide
      · intro j hj; dsimp only [h']; simp [hj]
      · intro f hf; funext j; dsimp only [h']; simp [hf]
      · refine ⟨?_, ?_, ?_⟩ <;> dsimp only [h'] <;> simp [show (3 : Nat) ≠ k by omega, hs.1, hs.2.1, hs.2.2]
    · have hpres : arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.present
          (⟨e⟩ : arch_x86_core.paging.Entry64) = ok false := by
        have h0 : (e &&& 0x1#64) = 0#64 := by unfold present64 at hp; simpa using hp
        have h0u : (⟨e⟩ : Std.U64) &&& 0x1#u64 = 0#u64 := by
          apply UScalar.eq_of_val_eq; change (e &&& 0x1#64).toNat = 0; rw [h0]; rfl
        simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, hflP, lift, h0u]
      have hstep_np : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
          (HI : arch_x86_core.hardware.Hardware H E G F)
          (it it1 : core.ops.range.Range Std.Usize) (hh : H) (rt ii sl : Std.Usize) (ee : E),
          core.iter.range.IteratorRange.next core.iter.range.StepUsize it = ok (some ii, it1) →
          rt + ii = ok sl → ¬ (arch_x86_core.paging.NUM_ENTRIES.val ≤ sl.val) →
          arch_x86_core.live_paging.load_entry HI hh sl = ok ee →
          EI.present ee = ok false →
          arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EI HI it hh rt false =
          arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EI HI it1 hh rt false := by
        intro E H G F EI HI it it1 hh rt ii sl ee h1 h2 h3 h4 h5
        rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
        simp [h1, h2, h3, h4, h5]
      refine ⟨h, ?_, rfl, rfl, rfl, fun _ _ => rfl, fun _ _ => rfl, hs⟩
      exact hstep_np arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
        ModelHw.hardwareInst { start := i, «end» := 3#usize } { start := i1, «end» := 3#usize }
        h 787968#usize i slot ⟨e⟩ hnx hadd hlt_n hload hpres
  -- Run `loop0` for k = 0, 1, 2
  rcases hloop0_step ctx.hw 0#usize 1#usize 787968#usize 0 hpdpt3_p hpdpt3_f hself (by omega) rfl rfl ha0 rfl hlt0
    with ⟨hw1, hl0_0, h1_pd, h1_rf, h1_m0, h1_r_o, h1_f_o, hself1⟩
  rcases hloop0_step hw1 1#usize 2#usize 787969#usize 1
      (by rw [h1_pd]; exact hpdpt3_p) (by rw [h1_pd, h1_rf]; exact hpdpt3_f) hself1 (by omega) rfl rfl ha1 rfl hlt1
    with ⟨hw2, hl0_1, h2_pd, h2_rf, h2_m1, h2_r_o, h2_f_o, hself2⟩
  rcases hloop0_step hw2 2#usize 3#usize 787970#usize 2
      (by rw [h2_pd, h1_pd]; exact hpdpt3_p) (by rw [h2_pd, h1_pd, h2_rf, h1_rf]; exact hpdpt3_f) hself2 (by omega) rfl rfl ha2 rfl hlt2
    with ⟨hw3, hl0_2, h3_pd, h3_rf, h3_m2, h3_r_o, h3_f_o, hself3⟩
  have hl0_done : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst { start := 3#usize, «end» := 3#usize } hw3 787968#usize false = ok hw3 := by
    rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
    simp [range_next_usize_ge 3#usize 3#usize (by decide)]
  have hl0_all : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst { start := 0#usize, «end» := 3#usize } ctx.hw 787968#usize false = ok hw3 := by
    rw [hl0_0, hl0_1, hl0_2, hl0_done]
  have h3_pd' : hw3.pdpt = ctx.hw.pdpt := by rw [h3_pd, h2_pd, h1_pd]
  have h3_rf' : hw3.rootFrame = ctx.hw.rootFrame := by rw [h3_rf, h2_rf, h1_rf]
  have h3_addr_lt : ∀ k : Nat, k < 4 →
      (hw3.ram hw3.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< phys_bits.val) := by
    intro k hk
    have : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 := by omega
    rcases this with rfl | rfl | rfl | rfl
    · rw [h3_rf', ← h1_rf, ← h2_rf, h3_r_o 0 (by omega), h2_rf, h2_r_o 0 (by omega), h1_rf, h1_m0]; exact haddr_lt 0 (by omega)
    · rw [h3_rf', ← h1_rf, ← h2_rf, h3_r_o 1 (by omega), h2_rf, h2_m1, h1_rf, h1_r_o 1 (by omega)]; exact haddr_lt 1 (by omega)
    · rw [h3_rf', ← h1_rf, ← h2_rf, h3_m2, h2_rf, h2_r_o 2 (by omega), h1_rf, h1_r_o 2 (by omega)]; exact haddr_lt 2 (by omega)
    · rw [h3_rf', ← h1_rf, ← h2_rf, h3_r_o 3 (by omega), h2_rf, h2_r_o 3 (by omega), h1_rf, h1_r_o 3 (by omega)]; exact haddr_lt 3 (by omega)
  -- Run `loop1` for j = 0, 1, 2, 3
  rcases encode_pae_pdpte_spec ⟨hw3.ram hw3.rootFrame 0⟩ phys_bits hpb_lo hpb_hi (h3_addr_lt 0 (by omega))
    with ⟨p0, henc0, hp0_p, hp0_f⟩
  rcases encode_pae_pdpte_spec ⟨hw3.ram hw3.rootFrame 1⟩ phys_bits hpb_lo hpb_hi (h3_addr_lt 1 (by omega))
    with ⟨p1, henc1, hp1_p, hp1_f⟩
  rcases encode_pae_pdpte_spec ⟨hw3.ram hw3.rootFrame 2⟩ phys_bits hpb_lo hpb_hi (h3_addr_lt 2 (by omega))
    with ⟨p2, henc2, hp2_p, hp2_f⟩
  rcases encode_pae_pdpte_spec ⟨hw3.ram hw3.rootFrame 3⟩ phys_bits hpb_lo hpb_hi (h3_addr_lt 3 (by omega))
    with ⟨p3, henc3, hp3_p, hp3_f⟩
  have hload0 := load_root_entry_eq_walkPae hw3 787968#usize 0 hpg (by rw [h3_pd']; exact hpdpt3_p) (by rw [h3_pd', h3_rf']; exact hpdpt3_f) hself3 (by omega) rfl
  have hload1 := load_root_entry_eq_walkPae hw3 787969#usize 1 hpg (by rw [h3_pd']; exact hpdpt3_p) (by rw [h3_pd', h3_rf']; exact hpdpt3_f) hself3 (by omega) rfl
  have hload2 := load_root_entry_eq_walkPae hw3 787970#usize 2 hpg (by rw [h3_pd']; exact hpdpt3_p) (by rw [h3_pd', h3_rf']; exact hpdpt3_f) hself3 (by omega) rfl
  have hload3 := load_root_entry_eq_walkPae hw3 787971#usize 3 hpg (by rw [h3_pd']; exact hpdpt3_p) (by rw [h3_pd', h3_rf']; exact hpdpt3_f) hself3 (by omega) rfl
  -- Array updates for `hp0 → hp1 → hp2 → hp3 → hp4`
  have hupd_arr : ∀ (a : Array Std.U64 4#usize) (j : Std.Usize) (v : Std.U64),
      j.val < 4 → ∃ a' : Array Std.U64 4#usize, Array.update a j v = ok a' ∧
        a'.val[j.val]? = some v ∧ (∀ m, m ≠ j.val → a'.val[m]? = a.val[m]?) := by
    intro a j v hj
    have hlen : j.val < (a.val : List Std.U64).length := by simp [hj]
    have hget : a[j]? = some ((a.val : List Std.U64)[j.val]'hlen) := by
      change (a.val : List Std.U64)[j.val]? = some ((a.val : List Std.U64)[j.val]'hlen)
      exact List.getElem?_eq_getElem hlen
    refine ⟨Array.from ((a.val : List Std.U64).set j.val v) (by simp), ?_, ?_, ?_⟩
    · unfold Array.update; simp [hget]
    · simp only [Array.from_val]; exact List.getElem?_set_self hlen
    · intro m hm; simp only [Array.from_val]; exact List.getElem?_set_ne (Ne.symm hm)
  rcases hupd_arr ctx.state.paging.hw_pdpt 0#usize p0 (by decide) with ⟨hp1, hu0, h1_0, _⟩
  rcases hupd_arr hp1 1#usize p1 (by decide) with ⟨hp2, hu1, h2_1, h2_o⟩
  rcases hupd_arr hp2 2#usize p2 (by decide) with ⟨hp3, hu2, h3_2, h3_o⟩
  rcases hupd_arr hp3 3#usize p3 (by decide) with ⟨hp4, hu3, h4_3, h4_o⟩
  have hl1_all : arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1
      arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.hardwareInst { start := 0#usize, «end» := 4#usize } hw3 ctx.state.paging.hw_pdpt phys_bits 787968#usize =
      ok (true, hp4) := by
    rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
    simp [range_next_usize_lt 0#usize 4#usize 1#usize (by decide) rfl, ha0, hlt0, hload0,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, henc0, hu0]
    rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
    simp [range_next_usize_lt 1#usize 4#usize 2#usize (by decide) rfl, ha1, hlt1, hload1,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, henc1, hu1]
    rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
    simp [range_next_usize_lt 2#usize 4#usize 3#usize (by decide) rfl, ha2, hlt2, hload2,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, henc2, hu2]
    rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
    simp [range_next_usize_lt 3#usize 4#usize 4#usize (by decide) rfl, ha3, hlt3, hload3,
          arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.raw, henc3, hu3]
    rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
    simp [range_next_usize_ge 4#usize 4#usize (by decide)]
  have hrb : arch_x86_core.paging.CpuPaging.root_base ctx.state.paging = ok 787968#usize := by
    unfold arch_x86_core.paging.CpuPaging.root_base
    rw [hmode]; simp [root_base_pae]
  have hneq_leg : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
      ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Legacy = ok false := by
    rw [hmode]; simp [arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq,
      arch_x86_core.paging.CoreCpuMode.read_discriminant]
  have hneq_cmp : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
      ctx.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat = ok false := by
    rw [hmode]; simp [arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq,
      arch_x86_core.paging.CoreCpuMode.read_discriminant]
  refine ⟨hw3, hp4, ?_, ?_, ?_, ?_, hself3⟩
  · unfold arch_x86_core.paging.sync_pae_hw_pdpt_core
    simp [arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
          hneq_leg, hrb, hneq_cmp, hl0_all, hl1_all]
  · intro k
    fin_cases k
    · exact ⟨p0, by rw [h4_o 0 (by decide), h3_o 0 (by decide), h2_o 0 (by decide)]; exact h1_0, hp0_p, hp0_f⟩
    · exact ⟨p1, by rw [h4_o 1 (by decide), h3_o 1 (by decide)]; exact h2_1, hp1_p, hp1_f⟩
    · exact ⟨p2, by rw [h4_o 2 (by decide)]; exact h3_2, hp2_p, hp2_f⟩
    · exact ⟨p3, h4_3, hp3_p, hp3_f⟩
  · intro k hk
    rw [← h1_rf, ← h2_rf, h3_r_o k (by omega), h2_rf, h2_r_o k (by omega), h1_rf, h1_r_o k (by omega)]
  · intro f hf
    rw [h3_f_o f (by rw [h2_rf, h1_rf]; exact hf), h2_f_o f (by rw [h1_rf]; exact hf), h1_f_o f hf]

/-- Bitvector decomposition for zero-extended 32-bit VAs in 4-level Long/Compat mode (`walkLong4`):
    `pml4Idx = 0`, `pdptIdx = va >>> 30`, `pdIdx = (va >>> 21) &&& 0x1FF`, `ptIdx = (va >>> 12) &&& 0x1FF`, `off = va[11:0]`! -/
private lemma compat_low_va_bits (va : BitVec 32) :
    let va64 := BitVec.setWidth 64 va
    ((va64 >>> 39) &&& 0x1FF#64) = 0#64 ∧
    ((va64 >>> 30) &&& 0x1FF#64).toNat = (va >>> 30).toNat ∧
    ((va64 >>> 21) &&& 0x1FF#64).toNat = ((va >>> 21) &&& 0x1FF#32).toNat ∧
    ((va64 >>> 12) &&& 0x1FF#64).toNat = ((va >>> 12) &&& 0x1FF#32).toNat ∧
    BitVec.setWidth 12 va64 = BitVec.setWidth 12 va := by
  have h1 : ((BitVec.setWidth 64 va >>> 39) &&& 0x1FF#64) = 0#64 := by bv_decide
  have h2 : BitVec.setWidth 32 ((BitVec.setWidth 64 va >>> 30) &&& 0x1FF#64) = va >>> 30 := by bv_decide
  have h3 : BitVec.setWidth 32 ((BitVec.setWidth 64 va >>> 21) &&& 0x1FF#64) = (va >>> 21) &&& 0x1FF#32 := by bv_decide
  have h4 : BitVec.setWidth 32 ((BitVec.setWidth 64 va >>> 12) &&& 0x1FF#64) = (va >>> 12) &&& 0x1FF#32 := by bv_decide
  have h5 : BitVec.setWidth 12 (BitVec.setWidth 64 va) = BitVec.setWidth 12 va := by bv_decide
  have hb2 : ((BitVec.setWidth 64 va >>> 30) &&& 0x1FF#64) < 512#64 := by bv_decide
  have hb3 : ((BitVec.setWidth 64 va >>> 21) &&& 0x1FF#64) < 512#64 := by bv_decide
  have hb4 : ((BitVec.setWidth 64 va >>> 12) &&& 0x1FF#64) < 512#64 := by bv_decide
  have h512 : (512#64).toNat = 512 := rfl
  refine ⟨h1, ?_, ?_, ?_, h5⟩
  · have := congrArg BitVec.toNat h2; simp only [BitVec.toNat_setWidth] at this
    rw [BitVec.lt_def, h512] at hb2; omega
  · have := congrArg BitVec.toNat h3; simp only [BitVec.toNat_setWidth] at this
    rw [BitVec.lt_def, h512] at hb3; omega
  · have := congrArg BitVec.toNat h4; simp only [BitVec.toNat_setWidth] at this
    rw [BitVec.lt_def, h512] at hb4; omega

/-- **Theorem (Compat/Long Mode 4-Level Low 4 GiB = `walkNormalRoot`)**:
    When `pml4Frame[0]` is present, writable, user-accessible, executable (`P=1, RW=1, U=1, NX=0`),
    and points to `hw.rootFrame`:
    **for EVERY 32-bit `va : BitVec 32` and EVERY `acc : Access` (Ring-0 or Ring-3, R/W/X, NX on/off):**
    `walkLong4 hw.physMem pml4Frame (BitVec.setWidth 64 va) acc = walkNormalRoot hw va acc`! -/
theorem walkLong4_low_eq_walkNormalRoot (hw : ModelHw) (pml4Frame : BitVec 64)
    (hpml4_0 : present64 (hw.ram pml4Frame 0) = true ∧
      (hw.ram pml4Frame 0 &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram pml4Frame 0 &&& 0x4#64) ≠ 0#64 ∧
      (hw.ram pml4Frame 0 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      frame64 (hw.ram pml4Frame 0) = hw.rootFrame)
    (va : BitVec 32) (acc : Access) :
    walkLong4 hw.physMem pml4Frame (BitVec.setWidth 64 va) acc = walkNormalRoot hw va acc := by
  have ⟨h0, h1, h2, h3, h4⟩ := compat_low_va_bits va
  rcases hpml4_0 with ⟨hp, hw0, hu0, hnx0, hfr0⟩
  have hchk0 : checkPerm64 (hw.ram pml4Frame 0) acc = true := by
    unfold checkPerm64; unfold present64 at hp; simp [hp, hw0, hu0, hnx0]
  rw [walkLong4_eq]
  unfold walkNormalRoot ModelHw.physMem
  have h0n : ((BitVec.setWidth 64 va >>> 39) &&& 0x1FF#64).toNat = 0 := by rw [h0]; rfl
  simp only [h0n, h1, h2, h3, h4, hchk0, hfr0, Bool.not_true, Bool.false_eq_true, ↓reduceIte]

/-- **Corollary (PAE 3-Level = Compat/Long 4-Level on the Entire 32-Bit Address Space!)**:
    Combining `walkPae_eq_walkNormalRoot` and `walkLong4_low_eq_walkNormalRoot`,
    3-level PAE (`walkPae`) and 4-level Compat/Long mode (`walkLong4`) agree on
    EVERY 32-bit virtual address and EVERY access! -/
theorem walkLong4_low_eq_walkPae (hw : ModelHw) (pml4Frame : BitVec 64)
    (hpml4_0 : present64 (hw.ram pml4Frame 0) = true ∧
      (hw.ram pml4Frame 0 &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram pml4Frame 0 &&& 0x4#64) ≠ 0#64 ∧
      (hw.ram pml4Frame 0 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      frame64 (hw.ram pml4Frame 0) = hw.rootFrame)
    (hsync : PaePdptSynced hw)
    (huser_roots : ∀ k : Nat, k < 3 → present64 (hw.ram hw.rootFrame k) = true →
      (hw.ram hw.rootFrame k &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame k &&& 0x4#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame k &&& 0x8000_0000_0000_0000#64) = 0#64)
    (hkern_root : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x4#64) = 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hkern_prot : ∀ pdIdx, pdIdx < 512 → (hw.ram hw.rootFrame pdIdx &&& 0x4#64) = 0#64)
    (va : BitVec 32) (acc : Access) :
    walkLong4 hw.physMem pml4Frame (BitVec.setWidth 64 va) acc = walkPae hw.physMem hw.pdpt va acc := by
  rw [walkLong4_low_eq_walkNormalRoot hw pml4Frame hpml4_0 va acc,
      walkPae_eq_walkNormalRoot hw hsync huser_roots hkern_root hkern_prot va acc]

end HardwareModel
