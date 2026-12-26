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
  write_bytes hw _ _ := ok hw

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
  temp_window                := ok 0#usize
  ipc_alias                  := ok 0#usize
  lock         _             := ok ()
  generation   _             := ok 0#u32
  publish_generation hw      := ok hw
  irq_controller _           := fail .panic
  queue_irq    hw _          := ok hw
  has_pending_irqs _         := ok false
  wait_for_irq hw            := ok hw
  regs_bytes   _             := fail .panic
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
      .sharedPage prot exec .cacheable f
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
    (hpg   : arch_x86_core.arch_abi.PAGE_SIZE = ok pgSz)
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = ok 4096#usize)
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
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
             ok (some new_phys, ps, pi))
    (hcopy : arch_x86_core.live_paging.copy_frame ModelHw.hardwareInst ctx.hw
               ⟨frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))⟩ new_phys =
             ok { ctx.hw with ram := fun f i =>
               if f = new_phys.bv then ctx.hw.ram (frame64 (ctx.hw.ram (frame64 (userPdEntry ctx.hw index.val)) (index.val % 512))) i
               else ctx.hw.ram f i }) :
    let ptFrame := frame64 (userPdEntry ctx.hw index.val)
    let ptIdx   := index.val % 512
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let oldPhys := frame64 oldPte
    let newPte  := (((oldPte &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12)) ||| 0x2#64
    let hw1 : ModelHw :=
      { ctx.hw with ram := fun f i => if f = new_phys.bv then ctx.hw.ram oldPhys i else ctx.hw.ram f i }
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

end HardwareModel
