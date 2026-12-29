import ArchX86Core
import ArchAbiSpec
import PageWalk

/-!
# Concrete Legacy 32-Bit Hardware Model (`ModelHw32`) & End-to-End Proofs

Implements `arch_x86_core.hardware.Hardware ModelHw32 arch_x86_core.paging.Entry32 Unit Unit`
backed by unified physical RAM and `X86.PageWalk.walkLegacy` (2-level 32-bit paging:
`CR3[0..767]` = user 3 GiB, `CR3[768]` = self-recursive `→ cr3Frame`, `CR3[769..1023]` = kernel).

Combined with `HardwareModel.lean` (3-level PAE `walkPae` AND 4-level Compat/Long `walkLong4`
via `walkPae_eq_walkNormalRoot` and `walkLong4_low_eq_walkNormalRoot`), this covers
**ALL THREE x86 paging modes** (`Legacy`, `Pae`, `Compat`) directly against `X86.PageWalk`
and `ArchAbiSpec` with 0 `sorry`s!
-/

namespace LegacyHardwareModel

open Aeneas Std Result
open X86.PageWalk

-- ============================================================================
-- 1. Concrete Legacy 32-Bit Hardware State (`ModelHw32`)
-- ============================================================================

structure ModelHw32 where
  /-- Unified physical memory: `ram frame wordIdx` = 32-bit word (`wordIdx < 1024`)
      at physical address `frame * 4096 + wordIdx * 4`. -/
  ram : BitVec 64 → Nat → BitVec 32
  /-- Physical frame number of the 2-level Page Directory (`CR3`). -/
  cr3Frame : BitVec 64
  cr0 : Std.U32
  cr2 : Std.U32
  cr3 : Std.U32
  cr4 : Std.U32
  tlb : BitVec 32 → Option (BitVec 64 × Perms)
  refs : BitVec 64 → Nat
  zeroFrame : BitVec 64
  isShared : BitVec 64 → Bool
  sharedResources : BitVec 64 → Prop
  machine : arch_x86_core.core_state.Machine

def ModelHw32.physMem (hw : ModelHw32) : PhysMem where
  read32 := fun f i => hw.ram f i
  read64 := fun f i =>
    let lo := BitVec.setWidth 64 (hw.ram f (2 * i))
    let hi := BitVec.setWidth 64 (hw.ram f (2 * i + 1))
    lo ||| (hi <<< 32)

def ring0Read  : Access := ⟨false, false, false, false⟩
def ring0Write : Access := ⟨false, true,  false, false⟩
def ring3Read  : Access := ⟨true,  false, false, false⟩
def ring3Write : Access := ⟨true,  true,  false, false⟩

def ModelHw32.readU32 (hw : ModelHw32) (vaddr : Std.Usize) : Result Std.U32 :=
  match walkLegacy hw.physMem hw.cr3Frame (BitVec.setWidth 32 vaddr.bv) ring0Read with
  | some (frame, off) => ok ⟨hw.ram frame (off.toNat / 4)⟩
  | none => fail Error.panic

def ModelHw32.writeU32 (hw : ModelHw32) (vaddr : Std.Usize) (val : Std.U32) : Result ModelHw32 :=
  match walkLegacy hw.physMem hw.cr3Frame (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let idx := off.toNat / 4
      ok { hw with ram := fun f i => if f = frame ∧ i = idx then val.bv else hw.ram f i }
  | none => fail Error.panic

def ModelHw32.swapU32 (hw : ModelHw32) (vaddr : Std.Usize) (val : Std.U32) :
    Result (Std.U32 × ModelHw32) :=
  match walkLegacy hw.physMem hw.cr3Frame (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let idx := off.toNat / 4
      let old := hw.ram frame idx
      ok (⟨old⟩, { hw with ram := fun f i => if f = frame ∧ i = idx then val.bv else hw.ram f i })
  | none => fail Error.panic

open scoped Classical in
noncomputable def ModelHw32.x86Inst : arch_x86_core.hardware.X86 ModelHw32 where
  read_cr0  hw := ok hw.cr0
  write_cr0 hw v := ok { hw with cr0 := v }
  read_cr2  hw := ok hw.cr2
  read_cr2_wide hw := ok (UScalar.cast .U64 hw.cr2)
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
  load := fun {T} _ hw vaddr =>
    if h : T = Std.U32 then h ▸ hw.readU32 vaddr
    else fail Error.panic
  store := fun {T} _ hw vaddr val =>
    if h : T = Std.U32 then hw.writeU32 vaddr (h ▸ val)
    else fail Error.panic
  swap_u32  := ModelHw32.swapU32
  swap_u64  _ _ _ := fail .panic
  copy      hw _ _ _ := ok hw
  fill      hw _ _ _ := ok hw

@[simp] lemma ModelHw32.load_u32 (hw : ModelHw32) (vaddr : Std.Usize) :
    ModelHw32.x86Inst.load core.marker.CopyU32 hw vaddr = hw.readU32 vaddr := by
  simp [ModelHw32.x86Inst]

def ModelHw32.frameRefsInst : arch_x86_core.arch_ring0.FrameRefs ModelHw32 where
  references := fun hw p => ok ⟨BitVec.ofNat 32 (hw.refs p.bv)⟩
  retain := fun hw p =>
    ok (true, { hw with refs := fun f => if f = p.bv then hw.refs f + 1 else hw.refs f })
  release_unless_unique := fun hw p =>
    if hw.refs p.bv > 1 then
      ok (false, { hw with refs := fun f => if f = p.bv then hw.refs f - 1 else hw.refs f })
    else
      ok (true, hw)

def ModelHw32.supplyMemOpsInst : arch_x86_core.arch_ring0.SupplyMemOps ModelHw32 where
  read_link := fun hw _ => ok (0#u64, hw)
  write_link := fun hw _ _ => ok hw

noncomputable def ModelHw32.hardwareInst :
    arch_x86_core.hardware.Hardware ModelHw32 arch_x86_core.paging.Entry32 Unit Unit where
  X86Inst := ModelHw32.x86Inst
  arch_ring0SupplyMemOpsInst := ModelHw32.supplyMemOpsInst
  arch_ring0FrameRefsInst := ModelHw32.frameRefsInst
  pagingEntryInst := arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
  machine := fun hw => ok hw.machine
  zero_page := ok 0#usize
  heap_base := ok 0#usize
  rodata := ok (0#usize, 0#usize)
  syscall_entry := ok 0#u64
  espfix_return := ok 0#u64
  root_window := ok 0#usize
  pml4_window := ok 0#usize
  temp_window := ok 3229614080#usize
  ipc_alias := ok 0#usize
  boot_table_page := fun hw _ _ => ok (0#u64, hw)
  commit_boot_table := fun hw _ _ => ok hw
  boot_pdpt_phys := fun hw _ _ => ok (0#u32, hw)
  lock := fun _ => ok ()
  generation := fun _ => ok 0#u32
  publish_generation := fun hw => ok hw
  irq_controller := fun _ => fail Error.panic
  queue_irq := fun hw _ => ok hw
  has_pending_irqs := fun _ => ok false
  wait_for_irq := fun hw => ok hw
  time := fun hw _ => ok hw
  sample_fault := fun _ => ok ()
  halt_forever := fun hw => ok hw
  espfix_fault := fun hw _ _ _ => ok hw
  panic_with_regs := fun _ _ _ _ => ok ()

-- ============================================================================
-- 2. Unified Legacy 2-Level Invariant (`LegacyInv`) & Recursive `walkLegacy`
-- ============================================================================

/-- **Unified Legacy 32-Bit Paging Invariant (`LegacyInv`)**:
    - `cr3[768]` is present, writable, and points to `cr3Frame` itself (recursive mapping at `0xC000_0000`),
    - `LegacyKernelProtected` (`cr3[768..1023]` all have `U/S = 0`),
    - Present user leaf PTs (`k < 768`) are disjoint from `cr3Frame`, `zeroFrame`, user data frames,
      and from each other,
    - Refcounts fit in `u32`. -/
structure LegacyInv (hw : ModelHw32) : Prop where
  self_present  : present32 (hw.ram hw.cr3Frame 768) = true
  self_writable : (hw.ram hw.cr3Frame 768 &&& 0x2#32) ≠ 0#32
  self_frame    : frame32 (hw.ram hw.cr3Frame 768) = hw.cr3Frame
  kernel_prot   : LegacyKernelProtected hw.physMem hw.cr3Frame
  pt_not_root   : ∀ j, j < 786432 → present32 (hw.ram hw.cr3Frame (j / 1024)) = true →
                    frame32 (hw.ram hw.cr3Frame (j / 1024)) ≠ hw.cr3Frame
  pt_not_zero   : ∀ j, j < 786432 → present32 (hw.ram hw.cr3Frame (j / 1024)) = true →
                    frame32 (hw.ram hw.cr3Frame (j / 1024)) ≠ hw.zeroFrame
  pt_not_shared : ∀ j, j < 786432 → present32 (hw.ram hw.cr3Frame (j / 1024)) = true →
                    hw.isShared (frame32 (hw.ram hw.cr3Frame (j / 1024))) = false
  pt_not_data   : ∀ j1 j2, j1 < 786432 → j2 < 786432 →
                    present32 (hw.ram hw.cr3Frame (j1 / 1024)) = true →
                    present32 (hw.ram hw.cr3Frame (j2 / 1024)) = true →
                    frame32 (hw.ram (frame32 (hw.ram hw.cr3Frame (j2 / 1024))) (j2 % 1024)) ≠
                      frame32 (hw.ram hw.cr3Frame (j1 / 1024))
  pt_distinct   : ∀ k1 k2, k1 < 768 → k2 < 768 → k1 ≠ k2 →
                    present32 (hw.ram hw.cr3Frame k1) = true →
                    present32 (hw.ram hw.cr3Frame k2) = true →
                    frame32 (hw.ram hw.cr3Frame k1) ≠ frame32 (hw.ram hw.cr3Frame k2)
  refs_lt_max   : ∀ f, hw.refs f < 2^32

lemma LegacyInv.pt_unique {hw : ModelHw32} (h : LegacyInv hw) (i j : Nat)
    (hi : i < 786432) (hj : j < 786432) (hne : j ≠ i)
    (hpi : present32 (hw.ram hw.cr3Frame (i / 1024)) = true)
    (hpj : present32 (hw.ram hw.cr3Frame (j / 1024)) = true) :
    ¬ (frame32 (hw.ram hw.cr3Frame (j / 1024)) = frame32 (hw.ram hw.cr3Frame (i / 1024)) ∧
       j % 1024 = i % 1024) := by
  intro ⟨hfr, hmod⟩
  by_cases hdiv : j / 1024 = i / 1024
  · exact hne (by omega)
  · exact h.pt_distinct (j / 1024) (i / 1024) (by omega) (by omega) hdiv hpj hpi hfr

/-- Bitvector decomposition for Legacy recursive leaf slots `0xC000_0000 + idx * 4` (`idx < 786432`):
    `pdIdx = 768`, `ptIdx = idx / 1024`, `off = (idx % 1024) * 4`! -/
private lemma legacy_leaf_slot_bits (idx : BitVec 32) (hidx : idx < 786432#32) :
    let slotVa := 0xC000_0000#32 + idx * 4#32
    (slotVa >>> 22) = 768#32 ∧
    ((slotVa >>> 12) &&& 0x3FF#32) = (idx >>> 10) ∧
    BitVec.setWidth 12 slotVa = (BitVec.setWidth 12 (idx &&& 0x3FF#32)) * 4#12 := by
  bv_decide

/-- Bitvector decomposition for Legacy recursive root slots `0xC000_0000 + (786432 + k) * 4` (`k < 1024`):
    `pdIdx = 768`, `ptIdx = 768`, `off = k * 4`! -/
private lemma legacy_root_slot_bits (k : BitVec 32) (hk : k < 1024#32) :
    let slotVa := 0xC000_0000#32 + (786432#32 + k) * 4#32
    (slotVa >>> 22) = 768#32 ∧
    ((slotVa >>> 12) &&& 0x3FF#32) = 768#32 ∧
    BitVec.setWidth 12 slotVa = (BitVec.setWidth 12 k) * 4#12 := by
  bv_decide

/-- **Theorem 1 (Legacy Recursive Leaf Walk Soundness via `walkLegacy`)**:
    For every user leaf index `idx < 786432` whose PD entry `cr3[idx / 1024]` is present & writable,
    `walkLegacy` at `0xC000_0000 + idx * 4` walks `cr3[768] → cr3[idx / 1024] → (ptFrame, (idx % 1024) * 4)`. -/
theorem recursive_leaf_slot_walkLegacy (hw : ModelHw32) (idx : Nat)
    (hinv : LegacyInv hw) (hidx : idx < 786432)
    (hpde_p : present32 (hw.ram hw.cr3Frame (idx / 1024)) = true)
    (hpde_w : (hw.ram hw.cr3Frame (idx / 1024) &&& 0x2#32) ≠ 0#32)
    (acc : Access) (hacc : acc = ring0Read ∨ acc = ring0Write) :
    walkLegacy hw.physMem hw.cr3Frame (BitVec.ofNat 32 (3221225472 + idx * 4)) acc =
    some (frame32 (hw.ram hw.cr3Frame (idx / 1024)), BitVec.ofNat 12 ((idx % 1024) * 4)) := by
  have hbv_lt : BitVec.ofNat 32 idx < 786432#32 := by rw [BitVec.lt_def]; simp; omega
  have ⟨hpd, hpt, hoff⟩ := legacy_leaf_slot_bits (BitVec.ofNat 32 idx) hbv_lt
  have hslot_eq : BitVec.ofNat 32 (3221225472 + idx * 4) =
      0xC000_0000#32 + BitVec.ofNat 32 idx * 4#32 := by
    apply BitVec.eq_of_toNat_eq; simp
  have hpt_nat : (((0xC000_0000#32 + BitVec.ofNat 32 idx * 4#32) >>> 12) &&& 0x3FF#32).toNat = idx / 1024 := by
    rw [hpt]; simp; omega
  have hoff_eq : BitVec.setWidth 12 (0xC000_0000#32 + BitVec.ofNat 32 idx * 4#32) =
      BitVec.ofNat 12 ((idx % 1024) * 4) := by
    rw [hoff]; apply BitVec.eq_of_toNat_eq
    have h1024 : (BitVec.ofNat 32 idx &&& 0x3FF#32).toNat = idx % 1024 := by
      rw [BitVec.toNat_and, BitVec.toNat_ofNat]
      have : (0x3FF#32).toNat = 1023 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 10]; omega
    rw [BitVec.toNat_mul, BitVec.toNat_setWidth, h1024]; simp
  have hchk768 : checkPerm32 (hw.ram hw.cr3Frame 768) acc = true := by
    have hp := hinv.self_present; unfold present32 at hp
    rcases hacc with rfl | rfl <;> simp [checkPerm32, ring0Read, ring0Write, hp, hinv.self_writable]
  have hchk_pd : checkPerm32 (hw.ram hw.cr3Frame (idx / 1024)) acc = true := by
    unfold present32 at hpde_p
    rcases hacc with rfl | rfl <;> simp [checkPerm32, ring0Read, ring0Write, hpde_p, hpde_w]
  rw [hslot_eq, walkLegacy_eq]
  simp only [hpd, hpt_nat, hoff_eq, ModelHw32.physMem]
  change (if !checkPerm32 (hw.ram hw.cr3Frame 768) acc then none
          else if !checkPerm32 (hw.ram (frame32 (hw.ram hw.cr3Frame 768)) (idx / 1024)) acc then none
          else some (frame32 (hw.ram (frame32 (hw.ram hw.cr3Frame 768)) (idx / 1024)),
                     BitVec.ofNat 12 ((idx % 1024) * 4))) = _
  rw [hinv.self_frame, hchk768, hchk_pd]; simp

/-- **Theorem 2 (Legacy Recursive Root Walk Soundness via `walkLegacy`)**:
    For every root PD slot `k < 1024`, `walkLegacy` at `0xC000_0000 + (786432 + k) * 4` walks
    `cr3[768] → cr3[768] → (cr3Frame, k * 4)`. -/
theorem recursive_root_slot_walkLegacy (hw : ModelHw32) (k : Nat)
    (hself_p : present32 (hw.ram hw.cr3Frame 768) = true)
    (hself_w : (hw.ram hw.cr3Frame 768 &&& 0x2#32) ≠ 0#32)
    (hself_f : frame32 (hw.ram hw.cr3Frame 768) = hw.cr3Frame)
    (hk : k < 1024)
    (acc : Access) (hacc : acc = ring0Read ∨ acc = ring0Write) :
    walkLegacy hw.physMem hw.cr3Frame (BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) acc =
    some (hw.cr3Frame, BitVec.ofNat 12 (k * 4)) := by
  have hbv_lt : BitVec.ofNat 32 k < 1024#32 := by rw [BitVec.lt_def]; simp; omega
  have ⟨hpd, hpt, hoff⟩ := legacy_root_slot_bits (BitVec.ofNat 32 k) hbv_lt
  have hslot_eq : BitVec.ofNat 32 (3221225472 + (786432 + k) * 4) =
      0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 k) * 4#32 := by
    apply BitVec.eq_of_toNat_eq; simp
  have hoff_eq : BitVec.setWidth 12 (0xC000_0000#32 + (786432#32 + BitVec.ofNat 32 k) * 4#32) =
      BitVec.ofNat 12 (k * 4) := by
    rw [hoff]; apply BitVec.eq_of_toNat_eq; simp
  have hchk768 : checkPerm32 (hw.ram hw.cr3Frame 768) acc = true := by
    unfold present32 at hself_p
    rcases hacc with rfl | rfl <;> simp [checkPerm32, ring0Read, ring0Write, hself_p, hself_w]
  rw [hslot_eq, walkLegacy_eq]
  simp only [hpd, hpt, hoff_eq, ModelHw32.physMem]
  change (if !checkPerm32 (hw.ram hw.cr3Frame 768) acc then none
          else if !checkPerm32 (hw.ram (frame32 (hw.ram hw.cr3Frame 768)) 768) acc then none
          else some (frame32 (hw.ram (frame32 (hw.ram hw.cr3Frame 768)) 768), BitVec.ofNat 12 (k * 4))) = _
  rw [hself_f, hself_f, hchk768]; simp

-- ============================================================================
-- 3. `slot_address`, `root_base_legacy`, `load_entry`, `swap_entry`, `write_entry`
-- ============================================================================

private lemma usize_add_eq (a b c : Std.Usize) (h1 : a.val + b.val = c.val)
    (h2 : a.val + b.val < 2 ^ UScalarTy.Usize.numBits) : (a + b : Result Std.Usize) = ok c := by
  simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
             Result.ofOption]
  split_ifs with h
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h1
  · exfalso; apply h; rw [decide_eq_true_eq]; exact h2

private lemma usize_sub_eq (a b c : Std.Usize) (h1 : a.val - b.val = c.val) (h2 : b.val ≤ a.val) :
    (a - b : Result Std.Usize) = ok c := by
  simp only [HSub.hSub, Sub.sub, UScalar.sub]
  split_ifs with h
  · exfalso; omega
  · congr 1; apply UScalar.eq_of_val_eq
    change (a.val - b.val) % 2 ^ UScalarTy.Usize.numBits = c.val
    rw [h1]; exact Nat.mod_eq_of_lt c.hBounds

private lemma cast_from_u64_u32 (x : Std.U32) :
    UScalar.cast UScalarTy.U32 (core.convert.num.FromU64U32.from x) = x := by
  apply UScalar.eq_of_val_eq
  simp [core.convert.num.FromU64U32.from, UScalar.cast_val_eq]
  change x.val % 2 ^ 32 = x.val
  exact Nat.mod_eq_of_lt x.hBounds

private lemma usize_mul_eq (a b c : Std.Usize) (h1 : a.val * b.val = c.val)
    (h2 : a.val * b.val < 2 ^ UScalarTy.Usize.numBits) : (a * b : Result Std.Usize) = ok c := by
  simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
             Result.ofOption]
  split_ifs with h
  · dsimp only; congr 1; apply UScalar.eq_of_val_eq; exact h1
  · exfalso; apply h; rw [decide_eq_true_eq]; exact h2

private lemma usize_div_eq (a b c : Std.Usize) (h1 : a.val / b.val = c.val) (h2 : b.val ≠ 0) :
    (a / b : Result Std.Usize) = ok c := by
  simp only [HDiv.hDiv, UScalar.div]
  split_ifs with h
  · congr 1; apply UScalar.eq_of_val_eq; exact h1
  · exfalso; apply h; simp only [bne_iff_ne, ne_eq]; intro h0
    exact h2 (congrArg BitVec.toNat h0)

/-- For Legacy 2-level (`levels = 2, epp = 1024`), `recursive_idx_for_mode = ok 787200#usize`
    and `root_base_for_mode = ok 786432#usize` (`user_count = 768`). -/
lemma recursive_idx_legacy :
    arch_x86_core.paging.recursive_idx_for_mode 2#usize 1024#usize = ok 787200#usize := by
  unfold arch_x86_core.paging.recursive_idx_for_mode
  have hd1 := usize_div_eq 786432#usize 1024#usize 768#usize (by scalar_tac) (by scalar_tac)
  have ha1 := usize_add_eq 786432#usize 768#usize 787200#usize (by scalar_tac) (by scalar_tac)
  have hi1 := usize_add_eq 1#usize 1#usize 2#usize (by scalar_tac) (by scalar_tac)
  rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
  simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd1, ha1, hi1]
  rw [arch_x86_core.paging.recursive_idx_for_mode_loop]; simp

lemma root_base_legacy :
    arch_x86_core.paging.root_base_for_mode 2#usize 1024#usize = ok 786432#usize := by
  unfold arch_x86_core.paging.root_base_for_mode arch_x86_core.paging.PAGE_TABLE_BASE_IDX
  have hs := usize_sub_eq 787200#usize 786432#usize 768#usize (by scalar_tac) (by scalar_tac)
  have hm := usize_mul_eq 768#usize 1024#usize 786432#usize (by scalar_tac) (by scalar_tac)
  simp [recursive_idx_legacy, hs, hm]

/-- `live_paging.slot_address Entry32 index = ok (0xC000_0000 + index * 4)` for all `index < 1048576`. -/
theorem slot_address_entry32
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (index : Std.Usize) (hidx : index.val < 1048576) :
    ∃ addr : Std.Usize,
      arch_x86_core.live_paging.slot_address
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry index = ok addr ∧
      addr.val = 3221225472 + index.val * 4 := by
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
  have hdiv : (4096#usize / 1024#usize : Result Std.Usize) = ok 4#usize :=
    usize_div_eq 4096#usize 1024#usize 4#usize (by scalar_tac) (by scalar_tac)
  have hmul : ∃ p : Std.Usize, (index * 4#usize : Result Std.Usize) = ok p ∧ p.val = index.val * 4 := by
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have h4v : (4#usize).val = 4 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, rfl⟩
    · exfalso; apply h; rw [decide_eq_true_eq, Nat.mul_def, h4v]
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hmul with ⟨p, hmul_eq, hp_val⟩
  have hadd : ∃ addr : Std.Usize,
      (arch_x86_core.x86_defs.PAGE_TABLE_BASE + p : Result Std.Usize) = ok addr ∧
      addr.val = 3221225472 + index.val * 4 := by
    unfold arch_x86_core.x86_defs.PAGE_TABLE_BASE
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have hbv : (3221225472#usize).val = 3221225472 := rfl
    split_ifs with h
    · dsimp only; refine ⟨_, rfl, ?_⟩
      change 3221225472 + p.val = 3221225472 + index.val * 4; rw [hp_val]
    · exfalso; apply h; rw [decide_eq_true_eq]
      change (3221225472#usize).val + p.val < 2 ^ UScalarTy.Usize.numBits
      rw [hbv, hp_val]
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hadd with ⟨addr, hadd_eq, haddr_val⟩
  refine ⟨addr, ?_, haddr_val⟩
  unfold arch_x86_core.live_paging.slot_address
  simp [hnum, hidx, massert, arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
        hpg, hdiv, hmul_eq, hadd_eq]

/-- **Theorem 3 (`live_paging.load_entry Entry32` Reads the `walkLegacy` Leaf PTE)**. -/
theorem load_leaf_entry_eq_walkLegacy
    (hw : ModelHw32) (index : Std.Usize)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : LegacyInv hw) (hidx : index.val < 786432)
    (hpde_p : present32 (hw.ram hw.cr3Frame (index.val / 1024)) = true)
    (hpde_w : (hw.ram hw.cr3Frame (index.val / 1024) &&& 0x2#32) ≠ 0#32) :
    arch_x86_core.live_paging.load_entry ModelHw32.hardwareInst hw index =
    ok (⟨hw.ram (frame32 (hw.ram hw.cr3Frame (index.val / 1024))) (index.val % 1024)⟩ :
        arch_x86_core.paging.Entry32) := by
  rcases slot_address_entry32 hpg index (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.load_entry
  simp only [ModelHw32.hardwareInst]
  rw [hslot]
  simp [arch_x86_core.live_paging.read_entry_at, ModelHw32.x86Inst,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw32.readU32]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + index.val * 4) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_leaf_slot_walkLegacy hw index.val hinv hidx hpde_p hpde_w ring0Read (Or.inl rfl)]
  have hoff : index.val % 1024 * 4 % 4096 / 4 = index.val % 1024 := by omega
  simp [hoff, lift, cast_from_u64_u32]

/-- **Theorem 4 (`live_paging.swap_entry Entry32` Updates ONLY the `walkLegacy` Leaf PTE)**. -/
theorem swap_leaf_entry_updates_walkLegacy
    (hw : ModelHw32) (index : Std.Usize) (newE : arch_x86_core.paging.Entry32)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : LegacyInv hw) (hidx : index.val < 786432)
    (hpde_p : present32 (hw.ram hw.cr3Frame (index.val / 1024)) = true)
    (hpde_w : (hw.ram hw.cr3Frame (index.val / 1024) &&& 0x2#32) ≠ 0#32) :
    let ptFrame := frame32 (hw.ram hw.cr3Frame (index.val / 1024))
    let ptIdx   := index.val % 1024
    arch_x86_core.live_paging.swap_entry ModelHw32.hardwareInst hw index newE =
    ok ((⟨hw.ram ptFrame ptIdx⟩ : arch_x86_core.paging.Entry32),
        { hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then newE.bv else hw.ram f i }) := by
  intro ptFrame ptIdx
  rcases slot_address_entry32 hpg index (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.swap_entry
  simp only [ModelHw32.hardwareInst]
  rw [hslot]
  simp [ModelHw32.x86Inst,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw32.swapU32]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + index.val * 4) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_leaf_slot_walkLegacy hw index.val hinv hidx hpde_p hpde_w ring0Write (Or.inr rfl)]
  have hoff : index.val % 1024 * 4 % 4096 / 4 = index.val % 1024 := by omega
  simp [hoff, lift, cast_from_u64_u32, ptFrame, ptIdx]

/-- **Theorem 5 (`live_paging.{load_entry, swap_entry}` at Legacy Root Slot `786432 + k`, `k < 1024`)**. -/
theorem load_root_entry_eq_walkLegacy
    (hw : ModelHw32) (slot : Std.Usize) (k : Nat)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hself_p : present32 (hw.ram hw.cr3Frame 768) = true)
    (hself_w : (hw.ram hw.cr3Frame 768 &&& 0x2#32) ≠ 0#32)
    (hself_f : frame32 (hw.ram hw.cr3Frame 768) = hw.cr3Frame)
    (hk : k < 1024) (hslot_val : slot.val = 786432 + k) :
    arch_x86_core.live_paging.load_entry ModelHw32.hardwareInst hw slot =
    ok (⟨hw.ram hw.cr3Frame k⟩ : arch_x86_core.paging.Entry32) := by
  rcases slot_address_entry32 hpg slot (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.load_entry
  simp only [ModelHw32.hardwareInst]
  rw [hslot]
  simp [arch_x86_core.live_paging.read_entry_at, ModelHw32.x86Inst,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw32.readU32]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + (786432 + k) * 4) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [← hslot_val]; exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_root_slot_walkLegacy hw k hself_p hself_w hself_f hk ring0Read (Or.inl rfl)]
  have hoff : k * 4 % 4096 / 4 = k := by omega
  simp [hoff, lift, cast_from_u64_u32]

theorem swap_root_entry_updates_walkLegacy
    (hw : ModelHw32) (slot : Std.Usize) (k : Nat) (newE : arch_x86_core.paging.Entry32)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hself_p : present32 (hw.ram hw.cr3Frame 768) = true)
    (hself_w : (hw.ram hw.cr3Frame 768 &&& 0x2#32) ≠ 0#32)
    (hself_f : frame32 (hw.ram hw.cr3Frame 768) = hw.cr3Frame)
    (hk : k < 1024) (hslot_val : slot.val = 786432 + k) :
    arch_x86_core.live_paging.swap_entry ModelHw32.hardwareInst hw slot newE =
    ok ((⟨hw.ram hw.cr3Frame k⟩ : arch_x86_core.paging.Entry32),
        { hw with ram := fun f i => if f = hw.cr3Frame ∧ i = k then newE.bv else hw.ram f i }) := by
  rcases slot_address_entry32 hpg slot (by omega) with ⟨addr, hslot, haddr_val⟩
  unfold arch_x86_core.live_paging.swap_entry
  simp only [ModelHw32.hardwareInst]
  rw [hslot]
  simp [ModelHw32.x86Inst,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw,
        arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, ModelHw32.swapU32]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3221225472 + (786432 + k) * 4) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [← hslot_val]; exact congrArg (· % 2 ^ 32) haddr_val
  rw [haddr_bv, recursive_root_slot_walkLegacy hw k hself_p hself_w hself_f hk ring0Write (Or.inr rfl)]
  have hoff : k * 4 % 4096 / 4 = k := by omega
  simp [hoff, lift, cast_from_u64_u32]

-- ============================================================================
-- 4. Abstraction `absHw32 : ModelHw32 → ArchAbiSpec.State` & End-to-End Proofs
-- ============================================================================

/-- Decode a 32-bit Legacy leaf PTE into `ArchAbiSpec.PageState` (NX is a no-op on Legacy,
    so `exec = true` for all mapped pages!). -/
def decodeLeafPte32 (hw : ModelHw32) (pte : BitVec 32) :
    ArchAbiSpec.PageState (Nat → BitVec 32) :=
  let f := frame32 pte
  let isForeign := (pte &&& 0x800#32) != 0#32
  let mkState (prot : ArchAbiSpec.Protection) :=
    if !isForeign then .privatePage prot true (hw.ram f)
    else if f = hw.zeroFrame then .privatePage prot true (hw.ram hw.zeroFrame)
    else .sharedPage prot true f
  if present32 pte then
    if (pte &&& 0x200#32) != 0#32 then mkState .readOnly
    else mkState .readWrite
  else if (pte &&& 0x400#32) != 0#32 then mkState .none
  else if pte == 0#32 then .absent
  else .intercepted

def absUserPage32 (hw : ModelHw32) (va : BitVec 64) :
    ArchAbiSpec.PageState (Nat → BitVec 32) :=
  if va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432 then
    let idx := va.toNat / 4096
    let pde := hw.ram hw.cr3Frame (idx / 1024)
    if present32 pde then
      decodeLeafPte32 hw (hw.ram (frame32 pde) (idx % 1024))
    else .absent
  else .absent

def absHw32 (hw : ModelHw32) : ArchAbiSpec.State Unit (Nat → BitVec 32) where
  active          := ()
  spaces          := fun _ => absUserPage32 hw
  sharedRam       := fun f => if hw.isShared f then hw.ram f else hw.ram hw.zeroFrame
  sharedResources := hw.sharedResources
  zeroData        := hw.ram hw.zeroFrame

/-- **Theorem 6 (`paging.prepare_tables Entry32` Present/Writable Fast Path on `ModelHw32`)**:
    In Legacy 2-level mode, `prepare_tables` checks ONLY the PD slot `786432 + index / 1024`
    via `walkLegacy`, returning `ok (true, ctx)` when present & writable! -/
theorem prepare_tables_legacy_noop_on_modelHw32
    (ctx : arch_x86_core.core_state.Core ModelHw32) (index : Std.Usize) (zp : Std.U64)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : LegacyInv ctx.hw) (hidx : index.val < 786432)
    (hpde_p : present32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024)) = true)
    (hpde_w : (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024) &&& 0x2#32) ≠ 0#32) :
    arch_x86_core.paging.prepare_tables
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
      ModelHw32.hardwareInst ctx index zp = ok (true, ctx) := by
  have hdiv : ∃ q : Std.Usize, (index / 1024#usize : Result Std.Usize) = ok q ∧ q.val = index.val / 1024 := by
    simp only [HDiv.hDiv, UScalar.div]
    split_ifs with h0
    · exact ⟨_, rfl, rfl⟩
    · exfalso; apply h0; simp only [bne_iff_ne, ne_eq]; intro h0'
      have := congrArg BitVec.toNat h0'
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [hnb] at this
  rcases hdiv with ⟨q, hdiv_eq, hq_val⟩
  have hpd_add : ∃ pd : Std.Usize,
      (arch_x86_core.paging.PAGE_TABLE_BASE_IDX + q : Result Std.Usize) = ok pd ∧
      pd.val = 786432 + index.val / 1024 := by
    unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds,
               Result.ofOption]
    have hbv : (786432#usize).val = 786432 := rfl
    split_ifs with h
    · dsimp only; exact ⟨_, rfl, by change (786432#usize).val + q.val = 786432 + index.val / 1024; rw [hbv, hq_val]⟩
    · exfalso; apply h; rw [decide_eq_true_eq]
      change (786432#usize).val + q.val < 2 ^ UScalarTy.Usize.numBits
      rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; omega)
  rcases hpd_add with ⟨pd, hpd_eq, hpd_val⟩
  have hload := load_root_entry_eq_walkLegacy ctx.hw pd (index.val / 1024) hpg
    hinv.self_present hinv.self_writable hinv.self_frame (by omega) hpd_val
  let pde := ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024)
  have hflP : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT; rfl
  have hflW : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE; rfl
  have hpres : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.present
      (⟨pde⟩ : arch_x86_core.paging.Entry32) = ok true := by
    have hne0 : (pde &&& 0x1#32) ≠ 0#32 := by unfold present32 at hpde_p; simpa using hpde_p
    have hneu : UScalar.cast UScalarTy.U64 (⟨pde⟩ : Std.U32) &&& 0x1#u64 ≠ 0#u64 := by
      intro h0; apply hne0; apply BitVec.eq_of_toNat_eq
      have hv := congrArg UScalar.val h0
      change (pde.toNat &&& 1) = 0 at hv
      simpa [BitVec.toNat_and] using hv
    simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw, hflP, lift, hneu]
  have hwr : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.hw_writable
      (⟨pde⟩ : arch_x86_core.paging.Entry32) = ok true := by
    have hneu : UScalar.cast UScalarTy.U64 (⟨pde⟩ : Std.U32) &&& 0x2#u64 ≠ 0#u64 := by
      intro h0; apply hpde_w; apply BitVec.eq_of_toNat_eq
      have hv := congrArg UScalar.val h0
      change (pde.toNat &&& 2) = 0 at hv
      simpa [BitVec.toNat_and] using hv
    simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw, hflW, lift, hneu]
  have hprep_step : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c : arch_x86_core.core_state.Core H)
      (s : Std.Usize) (u : Bool) (z : Std.U64) (cur : E),
      arch_x86_core.live_paging.load_entry HI c.hw s = ok cur →
      EI.present cur = ok true → EI.hw_writable cur = ok true →
      arch_x86_core.paging.prepare_table EI HI c s u z = ok (true, c) := by
    intro E H G F EI HI c s u z cur h1 h2 h3
    unfold arch_x86_core.paging.prepare_table; simp [h1, h2, h3]
  have hpt := hprep_step arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
    ModelHw32.hardwareInst ctx pd true zp ⟨pde⟩ hload hpres hwr
  unfold arch_x86_core.paging.prepare_tables
  simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae, hdiv_eq, hpd_eq, hpt]

/-- **Theorem 7 (Legacy `paging.cow_leaf Entry32` Unique Promotion Refines `absHw32` via `walkLegacy`)**:
    Executing Aeneas-extracted `arch_x86_core.paging.cow_leaf Entry32` on `ModelHw32` when `refs == 1`:
    1. Promotes the leaf PTE in-place via `walkLegacy` (`oldPte ||| 2#32`),
    2. Hardware `walkLegacy` for Ring-3 write at `index * 4096` now SUCCEEDS at `(frame32 oldPte, 0)`,
    3. `absHw32 hw' = absHw32 ctx.hw` (exact stutter refinement) and `LegacyInv hw'`! -/
theorem cow_leaf_unique_refines_absHw32
    (ctx : arch_x86_core.core_state.Core ModelHw32) (index : Std.Usize)
    (hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize)
    (hinv : LegacyInv ctx.hw) (hidx : index.val < 786432)
    (hpde_p : present32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024)) = true)
    (hpde_w : (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024) &&& 0x2#32) ≠ 0#32)
    (hpde_u : (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024) &&& 0x4#32) ≠ 0#32)
    (hpte_p : present32 (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024)) = true)
    (hpte_u : (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024) &&& 0x4#32) ≠ 0#32)
    (hpte_ro : (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024) &&& 0x200#32) = 0#32)
    (hpte_for : (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024) &&& 0x800#32) = 0#32)
    (hrefs : ctx.hw.refs (frame32 (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024))) = 1) :
    let ptFrame := frame32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024))
    let ptIdx   := index.val % 1024
    let oldPte  := ctx.hw.ram ptFrame ptIdx
    let hw' : ModelHw32 :=
      { ctx.hw with ram := fun f i => if f = ptFrame ∧ i = ptIdx then (oldPte ||| 0x2#32) else ctx.hw.ram f i }
    arch_x86_core.paging.cow_leaf
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
      ModelHw32.hardwareInst ctx index = ok { ctx with hw := hw' } ∧
    walkLegacy hw'.physMem hw'.cr3Frame (BitVec.ofNat 32 (index.val * 4096)) ring3Write =
      some (frame32 oldPte, 0#12) ∧
    absHw32 hw' = absHw32 ctx.hw ∧
    LegacyInv hw' := by
  intro ptFrame ptIdx oldPte hw'
  have hload := load_leaf_entry_eq_walkLegacy ctx.hw index hpg hinv hidx hpde_p hpde_w
  have hpage : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.page
      (⟨oldPte⟩ : arch_x86_core.paging.Entry32) = ok ⟨frame32 oldPte⟩ := by
    simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.ADDR_MASK_32, frame32]
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]
    split_ifs with h1 h2
    · apply congrArg ok; apply UScalar.eq_of_val_eq
      change (((BitVec.setWidth 64 oldPte &&& 4294963200#64) >>> 12)).toNat =
             (((BitVec.setWidth 64 oldPte &&& 0xFFFF_F000#64) >>> 12)).toNat
      rfl
    · exfalso; apply h2; decide
    · exfalso; apply h1; decide
  have href : ModelHw32.hardwareInst.arch_ring0FrameRefsInst.references ctx.hw ⟨frame32 oldPte⟩ = ok 1#u32 := by
    simp only [ModelHw32.hardwareInst, ModelHw32.frameRefsInst]
    change ok (⟨BitVec.ofNat 32 (ctx.hw.refs (frame32 oldPte))⟩ : Std.U32) = ok 1#u32
    rw [hrefs]; rfl
  have hfor : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_foreign_entry
      (⟨oldPte⟩ : arch_x86_core.paging.Entry32) = ok false := by
    have hfl : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
      unfold arch_x86_core.paging.flags.FOREIGN; rfl
    have h0 : UScalar.cast UScalarTy.U64 (⟨oldPte⟩ : Std.U32) &&& 0x800#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      change (oldPte.toNat &&& 2048) = 0
      have := congrArg BitVec.toNat hpte_for
      simpa [BitVec.toNat_and] using this
    simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw, hfl, lift, h0]
  have hwr : arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.with_hw_writable_entry
      (⟨oldPte⟩ : arch_x86_core.paging.Entry32) = ok (⟨oldPte ||| 0x2#32⟩ : arch_x86_core.paging.Entry32) := by
    have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
      unfold arch_x86_core.paging.flags.READ_WRITE; rfl
    simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw,
          arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw, hfl, lift]
    apply UScalar.eq_of_val_eq
    change (oldPte.toNat ||| 2) % 2 ^ 32 = (oldPte ||| 0x2#32).toNat
    have : (oldPte ||| 0x2#32).toNat = oldPte.toNat ||| 2 := by simp [BitVec.toNat_or]
    rw [this]; omega
  have hkr : arch_x86_core.paging.kernel_root_slot
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry index = ok none := by
    unfold arch_x86_core.paging.kernel_root_slot
    have ha := usize_add_eq 786432#usize 769#usize 787201#usize (by scalar_tac) (by scalar_tac)
    have hnge : ¬ (787201 ≤ index.val) := by omega
    simp [arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.is_pae,
          root_base_legacy, ha, hnge]
  have hwe : arch_x86_core.paging.write_entry
      arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
      ModelHw32.hardwareInst ctx.hw index ⟨oldPte ||| 0x2#32⟩ = ok (⟨oldPte⟩, hw') := by
    unfold arch_x86_core.paging.write_entry arch_x86_core.paging.write_live_entry
    rw [swap_leaf_entry_updates_walkLegacy ctx.hw index ⟨oldPte ||| 0x2#32⟩ hpg hinv hidx hpde_p hpde_w]
    simp [hkr]; exact ⟨rfl, rfl⟩
  have hcow_step : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c : arch_x86_core.core_state.Core H)
      (ix : Std.Usize) (old new : E) (fr : Std.U64) (t : H),
      arch_x86_core.live_paging.load_entry HI c.hw ix = ok old →
      EI.page old = ok fr → HI.arch_ring0FrameRefsInst.references c.hw fr = ok 1#u32 →
      EI.is_foreign_entry old = ok false → EI.with_hw_writable_entry old = ok new →
      arch_x86_core.paging.write_entry EI HI c.hw ix new = ok (old, t) →
      arch_x86_core.paging.cow_leaf EI HI c ix = ok { c with hw := t } := by
    intro E H G F EI HI c ix old new fr t h1 h2 h3 h4 h5 h6
    unfold arch_x86_core.paging.cow_leaf; simp [h1, h2, h3, h4, h5, h6]
  have hram_other : ∀ f, f ≠ ptFrame → hw'.ram f = ctx.hw.ram f := by
    intro f hf; funext i; dsimp only [hw']; simp [hf]
  have hroot_eq : hw'.ram ctx.hw.cr3Frame = ctx.hw.ram ctx.hw.cr3Frame :=
    hram_other ctx.hw.cr3Frame (Ne.symm (hinv.pt_not_root index.val hidx hpde_p))
  have hfr_or : frame32 (oldPte ||| 0x2#32) = frame32 oldPte := by unfold frame32; bv_decide
  refine ⟨hcow_step _ _ _ _ _ _ _ _ hload hpage href hfor hwr hwe, ?_, ?_, ?_⟩
  · -- Ring-3 write succeeds in `walkLegacy`!
    rw [walkLegacy_eq]
    have hpd_va : (BitVec.ofNat 32 (index.val * 4096) >>> 22).toNat = index.val / 1024 := by
      simp [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]; omega
    have hpt_va : ((BitVec.ofNat 32 (index.val * 4096) >>> 12) &&& 0x3FF#32).toNat = index.val % 1024 := by
      rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat]
      have : (0x3FF#32).toNat = 1023 := rfl
      rw [this, Nat.and_two_pow_sub_one_eq_mod _ 10, Nat.shiftRight_eq_div_pow]; omega
    have hoff_va : BitVec.setWidth 12 (BitVec.ofNat 32 (index.val * 4096)) = 0#12 := by
      apply BitVec.eq_of_toNat_eq; simp
    have hchk_pd : checkPerm32 (ctx.hw.ram ctx.hw.cr3Frame (index.val / 1024)) ring3Write = true := by
      unfold present32 at hpde_p; simp [checkPerm32, ring3Write, hpde_p, hpde_w, hpde_u]
    have hchk_pt : checkPerm32 (oldPte ||| 0x2#32) ring3Write = true := by
      have hp : (oldPte &&& 0x1#32) ≠ 0#32 := by unfold present32 at hpte_p; simpa using hpte_p
      unfold checkPerm32 ring3Write
      have h1 : ((oldPte ||| 0x2#32) &&& 0x1#32 != 0#32) = true := by
        have : (oldPte ||| 0x2#32) &&& 0x1#32 = oldPte &&& 0x1#32 := by bv_decide
        rw [this]; simpa using hp
      have h2 : ((oldPte ||| 0x2#32) &&& 0x4#32 != 0#32) = true := by
        have : (oldPte ||| 0x2#32) &&& 0x4#32 = oldPte &&& 0x4#32 := by bv_decide
        rw [this]; simpa using hpte_u
      have h3 : ((oldPte ||| 0x2#32) &&& 0x2#32 != 0#32) = true := by bv_decide
      simp [h1, h2, h3]
    simp only [hpd_va, hpt_va, hoff_va, ModelHw32.physMem]
    change (if !checkPerm32 (hw'.ram ctx.hw.cr3Frame (index.val / 1024)) ring3Write then none
            else if !checkPerm32 (hw'.ram (frame32 (hw'.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024)) ring3Write then none
            else some (frame32 (hw'.ram (frame32 (hw'.ram ctx.hw.cr3Frame (index.val / 1024))) (index.val % 1024)), 0#12)) = _
    rw [congrFun hroot_eq (index.val / 1024), hchk_pd]
    have hslot : hw'.ram ptFrame ptIdx = (oldPte ||| 0x2#32) := by dsimp only [hw']; simp
    change (if !true then none else if !checkPerm32 (hw'.ram ptFrame ptIdx) ring3Write then none
            else some (frame32 (hw'.ram ptFrame ptIdx), 0#12)) = _
    rw [hslot, hchk_pt, hfr_or]; rfl
  · -- `absHw32 hw' = absHw32 ctx.hw`
    have hzero_eq : hw'.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame :=
      hram_other _ (Ne.symm (hinv.pt_not_zero index.val hidx hpde_p))
    have hcr3 : hw'.cr3Frame = ctx.hw.cr3Frame := rfl
    unfold absHw32; congr 1
    · funext _ va; unfold absUserPage32
      by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hv, hcr3, congrFun hroot_eq (va.toNat / 4096 / 1024)]
        by_cases hpj : present32 (ctx.hw.ram ctx.hw.cr3Frame (va.toNat / 4096 / 1024)) = true
        · simp only [hpj, ↓reduceIte]
          have hdata_eq : hw'.ram (frame32 (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (va.toNat / 4096 / 1024))) (va.toNat / 4096 % 1024))) =
              ctx.hw.ram (frame32 (ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (va.toNat / 4096 / 1024))) (va.toNat / 4096 % 1024))) :=
            hram_other _ (hinv.pt_not_data index.val (va.toNat / 4096) hidx hv.2 hpde_p hpj)
          by_cases heq : va.toNat / 4096 = index.val
          · have hslot : hw'.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (va.toNat / 4096 / 1024))) (va.toNat / 4096 % 1024) =
                (oldPte ||| 0x2#32) := by rw [heq]; dsimp only [hw', ptFrame, ptIdx]; simp
            rw [hslot]
            have hor_p : present32 (oldPte ||| 0x2#32) = true := by
              have : (oldPte ||| 0x2#32) &&& 0x1#32 = oldPte &&& 0x1#32 := by bv_decide
              unfold present32 at hpte_p ⊢; rw [this]; exact hpte_p
            have hor_ro : ((oldPte ||| 0x2#32) &&& 0x200#32 != 0#32) = false := by
              have : (oldPte ||| 0x2#32) &&& 0x200#32 = oldPte &&& 0x200#32 := by bv_decide
              rw [this, hpte_ro]; rfl
            have hor_for : ((oldPte ||| 0x2#32) &&& 0x800#32 != 0#32) = false := by
              have : (oldPte ||| 0x2#32) &&& 0x800#32 = oldPte &&& 0x800#32 := by bv_decide
              rw [this, hpte_for]; rfl
            unfold decodeLeafPte32
            rw [heq] at hdata_eq ⊢
            simp only [hor_p, hor_ro, hor_for, hpte_p, hpte_ro, hpte_for, hfr_or,
                       Bool.not_false, ↓reduceIte, bne_self_eq_false, Bool.false_eq_true]
            exact congrArg (ArchAbiSpec.PageState.privatePage ArchAbiSpec.Protection.readWrite true) hdata_eq
          · have hneq := hinv.pt_unique index.val (va.toNat / 4096) hidx hv.2 heq hpde_p hpj
            have hpte_eq : hw'.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (va.toNat / 4096 / 1024))) (va.toNat / 4096 % 1024) =
                ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (va.toNat / 4096 / 1024))) (va.toNat / 4096 % 1024) := by
              dsimp only [hw', ptFrame, ptIdx]; simp only [hneq, ↓reduceIte]
            rw [hpte_eq]; unfold decodeLeafPte32; dsimp only
            have hzf_eq : hw'.zeroFrame = ctx.hw.zeroFrame := rfl
            rw [hzf_eq, hdata_eq, hzero_eq]
        · simp [hpj]
      · simp [hv]
    · funext f
      change (if ctx.hw.isShared f then hw'.ram f else hw'.ram ctx.hw.zeroFrame) =
             (if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame)
      split_ifs with hf
      · exact hram_other f (by
          intro heq; subst heq
          have := hinv.pt_not_shared index.val hidx hpde_p
          rw [this] at hf; exact Bool.false_ne_true hf)
      · exact hzero_eq
  · -- `LegacyInv hw'`
    refine
      { self_present  := by rw [congrFun hroot_eq 768]; exact hinv.self_present
        self_writable := by rw [congrFun hroot_eq 768]; exact hinv.self_writable
        self_frame    := by rw [congrFun hroot_eq 768]; exact hinv.self_frame
        kernel_prot   := by
          intro pdIdx hge hlt
          change (hw'.ram ctx.hw.cr3Frame pdIdx &&& 0x4#32) = 0#32
          rw [congrFun hroot_eq pdIdx]; exact hinv.kernel_prot pdIdx hge hlt
        pt_not_root   := by
          intro j hj hp; rw [congrFun hroot_eq (j / 1024)] at hp ⊢; exact hinv.pt_not_root j hj hp
        pt_not_zero   := by
          intro j hj hp; rw [congrFun hroot_eq (j / 1024)] at hp ⊢; exact hinv.pt_not_zero j hj hp
        pt_not_shared := by
          intro j hj hp; rw [congrFun hroot_eq (j / 1024)] at hp ⊢; exact hinv.pt_not_shared j hj hp
        pt_not_data   := by
          intro j1 j2 hj1 hj2 hp1 hp2
          rw [congrFun hroot_eq (j1 / 1024)] at hp1 ⊢
          rw [congrFun hroot_eq (j2 / 1024)] at hp2 ⊢
          by_cases heq : j2 = index.val
          · subst heq
            have hslot : hw'.ram ptFrame ptIdx = (oldPte ||| 0x2#32) := by dsimp only [hw']; simp
            change frame32 (hw'.ram ptFrame ptIdx) ≠ _
            rw [hslot, hfr_or]; exact hinv.pt_not_data j1 index.val hj1 hidx hp1 hpde_p
          · have hneq := hinv.pt_unique index.val j2 hidx hj2 heq hpde_p hp2
            have hpte_eq : hw'.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (j2 / 1024))) (j2 % 1024) =
                ctx.hw.ram (frame32 (ctx.hw.ram ctx.hw.cr3Frame (j2 / 1024))) (j2 % 1024) := by
              dsimp only [hw', ptFrame, ptIdx]; simp only [hneq, ↓reduceIte]
            rw [hpte_eq]; exact hinv.pt_not_data j1 j2 hj1 hj2 hp1 hp2
        pt_distinct   := by
          intro k1 k2 hk1 hk2 hne hp1 hp2
          rw [congrFun hroot_eq k1] at hp1 ⊢; rw [congrFun hroot_eq k2] at hp2 ⊢
          exact hinv.pt_distinct k1 k2 hk1 hk2 hne hp1 hp2
        refs_lt_max   := hinv.refs_lt_max }

end LegacyHardwareModel
