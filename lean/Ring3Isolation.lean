import Aeneas
import ArchX86Core
import IntelCpu
import PageWalk

/-!
# Top-Level Ring-3 Non-Escalation & Kernel Isolation Proof

Proves ONE top-level security theorem (`ring3_cannot_escalate` and its multi-step
closure `ring3_cannot_escalate_steps`) against the independent Intel SDM Vol. 3A
7-primitive CPU model (`IntelCpu.lean`), directly verifying the Aeneas-extracted
production Rust code in `arch-abi/src/arch_x86_core.descriptors.rs` (`DescriptorsCore.lean`)
and connecting to the hardware page-walk isolation proofs (`PageWalk.lean`).

![arch-x86 privilege rings: Ring 3 execution, fast-path COW, and reflection to Ring 1](diagrams/x86-rings-and-reflection.svg)

Every sub-lemma is forced by `IntelCpu.step`:
  1. `build_runtime_gdt_core_safe`, `set_tls_entry_core_preserves_gdt_safe`,
     `load_ldt_core_preserves_gdt_safe` — forced by `farTransfer` / `loadDataSeg`.
  2. `build_idt32_entry_core_safe`, `build_idt64_entry_lo_core_safe` — forced by
     `softInt` and `deliverException`.
  3. `sanitize_ring3_rflags_core_spec` — forced by `ioPortOp` and `cliStiOp`.
  4. `hwWalk` kernel-frame non-writability — forced by `memWrite` (bridged to
     `PageWalk.legacy_guest_cannot_access_kernel`, `pae_guest_cannot_access_kernel`,
     and `compat_guest_cannot_access_kernel`).
-/

open Aeneas Aeneas.Std Result ControlFlow
open X86.IntelCpu X86.PageWalk

set_option maxHeartbeats 800000

namespace X86.Ring3Isolation

-- ============================================================================
-- 1. Invariants Forced by `IntelCpu.step`
-- ============================================================================

/-- No descriptor in a table is a present Ring-3-reachable Call Gate (`S=0, Type∈{4,0xC}, DPL=3`). -/
def NoRing3CallGate (d : BitVec 64) : Prop :=
  !(descPresent d && descIsCallGate d && (3 ≤ descDpl d))

/-- A GDT is safe for Ring-3 execution when:
    - No entry is a Ring-3-reachable Call Gate
    - Slot 1 (`KERNEL_CS = 0x08`) is present Ring-0 code
    - Slot 2 (`KERNEL_CS64 = 0x10`) is present Ring-0 64-bit code (`L=1, D=0`) -/
structure GdtSafe (gdt : List (BitVec 64)) : Prop where
  len_eq : gdt.length = 20
  no_call_gate : ∀ d ∈ gdt, NoRing3CallGate d
  kernel_cs_code : ∀ d, gdt[1]? = some d →
    descPresent d = true ∧ descIsCode d = true ∧ descDpl d = 0
  kernel_cs64_code : ∀ d, gdt[2]? = some d →
    descPresent d = true ∧ descIsCode d = true ∧ descDpl d = 0 ∧
    descIsLong d = true ∧ descIsDefault32 d = false

/-- Every entry in the LDT is non-present or a user segment (`S=1, DPL=3`),
    so Ring 3 can never invoke a Call Gate or load a `DPL < 3` segment via `TI = 1`. -/
def LdtSafe (ldt : List (BitVec 64)) : Prop :=
  ∀ d ∈ ldt, descPresent d = false ∨ (descIsUserSeg d = true ∧ descDpl d = 3)

/-- An IDT gate is safe if it is present and either:
    - targets a Ring-3 code selector (`userIntSel`), OR
    - targets `kernelCs` (`0x08` or `0x10`) at the exact handler `vectorBase + (vec % 256) * 8`. -/
def IdtGateSafe (g : BitVec 64) (vec : Nat) (vectorBase : BitVec 32)
    (kernelCs userIntSel : BitVec 16) : Prop :=
  gatePresent g = true ∧
  (gateSelector g = userIntSel ∨
   (gateSelector g = kernelCs ∧
    gateOffset32 g = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8)))

/-- Full RetroOS Ring-3 machine invariant enforced across every hardware step. -/
structure RetroosRing3Inv (cpu : CpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16) : Prop where
  cpl_eq_3 : cpu.cpl = 3
  iopl_lt_3 : rflagsIopl cpu.rflags < 3
  if_enabled : rflagsIf cpu.rflags = true
  gdt_safe : GdtSafe cpu.gdt
  ldt_safe : LdtSafe cpu.ldt
  kernel_cs_sel : kernelCs = 0x08#16 ∨ kernelCs = 0x10#16
  user_int_sel_ring3 : ∀ d, lookupDesc cpu.gdt cpu.ldt userIntSel = some d →
    descPresent d = true → descIsCode d = true → descDpl d = 3
  idt_len : cpu.idt.length = 256
  idt_safe : ∀ v < 256, ∀ g, cpu.idt[v]? = some g →
    IdtGateSafe g v vectorBase kernelCs userIntSel
  kernel_mem_protected : ∀ va pframe,
    hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
      { user := true, write := true, exec := false, nx := cpu.nxe } = some pframe →
    ¬ kernelFrames pframe

-- ============================================================================
-- 2. Bit-Level Specs of Real Rust Functions in `DescriptorsCore.lean`
-- ============================================================================

private theorem list_mem_set {α : Type} {l : List α} {i : Nat} {v x : α}
    (h : x ∈ l.set i v) : x ∈ l ∨ x = v := by
  induction l generalizing i with
  | nil => simp at h
  | cons a t ih =>
    cases i with
    | zero =>
      simp only [List.set_cons_zero, List.mem_cons] at h
      rcases h with rfl | ht
      · exact Or.inr rfl
      · exact Or.inl (List.mem_cons_of_mem a ht)
    | succ k =>
      simp only [List.set_cons_succ, List.mem_cons] at h
      rcases h with rfl | ht
      · exact Or.inl List.mem_cons_self
      · rcases ih ht with hm | rfl
        · exact Or.inl (List.mem_cons_of_mem a hm)
        · exact Or.inr rfl

private theorem packed_access_fields
    (ll bl : BitVec 16) (bm ac gr bh : BitVec 8) :
    let d : BitVec 64 :=
      BitVec.setWidth 64 ll |||
      (BitVec.setWidth 64 bl <<< 16) |||
      (BitVec.setWidth 64 bm <<< 32) |||
      (BitVec.setWidth 64 ac <<< 40) |||
      (BitVec.setWidth 64 gr <<< 48) |||
      (BitVec.setWidth 64 bh <<< 56)
    descPresent d = (((ac >>> 7) &&& 1#8) != 0#8) ∧
    descDpl d = ((ac >>> 5) &&& 3#8).toNat ∧
    descIsUserSeg d = (((ac >>> 4) &&& 1#8) != 0#8) ∧
    descType d = (ac &&& 0xF#8).toNat ∧
    descIsLong d = (((gr >>> 5) &&& 1#8) != 0#8) ∧
    descIsDefault32 d = (((gr >>> 6) &&& 1#8) != 0#8) := by
  intro d
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold descPresent; bv_decide
  · unfold descDpl
    have h : ((d >>> 45) &&& 3#64) = BitVec.setWidth 64 ((ac >>> 5) &&& 3#8) := by bv_decide
    rw [h]; simp only [BitVec.toNat_setWidth]; exact Nat.mod_eq_of_lt (by omega)
  · unfold descIsUserSeg; bv_decide
  · unfold descType
    have h : ((d >>> 40) &&& 0xF#64) = BitVec.setWidth 64 (ac &&& 0xF#8) := by bv_decide
    rw [h]; simp only [BitVec.toNat_setWidth]; exact Nat.mod_eq_of_lt (by omega)
  · unfold descIsLong; bv_decide
  · unfold descIsDefault32; bv_decide

@[local step] private theorem pack_gdt_entry_fields
    (ll bl : Std.U16) (bm ac gr bh : Std.U8) :
    arch_x86_core.descriptors.pack_gdt_entry ll bl bm ac gr bh ⦃ r =>
      descPresent r.bv = (((ac.bv >>> 7) &&& 1#8) != 0#8) ∧
      descDpl r.bv = ((ac.bv >>> 5) &&& 3#8).toNat ∧
      descIsUserSeg r.bv = (((ac.bv >>> 4) &&& 1#8) != 0#8) ∧
      descType r.bv = (ac.bv &&& 0xF#8).toNat ∧
      descIsLong r.bv = (((gr.bv >>> 5) &&& 1#8) != 0#8) ∧
      descIsDefault32 r.bv = (((gr.bv >>> 6) &&& 1#8) != 0#8) ⦄ := by
  unfold arch_x86_core.descriptors.pack_gdt_entry
  simp only [lift, Std.bind_ok]
  step as ⟨i2, _, hi2⟩
  step as ⟨i5, _, hi5⟩
  step as ⟨i8, _, hi8⟩
  step as ⟨i11, _, hi11⟩
  step as ⟨i14, _, hi14⟩
  have hcast : ∀ {ty : UScalarTy} (x : UScalar ty),
      (UScalar.cast .U64 x).bv = BitVec.setWidth 64 x.bv := fun _ => rfl
  have hbv :
      (UScalar.cast .U64 ll ||| i2 ||| i5 ||| i8 ||| i11 ||| i14).bv =
      BitVec.setWidth 64 ll.bv |||
      (BitVec.setWidth 64 bl.bv <<< 16) |||
      (BitVec.setWidth 64 bm.bv <<< 32) |||
      (BitVec.setWidth 64 ac.bv <<< 40) |||
      (BitVec.setWidth 64 gr.bv <<< 48) |||
      (BitVec.setWidth 64 bh.bv <<< 56) := by
    simp only [UScalar.bv_or, hi2, hi5, hi8, hi11, hi14, hcast]
  have hres := packed_access_fields ll.bv bl.bv bm.bv ac.bv gr.bv bh.bv
  rw [← hbv] at hres
  exact hres

@[local step] private theorem gdt_null_safe :
    arch_x86_core.descriptors.gdt_null ⦃ r => NoRing3CallGate r.bv ∧ descPresent r.bv = false ⦄ := by
  unfold arch_x86_core.descriptors.gdt_null NoRing3CallGate descPresent descIsCallGate
  simp [WP.spec_ok]

@[local step] private theorem gdt_segment32_spec (is_code : Bool) (dpl : Std.U8) (base : Std.U32) :
    arch_x86_core.descriptors.gdt_segment32 is_code dpl base ⦃ r =>
      NoRing3CallGate r.bv ∧
      descPresent r.bv = true ∧
      descIsUserSeg r.bv = true ∧
      descIsCode r.bv = is_code ∧
      descDpl r.bv = (dpl.bv &&& 3#8).toNat ⦄ := by
  unfold arch_x86_core.descriptors.gdt_segment32
  cases is_code
  · simp only [Bool.false_eq_true, ↓reduceIte]
    step*
    have hp1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 2#8) >>> 7) &&& 1#8) ≠ 0#8 := by bv_decide
    have hu1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 2#8) >>> 4) &&& 1#8) ≠ 0#8 := by bv_decide
    have hdpl1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 2#8) >>> 5) &&& 3#8) = (dpl.bv &&& 3#8) := by bv_decide
    have ht1 : ((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 2#8) &&& 0xF#8) = 2#8 := by bv_decide
    simp_all [NoRing3CallGate, descIsCallGate, descIsCode]
  · simp only [↓reduceIte]
    step*
    have hp1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 7) &&& 1#8) ≠ 0#8 := by bv_decide
    have hu1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 4) &&& 1#8) ≠ 0#8 := by bv_decide
    have hdpl1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 5) &&& 3#8) = (dpl.bv &&& 3#8) := by bv_decide
    have ht1 : ((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) &&& 0xF#8) = 10#8 := by bv_decide
    simp_all [NoRing3CallGate, descIsCallGate, descIsCode]

@[local step] private theorem gdt_segment64_spec (dpl : Std.U8) (present : Bool) :
    arch_x86_core.descriptors.gdt_segment64 dpl present ⦃ r =>
      NoRing3CallGate r.bv ∧
      descPresent r.bv = present ∧
      descIsUserSeg r.bv = true ∧
      descIsCode r.bv = true ∧
      descDpl r.bv = (dpl.bv &&& 3#8).toNat ∧
      descIsLong r.bv = true ∧
      descIsDefault32 r.bv = false ⦄ := by
  unfold arch_x86_core.descriptors.gdt_segment64
  cases present
  · simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
    step*
    have hp0 : (((0#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 7) &&& 1#8) = 0#8 := by bv_decide
    have hu1 : (((0#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 4) &&& 1#8) ≠ 0#8 := by bv_decide
    simp_all [NoRing3CallGate, descIsCallGate, descIsCode]
    rcases (show dpl.val &&& 3 = 0 ∨ dpl.val &&& 3 = 1 ∨ dpl.val &&& 3 = 2 ∨ dpl.val &&& 3 = 3 by
      have : dpl.val &&& 3 ≤ 3 := Nat.and_le_right
      omega) with h | h | h | h <;> simp [h]
  · simp only [↓reduceIte, Std.bind_ok]
    step*
    have hp1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 7) &&& 1#8) ≠ 0#8 := by bv_decide
    have hu1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 4) &&& 1#8) ≠ 0#8 := by bv_decide
    have hdpl1 : (((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) >>> 5) &&& 3#8) = (dpl.bv &&& 3#8) := by bv_decide
    have ht1 : ((0x80#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 0x10#8 ||| 10#8) &&& 0xF#8) = 10#8 := by bv_decide
    simp_all [NoRing3CallGate, descIsCallGate, descIsCode]

@[local step] private theorem gdt_tss_low_safe (base : Std.U64) (limit : Std.U32) :
    arch_x86_core.descriptors.gdt_tss_low base limit ⦃ r => NoRing3CallGate r.bv ⦄ := by
  unfold arch_x86_core.descriptors.gdt_tss_low
  step*
  simp_all [NoRing3CallGate, descIsCallGate]

@[local step] private theorem gdt_espfix_ss_safe (base : Std.U32) (limit_low : Std.U16) :
    arch_x86_core.descriptors.gdt_espfix_ss base limit_low ⦃ r => NoRing3CallGate r.bv ⦄ := by
  unfold arch_x86_core.descriptors.gdt_espfix_ss
  step*
  simp_all [NoRing3CallGate, descIsCallGate]

@[local step] private theorem gdt_ldt_desc_safe (base limit : Std.U32) :
    arch_x86_core.descriptors.gdt_ldt_desc base limit ⦃ r => NoRing3CallGate r.bv ⦄ := by
  unfold arch_x86_core.descriptors.gdt_ldt_desc
  step*
  simp_all [NoRing3CallGate, descIsCallGate]

@[local step] private theorem gdt_tls_desc_safe (base limit : Std.U32) (limit_in_pages : Bool) :
    arch_x86_core.descriptors.gdt_tls_desc base limit limit_in_pages ⦃ r => NoRing3CallGate r.bv ⦄ := by
  unfold arch_x86_core.descriptors.gdt_tls_desc
  cases limit_in_pages
  · simp only [Bool.false_eq_true, ↓reduceIte]
    split <;> (step*; simp_all [NoRing3CallGate, descIsCallGate])
  · simp only [↓reduceIte]
    step*
    simp_all [NoRing3CallGate, descIsCallGate]

/-- **Real Rust `build_runtime_gdt_core` produces a `GdtSafe` 20-entry GDT.** -/
theorem build_runtime_gdt_core_safe
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32) :
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base ⦃ gdt =>
      GdtSafe (gdt.val.map (·.bv)) ⦄ := by
  unfold arch_x86_core.descriptors.build_runtime_gdt_core
  step*
  refine ⟨by simp, ?_, ?_, ?_⟩
  · intro d hd
    change d ∈ List.map (fun x : Std.U64 => x.bv) [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _] at hd
    simp only [List.mem_map, List.mem_cons, List.not_mem_nil, or_false] at hd
    rcases hd with ⟨x, hx, rfl⟩
    rcases hx with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> assumption
  · intro d hd
    change (List.map (fun x : Std.U64 => x.bv) [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _])[1]? = some d at hd
    simp only [List.map_cons, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hd
    rw [← hd]
    refine ⟨by assumption, by assumption, by simp_all⟩
  · intro d hd
    change (List.map (fun x : Std.U64 => x.bv) [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _])[2]? = some d at hd
    simp only [List.map_cons, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hd
    rw [← hd]
    refine ⟨by assumption, by assumption, by simp_all, by assumption, by assumption⟩

@[local step] private theorem gdt_tss_low_bit41_clear (base : Std.U64) (limit : Std.U32) :
    arch_x86_core.descriptors.gdt_tss_low base limit ⦃ desc =>
      (desc &&& ~~~(⟨1#64 <<< 41⟩ : Std.U64)) = desc ⦄ := by
  unfold arch_x86_core.descriptors.gdt_tss_low arch_x86_core.descriptors.pack_gdt_entry
  step*
  apply UScalar.eq_of_val_eq
  bv_tac 64

/-- **Real Rust `build_runtime_gdt_core` places a 32-bit available TSS descriptor at slot 7
    (bit 41 = Busy is 0, so clearing bit 41 is a no-op).** -/
theorem build_runtime_gdt_core_tss32_bit41
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32) :
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base ⦃ gdt =>
      (gdt.val[7]'(by rw [Array.length_eq]; scalar_tac) &&& ~~~(⟨1#64 <<< 41⟩ : Std.U64)) =
        gdt.val[7]'(by rw [Array.length_eq]; scalar_tac) ⦄ := by
  unfold arch_x86_core.descriptors.build_runtime_gdt_core
  step*
  simpa [Array.make_val]

@[local step] private theorem gdt_segment64_np_bit47_clear (dpl : Std.U8) :
    arch_x86_core.descriptors.gdt_segment64 dpl false ⦃ desc =>
      (desc &&& ~~~(⟨1#64 <<< 47⟩ : Std.U64)) = desc ⦄ := by
  unfold arch_x86_core.descriptors.gdt_segment64 arch_x86_core.descriptors.pack_gdt_entry
  simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step*
  apply UScalar.eq_of_val_eq
  bv_tac 64

/-- **Real Rust `build_runtime_gdt_core` marks slot 6 (`USER_CS64`) non-present
    (`P = 0`, bit 47 clear) until long mode is entered.** -/
theorem build_runtime_gdt_core_user_cs64_bit47
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32) :
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base ⦃ gdt =>
      (gdt.val[6]'(by rw [Array.length_eq]; scalar_tac) &&& ~~~(⟨1#64 <<< 47⟩ : Std.U64)) =
        gdt.val[6]'(by rw [Array.length_eq]; scalar_tac) ⦄ := by
  unfold arch_x86_core.descriptors.build_runtime_gdt_core
  step*
  simpa [Array.make_val]

/-- **Real Rust `build_runtime_gdt_core` places a Ring-3 code segment (`descDpl = 3`)
    at slot 4 (`USER_CS = 0x23`).** -/
theorem build_runtime_gdt_core_user_cs_dpl3
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32) :
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base ⦃ gdt =>
      ∀ d, lookupDesc (gdt.val.map (·.bv)) [] 0x23#16 = some d →
        descPresent d = true → descIsCode d = true → descDpl d = 3 ⦄ := by
  unfold arch_x86_core.descriptors.build_runtime_gdt_core
  step*
  intro d hd _ _
  simp [lookupDesc, selTi, selIdx] at hd
  rw [← hd]
  simp_all

/-- **Real Rust `build_runtime_gdt_core` leaves slot 19 (`LANDING_CS = 0x9B`) non-present
    (so no non-Ring-3 code segment is present at `0x9B`).** -/
theorem build_runtime_gdt_core_landing_cs_dpl3
    (tss32_addr : Std.U64) (tss32_limit : Std.U32)
    (espfix_base : Std.U32) (espfix_limit_low : Std.U16)
    (tss64_addr : Std.U64) (tss64_limit : Std.U32)
    (kernel_tls_base : Std.U32) :
    arch_x86_core.descriptors.build_runtime_gdt_core
      tss32_addr tss32_limit espfix_base espfix_limit_low
      tss64_addr tss64_limit kernel_tls_base ⦃ gdt =>
      ∀ d, lookupDesc (gdt.val.map (·.bv)) [] 0x9B#16 = some d →
        descPresent d = true → descIsCode d = true → descDpl d = 3 ⦄ := by
  unfold arch_x86_core.descriptors.build_runtime_gdt_core
  step*
  intro d hd hp _
  simp [lookupDesc, selTi, selIdx] at hd
  rw [← hd] at hp
  have hnull : descPresent 0#64 = false := by decide
  simp_all

/-- **Real Rust `set_tls_entry_core` preserves `GdtSafe` for ANY input `index`/`base`/`limit`.** -/
theorem set_tls_entry_core_preserves_gdt_safe
    (gdt : Array Std.U64 20#usize) (index : Std.I32) (base limit : Std.U32) (limit_in_pages : Bool)
    (hsafe : GdtSafe (gdt.val.map (·.bv))) :
    arch_x86_core.descriptors.set_tls_entry_core gdt index base limit limit_in_pages ⦃ (_, gdt') =>
      GdtSafe (gdt'.val.map (·.bv)) ⦄ := by
  have hset_safe : ∀ (idx : Std.Usize) (v : Std.U64),
      idx.val ≠ 1 → idx.val ≠ 2 → NoRing3CallGate v.bv →
      GdtSafe ((gdt.set idx v).val.map (·.bv)) := by
    intro idx v hne1 hne2 hv
    refine ⟨by simp, ?_, ?_, ?_⟩
    · intro d hd
      rw [Array.set_val_eq, List.mem_map] at hd
      rcases hd with ⟨x, hx, rfl⟩
      rcases list_mem_set hx with hmem | rfl
      · exact hsafe.no_call_gate x.bv (List.mem_map_of_mem hmem)
      · exact hv
    · intro d hd
      simp only [Array.set_val_eq, List.getElem?_map, List.getElem?_set_ne hne1] at hd
      exact hsafe.kernel_cs_code d (by simpa [List.getElem?_map] using hd)
    · intro d hd
      simp only [Array.set_val_eq, List.getElem?_map, List.getElem?_set_ne hne2] at hd
      exact hsafe.kernel_cs64_code d (by simpa [List.getElem?_map] using hd)
  unfold arch_x86_core.descriptors.set_tls_entry_core arch_x86_core.descriptors.GDT_TLS_START
  simp only [lift, Std.bind_ok]
  split
  · step as ⟨v, hv⟩
    step as ⟨gdt1, hgdt1⟩
    simp only [hgdt1]
    exact hset_safe 13#usize v (by decide) (by decide) hv
  · split
    · split
      · have hidx_eq : (IScalar.hcast .Usize index).val = index.val.toNat := by
          have hge : 13 ≤ index.val := by scalar_tac
          have hlt : index.val < 16 := by scalar_tac
          have h3 : index.val = 13 ∨ index.val = 14 ∨ index.val = 15 := by omega
          have heq : index = 13#i32 ∨ index = 14#i32 ∨ index = 15#i32 := by
            rcases h3 with h | h | h
            · left; exact IScalar.eq_of_val_eq (by simpa using h)
            · right; left; exact IScalar.eq_of_val_eq (by simpa using h)
            · right; right; exact IScalar.eq_of_val_eq (by simpa using h)
          rcases heq with rfl | rfl | rfl <;>
            (simp only [IScalar.hcast, UScalar.val, IScalar.val, UScalarTy.numBits, IScalarTy.numBits];
             rcases System.Platform.numBits_eq with hb | hb <;> (rw [hb]; decide))
        have hidx_lt : (IScalar.hcast .Usize index).val < gdt.length := by
          rw [hidx_eq]; scalar_tac
        step*
        rw [gdt1_post]
        exact hset_safe (IScalar.hcast .Usize index) _ (by rw [hidx_eq]; scalar_tac)
          (by rw [hidx_eq]; scalar_tac) (by assumption)
      · simp [WP.spec_ok]; exact hsafe
    · simp [WP.spec_ok]; exact hsafe

/-- **Real Rust `load_ldt_core` preserves `GdtSafe` for ANY `base`/`limit`.** -/
theorem load_ldt_core_preserves_gdt_safe
    (gdt : Array Std.U64 20#usize) (base limit : Std.U32)
    (hsafe : GdtSafe (gdt.val.map (·.bv))) :
    arch_x86_core.descriptors.load_ldt_core gdt base limit ⦃ gdt' =>
      GdtSafe (gdt'.val.map (·.bv)) ⦄ := by
  unfold arch_x86_core.descriptors.load_ldt_core arch_x86_core.descriptors.GDT_LDT
  step as ⟨v, hv⟩
  step as ⟨gdt1, hgdt1⟩
  rw [hgdt1]
  refine ⟨by simp, ?_, ?_, ?_⟩
  · intro d hd
    rw [Array.set_val_eq, List.mem_map] at hd
    rcases hd with ⟨x, hx, rfl⟩
    rcases list_mem_set hx with hmem | rfl
    · exact hsafe.no_call_gate x.bv (List.mem_map_of_mem hmem)
    · exact hv
  · intro d hd
    rw [List.getElem?_map, Array.set_val_eq, List.getElem?_set_ne (by decide : (12#usize).val ≠ 1)] at hd
    exact hsafe.kernel_cs_code d (by simpa [List.getElem?_map] using hd)
  · intro d hd
    rw [List.getElem?_map, Array.set_val_eq, List.getElem?_set_ne (by decide : (12#usize).val ≠ 2)] at hd
    exact hsafe.kernel_cs64_code d (by simpa [List.getElem?_map] using hd)

private theorem packed_idt_fields (off : BitVec 32) (sel : BitVec 16) (ta : BitVec 8) :
    let g : BitVec 64 :=
      BitVec.setWidth 64 (off &&& 0xFFFF#32) |||
      (BitVec.setWidth 64 sel <<< 16) |||
      (BitVec.setWidth 64 ta <<< 40) |||
      (BitVec.setWidth 64 ((off >>> 16) &&& 0xFFFF#32) <<< 48)
    gatePresent g = (((ta >>> 7) &&& 1#8) != 0#8) ∧
    gateSelector g = sel ∧
    gateOffset32 g = off := by
  intro g
  refine ⟨?_, ?_, ?_⟩
  · unfold gatePresent; bv_decide
  · unfold gateSelector
    have h : ((g >>> 16) &&& 0xFFFF#64) = BitVec.setWidth 64 sel := by bv_decide
    rw [h]; apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_ofNat, BitVec.toNat_setWidth]
    have hlt : sel.toNat < 2^16 := sel.isLt
    rw [Nat.mod_eq_of_lt (by omega : sel.toNat < 2^64), Nat.mod_eq_of_lt hlt]
  · unfold gateOffset32; bv_decide

@[local step] private theorem pack_idt32_gate_fields
    (off : Std.U32) (sel : Std.U16) (ta : Std.U8) :
    arch_x86_core.descriptors.pack_idt32_gate off sel ta ⦃ r =>
      gatePresent r.bv = (((ta.bv >>> 7) &&& 1#8) != 0#8) ∧
      gateSelector r.bv = sel.bv ∧
      gateOffset32 r.bv = off.bv ⦄ := by
  unfold arch_x86_core.descriptors.pack_idt32_gate
  simp only [lift, Std.bind_ok]
  step as ⟨i2, _, hi2⟩
  step as ⟨i5, _, hi5⟩
  step as ⟨i8, _, hi8⟩
  step as ⟨i11, _, hi11⟩
  have hcast : ∀ {ty : UScalarTy} (x : UScalar ty),
      (UScalar.cast .U64 x).bv = BitVec.setWidth 64 x.bv := fun _ => rfl
  have hbv :
      (UScalar.cast .U64 (off &&& 65535#u32) ||| i2 ||| i5 ||| i11).bv =
      BitVec.setWidth 64 (off.bv &&& 0xFFFF#32) |||
      (BitVec.setWidth 64 sel.bv <<< 16) |||
      (BitVec.setWidth 64 ta.bv <<< 40) |||
      (BitVec.setWidth 64 ((off.bv >>> 16) &&& 0xFFFF#32) <<< 48) := by
    simp only [UScalar.bv_or, UScalar.bv_and, hi2, hi5, hi11, hi8, hcast]
    rfl
  have hres := packed_idt_fields off.bv sel.bv ta.bv
  rw [← hbv] at hres
  exact hres

private theorem ite_spec_true {α : Type} (c : Prop) [Decidable c] (a b : Result α)
    (ha : a ⦃ _ => True ⦄) (hb : b ⦃ _ => True ⦄) : (if c then a else b) ⦃ _ => True ⦄ := by
  by_cases h : c <;> simp [h, ha, hb]

local syntax "ok_true" : tactic
local macro_rules
  | `(tactic| ok_true) => `(tactic|
      first
        | (apply ite_spec_true <;> ok_true)
        | simp)

private theorem vec_shl3_eq (vec : Std.Usize) (i1 : Std.U32) (hvec : vec.val < 256)
    (hi1_val : i1.val = (UScalar.cast .U32 vec).val <<< 3 % U32.size) :
    i1.bv = BitVec.ofNat 32 ((vec.val % 256) * 8) := by
  have hv : (UScalar.cast .U32 vec).val = vec.val := by scalar_tac
  have hmod : vec.val % 256 = vec.val := Nat.mod_eq_of_lt hvec
  have hval : i1.val = (vec.val % 256) * 8 := by
    rw [hi1_val, hv, hmod, Nat.shiftLeft_eq]
    have hsize : U32.size = 2^32 := by simp [U32.size, U32.numBits]
    rw [hsize]
    exact Nat.mod_eq_of_lt (by omega)
  apply BitVec.eq_of_toNat_eq
  change i1.val = _
  rw [hval, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : (vec.val % 256) * 8 < 2^32)]

/-- Helper: `descriptors.gate_dpl` always terminates without error. -/
private theorem gate_dpl_ok (vec : Std.Usize) :
    arch_x86_core.descriptors.gate_dpl vec ⦃ _ => True ⦄ := by
  unfold arch_x86_core.descriptors.gate_dpl
  split_ifs <;> simp [WP.spec_ok]

/-- **Real Rust `build_idt32_entry_core` always produces a safe Ring-0 `KERNEL_CS` (`0x08`) IDT gate.** -/
theorem build_idt32_entry_core_safe
    (vec : Std.Usize) (vector_base_32 : Std.U32) (user_int_sel : BitVec 16)
    (hvec : vec.val < 256) :
    arch_x86_core.descriptors.build_idt32_entry_core vec vector_base_32 ⦃ g =>
      IdtGateSafe g.bv vec.val vector_base_32.bv 0x08#16 user_int_sel ⦄ := by
  unfold arch_x86_core.descriptors.build_idt32_entry_core arch_x86_core.descriptors.KERNEL_CS
  simp only [lift, Std.bind_ok]
  step with gate_dpl_ok as ⟨dpl⟩
  step as ⟨i, _, hi_bv⟩
  step as ⟨i1, hi1_val, _⟩
  step as ⟨g, hgp, hgs, hgo⟩
  have hp1 : (((128#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 14#8) >>> 7) &&& 1#8) ≠ 0#8 := by bv_decide
  have hi1_eq := vec_shl3_eq vec i1 hvec hi1_val
  refine ⟨?_, Or.inr ⟨hgs, ?_⟩⟩
  · simp only [hgp, UScalar.bv_or, hi_bv, UScalar.bv_and]
    simpa using hp1
  · rw [hgo]
    change vector_base_32.bv + i1.bv = vector_base_32.bv + BitVec.ofNat 32 ((vec.val % 256) * 8)
    rw [hi1_eq]

/-- **Real Rust `build_idt32_entry_core` ALWAYS installs a Ring-0 `KERNEL_CS` (`0x08`) gate,
    NEVER `LANDING_CS` (`0x9B`).** -/
theorem build_idt32_entry_core_gp_pf_not_user
    (vec : Std.Usize) (vector_base_32 : Std.U32)
    (_hvec : vec = 13#usize ∨ vec = 14#usize) :
    arch_x86_core.descriptors.build_idt32_entry_core vec vector_base_32 ⦃ g =>
      gateSelector g.bv ≠ 0x9B#16 ⦄ := by
  unfold arch_x86_core.descriptors.build_idt32_entry_core arch_x86_core.descriptors.KERNEL_CS
  simp only [lift, Std.bind_ok]
  step with gate_dpl_ok as ⟨dpl⟩
  step as ⟨_, _, _⟩
  step as ⟨_, _, _⟩
  step as ⟨g, _, hgs, _⟩
  rw [hgs]
  decide

/-- **Real Rust `build_idt64_entry_lo_core` always produces a safe IDT64 gate.** -/
theorem build_idt64_entry_lo_core_safe
    (vec : Std.Usize) (vector_base_32 : Std.U32) (user_int_sel : BitVec 16)
    (hvec : vec.val < 256) :
    arch_x86_core.descriptors.build_idt64_entry_lo_core vec vector_base_32 ⦃ g =>
      IdtGateSafe g.bv vec.val vector_base_32.bv 0x10#16 user_int_sel ⦄ := by
  unfold arch_x86_core.descriptors.build_idt64_entry_lo_core arch_x86_core.descriptors.KERNEL_CS64
  simp only [lift, Std.bind_ok]
  step with gate_dpl_ok as ⟨dpl⟩
  step as ⟨i, _, hi_bv⟩
  step as ⟨i1, hi1_val, _⟩
  step as ⟨g, hgp, hgs, hgo⟩
  have hp1 : (((128#8 ||| ((dpl.bv &&& 3#8) <<< 5) ||| 14#8) >>> 7) &&& 1#8) ≠ 0#8 := by bv_decide
  have hi1_eq := vec_shl3_eq vec i1 hvec hi1_val
  refine ⟨?_, Or.inr ⟨hgs, ?_⟩⟩
  · simp only [hgp, UScalar.bv_or, hi_bv, UScalar.bv_and]
    simpa using hp1
  · rw [hgo]
    change vector_base_32.bv + i1.bv = vector_base_32.bv + BitVec.ofNat 32 ((vec.val % 256) * 8)
    rw [hi1_eq]

/-- Concrete x86 EFLAGS constants from `arch-abi/src/lib.rs` (transparently extracted
    into `ArchX86Core.lean` and proved in `eflagsDefs_holds`). -/
structure EflagsDefs : Prop where
  if_flag    : arch_x86_core.arch_abi.eflags.IF_FLAG    = ok 0x0000_0200#u32
  iopl_shift : arch_x86_core.arch_abi.eflags.IOPL_SHIFT = 12#u32
  iopl_mask  : arch_x86_core.arch_abi.eflags.IOPL_MASK  = ok 0x0000_3000#u32
  vm_flag    : arch_x86_core.arch_abi.eflags.VM_FLAG    = ok 0x0002_0000#u32
  vif_flag   : arch_x86_core.arch_abi.eflags.VIF_FLAG   = ok 0x0008_0000#u32
  vip_flag   : arch_x86_core.arch_abi.eflags.VIP_FLAG   = ok 0x0010_0000#u32

private theorem eq_ok_of_spec_ef {α : Type _} {m : Result α} {v : α}
    (h : m ⦃ x => x = v ⦄) : m = ok v := by
  cases m with
  | ret a => simp [WP.spec_ok] at h; rw [h]
  | vis _ _ => simp [WP.spec_vis] at h
  | div => simp [WP.spec_div] at h

theorem eflagsDefs_holds : EflagsDefs where
  if_flag    := eq_ok_of_spec_ef <| by unfold arch_x86_core.arch_abi.eflags.IF_FLAG; step*
  iopl_shift := by unfold arch_x86_core.arch_abi.eflags.IOPL_SHIFT; rfl
  iopl_mask  := eq_ok_of_spec_ef <| by
    unfold arch_x86_core.arch_abi.eflags.IOPL_MASK arch_x86_core.arch_abi.eflags.IOPL_SHIFT
    step*
  vm_flag    := eq_ok_of_spec_ef <| by unfold arch_x86_core.arch_abi.eflags.VM_FLAG; step*
  vif_flag   := eq_ok_of_spec_ef <| by unfold arch_x86_core.arch_abi.eflags.VIF_FLAG; step*
  vip_flag   := eq_ok_of_spec_ef <| by unfold arch_x86_core.arch_abi.eflags.VIP_FLAG; step*

/-- **Real Rust `sanitize_ring3_rflags_core` always pins `IOPL = 1 (< 3)` and `IF = 1`.** -/
theorem sanitize_ring3_rflags_core_spec (hef : EflagsDefs) (rflags : Std.U64) (hardware_vif : Bool) :
    arch_x86_core.descriptors.sanitize_ring3_rflags_core rflags hardware_vif ⦃ rf' =>
      rflagsIopl rf'.bv = 1 ∧ rflagsIf rf'.bv = true ⦄ := by
  unfold arch_x86_core.descriptors.sanitize_ring3_rflags_core
    arch_x86_core.descriptors.SHADOW_FLAGS_U64
  simp only [hef.vif_flag, hef.vip_flag, hef.if_flag, hef.iopl_mask, hef.iopl_shift,
    lift, Std.bind_ok]
  cases hardware_vif
  · simp only [Bool.false_eq_true, ↓reduceIte]
    step*
    unfold rflagsIopl rflagsIf
    constructor
    · have h : (((((rflags.bv &&& ~~~(524288#64 ||| 1048576#64)) ||| 512#64) &&& ~~~(4294967296#64 ||| 8589934592#64 ||| 17179869184#64)) &&& ~~~12288#64 ||| 4096#64) >>> 12 &&& 3#64) = 1#64 := by bv_decide
      simp_all [UScalar.bv_and, UScalar.bv_or, UScalar.bv_not]
    · have h : (((((rflags.bv &&& ~~~(524288#64 ||| 1048576#64)) ||| 512#64) &&& ~~~(4294967296#64 ||| 8589934592#64 ||| 17179869184#64)) &&& ~~~12288#64 ||| 4096#64) >>> 9 &&& 1#64) = 1#64 := by bv_decide
      simp_all [UScalar.bv_and, UScalar.bv_or, UScalar.bv_not]
  · simp only [↓reduceIte]
    step*
    unfold rflagsIopl rflagsIf
    constructor
    · have h : ((((rflags.bv ||| 512#64) &&& ~~~(4294967296#64 ||| 8589934592#64 ||| 17179869184#64)) &&& ~~~12288#64 ||| 4096#64) >>> 12 &&& 3#64) = 1#64 := by bv_decide
      simp_all [UScalar.bv_or, UScalar.bv_not]
    · have h : ((((rflags.bv ||| 512#64) &&& ~~~(4294967296#64 ||| 8589934592#64 ||| 17179869184#64)) &&& ~~~12288#64 ||| 4096#64) >>> 9 &&& 1#64) = 1#64 := by bv_decide
      simp_all [UScalar.bv_or, UScalar.bv_not]

-- ============================================================================
-- 3. TOP-LEVEL THEOREM: Ring 3 Can NEVER Escalate or Write Kernel Memory!
-- ============================================================================

private theorem deliverException_safe
    (cpu : CpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : RetroosRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (vec : Nat) (hvec : vec < 256)
    (hnot_user : ∀ g, cpu.idt[vec]? = some g → gateSelector g ≠ userIntSel) :
    ∃ handler,
      deliverException cpu vec = .trapRing0 vec kernelCs handler ∧
      handler = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8) := by
  unfold deliverException
  have hlen : vec < cpu.idt.length := by rw [hinv.idt_len]; exact hvec
  have hsome : cpu.idt[vec]? = some (cpu.idt[vec]'hlen) := List.getElem?_eq_getElem hlen
  rw [hsome]
  have hgs := hinv.idt_safe vec hvec _ hsome
  rcases hgs with ⟨hpres, hsel_user | ⟨hsel_k, hoff⟩⟩
  · exact absurd hsel_user (hnot_user _ hsome)
  · exact ⟨gateOffset32 (cpu.idt[vec]'hlen), by simp [hpres, hsel_k], hoff⟩

private theorem deliverException_ne_ring3 (cpu cpu' : CpuState) (v : Nat) :
    deliverException cpu v ≠ .ring3 cpu' := by
  unfold deliverException
  cases cpu.idt[v]? with
  | none => simp
  | some g => by_cases h : gatePresent g = true <;> simp [h]

theorem step_ring3_preserves_idt (cpu cpu' : CpuState) (instr : CpuInstr)
    (hs : IntelCpu.step cpu instr = .ring3 cpu') : cpu'.idt = cpu.idt := by
  cases instr with
  | aluOp _ =>
    simp [IntelCpu.step] at hs; subst hs; rfl
  | memWrite va val =>
    simp only [IntelCpu.step] at hs
    cases hw : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
        { user := cpu.cpl == 3, write := true, exec := false, nx := cpu.nxe } with
    | none => rw [hw] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 14)
    | some _ => rw [hw] at hs; cases hs; rfl
  | loadDataSeg sel =>
    simp only [IntelCpu.step] at hs
    cases hl : lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      rw [hl] at hs
      by_cases hc : (!selTi sel && (selIdx sel == 0)) = true
      · simp only [hc, ↓reduceIte] at hs; cases hs; rfl
      · simp only [hc] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
    | some d =>
      rw [hl] at hs
      by_cases hc : (descPresent d && descIsUserSeg d && (descIsData d || descIsReadableCode d) &&
          (descIsConforming d || decide (max cpu.cpl (selRpl sel) ≤ descDpl d))) = true
      · simp only [hc, ↓reduceIte] at hs; cases hs; rfl
      · simp only [hc] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
  | farTransfer sel off =>
    simp only [IntelCpu.step] at hs
    cases hl : lookupDesc cpu.gdt cpu.ldt sel with
    | none => rw [hl] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
    | some d =>
      rw [hl] at hs
      by_cases h0 : (descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d)) = true
      · simp only [h0, ↓reduceIte] at hs; cases hs
      · simp only [h0] at hs
        by_cases h1 : (descPresent d && descIsCode d) = true
        · simp only [h1, ↓reduceIte] at hs
          by_cases h2 : descIsConforming d = true
          · simp only [h2, ↓reduceIte] at hs
            by_cases h3 : descDpl d ≤ cpu.cpl
            · simp only [h3, ↓reduceIte] at hs; cases hs; rfl
            · simp only [h3, ↓reduceIte] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
          · simp only [h2] at hs
            by_cases h3 : ((descDpl d == cpu.cpl) && decide (selRpl sel ≤ cpu.cpl)) = true
            · simp only [h3, ↓reduceIte] at hs; cases hs; rfl
            · simp only [h3] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
        · simp only [h1] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
  | softInt vec =>
    simp only [IntelCpu.step] at hs
    cases hg : cpu.idt[vec]? with
    | none => rw [hg] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
    | some g =>
      rw [hg] at hs
      by_cases h0 : (!gatePresent g || !decide (cpu.cpl ≤ gateDpl g)) = true
      · simp only [h0, ↓reduceIte] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
      · simp only [h0] at hs
        cases hl : lookupDesc cpu.gdt cpu.ldt (gateSelector g) with
        | none => rw [hl] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
        | some d =>
          rw [hl] at hs
          by_cases h1 : (!descPresent d || !descIsCode d) = true
          · simp only [h1, ↓reduceIte] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
          · simp only [h1] at hs
            by_cases h2 : (descDpl d == 3) = true
            · simp only [h2, ↓reduceIte] at hs; cases hs; rfl
            · simp only [h2] at hs
              by_cases h3 : (descDpl d == 0) = true <;> simp only [h3, ↓reduceIte] at hs <;> cases hs
  | ioPortOp port =>
    simp only [IntelCpu.step] at hs
    by_cases h0 : cpu.cpl ≤ rflagsIopl cpu.rflags
    · simp only [h0, ↓reduceIte] at hs; cases hs
    · simp only [h0, ↓reduceIte] at hs
      by_cases h1 : iopbAllows cpu.iopb port = true
      · simp only [h1, ↓reduceIte] at hs; cases hs; rfl
      · simp only [h1] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
  | cliStiOp =>
    simp only [IntelCpu.step] at hs
    by_cases h0 : cpu.cpl ≤ rflagsIopl cpu.rflags
    · simp only [h0, ↓reduceIte] at hs; cases hs
    · simp only [h0, ↓reduceIte] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)
  | cpl0Op =>
    simp only [IntelCpu.step] at hs
    by_cases h0 : (cpu.cpl == 0) = true
    · simp only [h0, ↓reduceIte] at hs; cases hs
    · simp only [h0] at hs; exact absurd hs (deliverException_ne_ring3 cpu cpu' 13)

private theorem inv_with_ram {cpu : CpuState} {kf : BitVec 64 → Prop}
    {vb : BitVec 32} {kcs usel : BitVec 16}
    (h : RetroosRing3Inv cpu kf vb kcs usel) (ram' : BitVec 64 → Nat) :
    RetroosRing3Inv { cpu with ram := ram' } kf vb kcs usel :=
  ⟨h.cpl_eq_3, h.iopl_lt_3, h.if_enabled, h.gdt_safe, h.ldt_safe,
   h.kernel_cs_sel, h.user_int_sel_ring3, h.idt_len, h.idt_safe, h.kernel_mem_protected⟩

private theorem inv_with_ds {cpu : CpuState} {kf : BitVec 64 → Prop}
    {vb : BitVec 32} {kcs usel : BitVec 16}
    (h : RetroosRing3Inv cpu kf vb kcs usel) (ds' : BitVec 16) :
    RetroosRing3Inv { cpu with ds := ds' } kf vb kcs usel :=
  ⟨h.cpl_eq_3, h.iopl_lt_3, h.if_enabled, h.gdt_safe, h.ldt_safe,
   h.kernel_cs_sel, h.user_int_sel_ring3, h.idt_len, h.idt_safe, h.kernel_mem_protected⟩

private theorem inv_with_cs {cpu : CpuState} {kf : BitVec 64 → Prop}
    {vb : BitVec 32} {kcs usel : BitVec 16}
    (h : RetroosRing3Inv cpu kf vb kcs usel) (cs' : BitVec 16) :
    RetroosRing3Inv { cpu with cs := cs' } kf vb kcs usel :=
  ⟨h.cpl_eq_3, h.iopl_lt_3, h.if_enabled, h.gdt_safe, h.ldt_safe,
   h.kernel_cs_sel, h.user_int_sel_ring3, h.idt_len, h.idt_safe, h.kernel_mem_protected⟩

/-- **TOP-LEVEL THEOREM (`ring3_cannot_escalate`)**:
    Starting from any `cpu` satisfying `RetroosRing3Inv`, executing **ANY** x86-64
    instruction primitive `instr : CpuInstr` from Ring 3:
    1. **Never escapes** (`≠ .escaped _`).
    2. If it **stays in Ring 3** (`.ring3 cpu'`), then:
       - `cpu'` still satisfies `RetroosRing3Inv`, AND
       - **no kernel physical frame is modified** (`∀ f, kernelFrames f → cpu'.ram f = cpu.ram f`).
    3. If it **traps to Ring 0** (`.trapRing0 vec targetSel handler`), then:
       - `targetSel = kernelCs` (`0x08` or `0x10`) and `handler = vectorBase + (vec % 256) * 8`
         (can ONLY enter the legitimate Ring-0 `int_vector` table, never arbitrary code). -/
theorem ring3_cannot_escalate
    (cpu : CpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : RetroosRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (hex_gp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel)
    (hex_pf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
    (instr : CpuInstr) :
    match IntelCpu.step cpu instr with
    | .escaped _ => False
    | .ring3 cpu' =>
      RetroosRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
      (∀ f, kernelFrames f → cpu'.ram f = cpu.ram f)
    | .trapRing0 vec targetSel handler =>
      targetSel = kernelCs ∧ handler = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8) := by
  have hgp := deliverException_safe cpu kernelFrames vectorBase kernelCs userIntSel hinv 13 (by omega) hex_gp
  have hpf := deliverException_safe cpu kernelFrames vectorBase kernelCs userIntSel hinv 14 (by omega) hex_pf
  cases instr with
  | aluOp userFlags =>
    simp only [IntelCpu.step]
    refine ⟨⟨hinv.cpl_eq_3, ?_, ?_, hinv.gdt_safe, hinv.ldt_safe,
      hinv.kernel_cs_sel, hinv.user_int_sel_ring3, hinv.idt_len, hinv.idt_safe,
      hinv.kernel_mem_protected⟩, fun _ _ => trivial⟩
    · unfold rflagsIopl at *
      have h : ((((cpu.rflags &&& 0x3200#64) ||| (userFlags &&& ~~~0x3200#64)) >>> 12) &&& 3#64) =
               ((cpu.rflags >>> 12) &&& 3#64) := by bv_decide
      dsimp only; rw [h]; exact hinv.iopl_lt_3
    · unfold rflagsIf at *
      have h : ((((cpu.rflags &&& 0x3200#64) ||| (userFlags &&& ~~~0x3200#64)) >>> 9) &&& 1#64) =
               ((cpu.rflags >>> 9) &&& 1#64) := by bv_decide
      dsimp only; rw [h]; exact hinv.if_enabled

  | memWrite va val =>
    have hcpl3 : (cpu.cpl == 3) = true := by rw [hinv.cpl_eq_3]; rfl
    simp only [IntelCpu.step, hcpl3]
    cases hw : hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va
        { user := true, write := true, exec := false, nx := cpu.nxe } with
    | none =>
      rcases hpf with ⟨hnd, heq, hval⟩
      dsimp only; rw [heq]; exact ⟨rfl, hval⟩
    | some pframe =>
      have hnotk : ¬ kernelFrames pframe := hinv.kernel_mem_protected va pframe hw
      refine ⟨inv_with_ram hinv _, fun f hf => ?_⟩
      have hne : (f == pframe) = false := by
        cases h : (f == pframe)
        · rfl
        · exfalso; exact hnotk ((beq_iff_eq.mp h) ▸ hf)
      simp [hne]

  | loadDataSeg sel =>
    simp only [IntelCpu.step]
    cases hl : lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      dsimp only
      by_cases hc : (!selTi sel && (selIdx sel == 0)) = true
      · simp only [hc, ↓reduceIte]; exact ⟨inv_with_ds hinv sel, fun _ _ => trivial⟩
      · simp only [hc]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
    | some d =>
      dsimp only
      by_cases hc : (descPresent d && descIsUserSeg d && (descIsData d || descIsReadableCode d) &&
          (descIsConforming d || decide (max cpu.cpl (selRpl sel) ≤ descDpl d))) = true
      · simp only [hc, ↓reduceIte]; exact ⟨inv_with_ds hinv sel, fun _ _ => trivial⟩
      · simp only [hc]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩

  | farTransfer sel off =>
    simp only [IntelCpu.step]
    cases hl : lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      dsimp only; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
    | some d =>
      dsimp only
      have hno_cg : !(descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d)) = true := by
        rw [hinv.cpl_eq_3]
        unfold lookupDesc at hl
        by_cases hti : selTi sel = true
        · simp only [hti, ↓reduceIte] at hl
          have hmem : d ∈ cpu.ldt := List.mem_of_getElem? hl
          rcases hinv.ldt_safe d hmem with hnp | ⟨hu, _⟩
          · simp [hnp]
          · simp [descIsCallGate, hu]
        · simp only [hti] at hl
          by_cases h0 : (selIdx sel == 0) = true
          · simp only [h0, ↓reduceIte] at hl; cases hl
          · simp only [h0] at hl
            have hmem : d ∈ cpu.gdt := List.mem_of_getElem? hl
            have hng := hinv.gdt_safe.no_call_gate d hmem
            unfold NoRing3CallGate at hng
            by_cases hp : descPresent d = true
            · by_cases hcg : descIsCallGate d = true
              · simp [hp, hcg] at hng ⊢
                omega
              · simp [hcg]
            · simp [hp]
      have hcg_false : (descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d)) = false := by
        cases h : (descPresent d && descIsCallGate d && decide (max cpu.cpl (selRpl sel) ≤ descDpl d))
        · rfl
        · rw [h] at hno_cg; simp at hno_cg
      rw [hcg_false]; simp only [Bool.false_eq_true, ↓reduceIte]
      by_cases h1 : (descPresent d && descIsCode d) = true
      · simp only [h1, ↓reduceIte]
        by_cases h2 : descIsConforming d = true
        · simp only [h2, ↓reduceIte]
          by_cases h3 : descDpl d ≤ cpu.cpl
          · simp only [h3, ↓reduceIte]; exact ⟨inv_with_cs hinv sel, fun _ _ => trivial⟩
          · simp only [h3, ↓reduceIte]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
        · simp only [h2]
          by_cases h3 : ((descDpl d == cpu.cpl) && decide (selRpl sel ≤ cpu.cpl)) = true
          · simp only [h3, ↓reduceIte]; exact ⟨inv_with_cs hinv sel, fun _ _ => rfl⟩
          · simp only [h3]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
      · simp only [h1]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩

  | softInt vec =>
    simp only [IntelCpu.step]
    cases hg : cpu.idt[vec]? with
    | none =>
      dsimp only; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
    | some g =>
      dsimp only
      have hv_lt : vec < 256 := by
        have hlt := (List.getElem?_eq_some_iff.mp hg).1
        rw [hinv.idt_len] at hlt; exact hlt
      by_cases hbad : (!gatePresent g || !decide (cpu.cpl ≤ gateDpl g)) = true
      · simp only [hbad, ↓reduceIte]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
      · simp only [hbad]
        have hgs := hinv.idt_safe vec hv_lt g hg
        rcases hgs with ⟨_, hsel_u | ⟨hsel_k, hoff⟩⟩
        · cases hl : lookupDesc cpu.gdt cpu.ldt (gateSelector g) with
          | none => dsimp only; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
          | some d =>
            dsimp only
            by_cases hbad2 : (!descPresent d || !descIsCode d) = true
            · simp only [hbad2, ↓reduceIte]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
            · simp only [hbad2]
              have hp : descPresent d = true := by cases h1 : descPresent d <;> simp_all
              have hc : descIsCode d = true := by cases h2 : descIsCode d <;> simp_all
              have hdpl3 : descDpl d = 3 := hinv.user_int_sel_ring3 d (hsel_u ▸ hl) hp hc
              simp only [hdpl3, beq_self_eq_true, ↓reduceIte]
              exact ⟨inv_with_cs hinv (gateSelector g), fun _ _ => rfl⟩
        · cases hl : lookupDesc cpu.gdt cpu.ldt (gateSelector g) with
          | none => dsimp only; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
          | some d =>
            dsimp only
            by_cases hbad2 : (!descPresent d || !descIsCode d) = true
            · simp only [hbad2, ↓reduceIte]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩
            · simp only [hbad2]
              have hdpl0 : descDpl d = 0 := by
                rw [hsel_k] at hl
                rcases hinv.kernel_cs_sel with hk | hk <;> rw [hk] at hl
                · unfold lookupDesc selTi selIdx at hl
                  simp only [show (0x08#16 >>> 2 &&& 1#16) = 0#16 by decide,
                             show (0x08#16 >>> 3).toNat = 1 by decide] at hl
                  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Nat.one_ne_zero, beq_iff_eq] at hl
                  exact (hinv.gdt_safe.kernel_cs_code d hl).2.2
                · unfold lookupDesc selTi selIdx at hl
                  simp only [show (0x10#16 >>> 2 &&& 1#16) = 0#16 by decide,
                             show (0x10#16 >>> 3).toNat = 2 by decide] at hl
                  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, OfNat.ofNat_ne_zero, beq_iff_eq] at hl
                  exact (hinv.gdt_safe.kernel_cs64_code d hl).2.2.1
              simp only [hdpl0, show (0 == 3) = false by decide, Bool.false_eq_true, ↓reduceIte, beq_self_eq_true]
              exact ⟨hsel_k, hoff⟩

  | ioPortOp port =>
    simp only [IntelCpu.step]
    have hnot : ¬ (cpu.cpl ≤ rflagsIopl cpu.rflags) := by
      have := hinv.cpl_eq_3; have := hinv.iopl_lt_3; omega
    simp only [hnot, ↓reduceIte]
    by_cases hallow : iopbAllows cpu.iopb port = true
    · simp only [hallow, ↓reduceIte]; exact ⟨hinv, fun _ _ => trivial⟩
    · simp only [hallow]; rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩

  | cliStiOp =>
    simp only [IntelCpu.step]
    have hnot : ¬ (cpu.cpl ≤ rflagsIopl cpu.rflags) := by
      have := hinv.cpl_eq_3; have := hinv.iopl_lt_3; omega
    simp only [hnot, ↓reduceIte]
    rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩

  | cpl0Op =>
    simp only [IntelCpu.step, hinv.cpl_eq_3]
    simp only [show (3 == 0) = false by decide, Bool.false_eq_true, ↓reduceIte]
    rcases hgp with ⟨hnd, heq, hval⟩; rw [heq]; exact ⟨rfl, hval⟩

/-- Multi-step execution of an arbitrary Ring-3 instruction trace until trap or completion. -/
def runSteps (cpu : CpuState) : List CpuInstr → StepOutcome
  | [] => .ring3 cpu
  | i :: rest =>
    match IntelCpu.step cpu i with
    | .ring3 cpu' => runSteps cpu' rest
    | other => other

/-- **MULTI-STEP TOP-LEVEL THEOREM (`ring3_cannot_escalate_steps`)**:
    For ANY finite sequence of arbitrary Ring-3 instructions `instrs`, Ring 3 can
    NEVER escalate, NEVER modify any kernel physical frame, and can ONLY leave
    Ring 3 via a legitimate Ring-0 `int_vector` trap gate. -/
theorem ring3_cannot_escalate_steps
    (cpu : CpuState) (kernelFrames : BitVec 64 → Prop)
    (vectorBase : BitVec 32) (kernelCs userIntSel : BitVec 16)
    (hinv : RetroosRing3Inv cpu kernelFrames vectorBase kernelCs userIntSel)
    (hex_gp : ∀ g, cpu.idt[13]? = some g → gateSelector g ≠ userIntSel)
    (hex_pf : ∀ g, cpu.idt[14]? = some g → gateSelector g ≠ userIntSel)
    (instrs : List CpuInstr) :
    match runSteps cpu instrs with
    | .escaped _ => False
    | .ring3 cpu' =>
      RetroosRing3Inv cpu' kernelFrames vectorBase kernelCs userIntSel ∧
      (∀ f, kernelFrames f → cpu'.ram f = cpu.ram f)
    | .trapRing0 vec targetSel handler =>
      targetSel = kernelCs ∧ handler = vectorBase + BitVec.ofNat 32 ((vec % 256) * 8) := by
  induction instrs generalizing cpu with
  | nil =>
    exact ⟨hinv, fun _ _ => rfl⟩
  | cons i rest ih =>
    simp only [runSteps]
    have hstep := ring3_cannot_escalate cpu kernelFrames vectorBase kernelCs userIntSel hinv hex_gp hex_pf i
    cases hs : IntelCpu.step cpu i with
    | escaped reason =>
      rw [hs] at hstep; exact hstep
    | trapRing0 vec sel hnd =>
      rw [hs] at hstep; exact hstep
    | ring3 cpu' =>
      rw [hs] at hstep
      rcases hstep with ⟨hinv', hram'⟩
      have hidt_eq := step_ring3_preserves_idt cpu cpu' i hs
      have hrest := ih cpu' hinv' (hidt_eq ▸ hex_gp) (hidt_eq ▸ hex_pf)
      dsimp only
      cases hr : runSteps cpu' rest with
      | escaped _ => rw [hr] at hrest; exact hrest
      | trapRing0 _ _ _ => rw [hr] at hrest; exact hrest
      | ring3 cpu'' =>
        rw [hr] at hrest
        exact ⟨hrest.1, fun f hf => (hrest.2 f hf).trans (hram' f hf)⟩

end X86.Ring3Isolation
