import ArchX86Core
import ArchAbiSpec

/-!
# Functional Correctness & Refinement (`X86Refinement`)

Proves functional correctness of `arch-x86` against the pure, architecture-independent
`ArchAbiSpec`:

1. **x86 PTE Encoding/Decoding Fidelity** (directly on extracted `ArchX86Core`):
   - `decode_zero_is_cow_zero`: raw `0` decodes to `CopyOnWrite (Borrowed zero, EXECUTABLE)`.
   - `decode_encode_e64_absent`, `decode_encode_e64_intercepted`, and
     `decode_encode_e64_mapped`: `mapping.decode` is an exact left-inverse of
     `mapping.encode` across all 6 `PageEntry` variants (`Absent`, `Intercepted`,
     `NoAccess`, `ReadOnly`, `Writable`, `CopyOnWrite`).

2. **Concrete x86 State & Abstraction Map (`alpha : X86State → ArchAbiSpec.State`)**:
   - Concrete state has per-space `ConcreteEntry` tables (justified by §1), flat
     physical `ram`, physical frame `refcount`, shared `zeroFrame`, and a finite
     `freePool`.
   - `alpha` erases Copy-on-Write (`Writable (Owned f)` and `CopyOnWrite (Owned f)`
     both map to `ArchAbiSpec.PageState.privatePage .readWrite exec (ram f)`),
     the shared zero-page optimization (`CopyOnWrite (Borrowed zeroFrame)` maps to
     `privatePage .readWrite exec zeroData`), refcounts, and the free pool.
   - `X86Inv` enforces **exclusive write ownership** (`Writable (Owned f)` implies
     `refcount f = 1` and no other `(sid', va')` references `f`), zero-frame
     immutability, shared-resource authorization, and free-pool freshness.

3. **Functional Refinement Theorems (zero `sorry`)**:
   - `x86Inv_implies_wellFormed`: `X86Inv s → ArchAbiSpec.WellFormed (alpha s)`.
   - `cowSplit_refines_stutter` & `cowSplit_preserves_inv`: concrete COW split
     preserves `X86Inv` and is an exact stutter (`alpha s' = alpha s`).
   - `cowPromoteUnique_refines_stutter` & `cowPromoteUnique_preserves_inv`:
     in-place promotion of a unique `CopyOnWrite (Owned f)` preserves `X86Inv`
     and is an exact stutter (`alpha s' = alpha s`).
   - `lazyFork_refines_eagerFork` & `lazyFork_preserves_inv`: O(1) zero-copy
     COW `fork` preserves `X86Inv` and refines eager-copy `ArchAbiSpec.userFork`.
   - `writeWritable_refines_writePage` & `writeWritable_preserves_inv`:
     mutating a concrete `Writable (Owned f)` frame preserves `X86Inv` and
     refines `ArchAbiSpec.writePage` (automatically isolating all other spaces).
-/

namespace X86Refinement

open Aeneas Aeneas.Std Aeneas.Std.WP Result
open arch_x86_core

-- ============================================================================
-- 1. x86 PTE Encoding / Decoding Fidelity (`decode ∘ encode = id`)
-- ============================================================================

/-- Algebraic specification of the opaque `arch_abi.mapping` types
    (`PhysicalFrame` and `Attributes`, defined in `arch-abi/src/mapping.rs`). -/
structure ArchAbiMappingAxioms where
  frame_new_number : ∀ f : arch_abi.mapping.PhysicalFrame,
    ∃ n : U64,
      arch_abi.mapping.PhysicalFrame.number f = ok n ∧
      arch_abi.mapping.PhysicalFrame.new n = ok (core.result.Result.Ok f)
  attr_default : ∃ d : arch_abi.mapping.Attributes,
    arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default = ok d
  attr_exec : ∃ a : arch_abi.mapping.Attributes,
    arch_abi.mapping.Attributes.EXECUTABLE = ok a
  attr_wt : ∃ a : arch_abi.mapping.Attributes,
    arch_abi.mapping.Attributes.WRITE_THROUGH = ok a
  attr_cd : ∃ a : arch_abi.mapping.Attributes,
    arch_abi.mapping.Attributes.CACHE_DISABLE = ok a
  attr_pat : ∃ a : arch_abi.mapping.Attributes,
    arch_abi.mapping.Attributes.PAT = ok a
  attr_bits : arch_abi.mapping.Attributes → Bool × Bool × Bool × Bool
  attr_contains_exec : ∀ a ea,
    arch_abi.mapping.Attributes.EXECUTABLE = ok ea →
    arch_abi.mapping.Attributes.contains a ea = ok (attr_bits a).1
  attr_contains_wt : ∀ a wa,
    arch_abi.mapping.Attributes.WRITE_THROUGH = ok wa →
    arch_abi.mapping.Attributes.contains a wa = ok (attr_bits a).2.1
  attr_contains_cd : ∀ a ca,
    arch_abi.mapping.Attributes.CACHE_DISABLE = ok ca →
    arch_abi.mapping.Attributes.contains a ca = ok (attr_bits a).2.2.1
  attr_contains_pat : ∀ a pa,
    arch_abi.mapping.Attributes.PAT = ok pa →
    arch_abi.mapping.Attributes.contains a pa = ok (attr_bits a).2.2.2
  attr_default_bits : ∀ d,
    arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default = ok d →
    attr_bits d = (false, false, false, false)
  attr_bitor_exec : ∀ a ea,
    arch_abi.mapping.Attributes.EXECUTABLE = ok ea →
    ∃ a', arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a ea = ok a' ∧
      attr_bits a' = (true, (attr_bits a).2.1, (attr_bits a).2.2.1, (attr_bits a).2.2.2)
  attr_bitor_wt : ∀ a wa,
    arch_abi.mapping.Attributes.WRITE_THROUGH = ok wa →
    ∃ a', arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a wa = ok a' ∧
      attr_bits a' = ((attr_bits a).1, true, (attr_bits a).2.2.1, (attr_bits a).2.2.2)
  attr_bitor_cd : ∀ a ca,
    arch_abi.mapping.Attributes.CACHE_DISABLE = ok ca →
    ∃ a', arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a ca = ok a' ∧
      attr_bits a' = ((attr_bits a).1, (attr_bits a).2.1, true, (attr_bits a).2.2.2)
  attr_bitor_pat : ∀ a pa,
    arch_abi.mapping.Attributes.PAT = ok pa →
    ∃ a', arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a pa = ok a' ∧
      attr_bits a' = ((attr_bits a).1, (attr_bits a).2.1, (attr_bits a).2.2.1, true)
  attr_ext : ∀ a b, attr_bits a = attr_bits b → a = b
  backing_frame_owned : ∀ f, arch_ring0.page_entry.Backing.frame (.Owned f) = ok f
  backing_frame_borrowed : ∀ f, arch_ring0.page_entry.Backing.frame (.Borrowed f) = ok f

private theorem ok_inj {α : Type _} {a b : α} (h : (ok a : Result α) = ok b) : a = b :=
  Result.ok_injective h

private theorem eq_of_spec_eq {α : Type _} {m : Result α} {v : α} (h : m ⦃ x => x = v ⦄) :
    m = ok v := by
  cases m with
  | ret a => simp [spec_ok] at h; rw [h]
  | vis _ _ => simp [spec_vis] at h
  | div => simp [spec_div] at h

private theorem lift_bind {α β : Type _} (x : α) (f : α → Result β) :
    (do let y ← lift x; f y) = f x := by
  simp [lift, bind_ok]

private theorem flag_present_val : paging.flags.PRESENT = ok 0x1#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.PRESENT; step*

private theorem flag_rw_val : paging.flags.READ_WRITE = ok 0x2#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.READ_WRITE; step*

private theorem flag_user_val : paging.flags.USER = ok 0x4#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.USER; step*

private theorem flag_wt_val : paging.flags.WRITE_THROUGH = ok 0x8#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.WRITE_THROUGH; step*

private theorem flag_cd_val : paging.flags.CACHE_DISABLE = ok 0x10#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.CACHE_DISABLE; step*

private theorem flag_wc_val : paging.flags.WRITE_COMBINE = ok 0x80#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.WRITE_COMBINE; step*

private theorem flag_soft_ro_val : paging.flags.SOFT_RO = ok 0x200#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.SOFT_RO; step*

private theorem flag_no_access_val : paging.flags.NO_ACCESS = ok 0x400#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.NO_ACCESS; step*

private theorem flag_foreign_val : paging.flags.FOREIGN = ok 0x800#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.FOREIGN; step*

private theorem flag_nx_val : paging.flags.NO_EXECUTE = ok 0x8000_0000_0000_0000#u64 := by
  apply eq_of_spec_eq; unfold paging.flags.NO_EXECUTE; step*

private theorem max_frame_64_val : (paging.ADDR_MASK_64 >>> 12#i32) = ok 0xFF_FFFF_FFFF#u64 := by
  apply eq_of_spec_eq; unfold paging.ADDR_MASK_64; step*

private theorem bind_eq_ok_elim {α β : Type _} {m : Result α} {f : α → Result β} {y : β}
    (h : (do let x ← m; f x) = ok y) : ∃ x, m = ok x ∧ f x = ok y := by
  cases m with
  | ret a =>
    change (do let x ← ok a; f x) = ok y at h
    rw [bind_ok] at h
    exact ⟨a, rfl, h⟩
  | vis _ _ =>
    rw [bind_vis] at h
    exact False.elim (vis_not_ok h)
  | div =>
    rw [bind_div] at h
    exact False.elim (div_not_ok h)

/-- Raw `0` in an x86 page table decodes to `CopyOnWrite (Borrowed zero, EXECUTABLE)`. -/
theorem decode_zero_is_cow_zero (zero : arch_abi.mapping.PhysicalFrame)
    (hax : ArchAbiMappingAxioms) :
    ∃ m, mapping.zero_mapping zero = ok m ∧
      mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry zero 0#u64 false =
        ok (core.result.Result.Ok (arch_ring0.page_entry.PageEntry.CopyOnWrite m)) := by
  obtain ⟨ea, hea⟩ := hax.attr_exec
  refine ⟨⟨.Borrowed zero, ea⟩, ?_, ?_⟩
  · unfold mapping.zero_mapping
    simp only [hea, bind_ok]
  · unfold mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry
      paging.Entry64.Insts.Arch_x86_corePagingEntry.raw mapping.zero_mapping
    simp only [hea, bind_ok, ↓reduceIte]

/-- `Entry64` `decode` is an exact left-inverse of `encode` for `Absent`,
    regardless of `inherited_cow`. -/
theorem decode_encode_e64_absent
    {H S G F : Type _} (hw : hardware.Hardware H S G F)
    (ctx : core_state.Core H) (page : arch_abi.mapping.UserPage)
    (zero : arch_abi.mapping.PhysicalFrame) (inh : Bool)
    (pte : paging.Entry64)
    (henc : mapping.encode hw paging.Entry64.Insts.Arch_x86_corePagingEntry ctx page
      .Absent = ok (core.result.Result.Ok pte)) :
    mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry zero pte inh =
      ok (core.result.Result.Ok .Absent) := by
  unfold mapping.encode paging.Entry64.Insts.Arch_x86_corePagingEntry
    paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
    paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw at henc
  simp only [flag_soft_ro_val, bind_ok, ↓reduceIte] at henc
  have hpte : pte = 0x200#u64 := by
    have := ok_inj henc; cases this; rfl
  subst hpte
  unfold mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry
    paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
  simp only [flag_present_val, flag_no_access_val, flag_soft_ro_val, bind_ok, lift_bind]
  have h1 : (512#u64 = 0#u64) = False := by decide
  have h2 : ((512#u64 &&& 1#u64) != 0#u64) = false := by decide
  have h3 : ((512#u64 &&& 1024#u64) = 0#u64) = True := by decide
  have h4 : ((512#u64 &&& 512#u64) != 0#u64) = true := by decide
  simp only [h1, h2, h3, h4, Bool.false_eq_true, ↓reduceIte]

/-- `Entry64` `decode` is an exact left-inverse of `encode` for `Intercepted`,
    regardless of `inherited_cow`. -/
theorem decode_encode_e64_intercepted
    {H S G F : Type _} (hw : hardware.Hardware H S G F)
    (ctx : core_state.Core H) (page : arch_abi.mapping.UserPage)
    (zero : arch_abi.mapping.PhysicalFrame) (inh : Bool)
    (pte : paging.Entry64)
    (henc : mapping.encode hw paging.Entry64.Insts.Arch_x86_corePagingEntry ctx page
      .Intercepted = ok (core.result.Result.Ok pte)) :
    mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry zero pte inh =
      ok (core.result.Result.Ok .Intercepted) := by
  unfold mapping.encode paging.Entry64.Insts.Arch_x86_corePagingEntry
    paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
    paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw at henc
  simp only [flag_cd_val, bind_ok, ↓reduceIte] at henc
  have hpte : pte = 0x10#u64 := by
    have := ok_inj henc; cases this; rfl
  subst hpte
  unfold mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry
    paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
  simp only [flag_present_val, flag_no_access_val, flag_soft_ro_val, bind_ok, lift_bind]
  have h1 : (16#u64 = 0#u64) = False := by decide
  have h2 : ((16#u64 &&& 1#u64) != 0#u64) = false := by decide
  have h3 : ((16#u64 &&& 1024#u64) = 0#u64) = True := by decide
  have h4 : ((16#u64 &&& 512#u64) != 0#u64) = false := by decide
  simp only [h1, h2, h3, h4, Bool.false_eq_true, ↓reduceIte]

/-- Pack a 64-bit x86 PTE word from `(shl, baseFlags, exec, foreign, wt, cd, pat)`. -/
private def packPte64 (shl baseFlags : U64) (exec foreign wt cd pat : Bool) : U64 :=
  shl ||| baseFlags |||
  (if exec then 0#u64 else 0x8000_0000_0000_0000#u64) |||
  (if foreign then 0x800#u64 else 0#u64) |||
  (if wt then 0x8#u64 else 0#u64) |||
  (if cd then 0x10#u64 else 0#u64) |||
  (if pat then 0x80#u64 else 0#u64)

private theorem u64_eq_iff_bv (a b : U64) : (a = b) ↔ (a.bv = b.bv) :=
  ⟨fun h => congrArg UScalar.bv h,
   fun h => UScalar.eq_of_val_eq (by
     have := congrArg BitVec.toNat h
     simpa [UScalar.bv_toNat] using this)⟩

/-- Pure `BitVec 64` version of `packPte64` for instant `bv_decide`. -/
private def packBv64 (fv bv : BitVec 64) (exec foreign wt cd pat : Bool) : BitVec 64 :=
  (fv <<< 12) ||| bv |||
  (if exec then 0#64 else 0x8000_0000_0000_0000#64) |||
  (if foreign then 0x800#64 else 0#64) |||
  (if wt then 0x8#64 else 0#64) |||
  (if cd then 0x10#64 else 0#64) |||
  (if pat then 0x80#64 else 0#64)

private theorem packBv64_ne0 (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    packBv64 fv bv exec foreign wt cd pat ≠ 0#64 := by
  unfold packBv64; bv_decide

private theorem packBv64_addr (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hframe : fv ≤ 0xFF_FFFF_FFFF#64)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    ((packBv64 fv bv exec foreign wt cd pat &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = fv := by
  unfold packBv64; bv_decide

private theorem packBv64_bit (fv bv m : BitVec 64) (exec foreign wt cd pat : Bool)
    (hm : m = 0x1#64 ∨ m = 0x2#64 ∨ m = 0x200#64 ∨ m = 0x400#64)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    (packBv64 fv bv exec foreign wt cd pat &&& m) = (bv &&& m) := by
  unfold packBv64; bv_decide

private theorem packBv64_wt (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    (packBv64 fv bv exec foreign wt cd pat &&& 0x8#64) = (if wt then 0x8#64 else 0#64) := by
  unfold packBv64; bv_decide

private theorem packBv64_cd (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    (packBv64 fv bv exec foreign wt cd pat &&& 0x10#64) = (if cd then 0x10#64 else 0#64) := by
  unfold packBv64; bv_decide

private theorem packBv64_pat (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    (packBv64 fv bv exec foreign wt cd pat &&& 0x80#64) = (if pat then 0x80#64 else 0#64) := by
  unfold packBv64; bv_decide

private theorem packBv64_foreign (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    (packBv64 fv bv exec foreign wt cd pat &&& 0x800#64) = (if foreign then 0x800#64 else 0#64) := by
  unfold packBv64; bv_decide

private theorem packBv64_nx (fv bv : BitVec 64) (exec foreign wt cd pat : Bool)
    (hframe : fv ≤ 0xFF_FFFF_FFFF#64)
    (hbase : bv = 0x604#64 ∨ bv = 0x205#64 ∨ bv = 0x7#64 ∨ bv = 0x5#64) :
    (packBv64 fv bv exec foreign wt cd pat &&& 0x8000_0000_0000_0000#64) =
      (if exec then 0#64 else 0x8000_0000_0000_0000#64) := by
  unfold packBv64; bv_decide

private theorem packBv64_noAccess (fv : BitVec 64) (exec foreign wt cd pat : Bool) :
    ((packBv64 fv 0x205#64 exec foreign wt cd pat &&& ~~~1#64) ||| 0x400#64) =
      packBv64 fv 0x604#64 exec foreign wt cd pat := by
  unfold packBv64; bv_decide

/-- Core bitvector disjointness lemma: all 10 x86 PTE flags and the 40-bit physical
    frame number `[51:12]` are pairwise disjoint and recover cleanly on decode. -/
private theorem packPte64_bits (frame shl baseFlags : U64)
    (exec foreign wt cd pat : Bool)
    (hframe : frame.bv ≤ 0xFF_FFFF_FFFF#64)
    (hshl : shl.bv = frame.bv <<< 12)
    (hbase : baseFlags = 0x604#u64 ∨ baseFlags = 0x205#u64 ∨ baseFlags = 0x7#u64 ∨ baseFlags = 0x5#u64) :
    let raw := packPte64 shl baseFlags exec foreign wt cd pat
    raw ≠ 0#u64 ∧
    ((raw &&& paging.ADDR_MASK_64).bv >>> 12) = frame.bv ∧
    ((raw &&& 0x1#u64) != 0#u64) = ((baseFlags &&& 0x1#u64) != 0#u64) ∧
    ((raw &&& 0x2#u64) != 0#u64) = ((baseFlags &&& 0x2#u64) != 0#u64) ∧
    ((raw &&& 0x8#u64) != 0#u64) = wt ∧
    ((raw &&& 0x10#u64) != 0#u64) = cd ∧
    ((raw &&& 0x80#u64) != 0#u64) = pat ∧
    ((raw &&& 0x200#u64) != 0#u64) = ((baseFlags &&& 0x200#u64) != 0#u64) ∧
    ((raw &&& 0x400#u64) != 0#u64) = ((baseFlags &&& 0x400#u64) != 0#u64) ∧
    ((raw &&& 0x800#u64) != 0#u64) = foreign ∧
    (decide ((raw &&& 0x8000_0000_0000_0000#u64) = 0#u64)) = exec := by
  intro raw
  have hmask : paging.ADDR_MASK_64 = 0x000F_FFFF_FFFF_F000#u64 := by
    unfold paging.ADDR_MASK_64; rfl
  rw [hmask]
  have hraw : raw.bv = packBv64 frame.bv baseFlags.bv exec foreign wt cd pat := by
    simp only [raw, packPte64, packBv64, UScalar.bv_or, apply_ite UScalar.bv, hshl]; rfl
  have hbase_bv : baseFlags.bv = 0x604#64 ∨ baseFlags.bv = 0x205#64 ∨
      baseFlags.bv = 0x7#64 ∨ baseFlags.bv = 0x5#64 := by
    rcases hbase with rfl | rfl | rfl | rfl <;> simp
  have hbne : ∀ a b : U64, (a != b) = decide (a.bv ≠ b.bv) := fun a b => by
    cases h : (a == b) <;> simp_all [bne, beq_iff_eq, u64_eq_iff_bv]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [ne_eq, u64_eq_iff_bv, hraw]; exact packBv64_ne0 _ _ _ _ _ _ _ hbase_bv
  · change ((raw.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = frame.bv
    rw [hraw]; exact packBv64_addr _ _ _ _ _ _ _ hframe hbase_bv
  · simp only [hbne]; change decide (raw.bv &&& 0x1#64 ≠ 0#64) = decide (baseFlags.bv &&& 0x1#64 ≠ 0#64)
    rw [hraw, packBv64_bit _ _ _ _ _ _ _ _ (Or.inl rfl) hbase_bv]
  · simp only [hbne]; change decide (raw.bv &&& 0x2#64 ≠ 0#64) = decide (baseFlags.bv &&& 0x2#64 ≠ 0#64)
    rw [hraw, packBv64_bit _ _ _ _ _ _ _ _ (Or.inr (Or.inl rfl)) hbase_bv]
  · simp only [hbne]; change decide (raw.bv &&& 0x8#64 ≠ 0#64) = wt
    rw [hraw, packBv64_wt _ _ _ _ _ _ _ hbase_bv]; cases wt <;> decide
  · simp only [hbne]; change decide (raw.bv &&& 0x10#64 ≠ 0#64) = cd
    rw [hraw, packBv64_cd _ _ _ _ _ _ _ hbase_bv]; cases cd <;> decide
  · simp only [hbne]; change decide (raw.bv &&& 0x80#64 ≠ 0#64) = pat
    rw [hraw, packBv64_pat _ _ _ _ _ _ _ hbase_bv]; cases pat <;> decide
  · simp only [hbne]; change decide (raw.bv &&& 0x200#64 ≠ 0#64) = decide (baseFlags.bv &&& 0x200#64 ≠ 0#64)
    rw [hraw, packBv64_bit _ _ _ _ _ _ _ _ (Or.inr (Or.inr (Or.inl rfl))) hbase_bv]
  · simp only [hbne]; change decide (raw.bv &&& 0x400#64 ≠ 0#64) = decide (baseFlags.bv &&& 0x400#64 ≠ 0#64)
    rw [hraw, packBv64_bit _ _ _ _ _ _ _ _ (Or.inr (Or.inr (Or.inr rfl))) hbase_bv]
  · simp only [hbne]; change decide (raw.bv &&& 0x800#64 ≠ 0#64) = foreign
    rw [hraw, packBv64_foreign _ _ _ _ _ _ _ hbase_bv]; cases foreign <;> decide
  · simp only [u64_eq_iff_bv]; change decide (raw.bv &&& 0x8000_0000_0000_0000#64 = 0#64) = exec
    rw [hraw, packBv64_nx _ _ _ _ _ _ _ hframe hbase_bv]; cases exec <;> decide

/-- Generic `Entry64` decode lemma for any `packPte64` word. -/
private theorem decode_packPte64
    (hax : ArchAbiMappingAxioms)
    (zero : arch_abi.mapping.PhysicalFrame)
    (m : arch_ring0.page_entry.Mapping)
    (frame shl baseFlags : U64) (inh : Bool)
    (hpf : arch_abi.mapping.PhysicalFrame.new frame = ok (core.result.Result.Ok
      (match m.backing with | .Owned f => f | .Borrowed f => f)))
    (hframe : frame.bv ≤ 0xFF_FFFF_FFFF#64)
    (hshl : shl.bv = frame.bv <<< 12)
    (hbase : baseFlags = 0x604#u64 ∨ baseFlags = 0x205#u64 ∨ baseFlags = 0x7#u64 ∨ baseFlags = 0x5#u64) :
    let foreign := match m.backing with | .Owned _ => false | .Borrowed _ => true
    let bits := hax.attr_bits m.attributes
    let raw := packPte64 shl baseFlags bits.1 foreign bits.2.1 bits.2.2.1 bits.2.2.2
    mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry zero raw inh =
      ok (core.result.Result.Ok
        (if baseFlags = 0x604#u64 then .NoAccess m
         else if baseFlags = 0x205#u64 then .ReadOnly m
         else if baseFlags = 0x5#u64 then .CopyOnWrite m
         else if inh && !foreign then .CopyOnWrite m
         else .Writable m)) := by
  intro foreign bits raw
  have hbits := packPte64_bits frame shl baseFlags bits.1 foreign bits.2.1 bits.2.2.1 bits.2.2.2
    hframe hshl hbase
  rcases hbits with ⟨hne0, haddr, hp, hrw, hwt, hcd, hpat, hsro, hna, hfor, hnx⟩
  have hpage :
      (do
        let i ←
          do
            let i ← paging.Entry64.Insts.Arch_x86_corePagingEntry.raw raw
            let i1 ←
              do
                let b ← paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
                if b = true then ok paging.ADDR_MASK_64 else ok paging.ADDR_MASK_32
            ok (i &&& i1)
        i >>> 12#i32) = ok frame := by
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.raw
      paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae
    simp only [↓reduceIte, bind_ok]
    apply eq_of_spec_eq
    step*
  obtain ⟨d0, hd0⟩ := hax.attr_default
  obtain ⟨ea, hea⟩ := hax.attr_exec
  obtain ⟨wa, hwa⟩ := hax.attr_wt
  obtain ⟨ca, hca⟩ := hax.attr_cd
  obtain ⟨pa, hpa⟩ := hax.attr_pat
  have hrecon_attr : ∀ {β : Type _} (k : arch_abi.mapping.Attributes → Result β),
      (do
        let a0 ← arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default
        let a1 ← if (raw &&& 0x8000_0000_0000_0000#u64) = 0#u64 then
            do let a ← arch_abi.mapping.Attributes.EXECUTABLE
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a0 a
          else ok a0
        let a2 ← if (raw &&& 0x8#u64 != 0#u64) = true then
            do let a ← arch_abi.mapping.Attributes.WRITE_THROUGH
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a1 a
          else ok a1
        let a3 ← if (raw &&& 0x10#u64 != 0#u64) = true then
            do let a ← arch_abi.mapping.Attributes.CACHE_DISABLE
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a2 a
          else ok a2
        let a4 ← if (raw &&& 0x80#u64 != 0#u64) = true then
            do let a ← arch_abi.mapping.Attributes.PAT
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a3 a
          else ok a3
        k a4) = k m.attributes := by
    intro β k
    have hnx' : ((raw &&& 0x8000_0000_0000_0000#u64) = 0#u64) ↔ bits.1 = true :=
      ⟨fun h => by rw [← hnx]; exact decide_eq_true h,
       fun h => of_decide_eq_true (hnx.symm ▸ h)⟩
    simp only [hd0, bind_ok]
    have h0b := hax.attr_default_bits d0 hd0
    -- step 1: exec
    obtain ⟨a1, ha1, hb1⟩ : ∃ a1,
        (if (raw &&& 0x8000_0000_0000_0000#u64) = 0#u64 then
            do let a ← arch_abi.mapping.Attributes.EXECUTABLE
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor d0 a
          else ok d0) = ok a1 ∧
        hax.attr_bits a1 = (bits.1, false, false, false) := by
      by_cases he : (raw &&& 0x8000_0000_0000_0000#u64) = 0#u64
      · have hbe : bits.1 = true := hnx'.mp he
        obtain ⟨a', ha', hb'⟩ := hax.attr_bitor_exec d0 ea hea
        refine ⟨a', by simp [he, hea, bind_ok, ha'], by rw [hb', h0b, hbe]⟩
      · have hbe : bits.1 = false := by
          cases hb : bits.1
          · rfl
          · exact False.elim (he (hnx'.mpr hb))
        refine ⟨d0, by simp [he], by rw [h0b, hbe]⟩
    rw [ha1, bind_ok]
    -- step 2: wt
    obtain ⟨a2, ha2, hb2⟩ : ∃ a2,
        (if (raw &&& 0x8#u64 != 0#u64) = true then
            do let a ← arch_abi.mapping.Attributes.WRITE_THROUGH
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a1 a
          else ok a1) = ok a2 ∧
        hax.attr_bits a2 = (bits.1, bits.2.1, false, false) := by
      rw [hwt]
      cases hbw : bits.2.1
      · refine ⟨a1, by simp, by rw [hb1]⟩
      · obtain ⟨a', ha', hb'⟩ := hax.attr_bitor_wt a1 wa hwa
        refine ⟨a', by simp [hwa, bind_ok, ha'], by rw [hb', hb1]⟩
    rw [ha2, bind_ok]
    -- step 3: cd
    obtain ⟨a3, ha3, hb3⟩ : ∃ a3,
        (if (raw &&& 0x10#u64 != 0#u64) = true then
            do let a ← arch_abi.mapping.Attributes.CACHE_DISABLE
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a2 a
          else ok a2) = ok a3 ∧
        hax.attr_bits a3 = (bits.1, bits.2.1, bits.2.2.1, false) := by
      rw [hcd]
      cases hbc : bits.2.2.1
      · refine ⟨a2, by simp, by rw [hb2]⟩
      · obtain ⟨a', ha', hb'⟩ := hax.attr_bitor_cd a2 ca hca
        refine ⟨a', by simp [hca, bind_ok, ha'], by rw [hb', hb2]⟩
    rw [ha3, bind_ok]
    -- step 4: pat
    obtain ⟨a4, ha4, hb4⟩ : ∃ a4,
        (if (raw &&& 0x80#u64 != 0#u64) = true then
            do let a ← arch_abi.mapping.Attributes.PAT
               arch_abi.mapping.Attributes.Insts.CoreOpsBitBitOrAttributesAttributes.bitor a3 a
          else ok a3) = ok a4 ∧
        hax.attr_bits a4 = bits := by
      rw [hpat]
      cases hbp : bits.2.2.2
      · refine ⟨a3, by simp, by rw [hb3]; exact Prod.ext rfl (Prod.ext rfl (Prod.ext rfl hbp.symm))⟩
      · obtain ⟨a', ha', hb'⟩ := hax.attr_bitor_pat a3 pa hpa
        refine ⟨a', by simp [hpa, bind_ok, ha'],
          by rw [hb', hb3]; exact Prod.ext rfl (Prod.ext rfl (Prod.ext rfl hbp.symm))⟩
    rw [ha4, bind_ok, hax.attr_ext a4 m.attributes hb4]
  have hraw_eq : paging.Entry.raw paging.Entry64.Insts.Arch_x86_corePagingEntry raw = ok raw := rfl
  unfold mapping.decode
  rw [hraw_eq, bind_ok, ite_eq_right (fun h => absurd h hne0), flag_present_val, bind_ok, lift_bind]
  have hback :
      (if (raw &&& 0x800#u64 != 0#u64) = true then
        ok (arch_ring0.page_entry.Backing.Borrowed (match m.backing with | .Owned f => f | .Borrowed f => f))
      else
        ok (arch_ring0.page_entry.Backing.Owned (match m.backing with | .Owned f => f | .Borrowed f => f))) =
      ok m.backing := by
    rw [hfor]
    cases hb : m.backing <;> simp [foreign, hb]
  rcases hbase with rfl | rfl | rfl | rfl
  · -- NoAccess (`0x604`)
    have hp0 : (raw &&& 0x1#u64 != 0#u64) = false := by rw [hp]; decide
    have hna' : ((raw &&& 0x400#u64) = 0#u64) = False := by
      have : ((raw &&& 0x400#u64) != 0#u64) = true := by rw [hna]; decide
      simpa [bne_iff_ne] using this
    rw [hp0]
    simp only [Bool.false_eq_true, ↓reduceIte, flag_no_access_val, bind_ok, lift_bind, hna']
    rw [hpage, bind_ok, hpf, bind_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok,
      flag_foreign_val, hback, flag_nx_val, flag_wt_val, flag_cd_val, flag_wc_val]
    rw [hrecon_attr]
  · -- ReadOnly (`0x205`)
    have hp1 : (raw &&& 0x1#u64 != 0#u64) = true := by rw [hp]; decide
    have hsro1 : (raw &&& 0x200#u64 != 0#u64) = true := by rw [hsro]; decide
    rw [hp1]
    simp only [↓reduceIte]
    rw [hpage, bind_ok, hpf, bind_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok,
      flag_foreign_val, lift_bind, hback, flag_nx_val, flag_wt_val, flag_cd_val, flag_wc_val]
    rw [hrecon_attr, flag_soft_ro_val, bind_ok, hsro1]
    simp
  · -- Writable (`0x7`)
    have hp1 : (raw &&& 0x1#u64 != 0#u64) = true := by rw [hp]; decide
    have hsro0 : (raw &&& 0x200#u64 != 0#u64) = false := by rw [hsro]; decide
    have hrw' : ((raw &&& 0x2#u64) = 0#u64) = False := by
      have : ((raw &&& 0x2#u64) != 0#u64) = true := by rw [hrw]; decide
      simpa [bne_iff_ne] using this
    rw [hp1]
    simp only [↓reduceIte]
    rw [hpage, bind_ok, hpf, bind_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok,
      flag_foreign_val, lift_bind, hback, flag_nx_val, flag_wt_val, flag_cd_val, flag_wc_val]
    rw [hrecon_attr, flag_soft_ro_val, bind_ok, hsro0]
    simp only [Bool.false_eq_true, ↓reduceIte, flag_rw_val, bind_ok, hrw']
    rw [hfor]
    cases inh <;> cases hb : m.backing <;> simp [foreign, hb] <;> (cases m; simp at hb; subst hb; rfl)
  · -- CopyOnWrite (`0x5`)
    have hp1 : (raw &&& 0x1#u64 != 0#u64) = true := by rw [hp]; decide
    have hsro0 : (raw &&& 0x200#u64 != 0#u64) = false := by rw [hsro]; decide
    have hrw' : ((raw &&& 0x2#u64) = 0#u64) = True := by
      have : ((raw &&& 0x2#u64) != 0#u64) = false := by rw [hrw]; decide
      simpa [bne_iff_ne] using this
    rw [hp1]
    simp only [↓reduceIte]
    rw [hpage, bind_ok, hpf, bind_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, bind_ok,
      flag_foreign_val, lift_bind, hback, flag_nx_val, flag_wt_val, flag_cd_val, flag_wc_val]
    rw [hrecon_attr, flag_soft_ro_val, bind_ok, hsro0]
    simp only [Bool.false_eq_true, ↓reduceIte, flag_rw_val, bind_ok, hrw']
    simp

/-- Helper: extract the `packPte64` equality for the flag-accumulation tail of `mapping.encode`
    in continuation-passing form so it rewrites right-associated `do`-blocks in one step. -/
private theorem encode_flags_eq_packPte64 (hax : ArchAbiMappingAxioms)
    (m : arch_ring0.page_entry.Mapping) (frame shl baseFlags : U64) (raw0 : U64)
    (hshl : shl.bv = frame.bv <<< 12)
    (hraw0 : raw0.bv = (frame.bv <<< 12) ||| baseFlags.bv)
    {β : Type _} (k : U64 → Result β) :
    let foreign := match m.backing with | .Owned _ => false | .Borrowed _ => true
    let bits := hax.attr_bits m.attributes
    (do
      let raw2 ←
        (do
          let a ← arch_abi.mapping.Attributes.EXECUTABLE
          let b1 ← arch_abi.mapping.Attributes.contains m.attributes a
          if b1 = true then ok raw0
          else let i6 ← paging.flags.NO_EXECUTE; ok (raw0 ||| i6))
      let b1 ← match m.backing with | .Owned _ => ok false | .Borrowed _ => ok true
      let raw3 ← if b1 = true then do let i6 ← paging.flags.FOREIGN; ok (raw2 ||| i6) else ok raw2
      let a ← arch_abi.mapping.Attributes.WRITE_THROUGH
      let b2 ← arch_abi.mapping.Attributes.contains m.attributes a
      let raw4 ← if b2 = true then do let i6 ← paging.flags.WRITE_THROUGH; ok (raw3 ||| i6) else ok raw3
      let a1 ← arch_abi.mapping.Attributes.CACHE_DISABLE
      let b3 ← arch_abi.mapping.Attributes.contains m.attributes a1
      let raw5 ← if b3 = true then do let i6 ← paging.flags.CACHE_DISABLE; ok (raw4 ||| i6) else ok raw4
      let a2 ← arch_abi.mapping.Attributes.PAT
      let b4 ← arch_abi.mapping.Attributes.contains m.attributes a2
      let raw6 ← if b4 = true then do let i6 ← paging.flags.WRITE_COMBINE; ok (raw5 ||| i6) else ok raw5
      k raw6) =
    k (packPte64 shl baseFlags bits.1 foreign bits.2.1 bits.2.2.1 bits.2.2.2) := by
  intro foreign bits
  obtain ⟨ea, hea⟩ := hax.attr_exec
  obtain ⟨wa, hwa⟩ := hax.attr_wt
  obtain ⟨ca, hca⟩ := hax.attr_cd
  obtain ⟨pa, hpa⟩ := hax.attr_pat
  simp only [hea, hwa, hca, hpa,
    hax.attr_contains_exec m.attributes ea hea,
    hax.attr_contains_wt m.attributes wa hwa,
    hax.attr_contains_cd m.attributes ca hca,
    hax.attr_contains_pat m.attributes pa hpa,
    flag_nx_val, flag_foreign_val, flag_wt_val, flag_cd_val, flag_wc_val, bind_ok]
  have hbm : (match m.backing with | .Owned _ => (ok false : Result Bool) | .Borrowed _ => ok true) =
      ok foreign := by cases hb : m.backing <;> simp [foreign, hb]
  rw [hbm]
  have heq : ∀ (x y : U64), x.bv = y.bv → k x = k y := fun x y h => by
    rw [(u64_eq_iff_bv x y).mpr h]
  have hstep : ∀ (r : U64) (b : Bool) (flag : U64),
      (if b = true then ok (r ||| flag) else ok r) = ok (r ||| if b then flag else 0#u64) := by
    intro r b flag
    cases b with
    | true => rfl
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      congr 1; bvify 64
  have hstep0 :
      (if bits.1 = true then ok raw0 else ok (raw0 ||| 0x8000_0000_0000_0000#u64)) =
      ok (raw0 ||| if bits.1 then 0#u64 else 0x8000_0000_0000_0000#u64) := by
    cases bits.1 with
    | false => rfl
    | true =>
      simp only [↓reduceIte]
      congr 1; bvify 64
  rw [hstep0, bind_ok, bind_ok, hstep, bind_ok, hstep, bind_ok, hstep, bind_ok, hstep, bind_ok]
  apply heq
  dsimp only [packPte64]
  simp only [UScalar.bv_or, hraw0, hshl]
  rfl

/-- **Full `Entry64` `decode ∘ encode` Round-Trip Theorem (All 6 `PageEntry` Variants,
    Both `inh = false` and `inh = true`)** directly on the extracted `ArchX86Core` code!
    - When `inh = false`: `decode (encode entry) false = entry` for ALL 6 variants.
    - When `inh = true` (lazy fork): `Writable (Owned m)` decodes to `CopyOnWrite (Owned m)`,
      while `Writable (Borrowed m)` and all other 5 variants decode identically! -/
theorem decode_encode_e64
    {H S G F : Type _} (hw : hardware.Hardware H S G F)
    (ctx : core_state.Core H) (page : arch_abi.mapping.UserPage)
    (zero : arch_abi.mapping.PhysicalFrame) (entry : arch_ring0.page_entry.PageEntry)
    (inh : Bool) (pte : paging.Entry64)
    (hax : ArchAbiMappingAxioms)
    (hnx : paging.CpuPaging.impl.nx_enabled ctx.state.paging = ok true)
    (henc : mapping.encode hw paging.Entry64.Insts.Arch_x86_corePagingEntry ctx page
      entry = ok (core.result.Result.Ok pte)) :
    mapping.decode paging.Entry64.Insts.Arch_x86_corePagingEntry zero pte inh =
      ok (core.result.Result.Ok
        (match entry with
         | .Writable m =>
             match m.backing with
             | .Owned _ => if inh then .CopyOnWrite m else .Writable m
             | .Borrowed _ => .Writable m
         | other => other)) := by
  cases entry with
  | Absent => exact decode_encode_e64_absent hw ctx page zero inh pte henc
  | Intercepted => exact decode_encode_e64_intercepted hw ctx page zero inh pte henc
  | NoAccess m =>
    unfold mapping.encode at henc
    simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
      bind_ok, ↓reduceIte] at henc
    have hbf : arch_ring0.page_entry.Backing.frame m.backing =
        ok (match m.backing with | .Owned f => f | .Borrowed f => f) := by
      cases m.backing with
      | Owned f => exact hax.backing_frame_owned f
      | Borrowed f => exact hax.backing_frame_borrowed f
    obtain ⟨frame, hnum, hnew⟩ := hax.frame_new_number
      (match m.backing with | .Owned f => f | .Borrowed f => f)
    rw [hbf, bind_ok, hnum, bind_ok, max_frame_64_val, bind_ok] at henc
    split at henc
    · cases ok_inj henc
    · rename_i hle
      have hframe : frame.bv ≤ 0xFF_FFFF_FFFF#64 := by
        rw [BitVec.le_def, UScalar.bv_toNat]; change frame.val ≤ 0xFF_FFFF_FFFF; scalar_tac
      rcases bind_eq_ok_elim henc with ⟨lim, _, hlim⟩
      split at hlim
      · cases ok_inj hlim
      · rcases bind_eq_ok_elim hlim with ⟨shl, hshl, hrest⟩
        have hshl_bv : shl.bv = frame.bv <<< 12 := by
          have hspec := U64.ShiftLeft_IScalar_spec frame 12#i32 (by scalar_tac) (by scalar_tac)
          rw [hshl, spec_ok] at hspec; exact hspec.2
        simp only [flag_present_val, flag_user_val, flag_soft_ro_val, hnx,
          bind_ok, lift_bind, ↓reduceIte] at hrest
        have htail := encode_flags_eq_packPte64 hax m frame shl 0x205#u64
          (shl ||| 1#u64 ||| 4#u64 ||| 512#u64) hshl_bv
          (by simp only [UScalar.bv_or, hshl_bv]; change (((frame.bv <<< 12) ||| 1#64) ||| 4#64) ||| 512#64 = (frame.bv <<< 12) ||| 0x205#64; bv_decide)
          (β := core.result.Result paging.Entry64 arch_abi.mapping.MappingError)
          (k := fun raw6 => do let i8 ← paging.flags.NO_ACCESS; ok (core.result.Result.Ok (raw6 &&& ~~~1#u64 ||| i8)))
        replace hrest := htail.symm.trans hrest
        simp only [flag_no_access_val, bind_ok] at hrest
        have hpte_eq : pte =
            packPte64 shl 0x604#u64 (hax.attr_bits m.attributes).1
              (match m.backing with | .Owned _ => false | .Borrowed _ => true)
              (hax.attr_bits m.attributes).2.1 (hax.attr_bits m.attributes).2.2.1
              (hax.attr_bits m.attributes).2.2.2 := by
          have hok : pte = ((packPte64 shl 0x205#u64 (hax.attr_bits m.attributes).1
              (match m.backing with | .Owned _ => false | .Borrowed _ => true)
              (hax.attr_bits m.attributes).2.1 (hax.attr_bits m.attributes).2.2.1
              (hax.attr_bits m.attributes).2.2.2 &&& ~~~1#u64) ||| 0x400#u64) := by
            have := ok_inj hrest; cases this; rfl
          rw [hok, u64_eq_iff_bv]
          simp only [packPte64, UScalar.bv_or, UScalar.bv_and, UScalar.bv_not,
            apply_ite UScalar.bv, hshl_bv]
          exact packBv64_noAccess frame.bv (hax.attr_bits m.attributes).1
            (match m.backing with | .Owned _ => false | .Borrowed _ => true)
            (hax.attr_bits m.attributes).2.1 (hax.attr_bits m.attributes).2.2.1
            (hax.attr_bits m.attributes).2.2.2
        dsimp only; rw [hpte_eq]
        simpa using decode_packPte64 hax zero m frame shl 0x604#u64 inh hnew hframe hshl_bv (Or.inl rfl)
  | ReadOnly m =>
    unfold mapping.encode at henc
    simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
      bind_ok, ↓reduceIte] at henc
    have hbf : arch_ring0.page_entry.Backing.frame m.backing =
        ok (match m.backing with | .Owned f => f | .Borrowed f => f) := by
      cases m.backing with
      | Owned f => exact hax.backing_frame_owned f
      | Borrowed f => exact hax.backing_frame_borrowed f
    obtain ⟨frame, hnum, hnew⟩ := hax.frame_new_number
      (match m.backing with | .Owned f => f | .Borrowed f => f)
    rw [hbf, bind_ok, hnum, bind_ok, max_frame_64_val, bind_ok] at henc
    split at henc
    · cases ok_inj henc
    · rename_i hle
      have hframe : frame.bv ≤ 0xFF_FFFF_FFFF#64 := by
        rw [BitVec.le_def, UScalar.bv_toNat]; change frame.val ≤ 0xFF_FFFF_FFFF; scalar_tac
      rcases bind_eq_ok_elim henc with ⟨lim, _, hlim⟩
      split at hlim
      · cases ok_inj hlim
      · rcases bind_eq_ok_elim hlim with ⟨shl, hshl, hrest⟩
        have hshl_bv : shl.bv = frame.bv <<< 12 := by
          have hspec := U64.ShiftLeft_IScalar_spec frame 12#i32 (by scalar_tac) (by scalar_tac)
          rw [hshl, spec_ok] at hspec; exact hspec.2
        simp only [flag_present_val, flag_user_val, flag_soft_ro_val, hnx,
          bind_ok, lift_bind, ↓reduceIte] at hrest
        have htail := encode_flags_eq_packPte64 hax m frame shl 0x205#u64
          (shl ||| 1#u64 ||| 4#u64 ||| 512#u64) hshl_bv
          (by simp only [UScalar.bv_or, hshl_bv]; change (((frame.bv <<< 12) ||| 1#64) ||| 4#64) ||| 512#64 = (frame.bv <<< 12) ||| 0x205#64; bv_decide)
          (β := core.result.Result paging.Entry64 arch_abi.mapping.MappingError)
          (k := fun raw6 => ok (core.result.Result.Ok raw6))
        replace hrest := htail.symm.trans hrest
        have hpte_eq : pte = packPte64 shl 0x205#u64 (hax.attr_bits m.attributes).1
            (match m.backing with | .Owned _ => false | .Borrowed _ => true)
            (hax.attr_bits m.attributes).2.1 (hax.attr_bits m.attributes).2.2.1
            (hax.attr_bits m.attributes).2.2.2 := by
          have := ok_inj hrest; cases this; rfl
        dsimp only; rw [hpte_eq]
        simpa using decode_packPte64 hax zero m frame shl 0x205#u64 inh hnew hframe hshl_bv (Or.inr (Or.inl rfl))
  | Writable m =>
    unfold mapping.encode at henc
    simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
      bind_ok, ↓reduceIte] at henc
    have hbf : arch_ring0.page_entry.Backing.frame m.backing =
        ok (match m.backing with | .Owned f => f | .Borrowed f => f) := by
      cases m.backing with
      | Owned f => exact hax.backing_frame_owned f
      | Borrowed f => exact hax.backing_frame_borrowed f
    obtain ⟨frame, hnum, hnew⟩ := hax.frame_new_number
      (match m.backing with | .Owned f => f | .Borrowed f => f)
    rw [hbf, bind_ok, hnum, bind_ok, max_frame_64_val, bind_ok] at henc
    split at henc
    · cases ok_inj henc
    · rename_i hle
      have hframe : frame.bv ≤ 0xFF_FFFF_FFFF#64 := by
        rw [BitVec.le_def, UScalar.bv_toNat]; change frame.val ≤ 0xFF_FFFF_FFFF; scalar_tac
      rcases bind_eq_ok_elim henc with ⟨lim, _, hlim⟩
      split at hlim
      · cases ok_inj hlim
      · rcases bind_eq_ok_elim hlim with ⟨shl, hshl, hrest⟩
        have hshl_bv : shl.bv = frame.bv <<< 12 := by
          have hspec := U64.ShiftLeft_IScalar_spec frame 12#i32 (by scalar_tac) (by scalar_tac)
          rw [hshl, spec_ok] at hspec; exact hspec.2
        simp only [flag_present_val, flag_user_val, flag_rw_val, hnx,
          bind_ok, lift_bind, ↓reduceIte] at hrest
        have htail := encode_flags_eq_packPte64 hax m frame shl 0x7#u64
          (shl ||| 1#u64 ||| 4#u64 ||| 2#u64) hshl_bv
          (by simp only [UScalar.bv_or, hshl_bv]; change (((frame.bv <<< 12) ||| 1#64) ||| 4#64) ||| 2#64 = (frame.bv <<< 12) ||| 0x7#64; bv_decide)
          (β := core.result.Result paging.Entry64 arch_abi.mapping.MappingError)
          (k := fun raw6 => ok (core.result.Result.Ok raw6))
        replace hrest := htail.symm.trans hrest
        have hpte_eq : pte = packPte64 shl 0x7#u64 (hax.attr_bits m.attributes).1
            (match m.backing with | .Owned _ => false | .Borrowed _ => true)
            (hax.attr_bits m.attributes).2.1 (hax.attr_bits m.attributes).2.2.1
            (hax.attr_bits m.attributes).2.2.2 := by
          have := ok_inj hrest; cases this; rfl
        dsimp only; rw [hpte_eq]
        have hdec := decode_packPte64 hax zero m frame shl 0x7#u64 inh hnew hframe hshl_bv
          (Or.inr (Or.inr (Or.inl rfl)))
        rw [hdec]
        cases inh <;> cases m.backing <;> simp
  | CopyOnWrite m =>
    unfold mapping.encode at henc
    simp only [paging.Entry64.Insts.Arch_x86_corePagingEntry.is_pae,
      paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw,
      bind_ok, ↓reduceIte] at henc
    have hbf : arch_ring0.page_entry.Backing.frame m.backing =
        ok (match m.backing with | .Owned f => f | .Borrowed f => f) := by
      cases m.backing with
      | Owned f => exact hax.backing_frame_owned f
      | Borrowed f => exact hax.backing_frame_borrowed f
    obtain ⟨frame, hnum, hnew⟩ := hax.frame_new_number
      (match m.backing with | .Owned f => f | .Borrowed f => f)
    rw [hbf, bind_ok, hnum, bind_ok, max_frame_64_val, bind_ok] at henc
    split at henc
    · cases ok_inj henc
    · rename_i hle
      have hframe : frame.bv ≤ 0xFF_FFFF_FFFF#64 := by
        rw [BitVec.le_def, UScalar.bv_toNat]; change frame.val ≤ 0xFF_FFFF_FFFF; scalar_tac
      rcases bind_eq_ok_elim henc with ⟨lim, _, hlim⟩
      split at hlim
      · cases ok_inj hlim
      · rcases bind_eq_ok_elim hlim with ⟨shl, hshl, hrest⟩
        have hshl_bv : shl.bv = frame.bv <<< 12 := by
          have hspec := U64.ShiftLeft_IScalar_spec frame 12#i32 (by scalar_tac) (by scalar_tac)
          rw [hshl, spec_ok] at hspec; exact hspec.2
        simp only [flag_present_val, flag_user_val, hnx,
          bind_ok, lift_bind, ↓reduceIte] at hrest
        have htail := encode_flags_eq_packPte64 hax m frame shl 0x5#u64
          (shl ||| 1#u64 ||| 4#u64) hshl_bv
          (by simp only [UScalar.bv_or, hshl_bv]; change ((frame.bv <<< 12) ||| 1#64) ||| 4#64 = (frame.bv <<< 12) ||| 0x5#64; bv_decide)
          (β := core.result.Result paging.Entry64 arch_abi.mapping.MappingError)
          (k := fun raw6 => ok (core.result.Result.Ok raw6))
        replace hrest := htail.symm.trans hrest
        have hpte_eq : pte = packPte64 shl 0x5#u64 (hax.attr_bits m.attributes).1
            (match m.backing with | .Owned _ => false | .Borrowed _ => true)
            (hax.attr_bits m.attributes).2.1 (hax.attr_bits m.attributes).2.2.1
            (hax.attr_bits m.attributes).2.2.2 := by
          have := ok_inj hrest; cases this; rfl
        dsimp only; rw [hpte_eq]
        simpa using decode_packPte64 hax zero m frame shl 0x5#u64 inh hnew hframe hshl_bv
          (Or.inr (Or.inr (Or.inr rfl)))

-- ============================================================================
-- 2. Concrete x86 Paging + COW + Refcount State & Abstraction Map `alpha`
-- ============================================================================

/-- Concrete page-table entry backing: either private (`owned`, refcounted)
    or shared/zero (`borrowed`, not refcounted by user spaces). -/
inductive ConcreteBacking where
  | owned    (frame : BitVec 64)
  | borrowed (frame : BitVec 64) (cache : ArchAbiSpec.CacheMode)
  deriving DecidableEq

/-- Concrete per-page entry in a space's x86 page table (faithful mirror of
    `arch_ring0::page_entry::PageEntry`, justified by `decode ∘ encode`). -/
inductive ConcreteEntry where
  | absent
  | intercepted
  | noAccess    (backing : ConcreteBacking) (exec : Bool)
  | readOnly    (backing : ConcreteBacking) (exec : Bool)
  | writable    (backing : ConcreteBacking) (exec : Bool)
  | copyOnWrite (backing : ConcreteBacking) (exec : Bool)
  deriving DecidableEq

/-- Concrete x86 memory & paging state (keeps COW, physical RAM, refcounts,
    the shared zero frame, and finite free frame pool). -/
structure X86State (SpaceId Data : Type) where
  active          : SpaceId
  spaces          : SpaceId → BitVec 64 → ConcreteEntry
  ram             : BitVec 64 → Data
  sharedResources : BitVec 64 → Prop
  isShared        : BitVec 64 → Bool
  refcount        : BitVec 64 → Nat
  zeroFrame       : BitVec 64
  zeroData        : Data
  freePool        : List (BitVec 64)

/-- **Abstraction map for a single concrete entry** (erases COW and zero-page!). -/
def abstractEntry {Data : Type} (ram : BitVec 64 → Data)
    (zeroFrame : BitVec 64) (zeroData : Data) :
    ConcreteEntry → ArchAbiSpec.PageState Data
  | .absent => .absent
  | .intercepted => .intercepted
  | .noAccess    (.owned f) e        => .privatePage .none      e (ram f)
  | .readOnly    (.owned f) e        => .privatePage .readOnly  e (ram f)
  | .writable    (.owned f) e        => .privatePage .readWrite e (ram f)
  | .copyOnWrite (.owned f) e        => .privatePage .readWrite e (ram f)
  | .noAccess    (.borrowed f c) e   =>
      if f = zeroFrame then .privatePage .none e zeroData
      else .sharedPage .none e c f
  | .readOnly    (.borrowed f c) e   =>
      if f = zeroFrame then .privatePage .readOnly e zeroData
      else .sharedPage .readOnly e c f
  | .writable    (.borrowed f c) e   =>
      if f = zeroFrame then .privatePage .readWrite e zeroData
      else .sharedPage .readWrite e c f
  | .copyOnWrite (.borrowed f c) e   =>
      if f = zeroFrame then .privatePage .readWrite e zeroData
      else .sharedPage .readWrite e c f

/-- **Abstraction map `alpha : X86State → ArchAbiSpec.State`**:
    Erases Copy-on-Write, refcounts, the zero-page optimization, and the free pool. -/
def alpha {SpaceId Data : Type} (s : X86State SpaceId Data) :
    ArchAbiSpec.State SpaceId Data where
  active          := s.active
  spaces          := fun sid va => abstractEntry s.ram s.zeroFrame s.zeroData (s.spaces sid va)
  sharedRam       := fun f => if s.isShared f then s.ram f else s.zeroData
  sharedResources := s.sharedResources
  zeroData        := s.zeroData

/-- Whether a concrete entry owns physical frame `f`. -/
def ownsFrame (f : BitVec 64) : ConcreteEntry → Bool
  | .noAccess    (.owned f') _ => decide (f' = f)
  | .readOnly    (.owned f') _ => decide (f' = f)
  | .writable    (.owned f') _ => decide (f' = f)
  | .copyOnWrite (.owned f') _ => decide (f' = f)
  | _                          => false

/-- Whether a concrete entry references physical frame `f` (owned or borrowed). -/
def usesFrame (f : BitVec 64) : ConcreteEntry → Prop
  | .noAccess    (.owned f') _       => f' = f
  | .readOnly    (.owned f') _       => f' = f
  | .writable    (.owned f') _       => f' = f
  | .copyOnWrite (.owned f') _       => f' = f
  | .noAccess    (.borrowed f' _) _  => f' = f
  | .readOnly    (.borrowed f' _) _  => f' = f
  | .writable    (.borrowed f' _) _  => f' = f
  | .copyOnWrite (.borrowed f' _) _  => f' = f
  | _                                => False

/-- **Global concrete inductive invariant (`X86Inv`)**:
    1. `validPages`: only valid user pages hold non-absent entries.
    2. `sharedAuth`: every non-zero borrowed frame is an authorized `sharedResources` frame.
    3. `zeroBytes`: `ram zeroFrame = zeroData`.
    4. `zeroNeverWritable`: `zeroFrame` is never mapped `Writable`.
    5. `exclusiveWritable`: if any space has `Writable (Owned f, _)`, then NO other
       `(sid', va')` uses `f`, and `refcount f = 1`.
    6. `ownedNotShared`: owned frames are never marked `isShared`.
    7. `freePoolNodup` / `freePoolFresh`: frames in `freePool` are distinct, `≠ zeroFrame`,
       not `isShared`, have `refcount = 0`, and are not used by any space. -/
structure X86Inv {SpaceId Data : Type} (s : X86State SpaceId Data) : Prop where
  validPages : ∀ sid va, s.spaces sid va ≠ .absent → ArchAbiSpec.validUserPage va
  sharedAuth : ∀ sid va f c e,
    f ≠ s.zeroFrame →
    (s.spaces sid va = .noAccess (.borrowed f c) e ∨
     s.spaces sid va = .readOnly (.borrowed f c) e ∨
     s.spaces sid va = .writable (.borrowed f c) e ∨
     s.spaces sid va = .copyOnWrite (.borrowed f c) e) →
    s.sharedResources f
  zeroBytes : s.ram s.zeroFrame = s.zeroData
  zeroNeverWritable : ∀ sid va e,
    s.spaces sid va ≠ .writable (.owned s.zeroFrame) e ∧
    ∀ c, s.spaces sid va ≠ .writable (.borrowed s.zeroFrame c) e
  exclusiveWritable : ∀ sid va f e,
    s.spaces sid va = .writable (.owned f) e →
    s.refcount f = 1 ∧
    (∀ sid' va', (sid' ≠ sid ∨ va' ≠ va) → ¬ usesFrame f (s.spaces sid' va'))
  ownedNotShared : ∀ sid va f,
    ownsFrame f (s.spaces sid va) = true → s.isShared f = false
  freePoolNodup : s.freePool.Nodup
  freePoolFresh : ∀ f ∈ s.freePool,
    f ≠ s.zeroFrame ∧ s.isShared f = false ∧ s.refcount f = 0 ∧
    (∀ sid va, ¬ usesFrame f (s.spaces sid va))

/-- **`X86Inv` implies `ArchAbiSpec.WellFormed (alpha s)`**. -/
theorem x86Inv_implies_wellFormed {SpaceId Data : Type} (s : X86State SpaceId Data)
    (h : X86Inv s) : ArchAbiSpec.WellFormed (alpha s) := by
  refine ⟨?_, ?_⟩
  · intro sid va prot exec cache f hsh
    simp only [alpha] at hsh
    cases he : s.spaces sid va with
    | absent => simp [he, abstractEntry] at hsh
    | intercepted => simp [he, abstractEntry] at hsh
    | noAccess b e =>
      cases b with
      | owned g => simp [he, abstractEntry] at hsh
      | borrowed g c =>
        simp only [he, abstractEntry] at hsh
        split at hsh
        · cases hsh
        · cases hsh; exact h.sharedAuth sid va f cache exec (by assumption) (Or.inl he)
    | readOnly b e =>
      cases b with
      | owned g => simp [he, abstractEntry] at hsh
      | borrowed g c =>
        simp only [he, abstractEntry] at hsh
        split at hsh
        · cases hsh
        · cases hsh; exact h.sharedAuth sid va f cache exec (by assumption) (Or.inr (Or.inl he))
    | writable b e =>
      cases b with
      | owned g => simp [he, abstractEntry] at hsh
      | borrowed g c =>
        simp only [he, abstractEntry] at hsh
        split at hsh
        · cases hsh
        · cases hsh; exact h.sharedAuth sid va f cache exec (by assumption) (Or.inr (Or.inr (Or.inl he)))
    | copyOnWrite b e =>
      cases b with
      | owned g => simp [he, abstractEntry] at hsh
      | borrowed g c =>
        simp only [he, abstractEntry] at hsh
        split at hsh
        · cases hsh
        · cases hsh; exact h.sharedAuth sid va f cache exec (by assumption) (Or.inr (Or.inr (Or.inr he)))
  · intro sid va hne
    apply h.validPages sid va
    intro habs
    apply hne
    simp [alpha, habs, abstractEntry]

-- ============================================================================
-- 3. COW Fault Resolution & Lazy Fork Refinement
-- ============================================================================

/-- Concrete COW split: when `active` faults on `CopyOnWrite (Owned f, e)` and
    `freePool = f' :: rest`, allocate `f'`, copy `ram f` → `ram f'`, update
    refcounts, and install `Writable (Owned f', e)`. -/
def cowSplit {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f f' : BitVec 64) (rest : List (BitVec 64)) (e : Bool) : X86State SpaceId Data :=
  { s with
    spaces := fun sid p =>
      if sid = s.active ∧ p = va then .writable (.owned f') e else s.spaces sid p
    ram := fun g => if g = f' then s.ram f else s.ram g
    refcount := fun g =>
      if g = f' then 1
      else if g = f ∧ f ≠ s.zeroFrame then s.refcount f - 1
      else s.refcount g
    freePool := rest }

/-- **Theorem (COW Split Stutter Refinement)**:
    Splitting a `CopyOnWrite (Owned f)` page into a fresh private frame `f'`
    from `freePool` leaves `alpha s` **bit-for-bit identical**! -/
theorem cowSplit_refines_stutter {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f f' : BitVec 64) (rest : List (BitVec 64)) (e : Bool)
    (hinv : X86Inv s)
    (hpool : s.freePool = f' :: rest)
    (hcur : s.spaces s.active va = .copyOnWrite (.owned f) e) :
    alpha (cowSplit s va f f' rest e) = alpha s := by
  have hf'_fresh := hinv.freePoolFresh f' (by simp [hpool])
  have hf'_notShared := hf'_fresh.2.1
  have hf'_unused := hf'_fresh.2.2.2
  simp only [alpha, cowSplit]
  congr 1
  · funext sid p
    by_cases hsp : sid = s.active ∧ p = va
    · rcases hsp with ⟨rfl, rfl⟩
      simp only [and_self, ↓reduceIte, hcur, abstractEntry]
    · simp only [hsp, ↓reduceIte]
      have hnu : ¬ usesFrame f' (s.spaces sid p) := hf'_unused sid p
      cases he : s.spaces sid p with
      | absent => rfl
      | intercepted => rfl
      | noAccess b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c => rfl
      | readOnly b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c => rfl
      | writable b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c => rfl
      | copyOnWrite b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c => rfl
  · funext g
    by_cases hgf' : g = f'
    · subst hgf'; simp [hf'_notShared]
    · simp [hgf']

/-- Concrete in-place COW promotion: when `refcount f = 1` and `f ≠ zeroFrame`,
    `page_fault.rs` promotes `CopyOnWrite (Owned f, e)` → `Writable (Owned f, e)`
    with zero allocation and zero copy. -/
def cowPromoteUnique {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f : BitVec 64) (e : Bool) : X86State SpaceId Data :=
  { s with
    spaces := fun sid p =>
      if sid = s.active ∧ p = va then .writable (.owned f) e else s.spaces sid p }

/-- **Theorem (In-Place Unique COW Promotion Stutter Refinement)**:
    Promoting a unique `CopyOnWrite (Owned f)` to `Writable (Owned f)` leaves
    `alpha s` **bit-for-bit identical**! -/
theorem cowPromoteUnique_refines_stutter {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f : BitVec 64) (e : Bool)
    (hcur : s.spaces s.active va = .copyOnWrite (.owned f) e) :
    alpha (cowPromoteUnique s va f e) = alpha s := by
  simp only [alpha, cowPromoteUnique]
  congr 1
  funext sid p
  by_cases hsp : sid = s.active ∧ p = va
  · rcases hsp with ⟨rfl, rfl⟩
    simp [hcur, abstractEntry]
  · simp [hsp]

/-- Downgrade `Writable (Owned f, e)` to `CopyOnWrite (Owned f, e)` on `fork`;
    all other entries (`Borrowed`, `ReadOnly`, `NoAccess`, `Absent`, `Intercepted`)
    are unchanged! -/
def downgradeForFork : ConcreteEntry → ConcreteEntry
  | .writable (.owned f) e => .copyOnWrite (.owned f) e
  | other                  => other

/-- Concrete O(1) COW `userFork`: downgrades parent's `Writable (Owned _)` entries
    to `CopyOnWrite (Owned _)`, copies PTEs (NOT page bytes!) to `child`, and
    updates refcounts. -/
def lazyFork {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (child : SpaceId)
    (bumpRef : BitVec 64 → Nat) : X86State SpaceId Data :=
  { s with
    spaces := fun sid va =>
      if sid = child then downgradeForFork (s.spaces s.active va)
      else if sid = s.active then downgradeForFork (s.spaces s.active va)
      else s.spaces sid va
    refcount := bumpRef }

private theorem abstractEntry_downgradeForFork {Data : Type}
    (ram : BitVec 64 → Data) (zf : BitVec 64) (zd : Data) (ent : ConcreteEntry) :
    abstractEntry ram zf zd (downgradeForFork ent) = abstractEntry ram zf zd ent := by
  cases ent with
  | absent => rfl
  | intercepted => rfl
  | noAccess b e => rfl
  | readOnly b e => rfl
  | writable b e => cases b <;> rfl
  | copyOnWrite b e => rfl

/-- **Theorem (Lazy COW `fork` Refines Eager-Copy `ArchAbiSpec.userFork`)**:
    Zero-copy COW fork produces the **exact** same abstract state as
    `ArchAbiSpec.userFork`! -/
theorem lazyFork_refines_eagerFork {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (child : SpaceId)
    (bumpRef : BitVec 64 → Nat) :
    alpha (lazyFork s child bumpRef) = ArchAbiSpec.userFork (alpha s) child := by
  simp only [alpha, lazyFork, ArchAbiSpec.userFork]
  congr 1
  funext sid va
  by_cases h1 : sid = child
  · subst h1; simp [abstractEntry_downgradeForFork]
  · by_cases h2 : sid = s.active
    · subst h2; simp [h1, abstractEntry_downgradeForFork]
    · simp [h1, h2]

-- ============================================================================
-- 4. Concrete Private Write Refinement (Automatic Process Isolation!)
-- ============================================================================

/-- Concrete hardware write to a `Writable (Owned f, e)` page in `active`:
    mutates `ram f := data` directly in physical memory! -/
def writeWritable {SpaceId Data : Type}
    (s : X86State SpaceId Data) (f : BitVec 64) (data : Data) : X86State SpaceId Data :=
  { s with ram := fun g => if g = f then data else s.ram g }

/-- **Theorem (Concrete Private Write Refines `ArchAbiSpec.writePage`)**:
    Because `X86Inv` guarantees `Writable (Owned f)` is exclusive and not shared,
    mutating physical RAM at `f` produces the **exact** same abstract state as
    `ArchAbiSpec.writePage` (automatically isolating all other spaces and pages)! -/
theorem writeWritable_refines_writePage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f : BitVec 64) (e : Bool) (data : Data)
    (hinv : X86Inv s)
    (hcur : s.spaces s.active va = .writable (.owned f) e) :
    ArchAbiSpec.writePage (alpha s) va data = some (alpha (writeWritable s f data)) := by
  have hexcl := (hinv.exclusiveWritable s.active va f e hcur).2
  have hns : s.isShared f = false :=
    hinv.ownedNotShared s.active va f (by simp [hcur, ownsFrame])
  simp only [ArchAbiSpec.writePage, alpha, writeWritable, hcur, abstractEntry]
  congr 1
  congr 1
  · funext sid p
    by_cases hsp : sid = s.active ∧ p = va
    · rcases hsp with ⟨rfl, rfl⟩
      simp [hcur]
    · have hneq : sid ≠ s.active ∨ p ≠ va := by
        by_cases hs : sid = s.active
        · exact Or.inr (fun hp => hsp ⟨hs, hp⟩)
        · exact Or.inl hs
      have hnu : ¬ usesFrame f (s.spaces sid p) := hexcl sid p hneq
      simp only [hsp, ↓reduceIte]
      cases he : s.spaces sid p with
      | absent => rfl
      | intercepted => rfl
      | noAccess b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [hne]
        | borrowed g c => rfl
      | readOnly b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [hne]
        | borrowed g c => rfl
      | writable b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [hne]
        | borrowed g c => rfl
      | copyOnWrite b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [hne]
        | borrowed g c => rfl
  · funext g
    by_cases hgf : g = f
    · subst hgf; simp [hns]
    · simp [hgf]

-- ============================================================================
-- 5. Invariant Preservation (`X86Inv` is Inductive!) & End-to-End Composition
-- ============================================================================

/-- `cowSplit` preserves `X86Inv`. -/
theorem cowSplit_preserves_inv {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f f' : BitVec 64) (rest : List (BitVec 64)) (e : Bool)
    (hinv : X86Inv s)
    (hpool : s.freePool = f' :: rest)
    (hcur : s.spaces s.active va = .copyOnWrite (.owned f) e) :
    X86Inv (cowSplit s va f f' rest e) := by
  have hf'_fresh := hinv.freePoolFresh f' (by simp [hpool])
  have hf'_ne0 : f' ≠ s.zeroFrame := hf'_fresh.1
  have hf'_notShared : s.isShared f' = false := hf'_fresh.2.1
  have hf'_unused := hf'_fresh.2.2.2
  have hnodup := hinv.freePoolNodup
  rw [hpool] at hnodup
  rcases List.nodup_cons.mp hnodup with ⟨hf'_notin, hrest_nodup⟩
  have hva_valid : ArchAbiSpec.validUserPage va :=
    hinv.validPages s.active va (by simp [hcur])
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, hrest_nodup, ?_⟩
  · intro sid p hne
    simp only [cowSplit] at hne
    split at hne
    · next hsp => rw [hsp.2]; exact hva_valid
    · exact hinv.validPages sid p hne
  · intro sid p g c e' hg hor
    simp only [cowSplit] at hor
    by_cases hsp : sid = s.active ∧ p = va
    · simp only [hsp] at hor
      rcases hor with h | h | h | h <;> cases h
    · simp only [hsp, ↓reduceIte] at hor
      exact hinv.sharedAuth sid p g c e' hg hor
  · simp [cowSplit, Ne.symm hf'_ne0, hinv.zeroBytes]
  · intro sid p e'
    simp only [cowSplit]
    by_cases hsp : sid = s.active ∧ p = va
    · simp only [hsp]
      exact ⟨fun h => hf'_ne0 (by cases h; rfl), fun c h => by cases h⟩
    · simp only [hsp, ↓reduceIte]
      exact hinv.zeroNeverWritable sid p e'
  · intro sid p g e' hw
    simp only [cowSplit] at hw ⊢
    by_cases hsp : sid = s.active ∧ p = va
    · rcases hsp with ⟨rfl, rfl⟩
      simp only [and_self, ↓reduceIte] at hw
      cases hw
      refine ⟨by simp, ?_⟩
      intro sid' p' hneq
      have hsp' : ¬ (sid' = s.active ∧ p' = p) := by
        rintro ⟨rfl, rfl⟩; rcases hneq with h | h <;> exact h rfl
      simp only [hsp', ↓reduceIte]
      exact hf'_unused sid' p'
    · simp only [hsp, ↓reduceIte] at hw
      have hexcl := hinv.exclusiveWritable sid p g e' hw
      have hgf' : g ≠ f' := by
        intro h; subst h; exact hf'_unused sid p (by rw [hw]; rfl)
      have hgf : g ≠ f := by
        intro h; subst h
        have hneq : s.active ≠ sid ∨ va ≠ p := by
          by_cases hs : s.active = sid
          · exact Or.inr (fun hp => hsp ⟨hs.symm, hp.symm⟩)
          · exact Or.inl hs
        exact hexcl.2 s.active va hneq (by rw [hcur]; rfl)
      refine ⟨by simp [hgf', hgf, hexcl.1], ?_⟩
      intro sid' p' hneq
      by_cases hsp' : sid' = s.active ∧ p' = va
      · simp only [hsp', usesFrame]; exact hgf'.symm
      · simp only [hsp', ↓reduceIte]; exact hexcl.2 sid' p' hneq
  · intro sid p g hown
    simp only [cowSplit] at hown ⊢
    by_cases hsp : sid = s.active ∧ p = va
    · simp only [hsp, and_self, ↓reduceIte, ownsFrame, decide_eq_true_eq] at hown
      subst hown; exact hf'_notShared
    · simp only [hsp, ↓reduceIte] at hown
      exact hinv.ownedNotShared sid p g hown
  · intro g hg
    simp only [cowSplit] at hg
    have hg_fresh := hinv.freePoolFresh g (by simp [hpool, hg])
    have hgf' : g ≠ f' := fun h => hf'_notin (h ▸ hg)
    have hgf : g ≠ f := by
      intro h; subst h; exact hg_fresh.2.2.2 s.active va (by rw [hcur]; rfl)
    refine ⟨hg_fresh.1, hg_fresh.2.1, ?_, ?_⟩
    · simp [cowSplit, hgf', hgf, hg_fresh.2.2.1]
    · intro sid p
      simp only [cowSplit]
      by_cases hsp : sid = s.active ∧ p = va
      · simp only [hsp, and_self, ↓reduceIte, usesFrame]; exact hgf'.symm
      · simp only [hsp, ↓reduceIte]; exact hg_fresh.2.2.2 sid p

/-- `lazyFork` preserves `X86Inv` (given `bumpRef` keeps free-pool frames at 0 and
    leaves unrelated exclusive frames at 1). -/
theorem lazyFork_preserves_inv {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (child : SpaceId)
    (bumpRef : BitVec 64 → Nat)
    (hinv : X86Inv s)
    (hbump_free : ∀ f ∈ s.freePool, bumpRef f = 0)
    (hbump_other : ∀ sid va f e,
      sid ≠ child → sid ≠ s.active →
      s.spaces sid va = .writable (.owned f) e → bumpRef f = 1) :
    X86Inv (lazyFork s child bumpRef) := by
  have hdown_ne_w : ∀ ent f e, downgradeForFork ent ≠ .writable (.owned f) e := by
    intro ent f e; cases ent with
    | absent => intro h; cases h
    | intercepted => intro h; cases h
    | noAccess _ _ => intro h; cases h
    | readOnly _ _ => intro h; cases h
    | writable b _ => cases b <;> (intro h; cases h)
    | copyOnWrite _ _ => intro h; cases h
  have hdown_uses : ∀ f ent, usesFrame f (downgradeForFork ent) → usesFrame f ent := by
    intro f ent hu; cases ent with
    | absent => exact hu
    | intercepted => exact hu
    | noAccess _ _ => exact hu
    | readOnly _ _ => exact hu
    | writable b _ => cases b <;> exact hu
    | copyOnWrite _ _ => exact hu
  have hdown_owns : ∀ f ent, ownsFrame f (downgradeForFork ent) = true → ownsFrame f ent = true := by
    intro f ent ho; cases ent with
    | absent => exact ho
    | intercepted => exact ho
    | noAccess _ _ => exact ho
    | readOnly _ _ => exact ho
    | writable b _ => cases b <;> exact ho
    | copyOnWrite _ _ => exact ho
  refine ⟨?_, ?_, hinv.zeroBytes, ?_, ?_, ?_, hinv.freePoolNodup, ?_⟩
  · intro sid va hne
    simp only [lazyFork] at hne
    split at hne
    · apply hinv.validPages s.active va
      intro habs; exact hne (by simp [habs, downgradeForFork])
    · split at hne
      · apply hinv.validPages s.active va
        intro habs; exact hne (by simp [habs, downgradeForFork])
      · exact hinv.validPages sid va hne
  · intro sid va f c e hf hor
    simp only [lazyFork] at hor
    by_cases h1 : sid = child
    · simp only [h1, ↓reduceIte] at hor
      cases he : s.spaces s.active va with
      | absent => simp [he, downgradeForFork] at hor
      | intercepted => simp [he, downgradeForFork] at hor
      | noAccess b e' =>
        simp only [he, downgradeForFork] at hor
        rcases hor with h | h | h | h <;> cases h
        exact hinv.sharedAuth s.active va f c e hf (Or.inl he)
      | readOnly b e' =>
        simp only [he, downgradeForFork] at hor
        rcases hor with h | h | h | h <;> cases h
        exact hinv.sharedAuth s.active va f c e hf (Or.inr (Or.inl he))
      | writable b e' =>
        cases b with
        | owned g => simp [he, downgradeForFork] at hor
        | borrowed g c' =>
          simp only [he, downgradeForFork] at hor
          rcases hor with h | h | h | h <;> cases h
          exact hinv.sharedAuth s.active va f c e hf (Or.inr (Or.inr (Or.inl he)))
      | copyOnWrite b e' =>
        simp only [he, downgradeForFork] at hor
        rcases hor with h | h | h | h <;> cases h
        exact hinv.sharedAuth s.active va f c e hf (Or.inr (Or.inr (Or.inr he)))
    · by_cases h2 : sid = s.active
      · simp only [h2, ↓reduceIte, ite_self] at hor
        cases he : s.spaces s.active va with
        | absent => simp [he, downgradeForFork] at hor
        | intercepted => simp [he, downgradeForFork] at hor
        | noAccess b e' =>
          simp only [he, downgradeForFork] at hor
          rcases hor with h | h | h | h <;> cases h
          exact hinv.sharedAuth s.active va f c e hf (Or.inl he)
        | readOnly b e' =>
          simp only [he, downgradeForFork] at hor
          rcases hor with h | h | h | h <;> cases h
          exact hinv.sharedAuth s.active va f c e hf (Or.inr (Or.inl he))
        | writable b e' =>
          cases b with
          | owned g => simp [he, downgradeForFork] at hor
          | borrowed g c' =>
            simp only [he, downgradeForFork] at hor
            rcases hor with h | h | h | h <;> cases h
            exact hinv.sharedAuth s.active va f c e hf (Or.inr (Or.inr (Or.inl he)))
        | copyOnWrite b e' =>
          simp only [he, downgradeForFork] at hor
          rcases hor with h | h | h | h <;> cases h
          exact hinv.sharedAuth s.active va f c e hf (Or.inr (Or.inr (Or.inr he)))
      · simp only [h1, h2, ↓reduceIte] at hor
        exact hinv.sharedAuth sid va f c e hf hor
  · intro sid va e
    simp only [lazyFork]
    split
    · refine ⟨hdown_ne_w _ _ _, fun c h => ?_⟩
      cases he : s.spaces s.active va with
      | writable b e' =>
        cases b with
        | owned _ => simp [he, downgradeForFork] at h
        | borrowed g c' =>
          simp only [he, downgradeForFork] at h; cases h
          exact (hinv.zeroNeverWritable s.active va e).2 c he
      | _ => simp [he, downgradeForFork] at h
    · split
      · refine ⟨hdown_ne_w _ _ _, fun c h => ?_⟩
        cases he : s.spaces s.active va with
        | writable b e' =>
          cases b with
          | owned _ => simp [he, downgradeForFork] at h
          | borrowed g c' =>
            simp only [he, downgradeForFork] at h; cases h
            exact (hinv.zeroNeverWritable s.active va e).2 c he
        | _ => simp [he, downgradeForFork] at h
      · exact hinv.zeroNeverWritable sid va e
  · intro sid va f e hw
    simp only [lazyFork] at hw ⊢
    by_cases h1 : sid = child
    · simp only [h1, ↓reduceIte] at hw; exact False.elim (hdown_ne_w _ _ _ hw)
    · by_cases h2 : sid = s.active
      · simp only [h2, ↓reduceIte, ite_self] at hw; exact False.elim (hdown_ne_w _ _ _ hw)
      · simp only [h1, h2, ↓reduceIte] at hw
        have hexcl := hinv.exclusiveWritable sid va f e hw
        refine ⟨hbump_other sid va f e h1 h2 hw, ?_⟩
        intro sid' va' hneq hu
        by_cases h1' : sid' = child
        · simp only [h1', ↓reduceIte] at hu
          exact hexcl.2 s.active va' (Or.inl (Ne.symm h2)) (hdown_uses f _ hu)
        · by_cases h2' : sid' = s.active
          · simp only [h2', ↓reduceIte, ite_self] at hu
            exact hexcl.2 s.active va' (Or.inl (Ne.symm h2)) (hdown_uses f _ hu)
          · simp only [h1', h2', ↓reduceIte] at hu
            exact hexcl.2 sid' va' hneq hu
  · intro sid va f hown
    simp only [lazyFork] at hown ⊢
    split at hown
    · exact hinv.ownedNotShared s.active va f (hdown_owns f _ hown)
    · split at hown
      · exact hinv.ownedNotShared s.active va f (hdown_owns f _ hown)
      · exact hinv.ownedNotShared sid va f hown
  · intro f hf
    have hfr := hinv.freePoolFresh f hf
    refine ⟨hfr.1, hfr.2.1, hbump_free f hf, ?_⟩
    intro sid va hu
    simp only [lazyFork] at hu
    split at hu
    · exact hfr.2.2.2 s.active va (hdown_uses f _ hu)
    · split at hu
      · exact hfr.2.2.2 s.active va (hdown_uses f _ hu)
      · exact hfr.2.2.2 sid va hu

/-- `writeWritable` preserves `X86Inv`. -/
theorem writeWritable_preserves_inv {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f : BitVec 64) (e : Bool) (data : Data)
    (hinv : X86Inv s)
    (hcur : s.spaces s.active va = .writable (.owned f) e) :
    X86Inv (writeWritable s f data) := by
  have hf_ne0 : f ≠ s.zeroFrame := fun h =>
    (hinv.zeroNeverWritable s.active va e).1 (h ▸ hcur)
  exact {
    validPages := hinv.validPages
    sharedAuth := hinv.sharedAuth
    zeroBytes := by simp [writeWritable, Ne.symm hf_ne0, hinv.zeroBytes]
    zeroNeverWritable := hinv.zeroNeverWritable
    exclusiveWritable := hinv.exclusiveWritable
    ownedNotShared := hinv.ownedNotShared
    freePoolNodup := hinv.freePoolNodup
    freePoolFresh := hinv.freePoolFresh }

/-- **End-to-End Composed Corollary (Lazy Fork → COW Split → Parent Write Isolates Child)**:
    Starting from any `X86Inv s`, executing a zero-copy `lazyFork`, resolving a COW
    fault via `cowSplit` in the parent, and writing `data` directly to physical RAM
    at the newly allocated frame `f'` preserves `X86Inv` AND leaves `child`'s
    observable memory completely unchanged! -/
theorem lazyFork_cowSplit_write_isolates_child {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (child : SpaceId) (va : BitVec 64)
    (f f' : BitVec 64) (rest : List (BitVec 64)) (e : Bool) (data : Data)
    (bumpRef : BitVec 64 → Nat)
    (hinv : X86Inv s)
    (hneq : child ≠ s.active)
    (hpool : s.freePool = f' :: rest)
    (hcur : s.spaces s.active va = .writable (.owned f) e)
    (hbump_free : ∀ g ∈ s.freePool, bumpRef g = 0)
    (hbump_other : ∀ sid p g e',
      sid ≠ child → sid ≠ s.active →
      s.spaces sid p = .writable (.owned g) e' → bumpRef g = 1) :
    let s1 := lazyFork s child bumpRef
    let s2 := cowSplit s1 va f f' rest e
    let s3 := writeWritable s2 f' data
    X86Inv s3 ∧
    (∀ p, ArchAbiSpec.readPage (alpha s3) child p =
          ArchAbiSpec.readPage (alpha s) s.active p) ∧
    (alpha s3).spaces s.active va = .privatePage .readWrite e data := by
  intro s1 s2 s3
  have hinv1 : X86Inv s1 := lazyFork_preserves_inv s child bumpRef hinv hbump_free hbump_other
  have hcur1 : s1.spaces s1.active va = .copyOnWrite (.owned f) e := by
    simp [s1, lazyFork, Ne.symm hneq, hcur, downgradeForFork]
  have hinv2 : X86Inv s2 := cowSplit_preserves_inv s1 va f f' rest e hinv1 hpool hcur1
  have hcur2 : s2.spaces s2.active va = .writable (.owned f') e := by
    simp [s2, cowSplit]
  have hinv3 : X86Inv s3 := writeWritable_preserves_inv s2 va f' e data hinv2 hcur2
  have ha1 : alpha s1 = ArchAbiSpec.userFork (alpha s) child :=
    lazyFork_refines_eagerFork s child bumpRef
  have ha2 : alpha s2 = alpha s1 :=
    cowSplit_refines_stutter s1 va f f' rest e hinv1 hpool hcur1
  have ha3 : ArchAbiSpec.writePage (alpha s2) va data = some (alpha s3) :=
    writeWritable_refines_writePage s2 va f' e data hinv2 hcur2
  rw [ha2, ha1] at ha3
  refine ⟨hinv3, ?_, ?_⟩
  · intro p
    exact ArchAbiSpec.fork_then_write_private_isolates_child (e := e) (old := s.ram f) hneq
      (by simp [alpha, hcur, abstractEntry]) ha3 p
  · simp [s3, s2, s1, alpha, writeWritable, cowSplit, lazyFork, abstractEntry]

-- ============================================================================
-- 6. Zero-Page COW Split, `editPage`, `activate`, and `freeUserPages` Refinement
-- ============================================================================

/-- Concrete zero-page COW split: when `active` faults on a zero-mapped page
    `CopyOnWrite (Borrowed zeroFrame, c) e`, allocate `f'` from `freePool`,
    zero-fill `ram f' := zeroData`, and install `Writable (Owned f') e`. -/
def cowSplitZero {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f' : BitVec 64) (rest : List (BitVec 64)) (e : Bool) : X86State SpaceId Data :=
  { s with
    spaces := fun sid p =>
      if sid = s.active ∧ p = va then .writable (.owned f') e else s.spaces sid p
    ram := fun g => if g = f' then s.zeroData else s.ram g
    refcount := fun g => if g = f' then 1 else s.refcount g
    freePool := rest }

/-- **Theorem (Zero-Page COW Split Stutter Refinement)**:
    Materializing a zero-mapped page into a fresh zeroed physical frame `f'`
    leaves `alpha s` **bit-for-bit identical**! -/
theorem cowSplitZero_refines_stutter {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64)
    (f' : BitVec 64) (rest : List (BitVec 64)) (c : ArchAbiSpec.CacheMode) (e : Bool)
    (hinv : X86Inv s)
    (hpool : s.freePool = f' :: rest)
    (hcur : s.spaces s.active va = .copyOnWrite (.borrowed s.zeroFrame c) e) :
    alpha (cowSplitZero s va f' rest e) = alpha s := by
  have hf'_fresh := hinv.freePoolFresh f' (by simp [hpool])
  have hf'_notShared := hf'_fresh.2.1
  have hf'_unused := hf'_fresh.2.2.2
  simp only [alpha, cowSplitZero]
  congr 1
  · funext sid p
    by_cases hsp : sid = s.active ∧ p = va
    · rcases hsp with ⟨rfl, rfl⟩
      simp [hcur, abstractEntry]
    · simp only [hsp, ↓reduceIte]
      have hnu : ¬ usesFrame f' (s.spaces sid p) := hf'_unused sid p
      cases he : s.spaces sid p with
      | absent => rfl
      | intercepted => rfl
      | noAccess b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c' => rfl
      | readOnly b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c' => rfl
      | writable b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c' => rfl
      | copyOnWrite b e' =>
        cases b with
        | owned g =>
          have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
          simp [abstractEntry, hne]
        | borrowed g c' => rfl
  · funext g
    by_cases hgf' : g = f'
    · subst hgf'; simp [hf'_notShared]
    · simp [hgf']

/-- Concrete single-page edit transition matching `arch_ring0::mapping::EditMappings`
    (preserving COW on `protect` of `CopyOnWrite` and using `zeroFrame` for `reserveZero`/`discard`). -/
def concreteApplyEdit (zeroFrame : BitVec 64) (op : ArchAbiSpec.Edit) (cur : ConcreteEntry) :
    ConcreteEntry :=
  match op with
  | .reserveZero p e =>
      match cur with
      | .absent | .intercepted =>
          match p with
          | .none      => .noAccess    (.borrowed zeroFrame .cacheable) e
          | .readOnly  => .readOnly    (.borrowed zeroFrame .cacheable) e
          | .readWrite => .copyOnWrite (.borrowed zeroFrame .cacheable) e
      | other => other
  | .protect p e =>
      match cur with
      | .noAccess b _ | .readOnly b _ =>
          match p with
          | .none      => .noAccess b e
          | .readOnly  => .readOnly b e
          | .readWrite =>
              match b with
              | .owned _ => .copyOnWrite b e
              | .borrowed f c =>
                  if f = zeroFrame then .copyOnWrite b e else .writable (.borrowed f c) e
      | .writable b _ =>
          match p with
          | .none      => .noAccess b e
          | .readOnly  => .readOnly b e
          | .readWrite => .writable b e
      | .copyOnWrite b _ =>
          match p with
          | .none      => .noAccess b e
          | .readOnly  => .readOnly b e
          | .readWrite => .copyOnWrite b e
      | other => other
  | .discard =>
      match cur with
      | .noAccess (.owned _) e => .noAccess (.borrowed zeroFrame .cacheable) e
      | .readOnly (.owned _) e => .readOnly (.borrowed zeroFrame .cacheable) e
      | .writable (.owned _) e => .copyOnWrite (.borrowed zeroFrame .cacheable) e
      | .copyOnWrite (.owned _) e => .copyOnWrite (.borrowed zeroFrame .cacheable) e
      | .noAccess (.borrowed f c) e =>
          if f = zeroFrame then .noAccess (.borrowed zeroFrame .cacheable) e
          else .noAccess (.borrowed f c) e
      | .readOnly (.borrowed f c) e =>
          if f = zeroFrame then .readOnly (.borrowed zeroFrame .cacheable) e
          else .readOnly (.borrowed f c) e
      | .writable (.borrowed f c) e =>
          if f = zeroFrame then .copyOnWrite (.borrowed zeroFrame .cacheable) e
          else .writable (.borrowed f c) e
      | .copyOnWrite (.borrowed f c) e =>
          if f = zeroFrame then .copyOnWrite (.borrowed zeroFrame .cacheable) e
          else .copyOnWrite (.borrowed f c) e
      | other => other
  | .intercept => .intercepted
  | .unmap => .absent

/-- Concrete `editPage` on `X86State`. -/
def concreteEditPage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64) (op : ArchAbiSpec.Edit)
    (newRef : BitVec 64 → Nat) : X86State SpaceId Data :=
  { s with
    spaces := fun sid a =>
      if sid = s.active ∧ a = va then concreteApplyEdit s.zeroFrame op (s.spaces sid a)
      else s.spaces sid a
    refcount := newRef }

/-- **Theorem (`concreteEditPage` Refines `ArchAbiSpec.editPage`)** for all 5 `Edit` operations. -/
theorem concreteEditPage_refines {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64) (op : ArchAbiSpec.Edit)
    (newRef : BitVec 64 → Nat) :
    alpha (concreteEditPage s va op newRef) = ArchAbiSpec.editPage (alpha s) va op := by
  simp only [alpha, concreteEditPage, ArchAbiSpec.editPage]
  congr 1
  funext sid a
  by_cases h : sid = s.active ∧ a = va
  · rcases h with ⟨rfl, rfl⟩
    simp only [and_self, ↓reduceIte]
    cases op with
    | reserveZero p e =>
      cases s.spaces s.active a with
      | absent | intercepted => cases p <;> simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
      | noAccess b e' | readOnly b e' | writable b e' | copyOnWrite b e' =>
        cases b with
        | owned g => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
        | borrowed g c =>
          by_cases hg : g = s.zeroFrame <;>
            simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit, hg]
    | protect p e =>
      cases s.spaces s.active a with
      | absent => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
      | intercepted => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
      | noAccess b e' | readOnly b e' | writable b e' | copyOnWrite b e' =>
        cases b with
        | owned g => cases p <;> simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
        | borrowed g c =>
          by_cases hg : g = s.zeroFrame <;> cases p <;>
            simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit, hg]
    | discard =>
      cases s.spaces s.active a with
      | absent => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
      | intercepted => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
      | noAccess b e' | readOnly b e' | writable b e' | copyOnWrite b e' =>
        cases b with
        | owned g => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
        | borrowed g c =>
          by_cases hg : g = s.zeroFrame <;>
            simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit, hg]
    | intercept => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
    | unmap => simp [concreteApplyEdit, abstractEntry, ArchAbiSpec.applyEdit]
  · simp [h]

/-- Build a concrete page-table entry from backing, protection, and execute bit. -/
def concreteEntryForProt (b : ConcreteBacking) (p : ArchAbiSpec.Protection) (e : Bool) :
    ConcreteEntry :=
  match p with
  | .none      => .noAccess b e
  | .readOnly  => .readOnly b e
  | .readWrite => .writable b e

/-- Concrete `mapPage` on `X86State` (backing `arch_abi::Memory::map_pages`).
    For `.privatePage`, allocates fresh frame `f'` from `freePool`, copies `data`
    into `ram f'`, and installs an `.owned f'` entry.
    For `.sharedPage`, installs a `.borrowed f c` entry. -/
def concreteMapPage {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64) (m : ArchAbiSpec.PageMapping Data)
    (f' : BitVec 64) (rest : List (BitVec 64)) (newRef : BitVec 64 → Nat) :
    X86State SpaceId Data :=
  match m with
  | .absent =>
      { s with
        spaces := fun sid a => if sid = s.active ∧ a = va then .absent else s.spaces sid a
        refcount := newRef }
  | .privatePage p e d =>
      { s with
        spaces := fun sid a =>
          if sid = s.active ∧ a = va then concreteEntryForProt (.owned f') p e else s.spaces sid a
        ram := fun g => if g = f' then d else s.ram g
        refcount := newRef
        freePool := rest }
  | .sharedPage p e c f =>
      { s with
        spaces := fun sid a =>
          if sid = s.active ∧ a = va then concreteEntryForProt (.borrowed f c) p e else s.spaces sid a
        refcount := newRef }

/-- **Theorem (`concreteMapPage` Refines `ArchAbiSpec.mapPage`)** for all 3 `PageMapping`
    variants (`.absent`, `.privatePage`, `.sharedPage`). -/
theorem concreteMapPage_refines {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (va : BitVec 64) (m : ArchAbiSpec.PageMapping Data)
    (f' : BitVec 64) (rest : List (BitVec 64)) (newRef : BitVec 64 → Nat)
    (hinv : X86Inv s)
    (hnotZero : ∀ p e c f, m = .sharedPage p e c f → f ≠ s.zeroFrame)
    (hpool : (∃ p e d, m = .privatePage p e d) → s.freePool = f' :: rest) :
    alpha (concreteMapPage s va m f' rest newRef) = ArchAbiSpec.mapPage (alpha s) va m := by
  cases m with
  | absent =>
    simp only [alpha, concreteMapPage, ArchAbiSpec.mapPage, ArchAbiSpec.PageMapping.toState]
    congr 1
    funext sid a
    by_cases h : sid = s.active ∧ a = va <;> simp [h, abstractEntry]
  | privatePage p e d =>
    have hf'_fresh := hinv.freePoolFresh f' (by simp [hpool ⟨p, e, d, rfl⟩])
    have hf'_notShared := hf'_fresh.2.1
    have hf'_unused := hf'_fresh.2.2.2
    simp only [alpha, concreteMapPage, ArchAbiSpec.mapPage, ArchAbiSpec.PageMapping.toState]
    congr 1
    · funext sid a
      by_cases h : sid = s.active ∧ a = va
      · rcases h with ⟨rfl, rfl⟩
        cases p <;> simp [concreteEntryForProt, abstractEntry]
      · simp only [h, ↓reduceIte]
        have hnu : ¬ usesFrame f' (s.spaces sid a) := hf'_unused sid a
        cases he : s.spaces sid a with
        | absent => rfl
        | intercepted => rfl
        | noAccess b e' =>
          cases b with
          | owned g =>
            have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
            simp [abstractEntry, hne]
          | borrowed g c' => rfl
        | readOnly b e' =>
          cases b with
          | owned g =>
            have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
            simp [abstractEntry, hne]
          | borrowed g c' => rfl
        | writable b e' =>
          cases b with
          | owned g =>
            have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
            simp [abstractEntry, hne]
          | borrowed g c' => rfl
        | copyOnWrite b e' =>
          cases b with
          | owned g =>
            have hne : g ≠ f' := by intro h; subst h; rw [he] at hnu; exact hnu rfl
            simp [abstractEntry, hne]
          | borrowed g c' => rfl
    · funext g
      by_cases hgf' : g = f'
      · subst hgf'; simp [hf'_notShared]
      · simp [hgf']
  | sharedPage p e c f =>
    have hne : f ≠ s.zeroFrame := hnotZero p e c f rfl
    simp only [alpha, concreteMapPage, ArchAbiSpec.mapPage, ArchAbiSpec.PageMapping.toState]
    congr 1
    funext sid a
    by_cases h : sid = s.active ∧ a = va
    · rcases h with ⟨rfl, rfl⟩
      cases p <;> simp [concreteEntryForProt, abstractEntry, hne]
    · simp [h]

/-- Concrete `activate` on `X86State`. -/
def concreteActivate {SpaceId Data : Type}
    (s : X86State SpaceId Data) (incoming : SpaceId) : X86State SpaceId Data :=
  { s with active := incoming }

/-- **Theorem (`concreteActivate` Refines `ArchAbiSpec.activate`)**. -/
theorem concreteActivate_refines {SpaceId Data : Type}
    (s : X86State SpaceId Data) (incoming : SpaceId) :
    alpha (concreteActivate s incoming) = ArchAbiSpec.activate (alpha s) incoming :=
  rfl

/-- Concrete `freeUserPages` on `X86State`. -/
def concreteFreeUserPages {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (newRef : BitVec 64 → Nat) : X86State SpaceId Data :=
  { s with
    spaces := fun sid a => if sid = s.active then .absent else s.spaces sid a
    refcount := newRef }

/-- **Theorem (`concreteFreeUserPages` Refines `ArchAbiSpec.freeUserPages`)**. -/
theorem concreteFreeUserPages_refines {SpaceId Data : Type} [DecidableEq SpaceId]
    (s : X86State SpaceId Data) (newRef : BitVec 64 → Nat) :
    alpha (concreteFreeUserPages s newRef) = ArchAbiSpec.freeUserPages (alpha s) := by
  simp only [alpha, concreteFreeUserPages, ArchAbiSpec.freeUserPages]
  congr 1
  funext sid a
  by_cases h : sid = s.active <;> simp [h, abstractEntry]

end X86Refinement
