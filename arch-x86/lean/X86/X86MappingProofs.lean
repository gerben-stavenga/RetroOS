import X86.ArchX86Core

/-!
  RetroOS `arch-x86` Pure Mapping Core Proofs (`X86MappingProofs.lean`)
  =====================================================================

  Directly verifies the Aeneas-extracted pure Rust mapping core from
  `arch-x86/src/mapping_core.rs` (`X86.X86MappingCore`):

  1. `owns_frame_raw_spec`: exact bit-level characterization of hardware PTE
     frame ownership (`(PRESENT ∨ NO_ACCESS) ∧ ¬FOREIGN`).
  2. `pte_page_num_spec`: exact physical frame number extraction for both
     32-bit legacy (`ADDR_MASK_32`) and 64-bit PAE/long-mode (`ADDR_MASK_64`).
  3. `replace_mapping_core_spec`: for any `LowMappingOps` hardware model,
     `replace_mapping_core` installs `incoming` into slot `idx` and releases
     the displaced frame **if and only if** `owns_frame_raw outgoing = true`
     (never double-frees or releases `Borrowed`/`Absent`/`Intercepted`, and
     never leaks a displaced `Owned` frame).
  4. `owned_backing_spec`: exact correspondence between `PageEntry` variants
     and `Backing.Owned`.

  Zero `sorry`s, zero custom axioms.
-/

namespace X86.X86MappingProofs

open Aeneas Aeneas.Std Result
open arch_x86_core arch_x86_core.mapping_core

/-- Bit-level predicate for whether raw PTE bits `raw` own a refcounted frame:
    `(PRESENT ∨ NO_ACCESS) ∧ ¬FOREIGN`. -/
def ownsFrameBv (raw : BitVec 64) : Bool :=
  (((raw &&& 1#64) != 0#64) || ((raw &&& 1024#64) != 0#64)) &&
    ((raw &&& 2048#64) == 0#64)

private theorem u64_eq_zero_iff (a : Std.U64) : a = 0#u64 ↔ a.bv = 0#64 := by
  constructor
  · intro h; subst h; rfl
  · intro h; cases a with | mk bv => exact congrArg UScalar.mk h

private theorem u64_bne_zero_iff (a : Std.U64) : (a != 0#u64) = true ↔ a.bv ≠ 0#64 := by
  rw [bne_iff_ne]
  exact not_congr (u64_eq_zero_iff a)

/-- Exact specification of the extracted Rust `owns_frame_raw`. -/
theorem owns_frame_raw_spec (raw : Std.U64) :
    owns_frame_raw raw ⦃ b => b = ownsFrameBv raw.bv ⦄ := by
  unfold owns_frame_raw PRESENT FOREIGN NO_ACCESS
  step as ⟨i, _, hi⟩
  step as ⟨i1, _, hi1⟩
  have hi1' : i1.bv = raw.bv &&& 1#64 := by simpa [hi] using hi1
  split
  · rename_i h1
    step as ⟨i2, _, hi2⟩
    step as ⟨i3, _, hi3⟩
    have hi3' : i3.bv = raw.bv &&& 2048#64 := by simpa [hi2] using hi3
    have h1' : (raw.bv &&& 1#64 != 0#64) = true := bne_iff_ne.mpr (hi1' ▸ (u64_bne_zero_iff i1).mp h1)
    simp only [ownsFrameBv, h1', Bool.true_or, Bool.true_and, u64_eq_zero_iff, hi3']
    cases h : (raw.bv &&& 2048#64 == 0#64) <;> simp_all
  · rename_i h1
    step as ⟨i2, _, hi2⟩
    step as ⟨i3, _, hi3⟩
    have hi3' : i3.bv = raw.bv &&& 1024#64 := by simpa [hi2] using hi3
    have h1' : (raw.bv &&& 1#64 != 0#64) = false := by
      rw [Bool.eq_false_iff]; intro hc
      exact h1 ((u64_bne_zero_iff i1).mpr (hi1'.symm ▸ bne_iff_ne.mp hc))
    split
    · rename_i h2
      step as ⟨i4, _, hi4⟩
      step as ⟨i5, _, hi5⟩
      have hi5' : i5.bv = raw.bv &&& 2048#64 := by simpa [hi4] using hi5
      have h2' : (raw.bv &&& 1024#64 != 0#64) = true := bne_iff_ne.mpr (hi3' ▸ (u64_bne_zero_iff i3).mp h2)
      simp only [ownsFrameBv, h1', h2', Bool.false_or, Bool.true_and, u64_eq_zero_iff, hi5']
      cases h : (raw.bv &&& 2048#64 == 0#64) <;> simp_all
    · rename_i h2
      have h2' : (raw.bv &&& 1024#64 != 0#64) = false := by
        rw [Bool.eq_false_iff]; intro hc
        exact h2 ((u64_bne_zero_iff i3).mpr (hi3'.symm ▸ bne_iff_ne.mp hc))
      simp only [ownsFrameBv, h1', h2', Bool.false_or, Bool.false_and, WP.spec_ok]

/-- `owns_frame_raw` is `false` for `Absent` (`SOFT_RO = 1 << 9`) and
    `Intercepted` (`CACHE_DISABLE = 1 << 4`) sentinel PTEs. -/
theorem owns_frame_raw_sentinels :
    ownsFrameBv (1#64 <<< 9) = false ∧ ownsFrameBv (1#64 <<< 4) = false := by
  decide

/-- Exact specification of the extracted Rust `pte_page_num`. -/
theorem pte_page_num_spec (raw : Std.U64) (is_pae : Bool) :
    pte_page_num raw is_pae ⦃ pfn =>
      pfn.bv = (raw.bv &&& (if is_pae then 0x000F_FFFF_FFFF_F000#64 else 0xFFFF_F000#64)) >>> 12 ⦄ := by
  unfold pte_page_num ADDR_MASK_64 ADDR_MASK_32
  cases is_pae
  · simp only [Bool.false_eq_true, ↓reduceIte]
    step*
  · simp only [↓reduceIte]
    step*

/-- Exact specification of the extracted Rust `owned_backing`. -/
theorem owned_backing_spec (entry : arch_abi.page_entry.X86PageEntry) :
    owned_backing entry ⦃ opt =>
      match entry with
      | .Absent | .Intercepted => opt = none
      | .NoAccess m | .ReadOnly m | .Writable m | .CopyOnWrite m =>
        match m.backing with
        | .Owned f => opt = some f
        | .Borrowed _ => opt = none ⦄ := by
  cases entry with
  | Absent => simp [owned_backing, WP.spec_ok]
  | Intercepted => simp [owned_backing, WP.spec_ok]
  | NoAccess m => rcases m with ⟨b, a⟩; cases b <;> simp [owned_backing, WP.spec_ok]
  | ReadOnly m => rcases m with ⟨b, a⟩; cases b <;> simp [owned_backing, WP.spec_ok]
  | Writable m => rcases m with ⟨b, a⟩; cases b <;> simp [owned_backing, WP.spec_ok]
  | CopyOnWrite m => rcases m with ⟨b, a⟩; cases b <;> simp [owned_backing, WP.spec_ok]

/-- Exact specification of the extracted Rust `replace_mapping_core` over a live
    `Slice E` (`E : Entry`, e.g., `LiveEntry32` or `LiveEntry64`):
    for any `idx.val < entries.length`, `replace_mapping_core` updates slot
    `idx` to `t1` (leaving every other slot unchanged) and calls `release_page`
    on the displaced frame **iff** `ownsFrameBv outgoing.bv = true`. -/
theorem replace_mapping_core_spec
    {E S C H : Type _} (pteInst : Entry E)
    (supplyInst : arch_abi.backend.page_supply.PageSupplyOps S)
    (hwInst : LowMappingOps H E S C)
    (entries : Slice E) (supply : S) (hw : H) (idx : Std.Usize) (incoming : Std.U64)
    (hidx : idx.val < entries.length)
    (isPae : Bool) (outgoing : Std.U64) (t1 : E)
    (entries1 : Slice E) (supply1 : S) (hw1 : H)
    (hpae : pteInst.is_pae = ok isPae)
    (hswap : pteInst.swap (entries.val[idx.val]'hidx) incoming = ok (outgoing, t1))
    (hrel : ∀ pfn : Std.U64,
      pfn.bv = (outgoing.bv &&& (if isPae then 0x000F_FFFF_FFFF_F000#64 else 0xFFFF_F000#64)) >>> 12 →
      release_page_map pteInst supplyInst hwInst (entries.set idx t1) supply hw pfn =
        ok (entries1, supply1, hw1)) :
    replace_mapping_core pteInst supplyInst hwInst entries supply hw idx incoming ⦃ res =>
      res = if ownsFrameBv outgoing.bv then (entries1, supply1, hw1)
            else (entries.set idx t1, supply, hw) ⦄ := by
  unfold replace_mapping_core
  step with Slice.index_mut_usize_spec as ⟨t, back, ht, hback⟩
  rw [ht, hswap, Std.bind_ok]
  step with owns_frame_raw_spec as ⟨b, hb⟩
  subst hb
  cases hown : ownsFrameBv outgoing.bv
  · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok, hback]
  · simp only [↓reduceIte, hpae, Std.bind_ok]
    step with pte_page_num_spec as ⟨pfn, hpfn⟩
    rw [hback, hrel pfn hpfn, WP.spec_ok]

end X86.X86MappingProofs
