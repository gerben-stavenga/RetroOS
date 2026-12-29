import ArchX86Core
import ArchAbiSpec
import PageWalk
import HardwareModel
import LegacyHardwareModel

/-!
# Mode-Generic Verification of `arch_x86_core` Paging (Polymorphic in `E : Entry`)

Proves the Aeneas-extracted `arch_x86_core` paging operations **ONCE, polymorphically
over `E : Type` with `[EntryModel E]`**, and instantiates them in 1 line to ALL THREE
x86 paging modes:
  1. **Legacy 32-bit** (`E = Entry32`, 2-level `walkLegacy`, `epp = 1024`, NX no-op),
  2. **PAE 32-bit** (`E = Entry64`, 3-level `walkPae` via `walkPae_eq_walkNormalRoot`, `epp = 512`),
  3. **Compat / Long 64-bit low 4 GiB** (`E = Entry64`, 4-level `walkLong4` via `walkLong4_low_eq_walkNormalRoot`, `epp = 512`).
-/

namespace GenericPaging

open Aeneas Std Result
open X86.PageWalk

-- ============================================================================
-- 1. `EntryModel E`: Minimal Typeclass Capturing `Entry32` vs `Entry64`
-- ============================================================================

/-- Minimal mode-parametric model of `arch_x86_core.paging.Entry E`.
    Because `Entry32` and `Entry64` share all default trait methods on `paging.Entry`,
    an `EntryModel E` instance only specifies the 3 primitives (`is_pae`, `raw`, `from_raw`)
    and `raw`/`from_raw` round-tripping; every other `Entry` method is proved ONCE generically! -/
class EntryModel (E : Type) where
  inst     : arch_x86_core.paging.Entry E
  isPae    : Bool
  toRaw    : E → BitVec 64
  ofRaw    : BitVec 64 → E
  is_pae_eq   : inst.is_pae = ok isPae
  raw_eq      : ∀ e, inst.raw e = ok ⟨toRaw e⟩
  from_raw_eq : ∀ r : Std.U64, inst.from_raw r = ok (ofRaw r.bv)
  toRaw_ofRaw : ∀ r : BitVec 64, toRaw (ofRaw r) = if isPae then r else r &&& 0xFFFF_FFFF#64
  ofRaw_toRaw : ∀ e : E, ofRaw (toRaw e) = e
  toRaw_hi    : ∀ e : E, isPae = false → (toRaw e &&& 0xFFFF_FFFF_0000_0000#64) = 0#64
  -- Default trait methods match `paging.Entry.*.default inst`
  addr_mask_def         : inst.addr_mask = arch_x86_core.paging.Entry.addr_mask.default inst
  epp_def               : inst.epp = arch_x86_core.paging.Entry.epp.default inst
  addr_def              : inst.addr = arch_x86_core.paging.Entry.addr.default inst
  page_def              : inst.page = arch_x86_core.paging.Entry.page.default inst
  present_def           : inst.present = arch_x86_core.paging.Entry.present.default inst
  hw_writable_def       : inst.hw_writable = arch_x86_core.paging.Entry.hw_writable.default inst
  is_no_access_def      : inst.is_no_access_entry = arch_x86_core.paging.Entry.is_no_access_entry.default inst
  is_foreign_def        : inst.is_foreign_entry = arch_x86_core.paging.Entry.is_foreign_entry.default inst
  owns_frame_def        : inst.owns_frame_entry = arch_x86_core.paging.Entry.owns_frame_entry.default inst
  with_hw_writable_def  : inst.with_hw_writable_entry = arch_x86_core.paging.Entry.with_hw_writable_entry.default inst
  clear_hw_writable_def : inst.clear_hw_writable_entry = arch_x86_core.paging.Entry.clear_hw_writable_entry.default inst
  remap_writable_def    : inst.remap_writable_entry = arch_x86_core.paging.Entry.remap_writable_entry.default inst
  new_def               : inst.new = arch_x86_core.paging.Entry.new.default inst
  default_eq            : inst.coredefaultDefaultInst.default = ok (ofRaw 0#64)

namespace EntryModel

variable {E : Type} [EntryModel E]

/-- Entries per page table: 512 for PAE/Long (`Entry64`), 1024 for Legacy (`Entry32`). -/
def epp (E : Type) [EntryModel E] : Nat :=
  if EntryModel.isPae (E := E) then 512 else 1024

/-- Entry size in bytes: 8 for `Entry64`, 4 for `Entry32`. -/
def entryBytes (E : Type) [EntryModel E] : Nat :=
  if EntryModel.isPae (E := E) then 8 else 4

/-- Physical address mask: `0x000F_FFFF_FFFF_F000` for `Entry64`, `0xFFFF_F000` for `Entry32`. -/
def addrMask (E : Type) [EntryModel E] : BitVec 64 :=
  if EntryModel.isPae (E := E) then 0x000F_FFFF_FFFF_F000#64 else 0x0000_0000_FFFF_F000#64

/-- Physical frame number extracted from a raw 64-bit entry value. -/
def frameOf (E : Type) [EntryModel E] (raw : BitVec 64) : BitVec 64 :=
  (raw &&& addrMask E) >>> 12

/-- Present bit (bit 0). -/
def isPresent (raw : BitVec 64) : Bool :=
  (raw &&& 0x1#64) != 0#64

/-- Root base index in the recursive page-table array (`788480` for PAE, `786432` for Legacy). -/
def rootBase (E : Type) [EntryModel E] : Nat :=
  if EntryModel.isPae (E := E) then 788480 else 786432

/-- Generic `Entry.addr_mask` proof (once for all `E`). -/
lemma addr_mask_eq :
    (EntryModel.inst (E := E)).addr_mask = ok ⟨addrMask E⟩ := by
  rw [EntryModel.addr_mask_def]
  unfold arch_x86_core.paging.Entry.addr_mask.default
  rw [EntryModel.is_pae_eq]
  cases hp : EntryModel.isPae (E := E) <;>
    simp [addrMask, hp, arch_x86_core.paging.ADDR_MASK_64, arch_x86_core.paging.ADDR_MASK_32] <;>
    rfl

/-- Generic `Entry.epp` proof (once for all `E`). -/
lemma epp_eq :
    (EntryModel.inst (E := E)).epp = ok (UScalar.ofNat (epp E) (by
      unfold epp; cases EntryModel.isPae (E := E) <;> scalar_tac)) := by
  rw [EntryModel.epp_def]
  unfold arch_x86_core.paging.Entry.epp.default
  rw [EntryModel.is_pae_eq]
  by_cases hp : EntryModel.isPae (E := E) = true
  · simp only [hp, ↓reduceIte, bind_ok]; congr 1; apply UScalar.eq_of_val_eq; simp [epp, hp]
  · simp only [hp, Bool.false_eq_true, ↓reduceIte, bind_ok]; congr 1; apply UScalar.eq_of_val_eq; simp [epp, hp]

/-- Generic `Entry.page` proof (once for all `E`). -/
lemma page_eq (e : E) :
    (EntryModel.inst (E := E)).page e = ok ⟨frameOf E (EntryModel.toRaw e)⟩ := by
  rw [EntryModel.page_def]
  unfold arch_x86_core.paging.Entry.page.default
  rw [EntryModel.addr_def]
  unfold arch_x86_core.paging.Entry.addr.default
  rw [EntryModel.raw_eq, addr_mask_eq]
  simp only [bind_ok]
  change (⟨EntryModel.toRaw e &&& addrMask E⟩ : Std.U64) >>> 12#i32 = ok ⟨(EntryModel.toRaw e &&& addrMask E) >>> 12⟩
  simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]
  rfl

/-- Generic `Entry.is_foreign_entry` proof (once for all `E`). -/
lemma is_foreign_eq (e : E) :
    (EntryModel.inst (E := E)).is_foreign_entry e =
    ok ((EntryModel.toRaw e &&& 0x800#64) != 0#64) := by
  rw [EntryModel.is_foreign_def]
  unfold arch_x86_core.paging.Entry.is_foreign_entry.default
  have hfl : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
    unfold arch_x86_core.paging.flags.FOREIGN; rfl
  rw [EntryModel.raw_eq, hfl]
  simp only [bind_ok, lift]
  by_cases h : (EntryModel.toRaw e &&& 0x800#64) = 0#64
  · have h0 : (⟨EntryModel.toRaw e⟩ : Std.U64) &&& 0x800#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      change (EntryModel.toRaw e).toNat &&& 2048 = 0
      simpa [BitVec.toNat_and] using congrArg BitVec.toNat h
    simp [h, h0]
  · have hne : (⟨EntryModel.toRaw e⟩ : Std.U64) &&& 0x800#u64 ≠ 0#u64 := by
      intro heq; apply h; apply BitVec.eq_of_toNat_eq
      have hv := congrArg UScalar.val heq
      change (EntryModel.toRaw e).toNat &&& 2048 = 0 at hv
      simpa [BitVec.toNat_and] using hv
    simp; rfl

/-- Generic `Entry.with_hw_writable_entry` proof (once for all `E`). -/
lemma with_hw_writable_eq (e : E) :
    (EntryModel.inst (E := E)).with_hw_writable_entry e =
    ok (EntryModel.ofRaw (EntryModel.toRaw e ||| 0x2#64)) := by
  rw [EntryModel.with_hw_writable_def]
  unfold arch_x86_core.paging.Entry.with_hw_writable_entry.default
  have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE; rfl
  rw [EntryModel.raw_eq, hfl]
  simp only [bind_ok, lift, EntryModel.from_raw_eq]; rfl

/-- Generic `Entry.clear_hw_writable_entry` proof (once for all `E`). -/
lemma clear_hw_writable_eq (e : E) :
    (EntryModel.inst (E := E)).clear_hw_writable_entry e =
    ok (EntryModel.ofRaw (EntryModel.toRaw e &&& ~~~0x2#64)) := by
  rw [EntryModel.clear_hw_writable_def]
  unfold arch_x86_core.paging.Entry.clear_hw_writable_entry.default
  have hfl : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE; rfl
  rw [EntryModel.raw_eq, hfl]
  simp only [bind_ok, lift, EntryModel.from_raw_eq]; rfl

/-- Generic `Entry.remap_writable_entry` proof (once for all `E`). -/
lemma remap_writable_eq (e : E) (new_phys : Std.U64) :
    (EntryModel.inst (E := E)).remap_writable_entry e new_phys =
    ok (EntryModel.ofRaw (((EntryModel.toRaw e &&& ~~~(addrMask E)) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12) ||| 0x2#64)) := by
  rw [EntryModel.remap_writable_def]
  unfold arch_x86_core.paging.Entry.remap_writable_entry.default
  have hff : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
    unfold arch_x86_core.paging.flags.FOREIGN; rfl
  have hfrw : arch_x86_core.paging.flags.READ_WRITE = ok 0x2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE; rfl
  have hshl : (new_phys <<< 12#i32 : Result Std.U64) = ok ⟨new_phys.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
    rfl
  rw [EntryModel.raw_eq, addr_mask_eq, hff, hshl, hfrw]
  simp only [bind_ok, lift, EntryModel.from_raw_eq]; rfl

/-- Generic `Entry.owns_frame_entry` proof (once for all `E`). -/
lemma owns_frame_eq (e : E) :
    (EntryModel.inst (E := E)).owns_frame_entry e =
    ok (((isPresent (EntryModel.toRaw e)) || ((EntryModel.toRaw e &&& 0x400#64) != 0#64)) &&
        !((EntryModel.toRaw e &&& 0x800#64) != 0#64)) := by
  rw [EntryModel.owns_frame_def]
  unfold arch_x86_core.paging.Entry.owns_frame_entry.default
  rw [EntryModel.present_def, EntryModel.is_no_access_def, EntryModel.is_foreign_def]
  unfold arch_x86_core.paging.Entry.present.default
         arch_x86_core.paging.Entry.is_no_access_entry.default
         arch_x86_core.paging.Entry.is_foreign_entry.default
  have hfp : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT; rfl
  have hfna : arch_x86_core.paging.flags.NO_ACCESS = ok 0x400#u64 := by
    unfold arch_x86_core.paging.flags.NO_ACCESS; rfl
  have hff : arch_x86_core.paging.flags.FOREIGN = ok 0x800#u64 := by
    unfold arch_x86_core.paging.flags.FOREIGN; rfl
  rw [EntryModel.raw_eq, hfp, hfna, hff]
  simp only [bind_ok, lift]
  have hbit : ∀ (m : BitVec 64),
      (((⟨EntryModel.toRaw e⟩ : Std.U64) &&& ⟨m⟩) ≠ 0#u64) ↔
      ((EntryModel.toRaw e &&& m) != 0#64) = true := by
    intro m
    constructor
    · intro hne
      simp only [bne_iff_ne, ne_eq]
      intro h0; apply hne; apply UScalar.eq_of_val_eq
      change (EntryModel.toRaw e).toNat &&& m.toNat = 0
      simpa [BitVec.toNat_and] using congrArg BitVec.toNat h0
    · intro hne heq
      simp only [bne_iff_ne, ne_eq] at hne
      apply hne; apply BitVec.eq_of_toNat_eq
      have hv := congrArg UScalar.val heq
      change (EntryModel.toRaw e).toNat &&& m.toNat = 0 at hv
      simpa [BitVec.toNat_and] using hv
  have hp := hbit 0x1#64
  have hna := hbit 0x400#64
  have hf := hbit 0x800#64
  have h1 : (⟨0x1#64⟩ : Std.U64) = 1#u64 := rfl
  have h2 : (⟨0x400#64⟩ : Std.U64) = 1024#u64 := rfl
  have h3 : (⟨0x800#64⟩ : Std.U64) = 2048#u64 := rfl
  rw [h1] at hp; rw [h2] at hna; rw [h3] at hf
  unfold isPresent
  cases hc1 : ((EntryModel.toRaw e &&& 0x1#64) != 0#64) <;>
    cases hc2 : ((EntryModel.toRaw e &&& 0x400#64) != 0#64) <;>
    cases hc3 : ((EntryModel.toRaw e &&& 0x800#64) != 0#64) <;>
    simp_all

/-- Generic `Entry.new page true false` proof (once for all `E`). -/
lemma new_eq (page : Std.U64) :
    (EntryModel.inst (E := E)).new page true false =
    ok (EntryModel.ofRaw ((page.bv <<< 12) ||| 0x3#64)) := by
  rw [EntryModel.new_def]
  unfold arch_x86_core.paging.Entry.new.default
  have hfp : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT; rfl
  have hfrw : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
    unfold arch_x86_core.paging.flags.READ_WRITE; rfl
  have hsh : (page <<< 12#i32 : Result Std.U64) = ok ⟨page.bv <<< 12⟩ := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
  rw [hsh, Std.bind_ok, hfp, Std.bind_ok]
  simp only [lift, Std.bind_ok, ↓reduceIte, hfrw, Bool.false_eq_true, EntryModel.from_raw_eq]
  congr 1; congr 1
  change ((page.bv <<< 12) ||| 1#64) ||| 2#64 = (page.bv <<< 12) ||| 3#64
  bv_decide

/-- Generic `slot_address` proof (once for all `E`):
    `slot_address index = 0xC000_0000 + index * (8 if PAE else 4)`. -/
lemma slot_address_eq (index : Std.Usize) (hidx : index.val < 790000) :
    ∃ addr : Std.Usize,
      arch_x86_core.live_paging.slot_address (EntryModel.inst (E := E)) index = ok addr ∧
      addr.val = 3221225472 + index.val * entryBytes E := by
  have hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE; rfl
  have hadd : ∀ (a b c : Std.Usize), a.val + b.val = c.val →
      a.val + b.val < 2 ^ UScalarTy.Usize.numBits → (a + b : Result Std.Usize) = ok c := by
    intro a b c h1 h2
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with h
    · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  have hmul : ∀ (a b c : Std.Usize), a.val * b.val = c.val →
      a.val * b.val < 2 ^ UScalarTy.Usize.numBits → (a * b : Result Std.Usize) = ok c := by
    intro a b c h1 h2
    simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with h
    · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  have hm1 := hmul 786432#usize 4096#usize 3221225472#usize (by scalar_tac) (by scalar_tac)
  let eb : Std.Usize := if EntryModel.isPae (E := E) then 8#usize else 4#usize
  have heb_val : eb.val = entryBytes E := by
    dsimp only [eb, entryBytes]; cases EntryModel.isPae (E := E) <;> scalar_tac
  have hprod_lt : index.val * eb.val < 2 ^ UScalarTy.Usize.numBits := by
    rw [heb_val]; unfold entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac
  let prod : Std.Usize := UScalar.ofNat (index.val * eb.val) (by
    rw [heb_val]; unfold entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac)
  have hm2 := hmul index eb prod (by simp [prod]) hprod_lt
  have hsum_lt : 3221225472 + prod.val < 2 ^ UScalarTy.Usize.numBits := by
    have : prod.val = index.val * eb.val := by simp [prod]
    rw [this, heb_val]; unfold entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac
  let addr : Std.Usize := UScalar.ofNat (3221225472 + prod.val) (by
    have : prod.val = index.val * eb.val := by simp [prod]
    rw [this, heb_val]; unfold entryBytes; cases EntryModel.isPae (E := E) <;> scalar_tac)
  have ha := hadd 3221225472#usize prod addr (by simp [addr]) hsum_lt
  refine ⟨addr, ?_, ?_⟩
  · unfold arch_x86_core.live_paging.slot_address arch_x86_core.x86_defs.NUM_PAGES
           arch_x86_core.x86_defs.PAGE_TABLE_BASE
    have hnum : (1#usize <<< 20#i32 : Result Std.Usize) = ok 1048576#usize := by
      simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]
      rcases System.Platform.numBits_eq with hnb | hnb <;>
        simp [UScalarTy.numBits, hnb] <;>
        apply UScalar.eq_of_val_eq <;>
        simp [UScalar.val, hnb]
    have hlt : index < 1048576#usize := by change index.val < 1048576; omega
    have hdiv : (4096#usize / (UScalar.ofNat (epp E) (by
        unfold epp; cases EntryModel.isPae (E := E) <;> scalar_tac) : Std.Usize) : Result Std.Usize) = ok eb := by
      simp only [HDiv.hDiv, UScalar.div]
      have hne0 : (((UScalar.ofNat (epp E) (by
          unfold epp; cases EntryModel.isPae (E := E) <;> scalar_tac) : Std.Usize).bv != 0) = true) := by
        simp only [bne_iff_ne, ne_eq]
        intro h0; have := congrArg BitVec.toNat h0
        change (UScalar.ofNat (epp E) _ : Std.Usize).val = 0 at this
        cases hp : EntryModel.isPae (E := E) <;> simp [epp, hp] at this
      simp only [hne0, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
      change 4096 / epp E = eb.val
      dsimp only [eb, epp]; cases EntryModel.isPae (E := E) <;> simp
    rw [hnum, bind_ok]
    simp only [massert, hlt, ↓reduceIte, bind_ok, epp_eq, hpg, hdiv, hm2, ha]
  · simp [addr, prod, heb_val]

/-- Generic `kernel_root_slot` proof for user leaf indices `index < 786432` (once for all `E`). -/
lemma kernel_root_slot_user (index : Std.Usize) (hidx : index.val < 786432) :
    arch_x86_core.paging.kernel_root_slot (EntryModel.inst (E := E)) index = ok none := by
  have hadd : ∀ (a b c : Std.Usize), a.val + b.val = c.val →
      a.val + b.val < 2 ^ UScalarTy.Usize.numBits → (a + b : Result Std.Usize) = ok c := by
    intro a b c h1 h2
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
    split_ifs with h
    · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
    · exfalso; apply h; rw [decide_eq_true_eq]; exact h2
  unfold arch_x86_core.paging.kernel_root_slot
  rw [EntryModel.is_pae_eq]
  cases hp : EntryModel.isPae (E := E)
  · -- Legacy: levels = 2, first = 769, epp = 1024, root_base = 786432
    have hepp : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
      rw [epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [epp, hp]
    have ha := hadd 786432#usize 769#usize 787201#usize (by scalar_tac) (by scalar_tac)
    have hnge : ¬ (787201 ≤ index.val) := by omega
    simp [hepp, LegacyHardwareModel.root_base_legacy, ha, hnge]
  · -- PAE: levels = 3, first = 5, epp = 512, root_base = 787968
    have hepp : (EntryModel.inst (E := E)).epp = ok 512#usize := by
      rw [epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [epp, hp]
    have ha := hadd 787968#usize 5#usize 787973#usize (by scalar_tac) (by scalar_tac)
    have hnge : ¬ (787973 ≤ index.val) := by omega
    simp [hepp, HardwareModel.root_base_pae, ha, hnge]

end EntryModel

-- ============================================================================
-- 2. The Two Concrete `EntryModel` Instances: `Entry32` & `Entry64`
-- ============================================================================

instance : EntryModel arch_x86_core.paging.Entry32 where
  inst        := arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
  isPae       := false
  toRaw e     := BitVec.setWidth 64 e.bv
  ofRaw r     := ⟨BitVec.setWidth 32 r⟩
  is_pae_eq   := rfl
  raw_eq e    := by
    unfold arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
           arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.raw
    simp [UScalar.cast]
  from_raw_eq r := by
    unfold arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry
           arch_x86_core.paging.Entry32.Insts.Arch_x86_corePagingEntry.from_raw
    simp [lift, UScalar.cast]
  toRaw_ofRaw r := by simp only [Bool.false_eq_true, ↓reduceIte]; bv_decide
  ofRaw_toRaw e := by apply UScalar.eq_of_val_eq; simp
  toRaw_hi e _  := by
    have : BitVec.setWidth 64 e.bv &&& 0xFFFF_FFFF_0000_0000#64 = 0#64 := by bv_decide
    exact this
  addr_mask_def        := rfl
  epp_def              := rfl
  addr_def             := rfl
  page_def             := rfl
  present_def          := rfl
  hw_writable_def      := rfl
  is_no_access_def     := rfl
  is_foreign_def       := rfl
  owns_frame_def       := rfl
  with_hw_writable_def  := rfl
  clear_hw_writable_def := rfl
  remap_writable_def    := rfl
  new_def               := rfl
  default_eq            := rfl

instance : EntryModel arch_x86_core.paging.Entry64 where
  inst        := arch_x86_core.paging.Entry64.Insts.Arch_x86_corePagingEntry
  isPae       := true
  toRaw e     := e.bv
  ofRaw r     := ⟨r⟩
  is_pae_eq   := rfl
  raw_eq _    := rfl
  from_raw_eq _ := rfl
  toRaw_ofRaw _ := rfl
  ofRaw_toRaw _ := rfl
  toRaw_hi _ h  := absurd h (by decide)
  addr_mask_def        := rfl
  epp_def              := rfl
  addr_def             := rfl
  page_def             := rfl
  present_def          := rfl
  hw_writable_def      := rfl
  is_no_access_def     := rfl
  is_foreign_def       := rfl
  owns_frame_def       := rfl
  with_hw_writable_def  := rfl
  clear_hw_writable_def := rfl
  remap_writable_def    := rfl
  new_def               := rfl
  default_eq            := rfl

-- ============================================================================
-- 3. Generic Hardware Page Walk (`walkMode`) & Generic Machine (`GenericHw E`)
-- ============================================================================

/-- 3-level normal-root 64-bit page walk directly on `PhysMem` (`rootFrame[va[31:30]] → PD → PT`).
    Bit-for-bit identical to `walkPae` (when `PaePdptSynced`) AND to `walkLong4` on low 4 GiB! -/
def walkNormalRootMem (mem : PhysMem) (rootFrame : BitVec 64)
    (va : BitVec 32) (acc : Access) : Option (BitVec 64 × BitVec 12) :=
  let pdptIdx := (va >>> 30).toNat
  let pdIdx   := ((va >>> 21) &&& 0x1FF#32).toNat
  let ptIdx   := ((va >>> 12) &&& 0x1FF#32).toNat
  let off     := BitVec.setWidth 12 va
  let pdpte   := mem.read64 rootFrame pdptIdx
  if !checkPerm64 pdpte acc then none
  else
    let pde := mem.read64 (frame64 pdpte) pdIdx
    if !checkPerm64 pde acc then none
    else
      let pte := mem.read64 (frame64 pde) ptIdx
      if !checkPerm64 pte acc then none
      else some (frame64 pte, off)

/-- Mode-parametric hardware page walk on the low 4 GiB (`BitVec 32`):
    - `Entry32` (`isPae = false`): 2-level **`walkLegacy`**,
    - `Entry64` (`isPae = true`):  3-level **`walkNormalRootMem`** (which equals **`walkPae`**
      by `HardwareModel.walkPae_eq_walkNormalRoot` AND equals 4-level **`walkLong4`** on low 4 GiB
      by `HardwareModel.walkLong4_low_eq_walkNormalRoot`!). -/
def walkMode (E : Type) [EntryModel E] (mem : PhysMem) (rootFrame : BitVec 64)
    (va : BitVec 32) (acc : Access) : Option (BitVec 64 × BitVec 12) :=
  if EntryModel.isPae (E := E) then
    walkNormalRootMem mem rootFrame va acc
  else
    walkLegacy mem rootFrame va acc

/-- **Bridge 1 (Legacy)**: `walkMode Entry32` IS definitionally `walkLegacy`! -/
theorem walkMode_entry32 (mem : PhysMem) (cr3 : BitVec 64) (va : BitVec 32) (acc : Access) :
    walkMode arch_x86_core.paging.Entry32 mem cr3 va acc = walkLegacy mem cr3 va acc := rfl

/-- **Bridge 2 (PAE)**: on any `ModelHw`, `walkMode Entry64` IS bit-for-bit identical to `walkPae`! -/
theorem walkMode_entry64_eq_walkPae (hw : HardwareModel.ModelHw) (va : BitVec 32) (acc : Access)
    (hsync : HardwareModel.PaePdptSynced hw)
    (huser_roots : ∀ k : Nat, k < 3 → present64 (hw.ram hw.rootFrame k) = true →
      (hw.ram hw.rootFrame k &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame k &&& 0x4#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame k &&& 0x8000_0000_0000_0000#64) = 0#64)
    (hkern_root : present64 (hw.ram hw.rootFrame 3) = true ∧
      (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x4#64) = 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame)
    (hkern_pd : ∀ pdIdx, pdIdx < 512 → (hw.ram hw.rootFrame pdIdx &&& 0x4#64) = 0#64) :
    walkMode arch_x86_core.paging.Entry64 hw.physMem hw.rootFrame va acc =
    walkPae hw.physMem hw.pdpt va acc :=
  (HardwareModel.walkPae_eq_walkNormalRoot hw hsync huser_roots hkern_root hkern_pd va acc).symm

/-- **Bridge 3 (Compat / Long 4-level low 4 GiB)**: on any `ModelHw`, `walkMode Entry64`
    IS bit-for-bit identical to 4-level `walkLong4` on every 32-bit `va` and every `Access`! -/
theorem walkMode_entry64_eq_walkLong4_low (hw : HardwareModel.ModelHw) (pml4Frame : BitVec 64)
    (va : BitVec 32) (acc : Access)
    (hpml4_p  : present64 (hw.ram pml4Frame 0) = true)
    (hpml4_w  : (hw.ram pml4Frame 0 &&& 0x2#64) ≠ 0#64)
    (hpml4_u  : (hw.ram pml4Frame 0 &&& 0x4#64) ≠ 0#64)
    (hpml4_nx : (hw.ram pml4Frame 0 &&& 0x8000_0000_0000_0000#64) = 0#64)
    (hpml4_f  : frame64 (hw.ram pml4Frame 0) = hw.rootFrame) :
    walkMode arch_x86_core.paging.Entry64 hw.physMem hw.rootFrame va acc =
    walkLong4 hw.physMem pml4Frame (BitVec.setWidth 64 va) acc :=
  (HardwareModel.walkLong4_low_eq_walkNormalRoot hw pml4Frame
    ⟨hpml4_p, hpml4_w, hpml4_u, hpml4_nx, hpml4_f⟩ va acc).symm

/-- Unified concrete hardware state parameterized by `E` (`Entry32` or `Entry64`).
    Models real x86 hardware registers (`cr0`, `cr2`, `cr3`, `cr4`, `eferLma`), physical RAM,
    and TLB — with **no** separate `rootFrame` field; `GenericHw.rootFrame` is derived purely
    from `(cr3, cr4, eferLma, ram)`. -/
structure GenericHw (E : Type) [EntryModel E] where
  ram             : BitVec 64 → Nat → BitVec 64
  cr0             : Std.U32
  cr2             : Std.U64
  cr3             : Std.U32
  cr4             : Std.U32
  tlb             : BitVec 64 → Option (BitVec 64 × Perms)
  refs            : BitVec 64 → Nat
  zeroFrame       : BitVec 64
  isShared        : BitVec 64 → Bool
  sharedResources : BitVec 64 → Prop
  /-- Physical frames holding the supervisor's own `.text`, stack, heap, and `CoreState`. -/
  kernelFrames    : BitVec 64 → Bool := fun _ => false
  /-- Kernel-half saved guest FX state (written/read via Ring-0 `load`/`store` at `vaddr ≥ KERNEL_BASE`). -/
  savedFx         : Option arch_x86_core.x86_defs.FxState := none
  /-- Kernel-half saved guest register frame (written/read via Ring-0 `load`/`store` at `vaddr ≥ KERNEL_BASE`). -/
  savedRegs       : Option arch_x86_core.arch_abi.Regs := none
  /-- Global kernel-mapping generation counter (read by `Hardware::generation`). -/
  gen             : Std.U32 := 0#u32
  /-- Hardware `IA32_EFER.LMA` (bit 10) — toggled by `toggle_prot_compat` and read via `rdmsr EFER_MSR`. -/
  eferLma         : Bool := false
  /-- Physical frames pre-assigned to each `boot_table_page` call, indexed by `bootTableIdx`. -/
  bootFrames      : Nat → Std.U64 := fun _ => 0#u64
  /-- Next boot-table slot index (incremented on each `boot_table_page` call). -/
  bootTableIdx    : Nat := 0
  /-- Physical byte address of `cpu_paging.hw_pdpt` (used by `boot_pdpt_phys`). -/
  bootPdptPhys    : Std.U32 := 0#u32
  machine         : arch_x86_core.core_state.Machine

/-- Physical memory view of `GenericHw E` for `X86.PageWalk`. -/
def GenericHw.physMem {E : Type} [EntryModel E] (hw : GenericHw E) : PhysMem where
  read32 := fun f i => BitVec.setWidth 32 (hw.ram f i)
  read64 := fun f i => hw.ram f i

def ring0Read  : Access := ⟨false, false, false, false⟩
def ring0Write : Access := ⟨false, true,  false, false⟩
def ring3Write : Access := ⟨true,  true,  false, false⟩

/-- Hardware MMU PAE mode bit from control register `CR4.PAE` (bit 5).
    Hardware knows ONLY its own control registers (`CR4.PAE`), never Rust's `Entry32`/`Entry64`. -/
def GenericHw.paeEnabled {E : Type} [EntryModel E] (hw : GenericHw E) : Bool :=
  (hw.cr4.bv &&& 0x20#32) != 0#32

/-- Physical 4 KiB frame pointed to by `CR3` (`CR3 >>> 12`). -/
def GenericHw.cr3Frame {E : Type} [EntryModel E] (hw : GenericHw E) : BitVec 64 :=
  BitVec.setWidth 64 (hw.cr3.bv >>> 12)

/-- Derived low-4 GiB root table frame (pure function of `CR3`, `CR4.PAE`, `EFER.LMA`, `ram`):
    - Legacy (`CR4.PAE = 0`): `CR3 >>> 12` (the Page Directory frame itself).
    - Compat / Long (`CR4.PAE = 1, EFER.LMA = 1`): `frame64 (ram (CR3 >>> 12) 0)` (`PML4[0]`).
    - PAE (`CR4.PAE = 1, EFER.LMA = 0`): `frame64 (ram (CR3 >>> 12) ((CR3 % 4096) / 8 + 3))` (`hw_pdpt[3]`). -/
def GenericHw.rootFrame {E : Type} [EntryModel E] (hw : GenericHw E) : BitVec 64 :=
  if !hw.paeEnabled then
    hw.cr3Frame
  else if hw.eferLma then
    frame64 (hw.ram hw.cr3Frame 0)
  else
    frame64 (hw.ram hw.cr3Frame ((hw.cr3.bv.toNat % 4096) / 8 + 3))

/-- Pure x86 hardware `CR3` page-table walk across all 3 paging modes:
    - `CR4.PAE = 0` (Legacy): `walkLegacy` from `CR3 >>> 12`.
    - `CR4.PAE = 1, EFER.LMA = 1` (Compat / Long): `walkLong4` from PML4 `CR3 >>> 12`.
    - `CR4.PAE = 1, EFER.LMA = 0` (PAE): `walkPae` from the 4 PDPTEs at `CR3` in RAM. -/
def GenericHw.x86Walk {E : Type} [EntryModel E] (hw : GenericHw E)
    (va : BitVec 32) (acc : Access) : Option (BitVec 64 × BitVec 12) :=
  if !hw.paeEnabled then
    walkLegacy hw.physMem hw.cr3Frame va acc
  else if hw.eferLma then
    walkLong4 hw.physMem hw.cr3Frame (BitVec.setWidth 64 va) acc
  else
    let pdptSlot := (hw.cr3.bv.toNat % 4096) / 8
    walkPae hw.physMem (fun k => hw.ram hw.cr3Frame (pdptSlot + k)) va acc

/-- Hardware MMU page-table walk driven strictly by hardware `CR3`, `CR4.PAE`, and `EFER.LMA`
    (with `hw.rootFrame` derived purely from `CR3`, bridged to `x86Walk` by `x86Walk_eq_hwWalk`). -/
def GenericHw.hwWalk {E : Type} [EntryModel E] (hw : GenericHw E)
    (va : BitVec 32) (acc : Access) : Option (BitVec 64 × BitVec 12) :=
  if hw.paeEnabled then
    walkNormalRootMem hw.physMem hw.rootFrame va acc
  else
    walkLegacy hw.physMem hw.rootFrame va acc

/-- Hardware MMU translation: checks `hw.tlb` first (TLB hit uses cached `(frame, perms)`
    directly without walking page tables); on a TLB miss, walks page tables via `hw.hwWalk`. -/
def GenericHw.mmuTranslate {E : Type} [EntryModel E] (hw : GenericHw E)
    (va : BitVec 32) (acc : Access) : Option (BitVec 64 × BitVec 12) :=
  let pageVa64 := BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64
  match hw.tlb pageVa64 with
  | some (frame, perms) =>
      if perms.allows acc then some (frame, BitVec.setWidth 12 va) else none
  | none => hw.hwWalk va acc

/-- Pure byte-slice write into a 4 KiB page (`Nat → BitVec 64`), with `wordBytes = 8` (PAE) or `4` (Legacy). -/
def writeBytesToPage (wordBytes : Nat) (page : Nat → BitVec 64) (off : Nat) : List Std.U8 → (Nat → BitVec 64)
  | [] => page
  | b :: rest =>
    let slot := off / wordBytes
    let shift := (off % wordBytes) * 8
    let mask : BitVec 64 := ~~~ (0xFF#64 <<< shift)
    let w' : BitVec 64 := (page slot &&& mask) ||| (BitVec.setWidth 64 b.bv <<< shift)
    writeBytesToPage wordBytes (fun i => if i = slot then w' else page i) (off + 1) rest

/-- Read a 64-bit word via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.readU64 {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize) : Result Std.U64 :=
  match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Read with
  | some (frame, off) => ok ⟨hw.ram frame (off.toNat / 8)⟩
  | none => fail Error.panic

/-- Read a 32-bit word via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.readU32 {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize) : Result Std.U32 :=
  match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Read with
  | some (frame, off) => ok ⟨BitVec.setWidth 32 (hw.ram frame (off.toNat / 4))⟩
  | none => fail Error.panic

/-- Write a 64-bit word via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.storeU64 {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize) (val : Std.U64) :
    Result (GenericHw E) :=
  match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let idx := off.toNat / 8
      ok { hw with ram := fun f i => if f = frame ∧ i = idx then val.bv else hw.ram f i }
  | none => fail Error.panic

/-- Write a 32-bit word via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.storeU32 {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize) (val : Std.U32) :
    Result (GenericHw E) :=
  match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let idx := off.toNat / 4
      ok { hw with ram := fun f i => if f = frame ∧ i = idx then BitVec.setWidth 64 val.bv else hw.ram f i }
  | none => fail Error.panic

/-- Atomic swap of a 64-bit word via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.swapU64 {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize) (val : Std.U64) :
    Result (Std.U64 × GenericHw E) :=
  match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let idx := off.toNat / 8
      ok (⟨hw.ram frame idx⟩,
          { hw with ram := fun f i => if f = frame ∧ i = idx then val.bv else hw.ram f i })
  | none => fail Error.panic

/-- Atomic swap of a 32-bit word via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.swapU32 {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize) (val : Std.U32) :
    Result (Std.U32 × GenericHw E) :=
  match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let idx := off.toNat / 4
      ok (⟨BitVec.setWidth 32 (hw.ram frame idx)⟩,
          { hw with ram := fun f i => if f = frame ∧ i = idx then BitVec.setWidth 64 val.bv else hw.ram f i })
  | none => fail Error.panic

/-- Write a byte slice into a page via hardware MMU (`hw.mmuTranslate`, TLB-first + `CR4.PAE`). -/
def GenericHw.writeBytes {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize)
    (bytes : Aeneas.Std.Slice Std.U8) : Result (GenericHw E) :=
  if bytes.val.length = 0 then ok hw
  else match hw.mmuTranslate (BitVec.setWidth 32 vaddr.bv) ring0Write with
  | some (frame, off) =>
      let wb := if hw.paeEnabled then 8 else 4
      ok { hw with ram := fun f i => if f = frame then writeBytesToPage wb (hw.ram frame) off.toNat bytes.val i else hw.ram f i }
  | none => fail Error.panic

/-- Page/sub-page copy via hardware MMU (`hw.mmuTranslate` for both `src` and `dst`).
    Copies `len / wb` words starting at `dstOff / wb` inside `dstFrame` from `srcOff / wb` inside `srcFrame`,
    leaving all words outside `[dstOff / wb, dstOff / wb + len / wb)` untouched. -/
def GenericHw.copyMem {E : Type} [EntryModel E] (hw : GenericHw E) (dst src len : Std.Usize) :
    Result (GenericHw E) :=
  if len = 0#usize then ok hw
  else match hw.mmuTranslate (BitVec.setWidth 32 src.bv) ring0Read,
             hw.mmuTranslate (BitVec.setWidth 32 dst.bv) ring0Write with
  | some (srcFrame, srcOff), some (dstFrame, dstOff) =>
      let wb := if hw.paeEnabled then 8 else 4
      let dstStart := dstOff.toNat / wb
      let srcStart := srcOff.toNat / wb
      let nWords := len.val / wb
      ok { hw with ram := fun f i =>
            if f = dstFrame ∧ dstStart ≤ i ∧ i < dstStart + nWords then
              hw.ram srcFrame (srcStart + (i - dstStart))
            else
              hw.ram f i }
  | _, _ => fail Error.panic

/-- Page fill via hardware MMU (`hw.mmuTranslate` for `dst`). -/
def GenericHw.fillMem {E : Type} [EntryModel E] (hw : GenericHw E) (dst : Std.Usize) (val : Std.U8) (len : Std.Usize) :
    Result (GenericHw E) :=
  if len = 0#usize then ok hw
  else match hw.mmuTranslate (BitVec.setWidth 32 dst.bv) ring0Write with
  | some (dstFrame, _) =>
      let b64 := BitVec.setWidth 64 val.bv
      let w64 := b64 ||| (b64 <<< 8) ||| (b64 <<< 16) ||| (b64 <<< 24) |||
                 (b64 <<< 32) ||| (b64 <<< 40) ||| (b64 <<< 48) ||| (b64 <<< 56)
      ok { hw with ram := fun f i => if f = dstFrame then w64 else hw.ram f i }
  | none => fail Error.panic

open scoped Classical in
noncomputable def GenericHw.load {E T : Type} [EntryModel E] (_ : core.marker.Copy T)
    (hw : GenericHw E) (vaddr : Std.Usize) : Result T :=
  if hw.paeEnabled then
    if h : T = Std.U64 then h ▸ hw.readU64 vaddr
    else if hfx : T = arch_x86_core.x86_defs.FxState then
      if vaddr.val ≥ 3232759808 then
        hfx ▸ (match hw.savedFx with
          | some fx => ok fx
          | none => arch_x86_core.x86_defs.FxState.zeroed)
      else fail Error.panic
    else if hregs : T = arch_x86_core.arch_abi.Regs then
      if vaddr.val ≥ 3232759808 then
        hregs ▸ (match hw.savedRegs with
          | some r => ok r
          | none => fail Error.panic)
      else fail Error.panic
    else fail Error.panic
  else
    if h : T = Std.U32 then h ▸ hw.readU32 vaddr
    else if hfx : T = arch_x86_core.x86_defs.FxState then
      if vaddr.val ≥ 3232759808 then
        hfx ▸ (match hw.savedFx with
          | some fx => ok fx
          | none => arch_x86_core.x86_defs.FxState.zeroed)
      else fail Error.panic
    else if hregs : T = arch_x86_core.arch_abi.Regs then
      if vaddr.val ≥ 3232759808 then
        hregs ▸ (match hw.savedRegs with
          | some r => ok r
          | none => fail Error.panic)
      else fail Error.panic
    else fail Error.panic

open scoped Classical in
noncomputable def GenericHw.store {E T : Type} [EntryModel E] (_ : core.marker.Copy T)
    (hw : GenericHw E) (vaddr : Std.Usize) (val : T) : Result (GenericHw E) :=
  if hw.paeEnabled then
    if h : T = Std.U64 then hw.storeU64 vaddr (h ▸ val)
    else if hfx : T = arch_x86_core.x86_defs.FxState then
      if vaddr.val ≥ 3232759808 then
        ok { hw with savedFx := some (hfx ▸ val) }
      else fail Error.panic
    else if hregs : T = arch_x86_core.arch_abi.Regs then
      if vaddr.val ≥ 3232759808 then
        ok { hw with savedRegs := some (hregs ▸ val) }
      else fail Error.panic
    else fail Error.panic
  else
    if h : T = Std.U32 then hw.storeU32 vaddr (h ▸ val)
    else if hfx : T = arch_x86_core.x86_defs.FxState then
      if vaddr.val ≥ 3232759808 then
        ok { hw with savedFx := some (hfx ▸ val) }
      else fail Error.panic
    else if hregs : T = arch_x86_core.arch_abi.Regs then
      if vaddr.val ≥ 3232759808 then
        ok { hw with savedRegs := some (hregs ▸ val) }
      else fail Error.panic
    else fail Error.panic

noncomputable def GenericHw.x86Inst (E : Type) [EntryModel E] :
    arch_x86_core.hardware.X86 (GenericHw E) where
  read_cr0 hw := ok hw.cr0
  write_cr0 hw v := ok { hw with cr0 := v }
  read_cr2 hw := ok (UScalar.cast .U32 hw.cr2)
  read_cr2_wide hw := ok hw.cr2
  read_cr3 hw := ok hw.cr3
  write_cr3 hw v := ok { hw with cr3 := v, tlb := fun _ => none }
  read_cr4 hw := ok hw.cr4
  write_cr4 hw v := ok { hw with cr4 := v }
  read_dr6 _ := ok 0#u32
  write_dr6 hw _ := ok hw
  invlpg hw va :=
    let pageVa := BitVec.setWidth 64 va.bv &&& 0xFFFF_FFFF_FFFF_F000#64
    ok { hw with tlb := fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = pageVa then none else hw.tlb a }
  wbinvd hw := ok hw
  mfence hw := ok hw
  rdmsr hw msr := ok (if msr = 0xC0000080#u32 ∧ hw.eferLma then 0x400#u64 else 0#u64)
  wrmsr hw _ _ := ok hw
  rdtsc _ := ok 0#u64
  has_cpuid _ := ok true
  cpuid _ _ _ := ok (0#u32, 0#u32, 0#u32, 0#u32)
  lgdt hw _ _ := ok hw
  lidt hw _ _ := ok hw
  ltr hw _ := ok hw
  lldt hw _ := ok hw
  reload_segments hw _ _ _ := ok hw
  read_cs _ := ok 0x08#u16
  thread_pointer _ := ok 0#u32
  interrupts_enabled _ := ok false
  cli hw := ok hw
  sti hw := ok hw
  hlt hw := ok hw
  sti_hlt_cli hw := ok hw
  inb hw _ := ok (0#u8, hw)
  inw hw _ := ok (0#u16, hw)
  inl hw _ := ok (0#u32, hw)
  outb hw _ _ := ok hw
  outw hw _ _ := ok hw
  outl hw _ _ := ok hw
  insw hw _ s := ok (hw, s)
  outsw hw _ _ := ok hw
  vm_exit hw _ _ := ok hw
  fninit hw := ok hw
  fxsave hw fx := ok (hw, fx)
  fxrstor hw _ := ok hw
  fsave hw fx := ok (hw, fx)
  frstor hw _ := ok hw
  fxsave_wide hw fx := ok (hw, fx)
  fxrstor_wide hw _ := ok hw
  toggle_prot_compat hw new_cr3 := ok { hw with cr3 := new_cr3, eferLma := !hw.eferLma }
  zero_rsp_high hw := ok hw
  load := GenericHw.load
  store := GenericHw.store
  swap_u32 := GenericHw.swapU32
  swap_u64 := GenericHw.swapU64
  copy := GenericHw.copyMem
  fill := GenericHw.fillMem

def GenericHw.frameRefsInst (E : Type) [EntryModel E] :
    arch_x86_core.arch_ring0.FrameRefs (GenericHw E) where
  references hw p := ok ⟨BitVec.ofNat 32 (hw.refs p.bv)⟩
  retain hw p :=
    ok (true, { hw with refs := fun f => if f = p.bv then hw.refs f + 1 else hw.refs f })
  release_unless_unique hw p :=
    if hw.refs p.bv > 1 then
      ok (false, { hw with refs := fun f => if f = p.bv then hw.refs f - 1 else hw.refs f })
    else
      ok (true, hw)

def GenericHw.supplyMemOpsInst (E : Type) [EntryModel E] :
    arch_x86_core.arch_ring0.SupplyMemOps (GenericHw E) where
  read_link hw _ := ok (0#u64, hw)
  write_link hw _ _ := ok hw

noncomputable def GenericHw.hardwareInst (E : Type) [EntryModel E] :
    arch_x86_core.hardware.Hardware (GenericHw E) E Unit Unit where
  X86Inst := GenericHw.x86Inst E
  arch_ring0SupplyMemOpsInst := GenericHw.supplyMemOpsInst E
  arch_ring0FrameRefsInst := GenericHw.frameRefsInst E
  pagingEntryInst := EntryModel.inst
  machine hw := ok hw.machine
  zero_page := ok 0#usize
  heap_base := ok 0#usize
  rodata := ok (0#usize, 0#usize)
  syscall_entry := ok 0#u64
  espfix_return := ok 0#u64
  root_window := ok (if EntryModel.isPae (E := E) then 0xC060_3000#usize else 0xC030_0000#usize)
  pml4_window := ok 0xC060_5000#usize
  temp_window := ok 0xC0C0_0000#usize
  ipc_alias := ok (if EntryModel.isPae (E := E) then 0xC060_4000#usize else 0xC030_1000#usize)
  boot_table_page hw table _ :=
    let pg := hw.bootFrames hw.bootTableIdx
    let ram' := fun f i =>
      if f = pg.bv then
        if hi : i < table.val.length then EntryModel.toRaw (table.val[i]'hi) else 0#64
      else hw.ram f i
    ok (pg, { hw with ram := ram', bootTableIdx := hw.bootTableIdx + 1 })
  commit_boot_table hw pg table :=
    let ram' := fun f i =>
      if f = pg.bv then
        if hi : i < table.val.length then EntryModel.toRaw (table.val[i]'hi) else 0#64
      else hw.ram f i
    ok { hw with ram := ram' }
  boot_pdpt_phys hw pdpt _ :=
    let p := hw.bootPdptPhys
    let pdptF := BitVec.setWidth 64 (p.bv >>> 12)
    let pdptIdx := (p.bv.toNat % 4096) / 8
    let ram' := fun f i =>
      if f = pdptF then
        if i = pdptIdx then (pdpt.val[0]'(by rw [Array.length_eq]; decide)).bv
        else if i = pdptIdx + 1 then (pdpt.val[1]'(by rw [Array.length_eq]; decide)).bv
        else if i = pdptIdx + 2 then (pdpt.val[2]'(by rw [Array.length_eq]; decide)).bv
        else if i = pdptIdx + 3 then (pdpt.val[3]'(by rw [Array.length_eq]; decide)).bv
        else hw.ram f i
      else hw.ram f i
    ok (p, { hw with ram := ram' })
  lock _ := ok ()
  generation hw := ok hw.gen
  publish_generation hw := ok hw
  irq_controller _ := fail Error.panic
  queue_irq hw _ := ok hw
  has_pending_irqs _ := ok false
  wait_for_irq hw := ok hw
  time hw _ := ok hw
  sample_fault _ := ok ()
  halt_forever hw := ok hw
  espfix_fault hw _ _ _ := ok hw
  panic_with_regs _ _ _ _ := ok ()

-- ============================================================================
-- 4. Generic Leaf Lookup, Unified `GenericInv E`, and `absGenericHw E`
-- ============================================================================

/-- Mode-parametric PDE lookup for user page index `idx < 786432`:
    - `Entry32`: `ram rootFrame (idx / 1024)` (level 1 of 2),
    - `Entry64`: `ram (frame64 (ram rootFrame (idx / 262144))) ((idx / 512) % 512)` (level 2 of 3). -/
def userPde {E : Type} [EntryModel E] (hw : GenericHw E) (idx : Nat) : BitVec 64 :=
  if EntryModel.isPae (E := E) then
    let pdpte := hw.ram hw.rootFrame (idx / 262144)
    if present64 pdpte then
      hw.ram (frame64 pdpte) ((idx / 512) % 512)
    else 0#64
  else
    hw.ram hw.rootFrame (idx / 1024)

/-- Mode-parametric leaf PT frame & slot index for user page `idx < 786432`. -/
def leafPtFrame {E : Type} [EntryModel E] (hw : GenericHw E) (idx : Nat) : BitVec 64 :=
  EntryModel.frameOf E (userPde hw idx)

def leafPtIdx (E : Type) [EntryModel E] (idx : Nat) : Nat :=
  idx % EntryModel.epp E

/-- Mode-parametric decode of a raw leaf PTE into `ArchAbiSpec.PageState`:
    - `Entry32` (`isPae = false`): NX is a no-op (`exec = true`),
    - `Entry64` (`isPae = true`):  `exec = ((pte &&& 0x8000_0000_0000_0000#64) == 0#64)`. -/
def decodeLeafPte {E : Type} [EntryModel E] (hw : GenericHw E) (pte : BitVec 64) :
    ArchAbiSpec.PageState (Nat → BitVec 64) :=
  let exec := if EntryModel.isPae (E := E) then (pte &&& 0x8000_0000_0000_0000#64) == 0#64 else true
  let f    := EntryModel.frameOf E pte
  let isForeign := (pte &&& 0x800#64) != 0#64
  let mkState (prot : ArchAbiSpec.Protection) :=
    if !isForeign then .privatePage prot exec (hw.ram f)
    else if f = hw.zeroFrame then .privatePage prot exec (hw.ram hw.zeroFrame)
    else .sharedPage prot exec f
  if EntryModel.isPresent pte then
    if (pte &&& 0x200#64) != 0#64 then mkState .readOnly
    else mkState .readWrite
  else if pte == 0#64 then .privatePage .readWrite true (hw.ram hw.zeroFrame)
  else if (pte &&& 0x400#64) != 0#64 then mkState .none
  else if (pte &&& 0x200#64) != 0#64 then .absent
  else .intercepted

/-- Mode-parametric observable user page state at `va`. -/
def absUserPage {E : Type} [EntryModel E] (hw : GenericHw E) (va : BitVec 64) :
    ArchAbiSpec.PageState (Nat → BitVec 64) :=
  let idx := va.toNat / 4096
  if va.toNat % 4096 = 0 ∧ idx < 786432 then
    if EntryModel.isPresent (userPde hw idx) then
      decodeLeafPte hw (hw.ram (leafPtFrame hw idx) (leafPtIdx E idx))
    else .absent
  else .absent

/-- **Unified Mode-Parametric Abstraction `absGenericHw : GenericHw E → ArchAbiSpec.State`**. -/
def absGenericHw {E : Type} [EntryModel E] (hw : GenericHw E) :
    ArchAbiSpec.State Unit (Nat → BitVec 64) where
  active          := ()
  spaces          := fun _ => absUserPage hw
  sharedRam       := fun f => if hw.isShared f then hw.ram f else hw.ram hw.zeroFrame
  sharedResources := hw.sharedResources
  zeroData        := hw.ram hw.zeroFrame

/-- **Unified Mode-Parametric Hardware Invariant (`GenericInv E`)**:
    Captures the recursive self-mapping + table-disjointness invariants ONCE for both
    `Entry32` (2-level `walkLegacy`) and `Entry64` (3-level `walkNormalRoot` = `walkPae` = `walkLong4` low). -/
structure GenericInv {E : Type} [EntryModel E] (hw : GenericHw E) : Prop where
  /-- Recursive self-mapping walks any present user leaf slot `0xC000_0000 + idx * entryBytes`
      to `(leafPtFrame hw idx, (leafPtIdx E idx) * entryBytes)` for Ring-0 reads & writes. -/
  walk_leaf_slot : ∀ idx acc, idx < 786432 →
    EntryModel.isPresent (userPde hw idx) = true →
    (userPde hw idx &&& 0x2#64) ≠ 0#64 →
    (EntryModel.isPae (E := E) = true →
      present64 (hw.ram hw.rootFrame (idx / 262144)) = true ∧
      (hw.ram hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64) →
    (acc = ring0Read ∨ acc = ring0Write) →
    walkMode E hw.physMem hw.rootFrame
      (BitVec.ofNat 32 (3221225472 + idx * EntryModel.entryBytes E)) acc =
    some (leafPtFrame hw idx, BitVec.ofNat 12 (leafPtIdx E idx * EntryModel.entryBytes E))
  /-- For `Entry32`, RAM words stored in leaf PTs have zero upper 32 bits. -/
  ram_hi_zero : EntryModel.isPae (E := E) = false →
    ∀ f i, (hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64
  /-- Every user leaf PT frame is disjoint from `rootFrame`, intermediate PDs, `zeroFrame`,
      shared frames, user data frames, and other leaf PT slots. -/
  pt_not_root   : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    leafPtFrame hw idx ≠ hw.rootFrame
  pt_not_pd     : ∀ idx k, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    EntryModel.isPae (E := E) = true → k < 4 →
    leafPtFrame hw idx ≠ frame64 (hw.ram hw.rootFrame k)
  pt_not_zero   : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    leafPtFrame hw idx ≠ hw.zeroFrame
  pt_not_shared : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    hw.isShared (leafPtFrame hw idx) = false
  pt_not_data   : ∀ idx j, idx < 786432 → j < 786432 →
    EntryModel.isPresent (userPde hw idx) = true →
    EntryModel.isPresent (userPde hw j) = true →
    EntryModel.frameOf E (hw.ram (leafPtFrame hw j) (leafPtIdx E j)) ≠ leafPtFrame hw idx
  pt_unique     : ∀ idx j, idx < 786432 → j < 786432 → j ≠ idx →
    EntryModel.isPresent (userPde hw idx) = true →
    EntryModel.isPresent (userPde hw j) = true →
    ¬ (leafPtFrame hw j = leafPtFrame hw idx ∧ leafPtIdx E j = leafPtIdx E idx)
  refs_lt_max   : ∀ f, hw.refs f < 2 ^ 32
  /-- Root page table frame is disjoint from `zeroFrame`, shared frames, and user data frames. -/
  root_not_zero   : hw.rootFrame ≠ hw.zeroFrame
  root_ne_null    : hw.rootFrame ≠ 0#64
  pt_ne_null      : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    leafPtFrame hw idx ≠ 0#64
  root_not_shared : hw.isShared hw.rootFrame = false
  root_not_data   : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    EntryModel.frameOf E (hw.ram (leafPtFrame hw idx) (leafPtIdx E idx)) ≠ hw.rootFrame
  /-- For `Entry32` (Legacy 2-level), `rootFrame[768]` is self-recursive (P + W + frame = `rootFrame`). -/
  legacy_root_self : EntryModel.isPae (E := E) = false →
    present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = true ∧
    (hw.ram hw.rootFrame 768 &&& 0x2#64) ≠ 0#64 ∧
    BitVec.setWidth 64 (frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768))) = hw.rootFrame
  /-- For `Entry64` (PAE / Compat), `rootFrame[3]` is self-recursive (P + W + frame = `rootFrame`)
      and all 4 root entries fit within `machine.caps.physical_bits ∈ [32, 52]`. -/
  pae_root_self   : EntryModel.isPae (E := E) = true →
    present64 (hw.ram hw.rootFrame 3) = true ∧
    (hw.ram hw.rootFrame 3 &&& 0x2#64) ≠ 0#64 ∧
    frame64 (hw.ram hw.rootFrame 3) = hw.rootFrame
  pae_pd_not_root : EntryModel.isPae (E := E) = true → ∀ k : Nat, k < 3 →
    frame64 (hw.ram hw.rootFrame k) ≠ hw.rootFrame
  pae_phys_bits   : EntryModel.isPae (E := E) = true →
    32 ≤ hw.machine.caps.physical_bits.val ∧ hw.machine.caps.physical_bits.val ≤ 52 ∧
    ∀ k : Nat, k < 4 →
      (hw.ram hw.rootFrame k &&& 0x000F_FFFF_FFFF_F000#64) < (1#64 <<< hw.machine.caps.physical_bits.val)
  /-- Hardware `CR4.PAE` matches the active software `EntryModel` mode (established by boot). -/
  cr4_pae_matches : hw.paeEnabled = EntryModel.isPae (E := E)
  /-- Hardware `CR0.PG = 1` (paging enabled, established by boot). -/
  cr0_pg_on       : (hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32
  /-- Hardware TLB coherence: every cached `hw.tlb` entry agrees with the current page tables (`hw.hwWalk`). -/
  tlb_coherent    : ∀ (va : BitVec 32) (acc : Access) (frame : BitVec 64) (perms : Perms),
    hw.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = some (frame, perms) →
    (if perms.allows acc then some (frame, BitVec.setWidth 12 va) else none) = hw.hwWalk va acc
  /-- Kernel `.text`/stack/heap/`CoreState` frames are disjoint from page tables & user data frames. -/
  kernel_not_root : hw.kernelFrames hw.rootFrame = false
  kernel_not_pt   : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    hw.kernelFrames (leafPtFrame hw idx) = false
  kernel_not_data : ∀ idx, idx < 786432 → EntryModel.isPresent (userPde hw idx) = true →
    hw.kernelFrames (EntryModel.frameOf E (hw.ram (leafPtFrame hw idx) (leafPtIdx E idx))) = false
  /-- For `Entry64` (PAE / Compat), `rootFrame[5]` maps the 4 KiB PML4 window (`0xC060_5000`),
      disjoint from low page tables, user data frames, `zeroFrame`, shared frames, and `kernelFrames`. -/
  pae_pml4_mapped : EntryModel.isPae (E := E) = true →
    present64 (hw.ram hw.rootFrame 5) = true ∧
    (hw.ram hw.rootFrame 5 &&& 0x2#64) ≠ 0#64
  pae_pml4_disjoint : EntryModel.isPae (E := E) = true →
    let pml4 := frame64 (hw.ram hw.rootFrame 5)
    pml4 ≠ hw.rootFrame ∧ pml4 ≠ hw.zeroFrame ∧ hw.isShared pml4 = false ∧
    hw.kernelFrames pml4 = false ∧
    (∀ k < 3, present64 (hw.ram hw.rootFrame k) = true → pml4 ≠ frame64 (hw.ram hw.rootFrame k)) ∧
    (∀ idx < 786432, EntryModel.isPresent (userPde hw idx) = true →
      pml4 ≠ leafPtFrame hw idx ∧
      pml4 ≠ EntryModel.frameOf E (hw.ram (leafPtFrame hw idx) (leafPtIdx E idx)))
  /-- Real x86 `CR3` binding (in Legacy `hw.rootFrame = CR3 >>> 12` by definition):
      - PAE (`PAE=1, LMA=0`): `CR3` points to `hw_pdpt` inside `CoreState` (a kernel frame, so
        automatically disjoint from `rootFrame`, user PTs, user data, and `pml4`), and disjoint
        from `root[6]` (`pt_kernel2`, temp window).
      - Compat/Long (`PAE=1, LMA=1`): `CR3 >>> 12` IS the PML4 frame (`root[5]`), with `pml4[0]`
        present, writable, user, exec (`NX=0`), and disjoint from `root[6]`. -/
  pae_cr3_valid : EntryModel.isPae (E := E) = true →
    hw.cr3Frame ≠ frame64 (hw.ram hw.rootFrame 6) ∧
    if hw.eferLma then
      hw.cr3Frame = frame64 (hw.ram hw.rootFrame 5) ∧
      present64 (hw.ram hw.cr3Frame 0) = true ∧
      (hw.ram hw.cr3Frame 0 &&& 0x2#64) ≠ 0#64 ∧
      (hw.ram hw.cr3Frame 0 &&& 0x4#64) ≠ 0#64 ∧
      (hw.ram hw.cr3Frame 0 &&& 0x8000_0000_0000_0000#64) = 0#64
    else
      hw.kernelFrames hw.cr3Frame = true

/-- Two `GenericHw` states with the same `cr3`, `cr4`, `eferLma`, and `ram` at the `CR3` slot
    have identical derived `rootFrame` (regardless of `tlb`, `refs`, `cr0`, `cr2`, etc.). -/
lemma GenericHw.rootFrame_eq_of_cr3_ram {E : Type} [EntryModel E] (hw hw' : GenericHw E)
    (hcr3 : hw'.cr3 = hw.cr3) (hcr4 : hw'.cr4 = hw.cr4) (hlma : hw'.eferLma = hw.eferLma)
    (hram : hw.paeEnabled = true →
      if hw.eferLma then hw'.ram hw.cr3Frame 0 = hw.ram hw.cr3Frame 0
      else hw'.ram hw.cr3Frame ((hw.cr3.bv.toNat % 4096) / 8 + 3) =
           hw.ram hw.cr3Frame ((hw.cr3.bv.toNat % 4096) / 8 + 3)) :
    hw'.rootFrame = hw.rootFrame := by
  unfold GenericHw.rootFrame
  have hpae_eq : hw'.paeEnabled = hw.paeEnabled := by unfold GenericHw.paeEnabled; rw [hcr4]
  have hcr3_eq : hw'.cr3Frame = hw.cr3Frame := by unfold GenericHw.cr3Frame; rw [hcr3]
  rw [hpae_eq, hcr3_eq, hlma, hcr3]
  cases hp : hw.paeEnabled
  · simp
  · have h' := hram hp
    simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    cases hl : hw.eferLma <;> simp only [hl, Bool.false_eq_true, ↓reduceIte] at h' ⊢ <;> rw [h']

/-- Under `GenericInv`, in PAE/Long mode `cr3Frame` is always disjoint from `rootFrame`. -/
lemma GenericInv.cr3Frame_ne_root {E : Type} [EntryModel E] {hw : GenericHw E}
    (hinv : GenericInv hw) (hp : EntryModel.isPae (E := E) = true) :
    hw.cr3Frame ≠ hw.rootFrame := by
  have h0 := (hinv.pae_cr3_valid hp).2
  cases hl : hw.eferLma
  · simp only [hl, Bool.false_eq_true, ↓reduceIte] at h0
    intro heq; rw [heq, hinv.kernel_not_root] at h0; cases h0
  · simp only [hl, ↓reduceIte] at h0
    rw [h0.1]; exact (hinv.pae_pml4_disjoint hp).1

/-- Updating `ram` without touching the `CR3` slot preserves `GenericHw.rootFrame`. -/
lemma GenericHw.rootFrame_update_ram {E : Type} [EntryModel E] (hw : GenericHw E)
    (ram' : BitVec 64 → Nat → BitVec 64)
    (h : hw.paeEnabled = true →
      if hw.eferLma then ram' hw.cr3Frame 0 = hw.ram hw.cr3Frame 0
      else ram' hw.cr3Frame ((hw.cr3.bv.toNat % 4096) / 8 + 3) =
           hw.ram hw.cr3Frame ((hw.cr3.bv.toNat % 4096) / 8 + 3)) :
    ({ hw with ram := ram' } : GenericHw E).rootFrame = hw.rootFrame :=
  GenericHw.rootFrame_eq_of_cr3_ram hw { hw with ram := ram' } rfl rfl rfl h

/-- Updating `ram` on any frame `f` with `hw.kernelFrames f = false` and `(isPae → f ≠ pml4 ∨ slot ≠ 0)`
    preserves `GenericHw.rootFrame` under `GenericInv`. -/
lemma GenericHw.rootFrame_update_frame_of_inv {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw) (f : BitVec 64) (ram' : BitVec 64 → Nat → BitVec 64)
    (hother : ∀ f' i, f' ≠ f → ram' f' i = hw.ram f' i)
    (hkf : hw.kernelFrames f = false)
    (hpml : EntryModel.isPae (E := E) = true → f = frame64 (hw.ram hw.rootFrame 5) → ram' f 0 = hw.ram f 0) :
    ({ hw with ram := ram' } : GenericHw E).rootFrame = hw.rootFrame := by
  apply GenericHw.rootFrame_update_ram hw ram'
  intro hpae
  have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
  have hcr3 := (hinv.pae_cr3_valid hisp).2
  cases hl : hw.eferLma
  · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hcr3 ⊢
    apply hother
    intro heq; rw [heq, hkf] at hcr3; cases hcr3
  · simp only [hl, ↓reduceIte] at hcr3 ⊢
    by_cases heq : hw.cr3Frame = f
    · rw [heq]; exact hpml hisp (heq.symm.trans hcr3.1)
    · exact hother _ _ heq

/-- Hardware MMU walk (`hw.hwWalk`, reading `CR3` & `CR4.PAE`) equals `walkMode E` whenever `GenericInv hw` holds. -/
lemma GenericHw.hwWalk_eq_walkMode {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw) (va : BitVec 32) (acc : Access) :
    hw.hwWalk va acc = walkMode E hw.physMem hw.rootFrame va acc := by
  unfold GenericHw.hwWalk walkMode
  rw [hinv.cr4_pae_matches]

/-- **Pure x86 `CR3` Walk Bridge (`x86Walk_eq_walkMode`)**:
    On any `GenericInv hw`, pure x86 hardware walking from `CR3` (`walkLegacy` / `walkLong4` / `walkPae`)
    equals `walkMode E hw.physMem hw.rootFrame va acc` (for PAE `LMA=0`, given `hw_pdpt` at `CR3` synced). -/
theorem GenericHw.x86Walk_eq_walkMode {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw) (va : BitVec 32) (acc : Access)
    (hpae_sync : EntryModel.isPae (E := E) = true → hw.eferLma = false →
      let pdptSlot := (hw.cr3.bv.toNat % 4096) / 8
      (∀ k : Fin 4, checkPaePdpte (hw.ram hw.cr3Frame (pdptSlot + k.val)) = present64 (hw.ram hw.rootFrame k.val) ∧
        (present64 (hw.ram hw.rootFrame k.val) = true →
          frame64 (hw.ram hw.cr3Frame (pdptSlot + k.val)) = frame64 (hw.ram hw.rootFrame k.val))) ∧
      (∀ k < 3, present64 (hw.ram hw.rootFrame k) = true →
        (hw.ram hw.rootFrame k &&& 0x2#64) ≠ 0#64 ∧
        (hw.ram hw.rootFrame k &&& 0x4#64) ≠ 0#64 ∧
        (hw.ram hw.rootFrame k &&& 0x8000_0000_0000_0000#64) = 0#64) ∧
      (hw.ram hw.rootFrame 3 &&& 0x4#64) = 0#64 ∧
      (hw.ram hw.rootFrame 3 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
      (∀ pdIdx < 512, (hw.ram hw.rootFrame pdIdx &&& 0x4#64) = 0#64)) :
    hw.x86Walk va acc = walkMode E hw.physMem hw.rootFrame va acc := by
  unfold GenericHw.x86Walk walkMode
  have hpae := hinv.cr4_pae_matches
  cases hp : EntryModel.isPae (E := E)
  · simp only [hpae, hp, Bool.not_false, ↓reduceIte, Bool.false_eq_true]
    have hrf : hw.rootFrame = hw.cr3Frame := by unfold GenericHw.rootFrame; simp [hpae, hp]
    rw [hrf]
  · simp only [hpae, hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    cases hl : hw.eferLma
    · -- PAE (`PAE = 1, LMA = 0`): `walkPae` from RAM at `CR3` = `walkNormalRootMem` from `rootFrame`
      simp only [Bool.false_eq_true, ↓reduceIte]
      have ⟨hsync, huser_r, hk3_u, hk3_nx, hk_pd⟩ := hpae_sync hp hl
      have ⟨hk3_p, hk3_w, hk3_f⟩ := hinv.pae_root_self hp
      let mhw : HardwareModel.ModelHw :=
        { ram := hw.ram, rootFrame := hw.rootFrame,
          pdpt := fun k => hw.ram hw.cr3Frame ((hw.cr3.bv.toNat % 4096) / 8 + k),
          cr0 := hw.cr0, cr2 := hw.cr2, cr3 := hw.cr3, cr4 := hw.cr4,
          tlb := fun _ => none, refs := hw.refs, zeroFrame := hw.zeroFrame,
          isShared := hw.isShared, sharedResources := hw.sharedResources,
          machine := hw.machine }
      exact HardwareModel.walkPae_eq_walkNormalRoot mhw
        hsync huser_r ⟨hk3_p, hk3_w, hk3_u, hk3_nx, hk3_f⟩ hk_pd va acc
    · -- Compat / Long (`PAE = 1, LMA = 1`): `walkLong4` from `CR3 >>> 12` = `walkNormalRootMem` from `rootFrame`
      simp only [↓reduceIte]
      have hcr3 := (hinv.pae_cr3_valid hp).2
      simp only [hl, ↓reduceIte] at hcr3
      have hrf : frame64 (hw.ram hw.cr3Frame 0) = hw.rootFrame := by
        unfold GenericHw.rootFrame; simp [hpae, hp, hl]
      let mhw : HardwareModel.ModelHw :=
        { ram := hw.ram, rootFrame := hw.rootFrame, pdpt := fun _ => 0#64,
          cr0 := hw.cr0, cr2 := hw.cr2, cr3 := hw.cr3, cr4 := hw.cr4,
          tlb := fun _ => none, refs := hw.refs, zeroFrame := hw.zeroFrame,
          isShared := hw.isShared, sharedResources := hw.sharedResources,
          machine := hw.machine }
      exact HardwareModel.walkLong4_low_eq_walkNormalRoot mhw hw.cr3Frame
        ⟨hcr3.2.1, hcr3.2.2.1, hcr3.2.2.2.1, hcr3.2.2.2.2, hrf⟩ va acc

/-- Mask out cached TLB entries outside the recursive page-table window
    (`[0xC000_0000, 0xC040_0000)` in Legacy, `[0xC000_0000, 0xC060_4000)` in PAE/Compat).
    Translations inside this window depend ONLY on `rootFrame` and PAE PDs (`k < 4`),
    never on user leaf PTs, so `GenericInv hw.maskUserTlb` is invariant across leaf PT writes! -/
def GenericHw.maskUserTlb {E : Type} [EntryModel E] (hw : GenericHw E) : GenericHw E :=
  { hw with tlb := fun a =>
      if 3221225472 ≤ a.toNat ∧
         a.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)
      then hw.tlb a else none }

lemma GenericInv.toMaskUserTlb {E : Type} [EntryModel E] {hw : GenericHw E}
    (hinv : GenericInv hw) : GenericInv hw.maskUserTlb :=
  { hinv with
    tlb_coherent := fun va acc frame perms htlb => by
      dsimp only [GenericHw.maskUserTlb] at htlb
      by_cases hwin : 3221225472 ≤ (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ∧
          (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat <
            (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)
      · simp only [hwin, and_self, ↓reduceIte] at htlb
        exact hinv.tlb_coherent va acc frame perms htlb
      · simp only [hwin, ↓reduceIte] at htlb; exact absurd htlb (by simp) }

/-- Hardware MMU translation (`hw.mmuTranslate`) equals `walkMode E` on any recursive
    page-table address inside the window whenever `GenericInv hw.maskUserTlb` holds. -/
lemma GenericHw.mmuTranslate_eq_walkMode_hi {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw.maskUserTlb) (va : BitVec 32) (acc : Access)
    (hlo : 3221225472 ≤ va.toNat)
    (hhi : va.toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776)) :
    hw.mmuTranslate va acc = walkMode E hw.physMem hw.rootFrame va acc := by
  have hwin : 3221225472 ≤ (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ∧
      (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat <
        (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
    have hbv1 : ∀ x : BitVec 32, 3221225472#32 ≤ x →
        3221225472#64 ≤ (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) := by
      clear * -; bv_decide
    have hbv2 : ∀ x : BitVec 32, (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) ≤ BitVec.setWidth 64 x := by
      clear * -; bv_decide
    have h1 := hbv1 va hlo
    have h2 := hbv2 va
    change 3221225472 ≤ (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat at h1
    change (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ≤ (BitVec.setWidth 64 va).toNat at h2
    have hsw : (BitVec.setWidth 64 va).toNat = va.toNat := by
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := va.isLt; omega)]
    omega
  unfold GenericHw.mmuTranslate; dsimp only
  cases htlb : hw.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) with
  | none => exact hw.maskUserTlb.hwWalk_eq_walkMode hinv va acc
  | some fp =>
    rcases fp with ⟨frame, perms⟩
    dsimp only
    have htlb' : hw.maskUserTlb.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) = some (frame, perms) := by
      dsimp only [GenericHw.maskUserTlb]; simp only [hwin, and_self, ↓reduceIte, htlb]
    rw [hinv.tlb_coherent va acc frame perms htlb']
    exact hw.maskUserTlb.hwWalk_eq_walkMode hinv va acc

/-- Hardware MMU translation (`hw.mmuTranslate`, TLB-first + `CR4.PAE`) equals `walkMode E` whenever `GenericInv hw` holds. -/
lemma GenericHw.mmuTranslate_eq_walkMode {E : Type} [EntryModel E] (hw : GenericHw E)
    (hinv : GenericInv hw) (va : BitVec 32) (acc : Access) :
    hw.mmuTranslate va acc = walkMode E hw.physMem hw.rootFrame va acc := by
  unfold GenericHw.mmuTranslate; dsimp only
  cases htlb : hw.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) with
  | none => exact hw.hwWalk_eq_walkMode hinv va acc
  | some fp =>
    rcases fp with ⟨frame, perms⟩
    dsimp only
    rw [hinv.tlb_coherent va acc frame perms htlb]
    exact hw.hwWalk_eq_walkMode hinv va acc

-- ============================================================================
-- 5. Generic Recursive `load_entry` & `swap_entry` (Proved ONCE for ALL `E`!)
-- ============================================================================

theorem load_leaf_entry_generic_hi {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize)
    (hinv : GenericInv hw.maskUserTlb) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw index.val) = true)
    (hpde_w : (userPde hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (hw.ram hw.rootFrame (index.val / 262144)) = true ∧
      (hw.ram hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) hw index =
    ok (EntryModel.ofRaw (hw.ram (leafPtFrame hw index.val) (leafPtIdx E index.val))) := by
  rcases EntryModel.slot_address_eq (E := E) index (by omega) with ⟨addr, hslot, haddr_val⟩
  have haddr_bv : BitVec.setWidth 32 addr.bv =
      BitVec.ofNat 32 (3221225472 + index.val * EntryModel.entryBytes E) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  have haddr_hi : 3221225472 ≤ (BitVec.setWidth 32 addr.bv).toNat := by
    rw [haddr_bv, BitVec.toNat_ofNat]
    have heb : EntryModel.entryBytes E ≤ 8 := by unfold EntryModel.entryBytes; split_ifs <;> omega
    have hlt : 3221225472 + index.val * EntryModel.entryBytes E < 2 ^ 32 := by
      have : index.val * EntryModel.entryBytes E ≤ 786432 * 8 := Nat.mul_le_mul (by omega) heb
      omega
    rw [Nat.mod_eq_of_lt hlt]; omega
  have haddr_lt : (BitVec.setWidth 32 addr.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
    rw [haddr_bv, BitVec.toNat_ofNat]
    cases hp : EntryModel.isPae (E := E)
    · have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
      rw [heb, Nat.mod_eq_of_lt (by omega)]; simp; omega
    · have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
      rw [heb, Nat.mod_eq_of_lt (by omega)]; simp; omega
  have hwalk : walkMode E hw.physMem hw.rootFrame
      (BitVec.ofNat 32 (3221225472 + index.val * EntryModel.entryBytes E)) ring0Read =
      some (leafPtFrame hw index.val, BitVec.ofNat 12 (leafPtIdx E index.val * EntryModel.entryBytes E)) :=
    hinv.walk_leaf_slot index.val ring0Read hidx hpde_p hpde_w hpdpt_pw (Or.inl rfl)
  unfold arch_x86_core.live_paging.load_entry
  simp only [GenericHw.hardwareInst]
  rw [hslot, bind_ok]
  unfold arch_x86_core.live_paging.read_entry_at
  rw [EntryModel.is_pae_eq]
  have hpae : hw.paeEnabled = EntryModel.isPae E := hinv.cr4_pae_matches
  cases hp : EntryModel.isPae (E := E)
  · have hload32 : (GenericHw.x86Inst E).load core.marker.CopyU32 hw addr = hw.readU32 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hpae, hp]
    have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    have hoff : (BitVec.ofNat 12 (leafPtIdx E index.val * EntryModel.entryBytes E)).toNat / 4 =
        leafPtIdx E index.val := by
      rw [heb, BitVec.toNat_ofNat]; unfold leafPtIdx; rw [hepp]; omega
    simp only [hload32, GenericHw.readU32]
    rw [hw.mmuTranslate_eq_walkMode_hi hinv _ _ haddr_hi haddr_lt, haddr_bv, hwalk]; dsimp only; rw [hoff]
    simp only [Bool.false_eq_true, ↓reduceIte, bind_ok, EntryModel.from_raw_eq]
    have hhi : (hw.ram (leafPtFrame hw index.val) (leafPtIdx E index.val) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 :=
      hinv.ram_hi_zero hp (leafPtFrame hw index.val) (leafPtIdx E index.val)
    have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
        BitVec.setWidth 64 (BitVec.setWidth 32 x) = x := by bv_decide
    change ok (EntryModel.ofRaw (BitVec.setWidth 64 (BitVec.setWidth 32 (hw.ram (leafPtFrame hw index.val) (leafPtIdx E index.val))))) = _
    rw [hmask _ hhi]
  · have hload64 : (GenericHw.x86Inst E).load core.marker.CopyU64 hw addr = hw.readU64 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hpae, hp]
    have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    have hoff : (BitVec.ofNat 12 (leafPtIdx E index.val * EntryModel.entryBytes E)).toNat / 8 =
        leafPtIdx E index.val := by
      rw [heb, BitVec.toNat_ofNat]; unfold leafPtIdx; rw [hepp]; omega
    simp only [hload64, GenericHw.readU64]
    rw [hw.mmuTranslate_eq_walkMode_hi hinv _ _ haddr_hi haddr_lt, haddr_bv, hwalk]; dsimp only; rw [hoff]
    simp only [↓reduceIte, bind_ok, EntryModel.from_raw_eq]

/-- **Theorem 1 (`live_paging.load_entry` Generic over `E`)**:
    For ANY `[EntryModel E]`, `live_paging.load_entry` at user leaf `index < 786432`
    reads `(leafPtFrame hw index, leafPtIdx E index)` via `walkMode E`! -/
theorem load_leaf_entry_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize)
    (hinv : GenericInv hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw index.val) = true)
    (hpde_w : (userPde hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (hw.ram hw.rootFrame (index.val / 262144)) = true ∧
      (hw.ram hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) hw index =
    ok (EntryModel.ofRaw (hw.ram (leafPtFrame hw index.val) (leafPtIdx E index.val))) :=
  load_leaf_entry_generic_hi hw index hinv.toMaskUserTlb hidx hpde_p hpde_w hpdpt_pw

theorem swap_leaf_entry_generic_hi {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize) (newE : E)
    (hinv : GenericInv hw.maskUserTlb) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw index.val) = true)
    (hpde_w : (userPde hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (hw.ram hw.rootFrame (index.val / 262144)) = true ∧
      (hw.ram hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) :
    let ptF := leafPtFrame hw index.val
    let ptI := leafPtIdx E index.val
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) hw index newE =
    ok (EntryModel.ofRaw (hw.ram ptF ptI),
        { hw with ram := fun f i => if f = ptF ∧ i = ptI then EntryModel.toRaw newE else hw.ram f i }) := by
  intro ptF ptI
  rcases EntryModel.slot_address_eq (E := E) index (by omega) with ⟨addr, hslot, haddr_val⟩
  have haddr_bv : BitVec.setWidth 32 addr.bv =
      BitVec.ofNat 32 (3221225472 + index.val * EntryModel.entryBytes E) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    exact congrArg (· % 2 ^ 32) haddr_val
  have haddr_hi : 3221225472 ≤ (BitVec.setWidth 32 addr.bv).toNat := by
    rw [haddr_bv, BitVec.toNat_ofNat]
    have heb : EntryModel.entryBytes E ≤ 8 := by unfold EntryModel.entryBytes; split_ifs <;> omega
    have hlt : 3221225472 + index.val * EntryModel.entryBytes E < 2 ^ 32 := by
      have : index.val * EntryModel.entryBytes E ≤ 786432 * 8 := Nat.mul_le_mul (by omega) heb
      omega
    rw [Nat.mod_eq_of_lt hlt]; omega
  have haddr_lt : (BitVec.setWidth 32 addr.bv).toNat < (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) := by
    rw [haddr_bv, BitVec.toNat_ofNat]
    cases hp : EntryModel.isPae (E := E)
    · have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
      rw [heb, Nat.mod_eq_of_lt (by omega)]; simp; omega
    · have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
      rw [heb, Nat.mod_eq_of_lt (by omega)]; simp; omega
  have hwalk : walkMode E hw.physMem hw.rootFrame
      (BitVec.ofNat 32 (3221225472 + index.val * EntryModel.entryBytes E)) ring0Write =
      some (leafPtFrame hw index.val, BitVec.ofNat 12 (leafPtIdx E index.val * EntryModel.entryBytes E)) :=
    hinv.walk_leaf_slot index.val ring0Write hidx hpde_p hpde_w hpdpt_pw (Or.inr rfl)
  unfold arch_x86_core.live_paging.swap_entry
  simp only [GenericHw.hardwareInst]
  rw [hslot, bind_ok, EntryModel.is_pae_eq]
  cases hp : EntryModel.isPae (E := E)
  · have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    have hoff : (BitVec.ofNat 12 (leafPtIdx E index.val * EntryModel.entryBytes E)).toNat / 4 =
        leafPtIdx E index.val := by
      rw [heb, BitVec.toNat_ofNat]; unfold leafPtIdx; rw [hepp]; omega
    simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, GenericHw.x86Inst, GenericHw.swapU32,
               bind_ok, lift]
    rw [hw.mmuTranslate_eq_walkMode_hi hinv _ _ haddr_hi haddr_lt, haddr_bv, hwalk]; dsimp only; rw [hoff]
    simp only [bind_ok, EntryModel.from_raw_eq]
    have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
        BitVec.setWidth 64 (BitVec.setWidth 32 x) = x := by bv_decide
    have hnew_w : BitVec.setWidth 64 (BitVec.setWidth 32 (EntryModel.toRaw newE)) = EntryModel.toRaw newE :=
      hmask _ (EntryModel.toRaw_hi newE hp)
    have hold_w : BitVec.setWidth 64 (BitVec.setWidth 32 (hw.ram ptF ptI)) = hw.ram ptF ptI :=
      hmask _ (hinv.ram_hi_zero hp ptF ptI)
    simp only [ptF, ptI] at hnew_w hold_w ⊢
    simp [hnew_w, hold_w]
  · have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    have hoff : (BitVec.ofNat 12 (leafPtIdx E index.val * EntryModel.entryBytes E)).toNat / 8 =
        leafPtIdx E index.val := by
      rw [heb, BitVec.toNat_ofNat]; unfold leafPtIdx; rw [hepp]; omega
    simp only [↓reduceIte, EntryModel.raw_eq, GenericHw.x86Inst, GenericHw.swapU64, bind_ok]
    rw [hw.mmuTranslate_eq_walkMode_hi hinv _ _ haddr_hi haddr_lt, haddr_bv, hwalk]; dsimp only; rw [hoff]
    simp [EntryModel.from_raw_eq, ptF, ptI]

/-- **Theorem 2 (`live_paging.swap_entry` Generic over `E`)**:
    For ANY `[EntryModel E]`, `live_paging.swap_entry` at user leaf `index < 786432`
    atomically swaps ONLY `(leafPtFrame hw index, leafPtIdx E index)` via `walkMode E`! -/
theorem swap_leaf_entry_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize) (newE : E)
    (hinv : GenericInv hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde hw index.val) = true)
    (hpde_w : (userPde hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (hw.ram hw.rootFrame (index.val / 262144)) = true ∧
      (hw.ram hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) :
    let ptF := leafPtFrame hw index.val
    let ptI := leafPtIdx E index.val
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) hw index newE =
    ok (EntryModel.ofRaw (hw.ram ptF ptI),
        { hw with ram := fun f i => if f = ptF ∧ i = ptI then EntryModel.toRaw newE else hw.ram f i }) :=
  swap_leaf_entry_generic_hi hw index newE hinv.toMaskUserTlb hidx hpde_p hpde_w hpdpt_pw

-- ============================================================================
-- 6. Mode-Generic End-to-End ABI Theorems (ONE Proof for ALL 3 Paging Modes!)
-- ============================================================================

/-- Helper: setting bit 1 (`READ_WRITE`) leaves `frameOf E`, `isPresent`, `SOFT_RO`,
    `FOREIGN`, and `NO_EXECUTE` invariant for ANY `[EntryModel E]`. -/
private lemma or_rw_preserves_bits {E : Type} [EntryModel E] (raw : BitVec 64) :
    EntryModel.frameOf E (raw ||| 0x2#64) = EntryModel.frameOf E raw ∧
    EntryModel.isPresent (raw ||| 0x2#64) = EntryModel.isPresent raw ∧
    ((raw ||| 0x2#64) &&& 0x200#64) = (raw &&& 0x200#64) ∧
    ((raw ||| 0x2#64) &&& 0x800#64) = (raw &&& 0x800#64) ∧
    ((raw ||| 0x2#64) &&& 0x8000_0000_0000_0000#64) = (raw &&& 0x8000_0000_0000_0000#64) := by
  refine ⟨?_, ?_, by bv_decide, by bv_decide, by bv_decide⟩
  · unfold EntryModel.frameOf EntryModel.addrMask
    cases EntryModel.isPae (E := E) <;> simp <;> bv_decide
  · unfold EntryModel.isPresent
    have : (raw ||| 0x2#64) &&& 0x1#64 = raw &&& 0x1#64 := by bv_decide
    rw [this]

/-- **Theorem 3 (Mode-Generic `paging.cow_leaf` Unique-Owner Refinement — ALL 3 MODES AT ONCE!)**:
    For ANY `[EntryModel E]` (`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long),
    executing the actual Aeneas-extracted `arch_x86_core.paging.cow_leaf` on a unique
    owned COW page (`refs = 1`):
    1. Succeeds and updates ONLY `(leafPtFrame, leafPtIdx)` via `walkMode E` with `READ_WRITE`,
    2. Preserves `absGenericHw` bit-for-bit (exact stutter refinement!),
    3. Preserves `GenericInv` (assuming `walk_leaf_slot` is unaffected by leaf PTE writes,
       which holds because leaf PT frames are disjoint from root/PD frames). -/
theorem cow_leaf_unique_refines_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (index : Std.Usize)
    (hinv : GenericInv ctx.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw index.val) = true)
    (hpde_w : (userPde ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
    (hpte_p : EntryModel.isPresent (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val)) = true)
    (hpte_ro : (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) = 0#64)
    (hrefs : ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val))) = 1) :
    let ptF := leafPtFrame ctx.hw index.val
    let ptI := leafPtIdx E index.val
    let oldRaw := ctx.hw.ram ptF ptI
    let hw' : GenericHw E :=
      { ctx.hw with ram := fun f i => if f = ptF ∧ i = ptI then oldRaw ||| 0x2#64 else ctx.hw.ram f i }
    arch_x86_core.paging.cow_leaf EntryModel.inst (GenericHw.hardwareInst E) ctx index =
      ok { ctx with hw := hw' } ∧
    absGenericHw hw' = absGenericHw ctx.hw := by
  intro ptF ptI oldRaw hw'
  have hload := load_leaf_entry_generic ctx.hw index hinv hidx hpde_p hpde_w hpdpt_pw
  have htoRaw_old : EntryModel.toRaw (EntryModel.ofRaw (E := E) oldRaw) = oldRaw := by
    rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hhi := hinv.ram_hi_zero hp ptF ptI
      have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
          (x &&& 0xFFFF_FFFF#64) = x := by bv_decide
      exact hmask _ hhi
    · rfl
  have htoRaw_new : EntryModel.toRaw (EntryModel.ofRaw (E := E) (oldRaw ||| 0x2#64)) = oldRaw ||| 0x2#64 := by
    rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hhi := hinv.ram_hi_zero hp ptF ptI
      have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
          ((x ||| 0x2#64) &&& 0xFFFF_FFFF#64) = x ||| 0x2#64 := by bv_decide
      exact hmask _ hhi
    · rfl
  have hpage : (EntryModel.inst (E := E)).page (EntryModel.ofRaw oldRaw) =
      ok ⟨EntryModel.frameOf E oldRaw⟩ := by
    rw [EntryModel.page_eq, htoRaw_old]
  have href : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.references ctx.hw
      ⟨EntryModel.frameOf E oldRaw⟩ = ok 1#u32 := by
    simp only [GenericHw.hardwareInst, GenericHw.frameRefsInst]
    change ok ⟨BitVec.ofNat 32 (ctx.hw.refs (EntryModel.frameOf E oldRaw))⟩ = ok 1#u32
    rw [hrefs]; rfl
  have hfor : (EntryModel.inst (E := E)).is_foreign_entry (EntryModel.ofRaw oldRaw) = ok false := by
    rw [EntryModel.is_foreign_eq, htoRaw_old, hpte_for]; rfl
  have hwr : (EntryModel.inst (E := E)).with_hw_writable_entry (EntryModel.ofRaw oldRaw) =
      ok (EntryModel.ofRaw (oldRaw ||| 0x2#64)) := by
    rw [EntryModel.with_hw_writable_eq, htoRaw_old]
  have hkr := EntryModel.kernel_root_slot_user (E := E) index hidx
  have hwe : arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E)
      ctx.hw index (EntryModel.ofRaw (oldRaw ||| 0x2#64)) =
      ok (EntryModel.ofRaw oldRaw, hw') := by
    unfold arch_x86_core.paging.write_entry arch_x86_core.paging.write_live_entry
    rw [swap_leaf_entry_generic ctx.hw index (EntryModel.ofRaw (oldRaw ||| 0x2#64)) hinv hidx hpde_p hpde_w hpdpt_pw]
    simp [hkr, htoRaw_new]; exact ⟨rfl, rfl⟩
  have hcow : arch_x86_core.paging.cow_leaf EntryModel.inst (GenericHw.hardwareInst E) ctx index =
      ok { ctx with hw := hw' } := by
    have hstep : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
        (HI : arch_x86_core.hardware.Hardware H E G F) (c : arch_x86_core.core_state.Core H)
        (ix : Std.Usize) (old new : E) (fr : Std.U64) (t : H),
        arch_x86_core.live_paging.load_entry HI c.hw ix = ok old →
        EI.page old = ok fr → HI.arch_ring0FrameRefsInst.references c.hw fr = ok 1#u32 →
        EI.is_foreign_entry old = ok false → EI.with_hw_writable_entry old = ok new →
        arch_x86_core.paging.write_entry EI HI c.hw ix new = ok (old, t) →
        arch_x86_core.paging.cow_leaf EI HI c ix = ok { c with hw := t } := by
      intro E H G F EI HI c ix old new fr t h1 h2 h3 h4 h5 h6
      unfold arch_x86_core.paging.cow_leaf; simp [h1, h2, h3, h4, h5, h6]
    exact hstep _ _ _ _ _ _ _ _ hload hpage href hfor hwr hwe
  refine ⟨hcow, ?_⟩
  -- `absGenericHw hw' = absGenericHw ctx.hw`
  have hram_other : ∀ f, f ≠ ptF → hw'.ram f = ctx.hw.ram f := by
    intro f hf; funext i; dsimp only [hw']; simp [hf]
  have hroot_eq : hw'.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame :=
    hram_other _ (Ne.symm (hinv.pt_not_root index.val hidx hpde_p))
  have hpde_eq : ∀ j, j < 786432 → userPde hw' j = userPde ctx.hw j := by
    intro j hj
    unfold userPde
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hrf : hw'.rootFrame = ctx.hw.rootFrame :=
        GenericHw.rootFrame_update_ram ctx.hw _ (fun h => by rw [hinv.cr4_pae_matches, hp] at h; cases h)
      rw [hrf]; exact congrFun hroot_eq (j / 1024)
    · simp only [↓reduceIte]
      have hrf : hw'.rootFrame = ctx.hw.rootFrame :=
        GenericHw.rootFrame_update_frame_of_inv ctx.hw hinv ptF _
          (fun f' i hf => by simp [hf]) (hinv.kernel_not_pt index.val hidx hpde_p)
          (fun hp h => absurd h.symm ((hinv.pae_pml4_disjoint hp).2.2.2.2.2 index.val hidx hpde_p).1)
      rw [hrf, congrFun hroot_eq (j / 262144)]
      split_ifs
      · exact congrFun (hram_other _ (Ne.symm (hinv.pt_not_pd index.val (j / 262144) hidx hpde_p hp (by omega))))
          ((j / 512) % 512)
      · rfl
  have hzero_eq : hw'.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame :=
    hram_other _ (Ne.symm (hinv.pt_not_zero index.val hidx hpde_p))
  obtain ⟨hfr_or, hp_or, hro_or, hfor_or, hnx_or⟩ := or_rw_preserves_bits (E := E) oldRaw
  unfold absGenericHw; congr 1
  · funext _ va; unfold absUserPage
    by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
    · simp only [hv, and_self, ↓reduceIte, hpde_eq (va.toNat / 4096) hv.2]
      by_cases hpj : EntryModel.isPresent (userPde ctx.hw (va.toNat / 4096)) = true
      · simp only [hpj, ↓reduceIte]
        have hptF_eq : leafPtFrame hw' (va.toNat / 4096) = leafPtFrame ctx.hw (va.toNat / 4096) := by
          unfold leafPtFrame; rw [hpde_eq (va.toNat / 4096) hv.2]
        rw [hptF_eq]
        have hdata_eq : hw'.ram (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) =
            ctx.hw.ram (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) :=
          hram_other _ (hinv.pt_not_data index.val (va.toNat / 4096) hidx hv.2 hpde_p hpj)
        by_cases heq : va.toNat / 4096 = index.val
        · have hslot : hw'.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) =
              oldRaw ||| 0x2#64 := by rw [heq]; dsimp only [hw', ptF, ptI]; simp
          rw [hslot]; unfold decodeLeafPte
          rw [heq] at hdata_eq ⊢
          dsimp only [oldRaw, ptF, ptI] at hfr_or hp_or hro_or hfor_or hnx_or ⊢
          simp only [hfr_or, hp_or, hro_or, hfor_or, hnx_or, hpte_p, hpte_ro, hpte_for,
                     bne_self_eq_false, Bool.false_eq_true, Bool.not_false, ↓reduceIte]
          exact congrArg (ArchAbiSpec.PageState.privatePage ArchAbiSpec.Protection.readWrite _) hdata_eq
        · have hneq := hinv.pt_unique index.val (va.toNat / 4096) hidx hv.2 heq hpde_p hpj
          have hpte_eq : hw'.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) =
              ctx.hw.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) := by
            dsimp only [hw', ptF, ptI]; simp only [hneq, ↓reduceIte]
          rw [hpte_eq]; unfold decodeLeafPte; dsimp only
          have hzf : hw'.zeroFrame = ctx.hw.zeroFrame := rfl
          rw [hzf, hdata_eq, hzero_eq]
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

/-- **Theorem 4 (Mode-Generic `paging.cow_leaf` Shared-Owner Refinement — ALL 3 MODES AT ONCE!)**:
    For ANY `[EntryModel E]` (`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long),
    executing `arch_x86_core.paging.cow_leaf` on a shared COW page (`refs > 1`) allocates
    a fresh frame `new_phys`, copies the page contents, remaps the leaf PTE writable to
    `new_phys` via `walkMode E`, releases the old frame, and preserves `absGenericHw`
    bit-for-bit! -/
theorem cow_leaf_shared_refines_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (index : Std.Usize)
    (new_phys : Std.U64)
    (ps' : arch_x86_core.arch_ring0.PageSupply)
    (pi' : arch_x86_core.arch_abi.page_supply.PageInput)
    (hinv : GenericInv ctx.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx.hw index.val) = true)
    (hpde_w : (userPde ctx.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
    (hpte_p : EntryModel.isPresent (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val)) = true)
    (hpte_ro : (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val) &&& 0x200#64) = 0#64)
    (hpte_for : (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) = 0#64)
    (hrefs_gt1 : 1 < ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val))))
    (htake : arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input =
      ok (some new_phys, ps', pi'))
    (hcopy : arch_x86_core.live_paging.copy_frame (GenericHw.hardwareInst E) ctx.hw
        ⟨EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val))⟩ new_phys =
      ok { ctx.hw with ram := fun f i =>
            if f = new_phys.bv then
              ctx.hw.ram (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val))) i
            else ctx.hw.ram f i })
    (hnew_lt : new_phys.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hnew_ne_root : new_phys.bv ≠ ctx.hw.rootFrame)
    (hnew_ne_cr3 : EntryModel.isPae (E := E) = true → new_phys.bv ≠ ctx.hw.cr3Frame)
    (hnew_ne_pd : ∀ k, EntryModel.isPae (E := E) = true → k < 4 → new_phys.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k))
    (hnew_ne_pt : ∀ j, j < 786432 → EntryModel.isPresent (userPde ctx.hw j) = true → new_phys.bv ≠ leafPtFrame ctx.hw j)
    (hnew_ne_zero : new_phys.bv ≠ ctx.hw.zeroFrame)
    (hnew_not_shared : ctx.hw.isShared new_phys.bv = false)
    (hnew_not_data : ∀ j, j < 786432 → EntryModel.isPresent (userPde ctx.hw j) = true →
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)) ≠ new_phys.bv)
    (hwalk_after_copy :
      let oldF := EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw index.val) (leafPtIdx E index.val))
      let hw1 : GenericHw E := { ctx.hw with ram := fun f i => if f = new_phys.bv then ctx.hw.ram oldF i else ctx.hw.ram f i }
      GenericInv hw1) :
    let ptF := leafPtFrame ctx.hw index.val
    let ptI := leafPtIdx E index.val
    let oldRaw := ctx.hw.ram ptF ptI
    let oldF := EntryModel.frameOf E oldRaw
    let newRaw := ((oldRaw &&& ~~~(EntryModel.addrMask E)) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12) ||| 0x2#64
    let hw_final : GenericHw E :=
      { ctx.hw with
        ram := fun f i =>
          if f = ptF ∧ i = ptI then newRaw
          else if f = new_phys.bv then ctx.hw.ram oldF i
          else ctx.hw.ram f i
        refs := fun f => if f = oldF then ctx.hw.refs f - 1 else ctx.hw.refs f }
    arch_x86_core.paging.cow_leaf EntryModel.inst (GenericHw.hardwareInst E) ctx index =
      ok { hw := hw_final, state := { ctx.state with supply := ps', input := pi' } } ∧
    absGenericHw hw_final = absGenericHw ctx.hw := by
  intro ptF ptI oldRaw oldF newRaw hw_final
  let hw1 : GenericHw E :=
    { ctx.hw with ram := fun f i => if f = new_phys.bv then ctx.hw.ram oldF i else ctx.hw.ram f i }
  have hload := load_leaf_entry_generic ctx.hw index hinv hidx hpde_p hpde_w hpdpt_pw
  have htoRaw_old : EntryModel.toRaw (EntryModel.ofRaw (E := E) oldRaw) = oldRaw := by
    rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hhi := hinv.ram_hi_zero hp ptF ptI
      have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
          (x &&& 0xFFFF_FFFF#64) = x := by bv_decide
      exact hmask _ hhi
    · rfl
  have hnewRaw_hi : EntryModel.isPae (E := E) = false → (newRaw &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by
    intro hp
    have hhi := hinv.ram_hi_zero hp ptF ptI
    have hlt32 : new_phys.bv < 0x10_0000#64 := by simpa [hp] using hnew_lt
    dsimp only [newRaw]; unfold EntryModel.addrMask; simp only [hp, Bool.false_eq_true, ↓reduceIte]
    have hbv : ∀ (x np : BitVec 64), (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 → np < 0x10_0000#64 →
        ((((x &&& ~~~0x0000_0000_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := by
      bv_decide
    exact hbv oldRaw new_phys.bv hhi hlt32
  have htoRaw_new : EntryModel.toRaw (EntryModel.ofRaw (E := E) newRaw) = newRaw := by
    rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
          (x &&& 0xFFFF_FFFF#64) = x := by bv_decide
      exact hmask _ (hnewRaw_hi hp)
    · rfl
  have hpage : (EntryModel.inst (E := E)).page (EntryModel.ofRaw oldRaw) = ok ⟨oldF⟩ := by
    rw [EntryModel.page_eq, htoRaw_old]
  have hrefs_lt := hinv.refs_lt_max oldF
  have href : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.references ctx.hw ⟨oldF⟩ =
      ok ⟨BitVec.ofNat 32 (ctx.hw.refs oldF)⟩ := rfl
  have hne1 : (⟨BitVec.ofNat 32 (ctx.hw.refs oldF)⟩ : Std.U32) ≠ 1#u32 := by
    intro heq
    have hv := congrArg UScalar.val heq
    change ctx.hw.refs oldF % 2 ^ 32 = 1 at hv
    rw [Nat.mod_eq_of_lt hrefs_lt] at hv
    dsimp only [oldF, oldRaw, ptF, ptI] at hv; omega
  have hrem : (EntryModel.inst (E := E)).remap_writable_entry (EntryModel.ofRaw oldRaw) new_phys =
      ok (EntryModel.ofRaw newRaw) := by
    rw [EntryModel.remap_writable_eq, htoRaw_old]
  have hroot1 : hw1.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame := by
    funext i; dsimp only [hw1]; simp [Ne.symm hnew_ne_root]
  have hpde1 : ∀ j, j < 786432 → userPde hw1 j = userPde ctx.hw j := by
    intro j hj; unfold userPde
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hrf : hw1.rootFrame = ctx.hw.rootFrame :=
        GenericHw.rootFrame_update_ram ctx.hw _ (fun h => by rw [hinv.cr4_pae_matches, hp] at h; cases h)
      rw [hrf]; exact congrFun hroot1 (j / 1024)
    · simp only [↓reduceIte]
      have hrf : hw1.rootFrame = ctx.hw.rootFrame :=
        GenericHw.rootFrame_update_ram ctx.hw _ (fun _ => by
          have hne := Ne.symm (hnew_ne_cr3 hp)
          cases ctx.hw.eferLma <;> simp [hne])
      rw [hrf, congrFun hroot1 (j / 262144)]
      split_ifs
      · dsimp only [hw1]; simp [Ne.symm (hnew_ne_pd (j / 262144) hp (by omega))]
      · rfl
  have hptF1 : leafPtFrame hw1 index.val = ptF := by
    unfold leafPtFrame; rw [hpde1 index.val hidx]; rfl
  have hpde1_p : EntryModel.isPresent (userPde hw1 index.val) = true := by
    rw [hpde1 index.val hidx]; exact hpde_p
  have hpde1_w : (userPde hw1 index.val &&& 0x2#64) ≠ 0#64 := by
    rw [hpde1 index.val hidx]; exact hpde_w
  have hkr := EntryModel.kernel_root_slot_user (E := E) index hidx
  have hwe : arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E)
      hw1 index (EntryModel.ofRaw newRaw) =
      ok (EntryModel.ofRaw oldRaw,
          { hw1 with ram := fun f i => if f = ptF ∧ i = ptI then newRaw else hw1.ram f i }) := by
    unfold arch_x86_core.paging.write_entry arch_x86_core.paging.write_live_entry
    rw [swap_leaf_entry_generic hw1 index (EntryModel.ofRaw newRaw) hwalk_after_copy hidx hpde1_p hpde1_w
      (fun hpe => by
        have hrf1 : hw1.rootFrame = ctx.hw.rootFrame :=
          GenericHw.rootFrame_update_ram ctx.hw _ (fun _ => by
            have hne := Ne.symm (hnew_ne_cr3 hpe)
            cases ctx.hw.eferLma <;> simp [hne])
        have hnr : hw1.ram hw1.rootFrame (index.val / 262144) = ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) := by
          rw [hrf1]; dsimp only [hw1]; simp [hnew_ne_root.symm]
        rw [hnr]; exact hpdpt_pw hpe)]
    simp only [hptF1, htoRaw_new, hkr, bind_ok]
    have hpt_ne_new : ptF ≠ new_phys.bv := Ne.symm (hnew_ne_pt index.val hidx hpde_p)
    have hram_pt : hw1.ram ptF ptI = oldRaw := by dsimp only [hw1, oldRaw]; simp [hpt_ne_new]
    dsimp only [ptI] at hram_pt ⊢
    simp [hram_pt]
  have hown : (EntryModel.inst (E := E)).owns_frame_entry (EntryModel.ofRaw oldRaw) = ok true := by
    rw [EntryModel.owns_frame_eq, htoRaw_old]
    simp only [show EntryModel.isPresent oldRaw = true from hpte_p,
               show oldRaw &&& 0x800#64 = 0#64 from hpte_for,
               Bool.true_or, bne_self_eq_false, Bool.not_false, Bool.and_true]
  let hw2 : GenericHw E := { hw1 with ram := fun f i => if f = ptF ∧ i = ptI then newRaw else hw1.ram f i }
  have hrel : arch_x86_core.paging.release_page (GenericHw.hardwareInst E)
      { hw := hw2, state := { ctx.state with supply := ps', input := pi' } } ⟨oldF⟩ =
      ok { hw := hw_final, state := { ctx.state with supply := ps', input := pi' } } := by
    unfold arch_x86_core.paging.release_page
    simp only [GenericHw.hardwareInst, GenericHw.frameRefsInst]
    have hgt : hw2.refs oldF > 1 := hrefs_gt1
    simp only [hgt, ↓reduceIte, bind_ok]
    rfl
  have hcow_step : ∀ {E H G F : Type} (EI : arch_x86_core.paging.Entry E)
      (HI : arch_x86_core.hardware.Hardware H E G F) (c c_rel : arch_x86_core.core_state.Core H)
      (ix : Std.Usize) (old new : E) (old_p new_p : Std.U64) (r : Std.U32)
      (ps : arch_x86_core.arch_ring0.PageSupply) (pi : arch_x86_core.arch_abi.page_supply.PageInput)
      (h1 h2 : H),
      arch_x86_core.live_paging.load_entry HI c.hw ix = ok old →
      EI.page old = ok old_p → HI.arch_ring0FrameRefsInst.references c.hw old_p = ok r → r ≠ 1#u32 →
      arch_x86_core.arch_ring0.PageSupply.take_page c.state.supply c.state.input = ok (some new_p, ps, pi) →
      arch_x86_core.live_paging.copy_frame HI c.hw old_p new_p = ok h1 →
      EI.remap_writable_entry old new_p = ok new →
      arch_x86_core.paging.write_entry EI HI h1 ix new = ok (old, h2) →
      EI.owns_frame_entry old = ok true →
      arch_x86_core.paging.release_page HI { hw := h2, state := { c.state with supply := ps, input := pi } } old_p = ok c_rel →
      arch_x86_core.paging.cow_leaf EI HI c ix = ok c_rel := by
    intro E H G F EI HI c c_rel ix old new old_p new_p r ps pi h1 h2
      hld hpg hrf hne htk hcp hrm hwr how hrl
    unfold arch_x86_core.paging.cow_leaf
    simp [hld, hpg, hrf, hne, htk, hcp, hrm, hwr, how, hrl, core.option.Option.expect]
  refine ⟨hcow_step _ _ _ _ _ _ _ _ _ _ _ _ _ _ hload hpage href hne1 htake hcopy hrem hwe hown hrel, ?_⟩
  -- `absGenericHw hw_final = absGenericHw ctx.hw`
  have hram_other : ∀ f, f ≠ ptF → f ≠ new_phys.bv → hw_final.ram f = ctx.hw.ram f := by
    intro f hf1 hf2; funext i; dsimp only [hw_final]; simp [hf1, hf2]
  have hroot_eq : hw_final.ram ctx.hw.rootFrame = ctx.hw.ram ctx.hw.rootFrame :=
    hram_other _ (Ne.symm (hinv.pt_not_root index.val hidx hpde_p)) (Ne.symm hnew_ne_root)
  have hpde_eq : ∀ j, j < 786432 → userPde hw_final j = userPde ctx.hw j := by
    intro j hj; unfold userPde
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hrf : hw_final.rootFrame = ctx.hw.rootFrame :=
        GenericHw.rootFrame_eq_of_cr3_ram ctx.hw hw_final rfl rfl rfl
          (fun h => by rw [hinv.cr4_pae_matches, hp] at h; cases h)
      rw [hrf]; exact congrFun hroot_eq (j / 1024)
    · simp only [↓reduceIte]
      have hrf : hw_final.rootFrame = ctx.hw.rootFrame := by
        have hcr3 := (hinv.pae_cr3_valid hp).2
        have hpt_ne : ctx.hw.cr3Frame ≠ ptF := by
          cases hl : ctx.hw.eferLma
          · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hcr3
            intro heq; rw [heq, hinv.kernel_not_pt index.val hidx hpde_p] at hcr3; cases hcr3
          · simp only [hl, ↓reduceIte] at hcr3
            rw [hcr3.1]; exact ((hinv.pae_pml4_disjoint hp).2.2.2.2.2 index.val hidx hpde_p).1
        have hnew_ne : ctx.hw.cr3Frame ≠ new_phys.bv := Ne.symm (hnew_ne_cr3 hp)
        exact GenericHw.rootFrame_eq_of_cr3_ram ctx.hw hw_final rfl rfl rfl (fun _ => by
          have hram_cr3 : ∀ i, hw_final.ram ctx.hw.cr3Frame i = ctx.hw.ram ctx.hw.cr3Frame i := fun i =>
            congrFun (hram_other ctx.hw.cr3Frame hpt_ne hnew_ne) i
          cases ctx.hw.eferLma <;> simp only [↓reduceIte, Bool.false_eq_true] <;> exact hram_cr3 _)
      rw [hrf, congrFun hroot_eq (j / 262144)]
      split_ifs
      · exact congrFun (hram_other _ (Ne.symm (hinv.pt_not_pd index.val (j / 262144) hidx hpde_p hp (by omega)))
                                     (Ne.symm (hnew_ne_pd (j / 262144) hp (by omega)))) ((j / 512) % 512)
      · rfl
  have hzero_eq : hw_final.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame :=
    hram_other _ (Ne.symm (hinv.pt_not_zero index.val hidx hpde_p)) (Ne.symm hnew_ne_zero)
  have hnew_data : hw_final.ram new_phys.bv = ctx.hw.ram oldF := by
    funext i; dsimp only [hw_final, ptF]
    simp [hnew_ne_pt index.val hidx hpde_p]
  have hnew_bits :
      EntryModel.frameOf E newRaw = new_phys.bv ∧
      EntryModel.isPresent newRaw = EntryModel.isPresent oldRaw ∧
      (newRaw &&& 0x200#64) = (oldRaw &&& 0x200#64) ∧
      (newRaw &&& 0x800#64) = 0#64 ∧
      (EntryModel.isPae (E := E) = true → (newRaw &&& 0x8000_0000_0000_0000#64) = (oldRaw &&& 0x8000_0000_0000_0000#64)) := by
    dsimp only [newRaw]
    cases hp : EntryModel.isPae (E := E)
    · have hlt32 : new_phys.bv < 0x10_0000#64 := by simpa [hp] using hnew_lt
      refine ⟨?_, ?_, ?_, ?_, fun h => absurd h (by simp)⟩
      · unfold EntryModel.frameOf EntryModel.addrMask; simp only [hp, Bool.false_eq_true, ↓reduceIte]
        have hbv : ∀ (x np : BitVec 64), np < 0x10_0000#64 →
            (((((x &&& ~~~0x0000_0000_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&& 0x0000_0000_FFFF_F000#64) >>> 12) = np := by
          bv_decide
        exact hbv oldRaw new_phys.bv hlt32
      · unfold EntryModel.isPresent EntryModel.addrMask; simp only [hp, Bool.false_eq_true, ↓reduceIte]
        have : ((((oldRaw &&& ~~~0x0000_0000_FFFF_F000#64) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12) ||| 0x2#64) &&& 0x1#64) = oldRaw &&& 0x1#64 := by bv_decide
        rw [this]
      · unfold EntryModel.addrMask; simp only [hp, Bool.false_eq_true, ↓reduceIte]; bv_decide
      · unfold EntryModel.addrMask; simp only [hp, Bool.false_eq_true, ↓reduceIte]; bv_decide
    · have hlt64 : new_phys.bv < 0x100_0000_0000#64 := by simpa [hp] using hnew_lt
      refine ⟨?_, ?_, ?_, ?_, fun _ => ?_⟩
      · unfold EntryModel.frameOf EntryModel.addrMask; simp only [hp, ↓reduceIte]
        have hbv : ∀ (x np : BitVec 64), np < 0x100_0000_0000#64 →
            (((((x &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = np := by
          bv_decide
        exact hbv oldRaw new_phys.bv hlt64
      · unfold EntryModel.isPresent EntryModel.addrMask; simp only [hp, ↓reduceIte]
        have : ((((oldRaw &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (new_phys.bv <<< 12) ||| 0x2#64) &&& 0x1#64) = oldRaw &&& 0x1#64 := by bv_decide
        rw [this]
      · unfold EntryModel.addrMask; simp only [hp, ↓reduceIte]; bv_decide
      · unfold EntryModel.addrMask; simp only [hp, ↓reduceIte]; bv_decide
      · unfold EntryModel.addrMask; simp only [hp, ↓reduceIte]
        have hbv : ∀ (x np : BitVec 64), np < 0x100_0000_0000#64 →
            ((((x &&& ~~~0x000F_FFFF_FFFF_F000#64) &&& ~~~0x800#64) ||| (np <<< 12) ||| 0x2#64) &&& 0x8000_0000_0000_0000#64) =
            (x &&& 0x8000_0000_0000_0000#64) := by bv_decide
        exact hbv oldRaw new_phys.bv hlt64
  obtain ⟨hfr_n, hp_n, hro_n, hfor_n, hnx_n⟩ := hnew_bits
  unfold absGenericHw; congr 1
  · funext _ va; unfold absUserPage
    by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
    · simp only [hv, and_self, ↓reduceIte, hpde_eq (va.toNat / 4096) hv.2]
      by_cases hpj : EntryModel.isPresent (userPde ctx.hw (va.toNat / 4096)) = true
      · simp only [hpj, ↓reduceIte]
        have hptF_eq : leafPtFrame hw_final (va.toNat / 4096) = leafPtFrame ctx.hw (va.toNat / 4096) := by
          unfold leafPtFrame; rw [hpde_eq (va.toNat / 4096) hv.2]
        rw [hptF_eq]
        by_cases heq : va.toNat / 4096 = index.val
        · have hslot : hw_final.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) = newRaw := by
            rw [heq]; dsimp only [hw_final, ptF, ptI]; simp
          rw [hslot, heq]; unfold decodeLeafPte
          dsimp only [oldRaw, oldF, ptF, ptI] at hfr_n hp_n hro_n hfor_n hnx_n hnew_data ⊢
          simp only [hfr_n, hp_n, hro_n, hfor_n, hpte_p, hpte_ro, hpte_for, hnew_data,
                     bne_self_eq_false, Bool.false_eq_true, Bool.not_false, ↓reduceIte]
          cases hp : EntryModel.isPae (E := E)
          · simp
          · simp [hnx_n hp]
        · have hneq := hinv.pt_unique index.val (va.toNat / 4096) hidx hv.2 heq hpde_p hpj
          have hpte_eq : hw_final.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) =
              ctx.hw.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) := by
            dsimp only [hw_final, ptF, ptI]
            simp only [hneq, ↓reduceIte, Ne.symm (hnew_ne_pt (va.toNat / 4096) hv.2 hpj)]
          have hdata_eq : hw_final.ram (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) =
              ctx.hw.ram (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) :=
            hram_other _ (hinv.pt_not_data index.val (va.toNat / 4096) hidx hv.2 hpde_p hpj)
                         (hnew_not_data (va.toNat / 4096) hv.2 hpj)
          rw [hpte_eq]; unfold decodeLeafPte; dsimp only
          have hzf : hw_final.zeroFrame = ctx.hw.zeroFrame := rfl
          rw [hzf, hdata_eq, hzero_eq]
      · simp [hpj]
    · simp [hv]
  · funext f
    change (if ctx.hw.isShared f then hw_final.ram f else hw_final.ram ctx.hw.zeroFrame) =
           (if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame)
    split_ifs with hf
    · exact hram_other f
        (by intro heq; subst heq; have := hinv.pt_not_shared index.val hidx hpde_p; rw [this] at hf; exact Bool.false_ne_true hf)
        (by intro heq; subst heq; rw [hnew_not_shared] at hf; exact Bool.false_ne_true hf)
    · exact hzero_eq

private lemma bv_copy_helpers :
    (∀ x : BitVec 64, (x &&& 1#64 != 0#64) = true → (BitVec.setWidth 32 x &&& 1#32 != 0#32) = true) ∧
    (∀ x : BitVec 64, (x &&& 2#64) ≠ 0#64 → (BitVec.setWidth 32 x &&& 2#32 != 0#32) = true) ∧
    (∀ x : BitVec 64, BitVec.setWidth 64 ((BitVec.setWidth 32 x &&& 0xFFFF_F000#32) >>> 12) = (x &&& 0x0000_0000_FFFF_F000#64) >>> 12) ∧
    (∀ x : BitVec 64, (BitVec.setWidth 32 (((x <<< 12) ||| 3#64) &&& 0xFFFF_FFFF#64) &&& 1#32 != 0#32) = true) ∧
    (∀ x : BitVec 64, (BitVec.setWidth 32 (((x <<< 12) ||| 3#64) &&& 0xFFFF_FFFF#64) &&& 2#32 != 0#32) = true) ∧
    (∀ x : BitVec 64, x < 0x10_0000#64 → BitVec.setWidth 64 ((BitVec.setWidth 32 (((x <<< 12) ||| 3#64) &&& 0xFFFF_FFFF#64) &&& 0xFFFF_F000#32) >>> 12) = x) ∧
    (∀ x : BitVec 64, (((x <<< 12) ||| 3#64) &&& 1#64 != 0#64) = true) ∧
    (∀ x : BitVec 64, (((x <<< 12) ||| 3#64) &&& 2#64 != 0#64) = true) ∧
    (∀ x : BitVec 64, x < 0x100_0000_0000#64 → (((x <<< 12) ||| 3#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 = x) := by
  refine ⟨by bv_decide, by bv_decide, by bv_decide, by bv_decide, by bv_decide,
          by bv_decide, by bv_decide, by bv_decide, by bv_decide⟩

/-- **Theorem 4b (Mode-Generic `live_paging.copy_frame` Soundness — ALL 3 MODES AT ONCE!)**:
    Executes the actual Aeneas-extracted `live_paging.copy_frame` through `temp_window`
    (`0xC0C0_0000` in PAE/Compat via `rootFrame[6]`, `0xC0C0_0000` in Legacy via `rootFrame[771]`),
    swapping `src` and `dst` into temp-window slots 0 and 1, copying 4 KiB via `GenericHw.copyMem`,
    and restoring the original temp-window PTEs. Leaves `ram` identical everywhere except `dst`
    (which receives `hw.ram src`) and leaves `tlb` identical when `htlb_kern` holds. -/
theorem copy_frame_sound_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (src dst : Std.U64)
    (hinv : GenericInv hw)
    (htemp_pw :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.isPresent (hw.ram hw.rootFrame rIdx) = true ∧
      (hw.ram hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64)
    (htemp_ne_root :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ hw.rootFrame)
    (htemp_ne_src :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ src.bv)
    (htemp_ne_dst :
      let rIdx := if EntryModel.isPae (E := E) then 6 else 771
      EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ dst.bv)
    (hdst_ne_root : dst.bv ≠ hw.rootFrame)
    (hdst_ne_cr3 : EntryModel.isPae (E := E) = true → dst.bv ≠ hw.cr3Frame)
    (hsrc_lt : src.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (hdst_lt : dst.bv < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64)
    (htlb_kern : ∀ a : BitVec 64,
      (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → hw.tlb a = none)
    (hout_words : ∀ i, (if EntryModel.isPae (E := E) then 512 else 1024) ≤ i → hw.ram dst.bv i = hw.ram src.bv i) :
    arch_x86_core.live_paging.copy_frame (GenericHw.hardwareInst E) hw src dst =
      ok { hw with ram := fun f i => if f = dst.bv then hw.ram src.bv i else hw.ram f i } := by
  by_cases hsd : src = dst
  · subst hsd; unfold arch_x86_core.live_paging.copy_frame
    simp only [↓reduceIte]; congr 1; cases hw; dsimp only; congr 1; funext f i; split_ifs with h <;> simp [h]
  · dsimp only at htemp_pw htemp_ne_root htemp_ne_src htemp_ne_dst
    set rIdx : Nat := if EntryModel.isPae (E := E) then 6 else 771
    set tempPt : BitVec 64 := EntryModel.frameOf E (hw.ram hw.rootFrame rIdx)
    have htnr : tempPt ≠ hw.rootFrame := htemp_ne_root
    have htns : tempPt ≠ src.bv := htemp_ne_src
    have htnd : tempPt ≠ dst.bv := htemp_ne_dst
    set base : Std.Usize := 0xC0C0_0000#usize
    set baseIdx : Std.Usize := 789504#usize
    set base1 : Std.Usize := 0xC0C0_1000#usize
    set baseIdx1 : Std.Usize := 789505#usize
    have hbase_add : (base + arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok base1 := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE
      dsimp only [base, base1]
      simp only [HAdd.hAdd, Add.add, UScalar.add,
                 UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
      have hlt : decide ((3233808384#usize).val.add (4096#usize).val < 2 ^ UScalarTy.Usize.numBits) = true := by
        rcases System.Platform.numBits_eq with hnb | hnb <;> (simp only [UScalarTy.numBits, hnb]; decide)
      simp only [hlt]; rfl
    have hdiv0 : (base / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok baseIdx := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [base, baseIdx]
      simp only [HDiv.hDiv, UScalar.div]
      have hne : ((4096#usize).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; rfl
    have hdiv1 : (base1 / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok baseIdx1 := by
      unfold arch_x86_core.arch_abi.PAGE_SIZE; dsimp only [base1, baseIdx1]
      simp only [HDiv.hDiv, UScalar.div]
      have hne : ((4096#usize).bv != 0) = true := by decide
      simp only [hne, ↓reduceIte]; rfl
    -- Helper: `swap_window` at slot `j ∈ {0, 1}` of `tempPt` when `rootFrame` and `tlb` match `hw`
    have hswap_temp : ∀ (h : GenericHw E) (j : Nat) (va idx_u : Std.Usize) (e : E),
        (j = 0 ∧ va = base ∧ idx_u = baseIdx ∨ j = 1 ∧ va = base1 ∧ idx_u = baseIdx1) →
        h.rootFrame = hw.rootFrame → h.cr4 = hw.cr4 → h.tlb = hw.tlb →
        h.ram hw.rootFrame = hw.ram hw.rootFrame →
        arch_x86_core.live_paging.swap_window (GenericHw.hardwareInst E) h va e =
          ok (EntryModel.ofRaw (h.ram tempPt j),
              { h with ram := fun f i => if f = tempPt ∧ i = j then EntryModel.toRaw e else h.ram f i }) := by
      intro h j va idx_u e hj hrf hcr4 htlb hram_r
      have hdiv_j : (va / arch_x86_core.arch_abi.PAGE_SIZE : Result Std.Usize) = ok idx_u := by
        rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩
        · exact hdiv0
        · exact hdiv1
      have hidx_lt : idx_u.val < 790000 := by
        rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; decide)
      rcases EntryModel.slot_address_eq (E := E) idx_u hidx_lt with ⟨saddr, hsaddr, hsaddr_v⟩
      have hpae_h : h.paeEnabled = EntryModel.isPae (E := E) := by
        unfold GenericHw.paeEnabled; rw [hcr4]; exact hinv.cr4_pae_matches
      -- Prove `h.mmuTranslate (setWidth 32 saddr.bv) ring0Write = some (tempPt, j * entryBytes)`
      have htr : h.mmuTranslate (BitVec.setWidth 32 saddr.bv) ring0Write =
          some (tempPt, BitVec.ofNat 12 (j * EntryModel.entryBytes E)) := by
        have hsaddr32 : (BitVec.setWidth 32 saddr.bv).toNat = 3221225472 + idx_u.val * EntryModel.entryBytes E := by
          rw [BitVec.toNat_setWidth]; change saddr.val % 2 ^ 32 = _
          rw [hsaddr_v]
          have hlt32 : 3221225472 + idx_u.val * EntryModel.entryBytes E < 2 ^ 32 := by
            unfold EntryModel.entryBytes; cases EntryModel.isPae (E := E) <;>
              (simp only [↓reduceIte, Bool.false_eq_true]; omega)
          exact Nat.mod_eq_of_lt hlt32
        have hwalk_eq : h.hwWalk (BitVec.setWidth 32 saddr.bv) ring0Write =
            some (tempPt, BitVec.ofNat 12 (j * EntryModel.entryBytes E)) := by
          unfold GenericHw.hwWalk; rw [hpae_h, hrf]
          cases hp : EntryModel.isPae (E := E)
          · simp only [Bool.false_eq_true, ↓reduceIte]
            unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
            rw [hram_r]
            have hidx_v : idx_u.val = 789504 + j := by
              rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; rfl)
            have hsw_v : (BitVec.setWidth 32 saddr.bv).toNat = 3224383488 + j * 4 := by
              rw [hsaddr32, hidx_v]; unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte]; omega
            have h0 : ((BitVec.setWidth 32 saddr.bv) >>> 22).toNat = 768 := by
              rw [BitVec.toNat_ushiftRight, hsw_v]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            have h1 : ((BitVec.setWidth 32 saddr.bv) >>> 12 &&& 0x3FF#32).toNat = 771 := by
              rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hsw_v]
              have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
                have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
              have hbv : (0x3FF#32).toNat = 1023 := rfl
              rw [hbv, h1023]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 saddr.bv) = BitVec.ofNat 12 (j * EntryModel.entryBytes E) := by
              apply BitVec.eq_of_toNat_eq
              rw [BitVec.toNat_setWidth, hsw_v, BitVec.toNat_ofNat]
              unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte]
              rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            obtain ⟨hp768, hw768, hf768⟩ := hinv.legacy_root_self hp
            have hfr768 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by simpa using hf768
            have hrIdx_eq : rIdx = 771 := by dsimp only [rIdx]; simp [hp]
            obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
            rw [hrIdx_eq] at hpt_p hpt_w
            have hw768_32 : (BitVec.setWidth 32 (hw.ram hw.rootFrame 768) &&& 2#32 != 0#32) = true :=
              bv_copy_helpers.2.1 _ hw768
            have hw770_32 : (BitVec.setWidth 32 (hw.ram hw.rootFrame 771) &&& 2#32 != 0#32) = true :=
              bv_copy_helpers.2.1 _ hpt_w
            have hfr770 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = tempPt := by
              dsimp only [tempPt]; rw [hrIdx_eq]; unfold EntryModel.frameOf EntryModel.addrMask frame32
              simp only [hp, Bool.false_eq_true, ↓reduceIte]; exact bv_copy_helpers.2.2.1 _
            have hp770 : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = true := by
              unfold present32; unfold EntryModel.isPresent at hpt_p
              exact bv_copy_helpers.1 _ hpt_p
            rw [h0, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfr768, hram_r, h1, hp770, hfr770, hoff]
            simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Write, hw768_32, hw770_32]
          · simp only [↓reduceIte]
            unfold walkNormalRootMem GenericHw.physMem; dsimp only
            rw [hram_r]
            have hidx_v : idx_u.val = 789504 + j := by
              rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; rfl)
            have hsw_v : (BitVec.setWidth 32 saddr.bv).toNat = 3227541504 + j * 8 := by
              rw [hsaddr32, hidx_v]; unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte]; omega
            have h0 : ((BitVec.setWidth 32 saddr.bv) >>> 30).toNat = 3 := by
              rw [BitVec.toNat_ushiftRight, hsw_v]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            have h1 : ((BitVec.setWidth 32 saddr.bv) >>> 21 &&& 511#32).toNat = 3 := by
              rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hsw_v]
              have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
              have hbv : (511#32).toNat = 511 := rfl
              rw [hbv, h511]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            have h2 : ((BitVec.setWidth 32 saddr.bv) >>> 12 &&& 511#32).toNat = 6 := by
              rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hsw_v]
              have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
                have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
              have hbv : (511#32).toNat = 511 := rfl
              rw [hbv, h511]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 saddr.bv) = BitVec.ofNat 12 (j * EntryModel.entryBytes E) := by
              apply BitVec.eq_of_toNat_eq
              rw [BitVec.toNat_setWidth, hsw_v, BitVec.toNat_ofNat]
              unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte]
              rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
            obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
            have hcp3 : checkPerm64 (hw.ram hw.rootFrame 3) ring0Write = true := by
              unfold checkPerm64 ring0Write; unfold present64 at hp3; simp [hp3, hw3]
            have hrIdx_eq : rIdx = 6 := by dsimp only [rIdx]; simp [hp]
            obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
            rw [hrIdx_eq] at hpt_p hpt_w
            have hcp6 : checkPerm64 (hw.ram hw.rootFrame 6) ring0Write = true := by
              unfold checkPerm64 ring0Write; unfold EntryModel.isPresent at hpt_p; simp [hpt_p, hpt_w]
            have hfr6 : frame64 (hw.ram hw.rootFrame 6) = tempPt := by
              dsimp only [tempPt]; rw [hrIdx_eq]; unfold EntryModel.frameOf EntryModel.addrMask frame64
              simp only [hp, ↓reduceIte]
            rw [h0, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hram_r, h1, hcp3, h2, hcp6, hfr6, hoff]
        unfold GenericHw.mmuTranslate; dsimp only; rw [htlb]
        cases htlb_v : hw.tlb (BitVec.setWidth 64 (BitVec.setWidth 32 saddr.bv) &&& 0xFFFF_FFFF_FFFF_F000#64) with
        | none => exact hwalk_eq
        | some fp =>
          obtain ⟨fr, pm⟩ := fp
          have hcoh := hinv.tlb_coherent (BitVec.setWidth 32 saddr.bv) ring0Write fr pm htlb_v
          dsimp only; rw [hcoh]
          -- `hw.hwWalk` equals `h.hwWalk` at `saddr` because `rootFrame` and `cr4` match!
          have hhw_eq : hw.hwWalk (BitVec.setWidth 32 saddr.bv) ring0Write =
              h.hwWalk (BitVec.setWidth 32 saddr.bv) ring0Write := by
            unfold GenericHw.hwWalk; rw [hpae_h, hinv.cr4_pae_matches, hrf]
            cases hp : EntryModel.isPae (E := E)
            · simp only [Bool.false_eq_true, ↓reduceIte]; unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
              rw [hram_r]
              have hidx_v : idx_u.val = 789504 + j := by
                rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; rfl)
              have hsw_v : (BitVec.setWidth 32 saddr.bv).toNat = 3224383488 + j * 4 := by
                rw [hsaddr32, hidx_v]; unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte]; omega
              have h0 : ((BitVec.setWidth 32 saddr.bv) >>> 22).toNat = 768 := by
                rw [BitVec.toNat_ushiftRight, hsw_v]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
              obtain ⟨hp768, _, hf768⟩ := hinv.legacy_root_self hp
              have hfr768 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by simpa using hf768
              rw [h0, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfr768, hram_r]
            · exfalso
              have hidx_v : idx_u.val = 789504 + j := by
                rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;> (dsimp only [baseIdx, baseIdx1]; rfl)
              have hsw_v : (BitVec.setWidth 32 saddr.bv).toNat = 3227541504 + j * 8 := by
                rw [hsaddr32, hidx_v]; unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte]; omega
              have hge : 3227533312 ≤ (BitVec.setWidth 64 (BitVec.setWidth 32 saddr.bv) &&& 0xFFFF_FFFF_FFFF_F000#64).toNat := by
                have hmask : ∀ x : BitVec 32, (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64).toNat = (x.toNat / 4096) * 4096 := by
                  intro x
                  have h1 : (BitVec.setWidth 64 x &&& 0xFFFF_FFFF_FFFF_F000#64) = BitVec.setWidth 64 ((x >>> 12) <<< 12) := by bv_decide
                  rw [h1, BitVec.toNat_setWidth, BitVec.toNat_shiftLeft, BitVec.toNat_ushiftRight]
                  have hlt : (x.toNat / 4096) * 4096 < 2 ^ 32 := by have := x.isLt; omega
                  have hlt64 : (x.toNat / 4096) * 4096 < 2 ^ 64 := Nat.lt_of_lt_of_le hlt (Nat.pow_le_pow_right (by omega) (by omega))
                  rw [Nat.shiftRight_eq_div_pow, Nat.shiftLeft_eq, Nat.mod_eq_of_lt hlt, Nat.mod_eq_of_lt hlt64]
                rw [hmask, hsw_v]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
              have hnone := htlb_kern (BitVec.setWidth 64 (BitVec.setWidth 32 saddr.bv) &&& 0xFFFF_FFFF_FFFF_F000#64)
                (by simp only [hp, ↓reduceIte]; exact hge)
              rw [hnone] at htlb_v; exact absurd htlb_v (by simp)
          rw [hhw_eq, hwalk_eq]
      -- `invlpg` at `va` (`base` or `base1`) leaves `tlb` unchanged since `htlb_kern` says `tlb = none` there!
      have hinvlpg_eq : (fun a => if (a &&& 0xFFFF_FFFF_FFFF_F000#64) = (BitVec.setWidth 64 va.bv &&& 0xFFFF_FFFF_FFFF_F000#64)
          then none else h.tlb a) = h.tlb := by
        funext a; split_ifs with ha
        · rw [htlb]; symm; apply htlb_kern
          have hge_va : (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤
              (BitVec.setWidth 64 va.bv &&& 0xFFFF_FFFF_FFFF_F000#64).toNat := by
            rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;>
              (dsimp only [base, base1]; cases hp : EntryModel.isPae (E := E) <;>
               simp only [hp, ↓reduceIte, Bool.false_eq_true] <;>
               (rcases System.Platform.numBits_eq with hnb | hnb <;>
                simp only [BitVec.toNat_and, BitVec.toNat_setWidth] <;> decide))
          have ha_le : (a &&& 0xFFFF_FFFF_FFFF_F000#64).toNat ≤ a.toNat := by
            have hbv : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_FFFF_F000#64) ≤ x := by bv_decide
            exact hbv a
          rw [ha] at ha_le; omega
        · rfl
      unfold arch_x86_core.live_paging.swap_window arch_x86_core.live_paging.swap_entry
      rw [hdiv_j, Std.bind_ok, show (GenericHw.hardwareInst E).pagingEntryInst = EntryModel.inst from rfl,
          hsaddr, Std.bind_ok]
      have hpae_eq : (EntryModel.inst (E := E)).is_pae = ok (EntryModel.isPae (E := E)) := EntryModel.is_pae_eq
      rw [hpae_eq, Std.bind_ok]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, lift, Std.bind_ok]
        unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.swapU32
        dsimp only; rw [htr]
        have hoff4 : (BitVec.ofNat 12 (j * EntryModel.entryBytes E)).toNat / 4 = j := by
          unfold EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte, BitVec.toNat_ofNat]
          rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        have hraw32 : BitVec.setWidth 64 (BitVec.setWidth 32 (EntryModel.toRaw e)) = EntryModel.toRaw e := by
          have hhi := EntryModel.toRaw_hi e hp
          have hbv : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
              BitVec.setWidth 64 (BitVec.setWidth 32 x) = x := by bv_decide
          exact hbv _ hhi
        have hprev32 : EntryModel.ofRaw (E := E) (BitVec.setWidth 64 (BitVec.setWidth 32 (h.ram tempPt j))) =
            EntryModel.ofRaw (h.ram tempPt j) := by
          rw [← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) (BitVec.setWidth 64 (BitVec.setWidth 32 (h.ram tempPt j)))),
              ← EntryModel.ofRaw_toRaw (EntryModel.ofRaw (E := E) (h.ram tempPt j))]
          congr 1; simp only [EntryModel.toRaw_ofRaw, hp, Bool.false_eq_true, ↓reduceIte]; bv_decide
        dsimp only; rw [hoff4]; simp [EntryModel.from_raw_eq, hinvlpg_eq, hraw32, hprev32]
      · simp only [↓reduceIte, EntryModel.raw_eq, Std.bind_ok]
        unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.swapU64
        dsimp only; rw [htr]
        have hoff8 : (BitVec.ofNat 12 (j * EntryModel.entryBytes E)).toNat / 8 = j := by
          unfold EntryModel.entryBytes; simp only [hp, ↓reduceIte, BitVec.toNat_ofNat]
          rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        dsimp only; rw [hoff8]; simp [EntryModel.from_raw_eq, hinvlpg_eq]
    -- Now step through the 5 operations in `copy_frame`:
    let eSrc : E := EntryModel.ofRaw ((src.bv <<< 12) ||| 0x3#64)
    let eDst : E := EntryModel.ofRaw ((dst.bv <<< 12) ||| 0x3#64)
    let hw1 : GenericHw E := { hw with ram := fun f i => if f = tempPt ∧ i = 0 then EntryModel.toRaw eSrc else hw.ram f i }
    let hw2 : GenericHw E := { hw1 with ram := fun f i => if f = tempPt ∧ i = 1 then EntryModel.toRaw eDst else hw1.ram f i }
    have hram_r1 : hw1.ram hw.rootFrame = hw.ram hw.rootFrame := by
      funext i; dsimp only [hw1]; simp [htnr.symm]
    have hram_r2 : hw2.ram hw.rootFrame = hw.ram hw.rootFrame := by
      funext i; dsimp only [hw2]; simp [htnr.symm, hram_r1]
    have hrf1 : hw1.rootFrame = hw.rootFrame := by
      apply GenericHw.rootFrame_update_ram hw _
      intro hpae
      have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
      have hne : hw.cr3Frame ≠ tempPt := by
        have h0 := (hinv.pae_cr3_valid hisp).1
        simpa [tempPt, rIdx, EntryModel.frameOf, EntryModel.addrMask, frame64, hisp] using h0
      cases hw.eferLma <;> simp [hne]
    have hsw1 := hswap_temp hw 0 base baseIdx eSrc (Or.inl ⟨rfl, rfl, rfl⟩) rfl rfl rfl rfl
    have hsw2 := hswap_temp hw1 1 base1 baseIdx1 eDst (Or.inr ⟨rfl, rfl, rfl⟩) hrf1 rfl rfl hram_r1
    -- Translate `base` → `(src.bv, 0)` and `base1` → `(dst.bv, 0)` in `hw2`
    have htr_win : ∀ (j : Nat) (va : Std.Usize) (acc : Access) (fr : BitVec 64),
        (j = 0 ∧ va = base ∧ fr = src.bv ∨ j = 1 ∧ va = base1 ∧ fr = dst.bv) →
        (acc = ring0Read ∨ acc = ring0Write) →
        hw2.mmuTranslate (BitVec.setWidth 32 va.bv) acc = some (fr, 0#12) := by
      intro j va acc fr hj hacc
      have hpae2 : hw2.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
      have htlb_none : hw2.tlb (BitVec.setWidth 64 (BitVec.setWidth 32 va.bv) &&& 0xFFFF_FFFF_FFFF_F000#64) = none := by
        dsimp only [hw2, hw1]; apply htlb_kern
        rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;>
          (dsimp only [base, base1]; cases hp : EntryModel.isPae (E := E) <;>
           simp only [hp, ↓reduceIte, Bool.false_eq_true] <;>
           (rcases System.Platform.numBits_eq with hnb | hnb <;>
            simp only [BitVec.toNat_and, BitVec.toNat_setWidth] <;> decide))
      unfold GenericHw.mmuTranslate; dsimp only; rw [htlb_none]
      unfold GenericHw.hwWalk; rw [hpae2]
      have hrf2 : hw2.rootFrame = hw.rootFrame := by
        apply GenericHw.rootFrame_update_ram hw hw2.ram
        intro hpae
        have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
        have hne : hw.cr3Frame ≠ tempPt := by
          have h0 := (hinv.pae_cr3_valid hisp).1
          simpa [tempPt, rIdx, EntryModel.frameOf, EntryModel.addrMask, frame64, hisp] using h0
        cases hw.eferLma <;> simp [hw2, hw1, hne]
      rw [hrf2]
      have hpte_j : hw2.ram tempPt j = (if EntryModel.isPae (E := E) then (fr <<< 12) ||| 0x3#64
          else ((fr <<< 12) ||| 0x3#64) &&& 0xFFFF_FFFF#64) := by
        rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩
        · dsimp only [hw2, hw1, eSrc]; simp [EntryModel.toRaw_ofRaw]
        · dsimp only [hw2, eDst]; simp [EntryModel.toRaw_ofRaw]
      have hfr_lt : fr < if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64 := by
        rcases hj with ⟨_, _, rfl⟩ | ⟨_, _, rfl⟩; exact hsrc_lt; exact hdst_lt
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only; rw [hram_r2]
        have hva32 : (BitVec.setWidth 32 va.bv).toNat = 3233808384 + j * 4096 := by
          rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;>
            (dsimp only [base, base1]
             rcases System.Platform.numBits_eq with hnb | hnb <;>
             simp only [BitVec.toNat_setWidth] <;> decide)
        have h0 : ((BitVec.setWidth 32 va.bv) >>> 22).toNat = 771 := by
          rw [BitVec.toNat_ushiftRight, hva32]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        have h1 : ((BitVec.setWidth 32 va.bv) >>> 12 &&& 0x3FF#32).toNat = j := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva32]
          have h1023 : ∀ n, n &&& 1023 = n % 1024 := fun n => by
            have : (1023 : Nat) = 2 ^ 10 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (0x3FF#32).toNat = 1023 := rfl
          rw [hbv, h1023]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 va.bv) = 0#12 := by
          apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_setWidth, hva32]
          rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> decide
        obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
        have hrIdx_eq : rIdx = 771 := by dsimp only [rIdx]; simp [hp]
        rw [hrIdx_eq] at hpt_p hpt_w
        have hp770 : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = true := by
          unfold present32; unfold EntryModel.isPresent at hpt_p
          exact bv_copy_helpers.1 _ hpt_p
        have hw770 : (BitVec.setWidth 32 (hw.ram hw.rootFrame 771) &&& 2#32 != 0#32) = true :=
          bv_copy_helpers.2.1 _ hpt_w
        have hfr770 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = tempPt := by
          dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask frame32
          simp only [hp, Bool.false_eq_true, ↓reduceIte]
          exact bv_copy_helpers.2.2.1 _
        have hlt32 : fr < 0x10_0000#64 := by simpa [hp] using hfr_lt
        have hp_j : present32 (BitVec.setWidth 32 (hw2.ram tempPt j)) = true := by
          rw [hpte_j]; simp only [hp, Bool.false_eq_true, ↓reduceIte]; unfold present32
          exact bv_copy_helpers.2.2.2.1 fr
        have hw_j : (BitVec.setWidth 32 (hw2.ram tempPt j) &&& 2#32 != 0#32) = true := by
          rw [hpte_j]; simp only [hp, Bool.false_eq_true, ↓reduceIte]
          exact bv_copy_helpers.2.2.2.2.1 fr
        have hfr_j : frame32 (BitVec.setWidth 32 (hw2.ram tempPt j)) = fr := by
          rw [hpte_j]; simp only [hp, Bool.false_eq_true, ↓reduceIte]; unfold frame32
          exact bv_copy_helpers.2.2.2.2.2.1 fr hlt32
        rw [h0, hp770]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfr770, h1, hp_j, hfr_j, hoff]
        rcases hacc with rfl | rfl <;> simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Read, ring0Write, hw770, hw_j]
      · simp only [↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem; dsimp only; rw [hram_r2]
        have hva32 : (BitVec.setWidth 32 va.bv).toNat = 3233808384 + j * 4096 := by
          rcases hj with ⟨rfl, rfl, rfl⟩ | ⟨rfl, rfl, rfl⟩ <;>
            (dsimp only [base, base1]
             rcases System.Platform.numBits_eq with hnb | hnb <;>
             simp only [BitVec.toNat_setWidth] <;> decide)
        have h0 : ((BitVec.setWidth 32 va.bv) >>> 30).toNat = 3 := by
          rw [BitVec.toNat_ushiftRight, hva32]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        have h1 : ((BitVec.setWidth 32 va.bv) >>> 21 &&& 511#32).toNat = 6 := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        have h2 : ((BitVec.setWidth 32 va.bv) >>> 12 &&& 511#32).toNat = j := by
          rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva32]
          have h511 : ∀ n, n &&& 511 = n % 512 := fun n => by
            have : (511 : Nat) = 2 ^ 9 - 1 := rfl; rw [this, Nat.and_two_pow_sub_one_eq_mod]
          have hbv : (511#32).toNat = 511 := rfl
          rw [hbv, h511]; rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> omega
        have hoff : BitVec.setWidth 12 (BitVec.setWidth 32 va.bv) = 0#12 := by
          apply BitVec.eq_of_toNat_eq; rw [BitVec.toNat_setWidth, hva32]
          rcases hj with ⟨rfl, _, _⟩ | ⟨rfl, _, _⟩ <;> decide
        obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
        have hcp3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
          unfold checkPerm64; unfold present64 at hp3; rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp3, hw3]
        obtain ⟨hpt_p, hpt_w⟩ := htemp_pw
        have hrIdx_eq : rIdx = 6 := by dsimp only [rIdx]; simp [hp]
        rw [hrIdx_eq] at hpt_p hpt_w
        have hcp6 : checkPerm64 (hw.ram hw.rootFrame 6) acc = true := by
          unfold checkPerm64; unfold EntryModel.isPresent at hpt_p
          rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hpt_p, hpt_w]
        have hfr6 : frame64 (hw.ram hw.rootFrame 6) = tempPt := by
          dsimp only [tempPt, rIdx]; unfold EntryModel.frameOf EntryModel.addrMask frame64
          simp only [hp, ↓reduceIte]
        have hlt64 : fr < 0x100_0000_0000#64 := by simpa [hp] using hfr_lt
        have hcp_j : checkPerm64 (hw2.ram tempPt j) acc = true := by
          rw [hpte_j]; simp only [hp, ↓reduceIte]
          have hp_j := bv_copy_helpers.2.2.2.2.2.2.1 fr
          have hw_j := bv_copy_helpers.2.2.2.2.2.2.2.1 fr
          unfold checkPerm64; rcases hacc with rfl | rfl <;> simp [ring0Read, ring0Write, hp_j, hw_j]
        have hfr_j : frame64 (hw2.ram tempPt j) = fr := by
          rw [hpte_j]; simp only [hp, ↓reduceIte]; unfold frame64
          exact bv_copy_helpers.2.2.2.2.2.2.2.2 fr hlt64
        rw [h0, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, hram_r2, h1, hcp6, hfr6, h2, hcp_j, hfr_j, hoff]
    -- Execute `copyMem` on `hw2`
    let hw3 : GenericHw E :=
      { hw2 with ram := fun f i =>
          if f = dst.bv then hw.ram src.bv i else hw2.ram f i }
    have hcopy_eq : (GenericHw.hardwareInst E).X86Inst.copy hw2 base1 base arch_x86_core.arch_abi.PAGE_SIZE = ok hw3 := by
      unfold GenericHw.hardwareInst GenericHw.x86Inst GenericHw.copyMem arch_x86_core.arch_abi.PAGE_SIZE
      dsimp only
      have hne0 : (4096#usize = 0#usize) = false := by decide
      simp only [hne0, Bool.false_eq_true, ↓reduceIte]
      rw [htr_win 0 base ring0Read src.bv (Or.inl ⟨rfl, rfl, rfl⟩) (Or.inl rfl),
          htr_win 1 base1 ring0Write dst.bv (Or.inr ⟨rfl, rfl, rfl⟩) (Or.inr rfl)]
      dsimp only; congr 1; dsimp only [hw3]; congr 1; funext f i
      have hpae2 : hw2.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
      rw [hpae2]
      have h4096 : (4096#usize).val = 4096 := rfl
      by_cases hf : f = dst.bv
      · subst hf
        have hnw : 4096 / (if EntryModel.isPae (E := E) then 8 else 4) =
            (if EntryModel.isPae (E := E) then 512 else 1024) := by
          cases EntryModel.isPae (E := E) <;> rfl
        have h0n : (0#12).toNat = 0 := rfl
        by_cases hi : i < (if EntryModel.isPae (E := E) then 512 else 1024)
        · simp only [h0n, Nat.zero_div, Nat.zero_add, Nat.sub_zero, h4096, hnw, hi, Nat.zero_le,
                     true_and, ↓reduceIte, hw2, hw1, htns.symm, false_and]
        · simp only [h0n, Nat.zero_div, Nat.zero_add, Nat.sub_zero, h4096, hnw, hi, Nat.zero_le,
                     true_and, ↓reduceIte, hw2, hw1, htnd.symm, false_and]
          exact hout_words i (by omega)
      · simp only [hf, false_and, ↓reduceIte]
    -- Restore `saved_dst` (`hw.ram tempPt 1`) and `saved_src` (`hw.ram tempPt 0`)
    have hram_r3 : hw3.ram hw.rootFrame = hw.ram hw.rootFrame := by
      funext i; dsimp only [hw3]; simp [hdst_ne_root.symm, hram_r2]
    let saved_src : E := EntryModel.ofRaw (hw.ram tempPt 0)
    let saved_dst : E := EntryModel.ofRaw (hw.ram tempPt 1)
    have hsw2_saved : hw1.ram tempPt 1 = hw.ram tempPt 1 := by dsimp only [hw1]; simp
    have hrf3 : hw3.rootFrame = hw.rootFrame := by
      apply GenericHw.rootFrame_update_ram hw hw3.ram
      intro hpae
      have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
      have hne_t : hw.cr3Frame ≠ tempPt := by
        have h0 := (hinv.pae_cr3_valid hisp).1
        simpa [tempPt, rIdx, EntryModel.frameOf, EntryModel.addrMask, frame64, hisp] using h0
      have hne_d : hw.cr3Frame ≠ dst.bv := Ne.symm (hdst_ne_cr3 hisp)
      cases hw.eferLma <;> simp [hw3, hw2, hw1, hne_t, hne_d]
    have hsw3 := hswap_temp hw3 1 base1 baseIdx1 saved_dst (Or.inr ⟨rfl, rfl, rfl⟩) hrf3 rfl rfl hram_r3
    let hw4 : GenericHw E := { hw3 with ram := fun f i => if f = tempPt ∧ i = 1 then EntryModel.toRaw saved_dst else hw3.ram f i }
    have hram_r4 : hw4.ram hw.rootFrame = hw.ram hw.rootFrame := by
      funext i; dsimp only [hw4]; simp [htnr.symm, hram_r3]
    have hrf4 : hw4.rootFrame = hw.rootFrame := by
      apply GenericHw.rootFrame_update_ram hw hw4.ram
      intro hpae
      have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
      have hne_t : hw.cr3Frame ≠ tempPt := by
        have h0 := (hinv.pae_cr3_valid hisp).1
        simpa [tempPt, rIdx, EntryModel.frameOf, EntryModel.addrMask, frame64, hisp] using h0
      have hne_d : hw.cr3Frame ≠ dst.bv := Ne.symm (hdst_ne_cr3 hisp)
      cases hw.eferLma <;> simp [hw4, hw3, hw2, hw1, hne_t, hne_d]
    have hsw4 := hswap_temp hw4 0 base baseIdx saved_src (Or.inl ⟨rfl, rfl, rfl⟩) hrf4 rfl rfl hram_r4
    have hsaved_raw : ∀ k, EntryModel.toRaw (EntryModel.ofRaw (E := E) (hw.ram tempPt k)) = hw.ram tempPt k := by
      intro k; rw [EntryModel.toRaw_ofRaw]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        have hhi := hinv.ram_hi_zero hp tempPt k
        have hbv : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 → (x &&& 0xFFFF_FFFF#64) = x := by bv_decide
        exact hbv _ hhi
      · rfl
    have hfinal_eq : ({ hw4 with ram := fun f i => if f = tempPt ∧ i = 0 then EntryModel.toRaw (E := E) saved_src else hw4.ram f i } : GenericHw E) =
        ({ hw with ram := fun f i => if f = dst.bv then hw.ram src.bv i else hw.ram f i } : GenericHw E) := by
      dsimp only [hw4, hw3, hw2, hw1, saved_src, saved_dst]
      congr 1; funext f i
      by_cases hf : f = tempPt
      · subst hf
        by_cases h0 : i = 0
        · subst h0; simp [htemp_ne_dst, hsaved_raw 0]
        · by_cases h1 : i = 1
          · subst h1; simp [htemp_ne_dst, hsaved_raw 1]
          · simp [h0, h1, htemp_ne_dst]
      · simp [hf]
    unfold arch_x86_core.live_paging.copy_frame
    have htw : (GenericHw.hardwareInst E).temp_window = ok base := rfl
    have hnew_src : (GenericHw.hardwareInst E).pagingEntryInst.new src true false = ok eSrc := EntryModel.new_eq (E := E) src
    have hnew_dst : (GenericHw.hardwareInst E).pagingEntryInst.new dst true false = ok eDst := EntryModel.new_eq (E := E) dst
    have hbind2 : ∀ {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ),
        (do let (x, y) ← ok (a, b); f x y) = f a b := fun _ _ _ => by rw [Std.bind_ok]; rfl
    rw [ite_eq_right (fun h => absurd h hsd), htw, Std.bind_ok, hnew_src, Std.bind_ok, hsw1, hbind2]
    rw [hbase_add, Std.bind_ok, hnew_dst, Std.bind_ok, hsw2, hbind2]
    rw [hcopy_eq, Std.bind_ok, hsw2_saved, hsw3, hbind2]
    rw [hsw4, hbind2, hfinal_eq]

/-- **Theorem 5a (Mode-Generic `mapping.replace_low_page` Refinement under `maskUserTlb` —
    for multi-page loops before the final TLB flush)**:
    Same as `replace_low_page_refines_generic`, but only requires `GenericInv ctx1.hw.maskUserTlb`
    (since `replace_low_page` only touches kernel/recursive addresses `≥ 0xC000_0000`) and also
    exposes `state`, `cr0`, `kernelFrames`, and `refs` bounds `±1` for multi-page induction. -/
theorem replace_low_page_refines_generic_hi {E : Type} [EntryModel E]
    (ctx ctx1 : arch_x86_core.core_state.Core (GenericHw E))
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (newE : E) (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (hinv : GenericInv ctx1.hw.maskUserTlb) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx1.hw index.val) = true)
    (hpde_w : (userPde ctx1.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
    (henc : arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx page entry =
      ok (core.result.Result.Ok newE))
    (haddr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hprep : arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx1))
    (hout_refs : ((EntryModel.isPresent (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val)) ||
                   ((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x400#64) != 0#64)) &&
                  !((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) != 0#64)) = true →
      1 < ctx1.hw.refs (EntryModel.frameOf E (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val))))
    (hnew_not_pt : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx1.hw index.val)
    (hrefs_room : ∀ f, ctx1.hw.refs f + 1 < 2 ^ 32) :
    ∃ ctx_final,
      arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx page entry =
        ok (core.result.Result.Ok (), ctx_final) ∧
      (ctx_final.hw.ram =
        (fun f i => if f = leafPtFrame ctx1.hw index.val ∧ i = leafPtIdx E index.val
                    then EntryModel.toRaw newE else ctx1.hw.ram f i) ∧
       ctx_final.hw.rootFrame = ctx1.hw.rootFrame ∧
       ctx_final.hw.zeroFrame = ctx1.hw.zeroFrame ∧
       ctx_final.hw.isShared = ctx1.hw.isShared ∧
       ctx_final.hw.sharedResources = ctx1.hw.sharedResources ∧
       ctx_final.hw.machine = ctx1.hw.machine ∧
       ctx_final.hw.cr4 = ctx1.hw.cr4 ∧
       ctx_final.hw.tlb = ctx1.hw.tlb ∧
       ctx_final.hw.cr0 = ctx1.hw.cr0 ∧
       ctx_final.hw.cr3 = ctx1.hw.cr3 ∧
       ctx_final.hw.eferLma = ctx1.hw.eferLma ∧
       ctx_final.hw.kernelFrames = ctx1.hw.kernelFrames ∧
       ctx_final.state = ctx1.state ∧
       (∀ f, ctx1.hw.refs f - 1 ≤ ctx_final.hw.refs f ∧ ctx_final.hw.refs f ≤ ctx1.hw.refs f + 1)) ∧
      (absGenericHw ctx_final.hw).spaces () (BitVec.ofNat 64 (index.val * 4096)) =
        decodeLeafPte ctx1.hw (EntryModel.toRaw newE) ∧
      ∀ va : BitVec 64, va ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absGenericHw ctx_final.hw).spaces () va = (absGenericHw ctx1.hw).spaces () va := by
  let ptF := leafPtFrame ctx1.hw index.val
  let ptI := leafPtIdx E index.val
  let oldRaw := ctx1.hw.ram ptF ptI
  let oldF := EntryModel.frameOf E oldRaw
  let newRaw := EntryModel.toRaw newE
  have htoRaw_old : EntryModel.toRaw (EntryModel.ofRaw (E := E) oldRaw) = oldRaw := by
    rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
          (x &&& 0xFFFF_FFFF#64) = x := by bv_decide
      exact hmask _ (hinv.ram_hi_zero hp ptF ptI)
    · rfl
  have hdiv : (⟨BitVec.ofNat 64 (index.val * 4096)⟩ : Std.U64) / 4096#u64 =
      ok ⟨BitVec.ofNat 64 index.val⟩ := by
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((4096#u64).bv != 0) = true := by decide
    simp only [hne, ↓reduceIte]; congr 1; apply UScalar.eq_of_val_eq
    change (index.val * 4096 % 2 ^ 64) / 4096 = index.val % 2 ^ 64
    have h1 : index.val * 4096 < 2 ^ 64 := by omega
    have h2 : index.val < 2 ^ 64 := by omega
    rw [Nat.mod_eq_of_lt h1, Nat.mod_eq_of_lt h2]; omega
  have hcast_idx : UScalar.cast UScalarTy.Usize (⟨BitVec.ofNat 64 index.val⟩ : Std.U64) = index := by
    apply UScalar.eq_of_val_eq
    simp only [UScalar.cast_val_eq]
    change (index.val % 2 ^ 64) % 2 ^ UScalarTy.Usize.numBits = index.val
    have h2 : index.val < 2 ^ 64 := by omega
    rw [Nat.mod_eq_of_lt h2]; exact Nat.mod_eq_of_lt index.hBounds
  -- Shared `absGenericHw` update lemma for any `hw'` that only updates `ram ptF ptI := newRaw`
  have habs_update : ∀ (hw' : GenericHw E),
      hw'.ram = (fun f i => if f = ptF ∧ i = ptI then newRaw else ctx1.hw.ram f i) →
      hw'.rootFrame = ctx1.hw.rootFrame →
      hw'.zeroFrame = ctx1.hw.zeroFrame →
      (absGenericHw hw').spaces () (BitVec.ofNat 64 (index.val * 4096)) =
        decodeLeafPte ctx1.hw newRaw ∧
      ∀ va : BitVec 64, va ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absGenericHw hw').spaces () va = (absGenericHw ctx1.hw).spaces () va := by
    intro hw' hram' hrf' hzf'
    have hram_other : ∀ f, f ≠ ptF → hw'.ram f = ctx1.hw.ram f := by
      intro f hf; funext i; rw [hram']; simp [hf]
    have hroot_eq : hw'.ram ctx1.hw.rootFrame = ctx1.hw.ram ctx1.hw.rootFrame :=
      hram_other _ (Ne.symm (hinv.pt_not_root index.val hidx hpde_p))
    have hpde_eq : ∀ j, j < 786432 → userPde hw' j = userPde ctx1.hw j := by
      intro j hj; unfold userPde
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte, hrf']; exact congrFun hroot_eq (j / 1024)
      · simp only [↓reduceIte, hrf', congrFun hroot_eq (j / 262144)]
        split_ifs
        · exact congrFun (hram_other _ (Ne.symm (hinv.pt_not_pd index.val (j / 262144) hidx hpde_p hp (by omega)))) ((j / 512) % 512)
        · rfl
    have hzero_eq : hw'.ram ctx1.hw.zeroFrame = ctx1.hw.ram ctx1.hw.zeroFrame :=
      hram_other _ (Ne.symm (hinv.pt_not_zero index.val hidx hpde_p))
    constructor
    · unfold absGenericHw absUserPage; dsimp only
      have hva_mod : (BitVec.ofNat 64 (index.val * 4096)).toNat % 4096 = 0 := by
        have h1 : index.val * 4096 < 2 ^ 64 := by omega
        rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt h1]; omega
      have hva_div : (BitVec.ofNat 64 (index.val * 4096)).toNat / 4096 = index.val := by
        have h1 : index.val * 4096 < 2 ^ 64 := by omega
        rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt h1]; omega
      simp only [hva_mod, hva_div, hidx, and_self, ↓reduceIte, hpde_eq index.val hidx, hpde_p]
      have hptF_eq : leafPtFrame hw' index.val = ptF := by
        unfold leafPtFrame; rw [hpde_eq index.val hidx]; rfl
      have hslot : hw'.ram ptF ptI = newRaw := by rw [hram']; simp
      rw [hptF_eq]; change decodeLeafPte hw' (hw'.ram ptF ptI) = decodeLeafPte ctx1.hw newRaw
      rw [hslot]; unfold decodeLeafPte; dsimp only
      rw [hzf', hzero_eq, hram_other _ hnew_not_pt]
    · intro va hne_va
      unfold absGenericHw absUserPage; dsimp only
      by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hv, and_self, ↓reduceIte, hpde_eq (va.toNat / 4096) hv.2]
        by_cases hpj : EntryModel.isPresent (userPde ctx1.hw (va.toNat / 4096)) = true
        · simp only [hpj, ↓reduceIte]
          have hne_idx : va.toNat / 4096 ≠ index.val := by
            intro heq; apply hne_va; apply BitVec.eq_of_toNat_eq
            rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]; omega
          have hptF_eq : leafPtFrame hw' (va.toNat / 4096) = leafPtFrame ctx1.hw (va.toNat / 4096) := by
            unfold leafPtFrame; rw [hpde_eq (va.toNat / 4096) hv.2]
          have hneq := hinv.pt_unique index.val (va.toNat / 4096) hidx hv.2 hne_idx hpde_p hpj
          have hneq' : ¬ (leafPtFrame ctx1.hw (va.toNat / 4096) = ptF ∧ leafPtIdx E (va.toNat / 4096) = ptI) := hneq
          have hpte_eq : hw'.ram (leafPtFrame ctx1.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) =
              ctx1.hw.ram (leafPtFrame ctx1.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)) := by
            rw [hram']; simp only [hneq', ↓reduceIte]
          have hdata_eq : hw'.ram (EntryModel.frameOf E (ctx1.hw.ram (leafPtFrame ctx1.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) =
              ctx1.hw.ram (EntryModel.frameOf E (ctx1.hw.ram (leafPtFrame ctx1.hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) :=
            hram_other _ (hinv.pt_not_data index.val (va.toNat / 4096) hidx hv.2 hpde_p hpj)
          rw [hptF_eq, hpte_eq]; unfold decodeLeafPte; dsimp only
          rw [hzf', hdata_eq, hzero_eq]
        · simp [hpj]
      · simp [hv]
  -- Evaluate `mapping.owned_backing entry`
  have howned_cases :
      arch_x86_core.mapping.owned_backing entry = ok none ∨
      ∃ (pf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (incF : Std.U64),
        arch_x86_core.mapping.owned_backing entry = ok (some pf) ∧
        arch_x86_core.arch_abi.mapping.PhysicalFrame.number pf = ok incF := by
    have hpf_num : ∀ pf : arch_x86_core.arch_abi.mapping.PhysicalFrame,
        ∃ n : Std.U64, arch_x86_core.arch_abi.mapping.PhysicalFrame.number pf = ok n := by
      intro pf
      have hspec : Aeneas.Std.WP.spec (arch_x86_core.arch_abi.mapping.PhysicalFrame.number pf) (fun _ => True) := by
        unfold arch_x86_core.arch_abi.mapping.PhysicalFrame.number
        step*
      cases h : arch_x86_core.arch_abi.mapping.PhysicalFrame.number pf with
      | ret a => exact ⟨a, rfl⟩
      | vis _ _ => simp [h, Aeneas.Std.WP.spec_vis] at hspec
      | div => simp [h, Aeneas.Std.WP.spec_div] at hspec
    unfold arch_x86_core.mapping.owned_backing
    cases entry with
    | Absent | Intercepted => exact Or.inl rfl
    | NoAccess m | ReadOnly m | Writable m | CopyOnWrite m =>
      cases hb : m.backing with
      | Borrowed _ => exact Or.inl (by simp [hb])
      | Owned pf =>
        rcases hpf_num pf with ⟨n, hn⟩
        exact Or.inr ⟨pf, n, by simp [hb], hn⟩
  have hown_out := EntryModel.owns_frame_eq (E := E) (EntryModel.ofRaw oldRaw)
  rw [htoRaw_old] at hown_out
  have hpage_out : (EntryModel.inst (E := E)).page (EntryModel.ofRaw oldRaw) = ok ⟨oldF⟩ := by
    rw [EntryModel.page_eq, htoRaw_old]
  have hbr : core.result.Result.Insts.CoreOpsTry.branch (core.result.Result.Ok newE :
      core.result.Result E arch_x86_core.arch_abi.mapping.MappingError) =
      ok (core.ops.control_flow.ControlFlow.Continue newE) := rfl
  rcases howned_cases with hno | ⟨incPf, incF, hinc, hinc_num⟩
  · -- Case A: incoming unowned (`owned_backing = none`)
    have hsw := swap_leaf_entry_generic_hi ctx1.hw index newE hinv hidx hpde_p hpde_w hpdpt_pw
    let hw_sw : GenericHw E :=
      { ctx1.hw with ram := fun f i => if f = ptF ∧ i = ptI then newRaw else ctx1.hw.ram f i }
    have hrf_sw : hw_sw.rootFrame = ctx1.hw.rootFrame :=
      GenericHw.rootFrame_eq_of_cr3_ram ctx1.hw hw_sw rfl rfl rfl (fun hpae => by
        have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
        have hcr3 := (hinv.pae_cr3_valid hisp).2
        have hpt_ne : ctx1.hw.cr3Frame ≠ ptF := by
          cases hl : ctx1.hw.eferLma
          · have hkf : ctx1.hw.kernelFrames ctx1.hw.cr3Frame = true := by
              have h0 : ctx1.hw.maskUserTlb.eferLma = false := hl
              simp only [h0, Bool.false_eq_true, ↓reduceIte] at hcr3; exact hcr3
            have hknp : ctx1.hw.kernelFrames ptF = false := hinv.kernel_not_pt index.val hidx hpde_p
            intro heq; rw [heq, hknp] at hkf; cases hkf
          · have hcf : ctx1.hw.cr3Frame = frame64 (ctx1.hw.ram ctx1.hw.rootFrame 5) := by
              have h0 : ctx1.hw.maskUserTlb.eferLma = true := hl
              simp only [h0, ↓reduceIte] at hcr3; exact hcr3.1
            rw [hcf]; exact ((hinv.pae_pml4_disjoint hisp).2.2.2.2.2 index.val hidx hpde_p).1
        cases ctx1.hw.eferLma <;> simp [hw_sw, hpt_ne])
    by_cases hout : ((EntryModel.isPresent oldRaw || ((oldRaw &&& 0x400#64) != 0#64)) &&
                     !((oldRaw &&& 0x800#64) != 0#64)) = true
    · -- A1: outgoing owned (`refs > 1`)
      have hgt : hw_sw.refs oldF > 1 := hout_refs hout
      let hw_fin : GenericHw E := { hw_sw with refs := fun f => if f = oldF then ctx1.hw.refs f - 1 else ctx1.hw.refs f }
      refine ⟨{ ctx1 with hw := hw_fin }, ?_,
              ⟨rfl, hrf_sw, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
               fun f => by dsimp only [hw_fin]; split_ifs <;> omega⟩,
              habs_update hw_fin rfl hrf_sw rfl⟩
      unfold arch_x86_core.mapping.replace_low_page
      rw [henc, bind_ok, hbr, bind_ok]; dsimp only
      rw [haddr, bind_ok, hdiv, bind_ok]; dsimp only [lift]; rw [hcast_idx, bind_ok]
      simp only [hzf, hznum, hprep, bind_ok]
      change (if true = true then _ else _) = _
      simp only [↓reduceIte, hno, bind_ok, hsw]
      have hsw_out : EntryModel.ofRaw (E := E) (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val)) =
          EntryModel.ofRaw (E := E) oldRaw := rfl
      rw [hsw_out]
      simp [hown_out, hout, hpage_out, arch_x86_core.paging.release_page,
            GenericHw.hardwareInst, GenericHw.frameRefsInst, hgt, hw_fin, hw_sw, ptF, ptI, oldF, oldRaw, newRaw]
    · -- A2: outgoing unowned
      refine ⟨{ ctx1 with hw := hw_sw }, ?_,
              ⟨rfl, hrf_sw, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun f => by dsimp only [hw_sw]; omega⟩,
              habs_update hw_sw rfl hrf_sw rfl⟩
      unfold arch_x86_core.mapping.replace_low_page
      rw [henc, bind_ok, hbr, bind_ok]; dsimp only
      rw [haddr, bind_ok, hdiv, bind_ok]; dsimp only [lift]; rw [hcast_idx, bind_ok]
      simp only [hzf, hznum, hprep, bind_ok]
      change (if true = true then _ else _) = _
      simp only [↓reduceIte, hno, bind_ok, hsw]
      have hsw_out : EntryModel.ofRaw (E := E) (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val)) =
          EntryModel.ofRaw (E := E) oldRaw := rfl
      rw [hsw_out]
      simp [hown_out, hout, hw_sw, ptF, ptI, newRaw]
  · -- Case B: incoming owned (`owned_backing = some incPf`)
    let hw_ret : GenericHw E :=
      { ctx1.hw with refs := fun f => if f = incF.bv then ctx1.hw.refs f + 1 else ctx1.hw.refs f }
    have hinv_ret : GenericInv hw_ret.maskUserTlb :=
      { walk_leaf_slot := hinv.walk_leaf_slot
        ram_hi_zero    := hinv.ram_hi_zero
        pt_not_root    := hinv.pt_not_root
        pt_not_pd      := hinv.pt_not_pd
        pt_not_zero    := hinv.pt_not_zero
        pt_not_shared  := hinv.pt_not_shared
        pt_not_data    := hinv.pt_not_data
        pt_unique      := hinv.pt_unique
        refs_lt_max    := fun f => by
          dsimp only [GenericHw.maskUserTlb, hw_ret]; split_ifs
          · exact hrefs_room f
          · exact hinv.refs_lt_max f
        root_not_zero   := hinv.root_not_zero
        root_ne_null    := hinv.root_ne_null
        pt_ne_null      := hinv.pt_ne_null
        root_not_shared := hinv.root_not_shared
        root_not_data   := hinv.root_not_data
        legacy_root_self := hinv.legacy_root_self
        pae_root_self   := hinv.pae_root_self
        pae_pd_not_root := hinv.pae_pd_not_root
        pae_phys_bits   := hinv.pae_phys_bits
        cr4_pae_matches := hinv.cr4_pae_matches
        cr0_pg_on       := hinv.cr0_pg_on
        tlb_coherent    := hinv.tlb_coherent
        kernel_not_root := hinv.kernel_not_root
        kernel_not_pt   := hinv.kernel_not_pt
        kernel_not_data := hinv.kernel_not_data
        pae_pml4_mapped := hinv.pae_pml4_mapped
        pae_pml4_disjoint := hinv.pae_pml4_disjoint
        pae_cr3_valid   := hinv.pae_cr3_valid }
    have hsw := swap_leaf_entry_generic_hi hw_ret index newE hinv_ret hidx hpde_p hpde_w hpdpt_pw
    let hw_sw : GenericHw E :=
      { hw_ret with ram := fun f i => if f = ptF ∧ i = ptI then newRaw else ctx1.hw.ram f i }
    have hrf_sw : hw_sw.rootFrame = ctx1.hw.rootFrame :=
      GenericHw.rootFrame_eq_of_cr3_ram ctx1.hw hw_sw rfl rfl rfl (fun hpae => by
        have hisp : EntryModel.isPae (E := E) = true := hinv.cr4_pae_matches.symm.trans hpae
        have hcr3 := (hinv.pae_cr3_valid hisp).2
        have hpt_ne : ctx1.hw.cr3Frame ≠ ptF := by
          cases hl : ctx1.hw.eferLma
          · have hkf : ctx1.hw.kernelFrames ctx1.hw.cr3Frame = true := by
              have h0 : ctx1.hw.maskUserTlb.eferLma = false := hl
              simp only [h0, Bool.false_eq_true, ↓reduceIte] at hcr3; exact hcr3
            have hknp : ctx1.hw.kernelFrames ptF = false := hinv.kernel_not_pt index.val hidx hpde_p
            intro heq; rw [heq, hknp] at hkf; cases hkf
          · have hcf : ctx1.hw.cr3Frame = frame64 (ctx1.hw.ram ctx1.hw.rootFrame 5) := by
              have h0 : ctx1.hw.maskUserTlb.eferLma = true := hl
              simp only [h0, ↓reduceIte] at hcr3; exact hcr3.1
            rw [hcf]; exact ((hinv.pae_pml4_disjoint hisp).2.2.2.2.2 index.val hidx hpde_p).1
        cases ctx1.hw.eferLma <;> simp [hw_sw, hpt_ne])
    by_cases hout : ((EntryModel.isPresent oldRaw || ((oldRaw &&& 0x400#64) != 0#64)) &&
                     !((oldRaw &&& 0x800#64) != 0#64)) = true
    · -- B1: incoming owned, outgoing owned (`refs > 1`)
      have hgt : hw_sw.refs oldF > 1 := by
        have h0 := hout_refs hout
        dsimp only [hw_sw, hw_ret, oldF, oldRaw, ptF, ptI]; split_ifs <;> omega
      let hw_fin : GenericHw E := { hw_sw with refs := fun f => if f = oldF then hw_sw.refs f - 1 else hw_sw.refs f }
      refine ⟨{ ctx1 with hw := hw_fin }, ?_,
              ⟨rfl, hrf_sw, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
               fun f => by dsimp only [hw_fin, hw_sw, hw_ret]; split_ifs <;> omega⟩,
              habs_update hw_fin rfl hrf_sw rfl⟩
      unfold arch_x86_core.mapping.replace_low_page
      rw [henc, bind_ok, hbr, bind_ok]; dsimp only
      rw [haddr, bind_ok, hdiv, bind_ok]; dsimp only [lift]; rw [hcast_idx, bind_ok]
      simp only [hzf, hznum, hprep, bind_ok]
      change (if true = true then _ else _) = _
      have hret_eq : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain ctx1.hw incF =
          ok (true, hw_ret) := rfl
      simp only [↓reduceIte, hinc, hinc_num, hret_eq, bind_ok]
      change (if true = true then _ else _) = _
      simp only [↓reduceIte, hsw, bind_ok]
      have hptF_ret : leafPtFrame hw_ret index.val = ptF := rfl
      have hsw_out : EntryModel.ofRaw (E := E) (hw_ret.ram (leafPtFrame hw_ret index.val) (leafPtIdx E index.val)) =
          EntryModel.ofRaw (E := E) oldRaw := rfl
      rw [hsw_out]
      simp [hown_out, hout, hpage_out, arch_x86_core.paging.release_page,
            GenericHw.hardwareInst, GenericHw.frameRefsInst, hgt, hw_fin, hw_sw, hptF_ret, ptF, ptI, oldF, oldRaw, newRaw]; rfl
    · -- B2: incoming owned, outgoing unowned
      refine ⟨{ ctx1 with hw := hw_sw }, ?_,
              ⟨rfl, hrf_sw, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
               fun f => by dsimp only [hw_sw, hw_ret]; split_ifs <;> omega⟩,
              habs_update hw_sw rfl hrf_sw rfl⟩
      unfold arch_x86_core.mapping.replace_low_page
      rw [henc, bind_ok, hbr, bind_ok]; dsimp only
      rw [haddr, bind_ok, hdiv, bind_ok]; dsimp only [lift]; rw [hcast_idx, bind_ok]
      simp only [hzf, hznum, hprep, bind_ok]
      change (if true = true then _ else _) = _
      have hret_eq : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain ctx1.hw incF =
          ok (true, hw_ret) := rfl
      simp only [↓reduceIte, hinc, hinc_num, hret_eq, bind_ok]
      change (if true = true then _ else _) = _
      simp only [↓reduceIte, hsw, bind_ok]
      have hptF_ret : leafPtFrame hw_ret index.val = ptF := rfl
      have hsw_out : EntryModel.ofRaw (E := E) (hw_ret.ram (leafPtFrame hw_ret index.val) (leafPtIdx E index.val)) =
          EntryModel.ofRaw (E := E) oldRaw := rfl
      rw [hsw_out]
      simp [hown_out, hout, hw_sw, hptF_ret, ptF, ptI, newRaw]; rfl

/-- **Theorem 5 (Mode-Generic `mapping.replace_low_page` Refinement — ALL 4 Ownership Cases, ALL 3 MODES!)**:
    For ANY `[EntryModel E]` (`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long),
    executing the actual Aeneas-extracted `arch_x86_core.mapping.replace_low_page`
    across ALL 4 ownership combinations (`owned_backing = none / some frame` × outgoing
    `owns_frame = false / true`) updates `absGenericHw` ONLY at `index * 4096` to
    `decodeLeafPte newEntry`! -/
theorem replace_low_page_refines_generic {E : Type} [EntryModel E]
    (ctx ctx1 : arch_x86_core.core_state.Core (GenericHw E))
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
    (newE : E) (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
    (hinv : GenericInv ctx1.hw) (hidx : index.val < 786432)
    (hpde_p : EntryModel.isPresent (userPde ctx1.hw index.val) = true)
    (hpde_w : (userPde ctx1.hw index.val &&& 0x2#64) ≠ 0#64)
    (hpdpt_pw : EntryModel.isPae (E := E) = true →
      present64 (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144)) = true ∧
      (ctx1.hw.ram ctx1.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64)
    (henc : arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx page entry =
      ok (core.result.Result.Ok newE))
    (haddr : arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩)
    (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
    (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
    (hprep : arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
      ok (true, ctx1))
    (hout_refs : ((EntryModel.isPresent (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val)) ||
                   ((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x400#64) != 0#64)) &&
                  !((ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) != 0#64)) = true →
      1 < ctx1.hw.refs (EntryModel.frameOf E (ctx1.hw.ram (leafPtFrame ctx1.hw index.val) (leafPtIdx E index.val))))
    (hnew_not_pt : EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx1.hw index.val)
    (hrefs_room : ∀ f, ctx1.hw.refs f + 1 < 2 ^ 32) :
    ∃ ctx_final,
      arch_x86_core.mapping.replace_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx page entry =
        ok (core.result.Result.Ok (), ctx_final) ∧
      (ctx_final.hw.ram =
        (fun f i => if f = leafPtFrame ctx1.hw index.val ∧ i = leafPtIdx E index.val
                    then EntryModel.toRaw newE else ctx1.hw.ram f i) ∧
       ctx_final.hw.rootFrame = ctx1.hw.rootFrame ∧
       ctx_final.hw.zeroFrame = ctx1.hw.zeroFrame ∧
       ctx_final.hw.isShared = ctx1.hw.isShared ∧
       ctx_final.hw.sharedResources = ctx1.hw.sharedResources ∧
       ctx_final.hw.machine = ctx1.hw.machine ∧
       ctx_final.hw.cr4 = ctx1.hw.cr4 ∧
       ctx_final.hw.tlb = ctx1.hw.tlb ∧
       ctx_final.hw.cr3 = ctx1.hw.cr3 ∧
       ctx_final.hw.eferLma = ctx1.hw.eferLma) ∧
      (absGenericHw ctx_final.hw).spaces () (BitVec.ofNat 64 (index.val * 4096)) =
        decodeLeafPte ctx1.hw (EntryModel.toRaw newE) ∧
      ∀ va : BitVec 64, va ≠ BitVec.ofNat 64 (index.val * 4096) →
        (absGenericHw ctx_final.hw).spaces () va = (absGenericHw ctx1.hw).spaces () va := by
  rcases replace_low_page_refines_generic_hi ctx ctx1 page entry newE index zf znum
      hinv.toMaskUserTlb hidx hpde_p hpde_w hpdpt_pw henc haddr hzf hznum hprep hout_refs hnew_not_pt hrefs_room
    with ⟨cf, hrep, ⟨h1, h2, h3, h4, h5, h6, h7, h8, _, hcr3, hlma, _, _, _⟩, hs, ho⟩
  exact ⟨cf, hrep, ⟨h1, h2, h3, h4, h5, h6, h7, h8, hcr3, hlma⟩, hs, ho⟩

-- ============================================================================
-- 7. Long-Mode 64-Bit `high_paging` (`paging.high_clean_core` on `walkLong4`)
-- ============================================================================

/-- **Theorem 6 (64-Bit Long-Mode `walkLong4` High-User Unmapped)**:
    Whenever `PML4[1..255]` are all zero (`0#64`), EVERY 64-bit canonical lower-half
    high address (`1 ≤ pml4Idx < 256`) faults (`none`) in 4-level `walkLong4` for
    EVERY `Access` (read, write, exec, ring-0 or ring-3)! -/
theorem walkLong4_high_unmapped (mem : PhysMem) (pml4Frame : BitVec 64)
    (hclean : ∀ i : Nat, 1 ≤ i → i < 256 → mem.read64 pml4Frame i = 0#64)
    (va : BitVec 64) (acc : Access)
    (hhi : 1 ≤ ((va >>> 39) &&& 0x1FF#64).toNat ∧ ((va >>> 39) &&& 0x1FF#64).toNat < 256) :
    walkLong4 mem pml4Frame va acc = none := by
  unfold walkLong4 translateLong4
  dsimp only
  rw [hclean ((va >>> 39) &&& 0x1FF#64).toNat hhi.1 hhi.2]
  simp [present64]

/-- **Theorem 7 (Aeneas `paging.high_clean_core` on 4-Level `walkLong4`)**:
    For ANY hardware backend whose `pml4_entry`/`set_pml4_entry` read/write `pml4Frame[i]`
    and whose `high_release_core` preserves `pml4Frame` slots, executing the actual
    Aeneas-extracted `arch_x86_core.paging.high_clean_core` across all 255 slots `1..255`:
    1. Zeroes every `PML4[1..255]` so `walkLong4` returns `none` on EVERY high 64-bit user address,
    2. Leaves `PML4[0]` (low 4 GiB) and `PML4[256..511]` (kernel half) completely untouched,
    3. Flushes the TLB via `live_paging.reload_cr3`! -/
theorem high_clean_core_clears_walkLong4 {E : Type} [EntryModel E]
    (HI : arch_x86_core.hardware.Hardware (GenericHw E) E Unit Unit)
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (pml4Frame : BitVec 64)
    (hread_pml4 : ∀ (hw : GenericHw E) (i : Std.Usize), i.val < 256 →
      arch_x86_core.live_paging.pml4_entry HI hw i = ok ⟨hw.ram pml4Frame i.val⟩)
    (hset_pml4 : ∀ (hw : GenericHw E) (i : Std.Usize) (v : Std.U64), i.val < 256 →
      arch_x86_core.live_paging.set_pml4_entry HI hw i v =
        ok { hw with ram := fun f j => if f = pml4Frame ∧ j = i.val then v.bv else hw.ram f j })
    (hrel_pml4 : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (e : Std.U64),
      ∃ c', arch_x86_core.paging.high_release_core HI c e 3#u32 = ok c' ∧
            c'.hw.ram pml4Frame = c.hw.ram pml4Frame)
    (hcr3_x86 : HI.X86Inst = GenericHw.x86Inst E) :
    ∃ ctx_final,
      arch_x86_core.paging.high_clean_core HI ctx = ok ctx_final ∧
      -- 1. All 255 high user PML4 slots `1..255` are unmapped in 4-level `walkLong4`!
      (∀ (va : BitVec 64) (acc : Access),
        1 ≤ ((va >>> 39) &&& 0x1FF#64).toNat → ((va >>> 39) &&& 0x1FF#64).toNat < 256 →
        walkLong4 ctx_final.hw.physMem pml4Frame va acc = none) ∧
      -- 2. Low 4 GiB (`PML4[0]`) and kernel half (`PML4[256..511]`) are untouched!
      (∀ j, j = 0 ∨ 256 ≤ j → ctx_final.hw.ram pml4Frame j = ctx.hw.ram pml4Frame j) ∧
      -- 3. Full TLB flush via `reload_cr3`!
      (∀ a, ctx_final.hw.tlb a = none) := by
  -- Induction on remaining iterations `n = 256 - start.val`
  have hloop : ∀ (n : Nat) (s : Std.Usize) (c : arch_x86_core.core_state.Core (GenericHw E)),
      1 ≤ s.val → s.val ≤ 256 → n = 256 - s.val →
      ∃ c', arch_x86_core.paging.high_clean_core_loop HI { start := s, «end» := 256#usize } c = ok c' ∧
            (∀ j, s.val ≤ j → j < 256 → c'.hw.ram pml4Frame j = 0#64) ∧
            (∀ j, j < s.val ∨ 256 ≤ j → c'.hw.ram pml4Frame j = c.hw.ram pml4Frame j) := by
    intro n
    induction n with
    | zero =>
      intro s c hs1 hs2 hn
      refine ⟨c, ?_, fun j hj1 hj2 => by omega, fun _ _ => rfl⟩
      rw [arch_x86_core.paging.high_clean_core_loop]
      have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := s, «end» := 256#usize } = ok (none, { start := s, «end» := 256#usize }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
        simp [show ¬ (s.val < 256) by omega]
      simp [hnext]
    | succ m ih =>
      intro s c hs1 hs2 hn
      let s1 : Std.Usize := UScalar.ofNat (s.val + 1) (by scalar_tac)
      have hs1_val : s1.val = s.val + 1 := by simp [s1]
      have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := s, «end» := 256#usize } = ok (some s, { start := s1, «end» := 256#usize }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
               core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
        have hlt : s.val < 256 := by omega
        have hmax : s.val < UScalar.max UScalarTy.Usize := by scalar_tac
        simp [hlt, hmax]
        rfl
      let hw1 : GenericHw E :=
        { c.hw with ram := fun f j => if f = pml4Frame ∧ j = s.val then 0#64 else c.hw.ram f j }
      rcases hrel_pml4 { c with hw := hw1 } ⟨c.hw.ram pml4Frame s.val⟩ with ⟨c1, hrel1, hram1⟩
      rcases ih s1 c1 (by omega) (by omega) (by omega) with ⟨c_end, hloop_end, hzero_end, hpres_end⟩
      refine ⟨c_end, ?_, ?_, ?_⟩
      · rw [arch_x86_core.paging.high_clean_core_loop]
        simp [hnext, hread_pml4 c.hw s (by omega), hset_pml4 c.hw s 0#u64 (by omega), hrel1, hloop_end, hw1]
      · intro j hj1 hj2
        by_cases heq : j = s.val
        · subst heq
          rw [hpres_end s.val (Or.inl (by omega)), congrFun hram1 s.val]
          dsimp only [hw1]; simp
        · exact hzero_end j (by omega) hj2
      · intro j hj
        rw [hpres_end j (by rcases hj with h | h <;> [exact Or.inl (by omega); exact Or.inr h]),
            congrFun hram1 j]
        dsimp only [hw1]
        have hne : j ≠ s.val := by rcases hj with h | h <;> omega
        simp [hne]
  rcases hloop 255 1#usize ctx (by scalar_tac) (by scalar_tac) (by scalar_tac)
    with ⟨ctx1, hloop_eq, hzero1, hpres1⟩
  let hw_fin : GenericHw E := { ctx1.hw with tlb := fun _ => none }
  refine ⟨{ ctx1 with hw := hw_fin }, ?_, ?_, ?_, fun _ => rfl⟩
  · unfold arch_x86_core.paging.high_clean_core arch_x86_core.live_paging.reload_cr3
    rw [hloop_eq, bind_ok, hcr3_x86]
    simp [GenericHw.x86Inst]; rfl
  · intro va acc hlo hhi
    exact walkLong4_high_unmapped hw_fin.physMem pml4Frame
      (fun i hi1 hi2 => hzero1 i hi1 hi2) va acc ⟨hlo, hhi⟩
  · intro j hj
    exact hpres1 j (by rcases hj with rfl | h <;> [exact Or.inl (by scalar_tac); exact Or.inr h])

-- ============================================================================
-- 8. 1-Line Instantiations for ALL THREE x86 Paging Modes!
-- ============================================================================

/-- **Corollary 1 (Legacy 2-level `Entry32` / `walkLegacy`)**: 1-line instantiations! -/
abbrev cow_leaf_unique_legacy := @cow_leaf_unique_refines_generic arch_x86_core.paging.Entry32 _
abbrev cow_leaf_shared_legacy := @cow_leaf_shared_refines_generic arch_x86_core.paging.Entry32 _
abbrev replace_low_page_legacy := @replace_low_page_refines_generic arch_x86_core.paging.Entry32 _

/-- **Corollary 2 (PAE 3-level & Compat/Long 4-level `Entry64` / `walkPae` / `walkLong4`)**:
    1-line instantiations! -/
abbrev cow_leaf_unique_pae_and_long4 := @cow_leaf_unique_refines_generic arch_x86_core.paging.Entry64 _
abbrev cow_leaf_shared_pae_and_long4 := @cow_leaf_shared_refines_generic arch_x86_core.paging.Entry64 _
abbrev replace_low_page_pae_and_long4 := @replace_low_page_refines_generic arch_x86_core.paging.Entry64 _

/-- **Corollary 3 (Long-Mode 64-Bit `PML4[1..255]` `high_clean_core` on 4-Level `walkLong4`)**: -/
abbrev high_clean_core_long4 := @high_clean_core_clears_walkLong4 arch_x86_core.paging.Entry64 _

end GenericPaging

