import ArchX86Core
import ArchAbiSpec
import GenericPaging
import DispatchRefinement
import CoreRefinement

/-!
# Mode-Generic Verification of `live_paging.fork_current` & `live_paging.free_user_pages`

Discharges `TopLevel.todo_fork_activate_clean_dispatch_refines` across ALL 3 x86 paging modes
(`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long) with ZERO `sorry` and ZERO axioms.
-/

namespace ForkCleanRefinement

open Aeneas Aeneas.Std Aeneas.Std.Result
open GenericPaging
open DispatchRefinement
open X86.PageWalk

-- ============================================================================
-- 1. Mode-Generic Self-Recursive Root Slot & PML4 Window Helpers
-- ============================================================================

def rootBaseIdx (E : Type) [EntryModel E] : Nat :=
  if EntryModel.isPae (E := E) then 787968 else 786432

def userRootCount (E : Type) [EntryModel E] : Nat :=
  if EntryModel.isPae (E := E) then 3 else 768

private lemma usize_add_eq (a b c : Std.Usize) (h1 : a.val + b.val = c.val)
    (h2 : a.val + b.val < 2 ^ UScalarTy.Usize.numBits) : (a + b : Result Std.Usize) = ok c := by
  simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
  split_ifs with h
  · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
  · exfalso; apply h; rw [decide_eq_true_eq]; exact h2

private lemma usize_sub_eq (a b c : Std.Usize) (h1 : b.val ≤ a.val) (h2 : a.val - b.val = c.val)
    (h3 : a.val - b.val < 2 ^ UScalarTy.Usize.numBits) : (a - b : Result Std.Usize) = ok c := by
  simp only [HSub.hSub, Sub.sub, UScalar.sub]
  split_ifs with h1'
  · exfalso; omega
  · congr 1; apply UScalar.eq_of_val_eq
    change (a.val - b.val) % 2 ^ UScalarTy.Usize.numBits = c.val
    rw [Nat.mod_eq_of_lt h3]; exact h2

private lemma usize_mul_eq (a b c : Std.Usize) (h1 : a.val * b.val = c.val)
    (h2 : a.val * b.val < 2 ^ UScalarTy.Usize.numBits) : (a * b : Result Std.Usize) = ok c := by
  simp only [HMul.hMul, Mul.mul, UScalar.mul, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds, Result.ofOption]
  split_ifs with h
  · dsimp only; congr 1; exact UScalar.eq_of_val_eq h1
  · exfalso; apply h; rw [decide_eq_true_eq]; exact h2

private lemma mode_eq_eval (m1 m2 : arch_x86_core.paging.CoreCpuMode) :
    arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq m1 m2 =
    ok (match m1, m2 with
        | .Legacy, .Legacy => true | .Pae, .Pae => true | .Compat, .Compat => true | _, _ => false) := by
  unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
  cases m1 <;> cases m2 <;> simp [arch_x86_core.paging.CoreCpuMode.read_discriminant]

private lemma is_pae_mode_eval (p : arch_x86_core.paging.CpuPaging) :
    arch_x86_core.paging.CpuPaging.is_pae p =
    ok (match p.mode with | arch_x86_core.paging.CoreCpuMode.Legacy => false | _ => true) := by
  cases hm : p.mode <;>
    simp [arch_x86_core.paging.CpuPaging.is_pae, core.cmp.PartialEq.ne.trait_default,
          core.cmp.PartialEq.ne.default, mode_eq_eval, hm]

private lemma genericInv_of_fields_eq {E : Type} [EntryModel E]
    (hw hw' : GenericHw E) (hinv : GenericInv hw)
    (hram : hw'.ram = hw.ram) (hrf : hw'.rootFrame = hw.rootFrame)
    (hzf : hw'.zeroFrame = hw.zeroFrame) (his : hw'.isShared = hw.isShared)
    (hmach : hw'.machine = hw.machine)
    (hcr0 : hw'.cr0 = hw.cr0) (hcr4 : hw'.cr4 = hw.cr4)
    (hkf : hw'.kernelFrames = hw.kernelFrames)
    (htlb : hw'.tlb = hw.tlb ∨ hw'.tlb = fun _ => none)
    (hrefs : ∀ f, hw'.refs f < 2 ^ 32)
    (hcr3 : hw'.cr3 = hw.cr3 := by rfl)
    (hefer : hw'.eferLma = hw.eferLma := by rfl) :
    GenericInv hw' := by
  have hupde : ∀ idx, userPde hw' idx = userPde hw idx := fun idx => by
    unfold userPde; rw [hram, hrf]
  have hlf : ∀ idx, leafPtFrame hw' idx = leafPtFrame hw idx := fun idx => by
    unfold leafPtFrame; rw [hupde]
  have hpm : hw'.physMem = hw.physMem := by unfold GenericHw.physMem; rw [hram]
  have hpae : hw'.paeEnabled = hw.paeEnabled := by unfold GenericHw.paeEnabled; rw [hcr4]
  have hwalk : ∀ va acc, hw'.hwWalk va acc = hw.hwWalk va acc := fun va acc => by
    unfold GenericHw.hwWalk; rw [hpae, hpm, hrf]
  exact
    { walk_leaf_slot := fun idx acc hi hp hw_ hpd hacc => by
        rw [hpm, hrf, hlf]; rw [hupde] at hp hw_; rw [hram, hrf] at hpd
        exact hinv.walk_leaf_slot idx acc hi hp hw_ hpd hacc
      ram_hi_zero := by rw [hram]; exact hinv.ram_hi_zero
      pt_not_root := fun idx hi hp => by rw [hlf, hrf]; rw [hupde] at hp; exact hinv.pt_not_root idx hi hp
      pt_not_pd := fun idx k hi hp hpae hk => by rw [hlf, hram, hrf]; rw [hupde] at hp; exact hinv.pt_not_pd idx k hi hp hpae hk
      pt_not_zero := fun idx hi hp => by rw [hlf, hzf]; rw [hupde] at hp; exact hinv.pt_not_zero idx hi hp
      pt_not_shared := fun idx hi hp => by rw [his, hlf]; rw [hupde] at hp; exact hinv.pt_not_shared idx hi hp
      pt_not_data := fun idx j hi hj hpi hpj => by
        rw [hlf, hlf, hram]; rw [hupde] at hpi hpj; exact hinv.pt_not_data idx j hi hj hpi hpj
      pt_unique := fun idx j hi hj hne hpi hpj => by
        rw [hlf, hlf]; rw [hupde] at hpi hpj; exact hinv.pt_unique idx j hi hj hne hpi hpj
      refs_lt_max := hrefs
      root_not_zero := by rw [hrf, hzf]; exact hinv.root_not_zero
      root_ne_null := by rw [hrf]; exact hinv.root_ne_null
      pt_ne_null := fun idx hi hp => by rw [hlf]; rw [hupde] at hp; exact hinv.pt_ne_null idx hi hp
      root_not_shared := by rw [his, hrf]; exact hinv.root_not_shared
      root_not_data := fun idx hi hp => by rw [hlf, hram, hrf]; rw [hupde] at hp; exact hinv.root_not_data idx hi hp
      legacy_root_self := by rw [hram, hrf]; exact hinv.legacy_root_self
      pae_root_self := by rw [hram, hrf]; exact hinv.pae_root_self
      pae_pd_not_root := by rw [hram, hrf]; exact hinv.pae_pd_not_root
      pae_phys_bits := by rw [hmach, hram, hrf]; exact hinv.pae_phys_bits
      cr4_pae_matches := by rw [hpae]; exact hinv.cr4_pae_matches
      cr0_pg_on := by rw [hcr0]; exact hinv.cr0_pg_on
      tlb_coherent := fun va acc fr pr h => by
        rcases htlb with ht | ht
        · rw [ht] at h; rw [hwalk]; exact hinv.tlb_coherent va acc fr pr h
        · rw [ht] at h; cases h
      kernel_not_root := by rw [hkf, hrf]; exact hinv.kernel_not_root
      kernel_not_pt := fun idx hi hp => by rw [hkf, hlf]; rw [hupde] at hp; exact hinv.kernel_not_pt idx hi hp
      kernel_not_data := fun idx hi hp => by rw [hkf, hlf, hram]; rw [hupde] at hp; exact hinv.kernel_not_data idx hi hp
      pae_pml4_mapped := by rw [hram, hrf]; exact hinv.pae_pml4_mapped
      pae_pml4_disjoint := fun hpe => by
        have hd := hinv.pae_pml4_disjoint hpe
        dsimp only at hd ⊢
        rw [hram, hrf, hzf, his, hkf]
        refine ⟨hd.1, hd.2.1, hd.2.2.1, hd.2.2.2.1, hd.2.2.2.2.1, ?_⟩
        intro idx hi hp
        have hp' : EntryModel.isPresent (userPde hw idx) = true := by rwa [hupde] at hp
        have h1 := hd.2.2.2.2.2 idx hi hp'
        rw [hlf]; exact h1
      pae_cr3_valid := fun hpe => by
        have hv := hinv.pae_cr3_valid hpe
        have hcr3f : hw'.cr3Frame = hw.cr3Frame := by unfold GenericHw.cr3Frame; rw [hcr3]
        rw [hcr3f, hram, hrf, hefer, hkf]; exact hv }

/-- Helper to clear the TLB without ambiguous `{ ... with ... }` metavariables. -/
abbrev flushTlb {E : Type} [EntryModel E] (hw : GenericHw E) : GenericHw E :=
  { hw with tlb := fun _ => none }

@[simp] private lemma rootFrame_flushTlb {E : Type} [EntryModel E] (hw : GenericHw E) :
    (flushTlb hw).rootFrame = hw.rootFrame := rfl

@[simp] private lemma cr3Frame_flushTlb {E : Type} [EntryModel E] (hw : GenericHw E) :
    (flushTlb hw).cr3Frame = hw.cr3Frame := rfl

@[simp] private lemma userPde_flushTlb {E : Type} [EntryModel E] (hw : GenericHw E) (idx : Nat) :
    userPde (flushTlb hw) idx = userPde hw idx := rfl

@[simp] private lemma leafPtFrame_flushTlb {E : Type} [EntryModel E] (hw : GenericHw E) (idx : Nat) :
    leafPtFrame (flushTlb hw) idx = leafPtFrame hw idx := rfl

@[simp] private lemma physMem_flushTlb {E : Type} [EntryModel E] (hw : GenericHw E) :
    (flushTlb hw).physMem = hw.physMem := rfl

/-- TLB coherence restricted to the self-recursive root-table window (`rootBaseIdx E + k`). -/
def TlbCoherentOnRoot {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  ∀ (k : Nat) (acc : Access) (fr : BitVec 64) (pr : Perms),
    k < EntryModel.epp E →
    hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E)) &&& 0xFFFF_FFFF_FFFF_F000#64) = some (fr, pr) →
    (if pr.allows acc then some (fr, BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E))) else none) =
      hw.hwWalk (BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E)) acc

/-- TLB coherence restricted to the PAE PML4 window (`0xC060_5000 + idx * 8`). -/
def TlbCoherentOnPml4 {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  ∀ (idx : Nat) (acc : Access) (fr : BitVec 64) (pr : Perms),
    idx < 512 →
    hw.tlb (BitVec.setWidth 64 (BitVec.ofNat 32 (3227537408 + idx * 8)) &&& 0xFFFF_FFFF_FFFF_F000#64) = some (fr, pr) →
    (if pr.allows acc then some (fr, BitVec.setWidth 12 (BitVec.ofNat 32 (3227537408 + idx * 8))) else none) =
      hw.hwWalk (BitVec.ofNat 32 (3227537408 + idx * 8)) acc

lemma tlbCoherentOnRoot_of_inv {E : Type} [EntryModel E] (hw : GenericHw E) (hinv : GenericInv hw) :
    TlbCoherentOnRoot hw :=
  fun _ acc fr pr _ h => hinv.tlb_coherent _ acc fr pr h

lemma tlbCoherentOnPml4_of_inv {E : Type} [EntryModel E] (hw : GenericHw E) (hinv : GenericInv hw) :
    TlbCoherentOnPml4 hw :=
  fun _ acc fr pr _ h => hinv.tlb_coherent _ acc fr pr h

/-- `TlbCoherentOnRoot` is preserved whenever `tlb`, `cr4`, `rootFrame`, and the self-recursive
    root entry (`rootFrame[768]` in Legacy or `rootFrame[3]` in PAE) are unchanged. -/
lemma tlbCoherentOnRoot_of_root_self_eq {E : Type} [EntryModel E]
    (hw hw' : GenericHw E)
    (hinv : GenericInv (flushTlb hw))
    (htlb : TlbCoherentOnRoot hw)
    (htlb_eq : hw'.tlb = hw.tlb) (hcr4 : hw'.cr4 = hw.cr4) (hrf : hw'.rootFrame = hw.rootFrame)
    (hge : ∀ k, k ≥ userRootCount E → hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k) :
    TlbCoherentOnRoot hw' := by
  intro k acc fr pr hk htc
  rw [htlb_eq] at htc
  have h1 := htlb k acc fr pr hk htc
  rw [h1]
  have hpae_eq : hw'.paeEnabled = hw.paeEnabled := by unfold GenericHw.paeEnabled; rw [hcr4]
  have hpae_m : hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
  unfold GenericHw.hwWalk; rw [hpae_eq, hpae_m, hrf]
  cases hp : EntryModel.isPae (E := E)
  · simp only [Bool.false_eq_true, ↓reduceIte]
    have hrb : rootBaseIdx E = 786432 := by simp [rootBaseIdx, hp]
    have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    have huc : userRootCount E = 768 := by simp [userRootCount, hp]
    rw [hepp] at hk; rw [hrb, heb]
    have hpd : ((BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) >>> 22).toNat = 768 := by
      simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]; omega
    have hpt : (((BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) >>> 12) &&& 0x3FF#32).toNat = 768 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h1023 : (1023 : Nat) % 2 ^ 32 = 2 ^ 10 - 1 := by decide
      rw [h1023, Nat.and_two_pow_sub_one_eq_mod]; omega
    obtain ⟨_, _, hf768⟩ := hinv.legacy_root_self hp
    have h768 : hw'.ram hw.rootFrame 768 = hw.ram hw.rootFrame 768 := hge 768 (by omega)
    unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
    have hrf' : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := hf768
    rw [hpd, hpt, h768, hrf', h768]
  · simp only [↓reduceIte]
    have hrb : rootBaseIdx E = 787968 := by simp [rootBaseIdx, hp]
    have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    have huc : userRootCount E = 3 := by simp [userRootCount, hp]
    rw [hepp] at hk; rw [hrb, heb]
    have hpdpt : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 30).toNat = 3 := by
      simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]; omega
    have hpd : (((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 21) &&& 0x1FF#32).toNat = 3 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
      rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
    have hpt : (((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 12) &&& 0x1FF#32).toNat = 3 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
      rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
    obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
    simp only [rootFrame_flushTlb] at hf3
    have h3 : hw'.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 := hge 3 (by omega)
    unfold walkNormalRootMem GenericHw.physMem; dsimp only
    rw [hpdpt, hpd, hpt, h3, hf3, h3, hf3, h3]

private lemma entry_present_eq {E : Type} [EntryModel E] (e : E) :
    (EntryModel.inst (E := E)).present e = ok (EntryModel.isPresent (EntryModel.toRaw e)) := by
  rw [EntryModel.present_def]
  unfold arch_x86_core.paging.Entry.present.default
  have hfp : arch_x86_core.paging.flags.PRESENT = ok 0x1#u64 := by
    unfold arch_x86_core.paging.flags.PRESENT; rfl
  rw [EntryModel.raw_eq, hfp]; simp only [bind_ok, lift]
  unfold EntryModel.isPresent
  by_cases h0 : (EntryModel.toRaw e &&& 1#64) = 0#64
  · have h0u : (⟨EntryModel.toRaw e⟩ : Std.U64) &&& 1#u64 = 0#u64 := by
      apply UScalar.eq_of_val_eq
      change (EntryModel.toRaw e).toNat &&& 1 = 0
      simpa [BitVec.toNat_and] using congrArg BitVec.toNat h0
    simp [h0, h0u]
  · have hne : (⟨EntryModel.toRaw e⟩ : Std.U64) &&& 1#u64 ≠ 0#u64 := by
      intro heq; apply h0; apply BitVec.eq_of_toNat_eq
      have hv := congrArg UScalar.val heq
      change (EntryModel.toRaw e).toNat &&& 1 = 0 at hv
      simpa [BitVec.toNat_and] using hv
    have hne' : ((⟨EntryModel.toRaw e⟩ : Std.U64) &&& 1#u64 != 0#u64) = true := by
      simp [bne_iff_ne, hne]
    simp [h0, hne']

/-- Walking the self-recursive root slot `rootBaseIdx E + k` (`k < epp E`) in `walkMode E`
    resolves directly to `(hw.rootFrame, k * entryBytes E)` for Ring-0 reads & writes. -/
lemma walk_root_slot_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (k : Nat) (acc : Access)
    (hinv : GenericInv hw) (hk : k < EntryModel.epp E)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    walkMode E hw.physMem hw.rootFrame
      (BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E)) acc =
    some (hw.rootFrame, BitVec.ofNat 12 (k * EntryModel.entryBytes E)) := by
  unfold walkMode
  cases hp : EntryModel.isPae (E := E)
  · -- Legacy (`Entry32`, 2-level `walkLegacy`)
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hrb : rootBaseIdx E = 786432 := by simp [rootBaseIdx, hp]
    have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    rw [hrb, heb]; rw [hepp] at hk
    obtain ⟨hp768, hw768, hf768⟩ := hinv.legacy_root_self hp
    have hw32 : ((BitVec.setWidth 32 (hw.ram hw.rootFrame 768) &&& 0x2#32) != 0#32) = true := by
      simp only [bne_iff_ne, ne_eq]
      intro h0; apply hw768
      have hhi := hinv.ram_hi_zero hp hw.rootFrame 768
      generalize hw.ram hw.rootFrame 768 = x at h0 hhi ⊢; clear * - h0 hhi; bv_decide
    have hpd : ((BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) >>> 22).toNat = 768 := by
      simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]; omega
    have hpt : (((BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) >>> 12) &&& 0x3FF#32).toNat = 768 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h1023 : (1023 : Nat) % 2 ^ 32 = 2 ^ 10 - 1 := by decide
      rw [h1023, Nat.and_two_pow_sub_one_eq_mod]; omega
    have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (786432 + k) * 4)) =
        BitVec.ofNat 12 (k * 4) := by
      apply BitVec.eq_of_toNat_eq
      simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
      rw [Nat.mod_eq_of_lt (show 3221225472 + (786432 + k) * 4 < 2 ^ 32 by omega),
          Nat.mod_eq_of_lt (show k * 4 < 2 ^ 12 by omega)]
      omega
    unfold walkLegacy translateLegacy GenericHw.physMem
    dsimp only
    rw [hpd, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hrf' : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := hf768
    rw [hrf', hpt, hp768]
    rcases hacc with rfl | rfl
    · simp [hrf', hoff, Perms.allows, Perms.and, ring0Read]
    · simp [hrf', hoff, Perms.allows, Perms.and, perms32, ring0Write, hw32]
  · -- PAE / Compat (`Entry64`, 3-level `walkNormalRootMem`)
    simp only [↓reduceIte]
    have hrb : rootBaseIdx E = 787968 := by simp [rootBaseIdx, hp]
    have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    rw [hrb, heb]; rw [hepp] at hk
    obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
    have hchk : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
      unfold present64 at hp3
      rcases hacc with rfl | rfl
      · unfold checkPerm64 ring0Read; simp [hp3]
      · unfold checkPerm64 ring0Write
        have hw64 : ((hw.ram hw.rootFrame 3 &&& 0x2#64) != 0#64) = true := by
          simp [bne_iff_ne, hw3]
        simp [hp3, hw64]
    have hpdpt : ((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 30).toNat = 3 := by
      simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]; omega
    have hpd : (((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 21) &&& 0x1FF#32).toNat = 3 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
      rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
    have hpt : (((BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) >>> 12) &&& 0x1FF#32).toNat = 3 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
      rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
    have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + (787968 + k) * 8)) =
        BitVec.ofNat 12 (k * 8) := by
      apply BitVec.eq_of_toNat_eq
      simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
      rw [Nat.mod_eq_of_lt (show 3221225472 + (787968 + k) * 8 < 2 ^ 32 by omega),
          Nat.mod_eq_of_lt (show k * 8 < 2 ^ 12 by omega)]
      omega
    unfold walkNormalRootMem GenericHw.physMem
    dsimp only
    rw [hpdpt, hpd, hpt, hoff, hchk, hf3]
    simp [hchk, hf3]

/-- Mode-generic `live_paging.load_entry` on any root slot `slot = rootBaseIdx E + k` (`k < epp E`),
    requiring only `GenericInv { hw with tlb := fun _ => none }` and `TlbCoherentOnRoot hw`. -/
lemma load_root_slot_generic_nt {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (k : Nat)
    (hinv : GenericInv (flushTlb hw)) (htlb : TlbCoherentOnRoot hw)
    (hk : k < EntryModel.epp E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) hw slot =
    ok (EntryModel.ofRaw (hw.ram hw.rootFrame k)) := by
  have hslot_lt : slot.val < 790000 := by
    rw [hslot_val]
    cases hp : EntryModel.isPae (E := E) <;> simp [rootBaseIdx, EntryModel.epp, hp] at hk ⊢ <;> omega
  rcases EntryModel.slot_address_eq (E := E) slot hslot_lt with ⟨addr, haddr, haddr_val⟩
  have haddr_bv : BitVec.setWidth 32 addr.bv =
      BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have h1 : addr.bv.toNat = addr.val := rfl
    rw [h1, haddr_val, hslot_val]
  have hcr4 : hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
  have hwalk := walk_root_slot_generic { hw with tlb := fun _ => none } k ring0Read hinv hk (Or.inl rfl)
  have hmmu : hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E)) ring0Read =
      some (hw.rootFrame, BitVec.ofNat 12 (k * EntryModel.entryBytes E)) := by
    unfold GenericHw.mmuTranslate; dsimp only
    cases h : hw.tlb _ with
    | none =>
      unfold GenericHw.hwWalk; rw [hcr4]; exact hwalk
    | some fp =>
      rcases fp with ⟨fr, pr⟩
      exact (htlb k ring0Read fr pr hk h).trans (by unfold GenericHw.hwWalk; rw [hcr4]; exact hwalk)
  unfold arch_x86_core.live_paging.load_entry
  simp only [GenericHw.hardwareInst]
  rw [haddr, bind_ok]
  unfold arch_x86_core.live_paging.read_entry_at
  rw [EntryModel.is_pae_eq]
  cases hp : EntryModel.isPae (E := E)
  · have hload32 : (GenericHw.x86Inst E).load core.marker.CopyU32 hw addr = hw.readU32 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hcr4, hp]
    have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    rw [hepp] at hk
    have hoff : (BitVec.ofNat 12 (k * EntryModel.entryBytes E)).toNat / 4 = k := by
      rw [heb, BitVec.toNat_ofNat]; omega
    simp only [hload32, GenericHw.readU32]
    rw [haddr_bv, hmmu]; dsimp only; rw [hoff]
    simp only [Bool.false_eq_true, ↓reduceIte, bind_ok, EntryModel.from_raw_eq]
    have hhi := hinv.ram_hi_zero hp hw.rootFrame k
    have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
        BitVec.setWidth 64 (BitVec.setWidth 32 x) = x := by bv_decide
    change ok (EntryModel.ofRaw (BitVec.setWidth 64 (BitVec.setWidth 32 (hw.ram hw.rootFrame k)))) = _
    rw [hmask _ hhi]
  · have hload64 : (GenericHw.x86Inst E).load core.marker.CopyU64 hw addr = hw.readU64 addr := by
      unfold GenericHw.x86Inst GenericHw.load; simp [hcr4, hp]
    have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    rw [hepp] at hk
    have hoff : (BitVec.ofNat 12 (k * EntryModel.entryBytes E)).toNat / 8 = k := by
      rw [heb, BitVec.toNat_ofNat]; omega
    simp only [hload64, GenericHw.readU64]
    rw [haddr_bv, hmmu]; dsimp only; rw [hoff]
    simp only [↓reduceIte, bind_ok, EntryModel.from_raw_eq]

/-- Mode-generic `live_paging.load_entry` on any root slot `slot = rootBaseIdx E + k` (`k < epp E`). -/
lemma load_root_slot_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (k : Nat)
    (hinv : GenericInv hw) (hk : k < EntryModel.epp E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) hw slot =
    ok (EntryModel.ofRaw (hw.ram hw.rootFrame k)) :=
  load_root_slot_generic_nt hw slot k
    (genericInv_of_fields_eq hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max)
    (tlbCoherentOnRoot_of_inv hw hinv) hk hslot_val

/-- Mode-generic `live_paging.swap_entry` on any root slot `slot = rootBaseIdx E + k` (`k < epp E`),
    requiring only `GenericInv { hw with tlb := fun _ => none }` and `TlbCoherentOnRoot hw`. -/
lemma swap_root_slot_generic_nt {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (k : Nat) (newE : E)
    (hinv : GenericInv (flushTlb hw)) (htlb : TlbCoherentOnRoot hw)
    (hk : k < EntryModel.epp E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) hw slot newE =
    ok (EntryModel.ofRaw (hw.ram hw.rootFrame k),
        { hw with ram := fun f i => if f = hw.rootFrame ∧ i = k then EntryModel.toRaw newE else hw.ram f i }) := by
  have hslot_lt : slot.val < 790000 := by
    rw [hslot_val]
    cases hp : EntryModel.isPae (E := E) <;> simp [rootBaseIdx, EntryModel.epp, hp] at hk ⊢ <;> omega
  rcases EntryModel.slot_address_eq (E := E) slot hslot_lt with ⟨addr, haddr, haddr_val⟩
  have haddr_bv : BitVec.setWidth 32 addr.bv =
      BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have h1 : addr.bv.toNat = addr.val := rfl
    rw [h1, haddr_val, hslot_val]
  have hcr4 : hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
  have hwalk := walk_root_slot_generic { hw with tlb := fun _ => none } k ring0Write hinv hk (Or.inr rfl)
  have hmmu : hw.mmuTranslate (BitVec.ofNat 32 (3221225472 + (rootBaseIdx E + k) * EntryModel.entryBytes E)) ring0Write =
      some (hw.rootFrame, BitVec.ofNat 12 (k * EntryModel.entryBytes E)) := by
    unfold GenericHw.mmuTranslate; dsimp only
    cases h : hw.tlb _ with
    | none =>
      unfold GenericHw.hwWalk; rw [hcr4]; exact hwalk
    | some fp =>
      rcases fp with ⟨fr, pr⟩
      exact (htlb k ring0Write fr pr hk h).trans (by unfold GenericHw.hwWalk; rw [hcr4]; exact hwalk)
  unfold arch_x86_core.live_paging.swap_entry
  simp only [GenericHw.hardwareInst]
  rw [haddr, bind_ok, EntryModel.is_pae_eq]
  cases hp : EntryModel.isPae (E := E)
  · have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 1024 := by simp [EntryModel.epp, hp]
    rw [hepp] at hk
    have hoff : (BitVec.ofNat 12 (k * EntryModel.entryBytes E)).toNat / 4 = k := by
      rw [heb, BitVec.toNat_ofNat]; omega
    simp only [Bool.false_eq_true, ↓reduceIte, EntryModel.raw_eq, GenericHw.x86Inst, GenericHw.swapU32,
               bind_ok, lift]
    rw [haddr_bv, hmmu]; dsimp only; rw [hoff]
    simp only [bind_ok, EntryModel.from_raw_eq]
    have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
        BitVec.setWidth 64 (BitVec.setWidth 32 x) = x := by bv_decide
    have hnew_w := hmask _ (EntryModel.toRaw_hi newE hp)
    have hold_w := hmask _ (hinv.ram_hi_zero hp hw.rootFrame k)
    simp [hnew_w, hold_w]
  · have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
    have hepp : EntryModel.epp E = 512 := by simp [EntryModel.epp, hp]
    rw [hepp] at hk
    have hoff : (BitVec.ofNat 12 (k * EntryModel.entryBytes E)).toNat / 8 = k := by
      rw [heb, BitVec.toNat_ofNat]; omega
    simp only [↓reduceIte, EntryModel.raw_eq, GenericHw.x86Inst, GenericHw.swapU64, bind_ok]
    rw [haddr_bv, hmmu]; dsimp only; rw [hoff]
    simp [EntryModel.from_raw_eq]

/-- Mode-generic `live_paging.swap_entry` on any root slot `slot = rootBaseIdx E + k` (`k < epp E`). -/
lemma swap_root_slot_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (k : Nat) (newE : E)
    (hinv : GenericInv hw) (hk : k < EntryModel.epp E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) hw slot newE =
    ok (EntryModel.ofRaw (hw.ram hw.rootFrame k),
        { hw with ram := fun f i => if f = hw.rootFrame ∧ i = k then EntryModel.toRaw newE else hw.ram f i }) :=
  swap_root_slot_generic_nt hw slot k newE
    (genericInv_of_fields_eq hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max)
    (tlbCoherentOnRoot_of_inv hw hinv) hk hslot_val

/-- `paging.kernel_root_slot` returns `none` for every user root slot `rootBaseIdx E + k`. -/
lemma kernel_root_slot_user_root {E : Type} [EntryModel E]
    (slot : Std.Usize) (k : Nat) (hk : k < userRootCount E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.paging.kernel_root_slot (EntryModel.inst (E := E)) slot = ok none := by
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
  · have hrb : rootBaseIdx E = 786432 := by simp [rootBaseIdx, hp]
    have huc : userRootCount E = 768 := by simp [userRootCount, hp]
    rw [hrb] at hslot_val; rw [huc] at hk
    have hepp : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
      rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
    have ha := hadd 786432#usize 769#usize 787201#usize (by scalar_tac) (by scalar_tac)
    have hnge : ¬ (787201 ≤ slot.val) := by omega
    simp [hepp, LegacyHardwareModel.root_base_legacy, ha, hnge]
  · have hrb : rootBaseIdx E = 787968 := by simp [rootBaseIdx, hp]
    have huc : userRootCount E = 3 := by simp [userRootCount, hp]
    rw [hrb] at hslot_val; rw [huc] at hk
    have hepp : (EntryModel.inst (E := E)).epp = ok 512#usize := by
      rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
    have ha := hadd 787968#usize 5#usize 787973#usize (by scalar_tac) (by scalar_tac)
    have hnge : ¬ (787973 ≤ slot.val) := by omega
    simp [hepp, HardwareModel.root_base_pae, ha, hnge]

/-- Mode-generic `paging.write_entry` on any user root slot `slot = rootBaseIdx E + k`
    (requiring only `GenericInv { hw with tlb := fun _ => none }` and `TlbCoherentOnRoot hw`). -/
lemma write_user_root_slot_generic_nt {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (k : Nat) (newE : E)
    (hinv : GenericInv (flushTlb hw)) (htlb : TlbCoherentOnRoot hw)
    (hk : k < userRootCount E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E) hw slot newE =
    ok (EntryModel.ofRaw (hw.ram hw.rootFrame k),
        { hw with ram := fun f i => if f = hw.rootFrame ∧ i = k then EntryModel.toRaw newE else hw.ram f i }) := by
  have hk_epp : k < EntryModel.epp E := by
    cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, EntryModel.epp, hp] at hk ⊢ <;> omega
  unfold arch_x86_core.paging.write_entry arch_x86_core.paging.write_live_entry
  simp [swap_root_slot_generic_nt hw slot k newE hinv htlb hk_epp hslot_val,
        kernel_root_slot_user_root slot k hk hslot_val]

/-- Mode-generic `paging.write_entry` on any user root slot `slot = rootBaseIdx E + k`. -/
lemma write_user_root_slot_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (slot : Std.Usize) (k : Nat) (newE : E)
    (hinv : GenericInv hw) (hk : k < userRootCount E) (hslot_val : slot.val = rootBaseIdx E + k) :
    arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E) hw slot newE =
    ok (EntryModel.ofRaw (hw.ram hw.rootFrame k),
        { hw with ram := fun f i => if f = hw.rootFrame ∧ i = k then EntryModel.toRaw newE else hw.ram f i }) :=
  write_user_root_slot_generic_nt hw slot k newE
    (genericInv_of_fields_eq hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max)
    (tlbCoherentOnRoot_of_inv hw hinv) hk hslot_val

/-- Walking the PAE PML4 window (`0xC060_5000 + idx * 8`) in `hw.mmuTranslate`
    resolves to `(frame64 (hw.ram hw.rootFrame 5), idx * 8)`. -/
lemma mmuTranslate_pml4_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (idx : Nat) (acc : Access)
    (hinv : GenericInv (flushTlb hw)) (htlb : TlbCoherentOnPml4 hw)
    (hp : EntryModel.isPae (E := E) = true) (hidx : idx < 512)
    (hacc : acc = ring0Read ∨ acc = ring0Write) :
    hw.mmuTranslate (BitVec.ofNat 32 (3227537408 + idx * 8)) acc =
    some (frame64 (hw.ram hw.rootFrame 5), BitVec.ofNat 12 (idx * 8)) := by
  have hcr4 : hw.paeEnabled = true := hinv.cr4_pae_matches.trans hp
  obtain ⟨hp3, hw3, hf3⟩ := hinv.pae_root_self hp
  obtain ⟨hp5, hw5⟩ := hinv.pae_pml4_mapped hp
  simp only [rootFrame_flushTlb] at hp3 hw3 hf3 hp5 hw5
  have hchk3 : checkPerm64 (hw.ram hw.rootFrame 3) acc = true := by
    unfold present64 at hp3
    rcases hacc with rfl | rfl
    · unfold checkPerm64 ring0Read; simp [hp3]
    · unfold checkPerm64 ring0Write; simp [hp3, bne_iff_ne, hw3]
  have hchk5 : checkPerm64 (hw.ram hw.rootFrame 5) acc = true := by
    unfold present64 at hp5
    rcases hacc with rfl | rfl
    · unfold checkPerm64 ring0Read; simp [hp5]
    · unfold checkPerm64 ring0Write; simp [hp5, bne_iff_ne, hw5]
  have hpdpt : ((BitVec.ofNat 32 (3227537408 + idx * 8)) >>> 30).toNat = 3 := by
    simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (by omega)]; omega
  have hpd : (((BitVec.ofNat 32 (3227537408 + idx * 8)) >>> 21) &&& 0x1FF#32).toNat = 3 := by
    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (by omega)]
    have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hpt : (((BitVec.ofNat 32 (3227537408 + idx * 8)) >>> 12) &&& 0x1FF#32).toNat = 5 := by
    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
    rw [Nat.mod_eq_of_lt (by omega)]
    have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
  have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3227537408 + idx * 8)) = BitVec.ofNat 12 (idx * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    rw [Nat.mod_eq_of_lt (show 3227537408 + idx * 8 < 2 ^ 32 by omega),
        Nat.mod_eq_of_lt (show idx * 8 < 2 ^ 12 by omega)]
    omega
  have hwalk : hw.hwWalk (BitVec.ofNat 32 (3227537408 + idx * 8)) acc =
      some (frame64 (hw.ram hw.rootFrame 5), BitVec.ofNat 12 (idx * 8)) := by
    unfold GenericHw.hwWalk walkNormalRootMem GenericHw.physMem
    simp only [hcr4, ↓reduceIte]
    rw [hpdpt, hchk3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
    rw [hpd, hchk3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3]
    rw [hpt, hchk5]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hoff]
  unfold GenericHw.mmuTranslate; dsimp only
  cases h : hw.tlb _ with
  | none => exact hwalk
  | some fp =>
    rcases fp with ⟨fr, pr⟩
    exact (htlb idx acc fr pr hidx h).trans hwalk

/-- `live_paging.pml4_entry` on `GenericHw E` (when `isPae = true`) reads `ram (frame64 (ram rootFrame 5)) index`. -/
lemma load_pml4_entry_generic_nt {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize)
    (hinv : GenericInv (flushTlb hw)) (htlb : TlbCoherentOnPml4 hw)
    (hp : EntryModel.isPae (E := E) = true) (hidx : index.val < 512) :
    arch_x86_core.live_paging.pml4_entry (GenericHw.hardwareInst E) hw index =
    ok ⟨hw.ram (frame64 (hw.ram hw.rootFrame 5)) index.val⟩ := by
  let prod : Std.Usize := UScalar.ofNat (index.val * 8) (by scalar_tac)
  let addr : Std.Usize := UScalar.ofNat (3227537408 + index.val * 8) (by scalar_tac)
  have hmul : (index * 8#usize : Result Std.Usize) = ok prod :=
    usize_mul_eq index 8#usize prod (by simp [prod]) (by scalar_tac)
  have hadd : (0xC060_5000#usize + prod : Result Std.Usize) = ok addr :=
    usize_add_eq 0xC060_5000#usize prod addr
      (by have hpv : prod.val = index.val * 8 := by simp [prod]
          have hav : addr.val = 3227537408 + index.val * 8 := by simp [addr]
          have hcv : (0xC060_5000#usize).val = 3227537408 := by scalar_tac
          omega)
      (by have hpv : prod.val = index.val * 8 := by simp [prod]
          have hcv : (0xC060_5000#usize).val = 3227537408 := by scalar_tac
          scalar_tac)
  have hlt512 : index < 512#usize := by change index.val < 512; exact hidx
  have hcr4 : hw.paeEnabled = true := hinv.cr4_pae_matches.trans hp
  have hload64 : (GenericHw.x86Inst E).load arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy hw addr =
      hw.readU64 addr := by
    unfold GenericHw.x86Inst GenericHw.load; simp [hcr4]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3227537408 + index.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have : addr.bv.toNat = 3227537408 + index.val * 8 := by change addr.val = _; simp [addr]
    rw [this]
  have hmmu := mmuTranslate_pml4_generic hw index.val ring0Read hinv htlb hp hidx (Or.inl rfl)
  have hoff : (BitVec.ofNat 12 (index.val * 8)).toNat / 8 = index.val := by
    rw [BitVec.toNat_ofNat]; omega
  unfold arch_x86_core.live_paging.pml4_entry
  simp only [GenericHw.hardwareInst, massert, hlt512, ↓reduceIte, bind_ok]
  trans (do let i1 ← index * 8#usize
            let i2 ← 0xC060_5000#usize + i1
            (GenericHw.x86Inst E).load arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy hw i2)
  · rfl
  · rw [hmul, bind_ok, hadd, bind_ok, hload64]
    unfold GenericHw.readU64; rw [haddr_bv, hmmu]; dsimp only; rw [hoff]

lemma load_pml4_entry_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize)
    (hinv : GenericInv hw) (hp : EntryModel.isPae (E := E) = true) (hidx : index.val < 512) :
    arch_x86_core.live_paging.pml4_entry (GenericHw.hardwareInst E) hw index =
    ok ⟨hw.ram (frame64 (hw.ram hw.rootFrame 5)) index.val⟩ :=
  load_pml4_entry_generic_nt hw index
    (genericInv_of_fields_eq hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max)
    (tlbCoherentOnPml4_of_inv hw hinv) hp hidx

/-- `live_paging.set_pml4_entry` on `GenericHw E` writes `entry` to `hw.ram (frame64 (hw.ram hw.rootFrame 5)) index`
    via hardware `mmuTranslate` + `storeU64`. -/
lemma set_pml4_entry_generic_nt {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize) (entry : Std.U64)
    (hinv : GenericInv (flushTlb hw)) (htlb : TlbCoherentOnPml4 hw)
    (hp : EntryModel.isPae (E := E) = true) (hidx : index.val < 512) :
    arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) hw index entry =
    ok { hw with ram := fun f i =>
          if f = frame64 (hw.ram hw.rootFrame 5) ∧ i = index.val then entry.bv else hw.ram f i } := by
  let prod : Std.Usize := UScalar.ofNat (index.val * 8) (by scalar_tac)
  let addr : Std.Usize := UScalar.ofNat (3227537408 + index.val * 8) (by scalar_tac)
  have hmul : (index * 8#usize : Result Std.Usize) = ok prod :=
    usize_mul_eq index 8#usize prod (by simp [prod]) (by scalar_tac)
  have hadd : (0xC060_5000#usize + prod : Result Std.Usize) = ok addr :=
    usize_add_eq 0xC060_5000#usize prod addr
      (by have hpv : prod.val = index.val * 8 := by simp [prod]
          have hav : addr.val = 3227537408 + index.val * 8 := by simp [addr]
          have hcv : (0xC060_5000#usize).val = 3227537408 := by scalar_tac
          omega)
      (by have hpv : prod.val = index.val * 8 := by simp [prod]
          have hcv : (0xC060_5000#usize).val = 3227537408 := by scalar_tac
          scalar_tac)
  have hlt512 : index < 512#usize := by change index.val < 512; exact hidx
  have hcr4 : hw.paeEnabled = true := hinv.cr4_pae_matches.trans hp
  have hstore64 : (GenericHw.x86Inst E).store arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy hw addr entry =
      hw.storeU64 addr entry := by
    unfold GenericHw.x86Inst GenericHw.store; simp [hcr4]
  have haddr_bv : BitVec.setWidth 32 addr.bv = BitVec.ofNat 32 (3227537408 + index.val * 8) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    have : addr.bv.toNat = 3227537408 + index.val * 8 := by change addr.val = _; simp [addr]
    rw [this]
  have hmmu := mmuTranslate_pml4_generic hw index.val ring0Write hinv htlb hp hidx (Or.inr rfl)
  have hoff : (BitVec.ofNat 12 (index.val * 8)).toNat / 8 = index.val := by
    rw [BitVec.toNat_ofNat]; omega
  unfold arch_x86_core.live_paging.set_pml4_entry
  simp only [GenericHw.hardwareInst, massert, hlt512, ↓reduceIte, bind_ok]
  trans (do let i1 ← index * 8#usize
            let address ← 0xC060_5000#usize + i1
            (GenericHw.x86Inst E).store arch_x86_core.paging.Entry64.Insts.CoreMarkerCopy hw address entry)
  · rfl
  · rw [hmul, bind_ok, hadd, bind_ok, hstore64]
    unfold GenericHw.storeU64; rw [haddr_bv, hmmu]; dsimp only; rw [hoff]

lemma set_pml4_entry_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (index : Std.Usize) (entry : Std.U64)
    (hinv : GenericInv hw) (hp : EntryModel.isPae (E := E) = true) (hidx : index.val < 512) :
    arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) hw index entry =
    ok { hw with ram := fun f i =>
          if f = frame64 (hw.ram hw.rootFrame 5) ∧ i = index.val then entry.bv else hw.ram f i } :=
  set_pml4_entry_generic_nt hw index entry
    (genericInv_of_fields_eq hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max)
    (tlbCoherentOnPml4_of_inv hw hinv) hp hidx

/-- Updating a slot inside the PAE PML4 frame (`frame64 (hw.ram hw.rootFrame 5)`)
    preserves `GenericInv { hw' with tlb := fun _ => none }`, `TlbCoherentOnPml4 hw'`,
    and `absGenericHw hw' = absGenericHw hw`. -/
lemma genericInv_update_pml4 {E : Type} [EntryModel E]
    (hw : GenericHw E) (hinv : GenericInv (flushTlb hw))
    (htlb : TlbCoherentOnPml4 hw) (hp : EntryModel.isPae (E := E) = true)
    (idx : Nat) (hidx_ne0 : idx ≠ 0) (val : BitVec 64) :
    let pml4 := frame64 (hw.ram hw.rootFrame 5)
    let hw' : GenericHw E := { hw with ram := fun f i => if f = pml4 ∧ i = idx then val else hw.ram f i }
    GenericInv (flushTlb hw') ∧
    TlbCoherentOnPml4 hw' ∧
    absGenericHw hw' = absGenericHw hw := by
  intro pml4 hw'
  obtain ⟨hpr, hpz, hps, hpk, hppd, hppt⟩ := hinv.pae_pml4_disjoint hp
  simp only [rootFrame_flushTlb, userPde_flushTlb, leafPtFrame_flushTlb] at hpr hpz hps hpk hppd hppt
  have hrf' : hw'.rootFrame = hw.rootFrame := by
    apply GenericHw.rootFrame_update_ram hw _
    intro _
    by_cases hl : hw.eferLma = true
    · simp only [hl, ↓reduceIte]
      exact if_neg (fun h => hidx_ne0 h.2.symm)
    · simp only [hl, ↓reduceIte]
      have hcr3k : hw.kernelFrames hw.cr3Frame = true := by
        have h := (hinv.pae_cr3_valid hp).2; simp [hl, cr3Frame_flushTlb] at h; exact h
      have hne : hw.cr3Frame ≠ pml4 := by
        intro heq; rw [heq] at hcr3k; change hw.kernelFrames pml4 = false at hpk; rw [hcr3k] at hpk; cases hpk
      exact if_neg (fun h => hne h.1)
  have hram_ne : ∀ f, f ≠ pml4 → ∀ i, hw'.ram f i = hw.ram f i := fun f hf i => by
    dsimp only [hw']; simp [hf]
  have hram_r : ∀ k, hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k :=
    fun k => hram_ne hw.rootFrame hpr.symm k
  have hupde : ∀ j, j < 786432 → userPde hw' j = userPde hw j := fun j hj => by
    unfold userPde; simp only [hp, ↓reduceIte, hrf', hram_r]
    split_ifs with hpj
    · exact hram_ne _ (hppd (j / 262144) (by omega) hpj).symm _
    · rfl
  have hlf : ∀ j, j < 786432 → leafPtFrame hw' j = leafPtFrame hw j := fun j hj => by
    unfold leafPtFrame; rw [hupde j hj]
  have hinv' : GenericInv (flushTlb hw') :=
    { walk_leaf_slot := fun j acc hj hpp hpw hpdpt hacc => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb, physMem_flushTlb] at hpp hpw ⊢
        have hpp0 : EntryModel.isPresent (userPde (flushTlb hw) j) = true := by
          simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp
        have hpw0 : (userPde (flushTlb hw) j &&& 0x2#64) ≠ 0#64 := by
          simp only [userPde_flushTlb]; rwa [hupde j hj] at hpw
        have hpdpt0 : EntryModel.isPae (E := E) = true →
            present64 ((flushTlb hw).ram (flushTlb hw).rootFrame (j / 262144)) = true ∧
            ((flushTlb hw).ram (flushTlb hw).rootFrame (j / 262144) &&& 0x2#64) ≠ 0#64 := fun h => by
          have h0 := hpdpt h; simp only [rootFrame_flushTlb] at h0 ⊢; rw [hrf', hram_r] at h0; exact h0
        have hw0 := hinv.walk_leaf_slot j acc hj hpp0 hpw0 hpdpt0 hacc
        simp only [leafPtFrame_flushTlb, physMem_flushTlb, rootFrame_flushTlb] at hw0
        rw [hlf j hj, ← hw0]
        unfold walkMode walkNormalRootMem GenericHw.physMem
        simp only [hp, ↓reduceIte, rootFrame_flushTlb, hrf']
        have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
        rw [heb]
        have hpdpt3 : ((BitVec.ofNat 32 (3221225472 + j * 8)) >>> 30).toNat = 3 := by
          simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
          rw [Nat.mod_eq_of_lt (by omega)]; omega
        have hpd_i : (((BitVec.ofNat 32 (3221225472 + j * 8)) >>> 21) &&& 0x1FF#32).toNat = j / 262144 := by
          simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
          rw [Nat.mod_eq_of_lt (by omega)]
          have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
          rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
        obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
        simp only [rootFrame_flushTlb] at hf3
        have hram_r' : ∀ k, hw'.ram hw.rootFrame k = hw.ram hw.rootFrame k := fun k => hram_ne hw.rootFrame hpr.symm k
        rw [hpdpt3, hpd_i, hram_r' 3, hf3, hram_r' (j / 262144)]
        have hpd_p : present64 (hw.ram hw.rootFrame (j / 262144)) = true := by
          have h := (hpdpt0 hp).1; simp only [rootFrame_flushTlb] at h; exact h
        have hpd_ne := (hppd (j / 262144) (by omega) hpd_p).symm
        simp only [hram_ne _ hpd_ne]
      ram_hi_zero := fun h => absurd h (by rw [hp]; decide)
      pt_not_root := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hpp ⊢
        have h := hinv.pt_not_root j hj (by simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp)
        simp only [leafPtFrame_flushTlb, rootFrame_flushTlb] at h
        rw [hlf j hj, hrf']; exact h
      pt_not_pd := fun j k hj hpp hpe hk => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hpp ⊢
        have h := hinv.pt_not_pd j k hj (by simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp) hpe hk
        simp only [leafPtFrame_flushTlb, rootFrame_flushTlb] at h
        rw [hlf j hj, hrf', hram_r]; exact h
      pt_not_zero := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpp ⊢
        have h := hinv.pt_not_zero j hj (by simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp)
        simp only [leafPtFrame_flushTlb] at h; rw [hlf j hj]; exact h
      pt_not_shared := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpp ⊢
        have h := hinv.pt_not_shared j hj (by simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp)
        simp only [leafPtFrame_flushTlb] at h; rw [hlf j hj]; exact h
      pt_not_data := fun j1 j2 hj1 hj2 hp1 hp2 => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp1 hp2 ⊢
        have hp1'' : EntryModel.isPresent (userPde hw j1) = true := by rwa [hupde j1 hj1] at hp1
        have hp2'' : EntryModel.isPresent (userPde hw j2) = true := by rwa [hupde j2 hj2] at hp2
        have hne_pt : leafPtFrame hw j2 ≠ pml4 := (hppt j2 hj2 hp2'').1.symm
        have h := hinv.pt_not_data j1 j2 hj1 hj2 (by simp only [userPde_flushTlb]; exact hp1'') (by simp only [userPde_flushTlb]; exact hp2'')
        simp only [leafPtFrame_flushTlb] at h
        rw [hlf j1 hj1, hlf j2 hj2, hram_ne _ hne_pt]; exact h
      pt_unique := fun j1 j2 hj1 hj2 hne hp1 hp2 => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp1 hp2 ⊢
        have h := hinv.pt_unique j1 j2 hj1 hj2 hne
          (by simp only [userPde_flushTlb]; rwa [hupde j1 hj1] at hp1)
          (by simp only [userPde_flushTlb]; rwa [hupde j2 hj2] at hp2)
        simp only [leafPtFrame_flushTlb] at h
        rw [hlf j1 hj1, hlf j2 hj2]; exact h
      refs_lt_max := hinv.refs_lt_max
      root_not_zero := by
        have h := hinv.root_not_zero; simp only [rootFrame_flushTlb] at h ⊢; rw [hrf']; exact h
      root_ne_null := by
        have h := hinv.root_ne_null; simp only [rootFrame_flushTlb] at h ⊢; rw [hrf']; exact h
      pt_ne_null := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpp ⊢
        have h := hinv.pt_ne_null j hj (by simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp)
        simp only [leafPtFrame_flushTlb] at h; rw [hlf j hj]; exact h
      root_not_shared := by
        have h := hinv.root_not_shared; simp only [rootFrame_flushTlb] at h ⊢; rw [hrf']; exact h
      root_not_data := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hpp ⊢
        have hpp'' : EntryModel.isPresent (userPde hw j) = true := by rwa [hupde j hj] at hpp
        have hne_pt : leafPtFrame hw j ≠ pml4 := (hppt j hj hpp'').1.symm
        have h := hinv.root_not_data j hj (by simp only [userPde_flushTlb]; exact hpp'')
        simp only [leafPtFrame_flushTlb, rootFrame_flushTlb] at h
        rw [hlf j hj, hram_ne _ hne_pt, hrf']; exact h
      legacy_root_self := fun h => absurd h (by rw [hp]; decide)
      pae_root_self := fun hpe => by
        have h := hinv.pae_root_self hpe; simp only [rootFrame_flushTlb] at h ⊢
        rw [hrf', hram_ne hw.rootFrame hpr.symm 3]; exact h
      pae_pd_not_root := fun hpe k hk => by
        have h := hinv.pae_pd_not_root hpe k hk; simp only [rootFrame_flushTlb] at h ⊢
        rw [hrf', hram_ne hw.rootFrame hpr.symm k]; exact h
      pae_phys_bits := fun hpe => by
        obtain ⟨h1, h2, h3⟩ := hinv.pae_phys_bits hpe
        simp only [rootFrame_flushTlb] at h3 ⊢
        exact ⟨h1, h2, fun k hk => by rw [hrf', hram_ne hw.rootFrame hpr.symm k]; exact h3 k hk⟩
      cr4_pae_matches := hinv.cr4_pae_matches
      cr0_pg_on := hinv.cr0_pg_on
      tlb_coherent := fun _ _ _ _ h => by cases h
      kernel_not_root := by
        have h := hinv.kernel_not_root; simp only [rootFrame_flushTlb] at h ⊢; rw [hrf']; exact h
      kernel_not_pt := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpp ⊢
        have h := hinv.kernel_not_pt j hj (by simp only [userPde_flushTlb]; rwa [hupde j hj] at hpp)
        simp only [leafPtFrame_flushTlb] at h; rw [hlf j hj]; exact h
      kernel_not_data := fun j hj hpp => by
        simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpp ⊢
        have hpp'' : EntryModel.isPresent (userPde hw j) = true := by rwa [hupde j hj] at hpp
        have hne_pt : leafPtFrame hw j ≠ pml4 := (hppt j hj hpp'').1.symm
        have h := hinv.kernel_not_data j hj (by simp only [userPde_flushTlb]; exact hpp'')
        simp only [leafPtFrame_flushTlb] at h; rw [hlf j hj, hram_ne _ hne_pt]; exact h
      pae_pml4_mapped := fun hpe => by
        have h := hinv.pae_pml4_mapped hpe; simp only [rootFrame_flushTlb] at h ⊢
        rw [hrf', hram_ne hw.rootFrame hpr.symm 5]; exact h
      pae_pml4_disjoint := fun hpe => by
        have hd := hinv.pae_pml4_disjoint hpe
        simp only [rootFrame_flushTlb, userPde_flushTlb, leafPtFrame_flushTlb] at hd ⊢
        rw [hrf']
        have hr5 : hw'.ram hw.rootFrame 5 = hw.ram hw.rootFrame 5 := hram_ne hw.rootFrame hpr.symm 5
        rw [hr5]
        refine ⟨hpr, hpz, hps, hpk, fun k hk hpk' => by
          rw [hram_ne hw.rootFrame hpr.symm k] at hpk' ⊢; exact hppd k hk hpk', ?_⟩
        intro j hj hpp
        have hpp' : EntryModel.isPresent (userPde hw j) = true := by rwa [hupde j hj] at hpp
        have hne_pt : leafPtFrame hw j ≠ pml4 := (hppt j hj hpp').1.symm
        rw [hlf j hj, hram_ne _ hne_pt]; exact hppt j hj hpp'
      pae_cr3_valid := fun hpe => by
        have hv := hinv.pae_cr3_valid hpe
        have hcr3' : (flushTlb hw').cr3Frame = hw.cr3Frame := rfl
        simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hv ⊢
        rw [show hw'.cr3Frame = hw.cr3Frame from rfl]
        refine ⟨?_, ?_⟩
        · rw [hrf', hram_ne hw.rootFrame hpr.symm 6]; exact hv.1
        · rw [show hw'.eferLma = hw.eferLma from rfl]
          by_cases hl : hw.eferLma = true
          · simp only [hl, ↓reduceIte] at hv ⊢
            have hram0 : hw'.ram hw.cr3Frame 0 = hw.ram hw.cr3Frame 0 := by
              dsimp only [hw']; exact if_neg (fun h => hidx_ne0 h.2.symm)
            rw [hrf', hram_ne hw.rootFrame hpr.symm 5, hram0]; exact hv.2
          · simp only [hl, ↓reduceIte] at hv ⊢; exact hv.2 }
  have htlb' : TlbCoherentOnPml4 hw' := by
    intro i acc fr pr hi htc
    have h1 := htlb i acc fr pr hi htc
    rw [h1]; unfold GenericHw.hwWalk walkNormalRootMem GenericHw.physMem
    have hcr4 : hw.paeEnabled = true := hinv.cr4_pae_matches.trans hp
    have hcr4_eq : hw'.cr4 = hw.cr4 := rfl
    simp only [GenericHw.paeEnabled] at hcr4 ⊢
    simp only [hcr4_eq, hcr4, ↓reduceIte]
    have hpdpt : ((BitVec.ofNat 32 (3227537408 + i * 8)) >>> 30).toNat = 3 := by
      simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]; omega
    have hpd : (((BitVec.ofNat 32 (3227537408 + i * 8)) >>> 21) &&& 0x1FF#32).toNat = 3 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
      rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
    have hpt : (((BitVec.ofNat 32 (3227537408 + i * 8)) >>> 12) &&& 0x1FF#32).toNat = 5 := by
      simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
      rw [Nat.mod_eq_of_lt (by omega)]
      have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
      rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
    obtain ⟨_, _, hf3⟩ := hinv.pae_root_self hp
    simp only [rootFrame_flushTlb] at hf3
    have hr3 : hw'.ram hw.rootFrame 3 = hw.ram hw.rootFrame 3 := hram_ne hw.rootFrame hpr.symm 3
    have hr5 : hw'.ram hw.rootFrame 5 = hw.ram hw.rootFrame 5 := hram_ne hw.rootFrame hpr.symm 5
    rw [hrf', hpdpt, hpd, hpt, hr3, hf3, hr3, hf3, hr5]
  have habs' : absGenericHw hw' = absGenericHw hw := by
    have hz : hw'.ram hw'.zeroFrame = hw.ram hw.zeroFrame := funext (hram_ne hw.zeroFrame hpz.symm)
    unfold absGenericHw
    refine congr (congr (congr (congrArg (ArchAbiSpec.State.mk ()) ?_) ?_) rfl) hz
    · funext _ va; unfold absUserPage; dsimp only
      by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hv, and_self, ↓reduceIte]
        have hj : va.toNat / 4096 < 786432 := hv.2
        rw [hupde _ hj]
        by_cases hpp : EntryModel.isPresent (userPde hw (va.toNat / 4096)) = true
        · simp only [hpp, ↓reduceIte]
          have hpt_ne : leafPtFrame hw (va.toNat / 4096) ≠ pml4 := (hppt _ hj hpp).1.symm
          have hdat_ne : EntryModel.frameOf E (hw.ram (leafPtFrame hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096))) ≠ pml4 :=
            (hppt _ hj hpp).2.symm
          rw [hlf _ hj, hram_ne _ hpt_ne]
          unfold decodeLeafPte; dsimp only
          have hdat : hw'.ram (EntryModel.frameOf E (hw.ram (leafPtFrame hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) =
                      hw.ram (EntryModel.frameOf E (hw.ram (leafPtFrame hw (va.toNat / 4096)) (leafPtIdx E (va.toNat / 4096)))) :=
            funext (hram_ne _ hdat_ne)
          have hz_eq : hw'.zeroFrame = hw.zeroFrame := rfl
          have hz' : hw'.ram hw.zeroFrame = hw.ram hw.zeroFrame := funext (hram_ne hw.zeroFrame hpz.symm)
          simp only [hz_eq, hdat, hz']
        · simp [hpp]
      · simp [hv]
    · funext f; split_ifs with hf
      · exact funext (hram_ne f (by intro heq; subst heq; change hw.isShared pml4 = false at hps; rw [hps] at hf; exact Bool.false_ne_true hf))
      · exact hz
  exact ⟨hinv', htlb', habs'⟩

/-- The per-core `temp_window()` alias slot (`0xC0C0_0000`, PTE slot `789504`, word `0` of the
    kernel PT at root index `6` in PAE / `771` in Legacy) is wired to a non-root leaf PT whose
    slot `0` is not present. -/
def TempAliasClear {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  let rIdx := if EntryModel.isPae (E := E) then 6 else 771
  EntryModel.isPresent (hw.ram hw.rootFrame rIdx) = true ∧
  EntryModel.frameOf E (hw.ram hw.rootFrame rIdx) ≠ hw.rootFrame ∧
  EntryModel.isPresent (hw.ram (EntryModel.frameOf E (hw.ram hw.rootFrame rIdx)) 0) = false

/-- Mode-generic `live_paging.clear_high_user_alias_in`: when the `temp_window()` alias slot
    is clear, returns `ok hw` unchanged! -/
lemma clear_high_user_alias_in_generic {E : Type} [EntryModel E]
    (hw : GenericHw E) (hinv : GenericInv hw)
    (hclear : TempAliasClear hw) :
    arch_x86_core.live_paging.clear_high_user_alias_in (GenericHw.hardwareInst E) EntryModel.inst hw = ok hw := by
  have hpg : arch_x86_core.arch_abi.PAGE_SIZE = 4096#usize := by
    unfold arch_x86_core.arch_abi.PAGE_SIZE; rfl
  have hdiv : (0xC0C0_0000#usize / 4096#usize : Result Std.Usize) = ok 789504#usize := by
    simp only [HDiv.hDiv, UScalar.div]
    have hne : ((4096#usize).bv != 0) = true := by decide
    simp only [hne, ↓reduceIte]; congr 1
  rcases EntryModel.slot_address_eq (E := E) 789504#usize (by decide) with ⟨addr, hslot, haddr_v⟩
  have haddr_bv : BitVec.setWidth 32 addr.bv =
      BitVec.ofNat 32 (3221225472 + 789504 * EntryModel.entryBytes E) := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_setWidth, BitVec.toNat_ofNat]
    change addr.val % 2 ^ 32 = _
    rw [haddr_v]; rfl
  let rIdx : Nat := if EntryModel.isPae (E := E) then 6 else 771
  let tempPt : BitVec 64 := EntryModel.frameOf E (hw.ram hw.rootFrame rIdx)
  obtain ⟨hpt_p, _, hslot0_np⟩ := hclear
  have hpae : hw.paeEnabled = EntryModel.isPae (E := E) := hinv.cr4_pae_matches
  have hmmu_eq : ∀ va acc, hw.mmuTranslate va acc = walkMode E hw.physMem hw.rootFrame va acc := by
    intro va acc
    have hwalk_eq : hw.hwWalk va acc = walkMode E hw.physMem hw.rootFrame va acc := by
      unfold GenericHw.hwWalk walkMode; rw [hpae]
    unfold GenericHw.mmuTranslate; dsimp only
    cases htlb : hw.tlb (BitVec.setWidth 64 va &&& 0xFFFF_FFFF_FFFF_F000#64) with
    | none => exact hwalk_eq
    | some fp =>
      obtain ⟨fr, pm⟩ := fp
      dsimp only; rw [hinv.tlb_coherent va acc fr pm htlb, hwalk_eq]
  have hload : arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) hw 789504#usize =
      ok (EntryModel.ofRaw (hw.ram tempPt 0)) := by
    unfold arch_x86_core.live_paging.load_entry
    simp only [GenericHw.hardwareInst]
    rw [hslot, bind_ok]
    unfold arch_x86_core.live_paging.read_entry_at
    rw [EntryModel.is_pae_eq]
    cases hp : EntryModel.isPae (E := E)
    · have hload32 : (GenericHw.x86Inst E).load core.marker.CopyU32 hw addr = hw.readU32 addr := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae, hp]
      have hwalk : walkMode E hw.physMem hw.rootFrame
          (BitVec.ofNat 32 (3221225472 + 789504 * EntryModel.entryBytes E)) ring0Read =
          some (tempPt, 0#12) := by
        unfold walkMode EntryModel.entryBytes; simp only [hp, Bool.false_eq_true, ↓reduceIte]
        unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
        obtain ⟨hp768, _, hf768⟩ := hinv.legacy_root_self hp
        have hfr768 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 768)) = hw.rootFrame := by simpa using hf768
        have hrIdx_eq : rIdx = 771 := by dsimp only [rIdx]; simp [hp]
        have hpt_p' : EntryModel.isPresent (hw.ram hw.rootFrame 771) = true := by simpa [hp] using hpt_p
        have hp771 : present32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = true := by
          unfold present32; unfold EntryModel.isPresent at hpt_p'
          generalize hw.ram hw.rootFrame 771 = x at hpt_p' ⊢; clear * - hpt_p'; bv_decide
        have hfr771 : frame32 (BitVec.setWidth 32 (hw.ram hw.rootFrame 771)) = tempPt := by
          dsimp only [tempPt]; rw [hrIdx_eq]; unfold EntryModel.frameOf EntryModel.addrMask frame32
          simp only [hp, Bool.false_eq_true, ↓reduceIte]
          generalize hw.ram hw.rootFrame 771 = x; clear * - x; bv_decide
        have h0 : ((BitVec.ofNat 32 (3221225472 + 789504 * 4)) >>> 22).toNat = 768 := by decide
        have h1 : ((BitVec.ofNat 32 (3221225472 + 789504 * 4)) >>> 12 &&& 0x3FF#32).toNat = 771 := by decide
        have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + 789504 * 4)) = 0#12 := by decide
        rw [h0, hp768]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfr768, h1, hp771, hfr771, hoff]
        simp [Option.bind, Perms.allows, Perms.and, perms32, ring0Read]
      simp only [hload32, GenericHw.readU32]
      rw [hmmu_eq, haddr_bv, hwalk]
      dsimp only
      simp only [Bool.false_eq_true, ↓reduceIte, bind_ok, EntryModel.from_raw_eq]
      have hhi : (hw.ram tempPt 0 &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 := hinv.ram_hi_zero hp tempPt 0
      have hmask : ∀ x : BitVec 64, (x &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 →
          BitVec.setWidth 64 (BitVec.setWidth 32 x) = x := by bv_decide
      change ok (EntryModel.ofRaw (BitVec.setWidth 64 (BitVec.setWidth 32 (hw.ram tempPt 0)))) = _
      rw [hmask _ hhi]
    · have hload64 : (GenericHw.x86Inst E).load core.marker.CopyU64 hw addr = hw.readU64 addr := by
        unfold GenericHw.x86Inst GenericHw.load; simp [hpae, hp]
      have hwalk : walkMode E hw.physMem hw.rootFrame
          (BitVec.ofNat 32 (3221225472 + 789504 * EntryModel.entryBytes E)) ring0Read =
          some (tempPt, 0#12) := by
        unfold walkMode EntryModel.entryBytes; simp only [hp, ↓reduceIte]
        unfold walkNormalRootMem GenericHw.physMem; dsimp only
        obtain ⟨hp3, _, hf3⟩ := hinv.pae_root_self hp
        have hcp3 : checkPerm64 (hw.ram hw.rootFrame 3) ring0Read = true := by
          unfold checkPerm64 ring0Read; unfold present64 at hp3; simp [hp3]
        have hrIdx_eq : rIdx = 6 := by dsimp only [rIdx]; simp [hp]
        have hpt_p' : EntryModel.isPresent (hw.ram hw.rootFrame 6) = true := by simpa [hp] using hpt_p
        have hcp6 : checkPerm64 (hw.ram hw.rootFrame 6) ring0Read = true := by
          unfold checkPerm64 ring0Read; unfold EntryModel.isPresent at hpt_p'; simp [hpt_p']
        have hfr6 : frame64 (hw.ram hw.rootFrame 6) = tempPt := by
          dsimp only [tempPt]; rw [hrIdx_eq]; unfold EntryModel.frameOf EntryModel.addrMask frame64
          simp only [hp, ↓reduceIte]
        have h0 : ((BitVec.ofNat 32 (3221225472 + 789504 * 8)) >>> 30).toNat = 3 := by decide
        have h1 : ((BitVec.ofNat 32 (3221225472 + 789504 * 8)) >>> 21 &&& 511#32).toNat = 3 := by decide
        have h2 : ((BitVec.ofNat 32 (3221225472 + 789504 * 8)) >>> 12 &&& 511#32).toNat = 6 := by decide
        have hoff : BitVec.setWidth 12 (BitVec.ofNat 32 (3221225472 + 789504 * 8)) = 0#12 := by decide
        rw [h0, hcp3]; simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, hf3, h1, hcp3, h2, hcp6, hfr6, hoff]
      simp only [hload64, GenericHw.readU64]
      rw [hmmu_eq, haddr_bv, hwalk]
      dsimp only
      simp only [↓reduceIte, bind_ok, EntryModel.from_raw_eq]; rfl
  have htr : EntryModel.toRaw (EntryModel.ofRaw (E := E) (hw.ram tempPt 0)) = hw.ram tempPt 0 := by
    rw [EntryModel.toRaw_ofRaw]
    cases hp : EntryModel.isPae (E := E)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      have hhi := hinv.ram_hi_zero hp tempPt 0
      generalize hw.ram tempPt 0 = x at hhi ⊢; clear * - hhi; bv_decide
    · simp
  unfold arch_x86_core.live_paging.clear_high_user_alias_in
  simp only [GenericHw.hardwareInst, hpg, bind_ok]
  trans (do let vpage ← 0xC0C0_0000#usize / 4096#usize
            let t ← arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) hw vpage
            let b ← (EntryModel.inst (E := E)).present t
            if b then
              let kw ← arch_x86_core.live_paging.kernel_leaf EntryModel.inst vpage 0#u64
              let (_, hw1) ← arch_x86_core.live_paging.write_kernel (GenericHw.hardwareInst E) EntryModel.inst hw kw
              (GenericHw.x86Inst E).invlpg hw1 0xC0C0_0000#usize
            else ok hw)
  · rfl
  · rw [hdiv, Std.bind_ok, hload, Std.bind_ok, entry_present_eq, htr, hslot0_np]; simp

-- ============================================================================
-- 2. `high_paging.fork` & `high_paging.clean` on `GenericHw E`
-- ============================================================================

/-- `high_paging.fork` preserves `GenericInv`, `rootFrame` contents, `state`, and `absGenericHw`. -/
lemma high_paging_fork_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (high : Slice arch_x86_core.paging.Entry64)
    (hinv : GenericInv ctx.hw)
    (hmode : EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
    (hrefs_room : ∀ f, ctx.hw.refs f + 256 < 2 ^ 32) :
    ∃ hw1 high1,
      arch_x86_core.high_paging.fork (GenericHw.hardwareInst E) EntryModel.inst ctx high =
        ok ({ ctx with hw := hw1 }, high1) ∧
      (∀ k, hw1.ram hw1.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
      (∀ f, hw1.ram f 0 = ctx.hw.ram f 0) ∧
      hw1.rootFrame = ctx.hw.rootFrame ∧
      hw1.zeroFrame = ctx.hw.zeroFrame ∧ hw1.isShared = ctx.hw.isShared ∧
      hw1.sharedResources = ctx.hw.sharedResources ∧ hw1.machine = ctx.hw.machine ∧
      hw1.cr0 = ctx.hw.cr0 ∧ hw1.cr4 = ctx.hw.cr4 ∧ hw1.kernelFrames = ctx.hw.kernelFrames ∧
      (∀ f, hw1.refs f ≤ ctx.hw.refs f + 255) ∧
      GenericInv hw1 ∧
      absGenericHw hw1 = absGenericHw ctx.hw := by
  have hfork_pae : EntryModel.isPae (E := E) = true →
      ∃ hw1 high1,
        arch_x86_core.paging.high_fork_core (GenericHw.hardwareInst E) high ctx.hw = ok (high1, hw1) ∧
        (∀ k, hw1.ram hw1.rootFrame k = ctx.hw.ram ctx.hw.rootFrame k) ∧
        (∀ f, hw1.ram f 0 = ctx.hw.ram f 0) ∧
        hw1.rootFrame = ctx.hw.rootFrame ∧
        hw1.zeroFrame = ctx.hw.zeroFrame ∧ hw1.isShared = ctx.hw.isShared ∧
        hw1.sharedResources = ctx.hw.sharedResources ∧ hw1.machine = ctx.hw.machine ∧
        hw1.cr0 = ctx.hw.cr0 ∧ hw1.cr4 = ctx.hw.cr4 ∧ hw1.kernelFrames = ctx.hw.kernelFrames ∧
        (∀ f, hw1.refs f ≤ ctx.hw.refs f + 255) ∧
        GenericInv hw1 ∧
        absGenericHw hw1 = absGenericHw ctx.hw := by
    intro hp
    have hloop : ∀ (n : Nat) (idx : Std.Usize) (s : Slice arch_x86_core.paging.Entry64) (hw : GenericHw E),
        1 ≤ idx.val → idx.val ≤ 256 → n = 256 - idx.val →
        hw.rootFrame = ctx.hw.rootFrame →
        GenericInv (flushTlb hw) →
        TlbCoherentOnPml4 hw →
        (∀ f, hw.refs f + n < 2 ^ 32) →
        ∃ s1 hw1,
          arch_x86_core.paging.high_fork_core_loop (GenericHw.hardwareInst E) s hw idx = ok (s1, hw1) ∧
          (∀ k, hw1.ram hw1.rootFrame k = hw.ram hw.rootFrame k) ∧
          (∀ f, hw1.ram f 0 = hw.ram f 0) ∧
          hw1.rootFrame = hw.rootFrame ∧
          hw1.zeroFrame = hw.zeroFrame ∧ hw1.isShared = hw.isShared ∧
          hw1.sharedResources = hw.sharedResources ∧ hw1.machine = hw.machine ∧
          hw1.cr0 = hw.cr0 ∧ hw1.cr4 = hw.cr4 ∧ hw1.kernelFrames = hw.kernelFrames ∧
          (∀ f, hw1.refs f ≤ hw.refs f + n) ∧
          GenericInv (flushTlb hw1) ∧
          absGenericHw hw1 = absGenericHw hw := by
      intro n
      induction n with
      | zero =>
        intro idx s hw _ hle hn _ hinv_hw _ _
        refine ⟨s, hw, ?_, fun _ => rfl, fun _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ => by omega, hinv_hw, rfl⟩
        rw [arch_x86_core.paging.high_fork_core_loop]
        have hnge : ¬ (idx < 256#usize) := by change ¬ (idx.val < 256); omega
        simp [hnge]
      | succ m ih =>
        intro idx s hw hge1 hle hn hroot hinv_hw htlb_hw hroom
        have hlt256 : idx < 256#usize := by change idx.val < 256; omega
        let i_sub : Std.Usize := UScalar.ofNat (idx.val - 1) (by scalar_tac)
        have hsub : (idx - 1#usize : Result Std.Usize) = ok i_sub :=
          usize_sub_eq idx 1#usize i_sub hge1 (by simp [i_sub]) (by scalar_tac)
        by_cases hilen : i_sub < Slice.len s
        · have hpml4 := load_pml4_entry_generic_nt hw idx hinv_hw htlb_hw hp (by omega)
          let rawE := hw.ram (frame64 (hw.ram hw.rootFrame 5)) idx.val
          have hisp : arch_x86_core.paging.Entry64.is_present ⟨rawE⟩ = ok ((rawE &&& 1#64) != 0#64) := by
            unfold arch_x86_core.paging.Entry64.is_present
            have hfp : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
              unfold arch_x86_core.paging.flags.PRESENT; rfl
            rw [hfp]; simp only [bind_ok, lift]
            by_cases h0 : (rawE &&& 1#64) = 0#64
            · have h0u : (⟨rawE⟩ : Std.U64) &&& 1#u64 = 0#u64 := by
                apply UScalar.eq_of_val_eq; change rawE.toNat &&& 1 = 0
                simpa [BitVec.toNat_and] using congrArg BitVec.toNat h0
              simp [h0, h0u]
            · have hne : (⟨rawE⟩ : Std.U64) &&& 1#u64 ≠ 0#u64 := by
                intro heq; apply h0; apply BitVec.eq_of_toNat_eq
                have hv := congrArg UScalar.val heq; change rawE.toNat &&& 1 = 0 at hv
                simpa [BitVec.toNat_and] using hv
              have hne' : ((⟨rawE⟩ : Std.U64) &&& 1#u64 != 0#u64) = true := by simp [bne_iff_ne, hne]
              simp [h0, hne']
          have hstep_body : ∃ (hw_next : GenericHw E) (e1 : Std.U64),
              (if ((rawE &&& 1#64) != 0#64) = true then do
                let entry2 ← arch_x86_core.paging.Entry64.clear_hw_writable ⟨rawE⟩
                let i2 ← arch_x86_core.paging.Entry64.page_num entry2
                let (_, hw2) ← (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain hw i2
                let hw3 ← arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) hw2 idx entry2
                ok (hw3, entry2)
              else ok (hw, ⟨rawE⟩)) = ok (hw_next, e1) ∧
              (∀ k, hw_next.ram hw_next.rootFrame k = hw.ram hw.rootFrame k) ∧
              (∀ f, hw_next.ram f 0 = hw.ram f 0) ∧
              hw_next.rootFrame = hw.rootFrame ∧
              hw_next.zeroFrame = hw.zeroFrame ∧ hw_next.isShared = hw.isShared ∧
              hw_next.sharedResources = hw.sharedResources ∧ hw_next.machine = hw.machine ∧
              hw_next.cr0 = hw.cr0 ∧ hw_next.cr4 = hw.cr4 ∧ hw_next.kernelFrames = hw.kernelFrames ∧
              (∀ f, hw_next.refs f ≤ hw.refs f + 1) ∧
              GenericInv (flushTlb hw_next) ∧
              TlbCoherentOnPml4 hw_next ∧
              absGenericHw hw_next = absGenericHw hw := by
            by_cases hbp : ((rawE &&& 1#64) != 0#64) = true
            · simp only [hbp, ↓reduceIte]
              have hcl : arch_x86_core.paging.Entry64.clear_hw_writable ⟨rawE⟩ = ok ⟨rawE &&& ~~~2#64⟩ := by
                unfold arch_x86_core.paging.Entry64.clear_hw_writable
                have hfrw : arch_x86_core.paging.flags.READ_WRITE = ok 2#u64 := by
                  unfold arch_x86_core.paging.flags.READ_WRITE; rfl
                rw [hfrw]; simp only [bind_ok, lift]; rfl
              have hpn : arch_x86_core.paging.Entry64.page_num ⟨rawE &&& ~~~2#64⟩ =
                  ok ⟨((rawE &&& ~~~2#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12⟩ := by
                unfold arch_x86_core.paging.Entry64.page_num
                have ham : arch_x86_core.paging.ADDR_MASK_64 = 0x000F_FFFF_FFFF_F000#u64 := by
                  unfold arch_x86_core.paging.ADDR_MASK_64; rfl
                rw [ham]; simp only [bind_ok, lift, HShiftRight.hShiftRight, UScalar.shiftRight_IScalar]; rfl
              let pfr : BitVec 64 := ((rawE &&& ~~~2#64) &&& 0x000F_FFFF_FFFF_F000#64) >>> 12
              let hw2 : GenericHw E := { hw with refs := fun f => if f = pfr then hw.refs f + 1 else hw.refs f }
              have hret : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain hw ⟨pfr⟩ = ok (true, hw2) := rfl
              have hinv_hw2 : GenericInv (flushTlb hw2) :=
                genericInv_of_fields_eq (flushTlb hw) (flushTlb hw2)
                  hinv_hw rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl)
                  (fun f => by dsimp only [hw2, flushTlb]; have := hroom f; split_ifs <;> omega)
              have htlb_hw2 : TlbCoherentOnPml4 hw2 := htlb_hw
              have hset := set_pml4_entry_generic_nt hw2 idx ⟨rawE &&& ~~~2#64⟩ hinv_hw2 htlb_hw2 hp (by omega)
              let hw3 : GenericHw E :=
                { hw2 with ram := fun f i => if f = frame64 (hw2.ram hw2.rootFrame 5) ∧ i = idx.val then rawE &&& ~~~2#64 else hw2.ram f i }
              obtain ⟨hinv3, htlb3, habs3⟩ := genericInv_update_pml4 hw2 hinv_hw2 htlb_hw2 hp idx.val (by omega) (rawE &&& ~~~2#64)
              have hpml4_nr : frame64 (hw.ram hw.rootFrame 5) ≠ hw.rootFrame :=
                (hinv_hw2.pae_pml4_disjoint hp).1
              have hrf3 : hw3.rootFrame = hw.rootFrame := by
                have hne0 : (0 : Nat) ≠ idx.val := by omega
                have h32 : hw3.rootFrame = hw2.rootFrame :=
                  GenericHw.rootFrame_update_ram hw2 _ (fun _ => by
                    cases hl : hw2.eferLma
                    · simp only [hl, Bool.false_eq_true, ↓reduceIte]
                      have hcr3k : hw2.kernelFrames hw2.cr3Frame = true := by
                        have h := (hinv_hw2.pae_cr3_valid hp).2; simp [hl, cr3Frame_flushTlb] at h; exact h
                      have hne : hw2.cr3Frame ≠ frame64 (hw2.ram hw2.rootFrame 5) := by
                        intro heq; rw [heq] at hcr3k
                        have hk := (hinv_hw2.pae_pml4_disjoint hp).2.2.2.1
                        simp only [rootFrame_flushTlb] at hk
                        change hw2.kernelFrames (frame64 (hw2.ram hw2.rootFrame 5)) = false at hk
                        rw [hcr3k] at hk; cases hk
                      simp [hne]
                    · simp only [↓reduceIte]
                      exact if_neg (fun h => hne0 h.2))
                exact h32
              have hrf2 : hw2.rootFrame = hw.rootFrame := rfl
              refine ⟨hw3, ⟨rawE &&& ~~~2#64⟩, ?_, fun k => by rw [hrf3]; dsimp only [hw3]; rw [hrf2]; dsimp only [hw2]; simp [hpml4_nr.symm],
                      fun f => by dsimp only [hw3, hw2]; simp [show (0 : Nat) ≠ idx.val by omega],
                      hrf3, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                      fun f => by dsimp only [hw3, hw2]; split_ifs <;> omega,
                      hinv3, htlb3, habs3⟩
              rw [hcl, Std.bind_ok, hpn, Std.bind_ok, hret, Std.bind_ok]
              change (do let hw3 ← arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) hw2 idx (⟨rawE &&& ~~~2#64⟩ : Std.U64)
                         ok (hw3, (⟨rawE &&& ~~~2#64⟩ : Std.U64))) = _
              rw [hset]; simp [hw3]
            · simp only [hbp, ↓reduceIte]
              exact ⟨hw, ⟨rawE⟩, rfl, fun _ => rfl, fun _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                     fun _ => by omega, hinv_hw, htlb_hw, rfl⟩
          rcases hstep_body with ⟨hw_next, e1, hbody, hram_rn, hram0_n, hroot_n, hzero_n, his_n, hsr_n, hmach_n,
                                  hcr0_n, hcr4_n, hkf_n, hrefs_n, hinv_next, htlb_next, habs_n⟩
          have hupd : ∃ s_next, Slice.update s i_sub e1 = ok s_next := by
            unfold Slice.update
            have hlt : i_sub.val < s.val.length := hilen
            simp [hlt]
          rcases hupd with ⟨s_next, hs_next⟩
          let idx1 : Std.Usize := UScalar.ofNat (idx.val + 1) (by scalar_tac)
          have hinc : (idx + 1#usize : Result Std.Usize) = ok idx1 :=
            usize_add_eq idx 1#usize idx1 (by simp [idx1]) (by scalar_tac)
          rcases ih idx1 s_next hw_next (by simp [idx1]) (by simp [idx1]; omega) (by simp [idx1]; omega)
              (hroot_n.trans hroot) hinv_next htlb_next
              (fun f => by have := hrefs_n f; have := hroom f; omega)
            with ⟨s_end, hw_end, hloop_end, hram_re, hram0_e, hroot_e, hzero_e, his_e, hsr_e, hmach_e,
                  hcr0_e, hcr4_e, hkf_e, hrefs_e, hinv_e, habs_e⟩
          refine ⟨s_end, hw_end, ?_, fun k => (hram_re k).trans (hram_rn k), fun f => (hram0_e f).trans (hram0_n f), hroot_e.trans hroot_n,
                  hzero_e.trans hzero_n, his_e.trans his_n, hsr_e.trans hsr_n, hmach_e.trans hmach_n,
                  hcr0_e.trans hcr0_n, hcr4_e.trans hcr4_n, hkf_e.trans hkf_n,
                  fun f => by have := hrefs_e f; have := hrefs_n f; omega,
                  hinv_e, habs_e.trans habs_n⟩
          rw [arch_x86_core.paging.high_fork_core_loop]
          simp only [hlt256, ↓reduceIte, hsub, Std.bind_ok, hilen]
          rw [hpml4, Std.bind_ok]
          have hstep_do : (do
              let b ← arch_x86_core.paging.Entry64.is_present (⟨rawE⟩ : Std.U64)
              let (hw1, entry1) ← if b then do
                let entry2 ← arch_x86_core.paging.Entry64.clear_hw_writable (⟨rawE⟩ : Std.U64)
                let i2 ← arch_x86_core.paging.Entry64.page_num entry2
                let (_, hw2) ← (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain hw i2
                let hw3 ← arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) hw2 idx entry2
                ok (hw3, entry2)
              else ok (hw, (⟨rawE⟩ : Std.U64))
              let s1 ← Slice.update s i_sub entry1
              let index1 ← idx + 1#usize
              arch_x86_core.paging.high_fork_core_loop (GenericHw.hardwareInst E) s1 hw1 index1) =
              ok (s_end, hw_end) := by
            rw [hisp, Std.bind_ok, hbody, Std.bind_ok]
            simp [hs_next, hinc, hloop_end]
          exact hstep_do
        · refine ⟨s, hw, ?_, fun _ => rfl, fun _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
                  fun _ => by omega, hinv_hw, rfl⟩
          have hge : ¬ (i_sub.val < s.val.length) := by intro h; exact hilen (by scalar_tac)
          rw [arch_x86_core.paging.high_fork_core_loop]
          simp [hlt256, hsub, hge]
    have hinv_nt0 : GenericInv { ctx.hw with tlb := fun _ => none } :=
      genericInv_of_fields_eq ctx.hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max
    rcases hloop 255 1#usize high ctx.hw (by scalar_tac) (by scalar_tac) (by scalar_tac)
        rfl hinv_nt0 (tlbCoherentOnPml4_of_inv ctx.hw hinv) (fun f => by have := hrefs_room f; omega)
      with ⟨high1, hw1, hloop1, hram1, hram0_1, hroot1, hzero1, his1, hsr1, hmach1, hcr0_1, hcr4_1, hkf_1,
            hrefs1, hinv1_nt, habs1⟩
    let hw2 : GenericHw E := { hw1 with tlb := fun _ => none }
    refine ⟨hw2, high1, ?_, hram1, hram0_1, hroot1, hzero1, his1, hsr1, hmach1, hcr0_1, hcr4_1, hkf_1,
            hrefs1, hinv1_nt, habs1⟩
    unfold arch_x86_core.paging.high_fork_core arch_x86_core.live_paging.reload_cr3
    rw [hloop1, Std.bind_ok]; simp [GenericHw.hardwareInst, GenericHw.x86Inst]; rfl
  unfold arch_x86_core.high_paging.fork
  have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
  rw [hlock, bind_ok, is_pae_mode_eval, bind_ok]
  cases hm : ctx.state.paging.mode
  · exact ⟨ctx.hw, high, rfl, fun _ => rfl, fun _ => rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
           fun _ => by omega, hinv, rfl⟩
  · have hp : EntryModel.isPae (E := E) = true := by
      cases h : EntryModel.isPae (E := E)
      · exact absurd (hmode h) (by rw [hm]; intro h'; cases h')
      · rfl
    rcases hfork_pae hp with ⟨hw1, high1, hfc, hrest⟩
    exact ⟨hw1, high1, by simp [hfc], hrest⟩
  · have hp : EntryModel.isPae (E := E) = true := by
      cases h : EntryModel.isPae (E := E)
      · exact absurd (hmode h) (by rw [hm]; intro h'; cases h')
      · rfl
    rcases hfork_pae hp with ⟨hw1, high1, hfc, hrest⟩
    exact ⟨hw1, high1, by simp [hfc], hrest⟩

/-- `high_paging.clean` when `PML4[1..255]` are empty preserves `GenericInv` and `absGenericHw`. -/
lemma high_paging_clean_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hinv : GenericInv ctx.hw)
    (hmode : EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
    (hpml4_clean : EntryModel.isPae (E := E) = true →
      ∀ i : Nat, 1 ≤ i → i < 256 → ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i = 0#64) :
    ∃ hw1,
      arch_x86_core.high_paging.clean (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok { ctx with hw := hw1 } ∧
      hw1.ram = ctx.hw.ram ∧ hw1.rootFrame = ctx.hw.rootFrame ∧
      hw1.zeroFrame = ctx.hw.zeroFrame ∧ hw1.isShared = ctx.hw.isShared ∧
      hw1.sharedResources = ctx.hw.sharedResources ∧ hw1.machine = ctx.hw.machine ∧
      hw1.refs = ctx.hw.refs ∧
      GenericInv hw1 := by
  unfold arch_x86_core.high_paging.clean
  have hlock : (GenericHw.hardwareInst E).lock ctx.hw = ok () := rfl
  rw [hlock, bind_ok, is_pae_mode_eval, bind_ok]
  have hclean_pae : EntryModel.isPae (E := E) = true →
      arch_x86_core.paging.high_clean_core (GenericHw.hardwareInst E) ctx =
        ok { ctx with hw := { ctx.hw with tlb := fun _ => none } } := by
    intro hp
    have hrel0 : arch_x86_core.paging.high_release_core (GenericHw.hardwareInst E) ctx 0#u64 3#u32 = ok ctx := by
      rw [arch_x86_core.paging.high_release_core]
      have hisp0 : arch_x86_core.paging.Entry64.is_present 0#u64 = ok false := by
        unfold arch_x86_core.paging.Entry64.is_present
        have hfp : arch_x86_core.paging.flags.PRESENT = ok 1#u64 := by
          unfold arch_x86_core.paging.flags.PRESENT; rfl
        rw [hfp]; simp [lift]
      simp [hisp0]
    have hloop : ∀ (n : Nat) (s : Std.Usize),
        1 ≤ s.val → s.val ≤ 256 → n = 256 - s.val →
        arch_x86_core.paging.high_clean_core_loop (GenericHw.hardwareInst E)
          { start := s, «end» := 256#usize } ctx = ok ctx := by
      intro n
      induction n with
      | zero =>
        intro s _ hle hn
        rw [arch_x86_core.paging.high_clean_core_loop]
        have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
            { start := s, «end» := 256#usize } = ok (none, { start := s, «end» := 256#usize }) := by
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
          simp [show ¬ (s.val < 256) by omega]
        simp [hnext]
      | succ m ih =>
        intro s hs1 hs2 hn
        let s1 : Std.Usize := UScalar.ofNat (s.val + 1) (by scalar_tac)
        have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
            { start := s, «end» := 256#usize } = ok (some s, { start := s1, «end» := 256#usize }) := by
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
                 core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
          have hlt : s.val < 256 := by omega
          have hmax : s.val < UScalar.max UScalarTy.Usize := by scalar_tac
          simp [hlt, hmax]; rfl
        have hpml4 := load_pml4_entry_generic ctx.hw s hinv hp (by omega)
        have hz := hpml4_clean hp s.val hs1 (by omega)
        have hz' : (⟨ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) s.val⟩ : Std.U64) = 0#u64 := by
          rw [hz]; rfl
        rw [hz'] at hpml4
        have hset_raw := set_pml4_entry_generic ctx.hw s 0#u64 hinv hp (by omega)
        have hram_eq : (fun f i =>
            if f = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ∧ i = s.val then (0#u64).bv else ctx.hw.ram f i) =
            ctx.hw.ram := by
          funext f i; split_ifs with h
          · rcases h with ⟨rfl, rfl⟩; exact hz.symm
          · rfl
        have hset : arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) ctx.hw s 0#u64 = ok ctx.hw := by
          rw [hset_raw, hram_eq]
        rw [arch_x86_core.paging.high_clean_core_loop]
        rw [hnext, bind_ok]
        trans (do
          let entry ← arch_x86_core.live_paging.pml4_entry (GenericHw.hardwareInst E) ctx.hw s
          let t ← arch_x86_core.live_paging.set_pml4_entry (GenericHw.hardwareInst E) ctx.hw s 0#u64
          let ctx1 ← arch_x86_core.paging.high_release_core (GenericHw.hardwareInst E) { ctx with hw := t } entry 3#u32
          arch_x86_core.paging.high_clean_core_loop (GenericHw.hardwareInst E) { start := s1, «end» := 256#usize } ctx1)
        · rfl
        · rw [hpml4, Std.bind_ok, hset, Std.bind_ok]
          have hctx_eta : { ctx with hw := ctx.hw } = ctx := rfl
          rw [hctx_eta, hrel0, Std.bind_ok]
          exact ih s1 (by simp [s1]) (by simp [s1]; omega) (by simp [s1]; omega)
    unfold arch_x86_core.paging.high_clean_core arch_x86_core.live_paging.reload_cr3
    rw [hloop 255 1#usize (by scalar_tac) (by scalar_tac) (by scalar_tac), Std.bind_ok]
    simp [GenericHw.hardwareInst, GenericHw.x86Inst]
  have hinv_tlb : GenericInv { ctx.hw with tlb := fun _ => none } :=
    genericInv_of_fields_eq ctx.hw _ hinv rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv.refs_lt_max
  cases hm : ctx.state.paging.mode
  · exact ⟨ctx.hw, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hinv⟩
  · have hp : EntryModel.isPae (E := E) = true := by
      cases h : EntryModel.isPae (E := E)
      · exact absurd (hmode h) (by rw [hm]; intro h'; cases h')
      · rfl
    exact ⟨{ ctx.hw with tlb := fun _ => none }, hclean_pae hp, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hinv_tlb⟩
  · have hp : EntryModel.isPae (E := E) = true := by
      cases h : EntryModel.isPae (E := E)
      · exact absurd (hmode h) (by rw [hm]; intro h'; cases h')
      · rfl
    exact ⟨{ ctx.hw with tlb := fun _ => none }, hclean_pae hp, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hinv_tlb⟩

-- ============================================================================
-- 3. Mode-Generic `live_paging.fork_current` Refinement
-- ============================================================================

private lemma and_not_rw_preserves {E : Type} [EntryModel E] (raw : BitVec 64) :
    EntryModel.isPresent (raw &&& ~~~0x2#64) = EntryModel.isPresent raw ∧
    EntryModel.frameOf E (raw &&& ~~~0x2#64) = EntryModel.frameOf E raw ∧
    frame64 (raw &&& ~~~0x2#64) = frame64 raw ∧
    ((raw &&& ~~~0x2#64) &&& 0x000F_FFFF_FFFF_F000#64) = (raw &&& 0x000F_FFFF_FFFF_F000#64) ∧
    ((raw &&& 0xFFFF_FFFF_0000_0000#64) = 0#64 → ((raw &&& ~~~0x2#64) &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) := by
  refine ⟨?_, ?_, ?_, by bv_decide, by bv_decide⟩
  · unfold EntryModel.isPresent
    have : (raw &&& ~~~0x2#64) &&& 0x1#64 = raw &&& 0x1#64 := by bv_decide
    rw [this]
  · unfold EntryModel.frameOf EntryModel.addrMask
    cases EntryModel.isPae (E := E) <;> simp <;> bv_decide
  · unfold frame64; bv_decide

set_option maxHeartbeats 800000 in
/-- **Theorem 1 (Mode-Generic `live_paging.fork_current` Refinement — ALL 3 MODES!)**: -/
theorem fork_current_refines_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (sr : arch_x86_core.call.SavedRoot E)
    (hinv : GenericInv ctx.hw)
    (hmode_leg : EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
    (hmode_pae : EntryModel.isPae (E := E) = true →
      (ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat ∧
       ∀ k, k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
         (ctx.hw.ram ctx.hw.rootFrame k &&& 0x4#64) ≠ 0#64) ∨
      (ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae ∧
       ∀ k, k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = false))
    (hclear : TempAliasClear ctx.hw)
    (hrefs_room : ∀ f, ctx.hw.refs f + 1024 < 2 ^ 32) :
    ∃ ctx' sr',
      arch_x86_core.live_paging.fork_current (GenericHw.hardwareInst E) EntryModel.inst ctx sr =
        ok (ctx', sr') ∧
      GenericInv ctx'.hw ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw := by
  rcases high_paging_fork_generic ctx sr.high hinv hmode_leg
      (fun f => by have := hrefs_room f; omega)
    with ⟨hw1, high1, hhigh, hram1_root, hram0_1, hroot1, hzero1, his1, hsr1, hmach1, hcr0_1, hcr4_1, hkf_1, hrefs1, hinv1, habs1⟩
  let ctx1 : arch_x86_core.core_state.Core (GenericHw E) := { ctx with hw := hw1 }
  let rootU : Std.Usize := if EntryModel.isPae (E := E) then 787968#usize else 786432#usize
  let ucU   : Std.Usize := if EntryModel.isPae (E := E) then 3#usize else 768#usize
  have hrootU_val : rootU.val = rootBaseIdx E := by
    dsimp only [rootU, rootBaseIdx]; cases EntryModel.isPae (E := E) <;> rfl
  have hucU_val : ucU.val = userRootCount E := by
    dsimp only [ucU, userRootCount]; cases EntryModel.isPae (E := E) <;> rfl
  -- Prove `fork_core_loop0` by induction on `n = ucU.val - i.val`
  have hloop0 : ∀ (n : Nat) (i : Std.Usize) (c : arch_x86_core.core_state.Core (GenericHw E)) (dst : Slice E),
      i.val ≤ ucU.val → n = ucU.val - i.val →
      c.state = ctx1.state →
      c.hw.rootFrame = hw1.rootFrame → c.hw.zeroFrame = hw1.zeroFrame →
      c.hw.isShared = hw1.isShared → c.hw.sharedResources = hw1.sharedResources →
      c.hw.machine = hw1.machine →
      (∀ f, f ≠ hw1.rootFrame → c.hw.ram f = hw1.ram f) →
      (∀ k, k ≥ userRootCount E → c.hw.ram hw1.rootFrame k = hw1.ram hw1.rootFrame k) →
      (∀ k, k < userRootCount E →
        EntryModel.isPresent (c.hw.ram hw1.rootFrame k) = EntryModel.isPresent (hw1.ram hw1.rootFrame k) ∧
        EntryModel.frameOf E (c.hw.ram hw1.rootFrame k) = EntryModel.frameOf E (hw1.ram hw1.rootFrame k) ∧
        frame64 (c.hw.ram hw1.rootFrame k) = frame64 (hw1.ram hw1.rootFrame k) ∧
        (c.hw.ram hw1.rootFrame k &&& 0x4#64) = (hw1.ram hw1.rootFrame k &&& 0x4#64)) →
      GenericInv (flushTlb c.hw) →
      TlbCoherentOnRoot c.hw →
      (∀ f, c.hw.refs f + n < 2 ^ 32) →
      ∃ c_end dst_end,
        arch_x86_core.paging.fork_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) c dst rootU ucU i =
          ok (c_end, dst_end) ∧
        c_end.state = ctx1.state ∧
        c_end.hw.rootFrame = hw1.rootFrame ∧ c_end.hw.zeroFrame = hw1.zeroFrame ∧
        c_end.hw.isShared = hw1.isShared ∧ c_end.hw.sharedResources = hw1.sharedResources ∧
        c_end.hw.machine = hw1.machine ∧
        (∀ f, f ≠ hw1.rootFrame → c_end.hw.ram f = hw1.ram f) ∧
        (∀ k, k ≥ userRootCount E → c_end.hw.ram hw1.rootFrame k = hw1.ram hw1.rootFrame k) ∧
        (∀ k, k < userRootCount E →
          EntryModel.isPresent (c_end.hw.ram hw1.rootFrame k) = EntryModel.isPresent (hw1.ram hw1.rootFrame k) ∧
          EntryModel.frameOf E (c_end.hw.ram hw1.rootFrame k) = EntryModel.frameOf E (hw1.ram hw1.rootFrame k) ∧
          frame64 (c_end.hw.ram hw1.rootFrame k) = frame64 (hw1.ram hw1.rootFrame k) ∧
          (c_end.hw.ram hw1.rootFrame k &&& 0x4#64) = (hw1.ram hw1.rootFrame k &&& 0x4#64)) ∧
        GenericInv (flushTlb c_end.hw) ∧
        TlbCoherentOnRoot c_end.hw := by
    intro n
    induction n with
    | zero =>
      intro i c dst hle hn hst hrf hzf his hsr hmach hram_o hram_k hram_u hinv_c htlb_c _
      refine ⟨c, dst, ?_, hst, hrf, hzf, his, hsr, hmach, hram_o, hram_k, hram_u, hinv_c, htlb_c⟩
      rw [arch_x86_core.paging.fork_core_loop0]
      have hnge : ¬ (i < ucU) := by change ¬ (i.val < ucU.val); omega
      simp [hnge]
    | succ m ih =>
      intro i c dst hle hn hst hrf hzf his hsr hmach hram_o hram_k hram_u hinv_c htlb_c hroom_c
      have hlt_uc : i < ucU := by change i.val < ucU.val; omega
      have hi_uc : i.val < userRootCount E := by rw [← hucU_val]; omega
      by_cases hilen : i < Slice.len dst
      · let slot : Std.Usize := UScalar.ofNat (rootBaseIdx E + i.val) (by
          cases hp : EntryModel.isPae (E := E) <;> simp [rootBaseIdx, userRootCount, hp] at hi_uc ⊢ <;> scalar_tac)
        have hslot_val : slot.val = rootBaseIdx E + i.val := by simp [slot]
        have hadd_slot : (rootU + i : Result Std.Usize) = ok slot :=
          usize_add_eq rootU i slot (by rw [hslot_val, hrootU_val]) (by
            rw [hrootU_val]; cases hp : EntryModel.isPae (E := E) <;> simp [rootBaseIdx, userRootCount, hp] at hi_uc ⊢ <;> scalar_tac)
        have hi_epp : i.val < EntryModel.epp E := by
          cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, EntryModel.epp, hp] at hi_uc ⊢ <;> omega
        have hload := load_root_slot_generic_nt c.hw slot i.val hinv_c htlb_c hi_epp hslot_val
        let rawE := c.hw.ram c.hw.rootFrame i.val
        let e0 : E := EntryModel.ofRaw rawE
        have htr0 : EntryModel.toRaw e0 = rawE := by
          rw [EntryModel.toRaw_ofRaw]
          cases hp : EntryModel.isPae (E := E)
          · simp only [Bool.false_eq_true, ↓reduceIte]
            have hhi := hinv_c.ram_hi_zero hp c.hw.rootFrame i.val
            dsimp only [rawE] at hhi ⊢
            generalize c.hw.ram c.hw.rootFrame i.val = x at hhi ⊢; clear * - hhi; bv_decide
          · rfl
        have hown := EntryModel.owns_frame_eq e0
        rw [htr0] at hown
        let ownsB := (EntryModel.isPresent rawE || ((rawE &&& 0x400#64) != 0#64)) && !((rawE &&& 0x800#64) != 0#64)
        have hstep_body : ∃ (hw_n : GenericHw E) (e1 : E),
            (if ownsB = true then do
              let e2 ← (EntryModel.inst (E := E)).clear_hw_writable_entry e0
              let (_, t1) ← arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E) c.hw slot e2
              let i3 ← (EntryModel.inst (E := E)).page e2
              let (_, t2) ← (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain t1 i3
              ok (t2, e2)
            else ok (c.hw, e0)) = ok (hw_n, e1) ∧
            hw_n.rootFrame = c.hw.rootFrame ∧ hw_n.zeroFrame = c.hw.zeroFrame ∧
            hw_n.isShared = c.hw.isShared ∧ hw_n.sharedResources = c.hw.sharedResources ∧
            hw_n.machine = c.hw.machine ∧
            hw_n.cr0 = c.hw.cr0 ∧ hw_n.cr3 = c.hw.cr3 ∧ hw_n.cr4 = c.hw.cr4 ∧
            hw_n.eferLma = c.hw.eferLma ∧
            hw_n.kernelFrames = c.hw.kernelFrames ∧ hw_n.tlb = c.hw.tlb ∧
            (∀ f, f ≠ c.hw.rootFrame → hw_n.ram f = c.hw.ram f) ∧
            (∀ k, k ≠ i.val → hw_n.ram c.hw.rootFrame k = c.hw.ram c.hw.rootFrame k) ∧
            EntryModel.isPresent (hw_n.ram c.hw.rootFrame i.val) = EntryModel.isPresent rawE ∧
            EntryModel.frameOf E (hw_n.ram c.hw.rootFrame i.val) = EntryModel.frameOf E rawE ∧
            frame64 (hw_n.ram c.hw.rootFrame i.val) = frame64 rawE ∧
            ((hw_n.ram c.hw.rootFrame i.val &&& 0x000F_FFFF_FFFF_F000#64) = (rawE &&& 0x000F_FFFF_FFFF_F000#64)) ∧
            (EntryModel.isPae (E := E) = false → (hw_n.ram c.hw.rootFrame i.val &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) ∧
            (hw_n.ram c.hw.rootFrame i.val = rawE ∨ hw_n.ram c.hw.rootFrame i.val = rawE &&& ~~~0x2#64) ∧
            (∀ f, hw_n.refs f ≤ c.hw.refs f + 1) := by
          by_cases hbo : ownsB = true
          · simp only [hbo, ↓reduceIte]
            let e2 : E := EntryModel.ofRaw (rawE &&& ~~~0x2#64)
            have hcl : (EntryModel.inst (E := E)).clear_hw_writable_entry e0 = ok e2 := by
              rw [EntryModel.clear_hw_writable_eq, htr0]
            have htr2 : EntryModel.toRaw e2 = rawE &&& ~~~0x2#64 := by
              rw [EntryModel.toRaw_ofRaw]
              cases hp : EntryModel.isPae (E := E)
              · simp only [Bool.false_eq_true, ↓reduceIte]
                have hhi := hinv_c.ram_hi_zero hp c.hw.rootFrame i.val
                dsimp only [rawE] at hhi ⊢
                generalize c.hw.ram c.hw.rootFrame i.val = x at hhi ⊢; clear * - hhi; bv_decide
              · rfl
            have hwe := write_user_root_slot_generic_nt c.hw slot i.val e2 hinv_c htlb_c hi_uc hslot_val
            have hpg2 : (EntryModel.inst (E := E)).page e2 = ok ⟨EntryModel.frameOf E (rawE &&& ~~~0x2#64)⟩ := by
              rw [EntryModel.page_eq, htr2]
            let hw_w : GenericHw E :=
              { c.hw with ram := fun f j => if f = c.hw.rootFrame ∧ j = i.val then rawE &&& ~~~0x2#64 else c.hw.ram f j }
            let fr2 := EntryModel.frameOf E (rawE &&& ~~~0x2#64)
            let hw_r : GenericHw E := { hw_w with refs := fun f => if f = fr2 then hw_w.refs f + 1 else hw_w.refs f }
            have hret : (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain hw_w ⟨fr2⟩ = ok (true, hw_r) := rfl
            obtain ⟨hp_p, hf_p, hf64_p, hpb_p, hhi_p⟩ := and_not_rw_preserves (E := E) rawE
            have hrf_w : hw_w.rootFrame = c.hw.rootFrame :=
              GenericHw.rootFrame_update_ram c.hw _ (fun hpe => by
                have hne := hinv_c.cr3Frame_ne_root (hinv_c.cr4_pae_matches.symm.trans hpe)
                simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hne
                cases c.hw.eferLma <;> simp [hne])
            have hrf_r : hw_r.rootFrame = c.hw.rootFrame := hrf_w
            refine ⟨hw_r, e2, ?_, hrf_r, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
              fun f hf => by funext j; dsimp only [hw_r, hw_w]; simp [hf],
              fun k hk => by dsimp only [hw_r, hw_w]; simp [hk],
              by simp only [hw_r, hw_w, and_self, ↓reduceIte, hp_p],
              by simp only [hw_r, hw_w, and_self, ↓reduceIte, hf_p],
              by simp only [hw_r, hw_w, and_self, ↓reduceIte, hf64_p],
              by simp only [hw_r, hw_w, and_self, ↓reduceIte, hpb_p],
              fun hp => by simp only [hw_r, hw_w, and_self, ↓reduceIte, hhi_p (hinv_c.ram_hi_zero hp c.hw.rootFrame i.val)],
              Or.inr (by simp only [hw_r, hw_w, and_self, ↓reduceIte]),
              fun f => by dsimp only [hw_r, hw_w]; split_ifs <;> omega⟩
            rw [hcl, Std.bind_ok, hwe, htr2, Std.bind_ok]
            simp [hpg2, GenericHw.hardwareInst, GenericHw.frameRefsInst, hw_r, hw_w, fr2]
          · simp only [hbo, ↓reduceIte]
            exact ⟨c.hw, e0, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ _ => rfl, fun _ _ => rfl,
                   rfl, rfl, rfl, rfl, fun hp => hinv_c.ram_hi_zero hp c.hw.rootFrame i.val,
                   Or.inl rfl, fun _ => by omega⟩
        rcases hstep_body with ⟨hw_n, e1, hbody, hrf_n, hzf_n, his_n, hsr_n, hmach_n,
          hcr0_n, hcr3_n, hcr4_n, hefer_n, hkf_n, htlb_n,
          hram_on, hram_kn, hpres_in, hfr_in, hfr64_in, hpb_in, hhi_in, hraw_or, hrefs_n⟩
        have hupde_p : ∀ idx, idx < 786432 →
            EntryModel.isPresent (userPde hw_n idx) = EntryModel.isPresent (userPde c.hw idx) ∧
            leafPtFrame hw_n idx = leafPtFrame c.hw idx := by
          intro idx hi
          unfold leafPtFrame userPde
          cases hp : EntryModel.isPae (E := E)
          · simp only [Bool.false_eq_true, ↓reduceIte, hrf_n]
            by_cases heq : idx / 1024 = i.val
            · rw [heq]; exact ⟨hpres_in, hfr_in⟩
            · rw [hram_kn _ heq]; exact ⟨rfl, rfl⟩
          · simp only [↓reduceIte, hrf_n]
            have hp_eq : present64 (hw_n.ram c.hw.rootFrame (idx / 262144)) =
                         present64 (c.hw.ram c.hw.rootFrame (idx / 262144)) := by
              by_cases heq : idx / 262144 = i.val
              · rw [heq]; exact hpres_in
              · rw [hram_kn _ heq]
            have hpd_eq : frame64 (hw_n.ram c.hw.rootFrame (idx / 262144)) =
                          frame64 (c.hw.ram c.hw.rootFrame (idx / 262144)) := by
              by_cases heq : idx / 262144 = i.val
              · rw [heq]; exact hfr64_in
              · rw [hram_kn _ heq]
            rw [hp_eq, hpd_eq]
            split_ifs
            · have hpd_nr := hinv_c.pae_pd_not_root hp (idx / 262144) (by omega)
              simp only [rootFrame_flushTlb] at hpd_nr
              rw [congrFun (hram_on _ hpd_nr) ((idx / 512) % 512)]; exact ⟨rfl, rfl⟩
            · exact ⟨rfl, rfl⟩
        have hinv_n : GenericInv (flushTlb hw_n) := by
          have hram_root_ge : ∀ k, k ≥ userRootCount E → hw_n.ram hw_n.rootFrame k = c.hw.ram c.hw.rootFrame k := by
            intro k hk; rw [hrf_n]; exact hram_kn k (by omega)
          exact
            { walk_leaf_slot := fun idx acc hi hpde_p hpde_w hpdpt_pw hacc => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb, physMem_flushTlb] at hpde_p hpde_w ⊢
                have hup := hupde_p idx hi
                have hpde_pc : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup.1] at hpde_p
                have hpdpt_c : EntryModel.isPae (E := E) = true →
                    present64 (c.hw.ram c.hw.rootFrame (idx / 262144)) = true ∧
                    (c.hw.ram c.hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
                  intro hp
                  obtain ⟨hp0, hw0⟩ := hpdpt_pw hp
                  simp only [rootFrame_flushTlb, hrf_n] at hp0 hw0
                  by_cases heq : idx / 262144 = i.val
                  · rw [heq] at hp0 hw0 ⊢
                    rcases hraw_or with heq_r | heq_r
                    · rw [heq_r] at hp0 hw0; exact ⟨hp0, hw0⟩
                    · rw [heq_r] at hw0; exfalso; apply hw0; clear * -; bv_decide
                  · rw [hram_kn _ heq] at hp0 hw0; exact ⟨hp0, hw0⟩
                have hpde_wc : (userPde c.hw idx &&& 0x2#64) ≠ 0#64 := by
                  unfold userPde at hpde_w ⊢
                  cases hp : EntryModel.isPae (E := E)
                  · simp only [hp, Bool.false_eq_true, ↓reduceIte, hrf_n] at hpde_w ⊢
                    by_cases heq : idx / 1024 = i.val
                    · rw [heq] at hpde_w ⊢
                      rcases hraw_or with heq_r | heq_r
                      · rwa [heq_r] at hpde_w
                      · rw [heq_r] at hpde_w; exfalso; apply hpde_w; clear * -; bv_decide
                    · rwa [hram_kn _ heq] at hpde_w
                  · simp only [hp, ↓reduceIte, hrf_n] at hpde_w ⊢
                    have hp_eq : present64 (hw_n.ram c.hw.rootFrame (idx / 262144)) =
                                 present64 (c.hw.ram c.hw.rootFrame (idx / 262144)) := by
                      by_cases heq : idx / 262144 = i.val
                      · rw [heq]; exact hpres_in
                      · rw [hram_kn _ heq]
                    have hpd_eq : frame64 (hw_n.ram c.hw.rootFrame (idx / 262144)) =
                                  frame64 (c.hw.ram c.hw.rootFrame (idx / 262144)) := by
                      by_cases heq : idx / 262144 = i.val
                      · rw [heq]; exact hfr64_in
                      · rw [hram_kn _ heq]
                    rw [hp_eq, hpd_eq] at hpde_w
                    split_ifs at hpde_w ⊢
                    · have hpd_nr := hinv_c.pae_pd_not_root hp (idx / 262144) (by omega)
                      simp only [rootFrame_flushTlb] at hpd_nr
                      rwa [congrFun (hram_on _ hpd_nr) ((idx / 512) % 512)] at hpde_w
                    · exact hpde_w
                have hwalk_c := hinv_c.walk_leaf_slot idx acc hi hpde_pc hpde_wc hpdpt_c hacc
                simp only [leafPtFrame_flushTlb, physMem_flushTlb] at hwalk_c
                rw [hup.2]; rw [← hwalk_c]
                unfold walkMode
                cases hp : EntryModel.isPae (E := E)
                · simp only [Bool.false_eq_true, ↓reduceIte, rootFrame_flushTlb, hrf_n]
                  have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
                  rw [heb]
                  have hpd768 : ((BitVec.ofNat 32 (3221225472 + idx * 4)) >>> 22).toNat = 768 := by
                    simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                    rw [Nat.mod_eq_of_lt (by omega)]; omega
                  have hpt_idx : (((BitVec.ofNat 32 (3221225472 + idx * 4)) >>> 12) &&& 0x3FF#32).toNat = idx / 1024 := by
                    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                    rw [Nat.mod_eq_of_lt (by omega)]
                    have h1023 : (1023 : Nat) % 2 ^ 32 = 2 ^ 10 - 1 := by decide
                    rw [h1023, Nat.and_two_pow_sub_one_eq_mod]; omega
                  have hslot_eq : hw_n.ram c.hw.rootFrame (idx / 1024) = c.hw.ram c.hw.rootFrame (idx / 1024) := by
                    by_cases heq : idx / 1024 = i.val
                    · rcases hraw_or with hr | hr
                      · rw [heq]; exact hr
                      · exfalso; unfold userPde at hpde_w
                        simp only [hp, Bool.false_eq_true, ↓reduceIte, hrf_n, heq, hr] at hpde_w
                        apply hpde_w; clear * -; bv_decide
                    · exact hram_kn _ heq
                  have h768_eq : hw_n.ram c.hw.rootFrame 768 = c.hw.ram c.hw.rootFrame 768 := by
                    have huc : userRootCount E = 768 := by simp [userRootCount, hp]
                    exact hram_kn 768 (by omega)
                  obtain ⟨_, _, hf768⟩ := hinv_c.legacy_root_self hp
                  simp only [rootFrame_flushTlb] at hf768
                  unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
                  have hrf' : frame32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame 768)) = c.hw.rootFrame := hf768
                  rw [hpd768, hpt_idx, h768_eq, hrf', hslot_eq]
                · simp only [↓reduceIte, rootFrame_flushTlb, hrf_n]
                  have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
                  rw [heb]
                  have hpdpt3 : ((BitVec.ofNat 32 (3221225472 + idx * 8)) >>> 30).toNat = 3 := by
                    simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                    rw [Nat.mod_eq_of_lt (by omega)]; omega
                  have hpd_idx : (((BitVec.ofNat 32 (3221225472 + idx * 8)) >>> 21) &&& 0x1FF#32).toNat = idx / 262144 := by
                    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                    rw [Nat.mod_eq_of_lt (by omega)]
                    have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
                    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
                  have hpt_idx : (((BitVec.ofNat 32 (3221225472 + idx * 8)) >>> 12) &&& 0x1FF#32).toNat = (idx / 512) % 512 := by
                    simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                    rw [Nat.mod_eq_of_lt (by omega)]
                    have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
                    rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
                  have h3_eq : hw_n.ram c.hw.rootFrame 3 = c.hw.ram c.hw.rootFrame 3 := by
                    have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                    exact hram_kn 3 (by omega)
                  have hslot_eq : hw_n.ram c.hw.rootFrame (idx / 262144) = c.hw.ram c.hw.rootFrame (idx / 262144) := by
                    by_cases heq : idx / 262144 = i.val
                    · rcases hraw_or with hr | hr
                      · rw [heq]; exact hr
                      · exfalso; obtain ⟨_, hw0⟩ := hpdpt_pw hp
                        simp only [rootFrame_flushTlb, hrf_n] at hw0; rw [heq, hr] at hw0; apply hw0; clear * -; bv_decide
                    · exact hram_kn _ heq
                  obtain ⟨_, _, hf3⟩ := hinv_c.pae_root_self hp
                  have hpd_nr := hinv_c.pae_pd_not_root hp (idx / 262144) (by omega)
                  simp only [rootFrame_flushTlb] at hf3 hpd_nr
                  unfold walkNormalRootMem GenericHw.physMem; dsimp only
                  rw [hpdpt3, hpd_idx, hpt_idx, h3_eq, hf3, hslot_eq, congrFun (hram_on _ hpd_nr) ((idx / 512) % 512)]
              ram_hi_zero := fun hp f j => by
                by_cases hf : f = c.hw.rootFrame
                · subst hf
                  by_cases hj : j = i.val
                  · subst hj; exact hhi_in hp
                  · rw [hram_kn j hj]; exact hinv_c.ram_hi_zero hp _ j
                · rw [congrFun (hram_on f hf) j]; exact hinv_c.ram_hi_zero hp f j
              pt_not_root := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hp ⊢
                rw [(hupde_p idx hi).2, hrf_n]
                exact hinv_c.pt_not_root idx hi (by rwa [(hupde_p idx hi).1] at hp)
              pt_not_pd := fun idx k hi hp hpae hk => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hp ⊢
                rw [(hupde_p idx hi).2, hrf_n]
                have hfk : frame64 (hw_n.ram c.hw.rootFrame k) = frame64 (c.hw.ram c.hw.rootFrame k) := by
                  by_cases heq : k = i.val
                  · rw [heq]; exact hfr64_in
                  · rw [hram_kn k heq]
                rw [hfk]; exact hinv_c.pt_not_pd idx k hi (by rwa [(hupde_p idx hi).1] at hp) hpae hk
              pt_not_zero := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
                rw [(hupde_p idx hi).2, hzf_n]
                exact hinv_c.pt_not_zero idx hi (by rwa [(hupde_p idx hi).1] at hp)
              pt_not_shared := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
                rw [his_n, (hupde_p idx hi).2]
                exact hinv_c.pt_not_shared idx hi (by rwa [(hupde_p idx hi).1] at hp)
              pt_not_data := fun idx j hi hj hpi hpj => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpi hpj ⊢
                have hpi' : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [(hupde_p idx hi).1] at hpi
                have hpj' : EntryModel.isPresent (userPde c.hw j) = true := by rwa [(hupde_p j hj).1] at hpj
                have hnr_j : leafPtFrame c.hw j ≠ c.hw.rootFrame := hinv_c.pt_not_root j hj hpj'
                rw [(hupde_p idx hi).2, (hupde_p j hj).2]
                rw [congrFun (hram_on _ hnr_j) _]
                exact hinv_c.pt_not_data idx j hi hj hpi' hpj'
              pt_unique := fun idx j hi hj hne hpi hpj => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpi hpj ⊢
                rw [(hupde_p idx hi).2, (hupde_p j hj).2]
                exact hinv_c.pt_unique idx j hi hj hne
                  (by rwa [(hupde_p idx hi).1] at hpi) (by rwa [(hupde_p j hj).1] at hpj)
              refs_lt_max := fun f => by dsimp only [flushTlb]; have := hrefs_n f; have := hroom_c f; omega
              root_not_zero := by simp only [rootFrame_flushTlb]; rw [hrf_n, hzf_n]; exact hinv_c.root_not_zero
              root_ne_null := by simp only [rootFrame_flushTlb]; rw [hrf_n]; exact hinv_c.root_ne_null
              pt_ne_null := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
                rw [(hupde_p idx hi).2]
                exact hinv_c.pt_ne_null idx hi (by rwa [(hupde_p idx hi).1] at hp)
              root_not_shared := by simp only [rootFrame_flushTlb]; rw [his_n, hrf_n]; exact hinv_c.root_not_shared
              root_not_data := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hp ⊢
                have hp' : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [(hupde_p idx hi).1] at hp
                have hnr : leafPtFrame c.hw idx ≠ c.hw.rootFrame := hinv_c.pt_not_root idx hi hp'
                rw [(hupde_p idx hi).2, hrf_n, congrFun (hram_on _ hnr) _]
                exact hinv_c.root_not_data idx hi hp'
              legacy_root_self := fun hp => by
                have huc : userRootCount E = 768 := by simp [userRootCount, hp]
                simp only [rootFrame_flushTlb]; rw [hram_root_ge 768 (by omega), hrf_n]; exact hinv_c.legacy_root_self hp
              pae_root_self := fun hp => by
                have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                simp only [rootFrame_flushTlb]; rw [hram_root_ge 3 (by omega), hrf_n]; exact hinv_c.pae_root_self hp
              pae_pd_not_root := fun hp k hk => by
                simp only [rootFrame_flushTlb]; rw [hrf_n]
                by_cases heq : k = i.val
                · rw [heq, hfr64_in]; exact hinv_c.pae_pd_not_root hp i.val (by omega)
                · rw [hram_kn k heq]; exact hinv_c.pae_pd_not_root hp k hk
              pae_phys_bits := fun hp => by
                obtain ⟨h1, h2, h3⟩ := hinv_c.pae_phys_bits hp
                simp only [rootFrame_flushTlb] at h3 ⊢
                refine ⟨by rw [hmach_n]; exact h1, by rw [hmach_n]; exact h2, fun k hk => ?_⟩
                rw [hmach_n, hrf_n]
                by_cases heq : k = i.val
                · rw [heq, hpb_in]; exact h3 i.val (by omega)
                · rw [hram_kn k heq]; exact h3 k hk
              cr4_pae_matches := by unfold GenericHw.paeEnabled; rw [hcr4_n]; exact hinv_c.cr4_pae_matches
              cr0_pg_on := by rw [hcr0_n]; exact hinv_c.cr0_pg_on
              tlb_coherent := fun _ _ _ _ h => by cases h
              kernel_not_root := by simp only [rootFrame_flushTlb]; rw [hkf_n, hrf_n]; exact hinv_c.kernel_not_root
              kernel_not_pt := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
                rw [hkf_n, (hupde_p idx hi).2]
                exact hinv_c.kernel_not_pt idx hi (by rwa [(hupde_p idx hi).1] at hp)
              kernel_not_data := fun idx hi hp => by
                simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
                have hp' : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [(hupde_p idx hi).1] at hp
                have hnr : leafPtFrame c.hw idx ≠ c.hw.rootFrame := hinv_c.pt_not_root idx hi hp'
                rw [hkf_n, (hupde_p idx hi).2, congrFun (hram_on _ hnr) _]
                exact hinv_c.kernel_not_data idx hi hp'
              pae_pml4_mapped := fun hp => by
                have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                simp only [rootFrame_flushTlb]; rw [hram_root_ge 5 (by omega)]; exact hinv_c.pae_pml4_mapped hp
              pae_pml4_disjoint := fun hp => by
                have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                have hd := hinv_c.pae_pml4_disjoint hp
                simp only [rootFrame_flushTlb, userPde_flushTlb, leafPtFrame_flushTlb] at hd ⊢
                rw [hram_root_ge 5 (by omega), hrf_n, hzf_n, his_n, hkf_n]
                refine ⟨hd.1, hd.2.1, hd.2.2.1, hd.2.2.2.1, fun k hk hpk => ?_, ?_⟩
                · by_cases heq : k = i.val
                  · rw [heq] at hpk ⊢
                    have hpk' : present64 (c.hw.ram c.hw.rootFrame i.val) = true := by
                      change EntryModel.isPresent (c.hw.ram c.hw.rootFrame i.val) = true
                      rw [← hpres_in]; exact hpk
                    rw [hfr64_in]; exact hd.2.2.2.2.1 i.val (by omega) hpk'
                  · rw [hram_kn k heq] at hpk ⊢; exact hd.2.2.2.2.1 k hk hpk
                · intro idx hi hpp
                  have hpp' : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [(hupde_p idx hi).1] at hpp
                  have hnr : leafPtFrame c.hw idx ≠ c.hw.rootFrame := hinv_c.pt_not_root idx hi hpp'
                  rw [(hupde_p idx hi).2, congrFun (hram_on _ hnr) _]
                  exact hd.2.2.2.2.2 idx hi hpp'
              pae_cr3_valid := fun hp => by
                have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                have hv := hinv_c.pae_cr3_valid hp
                simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hv ⊢
                have hcr3f : hw_n.cr3Frame = c.hw.cr3Frame := by unfold GenericHw.cr3Frame; simp [hcr3_n]
                rw [hcr3f]
                refine ⟨by rw [hram_root_ge 6 (by omega)]; exact hv.1, ?_⟩
                rw [hefer_n]
                cases hl : c.hw.eferLma
                · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hv ⊢
                  rw [hkf_n]; exact hv.2
                · simp only [hl, ↓reduceIte] at hv ⊢
                  have hne := hinv_c.cr3Frame_ne_root hp
                  simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hne
                  have hram_c := congrFun (hram_on _ hne) 0
                  rw [hram_root_ge 5 (by omega), hram_c]; exact hv.2 }
        have htlb_next : TlbCoherentOnRoot hw_n :=
          tlbCoherentOnRoot_of_root_self_eq c.hw hw_n hinv_c htlb_c htlb_n hcr4_n hrf_n
            (fun k hk => hram_kn k (by omega))
        have hupd : ∃ dst_n, Slice.update dst i e1 = ok dst_n := by
          unfold Slice.update; have hlt : i.val < dst.val.length := hilen; simp [hlt]
        rcases hupd with ⟨dst_n, hdst_n⟩
        let i1 : Std.Usize := UScalar.ofNat (i.val + 1) (by
          cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, hp] at hi_uc <;> scalar_tac)
        have hinc : (i + 1#usize : Result Std.Usize) = ok i1 :=
          usize_add_eq i 1#usize i1 (by simp [i1]) (by
            cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, hp] at hi_uc <;> scalar_tac)
        rcases ih i1 { c with hw := hw_n } dst_n (by simp [i1]; omega) (by simp [i1]; omega)
            hst (hrf_n.trans hrf) (hzf_n.trans hzf) (his_n.trans his) (hsr_n.trans hsr) (hmach_n.trans hmach)
            (fun f hf => by rw [hram_on f (by rwa [hrf]), hram_o f hf])
            (fun k hk => by rw [← hrf, hram_kn k (by omega), hrf, hram_k k hk])
            (fun k hk => by
              by_cases heq : k = i.val
              · rw [heq, ← hrf]; obtain ⟨a, b, d, u⟩ := hram_u i.val hi_uc
                rw [← hrf] at a b d u
                have hu_in : (hw_n.ram c.hw.rootFrame i.val &&& 0x4#64) = (rawE &&& 0x4#64) := by
                  rcases hraw_or with hr | hr
                  · rw [hr]
                  · rw [hr]; clear * -; bv_decide
                exact ⟨hpres_in.trans a, hfr_in.trans b, hfr64_in.trans d, hu_in.trans u⟩
              · rw [← hrf, hram_kn k heq, hrf]; exact hram_u k hk)
            hinv_n htlb_next (fun f => by have h1 := hrefs_n f; have h2 := hroom_c f; exact Nat.lt_of_le_of_lt (by omega : hw_n.refs f + m ≤ c.hw.refs f + (m + 1)) h2)
          with ⟨c_end, dst_end, hloop_end, hrest⟩
        refine ⟨c_end, dst_end, ?_, hrest⟩
        rw [arch_x86_core.paging.fork_core_loop0]
        simp only [hlt_uc, ↓reduceIte, hilen, hadd_slot, Std.bind_ok]
        rw [hload, Std.bind_ok]
        have hstep_do : (do
            let b ← (EntryModel.inst (E := E)).owns_frame_entry e0
            let (t, e1') ← if b then do
              let e2 ← (EntryModel.inst (E := E)).clear_hw_writable_entry e0
              let (_, t1) ← arch_x86_core.paging.write_entry EntryModel.inst (GenericHw.hardwareInst E) c.hw slot e2
              let i3 ← (EntryModel.inst (E := E)).page e2
              let (_, t2) ← (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.retain t1 i3
              ok (t2, e2)
            else ok (c.hw, e0)
            let s ← Slice.update dst i e1'
            let i3 ← i + 1#usize
            arch_x86_core.paging.fork_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { c with hw := t } s rootU ucU i3) =
            ok (c_end, dst_end) := by
          rw [hown, Std.bind_ok, hbody, Std.bind_ok]
          simp [hdst_n, hinc, hloop_end]
        exact hstep_do
      · refine ⟨c, dst, ?_, hst, hrf, hzf, his, hsr, hmach, hram_o, hram_k, hram_u, hinv_c, htlb_c⟩
        rw [arch_x86_core.paging.fork_core_loop0]
        simp [hlt_uc, hilen]
  have hinv1_nt : GenericInv { hw1 with tlb := fun _ => none } :=
    genericInv_of_fields_eq hw1 _ hinv1 rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv1.refs_lt_max
  rcases hloop0 ucU.val 0#usize ctx1 sr.low (by scalar_tac) (by scalar_tac)
      rfl rfl rfl rfl rfl rfl
      (fun _ _ => rfl) (fun _ _ => rfl) (fun _ _ => ⟨rfl, rfl, rfl, rfl⟩)
      hinv1_nt (tlbCoherentOnRoot_of_inv hw1 hinv1) (fun f => by
        have h1 := hrefs1 f; have h2 := hrefs_room f
        have huc_le : ucU.val ≤ 768 := by dsimp only [ucU]; cases EntryModel.isPae (E := E) <;> scalar_tac
        exact Nat.lt_of_le_of_lt (by dsimp only [ctx1]; omega) h2)
    with ⟨ctx2, low2, hloop0_eq, hst2, hrf2, hzf2, his2, hsr2, hmach2, hram_o2, hram_k2, hram_u2, hinv2, htlb2⟩
  have habs2 : absGenericHw ctx2.hw = absGenericHw hw1 := by
    have hzero_eq : ctx2.hw.ram hw1.zeroFrame = hw1.ram hw1.zeroFrame :=
      hram_o2 hw1.zeroFrame hinv1.root_not_zero.symm
    unfold absGenericHw; congr 1
    · funext _ va; unfold absUserPage
      by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hv, and_self, ↓reduceIte]
        have hup : EntryModel.isPresent (userPde ctx2.hw (va.toNat / 4096)) =
                   EntryModel.isPresent (userPde hw1 (va.toNat / 4096)) ∧
                   leafPtFrame ctx2.hw (va.toNat / 4096) = leafPtFrame hw1 (va.toNat / 4096) := by
          unfold leafPtFrame userPde
          cases hp : EntryModel.isPae (E := E)
          · simp only [Bool.false_eq_true, ↓reduceIte, hrf2]
            have huc : userRootCount E = 768 := by simp [userRootCount, hp]
            obtain ⟨a, b, _, _⟩ := hram_u2 (va.toNat / 4096 / 1024) (by omega)
            exact ⟨a, b⟩
          · simp only [↓reduceIte, hrf2]
            have huc : userRootCount E = 3 := by simp [userRootCount, hp]
            obtain ⟨a, _, d, _⟩ := hram_u2 (va.toNat / 4096 / 262144) (by omega)
            have hp_eq : present64 (ctx2.hw.ram hw1.rootFrame (va.toNat / 4096 / 262144)) =
                         present64 (hw1.ram hw1.rootFrame (va.toNat / 4096 / 262144)) := a
            rw [hp_eq, d]
            split_ifs
            · have hpd_nr := hinv1.pae_pd_not_root hp (va.toNat / 4096 / 262144) (by omega)
              rw [congrFun (hram_o2 _ hpd_nr) ((va.toNat / 4096 / 512) % 512)]; exact ⟨rfl, rfl⟩
            · exact ⟨rfl, rfl⟩
        rw [hup.1]
        by_cases hpj : EntryModel.isPresent (userPde hw1 (va.toNat / 4096)) = true
        · simp only [hpj, ↓reduceIte, hup.2]
          have hpt_nr := hinv1.pt_not_root (va.toNat / 4096) hv.2 hpj
          rw [congrFun (hram_o2 _ hpt_nr) _]
          unfold decodeLeafPte; dsimp only
          have hdata_nr := hinv1.root_not_data (va.toNat / 4096) hv.2 hpj
          rw [hzf2, hzero_eq, hram_o2 _ hdata_nr]
        · simp [hpj]
      · simp [hv]
    · funext f; rw [his2, hzf2]
      split_ifs with hf
      · exact hram_o2 f (by intro heq; subst heq; rw [hinv1.root_not_shared] at hf; exact Bool.false_ne_true hf)
      · exact hzero_eq
    · rw [hzf2]; exact hzero_eq
  -- Complete `paging.fork_core` (Legacy vs Compat/Pae)
  have hfork_core : ∃ ctx3,
      arch_x86_core.paging.fork_core EntryModel.inst (GenericHw.hardwareInst E) ctx1 sr.low =
        ok (ctx3, low2) ∧
      GenericInv ctx3.hw ∧
      absGenericHw ctx3.hw = absGenericHw ctx2.hw ∧
      TempAliasClear ctx3.hw := by
    have hclear2 : TempAliasClear ctx2.hw := by
      unfold TempAliasClear at hclear ⊢
      have hge : (if EntryModel.isPae (E := E) then 6 else 771) ≥ userRootCount E := by
        unfold userRootCount; cases EntryModel.isPae (E := E) <;> simp
      have hre : ctx2.hw.ram ctx2.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) =
          ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771) := by
        rw [hrf2, hram_k2 _ hge, hram1_root]
      rcases hclear with ⟨hp_c, hne_c, h0_c⟩
      refine ⟨by rw [hre]; exact hp_c, by rw [hre, hrf2, hroot1]; exact hne_c, ?_⟩
      rw [hre]
      have hne_hw1 : EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 6 else 771)) ≠ hw1.rootFrame := by
        rw [hroot1]; exact hne_c
      rw [congrFun (hram_o2 _ hne_hw1) 0, hram0_1]
      exact h0_c
    unfold arch_x86_core.paging.fork_core
    rw [EntryModel.is_pae_eq]
    cases hp : EntryModel.isPae (E := E)
    · -- Legacy (`isPae = false`)
      have hepp : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
        rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
      have hsub : (787200#usize - 786432#usize : Result Std.Usize) = ok 768#usize :=
        usize_sub_eq 787200#usize 786432#usize 768#usize (by scalar_tac) (by scalar_tac) (by scalar_tac)
      have hroot_eq : rootU = 786432#usize := by simp [rootU, hp]
      have huc_eq : ucU = 768#usize := by simp [ucU, hp]
      rw [hroot_eq, huc_eq] at hloop0_eq
      have hmode2 : ctx2.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy := by
        rw [hst2]; exact hmode_leg hp
      have hsync_leg : arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx2
          ctx2.hw.machine.caps.physical_bits = ok (true, ctx2) := by
        unfold arch_x86_core.paging.sync_pae_hw_pdpt_core
        rw [mode_eq_eval, hmode2]; simp [EntryModel.is_pae_eq]
      have hflush : arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx2 =
          ok { ctx2 with hw := { ctx2.hw with tlb := fun _ => none } } := by
        unfold arch_x86_core.live_paging.flush_tlb_for arch_x86_core.live_paging.reload_cr3
        have hpb : arch_x86_core.cpu.CpuCapabilities.physical_address_bits ctx2.hw.machine.caps =
            ok ctx2.hw.machine.caps.physical_bits := rfl
        have hmach_eq : (GenericHw.hardwareInst E).machine ctx2.hw = ok ctx2.hw.machine := rfl
        rw [hmach_eq, Std.bind_ok, hpb, Std.bind_ok, hsync_leg, Std.bind_ok]
        simp [GenericHw.hardwareInst, GenericHw.x86Inst]
      have hinv3 : GenericInv { ctx2.hw with tlb := fun _ => none } := hinv2
      refine ⟨{ ctx2 with hw := { ctx2.hw with tlb := fun _ => none } }, ?_, hinv3, rfl, hclear2⟩
      simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, hepp,
                 LegacyHardwareModel.root_base_legacy, LegacyHardwareModel.recursive_idx_legacy,
                 hsub, hloop0_eq]
      change (do let ctx2a ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx2
                 ok (ctx2a, low2)) = _
      rw [hflush]; simp
    · -- PAE / Compat (`isPae = true`)
      have hepp : (EntryModel.inst (E := E)).epp = ok 512#usize := by
        rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
      have hsub : (787971#usize - 787968#usize : Result Std.Usize) = ok 3#usize :=
        usize_sub_eq 787971#usize 787968#usize 3#usize (by scalar_tac) (by scalar_tac) (by scalar_tac)
      have hroot_eq : rootU = 787968#usize := by simp [rootU, hp]
      have huc_eq : ucU = 3#usize := by simp [ucU, hp]
      rw [hroot_eq, huc_eq] at hloop0_eq
      let ctx2' : arch_x86_core.core_state.Core (GenericHw E) :=
        { ctx2 with hw := { ctx2.hw with tlb := fun _ => none } }
      have hinv2' : GenericInv ctx2'.hw := hinv2
      rcases hmode_pae hp with ⟨hcompat, hcompat_u⟩ | ⟨hpae_m, hroots_np⟩
      · -- Compat: skips `fork_core_loop1`, calls `flush_tlb_for` (where `USER` is already set so `hw` is unchanged!)
        have hmode2 : ctx2.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat := by
          rw [hst2]; exact hcompat
        have hneq : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
            ctx2.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok false := by
          rw [mode_eq_eval, hmode2]
        have hrange_lt : ∀ (a b a1 : Std.Usize), a.val < b.val → a1.val = a.val + 1 →
            core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := a, «end» := b } =
            ok (some a, { start := a1, «end» := b }) := by
          intro a b a1 hab ha1
          unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                 core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
                 core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
          have hmax : a.val < UScalar.max UScalarTy.Usize := by scalar_tac
          simp [hab, hmax]; apply UScalar.eq_of_val_eq; exact ha1.symm
        have hloop0_id : ∀ (r e_ : Std.Usize) (n : Nat) (j : Std.Usize),
            r.val = 787968 → e_.val = 3 → j.val ≤ 3 → n = 3 - j.val →
            arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
              { start := j, «end» := e_ } ctx2'.hw r true = ok ctx2'.hw := by
          intro r e_ n
          induction n with
          | zero =>
            intro j _ he_ _ hn
            rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
            have hnx : core.iter.range.IteratorRange.next core.iter.range.StepUsize
                { start := j, «end» := e_ } = ok (none, { start := j, «end» := e_ }) := by
              unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                     core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
              simp [show ¬ (j.val < e_.val) by omega]
            rw [hnx, Std.bind_ok]; rfl
          | succ m ih =>
            intro j hr he_ hle hn
            let j1 : Std.Usize := UScalar.ofNat (j.val + 1) (by scalar_tac)
            have hnx := hrange_lt j e_ j1 (by omega) (by simp [j1])
            let sl : Std.Usize := UScalar.ofNat (787968 + j.val) (by scalar_tac)
            have hadd_sl : (r + j : Result Std.Usize) = ok sl :=
              usize_add_eq r j sl (by simp [sl, hr]) (by scalar_tac)
            have hlt_b : ¬ (sl >= arch_x86_core.paging.NUM_ENTRIES) := by
              unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
            have hld := load_root_slot_generic ctx2'.hw sl j.val hinv2'
              (by simp [EntryModel.epp, hp]; omega) (by simp [sl, rootBaseIdx, hp])
            have hraw : EntryModel.toRaw (EntryModel.ofRaw (E := E) (ctx2'.hw.ram ctx2'.hw.rootFrame j.val)) =
                ctx2'.hw.ram ctx2'.hw.rootFrame j.val := by rw [EntryModel.toRaw_ofRaw, hp]; rfl
            rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0, hnx, Std.bind_ok]
            trans (do
              let i1 ← r + j
              if i1 >= arch_x86_core.paging.NUM_ENTRIES then ok ctx2'.hw
              else
                let e ← arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx2'.hw i1
                let b ← (EntryModel.inst (E := E)).present e
                if b then
                  let raw ← do let i2 ← (EntryModel.inst (E := E)).raw e; let i3 ← arch_x86_core.paging.flags.USER; ok (i2 ||| i3)
                  let t1 ← (EntryModel.inst (E := E)).from_raw raw
                  let (_, t2) ← arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) ctx2'.hw i1 t1
                  arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := j1, «end» := e_ } t2 r true
                else
                  arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := j1, «end» := e_ } ctx2'.hw r true)
            · rfl
            · rw [hadd_sl, Std.bind_ok]; simp only [hlt_b, ↓reduceIte, hld, Std.bind_ok, entry_present_eq, hraw]
              by_cases hpj : EntryModel.isPresent (ctx2'.hw.ram ctx2'.hw.rootFrame j.val) = true
              · simp only [hpj, ↓reduceIte, EntryModel.raw_eq, hraw, Std.bind_ok]
                have hflU : arch_x86_core.paging.flags.USER = ok 4#u64 := by
                  unfold arch_x86_core.paging.flags.USER; rfl
                rw [hflU, Std.bind_ok]; simp only [Std.bind_ok, EntryModel.from_raw_eq]
                have hor_eq : (ctx2'.hw.ram ctx2'.hw.rootFrame j.val ||| 4#64) = ctx2'.hw.ram ctx2'.hw.rootFrame j.val := by
                  have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                  obtain ⟨hp_u, _, _, hu_eq⟩ := hram_u2 j.val (by omega)
                  have hpu0 : present64 (ctx.hw.ram ctx.hw.rootFrame j.val) = true := by
                    change EntryModel.isPresent (ctx2.hw.ram ctx2.hw.rootFrame j.val) = true at hpj
                    rw [hrf2, hp_u, hram1_root] at hpj; exact hpj
                  have hu0 := hcompat_u j.val (by omega) hpu0
                  have hu2 : (ctx2'.hw.ram ctx2'.hw.rootFrame j.val &&& 4#64) ≠ 0#64 := by
                    change (ctx2.hw.ram ctx2.hw.rootFrame j.val &&& 4#64) ≠ 0#64
                    rw [hrf2, hu_eq, hram1_root]; exact hu0
                  generalize ctx2'.hw.ram ctx2'.hw.rootFrame j.val = x at hu2 ⊢; clear * - hu2; bv_decide
                have hsw := swap_root_slot_generic ctx2'.hw sl j.val
                  (EntryModel.ofRaw (ctx2'.hw.ram ctx2'.hw.rootFrame j.val ||| 4#64)) hinv2'
                  (by simp [EntryModel.epp, hp]; omega) (by simp [sl, rootBaseIdx, hp])
                have hhw_eq : { ctx2'.hw with ram := fun f i => if f = ctx2'.hw.rootFrame ∧ i = j.val then EntryModel.toRaw (EntryModel.ofRaw (E := E) (ctx2'.hw.ram ctx2'.hw.rootFrame j.val ||| 4#64)) else ctx2'.hw.ram f i } = ctx2'.hw := by
                  cases hct : ctx2'.hw; simp only [GenericHw.mk.injEq, true_and, and_true]
                  funext f i; rw [EntryModel.toRaw_ofRaw, hp]; simp only [↓reduceIte]
                  split_ifs with hfi
                  · rcases hfi with ⟨rfl, rfl⟩; rw [hct] at hor_eq; exact hor_eq
                  · rfl
                rw [hhw_eq] at hsw
                have hsw_do : (do
                    let (_, t2) ← arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) ctx2'.hw sl
                                    (EntryModel.ofRaw (ctx2'.hw.ram ctx2'.hw.rootFrame j.val ||| 4#64))
                    arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
                      { start := j1, «end» := e_ } t2 r true) = ok ctx2'.hw := by
                  rw [hsw]; simp [ih j1 hr he_ (by simp [j1]; omega) (by simp [j1]; omega)]
                exact hsw_do
              · simp only [hpj, ↓reduceIte]
                exact ih j1 hr he_ (by simp [j1]; omega) (by simp [j1]; omega)
        rcases hinv2'.pae_phys_bits hp with ⟨hpb_lo, hpb_hi, haddr_lt⟩
        have hloop1_ok : ∀ (r e_ : Std.Usize) (n : Nat) (j : Std.Usize) (hp_arr : arch_x86_core.paging.HwPdpt),
            r.val = 787968 → e_.val = 4 → j.val ≤ 4 → n = 4 - j.val →
            ∃ hp_end,
              arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
                { start := j, «end» := e_ } ctx2'.hw hp_arr ctx2'.hw.machine.caps.physical_bits r = ok (true, hp_end) := by
          intro r e_ n
          induction n with
          | zero =>
            intro j hp_arr _ he_ _ hn
            refine ⟨hp_arr, ?_⟩
            rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
            have hnx : core.iter.range.IteratorRange.next core.iter.range.StepUsize
                { start := j, «end» := e_ } = ok (none, { start := j, «end» := e_ }) := by
              unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                     core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
              simp [show ¬ (j.val < e_.val) by omega]
            rw [hnx, Std.bind_ok]; rfl
          | succ m ih =>
            intro j hp_arr hr he_ hle hn
            let j1 : Std.Usize := UScalar.ofNat (j.val + 1) (by scalar_tac)
            have hnx := hrange_lt j e_ j1 (by omega) (by simp [j1])
            let sl : Std.Usize := UScalar.ofNat (787968 + j.val) (by scalar_tac)
            have hadd_sl : (r + j : Result Std.Usize) = ok sl :=
              usize_add_eq r j sl (by simp [sl, hr]) (by scalar_tac)
            have hlt_b : ¬ (sl >= arch_x86_core.paging.NUM_ENTRIES) := by
              unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
            have hld := load_root_slot_generic ctx2'.hw sl j.val hinv2'
              (by simp [EntryModel.epp, hp]; omega) (by simp [sl, rootBaseIdx, hp])
            have hraw : EntryModel.toRaw (EntryModel.ofRaw (E := E) (ctx2'.hw.ram ctx2'.hw.rootFrame j.val)) =
                ctx2'.hw.ram ctx2'.hw.rootFrame j.val := by rw [EntryModel.toRaw_ofRaw, hp]; rfl
            rcases HardwareModel.encode_pae_pdpte_spec ⟨ctx2'.hw.ram ctx2'.hw.rootFrame j.val⟩
                ctx2'.hw.machine.caps.physical_bits hpb_lo hpb_hi (haddr_lt j.val (by omega))
              with ⟨pdpte, henc, _, _⟩
            have hupd : ∃ a, Array.update hp_arr j pdpte = ok a := by
              have hlen : hp_arr.val.length = 4 := by have := hp_arr.property; scalar_tac
              have hjlt : j.val < hp_arr.val.length := by omega
              have hget : hp_arr.val[j.val]? = some (hp_arr.val[j.val]'hjlt) := List.getElem?_eq_getElem hjlt
              exact ⟨Array.from (hp_arr.val.set j.val pdpte) (by simp [hp_arr.property]), by unfold Array.update; simp [hget]⟩
            rcases hupd with ⟨hp_n, hupd_eq⟩
            rcases ih j1 hp_n hr he_ (by simp [j1]; omega) (by simp [j1]; omega) with ⟨hp_end, hrest⟩
            refine ⟨hp_end, ?_⟩
            rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1, hnx, Std.bind_ok]
            simp [hadd_sl, hld, EntryModel.raw_eq, hraw, henc, hupd_eq, hrest]
            intro h; exfalso; exact hlt_b (by scalar_tac)
        rcases hloop1_ok 787968#usize 4#usize 4 0#usize ctx2'.state.paging.hw_pdpt
            (by scalar_tac) (by scalar_tac) (by scalar_tac) (by scalar_tac) with ⟨hp4, h1_eq⟩
        have hsync_eq : arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx2'
            ctx2'.hw.machine.caps.physical_bits =
            ok (true, { ctx2' with state := { ctx2'.state with paging := { ctx2'.state.paging with hw_pdpt := hp4 } } }) := by
          unfold arch_x86_core.paging.sync_pae_hw_pdpt_core
          have hnot_leg : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
              ctx2'.state.paging.mode arch_x86_core.paging.CoreCpuMode.Legacy = ok false := by
            rw [mode_eq_eval]; have hm' : ctx2'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat := hmode2; rw [hm']
          have hrb_compat : arch_x86_core.paging.CpuPaging.root_base ctx2'.state.paging = ok 787968#usize := by
            have hrec4 : arch_x86_core.paging.recursive_idx_for_mode 4#usize 512#usize = ok 787971#usize := by
              have hd1 : (786432#usize / 512#usize : Result Std.Usize) = ok 1536#usize := by
                simp only [HDiv.hDiv, UScalar.div]; have hne : ((512#usize).bv != 0) = true := by decide
                simp only [hne, ↓reduceIte]; congr 1
              have hd2 : (787968#usize / 512#usize : Result Std.Usize) = ok 1539#usize := by
                simp only [HDiv.hDiv, UScalar.div]; have hne : ((512#usize).bv != 0) = true := by decide
                simp only [hne, ↓reduceIte]; congr 1
              have hd3 : (787971#usize / 512#usize : Result Std.Usize) = ok 1539#usize := by
                simp only [HDiv.hDiv, UScalar.div]; have hne : ((512#usize).bv != 0) = true := by decide
                simp only [hne, ↓reduceIte]; congr 1
              have ha1 := usize_add_eq 786432#usize 1536#usize 787968#usize (by scalar_tac) (by scalar_tac)
              have ha2 := usize_add_eq 786432#usize 1539#usize 787971#usize (by scalar_tac) (by scalar_tac)
              have hi1 := usize_add_eq 1#usize 1#usize 2#usize (by scalar_tac) (by scalar_tac)
              have hi2 := usize_add_eq 2#usize 1#usize 3#usize (by scalar_tac) (by scalar_tac)
              have hi3 := usize_add_eq 3#usize 1#usize 4#usize (by scalar_tac) (by scalar_tac)
              unfold arch_x86_core.paging.recursive_idx_for_mode
              rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
              simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd1, ha1, hi1]
              rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
              simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd2, ha2, hi2]
              rw [arch_x86_core.paging.recursive_idx_for_mode_loop]
              simp only [arch_x86_core.paging.PAGE_TABLE_BASE_IDX]; simp [hd3, ha2, hi3]
              rw [arch_x86_core.paging.recursive_idx_for_mode_loop]; simp
            unfold arch_x86_core.paging.CpuPaging.root_base arch_x86_core.paging.root_base_for_mode
            have hm' : ctx2'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat := hmode2
            rw [hm']; rw [Std.bind_ok]
            trans (do let i ← arch_x86_core.paging.recursive_idx_for_mode 4#usize 512#usize
                      let i1 ← i - arch_x86_core.paging.PAGE_TABLE_BASE_IDX
                      i1 * 512#usize)
            · rfl
            · have hsub' := usize_sub_eq 787971#usize 786432#usize 1539#usize (by scalar_tac) (by scalar_tac) (by scalar_tac)
              have hmul' := usize_mul_eq 1539#usize 512#usize 787968#usize (by scalar_tac) (by scalar_tac)
              rw [hrec4, Std.bind_ok]; unfold arch_x86_core.paging.PAGE_TABLE_BASE_IDX
              rw [hsub', Std.bind_ok, hmul']
          have hsu_t : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
              ctx2'.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat = ok true := by
            rw [mode_eq_eval]; have hm' : ctx2'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat := hmode2; rw [hm']
          rw [hnot_leg, Std.bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
          rw [hrb_compat, Std.bind_ok, EntryModel.is_pae_eq, hp]; simp only [↓reduceIte, Std.bind_ok]
          rw [hsu_t, Std.bind_ok]
          rw [hloop0_id 787968#usize 3#usize 3 0#usize (by scalar_tac) (by scalar_tac) (by scalar_tac) (by scalar_tac), Std.bind_ok]
          rw [h1_eq, Std.bind_ok]; rfl
        let ctx3 : arch_x86_core.core_state.Core (GenericHw E) :=
          { ctx2' with state := { ctx2'.state with paging := { ctx2'.state.paging with hw_pdpt := hp4 } } }
        have hflush : arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx2' = ok ctx3 := by
          unfold arch_x86_core.live_paging.flush_tlb_for arch_x86_core.live_paging.reload_cr3
          have hpb : arch_x86_core.cpu.CpuCapabilities.physical_address_bits ctx2'.hw.machine.caps =
              ok ctx2'.hw.machine.caps.physical_bits := rfl
          have hmach_eq : (GenericHw.hardwareInst E).machine ctx2'.hw = ok ctx2'.hw.machine := rfl
          rw [hmach_eq, Std.bind_ok, hpb, Std.bind_ok, hsync_eq, Std.bind_ok]
          simp [GenericHw.hardwareInst, GenericHw.x86Inst, ctx3, ctx2']
        refine ⟨ctx3, ?_, hinv2', rfl, hclear2⟩
        simp only [↓reduceIte, Std.bind_ok, hepp,
                   HardwareModel.root_base_pae, HardwareModel.recursive_idx_pae,
                   hsub, hloop0_eq]
        have hrcr3 : arch_x86_core.live_paging.reload_cr3 (GenericHw.hardwareInst E).X86Inst ctx2.hw = ok ctx2'.hw := by
          unfold arch_x86_core.live_paging.reload_cr3; simp [GenericHw.hardwareInst, GenericHw.x86Inst, ctx2']
        change (do let t ← arch_x86_core.live_paging.reload_cr3 (GenericHw.hardwareInst E).X86Inst ctx2.hw
                   let b1 ← arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
                              ctx2.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae
                   if b1 then do
                     let ctx2a ← arch_x86_core.paging.fork_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
                                   { hw := t, state := ctx2.state } 787968#usize 3#usize 0#usize
                     let ctx3a ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx2a
                     ok (ctx3a, low2)
                   else do
                     let ctx2a ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst
                                   { hw := t, state := ctx2.state }
                     ok (ctx2a, low2)) = _
        rw [hrcr3]; simp [hneq, hflush, ctx2']
      · -- Pae with non-present user roots: `fork_core_loop1` skips all 3 slots, then `flush_tlb_for`
        have hmode2 : ctx2.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := by
          rw [hst2]; exact hpae_m
        have heq_pae : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
            ctx2.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok true := by
          rw [mode_eq_eval, hmode2]
        -- Parameterize `r` and `e` to avoid `cMax` issues on `787968#usize`/`3#usize`
        have hloop1_np : ∀ (r e_ : Std.Usize) (k : Nat) (ju : Std.Usize),
            r.val = 787968 → e_.val = 3 → ju.val ≤ 3 → k = 3 - ju.val →
            arch_x86_core.paging.fork_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
              ctx2' r e_ ju = ok ctx2' := by
          intro r e_ k
          induction k with
          | zero =>
            intro ju _ he_ _ hk
            rw [arch_x86_core.paging.fork_core_loop1]
            have hnge : ¬ (ju < e_) := by change ¬ (ju.val < e_.val); omega
            simp [hnge]
          | succ m ih =>
            intro ju hr he_ hle hk
            have hlt3 : ju < e_ := by change ju.val < e_.val; omega
            let sl : Std.Usize := UScalar.ofNat (787968 + ju.val) (by scalar_tac)
            have hadd_sl : (r + ju : Result Std.Usize) = ok sl :=
              usize_add_eq r ju sl (by simp [sl, hr]) (by scalar_tac)
            have hload := load_root_slot_generic ctx2'.hw sl ju.val hinv2'
              (by simp [EntryModel.epp, hp]; omega) (by simp [sl, rootBaseIdx, hp])
            have hnp_ju : EntryModel.isPresent (ctx2'.hw.ram ctx2'.hw.rootFrame ju.val) = false := by
              have huc : userRootCount E = 3 := by simp [userRootCount, hp]
              obtain ⟨hp_eq, _, _, _⟩ := hram_u2 ju.val (by omega)
              change EntryModel.isPresent (ctx2.hw.ram ctx2.hw.rootFrame ju.val) = false
              rw [hrf2, hp_eq, hram1_root]
              exact hroots_np ju.val (by omega)
            have hpres_f : (EntryModel.inst (E := E)).present
                (EntryModel.ofRaw (ctx2'.hw.ram ctx2'.hw.rootFrame ju.val)) = ok false := by
              rw [entry_present_eq, EntryModel.toRaw_ofRaw]; simp [hp, hnp_ju]
            let ju1 : Std.Usize := UScalar.ofNat (ju.val + 1) (by scalar_tac)
            have hinc : (ju + 1#usize : Result Std.Usize) = ok ju1 :=
              usize_add_eq ju 1#usize ju1 (by simp [ju1]) (by scalar_tac)
            rw [arch_x86_core.paging.fork_core_loop1]
            simp only [hlt3, ↓reduceIte, hadd_sl, bind_ok, hload, hpres_f, Bool.false_eq_true, hinc]
            exact ih ju1 hr he_ (by simp [ju1]; omega) (by simp [ju1]; omega)
        -- Since all 3 user roots are non-present, `sync_pae_hw_pdpt_core_loop0` is a no-op on `ctx2'.hw`!
        have hsync2' : ∃ hp4,
            arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx2'
              ctx2'.hw.machine.caps.physical_bits =
            ok (true, { ctx2' with state := { ctx2'.state with paging := { ctx2'.state.paging with hw_pdpt := hp4 } } }) := by
          -- Directly use `sync_pae_hw_pdpt_core_generic` — wait: when all 3 roots are non-present, `loop0` doesn't swap!
          -- Even simpler: let's prove `loop0` preserves `ctx2'.hw` and `loop1` produces `hp4`!
          have hnp_all3 : ∀ k, k < 3 → EntryModel.isPresent (ctx2'.hw.ram ctx2'.hw.rootFrame k) = false := by
            intro k hk
            have huc : userRootCount E = 3 := by simp [userRootCount, hp]
            obtain ⟨hp_eq, _, _, _⟩ := hram_u2 k (by omega)
            change EntryModel.isPresent (ctx2.hw.ram ctx2.hw.rootFrame k) = false
            rw [hrf2, hp_eq, hram1_root]; exact hroots_np k hk
          have hrange_lt : ∀ (a b a1 : Std.Usize), a.val < b.val → a1.val = a.val + 1 →
              core.iter.range.IteratorRange.next core.iter.range.StepUsize { start := a, «end» := b } =
              ok (some a, { start := a1, «end» := b }) := by
            intro a b a1 hab ha1
            unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                   core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
                   core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
            have hmax : a.val < UScalar.max UScalarTy.Usize := by scalar_tac
            simp [hab, hmax]; apply UScalar.eq_of_val_eq; exact ha1.symm
          have hloop0_id : ∀ (r e_ : Std.Usize) (n : Nat) (j : Std.Usize) (su : Bool),
              r.val = 787968 → e_.val = 3 → j.val ≤ 3 → n = 3 - j.val →
              arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E)
                { start := j, «end» := e_ } ctx2'.hw r su = ok ctx2'.hw := by
            intro r e_ n
            induction n with
            | zero =>
              intro j su _ he_ _ hn
              rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0]
              have hnx : core.iter.range.IteratorRange.next core.iter.range.StepUsize
                  { start := j, «end» := e_ } = ok (none, { start := j, «end» := e_ }) := by
                unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                       core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
                simp [show ¬ (j.val < e_.val) by omega]
              rw [hnx, bind_ok]; rfl
            | succ m ih =>
              intro j su hr he_ hle hn
              let j1 : Std.Usize := UScalar.ofNat (j.val + 1) (by scalar_tac)
              have hnx := hrange_lt j e_ j1 (by omega) (by simp [j1])
              let sl : Std.Usize := UScalar.ofNat (787968 + j.val) (by scalar_tac)
              have hadd_sl : (r + j : Result Std.Usize) = ok sl :=
                usize_add_eq r j sl (by simp [sl, hr]) (by scalar_tac)
              have hlt_b : ¬ (sl >= arch_x86_core.paging.NUM_ENTRIES) := by
                unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
              have hld := load_root_slot_generic ctx2'.hw sl j.val hinv2'
                (by simp [EntryModel.epp, hp]; omega) (by simp [sl, rootBaseIdx, hp])
              have hpf : (EntryModel.inst (E := E)).present (EntryModel.ofRaw (ctx2'.hw.ram ctx2'.hw.rootFrame j.val)) = ok false := by
                rw [entry_present_eq, EntryModel.toRaw_ofRaw]; simp [hp, hnp_all3 j.val (by omega)]
              rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0, hnx, bind_ok]
              trans (do
                let i1 ← r + j
                if i1 >= arch_x86_core.paging.NUM_ENTRIES then ok ctx2'.hw
                else
                  let e ← arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) ctx2'.hw i1
                  let b ← (EntryModel.inst (E := E)).present e
                  if b then
                    let raw ← if su then do let i2 ← (EntryModel.inst (E := E)).raw e; let i3 ← arch_x86_core.paging.flags.USER; ok (i2 ||| i3)
                              else do let i2 ← (EntryModel.inst (E := E)).raw e; let i3 ← arch_x86_core.paging.flags.USER; let i4 ← lift (~~~ i3); ok (i2 &&& i4)
                    let t1 ← (EntryModel.inst (E := E)).from_raw raw
                    let (_, t2) ← arch_x86_core.live_paging.swap_entry (GenericHw.hardwareInst E) ctx2'.hw i1 t1
                    arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := j1, «end» := e_ } t2 r su
                  else
                    arch_x86_core.paging.sync_pae_hw_pdpt_core_loop0 EntryModel.inst (GenericHw.hardwareInst E) { start := j1, «end» := e_ } ctx2'.hw r su)
              · rfl
              · rw [hadd_sl, bind_ok]; simp only [hlt_b, ↓reduceIte, hld, bind_ok, hpf, Bool.false_eq_true]
                exact ih j1 su hr he_ (by simp [j1]; omega) (by simp [j1]; omega)
          rcases hinv2'.pae_phys_bits hp with ⟨hpb_lo, hpb_hi, haddr_lt⟩
          have hloop1_ok : ∀ (r e_ : Std.Usize) (n : Nat) (j : Std.Usize) (hp_arr : arch_x86_core.paging.HwPdpt),
              r.val = 787968 → e_.val = 4 → j.val ≤ 4 → n = 4 - j.val →
              ∃ hp_end,
                arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
                  { start := j, «end» := e_ } ctx2'.hw hp_arr ctx2'.hw.machine.caps.physical_bits r = ok (true, hp_end) := by
            intro r e_ n
            induction n with
            | zero =>
              intro j hp_arr _ he_ _ hn
              refine ⟨hp_arr, ?_⟩
              rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1]
              have hnx : core.iter.range.IteratorRange.next core.iter.range.StepUsize
                  { start := j, «end» := e_ } = ok (none, { start := j, «end» := e_ }) := by
                unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
                       core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
                simp [show ¬ (j.val < e_.val) by omega]
              rw [hnx, bind_ok]; rfl
            | succ m ih =>
              intro j hp_arr hr he_ hle hn
              let j1 : Std.Usize := UScalar.ofNat (j.val + 1) (by scalar_tac)
              have hnx := hrange_lt j e_ j1 (by omega) (by simp [j1])
              let sl : Std.Usize := UScalar.ofNat (787968 + j.val) (by scalar_tac)
              have hadd_sl : (r + j : Result Std.Usize) = ok sl :=
                usize_add_eq r j sl (by simp [sl, hr]) (by scalar_tac)
              have hlt_b : ¬ (sl >= arch_x86_core.paging.NUM_ENTRIES) := by
                unfold arch_x86_core.paging.NUM_ENTRIES; scalar_tac
              have hld := load_root_slot_generic ctx2'.hw sl j.val hinv2'
                (by simp [EntryModel.epp, hp]; omega) (by simp [sl, rootBaseIdx, hp])
              have hraw : EntryModel.toRaw (EntryModel.ofRaw (E := E) (ctx2'.hw.ram ctx2'.hw.rootFrame j.val)) =
                  ctx2'.hw.ram ctx2'.hw.rootFrame j.val := by rw [EntryModel.toRaw_ofRaw, hp]; rfl
              rcases HardwareModel.encode_pae_pdpte_spec ⟨ctx2'.hw.ram ctx2'.hw.rootFrame j.val⟩
                  ctx2'.hw.machine.caps.physical_bits hpb_lo hpb_hi (haddr_lt j.val (by omega))
                with ⟨pdpte, henc, _, _⟩
              have hupd : ∃ a, Array.update hp_arr j pdpte = ok a := by
                have hjlt : j.val < hp_arr.val.length := by have hlen := hp_arr.property; scalar_tac
                have hget : hp_arr.val[j.val]? = some (hp_arr.val[j.val]'hjlt) := List.getElem?_eq_getElem hjlt
                exact ⟨Array.from (hp_arr.val.set j.val pdpte) (by simp [hp_arr.property]), by unfold Array.update; simp [hget]⟩
              rcases hupd with ⟨hp_n, hupd_eq⟩
              rcases ih j1 hp_n hr he_ (by simp [j1]; omega) (by simp [j1]; omega) with ⟨hp_end, hrest⟩
              refine ⟨hp_end, ?_⟩
              rw [arch_x86_core.paging.sync_pae_hw_pdpt_core_loop1, hnx, Std.bind_ok]
              simp [hadd_sl, hld, EntryModel.raw_eq, hraw, henc, hupd_eq, hrest]
              intro h; exfalso; exact hlt_b (by scalar_tac)
          rcases hloop1_ok 787968#usize 4#usize 4 0#usize ctx2'.state.paging.hw_pdpt
              (by scalar_tac) (by scalar_tac) (by scalar_tac) (by scalar_tac) with ⟨hp4, h1_eq⟩
          refine ⟨hp4, ?_⟩
          unfold arch_x86_core.paging.sync_pae_hw_pdpt_core
          have hnot_leg : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
              ctx2'.state.paging.mode arch_x86_core.paging.CoreCpuMode.Legacy = ok false := by
            rw [mode_eq_eval]
            have hm' : ctx2'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode2
            rw [hm']
          have hrb_pae : arch_x86_core.paging.CpuPaging.root_base ctx2'.state.paging = ok 787968#usize := by
            unfold arch_x86_core.paging.CpuPaging.root_base
            have hm' : ctx2'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode2
            rw [hm']; simp only [Std.bind_ok]
            exact HardwareModel.root_base_pae
          have hne_pae' : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
              ctx2'.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae = ok true := heq_pae
          rw [hnot_leg, Std.bind_ok]; simp only [Bool.false_eq_true, ↓reduceIte]
          rw [hrb_pae, Std.bind_ok]
          have hsu_f : arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
              ctx2'.state.paging.mode arch_x86_core.paging.CoreCpuMode.Compat = ok false := by
            rw [mode_eq_eval]; have hm' : ctx2'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae := hmode2; rw [hm']
          rw [EntryModel.is_pae_eq, hp]; simp only [↓reduceIte, Std.bind_ok]
          rw [hsu_f, Std.bind_ok]
          rw [hloop0_id 787968#usize 3#usize 3 0#usize false (by scalar_tac) (by scalar_tac) (by scalar_tac) (by scalar_tac), Std.bind_ok]
          rw [h1_eq, Std.bind_ok]; rfl
        rcases hsync2' with ⟨hp4, hsync_eq⟩
        let ctx3 : arch_x86_core.core_state.Core (GenericHw E) :=
          { ctx2' with state := { ctx2'.state with paging := { ctx2'.state.paging with hw_pdpt := hp4 } } }
        have hflush : arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx2' = ok ctx3 := by
          unfold arch_x86_core.live_paging.flush_tlb_for arch_x86_core.live_paging.reload_cr3
          have hpb : arch_x86_core.cpu.CpuCapabilities.physical_address_bits ctx2'.hw.machine.caps =
              ok ctx2'.hw.machine.caps.physical_bits := rfl
          have hmach_eq : (GenericHw.hardwareInst E).machine ctx2'.hw = ok ctx2'.hw.machine := rfl
          rw [hmach_eq, Std.bind_ok, hpb, Std.bind_ok, hsync_eq, Std.bind_ok]
          simp [GenericHw.hardwareInst, GenericHw.x86Inst, ctx3, ctx2']
        refine ⟨ctx3, ?_, hinv2', rfl, hclear2⟩
        simp only [↓reduceIte, Std.bind_ok, hepp,
                   HardwareModel.root_base_pae, HardwareModel.recursive_idx_pae,
                   hsub, hloop0_eq]
        have hrcr3 : arch_x86_core.live_paging.reload_cr3 (GenericHw.hardwareInst E).X86Inst ctx2.hw = ok ctx2'.hw := by
          unfold arch_x86_core.live_paging.reload_cr3; simp [GenericHw.hardwareInst, GenericHw.x86Inst, ctx2']
        change (do let t ← arch_x86_core.live_paging.reload_cr3 (GenericHw.hardwareInst E).X86Inst ctx2.hw
                   let b1 ← arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
                              ctx2.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae
                   if b1 then do
                     let ctx2a ← arch_x86_core.paging.fork_core_loop1 EntryModel.inst (GenericHw.hardwareInst E)
                                   { hw := t, state := ctx2.state } 787968#usize 3#usize 0#usize
                     let ctx3a ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst ctx2a
                     ok (ctx3a, low2)
                   else do
                     let ctx2a ← arch_x86_core.live_paging.flush_tlb_for (GenericHw.hardwareInst E) EntryModel.inst
                                   { hw := t, state := ctx2.state }
                     ok (ctx2a, low2)) = _
        rw [hrcr3]; simp [heq_pae, hloop1_np 787968#usize 3#usize 3 0#usize (by scalar_tac) (by scalar_tac) (by scalar_tac) (by scalar_tac), hflush, ctx2']
  rcases hfork_core with ⟨ctx3, hfc, hinv3, habs3, hclear3⟩
  have hclr := clear_high_user_alias_in_generic ctx3.hw hinv3 hclear3
  refine ⟨ctx3, { sr with low := low2, high := high1 }, ?_, hinv3, habs3.trans (habs2.trans habs1)⟩
  exact CoreRefinement.live_paging_fork_current_spec (GenericHw.hardwareInst E) EntryModel.inst
    ctx ctx1 ctx3 sr () high1 low2 ctx3.hw rfl hhigh hfc hclr

-- ============================================================================
-- 4. Mode-Generic `live_paging.free_user_pages` Refinement
-- ============================================================================

set_option maxHeartbeats 800000 in
/-- **Theorem 2 (Mode-Generic `live_paging.free_user_pages` Refinement — ALL 3 MODES!)**: -/
theorem free_user_pages_refines_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hinv : GenericInv ctx.hw)
    (hmode_leg : EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
    (hclear : TempAliasClear ctx.hw)
    (hpml4_clean : EntryModel.isPae (E := E) = true →
      ∀ i : Nat, 1 ≤ i → i < 256 → ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i = 0#64)
    (hroots : ∀ k, k < userRootCount E →
      EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame k) = false ∨
      (ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame k)) > 1 ∧
       ∀ j, j < userRootCount E → j ≠ k →
         EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame j) = true →
         EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame j) ≠
         EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame k))) :
    ∃ ctx_clean,
      arch_x86_core.live_paging.free_user_pages (GenericHw.hardwareInst E) EntryModel.inst ctx =
        ok ctx_clean ∧
      GenericInv ctx_clean.hw ∧
      absGenericHw ctx_clean.hw = ArchAbiSpec.freeUserPages (absGenericHw ctx.hw) := by
  rcases high_paging_clean_generic ctx hinv hmode_leg hpml4_clean
    with ⟨hw1, hclean, hram1, hroot1, hzero1, his1, hsr1, hmach1, hrefs1, hinv1⟩
  let ctx1 : arch_x86_core.core_state.Core (GenericHw E) := { ctx with hw := hw1 }
  have hclear1 : TempAliasClear hw1 := by
    unfold TempAliasClear at hclear ⊢; rw [hram1, hroot1]; exact hclear
  have hclr := clear_high_user_alias_in_generic hw1 hinv1 hclear1
  let rootU  : Std.Usize := if EntryModel.isPae (E := E) then 787968#usize else 786432#usize
  let ucU    : Std.Usize := if EntryModel.isPae (E := E) then 3#usize else 768#usize
  let depthU : Std.U32   := if EntryModel.isPae (E := E) then 1#u32 else 0#u32
  have hrootU_val : rootU.val = rootBaseIdx E := by
    dsimp only [rootU, rootBaseIdx]; cases EntryModel.isPae (E := E) <;> rfl
  have hucU_val : ucU.val = userRootCount E := by
    dsimp only [ucU, userRootCount]; cases EntryModel.isPae (E := E) <;> rfl
  -- Single `free_table` step on user root slot `k < userRootCount E`
  have hfree_slot : ∀ (c : arch_x86_core.core_state.Core (GenericHw E)) (slot : Std.Usize) (k : Nat),
      GenericInv (flushTlb c.hw) → TlbCoherentOnRoot c.hw →
      k < userRootCount E → slot.val = rootBaseIdx E + k →
      (EntryModel.isPresent (c.hw.ram c.hw.rootFrame k) = false ∨
       c.hw.refs (EntryModel.frameOf E (c.hw.ram c.hw.rootFrame k)) > 1) →
      ∃ hw_n : GenericHw E,
        arch_x86_core.paging.free_table EntryModel.inst (GenericHw.hardwareInst E) c slot depthU =
          ok { c with hw := hw_n } ∧
        hw_n.rootFrame = c.hw.rootFrame ∧ hw_n.zeroFrame = c.hw.zeroFrame ∧
        hw_n.isShared = c.hw.isShared ∧ hw_n.sharedResources = c.hw.sharedResources ∧
        hw_n.machine = c.hw.machine ∧
        hw_n.cr0 = c.hw.cr0 ∧ hw_n.cr3 = c.hw.cr3 ∧ hw_n.cr4 = c.hw.cr4 ∧
        hw_n.eferLma = c.hw.eferLma ∧
        hw_n.kernelFrames = c.hw.kernelFrames ∧ hw_n.tlb = c.hw.tlb ∧
        EntryModel.isPresent (hw_n.ram c.hw.rootFrame k) = false ∧
        (hw_n.ram c.hw.rootFrame k = c.hw.ram c.hw.rootFrame k ∨ hw_n.ram c.hw.rootFrame k = 0#64) ∧
        (∀ j, j ≠ k → hw_n.ram c.hw.rootFrame j = c.hw.ram c.hw.rootFrame j) ∧
        (∀ f, f ≠ c.hw.rootFrame → hw_n.ram f = c.hw.ram f) ∧
        (∀ f, (EntryModel.isPresent (c.hw.ram c.hw.rootFrame k) = true →
               f ≠ EntryModel.frameOf E (c.hw.ram c.hw.rootFrame k)) →
          hw_n.refs f = c.hw.refs f) ∧
        (∀ f, hw_n.refs f ≤ c.hw.refs f) := by
    intro c slot k hinv_c htlb_c hk hslot_val hcase
    have hk_epp : k < EntryModel.epp E := by
      cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, EntryModel.epp, hp] at hk ⊢ <;> omega
    have hload := load_root_slot_generic_nt c.hw slot k hinv_c htlb_c hk_epp hslot_val
    let rawE := c.hw.ram c.hw.rootFrame k
    let e0 : E := EntryModel.ofRaw rawE
    have htr0 : EntryModel.toRaw e0 = rawE := by
      rw [EntryModel.toRaw_ofRaw]
      cases hp : EntryModel.isPae (E := E)
      · simp only [Bool.false_eq_true, ↓reduceIte]
        have hhi := hinv_c.ram_hi_zero hp c.hw.rootFrame k
        dsimp only [rawE] at hhi ⊢
        generalize c.hw.ram c.hw.rootFrame k = x at hhi ⊢; clear * - hhi; bv_decide
      · rfl
    have hpres_eq : (EntryModel.inst (E := E)).present e0 = ok (EntryModel.isPresent rawE) := by
      rw [entry_present_eq, htr0]
    by_cases hp_k : EntryModel.isPresent rawE = true
    · rcases hcase with hnp | hgt1
      · rw [hp_k] at hnp; cases hnp
      · have hpg0 : (EntryModel.inst (E := E)).page e0 = ok ⟨EntryModel.frameOf E rawE⟩ := by
          rw [EntryModel.page_eq, htr0]
        have href_lt := hinv_c.refs_lt_max (EntryModel.frameOf E rawE)
        have href_ne1 : (⟨BitVec.ofNat 32 (c.hw.refs (EntryModel.frameOf E rawE))⟩ : Std.U32) ≠ 1#u32 := by
          intro heq
          have hv := congrArg UScalar.val heq
          change c.hw.refs (EntryModel.frameOf E rawE) % 2 ^ 32 = 1 at hv
          rw [Nat.mod_eq_of_lt href_lt] at hv; dsimp only [rawE] at hv; omega
        have hdef : (EntryModel.inst (E := E)).coredefaultDefaultInst.default = ok (EntryModel.ofRaw 0#64) :=
          EntryModel.default_eq
        have htr_zero : EntryModel.toRaw (EntryModel.ofRaw (E := E) 0#64) = 0#64 := by
          rw [EntryModel.toRaw_ofRaw]; cases EntryModel.isPae (E := E) <;> simp
        have hwe := write_user_root_slot_generic_nt c.hw slot k (EntryModel.ofRaw 0#64) hinv_c htlb_c hk hslot_val
        rw [htr_zero] at hwe
        let hw_z : GenericHw E :=
          { c.hw with ram := fun f i => if f = c.hw.rootFrame ∧ i = k then 0#64 else c.hw.ram f i }
        have hrf_z : hw_z.rootFrame = c.hw.rootFrame :=
          GenericHw.rootFrame_update_ram c.hw _ (fun hpe => by
            have hne := hinv_c.cr3Frame_ne_root (hinv_c.cr4_pae_matches.symm.trans hpe)
            simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hne
            cases c.hw.eferLma <;> simp [hne])
        have hown := EntryModel.owns_frame_eq e0
        rw [htr0] at hown
        by_cases hown_b : ((EntryModel.isPresent rawE || ((rawE &&& 0x400#64) != 0#64)) &&
                           !((rawE &&& 0x800#64) != 0#64)) = true
        · let oldF := EntryModel.frameOf E rawE
          let hw_r : GenericHw E :=
            { hw_z with refs := fun f => if f = oldF then hw_z.refs f - 1 else hw_z.refs f }
          refine ⟨hw_r, ?_, hrf_z, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
            by dsimp only [hw_r, hw_z]; simp [EntryModel.isPresent],
            Or.inr (by dsimp only [hw_r, hw_z]; simp),
            fun j hj => by dsimp only [hw_r, hw_z]; simp [hj],
            fun f hf => by funext i; dsimp only [hw_r, hw_z]; simp [hf],
            fun f hf => by have hne := hf hp_k; dsimp only [hw_r, hw_z, oldF, rawE]; simp [hne],
            fun f => by dsimp only [hw_r, hw_z]; split_ifs <;> omega⟩
          have hft_step : ∀ (a : E) (fr : Std.U64) (rc : Std.U32) (z : E),
              arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) c.hw slot = ok a →
              (EntryModel.inst (E := E)).present a = ok true →
              (EntryModel.inst (E := E)).page a = ok fr →
              (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.references c.hw fr = ok rc →
              rc ≠ 1#u32 →
              (EntryModel.inst (E := E)).coredefaultDefaultInst.default = ok z →
              arch_x86_core.paging.free_table EntryModel.inst (GenericHw.hardwareInst E) c slot depthU =
              arch_x86_core.paging.replace_mapping_low EntryModel.inst (GenericHw.hardwareInst E) c slot z := by
            intro a fr rc z h1 h2 h3 h4 h5 h6
            rw [arch_x86_core.paging.free_table]; simp [h1, h2, h3, h4, h5, h6]
          rw [hft_step e0 ⟨oldF⟩ ⟨BitVec.ofNat 32 (c.hw.refs oldF)⟩ (EntryModel.ofRaw 0#64)
              hload (by rw [hpres_eq, hp_k]) hpg0 rfl href_ne1 hdef]
          unfold arch_x86_core.paging.replace_mapping_low
          rw [hwe, Std.bind_ok]
          change (do let b ← (EntryModel.inst (E := E)).owns_frame_entry e0
                     if b then do let i ← (EntryModel.inst (E := E)).page e0
                                  arch_x86_core.paging.release_page (GenericHw.hardwareInst E) { c with hw := hw_z } i
                     else ok { c with hw := hw_z }) = _
          rw [hown]; simp [hown_b, hpg0, arch_x86_core.paging.release_page, GenericHw.hardwareInst, GenericHw.frameRefsInst, hw_z, hw_r, oldF, rawE, hgt1]
        · refine ⟨hw_z, ?_, hrf_z, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl,
            by dsimp only [hw_z]; simp [EntryModel.isPresent],
            Or.inr (by dsimp only [hw_z]; simp),
            fun j hj => by dsimp only [hw_z]; simp [hj],
            fun f hf => by funext i; dsimp only [hw_z]; simp [hf],
            fun _ _ => rfl, fun _ => Nat.le_refl _⟩
          have hft_step : ∀ (a : E) (fr : Std.U64) (rc : Std.U32) (z : E),
              arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) c.hw slot = ok a →
              (EntryModel.inst (E := E)).present a = ok true →
              (EntryModel.inst (E := E)).page a = ok fr →
              (GenericHw.hardwareInst E).arch_ring0FrameRefsInst.references c.hw fr = ok rc →
              rc ≠ 1#u32 →
              (EntryModel.inst (E := E)).coredefaultDefaultInst.default = ok z →
              arch_x86_core.paging.free_table EntryModel.inst (GenericHw.hardwareInst E) c slot depthU =
              arch_x86_core.paging.replace_mapping_low EntryModel.inst (GenericHw.hardwareInst E) c slot z := by
            intro a fr rc z h1 h2 h3 h4 h5 h6
            rw [arch_x86_core.paging.free_table]; simp [h1, h2, h3, h4, h5, h6]
          rw [hft_step e0 ⟨EntryModel.frameOf E rawE⟩ ⟨BitVec.ofNat 32 (c.hw.refs (EntryModel.frameOf E rawE))⟩
              (EntryModel.ofRaw 0#64) hload (by rw [hpres_eq, hp_k]) hpg0 rfl href_ne1 hdef]
          unfold arch_x86_core.paging.replace_mapping_low
          rw [hwe, Std.bind_ok]
          change (do let b ← (EntryModel.inst (E := E)).owns_frame_entry e0
                     if b then do let i ← (EntryModel.inst (E := E)).page e0
                                  arch_x86_core.paging.release_page (GenericHw.hardwareInst E) { c with hw := hw_z } i
                     else ok { c with hw := hw_z }) = _
          rw [hown]; simp [hown_b]
    · have hnp : EntryModel.isPresent rawE = false := by
        cases h : EntryModel.isPresent rawE <;> simp_all
      refine ⟨c.hw, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hnp, Or.inl rfl, fun _ _ => rfl, fun _ _ => rfl,
              fun _ _ => rfl, fun _ => Nat.le_refl _⟩
      have hft_np : ∀ (a : E),
          arch_x86_core.live_paging.load_entry (GenericHw.hardwareInst E) c.hw slot = ok a →
          (EntryModel.inst (E := E)).present a = ok false →
          arch_x86_core.paging.free_table EntryModel.inst (GenericHw.hardwareInst E) c slot depthU = ok c := by
        intro a h1 h2; rw [arch_x86_core.paging.free_table]; simp [h1, h2]
      exact hft_np e0 hload (by rw [hpres_eq, hnp])
  -- Prove `free_user_core_loop` by induction on `n = ucU.val - s.val`
  have hloop : ∀ (n : Nat) (s : Std.Usize) (c : arch_x86_core.core_state.Core (GenericHw E)),
      s.val ≤ ucU.val → n = ucU.val - s.val →
      c.hw.rootFrame = hw1.rootFrame → c.hw.zeroFrame = hw1.zeroFrame →
      c.hw.isShared = hw1.isShared → c.hw.sharedResources = hw1.sharedResources →
      c.hw.machine = hw1.machine →
      (∀ f, f ≠ hw1.rootFrame → c.hw.ram f = hw1.ram f) →
      (∀ k, k < s.val → EntryModel.isPresent (c.hw.ram hw1.rootFrame k) = false) →
      (∀ k, k ≥ s.val → c.hw.ram hw1.rootFrame k = hw1.ram hw1.rootFrame k) →
      (∀ k, s.val ≤ k → k < userRootCount E →
        EntryModel.isPresent (c.hw.ram hw1.rootFrame k) = false ∨
        c.hw.refs (EntryModel.frameOf E (c.hw.ram hw1.rootFrame k)) > 1) →
      GenericInv (flushTlb c.hw) →
      TlbCoherentOnRoot c.hw →
      ∃ c_end,
        arch_x86_core.paging.free_user_core_loop EntryModel.inst (GenericHw.hardwareInst E)
          { start := s, «end» := ucU } c rootU depthU = ok c_end ∧
        c_end.hw.rootFrame = hw1.rootFrame ∧ c_end.hw.zeroFrame = hw1.zeroFrame ∧
        c_end.hw.isShared = hw1.isShared ∧ c_end.hw.sharedResources = hw1.sharedResources ∧
        (∀ f, f ≠ hw1.rootFrame → c_end.hw.ram f = hw1.ram f) ∧
        (∀ k, k < userRootCount E → EntryModel.isPresent (c_end.hw.ram hw1.rootFrame k) = false) ∧
        GenericInv (flushTlb c_end.hw) := by
    intro n
    induction n with
    | zero =>
      intro s c hle hn hrf hzf his hsr _ hram_o hdone _ _ hinv_c _
      refine ⟨c, ?_, hrf, hzf, his, hsr, hram_o,
              fun k hk => hdone k (by rw [← hucU_val] at hk; omega), hinv_c⟩
      rw [arch_x86_core.paging.free_user_core_loop]
      have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := s, «end» := ucU } = ok (none, { start := s, «end» := ucU }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
        simp [show ¬ (s.val < ucU.val) by omega]
      simp [hnext]
    | succ m ih =>
      intro s c hle hn hrf hzf his hsr hmach hram_o hdone hrem hroots_c hinv_c htlb_c
      have hs_uc : s.val < userRootCount E := by rw [← hucU_val]; omega
      let s1 : Std.Usize := UScalar.ofNat (s.val + 1) (by
        cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, hp] at hs_uc <;> scalar_tac)
      have hnext : core.iter.range.IteratorRange.next core.iter.range.StepUsize
          { start := s, «end» := ucU } = ok (some s, { start := s1, «end» := ucU }) := by
        unfold core.iter.range.IteratorRange.next core.iter.range.StepUsize core.iter.range.UScalarStep
               core.cmp.PartialOrdUsize core.cmp.impls.PartialOrdUsize.lt liftFun2
               core.clone.CloneUsize core.iter.range.UScalarStep.forward_checked
        have hlt : s.val < ucU.val := by omega
        have hmax : s.val < UScalar.max UScalarTy.Usize := by
          cases hp : EntryModel.isPae (E := E) <;> simp [userRootCount, hp] at hs_uc <;> scalar_tac
        simp [hlt, hmax]; rfl
      let slot : Std.Usize := UScalar.ofNat (rootBaseIdx E + s.val) (by
        cases hp : EntryModel.isPae (E := E) <;> simp [rootBaseIdx, userRootCount, hp] at hs_uc ⊢ <;> scalar_tac)
      have hslot_val : slot.val = rootBaseIdx E + s.val := by simp [slot]
      have hadd_slot : (rootU + s : Result Std.Usize) = ok slot :=
        usize_add_eq rootU s slot (by rw [hslot_val, hrootU_val]) (by
          rw [hrootU_val]; cases hp : EntryModel.isPae (E := E) <;> simp [rootBaseIdx, userRootCount, hp] at hs_uc ⊢ <;> scalar_tac)
      rcases hfree_slot c slot s.val hinv_c htlb_c hs_uc hslot_val
          (by rw [hrf]; exact hroots_c s.val (Nat.le_refl _) hs_uc)
        with ⟨hw_n, hft, hrf_n, hzf_n, his_n, hsr_n, hmach_n, hcr0_n, hcr3_n, hcr4_n, hefer_n, hkf_n, htlb_n,
              hnp_s, hor_s, hram_kn, hram_on, hrefs_other, hrefs_le⟩
      have hupde_n : ∀ idx, idx < 786432 →
          (EntryModel.isPresent (userPde hw_n idx) = true →
           userPde hw_n idx = userPde c.hw idx ∧ leafPtFrame hw_n idx = leafPtFrame c.hw idx ∧
           (EntryModel.isPae (E := E) = false → idx / 1024 ≠ s.val) ∧
           (EntryModel.isPae (E := E) = true → idx / 262144 ≠ s.val ∨
             hw_n.ram c.hw.rootFrame s.val = c.hw.ram c.hw.rootFrame s.val)) := by
        intro idx hi hpi
        unfold userPde at hpi ⊢
        cases hp : EntryModel.isPae (E := E)
        · simp only [hp, Bool.false_eq_true, ↓reduceIte, hrf_n] at hpi ⊢
          have hne : idx / 1024 ≠ s.val := by
            intro heq; rw [heq, hnp_s] at hpi; cases hpi
          refine ⟨hram_kn _ hne, ?_, fun _ => hne, fun h => by cases h⟩
          unfold leafPtFrame userPde; simp [hp, hrf_n, hram_kn _ hne]
        · simp only [hp, ↓reduceIte, hrf_n] at hpi ⊢
          have hne : idx / 262144 ≠ s.val := by
            intro heq
            have hnp64 : present64 (hw_n.ram c.hw.rootFrame s.val) = false := hnp_s
            rw [heq, hnp64] at hpi; simp [EntryModel.isPresent] at hpi
          have hpd_nr := hinv_c.pae_pd_not_root hp (idx / 262144) (by omega)
          have hval : (if present64 (hw_n.ram c.hw.rootFrame (idx / 262144)) = true then
                        hw_n.ram (frame64 (hw_n.ram c.hw.rootFrame (idx / 262144))) ((idx / 512) % 512)
                       else 0#64) =
                      (if present64 (c.hw.ram c.hw.rootFrame (idx / 262144)) = true then
                        c.hw.ram (frame64 (c.hw.ram c.hw.rootFrame (idx / 262144))) ((idx / 512) % 512)
                       else 0#64) := by
            rw [hram_kn _ hne]
            split_ifs
            · exact congrFun (hram_on _ hpd_nr) _
            · rfl
          refine ⟨hval, ?_, fun h => absurd h (by decide), fun _ => Or.inl hne⟩
          unfold leafPtFrame userPde; simp [hp, hrf_n, hval]
      have hram_root_ge : ∀ k, k ≥ userRootCount E → hw_n.ram hw_n.rootFrame k = c.hw.ram c.hw.rootFrame k := by
        intro k hk; rw [hrf_n]; exact hram_kn k (by omega)
      have hinv_n : GenericInv (flushTlb hw_n) :=
        { walk_leaf_slot := fun idx acc hi hpde_p hpde_w hpdpt_pw hacc => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb, physMem_flushTlb] at hpde_p hpde_w ⊢
            obtain ⟨hup_eq, hlf_eq, hne_leg, hne_pae⟩ := hupde_n idx hi hpde_p
            have hpde_pc : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup_eq] at hpde_p
            have hpde_wc : (userPde c.hw idx &&& 0x2#64) ≠ 0#64 := by rwa [hup_eq] at hpde_w
            have hpdpt_c : EntryModel.isPae (E := E) = true →
                present64 (c.hw.ram c.hw.rootFrame (idx / 262144)) = true ∧
                (c.hw.ram c.hw.rootFrame (idx / 262144) &&& 0x2#64) ≠ 0#64 := by
              intro hp
              obtain ⟨hp0, hw0⟩ := hpdpt_pw hp
              simp only [rootFrame_flushTlb, hrf_n] at hp0 hw0
              rcases hne_pae hp with hne | hsame
              · rw [hram_kn _ hne] at hp0 hw0; exact ⟨hp0, hw0⟩
              · by_cases heq : idx / 262144 = s.val
                · rw [heq, hsame] at hp0 hw0; rw [heq]; exact ⟨hp0, hw0⟩
                · rw [hram_kn _ heq] at hp0 hw0; exact ⟨hp0, hw0⟩
            have hwalk_c := hinv_c.walk_leaf_slot idx acc hi hpde_pc hpde_wc hpdpt_c hacc
            simp only [leafPtFrame_flushTlb, physMem_flushTlb] at hwalk_c
            rw [hlf_eq, ← hwalk_c]
            unfold walkMode
            cases hp : EntryModel.isPae (E := E)
            · simp only [Bool.false_eq_true, ↓reduceIte, rootFrame_flushTlb, hrf_n]
              have heb : EntryModel.entryBytes E = 4 := by simp [EntryModel.entryBytes, hp]
              rw [heb]
              have hpd768 : ((BitVec.ofNat 32 (3221225472 + idx * 4)) >>> 22).toNat = 768 := by
                simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                rw [Nat.mod_eq_of_lt (by omega)]; omega
              have hpt_idx : (((BitVec.ofNat 32 (3221225472 + idx * 4)) >>> 12) &&& 0x3FF#32).toNat = idx / 1024 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                rw [Nat.mod_eq_of_lt (by omega)]
                have h1023 : (1023 : Nat) % 2 ^ 32 = 2 ^ 10 - 1 := by decide
                rw [h1023, Nat.and_two_pow_sub_one_eq_mod]; omega
              have h768_eq : hw_n.ram c.hw.rootFrame 768 = c.hw.ram c.hw.rootFrame 768 := by
                have huc : userRootCount E = 768 := by simp [userRootCount, hp]
                exact hram_kn 768 (by omega)
              obtain ⟨_, _, hf768⟩ := hinv_c.legacy_root_self hp
              simp only [rootFrame_flushTlb] at hf768
              unfold walkLegacy translateLegacy GenericHw.physMem; dsimp only
              have hrf' : frame32 (BitVec.setWidth 32 (c.hw.ram c.hw.rootFrame 768)) = c.hw.rootFrame := hf768
              rw [hpd768, hpt_idx, h768_eq, hrf', hram_kn _ (hne_leg hp)]
            · simp only [↓reduceIte, rootFrame_flushTlb, hrf_n]
              have heb : EntryModel.entryBytes E = 8 := by simp [EntryModel.entryBytes, hp]
              rw [heb]
              have hpdpt3 : ((BitVec.ofNat 32 (3221225472 + idx * 8)) >>> 30).toNat = 3 := by
                simp only [BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                rw [Nat.mod_eq_of_lt (by omega)]; omega
              have hpd_idx : (((BitVec.ofNat 32 (3221225472 + idx * 8)) >>> 21) &&& 0x1FF#32).toNat = idx / 262144 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                rw [Nat.mod_eq_of_lt (by omega)]
                have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
                rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
              have hpt_idx : (((BitVec.ofNat 32 (3221225472 + idx * 8)) >>> 12) &&& 0x1FF#32).toNat = (idx / 512) % 512 := by
                simp only [BitVec.toNat_and, BitVec.toNat_ushiftRight, BitVec.toNat_ofNat, Nat.shiftRight_eq_div_pow]
                rw [Nat.mod_eq_of_lt (by omega)]
                have h511 : (511 : Nat) % 2 ^ 32 = 2 ^ 9 - 1 := by decide
                rw [h511, Nat.and_two_pow_sub_one_eq_mod]; omega
              have h3_eq : hw_n.ram c.hw.rootFrame 3 = c.hw.ram c.hw.rootFrame 3 := by
                have huc : userRootCount E = 3 := by simp [userRootCount, hp]
                exact hram_kn 3 (by omega)
              have hslot_eq : hw_n.ram c.hw.rootFrame (idx / 262144) = c.hw.ram c.hw.rootFrame (idx / 262144) := by
                rcases hne_pae hp with hne | hsame
                · exact hram_kn _ hne
                · by_cases heq : idx / 262144 = s.val
                  · rw [heq]; exact hsame
                  · exact hram_kn _ heq
              obtain ⟨_, _, hf3⟩ := hinv_c.pae_root_self hp
              have hpd_nr := hinv_c.pae_pd_not_root hp (idx / 262144) (by omega)
              simp only [rootFrame_flushTlb] at hf3 hpd_nr
              unfold walkNormalRootMem GenericHw.physMem; dsimp only
              rw [hpdpt3, hpd_idx, hpt_idx, h3_eq, hf3, hslot_eq, congrFun (hram_on _ hpd_nr) ((idx / 512) % 512)]
          ram_hi_zero := fun hp f j => by
            by_cases hf : f = c.hw.rootFrame
            · subst hf
              by_cases hj : j = s.val
              · subst hj; rcases hor_s with hsame | hz
                · rw [hsame]; exact hinv_c.ram_hi_zero hp _ _
                · rw [hz]; decide
              · rw [hram_kn j hj]; exact hinv_c.ram_hi_zero hp _ j
            · rw [congrFun (hram_on f hf) j]; exact hinv_c.ram_hi_zero hp f j
          pt_not_root := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            rw [hlf_eq, hrf_n]; exact hinv_c.pt_not_root idx hi (by rwa [hup_eq] at hp)
          pt_not_pd := fun idx k hi hp hpae hk => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            have hpc : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup_eq] at hp
            rw [hlf_eq, hrf_n]
            by_cases heq : k = s.val
            · subst heq; rcases hor_s with hsame | hz
              · rw [hsame]; exact hinv_c.pt_not_pd idx s.val hi hpc hpae hk
              · rw [hz]; change leafPtFrame c.hw idx ≠ 0#64; exact hinv_c.pt_ne_null idx hi hpc
            · rw [hram_kn k heq]; exact hinv_c.pt_not_pd idx k hi hpc hpae hk
          pt_not_zero := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            rw [hlf_eq, hzf_n]; exact hinv_c.pt_not_zero idx hi (by rwa [hup_eq] at hp)
          pt_not_shared := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            rw [his_n, hlf_eq]; exact hinv_c.pt_not_shared idx hi (by rwa [hup_eq] at hp)
          pt_not_data := fun idx j hi hj hpi hpj => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpi hpj ⊢
            obtain ⟨hup_i, hlf_i, _, _⟩ := hupde_n idx hi hpi
            obtain ⟨hup_j, hlf_j, _, _⟩ := hupde_n j hj hpj
            have hpic : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup_i] at hpi
            have hpjc : EntryModel.isPresent (userPde c.hw j) = true := by rwa [hup_j] at hpj
            have hnr_j : leafPtFrame c.hw j ≠ c.hw.rootFrame := hinv_c.pt_not_root j hj hpjc
            rw [hlf_i, hlf_j, congrFun (hram_on _ hnr_j) _]
            exact hinv_c.pt_not_data idx j hi hj hpic hpjc
          pt_unique := fun idx j hi hj hne hpi hpj => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hpi hpj ⊢
            obtain ⟨hup_i, hlf_i, _, _⟩ := hupde_n idx hi hpi
            obtain ⟨hup_j, hlf_j, _, _⟩ := hupde_n j hj hpj
            rw [hlf_i, hlf_j]
            exact hinv_c.pt_unique idx j hi hj hne (by rwa [hup_i] at hpi) (by rwa [hup_j] at hpj)
          refs_lt_max := fun f => Nat.lt_of_le_of_lt (hrefs_le f) (hinv_c.refs_lt_max f)
          root_not_zero := by simp only [rootFrame_flushTlb]; rw [hrf_n, hzf_n]; exact hinv_c.root_not_zero
          root_ne_null := by simp only [rootFrame_flushTlb]; rw [hrf_n]; exact hinv_c.root_ne_null
          pt_ne_null := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            rw [hlf_eq]; exact hinv_c.pt_ne_null idx hi (by rwa [hup_eq] at hp)
          root_not_shared := by simp only [rootFrame_flushTlb]; rw [his_n, hrf_n]; exact hinv_c.root_not_shared
          root_not_data := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb, rootFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            have hpc : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup_eq] at hp
            have hnr : leafPtFrame c.hw idx ≠ c.hw.rootFrame := hinv_c.pt_not_root idx hi hpc
            rw [hlf_eq, hrf_n, congrFun (hram_on _ hnr) _]
            exact hinv_c.root_not_data idx hi hpc
          legacy_root_self := fun hp => by
            have huc : userRootCount E = 768 := by simp [userRootCount, hp]
            simp only [rootFrame_flushTlb]; rw [hram_root_ge 768 (by omega), hrf_n]; exact hinv_c.legacy_root_self hp
          pae_root_self := fun hp => by
            have huc : userRootCount E = 3 := by simp [userRootCount, hp]
            simp only [rootFrame_flushTlb]; rw [hram_root_ge 3 (by omega), hrf_n]; exact hinv_c.pae_root_self hp
          pae_pd_not_root := fun hp k hk => by
            simp only [rootFrame_flushTlb]; rw [hrf_n]
            by_cases heq : k = s.val
            · subst heq; rcases hor_s with hsame | hz
              · rw [hsame]; exact hinv_c.pae_pd_not_root hp s.val (by omega)
              · rw [hz]; change 0#64 ≠ c.hw.rootFrame; exact hinv_c.root_ne_null.symm
            · rw [hram_kn k heq]; exact hinv_c.pae_pd_not_root hp k hk
          pae_phys_bits := fun hp => by
            obtain ⟨h1, h2, h3⟩ := hinv_c.pae_phys_bits hp
            simp only [rootFrame_flushTlb] at h3 ⊢
            refine ⟨by rw [hmach_n]; exact h1, by rw [hmach_n]; exact h2, fun k hk => ?_⟩
            rw [hmach_n, hrf_n]
            by_cases heq : k = s.val
            · subst heq; rcases hor_s with hsame | hz
              · rw [hsame]; exact h3 s.val (by omega)
              · rw [hz]
                change 0#64 < 1#64 <<< c.hw.machine.caps.physical_bits.val
                have hlt64 : c.hw.machine.caps.physical_bits.val < 64 := by dsimp only [flushTlb] at h2; omega
                simp only [BitVec.lt_def, BitVec.toNat_ofNat, BitVec.toNat_shiftLeft]
                have hpow : 1 <<< c.hw.machine.caps.physical_bits.val = 2 ^ c.hw.machine.caps.physical_bits.val := by
                  simp [Nat.shiftLeft_eq]
                rw [hpow, Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hlt64)]
                exact Nat.two_pow_pos _
            · rw [hram_kn k heq]; exact h3 k hk
          cr4_pae_matches := by unfold GenericHw.paeEnabled; rw [hcr4_n]; exact hinv_c.cr4_pae_matches
          cr0_pg_on := by rw [hcr0_n]; exact hinv_c.cr0_pg_on
          tlb_coherent := fun _ _ _ _ h => by cases h
          kernel_not_root := by simp only [rootFrame_flushTlb]; rw [hkf_n, hrf_n]; exact hinv_c.kernel_not_root
          kernel_not_pt := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            rw [hkf_n, hlf_eq]; exact hinv_c.kernel_not_pt idx hi (by rwa [hup_eq] at hp)
          kernel_not_data := fun idx hi hp => by
            simp only [userPde_flushTlb, leafPtFrame_flushTlb] at hp ⊢
            obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hp
            have hpc : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup_eq] at hp
            have hnr : leafPtFrame c.hw idx ≠ c.hw.rootFrame := hinv_c.pt_not_root idx hi hpc
            rw [hkf_n, hlf_eq, congrFun (hram_on _ hnr) _]
            exact hinv_c.kernel_not_data idx hi hpc
          pae_pml4_mapped := fun hp => by
            have huc : userRootCount E = 3 := by simp [userRootCount, hp]
            simp only [rootFrame_flushTlb]; rw [hram_root_ge 5 (by omega)]; exact hinv_c.pae_pml4_mapped hp
          pae_pml4_disjoint := fun hp => by
            have huc : userRootCount E = 3 := by simp [userRootCount, hp]
            have hd := hinv_c.pae_pml4_disjoint hp
            simp only [rootFrame_flushTlb, userPde_flushTlb, leafPtFrame_flushTlb] at hd ⊢
            rw [hram_root_ge 5 (by omega), hrf_n, hzf_n, his_n, hkf_n]
            refine ⟨hd.1, hd.2.1, hd.2.2.1, hd.2.2.2.1, fun k hk hpk => ?_, ?_⟩
            · by_cases heq : k = s.val
              · subst heq; rcases hor_s with hsame | hz
                · rw [hsame] at hpk ⊢; exact hd.2.2.2.2.1 s.val (by omega) hpk
                · rw [hz] at hpk; simp [present64] at hpk
              · rw [hram_kn k heq] at hpk ⊢; exact hd.2.2.2.2.1 k hk hpk
            · intro idx hi hpp
              obtain ⟨hup_eq, hlf_eq, _, _⟩ := hupde_n idx hi hpp
              have hpc : EntryModel.isPresent (userPde c.hw idx) = true := by rwa [hup_eq] at hpp
              have hnr : leafPtFrame c.hw idx ≠ c.hw.rootFrame := hinv_c.pt_not_root idx hi hpc
              rw [hlf_eq, congrFun (hram_on _ hnr) _]
              exact hd.2.2.2.2.2 idx hi hpc
          pae_cr3_valid := fun hp => by
            have huc : userRootCount E = 3 := by simp [userRootCount, hp]
            have hv := hinv_c.pae_cr3_valid hp
            simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hv ⊢
            have hcr3f : hw_n.cr3Frame = c.hw.cr3Frame := by unfold GenericHw.cr3Frame; simp [hcr3_n]
            rw [hcr3f]
            refine ⟨by rw [hram_root_ge 6 (by omega)]; exact hv.1, ?_⟩
            rw [hefer_n]
            cases hl : c.hw.eferLma
            · simp only [hl, Bool.false_eq_true, ↓reduceIte] at hv ⊢
              rw [hkf_n]; exact hv.2
            · simp only [hl, ↓reduceIte] at hv ⊢
              have hne := hinv_c.cr3Frame_ne_root hp
              simp only [cr3Frame_flushTlb, rootFrame_flushTlb] at hne
              have hram_c := congrFun (hram_on _ hne) 0
              rw [hram_root_ge 5 (by omega), hram_c]; exact hv.2 }
      have htlb_next : TlbCoherentOnRoot hw_n :=
        tlbCoherentOnRoot_of_root_self_eq c.hw hw_n hinv_c htlb_c htlb_n hcr4_n hrf_n
          (fun k hk => hram_kn k (by omega))
      have hroots_next : ∀ k, s1.val ≤ k → k < userRootCount E →
          EntryModel.isPresent (hw_n.ram hw1.rootFrame k) = false ∨
          hw_n.refs (EntryModel.frameOf E (hw_n.ram hw1.rootFrame k)) > 1 := by
        intro k hk1 hk2
        have hkne : k ≠ s.val := by simp [s1] at hk1; omega
        rw [← hrf, hram_kn k hkne, hrf]
        rcases hroots_c k (by simp [s1] at hk1; omega) hk2 with hnp | hgt
        · exact Or.inl hnp
        · by_cases hpk : EntryModel.isPresent (c.hw.ram hw1.rootFrame k) = true
          · right
            have hneq_fr : EntryModel.isPresent (c.hw.ram c.hw.rootFrame s.val) = true →
                EntryModel.frameOf E (c.hw.ram hw1.rootFrame k) ≠
                EntryModel.frameOf E (c.hw.ram c.hw.rootFrame s.val) := by
              intro hps
              rw [hrf] at hps ⊢
              rw [hrem k (by simp [s1] at hk1; omega), hrem s.val (Nat.le_refl _), hram1, hroot1]
              rw [hrem k (by simp [s1] at hk1; omega), hram1, hroot1] at hpk
              rw [hrem s.val (Nat.le_refl _), hram1, hroot1] at hps
              rcases hroots s.val hs_uc with hnp0 | ⟨_, hdisj⟩
              · rw [hps] at hnp0; cases hnp0
              · exact hdisj k hk2 hkne hpk
            rw [hrefs_other _ hneq_fr]; exact hgt
          · left; cases h : EntryModel.isPresent (c.hw.ram hw1.rootFrame k) <;> simp_all
      rcases ih s1 { c with hw := hw_n } (by simp [s1]; omega) (by simp [s1]; omega)
          (hrf_n.trans hrf) (hzf_n.trans hzf) (his_n.trans his) (hsr_n.trans hsr) (hmach_n.trans hmach)
          (fun f hf => by rw [hram_on f (by rwa [hrf]), hram_o f hf])
          (fun k hk => by
            by_cases heq : k = s.val
            · rw [heq, ← hrf]; exact hnp_s
            · rw [← hrf, hram_kn k heq, hrf]; exact hdone k (by simp [s1] at hk; omega))
          (fun k hk => by rw [← hrf, hram_kn k (by simp [s1] at hk; omega), hrf]; exact hrem k (by simp [s1] at hk; omega))
          hroots_next hinv_n htlb_next
        with ⟨c_end, hloop_end, hrest⟩
      refine ⟨c_end, ?_, hrest⟩
      rw [arch_x86_core.paging.free_user_core_loop]
      rw [hnext, bind_ok]
      trans (do
        let i1 ← rootU + s
        let ctx1 ← arch_x86_core.paging.free_table EntryModel.inst (GenericHw.hardwareInst E) c i1 depthU
        arch_x86_core.paging.free_user_core_loop EntryModel.inst (GenericHw.hardwareInst E)
          { start := s1, «end» := ucU } ctx1 rootU depthU)
      · rfl
      · rw [hadd_slot, bind_ok, hft, bind_ok, hloop_end]
  have hinv1_nt : GenericInv { hw1 with tlb := fun _ => none } :=
    genericInv_of_fields_eq hw1 _ hinv1 rfl rfl rfl rfl rfl rfl rfl rfl (Or.inr rfl) hinv1.refs_lt_max
  rcases hloop ucU.val 0#usize ctx1 (by scalar_tac) (by scalar_tac)
      rfl rfl rfl rfl rfl (fun _ _ => rfl) (fun k hk => by scalar_tac) (fun _ _ => rfl)
      (fun k _ hk => by
        rw [hram1, hroot1, hrefs1]
        rcases hroots k hk with h | ⟨h1, _⟩
        · exact Or.inl h
        · exact Or.inr h1)
      hinv1_nt (tlbCoherentOnRoot_of_inv hw1 hinv1)
    with ⟨ctx2, hloop_eq, hrf2, hzf2, his2, hsr2, hram_o2, hnp_all, hinv2⟩
  let hw_fin : GenericHw E := { ctx2.hw with tlb := fun _ => none }
  have hinv_fin : GenericInv hw_fin := hinv2
  have hfree_core : arch_x86_core.paging.free_user_core EntryModel.inst (GenericHw.hardwareInst E) ctx1 =
      ok { ctx2 with hw := hw_fin } := by
    unfold arch_x86_core.paging.free_user_core arch_x86_core.live_paging.reload_cr3
    rw [EntryModel.is_pae_eq]
    cases hp : EntryModel.isPae (E := E)
    · have hepp : (EntryModel.inst (E := E)).epp = ok 1024#usize := by
        rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
      have hsub : (787200#usize - 786432#usize : Result Std.Usize) = ok 768#usize :=
        usize_sub_eq 787200#usize 786432#usize 768#usize (by scalar_tac) (by scalar_tac) (by scalar_tac)
      have hroot_eq : rootU = 786432#usize := by simp [rootU, hp]
      have huc_eq : ucU = 768#usize := by simp [ucU, hp]
      have hd_eq : depthU = 0#u32 := by simp [depthU, hp]
      rw [hroot_eq, huc_eq, hd_eq] at hloop_eq
      simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, hepp,
                 LegacyHardwareModel.root_base_legacy, LegacyHardwareModel.recursive_idx_legacy,
                 hsub, hloop_eq]
      simp [GenericHw.hardwareInst, GenericHw.x86Inst]; rfl
    · have hepp : (EntryModel.inst (E := E)).epp = ok 512#usize := by
        rw [EntryModel.epp_eq]; congr 1; apply UScalar.eq_of_val_eq; simp [EntryModel.epp, hp]
      have hsub : (787971#usize - 787968#usize : Result Std.Usize) = ok 3#usize :=
        usize_sub_eq 787971#usize 787968#usize 3#usize (by scalar_tac) (by scalar_tac) (by scalar_tac)
      have hroot_eq : rootU = 787968#usize := by simp [rootU, hp]
      have huc_eq : ucU = 3#usize := by simp [ucU, hp]
      have hd_eq : depthU = 1#u32 := by simp [depthU, hp]
      rw [hroot_eq, huc_eq, hd_eq] at hloop_eq
      simp only [↓reduceIte, Std.bind_ok, hepp,
                 HardwareModel.root_base_pae, HardwareModel.recursive_idx_pae,
                 hsub, hloop_eq]
      simp [GenericHw.hardwareInst, GenericHw.x86Inst]; rfl
  refine ⟨{ ctx2 with hw := hw_fin }, ?_, hinv_fin, ?_⟩
  · exact CoreRefinement.live_paging_free_user_pages_spec (GenericHw.hardwareInst E) EntryModel.inst
      ctx ctx1 { ctx2 with hw := hw_fin } () hw1 rfl hclean hclr hfree_core
  · have hzero_eq : hw_fin.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame := by
      change ctx2.hw.ram ctx.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame
      rw [← hzero1, hram_o2 hw1.zeroFrame hinv1.root_not_zero.symm, hram1, hzero1]
    unfold absGenericHw ArchAbiSpec.freeUserPages; congr 1
    · funext _ va; unfold absUserPage
      simp only [↓reduceIte]
      by_cases hv : va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432
      · simp only [hv, and_self, ↓reduceIte]
        have hnp_pde : EntryModel.isPresent (userPde hw_fin (va.toNat / 4096)) = false := by
          unfold userPde
          cases hp : EntryModel.isPae (E := E)
          · simp only [Bool.false_eq_true, ↓reduceIte]
            change EntryModel.isPresent (ctx2.hw.ram ctx2.hw.rootFrame (va.toNat / 4096 / 1024)) = false
            rw [hrf2]; exact hnp_all (va.toNat / 4096 / 1024) (by simp [userRootCount, hp]; omega)
          · simp only [↓reduceIte]
            have hnp64 : present64 (ctx2.hw.ram ctx2.hw.rootFrame (va.toNat / 4096 / 262144)) = false := by
              rw [hrf2]; exact hnp_all (va.toNat / 4096 / 262144) (by simp [userRootCount, hp]; omega)
            change EntryModel.isPresent (if present64 (ctx2.hw.ram ctx2.hw.rootFrame (va.toNat / 4096 / 262144)) = true
                    then _ else 0#64) = false
            rw [hnp64]; simp [EntryModel.isPresent]
        simp [hnp_pde]
      · simp [hv]
    · funext f
      change (if ctx2.hw.isShared f then ctx2.hw.ram f else ctx2.hw.ram ctx2.hw.zeroFrame) =
             (if ctx.hw.isShared f then ctx.hw.ram f else ctx.hw.ram ctx.hw.zeroFrame)
      rw [his2, his1, hzf2, hzero1]
      split_ifs with hf
      · rw [hram_o2 f (by intro heq; subst heq; rw [hroot1, hinv.root_not_shared] at hf; exact Bool.false_ne_true hf), hram1]
      · exact hzero_eq
    · exact hsr2.trans hsr1
    · change ctx2.hw.ram ctx2.hw.zeroFrame = ctx.hw.ram ctx.hw.zeroFrame
      rw [hzf2, hzero1]; exact hzero_eq

end ForkCleanRefinement
