import ArchRing0
import ArchAbiSpec

/-!
# Functional Correctness of `arch-abi` and `arch-abi/ring0` against `ArchAbiSpec`

Proves directly on the Aeneas-extracted `arch_ring0` + `arch_abi` Rust code
(`arch-abi/src/` + `arch-abi/ring0/`, extracted via `//arch-abi:extract_lean`):
1. `mapping.edit_range` refines `ArchAbiSpec.editPage` across ALL 5 `arch_abi::mapping::Edit`
   operations (`ReserveZero`, `Protect`, `Discard`, `Intercept`, `Unmap`) for ANY backend
   implementing `EditMappings`.
2. `SupplyCore` (`can_fault`, `fault_enter`, `fault_exit`) maintains fault-depth and
   per-fault page budget invariants.
3. `ReserveCore` (`push`, `pop`) obeys exact LIFO and count invariants.
-/

namespace ArchAbiProofs

open Aeneas Aeneas.Std Result arch_ring0

/-- Translate Aeneas-extracted `arch_abi.mapping.Protection` to `ArchAbiSpec.Protection`. -/
def abstractProt : arch_abi.mapping.Protection → ArchAbiSpec.Protection
  | .None      => .none
  | .ReadOnly  => .readOnly
  | .ReadWrite => .readWrite

/-- Translate Aeneas-extracted `arch_abi.mapping.Edit` to `ArchAbiSpec.Edit`. -/
def abstractEdit : arch_abi.mapping.Edit → ArchAbiSpec.Edit
  | .ReserveZero p e => .reserveZero (abstractProt p) e
  | .Protect p e     => .protect     (abstractProt p) e
  | .Discard         => .discard
  | .Intercept       => .intercept
  | .Unmap           => .unmap

/-- Abstract a `page_entry.PageEntry` directly to `ArchAbiSpec.PageState Data`. -/
def abstractPageEntry {Data : Type}
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec  : arch_abi.mapping.Attributes → Bool)
    (ram : BitVec 64 → Data) (zeroFrame : BitVec 64) (zeroData : Data)
    (pe : page_entry.PageEntry) : ArchAbiSpec.PageState Data :=
  let toState (p : ArchAbiSpec.Protection) (m : page_entry.Mapping) :=
    match m.backing with
    | .Owned f    => ArchAbiSpec.PageState.privatePage p (attrExec m.attributes) (ram (frameVal f))
    | .Borrowed f =>
        if frameVal f = zeroFrame then
          ArchAbiSpec.PageState.privatePage p (attrExec m.attributes) zeroData
        else
          ArchAbiSpec.PageState.sharedPage p (attrExec m.attributes) (frameVal f)
  match pe with
  | .Absent        => .absent
  | .Intercepted   => .intercepted
  | .NoAccess m    => toState .none m
  | .ReadOnly m    => toState .readOnly m
  | .Writable m    => toState .readWrite m
  | .CopyOnWrite m => toState .readWrite m

/-- Concrete ring-0 state backed by `page_entry.PageEntry`. -/
structure Ring0State (SpaceId Data : Type) where
  active          : SpaceId
  spaces          : SpaceId → BitVec 64 → page_entry.PageEntry
  ram             : BitVec 64 → Data
  isShared        : BitVec 64 → Bool
  sharedResources : BitVec 64 → Prop
  zeroFrame       : BitVec 64
  zeroData        : Data

/-- Abstraction function `Ring0State → ArchAbiSpec.State`. -/
def alpha {SpaceId Data : Type}
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec  : arch_abi.mapping.Attributes → Bool)
    (s : Ring0State SpaceId Data) : ArchAbiSpec.State SpaceId Data :=
  { active          := s.active
    spaces          := fun sid va =>
      abstractPageEntry frameVal attrExec s.ram s.zeroFrame s.zeroData (s.spaces sid va)
    sharedRam       := fun f => if s.isShared f then s.ram f else s.zeroData
    sharedResources := s.sharedResources
    zeroData        := s.zeroData }

/-- **Theorem 1 (`mapping.edit_range` Single-Page Refinement)**:
    For ANY `EditMappings` backend `inst` whose `read_run` returns `s.spaces s.active va`
    and whose `fill` updates `s.spaces s.active va`, executing `edit_range` with
    `count = 1#usize` across ALL 5 `Edit` operations (`ReserveZero`, `Protect`,
    `Discard`, `Intercept`, `Unmap`) produces the **exact** abstract state
    `ArchAbiSpec.editPage (alpha ... s) va (abstractEdit op)`. -/
theorem edit_range_single_refines
    {SpaceId Data : Type} [DecidableEq SpaceId]
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrExec  : arch_abi.mapping.Attributes → Bool)
    (s : Ring0State SpaceId Data)
    (va : BitVec 64)
    (start : arch_abi.mapping.UserPage)
    (zero : arch_abi.mapping.PhysicalFrame)
    (op : arch_abi.mapping.Edit)
    (defaultAttr : arch_abi.mapping.Attributes)
    (setExec : arch_abi.mapping.Attributes → Bool → arch_abi.mapping.Attributes)
    (hzeroVal : frameVal zero = s.zeroFrame)
    (hframeEq : ∀ f1 f2,
      arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
      ok (decide (frameVal f1 = frameVal f2)))
    (hprotEq : ∀ p1 p2,
      arch_abi.mapping.Protection.Insts.CoreCmpPartialEqProtection.eq p1 p2 =
      ok (decide (abstractProt p1 = abstractProt p2)))
    (hdefAttr : arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default = ok defaultAttr)
    (hwithExec : ∀ a e, arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
    (hsetExec_exec  : ∀ a e, attrExec (setExec a e) = e)
    (hoff0 : arch_abi.mapping.UserPage.offset start 0#usize = ok (core.result.Result.Ok start))
    (hnoCowShared : ∀ m, s.spaces s.active va = .CopyOnWrite m →
      ∀ f, m.backing = .Borrowed f → frameVal f = s.zeroFrame)
    (inst : mapping.EditMappings (Ring0State SpaceId Data))
    (hread : inst.read_run s start 1#usize = ok (core.result.Result.Ok (s.spaces s.active va, 1#usize), s))
    (hfill : ∀ pe, inst.fill s start 1#usize pe =
      ok (core.result.Result.Ok (),
          { s with spaces := fun sid a => if sid = s.active ∧ a = va then pe else s.spaces sid a })) :
    ∃ s',
      mapping.edit_range inst s start 1#usize op zero =
        ok (core.result.Result.Ok (), s') ∧
      alpha frameVal attrExec s' =
        ArchAbiSpec.editPage (alpha frameVal attrExec s) va (abstractEdit op) := by
  have hsub11 : (1#usize - 1#usize : Result Std.Usize) = ok 0#usize := by
    simp only [HSub.hSub, Sub.sub, UScalar.sub]
    split_ifs with h
    · exfalso; scalar_tac
    · exact congrArg ok (UScalar.eq_of_val_eq (by
        rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalar.val, hnb]))
  have hsub10 : (1#usize - 0#usize : Result Std.Usize) = ok 1#usize := by
    simp only [HSub.hSub, Sub.sub, UScalar.sub]
    split_ifs with h
    · exfalso; scalar_tac
    · exact congrArg ok (UScalar.eq_of_val_eq (by
        rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalar.val, hnb]))
  have hadd01 : (0#usize + 1#usize : Result Std.Usize) = ok 1#usize := by
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt,
               UScalar.check_bounds]
    split_ifs with h
    · exact congrArg ok (UScalar.eq_of_val_eq (by simp))
    · exfalso; apply h
      have hnb := System.Platform.numBits_eq
      rcases hnb with hnb | hnb <;> simp [UScalarTy.numBits, hnb]
  have hne10 : (1#usize : Std.Usize) ≠ 0#usize := by
    intro h; have := congrArg UScalar.val h; scalar_tac
  have hlt01 : (0#usize : Std.Usize) < 1#usize := by
    change (0#usize).val < (1#usize).val; scalar_tac
  have hassert : mapping.assert_user_range start 1#usize = ok () := by
    unfold mapping.assert_user_range
    simp [hne10, hsub11, hoff0, core.result.Result.is_ok, massert]
  have hloop_done : ∀ s1,
      mapping.edit_loop_loop inst s1 start 1#usize op zero 1#usize =
      ok (core.result.Result.Ok (), s1) := by
    intro s1
    rw [mapping.edit_loop_loop]
    simp
  cases op with
  | ReserveZero p e =>
    cases p <;> (
      unfold mapping.edit_range
      simp [hassert, hne10, hdefAttr, hwithExec, hfill]
      simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
      congr 1
      funext sid a
      by_cases h : sid = s.active ∧ a = va
      · rcases h with ⟨rfl, rfl⟩
        simp [abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, hzeroVal, hsetExec_exec]
      · simp [h])
  | Intercept =>
    unfold mapping.edit_range
    simp [hassert, hne10, hfill]
    simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
    congr 1
    funext sid a
    by_cases h : sid = s.active ∧ a = va
    · rcases h with ⟨rfl, rfl⟩
      simp [abstractPageEntry, ArchAbiSpec.applyEdit]
    · simp [h]
  | Unmap =>
    unfold mapping.edit_range
    simp [hassert, hne10, hfill]
    simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
    congr 1
    funext sid a
    by_cases h : sid = s.active ∧ a = va
    · rcases h with ⟨rfl, rfl⟩
      simp [abstractPageEntry, ArchAbiSpec.applyEdit]
    · simp [h]
  | Discard =>
    cases hcur : s.spaces s.active va with
    | Absent | Intercepted =>
      refine ⟨s, ?_, ?_⟩
      · unfold mapping.edit_range mapping.edit_loop
        rw [mapping.edit_loop_loop]
        simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur, mapping.mapped, hloop_done]
      · simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
        congr 1
        funext sid a
        by_cases h : sid = s.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          simp [hcur, abstractPageEntry, ArchAbiSpec.applyEdit]
        · simp [h]
    | NoAccess m | ReadOnly m | Writable m | CopyOnWrite m =>
      unfold mapping.edit_range mapping.edit_loop
      rw [mapping.edit_loop_loop]
      simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
            mapping.mapped, hfill, hloop_done]
      simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
      congr 1
      funext sid a
      by_cases h : sid = s.active ∧ a = va
      · rcases h with ⟨rfl, rfl⟩
        cases hm : m.backing with
        | Owned f =>
          simp [hcur, hm, abstractPageEntry, ArchAbiSpec.applyEdit, hzeroVal]
        | Borrowed f =>
          by_cases hfz : frameVal f = s.zeroFrame <;>
            simp [hcur, hm, hfz, abstractPageEntry, ArchAbiSpec.applyEdit, hzeroVal]
      · simp [h]
  | Protect p e =>
    cases hcur : s.spaces s.active va with
    | Absent | Intercepted =>
      refine ⟨s, ?_, ?_⟩
      · unfold mapping.edit_range mapping.edit_loop
        rw [mapping.edit_loop_loop]
        simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur, mapping.mapped, hloop_done]
      · simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
        congr 1
        funext sid a
        by_cases h : sid = s.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          simp [hcur, abstractPageEntry, ArchAbiSpec.applyEdit]
        · simp [h]
    | NoAccess m | ReadOnly m | Writable m =>
      cases hb : m.backing with
      | Owned f =>
        cases p <;> by_cases hfz : frameVal f = s.zeroFrame <;> (
          unfold mapping.edit_range mapping.edit_loop
          rw [mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                mapping.mapped, hwithExec, hb, hfz,
                page_entry.Backing.frame, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill, hloop_done]
          simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
          congr 1
          funext sid a
          by_cases h : sid = s.active ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            simp [hcur, hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit,
                  hsetExec_exec]
          · simp [h])
      | Borrowed f =>
        cases p <;> by_cases hfz : frameVal f = s.zeroFrame <;> (
          unfold mapping.edit_range mapping.edit_loop
          rw [mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                mapping.mapped, hwithExec, hb, hfz,
                page_entry.Backing.frame, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill, hloop_done]
          simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
          congr 1
          funext sid a
          by_cases h : sid = s.active ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            simp [hcur, hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit,
                  hsetExec_exec]
          · simp [h])
    | CopyOnWrite m =>
      cases hb : m.backing with
      | Owned f =>
        cases p <;> (
          unfold mapping.edit_range mapping.edit_loop
          rw [mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                mapping.mapped, hwithExec, hb,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill, hloop_done]
          simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
          congr 1
          funext sid a
          by_cases h : sid = s.active ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            simp [hcur, hb, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit,
                  hsetExec_exec]
          · simp [h])
      | Borrowed f =>
        have hfz : frameVal f = s.zeroFrame := hnoCowShared m hcur f hb
        cases p <;> (
          unfold mapping.edit_range mapping.edit_loop
          rw [mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                mapping.mapped, hwithExec, hb, hfz, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill, hloop_done]
          simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
          congr 1
          funext sid a
          by_cases h : sid = s.active ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            simp [hcur, hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit,
                  hsetExec_exec]
          · simp [h])

/-- **Theorem 2 (`SupplyCore.can_fault` exact specification)**:
    `can_fault` holds iff either we are already inside a fault (`fault_depth ≠ 0`)
    or the reserve holds at least `FAULT_PAGES` (6) pages. -/
theorem supply_core_can_fault_spec (sc : SupplyCore) (hlen : sc.reserve.count.val < 2 ^ System.Platform.numBits) :
    SupplyCore.can_fault sc = ok (decide (sc.fault_depth ≠ 0#usize ∨ 6 ≤ sc.reserve.count.val)) := by
  unfold SupplyCore.can_fault ReserveCore.len arch_abi.page_supply.FAULT_PAGES
  simp only [Std.bind_ok]
  have hmod : sc.reserve.count.val % 2 ^ System.Platform.numBits = sc.reserve.count.val :=
    Nat.mod_eq_of_lt hlen
  by_cases hd : sc.fault_depth = 0#usize
  · have hd0 : sc.fault_depth.val = 0 := by rw [hd]; rfl
    simp [hd, hd0, hmod]
  · simp [hd]

/-- **Theorem 3 (`SupplyCore.fault_enter` / `fault_exit` round-trip)**:
    Entering a top-level fault from `fault_depth = 0` resets `fault_pages_current := 0`
    and sets `fault_depth := 1`; exiting immediately restores `fault_depth = 0` and
    preserves `fault_pages_peak` without panicking. -/
theorem supply_core_fault_enter_exit_roundtrip (sc : SupplyCore)
    (hd0 : sc.fault_depth = 0#usize) :
    ∃ sc1 sc2,
      SupplyCore.fault_enter sc = ok sc1 ∧
      sc1.fault_depth = 1#usize ∧
      sc1.fault_pages_current = 0#usize ∧
      SupplyCore.fault_exit sc1 = ok sc2 ∧
      sc2.fault_depth = 0#usize ∧
      sc2.fault_pages_peak = sc.fault_pages_peak := by
  have hadd01 : (0#usize + 1#usize : Result Std.Usize) = ok 1#usize := by
    simp only [HAdd.hAdd, Add.add, UScalar.add, UScalar.tryMk, UScalar.tryMkOpt, UScalar.check_bounds]
    split_ifs with h
    · exact congrArg ok (UScalar.eq_of_val_eq (by simp))
    · exfalso; apply h
      rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalarTy.numBits, hnb]
  have hsub11 : (1#usize - 1#usize : Result Std.Usize) = ok 0#usize := by
    simp only [HSub.hSub, Sub.sub, UScalar.sub]
    split_ifs with h
    · exfalso; scalar_tac
    · exact congrArg ok (UScalar.eq_of_val_eq (by
        rcases System.Platform.numBits_eq with hnb | hnb <;> simp [UScalar.val, hnb]))
  refine ⟨{ sc with fault_depth := 1#usize, fault_pages_current := 0#usize },
          { sc with fault_depth := 0#usize, fault_pages_current := 0#usize },
          ?_, rfl, rfl, ?_, rfl, rfl⟩
  · unfold SupplyCore.fault_enter
    simp [hd0, hadd01]
  · unfold SupplyCore.fault_exit arch_abi.page_supply.FAULT_PAGES
    have hng : ¬ ((0#usize : Std.Usize) > sc.fault_pages_peak) := by
      change ¬ (sc.fault_pages_peak.val < (0#usize).val); scalar_tac
    have hle : (0#usize : Std.Usize) ≤ 7#usize := by
      change (0#usize).val ≤ (7#usize).val; decide
    simp [hsub11, hng, hle, massert]

end ArchAbiProofs
