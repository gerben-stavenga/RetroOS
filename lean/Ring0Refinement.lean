import ArchX86Core
import ArchAbiSpec

/-!
# Functional Correctness of Aeneas-Extracted `arch_x86_core.arch_ring0.mapping.edit_range`

Proves directly on the Aeneas-extracted `arch_x86_core.arch_ring0.mapping.edit_range`
(`arch-abi/ring0/mapping.rs`, transparently included inside `ArchX86Core.lean` — the
**exact** function called by `arch_x86_core`, with zero cross-crate axioms!) that for
any `EditMappings` backend maintaining `PageEntry` per `(SpaceId, UserPage)`, executing
`edit_range` on a single page across all 5 `arch_abi.mapping.Edit` operations
(`ReserveZero`, `Protect`, `Discard`, `Intercept`, `Unmap`) refines `ArchAbiSpec.editPage`!
-/

namespace Ring0Refinement

open Aeneas Aeneas.Std Result arch_x86_core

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

/-- Abstract a `arch_ring0.page_entry.PageEntry` directly to `ArchAbiSpec.PageState Data`. -/
def abstractPageEntry {Data : Type}
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrCache : arch_abi.mapping.Attributes → ArchAbiSpec.CacheMode)
    (attrExec  : arch_abi.mapping.Attributes → Bool)
    (ram : BitVec 64 → Data) (zeroFrame : BitVec 64) (zeroData : Data)
    (pe : arch_ring0.page_entry.PageEntry) : ArchAbiSpec.PageState Data :=
  let toState (p : ArchAbiSpec.Protection) (m : arch_ring0.page_entry.Mapping) :=
    match m.backing with
    | .Owned f    => ArchAbiSpec.PageState.privatePage p (attrExec m.attributes) (ram (frameVal f))
    | .Borrowed f =>
        if frameVal f = zeroFrame then
          ArchAbiSpec.PageState.privatePage p (attrExec m.attributes) zeroData
        else
          ArchAbiSpec.PageState.sharedPage p (attrExec m.attributes) (attrCache m.attributes) (frameVal f)
  match pe with
  | .Absent        => .absent
  | .Intercepted   => .intercepted
  | .NoAccess m    => toState .none m
  | .ReadOnly m    => toState .readOnly m
  | .Writable m    => toState .readWrite m
  | .CopyOnWrite m => toState .readWrite m

/-- Concrete ring-0 state backed by `arch_ring0.page_entry.PageEntry`. -/
structure Ring0State (SpaceId Data : Type) where
  active          : SpaceId
  spaces          : SpaceId → BitVec 64 → arch_ring0.page_entry.PageEntry
  ram             : BitVec 64 → Data
  isShared        : BitVec 64 → Bool
  sharedResources : BitVec 64 → Prop
  zeroFrame       : BitVec 64
  zeroData        : Data

/-- Abstraction function `Ring0State → ArchAbiSpec.State`. -/
def alpha {SpaceId Data : Type}
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrCache : arch_abi.mapping.Attributes → ArchAbiSpec.CacheMode)
    (attrExec  : arch_abi.mapping.Attributes → Bool)
    (s : Ring0State SpaceId Data) : ArchAbiSpec.State SpaceId Data :=
  { active          := s.active
    spaces          := fun sid va =>
      abstractPageEntry frameVal attrCache attrExec s.ram s.zeroFrame s.zeroData (s.spaces sid va)
    sharedRam       := fun f => if s.isShared f then s.ram f else s.zeroData
    sharedResources := s.sharedResources
    zeroData        := s.zeroData }

/-- **Theorem (`arch_ring0.mapping.edit_range` Single-Page Refinement)**:
    Directly on the Aeneas-extracted `arch_ring0.mapping.edit_range`, for ANY
    `EditMappings` backend `inst` whose `read_run` returns `s.spaces s.active va`
    and whose `fill` updates `s.spaces s.active va`, executing `edit_range` with
    `count = 1#usize` across ALL 5 `Edit` operations (`ReserveZero`, `Protect`,
    `Discard`, `Intercept`, `Unmap`) produces the **exact** abstract state
    `ArchAbiSpec.editPage (alpha ... s) va (abstractEdit op)`! -/
theorem edit_range_single_refines
    {SpaceId Data : Type} [DecidableEq SpaceId]
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrCache : arch_abi.mapping.Attributes → ArchAbiSpec.CacheMode)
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
    (hsetExec_cache : ∀ a e, attrCache (setExec a e) = attrCache a)
    (hoff0 : arch_abi.mapping.UserPage.offset start 0#usize = ok (core.result.Result.Ok start))
    -- Shared pages use Writable/ReadOnly/NoAccess, not CopyOnWrite
    (hnoCowShared : ∀ m, s.spaces s.active va = .CopyOnWrite m →
      ∀ f, m.backing = .Borrowed f → frameVal f = s.zeroFrame)
    (inst : arch_ring0.mapping.EditMappings (Ring0State SpaceId Data))
    (hread : inst.read_run s start 1#usize = ok (core.result.Result.Ok (s.spaces s.active va, 1#usize), s))
    (hfill : ∀ pe, inst.fill s start 1#usize pe =
      ok (core.result.Result.Ok (),
          { s with spaces := fun sid a => if sid = s.active ∧ a = va then pe else s.spaces sid a })) :
    ∃ s',
      arch_ring0.mapping.edit_range inst s start 1#usize op zero =
        ok (core.result.Result.Ok (), s') ∧
      alpha frameVal attrCache attrExec s' =
        ArchAbiSpec.editPage (alpha frameVal attrCache attrExec s) va (abstractEdit op) := by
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
  have hassert : arch_ring0.mapping.assert_user_range start 1#usize = ok () := by
    unfold arch_ring0.mapping.assert_user_range
    simp [hne10, hsub11, hoff0, core.result.Result.is_ok, massert]
  have hloop_done : ∀ s1,
      arch_ring0.mapping.edit_loop_loop inst s1 start 1#usize op zero 1#usize =
      ok (core.result.Result.Ok (), s1) := by
    intro s1
    rw [arch_ring0.mapping.edit_loop_loop]
    simp
  cases op with
  | ReserveZero p e =>
    cases p <;> (
      unfold arch_ring0.mapping.edit_range
      simp [hassert, hne10, hdefAttr, hwithExec, hfill]
      simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
      congr 1
      funext sid a
      by_cases h : sid = s.active ∧ a = va
      · rcases h with ⟨rfl, rfl⟩
        simp [abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, hzeroVal, hsetExec_exec]
      · simp [h])
  | Intercept =>
    unfold arch_ring0.mapping.edit_range
    simp [hassert, hne10, hfill]
    simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
    congr 1
    funext sid a
    by_cases h : sid = s.active ∧ a = va
    · rcases h with ⟨rfl, rfl⟩
      simp [abstractPageEntry, ArchAbiSpec.applyEdit]
    · simp [h]
  | Unmap =>
    unfold arch_ring0.mapping.edit_range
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
      · unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
        rw [arch_ring0.mapping.edit_loop_loop]
        simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur, arch_ring0.mapping.mapped, hloop_done]
      · simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
        congr 1
        funext sid a
        by_cases h : sid = s.active ∧ a = va
        · rcases h with ⟨rfl, rfl⟩
          simp [hcur, abstractPageEntry, ArchAbiSpec.applyEdit]
        · simp [h]
    | NoAccess m | ReadOnly m | Writable m | CopyOnWrite m =>
      unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
      rw [arch_ring0.mapping.edit_loop_loop]
      simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
            arch_ring0.mapping.mapped, hfill, hloop_done]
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
      · unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
        rw [arch_ring0.mapping.edit_loop_loop]
        simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur, arch_ring0.mapping.mapped, hloop_done]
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
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb, hfz,
                arch_ring0.page_entry.Backing.frame, hframeEq, hzeroVal,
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
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb, hfz,
                arch_ring0.page_entry.Backing.frame, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill, hloop_done]
          simp only [alpha, ArchAbiSpec.editPage, abstractEdit]
          congr 1
          funext sid a
          by_cases h : sid = s.active ∧ a = va
          · rcases h with ⟨rfl, rfl⟩
            simp [hcur, hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit,
                  hsetExec_exec, hsetExec_cache]
          · simp [h])
    | CopyOnWrite m =>
      cases hb : m.backing with
      | Owned f =>
        cases p <;> (
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb,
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
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb, hfz, hframeEq, hzeroVal,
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

/-- **Theorem (`arch_ring0.mapping.edit_range` Single-Page Refinement for ANY Concrete Backend `S`)**:
    Generalizes `edit_range_single_refines` from `Ring0State` to ANY concrete supervisor state `S`
    (such as `arch_x86_core.core_state.Core (GenericHw E)`), preserving an arbitrary invariant `P : S → Prop`! -/
theorem edit_range_single_generic
    {S Data : Type}
    (P : S → Prop)
    (abs : S → ArchAbiSpec.State Unit Data)
    (frameVal  : arch_abi.mapping.PhysicalFrame → BitVec 64)
    (attrCache : arch_abi.mapping.Attributes → ArchAbiSpec.CacheMode)
    (attrExec  : arch_abi.mapping.Attributes → Bool)
    (ram : BitVec 64 → Data) (zeroFrame : BitVec 64)
    (s : S) (va : BitVec 64)
    (start : arch_abi.mapping.UserPage)
    (zero : arch_abi.mapping.PhysicalFrame)
    (op : arch_abi.mapping.Edit)
    (defaultAttr : arch_abi.mapping.Attributes)
    (setExec : arch_abi.mapping.Attributes → Bool → arch_abi.mapping.Attributes)
    (curPe : arch_ring0.page_entry.PageEntry)
    (hP : P s)
    (hzeroVal : frameVal zero = zeroFrame)
    (hcurAbs : (abs s).spaces () va =
      abstractPageEntry frameVal attrCache attrExec ram zeroFrame (abs s).zeroData curPe)
    (hframeEq : ∀ f1 f2,
      arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
      ok (decide (frameVal f1 = frameVal f2)))
    (hprotEq : ∀ p1 p2,
      arch_abi.mapping.Protection.Insts.CoreCmpPartialEqProtection.eq p1 p2 =
      ok (decide (abstractProt p1 = abstractProt p2)))
    (hdefAttr : arch_abi.mapping.Attributes.Insts.CoreDefaultDefault.default = ok defaultAttr)
    (hwithExec : ∀ a e, arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
    (hsetExec_exec  : ∀ a e, attrExec (setExec a e) = e)
    (hsetExec_cache : ∀ a e, attrCache (setExec a e) = attrCache a)
    (hoff0 : arch_abi.mapping.UserPage.offset start 0#usize = ok (core.result.Result.Ok start))
    (hnoCowShared : ∀ m, curPe = .CopyOnWrite m →
      ∀ f, m.backing = .Borrowed f → frameVal f = zeroFrame)
    (inst : arch_ring0.mapping.EditMappings S)
    (hread : inst.read_run s start 1#usize = ok (core.result.Result.Ok (curPe, 1#usize), s))
    (hfill : ∀ pe, ∃ s',
      inst.fill s start 1#usize pe = ok (core.result.Result.Ok (), s') ∧
      P s' ∧
      abs s' = { abs s with
        spaces := fun sid a =>
          if sid = () ∧ a = va then
            abstractPageEntry frameVal attrCache attrExec ram zeroFrame (abs s).zeroData pe
          else (abs s).spaces sid a }) :
    ∃ s',
      arch_ring0.mapping.edit_range inst s start 1#usize op zero =
        ok (core.result.Result.Ok (), s') ∧
      P s' ∧
      abs s' = ArchAbiSpec.editPage (abs s) va (abstractEdit op) := by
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
  have hassert : arch_ring0.mapping.assert_user_range start 1#usize = ok () := by
    unfold arch_ring0.mapping.assert_user_range
    simp [hne10, hsub11, hoff0, core.result.Result.is_ok, massert]
  have hloop_done : ∀ s1,
      arch_ring0.mapping.edit_loop_loop inst s1 start 1#usize op zero 1#usize =
      ok (core.result.Result.Ok (), s1) := by
    intro s1; rw [arch_ring0.mapping.edit_loop_loop]; simp
  have hact : (abs s).active = () := rfl
  have habs_eq : ∀ pe,
      abstractPageEntry frameVal attrCache attrExec ram zeroFrame (abs s).zeroData pe =
        ArchAbiSpec.applyEdit (abs s).zeroData (abstractEdit op) ((abs s).spaces () va) →
      { abs s with spaces := fun sid a =>
          if sid = () ∧ a = va then
            abstractPageEntry frameVal attrCache attrExec ram zeroFrame (abs s).zeroData pe
          else (abs s).spaces sid a } =
      ArchAbiSpec.editPage (abs s) va (abstractEdit op) := by
    intro pe hpe
    unfold ArchAbiSpec.editPage; dsimp only
    congr 1; funext sid a; cases sid
    by_cases h : a = va
    · subst h; simp [hact, hpe]
    · simp [hact, h]
  have hnoop : ∀ (hfix : ArchAbiSpec.applyEdit (abs s).zeroData (abstractEdit op) ((abs s).spaces () va) =
      (abs s).spaces () va),
      abs s = ArchAbiSpec.editPage (abs s) va (abstractEdit op) := by
    intro hfix
    unfold ArchAbiSpec.editPage
    generalize abs s = st at hfix ⊢
    rcases st with ⟨act, sp, sr, sh, zd⟩
    cases act
    congr 1; funext sid a; cases sid
    by_cases h : a = va
    · subst h; simp [hfix]
    · simp [h]
  let fillNext (pe : arch_ring0.page_entry.PageEntry) : S := Classical.choose (hfill pe)
  have hfill_eq : ∀ pe, inst.fill s start 1#usize pe = ok (core.result.Result.Ok (), fillNext pe) :=
    fun pe => (Classical.choose_spec (hfill pe)).1
  have hfill_P : ∀ pe, P (fillNext pe) :=
    fun pe => (Classical.choose_spec (hfill pe)).2.1
  have hfill_abs : ∀ pe, abs (fillNext pe) = { abs s with
      spaces := fun sid a =>
        if sid = () ∧ a = va then
          abstractPageEntry frameVal attrCache attrExec ram zeroFrame (abs s).zeroData pe
        else (abs s).spaces sid a } :=
    fun pe => (Classical.choose_spec (hfill pe)).2.2
  cases op with
  | ReserveZero p e =>
    cases p <;> (
      unfold arch_ring0.mapping.edit_range
      simp only [hassert, hne10, ↓reduceIte, hdefAttr, hwithExec, hfill_eq, Std.bind_ok]
      refine ⟨_, rfl, hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
      simp [abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit, hzeroVal, hsetExec_exec])
  | Intercept =>
    unfold arch_ring0.mapping.edit_range
    simp only [hassert, hne10, ↓reduceIte, hfill_eq, Std.bind_ok]
    refine ⟨_, rfl, hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
    simp [abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit]
  | Unmap =>
    unfold arch_ring0.mapping.edit_range
    simp only [hassert, hne10, ↓reduceIte, hfill_eq, Std.bind_ok]
    refine ⟨_, rfl, hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
    simp [abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit]
  | Discard =>
    cases hcur : curPe with
    | Absent | Intercepted =>
      refine ⟨s, ?_, hP, hnoop (by simp [hcurAbs, hcur, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit])⟩
      unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
      rw [arch_ring0.mapping.edit_loop_loop]
      simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur, arch_ring0.mapping.mapped, hloop_done]
    | NoAccess m | ReadOnly m | Writable m | CopyOnWrite m =>
      unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
      rw [arch_ring0.mapping.edit_loop_loop]
      simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
            arch_ring0.mapping.mapped, hfill_eq, hloop_done]
      refine ⟨hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
      rw [hcurAbs, hcur]
      cases hm : m.backing with
      | Owned f => simp [hm, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit, hzeroVal]
      | Borrowed f =>
        by_cases hfz : frameVal f = zeroFrame <;>
          simp [hm, hfz, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit, hzeroVal]
  | Protect p e =>
    cases hcur : curPe with
    | Absent | Intercepted =>
      refine ⟨s, ?_, hP, hnoop (by simp [hcurAbs, hcur, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit])⟩
      unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
      rw [arch_ring0.mapping.edit_loop_loop]
      simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur, arch_ring0.mapping.mapped, hloop_done]
    | NoAccess m | ReadOnly m | Writable m =>
      cases hb : m.backing with
      | Owned f =>
        cases p <;> by_cases hfz : frameVal f = zeroFrame <;> (
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb, hfz,
                arch_ring0.page_entry.Backing.frame, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill_eq, hloop_done]
          refine ⟨hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
          rw [hcurAbs, hcur]
          simp [hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit,
                hsetExec_exec])
      | Borrowed f =>
        cases p <;> by_cases hfz : frameVal f = zeroFrame <;> (
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb, hfz,
                arch_ring0.page_entry.Backing.frame, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill_eq, hloop_done]
          refine ⟨hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
          rw [hcurAbs, hcur]
          simp [hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit,
                hsetExec_exec, hsetExec_cache])
    | CopyOnWrite m =>
      cases hb : m.backing with
      | Owned f =>
        cases p <;> (
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill_eq, hloop_done]
          refine ⟨hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
          rw [hcurAbs, hcur]
          simp [hb, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit,
                hsetExec_exec])
      | Borrowed f =>
        have hfz : frameVal f = zeroFrame := hnoCowShared m hcur f hb
        cases p <;> (
          unfold arch_ring0.mapping.edit_range arch_ring0.mapping.edit_loop
          rw [arch_ring0.mapping.edit_loop_loop]
          simp [hassert, hne10, hlt01, hoff0, hsub10, hadd01, hread, hcur,
                arch_ring0.mapping.mapped, hwithExec, hb, hfz, hframeEq, hzeroVal,
                core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, hprotEq,
                abstractProt, hfill_eq, hloop_done]
          refine ⟨hfill_P _, (hfill_abs _).trans (habs_eq _ ?_)⟩
          rw [hcurAbs, hcur]
          simp [hb, hfz, abstractProt, abstractPageEntry, ArchAbiSpec.applyEdit, abstractEdit,
                hsetExec_exec])

end Ring0Refinement
