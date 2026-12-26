-- Hand-written Lean 4 models for external Rust `core::*` functions and `OwnedPage`/`PageInput`
-- constructors used by `ArchX86Core`. Only the two genuine Rust/hardware layout primitives
-- (`core.mem.size_of` and `hardware.address_of`) remain opaque; neither is used by any
-- paging or ABI refinement theorem.
module
public import Aeneas
public import ArchX86Core.Types
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

set_option maxHeartbeats 1000000
set_option maxRecDepth 2048

open arch_x86_core

@[rust_fun
  "core::array::iter::{core::iter::traits::collect::IntoIterator<[@T; @N], @T, core::array::iter::IntoIter<@T, @N>>}::into_iter"]
def Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter
    {T : Type _} {N : Std.Usize} (a : Array T N) :
    Result (core.array.iter.IntoIter T N) :=
  ok a.val

@[rust_fun
  "core::array::iter::{core::iter::traits::iterator::Iterator<core::array::iter::IntoIter<@T, @N>, @T>}::next"]
def core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next
    {T : Type _} {N : Std.Usize} (it : core.array.iter.IntoIter T N) :
    Result ((Option T) × (core.array.iter.IntoIter T N)) :=
  match it with
  | [] => ok (none, [])
  | x :: xs => ok (some x, xs)

@[rust_fun "core::cmp::impls::{core::cmp::PartialEq<bool, bool>}::ne"]
def Bool.Insts.CoreCmpPartialEqBool.ne (a b : Bool) : Result Bool :=
  ok (a != b)

@[rust_fun "core::fmt::num::{core::fmt::LowerHex<u32>}::fmt"]
def U32.Insts.CoreFmtLowerHex.fmt (_v : Std.U32) (f : core.fmt.Formatter) :
    Result ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter) :=
  ok (core.result.Result.Ok (), f)

@[rust_fun "core::fmt::num::{core::fmt::LowerHex<u64>}::fmt"]
def U64.Insts.CoreFmtLowerHex.fmt (_v : Std.U64) (f : core.fmt.Formatter) :
    Result ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter) :=
  ok (core.result.Result.Ok (), f)

/-- Rust layout primitive `core::mem::size_of<T>()`. -/
@[rust_fun "core::mem::size_of"]
axiom core.mem.size_of (T : Type _) : Result Std.Usize

@[rust_fun "core::mem::take"]
def core.mem.take {T : Type _} (defaultDefaultInst : core.default.Default T) (x : T) :
    Result (T × T) := do
  let d ← defaultDefaultInst.default
  ok (x, d)

@[rust_fun
  "core::ops::function::impls::{core::ops::function::FnOnce<&'0 @F, @A, @Clause0_Clause0_Clause0_Output>}::call_once"]
def Shared0F.Insts.CoreOpsFunctionFnOnce.call_once
    {A : Type _} {F : Type _} {Clause0_Clause0_Clause0_Output : Type _}
    (FnInst : core.ops.function.Fn F A Clause0_Clause0_Clause0_Output)
    (f : F) (a : A) : Result Clause0_Clause0_Clause0_Output :=
  FnInst.call f a

@[rust_fun
  "core::ops::function::impls::{core::ops::function::FnMut<&'0 @F, @A, @Clause0_Clause0_Clause0_Output>}::call_mut"]
def Shared0F.Insts.CoreOpsFunctionFnMut.call_mut
    {A : Type _} {F : Type _} {Clause0_Clause0_Clause0_Output : Type _}
    (FnInst : core.ops.function.Fn F A Clause0_Clause0_Clause0_Output)
    (f : F) (a : A) : Result (Clause0_Clause0_Clause0_Output × F) := do
  let r ← FnInst.call f a
  ok (r, f)

@[rust_fun
  "core::ops::function::impls::{core::ops::function::Fn<&'0 @F, @A, @Clause0_Clause0_Clause0_Output>}::call"]
def Shared0F.Insts.CoreOpsFunctionFn.call
    {A : Type _} {F : Type _} {Clause0_Clause0_Clause0_Output : Type _}
    (FnInst : core.ops.function.Fn F A Clause0_Clause0_Clause0_Output)
    (f : F) (a : A) : Result Clause0_Clause0_Clause0_Output :=
  FnInst.call f a

@[rust_fun "core::ops::range::{core::ops::range::Range<@Idx>}::contains"]
def core.ops.range.Range.contains
    {Idx : Type _} {U : Type _}
    (_cmpPartialOrdInst : core.cmp.PartialOrd Idx Idx)
    (cmpPartialOrdInst1 : core.cmp.PartialOrd Idx U)
    (cmpPartialOrdInst2 : core.cmp.PartialOrd U Idx)
    (r : core.ops.range.Range Idx) (item : U) : Result Bool := do
  let b1 ← cmpPartialOrdInst1.le r.start item
  if b1 then cmpPartialOrdInst2.lt item r.end else ok false

@[rust_fun
  "core::ops::range::{core::ops::range::RangeInclusive<@Idx>}::contains"]
def core.ops.range.RangeInclusive.contains
    {Idx : Type _} {U : Type _}
    (_cmpPartialOrdInst : core.cmp.PartialOrd Idx Idx)
    (cmpPartialOrdInst1 : core.cmp.PartialOrd Idx U)
    (cmpPartialOrdInst2 : core.cmp.PartialOrd U Idx)
    (r : core.ops.range.RangeInclusive Idx) (item : U) : Result Bool := do
  if r.exhausted then ok false
  else
    let b1 ← cmpPartialOrdInst1.le r.start item
    if b1 then cmpPartialOrdInst2.le item r.end else ok false

@[rust_fun "core::option::{core::option::Option<@T>}::filter"]
def core.option.Option.filter
    {T : Type _} {P : Type _}
    (opsfunctionFnOncePTupleSharedTBoolInst : core.ops.function.FnOnce P T Bool)
    (o : Option T) (p : P) : Result (Option T) :=
  match o with
  | none => ok none
  | some x => do
    let b ← opsfunctionFnOncePTupleSharedTBoolInst.call_once p x
    if b then ok (some x) else ok none

@[rust_fun
  "core::option::{core::ops::try_trait::Try<core::option::Option<@T>>}::branch"]
def core.option.Option.Insts.CoreOpsTry_traitTry.branch
    {T : Type _} (o : Option T) :
    Result (core.ops.control_flow.ControlFlow (Option Never) T) :=
  match o with
  | some v => ok (core.ops.control_flow.ControlFlow.Continue v)
  | none   => ok (core.ops.control_flow.ControlFlow.Break none)

@[rust_fun
  "core::option::{core::ops::try_trait::FromResidual<core::option::Option<@T>, core::option::Option<!>>}::from_residual"]
def core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual
    (T : Type _) (_ : Option Never) : Result (Option T) :=
  ok none

@[rust_fun "arch_abi::page_supply::{arch_abi::page_supply::OwnedPage}::new"]
def arch_abi.page_supply.OwnedPage.new (number : Std.U64) :
    Result arch_abi.page_supply.OwnedPage :=
  if number = 0#u64 then fail Error.panic else ok number

@[rust_fun "arch_abi::page_supply::{arch_abi::page_supply::OwnedPage}::number"]
def arch_abi.page_supply.OwnedPage.number (self : arch_abi.page_supply.OwnedPage) :
    Result Std.U64 :=
  ok self

@[rust_fun "arch_abi::page_supply::{arch_abi::page_supply::PageInput}::new"]
def arch_abi.page_supply.PageInput.new : Result arch_abi.page_supply.PageInput :=
  ok { pages := Array.repeat 64#usize 0#u64, count := 0#usize }

/-- Hardware virtual-address primitive `arch_x86_core::hardware::address_of(&T) -> u32`. -/
axiom hardware.address_of {T : Type _} : T → Result Std.U32
