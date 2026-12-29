-- Hand-written Lean 4 models for external Rust `core::*` functions and `OwnedPage`/`PageInput`
-- constructors used by `ArchRing0`.
module
public import Aeneas
public import ArchRing0.Types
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

open arch_ring0

@[rust_fun "core::cmp::impls::{core::cmp::PartialEq<bool, bool>}::ne"]
def Bool.Insts.CoreCmpPartialEqBool.ne (a b : Bool) : Result Bool :=
  ok (a != b)

@[rust_fun "core::mem::size_of"]
axiom core.mem.size_of (T : Type _) : Result Std.Usize

@[rust_fun "core::mem::align_of"]
axiom core.mem.align_of (T : Type _) : Result Std.Usize

@[rust_fun "core::bool::{bool}::then_some"]
def core.bool.Bool.then_some {T : Type _} (b : Bool) (t : T) : Result (Option T) :=
  ok (if b then some t else none)

@[rust_fun "core::option::{core::option::Option<@T>}::map_or"]
def core.option.Option.map_or {T U F : Type _}
    (FnOnceInst : core.ops.function.FnOnce F T U)
    (o : Option T) (default : U) (f : F) : Result U :=
  match o with
  | none => ok default
  | some x => FnOnceInst.call_once f x

@[rust_fun "core::result::{core::result::Result<@T, @E>}::ok"]
def core.result.Result.ok {T E : Type _} (r : core.result.Result T E) : Result (Option T) :=
  match r with
  | .Ok v => Aeneas.Std.Result.ok (some v)
  | .Err _ => Aeneas.Std.Result.ok none

@[rust_fun "core::convert::num::{core::convert::TryFrom<usize, u64>}::try_from"]
def Usize.Insts.CoreConvertTryFromU64TryFromIntError.try_from (v : Std.U64) :
    Result (core.result.Result Std.Usize core.num.error.TryFromIntError) :=
  if v.val ≤ UScalar.max UScalarTy.Usize then
    ok (core.result.Result.Ok (UScalar.cast .Usize v))
  else
    ok (core.result.Result.Err ())

@[rust_fun "core::sync::atomic::{core::sync::atomic::Atomic<u32, core::sync::atomic::private::Align4<u32>>}::load"]
def core.sync.atomic.AtomicU32Align4U32.load
    (x : core.sync.atomic.Atomic Std.U32 (core.sync.atomic.private.Align4 Std.U32))
    (_ord : core.sync.atomic.Ordering) : Result Std.U32 :=
  ok x

@[rust_fun "arch_abi::page_supply::{arch_abi::page_supply::FrameOwnership}::retain"]
def arch_abi.page_supply.FrameOwnership.retain
    (_self : arch_abi.page_supply.FrameOwnership) (_frame : Std.U64) : Result Bool :=
  ok false

@[rust_fun "arch_abi::page_supply::{arch_abi::page_supply::FrameOwnership}::release_unless_unique"]
def arch_abi.page_supply.FrameOwnership.release_unless_unique
    (_self : arch_abi.page_supply.FrameOwnership) (_frame : Std.U64) : Result Bool :=
  ok false

@[rust_fun "core::mem::take"]
def core.mem.take {T : Type _} (defaultDefaultInst : core.default.Default T) (x : T) :
    Result (T × T) := do
  let d ← defaultDefaultInst.default
  ok (x, d)

@[rust_fun "core::ops::range::{core::ops::range::Range<@Idx>}::contains"]
def core.ops.range.Range.contains
    {Idx : Type _} {U : Type _}
    (_cmpPartialOrdInst : core.cmp.PartialOrd Idx Idx)
    (cmpPartialOrdInst1 : core.cmp.PartialOrd Idx U)
    (cmpPartialOrdInst2 : core.cmp.PartialOrd U Idx)
    (r : core.ops.range.Range Idx) (item : U) : Result Bool := do
  let b1 ← cmpPartialOrdInst1.le r.start item
  if b1 then cmpPartialOrdInst2.lt item r.end else ok false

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
