-- Hand-written Lean 4 models for the 3 external Rust `core` types used by `ArchX86Core`.
module
public import Aeneas
@[expose] public section
open Aeneas Aeneas.Std Result ControlFlow Error
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

/-- Model of `core::array::iter::IntoIter<T, N>` as the remaining elements list. -/
@[rust_type "core::array::iter::IntoIter"]
def core.array.iter.IntoIter (T : Type _) (_N : Std.Usize) : Type := List T

/-- Model of `core::num::niche_types::NonZeroU64Inner`. -/
@[rust_type "core::num::niche_types::NonZeroU64Inner"]
def core.num.niche_types.NonZeroU64Inner : Type := Unit

/-- Model of `core::num::nonzero::NonZero<T>` as the underlying value `T`
    (non-zero invariant enforced by `OwnedPage.new`). -/
@[rust_type "core::num::nonzero::NonZero"]
def core.num.nonzero.NonZero (T : Type _) (_Clause0_NonZeroInner : Type _) : Type := T
