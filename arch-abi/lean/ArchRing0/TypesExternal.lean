-- Hand-written Lean 4 models for external Rust `core` types used by `ArchRing0`.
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

/-- Model of `core::num::niche_types::NonZeroU64Inner`. -/
@[rust_type "core::num::niche_types::NonZeroU64Inner"]
def core.num.niche_types.NonZeroU64Inner : Type := Unit

/-- Model of `core::num::nonzero::NonZero<T>` as the underlying value `T`
    (non-zero invariant enforced by `OwnedPage.new`). -/
@[rust_type "core::num::nonzero::NonZero"]
def core.num.nonzero.NonZero (T : Type _) (_Clause0_NonZeroInner : Type _) : Type := T

/-- Model of `core::sync::atomic::private::Align4<T>`. -/
@[rust_type "core::sync::atomic::private::Align4"]
def core.sync.atomic.private.Align4 (T : Type _) : Type := T

/-- Model of `core::sync::atomic::Atomic<T, A>` as its underlying value `T`. -/
@[rust_type "core::sync::atomic::Atomic"]
def core.sync.atomic.Atomic (T : Type _) (_A : Type _) : Type := T
