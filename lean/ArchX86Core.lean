-- Umbrella module re-exporting split Aeneas output for `arch_x86_core`
-- (with `arch_abi` and `arch_ring0` transparently included and external `core::*`
-- primitives defined in `ArchX86Core/TypesExternal.lean` and `ArchX86Core/FunsExternal.lean`).
module
public import ArchX86Core.Types
public import ArchX86Core.Funs
