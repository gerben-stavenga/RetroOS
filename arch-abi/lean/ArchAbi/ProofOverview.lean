import ArchAbi.Audit

/-!
# Architecture ABI verification

The abstract specification defines the contract exposed to the kernel.
The invariants and refinement modules prove properties of that contract,
while the mapping and page-supply modules reason about Rust translated by
Charon and Aeneas.

`arch-abi` is backend-agnostic and introduces **zero** custom axioms: it states
the backend conformance contracts (`EditConformsBody`, `RearrangeConformsBody`),
while each backend (`arch-metal`, `arch-interp`) proves or records its own
conformance in its own `TrustBase`.

## Model-level theorems (zero custom axioms)

The following output comes directly from Lean's axiom collector, not from
a manually maintained list.
-/

#print axioms ArchAbi.MappingProofs.edit_range_reserve_zero_spec
#print axioms ArchAbi.MappingProofs.rearrange_alias_total_spec

/-!
## Contract satisfiability witness

The witness shows that the backend conformance contracts can be satisfied
simultaneously using only standard Lean axioms.
-/

#print axioms ArchAbi.MappingProofs.mapping_contracts_satisfiable
