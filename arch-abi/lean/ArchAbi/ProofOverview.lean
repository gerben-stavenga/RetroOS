import ArchAbi.Audit

/-!
# Architecture ABI verification

The abstract specification defines the contract exposed to the kernel.
The invariants and refinement modules prove properties of that contract,
while the mapping and page-supply modules reason about Rust translated by
Charon and Aeneas. The trusted computing base identifies the unproved
backend conformance assumptions.

## Headline dependencies

The following output comes directly from Lean's axiom collector, not from
a manually maintained list. Standard Lean and native evaluation axioms
are distinguished from architecture assumptions by the audit.
-/

#print axioms ArchAbi.TrustBase.real_edit_range_reserve_zero
#print axioms ArchAbi.TrustBase.real_rearrange_alias_memmove_safe

/-!
## Consistency witness

The witness shows that the stated assumptions can be satisfied
simultaneously; it does not establish conformance of the actual Rust backend.
-/

#print axioms ArchAbi.TrustBase.archAbi_trustbase_axioms_satisfiable
