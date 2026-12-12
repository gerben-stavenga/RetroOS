import RetroosPaging.Audit

/-!
# Metal architecture verification

This suite relates extracted paging and page-fault algorithms to
abstract machine, physical memory, CPU and frame-accounting models.

The headline statements in the trusted computing base specify the scope of
each result. In particular, the full-run isolation theorem assumes that
everything the ring-1 kernel does preserves the ring-3 invariant (Axiom 3b;
see [the ring-1 boundary](RetroosPaging/Ring1Boundary/)), the COW theorem
covers long mode from its modeled boot state, and the separate boot models
are not yet unified. Device DMA is not modeled at all.

## Headline dependencies

Lean computes the actual axiom dependencies below. A successful audit
does not discharge the remaining implementation assumptions.
-/

#print axioms RetroosPaging.TrustBase.retroos_ring3_isolation_full_run
#print axioms RetroosPaging.TrustBase.retroos_ring3_isolation_until_first_trap
#print axioms RetroosPaging.TrustBase.retroos_frame_conservation_unconditional
#print axioms RetroosPaging.TrustBase.retroos_teardown_zero_leak_unconditional
#print axioms RetroosPaging.TrustBase.retroos_cow_pf_resume_long64_from_boot
#print axioms RetroosPaging.TrustBase.metal_edit_range_reserve_zero
#print axioms RetroosPaging.TrustBase.metal_rearrange_alias_memmove_safe

/-!
## Consistency witness

The joint witness checks satisfiability of the stated assumptions, not
that the actual boot and trap code implements the witness.
-/

#print axioms RetroosPaging.TrustBase.all_axioms_satisfiable
