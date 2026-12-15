import Metal.Audit

/-!
# Metal architecture verification

This suite relates extracted paging and page-fault algorithms to
abstract machine, physical memory, CPU and frame-accounting models.

Full-run isolation requires hardware refinement and ring-1 preservation
for the same dispatcher. See [the ring-1 boundary](Metal/Ring1Boundary/).
The COW theorem covers long mode from its modeled boot state. The boot
models remain separate and device DMA is outside the model.

## Dependencies and explicit premises

The theorem type lists the unproved contracts. Lean prints the separate
axiom dependencies below.
-/

#check Metal.TrustBase.retroos_ring3_isolation_full_run
#print axioms Metal.TrustBase.retroos_ring3_isolation_full_run
#print axioms Metal.TrustBase.retroos_ring3_isolation_until_first_trap
#print axioms Metal.TrustBase.retroos_frame_conservation_unconditional
#print axioms Metal.TrustBase.retroos_teardown_zero_leak_unconditional
#print axioms Metal.TrustBase.retroos_cow_pf_resume_long64_from_boot

/-!
## Consistency witness

The joint witness covers the boot assumptions. The full-run hardware and
handler premises remain open.
-/

#print axioms Metal.TrustBase.all_axioms_satisfiable
