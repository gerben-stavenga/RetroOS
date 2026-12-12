import Kvm.Audit

/-!
# Hosted KVM architecture verification

Hosted KVM runs the shared `arch-x86` Ring-0 supervisor inside a KVM guest with
only the 279-line mailbox proxy (`arch-interp/supervisor/vm.rs`) in Ring 1.
It inherits Axiom 3a (`X86.TrustBase.x86_ring0_resume_conforms`) directly from
`X86` without depending on `Metal`.

## Headline dependencies
-/

#print axioms Kvm.TrustBase.kvm_ring3_isolation_full_run
#print axioms Kvm.TrustBase.kvm_ring3_isolation_until_first_trap

/-!
## Consistency witness
-/

#print axioms Kvm.TrustBase.kvm_axioms_satisfiable
