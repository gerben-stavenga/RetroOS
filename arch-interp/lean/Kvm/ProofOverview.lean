import Kvm.Audit

/-!
# Hosted KVM architecture verification

Hosted KVM runs the shared `arch-x86` Ring-0 supervisor inside a KVM guest with
only the 279-line mailbox proxy (`arch-interp/supervisor/vm.rs`) in Ring 1.
Full-run isolation requires functional boot, hardware refinement and mailbox proxy preservation
for the same shared x86 dispatcher. These are explicit proof premises.
The consistency witness covers functional boot alone.

## Dependencies and explicit premises
-/

#check Kvm.TrustBase.kvm_ring3_isolation_full_run
#print axioms Kvm.TrustBase.kvm_ring3_isolation_full_run
#print axioms Kvm.TrustBase.kvm_ring3_isolation_until_first_trap

/-!
## Consistency witness
-/

#print axioms Kvm.TrustBase.kvm_boot_inhabited
