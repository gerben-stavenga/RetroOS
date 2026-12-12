import ArchAbi.AuditLib
import ArchAbi.MappingProofs
import ArchAbi.Invariant

/-!
  RetroOS `arch-abi` Compile-Time Axiom Audit (`Audit.lean`)
  ==========================================================

  Runs `ArchAbi.AuditLib.runAudit` at `lake build` time. `arch-abi` is
  backend-agnostic and declares **zero** custom axioms: backend conformance
  assumptions belong in each backend's own `TrustBase` (e.g.
  `arch-metal/lean/RetroosPaging/TrustBase.lean`).
-/

open Lean ArchAbi.AuditLib

namespace ArchAbi.Audit

def config : Config where
  scanModules := [`ArchAbi.MappingProofs]
  headlines := []
  witnesses := [``ArchAbi.MappingProofs.mapping_contracts_satisfiable]
  deniedInHypotheses :=
    [``ArchAbi.Invariant.ValidState,
     ``ArchAbi.MappingProofs.EditConformsBody,
     ``ArchAbi.MappingProofs.RearrangeConformsBody]

run_meta runAudit config

end ArchAbi.Audit
