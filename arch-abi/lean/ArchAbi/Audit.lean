import ArchAbi.AuditLib
import ArchAbi.MappingProofs
import ArchAbi.Invariant

/-!
  RetroOS `arch-abi` Compile-Time Axiom Audit (`Audit.lean`)
  ==========================================================

  Runs `ArchAbi.AuditLib.runAudit` at `lake build` time. `arch-abi` is
  backend-agnostic and declares **zero** custom axioms: backend conformance
  assumptions belong in each backend's own `TrustBase` (e.g.
  `arch-metal/lean/Metal/TrustBase.lean`).
-/

open Lean ArchAbi.AuditLib

namespace ArchAbi.Audit

def config : Config where
  scanModules := [`ArchAbi.MappingProofs]
  headlines := []
  witnesses := [``ArchAbi.MappingProofs.mapping_contracts_satisfiable]

run_meta runAudit config

-- A tautology with a proof argument still cannot be a headline, even
-- when the premise name has never appeared in any audit configuration.
private def NewPremise (n : Nat) : Prop := n = 0
private theorem conditionalExample (n : Nat) (h : NewPremise n) : n = 0 := h

run_meta do
  let rejected ← try
    checkHeadline ``conditionalExample
    pure false
  catch _ => pure true
  unless rejected do throwError "The headline audit accepted a proof premise"

end ArchAbi.Audit
