import ArchAbi.AuditLib
import ArchAbi.TrustBase
import ArchAbi.Invariant

/-!
  RetroOS `arch-abi` Compile-Time Axiom Audit (`Audit.lean`)
  ==========================================================

  Runs `ArchAbi.AuditLib.runAudit` at `lake build` time. The build fails unless:
    * every `@[retroos_headline]` theorem in `ArchAbi.TrustBase` is listed below
      (and everything listed is tagged),
    * each headline depends only on base axioms plus its reviewed allowlist,
      never `sorryAx`,
    * no headline takes a hypothesis assuming an internal invariant (Rule 1),
    * the satisfiability witness uses no RetroOS axioms, and
    * no other public theorem in `ArchAbi.TrustBase` uses a RetroOS axiom.

  Adding an axiom to an allowlist below is the review point: it is the one
  place where a new unproved assumption becomes part of a headline's meaning.
-/

open Lean ArchAbi.AuditLib

namespace ArchAbi.Audit

private def editBackend : List Name :=
  [``ArchAbi.TrustBase.RealEditBackend,
   ``ArchAbi.TrustBase.RealEditBackend.inst,
   ``ArchAbi.TrustBase.RealEditBackend.toModel,
   ``ArchAbi.TrustBase.RealEditBackend.freshFrame,
   ``ArchAbi.TrustBase.real_edit_range_conforms]

private def rearrangeBackend : List Name :=
  [``ArchAbi.TrustBase.RealRearrangeBackend,
   ``ArchAbi.TrustBase.RealRearrangeBackend.inst,
   ``ArchAbi.TrustBase.RealRearrangeBackend.toModel,
   ``ArchAbi.TrustBase.real_rearrange_conforms]

def config : Config where
  scanModules := [`ArchAbi.TrustBase]
  headlines :=
    [{ decl := ``ArchAbi.TrustBase.real_edit_range_reserve_zero, axioms := editBackend },
     { decl := ``ArchAbi.TrustBase.real_rearrange_alias_memmove_safe, axioms := rearrangeBackend }]
  witnesses := [``ArchAbi.TrustBase.archAbi_trustbase_axioms_satisfiable]
  deniedInHypotheses :=
    [``ArchAbi.Invariant.ValidState,
     ``ArchAbi.TrustBase.EditConformsBody,
     ``ArchAbi.TrustBase.RearrangeConformsBody]

run_meta runAudit config

end ArchAbi.Audit
