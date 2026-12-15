import Lean

/-!
# `@[retroos_headline]`

Marks a headline correctness theorem: a statement a human is meant to read as
"this is what RetroOS guarantees". Every theorem carrying this attribute is
checked by the project's `Audit.lean` (see `ArchAbi.AuditLib`):

* its axioms must be on its explicit allowlist (no `sorryAx`),
* it may not take hypotheses about RetroOS's internal state (Rule 1),
* and conversely, every public theorem in a scanned module that depends on an
  unproved RetroOS axiom must be registered here or as an explicitly conditional result.

The attribute is declared in its own module because Lean only allows using an
attribute in modules that import the one registering it.
-/

/-- RetroOS headline correctness theorem, audited by `Audit.lean`. -/
register_label_attr retroos_headline

/-- A conditional result with explicitly audited, outstanding implementation
    obligations. Never counted as a headline guarantee. -/
register_label_attr retroos_conditional
