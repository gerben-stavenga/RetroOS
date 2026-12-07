# RetroOS architecture ABI specification

The authoritative specification is the literate Lean source in
[`lean/ArchAbi/`](lean/ArchAbi/). Its documentation is now rendered by
[Verso](https://verso.lean-lang.org/), using the original checked Lean modules,
rather than a separately generated Markdown transcription.

## Read the source

- [Rust interface and functions](lean/ArchAbi/Interface.lean) — the kernel-facing API, explained before the mathematics.

- [Abstract machine specification](lean/ArchAbi/Spec.lean)
- [Global machine invariants](lean/ArchAbi/Invariant.lean)
- [Kernel-facing guarantees](lean/ArchAbi/Theorems.lean)
- [Backend refinement](lean/ArchAbi/Refinement.lean)
- [Backend contracts](lean/ArchAbi/Contract.lean)
- [Verification overview and axiom dependencies](lean/ArchAbi/ProofOverview.lean)
- [Explicit trusted computing base](lean/ArchAbi/TrustBase.lean)

## Browse the unified architecture documentation

With the pinned Lean and Aeneas toolchain set up as for the proof build,
run from the repository root:

```sh
tools/lean_ci.sh docs
```

The result is one Verso site covering the ABI, bare-metal backend, and hosted
KVM refinement, with cross-links and a shared search index. Its entry point
is `arch-metal/lean/.lake/build/architecture-html/index.html`.

To browse locally with working search and directory links:

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory arch-metal/lean/.lake/build/architecture-html
```

Open <http://127.0.0.1:8000/>.

The standalone per-package sites remain available via
`lake query :literateHtml` in their respective Lean directories.

If upgrading an existing Lake checkout that predates Verso, first run
`lake update verso` in `arch-abi/lean` and `lake update ArchAbi` in
`arch-metal/lean`.
The documentation includes searchable declarations, highlighted Lean code,
links between modules, and actual Lean-reported axiom dependencies.

Edit the Lean documentation comments and definitions, not the generated HTML.
The site does not remove or discharge the trusted assumptions described in
the [ABI](lean/ArchAbi/TrustBase.lean) and
[metal](../arch-metal/lean/RetroosPaging/TrustBase.lean) proof suites.
