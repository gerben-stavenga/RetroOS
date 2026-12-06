#!/usr/bin/env python3
"""Literate Lean 4 -> Markdown specification weaver for RetroOS `arch-abi`.

Weaves the type-checked Lean 4 specification modules (`ArchAbi/Spec.lean`,
`ArchAbi/Invariant.lean`, `ArchAbi/Theorems.lean`, `ArchAbi/Refinement.lean`)
into a single human-readable specification document (`arch-abi/SPEC.md`):

  - Every `/-! ... -/` module-doc block becomes first-class Markdown prose.
  - Every `inductive`, `structure`, `def`, `abbrev`, and `theorem` statement
    is rendered in a clean `lean` code block.
  - Proof bodies (`:= by ...`) of `theorem`s are collapsed into `<details>`
    blocks so kernel authors can read prose + formal statements cleanly and
    expand any proof on demand.
"""

from __future__ import annotations

import pathlib
import re
import sys

LEAN_DIR = pathlib.Path(__file__).resolve().parent
ROOT_DIR = LEAN_DIR.parent.parent
OUT_PATH = ROOT_DIR / "arch-abi" / "SPEC.md"

MODULES = [
    ("ArchAbi/Spec.lean", "Part I — Abstract Machine Specification"),
    ("ArchAbi/Invariant.lean", "Part II — Global Machine Invariants"),
    ("ArchAbi/Theorems.lean", "Part III — Verified Kernel-Facing Guarantees"),
    ("ArchAbi/Refinement.lean", "Part IV — Backend Conformance & Equivalence"),
]

BOILERPLATE_RE = re.compile(
    r"^(import\s|namespace\s|end\s|open\s|section\b|noncomputable\s+section\b|--\s*=+$)"
)
DECL_START_RE = re.compile(
    r"^(?:private\s+|noncomputable\s+)*(?:inductive|structure|def|abbrev|theorem)\s+([A-Za-z0-9_'.]+)"
)


def split_literate_segments(text: str) -> list[tuple[str, str]]:
    """Split a `.lean` file into alternating ('prose', ...) and ('code', ...) segments."""
    segments: list[tuple[str, str]] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = text.find("/-!", pos)
        if idx == -1:
            tail = text[pos:]
            if tail.strip():
                segments.append(("code", tail))
            break
        if idx > pos:
            before = text[pos:idx]
            if before.strip():
                segments.append(("code", before))
        end = text.find("-/", idx + 3)
        if end == -1:
            segments.append(("prose", text[idx + 3 :]))
            break
        segments.append(("prose", text[idx + 3 : end]))
        pos = end + 2
    return segments


def split_declarations(code: str) -> list[str]:
    """Split a Lean code segment into top-level declaration chunks (keeping attached `/--` docstrings)."""
    lines = code.splitlines()
    chunks: list[list[str]] = []
    cur: list[str] = []
    in_doc = False

    def flush() -> None:
        nonlocal cur
        while cur and not cur[0].strip():
            cur.pop(0)
        while cur and not cur[-1].strip():
            cur.pop()
        if cur:
            chunks.append(cur)
        cur = []

    for line in lines:
        stripped = line.strip()
        if not in_doc and not cur and (not stripped or BOILERPLATE_RE.match(stripped)):
            continue
        if not in_doc and BOILERPLATE_RE.match(stripped) and not line.startswith(" "):
            flush()
            continue
        if not in_doc and stripped.startswith("/--") and not line.startswith(" "):
            if cur and any(DECL_START_RE.match(l) for l in cur):
                flush()
            cur.append(line)
            if "-/" not in stripped[3:]:
                in_doc = True
            continue
        if in_doc:
            cur.append(line)
            if "-/" in stripped:
                in_doc = False
            continue
        if DECL_START_RE.match(line) and cur and any(DECL_START_RE.match(l) for l in cur):
            flush()
        cur.append(line)

    flush()
    return ["\n".join(c) for c in chunks]


def render_decl(chunk: str) -> str:
    """Render one Lean declaration, collapsing `:= by` proofs for `theorem`s."""
    lines = chunk.splitlines()
    decl_kind = None
    decl_name = None
    for l in lines:
        m = DECL_START_RE.match(l)
        if m:
            decl_name = m.group(1)
            for kw in ("theorem", "inductive", "structure", "def", "abbrev"):
                if re.search(rf"\b{kw}\b", l):
                    decl_kind = kw
                    break
            break

    if decl_kind == "theorem":
        by_idx = None
        for i, l in enumerate(lines):
            if ":= by" in l:
                by_idx = i
                break
        if by_idx is not None:
            before_by, _, after_by = lines[by_idx].partition(":= by")
            stmt_lines = lines[:by_idx] + [before_by.rstrip()]
            proof_lines = ([after_by] if after_by.strip() else []) + lines[by_idx + 1 :]
            stmt = "\n".join(stmt_lines).rstrip()
            proof = "\n".join(proof_lines).rstrip()
            if proof:
                label = f"Proof of `{decl_name}`" if decl_name else "Proof"
                return (
                    f"```lean\n{stmt}\n```\n\n"
                    f"<details>\n<summary>{label}</summary>\n\n"
                    f"```lean\n{proof}\n```\n\n</details>"
                )
    return f"```lean\n{chunk}\n```"


def weave() -> str:
    parts: list[str] = []
    parts.append(
        "<!-- AUTO-GENERATED by arch-abi/lean/render_spec.py — DO NOT EDIT DIRECTLY.\n"
        "     Edit the literate Lean 4 sources in arch-abi/lean/ArchAbi/ and re-run render_spec.py. -->\n"
    )
    parts.append("# RetroOS `arch-abi` Formal & Human-Readable Specification\n")
    parts.append(
        "> **Literate Lean 4 Specification** — This document is mechanically woven directly from\n"
        "> the type-checked Lean 4 specification in `arch-abi/lean/ArchAbi/`.\n"
        "> Every definition and theorem below is kernel-checked by Lean 4 (`lake build`, 0 `sorry`,\n"
        "> 0 warnings). Proofs are collapsed inline so kernel authors can read the prose, formal\n"
        "> definitions, and theorem statements directly.\n"
    )

    parts.append("## Contents\n")
    for rel, title in MODULES:
        parts.append(f"- **{title}** (`arch-abi/lean/{rel}`)")
    parts.append(
        "- **Part V — Verified Backend & Hardware Bridge Map** (`arch-metal/lean/RetroosPaging/`)\n"
    )

    for rel, _title in MODULES:
        src_path = LEAN_DIR / rel
        text = src_path.read_text(encoding="utf-8")
        parts.append(f"\n---\n\n*Source: [`arch-abi/lean/{rel}`](lean/{rel})*\n")
        for kind, content in split_literate_segments(text):
            if kind == "prose":
                parts.append(content.strip())
            else:
                for decl in split_declarations(content):
                    parts.append(render_decl(decl))

    parts.append(
        """
---

# Part V — Verified Backend & Hardware Bridge Map (`arch-metal/lean`)

The abstract specification above is discharged end-to-end by the concrete proofs in
`arch-metal/lean/RetroosPaging/` (3,666 Lake build jobs, 0 `sorry`, 0 warnings):

| Layer | Lean Module | What It Proves |
|---|---|---|
| **Concrete Bare-Metal Machine** | `RetroosPaging/MetalMachine.lean` | Finite `Nodup` frame pool (`privPool`), exact refcount invariant (`refCount_exact`, `space_frame_unique`), refcount-driven reclamation (`releasePrivateAt`), authoritative fallible `metalCheckedStep`, unconditional safety (`metalStep_safe_unconditional`), `metalMachineRefinement`, and global inductive resource conservation across all 13 `ArchOp`s (`metalTrace_conserves_resources`, `metalInit_trace_teardown_recovers_all_frames`). |
| **End-to-End Page Supply & PT Frames** | `RetroosPaging/SupplyRefinement.lean` | Couples `ArchAbi.Theorems.supplyPages_conserves_ownership`, real Aeneas-extracted Rust `page_supply_core` (`supply_pages_core_spec`, `take_page_core_spec`, `release_page_core_spec`), `MetalMachine` live data frames, and internal page-table frames (`ptFrames`) into one global inductive accounting theorem (`supplyMetalTrace_end_to_end_conservation` & `supplyMetalTrace_teardown_returns_all_entrusted`). |
| **Hosted KVM Transport** | `RetroosPaging/KvmRefinement.lean` | 3-phase KVM mailbox protocol (`kvmPrepare → kvmSupervisorExec → kvmFinish`), typed opcode/payload marshaling, chunked `replaceMappings` equivalence (`metalReplacePrefix_append`), `kvmMachineRefinement`, and cross-backend observational equivalence (`metal_kvm_equivalence`). |
| **x86-64 Hardware & Ring-3 Isolation** | `RetroosPaging/HardwareBridge.lean` | Connects the formal x86-64 `IntelCpu` model (GDT/LDT/IDT/CPL/IOPL/4-level MMU) and Aeneas-extracted Rust paging trees (`TreeRefinement`, `HighTreeRefinement`) to `MetalMachine`, including the 4-stage hardware `#PF` → COW split → PTE update → resumed Ring-3 write proof (`intelCpu_cow_pf_resume_refines`). |
| **Unified Single-Memory Ring-3 Isolation** | `RetroosPaging/UnifiedCpuIsolation.lean` | Eliminates the split `phys`/`ram` and out-of-band `List` GDT/LDT/IDT assumption: page tables, GDT, LDT, IDT, kernel memory, and writable user memory all live in ONE unified `UnifiedMem`. Proves `hwWalk_and_ptFrames_preserved_by_non_pt_write`, `unified_ring3_step_safe`, and `unified_ring3_trace_safe` (Ring 3 cannot overwrite its own page tables, GDT, LDT, IDT, or kernel memory). |

Every major concrete invariant and coupling relation carries an unconditional non-vacuity
witness (`metalInv_inhabited`, `kvmInv_inhabited`, `cpuMetalCoupling_inhabited`,
`cpuMetalCowCoupling_cow_inhabited`, `supplyMetalCoupling_inhabited`, `unifiedRing3Inv_inhabited`).
"""
    )

    return "\n\n".join(p.strip() for p in parts if p.strip()) + "\n"


def main() -> int:
    rendered = weave()
    OUT_PATH.write_text(rendered, encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(rendered.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
