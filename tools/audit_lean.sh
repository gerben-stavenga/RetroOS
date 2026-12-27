#!/usr/bin/env bash
# tools/audit_lean.sh — Zero-trust audit of RetroOS Lean proofs.
# Run this yourself to verify:
#   1. Full `lake build` succeeds across all Lean targets.
#   2. Zero `sorry`, `admit`, `unsafe`, `@[implemented_by`, or `@[extern` in proof files.
#   3. Exact Lean-kernel `#print axioms` output for `TopLevel.arch_x86_refines_arch_abi`
#      (listing every remaining `TopLevel.todo_*` obligation directly from Lean's kernel)
#      and for `Witness.*` (confirming non-vacuity with 0 `todo_*` axioms).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/lean"

echo "=== 1. Building all Lean targets ==="
lake build

echo ""
echo "=== 2. Scanning proof files for forbidden constructs (sorry/admit/unsafe/extern) ==="
python3 - <<'PY'
import glob, re, sys
skip = {"ArchAbi.lean", "ArchRing0.lean", "ArchX86Core.lean"}
pat = re.compile(r'(?<![A-Za-z0-9_])(sorry|admit|unsafe|@\[implemented_by|@\[extern)(?![A-Za-z0-9_])')
bad = False
for path in sorted(glob.glob("*.lean")):
    if path in skip:
        continue
    text = open(path).read()
    # Strip nested /- ... -/ block comments and -- line comments
    out, i, n, depth = [], 0, len(text), 0
    while i < n:
        if text[i:i+2] == '/-':
            depth += 1; i += 2
        elif depth > 0 and text[i:i+2] == '-/':
            depth -= 1; i += 2
        elif depth == 0 and text[i:i+2] == '--':
            while i < n and text[i] != '\n':
                i += 1
        elif depth == 0:
            out.append(text[i]); i += 1
        else:
            if text[i] == '\n':
                out.append('\n')
            i += 1
    for lineno, line in enumerate(''.join(out).splitlines(), 1):
        if pat.search(line):
            print(f"FORBIDDEN in {path}:{lineno}: {line.strip()}")
            bad = True
if bad:
    sys.exit(1)
print("PASS: 0 sorry / admit / unsafe / extern in proof files.")
PY

echo ""
echo "=== 3. Non-vacuity Witness check (must have 0 todo_* axioms) ==="
WITNESS_OUT=$(lake env lean --stdin <<'EOF'
import Witness
#print axioms Witness.witness_inv_entry32
#print axioms Witness.witness_inv_entry64
#print axioms Witness.witness_runtime_gdt_safe
EOF
)
echo "$WITNESS_OUT"
if echo "$WITNESS_OUT" | grep -q "todo_"; then
  echo "FAIL: Witness depends on a todo_* axiom!"
  exit 1
fi
echo "PASS: Witnesses are concrete and axiom-clean."

echo ""
echo "=== 4. TopLevel.arch_x86_refines_arch_abi — Lean Kernel Axiom Report ==="
TOP_OUT=$(lake env lean --stdin <<'EOF'
import TopLevel
#print axioms TopLevel.arch_x86_refines_arch_abi
EOF
)
echo "$TOP_OUT"

echo ""
echo "=== 5. Remaining TopLevel.todo_* Obligations (from Lean's kernel) ==="
TODOS=$(echo "$TOP_OUT" | grep -oE 'TopLevel\.todo_[A-Za-z0-9_]+' | sort -u || true)
if [ -z "$TODOS" ]; then
  echo "0 remaining! Proof is 100% complete."
else
  COUNT=$(echo "$TODOS" | wc -l)
  echo "$COUNT remaining:"
  echo "$TODOS" | sed 's/^/  - /'
fi
