#!/usr/bin/env bash
# Bazel test driver for //arch-abi:lean_test:
#   1. Stages arch-abi/lean (including Bazel-extracted ArchRing0/{Types,Funs}.lean).
#   2. Builds ArchAbiSpec, ArchRing0, and ArchAbiProofs via `lake build`.
#   3. Scans hand-written .lean files for sorry/admit/unsafe/extern.
#   4. Audits Lean's kernel `#print axioms` for ArchAbiProofs theorems.
set -euo pipefail

export HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"
export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

WORK="${TEST_TMPDIR:-$(mktemp -d)}/arch_abi_lean_verify"
rm -rf "$WORK"
mkdir -p "$WORK/arch-abi/lean"

cp -rL arch-abi/lean/. "$WORK/arch-abi/lean/"
chmod -R u+w "$WORK"
cd "$WORK/arch-abi/lean"

echo "=== 1. Building arch-abi Lean spec and proofs ==="
lake build ArchAbiSpec ArchRing0 ArchAbiProofs

echo ""
echo "=== 2. Scanning arch-abi Lean files for forbidden constructs (sorry/admit/unsafe/extern) ==="
python3 - <<'PY'
import glob, os, re, sys
skip = {"ArchRing0.lean"}
pat = re.compile(r'(?<![A-Za-z0-9_])(sorry|admit|unsafe|@\[implemented_by|@\[extern)(?![A-Za-z0-9_])')
bad = False
for path in sorted(glob.glob("*.lean")):
    if os.path.basename(path) in skip:
        continue
    text = open(path).read()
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
print("PASS: 0 sorry / admit / unsafe / extern in arch-abi Lean files.")
PY

echo ""
echo "=== 3. Lean Kernel Axiom Audit for ArchAbiProofs ==="
AX_OUT=$(lake env lean --stdin <<'EOF'
import ArchAbiProofs
#print axioms ArchAbiProofs.edit_range_single_refines
#print axioms ArchAbiProofs.supply_core_can_fault_spec
#print axioms ArchAbiProofs.supply_core_fault_enter_exit_roundtrip
EOF
)
echo "$AX_OUT"
if echo "$AX_OUT" | grep -qE "sorryAx|todo_"; then
  echo "FAIL: ArchAbiProofs depends on sorryAx or todo_*!"
  exit 1
fi
echo "PASS: ArchAbiProofs is axiom-clean."
