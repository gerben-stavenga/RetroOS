#!/usr/bin/env bash
# Bazel test driver for //arch-x86:lean_test:
#   1. Stages arch-abi/lean and arch-x86/lean (including Bazel-extracted ArchX86Core/{Types,Funs}.lean).
#   2. Runs `lake build` across all Lean targets.
#   3. Scans all hand-written .lean files for sorry/admit/unsafe/extern.
#   4. Checks non-vacuity witnesses and audits Lean's kernel `#print axioms` for TopLevel.
set -euo pipefail

export HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"
export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

WORK="${TEST_TMPDIR:-$(mktemp -d)}/lean_verify"
rm -rf "$WORK"
mkdir -p "$WORK/arch-abi/lean" "$WORK/arch-x86/lean"

# Copy hand-written specs, proofs, and Bazel-extracted ArchX86Core/{Types,Funs}.lean.
cp -rL arch-abi/lean/. "$WORK/arch-abi/lean/"
cp -rL arch-x86/lean/. "$WORK/arch-x86/lean/"
chmod -R u+w "$WORK"

LEAN_DIR="$WORK/arch-x86/lean"
SPEC_DIR="$WORK/arch-abi/lean"
cd "$LEAN_DIR"

echo "=== 1. Building all Lean targets ==="
lake build

echo ""
echo "=== 2. Scanning proof files for forbidden constructs (sorry/admit/unsafe/extern) ==="
SPEC_DIR="$SPEC_DIR" python3 - <<'PY'
import glob, os, re, sys
skip = {"ArchX86Core.lean"}
pat = re.compile(r'(?<![A-Za-z0-9_])(sorry|admit|unsafe|@\[implemented_by|@\[extern)(?![A-Za-z0-9_])')
bad = False
paths = sorted(glob.glob("*.lean")) + sorted(glob.glob(os.path.join(os.environ["SPEC_DIR"], "*.lean")))
for path in paths:
    if os.path.basename(path) in skip:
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
echo "=== 5. Trust Base & Axiom Breakdown (from Lean's kernel) ==="
TOP_OUT="$TOP_OUT" python3 - <<'PY'
import os, re, sys
text = os.environ["TOP_OUT"]
m = re.search(r'depends on axioms:\s*\[([^\]]*)\]', text, re.S)
if not m:
    print("FAIL: Could not parse `#print axioms` output.")
    sys.exit(1)
axioms = [a.strip() for a in m.group(1).split(",") if a.strip()]
std_ax = [a for a in axioms if a in {"propext", "Classical.choice", "Quot.sound"}]
bv_ax = [a for a in axioms if "._native.bv_decide." in a or a in {"Lean.ofReduceBool", "Lean.trustCompiler"}]
ffi_ax = [a for a in axioms if a.endswith(".size_of") or a.endswith(".address_of")]
todo_ax = [a for a in axioms if "todo_" in a]
other_ax = [a for a in axioms if a not in set(std_ax + bv_ax + ffi_ax + todo_ax)]

print(f"Standard Lean axioms ({len(std_ax)}): {', '.join(std_ax)}")
print(f"Rust/Aeneas FFI axioms ({len(ffi_ax)}): {', '.join(ffi_ax)}")
print(f"Lean native bv_decide / compiler-trust axioms ({len(bv_ax)})")
print(f"Remaining todo_* obligations ({len(todo_ax)}): {', '.join(todo_ax) if todo_ax else 'none'}")
if other_ax:
    print(f"UNEXPECTED AXIOMS ({len(other_ax)}):")
    for a in other_ax:
        print(f"  - {a}")
    sys.exit(1)
print("PASS: All axioms accounted for in documented trust base (inspect TopLevel.lean for theorem scope/preconditions).")
PY
