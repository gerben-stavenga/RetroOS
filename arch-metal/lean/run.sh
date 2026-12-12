#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "=== 0. Verify arch-x86/lean (and arch-abi/lean) ==="
"$ROOT/arch-x86/lean/run.sh"

if [ "${LEAN_EXTRACT_ONLY:-0}" = 1 ]; then exit 0; fi

echo "=== 1. Lean 4: kernel-check arch-interp/lean (Kvm) ==="
(cd "$ROOT/arch-interp/lean" && lake build)

echo "=== 2. Lean 4: kernel-check arch-metal/lean (Metal) ==="
(cd "$ROOT/arch-metal/lean" && lake build)

echo "=== 3. Unified Verso architecture documentation (HTML) ==="
python3 "$ROOT/tools/lean_docs.py"
