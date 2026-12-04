#!/usr/bin/env bash
set -euo pipefail

VERUS="${VERUS:-$HOME/bin/verus}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "=== arch-metal/src/pte.rs (shared with Bazel arch-metal & arch-vm) ==="
"$VERUS" --crate-type=lib --triggers-mode silent "$ROOT/arch-metal/src/pte.rs"

for f in address_space.rs page_walk.rs pte_exec.rs paging_refinement.rs; do
    echo "=== arch-metal/verus/$f ==="
    "$VERUS" --triggers-mode silent "$ROOT/arch-metal/verus/$f"
done
