#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LEAN_DIR="$ROOT/arch-abi/lean"

echo "=== 1. Charon: arch-abi/src/page_supply_core.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/page_supply_core.llbc" \
    -- --crate-type=lib --crate-name=page_supply_core "$ROOT/arch-abi/src/page_supply_core.rs"

echo "=== 2. Aeneas: LLBC -> Lean 4 ==="
aeneas -backend lean -dest "$LEAN_DIR/ArchAbi" "$LEAN_DIR/page_supply_core.llbc"

echo "=== 3. Lean 4: kernel-check arch-abi contract & shared proofs ==="
mkdir -p "$LEAN_DIR/.lake"
if [ ! -e "$LEAN_DIR/.lake/packages" ] && [ -d "$HOME/.aeneas/backends/lean/.lake/packages" ]; then
    ln -s "$HOME/.aeneas/backends/lean/.lake/packages" "$LEAN_DIR/.lake/packages"
fi
cd "$LEAN_DIR"
lake build

echo "=== 4. Literate Spec: ArchAbi/*.lean -> arch-abi/SPEC.md ==="
python3 "$LEAN_DIR/render_spec.py"
