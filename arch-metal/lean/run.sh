#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LEAN_DIR="$ROOT/arch-metal/lean"

echo "=== 0. Verify arch-abi/lean contract & shared proofs ==="
"$ROOT/arch-abi/lean/run.sh"

echo "=== 1. Charon: arch-metal/src/paging_core.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/paging_core.llbc" \
    -- --crate-type=lib --crate-name=paging_core "$ROOT/arch-metal/src/paging_core.rs"

echo "=== 1b. Charon: arch-metal/src/pf_core.rs (+ page_supply_core.rs) -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/pf_core.llbc" \
    -- --crate-type=lib --crate-name=pf_core --cfg pf_extract "$LEAN_DIR/pf_extract.rs"

echo "=== 1c. Charon: arch-metal/src/descriptors_core.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/descriptors_core.llbc" \
    -- --crate-type=lib --crate-name=descriptors_core "$ROOT/arch-metal/src/descriptors_core.rs"

echo "=== 2. Aeneas: LLBC -> Lean 4 ==="
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/paging_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/pf_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/descriptors_core.llbc"

echo "=== 3. Lean 4: kernel-check all arch-metal proofs & ArchAbi conformance ==="
cd "$LEAN_DIR"
lake build
