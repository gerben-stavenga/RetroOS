#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LEAN_DIR="$ROOT/arch-abi/lean"

echo "=== 0. Charon + Aeneas: arch-abi/src/event.rs -> ArchAbi/EventCore.lean ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/event_core.llbc" \
    -- --crate-type=lib --crate-name=event_core "$ROOT/arch-abi/src/event.rs"
aeneas -backend lean -dest "$LEAN_DIR/ArchAbi" "$LEAN_DIR/event_core.llbc"

echo "=== 1. Charon: arch-abi/src/page_supply_core.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/page_supply_core.llbc" \
    -- --crate-type=lib --crate-name=page_supply_core "$ROOT/arch-abi/src/backend/page_supply_core.rs"

echo "=== 2. Aeneas: page_supply_core.llbc -> Lean 4 ==="
aeneas -backend lean -dest "$LEAN_DIR/ArchAbi" "$LEAN_DIR/page_supply_core.llbc"

echo "=== 3. Charon: arch-abi/src/mapping.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/mapping_core.llbc" \
    -- --edition=2021 --crate-type=lib --crate-name=mapping_core --cfg mapping_extract "$LEAN_DIR/mapping_extract.rs"

echo "=== 4. Aeneas: mapping_core.llbc -> Lean 4 ==="
aeneas -backend lean -dest "$LEAN_DIR/ArchAbi" "$LEAN_DIR/mapping_core.llbc"

# LEAN_EXTRACT_ONLY=1 regenerates the Aeneas output and stops: CI uses it to
# check that the committed *Core.lean files still match the Rust sources.
if [ "${LEAN_EXTRACT_ONLY:-0}" = 1 ]; then exit 0; fi

echo "=== 5. Lean 4: kernel-check arch-abi contract & shared proofs ==="
if [ "${LEAN_EXTRACT_ONLY:-0}" = 1 ]; then exit 0; fi

mkdir -p "$LEAN_DIR/.lake"
if [ ! -e "$LEAN_DIR/.lake/packages" ] && [ -d "$HOME/.aeneas/backends/lean/.lake/packages" ]; then
    ln -s "$HOME/.aeneas/backends/lean/.lake/packages" "$LEAN_DIR/.lake/packages"
fi
cd "$LEAN_DIR"
lake build

if [ "${LEAN_SKIP_DOCS:-0}" != 1 ]; then
    echo "=== 6. Verso literate specification (HTML) ==="
    lake query :literateHtml
fi
