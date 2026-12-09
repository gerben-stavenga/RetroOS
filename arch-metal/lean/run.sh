#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LEAN_DIR="$ROOT/arch-metal/lean"

echo "=== 0. Verify arch-abi/lean contract & shared proofs ==="
LEAN_SKIP_DOCS=1 "$ROOT/arch-abi/lean/run.sh"

ARCH_ABI_TMP="$(mktemp -d)"
trap 'rm -rf "$ARCH_ABI_TMP"' EXIT
CHARON_MIRI_DIR="$(ls -d "$HOME/.cache/charon/miri-sysroot/"* | tail -n 1)"
CHARON_TOOLCHAIN="$(basename "$CHARON_MIRI_DIR")"
ARCH_USER_TRAPS=/dev/null rustup run "$CHARON_TOOLCHAIN" rustc \
    --sysroot "$CHARON_MIRI_DIR" --crate-type=rlib --crate-name=arch_abi \
    --edition=2024 "$ROOT/arch-abi/src/lib.rs" -o "$ARCH_ABI_TMP/libarch_abi.rlib"

echo "=== 1. Charon: arch-x86/src/paging.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' \
    --dest-file "$LEAN_DIR/paging_core.llbc" \
    -- --crate-type=lib --crate-name=paging_core --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/paging.rs"

echo "=== 1b. Charon: arch-x86/src/pf.rs (+ page_supply_core.rs) -> LLBC ==="
charon rustc --preset=aeneas \
    --dest-file "$LEAN_DIR/pf_core.llbc" \
    -- --crate-type=lib --crate-name=pf_core --cfg pf_extract "$LEAN_DIR/pf_extract.rs"

echo "=== 1c. Charon: arch-x86/src/descriptors.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' --include 'arch_abi::eflags::_' \
    --dest-file "$LEAN_DIR/descriptors_core.llbc" \
    -- --crate-type=lib --crate-name=descriptors_core --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/descriptors.rs"

echo "=== 1d. Charon: arch-x86/src/trap.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' --include 'arch_abi::eflags::_' --include 'arch_abi::landing::_' \
    --dest-file "$LEAN_DIR/trap_core.llbc" \
    -- --crate-type=lib --crate-name=trap_core --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/trap.rs"

echo "=== 2. Aeneas: LLBC -> Lean 4 ==="
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/paging_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/pf_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/descriptors_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/RetroosPaging" "$LEAN_DIR/trap_core.llbc"

# LEAN_EXTRACT_ONLY=1 regenerates the Aeneas output and stops: CI uses it to
# check that the committed *Core.lean files still match the Rust sources.
if [ "${LEAN_EXTRACT_ONLY:-0}" = 1 ]; then exit 0; fi

echo "=== 3. Lean 4: kernel-check all arch-metal proofs & ArchAbi conformance ==="
cd "$LEAN_DIR"
lake build

echo "=== 4. Unified Verso architecture documentation (HTML) ==="
python3 "$ROOT/tools/lean_docs.py"
