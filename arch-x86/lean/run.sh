#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LEAN_DIR="$ROOT/arch-x86/lean"

echo "=== 0. Verify arch-abi/lean contract & shared proofs ==="
LEAN_SKIP_DOCS=1 "$ROOT/arch-abi/lean/run.sh"

ARCH_ABI_TMP="$(mktemp -d)"
trap 'rm -rf "$ARCH_ABI_TMP"' EXIT
CHARON_MIRI_DIR="$(ls -d "$HOME/.cache/charon/miri-sysroot/"* | tail -n 1)"
CHARON_TOOLCHAIN="$(basename "$CHARON_MIRI_DIR")"
rustup run "$CHARON_TOOLCHAIN" rustc \
    --sysroot "$CHARON_MIRI_DIR" --crate-type=rlib --crate-name=arch_abi \
    -Z always-encode-mir \
    --cfg charon_extract --edition=2024 "$ROOT/arch-abi/src/lib.rs" -o "$ARCH_ABI_TMP/libarch_abi.rlib"

echo "=== 1. Charon: arch-x86/src/paging.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' \
    --dest-file "$LEAN_DIR/paging_core.llbc" \
    -- --crate-type=lib --crate-name=paging_core --cfg charon_extract --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/paging.rs"

echo "=== 1b. Charon: arch-x86/src/pf.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' \
    --dest-file "$LEAN_DIR/pf_core.llbc" \
    -- --crate-type=lib --crate-name=pf_core --cfg pf_extract --cfg charon_extract --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$LEAN_DIR/pf_extract.rs"

echo "=== 1c. Charon: arch-x86/src/descriptors.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' --include 'arch_abi::eflags::_' --include 'arch_abi::trap_config::_' \
    --dest-file "$LEAN_DIR/descriptors_core.llbc" \
    -- --crate-type=lib --crate-name=descriptors_core --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/descriptors.rs"

echo "=== 1d. Charon: arch-x86/src/trap.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi::_' --include 'arch_abi::eflags::_' --include 'arch_abi::trap_config::_' \
    --dest-file "$LEAN_DIR/trap_core.llbc" \
    -- --crate-type=lib --crate-name=trap_core --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/trap.rs"

echo "=== 1e. Charon: arch-x86/src/mapping_core.rs -> LLBC ==="
charon rustc --preset=aeneas \
    --include 'arch_abi' \
    --dest-file "$LEAN_DIR/x86_mapping_core.llbc" \
    -- --crate-type=lib --crate-name=x86_mapping_core --cfg charon_extract --edition=2024 \
    --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib" \
    "$ROOT/arch-x86/src/mapping_core.rs"

echo "=== 2. Aeneas: LLBC -> Lean 4 ==="
aeneas -backend lean -dest "$LEAN_DIR/X86" "$LEAN_DIR/paging_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/X86" "$LEAN_DIR/pf_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/X86" "$LEAN_DIR/descriptors_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/X86" "$LEAN_DIR/trap_core.llbc"
aeneas -backend lean -dest "$LEAN_DIR/X86" "$LEAN_DIR/x86_mapping_core.llbc"
# Aeneas's @[discriminant] attribute derives root-namespace instances named
# `instDiscriminant<ShortName>*`, which collide with `ArchAbi.MappingCore` when
# both modules are imported together. Disambiguate the 4 re-extracted enum names.
python3 -c '
p = "'"$LEAN_DIR"'/X86/PfCore.lean"
s = open(p).read()
for old, new in [
    ("arch_abi.KernelMapMode", "arch_abi.PfKernelMapMode"),
    ("paging.CoreCpuMode", "paging.PfCoreCpuMode"),
]:
    s = s.replace(old, new)
open(p, "w").write(s)
p = "'"$LEAN_DIR"'/X86/X86MappingCore.lean"
s = open(p).read()
for old, new in [
    ("arch_abi.page_entry.Backing", "arch_abi.page_entry.X86Backing"),
    ("arch_abi.page_entry.PageEntry", "arch_abi.page_entry.X86PageEntry"),
    ("arch_abi.page_entry.EncodingError", "arch_abi.page_entry.X86EncodingError"),
    ("arch_abi.mapping.MappingError", "arch_abi.mapping.X86MappingError"),
]:
    s = s.replace(old, new)
open(p, "w").write(s)
'

if [ "${LEAN_EXTRACT_ONLY:-0}" = 1 ]; then exit 0; fi

echo "=== 3. Lean 4: kernel-check all arch-x86 proofs ==="
cd "$LEAN_DIR"
lake build
