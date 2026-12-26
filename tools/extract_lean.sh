#!/usr/bin/env bash
# Extract arch_abi, arch_ring0, and arch_x86_core into Lean 4 via Charon + Aeneas.
# Usage: bash tools/extract_lean.sh [output_dir]
set -euo pipefail

export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

dest="${1:-lean}"
mkdir -p "$dest"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

miri_dir="$(ls -d "$HOME/.cache/charon/miri-sysroot/"* | tail -n 1)"
toolchain="$(basename "$miri_dir")"

# Minimal no_std bytemuck stub so arch-abi needs zero #[cfg] extraction hacks.
cat > "$tmp/bm_derive.rs" <<'EOF'
extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro_derive(Pod)] pub fn pod(_: TokenStream) -> TokenStream { TokenStream::new() }
#[proc_macro_derive(Zeroable)] pub fn zeroable(_: TokenStream) -> TokenStream { TokenStream::new() }
EOF
rustup run "$toolchain" rustc --crate-type=proc-macro --crate-name=bm_derive --edition=2021 \
  "$tmp/bm_derive.rs" -o "$tmp/libbm_derive.so"
cat > "$tmp/bytemuck.rs" <<'EOF'
#![no_std]
pub use bm_derive::{Pod, Zeroable};
pub fn bytes_of<T>(_v: &T) -> &[u8] { &[] }
pub fn bytes_of_mut<T>(_v: &mut T) -> &mut [u8] { &mut [] }
EOF
rustup run "$toolchain" rustc --sysroot "$miri_dir" --crate-type=rlib --crate-name=bytemuck --edition=2021 \
  --extern "bm_derive=$tmp/libbm_derive.so" -L "dependency=$tmp" \
  "$tmp/bytemuck.rs" -o "$tmp/libbytemuck.rlib"

# 1. arch_abi
charon rustc --preset=aeneas \
  --opaque 'arch_abi::{impl core::fmt::Debug for _}::fmt' \
  --opaque 'arch_abi::page_supply::{impl core::fmt::Debug for _}::fmt' \
  --opaque 'arch_abi::page_supply::_::new' \
  --opaque 'arch_abi::page_supply::_::number' \
  --opaque 'arch_abi::page_supply::_::count_free' \
  --opaque 'arch_abi::page_supply::_::retain' \
  --opaque 'arch_abi::page_supply::_::release_shared' \
  --opaque 'arch_abi::page_supply::_::release_unless_unique' \
  --dest-file "$tmp/arch_abi.llbc" \
  -- --crate-type=lib --crate-name=arch_abi --edition=2024 \
  --extern "bytemuck=$tmp/libbytemuck.rlib" -L "dependency=$tmp" \
  arch-abi/src/lib.rs
aeneas -backend lean -loops-to-rec -filter-trait-methods -dest "$dest" "$tmp/arch_abi.llbc"

rustup run "$toolchain" rustc --sysroot "$miri_dir" --crate-type=rlib --crate-name=arch_abi \
  -Z always-encode-mir -Z mir-opt-level=0 --edition=2024 \
  --extern "bytemuck=$tmp/libbytemuck.rlib" -L "dependency=$tmp" \
  arch-abi/src/lib.rs -o "$tmp/libarch_abi.rlib"

# 2. arch_ring0
charon rustc --preset=aeneas \
  --dest-file "$tmp/arch_ring0.llbc" \
  -- --crate-type=lib --crate-name=arch_ring0 --edition=2024 \
  --extern "arch_abi=$tmp/libarch_abi.rlib" -L "dependency=$tmp" \
  arch-abi/ring0/lib.rs
aeneas -backend lean -loops-to-rec -filter-trait-methods -dest "$dest" "$tmp/arch_ring0.llbc"

rustup run "$toolchain" rustc --sysroot "$miri_dir" --crate-type=rlib --crate-name=arch_ring0 \
  -Z always-encode-mir -Z mir-opt-level=0 --edition=2024 \
  --extern "arch_abi=$tmp/libarch_abi.rlib" -L "dependency=$tmp" \
  arch-abi/ring0/lib.rs -o "$tmp/libarch_ring0.rlib"

# 3. arch_x86_core (with arch_abi and arch_ring0 included transparently — zero cross-crate axioms,
#    and -split-files so external Rust core::* primitives are provided in ArchX86Core/*External.lean)
charon rustc --preset=aeneas \
  --include 'arch_abi' \
  --include 'arch_ring0' \
  --opaque 'arch_abi::{impl core::fmt::Debug for _}::fmt' \
  --opaque 'arch_abi::page_supply::{impl core::fmt::Debug for _}::fmt' \
  --opaque 'arch_abi::page_supply::_::new' \
  --opaque 'arch_abi::page_supply::_::number' \
  --opaque 'arch_x86_core::hardware::address_of' \
  --dest-file "$tmp/arch_x86_core.llbc" \
  -- --crate-type=lib --crate-name=arch_x86_core --edition=2024 \
  --extern "arch_abi=$tmp/libarch_abi.rlib" \
  --extern "arch_ring0=$tmp/libarch_ring0.rlib" -L "dependency=$tmp" \
  arch-x86/core/src/lib.rs
mkdir -p "$dest/ArchX86Core"
aeneas -backend lean -loops-to-rec -filter-trait-methods -split-files \
  -dest "$dest/ArchX86Core" "$tmp/arch_x86_core.llbc"
rm -f "$dest/ArchX86Core/TypesExternal_Template.lean" "$dest/ArchX86Core/FunsExternal_Template.lean"

wc -l "$dest"/ArchAbi.lean "$dest"/ArchRing0.lean "$dest"/ArchX86Core/Types.lean "$dest"/ArchX86Core/Funs.lean
