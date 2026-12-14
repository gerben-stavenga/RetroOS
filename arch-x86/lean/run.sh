#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/bin:$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LEAN_DIR="$ROOT/arch-x86/lean"

echo "=== 0. Verify arch-abi/lean contract & shared proofs ==="
LEAN_SKIP_DOCS=1 "$ROOT/arch-abi/lean/run.sh"

ARCH_ABI_TMP="$(mktemp -d)"
trap 'rm -rf "$ARCH_ABI_TMP"' EXIT
bash "$ROOT/tools/aeneas_extract.sh" rlib "$ROOT/arch-abi/src/lib.rs" "$ARCH_ABI_TMP/libarch_abi.rlib"

echo "=== 1. Charon + Aeneas: arch-x86/core -> X86/ArchX86Core.lean ==="
bash "$ROOT/tools/aeneas_extract.sh" extract arch_x86_core \
    "$ROOT/arch-x86/core/src/lib.rs" "$LEAN_DIR/X86/ArchX86Core.lean" \
    --include arch_abi::FB_WINDOW_BASE --include arch_abi::FB_WINDOW_END \
    --include arch_abi::DEVICE_WINDOW_BASE --include arch_abi::DEVICE_WINDOW_END \
    --include arch_abi::USB_WINDOW_BASE --include arch_abi::USB_WINDOW_END \
    --include arch_abi::LOW_MEM_BASE --include arch_abi::PAGE_SIZE \
    --include arch_abi::USER_INT_VEC_START --include arch_abi::USER_INT_VEC_END \
    --include arch_abi::TOGGLE_VM86_VECTOR --include arch_abi::LANDING_CS \
    --include arch_abi::USER_CS --include arch_abi::USER_CS64 --include arch_abi::USER_DS \
    --include arch_abi::KernelMapMode --include arch_abi::UserMode --include arch_abi::Regs \
    --include arch_abi::eflags::_ --include arch_abi::trap_config::_ \
    --include arch_abi::mapping::_ --include arch_abi::page_entry::_ \
    --include arch_abi::page_supply::PageInput --include arch_abi::event::_ --include arch_abi::regs::_ \
    --opaque arch_abi::backend::mapping::_ --opaque arch_abi::page_supply::FrameOwnership \
    --opaque arch_x86_core::mapping::edit_mappings --opaque arch_x86_core::mapping::rearrange_mappings \
    --opaque core::fmt::_ \
    --exclude arch_x86_core::mapping::X86Mappings \
    --exclude 'arch_x86_core::mapping::{arch_abi::backend::mapping::EditMappings<_>}' \
    --exclude 'arch_x86_core::mapping::{arch_abi::backend::mapping::Rearrange<_>}' \
    -- --cfg charon_extract --edition=2024 --extern arch_abi="$ARCH_ABI_TMP/libarch_abi.rlib"

if [ "${LEAN_EXTRACT_ONLY:-0}" = 1 ]; then exit 0; fi

echo "=== 2. Lean 4: kernel-check all arch-x86 proofs ==="
cd "$LEAN_DIR"
lake build
lake build X86.Audit
