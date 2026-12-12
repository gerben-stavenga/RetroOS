#!/usr/bin/env bash
# Bazel `local` sh_test: syncs Bazel-extracted *Core.lean into the Lean packages
# (preserving timestamps when unchanged so Lake's .olean cache stays warm) and
# runs all 4 Lean proof audits.
set -euo pipefail

HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"
export HOME
export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

# Resolve workspace root from the symlinked lean_ci.sh in runfiles.
RUNFILES="${RUNFILES_DIR:-$PWD}"
LEAN_CI="$(readlink -f "$RUNFILES/_main/tools/lean_ci.sh" 2>/dev/null || readlink -f "tools/lean_ci.sh")"
ROOT="$(cd "$(dirname "$LEAN_CI")/.." && pwd)"

sync_file() {
  local src="$1" dst="$2"
  if [ ! -f "$dst" ] || ! cmp -s "$src" "$dst"; then
    rm -f "$dst"
    install -m 644 "$src" "$dst"
  fi
}

GEN_ROOT="$RUNFILES/_main"
[ -d "$GEN_ROOT" ] || GEN_ROOT="$PWD"

sync_file "$GEN_ROOT/arch-abi/lean/PageSupplyCore.lean"  "$ROOT/arch-abi/lean/ArchAbi/PageSupplyCore.lean"
sync_file "$GEN_ROOT/arch-abi/lean/MappingCore.lean"     "$ROOT/arch-abi/lean/ArchAbi/MappingCore.lean"
sync_file "$GEN_ROOT/arch-x86/lean/PagingCore.lean"      "$ROOT/arch-x86/lean/X86/PagingCore.lean"
sync_file "$GEN_ROOT/arch-x86/lean/PfCore.lean"          "$ROOT/arch-x86/lean/X86/PfCore.lean"
sync_file "$GEN_ROOT/arch-x86/lean/DescriptorsCore.lean" "$ROOT/arch-x86/lean/X86/DescriptorsCore.lean"
sync_file "$GEN_ROOT/arch-x86/lean/TrapCore.lean"        "$ROOT/arch-x86/lean/X86/TrapCore.lean"
sync_file "$GEN_ROOT/arch-x86/lean/X86MappingCore.lean"  "$ROOT/arch-x86/lean/X86/X86MappingCore.lean"

exec "$LEAN_CI" proofs
