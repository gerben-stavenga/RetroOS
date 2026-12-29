#!/usr/bin/env bash
# Bazel test driver for //arch-x86:lean:
#   1. Stages arch-abi/lean and arch-x86/lean into a clean temp directory.
#   2. Extracts ArchX86Core/{Types,Funs}.lean fresh from the Bazel-tracked Rust sources.
#   3. Builds all Lean proofs and runs tools/audit_lean.sh (0 sorry, 0 todo_*, axiom audit).
set -euo pipefail

export HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"
export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

WORK="${TEST_TMPDIR:-$(mktemp -d)}/lean_verify"
rm -rf "$WORK"
mkdir -p "$WORK/arch-abi/lean" "$WORK/arch-x86/lean"

# Copy hand-written Lean specs and proofs (dereferencing Bazel runfiles symlinks).
cp -rL arch-abi/lean/. "$WORK/arch-abi/lean/"
cp -rL arch-x86/lean/. "$WORK/arch-x86/lean/"
chmod -R u+w "$WORK"

# Extract ArchX86Core/{Types,Funs}.lean fresh from Rust sources in runfiles.
bash tools/extract_lean.sh "$WORK/arch-x86/lean"

# Build all Lean proofs and run the zero-trust axiom/sorry audit.
bash tools/audit_lean.sh "$WORK/arch-x86/lean" "$WORK/arch-abi/lean"
