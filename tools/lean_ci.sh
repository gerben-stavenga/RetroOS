#!/usr/bin/env bash
# CI gate for the Lean proofs in arch-abi/lean and arch-metal/lean.
#
#   tools/lean_ci.sh proofs   Build both Lean projects. The build runs each
#                             project's Audit.lean, which fails on sorryAx, an
#                             unreviewed axiom, an unregistered headline theorem,
#                             or a headline that assumes an internal invariant.
#   tools/lean_ci.sh docs     Render the unified ABI, metal and KVM Verso site after proofs.
#   tools/lean_ci.sh drift    Re-extract the Rust with Charon + Aeneas and fail
#                             if the committed *Core.lean files change, i.e. the
#                             proofs no longer describe the current Rust.
#
# Proof and extraction modes use the Aeneas revision pinned in arch-abi/lean/aeneas-rev.
# `proofs` expects the Aeneas Lean backend at $AENEAS_DIR (default ~/.aeneas);
# in CI it is cloned there at the pinned revision. `drift` expects `charon` and
# `aeneas` binaries of that revision on PATH.
set -euo pipefail

export PATH="$HOME/.elan/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REV="$(tr -d '[:space:]' < "$ROOT/arch-abi/lean/aeneas-rev")"
AENEAS_DIR="${AENEAS_DIR:-$HOME/.aeneas}"
BACKEND="$AENEAS_DIR/backends/lean"
LEAN_PROJECTS=(arch-abi/lean arch-x86/lean arch-interp/lean arch-metal/lean)

die() { echo "lean_ci: $*" >&2; exit 1; }

fetch_aeneas() {
    if [ ! -d "$AENEAS_DIR/.git" ]; then
        [ "${CI:-}" = true ] || die "no Aeneas checkout at $AENEAS_DIR (set AENEAS_DIR)"
        git init --quiet "$AENEAS_DIR"
        git -C "$AENEAS_DIR" remote add origin https://github.com/AeneasVerif/aeneas.git
    fi
    if [ "$(git -C "$AENEAS_DIR" rev-parse HEAD 2>/dev/null || true)" != "$REV" ]; then
        # Never move a developer's checkout; only CI fetches the pinned revision.
        [ "${CI:-}" = true ] || die "$AENEAS_DIR is not at the pinned revision $REV"
        git -C "$AENEAS_DIR" fetch --quiet --depth 1 origin "$REV"
        git -C "$AENEAS_DIR" checkout --quiet FETCH_HEAD
    fi
}

# The committed lakefiles name the Aeneas backend by absolute path. Point them
# at this machine's checkout (a no-op on the machine that wrote them).
point_lakefiles_at_backend() {
    local project file current
    for project in "${LEAN_PROJECTS[@]}"; do
        file="$ROOT/$project/lakefile.toml"
        current="$(sed -n 's/^path = "\(.*\.aeneas\/backends\/lean\)"$/\1/p' "$file")"
        [ -n "$current" ] || die "$file has no Aeneas backend path to rewrite"
        if [ "$current" != "$BACKEND" ]; then
            sed -i "s|^path = \"$current\"\$|path = \"$BACKEND\"|" "$file"
        fi
        grep -q "^path = \"$BACKEND\"\$" "$file" || die "failed to rewrite $file"
    done
}

proofs() {
    local f
    for f in \
        arch-abi/lean/ArchAbi/MappingCore.lean \
        arch-abi/lean/ArchAbi/PageSupplyCore.lean \
        arch-x86/lean/X86/DescriptorsCore.lean \
        arch-x86/lean/X86/PagingCore.lean \
        arch-x86/lean/X86/PfCore.lean \
        arch-x86/lean/X86/TrapCore.lean \
        arch-x86/lean/X86/X86MappingCore.lean; do
        [ -f "$ROOT/$f" ] || die "missing generated $f — run 'bazelisk test //tools:lean_proofs' (or 'LEAN_EXTRACT_ONLY=1 arch-x86/lean/run.sh')"
    done
    fetch_aeneas
    point_lakefiles_at_backend
    (cd "$BACKEND" && lake exe cache get && lake build)
    local project
    for project in "${LEAN_PROJECTS[@]}"; do
        mkdir -p "$ROOT/$project/.lake"
        # Share the backend's Mathlib build instead of rebuilding it (as run.sh does).
        [ -e "$ROOT/$project/.lake/packages" ] ||
            ln -s "$BACKEND/.lake/packages" "$ROOT/$project/.lake/packages"
    done
    local log
    log="$(mktemp)"
    (cd "$ROOT/arch-abi/lean" && lake build && lake build ArchAbi.Audit) 2>&1 | tee -a "$log"
    (cd "$ROOT/arch-x86/lean" && lake build && lake build X86.Audit) 2>&1 | tee -a "$log"
    (cd "$ROOT/arch-interp/lean" && lake build && lake build Kvm.Audit) 2>&1 | tee -a "$log"
    (cd "$ROOT/arch-metal/lean" && lake build && lake build Metal.Audit) 2>&1 | tee -a "$log"
    # Guard against an audit silently dropping out of the build graph.
    grep -q 'ArchAbi/Audit.lean.*audit passed' "$log" || die "arch-abi audit did not run"
    grep -q 'X86/Audit.lean.*audit passed' "$log" || die "arch-x86 audit did not run"
    grep -q 'Kvm/Audit.lean.*audit passed' "$log" || die "arch-interp (Kvm) audit did not run"
    grep -q 'Metal/Audit.lean.*audit passed' "$log" || die "arch-metal audit did not run"
}

docs() {
    # The proof mode prepares Aeneas and the shared Lake dependency cache.
    python3 "$ROOT/tools/lean_docs.py"
}

drift() {
    command -v charon >/dev/null || die "charon not on PATH"
    command -v aeneas >/dev/null || die "aeneas not on PATH"
    case "$(aeneas -version 2>&1)" in
        *"${REV:0:7}"*) ;;
        *) die "aeneas on PATH is not the pinned revision $REV" ;;
    esac
    # Checksum every source file before and after extraction, so the check
    # reports exactly what extraction changed (also in a dirty working tree).
    snapshot() {
        (cd "$ROOT" && find arch-abi/lean arch-x86/lean arch-interp/lean arch-metal/lean -path '*/.lake' -prune -o \
            -type f ! -name '*.llbc' -print0 | sort -z | xargs -0 sha256sum)
    }
    local before after
    before="$(snapshot)"
    # arch-x86's run.sh regenerates arch-abi's extraction first.
    LEAN_EXTRACT_ONLY=1 "$ROOT/arch-x86/lean/run.sh"
    after="$(snapshot)"
    if [ "$before" != "$after" ]; then
        diff <(echo "$before") <(echo "$after") || true
        git -C "$ROOT" --no-pager diff --stat -- arch-abi/lean arch-x86/lean arch-interp/lean arch-metal/lean
        die "extraction changed the Lean files above: the proofs no longer match the Rust. \
Re-run arch-x86/lean/run.sh, fix any broken proofs, and commit the result."
    fi
    echo "lean_ci: extraction reproduces the Lean files exactly"
}

case "${1:-}" in
    proofs) proofs ;;
    docs) docs ;;
    drift) drift ;;
    *) die "usage: $0 proofs|docs|drift" ;;
esac
