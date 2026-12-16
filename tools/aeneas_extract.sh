#!/usr/bin/env bash
# Shared helper invoked by Bazel `local` genrules in arch-abi/lean and arch-x86/lean.
# Usage:
#   tools/aeneas_extract.sh rlib <arch_abi_lib_rs> <out_rlib>
#   tools/aeneas_extract.sh extract <crate_name> <root_rs> <out_lean> [-- <extra charon/rustc args>...]
set -euo pipefail

HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"
export HOME
export PATH="$HOME/bin:$HOME/.local/bin:$HOME/.elan/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

mode="$1"
shift

case "$mode" in
  rlib)
    lib_rs="$1"
    out_rlib="$2"
    miri_dir="$(ls -d "$HOME/.cache/charon/miri-sysroot/"* | tail -n 1)"
    toolchain="$(basename "$miri_dir")"
    rustup run "$toolchain" rustc \
      --sysroot "$miri_dir" --crate-type=rlib --crate-name=arch_abi \
      -Z always-encode-mir -Z mir-opt-level=0 \
      --cfg charon_extract --edition=2024 "$lib_rs" -o "$out_rlib"
    ;;
  extract)
    crate_name="$1"
    root_rs="$2"
    out_lean="$3"
    shift 3
    charon_flags=()
    rustc_flags=()
    in_rustc=0
    for arg in "$@"; do
      if [ "$arg" = "--" ]; then
        in_rustc=1
      elif [ "$in_rustc" = 1 ]; then
        rustc_flags+=("$arg")
      else
        charon_flags+=("$arg")
      fi
    done

    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    llbc="$tmp/${crate_name}.llbc"
    charon rustc --preset=aeneas \
      "${charon_flags[@]}" \
      --dest-file "$llbc" \
      -- --crate-type=lib --crate-name="$crate_name" "${rustc_flags[@]}" "$root_rs"
    aeneas -backend lean -dest "$tmp/out" "$llbc"
    # Aeneas writes <PascalCaseCrateName>.lean inside $tmp/out.
    gen="$(ls "$tmp/out"/*.lean)"
    if [ "$crate_name" = "arch_x86_core" ]; then
      python3 - "$gen" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
for old, new in [
    ("arch_abi.event.KernelEvent", "arch_abi.event.X86KernelEvent"),
    ("arch_abi.page_entry.Backing", "arch_abi.page_entry.X86Backing"),
    ("arch_abi.page_entry.PageEntry", "arch_abi.page_entry.X86PageEntry"),
    ("arch_abi.page_entry.EncodingError", "arch_abi.page_entry.X86EncodingError"),
    ("arch_abi.page_entry.X86PteFormat", "arch_abi.page_entry.X86CorePteFormat"),
    ("arch_abi.mapping.MappingError", "arch_abi.mapping.X86MappingError"),
    ("arch_abi.mapping.Protection", "arch_abi.mapping.X86Protection"),
    ("arch_abi.mapping.Missing", "arch_abi.mapping.X86Missing"),
    ("arch_abi.mapping.Edit", "arch_abi.mapping.X86Edit"),
    ("arch_abi.mapping.Access", "arch_abi.mapping.X86Access"),
]:
    s = s.replace(old, new)
open(p, "w").write(s)
PY
    fi
    cp "$gen" "$out_lean"
    ;;
  *)
    echo "usage: $0 rlib|extract ..." >&2
    exit 1
    ;;
esac
