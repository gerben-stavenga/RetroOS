"""Starlark rules for Charon + Aeneas Rust-to-Lean 4 extraction."""

def lean_extract(
        name,
        crate_name,
        crate_root,
        srcs,
        out_dir,
        deps_rlibs = [],
        includes = [],
        opaques = [],
        edition = "2024",
        visibility = None):
    """Extract a Rust crate (plus optional included workspace crates) into Lean 4 via Charon + Aeneas.

    Args:
        name: Target name.
        crate_name: Rust crate name to pass to charon (`--crate-name`).
        crate_root: Workspace-relative path to the crate root `.rs` file.
        srcs: List of source targets/files required by rustc/charon.
        out_dir: Package-relative output directory for `Types.lean` and `Funs.lean`.
        deps_rlibs: Ordered list of `(dep_crate_name, dep_crate_root, [extern_names])` tuples
            to pre-compile as MIR-preserving rlibs before invoking charon.
            `"bytemuck"` is automatically provided as a minimal no_std stub.
        includes: List of crate names to pass to `charon --include`.
        opaques: List of item patterns to pass to `charon --opaque`.
        edition: Rust edition (default `"2024"`).
        visibility: Target visibility.
    """
    rlib_cmds = []
    charon_externs = []
    for dep_name, dep_root, dep_externs in deps_rlibs:
        ext_flags = " ".join(
            ["--extern \"{e}=$$tmp/lib{e}.rlib\"".format(e = e) for e in dep_externs],
        )
        rlib_cmds.append(
            ("rustup run \"$$toolchain\" rustc --sysroot \"$$miri_dir\" " +
             "--crate-type=rlib --crate-name={name} -Z always-encode-mir -Z mir-opt-level=0 " +
             "--edition={ed} {ext} -L \"dependency=$$tmp\" {root} -o \"$$tmp/lib{name}.rlib\"").format(
                name = dep_name,
                ed = edition,
                ext = ext_flags,
                root = dep_root,
            ),
        )
        charon_externs.append("--extern \"{n}=$$tmp/lib{n}.rlib\"".format(n = dep_name))

    include_flags = " ".join(["--include '{}'".format(i) for i in includes])
    opaque_flags = " ".join(["--opaque '{}'".format(o) for o in opaques])
    extern_flags = " ".join(charon_externs)

    types_out = out_dir + "/Types.lean"
    funs_out = out_dir + "/Funs.lean"

    cmd = """
set -euo pipefail
export HOME="$${{HOME:-$$(getent passwd "$$(id -u)" | cut -d: -f6)}}"
export PATH="$$HOME/bin:$$HOME/.local/bin:$$HOME/.elan/bin:$$HOME/.cargo/bin:/usr/local/bin:$$PATH"

tmp="$$(mktemp -d)"
trap 'rm -rf "$$tmp"' EXIT

miri_dir="$$(ls -d "$$HOME/.cache/charon/miri-sysroot/"* | tail -n 1)"
toolchain="$$(basename "$$miri_dir")"

cat > "$$tmp/bm_derive.rs" <<'EOF'
extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro_derive(Pod)] pub fn pod(_: TokenStream) -> TokenStream {{ TokenStream::new() }}
#[proc_macro_derive(Zeroable)] pub fn zeroable(_: TokenStream) -> TokenStream {{ TokenStream::new() }}
EOF
rustup run "$$toolchain" rustc --crate-type=proc-macro --crate-name=bm_derive --edition=2021 \
  "$$tmp/bm_derive.rs" -o "$$tmp/libbm_derive.so"
cat > "$$tmp/bytemuck.rs" <<'EOF'
#![no_std]
pub use bm_derive::{{Pod, Zeroable}};
pub fn bytes_of<T>(_v: &T) -> &[u8] {{ &[] }}
pub fn bytes_of_mut<T>(_v: &mut T) -> &mut [u8] {{ &mut [] }}
EOF
rustup run "$$toolchain" rustc --sysroot "$$miri_dir" --crate-type=rlib --crate-name=bytemuck --edition=2021 \
  --extern "bm_derive=$$tmp/libbm_derive.so" -L "dependency=$$tmp" \
  "$$tmp/bytemuck.rs" -o "$$tmp/libbytemuck.rlib"

{rlib_block}

charon rustc --preset=aeneas \
  {include_flags} \
  {opaque_flags} \
  --dest-file "$$tmp/{crate_name}.llbc" \
  -- --crate-type=lib --crate-name={crate_name} --edition={edition} \
  {extern_flags} -L "dependency=$$tmp" \
  {crate_root}

mkdir -p "$$tmp/out"
aeneas -backend lean -loops-to-rec -filter-trait-methods -split-files \
  -dest "$$tmp/out" "$$tmp/{crate_name}.llbc"

cp "$$tmp/out/Types.lean" "$(location {types_out})"
cp "$$tmp/out/Funs.lean" "$(location {funs_out})"
""".format(
        rlib_block = "\n".join(rlib_cmds),
        include_flags = include_flags,
        opaque_flags = opaque_flags,
        crate_name = crate_name,
        edition = edition,
        extern_flags = extern_flags,
        crate_root = crate_root,
        types_out = types_out,
        funs_out = funs_out,
    )

    native.genrule(
        name = name,
        srcs = srcs,
        outs = [types_out, funs_out],
        local = True,
        cmd = cmd,
        visibility = visibility,
    )
