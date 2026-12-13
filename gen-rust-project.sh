#!/bin/bash
# Regenerate rust-project.json for rust-analyzer
# Run this after adding/removing crates or changing dependencies

set -e
BAZEL="${BAZEL:-$(command -v bazelisk || command -v bazel)}"
"$BAZEL" run @rules_rust//tools/rust_analyzer:gen_rust_project \
    --config=host -- \
    --bazel "$BAZEL" --config=host \
    //arch-abi:arch-abi //arch-abi:arch_abi_test_host \
    //arch-x86:arch-x86 //arch-x86:boot_mem_test_host \
    //arch-metal:arch-metal //arch-metal:smp_example //arch-metal:physical_memory \
    //arch-interp:vm_abi //arch-interp:arch-interp //arch-interp:arch-interp-kvm \
    //arch-interp/supervisor:vm_supervisor \
    //kernel:kernel //kernel:retroos-host-kvm \
    //lib:lib //lib/dos:all //lib/linux:all //lib/wine:all \
    //boot:boot //ext4:all //klog:all //play:all

# Workaround for the ongoing rules_rust rust-analyzer sysroot issue:
# https://github.com/bazelbuild/rules_rust/issues/3985
# Its analyzer repository contains rust-src but not compiled host libcore*.rlib;
# use the matching Bazel host sysroot and retain the analyzer rust-src path.
python3 - <<'PY'
import json
import subprocess
from pathlib import Path

project = Path("rust-project.json")
config = json.loads(project.read_text())
analyzer = Path(config["sysroot"])
version = subprocess.check_output(
    [analyzer / "bin/rustc", "--version"], text=True
).strip()
triples = {
    p.name for p in (analyzer / "lib/rustlib").iterdir()
    if p.is_dir() and (p / "bin").is_dir()
}

matches = []
for core in analyzer.parent.rglob("libcore-*.rlib"):
    triple = core.parents[1].name
    sysroot = core.parents[4]
    rustc = sysroot / "bin/rustc"
    if (triple in triples and rustc.is_file()
            and (sysroot / "libexec/rust-analyzer-proc-macro-srv").is_file()
            and subprocess.check_output([rustc, "--version"], text=True).strip() == version):
        matches.append((sysroot, triple))

if len(matches) != 1:
    raise SystemExit(f"expected one matching Bazel host sysroot, found {matches}")

config["sysroot"] = str(matches[0][0])

# rules_rust sets `source.include_dirs` to only the generated bazel-out dir when
# a crate has generated sources (e.g. arch-abi, kernel), hiding hand-written
# sibling modules from rust-analyzer unless the root_module's dir is included.
crates = config.get("crates", [])
arch_metal_idx = next(
    (i for i, c in enumerate(crates) if c.get("display_name") == "arch_metal"),
    None,
)
metal_crates = {"arch_x86", "arch_metal", "smp_example", "vm_supervisor", "kernel"}
for crate in crates:
    src = crate.get("source")
    if isinstance(src, dict) and "include_dirs" in src:
        root_dir = str(Path(crate["root_module"]).parent)
        if root_dir not in src["include_dirs"]:
            src["include_dirs"].insert(0, root_dir)
    # rules_rust injects cfg(test) into non-test libraries, which greys out
    # #[cfg(not(test))] runtime modules (like entry.rs::runtime).
    kind = crate.get("build", {}).get("target_kind")
    if kind != "test" and "cfg" in crate:
        crate["cfg"] = [c for c in crate["cfg"] if c != "test"]
    # Point bare-metal crates at a 32-bit x86 target so #[cfg(target_arch = "x86")]
    # is active and `kernel` resolves `extern crate arch_metal as arch`.
    name = crate.get("display_name")
    if name in metal_crates:
        crate["target"] = "i686-unknown-linux-musl"
    if name == "kernel" and arch_metal_idx is not None:
        deps = crate.setdefault("deps", [])
        if not any(d.get("name") == "arch_metal" for d in deps):
            deps.append({"crate": arch_metal_idx, "name": "arch_metal"})

print(f"Using Bazel host sysroot: {matches[0][0]} ({matches[0][1]})")
project.write_text(json.dumps(config, indent=2) + "\n")
PY

echo "rust-project.json regenerated with the Bazel host sysroot. Restart rust-analyzer to pick it up."
