#!/usr/bin/env python3
"""Assemble one Verso site from native literate Lake artifacts.

The two Lake packages remain independent proof-build units. Verso's module
facet elaborates each original Lean module; its HTML renderer then receives
one module map spanning both packages, so names resolve across the ABI,
metal, and KVM documentation. This script never parses or renders Lean text.
"""
from pathlib import Path
import json
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parent.parent
PACKAGES = {
    "ArchAbi": ROOT / "arch-abi/lean",
    "X86": ROOT / "arch-x86/lean",
    "Kvm": ROOT / "arch-interp/lean",
    "Metal": ROOT / "arch-metal/lean",
    "ArchitectureOverview": ROOT / "arch-metal/lean",
}
METAL = PACKAGES["Metal"]
CONFIG = METAL / "architecture.toml"
BUILD = METAL / ".lake/build"
OUTPUT = BUILD / "architecture-html"


def main() -> None:
    with CONFIG.open("rb") as f:
        config = tomllib.load(f)
    modules = [t["module"] for t in config["targets"]]
    if len(set(modules)) != len(modules):
        raise ValueError("Duplicate module in architecture.toml")

    # Query each owner separately to reuse its cached module artifacts.
    paths: dict[str, tuple[Path, Path]] = {}
    for namespace, package in PACKAGES.items():
        selected = [m for m in modules if m.split(".", 1)[0] == namespace]
        if not selected:
            continue
        result = subprocess.run(
            ["lake", "-J", "query", *(f"{m}:literate" for m in selected)],
            cwd=package, text=True, stdout=subprocess.PIPE, check=True,
        )
        files = [Path(json.loads(line)) for line in result.stdout.splitlines()]
        if len(files) != len(selected):
            raise RuntimeError(f"Unexpected Lake results for {namespace}")
        for module, file in zip(selected, files, strict=True):
            path = (package / file).resolve()
            if not path.is_file():
                raise FileNotFoundError(path)
            # Guard against accidental mismatch between query results and names.
            if path.name != module.rsplit(".", 1)[-1] + ".json":
                raise RuntimeError(f"Unexpected artifact for {module}: {path}")
            paths[module] = (path, package)

    if set(paths) != set(modules):
        raise RuntimeError("Unknown architecture documentation module")
    BUILD.mkdir(parents=True, exist_ok=True)
    mapping = BUILD / "architecture-module-map"
    mapping.write_text("".join(
        f"{module}\t{paths[module][0]}\t{paths[module][1]}\n"
        for module in modules
    ), encoding="utf-8")

    subprocess.run(
        ["lake", "exe", "verso-literate-html",
         str(OUTPUT), str(mapping), str(CONFIG)],
        cwd=METAL, check=True,
    )
    if not (OUTPUT / "index.html").is_file():
        raise RuntimeError("Verso did not produce an index")
    print(OUTPUT / "index.html")


if __name__ == "__main__":
    main()
