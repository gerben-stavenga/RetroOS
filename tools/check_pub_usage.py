#!/usr/bin/env python3
"""Find `pub` Rust items in a Bazel crate that are unused by outside crates.

Uses `bazelisk query` to obtain the exact source files of the target crate and
every first-party reverse-dependent crate (including `rust_test` targets), strips
comments and string literals, and classifies each `pub` item as:

  - DEAD          : identifier appears nowhere else, even inside its own crate
  - INTERNAL_ONLY : referenced inside its own crate, never in any outside crate
  - EXTERNAL      : referenced by at least one outside crate

With `--fix`, rewrites `pub ` -> `pub(crate) ` on DEAD / INTERNAL_ONLY items so
`rustc`'s built-in `dead_code` lint can verify and flag truly unused code with
full compiler precision.

Examples:
  tools/check_pub_usage.py //kernel:kernel --path kernel/src/kernel/dos
  tools/check_pub_usage.py //kernel:kernel --only dead
  tools/check_pub_usage.py //lib:lib --only internal
  tools/check_pub_usage.py //kernel:kernel --path kernel/src/kernel/dos --fix
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

RUST_KINDS = "rust_library|rust_binary|rust_static_library|rust_proc_macro|rust_test"

# Matches a `pub` item declaration at the start of a line (not `pub(...)`).
PUB_ITEM_RE = re.compile(
    r"^(?P<indent>[ \t]*)"
    r"pub[ \t]+"
    r"(?P<quals>(?:(?:async|unsafe|const|default|extern(?:\s+\"[^\"]*\")?)[ \t]+)*)"
    r"(?P<kind>fn|struct|enum|trait|const|static|type|mod)\b"
    r"[ \t]+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)

IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


@dataclass
class PubItem:
    file: Path
    line: int
    kind: str
    name: str
    internal_refs: int
    external_crates: list[str]
    no_mangle: bool = False

    @property
    def status(self) -> str:
        if self.no_mangle:
            return "EXPORT"
        if self.external_crates:
            return "EXTERNAL"
        if self.internal_refs == 0:
            return "DEAD"
        return "INTERNAL_ONLY"


def find_bazel() -> str:
    for cand in (
        os.environ.get("BAZEL"),
        shutil.which("bazelisk"),
        "/home/priv-gerben/bin/bazelisk",
        shutil.which("bazel"),
    ):
        if cand and os.path.exists(cand):
            return cand
    sys.exit("error: could not find bazelisk or bazel in PATH")


def bazel_query_xml(bazel: str, repo: Path, expr: str) -> ET.Element:
    proc = subprocess.run(
        [bazel, "query", "--output=xml", "--keep_going", expr],
        cwd=repo,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if not proc.stdout.strip():
        sys.exit(f"bazel query failed ({proc.returncode}):\n{proc.stderr}")
    return ET.fromstring(proc.stdout)


def label_to_path(repo: Path, label: str) -> Path | None:
    if not label.startswith("//") or label.startswith("//external"):
        return None
    pkg, _, name = label[2:].partition(":")
    p = repo / pkg / name if pkg else repo / name
    return p if p.suffix == ".rs" and p.is_file() else None


def extract_target_files(root: ET.Element, repo: Path) -> dict[str, set[Path]]:
    targets: dict[str, set[Path]] = {}
    for rule in root.findall("rule"):
        name = rule.attrib["name"]
        if name.startswith("@") or name.startswith("//third_party"):
            continue
        files: set[Path] = set()
        for lst in rule.findall("list"):
            if lst.attrib.get("name") in ("srcs", "compile_data"):
                for lbl in lst.findall("label"):
                    p = label_to_path(repo, lbl.attrib["value"])
                    if p is not None:
                        files.add(p.resolve())
        targets[name] = files
    return targets


def strip_rust_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces, preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        # Line comment
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            continue
        # Block comment (supports nesting)
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        if c in ("r", "b", "c"):
            j = i
            if c in ("b", "c") and j + 1 < n and src[j + 1] == "r":
                j += 1
            if src[j] == "r":
                k = j + 1
                while k < n and src[k] == "#":
                    k += 1
                if k < n and src[k] == '"':
                    hashes = k - (j + 1)
                    end_delim = '"' + "#" * hashes
                    i = k + 1
                    out.append(" ")
                    while i < n:
                        if src.startswith(end_delim, i):
                            i += len(end_delim)
                            break
                        if src[i] == "\n":
                            out.append("\n")
                        i += 1
                    continue
        # Normal / byte / c string literal
        if c == '"' or (c in ("b", "c") and i + 1 < n and src[i + 1] == '"'):
            i += 2 if c != '"' else 1
            out.append(" ")
            while i < n:
                if src[i] == "\\":
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            continue
        # Char literal (avoid lifetimes like `'a` or `'static`)
        if c == "'" and i + 2 < n:
            if src[i + 1] == "\\" and i + 3 < n:
                end = src.find("'", i + 2)
                if end != -1 and end - i <= 12 and "\n" not in src[i:end]:
                    out.append(" ")
                    i = end + 1
                    continue
            elif src[i + 2] == "'":
                out.append(" ")
                i += 3
                continue
        out.append(c)
        i += 1
    return "".join(out)


def count_idents(clean_src: str) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for m in IDENT_RE.finditer(clean_src):
        counts[m.group(0)] += 1
    return counts


def find_pub_items(path: Path, clean_src: str) -> list[tuple[int, str, str, bool]]:
    """Return list of (1-based line, kind, name, is_no_mangle) for `pub` items."""
    items: list[tuple[int, str, str, bool]] = []
    lines = clean_src.splitlines()
    recent_no_mangle = False
    extern_depth = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if extern_depth > 0:
            extern_depth += line.count("{") - line.count("}")
            if extern_depth < 0:
                extern_depth = 0
            continue
        if re.match(r"^(?:unsafe\s+)?extern\b[^;{]*\{", stripped):
            extern_depth = line.count("{") - line.count("}")
            recent_no_mangle = False
            continue
        if not stripped:
            continue
        if stripped.startswith("#["):
            if "no_mangle" in stripped or "export_name" in stripped or "link_section" in stripped:
                recent_no_mangle = True
            continue
        m = PUB_ITEM_RE.match(line)
        if m:
            items.append((idx, m.group("kind"), m.group("name"), recent_no_mangle))
        recent_no_mangle = False
    return items


def rewrite_pub_to_pub_crate(items: list[PubItem]) -> int:
    by_file: dict[Path, set[int]] = defaultdict(set)
    for item in items:
        by_file[item.file].add(item.line)
    changed = 0
    for path, line_nos in by_file.items():
        lines = path.read_text().splitlines(keepends=True)
        modified = False
        for ln in line_nos:
            orig = lines[ln - 1]
            new = re.sub(r"^([ \t]*)pub(?=[ \t]+)", r"\1pub(crate)", orig, count=1)
            if new != orig:
                lines[ln - 1] = new
                changed += 1
                modified = True
        if modified:
            path.write_text("".join(lines))
    return changed


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="Bazel Rust target to analyze (e.g. //kernel:kernel)")
    ap.add_argument("--path", help="Restrict reported items to files under this repo-relative prefix")
    ap.add_argument(
        "--only",
        choices=("all", "unused-external", "dead", "internal", "external"),
        default="unused-external",
        help="Which items to print (default: unused-external = DEAD + INTERNAL_ONLY)",
    )
    ap.add_argument(
        "--kind",
        action="append",
        help="Filter by item kind (fn, struct, enum, trait, const, static, type, mod); repeatable",
    )
    ap.add_argument(
        "--fix",
        action="store_true",
        help="Rewrite `pub ` -> `pub(crate) ` on matching DEAD/INTERNAL_ONLY items",
    )
    ap.add_argument(
        "--summary",
        action="store_true",
        help="Print only per-file summary counts instead of individual items",
    )
    args = ap.parse_args()

    repo = Path.cwd().resolve()
    bazel = find_bazel()

    # 1. Query target crate and all first-party reverse dependents.
    target_xml = bazel_query_xml(bazel, repo, args.target)
    target_map = extract_target_files(target_xml, repo)
    if args.target not in target_map:
        sys.exit(f"error: target {args.target!r} not found or has no .rs srcs")
    crate_files = target_map[args.target]

    rdeps_expr = f'kind("{RUST_KINDS}", rdeps(//..., {args.target})) except {args.target}'
    rdeps_xml = bazel_query_xml(bazel, repo, rdeps_expr)
    ext_targets = extract_target_files(rdeps_xml, repo)

    # Exclude files that belong to the target crate itself, except `main.rs`
    # entrypoints of separate `rust_binary` targets (which may be swept up by a
    # library's `glob(["src/**/*.rs"])`).
    ext_crate_files: dict[str, set[Path]] = {}
    for tname, files in ext_targets.items():
        other = {f for f in files if f not in crate_files or f.name == "main.rs"}
        if other:
            ext_crate_files[tname] = other

    # 2. Parse & tokenize target crate files.
    internal_ident_counts: dict[str, int] = defaultdict(int)
    file_pub_items: list[tuple[Path, int, str, str, bool]] = []
    for path in sorted(crate_files):
        clean = strip_rust_comments_and_strings(path.read_text(errors="replace"))
        for ident, cnt in count_idents(clean).items():
            internal_ident_counts[ident] += cnt
        for ln, kind, name, no_mangle in find_pub_items(path, clean):
            file_pub_items.append((path, ln, kind, name, no_mangle))

    # 3. Tokenize external crate files.
    ext_ident_crates: dict[str, list[str]] = defaultdict(list)
    clean_cache: dict[Path, set[str]] = {}
    for tname in sorted(ext_crate_files):
        t_idents: set[str] = set()
        for path in ext_crate_files[tname]:
            if path not in clean_cache:
                clean = strip_rust_comments_and_strings(path.read_text(errors="replace"))
                clean_cache[path] = set(IDENT_RE.findall(clean))
            t_idents |= clean_cache[path]
        for ident in t_idents:
            ext_ident_crates[ident].append(tname)

    # 4. Classify items.
    path_prefix = (repo / args.path).resolve() if args.path else None
    kinds = set(args.kind) if args.kind else None

    results: list[PubItem] = []
    for path, ln, kind, name, no_mangle in file_pub_items:
        if path_prefix is not None:
            try:
                path.relative_to(path_prefix)
            except ValueError:
                if path != path_prefix:
                    continue
        if kinds is not None and kind not in kinds:
            continue
        # Subtract 1 for the declaration itself.
        int_refs = max(0, internal_ident_counts[name] - 1)
        ext = ext_ident_crates.get(name, [])
        item = PubItem(
            file=path,
            line=ln,
            kind=kind,
            name=name,
            internal_refs=int_refs,
            external_crates=ext,
            no_mangle=no_mangle,
        )
        status = item.status
        if args.only == "unused-external" and status not in ("DEAD", "INTERNAL_ONLY"):
            continue
        if args.only == "dead" and status != "DEAD":
            continue
        if args.only == "internal" and status != "INTERNAL_ONLY":
            continue
        if args.only == "external" and status != "EXTERNAL":
            continue
        results.append(item)

    # 5. Print report.
    print(
        f"# Target: {args.target} ({len(crate_files)} files), "
        f"external rdeps: {len(ext_crate_files)} ({', '.join(sorted(ext_crate_files)) or 'none'})"
    )
    dead_cnt = sum(1 for r in results if r.status == "DEAD")
    int_cnt = sum(1 for r in results if r.status == "INTERNAL_ONLY")
    ext_cnt = sum(1 for r in results if r.status == "EXTERNAL")
    print(f"# Matched {len(results)} pub items: DEAD={dead_cnt}, INTERNAL_ONLY={int_cnt}, EXTERNAL={ext_cnt}")

    if args.summary:
        by_file: dict[Path, list[PubItem]] = defaultdict(list)
        for r in results:
            by_file[r.file].append(r)
        for f, items in sorted(by_file.items(), key=lambda kv: -len(kv[1])):
            rel = f.relative_to(repo)
            d = sum(1 for i in items if i.status == "DEAD")
            i_only = sum(1 for i in items if i.status == "INTERNAL_ONLY")
            print(f"{len(items):4d}  (dead={d:2d}, internal={i_only:3d})  {rel}")
    else:
        for r in results:
            rel = r.file.relative_to(repo)
            if r.status == "EXTERNAL":
                extra = f"used by {', '.join(r.external_crates)}"
            elif r.status == "DEAD":
                extra = "0 internal, 0 external"
            else:
                extra = f"{r.internal_refs} internal, 0 external"
            print(f"{r.status:13s}  {rel}:{r.line}  pub {r.kind} {r.name}  ({extra})")

    if args.fix:
        fixable = [r for r in results if r.status in ("DEAD", "INTERNAL_ONLY")]
        n = rewrite_pub_to_pub_crate(fixable)
        print(f"# Rewrote {n} items from `pub` -> `pub(crate)`. Run `bazelisk build` to let rustc verify & flag dead code.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
