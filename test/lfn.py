#!/usr/bin/env python3
"""Exercise the LFN guest ABI in a disposable hosted directory."""
import os
import pathlib
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(*args):
    subprocess.run([str(arg) for arg in args], cwd=ROOT, check=True)


def main():
    engine = os.environ.get("ENGINE", "tcg")
    if engine not in ("tcg", "kvm"):
        raise SystemExit(f"Unknown ENGINE: {engine}")
    target = "retroos-host-kvm" if engine == "kvm" else "retroos-host"
    with tempfile.TemporaryDirectory(prefix="retroos-lfn-") as directory:
        root = pathlib.Path(directory)
        # Repeat the same DOS probe with a shared host root: the 200-byte
        # component in stage 6 plus the native mount prefix exceeds 256 bytes.
        prefix = root / ("host-prefix-" + "x" * 40)
        for drive, mount_args in ((root, ["--directory", root]),
                                  (prefix, ["--directory", "/", "--host-c-root", prefix])):
            (drive / "TESTS").mkdir(parents=True)
            shutil.copyfile(ROOT / "bazel-bin/test/dos/lfnprobe/LFNPROBE.COM", drive / "TESTS/LFNPROBE.COM")
            run("python3", "test/hosted_test.py", *mount_args,
                "--host-bin", ROOT / "bazel-bin/kernel" / target, "--screenshot", drive / "screen.txt",
                "--cmd", "TESTS/LFNPROBE.COM", "--expect-log", "LFN-ALL-OK",
                "--forbid-log", "LFN-FAIL", "--settle", "5", "--timeout", "25")


if __name__ == "__main__":
    main()
