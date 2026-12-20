#!/usr/bin/env python3
"""Hosted (interpreter) test driver for RetroOS.

Boots the headless `retroos-host` binary, optionally drives timed keyboard
input on its stdin (the host turns stdin bytes into PC scancodes — see
kernel/src/main.rs spawn_keyboard), then asserts on the kernel debug log
(stderr) and/or the VGA text-screen snapshot (--screenshot).

This is the CI-friendly way to exercise the OS end-to-end with no QEMU/KVM:
the software CPU runs as an ordinary host process, so it works on any runner.

Two shapes:
  * direct launch  — `--cmd GAMES/DOOMS/DOOM.EXE`, drive menu keys, assert the
                     game reached its main loop without a kernel panic.
  * boot to DN     — no --cmd; the OS boots into Dos Navigator. Drive arrows +
                     Enter to launch a highlighted program, assert via the text
                     screenshot. (Also the regression repro for "Enter in DN".)

Keyboard bytes are raw terminal bytes: printable ASCII, '\\r' = Enter,
'\\x1b' = Esc, and ANSI arrow sequences '\\x1b[A/B/C/D' (Up/Down/Right/Left) —
exactly what a real terminal would send, which spawn_keyboard already decodes.

Exit code 0 = PASS, 1 = FAIL.
"""

import argparse
import os
import subprocess
import sys
import json
import shutil
import tarfile
import tempfile
import threading
import time

from artifacts import artifact_path

HOST_LABELS = ("//kernel:retroos-host", "//kernel:retroos-host-kvm")


def declared_host_bin():
    """The one hosted binary the Bazel test target declared."""
    declared = json.loads(os.environ["RETROOS_TEST_ARTIFACTS"])
    hosts = [label for label in HOST_LABELS if label in declared]
    if len(hosts) != 1:
        sys.exit(f"hosted_test: declare exactly one of {HOST_LABELS} on the test target")
    return str(artifact_path(hosts[0]))

# Named key tokens for the --keys script (semicolon-separated). Anything not a
# token is sent as its literal bytes.
KEYS = {
    "ENTER": b"\r",
    "ESC": b"\x1b",
    "UP": b"\x1b[A",
    "DOWN": b"\x1b[B",
    "RIGHT": b"\x1b[C",
    "LEFT": b"\x1b[D",
    "TAB": b"\t",
    "SPACE": b" ",
}


def parse_keys(script):
    """A key script is 'tok,tok,...' where a tok is NAME, 'wait:SECS', or text.

    e.g. 'DOWN,DOWN,wait:0.5,ENTER' moves down twice, waits, presses Enter.
    Returns a list of ('key', bytes) / ('wait', secs) actions.
    """
    actions = []
    if not script:
        return actions
    for tok in script.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if tok.startswith("wait:"):
            actions.append(("wait", float(tok[5:])))
        elif tok in KEYS:
            actions.append(("key", KEYS[tok]))
        else:
            actions.append(("key", tok.encode()))
    return actions


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd", help="DOS program to launch headless (else boots to DN)")
    ap.add_argument("--cwd", help="working directory on the guest disk")
    ap.add_argument("--directory",
                    help="host directory to mount as root (instead of --root/--file)")
    ap.add_argument("--root", action="append", default=[],
                    help="declared tar artifact unpacked into a private root (repeatable)")
    ap.add_argument("--file", action="append", default=[],
                    help="LABEL=PATH: copy a declared artifact into the private root (repeatable)")
    ap.add_argument("--until-exit", action="store_true",
                    help="the program ends the run itself; wait for the host to exit")
    ap.add_argument("--host-c-root", help="host directory to expose as DOS C: when using a shared root")
    ap.add_argument("--keys", default="",
                    help="comma-separated key script, e.g. 'DOWN,wait:1,ENTER'")
    ap.add_argument("--settle", type=float, default=2.0,
                    help="seconds to wait before the first keystroke")
    ap.add_argument("--timeout", type=float, default=30.0,
                    help="hard cap on the run")
    ap.add_argument("--screenshot", help="write the final VGA text screen here")
    ap.add_argument("--expect-screen", action="append", default=[],
                    help="substring that MUST appear in the screenshot (repeatable)")
    ap.add_argument("--expect-log", action="append", default=[],
                    help="substring that MUST appear in the kernel log (repeatable)")
    # "panicked at" = a host-binary Rust panic (e.g. the KVM engine failing
    # bring-up); "KERNEL PANIC" = the guest kernel's own panic handler.
    ap.add_argument("--forbid-log", action="append",
                    default=["KERNEL PANIC", "panicked at"],
                    help="substring that must NOT appear in the log (repeatable)")
    ap.add_argument("--host-bin",
                    help="hosted binary to drive (default: the one the Bazel target declares)")
    args = ap.parse_args()
    if "RETROOS_TEST_ARTIFACTS" not in os.environ:
        sys.exit("hosted_test: run through Bazel (bazelisk test //tests:<target>), "
                 "which builds and declares every input")

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)
    host_bin = args.host_bin or declared_host_bin()
    if not os.path.exists(host_bin):
        sys.exit(f"hosted_test: {host_bin} missing — "
                 "declare the hosted binary on the Bazel test target")

    private = tempfile.mkdtemp(prefix="hosted-")
    if args.directory is None:
        if not (args.root or args.file):
            sys.exit("hosted_test: give --directory, or --root/--file artifacts")
        args.directory = os.path.join(private, "root")
        os.mkdir(args.directory)
        for label in args.root:
            with tarfile.open(artifact_path(label)) as tar:
                tar.extractall(args.directory, filter="tar")
        for spec in args.file:
            label, dest = spec.split("=", 1)
            target = os.path.join(args.directory, dest)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copyfile(artifact_path(label), target)
        # Artifacts are read-only; the guest writes its root (configs, saves).
        for parent, dirs, files in os.walk(args.directory):
            for name in dirs + files:
                path = os.path.join(parent, name)
                if not os.path.islink(path):
                    os.chmod(path, os.lstat(path).st_mode | 0o200)
    # A fresh private path: a screenshot from another run can never satisfy
    # --expect-screen (a stale one once masked a binary that crashed on startup).
    shot = args.screenshot or os.path.join(private, "shot.txt")
    cmdline = [host_bin, "--screenshot", shot]
    if args.cmd:
        cmdline += ["--cmd", args.cmd]
        cmdline += ["--cwd", args.cwd or (os.path.dirname(args.cmd) + "/")]
    if args.host_c_root:
        cmdline += ["--host-c-root", args.host_c_root]
    cmdline.append(args.directory)

    # Drive keys on stdin; capture the kernel log from stderr (the 0xE9 sink)
    # as it arrives, so a log-only test can end once its verdict is in.
    proc = subprocess.Popen(cmdline, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE)
    chunks = []
    reader = threading.Thread(target=lambda: chunks.extend(iter(lambda: proc.stderr.read1(65536), b"")),
                              daemon=True)
    reader.start()

    def log_text():
        return b"".join(chunks).decode("utf-8", "replace")

    # The run is decided once every expected line is in (pass) or a
    # forbidden one is (fail). Screen checks need the settled screen.
    log_only = bool(args.expect_log) and not args.expect_screen and not args.screenshot
    def decided():
        if not log_only:
            return False
        log = log_text()
        return (all(s in log for s in args.expect_log)
                or any(s in log for s in args.forbid_log))

    def wait(secs):
        """Sleep `secs` (capped by the deadline); True once the run is decided."""
        end = min(time.time() + secs, deadline)
        while time.time() < end:
            if decided():
                return True
            time.sleep(0.1)
        return decided()

    deadline = time.time() + args.timeout
    done = False
    try:
        if args.until_exit:
            # The program shuts the host down itself: a clean exit is the pass path.
            try:
                proc.wait(timeout=args.timeout)
            except subprocess.TimeoutExpired:
                pass
        else:
            time.sleep(min(args.settle, args.timeout))
        for kind, val in ([] if args.until_exit else parse_keys(args.keys)):
            if time.time() > deadline:
                break
            if kind == "wait":
                if wait(val):
                    done = True
                    break
            else:
                try:
                    proc.stdin.write(val)
                    proc.stdin.flush()
                except BrokenPipeError:
                    break
                time.sleep(0.15)  # let the guest service the keystroke
        # Let the screenshot watcher (1 Hz) capture the settled screen.
        remaining = max(0.0, deadline - time.time())
        if not (args.until_exit or done):
            wait(min(1.5, remaining))
    finally:
        # The host binary runs until we stop it; if it is already gone, it
        # crashed or aborted — that is a failure in itself, never a pass.
        died_early = proc.poll()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        reader.join(timeout=5)
        log = log_text()

    screen = ""
    if os.path.exists(shot):
        with open(shot, encoding="utf-8", errors="replace") as f:
            screen = f.read()

    fails = []
    if args.until_exit:
        if died_early is None:
            fails.append(f"host binary still running after {args.timeout}s")
        elif died_early != 0:
            fails.append(f"host binary exited with code {died_early}")
    elif died_early is not None:
        fails.append(f"host binary exited early (code {died_early})")
    for s in args.forbid_log:
        if s in log:
            fails.append(f"log contained forbidden {s!r}")
    for s in args.expect_log:
        if s not in log:
            fails.append(f"log missing expected {s!r}")
    for s in args.expect_screen:
        if s not in screen:
            fails.append(f"screen missing expected {s!r}")

    if fails:
        print("FAIL:", "; ".join(fails))
        out_dir = os.environ.get("TEST_UNDECLARED_OUTPUTS_DIR")
        if out_dir:
            with open(os.path.join(out_dir, "kernel.log"), "w") as f:
                f.write(log)
        lines = log.splitlines()
        # Register dumps can push the actual panic out of a short tail.
        # Keep the panic and its complete diagnostic in CI failure output.
        panic = next((i for i, line in enumerate(lines) if "panicked at" in line), None)
        start = max(0, panic - 1) if panic is not None else max(0, len(lines) - 20)
        print("--- panic diagnostic ---" if panic is not None else "--- last 20 log lines ---")
        print("\n".join(lines[start:]))
        if screen:
            print("--- screen ---")
            print(screen)
        sys.exit(1)
    print(f"PASS: {args.cmd or 'DN boot'} "
          f"({len(args.expect_log)} log + {len(args.expect_screen)} screen checks)")


if __name__ == "__main__":
    main()
