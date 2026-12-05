#!/usr/bin/env python3
"""Check 16-bit DPMI INT 10h DAC blocks and saved default-vector chaining."""
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix='retroos-vga-pm-palette-') as directory:
        work = Path(directory)
        croot = work / 'c'
        croot.mkdir()
        shutil.copyfile(ROOT / 'bazel-bin/test/dos/svgaprobe/PMPAL.COM', croot / 'PMPAL.COM')
        subprocess.run(['tar', '-xf', str(ROOT / 'bazel-bin/hosted_runtime_tar.tar'),
                        '-C', str(work)], check=True)
        result = subprocess.run([
            str(ROOT / 'bazel-bin/kernel/retroos-host-kvm'),
            '--host-c-root', str(croot), '--boot-runtime', str(work / 'RETROOS'),
            '--cmd', str(croot / 'PMPAL.COM'), '--cwd', '/', '/',
        ], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=30, text=True)
        assert result.returncode == 0, result.stdout
        assert 'VGA-PM-PALETTE PASS' in result.stdout and '[mem] exit tid=1 code=0' in result.stdout, result.stdout
        assert 'VGA-PM-PALETTE FAIL' not in result.stdout, result.stdout
        print('PASS: protected-mode palette block set/read and default-vector chaining')


if __name__ == '__main__':
    main()
