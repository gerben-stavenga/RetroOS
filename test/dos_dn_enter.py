#!/usr/bin/env python3
"""DN panel Enter must launch the selected file (including its CR-terminated tail)."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
CHILD = r'''
bits 16
org 0
push cs
pop ds
mov dx, marker
xor cx, cx
mov ah, 3ch
int 21h
jc fail
mov bx, ax
mov ah, 3eh
int 21h
jc fail
mov ax, 4c00h
int 21h
fail: mov ax, 4c01h
int 21h
marker db 'C:\DNENTER.OK',0
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', choices=['kvm', 'interp'], default='kvm')
    options = parser.parse_args()
    target = 'retroos-host-kvm' if options.engine == 'kvm' else 'retroos-host'
    with tempfile.TemporaryDirectory(prefix='retroos-dn-enter-') as raw:
        work = Path(raw)
        drive = work / 'c'
        (drive / 'RETROOS').mkdir(parents=True)
        shutil.copyfile(ROOT / 'etc/RETROOS.INI', drive / 'RETROOS/RETROOS.INI')
        with tarfile.open(ROOT / 'bazel-bin/hosted_runtime_tar.tar') as archive:
            archive.extractall(work, filter='data')
        asm = work / 'launch.asm'
        asm.write_text(CHILD)
        image = work / 'launch.bin'
        subprocess.run(['nasm', '-f', 'bin', '-o', str(image), str(asm)], check=True)
        # Minimal MZ executable: code/data in one segment, no relocations.
        code = image.read_bytes()
        size = 32 + len(code)
        header = struct.pack('<14H', 0x5A4D, size % 512, (size + 511) // 512,
                             0, 2, 0x100, 0xFFFF, 0, 0x1000, 0, 0, 0, 0x1C, 0)
        (drive / 'LAUNCH.EXE').write_bytes(header + bytes(4) + code)
        screen = work / 'screen.txt'
        log = work / 'guest.log'
        command = [str(ROOT / 'bazel-bin/kernel' / target), '--input-control', '--screenshot', str(screen),
                   '--host-c-root', str(drive), '--boot-runtime', str(work / 'RETROOS'),
                   '--cwd', '/', '--cmd', 'RETROOS/DN/DN.COM', '/']
        with log.open('wb') as output:
            guest = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=output, stderr=output)
            try:
                def snapshot():
                    return screen.read_text(errors='replace') if screen.exists() else ''

                def wait_for(predicate, timeout=10):
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        assert guest.poll() is None, log.read_text(errors='replace')
                        if predicate():
                            return True
                        time.sleep(.05)
                    return False

                def scan(codes):
                    guest.stdin.write(f'scan {codes}\n'.encode())
                    guest.stdin.flush()

                assert wait_for(lambda: 'free bytes on drive' in snapshot()), snapshot()
                assert 'launch   exe' in snapshot().lower(), snapshot()
                # DN's footer reports the currently highlighted name. Move
                # through the fresh root panel rather than typing a command.
                def selected():
                    lines = snapshot().splitlines()
                    return len(lines) > 19 and 'LAUNCH' in lines[19].upper()

                for _ in range(12):
                    if selected():
                        break
                    scan('e0 50 e0 d0')  # Down
                    if wait_for(selected, 1.2):
                        break
                assert selected(), snapshot()
                scan('1c 9c')  # Enter on the selected executable
                assert wait_for(lambda: (drive / 'DNENTER.OK').exists()), (
                    snapshot() + '\n' + log.read_text(errors='replace'))
                print(f'PASS: DN Enter launched the selected EXE file ({options.engine})')
            finally:
                if guest.poll() is None:
                    guest.terminate()
                    guest.wait(timeout=10)


if __name__ == '__main__':
    main()
