#!/usr/bin/env python3
"""RC console fallback and Enter navigation through ext4 directory symlinks."""
from pathlib import Path
import json
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
UUID = "ea8c19a0-a2e3-4d14-9fd2-6955c176122c"


def run(*args):
    subprocess.run(list(map(str, args)), cwd=ROOT, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    with tempfile.TemporaryDirectory(prefix="retroos-rat-ext4-") as directory:
        work = Path(directory)
        root = work / "root"
        runtime = root / "boot/retroos"
        (runtime / "RETROOS").mkdir(parents=True)
        (root / "home/retroos/RC").mkdir(parents=True)
        (root / "home/retroos/GAMES/ALLEY").mkdir(parents=True)
        (root / "home/retroos/RC/Alleycat").symlink_to("/home/retroos/GAMES/ALLEY")
        (root / "home/retroos/RC/Belmont").symlink_to("../GAMES/ALLEY")
        (root / "dev").mkdir()
        shutil.copyfile(ROOT / "showcase-bundle/COMMANDER/RC/RC.EXE", root / "home/retroos/RC/RC.EXE")
        shutil.copyfile(ROOT / "bazel-bin/lib/dos/DOS.DLL", runtime / "RETROOS/DOS.DLL")
        (runtime / "RETROOS/BOOT.INI").write_text(
            f'[bundle]\nsource=UUID={UUID}\nsubdir=/boot/retroos\n[mount "linux"]\nsource=UUID={UUID}\npath=/\naccess=rw\ngrant=/home/retroos\n'
            f'[mount "dos"]\nsource=UUID={UUID}\nsubdir=/home/retroos\n'
            'path=/home/retroos\ndrive=C\naccess=rw\ngrant=/home/retroos\n')
        image = work / "root.img"
        with image.open("wb") as stream:
            stream.truncate(128 * 1024 * 1024)
        run("mkfs.ext4", "-q", "-F", "-U", UUID, "-d", root, image)
        commands = work / "devices.txt"
        commands.write_text("cd /dev\nmknod tty c 5 0\n")
        run("debugfs", "-w", "-f", commands, image)
        inode = subprocess.check_output(
            ["debugfs", "-R", "stat /dev/tty", str(image)], stderr=subprocess.DEVNULL)
        assert b"character special" in inode, inode

        grub = work / "iso/boot/grub"
        grub.mkdir(parents=True)
        shutil.copyfile(ROOT / "bazel-bin/kernel/kernel.elf", grub.parent / "kernel.elf")
        shutil.copyfile(runtime / "RETROOS/BOOT.INI", grub.parent / "BOOT.INI")
        (grub.parent / "RETROOS.INI").write_text('[system]\nstart=C:\\RC\\RC.EXE\n')
        (grub / "grub.cfg").write_text(
            'set timeout=0\nmenuentry RetroOS {\n'
            ' multiboot2 /boot/kernel.elf\n'
            ' module2 /boot/BOOT.INI retroos.config=boot\n'
            ' module2 /boot/RETROOS.INI retroos.config=ini\n'
            ' boot\n}\n')
        iso = work / "boot.iso"
        run("grub-mkrescue", "-o", iso, work / "iso")
        log = work / "guest.log"
        qmp = work / "qmp.sock"
        control_path = work / "control.sock"
        process = subprocess.Popen([
            "qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-m", "512",
            "-cdrom", str(iso), "-boot", "order=d",
            "-drive", f"file={image},format=raw", "-display", "none", "-serial", "none",
            "-serial", f"unix:{control_path},server=on,wait=off",
            "-fw_cfg", "name=opt/mcp,string=COM2",
            "-debugcon", f"file:{log}", "-no-reboot",
            "-qmp", f"unix:{qmp},server=on,wait=off",
            "-fw_cfg", "name=opt/cmdline,string=/home/retroos/RC/RC.EXE",
            "-fw_cfg", "name=opt/cwd,string=/home/retroos/RC",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def text():
            return log.read_text(errors="replace") if log.exists() else ""

        def wait_for(predicate, timeout=60):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                output = text()
                assert not any(s in output for s in (
                    "Rat Commander error:", "!!! FATAL !!!", "[LINUX] fatal",
                    "[mem] exit tid=1 code=1")), output[-6000:]
                if predicate(output):
                    return
                assert process.poll() is None, output[-6000:]
                time.sleep(.1)
            raise AssertionError(text()[-6000:])

        try:
            wait_for(lambda output: "event_loop entered" in output)
            with socket.socket(socket.AF_UNIX) as connection, socket.socket(socket.AF_UNIX) as control:
                connection.connect(str(qmp))
                connection.settimeout(5)
                control.connect(str(control_path))
                control.settimeout(30)
                with connection.makefile("rwb") as stream, control.makefile("rb") as responses:
                    stream.readline()

                    def screen():
                        control.sendall(b"screen\n")
                        result = json.loads(responses.readline())
                        return bytes.fromhex(result["texthex"]).decode().splitlines()

                    def wait_screen(description, predicate):
                        deadline = time.monotonic() + 60
                        while time.monotonic() < deadline:
                            lines = screen()
                            if predicate(lines):
                                return
                            time.sleep(.1)
                        raise AssertionError(f"Timed out waiting for {description}:\n" + "\n".join(lines) + "\n--- guest.log ---\n" + text()[-3000:])

                    def selected(name):
                        wait_screen("selection " + name, lambda lines: name in lines[21][:40])

                    def directory(name):
                        wait_screen("directory " + name, lambda lines: name in lines[1][:40])

                    def call(command, **arguments):
                        stream.write((json.dumps(dict(execute=command, arguments=arguments)) + "\n").encode())
                        stream.flush()
                        while True:
                            response = json.loads(stream.readline())
                            assert "error" not in response, response
                            if "return" in response:
                                return

                    call("qmp_capabilities")
                    def key(name):
                        call("human-monitor-command", **{"command-line": "sendkey " + name})
                        time.sleep(.5)

                    def mkdir(name):
                        key("f7")
                        wait_screen("Create directory dialog", lambda lines: any("Create directory" in l for l in lines))
                        for letter in name:
                            key(letter)
                        key("ret")
                        selected(name)

                    # Sorted listing: .., @Alleycat, @Belmont, RC.EXE.
                    # Create markers only after entering each link; their on-disk
                    # location proves that Enter reached the target directory.
                    wait_screen("initial panels", lambda lines: "Name" in lines[2][:40])
                    key("home")
                    selected("..")
                    key("down")
                    selected("Alleycat")
                    key("ret")
                    directory("/RC/Alleycat")
                    mkdir("absolute")
                    key("home")
                    selected("..")
                    key("ret")  # .. back to RC
                    wait_screen("parent directory", lambda lines: "/RC " in lines[1][:40])
                    key("home")
                    selected("..")
                    key("down")
                    selected("Alleycat")
                    key("down")
                    selected("Belmont")
                    key("ret")
                    directory("/RC/Belmont")
                    mkdir("relative")
                    call("human-monitor-command", **{"command-line": "sendkey f10"})
                    time.sleep(.5)
                    call("human-monitor-command", **{"command-line": "sendkey ret"})
                    wait_for(lambda output: "[mem] exit tid=1 code=0" in output, 15)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
        for name in ("absolute", "relative"):
            inode = subprocess.check_output(
                ["debugfs", "-R", f"stat /home/retroos/GAMES/ALLEY/{name}", str(image)],
                stderr=subprocess.DEVNULL)
            assert b"Type: directory" in inode, f"RC did not enter the {name} directory symlink: {inode!r}"
    print("PASS: RC console fallback and Enter through absolute/relative ext4 directory symlinks (TCG)")


if __name__ == "__main__":
    main()
