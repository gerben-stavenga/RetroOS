#!/usr/bin/env python3
"""GRUB hands off the kernel; FAT supplies the root, on disk or as a module."""
import pathlib
import shutil
import struct
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(*args):
    subprocess.run([str(arg) for arg in args], cwd=ROOT, check=True)


def make_fat(work, name, bits, size, root):
    image = work / name
    with image.open("wb") as stream:
        stream.truncate(size)
    run("mkfs.fat", "-F", bits, image)
    if root:
        run("mmd", "-i", image, "::RETROOS")
        run("mcopy", "-i", image, work / "probe.elf", "::PROBE.ELF")
        run("mcopy", "-i", image, work / "payload", "::Mixed case filename.txt")
        run("mcopy", "-i", image, work / "empty", "::WRITE.TXT")
        run("mcopy", "-i", image, ROOT / "bazel-bin/test/dos/lfnprobe/LFNPROBE.COM", "::RETROOS/LFNPROBE.COM")
        run("mcopy", "-i", image, ROOT / "bazel-bin/tools/command/COMMAND.COM", "::RETROOS/COMMAND.COM")
        run("mcopy", "-i", image, ROOT / "bazel-bin/lib/dos/DOS.DLL", "::RETROOS/DOS.DLL")
        run("mcopy", "-i", image, work / "ROOTTEST.BAT", "::ROOTTEST.BAT")
        run("mcopy", "-i", image, work / "RETROOS.INI", "::RETROOS/RETROOS.INI")
    else:
        run("mmd", "-i", image, "::EFI")
    return image


def boot(work, name, image, module, expected, command="PROBE.ELF", marker="FAT-ROOT-RW-OK", memory=256, cpu="pentium3"):
    tree = work / name
    grub = tree / "boot/grub"
    grub.mkdir(parents=True)
    shutil.copyfile(ROOT / "bazel-bin/kernel/kernel.elf", tree / "boot/kernel.elf")
    commands = ["set timeout=0", "set default=0", 'menuentry "FAT root" {',
                "terminal_output console", "multiboot2 /boot/kernel.elf"]
    if module:
        shutil.copyfile(image, tree / "boot/root.img")
        commands.append("module2 /boot/root.img retroos.mount=/")
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    from vm_mount_config import volumes
    ident = [value for kind, value in volumes(image) if kind == "fat"][-1]
    base = (work / "RETROOS.INI").read_text()
    source = "bundle" if module else "UUID=" + ident
    mounts = f'[mount "root"]\nsource={source}\npath=/\ndrive=C\naccess={"ram" if module else "rw"}\n'
    (tree / "boot/RETROOS.INI").write_text(base)
    bundle = "module" if module else "UUID=" + ident
    (tree / "boot/BOOT.INI").write_text(f'[bundle]\nsource={bundle}\nsubdir=/\n' + mounts)
    commands.append("module2 /boot/BOOT.INI retroos.config=boot")
    commands.append("module2 /boot/RETROOS.INI retroos.config=ini")
    commands.extend(["boot", "}"])
    (grub / "grub.cfg").write_text("\n".join(commands) + "\n")
    iso = work / (name + ".iso")
    run("grub-mkrescue", "-o", iso, tree)
    log = work / (name + ".log")
    # This checks filesystem and DOS APIs, not scanout. A VGA device makes
    # slow TCG text presentation compete with the batch probe's time budget.
    args = ["qemu-system-i386", "-vga", "none", "-m", str(memory), "-cpu", cpu, "-cdrom", str(iso),
            "-boot", "order=d", "-display", "none", "-serial", "none", "-no-reboot",
            "-debugcon", "file:" + str(log), "-fw_cfg", "name=opt/cmdline,string=" + command]
    if not module:
        args.extend(["-drive", f"file={image},format=raw,snapshot=on"])
    # Linux stdout belongs to the terminal; use the probe's checked exit status.
    success = "[mem] exit tid=1 code=0" if command == "PROBE.ELF" else marker
    process = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 25
        while process.poll() is None and time.monotonic() < deadline:
            output = log.read_text(errors="replace") if log.exists() else ""
            if success in output or any(error in output for error in ["FAT-PROBE-FAILED", "LFN-FAIL", "FATAL"]):
                break
            time.sleep(0.1)
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    text = log.read_text(errors="replace")
    if "Mount: root -> /" not in text or success not in text or any(
        error in text for error in ["FAT-PROBE-FAILED", "LFN-FAIL", "FATAL", "panicked"]
    ):
        raise AssertionError(f"{name} failed:\n{text}")
    print(f"PASS: {name}", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="retroos-fat-") as scratch:
        work = pathlib.Path(scratch)
        run("gcc", "-m32", "-static", "-nostdlib", "-no-pie", "-fno-pic", "-fno-stack-protector",
            "-O2", "-e", "_start", "-o", work / "probe.elf", "test/fat_probe.c")
        (work / "payload").write_bytes(b"FAT-DATA")
        (work / "empty").write_bytes(b"")
        # Top-level batch launch must find the real C:\RETROOS\COMMAND.COM,
        # which then opens the probe through its drive-qualified DOS path.
        (work / "ROOTTEST.BAT").write_bytes(b"@echo off\r\nC:\\RETROOS\\LFNPROBE.COM\r\n")
        (work / "RETROOS.INI").write_bytes(b"[environment]\nCOMSPEC=C:\\RETROOS\\COMMAND.COM\r\nPATH=C:\\RETROOS\r\n")
        fat12 = make_fat(work, "fat12.img", 12, 1440 * 1024, True)
        fat16 = make_fat(work, "fat16.img", 16, 16 * 1024 * 1024, True)
        fat32 = make_fat(work, "fat32.img", 32, 64 * 1024 * 1024, True)
        esp = make_fat(work, "esp.img", 12, 1440 * 1024, False)
        disk = work / "partitioned.img"
        # An EFI-like FAT partition comes first; only the second has our root.
        mbr = bytearray(512)
        mbr[510:512] = b"\x55\xaa"
        with disk.open("wb") as stream:
            stream.truncate(8192 * 512 + fat16.stat().st_size)
            for index, (image, start, kind) in enumerate([(esp, 2048, 1), (fat16, 8192, 6)]):
                offset = 446 + index * 16
                mbr[offset + 4] = kind
                struct.pack_into("<II", mbr, offset + 8, start, image.stat().st_size // 512)
                stream.seek(start * 512)
                with image.open("rb") as source:
                    shutil.copyfileobj(source, stream)
            stream.seek(0)
            stream.write(mbr)
        boot(work, "fat16-partition-root", disk, False, "Mounting FAT root (16 MB)")
        boot(work, "fat16-partition-lfn", disk, False, "Mounting FAT root (16 MB)",
             "ROOTTEST.BAT", "LFN-ALL-OK")
        boot(work, "fat16-whole-disk-root", fat16, False, "Mounting FAT root (16 MB)")
        boot(work, "fat12-module-root", fat12, True, "Multiboot FAT (1 MB, volatile RAM)")
        boot(work, "fat32-module-root", fat32, True, "Multiboot FAT (64 MB, volatile RAM)")
        boot(work, "fat12-module-legacy", fat12, True, "Multiboot FAT (1 MB, volatile RAM)",
             cpu="pentium")
        # Keep a constrained-RAM FAT12 case. 32 MiB no longer fits the boot
        # framebuffer, DOS video backing, and the current kernel together.
        for label, image in [("fat12", fat12), ("fat16", fat16), ("fat32", fat32)]:
            boot(work, label + "-lfn", image, True, "Multiboot FAT", "ROOTTEST.BAT", "LFN-ALL-OK",
                 memory=64 if label == "fat12" else 256)


if __name__ == "__main__":
    main()
