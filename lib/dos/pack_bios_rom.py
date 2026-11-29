#!/usr/bin/env python3
"""Pack the complete 64 KiB RetroOS BIOS ROM image (0xF0000..0xFFFFF).

Combines:
  - 0x0000..        : compiled 16-bit real-mode BIOS C handlers (bios_rm.bin)
  - 0xC000..0xC7FF  : full 8x8 VGA font (2048 B, from lib/src/vga_fonts.rs)
  - 0xC800..0xD5FF  : full 8x14 VGA font (3584 B)
  - 0xD600..0xE5FF  : full 8x16 VGA font (4096 B)
  - 0xFA6E..0xFE6D  : IBM hardcoded low-128 8x8 font (1024 B)
  - 0xFE70..0xFFAF  : 320 x 0xCC shared trap table (256 vectors + 64 control)
  - 0xFFB0          : 0xCF (rom_iret)
  - 0xFFB1..0xFFB2  : 0xF4, 0xF4 (rom_hlt_park)
  - 0xFFF5..0xFFFC  : "01/01/95" BIOS release date
  - 0xFFFE          : 0xFC (IBM PC/AT model ID)
"""

import re
import sys

ROM_SIZE = 0x10000
ROM_HDR_OFF = 0xB700
ROM_RM_BRIDGE_OFF = 0xB800
ROM_FONT_8X8_OFF = 0xC000
ROM_FONT_8X14_OFF = 0xC800
ROM_FONT_8X16_OFF = 0xD600
ROM_IBM_FONT_OFF = 0xFA6E
ROM_VEC_OFF = 0xFE70
ROM_TRAP_COUNT = 256 + 64
ROM_IRET_OFF = 0xFFB0
ROM_HLT_OFF = 0xFFB1
ROM_BIOS_DATE_OFF = 0xFFF5
ROM_MODEL_ID_OFF = 0xFFFE


def parse_font_array(src: str, name: str, expected_len: int) -> bytes:
    m = re.search(rf"pub static {name}:\s*\[u8;\s*{expected_len}\]\s*=\s*\[(.*?)\];", src, re.S)
    if not m:
        raise ValueError(f"Could not find {name} ({expected_len} bytes) in vga_fonts.rs")
    body = re.sub(r"//.*", "", m.group(1))
    vals = [int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", body)]
    if len(vals) != expected_len:
        raise ValueError(f"{name}: expected {expected_len} bytes, parsed {len(vals)}")
    return bytes(vals)


def main() -> None:
    if len(sys.argv) != 5:
        sys.exit("usage: pack_bios_rom.py <bios_code.bin> <rm_bridge.bin> <vga_fonts.rs> <out.bin>")
    code_path, bridge_path, fonts_path, out_path = sys.argv[1:5]

    with open(code_path, "rb") as f:
        code = f.read()
    if len(code) < ROM_HDR_OFF + 10 or int.from_bytes(code[ROM_HDR_OFF : ROM_HDR_OFF + 2], "little") != 0xB105:
        raise ValueError(f"bios_code.bin missing 0xB105 BiosRomHeader magic at 0x{ROM_HDR_OFF:X}")
    if len(code) > ROM_RM_BRIDGE_OFF:
        raise ValueError(f"bios_code.bin ({len(code)} B) overlaps rm_bridge at 0x{ROM_RM_BRIDGE_OFF:X}")

    with open(bridge_path, "rb") as f:
        raw_bridge = f.read()
    bridge = raw_bridge[ROM_RM_BRIDGE_OFF:] if len(raw_bridge) > ROM_RM_BRIDGE_OFF else b""
    if len(bridge) < 0x80:
        raise ValueError(f"rm_bridge.bin ({len(bridge)} B) unexpectedly small")
    if ROM_RM_BRIDGE_OFF + len(bridge) > ROM_FONT_8X8_OFF:
        raise ValueError(f"rm_bridge.bin ({len(bridge)} B) overlaps VGA font area at 0x{ROM_FONT_8X8_OFF:X}")

    with open(fonts_path, "r", encoding="utf-8") as f:
        fonts_src = f.read()
    font8 = parse_font_array(fonts_src, "FONT_8X8", 2048)
    font14 = parse_font_array(fonts_src, "FONT_8X14", 3584)
    font16 = parse_font_array(fonts_src, "FONT_8X16", 4096)

    rom = bytearray(ROM_SIZE)
    rom[0 : len(code)] = code
    # Normalize BiosRomHeader far pointers (off, seg) into flat 0xF000-relative
    # u16 offsets at ROM[ROM_HDR_OFF+2..ROM_HDR_OFF+2+count*2].
    count = int.from_bytes(code[ROM_HDR_OFF + 2 : ROM_HDR_OFF + 4], "little")
    for i in range(count):
        p = ROM_HDR_OFF + 4 + i * 4
        off = int.from_bytes(code[p : p + 2], "little")
        seg = int.from_bytes(code[p + 2 : p + 4], "little")
        flat_off = ((seg - 0xF000) << 4) + off
        if not (0 <= flat_off < ROM_HDR_OFF):
            raise ValueError(f"BiosRomHeader[{i}] out of range: {seg:04X}:{off:04X} -> 0x{flat_off:X}")
        rom[ROM_HDR_OFF + 2 + i * 2 : ROM_HDR_OFF + 4 + i * 2] = flat_off.to_bytes(2, "little")
    rom[ROM_RM_BRIDGE_OFF : ROM_RM_BRIDGE_OFF + len(bridge)] = bridge
    rom[ROM_FONT_8X8_OFF : ROM_FONT_8X8_OFF + len(font8)] = font8
    rom[ROM_FONT_8X14_OFF : ROM_FONT_8X14_OFF + len(font14)] = font14
    rom[ROM_FONT_8X16_OFF : ROM_FONT_8X16_OFF + len(font16)] = font16
    rom[ROM_IBM_FONT_OFF : ROM_IBM_FONT_OFF + 1024] = font8[:1024]
    rom[ROM_VEC_OFF : ROM_VEC_OFF + ROM_TRAP_COUNT] = b"\xCC" * ROM_TRAP_COUNT
    rom[ROM_IRET_OFF] = 0xCF
    rom[ROM_HLT_OFF : ROM_HLT_OFF + 2] = b"\xF4\xF4"
    rom[ROM_BIOS_DATE_OFF : ROM_BIOS_DATE_OFF + 8] = b"01/01/95"
    rom[ROM_MODEL_ID_OFF] = 0xFC

    assert len(rom) == ROM_SIZE
    with open(out_path, "wb") as f:
        f.write(rom)


if __name__ == "__main__":
    main()
