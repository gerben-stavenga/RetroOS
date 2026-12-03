#!/usr/bin/env python3
"""Pack the complete 64 KiB RetroOS BIOS ROM image (0xF0000..0xFFFFF) and emit
`bios_syms.rs` with every entry-point offset parsed from wlink's `.map` file.

Layout:
  - 0x0000..        : compiled 16-bit Open Watcom BIOS C + rm_bridge.asm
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

# (Rust const name, Rust type, wlink map symbol name)
EXPORTED_SYMS = [
    ("ROM_BIOS_INT08_OFF", "u16", "bios_int08_"),
    ("ROM_BIOS_INT09_OFF", "u16", "bios_int09_"),
    ("ROM_BIOS_INT11_OFF", "u16", "bios_int11_"),
    ("ROM_BIOS_INT12_OFF", "u16", "bios_int12_"),
    ("ROM_BIOS_INT16_OFF", "u16", "bios_int16_"),
    ("ROM_BIOS_INT1A_OFF", "u16", "rm_vm86_int1a"),
    ("ROM_DOS_INT21_CONIN_OFF", "u16", "dos_int21_conin_"),
    ("ROM_BIOS_INT33_OFF", "u16", "bios_int33_"),
    ("ROM_RETF16_OFF", "u32", "rm_retf16"),
    ("ROM_TOGGLE_VM86_OFF", "u32", "rm_toggle_vm86"),
    ("ROM_RAW_PM_TO_RM_OFF", "u32", "rm_raw_pm_to_rm"),
    ("ROM_RAW_RM_TO_PM_OFF", "u32", "rm_raw_rm_to_pm"),
    ("ROM_RM_CALL_16_OFF", "u32", "rm_call_16"),
    ("ROM_VM86_INT25_26_OFF", "u16", "rm_vm86_int25_26"),
    ("ROM_VM86_INT29_OFF", "u16", "rm_vm86_int29"),
    ("ROM_VM86_DPMI_ENTER_OFF", "u16", "rm_vm86_dpmi_enter"),
    ("ROM_VM86_XMS_OFF", "u16", "rm_vm86_xms"),
    ("ROM_VM86_INT67_OFF", "u16", "rm_vm86_int67"),
    ("ROM_VM86_INT20_OFF", "u16", "rm_vm86_int20"),
    ("ROM_VM86_INT21_OFF", "u16", "rm_vm86_int21"),
    ("ROM_VM86_INT27_OFF", "u16", "rm_vm86_int27"),
    ("ROM_VM86_INT2F_OFF", "u16", "rm_vm86_int2f"),
    ("ROM_FROM_DLL_16_OFF", "u32", "rm_from_dll_16"),
    ("ROM_CB_BASE_OFF", "u16", "rm_cb_base"),
    ("ROM_CB_RET_16_OFF", "u32", "rm_cb_ret_16"),
    ("ROM_VM86_INT10_OFF", "u16", "rm_vm86_int10"),
    ("ROM_BOOT_ENTER_16_OFF", "u32", "rm_boot_enter_16"),
    ("ROM_COUNTRY_UPCASE_OFF", "u16", "rm_country_upcase"),
    ("ROM_VM86_INT13_OFF", "u16", "rm_vm86_int13"),
    ("ROM_VM86_INT14_OFF", "u16", "rm_vm86_int14"),
    ("ROM_VM86_INT15_OFF", "u16", "rm_vm86_int15"),
    ("ROM_VM86_INT7A_OFF", "u16", "rm_vm86_int7a"),
    ("ROM_VM86_IPX_FAR_OFF", "u16", "rm_vm86_ipx_far"),
    ("ROM_IPX_ESR_IRET_OFF", "u16", "rm_ipx_esr_iret"),
    ("ROM_IPX_ESR_RETF_OFF", "u16", "rm_ipx_esr_retf"),
    ("ROM_VM86_INT08_OFF", "u16", "rm_vm86_int08"),
    ("ROM_VM86_RESUME_OFF", "u16", "rm_resume_vm86"),
    ("ROM_VM86_RESUME_END_OFF", "u16", "rm_resume_vm86_end"),
    ("ROM_VM86_EOI_MASTER_OFF", "u16", "rm_eoi_master"),
    ("ROM_VM86_EOI_SLAVE_OFF", "u16", "rm_eoi_slave"),
    ("ROM_PM_VBE_ENTRY_OFF", "u16", "pm_vbe_entry"),
]


def parse_font_array(src: str, name: str, expected_len: int) -> bytes:
    m = re.search(rf"pub static {name}:\s*\[u8;\s*{expected_len}\]\s*=\s*\[(.*?)\];", src, re.S)
    if not m:
        raise ValueError(f"Could not find {name} ({expected_len} bytes) in vga_fonts.rs")
    body = re.sub(r"//.*", "", m.group(1))
    vals = [int(tok, 0) for tok in re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", body)]
    if len(vals) != expected_len:
        raise ValueError(f"{name}: expected {expected_len} bytes, parsed {len(vals)}")
    return bytes(vals)


def parse_wlink_map(map_src: str) -> dict[str, int]:
    syms: dict[str, int] = {}
    for line in map_src.splitlines():
        for m in re.finditer(r"([0-9a-fA-F]{4}):([0-9a-fA-F]{4})[+*]?\s+([A-Za-z_][A-Za-z0-9_]*)", line):
            seg = int(m.group(1), 16)
            off = int(m.group(2), 16)
            name = m.group(3)
            if seg >= 0xF000:
                flat = ((seg - 0xF000) << 4) + off
                if 0 <= flat < ROM_FONT_8X8_OFF:
                    syms[name] = flat
    return syms


def parse_wlink_map_flat32(map_src: str, base_off: int) -> dict[str, int]:
    syms: dict[str, int] = {}
    for line in map_src.splitlines():
        for m in re.finditer(r"(?:[0-9a-fA-F]{4}:)?([0-9a-fA-F]{8})[+*]?\s+([A-Za-z_][A-Za-z0-9_]*)", line):
            off = int(m.group(1), 16)
            name = m.group(2)
            flat = base_off + off
            if 0 <= flat < ROM_FONT_8X8_OFF:
                syms[name] = flat
    return syms


def main() -> None:
    if len(sys.argv) != 8:
        sys.exit("usage: pack_bios_rom.py <bios_code.bin> <bios_code.map> <pm_tramp.bin> <pm_tramp.map> <vga_fonts.rs> <out.bin> <out_syms.rs>")
    code_path, map_path, pm_path, pm_map_path, fonts_path, out_rom_path, out_syms_path = sys.argv[1:8]

    with open(code_path, "rb") as f:
        code = f.read()
    with open(pm_path, "rb") as f:
        pm_code = f.read()
    pm_base = (len(code) + 15) & ~15
    if pm_base + len(pm_code) > ROM_FONT_8X8_OFF:
        raise ValueError(f"bios_code + pm_tramp ({pm_base + len(pm_code)} B) overlaps VGA font area at 0x{ROM_FONT_8X8_OFF:X}")

    with open(map_path, "r", encoding="utf-8", errors="replace") as f:
        syms = parse_wlink_map(f.read())
    with open(pm_map_path, "r", encoding="utf-8", errors="replace") as f:
        syms.update(parse_wlink_map_flat32(f.read(), pm_base))

    lines = ["// Auto-generated by pack_bios_rom.py from wlink BIOS.ROM symbol map.\n"]
    for const_name, ty, sym_name in EXPORTED_SYMS:
        if sym_name not in syms:
            raise ValueError(f"Missing symbol `{sym_name}` in {map_path}; found: {sorted(syms.keys())}")
        lines.append(f"pub const {const_name}: {ty} = 0x{syms[sym_name]:04X};\n")

    # Build the 51-byte copyable VBE 2.0 4F0Ah PM interface table in BIOS.ROM
    # (readable from both RM F000:off and PM ROM_SEL:off), targeting
    # USER_CS:(0xF0000 + pm_vbe_entry) in BIOS.ROM.
    vbe_pm_off = (pm_base + len(pm_code) + 15) & ~15
    vbe_pm_table = bytearray(51)
    vbe_target = (0xF0000 + syms["pm_vbe_entry"]).to_bytes(4, "little")
    vbe_selector = (0x0023).to_bytes(2, "little")  # USER_CS
    for i, func in enumerate((0x4F05, 0x5256_4F07, 0x4F09)):
        off = 8 + i * 13
        vbe_pm_table[i * 2] = off
        vbe_pm_table[off] = 0xB8  # mov eax, func
        vbe_pm_table[off + 1 : off + 5] = func.to_bytes(4, "little")
        vbe_pm_table[off + 5] = 0x9A  # call far USER_CS:pm_vbe_entry
        vbe_pm_table[off + 6 : off + 10] = vbe_target
        vbe_pm_table[off + 10 : off + 12] = vbe_selector
        vbe_pm_table[off + 12] = 0xC3  # ret
    vbe_pm_table[6] = 47
    vbe_pm_table[47:51] = b"\xFF\xFF\xFF\xFF"
    if vbe_pm_off + len(vbe_pm_table) > ROM_FONT_8X8_OFF:
        raise ValueError("VBE PM interface table overlaps VGA font area")
    lines.append(f"pub const ROM_PM_VBE_INTERFACE_OFF: u16 = 0x{vbe_pm_off:04X};\n")
    lines.append(f"pub const ROM_PM_VBE_INTERFACE_LEN: u16 = {len(vbe_pm_table)};\n")

    with open(fonts_path, "r", encoding="utf-8") as f:
        fonts_src = f.read()
    font8 = parse_font_array(fonts_src, "FONT_8X8", 2048)
    font14 = parse_font_array(fonts_src, "FONT_8X14", 3584)
    font16 = parse_font_array(fonts_src, "FONT_8X16", 4096)

    rom = bytearray(ROM_SIZE)
    rom[0 : len(code)] = code
    rom[pm_base : pm_base + len(pm_code)] = pm_code
    rom[vbe_pm_off : vbe_pm_off + len(vbe_pm_table)] = vbe_pm_table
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
    with open(out_rom_path, "wb") as f:
        f.write(rom)
    with open(out_syms_path, "w", encoding="utf-8") as f:
        f.writelines(lines)


if __name__ == "__main__":
    main()
