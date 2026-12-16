//! Bounds-checked parser for 32-bit Windows PE images.

extern crate alloc;

use alloc::{vec::Vec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Truncated, BadMagic, Unsupported, BadTable }

fn u16_at(data: &[u8], at: usize) -> Result<u16, Error> {
    let b = data.get(at..at + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

#[cfg(test)]
pub(super) fn export_test_image(forward: Option<&[u8]>) -> Vec<u8> {
    let mut data = alloc::vec![0; 0x400];
    data[..4].copy_from_slice(b"PE\0\0");
    for (at, value) in [(4, 0x14cu16), (20, 224), (22, 0x2102), (24, 0x10b)] {
        data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [(56, 4096u32), (80, 4096), (84, 0x400), (116, 16),
        (120, 0x100), (124, 0x100), (0x110, 7), (0x114, 2), (0x118, 1),
        (0x11c, 0x140), (0x120, 0x150), (0x124, 0x158),
        (0x140, if forward.is_some() { 0x180 } else { 0x300 }), (0x150, 0x170)] {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    data[0x170..0x176].copy_from_slice(b"Entry\0");
    if let Some(target) = forward { data[0x180..0x180 + target.len()].copy_from_slice(target); }
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn put16(v: &mut [u8], at: usize, n: u16) { v[at..at + 2].copy_from_slice(&n.to_le_bytes()); }
    fn put32(v: &mut [u8], at: usize, n: u32) { v[at..at + 4].copy_from_slice(&n.to_le_bytes()); }

    #[test]
    fn rejects_mz_without_pe() {
        let mut data = vec![0u8; 128];
        data[..2].copy_from_slice(b"MZ");
        put32(&mut data, 0x3c, 64);
        assert_eq!(Image::parse(&data).err(), Some(Error::BadMagic));
    }

    #[test]
    fn export_names_are_case_sensitive_and_ordinal_holes_are_absent() {
        let mut data = export_test_image(None);
        let image = Image::parse(&data).unwrap();
        assert_eq!(image.export_rva(&ImportSymbol::Name(b"Entry".to_vec())), Ok(Some(0x300)));
        assert_eq!(image.export_rva(&ImportSymbol::Name(b"entry".to_vec())), Ok(None));
        assert_eq!(image.export_rva(&ImportSymbol::Ordinal(8)), Ok(None));
        put32(&mut data, 0x118, 0); // Ordinal-only exports have no name table entry.
        assert_eq!(Image::parse(&data).unwrap().export_rva(&ImportSymbol::Ordinal(7)), Ok(Some(0x300)));
    }

    #[test]
    fn named_export_search_handles_edges_holes_and_invalid_ordinals() {
        let mut data = export_test_image(None);
        put32(&mut data, 0x114, 3);
        put32(&mut data, 0x118, 3);
        put32(&mut data, 0x120, 0x200);
        put32(&mut data, 0x124, 0x210);
        for (i, name) in [b"Alpha\0".as_slice(), b"Middle\0", b"Zulu\0"].iter().enumerate() {
            put32(&mut data, 0x200 + i * 4, 0x220 + i as u32 * 16);
            put16(&mut data, 0x210 + i * 2, i as u16);
            let at = 0x220 + i * 16;
            data[at..at + name.len()].copy_from_slice(name);
        }
        put32(&mut data, 0x148, 0x320);
        let image = Image::parse(&data).unwrap();
        for (name, expected) in [(b"Alpha".as_slice(), Some(0x300)), (b"Middle", None),
            (b"Zulu", Some(0x320)), (b"A", None), (b"Beta", None), (b"zz", None)] {
            assert_eq!(image.export_rva(&ImportSymbol::Name(name.to_vec())), Ok(expected));
        }
        put16(&mut data, 0x214, 3);
        assert_eq!(Image::parse(&data).unwrap().export_rva(&ImportSymbol::Name(b"Zulu".to_vec())), Err(Error::BadTable));
    }

    #[test]
    fn forwarder_names_ordinals_and_bounds() {
        for (target, expected) in [
            (&b"NTDLL.RtlMoveMemory"[..], (b"NTDLL".to_vec(), ImportSymbol::Name(b"RtlMoveMemory".to_vec()))),
            (&b"ntdll.dll.#7"[..], (b"ntdll.dll".to_vec(), ImportSymbol::Ordinal(7))),
        ] {
            let data = export_test_image(Some(target));
            assert_eq!(Image::parse(&data).unwrap().forwarder(0x180), Ok(Some(expected)));
        }
        for target in [&b"missing_separator"[..], b".Entry", b"NTDLL.", b"NTDLL.#", b"NTDLL.#65536", b"NTDLL.#x"] {
            let data = export_test_image(Some(target));
            assert_eq!(Image::parse(&data).unwrap().forwarder(0x180), Err(Error::BadTable));
        }
        let mut data = export_test_image(Some(b"NTDLL.Entry"));
        data[0x180..0x200].fill(b'A'); // NUL after the export directory is invalid.
        assert_eq!(Image::parse(&data).unwrap().forwarder(0x180), Err(Error::BadTable));
    }

    #[test]
    fn parses_minimal_pe32_section() {
        let mut data = vec![0u8; 512];
        data[..4].copy_from_slice(b"PE\0\0");
        put16(&mut data, 4, 0x14c);
        put16(&mut data, 6, 1);
        put16(&mut data, 20, 224);
        put16(&mut data, 22, 0x102);
        let opt = 24;
        put16(&mut data, opt, 0x10b);
        put32(&mut data, opt + 16, 0x1000);
        put32(&mut data, opt + 28, 0x0040_0000);
        put32(&mut data, opt + 32, 4096);
        put32(&mut data, opt + 56, 0x2000);
        put32(&mut data, opt + 60, 512);
        put32(&mut data, opt + 72, 0x10000);
        put32(&mut data, opt + 92, 16);
        let section = opt + 224;
        put32(&mut data, section + 8, 16);
        put32(&mut data, section + 12, 0x1000);
        put32(&mut data, section + 16, 16);
        put32(&mut data, section + 20, 480);
        put32(&mut data, section + 36, 0x6000_0020);
        let image = Image::parse(&data).unwrap();
        assert_eq!(image.header.image_base, 0x0040_0000);
        assert_eq!(image.header.entry_rva, 0x1000);
        assert_eq!(image.section(0).unwrap().rva, 0x1000);
    }
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, Error> {
    let b = data.get(at..at + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[derive(Clone, Copy, Debug)]
pub struct Directory { pub rva: u32, pub size: u32 }

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub at: usize,
    pub sections: u16,
    pub characteristics: u16,
    pub entry_rva: u32,
    pub image_base: u32,
    pub section_alignment: u32,
    pub size_image: u32,
    pub size_headers: u32,
    pub subsystem: u16,
    pub stack_reserve: u32,
    pub export: Directory,
    pub import: Directory,
    #[allow(dead_code)]
    pub resource: Directory,
    pub reloc: Directory,
    section_table: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub virtual_size: u32,
    pub rva: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportSymbol { Name(Vec<u8>), Ordinal(u16) }

#[derive(Clone, Debug)]
pub struct Import { pub module: Vec<u8>, pub symbol: ImportSymbol, pub iat_rva: u32 }

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Export { pub name: Vec<u8>, pub ordinal: u16, pub rva: u32 }

pub struct Image<'a> { data: &'a [u8], pub header: Header }

impl<'a> Image<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let at = if data.get(0..4) == Some(b"PE\0\0") {
            0
        } else if data.get(0..2) == Some(b"MZ") {
            u32_at(data, 0x3c)? as usize
        } else { return Err(Error::BadMagic) };
        if data.get(at..at + 4) != Some(b"PE\0\0") { return Err(Error::BadMagic); }
        if u16_at(data, at + 4)? != 0x14c { return Err(Error::Unsupported); }
        let sections = u16_at(data, at + 6)?;
        let optional_size = u16_at(data, at + 20)? as usize;
        let characteristics = u16_at(data, at + 22)?;
        let opt = at.checked_add(24).ok_or(Error::BadTable)?;
        if optional_size < 96 || u16_at(data, opt)? != 0x10b { return Err(Error::Unsupported); }
        data.get(opt..opt + optional_size).ok_or(Error::Truncated)?;
        let dir_count = u32_at(data, opt + 92)?.min(16) as usize;
        let directory = |n: usize| -> Result<Directory, Error> {
            if n >= dir_count { return Ok(Directory { rva: 0, size: 0 }); }
            Ok(Directory { rva: u32_at(data, opt + 96 + n * 8)?, size: u32_at(data, opt + 100 + n * 8)? })
        };
        let section_table = opt.checked_add(optional_size).ok_or(Error::BadTable)?;
        let table_size = sections as usize * 40;
        data.get(section_table..section_table.checked_add(table_size).ok_or(Error::BadTable)?)
            .ok_or(Error::Truncated)?;
        let header = Header {
            at, sections, characteristics,
            entry_rva: u32_at(data, opt + 16)?,
            image_base: u32_at(data, opt + 28)?,
            section_alignment: u32_at(data, opt + 32)?,
            size_image: u32_at(data, opt + 56)?,
            size_headers: u32_at(data, opt + 60)?,
            subsystem: u16_at(data, opt + 68)?,
            stack_reserve: u32_at(data, opt + 72)?,
            export: directory(0)?, import: directory(1)?, resource: directory(2)?, reloc: directory(5)?,
            section_table,
        };
        if header.size_image == 0 || header.size_image >= 0xc000_0000
            || header.section_alignment == 0 || !header.section_alignment.is_power_of_two()
        { return Err(Error::Unsupported); }
        Ok(Self { data, header })
    }

    pub fn is_dll(&self) -> bool { self.header.characteristics & 0x2000 != 0 }

    pub fn is_windows_application(&self) -> bool {
        !self.is_dll() && matches!(self.header.subsystem, 2 | 3)
    }

    pub fn section(&self, n: usize) -> Result<Section, Error> {
        if n >= self.header.sections as usize { return Err(Error::BadTable); }
        let at = self.header.section_table + n * 40;
        Ok(Section {
            virtual_size: u32_at(self.data, at + 8)?, rva: u32_at(self.data, at + 12)?,
            raw_size: u32_at(self.data, at + 16)?, raw_offset: u32_at(self.data, at + 20)?,
            characteristics: u32_at(self.data, at + 36)?,
        })
    }

    pub fn sections(&self) -> Result<Vec<Section>, Error> {
        (0..self.header.sections as usize).map(|n| self.section(n)).collect()
    }

    fn rva_offset(&self, rva: u32, size: usize) -> Result<usize, Error> {
        if rva < self.header.size_headers {
            let at = rva as usize;
            return self.data.get(at..at.checked_add(size).ok_or(Error::BadTable)?)
                .map(|_| at).ok_or(Error::Truncated);
        }
        for n in 0..self.header.sections as usize {
            let section = self.section(n)?;
            let extent = section.virtual_size.max(section.raw_size);
            if rva >= section.rva && rva.checked_add(size as u32).is_some_and(|end| end <= section.rva.saturating_add(extent)) {
                let within = rva - section.rva;
                if section.raw_offset == 0 || within.checked_add(size as u32).is_none_or(|end| end > section.raw_size) { return Err(Error::Truncated); }
                let at = section.raw_offset as usize + within as usize;
                return self.data.get(at..at + size).map(|_| at).ok_or(Error::Truncated);
            }
        }
        Err(Error::BadTable)
    }

    /// Wine stores an NE image behind this data export, not in the outer DOS stub.
    /// The descriptor's e_res2[0..2] holds its byte length before Wine initializes it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn embedded_ne(&self) -> Result<Option<(u32, &'a [u8])>, Error> {
        let symbol = ImportSymbol::Name(b"__wine_spec_dos_header".to_vec());
        let Some(rva) = self.export_rva(&symbol)? else { return Ok(None); };
        if self.forwarder(rva)?.is_some() { return Err(Error::BadTable); }
        let header = self.bytes_at_rva(rva, 64)?;
        if header.get(..2) != Some(b"MZ") { return Err(Error::BadMagic); }
        let size = u32_at(header, 40)?;
        if size < 64 || rva.checked_add(size).is_none_or(|end| end > self.header.size_image) {
            return Err(Error::BadTable);
        }
        let bytes = self.bytes_at_rva(rva, size as usize)?;
        let ne = super::ne::Image::parse(bytes).map_err(|_| Error::BadTable)?;
        for number in 1..=ne.header.segment_count {
            ne.segment(number).map_err(|_| Error::BadTable)?;
        }
        ne.modules().map_err(|_| Error::BadTable)?;
        Ok(Some((rva, bytes)))
    }

    pub fn bytes_at_rva(&self, rva: u32, size: usize) -> Result<&'a [u8], Error> {
        let at = self.rva_offset(rva, size)?;
        self.data.get(at..at + size).ok_or(Error::Truncated)
    }

    pub fn c_string(&self, rva: u32) -> Result<Vec<u8>, Error> {
        Ok(self.c_string_bytes(rva)?.to_vec())
    }

    fn c_string_bytes(&self, rva: u32) -> Result<&'a [u8], Error> {
        let at = self.rva_offset(rva, 1)?;
        let tail = &self.data[at..];
        let n = tail.iter().position(|&b| b == 0).ok_or(Error::Truncated)?;
        if n > 1024 { return Err(Error::BadTable); }
        Ok(&tail[..n])
    }

    /// Read an RT_STRING entry from its length-prefixed UTF-16 bundle.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn string_resource(&self, id: u32) -> Result<Vec<u16>, Error> {
        let directory = self.header.resource;
        if directory.rva == 0 { return Err(Error::BadTable); }
        let tree = self.bytes_at_rva(directory.rva, directory.size as usize)?;
        let mut offset = 0usize;
        for key in [Some(6), Some((id >> 4) + 1), None] {
            let named = u16_at(tree, offset + 12)? as usize;
            let count = named + u16_at(tree, offset + 14)? as usize;
            let mut next = None;
            for n in 0..count {
                let at = offset + 16 + n * 8;
                let entry = u32_at(tree, at)?;
                if key.is_none() || key == Some(entry) {
                    next = Some(u32_at(tree, at + 4)?);
                    break;
                }
            }
            let next = next.ok_or(Error::BadTable)?;
            if key.is_some() && next & 0x80000000 == 0 { return Err(Error::BadTable); }
            if key.is_none() && next & 0x80000000 != 0 { return Err(Error::BadTable); }
            offset = (next & 0x7fffffff) as usize;
        }
        let data = self.bytes_at_rva(u32_at(tree, offset)?, u32_at(tree, offset + 4)? as usize)?;
        let mut at = 0usize;
        for slot in 0..16 {
            let len = u16_at(data, at)? as usize;
            at += 2;
            let bytes = data.get(at..at + len * 2).ok_or(Error::Truncated)?;
            if slot == id & 15 {
                return Ok(bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect());
            }
            at += len * 2;
        }
        Err(Error::BadTable)
    }

    pub fn imports(&self) -> Result<Vec<Import>, Error> {
        let mut out = Vec::new();
        if self.header.import.rva == 0 { return Ok(out); }
        for descriptor in 0..4096usize {
            let d = self.bytes_at_rva(self.header.import.rva + descriptor as u32 * 20, 20)?;
            let get = |n| u32::from_le_bytes([d[n], d[n + 1], d[n + 2], d[n + 3]]);
            let lookup = get(0); let name_rva = get(12); let iat = get(16);
            if lookup == 0 && name_rva == 0 && iat == 0 { return Ok(out); }
            let module = self.c_string(name_rva)?;
            let table = if lookup != 0 { lookup } else { iat };
            for n in 0..65536u32 {
                let raw = self.bytes_at_rva(table + n * 4, 4)?;
                let value = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if value == 0 { break; }
                let symbol = if value & 0x8000_0000 != 0 {
                    ImportSymbol::Ordinal(value as u16)
                } else {
                    ImportSymbol::Name(self.c_string(value.checked_add(2).ok_or(Error::BadTable)?)?)
                };
                out.push(Import { module: module.clone(), symbol, iat_rva: iat + n * 4 });
            }
        }
        Err(Error::BadTable)
    }

    pub fn exports(&self) -> Result<Vec<Export>, Error> {
        let mut out = Vec::new();
        if self.header.export.rva == 0 { return Ok(out); }
        let d = self.bytes_at_rva(self.header.export.rva, 40)?;
        let get = |n| u32::from_le_bytes([d[n], d[n + 1], d[n + 2], d[n + 3]]);
        let ordinal_base = get(16);
        let function_count = get(20);
        let name_count = get(24);
        let functions = get(28); let names = get(32); let ordinals = get(36);
        for n in 0..name_count {
            let nr = self.bytes_at_rva(names + n * 4, 4)?;
            let name_rva = u32::from_le_bytes([nr[0], nr[1], nr[2], nr[3]]);
            let oi = self.bytes_at_rva(ordinals + n * 2, 2)?;
            let index = u16::from_le_bytes([oi[0], oi[1]]) as u32;
            if index >= function_count { return Err(Error::BadTable); }
            let fr = self.bytes_at_rva(functions + index * 4, 4)?;
            let rva = u32::from_le_bytes([fr[0], fr[1], fr[2], fr[3]]);
            if rva == 0 { continue; }
            let ordinal = ordinal_base.checked_add(index).filter(|&n| n <= u16::MAX as u32).ok_or(Error::BadTable)?;
            out.push(Export { name: self.c_string(name_rva)?, ordinal: ordinal as u16, rva });
        }
        Ok(out)
    }

    pub fn export_rva(&self, symbol: &ImportSymbol) -> Result<Option<u32>, Error> {
        if self.header.export.rva == 0 { return Ok(None); }
        let rva = match symbol {
            ImportSymbol::Name(name) => {
                // PE name pointers are sorted lexically. Resolve directly in
                // the image: rebuilding every export (and every section table)
                // for each import floods the freestanding heap with temporaries.
                let d = self.bytes_at_rva(self.header.export.rva, 40)?;
                let count = u32_at(d, 24)?;
                let names = self.bytes_at_rva(u32_at(d, 32)?,
                    (count as usize).checked_mul(4).ok_or(Error::BadTable)?)?;
                let mut low = 0;
                let mut high = count as usize;
                let mut found = None;
                while low < high {
                    let mid = low + (high - low) / 2;
                    match self.c_string_bytes(u32_at(names, mid * 4)?)?.cmp(name.as_slice()) {
                        core::cmp::Ordering::Less => low = mid + 1,
                        core::cmp::Ordering::Greater => high = mid,
                        core::cmp::Ordering::Equal => { found = Some(mid); break; }
                    }
                }
                let Some(index) = found else { return Ok(None); };
                let ordinals = u32_at(d, 36)?.checked_add(
                    (index as u32).checked_mul(2).ok_or(Error::BadTable)?).ok_or(Error::BadTable)?;
                let ordinal = u16_at(self.bytes_at_rva(ordinals, 2)?, 0)? as u32;
                if ordinal >= u32_at(d, 20)? { return Err(Error::BadTable); }
                let at = u32_at(d, 28)?.checked_add(
                    ordinal.checked_mul(4).ok_or(Error::BadTable)?).ok_or(Error::BadTable)?;
                Some(u32_at(self.bytes_at_rva(at, 4)?, 0)?)
            },
            ImportSymbol::Ordinal(ordinal) => {
                let directory = self.bytes_at_rva(self.header.export.rva, 40)?;
                let base = u32_at(directory, 16)?;
                let Some(index) = u32::from(*ordinal).checked_sub(base) else { return Ok(None); };
                if index >= u32_at(directory, 20)? { return Ok(None); }
                let at = u32_at(directory, 28)?.checked_add(index.checked_mul(4).ok_or(Error::BadTable)?)
                    .ok_or(Error::BadTable)?;
                Some(u32_at(self.bytes_at_rva(at, 4)?, 0)?)
            }
        };
        let Some(rva) = rva.filter(|&rva| rva != 0) else { return Ok(None); };
        if rva >= self.header.size_image { return Err(Error::BadTable); }
        Ok(Some(rva))
    }

    /// A forwarder resides inside the export directory, including its NUL.
    /// Ordinal forwarders are decimal (`module.#123`), not named exports.
    pub fn forwarder(&self, rva: u32) -> Result<Option<(Vec<u8>, ImportSymbol)>, Error> {
        let directory = self.header.export;
        let end = directory.rva.checked_add(directory.size).ok_or(Error::BadTable)?;
        if rva < directory.rva || rva >= end { return Ok(None); }
        let bytes = self.bytes_at_rva(rva, (end - rva).min(1025) as usize)?;
        let length = bytes.iter().position(|&b| b == 0).ok_or(Error::BadTable)?;
        let text = &bytes[..length];
        let separator = text.iter().rposition(|&b| b == b'.').ok_or(Error::BadTable)?;
        let (module, target) = (&text[..separator], &text[separator + 1..]);
        if module.is_empty() || target.is_empty() { return Err(Error::BadTable); }
        let symbol = if target[0] == b'#' {
            if target.len() == 1 { return Err(Error::BadTable); }
            let mut ordinal = 0u16;
            for &digit in &target[1..] {
                if !digit.is_ascii_digit() { return Err(Error::BadTable); }
                ordinal = ordinal.checked_mul(10).and_then(|n| n.checked_add(u16::from(digit - b'0')))
                    .ok_or(Error::BadTable)?;
            }
            ImportSymbol::Ordinal(ordinal)
        } else { ImportSymbol::Name(target.to_vec()) };
        Ok(Some((module.to_vec(), symbol)))
    }

    pub fn reloc_blocks(&self) -> Result<Vec<(u32, Vec<u16>)>, Error> {
        let mut out = Vec::new();
        if self.header.reloc.rva == 0 { return Ok(out); }
        let mut consumed = 0u32;
        while consumed < self.header.reloc.size {
            let h = self.bytes_at_rva(self.header.reloc.rva + consumed, 8)?;
            let page = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
            let size = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
            if size < 8 || size > self.header.reloc.size - consumed { return Err(Error::BadTable); }
            let mut entries = Vec::new();
            for n in 0..(size - 8) / 2 {
                let e = self.bytes_at_rva(self.header.reloc.rva + consumed + 8 + n * 2, 2)?;
                entries.push(u16::from_le_bytes([e[0], e[1]]));
            }
            out.push((page, entries));
            consumed += size;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    use alloc::vec;

    fn fixture() -> Vec<u8> {
        let mut data = vec![0u8; 1024];
        data[..4].copy_from_slice(b"PE\0\0");
        let mut put16 = |at, value: u16| data[at..at+2].copy_from_slice(&value.to_le_bytes());
        put16(4, 0x14c); put16(20, 224); put16(24, 0x10b);
        let mut put32 = |at, value: u32| data[at..at+4].copy_from_slice(&value.to_le_bytes());
        put32(24+32, 4096); put32(24+56, 4096); put32(24+60, 1024);
        put32(24+92, 16); put32(24+96+16, 512); put32(24+100+16, 128);
        for (at, value) in [(16,6),(20,0x80000018),(40,2),(44,0x80000030),(64,0x409),(68,72),(72,600),(76,38)] {
            put32(512+at,value);
        }
        for at in [14,38,62] { data[512+at..512+at+2].copy_from_slice(&1u16.to_le_bytes()); }
        data[602..604].copy_from_slice(&3u16.to_le_bytes());
        for (n,c) in "abc".encode_utf16().enumerate() { data[604+n*2..606+n*2].copy_from_slice(&c.to_le_bytes()); }
        data
    }

    #[test]
    fn string_bundle_and_missing_id() {
        let data = fixture(); let image = Image::parse(&data).unwrap();
        assert_eq!(image.string_resource(17).unwrap(), vec![97,98,99]);
        assert!(image.string_resource(16).unwrap().is_empty());
        assert!(image.string_resource(32).is_err());
    }

    #[test]
    fn malformed_resource_offsets_and_lengths() {
        let mut data = fixture();
        data[532..536].copy_from_slice(&0xfffffff0u32.to_le_bytes());
        assert!(Image::parse(&data).unwrap().string_resource(17).is_err());
        let mut data = fixture(); data[602..604].copy_from_slice(&300u16.to_le_bytes());
        assert!(Image::parse(&data).unwrap().string_resource(17).is_err());
    }
}
