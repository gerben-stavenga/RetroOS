//! Boot page-table contents. Paging is off when these run: the glue hands in
//! the boot tables as plain arrays plus their physical page numbers, stores
//! nothing itself, and afterwards only loads CR3 and sets CR0.PG.
//!
//! Each builder fills every slot it touches; the tables arrive zeroed, so the
//! untouched slots stay not-present. The root's self-map slot (legacy PD[768],
//! PAE virtual-root slot 3) points back at the root.

use crate::paging::{Entry, Entry32, Entry64, flags};

/// Kernel image pages mapped at boot (5 MiB = 1 280 pages).
pub const BOOT_KERNEL_PAGES: usize = 256 + 1024;

/// Physical page numbers of the legacy boot tables.
#[derive(Copy, Clone)]
pub struct LegacyBootPages {
    pub root: u64,
    pub scratch: u64,
    pub pt_kernel: u64,
    pub pt_kernel2: u64,
    pub pt_top: u64,
}

/// Physical page numbers of the PAE boot tables.
#[derive(Copy, Clone)]
pub struct PaeBootPages {
    pub root: u64,
    pub scratch: u64,
    pub pt_pml4: u64,
    pub pt_kernel: u64,
    pub pt_kernel2: u64,
    pub pt_kernel3: u64,
    pub pt_top: u64,
    pub trampoline_pt: u64,
}

#[inline]
fn kernel_page_count(kernel_pages: usize) -> usize {
    if kernel_pages < BOOT_KERNEL_PAGES { kernel_pages } else { BOOT_KERNEL_PAGES }
}

/// Low-memory entry for physical page `i < 256`; VGA/ROM (0xA0..0xC0) uncached.
#[inline]
fn low_entry<E: Entry>(i: usize) -> E {
    let e = E::new(i as u64, true, false);
    if i >= 0xA0 && i < 0xC0 { E::from_raw(e.raw() | flags::CACHE_DISABLE) } else { e }
}

/// Legacy (2-level, 32-bit entries) boot tables:
/// - `scratch`: identity map of the first 4 MiB (PD[0]);
/// - `pt_kernel` (PD[770]): low memory at 512.., kernel image at 768..;
/// - `pt_kernel2` (PD[771]): kernel image overflow;
/// - `root[768]`: the self-map; `root[1023]`: the top table.
pub fn build_legacy_tables(
    pages: &LegacyBootPages,
    kernel_page: u64,
    kernel_pages: usize,
    root: &mut [Entry32; 1024],
    scratch: &mut [Entry32; 1024],
    pt_kernel: &mut [Entry32; 1024],
    pt_kernel2: &mut [Entry32; 1024],
) {
    let mut i = 0;
    while i < 1024 {
        scratch[i] = Entry32::new(i as u64, true, false);
        i += 1;
    }
    let mut j = 0;
    while j < 256 {
        pt_kernel[512 + j] = low_entry::<Entry32>(j);
        j += 1;
    }
    let n = kernel_page_count(kernel_pages);
    let mut k = 0;
    while k < n {
        let e = Entry32::new(kernel_page + k as u64, true, false);
        if k < 256 {
            pt_kernel[768 + k] = e;
        } else {
            pt_kernel2[k - 256] = e;
        }
        k += 1;
    }
    root[0] = Entry32::new(pages.scratch, true, false);
    root[768] = Entry32::new(pages.root, true, false);
    root[770] = Entry32::new(pages.pt_kernel, true, false);
    root[771] = Entry32::new(pages.pt_kernel2, true, false);
    root[1023] = Entry32::new(pages.pt_top, true, false);
}

/// PAE boot tables. `root` is the 512-entry virtual root (slots 0..4 become
/// the hardware PDPTEs):
/// - `scratch` (root[0]): slot 0 → itself, slot 1 → `pt_pml4`, slots 2.. → page `m`;
/// - `pt_pml4` (root[4]): the PML4 window;
/// - `pt_kernel`/`2`/`3` (root[5..8]): low memory, kernel image;
/// - `trampoline_pt`/`trampoline_pd`: identity map of the mode-toggle trampoline;
/// - `root[3]`: the self-map; `root[511]`: the top table.
pub fn build_pae_tables(
    pages: &PaeBootPages,
    kernel_page: u64,
    kernel_pages: usize,
    trampoline_page: usize,
    root: &mut [Entry64; 512],
    scratch: &mut [Entry64; 512],
    pt_pml4: &mut [Entry64; 512],
    pt_kernel: &mut [Entry64; 512],
    pt_kernel2: &mut [Entry64; 512],
    pt_kernel3: &mut [Entry64; 512],
    trampoline_pd: &mut [Entry64; 512],
    trampoline_pt: &mut [Entry64; 512],
) {
    assert!(trampoline_page + 1 < 512);
    trampoline_pt[trampoline_page] = Entry64::new(trampoline_page as u64, true, false);
    trampoline_pt[trampoline_page + 1] = Entry64::new(trampoline_page as u64 + 1, true, false);
    trampoline_pd[0] = Entry64::new(pages.trampoline_pt, true, false);
    let mut i = 0;
    while i < 512 {
        pt_pml4[i] = Entry64::new((512 + i) as u64, true, false);
        i += 1;
    }
    let mut j = 0;
    while j < 256 {
        pt_kernel[j] = low_entry::<Entry64>(j);
        j += 1;
    }
    let n = kernel_page_count(kernel_pages);
    let mut k = 0;
    while k < n {
        let e = Entry64::new(kernel_page + k as u64, true, false);
        if k < 256 {
            pt_kernel[256 + k] = e;
        } else if k < 256 + 512 {
            pt_kernel2[k - 256] = e;
        } else {
            pt_kernel3[k - 256 - 512] = e;
        }
        k += 1;
    }
    scratch[0] = Entry64::new(pages.scratch, true, false);
    scratch[1] = Entry64::new(pages.pt_pml4, true, false);
    let mut m = 2;
    while m < 512 {
        scratch[m] = Entry64::new(m as u64, true, false);
        m += 1;
    }
    root[0] = Entry64::new(pages.scratch, true, false);
    root[3] = Entry64::new(pages.root, true, false);
    root[4] = Entry64::new(pages.pt_pml4, true, false);
    root[5] = Entry64::new(pages.pt_kernel, true, false);
    root[6] = Entry64::new(pages.pt_kernel2, true, false);
    root[7] = Entry64::new(pages.pt_kernel3, true, false);
    root[511] = Entry64::new(pages.pt_top, true, false);
}
