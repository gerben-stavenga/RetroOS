use super::*;

/// One-shot at DPMI entry: install the initial PSP selector and (per
/// spec 4.1) convert PSP[0x2C] env segment to a selector. Pre-seeds the
/// Ring-3 PSP cache in `DOS_DLL_DATA_BASE` with `(initial_psp, PSP_SEL)`
/// so the well-known LDT[18] keeps its CWSDPMI-shape value for clients
/// that probe.
///
/// Does NOT touch `dos.current_psp` — that's pure DOS state and stays as
/// the segment value the entering program had.
pub(in crate::kernel::dos) fn install_dpmi_psp_view<A: crate::Core>(machine: &mut A, dos: &mut thread::DosState<A>) {
    let rm_psp = dos.current_psp;
    let psp_base = (rm_psp as u32) * 16;
    let env_seg = machine.read::<u16>(((psp_base + 0x2C) as usize) as u64);

    let dpmi = match dos.dpmi.as_mut() {
        Some(d) => d,
        None => return,
    };

    dpmi.saved_rm_psp = rm_psp;
    dpmi.saved_rm_env = env_seg;

    // PSP_SEL (= LDT[18]) descriptor: base = initial PSP, limit = 64K. Spec
    // says 100h but DOS/4GW reuses ES as scratch and needs 64K.
    dos.ldt[PSP_LDT_IDX] = make_data_desc_ex(psp_base, 0xFFFF, false);
    dos.ldt_alloc[0] |= 1 << PSP_LDT_IDX;

    // Seed the Ring-3 PSP cache with the initial PSP → PSP_SEL mapping so
    // DOS.DLL AH=51h/62h returns PSP_SEL for this PSP and AH=50h maps
    // PSP_SEL back to the segment.
    let zeros = [0u8; dos_abi::DLL_PSP_CACHE_SLOTS * 4];
    machine.copy_to(dos_abi::DLL_PSP_CACHE_ADDR as u64, &zeros);
    machine.write::<u16>(dos_abi::DLL_PSP_CACHE_ADDR as u64, rm_psp);
    machine.write::<u16>((dos_abi::DLL_PSP_CACHE_ADDR + 2) as u64, PSP_SEL);

    // Env conversion: PSP[0x2C] segment → selector. One-shot per spec
    // 4.1; never re-toggled. 16-bit Borland-family clients (DPMI16BI /
    // RTM) and 32-bit extenders (DOS/4GW) both observe selector form here.
    dpmi.env_ldt_idx = 0;
    if env_seg != 0
        && let Some(idx) = alloc_ldt(&mut dos.ldt_alloc) {
            let env_base = (env_seg as u32) * 16;
            dos.ldt[idx] = make_data_desc_ex(env_base, 0xFFFF, false);
            let env_sel = idx_to_sel(idx);
            machine.write::<u16>(((psp_base + 0x2C) as usize) as u64, env_sel);
            dpmi.env_ldt_idx = idx;
        }
}
