/// Number of LDT entries
pub(in crate::kernel::dos) const LDT_ENTRIES: usize = 8192;

/// LDT index of the "low memory" selector. Base=0, limit=1MB, 16-bit.
/// DOS handlers that need to return a pointer to a fixed low-memory byte
/// (INDOS flag, LOL, IVT vectors) use this as ES; BX is the linear address.
pub(super) const LOW_MEM_LDT_IDX: usize = 5;

/// Selector value for LOW_MEM_LDT_IDX (TI=1, RPL=3).
pub(in crate::kernel::dos) const LOW_MEM_SEL: u16 = ((LOW_MEM_LDT_IDX as u16) << 3) | 4 | 3;

/// LDT index of the PSP selector (ES on return from dpmi_enter).
/// Matches CWSDPMI's `l_apsp = 18` so DOS/4GW's first dynamic alloc lands at
/// LDT[20] (sel 0xA7) — same as CWSDPMI.
pub(super) const PSP_LDT_IDX: usize = 18;

/// Selector value for PSP_LDT_IDX (TI=1, RPL=3).
pub(in crate::kernel::dos) const PSP_SEL: u16 = ((PSP_LDT_IDX as u16) << 3) | 4 | 3;

/// LDT indices for the client's initial CS/DS/SS. Matches CWSDPMI's
/// l_acode=16, l_adata=17, l_apsp=18 layout. SS lives at l_aenv=19 (CWSDPMI
/// uses that slot for the env pointer; RetroOS allocates the env selector
/// dynamically). LDT[1..15] stays null so DOS/4GW's "lar probe" sees the
/// CWSDPMI-shaped empty range.
pub(super) const CLIENT_CS_LDT_IDX: usize = 16;
pub(super) const CLIENT_DS_LDT_IDX: usize = 17;
pub(super) const CLIENT_SS_LDT_IDX: usize = 19;

/// Maximum number of real-mode callbacks (INT 31h/0303h)
const MAX_CALLBACKS: usize = 16;

/// Processor exception-vector namespace exposed by DPMI services 0202H/0203H
/// and 0210H..0213H: vectors 00H through 1FH, including CPU-reserved slots.
pub(super) const NUM_EXCEPTION_VECTORS: usize = 32;

pub(super) fn exception_index(vector: u8) -> Option<usize> {
    let index = usize::from(vector);
    (index < NUM_EXCEPTION_VECTORS).then_some(index)
}

/// Per-thread DPMI state (heap-allocated, attached to Thread.dpmi).
/// The LDT and `pm_vectors` live on `DosState` — always allocated at thread
/// init — so DPMI entry/exit doesn't have to (re)allocate them. See
/// `feedback_ldt_in_dpmi.md`.
pub struct DpmiState {
    /// Ownership domain in the Ring-3 extended-memory pool (`DLL_EXTMEM_ADDR`).
    pub(super) memory_owner: u32,
    /// First address offered to this client. Suspended parent allocations and
    /// EMS backing remain owned by the common manager and cannot overlap it.
    pub(in crate::kernel::dos) mem_start: u32,
    /// DPMI 0.9 exception handler vectors (set via INT 31h/0203H).
    /// Applies to protected-mode faults only; serves as the fallback when
    /// the protected-mode 1.0 table below has slot (0, 0).
    pub(super) exc_vectors: [(u16, u32); NUM_EXCEPTION_VECTORS],
    /// DPMI 1.0 protected-mode exception handler vectors (set via
    /// INT 31h/0212H). Consulted first when a fault originated in PM
    /// (`from_vm86 == false`); takes precedence over the 0.9 fallback.
    pub(super) pm_exc_vectors: [(u16, u32); NUM_EXCEPTION_VECTORS],
    /// DPMI 1.0 real-mode exception handler vectors (set via INT
    /// 31h/0213H). Consulted first when a fault originated in VM86
    /// (`from_vm86 == true`); otherwise the real-mode IVT is used.
    /// Per DPMI 1.0 §6.1.4 the handler runs in PM with an implied
    /// mode switch — the selector:offset is a PM target, not a real
    /// segment:offset.
    pub(super) rm_exc_vectors: [(u16, u32); NUM_EXCEPTION_VECTORS],
    /// Real-mode callbacks (INT 31h/0303h)
    /// Each entry: Some((pm_cs, pm_eip, rm_struct_sel, rm_struct_off))
    pub(super) callbacks: [Option<(u16, u32, u16, u32)>; MAX_CALLBACKS],
    /// Client mode bit-width as declared at INT 2F/1687h → entry point.
    /// Determines the operand size used for FAR CALL/INT frames the client
    /// places on its own stack (4 vs 8 bytes for CALL FAR, 6 vs 12 bytes for
    /// INT). The stub LDT segment itself is 16-bit, so we can't infer this
    /// from the trapped CS — we must remember what the client declared.
    pub(in crate::kernel::dos) client_use32: bool,
    /// RM PSP segment captured at `dpmi_enter`. `dos.current_psp` remains a
    /// segment; this field identifies the PSP whose LDT[18] view and env word
    /// were installed for the DPMI client.
    pub(in crate::kernel::dos) saved_rm_psp: u16,
    /// Original PSP[0x2C] value (RM env paragraph) captured at DPMI entry.
    /// The in-memory word contains an env selector while the client runs.
    pub(in crate::kernel::dos) saved_rm_env: u16,
    /// LDT slot of the env selector allocated at DPMI entry, or 0 for a null
    /// environment or allocation failure. Non-zero implies PSP[0x2C] of
    /// `saved_rm_psp` is currently patched with `idx_to_sel(env_ldt_idx)`.
    pub(in crate::kernel::dos) env_ldt_idx: usize,
    /// Number of nested exception handlers using the fixed exception-stack
    /// slots. Continuations themselves are stored in LockedStackState.
    pub(super) exc_depth: usize,
    /// Virtual-IF state for this client's address space (per-CLI-site exit map +
    /// the open window). Owned here, dropped with the client. See `vif.rs`.
    pub(in crate::kernel::dos) vif: super::vif::VifMap,
}

impl DpmiState {
    pub(super) fn new(memory_owner: u32, mem_start: u32) -> Self {
        Self {
            memory_owner,
            mem_start,
            exc_vectors: [(0, 0); NUM_EXCEPTION_VECTORS],
            pm_exc_vectors: [(0, 0); NUM_EXCEPTION_VECTORS],
            rm_exc_vectors: [(0, 0); NUM_EXCEPTION_VECTORS],
            callbacks: [None; MAX_CALLBACKS],
            client_use32: false,
            saved_rm_psp: 0,
            saved_rm_env: 0,
            env_ldt_idx: 0,
            exc_depth: 0,
            vif: super::vif::VifMap::new(),
        }
    }

    pub(in crate::kernel::dos) fn memory_owner(&self) -> u32 {
        self.memory_owner
    }
}

#[cfg(test)]
mod tests {
    use super::exception_index;

    #[test]
    fn exception_vector_namespace_includes_reserved_cpu_slots() {
        assert_eq!(exception_index(0x00), Some(0x00));
        assert_eq!(exception_index(0x0f), Some(0x0f));
        assert_eq!(exception_index(0x1f), Some(0x1f));
        assert_eq!(exception_index(0x20), None);
        assert_eq!(exception_index(0xff), None);
    }
}
