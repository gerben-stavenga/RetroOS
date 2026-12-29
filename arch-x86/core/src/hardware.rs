//! CPU and interrupt controller operations available during trap dispatch.
use crate::trap::IrqController;

/// Every x86 instruction the arch executes: one method each, on raw
/// operands. Implemented once, by the glue's `Cpu`; Lean takes each method as
/// a hardware axiom. Deciding *what* to execute lives in the core, never here.
pub trait X86 {
    // Control and debug registers.
    fn read_cr0(&self) -> u32;
    fn write_cr0(&mut self, value: u32);
    fn read_cr2(&self) -> u32;
    /// `mov rax, cr2` in a brief 64-bit section; compat mode only.
    fn read_cr2_wide(&self) -> u64;
    fn read_cr3(&self) -> u32;
    fn write_cr3(&mut self, value: u32);
    /// `#UD` on CPUs without CR4: callers check `CpuCapabilities::cr4` first.
    fn read_cr4(&self) -> u32;
    fn write_cr4(&mut self, value: u32);
    fn read_dr6(&self) -> u32;
    fn write_dr6(&mut self, value: u32);

    // TLB, caches and ordering.
    fn invlpg(&mut self, address: usize);
    fn wbinvd(&mut self);
    fn mfence(&mut self);

    // MSRs, counters and identification.
    fn rdmsr(&self, msr: u32) -> u64;
    fn wrmsr(&mut self, msr: u32, value: u64);
    fn rdtsc(&self) -> u64;
    /// EFLAGS.ID is writable, i.e. CPUID exists (not on a 386 or early 486).
    fn has_cpuid(&self) -> bool;
    fn cpuid(&self, leaf: u32, subleaf: u32) -> (u32, u32, u32, u32);

    // Descriptor tables and segments.
    fn lgdt(&mut self, base: u32, limit: u16);
    fn lidt(&mut self, base: u32, limit: u16);
    fn ltr(&mut self, selector: u16);
    fn lldt(&mut self, selector: u16);
    /// Load DS/ES/FS/SS with `data` and GS with `tls`, then far-return to `code`.
    fn reload_segments(&mut self, data: u16, code: u16, tls: u16);
    fn read_cs(&self) -> u16;
    /// `mov reg, gs:[0]`: this CPU's TLS self-pointer.
    fn thread_pointer(&self) -> u32;

    // Interrupts.
    fn interrupts_enabled(&self) -> bool;
    fn cli(&mut self);
    fn sti(&mut self);
    fn hlt(&mut self);
    /// `sti; hlt; cli`: wait for one interrupt without a wake-up race.
    fn sti_hlt_cli(&mut self);

    // Port I/O.
    fn inb(&mut self, port: u16) -> u8;
    fn inw(&mut self, port: u16) -> u16;
    fn inl(&mut self, port: u16) -> u32;
    fn outb(&mut self, port: u16, value: u8);
    fn outw(&mut self, port: u16, value: u16);
    fn outl(&mut self, port: u16, value: u32);
    /// `rep insw`: one VM exit for the whole buffer on a virtualized host.
    fn insw(&mut self, port: u16, buffer: &mut [u16]);
    /// `rep outsw`.
    fn outsw(&mut self, port: u16, buffer: &[u16]);
    /// `out dx, eax` that may let the host change guest RAM (a KVM hypercall).
    fn vm_exit(&mut self, port: u16, value: u32);

    // FPU.
    fn fninit(&mut self);
    fn fxsave(&mut self, area: &mut crate::x86_defs::FxState);
    fn fxrstor(&mut self, area: &crate::x86_defs::FxState);
    fn fsave(&mut self, area: &mut crate::x86_defs::FxState);
    fn frstor(&mut self, area: &crate::x86_defs::FxState);
    /// `fxsave64` in a brief 64-bit section; compat mode only.
    fn fxsave_wide(&mut self, area: &mut crate::x86_defs::FxState);
    /// `fxrstor64` in a brief 64-bit section; compat mode only.
    fn fxrstor_wide(&mut self, area: &crate::x86_defs::FxState);

    // Mode switches (entry.asm).
    /// Toggle EFER.LME with paging off and load `cr3`: PAE <-> compat mode.
    fn toggle_prot_compat(&mut self, cr3: u32);
    /// `mov esp, esp` in a brief 64-bit section: clears RSP[63:32].
    fn zero_rsp_high(&mut self);

    // Memory that is not a Rust object: the recursive page-table window, the
    // temp windows, the PML4, MMIO, user pages and the guest-built LDT. The
    // core reaches it only by linear address, so no Rust reference can go
    // stale when a window is remapped.
    /// `mov` from `address` (aligned accesses are single loads).
    fn load<T: Copy>(&self, address: usize) -> T;
    /// `mov` to `address`.
    fn store<T: Copy>(&mut self, address: usize, value: T);
    /// `xchg` of a 32-bit word.
    fn swap_u32(&mut self, address: usize, value: u32) -> u32;
    /// `lock cmpxchg8b` loop; PAE CPUs only.
    fn swap_u64(&mut self, address: usize, value: u64) -> u64;
    /// `rep movsb` from `src` to `dst`; the ranges do not overlap.
    fn copy(&mut self, dst: usize, src: usize, len: usize);
    /// `rep stosb`.
    fn fill(&mut self, dst: usize, byte: u8, len: usize);
}

/// Linear address of an arch table, for a descriptor base, `lgdt`/`lidt` or an MSR.
#[inline]
pub fn address_of<T>(table: &T) -> u32 {
    table as *const T as usize as u32
}

/// Linear address of a kernel buffer handed to `X86::copy`.

/// The glue the core runs on: the instructions of [`X86`], plus the state
/// that is not yet core data (shared kernel paging, frame refcounts, pending
/// IRQs) and the diagnostics hooks.
pub trait Hardware: X86 + arch_ring0::SupplyMemOps + arch_ring0::FrameRefs {
    /// Entry format of the live tables (legacy or PAE).
    type Slot: Entry;
    /// The facts the BSP fixed during boot; immutable afterwards.
    fn machine(&self) -> &crate::core_state::Machine;

    // Addresses only the glue knows: linker symbols and this CPU's TLS pages.
    // The core never dereferences them; it uses `X86` loads and stores.
    /// The shared zero page.
    fn zero_page() -> usize;
    /// End of the loaded image: the kernel heap starts here.
    fn heap_base() -> usize;
    /// `[start, end)` of the kernel's read-only data.
    fn rodata() -> (usize, usize);
    /// 64-bit `SYSCALL` entry stub, for LSTAR.
    fn syscall_entry() -> u64;
    /// ESPFIX return stub.
    fn espfix_return() -> u64;
    /// This CPU's root page-table page.
    fn root_window() -> usize;
    /// This CPU's PML4 page.
    fn pml4_window() -> usize;
    /// This CPU's two consecutive temp windows: source, then destination.
    fn temp_window() -> usize;
    /// This CPU's Ring-1 IPC alias page.
    fn ipc_alias() -> usize;

    // Boot-time page-table physical addresses (paging is still OFF).
    // On bare metal these compute `(ptr - KERNEL_BASE + kernel_phys) >> 12` (and `commit_boot_table` is a no-op);
    // in the formal hardware model they bind each table's physical frame and contents into `ram`.
    /// Physical page number of a boot page table (`&[Entry32]` or `&[Entry64]`).
    fn boot_table_page(&mut self, table: &[Self::Slot], kernel_phys: usize) -> u64;
    /// Publish finalized entries of a self-referential boot page table (`root` / PAE `scratch`).
    fn commit_boot_table(&mut self, page: u64, table: &[Self::Slot]);
    /// Physical byte address of the 4-entry PAE hardware PDPT.
    fn boot_pdpt_phys(&mut self, pdpt: &[u64; 4], kernel_phys: usize) -> u32;

    // Shared kernel paging state (one lock).
    type Guard;
    fn lock(&self) -> Self::Guard;
    fn generation(&self) -> u32;
    fn publish_generation(&mut self);

    // This CPU's pending IRQs; the nested path touches only these.
    fn irq_controller(&self) -> IrqController;
    fn queue_irq(&mut self, bit: u8);
    fn has_pending_irqs(&self) -> bool;
    fn wait_for_irq(&mut self);

    // Diagnostics.
    type FaultSample;
    fn time(&mut self, stage: arch_abi::ExecutionProfileStage);
    fn sample_fault(&self) -> Self::FaultSample;
    fn halt_forever(&mut self);
    fn espfix_fault(&mut self, v: u8, regs: &Regs, slot: [u32; 6]);
    fn panic_with_regs(&self, cpu: &CpuPaging, msg: &str, regs: &Regs);
}

use crate::paging::Entry;
use crate::x86_defs::CpuPaging;
use arch_abi::Regs;
