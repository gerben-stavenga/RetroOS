//! Hosted kernel transport to the freestanding arch-metal supervisor.
mod entry;
mod run;
pub(crate) mod setup;
#[cfg(test)] mod tests;
pub use run::execute;
pub(crate) use setup::kick;
use arch_abi::{Memory, X86, UserPage, MappingError, MappingFailure, page_supply::PageInput};
use vm_abi::{self as vm, Exchange, op};
use crate::{backend::Interp, space::AddressSpace};

pub(crate) fn supply_status() -> arch_abi::page_supply::SupplyStatus {
    setup::with(|cpu| {
        let returned = unsafe { (*cpu.message).supply_returned as usize };
        arch_abi::page_supply::SupplyStatus {
            needed: arch_abi::page_supply::SUPPLY_CAPACITY - cpu.reserve().len(),
            returned,
        }
    })
}

fn request<R>(operation: u64, args: [u64; 6], prepare: impl FnOnce(&mut Exchange), finish: impl FnOnce(&mut Exchange) -> R) -> R {
    setup::with(|cpu| {
        let message = unsafe { &mut *cpu.message };
        message.operation = operation;
        message.args = args;
        assert_eq!(message.page_count, 0, "unclaimed pages in exchange");
        prepare(message);
        run::until_return(cpu, false);
        finish(unsafe { &mut *cpu.message })
    })
}
fn empty(operation: u64) { request(operation, [0; 6], |_| {}, |_| {}); }
fn root_operation(operation: u64, root: &mut AddressSpace, pages: PageInput) -> PageInput {
    let incoming = root.0;
    request(operation, [0; 6], |m| { m.root = incoming; m.put_pages(pages); }, |m| { root.0 = m.root; unsafe { m.take_pages() } })
}
fn batch_result(m: &Exchange) -> Result<(), MappingFailure> {
    m.mapping_status().map_err(|error| MappingFailure { error, completed: m.result[1] as usize })
}
impl Memory for Interp {

    type AddressSpace = AddressSpace;
    fn activate(&mut self, mut root: AddressSpace) -> AddressSpace {
        assert!(root_operation(op::ACTIVATE, &mut root, PageInput::new()).is_empty());
        root
    }
    fn supply_pages(&mut self, pages: PageInput) -> (usize, PageInput) {
        request(op::SUPPLY, [0; 6], |m| m.put_pages(pages), |m| (m.result[0] as usize, unsafe { m.take_pages() }))
    }
    fn user_fork(&mut self, root: &mut AddressSpace, pages: PageInput) -> ((), PageInput) { ((), root_operation(op::FORK, root, pages)) }
    fn free_user_pages(&mut self) { empty(op::CLEAN); }
    fn destroy_space(&mut self, root: &mut AddressSpace) {
        assert!(root_operation(op::DESTROY, root, PageInput::new()).is_empty());
    }
    fn alias_mappings(&mut self, a: UserPage, b: UserPage, count: usize, pages: PageInput) -> (Result<(), MappingError>, PageInput) {
        request(op::ALIAS, [a.address(), count as u64, b.address(), 0, 0, 0], |m| m.put_pages(pages), |m| (m.mapping_status(), unsafe { m.take_pages() }))
    }
    fn swap_mappings(&mut self, a: UserPage, b: UserPage, count: usize, pages: PageInput) -> (Result<(), MappingError>, PageInput) {
        request(op::SWAP, [a.address(), count as u64, b.address(), 0, 0, 0], |m| m.put_pages(pages), |m| (m.mapping_status(), unsafe { m.take_pages() }))
    }
    fn edit_mappings(&mut self, start: UserPage, count: usize, operation: arch_abi::mapping::Edit,
        pages: PageInput) -> (Result<(), MappingFailure>, PageInput) {
        request(op::EDIT_MAPPINGS, [start.address(), count as u64, 0, 0, 0, 0],
            |message| { message.put_edit(operation); message.put_pages(pages); },
            |message| (batch_result(message), unsafe { message.take_pages() }))
    }

    fn replace_mappings(&mut self, start: UserPage, entries: &[arch_abi::mapping::Install<'_>], mut pages: PageInput) -> (Result<(), MappingFailure>, PageInput) {
        if !entries.is_empty() {
            if let Err(error) = start.offset(entries.len() - 1) { return (Err(MappingFailure { error, completed: 0 }), pages); }
        }
        for (chunk, entries) in entries.chunks(vm::MAPPINGS).enumerate() {
            let base = chunk * vm::MAPPINGS;
            let page = match start.offset(base) { Ok(page) => page, Err(error) => return (Err(MappingFailure { error, completed: base }), pages) };
            let (result, unused) = request(op::REPLACE_MAPPINGS, [page.address(), entries.len() as u64, 0, 0, 0, 0],
                |m| { m.entries[..entries.len()].copy_from_slice(arch_abi::mapping::Install::entries(entries)); m.put_pages(pages); },
                |m| (batch_result(m), unsafe { m.take_pages() }));
            pages = unused;
            if let Err(mut error) = result { error.completed += base; return (Err(error), pages); }
        }
        (Ok(()), pages)
    }
    fn fill_mappings(&mut self, start: UserPage, count: usize, entry: arch_abi::mapping::Install<'_>, pages: PageInput) -> (Result<(), MappingFailure>, PageInput) {
        request(op::FILL_MAPPINGS, [start.address(), count as u64, 0, 0, 0, 0], |m| { m.entries[0] = entry.entry(); m.put_pages(pages); }, |m| (batch_result(m), unsafe { m.take_pages() }))
    }
    fn user_page(&mut self, page: UserPage) -> Result<&[u8; arch_abi::PAGE_SIZE], MappingError> {
        let fast = setup::with(|cpu| fast_resolve(cpu, page.address(), false));
        match fast {
            FastPath::Ready(p) => Ok(unsafe { &*(p as *const [u8; arch_abi::PAGE_SIZE]) }),
            FastPath::NeedsVm => {
                request(op::RESOLVE_USER_PAGE, [page.address(), 0, 0, 0, 0, 0], |_| {}, |m| m.mapping_status())?;
                setup::with(|cpu| match fast_resolve(cpu, page.address(), false) {
                    FastPath::Ready(p) => Ok(unsafe { &*(p as *const [u8; arch_abi::PAGE_SIZE]) }),
                    _ => Err(MappingError::InvalidAddress),
                })
            }
            FastPath::Denied => Err(MappingError::InvalidAddress),
        }
    }
    fn user_page_mut(&mut self, page: UserPage, pages: PageInput) -> (Result<&mut [u8; arch_abi::PAGE_SIZE], MappingError>, PageInput) {
        let fast = setup::with(|cpu| fast_resolve(cpu, page.address(), true));
        match fast {
            FastPath::Ready(p) => (Ok(unsafe { &mut *(p as *mut [u8; arch_abi::PAGE_SIZE]) }), pages),
            FastPath::NeedsVm => {
                let (res, unused) = request(
                    op::RESOLVE_USER_PAGE,
                    [page.address(), 1, 0, 0, 0, 0],
                    |m| m.put_pages(pages),
                    |m| (m.mapping_status(), unsafe { m.take_pages() }),
                );
                let out = res.and_then(|()| setup::with(|cpu| match fast_resolve(cpu, page.address(), true) {
                    FastPath::Ready(p) => Ok(unsafe { &mut *(p as *mut [u8; arch_abi::PAGE_SIZE]) }),
                    _ => Err(MappingError::InvalidAddress),
                }));
                (out, unused)
            }
            FastPath::Denied => (Err(MappingError::InvalidAddress), pages),
        }
    }
}

#[cfg(test)]
impl arch_abi::mapping::InspectMappings for Interp {
    fn read_mappings(&mut self, start: UserPage, entries: &mut [arch_abi::page_entry::PageEntry]) -> Result<(), MappingFailure> {
        if !entries.is_empty() { start.offset(entries.len() - 1).map_err(|error| MappingFailure { error, completed: 0 })?; }
        for (chunk, entries) in entries.chunks_mut(vm::MAPPINGS).enumerate() {
            let base = chunk * vm::MAPPINGS;
            let page = start.offset(base).map_err(|error| MappingFailure { error, completed: base })?;
            request(op::READ_MAPPINGS, [page.address(), entries.len() as u64, 0, 0, 0, 0], |_| {}, |m| {
                let result = batch_result(m);
                let copied = result.as_ref().err().map_or(entries.len(), |e| e.completed);
                entries[..copied].copy_from_slice(&m.entries[..copied]);
                result.map_err(|mut e| { e.completed += base; e })
            })?;
        }
        Ok(())
    }
    fn read_mapping_run(&mut self, start: UserPage, maximum: usize) -> Result<(arch_abi::page_entry::PageEntry, usize), MappingError> {
        request(op::READ_RUN, [start.address(), maximum as u64, 0, 0, 0, 0], |_| {}, |m| m.mapping_status().map(|()| (m.entries[0], m.result[1] as usize)))
    }
}

enum FastPath {
    Ready(*mut u8),
    NeedsVm,
    Denied,
}

// Read-only fast-path translation through the shared guest RAM mapping.
// Never mutates page tables or FrameOwnership refcounts; any write that needs
// demand allocation or COW dedup delegates to `arch-vm` via `op::TRANSFER_MEM`.
fn fast_resolve(cpu: &setup::KvmCpu, address: u64, write: bool) -> FastPath {
    use vm_abi::UserMemory;
    const PRESENT: u64 = 1;
    const READ_WRITE: u64 = 2;
    const USER: u64 = 4;
    const SOFT_RO: u64 = 1 << 9;
    const RESERVED: u64 = 1 << 10;
    const BLOCKED: u64 = 1 << 8;
    const MASK: u64 = 0x000f_ffff_ffff_f000;

    if UserPage::new(address & !4095).is_err() { return FastPath::Denied; }
    let UserMemory { low_root, high_root, zero_page } = unsafe { (*cpu.message).memory };
    let low = address < 0xc000_0000;
    if !low && high_root == 0 { return FastPath::Denied; }
    let levels = if low { 3 } else { 4 };
    let mut table = if low { low_root } else { high_root };
    let index = |level| ((address >> (12 + 9 * level)) & 511u64) as usize;
    let read_entry = |page: u64, idx: usize| -> u64 {
        unsafe { cpu.frame(page).cast::<u64>().add(idx).read_volatile() }
    };

    let mut needs_vm = false;
    for level in (0..levels).rev() {
        let entry = read_entry(table, index(level));
        if entry & PRESENT == 0 {
            let (frame, leaf) = if low {
                if level != 0 || entry == 0 {
                    (zero_page, (zero_page << 12) | PRESENT | USER)
                } else {
                    return FastPath::Denied;
                }
            } else {
                if entry & RESERVED == 0 || entry & BLOCKED != 0 {
                    return FastPath::Denied;
                }
                ((entry & MASK) >> 12, (entry & !RESERVED) | PRESENT)
            };
            if write {
                if leaf & SOFT_RO != 0 || (!low && leaf & USER == 0) { return FastPath::Denied; }
                return FastPath::NeedsVm;
            }
            return FastPath::Ready(unsafe { cpu.frame(frame).add(address as usize & 4095) });
        }
        if write && entry & READ_WRITE == 0 { needs_vm = true; }
        if level == 0 {
            if !low && entry & USER == 0 { return FastPath::Denied; }
            if write && entry & SOFT_RO != 0 { return FastPath::Denied; }
            if write && needs_vm { return FastPath::NeedsVm; }
            return FastPath::Ready(unsafe { cpu.frame((entry & MASK) >> 12).add(address as usize & 4095) });
        }
        table = (entry & MASK) >> 12;
    }
    FastPath::Denied
}

fn vm_transfer_write(
    cpu: &mut setup::KvmCpu,
    address: u64,
    src: Option<*const u8>,
    n: usize,
    supplied: &mut Option<PageInput>,
) -> bool {
    let use_reserve = supplied.is_none();
    let message = unsafe { &mut *cpu.message };
    message.operation = op::TRANSFER_MEM;
    message.args = [address, n as u64, 1, use_reserve as u64, 0, 0];
    assert_eq!(message.page_count, 0, "unclaimed pages in exchange");
    match src {
        Some(ptr) => unsafe { core::ptr::copy_nonoverlapping(ptr, message.data.as_mut_ptr(), n); }
        None => message.data[..n].fill(0),
    }
    if let Some(pages) = supplied.take() {
        message.put_pages(pages);
    }
    run::until_return(cpu, false);
    let message = unsafe { &mut *cpu.message };
    if !use_reserve {
        *supplied = Some(unsafe { message.take_pages() });
    }
    message.result[0] != 0
}

fn valid_range(address: u64, length: usize) -> bool {
    address.checked_add(length as u64).is_some_and(|end|
        end <= 0xc0000000 || address >= 1 << 39 && end <= 1 << 47)
}
fn transfer(address: u64, buffer: *mut u8, length: usize, mut supplied: Option<PageInput>, write: bool) -> (Option<()>, PageInput) {
    if !valid_range(address, length) { return (None, supplied.unwrap_or_default()); }
    setup::with(|cpu| {
        let mut offset = 0;
        while offset < length {
            let at = address + offset as u64;
            let n = (length - offset).min(4096 - (at as usize & 4095));
            match fast_resolve(cpu, at, write) {
                FastPath::Ready(pointer) => unsafe {
                    if write {
                        core::ptr::copy_nonoverlapping(buffer.add(offset), pointer, n);
                    } else {
                        core::ptr::copy_nonoverlapping(pointer, buffer.add(offset), n);
                    }
                },
                FastPath::NeedsVm => {
                    if !vm_transfer_write(cpu, at, Some(unsafe { buffer.add(offset) }), n, &mut supplied) {
                        return (None, supplied.unwrap_or_default());
                    }
                }
                FastPath::Denied => return (None, supplied.unwrap_or_default()),
            }
            offset += n;
        }
        (Some(()), supplied.unwrap_or_default())
    })
}
impl Interp {
    pub(crate) fn read<T: Copy>(&self, address: u64) -> T {
        let mut value = core::mem::MaybeUninit::<T>::uninit();
        transfer(address, value.as_mut_ptr().cast(), core::mem::size_of::<T>(), None, false).0.expect("inaccessible guest read");
        unsafe { value.assume_init() }
    }
    #[cfg(test)]
    pub(crate) fn write<T: Copy>(&mut self, address: u64, value: T) { transfer(address, (&value as *const T).cast_mut().cast(), core::mem::size_of::<T>(), None, true).0.unwrap_or_else(|| panic!("inaccessible guest write at {address:#x}")); }
    pub(crate) fn copy_from(&self, address: u64, bytes: &mut [u8], pages: PageInput) -> (Option<()>, PageInput) { transfer(address, bytes.as_mut_ptr(), bytes.len(), Some(pages), false) }
    #[cfg(test)]
    pub(crate) fn copy_to(&mut self, address: u64, bytes: &[u8], pages: PageInput) -> (Option<()>, PageInput) { transfer(address, bytes.as_ptr().cast_mut(), bytes.len(), Some(pages), true) }
    #[cfg(test)]
    pub(crate) fn zero(&mut self, address: u64, length: usize) {
        assert!(valid_range(address, length), "invalid guest zero range");
        setup::with(|cpu| {
            let mut offset = 0;
            let mut none = None;
            while offset < length {
                let at = address + offset as u64;
                let n = (length - offset).min(4096 - (at as usize & 4095));
                match fast_resolve(cpu, at, true) {
                    FastPath::Ready(p) => unsafe { core::ptr::write_bytes(p, 0, n); }
                    FastPath::NeedsVm => assert!(vm_transfer_write(cpu, at, None, n, &mut none), "inaccessible guest zero"),
                    FastPath::Denied => panic!("inaccessible guest zero"),
                }
                offset += n;
            }
        });
    }
    #[cfg(test)]
    pub(crate) fn copy_within(&mut self, src: u64, dst: u64, length: usize) {
        assert!(valid_range(src, length) && valid_range(dst, length), "invalid guest copy range");
        setup::with(|cpu| {
            let mut remaining = length;
            let mut none = None;
            let mut scratch = [0u8; 4096];
            while remaining != 0 {
                let backwards = dst > src;
                let (s, d, n) = if backwards {
                    let s_end = src + remaining as u64;
                    let d_end = dst + remaining as u64;
                    let n = remaining.min(((s_end - 1) as usize & 4095) + 1)
                        .min(((d_end - 1) as usize & 4095) + 1);
                    (s_end - n as u64, d_end - n as u64, n)
                } else {
                    let offset = (length - remaining) as u64;
                    let s = src + offset; let d = dst + offset;
                    (s, d, remaining.min(4096 - (s as usize & 4095)).min(4096 - (d as usize & 4095)))
                };
                let FastPath::Ready(from) = fast_resolve(cpu, s, false) else { panic!("inaccessible guest copy source"); };
                match fast_resolve(cpu, d, true) {
                    FastPath::Ready(to) => {
                        for step in 0..n {
                            let i = if backwards { n - step - 1 } else { step };
                            unsafe { to.add(i).write_volatile(from.add(i).read_volatile()); }
                        }
                    }
                    FastPath::NeedsVm => {
                        unsafe { core::ptr::copy_nonoverlapping(from, scratch.as_mut_ptr(), n); }
                        assert!(vm_transfer_write(cpu, d, Some(scratch.as_ptr()), n, &mut none), "inaccessible guest copy destination");
                    }
                    FastPath::Denied => panic!("inaccessible guest copy destination"),
                }
                remaining -= n;
            }
        });
    }
}
thread_local! {
    static LDT: std::cell::Cell<(*const u64, usize, bool)> = const { std::cell::Cell::new((core::ptr::null(), 0, false)) };
    static LDT_MIRROR: std::cell::RefCell<(Vec<u64>, bool)> = const { std::cell::RefCell::new((Vec::new(), false)) };
}
fn descriptors_ready() {
    LDT.with(|slot| {
        let (pointer, length, dirty) = slot.get();
        if !dirty { return; }
        LDT_MIRROR.with(|mirror_cell| {
            let mut guard = mirror_cell.borrow_mut();
            let (mirror, loaded) = &mut *guard;
            let src: &[u64] = if length == 0 { &[] } else { unsafe { core::slice::from_raw_parts(pointer, length) } };
            if !*loaded || mirror.len() != length {
                request(op::LOAD_LDT, [0, length as u64, 0, 0, 0, 0], |m| {
                    if length != 0 {
                        unsafe { core::ptr::copy_nonoverlapping(pointer.cast::<u8>(), m.data.as_mut_ptr(), length * 8); }
                    }
                }, |_| {});
                mirror.clear();
                mirror.extend_from_slice(src);
                *loaded = true;
            } else {
                let mut lo = length;
                let mut hi = 0usize;
                for i in 0..length {
                    if src[i] != mirror[i] {
                        if lo == length { lo = i; }
                        hi = i;
                    }
                }
                if lo < length {
                    let count = hi - lo + 1;
                    request(op::LOAD_LDT, [lo as u64, count as u64, 1, 0, 0, 0], |m| {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                pointer.add(lo).cast::<u8>(),
                                m.data.as_mut_ptr(),
                                count * 8,
                            );
                        }
                    }, |_| {});
                    mirror[lo..=hi].copy_from_slice(&src[lo..=hi]);
                }
            }
        });
        slot.set((pointer, length, false));
    });
}
fn ldt_descriptor(selector: u16) -> Option<u64> {
    if selector & 4 == 0 { return None; }
    let index = (selector >> 3) as usize;
    LDT.with(|slot| {
        let (pointer, length, _) = slot.get();
        if !pointer.is_null() && index < length {
            Some(unsafe { *pointer.add(index) })
        } else {
            Some(0)
        }
    })
}
fn decode_seg_base(desc: u64) -> u32 {
    (((desc >> 16) & 0xFFFF) | (((desc >> 32) & 0xFF) << 16) | (((desc >> 56) & 0xFF) << 24)) as u32
}
impl X86 for Interp {
    fn set_user_pf_handler(&mut self, cfg: Option<(u32, u32, u32, u32, u32, u32)>) {
        let args = match cfg {
            Some((entry, ctx, stack, start, end, io_packed)) => [
                u64::from(entry), u64::from(ctx), u64::from(stack),
                u64::from(start), u64::from(end), u64::from(io_packed),
            ],
            None => [0; 6],
        };
        request(op::SET_USER_PF_HANDLER, args, |_| {}, |_| {});
    }
    fn set_user_trap_config(&mut self, cfg: arch_abi::UserTrapConfig) {
        let mut flags = 0u64;
        let h32 = match cfg.handler32 {
            Some((e, s)) => { flags |= 1; u64::from(e) | (u64::from(s) << 32) }
            None => 0,
        };
        let (h64_e, h64_s) = match cfg.handler64 {
            Some((e, s)) => { flags |= 2; (e, s) }
            None => (0, 0),
        };
        let si = match cfg.softint_base {
            Some(b) => { flags |= 4; u64::from(b) }
            None => 0,
        };
        let vc = match cfg.vcpu_va {
            Some(v) => { flags |= 8; u64::from(v) << 32 }
            None => 0,
        };
        request(op::SET_USER_TRAP_CONFIG, [flags, h32, h64_e, h64_s, si | vc, 0], |_| {}, |_| {});
    }
    fn isa_unmask_irq(&mut self, _: u8) { panic!("hosted has no physical ISA interrupt controller"); }
    type Fx = crate::machine::FxState;
    fn fx_state_bytes(fx: &Self::Fx) -> Option<&[u8; 512]> { Some(&fx.0) }
    fn fx_state_bytes_mut(fx: &mut Self::Fx) -> Option<&mut [u8; 512]> { Some(&mut fx.0) }
    fn inb(&mut self, port: u16) -> u8 { crate::machine::inb(port) }
    fn inw(&mut self, port: u16) -> u16 { crate::machine::inw(port) }
    fn inl(&mut self, port: u16) -> u32 { crate::machine::inl(port) }
    fn outb(&mut self, port: u16, value: u8) { crate::machine::outb(port, value) }
    fn outw(&mut self, port: u16, value: u16) { crate::machine::outw(port, value) }
    fn outl(&mut self, port: u16, value: u32) { crate::machine::outl(port, value) }
    fn user_64_supported(&self) -> bool { true }
    fn switch_fx(&mut self, fx: &mut Self::Fx) { fx_switch(fx); }
    fn clean_fx_template(&self) -> Self::Fx { crate::machine::clean_fx_template() }
    fn fpu_st0(&self) -> [u8; 10] { fpu_st0() }
    fn fpu_pop(&mut self) { fpu_pop(); }
    fn load_ldt(&mut self, table: &[u64]) { assert!(table.len() <= 8192); LDT.with(|s| s.set((table.as_ptr(), table.len(), true))); descriptors_ready(); }
    fn on_ldt_changed(&mut self) { LDT.with(|s| { let (p, n, _) = s.get(); s.set((p, n, true)); }); }
    fn set_tls_entry(&mut self, index: i32, base: u32, limit: u32, pages: bool) -> i32 {
        request(op::TLS, [index as u64, base as u64, limit as u64, pages as u64, 0, 0], |_| {}, |m| m.result[0] as i32)
    }
    fn seg_base(selector: u16) -> u32 {
        if let Some(desc) = ldt_descriptor(selector) {
            return decode_seg_base(desc);
        }
        descriptors_ready();
        request(op::SEGMENT, [selector as u64, 0, 0, 0, 0, 0], |_| {}, |m| m.result[0] as u32)
    }
    fn seg_is_32(selector: u16) -> bool {
        if let Some(desc) = ldt_descriptor(selector) {
            return (desc & (1u64 << 54)) != 0;
        }
        descriptors_ready();
        request(op::SEGMENT, [selector as u64, 0, 0, 0, 0, 0], |_| {}, |m| m.result[1] != 0)
    }
}
pub fn fx_switch(fx: &mut crate::machine::FxState) {
    let incoming = fx.0;
    request(op::FX_SWITCH, [0; 6], |m| m.data[..512].copy_from_slice(&incoming), |m| fx.0.copy_from_slice(&m.data[..512]));
}
pub fn fpu_st0() -> [u8; 10] { request(op::FPU_ST0, [0; 6], |_| {}, |m| m.data[..10].try_into().unwrap()) }
pub fn fpu_pop() { empty(op::FPU_POP); }

pub(crate) mod paging {
    pub const PAGING_PAGES: usize = 1;
    pub unsafe fn initialize(storage: u64) {
        use arch_abi::Memory;
        let mut machine = crate::Interp::local();
        let mut old = machine.activate(crate::AddressSpace::empty());
        machine.destroy_space(&mut old);
        let mut pages = arch_abi::page_supply::PageInput::new();
        pages.push(unsafe { arch_abi::page_supply::OwnedPage::from_number(storage) });
        assert!(machine.supply_pages(pages).1.is_empty());
    }
}
