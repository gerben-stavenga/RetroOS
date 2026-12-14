//! KVM Ring-1 proxy over the unified `arch-metal` Ring-0 supervisor.
//!
//! Boot runs in Ring 0 (identical to Metal), completes one-time `CONFIGURE`,
//! drops to Ring 1 via `descriptors::enter_ring1()`, and then loops forever:
//! `out 0xf4` (VM exit to host) → real Ring-1 → Ring-0 `int 0x80` (`arch_call::*`).
use arch_abi::{UserPage, MappingError, MappingFailure};
use vm_abi::{self as vm, Exchange, op};
use arch_x86::{mapping, glue_descriptors as descriptors, glue_paging as paging, calls::trap, traps::arch_call};

#[unsafe(no_mangle)]
static mut VM_EXCHANGE: Exchange = Exchange::new();
static mut REGIONS: [arch_abi::backend::FrameRegion; 256] =
    [arch_abi::backend::FrameRegion { first: 0, end: 0, offset: 0 }; 256];
// Up to 2M frame counters at four bytes each, with 512 PTEs per PAE table.
static mut COUNTS_TABLES: [paging::RawPage; 4] = [const { paging::RawPage([0; 4096]) }; 4];
static mut LDT: [u64; 8192] = [0; 8192];

/// Called once by the loader's shared assembly startup, before any app runs.
pub unsafe fn boot() -> ! {
    unsafe { arch_x86::init_bsp(vm::IMAGE_PHYSICAL, crate::boot_pool()); }
    paging::finish_setup_paging();
    // The resident supervisor has its own terminal state and no VGA aperture.
    lib::term::term().set_aperture(None);
    lib::log::set_debug_sink(|byte| arch_x86::x86::outb(0xe9, byte));
    lib::log::set_fatal_handler(|| {
        arch_x86::x86::outl(vm::PANIC_PORT, 1);
        loop { arch_x86::x86::hlt(); }
    });
    unsafe { arch_x86::boot_mem::BootMemory::new().finish(); }
    let zero_page = paging::physical_page((&raw const arch_x86::ZERO_PAGE) as usize);
    let low_root = paging::root_page();
    let high_root = paging::pml4_page();
    unsafe {
        (*exchange()).memory = vm::UserMemory { low_root, high_root, zero_page };
        (*exchange()).reserve_address =
            (arch_x86::memory::reserve_address() - vm::IMAGE_VIRTUAL + vm::IMAGE_PHYSICAL) as u64;
    }

    // Complete one-time Ring-0 memory/ownership configuration from the host,
    // then drop permanently to Ring 1 — identical to Metal's boot sequence.
    handoff();
    let message = unsafe { &mut *exchange() };
    assert_eq!(message.operation, op::CONFIGURE, "first VM op must be CONFIGURE");
    configure_ring0(message);

    descriptors::enter_ring1();
    // Ring 1 runs at IOPL=1: mask IRQs while proxying host mailbox calls so
    // KVM's INTERRUPT_VECTOR only preempts Ring-3 guests (where entry.rs sets IF=1).
    arch_x86::x86::cli();
    ring1_loop()
}

fn configure_ring0(message: &mut Exchange) {
    let a = message.args;
    if a[3] != 0 {
        arch_x86::fixed_pages::init_time_data(a[2], a[3]);
    }
    let region_count = a[0] as usize;
    let count = usize::try_from(a[1]).unwrap();
    assert!(region_count <= 256 && count <= 2 * 1024 * 1024);
    for (index, bytes) in message.data[..region_count * 24].chunks_exact(24).enumerate() {
        unsafe {
            REGIONS[index] = arch_abi::backend::FrameRegion {
                first: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                end: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                offset: u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize,
            };
        }
    }
    let counter_pages = arch_abi::page_supply::FrameOwnership::storage_layout(count).size() / 4096;
    for (index, start) in (0..counter_pages).step_by(512).enumerate() {
        let table = paging::physical_page(unsafe { (&raw const COUNTS_TABLES).cast::<paging::RawPage>().add(index) } as usize);
        paging::prepare_kernel_mapping(
            vm::COUNTS_VIRTUAL / 4096 + start,
            (counter_pages - start).min(512),
            table,
        );
    }
    assert!(paging::map_kernel_foreign_range(
        vm::COUNTS_VIRTUAL / 4096,
        vm::COUNTS_PHYSICAL / 4096,
        counter_pages,
    ));
    arch_x86::memory::configure(unsafe {
        arch_abi::page_supply::FrameOwnership::from_raw(
            &(&*(&raw const REGIONS))[..region_count],
            vm::COUNTS_VIRTUAL as *mut u8,
            count,
            paging::physical_page((&raw const arch_x86::ZERO_PAGE) as usize),
        )
    });
    message.result = [0; 3];
}

fn exchange() -> *mut Exchange { &raw mut VM_EXCHANGE }

fn handoff() {
    let status = arch_x86::memory::supply_status();
    unsafe {
        (*exchange()).supply_returned = status.returned as u64;
    }
    // IOPL=1 allows Ring 1 (and Ring 0 during boot) to execute OUT 0xf4, while
    // Ring-3 guests (CPL 3 > IOPL 1) still trap and can never forge a handoff.
    unsafe { arch_x86::x86::vm_exit(vm::EXIT_PORT, exchange() as u32); }
}

/// Trivial Ring-1 proxy loop: `out 0xf4` (VM exit to host) → real `int 0x80` into Ring 0.
fn ring1_loop() -> ! {
    loop {
        handoff();
        let message = unsafe { &mut *exchange() };
        message.result = [0; 3];
        if message.operation == op::EXECUTE {
            // No physical device passthrough in this VM; all guest ports trap.
            descriptors::install_io_policy(&arch_abi::IoPolicy::deny_all());
            let (event, extra) = arch_x86::calls::do_arch_execute_raw(&mut message.regs);
            message.result = [event as u64, extra, 0];
            continue;
        }
        // The stopped host transferred the frames in this request.
        let pages = unsafe { message.take_pages() };
        if message.operation == op::SUPPLY {
            let mut req = (pages, 0usize);
            call(arch_call::SUPPLY_PAGES, &mut req);
            message.result[0] = req.1 as u64;
            message.put_pages(req.0);
        } else {
            let (_, unused) = arch_x86::memory::with_input(pages, || operation(message));
            message.put_pages(unused);
        }
    }
}

#[inline]
fn call<T>(number: u64, value: &mut T) {
    unsafe { trap(number as u32, value as *mut T as u32, 0, 0, 0); }
}

fn batch(message: &mut Exchange, result: Result<(), MappingFailure>) {
    message.result[1] = result.as_ref().err().map_or(message.args[1], |failure| failure.completed as u64);
    message.mapping_result(result.map_err(|failure| failure.error));
}

fn operation(message: &mut Exchange) {
    let a = message.args;
    let count = usize::try_from(a[1]).unwrap();
    match message.operation {
        op::SET_USER_PF_HANDLER => {
            let mut cfg = (a[0] != 0).then_some((
                a[0] as u32, a[1] as u32, a[2] as u32, a[3] as u32, a[4] as u32, a[5] as u32,
            ));
            call(arch_call::SET_USER_PF_HANDLER, &mut cfg);
        }
        op::SET_USER_TRAP_CONFIG => {
            let flags = a[0];
            let mut cfg = arch_abi::UserTrapConfig {
                handler32: (flags & 1 != 0).then_some((a[1] as u32, (a[1] >> 32) as u32)),
                handler64: (flags & 2 != 0).then_some((a[2], a[3])),
                softint_base: (flags & 4 != 0).then_some(a[4] as u32),
                vcpu_va: (flags & 8 != 0).then_some((a[4] >> 32) as u32),
            };
            call(arch_call::SET_USER_TRAP_CONFIG, &mut cfg);
        }
        op::TRANSFER_MEM => {
            let address = a[0];
            let length = a[1];
            let to_user = a[2] != 0;
            let use_reserve = a[3] != 0;
            assert!(length as usize <= vm::DATA_SIZE);
            let mut req = arch_x86::HighPagingRequest {
                address,
                length,
                to_user,
                buffer: message.data.as_mut_ptr() as usize,
                result: 0,
            };
            if use_reserve {
                let _reserve = arch_x86::memory::FaultGuard::enter();
                call(arch_call::TRANSFER_MEM, &mut req);
            } else {
                call(arch_call::TRANSFER_MEM, &mut req);
            }
            message.result[0] = (req.result == 0) as u64;
        }
        op::RESOLVE_USER_PAGE => {
            let page = match UserPage::new(a[0]) {
                Ok(page) => page,
                Err(error) => { message.mapping_result(Err(error)); return; }
            };
            let write = a[1] != 0;
            message.mapping_result(arch_x86::calls::arch_resolve_user_page(page, write).map(|_| ()));
        }
        op::READ_MAPPINGS | op::REPLACE_MAPPINGS | op::FILL_MAPPINGS | op::READ_RUN
        | op::ALIAS | op::SWAP | op::EDIT_MAPPINGS => {
            let page = match UserPage::new(a[0]) {
                Ok(page) => page,
                Err(error) => { message.mapping_result(Err(error)); return; }
            };
            match message.operation {
                op::EDIT_MAPPINGS => {
                    let mut request = mapping::Edit { page, count, operation: message.edit(), result: Ok(()) };
                    call(arch_call::EDIT_MAPPINGS, &mut request);
                    batch(message, request.result);
                }
                op::READ_MAPPINGS => {
                    let mut request = mapping::Read { page, entries: &mut message.entries[..count], result: Ok(()) };
                    call(arch_call::READ_MAPPINGS, &mut request);
                    let result = request.result;
                    batch(message, result);
                }
                op::REPLACE_MAPPINGS => {
                    let mut request = mapping::Replace { page, entries: &message.entries[..count], result: Ok(()) };
                    call(arch_call::REPLACE_MAPPINGS, &mut request);
                    batch(message, request.result);
                }
                op::FILL_MAPPINGS => {
                    let mut request = mapping::Fill { page, count, entry: message.entries[0], result: Ok(()) };
                    call(arch_call::FILL_MAPPINGS, &mut request);
                    batch(message, request.result);
                }
                op::READ_RUN => {
                    let mut request = mapping::ReadRun { page, maximum: count, result: Err(MappingError::InvalidAddress) };
                    call(arch_call::READ_MAPPING_RUN, &mut request);
                    match request.result {
                        Ok((entry, n)) => { message.entries[0] = entry; message.result[1] = n as u64; }
                        Err(error) => message.mapping_result(Err(error)),
                    }
                }
                _ => {
                    let b = match UserPage::new(a[2]) {
                        Ok(page) => page,
                        Err(error) => { message.mapping_result(Err(error)); return; }
                    };
                    let mut request = mapping::Rearrange { a: page, b, count, swap: message.operation == op::SWAP, result: Ok(()) };
                    call(arch_call::REARRANGE_MAPPINGS, &mut request);
                    message.mapping_result(request.result);
                }
            }
        }
        op::ACTIVATE | op::FORK | op::DESTROY => {
            let root = unsafe { &mut *message.root.as_mut_ptr().cast::<paging::AddressSpace>() };
            match message.operation {
                op::ACTIVATE => call(arch_call::ACTIVATE, root),
                op::FORK => call(arch_call::FORK, root),
                _ => {
                    call(arch_call::ACTIVATE, root);
                    call(arch_call::CLEAN, &mut ());
                    call(arch_call::ACTIVATE, root);
                }
            }
        }
        op::CLEAN => call(arch_call::CLEAN, &mut ()),
        op::LOAD_LDT => {
            let start = a[0] as usize;
            assert!(start <= 8192 && count <= 8192 - start);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    message.data.as_ptr(),
                    (&raw mut LDT).cast::<u64>().add(start).cast::<u8>(),
                    count * 8,
                );
            }
            if a[2] == 0 {
                unsafe {
                    trap(
                        arch_call::LOAD_LDT as u32,
                        (&raw const LDT) as u32,
                        (count * 8).saturating_sub(1) as u32,
                        0,
                        0,
                    );
                }
            }
        }
        op::TLS => {
            let (eax, _, _) = unsafe {
                trap(arch_call::SET_TLS_ENTRY as u32, a[0] as u32, a[1] as u32, a[2] as u32, a[3] as u32)
            };
            message.result[0] = eax as u64;
        }
        op::SEGMENT => {
            message.result[0] = descriptors::seg_base(a[0] as u16) as u64;
            message.result[1] = descriptors::seg_is_32(a[0] as u16) as u64;
        }
        op::FX_SWITCH => {
            let mut fx = arch_x86::x86::FxState::zeroed();
            fx.0.copy_from_slice(&message.data[..512]);
            call(arch_call::SWITCH_FX, &mut fx);
            message.data[..512].copy_from_slice(&fx.0);
        }
        op::FPU_ST0 => message.data[..10].copy_from_slice(&arch_x86::x86::fpu_st0()),
        op::FPU_POP => arch_x86::x86::fpu_pop(),
        _ => panic!("unknown VM arch call {}", message.operation),
    }
}
