//! KVM-engine proofs: enter the guest for real (VM86 and flat PM), drive the
//! arch supervisor, demand paging, COW, and the shared monitor end-to-end on
//! hardware. Each test skips with a message when `/dev/kvm` is unavailable
//! (CI without nested virt), so the suite stays green everywhere.
//!
//! NOTE: these share the crate's global live context (`vcpu::REGS`) and the
//! phys memfd, so everything runs inside ONE #[test] (Rust runs tests on
//! separate threads; a second REGS user would race).

use arch_abi::eflags;
#[cfg(test)]
use crate::test_memory;

use arch_abi::{Memory as _, Core as _};
use super::*;
use crate::space::AddressSpace;
use arch_abi::{KernelEvent, Regs, USER_CS, USER_DS};

static INPUT: std::sync::Mutex<std::vec::Vec<(lib::Irq, u64)>> = std::sync::Mutex::new(std::vec::Vec::new());
fn receive_input(event: lib::Irq, timestamp: u64) { INPUT.lock().unwrap().push((event, timestamp)); }
fn drain_input(f: &mut dyn FnMut(lib::Irq, u64)) {
    let events = core::mem::take(&mut *INPUT.lock().unwrap());
    for (event, timestamp) in events { f(event, timestamp); }
}

fn kvm_available() -> bool {
    kvm_ioctls::Kvm::new().is_ok()
}

/// Run until a non-Irq event, allowing unrelated wakeups to interleave.
fn run_to_event_fx(fx: &mut crate::machine::FxState) -> KernelEvent {
    for _ in 0..10_000 {
        match execute(fx, None, core::time::Duration::from_millis(100)) {
            KernelEvent::Irq => continue,
            ev => return ev,
        }
    }
    panic!("guest made no progress (10k Irq slices)");
}

fn run_to_event_with_trap(mut trap: Option<arch_abi::UserTrap<'_>>) -> KernelEvent {
    let mut fx = crate::machine::clean_fx_template();
    for _ in 0..10_000 {
        let t = trap.as_mut().map(|t| arch_abi::UserTrap {
            entry: t.entry,
            stack_page: t.stack_page,
            regs: &mut *t.regs,
        });
        match execute(&mut fx, t, core::time::Duration::from_millis(100)) {
            KernelEvent::Irq => continue,
            ev => return ev,
        }
    }
    panic!("guest made no progress (10k Irq slices)");
}

fn exec(max_time: core::time::Duration) -> KernelEvent {
    let mut fx = crate::machine::clean_fx_template();
    execute(&mut fx, None, max_time)
}

fn run_to_event() -> KernelEvent {
    let mut fx = crate::machine::clean_fx_template();
    run_to_event_fx(&mut fx)
}

fn set_regs(regs: Regs) {
    let base = if regs.mode() == arch_abi::UserMode::VM86 {
        u64::from(regs.code_seg()) << 4
    } else {
        super::ldt_descriptor(regs.code_seg()).map_or(0, super::decode_seg_base) as u64
    };
    crate::mmu_tests::executable(base + regs.frame.rip);
    // Seed the backend's live frame directly (arch-level proof, below the
    // kernel loop where `execute` would swap them in). Space is unchanged —
    // the active one, set via `Core::activate` where a test needs to switch.
    unsafe { (*core::ptr::addr_of_mut!(crate::vcpu::REGS)).regs = regs; }
}

fn regs() -> Regs {
    unsafe { (*(&raw const crate::vcpu::REGS)).regs }
}

#[test]
fn kvm_engine_proofs() {
        crate::phys::init_test_ram();
    if !kvm_available() {
        assert!(
            std::env::var_os("RETRO_REQUIRE_KVM").is_none(),
            "RETRO_REQUIRE_KVM set but /dev/kvm is unavailable"
        );
        eprintln!("SKIP: /dev/kvm unavailable — KVM engine proofs not run");
        return;
    }
    crate::phys::init_test_ram();
    let mut mem = crate::backend::Interp::local();
    crate::backend::check_virtual_irq_frame(&mut mem);

    // ── VM86: `hlt` from real-mode code is privileged → #GP → ring 0, which
    // never decodes: with no personality handler it is a Fault on the HLT.
    // Exercises: v86 entry shape, demand-#PF on the first code fetch, the
    // register-only #GP route. The later probes use the same HLT as their
    // "back to the host" marker.
    // 0xB8 0x34 0x12   mov ax, 0x1234
    // 0xF4             hlt
    mem.copy_to(0x7C00, &[0xB8, 0x34, 0x12, 0xF4], crate::test_memory::input(5));
    let mut r = Regs::empty();
    r.set_cs32(0);
    r.set_ip32(0x7C00);
    r.set_ss32(0);
    r.set_sp32(0x7000);
    r.set_flags32(eflags::VM_FLAG | eflags::VIF_FLAG | 2);
    set_regs(r);
    match run_to_event() {
        KernelEvent::Exception(13) => {}
        ev => panic!("VM86 hlt: expected Exception(13), got {ev:?}"),
    }
    let r = regs();
    assert_eq!(r.rax as u16, 0x1234, "mov ax retired before the HLT");
    assert_eq!(r.ip32(), 0x7C03, "IP stays on the HLT");
    assert!(r.flags32() & eflags::VM_FLAG != 0, "still VM86 after the trap");

    // Reflect the same VM86 #GP to a flat handler. UD2 inside the handler
    // must escalate once, leaving the original trap frame intact.
    let handler = 0x7F00;
    let stack_page = 0x6000;
    mem.copy_to(handler, &[0x0F, 0x0B], test_memory::input(5));
    mem.copy_to(stack_page, &[0], test_memory::input(5));
    set_regs(r);
    let mut budget = [const { None }; 4];
    let stack_buf = mem.user_page_mut(UserPage::new(stack_page).unwrap(), &mut budget).unwrap();
    let trap_off = 4096 - arch_abi::trap_config::REGS_FRAME_STACK_SIZE as usize;
    let trap_slot = unsafe { &mut *(stack_buf.as_mut_ptr().add(trap_off).cast::<Regs>()) };
    assert!(matches!(
        run_to_event_with_trap(Some(arch_abi::UserTrap {
            entry: handler as u32,
            stack_page: stack_page as u32,
            regs: trap_slot,
        })),
        KernelEvent::Exception(6)
    ));
    let nested = regs();
    assert_eq!(nested.frame.rip, handler);
    assert_eq!(nested.frame.rsp, stack_page + 4096 - arch_abi::trap_config::REGS_FRAME_STACK_SIZE);
    let mut saved = Regs::empty();
    assert_eq!(mem.copy_from(nested.frame.rsp, saved.as_bytes_mut(), PageInput::new()).0, Some(()));
    assert_eq!((saved.int_num, saved.frame.rip, saved.frame.rsp), (13, 0x7C03, 0x7000));
    assert_ne!(saved.frame.rflags & u64::from(eflags::VM_FLAG), 0);

    // ── Protected-mode 32-bit `jmp far USER_CS64:target64` right after VM86
    // (CPU is in PAE protected mode with gdt[USER_CS64] == 0): arch must
    // transparently promote PAE → Compat on #GP(0x30) and retry the jump
    // without surfacing any #GP to Ring 3 or Ring 1.
    let pm_entry: u32 = 0x7D00;
    let target64: u32 = 0x7D20;
    // EA <target64:u32> <USER_CS64:u16>  (jmp far 0x33:0x7D20)
    let mut jmp_far = [0u8; 7];
    jmp_far[0] = 0xEA;
    jmp_far[1..5].copy_from_slice(&target64.to_le_bytes());
    jmp_far[5..7].copy_from_slice(&arch_abi::USER_CS64.to_le_bytes());
    mem.copy_to(u64::from(pm_entry), &jmp_far, test_memory::input(5));
    // 48 B8 <imm64>  movabs rax, 0x1122_3344_5566_7788
    // CC             int3
    let mut code64 = [0u8; 11];
    code64[0] = 0x48;
    code64[1] = 0xB8;
    code64[2..10].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    code64[10] = 0xCC;
    mem.copy_to(u64::from(target64), &code64, test_memory::input(5));
    let mut pm = Regs::empty();
    pm.init_user_process(pm_entry, 0x7000);
    set_regs(pm);
    match run_to_event() {
        KernelEvent::Syscall => {}
        ev => panic!("PM jmp far USER_CS64: expected Syscall, got {ev:?}"),
    }
    let post64 = regs();
    assert_eq!(post64.mode(), arch_abi::UserMode::Mode64, "entered 64-bit mode");
    assert_eq!(post64.rax, 0x1122_3344_5566_7788, "64-bit movabs retired");

    // Absolute one-shot alarms must preempt guest-only computation. An
    // interruption is supplied by the host timer, not a deadline pre-check.
    crate::machine::install_input_sink(receive_input);
    mem.copy_to(0x7E00, &[0xeb, 0xfe], crate::test_memory::input(5));
    let mut spinning = r;
    spinning.set_ip32(0x7E00);
    set_regs(spinning);
    let end = mem.now() + 3_000_000;



    let mut wakes = 0;
    loop {
        assert!(matches!(exec(core::time::Duration::from_nanos(end.saturating_sub(mem.now()))), KernelEvent::Irq));
        wakes += 1;
        if mem.now() >= end { break; }
        assert!(wakes < 3, "an unrequested periodic heartbeat is still running");
    }
    assert!(mem.now() - end < 200_000_000, "one-shot alarm was excessively late");

    // A queued event is historical data, not an execution interruption.
    mem.copy_to(0x7E10, &[0xf4], crate::test_memory::input(5));
    crate::machine::post_irq(lib::Irq::Key(lib::KeyEvent::press(0x2e)));
    // Let the host signal arrive while outside KVM_RUN.
    std::thread::sleep(std::time::Duration::from_millis(10));
    let mut resumed = r;
    resumed.set_ip32(0x7E10);
    set_regs(resumed);
    assert!(matches!(exec(core::time::Duration::from_millis(100)), KernelEvent::Exception(13)));
    let mut count = 0;
    drain_input(&mut |event, _| {
        assert!(matches!(event, lib::Irq::Key(k) if k == lib::KeyEvent::press(0x2e)));
        count += 1;
    });
    assert_eq!(count, 1, "execution must leave queued data alone");

    // A fresh host interrupt while code is running still returns Irq.
    set_regs(spinning);
    let poster = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        crate::machine::post_irq(lib::Irq::Key(lib::KeyEvent::release(0x2e)));
    });
    assert!(matches!(exec(core::time::Duration::from_millis(100)), KernelEvent::Irq));
    poster.join().unwrap();
    set_regs(resumed);
    assert!(matches!(exec(core::time::Duration::from_millis(100)), KernelEvent::Exception(13)));
    drain_input(&mut |event, _| assert!(matches!(event, lib::Irq::Key(k) if k == lib::KeyEvent::release(0x2e))));
    // Input must wake an idle CPU even with the timer completely disarmed.
    let poster = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(3));
        crate::machine::post_irq(lib::Irq::Key(lib::KeyEvent::press(0x1e)));
    });
    mem.idle(core::time::Duration::from_millis(100));
    poster.join().unwrap();
    let mut input = false;
    drain_input(&mut |event, _| input |= matches!(event, lib::Irq::Key(k) if k == lib::KeyEvent::press(0x1e)));
    assert!(input, "input was lost during the idle transition");

    // Returning through a #GP exit must leave the one-shot usable by
    // the next execute. A shorter budget must replace it; a signal delivered
    // while the host is running must invalidate it before another guest entry.
    set_regs(spinning);
    assert!(matches!(exec(core::time::Duration::from_millis(1)), KernelEvent::Irq));
    set_regs(resumed);
    assert!(matches!(exec(core::time::Duration::from_secs(2)), KernelEvent::Exception(13)));
    let armed = setup::alarm_deadline().expect("software interrupt cancelled the alarm");
    set_regs(resumed);
    assert!(matches!(exec(core::time::Duration::from_secs(3)), KernelEvent::Exception(13)));
    assert_eq!(setup::alarm_deadline(), Some(armed), "execute replaced an earlier alarm");
    set_regs(resumed);
    assert!(matches!(exec(core::time::Duration::from_millis(100)), KernelEvent::Exception(13)));
    assert!(setup::alarm_deadline().is_some_and(|deadline| deadline < armed),
        "shorter execute budget did not bring the deadline forward");
    std::thread::sleep(std::time::Duration::from_millis(150));
    assert_eq!(setup::alarm_deadline(), None, "host-side expiration retained a stale alarm");
    set_regs(spinning);
    let started = mem.now();
    assert!(matches!(exec(core::time::Duration::from_millis(1)), KernelEvent::Irq));
    assert!(mem.now() - started < 200_000_000, "expired alarm prevented rearming");

    // A VM86 POPF with reserved bit 15 set must behave like a hardware
    // flags load, not feed an invalid VMCS to Intel KVM (DN's CPU probe).
    // mov ax,0x8202; push ax; popf; pushf; pop ax; hlt
    mem.copy_to(0x7D00, &[0xB8, 0x02, 0x82, 0x50, 0x9D,
                        0x9C, 0x58, 0xF4], crate::test_memory::input(5));
    mem.copy_to(0x6FFE, &[0, 0], crate::test_memory::input(5)); // back the stack used by PUSH/POPF
    let mut probe = r;
    probe.set_ip32(0x7D00);
    set_regs(probe);
    let event = run_to_event();
    assert!(matches!(event, KernelEvent::Exception(13)), "reserved flags probe: {event:?}");
    let g = regs();
    assert_eq!(g.rax as u16 & 0x8202, 0x0202);
    assert_eq!(g.ip32(), 0x7D07);

    // D3X detects a 386 by toggling NT with POPF and reading it with PUSHF.
    // Under VME both run natively in VM86; NT must survive between them.
    // Restore the original flags before returning to DOS.
    mem.copy_to(0x7D20, &[
        0x9C, 0x59,             // pushf; pop cx
        0x89, 0xC8,             // mov ax,cx
        0x35, 0x00, 0x40,       // xor ax,0x4000
        0x50, 0x9D,             // push ax; popf
        0x9C, 0x58,             // pushf; pop ax
        0x51, 0x9D,             // push cx; popf
        0x31, 0xC8,             // xor ax,cx
        0xF4,                   // hlt
    ], crate::test_memory::input(5));
    let mut probe = r;
    probe.set_ip32(0x7D20);
    set_regs(probe);
    let event = run_to_event();
    assert!(matches!(event, KernelEvent::Exception(13)), "D3X CPU probe: {event:?}");
    let g = regs();
    assert_eq!(g.rax as u16, 0x4000, "NT must be writable in VM86");
    assert_eq!(g.flags32() & eflags::NT_FLAG, 0, "probe restored NT");

    // A native (VME) IRET must normalize the stacked FLAGS before re-entry.
    // Return to 0100:6e10, then PUSHF/POP AX reads what the guest observes.
    for op32 in [false, true] {
        mem.copy_to(0x7E00, if op32 { &[0x66, 0xCF][..] } else { &[0xCF][..] }, crate::test_memory::input(5));
        mem.copy_to(0x7E10, &[0x9C, 0x58, 0xF4], crate::test_memory::input(5));
        if op32 {
            mem.copy_to(0x6FF0, &[0x10, 0x6E, 0, 0, 0, 1, 0, 0, 2, 0x82, 0, 0], crate::test_memory::input(5));
        } else {
            mem.copy_to(0x6FF0, &[0x10, 0x6E, 0, 1, 2, 0x82], crate::test_memory::input(5));
        }
        let mut probe = r;
        probe.set_ip32(0x7E00);
        probe.set_sp32(0x6FF0);
        set_regs(probe);
        let event = run_to_event();
        assert!(matches!(event, KernelEvent::Exception(13)), "IRET op32={op32}: {event:?}");
        let g = regs();
        if op32 {
            // VME virtualizes only the 16-bit form: IRETD #GPs, and ring 0
            // leaves it on the instruction for the personality to decode.
            assert_eq!((g.code_seg(), g.ip32()), (0, 0x7E00));
            continue;
        }
        assert_eq!(g.rax as u16 & 0x8202, 0x0202);
        assert_eq!(g.code_seg(), 0x100);
        assert_eq!(g.ip32(), 0x6E12);
        assert_eq!(g.sp32(), 0x6FF6);
    }

    // A host page-table edit at an unchanged CR3 must invalidate instruction
    // fetches too. Replace page 0x7000 with a fresh frame holding different code.
    let replacement = test_memory::alloc_owned_page();
    let frame = arch_ring0::owned_frame(&replacement);
    unsafe {
        let ptr = crate::phys::frame_ptr(frame);
        core::ptr::write_bytes(ptr, 0, 4096);
        core::ptr::copy_nonoverlapping([0xB8u8, 0x78, 0x56, 0xF4].as_ptr(), ptr.add(0xC00), 4);
    }
    let first_page = arch_abi::UserPage::new(0x7000).unwrap();
    let entry = arch_abi::mapping::PageMapping::owned(
        &replacement,
        arch_abi::mapping::Access::ReadWrite,
        arch_abi::mapping::Attributes::EXECUTABLE,
    );
    let mut tables = test_memory::budget::<3>();
    mem.map_pages(first_page, &[entry], &mut tables).unwrap();
    test_memory::free_budget(&mut tables);
    test_memory::free_phys_page(arch_ring0::page_number(replacement));
    let mut remapped = r;
    remapped.set_ip32(0x7C00);
    set_regs(remapped);
    assert!(matches!(run_to_event(), KernelEvent::Exception(13)));
    assert_eq!(regs().rax as u16, 0x5678, "execute the remapped frame, not a stale TLB entry");

    // ── Flat PM: a store to an unmapped page (demand-#PF resolved inside the
    // engine), then `int 0x80` → SoftInt(0x80). Exercises: CPL3 PM return through IRET, in-engine demand paging on a data write, DPL-3 gate INT.
    // 0xC7 0x05 <addr> <imm32>   mov dword [0x0030_0000], 0xDEADBEEF
    // 0xCD 0x80                  int 0x80
    let code: u32 = 0x0020_0000;
    let data: u32 = 0x0030_0000;
    let stack: u32 = 0x0028_0000;
    let mut prog = vec![0xC7, 0x05];
    prog.extend_from_slice(&data.to_le_bytes());
    prog.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    prog.extend_from_slice(&[0xCC]);
    mem.copy_to(code as u64, &prog, crate::test_memory::input(5));
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    crate::mmu_tests::executable(code as u64);
    crate::phys::refill_test_reserve();
    let io = arch_abi::IoPolicy::deny_all();
    let mut fx = arch_abi::FxState::default();
    let (_, before) = mem.execute(&mut r, &mut fx, None, &io, core::time::Duration::ZERO);
    assert_eq!(before.needed, 0);
    let mut finished = false;
    for _ in 0..1000 {
        let (event, supply) = mem.execute(&mut r, &mut fx, None, &io, core::time::Duration::from_millis(100));
        assert_eq!(supply.needed, mem.supply_pages(PageInput::new()).0);
        if matches!(event, KernelEvent::Irq) { continue; }
        assert!(matches!(event, KernelEvent::Syscall), "PM int 0x80: {event:?}");
        assert!(supply.needed > 0, "guest demand fault must consume reserve pages");
        finished = true;
        break;
    }
    assert!(finished);
    set_regs(r);
    assert_eq!(r.code_seg(), USER_CS, "still flat user CS");
    assert_eq!(r.frame.ss as u16, USER_DS, "still flat user SS");
    assert_eq!(
        mem.read::<u32>(data as u64),
        0xDEAD_BEEF,
        "the demand-faulted store landed in guest memory"
    );

    espfix_proof(&mut mem, code, data, stack, false);

    // ── PM #GP path: `hlt` at CPL3 → #GP(0) → ring 0, which never decodes:
    // a Fault on the instruction (the kernel's `gp_monitor` decodes it).
    mem.copy_to(code as u64, &[0xF4], crate::test_memory::input(5));
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    set_regs(r);
    match run_to_event() {
        KernelEvent::Exception(13) => {}
        ev => panic!("PM hlt: expected Exception(13), got {ev:?}"),
    }
    assert_eq!(regs().ip32(), code, "IP stays on the HLT");

    // ── COW: fork the space, write to a shared page in the child, verify the
    // parent's copy is untouched (the #PF → space_cow_fault path under KVM).
    mem.write::<u32>(data as u64, 0x1111_1111);
    let mut child = AddressSpace::empty();
    let mut tables = test_memory::budget::<3>();
    mem.user_fork(&mut child, &mut tables);
    test_memory::free_budget(&mut tables);
    let parent = crate::backend::Interp::local().activate(child);
    // In the child: increment the shared dword, then int 0x80.
    // 0xFF 0x05 <addr>   inc dword [data]
    // 0xCD 0x80          int 0x80
    let mut prog = vec![0xFF, 0x05];
    prog.extend_from_slice(&data.to_le_bytes());
    prog.extend_from_slice(&[0xCC]);
    let mut child_mem = crate::backend::Interp::local();
    child_mem.copy_to(code as u64, &prog, crate::test_memory::input(5));
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    set_regs(r);
    match run_to_event() {
        KernelEvent::Syscall => {}
        ev => panic!("COW child: expected SoftInt(0x80), got {ev:?}"),
    }
    assert_eq!(child_mem.read::<u32>(data as u64), 0x1111_1112, "child sees its increment");
    crate::backend::Interp::local().activate(parent);
    set_regs(Regs::empty());
    assert_eq!(
        mem.read::<u32>(data as u64),
        0x1111_1111,
        "parent's page untouched by the child's COW write"
    );

    mem.copy_to(code as u64, &[0xe7, vm_abi::EXIT_PORT as u8, 0xcd, 0x80], crate::test_memory::input(5));
    let mut handoff = Regs::empty();
    handoff.init_user_process(code, stack);
    handoff.rax = 0xdeadbeef;
    set_regs(handoff);
    // A user OUT to the engine's handoff port is the user's #GP, not a handoff.
    assert!(matches!(run_to_event(), KernelEvent::Exception(13)));
    let g = regs();
    assert_eq!((g.ip32(), g.rax as u32), (code, 0xdeadbeef));

    // Port access is denied by the supervisor's TSS: a Fault on the OUT,
    // which ring 0 does not decode (the kernel's `gp_monitor` does).
    let io_prog: &[u8] = &[0xB0, 0x5A, 0xE6, 0xE0, 0xCD, 0x80];
    mem.copy_to(code as u64, io_prog, crate::test_memory::input(5));
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    set_regs(r);
    match run_to_event() {
        KernelEvent::Exception(13) => {}
        ev => panic!("denied port: expected Exception(13), got {ev:?}"),
    }
    let g = regs();
    assert_eq!(g.rax as u8, 0x5A, "the MOV before the OUT retired");
    assert_eq!(g.ip32(), code + 2, "IP stays on the OUT");

    // ── FPU switch: EXECUTE swaps the vcpu's live x87/SSE state with the
    // caller's per-thread save area on entry and exit. Thread A parks a
    // marker in XMM0; running a clean thread B clobbers XMM0; resuming A
    // must restore A's marker — through the FXSAVE/FXRSTOR round-trip.
    // A: mov eax, 0x11223344; movd xmm0, eax; int 0x80
    mem.copy_to(code as u64, &[0xB8, 0x44, 0x33, 0x22, 0x11, 0x66, 0x0F, 0x6E, 0xC0, 0xCC], crate::test_memory::input(5));
    let mut fx_a = crate::machine::clean_fx_template();
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    set_regs(r);
    assert!(matches!(run_to_event_fx(&mut fx_a), KernelEvent::Syscall));
    assert_eq!(
        u32::from_le_bytes(fx_a.0[160..164].try_into().unwrap()),
        0x1122_3344,
        "outgoing thread's XMM0 captured into its save area"
    );
    // Address-space activation must not exchange FPU or register state.
    let before_activation = regs();
    let previous = mem.activate(AddressSpace::default());
    let mut empty = mem.activate(previous);
    mem.destroy_space(&mut empty);
    assert_eq!(regs().frame.rip, before_activation.frame.rip);
    assert_eq!(regs().rax, before_activation.rax);
    // B: mov eax, 0xDEADBEEF; movd xmm0, eax; int 0x80
    mem.copy_to(code as u64, &[0xB8, 0xEF, 0xBE, 0xAD, 0xDE, 0x66, 0x0F, 0x6E, 0xC0, 0xCC], crate::test_memory::input(5));
    let mut fx_b = crate::machine::clean_fx_template();
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    set_regs(r);
    assert!(matches!(run_to_event_fx(&mut fx_b), KernelEvent::Syscall));
    assert_eq!(
        u32::from_le_bytes(fx_b.0[160..164].try_into().unwrap()),
        0xDEAD_BEEF,
        "thread B's XMM0 captured on the way out"
    );
    // A resumes: movd eax, xmm0; int 0x80 — the marker must have survived B.
    mem.copy_to(code as u64, &[0x66, 0x0F, 0x7E, 0xC0, 0xCC], crate::test_memory::input(5));
    let mut r = Regs::empty();
    r.init_user_process(code, stack);
    set_regs(r);
    assert!(matches!(run_to_event_fx(&mut fx_a), KernelEvent::Syscall));
    assert_eq!(
        regs().rax as u32,
        0x1122_3344,
        "thread A's XMM0 restored across the switch"
    );

    // TF must start after IRET, not while restoring registers in entry.asm.
    // Re-enter twice to verify one guest instruction per step, then clear TF.
    mem.copy_to(code as u64, &[0x40, 0x40, 0xcc], crate::test_memory::input(5)); // inc eax; inc eax; int3
    let mut stepped = r;
    stepped.set_ip32(code);
    stepped.rax = 10;
    stepped.set_flag32(eflags::TF_FLAG);
    set_regs(stepped);
    // No exception-1 handler installed: returns direct Exception(1).
    for n in 1..=2 {
        assert!(matches!(run_to_event(), KernelEvent::Exception(1)));
        let g = regs();
        assert_eq!(g.ip32(), code + n);
        assert_eq!(g.rax as u32, 10 + n);
        assert_eq!(g.code_seg(), USER_CS);
        stepped.set_ip32(g.ip32());
        stepped.rax = g.rax;
        set_regs(stepped);
    }
    stepped.clear_flag32(eflags::TF_FLAG);
    set_regs(stepped);
    assert!(matches!(run_to_event(), KernelEvent::Syscall));

    // Long-mode return must restore FS/GS bases and the full-width GPRs.
    let tls_code = 0x0050_0000;
    let fs_base = 0x0051_0000;
    let gs_base = 0x0052_0000;
    mem.copy_to(tls_code, &[
        0x64, 0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, // mov rax, fs:[0]
        0x65, 0x48, 0x8b, 0x1c, 0x25, 0, 0, 0, 0, // mov rbx, gs:[0]
        0x0f, 0x05,
    ], crate::test_memory::input(5));
    mem.copy_to(fs_base, &0x1234567887654321u64.to_le_bytes(), crate::test_memory::input(5));
    mem.copy_to(gs_base, &0xfedcba9876543210u64.to_le_bytes(), crate::test_memory::input(5));
    let mut tls = Regs::empty();
    tls.init_user_process_64(tls_code, stack as u64);
    tls.fs = fs_base;
    tls.gs = gs_base;
    tls.r15 = 0xabcdef0123456789;
    set_regs(tls);
    assert!(matches!(run_to_event(), KernelEvent::Syscall));
    assert_eq!(regs().rax, 0x1234567887654321);
    assert_eq!(regs().rbx, 0xfedcba9876543210);
    assert_eq!(regs().r15, tls.r15);
    assert_eq!((regs().fs, regs().gs), (fs_base, gs_base));

    // Host copies and supervisor execution share the same full-width tables,
    // including mappings above 512 GiB and COW after a fork.
    let high = (1u64 << 39) + 0x1234_0000;
    let mut tables = test_memory::budget::<3>();
    mem.edit_mappings(UserPage::new(high).unwrap(), 2,
        arch_abi::mapping::Edit::ReserveZero { access: arch_abi::mapping::Protection::ReadWrite, executable: true },
        &mut tables).unwrap();
    test_memory::free_budget(&mut tables);
    mem.copy_to(high, &[0x48, 0xff, 0x07, 0x48, 0x8b, 0x07, 0x0f, 0x05], crate::test_memory::input(5)); // inc [rdi]; mov rax,[rdi]; syscall
    mem.write::<u64>(high + 4096, 41);
    let before = run::vm_entries();
    assert_eq!(mem.read::<u64>(high + 4096), 41);
    mem.write::<u64>(high + 4096, 41);
    assert_eq!(run::vm_entries(), before, "mapped high-address copies must stay on the host");
    let mut child = AddressSpace::empty();
    let mut tables = test_memory::budget::<3>();
    mem.user_fork(&mut child, &mut tables);
    test_memory::free_budget(&mut tables);
    let parent = mem.activate(child);
    let mut high_regs = Regs::empty();
    high_regs.init_user_process_64(high, stack as u64);
    high_regs.rdi = high + 4096;
    set_regs(high_regs);
    assert!(matches!(run_to_event(), KernelEvent::Syscall));
    assert_eq!(regs().rax, 42);
    assert_eq!(mem.read::<u64>(high + 4096), 42);
    let mut child = mem.activate(parent);
    assert_eq!(mem.read::<u64>(high + 4096), 41);
    mem.destroy_space(&mut child);

    espfix_proof(&mut mem, code, data, stack, true);

    // A timer interrupt may switch 64-bit contexts only after KVM has
    // delivered any pending syscall #UD to the arch supervisor. Repeatedly switch
    // between distinct code addresses at both timer and syscall boundaries;
    // a stale queued exception at the new MOV/JMP must never escape as #UD.
    let entries = [0x0060_0000usize, 0x0060_1000];
    for &entry in &entries {
        // syscall; then spend time in guest computation before the next one.
        // The timer must interrupt KVM_RUN, not merely expire in host code.
        mem.copy_to((entry) as u64, &[0xb8, 24, 0, 0, 0, 0x0f, 0x05,
            0xb9, 0x40, 0x42, 0x0f, 0, 0xff, 0xc9, 0x75, 0xfc, 0xeb, 0xee], crate::test_memory::input(5));
    }
    let mut contexts = [Regs::empty(); 2];
    for (i, context) in contexts.iter_mut().enumerate() {
        context.init_user_process_64(entries[i] as u64, stack as u64);
    }
    // Expire the alarm during the shared return path. Supervisor register
    // state must never escape as a user context, even before the first IRET.
    let mut syscall = contexts[0];
    syscall.frame.rip = entries[0] as u64 + 5;
    syscall.rax = 24;
    set_regs(syscall);
    let early = exec(core::time::Duration::from_nanos(1));
    assert!(matches!(early, KernelEvent::Syscall | KernelEvent::Irq));
    assert_eq!(regs().code_seg(), arch_abi::USER_CS64);
    assert!(matches!(regs().frame.rip, ip if ip == entries[0] as u64 + 5 || ip == entries[0] as u64 + 7));
    let mut active = 0;
    let mut syscalls = 0;
    let mut alarms = 0;
    let deadline = std::time::Instant::now() + core::time::Duration::from_secs(10);
    let mut slices = 0;
    set_regs(contexts[active]);
    // Keep short preemptive slices, with occasional longer slices to ensure
    // forward progress when nested KVM entry is slow.
    while (syscalls <= 100 || alarms <= 10) && std::time::Instant::now() < deadline {
        let budget = if slices % 4 == 0 { 5_000 } else { 100 };
        slices += 1;
        match exec(core::time::Duration::from_micros(budget)) {
            KernelEvent::Irq => {
                alarms += 1;
            },
            KernelEvent::Syscall => { syscalls += 1; },
            KernelEvent::Exception(v) => panic!("unexpected exception {v}"),
        }
        contexts[active] = regs();
        active ^= 1;
        set_regs(contexts[active]);
    }
    assert!(syscalls > 100 && alarms > 10,
        "expected 64-bit syscall and alarm preemption coverage, got {syscalls} syscalls and {alarms} alarms");


}

/// Exercise the real two-instruction ring-1 return, in legacy and IA-32e mode.
fn espfix_proof(mem: &mut crate::Interp, code: u32, data: u32, stack: u32, long: bool) {
    fn descriptor(base: u32, access: u8) -> u64 {
        0xffff | (u64::from(base & 0xffff) << 16)
            | (u64::from((base >> 16) & 255) << 32)
            | (u64::from(access) << 40) | (u64::from(base >> 24) << 56)
    }
    let ldt = [0, descriptor(stack, 0xf3), descriptor(code, 0xfb)];
    mem.load_ldt(&ldt);
    for narrow_code in [false, true] {
        // PUSH/POP uses SP; MOV observes the whole ESP. Neither changes flags.
        let mut program = vec![0x50, 0x58];
        if narrow_code { program.push(0x66); }
        program.push(0x9c); // pushfd
        if narrow_code { program.extend_from_slice(&[0x66, 0x67]); }
        program.extend_from_slice(&[0x8f, 0x05]); // pop dword [data+4]
        program.extend_from_slice(&(data + 4).to_le_bytes());
        if narrow_code { program.extend_from_slice(&[0x66, 0x67]); }
        program.extend_from_slice(&[0x89, 0x25]); // mov [absolute address],esp
        program.extend_from_slice(&data.to_le_bytes());
        program.extend_from_slice(&[0xcc]);
        mem.copy_to(u64::from(code), &program, crate::test_memory::input(5));
        let mut r = Regs::empty();
        r.init_user_process(if narrow_code { 0 } else { code }, 0xabcd_8000);
        r.frame.ss = 0x0f;
        if narrow_code { r.frame.cs = 0x17; }
        r.frame.rflags |= u64::from(eflags::DF_FLAG | eflags::CF_FLAG); // DF and CF must survive the intermediate IRET
        r.rax = 0x1234_5678; r.rbx = 0x2345_6789; r.rcx = 0x3456_789a;
        r.rdx = 0x4567_89ab; r.rsi = 0x5678_9abc; r.rdi = 0x6789_abcd;
        r.rbp = 0x789a_bcde;
        if long { r.r8 = 0x1234_5678_9abc_def0; r.r15 = 0xfedc_ba98_7654_3210; }
        mem.write::<u32>(u64::from(stack + 0x7ffc), 0);
        set_regs(r);
        assert!(matches!(run_to_event(), KernelEvent::Syscall), "espfix long={long} code16={narrow_code}");
        let got = regs();
        assert_eq!(mem.read::<u32>(u64::from(data)), 0xabcd_8000, "live ESP high half");
        assert_eq!(got.frame.rsp, r.frame.rsp, "saved ESP high half");
        assert_eq!([got.rax, got.rbx, got.rcx, got.rdx, got.rsi, got.rdi, got.rbp],
            [r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp], "register restore");
        assert_eq!(got.frame.rflags & u64::from(eflags::DF_FLAG | eflags::CF_FLAG), u64::from(eflags::DF_FLAG | eflags::CF_FLAG), "application flags");
        assert_eq!(mem.read::<u32>(u64::from(data + 4)) & 0x3703, 0x1603,
            "live flags: IOPL=1, IF=1, TF=0, DF=1, CF=1");
        if long { assert_eq!([got.r8, got.r15], [r.r8, r.r15]); }
        // Replay a saved ring-1 continuation through the real exit path.
        // In particular, returning after POP ESP must restart it.
        for offset in [0, 1] {
            espfix_resume(r, offset, long);
            assert!(matches!(run_to_event(), KernelEvent::Syscall));
            assert_eq!(mem.read::<u32>(u64::from(data)), 0xabcd_8000);
            assert_eq!(regs().frame.rsp, r.frame.rsp);
        }
        let mut stepped = r;
        stepped.set_flag32(eflags::TF_FLAG);
        set_regs(stepped);
        assert!(matches!(run_to_event(), KernelEvent::Exception(1)));
        let g = regs();
        assert_eq!(g.frame.rip, r.frame.rip + 1, "TF starts at the first app instruction");
        assert_eq!(g.frame.rsp, r.frame.rsp - if narrow_code { 2 } else { 4 });
    }
    mem.load_ldt(&[]);
}

/// Resolve test breakpoints from the supervisor ELF, without a runtime ABI.
fn supervisor_symbol(name: &str) -> u64 {
    let elf = include_bytes!(env!("ARCH_SUPERVISOR_IMAGE"));
    let word = |i: usize| u32::from_le_bytes(elf[i..i + 4].try_into().unwrap()) as usize;
    let half = |i: usize| u16::from_le_bytes(elf[i..i + 2].try_into().unwrap()) as usize;
    let sections = word(32);
    let size = half(46);
    for i in 0..half(48) {
        let section = sections + i * size;
        if word(section + 4) != 2 { continue; } // SHT_SYMTAB
        let strings = word(sections + word(section + 24) * size + 16);
        for offset in (word(section + 16)..word(section + 16) + word(section + 20)).step_by(word(section + 36)) {
            let start = strings + word(offset);
            let end = start + elf[start..].iter().position(|&b| b == 0).unwrap();
            if &elf[start..end] == name.as_bytes() { return word(offset + 4) as u64; }
        }
    }
    panic!("missing supervisor symbol {name}");
}

fn espfix_resume(r: Regs, offset: u64, long: bool) {
    let ip = supervisor_symbol("espfix_return") + offset;
    setup::with(|cpu| {
        let mut debug = kvm_bindings::kvm_guest_debug::default();
        debug.control = kvm_bindings::KVM_GUESTDBG_ENABLE | kvm_bindings::KVM_GUESTDBG_USE_HW_BP;
        debug.arch.debugreg[0] = ip;
        debug.arch.debugreg[7] = 0x401;
        cpu.vcpu.set_guest_debug(&debug).unwrap();
        unsafe {
            (*cpu.message).operation = op::EXECUTE;
            (*cpu.message).regs = r;
            (*cpu.message).fx = crate::machine::clean_fx_template().0;
        }
        loop {
            match cpu.vcpu.run().unwrap() {
                kvm_ioctls::VcpuExit::Debug(_) => break,
                kvm_ioctls::VcpuExit::IoOut(0xe9, bytes) => eprint!("{}", String::from_utf8_lossy(bytes)),
                exit => panic!("expected espfix breakpoint, got {exit:?}"),
            }
        }
        let live = cpu.vcpu.get_regs().unwrap();
        let segments = cpu.vcpu.get_sregs().unwrap();
        assert_eq!(live.rip, ip);
        assert_eq!(segments.cs.selector, 0x51);
        assert_eq!(segments.ss.selector, 0x49);
        assert_eq!(segments.ss.db, 0);
        assert_eq!(segments.efer & (1 << 10) != 0, long);
        assert_eq!(live.rflags & u64::from(eflags::VM_FLAG | eflags::NT_FLAG | eflags::IF_FLAG | eflags::TF_FLAG), 0);
        assert_eq!(live.rflags & u64::from(eflags::IOPL_MASK), 1 << eflags::IOPL_SHIFT);
        assert_eq!([live.rax, live.rbx, live.rcx, live.rdx, live.rsi, live.rdi, live.rbp],
            [r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp]);
        if offset == 1 { assert_eq!(live.rsp as u32, 0xabcd_0004); }
        // Save exactly the supervisor context an interrupt would preserve.
        let mut interrupted = r;
        interrupted.frame = arch_abi::Frame64 { rip: live.rip,
            cs: u64::from(segments.cs.selector), rflags: live.rflags,
            rsp: live.rsp, ss: u64::from(segments.ss.selector) };
        let physical = segments.ss.base as usize - vm::IMAGE_VIRTUAL + vm::IMAGE_PHYSICAL;
        let slot = unsafe { cpu.image.add(physical).cast::<[u32; 6]>() };
        let pending = unsafe { slot.read_unaligned() };
        cpu.vcpu.set_guest_debug(&kvm_bindings::kvm_guest_debug::default()).unwrap();
        super::run::until_return(cpu, false);
        let message = unsafe { &*cpu.message };
        assert!(matches!(KernelEvent::decode(message.result[0] as u32, message.result[1]), KernelEvent::Syscall));
        assert_eq!(unsafe { slot.read_unaligned() }, pending);
        // Submit the saved ring-1 frame as a return destination. Ordinary
        // guest setup is unnecessary: its code and slot are resident arch data.
        unsafe { (*(&raw mut crate::vcpu::REGS)).regs = interrupted; }
    });
}

#[test]
fn host_byte_access_never_enters_the_vm() {
    crate::phys::init_test_ram();
    let mut mem = crate::Interp::local();
    let address = 0x0450_0ffe;
    let mut expected: Vec<u8> = (0..9000).map(|i| (i % 251) as u8).collect();
    let reserve = supply_status();
    assert_eq!(mem.copy_to(address, &expected, test_memory::input(8)).0, Some(()));
    assert_eq!(supply_status(), reserve, "explicit backing must not consume the fault reserve");
    let before = run::vm_entries();
    mem.copy_within(address + 7, address + 101, 8300);
    expected.copy_within(7..8307, 101);
    mem.copy_within(address + 77, address + 3, 8450);
    expected.copy_within(77..8527, 3);
    mem.zero(address + 4093, 8);
    expected[4093..4101].fill(0);
    mem.write::<u32>(address + 8190, u32::from_le_bytes(*b"abc\0"));
    expected[8190..8194].copy_from_slice(b"abc\0");
    assert_eq!(mem.read::<u32>(address + 8190), u32::from_le_bytes(*b"abc\0"));
    let mut actual = vec![0; expected.len()];
    assert_eq!(mem.copy_from(address, &mut actual, PageInput::new()).0, Some(()));
    assert_eq!(actual, expected);
    assert_eq!(run::vm_entries(), before, "mapped writable byte access must not resume the supervisor");

    let mut child = AddressSpace::empty();
    let mut tables = test_memory::budget::<3>();
    mem.user_fork(&mut child, &mut tables);
    test_memory::free_budget(&mut tables);
    let parent = mem.activate(child);
    assert_eq!(mem.copy_to(address, &[222], test_memory::input(5)).0, Some(()));
    let before = run::vm_entries();
    assert_eq!(mem.read::<u8>(address), 222);
    mem.write::<u8>(address, 223);
    assert_eq!(mem.read::<u8>(address), 223);
    assert_eq!(run::vm_entries(), before, "post-COW reads/writes must not resume the supervisor");
    let mut child = mem.activate(parent);
    assert_eq!(mem.read::<u8>(address), expected[0]);
    mem.destroy_space(&mut child);

    let page = UserPage::new(address & !4095).unwrap();
    use arch_abi::mapping::{Edit, Protection};
    for (readable, step) in [(true, 0), (false, 1), (false, 2), (false, 3)] {
        let mut tables = test_memory::budget::<3>();
        match step {
            0 => mem.edit_mappings(page, 1, Edit::Protect { access: Protection::ReadOnly, executable: true }, &mut tables).unwrap(),
            1 => mem.edit_mappings(page, 1, Edit::Protect { access: Protection::None, executable: true }, &mut tables).unwrap(),
            2 => mem.edit_mappings(page, 1, arch_abi::mapping::Edit::Intercept, &mut tables).unwrap(),
            _ => mem.edit_mappings(page, 1, arch_abi::mapping::Edit::Unmap, &mut tables).unwrap(),
        }
        test_memory::free_budget(&mut tables);
        let before = run::vm_entries();
        assert_eq!(mem.copy_to(address, &[1], test_memory::input(5)).0, None);
        let mut byte = [0];
        assert_eq!(mem.copy_from(address, &mut byte, PageInput::new()).0, readable.then_some(()));
        assert_eq!(run::vm_entries(), before, "protection checks must stay on the host");
    }
}
