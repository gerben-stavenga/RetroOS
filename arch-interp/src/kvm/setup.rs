//! Host setup for the real arch supervisor. Runtime requests never install
//! guest page tables, descriptor tables, or application registers with ioctls.
use kvm_bindings::{kvm_userspace_memory_region, KVM_MAX_CPUID_ENTRIES};
use kvm_ioctls::{Kvm, VcpuFd, VmFd};
use std::cell::RefCell;
use vm_abi::{self as vm, Exchange};

pub(super) struct KvmCpu {
    pub _vm: VmFd,
    pub tid: libc::pid_t,
    pub vcpu: VcpuFd,
    pub image: *mut u8,
    pub message: *mut Exchange,
}
impl KvmCpu {
    pub(super) fn frame(&self, page: u64) -> *mut u8 {
        let address = usize::try_from(page.checked_mul(4096).expect("physical address overflow")).unwrap();
        if address < vm::IMAGE_LIMIT { unsafe { self.image.add(address) } }
        else { crate::phys::frame_ptr(page) }
    }
    pub(super) fn reserve(&mut self) -> &mut arch_abi::backend::PageReserve {
        let address = unsafe { (*self.message).reserve_address as usize };
        assert!(address % 8 == 0 && address + core::mem::size_of::<arch_abi::backend::PageReserve>() <= vm::IMAGE_LIMIT);
        unsafe { &mut *self.image.add(address).cast() }
    }
}
thread_local! { static KVM: RefCell<Option<KvmCpu>> = const { RefCell::new(None) }; }
// All VM CPUs share donated RAM and reference counts. Serialize supervisor
// transitions, including fault handling, just as the metal paging lock does.
static SUPERVISOR: std::sync::Mutex<()> = std::sync::Mutex::new(());
pub(super) fn with<R>(f: impl FnOnce(&mut KvmCpu) -> R) -> R {
    let _lock = SUPERVISOR.lock().unwrap();
    KVM.with(|cell| {
        let mut slot = cell.borrow_mut();
        f(slot.get_or_insert_with(init))
    })
}
fn init() -> KvmCpu {
    let kvm = Kvm::new().expect("open /dev/kvm");
    let vmfd = kvm.create_vm().expect("KVM_CREATE_VM");
    vmfd.set_tss_address(0xe0000000).expect("KVM_SET_TSS_ADDR");
    let image = unsafe { libc::mmap(core::ptr::null_mut(), vm::IMAGE_LIMIT,
        libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
    assert_ne!(image, libc::MAP_FAILED);
    let entry = super::entry::load(image.cast());
    let ownership = crate::phys::ownership();
    let counter_layout = arch_abi::page_supply::FrameOwnership::storage_layout(ownership.active);
    assert!(!ownership.counts.is_null() && (ownership.counts as usize).is_multiple_of(counter_layout.align()));
    for (slot, physical, bytes, host) in [
        (0, 0, vm::IMAGE_LIMIT, image as u64),
        (1, vm::IMAGE_LIMIT as u64, crate::phys::PHYS_SIZE - vm::IMAGE_LIMIT,
            unsafe { crate::phys::region_base().add(vm::IMAGE_LIMIT) } as u64),
        (2, vm::COUNTS_PHYSICAL, counter_layout.size(), ownership.counts as u64),
    ] {
        unsafe { vmfd.set_user_memory_region(kvm_userspace_memory_region {
            slot, flags: 0, guest_phys_addr: physical, memory_size: bytes as u64, userspace_addr: host,
        }) }.expect("KVM_SET_USER_MEMORY_REGION");
    }
    let mut vcpu = vmfd.create_vcpu(0).expect("KVM_CREATE_VCPU");
    let mut cpuid = kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES).expect("KVM_GET_SUPPORTED_CPUID");
    for e in cpuid.as_mut_slice() {
        if e.function == 1 { e.ecx &= !(1 << 31); }
        if (0x40000000..=0x400000ff).contains(&e.function) { e.eax = 0; e.ebx = 0; e.ecx = 0; e.edx = 0; }
    }
    vcpu.set_cpuid2(&cpuid).expect("KVM_SET_CPUID2");
    if let Ok(khz) = vcpu.get_tsc_khz() {
        if khz > 0 {
            let mult = ((1_000_000u128 << 32) / u128::from(khz)) as u64;
            if mult > 0 {
                let now_ns = crate::machine::now();
                let target_tsc = ((u128::from(now_ns) << 32) / u128::from(mult)) as u64;
                if let Ok(mut msrs) = kvm_bindings::Msrs::new(1) {
                    msrs.as_mut_slice()[0] = kvm_bindings::kvm_msr_entry {
                        index: 0x10, // MSR_IA32_TSC
                        data: target_tsc,
                        ..Default::default()
                    };
                    #[cfg(target_arch = "x86_64")]
                    let t0 = unsafe { core::arch::x86_64::_rdtsc() };
                    let ok = vcpu.set_msrs(&msrs).is_ok();
                    #[cfg(target_arch = "x86_64")]
                    let t1 = unsafe { core::arch::x86_64::_rdtsc() };
                    if ok {
                        #[cfg(target_arch = "x86_64")]
                        {
                            let t_mid = t0.wrapping_add(t1.wrapping_sub(t0) / 2);
                            crate::machine::install_tsc_clock(t_mid.wrapping_sub(target_tsc), mult);
                        }
                        USER_TSC_MULT.store(mult, Ordering::Relaxed);
                    }
                }
            }
        }
    }
    super::entry::boot(&vcpu, entry);
    let tid = unsafe { libc::gettid() };
    install_alarm(&mut vcpu, tid);
    let mut cpu = KvmCpu { _vm: vmfd, tid, vcpu, image: image.cast(), message: core::ptr::null_mut() };
    super::run::until_return(&mut cpu, false);
    let message = unsafe { &mut *cpu.message };
    message.operation = vm::op::CONFIGURE;
    message.args = [
        ownership.regions_len as u64,
        ownership.active as u64,
        0,
        USER_TSC_MULT.load(Ordering::Relaxed),
        0,
        0,
    ];
    for (i, region) in unsafe { core::slice::from_raw_parts(ownership.regions, ownership.regions_len) }.iter().enumerate() {
        let bytes = &mut message.data[i * 24..i * 24 + 24];
        bytes[..8].copy_from_slice(&region.first.to_le_bytes());
        bytes[8..16].copy_from_slice(&region.end.to_le_bytes());
        bytes[16..24].copy_from_slice(&(region.offset as u64).to_le_bytes());
    }
    super::run::until_return(&mut cpu, false);
    cpu
}
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
// Only the currently executing thread is a target for device-input kicks.
pub(super) static CPU_TID: AtomicI32 = AtomicI32::new(0);
static USER_TSC_MULT: AtomicU64 = AtomicU64::new(0);

pub(crate) fn user_tsc_clock() -> Option<(u64, u64)> {
    with(|_| {});
    let mult = USER_TSC_MULT.load(Ordering::Relaxed);
    (mult != 0).then_some((0, mult))
}
thread_local! {
    static IMMEDIATE_EXIT: std::cell::Cell<*mut u8> = const { std::cell::Cell::new(core::ptr::null_mut()) };
    static TIMER: std::cell::Cell<Option<libc::timer_t>> = const { std::cell::Cell::new(None) };
    static ARMED_DEADLINE: AtomicU64 = const { AtomicU64::new(0) };
}
extern "C" fn alarm_signal(_: libc::c_int) {
    // Signals can arrive outside KVM_RUN too. Invalidate before requesting an
    // exit so execute cannot reuse an alarm whose signal it has already consumed.
    let _ = ARMED_DEADLINE.try_with(|deadline| deadline.store(0, Ordering::Relaxed));
    let _ = IMMEDIATE_EXIT.try_with(|slot| {
        let pointer = slot.get();
        if !pointer.is_null() { unsafe { pointer.write_volatile(1); } }
    });
}
fn install_alarm(vcpu: &mut VcpuFd, tid: libc::pid_t) {
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = alarm_signal as *const () as usize;
        // An alarm left armed across a guest return may interrupt host I/O.
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        assert_eq!(libc::sigaction(libc::SIGURG, &sa, core::ptr::null_mut()), 0);
        IMMEDIATE_EXIT.with(|slot| slot.set(&raw mut vcpu.get_kvm_run().immediate_exit));
        let mut sev: libc::sigevent = core::mem::zeroed();
        sev.sigev_notify = libc::SIGEV_THREAD_ID;
        sev.sigev_signo = libc::SIGURG;
        sev.sigev_notify_thread_id = tid;
        let mut timer: libc::timer_t = core::mem::zeroed();
        assert_eq!(libc::timer_create(libc::CLOCK_MONOTONIC, &mut sev, &mut timer), 0);
        // Reduce Linux's default 50 us timer slack so PIT Mode 0 raster-split
        // deadlines wake tightly on time.
        let _ = libc::prctl(libc::PR_SET_TIMERSLACK, 1, 0, 0, 0);
        TIMER.with(|slot| slot.set(Some(timer)));
    }
}
pub(super) fn alarm_deadline() -> Option<u64> {
    let deadline = ARMED_DEADLINE.with(|slot| slot.load(Ordering::Relaxed));
    (deadline != 0).then_some(deadline)
}

pub(super) fn arm_alarm(deadline: u64) {
    // Publish before programming: a signal during/after timer_settime must
    // invalidate this record, never be overwritten by a stale future deadline.
    ARMED_DEADLINE.with(|slot| slot.store(deadline, Ordering::Relaxed));
    TIMER.with(|slot| {
        let timer = slot.get().expect("KVM alarm not initialized");
        // Convert the host clock epoch and program an absolute one-shot.
        // A zero it_value would cancel the timer, so use at least one ns.
        let mut clock: libc::timespec = unsafe { core::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut clock); }
        let remaining = deadline.saturating_sub(crate::machine::now());
        let nanos = (clock.tv_sec as u64).saturating_mul(1_000_000_000)
            .saturating_add(clock.tv_nsec as u64).saturating_add(remaining.max(1));
        let value = libc::timespec { tv_sec: (nanos / 1_000_000_000) as _, tv_nsec: (nanos % 1_000_000_000) as _ };
        let spec = libc::itimerspec { it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 }, it_value: value };
        assert_eq!(unsafe { libc::timer_settime(timer, libc::TIMER_ABSTIME, &spec, core::ptr::null_mut()) }, 0);
    });
}
pub(crate) fn kick() {
    let tid = CPU_TID.load(Ordering::Acquire);
    if tid != 0 { unsafe { libc::syscall(libc::SYS_tgkill, libc::getpid(), tid, libc::SIGURG); } }
}

impl Drop for KvmCpu {
    fn drop(&mut self) {
        // Revoke the signal target before VcpuFd unmaps kvm_run. A final alarm
        // during TLS teardown must never write through a dangling pointer.
        let _ = IMMEDIATE_EXIT.try_with(|slot| slot.set(core::ptr::null_mut()));
        let _ = CPU_TID.compare_exchange(unsafe { libc::gettid() }, 0, Ordering::AcqRel, Ordering::Acquire);
        let _ = TIMER.try_with(|slot| {
            if let Some(timer) = slot.take() { unsafe { libc::timer_delete(timer); } }
        });
        unsafe { libc::munmap(self.image.cast(), vm::IMAGE_LIMIT); }
    }
}
