//! Windows' read-only shared clock page, consumed directly by Wine's PE code.
//! The kernel owns one backing page for the boot session; process aliases never
//! free it. Updates run on the guest core before returning to application code.
#![forbid(unsafe_code)]
use core::sync::atomic::Ordering;
use crate::kernel::platform::SharedPages;

const ADDRESS: usize = 0x7ffe_0000;
struct Backing {
    page: Option<SharedPages>,
    last_ms: u64,
}
static BACKING: spin::Mutex<Backing> = spin::Mutex::new(Backing {
    page: None,
    last_ms: u64::MAX,
});

pub(super) fn initialize<A: crate::Core>(machine: &mut A) {
    let mut backing = BACKING.lock();
    let page = backing.page.get_or_insert_with(|| {
        let page = SharedPages::allocate(1);
        // TickCount is milliseconds, so its fixed-point multiplier is one.
        put(&page, 4, 1 << 24);
        for (i, c) in "C:\\RETROOS\\WINDOWS\0".encode_utf16().enumerate() {
            page.write_u16(0x30 + i * 2, c);
        }
        page.copy_to(0x300, &10_000_000u64.to_le_bytes());
        page
    });
    page.map_ro(machine, ADDRESS / 4096, 1);
    crate::kernel::memory::protect(machine, ADDRESS / 4096, 1, false, false);
    drop(backing);
    update(machine);
}

fn put(page: &SharedPages, offset: usize, value: u32) {
    page.words()[offset / 4].store(value, Ordering::Release);
}

// KSYSTEM_TIME readers sample High1, Low, High2 and retry on disagreement.
fn system_time(page: &SharedPages, offset: usize, value: u64) {
    put(page, offset + 8, (value >> 32) as u32);
    put(page, offset, value as u32);
    put(page, offset + 4, (value >> 32) as u32);
}

pub(super) fn update<A: crate::Core>(machine: &A) {
    let now = machine.now();
    let ms = now / 1_000_000;
    let mut backing = BACKING.lock();
    if backing.last_ms == ms {
        return;
    }
    let Some(page) = backing.page.as_ref().cloned() else {
        return;
    };
    backing.last_ms = ms;
    put(&page, 0, ms as u32);
    system_time(&page, 0x008, now / 100);
    system_time(&page, 0x320, ms);
    if let Some(unix) = crate::kernel::clock::rtc_unix_timestamp() {
        system_time(&page, 0x014, (u64::from(unix) + 11_644_473_600) * 10_000_000);
    }
    let bias = -i64::from(crate::kernel::clock::utc_offset_minutes()) * 600_000_000;
    system_time(&page, 0x020, bias as u64);
}
