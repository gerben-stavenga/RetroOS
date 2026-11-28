//! DOS calendar, RTC and BIOS tick conversions.

const PIT_INPUT_HZ: u64 = 1_193_182;
const BIOS_TICK_DIVISOR: u64 = 65_536;

fn cmos_read<A: crate::Core>(machine: &mut A, index: u8) -> u8 {
    machine.outb(0x70, index);
    machine.inb(0x71)
}

fn cmos_decode(value: u8, binary: bool) -> u8 {
    if binary {
        value
    } else {
        (value & 0x0F).saturating_add((value >> 4).saturating_mul(10))
    }
}

fn day_of_week(mut year: u16, mut month: u8, day: u8) -> u8 {
    // Sakamoto algorithm, returns 0=Sunday .. 6=Saturday (DOS convention).
    const OFFSETS: [u8; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    if month < 3 {
        year = year.saturating_sub(1);
    }
    month = month.clamp(1, 12);
    let y = year as u32;
    ((y + y / 4 - y / 100 + y / 400 + OFFSETS[month as usize - 1] as u32 + day as u32) % 7) as u8
}

fn raw_cmos_date<A: crate::Core>(machine: &mut A) -> (u16, u8, u8, u8) {
    for _ in 0..10_000 {
        if cmos_read(machine, 0x0A) & 0x80 == 0 {
            break;
        }
    }

    let status_b = cmos_read(machine, 0x0B);
    let binary = status_b & 0x04 != 0;
    let day = cmos_decode(cmos_read(machine, 0x07), binary);
    let month = cmos_decode(cmos_read(machine, 0x08), binary);
    let year_lo = cmos_decode(cmos_read(machine, 0x09), binary);
    let century = cmos_decode(cmos_read(machine, 0x32), binary);

    let year = if (19..=99).contains(&century) {
        century as u16 * 100 + year_lo as u16
    } else if year_lo >= 80 {
        1900 + year_lo as u16
    } else {
        2000 + year_lo as u16
    };

    if !(1980..=2099).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return (2026, 3, 22, 6);
    }

    (year, month, day, day_of_week(year, month, day))
}

/// RTC time of day as binary (hour, minute, second), handling BCD/binary and
/// 12/24-hour CMOS formats. Implausible values collapse to midnight — a
/// wrong-but-sane clock beats letting firmware garbage through.
fn raw_rtc_time<A: crate::Core>(machine: &mut A) -> (u8, u8, u8) {
    for _ in 0..10_000 {
        if cmos_read(machine, 0x0A) & 0x80 == 0 {
            break;
        }
    }
    let status_b = cmos_read(machine, 0x0B);
    let binary = status_b & 0x04 != 0;
    let sec = cmos_decode(cmos_read(machine, 0x00), binary);
    let min = cmos_decode(cmos_read(machine, 0x02), binary);
    let raw_hour = cmos_read(machine, 0x04);
    let mut hour = cmos_decode(raw_hour & 0x7F, binary);
    if status_b & 0x02 == 0 {
        // 12-hour mode: bit 7 = PM, hour 12 wraps to 0.
        hour %= 12;
        if raw_hour & 0x80 != 0 {
            hour += 12;
        }
    }
    if sec > 59 || min > 59 || hour > 23 {
        return (0, 0, 0);
    }
    (hour, min, sec)
}

/// Local date and time derived together so UTC offsets carry across midnight.
fn local_rtc<A: crate::Core>(machine: &mut A) -> ((u16, u8, u8), (u8, u8, u8)) {
    let (year, month, day, _) = raw_cmos_date(machine);
    let time = raw_rtc_time(machine);
    crate::kernel::clock::rtc_to_local((year, month, day), time)
}

pub(in crate::kernel::dos) fn cmos_date<A: crate::Core>(machine: &mut A) -> (u16, u8, u8, u8) {
    let ((year, month, day), _) = local_rtc(machine);
    (year, month, day, day_of_week(year, month, day))
}

pub(in crate::kernel::dos) fn rtc_time<A: crate::Core>(machine: &mut A) -> (u8, u8, u8) {
    local_rtc(machine).1
}

/// BIOS tick-of-day counter value for "now", read from the RTC — what a real
/// POST stores at 40:6C. Guarded time source: DOS/4GW's 16-bit ticks→time
/// conversion #DEs on a counter whose high word exceeds ~24 hours' worth of
/// ticks, so this never returns more than a day.
pub(in crate::kernel::dos) fn rtc_ticks_today<A: crate::Core>(machine: &mut A) -> u32 {
    let (hour, min, sec) = rtc_time(machine);
    let secs = (hour as u64) * 3600 + (min as u64) * 60 + sec as u64;
    (secs * PIT_INPUT_HZ / BIOS_TICK_DIVISOR) as u32
}

#[cfg(test)]
mod tests {
    use dos_abi::{dos_datetime_to_local_unix, epoch_days, local_unix_to_dos_datetime};

    #[test]
    fn branchless_epoch_days_matches_known_dates() {
        assert_eq!(epoch_days(1970, 1, 1), 0);
        assert_eq!(epoch_days(2000, 1, 1), 10_957);
        assert_eq!(epoch_days(2020, 4, 29), 18_381);
    }

    #[test]
    fn dos_datetime_round_trips_at_two_second_resolution() {
        for unix in [315_532_800, 946_684_800, 1_709_251_198, 4_102_444_798] {
            let (time, date) = local_unix_to_dos_datetime(unix);
            assert_eq!(dos_datetime_to_local_unix(time, date), Some(unix));
        }
    }

    #[test]
    fn rejects_invalid_dos_dates() {
        assert_eq!(dos_datetime_to_local_unix(0, 0), None);
        assert_eq!(dos_datetime_to_local_unix(0, (44 << 9) | (2 << 5) | 30), None);
    }
}
