//! Verified executable Rust (`exec fn`) PTE encoding/decoding, PAE PDPTE
//! hardware contract, and unbounded `share_and_copy` COW loop in Verus.
//!
//! Run with: `verus --triggers-mode silent arch-metal/verus/pte_exec.rs`

use vstd::prelude::*;

verus! {

pub const PRESENT: u64 = 0x1u64;
pub const READ_WRITE: u64 = 0x2u64;
pub const USER: u64 = 0x4u64;
pub const WRITE_THROUGH: u64 = 0x8u64;
pub const CACHE_DISABLE: u64 = 0x10u64;
pub const SOFT_RO: u64 = 0x200u64;
pub const NO_ACCESS: u64 = 0x400u64;
pub const FOREIGN: u64 = 0x800u64;
pub const NO_EXECUTE: u64 = 0x8000_0000_0000_0000u64;

pub const ADDR_MASK_32: u64 = 0xFFFF_F000u64;
pub const ADDR_MASK_64: u64 = 0x000F_FFFF_FFFF_F000u64;

// ============================================================================
// 1. Verified Executable Entry32 (Legacy 2-level) & Entry64 (PAE 3 / Long 4)
// ============================================================================

#[derive(Copy, Clone)]
pub struct Entry32 {
    pub raw: u32,
}

#[derive(Copy, Clone)]
pub struct Entry64 {
    pub raw: u64,
}

impl Entry32 {
    pub open spec fn page_spec(self) -> u64 { ((self.raw as u64) & ADDR_MASK_32) >> 12 }
    pub open spec fn present_spec(self) -> bool { ((self.raw as u64) & PRESENT) != 0 }
    pub open spec fn hw_writable_spec(self) -> bool { ((self.raw as u64) & READ_WRITE) != 0 }
    pub open spec fn user_spec(self) -> bool { ((self.raw as u64) & USER) != 0 }
    pub open spec fn sw_writable_spec(self) -> bool { ((self.raw as u64) & SOFT_RO) == 0 }
    pub open spec fn foreign_spec(self) -> bool { ((self.raw as u64) & FOREIGN) != 0 }
    pub open spec fn owns_frame_spec(self) -> bool {
        (self.present_spec() || ((self.raw as u64) & NO_ACCESS) != 0) && !self.foreign_spec()
    }

    pub fn encode(page: u32, hw_writable: bool, user: bool, sw_writable: bool, foreign: bool) -> (e: Entry32)
        requires
            page < (1u32 << 20),
        ensures
            e.page_spec() == page as u64,
            e.present_spec(),
            e.hw_writable_spec() == hw_writable,
            e.user_spec() == user,
            e.sw_writable_spec() == sw_writable,
            e.foreign_spec() == foreign,
            e.owns_frame_spec() == !foreign,
    {
        let raw: u32 = ((page << 12) | 1u32)
            | (if hw_writable { 2u32 } else { 0u32 })
            | (if user { 4u32 } else { 0u32 })
            | (if !sw_writable { 512u32 } else { 0u32 })
            | (if foreign { 2048u32 } else { 0u32 });
        let e = Entry32 { raw };
        proof {
            assert((((raw as u64) & 0xFFFF_F000u64) >> 12) == (page as u64)
                && (((raw as u64) & 1u64) != 0)
                && ((((raw as u64) & 2u64) != 0) == hw_writable)
                && ((((raw as u64) & 4u64) != 0) == user)
                && ((((raw as u64) & 512u64) == 0) == sw_writable)
                && ((((raw as u64) & 2048u64) != 0) == foreign)) by(bit_vector)
                requires
                    page < (1u32 << 20),
                    raw == (((page << 12) | 1u32)
                        | (if hw_writable { 2u32 } else { 0u32 })
                        | (if user { 4u32 } else { 0u32 })
                        | (if !sw_writable { 512u32 } else { 0u32 })
                        | (if foreign { 2048u32 } else { 0u32 }));
        }
        e
    }

    /// Clearing `hw_writable` for COW preserves every other semantic field.
    pub fn clear_hw_writable(self) -> (out: Entry32)
        ensures
            !out.hw_writable_spec(),
            out.page_spec() == self.page_spec(),
            out.present_spec() == self.present_spec(),
            out.user_spec() == self.user_spec(),
            out.sw_writable_spec() == self.sw_writable_spec(),
            out.foreign_spec() == self.foreign_spec(),
            out.owns_frame_spec() == self.owns_frame_spec(),
    {
        let r = self.raw;
        let out_raw = r & !2u32;
        proof {
            assert((((out_raw as u64) & 2u64) == 0)
                && (((out_raw as u64) & 0xFFFF_F000u64) >> 12) == (((r as u64) & 0xFFFF_F000u64) >> 12)
                && (((out_raw as u64) & 1u64) != 0) == (((r as u64) & 1u64) != 0)
                && (((out_raw as u64) & 4u64) != 0) == (((r as u64) & 4u64) != 0)
                && (((out_raw as u64) & 512u64) == 0) == (((r as u64) & 512u64) == 0)
                && (((out_raw as u64) & 1024u64) != 0) == (((r as u64) & 1024u64) != 0)
                && (((out_raw as u64) & 2048u64) != 0) == (((r as u64) & 2048u64) != 0)) by(bit_vector)
                requires out_raw == (r & !2u32);
        }
        Entry32 { raw: out_raw }
    }
}

impl Entry64 {
    pub open spec fn page_spec(self) -> u64 { (self.raw & ADDR_MASK_64) >> 12 }
    pub open spec fn present_spec(self) -> bool { (self.raw & PRESENT) != 0 }
    pub open spec fn hw_writable_spec(self) -> bool { (self.raw & READ_WRITE) != 0 }
    pub open spec fn user_spec(self) -> bool { (self.raw & USER) != 0 }
    pub open spec fn sw_writable_spec(self) -> bool { (self.raw & SOFT_RO) == 0 }
    pub open spec fn foreign_spec(self) -> bool { (self.raw & FOREIGN) != 0 }
    pub open spec fn no_execute_spec(self) -> bool { (self.raw & NO_EXECUTE) != 0 }
    pub open spec fn owns_frame_spec(self) -> bool {
        (self.present_spec() || (self.raw & NO_ACCESS) != 0) && !self.foreign_spec()
    }

    pub fn page(self) -> (p: u64)
        ensures p == self.page_spec(),
    {
        (self.raw & ADDR_MASK_64) >> 12
    }

    pub fn owns_frame(self) -> (b: bool)
        ensures b == self.owns_frame_spec(),
    {
        ((self.raw & PRESENT) != 0 || (self.raw & NO_ACCESS) != 0) && (self.raw & FOREIGN) == 0
    }

    pub fn encode(
        page: u64,
        hw_writable: bool,
        user: bool,
        sw_writable: bool,
        no_execute: bool,
        foreign: bool,
    ) -> (e: Entry64)
        requires
            page < (1u64 << 40),
        ensures
            e.page_spec() == page,
            e.present_spec(),
            e.hw_writable_spec() == hw_writable,
            e.user_spec() == user,
            e.sw_writable_spec() == sw_writable,
            e.no_execute_spec() == no_execute,
            e.foreign_spec() == foreign,
            e.owns_frame_spec() == !foreign,
    {
        let raw: u64 = ((page << 12) | 1u64)
            | (if hw_writable { 2u64 } else { 0u64 })
            | (if user { 4u64 } else { 0u64 })
            | (if !sw_writable { 512u64 } else { 0u64 })
            | (if foreign { 2048u64 } else { 0u64 })
            | (if no_execute { NO_EXECUTE } else { 0u64 });
        let e = Entry64 { raw };
        proof {
            assert(((raw & 0x000F_FFFF_FFFF_F000u64) >> 12) == page
                && ((raw & 1u64) != 0)
                && (((raw & 2u64) != 0) == hw_writable)
                && (((raw & 4u64) != 0) == user)
                && (((raw & 512u64) == 0) == sw_writable)
                && (((raw & 0x8000_0000_0000_0000u64) != 0) == no_execute)
                && (((raw & 2048u64) != 0) == foreign)) by(bit_vector)
                requires
                    page < (1u64 << 40),
                    raw == (((page << 12) | 1u64)
                        | (if hw_writable { 2u64 } else { 0u64 })
                        | (if user { 4u64 } else { 0u64 })
                        | (if !sw_writable { 512u64 } else { 0u64 })
                        | (if foreign { 2048u64 } else { 0u64 })
                        | (if no_execute { 0x8000_0000_0000_0000u64 } else { 0u64 }));
        }
        e
    }

    /// Clearing `hw_writable` for COW preserves every other semantic field.
    pub fn clear_hw_writable(self) -> (out: Entry64)
        ensures
            !out.hw_writable_spec(),
            out.page_spec() == self.page_spec(),
            out.present_spec() == self.present_spec(),
            out.user_spec() == self.user_spec(),
            out.sw_writable_spec() == self.sw_writable_spec(),
            out.no_execute_spec() == self.no_execute_spec(),
            out.foreign_spec() == self.foreign_spec(),
            out.owns_frame_spec() == self.owns_frame_spec(),
    {
        let r = self.raw;
        let out_raw = r & !READ_WRITE;
        proof {
            assert(((out_raw & 2u64) == 0)
                && ((out_raw & 0x000F_FFFF_FFFF_F000u64) >> 12) == ((r & 0x000F_FFFF_FFFF_F000u64) >> 12)
                && ((out_raw & 1u64) != 0) == ((r & 1u64) != 0)
                && ((out_raw & 4u64) != 0) == ((r & 4u64) != 0)
                && ((out_raw & 512u64) == 0) == ((r & 512u64) == 0)
                && ((out_raw & 1024u64) != 0) == ((r & 1024u64) != 0)
                && ((out_raw & 2048u64) != 0) == ((r & 2048u64) != 0)
                && ((out_raw & 0x8000_0000_0000_0000u64) != 0) == ((r & 0x8000_0000_0000_0000u64) != 0)) by(bit_vector)
                requires out_raw == (r & !2u64);
        }
        Entry64 { raw: out_raw }
    }
}

// ============================================================================
// 2. Verified Production `encode_pae_pdpte` (Intel SDM Vol. 3A Table 4-8)
// ============================================================================

pub fn encode_pae_pdpte(raw: u64, physical_bits: u32) -> (res: Option<u64>)
    ensures
        !(32 <= physical_bits && physical_bits <= 52) ==> res is None,
        (32 <= physical_bits && physical_bits <= 52 && (raw & PRESENT) == 0) ==> res == Some(0u64),
        match res {
            Some(entry) => {
                // Reserved bits [63:52], [11:5], [2:1] are always 0.
                &&& (entry & 0xFFF0_0000_0000_0FE6u64) == 0
                // If present, address fits in `physical_bits` and preserves P/PWT/PCD/addr.
                &&& (entry != 0 ==> (
                    (entry & ADDR_MASK_64) < (1u64 << (physical_bits as u64))
                    && (entry & ADDR_MASK_64) == (raw & ADDR_MASK_64)
                    && (entry & (PRESENT | WRITE_THROUGH | CACHE_DISABLE))
                        == (raw & (PRESENT | WRITE_THROUGH | CACHE_DISABLE))
                ))
            }
            None => !(32 <= physical_bits && physical_bits <= 52)
                || ((raw & PRESENT) != 0 && (raw & ADDR_MASK_64) >= (1u64 << (physical_bits as u64))),
        },
{
    let cache_flags: u64 = WRITE_THROUGH | CACHE_DISABLE;
    if physical_bits < 32 || physical_bits > 52 {
        return None;
    }
    if (raw & PRESENT) == 0 {
        proof { assert((0u64 & 0xFFF0_0000_0000_0FE6u64) == 0) by(bit_vector); }
        return Some(0);
    }
    let directory = raw & ADDR_MASK_64;
    if directory >= (1u64 << (physical_bits as u64)) {
        return None;
    }
    let mask: u64 = PRESENT | WRITE_THROUGH | CACHE_DISABLE;
    let entry = directory | (raw & mask);
    proof {
        assert((entry & 0xFFF0_0000_0000_0FE6u64) == 0
            && (entry & 0x000F_FFFF_FFFF_F000u64) == directory
            && (entry & (1u64 | 8u64 | 16u64))
                == (raw & (1u64 | 8u64 | 16u64))) by(bit_vector)
            requires
                directory == (raw & 0x000F_FFFF_FFFF_F000u64),
                mask == (1u64 | 8u64 | 16u64),
                entry == (directory | (raw & mask));
    }
    Some(entry)
}

// ============================================================================
// 3. Verified Unbounded `share_and_copy` Loop (Arbitrary Table Size!)
// ============================================================================

/// Count how many entries in `entries[0..end]` own `frame`.
pub open spec fn owned_count_prefix(entries: Seq<Entry64>, end: int, frame: u64) -> nat
    decreases end
{
    if end <= 0 {
        0
    } else {
        owned_count_prefix(entries, end - 1, frame)
            + if entries[end - 1].owns_frame_spec() && entries[end - 1].page_spec() == frame { 1nat } else { 0nat }
    }
}

/// Executable COW `share_and_copy` over arbitrary-length `src` and `dst` page
/// table slices (512 entries for PAE/Long, or any length `n`).
///
/// Proves for **all `n`**:
/// 1. Every owned entry in `src` and `dst` has `hw_writable == false` (COW enforced)
///    while preserving `page`, `present`, `user`, `sw_writable`, `no_execute`, `foreign`.
/// 2. Every non-owned (e.g. `FOREIGN` or empty) entry is copied verbatim.
/// 3. For every physical frame `f`, `refs[f]` increases by **exactly** the number of
///    entries in `old(src)` that own `f` (zero leaks, zero double-increments, zero overflow!).
pub fn share_and_copy_exec(
    src: &mut Vec<Entry64>,
    dst: &mut Vec<Entry64>,
    refs: &mut Vec<u32>,
)
    requires
        old(src).len() == old(dst).len(),
        // Every owned frame in `src` is a valid index in `refs` with room to increment.
        forall|i: int| 0 <= i < old(src).len() && old(src)[i].owns_frame_spec() ==>
            (old(src)[i].page_spec() as int) < old(refs).len(),
        forall|f: int| 0 <= f < old(refs).len() ==>
            (old(refs)[f] as nat) + owned_count_prefix(old(src)@, old(src).len() as int, f as u64) <= u32::MAX as nat,
    ensures
        final(src).len() == old(src).len(),
        final(dst).len() == old(dst).len(),
        final(refs).len() == old(refs).len(),
        // Every slot `i` in `0..len` is properly COW-shared and copied to `dst[i]`:
        forall|i: int| 0 <= i < final(src).len() ==> (
            final(dst)[i] == final(src)[i]
            && final(src)[i].page_spec() == old(src)[i].page_spec()
            && final(src)[i].present_spec() == old(src)[i].present_spec()
            && final(src)[i].user_spec() == old(src)[i].user_spec()
            && final(src)[i].sw_writable_spec() == old(src)[i].sw_writable_spec()
            && final(src)[i].no_execute_spec() == old(src)[i].no_execute_spec()
            && final(src)[i].foreign_spec() == old(src)[i].foreign_spec()
            && final(src)[i].owns_frame_spec() == old(src)[i].owns_frame_spec()
            && (old(src)[i].owns_frame_spec() ==> !final(src)[i].hw_writable_spec())
            && (!old(src)[i].owns_frame_spec() ==> final(src)[i] == old(src)[i])
        ),
        // Exact refcount conservation for EVERY physical frame `f`:
        forall|f: int| 0 <= f < final(refs).len() ==>
            (final(refs)[f] as nat) == (old(refs)[f] as nat)
                + owned_count_prefix(old(src)@, old(src).len() as int, f as u64),
{
    let n = src.len();
    let mut i: usize = 0;
    while i < n
        invariant
            0 <= i <= n,
            n == old(src).len(),
            src.len() == n,
            dst.len() == n,
            refs.len() == old(refs).len(),
            // Unprocessed suffix `i..n` of `src` is untouched:
            forall|k: int| i <= k < n ==> src[k] == old(src)[k],
            // Processed prefix `0..i` is COW-shared and copied to `dst`:
            forall|k: int| 0 <= k < i ==> (
                dst[k] == src[k]
                && src[k].page_spec() == old(src)[k].page_spec()
                && src[k].present_spec() == old(src)[k].present_spec()
                && src[k].user_spec() == old(src)[k].user_spec()
                && src[k].sw_writable_spec() == old(src)[k].sw_writable_spec()
                && src[k].no_execute_spec() == old(src)[k].no_execute_spec()
                && src[k].foreign_spec() == old(src)[k].foreign_spec()
                && src[k].owns_frame_spec() == old(src)[k].owns_frame_spec()
                && (old(src)[k].owns_frame_spec() ==> !src[k].hw_writable_spec())
                && (!old(src)[k].owns_frame_spec() ==> src[k] == old(src)[k])
            ),
            // Refcounts match the exact prefix count `0..i`:
            forall|f: int| 0 <= f < refs.len() ==>
                (refs[f] as nat) == (old(refs)[f] as nat)
                    + owned_count_prefix(old(src)@, i as int, f as u64),
            forall|k: int| 0 <= k < n && old(src)[k].owns_frame_spec() ==>
                (old(src)[k].page_spec() as int) < old(refs).len(),
            forall|f: int| 0 <= f < old(refs).len() ==>
                (old(refs)[f] as nat) + owned_count_prefix(old(src)@, n as int, f as u64) <= u32::MAX as nat,
        decreases n - i,
    {
        let mut e = src[i];
        if e.owns_frame() {
            e = e.clear_hw_writable();
            src.set(i, e);
            let p = e.page() as usize;
            proof {
                lemma_owned_prefix_mono(old(src)@, i as int + 1, n as int, p as u64);
            }
            let cur = refs[p];
            refs.set(p, cur + 1);
        }
        dst.set(i, e);
        i = i + 1;
    }
}

proof fn lemma_owned_prefix_mono(entries: Seq<Entry64>, a: int, b: int, frame: u64)
    requires
        0 <= a <= b <= entries.len(),
    ensures
        owned_count_prefix(entries, a, frame) <= owned_count_prefix(entries, b, frame),
    decreases b - a,
{
    if a < b {
        lemma_owned_prefix_mono(entries, a, b - 1, frame);
    }
}

} // verus!

fn main() {}
