//! Unified 2-level (Legacy 32-bit), 3-level (PAE 32-bit), and 4-level (Long/Compat 64-bit)
//! x86 hardware page-walk specification and structural theorems in Verus.
//!
//! Run with: `verus --triggers-mode silent arch-metal/verus/page_walk.rs`

use vstd::prelude::*;

verus! {

/// The three x86 paging formats supported by RetroOS (`arch-metal/src/paging2.rs`).
pub enum PagingFormat {
    /// 32-bit Legacy: 2 levels (PD[10] -> PT[10] -> 4 KiB page), 1024 entries/table.
    Legacy32,
    /// 32-bit PAE: 3 levels (PDPTE[2] -> PD[9] -> PT[9] -> 4 KiB page), 512 entries/table.
    /// Hardware quirk: top-level PDPTE (level 2) carries no W/U/NX permission bits.
    Pae32,
    /// 64-bit Long/Compat: 4 levels (PML4[9] -> PDPT[9] -> PD[9] -> PT[9] -> 4 KiB page).
    Long64,
}

impl PagingFormat {
    /// Number of translation levels (`2`, `3`, or `4`).
    pub open spec fn levels(self) -> nat {
        match self {
            PagingFormat::Legacy32 => 2,
            PagingFormat::Pae32 => 3,
            PagingFormat::Long64 => 4,
        }
    }

    /// Top level index (`levels() - 1`: 1 for Legacy32, 2 for Pae32, 3 for Long64).
    pub open spec fn top_level(self) -> nat {
        (self.levels() - 1) as nat
    }

    /// Number of index bits consumed at `level` (0 = leaf PT, `top_level()` = root).
    pub open spec fn level_bits(self, level: nat) -> nat {
        match self {
            PagingFormat::Legacy32 => 10,
            PagingFormat::Pae32 => if level == 2 { 2 } else { 9 },
            PagingFormat::Long64 => 9,
        }
    }

    /// Number of entries per table at `level` (`2^level_bits`).
    pub open spec fn level_entries(self, level: nat) -> nat {
        match self {
            PagingFormat::Legacy32 => 1024,
            PagingFormat::Pae32 => if level == 2 { 4 } else { 512 },
            PagingFormat::Long64 => 512,
        }
    }

    /// Total virtual page-number space covered by this format (`2^20` for 32-bit, `2^36` for 48-bit).
    pub open spec fn max_vpage(self) -> nat {
        match self {
            PagingFormat::Legacy32 => 1024 * 1024,
            PagingFormat::Pae32 => 4 * 512 * 512,
            PagingFormat::Long64 => 512 * 512 * 512 * 512,
        }
    }

    /// Extract the table index at `level` from a virtual page number `vpn` (`va >> 12`).
    pub open spec fn index_at(self, level: nat, vpn: nat) -> nat {
        match self {
            PagingFormat::Legacy32 =>
                if level == 0 { vpn % 1024 }
                else { (vpn / 1024) % 1024 },
            PagingFormat::Pae32 =>
                if level == 0 { vpn % 512 }
                else if level == 1 { (vpn / 512) % 512 }
                else { (vpn / (512 * 512)) % 4 },
            PagingFormat::Long64 =>
                if level == 0 { vpn % 512 }
                else if level == 1 { (vpn / 512) % 512 }
                else if level == 2 { (vpn / (512 * 512)) % 512 }
                else { (vpn / (512 * 512 * 512)) % 512 },
        }
    }

    /// Whether hardware checks W/U/NX permission bits at `level`.
    /// On 32-bit PAE, level 2 (PDPTE) has no hardware permission bits.
    pub open spec fn checks_perms_at(self, level: nat) -> bool {
        !(self is Pae32 && level == 2)
    }
}

/// Decoded page-table entry (uniform across 32-bit Legacy and 64-bit PAE/Long).
pub struct Pte {
    pub present: bool,
    pub frame: nat,
    pub user: bool,
    pub hw_writable: bool,
    pub sw_writable: bool,
    pub no_execute: bool,
}

/// Hardware translation result for a 4 KiB virtual page.
pub struct WalkResult {
    pub frame: nat,
    pub user: bool,
    pub writable: bool,
    pub executable: bool,
}

/// Physical table store: `table_frame -> (slot_index -> Pte)`.
pub type TableMem = Map<nat, Map<nat, Pte>>;

/// Recursive x86 hardware page walk from `level` down to 0 (leaf PT).
pub open spec fn walk_from(
    fmt: PagingFormat,
    mem: TableMem,
    table: nat,
    level: nat,
    vpn: nat,
    acc_user: bool,
    acc_writable: bool,
    acc_exec: bool,
) -> Option<WalkResult>
    decreases level
{
    let idx = fmt.index_at(level, vpn);
    if !mem.dom().contains(table) || !mem[table].dom().contains(idx) {
        None
    } else {
        let e = mem[table][idx];
        if !e.present {
            None
        } else {
            let u = if fmt.checks_perms_at(level) { acc_user && e.user } else { acc_user };
            let w = if fmt.checks_perms_at(level) { acc_writable && e.hw_writable } else { acc_writable };
            let x = if fmt.checks_perms_at(level) { acc_exec && !e.no_execute } else { acc_exec };
            if level == 0 {
                Some(WalkResult { frame: e.frame, user: u, writable: w, executable: x })
            } else {
                walk_from(fmt, mem, e.frame, (level - 1) as nat, vpn, u, w, x)
            }
        }
    }
}

/// Top-level hardware page walk for `vpn` starting at `root_table`.
pub open spec fn hw_walk(fmt: PagingFormat, mem: TableMem, root_table: nat, vpn: nat) -> Option<WalkResult> {
    walk_from(fmt, mem, root_table, fmt.top_level(), vpn, true, true, true)
}

/// All table frames traversed along the walk for `vpn` from `level` down to 0.
pub open spec fn walk_tables(
    fmt: PagingFormat,
    mem: TableMem,
    table: nat,
    level: nat,
    vpn: nat,
) -> Set<nat>
    decreases level
{
    let idx = fmt.index_at(level, vpn);
    if level == 0 {
        set![table]
    } else if !mem.dom().contains(table) || !mem[table].dom().contains(idx) || !mem[table][idx].present {
        set![table]
    } else {
        walk_tables(fmt, mem, mem[table][idx].frame, (level - 1) as nat, vpn).insert(table)
    }
}

// ============================================================================
// Core Theorems — Proved Once for 2-level, 3-level, AND 4-level Paging!
// ============================================================================

proof fn lemma_div_mod_unique(a: nat, b: nat, d: nat)
    requires d > 0, a % d == b % d, a / d == b / d,
    ensures a == b,
{
    assert(a == b) by(nonlinear_arith)
        requires d > 0, a % d == b % d, a / d == b / d;
}

proof fn lemma_div_div(a: nat, b: nat, c: nat)
    requires b > 0, c > 0,
    ensures (a / b) / c == a / (b * c),
{
    vstd::arithmetic::div_mod::lemma_div_denominator(a as int, b as int, c as int);
}

/// Theorem 1 (VA index injectivity): In all 3 paging formats, two distinct
/// in-range virtual page numbers differ at some level `0..levels()`.
pub proof fn lemma_distinct_vpns_differ_at_some_level(fmt: PagingFormat, vpn1: nat, vpn2: nat)
    requires
        vpn1 < fmt.max_vpage(),
        vpn2 < fmt.max_vpage(),
        vpn1 != vpn2,
    ensures
        exists|lvl: nat| lvl < fmt.levels() && fmt.index_at(lvl, vpn1) != fmt.index_at(lvl, vpn2),
{
    match fmt {
        PagingFormat::Legacy32 => {
            if fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2) {
                assert(0nat < fmt.levels() && fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2));
            } else {
                if vpn1 / 1024 == vpn2 / 1024 { lemma_div_mod_unique(vpn1, vpn2, 1024); }
                assert(1nat < fmt.levels() && fmt.index_at(1, vpn1) != fmt.index_at(1, vpn2));
            }
        }
        PagingFormat::Pae32 => {
            if fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2) {
                assert(0nat < fmt.levels() && fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2));
            } else if fmt.index_at(1, vpn1) != fmt.index_at(1, vpn2) {
                assert(1nat < fmt.levels() && fmt.index_at(1, vpn1) != fmt.index_at(1, vpn2));
            } else {
                if vpn1 / 512 == vpn2 / 512 { lemma_div_mod_unique(vpn1, vpn2, 512); }
                if (vpn1 / 512) / 512 == (vpn2 / 512) / 512 {
                    lemma_div_mod_unique(vpn1 / 512, vpn2 / 512, 512);
                }
                lemma_div_div(vpn1, 512, 512);
                lemma_div_div(vpn2, 512, 512);
                assert(2nat < fmt.levels() && fmt.index_at(2, vpn1) != fmt.index_at(2, vpn2));
            }
        }
        PagingFormat::Long64 => {
            if fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2) {
                assert(0nat < fmt.levels() && fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2));
            } else if fmt.index_at(1, vpn1) != fmt.index_at(1, vpn2) {
                assert(1nat < fmt.levels() && fmt.index_at(1, vpn1) != fmt.index_at(1, vpn2));
            } else if fmt.index_at(2, vpn1) != fmt.index_at(2, vpn2) {
                assert(2nat < fmt.levels() && fmt.index_at(2, vpn1) != fmt.index_at(2, vpn2));
            } else {
                if vpn1 / 512 == vpn2 / 512 { lemma_div_mod_unique(vpn1, vpn2, 512); }
                if (vpn1 / 512) / 512 == (vpn2 / 512) / 512 {
                    lemma_div_mod_unique(vpn1 / 512, vpn2 / 512, 512);
                }
                lemma_div_div(vpn1, 512, 512);
                lemma_div_div(vpn2, 512, 512);
                if (vpn1 / (512 * 512)) / 512 == (vpn2 / (512 * 512)) / 512 {
                    lemma_div_mod_unique(vpn1 / (512 * 512), vpn2 / (512 * 512), 512);
                }
                lemma_div_div(vpn1, 512 * 512, 512);
                lemma_div_div(vpn2, 512 * 512, 512);
                assert(3nat < fmt.levels() && fmt.index_at(3, vpn1) != fmt.index_at(3, vpn2));
            }
        }
    }
}

/// Theorem 2 (COW permission monotonicity): If `acc_writable` is false at any
/// point in the walk (e.g. a PD or PT entry had `hw_writable` cleared), the
/// resulting translation can NEVER be writable — across 2, 3, and 4 levels.
pub proof fn lemma_readonly_parent_blocks_write(
    fmt: PagingFormat,
    mem: TableMem,
    table: nat,
    level: nat,
    vpn: nat,
    acc_user: bool,
    acc_exec: bool,
)
    ensures
        match walk_from(fmt, mem, table, level, vpn, acc_user, false, acc_exec) {
            Some(res) => !res.writable,
            None => true,
        },
    decreases level,
{
    let idx = fmt.index_at(level, vpn);
    if mem.dom().contains(table) && mem[table].dom().contains(idx) {
        let e = mem[table][idx];
        if e.present && level > 0 {
            let u = if fmt.checks_perms_at(level) { acc_user && e.user } else { acc_user };
            let x = if fmt.checks_perms_at(level) { acc_exec && !e.no_execute } else { acc_exec };
            lemma_readonly_parent_blocks_write(fmt, mem, e.frame, (level - 1) as nat, vpn, u, x);
        }
    }
}

/// Theorem 3 (Frame-level walk locality): Mutating a table frame `modified_table`
/// that is NOT in `walk_tables(fmt, mem, table, level, vpn)` does not change
/// `walk_from(fmt, mem, table, level, vpn, ...)` — across 2, 3, and 4 levels.
pub proof fn lemma_walk_unchanged_if_table_untouched(
    fmt: PagingFormat,
    mem1: TableMem,
    mem2: TableMem,
    table: nat,
    level: nat,
    vpn: nat,
    acc_user: bool,
    acc_writable: bool,
    acc_exec: bool,
)
    requires
        forall|t: nat| #[trigger] walk_tables(fmt, mem1, table, level, vpn).contains(t) ==> (
            mem1.dom().contains(t) == mem2.dom().contains(t)
                && (mem1.dom().contains(t) ==> mem1[t] == mem2[t])
        ),
    ensures
        walk_from(fmt, mem1, table, level, vpn, acc_user, acc_writable, acc_exec)
            == walk_from(fmt, mem2, table, level, vpn, acc_user, acc_writable, acc_exec),
    decreases level,
{
    assert(walk_tables(fmt, mem1, table, level, vpn).contains(table));
    let idx = fmt.index_at(level, vpn);
    if mem1.dom().contains(table) && mem1[table].dom().contains(idx) {
        let e = mem1[table][idx];
        if e.present && level > 0 {
            let u = if fmt.checks_perms_at(level) { acc_user && e.user } else { acc_user };
            let w = if fmt.checks_perms_at(level) { acc_writable && e.hw_writable } else { acc_writable };
            let x = if fmt.checks_perms_at(level) { acc_exec && !e.no_execute } else { acc_exec };
            assert(walk_tables(fmt, mem1, table, level, vpn)
                == walk_tables(fmt, mem1, e.frame, (level - 1) as nat, vpn).insert(table));
            assert forall|t: nat|
                #[trigger] walk_tables(fmt, mem1, e.frame, (level - 1) as nat, vpn).contains(t)
                implies (
                    mem1.dom().contains(t) == mem2.dom().contains(t)
                        && (mem1.dom().contains(t) ==> mem1[t] == mem2[t])
                )
            by {
                assert(walk_tables(fmt, mem1, table, level, vpn).contains(t));
            }
            lemma_walk_unchanged_if_table_untouched(
                fmt, mem1, mem2, e.frame, (level - 1) as nat, vpn, u, w, x,
            );
        }
    }
}

/// Predicate: `pt` never appears as an interior table (`level > 0`) on `vpn`'s walk.
pub open spec fn pt_not_interior(
    fmt: PagingFormat,
    mem: TableMem,
    table: nat,
    level: nat,
    vpn: nat,
    pt: nat,
) -> bool
    decreases level
{
    if level == 0 {
        true
    } else {
        let idx = fmt.index_at(level, vpn);
        table != pt
            && if mem.dom().contains(table) && mem[table].dom().contains(idx) && mem[table][idx].present {
                pt_not_interior(fmt, mem, mem[table][idx].frame, (level - 1) as nat, vpn, pt)
            } else {
                true
            }
    }
}

/// Theorem 4 (Clean form): Replacing slot `idx0` in leaf PT `pt` leaves `walk_from`
/// completely unchanged for any `vpn` with `index_at(0, vpn) != idx0` (whenever
/// `pt` is not an interior table on `vpn`'s walk), for ALL 3 paging formats.
pub proof fn lemma_leaf_update_preserves_other_vpn(
    fmt: PagingFormat,
    mem: TableMem,
    pt: nat,
    idx0: nat,
    new_pte: Pte,
    table: nat,
    level: nat,
    vpn: nat,
    acc_user: bool,
    acc_writable: bool,
    acc_exec: bool,
)
    requires
        mem.dom().contains(pt),
        fmt.index_at(0, vpn) != idx0,
        pt_not_interior(fmt, mem, table, level, vpn, pt),
    ensures
        walk_from(
            fmt,
            mem.insert(pt, mem[pt].insert(idx0, new_pte)),
            table,
            level,
            vpn,
            acc_user,
            acc_writable,
            acc_exec,
        ) == walk_from(fmt, mem, table, level, vpn, acc_user, acc_writable, acc_exec),
    decreases level,
{
    let mem2 = mem.insert(pt, mem[pt].insert(idx0, new_pte));
    let idx = fmt.index_at(level, vpn);
    if level == 0 {
        if table == pt {
            assert(idx != idx0);
            assert(mem2[pt].dom().contains(idx) == mem[pt].dom().contains(idx));
            if mem[pt].dom().contains(idx) {
                assert(mem2[pt][idx] == mem[pt][idx]);
            }
        }
    } else {
        assert(table != pt);
        assert(mem2.dom().contains(table) == mem.dom().contains(table));
        if mem.dom().contains(table) && mem[table].dom().contains(idx) {
            let e = mem[table][idx];
            if e.present {
                let u = if fmt.checks_perms_at(level) { acc_user && e.user } else { acc_user };
                let w = if fmt.checks_perms_at(level) { acc_writable && e.hw_writable } else { acc_writable };
                let x = if fmt.checks_perms_at(level) { acc_exec && !e.no_execute } else { acc_exec };
                lemma_leaf_update_preserves_other_vpn(
                    fmt, mem, pt, idx0, new_pte, e.frame, (level - 1) as nat, vpn, u, w, x,
                );
            }
        }
    }
}

} // verus!

fn main() {}
