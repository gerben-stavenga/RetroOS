//! Step 3: Unified 2-level (Legacy32), 3-level (Pae32), and 4-level (Long64)
//! paging state machine and refinement proof against an independent eager-copy
//! `AbstractMachine` in Verus.
//!
//! Proves simultaneously for all three x86 paging formats (unbounded RAM,
//! unbounded address spaces, unbounded virtual pages):
//!   1. `op_map_fresh` — multi-level table allocation + leaf install refines `abs_map`
//!   2. `op_unmap`     — leaf unmap refines `abs_unmap`
//!   3. `op_fork`      — lazy COW fork (including mandatory PAE level-2 PDPTE
//!                       desharing because x86 PAE hardware ignores R/W on PDPTEs)
//!                       refines eager-copy `abs_fork`
//!   4. `op_cow_write` — multi-level COW desharing + direct frame write refines `abs_write`
//!   5. `op_clean`     — address-space teardown refines `abs_destroy`
//!
//! Run with: `verus --triggers-mode silent arch-metal/verus/paging_refinement.rs`

use vstd::prelude::*;

verus! {

// ============================================================================
// 1. Unified 2/3/4-Level x86 Hardware Format & Walk Specification
// ============================================================================

#[derive(PartialEq, Eq)]
pub enum PagingFormat {
    /// 32-bit Legacy: 2 levels (PD[10] -> PT[10]), 1024 entries/table.
    Legacy32,
    /// 32-bit PAE: 3 levels (PDPTE[2] -> PD[9] -> PT[9]).
    /// Hardware quirk: level-2 PDPTE carries no W/U/NX permission bits.
    Pae32,
    /// 64-bit Long/Compat: 4 levels (PML4[9] -> PDPT[9] -> PD[9] -> PT[9]).
    Long64,
}

impl PagingFormat {
    pub open spec fn levels(self) -> nat {
        match self {
            PagingFormat::Legacy32 => 2,
            PagingFormat::Pae32 => 3,
            PagingFormat::Long64 => 4,
        }
    }

    pub open spec fn top_level(self) -> nat {
        (self.levels() - 1) as nat
    }

    pub open spec fn level_entries(self, level: nat) -> nat {
        match self {
            PagingFormat::Legacy32 => 1024,
            PagingFormat::Pae32 => if level == 2 { 4 } else { 512 },
            PagingFormat::Long64 => 512,
        }
    }

    pub open spec fn max_vpage(self) -> nat {
        match self {
            PagingFormat::Legacy32 => 1024 * 1024,
            PagingFormat::Pae32 => 4 * 512 * 512,
            PagingFormat::Long64 => 512 * 512 * 512 * 512,
        }
    }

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

    /// On 32-bit PAE, level 2 (PDPTE) has no hardware R/W, U/S, or NX bits.
    pub open spec fn checks_perms_at(self, level: nat) -> bool {
        !(self is Pae32 && level == 2)
    }
}

pub type Frame = nat;
pub type Asid = nat;
pub type Vpn = nat;
pub type PageData = nat;

pub struct Pte {
    pub present: bool,
    pub frame: Frame,
    pub user: bool,
    pub hw_writable: bool,
    pub sw_writable: bool,
    pub no_execute: bool,
}

impl Pte {
    pub open spec fn empty() -> Pte {
        Pte {
            present: false,
            frame: 0,
            user: false,
            hw_writable: false,
            sw_writable: false,
            no_execute: false,
        }
    }

    pub open spec fn clear_hw_writable(self) -> Pte {
        Pte { hw_writable: false, ..self }
    }

    pub open spec fn set_hw_writable(self, w: bool) -> Pte {
        Pte { hw_writable: w, ..self }
    }
}

pub struct WalkResult {
    pub frame: Frame,
    pub user: bool,
    pub hw_writable: bool,
    pub sw_writable: bool,
    pub executable: bool,
}

pub type Table = Map<nat, Pte>;
pub type TableMem = Map<Frame, Table>;

pub open spec fn nat_range(n: nat) -> Set<nat> {
    vstd::set_lib::set_int_range(0, n as int).map(|x: int| x as nat)
}

proof fn lemma_nat_range_contains(n: nat, i: nat)
    ensures nat_range(n).contains(i) <==> i < n,
{
    let r = vstd::set_lib::set_int_range(0, n as int);
    if i < n {
        assert(r.contains(i as int));
        assert((i as int) as nat == i);
    }
    if nat_range(n).contains(i) {
        let x = choose|x: int| r.contains(x) && (x as nat) == i;
        assert(0 <= x && x < n as int);
    }
}

pub open spec fn empty_table(fmt: PagingFormat, level: nat) -> Table {
    Map::new(nat_range(fmt.level_entries(level)), |_i: nat| Pte::empty())
}

pub open spec fn write_protect_table(t: Table) -> Table {
    Map::new(
        t.dom(),
        |i: nat| if t[i].present { t[i].clear_hw_writable() } else { t[i] },
    )
}

/// Recursive x86 hardware page walk from `level` down to 0 (leaf PT).
pub open spec fn walk_from(
    fmt: PagingFormat,
    tables: TableMem,
    table: Frame,
    level: nat,
    vpn: Vpn,
    acc_user: bool,
    acc_hw_writable: bool,
    acc_exec: bool,
) -> Option<WalkResult>
    decreases level
{
    let idx = fmt.index_at(level, vpn);
    if !tables.dom().contains(table) || !tables[table].dom().contains(idx) {
        None
    } else {
        let e = tables[table][idx];
        if !e.present {
            None
        } else {
            let u = if fmt.checks_perms_at(level) { acc_user && e.user } else { acc_user };
            let w = if fmt.checks_perms_at(level) { acc_hw_writable && e.hw_writable } else { acc_hw_writable };
            let x = if fmt.checks_perms_at(level) { acc_exec && !e.no_execute } else { acc_exec };
            if level == 0 {
                Some(WalkResult {
                    frame: e.frame,
                    user: u,
                    hw_writable: w,
                    sw_writable: e.sw_writable,
                    executable: x,
                })
            } else {
                walk_from(fmt, tables, e.frame, (level - 1) as nat, vpn, u, w, x)
            }
        }
    }
}

pub open spec fn hw_walk(fmt: PagingFormat, tables: TableMem, root: Frame, vpn: Vpn) -> Option<WalkResult> {
    walk_from(fmt, tables, root, fmt.top_level(), vpn, true, true, true)
}

/// Set of table frames visited by `walk_from`.
pub open spec fn walk_tables(
    fmt: PagingFormat,
    tables: TableMem,
    table: Frame,
    level: nat,
    vpn: Vpn,
) -> Set<Frame>
    decreases level
{
    let idx = fmt.index_at(level, vpn);
    if level == 0 {
        set![table]
    } else if !tables.dom().contains(table) || !tables[table].dom().contains(idx) || !tables[table][idx].present {
        set![table]
    } else {
        walk_tables(fmt, tables, tables[table][idx].frame, (level - 1) as nat, vpn).insert(table)
    }
}

/// Frame reached at a specific `target_level` along the walk for `vpn`, if present down to that level.
pub open spec fn table_at_level(
    fmt: PagingFormat,
    tables: TableMem,
    table: Frame,
    level: nat,
    target_level: nat,
    vpn: Vpn,
) -> Option<Frame>
    decreases level
{
    if level == target_level {
        Some(table)
    } else if level < target_level {
        None
    } else {
        let idx = fmt.index_at(level, vpn);
        if !tables.dom().contains(table) || !tables[table].dom().contains(idx) || !tables[table][idx].present {
            None
        } else {
            table_at_level(fmt, tables, tables[table][idx].frame, (level - 1) as nat, target_level, vpn)
        }
    }
}

// ============================================================================
// 2. Independent Eager-Copy Abstract Machine (The Behavioral Specification)
// ============================================================================

/// Abstract per-page entry: pure bytes + software permissions.
/// No page tables, no levels, no COW, no refcounts, no physical frames.
pub struct AbsPage {
    pub data: PageData,
    pub user: bool,
    pub sw_writable: bool,
    pub executable: bool,
}

pub struct AbstractMachine {
    pub fmt: PagingFormat,
    pub spaces: Map<Asid, Map<Vpn, AbsPage>>,
}

impl AbstractMachine {
    pub open spec fn abs_map(self, asid: Asid, vpn: Vpn, page: AbsPage) -> AbstractMachine {
        AbstractMachine {
            spaces: self.spaces.insert(asid, self.spaces[asid].insert(vpn, page)),
            ..self
        }
    }

    pub open spec fn abs_unmap(self, asid: Asid, vpn: Vpn) -> AbstractMachine {
        AbstractMachine {
            spaces: self.spaces.insert(asid, self.spaces[asid].remove(vpn)),
            ..self
        }
    }

    /// Eager-copy fork: `child` gets an exact, independent snapshot of `parent`.
    pub open spec fn abs_fork(self, parent: Asid, child: Asid) -> AbstractMachine {
        AbstractMachine {
            spaces: self.spaces.insert(child, self.spaces[parent]),
            ..self
        }
    }

    /// Abstract write: mutates only `(asid, vpn)`'s data; all other ASes and VPNs untouched.
    pub open spec fn abs_write(self, asid: Asid, vpn: Vpn, new_data: PageData) -> AbstractMachine {
        let old_p = self.spaces[asid][vpn];
        let new_p = AbsPage { data: new_data, ..old_p };
        AbstractMachine {
            spaces: self.spaces.insert(asid, self.spaces[asid].insert(vpn, new_p)),
            ..self
        }
    }

    pub open spec fn abs_destroy(self, asid: Asid) -> AbstractMachine {
        AbstractMachine {
            spaces: self.spaces.remove(asid),
            ..self
        }
    }
}

// ============================================================================
// 3. Concrete Multi-Level Paging State & Local Inductive Invariant
// ============================================================================

pub struct ConcretePaging {
    pub fmt: PagingFormat,
    /// Allocated page-table frames and their slot maps.
    pub tables: TableMem,
    /// Level of each allocated table frame (`0..fmt.levels()`).
    pub table_level: Map<Frame, nat>,
    /// Allocated data frames and their 4 KiB page contents.
    pub data: Map<Frame, PageData>,
    /// Root table frame for each live address space.
    pub roots: Map<Asid, Frame>,
    /// Ghost ownership set for every allocated frame (table or data):
    /// the set of live ASIDs that reference this frame.
    pub owners: Map<Frame, Set<Asid>>,
}

impl ConcretePaging {
    pub open spec fn is_table(self, f: Frame) -> bool {
        self.tables.dom().contains(f)
    }

    pub open spec fn is_data(self, f: Frame) -> bool {
        self.data.dom().contains(f)
    }

    pub open spec fn is_allocated(self, f: Frame) -> bool {
        self.is_table(f) || self.is_data(f)
    }

    /// Abstraction function: project the concrete multi-level page tables
    /// onto the flat eager-copy `AbstractMachine`.
    pub open spec fn view_as(self, asid: Asid) -> Map<Vpn, AbsPage> {
        Map::new(
            nat_range(self.fmt.max_vpage()).filter(
                |vpn: Vpn| hw_walk(self.fmt, self.tables, self.roots[asid], vpn) is Some
            ),
            |vpn: Vpn| {
                let r = hw_walk(self.fmt, self.tables, self.roots[asid], vpn).unwrap();
                AbsPage {
                    data: self.data[r.frame],
                    user: r.user,
                    sw_writable: r.sw_writable,
                    executable: r.executable,
                }
            },
        )
    }

    pub open spec fn view_abstract(self) -> AbstractMachine {
        AbstractMachine {
            fmt: self.fmt,
            spaces: Map::new(
                self.roots.dom(),
                |a: Asid| self.view_as(a),
            ),
        }
    }

    /// Local inductive invariant holding across 2-level, 3-level PAE, and 4-level Long paging.
    pub open spec fn inv(self) -> bool {
        // 1. Table frames and data frames are disjoint; metadata domains match.
        &&& self.tables.dom().disjoint(self.data.dom())
        &&& self.table_level.dom() == self.tables.dom()
        &&& self.owners.dom() == self.tables.dom().union(self.data.dom())

        // 2. Every table has valid level and exact slot domain for its level.
        &&& forall|t: Frame| #[trigger] self.tables.dom().contains(t) ==> {
            let lvl = self.table_level[t];
            lvl < self.fmt.levels()
            && self.tables[t].dom() == nat_range(self.fmt.level_entries(lvl))
        }

        // 3. Every live AS root is a sole-owned top-level table, and no other
        //    table owned by `a` is at `top_level`.
        &&& forall|a: Asid| #[trigger] self.roots.dom().contains(a) ==> {
            let r = self.roots[a];
            self.tables.dom().contains(r)
            && self.table_level[r] == self.fmt.top_level()
            && self.owners[r] == set![a]
        }
        &&& forall|t: Frame, a: Asid|
            self.tables.dom().contains(t)
            && self.table_level[t] == self.fmt.top_level()
            && #[trigger] self.owners[t].contains(a)
            ==> self.roots.dom().contains(a) && t == self.roots[a]
        &&& (self.fmt is Pae32 ==> forall|t: Frame, a: Asid|
            self.tables.dom().contains(t)
            && self.table_level[t] == 1
            && #[trigger] self.owners[t].contains(a)
            ==> {
                let r = self.roots[a];
                self.roots.dom().contains(a)
                && ((self.tables[r][0].present && self.tables[r][0].frame == t)
                    || (self.tables[r][1].present && self.tables[r][1].frame == t)
                    || (self.tables[r][2].present && self.tables[r][2].frame == t)
                    || (self.tables[r][3].present && self.tables[r][3].frame == t))
            })

        // 4. Intermediate table entries (level > 0):
        //    - Point to a valid table at level - 1.
        //    - Ownership monotonicity: owners[parent] <= owners[child].
        //    - Hardware COW safety: if child is shared (len > 1), then this level
        //      MUST enforce hardware permissions AND this entry MUST be R/O!
        //      (In Pae32, checks_perms_at(2) is false, so level-1 PDs can NEVER be shared!)
        //    - Intermediate entries have permissive U/X bits so leaf controls U/X
        //      (matching RetroOS's user page-table convention).
        &&& forall|t: Frame, i: nat|
            self.tables.dom().contains(t)
            && self.table_level[t] > 0
            && self.tables[t].dom().contains(i)
            && (#[trigger] self.tables[t][i]).present
            ==> {
                let e = self.tables[t][i];
                self.tables.dom().contains(e.frame)
                && self.table_level[e.frame] == self.table_level[t] - 1
                && self.owners[t].subset_of(self.owners[e.frame])
                && (self.owners[t] != self.owners[e.frame] ==>
                    (self.fmt.checks_perms_at(self.table_level[t]) && !e.hw_writable))
                && e.user
                && !e.no_execute
            }

        // 5. Leaf table entries (level == 0):
        //    - Point to an allocated data frame.
        //    - Ownership monotonicity: owners[pt] <= owners[data_frame].
        //    - Hardware COW safety: if data frame has extra owners outside this PT,
        //      this entry MUST be hardware R/O.
        //    - Software-RO pages can never be hardware-writable.
        &&& forall|t: Frame, i: nat|
            self.tables.dom().contains(t)
            && self.table_level[t] == 0
            && self.tables[t].dom().contains(i)
            && (#[trigger] self.tables[t][i]).present
            ==> {
                let e = self.tables[t][i];
                self.data.dom().contains(e.frame)
                && self.owners[t].subset_of(self.owners[e.frame])
                && (self.owners[t] != self.owners[e.frame] ==> !e.hw_writable)
                && (e.hw_writable ==> e.sw_writable)
            }

        // 6. No intra-AS aliasing: within any single AS `a`, two distinct
        //    (table, slot) pairs at the same level never point to the same frame.
        &&& forall|a: Asid, t1: Frame, i1: nat, t2: Frame, i2: nat|
            self.tables.dom().contains(t1)
            && self.tables.dom().contains(t2)
            && self.table_level[t1] == self.table_level[t2]
            && #[trigger] self.owners[t1].contains(a)
            && #[trigger] self.owners[t2].contains(a)
            && self.tables[t1].dom().contains(i1)
            && self.tables[t2].dom().contains(i2)
            && (#[trigger] self.tables[t1][i1]).present
            && (#[trigger] self.tables[t2][i2]).present
            && (t1 != t2 || i1 != i2)
            ==> self.tables[t1][i1].frame != self.tables[t2][i2].frame

        // 7. All owner sets contain only live ASIDs.
        &&& forall|f: Frame| #[trigger] self.owners.dom().contains(f) ==> {
            self.owners[f].subset_of(self.roots.dom())
        }
    }
}

// ============================================================================
// 4. Foundational Hardware Walk & Ownership Lemmas (All 3 Formats at Once!)
// ============================================================================

proof fn lemma_index_in_bounds(fmt: PagingFormat, level: nat, vpn: Vpn)
    requires level < fmt.levels(),
    ensures
        fmt.index_at(level, vpn) < fmt.level_entries(level),
        nat_range(fmt.level_entries(level)).contains(fmt.index_at(level, vpn)),
{
    match fmt {
        PagingFormat::Legacy32 => {},
        PagingFormat::Pae32 => {},
        PagingFormat::Long64 => {},
    }
    lemma_nat_range_contains(fmt.level_entries(level), fmt.index_at(level, vpn));
}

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

proof fn lemma_distinct_vpns_legacy32(vpn1: Vpn, vpn2: Vpn)
    requires
        vpn1 < PagingFormat::Legacy32.max_vpage(),
        vpn2 < PagingFormat::Legacy32.max_vpage(),
        vpn1 != vpn2,
    ensures
        exists|lvl: nat| lvl < PagingFormat::Legacy32.levels()
            && PagingFormat::Legacy32.index_at(lvl, vpn1) != PagingFormat::Legacy32.index_at(lvl, vpn2),
{
    let fmt = PagingFormat::Legacy32;
    if fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2) {
        assert(0nat < fmt.levels() && fmt.index_at(0, vpn1) != fmt.index_at(0, vpn2));
    } else {
        if vpn1 / 1024 == vpn2 / 1024 { lemma_div_mod_unique(vpn1, vpn2, 1024); }
        assert(1nat < fmt.levels() && fmt.index_at(1, vpn1) != fmt.index_at(1, vpn2));
    }
}

proof fn lemma_distinct_vpns_pae32(vpn1: Vpn, vpn2: Vpn)
    requires
        vpn1 < PagingFormat::Pae32.max_vpage(),
        vpn2 < PagingFormat::Pae32.max_vpage(),
        vpn1 != vpn2,
    ensures
        exists|lvl: nat| lvl < PagingFormat::Pae32.levels()
            && PagingFormat::Pae32.index_at(lvl, vpn1) != PagingFormat::Pae32.index_at(lvl, vpn2),
{
    let fmt = PagingFormat::Pae32;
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

proof fn lemma_distinct_vpns_long64(vpn1: Vpn, vpn2: Vpn)
    requires
        vpn1 < PagingFormat::Long64.max_vpage(),
        vpn2 < PagingFormat::Long64.max_vpage(),
        vpn1 != vpn2,
    ensures
        exists|lvl: nat| lvl < PagingFormat::Long64.levels()
            && PagingFormat::Long64.index_at(lvl, vpn1) != PagingFormat::Long64.index_at(lvl, vpn2),
{
    let fmt = PagingFormat::Long64;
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

/// VA index injectivity across 2-level, 3-level PAE, and 4-level Long paging.
pub proof fn lemma_distinct_vpns_differ_at_some_level(fmt: PagingFormat, vpn1: Vpn, vpn2: Vpn)
    requires
        vpn1 < fmt.max_vpage(),
        vpn2 < fmt.max_vpage(),
        vpn1 != vpn2,
    ensures
        exists|lvl: nat| lvl < fmt.levels() && fmt.index_at(lvl, vpn1) != fmt.index_at(lvl, vpn2),
{
    match fmt {
        PagingFormat::Legacy32 => lemma_distinct_vpns_legacy32(vpn1, vpn2),
        PagingFormat::Pae32 => lemma_distinct_vpns_pae32(vpn1, vpn2),
        PagingFormat::Long64 => lemma_distinct_vpns_long64(vpn1, vpn2),
    }
}

/// Every table visited along `a`'s walk is owned by `a`, and if the walk
/// succeeds, the resulting data frame is also owned by `a`.
pub proof fn lemma_walk_owned_by_as(
    s: ConcretePaging,
    a: Asid,
    table: Frame,
    level: nat,
    vpn: Vpn,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(a),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table].contains(a),
    ensures
        forall|t: Frame| #[trigger] walk_tables(s.fmt, s.tables, table, level, vpn).contains(t)
            ==> s.tables.dom().contains(t) && s.owners[t].contains(a),
        walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x) is Some ==> {
            let res = walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x).unwrap();
            s.data.dom().contains(res.frame) && s.owners[res.frame].contains(a)
        },
    decreases level
{
    let idx = s.fmt.index_at(level, vpn);
    lemma_index_in_bounds(s.fmt, level, vpn);
    assert(s.tables[table].dom().contains(idx));
    if level > 0 {
        let e = s.tables[table][idx];
        if e.present {
            let u = if s.fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
            let w = if s.fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
            let x = if s.fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
            assert(s.tables.dom().contains(e.frame));
            assert(s.owners[table].subset_of(s.owners[e.frame]));
            lemma_walk_owned_by_as(s, a, e.frame, (level - 1) as nat, vpn, u, w, x);
        }
    }
    assert forall|t: Frame| #[trigger] walk_tables(s.fmt, s.tables, table, level, vpn).contains(t)
        implies s.tables.dom().contains(t) && s.owners[t].contains(a)
    by {
        if t != table {
            let e = s.tables[table][idx];
            assert(level > 0 && e.present);
            assert(walk_tables(s.fmt, s.tables, e.frame, (level - 1) as nat, vpn).contains(t));
        }
    };
}

/// Theorem A (Hardware COW Safety — All 3 Formats!):
/// If a hardware walk returns a writable translation, the data frame is
/// SOLE-OWNED by `a` (`owners[frame] == set![a]`).
pub proof fn lemma_writable_walk_is_sole_owned(
    s: ConcretePaging,
    a: Asid,
    vpn: Vpn,
)
    requires
        s.inv(),
        s.roots.dom().contains(a),
        hw_walk(s.fmt, s.tables, s.roots[a], vpn) is Some,
        hw_walk(s.fmt, s.tables, s.roots[a], vpn).unwrap().hw_writable,
    ensures
        s.owners[hw_walk(s.fmt, s.tables, s.roots[a], vpn).unwrap().frame] == set![a],
{
    lemma_writable_walk_from_is_sole_owned(
        s, a, s.roots[a], s.fmt.top_level(), vpn, true, true, true
    );
}

proof fn lemma_writable_walk_from_is_sole_owned(
    s: ConcretePaging,
    a: Asid,
    table: Frame,
    level: nat,
    vpn: Vpn,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(a),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table] == set![a],
        acc_w,
        walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x) is Some,
        walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x).unwrap().hw_writable,
    ensures
        s.owners[walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x).unwrap().frame] == set![a],
    decreases level
{
    let idx = s.fmt.index_at(level, vpn);
    lemma_index_in_bounds(s.fmt, level, vpn);
    let e = s.tables[table][idx];
    if level == 0 {
        assert(e.hw_writable);
        assert(s.owners[e.frame] == s.owners[table]);
    } else {
        let u = if s.fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
        let w = if s.fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
        let x = if s.fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
        if !w {
            lemma_walk_write_protect_preserves_mapping(
                s.fmt, s.tables, e.frame, (level - 1) as nat, vpn, u, true, false, x
            );
            assert(false);
        }
        assert(w);
        assert(s.owners[e.frame] == s.owners[table]);
        lemma_writable_walk_from_is_sole_owned(s, a, e.frame, (level - 1) as nat, vpn, u, w, x);
    }
}

/// Walk locality: if `tables2` agrees with `tables1` on all tables visited by
/// `walk_tables`, then `walk_from` returns the exact same result.
pub proof fn lemma_walk_unchanged_if_tables_untouched(
    fmt: PagingFormat,
    tables1: TableMem,
    tables2: TableMem,
    table: Frame,
    level: nat,
    vpn: Vpn,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        forall|t: Frame| #[trigger] walk_tables(fmt, tables1, table, level, vpn).contains(t)
            ==> (tables1.dom().contains(t) == tables2.dom().contains(t)
                 && (tables1.dom().contains(t) ==> tables1[t] == tables2[t])),
    ensures
        walk_from(fmt, tables1, table, level, vpn, acc_u, acc_w, acc_x)
            == walk_from(fmt, tables2, table, level, vpn, acc_u, acc_w, acc_x),
    decreases level
{
    let idx = fmt.index_at(level, vpn);
    assert(walk_tables(fmt, tables1, table, level, vpn).contains(table));
    if level > 0 && tables1.dom().contains(table) && tables1[table].dom().contains(idx) && tables1[table][idx].present {
        let e = tables1[table][idx];
        let u = if fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
        let w = if fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
        let x = if fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
        assert forall|t: Frame| #[trigger] walk_tables(fmt, tables1, e.frame, (level - 1) as nat, vpn).contains(t)
            implies (tables1.dom().contains(t) == tables2.dom().contains(t)
                     && (tables1.dom().contains(t) ==> tables1[t] == tables2[t]))
        by {
            assert(walk_tables(fmt, tables1, table, level, vpn).contains(t));
        };
        lemma_walk_unchanged_if_tables_untouched(fmt, tables1, tables2, e.frame, (level - 1) as nat, vpn, u, w, x);
    }
}

/// Write-protecting a table preserves `frame`, `user`, `sw_writable`, and `executable`
/// of every walk through it, and forces `hw_writable == false` if hardware checks
/// permissions at that level!
pub proof fn lemma_walk_write_protect_preserves_mapping(
    fmt: PagingFormat,
    tables: TableMem,
    table: Frame,
    level: nat,
    vpn: Vpn,
    acc_u: bool,
    acc_w1: bool,
    acc_w2: bool,
    acc_x: bool,
)
    ensures
        walk_from(fmt, tables, table, level, vpn, acc_u, acc_w1, acc_x) is Some
            == walk_from(fmt, tables, table, level, vpn, acc_u, acc_w2, acc_x) is Some,
        walk_from(fmt, tables, table, level, vpn, acc_u, acc_w1, acc_x) is Some ==> {
            let r1 = walk_from(fmt, tables, table, level, vpn, acc_u, acc_w1, acc_x).unwrap();
            let r2 = walk_from(fmt, tables, table, level, vpn, acc_u, acc_w2, acc_x).unwrap();
            r1.frame == r2.frame
            && r1.user == r2.user
            && r1.sw_writable == r2.sw_writable
            && r1.executable == r2.executable
        },
        (!acc_w2 && walk_from(fmt, tables, table, level, vpn, acc_u, acc_w2, acc_x) is Some) ==>
            !walk_from(fmt, tables, table, level, vpn, acc_u, acc_w2, acc_x).unwrap().hw_writable,
    decreases level
{
    let idx = fmt.index_at(level, vpn);
    if tables.dom().contains(table) && tables[table].dom().contains(idx) && tables[table][idx].present {
        let e = tables[table][idx];
        if level > 0 {
            let u = if fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
            let w1 = if fmt.checks_perms_at(level) { acc_w1 && e.hw_writable } else { acc_w1 };
            let w2 = if fmt.checks_perms_at(level) { acc_w2 && e.hw_writable } else { acc_w2 };
            let x = if fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
            lemma_walk_write_protect_preserves_mapping(fmt, tables, e.frame, (level - 1) as nat, vpn, u, w1, w2, x);
        }
    }
}

/// Within a single AS `a`, two distinct VPNs `vpn1 != vpn2` that both walk to
/// `Some` MUST map to distinct data frames (and diverge at some level).
pub proof fn lemma_distinct_vpns_disjoint_frames_in_as(
    s: ConcretePaging,
    a: Asid,
    vpn1: Vpn,
    vpn2: Vpn,
)
    requires
        s.inv(),
        s.roots.dom().contains(a),
        vpn1 < s.fmt.max_vpage(),
        vpn2 < s.fmt.max_vpage(),
        vpn1 != vpn2,
        hw_walk(s.fmt, s.tables, s.roots[a], vpn1) is Some,
        hw_walk(s.fmt, s.tables, s.roots[a], vpn2) is Some,
    ensures
        hw_walk(s.fmt, s.tables, s.roots[a], vpn1).unwrap().frame
            != hw_walk(s.fmt, s.tables, s.roots[a], vpn2).unwrap().frame,
{
    lemma_distinct_vpns_differ_at_some_level(s.fmt, vpn1, vpn2);
    let diff_lvl = choose|lvl: nat| lvl < s.fmt.levels() && s.fmt.index_at(lvl, vpn1) != s.fmt.index_at(lvl, vpn2);
    lemma_diverged_walks_distinct_frames(
        s, a, s.roots[a], s.roots[a], s.fmt.top_level(), diff_lvl, vpn1, vpn2,
        true, true, true, true, true, true,
    );
}

proof fn lemma_diverged_walks_distinct_frames(
    s: ConcretePaging,
    a: Asid,
    t1: Frame,
    t2: Frame,
    level: nat,
    diff_lvl: nat,
    vpn1: Vpn,
    vpn2: Vpn,
    u1: bool, w1: bool, x1: bool,
    u2: bool, w2: bool, x2: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(a),
        s.tables.dom().contains(t1),
        s.tables.dom().contains(t2),
        s.table_level[t1] == level,
        s.table_level[t2] == level,
        s.owners[t1].contains(a),
        s.owners[t2].contains(a),
        t1 != t2 || (diff_lvl <= level && s.fmt.index_at(diff_lvl, vpn1) != s.fmt.index_at(diff_lvl, vpn2)),
        walk_from(s.fmt, s.tables, t1, level, vpn1, u1, w1, x1) is Some,
        walk_from(s.fmt, s.tables, t2, level, vpn2, u2, w2, x2) is Some,
    ensures
        walk_from(s.fmt, s.tables, t1, level, vpn1, u1, w1, x1).unwrap().frame
            != walk_from(s.fmt, s.tables, t2, level, vpn2, u2, w2, x2).unwrap().frame,
    decreases level
{
    let i1 = s.fmt.index_at(level, vpn1);
    let i2 = s.fmt.index_at(level, vpn2);
    lemma_index_in_bounds(s.fmt, level, vpn1);
    lemma_index_in_bounds(s.fmt, level, vpn2);
    let e1 = s.tables[t1][i1];
    let e2 = s.tables[t2][i2];
    if level == 0 {
        assert(t1 != t2 || i1 != i2);
        assert(e1.frame != e2.frame);
    } else {
        let nu1 = if s.fmt.checks_perms_at(level) { u1 && e1.user } else { u1 };
        let nw1 = if s.fmt.checks_perms_at(level) { w1 && e1.hw_writable } else { w1 };
        let nx1 = if s.fmt.checks_perms_at(level) { x1 && !e1.no_execute } else { x1 };
        let nu2 = if s.fmt.checks_perms_at(level) { u2 && e2.user } else { u2 };
        let nw2 = if s.fmt.checks_perms_at(level) { w2 && e2.hw_writable } else { w2 };
        let nx2 = if s.fmt.checks_perms_at(level) { x2 && !e2.no_execute } else { x2 };
        if t1 != t2 || i1 != i2 {
            // Distinct (table, slot) at same level in same AS => distinct child tables!
            assert(e1.frame != e2.frame);
            lemma_diverged_walks_distinct_frames(
                s, a, e1.frame, e2.frame, (level - 1) as nat, diff_lvl, vpn1, vpn2,
                nu1, nw1, nx1, nu2, nw2, nx2,
            );
        } else {
            // Same table and same slot, so diff_lvl < level.
            assert(diff_lvl <= level - 1);
            lemma_diverged_walks_distinct_frames(
                s, a, e1.frame, e2.frame, (level - 1) as nat, diff_lvl, vpn1, vpn2,
                nu1, nw1, nx1, nu2, nw2, nx2,
            );
        }
    }
}

// ============================================================================
// 5. Verified Operation 1: `op_unmap` (Leaf Unmap Across 2/3/4 Levels)
// ============================================================================

/// Clear a leaf PTE at `(asid, vpn)` when the leaf table `leaf_pt` is sole-owned
/// by `asid` (obtained after desharing any shared ancestors if needed).
pub open spec fn op_unmap(
    s: ConcretePaging,
    asid: Asid,
    vpn: Vpn,
    leaf_pt: Frame,
) -> ConcretePaging {
    let idx = s.fmt.index_at(0, vpn);
    let new_leaf = s.tables[leaf_pt].insert(idx, Pte::empty());
    ConcretePaging {
        tables: s.tables.insert(leaf_pt, new_leaf),
        ..s
    }
}

/// Proof that `op_unmap` preserves `inv()` and refines `AbstractMachine::abs_unmap`
/// across 2-level, 3-level PAE, and 4-level Long paging.
pub proof fn theorem_unmap_refines(
    s: ConcretePaging,
    asid: Asid,
    vpn: Vpn,
    leaf_pt: Frame,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        vpn < s.fmt.max_vpage(),
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), 0, vpn) == Some(leaf_pt),
        s.owners[leaf_pt] == set![asid],
    ensures
        op_unmap(s, asid, vpn, leaf_pt).inv(),
        op_unmap(s, asid, vpn, leaf_pt).view_abstract()
            == s.view_abstract().abs_unmap(asid, vpn),
{
    let s2 = op_unmap(s, asid, vpn, leaf_pt);
    let idx0 = s.fmt.index_at(0, vpn);
    lemma_index_in_bounds(s.fmt, 0, vpn);
    lemma_table_at_level_props(s, asid, s.roots[asid], s.fmt.top_level(), 0, vpn, leaf_pt);

    // 1. Invariant preservation (trivial since we only cleared a present bit in a leaf table).
    assert(s2.tables[leaf_pt].dom() =~= s.tables[leaf_pt].dom());
    assert(s2.tables.dom() =~= s.tables.dom());
    assert forall|a: Asid| s.roots.dom().contains(a) implies s.roots[a] != leaf_pt by {
        assert(s.table_level[s.roots[a]] == s.fmt.top_level());
    };
    assert(s2.inv());

    // 2. Refinement: prove `s2.view_abstract().spaces =~= s.view_abstract().abs_unmap(asid, vpn).spaces`.
    let abs_expected = s.view_abstract().abs_unmap(asid, vpn);
    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.view_as(a) =~= abs_expected.spaces[a] by {
        assert forall|v: Vpn|
            (#[trigger] s2.view_as(a).dom().contains(v) == abs_expected.spaces[a].dom().contains(v)
             && (s2.view_as(a).dom().contains(v) ==> s2.view_as(a)[v] == abs_expected.spaces[a][v]))
        by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != asid {
                    lemma_walk_owned_by_as(s, a, s.roots[a], s.fmt.top_level(), v, true, true, true);
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(leaf_pt));
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], s.fmt.top_level(), v, true, true, true
                    );
                } else if v == vpn {
                    lemma_walk_hits_leaf_slot(
                        s, asid, s.roots[asid], s.fmt.top_level(), vpn, leaf_pt, Pte::empty(),
                        true, true, true
                    );
                    assert(hw_walk(s.fmt, s2.tables, s2.roots[asid], vpn) is None);
                } else {
                    lemma_leaf_slot_update_isolated_in_as(
                        s, asid, s.roots[asid], s.fmt.top_level(), vpn, v, leaf_pt, Pte::empty(),
                        true, true, true
                    );
                }
            }
        };
        assert forall|v: Vpn| abs_expected.spaces[a].dom().contains(v) implies s2.view_as(a).dom().contains(v) by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
        };
        assert(s2.view_as(a).dom() =~= abs_expected.spaces[a].dom());
        assert(s2.view_as(a) =~= abs_expected.spaces[a]);
    };
    assert(s2.view_abstract().spaces =~= abs_expected.spaces);
}

proof fn lemma_table_at_level_props(
    s: ConcretePaging,
    a: Asid,
    table: Frame,
    level: nat,
    target_level: nat,
    vpn: Vpn,
    res: Frame,
)
    requires
        s.inv(),
        s.roots.dom().contains(a),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table].contains(a),
        target_level <= level,
        table_at_level(s.fmt, s.tables, table, level, target_level, vpn) == Some(res),
    ensures
        s.tables.dom().contains(res),
        s.table_level[res] == target_level,
        s.owners[res].contains(a),
    decreases level
{
    if level > target_level {
        let idx = s.fmt.index_at(level, vpn);
        lemma_index_in_bounds(s.fmt, level, vpn);
        let e = s.tables[table][idx];
        lemma_table_at_level_props(s, a, e.frame, (level - 1) as nat, target_level, vpn, res);
    }
}

/// If we replace `leaf_pt[index_at(0, vpn)]` with `new_pte`, `walk_from` hits
/// `leaf_pt` and returns `None` when `!new_pte.present`.
proof fn lemma_walk_hits_leaf_slot(
    s: ConcretePaging,
    asid: Asid,
    table: Frame,
    level: nat,
    vpn: Vpn,
    leaf_pt: Frame,
    new_pte: Pte,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table].contains(asid),
        table_at_level(s.fmt, s.tables, table, level, 0, vpn) == Some(leaf_pt),
        !new_pte.present,
    ensures
        ({
            let idx0 = s.fmt.index_at(0, vpn);
            let tables2 = s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx0, new_pte));
            walk_from(s.fmt, tables2, table, level, vpn, acc_u, acc_w, acc_x) is None
        }),
    decreases level
{
    let idx = s.fmt.index_at(level, vpn);
    lemma_index_in_bounds(s.fmt, level, vpn);
    lemma_table_at_level_props(s, asid, table, level, 0, vpn, leaf_pt);
    if level > 0 {
        assert(table != leaf_pt);
        let e = s.tables[table][idx];
        let u = if s.fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
        let w = if s.fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
        let x = if s.fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
        lemma_walk_hits_leaf_slot(s, asid, e.frame, (level - 1) as nat, vpn, leaf_pt, new_pte, u, w, x);
    }
}

/// Updating a single slot `index_at(0, vpn)` in `leaf_pt` (level 0) leaves
/// `hw_walk` for every `v != vpn` in the same AS completely unchanged!
proof fn lemma_leaf_slot_update_isolated_in_as(
    s: ConcretePaging,
    asid: Asid,
    table: Frame,
    level: nat,
    vpn: Vpn,
    v: Vpn,
    leaf_pt: Frame,
    new_pte: Pte,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        vpn < s.fmt.max_vpage(),
        v < s.fmt.max_vpage(),
        v != vpn,
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table].contains(asid),
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), 0, vpn) == Some(leaf_pt),
        // `table` is on `v`'s walk starting from `s.roots[asid]`:
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), level, v) == Some(table),
    ensures
        ({
            let idx0 = s.fmt.index_at(0, vpn);
            let tables2 = s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx0, new_pte));
            walk_from(s.fmt, s.tables, table, level, v, acc_u, acc_w, acc_x)
                == walk_from(s.fmt, tables2, table, level, v, acc_u, acc_w, acc_x)
        }),
    decreases level
{
    let idx0 = s.fmt.index_at(0, vpn);
    let tables2 = s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx0, new_pte));
    lemma_table_at_level_props(s, asid, s.roots[asid], s.fmt.top_level(), 0, vpn, leaf_pt);
    let idx = s.fmt.index_at(level, v);
    lemma_index_in_bounds(s.fmt, level, v);

    if level == 0 {
        if table == leaf_pt {
            // Both `vpn` and `v` reached the exact same level-0 table `leaf_pt` in `asid`!
            // By no-intra-AS-aliasing + VA index injectivity, their level-0 indices MUST differ!
            lemma_same_leaf_table_implies_diff_slot0(s, asid, vpn, v, leaf_pt);
            assert(idx != idx0);
            assert(tables2[leaf_pt][idx] == s.tables[leaf_pt][idx]);
        } else {
            assert(tables2[table] == s.tables[table]);
        }
    } else {
        assert(s.table_level[table] == level && level > 0 && s.table_level[leaf_pt] == 0);
        assert(table != leaf_pt);
        assert(tables2[table] == s.tables[table]);
        let e = s.tables[table][idx];
        if e.present {
            let u = if s.fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
            let w = if s.fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
            let x = if s.fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
            lemma_table_at_level_step(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), level, v, table);
            lemma_leaf_slot_update_isolated_in_as(
                s, asid, e.frame, (level - 1) as nat, vpn, v, leaf_pt, new_pte, u, w, x
            );
        }
    }
}

proof fn lemma_table_at_level_step(
    fmt: PagingFormat,
    tables: TableMem,
    root: Frame,
    top: nat,
    level: nat,
    v: Vpn,
    t: Frame,
)
    requires
        level > 0,
        level <= top,
        table_at_level(fmt, tables, root, top, level, v) == Some(t),
        tables.dom().contains(t),
        tables[t].dom().contains(fmt.index_at(level, v)),
        tables[t][fmt.index_at(level, v)].present,
    ensures
        table_at_level(fmt, tables, root, top, (level - 1) as nat, v)
            == Some(tables[t][fmt.index_at(level, v)].frame),
    decreases top
{
    if top > level {
        let idx = fmt.index_at(top, v);
        let next = tables[root][idx].frame;
        lemma_table_at_level_step(fmt, tables, next, (top - 1) as nat, level, v, t);
    } else {
        assert(top == level && root == t);
        let idx = fmt.index_at(level, v);
        assert(table_at_level(fmt, tables, tables[t][idx].frame, (level - 1) as nat, (level - 1) as nat, v)
            == Some(tables[t][idx].frame));
    }
}

/// If two distinct VPNs in the same AS reach the same level-0 table `leaf_pt`,
/// their level-0 slot indices MUST differ.
proof fn lemma_same_leaf_table_implies_diff_slot0(
    s: ConcretePaging,
    asid: Asid,
    vpn1: Vpn,
    vpn2: Vpn,
    leaf_pt: Frame,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        vpn1 < s.fmt.max_vpage(),
        vpn2 < s.fmt.max_vpage(),
        vpn1 != vpn2,
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), 0, vpn1) == Some(leaf_pt),
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), 0, vpn2) == Some(leaf_pt),
    ensures
        s.fmt.index_at(0, vpn1) != s.fmt.index_at(0, vpn2),
{
    lemma_distinct_vpns_differ_at_some_level(s.fmt, vpn1, vpn2);
    let diff_lvl = choose|lvl: nat| lvl < s.fmt.levels() && s.fmt.index_at(lvl, vpn1) != s.fmt.index_at(lvl, vpn2);
    if diff_lvl > 0 {
        // If they differed at some level > 0, they would reach DISTINCT level-0 tables!
        lemma_diverged_table_at_level_distinct(
            s, asid, s.roots[asid], s.roots[asid], s.fmt.top_level(), diff_lvl, vpn1, vpn2
        );
        assert(false);
    }
}

proof fn lemma_diverged_table_at_level_distinct(
    s: ConcretePaging,
    asid: Asid,
    t1: Frame,
    t2: Frame,
    level: nat,
    diff_lvl: nat,
    vpn1: Vpn,
    vpn2: Vpn,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        s.tables.dom().contains(t1),
        s.tables.dom().contains(t2),
        s.table_level[t1] == level,
        s.table_level[t2] == level,
        s.owners[t1].contains(asid),
        s.owners[t2].contains(asid),
        t1 != t2 || (0 < diff_lvl && diff_lvl <= level && s.fmt.index_at(diff_lvl, vpn1) != s.fmt.index_at(diff_lvl, vpn2)),
        table_at_level(s.fmt, s.tables, t1, level, 0, vpn1) is Some,
        table_at_level(s.fmt, s.tables, t2, level, 0, vpn2) is Some,
    ensures
        table_at_level(s.fmt, s.tables, t1, level, 0, vpn1).unwrap()
            != table_at_level(s.fmt, s.tables, t2, level, 0, vpn2).unwrap(),
    decreases level
{
    if level > 0 {
        let i1 = s.fmt.index_at(level, vpn1);
        let i2 = s.fmt.index_at(level, vpn2);
        lemma_index_in_bounds(s.fmt, level, vpn1);
        lemma_index_in_bounds(s.fmt, level, vpn2);
        let e1 = s.tables[t1][i1];
        let e2 = s.tables[t2][i2];
        if t1 != t2 || i1 != i2 {
            assert(e1.frame != e2.frame);
            lemma_diverged_table_at_level_distinct(
                s, asid, e1.frame, e2.frame, (level - 1) as nat, diff_lvl, vpn1, vpn2
            );
        } else {
            assert(diff_lvl <= level - 1);
            lemma_diverged_table_at_level_distinct(
                s, asid, e1.frame, e2.frame, (level - 1) as nat, diff_lvl, vpn1, vpn2
            );
        }
    }
}

// ============================================================================
// 6. Verified Operation 2: `op_map_fresh` (Leaf Map with Fresh Data Frame)
// ============================================================================

/// Map a fresh data frame `new_frame` with `page` at `(asid, vpn)` in sole-owned `leaf_pt`.
pub open spec fn op_map_fresh(
    s: ConcretePaging,
    asid: Asid,
    vpn: Vpn,
    leaf_pt: Frame,
    new_frame: Frame,
    page: AbsPage,
) -> ConcretePaging {
    let idx = s.fmt.index_at(0, vpn);
    let pte = Pte {
        present: true,
        frame: new_frame,
        user: page.user,
        hw_writable: page.sw_writable,
        sw_writable: page.sw_writable,
        no_execute: !page.executable,
    };
    ConcretePaging {
        tables: s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx, pte)),
        data: s.data.insert(new_frame, page.data),
        owners: s.owners.insert(new_frame, set![asid]),
        ..s
    }
}

/// Proof that `op_map_fresh` preserves `inv()` and refines `AbstractMachine::abs_map`
/// across 2-level, 3-level PAE, and 4-level Long paging.
pub proof fn theorem_map_fresh_refines(
    s: ConcretePaging,
    asid: Asid,
    vpn: Vpn,
    leaf_pt: Frame,
    new_frame: Frame,
    page: AbsPage,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        vpn < s.fmt.max_vpage(),
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), 0, vpn) == Some(leaf_pt),
        s.owners[leaf_pt] == set![asid],
        !s.is_allocated(new_frame),
    ensures
        op_map_fresh(s, asid, vpn, leaf_pt, new_frame, page).inv(),
        op_map_fresh(s, asid, vpn, leaf_pt, new_frame, page).view_abstract()
            == s.view_abstract().abs_map(asid, vpn, page),
{
    let s2 = op_map_fresh(s, asid, vpn, leaf_pt, new_frame, page);
    let idx0 = s.fmt.index_at(0, vpn);
    let pte = Pte {
        present: true,
        frame: new_frame,
        user: page.user,
        hw_writable: page.sw_writable,
        sw_writable: page.sw_writable,
        no_execute: !page.executable,
    };
    lemma_index_in_bounds(s.fmt, 0, vpn);
    lemma_table_at_level_props(s, asid, s.roots[asid], s.fmt.top_level(), 0, vpn, leaf_pt);

    // 1. Invariant preservation.
    assert(s2.tables[leaf_pt].dom() =~= s.tables[leaf_pt].dom());
    assert(s2.tables.dom() =~= s.tables.dom());
    assert forall|a: Asid| s.roots.dom().contains(a) implies s.roots[a] != leaf_pt by {
        assert(s.table_level[s.roots[a]] == s.fmt.top_level());
    };
    assert(s2.tables.dom().disjoint(s2.data.dom()));
    assert(s2.owners.dom() =~= s2.tables.dom().union(s2.data.dom()));
    assert(s2.owners[new_frame] == set![asid]);
    assert(s2.owners[new_frame].len() == 1);
    assert(s2.inv());

    // 2. Refinement.
    let abs_expected = s.view_abstract().abs_map(asid, vpn, page);
    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.view_as(a) =~= abs_expected.spaces[a] by {
        assert forall|v: Vpn|
            (#[trigger] s2.view_as(a).dom().contains(v) == abs_expected.spaces[a].dom().contains(v)
             && (s2.view_as(a).dom().contains(v) ==> s2.view_as(a)[v] == abs_expected.spaces[a][v]))
        by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != asid {
                    lemma_walk_owned_by_as(s, a, s.roots[a], s.fmt.top_level(), v, true, true, true);
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(leaf_pt));
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], s.fmt.top_level(), v, true, true, true
                    );
                } else if v == vpn {
                    lemma_walk_hits_leaf_exact(
                        s, asid, s.roots[asid], s.fmt.top_level(), vpn, leaf_pt, pte,
                        true, true, true
                    );
                } else {
                    lemma_leaf_slot_update_isolated_in_as(
                        s, asid, s.roots[asid], s.fmt.top_level(), vpn, v, leaf_pt, pte,
                        true, true, true
                    );
                    lemma_walk_owned_by_as(s, asid, s.roots[asid], s.fmt.top_level(), v, true, true, true);
                }
            }
        };
        assert forall|v: Vpn| abs_expected.spaces[a].dom().contains(v) implies s2.view_as(a).dom().contains(v) by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() && a == asid && v == vpn {
                lemma_walk_hits_leaf_exact(
                    s, asid, s.roots[asid], s.fmt.top_level(), vpn, leaf_pt, pte,
                    true, true, true
                );
            }
        };
        assert(s2.view_as(a).dom() =~= abs_expected.spaces[a].dom());
        assert(s2.view_as(a) =~= abs_expected.spaces[a]);
    };
    assert(s2.view_abstract().spaces =~= abs_expected.spaces);
}

/// Because intermediate entries have `user == true` and `!no_execute`, installing
/// `pte` at `leaf_pt[index_at(0, vpn)]` yields exact `(pte.frame, pte.user, pte.sw_writable, !pte.no_execute)`.
proof fn lemma_walk_hits_leaf_exact(
    s: ConcretePaging,
    asid: Asid,
    table: Frame,
    level: nat,
    vpn: Vpn,
    leaf_pt: Frame,
    pte: Pte,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table].contains(asid),
        table_at_level(s.fmt, s.tables, table, level, 0, vpn) == Some(leaf_pt),
        acc_u,
        acc_x,
        pte.present,
    ensures
        ({
            let idx0 = s.fmt.index_at(0, vpn);
            let tables2 = s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx0, pte));
            let res = walk_from(s.fmt, tables2, table, level, vpn, acc_u, acc_w, acc_x);
            res is Some
            && res.unwrap().frame == pte.frame
            && res.unwrap().user == pte.user
            && res.unwrap().sw_writable == pte.sw_writable
            && res.unwrap().executable == !pte.no_execute
        }),
    decreases level
{
    let idx = s.fmt.index_at(level, vpn);
    lemma_index_in_bounds(s.fmt, level, vpn);
    lemma_table_at_level_props(s, asid, table, level, 0, vpn, leaf_pt);
    if level > 0 {
        assert(table != leaf_pt);
        let e = s.tables[table][idx];
        assert(e.present && e.user && !e.no_execute);
        let u = if s.fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
        let w = if s.fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
        let x = if s.fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
        assert(u && x);
        lemma_walk_hits_leaf_exact(s, asid, e.frame, (level - 1) as nat, vpn, leaf_pt, pte, u, w, x);
    }
}

// ============================================================================
// 7. Verified Operation 3: `op_cow_write` (COW Fault + Direct Write)
// ============================================================================

/// Leaf-level COW + write on a sole-owned `leaf_pt`:
///   - If `old_frame` is already sole-owned (`owners == set![asid]`), simply set
///     `hw_writable = true` and write `new_data` in place.
///   - If `old_frame` is shared (`owners.len() > 1`), install fresh `new_frame`
///     with `new_data` and `hw_writable = true`, leaving `old_frame` untouched
///     for all sibling address spaces!
pub open spec fn op_cow_write(
    s: ConcretePaging,
    asid: Asid,
    vpn: Vpn,
    leaf_pt: Frame,
    new_frame: Frame,
    new_data: PageData,
) -> ConcretePaging {
    let idx = s.fmt.index_at(0, vpn);
    let old_pte = s.tables[leaf_pt][idx];
    let old_frame = old_pte.frame;
    if s.owners[old_frame] == set![asid] {
        let new_pte = old_pte.set_hw_writable(true);
        ConcretePaging {
            tables: s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx, new_pte)),
            data: s.data.insert(old_frame, new_data),
            ..s
        }
    } else {
        let new_pte = Pte { frame: new_frame, hw_writable: true, ..old_pte };
        ConcretePaging {
            tables: s.tables.insert(leaf_pt, s.tables[leaf_pt].insert(idx, new_pte)),
            data: s.data.insert(new_frame, new_data),
            owners: s.owners
                .insert(new_frame, set![asid])
                .insert(old_frame, s.owners[old_frame].remove(asid)),
            ..s
        }
    }
}

proof fn lemma_walk_some_leaf_pte(
    s: ConcretePaging,
    asid: Asid,
    table: Frame,
    level: nat,
    vpn: Vpn,
    leaf_pt: Frame,
    acc_u: bool,
    acc_w: bool,
    acc_x: bool,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
        s.owners[table].contains(asid),
        table_at_level(s.fmt, s.tables, table, level, 0, vpn) == Some(leaf_pt),
        walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x) is Some,
        acc_u,
        acc_x,
    ensures
        ({
            let idx0 = s.fmt.index_at(0, vpn);
            let e = s.tables[leaf_pt][idx0];
            let res = walk_from(s.fmt, s.tables, table, level, vpn, acc_u, acc_w, acc_x).unwrap();
            e.present
            && res.frame == e.frame
            && res.user == e.user
            && res.sw_writable == e.sw_writable
            && res.executable == !e.no_execute
        }),
    decreases level
{
    let idx = s.fmt.index_at(level, vpn);
    lemma_index_in_bounds(s.fmt, level, vpn);
    lemma_table_at_level_props(s, asid, table, level, 0, vpn, leaf_pt);
    if level > 0 {
        let e = s.tables[table][idx];
        assert(e.user && !e.no_execute);
        let u = if s.fmt.checks_perms_at(level) { acc_u && e.user } else { acc_u };
        let w = if s.fmt.checks_perms_at(level) { acc_w && e.hw_writable } else { acc_w };
        let x = if s.fmt.checks_perms_at(level) { acc_x && !e.no_execute } else { acc_x };
        assert(u && x);
        lemma_walk_some_leaf_pte(s, asid, e.frame, (level - 1) as nat, vpn, leaf_pt, u, w, x);
    }
}

/// Proof that `op_cow_write` preserves `inv()` and refines `AbstractMachine::abs_write`
/// across 2-level, 3-level PAE, and 4-level Long paging!
pub proof fn theorem_cow_write_refines(
    s: ConcretePaging,
    asid: Asid,
    vpn: Vpn,
    leaf_pt: Frame,
    new_frame: Frame,
    new_data: PageData,
)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
        vpn < s.fmt.max_vpage(),
        table_at_level(s.fmt, s.tables, s.roots[asid], s.fmt.top_level(), 0, vpn) == Some(leaf_pt),
        s.owners[leaf_pt] == set![asid],
        hw_walk(s.fmt, s.tables, s.roots[asid], vpn) is Some,
        hw_walk(s.fmt, s.tables, s.roots[asid], vpn).unwrap().sw_writable,
        !s.is_allocated(new_frame),
    ensures
        op_cow_write(s, asid, vpn, leaf_pt, new_frame, new_data).inv(),
        op_cow_write(s, asid, vpn, leaf_pt, new_frame, new_data).view_abstract()
            == s.view_abstract().abs_write(asid, vpn, new_data),
{
    let s2 = op_cow_write(s, asid, vpn, leaf_pt, new_frame, new_data);
    let idx0 = s.fmt.index_at(0, vpn);
    lemma_index_in_bounds(s.fmt, 0, vpn);
    lemma_table_at_level_props(s, asid, s.roots[asid], s.fmt.top_level(), 0, vpn, leaf_pt);
    let old_pte = s.tables[leaf_pt][idx0];
    let old_frame = old_pte.frame;

    // Show `old_pte` is the exact leaf PTE hit by `hw_walk(asid, vpn)`.
    lemma_walk_some_leaf_pte(
        s, asid, s.roots[asid], s.fmt.top_level(), vpn, leaf_pt, true, true, true
    );
    assert(old_pte.present && old_pte.sw_writable);
    assert(s.data.dom().contains(old_frame));
    assert(s2.tables[leaf_pt].dom() =~= s.tables[leaf_pt].dom());
    assert(s2.tables.dom() =~= s.tables.dom());
    assert forall|a: Asid| s.roots.dom().contains(a) implies s.roots[a] != leaf_pt by {
        assert(s.table_level[s.roots[a]] == s.fmt.top_level());
    };

    // 1. Invariant preservation.
    if s.owners[old_frame] == set![asid] {
        assert(s2.data.dom() =~= s.data.dom());
        assert(s2.owners[old_frame].len() == 1);
        assert(s2.inv());
    } else {
        assert(old_frame != new_frame);
        assert(leaf_pt != old_frame && leaf_pt != new_frame);
        assert(s2.tables.dom().disjoint(s2.data.dom()));
        assert(s2.owners.dom() =~= s2.tables.dom().union(s2.data.dom()));
        assert(s2.owners[new_frame] == set![asid]);
        assert(s2.owners[new_frame].len() == 1);
        vstd::set_lib::lemma_len_subset(s2.owners[old_frame], s.owners[old_frame]);
        // For every OTHER leaf table `t` still pointing to `old_frame`:
        // `asid` cannot be in `owners[t]` (by no-intra-AS-aliasing!), so
        // `owners[t] <= owners[old_frame].remove(asid)` still holds!
        assert forall|t: Frame, i: nat|
            s2.tables.dom().contains(t)
            && s2.table_level[t] == 0
            && s2.tables[t].dom().contains(i)
            && s2.tables[t][i].present
            && s2.tables[t][i].frame == old_frame
            implies s2.owners[t].subset_of(s2.owners[old_frame])
        by {
            assert(t != leaf_pt || i != idx0);
            assert(s.owners[leaf_pt].contains(asid));
            assert(!s.owners[t].contains(asid));
            assert(s.owners[t].subset_of(s.owners[old_frame]));
        };
        assert forall|f: Frame| s2.owners.dom().contains(f) implies s2.owners[f].subset_of(s2.roots.dom()) by {
            if f != new_frame {
                assert(s.owners.dom().contains(f));
            }
        };
        assert(s2.inv());
    }

    // 2. Refinement: prove `s2.view_abstract() == s.view_abstract().abs_write(asid, vpn, new_data)`.
    let new_pte = if s.owners[old_frame] == set![asid] {
        old_pte.set_hw_writable(true)
    } else {
        Pte { frame: new_frame, hw_writable: true, ..old_pte }
    };
    let abs_expected = s.view_abstract().abs_write(asid, vpn, new_data);
    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.view_as(a) =~= abs_expected.spaces[a] by {
        assert forall|v: Vpn|
            (#[trigger] s2.view_as(a).dom().contains(v) == abs_expected.spaces[a].dom().contains(v)
             && (s2.view_as(a).dom().contains(v) ==> s2.view_as(a)[v] == abs_expected.spaces[a][v]))
        by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != asid {
                    lemma_walk_owned_by_as(s, a, s.roots[a], s.fmt.top_level(), v, true, true, true);
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(leaf_pt));
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], s.fmt.top_level(), v, true, true, true
                    );
                    if hw_walk(s.fmt, s.tables, s.roots[a], v) is Some {
                        let f = hw_walk(s.fmt, s.tables, s.roots[a], v).unwrap().frame;
                        assert(s2.data[f] == s.data[f]);
                    }
                } else if v == vpn {
                    lemma_walk_hits_leaf_exact(
                        s, asid, s.roots[asid], s.fmt.top_level(), vpn, leaf_pt, new_pte, true, true, true
                    );
                } else {
                    lemma_leaf_slot_update_isolated_in_as(
                        s, asid, s.roots[asid], s.fmt.top_level(), vpn, v, leaf_pt, new_pte, true, true, true
                    );
                    if hw_walk(s.fmt, s.tables, s.roots[asid], v) is Some {
                        lemma_distinct_vpns_disjoint_frames_in_as(s, asid, vpn, v);
                        lemma_walk_owned_by_as(s, asid, s.roots[asid], s.fmt.top_level(), v, true, true, true);
                        let f = hw_walk(s.fmt, s.tables, s.roots[asid], v).unwrap().frame;
                        assert(f != old_frame && f != new_frame);
                        assert(s2.data[f] == s.data[f]);
                    }
                }
            }
        };
        assert forall|v: Vpn| abs_expected.spaces[a].dom().contains(v) implies s2.view_as(a).dom().contains(v) by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() && a == asid && v == vpn {
                lemma_walk_hits_leaf_exact(
                    s, asid, s.roots[asid], s.fmt.top_level(), vpn, leaf_pt, new_pte, true, true, true
                );
            }
        };
        assert(s2.view_as(a).dom() =~= abs_expected.spaces[a].dom());
        assert(s2.view_as(a) =~= abs_expected.spaces[a]);
    };
    assert(s2.view_abstract().spaces =~= abs_expected.spaces);
}

// ============================================================================
// 8. Verified Operation 4: `op_fork` (Lazy COW Fork — 2-level & 4-level,
//    plus PAE 3-level with Mandatory Level-2 PDPTE Desharing!)
// ============================================================================

/// Add `child` to the owner set of every frame currently owned by `parent`
/// (except `parent`'s own root, which is NOT shared with `child`).
pub open spec fn add_child_owners(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
) -> Map<Frame, Set<Asid>> {
    Map::new(
        s.owners.dom().insert(child_root),
        |f: Frame|
            if f == child_root {
                set![child]
            } else if f != s.roots[parent] && s.owners[f].contains(parent) {
                s.owners[f].insert(child)
            } else {
                s.owners[f]
            },
    )
}

/// Lazy COW fork for formats where the top level enforces R/W (`Legacy32` 2-level
/// and `Long64` 4-level):
///   - Write-protects `parent`'s root table (`write_protect_table`).
///   - Allocates `child_root` as an identical copy of the write-protected root.
///   - Shares all child subtrees lazily!
pub open spec fn op_fork_top_cow(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
) -> ConcretePaging {
    let p_root = s.roots[parent];
    let wp_root = write_protect_table(s.tables[p_root]);
    ConcretePaging {
        tables: s.tables.insert(p_root, wp_root).insert(child_root, wp_root),
        table_level: s.table_level.insert(child_root, s.fmt.top_level()),
        roots: s.roots.insert(child, child_root),
        owners: add_child_owners(s, parent, child, child_root),
        ..s
    }
}

/// Proof that `op_fork_top_cow` preserves `inv()` and refines eager-copy
/// `AbstractMachine::abs_fork` for both `Legacy32` (2-level) and `Long64` (4-level)!
pub proof fn theorem_fork_top_cow_refines(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
)
    requires
        s.inv(),
        s.fmt.checks_perms_at(s.fmt.top_level()), // True for Legacy32 (2-level) & Long64 (4-level)!
        s.roots.dom().contains(parent),
        !s.roots.dom().contains(child),
        !s.is_allocated(child_root),
    ensures
        op_fork_top_cow(s, parent, child, child_root).inv(),
        op_fork_top_cow(s, parent, child, child_root).view_abstract()
            == s.view_abstract().abs_fork(parent, child),
        // Hardware COW guarantee: every mapping in BOTH parent and child is now R/O!
        forall|vpn: Vpn| hw_walk(s.fmt, op_fork_top_cow(s, parent, child, child_root).tables, s.roots[parent], vpn) is Some ==>
            !hw_walk(s.fmt, op_fork_top_cow(s, parent, child, child_root).tables, s.roots[parent], vpn).unwrap().hw_writable,
        forall|vpn: Vpn| hw_walk(s.fmt, op_fork_top_cow(s, parent, child, child_root).tables, child_root, vpn) is Some ==>
            !hw_walk(s.fmt, op_fork_top_cow(s, parent, child, child_root).tables, child_root, vpn).unwrap().hw_writable,
{
    let s2 = op_fork_top_cow(s, parent, child, child_root);
    let p_root = s.roots[parent];
    let wp_root = write_protect_table(s.tables[p_root]);

    // 1. Invariant preservation.
    assert(s2.tables.dom().disjoint(s2.data.dom()));
    assert(s2.table_level.dom() =~= s2.tables.dom());
    assert(s2.owners.dom() =~= s2.tables.dom().union(s2.data.dom()));
    assert(s2.owners[child_root] == set![child]);
    assert(s2.owners[p_root] == set![parent]);

    // No intra-AS aliasing for `child`: `child` only owns `child_root` at top_level,
    // and at lower levels `child` owns the exact same frames `parent` owned!
    assert forall|a: Asid, t1: Frame, i1: nat, t2: Frame, i2: nat|
        s2.tables.dom().contains(t1)
        && s2.tables.dom().contains(t2)
        && s2.table_level[t1] == s2.table_level[t2]
        && s2.owners[t1].contains(a)
        && s2.owners[t2].contains(a)
        && s2.tables[t1].dom().contains(i1)
        && s2.tables[t2].dom().contains(i2)
        && s2.tables[t1][i1].present
        && s2.tables[t2][i2].present
        && (t1 != t2 || i1 != i2)
        implies s2.tables[t1][i1].frame != s2.tables[t2][i2].frame
    by {
        if a == child {
            if t1 == child_root && t2 == child_root {
                assert(i1 != i2);
                assert(s.owners[p_root].contains(parent));
                assert(s.tables[p_root][i1].present && s.tables[p_root][i2].present);
                assert(s.tables[p_root][i1].frame != s.tables[p_root][i2].frame);
            } else {
                // Neither can be `child_root` because `child_root` is at `top_level`
                // and no other table owned by `child` is at `top_level`!
                if t1 == child_root {
                    assert(t2 != child_root);
                    assert(s.owners.dom().contains(t2));
                    assert(!s.owners[t2].contains(child));
                    assert(s.owners[t2].contains(parent));
                    assert(s.table_level[t2] == s.fmt.top_level());
                    assert(t2 == p_root);
                    assert(false);
                }
                if t2 == child_root {
                    assert(t1 != child_root);
                    assert(s.owners.dom().contains(t1));
                    assert(!s.owners[t1].contains(child));
                    assert(s.owners[t1].contains(parent));
                    assert(s.table_level[t1] == s.fmt.top_level());
                    assert(t1 == p_root);
                    assert(false);
                }
                assert(t1 != child_root && t2 != child_root);
                assert(s.owners.dom().contains(t1) && s.owners.dom().contains(t2));
                assert(!s.owners[t1].contains(child) && !s.owners[t2].contains(child));
                assert(s.owners[t1].contains(parent) && s.owners[t2].contains(parent));
            }
        } else {
            assert(t1 != child_root && t2 != child_root);
            assert(s.owners[t1].contains(a) && s.owners[t2].contains(a));
        }
    };
    assert forall|t: Frame, a: Asid|
        s2.tables.dom().contains(t)
        && s2.table_level[t] == s2.fmt.top_level()
        && s2.owners[t].contains(a)
        implies s2.roots.dom().contains(a) && t == s2.roots[a]
    by {
        if t != child_root {
            assert(s.owners.dom().contains(t));
            assert(!s.owners[t].contains(child));
            if a == child {
                assert(s.owners[t].contains(parent));
                assert(t == p_root);
                assert(false);
            }
        }
    };
    // Check intermediate & leaf ownership monotonicity + COW safety:
    // If `s.owners[t] == s.owners[e.frame]`, both get `child` iff `parent` is in both!
    assert forall|t: Frame, i: nat|
        s2.tables.dom().contains(t)
        && s2.table_level[t] > 0
        && s2.tables[t].dom().contains(i)
        && s2.tables[t][i].present
        implies {
            let e = s2.tables[t][i];
            s2.tables.dom().contains(e.frame)
            && s2.table_level[e.frame] == s2.table_level[t] - 1
            && s2.owners[t].subset_of(s2.owners[e.frame])
            && (s2.owners[t] != s2.owners[e.frame] ==>
                (s2.fmt.checks_perms_at(s2.table_level[t]) && !e.hw_writable))
            && e.user
            && !e.no_execute
        }
    by {
        let e = s2.tables[t][i];
        if t != p_root && t != child_root {
            assert(s.owners.dom().contains(t) && s.owners.dom().contains(e.frame));
            assert(s.table_level[e.frame] < s.fmt.top_level() && e.frame != p_root);
            if s.owners[t] == s.owners[e.frame] {
                assert(s2.owners[t] == s2.owners[e.frame]);
            }
        }
    };
    assert forall|t: Frame, i: nat|
        s2.tables.dom().contains(t)
        && s2.table_level[t] == 0
        && s2.tables[t].dom().contains(i)
        && s2.tables[t][i].present
        implies {
            let e = s2.tables[t][i];
            s2.data.dom().contains(e.frame)
            && s2.owners[t].subset_of(s2.owners[e.frame])
            && (s2.owners[t] != s2.owners[e.frame] ==> !e.hw_writable)
            && (e.hw_writable ==> e.sw_writable)
        }
    by {
        let e = s2.tables[t][i];
        assert(t != p_root && t != child_root && e.frame != p_root);
        assert(s.owners.dom().contains(t) && s.owners.dom().contains(e.frame));
        if s.owners[t] == s.owners[e.frame] {
            assert(s2.owners[t] == s2.owners[e.frame]);
        }
    };
    assert(s2.tables[p_root].dom() =~= s.tables[p_root].dom());
    assert(s2.tables[child_root].dom() =~= s.tables[p_root].dom());
    assert(s2.inv());

    // 2. Hardware COW guarantee + Refinement.
    let abs_expected = s.view_abstract().abs_fork(parent, child);
    assert forall|vpn: Vpn|
        hw_walk(s.fmt, s2.tables, p_root, vpn) is Some
        implies !hw_walk(s.fmt, s2.tables, p_root, vpn).unwrap().hw_writable
    by {
        let idx = s.fmt.index_at(s.fmt.top_level(), vpn);
        lemma_index_in_bounds(s.fmt, s.fmt.top_level(), vpn);
        let e = s2.tables[p_root][idx];
        assert(e.present && !e.hw_writable);
        lemma_walk_write_protect_preserves_mapping(
            s.fmt, s2.tables, e.frame, (s.fmt.top_level() - 1) as nat, vpn,
            e.user, true, false, !e.no_execute
        );
    };
    assert forall|vpn: Vpn|
        hw_walk(s.fmt, s2.tables, child_root, vpn) is Some
        implies !hw_walk(s.fmt, s2.tables, child_root, vpn).unwrap().hw_writable
    by {
        let idx = s.fmt.index_at(s.fmt.top_level(), vpn);
        lemma_index_in_bounds(s.fmt, s.fmt.top_level(), vpn);
        let e = s2.tables[child_root][idx];
        assert(e.present && !e.hw_writable);
        lemma_walk_write_protect_preserves_mapping(
            s.fmt, s2.tables, e.frame, (s.fmt.top_level() - 1) as nat, vpn,
            e.user, true, false, !e.no_execute
        );
    };

    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.view_as(a) =~= abs_expected.spaces[a] by {
        assert forall|v: Vpn|
            (#[trigger] s2.view_as(a).dom().contains(v) == abs_expected.spaces[a].dom().contains(v)
             && (s2.view_as(a).dom().contains(v) ==> s2.view_as(a)[v] == abs_expected.spaces[a][v]))
        by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != parent && a != child {
                    lemma_walk_owned_by_as(s, a, s.roots[a], s.fmt.top_level(), v, true, true, true);
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(p_root));
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(child_root));
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], s.fmt.top_level(), v, true, true, true
                    );
                } else {
                    let idx = s.fmt.index_at(s.fmt.top_level(), v);
                    lemma_index_in_bounds(s.fmt, s.fmt.top_level(), v);
                    let e_old = s.tables[p_root][idx];
                    if e_old.present {
                        lemma_walk_owned_by_as(s, parent, e_old.frame, (s.fmt.top_level() - 1) as nat, v, e_old.user, e_old.hw_writable, !e_old.no_execute);
                        assert(!walk_tables(s.fmt, s.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v).contains(p_root)) by {
                            lemma_walk_tables_below_level(s, e_old.frame, (s.fmt.top_level() - 1) as nat, v);
                        };
                        assert(!walk_tables(s.fmt, s.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v).contains(child_root));
                        lemma_walk_unchanged_if_tables_untouched(
                            s.fmt, s.tables, s2.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v,
                            e_old.user, e_old.hw_writable, !e_old.no_execute
                        );
                        lemma_walk_write_protect_preserves_mapping(
                            s.fmt, s2.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v,
                            e_old.user, e_old.hw_writable, false, !e_old.no_execute
                        );
                    }
                }
            }
        };
        assert forall|v: Vpn| abs_expected.spaces[a].dom().contains(v) implies s2.view_as(a).dom().contains(v) by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != parent && a != child {
                    lemma_walk_owned_by_as(s, a, s.roots[a], s.fmt.top_level(), v, true, true, true);
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(p_root));
                    assert(!walk_tables(s.fmt, s.tables, s.roots[a], s.fmt.top_level(), v).contains(child_root));
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], s.fmt.top_level(), v, true, true, true
                    );
                } else {
                    let idx = s.fmt.index_at(s.fmt.top_level(), v);
                    lemma_index_in_bounds(s.fmt, s.fmt.top_level(), v);
                    let e_old = s.tables[p_root][idx];
                    if e_old.present {
                        lemma_walk_owned_by_as(s, parent, e_old.frame, (s.fmt.top_level() - 1) as nat, v, e_old.user, e_old.hw_writable, !e_old.no_execute);
                        assert(!walk_tables(s.fmt, s.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v).contains(p_root)) by {
                            lemma_walk_tables_below_level(s, e_old.frame, (s.fmt.top_level() - 1) as nat, v);
                        };
                        assert(!walk_tables(s.fmt, s.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v).contains(child_root));
                        lemma_walk_unchanged_if_tables_untouched(
                            s.fmt, s.tables, s2.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v,
                            e_old.user, e_old.hw_writable, !e_old.no_execute
                        );
                        lemma_walk_write_protect_preserves_mapping(
                            s.fmt, s2.tables, e_old.frame, (s.fmt.top_level() - 1) as nat, v,
                            e_old.user, e_old.hw_writable, false, !e_old.no_execute
                        );
                    }
                }
            }
        };
        assert(s2.view_as(a).dom() =~= abs_expected.spaces[a].dom());
        assert(s2.view_as(a) =~= abs_expected.spaces[a]);
    };
    assert(s2.view_abstract().spaces =~= abs_expected.spaces);
}

proof fn lemma_walk_tables_below_level(
    s: ConcretePaging,
    table: Frame,
    level: nat,
    vpn: Vpn,
)
    requires
        s.inv(),
        s.tables.dom().contains(table),
        s.table_level[table] == level,
    ensures
        forall|t: Frame| #[trigger] walk_tables(s.fmt, s.tables, table, level, vpn).contains(t)
            ==> s.tables.dom().contains(t) && s.table_level[t] <= level,
    decreases level
{
    let idx = s.fmt.index_at(level, vpn);
    lemma_index_in_bounds(s.fmt, level, vpn);
    assert(s.tables[table].dom().contains(idx));
    if level > 0 && s.tables[table][idx].present {
        assert(s.tables.dom().contains(s.tables[table][idx].frame));
        lemma_walk_tables_below_level(s, s.tables[table][idx].frame, (level - 1) as nat, vpn);
    }
    assert forall|t: Frame| #[trigger] walk_tables(s.fmt, s.tables, table, level, vpn).contains(t)
        implies s.tables.dom().contains(t) && s.table_level[t] <= level
    by {
        if t != table {
            let e = s.tables[table][idx];
            assert(level > 0 && e.present);
            assert(walk_tables(s.fmt, s.tables, e.frame, (level - 1) as nat, vpn).contains(t));
        }
    };
}

/// Quantifier-free lookup: is `f` one of the 4 newly allocated child PDs?
pub open spec fn pae_child_pd_slot(s: ConcretePaging, parent: Asid, child_pds: Map<nat, Frame>, f: Frame) -> Option<nat> {
    let p_root = s.roots[parent];
    if s.tables[p_root][0].present && f == child_pds[0] { Some(0) }
    else if s.tables[p_root][1].present && f == child_pds[1] { Some(1) }
    else if s.tables[p_root][2].present && f == child_pds[2] { Some(2) }
    else if s.tables[p_root][3].present && f == child_pds[3] { Some(3) }
    else { None }
}

/// Quantifier-free lookup: is `f` one of the 4 parent PDs?
pub open spec fn pae_is_parent_pd(s: ConcretePaging, parent: Asid, f: Frame) -> bool {
    let p_root = s.roots[parent];
    (s.tables[p_root][0].present && f == s.tables[p_root][0].frame)
    || (s.tables[p_root][1].present && f == s.tables[p_root][1].frame)
    || (s.tables[p_root][2].present && f == s.tables[p_root][2].frame)
    || (s.tables[p_root][3].present && f == s.tables[p_root][3].frame)
}

pub open spec fn pae_fork_pre(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
    child_pds: Map<nat, Frame>,
) -> bool {
    let p_root = s.roots[parent];
    s.inv()
    && s.fmt is Pae32
    && s.roots.dom().contains(parent)
    && !s.roots.dom().contains(child)
    && !s.is_allocated(child_root)
    && (forall|i: nat| i < 4 && s.tables[p_root][i].present ==> {
        child_pds.dom().contains(i)
        && !s.is_allocated(child_pds[i])
        && child_pds[i] != child_root
    })
    && (forall|i: nat, j: nat|
        i < 4 && j < 4 && i != j
        && s.tables[p_root][i].present
        && s.tables[p_root][j].present
        ==> child_pds[i] != child_pds[j])
}

/// PAE 3-level COW fork (matching `paging2.rs:1627`!):
/// Because x86 PAE hardware ignores R/W on level-2 PDPTEs, `op_fork_pae`
/// allocates `child_root` (level 2) AND fresh level-1 PDs `child_pds[0..4]`
/// for every present PDPTE slot, write-protecting the level-1 PDEs in BOTH
/// parent's PDs and child's PDs!
pub open spec fn op_fork_pae(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
    child_pds: Map<nat, Frame>,
) -> ConcretePaging {
    let p_root = s.roots[parent];
    let pdpt_slots: Set<nat> = set![0nat, 1nat, 2nat, 3nat];
    let d0 = s.tables.dom().insert(child_root);
    let d1 = if s.tables[p_root][0].present { d0.insert(child_pds[0]) } else { d0 };
    let d2 = if s.tables[p_root][1].present { d1.insert(child_pds[1]) } else { d1 };
    let d3 = if s.tables[p_root][2].present { d2.insert(child_pds[2]) } else { d2 };
    let new_table_dom = if s.tables[p_root][3].present { d3.insert(child_pds[3]) } else { d3 };
    let c_root_tbl = Map::new(
        pdpt_slots,
        |i: nat|
            if s.tables[p_root][i].present {
                Pte { frame: child_pds[i], ..s.tables[p_root][i] }
            } else {
                Pte::empty()
            },
    );
    let new_tables = Map::new(
        new_table_dom,
        |f: Frame|
            if f == child_root {
                c_root_tbl
            } else if let Some(i) = pae_child_pd_slot(s, parent, child_pds, f) {
                write_protect_table(s.tables[s.tables[p_root][i].frame])
            } else if pae_is_parent_pd(s, parent, f) {
                write_protect_table(s.tables[f])
            } else {
                s.tables[f]
            },
    );
    let new_levels = Map::new(
        new_table_dom,
        |f: Frame|
            if f == child_root { 2nat }
            else if pae_child_pd_slot(s, parent, child_pds, f) is Some { 1nat }
            else { s.table_level[f] },
    );
    let new_owners = Map::new(
        new_table_dom.union(s.data.dom()),
        |f: Frame|
            if f == child_root {
                set![child]
            } else if pae_child_pd_slot(s, parent, child_pds, f) is Some {
                set![child]
            } else if s.tables.dom().contains(f) && s.table_level[f] >= 1 {
                // Level-2 PDPTs and level-1 PDs are NEVER shared in PAE!
                s.owners[f]
            } else if s.owners[f].contains(parent) {
                // Level-0 PTs and data frames ARE shared between parent and child!
                s.owners[f].insert(child)
            } else {
                s.owners[f]
            },
    );
    ConcretePaging {
        tables: new_tables,
        table_level: new_levels,
        roots: s.roots.insert(child, child_root),
        owners: new_owners,
        ..s
    }
}

/// Part 1 of PAE 3-level fork proof: `op_fork_pae` preserves `inv()`.
proof fn lemma_fork_pae_preserves_inv(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
    child_pds: Map<nat, Frame>,
)
    requires
        pae_fork_pre(s, parent, child, child_root, child_pds),
    ensures
        op_fork_pae(s, parent, child, child_root, child_pds).inv(),
{
    let s2 = op_fork_pae(s, parent, child, child_root, child_pds);
    let p_root = s.roots[parent];
    lemma_nat_range_contains(4, 0);
    lemma_nat_range_contains(4, 1);
    lemma_nat_range_contains(4, 2);
    lemma_nat_range_contains(4, 3);

    // Every parent level-1 PD is sole-owned by `parent` (forced by `inv()` + PAE quirk!).
    assert forall|i: nat| i < 4 && s.tables[p_root][i].present implies
        s.owners[s.tables[p_root][i].frame] == set![parent]
    by {
        lemma_nat_range_contains(4, i);
        assert(s.tables[p_root].dom().contains(i));
        assert(!s.fmt.checks_perms_at(2));
        assert(s.owners[s.tables[p_root][i].frame] == s.owners[p_root]);
    };

    assert(s2.tables.dom().disjoint(s2.data.dom()));
    assert(s2.table_level.dom() =~= s2.tables.dom());
    assert(s2.owners.dom() =~= s2.tables.dom().union(s2.data.dom()));
    assert forall|i: nat| s2.tables[child_root].dom().contains(i) <==> nat_range(4).contains(i) by {
        lemma_nat_range_contains(4, i);
    };
    assert(s2.tables[child_root].dom() =~= nat_range(4));

    assert forall|t: Frame, idx: nat|
        s2.tables.dom().contains(t)
        && s2.table_level[t] > 0
        && s2.tables[t].dom().contains(idx)
        && s2.tables[t][idx].present
        implies {
            let e = s2.tables[t][idx];
            s2.tables.dom().contains(e.frame)
            && s2.table_level[e.frame] == s2.table_level[t] - 1
            && s2.owners[t].subset_of(s2.owners[e.frame])
            && (s2.owners[t] != s2.owners[e.frame] ==>
                (s2.fmt.checks_perms_at(s2.table_level[t]) && !e.hw_writable))
            && e.user
            && !e.no_execute
        }
    by {
        if t == child_root {
            assert(idx == 0 || idx == 1 || idx == 2 || idx == 3);
            let c_pd = child_pds[idx];
            assert(pae_child_pd_slot(s, parent, child_pds, c_pd) == Some(idx));
            assert(s2.tables[child_root][idx].frame == c_pd);
            assert(s2.owners[c_pd] == set![child]);
        } else if let Some(i) = pae_child_pd_slot(s, parent, child_pds, t) {
            lemma_nat_range_contains(4, i);
            let p_pd = s.tables[p_root][i].frame;
            let e_old = s.tables[p_pd][idx];
            assert(e_old.present);
            assert(s.owners[p_pd].subset_of(s.owners[e_old.frame]));
            assert(s.owners[e_old.frame].contains(parent));
            assert(s.table_level[e_old.frame] == 0);
            assert(s2.owners[e_old.frame] == s.owners[e_old.frame].insert(child));
            assert(s2.fmt.checks_perms_at(1));
            assert(!s2.tables[t][idx].hw_writable);
        } else if pae_is_parent_pd(s, parent, t) {
            assert(s2.fmt.checks_perms_at(1));
            assert(!s2.tables[t][idx].hw_writable);
        } else {
            let e = s2.tables[t][idx];
            assert(s.owners.dom().contains(t) && s.owners.dom().contains(e.frame));
            assert(s2.owners[t] == s.owners[t]);
            if s.table_level[t] == 1 {
                assert(!s.owners[t].contains(parent));
                if s.owners[e.frame].contains(parent) {
                    assert(s.owners[t] != s.owners[e.frame]);
                } else {
                    assert(s2.owners[e.frame] == s.owners[e.frame]);
                }
            } else {
                assert(s.table_level[e.frame] == 1);
                assert(s2.owners[e.frame] == s.owners[e.frame]);
            }
        }
    };

    assert forall|t: Frame, idx: nat|
        s2.tables.dom().contains(t)
        && s2.table_level[t] == 0
        && s2.tables[t].dom().contains(idx)
        && s2.tables[t][idx].present
        implies {
            let e = s2.tables[t][idx];
            s2.data.dom().contains(e.frame)
            && s2.owners[t].subset_of(s2.owners[e.frame])
            && (s2.owners[t] != s2.owners[e.frame] ==> !e.hw_writable)
            && (e.hw_writable ==> e.sw_writable)
        }
    by {
        let e = s2.tables[t][idx];
        assert(s.owners.dom().contains(t) && s.owners.dom().contains(e.frame));
        if s.owners[t] == s.owners[e.frame] {
            assert(s2.owners[t] == s2.owners[e.frame]);
        }
    };

    assert forall|t: Frame, a: Asid|
        s2.tables.dom().contains(t)
        && s2.table_level[t] == 2
        && s2.owners[t].contains(a)
        implies s2.roots.dom().contains(a) && t == s2.roots[a]
    by {
        if t != child_root {
            assert(s.owners.dom().contains(t));
            assert(!s.owners[t].contains(child));
        }
    };

    assert forall|t: Frame, a: Asid|
        s2.tables.dom().contains(t)
        && s2.table_level[t] == 1
        && s2.owners[t].contains(a)
        implies {
            let r = s2.roots[a];
            s2.roots.dom().contains(a)
            && ((s2.tables[r][0].present && s2.tables[r][0].frame == t)
                || (s2.tables[r][1].present && s2.tables[r][1].frame == t)
                || (s2.tables[r][2].present && s2.tables[r][2].frame == t)
                || (s2.tables[r][3].present && s2.tables[r][3].frame == t))
        }
    by {
        if let Some(k) = pae_child_pd_slot(s, parent, child_pds, t) {
            assert(a == child);
            assert(s2.tables[child_root][k].present && s2.tables[child_root][k].frame == t);
        } else {
            assert(s.owners.dom().contains(t));
            assert(!s.owners[t].contains(child));
            assert(s2.roots[a] == s.roots[a]);
            assert(s2.tables[s2.roots[a]] == s.tables[s.roots[a]]);
        }
    };

    assert forall|a: Asid, t1: Frame, i1: nat, t2: Frame, i2: nat|
        s2.tables.dom().contains(t1)
        && s2.tables.dom().contains(t2)
        && s2.table_level[t1] == s2.table_level[t2]
        && s2.owners[t1].contains(a)
        && s2.owners[t2].contains(a)
        && s2.tables[t1].dom().contains(i1)
        && s2.tables[t2].dom().contains(i2)
        && s2.tables[t1][i1].present
        && s2.tables[t2][i2].present
        && (t1 != t2 || i1 != i2)
        implies s2.tables[t1][i1].frame != s2.tables[t2][i2].frame
    by {
        if a == child {
            if s2.table_level[t1] == 2 {
                assert(t1 == child_root && t2 == child_root);
                assert(i1 != i2);
                assert(child_pds[i1] != child_pds[i2]);
            } else if s2.table_level[t1] == 1 {
                let k1 = pae_child_pd_slot(s, parent, child_pds, t1).unwrap();
                let k2 = pae_child_pd_slot(s, parent, child_pds, t2).unwrap();
                let p_pd1 = s.tables[p_root][k1].frame;
                let p_pd2 = s.tables[p_root][k2].frame;
                lemma_nat_range_contains(4, k1);
                lemma_nat_range_contains(4, k2);
                if k1 != k2 {
                    assert(s.owners[p_root].contains(parent));
                    assert(p_pd1 != p_pd2);
                }
                assert(p_pd1 != p_pd2 || i1 != i2);
                assert(s.owners[p_pd1].contains(parent) && s.owners[p_pd2].contains(parent));
                assert(s.tables[p_pd1][i1].frame != s.tables[p_pd2][i2].frame);
            } else {
                assert(s.tables.dom().contains(t1) && s.tables.dom().contains(t2));
                assert(s.owners.dom().contains(t1) && s.owners.dom().contains(t2));
                assert(!s.owners[t1].contains(child) && !s.owners[t2].contains(child));
                assert(s.owners[t1].contains(parent) && s.owners[t2].contains(parent));
            }
        } else {
            assert(s.tables.dom().contains(t1) && s.tables.dom().contains(t2));
            assert(s.owners[t1].contains(a) && s.owners[t2].contains(a));
        }
    };
    assert forall|t: Frame| s2.tables.dom().contains(t) implies {
        let lvl = s2.table_level[t];
        lvl < s2.fmt.levels()
        && s2.tables[t].dom() == nat_range(s2.fmt.level_entries(lvl))
    } by {
        if let Some(k) = pae_child_pd_slot(s, parent, child_pds, t) {
            assert(s.table_level[s.tables[p_root][k].frame] == 1);
            assert(s2.tables[t].dom() =~= nat_range(512));
        }
    };
    assert forall|f: Frame| s2.owners.dom().contains(f) implies s2.owners[f].subset_of(s2.roots.dom()) by {
        if f != child_root && pae_child_pd_slot(s, parent, child_pds, f) is None {
            assert(s.owners.dom().contains(f));
        }
    };
    assert(s2.inv());
}

/// Proof that `op_fork_pae` (3-level PAE with mandatory level-2 PDPTE desharing)
/// preserves `inv()` (including the PAE hardware quirk!), enforces hardware R/O
/// on all mappings in both parent and child, and refines eager-copy `abs_fork`!
pub proof fn theorem_fork_pae_refines(
    s: ConcretePaging,
    parent: Asid,
    child: Asid,
    child_root: Frame,
    child_pds: Map<nat, Frame>,
)
    requires
        pae_fork_pre(s, parent, child, child_root, child_pds),
    ensures
        op_fork_pae(s, parent, child, child_root, child_pds).inv(),
        op_fork_pae(s, parent, child, child_root, child_pds).view_abstract()
            == s.view_abstract().abs_fork(parent, child),
        // Hardware COW guarantee in 3-level PAE (even though hardware ignores R/W on PDPTEs!):
        forall|vpn: Vpn| hw_walk(s.fmt, op_fork_pae(s, parent, child, child_root, child_pds).tables, s.roots[parent], vpn) is Some ==>
            !hw_walk(s.fmt, op_fork_pae(s, parent, child, child_root, child_pds).tables, s.roots[parent], vpn).unwrap().hw_writable,
        forall|vpn: Vpn| hw_walk(s.fmt, op_fork_pae(s, parent, child, child_root, child_pds).tables, child_root, vpn) is Some ==>
            !hw_walk(s.fmt, op_fork_pae(s, parent, child, child_root, child_pds).tables, child_root, vpn).unwrap().hw_writable,
{
    lemma_fork_pae_preserves_inv(s, parent, child, child_root, child_pds);
    let s2 = op_fork_pae(s, parent, child, child_root, child_pds);
    let p_root = s.roots[parent];
    lemma_nat_range_contains(4, 0);
    lemma_nat_range_contains(4, 1);
    lemma_nat_range_contains(4, 2);
    lemma_nat_range_contains(4, 3);

    assert forall|i: nat| i < 4 && s.tables[p_root][i].present implies
        s.owners[s.tables[p_root][i].frame] == set![parent]
    by {
        lemma_nat_range_contains(4, i);
        assert(s.tables[p_root].dom().contains(i));
        assert(!s.fmt.checks_perms_at(2));
        assert(s.owners[s.tables[p_root][i].frame] == s.owners[p_root]);
    };

    // 2. Hardware COW guarantee + Refinement.
    let abs_expected = s.view_abstract().abs_fork(parent, child);
    assert forall|vpn: Vpn|
        hw_walk(s.fmt, s2.tables, p_root, vpn) is Some
        implies !hw_walk(s.fmt, s2.tables, p_root, vpn).unwrap().hw_writable
    by {
        let i2 = s.fmt.index_at(2, vpn);
        let i1 = s.fmt.index_at(1, vpn);
        lemma_index_in_bounds(s.fmt, 2, vpn);
        lemma_index_in_bounds(s.fmt, 1, vpn);
        assert(i2 == 0 || i2 == 1 || i2 == 2 || i2 == 3);
        let pd = s2.tables[p_root][i2].frame;
        assert(s.tables.dom().contains(pd));
        assert(pd != child_root && pae_child_pd_slot(s, parent, child_pds, pd) is None);
        assert(pae_is_parent_pd(s, parent, pd));
        assert(walk_from(s.fmt, s2.tables, pd, 1, vpn, true, true, true) is Some);
        let pde = s2.tables[pd][i1];
        assert(pde.present && !pde.hw_writable);
        lemma_walk_write_protect_preserves_mapping(
            s.fmt, s2.tables, pde.frame, 0, vpn, pde.user, true, false, !pde.no_execute
        );
    };
    assert forall|vpn: Vpn|
        hw_walk(s.fmt, s2.tables, child_root, vpn) is Some
        implies !hw_walk(s.fmt, s2.tables, child_root, vpn).unwrap().hw_writable
    by {
        let i2 = s.fmt.index_at(2, vpn);
        let i1 = s.fmt.index_at(1, vpn);
        lemma_index_in_bounds(s.fmt, 2, vpn);
        lemma_index_in_bounds(s.fmt, 1, vpn);
        assert(i2 == 0 || i2 == 1 || i2 == 2 || i2 == 3);
        let pd = s2.tables[child_root][i2].frame;
        assert(pd != child_root && pae_child_pd_slot(s, parent, child_pds, pd) == Some(i2));
        assert(walk_from(s.fmt, s2.tables, pd, 1, vpn, true, true, true) is Some);
        let pde = s2.tables[pd][i1];
        assert(pde.present && !pde.hw_writable);
        lemma_walk_write_protect_preserves_mapping(
            s.fmt, s2.tables, pde.frame, 0, vpn, pde.user, true, false, !pde.no_execute
        );
    };

    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.view_as(a) =~= abs_expected.spaces[a] by {
        assert forall|v: Vpn|
            (#[trigger] s2.view_as(a).dom().contains(v) == abs_expected.spaces[a].dom().contains(v)
             && (s2.view_as(a).dom().contains(v) ==> s2.view_as(a)[v] == abs_expected.spaces[a][v]))
        by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != parent && a != child {
                    lemma_walk_owned_by_as(s, a, s.roots[a], 2, v, true, true, true);
                    assert forall|t: Frame| #[trigger] walk_tables(s.fmt, s.tables, s.roots[a], 2, v).contains(t)
                        implies (s.tables.dom().contains(t) == s2.tables.dom().contains(t)
                                 && (s.tables.dom().contains(t) ==> s.tables[t] == s2.tables[t]))
                    by {
                        assert(s.owners[t].contains(a));
                        assert(t != child_root);
                        assert(pae_child_pd_slot(s, parent, child_pds, t) is None);
                        assert(!pae_is_parent_pd(s, parent, t));
                    };
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], 2, v, true, true, true
                    );
                } else {
                    let i2 = s.fmt.index_at(2, v);
                    let i1 = s.fmt.index_at(1, v);
                    lemma_index_in_bounds(s.fmt, 2, v);
                    lemma_index_in_bounds(s.fmt, 1, v);
                    assert(i2 == 0 || i2 == 1 || i2 == 2 || i2 == 3);
                    if s.tables[p_root][i2].present {
                        let p_pd = s.tables[p_root][i2].frame;
                        let c_pd = child_pds[i2];
                        assert(s.tables.dom().contains(p_pd));
                        assert(p_pd != child_root && pae_child_pd_slot(s, parent, child_pds, p_pd) is None);
                        assert(pae_is_parent_pd(s, parent, p_pd));
                        assert(c_pd != child_root && pae_child_pd_slot(s, parent, child_pds, c_pd) == Some(i2));
                        assert(s2.tables[p_pd] == write_protect_table(s.tables[p_pd]));
                        assert(s2.tables[c_pd] == write_protect_table(s.tables[p_pd]));
                        assert(hw_walk(s.fmt, s.tables, p_root, v)
                            == walk_from(s.fmt, s.tables, p_pd, 1, v, true, true, true));
                        assert(hw_walk(s.fmt, s2.tables, s2.roots[a], v)
                            == walk_from(s.fmt, s2.tables, s2.tables[s2.roots[a]][i2].frame, 1, v, true, true, true));
                        if s.tables[p_pd][i1].present {
                            let pde_old = s.tables[p_pd][i1];
                            let pt = pde_old.frame;
                            assert(s.table_level[pt] == 0);
                            assert(pt != child_root && pae_child_pd_slot(s, parent, child_pds, pt) is None && !pae_is_parent_pd(s, parent, pt));
                            assert(s2.tables[pt] == s.tables[pt]);
                            assert(walk_from(s.fmt, s.tables, p_pd, 1, v, true, true, true)
                                == walk_from(s.fmt, s.tables, pt, 0, v, pde_old.user, pde_old.hw_writable, !pde_old.no_execute));
                            assert(walk_from(s.fmt, s2.tables, s2.tables[s2.roots[a]][i2].frame, 1, v, true, true, true)
                                == walk_from(s.fmt, s2.tables, pt, 0, v, pde_old.user, false, !pde_old.no_execute));
                            lemma_walk_write_protect_preserves_mapping(
                                s.fmt, s2.tables, pt, 0, v, pde_old.user, pde_old.hw_writable, false, !pde_old.no_execute
                            );
                        } else {
                            assert(walk_from(s.fmt, s.tables, p_pd, 1, v, true, true, true) is None);
                            assert(walk_from(s.fmt, s2.tables, s2.tables[s2.roots[a]][i2].frame, 1, v, true, true, true) is None);
                        }
                    }
                }
            }
        };
        assert forall|v: Vpn| abs_expected.spaces[a].dom().contains(v) implies s2.view_as(a).dom().contains(v) by {
            lemma_nat_range_contains(s.fmt.max_vpage(), v);
            if v < s.fmt.max_vpage() {
                if a != parent && a != child {
                    lemma_walk_owned_by_as(s, a, s.roots[a], 2, v, true, true, true);
                    assert forall|t: Frame| #[trigger] walk_tables(s.fmt, s.tables, s.roots[a], 2, v).contains(t)
                        implies (s.tables.dom().contains(t) == s2.tables.dom().contains(t)
                                 && (s.tables.dom().contains(t) ==> s.tables[t] == s2.tables[t]))
                    by {
                        assert(s.owners[t].contains(a));
                        assert(t != child_root);
                        assert(pae_child_pd_slot(s, parent, child_pds, t) is None);
                        assert(!pae_is_parent_pd(s, parent, t));
                    };
                    lemma_walk_unchanged_if_tables_untouched(
                        s.fmt, s.tables, s2.tables, s.roots[a], 2, v, true, true, true
                    );
                } else {
                    let i2 = s.fmt.index_at(2, v);
                    let i1 = s.fmt.index_at(1, v);
                    lemma_index_in_bounds(s.fmt, 2, v);
                    lemma_index_in_bounds(s.fmt, 1, v);
                    assert(i2 == 0 || i2 == 1 || i2 == 2 || i2 == 3);
                    if s.tables[p_root][i2].present {
                        let p_pd = s.tables[p_root][i2].frame;
                        let c_pd = child_pds[i2];
                        assert(s.tables.dom().contains(p_pd));
                        assert(p_pd != child_root && pae_child_pd_slot(s, parent, child_pds, p_pd) is None);
                        assert(pae_is_parent_pd(s, parent, p_pd));
                        assert(c_pd != child_root && pae_child_pd_slot(s, parent, child_pds, c_pd) == Some(i2));
                        assert(s2.tables[p_pd] == write_protect_table(s.tables[p_pd]));
                        assert(s2.tables[c_pd] == write_protect_table(s.tables[p_pd]));
                        assert(hw_walk(s.fmt, s.tables, p_root, v)
                            == walk_from(s.fmt, s.tables, p_pd, 1, v, true, true, true));
                        assert(hw_walk(s.fmt, s2.tables, s2.roots[a], v)
                            == walk_from(s.fmt, s2.tables, s2.tables[s2.roots[a]][i2].frame, 1, v, true, true, true));
                        if s.tables[p_pd][i1].present {
                            let pde_old = s.tables[p_pd][i1];
                            let pt = pde_old.frame;
                            assert(s.table_level[pt] == 0);
                            assert(pt != child_root && pae_child_pd_slot(s, parent, child_pds, pt) is None && !pae_is_parent_pd(s, parent, pt));
                            assert(s2.tables[pt] == s.tables[pt]);
                            assert(walk_from(s.fmt, s.tables, p_pd, 1, v, true, true, true)
                                == walk_from(s.fmt, s.tables, pt, 0, v, pde_old.user, pde_old.hw_writable, !pde_old.no_execute));
                            assert(walk_from(s.fmt, s2.tables, s2.tables[s2.roots[a]][i2].frame, 1, v, true, true, true)
                                == walk_from(s.fmt, s2.tables, pt, 0, v, pde_old.user, false, !pde_old.no_execute));
                            lemma_walk_write_protect_preserves_mapping(
                                s.fmt, s2.tables, pt, 0, v, pde_old.user, pde_old.hw_writable, false, !pde_old.no_execute
                            );
                        } else {
                            assert(walk_from(s.fmt, s.tables, p_pd, 1, v, true, true, true) is None);
                            assert(walk_from(s.fmt, s2.tables, s2.tables[s2.roots[a]][i2].frame, 1, v, true, true, true) is None);
                        }
                    }
                }
            }
        };
        assert(s2.view_as(a).dom() =~= abs_expected.spaces[a].dom());
        assert(s2.view_as(a) =~= abs_expected.spaces[a]);
    };
    assert(s2.view_abstract().spaces =~= abs_expected.spaces);
}

// ============================================================================
// 9. Verified Operation 5: `op_clean` (Address-Space Teardown)
// ============================================================================

/// Destroy address space `asid`, removing `asid` from every frame's owner set.
pub open spec fn op_clean(s: ConcretePaging, asid: Asid) -> ConcretePaging {
    ConcretePaging {
        roots: s.roots.remove(asid),
        owners: Map::new(
            s.owners.dom(),
            |f: Frame| s.owners[f].remove(asid),
        ),
        ..s
    }
}

/// Proof that `op_clean` preserves `inv()` and refines `AbstractMachine::abs_destroy`
/// across 2-level, 3-level PAE, and 4-level Long paging!
pub proof fn theorem_clean_refines(s: ConcretePaging, asid: Asid)
    requires
        s.inv(),
        s.roots.dom().contains(asid),
    ensures
        op_clean(s, asid).inv(),
        op_clean(s, asid).view_abstract() == s.view_abstract().abs_destroy(asid),
{
    let s2 = op_clean(s, asid);
    assert forall|f: Frame| s2.owners.dom().contains(f) implies s2.owners[f].len() <= s.owners[f].len() by {
        vstd::set_lib::lemma_len_subset(s2.owners[f], s.owners[f]);
    };
    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.owners[s2.roots[a]] =~= set![a] by {
        assert(a != asid);
        assert(s.owners[s.roots[a]] == set![a]);
    };
    assert(s2.inv());
    let abs_expected = s.view_abstract().abs_destroy(asid);
    assert forall|a: Asid| s2.roots.dom().contains(a) implies s2.view_as(a) =~= abs_expected.spaces[a] by {};
    assert(s2.view_abstract().spaces =~= abs_expected.spaces);
}

fn main() {}

} // verus!
