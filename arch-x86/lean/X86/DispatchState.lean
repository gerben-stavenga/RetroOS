import X86.SystemIsolation
import X86.CoreProofs
import X86.SupplyProgress
import X86.SelfMap

/-! Extracted dispatch and return preparation. Hardware refinement and
    physical write observations are explicit implementation obligations. -/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result
open X86.IntelCpu
open X86.UnifiedCpuIsolation
open X86.Ring0Trap
open X86.PagingIsolation
open X86.SystemIsolation

/-- **Table-coupling invariant (`EntriesMatchCpu`)**:
    Links the recursive page-table array `entries : Array E 1048576` passed into
    `arch_x86_core.dispatch.dispatch` to `cpu`'s active hardware page tables.
    Whenever `leaf_entry_fast` finds a low (`< KERNEL_BASE`) leaf entry with
    `present = true`, `USER = 1`, and `hw_writable = true`, the hardware walk
    `hwWalk ... (userWrite cpu)` returns the frame encoded by that exact PTE. -/
def EntriesMatchCpu (cpu : UnifiedCpuState) {E : Type}
    (eInst : arch_x86_core.paging.Entry E)
    (entries : Array E 1048576#usize) : Prop :=
  ∀ (page : arch_x86_core.arch_abi.mapping.UserPage) (idx : Std.Usize) (e : E) (raw uflag : Std.U64),
    page.val < 3221225472 →
    (UScalar.cast .Usize page) / arch_x86_core.arch_abi.PAGE_SIZE = ok idx →
    arch_x86_core.live_paging.leaf_entry_fast eInst entries idx true = ok (some e) →
    eInst.present e = ok true →
    eInst.raw e = ok raw →
    arch_x86_core.paging.flags.USER = ok uflag →
    ((raw &&& uflag) != 0#u64) = true →
    eInst.hw_writable e = ok true →
    hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (userWrite cpu) =
      some (X86.PageWalk.frame64 raw.bv)

open X86.SelfMap in
/-- **Table coupling, stated on physical memory.** The core's array is the
    entry type for the CPU's paging mode, the self-map slot is intact, the
    array equals what the CPU shows at the window `0xC000_0000`, and present
    parent slots of user pages carry `USER`. In PAE the CPU's PDPT registers
    mirror the root entries; in compat `PML4[0]` is user-writable.
    `EntriesMatchCpu` is a theorem of this (`coupled_matches`). -/
def Coupled (cpu : UnifiedCpuState) {E : Type} (eInst : arch_x86_core.paging.Entry E)
    (entries : Array E 1048576#usize) : Prop :=
  (∃ hE : E = arch_x86_core.paging.Entry32, HEq eInst E32 ∧
    let e32 : Array arch_x86_core.paging.Entry32 1048576#usize := hE ▸ entries
    cpu.pagingMode = .legacy32 ∧ SelfMapLegacy cpu.mem cpu.cr3 ∧
    WindowMatchesLegacy cpu.mem cpu.cr3 e32 ∧ UserParents32 e32) ∨
  (∃ hE : E = arch_x86_core.paging.Entry64, HEq eInst E64 ∧
    let e64 : Array arch_x86_core.paging.Entry64 1048576#usize := hE ▸ entries
    UserParents64 e64 ∧ ∃ root,
    (cpu.pagingMode = .pae32 ∧ SelfMapPae cpu.paePdpt root ∧ RootSelf cpu.mem root ∧
      (∀ i, i < 1048576 → ∀ w t, windowPae cpu.mem cpu.paePdpt i = some w →
        e64.val[i]? = some t → t.bv = w) ∧
      PaeMirrorAll cpu.mem cpu.paePdpt root) ∨
    (cpu.pagingMode = .long64 ∧ SelfMapCompat cpu.mem cpu.cr3 root ∧
      (∀ i, i < 1048576 → ∀ w t, windowCompat cpu.mem cpu.cr3 i = some w →
        e64.val[i]? = some t → t.bv = w) ∧
      (ent cpu.mem cpu.cr3 0 &&& 4#64) ≠ 0#64 ∧ (ent cpu.mem cpu.cr3 0 &&& 2#64) ≠ 0#64 ∧
      UserRoots64 e64))

open X86.SelfMap in
/-- The user-write agreement `direct_page` needs follows from the coupling:
    the CPU's own page walk, not an assumption about it. -/
theorem coupled_matches {cpu : UnifiedCpuState} {E : Type} {eInst : arch_x86_core.paging.Entry E}
    {entries : Array E 1048576#usize} (c : Coupled cpu eInst entries) :
    EntriesMatchCpu cpu eInst entries := by
  rcases c with ⟨hE, hi, mode, sm, wm, up⟩ | ⟨hE, hi, up, root, ⟨mode, sm, rs, wm, mir⟩ | ⟨mode, sm, wm, u0, w0, ur⟩⟩
  · subst hE; cases eq_of_heq hi
    exact userWrite_legacy cpu mode _ sm wm up
  · subst hE; cases eq_of_heq hi
    exact userWrite_pae cpu mode root _ sm rs wm mir up
  · subst hE; cases eq_of_heq hi
    exact userWrite_compat cpu mode root _ sm wm u0 w0 ur up

open X86.SelfMap in
/-- The array coupling gives the memory-level self-map invariant, for the
    entry format the kernel was built with. -/
theorem coupled_selfMapped {cpu : UnifiedCpuState} {E : Type} {eInst : arch_x86_core.paging.Entry E}
    {entries : Array E 1048576#usize} {pae : Bool} (c : Coupled cpu eInst entries)
    (hpae : eInst.is_pae = ok pae) : SelfMapped pae cpu := by
  rcases c with ⟨hE, hi, mode, sm, wm, up⟩ | ⟨hE, hi, up, root, ⟨mode, sm, rs, wm, mir⟩ | ⟨mode, sm, wm, u0, w0, ur⟩⟩
  · subst hE; cases eq_of_heq hi
    rw [e32_is_pae] at hpae; cases Result.ok_injective hpae
    exact selfMapped_of_legacy cpu _ mode sm wm up
  · subst hE; cases eq_of_heq hi
    rw [e64_is_pae] at hpae; cases Result.ok_injective hpae
    have wm64 : WindowMatches64 cpu.mem root entries := by
      intro i hi w t hv ht; rw [← windowPae_eq cpu.mem cpu.paePdpt root sm i hi] at hv
      exact wm i hi w t hv ht
    unfold SelfMapped; simp only [↓reduceIte]
    exact ⟨root, rs, userDirs_of_array _ _ _ rs wm64 up, Or.inl ⟨mode, sm, mir⟩⟩
  · subst hE; cases eq_of_heq hi
    rw [e64_is_pae] at hpae; cases Result.ok_injective hpae
    have rs : RootSelf cpu.mem root := ⟨sm.2.2.1, sm.2.2.2⟩
    have wm64 : WindowMatches64 cpu.mem root entries := by
      intro i hi w t hv ht; rw [← windowCompat_eq cpu.mem cpu.cr3 root sm i hi] at hv
      exact wm i hi w t hv ht
    unfold SelfMapped; simp only [↓reduceIte]
    exact ⟨root, rs, userDirs_of_array _ _ _ rs wm64 up,
      Or.inr ⟨mode, sm, u0, w0, userRoots_of_array _ _ _ rs wm64 ur⟩⟩

/-- **CPL-0 Fast-Path User-Write Safety (`direct_page_cpl0_write_safe`)**:
    Even at CPL 0 without SMAP (where the CPU does not enforce `U/S`), any
    page approved by the real extracted `mapping.direct_page(..., write=true)`
    under `EntriesMatchCpu` and `UnifiedRing3Inv` translates to a user-writable
    physical frame disjoint from `ptFrames` and `descFrames`.
    Deleting the `USER`-bit check in `mapping.direct_page` breaks this theorem. -/
theorem direct_page_cpl0_write_safe
    (cpu : UnifiedCpuState) (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (hinv : UnifiedRing3Inv cpu kf vb kcs uis)
    {E : Type} (eInst : arch_x86_core.paging.Entry E)
    (entries : Array E 1048576#usize)
    (hmatch : EntriesMatchCpu cpu eInst entries)
    (page : arch_x86_core.arch_abi.mapping.UserPage)
    (hrange : page.val < 3221225472 ∨ 549755813888 ≤ page.val)
    (hdir : arch_x86_core.mapping.direct_page eInst entries page true = ok true) :
    ∃ pf,
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (userWrite cpu) = some pf ∧
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pf ∧
      ¬ isDescFrame cpu pf := by
  obtain ⟨hlt, idx, e, raw, uflag, hidx, hleaf, hpres, hraw, huflag, hu, hwr⟩ :=
    X86.CoreProofs.mapping_direct_page_sound eInst entries page true hdir
  let pf := X86.PageWalk.frame64 raw.bv
  have hkb : arch_x86_core.x86_defs.KERNEL_BASE.val = 3232759808 := by
    unfold arch_x86_core.x86_defs.KERNEL_BASE; rfl
  have hlow : page.val < 3221225472 := by omega
  have hwalk := hmatch page idx e raw uflag hlow hidx hleaf hpres hraw huflag hu (hwr rfl)
  exact ⟨pf, hwalk, hinv.pt_frames_protected page.bv pf hwalk, hinv.desc_frames_protected page.bv pf hwalk⟩

/-- A run of primitive state changes. Only the states matter: which
    variable the Rust wrote (hardware handle, core state or the recursive
    table array) is invisible here, and no write log is kept. -/
inductive Steps (issues : UnifiedCpuState → UnifiedCpuState → Prop) :
    UnifiedCpuState → UnifiedCpuState → Prop where
  | refl (cpu) : Steps issues cpu cpu
  | step {a b c} (first : issues a b) (rest : Steps issues b c) : Steps issues a c

theorem Steps.append {issues a b c} (x : Steps issues a b) (y : Steps issues b c) :
    Steps issues a c := by
  induction x with
  | refl => exact y
  | step first _ ih => exact .step first (ih y)

/-- If every primitive change keeps the ring-3 invariant and the IDT, so
    does every run of them. -/
theorem Steps.sound {issues a b} (h : Steps issues a b)
    {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
    (primitive : ∀ c c', issues c c' → UnifiedRing3Inv c kf vb kcs uis →
      UnifiedRing3Inv c' kf vb kcs uis ∧ c'.idt = c.idt)
    (inv : UnifiedRing3Inv a kf vb kcs uis) :
    UnifiedRing3Inv b kf vb kcs uis ∧ b.idt = a.idt := by
  induction h with
  | refl => exact ⟨inv, rfl⟩
  | step first _ ih =>
    have p := primitive _ _ first inv
    have q := ih p.1
    exact ⟨q.1, q.2.trans p.2⟩

/-- One allowed paging effect, as a state change. Models whose primitive
    steps are single physical writes use this as `issues`. -/
def EffectStep (kf : BitVec 64 → Prop) (c c' : UnifiedCpuState) : Prop :=
  ∃ eff, PagingEffectAllowed c kf eff ∧ c' = applyPagingEffect c eff

theorem EffectStep.sound {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
    {c c' : UnifiedCpuState} (h : EffectStep kf c c') (inv : UnifiedRing3Inv c kf vb kcs uis) :
    UnifiedRing3Inv c' kf vb kcs uis ∧ c'.idt = c.idt := by
  obtain ⟨eff, ok, rfl⟩ := h
  exact paging_effect_preserves c kf vb kcs uis inv eff ok

theorem failed_walk_rejected (cpu : UnifiedCpuState) (va pf w v)
    (miss : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt va (userWrite cpu) = none) :
    ¬ EffectAllowed cpu (.userStore va pf w v) := by
  intro h
  have := miss.symm.trans h.1; contradiction

open arch_x86_core in
structure X86HwModel where
  H : Type
  E : Type
  Fx : Type
  FS : Type
  G : Type
  hwInst : hardware.Hardware H Fx FS G
  eInst : paging.Entry E
  liftInput : UnifiedCpuState → Nat →
    (H × core_state.CoreState × Array E 1048576#usize ×
     arch_abi.Regs × Bool × Bool × call.Request E Fx)
  /-- Physical snapshot includes the mutable recursive table slice. -/
  memory : H → core_state.CoreState → Array E 1048576#usize → UnifiedMem
  /-- The CPU's paging registers (`CR3`, mode, PAE PDPT registers) in this
      hardware state. -/
  paging : H → core_state.CoreState → Array E 1048576#usize →
    BitVec 64 × PagingMode × (Fin 4 → BitVec 64)
  /-- Physical frame backing each page of the recursive table array. -/
  tableFrame : H → core_state.CoreState → Array E 1048576#usize → Nat → BitVec 64
  /-- Backend well-formedness at a primitive boundary (including the active
      address space and frame-supply state). -/
  active : UnifiedCpuState → Nat → H → core_state.CoreState → Array E 1048576#usize → Prop
  /-- The logical frame after the assembly/ESPFIX return sequence. -/
  returnFrame : H → arch_abi.Frame64 → Bool → arch_abi.Frame64
  /-- The primitive physical state changes the glue performs. -/
  issues : UnifiedCpuState → UnifiedCpuState → Prop
  kernelHandler : UnifiedCpuState → Nat → UnifiedCpuState

def GuestFrame (frame : arch_x86_core.arch_abi.Frame64) : Prop :=
  (frame.rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (frame.cs.bv &&& 3#64) = 3#64

def KernelFrame (frame : arch_x86_core.arch_abi.Frame64) : Prop :=
  frame.cs.val = arch_x86_core.descriptors.RING1_CS.val ∧
  frame.rflags.bv &&& 0x20000#64 = 0#64

/-- A changed recursive slot needs a physical page-table write, even when
    the hardware object itself did not change. Legacy slots share a word. -/
def EntriesRecorded {E : Type} (inst : arch_x86_core.paging.Entry E)
    (tableFrame : Nat → BitVec 64) (before after : Array E 1048576#usize) (mem : UnifiedMem) :
    Prop :=
  ∀ (i : Nat) (old new : E), before.val[i]? = some old → after.val[i]? = some new →
    old ≠ new →
    ∃ (wide : Bool) (raw : Std.U64),
      inst.is_pae = ok wide ∧ inst.raw new = ok raw ∧
      let pf := tableFrame (if wide then i / 512 else i / 1024)
      let w := if wide then i % 512 else i % 1024 / 2
      let word := mem pf w
      (if wide then word else (readUnified32 mem pf (i % 1024)).setWidth 64) = raw.bv

open arch_x86_core

abbrev Tables (M : X86HwModel) := Array M.E 1048576#usize
abbrev State := core_state.CoreState
abbrev Regs := arch_abi.Regs

structure Start (M : X86HwModel) where
  cpu : UnifiedCpuState
  vec : Nat
  initial : Tables M

variable {M : X86HwModel}

/-- `cpu` with its memory and paging registers read from a hardware state. -/
def X86HwModel.view (M : X86HwModel) (cpu : UnifiedCpuState) (h : M.H) (st : State)
    (e : Tables M) : UnifiedCpuState :=
  { cpu with mem := M.memory h st e, cr3 := (M.paging h st e).1,
             pagingMode := (M.paging h st e).2.1, paePdpt := (M.paging h st e).2.2 }

def Start.now (s : Start M) (h : M.H) (st : State) (e : Tables M) : UnifiedCpuState :=
  M.view s.cpu h st e

structure Snapshot (s : Start M) (h : M.H) (st : State) (e : Tables M) : Prop where
  active : M.active s.cpu s.vec h st e
  kernel : KernelFrame st.ring1_regs.frame
  bounds : SupplyBounds st.supply st.input
  recorded : EntriesRecorded M.eInst (M.tableFrame h st e) s.initial e (M.memory h st e)

/-- A local operation whose physical change is a run of primitive steps,
    whichever variables (hardware, core state, table array) it wrote. -/
structure Moves (s : Start M) (h : M.H) (st : State) (e : Tables M)
    (h' : M.H) (st' : State) (e' : Tables M) (maySwitch : Bool := false) : Prop where
  stable : maySwitch = false → st'.paging.mode = st.paging.mode
  post : Snapshot s h' st' e'
  /-- Only complete operations preserve the recursive mapping. A raw slot
      edit inside a multi-step operation need not preserve it. -/
  commit : Coupled (s.now h st e) M.eInst e →
    Steps M.issues (s.now h st e) (s.now h' st' e') ∧ Coupled (s.now h' st' e') M.eInst e'

theorem Snapshot.stay {s : Start M} {h st e} (a : Snapshot s h st e) :
    Moves s h st e h st e :=
  ⟨fun _ => rfl, a, fun c => ⟨.refl _, c⟩⟩

theorem Moves.thenDo {s : Start M} {h st e h' st' e' h'' st'' e''}
    {x y : Bool} (a : Moves s h st e h' st' e' x) (b : Moves s h' st' e' h'' st'' e'' y) :
    Moves s h st e h'' st'' e'' (x || y) := by
  refine ⟨?_, b.post, fun c => ?_⟩
  · intro same
    obtain ⟨hx, hy⟩ := Bool.or_eq_false_iff.mp same
    exact (b.stable hy).trans (a.stable hx)
  obtain ⟨first, mid⟩ := a.commit c
  obtain ⟨last, final⟩ := b.commit mid
  exact ⟨first.append last, final⟩

/-- A **coherent** step: the state after it is still a snapshot, but its
    physical change is not claimed to be allowed. Glue methods whose safety
    depends on arguments the core chooses (page-table entries, roots, the
    temporary window, mode switches) promise only this. Turning a `Logs`
    into a `Moves` is a claim about the core and lives in `CoreSteps`. -/
structure Logs (s : Start M) (h : M.H) (st : State) (e : Tables M)
    (h' : M.H) (st' : State) (e' : Tables M) (maySwitch : Bool := false) : Prop where
  stable : maySwitch = false → st'.paging.mode = st.paging.mode
  post : Snapshot s h' st' e'

/-- Every allowed step is also coherent. -/
theorem Moves.logs {s : Start M} {h st e h' st' e'} {x : Bool}
    (a : Moves s h st e h' st' e' x) : Logs s h st e h' st' e' x :=
  ⟨a.stable, a.post⟩

theorem Logs.thenDo {s : Start M} {h st e h' st' e' h'' st'' e''}
    {x y : Bool} (a : Logs s h st e h' st' e' x) (b : Logs s h' st' e' h'' st'' e'' y) :
    Logs s h st e h'' st'' e'' (x || y) := by
  refine ⟨?_, b.post⟩
  intro same
  obtain ⟨hx, hy⟩ := Bool.or_eq_false_iff.mp same
  exact (b.stable hy).trans (a.stable hx)

/-- Mixed compositions downgrade to `Logs`. -/
theorem Moves.thenLogs {s : Start M} {h st e h' st' e' h'' st'' e''}
    {x y : Bool} (a : Moves s h st e h' st' e' x) (b : Logs s h' st' e' h'' st'' e'' y) :
    Logs s h st e h'' st'' e'' (x || y) := a.logs.thenDo b

theorem Logs.thenMoves {s : Start M} {h st e h' st' e' h'' st'' e''}
    {x y : Bool} (a : Logs s h st e h' st' e' x) (b : Moves s h' st' e' h'' st'' e'' y) :
    Logs s h st e h'' st'' e'' (x || y) := a.thenDo b.logs

theorem Logs.thenLogs {s : Start M} {h st e h' st' e' h'' st'' e''}
    {x y : Bool} (a : Logs s h st e h' st' e' x) (b : Logs s h' st' e' h'' st'' e'' y) :
    Logs s h st e h'' st'' e'' (x || y) := a.thenDo b

instance {s : Start M} {h st e h' st' e'} {x : Bool} :
    Coe (Moves s h st e h' st' e' x) (Logs s h st e h' st' e' x) := ⟨Moves.logs⟩

def Ready (st : State) : Prop :=
  st.supply.core.fault_depth = 0#usize ∧
  6 ≤ st.supply.core.reserve.count.val ∧
  st.supply.core.reserve.count.val ≤ 64

theorem Ready.can_fault {st : State} (r : Ready st) :
    arch_abi.backend.page_supply_core.SupplyCore.can_fault st.supply.core = ok true := by
  obtain ⟨hd, hge, hle⟩ := r
  unfold arch_abi.backend.page_supply_core.SupplyCore.can_fault
    arch_abi.backend.page_supply_core.ReserveCore.len
    arch_abi.backend.page_supply_core.FAULT_PAGES
  simp only [hd, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  congr 1
  simp only [decide_eq_true_eq]
  change 6 ≤ (UScalar.cast .Usize st.supply.core.reserve.count).val
  rw [UScalar.cast_val_eq]
  rcases System.Platform.numBits_eq with hb | hb <;>
    simp only [UScalarTy.numBits, hb] <;> omega

/-- In VM86, CS is a segment number and can have any selector value. -/
def NonLong (r : Regs) : Prop :=
  r.frame.cs ≠ 0x33#u64 ∨ r.frame.rflags.bv &&& 0x20000#64 ≠ 0#64

/-- Recursive slot of `va` holds a present leaf for frame `pf` (the per-core
    high alias, written by `sync_high_user_alias_in`). -/
def KernelAlias (M : X86HwModel) (e : Tables M) (va : Usize) (pf : BitVec 64) : Prop :=
  ∃ t raw, e.val[va.val / 4096]? = some t ∧ M.eInst.present t = ok true ∧
    M.eInst.raw t = ok raw ∧ X86.PageWalk.frame64 raw.bv = pf

/-- A kernel store of `len` bytes at `va` stays in one page, and that page is
    a user page whose user-write walk succeeds in the current snapshot: `va`
    is the user address itself, or the kernel alias of the same frame. This is
    what lets the glue's store be a `userStore` effect. -/
def UserTarget (s : Start M) (h : M.H) (st : State) (e : Tables M) (va : Usize) (len : Nat) : Prop :=
  va.val % 4096 + len ≤ 4096 ∧
  ∃ (uva pf : BitVec 64), uva.toNat % 4096 = 0 ∧
    hwWalk (s.now h st e).pagingMode (toPhysMem (M.memory h st e)) (s.now h st e).cr3
      (s.now h st e).paePdpt uva (userWrite (s.now h st e)) = some pf ∧
    (uva.toNat = va.val / 4096 * 4096 ∨ KernelAlias M e va pf)

/-- The 8259 command and data ports. Port I/O elsewhere (e.g. the ISA DMA
    controller) can write physical memory, so it is not a free glue step. -/
def PicPort (p : U16) : Prop := p.val = 32 ∨ p.val = 33 ∨ p.val = 160 ∨ p.val = 161

/-- Keep the byte bound even during a raw edit. To issue a physical step
    from a coupled state the caller must also prove the actual user walk. -/
def CheckedTarget (s : Start M) (h : M.H) (st : State) (e : Tables M) (va : Usize) (len : Nat) : Prop :=
  va.val % 4096 + len ≤ 4096 ∧ (Coupled (s.now h st e) M.eInst e → UserTarget s h st e va len)

/-- Supply edits performed directly by the core outside allocation. -/
inductive SupplyEdit (sup : arch_abi.backend.page_supply.PageSupply) :
    arch_abi.backend.page_supply_core.SupplyCore → Prop where
  | enter {sc} : sup.core.fault_enter = ok sc → SupplyEdit sup sc
  | leave {sc} : sup.core.fault_exit = ok sc → SupplyEdit sup sc
  | retire {sc} (p : U64) :
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.retire
        sup p = ok (sup.core.returned_head, { sup with core := sc }) → SupplyEdit sup sc

/-- Obligations on extracted core functions that are not proved yet. Unlike
    `HwSpec`, nothing here is glue: each field is a claim about Rust in
    `arch-x86/core` and should eventually become a theorem. -/
structure CoreSteps (M : X86HwModel) : Prop where
  /-- A high (`>= 512 GiB`) write resolution returns the per-core alias of a
      frame the current user walk maps writable. Needs a refinement of
      `high_paging::resolve` against `walkLong4`. -/
  highAlias : ∀ {s : Start M} {h st e} (page : arch_abi.mapping.UserPage) {base h' st' e'},
    Snapshot s h st e → 549755813888 ≤ page.val →
    mapping.resolve_user_page_in M.hwInst.PageHardwareInst M.eInst h st e page true =
      ok (.Ok base, h', st', e') →
    Snapshot s h' st' e' →
    ∀ (addr : Usize) len, addr.val / 4096 = base.val / 4096 → addr.val % 4096 + len ≤ 4096 →
      CheckedTarget s h' st' e' addr len

  /- Write safety. Each field says: every physical write this Rust function
      makes (and records, see `Logs`) is allowed, so its `Logs` step is a
      `Moves` step. These need a core-state invariant (frames handed out by
      the supply are never table, descriptor or kernel frames) that
      `Snapshot` does not carry yet. -/

  /-- `live_paging::refresh_kernel_mappings_for`: kernel-root reload and the
      PAE PDPT `USER`-bit sync on the low root entries. -/
  refreshMappings : ∀ {s : Start M} {h st e h' p e'}, Snapshot s h st e →
    live_paging.refresh_kernel_mappings_for M.hwInst.PageHardwareInst M.eInst h st.paging e =
      ok (h', p, e') →
    Logs s h st e h' { st with paging := p } e' → Moves s h st e h' { st with paging := p } e'
  /-- `dispatch::toggle_mode_if_needed`: trampoline mapping, CR3 and paging-mode switch. -/
  toggleMode : ∀ {s : Start M} {h st e} r wide {to64 h' p e'}, Snapshot s h st e →
    dispatch.toggle_mode_if_needed M.hwInst M.eInst h st.paging e r wide = ok (to64, h', p, e') →
    Logs s h st e h' { st with paging := p } e' true → Moves s h st e h' { st with paging := p } e' true
  /-- `mapping::load_user_vcpu_in` (temporary-window and COW-table writes on the slow path). -/
  loadUserVcpu : ∀ {s : Start M} {h st e} va {v h' st' e'}, Snapshot s h st e →
    mapping.load_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va = ok (v, h', st', e') →
    Logs s h st e h' st' e' → Moves s h st e h' st' e'
  /-- `mapping::store_user_vcpu_in`. -/
  storeUserVcpu : ∀ {s : Start M} {h st e} va val {h' st' e'}, Snapshot s h st e →
    mapping.store_user_vcpu_in M.hwInst.PageHardwareInst M.eInst h st e va val = ok (h', st', e') →
    Logs s h st e h' st' e' → Moves s h st e h' st' e'
  /-- `mapping::write_user_bytes`. -/
  writeUserBytes : ∀ {s : Start M} {h st e} va bs {b h' st' e'}, Snapshot s h st e →
    mapping.write_user_bytes M.hwInst.PageHardwareInst M.eInst h st e va bs = ok (b, h', st', e') →
    Logs s h st e h' st' e' → Moves s h st e h' st' e'
  /-- `mapping::write_fault_context`. -/
  writeFaultContext : ∀ {s : Start M} {h st e} va bs {b h' st' e'}, Snapshot s h st e →
    mapping.write_fault_context M.hwInst.PageHardwareInst M.eInst h st e va bs = ok (b, h', st', e') →
    Logs s h st e h' st' e' → Moves s h st e h' st' e'
  /-- `high_paging::fault`. -/
  highFault : ∀ {s : Start M} {h st e} addr err {b h' st' e'}, Snapshot s h st e →
    high_paging.fault M.hwInst.PageHardwareInst M.eInst h st e addr err = ok (b, h', st', e') →
    Logs s h st e h' st' e' → Moves s h st e h' st' e'
  /-- `live_paging::handle_low_pf`. -/
  lowFault : ∀ {s : Start M} {h st e} addr err legacy {b h' st' e'}, Snapshot s h st e →
    live_paging.handle_low_pf M.hwInst.PageHardwareInst M.eInst h st e addr err legacy =
      ok (b, h', st', e') →
    Logs s h st e h' st' e' → Moves s h st e h' st' e'

/-- Trap entry and the hardware methods used by the dispatch loop. -/
structure HwSpec (M : X86HwModel) (kf : BitVec 64 → Prop) (vb : BitVec 32)
    (kcs uis : BitVec 16) (pae : Bool) : Prop where
  /-- Unproved core obligations, kept apart from the glue fields below. -/
  core : CoreSteps M
  /-- Every primitive glue state change keeps the ring-3 invariant and the IDT. -/
  primitive : ∀ c c', M.issues c c' → UnifiedRing3Inv c kf vb kcs uis →
    UnifiedRing3Inv c' kf vb kcs uis ∧ c'.idt = c.idt
  entry : ∀ cpu vec, ResumeSafe cpu kf vb kcs uis pae →
    let (h, st, e, r, vm, wide, _) := M.liftInput cpu vec
    M.view cpu h st e = cpu ∧
    Snapshot ⟨cpu, vec, e⟩ h st e ∧ Coupled cpu M.eInst e ∧ Ready st ∧
    r.int_num.val = vec % 256 ∧ r.frame.cs.bv.setWidth 16 = cpu.cs ∧
    r.frame.rflags.bv = cpu.rflags ∧
    (vm = true ↔ cpu.rflags &&& 0x20000#64 ≠ 0#64) ∧
    (wide = true ↔ cpu.pagingMode = .long64) ∧ (wide = true ↔ st.paging.mode = .Compat) ∧
    (st.paging.mode = .Legacy → NonLong r)
  time : ∀ {s : Start M} {h st e} stage, Snapshot s h st e →
    ∃ h', M.hwInst.time h stage = ok h' ∧ Moves s h st e h' st e
  vme : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ b, M.hwInst.vme_enabled h = ok b
  save : ∀ {s : Start M} {h st e} r, Snapshot s h st e →
    ∃ h', M.hwInst.save_guest h st.ring1_regs.rdx r = ok h' ∧ Moves s h st e h' st e

  cr2 : ∀ {s : Start M} {h st e} compat, Snapshot s h st e →
    ∃ addr, M.hwInst.InterruptHardwareInst.read_cr2 h compat = ok addr
  dr6 : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ detail, M.hwInst.read_dr6 h = ok detail
  clearDr6 : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.write_dr6 h 0#u32 = ok h' ∧ Moves s h st e h' st e

  controller : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ c, M.hwInst.InterruptHardwareInst.irq_controller h = ok c
  eoi : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.InterruptHardwareInst.lapic_eoi h = ok h' ∧ Moves s h st e h' st e
  x2eoi : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.InterruptHardwareInst.write_msr h 2059#u32 0#u64 = ok h' ∧ Moves s h st e h' st e
  queue : ∀ {s : Start M} {h st e} bit, Snapshot s h st e →
    ∃ h', M.hwInst.InterruptHardwareInst.queue_irq h bit = ok h' ∧ Moves s h st e h' st e
  readIO : ∀ {s : Start M} {h st e} reg, Snapshot s h st e →
    ∃ v h', M.hwInst.InterruptHardwareInst.read_ioapic h reg = ok (v, h') ∧ Moves s h st e h' st e
  writeIO : ∀ {s : Start M} {h st e} reg v, Snapshot s h st e →
    ∃ h', M.hwInst.InterruptHardwareInst.write_ioapic h reg v = ok h' ∧ Moves s h st e h' st e
  outb : ∀ {s : Start M} {h st e} port val, Snapshot s h st e → PicPort port →
    ∃ h', M.hwInst.InterruptHardwareInst.outb h port val = ok h' ∧ Moves s h st e h' st e
  inb : ∀ {s : Start M} {h st e} port, Snapshot s h st e → PicPort port →
    ∃ v h', M.hwInst.InterruptHardwareInst.inb h port = ok (v, h') ∧ Moves s h st e h' st e

  generation : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ i, M.hwInst.PageHardwareInst.generation h = ok i
  lock : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ g, M.hwInst.PageHardwareInst.lock h = ok g
  reload : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.reload_kernel_root M.eInst h = ok h' ∧ Moves s h st e h' st e
  bits : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ b, M.hwInst.PageHardwareInst.physical_bits h = ok b
  flush : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.flush_tlb h = ok h' ∧ Moves s h st e h' st e
  gdt : ∀ {s : Start M} {h st e} slot, Snapshot s h st e → slot < descriptors.GDT_ENTRIES →
    ∃ v, M.hwInst.segmentsSegmentHardwareInst.read_gdt h slot = ok v
  ldt : ∀ {s : Start M} {h st e} offset, Snapshot s h st e →
    ∃ v, M.hwInst.segmentsSegmentHardwareInst.read_ldt h offset = ok v
  /-- Dense core id below `MAX_CORES` (asserted by `set_core_id`). -/
  coreId : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ id, M.hwInst.segmentsSegmentHardwareInst.current_core_id h = ok id ∧ id.val < 64
  espfixReturn : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ v, M.hwInst.segmentsSegmentHardwareInst.espfix_return h = ok v
  /-- Filling this core's ESPFIX slot only writes kernel data. -/
  espfix : ∀ {s : Start M} {h st e} id slot, Snapshot s h st e → id.val < 64 →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.write_espfix h id slot = ok h' ∧ Moves s h st e h' st e
  /-- The assembly tail must recover the logical frame on actual successful
      handoffs. The premise supplies both executions. In particular we do not
      require an inverse on arbitrary interrupted ESPFIX continuations. -/
  returnFrame : ∀ {cpu vec h st e r vm wide req to64 h' st' e' r' back final prepared},
    ResumeSafe cpu kf vb kcs uis pae →
    M.liftInput cpu vec = (h, st, e, r, vm, wide, req) →
    dispatch.dispatch M.hwInst M.eInst h st e r .Guest vm wide req = ok (to64, h', st', e', r', back) →
    segments.prepare_return M.hwInst.segmentsSegmentHardwareInst h' r'.frame to64 = ok (final, prepared) →
    M.returnFrame final prepared to64 = r'.frame
  /-- Serializing a `Regs` struct to its byte representation never fails and
      fits within a single 4 KiB page. -/
  regsBytes : ∀ r, ∃ bs, M.hwInst.regs_bytes r = ok bs ∧ bs.length ≤ 4096
  /-- The entry format matches the boot configuration's `pae`. -/
  kind : M.eInst.is_pae = ok pae
  /-- The page-table entry type (`Entry32` or `Entry64`) has total accessors
      and standard PAE/legacy entries-per-page geometry. -/
  entryPae : ∃ b, M.eInst.is_pae = ok b ∧ M.eInst.epp = ok (if b then 512#usize else 1024#usize)
  entryDefault : ∃ x, M.eInst.coredefaultDefaultInst.default = ok x
  entryPresent : ∀ x, ∃ b, M.eInst.present x = ok b
  entryRaw : ∀ x, ∃ v, M.eInst.raw x = ok v
  entrySetRaw : ∀ x v, ∃ y, M.eInst.set_raw x v = ok y
  entryLoad : ∀ x, ∃ v, M.eInst.load x = ok v
  entryFromRaw : ∀ v, ∃ x, M.eInst.from_raw v = ok x
  entryNew : ∀ p rw u, ∃ x, M.eInst.new p rw u = ok x
  entryPage : ∀ x, ∃ p, M.eInst.page x = ok p ∧ p.val < 2 ^ 40
  entryWritable : ∀ x, ∃ b, M.eInst.hw_writable x = ok b
  entryForeign : ∀ x, ∃ b, M.eInst.is_foreign_entry x = ok b
  entryOwns : ∀ x, ∃ b, M.eInst.owns_frame_entry x = ok b
  entryClearHwWritable : ∀ x, ∃ y, M.eInst.clear_hw_writable_entry x = ok y
  entryWithHwWritable : ∀ x, ∃ y, M.eInst.with_hw_writable_entry x = ok y
  entryRemapWritable : ∀ x p, ∃ y, M.eInst.remap_writable_entry x p = ok y
  entryFromNeBytes : ∀ s, (M.eInst.is_pae = ok true → s.length = 8) →
    (M.eInst.is_pae = ok false → s.length = 4) → ∃ x, M.eInst.from_ne_bytes s = ok x
  entryWriteNeBytes : ∀ x s, (M.eInst.is_pae = ok true → s.length = 8) →
    (M.eInst.is_pae = ok false → s.length = 4) →
    ∃ s', M.eInst.write_ne_bytes x s = ok s' ∧ s'.length = s.length
  entrySwap : ∀ t raw, ∃ old t', M.eInst.swap t raw = ok (old, t')
  storeKernelRoot : ∀ {s : Start M} {h st e} idx entry, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.store_kernel_root M.eInst h idx entry = ok h' ∧
      Logs s h st e h' st e
  publishGeneration : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.publish_generation h = ok h' ∧ Moves s h st e h' st e
  setEntry : ∀ {s : Start M} {h st e} (idx : Usize) (v : M.E), Snapshot s h st e →
    idx.val < 1048576 → Logs s h st e h st (Array.from_slice e (Slice.set (Array.to_slice e) idx v))
  setCpuPaging : ∀ {s : Start M} {h st e} (p : paging.CpuPaging), Snapshot s h st e →
    p.mode = st.paging.mode → Logs s h st e h { st with paging := p } e
  validPdpt : ∀ {s : Start M} {h st e bits}, Snapshot s h st e →
    M.hwInst.PageHardwareInst.physical_bits h = ok bits →
    32 ≤ bits.val ∧ bits.val ≤ 52 ∧
    ∀ (idx : Usize) (t : M.E) (raw : U64), idx.val < 1048576 →
      e.val[idx.val]? = some t → M.eInst.raw t = ok raw →
      (raw &&& paging.ADDR_MASK_64).val < 2 ^ bits.val
  root : ∀ {s : Start M} {h st e} i, Snapshot s h st e →
    ∃ v, M.hwInst.PageHardwareInst.root h i = ok v
  setRoot : ∀ {s : Start M} {h st e} i v, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.set_root h i v = ok h' ∧ Logs s h st e h' st e
  swapTempEntry64 : ∀ {s : Start M} {h st e} ent, Snapshot s h st e →
    ∃ old h', M.hwInst.PageHardwareInst.swap_temp_entry
      paging.Entry64.Insts.Arch_x86_corePagingEntry h ent = ok (old, h') ∧
      Logs s h st e h' st e
  tempAddress : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.temp_address h = ok va ∧
      arch_abi.LOW_MEM_BASE.val ≤ va.val ∧ va.val / 4096 < 1048576 ∧ va.val + 4096 ≤ Usize.max
  tempBuffer : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ buf back, M.hwInst.PageHardwareInst.temp_buffer h = ok (buf, back) ∧
      ∀ buf', Logs s h st e (back buf') st e
  zeroAddress : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.zero_address h = ok va ∧
      va.val / 4096 < 1048576 ∧ va.val % 4096 = 0 ∧ va.val + 4095 ≤ Usize.max
  /-- The resident per-frame counts are hardware (`FrameRefs` on the hw
      handle): reading one always succeeds. -/
  supplyRefs : ∀ {s : Start M} {h st e} p, Snapshot s h st e →
    ∃ r, M.hwInst.PageHardwareInst.arch_abibackendpage_supplyFrameRefsInst.references h p = ok r
  /-- An atomic count increment: no page-table or user-memory effect. -/
  supplyRetain : ∀ {s : Start M} {h st e} p, Snapshot s h st e →
    ∃ b h', M.hwInst.PageHardwareInst.arch_abibackendpage_supplyFrameRefsInst.retain h p = ok (b, h') ∧
      Moves s h st e h' st e
  /-- An atomic count decrement: no page-table or user-memory effect. -/
  supplyRelease : ∀ {s : Start M} {h st e} p, Snapshot s h st e →
    ∃ b h', M.hwInst.PageHardwareInst.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique h p =
      ok (b, h') ∧ Moves s h st e h' st e
  /-- The backend preserves its physical view across a successful allocation.
      Success and counter arithmetic follow from the extracted Rust. -/
  allocated : ∀ {s : Start M} {h st e p next batch}, Snapshot s h st e →
    takePage st.supply st.input = ok (some p, next, batch) → SupplyBounds next batch →
    Moves s h st e h { st with supply := next, input := batch } e
  setSupplyCore : ∀ {s : Start M} {h st e} sc, Snapshot s h st e → SupplyEdit st.supply sc →
    Moves s h st e h { st with supply := { st.supply with core := sc } } e
  load : ∀ {s : Start M} {h st e} va, Snapshot s h st e →
    ∃ v, M.hwInst.PageHardwareInst.load h va = ok v
  /-- Only a `UserTarget` store is a step: the glue's `mov` is an allowed
      user store. -/
  store : ∀ {s : Start M} {h st e} va val, Snapshot s h st e → va.val % 4 = 0 →
    CheckedTarget s h st e va 4 →
    ∃ h', M.hwInst.PageHardwareInst.store h va val = ok h' ∧ Moves s h st e h' st e
  copyFrom : ∀ {s : Start M} {h st e} va bs, Snapshot s h st e →
    CheckedTarget s h st e va bs.length →
    ∃ h', M.hwInst.PageHardwareInst.copy_from h va bs = ok h' ∧ Moves s h st e h' st e
  readSlot : ∀ {s : Start M} {h st e} idx, Snapshot s h st e →
    ∃ v, M.hwInst.PageHardwareInst.read_slot h idx = ok v
  bufferAddress : ∀ {s : Start M} {h st e} bs, Snapshot s h st e →
    ∃ a, M.hwInst.PageHardwareInst.buffer_address h bs = ok a
  copyWindow : ∀ {s : Start M} {h st e} off buf len write, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.copy_window h off buf len write = ok h' ∧ Logs s h st e h' st e
  ipcAliasVa : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.ipc_alias_va h = ok va ∧
      arch_abi.LOW_MEM_BASE.val ≤ va.val ∧ va.val / 4096 < 1048576 ∧
      va.val % 4096 = 0 ∧ va.val + 4095 ≤ Usize.max
  invlpg : ∀ {s : Start M} {h st e} va, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.invlpg h va = ok h' ∧ Moves s h st e h' st e
  sampleFault : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ fs, M.hwInst.sample_fault h = ok fs
  trampolinePage : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ p, M.hwInst.PageHardwareInst.trampoline_page h = ok p
  pml4Address : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.pml4_address h = ok va ∧ va.val / 4096 < 1048576
  pdptAddress : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.pdpt_address h st.paging = ok va ∧ va.val / 4096 < 1048576
  interruptsEnabled : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ b, M.hwInst.segmentsSegmentHardwareInst.interrupts_enabled h = ok b
  cli : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.cli h = ok h' ∧ Moves s h st e h' st e
  sti : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.sti h = ok h' ∧ Moves s h st e h' st e
  switchMode : ∀ {s : Start M} {h st e} cr3, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.switch_mode h cr3 = ok h' ∧ Logs s h st e h' st e
  rdmsr : ∀ {s : Start M} {h st e} msr, Snapshot s h st e →
    ∃ v, M.hwInst.segmentsSegmentHardwareInst.rdmsr h msr = ok v
  loadIdt64 : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.load_idt64 h = ok h' ∧ Moves s h st e h' st e
  loadIdt32 : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.load_idt32 h = ok h' ∧ Moves s h st e h' st e
  loadTask : ∀ {s : Start M} {h st e} slot sel, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.load_task h slot sel = ok h' ∧ Moves s h st e h' st e
  clearRspHigh : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.clear_rsp_high h = ok h' ∧ Moves s h st e h' st e
  modeActive : ∀ {s : Start M} {h st e} (active : Bool), Snapshot s h st e →
    Logs s h st e h { st with paging := { st.paging with mode := if active then .Compat else .Pae } } e true

theorem HwSpec.supplyTakePage {M : X86HwModel} {kf vb kcs uis pae}
    (hw : HwSpec M kf vb kcs uis pae) :
    ∀ {s : Start M} {h st e}, Snapshot s h st e →
    st.supply.core.fault_depth ≠ 0#usize → 1 ≤ st.supply.core.reserve.count.val →
    ∃ p sup' inp',
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
        st.supply st.input = ok (some p, sup', inp') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      sup'.core.reserve.count.val = st.supply.core.reserve.count.val - 1 ∧
      sup'.core.fault_pages_current.val = st.supply.core.fault_pages_current.val + 1 ∧
      Moves s h st e h { st with supply := sup', input := inp' } e := by
  intro s h st e pre depth pos
  obtain ⟨p, next, run, hd, hr, hc, _, bounds⟩ := take_reserve pre.bounds depth pos
  exact ⟨p, next, st.input, run, hd, hr, hc, hw.allocated pre run bounds⟩

theorem HwSpec.supplyPageAvailable {M : X86HwModel} {kf vb kcs uis pae}
    (hw : HwSpec M kf vb kcs uis pae) :
    ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ b, arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.page_available
      st.supply st.input = ok b ∧
    (b = true → ∃ p sup' inp',
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
        st.supply st.input = ok (some p, sup', inp') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      (st.supply.core.fault_depth = 0#usize → sup'.core.reserve.count = st.supply.core.reserve.count) ∧
      Moves s h st e h { st with supply := sup', input := inp' } e) := by
  intro s h st e pre
  obtain ⟨b, avail, take⟩ := take_available pre.bounds
  refine ⟨b, avail, fun yes => ?_⟩
  obtain ⟨p, next, batch, run, hd, hr, hc, same, bounds⟩ := take yes
  exact ⟨p, next, batch, run, hd, hr, hc, same, hw.allocated pre run bounds⟩

theorem vm86_mode (r : Regs) (set : r.frame.rflags.bv &&& 0x20000#64 ≠ 0#64) :
    arch_abi.Regs.mode r = ok .VM86 := by
  have vm : arch_abi.eflags.VM_FLAG = ok 131072#u32 := by unfold arch_abi.eflags.VM_FLAG; rfl
  have flag : (r.frame.rflags &&& 0x20000#u64 != 0#u64) = true := by
    rw [bne_iff_ne]
    intro e
    apply set
    simpa [UScalar.bv_and] using congrArg UScalar.bv e
  have cast : Std.core.convert.num.FromU64U32.from 131072#u32 = 0x20000#u64 := by rfl
  simp only [arch_abi.Regs.mode, vm, lift, Std.bind_ok, cast, flag, ↓reduceIte]

/-- The extracted `Regs` accessors are total: they never fail. -/
theorem regs_mode_ok (r : Regs) : ∃ mode, arch_abi.Regs.mode r = ok mode := by
  have vm : arch_abi.eflags.VM_FLAG = ok 131072#u32 := by unfold arch_abi.eflags.VM_FLAG; rfl
  unfold arch_abi.Regs.mode
  simp only [lift, Std.bind_ok, vm]
  split
  · exact ⟨_, rfl⟩
  · split <;> exact ⟨_, rfl⟩

theorem regs_is_vm86_ok (r : Regs) : ∃ b, arch_abi.Regs.is_vm86 r = ok b := by
  obtain ⟨m, hm⟩ := regs_mode_ok r
  unfold arch_abi.Regs.is_vm86 arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
  rw [hm, Std.bind_ok]
  exact ⟨_, rfl⟩

theorem regs_code_seg_ok (r : Regs) : ∃ cs, arch_abi.Regs.code_seg r = ok cs :=
  ⟨_, rfl⟩

/-- Retiring a frame is plain extracted code: it pushes `frame` on the
    returned list and touches nothing else of the supply core. -/
theorem supply_retire_eq (sup : arch_abi.backend.page_supply.PageSupply) (frame : U64) :
    ∃ n, arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.retire
      sup frame = ok (sup.core.returned_head,
        { sup with core := { sup.core with returned_head := frame, returned_count := n } }) := by
  unfold arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.retire
    arch_abi.backend.page_supply.PageSupply.retire
  simp only [lift, Std.bind_ok]
  exact ⟨_, rfl⟩

/-- `SupplyCore.can_fault` is pure and total. -/
theorem can_fault_ok (c : arch_abi.backend.page_supply_core.SupplyCore) :
    ∃ b, arch_abi.backend.page_supply_core.SupplyCore.can_fault c = ok b := by
  unfold arch_abi.backend.page_supply_core.SupplyCore.can_fault
    arch_abi.backend.page_supply_core.ReserveCore.len
  split
  · exact ⟨_, rfl⟩
  · simp only [Std.bind_ok]; exact ⟨_, rfl⟩

end X86.RealDispatch
