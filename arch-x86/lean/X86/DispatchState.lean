import X86.SystemIsolation
import X86.CoreProofs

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
    page.val < arch_x86_core.x86_defs.KERNEL_BASE.val →
    (UScalar.cast .Usize page) / arch_x86_core.arch_abi.PAGE_SIZE = ok idx →
    arch_x86_core.live_paging.leaf_entry_fast eInst entries idx true = ok (some e) →
    eInst.present e = ok true →
    eInst.raw e = ok raw →
    arch_x86_core.paging.flags.USER = ok uflag →
    ((raw &&& uflag) != 0#u64) = true →
    eInst.hw_writable e = ok true →
    hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (userWrite cpu) =
      some (X86.PageWalk.frame64 raw.bv)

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
    (hdir : arch_x86_core.mapping.direct_page eInst entries page true = ok true) :
    ∃ pf,
      hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt page.bv (userWrite cpu) = some pf ∧
      ¬ isPtFrame cpu.mem cpu.pagingMode cpu.cr3 cpu.paePdpt pf ∧
      ¬ isDescFrame cpu pf := by
  obtain ⟨hlt, idx, e, raw, uflag, hidx, hleaf, hpres, hraw, huflag, hu, hwr⟩ :=
    X86.CoreProofs.mapping_direct_page_sound eInst entries page true hdir
  let pf := X86.PageWalk.frame64 raw.bv
  have hwalk := hmatch page idx e raw uflag hlt hidx hleaf hpres hraw huflag hu (hwr rfl)
  exact ⟨pf, hwalk, hinv.pt_frames_protected page.bv pf hwalk, hinv.desc_frames_protected page.bv pf hwalk⟩

/-- A trace records physical stores in issue order, including mixed data,
    bookkeeping and page-table writes. Each step sees the preceding stores. -/
inductive Replay (issues : UnifiedCpuState → PagingEffect → Prop) :
    UnifiedCpuState → List PagingEffect → UnifiedCpuState → Prop where
  | nil (cpu) : Replay issues cpu [] cpu
  | cons {cpu e es out} (step : issues cpu e)
      (rest : Replay issues (applyPagingEffect cpu e) es out) :
      Replay issues cpu (e :: es) out

theorem Replay.sound {issues cpu es out} (h : Replay issues cpu es out)
    {kf : BitVec 64 → Prop}
    (primitive : ∀ c e, issues c e → PagingEffectAllowed c kf e) :
    PagingEffectsAllowed kf cpu es ∧ applyPagingEffects cpu es = out := by
  induction h with
  | nil => exact ⟨trivial, rfl⟩
  | cons step _ ih => exact ⟨⟨primitive _ _ step, ih.1⟩, ih.2⟩

/-- Both checks matter. Equality with the observed log detects even writes
    that cancel, and replay rejects a missing state change independently. -/
structure Faithful (issues : UnifiedCpuState → PagingEffect → Prop)
    (cpu out : UnifiedCpuState) (observed recorded : List PagingEffect) : Prop where
  complete : recorded = observed
  replay : Replay issues cpu recorded out

theorem dropEffects_rejected {issues cpu out observed}
    (changed : observed ≠ [] ∨ out ≠ cpu) :
    ¬ Faithful issues cpu out observed [] := by
  intro h
  cases h.replay
  exact changed.elim (fun ne => ne h.complete.symm) (fun ne => ne rfl)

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
  /-- Physical frame backing each page of the recursive table array. -/
  tableFrame : H → core_state.CoreState → Array E 1048576#usize → Nat → BitVec 64
  /-- Backend well-formedness at a primitive boundary (including the active
      address space and frame-supply state). -/
  active : UnifiedCpuState → Nat → H → core_state.CoreState → Array E 1048576#usize → Prop
  extractEffects : H → core_state.CoreState → Array E 1048576#usize → List PagingEffect
  /-- Independent boundary observations, including temporary writes and
      the logical frame after the assembly/ESPFIX return sequence. -/
  physicalLog : H → core_state.CoreState → Array E 1048576#usize → List PagingEffect
  returnFrame : H → arch_abi.Frame64 → Bool → arch_abi.Frame64
  issues : UnifiedCpuState → PagingEffect → Prop
  kernelHandler : UnifiedCpuState → Nat → UnifiedCpuState

def GuestFrame (frame : arch_x86_core.arch_abi.Frame64) : Prop :=
  (frame.rflags.bv &&& 0x20000#64) ≠ 0#64 ∨ (frame.cs.bv &&& 3#64) = 3#64

def KernelFrame (frame : arch_x86_core.arch_abi.Frame64) : Prop :=
  frame.cs.val = arch_x86_core.descriptors.RING1_CS.val ∧
  frame.rflags.bv &&& 0x20000#64 = 0#64

/-- A changed recursive slot needs a physical page-table write, even when
    the hardware object itself did not change. Legacy slots share a word. -/
def EntriesRecorded {E : Type} (inst : arch_x86_core.paging.Entry E)
    (tableFrame : Nat → BitVec 64) (before after : Array E 1048576#usize) (mem : UnifiedMem)
    (es : List PagingEffect) : Prop :=
  ∀ (i : Nat) (old new : E), before.val[i]? = some old → after.val[i]? = some new →
    old ≠ new →
    ∃ (wide : Bool) (raw : Std.U64),
      inst.is_pae = ok wide ∧ inst.raw new = ok raw ∧
      let pf := tableFrame (if wide then i / 512 else i / 1024)
      let w := if wide then i % 512 else i % 1024 / 2
      let word := mem pf w
      (if wide then word else (readUnified32 mem pf (i % 1024)).setWidth 64) = raw.bv ∧
      (.leafPteWrite pf w word ∈ es ∨ .zeroedTableWrite pf w word ∈ es)

theorem empty_trace_preserves_slots {E : Type} {inst : arch_x86_core.paging.Entry E}
    {tableFrame before after mem} (recorded : EntriesRecorded inst tableFrame before after mem [])
    {i : Nat} {old new : E} (h : before.val[i]? = some old) (h' : after.val[i]? = some new) :
    old = new := by
  by_contra ne
  obtain ⟨_, _, _, _, _, logged⟩ := recorded i old new h h' ne
  simp at logged

open arch_x86_core

abbrev Tables (M : X86HwModel) := Array M.E 1048576#usize
abbrev State := core_state.CoreState
abbrev Regs := arch_abi.Regs

structure Start (M : X86HwModel) where
  cpu : UnifiedCpuState
  vec : Nat
  initial : Tables M

variable {M : X86HwModel}

def Start.now (s : Start M) (h : M.H) (st : State) (e : Tables M) : UnifiedCpuState :=
  { s.cpu with mem := M.memory h st e }

structure Snapshot (s : Start M) (h : M.H) (st : State) (e : Tables M) : Prop where
  active : M.active s.cpu s.vec h st e
  kernel : KernelFrame st.ring1_regs.frame
  coupled : EntriesMatchCpu (s.now h st e) M.eInst e
  recorded : EntriesRecorded M.eInst (M.tableFrame h st e) s.initial e
    (M.memory h st e) (M.extractEffects h st e)

/-- A local operation can only append writes. It must account for the
    difference between its two physical snapshots, including slice updates. -/
structure Moves (s : Start M) (h : M.H) (st : State) (e : Tables M)
    (h' : M.H) (st' : State) (e' : Tables M) (maySwitch : Bool := false) : Prop where
  stable : maySwitch = false → st'.paging.mode = st.paging.mode
  post : Snapshot s h' st' e'
  delta : ∃ writes, M.extractEffects h' st' e' = M.extractEffects h st e ++ writes ∧
    M.physicalLog h' st' e' = M.physicalLog h st e ++ writes ∧
    Replay M.issues (s.now h st e) writes (s.now h' st' e')

theorem Replay.append {issues c es d fs out} (a : Replay issues c es d)
    (b : Replay issues d fs out) : Replay issues c (es ++ fs) out := by
  induction a with
  | nil => exact b
  | cons step _ ih => exact .cons step (ih b)

theorem Snapshot.stay {s : Start M} {h st e} (a : Snapshot s h st e) :
    Moves s h st e h st e :=
  ⟨fun _ => rfl, a, [], by simp, by simp, .nil _⟩

theorem Moves.thenDo {s : Start M} {h st e h' st' e' h'' st'' e''}
    {x y : Bool} (a : Moves s h st e h' st' e' x) (b : Moves s h' st' e' h'' st'' e'' y) :
    Moves s h st e h'' st'' e'' (x || y) := by
  obtain ⟨xs, ex, px, hx⟩ := a.delta
  obtain ⟨ys, ey, py, hy⟩ := b.delta
  refine ⟨?_, b.post, xs ++ ys, by rw [ey, ex, List.append_assoc], by rw [py, px, List.append_assoc], hx.append hy⟩
  intro same
  obtain ⟨hx, hy⟩ := Bool.or_eq_false_iff.mp same
  exact (b.stable hy).trans (a.stable hx)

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

/-- Trap entry and the hardware methods used by the dispatch loop. -/
structure HwSpec (M : X86HwModel) (kf : BitVec 64 → Prop) (vb : BitVec 32)
    (kcs uis : BitVec 16) : Prop where
  primitive : ∀ c e, M.issues c e → PagingEffectAllowed c kf e
  entry : ∀ cpu vec, ResumeSafe cpu kf vb kcs uis →
    let (h, st, e, r, vm, wide, _) := M.liftInput cpu vec
    M.memory h st e = cpu.mem ∧ M.extractEffects h st e = [] ∧ M.physicalLog h st e = [] ∧
    Snapshot ⟨cpu, vec, e⟩ h st e ∧ Ready st ∧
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
  outb : ∀ {s : Start M} {h st e} port val, Snapshot s h st e →
    ∃ h', M.hwInst.InterruptHardwareInst.outb h port val = ok h' ∧ Moves s h st e h' st e
  inb : ∀ {s : Start M} {h st e} port, Snapshot s h st e →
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
  espfix : ∀ {s : Start M} {h st e} id slot, Snapshot s h st e →
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.write_espfix h id slot = ok h' ∧ Moves s h st e h' st e
  /-- The assembly tail must recover the logical frame on actual successful
      handoffs. The premise supplies both executions. In particular we do not
      require an inverse on arbitrary interrupted ESPFIX continuations. -/
  returnFrame : ∀ {cpu vec h st e r vm wide req to64 h' st' e' r' back final prepared},
    ResumeSafe cpu kf vb kcs uis →
    M.liftInput cpu vec = (h, st, e, r, vm, wide, req) →
    dispatch.dispatch M.hwInst M.eInst h st e r .Guest vm wide req = ok (to64, h', st', e', r', back) →
    segments.prepare_return M.hwInst.segmentsSegmentHardwareInst h' r'.frame to64 = ok (final, prepared) →
    M.returnFrame final prepared to64 = r'.frame
  /-- Serializing a `Regs` struct to its byte representation never fails and
      fits within a single 4 KiB page. -/
  regsBytes : ∀ r, ∃ bs, M.hwInst.regs_bytes r = ok bs ∧ bs.length ≤ 4096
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
      Moves s h st e h' st e
  publishGeneration : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.publish_generation h = ok h' ∧ Moves s h st e h' st e
  setEntry : ∀ {s : Start M} {h st e} (idx : Usize) (v : M.E), Snapshot s h st e →
    idx.val < 1048576 → Moves s h st e h st (Array.from_slice e (Slice.set (Array.to_slice e) idx v))
  setCpuPaging : ∀ {s : Start M} {h st e} (p : paging.CpuPaging), Snapshot s h st e →
    p.mode = st.paging.mode → Moves s h st e h { st with paging := p } e
  validPdpt : ∀ {s : Start M} {h st e bits}, Snapshot s h st e →
    M.hwInst.PageHardwareInst.physical_bits h = ok bits →
    32 ≤ bits.val ∧ bits.val ≤ 52 ∧
    ∀ (idx : Usize) (t : M.E) (raw : U64), idx.val < 1048576 →
      e.val[idx.val]? = some t → M.eInst.raw t = ok raw →
      (raw &&& paging.ADDR_MASK_64).val < 2 ^ bits.val
  root : ∀ {s : Start M} {h st e} i, Snapshot s h st e →
    ∃ v, M.hwInst.PageHardwareInst.root h i = ok v
  setRoot : ∀ {s : Start M} {h st e} i v, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.set_root h i v = ok h' ∧ Moves s h st e h' st e
  swapTempEntry64 : ∀ {s : Start M} {h st e} ent, Snapshot s h st e →
    ∃ old h', M.hwInst.PageHardwareInst.swap_temp_entry
      paging.Entry64.Insts.Arch_x86_corePagingEntry h ent = ok (old, h') ∧
      Moves s h st e h' st e
  tempAddress : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.temp_address h = ok va ∧
      arch_abi.LOW_MEM_BASE.val ≤ va.val ∧ va.val / 4096 < 1048576 ∧ va.val + 4096 ≤ Usize.max
  tempBuffer : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ buf back, M.hwInst.PageHardwareInst.temp_buffer h = ok (buf, back) ∧
      ∀ buf', Moves s h st e (back buf') st e
  zeroAddress : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ va, M.hwInst.PageHardwareInst.zero_address h = ok va ∧
      va.val / 4096 < 1048576 ∧ va.val % 4096 = 0 ∧ va.val + 4095 ≤ Usize.max
  supplyRefs : ∀ (sup : arch_abi.backend.page_supply.PageSupply) p,
    ∃ r, arch_abi.page_supply.FrameOwnership.references sup.ownership p = ok r
  supplyRetain : ∀ (sup : arch_abi.backend.page_supply.PageSupply) p,
    ∃ b, arch_abi.page_supply.FrameOwnership.retain sup.ownership p = ok b
  supplyPageAvailable : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    ∃ b, arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.page_available
      st.supply st.input = ok b ∧
    (b = true → ∃ p sup' inp',
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
        st.supply st.input = ok (some p, sup', inp') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val - 1 ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current.val ≤ st.supply.core.fault_pages_current.val + 1 ∧
      (st.supply.core.fault_depth = 0#usize → sup'.core.reserve.count = st.supply.core.reserve.count) ∧
      Moves s h st e h { st with supply := sup', input := inp' } e)
  supplyTakePage : ∀ {s : Start M} {h st e}, Snapshot s h st e →
    st.supply.core.fault_depth ≠ 0#usize → 1 ≤ st.supply.core.reserve.count.val →
    ∃ p sup' inp',
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
        st.supply st.input = ok (some p, sup', inp') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      sup'.core.reserve.count.val = st.supply.core.reserve.count.val - 1 ∧
      sup'.core.fault_pages_current.val = st.supply.core.fault_pages_current.val + 1 ∧
      Moves s h st e h { st with supply := sup', input := inp' } e
  supplyReleaseLink : ∀ {s : Start M} {h st e} p, Snapshot s h st e →
    ∃ o sup',
      arch_abi.backend.page_supply.PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.release_page_link
        st.supply p = ok (o, sup') ∧
      sup'.core.fault_depth = st.supply.core.fault_depth ∧
      st.supply.core.reserve.count.val ≤ sup'.core.reserve.count.val ∧
      sup'.core.fault_pages_current = st.supply.core.fault_pages_current ∧
      Moves s h st e h { st with supply := sup' } e
  setSupplyCore : ∀ {s : Start M} {h st e} sc, Snapshot s h st e →
    Moves s h st e h { st with supply := { st.supply with core := sc } } e
  load : ∀ {s : Start M} {h st e} va, Snapshot s h st e →
    ∃ v, M.hwInst.PageHardwareInst.load h va = ok v
  store : ∀ {s : Start M} {h st e} va val, Snapshot s h st e → va.val % 4 = 0 →
    ∃ h', M.hwInst.PageHardwareInst.store h va val = ok h' ∧ Moves s h st e h' st e
  copyFrom : ∀ {s : Start M} {h st e} va bs, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.copy_from h va bs = ok h' ∧ Moves s h st e h' st e
  readSlot : ∀ {s : Start M} {h st e} idx, Snapshot s h st e →
    ∃ v, M.hwInst.PageHardwareInst.read_slot h idx = ok v
  bufferAddress : ∀ {s : Start M} {h st e} bs, Snapshot s h st e →
    ∃ a, M.hwInst.PageHardwareInst.buffer_address h bs = ok a
  copyWindow : ∀ {s : Start M} {h st e} off buf len write, Snapshot s h st e →
    ∃ h', M.hwInst.PageHardwareInst.copy_window h off buf len write = ok h' ∧ Moves s h st e h' st e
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
    ∃ h', M.hwInst.segmentsSegmentHardwareInst.switch_mode h cr3 = ok h' ∧ Moves s h st e h' st e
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
    Moves s h st e h { st with paging := { st.paging with mode := if active then .Compat else .Pae } } e true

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

/-- `SupplyCore.can_fault` is pure and total. -/
theorem can_fault_ok (c : arch_abi.backend.page_supply_core.SupplyCore) :
    ∃ b, arch_abi.backend.page_supply_core.SupplyCore.can_fault c = ok b := by
  unfold arch_abi.backend.page_supply_core.SupplyCore.can_fault
    arch_abi.backend.page_supply_core.ReserveCore.len
  split
  · exact ⟨_, rfl⟩
  · simp only [Std.bind_ok]; exact ⟨_, rfl⟩

end X86.RealDispatch
