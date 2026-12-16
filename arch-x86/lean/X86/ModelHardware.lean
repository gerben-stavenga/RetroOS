import X86.WindowModel
import X86.Proofs

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.PagingIsolation X86.SystemIsolation
open X86.SelfMap (SelfMapped)
open scoped Classical

-- ============================================================================
-- Concrete effect-logging `PageHardware` model (`ModelHw` / `modelPageHw`)
-- ============================================================================

inductive HwEvent where
  | copyFrom (va : Usize) (bytes : Slice U8)
  | tempWrite (bytes : Array U8 4096#usize)
  | store (va : Usize) (val : U32)
  | copyWindow (off : Usize) (buf : live_paging.KernelBuffer) (len : Usize) (w : Bool)
  | storeKernelRoot (idx : Usize) (raw : U64)
  | reloadKernelRoot
  | setRoot (idx : Usize) (e : paging.Entry64)
  | writeSlot (idx : Usize) (e : paging.Entry64)
  | writeCr3 (cr3 : U32)
  | flushTlb
  | invlpg (a : Usize)
  | publishGen
  | writeLink (page next : U64)

structure ModelHw where
  cpu : UnifiedCpuState
  tlb : Nat → LiveEntries.Dirty
  log : List HwEvent
  target : Usize → BitVec 64

def store32 (h : ModelHw) (va : Usize) (value : U32) : PagingEffect :=
  let pf := h.target va
  let w := va.val % 4096 / 8
  let old := h.cpu.mem pf w
  let v := value.bv.setWidth 64
  let word :=
    if va.val % 8 = 0 then (old &&& 0xFFFFFFFF00000000#64) ||| v
    else (old &&& 0x00000000FFFFFFFF#64) ||| (v <<< 32)
  .data (.userStore (BitVec.ofNat 64 va.val) pf w word)

def modelStore (h : ModelHw) (va : Usize) (value : U32) : ModelHw :=
  { h with
    cpu := applyPagingEffect h.cpu (store32 h va value)
    log := .store va value :: h.log
    tlb := fun p => LiveEntries.mark (h.tlb p) (h.target va) (va.val % 4096 / 8)
    }

def modelSupplyMemOps : arch_abi.backend.page_supply_core.SupplyMemOps ModelHw where
  read_link h _ := ok (0#u64, h)
  write_link h page next := ok { h with log := .writeLink page next :: h.log }

/-- Frame counts of the model: every frame is singly owned and never the last
    reference released (the model has no resident count array). -/
def modelFrameRefs : arch_abi.backend.page_supply.FrameRefs ModelHw where
  references _ _ := ok 1#u32
  retain h _ := ok (true, h)
  release_unless_unique h _ := ok (false, h)

/-- Marshal a physical frame in x86 byte order. -/
def frameBytes (mem : UnifiedMem) (f : BitVec 64) : Array U8 4096#usize :=
  Array.make 4096#usize (List.ofFn (fun i : Fin 4096 =>
    ⟨BitVec.setWidth 8 (mem f (i.val / 8) >>> (i.val % 8 * 8))⟩))
    (by rw [List.length_ofFn]; rfl)

theorem frameBytes_word (mem : UnifiedMem) (f : BitVec 64) (k : Nat) (bound : k < 512) :
    (X86.Proofs.decodeEntry64 (frameBytes mem f) k).bv = mem f k := by
  have byte : ∀ j, j < 8 → ((frameBytes mem f).val[k*8+j]!).bv =
      BitVec.setWidth 8 (mem f k >>> (j*8)) := by
    intro j hj
    unfold frameBytes Array.make
    rw [Array.from_val, List.getElem!_eq_getElem?_getD,
      List.getElem?_eq_getElem (by rw [List.length_ofFn]; omega),
      Option.getD_some, List.getElem_ofFn]
    simp only [show (k*8+j)/8 = k by omega, show (k*8+j)%8 = j by omega]
  unfold X86.Proofs.decodeEntry64
  dsimp only
  rw [byte 0 (by decide),byte 1 (by decide),byte 2 (by decide),byte 3 (by decide),
      byte 4 (by decide),byte 5 (by decide),byte 6 (by decide),byte 7 (by decide)]
  generalize mem f k = v
  clear * - v
  bv_decide

def commitFrame (mem : UnifiedMem) (f : BitVec 64) (buf : Array U8 4096#usize) : UnifiedMem :=
  fun g i => if g = f ∧ i < 512 then (X86.Proofs.decodeEntry64 buf i).bv else mem g i

theorem commitFrame_read (mem : UnifiedMem) (f : BitVec 64) :
    commitFrame mem f (frameBytes mem f) = mem := by
  funext g i
  unfold commitFrame
  split
  · next h => rw [h.1, frameBytes_word mem f i h.2]
  · rfl

def tempVA : Usize := 0xFF000000#usize

/-- The temporary page's translation, defined only while no word of its
    walk was written since the page was last invalidated. -/
def tempWalk (h : ModelHw) :=
  if LiveEntries.fresh h.cpu (h.tlb (tempVA.val / 4096)) (BitVec.ofNat 64 tempVA.val) then
    LiveEntries.walk h.cpu (BitVec.ofNat 64 tempVA.val) LiveEntries.kernelWrite
  else none

open Classical in
/-- Returning changed bytes writes the frame; unchanged bytes write nothing. -/
noncomputable def modelBorrow (h : ModelHw) (f : BitVec 64) :=
  (frameBytes h.cpu.mem f, fun bytes =>
    { h with log := .tempWrite bytes :: h.log,
             cpu := { h.cpu with mem := commitFrame h.cpu.mem f bytes },
             tlb := fun p => if bytes = frameBytes h.cpu.mem f then h.tlb p
               else LiveEntries.markFrame (h.tlb p) f })

noncomputable def modelPageHw : hardware.PageHardware ModelHw Unit paging.Entry64 where
  LiveEntriesInst := {
    pagingEntryInst := paging.Entry64.Insts.Arch_x86_corePagingEntry
    load_entry h := LiveEntries.physical64.load_entry (h.cpu, h.tlb)
    swap_entry h i v := do
      let (old, s) ← LiveEntries.physical64.swap_entry (h.cpu, h.tlb) i v
      ok (old, {h with cpu := s.1, tlb := s.2})
  }
  arch_abibackendpage_supply_coreSupplyMemOpsInst := modelSupplyMemOps
  arch_abibackendpage_supplyFrameRefsInst := modelFrameRefs
  lock _ := ok ()
  generation _ := ok 0#u32
  publish_generation h := ok { h with log := .publishGen :: h.log }
  physical_bits _ := ok 36#u32
  zero_address _ := ok 0#usize
  store_kernel_root inst h idx e := do
    let raw ← inst.raw e
    ok { h with log := .storeKernelRoot idx raw :: h.log }
  reload_kernel_root _ h := ok { h with log := .reloadKernelRoot :: h.log }
  pml4_address _ := ok 0#usize
  temp_address _ := ok tempVA
  trampoline_page _ := ok 0#u64
  heap_base _ := ok 0xC1000000#usize
  heap_end _ := ok 0xF8000000#usize
  ipc_alias_va _ := ok 0xFF001000#usize
  read_cr3 _ := ok 0#u32
  flush_tlb h := ok { h with log := .flushTlb :: h.log, tlb := fun _ => LiveEntries.clean }
  invlpg h a := ok { h with
    log := .invlpg a :: h.log
    tlb := fun p => if p = a.val / 4096 then LiveEntries.clean else h.tlb p }
  temp_buffer h := match tempWalk h with
    | none => fail .panic
    | some f => ok (modelBorrow h f)
  write_cr3 h cr3 := ok { h with log := .writeCr3 cr3 :: h.log, tlb := fun _ => LiveEntries.clean }
  pdpt_address _ _ := ok 0#usize
  buffer_address _ _ := ok 0#usize
  copy_from h va bytes := ok { h with log := .copyFrom va bytes :: h.log }
  load _ _ := ok 0#u32
  store h va val :=
    if va.val % 4 = 0 then ok (modelStore h va val)
    else fail .panic
  root h idx := ok ⟨h.cpu.mem h.cpu.cr3 idx.val⟩
  set_root h idx e := ok { h with log := .setRoot idx e :: h.log, cpu := {h.cpu with mem := writeUnifiedMem h.cpu.mem h.cpu.cr3 idx.val e.bv}, tlb := fun p => LiveEntries.mark (h.tlb p) h.cpu.cr3 idx.val }
  read_slot _ _ := ok 0#u64
  write_slot h idx e := ok { h with log := .writeSlot idx e :: h.log }
  rodata _ := ok { start := 0#usize, «end» := 0#usize }
  copy_window h off buf len w := ok { h with log := .copyWindow off buf len w :: h.log }

theorem modelStore_faithful (h : ModelHw) (va : Usize) (value : U32) (kf : BitVec 64 → Prop)
    (halign : va.val % 4 = 0)
    (hwalk : hwWalk h.cpu.pagingMode (toPhysMem h.cpu.mem) h.cpu.cr3 h.cpu.paePdpt
      (BitVec.ofNat 64 va.val) (userWrite h.cpu) = some (h.target va)) :
    ∃ out,
      modelPageHw.store h va value = ok out ∧
      out.cpu = applyPagingEffect h.cpu (store32 h va value) ∧
      EffectStep kf h.cpu out.cpu := by
  have allowed : PagingEffectAllowed h.cpu kf (store32 h va value) := by
    refine ⟨hwalk, ?_⟩
    have hlt : va.val < 2 ^ 64 := by
      have hb := va.hBounds
      rcases System.Platform.numBits_eq with hbits | hbits <;>
        simp only [UScalarTy.numBits, hbits] at hb <;> omega
    simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt]
  refine ⟨modelStore h va value, ?_, rfl, _, allowed, rfl⟩
  simp [modelPageHw, halign]

/-- Concrete inhabited witness for `modelStore_faithful` starting from a
    `ResumeSafe` CPU state. -/
theorem modelStore_inhabited :
    ∃ h out,
      ResumeSafe h.cpu (fun f => f = 3#64) 1048576#32 8#16 27#16 true ∧
      modelPageHw.store h 4096#usize 3735928559#u32 = ok out ∧
      out.cpu = applyPagingEffect h.cpu (store32 h 4096#usize 3735928559#u32) ∧
      EffectStep (fun f => f = 3#64) h.cpu out.cpu := by
  obtain ⟨cpu, cpu', hinv, hgp, hpf, hstep, _, _, _, _, _, _, _, hm, hc, hmode⟩ :=
    unifiedRing3Inv_inhabited
  have hsm := X86.SelfMap.ring3Witness_selfMapped cpu hm hc hmode
  have hwalkEx : ∃ pf, hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt
      0x1000#64 (userWrite cpu) = some pf := by
    simp only [unifiedStep, hinv.cpl_eq_3, beq_self_eq_true] at hstep
    cases hw : hwWalk cpu.pagingMode (toPhysMem cpu.mem) cpu.cr3 cpu.paePdpt 0x1000#64 (userWrite cpu) with
    | none =>
      simp only [userWrite] at hw
      rw [hw] at hstep
      unfold unifiedDeliverException at hstep
      cases hidt : cpu.idt[14]? with
      | none => simp [hidt] at hstep
      | some g =>
        simp only [hidt] at hstep
        split at hstep <;> cases hstep
    | some pf => exact ⟨pf, rfl⟩
  obtain ⟨pf, hwalk⟩ := hwalkEx
  let h : ModelHw :=
    { cpu := cpu
      tlb := fun _ => LiveEntries.clean
      log := []
      target := fun _ => pf }
  obtain ⟨out, hstore, heq, hstep⟩ := modelStore_faithful h 4096#usize 3735928559#u32
    (fun f => f = 3#64) (by decide) hwalk
  exact ⟨h, out, ⟨hinv, hgp, hpf, hsm⟩, hstore, heq, hstep⟩


/-- The logging model realizes the 64-bit recursive window contract,
    including retention of stale translations until invalidation. -/
theorem modelPageHw_live :
    LiveEntries.Spec modelPageHw paging.Entry64.Insts.Arch_x86_corePagingEntry
      ModelHw.cpu (fun h => LiveEntries.wide h.cpu = true) ModelHw.tlb where
  format := rfl
  width h hv := by rw [hv]; rfl
  load h i hv := LiveEntries.physical64_spec.load (h.cpu, h.tlb) i hv
  swap h i v hv := by
    have sw := LiveEntries.physical64_spec.swap (h.cpu, h.tlb) i v hv
    dsimp only at sw
    cases hr : LiveEntries.resolveTlb h.cpu h.tlb i.val true with
    | none =>
      intro pair
      simp [modelPageHw, LiveEntries.physical64, hr]
    | some f =>
      rw [hr] at sw
      obtain ⟨old, state, before, after, run, ho, hb, hv', valid, view, tl⟩ := sw
      refine ⟨old, {h with cpu := state.1, tlb := state.2}, before, after, ?_, ho, hb, hv', valid, view, tl⟩
      simp only [modelPageHw, run, Std.bind_ok, Std.uncurry_apply_pair]
  invalidate h va hv := ⟨_, rfl, hv, rfl, fun _ => rfl⟩
  flush h hv := ⟨_, rfl, hv, rfl, rfl⟩

noncomputable def modelWindow : WindowModel where
  H := ModelHw
  G := Unit
  E := paging.Entry64
  page := modelPageHw
  eInst := paging.Entry64.Insts.Arch_x86_corePagingEntry
  view cpu h _ := {cpu with mem := h.cpu.mem, cr3 := h.cpu.cr3, pagingMode := h.cpu.pagingMode,
                            paePdpt := h.cpu.paePdpt}
  valid h _ := h.cpu.pagingMode = .long64
  tlb := ModelHw.tlb

/-- All window laws follow from the physical RAM model. No caller needs
    to assume the result of a high-table operation. -/
theorem modelWindow_hardware : WindowHardware modelWindow tempVA where
  kind := rfl
  format := HEq.rfl
  buffer := by
    constructor
    · intro h a run
      exact (Result.ok_injective (show ok tempVA = ok a from run)).symm
    · intro cpu h st buf back _ run fresh f access bytes
      change ModelHw at h
      change LiveEntries.fresh h.cpu (h.tlb (tempVA.val / 4096)) (BitVec.ofNat 64 tempVA.val) = true at fresh
      have target : tempWalk h = some f := by
        unfold tempWalk; rw [if_pos fresh]; exact access
      change modelPageHw.temp_buffer h = ok (buf,back) at run
      simp only [modelPageHw,target] at run
      have eq := Result.ok_injective run
      change modelBorrow h f = (buf,back) at eq
      obtain ⟨rfl,rfl⟩ := Prod.mk.inj eq
      refine ⟨rfl,rfl,?_,?_⟩
      · intro same; subst bytes; exact commitFrame_read h.cpu.mem f
      · intro g ne; funext i
        change commitFrame h.cpu.mem f bytes g i = h.cpu.mem g i
        simp [commitFrame,ne]
  supply := by
    constructor
    · intro cpu st h p b h' _ run
      have eq := Result.ok_injective (show ok (true,h) = ok (b,h') from run)
      obtain ⟨_,rfl⟩ := Prod.mk.inj eq
      exact ⟨rfl,rfl⟩
    · intro cpu st h p b h' _ run
      have eq := Result.ok_injective (show ok (false,h) = ok (b,h') from run)
      obtain ⟨_,rfl⟩ := Prod.mk.inj eq
      exact ⟨rfl,rfl⟩
    · intros; rfl
  store := by
    intro cpu h st i v h' valid _ run
    change ModelHw at h h'
    change h.cpu.pagingMode = .long64 at valid
    have eq := Result.ok_injective (show ok {h with log := .setRoot i v :: h.log, cpu := {h.cpu with mem := writeUnifiedMem h.cpu.mem h.cpu.cr3 i.val v.bv}, tlb := fun p => LiveEntries.mark (h.tlb p) h.cpu.cr3 i.val} = ok h' from run)
    subst h'
    refine ⟨h.cpu.cr3, ?_,rfl,rfl⟩
    intro r root
    change LiveEntries.RootWin h.cpu r at root
    rcases root.2.2 with ⟨mode,_⟩ | ⟨_,_,_,ne⟩
    · rw [valid] at mode; contradiction
    · exact ne

/-- End-to-end link for `mapping.write_user_bytes` on the concrete `modelPageHw`:
    when the lock-free `direct_page` fast path succeeds, the returned `ModelHw`
    records the exact `copyFrom` event AND `hwWalk` resolves the page to a
    user-writable frame disjoint from page tables and descriptor tables. -/
theorem write_user_bytes_modelHw_fast_path_log_safe
    (eInst : paging.Entry paging.Entry64)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (hw : ModelHw) (hinv : UnifiedRing3Inv hw.cpu kf vb kcs uis)
    (state : core_state.CoreState) (entries : Array paging.Entry64 1048576#usize)
    (observed : ∀ i v, modelPageHw.LiveEntriesInst.load_entry hw i = ok v → entries.index_usize i = ok v)
    (hmatch : EntriesMatchCpu hw.cpu eInst entries)
    (va : U64) (bytes : Slice U8) (first : arch_abi.mapping.UserPage) (rem : Usize)
    (okFlag : Bool) (hw' : ModelHw) (state' : core_state.CoreState)
    (hne : core.slice.Slice.is_empty bytes = ok false)
    (hpage : arch_abi.mapping.UserPage.new (va &&& ~~~4095#u64) = ok (.Ok first))
    (hrem : 4096#usize - (UScalar.cast .Usize va &&& 4095#usize) = ok rem)
    (hlen : bytes.len ≤ rem)
    (hdir : mapping.direct_page eInst modelPageHw.LiveEntriesInst hw first true = ok true)
    (hres : mapping.write_user_bytes modelPageHw eInst hw state va bytes =
      ok (okFlag, hw', state')) :
    hw'.log = .copyFrom (UScalar.cast .Usize va) bytes :: hw.log ∧
    ∃ pf,
      hwWalk hw.cpu.pagingMode (toPhysMem hw.cpu.mem) hw.cpu.cr3 hw.cpu.paePdpt
        first.bv (userWrite hw.cpu) = some pf ∧
      ¬ isPtFrame hw.cpu.mem hw.cpu.pagingMode hw.cpu.cr3 hw.cpu.paePdpt pf ∧
      ¬ isDescFrame hw.cpu pf := by
  have hfast := X86.CoreProofs.write_user_bytes_fast_path_sound modelPageHw eInst hw state
    va bytes first rem okFlag hw' state' hne hpage hrem hlen hdir hres
  have hcopy := hfast.2.2.1
  have hhw' : hw' = { hw with log := .copyFrom (UScalar.cast .Usize va) bytes :: hw.log } := by
    simp [modelPageHw] at hcopy
    exact hcopy.symm
  obtain ⟨_, _, _, lt, idx, t, raw, flag, div, leaf, pres, val, fl, user, wr⟩ := hfast
  have low : first.val < 3221225472 := by
    have kb : x86_defs.KERNEL_BASE.val = 3232759808 := by unfold x86_defs.KERNEL_BASE; rfl
    unfold arch_abi.mapping.UserPage.new at hpage
    simp only [lift, Std.bind_ok] at hpage
    split_ifs at hpage <;> cases Result.ok_injective hpage <;> scalar_tac
  have walk := hmatch first idx t raw flag low div
    (X86.SelfMap.leaf_snapshot eInst _ hw entries observed idx true (some t) leaf)
    pres val fl user wr
  exact ⟨by rw [hhw'], _, walk, hinv.pt_frames_protected _ _ walk, hinv.desc_frames_protected _ _ walk⟩

end X86.RealDispatch
