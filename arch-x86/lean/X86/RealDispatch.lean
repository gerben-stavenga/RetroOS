import X86.GuestDispatch

/-!
  Concrete Ring-0 Dispatcher and Concrete `PageHardware` Witness (`RealDispatch.lean`)
  ====================================================================================

  Connects the composed extracted guest arm (`X86.GuestDispatch.transition`) to
  `X86.SystemIsolation.Ring0Outcome` and `Ax3aBody`, and provides the concrete
  effect-logging `ModelHw` / `modelPageHw` witness.
-/

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.Ring0Trap X86.PagingIsolation X86.SystemIsolation
open scoped Classical

/-- Erasing `extractEffects` while keeping the same physical log is rejected
    whenever the run produces a non-empty observed effect trace. -/
theorem hwSpec_dropEffects_rejected (M : X86HwModel) {kf : BitVec 64 → Prop}
    {vb : BitVec 32} {kcs uis : BitVec 16} {cpu : UnifiedCpuState} {vec : Nat}
    (safe : ResumeSafe cpu kf vb kcs uis) (event : M.observed cpu vec ≠ []) :
    let erased : X86HwModel := { M with extractEffects := fun _ _ _ => [] }
    ¬ (HwSpec erased kf vb kcs uis ∧ CoreSteps erased) := by
  intro erased
  rintro ⟨spec, core⟩
  have h := transition spec core cpu vec safe
  rcases liftEq : M.liftInput cpu vec with ⟨hw, st, ents, regs, vm86, wide, req⟩
  have liftEq' : erased.liftInput cpu vec = (hw, st, ents, regs, vm86, wide, req) := liftEq
  rw [liftEq'] at h
  obtain ⟨_, _, _, _, _, _, _, to64, hw', st', ents', regs', back, final, prepared,
    run, prep, _, _, trace, _, _⟩ := h
  have empty : erased.observed cpu vec = [] := trace.complete.symm
  have same : M.observed cpu vec = erased.observed cpu vec := by
    simp [X86HwModel.observed, erased, liftEq, run, prep]
  exact event (same.trans empty)

/-- The concrete Ring-0 dispatcher driven by the extracted `dispatch.dispatch`
    and `segments.prepare_return`. -/
noncomputable def realX86Ring0Dispatch (M : X86HwModel) (cpu : UnifiedCpuState) (vec : Nat) :
    Ring0Outcome :=
  let (hw, st, ents, regs, vm86, wide, req) := M.liftInput cpu vec
  match (dispatch.dispatch M.hwInst M.eInst hw st ents regs trap.Privilege.Guest vm86 wide req).match with
  | .vis _ _ => .failed .visible
  | .div => .failed .diverged
  | .ok (to64, hw', st', ents', regs', _) =>
    match (segments.prepare_return M.hwInst.segmentsSegmentHardwareInst hw' regs'.frame to64).match with
    | .vis _ _ => .failed .visible
    | .div => .failed .diverged
    | .ok (final, prepared) =>
      let f := M.returnFrame final prepared to64
      let es := M.extractEffects final st' ents'
      if GuestFrame f then .viaPaging es f.cs f.rflags
      else if KernelFrame f then
        .viaKernel (M.kernelHandler
          { applyPagingEffects cpu es with
            cpl := 1, rflags := f.rflags.bv, cs := f.cs.bv.setWidth 16 } vec)
      else .failed .invalidReturn

/-- Outcome classification for `realX86Ring0Dispatch`: every trap from a
    `ResumeSafe` state either hands off to the Ring-1 kernel handler or returns
    to Ring 3 via `.viaPaging` with allowed effects and an admitted frame. -/
theorem dispatch_cases (M : X86HwModel) {kf : BitVec 64 → Prop} {vb : BitVec 32}
    {kcs uis : BitVec 16} (spec : HwSpec M kf vb kcs uis) (core : CoreSteps M)
    (cpu : UnifiedCpuState) (vec : Nat) (safe : ResumeSafe cpu kf vb kcs uis) :
    (∃ f,
      realX86Ring0Dispatch M cpu vec =
        .viaKernel (M.kernelHandler
          { applyPagingEffects cpu (M.observed cpu vec) with
            cpl := 1, rflags := f.rflags.bv, cs := f.cs.bv.setWidth 16 } vec) ∧
      KernelFrame f ∧ PagingEffectsAllowed kf cpu (M.observed cpu vec)) ∨
    (∃ cs rf,
      realX86Ring0Dispatch M cpu vec = .viaPaging (M.observed cpu vec) cs rf ∧
      PagingEffectsAllowed kf cpu (M.observed cpu vec) ∧
      ∃ raw hv, descriptors.guest_exit_core cs raw hv = ok (some rf)) := by
  have h := transition spec core cpu vec safe
  rcases liftEq : M.liftInput cpu vec with ⟨hw, st, ents, regs, vm86, wide, req⟩
  rw [liftEq] at h
  obtain ⟨_, _, _, _, _, _, _, to64, hw', st', ents', regs', back, final, prepared,
    run, prep, frame, cls, trace, _, _⟩ := h
  have hEq : M.observed cpu vec = M.extractEffects final st' ents' := trace.complete.symm
  have hall : PagingEffectsAllowed kf cpu (M.observed cpu vec) := by
    rw [hEq]
    exact (trace.replay.sound spec.primitive).1
  by_cases hg : GuestFrame regs'.frame
  · right
    have exitSafe := X86.CoreProofs.dispatch_guest_exit_safe M.hwInst M.eInst hw st ents regs
      .Guest vm86 wide req to64 hw' st' ents' regs' back run hg
    refine ⟨regs'.frame.cs, regs'.frame.rflags, ?_, hall, exitSafe.1⟩
    simp [realX86Ring0Dispatch, liftEq, run, prep, frame, hg, hEq]
  · left
    have hk : KernelFrame regs'.frame := cls.resolve_left hg
    refine ⟨regs'.frame, ?_, hk, hall⟩
    simp [realX86Ring0Dispatch, liftEq, run, prep, frame, hg, hk, hEq]

/-- `realX86Ring0Dispatch` satisfies `Ax3aBody` whenever `HwSpec` and `CoreSteps` hold. -/
theorem realX86Ring0Dispatch_satisfies_ax3a (M : X86HwModel) (kf : BitVec 64 → Prop)
    (vb : BitVec 32) (kcs uis : BitVec 16)
    (spec : HwSpec M kf vb kcs uis) (core : CoreSteps M) :
    Ax3aBody kf vb kcs uis (realX86Ring0Dispatch M) := by
  refine ⟨?_, ?_, ?_⟩
  · intro cpu vec why safe hfail
    rcases dispatch_cases M spec core cpu vec safe with ⟨_, h, _, _⟩ | ⟨_, _, h, _, _⟩ <;>
      rw [h] at hfail <;> cases hfail
  · intro cpu vec effs cs rf' safe hres
    rcases dispatch_cases M spec core cpu vec safe with ⟨_, h, _, _⟩ | ⟨_, _, h, _, _⟩ <;>
      rw [h] at hres <;> cases hres
  · intro cpu vec effs cs rf' safe hpag
    rcases dispatch_cases M spec core cpu vec safe with ⟨_, h, _, _⟩ | ⟨cs0, rf0, h, hall, hadm⟩
    · rw [h] at hpag; cases hpag
    · rw [h] at hpag
      cases hpag
      exact ⟨hall, hadm⟩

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
  | swapTemp (raw : U64)
  | writeCr3 (cr3 : U32)
  | flushTlb
  | invlpg (a : Usize)
  | publishGen
  | writeLink (page next : U64)

structure ModelHw where
  cpu : UnifiedCpuState
  log : List HwEvent
  target : Usize → BitVec 64
  temp : Array U8 4096#usize
  tempEntry : U64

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
  { cpu := applyPagingEffect h.cpu (store32 h va value)
    log := .store va value :: h.log
    target := h.target
    temp := h.temp
    tempEntry := h.tempEntry }

def modelSupplyMemOps : arch_abi.backend.page_supply_core.SupplyMemOps ModelHw where
  read_link h _ := ok (0#u64, h)
  write_link h page next := ok { h with log := .writeLink page next :: h.log }

def modelPageHw : hardware.PageHardware ModelHw Unit where
  arch_abibackendpage_supply_coreSupplyMemOpsInst := modelSupplyMemOps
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
  temp_address _ := ok 0xFF000000#usize
  trampoline_page _ := ok 0#u64
  heap_base _ := ok 0xC1000000#usize
  heap_end _ := ok 0xF8000000#usize
  ipc_alias_va _ := ok 0xFF001000#usize
  read_cr3 _ := ok 0#u32
  flush_tlb h := ok { h with log := .flushTlb :: h.log }
  invlpg h a := ok { h with log := .invlpg a :: h.log }
  temp_buffer h := ok (h.temp, fun bytes => { h with log := .tempWrite bytes :: h.log, temp := bytes })
  write_cr3 h cr3 := ok { h with log := .writeCr3 cr3 :: h.log }
  pdpt_address _ _ := ok 0#usize
  buffer_address _ _ := ok 0#usize
  copy_from h va bytes := ok { h with log := .copyFrom va bytes :: h.log }
  load _ _ := ok 0#u32
  store h va val :=
    if va.val % 4 = 0 then ok (modelStore h va val)
    else fail .panic
  root _ _ := ok 0#u64
  set_root h idx e := ok { h with log := .setRoot idx e :: h.log }
  read_slot _ _ := ok 0#u64
  write_slot h idx e := ok { h with log := .writeSlot idx e :: h.log }
  swap_temp_entry inst h e := do
    let old ← inst.from_raw h.tempEntry
    let raw ← inst.raw e
    ok (old, { h with log := .swapTemp raw :: h.log, tempEntry := raw })
  rodata _ := ok { start := 0#usize, «end» := 0#usize }
  copy_window h off buf len w := ok { h with log := .copyWindow off buf len w :: h.log }

theorem modelStore_faithful (h : ModelHw) (va : Usize) (value : U32) (kf : BitVec 64 → Prop)
    (halign : va.val % 4 = 0)
    (hwalk : hwWalk h.cpu.pagingMode (toPhysMem h.cpu.mem) h.cpu.cr3 h.cpu.paePdpt
      (BitVec.ofNat 64 va.val) (userWrite h.cpu) = some (h.target va)) :
    ∃ out,
      modelPageHw.store h va value = ok out ∧
      Faithful (fun c => PagingEffectAllowed c kf) h.cpu out.cpu
        [store32 h va value] [store32 h va value] ∧
      ¬ Faithful (fun c => PagingEffectAllowed c kf) h.cpu out.cpu
        [store32 h va value] [] := by
  refine ⟨modelStore h va value, ?_, ⟨rfl, ?_⟩, ?_⟩
  · simp [modelPageHw, halign]
  · refine .cons ?_ (.nil _)
    refine ⟨hwalk, ?_⟩
    have hlt : va.val < 2 ^ 64 := by
      have hb := va.hBounds
      rcases System.Platform.numBits_eq with hbits | hbits <;>
        simp only [UScalarTy.numBits, hbits] at hb <;> omega
    simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt]
  · intro hf
    exact List.cons_ne_nil _ _ hf.complete.symm

/-- Concrete inhabited witness for `modelStore_faithful` starting from a
    `ResumeSafe` CPU state. -/
theorem modelStore_inhabited :
    ∃ h out,
      ResumeSafe h.cpu (fun f => f = 3#64) 1048576#32 8#16 27#16 ∧
      modelPageHw.store h 4096#usize 3735928559#u32 = ok out ∧
      let e := store32 h 4096#usize 3735928559#u32
      let issue := fun c => PagingEffectAllowed c (fun f => f = 3#64)
      Faithful issue h.cpu out.cpu [e] [e] ∧ ¬ Faithful issue h.cpu out.cpu [e] [] := by
  obtain ⟨cpu, cpu', hinv, hgp, hpf, hstep, _⟩ := unifiedRing3Inv_inhabited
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
      log := []
      target := fun _ => pf
      temp := Array.repeat 4096#usize 0#u8
      tempEntry := 0#u64 }
  obtain ⟨out, hstore, hf, hnf⟩ := modelStore_faithful h 4096#usize 3735928559#u32
    (fun f => f = 3#64) (by decide) hwalk
  exact ⟨h, out, ⟨hinv, hgp, hpf⟩, hstore, hf, hnf⟩

/-- End-to-end link for `mapping.write_user_bytes` on the concrete `modelPageHw`:
    when the lock-free `direct_page` fast path succeeds, the returned `ModelHw`
    records the exact `copyFrom` event AND `hwWalk` resolves the page to a
    user-writable frame disjoint from page tables and descriptor tables. -/
theorem write_user_bytes_modelHw_fast_path_log_safe
    {E : Type} (eInst : paging.Entry E)
    (kf : BitVec 64 → Prop) (vb : BitVec 32) (kcs uis : BitVec 16)
    (hw : ModelHw) (hinv : UnifiedRing3Inv hw.cpu kf vb kcs uis)
    (state : core_state.CoreState) (entries : Array E 1048576#usize)
    (hmatch : EntriesMatchCpu hw.cpu eInst entries)
    (va : U64) (bytes : Slice U8) (first : arch_abi.mapping.UserPage) (rem : Usize)
    (okFlag : Bool) (hw' : ModelHw) (state' : core_state.CoreState)
    (entries' : Array E 1048576#usize)
    (hne : core.slice.Slice.is_empty bytes = ok false)
    (hpage : arch_abi.mapping.UserPage.new (va &&& ~~~4095#u64) = ok (.Ok first))
    (hrem : 4096#usize - (UScalar.cast .Usize va &&& 4095#usize) = ok rem)
    (hlen : bytes.len ≤ rem)
    (hdir : mapping.direct_page eInst entries first true = ok true)
    (hres : mapping.write_user_bytes modelPageHw eInst hw state entries va bytes =
      ok (okFlag, hw', state', entries')) :
    hw'.log = .copyFrom (UScalar.cast .Usize va) bytes :: hw.log ∧
    ∃ pf,
      hwWalk hw.cpu.pagingMode (toPhysMem hw.cpu.mem) hw.cpu.cr3 hw.cpu.paePdpt
        first.bv (userWrite hw.cpu) = some pf ∧
      ¬ isPtFrame hw.cpu.mem hw.cpu.pagingMode hw.cpu.cr3 hw.cpu.paePdpt pf ∧
      ¬ isDescFrame hw.cpu pf := by
  have hfast := X86.CoreProofs.write_user_bytes_fast_path_sound modelPageHw eInst hw state entries
    va bytes first rem okFlag hw' state' entries' hne hpage hrem hlen hdir hres
  have hcopy := hfast.2.2.2.1
  have hhw' : hw' = { hw with log := .copyFrom (UScalar.cast .Usize va) bytes :: hw.log } := by
    simp [modelPageHw] at hcopy
    exact hcopy.symm
  exact ⟨by rw [hhw'], direct_page_cpl0_write_safe hw.cpu kf vb kcs uis hinv eInst entries hmatch first hdir⟩

end X86.RealDispatch
