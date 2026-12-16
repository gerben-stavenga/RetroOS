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
open X86.SelfMap (SelfMapped)
open scoped Classical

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
      let after : UnifiedCpuState := M.view cpu final st' ents'
      if GuestFrame f then .viaPaging after f.cs f.rflags
      else if KernelFrame f then
        .viaKernel (M.kernelHandler
          { after with cpl := 1, rflags := f.rflags.bv, cs := f.cs.bv.setWidth 16 } vec)
      else .failed .invalidReturn

/-- Memory after a successful run of the extracted dispatcher. -/
noncomputable def X86HwModel.after (M : X86HwModel) (cpu : UnifiedCpuState) (vec : Nat) :
    UnifiedCpuState :=
  let (hw, st, ents, regs, vm86, wide, req) := M.liftInput cpu vec
  match (dispatch.dispatch M.hwInst M.eInst hw st ents regs trap.Privilege.Guest vm86 wide req).match with
  | .ok (to64, hw', st', ents', regs', _) =>
    match (segments.prepare_return M.hwInst.segmentsSegmentHardwareInst hw' regs'.frame to64).match with
    | .ok (final, _) => M.view cpu final st' ents'
    | _ => cpu
  | _ => cpu

/-- Outcome classification for `realX86Ring0Dispatch`: every trap from a
    `ResumeSafe` state either hands off to the Ring-1 kernel handler or returns
    to Ring 3 via `.viaPaging`, from a state that still satisfies the ring-3
    invariant with the same IDT, and with an admitted frame. -/
theorem dispatch_cases (M : X86HwModel) {kf : BitVec 64 → Prop} {vb : BitVec 32}
    {kcs uis : BitVec 16} {pae : Bool} (spec : HwSpec M kf vb kcs uis pae)
    (cpu : UnifiedCpuState) (vec : Nat) (safe : ResumeSafe cpu kf vb kcs uis pae) :
    (∃ f,
      realX86Ring0Dispatch M cpu vec =
        .viaKernel (M.kernelHandler
          { M.after cpu vec with
            cpl := 1, rflags := f.rflags.bv, cs := f.cs.bv.setWidth 16 } vec) ∧
      KernelFrame f ∧ UnifiedRing3Inv (M.after cpu vec) kf vb kcs uis ∧
      (M.after cpu vec).idt = cpu.idt) ∨
    (∃ cs rf,
      realX86Ring0Dispatch M cpu vec = .viaPaging (M.after cpu vec) cs rf ∧
      UnifiedRing3Inv (M.after cpu vec) kf vb kcs uis ∧ (M.after cpu vec).idt = cpu.idt ∧
      SelfMapped pae (M.after cpu vec) ∧
      ∃ raw hv, descriptors.guest_exit_core cs raw hv = ok (some rf)) := by
  have h := transition spec cpu vec safe
  rcases liftEq : M.liftInput cpu vec with ⟨hw, st, ents, regs, vm86, wide, req⟩
  rw [liftEq] at h
  obtain ⟨_, _, _, _, _, _, _, to64, hw', st', ents', regs', back, final, prepared,
    run, prep, frame, cls, steps, _, coupledF⟩ := h
  have hEq : M.after cpu vec = M.view cpu final st' ents' := by
    simp [X86HwModel.after, liftEq, run, prep]
  have hall := steps.sound spec.primitive safe.1
  rw [← hEq] at hall
  by_cases hg : GuestFrame regs'.frame
  · right
    have exitSafe := X86.CoreProofs.dispatch_guest_exit_safe M.hwInst M.eInst hw st ents regs
      .Guest vm86 wide req to64 hw' st' ents' regs' back run hg
    refine ⟨regs'.frame.cs, regs'.frame.rflags, ?_, hall.1, hall.2,
      by rw [hEq]; exact coupled_selfMapped coupledF spec.kind, exitSafe.1⟩
    simp [realX86Ring0Dispatch, liftEq, run, prep, frame, hg, hEq]
  · left
    have hk : KernelFrame regs'.frame := cls.resolve_left hg
    refine ⟨regs'.frame, ?_, hk, hall⟩
    simp [realX86Ring0Dispatch, liftEq, run, prep, frame, hg, hk, hEq]

/-- `realX86Ring0Dispatch` satisfies `Ax3aBody` whenever `HwSpec` holds. -/
theorem realX86Ring0Dispatch_satisfies_ax3a (M : X86HwModel) (kf : BitVec 64 → Prop)
    (vb : BitVec 32) (kcs uis : BitVec 16) (pae : Bool)
    (spec : HwSpec M kf vb kcs uis pae) :
    Ax3aBody kf vb kcs uis pae (realX86Ring0Dispatch M) := by
  refine ⟨?_, ?_, ?_⟩
  · intro cpu vec why safe hfail
    rcases dispatch_cases M spec cpu vec safe with ⟨_, h, _, _⟩ | ⟨_, _, h, _, _⟩ <;>
      rw [h] at hfail <;> cases hfail
  · intro cpu vec effs cs rf' safe hres
    rcases dispatch_cases M spec cpu vec safe with ⟨_, h, _, _⟩ | ⟨_, _, h, _, _⟩ <;>
      rw [h] at hres <;> cases hres
  · intro cpu vec after cs rf' safe hpag
    rcases dispatch_cases M spec cpu vec safe with ⟨_, h, _, _⟩ | ⟨cs0, rf0, h, hinv, hidt, hsm, hadm⟩
    · rw [h] at hpag; cases hpag
    · rw [h] at hpag
      cases hpag
      exact ⟨hinv, hidt, hsm, hadm⟩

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

/-- Frame counts of the model: every frame is singly owned and never the last
    reference released (the model has no resident count array). -/
def modelFrameRefs : arch_abi.backend.page_supply.FrameRefs ModelHw where
  references _ _ := ok 1#u32
  retain h _ := ok (true, h)
  release_unless_unique h _ := ok (false, h)

def modelPageHw : hardware.PageHardware ModelHw Unit where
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
      log := []
      target := fun _ => pf
      temp := Array.repeat 4096#usize 0#u8
      tempEntry := 0#u64 }
  obtain ⟨out, hstore, heq, hstep⟩ := modelStore_faithful h 4096#usize 3735928559#u32
    (fun f => f = 3#64) (by decide) hwalk
  exact ⟨h, out, ⟨hinv, hgp, hpf, hsm⟩, hstore, heq, hstep⟩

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
  have hvF : ValidUserPage first := by
    obtain ⟨r', hr', hv⟩ := userPage_new_valid (va &&& ~~~4095#u64)
    rw [hpage] at hr'
    exact (hv first (Result.ok_injective hr').symm).2
  exact ⟨by rw [hhw'], direct_page_cpl0_write_safe hw.cpu kf vb kcs uis hinv eInst entries hmatch first
    (hvF.2.imp_right And.left) hdir⟩

end X86.RealDispatch
