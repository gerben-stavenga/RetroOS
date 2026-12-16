import X86.WindowSafety

/-! Physical contract shared by the dispatch proof and the executable
    paging model. Only the paging projection of the hardware is needed. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.LiveEntries

structure WindowModel where
  H : Type
  G : Type
  E : Type
  page : hardware.PageHardware H G E
  eInst : paging.Entry E
  view : UnifiedCpuState → H → State → UnifiedCpuState
  tlb : H → Nat → Dirty
  valid : H → State → Prop

abbrev X86HwModel.window (M : X86HwModel) : WindowModel :=
  ⟨M.H, M.G, M.E, M.hwInst.PageHardwareInst, M.eInst, M.view, M.tlb, M.valid⟩

/-- The primitive buffer borrow writes only the page its walk selects,
    when that walk is defined (`fresh`). It cannot change paging
    registers or invalidate a page. Returning unchanged bytes has no
    physical effect; changed bytes mark every word of the frame written. -/
structure BufferSpec (M : WindowModel) (va : Usize) : Prop where
  address : ∀ h a, M.page.temp_address h = ok a → a = va
  locality : ∀ cpu h st buf back, M.valid h st →
    M.page.temp_buffer h = ok (buf, back) →
    fresh (M.view cpu h st) (M.tlb h (va.val / 4096)) (BitVec.ofNat 64 va.val) = true →
    ∀ f, walk (M.view cpu h st) (BitVec.ofNat 64 va.val) kernelWrite = some f →
    ∀ bytes, M.tlb (back bytes) = (fun p => if bytes = buf then M.tlb h p else markFrame (M.tlb h p) f) ∧
      M.view cpu (back bytes) st = { M.view cpu h st with mem := (M.view cpu (back bytes) st).mem } ∧
      (bytes = buf → (M.view cpu (back bytes) st).mem = (M.view cpu h st).mem) ∧
      WritesOnly ((M.view cpu h st).mem) ((M.view cpu (back bytes) st).mem) f

/-- Reference counts are held separately from the modeled paging state. -/
def RetainLocal (M : WindowModel) : Prop :=
  ∀ cpu st h pn b h', M.valid h st →
    M.page.arch_abibackendpage_supplyFrameRefsInst.retain h pn = ok (b,h') →
    M.view cpu h' st = M.view cpu h st ∧ M.tlb h' = M.tlb h

/-- Reference counts and the private supply bookkeeping are separate
    from the memory and registers used by the page walk. -/
structure SupplyLocal (M : WindowModel) : Prop where
  retain : RetainLocal M
  release : ∀ cpu st h pn b h', M.valid h st →
    M.page.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique h pn =
      ok (b,h') → M.view cpu h' st = M.view cpu h st ∧ M.tlb h' = M.tlb h
  supply : ∀ cpu h st supply, M.valid h st →
    M.view cpu h {st with supply := supply} = M.view cpu h st

/-- Physical effect of the volatile PML4 store in glue/platform.rs. -/
def RootStore (M : WindowModel) : Prop :=
  ∀ cpu h st i v h', M.valid h st → i.val < 512 →
    M.page.set_root h i v = ok h' →
    let c := M.view cpu h st
    ∃ top, (∀ r, RootWin c r → top ≠ r) ∧ M.tlb h' = (fun p => mark (M.tlb h p) top i.val) ∧
    M.view cpu h' st = { c with mem := writeUnifiedMem c.mem top i.val v.bv }

structure WindowHardware (M : WindowModel) (va : Usize) : Prop where
  buffer : BufferSpec M va
  kind : M.E = paging.Entry64
  format : HEq M.eInst SelfMap.E64
  supply : SupplyLocal M
  store : RootStore M

end X86.RealDispatch
