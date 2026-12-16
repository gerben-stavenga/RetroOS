import X86.LiveEntries

namespace X86.RealDispatch

open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.UnifiedCpuIsolation X86.PageWalk

structure X86HwModel where
  H : Type
  E : Type
  Fx : Type
  FS : Type
  G : Type
  hwInst : hardware.Hardware H Fx FS G E
  eInst : paging.Entry E
  liftInput : UnifiedCpuState → Nat →
    H × core_state.CoreState × arch_abi.Regs × Bool × Bool × call.Request E Fx
  memory : H → core_state.CoreState → UnifiedMem
  paging : H → core_state.CoreState → BitVec 64 × PagingMode × (Fin 4 → BitVec 64)
  /-- Per page, the copy of page-table memory its TLB entry was built from. -/
  tlb : H → Nat → LiveEntries.Dirty
  valid : H → core_state.CoreState → Prop
  active : UnifiedCpuState → Nat → H → core_state.CoreState → Prop
  returnFrame : H → arch_abi.Frame64 → Bool → arch_abi.Frame64
  issues : UnifiedCpuState → UnifiedCpuState → Prop
  kernelHandler : UnifiedCpuState → Nat → UnifiedCpuState

def X86HwModel.view (M : X86HwModel) (cpu : UnifiedCpuState) (h : M.H)
    (st : core_state.CoreState) : UnifiedCpuState :=
  { cpu with mem := M.memory h st, cr3 := (M.paging h st).1,
             pagingMode := (M.paging h st).2.1, paePdpt := (M.paging h st).2.2 }

/-- Physical addresses of slots depend on the current walk, including the
    effect of any parent exchange. There is no table array in the input. -/
def X86HwModel.live (M : X86HwModel) : Prop :=
  ∀ cpu st, LiveEntries.Spec M.hwInst.PageHardwareInst M.eInst
    (fun h => M.view cpu h st) (fun h => M.valid h st) M.tlb

/-- Invoke precisely the extracted guest transition on the lifted hardware. -/
noncomputable def X86HwModel.run (M : X86HwModel) (cpu : UnifiedCpuState) (vec : Nat) :=
  let (h, st, r, vm, wide, req) := M.liftInput cpu vec
  dispatch.dispatch M.hwInst M.eInst h st r .Guest vm wide req

end X86.RealDispatch
