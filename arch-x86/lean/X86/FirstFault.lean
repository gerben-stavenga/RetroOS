import X86.HighFault
import X86.ReserveRefill

/-! Connect the extracted reserve initializer to the guarded high fault. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open arch_abi.backend.page_supply_core X86.LiveEntries X86.PageWalk X86.UnifiedCpuIsolation

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16}
  {pae : Bool} {s : Start M} {h : M.H} {st : State} {e : Tables M}
  {va : Usize} {r : BitVec 64} {batch : BatchCore}

/-- A fresh root has no nonempty first edge. No assertion about memory
    in unreachable frames, including the contents of donated pages, is needed. -/
theorem empty_high_no_alias {cpu : UnifiedCpuState} {addr : U64} {sup inp}
    (empty : ∀ i : Usize, 0 < i.val → i.val < 256 →
      M.hwInst.PageHardwareInst.root h i = ok 0#u64) :
    ¬RootAlias M cpu r addr h sup inp := by
  rintro ⟨level,parent,i,word,cur,next,b,visit,nz,rest⟩
  apply nz
  clear nz rest
  induction visit with
  | root _ _ pos lim run => exact Result.ok_injective (run.symm.trans (empty _ pos lim))
  | child _ ne _ _ _ _ _ ih => exact False.elim (ne ih)

/-- At fault entry the recursive root is already observed. A temporary
    slot whose page was invalidated after the last table write and a
    distinct writable parent are sufficient to reconstruct the rest of
    the window. -/
theorem initial_layout (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) (device : WindowHardware M.window va)
    (live : RootLive (M.view s.cpu h st) (M.tlb h) r)
    (cached : M.tlb h (tlbPage (slotVA (M.view s.cpu h st) (va.val / 4096))) = clean)
    (parent : checkPerm64 (M.memory h st r (va.val / 4096 / 512 % 512)) kernelWrite = true)
    (sep : Apart (M.view s.cpu h st) r (frame64 (M.memory h st r (va.val / 4096 / 512 % 512)))) :
    LayoutAt s h st va r := by
  obtain ⟨a,run,low,high,_⟩ := hw.tempAddress pre
  have eq := device.buffer.address h a run
  subst a
  have lb : arch_abi.LOW_MEM_BASE.val = 3231711232 := by unfold arch_abi.LOW_MEM_BASE; rfl
  change arch_abi.LOW_MEM_BASE.val ≤ va.val at low
  refine ⟨⟨live.1,by omega,high,parent,?_,?_,?_⟩,live,sep.1,sep.2⟩
  all_goals rw [cached]; intros; rfl

/-- A kernel batch of at least six free, distinct frames is enough for
    the extracted initialization and the first guarded fault. The count
    and ownership facts are outputs of the supply proof. -/
theorem first_high_fault (hw : HwSpec M kf vb kcs uis pae)
    (pre : Snapshot s h st e) (device : WindowHardware M.window va)
    (addr err : U64) (path : LayoutAt s h st va r)
    (gift : Donation (M.view s.cpu h st) kf batch) (enough : 6 ≤ batch.count.val)
    {needed remaining}
    (init : (do let sc ← SupplyCore.new
                supply_pages_core M.hwInst.PageHardwareInst.arch_abibackendpage_supply_coreSupplyMemOpsInst
                  sc batch h) = ok (needed,st.supply.core,remaining,h))
    (safe : ¬RootAlias M (M.view s.cpu h st) r addr h (enterSupply st) st.input) :
    ∃ b h' st' obs,
      high_paging.fault M.hwInst.PageHardwareInst M.eInst h st addr err = ok (b,h',st') ∧
      Logs s h st e h' st' obs ∧ st'.supply.core.fault_depth = 0#usize := by
  have supplied := initial_supply_safe
    M.hwInst.PageHardwareInst.arch_abibackendpage_supply_coreSupplyMemOpsInst h gift
  rw [init, WP.spec_ok] at supplied
  obtain ⟨owned,count,depth,_⟩ := supplied
  have ready : Ready st := ⟨depth, by rw [count]; exact enough, pre.bounds.reserve⟩
  exact high_paging_fault_ok hw addr err pre ready fun _ _ => ⟨va,r,device,path,owned,safe⟩

end X86.RealDispatch
