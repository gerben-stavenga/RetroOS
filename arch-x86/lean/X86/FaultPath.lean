import X86.HighTableWindow

/-! Actual prefixes of the four-level walk. Each step records the result
    of the extracted table allocation (which can split or fill a table),
    the parent write, then the word read from that new table. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open arch_abi.backend.page_supply arch_abi.page_supply
open X86.IntelCpu X86.UnifiedCpuIsolation X86.LiveEntries

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32}
  {kcs uis : BitVec 16} {pae : Bool} {va : Usize} {r : BitVec 64}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {base : UnifiedCpuState}

/-- Only slots 1 through 255 can be selected by a high user address.
    In particular the compatibility link at PML4[0] survives. -/
theorem FaultWindow.writeRoot (w : FaultWindow s h st va r base kf)
    (hw : HwSpec M kf vb kcs uis pae) (store : RootStore M.window)
    (pre : Snapshot s h st e) (i : Usize) (v : U64)
    (pos : 0 < i.val) (bound : i.val < 256) :
    ∃ h', M.hwInst.PageHardwareInst.set_root h i v = ok h' ∧
      Logs s h st e h' st e ∧ FaultWindow s h' st va r base kf := by
  obtain ⟨h',run,post⟩ := hw.setRoot i v pre
  obtain ⟨top,sep,tlb,view⟩ := store s.cpu h st i v h' pre.valid (by omega) run
  dsimp only [X86HwModel.window] at sep tlb view
  have path := w.layout
  unfold LayoutAt at path
  have ne := sep r path.path.root
  have new : LayoutAt s h' st va r := by
    unfold LayoutAt
    rw [view,tlb]
    apply path.keep
    · constructor <;> simp [writeUnifiedMem, Ne.symm ne, Nat.ne_of_gt pos]
    · intro q g j on
      have miss : ¬(g = top ∧ j = i.val) := by
        rintro ⟨rfl, rfl⟩
        rcases on with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨_, _, hj⟩
        · exact ne rfl
        · exact ne rfl
        · omega
      unfold mark
      have : (g == top && j == i.val) = false := by
        by_cases a : g = top <;> by_cases b : j = i.val <;> simp_all
      rw [this, Bool.or_false]
  refine ⟨h',run,post ?_,new,w.root,w.owned,?_⟩
  · exact fun _ => ⟨(pre.root path.path.root.wide).1,r,TempLayout.live new⟩
  · rw [view]; exact w.apart

def childIndex (addr : U64) (shift : I32) (i : Usize) : Prop :=
  ∃ a, (addr >>> shift) = ok a ∧ i = UScalar.cast .Usize (a &&& 511#u64)

inductive Visit (M : X86HwModel) (addr : U64) (start : M.H) (sup : PageSupply) (inp : PageInput) :
    Nat → Option U64 → Usize → U64 → M.H → PageSupply → PageInput → Prop where
  | root {a i v} :
    (addr >>> 39#i32) = ok a → i = UScalar.cast .Usize a →
    0 < i.val → i.val < 256 →
    M.hwInst.PageHardwareInst.root start i = ok v →
    Visit M addr start sup inp 3 none i v start sup inp
  | child {level parent i v h supply input p next batch updated h1 h2 j word h3 shift} :
    Visit M addr start sup inp (level+1) parent i v h supply input →
    v ≠ 0#u64 →
    paging.high_table_core PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps
      (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) supply input v h =
      ok (some p,next,batch,updated,h1) →
    (match parent with
      | none => M.hwInst.PageHardwareInst.set_root h1 i updated
      | some f => paging.high_write_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst)
          h1 f i updated) = ok h2 →
    shift.val = 12 + 9 * (level : Int) → childIndex addr shift j →
    paging.high_read_table (paging.HighTableOps.Blanket M.hwInst.PageHardwareInst) h2 p j =
      ok (word,h3) →
    Visit M addr start sup inp level (some p) j word h3 next batch

/-- A counterexample identifies an actual observed word and the prefix
    that reached it. Empty slots cannot be followed or released. -/
def RootAlias (M : X86HwModel) (base : UnifiedCpuState) (r : BitVec 64) (addr : U64)
    (h : M.H) (sup : PageSupply) (inp : PageInput) : Prop :=
  ∃ l parent i word h' next batch,
    Visit M addr h sup inp l parent i word h' next batch ∧ word ≠ 0#u64 ∧
    (l = 0 ∨ paging.Entry64.is_present word = ok true) ∧
    ¬Apart base r (X86.PageWalk.frame64 word.bv)

theorem entry_frame {word p : U64} (run : paging.Entry64.page_num word = ok p) :
    p.bv = X86.PageWalk.frame64 word.bv := by
  have hs := X86.Proofs.entry64_page_num_spec word
  rw [run, WP.spec_ok] at hs
  exact hs

theorem Visit.safe {addr : U64} {start supply input l parent i word next batch}
    (visit : Visit M addr start supply input l parent i word h next batch)
    (noAlias : ¬RootAlias M base r addr start supply input)
    (nz : word ≠ 0#u64) (present : paging.Entry64.is_present word = ok true)
    (p : U64) (run : paging.Entry64.page_num word = ok p) : Apart base r p.bv := by
  rw [entry_frame run]
  exact Classical.byContradiction fun bad =>
    noAlias ⟨_,_,_,_,_,_,_,visit,nz,Or.inr present,bad⟩

/-- The fault guard updates just the two bookkeeping fields before walking. -/
def enterSupply (st : State) : PageSupply :=
  {st.supply with core := {st.supply.core with fault_depth := 1#usize, fault_pages_current := 0#usize}}

structure FaultInput (s : Start M) (h : M.H) (st : State) (va : Usize) (r : BitVec 64)
    (kf : BitVec 64 → Prop) (addr : U64) : Prop where
  layout : LayoutAt s h st va r
  reserve : ReserveSafe (M.view s.cpu h st) kf st.supply.core.reserve
  path : ¬RootAlias M (M.view s.cpu h st) r addr h (enterSupply st) st.input

end X86.RealDispatch
