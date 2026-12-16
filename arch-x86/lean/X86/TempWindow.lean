import X86.WindowModel
import X86.ReserveSafety

/-! From the physical layout to the extracted high-table window operations. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation X86.LiveEntries

variable {c : UnifiedCpuState} {tlb next : Nat → Dirty} {r : BitVec 64} {i : Nat}

private theorem below_temp (c : UnifiedCpuState) {j : Nat} (hj : j < 1048576)
    (low : 788992 ≤ i) : tlbPage (slotVA c j) ≠ i := by
  unfold tlbPage slotVA
  split <;> rw [BitVec.toNat_ofNat] <;> omega

/-- Invalidating the temporary page itself leaves the cached recursive
    translations of the leaf and the root intact. -/
theorem TempLayout.invalidate (p : TempLayout c tlb r i) (low : 788992 ≤ i)
    (other : ∀ j, j ≠ i → next j = tlb j) : TempLayout c next r i := by
  have copy := other _ (below_temp c p.path.high low)
  refine ⟨⟨p.path.root, p.path.low, p.path.high, p.path.parent, ?_, ?_, ?_⟩,
    ⟨p.live.1, ?_⟩, p.separate, p.separateTop⟩
  · rw [copy]; exact p.path.selfCopy
  · rw [copy]; exact p.path.parentCopy
  · rw [copy]; exact p.path.topCopy
  · intro k hk
    rw [other _ (below_temp c (by unfold rootBase; omega) low)]
    exact p.live.2 k hk

variable {M : X86HwModel} {kf : BitVec 64 → Prop} {vb : BitVec 32} {kcs uis : BitVec 16} {pae : Bool}
  {s : Start M} {h : M.H} {st : State} {e : Tables M} {va : Usize}

def LayoutAt (s : Start M) (h : M.H) (st : State) (va : Usize) (r : BitVec 64) :=
  TempLayout (M.view s.cpu h st) (M.tlb h) r (va.val / 4096)

/-- An existing table can be edited if its frame is separate from the
    links that sustain the recursive walk. -/
def Apart (c : UnifiedCpuState) (r f : BitVec 64) : Prop :=
  f ≠ r ∧ (c.pagingMode = .long64 → f ≠ c.cr3)

theorem FreeFrame.apart {kernel : BitVec 64 → Prop} {f : BitVec 64}
    (free : FreeFrame c kernel f) (win : RootWin c r) : Apart c r f := by
  refine ⟨fun eq => free.table (eq.symm ▸ RootWin_active win), ?_⟩
  intro long eq
  apply free.table
  rw [long]
  exact Or.inl eq

private theorem new64 {E : Type} (inst : paging.Entry E)
    (kind : E = paging.Entry64) (fmt : HEq inst SelfMap.E64)
    {frame raw : U64} {ent : E} (build : inst.new frame true false = ok ent)
    (bits : inst.raw ent = ok raw) :
    checkPerm64 raw.bv kernelWrite = true ∧ (frame.val < 2^40 → frame64 raw.bv = frame.bv) := by
  subst E
  cases eq_of_heq fmt
  have spec : SelfMap.E64.new frame true false ⦃ v =>
      checkPerm64 v.bv kernelWrite = true ∧ (frame.val < 2^40 → frame64 v.bv = frame.bv) ⦄ := by
    unfold SelfMap.E64 paging.Entry64.Insts.Arch_x86_corePagingEntry
    dsimp only
    unfold paging.Entry64.Insts.Arch_x86_corePagingEntry.from_raw
      paging.flags.PRESENT paging.flags.READ_WRITE paging.flags.USER
    simp only [↓reduceIte, Bool.false_eq_true, Std.bind_ok, lift]
    step*
    simp only [frame64, *, UScalar.bv_or]
    constructor
    · change checkPerm64 (frame.bv <<< 12 ||| (1#64 <<< 0) ||| (1#64 <<< 1)) kernelWrite = true
      unfold checkPerm64 kernelWrite
      generalize frame.bv = f
      clear * - f
      bv_decide
    intro fits
    have lt : frame.bv < 0x10000000000#64 := by exact fits
    generalize frame.bv = f at *
    change ((f <<< 12 ||| (1#64 <<< 0) ||| (1#64 <<< 1)) &&& 4503599627366400#64) >>> 12 = f
    clear * - lt
    bv_decide
  rw [build, WP.spec_ok] at spec
  have same : ent = raw := Result.ok_injective (show ok ent = ok raw from bits)
  exact same ▸ spec

theorem high_temp_swap_in_safe (hw : HwSpec M kf vb kcs uis pae)
    (binding : BufferSpec M.window va) (format : M.E = paging.Entry64) (fmt : HEq M.eInst SelfMap.E64)
    (frame : U64) (pre : Snapshot s h st e) (layout : LayoutAt s h st va r) :
    ∃ saved buf back e',
      paging.HighTableOps.Blanket.temp_swap_in M.hwInst.PageHardwareInst h frame =
        ok ((saved, buf), back) ∧
      ∀ bytes, (bytes = buf ∨ (frame.val < 2^40 ∧ Apart (M.view s.cpu h st) r frame.bv)) →
        Logs s h st e (back bytes) st e' ∧ LayoutAt s (back bytes) st va r ∧
        (M.view s.cpu (back bytes) st).pagingMode = (M.view s.cpu h st).pagingMode ∧
        (M.view s.cpu (back bytes) st).cr3 = (M.view s.cpu h st).cr3 := by
  obtain ⟨saved, buf, back, e', run, ⟨a, mapped, ha, hb, fresh, post, f, ent, raw, other,
      hr, hn, hraw, hv⟩, logs⟩ := high_temp_swap_in_reachable hw frame pre
    (tempReach_of_layout (by intro a ha; rw [binding.address h a ha]; exact ⟨r,layout⟩))
  have addr := binding.address h a ha
  subst a
  unfold LayoutAt at layout
  have ef := Option.some.inj (hr.symm.trans layout.path.store)
  subst f
  obtain ⟨b,hb',hlow,_⟩ := hw.tempAddress pre
  rw [binding.address h b hb'] at hlow
  have lb : arch_abi.LOW_MEM_BASE.val = 3231711232 := by unfold arch_abi.LOW_MEM_BASE; rfl
  have low : 788992 ≤ va.val/4096 := by
    change arch_abi.LOW_MEM_BASE.val ≤ va.val at hlow
    omega
  have lp : LayoutAt s mapped st va r := by
    unfold LayoutAt
    rw [hv]
    exact (layout.swap raw.bv).invalidate low other
  let i := va.val / 4096
  have word : M.memory mapped st (frame64 (M.memory mapped st r (i / 512 % 512))) (i % 512) = raw.bv := by
    have mem := congrArg UnifiedCpuState.mem hv
    change M.memory mapped st = replace (M.view s.cpu h st)
      (frame64 ((M.view s.cpu h st).mem r (i / 512 % 512))) i raw.bv at mem
    rw [mem]
    simp [replace, layout.path.root.wide, writeUnifiedMem, Ne.symm layout.separate, i]
  obtain ⟨perm,decode⟩ := new64 M.eInst format fmt hn hraw
  have access : walk (M.view s.cpu mapped st) (BitVec.ofNat 64 va.val) kernelWrite =
      some (frame64 raw.bv) := by
    have eq := (TempLayout.path lp).buffer (v := va.val) rfl (by
      exact (congrArg (fun x => checkPerm64 x kernelWrite) word).trans perm)
    exact eq.trans (congrArg (fun x => some (frame64 x)) word)
  refine ⟨saved, buf, back, e', run, ?_⟩
  intro bytes safe
  obtain ⟨ht,hview,unchanged,loc⟩ := binding.locality s.cpu mapped st buf back post.valid hb
    (by change LiveEntries.fresh _ (M.tlb mapped (va.val / 4096)) _ = true
        rw [fresh]; exact fresh_clean _ _) _ access bytes
  dsimp only [X86HwModel.window] at hview ht unchanged loc
  change M.view s.cpu (back bytes) st = {M.view s.cpu mapped st with mem := M.memory (back bytes) st} at hview
  change bytes = buf → M.memory (back bytes) st = M.memory mapped st at unchanged
  have lpost : LayoutAt s (back bytes) st va r := by
    unfold LayoutAt
    rw [hview,ht]
    by_cases eq : bytes = buf
    · subst eq
      simp only [↓reduceIte]
      rw [unchanged rfl]; exact lp
    rcases safe with eq' | ⟨fits,apart⟩
    · exact absurd eq' eq
    · simp only [eq, ↓reduceIte]
      rw [decode fits] at loc ⊢
      apply TempLayout.write lp loc apart.1
      rw [hv]
      exact apart.2
  refine ⟨logs bytes ?_,lpost,?_,?_⟩
  · exact fun _ => ⟨(pre.root layout.path.root.wide).1, r, TempLayout.live lpost⟩
  · rw [hview,hv]
  · rw [hview,hv]

end X86.RealDispatch
