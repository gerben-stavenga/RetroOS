import X86.PagingSteps

/-! Physical preconditions for accessing the temporary page. The recursive
walk to a kernel leaf visits the self entry and the kernel directory entry.
The leaf being changed is in a different frame from both. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation X86.LiveEntries

/-- The translations of the recursive slots themselves depend on these
    directory words. None may have been written since the page's last
    invalidation. -/
structure KernelPath (c : UnifiedCpuState) (tlb : Nat → Dirty)
    (r : BitVec 64) (i : Nat) : Prop where
  root : RootWin c r
  low : 786432 ≤ i
  high : i < 1048576
  parent : checkPerm64 (c.mem r (i / 512 % 512)) kernelWrite = true
  selfCopy : tlb (tlbPage (slotVA c i)) r 3 = false
  parentCopy : tlb (tlbPage (slotVA c i)) r (i / 512 % 512) = false
  topCopy : c.pagingMode = .long64 → tlb (tlbPage (slotVA c i)) c.cr3 0 = false

variable {c : UnifiedCpuState} {tlb : Nat → Dirty} {r : BitVec 64} {i : Nat}

private theorem add32 (i : Nat) :
    BitVec.ofNat 32 (BitVec.ofNat 64 (0xc0000000 + i * 8)).toNat =
      0xc0000000#32 + BitVec.ofNat 32 (8 * i) := by
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
  omega

private theorem add64 (i : Nat) :
    BitVec.ofNat 64 (0xc0000000 + i * 8) = 0xc0000000#64 + BitVec.ofNat 64 (8 * i) := by
  rw [Nat.mul_comm i, BitVec.ofNat_add]

theorem KernelPath.store (p : KernelPath c tlb r i) :
    resolveTlb c tlb i true = some (frame64 (c.mem r (i / 512 % 512))) := by
  have top : i / 262144 = 3 := by have := p.low; have := p.high; omega
  have w := p.root.wide
  have parent := p.parent
  obtain ⟨rw, back, modes⟩ := p.root
  have sc := p.selfCopy
  have pc := p.parentCopy
  have tc := p.topCopy
  unfold resolveTlb fresh resolve walk
  unfold slotVA at *
  simp only [w, ↓reduceIte, p.high] at sc pc tc ⊢
  rcases modes with ⟨mode, valid, link⟩ | ⟨mode, valid, link, _⟩
  · obtain ⟨d, a, b, _⟩ := SelfMap.va_pae i p.high
    have fin : ∀ h, (⟨((0xc0000000#32 + BitVec.ofNat 32 (8 * i)) >>> 30).toNat, h⟩ : Fin 4) = 3 :=
      fun _ => Fin.ext d
    have fm : (⟨((0xc0000000#32 + BitVec.ofNat 32 (8 * i)) >>> 30).toNat % 4,
        Nat.mod_lt _ (by decide)⟩ : Fin 4) = 3 := by apply Fin.ext; dsimp only; rw [d]; rfl
    simp only [reads, hwWalk, mode, add32, walkPae_eq, d, a, b, top,
      toPhysMem]
    split_ifs <;> simp_all [entryAt, kernelWrite, word]
  · obtain ⟨a, b, d, e, _⟩ := SelfMap.va_compat i p.high
    rw [add64] at sc pc tc ⊢
    simp only [reads, hwWalk, mode, walkLong4_eq, a, b, d, e, top, link,
      toPhysMem, tc mode, sc, pc, back]
    split_ifs <;> simp_all [entryAt, kernelWrite, word]

/-- Only the self link, the kernel directory entry and (in compatibility
    mode) PML4[0] have to survive. Other entries may change. -/
structure KeepsPath (c : UnifiedCpuState) (r : BitVec 64) (i : Nat) (mem : UnifiedMem) : Prop where
  self : mem r 3 = c.mem r 3
  parent : mem r (i / 512 % 512) = c.mem r (i / 512 % 512)
  top : c.pagingMode = .long64 → mem c.cr3 0 = c.mem c.cr3 0

structure TempLayout (c : UnifiedCpuState) (tlb : Nat → Dirty)
    (r : BitVec 64) (i : Nat) : Prop where
  path : KernelPath c tlb r i
  live : RootLive c tlb r
  separate : frame64 (c.mem r (i / 512 % 512)) ≠ r
  separateTop : c.pagingMode = .long64 → frame64 (c.mem r (i / 512 % 512)) ≠ c.cr3

/-- The three words the walk to slot `i` and to the root read. -/
def PathWord (c : UnifiedCpuState) (r : BitVec 64) (i : Nat) (g : BitVec 64) (j : Nat) : Prop :=
  (g = r ∧ j = 3) ∨ (g = r ∧ j = i / 512 % 512) ∨ (c.pagingMode = .long64 ∧ g = c.cr3 ∧ j = 0)

theorem TempLayout.keep (p : TempLayout c tlb r i) {mem : UnifiedMem} {tlb' : Nat → Dirty}
    (keep : KeepsPath c r i mem)
    (dirt : ∀ q g j, PathWord c r i g j → tlb' q g j = tlb q g j) :
    TempLayout {c with mem := mem} tlb' r i := by
  have root := p.live.keep mem tlb' (by
    rintro g j (⟨rfl, rfl⟩ | ⟨m, rfl, rfl⟩)
    · exact ⟨keep.self, fun q => dirt q _ _ (Or.inl ⟨rfl, rfl⟩)⟩
    · exact ⟨keep.top m, fun q => dirt q _ _ (Or.inr (Or.inr ⟨m, rfl, rfl⟩))⟩)
  refine ⟨⟨root.1, p.path.low, p.path.high, ?_, ?_, ?_, ?_⟩, root, ?_, ?_⟩
  · simpa only [keep.parent] using p.path.parent
  · exact (dirt _ _ _ (Or.inl ⟨rfl, rfl⟩)).trans p.path.selfCopy
  · exact (dirt _ _ _ (Or.inr (Or.inl ⟨rfl, rfl⟩))).trans p.path.parentCopy
  · exact fun m => (dirt _ _ _ (Or.inr (Or.inr ⟨m, rfl, rfl⟩))).trans (p.path.topCopy m)
  · simpa only [keep.parent] using p.separate
  · simpa only [keep.parent] using p.separateTop

/-- Frame-local writes include arbitrary page copies and zero fills. -/
def WritesOnly (old new : UnifiedMem) (f : BitVec 64) : Prop :=
  ∀ g, g ≠ f → new g = old g

theorem TempLayout.write (p : TempLayout c tlb r i) {f : BitVec 64} {mem : UnifiedMem}
    (locality : WritesOnly c.mem mem f) (hr : f ≠ r)
    (ht : c.pagingMode = .long64 → f ≠ c.cr3) :
    TempLayout {c with mem := mem} (fun q => markFrame (tlb q) f) r i := by
  apply p.keep ⟨congrFun (locality r hr.symm) _, congrFun (locality r hr.symm) _,
    fun m => congrFun (locality c.cr3 (ht m).symm) _⟩
  intro q g j on
  have : g ≠ f := by
    rcases on with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨m, rfl, _⟩
    · exact hr.symm
    · exact hr.symm
    · exact (ht m).symm
  unfold markFrame
  simp [this]

/-- Changing the leaf does not change the path used to reach the leaf. -/
theorem TempLayout.swap (p : TempLayout c tlb r i) (v : BitVec 64) :
    TempLayout { c with mem := replace c (frame64 (c.mem r (i / 512 % 512))) i v }
      (fun q => mark (tlb q) (frame64 (c.mem r (i / 512 % 512))) (written c i)) r i := by
  have w := p.write (f := frame64 (c.mem r (i / 512 % 512)))
    (mem := replace c (frame64 (c.mem r (i / 512 % 512))) i v) (by
      intro g ne
      funext j
      simp [replace, p.path.root.wide, writeUnifiedMem, ne]) p.separate p.separateTop
  apply TempLayout.keep (c := {c with mem := replace c (frame64 (c.mem r (i / 512 % 512))) i v})
    (tlb := fun q => markFrame (tlb q) (frame64 (c.mem r (i / 512 % 512)))) w
    ⟨rfl, rfl, fun _ => rfl⟩
  intro q g j on
  have ne : g ≠ frame64 (c.mem r (i / 512 % 512)) := by
    rcases on with ⟨rfl, _⟩ | ⟨rfl, _⟩ | ⟨m, rfl, _⟩
    · exact p.separate.symm
    · exact p.separate.symm
    · exact (p.separateTop m).symm
  unfold mark markFrame
  have : (g == frame64 (c.mem r (i / 512 % 512))) = false := by simpa using ne
  rw [this, Bool.false_and, Bool.or_false]

variable {M : X86HwModel} {s : Start M} {h : M.H} {st : State}

/-- Recover the actual extracted helper's prerequisite from the physical
    path to the temporary page. Root uniqueness follows from the walk. -/
theorem tempReach_of_layout
    (layout : ∀ va, M.hwInst.PageHardwareInst.temp_address h = ok va →
      ∃ R, TempLayout (M.view s.cpu h st) (M.tlb h) R (va.val / 4096)) :
    TempReach s h st := by
  intro va addr
  obtain ⟨R, p⟩ := layout va addr
  refine ⟨_, p.path.store, ?_⟩
  intro other live
  have eq := Option.some.inj ((p.path.root.resolve 0 (by decide) false).symm.trans
    (live.1.resolve 0 (by decide) false))
  subst other
  exact ⟨Or.inl p.separate, fun m => Or.inl (p.separateTop m)⟩

/-- The actual buffer access uses a second walk, through the newly
    installed leaf, rather than through the recursive alias of that leaf. -/
theorem KernelPath.buffer (p : KernelPath c tlb r i) {v : Nat} (idx : v / 4096 = i)
    (leaf : checkPerm64 (c.mem (frame64 (c.mem r (i / 512 % 512))) (i % 512)) kernelWrite = true) :
    walk c (BitVec.ofNat 64 v) kernelWrite =
      some (frame64 (c.mem (frame64 (c.mem r (i / 512 % 512))) (i % 512))) := by
  have := p.low
  have hi := p.high
  have hv : (BitVec.ofNat 64 v).toNat = v := by rw [BitVec.toNat_ofNat]; omega
  have parent := p.parent
  obtain ⟨rw, back, modes⟩ := p.root
  rcases modes with ⟨mode, valid, link⟩ | ⟨mode, valid, link, _⟩
  · let a := BitVec.ofNat 32 (BitVec.ofNat 64 v).toNat
    have val : a.toNat = v := by unfold a; rw [BitVec.toNat_ofNat,hv]; omega
    have mask : (511#32).toNat = 2 ^ 9 - 1 := rfl
    have d : (a >>> 30).toNat = 3 := by rw [BitVec.toNat_ushiftRight,val]; omega
    have dir : ((a >>> 21) &&& 511#32).toNat = i / 512 % 512 := by
      rw [BitVec.toNat_and,BitVec.toNat_ushiftRight,val,mask,Nat.and_two_pow_sub_one_eq_mod]; omega
    have pt : ((a >>> 12) &&& 511#32).toNat = i % 512 := by
      rw [BitVec.toNat_and,BitVec.toNat_ushiftRight,val,mask,Nat.and_two_pow_sub_one_eq_mod]; omega
    have fin : ∀ h, (⟨(a >>> 30).toNat,h⟩ : Fin 4) = 3 := fun _ => Fin.ext d
    unfold a at fin dir pt
    simp only [walk,hwWalk,mode,walkPae_eq,fin,dir,pt,toPhysMem,valid,link,parent,leaf]
    rfl
  · let a := BitVec.ofNat 64 v
    have mask : (511#64).toNat = 2 ^ 9 - 1 := rfl
    have bits : ∀ n : Nat, ((a >>> n) &&& 511#64).toNat = (v >>> n) % 512 := by
      intro n
      rw [BitVec.toNat_and,BitVec.toNat_ushiftRight,mask,Nat.and_two_pow_sub_one_eq_mod]
      unfold a; rw [hv]
    have top : ((a >>> 39) &&& 511#64).toNat = 0 := by rw [bits]; omega
    have pdpt : ((a >>> 30) &&& 511#64).toNat = 3 := by rw [bits]; omega
    have dir : ((a >>> 21) &&& 511#64).toNat = i / 512 % 512 := by rw [bits]; omega
    have pt : ((a >>> 12) &&& 511#64).toNat = i % 512 := by rw [bits]; omega
    unfold a at top pdpt dir pt
    simp only [walk,hwWalk,mode,walkLong4_eq,top,pdpt,dir,pt,toPhysMem,valid,link,rw,back,parent,leaf]
    rfl

end X86.RealDispatch
