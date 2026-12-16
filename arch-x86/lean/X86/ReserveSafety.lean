import X86.WindowSafety

/-! Ownership of frames in the active prefix of the extracted fault reserve. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open arch_abi.backend.page_supply_core arch_abi.backend.page_supply
open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation X86.LiveEntries

/-- Truncating an oversized frame number could alias protected memory. -/
structure FreeFrame (c : UnifiedCpuState) (kernel : BitVec 64 → Prop) (f : BitVec 64) : Prop where
  fits : f.toNat < (if wide c then 2^40 else 2^20)
  table : ¬isPtFrame c.mem c.pagingMode c.cr3 c.paePdpt f
  descriptor : ¬isDescFrame c f
  image : ¬kernel f

structure ReserveSafe (c : UnifiedCpuState) (kernel : BitVec 64 → Prop) (rc : ReserveCore) : Prop where
  safe : ∀ j, j < rc.count.val → FreeFrame c kernel rc.pages.val[j]!.bv
  unique : ∀ j k, j < k → k < rc.count.val → rc.pages.val[j]! ≠ rc.pages.val[k]!

variable {c : UnifiedCpuState} {kernel : BitVec 64 → Prop} {rc : ReserveCore}
  {sup : PageSupply} {input : arch_abi.page_supply.PageInput}
  {tlb : Nat → Dirty} {r f : BitVec 64} {i : Nat}

theorem reserve_empty_safe (empty : rc.count.val = 0) : ReserveSafe c kernel rc :=
  ⟨fun _ lt => by omega, fun _ _ lt lim => by omega⟩

/-- Admitting one new frame preserves exclusivity and isolation of every
    earlier frame. The only new obligations concern the donated page. -/
theorem ReserveSafe.push (safe : ReserveSafe c kernel rc) (room : rc.count.val < 64)
    (page : U64) (free : FreeFrame c kernel page.bv)
    (new : ∀ j, j < rc.count.val → rc.pages.val[j]! ≠ page) :
    rc.push page ⦃ next => ReserveSafe c kernel next ∧ next.count.val = rc.count.val + 1 ∧
      (∀ j, j < rc.count.val → next.pages.val[j]! = rc.pages.val[j]!) ∧
      next.pages.val[rc.count.val]! = page ⦄ := by
  have cast : (UScalar.cast .Usize rc.count).val = rc.count.val := by
    rw [UScalar.cast_val_eq]
    apply Nat.mod_eq_of_lt
    simp only [UScalarTy.numBits]
    rcases System.Platform.numBits_eq with hb | hb <;> rw [hb] <;> omega
  unfold ReserveCore.push SUPPLY_CAPACITY
  simp only [lift, Std.bind_ok]
  step
  step as ⟨a, ha⟩
  step as ⟨n, hn⟩
  have old : ∀ j, j < rc.count.val → a.val[j]! = rc.pages.val[j]! := by
    intro j lt
    rw [ha, Array.set_val_eq, cast]
    simp [List.getElem?_set_ne (show rc.count.val ≠ j by omega)]
  have last : a.val[rc.count.val]! = page := by
    rw [ha, Array.set_val_eq, cast]
    have len : rc.pages.val.length = 64 := by simp [rc.pages.property]
    simp [List.getElem?_set_self (show rc.count.val < rc.pages.val.length by omega)]
  refine ⟨⟨?_, ?_⟩, by omega, old, last⟩
  · intro j lt
    change j < n.val at lt
    change FreeFrame c kernel a.val[j]!.bv
    by_cases eq : j = rc.count.val
    · rw [eq, last]; exact free
    · rw [old j (by omega)]; exact safe.safe j (by omega)
  · intro j k lt lim
    change k < n.val at lim
    change a.val[j]! ≠ a.val[k]!
    rw [old j (by omega)]
    by_cases eq : k = rc.count.val
    · rw [eq, last]; exact new j (by omega)
    · rw [old k (by omega)]; exact safe.unique j k lt (by omega)

/-- The actual Rust fault allocation returns an isolated frame and
    removes the only occurrence from the live portion of the reserve. -/
theorem take_isolated (bounds : SupplyBounds sup input)
    (owned : ReserveSafe c kernel sup.core.reserve)
    (depth : sup.core.fault_depth ≠ 0#usize) (pos : 1 ≤ sup.core.reserve.count.val) :
    ∃ p next, takePage sup input = ok (some p, next, input) ∧
      FreeFrame c kernel p.bv ∧ ReserveSafe c kernel next.core.reserve ∧
      (∀ j, j < next.core.reserve.count.val → next.core.reserve.pages.val[j]! ≠ p) ∧
      SupplyBounds next input := by
  obtain ⟨p, next, run, _, n, _, _, good, hit, kept⟩ := take_reserve_exact bounds depth pos
  refine ⟨p, next, run, ?_, ⟨?_, ?_⟩, ?_, good⟩
  · rw [hit]; exact owned.safe _ (by omega)
  · intro j lt; rw [kept]; exact owned.safe _ (by omega)
  · intro j k lt lim; rw [kept]; exact owned.unique _ _ lt (by omega)
  · intro j lt; rw [kept, hit]; exact owned.unique _ _ lt (by omega)

theorem RootWin_active (w : RootWin c r) :
    isPtFrame c.mem c.pagingMode c.cr3 c.paePdpt r := by
  rcases w.2.2 with ⟨mode, ok, link⟩ | ⟨mode, ok, link, _⟩
  · rw [mode]; exact Or.inl ⟨3, ok, link.symm⟩
  · rw [mode]
    refine Or.inr (Or.inl ⟨0, ?_, link.symm⟩)
    simp [kernelWrite, checkPerm64] at ok
    exact ok.1

theorem TempLayout.write_free (p : TempLayout c tlb r i)
    (free : FreeFrame c kernel f) {mem : UnifiedMem} (write : WritesOnly c.mem mem f) :
    TempLayout {c with mem := mem} (fun q => markFrame (tlb q) f) r i := by
  refine p.write write (fun eq => free.table (eq.symm ▸ RootWin_active p.path.root)) ?_
  intro long eq
  apply free.table
  rw [long]
  exact Or.inl eq

/-- Accounting alone cannot justify taking even one frame. A singleton
    reserve can contain the active root for any 64-bit self-mapped CPU. -/
theorem count_allows_root (w : RootWin c r) :
    ∃ sup input next, SupplyBounds sup input ∧ sup.core.fault_depth = 1#usize ∧
      sup.core.reserve.count.val = 1 ∧ takePage sup input = ok (some ⟨r⟩, next, input) ∧
      ¬FreeFrame c kernel r := by
  let sup : PageSupply := ⟨⟨⟨Array.repeat 64#usize ⟨r⟩, 1#u64⟩, 0#u64, 0#usize,
    1#usize, 0#usize, 0#usize, 0#usize⟩⟩
  let input : arch_abi.page_supply.PageInput := ⟨Array.repeat 64#usize 0#u64, 0#usize⟩
  have bounds : SupplyBounds sup input := by
    constructor <;> simp [sup, input, UScalar.max, UScalarTy.numBits] <;>
      rcases System.Platform.numBits_eq with hb | hb <;> simp [hb]
  obtain ⟨p, next, run, _, n, _, _, _, hit, _⟩ :=
    take_reserve_exact bounds (by change 1#usize ≠ 0#usize; decide) (by exact le_rfl)
  have eq : p = ⟨r⟩ := by rw [hit, n]; rfl
  exact ⟨sup, input, next, bounds, rfl, rfl, eq ▸ run, fun free => free.table (RootWin_active w)⟩

end X86.RealDispatch
