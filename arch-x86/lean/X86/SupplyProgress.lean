import X86.ArchX86Core

/-! Allocation progress for the supply implementation linked into the dispatcher. -/
namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open arch_abi.backend.page_supply_core arch_abi.backend.page_supply

/-- A fault can spend the entire reserve without overflowing either counter. -/
structure SupplyBounds (sup : PageSupply) (input : arch_abi.page_supply.PageInput) : Prop where
  reserve : sup.core.reserve.count.val ≤ 64
  batch : input.count.val ≤ 64
  current : sup.core.fault_pages_current.val + sup.core.reserve.count.val ≤ UScalar.max .Usize
  used : sup.core.fault_pages_used.val + sup.core.reserve.count.val ≤ UScalar.max .Usize

private theorem runSupply {α : Type} {m : Result α} {p : α → Prop}
    (spec : m ⦃ p ⦄) : ∃ a, m = ok a ∧ p a := by
  cases run : m with
  | ret a => rw [run, WP.spec_ok] at spec; exact ⟨a, rfl, spec⟩
  | vis ev k => rw [run] at spec; exact False.elim ((WP.spec_vis ev k).mp spec)
  | div => rw [run] at spec; exact False.elim (WP.spec_div.mp spec)

abbrev takePage := PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
abbrev available := PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.page_available

variable {sup : PageSupply} {input : arch_abi.page_supply.PageInput}

theorem take_reserve_exact (bounds : SupplyBounds sup input)
    (depth : sup.core.fault_depth ≠ 0#usize) (pos : 1 ≤ sup.core.reserve.count.val) :
    ∃ p next, takePage sup input = ok (some p, next, input) ∧
      next.core.fault_depth = sup.core.fault_depth ∧
      next.core.reserve.count.val = sup.core.reserve.count.val - 1 ∧
      next.core.fault_pages_current.val = sup.core.fault_pages_current.val + 1 ∧
      next.core.fault_pages_used.val = sup.core.fault_pages_used.val + 1 ∧
      SupplyBounds next input ∧
      p = sup.core.reserve.pages.val[next.core.reserve.count.val]! ∧
      next.core.reserve.pages = sup.core.reserve.pages := by
  have lim := bounds.reserve
  have cur := bounds.current
  have used := bounds.used
  have pop : sup.core.reserve.pop ⦃ out => ∃ p, out.1 = some p ∧
      out.2.count.val = sup.core.reserve.count.val - 1 ∧
      p = sup.core.reserve.pages.val[out.2.count.val]! ∧
      out.2.pages = sup.core.reserve.pages ⦄ := by
    unfold ReserveCore.pop
    split
    · scalar_tac
    step as ⟨i, hi⟩
    have cast : (UScalar.cast .Usize i).val = i.val := by
      rw [UScalar.cast_val_eq]
      apply Nat.mod_eq_of_lt
      simp only [UScalarTy.numBits]
      rcases System.Platform.numBits_eq with hb | hb <;> rw [hb] <;> omega
    simp only [lift, Std.bind_ok]
    step as ⟨p, hp⟩
    refine ⟨p, rfl, hi, ?_⟩
    rw [← cast, hp, getElem!_pos]
  obtain ⟨⟨o, rc⟩, hp, p, ho, hc, hit, kept⟩ := runSupply pop
  change o = some p at ho
  subst o
  change rc.count.val = sup.core.reserve.count.val - 1 at hc
  obtain ⟨c, hcur, ec⟩ := runSupply (UScalar.add_spec
    (x := sup.core.fault_pages_current) (y := 1#usize) (by scalar_tac))
  obtain ⟨u, hused, eu⟩ := runSupply (UScalar.add_spec
    (x := sup.core.fault_pages_used) (y := 1#usize) (by scalar_tac))
  unfold takePage PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page
    PageSupply.take_page take_page_core
  simp only [bne_iff_ne, ite_eq_left depth, hp, Std.bind_ok, Std.uncurry_apply_pair, hcur, hused]
  refine ⟨p, { core := { sup.core with reserve := rc, fault_pages_current := c, fault_pages_used := u } }, rfl, rfl, hc, ec, eu, ?_, hit, kept⟩
  have one : (1#usize).val = 1 := rfl
  constructor
  · exact hc.trans_le (by omega)
  · exact bounds.batch
  · change c.val + rc.count.val ≤ _
    omega
  · change u.val + rc.count.val ≤ _
    omega

theorem take_reserve (bounds : SupplyBounds sup input)
    (depth : sup.core.fault_depth ≠ 0#usize) (pos : 1 ≤ sup.core.reserve.count.val) :
    ∃ p next, takePage sup input = ok (some p, next, input) ∧
      next.core.fault_depth = sup.core.fault_depth ∧
      next.core.reserve.count.val = sup.core.reserve.count.val - 1 ∧
      next.core.fault_pages_current.val = sup.core.fault_pages_current.val + 1 ∧
      next.core.fault_pages_used.val = sup.core.fault_pages_used.val + 1 ∧
      SupplyBounds next input := by
  obtain ⟨p, next, run, hd, hr, hc, hu, good, _⟩ := take_reserve_exact bounds depth pos
  exact ⟨p, next, run, hd, hr, hc, hu, good⟩

theorem take_available (bounds : SupplyBounds sup input) :
    ∃ b, available sup input = ok b ∧
      (b = true → ∃ p next batch, takePage sup input = ok (some p, next, batch) ∧
        next.core.fault_depth = sup.core.fault_depth ∧
        sup.core.reserve.count.val - 1 ≤ next.core.reserve.count.val ∧
        next.core.fault_pages_current.val ≤ sup.core.fault_pages_current.val + 1 ∧
        (sup.core.fault_depth = 0#usize → next.core.reserve.count = sup.core.reserve.count) ∧
        SupplyBounds next batch) := by
  unfold available PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.page_available
    PageSupply.page_available
  by_cases depth : sup.core.fault_depth = 0#usize
  · simp only [depth, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
      arch_abi.page_supply.PageInput.is_empty, BatchCore.is_empty, Std.bind_ok]
    refine ⟨_, rfl, ?_⟩
    intro nonempty
    have pos : input.count.val > 0 := by simp at nonempty; scalar_tac
    have lim := bounds.batch
    have pop : input.pop ⦃ out => ∃ p, out.1 = some p ∧ out.2.count.val ≤ 64 ⦄ := by
      unfold BatchCore.pop
      split
      · scalar_tac
      step as ⟨i, hi⟩
      step as ⟨p, _⟩
      exact ⟨p, rfl, by scalar_tac⟩
    obtain ⟨⟨o, batch⟩, hp, p, ho, hc⟩ := runSupply pop
    change o = some p at ho
    subst o
    refine ⟨p, sup, batch, ?_, depth, by omega, by omega, fun _ => rfl,
      ⟨bounds.reserve, hc, bounds.current, bounds.used⟩⟩
    simp only [takePage, PageSupply.Insts.Arch_abiBackendPage_supplyPageSupplyOps.take_page,
      PageSupply.take_page, take_page_core, depth, bne_self_eq_false, Bool.false_eq_true,
      ↓reduceIte, hp, Std.bind_ok, Std.uncurry_apply_pair]
  · simp only [bne_iff_ne, ite_eq_left depth, ReserveCore.is_empty, Std.bind_ok]
    refine ⟨_, rfl, ?_⟩
    intro nonempty
    have pos : 1 ≤ sup.core.reserve.count.val := by simp at nonempty; scalar_tac
    obtain ⟨p, next, run, hd, hr, hc, _, good⟩ := take_reserve bounds depth pos
    exact ⟨p, next, input, run, hd, hr.ge, hc.le, fun eq => (depth eq).elim, good⟩

end X86.RealDispatch
