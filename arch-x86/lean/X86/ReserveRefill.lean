import X86.ReserveSafety

namespace X86.RealDispatch
open Aeneas Aeneas.Std Result arch_x86_core
open arch_abi.backend.page_supply_core X86.IntelCpu X86.UnifiedCpuIsolation

variable {c : UnifiedCpuState} {kernel : BitVec 64 → Prop} {rc : ReserveCore} {batch : BatchCore}

/-- Only the occupied prefix of a donated batch conveys ownership. -/
structure Donation (c : UnifiedCpuState) (kernel : BitVec 64 → Prop) (b : BatchCore) : Prop where
  size : b.count.val ≤ 64
  free : ∀ j, j < b.count.val → FreeFrame c kernel b.pages.val[j]!.bv
  unique : ∀ j k, j < k → k < b.count.val → b.pages.val[j]! ≠ b.pages.val[k]!

def DisjointBatch (r : ReserveCore) (b : BatchCore) : Prop :=
  ∀ j k, j < r.count.val → k < b.count.val → r.pages.val[j]! ≠ b.pages.val[k]!

private theorem pop_last (b : BatchCore) (lim : b.count.val ≤ 64) (pos : b.count.val > 0) :
    b.pop ⦃ out => ∃ p, out.1 = some p ∧ out.2.count.val + 1 = b.count.val ∧
      out.2.pages = b.pages ∧ p = b.pages.val[out.2.count.val]! ⦄ := by
  unfold BatchCore.pop
  split
  · scalar_tac
  step as ⟨i,hi⟩
  step as ⟨p,hp⟩
  refine ⟨p,rfl,by omega,?_⟩
  have len : b.pages.val.length = 64 := by simp [b.pages.property]
  change p = b.pages.val[i.val]!
  rw [List.getElem!_eq_getElem?_getD,List.getElem?_eq_getElem (by omega),Option.getD_some,hp]

theorem refill_safe (owned : ReserveSafe c kernel rc) (cap : rc.count.val ≤ 64)
    (donated : Donation c kernel batch) (sep : DisjointBatch rc batch) :
    supply_pages_core_loop0 rc batch ⦃ out =>
      ReserveSafe c kernel out.1 ∧ Donation c kernel out.2 ∧ DisjointBatch out.1 out.2 ∧
      out.1.count.val = min 64 (rc.count.val + batch.count.val) ∧
      out.1.count.val + out.2.count.val = rc.count.val + batch.count.val ⦄ := by
  unfold supply_pages_core_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_,b) : ReserveCore × BatchCore) => b.count.val)
    (inv := fun ((r,b) : ReserveCore × BatchCore) =>
      ReserveSafe c kernel r ∧ r.count.val ≤ 64 ∧ Donation c kernel b ∧ DisjointBatch r b ∧
      r.count.val + b.count.val = rc.count.val + batch.count.val)
  · rintro ⟨r,b⟩ ⟨safe,lim,gift,disj,sum⟩
    have cast : (UScalar.cast .Usize r.count).val = r.count.val := by
      rw [UScalar.cast_val_eq]; apply Nat.mod_eq_of_lt
      rcases System.Platform.numBits_eq with hb | hb <;> simp only [UScalarTy.numBits,hb] <;> omega
    unfold supply_pages_core_loop0.body ReserveCore.len SUPPLY_CAPACITY
    dsimp only
    simp only [Std.bind_ok]
    split
    · have room : r.count.val < 64 := by scalar_tac
      by_cases empty : b.count = 0#usize
      · simp only [BatchCore.pop,empty,↓reduceIte,Std.bind_ok,Std.uncurry_apply_pair,WP.spec_ok]
        exact ⟨safe,gift,disj,by scalar_tac,by rwa [← empty]⟩
      have pop := pop_last b gift.size (by scalar_tac)
      step as ⟨opt,b',p,hopt,n,kept,hit⟩
      subst opt
      have fresh : ∀ j, j < r.count.val → r.pages.val[j]! ≠ p := by
        intro j lt; rw [hit]; exact disj _ _ lt (by omega)
      have free : FreeFrame c kernel p.bv := by rw [hit]; exact gift.free _ (by omega)
      have push := safe.push room p free fresh
      step as ⟨r',next,inc,old,last⟩
      refine ⟨next,by omega,⟨by have := gift.size; omega,?_,?_⟩,?_,by omega,by omega⟩
      · intro j lt; rw [kept]; exact gift.free j (by omega)
      · intro j k lt hi; rw [kept]; exact gift.unique j k lt (by omega)
      · intro j k lt hi
        rw [kept]
        by_cases eq : j = r.count.val
        · rw [eq,last,hit]; exact Ne.symm (gift.unique _ _ hi (by omega))
        · rw [old j (by omega)]; exact disj _ _ (by omega) (by omega)
    · simp only [WP.spec_ok]
      have full : r.count.val = 64 := by scalar_tac
      exact ⟨safe,gift,disj,by omega,sum⟩
  · exact ⟨owned,cap,donated,sep,rfl⟩

/-- The first call starts with the extracted constructor, so the retire
    list is empty. The entire input batch fits without any hardware I/O. -/
theorem initial_supply_safe {H : Type} (ops : SupplyMemOps H) (h : H)
    (gift : Donation c kernel batch) :
    (do let sc ← SupplyCore.new
        supply_pages_core ops sc batch h) ⦃ out =>
      ReserveSafe c kernel out.2.1.reserve ∧ out.2.1.reserve.count.val = batch.count.val ∧
      out.2.1.fault_depth = 0#usize ∧ out.2.1.fault_pages_current = 0#usize ∧
      out.2.1.fault_pages_used = 0#usize ∧ out.2.2.1.count.val = 0 ∧ out.2.2.2 = h ⦄ := by
  let empty : ReserveCore := ⟨Array.repeat 64#usize 0#u64, 0#u64⟩
  have refill := refill_safe (rc := empty) (reserve_empty_safe rfl) (by change 0 ≤ 64; decide)
    gift (by intro j k hj; change j < 0 at hj; omega)
  unfold SupplyCore.new ReserveCore.new supply_pages_core
  simp only [Std.bind_ok,massert,↓reduceIte]
  step as ⟨rc',rest,own,_,_,size,total⟩
  have zero : empty.count.val = 0 := rfl
  have cap := gift.size
  have count : rc'.count.val = batch.count.val := by omega
  have done : rest.count.val = 0 := by omega
  have drain : supply_pages_core_loop1 ops 0#u64 0#usize rest h = ok (0#u64,0#usize,rest,h) := by
    rw [supply_pages_core_loop1, Aeneas.Std.loop.eq_1]
    simp only [supply_pages_core_loop1.body, BatchCore.len, Std.bind_ok, bne_self_eq_false,
      Bool.false_eq_true, ↓reduceIte, ite_self]
  simp only [drain,Std.bind_ok,Std.uncurry_apply_pair,ReserveCore.len,SUPPLY_CAPACITY]
  have le : (UScalar.cast .Usize rc'.count).val ≤ 64 := by
    rw [UScalar.cast_val_eq]; exact le_trans (Nat.mod_le _ _) (by omega)
  step
  exact ⟨own,count,done⟩

end X86.RealDispatch
