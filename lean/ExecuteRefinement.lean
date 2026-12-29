/-
  ExecuteRefinement.lean
  ======================
  Discharges `TopLevel.todo_execute_dispatch_refines`:
  Proves that `dispatch.dispatch` on `Privilege.Guest` across ALL 3 x86 paging modes
  (`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long) preserves `GenericInv` and
  refines `ArchAbiSpec.Execute` for:
    1. Guest `Syscall` (`int_num = SYSCALL` or non-VM86 `VEC_BREAKPOINT`),
    2. Guest unhandled `Exception` escalation (`int_num ≤ LAST_EXCEPTION`, not `#PF`,
       with `handler64 = none` / `handler32 = none`, including VM86 `VEC_BREAKPOINT`).

  Zero `sorry`, zero custom axioms.
-/
import ArchX86Core
import ArchAbiSpec
import GenericPaging
import DispatchRefinement
import KernelGenRefinement
import SupervisorProofs

open Aeneas Aeneas.Std
open Aeneas.Std.Result
open GenericPaging
open DispatchRefinement
open KernelGenRefinement

namespace ExecuteRefinement

-- ============================================================================
-- 0. Monadic bind helpers & type-inequality proofs for `GenericHw.load`/`store`
-- ============================================================================

private lemma result_bind_ok {α β : Type} (a : α) (f : α → Result β) :
    (do let x ← ok a; f x) = f a := by rw [Std.bind_ok]

private lemma result_bind_ok2 {α β γ : Type} (a : α) (b : β) (f : α → β → Result γ) :
    (do let (x, y) ← ok (a, b); f x y) = f a b := by rw [Std.bind_ok]; rfl

private lemma result_bind_ok3 {α β γ δ : Type} (a : α) (b : β) (c : γ) (f : α → β → γ → Result δ) :
    (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := by rw [Std.bind_ok]; rfl

private lemma isize_0_ne_2 : (0#isize = 2#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_1_ne_2 : (1#isize = 2#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_1_ne_0 : (1#isize = 0#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private lemma isize_2_ne_0 : (2#isize = 0#isize) = False :=
  propext ⟨fun h => by have := congrArg IScalar.val h; scalar_tac, False.elim⟩

private theorem no_inj_nat : ∀ (n m : Nat), m < n →
    ∀ (f : Nat → Nat), (∀ i, i < n → f i < m) →
    (∀ a b, a < n → b < n → f a = f b → a = b) → False
  | 0, _, h, _, _, _ => absurd h (Nat.not_lt_zero _)
  | _ + 1, 0, _, f, hb, _ => absurd (hb 0 (Nat.zero_lt_succ _)) (Nat.not_lt_zero _)
  | n + 1, m + 1, h, f, hb, hinj => by
    let y := f n
    have hy : y < m + 1 := hb n (Nat.lt_succ_self n)
    have hne : ∀ i, i < n → f i ≠ y := by
      intro i hi heq
      have := hinj i n (Nat.lt_succ_of_lt hi) (Nat.lt_succ_self n) heq
      omega
    let g : Nat → Nat := fun i => if f i < y then f i else f i - 1
    refine no_inj_nat n m (by omega) g ?_ ?_
    · intro i hi
      dsimp only [g]
      have hfi := hb i (Nat.lt_succ_of_lt hi)
      have hne_i := hne i hi
      split_ifs <;> omega
    · intro a b ha hb_lt heq
      dsimp only [g] at heq
      have hna := hne a ha
      have hnb := hne b hb_lt
      have hfeq : f a = f b := by split_ifs at heq <;> omega
      exact hinj a b (Nat.lt_succ_of_lt ha) (Nat.lt_succ_of_lt hb_lt) hfeq

private def decodeBytes : List Std.U8 → Nat
  | [] => 0
  | b :: rest => b.val + 256 * decodeBytes rest

private theorem decodeBytes_ofFn : ∀ (n k : Nat), k < 256 ^ n →
    decodeBytes (List.ofFn (fun i : Fin n => (⟨BitVec.ofNat 8 (k / 256 ^ i.val)⟩ : Std.U8))) = k
  | 0, k, hk => by
    simp only [Nat.pow_zero] at hk
    simp [List.ofFn, decodeBytes]; omega
  | n + 1, k, hk => by
    rw [List.ofFn_succ]
    simp only [decodeBytes, Fin.val_zero, Nat.pow_zero, Nat.div_one, Fin.val_succ]
    have hdiv : ∀ i : Fin n, k / 256 ^ (i.val + 1) = (k / 256) / 256 ^ i.val := by
      intro i; rw [Nat.pow_succ', Nat.div_div_eq_div_mul]
    simp only [hdiv]
    have hk' : k / 256 < 256 ^ n := by
      rw [Nat.pow_succ'] at hk; exact Nat.div_lt_of_lt_mul hk
    rw [decodeBytes_ofFn n (k / 256) hk']
    have hb : (⟨BitVec.ofNat 8 k⟩ : Std.U8).val = k % 256 := by
      change (BitVec.ofNat 8 k).toNat = k % 256; simp
    rw [hb]; omega

private def fxEncodeNat (k : Nat) : arch_x86_core.x86_defs.FxState :=
  Array.from (List.ofFn (fun i : Fin 512 => (⟨BitVec.ofNat 8 (k / 256 ^ i.val)⟩ : Std.U8)))
    (by rw [List.length_ofFn]; rfl)

private theorem fxEncodeNat_injective {a b : Nat} (ha : a < 256 ^ 512) (hb : b < 256 ^ 512)
    (hab : fxEncodeNat a = fxEncodeNat b) : a = b := by
  have hl : (fxEncodeNat a).val = (fxEncodeNat b).val := congrArg Array.val hab
  simp only [fxEncodeNat, Array.from_val] at hl
  have hd := congrArg decodeBytes hl
  rw [decodeBytes_ofFn 512 a ha, decodeBytes_ofFn 512 b hb] at hd
  exact hd

private def regsToList (r : arch_x86_core.arch_abi.Regs) : List Std.U64 :=
  [r.gs, r.fs, r.es, r.ds, r.r15, r.r14, r.r13, r.r12, r.r11, r.r10, r.r9, r.r8,
   r.rdi, r.rsi, r.rbp, r.cr2, r.rbx, r.rdx, r.rcx, r.rax, r.int_num, r.err_code,
   r.frame.rip, r.frame.cs, r.frame.rflags, r.frame.rsp, r.frame.ss]

private def decodeU64s : List Std.U64 → Nat
  | [] => 0
  | w :: rest => w.val + 2 ^ 64 * decodeU64s rest

private theorem decodeU64s_lt : ∀ (l : List Std.U64), decodeU64s l < (2 ^ 64) ^ l.length
  | [] => by simp [decodeU64s]
  | w :: rest => by
    let B : Nat := 2 ^ 64
    change w.val + B * decodeU64s rest < B ^ (rest.length + 1)
    rw [Nat.pow_succ]
    have hw : w.val < B := w.hBounds
    have hr : decodeU64s rest + 1 ≤ B ^ rest.length := Nat.succ_le_of_lt (decodeU64s_lt rest)
    have hmul : B * (decodeU64s rest + 1) ≤ B * B ^ rest.length := Nat.mul_le_mul_left B hr
    rw [Nat.mul_add, Nat.mul_one] at hmul
    calc w.val + B * decodeU64s rest
        < B + B * decodeU64s rest := Nat.add_lt_add_right hw _
      _ = B * decodeU64s rest + B := Nat.add_comm _ _
      _ ≤ B * B ^ rest.length := hmul
      _ = B ^ rest.length * B := Nat.mul_comm _ _

private theorem decodeU64s_inj : ∀ (l1 l2 : List Std.U64),
    l1.length = l2.length → decodeU64s l1 = decodeU64s l2 → l1 = l2
  | [], [], _, _ => rfl
  | w1 :: r1, w2 :: r2, hlen, hdec => by
    simp only [decodeU64s] at hdec
    have hw1 : w1.val < 2 ^ 64 := w1.hBounds
    have hw2 : w2.val < 2 ^ 64 := w2.hBounds
    have hwv : w1.val = w2.val := by omega
    have hrd : decodeU64s r1 = decodeU64s r2 := by omega
    have hrl : r1.length = r2.length := by simpa using hlen
    rw [UScalar.eq_of_val_eq hwv, decodeU64s_inj r1 r2 hrl hrd]

private theorem regsToList_length (r : arch_x86_core.arch_abi.Regs) :
    (regsToList r).length = 27 := rfl

private def regsDecodeNat (r : arch_x86_core.arch_abi.Regs) : Nat :=
  decodeU64s (regsToList r)

private theorem regsDecodeNat_lt (r : arch_x86_core.arch_abi.Regs) :
    regsDecodeNat r < (2 ^ 64) ^ 27 := by
  have h := decodeU64s_lt (regsToList r)
  have hlen : (regsToList r).length = 27 := rfl
  rwa [hlen] at h

private theorem regsDecodeNat_injective : Function.Injective regsDecodeNat := by
  intro a b hab
  have hlist := decodeU64s_inj (regsToList a) (regsToList b) rfl hab
  cases a with | mk a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 a20 a21 a22 af =>
  cases b with | mk b1 b2 b3 b4 b5 b6 b7 b8 b9 b10 b11 b12 b13 b14 b15 b16 b17 b18 b19 b20 b21 b22 bf =>
  cases af; cases bf
  simp only [regsToList, List.cons.injEq, and_true] at hlist
  rcases hlist with ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  rfl

private theorem pow2_lt_256_512 (k : Nat) (hk : k < 8 * 512) : 2 ^ k < 256 ^ 512 := by
  have h256 : (256 : Nat) = 2 ^ 8 := by decide
  rw [h256, ← Nat.pow_mul]
  exact Nat.pow_lt_pow_right (by omega) hk

private theorem fxState_ne_u64 : arch_x86_core.x86_defs.FxState ≠ Std.U64 := by
  intro h
  have hlt : 2 ^ 64 < 256 ^ 512 := pow2_lt_256_512 64 (by omega)
  refine no_inj_nat (256 ^ 512) (2 ^ 64) hlt (fun k => (cast h (fxEncodeNat k)).val)
    (fun k _ => (cast h (fxEncodeNat k)).hBounds) ?_
  intro a b ha hb hab
  have h1 : cast h (fxEncodeNat a) = cast h (fxEncodeNat b) := UScalar.eq_of_val_eq hab
  have h2 : fxEncodeNat a = fxEncodeNat b := by
    have := congrArg (cast h.symm) h1; simpa using this
  exact fxEncodeNat_injective ha hb h2

private theorem fxState_ne_u32 : arch_x86_core.x86_defs.FxState ≠ Std.U32 := by
  intro h
  have hlt : 2 ^ 32 < 256 ^ 512 := pow2_lt_256_512 32 (by omega)
  refine no_inj_nat (256 ^ 512) (2 ^ 32) hlt (fun k => (cast h (fxEncodeNat k)).val)
    (fun k _ => (cast h (fxEncodeNat k)).hBounds) ?_
  intro a b ha hb hab
  have h1 : cast h (fxEncodeNat a) = cast h (fxEncodeNat b) := UScalar.eq_of_val_eq hab
  have h2 : fxEncodeNat a = fxEncodeNat b := by
    have := congrArg (cast h.symm) h1; simpa using this
  exact fxEncodeNat_injective ha hb h2

private theorem regs_ne_fxState : arch_x86_core.arch_abi.Regs ≠ arch_x86_core.x86_defs.FxState := by
  intro h
  have hlt : (2 ^ 64) ^ 27 < 256 ^ 512 := by
    rw [← Nat.pow_mul]
    exact pow2_lt_256_512 (64 * 27) (by omega)
  refine no_inj_nat (256 ^ 512) ((2 ^ 64) ^ 27) hlt (fun k => regsDecodeNat (cast h.symm (fxEncodeNat k)))
    (fun k _ => regsDecodeNat_lt _) ?_
  intro a b ha hb hab
  have h1 := regsDecodeNat_injective hab
  have h2 : fxEncodeNat a = fxEncodeNat b := by
    have := congrArg (cast h) h1; simpa using this
  exact fxEncodeNat_injective ha hb h2

private def regsEncode2Nat (k : Nat) : arch_x86_core.arch_abi.Regs :=
  let z : Std.U64 := 0#u64
  { gs := z, fs := z, es := z, ds := z, r15 := z, r14 := z, r13 := z, r12 := z,
    r11 := z, r10 := z, r9 := z, r8 := z, rdi := z, rsi := z, rbp := z, cr2 := z,
    rbx := ⟨BitVec.ofNat 64 (k / 2 ^ 64)⟩, rdx := z, rcx := z,
    rax := ⟨BitVec.ofNat 64 (k % 2 ^ 64)⟩, int_num := z, err_code := z,
    frame := { rip := z, cs := z, rflags := z, rsp := z, ss := z } }

private theorem regsEncode2Nat_injective {a b : Nat} (ha : a < 2 ^ 128) (hb : b < 2 ^ 128)
    (hab : regsEncode2Nat a = regsEncode2Nat b) : a = b := by
  have hrax := congrArg (fun r => r.rax.val) hab
  have hrbx := congrArg (fun r => r.rbx.val) hab
  dsimp only [regsEncode2Nat] at hrax hrbx
  have ha1 : (⟨BitVec.ofNat 64 (a % 2 ^ 64)⟩ : Std.U64).val = a % 2 ^ 64 := by
    change (BitVec.ofNat 64 (a % 2 ^ 64)).toNat = _; simp
  have hb1 : (⟨BitVec.ofNat 64 (b % 2 ^ 64)⟩ : Std.U64).val = b % 2 ^ 64 := by
    change (BitVec.ofNat 64 (b % 2 ^ 64)).toNat = _; simp
  have ha2 : (⟨BitVec.ofNat 64 (a / 2 ^ 64)⟩ : Std.U64).val = a / 2 ^ 64 := by
    change (BitVec.ofNat 64 (a / 2 ^ 64)).toNat = _; simp; omega
  have hb2 : (⟨BitVec.ofNat 64 (b / 2 ^ 64)⟩ : Std.U64).val = b / 2 ^ 64 := by
    change (BitVec.ofNat 64 (b / 2 ^ 64)).toNat = _; simp; omega
  rw [ha1, hb1] at hrax; rw [ha2, hb2] at hrbx
  omega

private theorem regs_ne_u64 : arch_x86_core.arch_abi.Regs ≠ Std.U64 := by
  intro h
  have hlt : 2 ^ 64 < 2 ^ 128 := Nat.pow_lt_pow_right (by omega) (by omega)
  refine no_inj_nat (2 ^ 128) (2 ^ 64) hlt (fun k => (cast h (regsEncode2Nat k)).val)
    (fun k _ => (cast h (regsEncode2Nat k)).hBounds) ?_
  intro a b ha hb hab
  have h1 : cast h (regsEncode2Nat a) = cast h (regsEncode2Nat b) := UScalar.eq_of_val_eq hab
  have h2 : regsEncode2Nat a = regsEncode2Nat b := by
    have := congrArg (cast h.symm) h1; simpa using this
  exact regsEncode2Nat_injective ha hb h2

private theorem regs_ne_u32 : arch_x86_core.arch_abi.Regs ≠ Std.U32 := by
  intro h
  have hlt : 2 ^ 32 < 2 ^ 128 := Nat.pow_lt_pow_right (by omega) (by omega)
  refine no_inj_nat (2 ^ 128) (2 ^ 32) hlt (fun k => (cast h (regsEncode2Nat k)).val)
    (fun k _ => (cast h (regsEncode2Nat k)).hBounds) ?_
  intro a b ha hb hab
  have h1 : cast h (regsEncode2Nat a) = cast h (regsEncode2Nat b) := UScalar.eq_of_val_eq hab
  have h2 : regsEncode2Nat a = regsEncode2Nat b := by
    have := congrArg (cast h.symm) h1; simpa using this
  exact regsEncode2Nat_injective ha hb h2

-- ============================================================================
-- 1. `GenericHw.load` / `store` lemmas for `FxState` and `Regs`
-- ============================================================================

lemma genericHw_load_fx {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize)
    (hva : vaddr.val ≥ 3232759808) :
    ∃ fx, GenericHw.load arch_x86_core.x86_defs.FxState.Insts.CoreMarkerCopy hw vaddr = ok fx := by
  unfold GenericHw.load
  by_cases hpae : hw.paeEnabled = true
  · simp only [hpae, ↓reduceIte, dite_eq_right, dite_eq_left, ite_eq_left,
               fxState_ne_u64, ↓reduceDIte, hva]
    cases hw.savedFx with
    | some fx => exact ⟨fx, rfl⟩
    | none => exact ⟨_, rfl⟩
  · simp only [hpae, Bool.false_eq_true, ↓reduceIte, fxState_ne_u32, ↓reduceDIte, hva]
    cases hw.savedFx with
    | some fx => exact ⟨fx, rfl⟩
    | none => exact ⟨_, rfl⟩

lemma genericHw_store_fx {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize)
    (fx : arch_x86_core.x86_defs.FxState) (hva : vaddr.val ≥ 3232759808) :
    GenericHw.store arch_x86_core.x86_defs.FxState.Insts.CoreMarkerCopy hw vaddr fx =
      ok { hw with savedFx := some fx } := by
  unfold GenericHw.store
  by_cases hpae : hw.paeEnabled = true
  · simp only [hpae, ↓reduceIte, fxState_ne_u64, ↓reduceDIte, hva]
  · simp only [hpae, Bool.false_eq_true, ↓reduceIte, fxState_ne_u32, ↓reduceDIte, hva]

lemma genericHw_store_regs {E : Type} [EntryModel E] (hw : GenericHw E) (vaddr : Std.Usize)
    (r : arch_x86_core.arch_abi.Regs) (hva : vaddr.val ≥ 3232759808) :
    GenericHw.store arch_x86_core.arch_abi.Regs.Insts.CoreMarkerCopy hw vaddr r =
      ok { hw with savedRegs := some r } := by
  unfold GenericHw.store
  by_cases hpae : hw.paeEnabled = true
  · simp only [hpae, ↓reduceIte, regs_ne_u64, regs_ne_fxState, ↓reduceDIte, hva]
  · simp only [hpae, Bool.false_eq_true, ↓reduceIte, regs_ne_u32, regs_ne_fxState, ↓reduceDIte, hva]

-- ============================================================================
-- 2. `swap_guest_fx` & `return_to_kernel` on `GenericHw E`
-- ============================================================================

private lemma cpu_cr4_ok {E : Type} [EntryModel E] (hw : GenericHw E) :
    ∃ c4, arch_x86_core.cpu.cr4 (GenericHw.hardwareInst E) hw = ok c4 := by
  unfold arch_x86_core.cpu.cr4 arch_x86_core.cpu.CpuCapabilities.cr4
  simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift]
  cases hb : ((hw.machine.caps.features &&& 1#u32) != 0#u32)
  · exact ⟨0#u32, by simp [hb]⟩
  · exact ⟨hw.cr4, by simp [hb]⟩

private lemma cpu_fx_format_ok (paging : arch_x86_core.paging.CpuPaging) (c4 : Std.U32) :
    ∃ ff, arch_x86_core.cpu.fx_format paging c4 = ok ff := by
  unfold arch_x86_core.cpu.fx_format arch_x86_core.x86_defs.cr4.OSFXSR
  have hsh : (1#u32 <<< 9#i32 : Result Std.U32) = ok 0x200#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  rw [hsh, result_bind_ok]
  simp only [lift, Std.bind_ok]
  cases h1 : ((c4 &&& 0x200#u32) != 0#u32) <;>
    simp only [Bool.false_eq_true, ↓reduceIte] <;>
    (unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
            arch_x86_core.paging.CoreCpuMode.read_discriminant;
     cases paging.mode <;>
       simp only [isize_0_ne_2, isize_1_ne_2, Std.bind_ok, ↓reduceIte, Bool.false_eq_true] <;>
       exact ⟨_, rfl⟩)

lemma swap_guest_fx_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808) :
    ∃ fx1,
      arch_x86_core.dispatch.swap_guest_fx (GenericHw.hardwareInst E) ctx =
        ok { ctx with hw := { ctx.hw with savedFx := some fx1 } } := by
  let addr := UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)
  have hgf : arch_x86_core.dispatch.guest_frame ctx.state.ring1_regs.rcx = ok addr := by
    unfold arch_x86_core.dispatch.guest_frame arch_x86_core.x86_defs.KERNEL_BASE
    simp only [lift, Std.bind_ok, massert]
    have hge : addr ≥ 3232759808#usize := hrcx
    simp [addr, hge]
  rcases genericHw_load_fx ctx.hw addr hrcx with ⟨fx, hload⟩
  rcases cpu_cr4_ok ctx.hw with ⟨c4, hc4⟩
  rcases cpu_fx_format_ok ctx.state.paging c4 with ⟨ff, hff⟩
  have hsave : ∀ area, arch_x86_core.cpu.save_fx (GenericHw.hardwareInst E) ctx area = ok (ctx, area) := by
    intro area
    unfold arch_x86_core.cpu.save_fx
    rw [hc4, result_bind_ok, hff, result_bind_ok]
    cases ff <;> simp [GenericHw.hardwareInst, GenericHw.x86Inst]
  have hrest : ∀ area, arch_x86_core.cpu.restore_fx (GenericHw.hardwareInst E) ctx area = ok ctx := by
    intro area
    unfold arch_x86_core.cpu.restore_fx
    rw [hc4, result_bind_ok, hff, result_bind_ok]
    cases ff <;> simp [GenericHw.hardwareInst, GenericHw.x86Inst]
  have hsw : ∃ fx1, arch_x86_core.cpu.switch_fx (GenericHw.hardwareInst E) ctx fx = ok (ctx, fx1) := by
    unfold arch_x86_core.cpu.switch_fx arch_x86_core.x86_defs.FxState.zeroed
    simp only [Std.bind_ok]
    rw [hsave, result_bind_ok2, hrest, result_bind_ok]
    exact ⟨_, rfl⟩
  rcases hsw with ⟨fx1, hswitch⟩
  have hst := genericHw_store_fx ctx.hw addr fx1 hrcx
  have hload' : (GenericHw.hardwareInst E).X86Inst.load
      arch_x86_core.x86_defs.FxState.Insts.CoreMarkerCopy ctx.hw addr = ok fx := hload
  have hst' : (GenericHw.hardwareInst E).X86Inst.store
      arch_x86_core.x86_defs.FxState.Insts.CoreMarkerCopy ctx.hw addr fx1 =
      ok { ctx.hw with savedFx := some fx1 } := hst
  refine ⟨fx1, ?_⟩
  unfold arch_x86_core.dispatch.swap_guest_fx
  rw [hgf, result_bind_ok, hload', result_bind_ok, hswitch, result_bind_ok2, hst', result_bind_ok]

lemma return_to_kernel_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs)
    (event : arch_x86_core.arch_abi.KernelEvent)
    (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
    (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808) :
    ∃ fx1 r_out,
      arch_x86_core.dispatch.return_to_kernel (GenericHw.hardwareInst E) ctx regs event =
        ok ({ ctx with hw := { ctx.hw with savedFx := some fx1, savedRegs := some regs } }, r_out) ∧
      r_out.frame = ctx.state.ring1_regs.frame := by
  let addr2 := UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)
  rcases swap_guest_fx_generic ctx hrcx with ⟨fx1, hswap⟩
  have hgf : arch_x86_core.dispatch.guest_frame ctx.state.ring1_regs.rdx = ok addr2 := by
    unfold arch_x86_core.dispatch.guest_frame arch_x86_core.x86_defs.KERNEL_BASE
    simp only [lift, Std.bind_ok, massert]
    have hge : addr2 ≥ 3232759808#usize := hrdx
    simp [addr2, hge]
  have henc : ∃ tag extra, arch_x86_core.arch_abi.KernelEvent.encode event = ok (tag, extra) := by
    unfold arch_x86_core.arch_abi.KernelEvent.encode
    cases event with
    | Irq => exact ⟨_, _, rfl⟩
    | Syscall => exact ⟨_, _, rfl⟩
    | Exception v =>
      have hsh : (UScalar.cast .U32 v <<< 8#i32 : Result Std.U32) =
          ok ⟨(UScalar.cast .U32 v).bv <<< 8⟩ := by
        simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp
      simp only [lift, Std.bind_ok, hsh]
      exact ⟨_, _, rfl⟩
  rcases henc with ⟨tag, extra, henc⟩
  have hshr : (extra >>> 32#i32 : Result Std.U64) = ok ⟨extra.bv >>> 32⟩ := by
    simp only [HShiftRight.hShiftRight, UScalar.shiftRight_IScalar, UScalar.shiftRight]; simp
  let hw1 : GenericHw E := { ctx.hw with savedFx := some fx1 }
  have hst := genericHw_store_regs hw1 addr2 regs hrdx
  have hst' : (GenericHw.hardwareInst E).X86Inst.store
      arch_x86_core.arch_abi.Regs.Insts.CoreMarkerCopy hw1 addr2 regs =
      ok { hw1 with savedRegs := some regs } := hst
  refine ⟨fx1, { ctx.state.ring1_regs with
      rdx := core.convert.num.FromU64U32.from (UScalar.cast .U32 extra),
      rcx := ⟨extra.bv >>> 32⟩,
      rax := core.convert.num.FromU64U32.from tag }, ?_, rfl⟩
  unfold arch_x86_core.dispatch.return_to_kernel
  rw [hswap, result_bind_ok, hgf, result_bind_ok, hst', result_bind_ok, henc, result_bind_ok2]
  simp only [lift, Std.bind_ok, hshr, hw1]

-- ============================================================================
-- 3. Guest Trap Classification & Event Mapping (`ArchAbiSpec.KernelEvent`)
-- ============================================================================

/-- Classification of guest trap exits covered by `dispatch_guest_refines_execute`:
    1. Syscall (`int_num = SYSCALL`, or `int_num = VEC_BREAKPOINT` in non-VM86 mode),
    2. Unhandled Exception escalation (`int_num ≤ LAST_EXCEPTION`, not `#PF`, and the
       active user-mode trap handler is `none`, including VM86 `VEC_BREAKPOINT`). -/
def GuestTrapSpec {E : Type} [EntryModel E] (_ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) : Prop :=
  (regs.int_num = arch_x86_core.trap.SYSCALL) ∨
  (regs.int_num = arch_x86_core.trap.VEC_BREAKPOINT) ∨
  (regs.int_num ≤ arch_x86_core.trap.LAST_EXCEPTION ∧
    regs.int_num ≠ arch_x86_core.trap.VEC_PF ∧
    regs.int_num ≠ arch_x86_core.trap.VEC_BREAKPOINT ∧
    (regs.int_num ≠ arch_x86_core.trap.VEC_NP ∨ regs.err_code ≠ 0x30#u64))

private lemma regs_mode_ok (regs : arch_x86_core.arch_abi.Regs) :
    ∃ um, arch_x86_core.arch_abi.Regs.mode regs = ok um := by
  unfold arch_x86_core.arch_abi.Regs.mode arch_x86_core.arch_abi.eflags.VM_FLAG
  have hsh : (1#u32 <<< 17#i32 : Result Std.U32) = ok 0x20000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  rw [hsh, result_bind_ok]
  simp only [lift, Std.bind_ok]
  split_ifs <;> exact ⟨_, rfl⟩

private lemma reflect_or_escalate_none {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs)
    (vec : Std.U8) (err : Std.U32) (cr2 : Std.U64) :
    ∃ regs',
      arch_x86_core.dispatch.reflect_or_escalate (GenericHw.hardwareInst E) EntryModel.inst
        ctx regs arch_x86_core.call.Request.Registers vec err cr2 =
        ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vec), ctx, regs',
            arch_x86_core.call.Request.Registers) := by
  unfold arch_x86_core.dispatch.reflect_or_escalate
  simp only [lift, Std.bind_ok]
  exact ⟨_, rfl⟩

private lemma regs_mode_frame_eq (r1 r2 : arch_x86_core.arch_abi.Regs) (hf : r1.frame = r2.frame) :
    arch_x86_core.arch_abi.Regs.mode r1 = arch_x86_core.arch_abi.Regs.mode r2 := by
  unfold arch_x86_core.arch_abi.Regs.mode; rw [hf]

private lemma is_hw_irq_false (v : Std.U64) (h : v.val < 32 ∨ v.val > 62) :
    arch_x86_core.trap.is_hw_irq v = ok false := by
  unfold arch_x86_core.trap.is_hw_irq arch_x86_core.trap.HW_IRQ_FIRST arch_x86_core.trap.HW_IRQ_LAST
  rcases h with hlt | hgt
  · have : ¬ (v ≥ 32#u64) := by scalar_tac
    simp [this]
  · have hge : v ≥ 32#u64 := by scalar_tac
    have hnle : ¬ (v ≤ 62#u64) := by scalar_tac
    simp [hge, hnle]

lemma guest_trap_generic {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs)
    (htrap : GuestTrapSpec ctx regs) :
    ∃ (ev : arch_x86_core.arch_abi.KernelEvent) (regs' : arch_x86_core.arch_abi.Regs),
      arch_x86_core.dispatch.guest_trap (GenericHw.hardwareInst E) EntryModel.inst
        ctx regs arch_x86_core.call.Request.Registers =
        ok (some ev, ctx, regs', arch_x86_core.call.Request.Registers) := by
  unfold arch_x86_core.dispatch.guest_trap
  rcases htrap with hsys | hbp | ⟨hle, hnpf, hnbp, _⟩
  · -- Case 1: SYSCALL (256)
    have hirq : arch_x86_core.trap.is_hw_irq regs.int_num = ok false := by
      rw [hsys]; exact is_hw_irq_false arch_x86_core.trap.SYSCALL (Or.inr (by
        unfold arch_x86_core.trap.SYSCALL; scalar_tac))
    have hne_pf : arch_x86_core.trap.SYSCALL ≠ arch_x86_core.trap.VEC_PF := by
      unfold arch_x86_core.trap.SYSCALL arch_x86_core.trap.VEC_PF; decide
    have hne_bp : arch_x86_core.trap.SYSCALL ≠ arch_x86_core.trap.VEC_BREAKPOINT := by
      unfold arch_x86_core.trap.SYSCALL arch_x86_core.trap.VEC_BREAKPOINT; decide
    rw [hirq, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte, hsys, hne_pf, hne_bp]
    exact ⟨arch_x86_core.arch_abi.KernelEvent.Syscall, regs, rfl⟩
  · -- Case 2: VEC_BREAKPOINT (3)
    have hirq : arch_x86_core.trap.is_hw_irq regs.int_num = ok false := by
      rw [hbp]; exact is_hw_irq_false arch_x86_core.trap.VEC_BREAKPOINT (Or.inl (by
        unfold arch_x86_core.trap.VEC_BREAKPOINT; scalar_tac))
    have hne_pf : arch_x86_core.trap.VEC_BREAKPOINT ≠ arch_x86_core.trap.VEC_PF := by
      unfold arch_x86_core.trap.VEC_BREAKPOINT arch_x86_core.trap.VEC_PF; decide
    rw [hirq, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte, hbp, hne_pf]
    rcases regs_mode_ok regs with ⟨um, hum⟩
    rw [hum, result_bind_ok]
    unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
           arch_x86_core.arch_abi.UserMode.read_discriminant
    cases um with
    | VM86 =>
      simp only [↓reduceIte, Std.bind_ok, lift]
      rcases reflect_or_escalate_none ctx regs 3#u8 (UScalar.cast .U32 regs.err_code) 0#u64 with ⟨regs', href⟩
      exact ⟨arch_x86_core.arch_abi.KernelEvent.Exception 3#u8, regs', href⟩
    | Mode32 =>
      simp only [isize_1_ne_0, ↓reduceIte, Std.bind_ok]
      exact ⟨arch_x86_core.arch_abi.KernelEvent.Syscall, regs, rfl⟩
    | Mode64 =>
      simp only [isize_2_ne_0, ↓reduceIte, Std.bind_ok]
      exact ⟨arch_x86_core.arch_abi.KernelEvent.Syscall, regs, rfl⟩
  · -- Case 3: Other exception `≤ LAST_EXCEPTION` (19) with no user handler
    have hirq : arch_x86_core.trap.is_hw_irq regs.int_num = ok false := by
      apply is_hw_irq_false; left
      unfold arch_x86_core.trap.LAST_EXCEPTION at hle; scalar_tac
    have hne_sys : regs.int_num ≠ arch_x86_core.trap.SYSCALL := by
      intro h; rw [h] at hle
      unfold arch_x86_core.trap.SYSCALL arch_x86_core.trap.LAST_EXCEPTION at hle; scalar_tac
    rw [hirq, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte, hnpf, hnbp, hne_sys, hle]
    by_cases hdbg : regs.int_num = arch_x86_core.trap.VEC_DEBUG
    · simp only [hdbg, ↓reduceIte, GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift]
      rcases reflect_or_escalate_none ctx regs (UScalar.cast .U8 arch_x86_core.trap.VEC_DEBUG) 0#u32 0#u64 with ⟨regs', href⟩
      exact ⟨arch_x86_core.arch_abi.KernelEvent.Exception (UScalar.cast .U8 arch_x86_core.trap.VEC_DEBUG), regs', href⟩
    · simp only [hdbg, ↓reduceIte, Std.bind_ok, lift]
      rcases reflect_or_escalate_none ctx regs (UScalar.cast .U8 regs.int_num) (UScalar.cast .U32 regs.err_code) 0#u64 with ⟨regs', href⟩
      exact ⟨arch_x86_core.arch_abi.KernelEvent.Exception (UScalar.cast .U8 regs.int_num), regs', href⟩

/-- Map concrete `arch_x86_core.arch_abi.KernelEvent` to `ArchAbiSpec.KernelEvent`. -/
def toSpecEvent : arch_x86_core.arch_abi.KernelEvent → ArchAbiSpec.KernelEvent
  | .Irq => .irq
  | .Syscall => .syscall
  | .Exception v => .exception ⟨v.bv⟩

private lemma genericInv_update_saved {E : Type} [EntryModel E] (hw : GenericHw E)
    (fx : Option arch_x86_core.x86_defs.FxState) (r : Option arch_x86_core.arch_abi.Regs)
    (hinv : GenericInv hw) :
    GenericInv (E := E) { hw with savedFx := fx, savedRegs := r } := by
  cases hinv; constructor <;> assumption

-- ============================================================================
-- 4. Main Theorem: `dispatch.dispatch (Guest)` Refines `ArchAbiSpec.Execute`
-- ============================================================================

/-- **Main Execute Refinement Theorem** (all 3 x86 paging modes via `[EntryModel E]`):
    From any `GenericInv ctx.hw` state with valid Ring-1 return frame, `dispatch.dispatch`
    on `Privilege.Guest` succeeds, preserves `GenericInv`, leaves user memory `absGenericHw`
    unchanged, and refines `ArchAbiSpec.Execute 1 (absGenericHw ctx.hw) (absGenericHw ctx'.hw) ev`. -/
theorem dispatch_guest_refines_execute {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool)
    (hinv : GenericInv ctx.hw)
    (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
    (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
    (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
    (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
    (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
    (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
    (hr1_mode : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
                (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
    (htrap : GuestTrapSpec ctx regs) :
    ∃ to_64 ctx' regs' req' budget ev,
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (to_64, ctx', regs', req') ∧
      GenericInv ctx'.hw ∧
      ArchAbiSpec.Execute budget (absGenericHw ctx.hw) (absGenericHw ctx'.hw) ev := by
  -- 1. `refresh_kernel_mappings_for` works for ANY `kernel_generation` and ANY `hw.gen`!
  rcases refresh_kernel_mappings_for_refines ctx hinv hkroot
    with ⟨ctx_r, hrefresh, hinv_r, habs_r, hmode_r, _, hr1_r, _, _, _, _, _, _, _, _, _, _⟩
  have hwide_r : wide = (match ctx_r.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) := by
    rw [hmode_r]; exact hwide
  have hrcx_r : (UScalar.cast .Usize (UScalar.cast .U32 ctx_r.state.ring1_regs.rcx)).val ≥ 3232759808 := by
    rw [hr1_r]; exact hrcx
  have hrdx_r : (UScalar.cast .Usize (UScalar.cast .U32 ctx_r.state.ring1_regs.rdx)).val ≥ 3232759808 := by
    rw [hr1_r]; exact hrdx
  have hr1_cs_r : (ctx_r.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64 := by
    rw [hr1_r]; exact hr1_cs
  have hr1_vm_r : (ctx_r.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64 := by
    rw [hr1_r]; exact hr1_vm
  have hr1_mode_r : arch_x86_core.arch_abi.Regs.mode ctx_r.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
      (arch_x86_core.arch_abi.Regs.mode ctx_r.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true) := by
    rw [hr1_r]; exact hr1_mode
  have htrap_r : GuestTrapSpec ctx_r regs := by
    rcases htrap with h1 | h2 | ⟨h1, h2, h3, h4⟩
    · exact Or.inl h1
    · exact Or.inr (Or.inl h2)
    · exact Or.inr (Or.inr ⟨h1, h2, h3, h4⟩)
  -- 2. `guest_trap` produces `some ev`
  rcases guest_trap_generic ctx_r regs htrap_r with ⟨ev, regs_t, hgt⟩
  -- 3. `return_to_kernel` saves FX + Regs in kernel half without touching page tables
  rcases return_to_kernel_generic ctx_r regs_t ev hrcx_r hrdx_r with ⟨fx1, r_out, hret, hrout_frame⟩
  let hw' : GenericHw E := { ctx_r.hw with savedFx := some fx1, savedRegs := some regs_t }
  let ctx' : arch_x86_core.core_state.Core (GenericHw E) := { ctx_r with hw := hw' }
  -- 4. `privilege_from_raw` on `r_out` (which has `ring1_regs.frame`) returns `Kernel`
  have hvm_sh : arch_x86_core.arch_abi.eflags.VM_FLAG = ok 0x20000#u32 := by
    unfold arch_x86_core.arch_abi.eflags.VM_FLAG
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hvm_zero : (r_out.frame.rflags &&& core.convert.num.FromU64U32.from 0x20000#u32) = 0#u64 := by
    rw [hrout_frame]; apply UScalar.eq_of_val_eq
    change (ctx_r.state.ring1_regs.frame.rflags.bv &&& 0x20000#64).toNat = 0
    rw [hr1_vm_r]; rfl
  have hpriv : arch_x86_core.trap.privilege_from_raw false r_out.frame.cs =
      ok arch_x86_core.trap.Privilege.Kernel := by
    unfold arch_x86_core.trap.privilege_from_raw
    simp only [Bool.false_eq_true, ↓reduceIte, lift, Std.bind_ok]
    have hcs1 : (r_out.frame.cs &&& 3#u64) = 1#u64 := by
      rw [hrout_frame]; apply UScalar.eq_of_val_eq
      change (ctx_r.state.ring1_regs.frame.cs.bv &&& 3#64).toNat = 1
      rw [hr1_cs_r]; rfl
    rw [hcs1]; rfl
  -- 5. `toggle_mode_if_needed` is a no-op because `wide` matches `mode` and `r_out` is `Mode32` (or `Mode64` in `Compat`)
  have hr_out_mode : arch_x86_core.arch_abi.Regs.mode r_out = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
      (arch_x86_core.arch_abi.Regs.mode r_out = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true) := by
    rw [regs_mode_frame_eq r_out ctx_r.state.ring1_regs hrout_frame]; exact hr1_mode_r
  have hr_out_vm86 : arch_x86_core.arch_abi.Regs.is_vm86 r_out = ok false := by
    unfold arch_x86_core.arch_abi.Regs.is_vm86
    rcases hr_out_mode with hm32 | ⟨hm64, _⟩
    · rw [hm32, result_bind_ok]
      unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
             arch_x86_core.arch_abi.UserMode.read_discriminant; simp
    · rw [hm64, result_bind_ok]
      unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
             arch_x86_core.arch_abi.UserMode.read_discriminant; simp
  have htoggle : arch_x86_core.dispatch.toggle_mode_if_needed
      (GenericHw.hardwareInst E) EntryModel.inst ctx' r_out wide false = ok (wide, ctx') := by
    unfold arch_x86_core.dispatch.toggle_mode_if_needed
    unfold arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
           arch_x86_core.paging.CoreCpuMode.read_discriminant
    rcases hr_out_mode with hm32 | ⟨hm64, hwt⟩
    · cases hm : ctx_r.state.paging.mode <;>
        simp only [ctx', hm, hwide_r, Std.bind_ok, isize_0_ne_2, isize_1_ne_2] <;>
        (rw [hm32, result_bind_ok];
         unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
                arch_x86_core.arch_abi.UserMode.read_discriminant;
         simp only [isize_1_ne_2, Std.bind_ok];
         rw [hr_out_vm86, result_bind_ok];
         simp [massert])
    · cases hm : ctx_r.state.paging.mode
      · rw [hm] at hwide_r; simp [hwt] at hwide_r
      · rw [hm] at hwide_r; simp [hwt] at hwide_r
      · simp only [ctx', hm, hwide_r, Std.bind_ok]
        rw [hm64, result_bind_ok]
        unfold arch_x86_core.arch_abi.UserMode.Insts.CoreCmpPartialEqUserMode.eq
               arch_x86_core.arch_abi.UserMode.read_discriminant
        simp only [Std.bind_ok]
        rw [hr_out_vm86, result_bind_ok]
        simp [massert]
  -- 6. `guest_exit_core` returns `ok none` on Ring-1 frame
  have hgec : arch_x86_core.descriptors.guest_exit_core r_out.frame.cs r_out.frame.rflags false = ok none := by
    unfold arch_x86_core.descriptors.guest_exit_core
    have hcs1 : (r_out.frame.cs &&& 3#u64) = 1#u64 := by
      rw [hrout_frame]; apply UScalar.eq_of_val_eq
      change (ctx_r.state.ring1_regs.frame.cs.bv &&& 3#64).toNat = 1
      rw [hr1_cs_r]; rfl
    have hvm_z : (r_out.frame.rflags &&& core.convert.num.FromU64U32.from 0x20000#u32) = 0#u64 := hvm_zero
    rw [hvm_sh, result_bind_ok]
    simp only [lift, Std.bind_ok, hcs1]
    have hne : (1#u64 = 3#u64) = False := by decide
    have hvm_nat : (r_out.frame.rflags.val &&& 131072) = 0 := by
      simpa using congrArg UScalar.val hvm_z
    simp [hne, hvm_z, hvm_nat]
  -- 7. Assemble `dispatch.dispatch`
  refine ⟨wide, ctx', r_out, arch_x86_core.call.Request.Registers, 1, toSpecEvent ev, ?_, ?_, ?_⟩
  · unfold arch_x86_core.dispatch.dispatch
    have hpeq_g : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
        arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Guest = ok true := by
      unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
             arch_x86_core.trap.Privilege.read_discriminant; simp
    have hpeq_gk : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
        arch_x86_core.trap.Privilege.Guest arch_x86_core.trap.Privilege.Kernel = ok false := by
      unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
             arch_x86_core.trap.Privilege.read_discriminant; simp
    have hpeq_kg : arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
        arch_x86_core.trap.Privilege.Kernel arch_x86_core.trap.Privilege.Guest = ok false := by
      unfold arch_x86_core.trap.Privilege.Insts.CoreCmpPartialEqPrivilege.eq
             arch_x86_core.trap.Privilege.read_discriminant; simp
    have htime : ∀ (h : GenericHw E) (st : arch_x86_core.arch_abi.ExecutionProfileStage),
        (GenericHw.hardwareInst E).time h st = ok h := fun _ _ => rfl
    rw [hpeq_g, result_bind_ok]
    simp only [↓reduceIte, htime, Std.bind_ok]
    rw [hrefresh, result_bind_ok, hpeq_gk, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2]
    have hnot_promote :
        (if regs.int_num = arch_x86_core.trap.VEC_NP then do
          let i ← lift (~~~ 3#u16)
          let i1 ← lift (arch_x86_core.arch_abi.USER_CS64 &&& i)
          let i2 ← lift (core.convert.num.FromU64U16.from i1)
          if regs.err_code = i2 then
            let b2 ← arch_x86_core.arch_abi.Regs.is_vm86 regs
            if b2 then ok (ctx_r.state, false)
            else
              let b3 ← arch_x86_core.paging.CoreCpuMode.Insts.CoreCmpPartialEqCoreCpuMode.eq
                ctx_r.state.paging.mode arch_x86_core.paging.CoreCpuMode.Pae
              let b4 ← if b3 then do
                let m ← (GenericHw.hardwareInst E).machine ctx_r.hw
                arch_x86_core.cpu.CpuCapabilities.long_mode m.caps
              else ok false
              ok (ctx_r.state, b4)
          else ok (ctx_r.state, false)
        else ok (ctx_r.state, false)) = ok (ctx_r.state, false) := by
      have hne_gp_or_err : regs.int_num ≠ arch_x86_core.trap.VEC_NP ∨ regs.err_code ≠ 0x30#u64 := by
        rcases htrap with hsys | hbp | ⟨_, _, _, hgp⟩
        · left; rw [hsys]; unfold arch_x86_core.trap.SYSCALL arch_x86_core.trap.VEC_NP; decide
        · left; rw [hbp]; unfold arch_x86_core.trap.VEC_BREAKPOINT arch_x86_core.trap.VEC_NP; decide
        · exact hgp
      have hsel30 : (core.convert.num.FromU64U16.from (arch_x86_core.arch_abi.USER_CS64 &&& ~~~3#u16) : Std.U64) = 0x30#u64 := by
        unfold arch_x86_core.arch_abi.USER_CS64; decide
      rcases hne_gp_or_err with hngp | hn30
      · simp [hngp]
      · by_cases hgp : regs.int_num = arch_x86_core.trap.VEC_NP
        · simp only [hgp, ↓reduceIte, lift, Std.bind_ok, hsel30, hn30]
        · simp only [hgp, ↓reduceIte]
    rw [hnot_promote, result_bind_ok2]
    simp only [Bool.false_eq_true, ↓reduceIte]
    have hgt' : arch_x86_core.dispatch.guest_trap (GenericHw.hardwareInst E) EntryModel.inst
        { hw := ctx_r.hw, state := ctx_r.state } regs arch_x86_core.call.Request.Registers =
        ok (some ev, ctx_r, regs_t, arch_x86_core.call.Request.Registers) := hgt
    have hbind4 : ∀ {α β γ δ ε : Type} (a : α) (b : β) (c : γ) (d : δ)
        (f : α → β → γ → δ → Result ε),
        (do let (x, y, z, w) ← ok (a, b, c, d); f x y z w) = f a b c d := fun _ _ _ _ _ => by simp [Std.bind_ok]
    have hbind3 : ∀ {α β γ δ : Type} (a : α) (b : β) (c : γ)
        (f : α → β → γ → Result δ),
        (do let (x, y, z) ← ok (a, b, c); f x y z) = f a b c := fun _ _ _ _ => by simp [Std.bind_ok]
    rw [hgt', hbind4]
    dsimp only
    rw [hret, result_bind_ok2]
    rw [hbind3]
    dsimp only
    unfold arch_x86_core.dispatch.finish_dispatch
    rw [hvm_sh]; simp only [bind_ok, lift, hvm_zero, bne_self_eq_false]
    rw [hpriv, result_bind_ok, hpeq_kg, result_bind_ok]
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2]
    have htoggle' : arch_x86_core.dispatch.toggle_mode_if_needed (GenericHw.hardwareInst E) EntryModel.inst
        { hw := { ctx_r.hw with savedFx := some fx1, savedRegs := some regs_t }, state := ctx_r.state } r_out wide false =
        ok (wide, ctx') := htoggle
    rw [htoggle', result_bind_ok2]
    simp only [hvm_zero, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
    rw [result_bind_ok2, hgec, result_bind_ok]
    simp only [bind_ok, hpeq_g, ↓reduceIte, htime, ctx', hw']; rfl
  · -- `GenericInv ctx'.hw` holds because `hw'` only updates `savedFx`/`savedRegs`
    exact genericInv_update_saved ctx_r.hw (some fx1) (some regs_t) hinv_r
  · -- `absGenericHw ctx'.hw = absGenericHw ctx_r.hw = absGenericHw ctx.hw`, so `Execute 1 ...` holds by `exitEarly`
    have habs' : absGenericHw ctx'.hw = absGenericHw ctx.hw := habs_r
    rw [habs']
    exact ArchAbiSpec.Execute.exitEarly 0 (absGenericHw ctx.hw) (toSpecEvent ev)

end ExecuteRefinement
