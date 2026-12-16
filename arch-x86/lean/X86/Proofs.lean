import X86.EntryProofs

open Aeneas Aeneas.Std Result arch_x86_core arch_x86_core.paging

namespace X86.Proofs

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry64.Insts.Arch_x86_corePagingEntry

/-- `FrameRefs` whose methods panic by default. -/
def stubFrameRefs {H : Type _} : arch_abi.backend.page_supply.FrameRefs H where
  references := fun _ _ => fail .panic
  retain := fun _ _ => fail .panic
  release_unless_unique := fun _ _ => fail .panic

/-- `LiveEntries` whose methods panic by default. -/
def stubLiveEntries {H E : Type _} (eInst : Entry E) : hardware.LiveEntries H E where
  pagingEntryInst := eInst
  load_entry := fun _ _ => fail .panic
  swap_entry := fun _ _ _ => fail .panic

/-- Stub `PagingOps` whose methods panic by default; lightweight models override
    only the callbacks exercised by the function under verification. -/
def stubPagingOps {H E : Type _} (eInst : Entry E) : PagingOps H E where
  arch_abibackendpage_supplyFrameRefsInst := stubFrameRefs
  hardwareLiveEntriesInst := stubLiveEntries eInst
  EntryInst := eInst
  mapped_buffer := fun _ => fail .panic
  publish_kernel_root := fun _ _ _ => fail .panic
  temp_swap_in := fun _ _ => fail .panic
  invlpg := fun _ _ => fail .panic
  invalidate_tlb := fun _ => fail .panic
  flush_tlb := fun _ _ => fail .panic
  write_cr3 := fun _ _ => fail .panic

/-! ### Store view for unit specs

The live window is sparse and its slot addresses depend on the current
parents (`X86.LiveEntries`). A leaf-table operation reads and writes slots of
one table and never changes a parent of a slot it touches, so along its run
the window answers exactly like a store of those slots. `withSlots` pairs a
model's other hardware state with that store; the unit specs below are stated
for it. The physical contract is `X86.LiveEntries.SlotSpec`. -/

/-- Slot store over `Slice E`: loads index it, swaps exchange one slot. -/
def storeLive {H E : Type _} (eInst : Entry E) : hardware.LiveEntries (H × Slice E) E where
  pagingEntryInst := eInst
  load_entry := fun s i => s.2.index_usize i
  swap_entry := fun s i v => do
    let old ← s.2.index_usize i
    let d ← s.2.update i v
    ok (old, (s.1, d))

/-- `ops` with its live window replaced by an explicit slot store. Every other
    primitive acts on the first component only. -/
def withSlots {H E : Type _} (ops : PagingOps H E) : PagingOps (H × Slice E) E where
  arch_abibackendpage_supplyFrameRefsInst :=
    { references := fun s p => ops.arch_abibackendpage_supplyFrameRefsInst.references s.1 p
      retain := fun s p => do
        let (b, h) ← ops.arch_abibackendpage_supplyFrameRefsInst.retain s.1 p
        ok (b, (h, s.2))
      release_unless_unique := fun s p => do
        let (b, h) ← ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique s.1 p
        ok (b, (h, s.2)) }
  hardwareLiveEntriesInst := storeLive ops.EntryInst
  EntryInst := ops.EntryInst
  mapped_buffer := fun s => do
    let (b, back) ← ops.mapped_buffer s.1
    ok (b, fun b' => (back b', s.2))
  publish_kernel_root := fun s i e => do
    let h ← ops.publish_kernel_root s.1 i e
    ok (h, s.2)
  temp_swap_in := fun s p => do
    let (r, back) ← ops.temp_swap_in s.1 p
    ok (r, fun b => (back b, s.2))
  invlpg := fun s i => do let h ← ops.invlpg s.1 i; ok (h, s.2)
  invalidate_tlb := fun s => do let h ← ops.invalidate_tlb s.1; ok (h, s.2)
  flush_tlb := fun s c => do let (h, c') ← ops.flush_tlb s.1 c; ok ((h, s.2), c')
  write_cr3 := fun s v => do let h ← ops.write_cr3 s.1 v; ok (h, s.2)

@[step]
theorem store_load_spec {H E : Type _} [Inhabited E] (ops : PagingOps H E) (s : H × Slice E) (i : Std.Usize)
    (hi : i.val < s.2.length) :
    (withSlots ops).hardwareLiveEntriesInst.load_entry s i ⦃ x => x = s.2.val[i.val]! ⦄ := by
  change s.2.index_usize i ⦃ _ ⦄
  have := Slice.index_usize_spec s.2 i hi
  refine WP.spec_mono this ?_
  intro x hx; rw [hx, List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem, Option.getD_some]

@[step]
theorem store_swap_spec {H E : Type _} [Inhabited E] (ops : PagingOps H E) (s : H × Slice E) (i : Std.Usize) (v : E)
    (hi : i.val < s.2.length) :
    (withSlots ops).hardwareLiveEntriesInst.swap_entry s i v ⦃ (old, s') =>
      old = s.2.val[i.val]! ∧ s'.1 = s.1 ∧ s'.2 = s.2.set i v ⦄ := by
  change (do let old ← s.2.index_usize i; let d ← s.2.update i v; ok (old, (s.1, d))) ⦃ _ ⦄
  step with Slice.index_usize_spec as ⟨old, hold⟩
  step with Slice.update_spec as ⟨d, hd⟩
  refine ⟨?_, hd⟩
  rw [hold, List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem, Option.getD_some]

/-- `store_load_spec` for a bare `storeLive` instance (callers that take only
    `LiveEntries`, e.g. `sync_pae_hw_pdpt_core`). -/
@[step]
theorem storeLive_load_spec {H E : Type _} [Inhabited E] (eInst : Entry E) (s : H × Slice E) (i : Std.Usize)
    (hi : i.val < s.2.length) :
    (storeLive eInst).load_entry s i ⦃ x => x = s.2.val[i.val]! ⦄ := by
  change s.2.index_usize i ⦃ _ ⦄
  have := Slice.index_usize_spec s.2 i hi
  refine WP.spec_mono this ?_
  intro x hx; rw [hx, List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem, Option.getD_some]

@[step]
theorem storeLive_swap_spec {H E : Type _} [Inhabited E] (eInst : Entry E) (s : H × Slice E) (i : Std.Usize) (v : E)
    (hi : i.val < s.2.length) :
    (storeLive eInst).swap_entry s i v ⦃ (old, s') =>
      old = s.2.val[i.val]! ∧ s'.1 = s.1 ∧ s'.2 = s.2.set i v ⦄ := by
  change (do let old ← s.2.index_usize i; let d ← s.2.update i v; ok (old, (s.1, d))) ⦃ _ ⦄
  step with Slice.index_usize_spec as ⟨old, hold⟩
  step with Slice.update_spec as ⟨d, hd⟩
  refine ⟨?_, hd⟩
  rw [hold, List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem, Option.getD_some]

/-- Stub `PageSupplyOps` whose methods panic by default. -/
def stubPageSupplyOps {S : Type _} : arch_abi.backend.page_supply.PageSupplyOps S where
  page_available := fun _ _ => fail .panic
  take_page := fun _ _ => fail .panic
  retire := fun _ _ => fail .panic
  fault_enter := fun _ => fail .panic
  fault_exit := fun _ => fail .panic

private theorem uscalar_eq_of_bv {ty : UScalarTy} {a b : UScalar ty} (h : a.bv = b.bv) : a = b := by
  cases a; cases b; congr

private theorem usize_max_ge_2m : 2000000 ≤ UScalar.max .Usize := by
  simp only [UScalar.max, UScalarTy.numBits]
  rcases System.Platform.numBits_eq with h | h <;> simp [h]

private theorem recursive_idx_pae :
    recursive_idx_for_mode 3#usize 512#usize ⦃ r => r = 787971#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold recursive_idx_for_mode recursive_idx_for_mode_loop PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 3 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787968) ∨
      (d.val = 3 ∧ idx.val = 787971))
  · rintro ⟨idx, d⟩ hinv
    unfold recursive_idx_for_mode_loop.body PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 3#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
    · have hlt : d < 3#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr (Or.inr ⟨by omega, by omega⟩), by omega⟩
    · have hge : ¬(d < 3#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

private theorem recursive_idx_legacy :
    recursive_idx_for_mode 2#usize 1024#usize ⦃ r => r = 787200#usize ⦄ := by
  have hmax := usize_max_ge_2m
  unfold recursive_idx_for_mode recursive_idx_for_mode_loop PAGE_TABLE_BASE_IDX
  apply loop.spec_decr_nat
    (measure := fun ((_, d) : Std.Usize × Std.Usize) => 2 - d.val)
    (inv := fun ((idx, d) : Std.Usize × Std.Usize) =>
      (d.val = 1 ∧ idx.val = 786432) ∨
      (d.val = 2 ∧ idx.val = 787200))
  · rintro ⟨idx, d⟩ hinv
    unfold recursive_idx_for_mode_loop.body PAGE_TABLE_BASE_IDX
    dsimp only
    rcases hinv with ⟨hd, hidx⟩ | ⟨hd, hidx⟩
    · have hlt : d < 2#usize := by scalar_tac
      simp only [hlt, ↓reduceIte]
      step*
      exact ⟨Or.inr ⟨by omega, by omega⟩, by omega⟩
    · have hge : ¬(d < 2#usize) := by scalar_tac
      simp only [hge, ↓reduceIte, WP.spec_ok]
      scalar_tac
  · exact Or.inl ⟨rfl, rfl⟩

theorem kernel_root_slot_e64_total (idx : Std.Usize) :
    kernel_root_slot Entry64.Insts.Arch_x86_corePagingEntry idx ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  unfold kernel_root_slot root_base_for_mode PAGE_TABLE_BASE_IDX
  dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
  unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae
  simp only [↓reduceIte, Std.bind_ok]
  step with recursive_idx_pae as ⟨r, hr⟩
  subst hr
  step*

theorem kernel_root_slot_e32_total (idx : Std.Usize) :
    kernel_root_slot Entry32.Insts.Arch_x86_corePagingEntry idx ⦃ _ => True ⦄ := by
  have hmax := usize_max_ge_2m
  unfold kernel_root_slot root_base_for_mode PAGE_TABLE_BASE_IDX
  dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
  unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae
  try simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok]
  step with recursive_idx_legacy as ⟨r, hr⟩
  subst hr
  step*

/-- `write_entry` exchanges one slot and, for a kernel root slot, publishes it. -/
theorem write_entry_e64_spec
    {H : Type _} (ops : PagingOps H Entry64)
    (hPub : ∀ (hw : H) (slot : Std.Usize) (e : Entry64), ops.publish_kernel_root hw slot e = ok hw)
    (entries : Slice Entry64) (hw : H) (idx : Std.Usize) (incoming : Entry64)
    (hidx : idx.val < entries.length) :
    write_entry Entry64.Insts.Arch_x86_corePagingEntry (withSlots ops) (hw, entries) idx incoming
      ⦃ (out, (hw', entries')) =>
      out = entries.val[idx.val]! ∧
      entries' = entries.set idx incoming ∧
      hw' = hw ⦄ := by
  unfold write_entry write_live_entry
  step with store_swap_spec as ⟨r, hold, h1, h2⟩
  rcases r with ⟨old, s'⟩
  step with kernel_root_slot_e64_total as ⟨o⟩
  rcases s' with ⟨hw1, e1⟩
  dsimp only at hold h1 h2
  subst hw1 e1
  cases o with
  | none => simp only [Std.bind_ok, WP.spec_ok]; exact ⟨hold, rfl, rfl⟩
  | some slot =>
    simp only [withSlots, hPub, Std.bind_ok, WP.spec_ok]
    exact ⟨hold, rfl, rfl⟩

theorem write_entry_e32_spec
    {H : Type _} (ops : PagingOps H Entry32)
    (hPub : ∀ (hw : H) (slot : Std.Usize) (e : Entry32), ops.publish_kernel_root hw slot e = ok hw)
    (entries : Slice Entry32) (hw : H) (idx : Std.Usize) (incoming : Entry32)
    (hidx : idx.val < entries.length) :
    write_entry Entry32.Insts.Arch_x86_corePagingEntry (withSlots ops) (hw, entries) idx incoming
      ⦃ (out, (hw', entries')) =>
      out = entries.val[idx.val]! ∧
      entries' = entries.set idx incoming ∧
      hw' = hw ⦄ := by
  unfold write_entry write_live_entry
  step with store_swap_spec as ⟨r, hold, h1, h2⟩
  rcases r with ⟨old, s'⟩
  step with kernel_root_slot_e32_total as ⟨o⟩
  rcases s' with ⟨hw1, e1⟩
  dsimp only at hold h1 h2
  subst hw1 e1
  cases o with
  | none => simp only [Std.bind_ok, WP.spec_ok]; exact ⟨hold, rfl, rfl⟩
  | some slot =>
    simp only [withSlots, hPub, Std.bind_ok, WP.spec_ok]
    exact ⟨hold, rfl, rfl⟩

theorem release_page_low_false
    {E S H : Type _} (eInst : Entry E)
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (ops : PagingOps H E)
    (supply : S) (hw hw' : H) (page : Std.U64)
    (hRel : ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw page = ok (false, hw')) :
    release_page_low eInst sOps ops supply hw page = ok (supply, hw') := by
  simp [release_page_low, hRel]

theorem release_page_low_none_spec
    {E S H : Type _} (eInst : Entry E)
    (sOps : arch_abi.backend.page_supply.PageSupplyOps S) (ops : PagingOps H E)
    (supply : S) (hw hw' : H) (page : Std.U64)
    (hRel : ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw page = ok (false, hw')) :
    release_page_low eInst sOps ops supply hw page ⦃ (s', hw'') =>
      s' = supply ∧ hw'' = hw' ⦄ := by
  simp [release_page_low, hRel]

theorem withSlots_references {H E : Type _} (ops : PagingOps H E) (s : H × Slice E) (p : Std.U64) :
    (withSlots ops).arch_abibackendpage_supplyFrameRefsInst.references s p =
      ops.arch_abibackendpage_supplyFrameRefsInst.references s.1 p := rfl

theorem withSlots_release {H E : Type _} (ops : PagingOps H E) (hw hw' : H) (es : Slice E) (p : Std.U64)
    (h : ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw p = ok (false, hw')) :
    (withSlots ops).arch_abibackendpage_supplyFrameRefsInst.release_unless_unique (hw, es) p =
      ok (false, (hw', es)) := by
  simp [withSlots, h]

/-- Pure little-endian decode of slot `k` (8 bytes) from a 4096-byte page buffer. -/
def decodeEntry64 (buf : Array Std.U8 4096#usize) (k : Nat) : Entry64 :=
  let b := fun j => BitVec.setWidth 64 (buf.val[k * 8 + j]!).bv
  ⟨b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) |||
   (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56)⟩

/-- Pure little-endian decode of slot `k` (4 bytes) from a 4096-byte page buffer. -/
def decodeEntry32 (buf : Array Std.U8 4096#usize) (k : Nat) : Entry32 :=
  let b := fun j => BitVec.setWidth 32 (buf.val[k * 4 + j]!).bv
  ⟨b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24)⟩

/-- Decoded 512-entry `Entry64` page view of a 4096-byte page buffer. -/
def decodePage64 (buf : Array Std.U8 4096#usize) : List Entry64 :=
  List.ofFn (fun i : Fin 512 => decodeEntry64 buf i.val)

/-- Decoded 1024-entry `Entry32` page view of a 4096-byte page buffer. -/
def decodePage32 (buf : Array Std.U8 4096#usize) : List Entry32 :=
  List.ofFn (fun i : Fin 1024 => decodeEntry32 buf i.val)

private theorem decodeEntry64_reconstruct (v : BitVec 64) :
    let b := fun (j : Nat) => BitVec.setWidth 64 (BitVec.setWidth 8 (v >>> (j * 8)))
    b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) |||
    (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56) = v := by
  bv_decide

private theorem decodeEntry32_reconstruct (v : BitVec 32) :
    let b := fun (j : Nat) => BitVec.setWidth 32 (BitVec.setWidth 8 (v >>> (j * 8)))
    b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) = v := by
  bv_decide

theorem copy_phys_page_low_spec
    {E H : Type _} (eInst : Entry E) (ops : PagingOps H E)
    (ramOf : H → BitVec 64 → Array Std.U8 4096#usize)
    (writeRam : H → BitVec 64 → Array Std.U8 4096#usize → H)
    (hSwap : ∀ (hw : H) (p : Std.U64),
      ops.temp_swap_in hw p = ok ((0#u64, ramOf hw p.bv), fun buf' => writeRam hw p.bv buf'))
    (hWriteId : ∀ hw p, writeRam hw p (ramOf hw p) = hw)
    (hw : H) (src dst : Std.U64) :
    copy_phys_page_low eInst ops hw src dst ⦃ hw' =>
      hw' = writeRam hw dst.bv (ramOf hw src.bv) ⦄ := by
  unfold copy_phys_page_low
  generalize Array.repeat 4096#usize 0#u8 = z0
  rw [hSwap hw src, Std.bind_ok]
  simp only [lift, Array.to_slice_mut, Array.to_slice, Std.bind_ok]
  step as ⟨s2, hs2⟩
  rw [hWriteId hw src.bv]
  rw [hSwap hw dst, Std.bind_ok]
  step as ⟨s5, hs5⟩
  have htmp_eq : Array.from_slice z0 s2 = ramOf hw src.bv := by
    cases h1 : Array.from_slice z0 s2; cases h2 : ramOf hw src.bv
    congr; have := congrArg Array.val h1; have := congrArg Array.val h2
    simp_all [Array.from_slice]
  have hbuf2_eq : Array.from_slice (ramOf hw dst.bv) s5 = ramOf hw src.bv := by
    cases h1 : Array.from_slice (ramOf hw dst.bv) s5; cases h2 : ramOf hw src.bv
    congr; have := congrArg Array.val h1; have := congrArg Array.val h2
    simp_all [Array.from_slice, htmp_eq]
  rw [hbuf2_eq]
  rw [hSwap (writeRam hw dst.bv (ramOf hw src.bv)) 0#u64, Std.bind_ok]
  change ok (writeRam (writeRam hw dst.bv (ramOf hw src.bv)) (0#u64).bv
      (ramOf (writeRam hw dst.bv (ramOf hw src.bv)) (0#u64).bv)) ⦃ _ ⦄
  rw [hWriteId, WP.spec_ok]

/-- `withSlots` passes the temp window through to the model and keeps the store. -/
theorem withSlots_temp_swap_in {E H : Type _} (ops : PagingOps H E)
    (ramOf : H → BitVec 64 → Array Std.U8 4096#usize)
    (writeRam : H → BitVec 64 → Array Std.U8 4096#usize → H)
    (hSwap : ∀ (hw : H) (p : Std.U64),
      ops.temp_swap_in hw p = ok ((0#u64, ramOf hw p.bv), fun buf' => writeRam hw p.bv buf'))
    (s : H × Slice E) (p : Std.U64) :
    (withSlots ops).temp_swap_in s p =
      ok ((0#u64, ramOf s.1 p.bv), fun buf' => (writeRam s.1 p.bv buf', s.2)) := by
  simp [withSlots, hSwap]

private theorem read_le_u64_spec (s : Slice Std.U8) (hs : s.length = 8) :
    read_le_u64 s 0#usize ⦃ v =>
      let b := fun j => BitVec.setWidth 64 (s.val[j]!).bv
      v.bv = b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) |||
             (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56) ⦄ := by
  unfold read_le_u64
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 8 := hs
  step*
  have hget : ∀ j (hj : j < 8), s.val[j]'(by omega) = s.val[j]! := fun j hj => by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some]
  simp only [hget 0 (by omega), hget 1 (by omega), hget 2 (by omega), hget 3 (by omega),
    hget 4 (by omega), hget 5 (by omega), hget 6 (by omega), hget 7 (by omega)] at *
  grind

private theorem write_le_u64_spec (s : Slice Std.U8) (v : Std.U64) (hs : s.length = 8) :
    write_le_u64 s 0#usize v ⦃ s' =>
      s'.length = 8 ∧
      (∀ j, j < 8 → (s'.val[j]!).bv = BitVec.setWidth 8 (v.bv >>> (j * 8))) ⦄ := by
  unfold write_le_u64
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 8 := hs
  step*
  · scalar_tac
  · scalar_tac
  · scalar_tac
  · scalar_tac
  · scalar_tac
  · refine ⟨by simp [Slice.set, Slice.setAtNat, *], fun j hj => ?_⟩
    have : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 := by omega
    rcases this with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp [Slice.set, Slice.setAtNat, *]

/-- A model's temp window, as `mapped_buffer` exposes it: `bufOf` is the page
    currently mapped and `setBuf` writes it back. -/
structure MappedBuffer {H E : Type _} (ops : PagingOps H E)
    (bufOf : H → Array Std.U8 4096#usize) (setBuf : H → Array Std.U8 4096#usize → H) : Prop where
  map : ∀ h, ops.mapped_buffer h = ok (bufOf h, setBuf h)
  get_set : ∀ h b, bufOf (setBuf h b) = b
  set_get : ∀ h, setBuf h (bufOf h) = h
  set_set : ∀ h b c, setBuf (setBuf h b) c = setBuf h c

theorem withSlots_mapped_buffer {H E : Type _} {ops : PagingOps H E}
    {bufOf : H → Array Std.U8 4096#usize} {setBuf : H → Array Std.U8 4096#usize → H}
    (hm : MappedBuffer ops bufOf setBuf) (s : H × Slice E) :
    (withSlots ops).mapped_buffer s = ok (bufOf s.1, fun b => (setBuf s.1 b, s.2)) := by
  simp [withSlots, hm.map]

/-- `ops` with the mapped temp window as an explicit page buffer. The window's
    frame is fixed: `share_and_copy` maps the parent's page before its first
    pass, and the temp-window swaps around it are the caller's. -/
def withBuf {H E : Type _} (ops : PagingOps H E) : PagingOps (H × Array Std.U8 4096#usize) E where
  arch_abibackendpage_supplyFrameRefsInst :=
    { references := fun s p => ops.arch_abibackendpage_supplyFrameRefsInst.references s.1 p
      retain := fun s p => do
        let (b, h) ← ops.arch_abibackendpage_supplyFrameRefsInst.retain s.1 p
        ok (b, (h, s.2))
      release_unless_unique := fun s p => do
        let (b, h) ← ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique s.1 p
        ok (b, (h, s.2)) }
  hardwareLiveEntriesInst := stubLiveEntries ops.EntryInst
  EntryInst := ops.EntryInst
  mapped_buffer := fun s => ok (s.2, fun b => (s.1, b))
  publish_kernel_root := fun s i e => do
    let h ← ops.publish_kernel_root s.1 i e
    ok (h, s.2)
  temp_swap_in := fun _ _ => fail .panic
  invlpg := fun s i => do let h ← ops.invlpg s.1 i; ok (h, s.2)
  invalidate_tlb := fun s => do let h ← ops.invalidate_tlb s.1; ok (h, s.2)
  flush_tlb := fun s c => do let (h, c') ← ops.flush_tlb s.1 c; ok ((h, s.2), c')
  write_cr3 := fun s v => do let h ← ops.write_cr3 s.1 v; ok (h, s.2)

theorem withBuf_mapped {H E : Type _} (ops : PagingOps H E) :
    MappedBuffer (withBuf ops) Prod.snd (fun s b => (s.1, b)) where
  map _ := rfl
  get_set _ _ := rfl
  set_get _ := rfl
  set_set _ _ _ := rfl

/-- The two passes of `share_and_copy_from_phys_low` over a child table at offset 0,
    with the parent's page in the mapped window `buf`: copy-and-clear, then
    retain the owned frames. Returns the child slots, hardware and window. -/
def shareAndCopyLoops {E H : Type _} (eInst : Entry E) (ops : PagingOps H E)
    (dst : Slice E) (hw : H) (n sz : Std.Usize) (buf : Array Std.U8 4096#usize) :
    Result (Slice E × H × Array Std.U8 4096#usize) := do
  let s1 ← share_and_copy_from_phys_low_loop0 eInst (withSlots (withBuf ops)) ((hw, buf), dst)
    0#usize n sz 0#usize
  let s2 ← share_and_copy_from_phys_low_loop1 eInst (withSlots (withBuf ops)) s1 0#usize n 0#usize
  ok (s2.2, s2.1.1, s2.1.2)

private theorem share_and_copy_e64_loop0_spec
    {H : Type _} (ops : PagingOps H Entry64)
    {bufOf : H → Array Std.U8 4096#usize} {setBuf : H → Array Std.U8 4096#usize → H}
    (hm : MappedBuffer ops bufOf setBuf)
    (hw : H) (dst : Slice Entry64)
    (n : Std.Usize) (hn512 : n.val ≤ 512) (hlen : dst.length = n.val) :
    share_and_copy_from_phys_low_loop0 Entry64.Insts.Arch_x86_corePagingEntry
      (withSlots ops) (hw, dst) 0#usize n 8#usize 0#usize ⦃ s' =>
      s'.1 = setBuf hw (bufOf s'.1) ∧
      s'.2.length = dst.length ∧
      (∀ k, k < n.val →
        s'.2.val[k]! = decodeEntry64 (bufOf s'.1) k ∧
        entry64Owns (decodeEntry64 (bufOf s'.1) k) = entry64Owns (decodeEntry64 (bufOf hw) k) ∧
        (entry64Owns (decodeEntry64 (bufOf hw) k) = true →
          ((decodeEntry64 (bufOf s'.1) k).bv &&& 0x2#64) = 0#64 ∧
          (((decodeEntry64 (bufOf s'.1) k).bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
            (((decodeEntry64 (bufOf hw) k).bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12))) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (H × Slice Entry64) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : (H × Slice Entry64) × Std.Usize) =>
      st.1 = setBuf hw (bufOf st.1) ∧
      i.val ≤ n.val ∧
      st.2.length = dst.length ∧
      (∀ k, k < n.val → i.val ≤ k → decodeEntry64 (bufOf st.1) k = decodeEntry64 (bufOf hw) k) ∧
      (∀ k, k < n.val → k < i.val →
        st.2.val[k]! = decodeEntry64 (bufOf st.1) k ∧
        entry64Owns (decodeEntry64 (bufOf st.1) k) = entry64Owns (decodeEntry64 (bufOf hw) k) ∧
        (entry64Owns (decodeEntry64 (bufOf hw) k) = true →
          ((decodeEntry64 (bufOf st.1) k).bv &&& 0x2#64) = 0#64 ∧
          (((decodeEntry64 (bufOf st.1) k).bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
            (((decodeEntry64 (bufOf hw) k).bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12))))
  · intro ⟨⟨hcur, dst_cur⟩, i⟩ ⟨hhw, hile, hdlen, hrem, hdone⟩
    dsimp only at hhw hdlen hrem hdone
    generalize hbc : bufOf hcur = buf_cur at hrem hdone
    generalize hbuf : bufOf hw = buf at hrem hdone ⊢
    unfold share_and_copy_from_phys_low_loop0.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      have hd_lt : i.val < dst_cur.val.length := by change i.val < dst_cur.length; omega
      rw [withSlots_mapped_buffer hm, Std.bind_ok]
      dsimp only
      rw [hbc]
      step as ⟨off, hoff⟩
      step as ⟨off_end, hoff_end⟩
      step as ⟨sl, hsl, hsl_len'⟩
      have hsl_len : sl.length = 8 := by omega
      have hsl_elem : ∀ j, j < 8 → sl.val[j]! = buf_cur.val[i.val * 8 + j]! := fun j hj => by
        rw [hsl, List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD]
        simp [List.slice, Array.to_slice, List.getElem?_drop, hoff, hoff_end, hj]
      have hfrom_ne_spec : Entry64.Insts.Arch_x86_corePagingEntry.from_ne_bytes sl ⦃ e =>
          e = decodeEntry64 buf_cur i.val ⦄ := by
        dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
        unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.from_raw
        simp only [↓reduceIte, Std.bind_ok]
        step with read_le_u64_spec sl hsl_len as ⟨e, he_bv⟩
        apply uscalar_eq_of_bv
        change e.bv = _
        rw [he_bv]
        unfold decodeEntry64
        simp only [hsl_elem 0 (by omega), hsl_elem 1 (by omega), hsl_elem 2 (by omega),
          hsl_elem 3 (by omega), hsl_elem 4 (by omega), hsl_elem 5 (by omega),
          hsl_elem 6 (by omega), hsl_elem 7 (by omega)]
      step with hfrom_ne_spec as ⟨e, he_eq⟩
      have he_orig : e = decodeEntry64 buf i.val := by rw [he_eq, hrem i.val hi_lt (by omega)]
      have hdec_orig : (decodePage64 buf)[i.val]! = decodeEntry64 buf i.val := by
        unfold decodePage64
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_ofFn]
        have hi512 : i.val < 512 := by omega
        simp [hi512]
      step as ⟨bown, hbown⟩
      by_cases hbownt : bown = true
      · simp only [hbownt, ↓reduceIte]
        have howns_orig : entry64Owns (decodeEntry64 buf i.val) = true := by
          rw [← he_orig, ← hbown, hbownt]
        step as ⟨e2, he2_rw, he2_phys, he2_flags⟩
        step as ⟨sb1, hsl1, hsl1_len', hback1⟩
        rcases sb1 with ⟨sl1, back1⟩
        dsimp only at hsl1 hsl1_len' hback1
        have hsl1_len : sl1.length = 8 := by omega
        have hwrite_ne_spec : Entry64.Insts.Arch_x86_corePagingEntry.write_ne_bytes e2 sl1 ⦃ s' =>
            s'.length = 8 ∧
            (∀ j, j < 8 → (s'.val[j]!).bv = BitVec.setWidth 8 (e2.bv >>> (j * 8))) ⦄ := by
          dsimp only [Entry64.Insts.Arch_x86_corePagingEntry]
          unfold Entry64.Insts.Arch_x86_corePagingEntry.is_pae Entry64.Insts.Arch_x86_corePagingEntry.raw
          simp only [↓reduceIte, Std.bind_ok]
          exact write_le_u64_spec sl1 e2 hsl1_len
        step with hwrite_ne_spec as ⟨sl2, hsl2_len, hsl2_elem⟩
        step as ⟨idx_dst, hidx_dst⟩
        have hidx_dst_eq : idx_dst = i := by scalar_tac
        rw [hidx_dst_eq]
        step with store_swap_spec as ⟨_, st, _, hr1, hd_next⟩
        rcases st with ⟨h_next, d_next⟩
        try dsimp only at hr1 hd_next
        subst hr1
        step as ⟨i_next, hi_next⟩
        let buf_next := back1 sl2
        have hbuf_set : ∀ m, m < 4096 →
            buf_next.val[m]! =
              if off.val ≤ m ∧ m < off_end.val then sl2.val[m - off.val]! else buf_cur.val[m]! := by
          intro m hm
          have hset := hback1 sl2
          rw [show buf_next = back1 sl2 from rfl, hset]
          have hbuf_len : buf_cur.val.length = 4096 := buf_cur.property
          have hsl2_l : sl2.val.length = 8 := hsl2_len
          split_ifs with h1
          · simp_lists
          · by_cases hlt_off : m < off.val <;> simp_lists
        have hbuf_self : decodeEntry64 buf_next i.val = e2 := by
          apply uscalar_eq_of_bv
          unfold decodeEntry64
          have hb : ∀ j, j < 8 → (buf_next.val[i.val * 8 + j]!).bv = BitVec.setWidth 8 (e2.bv >>> (j * 8)) := by
            intro j hj
            rw [hbuf_set (i.val * 8 + j) (by omega), if_pos (by omega)]
            have : i.val * 8 + j - off.val = j := by omega
            rw [this]; exact hsl2_elem j hj
          simp only [hb 0 (by omega), hb 1 (by omega), hb 2 (by omega), hb 3 (by omega),
            hb 4 (by omega), hb 5 (by omega), hb 6 (by omega), hb 7 (by omega)]
          exact decodeEntry64_reconstruct e2.bv
        have hbuf_ne : ∀ k, k < n.val → k ≠ i.val → decodeEntry64 buf_next k = decodeEntry64 buf_cur k := by
          intro k hk hne
          unfold decodeEntry64
          have hb : ∀ j, j < 8 → buf_next.val[k * 8 + j]! = buf_cur.val[k * 8 + j]! := by
            intro j hj
            rw [hbuf_set (k * 8 + j) (by omega), if_neg (by omega)]
          simp only [hb 0 (by omega), hb 1 (by omega), hb 2 (by omega), hb 3 (by omega),
            hb 4 (by omega), hb 5 (by omega), hb 6 (by omega), hb 7 (by omega)]
        have hset_d : d_next.val = dst_cur.val.set i.val e2 := by
          simp [hd_next, Slice.set, Slice.setAtNat]
        have hi_le' : i_next.val ≤ n.val := by clear * - hi_lt hi_next; omega
        have hdecr' : n.val - i_next.val < n.val - i.val := by clear * - hi_lt hi_next; omega
        have hdlen' : d_next.length = dst.length := by
          clear * - hd_next hdlen; simpa [hd_next]
        have hbn : bufOf (setBuf hcur (back1 sl2)) = buf_next := hm.get_set _ _
        simp only [hbn]
        refine ⟨?_, hi_le', hdlen', ?_, ?_, hdecr'⟩
        · conv_lhs => rw [hhw]
          rw [hm.set_set]
        · intro k hk hge
          rw [hbuf_ne k hk (by omega)]
          exact hrem k hk (by omega)
        · intro k hk hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, hbuf_self, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hd_lt, Option.getD_some]
            have howns_e2 : entry64Owns e2 = entry64Owns (decodeEntry64 buf i.val) := by
              rw [← he_orig]; unfold entry64Owns
              generalize U64.bv e2 = a at he2_flags ⊢
              generalize U64.bv e = c at he2_flags ⊢
              clear * - he2_flags; bv_decide
            exact ⟨rfl, howns_e2, fun _ => ⟨he2_rw, by rw [he2_phys, he_orig]⟩⟩
          · rw [hset_d, hbuf_ne k hk hki, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne (Ne.symm hki), ← List.getElem!_eq_getElem?_getD]
            exact hdone k hk (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbownt)]
        simp only [Std.bind_ok]
        have howns_orig : entry64Owns (decodeEntry64 buf i.val) = false := by
          cases h : bown
          · rw [← he_orig, ← hbown, h]
          · exact absurd h hbownt
        step as ⟨idx_dst, hidx_dst⟩
        have hidx_dst_eq : idx_dst = i := by scalar_tac
        rw [hidx_dst_eq]
        step with store_swap_spec as ⟨_, st, _, hr1, hd_next⟩
        rcases st with ⟨h_next, d_next⟩
        try dsimp only at hr1 hd_next
        subst hr1
        rw [← hbc, hm.set_get]
        step as ⟨i_next, hi_next⟩
        have hset_d : d_next.val = dst_cur.val.set i.val e := by
          simp [hd_next, Slice.set, Slice.setAtNat]
        have hi_le' : i_next.val ≤ n.val := by clear * - hi_lt hi_next; omega
        have hdecr' : n.val - i_next.val < n.val - i.val := by clear * - hi_lt hi_next; omega
        have hdlen' : d_next.length = dst.length := by
          clear * - hd_next hdlen; simpa [hd_next]
        rw [hbc]
        refine ⟨by rw [← hbc]; exact hhw, hi_le', hdlen', ?_, ?_, hdecr'⟩
        · intro k hk hge; exact hrem k hk (by omega)
        · intro k hk hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hd_lt, Option.getD_some, he_eq]
            refine ⟨rfl, by rw [hrem i.val hi_lt (by omega)],
              fun ht => by rw [howns_orig] at ht; cases ht⟩
          · rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k hk (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
      have hieq : i.val = n.val := by scalar_tac
      try dsimp only
      rw [hbc]
      refine ⟨by rw [← hbc]; exact hhw, hdlen, ?_⟩
      · intro k hk; exact hdone k hk (by omega)
  · refine ⟨(hm.set_get hw).symm, by scalar_tac, rfl,
            fun k hk _ => rfl,
            fun k hk hlt => by scalar_tac⟩

/-- The second pass of `share_and_copy_from_phys_low`: once the temp window is
    released, retain every frame the copied child table owns. -/
theorem share_and_copy_e64_loop1_spec
    {H : Type _} (ops : PagingOps H Entry64)
    (refcount : H → BitVec 64 → Nat)
    (hRetain : ∀ (hw : H) (p : Std.U64),
      ops.arch_abibackendpage_supplyFrameRefsInst.retain hw p ⦃ (_, hw') =>
        ∀ f, refcount hw' f = refcount hw f + (if f = p.bv then 1 else 0) ⦄)
    (d : Slice Entry64) (hw : H) (buf : Array Std.U8 4096#usize)
    (n : Std.Usize) (hn : n.val ≤ d.length) :
    share_and_copy_from_phys_low_loop1 Entry64.Insts.Arch_x86_corePagingEntry
      (withSlots (withBuf ops)) ((hw, buf), d) 0#usize n 0#usize ⦃ s' =>
      s'.2 = d ∧ s'.1.2 = buf ∧
      ∀ f, refcount s'.1.1 f = refcount hw f + ownedCountPrefix d.val n.val f ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : ((H × Array Std.U8 4096#usize) × Slice Entry64) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : ((H × Array Std.U8 4096#usize) × Slice Entry64) × Std.Usize) =>
      st.2 = d ∧ st.1.2 = buf ∧
      i.val ≤ n.val ∧ ∀ f, refcount st.1.1 f = refcount hw f + ownedCountPrefix d.val i.val f)
  · intro ⟨⟨⟨h, b⟩, d'⟩, i⟩ ⟨hd', hb, hile, href⟩
    dsimp only at hd' hb href
    subst d' b
    unfold share_and_copy_from_phys_low_loop1.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      have hd_lt : i.val < d.val.length := by change i.val < d.length; omega
      step as ⟨i1, hi1⟩
      have hi1eq : i1 = i := by scalar_tac
      rw [hi1eq]
      step as ⟨e, he⟩
      have he' : d.val[i.val]! = e := he.symm
      step as ⟨b, hb⟩
      by_cases hbt : b = true
      · simp only [hbt, ↓reduceIte]
        step as ⟨p, hp⟩
        simp only [withSlots, withBuf, Std.bind_assoc_eq, Std.bind_tc_ok]
        step with hRetain h p as ⟨r, hr⟩
        rcases r with ⟨rb, h2⟩
        dsimp only at hr ⊢
        step as ⟨i2, hi2⟩
        try simp only [eq_self_iff_true, true_and]
        refine ⟨by scalar_tac, fun f => ?_, by scalar_tac⟩
        have howns : entry64Owns d.val[i.val]! = true := by rw [he', ← hb, hbt]
        rw [hi2, ownedCountPrefix, if_pos hd_lt, hr f, href f, howns, he', hp]
        simp only [Bool.true_and, beq_iff_eq]
        by_cases hfeq : f = (e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12
        · subst hfeq; simp only [↓reduceIte]; exact Nat.add_assoc _ _ _
        · have hsym : ¬((e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 = f) := Ne.symm hfeq
          rw [ite_eq_right_iff.mpr (fun h => absurd h hfeq), ite_eq_right_iff.mpr (fun h => absurd h hsym)]
          omega
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        simp only [Std.bind_ok]
        step as ⟨i2, hi2⟩
        try simp only [eq_self_iff_true, true_and]
        refine ⟨by scalar_tac, fun f => ?_, by scalar_tac⟩
        have howns : entry64Owns d.val[i.val]! = false := by
          cases hc : b
          · rw [he', ← hb, hc]
          · exact absurd hc hbt
        rw [hi2, ownedCountPrefix, if_pos hd_lt, href f, howns]
        simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
      have hieq : i.val = n.val := by scalar_tac
      try simp only [eq_self_iff_true, true_and]
      intro f
      simpa [hieq] using href f
  · exact ⟨rfl, rfl, by scalar_tac, fun f => by simp [ownedCountPrefix]⟩

private theorem ownedCountPrefix_congr (xs ys : List Entry64) (n : Nat)
    (hx : n ≤ xs.length) (hy : n ≤ ys.length)
    (h : ∀ k, k < n → ∀ f,
      (if entry64Owns xs[k]! && ((xs[k]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 == f) then 1 else 0) =
      (if entry64Owns ys[k]! && ((ys[k]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 == f) then 1 else 0)) :
    ∀ f, ownedCountPrefix xs n f = ownedCountPrefix ys n f := by
  induction n with
  | zero => intro f; simp [ownedCountPrefix]
  | succ m ih =>
    intro f
    rw [ownedCountPrefix, ownedCountPrefix, ih (by omega) (by omega) (fun k hk => h k (by omega)),
      if_pos (show m < xs.length by omega), if_pos (show m < ys.length by omega), h m (by omega) f]

/-- Both passes of `share_and_copy_from_phys_low`, in the real function's order
    (the temp window is released between them, which the caller models). -/
theorem share_and_copy_e64_spec
    {H : Type _} (ops : PagingOps H Entry64)
    (refcount : H → BitVec 64 → Nat)
    (hRetain : ∀ (hw : H) (p : Std.U64),
      ops.arch_abibackendpage_supplyFrameRefsInst.retain hw p ⦃ (_, hw') =>
        ∀ f, refcount hw' f = refcount hw f + (if f = p.bv then 1 else 0) ⦄)
    (dst : Slice Entry64) (hw : H) (buf : Array Std.U8 4096#usize)
    (n : Std.Usize) (hn : n.val ≤ 512) (hlen : dst.length = n.val) :
    shareAndCopyLoops Entry64.Insts.Arch_x86_corePagingEntry ops dst hw n 8#usize buf ⦃ (dst', hw', buf') =>
      dst'.length = dst.length ∧
      (∀ k, k < n.val →
        dst'.val[k]! = decodeEntry64 buf' k ∧
        entry64Owns (decodeEntry64 buf' k) = entry64Owns (decodeEntry64 buf k) ∧
        (entry64Owns (decodeEntry64 buf k) = true →
          ((decodeEntry64 buf' k).bv &&& 0x2#64) = 0#64 ∧
          (((decodeEntry64 buf' k).bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) =
            (((decodeEntry64 buf k).bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12))) ∧
      (∀ f, refcount hw' f = refcount hw f + ownedCountPrefix (decodePage64 buf) n.val f) ⦄ := by
  unfold shareAndCopyLoops
  step with share_and_copy_e64_loop0_spec (withBuf ops) (withBuf_mapped ops) (hw, buf) dst n hn hlen
    as ⟨s1, hs1, hdl, hk⟩
  rcases s1 with ⟨⟨hw1, b⟩, d⟩
  simp only at hs1 hdl hk
  have hw1eq : hw1 = hw := congrArg Prod.fst hs1
  subst hw1eq
  step with share_and_copy_e64_loop1_spec ops refcount hRetain d hw1 b n (by omega) as ⟨s2, hd2, hb2, hrc⟩
  try simp only [WP.spec_ok]
  rw [hd2, hb2]
  refine ⟨hdl, hk, fun f => ?_⟩
  rw [hrc f, ownedCountPrefix_congr d.val (decodePage64 buf) n.val (by change n.val ≤ d.length; omega)
    (by rw [show (decodePage64 buf).length = 512 from List.length_ofFn]; omega) ?_ f]
  intro k hk' g
  have hdec : (decodePage64 buf)[k]! = decodeEntry64 buf k := by
    unfold decodePage64
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_ofFn]
    have : k < 512 := by omega
    simp [this]
  obtain ⟨hdk, hown, hpg⟩ := hk k hk'
  rw [hdec, hdk, hown]
  cases hc : entry64Owns (decodeEntry64 buf k)
  · simp
  · obtain ⟨_, hpage⟩ := hpg hc
    rw [hpage]

-- ============================================================================
-- 5. Entry64 Predicates, `with_hw_writable`, and `remap_writable` (`bv_decide`)
-- ============================================================================

@[step]
theorem entry64_is_present_spec (e : Entry64) :
    Entry64.is_present e ⦃ b => b = ((e.bv &&& 0x1#64) != 0#64) ⦄ := by
  unfold Entry64.is_present
  step*
  by_cases heq : i1 = 0#u64
  · have hbv : e.bv &&& 1#64 = 0#64 := by
      simpa [i1_post1, i_post] using (u64_eq_zero_iff_bv i1).mp heq
    simp [heq, hbv]
  · have hbv : e.bv &&& 1#64 ≠ 0#64 := by
      intro hc; apply heq; rw [u64_eq_zero_iff_bv]; simpa [i1_post1, i_post] using hc
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

@[step]
theorem entry64_is_no_access_spec (e : Entry64) :
    Entry64.is_no_access e ⦃ b => b = ((e.bv &&& 0x400#64) != 0#64) ⦄ := by
  unfold Entry64.is_no_access
  step*
  by_cases heq : i1 = 0#u64
  · have hbv : e.bv &&& 0x400#64 = 0#64 := by
      simpa [i1_post1, i_post] using (u64_eq_zero_iff_bv i1).mp heq
    simp [heq, hbv]
  · have hbv : e.bv &&& 0x400#64 ≠ 0#64 := by
      intro hc; apply heq; rw [u64_eq_zero_iff_bv]; simpa [i1_post1, i_post] using hc
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

@[step]
theorem entry64_is_foreign_spec (e : Entry64) :
    Entry64.is_foreign e ⦃ b => b = ((e.bv &&& 0x800#64) != 0#64) ⦄ := by
  unfold Entry64.is_foreign
  step*
  by_cases heq : i1 = 0#u64
  · have hbv : e.bv &&& 0x800#64 = 0#64 := by
      simpa [i1_post1, i_post] using (u64_eq_zero_iff_bv i1).mp heq
    simp [heq, hbv]
  · have hbv : e.bv &&& 0x800#64 ≠ 0#64 := by
      intro hc; apply heq; rw [u64_eq_zero_iff_bv]; simpa [i1_post1, i_post] using hc
    rw [bne_iff_ne.mpr heq, bne_iff_ne.mpr hbv]

@[step]
theorem entry64_with_hw_writable_spec (e : Entry64) :
    Entry64.with_hw_writable e ⦃ e' =>
      -- Bit 1 (READ_WRITE) is set:
      (e'.bv &&& 0x2#64) = 0x2#64 ∧
      -- Physical frame number (bits 12..51) is preserved:
      ((e'.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = ((e.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
      -- Every other hardware & software flag (PRESENT, USER, SOFT_RO, NO_ACCESS, FOREIGN, NX) is preserved:
      (e'.bv &&& 0x8000_0000_0000_0E05#64) = (e.bv &&& 0x8000_0000_0000_0E05#64) ⦄ := by
  unfold Entry64.with_hw_writable
  step*
  simp only [*]
  bv_decide

-- ============================================================================
-- 6. Leaf Copy-on-Write (`cow_leaf_e64`) Proof
--    Proves BOTH paths of `paging2.rs::cow_entry` for leaf PTEs:
--      - Sole owner (`ref == 1 ∧ ¬foreign`): promotes in place (0 allocs, 0 releases)
--      - Shared or foreign: copies to fresh frame, remaps writable (clearing FOREIGN),
--        and releases `old_phys` iff `entry64Owns slot`!
-- ============================================================================

theorem cow_leaf_e64_spec
    {S H : Type _} (sOps : arch_abi.backend.page_supply.PageSupplyOps S)
    (ops : PagingOps H Entry64)
    (refOf : H → BitVec 64 → Nat)
    (allocsOf : S → Nat)
    (releasesOf : H → BitVec 64 → Nat)
    (hPub : ∀ (hw : H) (slot : Std.Usize) (e : Entry64), ops.publish_kernel_root hw slot e = ok hw)
    (hCopy : ∀ (entries : Slice Entry64) (hw : H) (s d : Std.U64),
      copy_phys_page_low Entry64.Insts.Arch_x86_corePagingEntry (withSlots ops) (hw, entries) s d ⦃ st =>
        st.2 = entries ∧ ∀ f, releasesOf st.1 f = releasesOf hw f ⦄)
    (hGetRef : ∀ (hw : H) (p : Std.U64),
      ops.arch_abibackendpage_supplyFrameRefsInst.references hw p ⦃ r => r.val = refOf hw p.bv ⦄)
    (hTake : ∀ (supply : S) (input : arch_abi.page_supply.PageInput),
      sOps.take_page supply input ⦃ (opt, supply', _) =>
        ∃ new_phys, opt = some new_phys ∧
        new_phys.bv < 0x100_0000_0000#64 ∧
        allocsOf supply' = allocsOf supply + 1 ⦄)
    (hRel : ∀ (hw : H) (p : Std.U64), ∃ hw',
      ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw p = ok (false, hw') ∧
      (∀ f, releasesOf hw' f = releasesOf hw f + (if f = p.bv then 1 else 0)))
    (entries : Slice Entry64) (supply : S) (input : arch_abi.page_supply.PageInput)
    (hw : H) (idx : Std.Usize) (hidx : idx.val < entries.length) :
    cow_leaf Entry64.Insts.Arch_x86_corePagingEntry sOps (withSlots ops) supply input (hw, entries) idx
      ⦃ (supply', _, (hw', entries')) =>
      let slot := entries.val[idx.val]!
      let slot' := entries'.val[idx.val]!
      let old_phys := (slot.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12
      entries'.length = entries.length ∧
      (∀ k, k < entries.length → k ≠ idx.val → entries'.val[k]! = entries.val[k]!) ∧
      -- Result is always hardware-writable, preserving PRESENT, USER, SOFT_RO, NO_ACCESS, NX:
      (slot'.bv &&& 0x2#64) = 0x2#64 ∧
      (slot'.bv &&& 0x8000_0000_0000_0605#64) = (slot.bv &&& 0x8000_0000_0000_0605#64) ∧
      -- Case 1: Sole owner and not FOREIGN -> in-place promotion (0 allocs, 0 releases):
      (refOf hw old_phys = 1 ∧ (slot.bv &&& 0x800#64) = 0#64 →
        ((slot'.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = old_phys ∧
        allocsOf supply' = allocsOf supply ∧
        (∀ f, releasesOf hw' f = releasesOf hw f)) ∧
      -- Case 2: Shared or FOREIGN -> 1 fresh copy, FOREIGN cleared, old_phys released iff owned:
      (¬(refOf hw old_phys = 1 ∧ (slot.bv &&& 0x800#64) = 0#64) →
        (slot'.bv &&& 0x800#64) = 0#64 ∧
        allocsOf supply' = allocsOf supply + 1 ∧
        (∀ f, releasesOf hw' f = releasesOf hw f +
          (if entry64Owns slot && (f == old_phys) then 1 else 0))) ⦄ := by
  have hlen_lt : idx.val < entries.val.length := hidx
  have hslot_at : entries.val[idx.val]'hlen_lt = entries.val[idx.val]! := by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlen_lt, Option.getD_some]
  unfold cow_leaf
  step with store_load_spec as ⟨old, hold⟩
  have hold_eq : old = entries.val[idx.val]! := hold
  step as ⟨old_phys, hold_phys⟩
  rw [withSlots_references]
  step with hGetRef hw old_phys as ⟨r, hr⟩
  by_cases hr1 : r = 1#u32
  · simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    by_cases hfort : bfor = true
    · simp only [hfort, ↓reduceIte]
      have hfor : (old.bv &&& 0x800#64) ≠ 0#64 := by
        have : ((old.bv &&& 0x800#64) != 0#64) = true := by rw [← hbfor, hfort]
        simpa [bne_iff_ne] using this
      step with hTake supply input as ⟨opt, s1, in1, new_phys, hopt, hphys, halloc1⟩
      subst hopt
      simp only [core.option.Option.expect, ofOption, Std.bind_ok]
      step with hCopy entries hw old_phys new_phys as ⟨st1, he1, hrel1⟩
      rcases st1 with ⟨hw1, e1⟩
      dsimp only at he1 hrel1
      subst e1
      step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
      step with write_entry_e64_spec ops hPub entries hw1 idx slot1 hidx as ⟨_, st2, _, he2, hhw2⟩
      rcases st2 with ⟨hw2, e2⟩
      dsimp only at he2 hhw2
      have he2_len : e2.length = entries.length := by rw [he2]; simp [Slice.set, Slice.setAtNat]
      have he2_self : e2.val[idx.val]! = slot1 := by
        rw [he2]; simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlen_lt]
      have he2_ne : ∀ k, k < entries.length → k ≠ idx.val → e2.val[k]! = entries.val[k]! := by
        intro k _ hne; rw [he2]
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne)]
      step as ⟨bowns, hbowns⟩
      by_cases hownst : bowns = true
      · rw [ite_eq_left_iff.mpr (fun h => absurd hownst h)]
        obtain ⟨hw3, hcall, hrel2⟩ := hRel hw2 old_phys
        rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ e2 _ hcall)]
        rw [Std.bind_ok]
        change ok (s1, in1, (hw3, e2)) ⦃ _ => _ ⦄
        rw [WP.spec_ok]
        refine ⟨he2_len, he2_ne, ?_⟩
        rw [he2_self, ← hold_eq]
        refine ⟨hs1_rw, hs1_pres, fun _ hz => absurd hz hfor, fun _ => ?_⟩
        refine ⟨hs1_nf, halloc1, fun f => ?_⟩
        have hb1 : entry64Owns old = true := by rw [← hbowns, hownst]
        rw [hrel2, hhw2, hrel1, hb1, hold_phys]
        simp only [Bool.true_and, beq_iff_eq]
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hownst)]
        simp only [WP.spec_ok]
        refine ⟨he2_len, he2_ne, ?_⟩
        rw [he2_self, ← hold_eq]
        refine ⟨hs1_rw, hs1_pres, fun _ hz => absurd hz hfor, fun _ => ?_⟩
        refine ⟨hs1_nf, halloc1, fun f => ?_⟩
        have hb1 : entry64Owns old = false := by
          cases h : bowns
          · rw [← hbowns, h]
          · exact absurd h hownst
        rw [hhw2, hrel1, hb1]; simp
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hfort)]
      have hnotfor : (old.bv &&& 0x800#64) = 0#64 := by
        have : ((old.bv &&& 0x800#64) != 0#64) = false := by
          cases h : bfor
          · rw [← hbfor, h]
          · exact absurd h hfort
        simpa [bne_iff_ne] using this
      have href1 : refOf hw ((old.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = 1 := by
        rw [← hold_phys, ← hr, hr1]; rfl
      step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
      step with write_entry_e64_spec ops hPub entries hw idx slot1 hidx as ⟨_, st2, _, he1, hhw1⟩
      rcases st2 with ⟨hw1, e1⟩
      dsimp only at he1 hhw1
      have he1_len : e1.length = entries.length := by rw [he1]; simp [Slice.set, Slice.setAtNat]
      have he1_self : e1.val[idx.val]! = slot1 := by
        rw [he1]; simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlen_lt]
      have he1_ne : ∀ k, k < entries.length → k ≠ idx.val → e1.val[k]! = entries.val[k]! := by
        intro k _ hne; rw [he1]
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne)]
      have hpres : (slot1.bv &&& 0x8000_0000_0000_0605#64) = (old.bv &&& 0x8000_0000_0000_0605#64) := by
        generalize U64.bv slot1 = a at hs1_flags ⊢
        generalize U64.bv old = c at hs1_flags ⊢
        clear * - hs1_flags; bv_decide
      rw [he1_self, ← hold_eq]
      exact ⟨he1_len, he1_ne, hs1_rw, hpres, fun _ _ => ⟨hs1_phys, fun _ => by simp [hhw1]⟩,
             fun hneg => absurd ⟨href1, hnotfor⟩ hneg⟩
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hne1 : refOf hw ((old.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≠ 1 := by
      rw [← hold_phys, ← hr]; scalar_tac
    step with hTake supply input as ⟨opt, s1, in1, new_phys, hopt, hphys, halloc1⟩
    subst hopt
    simp only [core.option.Option.expect, ofOption, Std.bind_ok]
    step with hCopy entries hw old_phys new_phys as ⟨st1, he1, hrel1⟩
    rcases st1 with ⟨hw1, e1⟩
    dsimp only at he1 hrel1
    subst e1
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step with write_entry_e64_spec ops hPub entries hw1 idx slot1 hidx as ⟨_, st2, _, he2, hhw2⟩
    rcases st2 with ⟨hw2, e2⟩
    dsimp only at he2 hhw2
    have he2_len : e2.length = entries.length := by rw [he2]; simp [Slice.set, Slice.setAtNat]
    have he2_self : e2.val[idx.val]! = slot1 := by
      rw [he2]; simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlen_lt]
    have he2_ne : ∀ k, k < entries.length → k ≠ idx.val → e2.val[k]! = entries.val[k]! := by
      intro k _ hne; rw [he2]
      simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne)]
    step as ⟨bowns, hbowns⟩
    by_cases hownst : bowns = true
    · rw [ite_eq_left_iff.mpr (fun h => absurd hownst h)]
      obtain ⟨hw3, hcall, hrel2⟩ := hRel hw2 old_phys
      rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ e2 _ hcall)]
      rw [Std.bind_ok]
      change ok (s1, in1, (hw3, e2)) ⦃ _ => _ ⦄
      rw [WP.spec_ok]
      refine ⟨he2_len, he2_ne, ?_⟩
      rw [he2_self, ← hold_eq]
      refine ⟨hs1_rw, hs1_pres, fun h1 _ => absurd h1 hne1, fun _ => ?_⟩
      refine ⟨hs1_nf, halloc1, fun f => ?_⟩
      have hb : entry64Owns old = true := by rw [← hbowns, hownst]
      rw [hrel2, hhw2, hrel1, hb, hold_phys]
      simp only [Bool.true_and, beq_iff_eq]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hownst)]
      simp only [WP.spec_ok]
      refine ⟨he2_len, he2_ne, ?_⟩
      rw [he2_self, ← hold_eq]
      refine ⟨hs1_rw, hs1_pres, fun h1 _ => absurd h1 hne1, fun _ => ?_⟩
      refine ⟨hs1_nf, halloc1, fun f => ?_⟩
      have hb : entry64Owns old = false := by
        cases h : bowns
        · rw [← hbowns, h]
        · exact absurd h hownst
      rw [hhw2, hrel1, hb]; simp

-- ============================================================================
-- 7. Unbounded Leaf-Table Teardown (`free_leaf_table_e64`) Proof
--    Proves for ANY slice length `table.length`:
--      - Every present or NO_ACCESS slot is zeroed (`0#u64`)
--      - Exact release conservation: `releasesOf[f]` increases by the exact
--        `ownedCountPrefix table.val table.length f` (FOREIGN frames are NEVER released!)
-- ============================================================================

theorem free_leaf_table_e64_spec
    {S H : Type _} (sOps : arch_abi.backend.page_supply.PageSupplyOps S)
    (ops : PagingOps H Entry64)
    (releasesOf : H → BitVec 64 → Nat)
    (hPub : ∀ (hw : H) (slot : Std.Usize) (e : Entry64), ops.publish_kernel_root hw slot e = ok hw)
    (hRel : ∀ (hw : H) (p : Std.U64), ∃ hw',
      ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw p = ok (false, hw') ∧
      (∀ f, releasesOf hw' f = releasesOf hw f + (if f = p.bv then 1 else 0)))
    (table : Slice Entry64) (supply : S) (hw : H) :
    free_leaf_table Entry64.Insts.Arch_x86_corePagingEntry sOps (withSlots ops) supply (hw, table) 0#usize table.len
      ⦃ (supply', (hw', table')) =>
      table'.length = table.length ∧
      supply' = supply ∧
      -- Every present or NO_ACCESS slot is now cleared to 0, and no slot owns any frame:
      (∀ k, k < table.length →
        entry64Owns table'.val[k]! = false ∧
        (table'.val[k]!.bv &&& 0x1#64) = 0#64 ∧
        (((table.val[k]!.bv &&& 0x1#64) ≠ 0#64 ∨ (table.val[k]!.bv &&& 0x400#64) ≠ 0#64) →
          table'.val[k]! = 0#u64)) ∧
      -- Exact release conservation across the entire table (FOREIGN frames never released):
      (∀ f, releasesOf hw' f = releasesOf hw f + ownedCountPrefix table.val table.length f) ⦄ := by
  unfold free_leaf_table free_leaf_table_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, j) : S × (H × Slice Entry64) × Std.Usize) => table.length - j.val)
    (inv := fun ((s, (h, t), j) : S × (H × Slice Entry64) × Std.Usize) =>
      j.val ≤ table.length ∧
      t.length = table.length ∧
      s = supply ∧
      (∀ k, k < table.length → j.val ≤ k → t.val[k]! = table.val[k]!) ∧
      (∀ k, k < table.length → k < j.val →
        entry64Owns t.val[k]! = false ∧
        (t.val[k]!.bv &&& 0x1#64) = 0#64 ∧
        (((table.val[k]!.bv &&& 0x1#64) ≠ 0#64 ∨ (table.val[k]!.bv &&& 0x400#64) ≠ 0#64) →
          t.val[k]! = 0#u64)) ∧
      (∀ f, releasesOf h f = releasesOf hw f + ownedCountPrefix table.val j.val f))
  · intro ⟨s_cur, ⟨hw_cur, t_cur⟩, j⟩ ⟨hjle, htlen, hheq, hrem, hdone, hrel⟩
    subst hheq
    unfold free_leaf_table_loop.body
    dsimp only
    by_cases hjlt : j < table.len
    · simp only [hjlt, ↓reduceIte]
      have hj_lt : j.val < table.length := by
        have : j.val < table.len.val := hjlt
        have : table.len.val = table.length := by scalar_tac
        omega
      have ht_lt : j.val < t_cur.val.length := by change j.val < t_cur.length; omega
      step as ⟨idx0, hidx0⟩
      have hidx0_eq : idx0 = j := by scalar_tac
      rw [hidx0_eq]
      step with store_load_spec as ⟨e, he⟩
      have he_orig : e = table.val[j.val]! := by
        rw [he]; exact hrem j.val hj_lt (by omega)
      step as ⟨b, hb⟩
      by_cases hbt : b = true
      · simp only [hbt, ↓reduceIte]
        step as ⟨z0, hz0⟩
        step with write_entry_e64_spec ops hPub t_cur hw_cur j z0 ht_lt as ⟨wst, _, hs, hhw1⟩
        rcases wst with ⟨_, hw1, s⟩
        dsimp only at hs hhw1
        subst hhw1
        have hset : s.val = t_cur.val.set j.val 0#u64 := by
          rw [hz0] at hs; simp [hs, Slice.set, Slice.setAtNat]
        step as ⟨b1, hb1⟩
        by_cases hb1t : b1 = true
        · rw [ite_eq_left_iff.mpr (fun h => absurd hb1t h)]
          step as ⟨i1, hi1⟩
          obtain ⟨hw_next, hcall, hs_next⟩ := hRel hw1 i1
          rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ s _ hcall)]
          try simp only [Std.bind_ok]
          step as ⟨j1, hj1⟩
          have howns_orig : entry64Owns table.val[j.val]! = true := by rw [← he_orig, ← hb1, hb1t]
          have hp_orig : i1.bv = (table.val[j.val]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 := by
            rw [hi1, he_orig]
          refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
          · intro k hk hge
            have hne : k ≠ j.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
            exact hrem k hk (by omega)
          · intro k hk hlt
            by_cases hkj : k = j.val
            · subst hkj
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
              exact ⟨by unfold entry64Owns; rfl, rfl, fun _ => rfl⟩
            · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
              exact hdone k hk (by omega)
          · intro f
            rw [hj1, ownedCountPrefix, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), hs_next, hrel f, howns_orig, hp_orig]
            simp only [Bool.true_and, beq_iff_eq]
            by_cases hfeq : f = (table.val[j.val]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12
            · subst hfeq; simp only [↓reduceIte]; exact Nat.add_assoc _ _ _
            · have hsym : ¬(((table.val[j.val]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = f) := Ne.symm hfeq
              rw [ite_eq_right_iff.mpr (fun h => absurd h hfeq), ite_eq_right_iff.mpr (fun h => absurd h hsym)]; simp only [Nat.add_zero]
        · rw [ite_eq_right_iff.mpr (fun h => absurd h hb1t)]
          simp only [Std.bind_ok]
          step as ⟨j1, hj1⟩
          have howns_orig : entry64Owns table.val[j.val]! = false := by
            cases h : b1
            · rw [← he_orig, ← hb1, h]
            · exact absurd h hb1t
          refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
          · intro k hk hge
            have hne : k ≠ j.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
            exact hrem k hk (by omega)
          · intro k hk hlt
            by_cases hkj : k = j.val
            · subst hkj
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
              exact ⟨by unfold entry64Owns; rfl, rfl, fun _ => rfl⟩
            · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
              exact hdone k hk (by omega)
          · intro f
            rw [hj1, ownedCountPrefix, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), howns_orig, hrel f]
            simp
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        step as ⟨b1, hb1⟩
        by_cases hb1t : b1 = true
        · rw [ite_eq_left_iff.mpr (fun h => absurd hb1t h)]
          step as ⟨z0, hz0⟩
          step with write_entry_e64_spec ops hPub t_cur hw_cur j z0 ht_lt as ⟨wst, _, hs, hhw1⟩
          rcases wst with ⟨_, hw1, s⟩
          dsimp only at hs hhw1
          subst hhw1
          have hset : s.val = t_cur.val.set j.val 0#u64 := by
            rw [hz0] at hs; simp [hs, Slice.set, Slice.setAtNat]
          step as ⟨b2, hb2⟩
          by_cases hb2t : b2 = true
          · rw [ite_eq_left_iff.mpr (fun h => absurd hb2t h)]
            step as ⟨i1, hi1⟩
            obtain ⟨hw_next, hcall, hs_next⟩ := hRel hw1 i1
            rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ s _ hcall)]
            try simp only [Std.bind_ok]
            step as ⟨j1, hj1⟩
            have howns_orig : entry64Owns table.val[j.val]! = true := by rw [← he_orig, ← hb2, hb2t]
            have hp_orig : i1.bv = (table.val[j.val]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12 := by
              rw [hi1, he_orig]
            refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
            · intro k hk hge
              have hne : k ≠ j.val := by omega
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
              exact hrem k hk (by omega)
            · intro k hk hlt
              by_cases hkj : k = j.val
              · subst hkj
                rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
                exact ⟨by unfold entry64Owns; rfl, rfl, fun _ => rfl⟩
              · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
                exact hdone k hk (by omega)
            · intro f
              rw [hj1, ownedCountPrefix, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), hs_next, hrel f, howns_orig, hp_orig]
              simp only [Bool.true_and, beq_iff_eq]
              by_cases hfeq : f = (table.val[j.val]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12
              · subst hfeq; simp only [↓reduceIte]; exact Nat.add_assoc _ _ _
              · have hsym : ¬(((table.val[j.val]!.bv &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) = f) := Ne.symm hfeq
                rw [ite_eq_right_iff.mpr (fun h => absurd h hfeq), ite_eq_right_iff.mpr (fun h => absurd h hsym)]; simp only [Nat.add_zero]
          · rw [ite_eq_right_iff.mpr (fun h => absurd h hb2t)]
            simp only [Std.bind_ok]
            step as ⟨j1, hj1⟩
            have howns_orig : entry64Owns table.val[j.val]! = false := by
              cases h : b2
              · rw [← he_orig, ← hb2, h]
              · exact absurd h hb2t
            refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
            · intro k hk hge
              have hne : k ≠ j.val := by omega
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
              exact hrem k hk (by omega)
            · intro k hk hlt
              by_cases hkj : k = j.val
              · subst hkj
                rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
                exact ⟨by unfold entry64Owns; rfl, rfl, fun _ => rfl⟩
              · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
                exact hdone k hk (by omega)
            · intro f
              rw [hj1, ownedCountPrefix, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), howns_orig, hrel f]
              simp
        · rw [ite_eq_right_iff.mpr (fun h => absurd h hb1t)]
          simp only [Std.bind_ok]
          step as ⟨j1, hj1⟩
          have hnp : (table.val[j.val]!.bv &&& 0x1#64) = 0#64 := by
            have hbf : b = false := by
              cases h : b
              · rfl
              · exact absurd h hbt
            have : ((e.bv &&& 0x1#64) != 0#64) = false := by rw [← hb, hbf]
            rw [← he_orig]; simpa [bne_iff_ne] using this
          have hnna : (table.val[j.val]!.bv &&& 0x400#64) = 0#64 := by
            have hbf : b1 = false := by
              cases h : b1
              · rfl
              · exact absurd h hb1t
            have : ((e.bv &&& 0x400#64) != 0#64) = false := by rw [← hb1, hbf]
            rw [← he_orig]; simpa [bne_iff_ne] using this
          have howns_orig : entry64Owns table.val[j.val]! = false := by
            unfold entry64Owns; rw [hnp, hnna]; rfl
          refine ⟨by omega, htlen, ?_, ?_, ?_, by omega⟩
          · intro k hk hge; exact hrem k hk (by omega)
          · intro k hk hlt
            by_cases hkj : k = j.val
            · subst hkj
              refine ⟨by rw [hrem j.val hj_lt (by omega)]; exact howns_orig,
                      by rw [hrem j.val hj_lt (by omega)]; exact hnp,
                      fun hact => by rcases hact with h1 | h2 <;> [exact absurd hnp h1; exact absurd hnna h2]⟩
            · exact hdone k hk (by omega)
          · intro f
            rw [hj1, ownedCountPrefix, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), howns_orig, hrel f]
            simp
    · -- Loop exit (`¬ j < table.len`)
      rw [ite_eq_right_iff.mpr (fun h => absurd h hjlt)]
      simp only [WP.spec_ok]
      have hjeq : j.val = table.length := by
        have : ¬(j.val < table.len.val) := hjlt
        have : table.len.val = table.length := by scalar_tac
        omega
      refine ⟨htlen, rfl, ?_, ?_⟩
      · intro k hk; exact hdone k hk (by omega)
      · intro f; simpa [hjeq] using hrel f
  · refine ⟨by scalar_tac, rfl, rfl,
            fun k hk _ => rfl,
            fun k hk hlt => by scalar_tac,
            fun f => by simp [ownedCountPrefix]⟩

set_option allowUnsafeReducibility true in
attribute [local semireducible] Entry32.Insts.Arch_x86_corePagingEntry

private theorem read_le_u32_spec (s : Slice Std.U8) (hs : s.length = 4) :
    read_le_u32 s 0#usize ⦃ v =>
      let b := fun j => BitVec.setWidth 32 (s.val[j]!).bv
      v.bv = b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24) ⦄ := by
  unfold read_le_u32
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 4 := hs
  step*
  have hget : ∀ j (hj : j < 4), s.val[j]'(by omega) = s.val[j]! := fun j hj => by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem (by omega), Option.getD_some]
  simp only [hget 0 (by omega), hget 1 (by omega), hget 2 (by omega), hget 3 (by omega)] at *
  grind

private theorem write_le_u32_spec (s : Slice Std.U8) (v : Std.U32) (hs : s.length = 4) :
    write_le_u32 s 0#usize v ⦃ s' =>
      s'.length = 4 ∧
      (∀ j, j < 4 → (s'.val[j]!).bv = BitVec.setWidth 8 (v.bv >>> (j * 8))) ⦄ := by
  unfold write_le_u32
  have hmax := usize_max_ge_2m
  have hsl : s.val.length = 4 := hs
  step*
  · scalar_tac
  · refine ⟨by simp [Slice.set, Slice.setAtNat, *], fun j hj => ?_⟩
    have : j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 := by omega
    rcases this with rfl | rfl | rfl | rfl <;>
      simp [Slice.set, Slice.setAtNat, *]

private theorem share_and_copy_e32_loop0_spec
    {H : Type _} (ops : PagingOps H Entry32)
    {bufOf : H → Array Std.U8 4096#usize} {setBuf : H → Array Std.U8 4096#usize → H}
    (hm : MappedBuffer ops bufOf setBuf)
    (hw : H) (dst : Slice Entry32)
    (n : Std.Usize) (hn1024 : n.val ≤ 1024) (hlen : dst.length = n.val) :
    share_and_copy_from_phys_low_loop0 Entry32.Insts.Arch_x86_corePagingEntry
      (withSlots ops) (hw, dst) 0#usize n 4#usize 0#usize ⦃ s' =>
      s'.1 = setBuf hw (bufOf s'.1) ∧
      s'.2.length = dst.length ∧
      (∀ k, k < n.val →
        s'.2.val[k]! = decodeEntry32 (bufOf s'.1) k ∧
        entry32Owns (decodeEntry32 (bufOf s'.1) k) = entry32Owns (decodeEntry32 (bufOf hw) k) ∧
        (entry32Owns (decodeEntry32 (bufOf hw) k) = true →
          ((decodeEntry32 (bufOf s'.1) k).bv &&& 0x2#32) = 0#32 ∧
          (((decodeEntry32 (bufOf s'.1) k).bv &&& 0xFFFF_F000#32) >>> 12) =
            (((decodeEntry32 (bufOf hw) k).bv &&& 0xFFFF_F000#32) >>> 12) ∧
          ((decodeEntry32 (bufOf s'.1) k).bv &&& 0x0E05#32) = ((decodeEntry32 (bufOf hw) k).bv &&& 0x0E05#32))) ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop0
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : (H × Slice Entry32) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : (H × Slice Entry32) × Std.Usize) =>
      st.1 = setBuf hw (bufOf st.1) ∧
      i.val ≤ n.val ∧
      st.2.length = dst.length ∧
      (∀ k, k < n.val → i.val ≤ k → decodeEntry32 (bufOf st.1) k = decodeEntry32 (bufOf hw) k) ∧
      (∀ k, k < n.val → k < i.val →
        st.2.val[k]! = decodeEntry32 (bufOf st.1) k ∧
        entry32Owns (decodeEntry32 (bufOf st.1) k) = entry32Owns (decodeEntry32 (bufOf hw) k) ∧
        (entry32Owns (decodeEntry32 (bufOf hw) k) = true →
          ((decodeEntry32 (bufOf st.1) k).bv &&& 0x2#32) = 0#32 ∧
          (((decodeEntry32 (bufOf st.1) k).bv &&& 0xFFFF_F000#32) >>> 12) =
            (((decodeEntry32 (bufOf hw) k).bv &&& 0xFFFF_F000#32) >>> 12) ∧
          ((decodeEntry32 (bufOf st.1) k).bv &&& 0x0E05#32) = ((decodeEntry32 (bufOf hw) k).bv &&& 0x0E05#32))))
  · intro ⟨⟨hcur, dst_cur⟩, i⟩ ⟨hhw, hile, hdlen, hrem, hdone⟩
    dsimp only at hhw hdlen hrem hdone
    generalize hbc : bufOf hcur = buf_cur at hrem hdone
    generalize hbuf : bufOf hw = buf at hrem hdone ⊢
    unfold share_and_copy_from_phys_low_loop0.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      have hd_lt : i.val < dst_cur.val.length := by change i.val < dst_cur.length; omega
      rw [withSlots_mapped_buffer hm, Std.bind_ok]
      dsimp only
      rw [hbc]
      step as ⟨off, hoff⟩
      step as ⟨off_end, hoff_end⟩
      step as ⟨sl, hsl, hsl_len'⟩
      have hsl_len : sl.length = 4 := by omega
      have hsl_elem : ∀ j, j < 4 → sl.val[j]! = buf_cur.val[i.val * 4 + j]! := fun j hj => by
        rw [hsl, List.getElem!_eq_getElem?_getD, List.getElem!_eq_getElem?_getD]
        simp [List.slice, Array.to_slice, List.getElem?_drop, hoff, hoff_end, hj]
      have hfrom_ne_spec : Entry32.Insts.Arch_x86_corePagingEntry.from_ne_bytes sl ⦃ e =>
          e = decodeEntry32 buf_cur i.val ⦄ := by
        dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
        unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae Entry32.Insts.Arch_x86_corePagingEntry.from_raw
        simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, lift]
        step with read_le_u32_spec sl hsl_len as ⟨e_raw, he_bv⟩
        have hx : UScalar.cast .U32 (UScalar.cast .U64 e_raw) = e_raw := by scalar_tac
        rw [hx]
        apply uscalar_eq_of_bv
        change e_raw.bv = _
        rw [he_bv]
        unfold decodeEntry32
        simp only [hsl_elem 0 (by omega), hsl_elem 1 (by omega), hsl_elem 2 (by omega),
          hsl_elem 3 (by omega)]
      step with hfrom_ne_spec as ⟨e_raw, he_eq⟩
      have he_orig : e_raw = decodeEntry32 buf i.val := by rw [he_eq, hrem i.val hi_lt (by omega)]
      have hdec_orig : (decodePage32 buf)[i.val]! = decodeEntry32 buf i.val := by
        unfold decodePage32
        rw [List.getElem!_eq_getElem?_getD, List.getElem?_ofFn]
        have hi1024 : i.val < 1024 := by omega
        simp [hi1024]
      step as ⟨bown, hbown⟩
      by_cases hbownt : bown = true
      · simp only [hbownt, ↓reduceIte]
        have howns_orig : entry32Owns (decodeEntry32 buf i.val) = true := by
          rw [← he_orig, ← hbown, hbownt]
        step as ⟨e2, he2_rw, he2_phys, he2_flags⟩
        step as ⟨sb1, hsl1, hsl1_len', hback1⟩
        rcases sb1 with ⟨sl1, back1⟩
        dsimp only at hsl1 hsl1_len' hback1
        have hsl1_len : sl1.length = 4 := by omega
        have hwrite_ne_spec : Entry32.Insts.Arch_x86_corePagingEntry.write_ne_bytes e2 sl1 ⦃ s' =>
            s'.length = 4 ∧
            (∀ j, j < 4 → (s'.val[j]!).bv = BitVec.setWidth 8 (e2.bv >>> (j * 8))) ⦄ := by
          dsimp only [Entry32.Insts.Arch_x86_corePagingEntry]
          unfold Entry32.Insts.Arch_x86_corePagingEntry.is_pae Entry32.Insts.Arch_x86_corePagingEntry.raw
          have hcast_e2 : UScalar.cast .U32 (UScalar.cast .U64 e2) = e2 := by scalar_tac
          simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_ok, lift, hcast_e2]
          exact write_le_u32_spec sl1 e2 hsl1_len
        step with hwrite_ne_spec as ⟨sl2, hsl2_len, hsl2_elem⟩
        step as ⟨idx_dst, hidx_dst⟩
        have hidx_dst_eq : idx_dst = i := by scalar_tac
        rw [hidx_dst_eq]
        step with store_swap_spec as ⟨_, st, _, hr1, hd_next⟩
        rcases st with ⟨h_next, d_next⟩
        try dsimp only at hr1 hd_next
        subst hr1
        step as ⟨i_next, hi_next⟩
        let buf_next := back1 sl2
        have hbuf_set : ∀ m, m < 4096 →
            buf_next.val[m]! =
              if off.val ≤ m ∧ m < off_end.val then sl2.val[m - off.val]! else buf_cur.val[m]! := by
          intro m hm
          have hset := hback1 sl2
          rw [show buf_next = back1 sl2 from rfl, hset]
          have hbuf_len : buf_cur.val.length = 4096 := buf_cur.property
          have hsl2_l : sl2.val.length = 4 := hsl2_len
          split_ifs with h1
          · simp_lists
          · by_cases hlt_off : m < off.val <;> simp_lists
        have hbuf_self : decodeEntry32 buf_next i.val = e2 := by
          apply uscalar_eq_of_bv
          unfold decodeEntry32
          have hb : ∀ j, j < 4 → (buf_next.val[i.val * 4 + j]!).bv = BitVec.setWidth 8 (e2.bv >>> (j * 8)) := by
            intro j hj
            rw [hbuf_set (i.val * 4 + j) (by omega), if_pos (by omega)]
            have : i.val * 4 + j - off.val = j := by omega
            rw [this]; exact hsl2_elem j hj
          simp only [hb 0 (by omega), hb 1 (by omega), hb 2 (by omega), hb 3 (by omega)]
          exact decodeEntry32_reconstruct e2.bv
        have hbuf_ne : ∀ k, k < n.val → k ≠ i.val → decodeEntry32 buf_next k = decodeEntry32 buf_cur k := by
          intro k hk hne
          unfold decodeEntry32
          have hb : ∀ j, j < 4 → buf_next.val[k * 4 + j]! = buf_cur.val[k * 4 + j]! := by
            intro j hj
            rw [hbuf_set (k * 4 + j) (by omega), if_neg (by omega)]
          simp only [hb 0 (by omega), hb 1 (by omega), hb 2 (by omega), hb 3 (by omega)]
        have hset_d : d_next.val = dst_cur.val.set i.val e2 := by
          simp [hd_next, Slice.set, Slice.setAtNat]
        have hi_le' : i_next.val ≤ n.val := by clear * - hi_lt hi_next; omega
        have hdecr' : n.val - i_next.val < n.val - i.val := by clear * - hi_lt hi_next; omega
        have hdlen' : d_next.length = dst.length := by
          clear * - hd_next hdlen; simpa [hd_next]
        have hbn : bufOf (setBuf hcur (back1 sl2)) = buf_next := hm.get_set _ _
        simp only [hbn]
        refine ⟨?_, hi_le', hdlen', ?_, ?_, hdecr'⟩
        · conv_lhs => rw [hhw]
          rw [hm.set_set]
        · intro k hk hge
          rw [hbuf_ne k hk (by omega)]
          exact hrem k hk (by omega)
        · intro k hk hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, hbuf_self, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hd_lt, Option.getD_some]
            refine ⟨rfl, ?_, fun _ => ?_⟩
            · rw [← he_orig]; unfold entry32Owns
              generalize U32.bv e2 = a at he2_flags ⊢
              generalize U32.bv e_raw = c at he2_flags ⊢
              clear * - he2_flags; bv_decide
            · rw [← he_orig]; exact ⟨he2_rw, he2_phys, he2_flags⟩
          · rw [hset_d, hbuf_ne k hk hki, List.getElem!_eq_getElem?_getD,
                List.getElem?_set_ne (Ne.symm hki), ← List.getElem!_eq_getElem?_getD]
            exact hdone k hk (by omega)
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbownt)]
        simp only [Std.bind_ok]
        have howns_orig : entry32Owns (decodeEntry32 buf i.val) = false := by
          cases h : bown
          · rw [← he_orig, ← hbown, h]
          · exact absurd h hbownt
        step as ⟨idx_dst, hidx_dst⟩
        have hidx_dst_eq : idx_dst = i := by scalar_tac
        rw [hidx_dst_eq]
        step with store_swap_spec as ⟨_, st, _, hr1, hd_next⟩
        rcases st with ⟨h_next, d_next⟩
        try dsimp only at hr1 hd_next
        subst hr1
        rw [← hbc, hm.set_get]
        step as ⟨i_next, hi_next⟩
        have hset_d : d_next.val = dst_cur.val.set i.val e_raw := by
          simp [hd_next, Slice.set, Slice.setAtNat]
        have hi_le' : i_next.val ≤ n.val := by clear * - hi_lt hi_next; omega
        have hdecr' : n.val - i_next.val < n.val - i.val := by clear * - hi_lt hi_next; omega
        have hdlen' : d_next.length = dst.length := by
          clear * - hd_next hdlen; simpa [hd_next]
        rw [hbc]
        refine ⟨by rw [← hbc]; exact hhw, hi_le', hdlen', ?_, ?_, hdecr'⟩
        · intro k hk hge; exact hrem k hk (by omega)
        · intro k hk hlt
          by_cases hki : k = i.val
          · subst hki
            rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hd_lt, Option.getD_some, he_eq]
            refine ⟨rfl, by rw [hrem i.val hi_lt (by omega)],
              fun ht => by rw [howns_orig] at ht; cases ht⟩
          · rw [hset_d, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hki),
                ← List.getElem!_eq_getElem?_getD]
            exact hdone k hk (by omega)
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
      have hieq : i.val = n.val := by scalar_tac
      try dsimp only
      rw [hbc]
      refine ⟨by rw [← hbc]; exact hhw, hdlen, ?_⟩
      · intro k hk; exact hdone k hk (by omega)
  · refine ⟨(hm.set_get hw).symm, by scalar_tac, rfl,
            fun k hk _ => rfl,
            fun k hk hlt => by scalar_tac⟩

/-- The second pass of `share_and_copy_from_phys_low`: once the temp window is
    released, retain every frame the copied child table owns. -/
theorem share_and_copy_e32_loop1_spec
    {H : Type _} (ops : PagingOps H Entry32)
    (refcount : H → BitVec 64 → Nat)
    (hRetain : ∀ (hw : H) (p : Std.U64),
      ops.arch_abibackendpage_supplyFrameRefsInst.retain hw p ⦃ (_, hw') =>
        ∀ f, refcount hw' f = refcount hw f + (if f = p.bv then 1 else 0) ⦄)
    (d : Slice Entry32) (hw : H) (buf : Array Std.U8 4096#usize)
    (n : Std.Usize) (hn : n.val ≤ d.length) :
    share_and_copy_from_phys_low_loop1 Entry32.Insts.Arch_x86_corePagingEntry
      (withSlots (withBuf ops)) ((hw, buf), d) 0#usize n 0#usize ⦃ s' =>
      s'.2 = d ∧ s'.1.2 = buf ∧
      ∀ f, refcount s'.1.1 f = refcount hw f + ownedCountPrefix32 d.val n.val f ⦄ := by
  have hmax := usize_max_ge_2m
  unfold share_and_copy_from_phys_low_loop1
  apply loop.spec_decr_nat
    (measure := fun ((_, i) : ((H × Array Std.U8 4096#usize) × Slice Entry32) × Std.Usize) => n.val - i.val)
    (inv := fun ((st, i) : ((H × Array Std.U8 4096#usize) × Slice Entry32) × Std.Usize) =>
      st.2 = d ∧ st.1.2 = buf ∧
      i.val ≤ n.val ∧ ∀ f, refcount st.1.1 f = refcount hw f + ownedCountPrefix32 d.val i.val f)
  · intro ⟨⟨⟨h, b⟩, d'⟩, i⟩ ⟨hd', hb, hile, href⟩
    dsimp only at hd' hb href
    subst d' b
    unfold share_and_copy_from_phys_low_loop1.body
    dsimp only
    by_cases hilt : i < n
    · simp only [hilt, ↓reduceIte]
      have hi_lt : i.val < n.val := hilt
      have hd_lt : i.val < d.val.length := by change i.val < d.length; omega
      step as ⟨i1, hi1⟩
      have hi1eq : i1 = i := by scalar_tac
      rw [hi1eq]
      step as ⟨e, he⟩
      have he' : d.val[i.val]! = e := he.symm
      step as ⟨b, hb⟩
      by_cases hbt : b = true
      · simp only [hbt, ↓reduceIte]
        step as ⟨p, hp⟩
        simp only [withSlots, withBuf, Std.bind_assoc_eq, Std.bind_tc_ok]
        step with hRetain h p as ⟨r, hr⟩
        rcases r with ⟨rb, h2⟩
        dsimp only at hr ⊢
        step as ⟨i2, hi2⟩
        try simp only [eq_self_iff_true, true_and]
        refine ⟨by scalar_tac, fun f => ?_, by scalar_tac⟩
        have howns : entry32Owns d.val[i.val]! = true := by rw [he', ← hb, hbt]
        rw [hi2, ownedCountPrefix32, if_pos hd_lt, hr f, href f, howns, he', hp]
        simp only [Bool.true_and, beq_iff_eq]
        by_cases hfeq : f = entry32PageNum e
        · subst hfeq; simp only [↓reduceIte]; exact Nat.add_assoc _ _ _
        · have hsym : ¬(entry32PageNum e = f) := Ne.symm hfeq
          rw [ite_eq_right_iff.mpr (fun h => absurd h hfeq), ite_eq_right_iff.mpr (fun h => absurd h hsym)]
          omega
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        simp only [Std.bind_ok]
        step as ⟨i2, hi2⟩
        try simp only [eq_self_iff_true, true_and]
        refine ⟨by scalar_tac, fun f => ?_, by scalar_tac⟩
        have howns : entry32Owns d.val[i.val]! = false := by
          cases hc : b
          · rw [he', ← hb, hc]
          · exact absurd hc hbt
        rw [hi2, ownedCountPrefix32, if_pos hd_lt, href f, howns]
        simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hilt)]
      simp only [WP.spec_ok]
      have hieq : i.val = n.val := by scalar_tac
      try simp only [eq_self_iff_true, true_and]
      intro f
      simpa [hieq] using href f
  · exact ⟨rfl, rfl, by scalar_tac, fun f => by simp [ownedCountPrefix32]⟩

private theorem ownedCountPrefix32_congr (xs ys : List Entry32) (n : Nat)
    (hx : n ≤ xs.length) (hy : n ≤ ys.length)
    (h : ∀ k, k < n → ∀ f,
      (if entry32Owns xs[k]! && (entry32PageNum xs[k]! == f) then 1 else 0) =
      (if entry32Owns ys[k]! && (entry32PageNum ys[k]! == f) then 1 else 0)) :
    ∀ f, ownedCountPrefix32 xs n f = ownedCountPrefix32 ys n f := by
  induction n with
  | zero => intro f; simp [ownedCountPrefix32]
  | succ m ih =>
    intro f
    rw [ownedCountPrefix32, ownedCountPrefix32, ih (by omega) (by omega) (fun k hk => h k (by omega)),
      if_pos (show m < xs.length by omega), if_pos (show m < ys.length by omega), h m (by omega) f]

/-- Both passes of `share_and_copy_from_phys_low`, in the real function's order
    (the temp window is released between them, which the caller models). -/
theorem share_and_copy_e32_spec
    {H : Type _} (ops : PagingOps H Entry32)
    (refcount : H → BitVec 64 → Nat)
    (hRetain : ∀ (hw : H) (p : Std.U64),
      ops.arch_abibackendpage_supplyFrameRefsInst.retain hw p ⦃ (_, hw') =>
        ∀ f, refcount hw' f = refcount hw f + (if f = p.bv then 1 else 0) ⦄)
    (dst : Slice Entry32) (hw : H) (buf : Array Std.U8 4096#usize)
    (n : Std.Usize) (hn : n.val ≤ 1024) (hlen : dst.length = n.val) :
    shareAndCopyLoops Entry32.Insts.Arch_x86_corePagingEntry ops dst hw n 4#usize buf ⦃ (dst', hw', buf') =>
      dst'.length = dst.length ∧
      (∀ k, k < n.val →
        dst'.val[k]! = decodeEntry32 buf' k ∧
        entry32Owns (decodeEntry32 buf' k) = entry32Owns (decodeEntry32 buf k) ∧
        (entry32Owns (decodeEntry32 buf k) = true →
          ((decodeEntry32 buf' k).bv &&& 0x2#32) = 0#32 ∧
          (((decodeEntry32 buf' k).bv &&& 0xFFFF_F000#32) >>> 12) =
            (((decodeEntry32 buf k).bv &&& 0xFFFF_F000#32) >>> 12) ∧
          ((decodeEntry32 buf' k).bv &&& 0x0E05#32) = ((decodeEntry32 buf k).bv &&& 0x0E05#32))) ∧
      (∀ f, refcount hw' f = refcount hw f + ownedCountPrefix32 (decodePage32 buf) n.val f) ⦄ := by
  unfold shareAndCopyLoops
  step with share_and_copy_e32_loop0_spec (withBuf ops) (withBuf_mapped ops) (hw, buf) dst n hn hlen
    as ⟨s1, hs1, hdl, hk⟩
  rcases s1 with ⟨⟨hw1, b⟩, d⟩
  simp only at hs1 hdl hk
  have hw1eq : hw1 = hw := congrArg Prod.fst hs1
  subst hw1eq
  step with share_and_copy_e32_loop1_spec ops refcount hRetain d hw1 b n (by omega) as ⟨s2, hd2, hb2, hrc⟩
  try simp only [WP.spec_ok]
  rw [hd2, hb2]
  refine ⟨hdl, hk, fun f => ?_⟩
  rw [hrc f, ownedCountPrefix32_congr d.val (decodePage32 buf) n.val (by change n.val ≤ d.length; omega)
    (by rw [show (decodePage32 buf).length = 1024 from List.length_ofFn]; omega) ?_ f]
  intro k hk' g
  have hdec : (decodePage32 buf)[k]! = decodeEntry32 buf k := by
    unfold decodePage32
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_ofFn]
    have : k < 1024 := by omega
    simp [this]
  obtain ⟨hdk, hown, hpg⟩ := hk k hk'
  rw [hdec, hdk, hown]
  cases hc : entry32Owns (decodeEntry32 buf k)
  · simp
  · obtain ⟨_, hpage, _⟩ := hpg hc
    have : entry32PageNum (decodeEntry32 b k) = entry32PageNum (decodeEntry32 buf k) := by
      unfold entry32PageNum
      generalize U32.bv (decodeEntry32 b k) = x at hpage ⊢
      generalize U32.bv (decodeEntry32 buf k) = y at hpage ⊢
      clear * - hpage; bv_decide
    rw [this]

theorem cow_leaf_e32_spec
    {S H : Type _} (sOps : arch_abi.backend.page_supply.PageSupplyOps S)
    (ops : PagingOps H Entry32)
    (refOf : H → BitVec 64 → Nat)
    (allocsOf : S → Nat)
    (releasesOf : H → BitVec 64 → Nat)
    (hPub : ∀ (hw : H) (slot : Std.Usize) (e : Entry32), ops.publish_kernel_root hw slot e = ok hw)
    (hCopy : ∀ (entries : Slice Entry32) (hw : H) (s d : Std.U64),
      copy_phys_page_low Entry32.Insts.Arch_x86_corePagingEntry (withSlots ops) (hw, entries) s d ⦃ st =>
        st.2 = entries ∧ ∀ f, releasesOf st.1 f = releasesOf hw f ⦄)
    (hGetRef : ∀ (hw : H) (p : Std.U64),
      ops.arch_abibackendpage_supplyFrameRefsInst.references hw p ⦃ r => r.val = refOf hw p.bv ⦄)
    (hTake : ∀ (supply : S) (input : arch_abi.page_supply.PageInput),
      sOps.take_page supply input ⦃ (opt, supply', _) =>
        ∃ new_phys, opt = some new_phys ∧
        new_phys.bv < 0x10_0000#64 ∧
        allocsOf supply' = allocsOf supply + 1 ⦄)
    (hRel : ∀ (hw : H) (p : Std.U64), ∃ hw',
      ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw p = ok (false, hw') ∧
      (∀ f, releasesOf hw' f = releasesOf hw f + (if f = p.bv then 1 else 0)))
    (entries : Slice Entry32) (supply : S) (input : arch_abi.page_supply.PageInput)
    (hw : H) (idx : Std.Usize) (hidx : idx.val < entries.length) :
    cow_leaf Entry32.Insts.Arch_x86_corePagingEntry sOps (withSlots ops) supply input (hw, entries) idx
      ⦃ (supply', _, (hw', entries')) =>
      let slot := entries.val[idx.val]!
      let slot' := entries'.val[idx.val]!
      let old_phys := entry32PageNum slot
      entries'.length = entries.length ∧
      (∀ k, k < entries.length → k ≠ idx.val → entries'.val[k]! = entries.val[k]!) ∧
      (slot'.bv &&& 0x2#32) = 0x2#32 ∧
      (slot'.bv &&& 0x0605#32) = (slot.bv &&& 0x0605#32) ∧
      (refOf hw old_phys = 1 ∧ (slot.bv &&& 0x800#32) = 0#32 →
        entry32PageNum slot' = old_phys ∧
        allocsOf supply' = allocsOf supply ∧
        (∀ f, releasesOf hw' f = releasesOf hw f)) ∧
      (¬(refOf hw old_phys = 1 ∧ (slot.bv &&& 0x800#32) = 0#32) →
        (slot'.bv &&& 0x800#32) = 0#32 ∧
        allocsOf supply' = allocsOf supply + 1 ∧
        (∀ f, releasesOf hw' f = releasesOf hw f +
          (if entry32Owns slot && (f == old_phys) then 1 else 0))) ⦄ := by
  have hlen_lt : idx.val < entries.val.length := hidx
  have hslot_at : entries.val[idx.val]'hlen_lt = entries.val[idx.val]! := by
    rw [List.getElem!_eq_getElem?_getD, List.getElem?_eq_getElem hlen_lt, Option.getD_some]
  unfold cow_leaf
  step with store_load_spec as ⟨old, hold⟩
  have hold_eq : old = entries.val[idx.val]! := hold
  step as ⟨old_phys, hold_phys⟩
  rw [withSlots_references]
  step with hGetRef hw old_phys as ⟨r, hr⟩
  by_cases hr1 : r = 1#u32
  · simp only [hr1, ↓reduceIte]
    step as ⟨bfor, hbfor⟩
    by_cases hfort : bfor = true
    · simp only [hfort, ↓reduceIte]
      have hfor : (old.bv &&& 0x800#32) ≠ 0#32 := by
        have : ((old.bv &&& 0x800#32) != 0#32) = true := by rw [← hbfor, hfort]
        simpa [bne_iff_ne] using this
      step with hTake supply input as ⟨opt, s1, in1, new_phys, hopt, hphys, halloc1⟩
      subst hopt
      simp only [core.option.Option.expect, ofOption, Std.bind_ok]
      step with hCopy entries hw old_phys new_phys as ⟨st1, he1, hrel1⟩
      rcases st1 with ⟨hw1, e1⟩
      dsimp only at he1 hrel1
      subst e1
      step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
      step with write_entry_e32_spec ops hPub entries hw1 idx slot1 hidx as ⟨_, st2, _, he2, hhw2⟩
      rcases st2 with ⟨hw2, e2⟩
      dsimp only at he2 hhw2
      have he2_len : e2.length = entries.length := by rw [he2]; simp [Slice.set, Slice.setAtNat]
      have he2_self : e2.val[idx.val]! = slot1 := by
        rw [he2]; simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlen_lt]
      have he2_ne : ∀ k, k < entries.length → k ≠ idx.val → e2.val[k]! = entries.val[k]! := by
        intro k _ hne; rw [he2]
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne)]
      step as ⟨bowns, hbowns⟩
      by_cases hownst : bowns = true
      · rw [ite_eq_left_iff.mpr (fun h => absurd hownst h)]
        obtain ⟨hw3, hcall, hrel2⟩ := hRel hw2 old_phys
        rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ e2 _ hcall)]
        rw [Std.bind_ok]
        change ok (s1, in1, (hw3, e2)) ⦃ _ => _ ⦄
        rw [WP.spec_ok]
        refine ⟨he2_len, he2_ne, ?_⟩
        rw [he2_self, ← hold_eq]
        refine ⟨hs1_rw, hs1_pres, fun _ hz => absurd hz hfor, fun _ => ?_⟩
        refine ⟨hs1_nf, halloc1, fun f => ?_⟩
        have hb1 : entry32Owns old = true := by rw [← hbowns, hownst]
        rw [hrel2, hhw2, hrel1, hb1, hold_phys]
        simp only [Bool.true_and, beq_iff_eq]
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hownst)]
        simp only [WP.spec_ok]
        refine ⟨he2_len, he2_ne, ?_⟩
        rw [he2_self, ← hold_eq]
        refine ⟨hs1_rw, hs1_pres, fun _ hz => absurd hz hfor, fun _ => ?_⟩
        refine ⟨hs1_nf, halloc1, fun f => ?_⟩
        have hb1 : entry32Owns old = false := by
          cases h : bowns
          · rw [← hbowns, h]
          · exact absurd h hownst
        rw [hhw2, hrel1, hb1]; simp
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hfort)]
      have hnotfor : (old.bv &&& 0x800#32) = 0#32 := by
        have : ((old.bv &&& 0x800#32) != 0#32) = false := by
          cases h : bfor
          · rw [← hbfor, h]
          · exact absurd h hfort
        simpa [bne_iff_ne] using this
      have href1 : refOf hw (entry32PageNum old) = 1 := by
        rw [← hold_phys, ← hr, hr1]; rfl
      step as ⟨slot1, hs1_rw, hs1_phys, hs1_flags⟩
      step with write_entry_e32_spec ops hPub entries hw idx slot1 hidx as ⟨_, st2, _, he1, hhw1⟩
      rcases st2 with ⟨hw1, e1⟩
      dsimp only at he1 hhw1
      have he1_len : e1.length = entries.length := by rw [he1]; simp [Slice.set, Slice.setAtNat]
      have he1_self : e1.val[idx.val]! = slot1 := by
        rw [he1]; simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlen_lt]
      have he1_ne : ∀ k, k < entries.length → k ≠ idx.val → e1.val[k]! = entries.val[k]! := by
        intro k _ hne; rw [he1]
        simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne)]
      have hpres : (slot1.bv &&& 0x0605#32) = (old.bv &&& 0x0605#32) := by
        generalize U32.bv slot1 = a at hs1_flags ⊢
        generalize U32.bv old = c at hs1_flags ⊢
        clear * - hs1_flags; bv_decide
      have hpn : entry32PageNum slot1 = entry32PageNum old := by
        unfold entry32PageNum
        generalize U32.bv slot1 = a at hs1_phys ⊢
        generalize U32.bv old = c at hs1_phys ⊢
        clear * - hs1_phys; bv_decide
      rw [he1_self, ← hold_eq]
      exact ⟨he1_len, he1_ne, hs1_rw, hpres, fun _ _ => ⟨hpn, fun _ => by simp [hhw1]⟩,
             fun hneg => absurd ⟨href1, hnotfor⟩ hneg⟩
  · rw [ite_eq_right_iff.mpr (fun h => absurd h hr1)]
    have hne1 : refOf hw (entry32PageNum old) ≠ 1 := by
      rw [← hold_phys, ← hr]; scalar_tac
    step with hTake supply input as ⟨opt, s1, in1, new_phys, hopt, hphys, halloc1⟩
    subst hopt
    simp only [core.option.Option.expect, ofOption, Std.bind_ok]
    step with hCopy entries hw old_phys new_phys as ⟨st1, he1, hrel1⟩
    rcases st1 with ⟨hw1, e1⟩
    dsimp only at he1 hrel1
    subst e1
    step as ⟨slot1, hs1_phys, hs1_rw, hs1_nf, hs1_pres⟩
    step with write_entry_e32_spec ops hPub entries hw1 idx slot1 hidx as ⟨_, st2, _, he2, hhw2⟩
    rcases st2 with ⟨hw2, e2⟩
    dsimp only at he2 hhw2
    have he2_len : e2.length = entries.length := by rw [he2]; simp [Slice.set, Slice.setAtNat]
    have he2_self : e2.val[idx.val]! = slot1 := by
      rw [he2]; simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_self hlen_lt]
    have he2_ne : ∀ k, k < entries.length → k ≠ idx.val → e2.val[k]! = entries.val[k]! := by
      intro k _ hne; rw [he2]
      simp [Slice.set, Slice.setAtNat, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hne)]
    step as ⟨bowns, hbowns⟩
    by_cases hownst : bowns = true
    · rw [ite_eq_left_iff.mpr (fun h => absurd hownst h)]
      obtain ⟨hw3, hcall, hrel2⟩ := hRel hw2 old_phys
      rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ e2 _ hcall)]
      rw [Std.bind_ok]
      change ok (s1, in1, (hw3, e2)) ⦃ _ => _ ⦄
      rw [WP.spec_ok]
      refine ⟨he2_len, he2_ne, ?_⟩
      rw [he2_self, ← hold_eq]
      refine ⟨hs1_rw, hs1_pres, fun h1 _ => absurd h1 hne1, fun _ => ?_⟩
      refine ⟨hs1_nf, halloc1, fun f => ?_⟩
      have hb : entry32Owns old = true := by rw [← hbowns, hownst]
      rw [hrel2, hhw2, hrel1, hb, hold_phys]
      simp only [Bool.true_and, beq_iff_eq]
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hownst)]
      simp only [WP.spec_ok]
      refine ⟨he2_len, he2_ne, ?_⟩
      rw [he2_self, ← hold_eq]
      refine ⟨hs1_rw, hs1_pres, fun h1 _ => absurd h1 hne1, fun _ => ?_⟩
      refine ⟨hs1_nf, halloc1, fun f => ?_⟩
      have hb : entry32Owns old = false := by
        cases h : bowns
        · rw [← hbowns, h]
        · exact absurd h hownst
      rw [hhw2, hrel1, hb]; simp

theorem free_leaf_table_e32_spec
    {S H : Type _} (sOps : arch_abi.backend.page_supply.PageSupplyOps S)
    (ops : PagingOps H Entry32)
    (releasesOf : H → BitVec 64 → Nat)
    (hPub : ∀ (hw : H) (slot : Std.Usize) (e : Entry32), ops.publish_kernel_root hw slot e = ok hw)
    (hRel : ∀ (hw : H) (p : Std.U64), ∃ hw',
      ops.arch_abibackendpage_supplyFrameRefsInst.release_unless_unique hw p = ok (false, hw') ∧
      (∀ f, releasesOf hw' f = releasesOf hw f + (if f = p.bv then 1 else 0)))
    (table : Slice Entry32) (supply : S) (hw : H) :
    free_leaf_table Entry32.Insts.Arch_x86_corePagingEntry sOps (withSlots ops) supply (hw, table) 0#usize table.len
      ⦃ (supply', (hw', table')) =>
      table'.length = table.length ∧
      supply' = supply ∧
      (∀ k, k < table.length →
        entry32Owns table'.val[k]! = false ∧
        (((table.val[k]!.bv &&& 0x1#32) ≠ 0#32 ∨ (table.val[k]!.bv &&& 0x400#32) ≠ 0#32) →
          table'.val[k]! = 0#u32)) ∧
      (∀ f, releasesOf hw' f = releasesOf hw f + ownedCountPrefix32 table.val table.length f) ⦄ := by
  unfold free_leaf_table free_leaf_table_loop
  apply loop.spec_decr_nat
    (measure := fun ((_, _, j) : S × (H × Slice Entry32) × Std.Usize) => table.length - j.val)
    (inv := fun ((s, (h, t), j) : S × (H × Slice Entry32) × Std.Usize) =>
      j.val ≤ table.length ∧
      t.length = table.length ∧
      s = supply ∧
      (∀ k, k < table.length → j.val ≤ k → t.val[k]! = table.val[k]!) ∧
      (∀ k, k < table.length → k < j.val →
        entry32Owns t.val[k]! = false ∧
        (((table.val[k]!.bv &&& 0x1#32) ≠ 0#32 ∨ (table.val[k]!.bv &&& 0x400#32) ≠ 0#32) →
          t.val[k]! = 0#u32)) ∧
      (∀ f, releasesOf h f = releasesOf hw f + ownedCountPrefix32 table.val j.val f))
  · intro ⟨s_cur, ⟨hw_cur, t_cur⟩, j⟩ ⟨hjle, htlen, hheq, hrem, hdone, hrel⟩
    subst hheq
    unfold free_leaf_table_loop.body
    dsimp only
    by_cases hjlt : j < table.len
    · simp only [hjlt, ↓reduceIte]
      have hj_lt : j.val < table.length := by
        have : j.val < table.len.val := hjlt
        have : table.len.val = table.length := by scalar_tac
        omega
      have ht_lt : j.val < t_cur.val.length := by change j.val < t_cur.length; omega
      step as ⟨idx0, hidx0⟩
      have hidx0_eq : idx0 = j := by scalar_tac
      rw [hidx0_eq]
      step with store_load_spec as ⟨e, he⟩
      have he_orig : e = table.val[j.val]! := by
        rw [he]; exact hrem j.val hj_lt (by omega)
      step as ⟨b, hb⟩
      by_cases hbt : b = true
      · simp only [hbt, ↓reduceIte]
        step as ⟨z0, hz0⟩
        step with write_entry_e32_spec ops hPub t_cur hw_cur j z0 ht_lt as ⟨wst, _, hs, hhw1⟩
        rcases wst with ⟨_, hw1, s⟩
        dsimp only at hs hhw1
        subst hhw1
        have hset : s.val = t_cur.val.set j.val 0#u32 := by
          rw [hz0] at hs; simp [hs, Slice.set, Slice.setAtNat]
        step as ⟨b1, hb1⟩
        by_cases hb1t : b1 = true
        · rw [ite_eq_left_iff.mpr (fun h => absurd hb1t h)]
          step as ⟨i1, hi1⟩
          obtain ⟨hw_next, hcall, hs_next⟩ := hRel hw1 i1
          rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ s _ hcall)]
          try simp only [Std.bind_ok]
          step as ⟨j1, hj1⟩
          have howns_orig : entry32Owns table.val[j.val]! = true := by rw [← he_orig, ← hb1, hb1t]
          have hp_orig : i1.bv = entry32PageNum table.val[j.val]! := by rw [hi1, he_orig]
          refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
          · intro k hk hge
            have hne : k ≠ j.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
            exact hrem k hk (by omega)
          · intro k hk hlt
            by_cases hkj : k = j.val
            · subst hkj
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
              exact ⟨by unfold entry32Owns; rfl, fun _ => rfl⟩
            · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
              exact hdone k hk (by omega)
          · intro f
            rw [hj1, ownedCountPrefix32, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), hs_next, hrel f, howns_orig, hp_orig]
            simp only [Bool.true_and, beq_iff_eq]
            by_cases hfeq : f = entry32PageNum table.val[j.val]!
            · subst hfeq; simp only [↓reduceIte]; exact Nat.add_assoc _ _ _
            · have hsym : ¬(entry32PageNum table.val[j.val]! = f) := Ne.symm hfeq
              rw [ite_eq_right_iff.mpr (fun h => absurd h hfeq), ite_eq_right_iff.mpr (fun h => absurd h hsym)]; simp only [Nat.add_zero]
        · rw [ite_eq_right_iff.mpr (fun h => absurd h hb1t)]
          simp only [Std.bind_ok]
          step as ⟨j1, hj1⟩
          have howns_orig : entry32Owns table.val[j.val]! = false := by
            cases h : b1
            · rw [← he_orig, ← hb1, h]
            · exact absurd h hb1t
          refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
          · intro k hk hge
            have hne : k ≠ j.val := by omega
            rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
            exact hrem k hk (by omega)
          · intro k hk hlt
            by_cases hkj : k = j.val
            · subst hkj
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
              exact ⟨by unfold entry32Owns; rfl, fun _ => rfl⟩
            · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
              exact hdone k hk (by omega)
          · intro f
            rw [hj1, ownedCountPrefix32, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), howns_orig, hrel f]
            simp
      · rw [ite_eq_right_iff.mpr (fun h => absurd h hbt)]
        step as ⟨b1, hb1⟩
        by_cases hb1t : b1 = true
        · rw [ite_eq_left_iff.mpr (fun h => absurd hb1t h)]
          step as ⟨z0, hz0⟩
          step with write_entry_e32_spec ops hPub t_cur hw_cur j z0 ht_lt as ⟨wst, _, hs, hhw1⟩
          rcases wst with ⟨_, hw1, s⟩
          dsimp only at hs hhw1
          subst hhw1
          have hset : s.val = t_cur.val.set j.val 0#u32 := by
            rw [hz0] at hs; simp [hs, Slice.set, Slice.setAtNat]
          step as ⟨b2, hb2⟩
          by_cases hb2t : b2 = true
          · rw [ite_eq_left_iff.mpr (fun h => absurd hb2t h)]
            step as ⟨i1, hi1⟩
            obtain ⟨hw_next, hcall, hs_next⟩ := hRel hw1 i1
            rw [release_page_low_false _ _ _ _ _ _ _ (withSlots_release ops _ _ s _ hcall)]
            try simp only [Std.bind_ok]
            step as ⟨j1, hj1⟩
            have howns_orig : entry32Owns table.val[j.val]! = true := by rw [← he_orig, ← hb2, hb2t]
            have hp_orig : i1.bv = entry32PageNum table.val[j.val]! := by rw [hi1, he_orig]
            refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
            · intro k hk hge
              have hne : k ≠ j.val := by omega
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
              exact hrem k hk (by omega)
            · intro k hk hlt
              by_cases hkj : k = j.val
              · subst hkj
                rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
                exact ⟨by unfold entry32Owns; rfl, fun _ => rfl⟩
              · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
                exact hdone k hk (by omega)
            · intro f
              rw [hj1, ownedCountPrefix32, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), hs_next, hrel f, howns_orig, hp_orig]
              simp only [Bool.true_and, beq_iff_eq]
              by_cases hfeq : f = entry32PageNum table.val[j.val]!
              · subst hfeq; simp only [↓reduceIte]; exact Nat.add_assoc _ _ _
              · have hsym : ¬(entry32PageNum table.val[j.val]! = f) := Ne.symm hfeq
                rw [ite_eq_right_iff.mpr (fun h => absurd h hfeq), ite_eq_right_iff.mpr (fun h => absurd h hsym)]; simp only [Nat.add_zero]
          · rw [ite_eq_right_iff.mpr (fun h => absurd h hb2t)]
            simp only [Std.bind_ok]
            step as ⟨j1, hj1⟩
            have howns_orig : entry32Owns table.val[j.val]! = false := by
              cases h : b2
              · rw [← he_orig, ← hb2, h]
              · exact absurd h hb2t
            refine ⟨by omega, by simpa [hs], ?_, ?_, ?_, by omega⟩
            · intro k hk hge
              have hne : k ≠ j.val := by omega
              rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne hne.symm, ← List.getElem!_eq_getElem?_getD]
              exact hrem k hk (by omega)
            · intro k hk hlt
              by_cases hkj : k = j.val
              · subst hkj
                rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_self ht_lt, Option.getD_some]
                exact ⟨by unfold entry32Owns; rfl, fun _ => rfl⟩
              · rw [hset, List.getElem!_eq_getElem?_getD, List.getElem?_set_ne (Ne.symm hkj), ← List.getElem!_eq_getElem?_getD]
                exact hdone k hk (by omega)
            · intro f
              rw [hj1, ownedCountPrefix32, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), howns_orig, hrel f]
              simp
        · rw [ite_eq_right_iff.mpr (fun h => absurd h hb1t)]
          simp only [Std.bind_ok]
          step as ⟨j1, hj1⟩
          have hnp : (table.val[j.val]!.bv &&& 0x1#32) = 0#32 := by
            have hbf : b = false := by
              cases h : b
              · rfl
              · exact absurd h hbt
            have : ((e.bv &&& 0x1#32) != 0#32) = false := by rw [← hb, hbf]
            rw [← he_orig]; simpa [bne_iff_ne] using this
          have hnna : (table.val[j.val]!.bv &&& 0x400#32) = 0#32 := by
            have hbf : b1 = false := by
              cases h : b1
              · rfl
              · exact absurd h hb1t
            have : ((e.bv &&& 0x400#32) != 0#32) = false := by rw [← hb1, hbf]
            rw [← he_orig]; simpa [bne_iff_ne] using this
          have howns_orig : entry32Owns table.val[j.val]! = false := by
            unfold entry32Owns; rw [hnp, hnna]; rfl
          refine ⟨by omega, htlen, ?_, ?_, ?_, by omega⟩
          · intro k hk hge; exact hrem k hk (by omega)
          · intro k hk hlt
            by_cases hkj : k = j.val
            · subst hkj
              refine ⟨by rw [hrem j.val hj_lt (by omega)]; exact howns_orig,
                      fun hact => by rcases hact with h1 | h2 <;> [exact absurd hnp h1; exact absurd hnna h2]⟩
            · exact hdone k hk (by omega)
          · intro f
            rw [hj1, ownedCountPrefix32, ite_eq_left_iff.mpr (fun h => absurd hj_lt h), howns_orig, hrel f]
            simp
    · rw [ite_eq_right_iff.mpr (fun h => absurd h hjlt)]
      simp only [WP.spec_ok]
      have hjeq : j.val = table.length := by
        have : ¬(j.val < table.len.val) := hjlt
        have : table.len.val = table.length := by scalar_tac
        omega
      refine ⟨htlen, rfl, ?_, ?_⟩
      · intro k hk; exact hdone k hk (by omega)
      · intro f; simpa [hjeq] using hrel f
  · refine ⟨by scalar_tac, rfl, rfl,
            fun k hk _ => rfl,
            fun k hk hlt => by scalar_tac,
            fun f => by simp [ownedCountPrefix32]⟩

end X86.Proofs
