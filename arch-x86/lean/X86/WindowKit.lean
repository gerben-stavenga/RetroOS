import X86.LiveReach

/-! The recursive window in one rule, for every paging mode.

    Slot `i`'s parent is slot `parent c i = base + i / epp c`. The self
    slot is the only fixpoint. Every slot walk reads exactly two window
    entries: slot `parent (parent i)` (always held by the root) and slot
    `parent i` (held by the frame the first one names). Legacy, PAE and
    compat differ only in how the root is reached: through `cr3`, the
    PDPTE registers, or `PML4[0]` and the root's self entry. -/
namespace X86.LiveEntries

open X86.IntelCpu X86.PageWalk X86.UnifiedCpuIsolation

def base : Nat := 786432

def epp (c : UnifiedCpuState) : Nat := if wide c then 512 else 1024

def parent (c : UnifiedCpuState) (i : Nat) : Nat := base + i / epp c

def frameOf (c : UnifiedCpuState) (v : BitVec 64) : BitVec 64 :=
  if wide c then frame64 v else frame32 (v.setWidth 32)

def permOk (c : UnifiedCpuState) (v : BitVec 64) (acc : Access) : Bool :=
  if wide c then checkPerm64 v acc else checkPerm32 (v.setWidth 32) acc

def access (store : Bool) : Access := { user := false, write := store, exec := false, nx := false }

/-- The root holds the self slot. Legacy reaches it through `cr3[768]`. -/
def Root (c : UnifiedCpuState) (R : BitVec 64) : Prop :=
  if wide c then RootWin c R
  else R = c.cr3 ∧ permOk c (read c R (base + 768)) kernelWrite = true ∧
    frameOf c (read c R (base + 768)) = R

/-- The frame holding slot `parent i`. -/
def upper (c : UnifiedCpuState) (R : BitVec 64) (i : Nat) : BitVec 64 :=
  frameOf c (read c R (parent c (parent c i)))

/-- The frame holding slot `i`. -/
def holder (c : UnifiedCpuState) (R : BitVec 64) (i : Nat) : BitVec 64 :=
  frameOf c (read c (upper c R i) (parent c i))

/-- Slot `i` is reachable for `store`: its walk succeeds and no word it
    reads was written since its page was last invalidated (`copy`). -/
structure Path (c : UnifiedCpuState) (copy : Dirty) (R : BitVec 64) (i : Nat)
    (store : Bool) : Prop where
  root : Root c R
  lt : i < 1048576
  top : permOk c (read c R (parent c (parent c i))) (access store) = true
  mid : permOk c (read c (upper c R i) (parent c i)) (access store) = true
  topCopy : copy R (word c (parent c (parent c i) % epp c)) = false
  midCopy : copy (upper c R i) (word c (parent c i % epp c)) = false
  linkCopy : c.pagingMode = .long64 → copy c.cr3 0 = false ∧ copy R 3 = false

theorem wide_iff (c : UnifiedCpuState) : wide c = true ↔ c.pagingMode ≠ .legacy32 := by
  unfold wide; cases c.pagingMode <;> simp

private theorem add32 (i : Nat) :
    BitVec.ofNat 32 (BitVec.ofNat 64 (0xc0000000 + i * 8)).toNat =
      0xc0000000#32 + BitVec.ofNat 32 (8 * i) := by
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
  omega

private theorem add32l (i : Nat) :
    BitVec.ofNat 32 (BitVec.ofNat 64 (0xc0000000 + i * 4)).toNat =
      0xc0000000#32 + BitVec.ofNat 32 (4 * i) := by
  apply BitVec.eq_of_toNat_eq
  simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
  omega

private theorem add64 (i : Nat) :
    BitVec.ofNat 64 (0xc0000000 + i * 8) = 0xc0000000#64 + BitVec.ofNat 64 (8 * i) := by
  rw [Nat.mul_comm i, BitVec.ofNat_add]

theorem va_legacy (i : Nat) (hi : i < 1048576) :
    let va : BitVec 32 := 0xC0000000#32 + BitVec.ofNat 32 (4 * i)
    (va >>> 22).toNat = 768 ∧ ((va >>> 12) &&& 0x3FF#32).toNat = i / 1024 := by
  intro va
  have hva : va.toNat = 0xC0000000 + 4 * i := by
    simp only [va, BitVec.toNat_add, BitVec.toNat_ofNat]; omega
  have m : (0x3FF#32).toNat = 2 ^ 10 - 1 := rfl
  refine ⟨?_, ?_⟩
  · rw [BitVec.toNat_ushiftRight, hva]; omega
  · rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, hva, m, Nat.and_two_pow_sub_one_eq_mod]; omega

theorem perm_any {x : BitVec 64} (h : checkPerm64 x kernelWrite = true) (store : Bool) :
    checkPerm64 x (access store) = true := by
  unfold checkPerm64 kernelWrite access at *
  cases store <;> simp_all

variable {c : UnifiedCpuState} {copy : Dirty} {R : BitVec 64} {i : Nat} {store : Bool}

theorem Path.resolve (p : Path c copy R i store) :
    resolveTlb c (fun _ => copy) i store = some (holder c R i) := by
  obtain ⟨root, lt, top, mid, tc, mc, lc⟩ := p
  unfold resolveTlb fresh LiveEntries.resolve walk holder upper at *
  unfold slotVA
  unfold Root at root
  by_cases hw : wide c = true
  · simp only [hw, ↓reduceIte] at root
    have e1 : parent c (parent c i) % 512 = i / 262144 := by
      unfold parent base epp; rw [hw]; simp only [↓reduceIte]; omega
    have e2 : parent c i % 512 = i / 512 % 512 := by
      unfold parent base epp; rw [hw]; simp only [↓reduceIte]; omega
    simp only [read, word, epp, hw, ↓reduceIte, e1, e2, frameOf, permOk, access] at top mid tc mc ⊢
    obtain ⟨rw3, back, modes⟩ := root
    simp only [lt, ↓reduceIte]
    rcases modes with ⟨mode, valid, link⟩ | ⟨mode, valid, link, ne⟩
    · obtain ⟨d, a, b, _⟩ := SelfMap.va_pae i lt
      have fm : (⟨((0xc0000000#32 + BitVec.ofNat 32 (8 * i)) >>> 30).toNat % 4,
          Nat.mod_lt _ (by decide)⟩ : Fin 4) = 3 := by apply Fin.ext; dsimp only; rw [d]; rfl
      have fin : ∀ h, (⟨((0xc0000000#32 + BitVec.ofNat 32 (8 * i)) >>> 30).toNat, h⟩ : Fin 4) = 3 :=
        fun _ => Fin.ext d
      simp only [reads, hwWalk, mode, add32, walkPae_eq, d, a, b, fm, fin, toPhysMem, valid, link]
      split_ifs <;> simp_all
    · obtain ⟨a, b, d, e, _⟩ := SelfMap.va_compat i lt
      obtain ⟨c0, c3⟩ := lc mode
      have q0 := perm_any valid store
      have q3 := perm_any rw3 store
      unfold access at q0 q3
      rw [add64]
      simp only [reads, hwWalk, mode, walkLong4_eq, a, b, d, e, toPhysMem, link, back, c0, c3, q0, q3]
      split_ifs <;> simp_all
  · have mode : c.pagingMode = .legacy32 := by
      have := (wide_iff c).not.mp hw; simpa using this
    simp only [hw, Bool.false_eq_true, ↓reduceIte] at root
    obtain ⟨rfl, self, back⟩ := root
    have e1 : parent c (parent c i) % 1024 = 768 := by
      unfold parent base epp; simp only [hw, Bool.false_eq_true, ↓reduceIte]; omega
    have e1' : parent c (parent c i) = base + 768 := by
      unfold parent base epp; simp only [hw, Bool.false_eq_true, ↓reduceIte]; omega
    have e2 : parent c i % 1024 = i / 1024 := by
      unfold parent base epp; simp only [hw, Bool.false_eq_true, ↓reduceIte]; omega
    have hb : (base + 768) % 1024 = 768 := by unfold base; omega
    simp only [read, word, epp, hw, Bool.false_eq_true, ↓reduceIte, e1, e1', e2, hb, frameOf,
      permOk, access] at top mid tc mc self back ⊢
    obtain ⟨a, b⟩ := va_legacy i lt
    simp only [lt, ↓reduceIte, reads, hwWalk, mode, add32l, walkLegacy_eq, a, b, toPhysMem]
    have sw : ∀ x : BitVec 32, (x.setWidth 64).setWidth 32 = x := fun x => by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth]; omega
    have inj : ∀ x y : BitVec 32, x.setWidth 64 = y.setWidth 64 → x = y := fun x y h => by
      simpa only [sw] using congrArg (BitVec.setWidth 32) h
    simp only [sw] at top mid mc self back
    rw [back] at mc mid ⊢
    unfold checkPerm32 kernelWrite present32 at *
    simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at top mid self
    simp [top, mid, back]
    exact ⟨tc, mc⟩

theorem Path.resolveTlb {tlb : Nat → Dirty}
    (p : Path c (tlb (tlbPage (slotVA c i))) R i store) :
    resolveTlb c tlb i store = some (holder c R i) := by
  have := p.resolve
  unfold LiveEntries.resolveTlb at this ⊢
  exact this

/-- The value a slot read sees after a write: legacy keeps the low half. -/
def norm (c : UnifiedCpuState) (v : BitVec 64) : BitVec 64 :=
  if wide c then v else (v.setWidth 32).setWidth 64

theorem epp_pos (c : UnifiedCpuState) : 0 < epp c := by unfold epp; split <;> omega

theorem read_replace (c : UnifiedCpuState) (g : BitVec 64) (j : Nat) (v f : BitVec 64) (l : Nat) :
    read { c with mem := replace c g j v } f l =
      if f = g ∧ l % epp c = j % epp c then norm c v else read c f l := by
  unfold read replace norm epp
  by_cases hw : wide c = true
  · have hw' : wide { c with mem := writeUnifiedMem c.mem g (j % 512) v } = true := hw
    simp only [hw, hw', ↓reduceIte, writeUnifiedMem]
  · have hw' : ∀ m : UnifiedMem, wide { c with mem := m } = false := fun _ => by
      show wide c = false; simpa using hw
    simp only [hw, hw', Bool.false_eq_true, ↓reduceIte, readUnified32, writeUnifiedMem]
    by_cases hf : f = g
    · subst hf
      generalize hw0 : c.mem f (j % 1024 / 2) = w
      by_cases hl : l % 1024 = j % 1024
      · have hp : (l % 1024 % 2 == 0) = (j % 2 == 0) := by
          congr 1; rw [hl]; omega
        simp only [hl, and_self, ↓reduceIte, true_and, hw0, hp]
        have e : j % 1024 % 2 = j % 2 := by omega
        rcases Nat.mod_two_eq_zero_or_one j with h3 | h3 <;> simp only [e, h3] <;>
          simp (config := {decide := true}) only [↓reduceIte, beq_self_eq_true] <;> bv_decide
      · simp only [hl, and_false, ↓reduceIte, true_and]
        by_cases hq : l % 1024 / 2 = j % 1024 / 2
        · have hp : (l % 1024 % 2 == 0) = !(j % 2 == 0) := by
            rcases Nat.mod_two_eq_zero_or_one j with h3 | h3 <;>
              rcases Nat.mod_two_eq_zero_or_one (l % 1024) with h4 | h4 <;> simp [h3, h4] <;> omega
          simp only [hq, and_self, ↓reduceIte, hw0, hp]
          rcases Nat.mod_two_eq_zero_or_one j with h3 | h3 <;> simp only [h3, ↓reduceIte] <;>
            (try simp (config := {decide := true}) only [beq_self_eq_true, ↓reduceIte, Nat.reduceBEq,
              Bool.false_eq_true, Bool.not_true, Bool.not_false]) <;> bv_decide
        · simp [hq]
    · simp [hf]

/-- Locations the walk to slot `i` (and the root it hangs from) reads. -/
def OnChain (c : UnifiedCpuState) (R : BitVec 64) (i : Nat) (f : BitVec 64) (l : Nat) : Prop :=
  (f = R ∧ l = parent c (parent c i) % epp c) ∨ (f = upper c R i ∧ l = parent c i % epp c) ∨
  (f = R ∧ l = (if wide c then 3 else 768)) ∨ (c.pagingMode = .long64 ∧ f = c.cr3 ∧ l = 0)

@[simp] theorem wide_mem (c : UnifiedCpuState) (m : UnifiedMem) : wide { c with mem := m } = wide c := rfl
@[simp] theorem epp_mem (c : UnifiedCpuState) (m : UnifiedMem) : epp { c with mem := m } = epp c := rfl
@[simp] theorem parent_mem (c : UnifiedCpuState) (m : UnifiedMem) : parent { c with mem := m } = parent c := rfl
@[simp] theorem frameOf_mem (c : UnifiedCpuState) (m : UnifiedMem) : frameOf { c with mem := m } = frameOf c := rfl
@[simp] theorem permOk_mem (c : UnifiedCpuState) (m : UnifiedMem) : permOk { c with mem := m } = permOk c := rfl
@[simp] theorem entryAt_mem (c : UnifiedCpuState) (m : UnifiedMem) : entryAt { c with mem := m } = entryAt c := rfl

theorem read_keep {g : BitVec 64} {j : Nat} {v f : BitVec 64} {l : Nat}
    (ne : ¬(f = g ∧ l % epp c = j % epp c)) :
    read { c with mem := replace c g j v } f l = read c f l := by
  rw [read_replace, if_neg ne]

theorem read_wide (hw : wide c = true) (f : BitVec 64) (l : Nat) (hl : l < 512) :
    read c f l = c.mem f l := by
  unfold read; rw [hw, if_pos rfl, Nat.mod_eq_of_lt hl]

/-- After an invalidation only the permissions remain. -/
theorem Path.sync (root : Root c R) (lt : i < 1048576)
    (top : permOk c (read c R (parent c (parent c i))) (access store) = true)
    (mid : permOk c (read c (upper c R i) (parent c i)) (access store) = true) :
    Path c clean R i store :=
  ⟨root, lt, top, mid, rfl, rfl, fun _ => ⟨rfl, rfl⟩⟩

/-- Fewer written words never hurt. -/
theorem Path.mono {copy' : Dirty} (p : Path c copy R i store)
    (less : ∀ f w, copy' f w = true → copy f w = true) : Path c copy' R i store := by
  have k : ∀ f w, copy f w = false → copy' f w = false := fun f w h => by
    cases e : copy' f w
    · rfl
    · rw [less f w e] at h; cases h
  exact ⟨p.root, p.lt, p.top, p.mid, k _ _ p.topCopy, k _ _ p.midCopy,
    fun m => ⟨k _ _ (p.linkCopy m).1, k _ _ (p.linkCopy m).2⟩⟩

/-- The root survives any memory change that keeps its self entry and,
    in compat mode, `PML4[0]`. -/
theorem Root.keepMem {m : UnifiedMem} (root : Root c R)
    (self : read { c with mem := m } R (if wide c then 3 else base + 768) =
      read c R (if wide c then 3 else base + 768))
    (link : c.pagingMode = .long64 → m c.cr3 0 = c.mem c.cr3 0) :
    Root { c with mem := m } R := by
  unfold Root at root ⊢
  rw [wide_mem]
  by_cases hw : wide c = true
  · simp only [hw, ↓reduceIte] at root self ⊢
    rw [read_wide (by simpa using hw) R 3 (by omega), read_wide hw R 3 (by omega)] at self
    change m R 3 = c.mem R 3 at self
    obtain ⟨p3, f3, modes⟩ := root
    refine ⟨by change checkPerm64 (m R 3) _ = _; rw [self]; exact p3,
      by change frame64 (m R 3) = _; rw [self]; exact f3, ?_⟩
    rcases modes with ⟨mo, rest⟩ | ⟨mo, p0, f0, ne⟩
    · exact Or.inl ⟨mo, rest⟩
    · have e0 := link mo
      exact Or.inr ⟨mo, by change checkPerm64 (m c.cr3 0) _ = _; rw [e0]; exact p0,
        by change frame64 (m c.cr3 0) = _; rw [e0]; exact f0, ne⟩
  · simp only [hw, Bool.false_eq_true, ↓reduceIte] at root self ⊢
    obtain ⟨rfl, p, f⟩ := root
    exact ⟨rfl, by rw [permOk_mem, self]; exact p, by rw [frameOf_mem, self]; exact f⟩

/-- A slot stays reachable through any memory change that keeps every
    entry its walk reads, and any marking that misses their words. -/
theorem Path.keep {m : UnifiedMem} {copy' : Dirty} (p : Path c copy R i store)
    (keep : ∀ f l, OnChain c R i f (l % epp c) → read { c with mem := m } f l = read c f l)
    (dirt : ∀ f l, OnChain c R i f l → copy' f (word c l) = copy f (word c l)) :
    Path { c with mem := m } copy' R i store := by
  have kt := keep R (parent c (parent c i)) (Or.inl ⟨rfl, rfl⟩)
  have up : upper { c with mem := m } R i = upper c R i := by
    unfold upper; rw [frameOf_mem, parent_mem, kt]
  have km := keep (upper c R i) (parent c i) (Or.inr (Or.inl ⟨rfl, rfl⟩))
  obtain ⟨root, lt, top, mid, tc, mc, lc⟩ := p
  have selfKeep : read { c with mem := m } R (if wide c then 3 else base + 768) =
      read c R (if wide c then 3 else base + 768) := by
    apply keep; refine Or.inr (Or.inr (Or.inl ⟨rfl, ?_⟩))
    unfold epp base; split <;> simp
  have linkKeep : c.pagingMode = .long64 → m c.cr3 0 = c.mem c.cr3 0 := by
    intro mo
    have hw : wide c = true := by rw [wide_iff, mo]; simp
    have e0 := keep c.cr3 0 (Or.inr (Or.inr (Or.inr ⟨mo, rfl, Nat.zero_mod _⟩)))
    rwa [read_wide hw _ _ (by omega), read_wide (by simpa using hw) _ _ (by omega)] at e0
  refine ⟨root.keepMem selfKeep linkKeep, lt, ?_, ?_, ?_, ?_, ?_⟩
  · rw [permOk_mem, parent_mem, kt]; exact top
  · rw [permOk_mem, parent_mem, up, km]; exact mid
  · have d := dirt R _ (Or.inl ⟨rfl, rfl⟩)
    change copy' R (word c _) = false
    rw [parent_mem, epp_mem, d]; exact tc
  · have d := dirt _ _ (Or.inr (Or.inl ⟨rfl, rfl⟩))
    change copy' _ (word c _) = false
    rw [parent_mem, epp_mem, up, d]; exact mc
  · intro mo
    have hw : wide c = true := by rw [wide_iff, mo]; simp
    obtain ⟨c0, c3⟩ := lc mo
    have w0 : word c 0 = 0 := by unfold word; rw [hw]; rfl
    have w3 : word c 3 = 3 := by unfold word; rw [hw]; rfl
    have d0 := dirt _ _ (Or.inr (Or.inr (Or.inr ⟨mo, rfl, rfl⟩)))
    have d3 := dirt R 3 (Or.inr (Or.inr (Or.inl ⟨rfl, by rw [hw]; rfl⟩)))
    rw [w0] at d0; rw [w3] at d3
    exact ⟨d0.trans c0, d3.trans c3⟩

/-- The word a slot write marks is the word of the slot's entry. -/
theorem written_word (c : UnifiedCpuState) (j : Nat) : written c j = word c (j % epp c) := by
  unfold written word epp; split <;> rfl

theorem mark_off {d : Dirty} {f g : BitVec 64} {w x : Nat} (ne : ¬(f = g ∧ x = w)) :
    mark d g w f x = d f x := by
  unfold mark
  have : (f == g && x == w) = false := by
    by_cases a : f = g <;> by_cases b : x = w <;> simp_all
  rw [this, Bool.or_false]

theorem markFrame_off {d : Dirty} {f g : BitVec 64} {x : Nat} (ne : f ≠ g) :
    markFrame d g f x = d f x := by
  unfold markFrame
  have : (f == g) = false := by simpa using ne
  rw [this, Bool.or_false]

theorem Path.write {g : BitVec 64} {j : Nat} {v : BitVec 64} (p : Path c copy R i store)
    (avoid : ∀ f l, OnChain c R i f l → ¬(f = g ∧ word c l = written c j)) :
    Path { c with mem := replace c g j v } (mark copy g (written c j)) R i store := by
  apply p.keep
  · intro f l on
    apply read_keep
    rintro ⟨rfl, e⟩
    apply avoid f (l % epp c) on ⟨rfl, ?_⟩
    rw [written_word, e]
  · intro f l on
    exact mark_off (avoid f l on)

/-- Writes confined to one frame off the chain keep the path. -/
theorem Path.frame {m : UnifiedMem} {g : BitVec 64} (p : Path c copy R i store)
    (confined : ∀ f, f ≠ g → m f = c.mem f)
    (off : ∀ f l, OnChain c R i f l → f ≠ g) :
    Path { c with mem := m } (markFrame copy g) R i store :=
  p.keep (fun f l on => by
    unfold read
    simp only [wide_mem, readUnified32]
    rw [confined f (off f _ on)]) (fun f l on => markFrame_off (off f l on))

theorem access_true : access true = kernelWrite := rfl

/-- In the kernel quarter the slot's own parent hangs directly off the root. -/
theorem upper_high (root : Root c R) {t : Nat} (lo : base ≤ t) (hi : t < 1048576) :
    upper c R t = R := by
  change 786432 ≤ t at lo
  unfold upper Root at *
  by_cases hw : wide c = true
  · simp only [hw, ↓reduceIte] at root
    have e : parent c (parent c t) % 512 = 3 := by
      unfold parent base epp; rw [hw]; simp only [↓reduceIte]; omega
    unfold read frameOf; rw [hw]; simp only [↓reduceIte, e]; exact root.2.1
  · simp only [hw, Bool.false_eq_true, ↓reduceIte] at root
    have e : parent c (parent c t) = base + 768 := by
      unfold parent base epp; simp only [hw, Bool.false_eq_true, ↓reduceIte]; omega
    rw [e]; exact root.2.2

/-- The page a high slot maps is reached through that slot's own entry. -/
theorem Path.page {t : Nat} (p : Path c copy R t true) (lo : base ≤ t) {v : Nat}
    (idx : v / 4096 = t) (hv : v < 2 ^ 32)
    (leaf : permOk c (read c (holder c R t) t) kernelWrite = true) :
    walk c (BitVec.ofNat 64 v) kernelWrite = some (frameOf c (read c (holder c R t) t)) := by
  have up := upper_high p.root lo p.lt
  change 786432 ≤ t at lo
  obtain ⟨root, lt, top, mid, _, _, _⟩ := p
  unfold holder at leaf ⊢
  rw [up] at mid leaf ⊢
  unfold Root at root
  rw [access_true] at mid
  have hv64 : (BitVec.ofNat 64 v).toNat = v := by rw [BitVec.toNat_ofNat]; omega
  unfold walk
  by_cases hw : wide c = true
  · simp only [hw, ↓reduceIte] at root
    have e2 : parent c t % 512 = t / 512 % 512 := by
      unfold parent base epp; rw [hw]; simp only [↓reduceIte]; omega
    simp only [read, frameOf, permOk, hw, ↓reduceIte, e2] at mid leaf ⊢
    obtain ⟨rw3, back, modes⟩ := root
    rcases modes with ⟨mode, valid, link⟩ | ⟨mode, valid, link, _⟩
    · let a := BitVec.ofNat 32 (BitVec.ofNat 64 v).toNat
      have val : a.toNat = v := by unfold a; rw [BitVec.toNat_ofNat, hv64]; omega
      have mask : (511#32).toNat = 2 ^ 9 - 1 := rfl
      have d : (a >>> 30).toNat = 3 := by rw [BitVec.toNat_ushiftRight, val]; omega
      have dir : ((a >>> 21) &&& 511#32).toNat = t / 512 % 512 := by
        rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, val, mask, Nat.and_two_pow_sub_one_eq_mod]; omega
      have pt : ((a >>> 12) &&& 511#32).toNat = t % 512 := by
        rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, val, mask, Nat.and_two_pow_sub_one_eq_mod]; omega
      have fin : ∀ h, (⟨(a >>> 30).toNat, h⟩ : Fin 4) = 3 := fun _ => Fin.ext d
      unfold a at fin dir pt
      simp only [hwWalk, mode, walkPae_eq, fin, dir, pt, toPhysMem, valid, link, mid, leaf]
      rfl
    · let a := BitVec.ofNat 64 v
      have mask : (511#64).toNat = 2 ^ 9 - 1 := rfl
      have bits : ∀ n : Nat, ((a >>> n) &&& 511#64).toNat = (v >>> n) % 512 := by
        intro n
        rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, mask, Nat.and_two_pow_sub_one_eq_mod]
        unfold a; rw [hv64]
      have top4 : ((a >>> 39) &&& 511#64).toNat = 0 := by rw [bits]; omega
      have pdpt : ((a >>> 30) &&& 511#64).toNat = 3 := by rw [bits]; omega
      have dir : ((a >>> 21) &&& 511#64).toNat = t / 512 % 512 := by rw [bits]; omega
      have pt : ((a >>> 12) &&& 511#64).toNat = t % 512 := by rw [bits]; omega
      unfold a at top4 pdpt dir pt
      simp only [hwWalk, mode, walkLong4_eq, top4, pdpt, dir, pt, toPhysMem, valid, link, rw3,
        back, mid, leaf]
      rfl
  · have mode : c.pagingMode = .legacy32 := by
      have := (wide_iff c).not.mp hw; simpa using this
    simp only [hw, Bool.false_eq_true, ↓reduceIte] at root
    have e2 : parent c t % 1024 = t / 1024 := by
      unfold parent base epp; simp only [hw, Bool.false_eq_true, ↓reduceIte]; omega
    simp only [read, frameOf, permOk, hw, Bool.false_eq_true, ↓reduceIte, e2] at mid leaf ⊢
    have sw : ∀ x : BitVec 32, (x.setWidth 64).setWidth 32 = x := fun x => by
      apply BitVec.eq_of_toNat_eq; simp only [BitVec.toNat_setWidth]; omega
    simp only [sw] at mid leaf ⊢
    have ht : t % 1024 < 1024 := Nat.mod_lt _ (by omega)
    let a := BitVec.ofNat 32 (BitVec.ofNat 64 v).toNat
    have val : a.toNat = v := by unfold a; rw [BitVec.toNat_ofNat, hv64]; omega
    have mask : (1023#32).toNat = 2 ^ 10 - 1 := rfl
    have d : (a >>> 22).toNat = t / 1024 := by rw [BitVec.toNat_ushiftRight, val]; omega
    have pt : ((a >>> 12) &&& 1023#32).toNat = t % 1024 := by
      rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, val, mask, Nat.and_two_pow_sub_one_eq_mod]; omega
    unfold a at d pt
    obtain ⟨rfl, _, _⟩ := root
    simp only [hwWalk, mode, walkLegacy_eq, d, pt, toPhysMem, mid, leaf, Nat.mod_eq_of_lt ht]
    rfl

end X86.LiveEntries
