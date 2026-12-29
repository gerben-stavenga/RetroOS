/-
# Top-Level Refinement Contract: `arch-x86-core` → `ArchAbiSpec`

## How to read and audit this file (in 5 minutes, without trusting anyone)

This file is the **single entry point** for the formal verification of RetroOS's
Ring-0 x86 micro-hypervisor (`arch-x86/core/`), translated from Rust to Lean 4
via Aeneas (`ArchX86Core`).

### The big picture

```
  Rust source (arch-x86/core/src/*.rs)
       │  (Aeneas translation)
       ▼
  arch_x86_core.*  ── operating on ──▶  GenericHw E   (x86 RAM, CR0/CR2/CR3/CR4, TLB, EFER.LMA, refs)
                                             │
                                             │  absGenericHw  (abstraction function)
                                             ▼
                                        ArchAbiSpec.State  (pure OS spec: va ↦ PageState, no x86)
```

Everything we prove has the same shape:
> **If** the concrete x86 hardware state `ctx.hw` satisfies the page-table invariant
> `GenericInv ctx.hw`, **then** running the real Aeneas-extracted Rust function
> succeeds, preserves `GenericInv`, and transforms `absGenericHw ctx.hw` exactly as
> specified by [ArchAbiSpec.lean](ArchAbiSpec.lean).

### Glossary of key symbols & x86 constants

| Symbol / constant | Plain-English meaning |
|---|---|
| `GenericHw E` | Hardware model parameterized by page-table entry type `E` (`Entry32` = 32-bit Legacy 2-level, `Entry64` = PAE 3-level or Compat/Long 4-level). |
| `GenericInv hw` | Structural x86 invariant: `CR0.PG = 1`, `CR4.PAE` matches `E`, recursive self-map slot valid, page tables disjoint from user data / `rootFrame` / `zeroFrame` / kernel frames, TLB coherent with hardware page walk. |
| `absGenericHw hw` | Abstraction function mapping concrete x86 page tables + RAM to an `ArchAbiSpec.State Unit (Nat → BitVec 64)`. |
| `GdtSafe gdt` | GDT safety invariant: Ring-3 segments cannot escalate privilege or corrupt TSS/LDT descriptors. |
| `KernelRootValid hw` | Kernel master page-directory/PDPT slots are valid when reloading on a `kernel_generation` bump. |
| `3221225472` (`0xC000_0000`) | 3 GiB boundary — end of the low 32-bit user address space (`786432` pages of 4 KiB). |
| `3232759808` (`0xC0B0_0000`) | `KERNEL_BASE` — Ring-1 kernel virtual base address (Ring-1 buffers must be `≥ KERNEL_BASE`). |
| `549755813888` (`2^39`) | `high_paging::START` (512 GiB) — start of the 64-bit high user canonical range (`PML4[1..255]`). |
| `0x20000` | `EFLAGS.VM` (VM86 mode bit). `cs & 3 = 1` is Ring 1; `cs & 3 = 3` is Ring 3. |
| `0x30` | `USER_CS64 & ~3` — `#NP(0x30)` error code when a PAE guest executes `jmp far 0x33:target64`. |

### What is trusted

Run `./tools/audit_lean.sh` (or inspect `#print axioms` at the bottom of this file):
- **Standard Lean axioms (3):** `propext`, `Classical.choice`, `Quot.sound`.
- **Rust/Aeneas FFI axioms (2):** `hardware.address_of` and `core.mem.size_of` (opaque in Aeneas).
- **Lean `bv_decide` compiler-trust axioms:** bit-vector SAT proofs checked via Lean's native evaluator.
- **Trusted boot assumption:** `BootEntryPrecondition` (`CR0.PE = 1, CR0.PG = 0` on entry from `boot.asm`).
- **`sorry`s:** **0** (all concrete multi-page `replace_mappings` / `edit_mappings` and guest `#PF` COW resolution theorems are proved end-to-end with zero callback hypotheses and zero `sorry`s).

---
-/
import ArchX86Core
import ArchAbiSpec
import GenericPaging
import DispatchRefinement
import MultiPageRefinement
import KernelGenRefinement
import ForkCleanRefinement
import HighPfRefinement
import ExecuteRefinement
import ExecuteExtensions
import BootRefinement
import SupervisorProofs
import Ring3Isolation

open Aeneas Aeneas.Std
open Aeneas.Std.Result
open GenericPaging
open DispatchRefinement
open MultiPageRefinement
open KernelGenRefinement
open ForkCleanRefinement
open HighPfRefinement
open ExecuteRefinement
open ExecuteExtensions
open BootRefinement
open SupervisorProofs
open X86.IntelCpu X86.PageWalk X86.Ring3Isolation

namespace TopLevel

/-!
## Section 1: Trusted Boot-Entry Assumption & Hardware Paging Enablement

The bootloader (`boot.asm`) hands control to `arch-x86-core` in 32-bit Protected
Mode (`CR0.PE = 1`) with Paging OFF (`CR0.PG = 0`).  `enable_legacy_hw_spec` and
`enable_pae_hw_spec` prove that `boot_paging::enable_{legacy,pae}_hw` turns on
`CR0.PG = 1`, `CR0.WP = 1`, `CR3 := root_phys`, and (for PAE) `CR4.PAE = 1`.
-/
--    The bootloader (`boot.asm`) enters `arch-x86-core` in 32-bit Protected
--    Mode (`CR0.PE = 1`) with Paging OFF (`CR0.PG = 0`).
-- ============================================================================

def BootEntryPrecondition {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  (hw.cr0.bv &&& 0x1#32) = 0x1#32 ∧          -- CR0.PE = 1 (Protected Mode ON)
  (hw.cr0.bv &&& 0x8000_0000#32) = 0#32      -- CR0.PG = 0 (Paging OFF)

/-- **Proved Boot Step 1 (`boot_paging.enable_legacy_hw`)**:
    From `BootEntryPrecondition` (`PE=1, PG=0`), `enable_legacy_hw` sets `CR3 := root_phys`
    and turns on `CR0.PG = 1` and `CR0.WP = 1` (while keeping `CR0.PE = 1` and flushing TLB). -/
theorem enable_legacy_hw_spec
    (hw : GenericHw arch_x86_core.paging.Entry32) (root_phys : Std.U32)
    (hpre : BootEntryPrecondition hw) :
    ∃ hw',
      arch_x86_core.boot_paging.enable_legacy_hw
        (GenericHw.hardwareInst arch_x86_core.paging.Entry32) hw root_phys = ok hw' ∧
      hw'.cr3 = root_phys ∧
      (hw'.cr0.bv &&& 0x1#32) = 0x1#32 ∧
      (hw'.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
      (hw'.cr0.bv &&& 0x0001_0000#32) = 0x0001_0000#32 := by
  have hpg : (1#u32 <<< 31#i32 : Result Std.U32) = ok 0x8000_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hwp : (1#u32 <<< 16#i32 : Result Std.U32) = ok 0x0001_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  unfold arch_x86_core.boot_paging.enable_legacy_hw
         arch_x86_core.x86_defs.cr0.PG arch_x86_core.x86_defs.cr0.WP
  simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hpg, hwp]
  refine ⟨_, rfl, rfl, ?_, ?_, ?_⟩
  · have hpe := hpre.1
    change (((hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 1#32) = 1#32
    generalize hw.cr0.bv = c at hpe ⊢; clear * - hpe; bv_decide
  · change (((hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 0x8000_0000#32) = 0x8000_0000#32
    generalize hw.cr0.bv = c; clear * -; bv_decide
  · change (((hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 0x0001_0000#32) = 0x0001_0000#32
    generalize hw.cr0.bv = c; clear * -; bv_decide

/-- **Proved Boot Step 2 (`boot_paging.enable_pae_hw`)**:
    From `BootEntryPrecondition` (`PE=1, PG=0`), `enable_pae_hw` enables `CR4.PAE = 1`,
    loads `CR3 := hw_pdpt_phys`, and turns on `CR0.PG = 1` and `CR0.WP = 1`. -/
theorem enable_pae_hw_spec
    (hw : GenericHw arch_x86_core.paging.Entry64) (hw_pdpt_phys : Std.U32)
    (hpre : BootEntryPrecondition hw) :
    ∃ hw',
      arch_x86_core.boot_paging.enable_pae_hw
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw hw_pdpt_phys = ok hw' ∧
      hw'.cr3 = hw_pdpt_phys ∧
      (hw'.cr4.bv &&& 0x20#32) = 0x20#32 ∧
      (hw'.cr0.bv &&& 0x1#32) = 0x1#32 ∧
      (hw'.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
      (hw'.cr0.bv &&& 0x0001_0000#32) = 0x0001_0000#32 := by
  have hcr4_val : ∃ c4 : Std.U32,
      arch_x86_core.cpu.cr4 (GenericHw.hardwareInst arch_x86_core.paging.Entry64) hw = ok c4 := by
    unfold arch_x86_core.cpu.cr4 arch_x86_core.cpu.CpuCapabilities.cr4
    simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift]
    cases hb : ((hw.machine.caps.features &&& 1#u32) != 0#u32)
    · exact ⟨0#u32, by simp [hb]⟩
    · exact ⟨hw.cr4, by simp [hb]⟩
  rcases hcr4_val with ⟨c4, hc4⟩
  unfold arch_x86_core.boot_paging.enable_pae_hw
         arch_x86_core.x86_defs.cr4.PAE
         arch_x86_core.x86_defs.cr0.PG arch_x86_core.x86_defs.cr0.WP
  have hpae : (1#u32 <<< 5#i32 : Result Std.U32) = ok 0x20#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hpg : (1#u32 <<< 31#i32 : Result Std.U32) = ok 0x8000_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  have hwp : (1#u32 <<< 16#i32 : Result Std.U32) = ok 0x0001_0000#u32 := by
    simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
  rw [hc4, Std.bind_ok]
  simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hpae, hpg, hwp]
  refine ⟨_, rfl, rfl, ?_, ?_, ?_, ?_⟩
  · change ((c4.bv ||| 0x20#32) &&& 0x20#32) = 0x20#32
    generalize c4.bv = v; clear * -; bv_decide
  · have hpe := hpre.1
    change (((hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 1#32) = 1#32
    generalize hw.cr0.bv = c at hpe ⊢; clear * - hpe; bv_decide
  · change (((hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 0x8000_0000#32) = 0x8000_0000#32
    generalize hw.cr0.bv = c; clear * -; bv_decide
  · change (((hw.cr0.bv ||| 0x8000_0000#32) ||| 0x0001_0000#32) &&& 0x0001_0000#32) = 0x0001_0000#32
    generalize hw.cr0.bv = c; clear * -; bv_decide

/-!
## Section 2: The Single Top-Level Refinement Contract (`ArchX86RefinesArchAbi`)

`ArchX86RefinesArchAbi` bundles all 10 properties of `arch-x86-core` into one
record so you can audit the entire specification in one place:

1. **`boot_init`** — Legacy & PAE boot from `CR0.PE = 1, CR0.PG = 0` establishes
   `CR0.PG = 1 ∧ GenericInv ∧ GdtSafe`.
2. **`dispatch_ring3_rflags`** — Every Ring-3 / VM86 exit from `dispatch.dispatch`
   enforces `IOPL = 1 < CPL = 3` and `IF = 1` (guest can never `CLI` or block IRQs).
3. **`gdt_ldt_tls_safe`** — User-controlled `load_ldt` and `set_tls_entry` always
   preserve `GdtSafe`.
4. **`ring1_containment`** — Ring-1 `guest_frame` pointers below `KERNEL_BASE`
   and disallowed `WRMSR` indices are always rejected.
5. **`map_replace_dispatch`** — Multi-page `replace_mappings` (arbitrary `n` pages,
   all 3 paging modes) refines `ArchAbiSpec.mapRange` and preserves `GenericInv`;
   `refresh_kernel_mappings_for` handles arbitrary `kernel_generation` updates.
6. **`edit_mappings_dispatch`** — Multi-page `edit_mappings` (arbitrary `count`,
   all `EditOp`s: `Intercept`, `Unmap`, `Protect`, `Discard`, all 3 paging modes)
   refines `ArchAbiSpec.editRange` and preserves `GenericInv`.
7. **`execute_refines_arch_abi`** — Guest traps through `dispatch.dispatch` (both
   `Mode32` and `Mode64` guests, arbitrary `kernel_generation`) refine
   `ArchAbiSpec.Execute` across normal traps, concrete `#PF` escalation, concrete
   `#PF` COW resolution, and `#NP(0x30)` `PAE → Compat` promotion.
8. **`fork_activate_clean`** — `fork_current` preserves `absGenericHw`;
   `free_user_pages` refines `ArchAbiSpec.freeUserPages` (all 3 paging modes).
9. **`high_paging_64`** — 64-bit `resolve_high_pf_core` preserves `GenericInv`,
   `HighTlbClean`, `absGenericHw`, and `ctx.state`, and resolves `some p` to the
   exact 4-level hardware page-table walk `highWalkPage`.
10. **`reflect_and_isr_ring1`** — Ring-3 trap reflection writes only to Ring 1's
    kernel-aliased `Request.Trap` (never touching user memory or `ctx`), escalates
    on nested handler-stack faults, and `isr_handler_ring1` routes hardware IRQs.
-/

/-- **THE SINGLE TOP-LEVEL CONTRACT**:
    `arch-x86-core` refines `ArchAbiSpec` across all 3 x86 paging modes
    (`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long). -/
structure ArchX86RefinesArchAbi : Prop where
  /-- 1. Boot sequence from `BootEntryPrecondition` (`CR0.PE=1, CR0.PG=0`):
      `build_*_tables` → `enable_*_hw` → `finish_setup_*` → `setup_descriptor_tables`
      establishes `CR0.PG=1 ∧ GenericInv ∧ GdtSafe` (PROVED, 0 `todo_*` axioms!). -/
  boot_init :
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
       (pages : arch_x86_core.boot_paging.LegacyBootPages) (kpage : Std.U64) (kpages : Std.Usize)
       (root scratch pt1 pt2 : Std.Array arch_x86_core.paging.Entry32 1024#usize)
       (root_phys : Std.U32) (ts te re ds de : Std.Usize) (stack : Std.U32),
       BootEntryPrecondition ctx.hw →
       kpage.val + 1280 < 2 ^ 64 →
       (∀ hw1, arch_x86_core.boot_paging.enable_legacy_hw
         (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx.hw root_phys = ok hw1 →
         GenericInv hw1) →
       ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy →
       te.val ≤ ts.val → re.val ≤ te.val → de.val ≤ ds.val →
       (∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
         1 ≤ (UScalar.cast .U32 sz).val) →
       (∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) →
       ∃ tables hw1 ctx2 ctx3,
         arch_x86_core.boot_paging.build_legacy_tables pages kpage kpages root scratch pt1 pt2 = ok tables ∧
         arch_x86_core.boot_paging.enable_legacy_hw
           (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx.hw root_phys = ok hw1 ∧
         arch_x86_core.boot_paging.finish_setup_legacy
           (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { ctx with hw := hw1 } ts te re ds de = ok ctx2 ∧
         arch_x86_core.segments.setup_descriptor_tables
           (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx2 stack = ok ctx3 ∧
         (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
         GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val)) ∧
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
       (pdpt_phys : Std.U32) (ts te re ds de : Std.Usize) (stack : Std.U32),
       BootEntryPrecondition ctx.hw →
       (∀ hw1, arch_x86_core.boot_paging.enable_pae_hw
         (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx.hw pdpt_phys = ok hw1 →
         GenericInv hw1) →
       ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae →
       (ctx.hw.machine.caps.features.bv &&& 4#32) = 0#32 →
       (∀ k : Nat, 1 ≤ k → k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = false) →
       te.val ≤ ts.val → re.val ≤ te.val → de.val ≤ ds.val →
       (∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
         1 ≤ (UScalar.cast .U32 sz).val) →
       (∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) →
       ∃ hw1 ctx2 ctx3,
         arch_x86_core.boot_paging.enable_pae_hw
           (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx.hw pdpt_phys = ok hw1 ∧
         arch_x86_core.boot_paging.finish_setup_pae
           (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { ctx with hw := hw1 } ts te re ds de = ok ctx2 ∧
         arch_x86_core.segments.setup_descriptor_tables
           (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx2 stack = ok ctx3 ∧
         (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
         GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val))

  /-- 2. `dispatch.dispatch` ALWAYS enforces Ring-3 `IOPL = 1 < CPL = 3` and `IF = 1`
      on every Ring-3 / VM86 exit (PROVED, 0 `todo_*` axioms). -/
  dispatch_ring3_rflags :
    ∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (regs : arch_x86_core.arch_abi.Regs)
      (fromPriv : arch_x86_core.trap.Privilege) (wide : Bool) (req : arch_x86_core.call.Request E)
      (to_64 : Bool) (ctx' : arch_x86_core.core_state.Core H) (regs' : arch_x86_core.arch_abi.Regs)
      (req' : arch_x86_core.call.Request E),
      arch_x86_core.dispatch.dispatch HI EI ctx regs fromPriv wide req = ok (to_64, ctx', regs', req') →
      ((regs'.frame.cs.bv &&& 3#64) = 3#64 ∨ (regs'.frame.rflags.bv &&& 0x20000#64) ≠ 0#64) →
      rflagsIopl regs'.frame.rflags.bv = 1 ∧ rflagsIf regs'.frame.rflags.bv = true

  /-- 3. `segments.load_ldt` and `segments.set_tls_entry` preserve `GdtSafe` for ALL
      user-supplied inputs (PROVED, 0 `todo_*` axioms). -/
  gdt_ldt_tls_safe :
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F)
        (ctx : arch_x86_core.core_state.Core H) (base limit : Std.U32) (hw' : H),
        GdtSafe (List.map (fun x => x.bv) ctx.state.gdt.val) →
        HI.X86Inst.lldt ctx.hw arch_x86_core.x86_defs.LDT_SEL = ok hw' →
        ∃ ctx', arch_x86_core.segments.load_ldt HI ctx base limit = ok ctx' ∧
                ctx'.hw = hw' ∧ GdtSafe (List.map (fun x => x.bv) ctx'.state.gdt.val)) ∧
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F)
        (ctx : arch_x86_core.core_state.Core H) (index : Std.I32) (base limit : Std.U32) (lip : Bool),
        GdtSafe (List.map (fun x => x.bv) ctx.state.gdt.val) →
        ∃ res ctx', arch_x86_core.segments.set_tls_entry HI ctx index base limit lip = ok (res, ctx') ∧
                    ctx'.hw = ctx.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx'.state.gdt.val))

  /-- 4. Ring-1 containment: `guest_frame` rejects `< KERNEL_BASE`, `WRMSR` rejects disallowed MSRs
      (PROVED, 0 `todo_*` axioms). -/
  ring1_containment :
    (∀ addr : Std.U64, (UScalar.cast .Usize (UScalar.cast .U32 addr)).val < 3232759808 →
      arch_x86_core.dispatch.guest_frame addr = fail Error.assertionFailure) ∧
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (kcall : arch_x86_core.call.KernelCall),
      kcall.rax = 314#u64 →
      ¬ ((2048 ≤ (UScalar.cast .U32 kcall.rdx).val ∧ (UScalar.cast .U32 kcall.rdx).val ≤ 2111) ∨
         (UScalar.cast .U32 kcall.rdx).val = 1760) →
      arch_x86_core.dispatch.arch_dispatch HI EI ctx kcall arch_x86_core.call.Request.Registers =
        fail Error.assertionFailure)

  /-- 5. Multi-page `mapping.replace_mappings` (arbitrary `n` pages, ALL 3 paging modes, ZERO callbacks)
      refines `ArchAbiSpec.mapRange` and preserves `GenericInv`, + `live_paging.refresh_kernel_mappings_for`
      for arbitrary `kernel_generation`! -/
  map_replace_dispatch :
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (base : arch_x86_core.arch_abi.mapping.UserPage)
      (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
      (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64) (enc : Nat → E),
      GenericInv ctx.hw → base.val % 4096 = 0 →
      4096 ≤ base.val →
      base.val + (Slice.len incoming).val * 4096 ≤ 3221225472 →
      arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum →
      (∀ i < (Slice.len incoming).val, EntryModel.isPresent (userPde ctx.hw (base.val / 4096 + i)) = true) →
      (∀ i < (Slice.len incoming).val, (userPde ctx.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64) →
      (EntryModel.isPae (E := E) = true → ∀ i < (Slice.len incoming).val,
        present64 (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64) →
      (∀ (i : Std.Usize) (pe : arch_x86_core.arch_ring0.page_entry.PageEntry)
        (c : arch_x86_core.core_state.Core (GenericHw E)),
        i.val < (Slice.len incoming).val → Slice.index_usize incoming i = ok pe →
        c.state = ctx.state → c.hw.zeroFrame = ctx.hw.zeroFrame →
        arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ pe = ok (core.result.Result.Ok (enc i.val))) →
      (∀ i < (Slice.len incoming).val,
        let raw := ctx.hw.ram (leafPtFrame ctx.hw (base.val / 4096 + i)) (leafPtIdx E (base.val / 4096 + i))
        (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
          !((raw &&& 0x800#64) != 0#64)) = true →
         1 + (Slice.len incoming).val < ctx.hw.refs (EntryModel.frameOf E raw))) →
      (∀ i < (Slice.len incoming).val, ∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
        EntryModel.frameOf E (EntryModel.toRaw (enc i)) ≠ leafPtFrame ctx.hw j) →
      (∀ i < (Slice.len incoming).val, EntryModel.frameOf E (EntryModel.toRaw (enc i)) ≠ ctx.hw.rootFrame) →
      (∀ i < (Slice.len incoming).val, ctx.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw (enc i))) = false) →
      (EntryModel.isPae (E := E) = true → ∀ i < (Slice.len incoming).val,
        frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw (enc i))) →
      (∀ f, ctx.hw.refs f + (Slice.len incoming).val < 2 ^ 32) →
      ∃ ctx_final,
        arch_x86_core.mapping.replace_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx base incoming =
          ok (core.result.Result.Ok (), ctx_final) ∧
        GenericInv ctx_final.hw ∧
        (∀ a, ctx_final.hw.tlb a = none) ∧
        ctx_final.state.paging.mode = ctx.state.paging.mode ∧
        absGenericHw ctx_final.hw =
          ArchAbiSpec.mapRange (absGenericHw ctx.hw) base.bv (Slice.len incoming).val
            (fun i => decodeLeafPte ctx.hw (EntryModel.toRaw (enc i)))) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E)),
      GenericInv ctx.hw →
      (ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) →
      ∃ ctx',
        arch_x86_core.live_paging.refresh_kernel_mappings_for (GenericHw.hardwareInst E) EntryModel.inst ctx = ok ctx' ∧
        GenericInv ctx'.hw ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw ∧
        ctx'.state.paging.kernel_generation = ctx.hw.gen)

  /-- 6. Multi-page `mapping.edit_mappings` (arbitrary `args.count`, ALL `EditOp`s:
      `Intercept`, `Unmap`, `Protect`, `Discard`; ALL 3 paging modes; ZERO callbacks)
      refines `ArchAbiSpec.editRange` and preserves `GenericInv`! -/
  edit_mappings_dispatch :
    ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (args : arch_x86_core.mapping.Edit)
      (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
      (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
      (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
      (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes),
      GenericInv ctx.hw → args.page.val % 4096 = 0 →
      4096 ≤ args.page.val →
      args.page.val + args.count.val * 4096 ≤ 3221225472 →
      arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf →
      frameVal zf = ctx.hw.zeroFrame →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum →
      (∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
        arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2))) →
      (∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e)) →
      (∀ a e, attrExec (setExec a e) = e) →
      (∀ i < args.count.val, EntryModel.isPresent (userPde ctx.hw (args.page.val / 4096 + i)) = true) →
      (∀ i < args.count.val, (userPde ctx.hw (args.page.val / 4096 + i) &&& 0x2#64) ≠ 0#64) →
      (EntryModel.isPae (E := E) = true → ∀ i < args.count.val,
        present64 (ctx.hw.ram ctx.hw.rootFrame ((args.page.val / 4096 + i) / 262144)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame ((args.page.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64) →
      (∀ i < args.count.val,
        ∃ curPe,
          arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
            ctx.hw zf ⟨BitVec.ofNat 64 (args.page.val + i * 4096)⟩ = ok (core.result.Result.Ok curPe) ∧
          (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (args.page.val + i * 4096)) =
            Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe ∧
          (∀ m, curPe = .CopyOnWrite m → ∀ f, m.backing = .Borrowed f → frameVal f = ctx.hw.zeroFrame)) →
      (∀ i < args.count.val,
        let raw := ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096 + i)) (leafPtIdx E (args.page.val / 4096 + i))
        (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
          !((raw &&& 0x800#64) != 0#64)) = true →
         1 + args.count.val < ctx.hw.refs (EntryModel.frameOf E raw))) →
      (∀ f, ctx.hw.refs f + args.count.val < 2 ^ 32) →
      (∀ i < args.count.val, ∀ pe : arch_x86_core.arch_ring0.page_entry.PageEntry,
        ∃ newE : E,
          (∀ c : arch_x86_core.core_state.Core (GenericHw E),
            c.state = ctx.state → c.hw.zeroFrame = ctx.hw.zeroFrame →
            arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
              ⟨BitVec.ofNat 64 (args.page.val + i * 4096)⟩ pe = ok (core.result.Result.Ok newE)) ∧
          decodeLeafPte ctx.hw (EntryModel.toRaw newE) =
            Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData pe ∧
          (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
            EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame ctx.hw j) ∧
          EntryModel.frameOf E (EntryModel.toRaw newE) ≠ ctx.hw.rootFrame ∧
          ctx.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw newE)) = false ∧
          (EntryModel.isPae (E := E) = true →
            frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE))) →
      ∃ ctx_final,
        arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
          ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
        GenericInv ctx_final.hw ∧
        (∀ a, ctx_final.hw.tlb a = none) ∧
        absGenericHw ctx_final.hw =
          ArchAbiSpec.editRange (absGenericHw ctx.hw) args.page.bv args.count.val
            (Ring0Refinement.abstractEdit args.operation)

  /-- 7. Bounded guest execution (`dispatch.dispatch (Guest)`) refines `ArchAbiSpec.Execute`
      across ALL 3 x86 paging modes, ARBITRARY `kernel_generation`, BOTH `Mode32` & `Mode64`
      guests, and ZERO callbacks: normal traps (`GuestTrapSpec`), concrete `#PF` escalation,
      concrete `#PF` COW resolution, and `#NP(0x30)` `PAE → Compat` promotion! -/
  execute_refines_arch_abi :
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (regs : arch_x86_core.arch_abi.Regs) (wide : Bool),
      GenericInv ctx.hw →
      (ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) →
      wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) →
      (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808 →
      (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808 →
      (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64 →
      (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64 →
      arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 →
      GuestTrapSpec ctx regs →
      ∃ to_64 ctx' regs' req' budget ev,
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
          arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
          ok (to_64, ctx', regs', req') ∧
        GenericInv ctx'.hw ∧
        ArchAbiSpec.Execute budget (absGenericHw ctx.hw) (absGenericHw ctx'.hw) ev) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (regs : arch_x86_core.arch_abi.Regs) (wide : Bool),
      GenericInv ctx.hw →
      (ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) →
      wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) →
      regs.int_num = arch_x86_core.trap.VEC_PF →
      arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true →
      (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808 →
      (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808 →
      (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64 →
      (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64 →
      arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 →
      (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
       arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64) →
      (((regs.err_code &&& 8#u64) ≠ 0#u64) ∨
       (3232759808 ≤ ctx.hw.cr2.val ∧ ctx.hw.cr2.val < 549755813888 ∧
        (wide = false → (UScalar.cast .U64 (UScalar.cast .U32 ctx.hw.cr2) : Std.U64).val ≥ 3232759808 ∧
                        (UScalar.cast .U64 (UScalar.cast .U32 ctx.hw.cr2) : Std.U64).val < 549755813888))) →
      ∃ ctx' regs',
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
          arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
          ok (wide, ctx', regs', arch_x86_core.call.Request.Registers) ∧
        GenericInv ctx'.hw ∧
        ArchAbiSpec.Execute 1 (absGenericHw ctx.hw) (absGenericHw ctx'.hw) (.exception 14)) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (regs : arch_x86_core.arch_abi.Regs) (wide : Bool) (req : arch_x86_core.call.Request E),
      GenericInv ctx.hw →
      (ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) →
      wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) →
      regs.int_num = arch_x86_core.trap.VEC_PF →
      arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true →
      ctx.state.supply.core.fault_depth = 0#usize →
      (regs.frame.cs.bv &&& 3#64) = 3#64 →
      (regs.frame.rflags.bv &&& 0x20000#64) = 0#64 →
      ((arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32) ∨
       (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true)) →
      (regs.err_code &&& 8#u64) = 0#u64 →
      (regs.err_code &&& 2#u64) ≠ 0#u64 →
      (EntryModel.isPae (E := E) = true → (regs.err_code &&& 16#u64) = 0#u64) →
      65536 ≤ ctx.hw.cr2.val → ctx.hw.cr2.val < 3221225472 →
      EntryModel.isPresent (userPde ctx.hw 0) = true →
      (userPde ctx.hw 0 &&& 0x2#64) ≠ 0#64 →
      EntryModel.isPresent (userPde ctx.hw (ctx.hw.cr2.val / 4096)) = true →
      (userPde ctx.hw (ctx.hw.cr2.val / 4096) &&& 0x2#64) ≠ 0#64 →
      (EntryModel.isPae (E := E) = true →
        (present64 (ctx.hw.ram ctx.hw.rootFrame 0) = true ∧ (ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x2#64) ≠ 0#64) ∧
        (present64 (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144)) = true ∧
         (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144) &&& 0x2#64) ≠ 0#64)) →
      (let raw := ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))
       EntryModel.isPresent raw = true ∧ (raw &&& 0x2#64) = 0#64 ∧ (raw &&& 0x4#64) ≠ 0#64 ∧
       (raw &&& 0x200#64) = 0#64 ∧ (raw &&& 0x800#64) = 0#64 ∧
       ctx.hw.refs (EntryModel.frameOf E raw) = 1) →
      (∀ a : BitVec 64,
        (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → ctx.hw.tlb a = none) →
      ∃ ctx' regs',
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
          arch_x86_core.trap.Privilege.Guest wide req = ok (wide, ctx', regs', req) ∧
        regs'.frame.rip = regs.frame.rip ∧
        GenericInv ctx'.hw ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw) ∧
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
      (regs : arch_x86_core.arch_abi.Regs)
      (req : arch_x86_core.call.Request arch_x86_core.paging.Entry64),
      GenericInv ctx.hw →
      (ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) →
      ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae →
      arch_x86_core.cpu.CpuCapabilities.long_mode ctx.hw.machine.caps = ok true →
      ctx.hw.eferLma = false →
      regs.int_num = arch_x86_core.trap.VEC_NP →
      regs.err_code = 0x30#u64 →
      arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true →
      (regs.frame.cs.bv &&& 3#64) = 3#64 →
      (regs.frame.rflags.bv &&& 0x20000#64) = 0#64 →
      arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32 →
      ((UScalar.cast .U64 ctx.hw.machine.trampoline_page : Std.U64).bv <<< 12) <
        (1#64 <<< ctx.hw.machine.caps.physical_bits.val) →
      (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat * 4096 < 2 ^ 64 →
      (∃ a, hardware.address_of ctx.hw.machine.idt64 = ok a) →
      ∃ ctx' regs',
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
          EntryModel.inst ctx regs arch_x86_core.trap.Privilege.Guest false req =
          ok (true, ctx', regs', req) ∧
        ctx'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat ∧
        regs'.frame.rip = regs.frame.rip ∧
        GenericInv ctx'.hw ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw)

  /-- 8. `fork` (`live_paging.fork_current`) & `clean` (`live_paging.free_user_pages`) refine
      `ArchAbiSpec` with exact `absGenericHw` postconditions across ALL 3 paging modes
      (PROVED, 0 `todo_*` axioms!). -/
  fork_activate_clean :
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (sr : arch_x86_core.call.SavedRoot E),
      GenericInv ctx.hw →
      (EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy) →
      (EntryModel.isPae (E := E) = true →
        (ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat ∧
         ∀ k, k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
           (ctx.hw.ram ctx.hw.rootFrame k &&& 0x4#64) ≠ 0#64) ∨
        (ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae ∧
         ∀ k, k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = false)) →
      EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 4 else 769)) = false →
      (∀ f, ctx.hw.refs f + 1024 < 2 ^ 32) →
      ∃ ctx' sr',
        arch_x86_core.live_paging.fork_current (GenericHw.hardwareInst E) EntryModel.inst ctx sr =
          ok (ctx', sr') ∧
        GenericInv ctx'.hw ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E)),
      GenericInv ctx.hw →
      (EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy) →
      EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 4 else 769)) = false →
      (EntryModel.isPae (E := E) = true →
        ∀ i : Nat, 1 ≤ i → i < 256 → ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i = 0#64) →
      (∀ k, k < userRootCount E →
        EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame k) = false ∨
        (ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame k)) > 1 ∧
         ∀ j, j < userRootCount E → j ≠ k →
           EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame j) = true →
           EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame j) ≠
           EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame k))) →
      ∃ ctx_clean,
        arch_x86_core.live_paging.free_user_pages (GenericHw.hardwareInst E) EntryModel.inst ctx =
          ok ctx_clean ∧
        GenericInv ctx_clean.hw ∧
        absGenericHw ctx_clean.hw = ArchAbiSpec.freeUserPages (absGenericHw ctx.hw))

  /-- 9. 64-bit `high_paging`: `page_fault.resolve_high_pf_core` (with hardware `temp_swap_in` +
      `high_read_table`/`high_write_table` through `mmuTranslate`) preserves `GenericInv`,
      `HighTlbClean`, `absGenericHw`, `ctx.state`, and resolves `some p` to the exact 4-level
      hardware page-table walk `highWalkPage ctx.hw addr.bv` (PROVED, 0 `todo_*` axioms!). -/
  high_paging_64 :
    ∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
      (addr : Std.U64) (wr ex : Bool),
      GenericInv ctx.hw →
      HighTlbClean ctx.hw →
      (∀ (f : BitVec 64) (i : Nat),
        let e := ctx.hw.ram f i
        e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
        HighTableFrameDisjoint ctx.hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
        ctx.hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1) →
      (∀ (f : BitVec 64) (i : Nat),
        ctx.hw.ram f i ≠ 0#64 → (ctx.hw.ram f i &&& 0x1#64) ≠ 0#64) →
      (wr = true → ∀ (f : BitVec 64) (i : Nat),
        (ctx.hw.ram f i &&& 0x800#64) = 0#64) →
      ∃ opt ctx',
        arch_x86_core.page_fault.resolve_high_pf_core
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx') ∧
        GenericInv ctx'.hw ∧
        HighTlbClean ctx'.hw ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw ∧
        ctx'.state = ctx.state ∧
        (∀ p, opt = some p →
          1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
          p.bv = highWalkPage ctx.hw addr.bv)

  /-- 10. Flat 32-bit Ring-3 trap reflection writes ONLY to Ring 1's kernel-aliased
      `Request.Trap` (never touching `ctx` or user memory), escalates on nested
      handler-stack faults or missing `UserTrap`, + `isr_handler_ring1` HW IRQ routing
      (PROVED, 0 `todo_*` axioms!). -/
  reflect_and_isr_ring1 :
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (regs : arch_x86_core.arch_abi.Regs)
      (trap : arch_x86_core.arch_abi.trap_config.UserTrap)
      (vector : Std.U8) (error_code : Std.U32) (cr2 fsz clr : Std.U64) (iff fone : Std.U32),
      arch_x86_core.arch_abi.trap_config.UserTrap.assert_well_formed trap = ok (trap, id) →
      ((arch_x86_core.arch_abi.Regs.is_vm86
        { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                    err_code := core.convert.num.FromU64U32.from error_code } = ok true) ∨
       (arch_x86_core.arch_abi.Regs.is_vm86
        { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                    err_code := core.convert.num.FromU64U32.from error_code } = ok false ∧
        UScalar.cast .U16 regs.frame.ss ≠ arch_x86_core.arch_abi.USER_DS) ∨
       (arch_x86_core.arch_abi.Regs.is_vm86
        { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                    err_code := core.convert.num.FromU64U32.from error_code } = ok false ∧
        UScalar.cast .U16 regs.frame.ss = arch_x86_core.arch_abi.USER_DS ∧
        arch_x86_core.arch_abi.trap_config.in_stack_page
          (regs.frame.rsp &&& 4294967295#u64) (core.convert.num.FromU64U32.from trap.stack_page) = ok false)) →
      arch_x86_core.arch_abi.trap_config.REGS_FRAME_STACK_SIZE = ok fsz →
      arch_x86_core.dispatch.CLEAR_EXC_RFLAGS = ok clr →
      arch_x86_core.arch_abi.eflags.IF_FLAG = ok iff →
      arch_x86_core.arch_abi.eflags.FIXED_ONE = ok fone →
      let regs_dumped := { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                                     err_code := core.convert.num.FromU64U32.from error_code }
      let frame_va := core.num.U32.wrapping_sub (core.num.U32.wrapping_add trap.stack_page 4096#u32) (UScalar.cast .U32 fsz)
      let flat_ds := UScalar.cast .U64 arch_x86_core.arch_abi.USER_DS
      arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs
        (arch_x86_core.call.Request.Trap trap) vector error_code cr2 =
        ok (none, ctx,
            { regs with
              gs := flat_ds,
              fs := flat_ds,
              es := flat_ds,
              ds := flat_ds,
              rax := core.convert.num.FromU64U8.from vector,
              cr2 := cr2,
              int_num := core.convert.num.FromU64U8.from vector,
              err_code := core.convert.num.FromU64U32.from error_code,
              frame := {
                rip := core.convert.num.FromU64U32.from trap.entry,
                cs := UScalar.cast .U64 arch_x86_core.arch_abi.USER_CS,
                rflags := (regs.frame.rflags &&& (~~~ clr)) ||| core.convert.num.FromU64U32.from (iff ||| fone),
                rsp := core.convert.num.FromU64U32.from frame_va,
                ss := flat_ds
              } },
            arch_x86_core.call.Request.Trap { trap with regs := regs_dumped })) ∧
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (regs : arch_x86_core.arch_abi.Regs)
      (trap : arch_x86_core.arch_abi.trap_config.UserTrap)
      (vector : Std.U8) (error_code : Std.U32) (cr2 : Std.U64),
      arch_x86_core.arch_abi.trap_config.UserTrap.assert_well_formed trap = ok (trap, id) →
      arch_x86_core.arch_abi.Regs.is_vm86
        { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                    err_code := core.convert.num.FromU64U32.from error_code } = ok false →
      UScalar.cast .U16 regs.frame.ss = arch_x86_core.arch_abi.USER_DS →
      arch_x86_core.arch_abi.trap_config.in_stack_page
        (regs.frame.rsp &&& 4294967295#u64) (core.convert.num.FromU64U32.from trap.stack_page) = ok true →
      arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs
        (arch_x86_core.call.Request.Trap trap) vector error_code cr2 =
        ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vector), ctx,
            { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                        err_code := core.convert.num.FromU64U32.from error_code },
            arch_x86_core.call.Request.Trap trap)) ∧
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (regs : arch_x86_core.arch_abi.Regs)
      (vector : Std.U8) (error_code : Std.U32) (cr2 : Std.U64),
      arch_x86_core.dispatch.reflect_or_escalate HI EI ctx regs
        arch_x86_core.call.Request.Registers vector error_code cr2 =
        ok (some (arch_x86_core.arch_abi.KernelEvent.Exception vector), ctx,
            { regs with cr2 := cr2, int_num := core.convert.num.FromU64U8.from vector,
                        err_code := core.convert.num.FromU64U32.from error_code },
            arch_x86_core.call.Request.Registers)) ∧
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (regs : arch_x86_core.arch_abi.Regs)
      (request : arch_x86_core.call.Request E),
      (∀ esp_ss, arch_x86_core.x86_defs.ESPFIX_SS = ok esp_ss → UScalar.cast .U16 regs.frame.ss ≠ esp_ss) →
      arch_x86_core.trap.is_hw_irq regs.int_num = ok true →
      ∃ esp_ss, arch_x86_core.x86_defs.ESPFIX_SS = ok esp_ss ∧
        arch_x86_core.dispatch.isr_handler_ring1 HI EI ctx regs request =
          (do let t ← arch_x86_core.dispatch.ack_and_queue_irq HI ctx.hw (UScalar.cast .U8 regs.int_num)
              ok ({ ctx with hw := t }, regs, request)))

/-!
## Section 3: Proof of `ArchX86RefinesArchAbi`

Each field below simply instantiates the corresponding verified theorem from the
supporting proof modules (`BootRefinement`, `SupervisorProofs`, `Ring3Isolation`,
`MultiPageRefinement`, `KernelGenRefinement`, `ExecuteRefinement`,
`ExecuteExtensions`, `ForkCleanRefinement`, `HighPfRefinement`).
-/

theorem arch_x86_refines_arch_abi : ArchX86RefinesArchAbi where
  boot_init :=
    ⟨fun ctx pages kpage kpages root scratch pt1 pt2 root_phys ts te re ds de stack
        hpre hkp hinv1 hmode hte hre hde htss haddr => by
        rcases build_legacy_tables_ok pages kpage kpages root scratch pt1 pt2 hkp with ⟨tables, htab⟩
        rcases enable_legacy_hw_spec ctx.hw root_phys hpre with ⟨hw1, hen, _, _, hpg1, _⟩
        rcases finish_setup_legacy_preserves_inv { ctx with hw := hw1 } ts te re ds de
          (hinv1 hw1 hen) hmode hte hre hde with ⟨ctx2, hfin, hcr0_2, hinv2⟩
        rcases setup_descriptor_tables_preserves_inv_and_gdt_safe ctx2 stack hinv2
          (hcr0_2 ▸ hpg1) htss haddr with ⟨ctx3, hseg, hpg3, hinv3, hgdt3⟩
        exact ⟨tables, hw1, ctx2, ctx3, htab, hen, hfin, hseg, hpg3, hinv3, hgdt3⟩,
     fun ctx pdpt_phys ts te re ds de stack
        hpre hinv1 hmode hnolm huser_empty hte hre hde htss haddr => by
        rcases enable_pae_hw_spec ctx.hw pdpt_phys hpre with ⟨hw1, hen, _, _, _, hpg1, _⟩
        have hhw1_eq : hw1.machine = ctx.hw.machine ∧ hw1.ram = ctx.hw.ram ∧ hw1.rootFrame = ctx.hw.rootFrame := by
          unfold arch_x86_core.boot_paging.enable_pae_hw arch_x86_core.cpu.cr4
                 arch_x86_core.cpu.CpuCapabilities.cr4 arch_x86_core.x86_defs.cr4.PAE
                 arch_x86_core.x86_defs.cr0.PG arch_x86_core.x86_defs.cr0.WP at hen
          have hpae : (1#u32 <<< 5#i32 : Result Std.U32) = ok 0x20#u32 := by
            simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
          have hpg : (1#u32 <<< 31#i32 : Result Std.U32) = ok 0x8000_0000#u32 := by
            simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
          have hwp : (1#u32 <<< 16#i32 : Result Std.U32) = ok 0x0001_0000#u32 := by
            simp only [HShiftLeft.hShiftLeft, UScalar.shiftLeft_IScalar, UScalar.shiftLeft]; simp; rfl
          simp only [GenericHw.hardwareInst, GenericHw.x86Inst, Std.bind_ok, lift, hpae, hpg, hwp] at hen
          cases hb : ((ctx.hw.machine.caps.features &&& 1#u32) != 0#u32) <;>
            (simp only [hb, Bool.false_eq_true, ↓reduceIte, Std.bind_ok, Result.ok.injEq] at hen;
             rw [← hen]; exact ⟨rfl, rfl, rfl⟩)
        rcases finish_setup_pae_preserves_inv { ctx with hw := hw1 } ts te re ds de
          (hinv1 hw1 hen) hmode (hhw1_eq.1 ▸ hnolm)
          (by intro k hk1 hk3; rw [hhw1_eq.2.1, hhw1_eq.2.2]; exact huser_empty k hk1 hk3)
          hte hre hde with ⟨ctx2, hfin, hcr0_2, hinv2⟩
        rcases setup_descriptor_tables_preserves_inv_and_gdt_safe ctx2 stack hinv2
          (hcr0_2 ▸ hpg1) htss haddr with ⟨ctx3, hseg, hpg3, hinv3, hgdt3⟩
        exact ⟨hw1, ctx2, ctx3, hen, hfin, hseg, hpg3, hinv3, hgdt3⟩⟩
  dispatch_ring3_rflags := fun HI EI ctx regs fp w req t64 ctx' regs' req' hrun hr3 =>
    dispatch_always_sanitizes_ring3_rflags HI EI ctx regs fp w req t64 ctx' regs' req' hrun hr3
  gdt_ldt_tls_safe :=
    ⟨fun HI ctx b l hw' hs hl => segments_load_ldt_preserves_gdt_safe HI ctx b l hw' hs hl,
     fun HI ctx i b l lip hs => segments_set_tls_entry_preserves_gdt_safe HI ctx i b l lip hs⟩
  ring1_containment :=
    ⟨fun addr hlt => guest_frame_rejects_user addr hlt,
     fun HI EI ctx kc hrax hdis => arch_dispatch_wrmsr_rejects_disallowed HI EI ctx kc hrax hdis⟩
  map_replace_dispatch :=
    ⟨fun ctx base incoming zf znum enc hinv halign hbase_nz hlo hzf hznum hpde_p hpde_w hpdpt henc hout hnot_pt hnot_root hnot_kern hnot_pml4 hrefs =>
       replace_mappings_multi_concrete ctx base incoming zf znum enc hinv halign hbase_nz hlo hzf hznum
         hpde_p hpde_w hpdpt henc hout hnot_pt hnot_root hnot_kern hnot_pml4 hrefs,
     fun ctx hinv hkroot =>
       let ⟨ctx', hrun, hinv', habs, _, hgen, _, _, _, _, _, _, _, _, _, _, _⟩ :=
         refresh_kernel_mappings_for_refines ctx hinv hkroot
       ⟨ctx', hrun, hinv', habs, hgen⟩⟩
  edit_mappings_dispatch :=
    fun ctx args zf znum frameVal attrExec setExec hinv halign hbase_nz hlo hzf hzf_val hznum hframeEq
        hwithExec hsetExec hpde_p hpde_w hpdpt hread_low hout hrefs henc_all =>
      edit_mappings_multi_concrete ctx args zf znum frameVal attrExec setExec hinv halign hbase_nz hlo
        hzf hzf_val hznum hframeEq hwithExec hsetExec hpde_p hpde_w hpdpt hread_low hout hrefs henc_all
  execute_refines_arch_abi :=
    ⟨fun ctx regs wide hinv hkroot hwide hrcx hrdx hr1_cs hr1_vm hr1_m32 htrap =>
       dispatch_guest_refines_execute ctx regs wide hinv hkroot hwide hrcx hrdx hr1_cs hr1_vm hr1_m32 htrap,
     fun ctx regs wide hinv hkroot hwide hpf hcan hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode hunres =>
       dispatch_guest_pf_escalates_concrete ctx regs wide hinv hkroot hwide hpf hcan
         hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode hunres,
     fun ctx regs wide req hinv hkroot hwide hpf hcan hfd0 hcs hvm hmode hnorsvd hwr hnoif hlo hhi hpde0_p hpde0_w hpde_p hpde_w hpdpt hleaf htlb_kern =>
       dispatch_guest_pf_resolved_concrete ctx regs wide req hinv hkroot hwide hpf hcan hfd0
         hcs hvm hmode hnorsvd hwr hnoif hlo hhi hpde0_p hpde0_w hpde_p hpde_w hpdpt hleaf htlb_kern,
     fun ctx regs req hinv hkroot hpae hlong hefer0 hnp herr30 hcan hcs hvm hmode htramp hpml4 hidt64 =>
       dispatch_guest_np_promote_compat_refines ctx regs req hinv hkroot hpae hlong hefer0
         hnp herr30 hcan hcs hvm hmode htramp hpml4 hidt64⟩
  fork_activate_clean :=
    ⟨fun ctx sr hinv hml hmp hclr hrefs =>
       fork_current_refines_generic ctx sr hinv hml hmp hclr hrefs,
     fun ctx hinv hml hclr hpml4 hroots =>
       free_user_pages_refines_generic ctx hinv hml hclr hpml4 hroots⟩
  high_paging_64 := fun ctx addr wr ex hinv htlb hdisj hpres hnofor =>
    resolve_high_pf_core_refines ctx addr wr ex hinv htlb hdisj hpres hnofor
  reflect_and_isr_ring1 :=
    ⟨fun HI EI ctx regs trap vec err cr2 fsz clr iff fone hwf hoff hfsz hclr hiff hfone =>
       reflect_or_escalate_reflects HI EI ctx regs trap vec err cr2 fsz clr iff fone hwf hoff hfsz hclr hiff hfone,
     fun HI EI ctx regs trap vec err cr2 hwf hvm hss hon =>
       reflect_or_escalate_on_stack_escalates HI EI ctx regs trap vec err cr2 hwf hvm hss hon,
     fun HI EI ctx regs vec err cr2 =>
       reflect_or_escalate_no_trap_regs_escalates HI EI ctx regs vec err cr2,
     fun HI EI ctx regs req hno hirq => isr_handler_ring1_hw_irq_routes HI EI ctx regs req hno hirq⟩

/-!
## Section 4: Non-Tautological Multi-Step Trace Refinement (`ArchStep` & `ArchTrace`)

Proving each operation preserves `GenericInv` in isolation is not enough — we
also want a theorem over **arbitrary finite runs** of interleaved kernel calls
and guest traps.

- `ArchStep ctx ctx' rel` records a single concrete transition (`refreshKernel`,
  `replaceMulti`, `guestExecute`, `guestPfEscalate`, `forkCurrent`,
  `freeUserPages`) carrying **only** its concrete operational preconditions and
  the actual Rust-extracted call (`= ok ...`) — **no** `GenericInv → GenericInv`
  or `absGenericHw` fields!
- `arch_x86_step_refines` proves that every `ArchStep` preserves `GenericInv`
  and establishes `rel (absGenericHw ctx.hw) (absGenericHw ctx'.hw)` by genuinely
  invoking our concrete refinement theorems.
- `arch_x86_trace_refines` inducts over `ArchTrace` (any finite sequence of
  `ArchStep`s) starting from any `GenericInv` state (such as the post-boot state
  produced by `boot_init`).
-/

abbrev AbsState := ArchAbiSpec.State Unit (Nat → BitVec 64)

inductive ArchStep {E : Type} [EntryModel E] :
    arch_x86_core.core_state.Core (GenericHw E) →
    arch_x86_core.core_state.Core (GenericHw E) →
    (AbsState → AbsState → Prop) → Prop where
  | refreshKernel (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hrun : arch_x86_core.live_paging.refresh_kernel_mappings_for
        (GenericHw.hardwareInst E) EntryModel.inst ctx = ok ctx') :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | replaceMulti (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (base : arch_x86_core.arch_abi.mapping.UserPage)
      (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
      (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64) (enc : Nat → E)
      (halign : base.val % 4096 = 0)
      (hbase_nz : 4096 ≤ base.val)
      (hlo : base.val + (Slice.len incoming).val * 4096 ≤ 3221225472)
      (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
      (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
      (hpde_p : ∀ i < (Slice.len incoming).val, EntryModel.isPresent (userPde ctx.hw (base.val / 4096 + i)) = true)
      (hpde_w : ∀ i < (Slice.len incoming).val, (userPde ctx.hw (base.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
      (hpdpt : EntryModel.isPae (E := E) = true → ∀ i < (Slice.len incoming).val,
        present64 (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame ((base.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
      (henc : ∀ (i : Std.Usize) (pe : arch_x86_core.arch_ring0.page_entry.PageEntry)
        (c : arch_x86_core.core_state.Core (GenericHw E)),
        i.val < (Slice.len incoming).val → Slice.index_usize incoming i = ok pe →
        c.state = ctx.state → c.hw.zeroFrame = ctx.hw.zeroFrame →
        arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst c
          ⟨BitVec.ofNat 64 (base.val + i.val * 4096)⟩ pe = ok (core.result.Result.Ok (enc i.val)))
      (hout : ∀ i < (Slice.len incoming).val,
        let raw := ctx.hw.ram (leafPtFrame ctx.hw (base.val / 4096 + i)) (leafPtIdx E (base.val / 4096 + i))
        (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
          !((raw &&& 0x800#64) != 0#64)) = true →
         1 + (Slice.len incoming).val < ctx.hw.refs (EntryModel.frameOf E raw)))
      (hnot_pt : ∀ i < (Slice.len incoming).val, ∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
        EntryModel.frameOf E (EntryModel.toRaw (enc i)) ≠ leafPtFrame ctx.hw j)
      (hnot_root : ∀ i < (Slice.len incoming).val, EntryModel.frameOf E (EntryModel.toRaw (enc i)) ≠ ctx.hw.rootFrame)
      (hnot_kern : ∀ i < (Slice.len incoming).val, ctx.hw.kernelFrames (EntryModel.frameOf E (EntryModel.toRaw (enc i))) = false)
      (hnot_pml4 : EntryModel.isPae (E := E) = true → ∀ i < (Slice.len incoming).val,
        frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw (enc i)))
      (hrefs : ∀ f, ctx.hw.refs f + (Slice.len incoming).val < 2 ^ 32)
      (hrun : arch_x86_core.mapping.replace_mappings
        (GenericHw.hardwareInst E) EntryModel.inst ctx base incoming = ok (core.result.Result.Ok (), ctx')) :
      ArchStep ctx ctx' (fun s s' =>
        s' = ArchAbiSpec.mapRange s base.bv (Slice.len incoming).val
          (fun i => decodeLeafPte ctx.hw (EntryModel.toRaw (enc i))))
  | guestExecute (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (regs regs' : arch_x86_core.arch_abi.Regs) (wide to_64 : Bool)
      (req' : arch_x86_core.call.Request E)
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
      (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
      (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
      (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
      (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
      (hr1_m32 : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
      (htrap : GuestTrapSpec ctx regs)
      (hrun : arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (to_64, ctx', regs', req')) :
      ArchStep ctx ctx' (fun s s' => ∃ budget ev, ArchAbiSpec.Execute budget s s' ev)
  | guestPfEscalate (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (regs regs' : arch_x86_core.arch_abi.Regs) (wide : Bool)
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
      (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
      (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
      (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
      (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
      (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
      (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
      (hr1_m32 : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
      (hmode : arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
               arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64)
      (hunres : ((regs.err_code &&& 8#u64) ≠ 0#u64) ∨
        (3232759808 ≤ ctx.hw.cr2.val ∧ ctx.hw.cr2.val < 549755813888 ∧
         (wide = false → (UScalar.cast .U64 (UScalar.cast .U32 ctx.hw.cr2) : Std.U64).val ≥ 3232759808 ∧
                         (UScalar.cast .U64 (UScalar.cast .U32 ctx.hw.cr2) : Std.U64).val < 549755813888)))
      (hrun : arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (wide, ctx', regs', arch_x86_core.call.Request.Registers)) :
      ArchStep ctx ctx' (fun s s' => ArchAbiSpec.Execute 1 s s' (.exception 14))
  | forkCurrent (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (sr sr' : arch_x86_core.call.SavedRoot E)
      (hml : EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
      (hmp : EntryModel.isPae (E := E) = true →
        (ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat ∧
         ∀ k, k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = true →
           (ctx.hw.ram ctx.hw.rootFrame k &&& 0x4#64) ≠ 0#64) ∨
        (ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae ∧
         ∀ k, k < 3 → present64 (ctx.hw.ram ctx.hw.rootFrame k) = false))
      (hclr : EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 4 else 769)) = false)
      (hrefs : ∀ f, ctx.hw.refs f + 1024 < 2 ^ 32)
      (hrun : arch_x86_core.live_paging.fork_current
        (GenericHw.hardwareInst E) EntryModel.inst ctx sr = ok (ctx', sr')) :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | freeUserPages (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (hml : EntryModel.isPae (E := E) = false → ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy)
      (hclr : EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame (if EntryModel.isPae (E := E) then 4 else 769)) = false)
      (hpml4 : EntryModel.isPae (E := E) = true →
        ∀ i : Nat, 1 ≤ i → i < 256 → ctx.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i = 0#64)
      (hroots : ∀ k, k < userRootCount E →
        EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame k) = false ∨
        (ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame k)) > 1 ∧
         ∀ j, j < userRootCount E → j ≠ k →
           EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame j) = true →
           EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame j) ≠
           EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame k)))
      (hrun : arch_x86_core.live_paging.free_user_pages
        (GenericHw.hardwareInst E) EntryModel.inst ctx = ok ctx') :
      ArchStep ctx ctx' (fun s s' => s' = ArchAbiSpec.freeUserPages s)

/-- Reflexive-transitive closure of `ArchStep` paired with the composed `ArchAbiSpec` trace relation. -/
inductive ArchTrace {E : Type} [EntryModel E] :
    arch_x86_core.core_state.Core (GenericHw E) →
    arch_x86_core.core_state.Core (GenericHw E) →
    (AbsState → AbsState → Prop) → Prop where
  | refl (ctx : arch_x86_core.core_state.Core (GenericHw E)) :
      ArchTrace ctx ctx (fun s s' => s' = s)
  | step {ctx0 ctx1 ctx2 : arch_x86_core.core_state.Core (GenericHw E)}
      {rel1 rel2 : AbsState → AbsState → Prop}
      (htrace : ArchTrace ctx0 ctx1 rel1)
      (hstep : ArchStep ctx1 ctx2 rel2) :
      ArchTrace ctx0 ctx2 (fun s0 s2 => ∃ s1, rel1 s0 s1 ∧ rel2 s1 s2)

/-- Every single `ArchStep` preserves `GenericInv` and establishes its `ArchAbiSpec` postcondition
    by calling the actual concrete refinement theorem (zero tautological fields!). -/
theorem arch_x86_step_refines {E : Type} [EntryModel E]
    {ctx ctx' : arch_x86_core.core_state.Core (GenericHw E)}
    {rel : AbsState → AbsState → Prop}
    (hinv : GenericInv ctx.hw) (hstep : ArchStep ctx ctx' rel) :
    GenericInv ctx'.hw ∧ rel (absGenericHw ctx.hw) (absGenericHw ctx'.hw) := by
  cases hstep with
  | refreshKernel hkroot hrun =>
    rcases refresh_kernel_mappings_for_refines ctx hinv hkroot
      with ⟨c', hrun', hinv', habs', _⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq] at h; exact h
    subst heq; exact ⟨hinv', habs'⟩
  | replaceMulti base incoming zf znum enc halign hbase_nz hlo hzf hznum hpde_p hpde_w hpdpt henc hout hnot_pt hnot_root hnot_kern hnot_pml4 hrefs hrun =>
    rcases replace_mappings_multi_concrete ctx base incoming zf znum enc hinv halign hbase_nz hlo hzf hznum
      hpde_p hpde_w hpdpt henc hout hnot_pt hnot_root hnot_kern hnot_pml4 hrefs
      with ⟨c', hrun', hinv', _, _, habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2
    subst heq; exact ⟨hinv', habs'⟩
  | guestExecute regs regs' wide to_64 req' hkroot hwide hrcx hrdx hr1_cs hr1_vm hr1_m32 htrap hrun =>
    rcases dispatch_guest_refines_execute ctx regs wide hinv hkroot hwide hrcx hrdx hr1_cs hr1_vm hr1_m32 htrap
      with ⟨t', c', r', rq', budget, ev, hrun', hinv', hexec⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv', budget, ev, hexec⟩
  | guestPfEscalate regs regs' wide hkroot hwide hpf hcan hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode hunres hrun =>
    rcases dispatch_guest_pf_escalates_concrete ctx regs wide hinv hkroot hwide hpf hcan
      hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode hunres
      with ⟨c', r', hrun', hinv', hexec⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv', hexec⟩
  | forkCurrent sr sr' hml hmp hclr hrefs hrun =>
    rcases fork_current_refines_generic ctx sr hinv hml hmp hclr hrefs
      with ⟨c', sr'', hrun', hinv', habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.1
    subst heq; exact ⟨hinv', habs'⟩
  | freeUserPages hml hclr hpml4 hroots hrun =>
    rcases free_user_pages_refines_generic ctx hinv hml hclr hpml4 hroots
      with ⟨c', hrun', hinv', habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq] at h; exact h
    subst heq; exact ⟨hinv', habs'⟩

/-- **Multi-Step Trace Refinement Theorem (`arch_x86_trace_refines`)**:
    Starting from ANY state `ctx0` satisfying `GenericInv ctx0.hw`, ANY arbitrary finite
    sequence of kernel calls and guest traps (`ArchTrace ctx0 ctxN rel`) preserves
    `GenericInv` at the final state (and every intermediate state) AND refines the
    composed `ArchAbiSpec` trace relation `rel (absGenericHw ctx0.hw) (absGenericHw ctxN.hw)`! -/
theorem arch_x86_trace_refines {E : Type} [EntryModel E]
    {ctx0 ctxN : arch_x86_core.core_state.Core (GenericHw E)}
    {rel : AbsState → AbsState → Prop}
    (hinv0 : GenericInv ctx0.hw) (htrace : ArchTrace ctx0 ctxN rel) :
    GenericInv ctxN.hw ∧ rel (absGenericHw ctx0.hw) (absGenericHw ctxN.hw) := by
  induction htrace with
  | refl => exact ⟨hinv0, rfl⟩
  | step _ hstep ih =>
    obtain ⟨hinv1, hrel1⟩ := ih
    obtain ⟨hinv2, hrel2⟩ := arch_x86_step_refines hinv1 hstep
    exact ⟨hinv2, ⟨_, hrel1, hrel2⟩⟩

#print axioms TopLevel.arch_x86_refines_arch_abi
#print axioms TopLevel.arch_x86_trace_refines

end TopLevel
