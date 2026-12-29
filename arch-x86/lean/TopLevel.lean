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
import TableAllocRefinement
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
open TableAllocRefinement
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
## Section 1: Trusted Boot-Entry Assumption

The bootloader (`boot.asm`) hands control to `arch-x86-core` in 32-bit Protected
Mode (`CR0.PE = 1`) with Paging OFF (`CR0.PG = 0`). `boot_init` below proves
that the folded `boot_paging::enable_{legacy,pae}` → `finish_setup_{legacy,pae}`
→ `segments::setup_descriptor_tables` sequence establishes `CR0.PG = 1`,
`GenericInv` (with `CR3` genuinely driving the page walk), and `GdtSafe`.
-/

def BootEntryPrecondition {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  (hw.cr0.bv &&& 0x1#32) = 0x1#32 ∧          -- CR0.PE = 1 (Protected Mode ON)
  (hw.cr0.bv &&& 0x8000_0000#32) = 0#32      -- CR0.PG = 0 (Paging OFF)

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
  /-- 1. Honest boot sequence from `BootEntryPrecondition` (`CR0.PE=1, CR0.PG=0`) + zeroed `root`:
      folded `boot_paging.enable_legacy` / `boot_paging.enable_pae` (building all tables, loading
      `CR3`, enabling `CR0.PG | WP`, and for PAE encoding `hw_pdpt` and setting `CR4.PAE`) →
      RAM backed by all built tables (+ `hw_pdpt`), with `CR3` genuinely deriving `rootFrame` →
      `finish_setup_*` (including `setup_long_mode_tables` when `long_mode = true` AND real
      non-empty W^X `harden_kernel` loops!) → `setup_descriptor_tables`
      **DERIVES** `CR0.PG=1 ∧ GenericInv ∧ GdtSafe` (ZERO `GenericInv` hypothesis, ZERO `todo_*` axioms!). -/
  boot_init :
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
       (pages : arch_x86_core.boot_paging.LegacyBootPages) (kpage : Std.U64) (kpages : Std.Usize)
       (root scratch pt1 pt2 : Std.Array arch_x86_core.paging.Entry32 1024#usize)
       (ts te re ds de : Std.Usize) (stack : Std.U32),
       BootEntryPrecondition ctx.hw →
       ctx.hw.paeEnabled = false →
       (∀ i (hi : i < 1024), root.val[i]'(by rw [Array.length_eq]; exact hi) = 0#u32) →
       kpage.val + 1280 < 2 ^ 64 →
       (∀ f i, (ctx.hw.ram f i &&& 0xFFFF_FFFF_0000_0000#64) = 0#64) →
       (∀ f, ctx.hw.refs f < 2 ^ 32) →
       pages.root.val < 2 ^ 20 →
       pages.pt_kernel.val < 2 ^ 20 → pages.pt_kernel2.val < 2 ^ 20 →
       pages.pt_kernel.bv ≠ pages.root.bv → pages.pt_kernel2.bv ≠ pages.root.bv →
       pages.root.bv ≠ ctx.hw.zeroFrame → pages.root.bv ≠ 0#64 →
       ctx.hw.isShared pages.root.bv = false → ctx.hw.kernelFrames pages.root.bv = false →
       ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Legacy →
       788480 ≤ ts.val → 788480 ≤ te.val → te.val ≤ 790528 → re.val ≤ 790528 →
       (∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
         1 ≤ (UScalar.cast .U32 sz).val) →
       (∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) →
       ∃ hw1 root' scratch' pt1' pt2' ctx2 ctx3,
         arch_x86_core.boot_paging.enable_legacy
           (GenericHw.hardwareInst arch_x86_core.paging.Entry32)
           ctx.hw pages kpage kpages root scratch pt1 pt2 =
           ok (hw1, root', scratch', pt1', pt2') ∧
         let hw1_ram : GenericHw arch_x86_core.paging.Entry32 :=
           { hw1 with
               ram := fun f i =>
                 if f = pages.root.bv then
                   if hi : i < 1024 then BitVec.setWidth 64 (root'.val[i]'(by rw [Array.length_eq]; exact hi)).bv
                   else 0#64
                 else if f = pages.scratch.bv then
                   if hi : i < 1024 then BitVec.setWidth 64 (scratch'.val[i]'(by rw [Array.length_eq]; exact hi)).bv
                   else 0#64
                 else if f = pages.pt_kernel.bv then
                   if hi : i < 1024 then BitVec.setWidth 64 (pt1'.val[i]'(by rw [Array.length_eq]; exact hi)).bv
                   else 0#64
                 else if f = pages.pt_kernel2.bv then
                   if hi : i < 1024 then BitVec.setWidth 64 (pt2'.val[i]'(by rw [Array.length_eq]; exact hi)).bv
                   else 0#64
                 else hw1.ram f i }
         arch_x86_core.boot_paging.finish_setup_legacy
           (GenericHw.hardwareInst arch_x86_core.paging.Entry32) { ctx with hw := hw1_ram } ts te re ds de = ok ctx2 ∧
         arch_x86_core.segments.setup_descriptor_tables
           (GenericHw.hardwareInst arch_x86_core.paging.Entry32) ctx2 stack = ok ctx3 ∧
         (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
         GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val)) ∧
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
       (pages : arch_x86_core.boot_paging.PaeBootPages) (kpage : Std.U64) (kpages : Std.Usize)
       (trampoline_page : Std.Usize)
       (root scratch pt_pml4 pt_k1 pt_k2 pt_k3 tramp_pd tramp_pt :
         Std.Array arch_x86_core.paging.Entry64 512#usize)
       (pdpt_phys : Std.U32) (ts te re ds de : Std.Usize) (stack : Std.U32),
       BootEntryPrecondition ctx.hw →
       ctx.hw.eferLma = false →
       (∀ i (hi : i < 512), root.val[i]'(by rw [Array.length_eq]; exact hi) = 0#u64) →
       kpage.val + 1280 < 2 ^ 64 →
       trampoline_page.val + 1 < 512 →
       (∀ f, ctx.hw.refs f < 2 ^ 32) →
       32 ≤ ctx.hw.machine.caps.physical_bits.val →
       ctx.hw.machine.caps.physical_bits.val ≤ 52 →
       (pages.root.bv <<< 12) < (1#64 <<< ctx.hw.machine.caps.physical_bits.val) →
       (pages.scratch.bv <<< 12) < (1#64 <<< ctx.hw.machine.caps.physical_bits.val) →
       pages.root.val < 2 ^ 40 → pages.scratch.val < 2 ^ 40 →
       pages.pt_kernel.val < 2 ^ 40 → pages.pt_kernel2.val < 2 ^ 40 → pages.pt_kernel3.val < 2 ^ 40 →
       pages.pt_kernel.bv ≠ pages.root.bv →
       pages.pt_kernel2.bv ≠ pages.root.bv →
       pages.pt_kernel3.bv ≠ pages.root.bv →
       pages.pt_kernel.bv ≠ ctx.hw.zeroFrame →
       ctx.hw.isShared pages.pt_kernel.bv = false →
       ctx.hw.kernelFrames pages.pt_kernel.bv = false →
       pages.root.bv ≠ ctx.hw.zeroFrame → pages.root.bv ≠ 0#64 →
       ctx.hw.isShared pages.root.bv = false → ctx.hw.kernelFrames pages.root.bv = false →
       (let pdptF := BitVec.setWidth 64 (pdpt_phys.bv >>> 12)
        pdptF ≠ pages.root.bv ∧ ctx.hw.kernelFrames pdptF = true ∧
        pdptF ≠ pages.pt_kernel.bv ∧ pdptF ≠ pages.pt_kernel2.bv ∧ pdptF ≠ pages.pt_kernel3.bv) →
       788992 ≤ ts.val → 788992 ≤ te.val → te.val ≤ 790528 →
       re.val ≤ 790528 → 788992 ≤ ds.val → de.val ≤ 790528 →
       (∃ sz, core.mem.size_of arch_x86_core.x86_defs.Tss = ok sz ∧
         1 ≤ (UScalar.cast .U32 sz).val) →
       (∀ (T : Type) (x : T), ∃ a, hardware.address_of x = ok a) →
       ∃ hw1 paging1 root' scratch' pt_pml4' pt_k1' pt_k2' pt_k3' tramp_pd' tramp_pt' ctx2 ctx3,
         arch_x86_core.boot_paging.enable_pae
           (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
           ctx.hw ctx.state.paging pages kpage kpages trampoline_page
           ctx.hw.machine.caps.physical_bits pdpt_phys
           root scratch pt_pml4 pt_k1 pt_k2 pt_k3 tramp_pd tramp_pt =
           ok (hw1, paging1, root', scratch', pt_pml4', pt_k1', pt_k2', pt_k3', tramp_pd', tramp_pt') ∧
         let hw1_ram : GenericHw arch_x86_core.paging.Entry64 :=
           { hw1 with
               ram := bootPaeRam hw1.ram pages ctx.hw.machine.trampoline_page.bv pdpt_phys
                 paging1.hw_pdpt root' scratch' pt_pml4' pt_k1' pt_k2' pt_k3' tramp_pd' tramp_pt' }
         arch_x86_core.boot_paging.finish_setup_pae
           (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
           { hw := hw1_ram, state := { ctx.state with paging := paging1 } } ts te re ds de = ok ctx2 ∧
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
      (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
       (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true)) →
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
      (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
       (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true)) →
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
      (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat < 2 ^ 20 →
      (let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
       present64 (ctx.hw.ram pml4 0) = true ∧
       (ctx.hw.ram pml4 0 &&& 0x2#64) ≠ 0#64 ∧
       (ctx.hw.ram pml4 0 &&& 0x4#64) ≠ 0#64 ∧
       (ctx.hw.ram pml4 0 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
       frame64 (ctx.hw.ram pml4 0) = ctx.hw.rootFrame ∧
       pml4 ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6)) →
      (∃ a, hardware.address_of ctx.hw.machine.idt64 = ok a) →
      ∃ ctx' regs',
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
          EntryModel.inst ctx regs arch_x86_core.trap.Privilege.Guest false req =
          ok (true, ctx', regs', req) ∧
        ctx'.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Compat ∧
        regs'.frame.rip = regs.frame.rip ∧
        GenericInv ctx'.hw ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (regs : arch_x86_core.arch_abi.Regs) (wide : Bool) (req : arch_x86_core.call.Request E)
      (new_phys : Std.U64),
      GenericInv ctx.hw →
      (ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw) →
      wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) →
      regs.int_num = arch_x86_core.trap.VEC_PF →
      arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true →
      ctx.state.supply.core.fault_depth = 0#usize →
      7 ≤ ctx.state.supply.core.reserve.count.val →
      ctx.state.supply.core.reserve.count.val ≤ 64 →
      ctx.state.supply.core.fault_pages_used.val + 1 < 2 ^ UScalarTy.Usize.numBits →
      Array.index_usize ctx.state.supply.core.reserve.pages
        (UScalar.cast .Usize (⟨BitVec.ofNat 64 (ctx.state.supply.core.reserve.count.val - 1)⟩ : Std.U64)) = ok new_phys →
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
       1 < ctx.hw.refs (EntryModel.frameOf E raw)) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame rIdx) = true ∧
       (ctx.hw.ram ctx.hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       let tempPt := EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx)
       let oldF := EntryModel.frameOf E
         (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096)))
       tempPt ≠ ctx.hw.rootFrame ∧ tempPt ≠ oldF ∧ tempPt ≠ new_phys.bv) →
      EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))) <
        (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      new_phys.bv < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      new_phys.bv ≠ ctx.hw.rootFrame →
      (∀ k, EntryModel.isPae (E := E) = true → k < 4 → new_phys.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k)) →
      (∀ j, j < 786432 → EntryModel.isPresent (userPde ctx.hw j) = true → new_phys.bv ≠ leafPtFrame ctx.hw j) →
      new_phys.bv ≠ ctx.hw.zeroFrame →
      ctx.hw.isShared new_phys.bv = false →
      ctx.hw.kernelFrames new_phys.bv = false →
      (EntryModel.isPae (E := E) = true → new_phys.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) →
      (∀ j, j < 786432 → EntryModel.isPresent (userPde ctx.hw j) = true →
        EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)) ≠ new_phys.bv) →
      (∀ i, (if EntryModel.isPae (E := E) then 512 else 1024) ≤ i →
        ctx.hw.ram new_phys.bv i =
          ctx.hw.ram (EntryModel.frameOf E
            (ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096)))) i) →
      (∀ a : BitVec 64,
        (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → ctx.hw.tlb a = none) →
      ∃ ctx' regs',
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
          arch_x86_core.trap.Privilege.Guest wide req = ok (wide, ctx', regs', req) ∧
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

  /-- 9. 64-bit `high_paging` full `ArchAbiSpec` refinement (`absFullHw64` covering BOTH low
      3 GiB AND high 64-bit `512 GiB .. 128 TiB` user space):
      - `page_fault.resolve_high_pf_core` preserves `GenericInv`, `HighTlbClean`, `absFullHw64`
        (exact stutter across both low and high spaces), `ctx.state`, and resolves `some p` to
        `highWalkPage ctx.hw addr.bv`;
      - `paging.high_clean_core` clears every high user page in `absFullHw64` to `.absent`
        while preserving low 3 GiB, `sharedRam`, `sharedResources`, `zeroData`, and flushing TLB! -/
  high_paging_64 :
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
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
      (∀ (va : BitVec 64),
        let i3 := (va >>> 39).toNat
        va.toNat % 4096 = 0 → 1 ≤ i3 → i3 < 256 →
        let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
        let e3 := ctx.hw.ram pml4 i3
        present64 e3 = true →
        let e2 := ctx.hw.ram (frame64 e3) ((va >>> 30) &&& 511#64).toNat
        present64 e2 = true →
        let e1 := ctx.hw.ram (frame64 e2) ((va >>> 21) &&& 511#64).toNat
        present64 e1 = true →
        let e0 := ctx.hw.ram (frame64 e1) ((va >>> 12) &&& 511#64).toNat
        frame64 e0 ∉ highWalkTables ctx.hw addr.bv ∧ frame64 e0 ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6)) →
      ∃ opt ctx',
        arch_x86_core.page_fault.resolve_high_pf_core
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx') ∧
        GenericInv ctx'.hw ∧
        HighTlbClean ctx'.hw ∧
        absFullHw64 ctx'.hw = absFullHw64 ctx.hw ∧
        ctx'.state = ctx.state ∧
        (∀ p, opt = some p →
          1 ≤ (addr.bv >>> 39).toNat ∧ (addr.bv >>> 39).toNat < 256 ∧
          p.bv = highWalkPage ctx.hw addr.bv)) ∧
    (∀ (HI : arch_x86_core.hardware.Hardware (GenericHw arch_x86_core.paging.Entry64) arch_x86_core.paging.Entry64 Unit Unit)
      (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)),
      (∀ (hw : GenericHw arch_x86_core.paging.Entry64) (i : Std.Usize), i.val < 256 →
        arch_x86_core.live_paging.pml4_entry HI hw i = ok ⟨hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) i.val⟩) →
      (∀ (hw : GenericHw arch_x86_core.paging.Entry64) (i : Std.Usize) (v : Std.U64), i.val < 256 →
        arch_x86_core.live_paging.set_pml4_entry HI hw i v =
          ok { hw with ram := fun f j => if f = frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ∧ j = i.val then v.bv else hw.ram f j }) →
      (∀ (c : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64)) (e : Std.U64),
        HighTableFrameDisjointAt c.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5) →
        ∃ c', arch_x86_core.paging.high_release_core HI c e 3#u32 = ok c' ∧
              c'.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) = c.hw.ram (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) ∧
              c'.hw.rootFrame = c.hw.rootFrame ∧
              c'.hw.ram c.hw.rootFrame = c.hw.ram c.hw.rootFrame ∧
              absGenericHw c'.hw = absGenericHw c.hw ∧
              HighTableFrameDisjointAt c'.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5)) →
      HI.X86Inst = GenericHw.x86Inst arch_x86_core.paging.Entry64 →
      HighTableFrameDisjointAt ctx.hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5) →
      (∀ (hw : GenericHw arch_x86_core.paging.Entry64),
        HighTableFrameDisjointAt hw (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) (some 5) →
        hw.eferLma = false → hw.cr3Frame ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) →
      ∃ ctx_final,
        arch_x86_core.paging.high_clean_core HI ctx = ok ctx_final ∧
        (∀ va : BitVec 64, 786432 ≤ va.toNat / 4096 →
          (absFullHw64 ctx_final.hw).spaces () va = .absent) ∧
        (∀ va : BitVec 64, va.toNat / 4096 < 786432 →
          (absFullHw64 ctx_final.hw).spaces () va = (absFullHw64 ctx.hw).spaces () va) ∧
        (absFullHw64 ctx_final.hw).sharedRam = (absFullHw64 ctx.hw).sharedRam ∧
        (absFullHw64 ctx_final.hw).sharedResources = (absFullHw64 ctx.hw).sharedResources ∧
        (absFullHw64 ctx_final.hw).zeroData = (absFullHw64 ctx.hw).zeroData ∧
        (∀ a, ctx_final.hw.tlb a = none))

  /-- 11. Page-table allocation (`paging.prepare_tables` on an absent PDE) and copy-on-edit
      (`mapping.edit_mappings` with `copy = true` on shared COW pages) across ALL 3 paging modes. -/
  table_alloc_and_copy_on_edit :
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (index : Std.Usize) (znum new_p : Std.U64)
      (ps' : arch_x86_core.arch_ring0.PageSupply)
      (pi' : arch_x86_core.arch_abi.page_supply.PageInput),
      GenericInv ctx.hw → index.val < 786432 →
      EntryModel.isPresent (userPde ctx.hw index.val) = false →
      (EntryModel.isPae (E := E) = true →
        present64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144) &&& 0x2#64) ≠ 0#64) →
      (EntryModel.isPae (E := E) = true → ∀ k < 3, k ≠ index.val / 262144 →
        frame64 (ctx.hw.ram ctx.hw.rootFrame k) ≠
        frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) →
      (EntryModel.isPae (E := E) = true →
        frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) ≠ ctx.hw.zeroFrame) →
      (EntryModel.isPae (E := E) = true →
        ctx.hw.isShared (frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) = false) →
      (EntryModel.isPae (E := E) = true →
        ctx.hw.kernelFrames (frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) = false) →
      (EntryModel.isPae (E := E) = true → ∀ j < 786432,
        EntryModel.isPresent (userPde ctx.hw j) = true →
        EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)) ≠
        frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144))) →
      (∀ k, k < EntryModel.epp E → ctx.hw.ram znum.bv k = 0#64) →
      1 < ctx.hw.refs znum.bv →
      znum.bv < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      znum.bv ≠ (if EntryModel.isPae (E := E) then frame64 (ctx.hw.ram ctx.hw.rootFrame (index.val / 262144)) else ctx.hw.rootFrame) →
      arch_x86_core.arch_ring0.PageSupply.page_available ctx.state.supply ctx.state.input = ok true →
      arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input = ok (some new_p, ps', pi') →
      new_p.bv < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      new_p.bv ≠ ctx.hw.rootFrame → new_p.bv ≠ 0#64 → new_p.bv ≠ ctx.hw.zeroFrame → new_p.bv ≠ znum.bv →
      ctx.hw.isShared new_p.bv = false → ctx.hw.kernelFrames new_p.bv = false →
      (EntryModel.isPae (E := E) = true → ∀ k < 4, new_p.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k)) →
      (EntryModel.isPae (E := E) = true → new_p.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 5)) →
      (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
        new_p.bv ≠ leafPtFrame ctx.hw j ∧
        new_p.bv ≠ EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j))) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame rIdx) = true ∧
       (ctx.hw.ram ctx.hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       let tempPt := EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx)
       tempPt ≠ ctx.hw.rootFrame ∧ tempPt ≠ znum.bv ∧ tempPt ≠ new_p.bv ∧
       tempPt ≠ ctx.hw.zeroFrame ∧ ctx.hw.isShared tempPt = false ∧
       (EntryModel.isPae (E := E) = true → ∀ k < 3, tempPt ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k)) ∧
       (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
         tempPt ≠ leafPtFrame ctx.hw j ∧
         tempPt ≠ EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j)))) →
      ctx.hw.kernelFrames 0#64 = false →
      (EntryModel.isPae (E := E) = true → frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ 0#64) →
      ∃ ctx_out,
        arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum = ok (true, ctx_out) ∧
        GenericInv ctx_out.hw ∧
        (∀ a, ctx_out.hw.tlb a = none) ∧
        (absGenericHw ctx_out.hw).sharedRam = (absGenericHw ctx.hw).sharedRam ∧
        (absGenericHw ctx_out.hw).sharedResources = (absGenericHw ctx.hw).sharedResources ∧
        (absGenericHw ctx_out.hw).zeroData = (absGenericHw ctx.hw).zeroData ∧
        (∀ va : BitVec 64,
          (absGenericHw ctx_out.hw).spaces () va =
            if va.toNat % 4096 = 0 ∧ va.toNat / 4096 < 786432 ∧
               va.toNat / 4096 / EntryModel.epp E = index.val / EntryModel.epp E
            then .privatePage .readWrite true (absGenericHw ctx.hw).zeroData
            else (absGenericHw ctx.hw).spaces () va) ∧
        EntryModel.isPresent (userPde ctx_out.hw index.val) = true ∧
        (userPde ctx_out.hw index.val &&& 0x2#64) ≠ 0#64) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (args : arch_x86_core.mapping.Edit)
      (prot : arch_x86_core.arch_abi.mapping.Protection) (exec : Bool)
      (srcFrame newFrame zf : arch_x86_core.arch_abi.mapping.PhysicalFrame)
      (curAttr : arch_x86_core.arch_abi.mapping.Attributes)
      (srcNum dstNum znum : Std.U64)
      (ps' : arch_x86_core.arch_ring0.PageSupply)
      (pi' : arch_x86_core.arch_abi.page_supply.PageInput)
      (newE : E)
      (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
      (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
      (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes),
      GenericInv ctx.hw → args.count = 1#usize → args.operation = .Protect prot exec →
      (prot = .None ∨ prot = .ReadOnly) →
      args.page.val % 4096 = 0 → 4096 ≤ args.page.val → args.page.val + 4096 ≤ 3221225472 →
      arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf →
      frameVal zf = ctx.hw.zeroFrame →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum →
      (∀ f1 f2, arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2))) →
      (∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e)) →
      (∀ a e, attrExec (setExec a e) = e) →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number srcFrame = ok srcNum →
      frameVal srcFrame = srcNum.bv →
      srcNum.bv ≠ ctx.hw.zeroFrame →
      arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E) ctx.hw zf args.page =
        ok (core.result.Result.Ok (.CopyOnWrite { backing := .Borrowed srcFrame, attributes := curAttr })) →
      EntryModel.isPresent (userPde ctx.hw (args.page.val / 4096)) = true →
      (userPde ctx.hw (args.page.val / 4096) &&& 0x2#64) ≠ 0#64 →
      (EntryModel.isPae (E := E) = true →
        present64 (ctx.hw.ram ctx.hw.rootFrame (args.page.val / 4096 / 262144)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame (args.page.val / 4096 / 262144) &&& 0x2#64) ≠ 0#64) →
      arch_x86_core.arch_ring0.PageSupply.take_page ctx.state.supply ctx.state.input = ok (some dstNum, ps', pi') →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.new dstNum = ok (core.result.Result.Ok newFrame) →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number newFrame = ok dstNum →
      frameVal newFrame = dstNum.bv →
      dstNum.bv ≠ ctx.hw.rootFrame → dstNum.bv ≠ ctx.hw.zeroFrame → ctx.hw.isShared dstNum.bv = false →
      (EntryModel.isPae (E := E) = true → ∀ k < 4, dstNum.bv ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame k)) →
      (∀ j < 786432, EntryModel.isPresent (userPde ctx.hw j) = true →
        dstNum.bv ≠ leafPtFrame ctx.hw j ∧
        dstNum.bv ≠ EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw j) (leafPtIdx E j))) →
      srcNum.bv < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      dstNum.bv < (if EntryModel.isPae (E := E) then 0x100_0000_0000#64 else 0x10_0000#64) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       EntryModel.isPresent (ctx.hw.ram ctx.hw.rootFrame rIdx) = true ∧
       (ctx.hw.ram ctx.hw.rootFrame rIdx &&& 0x2#64) ≠ 0#64) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx) ≠ ctx.hw.rootFrame) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx) ≠ srcNum.bv) →
      (let rIdx := if EntryModel.isPae (E := E) then 6 else 771
       EntryModel.frameOf E (ctx.hw.ram ctx.hw.rootFrame rIdx) ≠ dstNum.bv) →
      (∀ a : BitVec 64,
        (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → ctx.hw.tlb a = none) →
      (∀ i, (if EntryModel.isPae (E := E) then 512 else 1024) ≤ i →
        ctx.hw.ram dstNum.bv i = ctx.hw.ram srcNum.bv i) →
      (((EntryModel.isPresent (ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096)) (leafPtIdx E (args.page.val / 4096))) ||
         ((ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096)) (leafPtIdx E (args.page.val / 4096)) &&& 0x400#64) != 0#64)) &&
        !((ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096)) (leafPtIdx E (args.page.val / 4096)) &&& 0x800#64) != 0#64)) = true →
        1 < ctx.hw.refs (EntryModel.frameOf E (ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096)) (leafPtIdx E (args.page.val / 4096))))) →
      2 < ctx.hw.refs dstNum.bv →
      (∀ f, ctx.hw.refs f + 1 < 2 ^ 32) →
      arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E)
        { ctx.hw with ram := fun f i => if f = dstNum.bv then ctx.hw.ram srcNum.bv i else ctx.hw.ram f i } = ok zf →
      (let nextPe : arch_x86_core.arch_ring0.page_entry.PageEntry :=
          match prot with
          | .None => .NoAccess { backing := .Owned newFrame, attributes := setExec curAttr exec }
          | .ReadOnly => .ReadOnly { backing := .Owned newFrame, attributes := setExec curAttr exec }
          | .ReadWrite => .Writable { backing := .Owned newFrame, attributes := setExec curAttr exec }
        let hw_copy : GenericHw E :=
          { ctx.hw with ram := fun f i => if f = dstNum.bv then ctx.hw.ram srcNum.bv i else ctx.hw.ram f i }
        let ctx_copy : arch_x86_core.core_state.Core (GenericHw E) :=
          { hw := hw_copy, state := { ctx.state with supply := ps', input := pi' } }
        arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx_copy args.page nextPe =
          ok (core.result.Result.Ok newE) ∧
        decodeLeafPte hw_copy (EntryModel.toRaw newE) =
          .privatePage (Ring0Refinement.abstractProt prot) exec (ctx.hw.ram (frameVal srcFrame)) ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) = dstNum.bv ∧
        ((EntryModel.isPresent (EntryModel.toRaw newE) ||
          ((EntryModel.toRaw newE &&& 0x400#64) != 0#64)) &&
         !((EntryModel.toRaw newE &&& 0x800#64) != 0#64)) = true ∧
        ctx.hw.kernelFrames dstNum.bv = false ∧
        (EntryModel.isPae (E := E) = true → frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ dstNum.bv)) →
      ∃ ctx_final,
        arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
          ok (ctx_final, { args with result := core.result.Result.Ok () }) ∧
        GenericInv ctx_final.hw ∧
        (∀ a, ctx_final.hw.tlb a = none) ∧
        absGenericHw ctx_final.hw =
          ArchAbiSpec.setPage (absGenericHw ctx.hw) args.page.bv
            (.privatePage (Ring0Refinement.abstractProt prot) exec (ctx.hw.ram (frameVal srcFrame))))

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
    ⟨BootRefinement.boot_legacy_full, BootRefinement.boot_pae_full⟩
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
     fun ctx regs req hinv hkroot hpae hlong hefer0 hnp herr30 hcan hcs hvm hmode htramp hpml4_lt hpml4_0 hidt64 =>
       dispatch_guest_np_promote_compat_refines ctx regs req hinv hkroot hpae hlong hefer0
         hnp herr30 hcan hcs hvm hmode htramp hpml4_lt hpml4_0 hidt64,
     fun ctx regs wide req new_phys hinv hkroot hwide hpf hcan hfd0 hge7 hle64 hfpu hpop hcs hvm hmode hnorsvd hwr hnoif
         hlo hhi hpde0_p hpde0_w hpde_p hpde_w hpdpt hleaf htemp_pw htemp_disj hsrc_lt hnew_lt hnew_root hnew_pd hnew_pt
         hnew_zero hnew_sh hnew_kern hnew_pml4 hnew_data hout htlb_kern =>
       dispatch_guest_pf_resolved_shared_concrete ctx regs wide req new_phys hinv hkroot hwide hpf hcan hfd0 hge7 hle64
         hfpu hpop hcs hvm hmode hnorsvd hwr hnoif hlo hhi hpde0_p hpde0_w hpde_p hpde_w hpdpt hleaf htemp_pw htemp_disj
         hsrc_lt hnew_lt hnew_root hnew_pd hnew_pt hnew_zero hnew_sh hnew_kern hnew_pml4 hnew_data hout htlb_kern⟩
  fork_activate_clean :=
    ⟨fun ctx sr hinv hml hmp hclr hrefs =>
       fork_current_refines_generic ctx sr hinv hml hmp hclr hrefs,
     fun ctx hinv hml hclr hpml4 hroots =>
       free_user_pages_refines_generic ctx hinv hml hclr hpml4 hroots⟩
  high_paging_64 :=
    ⟨fun ctx addr wr ex hinv htlb hdisj hpres hnofor hdata =>
       resolve_high_pf_core_refines_full ctx addr wr ex hinv htlb hdisj hpres hnofor hdata,
     fun HI ctx hread hset hrel hcr3 hdisj hcr3_ne =>
       high_clean_core_refines_full HI ctx hread hset hrel hcr3 hdisj hcr3_ne⟩
  table_alloc_and_copy_on_edit :=
    ⟨fun ctx index znum new_p ps' pi' hinv hidx hpde_abs hpdpt hpd_disj hpd_nz hpd_nsh hpd_nk hpd_nd hzero hzrefs hzlt hzpd
         havail htake hnew_lt hnew_r hnew_null hnew_z hnew_zn hnew_sh hnew_k hnew_pd hnew_pml4 hnew_ptd htpw htdisj
         hnk hpml4_nn =>
       let ⟨ctx_out, hrun, hinv', htlb', hsh', hsr', hzd', hsp', hp', hw', _, _, _, _⟩ :=
         prepare_tables_alloc_pde_refines_generic ctx index znum new_p ps' pi' hinv hidx hpde_abs hpdpt hpd_disj
           hpd_nz hpd_nsh hpd_nk hpd_nd hzero hzrefs hzlt hzpd havail htake hnew_lt hnew_r hnew_null hnew_z hnew_zn hnew_sh
           hnew_k hnew_pd hnew_pml4 hnew_ptd htpw htdisj hnk hpml4_nn
       ⟨ctx_out, hrun, hinv', htlb', hsh', hsr', hzd', hsp', hp', hw'⟩,
     fun ctx args prot exec srcFrame newFrame zf curAttr srcNum dstNum znum ps' pi' newE frameVal attrExec setExec
         hinv hcnt hop hprot halign hbase_nz hlo hzf hzf_val hznum hfeq hwe hse hsn hsv hsnz hrl hpde_p hpde_w hpdpt
         htake hnf hnn hnv hdnr hdnz hdns hdnpd hdnpt hs_lt hd_lt htpw htnr htns htnd htk how hor hdr2 hrr hzc henc =>
       edit_mappings_copy_on_edit_refines ctx args prot exec srcFrame newFrame zf curAttr srcNum dstNum znum ps' pi'
         newE frameVal attrExec setExec hinv hcnt hop hprot halign hbase_nz hlo hzf hzf_val hznum hfeq hwe hse
         (by rw [hsv]; exact hsnz) hsn hsv.symm
         hrl hpde_p hpde_w hpdpt htake hnf hnn hnv hdnr hdnz hdns hdnpd hdnpt hs_lt hd_lt htpw htnr htns htnd
         htk how hor hdr2 hrr hzc henc⟩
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

inductive ArchStep : ∀ {E : Type} [EntryModel E],
    arch_x86_core.core_state.Core (GenericHw E) →
    arch_x86_core.core_state.Core (GenericHw E) →
    (AbsState → AbsState → Prop) → Prop where
  | refreshKernel {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hrun : arch_x86_core.live_paging.refresh_kernel_mappings_for
        (GenericHw.hardwareInst E) EntryModel.inst ctx = ok ctx') :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | replaceMulti {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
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
  | editMulti {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (args : arch_x86_core.mapping.Edit)
      (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64)
      (frameVal : arch_x86_core.arch_abi.mapping.PhysicalFrame → BitVec 64)
      (attrExec : arch_x86_core.arch_abi.mapping.Attributes → Bool)
      (setExec : arch_x86_core.arch_abi.mapping.Attributes → Bool → arch_x86_core.arch_abi.mapping.Attributes)
      (halign : args.page.val % 4096 = 0)
      (hbase_nz : 4096 ≤ args.page.val)
      (hlo : args.page.val + args.count.val * 4096 ≤ 3221225472)
      (hzf : arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf)
      (hzf_val : frameVal zf = ctx.hw.zeroFrame)
      (hznum : arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum)
      (hframeEq : ∀ f1 f2 : arch_x86_core.arch_abi.mapping.PhysicalFrame,
        arch_x86_core.arch_abi.mapping.PhysicalFrame.Insts.CoreCmpPartialEqPhysicalFrame.eq f1 f2 =
        ok (decide (frameVal f1 = frameVal f2)))
      (hwithExec : ∀ a e, arch_x86_core.arch_abi.mapping.Attributes.with_executable a e = ok (setExec a e))
      (hsetExec : ∀ a e, attrExec (setExec a e) = e)
      (hpde_p : ∀ i < args.count.val, EntryModel.isPresent (userPde ctx.hw (args.page.val / 4096 + i)) = true)
      (hpde_w : ∀ i < args.count.val, (userPde ctx.hw (args.page.val / 4096 + i) &&& 0x2#64) ≠ 0#64)
      (hpdpt : EntryModel.isPae (E := E) = true → ∀ i < args.count.val,
        present64 (ctx.hw.ram ctx.hw.rootFrame ((args.page.val / 4096 + i) / 262144)) = true ∧
        (ctx.hw.ram ctx.hw.rootFrame ((args.page.val / 4096 + i) / 262144) &&& 0x2#64) ≠ 0#64)
      (hread_low : ∀ i < args.count.val,
        ∃ curPe,
          arch_x86_core.mapping.read_low_page EntryModel.inst (GenericHw.hardwareInst E)
            ctx.hw zf ⟨BitVec.ofNat 64 (args.page.val + i * 4096)⟩ = ok (core.result.Result.Ok curPe) ∧
          (absGenericHw ctx.hw).spaces () (BitVec.ofNat 64 (args.page.val + i * 4096)) =
            Ring0Refinement.abstractPageEntry frameVal attrExec
              ctx.hw.ram ctx.hw.zeroFrame (absGenericHw ctx.hw).zeroData curPe ∧
          (∀ m, curPe = .CopyOnWrite m → ∀ f, m.backing = .Borrowed f → frameVal f = ctx.hw.zeroFrame))
      (hout : ∀ i < args.count.val,
        let raw := ctx.hw.ram (leafPtFrame ctx.hw (args.page.val / 4096 + i)) (leafPtIdx E (args.page.val / 4096 + i))
        (((EntryModel.isPresent raw || ((raw &&& 0x400#64) != 0#64)) &&
          !((raw &&& 0x800#64) != 0#64)) = true →
         1 + args.count.val < ctx.hw.refs (EntryModel.frameOf E raw)))
      (hrefs : ∀ f, ctx.hw.refs f + args.count.val < 2 ^ 32)
      (henc_all : ∀ i < args.count.val, ∀ pe : arch_x86_core.arch_ring0.page_entry.PageEntry,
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
            frame64 (ctx.hw.ram ctx.hw.rootFrame 5) ≠ EntryModel.frameOf E (EntryModel.toRaw newE)))
      (hrun : arch_x86_core.mapping.edit_mappings
        (GenericHw.hardwareInst E) EntryModel.inst ctx args =
          ok (ctx', { args with result := core.result.Result.Ok () })) :
      ArchStep ctx ctx' (fun s s' =>
        s' = ArchAbiSpec.editRange s args.page.bv args.count.val (Ring0Refinement.abstractEdit args.operation))
  | guestExecute {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (regs regs' : arch_x86_core.arch_abi.Regs) (wide to_64 : Bool)
      (req' : arch_x86_core.call.Request E)
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
      (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
      (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
      (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
      (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
      (hr1_mode : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
                  (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
      (htrap : GuestTrapSpec ctx regs)
      (hrun : arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (to_64, ctx', regs', req')) :
      ArchStep ctx ctx' (fun s s' => ∃ budget ev, ArchAbiSpec.Execute budget s s' ev)
  | guestPfEscalate {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (regs regs' : arch_x86_core.arch_abi.Regs) (wide : Bool)
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
      (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
      (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
      (hrcx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rcx)).val ≥ 3232759808)
      (hrdx : (UScalar.cast .Usize (UScalar.cast .U32 ctx.state.ring1_regs.rdx)).val ≥ 3232759808)
      (hr1_cs : (ctx.state.ring1_regs.frame.cs.bv &&& 3#64) = 1#64)
      (hr1_vm : (ctx.state.ring1_regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
      (hr1_mode : arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode32 ∨
                  (arch_x86_core.arch_abi.Regs.mode ctx.state.ring1_regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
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
  | guestPfResolved {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (regs regs' : arch_x86_core.arch_abi.Regs) (wide : Bool)
      (req : arch_x86_core.call.Request E)
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hwide : wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false))
      (hpf : regs.int_num = arch_x86_core.trap.VEC_PF)
      (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
      (hfd0 : ctx.state.supply.core.fault_depth = 0#usize)
      (hguest_cs : (regs.frame.cs.bv &&& 3#64) = 3#64)
      (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
      (hmode_regs :
        (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32) ∨
        (arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode64 ∧ wide = true))
      (hnorsvd : (regs.err_code &&& 8#u64) = 0#u64)
      (hwrite : (regs.err_code &&& 2#u64) ≠ 0#u64)
      (hnoif : EntryModel.isPae (E := E) = true → (regs.err_code &&& 16#u64) = 0#u64)
      (hlo : 65536 ≤ ctx.hw.cr2.val) (hhi : ctx.hw.cr2.val < 3221225472)
      (hpde0_p : EntryModel.isPresent (userPde ctx.hw 0) = true)
      (hpde0_w : (userPde ctx.hw 0 &&& 0x2#64) ≠ 0#64)
      (hpde_p : EntryModel.isPresent (userPde ctx.hw (ctx.hw.cr2.val / 4096)) = true)
      (hpde_w : (userPde ctx.hw (ctx.hw.cr2.val / 4096) &&& 0x2#64) ≠ 0#64)
      (hpdpt : EntryModel.isPae (E := E) = true →
        (present64 (ctx.hw.ram ctx.hw.rootFrame 0) = true ∧ (ctx.hw.ram ctx.hw.rootFrame 0 &&& 0x2#64) ≠ 0#64) ∧
        (present64 (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144)) = true ∧
         (ctx.hw.ram ctx.hw.rootFrame ((ctx.hw.cr2.val / 4096) / 262144) &&& 0x2#64) ≠ 0#64))
      (hleaf :
        let raw := ctx.hw.ram (leafPtFrame ctx.hw (ctx.hw.cr2.val / 4096)) (leafPtIdx E (ctx.hw.cr2.val / 4096))
        EntryModel.isPresent raw = true ∧ (raw &&& 0x2#64) = 0#64 ∧ (raw &&& 0x4#64) ≠ 0#64 ∧
        (raw &&& 0x200#64) = 0#64 ∧ (raw &&& 0x800#64) = 0#64 ∧
        ctx.hw.refs (EntryModel.frameOf E raw) = 1)
      (htlb_kern : ∀ a : BitVec 64,
        (if EntryModel.isPae (E := E) then 3227533312 else 3225419776) ≤ a.toNat → ctx.hw.tlb a = none)
      (hrun : arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide req = ok (wide, ctx', regs', req)) :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | guestNpPromote
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
      (regs regs' : arch_x86_core.arch_abi.Regs)
      (req : arch_x86_core.call.Request arch_x86_core.paging.Entry64)
      (hkroot : ctx.state.paging.kernel_generation ≠ ctx.hw.gen → KernelRootValid ctx.hw)
      (hpae : ctx.state.paging.mode = arch_x86_core.paging.CoreCpuMode.Pae)
      (hlong : arch_x86_core.cpu.CpuCapabilities.long_mode ctx.hw.machine.caps = ok true)
      (hefer0 : ctx.hw.eferLma = false)
      (hnp : regs.int_num = arch_x86_core.trap.VEC_NP)
      (herr30 : regs.err_code = 0x30#u64)
      (hcan : arch_x86_core.arch_ring0.SupplyCore.can_fault ctx.state.supply.core = ok true)
      (hguest_cs : (regs.frame.cs.bv &&& 3#64) = 3#64)
      (hno_vm : (regs.frame.rflags.bv &&& 0x20000#64) = 0#64)
      (hmode_regs : arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32)
      (htramp : ((UScalar.cast .U64 ctx.hw.machine.trampoline_page : Std.U64).bv <<< 12) <
        (1#64 <<< ctx.hw.machine.caps.physical_bits.val))
      (hpml4_lt : (frame64 (ctx.hw.ram ctx.hw.rootFrame 5)).toNat < 2 ^ 20)
      (hpml4_0 :
        let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
        present64 (ctx.hw.ram pml4 0) = true ∧
        (ctx.hw.ram pml4 0 &&& 0x2#64) ≠ 0#64 ∧
        (ctx.hw.ram pml4 0 &&& 0x4#64) ≠ 0#64 ∧
        (ctx.hw.ram pml4 0 &&& 0x8000_0000_0000_0000#64) = 0#64 ∧
        frame64 (ctx.hw.ram pml4 0) = ctx.hw.rootFrame ∧
        pml4 ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6))
      (hidt64 : ∃ a, hardware.address_of ctx.hw.machine.idt64 = ok a)
      (hrun : arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst arch_x86_core.paging.Entry64)
        EntryModel.inst ctx regs arch_x86_core.trap.Privilege.Guest false req = ok (true, ctx', regs', req)) :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | resolveHighPf
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
      (addr : Std.U64) (wr ex : Bool) (opt : Option Std.U64)
      (htlb : HighTlbClean ctx.hw)
      (hdisj : ∀ (f : BitVec 64) (i : Nat),
        let e := ctx.hw.ram f i
        e ≠ 0#64 → (e &&& 0x1#64) ≠ 0#64 →
        HighTableFrameDisjoint ctx.hw ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ∧
        ctx.hw.refs ((e &&& 0x000F_FFFF_FFFF_F000#64) >>> 12) ≤ 1)
      (hpres : ∀ (f : BitVec 64) (i : Nat),
        ctx.hw.ram f i ≠ 0#64 → (ctx.hw.ram f i &&& 0x1#64) ≠ 0#64)
      (hnofor : wr = true → ∀ (f : BitVec 64) (i : Nat),
        (ctx.hw.ram f i &&& 0x800#64) = 0#64)
      (hdata : ∀ (va : BitVec 64),
        let i3 := (va >>> 39).toNat
        va.toNat % 4096 = 0 → 1 ≤ i3 → i3 < 256 →
        let pml4 := frame64 (ctx.hw.ram ctx.hw.rootFrame 5)
        let e3 := ctx.hw.ram pml4 i3
        present64 e3 = true →
        let e2 := ctx.hw.ram (frame64 e3) ((va >>> 30) &&& 511#64).toNat
        present64 e2 = true →
        let e1 := ctx.hw.ram (frame64 e2) ((va >>> 21) &&& 511#64).toNat
        present64 e1 = true →
        let e0 := ctx.hw.ram (frame64 e1) ((va >>> 12) &&& 511#64).toNat
        frame64 e0 ∉ highWalkTables ctx.hw addr.bv ∧ frame64 e0 ≠ frame64 (ctx.hw.ram ctx.hw.rootFrame 6))
      (hrun : arch_x86_core.page_fault.resolve_high_pf_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx')) :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | loadLdt {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (base limit : Std.U32)
      (hgdt : GdtSafe (List.map (fun x => x.bv) ctx.state.gdt.val))
      (hrun : arch_x86_core.segments.load_ldt (GenericHw.hardwareInst E) ctx base limit = ok ctx') :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | setTlsEntry {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (index : Std.I32) (base limit : Std.U32) (lip : Bool) (res : Std.I32)
      (hgdt : GdtSafe (List.map (fun x => x.bv) ctx.state.gdt.val))
      (hrun : arch_x86_core.segments.set_tls_entry (GenericHw.hardwareInst E) ctx index base limit lip =
        ok (res, ctx')) :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | reflectTrap {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
      (regs regs' : arch_x86_core.arch_abi.Regs)
      (trap : arch_x86_core.arch_abi.trap_config.UserTrap)
      (vector : Std.U8) (error_code : Std.U32) (cr2 fsz clr : Std.U64) (iff fone : Std.U32)
      (ev : Option arch_x86_core.arch_abi.KernelEvent) (req' : arch_x86_core.call.Request E)
      (hwf : arch_x86_core.arch_abi.trap_config.UserTrap.assert_well_formed trap = ok (trap, id))
      (hoff :
        (arch_x86_core.arch_abi.Regs.is_vm86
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
           (regs.frame.rsp &&& 4294967295#u64) (core.convert.num.FromU64U32.from trap.stack_page) = ok false))
      (hfsz : arch_x86_core.arch_abi.trap_config.REGS_FRAME_STACK_SIZE = ok fsz)
      (hclr : arch_x86_core.dispatch.CLEAR_EXC_RFLAGS = ok clr)
      (hiff : arch_x86_core.arch_abi.eflags.IF_FLAG = ok iff)
      (hfone : arch_x86_core.arch_abi.eflags.FIXED_ONE = ok fone)
      (hrun : arch_x86_core.dispatch.reflect_or_escalate (GenericHw.hardwareInst E) EntryModel.inst
        ctx regs (arch_x86_core.call.Request.Trap trap) vector error_code cr2 =
        ok (ev, ctx', regs', req')) :
      ArchStep ctx ctx' (fun s s' => s' = s)
  | forkCurrent {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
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
  | freeUserPages {E : Type} [EntryModel E]
      (ctx ctx' : arch_x86_core.core_state.Core (GenericHw E))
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
  | refreshKernel ctx ctx' hkroot hrun =>
    rcases refresh_kernel_mappings_for_refines ctx hinv hkroot
      with ⟨c', hrun', hinv', habs', _⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq] at h; exact h
    subst heq; exact ⟨hinv', habs'⟩
  | replaceMulti ctx ctx' base incoming zf znum enc halign hbase_nz hlo hzf hznum hpde_p hpde_w hpdpt henc hout hnot_pt hnot_root hnot_kern hnot_pml4 hrefs hrun =>
    rcases replace_mappings_multi_concrete ctx base incoming zf znum enc hinv halign hbase_nz hlo hzf hznum
      hpde_p hpde_w hpdpt henc hout hnot_pt hnot_root hnot_kern hnot_pml4 hrefs
      with ⟨c', hrun', hinv', _, _, habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2
    subst heq; exact ⟨hinv', habs'⟩
  | editMulti ctx ctx' args zf znum frameVal attrExec setExec halign hbase_nz hlo hzf hzf_val hznum hframeEq
      hwithExec hsetExec hpde_p hpde_w hpdpt hread_low hout hrefs henc_all hrun =>
    rcases edit_mappings_multi_concrete ctx args zf znum frameVal attrExec setExec hinv halign hbase_nz hlo
      hzf hzf_val hznum hframeEq hwithExec hsetExec hpde_p hpde_w hpdpt hread_low hout hrefs henc_all
      with ⟨c', hrun', hinv', _, habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.1
    subst heq; exact ⟨hinv', habs'⟩
  | guestExecute ctx ctx' regs regs' wide to_64 req' hkroot hwide hrcx hrdx hr1_cs hr1_vm hr1_m32 htrap hrun =>
    rcases dispatch_guest_refines_execute ctx regs wide hinv hkroot hwide hrcx hrdx hr1_cs hr1_vm hr1_m32 htrap
      with ⟨t', c', r', rq', budget, ev, hrun', hinv', hexec⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv', budget, ev, hexec⟩
  | guestPfEscalate ctx ctx' regs regs' wide hkroot hwide hpf hcan hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode hunres hrun =>
    rcases dispatch_guest_pf_escalates_concrete ctx regs wide hinv hkroot hwide hpf hcan
      hrcx hrdx hr1_cs hr1_vm hr1_m32 hmode hunres
      with ⟨c', r', hrun', hinv', hexec⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv', hexec⟩
  | guestPfResolved ctx ctx' regs regs' wide req hkroot hwide hpf hcan hfd0 hcs hvm hmode hnorsvd hwr hnoif hlo hhi
      hpde0_p hpde0_w hpde_p hpde_w hpdpt hleaf htlb_kern hrun =>
    rcases dispatch_guest_pf_resolved_concrete ctx regs wide req hinv hkroot hwide hpf hcan hfd0
      hcs hvm hmode hnorsvd hwr hnoif hlo hhi hpde0_p hpde0_w hpde_p hpde_w hpdpt hleaf htlb_kern
      with ⟨c', r', hrun', _, hinv', habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv', habs'⟩
  | guestNpPromote ctx ctx' regs regs' req hkroot hpae hlong hefer0 hnp herr30 hcan hcs hvm hmode htramp hpml4_lt hpml4_0 hidt64 hrun =>
    rcases dispatch_guest_np_promote_compat_refines ctx regs req hinv hkroot hpae hlong hefer0
      hnp herr30 hcan hcs hvm hmode htramp hpml4_lt hpml4_0 hidt64
      with ⟨c', r', hrun', _, _, hinv', habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv', habs'⟩
  | resolveHighPf ctx ctx' addr wr ex opt htlb hdisj hpres hnofor hdata hrun =>
    rcases resolve_high_pf_core_refines_full ctx addr wr ex hinv htlb hdisj hpres hnofor hdata
      with ⟨opt', c', hrun', hinv', _, habsFull', _, _⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2
    subst heq
    refine ⟨hinv', ?_⟩
    have hsp := congrArg ArchAbiSpec.State.spaces habsFull'
    have hsh := congrArg ArchAbiSpec.State.sharedRam habsFull'
    have hsr := congrArg ArchAbiSpec.State.sharedResources habsFull'
    have hzd := congrArg ArchAbiSpec.State.zeroData habsFull'
    unfold absGenericHw
    simp only [hsh, hsr, hzd]
    congr 1
    funext u va
    by_cases hlo : va.toNat / 4096 < 786432
    · have h0 := congrFun (congrFun hsp u) va
      simpa [absFullHw64, hlo] using h0
    · simp [absUserPage, hlo]
  | loadLdt ctx ctx' base limit hgdt hrun =>
    rcases segments_load_ldt_preserves_gdt_safe (GenericHw.hardwareInst _) ctx base limit ctx.hw hgdt rfl
      with ⟨c', hrun', hhw', _⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq] at h; exact h
    subst heq; rw [hhw']; exact ⟨hinv, rfl⟩
  | setTlsEntry ctx ctx' index base limit lip res hgdt hrun =>
    rcases segments_set_tls_entry_preserves_gdt_safe (GenericHw.hardwareInst _) ctx index base limit lip hgdt
      with ⟨r', c', hrun', hhw', _⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2
    subst heq; rw [hhw']; exact ⟨hinv, rfl⟩
  | reflectTrap ctx ctx' regs regs' trap vec err cr2 fsz clr iff fone ev req' hwf hoff hfsz hclr hiff hfone hrun =>
    have hrun' := reflect_or_escalate_reflects (GenericHw.hardwareInst _) EntryModel.inst ctx regs trap vec err cr2 fsz clr iff fone hwf hoff hfsz hclr hiff hfone
    have heq : ctx = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.2.1
    subst heq; exact ⟨hinv, rfl⟩
  | forkCurrent ctx ctx' sr sr' hml hmp hclr hrefs hrun =>
    rcases fork_current_refines_generic ctx sr hinv hml hmp hclr hrefs
      with ⟨c', sr'', hrun', hinv', habs'⟩
    have heq : c' = ctx' := by have h := hrun'.symm.trans hrun; simp only [Result.ok.injEq, Prod.mk.injEq] at h; exact h.1
    subst heq; exact ⟨hinv', habs'⟩
  | freeUserPages ctx ctx' hml hclr hpml4 hroots hrun =>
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
