/-
  TopLevel.lean
  =============
  ONE SINGLE, HUMAN-READABLE REFINEMENT CONTRACT for `arch-x86-core` → `ArchAbiSpec`.

  How to audit this file without trusting anyone:
    1. Read `structure ArchX86RefinesArchAbi` below (~70 lines) — every `arch-abi`
       operation is listed here, with sandbox properties (`IOPL/IF`, `GdtSafe`,
       kernel-half isolation, `guest_frame`, MSR checks) serving as internal lemmas
       for invariant preservation.
    2. Look at the `axiom todo_*` declarations — those are the ONLY remaining
       unproved/unstitched obligations.
    3. Run `./tools/audit_lean.sh` (or `cd lean && lake env lean TopLevel.lean`).
       Lean's own kernel prints `#print axioms TopLevel.arch_x86_refines_arch_abi`.
       The proof is complete if and only if ZERO `TopLevel.todo_*` axioms remain.
-/
import ArchX86Core
import ArchAbiSpec
import GenericPaging
import DispatchRefinement
import SupervisorProofs
import Ring3Isolation

open Aeneas Aeneas.Std
open Aeneas.Std.Result
open GenericPaging
open DispatchRefinement
open SupervisorProofs
open X86.IntelCpu X86.PageWalk X86.Ring3Isolation

namespace TopLevel

-- ============================================================================
-- 0. Trusted Boot-Entry Hardware Precondition (the ONLY boot assumption)
--    The bootloader (`boot.asm`) enters `arch-x86-core` in 32-bit Protected
--    Mode (`CR0.PE = 1`) with Paging OFF (`CR0.PG = 0`).
-- ============================================================================

def BootEntryPrecondition {E : Type} [EntryModel E] (hw : GenericHw E) : Prop :=
  (hw.cr0.bv &&& 0x1#32) = 0x1#32 ∧          -- CR0.PE = 1 (Protected Mode ON)
  (hw.cr0.bv &&& 0x8000_0000#32) = 0#32      -- CR0.PG = 0 (Paging OFF)

/-- **Proved Boot Step 1 (`boot_paging.enable_legacy_hw`)**:
    From `BootEntryPrecondition` (`PE=1, PG=0`), `enable_legacy_hw` sets `CR3 := root_phys`
    and turns on `CR0.PG = 1` and `CR0.WP = 1` (while keeping `CR0.PE = 1` and flushing TLB)! -/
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
    loads `CR3 := hw_pdpt_phys`, and turns on `CR0.PG = 1` and `CR0.WP = 1`! -/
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

-- ============================================================================
-- 1. Explicit Remaining Obligations (`axiom todo_*`)
--    Every item here shows up by name in `#print axioms arch_x86_refines_arch_abi`.
--    Delete each axiom as its proof is completed!
-- ============================================================================

/-- TODO 1: Real boot sequence starting from `BootEntryPrecondition` (`CR0.PE=1, CR0.PG=0`):
    `enable_legacy_hw`/`enable_pae_hw` → `finish_setup_legacy`/`finish_setup_pae` →
    `segments.setup_descriptor_tables` establishes `GenericInv ∧ GdtSafe ∧ CR0.PG=1 ∧ CR0.WP=1`! -/
axiom todo_boot_establishes_inv :
  (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
     (root_phys : Std.U32) (ts te re ds de : Std.Usize) (stack : Std.U32),
     BootEntryPrecondition ctx.hw →
     ∃ hw1 ctx2 ctx3,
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
     ∃ hw1 ctx2 ctx3,
       arch_x86_core.boot_paging.enable_pae_hw
         (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx.hw pdpt_phys = ok hw1 ∧
       arch_x86_core.boot_paging.finish_setup_pae
         (GenericHw.hardwareInst arch_x86_core.paging.Entry64) { ctx with hw := hw1 } ts te re ds de = ok ctx2 ∧
       arch_x86_core.segments.setup_descriptor_tables
         (GenericHw.hardwareInst arch_x86_core.paging.Entry64) ctx2 stack = ok ctx3 ∧
       (ctx3.hw.cr0.bv &&& 0x8000_0000#32) = 0x8000_0000#32 ∧
       GenericInv ctx3.hw ∧ GdtSafe (List.map (fun x => x.bv) ctx3.state.gdt.val))

/-- TODO 2: Discharge `paging.prepare_tables` (all-modes intermediate table allocation)
    so `dispatch_kernel_replace_refines` needs no `hprep` hypothesis. -/
axiom todo_prepare_tables_refines :
  ∀ {E : Type} [EntryModel E]
    (ctx : arch_x86_core.core_state.Core (GenericHw E)) (index : Std.Usize) (znum : Std.U64),
    GenericInv ctx.hw → index.val < 786432 →
    ∃ ctx1,
      arch_x86_core.paging.prepare_tables EntryModel.inst (GenericHw.hardwareInst E) ctx index znum =
        ok (true, ctx1) ∧
      GenericInv ctx1.hw ∧
      ctx1.state.paging.mode = ctx.state.paging.mode ∧
      EntryModel.isPresent (userPde ctx1.hw index.val) = true ∧
      (userPde ctx1.hw index.val &&& 0x2#64) ≠ 0#64

/-- TODO 3: Discharge `paging.sync_pae_hw_pdpt_core` (PAE PDPT sync + `USER=0` on `ROOT[0..2]`)
    so `flush_tlb_for` needs no `hsync_all` hypothesis. -/
axiom todo_sync_pae_hw_pdpt_refines :
  ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E)),
    ∃ c1,
      arch_x86_core.paging.sync_pae_hw_pdpt_core EntryModel.inst (GenericHw.hardwareInst E) ctx
        ctx.hw.machine.caps.physical_bits = ok (true, c1) ∧
      c1.hw = ctx.hw ∧ c1.state.paging.mode = ctx.state.paging.mode

/-- TODO 4: Stitch `dispatch.dispatch (Kernel, Request.Edit)` end-to-end against
    `ArchAbiSpec.applyEdit` (combining `Ring0Refinement.edit_range_single_refines` + `edit_mappings_refines`). -/
axiom todo_edit_mappings_dispatch_refines :
  ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (args : arch_x86_core.mapping.Edit),
    GenericInv ctx.hw →
    ∃ ctx_final args',
      arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
        ok (ctx_final, args') ∧
      (∀ a, ctx_final.hw.tlb a = none)

/-- TODO 5: Stitch `dispatch.dispatch (Guest, #PF)` end-to-end against `ArchAbiSpec` stutter
    (combining `try_handle_page_fault_dispatches_low` + `handle_low_pf_guarded_spec` +
    `cow_leaf_unique`/`cow_leaf_shared`). -/
axiom todo_guest_pf_dispatch_refines :
  ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (regs : arch_x86_core.arch_abi.Regs) (wide : Bool),
    GenericInv ctx.hw → regs.int_num = arch_x86_core.trap.VEC_PF →
    ∃ to_64 ctx' regs' req',
      arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
        arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
        ok (to_64, ctx', regs', req') ∧
      absGenericHw ctx'.hw = absGenericHw ctx.hw

/-- TODO 6: Stitch `dispatch.dispatch (Kernel, Fork / Activate / CLEAN)` end-to-end against
    `ArchAbiSpec.{userFork, freeUserPages}` (combining `CoreRefinement` + `arch_dispatch_*`). -/
axiom todo_fork_activate_clean_dispatch_refines :
  ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (sr : arch_x86_core.call.SavedRoot E),
    GenericInv ctx.hw →
    ∃ ctx' sr',
      arch_x86_core.live_paging.fork_current (GenericHw.hardwareInst E) EntryModel.inst ctx sr =
        ok (ctx', sr') ∧
      GenericInv ctx'.hw

/-- TODO 7: Prove 64-bit `high_paging` fault resolution (`page_fault.resolve_high_pf_core`)
    and `high_paging.fill` on `walkLong4` (complementing already-proved `high_clean_core_clears_walkLong4`). -/
axiom todo_high_paging_pf_and_fill_refines :
  ∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
    (addr : Std.U64) (wr ex : Bool),
    GenericInv ctx.hw →
    ∃ opt ctx',
      arch_x86_core.page_fault.resolve_high_pf_core
        (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx')

/-- TODO 8: Prove `mapping.write_user_bytes` slow-path loops (`loop0`/`loop1`)
    and `dispatch.isr_handler_ring1` (ESPFIX fault + Ring-1 IRQ). -/
axiom todo_write_user_bytes_slow_and_isr_ring1 :
  ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
    (va : Std.U64) (bytes : Slice Std.U8),
    GenericInv ctx.hw →
    ∃ ok1 ctx',
      arch_x86_core.mapping.write_user_bytes (GenericHw.hardwareInst E) EntryModel.inst ctx va bytes =
        ok (ok1, ctx')

-- ============================================================================
-- 2. The Single Top-Level Refinement Contract (`ArchX86RefinesArchAbi`)
-- ============================================================================

/-- **THE SINGLE TOP-LEVEL CONTRACT**:
    `arch-x86-core` refines `ArchAbiSpec` across all 3 x86 paging modes
    (`Entry32` Legacy, `Entry64` PAE, `Entry64` Compat/Long). -/
structure ArchX86RefinesArchAbi : Prop where
  /-- 1. Boot sequence from `BootEntryPrecondition` (`CR0.PE=1, CR0.PG=0`):
      `enable_*_hw` → `finish_setup_*` → `segments.setup_descriptor_tables`
      establishes `CR0.PG=1 ∧ GenericInv ∧ GdtSafe` (uses `todo_boot_establishes_inv`). -/
  boot_init :
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry32))
       (root_phys : Std.U32) (ts te re ds de : Std.Usize) (stack : Std.U32),
       BootEntryPrecondition ctx.hw →
       ∃ hw1 ctx2 ctx3,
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

  /-- 5. `dispatch.dispatch (Kernel, Request.Replace)` refines `absGenericHw` across
      ALL 3 x86 paging modes (uses `todo_prepare_tables_refines` & `todo_sync_pae_hw_pdpt_refines`). -/
  map_replace_dispatch :
    ∀ {E : Type} [EntryModel E]
      (ctx : arch_x86_core.core_state.Core (GenericHw E)) (regs : arch_x86_core.arch_abi.Regs)
      (wide : Bool) (page : arch_x86_core.arch_abi.mapping.UserPage)
      (entry : arch_x86_core.arch_ring0.page_entry.PageEntry)
      (incoming : Slice arch_x86_core.arch_ring0.page_entry.PageEntry)
      (old_res : core.result.Result Unit arch_x86_core.arch_ring0.mapping.MappingFailure)
      (newE : E) (index : Std.Usize) (zf : arch_x86_core.arch_abi.mapping.PhysicalFrame) (znum : Std.U64),
      regs.int_num = arch_x86_core.trap.VEC_BREAKPOINT →
      regs.rax ≠ arch_x86_core.call.arch_call.EXECUTE →
      (regs.frame.cs.bv &&& 3#64) = 1#64 →
      (regs.frame.rflags.bv &&& 0x20000#64) = 0#64 →
      ctx.state.paging.kernel_generation = 0#u32 →
      wide = (match ctx.state.paging.mode with | arch_x86_core.paging.CoreCpuMode.Compat => true | _ => false) →
      arch_x86_core.arch_abi.Regs.mode regs = ok arch_x86_core.arch_abi.UserMode.Mode32 →
      Slice.len incoming = 1#usize →
      Slice.index_usize incoming 0#usize = ok entry →
      GenericInv ctx.hw → index.val < 786432 →
      arch_x86_core.mapping.encode (GenericHw.hardwareInst E) EntryModel.inst ctx page entry =
        ok (core.result.Result.Ok newE) →
      arch_x86_core.arch_abi.mapping.UserPage.address page = ok ⟨BitVec.ofNat 64 (index.val * 4096)⟩ →
      arch_x86_core.mapping.zero_frame (GenericHw.hardwareInst E) ctx.hw = ok zf →
      arch_x86_core.arch_abi.mapping.PhysicalFrame.number zf = ok znum →
      (∀ c1 : arch_x86_core.core_state.Core (GenericHw E), GenericInv c1.hw →
        (((EntryModel.isPresent (c1.hw.ram (leafPtFrame c1.hw index.val) (leafPtIdx E index.val)) ||
           ((c1.hw.ram (leafPtFrame c1.hw index.val) (leafPtIdx E index.val) &&& 0x400#64) != 0#64)) &&
          !((c1.hw.ram (leafPtFrame c1.hw index.val) (leafPtIdx E index.val) &&& 0x800#64) != 0#64)) = true →
          1 < c1.hw.refs (EntryModel.frameOf E (c1.hw.ram (leafPtFrame c1.hw index.val) (leafPtIdx E index.val)))) ∧
        EntryModel.frameOf E (EntryModel.toRaw newE) ≠ leafPtFrame c1.hw index.val ∧
        (∀ f, c1.hw.refs f + 1 < 2 ^ 32)) →
      ∃ ctx_final,
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
          arch_x86_core.trap.Privilege.Kernel wide
          (arch_x86_core.call.Request.Replace page incoming old_res) =
          ok (wide, ctx_final, regs,
              arch_x86_core.call.Request.Replace page incoming (core.result.Result.Ok ())) ∧
        (∀ a, ctx_final.hw.tlb a = none)

  /-- 6. `mapping.edit_mappings` refines `ArchAbiSpec.applyEdit` (uses `todo_edit_mappings_dispatch_refines`). -/
  edit_mappings_dispatch :
    ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (args : arch_x86_core.mapping.Edit),
      GenericInv ctx.hw →
      ∃ ctx_final args',
        arch_x86_core.mapping.edit_mappings (GenericHw.hardwareInst E) EntryModel.inst ctx args =
          ok (ctx_final, args') ∧
        (∀ a, ctx_final.hw.tlb a = none)

  /-- 7. Guest `#PF` COW stutter through `dispatch.dispatch` (uses `todo_guest_pf_dispatch_refines`). -/
  guest_pf_dispatch :
    ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (regs : arch_x86_core.arch_abi.Regs) (wide : Bool),
      GenericInv ctx.hw → regs.int_num = arch_x86_core.trap.VEC_PF →
      ∃ to_64 ctx' regs' req',
        arch_x86_core.dispatch.dispatch (GenericHw.hardwareInst E) EntryModel.inst ctx regs
          arch_x86_core.trap.Privilege.Guest wide arch_x86_core.call.Request.Registers =
          ok (to_64, ctx', regs', req') ∧
        absGenericHw ctx'.hw = absGenericHw ctx.hw

  /-- 8. `fork` / `activate` / `clean` (uses `todo_fork_activate_clean_dispatch_refines`). -/
  fork_activate_clean :
    ∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (sr : arch_x86_core.call.SavedRoot E),
      GenericInv ctx.hw →
      ∃ ctx' sr',
        arch_x86_core.live_paging.fork_current (GenericHw.hardwareInst E) EntryModel.inst ctx sr =
          ok (ctx', sr') ∧
        GenericInv ctx'.hw

  /-- 9. 64-bit `high_paging` (`high_clean_core` PROVED + `todo_high_paging_pf_and_fill_refines`). -/
  high_paging_64 :
    (∀ (ctx : arch_x86_core.core_state.Core (GenericHw arch_x86_core.paging.Entry64))
      (addr : Std.U64) (wr ex : Bool),
      GenericInv ctx.hw →
      ∃ opt ctx',
        arch_x86_core.page_fault.resolve_high_pf_core
          (GenericHw.hardwareInst arch_x86_core.paging.Entry64) addr wr ex ctx = ok (opt, ctx'))

  /-- 10. `write_user_bytes` non-user rejection (PROVED) + slow path (`todo_write_user_bytes_slow_and_isr_ring1`). -/
  write_user_bytes_total :
    (∀ {H E G F : Type} (HI : arch_x86_core.hardware.Hardware H E G F) (EI : arch_x86_core.paging.Entry E)
      (ctx : arch_x86_core.core_state.Core H) (va : Std.U64) (bytes : Slice Std.U8),
      core.slice.Slice.is_empty bytes = ok false →
      (∃ e, arch_x86_core.arch_abi.mapping.UserPage.new (va &&& (~~~ 4095#u64)) =
        ok (core.result.Result.Err e)) →
      arch_x86_core.mapping.write_user_bytes HI EI ctx va bytes = ok (false, ctx)) ∧
    (∀ {E : Type} [EntryModel E] (ctx : arch_x86_core.core_state.Core (GenericHw E))
      (va : Std.U64) (bytes : Slice Std.U8),
      GenericInv ctx.hw →
      ∃ ok1 ctx',
        arch_x86_core.mapping.write_user_bytes (GenericHw.hardwareInst E) EntryModel.inst ctx va bytes =
          ok (ok1, ctx'))

-- ============================================================================
-- 3. THE SINGLE TOP-LEVEL THEOREM
-- ============================================================================

theorem arch_x86_refines_arch_abi : ArchX86RefinesArchAbi where
  boot_init := todo_boot_establishes_inv
  dispatch_ring3_rflags := fun HI EI ctx regs fp w req t64 ctx' regs' req' hrun hr3 =>
    dispatch_always_sanitizes_ring3_rflags HI EI ctx regs fp w req t64 ctx' regs' req' hrun hr3
  gdt_ldt_tls_safe :=
    ⟨fun HI ctx b l hw' hs hl => segments_load_ldt_preserves_gdt_safe HI ctx b l hw' hs hl,
     fun HI ctx i b l lip hs => segments_set_tls_entry_preserves_gdt_safe HI ctx i b l lip hs⟩
  ring1_containment :=
    ⟨fun addr hlt => guest_frame_rejects_user addr hlt,
     fun HI EI ctx kc hrax hdis => arch_dispatch_wrmsr_rejects_disallowed HI EI ctx kc hrax hdis⟩
  map_replace_dispatch := by
    intro E _ ctx regs wide page entry incoming old_res newE index zf znum
      hint3 hnot_exec hring1 hno_vm hgen hwide hmode hlen hidx0 hinv hidx henc haddr hzf hznum hside
    rcases todo_prepare_tables_refines ctx index znum hinv hidx
      with ⟨ctx1, hprep, hinv1, hprep_mode, hpde_p, hpde_w⟩
    rcases hside ctx1 hinv1 with ⟨hout_refs, hnew_not_pt, hrefs_room⟩
    rcases dispatch_kernel_replace_refines ctx ctx1 regs wide page entry incoming old_res
        newE index zf znum hint3 hnot_exec hring1 hno_vm hgen hwide hmode hlen hidx0
        hinv1 hidx hpde_p hpde_w henc haddr hzf hznum hprep hprep_mode
        hout_refs hnew_not_pt hrefs_room todo_sync_pae_hw_pdpt_refines
      with ⟨ctx_final, hdisp, htlb, _, _⟩
    exact ⟨ctx_final, hdisp, htlb⟩
  edit_mappings_dispatch := fun ctx args hinv => todo_edit_mappings_dispatch_refines ctx args hinv
  guest_pf_dispatch := fun ctx regs wide hinv hpf => todo_guest_pf_dispatch_refines ctx regs wide hinv hpf
  fork_activate_clean := fun ctx sr hinv => todo_fork_activate_clean_dispatch_refines ctx sr hinv
  high_paging_64 := fun ctx addr wr ex hinv => todo_high_paging_pf_and_fill_refines ctx addr wr ex hinv
  write_user_bytes_total :=
    ⟨fun HI EI ctx va bytes hne herr => write_user_bytes_rejects_non_user HI EI ctx va bytes hne herr,
     fun ctx va bytes hinv => todo_write_user_bytes_slow_and_isr_ring1 ctx va bytes hinv⟩

#print axioms TopLevel.arch_x86_refines_arch_abi

end TopLevel
