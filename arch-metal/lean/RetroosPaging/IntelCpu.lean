import RetroosPaging.PageWalk

/-!
# Independent Intel SDM Vol. 3A 7-Primitive CPU Model

Models the x86-64 hardware privilege, segmentation, interrupt-gate, I/O-bitmap,
and MMU checks directly from Intel SDM Vol. 3A Chapters 3, 4, 5, 6, and 7,
with ZERO knowledge of RetroOS internals.

Every x86-64 instruction funnels through one of 7 hardware primitives (`CpuInstr`):
  1. `aluOp`        — pure register/ALU/SIMD/near-branch
  2. `memWrite`     — linear store through `PageWalk` (`walkLegacy`/`walkPae`/`walkLong4`)
  3. `loadDataSeg`  — `MOV/POP DS/ES/FS/GS/SS`
  4. `farTransfer`  — `CALL/JMP FAR` (code segments + call gates)
  5. `softInt`      — `INT n` (IDT gate DPL + target selector)
  6. `ioPortOp`     — `IN`/`OUT` (IOPL + TSS IOPB)
  7. `cliStiOp`     — `CLI`/`STI` (IOPL)
  8. `cpl0Op`       — `HLT`/`LGDT`/`LIDT`/`LLDT`/`LTR`/`MOV CR*`/`WRMSR`/`INVLPG`
-/

namespace RetroosPaging.IntelCpu

open RetroosPaging.PageWalk

-- ============================================================================
-- 1. Intel SDM Vol. 3A Raw Descriptor & Gate Decoders
-- ============================================================================

def descPresent (d : BitVec 64) : Bool :=
  ((d >>> 47) &&& 1#64) != 0#64

def descDpl (d : BitVec 64) : Nat :=
  ((d >>> 45) &&& 3#64).toNat

/-- `S = 1` means user code/data segment; `S = 0` means system descriptor (TSS/LDT/gate). -/
def descIsUserSeg (d : BitVec 64) : Bool :=
  ((d >>> 44) &&& 1#64) != 0#64

def descType (d : BitVec 64) : Nat :=
  ((d >>> 40) &&& 0xF#64).toNat

def descIsCode (d : BitVec 64) : Bool :=
  descIsUserSeg d && ((descType d &&& 8) != 0)

def descIsConforming (d : BitVec 64) : Bool :=
  descIsCode d && ((descType d &&& 4) != 0)

def descIsReadableCode (d : BitVec 64) : Bool :=
  descIsCode d && ((descType d &&& 2) != 0)

def descIsData (d : BitVec 64) : Bool :=
  descIsUserSeg d && ((descType d &&& 8) == 0)

/-- Intel SDM Vol. 3A Table 3-2: 16-bit (0x4) or 32/64-bit (0xC) Call Gate (`S = 0`). -/
def descIsCallGate (d : BitVec 64) : Bool :=
  !descIsUserSeg d && (descType d == 0x4 || descType d == 0xC)

def descIsLong (d : BitVec 64) : Bool :=
  ((d >>> 53) &&& 1#64) != 0#64

def descIsDefault32 (d : BitVec 64) : Bool :=
  ((d >>> 54) &&& 1#64) != 0#64

/-- Raw 8-byte IDT gate fields (same layout for 32-bit IDT and low 64 bits of 64-bit IDT). -/
def gatePresent (g : BitVec 64) : Bool :=
  ((g >>> 47) &&& 1#64) != 0#64

def gateDpl (g : BitVec 64) : Nat :=
  ((g >>> 45) &&& 3#64).toNat

def gateType (g : BitVec 64) : Nat :=
  ((g >>> 40) &&& 0xF#64).toNat

def gateSelector (g : BitVec 64) : BitVec 16 :=
  BitVec.ofNat 16 ((g >>> 16) &&& 0xFFFF#64).toNat

def gateOffset32 (g : BitVec 64) : BitVec 32 :=
  BitVec.setWidth 32 (g &&& 0xFFFF#64) ||| (BitVec.setWidth 32 ((g >>> 48) &&& 0xFFFF#64) <<< 16)

-- ============================================================================
-- 2. Selector Lookup & Hardware Page-Walk Dispatch
-- ============================================================================

def selTi (sel : BitVec 16) : Bool :=
  ((sel >>> 2) &&& 1#16) != 0#16

def selRpl (sel : BitVec 16) : Nat :=
  (sel &&& 3#16).toNat

def selIdx (sel : BitVec 16) : Nat :=
  (sel >>> 3).toNat

def lookupDesc (gdt ldt : List (BitVec 64)) (sel : BitVec 16) : Option (BitVec 64) :=
  let idx := selIdx sel
  if selTi sel then
    ldt[idx]?
  else if idx == 0 then
    none
  else
    gdt[idx]?

inductive PagingMode where
  | legacy32
  | pae32
  | long64
  deriving DecidableEq

/-- Execute the Intel SDM Vol. 3A Ch. 4 hardware page walk for the active paging mode. -/
def hwWalk (mode : PagingMode) (mem : PhysMem) (cr3 : BitVec 64)
    (paePdpt : Fin 4 → BitVec 64) (va : BitVec 64) (acc : Access) : Option (BitVec 64) :=
  match mode with
  | .legacy32 => (walkLegacy mem cr3 (BitVec.ofNat 32 va.toNat) acc).map Prod.fst
  | .pae32    => (walkPae mem paePdpt (BitVec.ofNat 32 va.toNat) acc).map Prod.fst
  | .long64   => (walkLong4 mem cr3 va acc).map Prod.fst

-- ============================================================================
-- 3. CPU Architectural State & 7 Hardware Primitives
-- ============================================================================

structure CpuState where
  cpl        : Nat
  rflags     : BitVec 64
  cs         : BitVec 16
  ds         : BitVec 16
  gdt        : List (BitVec 64)
  ldt        : List (BitVec 64)
  idt        : List (BitVec 64)
  iopb       : List UInt8
  pagingMode : PagingMode
  cr3        : BitVec 64
  paePdpt    : Fin 4 → BitVec 64
  nxe        : Bool
  phys       : PhysMem
  ram        : BitVec 64 → Nat

def rflagsIopl (rflags : BitVec 64) : Nat :=
  ((rflags >>> 12) &&& 3#64).toNat

def rflagsIf (rflags : BitVec 64) : Bool :=
  ((rflags >>> 9) &&& 1#64) != 0#64

/-- Intel SDM Vol. 1 §18.5.2: TSS I/O permission bitmap check.
    A port is permitted iff `port / 8 < iopb.length` AND bit `port % 8` is `0`.
    (Ports beyond the IOPB are unconditionally denied.) -/
def iopbAllows (iopb : List UInt8) (port : Nat) : Bool :=
  match iopb[port / 8]? with
  | none   => false
  | some b => ((b.toNat >>> (port % 8)) &&& 1) == 0

/-- The 7 x86-64 hardware privilege/memory primitives covering the entire ISA. -/
inductive CpuInstr where
  | aluOp       (userFlags : BitVec 64)
  | memWrite    (va : BitVec 64) (val : Nat)
  | loadDataSeg (sel : BitVec 16)
  | farTransfer (sel : BitVec 16) (off : BitVec 64)
  | softInt     (vec : Nat)
  | ioPortOp    (port : Nat)
  | cliStiOp
  | cpl0Op

/-- Result of one hardware step from Ring 3. -/
inductive StepOutcome where
  | ring3      (cpu' : CpuState)
  | trapRing0  (vec : Nat) (targetSel : BitVec 16) (handler : BitVec 32)
  | escaped    (reason : String)

/-- Deliver a hardware exception (e.g., `#GP` = 13, `#PF` = 14) via the IDT. -/
def deliverException (cpu : CpuState) (vec : Nat) : StepOutcome :=
  match cpu.idt[vec]? with
  | none => .escaped "missing IDT exception vector"
  | some g =>
    if gatePresent g then
      .trapRing0 vec (gateSelector g) (gateOffset32 g)
    else
      .escaped "non-present IDT exception gate"

/-- Execute one Intel SDM Vol. 3A hardware step. -/
def step (cpu : CpuState) (instr : CpuInstr) : StepOutcome :=
  match instr with
  | .aluOp userFlags =>
    -- Pure ALU/SIMD/near-branch: cannot alter CPL, IOPL, IF, segments, or memory.
    let privMask : BitVec 64 := 0x0000_0000_0000_3200#64 -- IOPL (12:13) | IF (9)
    let rf' := (cpu.rflags &&& privMask) ||| (userFlags &&& ~~~privMask)
    .ring3 { cpu with rflags := rf' }

  | .memWrite va val =>
    let acc : Access := { user := cpu.cpl == 3, write := true, exec := false, nx := cpu.nxe }
    match hwWalk cpu.pagingMode cpu.phys cpu.cr3 cpu.paePdpt va acc with
    | none => deliverException cpu 14 -- #PF
    | some pframe =>
      let ram' := fun f => if f == pframe then val else cpu.ram f
      .ring3 { cpu with ram := ram' }

  | .loadDataSeg sel =>
    match lookupDesc cpu.gdt cpu.ldt sel with
    | none =>
      -- Loading null selector into DS/ES/FS/GS is architectural and stays in CPL 3.
      if !selTi sel && selIdx sel == 0 then
        .ring3 { cpu with ds := sel }
      else
        deliverException cpu 13 -- #GP
    | some d =>
      if descPresent d && descIsUserSeg d && (descIsData d || descIsReadableCode d) &&
         (descIsConforming d || max cpu.cpl (selRpl sel) ≤ descDpl d) then
        .ring3 { cpu with ds := sel }
      else
        deliverException cpu 13 -- #GP

  | .farTransfer sel _off =>
    match lookupDesc cpu.gdt cpu.ldt sel with
    | none => deliverException cpu 13 -- #GP
    | some d =>
      if descPresent d && descIsCallGate d && max cpu.cpl (selRpl sel) ≤ descDpl d then
        -- A reachable DPL=3 call gate can transfer directly into CPL < 3!
        .escaped "Ring-3 reachable call gate"
      else if descPresent d && descIsCode d then
        if descIsConforming d then
          if descDpl d ≤ cpu.cpl then
            .ring3 { cpu with cs := sel }
          else
            deliverException cpu 13
        else
          if descDpl d == cpu.cpl && selRpl sel ≤ cpu.cpl then
            .ring3 { cpu with cs := sel }
          else
            deliverException cpu 13
      else
        deliverException cpu 13

  | .softInt vec =>
    match cpu.idt[vec]? with
    | none => deliverException cpu 13
    | some g =>
      if !gatePresent g || !(cpu.cpl ≤ gateDpl g) then
        deliverException cpu 13 -- #GP: Ring 3 cannot invoke DPL=0 gate
      else
        let targetSel := gateSelector g
        match lookupDesc cpu.gdt cpu.ldt targetSel with
        | none => deliverException cpu 13
        | some d =>
          if !descPresent d || !descIsCode d then
            deliverException cpu 13
          else if descDpl d == 3 then
            -- Same-privilege Ring-3 trap gate (e.g. direct DOS/DPMI user_trap_gate)
            .ring3 { cpu with cs := targetSel }
          else if descDpl d == 0 then
            .trapRing0 vec targetSel (gateOffset32 g)
          else
            .escaped "IDT gate targets unexpected privilege ring"

  | .ioPortOp port =>
    if cpu.cpl ≤ rflagsIopl cpu.rflags then
      .escaped "Ring 3 bypassed IOPB via IOPL"
    else if iopbAllows cpu.iopb port then
      .ring3 cpu -- Explicitly permitted by kernel IoPolicy
    else
      deliverException cpu 13 -- #GP

  | .cliStiOp =>
    if cpu.cpl ≤ rflagsIopl cpu.rflags then
      .escaped "Ring 3 executed CLI/STI via IOPL"
    else
      deliverException cpu 13 -- #GP

  | .cpl0Op =>
    if cpu.cpl == 0 then
      .escaped "cpl0Op executed at CPL 0"
    else
      deliverException cpu 13 -- #GP

end RetroosPaging.IntelCpu
