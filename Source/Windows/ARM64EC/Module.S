  // Paneport: loads the TEB into a register and clobbers nothing else. The kernel of Apple
  // systems zeroes x18, so the TEB pointer lives in slot 6 (offset 0x30) of the thread's TSD,
  // whose address TPIDRRO_EL0 holds; the low three bits are cleared, because the kernel has
  // kept the CPU number there. See Source/Windows/include/winnt.h.
.macro LOAD_TEB reg
  mrs \reg, tpidrro_el0
  and \reg, \reg, #0xfffffffffffffff8
  ldr \reg, [\reg, #0x30]
.endm

.text
.balign 16

  // __os_arm64x_x64_jump in ARM64EC docs
  // Expects target code address in x9
.globl DispatchJump
DispatchJump:
  str lr, [sp, #-8]! // Push return address to stack, this will be popped by the x86 RET instr.
  b check_target_ec

  // __os_arm64x_dispatch_ret in ARM64EC docs
  // Expects target code address in lr
.globl RetToEntryThunk
RetToEntryThunk:
  mov x9, lr

check_target_ec:
  // Check if target is in fact x86 code
  LOAD_TEB x16
  ldr x16, [x16, #0x60] // TEB->PEB
  ldr x16, [x16, #0x368] // PEB->EcCodeBitMap
  lsr x17, x9, #18
  ldr x16, [x16, x17, lsl #3]
  lsr x17, x9, #12
  lsr x16, x16, x17
  tbnz x16, #0, ExitFunctionEC
  b enter_jit

  // __os_arm64x_dispatch_call_no_redirect in ARM64EC docs
  // Expects target code address in x9, and to be called using a 'blr x16' instruction.
.globl ExitToX64
ExitToX64:
  str lr, [sp, #-8]! // Push return address to stack, this will be popped by the x86 RET instr.

enter_jit:
  // Paneport: native code may have made a system call that wrote to a page with translated code, which ends Wine's watch of
  // the page. FEX has to hear of it before this thread runs translated code again.
  adrp x16, LostCodeWatchCount
  ldr x16, [x16, #:lo12:LostCodeWatchCount]
  ldar w16, [x16]
  adrp x17, HandlingLostCodeWatches
  add x17, x17, #:lo12:HandlingLostCodeWatches
  ldar w17, [x17]
  orr w16, w16, w17
  cbnz w16, handle_lost_code_watches

enter_jit_no_lost_watches:
  LOAD_TEB x17
  ldr x17, [x17, #0x1788] // TEB->ChpeV2CpuAreaInfo
  mov w16, #1
  strb w16, [x17, #0x0] // ChpeV2CpuAreaInfo->InSimulation
  ldr x16, [x17, #0x40] // ChpeV2CpuAreaInfo->EmulatorData[2] - DispatcherLoopTopEnterEC
  br x16 // DispatcherLoopTopEnterEC(RIP:x9, CPUArea:x17)

handle_lost_code_watches:
  // The registers of the call or the return are live here: x9 holds the target, and the rest the guest's volatile registers.
  // SP may be only 8-byte aligned.
  mov x16, sp
  sub x17, x16, #0x190
  and sp, x17, #0xfffffffffffffff0
  stp x16, lr, [sp, #0x0]
  stp x0, x1, [sp, #0x10]
  stp x2, x3, [sp, #0x20]
  stp x4, x5, [sp, #0x30]
  stp x6, x7, [sp, #0x40]
  stp x8, x9, [sp, #0x50]
  stp x10, x11, [sp, #0x60]
  stp x12, x13, [sp, #0x70]
  stp x14, x15, [sp, #0x80]
  stp q0, q1, [sp, #0x90]
  stp q2, q3, [sp, #0xb0]
  stp q4, q5, [sp, #0xd0]
  stp q6, q7, [sp, #0xf0]
  stp q8, q9, [sp, #0x110]
  stp q10, q11, [sp, #0x130]
  stp q12, q13, [sp, #0x150]
  stp q14, q15, [sp, #0x170]
  bl "#HandleLostCodeWatches"
  ldp q14, q15, [sp, #0x170]
  ldp q12, q13, [sp, #0x150]
  ldp q10, q11, [sp, #0x130]
  ldp q8, q9, [sp, #0x110]
  ldp q6, q7, [sp, #0xf0]
  ldp q4, q5, [sp, #0xd0]
  ldp q2, q3, [sp, #0xb0]
  ldp q0, q1, [sp, #0x90]
  ldp x14, x15, [sp, #0x80]
  ldp x12, x13, [sp, #0x70]
  ldp x10, x11, [sp, #0x60]
  ldp x8, x9, [sp, #0x50]
  ldp x6, x7, [sp, #0x40]
  ldp x4, x5, [sp, #0x30]
  ldp x2, x3, [sp, #0x20]
  ldp x0, x1, [sp, #0x10]
  ldp x16, lr, [sp, #0x0]
  mov sp, x16
  b enter_jit_no_lost_watches

  // Invoked by KiUserEmulationDispatcher after e.g. an NtContinue to x86 code
.global BeginSimulation
BeginSimulation:
  LOAD_TEB x17
  ldr x17, [x17, #0x1788] // TEB->ChpeV2CpuAreaInfo
  ldr x16, [x17, #0x8] // ChpeV2CpuAreaInfo->EmulatorStackBase
  mov sp, x16
  ldr x0, [x17, #0x18] // ChpeV2CpuAreaInfo->ContextAmd64
  bl "#SyncThreadContext"
  LOAD_TEB x17
  ldr x17, [x17, #0x1788] // TEB->ChpeV2CpuAreaInfo
  ldr x16, [x17, #0x48] // ChpeV2CpuAreaInfo->EmulatorData[3] - DispatcherLoopTopEnterECFillSRA
  mov x11, #0 // Zero ENTRY_FILL_SRA_SINGLE_INST_REG to avoid single step
  br x16 // DispatcherLoopTopEnterECFillSRA(SingleInst:x10, CPUArea:x17)

  // Called into by FEXCore
  // Expects the target code address in x9
.global ExitFunctionEC
ExitFunctionEC:
  // Clear any the AFP NEP and AH bits in FPCR as native code won't expect their behaviour.
  mrs x17, fpcr
  and x17, x17, #~6 // NEP + AH
  msr fpcr, x17
  LOAD_TEB x17
  ldr x17, [x17, #0x1788] // TEB->ChpeV2CpuAreaInfo
  strb wzr, [x17, #0x0] // ChpeV2CpuAreaInfo->InSimulation
  ldr x17, [x17, #0x20] // ChpeV2CpuAreaInfo->SuspendDoorbell
  ldr w17, [x17]
  cbnz w17, ExitFunctionSuspendPoint

.global ExitFunctionSuspendResumePoint
ExitFunctionSuspendResumePoint:
  // Either return to an exit thunk (return to ARM64EC function) or call an entry thunk (call to ARM64EC function).
  // It is assumed that a 'blr x16' instruction is only ever used to call into x86 code from an exit thunk, and that all
  // exported ARM64EC functions have a 4-byte offset to their entry thunk immediately before their first instruction.
  mov x17, x9
  mov w16, #0x200
  movk w16, #0xd63f, lsl 16 // blr x16
  ldursw x5, [x17, #-0x4] // Load either the entry thunk offset or the calling instruction.
  cmp w5, w16
  beq ret_sp_aligned

  and x5, x5, #-0x4
  add x17, x17, x5 // Resolve entry thunk address.

  mov x4, sp
  tbz x4, #3, ret_sp_misaligned
  ldr lr, [x4], #0x8 // Pop the return address into lr.
  mov sp, x4

ret_sp_aligned:
  br x17

ret_sp_misaligned:
  // In the case of the x64 caller leaving sp only 8-byte aligned, leave the return address on the stack to keep 16-byte
  // alignment and have the callee return to an x86 ret instruction. FEX can then return to the actual caller keeping
  // the misaligned RSP.
  adrp lr, X64ReturnInstr
  ldr lr, [lr, #:lo12:X64ReturnInstr]
  br x17

.global ExitFunctionSuspendPoint
ExitFunctionSuspendPoint:
  brk #0xCAFE
  // Resume will jump back to `ExitFunctionSuspendResumePoint`

  // This table will contain all of the possible SVC #x instructions that we might need.
  // We index into this table in DIRECT_SYSCALL_WRAPPER based on the syscall number we find
  // by parsing the table __arm64ec_syscall_ffs from NTDLL.
#define SYSCALL_TABLE_ENTRIES 512
.global SyscallTable
SyscallTable:
  .set SyscallId, 0
  .rept SYSCALL_TABLE_ENTRIES
    svc #SyscallId
    ret
    .set SyscallId, SyscallId + 1
  .endr
.global SyscallTableEnd
SyscallTableEnd:

  // Makes a wrapper for calling a system call directly, skipping the usual ntdll thunks
#define HASH #
#define DIRECT_SYSCALL_WRAPPER(Name, WineIdName) \
  .global Name; \
  Name:; \
    adrp x16, WineSyscallDispatcher; \
    ldr x16, [x16, HASH:lo12:WineSyscallDispatcher]; \
    cbz x16, 1f; \
    mov x9, x30; \
    adrp x8, WineIdName; \
    ldr x8, [x8, HASH:lo12:WineIdName]; \
    blr x16; \
    ret; \
  1:; \
    adrp x16, SyscallTable; \
    add x16, x16, HASH:lo12:SyscallTable; \
    adrp x17, WineIdName; \
    ldr x17, [x17, HASH:lo12:WineIdName]; \
    add x16, x16, x17, lsl HASH 3; \
    br x16

  // Allows for continuing from a full native context, as the NTDLL NtContinue export takes in an x64 context with EC and
  // the conversion to that loses the ARM64EC ABI-disallowed registers that FEX uses.
DIRECT_SYSCALL_WRAPPER("#NtContinueNative", WineNtContinueSyscallId)
DIRECT_SYSCALL_WRAPPER("#NtRaiseExceptionNative", WineNtRaiseExceptionSyscallId)

  // Both of these are wrapped as FEX needs them to setup its call checker at startup time and their NTDLL thunks could
  // already be patched by then (and because the call checker isn't installed, their patched x86 versions would be invoked
  // when called by FEX).
DIRECT_SYSCALL_WRAPPER("#NtAllocateVirtualMemoryNative", WineNtAllocateVirtualMemorySyscallId)
DIRECT_SYSCALL_WRAPPER("#NtProtectVirtualMemoryNative", WineNtProtectVirtualMemorySyscallId)

  // A replacement for the standard ARM64EC call checker that ignores any FFS patches and always redirects to a function's
  // native implementation. As the only library FEX calls into is NTDLL, this is done using a LUT generated at init time.
  // Expects the FFS address in x11, exit thunk address in x10 (unused) and it's own address in x9. Return address is in x11.
.global "CheckCall"
"CheckCall":
  adrp x9, NtDllBase
  ldr x9, [x9, #:lo12:NtDllBase]
  subs x16, x11, x9
  b.lo end
  adrp x17, NtDllRedirectionLUTSize
  ldr w17, [x17, #:lo12:NtDllRedirectionLUTSize]
  cmp x16, x17
  b.hs end
  adrp x17, NtDllRedirectionLUT
  ldr x17, [x17, #:lo12:NtDllRedirectionLUT]
  ldr w11, [x17, x16, lsl #2]
  add x11, x11, x9
end:
  ret

  // Expects target address in x0, and the SP to set in x1
.global "#JumpSetStack"
"#JumpSetStack":
  mov sp, x1
  br x0
