%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x51525354",
    "RBX": "0x41424344",
    "RCX": "0x61626364"
  },
  "Mode": "32BIT",
  "Env": { "FEX_SMCCHECKS": "full" }
}
%endif

; With full SMC checks, FEX compares the code with what it translated before it runs each instruction.
; Both the comparison in generated code and the expected bytes have to come from where the guest's memory is.

mov esp, 0xe0001000

call function
mov ebx, eax

; Change a block that was translated and executed before.
mov dword [function + 1], 0x51525354
call function

; Change the next instruction, in the same block.
mov dword [next + 1], 0x61626364
next:
mov ecx, 0x71727374

hlt

align 32
function:
mov eax, 0x41424344
ret
