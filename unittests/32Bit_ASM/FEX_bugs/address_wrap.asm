%ifdef CONFIG
{
  "RegData": {
    "RAX": "0x41424344",
    "RBX": "0xffff0000",
    "RCX": "0x51525354",
    "RDX": "0x71727374",
    "RSI": "0x61626364",
    "RDI": "0xe0000010",
    "RBP": "0x81828384",
    "RSP": "0xe0001000"
  },
  "MemoryRegions": {
    "0x100000": "4096"
  },
  "Mode": "32BIT"
}
%endif

; 32-bit addresses wrap at 4GB, whichever part of the address makes it pass the end.

mov dword [0xe0000000], 0x41424344
mov dword [0xe0000004], 0x51525354
mov dword [0xe0000008], 0x61626364
mov dword [0x100000], 0x71727374
mov dword [0x100010], 0x81828384

; Base + displacement
mov ebx, 0xffff0000
mov eax, dword [ebx + 0xe0010000]

; Base + index
mov edx, 0xe0010004
mov ecx, dword [ebx + edx]

; Base + scaled index + displacement
mov edx, 0x3c002000
mov esi, dword [ebx + edx * 4 + 0xf0008008]

; Wraps to the low part of the address space
mov edx, 0x110000
mov edx, dword [ebx + edx]

; The same for a store, a read-modify-write and the stack
mov edi, 0xe0010010
mov dword [ebx + edi], 0
lock add dword [ebx + edi], 0x81828384
mov esp, 0xe0001000
push dword [ebx + edi]
pop ebp
lea edi, [ebx + edi]
cmp ebp, dword [ebx + 0x110010]
mov ebp, dword [edi]
je done
mov ebp, 0
done:
hlt
