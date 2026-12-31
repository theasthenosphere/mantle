/* Freestanding MantleOS native-ABI loader. MODEL_NAME, FEATURES, NATIVE_PATH
 * and NATIVE_OFFSET are supplied by the probe. The model comes from FAT at
 * runtime. Output is two little-endian u64 values: unsigned 32-bit read status
 * and the classifier result. The native ABI reports errors as signed i32.
 */
.intel_syntax noprefix
.section .note.ubmeta,"a",@note
.balign 4
.long 8, 16, 1
.asciz "UBELoER"
.long 1, 0, 23, 0

.section .text,"ax",@progbits
.global _start
.type _start,@function
_start:
    and rsp, -16
    sub rsp, 128
    /* Native syscall 30 reads a root 8.3 file, bounded to 40 bytes. */
    lea rdi, [rip + model_name]
    mov rsi, rsp
    mov edx, 40
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 48], rax
    mov qword ptr [rsp + 56], 255
    cmp eax, 40
    jne emit
    /* SysV six-register call into the actual Anvil-compiled decoder. */
    mov edi, FEATURES
    mov rsi, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    mov rcx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    mov r9, qword ptr [rsp + 32]
    call native_entry
    mov qword ptr [rsp + 56], rax
emit:
    mov eax, 1
    mov edi, 1
    lea rsi, [rsp + 48]
    mov edx, 16
    int 0x80
    cmp eax, 16
    jne failed
    mov edi, dword ptr [rsp + 56]
    mov eax, 0
    int 0x80
failed:
    mov edi, 253
    mov eax, 0
    int 0x80
    ud2
.size _start, .-_start
model_name:
    .asciz MODEL_NAME
.balign 16
native_text:
    .incbin NATIVE_PATH
.set native_entry, native_text + NATIVE_OFFSET
.section .note.GNU-stack,"",@progbits
