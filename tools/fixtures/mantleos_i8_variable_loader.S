/* Read a bounded FAT model, authenticate its exact bytes, then infer.
 * The caller supplies the trusted SHA-256 in compiler-native u32 array slots.
 * Output: u64 read status, u64 authentication (2 = skipped), u64 result.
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
    xor eax, eax
    mov qword ptr [rsp], rax
    mov qword ptr [rsp + 8], rax
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], rax
    mov qword ptr [rsp + 32], rax
    lea rdi, [rip + model_name]
    mov rsi, rsp
    mov edx, 34
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 48], rax
    mov qword ptr [rsp + 56], 2
    mov qword ptr [rsp + 64], 255
    cmp eax, 14
    jb emit
    cmp eax, 34
    ja emit
    /* The top byte of the final argument tags the exact message length. */
    shl rax, 56
    or qword ptr [rsp + 32], rax
    mov rdi, qword ptr [rsp]
    mov rsi, qword ptr [rsp + 8]
    mov rdx, qword ptr [rsp + 16]
    mov rcx, qword ptr [rsp + 24]
    mov r8, qword ptr [rsp + 32]
    lea r9, [rip + trusted_digest]
    call verify_entry
    movzx eax, al
    mov qword ptr [rsp + 56], rax
    test eax, eax
    jz emit
    mov edi, FEATURES
    mov rsi, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    mov rcx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    mov r9, qword ptr [rsp + 32]
    call infer_entry
    mov qword ptr [rsp + 64], rax
emit:
    mov eax, 1
    mov edi, 1
    lea rsi, [rsp + 48]
    mov edx, 24
    int 0x80
    cmp eax, 24
    jne failed
    mov edi, dword ptr [rsp + 64]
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
.balign 8
trusted_digest:
    .incbin TRUSTED_PATH
.balign 16
native_text:
    .incbin NATIVE_PATH
.set verify_entry, native_text + VERIFY_OFFSET
.set infer_entry, native_text + INFER_OFFSET
.section .note.GNU-stack,"",@progbits
