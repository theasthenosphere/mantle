/* FAT-backed model loader. Trust anchor is embedded by the caller at build
 * time as eight SHA-256 words in native 8-byte array slots. The FAT file is untrusted.
 * Output is three u64s: read status, authentication status (2 = skipped),
 * and model result. No inference runs until SHA-256 verification succeeds.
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
    lea rdi, [rip + model_name]
    mov rsi, rsp
    mov edx, 40
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 48], rax
    mov qword ptr [rsp + 56], 2
    mov qword ptr [rsp + 64], 255
    cmp eax, 40
    jne emit
    /* Verify the actual bytes read from FAT against the embedded anchor. */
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
    call inference_entry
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
.set inference_entry, native_text + INFERENCE_OFFSET
.section .note.GNU-stack,"",@progbits
