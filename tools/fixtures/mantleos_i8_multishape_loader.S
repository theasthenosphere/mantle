/* Native FAT reader with caller-embedded SHA-256 anchor. The input is exactly
 * 32 or 40 bytes. Verify the corresponding SHA before choosing its model.
 * Output: u64 read status, u64 auth (2 = skipped), u64 result.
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
    cmp eax, 32
    je check32
    cmp eax, 40
    jne emit
    mov r8, qword ptr [rsp + 32]
    jmp check
check32:
    xor r8d, r8d
check:
    mov rdi, qword ptr [rsp]
    mov rsi, qword ptr [rsp + 8]
    mov rdx, qword ptr [rsp + 16]
    mov rcx, qword ptr [rsp + 24]
    lea r9, [rip + trusted_digest]
    cmp qword ptr [rsp + 48], 32
    je call_verify32
    call verify40_entry
    jmp verified
call_verify32:
    call verify32_entry
verified:
    movzx eax, al
    mov qword ptr [rsp + 56], rax
    test eax, eax
    jz emit
    mov edi, FEATURES
    mov rsi, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    mov rcx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    xor r9d, r9d
    cmp qword ptr [rsp + 48], 32
    je call_infer32
    mov r9, qword ptr [rsp + 32]
    call infer40_entry
    jmp inferred
call_infer32:
    call infer32_entry
inferred:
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
.set verify32_entry, native_text + VERIFY32_OFFSET
.set verify40_entry, native_text + VERIFY40_OFFSET
.set infer32_entry, native_text + INFER32_OFFSET
.set infer40_entry, native_text + INFER40_OFFSET
.section .note.GNU-stack,"",@progbits
