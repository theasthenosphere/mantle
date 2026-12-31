/* Bounded FAT batch loader. Authenticate the model once, then evaluate up to
 * four feature words. Publish results only if every element is valid.
 * Output is nine u64 words: model read status, authentication, input read
 * status, batch status, count, and four results. Status 2 means skipped.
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
    sub rsp, 192
    xor eax, eax
    mov qword ptr [rsp], rax
    mov qword ptr [rsp + 8], rax
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], rax
    mov qword ptr [rsp + 32], rax
    mov qword ptr [rsp + 120], 2
    mov qword ptr [rsp + 128], 0
    mov qword ptr [rsp + 136], 0
    mov qword ptr [rsp + 144], 0
    mov qword ptr [rsp + 152], 0
    mov qword ptr [rsp + 160], 0
    mov qword ptr [rsp + 104], 2
    mov eax, -1
    mov qword ptr [rsp + 112], rax
    lea rdi, [rip + model_name]
    mov rsi, rsp
    mov edx, 34
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 96], rax
    cmp eax, 14
    jb emit
    cmp eax, 34
    ja emit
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
    mov qword ptr [rsp + 104], rax
    test eax, eax
    jz emit
    lea rdi, [rip + input_name]
    lea rsi, [rsp + 48]
    mov edx, 17
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 112], rax
    mov qword ptr [rsp + 120], 1
    cmp eax, 1
    jb emit
    cmp eax, 17
    ja emit
    movzx ecx, byte ptr [rsp + 48]
    cmp ecx, 1
    jb emit
    cmp ecx, 4
    ja emit
    lea edx, [rcx*4 + 1]
    cmp eax, edx
    jne emit
    mov qword ptr [rsp + 72], 0
next_feature:
    mov r10, qword ptr [rsp + 72]
    mov edi, dword ptr [rsp + r10*4 + 49]
    mov rsi, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    mov rcx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    mov r9, qword ptr [rsp + 32]
    call infer_entry
    cmp rax, 255
    je reject_batch
    mov r10, qword ptr [rsp + 72]
    mov qword ptr [rsp + r10*8 + 136], rax
    inc r10
    mov qword ptr [rsp + 72], r10
    movzx ecx, byte ptr [rsp + 48]
    cmp r10, rcx
    jb next_feature
    mov qword ptr [rsp + 128], rcx
    mov qword ptr [rsp + 120], 0
    jmp emit
reject_batch:
    mov qword ptr [rsp + 136], 0
    mov qword ptr [rsp + 144], 0
    mov qword ptr [rsp + 152], 0
    mov qword ptr [rsp + 160], 0
emit:
    mov eax, 1
    mov edi, 1
    lea rsi, [rsp + 96]
    mov edx, 72
    int 0x80
    cmp eax, 72
    jne failed
    mov edi, 42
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
input_name:
    .asciz INPUT_NAME
.balign 8
trusted_digest:
    .incbin TRUSTED_PATH
.balign 16
native_text:
    .incbin NATIVE_PATH
.set verify_entry, native_text + VERIFY_OFFSET
.set infer_entry, native_text + INFER_OFFSET
.section .note.GNU-stack,"",@progbits
