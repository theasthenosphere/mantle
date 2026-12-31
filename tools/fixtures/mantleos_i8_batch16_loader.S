/* Authenticate one model and preflight up to sixteen input vectors. Publish
 * the complete result only after every vector has been evaluated.
 * Output: 21 u64 words: model status, auth, input status, batch status, count,
 * and sixteen result slots. Auth/batch status 2 means skipped.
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
    sub rsp, 352
    xor eax, eax
    mov qword ptr [rsp], rax
    mov qword ptr [rsp + 8], rax
    mov qword ptr [rsp + 16], rax
    mov qword ptr [rsp + 24], rax
    mov qword ptr [rsp + 32], rax
    lea rdi, [rsp + 144]
    mov ecx, 21
    cld
    rep stosq
    mov qword ptr [rsp + 152], 2
    mov eax, -1
    mov qword ptr [rsp + 160], rax
    mov qword ptr [rsp + 168], 2
    lea rdi, [rip + model_name]
    mov rsi, rsp
    mov edx, 34
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 144], rax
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
    mov qword ptr [rsp + 152], rax
    test eax, eax
    jz emit
    lea rdi, [rip + input_name]
    lea rsi, [rsp + 48]
    mov edx, 65
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 160], rax
    mov qword ptr [rsp + 168], 1
    cmp eax, 1
    jb emit
    cmp eax, 65
    ja emit
    movzx ecx, byte ptr [rsp + 48]
    cmp ecx, 1
    jb emit
    cmp ecx, 16
    ja emit
    lea edx, [rcx*4 + 1]
    cmp eax, edx
    jne emit
    /* Validate every signed feature before invoking any inference. */
    xor r10d, r10d
preflight_vector:
    lea rdx, [rsp + 49]
    lea rdx, [rdx + r10*4]
    xor r11d, r11d
preflight_byte:
    movsx eax, byte ptr [rdx + r11]
    cmp eax, -15
    jl emit
    cmp eax, 15
    jg emit
    inc r11
    cmp r11, 4
    jb preflight_byte
    inc r10
    cmp r10, rcx
    jb preflight_vector
    mov qword ptr [rsp + 120], 0
next_feature:
    mov r10, qword ptr [rsp + 120]
    mov edi, dword ptr [rsp + r10*4 + 49]
    mov rsi, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    mov rcx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    mov r9, qword ptr [rsp + 32]
    call infer_entry
    cmp rax, 255
    je reject_batch
    mov r10, qword ptr [rsp + 120]
    mov qword ptr [rsp + r10*8 + 184], rax
    inc r10
    mov qword ptr [rsp + 120], r10
    movzx ecx, byte ptr [rsp + 48]
    cmp r10, rcx
    jb next_feature
    mov qword ptr [rsp + 176], rcx
    mov qword ptr [rsp + 168], 0
    jmp emit
reject_batch:
    /* Model validation can still fail after feature preflight. */
    xor eax, eax
    lea rdi, [rsp + 184]
    mov ecx, 16
    rep stosq
emit:
    mov eax, 1
    mov edi, 1
    lea rsi, [rsp + 144]
    mov edx, 168
    int 0x80
    cmp eax, 168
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
