/* Two independently authenticated A3 models, one weighted input batch.
 * Output: A read/auth, B read/auth, input read, batch status, count, 16 results.
 * The last word is the validated A weight in units of 1/256.
 * Status 2 means skipped, status 1 rejected, status 0 success.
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
    sub rsp, 416
    xor eax, eax
    cld
    mov rdi, rsp
    mov ecx, 10
    rep stosq                       /* Two zero-padded model buffers. */
    lea rdi, [rsp + 192]
    mov ecx, 24
    rep stosq                       /* Atomic output staging. */
    mov qword ptr [rsp + 200], 2
    mov qword ptr [rsp + 216], 2
    mov qword ptr [rsp + 232], 2
    mov eax, -1
    mov qword ptr [rsp + 208], rax
    mov qword ptr [rsp + 224], rax

    lea rdi, [rip + model_a_name]
    mov rsi, rsp
    mov edx, 34
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 192], rax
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
    lea r9, [rip + trusted_a]
    call verify_entry
    movzx eax, al
    mov qword ptr [rsp + 200], rax
    test eax, eax
    jz emit

    lea rdi, [rip + model_b_name]
    lea rsi, [rsp + 40]
    mov edx, 34
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 208], rax
    cmp eax, 14
    jb emit
    cmp eax, 34
    ja emit
    shl rax, 56
    or qword ptr [rsp + 72], rax
    mov rdi, qword ptr [rsp + 40]
    mov rsi, qword ptr [rsp + 48]
    mov rdx, qword ptr [rsp + 56]
    mov rcx, qword ptr [rsp + 64]
    mov r8, qword ptr [rsp + 72]
    lea r9, [rip + trusted_b]
    call verify_entry
    movzx eax, al
    mov qword ptr [rsp + 216], rax
    test eax, eax
    jz emit

    /* Compare output dimensions only after both model bytes authenticate. */
    mov qword ptr [rsp + 232], 1
    movzx eax, byte ptr [rsp + 2]
    cmp eax, 1
    jb emit
    cmp eax, 3
    ja emit
    cmp al, byte ptr [rsp + 42]
    jne emit

    lea rdi, [rip + input_name]
    lea rsi, [rsp + 80]
    mov edx, 67
    mov eax, 30
    int 0x80
    mov eax, eax
    mov qword ptr [rsp + 224], rax
    cmp eax, 7
    jb emit
    cmp eax, 67
    ja emit
    movzx ecx, byte ptr [rsp + 82]
    cmp ecx, 1
    jb emit
    cmp ecx, 16
    ja emit
    lea edx, [rcx*4 + 3]
    cmp eax, edx
    jne emit
    /* The caller supplies an unsigned A coefficient in units of 1/256. */
    movzx eax, word ptr [rsp + 80]
    cmp eax, 256
    ja emit
    mov qword ptr [rsp + 384], rax
    mov edx, 256
    sub edx, eax
    mov qword ptr [rsp + 392], rdx

    /* Preflight every feature byte before either model is evaluated. */
    xor r10d, r10d
preflight_vector:
    lea rdx, [rsp + 83]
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

    mov qword ptr [rsp + 152], 0
next_feature:
    mov r10, qword ptr [rsp + 152]
    mov edi, dword ptr [rsp + r10*4 + 83]
    mov rsi, qword ptr [rsp]
    mov rdx, qword ptr [rsp + 8]
    mov rcx, qword ptr [rsp + 16]
    mov r8, qword ptr [rsp + 24]
    mov r9, qword ptr [rsp + 32]
    call infer_entry
    cmp rax, 255
    je reject_batch
    mov qword ptr [rsp + 160], rax

    mov r10, qword ptr [rsp + 152]
    mov edi, dword ptr [rsp + r10*4 + 83]
    mov rsi, qword ptr [rsp + 40]
    mov rdx, qword ptr [rsp + 48]
    mov rcx, qword ptr [rsp + 56]
    mov r8, qword ptr [rsp + 64]
    mov r9, qword ptr [rsp + 72]
    call infer_entry
    cmp rax, 255
    je reject_batch
    mov qword ptr [rsp + 168], rax

    /* Weighted biased 15-bit scores with floor rounding. Coefficients
     * sum to 256, so the bias is preserved. Products and their sum fit u32.
     * Ties choose the lowest active class. Inactive scores remain zero.
     */
    xor r8d, r8d                    /* Packed score fields. */
    xor r9d, r9d                    /* Best active biased score. */
    xor r10d, r10d                  /* Winning class. */
    xor r11d, r11d                  /* Score index. */
combine_score:
    imul ecx, r11d, 15
    add ecx, 2
    mov rax, qword ptr [rsp + 160]
    mov rdx, qword ptr [rsp + 168]
    shr rax, cl
    shr rdx, cl
    and eax, 32767
    and edx, 32767
    imul eax, dword ptr [rsp + 384]
    imul edx, dword ptr [rsp + 392]
    add eax, edx
    shr eax, 8
    mov esi, eax
    shl rax, cl
    or r8, rax
    cmp r11b, byte ptr [rsp + 2]
    jae next_score
    cmp esi, r9d
    jbe next_score
    mov r9d, esi
    mov r10d, r11d
next_score:
    inc r11
    cmp r11, 3
    jb combine_score
    or r8, r10
    mov r11, qword ptr [rsp + 152]
    mov qword ptr [rsp + r11*8 + 248], r8
    inc r11
    mov qword ptr [rsp + 152], r11
    movzx ecx, byte ptr [rsp + 82]
    cmp r11, rcx
    jb next_feature
    mov qword ptr [rsp + 240], rcx
    mov rax, qword ptr [rsp + 384]
    mov qword ptr [rsp + 376], rax
    mov qword ptr [rsp + 232], 0
    jmp emit
reject_batch:
    xor eax, eax
    lea rdi, [rsp + 248]
    mov ecx, 16
    cld
    rep stosq
emit:
    mov eax, 1
    mov edi, 1
    lea rsi, [rsp + 192]
    mov edx, 192
    int 0x80
    cmp eax, 192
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
model_a_name:
    .asciz MODEL_A
model_b_name:
    .asciz MODEL_B
input_name:
    .asciz INPUT_NAME
.balign 8
trusted_a:
    .incbin TRUST_A
trusted_b:
    .incbin TRUST_B
.balign 16
native_text:
    .incbin NATIVE_PATH
.set verify_entry, native_text + VERIFY_OFFSET
.set infer_entry, native_text + INFER_OFFSET
.section .note.GNU-stack,"",@progbits
