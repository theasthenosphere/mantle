/* Freestanding Linux x86-64 process. One argument encodes three independent
 * four-feature records. Digits 0..6 encode values -3..3. Writes three u64
 * records containing class code and scores. Invalid argv exits 9 without
 * writing. No libc or external data.
 */
.intel_syntax noprefix
.global _start
.type _start,@function
_start:
    mov r12, rsp
    cmp qword ptr [r12], 2
    jne fail
    mov rsi, qword ptr [r12 + 16]
    test rsi, rsi
    jz fail
    sub rsp, 144
    xor ecx, ecx
parse:
    movzx eax, byte ptr [rsi + rcx]
    cmp eax, 48
    jl fail
    cmp eax, 54
    jg fail
    sub rax, 51
    mov qword ptr [rsp + rcx*8], rax
    inc rcx
    cmp rcx, 12
    jl parse
    cmp byte ptr [rsi + 12], 0
    jne fail

    xor r13d, r13d
    xor r14d, r14d
infer:
    mov rcx, r13
    shl rcx, 5
    add rcx, rsp
    mov r8, qword ptr [rcx]
    mov r9, qword ptr [rcx + 8]
    mov r10, qword ptr [rcx + 16]
    mov r11, qword ptr [rcx + 24]
    /* h0 = relu(2a-b), h1 = relu(b+2c), h2 = relu(d-c) */
    mov rax, r8
    add r8, rax
    sub r8, r9
    mov rax, r10
    add rax, r10
    sub r11, r10
    add r9, rax
    mov r10, r11
    cmp r8, 0
    jge h0_done
    xor r8d, r8d
h0_done:
    cmp r9, 0
    jge h1_done
    xor r9d, r9d
h1_done:
    cmp r10, 0
    jge h2_done
    xor r10d, r10d
h2_done:
    /* s0 = 3h0+h2, s1 = 2h1+h0, s2 = 4h2+h1 */
    mov rax, r8
    add rax, r8
    add rax, r8
    add rax, r10
    mov rbx, r9
    add rbx, r9
    add rbx, r8
    mov rdx, r10
    add rdx, r10
    add rdx, r10
    add rdx, r10
    add rdx, r9
    /* First maximum wins. */
    mov edi, 40
    cmp rbx, rax
    jle compare2
    mov edi, 41
    mov rsi, rbx
    jmp compare2_ready
compare2:
    mov rsi, rax
compare2_ready:
    cmp rdx, rsi
    jle pack
    mov edi, 42
pack:
    /* Low byte class, then one byte per score. Each score is <= 33. */
    shl rax, 8
    shl rbx, 16
    shl rdx, 24
    or rdi, rax
    or rdi, rbx
    or rdi, rdx
    mov qword ptr [rsp + r13*8 + 96], rdi
    mov eax, edi
    and eax, 255
    add r14, rax
    inc r13
    cmp r13, 3
    jl infer
    mov qword ptr [rsp + 120], r14
    mov rsi, rsp
    add rsi, 96
    mov edx, 24
    mov edi, 1
    mov eax, 1
    syscall
    cmp rax, 24
    jne fail
    mov edi, dword ptr [rsp + 120]
    mov eax, 60
    syscall
fail:
    mov edi, 9
    mov eax, 60
    syscall
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
