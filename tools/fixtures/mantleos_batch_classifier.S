/* Freestanding Linux x86-64 process. Four canonical signed digits in [-3,3].
 * Runs three views of the input in one process and writes three u64 records.
 * Each record contains the class code and three integer scores.
 * Invalid argv exits 9 without writing. No libc or external data.
 */
.intel_syntax noprefix
.global _start
.type _start,@function
_start:
    mov r12, rsp
    cmp qword ptr [r12], 5
    jne fail
    sub rsp, 80
    xor ecx, ecx
parse:
    mov rsi, qword ptr [r12 + rcx*8 + 16]
    test rsi, rsi
    jz fail
    movzx eax, byte ptr [rsi]
    cmp eax, 45
    jne positive
    movzx eax, byte ptr [rsi + 1]
    cmp eax, 49
    jl fail
    cmp eax, 51
    jg fail
    cmp byte ptr [rsi + 2], 0
    jne fail
    sub eax, 48
    neg rax
    jmp saved
positive:
    cmp eax, 48
    jl fail
    cmp eax, 51
    jg fail
    cmp byte ptr [rsi + 1], 0
    jne fail
    sub eax, 48
saved:
    mov qword ptr [rsp + rcx*8], rax
    inc rcx
    cmp rcx, 4
    jl parse

    xor r13d, r13d
    xor r14d, r14d
infer:
    mov r8, qword ptr [rsp]
    mov r9, qword ptr [rsp + 8]
    mov r10, qword ptr [rsp + 16]
    mov r11, qword ptr [rsp + 24]
    /* Pass 0 uses the input, pass 1 rotates left, pass 2 negates. */
    cmp r13, 1
    jne not_rotate
    mov rax, r8
    mov r8, r9
    mov r9, r10
    mov r10, r11
    mov r11, rax
not_rotate:
    cmp r13, 2
    jne view_ready
    neg r8
    neg r9
    neg r10
    neg r11
view_ready:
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
    mov qword ptr [rsp + r13*8 + 32], rdi
    mov eax, edi
    and eax, 255
    add r14, rax
    inc r13
    cmp r13, 3
    jl infer
    mov qword ptr [rsp + 56], r14
    mov rsi, rsp
    add rsi, 32
    mov edx, 24
    mov edi, 1
    mov eax, 1
    syscall
    cmp rax, 24
    jne fail
    mov edi, dword ptr [rsp + 56]
    mov eax, 60
    syscall
fail:
    mov edi, 9
    mov eax, 60
    syscall
.size _start,.-_start
.section .note.GNU-stack,"",@progbits
