.text
.globl wide_quot
.type wide_quot,@function
wide_quot:
    mov %rdi,%rax
    mov %rdx,%rcx
    mov %rsi,%rdx
    div %rcx
    ret
.size wide_quot,.-wide_quot
.globl wide_rem
.type wide_rem,@function
wide_rem:
    mov %rdi,%rax
    mov %rdx,%rcx
    mov %rsi,%rdx
    div %rcx
    mov %rdx,%rax
    ret
.size wide_rem,.-wide_rem
.section .note.GNU-stack,"",@progbits
