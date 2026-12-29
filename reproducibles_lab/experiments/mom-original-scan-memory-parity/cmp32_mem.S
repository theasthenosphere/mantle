.text
.globl cmp32_mem
.type cmp32_mem,@function
cmp32_mem:
    cmp (%rdi),%esi
    jb .Lless
    mov $0,%eax
    ret
.Lless:
    mov $1,%eax
    ret
.size cmp32_mem,.-cmp32_mem
.section .note.GNU-stack,"",@progbits
