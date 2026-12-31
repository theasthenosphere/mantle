/* Verify initialized data and fresh BSS, then dirty both ends of the BSS. */
.global bss_check
.type bss_check,@function
bss_check:
    mov init_word(%rip), %eax
    cmp $0x12345678, %eax
    jne bad_init
    mov bss_start(%rip), %rax
    or bss_end-8(%rip), %rax
    jne dirty
    movq $0x1234, bss_start(%rip)
    movq $0x5678, bss_end-8(%rip)
    mov $42, %eax
    ret
dirty:
    mov $43, %eax
    ret
bad_init:
    mov $44, %eax
    ret
.size bss_check, .-bss_check
.section .data
.balign 8
init_word:
    .quad 0x12345678
.section .bss
.balign 8
bss_start:
    .skip 8192
bss_end:
.section .note.GNU-stack,"",@progbits
