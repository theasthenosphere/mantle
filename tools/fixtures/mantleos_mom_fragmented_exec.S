/* A real data load near the end of a multi-cluster materialized executable.
 * The FAT probe relocates a middle cluster without changing these bytes. */
.global fragment_check
.type fragment_check,@function
fragment_check:
    lea fragment_table(%rip), %rdi
    movzbl 8191(%rdi), %eax
    ret
.size fragment_check, .-fragment_check
.section .rodata
.balign 8
fragment_table:
    .fill 8191, 1, 0x5a
.ifdef BAD_VALUE
    .byte 43
.else
    .byte 42
.endif
.section .note.GNU-stack,"",@progbits
