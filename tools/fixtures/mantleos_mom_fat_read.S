/* Explicit MantleOS FAT v1 input. The entry returns 42 after checking each
 * byte of M.BIN and 43 for the expected missing-file case. Other values
 * identify a status or byte mismatch.
 * The source uses native INT 80, never Linux SYSCALL.
 */
.global fat_check
.type fat_check,@function
fat_check:
    sub $48, %rsp
.ifdef MISSING
    mov $0x004e49422e58, %rax  /* X.BIN */
.else
    mov $0x004e49422e4d, %rax  /* M.BIN */
.endif
    mov %rax, (%rsp)
    lea (%rsp), %rdi
    lea 8(%rsp), %rsi
    mov $40, %edx
.ifdef BAD_NR
    mov $29, %eax
.else
    mov $30, %eax
.endif
    int $0x80
.ifdef MISSING
    cmp $-2, %eax
    jne fail
    mov $43, %eax
.else
    cmp $40, %eax
    jne status_fail
    xor %ecx, %ecx
check_byte:
    movzbl 8(%rsp,%rcx), %r8d
    cmp %ecx, %r8d
    jne byte_fail
    inc %ecx
    cmp $40, %ecx
    jl check_byte
    mov $42, %eax
.endif
    add $48, %rsp
    ret
status_fail:
    mov $2, %eax
    add $48, %rsp
    ret
byte_fail:
    mov %ecx, %eax
    add $100, %eax
    add $48, %rsp
    ret
fail:
    mov $1, %eax
    add $48, %rsp
    ret
.size fat_check, .-fat_check
.section .note.GNU-stack,"",@progbits
