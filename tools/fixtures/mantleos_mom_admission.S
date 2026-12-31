/* Minimal MOM-liftable function for the ELF admission/recovery probe. */
.global admission_check
.type admission_check,@function
admission_check:
    mov $42, %eax
    ret
.size admission_check, .-admission_check
.section .note.GNU-stack,"",@progbits
