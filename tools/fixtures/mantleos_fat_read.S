.global _start
.type _start,@function

.macro read_file name, target, cap
    mov $30,%eax
    lea \name(%rip),%rdi
    lea \target(%rip),%rsi
    mov $\cap,%edx
    int $0x80
.endm

.macro error_case id, name, cap, result
    mov $\id,%r15d
    call reset_buffer
    read_file \name,buffer,\cap
    cmp $\result,%eax
    jne fail
    call check_all
.endm

_start:
    mov $1,%r15d
    call reset_buffer
    read_file model_name,buffer,40
    cmp $40,%eax
    jne fail
    lea buffer(%rip),%rdi
    lea expected40(%rip),%rsi
    mov $40,%ecx
    repe cmpsb
    jne fail
    mov $1000,%ecx
    mov $0xa5,%eax
    repe scasb
    jne fail

    error_case 2,model_name,39,-27
    error_case 3,missing_name,40,-2
    error_case 4,invalid_name,40,-22
    error_case 5,model_name,0,-22
    error_case 6,model_name,4097,-22
    error_case 7,dir_name,40,-2

    mov $8,%r15d
    call reset_buffer
    mov $30,%eax
    lea model_name(%rip),%rdi
    movabs $0x100000000,%rcx
    add %rcx,%rdi
    lea buffer(%rip),%rsi
    mov $40,%edx
    int $0x80
    cmp $-14,%eax
    jne fail
    call check_all

    mov $9,%r15d
    call reset_buffer
    mov $30,%eax
    lea model_name(%rip),%rdi
    lea buffer(%rip),%rsi
    movabs $0x100000000,%rcx
    add %rcx,%rsi
    mov $40,%edx
    int $0x80
    cmp $-14,%eax
    jne fail
    call check_all

    mov $10,%r15d
    call reset_buffer
    mov $30,%eax
    lea model_name(%rip),%rdi
    mov $0x4fffff0,%esi
    mov $40,%edx
    int $0x80
    cmp $-14,%eax
    jne fail
    call check_all

    mov $11,%r15d
    call reset_buffer
    read_file small_name,buffer,40
    cmp $3,%eax
    jne fail
    lea buffer(%rip),%rdi
    lea small_bytes(%rip),%rsi
    mov $3,%ecx
    repe cmpsb
    jne fail
    mov $1037,%ecx
    mov $0xa5,%eax
    repe scasb
    jne fail

    mov $12,%r15d
    call reset_buffer
    read_file empty_name,buffer,40
    test %eax,%eax
    jne fail
    call check_all

    # The host injects a one-time I/O error in the second sector.
    mov $13,%r15d
    call reset_buffer
    read_file big_name,buffer,1024
    cmp $-5,%eax
    jne fail
    call check_all

    mov $14,%r15d
    read_file big_name,buffer,1024
    cmp $1024,%eax
    jne fail
    lea buffer(%rip),%rdi
    lea expected1024(%rip),%rsi
    mov $1024,%ecx
    repe cmpsb
    jne fail
    mov $16,%ecx
    mov $0xa5,%eax
    repe scasb
    jne fail

    mov $1,%eax
    mov $1,%edi
    lea success(%rip),%rsi
    mov $8,%edx
    int $0x80
    xor %eax,%eax
    mov $42,%edi
    int $0x80
    hlt

reset_buffer:
    lea buffer(%rip),%rdi
    mov $1040,%ecx
    mov $0xa5,%eax
    rep stosb
    ret

check_all:
    lea buffer(%rip),%rdi
    mov $1040,%ecx
    mov $0xa5,%eax
    repe scasb
    jne fail
    ret

fail:
    xor %eax,%eax
    mov %r15d,%edi
    int $0x80
    hlt
.size _start,.-_start

.section .rodata
model_name: .asciz "model.bin"
missing_name: .asciz "NONE.BIN"
invalid_name: .asciz "../X"
dir_name: .asciz "DIR"
small_name: .asciz "SMALL.BIN"
empty_name: .asciz "EMPTY.BIN"
big_name: .asciz "BIG.BIN"
small_bytes: .ascii "xyz"
success: .ascii "FAT30_OK"
expected40:
.set n,0
.rept 40
.byte n
.set n,n+1
.endr
expected1024:
.rept 4
.set n,0
.rept 256
.byte n
.set n,n+1
.endr
.endr

.section .data
.balign 16
buffer: .fill 1040,1,0xa5

.section .note.ubmeta,"a",@note
.balign 4
.long 8,16,1
.asciz "UBELoER"
.balign 4
.long 1,0,23,0
.section .note.GNU-stack,"",@progbits
