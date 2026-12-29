.text

.globl self_tail_loop
.type self_tail_loop,@function
self_tail_loop:
  test %rdi, %rdi
  jz .Lself_done
  dec %rdi
  .byte 0xe9
  .long self_tail_loop - . - 4
.Lself_done:
  mov %rdi, %rax
  ret
.size self_tail_loop,.-self_tail_loop

.globl rol64_imm
.type rol64_imm,@function
rol64_imm:
  mov %rdi, %rax
  rolq $13, %rax
  ret
.size rol64_imm,.-rol64_imm

.globl ror64_imm
.type ror64_imm,@function
ror64_imm:
  mov %rdi, %rax
  rorq $7, %rax
  ret
.size ror64_imm,.-ror64_imm

.globl rol32_cl
.type rol32_cl,@function
rol32_cl:
  mov %edi, %eax
  mov %rsi, %rcx
  roll %cl, %eax
  ret
.size rol32_cl,.-rol32_cl

.globl ror8_imm
.type ror8_imm,@function
ror8_imm:
  mov %rdi, %rax
  rorb $3, %al
  ret
.size ror8_imm,.-ror8_imm

.globl bt64
.type bt64,@function
bt64:
  btq %rsi, %rdi
  setc %al
  movzbl %al, %eax
  ret
.size bt64,.-bt64

.globl bts64
.type bts64,@function
bts64:
  btsq %rsi, %rdi
  mov %rdi, %rax
  ret
.size bts64,.-bts64

.globl btr64
.type btr64,@function
btr64:
  btrq %rsi, %rdi
  mov %rdi, %rax
  ret
.size btr64,.-btr64

.globl btc64
.type btc64,@function
btc64:
  btcq %rsi, %rdi
  mov %rdi, %rax
  ret
.size btc64,.-btc64

.globl mul64_lo
.type mul64_lo,@function
mul64_lo:
  mov %rdi, %rax
  mulq %rsi
  ret
.size mul64_lo,.-mul64_lo

.globl mul64_hi
.type mul64_hi,@function
mul64_hi:
  mov %rdi, %rax
  mulq %rsi
  mov %rdx, %rax
  ret
.size mul64_hi,.-mul64_hi

.globl imul64_lo
.type imul64_lo,@function
imul64_lo:
  mov %rdi, %rax
  imulq %rsi
  ret
.size imul64_lo,.-imul64_lo

.globl imul64_hi
.type imul64_hi,@function
imul64_hi:
  mov %rdi, %rax
  imulq %rsi
  mov %rdx, %rax
  ret
.size imul64_hi,.-imul64_hi

.globl rep_copy
.type rep_copy,@function
rep_copy:
  mov %rdx, %rcx
  rep movsb
  mov %rdx, %rax
  ret
.size rep_copy,.-rep_copy

.globl rep_fill
.type rep_fill,@function
rep_fill:
  mov %rsi, %rax
  mov %rdx, %rcx
  rep stosb
  mov %rdx, %rax
  ret
.size rep_fill,.-rep_fill

.globl fs_roundtrip
.type fs_roundtrip,@function
fs_roundtrip:
  mov %rdi, %rax
  mov %rax, %fs:0x28
  mov %fs:0x28, %rax
  ret
.size fs_roundtrip,.-fs_roundtrip

.globl gs_roundtrip
.type gs_roundtrip,@function
gs_roundtrip:
  mov %rdi, %rax
  mov %rax, %gs:0x10
  mov %gs:0x10, %rax
  ret
.size gs_roundtrip,.-gs_roundtrip

.section .note.GNU-stack,"",@progbits
