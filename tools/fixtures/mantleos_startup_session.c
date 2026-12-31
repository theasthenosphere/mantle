/* Freestanding static process-startup consumer. All inputs are public. */
typedef unsigned long word;
typedef unsigned char byte;

static long write_out(const char *p, word n) {
    long nr = 1;
    __asm__ volatile ("syscall" : "+a"(nr) : "D"(1L), "S"(p), "d"(n)
                      : "rcx", "r11", "memory", "cc");
    return nr;
}

__attribute__((noinline)) static int equal(const byte *p, const char *s) {
    word i = 0;
    while (i < 64) {
        if (p[i] != (byte)s[i]) return 0;
        if (s[i] == 0) return 1;
        ++i;
    }
    return 0;
}

__attribute__((noinline)) int guest_main(const word *sp) {
    if (sp[0] != 2 || !sp[1] || !sp[2] || sp[3] != 0 ||
        !sp[4] || !sp[5] || sp[6] != 0) return 9;
    if (!equal((const byte *)sp[1], "session") ||
        !equal((const byte *)sp[2], "argument") ||
        !equal((const byte *)sp[4], "MODE=probe") ||
        !equal((const byte *)sp[5], "LANG=C")) return 9;

    /* The bounded materializer emits these entries in this order. */
    const word *aux = sp + 7;
    if (aux[0] != 6 || aux[1] != 4096 || aux[2] != 3 || !aux[3] ||
        aux[4] != 4 || aux[5] != 56 || aux[6] != 5 || aux[7] != 4 ||
        aux[8] != 9 || !aux[9] || aux[10] != 25 || !aux[11] ||
        aux[12] != 31 || !aux[13] || aux[14] != 0 || aux[15] != 0) return 9;
    const byte *phdr = (const byte *)aux[3];
    const byte *elf = phdr - 64;
    if (elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F') return 9;
    /* AT_ENTRY must match the generated ELF header's e_entry. */
    word entry = 0;
    for (word i = 0; i < 8; ++i) entry |= (word)elf[24 + i] << (8 * i);
    if (entry != aux[9] || elf[54] != 56 || elf[55] != 0 ||
        elf[56] != 4 || elf[57] != 0) return 9;
    const byte *random = (const byte *)aux[11];
    for (word i = 0; i < 16; ++i) if (random[i] != (byte)i) return 9;
    if (!equal((const byte *)aux[13], "/bin/session")) return 9;
    if (write_out("ME", 2) != 2 || write_out("TA", 2) != 2) return 9;
    return 42;
}

__asm__(".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "mov %rsp,%rdi\n"
        "and $-16,%rsp\n"
        "call guest_main\n"
        "mov %eax,%edi\n"
        "mov $60,%eax\n"
        "syscall\n"
        "jmp .\n"
        ".size _start,.-_start\n");
