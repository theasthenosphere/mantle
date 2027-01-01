/* Bounded initial-stack consumer for the MantleOS static process ABI. */
typedef unsigned long word;
typedef unsigned char byte;

static long write_out(const char *p, word n) {
    long nr = 1;
    __asm__ volatile ("syscall" : "+a"(nr) : "D"(1L), "S"(p), "d"(n)
                      : "rcx", "r11", "memory", "cc");
    return nr;
}

__attribute__((noinline)) int guest_main(const word *sp) {
    if (sp[0] != 8 || sp[9] || sp[18]) return 9;
    for (word i = 0; i < 8; ++i) {
        const byte *arg = (const byte *)sp[1 + i];
        const byte *env = (const byte *)sp[10 + i];
        if (!arg || !env) return 9;
        for (word j = 0; j < 63; ++j) if (arg[j] != 'a') return 9;
        if (arg[63] != '0' + i || arg[64]) return 9;
        if (env[0] != 'K' || env[1] != '0' + i || env[2] != '=') return 9;
        for (word j = 3; j < 64; ++j) if (env[j] != 'v') return 9;
        if (env[64]) return 9;
    }
    const word *aux = sp + 19;
    if (aux[0] != 6 || aux[1] != 4096 || aux[2] != 3 || !aux[3] ||
        aux[4] != 4 || aux[5] != 56 || aux[6] != 5 || !aux[7] ||
        aux[8] != 9 || !aux[9] || aux[10] != 25 || !aux[11] ||
        aux[12] != 31 || !aux[13] || aux[14] || aux[15]) return 9;
    const byte *random = (const byte *)aux[11];
    for (word i = 0; i < 16; ++i) if (random[i] != (byte)i) return 9;
    const byte *name = (const byte *)aux[13];
    for (word i = 0; i < 64; ++i) if (name[i] != 'x') return 9;
    if (name[64] || write_out("BOUND", 5) != 5) return 9;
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
