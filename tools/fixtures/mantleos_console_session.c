/* Freestanding Linux x86-64 guest. No libc or host runtime is linked. */
typedef unsigned long word;
struct iovec { const void *base; word len; };

static inline long syscall3(long nr, long a, long b, long c) {
    __asm__ volatile ("syscall" : "+a"(nr) : "D"(a), "S"(b), "d"(c)
                      : "rcx", "r11", "memory", "cc");
    return nr;
}

static volatile unsigned char state[16];
static volatile unsigned char seed[4] = { 'O', 'S', '3', '2' };
static const char suffix[] = "!";

__attribute__((noinline)) int guest_main(void) {
    for (int i = 0; i < 16; ++i)
        if (state[i] != 0) return 1;
    for (int i = 0; i < 4; ++i)
        state[i] = seed[i];
    if (syscall3(0, 0, (long)state, 16) != 0) return 2;
    if (syscall3(72, 2, 3, 0) != 1) return 3;
    if (syscall3(8, 1, 0, 0) != -29) return 4;
    struct iovec parts[2] = { { (const void *)state, 2 },
                              { (const void *)(state + 2), 2 } };
    if (syscall3(20, 1, (long)parts, 2) != 4) return 5;
    if (syscall3(1, 2, (long)suffix, 1) != 1) return 6;
    return 42;
}

__asm__(".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "and $-16,%rsp\n"
        "call guest_main\n"
        "mov %eax,%edi\n"
        "mov $60,%eax\n"
        "syscall\n"
        "jmp .\n"
        ".size _start,.-_start\n");
