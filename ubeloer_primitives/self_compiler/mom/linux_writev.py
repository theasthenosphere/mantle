"""Position-independent x86-64 body for the bounded MantleOS writev adapter.

The body validates all vectors before issuing ABI-v1 stdout writes. It uses
RAX/RDI/RSI/RDX/R8/R9/R10/R11. The caller saves and restores the argument and
temporary registers. Addresses describe the MantleOS user window.
"""
# Instructions assembled from the Intel-syntax operations shown alongside each
# byte sequence. Relative branches remain internal to this body.
WRITEV_BODY = b"".join((
    bytes.fromhex("4883ff01"),  # cmp    rdi,0x1
    bytes.fromhex("0f85a9000000"),  # jne    b3 <bad>
    bytes.fromhex("4883fa01"),  # cmp    rdx,0x1
    bytes.fromhex("0f829f000000"),  # jb     b3 <bad>
    bytes.fromhex("4883fa04"),  # cmp    rdx,0x4
    bytes.fromhex("0f8795000000"),  # ja     b3 <bad>
    bytes.fromhex("4881fe00000004"),  # cmp    rsi,0x4000000
    bytes.fromhex("0f8288000000"),  # jb     b3 <bad>
    bytes.fromhex("49c7c300001f04"),  # mov    r11,0x41f0000
    bytes.fromhex("4889d0"),  # mov    rax,rdx
    bytes.fromhex("48c1e004"),  # shl    rax,0x4
    bytes.fromhex("4929c3"),  # sub    r11,rax
    bytes.fromhex("4c39de"),  # cmp    rsi,r11
    bytes.fromhex("7772"),  # ja     b3 <bad>
    bytes.fromhex("4989f0"),  # mov    r8,rsi
    bytes.fromhex("4989d1"),  # mov    r9,rdx
    bytes.fromhex("4889f7"),  # mov    rdi,rsi
    bytes.fromhex("4889d0"),  # mov    rax,rdx
    bytes.fromhex("4531d2"),  # xor    r10d,r10d
    bytes.fromhex("488b37"),  # mov    rsi,QWORD PTR [rdi]
    bytes.fromhex("488b5708"),  # mov    rdx,QWORD PTR [rdi+0x8]
    bytes.fromhex("4881fa00020000"),  # cmp    rdx,0x200
    bytes.fromhex("7753"),  # ja     b3 <bad>
    bytes.fromhex("4901d2"),  # add    r10,rdx
    bytes.fromhex("4981fa00020000"),  # cmp    r10,0x200
    bytes.fromhex("7747"),  # ja     b3 <bad>
    bytes.fromhex("4881fe00000004"),  # cmp    rsi,0x4000000
    bytes.fromhex("723e"),  # jb     b3 <bad>
    bytes.fromhex("49c7c300001f04"),  # mov    r11,0x41f0000
    bytes.fromhex("4929d3"),  # sub    r11,rdx
    bytes.fromhex("4c39de"),  # cmp    rsi,r11
    bytes.fromhex("772f"),  # ja     b3 <bad>
    bytes.fromhex("4883c710"),  # add    rdi,0x10
    bytes.fromhex("48ffc8"),  # dec    rax
    bytes.fromhex("75c3"),  # jne    50 <validate>
    bytes.fromhex("498b30"),  # mov    rsi,QWORD PTR [r8]
    bytes.fromhex("498b5008"),  # mov    rdx,QWORD PTR [r8+0x8]
    bytes.fromhex("bf01000000"),  # mov    edi,0x1
    bytes.fromhex("b801000000"),  # mov    eax,0x1
    bytes.fromhex("cd80"),  # int    0x80
    bytes.fromhex("4839d0"),  # cmp    rax,rdx
    bytes.fromhex("750e"),  # jne    b3 <bad>
    bytes.fromhex("4983c010"),  # add    r8,0x10
    bytes.fromhex("49ffc9"),  # dec    r9
    bytes.fromhex("75df"),  # jne    8d <write_loop>
    bytes.fromhex("4c89d0"),  # mov    rax,r10
    bytes.fromhex("eb02"),  # jmp    b5 <success>
    bytes.fromhex("0f0b"),  # ud2
    bytes.fromhex("90"),  # nop
))
