"""Position-independent x86-64 body for the bounded MantleOS writev adapter.

Validate all vectors before issuing ABI-v1 stdout writes. The caller saves
argument and temporary registers. Addresses describe the MantleOS user window.
"""
from __future__ import annotations

import struct


class _Code:
    """Emit fixed instructions and resolve internal x86 relative branches."""

    _CONDITIONS = {"b": 2, "e": 4, "ne": 5, "a": 7}

    def __init__(self):
        self.code = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, int, str]] = []

    def emit(self, hex_bytes: str) -> None:
        self.code.extend(bytes.fromhex(hex_bytes))

    def label(self, name: str) -> None:
        if name in self.labels:
            raise ValueError(f"duplicate label {name}")
        self.labels[name] = len(self.code)

    def branch(self, condition: str, target: str, *, short: bool = False) -> None:
        if condition == "always":
            self.code.append(0xEB if short else 0xE9)
        elif short:
            self.code.append(0x70 + self._CONDITIONS[condition])
        else:
            self.code.extend((0x0F, 0x80 + self._CONDITIONS[condition]))
        width = 1 if short else 4
        self.fixups.append((len(self.code), width, target))
        self.code.extend(bytes(width))

    def finish(self) -> bytes:
        for offset, width, target in self.fixups:
            displacement = self.labels[target] - (offset + width)
            struct.pack_into("<b" if width == 1 else "<i", self.code, offset, displacement)
        return bytes(self.code)


def emit_writev_body() -> bytes:
    c = _Code()
    # stdout/stderr share the console. An empty list need not have a table.
    c.emit("48 83 ff 01")                 # cmp rdi,1
    c.branch("e", "descriptor_ok")
    c.emit("48 83 ff 02")                 # cmp rdi,2
    c.branch("ne", "bad")
    c.label("descriptor_ok")
    c.emit("48 85 d2")                    # test rdx,rdx
    c.branch("e", "empty")
    c.emit("48 83 fa 04")                 # cmp rdx,4
    c.branch("a", "bad")
    c.emit("48 81 fe 00 00 00 04")        # cmp rsi,0x4000000
    c.branch("b", "bad")
    c.emit("49 c7 c3 00 00 1f 04")        # mov r11,0x41f0000
    c.emit("48 89 d0")                    # mov rax,rdx
    c.emit("48 c1 e0 04")                 # shl rax,4
    c.emit("49 29 c3")                    # sub r11,rax
    c.emit("4c 39 de")                    # cmp rsi,r11
    c.branch("a", "bad")
    c.emit("49 89 f0")                    # mov r8,rsi: original table
    c.emit("49 89 d1")                    # mov r9,rdx: vector count
    c.emit("48 89 f7")                    # mov rdi,rsi: validation cursor
    c.emit("48 89 d0")                    # mov rax,rdx: validation count
    c.emit("45 31 d2")                    # xor r10d,r10d: byte total
    c.label("validate")
    c.emit("48 8b 37")                    # mov rsi,[rdi]
    c.emit("48 8b 57 08")                 # mov rdx,[rdi+8]
    c.emit("48 81 fa 00 10 00 00")        # cmp rdx,4096
    c.branch("a", "bad")
    c.emit("49 01 d2")                    # add r10,rdx
    c.emit("49 81 fa 00 10 00 00")        # cmp r10,4096
    c.branch("a", "bad")
    c.emit("48 85 d2")                    # test rdx,rdx
    c.branch("e", "next_validate")  # no buffer needed for zero bytes
    c.emit("48 81 fe 00 00 00 04")        # cmp rsi,0x4000000
    c.branch("b", "bad")
    c.emit("49 c7 c3 00 00 1f 04")        # mov r11,0x41f0000
    c.emit("49 29 d3")                    # sub r11,rdx
    c.emit("4c 39 de")                    # cmp rsi,r11
    c.branch("a", "bad")
    c.label("next_validate")
    c.emit("48 83 c7 10")                 # add rdi,16
    c.emit("48 ff c8")                    # dec rax
    c.branch("ne", "validate")
    c.label("write_loop")
    c.emit("49 8b 30")                    # mov rsi,[r8]
    c.emit("49 8b 50 08")                 # mov rdx,[r8+8]
    c.emit("48 85 d2")                    # test rdx,rdx
    c.branch("e", "next_write")
    c.emit("49 89 f5")                    # mov r13,rsi: buffer cursor
    c.emit("49 89 d4")                    # mov r12,rdx: remaining
    c.label("chunk")
    c.emit("4c 89 e2")                    # mov rdx,r12
    c.emit("48 81 fa 00 02 00 00")        # cmp rdx,512
    c.branch("b", "size_ready")
    c.emit("ba 00 02 00 00")              # mov edx,512
    c.label("size_ready")
    c.emit("4c 89 ee")                    # mov rsi,r13
    c.emit("bf 01 00 00 00")              # mov edi,1
    c.emit("b8 01 00 00 00")              # mov eax,1
    c.emit("cd 80")                       # int 0x80
    c.emit("48 39 d0")                    # cmp rax,rdx
    c.branch("ne", "bad")
    c.emit("49 01 d5")                    # add r13,rdx
    c.emit("49 29 d4")                    # sub r12,rdx
    c.branch("ne", "chunk")
    c.label("next_write")
    c.emit("49 83 c0 10")                 # add r8,16
    c.emit("49 ff c9")                    # dec r9
    c.branch("ne", "write_loop")
    c.emit("4c 89 d0")                    # mov rax,r10
    c.branch("always", "success")
    c.label("bad")
    c.emit("0f 0b")                       # ud2
    c.label("empty")
    c.emit("31 c0")                       # xor eax,eax
    c.label("success")
    c.emit("90")                          # nop
    return c.finish()


WRITEV_BODY = emit_writev_body()
