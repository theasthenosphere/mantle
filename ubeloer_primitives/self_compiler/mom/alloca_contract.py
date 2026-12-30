"""Conservative non-escape contract for bounded native-compatible allocations."""
from .microop import MicroopKind as K, PhysReg, RegClass

# Hardware registers volatile under both SysV and Win64. GPR16..19 are
# private MOM scratch slots, rather than hardware ABI registers.
_CALLER_SAVED = frozenset((0, 1, 2, 8, 9, 10, 11, 16, 17, 18, 19))


def _gpr(op):
    return (op.tag == "reg" and isinstance(op.value, PhysReg)
            and op.value.cls is RegClass.GPR and type(op.value.idx) is int
            and 0 <= op.value.idx <= 19 and op.value.idx != 4)


def _imm(op):
    return op.tag == "imm" and type(op.value) is int and -(1 << 63) <= op.value < (1 << 64)


def allocation_contract(mops):
    """Return allocation sizes by instruction and dedicated pointer registers.

    Pointer registers may only be allocation destinations and bounded memory
    bases. All control flow is forward and may not bypass an allocation before
    using its pointer. The registers are cleared on return by both backends.
    """
    allocations = {}
    pointers = {}
    for i, mop in enumerate(mops):
        if mop.kind is not K.ALLOCA:
            continue
        ops = mop.operands
        if (len(ops) != 2 or ops[0].tag != "reg" or not isinstance(ops[0].value, PhysReg)
                or not _gpr(ops[0]) or ops[0].value.idx not in _CALLER_SAVED - {0}
                or ops[1].tag != "imm"
                or type(ops[1].value) is not int or not 1 <= ops[1].value <= 4096):
            raise ValueError(f"@{i}: ALLOCA requires a caller-saved non-RAX GPR and size in 1..4096")
        reg = ops[0].value.idx
        if reg in pointers:
            raise ValueError(f"@{i}: ALLOCA pointer register must be unique")
        allocations[i] = ops[1].value
        pointers[reg] = (i, ops[1].value)
    if not allocations:
        return allocations, set()
    if sum((size + 7) & ~7 for size in allocations.values()) > 4096:
        raise ValueError("ALLOCA frame exceeds 4096 bytes")
    if mops[-1].kind is not K.RET:
        raise ValueError("ALLOCA requires a terminating RET")
    allowed = {K.ALLOCA, K.LOAD_R, K.STORE_R, K.LOAD_BYTE_R, K.STORE_BYTE_R,
               K.MOV_R, K.LOAD_IMM, K.ADD_R, K.SUB_R, K.AND_R, K.OR_R, K.XOR_R,
               K.CMP_R, K.TEST_R, K.BR, K.BR_IF, K.RET, K.NOP}
    for i, mop in enumerate(mops):
        k, ops = mop.kind, mop.operands
        if k not in allowed:
            raise ValueError(f"@{i}: {k.name} is unsupported with ALLOCA")
        # Check exact operand shapes before either backend can interpret them.
        if k in (K.RET, K.NOP):
            valid = not ops
        elif k is K.BR:
            valid = len(ops) == 1 and ops[0].tag == "label"
        elif k is K.BR_IF:
            valid = (len(ops) == 2 and ops[0].tag == "label" and ops[1].tag == "cond"
                     and type(ops[1].value) is int and 0 <= ops[1].value <= 13)
        elif k is K.ALLOCA:
            valid = len(ops) == 2  # Validated above.
        elif k is K.LOAD_IMM:
            valid = len(ops) == 2 and _gpr(ops[0]) and _imm(ops[1])
        elif k in (K.MOV_R, K.ADD_R, K.SUB_R, K.AND_R, K.OR_R, K.XOR_R):
            valid = len(ops) == 2 and _gpr(ops[0]) and (_gpr(ops[1]) or _imm(ops[1]))
        elif k in (K.CMP_R, K.TEST_R):
            valid = (len(ops) in (2, 3) and _gpr(ops[0])
                     and (_gpr(ops[1]) or (_imm(ops[1]) and -(1 << 31) <= ops[1].value < (1 << 31)))
                     and (len(ops) == 2 or (ops[2].tag == "imm" and type(ops[2].value) is int
                                          and ops[2].value == 64)))
        else:
            mem_pos = 1 if k in (K.LOAD_R, K.LOAD_BYTE_R) else 0
            valid = len(ops) in (2, 3) and _gpr(ops[1 - mem_pos])
        if not valid:
            raise ValueError(f"@{i}: malformed {k.name} operands with ALLOCA")
        if k in (K.LOAD_IMM, K.MOV_R, K.ADD_R, K.SUB_R, K.AND_R, K.OR_R, K.XOR_R,
                 K.LOAD_R, K.LOAD_BYTE_R) and ops[0].value.idx not in _CALLER_SAVED:
            raise ValueError(f"@{i}: ALLOCA function cannot write a callee-saved GPR")
        if k in (K.BR, K.BR_IF):
            if (not ops or ops[0].tag != "label" or type(ops[0].value) is not int
                    or not i < ops[0].value < len(mops)):
                raise ValueError(f"@{i}: ALLOCA requires forward branches")
            if any(i < alloc < ops[0].value for alloc in allocations):
                raise ValueError(f"@{i}: branch may bypass an ALLOCA")
        mem_idx = (1 if k in (K.LOAD_R, K.LOAD_BYTE_R) else
                   0 if k in (K.STORE_R, K.STORE_BYTE_R) else None)
        if mem_idx is not None:
            if len(ops) not in (2, 3) or ops[mem_idx].tag != "mem":
                raise ValueError(f"@{i}: invalid ALLOCA memory access")
            if len(ops) == 3 and (k in (K.LOAD_BYTE_R, K.STORE_BYTE_R)
                    or ops[2].tag != "imm" or type(ops[2].value) is not int
                    or ops[2].value not in (1, 2, 4, 8)):
                raise ValueError(f"@{i}: invalid ALLOCA access width")
            width = 1 if k in (K.LOAD_BYTE_R, K.STORE_BYTE_R) else (ops[2].value if len(ops) == 3 else 8)
            mem = ops[mem_idx].value
            if (not isinstance(mem, tuple) or len(mem) != 2 or not isinstance(mem[0], PhysReg)
                    or mem[0].cls is not RegClass.GPR or type(mem[0].idx) is not int
                    or mem[0].idx not in pointers
                    or type(mem[1]) is not int):
                raise ValueError(f"@{i}: ALLOCA memory access requires an allocation base")
            alloc, size = pointers[mem[0].idx]
            if i <= alloc or not 0 <= mem[1] <= size - width:
                raise ValueError(f"@{i}: ALLOCA memory access outside allocation")
        for j, op in enumerate(ops):
            if op.tag == "mem" and j != mem_idx:
                raise ValueError(f"@{i}: unexpected memory operand with ALLOCA")
            if op.tag == "reg" and isinstance(op.value, PhysReg):
                if op.value.cls is RegClass.GPR and (op.value.idx == 4 or
                        (op.value.idx in pointers and not (k is K.ALLOCA and j == 0))):
                    raise ValueError(f"@{i}: ALLOCA pointer or RSP escape")
    return allocations, set(pointers)
