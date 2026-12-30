"""Determine the closed-world function targets whose addresses are materialized."""
from .microop import MicroopKind


def address_taken_functions(functions, static_names):
    names = {fn.name for fn in functions}
    taken = set()
    for fn in functions:
        for mop in fn.microops:
            ops = mop.operands
            if (mop.kind is MicroopKind.LEA_SYM and len(ops) == 2
                    and ops[1].tag == "sym" and type(ops[1].value) is str
                    and ops[1].value in names and ops[1].value not in static_names):
                taken.add(ops[1].value)
    return tuple(fn.name for fn in functions if fn.name in taken)
