from collections.abc import Callable
from enum import Enum, auto

import ida_allins
import ida_funcs
import ida_ida
import ida_kernwin
import ida_ua
import idautils

from frinet import Calltree

from .session import Session
from .tasks import run_in_wait_box


class Flow(Enum):
    CALL = auto()
    RETURN = auto()
    JUMP = auto()


FlowClassifier = Callable[[ida_ua.insn_t], Flow | None]


def classify_x86(insn: ida_ua.insn_t) -> Flow | None:
    # the conditional jumps are other instructions
    match insn.itype:
        case ida_allins.NN_call | ida_allins.NN_callfi | ida_allins.NN_callni:
            return Flow.CALL
        case (
            ida_allins.NN_retn
            | ida_allins.NN_retnw
            | ida_allins.NN_retnd
            | ida_allins.NN_retnq
            | ida_allins.NN_retf
            | ida_allins.NN_retfw
            | ida_allins.NN_retfd
            | ida_allins.NN_retfq
        ):
            return Flow.RETURN
        case ida_allins.NN_jmp | ida_allins.NN_jmpfi | ida_allins.NN_jmpni:
            return Flow.JUMP
    return None


def classify_arm64(insn: ida_ua.insn_t) -> Flow | None:
    # the variants with pointer authentication are the same instructions for IDA
    match insn.itype:
        case ida_allins.ARM_bl | ida_allins.ARM_blr:
            return Flow.CALL
        case ida_allins.ARM_ret:
            return Flow.RETURN
        # B.cond is a B: IDA keeps its condition there, 14 when it always runs
        case ida_allins.ARM_b if insn.segpref & 0xF == 14:
            return Flow.JUMP
        case ida_allins.ARM_br:
            return Flow.JUMP
    return None


def classify_arm32(insn: ida_ua.insn_t) -> Flow | None:
    # number of the PC in the registers of IDA, R15
    pc_reg = 15

    def has_pc(op: ida_ua.op_t) -> bool:
        if op.type == ida_ua.o_reg:
            return op.reg == pc_reg
        # a register list, a bit per register
        return op.type == ida_ua.o_idpspec1 and bool(op.specval >> pc_reg & 1)

    # IDA keeps the condition there, 14 when the instruction always runs
    if insn.segpref & 0xF != 14:
        return None
    match insn.itype:
        case ida_allins.ARM_bl | ida_allins.ARM_blx1 | ida_allins.ARM_blx2:
            return Flow.CALL
        case ida_allins.ARM_pop if has_pc(insn.ops[0]):
            return Flow.RETURN
        case ida_allins.ARM_ldm if has_pc(insn.ops[1]):
            return Flow.RETURN
        case (
            ida_allins.ARM_b
            | ida_allins.ARM_bx
            | ida_allins.ARM_bxj
            | ida_allins.ARM_ldrpc
        ):
            return Flow.JUMP
        case (
            ida_allins.ARM_ldr
            | ida_allins.ARM_mov
            | ida_allins.ARM_add
            | ida_allins.ARM_sub
        ) if has_pc(insn.ops[0]):
            return Flow.JUMP
    return None


def ida_flow_classifier() -> FlowClassifier | None:
    """The one of the architecture of the IDB, None if it is not supported"""
    match ida_ida.inf_get_procname().lower():
        case "metapc":
            return classify_x86
        # the same processor module for both
        case "arm" if ida_ida.inf_is_64bit() or _is_ilp32():
            return classify_arm64
        case "arm":
            return classify_arm32
    return None


def _is_ilp32() -> bool:
    """Whether the IDB is arm64 with 32-bit pointers, which IDA knows since 9.1"""
    return hasattr(ida_ida, "inf_is_ilp32") and ida_ida.inf_is_ilp32()


def build_calltree(session: Session) -> Calltree | None:
    """Asks IDA what the instructions of the trace are, then builds the tree on another thread"""
    classify = ida_flow_classifier()
    if classify is None:
        ida_kernwin.warning(
            "Frinet: building the call tree needs the call, return and jump "
            "instructions of each processor, and "
            f"{ida_ida.inf_get_procname()!r} is not supported yet.\n\n"
            "Pull requests are welcome at https://github.com/synacktiv/frinet"
        )
        return None

    ida_kernwin.show_wait_box("HIDECANCEL\nFrinet: reading the instructions")
    try:
        points = _flow_points(session, classify)
    finally:
        ida_kernwin.hide_wait_box()

    task = session.trace.build_calltree(*points)
    tree = run_in_wait_box(task, "Frinet: building the call tree")
    if tree is not None:
        session.set_calltree(tree)
    return tree


def ensure_calltree(session: Session) -> Calltree | None:
    if session.calltree is not None:
        return session.calltree
    return build_calltree(session)


def _flow_points(
    session: Session, classify: FlowClassifier
) -> tuple[list[int], list[int], list[tuple[int, int]]]:
    entries, exits, calls = [], [], []
    insn = ida_ua.insn_t()

    for addr in session.trace.pc.distinct_values():
        ea = session.to_idb_addr(addr)
        func = None if ea is None else ida_funcs.get_func(ea)
        if func is None:
            continue

        if ea == func.start_ea:
            entries.append(addr)
        if not ida_ua.decode_insn(insn, ea):
            continue

        match classify(insn):
            case Flow.CALL:
                calls.append((addr, addr + insn.size))
            case Flow.RETURN:
                exits.append(addr)
            case Flow.JUMP if _leaves(func, ea):
                exits.append(addr)

    return entries, exits, calls


def _leaves(func: ida_funcs.func_t, ea: int) -> bool:
    """Whether the jump at `ea` goes out of `func`"""
    targets = list(idautils.CodeRefsFrom(ea, False))
    return not targets or any(not ida_funcs.func_contains(func, t) for t in targets)
