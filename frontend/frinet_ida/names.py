"""
Readable names for the calls of a trace, from the IDB.

- `short_name`: the demangled name of a function, without its arguments:
  `?SaveFile@@YA_NPEAUHWND__@@...` -> `SaveFile`
- `untraced_call_name`: a call into untraced code (an API of a DLL the tracer
  did not follow) leaves in the call tree a short span starting at its return
  address; this names the API that call went to: `KERNEL32!WriteFile`
"""

from typing import Optional

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_name
import ida_nalt
import ida_ua

CALL_MNEMONICS = {"call", "bl", "blr", "blraa", "blraaz", "blrab", "blrabz"}

_imports: Optional[dict] = None


def strip_signature(name: str) -> str:
    """`SaveFile(HWND__ *,...)` -> `SaveFile`, `operator()(int)` -> `operator()`"""
    start = 0
    if "operator()" in name:
        start = name.index("operator()") + len("operator()")
    i = name.find("(", start)
    return (name[:i] if i > 0 else name).strip()


def short_name(ea: int) -> Optional[str]:
    """Demangled name of the function holding `ea`, without its arguments"""
    func = ida_funcs.get_func(ea)
    start = func.start_ea if func is not None else ea
    name = ida_name.get_short_name(start) or ida_funcs.get_func_name(start)
    if not name:
        return None
    return strip_signature(name)


def import_names() -> dict:
    """IDB address of each import slot -> "DLL!name" (DLL without extension)"""
    global _imports
    if _imports is None:
        out = {}
        for i in range(ida_nalt.get_import_module_qty()):
            dll = (ida_nalt.get_import_module_name(i) or "?").rsplit(".", 1)[0].upper()

            def cb(ea, name, ordinal, dll=dll):
                out[ea] = f"{dll}!{name or f'Ordinal_{ordinal}'}"
                return True

            ida_nalt.enum_import_names(i, cb)
        _imports = out
    return _imports


def short_api_name(name: str) -> str:
    """API-MS-WIN-CORE-SHLWAPI-LEGACY-L1-1-0!PathFileExistsW -> PathFileExistsW"""
    dll, sep, func = name.partition("!")
    if sep and dll.upper().startswith(("API-MS-WIN-", "EXT-MS-WIN-")):
        return func
    return name


def call_before(ea: int) -> Optional[int]:
    """The call instruction ending right at `ea` (a return address), if any"""
    prev = ida_bytes.prev_head(ea, 0)
    if prev == ida_idaapi.BADADDR or prev + ida_bytes.get_item_size(prev) != ea:
        return None
    if (ida_ua.print_insn_mnem(prev) or "").lower() not in CALL_MNEMONICS:
        return None
    return prev


def called_name(call_ea: int) -> Optional[str]:
    """What the call at `call_ea` calls, from its operand: an import, or a function"""
    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, call_ea):
        return None
    op = insn.ops[0]
    if op.type in (ida_ua.o_mem, ida_ua.o_near, ida_ua.o_far):
        imports = import_names()
        if op.addr in imports:
            return short_api_name(imports[op.addr])
        if op.type != ida_ua.o_mem and ida_funcs.get_func(op.addr) is not None:
            return short_name(op.addr)
    return None


def untraced_call_name(ea: int) -> Optional[str]:
    """
    Name of the untraced call whose return address is `ea`: what a call tree
    span starting in the middle of a function, right after a call, stands for
    """
    func = ida_funcs.get_func(ea)
    if func is None or func.start_ea == ea:
        return None
    call = call_before(ea)
    if call is None:
        return None
    return called_name(call) or "untraced call"
