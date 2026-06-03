"""
IDA-AI Server — Run inside IDA Pro.
Exposes IDA tools over HTTP for the CLI agent.
File > Script file... > select this file.
"""

import idaapi
import ida_ida
import idautils
import ida_funcs
import ida_hexrays
import ida_name
import ida_bytes
import ida_nalt
import ida_typeinf
import ida_entry
import ida_segment
import ida_lines
import ida_kernwin
import idc
import os
import json
import hashlib
import datetime
import threading
import traceback
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

HOST = "127.0.0.1"
PORT = 13370

# ═══════════════════════════════════════════════════════════════
#  MAIN-THREAD EXECUTOR
#  All IDA API calls MUST go through this.
# ═══════════════════════════════════════════════════════════════

def run_on_main(fn):
    """Execute fn() on IDA's main thread and return its result.
    Safe to call from any thread (HTTP handler threads, etc.)."""
    container = [None, None]  # [result, exception]

    class _Runner(object):
        def __call__(self):
            try:
                container[0] = fn()
            except Exception as e:
                container[1] = e
            return 0

    runner = _Runner()
    idaapi.execute_sync(runner, idaapi.MFF_WRITE)

    if container[1] is not None:
        raise container[1]
    return container[0]

# ═══════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════

_cached_log_dir = None

def _log_dir():
    global _cached_log_dir
    if _cached_log_dir:
        return _cached_log_dir
    # Use cached IDB info (set at startup) to avoid main-thread calls
    info = _get_idb_info()
    idb_path = info.get("file", "unknown")
    idb_name = os.path.basename(idb_path)
    if not idb_name or idb_name == "unknown":
        idb_name = "default_workspace"
        
    d = os.path.join(os.path.dirname(os.path.abspath(idb_path)), ".ida_ai_workspaces", idb_name, "logs")
    os.makedirs(d, exist_ok=True)
    _cached_log_dir = d
    return d

def log_modification(func_ea, action, pre_state, post_state):
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    fname = f"{ts}_{action}_{func_ea:#x}.txt"
    path = os.path.join(_log_dir(), fname)
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"Timestamp   : {datetime.datetime.now().isoformat()}\n")
        f.write(f"Function EA : {func_ea:#x}\n")
        f.write(f"Action      : {action}\n")
        f.write(f"--- PRE-STATE ---\n{pre_state}\n")
        f.write(f"--- POST-STATE ---\n{post_state}\n")
    _append_audit_chain(path, func_ea, action, pre_state, post_state)
    idaapi.msg(f"[LOG] {path}\n")

def _append_audit_chain(path, func_ea, action, pre_state, post_state):
    """Append a tamper-evident hash-chain entry for each mutation log."""
    chain_path = os.path.join(os.path.dirname(_log_dir()), "audit_chain.json")
    try:
        if os.path.exists(chain_path):
            with open(chain_path, "r", encoding="utf-8") as fh:
                chain = json.load(fh)
        else:
            chain = []
        prev_hash = chain[-1].get("entry_hash", "") if chain else ""
        payload = {
            "timestamp": datetime.datetime.now().isoformat(),
            "log_path": path,
            "func_ea": f"{func_ea:#x}",
            "action": action,
            "pre_hash": hashlib.sha256(str(pre_state).encode("utf-8", errors="replace")).hexdigest(),
            "post_hash": hashlib.sha256(str(post_state).encode("utf-8", errors="replace")).hexdigest(),
            "prev_hash": prev_hash,
        }
        body = json.dumps(payload, sort_keys=True)
        payload["entry_hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
        chain.append(payload)
        with open(chain_path, "w", encoding="utf-8") as fh:
            json.dump(chain, fh, indent=2)
    except Exception:
        pass

# ═══════════════════════════════════════════════════════════════
#  SAFE NAMING
# ═══════════════════════════════════════════════════════════════

def safe_name(desired, ea):
    candidate = desired
    n = 1
    while True:
        existing = ida_name.get_name_ea(idaapi.BADADDR, candidate)
        if existing == idaapi.BADADDR or existing == ea:
            return candidate
        candidate = f"{desired}_{n:02d}"
        n += 1
        if n > 99:
            return f"{desired}_{ea:#x}"

# ═══════════════════════════════════════════════════════════════
#  CONTEXT MENU HOOKS
# ═══════════════════════════════════════════════════════════════

class SendToIDA_AI_Handler(idaapi.action_handler_t):
    def activate(self, ctx):
        ea = ctx.cur_ea
        func = ida_funcs.get_func(ea)
        if func:
            name = ida_funcs.get_func_name(func.start_ea)
            msg = f"Analyze function {name} at {func.start_ea:#x}"
        else:
            msg = f"Analyze code at {ea:#x}"
        
        # Write to .ida_ai_target in log dir parent
        path = os.path.join(os.path.dirname(_log_dir()), ".ida_ai_target")
        with open(path, "w") as f:
            f.write(msg)
        print(f"Sent to IDA-AI: {msg}")
        return 1
    def update(self, ctx):
        return idaapi.AST_ENABLE_ALWAYS

class UIHooks(idaapi.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup):
        idaapi.attach_action_to_popup(widget, popup, "ida_ai:send", "Send to IDA-AI")
    
    def screen_ea_changed(self, ea, prev_ea):
        global _IDB_INFO
        if _IDB_INFO:
            _IDB_INFO["screen_ea"] = ea

# ═══════════════════════════════════════════════════════════════
#  CACHING & HOOKS
# ═══════════════════════════════════════════════════════════════

_FUNC_LIST_CACHE = None

class REAPER_Hooks(idaapi.IDB_Hooks):
    def renamed(self, ea, new_name, local_name):
        global _FUNC_LIST_CACHE
        _FUNC_LIST_CACHE = None
        return 0
    def func_added(self, pfn):
        global _FUNC_LIST_CACHE
        _FUNC_LIST_CACHE = None
        return 0
    def func_deleted(self, ea):
        global _FUNC_LIST_CACHE
        _FUNC_LIST_CACHE = None
        return 0

_ui_hooks = None
_idb_hooks = None

def register_hooks():
    global _ui_hooks, _idb_hooks
    desc = idaapi.action_desc_t("ida_ai:send", "Send to IDA-AI", SendToIDA_AI_Handler(), "Ctrl+Shift+A", "Send to IDA-AI", 199)
    idaapi.register_action(desc)
    
    _ui_hooks = UIHooks()
    _ui_hooks.hook()
    
    _idb_hooks = REAPER_Hooks()
    _idb_hooks.hook()

def unregister_hooks():
    global _ui_hooks, _idb_hooks
    if _ui_hooks:
        _ui_hooks.unhook()
        _ui_hooks = None
    if _idb_hooks:
        _idb_hooks.unhook()
        _idb_hooks = None
    idaapi.unregister_action("ida_ai:send")

# ═══════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════

def _resolve(ea):
    if isinstance(ea, str):
        resolved = ida_name.get_name_ea(idaapi.BADADDR, ea)
        if resolved != idaapi.BADADDR:
            return resolved
        try:
            return int(ea, 16) if ea.startswith("0x") else int(ea)
        except ValueError:
            return idaapi.BADADDR
    return int(ea)

# Cached at startup on main thread — never needs cross-thread calls
_IDB_INFO = None

def _init_idb_info():
    """Cache IDB metadata. Must be called on main thread at startup."""
    global _IDB_INFO
    try:
        file_path = idaapi.get_input_file_path() or "unknown"
    except Exception:
        file_path = "unknown"
    # IDA 9.x removed get_inf_structure(); use ida_ida module
    try:
        arch = ida_ida.inf_get_procname()
    except Exception:
        try:
            arch = idaapi.get_inf_structure().procname
        except Exception:
            arch = "unknown"
    try:
        is64 = ida_ida.inf_is_64bit()
    except Exception:
        try:
            is64 = idaapi.get_inf_structure().is_64bit()
        except Exception:
            is64 = False
    _IDB_INFO = {
        "file": file_path,
        "arch": arch,
        "bits": 64 if is64 else 32,
        "min_ea": ida_ida.inf_get_min_ea() if hasattr(ida_ida, "inf_get_min_ea") else idaapi.get_inf_structure().min_ea,
        "max_ea": ida_ida.inf_get_max_ea() if hasattr(ida_ida, "inf_get_max_ea") else idaapi.get_inf_structure().max_ea,
        "screen_ea": ida_kernwin.get_screen_ea(),
    }
    return _IDB_INFO

def _get_idb_info():
    """Return cached IDB info (thread-safe, no IDA API calls)."""
    return _IDB_INFO or {"file": "unknown", "arch": "unknown", "bits": 0}

# ═══════════════════════════════════════════════════════════════
#  TOOL IMPLEMENTATIONS (all assume main-thread execution)
# ═══════════════════════════════════════════════════════════════

def tool_decompile(params):
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"
    try:
        cfunc = ida_hexrays.decompile(func.start_ea)
        if not cfunc:
            return "ERROR: Decompilation failed: Hex-Rays not available or returned no cfunc"
        return str(cfunc)
    except Exception as e:
        return f"ERROR: Decompilation failed: {e}"

def tool_microcode(params):
    ea = _resolve(params["ea"])
    mat = int(params.get("maturity", 7))
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"
    try:
        try:
            cfunc = ida_hexrays.decompile(func.start_ea)
        except Exception as e:
            return f"ERROR: Hex-Rays not available for microcode: {e}"
        if not cfunc:
            return "ERROR: Hex-Rays not available for microcode on this function"
        mbr = ida_hexrays.mba_ranges_t()
        mbr.ranges.push_back(idaapi.range_t(func.start_ea, func.end_ea))
        hf = ida_hexrays.hexrays_failure_t()
        maturity_map = {
            0: getattr(ida_hexrays, "MMAT_GENERATED", 0),
            1: getattr(ida_hexrays, "MMAT_PREOPTIMIZED", 1),
            2: getattr(ida_hexrays, "MMAT_LOCOPT", 2),
            3: getattr(ida_hexrays, "MMAT_CALLS", 3),
            4: getattr(ida_hexrays, "MMAT_GLBOPT1", 4),
            5: getattr(ida_hexrays, "MMAT_GLBOPT2", 5),
            6: getattr(ida_hexrays, "MMAT_GLBOPT3", 6),
            7: getattr(ida_hexrays, "MMAT_LVARS", 7),
        }
        maturity = maturity_map.get(mat, mat)
        try:
            mba = ida_hexrays.gen_microcode(mbr, hf, None, ida_hexrays.DECOMP_NO_WAIT, maturity)
        except TypeError:
            mba = ida_hexrays.gen_microcode(mbr, hf)
        if not mba:
            return f"ERROR: gen_microcode failed: {hf.str}"
        lines = []
        for i in range(mba.qty):
            blk = mba.get_mblock(i)
            lines.append(f"; Block {i} (serial={blk.serial})")
            insn = blk.head
            while insn:
                lines.append(f"  {insn._print()}")
                insn = insn.next
        return "\n".join(lines)
    except Exception as e:
        return f"ERROR: Microcode extraction failed: {e}"

def tool_xrefs_to(params):
    ea = _resolve(params["ea"])
    results = []
    for xref in idautils.XrefsTo(ea, 0):
        fn = ida_funcs.get_func(xref.frm)
        fname = ida_funcs.get_func_name(fn.start_ea) if fn else "unknown"
        results.append({"from": xref.frm, "from_func": fname, "type": idautils.XrefTypeName(xref.type)})
    return results

def tool_xrefs_from(params):
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return []
    seen = set()
    results = []
    for item in idautils.FuncItems(func.start_ea):
        for xref in idautils.XrefsFrom(item, 0):
            if xref.to in seen:
                continue
            seen.add(xref.to)
            tf = ida_funcs.get_func(xref.to)
            tname = ida_funcs.get_func_name(tf.start_ea) if tf else ida_name.get_name(xref.to)
            results.append({"to": xref.to, "to_name": tname or f"loc_{xref.to:x}", "type": idautils.XrefTypeName(xref.type)})
    return results

def tool_strings_in_func(params):
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return []
    strings = []
    for item in idautils.FuncItems(func.start_ea):
        for xref in idautils.XrefsFrom(item, 0):
            stype = idc.get_str_type(xref.to)
            if stype is not None and stype >= 0:
                s = idc.get_strlit_contents(xref.to, -1, stype)
                if s:
                    strings.append({"addr": xref.to, "value": s.decode("utf-8", errors="replace")})
    return strings

def tool_imports(params):
    results = []
    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        mod = ida_nalt.get_import_module_name(i)
        entries = []
        def cb(ea, name, ordinal):
            entries.append({"ea": ea, "name": name or f"ord_{ordinal}", "ordinal": ordinal})
            return True
        ida_nalt.enum_import_names(i, cb)
        results.append({"module": mod, "entries": entries})
    return results

def tool_exports(params):
    results = []
    for i in range(ida_entry.get_entry_qty()):
        ordinal = ida_entry.get_entry_ordinal(i)
        ea = ida_entry.get_entry(ordinal)
        name = ida_entry.get_entry_name(ordinal)
        results.append({"ordinal": ordinal, "ea": ea, "name": name})
    return results

def tool_list_functions(params):
    global _FUNC_LIST_CACHE
    filt = params.get("filter", "").lower()
    max_results = int(params.get("limit", 200))
    exclude = params.get("exclude", "").lower()
    
    # Use cache if available and no filter
    if not filt and not exclude and _FUNC_LIST_CACHE is not None:
        return _FUNC_LIST_CACHE[:max_results]
        
    results = []
    skipped_noise = 0
    total_matched = 0
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea)
        if filt and filt not in name.lower():
            continue
        if exclude and exclude in name.lower():
            continue
        # Skip C++ compiler-generated noise (lambdas, dtors in deep templates, etc.)
        # These have mangled names with ?...@@ patterns and are useless for analysis
        if filt and ('?' in name and '@@' in name and len(name) > 120):
            skipped_noise += 1
            continue
        total_matched += 1
        func = ida_funcs.get_func(ea)
        results.append({"ea": ea, "name": name, "size": func.size() if func else 0})
        if filt and len(results) >= max_results:
            break
        
    if not filt and not exclude:
        _FUNC_LIST_CACHE = results
    
    # If we hit the cap or skipped noise, add a metadata note so the LLM knows
    if filt and (len(results) >= max_results or skipped_noise > 0):
        meta = {"_meta": f"Showing {len(results)} of {total_matched + skipped_noise} matches (skipped {skipped_noise} compiler-generated names). Use a more specific filter or 'exclude' param to narrow results."}
        return [meta] + results
        
    return results[:max_results]

def tool_func_info(params):
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return {"error": f"No function at {ea:#x}"}
    name = ida_funcs.get_func_name(func.start_ea)
    tinfo = ida_typeinf.tinfo_t()
    ida_nalt.get_tinfo(tinfo, func.start_ea)
    return {"ea": func.start_ea, "name": name, "size": func.size(), "type": str(tinfo) if tinfo else "unknown", "flags": func.flags}

def tool_segments(params):
    results = []
    for seg in idautils.Segments():
        s = ida_segment.getseg(seg)
        results.append({"start": s.start_ea, "end": s.end_ea, "name": ida_segment.get_segm_name(s), "size": s.size()})
    return results

def tool_rename_function(params):
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"
    old = ida_funcs.get_func_name(func.start_ea)
    final = safe_name(params["name"], func.start_ea)
    ok = ida_name.set_name(func.start_ea, final, ida_name.SN_NOWARN | ida_name.SN_FORCE)
    if ok:
        log_modification(func.start_ea, "rename_function", f"old={old}", f"new={final}")
        return f"OK: {old} -> {final}"
    return f"ERROR: rename failed for {ea:#x}"

def tool_rename_local_var(params):
    func_ea = _resolve(params["func_ea"])
    func = ida_funcs.get_func(func_ea)
    if not func:
        return f"ERROR: No function at {func_ea:#x}"
    try:
        cfunc = ida_hexrays.decompile(func.start_ea)
        if not cfunc:
            return "ERROR: Hex-Rays not available for local variable rename on this function"
        lvars = cfunc.get_lvars()
        old_name = params["old"]
        new_name = params["new"]

        # Check if variable already has the target name (set_func_type may have done it)
        for lv in lvars:
            if lv.name == new_name:
                return f"OK: {new_name} (already named)"

        # Strategy 1: Exact name match
        target_lv = None
        for lv in lvars:
            if lv.name == old_name:
                target_lv = lv
                break

        # Strategy 2: Ordinal match (a1 = arg index 0, a2 = arg index 1, v1 = lvar index 0...)
        if target_lv is None:
            import re as _re
            m = _re.match(r'^a(\d+)$', old_name)
            if m:
                idx = int(m.group(1)) - 1  # a1 -> index 0
                args = [lv for lv in lvars if lv.is_arg_var]
                if 0 <= idx < len(args):
                    target_lv = args[idx]

        if target_lv is None:
            available = [lv.name for lv in lvars[:15]]
            return f"ERROR: Variable '{old_name}' not found. Available: {', '.join(available)}"

        pre = target_lv.name
        if hasattr(ida_hexrays, "rename_lvar"):
            ok = ida_hexrays.rename_lvar(func.start_ea, pre, new_name)
            if not ok:
                return f"ERROR: rename_lvar API failed for {pre}"
        else:
            # Fallback: use lvar_saved_info_t
            lsi = ida_hexrays.lvar_saved_info_t()
            lsi.ll = target_lv
            lsi.name = new_name
            if not ida_hexrays.modify_user_lvar_info(func.start_ea, ida_hexrays.MLI_NAME, lsi):
                return f"ERROR: modify_user_lvar_info failed for {pre}"

        log_modification(func.start_ea, "rename_local_var", f"old={pre}", f"new={new_name}")
        return f"OK: {pre} -> {new_name}"
    except Exception as e:
        return f"ERROR: {e}"

def tool_rename_global(params):
    ea = _resolve(params["ea"])
    old = ida_name.get_name(ea) or f"unk_{ea:#x}"
    final = safe_name(params["name"], ea)
    ok = ida_name.set_name(ea, final, ida_name.SN_NOWARN | ida_name.SN_FORCE)
    if ok:
        log_modification(ea, "rename_global", f"old={old}", f"new={final}")
        return f"OK: {old} -> {final}"
    return f"ERROR: rename_global failed"

def tool_set_func_type(params):
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"
    old_ti = ida_typeinf.tinfo_t()
    ida_nalt.get_tinfo(old_ti, func.start_ea)
    old_s = str(old_ti) if old_ti else "unknown"

    decl = params["decl"].rstrip("; ")

    # IDA doesn't know MSVC SIMD intrinsic types — map them to void*
    import re as _re
    simd_types = ["__m128i", "__m128", "__m128d", "__m256i", "__m256", "__m256d", "__m512i"]
    cleaned = decl
    for st in simd_types:
        # Replace "const __m128i *" -> "const void *", "__m128i" -> "void *" etc.
        cleaned = cleaned.replace(f"const {st} *", "const void *")
        cleaned = cleaned.replace(f"{st} *", "void *")
        cleaned = cleaned.replace(st, "int")  # bare __m128i as param type

    tinfo = ida_typeinf.tinfo_t()
    til = ida_typeinf.get_idati()
    parsed = False

    # Attempt 1: original declaration with semicolon
    parsed = ida_typeinf.parse_decl(tinfo, til, decl + ";", ida_typeinf.PT_SIL)

    # Attempt 2: cleaned (SIMD types replaced)
    if not parsed and cleaned != decl:
        parsed = ida_typeinf.parse_decl(tinfo, til, cleaned + ";", ida_typeinf.PT_SIL)

    # Attempt 3: strip calling convention
    if not parsed:
        no_cc = _re.sub(r'__\w+call\s+', '', cleaned)
        parsed = ida_typeinf.parse_decl(tinfo, til, no_cc + ";", ida_typeinf.PT_SIL)

    if not parsed:
        return f"ERROR: Failed to parse: {params['decl']}. Try removing SIMD types or calling conventions."

    ida_nalt.set_tinfo(func.start_ea, tinfo)
    log_modification(func.start_ea, "set_func_type", f"old={old_s}", f"new={params['decl']}")
    return f"OK: type set"

def tool_add_comment(params):
    ea = _resolve(params["ea"])
    anterior = params.get("anterior", True)
    idc.set_func_cmt(ea, params["comment"], 1 if anterior else 0)
    log_modification(ea, "add_comment", "", params["comment"])
    return "OK"

def tool_write_document(params):
    import re
    title = params.get("title", "document")
    content = params.get("content", "")
    safe_title = re.sub(r'[^a-zA-Z0-9_\-]', '_', title)
    filename = f"{safe_title}.md"
    
    docs_dir = os.path.join(os.path.dirname(_log_dir()), "docs")
    os.makedirs(docs_dir, exist_ok=True)
    
    path = os.path.join(docs_dir, filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
        
    return f"OK: Saved to {path}"

def tool_write_source(params):
    """Write a reconstructed source file to the rebuild directory."""
    import re
    filename = params.get("filename", "output.c")
    content = params.get("content", "")
    subdir = params.get("subdir", "")  # optional subdirectory (e.g. "src", "include")
    safe_filename = re.sub(r'[^a-zA-Z0-9_\-\.]', '_', filename)
    
    rebuild_dir = os.path.join(os.path.dirname(_log_dir()), "rebuild")
    if subdir:
        safe_sub = re.sub(r'[^a-zA-Z0-9_\-]', '_', subdir)
        rebuild_dir = os.path.join(rebuild_dir, safe_sub)
    os.makedirs(rebuild_dir, exist_ok=True)
    
    path = os.path.join(rebuild_dir, safe_filename)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    
    return f"OK: Saved to {path}"

def tool_read_source(params):
    """Read a reconstructed source file from the rebuild directory."""
    filename = params.get("filename")
    subdir = params.get("subdir", "src")
    if not filename:
        return "ERROR: Missing 'filename'"
    
    rebuild_dir = os.path.join(os.path.dirname(_log_dir()), "rebuild")
    if subdir:
        rebuild_dir = os.path.join(rebuild_dir, subdir)
        
    path = os.path.join(rebuild_dir, filename)
    if not os.path.exists(path):
        return f"ERROR: File not found: {path}"
        
    try:
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        if len(content) > 3000:
            content = content[:3000] + "\n\n... [TRUNCATED - file is " + str(len(content)) + " chars total]"
        return content
    except Exception as e:
        return f"ERROR: {e}"

def tool_list_dir(params):
    """List files in a subdirectory of the rebuild workspace."""
    subdir = params.get("subdir", "")
    rebuild_dir = os.path.join(os.path.dirname(_log_dir()), "rebuild")
    if subdir:
        rebuild_dir = os.path.join(rebuild_dir, subdir)
        
    if not os.path.exists(rebuild_dir):
        return f"ERROR: Directory not found: {rebuild_dir}"
        
    try:
        files = os.listdir(rebuild_dir)
        return {"directory": rebuild_dir, "files": files}
    except Exception as e:
        return f"ERROR: {e}"

def tool_rename_source(params):
    """Rename or move a source file within the rebuild workspace."""
    old_name = params.get("old_filename")
    new_name = params.get("new_filename")
    old_subdir = params.get("old_subdir", "src")
    new_subdir = params.get("new_subdir", "src")
    
    if not old_name or not new_name:
        return "ERROR: Missing 'old_filename' or 'new_filename'"
        
    rebuild_root = os.path.join(os.path.dirname(_log_dir()), "rebuild")
    old_path = os.path.join(rebuild_root, old_subdir, old_name)
    new_path = os.path.join(rebuild_root, new_subdir, new_name)
    
    os.makedirs(os.path.dirname(new_path), exist_ok=True)
    
    try:
        if os.path.exists(new_path):
            return f"ERROR: Destination file already exists: {new_path}"
        os.rename(old_path, new_path)
        return f"OK: Renamed {old_path} to {new_path}"
    except Exception as e:
        return f"ERROR: {e}"

def _knowledge_db_path():
    return os.path.join(os.path.dirname(_log_dir()), "knowledge.json")

def tool_save_knowledge(params):
    import json
    topic = params.get("topic", "general")
    content = params.get("content", "")
    
    # Legacy JSON write (backward compat)
    db_path = _knowledge_db_path()
    db = {}
    if os.path.exists(db_path):
        try:
            with open(db_path, "r") as f:
                db = json.load(f)
        except Exception:
            pass
    
    if topic not in db:
        db[topic] = []
    db[topic].append(content)
    
    with open(db_path, "w") as f:
        json.dump(db, f, indent=2)
    
    # ChromaDB semantic write
    try:
        import chromadb, hashlib
        db_dir = os.path.join(os.path.dirname(_log_dir()), "chroma_knowledge")
        client = chromadb.PersistentClient(path=db_dir)
        collection = client.get_or_create_collection(name="knowledge")
        doc_id = hashlib.md5((topic + content).encode()).hexdigest()[:12]
        binary_name = os.path.basename(_get_idb_info().get("file", "unknown"))
        collection.upsert(
            documents=[content],
            metadatas=[{"topic": topic, "binary": binary_name}],
            ids=[doc_id]
        )
    except Exception:
        pass  # ChromaDB not available — JSON write already succeeded
    return "OK"

def tool_search_knowledge(params):
    import json
    query = params.get("query", "")
    n_results = int(params.get("n_results", params.get("limit", 10)))
    cross_session = params.get("cross_session", False)
    structured = bool(params.get("structured", False))
    filters = params.get("filters", {}) or {}

    def _passes_filters(meta, text):
        meta = meta or {}
        topic = str(meta.get("topic", "") if isinstance(meta, dict) else "")
        if filters.get("topic") and filters["topic"].lower() not in topic.lower():
            return False
        if filters.get("contains") and filters["contains"].lower() not in str(text).lower():
            return False
        if filters.get("arch"):
            arch = str(meta.get("arch", meta.get("architecture", ""))).lower()
            if filters["arch"].lower() not in arch:
                return False
        if filters.get("minsize"):
            try:
                if int(meta.get("size", 0) or 0) < int(filters["minsize"]):
                    return False
            except Exception:
                return False
        if filters.get("xref"):
            try:
                if int(meta.get("xref_count", meta.get("xrefs", 0)) or 0) < int(filters["xref"]):
                    return False
            except Exception:
                return False
        return True
    
    # Try ChromaDB semantic search first
    try:
        import chromadb
        db_dir = os.path.join(os.path.dirname(_log_dir()), "chroma_knowledge")
        client = chromadb.PersistentClient(path=db_dir)
        collection = client.get_or_create_collection(name="knowledge")
        if collection.count() > 0:
            results = collection.query(query_texts=[query], n_results=n_results)
            if results["documents"][0]:
                formatted = []
                distances = results.get("distances", [[]])[0] if results.get("distances") else []
                ids = results.get("ids", [[]])[0] if results.get("ids") else []
                for idx, (doc, meta) in enumerate(zip(results["documents"][0], results["metadatas"][0])):
                    meta = meta or {}
                    if not _passes_filters(meta, doc):
                        continue
                    topic = meta.get("topic", "general")
                    binary = meta.get("binary", "")
                    if structured:
                        formatted.append({
                            "id": ids[idx] if idx < len(ids) else "",
                            "topic": topic,
                            "binary": binary,
                            "document": doc,
                            "score": distances[idx] if idx < len(distances) else None,
                        })
                    else:
                        prefix = f"[{topic}]" if not cross_session else f"[{topic} @ {binary}]"
                        formatted.append(f"{prefix} {doc}")
                return formatted if structured else "\n".join(formatted)
    except Exception:
        pass  # Fall back to substring search
    
    # Fallback: legacy substring search
    query_lower = query.lower()
    db_path = _knowledge_db_path()
    if not os.path.exists(db_path):
        return [] if structured else "No knowledge saved yet."
    try:
        with open(db_path, "r") as f:
            db = json.load(f)
    except Exception:
        return "Error reading knowledge db."
    results = []
    for topic, entries in db.items():
        for e in entries:
            if query_lower in topic.lower() or query_lower in str(e).lower():
                meta = {"topic": topic, "binary": os.path.basename(_get_idb_info().get("file", "unknown"))}
                if not _passes_filters(meta, e):
                    continue
                if structured:
                    results.append({"topic": topic, "binary": meta["binary"], "document": e, "score": None})
                else:
                    results.append(f"[{topic}] {e}")
    if not results:
        return [] if structured else f"No results for '{query}'"
    return results[:n_results] if structured else "\n".join(results[:n_results])

def tool_define_struct(params):
    decl = params["decl"]
    til = ida_typeinf.get_idati()
    err = ida_typeinf.parse_decls(til, decl, None, ida_typeinf.PT_SIL)
    if err != 0:
        return f"ERROR: Failed to parse struct declarations (err={err})"
    return "OK: Struct defined."

def tool_appcall(params):
    func_name = params["func_name"]
    args = params.get("args", [])
    try:
        if not hasattr(idc.Appcall, func_name):
            return f"ERROR: Appcall cannot find function '{func_name}'"
        func = getattr(idc.Appcall, func_name)
        res = func(*args)
        return f"Result: {res}"
    except Exception as e:
        return f"ERROR: Appcall failed: {e}. Note: Appcall requires an active debugger session."

def tool_color_function(params):
    ea = _resolve(params["ea"])
    color = params.get("color", 0xFFFFFF)
    if isinstance(color, str):
        color = color.replace("#", "").replace("0x", "")
        color = int(color, 16)
    r = (color >> 16) & 0xFF
    g = (color >> 8) & 0xFF
    b = color & 0xFF
    bgr = (b << 16) | (g << 8) | r
    idc.set_color(ea, idc.CIC_FUNC, bgr)
    return "OK: Function color updated."

def tool_set_lvar_type(params):
    func_ea = _resolve(params["func_ea"])
    var_name = params["var_name"]
    type_decl = params["type_decl"]
    func = ida_funcs.get_func(func_ea)
    if not func: return "ERROR: Function not found."
    try:
        cfunc = ida_hexrays.decompile(func.start_ea)
        if not cfunc:
            return "ERROR: Hex-Rays not available for local variable typing on this function"
        tinfo = ida_typeinf.tinfo_t()

        # IDA's parse_decl needs a full C declaration: "type dummy_name;"
        # Try multiple declaration formats to be resilient
        decl_str = type_decl.rstrip("; ")
        parsed = False

        # Attempt 1: "type dummy;" (works for simple types and pointers)
        if not parsed:
            parsed = ida_typeinf.parse_decl(tinfo, ida_typeinf.get_idati(),
                                            f"{decl_str} __dummy;", ida_typeinf.PT_SIL)
        # Attempt 2: strip const and try again
        if not parsed and "const " in decl_str:
            stripped = decl_str.replace("const ", "")
            parsed = ida_typeinf.parse_decl(tinfo, ida_typeinf.get_idati(),
                                            f"{stripped} __dummy;", ida_typeinf.PT_SIL)
        # Attempt 3: just the raw string (some IDA versions accept it)
        if not parsed:
            parsed = ida_typeinf.parse_decl(tinfo, ida_typeinf.get_idati(),
                                            decl_str + ";", ida_typeinf.PT_SIL)

        if not parsed:
            return f"ERROR: Failed to parse type '{type_decl}'. Ensure the type/struct exists in IDA's type system."

        for lv in cfunc.get_lvars():
            if lv.name == var_name:
                # Use lvar_saved_info_t to persist the type change across re-decompilations
                lsi = ida_hexrays.lvar_saved_info_t()
                lsi.ll = lv
                lsi.type = tinfo
                lsi.name = var_name
                if not ida_hexrays.modify_user_lvar_info(func.start_ea, ida_hexrays.MLI_TYPE, lsi):
                    # Fallback: direct assignment (works in some IDA versions but may not persist)
                    lv.tif = tinfo
                log_modification(func.start_ea, "set_lvar_type", f"var={var_name}", f"type={type_decl}")
                return f"OK: Cast {var_name} to {type_decl}."
        return f"ERROR: Variable '{var_name}' not found."
    except Exception as e:
        return f"ERROR: {e}"

def tool_get_func_xrefs_batch(params):
    results = {}
    eas = params.get("eas", [])
    for item in eas:
        ea = _resolve(item)
        if ea == idaapi.BADADDR: continue
        func = ida_funcs.get_func(ea)
        if not func: continue
        seen = set()
        xrefs_out = []
        for fi in idautils.FuncItems(func.start_ea):
            for xref in idautils.XrefsFrom(fi, 0):
                if xref.to in seen: continue
                seen.add(xref.to)
                tfunc = ida_funcs.get_func(xref.to)
                if tfunc:
                    tname = ida_funcs.get_func_name(tfunc.start_ea)
                    xrefs_out.append({"ea": tfunc.start_ea, "name": tname})
        results[item] = xrefs_out
    return results
def tool_get_vtable_info(params):
    ea = _resolve(params.get("ea"))
    if not ea:
        return "ERROR: Missing 'ea' for vtable"

    try:
        import ida_bytes
        import ida_name
        import ida_funcs
        import ida_segment
    except ImportError:
        return "ERROR: IDA APIs not available"

    # Verify ea is in a valid segment
    seg = ida_segment.getseg(ea)
    if not seg:
        return "ERROR: Address not in any segment"

    ptr_size = 8 if _get_idb_info()["bits"] == 64 else 4
    
    ptrs = []
    curr = ea
    max_ptrs = 100  # safety limit
    
    while len(ptrs) < max_ptrs:
        # Check if we crossed segment boundaries
        if curr >= seg.end_ea:
            break
            
        ptr = ida_bytes.get_qword(curr) if ptr_size == 8 else ida_bytes.get_dword(curr)
        if not ptr:
            break
            
        # Is the pointer a function?
        if not ida_funcs.get_func(ptr) and not ida_bytes.is_code(ida_bytes.get_flags(ptr)):
            # Sometimes vtables start with an offset to RTTI or 0, so we might skip the first one if it's 0 or not code
            if len(ptrs) == 0:
                pass
            else:
                break
                
        name = ida_name.get_name(ptr) or f"sub_{ptr:X}"
        offset = curr - ea
        ptrs.append(f"offset {offset:#04x}: {name} ({ptr:#x})")
        curr += ptr_size
        
    return "\n".join(ptrs) if ptrs else "No virtual functions found at this address."

def tool_patch_bytes(params):
    """Patch bytes at a specific address in the IDB."""
    ea = _resolve(params.get("ea"))
    if not ea:
        return "ERROR: Missing 'ea' for patch"
    
    bytes_hex = params.get("bytes")
    if not bytes_hex:
        return "ERROR: Missing 'bytes' for patch (e.g., 'EB 05' or '9090')"
        
    try:
        import ida_bytes
    except ImportError:
        return "ERROR: IDA APIs not available"
        
    # Clean the hex string
    clean_hex = bytes_hex.replace(" ", "").replace("0x", "").replace(",", "")
    
    try:
        patch_data = bytes.fromhex(clean_hex)
    except ValueError as e:
        return f"ERROR: Invalid hex bytes '{bytes_hex}': {e}"
        
    # Use segment check instead of is_loaded for robustness on loader-populated segments
    seg = ida_segment.getseg(ea)
    if not seg:
        return f"ERROR: Address {ea:#x} is not in any segment"
        
    try:
        ida_bytes.patch_bytes(ea, patch_data)
        log_modification(ea, "patch_bytes", f"original at {ea:#x}", f"Patched {len(patch_data)} bytes with {clean_hex.upper()}")
        return f"OK: Patched {len(patch_data)} bytes at {ea:#x}."
    except Exception as e:
        return f"ERROR: Failed to patch bytes: {e}"

def tool_get_bytes(params):
    """Read raw bytes from a specific address."""
    ea = _resolve(params.get("ea"))
    size = int(params.get("size", 16))
    if not ea:
        return "ERROR: Missing 'ea' for get_bytes"
    
    # Use segment-aware validation instead of is_loaded() — the latter returns False
    # for loader-populated segments like .idata/.pdata even though they're valid
    seg = ida_segment.getseg(ea)
    if not seg:
        return f"ERROR: Address {ea:#x} is not in any segment."
    
    # Clamp size to segment boundary to prevent reading past the end
    max_readable = seg.end_ea - ea
    if size > max_readable:
        size = max_readable
        if size <= 0:
            seg_name = ida_segment.get_segm_name(seg)
            return f"ERROR: Address {ea:#x} is at the very end of segment '{seg_name}'."
    
    try:
        raw = ida_bytes.get_bytes(ea, size)
        if not raw:
            seg_name = ida_segment.get_segm_name(seg)
            return f"ERROR: Failed to read {size} bytes at {ea:#x} (segment: {seg_name})"
        hex_str = raw.hex(" ")
        # Include segment context so the LLM knows what kind of data this is
        seg_name = ida_segment.get_segm_name(seg)
        return f"[Segment: {seg_name}] {hex_str}"
    except Exception as e:
        return f"ERROR: Exception reading bytes: {e}"

def tool_find_gadgets(params):
    """Search for ROP gadgets (ret, jmp reg, etc.) in the binary."""
    raw_ea = params.get("ea")
    ea = _resolve(raw_ea) if raw_ea not in (None, "") else _get_idb_info()["min_ea"]
    limit = int(params.get("limit", 50))
    search_range = int(params.get("range", 0x10000))
    
    try:
        import ida_bytes
        import idc
    except ImportError:
        return "ERROR: IDA APIs not available"
        
    start_ea = ea or _get_idb_info()["min_ea"]
    end_ea = start_ea + search_range
    
    gadgets = []
    curr = start_ea
    while curr < end_ea and len(gadgets) < limit:
        b0 = ida_bytes.get_byte(curr)
        b1 = ida_bytes.get_byte(curr + 1) if curr + 1 < end_ea else None
        is_gadget = (
            b0 in (0xC3, 0xCB) or
            b0 == 0xC2 or
            (b0 == 0xFF and b1 is not None and (0xD0 <= b1 <= 0xDF or 0xE0 <= b1 <= 0xEF))
        )
        if is_gadget:
            disasm = idc.generate_disasm_line(curr, 0)
            if disasm:
                gadgets.append({"ea": curr, "disasm": idc.tag_remove(disasm)})
        curr += 1

    return gadgets

def tool_get_function_context(params):
    """MEGA-TOOL: Returns decompilation, xrefs, and strings in one shot."""
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return {"error": f"No function at {ea:#x}"}
        
    res = {
        "info": tool_func_info({"ea": ea}),
        "decomp": tool_decompile({"ea": ea}),
        "xrefs_to": tool_xrefs_to({"ea": ea})[:20], # limit to 20 for brevity
        "xrefs_from": tool_xrefs_from({"ea": ea}),
        "strings": tool_strings_in_func({"ea": ea}),
    }
    return res

# ═══════════════════════════════════════════════════════════════
#  NEW TOOLS — Phase 1-5 Features
# ═══════════════════════════════════════════════════════════════

def tool_detect_serialization(params):
    """Detect serialization patterns (protobuf, JSON, flatbuf, custom) in a function."""
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return {"error": f"No function at {ea:#x}"}
    try:
        decomp = str(ida_hexrays.decompile(func.start_ea))
    except Exception:
        decomp = ""
    strings = []
    for item in idautils.FuncItems(func.start_ea):
        for xref in idautils.XrefsFrom(item, 0):
            stype = idc.get_str_type(xref.to)
            if stype is not None and stype >= 0:
                s = idc.get_strlit_contents(xref.to, -1, stype)
                if s:
                    strings.append(s.decode("utf-8", errors="replace"))
    evidence = []
    # Protobuf
    proto_kw = ["google::protobuf", "::Serialize", "ParseFromCodedStream", "MergePartial",
                "SerializeToCodedStream", "InternalSerialize", "ByteSizeLong", "_InternalParse",
                "::default_instance", "protobuf_", ".proto"]
    proto_code = ["<< 3", ">> 3", "& 0x7", "wire_type", "field_number"]
    proto_score = sum(2 for k in proto_kw if k.lower() in decomp.lower())
    proto_score += sum(2 for k in proto_kw if any(k.lower() in s.lower() for s in strings))
    proto_score += sum(1 for p in proto_code if p in decomp)
    if proto_score: evidence.append(f"protobuf indicators (score {proto_score})")
    # JSON
    json_kw = ["rapidjson", "nlohmann", "cJSON_", "json_object", "json_parse",
               "Json::Value", "JsonReader", "JsonWriter", "JSON_"]
    json_score = sum(3 for k in json_kw if k.lower() in decomp.lower())
    json_score += sum(1 for s in strings if any(x in s for x in ['"type"', '"data"', '"result"', '"error"']))
    if json_score: evidence.append(f"JSON indicators (score {json_score})")
    # FlatBuffers
    flat_kw = ["flatbuffers::", "GetRoot<", "CreateVector", "FlatBufferBuilder", "Verifier", "EndTable"]
    flat_score = sum(3 for k in flat_kw if k in decomp)
    if flat_score: evidence.append(f"FlatBuffers indicators (score {flat_score})")
    # Custom binary
    custom_kw = ["htons", "htonl", "ntohs", "ntohl", "bswap", "serialize", "deserialize"]
    import re as _re
    custom_score = sum(2 for k in custom_kw if k.lower() in decomp.lower())
    memcpy_count = len(_re.findall(r'memcpy|memmove|RtlCopyMemory', decomp))
    if memcpy_count >= 3:
        custom_score += memcpy_count
        evidence.append(f"Multiple memcpy ({memcpy_count}) — possible struct packing")
    if custom_score and "custom" not in str(evidence): evidence.append(f"Custom binary indicators (score {custom_score})")
    scores = {"protobuf": proto_score, "json": json_score, "flatbuffers": flat_score, "custom_binary": custom_score}
    best = max(scores, key=scores.get)
    return {"type": best if scores[best] >= 3 else "unknown", "confidence": round(min(scores[best]/10.0, 1.0), 2),
            "scores": scores, "evidence": evidence[:15], "function": ida_funcs.get_func_name(func.start_ea)}

def tool_extract_proto_fields(params):
    """Extract protobuf field numbers and types from a serializer/deserializer function."""
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"
    try:
        decomp = str(ida_hexrays.decompile(func.start_ea))
    except Exception:
        return "ERROR: Decompilation failed"
    import re as _re
    fields = []
    # Pattern: tag == 0xNN (protobuf wire format: field_num << 3 | wire_type)
    for m in _re.finditer(r'(?:tag|field_tag|v\d+)\s*==\s*(?:0x)?([0-9A-Fa-f]+)', decomp):
        try:
            tag = int(m.group(1), 16)
            field_num = tag >> 3
            wire_type = tag & 0x7
            wt_names = {0: "varint/int32", 1: "fixed64/double", 2: "length-delimited/string", 5: "fixed32/float"}
            fields.append({"field_num": field_num, "wire_type": wire_type,
                          "inferred_type": wt_names.get(wire_type, f"wire_{wire_type}"), "tag_hex": f"0x{tag:02x}"})
        except Exception:
            pass
    # Pattern: field shifts like (x << 3) | wire_type
    for m in _re.finditer(r'(\d+)\s*<<\s*3\s*\|\s*(\d+)', decomp):
        fn, wt = int(m.group(1)), int(m.group(2))
        wt_names = {0: "varint/int32", 1: "fixed64/double", 2: "length-delimited/string", 5: "fixed32/float"}
        if not any(f["field_num"] == fn for f in fields):
            fields.append({"field_num": fn, "wire_type": wt, "inferred_type": wt_names.get(wt, f"wire_{wt}")})
    # Sort by field number
    fields.sort(key=lambda f: f["field_num"])
    return {"function": ida_funcs.get_func_name(func.start_ea), "fields": fields, "total": len(fields)}

def tool_reconstruct_schema(params):
    """Build a .proto schema or JSON schema from accumulated field data."""
    fields = params.get("fields", [])
    message_name = params.get("message_name", "UnknownMessage")
    schema_type = params.get("schema_type", "proto")  # "proto" or "json"
    if schema_type == "proto":
        lines = [f'syntax = "proto3";', "", f"message {message_name} {{"]
        wt_to_proto = {0: "int32", 1: "double", 2: "string", 5: "float"}
        for f in fields:
            ptype = f.get("proto_type") or wt_to_proto.get(f.get("wire_type", 0), "bytes")
            fname = f.get("name") or f"field_{f.get('field_num', 0)}"
            lines.append(f"    {ptype} {fname} = {f.get('field_num', 0)};")
        lines.append("}")
        content = "\n".join(lines)
    else:
        props = {}
        for f in fields:
            fname = f.get("name") or f"field_{f.get('field_num', 0)}"
            props[fname] = {"type": f.get("json_type", "string")}
        content = json.dumps({"type": "object", "properties": props}, indent=2)
    # Save to docs
    docs_dir = os.path.join(os.path.dirname(_log_dir()), "docs")
    os.makedirs(docs_dir, exist_ok=True)
    import re as _re
    safe = _re.sub(r'[^a-zA-Z0-9_]', '_', message_name)
    ext = "proto" if schema_type == "proto" else "json"
    path = os.path.join(docs_dir, f"{safe}.{ext}")
    with open(path, "w") as fh:
        fh.write(content)
    return f"OK: Schema saved to {path}\n\n{content}"

def tool_search_session(params):
    """Search across analysis session graphs (cross-IDB)."""
    query = params.get("query", "").lower()
    n_results = int(params.get("limit", 10))
    results = []
    # Search workspace-local session
    session_path = os.path.join(os.path.dirname(_log_dir()), "session_graph.json")
    if os.path.exists(session_path):
        try:
            with open(session_path, "r") as f:
                graph = json.load(f)
            for key, entry in graph.items():
                text = json.dumps(entry, default=str).lower()
                if query in text:
                    results.append(f"[current] {key}: {json.dumps(entry, default=str)[:200]}")
        except Exception:
            pass
    # Search cross-IDB sessions
    home = os.path.expanduser("~")
    sessions_dir = os.path.join(home, ".ida_ai_sessions")
    if os.path.isdir(sessions_dir):
        for fname in os.listdir(sessions_dir):
            if not fname.endswith(".json"): continue
            try:
                with open(os.path.join(sessions_dir, fname), "r") as f:
                    graph = json.load(f)
                for key, entry in graph.items():
                    text = json.dumps(entry, default=str).lower()
                    if query in text:
                        binary = fname.replace(".json", "")
                        results.append(f"[{binary}] {key}: {json.dumps(entry, default=str)[:200]}")
            except Exception:
                pass
    if not results:
        return f"No session data matching '{query}'"
    return "\n".join(results[:n_results])

def tool_web_search(params):
    """Search the web for technical information (constants, algorithms, CVEs)."""
    query = params.get("query", "")
    if not query:
        return "ERROR: Missing 'query'"
    results_text = []
    # Try DuckDuckGo Instant Answers API
    try:
        import urllib.request, urllib.parse
        url = "https://api.duckduckgo.com/?" + urllib.parse.urlencode({"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"})
        req = urllib.request.Request(url, headers={"User-Agent": "IDA-AI/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
        if data.get("Abstract"):
            results_text.append(f"Summary: {data['Abstract']}")
            results_text.append(f"Source: {data.get('AbstractURL', '')}")
        for topic in data.get("RelatedTopics", [])[:5]:
            if isinstance(topic, dict) and "Text" in topic:
                results_text.append(f"• {topic['Text'][:200]}")
    except Exception as e:
        results_text.append(f"DuckDuckGo failed: {e}")
    # Auto-save to knowledge base if we got results
    if results_text and len(results_text) > 1:
        try:
            tool_save_knowledge({"topic": "web_research", "content": f"[{query}] " + " | ".join(results_text[:3])})
        except Exception:
            pass
    return "\n".join(results_text) if results_text else f"No web results for '{query}'"

def tool_generate_frida_hook(params):
    """Generate a smart Frida .js hook script with type-aware argument formatting."""
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"
    name = ida_funcs.get_func_name(func.start_ea)
    module = os.path.basename(_get_idb_info().get("file", "unknown"))
    info = _get_idb_info()
    offset = func.start_ea - info.get("min_ea", 0)
    # Get type info for smart arg formatting
    tinfo = ida_typeinf.tinfo_t()
    ida_nalt.get_tinfo(tinfo, func.start_ea)
    arg_formatters = []
    nargs = 4  # default
    if tinfo and tinfo.is_func():
        fi = ida_typeinf.func_type_data_t()
        if tinfo.get_func_details(fi):
            nargs = max(fi.size(), 1)
            for i in range(fi.size()):
                atype = str(fi[i].type)
                aname = fi[i].name or f"arg{i}"
                if "char *" in atype or "LPCSTR" in atype or "wchar" in atype:
                    arg_formatters.append(f'        try {{ console.log("    {aname} ({atype}) = " + args[{i}].readUtf8String()); }} catch(e) {{ console.log("    {aname} = " + args[{i}]); }}')
                elif "void *" in atype or "BYTE *" in atype or "PVOID" in atype:
                    arg_formatters.append(f'        try {{ console.log("    {aname} ({atype}) = " + hexdump(args[{i}], {{length: 64}})); }} catch(e) {{ console.log("    {aname} = " + args[{i}]); }}')
                elif "int" in atype or "DWORD" in atype or "size_t" in atype or "ULONG" in atype:
                    arg_formatters.append(f'        console.log("    {aname} ({atype}) = " + args[{i}].toInt32());')
                else:
                    arg_formatters.append(f'        console.log("    {aname} ({atype}) = " + args[{i}]);')
    if not arg_formatters:
        for i in range(min(nargs, 6)):
            arg_formatters.append(f'        try {{ console.log("    arg[{i}] = " + args[{i}] + (args[{i}].readUtf8String ? " (\\"" + args[{i}].readUtf8String() + "\\")" : "")); }} catch(e) {{ console.log("    arg[{i}] = " + args[{i}]); }}')
    fmt_block = "\n".join(arg_formatters)
    script = f'''// Frida hook for {name} @ {func.start_ea:#x}
// Module: {module} | Offset: {offset:#x}
// Auto-generated by REAPER — type-aware smart hook

const moduleName = "{module}";
const funcOffset = {offset:#x};
const base = Module.findBaseAddress(moduleName);

Interceptor.attach(base.add(funcOffset), {{
    onEnter: function(args) {{
        console.log("\\n[+] {name} called from " + Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n    "));
{fmt_block}
        this._ts = Date.now();
    }},
    onLeave: function(retval) {{
        const elapsed = Date.now() - (this._ts || 0);
        console.log("    -> Return: " + retval + " (" + elapsed + "ms)");
    }}
}});

console.log("[REAPER] Hooked {name} @ " + base.add(funcOffset));
'''
    hooks_dir = os.path.join(os.path.dirname(_log_dir()), "frida_hooks")
    os.makedirs(hooks_dir, exist_ok=True)
    import re as _re
    safe = _re.sub(r'[^a-zA-Z0-9_]', '_', name)
    path = os.path.join(hooks_dir, f"hook_{safe}.js")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(script)
    return f"OK: Frida hook saved to {path}\n\n{script}"

def tool_scan_rtti(params):
    """Scan for C++ RTTI data structures (MSVC + GCC/Itanium ABI)."""
    limit = int(params.get("limit", 100))
    classes = []
    ptr_size = 8 if _get_idb_info()["bits"] == 64 else 4
    read_ptr = ida_bytes.get_qword if ptr_size == 8 else ida_bytes.get_dword
    # MSVC RTTI: scan .rdata for type_info vftable references
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        seg_name = ida_segment.get_segm_name(seg)
        if seg_name not in (".rdata", ".data", "__const", "__data"): continue
        ea = seg.start_ea
        while ea < seg.end_ea and len(classes) < limit:
            name = ida_name.get_name(ea)
            # MSVC: look for ??_R0 (RTTI Type Descriptor) or ??_7 (vftable)
            if name and (name.startswith("??_R0") or name.startswith("??_7")):
                # Demangle
                demangled = ida_name.demangle_name(name, 0) or name
                class_name = demangled
                # Extract class name from demangled string
                import re as _re
                m = _re.search(r"class\s+(\S+)", demangled) or _re.search(r"struct\s+(\S+)", demangled)
                if m: class_name = m.group(1).rstrip("'\"")
                if name.startswith("??_7"):
                    # This is a vftable — count virtual functions
                    vt_ea = ea + ptr_size  # skip RTTI pointer
                    num_vfuncs = 0
                    while vt_ea < seg.end_ea:
                        ptr = read_ptr(vt_ea)
                        if not ptr or not ida_funcs.get_func(ptr): break
                        num_vfuncs += 1
                        vt_ea += ptr_size
                    classes.append({"class": class_name, "vtable_ea": ea, "num_virtuals": num_vfuncs,
                                   "type": "msvc", "mangled": name})
                elif name.startswith("??_R0"):
                    if not any(c["class"] == class_name for c in classes):
                        classes.append({"class": class_name, "rtti_ea": ea, "type": "msvc", "mangled": name})
            # GCC/Itanium: look for _ZTV (vtable) or _ZTI (typeinfo)
            elif name and (name.startswith("_ZTV") or name.startswith("_ZTI")):
                demangled = ida_name.demangle_name(name, 0) or name
                import re as _re
                m = _re.search(r"for\s+(\S+)", demangled)
                class_name = m.group(1) if m else demangled
                if name.startswith("_ZTV"):
                    vt_ea = ea + ptr_size * 2  # skip offset-to-top + typeinfo pointer
                    num_vfuncs = 0
                    while vt_ea < seg.end_ea:
                        ptr = read_ptr(vt_ea)
                        if not ptr or not ida_funcs.get_func(ptr): break
                        num_vfuncs += 1
                        vt_ea += ptr_size
                    classes.append({"class": class_name, "vtable_ea": ea, "num_virtuals": num_vfuncs,
                                   "type": "gcc_itanium", "mangled": name})
                elif not any(c["class"] == class_name for c in classes):
                    classes.append({"class": class_name, "typeinfo_ea": ea, "type": "gcc_itanium", "mangled": name})
            ea = idc.next_head(ea, seg.end_ea)
            if ea == idaapi.BADADDR: break
    return {"classes": classes, "total": len(classes)}

def tool_reconstruct_class(params):
    """Reconstruct a C++ class definition from vtable + constructor analysis."""
    ea = _resolve(params["ea"])
    class_name = params.get("class_name", "UnknownClass")
    ptr_size = 8 if _get_idb_info()["bits"] == 64 else 4
    read_ptr = ida_bytes.get_qword if ptr_size == 8 else ida_bytes.get_dword
    # Extract vtable entries
    vfuncs = []
    vt_ea = ea
    seg = ida_segment.getseg(ea)
    if not seg: return f"ERROR: No segment at {ea:#x}"
    while vt_ea < seg.end_ea and len(vfuncs) < 100:
        ptr = read_ptr(vt_ea)
        if not ptr: break
        fn = ida_funcs.get_func(ptr)
        if not fn and not ida_bytes.is_code(ida_bytes.get_flags(ptr)):
            if len(vfuncs) > 0: break
            vt_ea += ptr_size; continue
        fname = ida_funcs.get_func_name(fn.start_ea) if fn else f"sub_{ptr:X}"
        offset = vt_ea - ea
        vfuncs.append({"offset": offset, "ea": ptr, "name": fname})
        vt_ea += ptr_size
    # Build vtable struct declaration
    vtbl_lines = [f"struct {class_name}Vtbl {{"]
    for i, vf in enumerate(vfuncs):
        vtbl_lines.append(f"    void (*vfunc_{i})({class_name}*);  // {vf['name']} @ {vf['ea']:#x}")
    vtbl_lines.append("};")
    # Build class struct (basic — vtable pointer + placeholder fields)
    class_lines = [f"struct {class_name} {{", f"    {class_name}Vtbl* vtable;"]
    class_lines.append(f"    char _unknown[0x100];  // TODO: analyze constructor for field layout")
    class_lines.append("};")
    full_decl = "\n".join(vtbl_lines + [""] + class_lines)
    return {"class_name": class_name, "vtable_entries": vfuncs, "declaration": full_decl,
            "num_virtuals": len(vfuncs)}

def tool_get_func_hash(params):
    """Compute a content hash of a function's bytes for binary diffing."""
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func: return {"error": f"No function at {ea:#x}"}
    import hashlib
    raw = ida_bytes.get_bytes(func.start_ea, func.size())
    if not raw: return {"error": f"Cannot read bytes at {ea:#x}"}
    return {"ea": func.start_ea, "name": ida_funcs.get_func_name(func.start_ea),
            "hash": hashlib.sha256(raw).hexdigest(), "size": func.size()}

def tool_export_func_hashes(params):
    """Export all function hashes to a JSON file for offline binary diffing."""
    hashes = []
    for ea in idautils.Functions():
        func = ida_funcs.get_func(ea)
        if not func: continue
        import hashlib
        raw = ida_bytes.get_bytes(func.start_ea, func.size())
        if not raw: continue
        hashes.append({"ea": func.start_ea, "name": ida_funcs.get_func_name(ea),
                       "hash": hashlib.sha256(raw).hexdigest(), "size": func.size()})
    # Save to workspace
    out_dir = os.path.join(os.path.dirname(_log_dir()), "diff")
    os.makedirs(out_dir, exist_ok=True)
    binary_name = os.path.basename(_get_idb_info().get("file", "unknown"))
    path = os.path.join(out_dir, f"{binary_name}_hashes.json")
    with open(path, "w") as f:
        json.dump(hashes, f, indent=2)
    return f"OK: Exported {len(hashes)} function hashes to {path}"
    
def tool_run_command(params):
    """Run a shell command on the host machine."""
    import subprocess
    cmd = params.get("cmd")
    cwd = params.get("cwd")
    if not cmd:
        return "ERROR: Missing 'cmd' parameter"
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=cwd, timeout=60)
        out = res.stdout + "\n" + res.stderr
        return f"CODE {res.returncode}\n{out}"
    except Exception as e:
        return f"ERROR: {e}"

# ═══════════════════════════════════════════════════════════════
#  PHASE 1 — NEW TOOLS
# ═══════════════════════════════════════════════════════════════

def tool_resolve_dynamic_imports(params):
    """Scan for GetProcAddress/LoadLibrary calls and auto-resolve dynamic imports."""
    limit = int(params.get("limit", 200))
    auto_rename = params.get("auto_rename", True)
    results = []

    # Find GetProcAddress and LoadLibrary references
    target_apis = ["GetProcAddress", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
                   "LoadLibraryExW", "GetModuleHandleA", "GetModuleHandleW", "dlsym"]

    for api_name in target_apis:
        api_ea = ida_name.get_name_ea(idaapi.BADADDR, api_name)
        if api_ea == idaapi.BADADDR:
            # Try with module prefix
            for prefix in ["kernel32_", "KERNEL32_", ""]:
                api_ea = ida_name.get_name_ea(idaapi.BADADDR, prefix + api_name)
                if api_ea != idaapi.BADADDR:
                    break
        if api_ea == idaapi.BADADDR:
            continue

        for xref in idautils.XrefsTo(api_ea, 0):
            if len(results) >= limit:
                break
            caller_func = ida_funcs.get_func(xref.frm)
            if not caller_func:
                continue
            caller_name = ida_funcs.get_func_name(caller_func.start_ea)

            # Try to find the string argument (the API name being resolved)
            resolved_name = None
            # Walk backwards from the call site looking for string references
            ea = xref.frm
            for i in range(20):  # Look back up to 20 instructions
                ea = idc.prev_head(ea, caller_func.start_ea)
                if ea == idaapi.BADADDR:
                    break
                for sub_xref in idautils.XrefsFrom(ea, 0):
                    stype = idc.get_str_type(sub_xref.to)
                    if stype is not None and stype >= 0:
                        s = idc.get_strlit_contents(sub_xref.to, -1, stype)
                        if s:
                            candidate = s.decode("utf-8", errors="replace")
                            # Looks like an API name (CamelCase, no spaces, reasonable length)
                            if len(candidate) > 2 and len(candidate) < 80 and " " not in candidate:
                                resolved_name = candidate
                                break
                if resolved_name:
                    break

            entry = {
                "call_site": xref.frm,
                "caller": caller_name,
                "api": api_name,
                "resolved": resolved_name or "unknown",
            }

            # Auto-rename the destination pointer if we resolved the name
            if auto_rename and resolved_name and api_name == "GetProcAddress":
                # Find where the result is stored (next instruction often stores to a global)
                next_ea = idc.next_head(xref.frm, caller_func.end_ea)
                if next_ea != idaapi.BADADDR:
                    for dst_xref in idautils.XrefsFrom(next_ea, 0):
                        if not ida_funcs.get_func(dst_xref.to):  # It's a global, not a function
                            old_name = ida_name.get_name(dst_xref.to) or ""
                            if old_name.startswith("dword_") or old_name.startswith("qword_") or old_name.startswith("off_"):
                                new_name = safe_name(f"pfn_{resolved_name}", dst_xref.to)
                                ida_name.set_name(dst_xref.to, new_name, ida_name.SN_NOWARN | ida_name.SN_FORCE)
                                entry["renamed_ptr"] = f"{old_name} -> {new_name} @ {dst_xref.to:#x}"
                                break

            results.append(entry)

    return {"dynamic_imports": results, "total": len(results)}


def tool_reconstruct_com(params):
    """Reconstruct COM interfaces by hunting QueryInterface implementations and vtables."""
    limit = int(params.get("limit", 50))
    ptr_size = 8 if _get_idb_info()["bits"] == 64 else 4
    read_ptr = ida_bytes.get_qword if ptr_size == 8 else ida_bytes.get_dword
    interfaces = []

    # Strategy 1: Find QueryInterface by name
    qi_candidates = []
    for ea in idautils.Functions():
        name = ida_funcs.get_func_name(ea)
        if name and ("QueryInterface" in name or "Release" in name or "AddRef" in name):
            qi_candidates.append({"ea": ea, "name": name})

    # Strategy 2: Scan vtables for COM pattern (first 3 entries = QI, AddRef, Release)
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        seg_name = ida_segment.get_segm_name(seg)
        if seg_name not in (".rdata", ".data", "__const"):
            continue
        ea = seg.start_ea
        while ea < seg.end_ea - ptr_size * 3 and len(interfaces) < limit:
            # Read 3 consecutive pointers
            p1 = read_ptr(ea)
            p2 = read_ptr(ea + ptr_size)
            p3 = read_ptr(ea + ptr_size * 2)
            # All must be valid function pointers
            if (p1 and p2 and p3 and
                ida_funcs.get_func(p1) and ida_funcs.get_func(p2) and ida_funcs.get_func(p3)):
                f1 = ida_funcs.get_func(p1)
                f2 = ida_funcs.get_func(p2)
                f3 = ida_funcs.get_func(p3)
                # COM heuristic: func1 has 3+ args (this, riid, ppv), func2/func3 have 1 arg (this)
                # Check function sizes — AddRef/Release are typically tiny
                if f2.size() < 64 and f3.size() < 64 and f1.size() > 32:
                    # Count additional vtable entries
                    num_methods = 3
                    check_ea = ea + ptr_size * 3
                    while check_ea < seg.end_ea:
                        p = read_ptr(check_ea)
                        if not p or not ida_funcs.get_func(p):
                            break
                        num_methods += 1
                        check_ea += ptr_size
                        if num_methods > 100:
                            break

                    if num_methods >= 3:
                        name = ida_name.get_name(ea) or f"vtbl_{ea:X}"
                        demangled = ida_name.demangle_name(name, 0) or name
                        methods = []
                        for i in range(num_methods):
                            mp = read_ptr(ea + ptr_size * i)
                            mname = ida_funcs.get_func_name(mp) if ida_funcs.get_func(mp) else f"method_{i}"
                            methods.append({"index": i, "ea": mp, "name": mname})
                        interfaces.append({
                            "vtable_ea": ea, "name": demangled,
                            "num_methods": num_methods, "methods": methods[:20],
                            "is_com": True
                        })
            ea += ptr_size

    return {"interfaces": interfaces, "qi_functions": qi_candidates[:20], "total": len(interfaces)}


def tool_emulate_function(params):
    """Emulate a function using Unicorn Engine (if available) or provide setup instructions."""
    ea = _resolve(params["ea"])
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"

    # Read function bytes
    func_bytes = ida_bytes.get_bytes(func.start_ea, func.size())
    if not func_bytes:
        return f"ERROR: Cannot read bytes at {ea:#x}"

    info = _get_idb_info()
    arch = str(info.get("arch", "")).lower()
    if arch not in ("metapc", "pc", "x86", "i386", "386", "x64", "amd64"):
        return f"ERROR: Unicorn emulation unsupported for architecture '{info.get('arch', 'unknown')}'"
    is_64 = info["bits"] == 64

    # Parse optional register/memory setup
    regs = params.get("registers", {})
    mem_regions = params.get("memory", [])  # [{addr, data_hex, size}]
    max_insns = int(params.get("max_instructions", 1000))

    try:
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_MODE_32
        from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX,
                                        UC_X86_REG_RDX, UC_X86_REG_RSI, UC_X86_REG_RDI,
                                        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RIP,
                                        UC_X86_REG_R8, UC_X86_REG_R9,
                                        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX,
                                        UC_X86_REG_EDX, UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_EIP)

        mode = UC_MODE_64 if is_64 else UC_MODE_32
        mu = Uc(UC_ARCH_X86, mode)

        # Map code region
        CODE_ADDR = func.start_ea & ~0xFFF  # page-align
        CODE_SIZE = ((func.size() + 0xFFF) & ~0xFFF) + 0x1000
        mu.mem_map(CODE_ADDR, CODE_SIZE)
        mu.mem_write(func.start_ea, func_bytes)

        # Map stack
        STACK_ADDR = 0x7FFE0000 if is_64 else 0xBFFE0000
        STACK_SIZE = 0x20000
        mu.mem_map(STACK_ADDR, STACK_SIZE)

        # Set stack pointer
        sp_reg = UC_X86_REG_RSP if is_64 else UC_X86_REG_ESP
        mu.reg_write(sp_reg, STACK_ADDR + STACK_SIZE // 2)

        # Map additional memory regions
        for region in mem_regions:
            addr = int(region.get("addr", "0"), 0)
            size = int(region.get("size", 0x1000))
            data = bytes.fromhex(region.get("data_hex", "").replace(" ", "")) if region.get("data_hex") else b'\x00' * size
            mu.mem_map(addr & ~0xFFF, ((size + 0xFFF) & ~0xFFF) + 0x1000)
            mu.mem_write(addr, data)

        # Set user-provided registers
        reg_map_64 = {"rax": UC_X86_REG_RAX, "rbx": UC_X86_REG_RBX, "rcx": UC_X86_REG_RCX,
                      "rdx": UC_X86_REG_RDX, "rsi": UC_X86_REG_RSI, "rdi": UC_X86_REG_RDI,
                      "r8": UC_X86_REG_R8, "r9": UC_X86_REG_R9}
        reg_map_32 = {"eax": UC_X86_REG_EAX, "ebx": UC_X86_REG_EBX, "ecx": UC_X86_REG_ECX,
                      "edx": UC_X86_REG_EDX}
        reg_map = reg_map_64 if is_64 else reg_map_32
        for rname, rval in regs.items():
            if rname.lower() in reg_map:
                mu.reg_write(reg_map[rname.lower()], int(str(rval), 0))

        # Emulate
        insn_count = [0]
        def hook_code(uc, address, size, user_data):
            insn_count[0] += 1
            if insn_count[0] >= max_insns:
                uc.emu_stop()

        from unicorn import UC_HOOK_CODE
        mu.hook_add(UC_HOOK_CODE, hook_code)

        try:
            mu.emu_start(func.start_ea, func.start_ea + func.size(), timeout=5000000)
        except Exception as emu_err:
            pass  # Capture state even on crash

        # Read final register state
        if is_64:
            final_regs = {
                "rax": mu.reg_read(UC_X86_REG_RAX), "rbx": mu.reg_read(UC_X86_REG_RBX),
                "rcx": mu.reg_read(UC_X86_REG_RCX), "rdx": mu.reg_read(UC_X86_REG_RDX),
                "rsi": mu.reg_read(UC_X86_REG_RSI), "rdi": mu.reg_read(UC_X86_REG_RDI),
                "rsp": mu.reg_read(UC_X86_REG_RSP), "rbp": mu.reg_read(UC_X86_REG_RBP),
                "rip": mu.reg_read(UC_X86_REG_RIP), "r8": mu.reg_read(UC_X86_REG_R8),
                "r9": mu.reg_read(UC_X86_REG_R9),
            }
        else:
            final_regs = {
                "eax": mu.reg_read(UC_X86_REG_EAX), "ebx": mu.reg_read(UC_X86_REG_EBX),
                "ecx": mu.reg_read(UC_X86_REG_ECX), "edx": mu.reg_read(UC_X86_REG_EDX),
                "esp": mu.reg_read(UC_X86_REG_ESP), "ebp": mu.reg_read(UC_X86_REG_EBP),
                "eip": mu.reg_read(UC_X86_REG_EIP),
            }

        # Read stack around SP for context
        sp_val = final_regs.get("rsp", final_regs.get("esp", 0))
        try:
            stack_dump = mu.mem_read(sp_val - 0x20, 0x80).hex(" ")
        except Exception:
            stack_dump = "unreadable"

        return {
            "function": ida_funcs.get_func_name(func.start_ea),
            "instructions_executed": insn_count[0],
            "registers": {k: f"0x{v:x}" for k, v in final_regs.items()},
            "stack_around_sp": stack_dump,
            "status": "completed" if insn_count[0] < max_insns else "hit_instruction_limit"
        }

    except ImportError:
        # Unicorn not available — return setup instructions + raw bytes for external emulation
        return {
            "error": "Unicorn Engine not installed in IDA's Python environment",
            "install": "pip install unicorn (in IDA's Python)",
            "function": ida_funcs.get_func_name(func.start_ea),
            "func_bytes_hex": func_bytes.hex(),
            "func_addr": f"{func.start_ea:#x}",
            "func_size": func.size(),
            "arch": "x86_64" if is_64 else "x86",
            "hint": "You can use these bytes to emulate externally with Unicorn or QEMU."
        }


def tool_generate_exploit_template(params):
    """Generate a pwntools exploit template for a discovered vulnerability."""
    ea = _resolve(params.get("ea", "0"))
    vuln_type = params.get("vuln_type", "buffer_overflow")  # buffer_overflow, format_string, use_after_free, integer_overflow
    target_binary = params.get("binary", os.path.basename(_get_idb_info().get("file", "target")))
    buffer_size = int(params.get("buffer_size", 256))
    info = _get_idb_info()
    is_64 = info["bits"] == 64
    func_name = ""
    if ea:
        func = ida_funcs.get_func(ea)
        if func:
            func_name = ida_funcs.get_func_name(func.start_ea)

    # Collect ROP gadgets for the template
    gadgets_raw = tool_find_gadgets({"limit": 20})
    gadget_lines = []
    if isinstance(gadgets_raw, list):
        for g in gadgets_raw[:10]:
            gadget_lines.append(f"# {g.get('ea', 0):#x}: {g.get('disasm', '')}")

    gadgets_comment = "\n".join(gadget_lines) if gadget_lines else "# No gadgets found — run find_gadgets manually"

    templates = {
        "buffer_overflow": f'''#!/usr/bin/env python3
"""
Exploit Template — Buffer Overflow
Target: {target_binary}
Function: {func_name} @ {ea:#x}
Generated by REAPER AEG
"""
from pwn import *

context.binary = ELF('./{target_binary}')
context.arch = '{"amd64" if is_64 else "i386"}'
context.log_level = 'info'

# ═══ Configuration ═══
BUFFER_SIZE = {buffer_size}
OFFSET_RIP = BUFFER_SIZE + {"8" if is_64 else "4"}  # Adjust after pattern_offset

# ═══ ROP Gadgets ═══
{gadgets_comment}

# ═══ Exploit ═══
def exploit():
    # p = process('./{target_binary}')
    # p = remote('target', 1337)

    # Step 1: Find exact offset
    # payload = cyclic({buffer_size + 64})
    # p.sendline(payload)
    # core = p.corefile
    # offset = cyclic_find(core.{"rip" if is_64 else "eip"})

    # Step 2: Build ROP chain
    rop = ROP(context.binary)
    # rop.call('system', [next(context.binary.search(b'/bin/sh'))])

    payload = flat({{
        OFFSET_RIP: rop.chain(),
    }})

    log.info(f"Payload size: {{len(payload)}}")
    # p.sendline(payload)
    # p.interactive()

if __name__ == '__main__':
    exploit()
''',
        "format_string": f'''#!/usr/bin/env python3
"""
Exploit Template — Format String
Target: {target_binary}
Function: {func_name} @ {ea:#x}
Generated by REAPER AEG
"""
from pwn import *

context.binary = ELF('./{target_binary}')
context.arch = '{"amd64" if is_64 else "i386"}'

def exploit():
    # p = process('./{target_binary}')

    # Step 1: Leak stack/GOT addresses
    # for i in range(1, 30):
    #     p.sendline(f'%{{i}}$p')
    #     leak = p.recvline()
    #     log.info(f"Offset {{i}}: {{leak}}")

    # Step 2: Arbitrary write via format string
    # writes = {{elf.got['printf']: elf.symbols['win']}}
    # payload = fmtstr_payload(OFFSET, writes)
    # p.sendline(payload)
    # p.interactive()
    pass

if __name__ == '__main__':
    exploit()
''',
    }

    script = templates.get(vuln_type, templates["buffer_overflow"])

    # Save to workspace
    exploits_dir = os.path.join(os.path.dirname(_log_dir()), "exploits")
    os.makedirs(exploits_dir, exist_ok=True)
    import re as _re
    safe = _re.sub(r'[^a-zA-Z0-9_]', '_', func_name or "exploit")
    path = os.path.join(exploits_dir, f"exploit_{safe}.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(script)
    return f"OK: Exploit template saved to {path}\n\n{script}"


def tool_scan_game_entities(params):
    """Scan binary for game engine entity/player patterns and generate SDK headers."""
    limit = int(params.get("limit", 100))
    ptr_size = 8 if _get_idb_info()["bits"] == 64 else 4
    entities = []
    sdk_hints = []

    # Pattern 1: Search for common game engine strings
    game_keywords = [
        "health", "Health", "m_iHealth", "m_flHealth",
        "position", "Position", "m_vecOrigin", "m_vecPosition",
        "velocity", "Velocity", "m_vecVelocity",
        "player", "Player", "LocalPlayer", "m_pLocalPlayer",
        "entity", "Entity", "EntityList", "m_pEntityList",
        "team", "Team", "m_iTeamNum",
        "armor", "Armor", "m_ArmorValue",
        "ammo", "Ammo", "m_iAmmo", "m_iClip1",
        "weapon", "Weapon", "m_hActiveWeapon",
        "bone", "Bone", "m_dwBoneMatrix",
        "viewangle", "ViewAngle", "m_angEyeAngles",
    ]

    # Search strings in the binary
    found_strings = {}
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if not seg:
            continue
        ea = seg.start_ea
        while ea < seg.end_ea and len(found_strings) < limit * 2:
            stype = idc.get_str_type(ea)
            if stype is not None and stype >= 0:
                s = idc.get_strlit_contents(ea, -1, stype)
                if s:
                    decoded = s.decode("utf-8", errors="replace")
                    for kw in game_keywords:
                        if kw.lower() in decoded.lower():
                            found_strings[ea] = decoded
                            # Track xrefs to find the functions that use these
                            for xref in idautils.XrefsTo(ea, 0):
                                fn = ida_funcs.get_func(xref.frm)
                                if fn:
                                    entities.append({
                                        "string": decoded,
                                        "string_ea": ea,
                                        "ref_func": ida_funcs.get_func_name(fn.start_ea),
                                        "ref_ea": fn.start_ea,
                                        "keyword_match": kw,
                                    })
                            break
            ea = idc.next_head(ea, seg.end_ea)
            if ea == idaapi.BADADDR:
                break

    # Pattern 2: Scan for float triplets in .rdata/.data (potential Vector3 structs)
    vector_candidates = []
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        seg_name = ida_segment.get_segm_name(seg)
        if seg_name not in (".data", ".bss", "__data"):
            continue
        ea = seg.start_ea
        while ea < seg.end_ea - 12 and len(vector_candidates) < 20:
            # Read 3 consecutive floats
            import struct
            try:
                raw = ida_bytes.get_bytes(ea, 12)
                if raw:
                    f1, f2, f3 = struct.unpack("<fff", raw)
                    # Reasonable coordinate/angle values
                    if all(-10000 < v < 10000 for v in (f1, f2, f3)) and any(v != 0 for v in (f1, f2, f3)):
                        name = ida_name.get_name(ea) or f"data_{ea:X}"
                        if not name.startswith("sub_"):
                            vector_candidates.append({
                                "ea": ea, "name": name,
                                "values": [round(f1, 4), round(f2, 4), round(f3, 4)],
                            })
            except Exception:
                pass
            ea += 4

    # Generate SDK header stub
    sdk_header = f"""// Auto-generated Game SDK Header
// Binary: {os.path.basename(_get_idb_info().get("file", "unknown"))}
// Generated by REAPER Game SDK Scanner

#pragma once
#include <cstdint>

struct Vector3 {{
    float x, y, z;
}};

struct Vector2 {{
    float x, y;
}};

// TODO: Fill in offsets from entity analysis
struct PlayerEntity {{
    void* vtable;                    // 0x0000
    char _pad_0008[0x98];           // 0x{ptr_size:04X}
    int32_t iHealth;                // 0x00A0  (verify offset)
    int32_t iMaxHealth;             // 0x00A4
    int32_t iTeamNum;               // 0x00A8
    char _pad_00AC[0x54];           // 0x00AC
    Vector3 vecOrigin;              // 0x0100  (verify offset)
    Vector3 vecVelocity;            // 0x010C
    Vector3 angEyeAngles;           // 0x0118
    char _pad_0124[0xDC];           // 0x0124
    void* pActiveWeapon;            // 0x0200  (verify offset)
}};

// Pointer patterns found:
"""
    for e in entities[:15]:
        sdk_header += f"// {e['keyword_match']}: \"{e['string']}\" referenced by {e['ref_func']} @ {e['ref_ea']:#x}\n"

    # Save SDK header
    docs_dir = os.path.join(os.path.dirname(_log_dir()), "docs")
    os.makedirs(docs_dir, exist_ok=True)
    path = os.path.join(docs_dir, "game_sdk.h")
    with open(path, "w") as fh:
        fh.write(sdk_header)

    return {
        "entities": entities[:limit],
        "vector_candidates": vector_candidates[:10],
        "total_entity_refs": len(entities),
        "sdk_header_path": path,
    }



# ═══════════════════════════════════════════════════════════════
#  CRYPTO / ANTI-ANALYSIS / R2 TOOLS
# ═══════════════════════════════════════════════════════════════

# ── Crypto constant signatures (byte sequences to search in data segments) ──
_CRYPTO_SIGNATURES = {
    "AES": {
        "s_box_start":     bytes([0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76]),
        "inv_s_box_start": bytes([0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb]),
    },
    "SHA256": {
        "init_hash": bytes([0x67,0xe6,0x09,0x6a,0x85,0xae,0x67,0xbb]),
    },
    "MD5": {
        "init_state": bytes([0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef]),
    },
    "SHA1": {
        "init_hash": bytes([0x67,0x45,0x23,0x01,0xef,0xcd,0xab,0x89]),
    },
    "ChaCha20": {
        "constant":  bytes([0x65,0x78,0x70,0x61,0x6e,0x64,0x20,0x33,0x32,0x2d,0x62,0x79,0x74,0x65,0x20,0x6b]),  # "expand 32-byte k"
    },
    "Blowfish": {
        "p_array_start": bytes([0x24,0x3f,0x6a,0x88,0x85,0xa3,0x08,0xd3]),  # first two P-array entries LE
    },
    "DES": {
        "permutation_start": bytes([0x3a,0x32,0x2a,0x22,0x1a,0x12,0x0a,0x02]),  # IP table start
    },
    "CRC32": {
        "poly_start": bytes([0x00,0x00,0x00,0x00,0x96,0x30,0x07,0x77]),  # first two CRC32 table entries LE
    },
}

# ── Anti-debug imports ──
_ANTI_DEBUG_IMPORTS = {
    "IsDebuggerPresent":             ("kernel32.dll", "low"),
    "CheckRemoteDebuggerPresent":    ("kernel32.dll", "medium"),
    "NtQueryInformationProcess":     ("ntdll.dll",    "high"),
    "ZwQueryInformationProcess":     ("ntdll.dll",    "high"),
    "OutputDebugStringA":            ("kernel32.dll", "low"),
    "OutputDebugStringW":            ("kernel32.dll", "low"),
    "FindWindow":                    ("user32.dll",   "low"),
    "FindWindowA":                   ("user32.dll",   "low"),
    "FindWindowW":                   ("user32.dll",   "low"),
    "DebugActiveProcess":            ("kernel32.dll", "medium"),
    "SetUnhandledExceptionFilter":   ("kernel32.dll", "low"),
    "UnhandledExceptionFilter":      ("kernel32.dll", "medium"),
    "RtlQueryProcessHeapInformation":("ntdll.dll",    "high"),
    "NtSetInformationThread":        ("ntdll.dll",    "high"),
    "CloseHandle":                   ("kernel32.dll", "low"),
}

_ANTI_VM_IMPORTS = {
    "GetSystemFirmwareTable":     ("kernel32.dll", "VMware/VBox"),
    "EnumSystemFirmwareTables":   ("kernel32.dll", "VMware/VBox"),
    "GetSystemInfo":              ("kernel32.dll", "VMware/VBox"),
    "GlobalMemoryStatusEx":       ("kernel32.dll", "VMware"),
}

# VM-specific strings to search for
_VM_STRING_SIGNATURES = [
    ("vmware", "VMware"), ("vbox", "VirtualBox"), ("virtualbox", "VirtualBox"),
    ("qemu", "QEMU"), ("xen", "Xen"), ("parallels", "Parallels"),
    ("vboxhook", "VirtualBox"), ("vmhgfs", "VMware"), ("vmmouse", "VMware"),
    ("vmtoolsd", "VMware"), ("vboxservice", "VirtualBox"),
    ("VMWARESVGA", "VMware"), ("Red Hat VirtIO", "QEMU"),
    ("VBoxVideo", "VirtualBox"), ("VMware SVGA", "VMware"),
]

_OBFUSCATION_PATTERNS = [
    "junk_code", "opaque_predicate", "control_flow_flat", "string_encrypt",
    "dead_code", "substitution",
]


def tool_detect_crypto(params):
    """Scan all data/rdata segments for known cryptographic algorithm constants."""
    results = []
    min_confidence = float(params.get("min_confidence", 0.7))

    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        seg_name = ida_segment.get_segm_name(seg)
        # Only scan data/rdata — not code segments
        seg_class = idc.get_segm_attr(seg.start_ea, idc.SEGATTR_TYPE)
        if seg_class not in (2, 3) and seg_name not in (".rdata", ".data", ".rodata", "__const", "__data", "__DATA"):
            continue
        seg_size = seg.end_ea - seg.start_ea
        if seg_size <= 0 or seg_size > 0x4000000:  # skip unreasonably large segs
            continue
        seg_bytes = ida_bytes.get_bytes(seg.start_ea, seg_size)
        if not seg_bytes:
            continue

        for algo, sigs in _CRYPTO_SIGNATURES.items():
            for sig_name, pattern in sigs.items():
                if pattern is None:
                    continue
                offset = 0
                while True:
                    idx = seg_bytes.find(pattern, offset)
                    if idx == -1:
                        break
                    hit_ea = seg.start_ea + idx
                    results.append({
                        "algorithm":  algo,
                        "address":    hit_ea,
                        "confidence": 0.92,
                        "evidence":   f"{sig_name} match ({len(pattern)} bytes) in {seg_name}",
                        "key_size":   None,
                    })
                    offset = idx + 1

    # Also check imports for RC4-style algorithms detected by name only
    for imp_seg in idautils.Segments():
        seg = ida_segment.getseg(imp_seg)
        if ida_segment.get_segm_name(seg) not in (".idata", "__import"):
            continue
        ea = seg.start_ea
        while ea < seg.end_ea:
            name = ida_name.get_name(ea) or ""
            lname = name.lower()
            if "crypt" in lname or "aes" in lname or "sha" in lname or "md5" in lname or "hmac" in lname:
                results.append({
                    "algorithm":  "Unknown (import name heuristic)",
                    "address":    ea,
                    "confidence": 0.6,
                    "evidence":   f"Import name: {name}",
                    "key_size":   None,
                })
            ea = idc.next_head(ea, seg.end_ea)
            if ea == idaapi.BADADDR:
                break

    filtered = [r for r in results if r["confidence"] >= min_confidence]
    return {"crypto_hits": filtered, "total": len(filtered)}


def tool_match_crypto_constants(params):
    """Match bytes at a specific address against the crypto constant database."""
    ea = _resolve(params["ea"])
    size = int(params.get("size", 256))
    data = ida_bytes.get_bytes(ea, size)
    if not data:
        return {"error": f"Cannot read {size} bytes at {ea:#x}"}

    matches = []
    for algo, sigs in _CRYPTO_SIGNATURES.items():
        for sig_name, pattern in sigs.items():
            if pattern is None:
                continue
            idx = data.find(pattern)
            if idx != -1:
                matches.append({
                    "algorithm": algo,
                    "constant":  sig_name,
                    "offset":    idx,
                    "match_ea":  ea + idx,
                })
    return {"ea": ea, "size": size, "matches": matches, "total": len(matches)}


def tool_detect_anti_debug(params):
    """Detect anti-debugging techniques in the binary."""
    techniques = []

    # 1. Import-based detection
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if ida_segment.get_segm_name(seg) not in (".idata", "extern", "__import"):
            continue
        ea = seg.start_ea
        while ea < seg.end_ea:
            name = ida_name.get_name(ea) or ""
            for api, (dll, severity) in _ANTI_DEBUG_IMPORTS.items():
                if api.lower() in name.lower():
                    # Find all xrefs to this import address
                    xref_eas = [x.frm for x in idautils.XrefsTo(ea, 0)]
                    techniques.append({
                        "type":      "api_import",
                        "api":       api,
                        "dll":       dll,
                        "address":   ea,
                        "xrefs":     xref_eas[:5],
                        "severity":  severity,
                        "description": f"Import of {api} from {dll}",
                    })
            ea = idc.next_head(ea, seg.end_ea)
            if ea == idaapi.BADADDR:
                break

    # 2. Inline PEB.BeingDebugged check (fs:[30h]/gs:[60h] then offset 2)
    # Look for: MOV EAX, FS:[30h] or MOV RAX, GS:[60h]
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        ea = func.start_ea
        while ea < func.end_ea:
            disasm = idc.GetDisasm(ea)
            if disasm and ("fs:" in disasm.lower() or "gs:" in disasm.lower()):
                if "30h" in disasm or "60h" in disasm or "0x30" in disasm or "0x60" in disasm:
                    techniques.append({
                        "type":      "peb_check",
                        "address":   ea,
                        "severity":  "medium",
                        "description": f"PEB access at {ea:#x}: {disasm.strip()}",
                    })
            # RDTSC timing check
            if disasm and "rdtsc" in disasm.lower():
                techniques.append({
                    "type":      "timing_rdtsc",
                    "address":   ea,
                    "severity":  "medium",
                    "description": f"RDTSC timing check at {ea:#x}",
                })
            # INT 3 (0xCC) software breakpoint bait
            if disasm and ("int     3" in disasm.lower() or "int3" in disasm.lower()):
                techniques.append({
                    "type":      "int3_bait",
                    "address":   ea,
                    "severity":  "low",
                    "description": f"INT3 bait at {ea:#x}",
                })
            ea = idc.next_head(ea, func.end_ea)
            if ea == idaapi.BADADDR:
                break

    # De-duplicate by (type, address)
    seen = set()
    deduped = []
    for t in techniques:
        key = (t["type"], t["address"])
        if key not in seen:
            seen.add(key)
            deduped.append(t)

    return {"techniques": deduped, "total": len(deduped)}


def tool_detect_anti_vm(params):
    """Detect anti-VM / anti-sandbox techniques in the binary."""
    techniques = []

    # 1. Import-based
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if ida_segment.get_segm_name(seg) not in (".idata", "extern", "__import"):
            continue
        ea = seg.start_ea
        while ea < seg.end_ea:
            name = ida_name.get_name(ea) or ""
            for api, (dll, vm_target) in _ANTI_VM_IMPORTS.items():
                if api.lower() in name.lower():
                    techniques.append({
                        "type":      "api_import",
                        "api":       api,
                        "address":   ea,
                        "vm_target": vm_target,
                        "severity":  "medium",
                        "description": f"Import of {api} (used in VM detection)",
                    })
            ea = idc.next_head(ea, seg.end_ea)
            if ea == idaapi.BADADDR:
                break

    # 2. VM-specific string references
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        seg_size = seg.end_ea - seg.start_ea
        if seg_size <= 0 or seg_size > 0x2000000:
            continue
        seg_bytes = ida_bytes.get_bytes(seg.start_ea, seg_size)
        if not seg_bytes:
            continue
        seg_bytes_lower = seg_bytes.lower()
        for pattern, vm_name in _VM_STRING_SIGNATURES:
            idx = seg_bytes_lower.find(pattern.encode())
            if idx != -1:
                hit_ea = seg.start_ea + idx
                techniques.append({
                    "type":      "vm_string",
                    "address":   hit_ea,
                    "vm_target": vm_name,
                    "severity":  "high",
                    "description": f"VM artifact string '{pattern}' found in {ida_segment.get_segm_name(seg)} at {hit_ea:#x}",
                })

    # 3. CPUID instruction scan
    for func_ea in idautils.Functions():
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        ea = func.start_ea
        while ea < func.end_ea:
            disasm = idc.GetDisasm(ea)
            if disasm and "cpuid" in disasm.lower():
                techniques.append({
                    "type":      "cpuid_check",
                    "address":   ea,
                    "vm_target": "Generic (hypervisor bit check)",
                    "severity":  "high",
                    "description": f"CPUID instruction at {ea:#x}: {disasm.strip()}",
                })
            # VMware I/O port (0x5658 = 'VX')
            if disasm and ("5658h" in disasm or "0x5658" in disasm or "22136" in disasm):
                techniques.append({
                    "type":      "vmware_io_port",
                    "address":   ea,
                    "vm_target": "VMware",
                    "severity":  "high",
                    "description": f"VMware I/O port 0x5658 access at {ea:#x}",
                })
            ea = idc.next_head(ea, func.end_ea)
            if ea == idaapi.BADADDR:
                break

    # De-duplicate
    seen = set()
    deduped = []
    for t in techniques:
        key = (t["type"], t["address"])
        if key not in seen:
            seen.add(key)
            deduped.append(t)

    return {"techniques": deduped, "total": len(deduped)}


def tool_detect_obfuscation(params):
    """Detect code obfuscation techniques in the binary."""
    techniques = []
    func_limit = int(params.get("func_limit", 200))

    funcs_analyzed = 0
    for func_ea in idautils.Functions():
        if funcs_analyzed >= func_limit:
            break
        funcs_analyzed += 1
        func = ida_funcs.get_func(func_ea)
        if not func:
            continue
        func_name = ida_funcs.get_func_name(func_ea)

        # 1. Control flow flattening: many blocks of similar size branching to a dispatcher
        blocks = list(idaapi.FlowChart(func))
        if len(blocks) > 15:
            sizes = [b.size for b in blocks]
            avg_size = sum(sizes) / len(sizes)
            # Flat CFF: high block count, many blocks of similar size, single dominant block
            max_size = max(sizes)
            similar_ratio = sum(1 for s in sizes if abs(s - avg_size) < avg_size * 0.3) / len(sizes)
            if similar_ratio > 0.7 and len(blocks) > 20:
                techniques.append({
                    "type":      "control_flow_flat",
                    "address":   func_ea,
                    "description": f"{func_name}: {len(blocks)} blocks, {similar_ratio:.0%} similar size (possible CFF dispatcher)",
                })

        # 2. Opaque predicates: unconditional jumps followed by dead code
        ea = func.start_ea
        junk_count = 0
        jmp_to_next = 0
        prev_was_jmp = False
        while ea < func.end_ea:
            disasm = idc.GetDisasm(ea)
            if not disasm:
                ea = idc.next_head(ea, func.end_ea)
                if ea == idaapi.BADADDR:
                    break
                continue
            insn_size = idc.get_item_size(ea)
            # JMP to immediate next instruction = opaque predicate candidate
            if disasm.startswith("jmp") and insn_size:
                target = idc.get_operand_value(ea, 0)
                if target == ea + insn_size:
                    jmp_to_next += 1
            # XOR reg, reg (common junk)
            if "xor" in disasm.lower():
                op0 = idc.print_operand(ea, 0)
                op1 = idc.print_operand(ea, 1)
                if op0 and op1 and op0 == op1:
                    junk_count += 1
            ea = idc.next_head(ea, func.end_ea)
            if ea == idaapi.BADADDR:
                break

        if jmp_to_next >= 3:
            techniques.append({
                "type":      "opaque_predicate",
                "address":   func_ea,
                "description": f"{func_name}: {jmp_to_next} JMP-to-next instructions (opaque predicates)",
            })
        if junk_count >= 5:
            techniques.append({
                "type":      "junk_code",
                "address":   func_ea,
                "description": f"{func_name}: {junk_count} redundant XOR-self instructions (junk code)",
            })

        # 3. High instruction count with low string reference count => possible string encryption
        if func.size() > 500:
            strs = tool_strings_in_func({"ea": func_ea})
            if isinstance(strs, list) and len(strs) == 0:
                techniques.append({
                    "type":      "string_encrypt",
                    "address":   func_ea,
                    "description": f"{func_name}: large function ({func.size()} bytes) with zero string refs — possible string encryption",
                })

    # 4. Packed/high-entropy sections
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        seg_name = ida_segment.get_segm_name(seg)
        seg_size = seg.end_ea - seg.start_ea
        if seg_size < 0x200 or seg_size > 0x2000000:
            continue
        # Check if segment has unusual permissions (write+exec)
        seg_perm = idc.get_segm_attr(seg.start_ea, idc.SEGATTR_PERM)
        EXEC  = 0x1
        WRITE = 0x2
        if seg_perm and (seg_perm & EXEC) and (seg_perm & WRITE):
            techniques.append({
                "type":      "wx_segment",
                "address":   seg.start_ea,
                "description": f"Segment {seg_name} is writable+executable — possible self-modifying/packed code",
            })

    return {"techniques": techniques, "total": len(techniques)}


def tool_generate_r2_script(params):
    """Generate a radare2 (r2pipe) Python analysis script exporting current IDA analysis."""
    output_path = params.get("output_path", "")
    info = _get_idb_info()
    binary_name = os.path.basename(info.get("file", "target"))
    is_64 = info.get("bits", 32) == 64

    # Collect functions
    func_entries = []
    for ea in idautils.Functions():
        func = ida_funcs.get_func(ea)
        if not func:
            continue
        name = ida_funcs.get_func_name(ea)
        if name.startswith("sub_"):
            continue  # Skip unanalyzed
        func_entries.append((ea, name, func.size()))

    func_lines = []
    for ea, name, size in func_entries[:500]:
        import re as _re
        safe = _re.sub(r'[^a-zA-Z0-9_]', '_', name)
        func_lines.append(f'    r2.cmd(f"afn {safe} {ea:#x}")  # size={size}')

    func_block = "\n".join(func_lines) if func_lines else "    pass  # No named functions found"

    # Collect structs from IDA's local types
    struct_lines = []
    try:
        import ida_struct
        qty = ida_struct.get_struc_qty()
        for idx in range(qty):
            sid = ida_struct.get_struc_by_idx(idx)
            sptr = ida_struct.get_struc(sid)
            sname = ida_struct.get_struc_name(sid) or f"struct_{idx}"
            size = ida_struct.get_struc_size(sptr) if sptr else 0
            struct_lines.append(f"    # struct {sname} (sid={sid:#x}, size={size})")
    except Exception:
        try:
            qty = idc.get_struc_qty()
            for idx in range(qty):
                sid = idc.get_struc_by_idx(idx)
                sname = idc.get_struc_name(sid) or f"struct_{idx}"
                struct_lines.append(f"    # struct {sname} (sid={sid:#x})")
        except Exception:
            pass

    struct_block = "\n".join(struct_lines[:100]) if struct_lines else "    pass"

    script = f'''#!/usr/bin/env python3
"""
r2pipe Analysis Script — Auto-generated by IDA-AI (REAPER)
Binary: {binary_name}
Arch: {"amd64" if is_64 else "x86"}
Generated: via tool_generate_r2_script
"""

import r2pipe
import json
import sys

BINARY = "{binary_name}"

def main():
    r2 = r2pipe.open(BINARY, flags=["-2"])  # -2 = quiet mode

    # ─── Initial Analysis ───
    print("[*] Running analysis...")
    r2.cmd("aaa")           # analyze all
    r2.cmd("e anal.jmptbl=true")
    r2.cmd("e anal.hasnext=true")

    # ─── Apply Named Functions from IDA ───
    print("[*] Applying {len(func_entries)} function names from IDA...")
{func_block}

    # ─── IDA Struct Definitions ───
    print("[*] Struct annotations:")
{struct_block}

    # ─── Export Analysis ───
    print("[*] Exporting function list...")
    funcs = json.loads(r2.cmd("aflj"))
    with open("r2_functions.json", "w") as fh:
        json.dump(funcs, fh, indent=2)
    print(f"[+] Exported {{len(funcs)}} functions to r2_functions.json")

    # ─── Useful Queries ───
    print("[*] Listing imports:")
    print(r2.cmd("iij"))

    print("[*] Listing strings:")
    print(r2.cmd("izj"))

    print("[*] Done. Interactive mode:")
    r2.cmd("s main")  # Seek to main if found
    print(r2.cmd("pdf"))  # Print disassembly of current function

    r2.quit()

if __name__ == "__main__":
    main()
'''

    # Optionally save to file
    if output_path:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(script)
            return f"OK: r2pipe script saved to {output_path}\n\n{script}"
        except Exception as e:
            return f"ERROR saving to {output_path}: {e}\n\n{script}"
    else:
        # Save to workspace docs dir by default
        docs_dir = os.path.join(os.path.dirname(_log_dir()), "docs")
        os.makedirs(docs_dir, exist_ok=True)
        path = os.path.join(docs_dir, "r2_analysis.py")
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(script)
            return f"OK: r2pipe script saved to {path}\n\n{script}"
        except Exception as e:
            return f"ERROR saving to {path}: {e}\n\n{script}"


def tool_detect_anti_analysis(params):
    """Run all anti-analysis detectors and optionally color suspicious functions."""
    color = params.get("color", True)
    anti_debug = tool_detect_anti_debug(params)
    anti_vm = tool_detect_anti_vm(params)
    obfuscation = tool_detect_obfuscation(params)

    combined = []
    for group_name, result in [
        ("anti_debug", anti_debug),
        ("anti_vm", anti_vm),
        ("obfuscation", obfuscation),
    ]:
        for item in result.get("techniques", []):
            enriched = dict(item)
            enriched["category"] = group_name
            combined.append(enriched)

    if color:
        seen_funcs = set()
        for item in combined:
            ea = item.get("address")
            func = ida_funcs.get_func(ea) if ea is not None else None
            if func and func.start_ea not in seen_funcs:
                seen_funcs.add(func.start_ea)
                try:
                    idc.set_color(func.start_ea, idc.CIC_FUNC, 0x0000FF)
                except Exception:
                    pass

    mitigation_lines = [
        "# IDA Python mitigation hints generated by IDA-AI",
        "# Review each site before patching; this script only annotates.",
        "import idc",
    ]
    for item in combined[:200]:
        ea = item.get("address")
        if ea is not None:
            desc = str(item.get("description", item.get("type", "anti-analysis"))).replace('"', "'")
            mitigation_lines.append(f'idc.set_cmt({ea:#x}, "ANTI-ANALYSIS: {desc}", 0)')

    return {
        "total": len(combined),
        "anti_debug": anti_debug,
        "anti_vm": anti_vm,
        "obfuscation": obfuscation,
        "mitigation_script": "\n".join(mitigation_lines),
    }


def tool_generate_crypto_report(params):
    """Generate a markdown crypto usage report from constant/import matches."""
    hits = tool_detect_crypto(params).get("crypto_hits", [])
    by_algo = {}
    for hit in hits:
        by_algo.setdefault(hit.get("algorithm", "unknown"), []).append(hit)

    lines = [
        "# Crypto Usage Report",
        "",
        f"Binary: `{os.path.basename(_get_idb_info().get('file', 'unknown'))}`",
        f"Total hits: {len(hits)}",
        "",
    ]
    if not hits:
        lines.append("No crypto constants or import-name heuristics matched.")
    for algo, algo_hits in sorted(by_algo.items()):
        lines.append(f"## {algo}")
        for hit in algo_hits[:50]:
            lines.append(f"- `{hit.get('address', 0):#x}`: {hit.get('evidence', '')} (confidence {hit.get('confidence', 0):.2f})")
        if len(algo_hits) > 50:
            lines.append(f"- ... {len(algo_hits) - 50} more")
        lines.append("")

    docs_dir = os.path.join(os.path.dirname(_log_dir()), "docs")
    os.makedirs(docs_dir, exist_ok=True)
    path = os.path.join(docs_dir, "crypto_report.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return {"path": path, "total": len(hits), "algorithms": sorted(by_algo.keys()), "report": "\n".join(lines)}


def _function_fingerprint(ea):
    func = ida_funcs.get_func(ea)
    if not func:
        return None
    strings = tool_strings_in_func({"ea": ea})
    string_values = [s.get("value", "") for s in strings if isinstance(s, dict)]
    xrefs = tool_xrefs_from({"ea": ea})
    bytes_sample = ida_bytes.get_bytes(func.start_ea, min(func.size(), 128)) or b""
    return {
        "ea": func.start_ea,
        "name": ida_funcs.get_func_name(func.start_ea),
        "size": func.size(),
        "strings": set(string_values),
        "callee_names": set(x.get("to_name", "") for x in xrefs if isinstance(x, dict)),
        "byte_hash": __import__("hashlib").sha256(bytes_sample).hexdigest(),
    }


def tool_find_similar_functions(params):
    """Find locally similar functions by strings, callees, size, and byte prefix hash."""
    ea = _resolve(params["ea"])
    threshold = float(params.get("threshold", 0.35))
    limit = int(params.get("limit", 20))
    target = _function_fingerprint(ea)
    if not target:
        return {"error": f"No function at {ea:#x}"}

    matches = []
    for other_ea in idautils.Functions():
        if other_ea == target["ea"]:
            continue
        fp = _function_fingerprint(other_ea)
        if not fp:
            continue
        string_union = target["strings"] | fp["strings"]
        callee_union = target["callee_names"] | fp["callee_names"]
        string_score = (len(target["strings"] & fp["strings"]) / len(string_union)) if string_union else 0.0
        callee_score = (len(target["callee_names"] & fp["callee_names"]) / len(callee_union)) if callee_union else 0.0
        size_score = 1.0 - min(abs(target["size"] - fp["size"]) / max(target["size"], fp["size"], 1), 1.0)
        hash_score = 1.0 if target["byte_hash"] == fp["byte_hash"] else 0.0
        score = (string_score * 0.45) + (callee_score * 0.25) + (size_score * 0.20) + (hash_score * 0.10)
        if score >= threshold:
            matches.append({
                "ea": fp["ea"],
                "name": fp["name"],
                "score": round(score, 4),
                "string_overlap": sorted(target["strings"] & fp["strings"])[:10],
                "callee_overlap": sorted(target["callee_names"] & fp["callee_names"])[:10],
                "size": fp["size"],
            })

    matches.sort(key=lambda item: item["score"], reverse=True)
    return {"target": {"ea": target["ea"], "name": target["name"]}, "matches": matches[:limit], "total": len(matches)}


def tool_export_to_llvm_ir(params):
    """Export a decompiled function as clang-ready C with optional LLVM IR output."""
    ea = _resolve(params["ea"])
    optimize = bool(params.get("optimize", False))
    decomp = tool_decompile({"ea": ea})
    func = ida_funcs.get_func(ea)
    if not func:
        return f"ERROR: No function at {ea:#x}"

    docs_dir = os.path.join(os.path.dirname(_log_dir()), "llvm")
    os.makedirs(docs_dir, exist_ok=True)
    base = ida_funcs.get_func_name(func.start_ea) or f"sub_{func.start_ea:x}"
    safe = "".join(c if c.isalnum() or c == "_" else "_" for c in base)
    c_path = os.path.join(docs_dir, safe + ".c")
    ll_path = os.path.join(docs_dir, safe + ".ll")

    source = "/* Decompiled C emitted by IDA-AI for LLVM lifting. */\n"
    source += "/* Some IDA types/macros may need manual declarations before clang accepts this. */\n\n"
    source += str(decomp)
    with open(c_path, "w", encoding="utf-8") as fh:
        fh.write(source)

    clang = params.get("clang", "clang")
    cmd = f'"{clang}" -S -emit-llvm {"-O2" if optimize else "-O0"} "{c_path}" -o "{ll_path}"'
    status = "not_run"
    output = ""
    if params.get("run_clang", False):
        try:
            import subprocess
            proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
            status = "ok" if proc.returncode == 0 else "failed"
            output = (proc.stdout or "") + (proc.stderr or "")
        except Exception as e:
            status = "failed"
            output = str(e)

    return {"c_path": c_path, "ll_path": ll_path, "clang_command": cmd, "status": status, "output": output[:4000]}


def tool_decompile_fused(params):
    """Return Hex-Rays decompilation plus optional external consensus metadata."""
    ea = _resolve(params["ea"])
    hexrays = tool_decompile({"ea": ea})
    external = params.get("external_decomp", "")
    confidence = 0.65
    discrepancies = []

    if external:
        import difflib
        h_lines = str(hexrays).splitlines()
        e_lines = str(external).splitlines()
        ratio = difflib.SequenceMatcher(None, "\n".join(h_lines), "\n".join(e_lines)).ratio()
        confidence = round(ratio, 3)
        for line in difflib.unified_diff(h_lines, e_lines, fromfile="hexrays", tofile="external", n=2):
            discrepancies.append(line)
            if len(discrepancies) >= 80:
                break

    return {
        "ea": ea,
        "primary": "hexrays",
        "confidence": confidence,
        "hexrays": hexrays,
        "external": external,
        "discrepancies": discrepancies,
        "fused": hexrays if not external or confidence >= 0.5 else external,
    }


def tool_verify_audit_chain(params):
    """Verify the mutation audit hash chain."""
    chain_path = os.path.join(os.path.dirname(_log_dir()), "audit_chain.json")
    if not os.path.exists(chain_path):
        return {"status": "missing", "entries": 0, "path": chain_path}
    try:
        with open(chain_path, "r", encoding="utf-8") as fh:
            chain = json.load(fh)
    except Exception as e:
        return {"status": "error", "error": str(e), "path": chain_path}

    prev = ""
    errors = []
    for idx, entry in enumerate(chain):
        expected_prev = entry.get("prev_hash", "")
        if expected_prev != prev:
            errors.append({"index": idx, "error": "prev_hash mismatch", "expected": prev, "actual": expected_prev})
        entry_hash = entry.get("entry_hash", "")
        body_entry = dict(entry)
        body_entry.pop("entry_hash", None)
        body = json.dumps(body_entry, sort_keys=True)
        calc = hashlib.sha256(body.encode("utf-8")).hexdigest()
        if calc != entry_hash:
            errors.append({"index": idx, "error": "entry_hash mismatch", "expected": calc, "actual": entry_hash})
        log_path = entry.get("log_path")
        if params.get("check_files", True) and log_path and not os.path.exists(log_path):
            errors.append({"index": idx, "error": "log file missing", "path": log_path})
        prev = entry_hash

    return {
        "status": "ok" if not errors else "failed",
        "entries": len(chain),
        "errors": errors[:100],
        "path": chain_path,
    }


TOOLS = {
    "decompile":        tool_decompile,
    "microcode":        tool_microcode,
    "xrefs_to":         tool_xrefs_to,
    "xrefs_from":       tool_xrefs_from,
    "strings_in_func":  tool_strings_in_func,
    "imports":          tool_imports,
    "exports":          tool_exports,
    "list_functions":   tool_list_functions,
    "func_info":        tool_func_info,
    "segments":         tool_segments,
    "rename_function":  tool_rename_function,
    "rename_local_var": tool_rename_local_var,
    "rename_global":    tool_rename_global,
    "set_func_type":    tool_set_func_type,
    "add_comment":      tool_add_comment,
    "write_document":   tool_write_document,
    "write_source":     tool_write_source,
    "save_knowledge":   tool_save_knowledge,
    "search_knowledge": tool_search_knowledge,
    "define_struct":    tool_define_struct,
    "appcall":          tool_appcall,
    "color_function":   tool_color_function,
    "set_lvar_type":    tool_set_lvar_type,
    "get_func_xrefs_batch": tool_get_func_xrefs_batch,
    "get_vtable_info":  tool_get_vtable_info,
    "patch_bytes":      tool_patch_bytes,
    "get_bytes":        tool_get_bytes,
    "find_gadgets":     tool_find_gadgets,
    "get_function_context": tool_get_function_context,
    # ── New Tools ──
    "detect_serialization": tool_detect_serialization,
    "extract_proto_fields": tool_extract_proto_fields,
    "reconstruct_schema":   tool_reconstruct_schema,
    "search_session":       tool_search_session,
    "web_search":           tool_web_search,
    "generate_frida_hook":  tool_generate_frida_hook,
    "scan_rtti":            tool_scan_rtti,
    "reconstruct_class":    tool_reconstruct_class,
    "get_func_hash":        tool_get_func_hash,
    "export_func_hashes":   tool_export_func_hashes,
    "run_command":          tool_run_command,
    "read_source":          tool_read_source,
    "list_dir":             tool_list_dir,
    "rename_source":        tool_rename_source,
    # ── Phase 1 Tools ──
    "resolve_dynamic_imports": tool_resolve_dynamic_imports,
    "reconstruct_com":         tool_reconstruct_com,
    "emulate_function":        tool_emulate_function,
    "generate_exploit_template": tool_generate_exploit_template,
    "scan_game_entities":      tool_scan_game_entities,
    # ── Crypto / Anti-Analysis / R2 Tools ──
    "detect_crypto":           tool_detect_crypto,
    "match_crypto_constants":  tool_match_crypto_constants,
    "detect_anti_debug":       tool_detect_anti_debug,
    "detect_anti_vm":          tool_detect_anti_vm,
    "detect_obfuscation":      tool_detect_obfuscation,
    "detect_anti_analysis":    tool_detect_anti_analysis,
    "generate_crypto_report":  tool_generate_crypto_report,
    "find_similar_functions":  tool_find_similar_functions,
    "export_to_llvm_ir":       tool_export_to_llvm_ir,
    "decompile_fused":         tool_decompile_fused,
    "verify_audit_chain":      tool_verify_audit_chain,
    "generate_r2_script":      tool_generate_r2_script,
}

# ═══════════════════════════════════════════════════════════════
#  DISPATCH (always marshals to main thread)
# ═══════════════════════════════════════════════════════════════

def dispatch(tool, params):
    if tool not in TOOLS:
        return {"tool": tool, "result": f"ERROR: Unknown tool '{tool}'"}
    try:
        result = run_on_main(lambda: TOOLS[tool](params))
        return {"tool": tool, "result": result}
    except Exception as e:
        return {"tool": tool, "result": f"ERROR: {e}\n{traceback.format_exc()}"}

def batch_dispatch(commands):
    """Execute multiple tools in a SINGLE run_on_main block (much faster)."""
    def _run_batch():
        batch_results = []
        for c in commands:
            tool = c.get("tool", "")
            params = c.get("params", {})
            if tool not in TOOLS:
                batch_results.append({"tool": tool, "result": f"ERROR: Unknown tool '{tool}'"})
                continue
            try:
                res = TOOLS[tool](params)
                batch_results.append({"tool": tool, "result": res})
            except Exception as e:
                batch_results.append({"tool": tool, "result": f"ERROR: {e}"})
        return batch_results
        
    try:
        return run_on_main(_run_batch)
    except Exception as e:
        return [{"tool": "batch", "result": f"ERROR: Batch execution failed: {e}"}]

# ═══════════════════════════════════════════════════════════════
#  HTTP SERVER
# ═══════════════════════════════════════════════════════════════

class Handler(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            pass
            
    def log_message(self, fmt, *args):
        # print() is thread-safe; idaapi.msg() is NOT in IDA 9.x
        print(f"[IDA-AI HTTP] {fmt % args}")

    def _send_json(self, data, code=200):
        try:
            body_str = json.dumps(data, default=lambda o: f"{o:#x}" if isinstance(o, int) and o > 0xFFFF else str(o))
            body_bytes = body_str.encode('utf-8')
        except Exception as e:
            # If JSON serialization fails, we must not have sent headers yet
            self.log_message("JSON serialization error: %s", e)
            body_bytes = json.dumps({"error": f"JSON encoding error: {e}"}).encode('utf-8')
            code = 500

        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)
        except OSError as e:
            self.log_message("Warning: Could not send response, client disconnected: %s", e)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length)) if length else {}

    def do_GET(self):
        try:
            if self.path == "/ping":
                self._send_json({"status": "ok"})
            elif self.path == "/info":
                self._send_json(_get_idb_info())
            elif self.path == "/log_dir":
                self._send_json({"log_dir": _cached_log_dir or "unknown"})
            else:
                self._send_json({"error": "Not found"}, 404)
        except Exception as e:
            self._send_json({"error": str(e)}, 500)

    def do_POST(self):
        try:
            if self.path == "/exec":
                body = self._read_body()
                result = dispatch(body.get("tool", ""), body.get("params", {}))
                self._send_json(result)
            elif self.path == "/exec_batch":
                commands = self._read_body()
                results = batch_dispatch(commands)
                self._send_json(results)
            else:
                self._send_json({"error": "Not found"}, 404)
        except Exception as e:
            self._send_json({"error": str(e)}, 500)

# ═══════════════════════════════════════════════════════════════
#  SELF-TEST
# ═══════════════════════════════════════════════════════════════

def self_test():
    """Run on main thread. Tests every tool against the current IDB."""
    idaapi.msg("\n" + "─" * 60 + "\n")
    idaapi.msg("  SELF-TEST: Validating all tools...\n")
    idaapi.msg("─" * 60 + "\n")

    passed = 0
    failed = 0
    warnings = 0
    total = 0

    def _ok(name, detail=""):
        nonlocal passed, total
        total += 1
        passed += 1
        idaapi.msg(f"  [PASS] {name} {detail}\n")

    def _fail(name, detail=""):
        nonlocal failed, total
        total += 1
        failed += 1
        idaapi.msg(f"  [FAIL] {name} {detail}\n")

    def _warn(name, detail=""):
        nonlocal warnings, total
        total += 1
        warnings += 1
        idaapi.msg(f"  [WARN] {name} {detail}\n")

    # ── 1. IDB Info ──
    try:
        info = _init_idb_info()  # cache it now (we're on main thread)
        if info.get("file") and info.get("arch") and info["file"] != "unknown":
            _ok("idb_info", f"— {info['file']} ({info['arch']}/{info['bits']}-bit)")
        else:
            _fail("idb_info", "— missing file or arch")
    except Exception as e:
        _fail("idb_info", f"— {e}")

    # ── 2. Segments ──
    try:
        segs = tool_segments({})
        if isinstance(segs, list) and len(segs) > 0:
            _ok("segments", f"— {len(segs)} segment(s)")
        else:
            _warn("segments", "— no segments found")
    except Exception as e:
        _fail("segments", f"— {e}")

    # ── 3. List Functions ──
    first_func_ea = None
    first_func_name = None
    try:
        funcs = tool_list_functions({})
        if isinstance(funcs, list) and len(funcs) > 0:
            first_func_ea = funcs[0]["ea"]
            first_func_name = funcs[0]["name"]
            _ok("list_functions", f"— {len(funcs)} function(s), first: {first_func_name} @ {first_func_ea:#x}")
        else:
            _warn("list_functions", "— no functions (empty IDB?)")
    except Exception as e:
        _fail("list_functions", f"— {e}")

    # ── 4. List Functions with filter ──
    try:
        filtered = tool_list_functions({"filter": "sub_"})
        _ok("list_functions(filter)", f"— {len(filtered)} match(es) for 'sub_'")
    except Exception as e:
        _fail("list_functions(filter)", f"— {e}")

    # ── 5. Func Info ──
    if first_func_ea is not None:
        try:
            fi = tool_func_info({"ea": first_func_ea})
            if isinstance(fi, dict) and "name" in fi:
                _ok("func_info", f"— {fi['name']}, size={fi.get('size', '?')}")
            else:
                _fail("func_info", f"— unexpected result: {fi}")
        except Exception as e:
            _fail("func_info", f"— {e}")
    else:
        _warn("func_info", "— skipped (no functions)")

    # ── 6. Decompile ──
    has_hexrays = ida_hexrays.init_hexrays_plugin() if hasattr(ida_hexrays, 'init_hexrays_plugin') else False
    if first_func_ea is not None and has_hexrays:
        try:
            decomp = tool_decompile({"ea": first_func_ea})
            if isinstance(decomp, str) and not decomp.startswith("ERROR"):
                _ok("decompile", f"— {len(decomp)} chars of pseudocode")
            else:
                _warn("decompile", f"— {decomp[:100]}")
        except Exception as e:
            _fail("decompile", f"— {e}")
    elif not has_hexrays:
        _warn("decompile", "— Hex-Rays not available")
    else:
        _warn("decompile", "— skipped (no functions)")

    # ── 7. Microcode ──
    if first_func_ea is not None and has_hexrays:
        try:
            mc = tool_microcode({"ea": first_func_ea, "maturity": 7})
            if isinstance(mc, str) and not mc.startswith("ERROR"):
                lines = mc.count("\n") + 1
                _ok("microcode", f"— {lines} line(s) of P-Code")
            else:
                _warn("microcode", f"— {mc[:100]}")
        except Exception as e:
            _fail("microcode", f"— {e}")
    else:
        _warn("microcode", "— skipped")

    # ── 8. Xrefs To ──
    if first_func_ea is not None:
        try:
            xto = tool_xrefs_to({"ea": first_func_ea})
            _ok("xrefs_to", f"— {len(xto)} xref(s) to {first_func_name}")
        except Exception as e:
            _fail("xrefs_to", f"— {e}")
    else:
        _warn("xrefs_to", "— skipped")

    # ── 9. Xrefs From ──
    if first_func_ea is not None:
        try:
            xfrom = tool_xrefs_from({"ea": first_func_ea})
            _ok("xrefs_from", f"— {len(xfrom)} xref(s) from {first_func_name}")
        except Exception as e:
            _fail("xrefs_from", f"— {e}")
    else:
        _warn("xrefs_from", "— skipped")

    # ── 10. Strings In Func ──
    if first_func_ea is not None:
        try:
            strs = tool_strings_in_func({"ea": first_func_ea})
            _ok("strings_in_func", f"— {len(strs)} string(s)")
        except Exception as e:
            _fail("strings_in_func", f"— {e}")
    else:
        _warn("strings_in_func", "— skipped")

    # ── 11. Imports ──
    try:
        imps = tool_imports({})
        total_entries = sum(len(m.get("entries", [])) for m in imps) if isinstance(imps, list) else 0
        _ok("imports", f"— {len(imps)} module(s), {total_entries} import(s)")
    except Exception as e:
        _fail("imports", f"— {e}")

    # ── 12. Exports ──
    try:
        exps = tool_exports({})
        _ok("exports", f"— {len(exps)} export(s)")
    except Exception as e:
        _fail("exports", f"— {e}")

    # ── 13. Logging ──
    try:
        ld = _log_dir()
        if os.path.isdir(ld):
            _ok("log_dir", f"— {ld}")
        else:
            _fail("log_dir", f"— directory not created: {ld}")
    except Exception as e:
        _fail("log_dir", f"— {e}")

    # ── 14. Safe Name (logic test) ──
    try:
        sn = safe_name("test_safe_name", 0xDEADBEEF)
        if isinstance(sn, str) and len(sn) > 0:
            _ok("safe_name", f"— '{sn}'")
        else:
            _fail("safe_name", "— returned empty")
    except Exception as e:
        _fail("safe_name", f"— {e}")

    # ── 15. Resolve helper ──
    try:
        r1 = _resolve("0x1000")
        r2 = _resolve(0x1000)
        if first_func_name:
            r3 = _resolve(first_func_name)
            _ok("_resolve", f"— hex_str={r1:#x}, int={r2:#x}, name='{first_func_name}'={r3:#x}")
        else:
            _ok("_resolve", f"— hex_str={r1:#x}, int={r2:#x}")
    except Exception as e:
        _fail("_resolve", f"— {e}")

    # ── 16. run_on_main ──
    try:
        test_val = run_on_main(lambda: 42)
        if test_val == 42:
            _ok("run_on_main", "— thread marshal OK")
        else:
            _fail("run_on_main", f"— expected 42, got {test_val}")
    except Exception as e:
        _fail("run_on_main", f"— {e}")

    # ── Summary ──
    idaapi.msg("─" * 60 + "\n")
    status = "ALL PASS" if failed == 0 else "FAILURES DETECTED"
    idaapi.msg(f"  RESULT: {status} — {passed} passed, {failed} failed, {warnings} warnings / {total} total\n")
    idaapi.msg("─" * 60 + "\n\n")
    return failed == 0

# ═══════════════════════════════════════════════════════════════
#  START SERVER
#  Uses a module-level registry so re-running the script always
#  kills the old server (even across different exec() namespaces).
# ═══════════════════════════════════════════════════════════════

import sys as _sys
import os as _os

_SCRIPT_DIR = _os.path.dirname(_os.path.abspath(__file__))
if _SCRIPT_DIR and _SCRIPT_DIR not in _sys.path:
    _sys.path.insert(0, _SCRIPT_DIR)

# Stash the server in sys.modules so it survives script re-execution
_REGISTRY_KEY = "__ida_ai_server__"

def _kill_old_server():
    """Shut down any previously running IDA-AI server."""
    old = getattr(_sys, _REGISTRY_KEY, None)
    if old is not None:
        try:
            old.shutdown()
            unregister_hooks()
            idaapi.msg("[IDA-AI] Stopped previous server instance.\n")
        except Exception:
            pass
        setattr(_sys, _REGISTRY_KEY, None)

def start_server(host=HOST, port=PORT):
    # Always kill old server first (handles re-execution)
    _kill_old_server()
    import time; time.sleep(0.3)  # let the old socket close

    # Run self-test (we're on main thread during script load)
    test_ok = self_test()

    if not test_ok:
        idaapi.msg("[IDA-AI] Self-test had failures. Server starting anyway.\n")

    # Pre-cache log dir while on main thread
    _log_dir()

    class _ReuseServer(ThreadingHTTPServer):
        allow_reuse_address = True

    srv = _ReuseServer((host, port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    # Stash for next reload
    setattr(_sys, _REGISTRY_KEY, srv)

    # ── JSONL Persistent TCP Server ──
    jsonl_port = port + 1

    def _handle_jsonl_client(conn, addr):
        """Handle a single persistent JSONL client."""
        idaapi.msg(f"[IDA-AI] JSONL client connected: {addr}\n")
        try:
            f = conn.makefile('rw', buffering=1)
            while True:
                line = f.readline()
                if not line:
                    break
                try:
                    req = json.loads(line.strip())
                    action = req.get("action", "exec")
                    if action == "ping":
                        resp = {"status": "ok", "transport": "jsonl"}
                    elif action == "info":
                        resp = run_on_main(lambda: _get_idb_info())
                    elif action == "exec":
                        resp = dispatch(req.get("tool", ""), req.get("params", {}))
                    elif action == "exec_batch":
                        resp = batch_dispatch(req.get("commands", []))
                    else:
                        resp = {"error": f"Unknown action: {action}"}
                except Exception as e:
                    resp = {"error": str(e)}
                f.write(json.dumps(resp, default=str) + "\n")
                f.flush()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
            idaapi.msg(f"[IDA-AI] JSONL client disconnected: {addr}\n")

    def _jsonl_server():
        import socket as _socket
        srv_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        srv_sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        try:
            srv_sock.bind((host, jsonl_port))
            srv_sock.listen(5)
            while True:
                conn, addr = srv_sock.accept()
                ct = threading.Thread(target=_handle_jsonl_client, args=(conn, addr), daemon=True)
                ct.start()
        except Exception as e:
            idaapi.msg(f"[IDA-AI] JSONL server error: {e}\n")

    jt = threading.Thread(target=_jsonl_server, daemon=True)
    jt.start()

    register_hooks()

    idaapi.msg("═" * 60 + "\n")
    idaapi.msg(f"  IDA-AI HTTP  → {host}:{port}\n")
    idaapi.msg(f"  IDA-AI JSONL → {host}:{jsonl_port}\n")
    idaapi.msg("  Run CLI:  python -m ida_ai\n")
    idaapi.msg("═" * 60 + "\n\n")

def stop_server():
    _kill_old_server()

# Auto-start
start_server()

# Auto-start GUI Plugin
try:
    import ida_ui
    ida_ui.show_plugin()
except Exception as e:
    idaapi.msg(f"[IDA-AI] Failed to auto-start GUI plugin: {e}\n")
    # Fallback to legacy single-file plugin
    try:
        import ida_plugin_ui
        ida_plugin_ui.show_plugin()
    except Exception:
        pass
