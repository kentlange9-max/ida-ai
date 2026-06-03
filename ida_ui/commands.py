"""
Command dispatch — maps user text commands to agent actions.
All single-agent modes (hunter, architect, archaeology, classes, diff, whatif, etc.)
"""
import json
import os
import threading
import traceback


def dispatch_command(message, form):
    """Parse and dispatch a command. Returns True if handled, False if freeform chat."""
    parts = message.split()
    cmd = parts[0].lower() if parts else ""
    rest = message[len(parts[0]):].strip() if len(parts) > 1 else ""
    args = rest.split() if rest else []

    handler = COMMAND_MAP.get(cmd)
    if handler:
        handler(form, cmd, rest, args)
        return True
    return False


def _cmd_hunter(form, cmd, rest, args):
    """Continuous vulnerability scouting."""
    form.signals.status.emit("<b>[HUNTER MODE]</b> Vulnerability Scouting started...")
    form.agent.autonomous = True
    form.agent.max_turns = 30

    while True:
        funcs = form.ida.execute("list_functions", {})
        if isinstance(funcs, dict) and "result" in funcs:
            funcs = funcs["result"]
        total = len(funcs)
        unanalyzed = [f for f in funcs if str(f.get("name", "")).startswith("sub_")]
        if not unanalyzed:
            form.signals.status.emit("<b>🎉 All functions scouted!</b>")
            break
        target = unanalyzed[0]
        analyzed = total - len(unanalyzed)
        pct = (analyzed / total) * 100 if total > 0 else 0
        form.signals.status.emit(
            f"<hr><b>🎯 HUNTER</b> {analyzed}/{total} ({pct:.1f}%) — Target: {target['name']}<hr>"
        )
        prompt = (
            f"HUNTER MODE TARGET: Analyze `{target['name']}` at `{target.get('ea', 0):#x}`. "
            "Focus on Taint Analysis and Exploit Primitive Discovery. "
            "Look for memcpy/strcpy overflows, integer wraps, use-after-free, logic bypasses. "
            "If vuln found, use 'color_function' with '0x0000FF' (Red in BGR). "
            "Set done=true when this function is fully analyzed."
        )
        form.agent.reset()
        form.agent.chat(prompt)


def _cmd_architect(form, cmd, rest, args):
    """Architecture documentation mode."""
    max_turns = int(args[0]) if args and args[0].isdigit() else 200
    form.signals.status.emit(f"<b>[ARCHITECT MODE]</b> Generating spec ({max_turns} turns)...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = max_turns
    prompt = (
        "ARCHITECT MODE: Produce a comprehensive Technical Specification. "
        "Map: (1) Thread model (2) Module boundaries (3) Global state "
        "(4) Data flow (5) IPC/networking (6) Crypto/DRM. "
        "Use imports, exports, strings, strategic decompilation. "
        "Save with write_document. Set done=true when complete."
    )
    form.agent.chat(prompt)


def _cmd_archaeology(form, cmd, rest, args):
    """Compiler forensics."""
    form.signals.status.emit("<b>[ARCHAEOLOGY]</b> Compiler & build analysis...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 50
    prompt = (
        "COMPILER ARCHAEOLOGY: Identify (1) Exact compiler version "
        "(2) Optimization flags (3) STL version (4) Build config (Debug/Release, ASLR, CFG) "
        "(5) Linked libraries. Check PE header, CRT imports, code patterns. "
        "Save with write_document. Set done=true."
    )
    form.agent.chat(prompt)


def _cmd_classes(form, cmd, rest, args):
    """C++ RTTI class reconstruction."""
    form.signals.status.emit("<b>[CLASSES]</b> C++ RTTI reconstruction...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 100
    prompt = (
        "CLASS RECONSTRUCTION: 1. scan_rtti to find all RTTI data "
        "2. reconstruct_class for each vtable "
        "3. Analyze constructors for field layouts "
        "4. define_struct for each class "
        "5. Save class diagram with write_document. Set done=true."
    )
    form.agent.chat(prompt)


def _cmd_whatif(form, cmd, rest, args):
    """Impact analysis."""
    if not rest:
        form.signals.error.emit("Usage: whatif &lt;scenario&gt;")
        return
    form.signals.status.emit(f"<b>[WHAT-IF]</b> Impact analysis: {rest}")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 50
    prompt = (
        f"IMPACT ANALYSIS: The user asks: '{rest}'\n"
        "1. Identify target function/branch\n"
        "2. Trace ALL callers (xrefs_to) 3 levels deep\n"
        "3. Analyze return value assumptions\n"
        "4. Check for null derefs, uninitialized state, logic bypasses\n"
        "5. Map blast radius\n"
        "6. Rate: Safe/Moderate/Dangerous/Critical\n"
        "7. If safe, suggest patch bytes. Set done=true."
    )
    form.agent.chat(prompt)


def _cmd_diff(form, cmd, rest, args):
    """Binary diff mode."""
    if not args:
        form.signals.error.emit("Usage: diff &lt;path_to_hash_export.json&gt;")
        return
    hash_path = rest
    if not os.path.exists(hash_path):
        form.signals.error.emit(f"File not found: {hash_path}")
        return

    form.signals.status.emit(f"<b>[DIFF]</b> Comparing against: {hash_path}")
    try:
        with open(hash_path, "r") as f:
            other_hashes = json.load(f)
        other_by_name = {h["name"]: h for h in other_hashes}

        cur_result = form.ida.execute("list_functions", {})
        cur_funcs = cur_result.get("result", cur_result) if isinstance(cur_result, dict) else cur_result
        cur_by_name = {f["name"]: f for f in cur_funcs}

        new_funcs = [n for n in cur_by_name if n not in other_by_name]
        removed = [n for n in other_by_name if n not in cur_by_name]

        form.signals.status.emit(f"New: {len(new_funcs)} | Removed: {len(removed)} | Shared: {len(cur_by_name) - len(new_funcs)}")

        form.agent.reset()
        form.agent.autonomous = True
        form.agent.max_turns = 50
        new_list = ", ".join(new_funcs[:30])
        prompt = (
            f"BINARY DIFF: Delta: New={len(new_funcs)}, Removed={len(removed)}. "
            f"New functions: {new_list}. "
            "Focus on NEW functions. Look for security patches, features, vuln fixes. "
            "Save diff report with write_document. Set done=true."
        )
        form.agent.chat(prompt)
    except Exception as e:
        form.signals.error.emit(f"Diff failed: {e}")


def _cmd_port(form, cmd, rest, args):
    """Cross-IDB knowledge porting."""
    if not rest:
        form.signals.error.emit("Usage: port &lt;path_to_other_knowledge_dir&gt;")
        return
    form.signals.status.emit(f"<b>[PORT]</b> Porting from: {rest}")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 50
    prompt = (
        f"KNOWLEDGE PORT: Read knowledge base from `{rest}`. "
        "Cross-reference with current binary. Apply matching names, structs, comments. "
        "Set done=true when finished."
    )
    form.agent.chat(prompt)


def _cmd_userdebug(form, cmd, rest, args):
    """Live debugging assistant (single query per invocation)."""
    query = rest if rest else "Analyze current debug state"
    form.signals.status.emit(f"<b>[USERDEBUG]</b> {query}")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 15
    prompt = (
        f"USERDEBUG MODE: The user requested: '{query}'. "
        "Use appcall or memory reading to inspect current registers, stack, variables. "
        "Explain high-level meaning. Set done=true."
    )
    form.agent.chat(prompt)


def _cmd_freeroam(form, cmd, rest, args):
    """Freeroam swarm dispatch."""
    num_workers = int(args[0]) if args and args[0].isdigit() else 10
    form.signals.status.emit(f"<b>[FREEROAM]</b> Starting {num_workers} workers...")
    from .workers import run_freeroam
    run_freeroam(form.signals, form.groq, form.ida, num_workers)


def _cmd_rebuild(form, cmd, rest, args):
    """Rebuild swarm dispatch."""
    num_workers = int(args[0]) if args and args[0].isdigit() else 5
    language = "C++"
    description = "Binary application"
    # Check for language/desc in args: rebuild 5 Rust "my app"
    if len(args) > 1:
        language = args[1]
    if len(args) > 2:
        description = " ".join(args[2:])
    form.signals.status.emit(f"<b>[REBUILD]</b> {num_workers} workers, {language}...")
    from .workers import run_rebuild
    run_rebuild(form.signals, form.groq, form.ida, num_workers, language, description)


def _cmd_schema(form, cmd, rest, args):
    """Schema recovery swarm dispatch."""
    num_workers = int(args[0]) if args and args[0].isdigit() else 5
    form.signals.status.emit(f"<b>[SCHEMA]</b> {num_workers} workers scanning...")
    from .workers import run_schema
    run_schema(form.signals, form.groq, form.ida, num_workers)


def _cmd_reset(form, cmd, rest, args):
    form.agent.reset()
    form.signals.status.emit("Session reset.")
    form.signals.done.emit()


def _cmd_auto(form, cmd, rest, args):
    form.agent.autonomous = not form.agent.autonomous
    mode = "⚡ Autonomous" if form.agent.autonomous else "🛡 Interactive"
    form.signals.status.emit(f"Mode: {mode}")
    form.signals.done.emit()


def _cmd_resume(form, cmd, rest, args):
    if not form.agent.history or len(form.agent.history) <= 1:
        form.signals.error.emit("Nothing to resume.")
        form.signals.done.emit()
        return
    form.signals.status.emit("🔄 Resuming last session...")
    form.agent.autonomous = True
    form.agent.chat(resume=True)


def _cmd_history(form, cmd, rest, args):
    form.signals.status.emit(f"Turns: {form.agent.turn} | Messages: {len(form.agent.history)}")
    form.signals.done.emit()


def _cmd_status(form, cmd, rest, args):
    info_text = f"Provider: {form.groq.active_provider} | Requests: {form.groq.total_requests} | Tokens: {form.groq.total_tokens_used:,}"
    try:
        info = form.ida.get_info()
        info_text += f" | IDB: {info.get('file', '?')} ({info.get('arch', '?')}/{info.get('bits', '?')}-bit)"
    except Exception:
        pass
    form.signals.status.emit(info_text)
    form.signals.done.emit()


def _cmd_session(form, cmd, rest, args):
    if args and args[0] == "clear":
        form.agent._session_graph = {}
        form.agent._save_session()
        form.signals.status.emit("Session graph cleared.")
    else:
        form.agent._load_session()
        graph = getattr(form.agent, '_session_graph', {})
        entries = list(graph.items())[:20]
        text = f"Session entries: {len(graph)}<br>"
        for k, v in entries:
            val_str = json.dumps(v, default=str)[:80] if not isinstance(v, str) else v[:80]
            text += f"  {k}: {val_str}<br>"
        form.signals.status.emit(text)
    form.signals.done.emit()


def _cmd_direct_ida(form, cmd, rest, args):
    """Execute direct IDA tool commands (decomp, xrefs, funcs, etc.)."""
    tool_map = {
        "decomp": ("decompile", lambda a: {"ea": a[0]} if a else {}),
        "microcode": ("microcode", lambda a: {"ea": a[0], "maturity": int(a[1]) if len(a) > 1 else 7} if a else {}),
        "xrefs_to": ("xrefs_to", lambda a: {"ea": a[0]} if a else {}),
        "xrefs_from": ("xrefs_from", lambda a: {"ea": a[0]} if a else {}),
        "strings": ("strings_in_func", lambda a: {"ea": a[0]} if a else {}),
        "funcs": ("list_functions", lambda a: {"filter": a[0] if a else ""}),
        "imports": ("imports", lambda a: {}),
        "exports": ("exports", lambda a: {}),
        "segments": ("segments", lambda a: {}),
        "info": ("func_info", lambda a: {"ea": a[0]} if a else {}),
        "rename": ("rename_function", lambda a: {"ea": a[0], "name": a[1]} if len(a) >= 2 else {}),
        "patch": ("patch_bytes", lambda a: {"ea": a[0], "bytes": " ".join(a[1:])} if len(a) >= 2 else {}),
        "context": ("get_function_context", lambda a: {"ea": a[0]} if a else {}),
    }
    if cmd not in tool_map:
        return False

    tool, param_fn = tool_map[cmd]
    try:
        params = param_fn(args)
    except (IndexError, ValueError) as e:
        form.signals.error.emit(f"Bad arguments: {e}")
        form.signals.done.emit()
        return True

    if not params and cmd not in ("funcs", "imports", "exports", "segments"):
        form.signals.error.emit(f"Missing arguments for '{cmd}'.")
        form.signals.done.emit()
        return True

    try:
        result = form.ida.execute(tool, params)
        res_data = result.get("result", result)
        if isinstance(res_data, str):
            form.signals.final_answer.emit(res_data)
        else:
            form.signals.final_answer.emit(json.dumps(res_data, indent=2, default=str)[:8000])
    except Exception as e:
        form.signals.error.emit(f"IDA error: {e}")
    form.signals.done.emit()
    return True


# Direct IDA commands handled specially
DIRECT_IDA_CMDS = {"decomp", "microcode", "xrefs_to", "xrefs_from", "strings",
                   "funcs", "imports", "exports", "segments", "info", "rename",
                   "patch", "context"}

# Import advanced commands
from .advanced_commands import (
    cmd_sanitize, cmd_simd_lift, cmd_jni_map, cmd_exploit_sketch,
    cmd_bypass, cmd_strings_cluster, cmd_progress, cmd_yara_lab,
)

COMMAND_MAP = {
    "hunter": _cmd_hunter,
    "architect": _cmd_architect,
    "archaeology": _cmd_archaeology,
    "classes": _cmd_classes,
    "whatif": _cmd_whatif,
    "diff": _cmd_diff,
    "port": _cmd_port,
    "userdebug": _cmd_userdebug,
    "freeroam": _cmd_freeroam,
    "rebuild": _cmd_rebuild,
    "schema": _cmd_schema,
    "reset": _cmd_reset,
    "auto": _cmd_auto,
    "resume": _cmd_resume,
    "history": _cmd_history,
    "status": _cmd_status,
    "session": _cmd_session,
    # New advanced commands
    "sanitize": cmd_sanitize,
    "simd": cmd_simd_lift,
    "jni": cmd_jni_map,
    "exploit": cmd_exploit_sketch,
    "bypass": cmd_bypass,
    "strings_cluster": cmd_strings_cluster,
    "progress": cmd_progress,
    "yara": cmd_yara_lab,
}

# Add direct IDA commands
for _c in DIRECT_IDA_CMDS:
    COMMAND_MAP[_c] = _cmd_direct_ida
