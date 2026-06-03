#!/usr/bin/env python3
"""Live IDA-AI bridge verification.

Run this while ida_server.py is loaded in IDA Pro. The default mode is safe:
it exercises read-only tools plus workspace-file writers, and it explicitly
skips destructive/debugger-sensitive mutation tools.
"""

import argparse
import json
import os
import sys
import time

from ida_ai.config import get_config
from ida_ai.ida_client import IDAClient


STATEFUL_TOOLS = [
    "rename_function",
    "rename_global",
    "set_func_type",
    "define_struct",
    "color_function",
    "add_comment",
    "patch_bytes",
    "rename_source",
    "run_command",
]

EXPECTED_WARN_TOOLS = [
    "rename_local_var",
    "set_lvar_type",
    "appcall",
    "emulate_function",
]

EXTERNAL_TOOLS = {
    "web_search",
}


EXPECTED_TOOLS = [
    "decompile",
    "microcode",
    "xrefs_to",
    "xrefs_from",
    "strings_in_func",
    "imports",
    "exports",
    "list_functions",
    "func_info",
    "segments",
    "write_document",
    "write_source",
    "save_knowledge",
    "search_knowledge",
    "get_func_xrefs_batch",
    "get_vtable_info",
    "get_bytes",
    "find_gadgets",
    "get_function_context",
    "detect_serialization",
    "extract_proto_fields",
    "reconstruct_schema",
    "search_session",
    "generate_frida_hook",
    "scan_rtti",
    "reconstruct_class",
    "get_func_hash",
    "export_func_hashes",
    "read_source",
    "list_dir",
    "resolve_dynamic_imports",
    "reconstruct_com",
    "generate_exploit_template",
    "scan_game_entities",
    "detect_crypto",
    "match_crypto_constants",
    "detect_anti_debug",
    "detect_anti_vm",
    "detect_obfuscation",
    "detect_anti_analysis",
    "generate_crypto_report",
    "find_similar_functions",
    "export_to_llvm_ir",
    "decompile_fused",
    "verify_audit_chain",
    "generate_r2_script",
]


def is_error_text(value):
    if isinstance(value, str):
        return value.startswith("ERROR:")
    if isinstance(value, dict):
        result = value.get("result")
        return isinstance(result, str) and result.startswith("ERROR:")
    return False


def summarize(value, limit=160):
    try:
        text = json.dumps(value, default=str, ensure_ascii=False)
    except Exception:
        text = str(value)
    text = text.replace("\n", "\\n")
    if len(text) > limit:
        text = text[:limit] + "...[truncated]"
    return text


def result_payload(response):
    if isinstance(response, dict) and "result" in response:
        return response.get("result")
    return response


def status_for(tool, payload):
    if is_error_text(payload):
        text = payload if isinstance(payload, str) else payload.get("result", "")
        if "Hex-Rays not available" in text or "returned no cfunc" in text:
            return "WARN", "Hex-Rays unavailable in this IDA session"
        if "Decompilation failed" in text:
            return "WARN", "decompiler-dependent tool unavailable in this session"
        if "Unicorn Engine not installed" in text:
            return "WARN", "optional Unicorn dependency unavailable"
        if "Appcall requires an active debugger session" in text:
            return "WARN", "debugger-dependent tool unavailable without active debugger"
        if "emulation unsupported" in text.lower():
            return "WARN", "emulation unsupported for this processor"
        if "function not found" in text.lower():
            return "WARN", "target-specific result unavailable"
        return "FAIL", text
    return "PASS", summarize(payload)


def first_function(ida):
    response = ida.execute("list_functions", {"limit": 10})
    funcs = result_payload(response)
    if isinstance(funcs, dict):
        funcs = funcs.get("functions") or funcs.get("result")
    if not funcs:
        raise RuntimeError("No functions returned by list_functions")
    return funcs[0], funcs


def build_commands(func, funcs, safe_name):
    ea = func.get("ea")
    name = func.get("name")
    other_eas = [f.get("ea") for f in funcs[:8] if f.get("ea") is not None]
    readme = "# IDA-AI live verification\n\nWorkspace writer smoke test.\n"
    source = "/* IDA-AI live verifier source smoke test */\nint ida_ai_live_verify(void) { return 0; }\n"
    return {
        "decompile": {"ea": ea},
        "microcode": {"ea": ea},
        "xrefs_to": {"ea": ea},
        "xrefs_from": {"ea": ea},
        "strings_in_func": {"ea": ea},
        "imports": {},
        "exports": {},
        "list_functions": {"limit": 10},
        "func_info": {"ea": ea},
        "segments": {},
        "write_document": {"filename": safe_name + ".md", "content": readme},
        "write_source": {"filename": safe_name + ".c", "subdir": "verify", "content": source},
        "save_knowledge": {"topic": "verify", "content": "live verifier smoke record", "tags": ["verify"]},
        "search_knowledge": {"query": "live verifier", "limit": 5},
        "get_func_xrefs_batch": {"eas": other_eas},
        "get_vtable_info": {"ea": ea},
        "get_bytes": {"ea": ea, "size": 16},
        "find_gadgets": {"ea": ea, "pattern": "ret", "limit": 5},
        "get_function_context": {"ea": ea},
        "detect_serialization": {"ea": ea},
        "extract_proto_fields": {"ea": ea},
        "reconstruct_schema": {"ea": ea, "name": safe_name},
        "search_session": {"query": name or str(ea), "limit": 5},
        "generate_frida_hook": {"ea": ea, "name": name or safe_name},
        "scan_rtti": {},
        "reconstruct_class": {"ea": ea},
        "get_func_hash": {"ea": ea},
        "export_func_hashes": {},
        "read_source": {"filename": safe_name + ".c", "subdir": "verify"},
        "list_dir": {"subdir": "verify"},
        "resolve_dynamic_imports": {},
        "reconstruct_com": {},
        "generate_exploit_template": {"ea": ea, "vuln_type": "generic", "buffer_size": 64},
        "scan_game_entities": {},
        "detect_crypto": {"ea": ea},
        "match_crypto_constants": {"ea": ea},
        "detect_anti_debug": {},
        "detect_anti_vm": {},
        "detect_obfuscation": {"ea": ea},
        "detect_anti_analysis": {},
        "generate_crypto_report": {},
        "find_similar_functions": {"ea": ea, "limit": 5},
        "export_to_llvm_ir": {"ea": ea},
        "decompile_fused": {"ea": ea},
        "verify_audit_chain": {},
        "generate_r2_script": {},
    }


def build_stateful_commands(func, funcs, safe_name):
    ea = func.get("ea")
    func_name = func.get("name") or "target"
    global_ea = 0x1000
    return {
        "rename_function": {"ea": ea, "name": safe_name + "_renamed_main"},
        "rename_global": {"ea": global_ea, "name": safe_name + "_global_string"},
        "set_func_type": {"ea": ea, "decl": "int __cdecl %s(void)" % safe_name},
        "define_struct": {"decl": "struct ida_ai_live_verify_struct { int field; };\n"},
        "color_function": {"ea": ea, "color": "#33AA55"},
        "add_comment": {"ea": ea, "comment": "IDA-AI live verifier mutation smoke test", "anterior": True},
        "patch_bytes": {"ea": ea, "bytes": "00"},
        "rename_source": {
            "old_filename": safe_name + ".c",
            "new_filename": safe_name + "_renamed.c",
            "old_subdir": "verify",
            "new_subdir": "verify",
        },
        "run_command": {"cmd": "echo ida_ai_live_verify", "cwd": os.getcwd()},
        "rename_local_var": {"func_ea": ea, "old": "a1", "new": safe_name + "_arg"},
        "set_lvar_type": {"func_ea": ea, "var_name": "a1", "type_decl": "int"},
        "appcall": {"func_name": func_name, "args": []},
        "emulate_function": {"ea": ea, "max_instructions": 16},
    }


def verify_disposable_target(info):
    path = info.get("file", "")
    return os.path.basename(path).lower() == "crackme_live_verify.exe"


def run_tool(ida, tool, params):
    start = time.time()
    try:
        response = ida.execute(tool, params)
        elapsed_ms = int((time.time() - start) * 1000)
        payload = result_payload(response)
        status, detail = status_for(tool, payload)
    except Exception as e:
        elapsed_ms = int((time.time() - start) * 1000)
        response = {"error": str(e)}
        status = "FAIL"
        detail = str(e)
    return {
        "tool": tool,
        "status": status,
        "elapsed_ms": elapsed_ms,
        "detail": detail,
        "response": response,
    }


def main():
    parser = argparse.ArgumentParser(description="Live IDA-AI bridge verifier")
    parser.add_argument("--include-stateful", action="store_true", help="also run selected IDB mutation tools")
    parser.add_argument("--json", dest="json_path", help="write full JSON report to this path")
    args = parser.parse_args()

    cfg = get_config()
    ida = IDAClient(host=cfg.get("ida_server_host", "127.0.0.1"), port=cfg.get("ida_server_port", 13370), config=cfg)
    if not ida.ping():
        print("FAIL: IDA-AI bridge is not reachable. Load ida_server.py in IDA first.")
        return 2

    info = ida.get_info()
    func, funcs = first_function(ida)
    safe_name = "ida_ai_live_verify"
    commands = build_commands(func, funcs, safe_name)
    stateful_commands = build_stateful_commands(func, funcs, safe_name)

    print("IDA-AI live verifier")
    print("Transport: %s" % ida.transport)
    print("IDB: %s (%s/%s-bit)" % (info.get("file", "?"), info.get("arch", "?"), info.get("bits", "?")))
    print("Target function: %s @ %s" % (func.get("name"), hex(func.get("ea")) if isinstance(func.get("ea"), int) else func.get("ea")))
    print()

    results = []
    for tool in EXPECTED_TOOLS:
        params = commands.get(tool, {})
        result = run_tool(ida, tool, params)
        results.append(result)
        print("[%s] %-28s %5sms  %s" % (result["status"], tool, result["elapsed_ms"], result["detail"]))

    skipped = sorted(EXTERNAL_TOOLS)
    if args.include_stateful:
        if not verify_disposable_target(info):
            print()
            print("Refusing stateful tests: connected IDB is not CRACKME_live_verify.exe")
            print("Stateful tests are only allowed against the disposable verifier copy.")
        else:
            print()
            print("Running stateful tests against disposable CRACKME verifier copy...")
            for tool in STATEFUL_TOOLS + EXPECTED_WARN_TOOLS:
                params = stateful_commands.get(tool, {})
                result = run_tool(ida, tool, params)
                results.append(result)
                print("[%s] %-28s %5sms  %s" % (result["status"], tool, result["elapsed_ms"], result["detail"]))
            # Rename the source file back so repeat runs are deterministic.
            back = run_tool(ida, "rename_source", {
                "old_filename": safe_name + "_renamed.c",
                "new_filename": safe_name + ".c",
                "old_subdir": "verify",
                "new_subdir": "verify",
            })
            results.append(back)
            print("[%s] %-28s %5sms  %s" % (back["status"], "rename_source_back", back["elapsed_ms"], back["detail"]))

    for tool in skipped:
        print("[SKIP] %-28s external dependency or intentionally crash-prone in smoke mode" % tool)

    passed = len([r for r in results if r["status"] == "PASS"])
    warned = len([r for r in results if r["status"] == "WARN"])
    failed = len([r for r in results if r["status"] == "FAIL"])
    report = {
        "info": info,
        "transport": ida.transport,
        "target_function": func,
        "passed": passed,
        "warned": warned,
        "failed": failed,
        "skipped": skipped,
        "results": results,
    }
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str)
        print()
        print("Wrote report: %s" % os.path.abspath(args.json_path))

    print()
    print("Summary: %d passed, %d warned, %d failed, %d skipped" % (passed, warned, failed, len(skipped)))
    ida.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
