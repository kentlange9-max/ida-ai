"""Minimal Binary Ninja HTTP bridge for IDA-AI.

Install or run from Binary Ninja's Python console after opening a BinaryView:
    import runpy
    runpy.run_path(r"path/to/integrations/binja_http_bridge.py")
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import binaryninja as bn
except Exception:
    bn = None

HOST = "127.0.0.1"
PORT = 13372
BV = None


def _bv():
    global BV
    if BV is not None:
        return BV
    if bn is None:
        return None
    return getattr(bn, "current_view", None)


def set_binary_view(bv):
    global BV
    BV = bv


def _addr(value):
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    return int(value)


def tool_list_functions(params):
    bv = _bv()
    if not bv:
        return []
    filt = (params.get("filter") or "").lower()
    out = []
    for f in bv.functions:
        name = f.name
        if filt and filt not in name.lower():
            continue
        out.append({"ea": f.start, "name": name, "size": len(list(f.basic_blocks))})
    return out


def _function_at(ea):
    bv = _bv()
    if not bv:
        return None
    funcs = bv.get_functions_containing(_addr(ea))
    return funcs[0] if funcs else None


def tool_func_info(params):
    f = _function_at(params["ea"])
    if not f:
        return {"error": "function not found"}
    return {"ea": f.start, "name": f.name, "size": len(list(f.basic_blocks)), "type": str(f.function_type)}


def _il_lines(f, attr):
    il = getattr(f, attr, None)
    if il is None:
        return ""
    return "\n".join(str(line) for line in il)


def tool_get_hlil(params):
    f = _function_at(params["ea"])
    return _il_lines(f, "hlil") if f else "ERROR: function not found"


def tool_get_mlil(params):
    f = _function_at(params["ea"])
    return _il_lines(f, "mlil") if f else "ERROR: function not found"


def tool_get_llil(params):
    f = _function_at(params["ea"])
    return _il_lines(f, "llil") if f else "ERROR: function not found"


def tool_xrefs_to(params):
    bv = _bv()
    if not bv:
        return []
    return [{"from": ref.address, "type": "code"} for ref in bv.get_code_refs(_addr(params["ea"]))]


def tool_xrefs_from(params):
    f = _function_at(params["ea"])
    if not f:
        return []
    refs = []
    for block in f.basic_blocks:
        for line in block:
            for token in line.tokens:
                if getattr(token, "address", 0):
                    refs.append({"to": token.address, "type": "token"})
    return refs


def tool_rename_function(params):
    f = _function_at(params["ea"])
    if not f:
        return "ERROR: function not found"
    old = f.name
    f.name = params["name"]
    return "OK: %s -> %s" % (old, f.name)


TOOLS = {
    "list_functions": tool_list_functions,
    "func_info": tool_func_info,
    "get_hlil": tool_get_hlil,
    "get_mlil": tool_get_mlil,
    "get_llil": tool_get_llil,
    "decompile": tool_get_hlil,
    "xrefs_to": tool_xrefs_to,
    "xrefs_from": tool_xrefs_from,
    "rename_function": tool_rename_function,
}


class Handler(BaseHTTPRequestHandler):
    def _json(self, value, code=200):
        body = json.dumps(value).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        if self.path == "/ping":
            self._json({"ok": True, "backend": "binja"})
        elif self.path == "/info":
            bv = _bv()
            self._json({"backend": "binja", "file": getattr(bv, "file", None).filename if bv else None})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path != "/exec":
            self._json({"error": "not found"}, 404)
            return
        length = int(self.headers.get("Content-Length", 0))
        payload = json.loads(self.rfile.read(length) or "{}")
        tool = payload.get("tool")
        params = payload.get("params") or {}
        fn = TOOLS.get(tool)
        if not fn:
            self._json({"error": "unknown tool: %s" % tool}, 400)
            return
        self._json({"tool": tool, "result": fn(params)})


def start_server(host=HOST, port=PORT):
    srv = ThreadingHTTPServer((host, int(port)), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    print("IDA-AI Binary Ninja bridge listening on %s:%d" % (host, port))
    return srv


if __name__ == "__main__":
    start_server().serve_forever()
